use std::borrow::Cow;

use crate::primitives::{CODESEPARATOR_POSITION, Hash256};
use rayon::prelude::*;
use sha2::Digest as _;
use smallvec::SmallVec;

use crate::script::checker::{SigVersion, TxSignatureChecker};
use crate::script::interpreter::{ScriptErrCode, ScriptError, VerifyFlags};
use crate::script::pq::{PqCheck, PqLeaf, PqScheme, Verifiers};
use crate::script::stack::{ScriptItem, Stack};
use crate::script::{Instruction, instructions, minimal_push, opcode, push_data};

use bitcoin_hashes::{ripemd160, sha1};

pub(crate) use crate::script::opcode::*;

/// Maximum serialized script size accepted for `Base`/`WitnessV0` evaluation.
pub const MAX_SCRIPT_SIZE: usize = 10_000;
pub(crate) const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
pub(crate) const MAX_OPS_PER_SCRIPT: usize = 201;
pub(crate) const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
pub(crate) const MAX_STACK_SIZE: usize = 1_000;
pub(crate) const VALIDATION_WEIGHT_PER_SIGOP_PASSED: i64 = 50;
pub(crate) const VALIDATION_WEIGHT_OFFSET: i64 = 50;

type Bytes = SmallVec<[u8; 32]>;

struct ConditionStack {
    first_false: Option<usize>,
    size: usize,
}

impl ConditionStack {
    fn new() -> Self {
        Self {
            first_false: None,
            size: 0,
        }
    }

    fn all_true(&self) -> bool {
        self.first_false.is_none()
    }

    fn is_empty(&self) -> bool {
        self.size == 0
    }

    fn push(&mut self, value: bool) {
        if self.first_false.is_none() && !value {
            self.first_false = Some(self.size);
        }
        self.size += 1;
    }

    fn pop(&mut self) {
        self.size -= 1;
        if self.first_false == Some(self.size) {
            self.first_false = None;
        }
    }

    fn toggle_top(&mut self) {
        match self.first_false {
            None => self.first_false = Some(self.size - 1),
            Some(pos) if pos == self.size - 1 => self.first_false = None,
            Some(_) => {}
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CodeSeparator {
    opcode_pos: u32,
    byte_offset: Option<usize>,
}

fn script_num(bytes: &[u8], require_minimal: bool, max_size: usize) -> Result<i64, ScriptError> {
    if bytes.len() > max_size {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::ScriptNum,
        });
    }
    if require_minimal && !bytes.is_empty() {
        let last = bytes.last().copied().unwrap_or(0);
        if last.trailing_zeros() >= 7 {
            let second_to_last_significant =
                bytes.len() > 1 && bytes.get(bytes.len() - 2).copied().unwrap_or(0) & 0x80 != 0;
            if bytes.len() == 1 || !second_to_last_significant {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::ScriptNum,
                });
            }
        }
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut value: u64 = 0;
    for (index, byte) in bytes.iter().enumerate() {
        value |= u64::from(*byte) << (8 * index);
    }
    if bytes.last().copied().unwrap_or(0) & 0x80 != 0 {
        let mask = !(0x80_u64 << (8 * (bytes.len() - 1)));
        let magnitude = value & mask;
        let magnitude = i64::try_from(magnitude).map_err(|_| ScriptError::Invalid {
            code: ScriptErrCode::ScriptNum,
        })?;
        Ok(-magnitude)
    } else {
        i64::try_from(value).map_err(|_| ScriptError::Invalid {
            code: ScriptErrCode::ScriptNum,
        })
    }
}

fn script_num_serialize(value: i64) -> Bytes {
    if value == 0 {
        return SmallVec::new();
    }
    let negative = value < 0;
    let mut abs = value.unsigned_abs();
    let mut result = SmallVec::new();
    while abs > 0 {
        result.push(abs.to_le_bytes()[0]);
        abs >>= 8;
    }
    if result.last().is_some_and(|byte| byte & 0x80 != 0) {
        result.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        if let Some(last) = result.last_mut() {
            *last |= 0x80;
        }
    }
    result
}

fn cast_to_bool(bytes: &[u8]) -> bool {
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != 0 {
            return !(index == bytes.len() - 1 && *byte == 0x80);
        }
    }
    false
}

#[must_use]
pub(crate) fn item_is_true(item: &ScriptItem<'_>) -> bool {
    cast_to_bool(&item_bytes(item))
}

fn item_bytes<'a>(item: &'a ScriptItem<'_>) -> Cow<'a, [u8]> {
    match item {
        ScriptItem::Num(n) => Cow::Owned(script_num_serialize(*n).into_vec()),
        ScriptItem::Bytes(bytes) => Cow::Borrowed(bytes),
        ScriptItem::Borrowed(bytes) => Cow::Borrowed(*bytes),
    }
}

pub(crate) enum TapscriptLeaf {
    OpSuccess,
    Execute(PqLeaf),
}

// SCR-07
pub(crate) fn scan_tapscript(
    script: &[u8],
    flags: VerifyFlags,
    pq_opcodes: bool,
) -> Result<TapscriptLeaf, ScriptError> {
    let mut pq_checks = 0;
    for parsed in instructions(script) {
        let op = match parsed {
            Ok(Instruction::Op(op)) => op,
            Ok(Instruction::PushBytes(_)) => continue,
            Err(_) => {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::BadOpcode,
                });
            }
        };
        if pq_opcodes && PqScheme::decode(op).is_some() {
            pq_checks += 1;
            continue;
        }
        if is_op_success(op) {
            if flags.contains(VerifyFlags::DISCOURAGE_OP_SUCCESS) {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::DiscourageOpSuccess,
                });
            }
            return Ok(TapscriptLeaf::OpSuccess);
        }
    }
    if pq_checks != 0 {
        PqLeaf::enabled(pq_checks).map(TapscriptLeaf::Execute)
    } else {
        Ok(TapscriptLeaf::Execute(PqLeaf::Disabled))
    }
}

#[must_use]
pub fn p2mr_pq_signature_opcodes(script: &[u8], flags: VerifyFlags) -> usize {
    match scan_tapscript(script, flags, flags.contains(VerifyFlags::P2MR_PQSIG)) {
        Ok(TapscriptLeaf::Execute(PqLeaf::Enabled(_, checks))) => checks,
        _ => 0,
    }
}

pub(crate) fn eval_script<'a>(
    stack: &mut Stack<'a>,
    script: &'a [u8],
    flags: VerifyFlags,
    checker: &TxSignatureChecker<'_>,
    sigversion: SigVersion,
    validation_weight_left: &mut Option<i64>,
    tapleaf_hash: Option<&Hash256>,
    pq_leaf: PqLeaf,
) -> Result<(), ScriptError> {
    #[cfg(feature = "p2mr-pqsig")]
    let mut pq = match pq_leaf {
        PqLeaf::Disabled => None,
        PqLeaf::Enabled(verifiers, checks) => Some(PqBatch::new(verifiers, checks)),
    };
    #[cfg(not(feature = "p2mr-pqsig"))]
    let mut pq: Option<PqBatch<'a>> = None;
    let max_element_size = pq_leaf.max_element_size();
    if (sigversion == SigVersion::Base || sigversion == SigVersion::WitnessV0)
        && script.len() > MAX_SCRIPT_SIZE
    {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::ScriptSize,
        });
    }

    let require_minimal = flags.contains(VerifyFlags::MINIMALDATA);
    let mut conditions = ConditionStack::new();
    let mut altstack = Stack::new();
    let mut op_count: usize = 0;
    let mut code_separator = CodeSeparator {
        opcode_pos: CODESEPARATOR_POSITION,
        byte_offset: None,
    };
    let mut opcode_pos: u32 = 0;
    let mut instruction_start: usize = 0;
    let mut iter = instructions(script);

    let result = std::iter::from_fn(|| {
        let parsed = iter.next()?;
        Some((parsed, script.len() - iter.remaining.len()))
    })
    .try_for_each(|(parsed, next_start)| {
        let instruction = match parsed {
            Ok(instruction) => instruction,
            Err(_) => {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::BadOpcode,
                });
            }
        };
        match instruction {
            Instruction::PushBytes(data) => {
                let opcode_byte = *script.get(instruction_start).ok_or(ScriptError::Invalid {
                    code: ScriptErrCode::BadOpcode,
                })?;
                handle_push_bytes(
                    data,
                    opcode_byte,
                    conditions.all_true(),
                    flags,
                    stack,
                    max_element_size,
                )?;
            }
            Instruction::Op(opcode_byte) => {
                check_opcode_rules(opcode_byte, sigversion, flags, &mut op_count)?;

                let f_exec = conditions.all_true();
                if f_exec
                    && pq.is_some()
                    && copies_or_hashes_large_element(opcode_byte, stack, require_minimal)
                {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::PqLargeElement,
                    });
                }
                if f_exec || (OP_IF..=OP_ENDIF).contains(&opcode_byte) {
                    dispatch(
                        opcode_byte,
                        f_exec,
                        stack,
                        &mut altstack,
                        &mut conditions,
                        &mut op_count,
                        require_minimal,
                        flags,
                        checker,
                        sigversion,
                        validation_weight_left,
                        opcode_pos,
                        &mut code_separator,
                        instruction_start,
                        tapleaf_hash,
                        script,
                        pq.as_mut(),
                    )?;
                }
            }
        }

        check_stack_depth(stack, &altstack)?;
        instruction_start = next_start;
        opcode_pos = opcode_pos.saturating_add(1);
        Ok(())
    });
    if let Some(mut batch) = pq {
        batch.verify_pending()?;
    }
    result?;

    if !conditions.is_empty() {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::UnbalancedConditional,
        });
    }
    Ok(())
}

fn handle_push_bytes<'a>(
    data: &'a [u8],
    opcode_byte: u8,
    conditions_true: bool,
    flags: VerifyFlags,
    stack: &mut Stack<'a>,
    max_element_size: usize,
) -> Result<(), ScriptError> {
    if data.len() > max_element_size {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::PushSize,
        });
    }
    if conditions_true {
        if flags.contains(VerifyFlags::MINIMALDATA) && !minimal_push(data, opcode_byte) {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::MinimalData,
            });
        }
        stack.push(ScriptItem::Borrowed(data));
    }
    Ok(())
}

fn check_opcode_rules(
    opcode_byte: u8,
    sigversion: SigVersion,
    flags: VerifyFlags,
    op_count: &mut usize,
) -> Result<(), ScriptError> {
    if (sigversion == SigVersion::Base || sigversion == SigVersion::WitnessV0)
        && opcode_byte > opcode::OP_PUSHNUM_16
    {
        *op_count += 1;
        if *op_count > MAX_OPS_PER_SCRIPT {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::OpCount,
            });
        }
    }
    if is_disabled(opcode_byte) {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::DisabledOpcode,
        });
    }
    if opcode_byte == OP_CODESEPARATOR
        && sigversion == SigVersion::Base
        && flags.contains(VerifyFlags::CONST_SCRIPTCODE)
    {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::OpCodeSeparator,
        });
    }
    Ok(())
}

fn push_bytes(stack: &mut Stack<'_>, data: &[u8]) {
    stack.push(ScriptItem::Bytes(SmallVec::from_slice(data)));
}

fn check_stack_depth(stack: &Stack<'_>, altstack: &Stack<'_>) -> Result<(), ScriptError> {
    if stack.len() + altstack.len() > MAX_STACK_SIZE {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::StackSize,
        });
    }
    Ok(())
}

const fn is_disabled(op: u8) -> bool {
    matches!(
        op,
        0x7e | 0x7f
            | 0x80
            | 0x81
            | 0x83
            | 0x84
            | 0x85
            | 0x86
            | 0x8d
            | 0x8e
            | 0x95
            | 0x96
            | 0x97
            | 0x98
            | 0x99
    )
}

#[must_use]
pub const fn is_op_success(op: u8) -> bool {
    op == 80
        || op == 98
        || (op >= 126 && op <= 129)
        || (op >= 131 && op <= 134)
        || (op >= 137 && op <= 138)
        || (op >= 141 && op <= 142)
        || (op >= 149 && op <= 153)
        || (op >= 187 && op <= 254)
}

fn dispatch<'a>(
    op: u8,
    f_exec: bool,
    stack: &mut Stack<'a>,
    altstack: &mut Stack<'a>,
    conditions: &mut ConditionStack,
    op_count: &mut usize,
    require_minimal: bool,
    flags: VerifyFlags,
    checker: &TxSignatureChecker<'_>,
    sigversion: SigVersion,
    validation_weight_left: &mut Option<i64>,
    opcode_pos: u32,
    code_separator: &mut CodeSeparator,
    instruction_start: usize,
    tapleaf_hash: Option<&Hash256>,
    script: &[u8],
    pq: Option<&mut PqBatch<'a>>,
) -> Result<(), ScriptError> {
    if op == OP_1NEGATE {
        push_bytes(stack, &script_num_serialize(-1));
        return Ok(());
    }
    if let Some(batch) = pq {
        if let Some((scheme, check)) = PqScheme::decode(op) {
            return eval_pq_check(
                batch,
                scheme,
                check,
                stack,
                require_minimal,
                checker,
                validation_weight_left,
                code_separator.opcode_pos,
                tapleaf_hash,
            );
        }
        batch.verify_pending()?;
    }
    if let Some(value) = crate::script::opcode::decode_pushnum(op) {
        push_bytes(stack, &script_num_serialize(i64::from(value)));
        return Ok(());
    }

    match op {
        OP_NOP => {}
        OP_CHECKLOCKTIMEVERIFY => {
            if flags.contains(VerifyFlags::CHECKLOCKTIMEVERIFY) {
                let top = stack.peek().map_err(|_| invalid_stack())?;
                let locktime = script_num(&item_bytes(top), require_minimal, 5)?;
                if locktime < 0 {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::NegativeLocktime,
                    });
                }
                if !checker.check_locktime(locktime) {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::UnsatisfiedLocktime,
                    });
                }
            }
        }
        OP_CHECKSEQUENCEVERIFY => {
            if flags.contains(VerifyFlags::CHECKSEQUENCEVERIFY) {
                let top = stack.peek().map_err(|_| invalid_stack())?;
                let sequence = script_num(&item_bytes(top), require_minimal, 5)?;
                if sequence < 0 {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::NegativeLocktime,
                    });
                }
                if sequence & (1 << 31) == 0 && !checker.check_sequence(sequence) {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::UnsatisfiedLocktime,
                    });
                }
            }
        }
        OP_NOP1 | OP_NOP4..=OP_NOP10 => {
            if flags.contains(VerifyFlags::DISCOURAGE_UPGRADABLE_NOPS) {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::DiscourageUpgradableNops,
                });
            }
        }
        OP_IF | OP_NOTIF => {
            let value = if f_exec {
                let top = stack.pop().map_err(|_| invalid_stack())?;
                let bytes = item_bytes(&top);
                if sigversion == SigVersion::Tapscript {
                    if bytes.len() > 1 || (bytes.len() == 1 && bytes[0] != 1) {
                        return Err(ScriptError::Invalid {
                            code: ScriptErrCode::TapscriptMinimalIf,
                        });
                    }
                }
                if sigversion == SigVersion::WitnessV0
                    && flags.contains(VerifyFlags::MINIMALIF)
                    && (bytes.len() > 1 || (bytes.len() == 1 && bytes[0] != 1))
                {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::MinimalIf,
                    });
                }
                let parsed = cast_to_bool(&bytes);
                if op == OP_NOTIF { !parsed } else { parsed }
            } else {
                false
            };
            conditions.push(value);
        }
        OP_ELSE => {
            if conditions.is_empty() {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::UnbalancedConditional,
                });
            }
            conditions.toggle_top();
        }
        OP_ENDIF => {
            if conditions.is_empty() {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::UnbalancedConditional,
                });
            }
            conditions.pop();
        }
        OP_VERIFY => {
            let top = stack.pop().map_err(|_| invalid_stack())?;
            if !cast_to_bool(&item_bytes(&top)) {
                stack.push(top);
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::Verify,
                });
            }
        }
        OP_RETURN => {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::OpReturn,
            });
        }
        OP_TOALTSTACK => {
            let top = stack.pop().map_err(|_| invalid_stack())?;
            altstack.push(top);
        }
        OP_FROMALTSTACK => {
            let top = altstack.pop().map_err(|_| ScriptError::Invalid {
                code: ScriptErrCode::InvalidAltstackOperation,
            })?;
            stack.push(top);
        }
        OP_2DROP => {
            stack.pop().map_err(|_| invalid_stack())?;
            stack.pop().map_err(|_| invalid_stack())?;
        }
        OP_2DUP => {
            let second = stack.peek_at(1).map_err(|_| invalid_stack())?.clone();
            let first = stack.peek().map_err(|_| invalid_stack())?.clone();
            stack.push(second);
            stack.push(first);
        }
        OP_3DUP => {
            let third = stack.peek_at(2).map_err(|_| invalid_stack())?.clone();
            let second = stack.peek_at(1).map_err(|_| invalid_stack())?.clone();
            let first = stack.peek().map_err(|_| invalid_stack())?.clone();
            stack.push(third);
            stack.push(second);
            stack.push(first);
        }
        OP_2OVER => {
            let pair_first = stack.peek_at(3).map_err(|_| invalid_stack())?.clone();
            let pair_second = stack.peek_at(2).map_err(|_| invalid_stack())?.clone();
            stack.push(pair_first);
            stack.push(pair_second);
        }
        OP_2ROT => {
            let mut top_six = stack.drain(6).map_err(|_| invalid_stack())?.into_iter();
            let x1 = top_six
                .next()
                .unwrap_or_else(|| unreachable!("drain(6) yields six items"));
            let x2 = top_six
                .next()
                .unwrap_or_else(|| unreachable!("drain(6) yields six items"));
            for item in top_six {
                stack.push(item);
            }
            stack.push(x1);
            stack.push(x2);
        }
        OP_2SWAP => {
            stack.swap_at(3, 1).map_err(|_| invalid_stack())?;
            stack.swap_at(2, 0).map_err(|_| invalid_stack())?;
        }
        OP_IFDUP => {
            let top = stack.peek().map_err(|_| invalid_stack())?;
            if cast_to_bool(&item_bytes(top)) {
                let copy = top.clone();
                stack.push(copy);
            }
        }
        OP_DEPTH => {
            let depth = script_num_serialize(i64::try_from(stack.len()).map_err(|_| {
                ScriptError::Invalid {
                    code: ScriptErrCode::StackSize,
                }
            })?);
            push_bytes(stack, &depth);
        }
        OP_DROP => {
            stack.pop().map_err(|_| invalid_stack())?;
        }
        OP_DUP => {
            let top = stack.peek().map_err(|_| invalid_stack())?.clone();
            stack.push(top);
        }
        OP_NIP => {
            let top = stack.pop().map_err(|_| invalid_stack())?;
            stack.remove_at(0).map_err(|_| invalid_stack())?;
            stack.push(top);
        }
        OP_OVER => {
            let second = stack.peek_at(1).map_err(|_| invalid_stack())?.clone();
            stack.push(second);
        }
        OP_PICK | OP_ROLL => {
            if stack.len() < 2 {
                return Err(invalid_stack());
            }
            let n_item = stack.pop().map_err(|_| invalid_stack())?;
            let n = script_num(&item_bytes(&n_item), require_minimal, 4)?;
            let depth = if n < 0 {
                return Err(invalid_stack());
            } else {
                usize::try_from(n).map_err(|_| invalid_stack())?
            };
            if depth >= stack.len() {
                return Err(invalid_stack());
            }
            if op == OP_PICK {
                let item = stack.peek_at(depth).map_err(|_| invalid_stack())?.clone();
                stack.push(item);
            } else {
                stack.roll(depth).map_err(|_| invalid_stack())?;
            }
        }
        OP_ROT => {
            let x1 = stack.remove_at(2).map_err(|_| invalid_stack())?;
            stack.push(x1);
        }
        OP_SWAP => {
            stack.swap_at(0, 1).map_err(|_| invalid_stack())?;
        }
        OP_TUCK => {
            let top = stack.peek().map_err(|_| invalid_stack())?.clone();
            stack.insert_at(2, top).map_err(|_| invalid_stack())?;
        }
        OP_SIZE => {
            let top = stack.peek().map_err(|_| invalid_stack())?;
            let size =
                script_num_serialize(i64::try_from(item_bytes(top).len()).map_err(|_| {
                    ScriptError::Invalid {
                        code: ScriptErrCode::PushSize,
                    }
                })?);
            push_bytes(stack, &size);
        }
        OP_EQUAL | OP_EQUALVERIFY => {
            let second = stack.pop().map_err(|_| invalid_stack())?;
            let first = stack.pop().map_err(|_| invalid_stack())?;
            let equal = item_bytes(&first) == item_bytes(&second);
            push_bytes(stack, if equal { &[1] } else { &[] });
            if op == OP_EQUALVERIFY {
                if equal {
                    stack.pop().map_err(|_| invalid_stack())?;
                } else {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::EqualVerify,
                    });
                }
            }
        }
        OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
            let top = stack.pop().map_err(|_| invalid_stack())?;
            let value = script_num(&item_bytes(&top), require_minimal, 4)?;
            let result = match op {
                OP_1ADD => value.checked_add(1),
                OP_1SUB => value.checked_sub(1),
                OP_NEGATE => value.checked_neg(),
                OP_ABS => Some(value.abs()),
                OP_NOT => Some(i64::from(value == 0)),
                _ => Some(i64::from(value != 0)),
            }
            .ok_or(ScriptError::Invalid {
                code: ScriptErrCode::ScriptNum,
            })?;
            push_bytes(stack, &script_num_serialize(result));
        }
        OP_ADD
        | OP_SUB
        | OP_BOOLAND
        | OP_BOOLOR
        | OP_NUMEQUAL
        | OP_NUMEQUALVERIFY
        | OP_NUMNOTEQUAL
        | OP_LESSTHAN
        | OP_GREATERTHAN
        | OP_LESSTHANOREQUAL
        | OP_GREATERTHANOREQUAL
        | OP_MIN
        | OP_MAX => {
            let second = stack.pop().map_err(|_| invalid_stack())?;
            let first = stack.pop().map_err(|_| invalid_stack())?;
            let b1 = script_num(&item_bytes(&first), require_minimal, 4)?;
            let b2 = script_num(&item_bytes(&second), require_minimal, 4)?;
            let result = match op {
                OP_ADD => b1.checked_add(b2),
                OP_SUB => b1.checked_sub(b2),
                OP_BOOLAND => Some(i64::from(b1 != 0 && b2 != 0)),
                OP_BOOLOR => Some(i64::from(b1 != 0 || b2 != 0)),
                OP_NUMEQUAL | OP_NUMEQUALVERIFY => Some(i64::from(b1 == b2)),
                OP_NUMNOTEQUAL => Some(i64::from(b1 != b2)),
                OP_LESSTHAN => Some(i64::from(b1 < b2)),
                OP_GREATERTHAN => Some(i64::from(b1 > b2)),
                OP_LESSTHANOREQUAL => Some(i64::from(b1 <= b2)),
                OP_GREATERTHANOREQUAL => Some(i64::from(b1 >= b2)),
                OP_MIN => Some(b1.min(b2)),
                _ => Some(b1.max(b2)),
            }
            .ok_or(ScriptError::Invalid {
                code: ScriptErrCode::ScriptNum,
            })?;
            push_bytes(stack, &script_num_serialize(result));
            if op == OP_NUMEQUALVERIFY {
                let top = stack.peek().map_err(|_| invalid_stack())?;
                if cast_to_bool(&item_bytes(top)) {
                    stack.pop().map_err(|_| invalid_stack())?;
                } else {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::NumEqualVerify,
                    });
                }
            }
        }
        OP_WITHIN => {
            let third = stack.pop().map_err(|_| invalid_stack())?;
            let second = stack.pop().map_err(|_| invalid_stack())?;
            let first = stack.pop().map_err(|_| invalid_stack())?;
            let x = script_num(&item_bytes(&first), require_minimal, 4)?;
            let min = script_num(&item_bytes(&second), require_minimal, 4)?;
            let max = script_num(&item_bytes(&third), require_minimal, 4)?;
            let within = min <= x && x < max;
            push_bytes(stack, if within { &[1] } else { &[] });
        }
        OP_RIPEMD160 | OP_SHA1 | OP_SHA256 | OP_HASH160 | OP_HASH256 => {
            let top = stack.pop().map_err(|_| invalid_stack())?;
            let digest = hash_bytes(op, &item_bytes(&top));
            push_bytes(stack, &digest);
        }
        OP_CODESEPARATOR => {
            code_separator.opcode_pos = opcode_pos;
            code_separator.byte_offset = Some(instruction_start + 1);
        }
        OP_CHECKSIG | OP_CHECKSIGVERIFY => {
            let pubkey = stack.pop().map_err(|_| invalid_stack())?;
            let sig = stack.pop().map_err(|_| invalid_stack())?;
            let success = eval_checksig(
                &item_bytes(&sig),
                &item_bytes(&pubkey),
                *code_separator,
                script,
                flags,
                checker,
                sigversion,
                validation_weight_left,
                tapleaf_hash,
            )?;
            push_bytes(stack, if success { &[1] } else { &[] });
            if op == OP_CHECKSIGVERIFY {
                if success {
                    stack.pop().map_err(|_| invalid_stack())?;
                } else {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::CheckSigVerify,
                    });
                }
            }
        }
        OP_CHECKSIGADD => {
            if sigversion == SigVersion::Base || sigversion == SigVersion::WitnessV0 {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::BadOpcode,
                });
            }
            let pubkey = stack.pop().map_err(|_| invalid_stack())?;
            let num = stack.pop().map_err(|_| invalid_stack())?;
            let sig = stack.pop().map_err(|_| invalid_stack())?;
            let value = script_num(&item_bytes(&num), require_minimal, 4)?;
            let success = eval_checksig(
                &item_bytes(&sig),
                &item_bytes(&pubkey),
                *code_separator,
                script,
                flags,
                checker,
                sigversion,
                validation_weight_left,
                tapleaf_hash,
            )?;
            let result = value
                .checked_add(i64::from(success))
                .ok_or(ScriptError::Invalid {
                    code: ScriptErrCode::ScriptNum,
                })?;
            push_bytes(stack, &script_num_serialize(result));
        }
        OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
            if sigversion == SigVersion::Tapscript {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::TapscriptCheckMultiSig,
                });
            }
            check_multisig(
                stack,
                require_minimal,
                flags,
                checker,
                sigversion,
                op_count,
                *code_separator,
                script,
                op == OP_CHECKMULTISIGVERIFY,
            )?;
        }
        _ => {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::BadOpcode,
            });
        }
    }
    Ok(())
}

fn copies_or_hashes_large_element(op: u8, stack: &Stack<'_>, require_minimal: bool) -> bool {
    let large = |depth: usize| {
        stack
            .peek_at(depth)
            .is_ok_and(|item| item_bytes(item).len() > MAX_SCRIPT_ELEMENT_SIZE)
    };
    match op {
        OP_DUP | OP_IFDUP | OP_TUCK | OP_RIPEMD160 | OP_SHA1 | OP_SHA256 | OP_HASH160
        | OP_HASH256 => large(0),
        OP_2DUP => large(0) || large(1),
        OP_3DUP => large(0) || large(1) || large(2),
        OP_OVER => large(1),
        OP_2OVER => large(2) || large(3),
        OP_PICK => stack
            .peek()
            .ok()
            .and_then(|top| script_num(&item_bytes(top), require_minimal, 4).ok())
            .and_then(|depth| usize::try_from(depth).ok())
            .is_some_and(|depth| depth + 1 < stack.len() && large(depth + 1)),
        _ => false,
    }
}

struct PqJob<'a> {
    scheme: PqScheme,
    pubkey: ScriptItem<'a>,
    sig: ScriptItem<'a>,
    sighash: Hash256,
}

impl PqJob<'_> {
    fn verify(&self, verifiers: Verifiers) -> Result<(), ScriptError> {
        if verifiers.verify(
            self.scheme,
            &item_bytes(&self.pubkey),
            self.sighash.as_byte_array(),
            &item_bytes(&self.sig)[..self.scheme.signature_len()],
        ) {
            Ok(())
        } else {
            Err(ScriptError::Invalid {
                code: ScriptErrCode::PqSig,
            })
        }
    }
}

struct PqBatch<'a> {
    verifiers: Verifiers,
    limit: usize,
    pending: Vec<PqJob<'a>>,
}

impl<'a> PqBatch<'a> {
    #[cfg(feature = "p2mr-pqsig")]
    fn new(verifiers: Verifiers, checks: usize) -> Self {
        let limit = if checks >= crate::script::MIN_PARALLEL_PQ_CHECKS
            && rayon::current_num_threads() > 1
        {
            checks.min(16)
        } else {
            1
        };
        Self {
            verifiers,
            limit,
            pending: Vec::new(),
        }
    }

    fn check(&mut self, job: PqJob<'a>) -> Result<(), ScriptError> {
        if self.limit == 1 {
            return job.verify(self.verifiers);
        }
        if self.pending.capacity() == 0 {
            self.pending.reserve_exact(self.limit);
        }
        self.pending.push(job);
        if self.pending.len() == self.limit {
            self.verify_pending()?;
        }
        Ok(())
    }

    fn verify_pending(&mut self) -> Result<(), ScriptError> {
        let verify = |job: &PqJob<'_>| job.verify(self.verifiers);
        let result = if self.pending.len() >= crate::script::MIN_PARALLEL_PQ_CHECKS {
            self.pending.par_iter().try_for_each(verify)
        } else {
            self.pending.iter().try_for_each(verify)
        };
        self.pending.clear();
        result
    }
}

// SCR-07
fn eval_pq_check<'a>(
    batch: &mut PqBatch<'a>,
    scheme: PqScheme,
    check: PqCheck,
    stack: &mut Stack<'a>,
    require_minimal: bool,
    checker: &TxSignatureChecker<'_>,
    validation_weight_left: &mut Option<i64>,
    codesep_pos: u32,
    tapleaf_hash: Option<&Hash256>,
) -> Result<(), ScriptError> {
    let pubkey = stack.pop().map_err(|_| invalid_stack())?;
    let num = if check == PqCheck::Add {
        Some(stack.pop().map_err(|_| invalid_stack())?)
    } else {
        None
    };
    let sig = stack.pop().map_err(|_| invalid_stack())?;
    let value = num
        .map(|num| script_num(&item_bytes(&num), require_minimal, 4))
        .transpose()?;
    let success = !item_bytes(&sig).is_empty();
    if success && let Some(left) = validation_weight_left.as_mut() {
        *left -= scheme.validation_weight();
        if *left < 0 {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::TapscriptValidationWeight,
            });
        }
    }
    if item_bytes(&pubkey).len() != scheme.pubkey_len() {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::PqPubkeySize,
        });
    }
    if success {
        let sighash =
            checker.pq_signature_hash(scheme, &item_bytes(&sig), tapleaf_hash, codesep_pos)?;
        batch.check(PqJob {
            scheme,
            pubkey,
            sig,
            sighash,
        })?;
    }
    match (check, value) {
        (PqCheck::Verify, _) if !success => Err(ScriptError::Invalid {
            code: ScriptErrCode::CheckSigVerify,
        }),
        (PqCheck::Verify, _) => Ok(()),
        (_, Some(value)) => {
            let sum = value
                .checked_add(i64::from(success))
                .ok_or(ScriptError::Invalid {
                    code: ScriptErrCode::ScriptNum,
                })?;
            push_bytes(stack, &script_num_serialize(sum));
            Ok(())
        }
        (_, None) => {
            push_bytes(stack, if success { &[1] } else { &[] });
            Ok(())
        }
    }
}

fn invalid_stack() -> ScriptError {
    ScriptError::Invalid {
        code: ScriptErrCode::InvalidStackOperation,
    }
}

fn hash_bytes(op: u8, data: &[u8]) -> SmallVec<[u8; 32]> {
    match op {
        OP_RIPEMD160 => SmallVec::from_slice(ripemd160::Hash::hash(data).as_byte_array()),
        OP_SHA1 => SmallVec::from_slice(sha1::Hash::hash(data).as_byte_array()),
        OP_SHA256 => SmallVec::from_slice(&sha2::Sha256::digest(data)),
        OP_HASH160 => {
            let sha = sha2::Sha256::digest(data);
            SmallVec::from_slice(ripemd160::Hash::hash(&sha).as_byte_array())
        }
        _ => {
            let once = sha2::Sha256::digest(data);
            SmallVec::from_slice(&sha2::Sha256::digest(once)[..])
        }
    }
}

fn script_code(byte_offset: Option<usize>, script: &[u8]) -> &[u8] {
    match byte_offset {
        None => script,
        Some(start) => script.get(start..).unwrap_or_default(),
    }
}

pub(crate) fn remove_all(haystack: &[u8], needle: &[u8]) -> (Option<Vec<u8>>, usize) {
    if needle.is_empty() {
        return (None, 0);
    }
    let mut cleaned: Option<Vec<u8>> = None;
    let mut removed = 0_usize;
    let mut iter = instructions(haystack);
    let mut start = 0_usize;
    while let Some(item) = iter.next() {
        let end = if item.is_err() {
            haystack.len()
        } else {
            haystack.len() - iter.remaining.len()
        };
        if haystack[start..end] == *needle {
            removed += 1;
            if cleaned.is_none() {
                let mut out = Vec::with_capacity(haystack.len());
                out.extend_from_slice(&haystack[..start]);
                cleaned = Some(out);
            }
        } else if let Some(out) = cleaned.as_mut() {
            out.extend_from_slice(&haystack[start..end]);
        }
        start = end;
    }
    (cleaned, removed)
}

fn eval_checksig(
    sig: &[u8],
    pubkey: &[u8],
    code_separator: CodeSeparator,
    script: &[u8],
    flags: VerifyFlags,
    checker: &TxSignatureChecker<'_>,
    sigversion: SigVersion,
    validation_weight_left: &mut Option<i64>,
    tapleaf_hash: Option<&Hash256>,
) -> Result<bool, ScriptError> {
    match sigversion {
        SigVersion::Base | SigVersion::WitnessV0 => {
            let mut code = Cow::Borrowed(script_code(code_separator.byte_offset, script));
            if sigversion == SigVersion::Base {
                let needle = push_data(sig);
                let (cleaned, found) = remove_all(&code, &needle);
                if let Some(cleaned) = cleaned {
                    code = Cow::Owned(cleaned);
                }
                if found > 0 && flags.contains(VerifyFlags::CONST_SCRIPTCODE) {
                    return Err(ScriptError::Invalid {
                        code: ScriptErrCode::SigFindAndDelete,
                    });
                }
            }
            let success = checker.check_ecdsa_signature(sig, pubkey, &code, sigversion, flags)?;
            if !success && flags.contains(VerifyFlags::NULLFAIL) && !sig.is_empty() {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::SigNullFail,
                });
            }
            Ok(success)
        }
        SigVersion::Tapscript => {
            let mut success = !sig.is_empty();
            if success {
                if let Some(left) = validation_weight_left.as_mut() {
                    *left -= VALIDATION_WEIGHT_PER_SIGOP_PASSED;
                    if *left < 0 {
                        return Err(ScriptError::Invalid {
                            code: ScriptErrCode::TapscriptValidationWeight,
                        });
                    }
                }
            }
            if pubkey.is_empty() {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::TapscriptEmptyPubkey,
                });
            }
            if pubkey.len() == 32 {
                if success {
                    success = checker.check_schnorr_signature(
                        sig,
                        pubkey,
                        tapleaf_hash,
                        code_separator.opcode_pos,
                    )?;
                }
            } else if flags.contains(VerifyFlags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE) {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::DiscourageUpgradablePubkeyType,
                });
            }
            Ok(success)
        }
    }
}

fn check_multisig<'a>(
    stack: &mut Stack<'a>,
    require_minimal: bool,
    flags: VerifyFlags,
    checker: &TxSignatureChecker<'_>,
    sigversion: SigVersion,
    op_count: &mut usize,
    code_separator: CodeSeparator,
    script: &[u8],
    verify_only: bool,
) -> Result<(), ScriptError> {
    if stack.is_empty() {
        return Err(invalid_stack());
    }
    let n_keys = script_num(
        &item_bytes(stack.peek().map_err(|_| invalid_stack())?),
        require_minimal,
        4,
    )?;
    if n_keys < 0 {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::PubkeyCount,
        });
    }
    let keys = usize::try_from(n_keys).map_err(|_| ScriptError::Invalid {
        code: ScriptErrCode::PubkeyCount,
    })?;
    if keys > MAX_PUBKEYS_PER_MULTISIG {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::PubkeyCount,
        });
    }
    *op_count += keys;
    if *op_count > MAX_OPS_PER_SCRIPT {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::OpCount,
        });
    }
    if stack.len() < keys + 2 {
        return Err(invalid_stack());
    }
    let n_sigs = script_num(
        &item_bytes(stack.peek_at(keys + 1).map_err(|_| invalid_stack())?),
        require_minimal,
        4,
    )?;
    if n_sigs < 0 || n_sigs > n_keys {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::SigCount,
        });
    }
    let sigs = usize::try_from(n_sigs).map_err(|_| ScriptError::Invalid {
        code: ScriptErrCode::SigCount,
    })?;
    if stack.len() < keys + sigs + 3 {
        return Err(invalid_stack());
    }

    let mut code = Cow::Borrowed(script_code(code_separator.byte_offset, script));
    if sigversion == SigVersion::Base {
        for index in 0..sigs {
            let sig_item = stack
                .peek_at(keys + 2 + index)
                .map_err(|_| invalid_stack())?;
            let needle = push_data(&item_bytes(sig_item));
            let (cleaned, found) = remove_all(&code, &needle);
            if let Some(cleaned) = cleaned {
                code = Cow::Owned(cleaned);
            }
            if found > 0 && flags.contains(VerifyFlags::CONST_SCRIPTCODE) {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::SigFindAndDelete,
                });
            }
        }
    }

    let mut success = true;
    let mut keys_left = keys;
    let mut sigs_left = sigs;
    let mut key_depth = 1;
    let mut sig_depth = keys + 2;
    while success && sigs_left > 0 {
        let sig_item = stack.peek_at(sig_depth).map_err(|_| invalid_stack())?;
        let key_item = stack.peek_at(key_depth).map_err(|_| invalid_stack())?;
        let sig = item_bytes(sig_item);
        let pubkey = item_bytes(key_item);
        let ok = checker.check_ecdsa_signature(&sig, &pubkey, &code, sigversion, flags)?;
        if ok {
            sig_depth += 1;
            sigs_left -= 1;
        }
        key_depth += 1;
        keys_left -= 1;
        if sigs_left > keys_left {
            success = false;
        }
    }

    let mut args = keys + sigs + 2;
    while args > 0 {
        if !success && flags.contains(VerifyFlags::NULLFAIL) && args <= sigs {
            let top = stack.peek().map_err(|_| invalid_stack())?;
            if !item_bytes(top).is_empty() {
                return Err(ScriptError::Invalid {
                    code: ScriptErrCode::SigNullFail,
                });
            }
        }
        stack.pop().map_err(|_| invalid_stack())?;
        args -= 1;
    }

    if stack.is_empty() {
        return Err(invalid_stack());
    }
    if flags.contains(VerifyFlags::NULLDUMMY)
        && !item_bytes(stack.peek().map_err(|_| invalid_stack())?).is_empty()
    {
        return Err(ScriptError::Invalid {
            code: ScriptErrCode::SigNullDummy,
        });
    }
    stack.pop().map_err(|_| invalid_stack())?;

    push_bytes(stack, if success { &[1] } else { &[] });
    if verify_only {
        if success {
            stack.pop().map_err(|_| invalid_stack())?;
        } else {
            return Err(ScriptError::Invalid {
                code: ScriptErrCode::CheckMultisigVerify,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod consensus_tests {
    #![expect(
        clippy::expect_used,
        reason = "independent-oracle fixture construction"
    )]

    use crate::primitives::{Amount, Script, Tx, TxOut, deserialize};
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{LeafVersion, TaprootBuilder};
    use bitcoin::{
        Amount as BitcoinAmount, OutPoint as BitcoinOutPoint, ScriptBuf,
        Sequence as BitcoinSequence, Transaction, TxIn as BitcoinTxIn, TxOut as BitcoinTxOut,
        Witness as BitcoinWitness, absolute, transaction,
    };

    use crate::script::eval::{SigVersion, TxSignatureChecker};
    use crate::script::stack::Stack;
    use crate::script::{
        Interpreter, PreparedTransaction, ScriptErrCode, ScriptError, VerifyFlags,
    };

    fn template() -> Transaction {
        Transaction {
            version: transaction::Version(2),
            lock_time: absolute::LockTime::ZERO,
            input: vec![BitcoinTxIn {
                previous_output: BitcoinOutPoint::new(bitcoin::Txid::from_byte_array([17; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: BitcoinSequence::MAX,
                witness: BitcoinWitness::new(),
            }],
            output: vec![BitcoinTxOut {
                value: BitcoinAmount::from_sat(90_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [42; 20],
                )),
            }],
        }
    }

    fn fixture_key() -> (Secp256k1<bitcoin::secp256k1::All>, Keypair) {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[37; 32]).expect("fixed fixture key");
        let key = Keypair::from_secret_key(&secp, &secret);
        (secp, key)
    }

    fn native_spend(tx: &Transaction, prevout: &BitcoinTxOut) -> (Tx, TxOut) {
        let native: Tx = deserialize(&bitcoin::consensus::serialize(tx)).expect("native decode");
        let native_prevout = TxOut {
            value: Amount::from_sat(prevout.value.to_sat()),
            script_pubkey: Script::from_bytes(prevout.script_pubkey.to_bytes()),
        };
        (native, native_prevout)
    }

    // SCR-02
    #[test]
    fn push_and_dup_borrow_the_script_payload_across_altstack_moves() {
        use crate::script::opcode::{OP_DUP, OP_FROMALTSTACK, OP_TOALTSTACK};

        let tx = Tx::default();
        let cache = crate::primitives::SighashCache::new(&tx);
        let checker = TxSignatureChecker::new(&tx, 0, Amount::ZERO, &[], &cache, None);
        for size in [32, 33, 73, 76, 520] {
            let mut script = super::push_data(&vec![0x42; size]);
            let payload = (script.len() - size)..script.len();
            script.extend_from_slice(&[OP_DUP, OP_TOALTSTACK, OP_FROMALTSTACK]);
            let mut stack = Stack::new();
            super::eval_script(
                &mut stack,
                &script,
                VerifyFlags::STANDARD,
                &checker,
                SigVersion::Base,
                &mut None,
                None,
                super::PqLeaf::Disabled,
            )
            .expect("valid minimal push and stack operations");

            assert_eq!(stack.len(), 2);
            for depth in 0..2 {
                let item = stack.peek_at(depth).expect("original and duplicate");
                let bytes = super::item_bytes(item);
                assert!(std::ptr::eq(bytes.as_ref(), &script[payload.clone()]));
            }
        }
    }

    #[test]
    fn nested_witness_checks_stack_size_before_truth() {
        for (script, expected) in [
            (vec![0x01, 0x11], Ok(true)),
            (
                vec![0x01, 0x80],
                Err(ScriptError::Invalid {
                    code: ScriptErrCode::EvalFalse,
                }),
            ),
            (
                vec![0x51, 0x01, 0x80],
                Err(ScriptError::Invalid {
                    code: ScriptErrCode::CleanStack,
                }),
            ),
        ] {
            let leaf = ScriptBuf::from_bytes(script);
            let redeem = leaf.to_p2wsh();
            let prevout = BitcoinTxOut {
                value: BitcoinAmount::from_sat(100_000),
                script_pubkey: redeem.to_p2sh(),
            };
            let mut tx = template();
            tx.input[0].script_sig = ScriptBuf::from_bytes(super::push_data(redeem.as_bytes()));
            tx.input[0].witness.push(leaf.as_bytes());
            let (native, native_prevout) = native_spend(&tx, &prevout);
            let rows = [(native.inputs[0].previous_output, native_prevout)];
            let prepared = PreparedTransaction::new(&native, &rows).expect("ordered prevout");
            assert_eq!(
                prepared.verify_input(0, VerifyFlags::STANDARD, None),
                expected
            );
        }
    }

    #[test]
    fn witness_script_push_past_combined_stack_limit_is_rejected() {
        let mut leaf_bytes = Vec::with_capacity(2_001);
        for _ in 0..1_000 {
            leaf_bytes.push(0x51);
            leaf_bytes.push(0x6b);
        }
        leaf_bytes.extend_from_slice(&[0x01, 0x01]);
        let leaf = ScriptBuf::from_bytes(leaf_bytes);

        let (secp, key) = fixture_key();
        let tree = TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .expect("one public leaf")
            .finalize(&secp, key.x_only_public_key().0)
            .expect("complete tree");
        let prevout = BitcoinTxOut {
            value: BitcoinAmount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
        };
        let mut tx = template();
        let control = tree
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .expect("known leaf")
            .serialize();
        tx.input[0].witness = BitcoinWitness::from_slice(&[leaf.to_bytes(), control]);
        let (native, native_prevout) = native_spend(&tx, &prevout);

        let result = Interpreter.execute_with_prevouts(
            &native_prevout.script_pubkey,
            &[],
            &native.inputs[0].witness,
            VerifyFlags::MANDATORY,
            std::slice::from_ref(&native_prevout),
            &native,
            0,
        );

        assert_eq!(
            result,
            Err(ScriptError::Invalid {
                code: ScriptErrCode::StackSize
            }),
            "Bitcoin Core checks stack.size() + altstack.size() > MAX_STACK_SIZE (1000) after every \
         instruction, including a data push; the final one-byte push leaves 1 main-stack item and \
         1000 altstack items, so the script must fail with STACK_SIZE instead of accepting the \
         spend"
        );
    }

    #[test]
    fn tapscript_codeseparator_sighash_hashes_the_opcode_index() {
        let (secp, key) = fixture_key();
        let internal_key = key.x_only_public_key().0;
        let mut leaf_bytes = vec![0xab, 0x20];
        leaf_bytes.extend_from_slice(&internal_key.serialize());
        leaf_bytes.push(0xac);
        let leaf = ScriptBuf::from_bytes(leaf_bytes);
        let tree = TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .expect("one public leaf")
            .finalize(&secp, internal_key)
            .expect("complete tree");

        let prevout = BitcoinTxOut {
            value: BitcoinAmount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
        };
        let mut tx = template();
        let leaf_hash = bitcoin::taproot::TapLeafHash::from_script(&leaf, LeafVersion::TapScript);
        let sighash = SighashCache::new(&tx)
            .taproot_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&prevout)),
                None,
                Some((leaf_hash, 0)),
                TapSighashType::Default,
            )
            .expect("independent BIP342 digest");
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &key);
        let control = tree
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .expect("known leaf")
            .serialize();
        tx.input[0].witness =
            BitcoinWitness::from_slice(&[signature.serialize().to_vec(), leaf.to_bytes(), control]);

        let (native, native_prevout) = native_spend(&tx, &prevout);
        let rows = vec![(native.inputs[0].previous_output, native_prevout)];
        let result = PreparedTransaction::new(&native, &rows)
            .expect("ordered complete prevouts")
            .verify_input(0, VerifyFlags::MANDATORY, None);

        assert_eq!(
            result,
            Ok(true),
            "BIP342 commits to codesep_pos, the opcode index of the last executed OP_CODESEPARATOR \
         (0 here); the interpreter instead committed to the byte offset after the separator (1), \
         so a spend signed from the independent BIP342 digest was rejected"
        );
    }

    #[test]
    fn eval_script_never_panics_on_truncated_push_or_boundary_offsets() {
        let cases = [
            vec![0x01],
            vec![0x4c],
            vec![0x4c, 0x05],
            vec![0x4d],
            vec![0x4e],
            vec![0x80],
            vec![0x00, 0x80],
        ];
        for case in cases {
            let mut stack = Stack::new();
            let tx = Tx::default();
            let cache = crate::primitives::SighashCache::new(&tx);
            let checker = TxSignatureChecker::new(&tx, 0, Amount::ZERO, &[], &cache, None);
            let mut weight = None;
            let result = crate::script::eval::eval_script(
                &mut stack,
                &case,
                VerifyFlags::MANDATORY,
                &checker,
                SigVersion::Base,
                &mut weight,
                None,
                crate::script::pq::PqLeaf::Disabled,
            );
            assert!(
                result.is_err(),
                "malformed script must fail with typed error, not panic"
            );
        }
    }

    // BUD-04, SCR-07
    #[cfg(feature = "p2mr-pqsig")]
    #[test]
    fn pq_batches_queue_the_first_check_and_flush_at_the_bound() {
        use super::{PqBatch, PqJob, PqScheme, ScriptItem, Verifiers};

        let forged = || PqJob {
            scheme: PqScheme::Falcon512,
            pubkey: ScriptItem::Borrowed(&[0; 897]),
            sig: ScriptItem::Borrowed(&[0; 666]),
            sighash: crate::primitives::Hash256::default(),
        };
        let verifiers = Verifiers::built().expect("PQ verifiers enabled");
        for workers in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .expect("bounded test pool");
            pool.install(|| {
                for (checks, bound) in [(3, 1), (4, 4), (5, 5), (16, 16), (17, 16)] {
                    let mut batch = PqBatch::new(verifiers, checks);
                    let flush_at = if workers == 1 { 1 } else { bound };
                    for _ in 1..flush_at {
                        assert_eq!(batch.check(forged()), Ok(()));
                    }
                    assert_eq!(
                        batch.check(forged()),
                        Err(ScriptError::Invalid {
                            code: ScriptErrCode::PqSig,
                        })
                    );
                    assert_eq!(batch.verify_pending(), Ok(()));
                }
            });
        }
    }

    // SCR-07, POL-07
    #[cfg(feature = "p2mr-pqsig")]
    #[test]
    fn p2mr_pq_signature_opcode_count_is_a_static_upper_bound() {
        use crate::script::opcode::{OP_0, OP_ENDIF, OP_IF, OP_PUSHNUM_1};
        use crate::script::p2mr_pq_signature_opcodes;
        const P2MR: VerifyFlags = VerifyFlags::MANDATORY.union(VerifyFlags::P2MR);
        const PROFILE: VerifyFlags = P2MR.union(VerifyFlags::P2MR_PQSIG);
        let draft_opcodes = [0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8];
        for op in draft_opcodes {
            assert_eq!(p2mr_pq_signature_opcodes(&[op], PROFILE), 1, "{op:#04x}");
            assert_eq!(p2mr_pq_signature_opcodes(&[op], P2MR), 0, "{op:#04x}");
        }
        assert_eq!(p2mr_pq_signature_opcodes(&draft_opcodes, PROFILE), 9);
        for (label, script, expected) in [
            ("signature opcode byte inside a push", &[0x01, 0xd0][..], 0),
            (
                "one opcode after a push of its byte",
                &[0x01, 0xd0, 0xd1],
                1,
            ),
            (
                "signature opcode in a branch that does not run",
                &[OP_0, OP_IF, 0xd0, OP_ENDIF, OP_PUSHNUM_1],
                1,
            ),
            ("OP_SUCCESS in the leaf", &[0xd0, 0x50], 0),
            ("truncated push", &[0xd0, 0x02, 0xd1], 0),
        ] {
            assert_eq!(
                p2mr_pq_signature_opcodes(script, PROFILE),
                expected,
                "{label}"
            );
        }
    }
}

#[cfg(test)]
mod remove_all_tests {
    use super::{OP_CODESEPARATOR, remove_all};
    use crate::script::{instructions, push_data};
    use proptest::prelude::*;

    fn remove_all_reference(haystack: &[u8], needle: &[u8]) -> (Vec<u8>, usize) {
        if needle.is_empty() {
            return (haystack.to_vec(), 0);
        }
        let mut cleaned = Vec::with_capacity(haystack.len());
        let mut removed = 0_usize;
        let mut iter = instructions(haystack);
        let mut start = 0_usize;
        while let Some(item) = iter.next() {
            let end = if item.is_err() {
                haystack.len()
            } else {
                haystack.len() - iter.remaining.len()
            };
            if haystack[start..end] == *needle {
                removed += 1;
            } else {
                cleaned.extend_from_slice(&haystack[start..end]);
            }
            start = end;
        }
        (cleaned, removed)
    }

    proptest! {
        #[test]
        fn remove_all_matches_reference_on_random_scripts(
            parts in prop::collection::vec(
                (any::<bool>(), prop::collection::vec(any::<u8>(), 0..40)),
                0..12,
            ),
            pick in any::<prop::sample::Index>(),
            use_codesep in any::<bool>(),
        ) {
            let mut script = Vec::new();
            for (is_push, bytes) in &parts {
                if *is_push {
                    script.extend(push_data(bytes));
                } else {
                    script.extend(bytes);
                }
            }
            let needle = if use_codesep {
                vec![OP_CODESEPARATOR]
            } else if parts.is_empty() {
                vec![]
            } else {
                push_data(&parts[pick.index(parts.len())].1)
            };
            let (expected, expected_removed) = remove_all_reference(&script, &needle);
            let (cleaned, removed) = remove_all(&script, &needle);
            prop_assert_eq!(removed, expected_removed);
            prop_assert_eq!(
                cleaned.as_deref().unwrap_or(&script),
                expected.as_slice()
            );
            prop_assert_eq!(cleaned.is_some(), removed > 0);
        }
    }
}
