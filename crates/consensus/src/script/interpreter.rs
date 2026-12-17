use std::borrow::Cow;
use std::fmt;

use crate::primitives::{
    Hash256, OutPoint, Script, SighashCache, TransactionView, Tx, TxOut, TxView, Witness,
    varint::encoded_len,
};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::script::checker::{SigVersion, TxSignatureChecker};
use crate::script::eval::{self, MAX_SCRIPT_ELEMENT_SIZE, TapscriptLeaf};
use crate::script::pq::PqLeaf;
use crate::script::signature_cache::SignatureCache;
use crate::script::stack::{ScriptItem, Stack};
use crate::script::taproot;
use crate::script::{is_push_only, witness_program};

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyFlags(u32);

impl VerifyFlags {
    pub const NONE: Self = Self(0);
    pub const P2SH: Self = Self(1 << 0);
    pub const STRICTENC: Self = Self(1 << 1);
    pub const DERSIG: Self = Self(1 << 2);
    pub const LOW_S: Self = Self(1 << 3);
    pub const NULLDUMMY: Self = Self(1 << 4);
    pub const SIGPUSHONLY: Self = Self(1 << 5);
    pub const MINIMALDATA: Self = Self(1 << 6);
    pub const DISCOURAGE_UPGRADABLE_NOPS: Self = Self(1 << 7);
    pub const CLEANSTACK: Self = Self(1 << 8);
    pub const CHECKLOCKTIMEVERIFY: Self = Self(1 << 9);
    pub const CHECKSEQUENCEVERIFY: Self = Self(1 << 10);
    pub const WITNESS: Self = Self(1 << 11);
    pub const DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM: Self = Self(1 << 12);
    pub const MINIMALIF: Self = Self(1 << 13);
    pub const NULLFAIL: Self = Self(1 << 14);
    pub const WITNESS_PUBKEYTYPE: Self = Self(1 << 15);
    pub const CONST_SCRIPTCODE: Self = Self(1 << 16);
    pub const TAPROOT: Self = Self(1 << 17);
    pub const DISCOURAGE_UPGRADABLE_TAPROOT_VERSION: Self = Self(1 << 18);
    pub const DISCOURAGE_OP_SUCCESS: Self = Self(1 << 19);
    pub const DISCOURAGE_UPGRADABLE_PUBKEYTYPE: Self = Self(1 << 20);
    pub const P2MR: Self = Self(1 << 21);
    pub const P2MR_PQSIG: Self = Self(1 << 22);
    pub const MANDATORY: Self = Self(
        Self::P2SH.0
            | Self::DERSIG.0
            | Self::NULLDUMMY.0
            | Self::CHECKLOCKTIMEVERIFY.0
            | Self::CHECKSEQUENCEVERIFY.0
            | Self::WITNESS.0
            | Self::TAPROOT.0,
    );
    pub const STANDARD: Self = Self(
        Self::MANDATORY.0
            | Self::STRICTENC.0
            | Self::LOW_S.0
            | Self::MINIMALDATA.0
            | Self::DISCOURAGE_UPGRADABLE_NOPS.0
            | Self::CLEANSTACK.0
            | Self::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM.0
            | Self::MINIMALIF.0
            | Self::NULLFAIL.0
            | Self::WITNESS_PUBKEYTYPE.0
            | Self::CONST_SCRIPTCODE.0
            | Self::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION.0
            | Self::DISCOURAGE_OP_SUCCESS.0
            | Self::DISCOURAGE_UPGRADABLE_PUBKEYTYPE.0,
    );

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn kernel_bits(self) -> u32 {
        self.0 & Self::MANDATORY.0
    }

    #[must_use]
    pub const fn filled(self) -> Self {
        let mut bits = self.0;
        if bits & Self::CLEANSTACK.0 != 0 {
            bits |= Self::WITNESS.0;
        }
        if bits & Self::WITNESS.0 != 0 {
            bits |= Self::P2SH.0;
        }
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn from_core_names(names: &str) -> Result<Self, ScriptError> {
        let mut flags = Self::NONE;
        for name in names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            flags = flags.union(match name {
                "NONE" => Self::NONE,
                "P2SH" => Self::P2SH,
                "STRICTENC" => Self::STRICTENC,
                "DERSIG" => Self::DERSIG,
                "LOW_S" => Self::LOW_S,
                "NULLDUMMY" => Self::NULLDUMMY,
                "SIGPUSHONLY" => Self::SIGPUSHONLY,
                "MINIMALDATA" => Self::MINIMALDATA,
                "DISCOURAGE_UPGRADABLE_NOPS" => Self::DISCOURAGE_UPGRADABLE_NOPS,
                "CLEANSTACK" => Self::CLEANSTACK,
                "CHECKLOCKTIMEVERIFY" => Self::CHECKLOCKTIMEVERIFY,
                "CHECKSEQUENCEVERIFY" => Self::CHECKSEQUENCEVERIFY,
                "WITNESS" => Self::WITNESS,
                "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM" => {
                    Self::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
                }
                "MINIMALIF" => Self::MINIMALIF,
                "NULLFAIL" => Self::NULLFAIL,
                "WITNESS_PUBKEYTYPE" => Self::WITNESS_PUBKEYTYPE,
                "CONST_SCRIPTCODE" => Self::CONST_SCRIPTCODE,
                "TAPROOT" => Self::TAPROOT,
                "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION" => {
                    Self::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
                }
                "DISCOURAGE_OP_SUCCESS" => Self::DISCOURAGE_OP_SUCCESS,
                "DISCOURAGE_UPGRADABLE_PUBKEYTYPE" => Self::DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
                unknown => {
                    return Err(ScriptError::UnknownFlag {
                        name: unknown.to_owned(),
                    });
                }
            });
        }
        Ok(flags)
    }
}

macro_rules! script_err_doc_name {
    ($name:literal) => {
        $name
    };
    ($name:literal => $doc:literal) => {
        $doc
    };
}

macro_rules! script_errors {
    ($($variant:ident = $name:literal $(=> $doc:literal)?,)*) => {
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
        pub enum ScriptErrCode {
            $(
                #[doc = concat!("`SCRIPT_ERR_", script_err_doc_name!($name $(=> $doc)?), "`")]
                $variant,
            )*
        }

        impl fmt::Display for ScriptErrCode {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $name,)*
                })
            }
        }
    };
}

script_errors! {
    EvalFalse = "EVAL_FALSE",
    Verify = "VERIFY",
    EqualVerify = "EQUALVERIFY",
    CheckMultisigVerify = "CHECKMULTISIGVERIFY",
    CheckSigVerify = "CHECKSIGVERIFY",
    NumEqualVerify = "NUMEQUALVERIFY",
    ScriptSize = "SCRIPT_SIZE",
    PushSize = "PUSH_SIZE",
    OpCount = "OP_COUNT",
    StackSize = "STACK_SIZE",
    SigCount = "SIG_COUNT",
    PubkeyCount = "PUBKEY_COUNT",
    BadOpcode = "BAD_OPCODE",
    DisabledOpcode = "DISABLED_OPCODE",
    InvalidStackOperation = "INVALID_STACK_OPERATION",
    InvalidAltstackOperation = "INVALID_ALTSTACK_OPERATION",
    OpReturn = "OP_RETURN",
    UnbalancedConditional = "UNBALANCED_CONDITIONAL",
    NegativeLocktime = "NEGATIVE_LOCKTIME",
    UnsatisfiedLocktime = "UNSATISFIED_LOCKTIME",
    SigHashtype = "SIG_HASHTYPE",
    SigDer = "SIG_DER",
    MinimalData = "MINIMALDATA",
    SigPushonly = "SIG_PUSHONLY",
    SigHighS = "SIG_HIGH_S",
    SigNullDummy = "SIG_NULLDUMMY",
    MinimalIf = "MINIMALIF",
    SigNullFail = "NULLFAIL" => "SIG_NULLFAIL",
    DiscourageUpgradableNops = "DISCOURAGE_UPGRADABLE_NOPS",
    DiscourageUpgradableWitnessProgram = "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
    DiscourageUpgradableTaprootVersion = "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
    DiscourageOpSuccess = "DISCOURAGE_OP_SUCCESS",
    DiscourageUpgradablePubkeyType = "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
    PubkeyType = "PUBKEYTYPE",
    CleanStack = "CLEANSTACK",
    WitnessProgramWrongLength = "WITNESS_PROGRAM_WRONG_LENGTH",
    WitnessProgramWitnessEmpty = "WITNESS_PROGRAM_WITNESS_EMPTY",
    WitnessProgramMismatch = "WITNESS_PROGRAM_MISMATCH",
    WitnessMalleated = "WITNESS_MALLEATED",
    WitnessMalleatedP2sh = "WITNESS_MALLEATED_P2SH",
    WitnessUnexpected = "WITNESS_UNEXPECTED",
    WitnessPubkeyType = "WITNESS_PUBKEYTYPE",
    SchnorrSigSize = "SCHNORR_SIG_SIZE",
    SchnorrSigHashtype = "SCHNORR_SIG_HASHTYPE",
    SchnorrSig = "SCHNORR_SIG",
    TaprootWrongControlSize = "TAPROOT_WRONG_CONTROL_SIZE",
    TapscriptValidationWeight = "TAPSCRIPT_VALIDATION_WEIGHT",
    TapscriptCheckMultiSig = "TAPSCRIPT_CHECKMULTISIG",
    TapscriptMinimalIf = "TAPSCRIPT_MINIMALIF",
    TapscriptEmptyPubkey = "TAPSCRIPT_EMPTY_PUBKEY",
    OpCodeSeparator = "OP_CODESEPARATOR",
    SigFindAndDelete = "SIG_FINDANDDELETE",
    ScriptNum = "SCRIPTNUM",
    PqPubkeySize = "PQ_PUBKEY_SIZE",
    PqSigSize = "PQ_SIG_SIZE",
    PqSig = "PQ_SIG",
    PqLargeElement = "PQ_LARGE_ELEMENT",
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScriptError {
    #[error("input index {index} out of range for {inputs} inputs")]
    InputIndexOutOfRange { index: usize, inputs: usize },
    #[error("unknown script verify flag {name}")]
    UnknownFlag { name: String },
    #[error("script verification failed: {0}")]
    Verification(String),
    #[error("prevout count does not match transaction input count")]
    TaprootPrevoutsUnavailable,
    #[error("script failed: {code}")]
    Invalid { code: ScriptErrCode },
    #[error("P2MR witness has fewer than two elements after the annex")]
    P2mrWitnessTooShort,
    #[error("P2MR control block size is not 1 + 32 * m with m at most 128")]
    P2mrWrongControlSize,
    #[error("P2MR control byte has its low bit clear")]
    P2mrControlByteLowBit,
    #[error(
        "P2MR leaf uses post-quantum signature opcodes, but this build has no verifiers (enable the p2mr-pqsig feature)"
    )]
    PqVerifiersNotBuilt,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Interpreter;

impl Interpreter {
    pub fn execute_with_prevouts(
        &self,
        script_pubkey: &[u8],
        script_sig: &[u8],
        witness: &Witness,
        flags: VerifyFlags,
        prevouts: &[TxOut],
        tx: &Tx,
        input_idx: usize,
    ) -> Result<bool, ScriptError> {
        let inputs = tx.inputs.len();
        if prevouts.len() != inputs {
            return Err(ScriptError::TaprootPrevoutsUnavailable);
        }
        let input = tx
            .inputs
            .get(input_idx)
            .ok_or(ScriptError::InputIndexOutOfRange {
                index: input_idx,
                inputs,
            })?;
        let matches_tx = input.script_sig.as_slice() == script_sig && input.witness == *witness;
        let spending: Cow<'_, Tx> = if matches_tx {
            Cow::Borrowed(tx)
        } else {
            let mut grafted = tx.clone();
            let grafted_input = &mut grafted.inputs[input_idx];
            grafted_input.script_sig = Script::from_bytes(script_sig.to_vec());
            grafted_input.witness = witness.clone();
            Cow::Owned(grafted)
        };

        let cache = SighashCache::new(&*spending);
        execute_spend(
            TxView::Owned(&spending),
            input_idx,
            script_pubkey,
            flags,
            prevouts,
            &cache,
            None,
        )
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrevoutError {
    #[error("transaction has {input_count} inputs but {prevout_count} prevouts")]
    Count {
        input_count: usize,
        prevout_count: usize,
    },
    #[error("prevout does not match transaction input {input_index}")]
    Mismatch { input_index: usize },
}

pub fn validate_prevouts(tx: &Tx, prevouts: &[(OutPoint, TxOut)]) -> Result<(), PrevoutError> {
    if prevouts.len() != tx.inputs.len() {
        return Err(PrevoutError::Count {
            input_count: tx.inputs.len(),
            prevout_count: prevouts.len(),
        });
    }
    for (input_index, (input, (outpoint, _))) in tx.inputs.iter().zip(prevouts).enumerate() {
        if input.previous_output != *outpoint {
            return Err(PrevoutError::Mismatch { input_index });
        }
    }
    Ok(())
}

pub fn validate_prevouts_view(
    tx: &TransactionView<'_>,
    prevouts: &[(OutPoint, TxOut)],
) -> Result<(), PrevoutError> {
    if tx.input_count() != prevouts.len() {
        return Err(PrevoutError::Count {
            input_count: tx.input_count(),
            prevout_count: prevouts.len(),
        });
    }
    for (input_index, (outpoint, _)) in prevouts.iter().enumerate() {
        if tx.input_outpoint(input_index) != *outpoint {
            return Err(PrevoutError::Mismatch { input_index });
        }
    }
    Ok(())
}

pub struct PreparedTransaction<'tx> {
    tx: TxView<'tx>,
    prevouts: Vec<TxOut>,
    cache: SighashCache<'tx>,
}

impl<'tx> PreparedTransaction<'tx> {
    pub fn new(tx: &'tx Tx, prevouts: &[(OutPoint, TxOut)]) -> Result<Self, PrevoutError> {
        validate_prevouts(tx, prevouts)?;
        Ok(Self {
            tx: TxView::Owned(tx),
            prevouts: prevouts.iter().map(|(_, output)| output.clone()).collect(),
            cache: SighashCache::new(tx),
        })
    }

    pub fn from_owned(tx: &'tx Tx, prevouts: Vec<(OutPoint, TxOut)>) -> Result<Self, PrevoutError> {
        validate_prevouts(tx, &prevouts)?;
        let mut prevouts: Vec<TxOut> = prevouts.into_iter().map(|(_, output)| output).collect();
        prevouts.shrink_to_fit();
        Ok(Self {
            tx: TxView::Owned(tx),
            prevouts,
            cache: SighashCache::new(tx),
        })
    }

    pub fn from_view(
        view: TransactionView<'tx>,
        prevouts: Vec<(OutPoint, TxOut)>,
    ) -> Result<Self, PrevoutError> {
        validate_prevouts_view(&view, &prevouts)?;
        let mut prevouts: Vec<TxOut> = prevouts.into_iter().map(|(_, output)| output).collect();
        prevouts.shrink_to_fit();
        Ok(Self {
            tx: TxView::View(view),
            prevouts,
            cache: SighashCache::new(view),
        })
    }

    #[cfg(feature = "p2mr-pqsig")]
    pub(crate) fn estimated_pq_checks(&self, input: usize, flags: VerifyFlags) -> usize {
        if !self.tx.input_script_sig(input).is_empty() {
            return 0;
        }
        let Some((2, program)) = witness_program(&self.prevouts[input].script_pubkey) else {
            return 0;
        };
        let Ok(program) = <&[u8; 32]>::try_from(program) else {
            return 0;
        };
        let mut tail = (0..self.tx.witness_item_count(input))
            .rev()
            .map(|item| self.tx.witness_item(input, item));
        let mut control = tail.next();
        if control.and_then(<[u8]>::first) == Some(&taproot::ANNEX_TAG) {
            control = tail.next();
        }
        let (Some(control), Some(script)) = (control, tail.next()) else {
            return 0;
        };
        if !taproot::control_size_is_valid(control.len(), taproot::P2MR_CONTROL_BASE_SIZE)
            || control[0] != (taproot::TAPROOT_LEAF_TAPSCRIPT | 1)
        {
            return 0;
        }
        let checks = eval::p2mr_pq_signature_opcodes(script, flags);
        if checks == 0 || p2mr_tapleaf_if_committed(control, script, program).is_none() {
            return 0;
        }
        checks
    }

    pub fn verify_input(
        &self,
        input_idx: usize,
        flags: VerifyFlags,
        cache: Option<&SignatureCache>,
    ) -> Result<bool, ScriptError> {
        let inputs = self.tx.input_count();
        if input_idx >= inputs {
            return Err(ScriptError::InputIndexOutOfRange {
                index: input_idx,
                inputs,
            });
        }
        execute_spend(
            self.tx,
            input_idx,
            &self.prevouts[input_idx].script_pubkey,
            flags,
            &self.prevouts,
            &self.cache,
            cache,
        )
    }
}

fn execute_spend(
    spending: TxView<'_>,
    input_idx: usize,
    script_pubkey: &[u8],
    flags: VerifyFlags,
    prevouts: &[TxOut],
    cache: &SighashCache<'_>,
    sig_cache: Option<&SignatureCache>,
) -> Result<bool, ScriptError> {
    let script_sig = spending.input_script_sig(input_idx);
    let mut checker = TxSignatureChecker::new(
        spending,
        input_idx,
        prevouts[input_idx].value,
        prevouts,
        cache,
        sig_cache,
    );
    match spending {
        TxView::Owned(tx) => {
            verify_script(
                script_sig,
                script_pubkey,
                &tx.inputs[input_idx].witness,
                flags.filled(),
                &mut checker,
            )?;
        }
        TxView::View(v) => {
            let count = v.witness_item_count(input_idx);
            let total_bytes = (0..count).map(|j| v.witness_item(input_idx, j).len()).sum();
            let mut witness = Witness::with_capacity(count, total_bytes);
            for j in 0..count {
                witness.push(v.witness_item(input_idx, j));
            }
            verify_script(
                script_sig,
                script_pubkey,
                &witness,
                flags.filled(),
                &mut checker,
            )?;
        }
    }
    Ok(true)
}

fn invalid(code: ScriptErrCode) -> ScriptError {
    ScriptError::Invalid { code }
}

fn verify_script<'a>(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &'a Witness,
    flags: VerifyFlags,
    checker: &mut TxSignatureChecker<'a>,
) -> Result<(), ScriptError> {
    if flags.contains(VerifyFlags::SIGPUSHONLY) && !is_push_only(script_sig) {
        return Err(invalid(ScriptErrCode::SigPushonly));
    }
    let mut witness_used = false;

    let redeem;
    let mut stack = Stack::new();
    let mut weight: Option<i64> = None;
    eval::eval_script(
        &mut stack,
        script_sig,
        flags,
        checker,
        SigVersion::Base,
        &mut weight,
        None,
        PqLeaf::Disabled,
    )?;
    let redeem_stack = (flags.contains(VerifyFlags::P2SH) && crate::script::is_p2sh(script_pubkey))
        .then(|| stack.clone());
    eval::eval_script(
        &mut stack,
        script_pubkey,
        flags,
        checker,
        SigVersion::Base,
        &mut weight,
        None,
        PqLeaf::Disabled,
    )?;
    require_true_top(&stack)?;

    if flags.contains(VerifyFlags::WITNESS) {
        if let Some((version, program)) = witness_program(script_pubkey) {
            if !script_sig.is_empty() {
                return Err(invalid(ScriptErrCode::WitnessMalleated));
            }
            match (version, <&[u8; 32]>::try_from(program)) {
                (1, Ok(program)) => {
                    if flags.contains(VerifyFlags::TAPROOT) {
                        verify_taproot(program, witness, flags, checker)?;
                    }
                    succeed_witness_program(&mut stack);
                }
                (2, Ok(program)) if flags.contains(VerifyFlags::P2MR) => {
                    verify_p2mr(program, witness, flags, checker)?;
                    succeed_witness_program(&mut stack);
                }
                _ => verify_witness_program(witness, version, program, flags, checker, &mut stack)?,
            }
            witness_used = true;
        }
    }

    if let Some(redeem_stack) = redeem_stack {
        if !is_push_only(script_sig) {
            return Err(invalid(ScriptErrCode::SigPushonly));
        }
        stack = redeem_stack;
        redeem = match stack.pop() {
            Ok(item) => item_bytes_owned(item),
            Err(_) => return Err(invalid(ScriptErrCode::InvalidStackOperation)),
        };
        eval::eval_script(
            &mut stack,
            &redeem,
            flags,
            checker,
            SigVersion::Base,
            &mut weight,
            None,
            PqLeaf::Disabled,
        )?;
        require_true_top(&stack)?;

        if flags.contains(VerifyFlags::WITNESS) {
            if let Some((version, program)) = witness_program(&redeem) {
                if script_sig != crate::script::push_data(&redeem).as_slice() {
                    return Err(invalid(ScriptErrCode::WitnessMalleatedP2sh));
                }
                verify_witness_program(witness, version, program, flags, checker, &mut stack)?;
                witness_used = true;
            }
        }
    }

    if flags.contains(VerifyFlags::WITNESS) && !witness_used && !witness.is_empty() {
        return Err(invalid(ScriptErrCode::WitnessUnexpected));
    }

    if flags.contains(VerifyFlags::CLEANSTACK)
        && (flags.contains(VerifyFlags::P2SH) || flags.contains(VerifyFlags::WITNESS))
    {
        if stack.len() != 1 {
            return Err(invalid(ScriptErrCode::CleanStack));
        }
    }

    Ok(())
}

fn verify_witness_program<'a>(
    witness: &'a Witness,
    version: u8,
    program: &[u8],
    flags: VerifyFlags,
    checker: &TxSignatureChecker<'_>,
    stack: &mut Stack<'a>,
) -> Result<(), ScriptError> {
    if version != 0 {
        if flags.contains(VerifyFlags::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM) {
            return Err(invalid(ScriptErrCode::DiscourageUpgradableWitnessProgram));
        }
        succeed_witness_program(stack);
        return Ok(());
    }

    let mut witness_stack = Stack::new();
    let p2wpkh_code;
    let (witness_script, element_count): (&[u8], usize) = match program.len() {
        32 => {
            let Some(script) = witness.last() else {
                return Err(invalid(ScriptErrCode::WitnessProgramWitnessEmpty));
            };
            if Sha256::digest(script).as_slice() != program {
                return Err(invalid(ScriptErrCode::WitnessProgramMismatch));
            }
            (script, witness.len() - 1)
        }
        20 => {
            if witness.len() != 2 {
                return Err(invalid(ScriptErrCode::WitnessProgramMismatch));
            }
            p2wpkh_code = p2wpkh_script_code(program);
            (&p2wpkh_code, witness.len())
        }
        _ => return Err(invalid(ScriptErrCode::WitnessProgramWrongLength)),
    };

    for element in witness.iter().take(element_count) {
        if element.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(invalid(ScriptErrCode::PushSize));
        }
        witness_stack.push(ScriptItem::Borrowed(element));
    }

    let mut weight: Option<i64> = None;
    eval::eval_script(
        &mut witness_stack,
        witness_script,
        flags,
        checker,
        SigVersion::WitnessV0,
        &mut weight,
        None,
        PqLeaf::Disabled,
    )?;

    if witness_stack.len() != 1 {
        return Err(invalid(ScriptErrCode::CleanStack));
    }
    require_true_top(&witness_stack)?;
    succeed_witness_program(stack);
    Ok(())
}

fn succeed_witness_program(stack: &mut Stack<'_>) {
    stack.clear();
    stack.push(ScriptItem::Num(1));
}

fn p2wpkh_script_code(program: &[u8]) -> [u8; 25] {
    let mut script = [0_u8; 25];
    script[0] = crate::script::opcode::OP_DUP;
    script[1] = crate::script::opcode::OP_HASH160;
    script[2] = 0x14;
    script[3..23].copy_from_slice(program);
    script[23] = crate::script::opcode::OP_EQUALVERIFY;
    script[24] = crate::script::opcode::OP_CHECKSIG;
    script
}

fn item_bytes_owned(item: ScriptItem<'_>) -> Vec<u8> {
    match item {
        ScriptItem::Num(value) => crate::script::push_int(value),
        ScriptItem::Bytes(bytes) => bytes.into_vec(),
        ScriptItem::Borrowed(bytes) => bytes.to_vec(),
    }
}

fn require_true_top(stack: &Stack<'_>) -> Result<(), ScriptError> {
    let top = stack
        .peek()
        .map_err(|_| invalid(ScriptErrCode::EvalFalse))?;
    if eval::item_is_true(top) {
        Ok(())
    } else {
        Err(invalid(ScriptErrCode::EvalFalse))
    }
}

// SCR-01
pub(crate) struct TaprootWitnessView<'a> {
    witness: &'a Witness,
    stack_len: usize,
    script_index: Option<usize>,
    control_index: Option<usize>,
    annex_index: Option<usize>,
}

impl<'a> TaprootWitnessView<'a> {
    pub(crate) fn from_witness(witness: &'a Witness) -> Self {
        assert!(!witness.is_empty(), "witness must not be empty");
        let len = witness.len();
        let (annex_index, annex_present) = if len >= 2 {
            let last = witness.get(len - 1);
            if last.is_some_and(|item| !item.is_empty() && item[0] == taproot::ANNEX_TAG) {
                (Some(len - 1), 1)
            } else {
                (None, 0)
            }
        } else {
            (None, 0)
        };
        let rest = len - annex_present;
        if rest == 1 {
            Self {
                witness,
                stack_len: 1,
                script_index: None,
                control_index: None,
                annex_index,
            }
        } else {
            Self {
                witness,
                stack_len: rest - 2,
                script_index: Some(rest - 2),
                control_index: Some(rest - 1),
                annex_index,
            }
        }
    }

    pub(crate) fn annex(&self) -> Option<&'a [u8]> {
        self.annex_index.and_then(|idx| self.witness.get(idx))
    }

    pub(crate) fn script(&self) -> Option<&'a [u8]> {
        self.script_index.and_then(|idx| self.witness.get(idx))
    }

    pub(crate) fn control(&self) -> Option<&'a [u8]> {
        self.control_index.and_then(|idx| self.witness.get(idx))
    }

    pub(crate) fn stack_item(&self, index: usize) -> &'a [u8] {
        assert!(index < self.stack_len, "stack_item index out of bounds");
        match self.witness.get(index) {
            Some(bytes) => bytes,
            None => unreachable!("witness item within stack_len"),
        }
    }

    pub(crate) fn stack_len(&self) -> usize {
        self.stack_len
    }

    pub(crate) fn is_key_path(&self) -> bool {
        self.script_index.is_none()
    }
}

fn verify_taproot<'a>(
    program: &[u8],
    witness: &'a Witness,
    flags: VerifyFlags,
    checker: &mut TxSignatureChecker<'a>,
) -> Result<(), ScriptError> {
    if witness.is_empty() {
        return Err(invalid(ScriptErrCode::WitnessProgramWitnessEmpty));
    }

    let view = TaprootWitnessView::from_witness(witness);

    if view.is_key_path() {
        let signature = view.stack_item(0);
        if signature.is_empty() {
            return Err(invalid(ScriptErrCode::SchnorrSigSize));
        }
        checker.set_annex(view.annex());
        return if checker.check_schnorr_signature(signature, program, None, u32::MAX)? {
            Ok(())
        } else {
            Err(invalid(ScriptErrCode::SchnorrSig))
        };
    }

    let control = view
        .control()
        .ok_or_else(|| invalid(ScriptErrCode::WitnessProgramWitnessEmpty))?;
    let script = view
        .script()
        .ok_or_else(|| invalid(ScriptErrCode::WitnessProgramWitnessEmpty))?;

    if !taproot::control_size_is_valid(control.len(), taproot::TAPROOT_CONTROL_BASE_SIZE) {
        return Err(invalid(ScriptErrCode::TaprootWrongControlSize));
    }

    let leaf_version = control[0] & taproot::TAPROOT_LEAF_MASK;
    let tapleaf = crate::primitives::tapleaf_hash(leaf_version, script);

    if !taproot::verify_taproot_commitment(control, program, &tapleaf) {
        return Err(invalid(ScriptErrCode::WitnessProgramMismatch));
    }

    verify_taproot_scriptpath(checker, &view, script, leaf_version, &tapleaf, flags, false)
}

fn p2mr_tapleaf_if_committed(control: &[u8], script: &[u8], program: &[u8; 32]) -> Option<Hash256> {
    let leaf_version = *control.first()? & taproot::TAPROOT_LEAF_MASK;
    let tapleaf = crate::primitives::tapleaf_hash(leaf_version, script);
    let root =
        taproot::compute_script_tree_root(control, taproot::P2MR_CONTROL_BASE_SIZE, &tapleaf);
    (*root.as_byte_array() == *program).then_some(tapleaf)
}

fn verify_p2mr<'a>(
    program: &[u8; 32],
    witness: &'a Witness,
    flags: VerifyFlags,
    checker: &mut TxSignatureChecker<'a>,
) -> Result<(), ScriptError> {
    if witness.is_empty() {
        return Err(invalid(ScriptErrCode::WitnessProgramWitnessEmpty));
    }

    let view = TaprootWitnessView::from_witness(witness);
    let (Some(script), Some(control)) = (view.script(), view.control()) else {
        return Err(ScriptError::P2mrWitnessTooShort);
    };

    if !taproot::control_size_is_valid(control.len(), taproot::P2MR_CONTROL_BASE_SIZE) {
        return Err(ScriptError::P2mrWrongControlSize);
    }
    if control[0] & !taproot::TAPROOT_LEAF_MASK == 0 {
        return Err(ScriptError::P2mrControlByteLowBit);
    }

    let leaf_version = control[0] & taproot::TAPROOT_LEAF_MASK;
    let Some(tapleaf) = p2mr_tapleaf_if_committed(control, script, program) else {
        return Err(invalid(ScriptErrCode::WitnessProgramMismatch));
    };

    verify_taproot_scriptpath(
        checker,
        &view,
        script,
        leaf_version,
        &tapleaf,
        flags,
        flags.contains(VerifyFlags::P2MR_PQSIG),
    )
}

/// Runs the leaf after its caller has proven that `tapleaf` commits to the witness program.
// SCR-04, SCR-05
fn verify_taproot_scriptpath<'a>(
    checker: &mut TxSignatureChecker<'a>,
    view: &TaprootWitnessView<'a>,
    script: &'a [u8],
    leaf_version: u8,
    tapleaf: &Hash256,
    flags: VerifyFlags,
    pq_opcodes: bool,
) -> Result<(), ScriptError> {
    if leaf_version != taproot::TAPROOT_LEAF_TAPSCRIPT {
        if flags.contains(VerifyFlags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION) {
            return Err(invalid(ScriptErrCode::DiscourageUpgradableTaprootVersion));
        }
        return Ok(());
    }

    let pq_leaf = match eval::scan_tapscript(script, flags, pq_opcodes)? {
        TapscriptLeaf::OpSuccess => return Ok(()),
        TapscriptLeaf::Execute(pq_leaf) => pq_leaf,
    };

    if view.stack_len() > eval::MAX_STACK_SIZE {
        return Err(invalid(ScriptErrCode::StackSize));
    }
    let mut witness_stack = Stack::new();
    for i in 0..view.stack_len() {
        let element = view.stack_item(i);
        if element.len() > pq_leaf.max_element_size() {
            return Err(invalid(ScriptErrCode::PushSize));
        }
        witness_stack.push(ScriptItem::Borrowed(element));
    }

    let witness_serialized_size: usize =
        encoded_len(u64::try_from(view.witness.len()).unwrap_or(u64::MAX))
            + view
                .witness
                .iter()
                .map(|elem| encoded_len(u64::try_from(elem.len()).unwrap_or(u64::MAX)) + elem.len())
                .sum::<usize>();
    let mut validation_weight_left = Some(
        i64::try_from(witness_serialized_size).unwrap_or(i64::MAX) + eval::VALIDATION_WEIGHT_OFFSET,
    );

    checker.set_annex(view.annex());

    eval::eval_script(
        &mut witness_stack,
        script,
        flags,
        checker,
        SigVersion::Tapscript,
        &mut validation_weight_left,
        Some(tapleaf),
        pq_leaf,
    )?;

    if witness_stack.len() != 1 {
        return Err(invalid(ScriptErrCode::CleanStack));
    }
    require_true_top(&witness_stack)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::primitives::{
        Amount, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    };

    use super::{Interpreter, ScriptErrCode, ScriptError, VerifyFlags};

    #[test]
    fn op_true_spend_succeeds_and_a_false_stack_result_fails() {
        let interpreter = Interpreter;
        let tx = unsigned_spend();
        let prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: vec![0x51].into(),
        };

        assert_eq!(
            interpreter.execute_with_prevouts(
                &prevout.script_pubkey,
                &[],
                &Witness::new(),
                VerifyFlags::MANDATORY,
                std::slice::from_ref(&prevout),
                &tx,
                0,
            ),
            Ok(true)
        );

        assert!(matches!(
            interpreter.execute_with_prevouts(
                &[0x00],
                &[],
                &Witness::new(),
                VerifyFlags::MANDATORY,
                std::slice::from_ref(&prevout),
                &tx,
                0,
            ),
            Err(ScriptError::Invalid {
                code: ScriptErrCode::EvalFalse
            })
        ));
    }

    #[test]
    fn execute_with_prevouts_rejects_a_mismatched_prevout_slice() {
        let interpreter = Interpreter;
        let tx = two_input_spend();
        let prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: vec![0x51].into(),
        };

        let three = [prevout.clone(), prevout.clone(), prevout.clone()];
        assert_eq!(
            interpreter.execute_with_prevouts(
                &prevout.script_pubkey,
                &[],
                &Witness::new(),
                VerifyFlags::MANDATORY,
                &three,
                &tx,
                0,
            ),
            Err(ScriptError::TaprootPrevoutsUnavailable)
        );
    }

    fn two_input_spend() -> Tx {
        Tx {
            version: 2,
            inputs: vec![unsigned_input(), unsigned_input()],
            outputs: vec![TxOut {
                value: Amount::from_sat(98_000),
                script_pubkey: Script::new(),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn unsigned_input() -> TxIn {
        TxIn {
            previous_output: OutPoint::new(Txid::default(), 0),
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffe),
            witness: Witness::new(),
        }
    }

    fn unsigned_spend() -> Tx {
        Tx {
            version: 2,
            inputs: vec![unsigned_input()],
            outputs: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: Script::new(),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    #[cfg(feature = "p2mr-pqsig")]
    #[test]
    fn estimated_pq_checks_counts_only_committed_p2mr_leafs() -> Result<(), super::PrevoutError> {
        use crate::script::taproot;

        use super::PreparedTransaction;

        const FLAGS: VerifyFlags = VerifyFlags::MANDATORY
            .union(VerifyFlags::P2MR)
            .union(VerifyFlags::P2MR_PQSIG);
        let script: &[u8] = &[0xd1];
        let committed_path = |script: &[u8], siblings: usize| {
            let tapleaf = crate::primitives::tapleaf_hash(taproot::TAPROOT_LEAF_TAPSCRIPT, script);
            let mut control = vec![0xab; 1 + siblings * taproot::TAPROOT_CONTROL_NODE_SIZE];
            control[0] = taproot::TAPROOT_LEAF_TAPSCRIPT | 1;
            let root = taproot::compute_script_tree_root(
                &control,
                taproot::P2MR_CONTROL_BASE_SIZE,
                &tapleaf,
            );
            let mut program = [0; 34];
            program[..2].copy_from_slice(&[0x52, 32]);
            program[2..].copy_from_slice(root.as_byte_array());
            (program, control)
        };

        let estimate = |script_sig: &[u8], script_pubkey: &[u8], witness_items: &[&[u8]]| {
            let mut tx = unsigned_spend();
            let input = &mut tx.inputs[0];
            input.script_sig = script_sig.to_vec().into();
            for item in witness_items {
                input.witness.push(item);
            }
            let prevouts = [(
                input.previous_output,
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: script_pubkey.to_vec().into(),
                },
            )];
            PreparedTransaction::new(&tx, &prevouts).map(|tx| tx.estimated_pq_checks(0, FLAGS))
        };

        for (siblings, expected) in [(0, 1), (1, 1), (128, 1), (129, 0)] {
            let (program, control) = committed_path(script, siblings);
            assert_eq!(
                estimate(&[], &program, &[script, &control])?,
                expected,
                "{siblings} siblings"
            );
        }

        let (program, control) = committed_path(script, 1);
        assert_eq!(estimate(&[], &program, &[])?, 0);
        assert_eq!(estimate(&[], &program, &[script])?, 0);
        assert_eq!(estimate(&[], &program, &[script, &[]])?, 0);
        let annex: &[u8] = &[0x50, 0x01];
        assert_eq!(estimate(&[], &program, &[script, &control, annex])?, 1);

        let mut changed_program = program;
        changed_program[2] ^= 1;
        assert_eq!(estimate(&[], &changed_program, &[script, &control])?, 0);
        assert_eq!(estimate(&[0x51], &program, &[script, &control])?, 0);

        let mut wrong_parity = control.clone();
        wrong_parity[0] ^= 1;
        assert_eq!(estimate(&[], &program, &[script, &wrong_parity])?, 0);
        let mut misaligned_control = control;
        misaligned_control.push(0x00);
        assert_eq!(estimate(&[], &program, &[script, &misaligned_control])?, 0);

        let two_checks = [0xd1; 2];
        let (second_program, second_control) = committed_path(&two_checks, 0);
        let mut tx = two_input_spend();
        tx.inputs[1].previous_output = OutPoint::new(Txid::default(), 1);
        tx.inputs[1].witness.push(&two_checks);
        tx.inputs[1].witness.push(&second_control);
        let prevouts = [program, second_program].map(|program| TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: program.to_vec().into(),
        });
        let [first, second] = prevouts;
        let prepared = PreparedTransaction::new(
            &tx,
            &[
                (tx.inputs[0].previous_output, first),
                (tx.inputs[1].previous_output, second),
            ],
        )?;
        assert_eq!(prepared.estimated_pq_checks(0, FLAGS), 0);
        assert_eq!(prepared.estimated_pq_checks(1, FLAGS), 2);
        Ok(())
    }

    #[test]
    fn taproot_witness_view_partitions_key_and_script_paths() {
        use super::TaprootWitnessView;
        let mut single = Witness::new();
        single.push(b"sig");
        let view_single = TaprootWitnessView::from_witness(&single);
        assert!(view_single.is_key_path());
        assert_eq!(view_single.stack_len(), 1);
        assert_eq!(view_single.stack_item(0), b"sig");
        assert_eq!(view_single.annex(), None);

        let mut key_with_annex = Witness::new();
        key_with_annex.push(b"sig");
        key_with_annex.push(&[0x50, 0x01]);
        let view_kwa = TaprootWitnessView::from_witness(&key_with_annex);
        assert!(view_kwa.is_key_path());
        assert_eq!(view_kwa.stack_len(), 1);
        assert_eq!(view_kwa.stack_item(0), b"sig");
        assert_eq!(view_kwa.annex(), Some(&[0x50, 0x01][..]));

        let mut script_no_stack = Witness::new();
        script_no_stack.push(b"script");
        script_no_stack.push(b"control");
        let view_sns = TaprootWitnessView::from_witness(&script_no_stack);
        assert!(!view_sns.is_key_path());
        assert_eq!(view_sns.stack_len(), 0);
        assert_eq!(view_sns.script(), Some(&b"script"[..]));
        assert_eq!(view_sns.control(), Some(&b"control"[..]));
        assert_eq!(view_sns.annex(), None);

        let mut script_full = Witness::new();
        script_full.push(b"arg0");
        script_full.push(b"arg1");
        script_full.push(b"script");
        script_full.push(b"control");
        script_full.push(&[0x50, 0xff]);
        let view_full = TaprootWitnessView::from_witness(&script_full);
        assert!(!view_full.is_key_path());
        assert_eq!(view_full.stack_len(), 2);
        assert_eq!(view_full.stack_item(0), b"arg0");
        assert_eq!(view_full.stack_item(1), b"arg1");
        assert_eq!(view_full.script(), Some(&b"script"[..]));
        assert_eq!(view_full.control(), Some(&b"control"[..]));
        assert_eq!(view_full.annex(), Some(&[0x50, 0xff][..]));
    }
}
