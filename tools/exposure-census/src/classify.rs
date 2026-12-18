use bitcoin_rs_consensus::script::{
    Instruction, instructions, is_p2pkh, is_p2sh, opcode, witness_program,
};
use secp256k1::{PublicKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutputType {
    P2pk,
    BareMultisig,
    P2pkh,
    P2wpkh,
    P2sh,
    P2wsh,
    P2tr,
    P2mr,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Level {
    ExposedAtRest,
    ExposedOnSpend,
    NotExposed,
    Undetermined,
}

impl Level {
    pub(crate) const ALL: [Self; 4] = [
        Self::ExposedAtRest,
        Self::ExposedOnSpend,
        Self::NotExposed,
        Self::Undetermined,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    Direct,
    Historical,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct Classification {
    pub output_type: OutputType,
    pub level: Level,
    pub source: Source,
    pub p2mr_pre_activation: bool,
}

pub(crate) fn sec_key(bytes: &[u8]) -> Option<XOnlyPublicKey> {
    match bytes.len() {
        33 | 65 => PublicKey::from_slice(bytes)
            .ok()
            .map(|key| key.x_only_public_key().0),
        _ => None,
    }
}

pub(crate) fn x_key(bytes: &[u8]) -> Option<XOnlyPublicKey> {
    XOnlyPublicKey::from_byte_array(bytes.try_into().ok()?).ok()
}

fn small_integer(op: u8) -> Option<u8> {
    match op {
        0 => Some(0),
        0x51..=0x60 => Some(op - 0x50),
        _ => None,
    }
}

fn multisig(body: &[u8]) -> Option<bool> {
    let (&m, rest) = body.split_first()?;
    let (&n, pushes) = rest.split_last()?;
    let (m, n) = (small_integer(m)?, small_integer(n)?);
    if m > n {
        return None;
    }
    let mut count = 0;
    let mut valid = false;
    for op in instructions(pushes) {
        let Instruction::PushBytes(key) = op.ok()? else {
            return None;
        };
        if !matches!(key.len(), 33 | 65) || count >= n {
            return None;
        }
        count += 1;
        valid |= sec_key(key).is_some();
    }
    (count == n).then_some(valid)
}

pub(crate) fn p2pk(script: &[u8]) -> Option<bool> {
    let (&opcode::OP_CHECKSIG, body) = script.split_last()? else {
        return None;
    };
    let mut ops = instructions(body);
    let Instruction::PushBytes(key) = ops.next()?.ok()? else {
        return None;
    };
    (matches!(key.len(), 33 | 65) && ops.next().is_none()).then(|| sec_key(key).is_some())
}

fn recognize(script: &[u8]) -> (OutputType, bool) {
    if is_p2pkh(script) {
        return (OutputType::P2pkh, false);
    }
    if is_p2sh(script) {
        return (OutputType::P2sh, false);
    }
    if let Some((version, program)) = witness_program(script) {
        return match (version, program.len()) {
            (0, 20) => (OutputType::P2wpkh, false),
            (0, 32) => (OutputType::P2wsh, false),
            (1, 32) => (OutputType::P2tr, x_key(program).is_some()),
            (2, 32) => (OutputType::P2mr, false),
            _ => (OutputType::Other, false),
        };
    }
    if let Some(valid) = p2pk(script) {
        return (OutputType::P2pk, valid);
    }
    if let Some((&opcode::OP_CHECKMULTISIG, body)) = script.split_last()
        && let Some(valid) = multisig(body)
    {
        return (OutputType::BareMultisig, valid);
    }
    (OutputType::Other, false)
}

pub(crate) fn spend_discloses(script: &[u8]) -> bool {
    is_p2pkh(script)
        || is_p2sh(script)
        || matches!(witness_program(script), Some((0, p)) if matches!(p.len(), 20 | 32))
}

pub(crate) fn classify_output<E>(
    script: &[u8],
    complete: bool,
    bip360_active: bool,
    historical_match: impl FnOnce(&[u8]) -> Result<bool, E>,
) -> Result<Classification, E> {
    let (output_type, direct) = recognize(script);
    let (level, source) = match output_type {
        _ if direct => (Level::ExposedAtRest, Source::Direct),
        OutputType::Other | OutputType::P2pk | OutputType::P2tr | OutputType::BareMultisig => {
            (Level::Undetermined, Source::None)
        }
        _ if historical_match(script)? => (Level::ExposedAtRest, Source::Historical),
        _ if complete => (Level::ExposedOnSpend, Source::None),
        _ => (Level::Undetermined, Source::None),
    };
    Ok(Classification {
        output_type,
        level,
        source,
        p2mr_pre_activation: output_type == OutputType::P2mr && !bip360_active,
    })
}
