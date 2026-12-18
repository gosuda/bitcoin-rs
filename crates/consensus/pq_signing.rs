use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin_rs_consensus::primitives::{Tx, TxOut, consensus_bytes};

#[derive(Debug, thiserror::Error)]
pub(crate) enum SigningError {
    #[error("the spending transaction does not decode as a rust-bitcoin transaction")]
    Oracle(#[source] bitcoin::consensus::encode::Error),
    #[error("the annex does not start with 0x50")]
    Annex(#[source] bitcoin::sighash::AnnexError),
    #[error("the BIP 342 signature message cannot be encoded")]
    SigningData(#[source] bitcoin::sighash::SigningDataError<bitcoin::sighash::TaprootError>),
}

pub(crate) struct LeafSignature<'a> {
    pub(crate) leaf: &'a [u8],
    pub(crate) key_version: u8,
    pub(crate) annex: Option<&'a [u8]>,
    pub(crate) codesep_pos: u32,
    pub(crate) hash_type: TapSighashType,
}

impl<'a> LeafSignature<'a> {
    pub(crate) const fn new(leaf: &'a [u8], key_version: u8) -> Self {
        Self {
            leaf,
            key_version,
            annex: None,
            codesep_pos: u32::MAX,
            hash_type: TapSighashType::Default,
        }
    }
}

pub(crate) fn p2mr_leaf_sighash(
    tx: &Tx,
    spent: &[TxOut],
    input: usize,
    signature: LeafSignature<'_>,
) -> Result<[u8; 32], SigningError> {
    let LeafSignature {
        leaf,
        key_version,
        annex,
        codesep_pos,
        hash_type,
    } = signature;
    let annex = annex
        .map(Annex::new)
        .transpose()
        .map_err(SigningError::Annex)?;
    let oracle: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&consensus_bytes(tx)).map_err(SigningError::Oracle)?;
    let spent: Vec<bitcoin::TxOut> = spent
        .iter()
        .map(|output| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(output.value.to_sat()),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(output.script_pubkey.as_slice().to_vec()),
        })
        .collect();
    let leaf_hash =
        TapLeafHash::from_script(bitcoin::Script::from_bytes(leaf), LeafVersion::TapScript);
    let mut message = Vec::new();
    SighashCache::new(&oracle)
        .taproot_encode_signing_data_to(
            &mut message,
            input,
            &Prevouts::All(&spent),
            annex,
            Some((leaf_hash, codesep_pos)),
            hash_type,
        )
        .map_err(SigningError::SigningData)?;
    let key_version_at = message.len() - 5;
    message[key_version_at] = key_version;
    Ok(bitcoin::TapSighash::hash(&message).to_byte_array())
}
