use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin_rs_consensus::primitives::{Tx, TxOut, consensus_bytes};
use fn_dsa_kgen::{KeyPairGenerator as _, KeyPairGenerator512};
use fn_dsa_sign::{
    CryptoRng, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON, RngCore, RngError,
    SigningKey as _, SigningKey512, sign_key_size, signature_size, vrfy_key_size,
};
use sha2::{Digest as _, Sha256};

#[derive(Debug, thiserror::Error)]
pub(crate) enum SigningError {
    #[error("the spending transaction does not decode as a rust-bitcoin transaction")]
    Oracle(#[source] bitcoin::consensus::encode::Error),
    #[error("the annex does not start with 0x50")]
    Annex(#[source] bitcoin::sighash::AnnexError),
    #[error("the BIP 342 signature message cannot be encoded")]
    SigningData(#[source] bitcoin::sighash::SigningDataError<bitcoin::sighash::TaprootError>),
    #[error("the generated Falcon-512 signing key does not decode")]
    FalconKey,
}

pub(crate) struct SeededRng {
    seed: [u8; 32],
    counter: u64,
}

impl SeededRng {
    pub(crate) const fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let block = Sha256::new()
                .chain_update(self.seed)
                .chain_update(self.counter.to_le_bytes())
                .finalize();
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededRng {}

pub(crate) struct Falcon512 {
    key: SigningKey512,
    rng: SeededRng,
    pub(crate) pubkey: Vec<u8>,
}

impl Falcon512 {
    pub(crate) fn from_seed(seed: [u8; 32]) -> Result<Self, SigningError> {
        let mut rng = SeededRng::new(seed);
        let mut secret = vec![0; sign_key_size(FN_DSA_LOGN_512)];
        let mut pubkey = vec![0; vrfy_key_size(FN_DSA_LOGN_512)];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut rng, &mut secret, &mut pubkey);
        let key = SigningKey512::decode(&secret).ok_or(SigningError::FalconKey)?;
        Ok(Self { key, rng, pubkey })
    }

    pub(crate) fn sign(&mut self, digest: &[u8; 32]) -> Vec<u8> {
        let mut signature = vec![0; signature_size(FN_DSA_LOGN_512)];
        self.key.sign(
            &mut self.rng,
            &DOMAIN_NONE,
            &HASH_ID_ORIGINAL_FALCON,
            digest,
            &mut signature,
        );
        signature
    }
}

pub(crate) fn p2mr_leaf_sighash(
    tx: &Tx,
    spent: &[TxOut],
    input: usize,
    leaf: &[u8],
    key_version: u8,
    annex: Option<&[u8]>,
    codesep_pos: u32,
) -> Result<[u8; 32], SigningError> {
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
            TapSighashType::Default,
        )
        .map_err(SigningError::SigningData)?;
    let key_version_at = message.len() - 5;
    message[key_version_at] = key_version;
    Ok(bitcoin::TapSighash::hash(&message).to_byte_array())
}
