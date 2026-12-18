use fn_dsa_kgen::{KeyPairGenerator as _, KeyPairGenerator512};
use fn_dsa_sign::{
    CryptoRng, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON, RngCore, RngError,
    SigningKey as _, SigningKey512, sign_key_size, signature_size, vrfy_key_size,
};
use sha2::{Digest as _, Sha256};

struct SeededRng {
    seed: [u8; 32],
    counter: u64,
}

impl SeededRng {
    const fn new(seed: [u8; 32]) -> Self {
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
    pub(crate) fn from_seed(seed: [u8; 32]) -> Option<Self> {
        let mut rng = SeededRng::new(seed);
        let mut secret = vec![0; sign_key_size(FN_DSA_LOGN_512)];
        let mut pubkey = vec![0; vrfy_key_size(FN_DSA_LOGN_512)];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut rng, &mut secret, &mut pubkey);
        let key = SigningKey512::decode(&secret)?;
        Some(Self { key, rng, pubkey })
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
