use bitcoin::hashes::{Hash, HashEngine, sha256};
use crate::snapshot::BootstrapError;
use bitcoin_rs_consensus::primitives::OutPoint;

use super::artifact::HintCoin;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Aggregate([u64; 4]);

impl Aggregate {
    pub(crate) const ZERO: Self = Self([0; 4]);

    pub(crate) fn add(&mut self, digest: &[u8; 32]) {
        add_limbs(&mut self.0, limbs(digest));
    }

    pub(crate) fn subtract(&mut self, digest: &[u8; 32]) {
        let mut borrow = false;
        for (limb, other) in self.0.iter_mut().zip(limbs(digest)) {
            let (first, under_first) = limb.overflowing_sub(other);
            let (second, under_second) = first.overflowing_sub(u64::from(borrow));
            *limb = second;
            borrow = under_first || under_second;
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        add_limbs(&mut self.0, other.0);
    }

    pub(crate) fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }
}

fn limbs(digest: &[u8; 32]) -> [u64; 4] {
    let mut out = [0_u64; 4];
    let (chunks, _) = digest.as_chunks::<8>();
    for (limb, chunk) in out.iter_mut().zip(chunks) {
        *limb = u64::from_le_bytes(*chunk);
    }
    out
}

fn add_limbs(target: &mut [u64; 4], other: [u64; 4]) {
    let mut carry = false;
    for (limb, addend) in target.iter_mut().zip(other) {
        let (first, over_first) = limb.overflowing_add(addend);
        let (second, over_second) = first.overflowing_add(u64::from(carry));
        *limb = second;
        carry = over_first || over_second;
    }
}

#[derive(Clone)]
pub(crate) struct Salt {
    engine: sha256::HashEngine,
}

impl Salt {
    pub(crate) fn new(secret: [u8; 32]) -> Self {
        let mut engine = sha256::HashEngine::default();
        engine.input(&secret);
        engine.input(&[0_u8; 32]);
        Self { engine }
    }

    pub(crate) fn from_os() -> Result<Self, BootstrapError> {
        let mut secret = [0_u8; 32];
        getrandom::fill(&mut secret)
            .map_err(|error| BootstrapError::Entropy(error.to_string()))?;
        Ok(Self::new(secret))
    }

    pub(crate) fn element(&self, outpoint: &OutPoint, coin: &HintCoin) -> [u8; 32] {
        let mut engine = self.engine.clone();
        let txid = outpoint.txid;
        let vout = outpoint.vout;
        engine.input(txid.as_bytes());
        engine.input(&vout.to_le_bytes());
        engine.input(&coin.code().to_le_bytes());
        engine.input(&coin.txout.value.to_sat().to_le_bytes());
        let script = coin.txout.script_pubkey.as_bytes();
        engine.input(
            &u64::try_from(script.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        engine.input(script);
        sha256::Hash::from_engine(engine).to_byte_array()
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test assertions")]
mod tests {
    use super::*;
    use bitcoin_rs_consensus::primitives::{Amount, Script, TxOut, Txid};

    fn coin() -> (OutPoint, HintCoin) {
        let outpoint = OutPoint::new(Txid::default(), 0);
        let coin = HintCoin {
            height: 1,
            coinbase: false,
            txout: TxOut {
                value: Amount::from_sat(1),
                script_pubkey: Script::from_bytes(vec![0x51]),
            },
        };
        (outpoint, coin)
    }

    #[test]
    fn salt_from_os_returns_fresh_entropy() {
        let (outpoint, coin) = coin();
        let first = Salt::from_os()
            .expect("OS entropy")
            .element(&outpoint, &coin);
        let second = Salt::from_os()
            .expect("OS entropy")
            .element(&outpoint, &coin);
        assert_ne!(first, second);
    }
}
