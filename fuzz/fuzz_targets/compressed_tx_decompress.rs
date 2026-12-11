#![no_main]

use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};
use bitcoin_rs_wire::{LookupError, PrevoutResolver, ResolvedPrevout, decompress_transaction};
use libfuzzer_sys::fuzz_target;

struct StubResolver;

impl StubResolver {
    fn fabricate(outpoint: &OutPoint) -> ResolvedPrevout {
        let digest = outpoint.txid.as_bytes();
        let mut program = [0_u8; 20];
        program.copy_from_slice(&digest[..20]);
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&program);
        ResolvedPrevout {
            txout: TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: Script::from_bytes(script),
            },
            confirmed_height: Some(1),
        }
    }
}

impl PrevoutResolver for StubResolver {
    fn prevout(&mut self, outpoint: &OutPoint) -> Result<Option<ResolvedPrevout>, LookupError> {
        Ok(Some(Self::fabricate(outpoint)))
    }

    fn flat_output_index(
        &mut self,
        _height: u32,
        _txid: &Txid,
        _vout: u32,
    ) -> Result<Option<u32>, LookupError> {
        Ok(None)
    }

    fn outpoint_at(
        &mut self,
        height: u32,
        flat_index: u32,
    ) -> Result<Option<(OutPoint, ResolvedPrevout)>, LookupError> {
        let mut id = [0_u8; 32];
        id[..4].copy_from_slice(&height.to_le_bytes());
        id[4..8].copy_from_slice(&flat_index.to_le_bytes());
        let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&id)), 0);
        Ok(Some((outpoint, Self::fabricate(&outpoint))))
    }

    fn cancelled(&self) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let mut first_resolver = StubResolver;
    let first = decompress_transaction(data, &mut first_resolver);
    let mut second_resolver = StubResolver;
    let second = decompress_transaction(data, &mut second_resolver);
    assert_eq!(first, second, "decompression must be deterministic");
});
