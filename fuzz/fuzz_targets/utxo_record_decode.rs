#![no_main]

use bitcoin_rs_storage::utxo::record::{OwnedUtxoOut, UtxoRecord};
use bitcoin_rs_storage::{COIN_KEY_LEN, CoinKey};
use libfuzzer_sys::fuzz_target;

mod undo_roundtrip;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let selector = data[0] % 2;
    let payload = &data[1..];

    match selector {
        0 => {
            let Some((raw_key, value)) = payload.split_first_chunk::<COIN_KEY_LEN>() else {
                return;
            };
            let key = CoinKey(*raw_key);
            if let Ok(record) = UtxoRecord::from_encoded(&key, value.into()) {
                assert_eq!(&record.txid().to_le_bytes(), raw_key);
                assert_eq!(record.bytes(), value);
                let _ = record.max_vout();
                let _ = record.is_empty();
                let count = record.outputs().count();
                assert_eq!(count, record.output_count());

                for out in record.outputs() {
                    let found = record.find_output(out.vout);
                    assert!(found.is_some());
                    if let Some(f) = found {
                        assert_eq!(f.vout, out.vout);
                        assert_eq!(f.value, out.value);
                        assert_eq!(f.script_pubkey, out.script_pubkey);
                        assert_eq!(f.coinbase, out.coinbase);
                        assert_eq!(f.height, out.height);
                    }
                }

                if let Ok(roundtripped) = UtxoRecord::from_encoded(&key, record.bytes().into()) {
                    assert_eq!(roundtripped.txid(), record.txid());
                    assert_eq!(roundtripped.bytes(), record.bytes());
                } else {
                    panic!("re-encoded UTXO record failed to decode");
                }

                let owned: Vec<_> = record
                    .outputs()
                    .map(|out| {
                        OwnedUtxoOut::new(
                            out.vout,
                            out.value,
                            out.script_pubkey.to_vec(),
                            out.coinbase,
                            out.height,
                        )
                    })
                    .collect();
                let re_encoded = UtxoRecord::from_owned_outputs(record.txid(), &owned);
                match re_encoded {
                    Ok(re_encoded) => {
                        assert_eq!(record.output_count(), re_encoded.output_count());
                        for (out1, out2) in record.outputs().zip(re_encoded.outputs()) {
                            assert_eq!(out1.vout, out2.vout);
                            assert_eq!(out1.value, out2.value);
                            assert_eq!(out1.script_pubkey, out2.script_pubkey);
                            assert_eq!(out1.coinbase, out2.coinbase);
                            assert_eq!(out1.height, out2.height);
                        }
                    }
                    Err(err) => {
                        panic!("owned-outputs rebuild of decoded record failed: {err:?}");
                    }
                }
            }
        }
        _ => undo_roundtrip::check_undo_roundtrip(payload),
    }
});
