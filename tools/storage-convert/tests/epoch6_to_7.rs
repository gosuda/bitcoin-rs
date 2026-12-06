use std::fs;

use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::assumeutxo::AssumeUtxoDiskStatus;
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead, SCRIPT_ATTESTATION_KEY};
use bitcoin_rs_storage::legacy_durable_head::LegacyDurableHead;
use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbStore};

use super::support::error::TestResult;
use super::support::harness::recursive_dir_digest;
use super::support::harness::run_converter;

#[test]
fn epoch6_to_7_only_publishes_settled_chainstate_and_preserves_attestation() -> TestResult {
    for case in 0..5 {
        let from = tempfile::tempdir()?;
        let to = tempfile::tempdir()?;
        let target = to.path().join("converted");
        fs::write(from.path().join("CURRENT_SCHEMA"), b"6\n")?;
        let tip = Hash256::from_le_bytes(&[0x42; 32]);
        let head = LegacyDurableHead {
            assumeutxo: match case {
                1 => AssumeUtxoDiskStatus::Validating {
                    base_height: 100,
                    base_hash: tip,
                    chain_tx_count: 100,
                    expected_hash_serialized: Hash256::default(),
                    historical_height: 0,
                    historical_hash: Hash256::default(),
                    pending: None,
                    checkpoint: None,
                },
                4 => AssumeUtxoDiskStatus::Failed {
                    base_height: 100,
                    base_hash: tip,
                    expected_hash_serialized: Hash256::default(),
                    actual_hash_serialized: tip,
                },
                2 => AssumeUtxoDiskStatus::Finalized {
                    validated_hash_serialized: Hash256::default(),
                    base_height: 100,
                    base_hash: tip,
                },
                _ => AssumeUtxoDiskStatus::Uninitialized,
            },
            commit_id: 42,
            tip,
            height: 100,
            chain_tx_count: 100,
            body_extent: None,
            undo_extent: Some((100, tip)),
        };
        let attestation = [42, 0, 0, 0, 0, 0, 0, 0, 1];
        let store = RocksDbStore::open(from.path().join("chainstate"))?;
        store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
        store.put(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY, &attestation)?;
        store.put(
            ColumnFamily::UtxoMeta,
            b"node:script-attestation-suffix",
            &attestation,
        )?;
        if case == 3 {
            store.put(
                ColumnFamily::UtxoMeta,
                b"node:snapshot-activation",
                b"unreadable marker",
            )?;
        }
        store.flush()?;
        drop(store);

        let original = recursive_dir_digest(from.path())?;
        let result = run_converter(&[
            "--from",
            &from.path().to_string_lossy(),
            "--to",
            &target.to_string_lossy(),
        ])?;
        assert_eq!(recursive_dir_digest(from.path())?, original);
        if case != 0 {
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("not settled"));
            assert!(!target.join("CURRENT_SCHEMA").exists());
            continue;
        }

        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fs::read(target.join("CURRENT_SCHEMA"))?, b"7\n");
        let store = RocksDbStore::open(target.join("chainstate"))?;
        let bytes = store
            .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
            .expect("durable head");
        assert_eq!(DurableHead::decode(&bytes), Some(head.into()));
        assert_eq!(
            store.get(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY)?,
            Some(attestation.to_vec())
        );
        assert!(
            store
                .get(ColumnFamily::UtxoMeta, b"node:script-attestation-suffix")?
                .is_none()
        );
    }
    Ok(())
}

fn finalized_epoch6_fixture() -> TestResult<tempfile::TempDir> {
    use super::epoch4_to_5::{regtest_pin, write_valid_epoch4_snapshot_source};

    let source = tempfile::tempdir()?;
    let stages = tempfile::tempdir()?;
    let intermediate = stages.path().join("epoch6");
    write_valid_epoch4_snapshot_source(source.path())?;
    let old = run_converter(&[
        "--from",
        &source.path().to_string_lossy(),
        "--to",
        &intermediate.to_string_lossy(),
    ])?;
    assert!(
        old.status.success(),
        "{}",
        String::from_utf8_lossy(&old.stderr)
    );

    let pin = regtest_pin()?;
    let store = RocksDbStore::open(intermediate.join("chainstate"))?;
    let raw = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
        .expect("legacy head");
    let mut head = LegacyDurableHead::decode(&raw).expect("legacy head format");
    // Fixture models the status transition made by the old binary after
    // successfully checking historical coins against this pinned commitment.
    head.assumeutxo = AssumeUtxoDiskStatus::Finalized {
        base_height: pin.height,
        base_hash: pin.block_hash,
        validated_hash_serialized: pin.hash_serialized,
    };
    store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
    store.flush()?;
    drop(store);
    Ok(stages)
}

#[test]
fn finalized_epoch6_checkpoint_enters_canonical_recovery() -> TestResult {
    use super::epoch4_to_5::regtest_pin;
    use bitcoin_rs_chain::recovery::{ResumeSource, prepare_initial_state_with_engine};
    use bitcoin_rs_consensus::primitives::Network;

    let pin = regtest_pin()?;
    let stages = finalized_epoch6_fixture()?;
    let intermediate = stages.path().join("epoch6");
    let target = stages.path().join("epoch7");
    let result = run_converter(&[
        "--from",
        &intermediate.to_string_lossy(),
        "--to",
        &target.to_string_lossy(),
    ])?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let restored = prepare_initial_state_with_engine(&target, Network::Regtest)
        .map_err(|error| super::support::error::TestError::Assertion(error.to_string()))?;
    assert_eq!(restored.initial.resume_source, ResumeSource::Checkpoint);
    let tip = restored.initial.applied_tip.expect("canonical applied tip");
    assert_eq!((tip.height, tip.hash), (pin.height, pin.block_hash));
    assert!(restored.engine.is_some());
    Ok(())
}

#[test]
fn finalized_epoch6_refuses_unusable_selected_checkpoint_without_publishing() -> TestResult {
    use super::epoch4_to_5::regtest_pin;
    use super::support::error::TestError;
    use bitcoin_rs_consensus::primitives::hex::hex_encode;
    use bitcoin_rs_storage::checkpoint::{
        CHECKPOINT_ROOT, CURRENT_FILE, CheckpointManifestV1, CurrentV1, MANIFEST_FILE,
    };
    use sha2::{Digest, Sha256};

    for scenario in [
        "missing-image",
        "missing-engine-declaration",
        "mismatched-anchor",
        "below-base",
        "above-head",
    ] {
        let stages = finalized_epoch6_fixture()?;
        let from = stages.path().join("epoch6");
        let to = stages.path().join("epoch7");
        let root = from.join(CHECKPOINT_ROOT);
        let current_path = root.join(CURRENT_FILE);
        let mut current: CurrentV1 = sonic_rs::from_slice(&fs::read(&current_path)?)?;
        let generation = root.join(&current.directory);
        let manifest_path = generation.join(MANIFEST_FILE);
        let mut manifest: CheckpointManifestV1 = sonic_rs::from_slice(&fs::read(&manifest_path)?)?;
        assert!(manifest.engine.is_some());
        match scenario {
            "mismatched-anchor" => {
                let store = RocksDbStore::open(from.join("chainstate"))?;
                let raw = store
                    .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                    .expect("legacy head");
                let mut head = LegacyDurableHead::decode(&raw).expect("legacy head format");
                let pin = regtest_pin()?;
                head.assumeutxo = AssumeUtxoDiskStatus::Finalized {
                    base_height: pin.height,
                    base_hash: Hash256::default(),
                    validated_hash_serialized: pin.hash_serialized,
                };
                store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
                store.flush()?;
            }
            "missing-image" | "missing-engine-declaration" => {
                fs::rename(
                    generation.join("chainstate"),
                    stages.path().join("detached-image"),
                )?;
                if scenario == "missing-engine-declaration" {
                    manifest.engine = None;
                }
            }
            "below-base" => manifest.applied_tip.height -= 1,
            "above-head" => manifest.applied_tip.height += 1,
            _ => return Err(TestError::Assertion("unknown fixture scenario".into())),
        }
        if scenario != "missing-image" {
            let bytes = sonic_rs::to_vec(&manifest)?;
            current.manifest_sha256 = hex_encode(&Sha256::digest(&bytes));
            fs::write(manifest_path, bytes)?;
            fs::write(current_path, sonic_rs::to_vec(&current)?)?;
        }
        let before = recursive_dir_digest(&from)?;
        let result = run_converter(&[
            "--from",
            &from.to_string_lossy(),
            "--to",
            &to.to_string_lossy(),
        ])?;
        assert!(
            !result.status.success(),
            "{scenario}: unexpectedly converted"
        );
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("not settled"),
            "{scenario}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!to.join("CURRENT_SCHEMA").exists(), "{scenario}");
        assert_eq!(recursive_dir_digest(&from)?, before, "{scenario}");
    }
    Ok(())
}
