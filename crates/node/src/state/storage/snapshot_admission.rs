use bitcoin_rs_chain::ValidationMode;
use bitcoin_rs_chain::recovery::{RestoredState, ResumeSource, prepare_initial_state_with_engine};
use bitcoin_rs_storage::assumeutxo::AssumeUtxoDiskStatus;
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DURABLE_HEAD_UNREADABLE_MESSAGE};
use bitcoin_rs_storage::legacy_durable_head::LegacyDurableHead;
use bitcoin_rs_storage::{
    ColumnFamily, DurableHead, DurableHeadStore, KvStore, ScriptAttestation, StorageError,
    WriteCondition,
};

use crate::NodeConfig;

// The key is retired, but its presence still fences admission even without a head.
const ACTIVATION_KEY: &[u8] = b"node:snapshot-activation";

pub(super) struct PendingRetirement {
    raw: Vec<u8>,
    pub(super) head: DurableHead,
    restored: Box<RestoredState>,
}

pub(super) fn admit(
    store: &dyn KvStore,
    head_store: &dyn DurableHeadStore,
    config: &NodeConfig,
) -> Result<Option<PendingRetirement>, StorageError> {
    if store.get(ColumnFamily::UtxoMeta, ACTIVATION_KEY)?.is_some() {
        return Err(unsettled());
    }
    let Some(raw) = store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)? else {
        return Ok(None);
    };
    if DurableHead::decode(&raw).is_some() {
        return Ok(None);
    }
    let Some(legacy) = LegacyDurableHead::decode(&raw) else {
        return Err(StorageError::IncompatibleData(
            DURABLE_HEAD_UNREADABLE_MESSAGE.into(),
        ));
    };
    let restored = validate_finalized(legacy, head_store, config)?;
    Ok(Some(PendingRetirement {
        raw,
        head: DurableHead::from(legacy),
        restored,
    }))
}

impl PendingRetirement {
    pub(super) fn retire(self, store: &dyn KvStore) -> Result<Box<RestoredState>, StorageError> {
        let Self {
            raw,
            head,
            restored,
        } = self;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode());
        // Preserve the authoritative commit id, all other canonical bytes, and the
        // existing canonical script-attestation row. Do not promote the suffix row.
        let unchanged = [
            WriteCondition::Equals {
                cf: ColumnFamily::UtxoMeta,
                key: DURABLE_HEAD_KEY,
                expected: &raw,
            },
            WriteCondition::Absent {
                cf: ColumnFamily::UtxoMeta,
                key: ACTIVATION_KEY,
            },
        ];
        if !store.write_durable_if(&unchanged, batch)? {
            return Err(StorageError::InvalidOperation(
                "epoch 6 head or activation marker changed during admission",
            ));
        }
        Ok(restored)
    }
}

fn validate_finalized(
    legacy: LegacyDurableHead,
    head_store: &dyn DurableHeadStore,
    config: &NodeConfig,
) -> Result<Box<RestoredState>, StorageError> {
    let AssumeUtxoDiskStatus::Finalized {
        base_height,
        base_hash,
        validated_hash_serialized,
    } = legacy.assumeutxo
    else {
        return Err(unsettled());
    };
    let head = DurableHead::from(legacy);
    let pin = config
        .network
        .assume_utxo_for_height(base_height)
        .filter(|pin| {
            pin.block_hash == base_hash && pin.hash_serialized == validated_hash_serialized
        })
        .ok_or_else(|| refuse_finalized("unrecognized validation anchor"))?;
    let required = if config.validation.mode == ValidationMode::Full {
        ScriptAttestation::Full
    } else {
        ScriptAttestation::AssumeValid
    };
    if head_store.load_attestation(&head)? < required {
        return Err(refuse_finalized(
            "insufficient durable script attestation for the requested validation mode",
        ));
    }

    let restored = prepare_initial_state_with_engine(&config.data_dir, config.network)
        .map_err(|error| refuse_finalized(&error.to_string()))?;
    let (Some(tip), Some(engine)) = (&restored.initial.applied_tip, &restored.engine) else {
        return Err(refuse_finalized("no complete canonical checkpoint"));
    };
    // Require a checkpoint at the durable head. Retirement never depends
    // on a speculative replay from an earlier snapshot or a cold rebuild.
    if restored.initial.resume_source != ResumeSource::Checkpoint
        || (tip.height, tip.hash, tip.chain_tx_count.to_wire())
            != (head.height, head.tip, head.chain_tx_count)
        || !restored
            .initial
            .tree
            .node_at_height_from(tip.tip_id, pin.height)
            .and_then(|id| restored.initial.tree.node(id).ok())
            .is_some_and(|node| node.hash == pin.block_hash)
    {
        return Err(refuse_finalized(
            "checkpoint does not match the durable tip and anchored ancestry",
        ));
    }
    if tip.height == pin.height {
        let snapshot = engine.snapshot()?;
        let commitment = bitcoin_rs_storage::utxo::snapshot::hash_serialized_3_snapshot(
            snapshot.as_ref(),
            Some(pin.height),
        )
        .map_err(|error| refuse_finalized(&error.to_string()))?;
        if commitment != pin.hash_serialized || head.chain_tx_count != pin.chain_tx_count {
            return Err(refuse_finalized(
                "snapshot-base commitment or transaction count differs",
            ));
        }
    }
    Ok(Box::new(restored))
}

fn unsettled() -> StorageError {
    StorageError::IncompatibleData(
        "unfinished or failed AssumeUTXO activation; resolve it and finish validation on the previous release, restore a backup, or resync in a new directory".into(),
    )
}

fn refuse_finalized(reason: &str) -> StorageError {
    StorageError::IncompatibleData(format!(
        "cannot retire finalized AssumeUTXO: {reason}; on the previous release ensure the required validation level and publish a complete canonical checkpoint at the durable tip, or resync in a new directory"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::NodeState;
    use crate::test_support::TestError;
    use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network, hex};
    use bitcoin_rs_storage::RocksDbStore;
    use bitcoin_rs_storage::durable_head::SCRIPT_ATTESTATION_KEY;

    fn config(dir: &std::path::Path) -> NodeConfig {
        let mut config = NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.join("node");
        config.p2p.listen.clear();
        config
    }

    // RCV-09
    #[test]
    fn node_refuses_incomplete_epoch6_activation_before_starting() -> Result<(), TestError> {
        for scenario in 0..3 {
            let marker_only = scenario == 0;
            let tmp = tempfile::tempdir()?;
            let config = config(tmp.path());
            drop(NodeState::open(config.clone(), None)?);
            let database = config.data_dir.join("chainstate");
            let store = RocksDbStore::open(&database)?;
            let status = if scenario == 1 {
                AssumeUtxoDiskStatus::Validating {
                    base_height: 200,
                    base_hash: Hash256::default(),
                    expected_hash_serialized: Hash256::default(),
                    chain_tx_count: 201,
                    historical_height: 0,
                    historical_hash: Hash256::default(),
                    pending: None,
                    checkpoint: None,
                }
            } else {
                AssumeUtxoDiskStatus::Failed {
                    base_height: 200,
                    base_hash: Hash256::default(),
                    expected_hash_serialized: Hash256::default(),
                    actual_hash_serialized: Hash256::default(),
                }
            };
            let head = LegacyDurableHead {
                assumeutxo: status,
                commit_id: 1,
                height: 200,
                tip: Hash256::default(),
                chain_tx_count: 201,
                body_extent: None,
                undo_extent: None,
            };
            if marker_only {
                assert!(
                    store
                        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                        .is_none()
                );
                store.put(ColumnFamily::UtxoMeta, ACTIVATION_KEY, b"pending")?;
            } else {
                store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
            }
            store.flush()?;
            drop(store);

            let Err(error) = NodeState::open(config, None) else {
                panic!("unsettled activation opened");
            };
            assert!(
                error
                    .to_string()
                    .contains("unfinished or failed AssumeUTXO")
            );
            let store = RocksDbStore::open(&database)?;
            if marker_only {
                assert!(
                    store
                        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                        .is_none()
                );
                assert_eq!(
                    store
                        .get(ColumnFamily::UtxoMeta, ACTIVATION_KEY)?
                        .as_deref(),
                    Some(b"pending".as_slice())
                );
            } else {
                assert_eq!(
                    store
                        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                        .as_deref(),
                    Some(head.encode().as_slice())
                );
            }
        }
        Ok(())
    }

    // RCV-09, RCV-10
    #[test]
    fn finalized_epoch6_needs_attestation_and_a_real_checkpoint_before_retirement()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = config(dir.path());
        config.validation.mode = ValidationMode::Full;
        let state = NodeState::open(config.clone(), None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let blocks: Vec<String> = sonic_rs::from_str(include_str!(
            "../../../../../testdata/storage/fixtures/core-v2/blocks200.json"
        ))
        .unwrap_or_else(|error| panic!("invalid block fixture: {error}"));
        for line in blocks {
            let block = hex::hex_decode(&line)
                .unwrap_or_else(|error| panic!("invalid block fixture: {error}"));
            let image = BlockImage::from_raw(block.into())
                .unwrap_or_else(|error| panic!("invalid block bytes: {error}"));
            state.apply_block(&image)?;
        }
        assert!(state.publish_checkpoint()?.is_some());
        drop(state);

        let db = config.data_dir.join("chainstate");
        let store = RocksDbStore::open(&db)?;
        let raw = store
            .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
            .unwrap_or_else(|| panic!("durable head missing"));
        let mut legacy =
            LegacyDurableHead::decode(&raw).unwrap_or_else(|| panic!("invalid epoch 6 head"));
        let pin = Network::Regtest
            .assume_utxo_for_height(200)
            .unwrap_or_else(|| panic!("missing regtest anchor"));
        assert_eq!(legacy.tip, pin.block_hash);
        legacy.assumeutxo = AssumeUtxoDiskStatus::Finalized {
            base_height: pin.height,
            base_hash: pin.block_hash,
            validated_hash_serialized: pin.hash_serialized,
        };
        let attestation = store
            .get(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY)?
            .unwrap_or_else(|| panic!("canonical attestation missing"));
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &legacy.encode());
        batch.delete(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY);
        store.write_durable(batch)?;
        drop(store);

        let Err(error) = NodeState::open(config.clone(), None) else {
            panic!("unattested finalized head opened");
        };
        assert!(
            error
                .to_string()
                .contains("insufficient durable script attestation")
        );
        let store = RocksDbStore::open(&db)?;
        assert_eq!(
            store
                .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                .as_deref(),
            Some(legacy.encode().as_slice())
        );
        store.put(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY, &attestation)?;
        store.flush()?;
        drop(store);

        let root = config
            .data_dir
            .join(bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT);
        let current: bitcoin_rs_storage::checkpoint::CurrentV1 = sonic_rs::from_slice(
            &std::fs::read(root.join(bitcoin_rs_storage::checkpoint::CURRENT_FILE))?,
        )
        .unwrap_or_else(|error| panic!("invalid checkpoint fixture: {error}"));
        let image = root.join(current.directory).join("chainstate");
        let hidden = dir.path().join("detached-test-engine");
        std::fs::rename(&image, &hidden)?;
        let Err(error) = NodeState::open(config.clone(), None) else {
            panic!("finalized head opened without its checkpoint image");
        };
        assert!(
            error
                .to_string()
                .contains("cannot retire finalized AssumeUTXO")
        );
        let store = RocksDbStore::open(&db)?;
        assert_eq!(
            store
                .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                .as_deref(),
            Some(legacy.encode().as_slice())
        );
        drop(store);
        std::fs::rename(&hidden, &image)?;

        let resumed = NodeState::open(config.clone(), None)?;
        assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
        drop(resumed);
        let store = RocksDbStore::open(&db)?;
        assert_eq!(
            store
                .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
                .as_deref(),
            Some(raw.as_slice())
        );
        assert_eq!(
            store.get(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY)?,
            Some(attestation)
        );
        drop(store);
        assert_eq!(
            std::fs::read(config.data_dir.join("CURRENT_SCHEMA"))?,
            bitcoin_rs_storage::checkpoint::current_schema_bytes()
        );
        drop(NodeState::open(config, None)?);
        Ok(())
    }
}
