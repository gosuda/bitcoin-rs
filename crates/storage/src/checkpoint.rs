mod digest;
mod format;
pub mod fs;
mod load;
mod publish;

#[cfg(test)]
mod tests {
    use super::format::generation_name;
    use super::fs::CheckpointRoot;
    use super::load::read_current;
    use super::*;
    use bitcoin_rs_consensus::primitives::hex::hex_encode;

    use super::{
        CHECKPOINT_ROOT, COINSTATS_ARTIFACT_LEN, COINSTATS_CODEC, COINSTATS_FILE,
        COINSTATS_VERSION, CURRENT_FILE, CheckpointError, CheckpointFailpoint,
        CheckpointManifestV1, CheckpointReference, CheckpointRetention, CurrentV1, HEADER_CODEC,
        HEADERS_FILE, MANIFEST_FILE, MANIFEST_FORMAT, MANIFEST_VERSION, UTXO_CODEC, UTXO_VERSION,
        UtxoArtifactV1, commit_publication, fs::read_file,
    };
    use crate::test_support::{TestError, TestResult};
    use cap_std::ambient_authority;
    use sha2::{Digest, Sha256};
    use std::fs;
    use tempfile::tempdir;

    fn publish_fixture(
        data_dir: &cap_std::fs::Dir,
        failpoint: Option<CheckpointFailpoint>,
    ) -> Result<u64, CheckpointError> {
        publish_fixture_at(
            data_dir,
            CHECKPOINT_ROOT,
            CheckpointRetention::Replace,
            failpoint,
        )
        .map(|reference| reference.generation)
    }

    fn publish_fixture_at(
        data_dir: &cap_std::fs::Dir,
        root_name: &str,
        retention: CheckpointRetention,
        failpoint: Option<CheckpointFailpoint>,
    ) -> Result<CheckpointReference, CheckpointError> {
        let stage = begin_publication_at_with_failpoint(data_dir, root_name, retention, failpoint)?;
        let headers = b"headers";
        let utxo = b"utxo";
        let coinstats = {
            let coinstats_len = 820_usize;
            let mut bytes = Vec::with_capacity(coinstats_len);
            bytes.extend_from_slice(&COINSTATS_MAGIC);
            bytes.extend_from_slice(&COINSTATS_VERSION.to_le_bytes());
            bytes.extend_from_slice(&COINSTATS_PAYLOAD_LEN.to_le_bytes());
            bytes.resize(coinstats_len, 0);
            bytes
        };
        let ((), headers_digest) = stage.write_artifact_with_failpoints(
            HEADERS_FILE,
            CheckpointFailpoint::HeadersWrite,
            CheckpointFailpoint::HeadersSync,
            |writer| {
                writer.write_all(headers)?;
                Ok::<_, CheckpointError>(())
            },
        )?;
        let ((), utxo_digest) = stage.write_artifact_with_failpoints(
            "utxo-snapshot.dat",
            CheckpointFailpoint::UtxoWrite,
            CheckpointFailpoint::UtxoSync,
            |writer| {
                writer.write_all(utxo)?;
                Ok::<_, CheckpointError>(())
            },
        )?;
        let ((), coinstats_digest) = stage.write_artifact_with_failpoints(
            COINSTATS_FILE,
            CheckpointFailpoint::CoinStatsWrite,
            CheckpointFailpoint::CoinStatsSync,
            |writer| {
                writer.write_all(&coinstats)?;
                Ok::<_, CheckpointError>(())
            },
        )?;
        let identity = CheckpointIdentity {
            network: bitcoin_rs_consensus::primitives::Network::Regtest,
            genesis: bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block_hash(),
        };
        let manifest = CheckpointManifestV1 {
            format: MANIFEST_FORMAT.to_owned(),
            version: MANIFEST_VERSION,
            generation: stage.generation(),
            network: network_name(identity.network).to_owned(),
            network_magic: hex_encode(&identity.network.magic()),
            genesis_hash: identity.genesis.to_string_be(),
            applied_tip: CheckpointTipV1 {
                height: 0,
                hash: "00".repeat(32),
                chainwork: "00".repeat(32),
                chain_tx_count: 0,
            },
            best_header_tip: CheckpointTipV1 {
                height: 0,
                hash: "00".repeat(32),
                chainwork: "00".repeat(32),
                chain_tx_count: 0,
            },
            headers: HeadersArtifactV1 {
                file: HEADERS_FILE.to_owned(),
                codec: HEADER_CODEC.to_owned(),
                version: 1,
                bytes: headers_digest.bytes,
                sha256: hex_encode(&headers_digest.sha256),
                header_count: 0,
                best_chain_sha256: "00".repeat(32),
                applied_chain_sha256: "00".repeat(32),
            },
            utxo: Some(UtxoArtifactV1 {
                file: "utxo-snapshot.dat".to_owned(),
                codec: UTXO_CODEC.to_owned(),
                version: UTXO_VERSION,
                bytes: utxo_digest.bytes,
                sha256: hex_encode(&utxo_digest.sha256),
                record_count: 0,
                output_count: 0,
                muhash_trailer_sha256: "00".repeat(32),
            }),
            coinstats: CoinStatsArtifactV1 {
                file: COINSTATS_FILE.to_owned(),
                codec: COINSTATS_CODEC.to_owned(),
                version: COINSTATS_VERSION,
                bytes: coinstats_digest.bytes,
                sha256: hex_encode(&coinstats_digest.sha256),
                height: 0,
                total_amount: 0,
                bogo_size: 0,
                tx_count: 0,
                utxo_count: 0,
                muhash: "00".repeat(32),
            },
            engine: None,
        };
        commit_publication(stage, &manifest)
    }

    fn open_root(path: &std::path::Path) -> Result<cap_std::fs::Dir, std::io::Error> {
        cap_std::fs::Dir::open_ambient_dir(path, ambient_authority())
    }

    #[test]
    fn publication_replaces_current_and_cleans_previous_generation() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        assert_eq!(publish_fixture(&data, None)?, 1);
        assert_eq!(publish_fixture(&data, None)?, 2);
        let root = dir.path().join(CHECKPOINT_ROOT);
        let current: CurrentV1 = sonic_rs::from_slice(&fs::read(root.join(CURRENT_FILE))?)?;
        assert_eq!(current.generation, 2);
        assert!(!root.join(generation_name(1)).exists());
        let entries = fs::read_dir(root)?.collect::<Result<Vec<_>, _>>()?;
        assert!(!entries.iter().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".gen-") || name.starts_with(".CURRENT-")
        }));
        Ok(())
    }

    #[test]
    fn publication_failpoints_preserve_the_previous_current() -> TestResult {
        let failpoints = [
            CheckpointFailpoint::HeadersWrite,
            CheckpointFailpoint::HeadersSync,
            CheckpointFailpoint::UtxoWrite,
            CheckpointFailpoint::UtxoSync,
            CheckpointFailpoint::CoinStatsWrite,
            CheckpointFailpoint::CoinStatsSync,
            CheckpointFailpoint::ManifestWrite,
            CheckpointFailpoint::ManifestSync,
            CheckpointFailpoint::StageSync,
            CheckpointFailpoint::GenerationRename,
            CheckpointFailpoint::GenerationRootSync,
            CheckpointFailpoint::CurrentTempWrite,
            CheckpointFailpoint::CurrentTempSync,
            CheckpointFailpoint::CurrentRename,
            CheckpointFailpoint::CurrentRootSync,
        ];
        for failpoint in failpoints {
            let dir = tempdir()?;
            let data = open_root(dir.path())?;
            assert_eq!(publish_fixture(&data, None)?, 1);
            assert!(
                publish_fixture(&data, Some(failpoint)).is_err(),
                "{failpoint:?}"
            );
            let opened = open_current_checkpoint(&data)?;
            let CheckpointOpen::Selected {
                reference: current,
                generation_dir,
            } = opened
            else {
                panic!("failed publication lost CURRENT at {failpoint:?}");
            };
            assert!(current.generation == 1 || failpoint == CheckpointFailpoint::CurrentRootSync);
            let identity = CheckpointIdentity {
                network: bitcoin_rs_consensus::primitives::Network::Regtest,
                genesis: bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block_hash(),
            };
            let manifest = read_manifest(&generation_dir, &current, identity)?;
            verify_artifact(
                &generation_dir,
                &manifest.headers.file,
                manifest.headers.bytes,
                &manifest.headers.sha256,
            )?;
            if let Some(utxo) = &manifest.utxo {
                verify_artifact(&generation_dir, &utxo.file, utxo.bytes, &utxo.sha256)?;
            }
            verify_artifact(
                &generation_dir,
                &manifest.coinstats.file,
                manifest.coinstats.bytes,
                &manifest.coinstats.sha256,
            )?;
            assert!(publish_fixture(&data, None)? > 1);
            let entries =
                fs::read_dir(dir.path().join(CHECKPOINT_ROOT))?.collect::<Result<Vec<_>, _>>()?;
            assert!(!entries.iter().any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".gen-") || name.starts_with(".CURRENT-")
            }));
        }
        Ok(())
    }

    #[test]
    fn historical_publication_retains_head_generation_until_explicit_retirement() -> TestResult {
        for failpoint in [
            None,
            Some(CheckpointFailpoint::CurrentRename),
            Some(CheckpointFailpoint::CurrentRootSync),
        ] {
            let dir = tempdir()?;
            let data = open_root(dir.path())?;
            let accepted = publish_fixture_at(
                &data,
                HISTORICAL_CHECKPOINT_ROOT,
                CheckpointRetention::UntilReferenced,
                None,
            )?;
            let result = publish_fixture_at(
                &data,
                HISTORICAL_CHECKPOINT_ROOT,
                CheckpointRetention::UntilReferenced,
                failpoint,
            );
            assert_eq!(result.is_err(), failpoint.is_some());
            let CheckpointOpen::Selected {
                generation_dir,
                reference: current,
            } = open_checkpoint_generation_at(&data, HISTORICAL_CHECKPOINT_ROOT, accepted)?
            else {
                panic!("accepted generation missing");
            };
            let manifest = read_manifest(
                &generation_dir,
                &current,
                CheckpointIdentity {
                    network: bitcoin_rs_consensus::primitives::Network::Regtest,
                    genesis: bitcoin_rs_consensus::primitives::Network::Regtest
                        .genesis_block_hash(),
                },
            )?;
            if let Some(utxo) = &manifest.utxo {
                verify_artifact(&generation_dir, &utxo.file, utxo.bytes, &utxo.sha256)?;
            }
            drop(generation_dir);
            let replacement = publish_fixture_at(
                &data,
                HISTORICAL_CHECKPOINT_ROOT,
                CheckpointRetention::UntilReferenced,
                None,
            )?;
            assert!(
                dir.path()
                    .join(HISTORICAL_CHECKPOINT_ROOT)
                    .join(generation_name(accepted.generation))
                    .exists()
            );
            retire_checkpoint_generations_at(
                &data,
                HISTORICAL_CHECKPOINT_ROOT,
                replacement.generation,
            )?;
            assert!(
                open_checkpoint_generation_at(&data, HISTORICAL_CHECKPOINT_ROOT, accepted).is_err()
            );
            assert!(
                open_checkpoint_generation_at(&data, HISTORICAL_CHECKPOINT_ROOT, replacement)
                    .is_ok()
            );
        }
        Ok(())
    }

    #[test]
    fn clearing_checkpoint_namespace_preserves_unknown_entries_and_other_namespaces() -> TestResult
    {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        clear_checkpoint_generations_at(&data, HISTORICAL_CHECKPOINT_ROOT)?;
        publish_fixture(&data, None)?;
        for _ in 0..2 {
            publish_fixture_at(
                &data,
                HISTORICAL_CHECKPOINT_ROOT,
                CheckpointRetention::UntilReferenced,
                None,
            )?;
        }
        let root = dir.path().join(HISTORICAL_CHECKPOINT_ROOT);
        fs::create_dir(root.join(".gen-00000000000000000003.tmp"))?;
        fs::write(root.join(".CURRENT-00000000000000000003.tmp"), b"partial")?;
        fs::write(root.join("operator-notes"), b"keep")?;
        fs::create_dir(root.join("operator-backup"))?;
        for _ in 0..2 {
            clear_checkpoint_generations_at(&data, HISTORICAL_CHECKPOINT_ROOT)?;
            assert_eq!(fs::read_dir(&root)?.count(), 2);
            assert_eq!(fs::read(root.join("operator-notes"))?, b"keep");
            assert!(root.join("operator-backup").is_dir());
            assert!(matches!(
                open_current_checkpoint(&data)?,
                CheckpointOpen::Selected { .. }
            ));
        }
        Ok(())
    }

    #[test]
    fn generation_cleanup_recurses_only_inside_engine_image() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        let generation = publish_fixture(&data, None)?;
        let root = dir.path().join(CHECKPOINT_ROOT);
        let old = root.join(generation_name(generation));
        fs::create_dir_all(old.join("chainstate/segments/nested"))?;
        fs::write(old.join("chainstate/segments/nested/data"), b"engine")?;
        fs::create_dir(old.join("operator-backup"))?;
        fs::write(old.join("operator-backup/notes"), b"keep")?;
        #[cfg(unix)]
        {
            let external = dir.path().join("external");
            fs::create_dir(&external)?;
            fs::write(external.join("sentinel"), b"keep")?;
            std::os::unix::fs::symlink(&external, old.join("chainstate/link"))?;
        }
        publish_fixture(&data, None)?;
        assert!(!old.join("chainstate").exists());
        assert_eq!(fs::read(old.join("operator-backup/notes"))?, b"keep");
        #[cfg(unix)]
        assert_eq!(fs::read(dir.path().join("external/sentinel"))?, b"keep");
        fs::remove_dir_all(old.join("operator-backup"))?;
        publish_fixture(&data, None)?;
        assert!(!old.exists());
        Ok(())
    }

    #[test]
    fn direct_and_current_selection_share_publication_digest_validation() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        let reference =
            publish_fixture_at(&data, CHECKPOINT_ROOT, CheckpointRetention::Replace, None)?;
        let manifest_path = dir
            .path()
            .join(CHECKPOINT_ROOT)
            .join(generation_name(reference.generation))
            .join(MANIFEST_FILE);
        let mut bytes = fs::read(&manifest_path)?;
        bytes.push(b' ');
        fs::write(&manifest_path, bytes)?;
        for selection in [
            open_current_checkpoint(&data)?,
            open_checkpoint_generation_at(&data, CHECKPOINT_ROOT, reference)?,
        ] {
            let CheckpointOpen::Selected {
                generation_dir,
                reference,
            } = selection
            else {
                return Err(TestError::UnexpectedSuccess("missing selection"));
            };
            assert!(matches!(
                read_manifest(
                    &generation_dir,
                    &reference,
                    CheckpointIdentity {
                        network: bitcoin_rs_consensus::primitives::Network::Regtest,
                        genesis: bitcoin_rs_consensus::primitives::Network::Regtest
                            .genesis_block_hash(),
                    }
                ),
                Err(CheckpointError::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn current_and_manifest_validation_reject_tampering() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        publish_fixture(&data, None)?;
        let root_path = dir.path().join(CHECKPOINT_ROOT);
        let root = CheckpointRoot::open_existing(&data, CHECKPOINT_ROOT)?
            .ok_or(TestError::Missing("missing checkpoint root"))?;
        let current_path = root_path.join(CURRENT_FILE);
        let original_current = fs::read(&current_path)?;
        for mutation in 0..4 {
            fs::write(&current_path, &original_current)?;
            let mut current: CurrentV1 = sonic_rs::from_slice(&original_current)?;
            match mutation {
                0 => current.version += 1,
                1 => current.format.push_str("-wrong"),
                2 => current.directory.push_str("-wrong"),
                _ => current.manifest_sha256 = "zz".repeat(32),
            }
            fs::write(&current_path, sonic_rs::to_vec(&current)?)?;
            assert!(matches!(
                read_current(&root),
                Err(CheckpointError::Invalid(_))
            ));
        }
        fs::write(&current_path, &original_current)?;
        let current = read_current(&root)?.ok_or(TestError::Missing("missing CURRENT"))?;
        let generation = root.open_dir(&current.directory)?;
        let manifest_path = root_path.join(&current.directory).join(MANIFEST_FILE);
        let original_manifest = fs::read(&manifest_path)?;
        for mutation in 0..6 {
            fs::write(&manifest_path, &original_manifest)?;
            let mut manifest: CheckpointManifestV1 = sonic_rs::from_slice(&original_manifest)?;
            match mutation {
                0 => {
                    let stale = current.clone();
                    fs::write(&manifest_path, b"stale")?;
                    assert!(
                        read_manifest(
                            &generation,
                            &stale.reference()?,
                            CheckpointIdentity {
                                network: bitcoin_rs_consensus::primitives::Network::Regtest,
                                genesis: bitcoin_rs_consensus::primitives::Network::Regtest
                                    .genesis_block_hash(),
                            }
                        )
                        .is_err()
                    );
                    continue;
                }
                1 => manifest.version += 1,
                2 => manifest.format.push_str("-wrong"),
                3 => manifest.generation += 1,
                4 => manifest.network.push_str("-wrong"),
                _ => manifest.genesis_hash.push_str("-wrong"),
            }
            let bytes = sonic_rs::to_vec(&manifest)?;
            fs::write(&manifest_path, &bytes)?;
            let mut authenticated = current.clone();
            authenticated.manifest_sha256 = hex_encode(&Sha256::digest(&bytes));
            assert!(matches!(
                read_manifest(
                    &generation,
                    &authenticated.reference()?,
                    CheckpointIdentity {
                        network: bitcoin_rs_consensus::primitives::Network::Regtest,
                        genesis: bitcoin_rs_consensus::primitives::Network::Regtest
                            .genesis_block_hash(),
                    }
                ),
                Err(CheckpointError::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn artifact_and_coinstats_validation_preserves_protocol_bounds() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        publish_fixture(&data, None)?;
        let root = CheckpointRoot::open_existing(&data, CHECKPOINT_ROOT)?
            .ok_or(TestError::Missing("missing checkpoint root"))?;
        let current = read_current(&root)?.ok_or(TestError::Missing("missing CURRENT"))?;
        let generation = root.open_dir(&current.directory)?;
        assert!(matches!(
            verify_artifact(&generation, HEADERS_FILE, 1, &"00".repeat(32)),
            Err(CheckpointError::Invalid(_))
        ));
        assert!(matches!(
            verify_artifact(&generation, HEADERS_FILE, 7, &"00".repeat(32)),
            Err(CheckpointError::Invalid(_))
        ));
        assert!(require_filename("nested/headers-v1.dat", HEADERS_FILE).is_err());
        let mut payload = vec![0; 820_usize];
        payload[..8].copy_from_slice(&COINSTATS_MAGIC);
        payload[8..12].copy_from_slice(&COINSTATS_VERSION.to_le_bytes());
        payload[12..16].copy_from_slice(&COINSTATS_PAYLOAD_LEN.to_le_bytes());
        assert_eq!(coinstats_artifact_payload(&payload)?.len(), 804);
        payload[12..16].copy_from_slice(&0_u32.to_le_bytes());
        assert!(coinstats_artifact_payload(&payload).is_err());
        payload[12..16].copy_from_slice(&COINSTATS_PAYLOAD_LEN.to_le_bytes());
        payload[8..12].copy_from_slice(&(COINSTATS_VERSION + 1).to_le_bytes());
        assert!(coinstats_artifact_payload(&payload).is_err());
        payload[8..12].copy_from_slice(&COINSTATS_VERSION.to_le_bytes());
        payload[..8].fill(0);
        assert!(coinstats_artifact_payload(&payload).is_err());
        assert!(coinstats_artifact_payload(&payload[..819]).is_err());
        Ok(())
    }

    #[test]
    fn transient_checkpoint_io_is_not_classified_as_incompatible() {
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "checkpoint locked");
        let CheckpointLoadError::Io(error) = classify_checkpoint_io(error) else {
            panic!("transient checkpoint I/O was classified as corruption");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_entries_and_symlinks_are_never_deleted() -> TestResult {
        use std::os::unix::fs::symlink;

        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        publish_fixture(&data, None)?;
        let root = dir.path().join(CHECKPOINT_ROOT);
        let unknown = root.join("operator-note");
        fs::write(&unknown, b"keep")?;
        let linked = root.join("gen-18446744073709551615");
        symlink(dir.path().join("outside"), &linked)?;
        fs::create_dir(root.join("gen-00000000000000000088"))?;
        fs::create_dir(root.join(".gen-18446744073709551615.tmp"))?;
        fs::write(root.join(".CURRENT-00000000000000000066.tmp"), b"stale")?;

        publish_fixture(&data, None)?;
        assert!(unknown.exists());
        assert!(fs::symlink_metadata(linked)?.file_type().is_symlink());
        assert!(!root.join("gen-00000000000000000088").exists());
        assert!(!root.join(".gen-18446744073709551615.tmp").exists());
        assert!(!root.join(".CURRENT-00000000000000000066.tmp").exists());
        Ok(())
    }

    #[test]
    fn commit_rejects_manifest_for_wrong_generation() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        let stage = begin_publication_with_failpoint(&data, None)?;
        let generation = stage.generation();
        let manifest: CheckpointManifestV1 = sonic_rs::from_value(&sonic_rs::json!({
            "format": MANIFEST_FORMAT,
            "version": MANIFEST_VERSION,
            "generation": generation + 1,
            "network": "regtest",
            "network_magic": hex_encode(&bitcoin_rs_consensus::primitives::Network::Regtest.magic()),
            "genesis_hash": bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block_hash().to_string_be(),
            "applied_tip": { "height": 0, "hash": "00".repeat(32), "chainwork": "00".repeat(32), "chain_tx_count": 0 },
            "best_header_tip": { "height": 0, "hash": "00".repeat(32), "chainwork": "00".repeat(32), "chain_tx_count": 0 },
            "headers": { "file": HEADERS_FILE, "codec": HEADER_CODEC, "version": 1, "bytes": 0, "sha256": "00".repeat(32), "header_count": 0, "best_chain_sha256": "00".repeat(32), "applied_chain_sha256": "00".repeat(32) },
            "utxo": { "file": "utxo-snapshot.dat", "codec": UTXO_CODEC, "version": UTXO_VERSION, "bytes": 0, "sha256": "00".repeat(32), "record_count": 0, "output_count": 0, "muhash_trailer_sha256": "00".repeat(32) },
            "coinstats": { "file": COINSTATS_FILE, "codec": COINSTATS_CODEC, "version": COINSTATS_VERSION, "bytes": COINSTATS_ARTIFACT_LEN, "sha256": "00".repeat(32), "height": 0, "total_amount": 0, "bogo_size": 0, "tx_count": 0, "utxo_count": 0, "muhash": "00".repeat(32) }
        }))?;
        assert!(matches!(
            commit_publication(stage, &manifest),
            Err(CheckpointError::Invalid(message)) if message.contains("does not match staged generation")
        ));
        assert!(matches!(
            open_current_checkpoint(&data)?,
            CheckpointOpen::Cold
        ));
        Ok(())
    }

    fn assert_schema_refusal(error: std::io::Error, reason_tokens: &[&str]) {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let message = error.to_string();
        assert!(
        message.ends_with(
            "; convert it with bitcoin-rs-storage-convert --from <old> --to <new>, or resync into a new datadir"
        ),
        "refusal message must end with operator conversion guidance: {message}"
    );
        for token in reason_tokens {
            assert!(
                message.contains(token),
                "refusal message must contain {token:?}: {message}"
            );
        }
    }

    #[test]
    fn format_and_schema_helpers_round_trip() -> TestResult {
        assert_eq!(HEADER_CODEC, "bitcoin-rs-canonical-headers");
        assert_eq!(UTXO_CODEC, "bitcoin-rs-utxo-spendable-v1");
        assert_eq!(COINSTATS_CODEC, "bitcoin-rs-coinstats-v1");
        assert_eq!(CURRENT_FORMAT, "bitcoin-rs-chainstate-current");
        assert_eq!(MANIFEST_FORMAT, "bitcoin-rs-chainstate-checkpoint");
        assert_eq!(generation_name(7), "gen-00000000000000000007");
        let bytes = [0_u8, 1, 0xfe, 0xff];
        assert_eq!(decode_hex::<4>(&hex_encode(&bytes))?, bytes);
        assert_eq!(hex_encode(&bytes), "0001feff");
        for invalid in ["0001FEFF", "0001fe", "0001feffff", "0001fegf"] {
            assert!(decode_hex::<4>(invalid).is_err(), "accepted {invalid}");
        }
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        ensure_current_schema(&data)?;
        assert_eq!(read_file(&data, CURRENT_SCHEMA_FILE, 16)?, b"9\n");
        let mut oversized = data.create("oversized")?;
        oversized.write_all(&[0_u8; 17])?;
        oversized.sync_all()?;
        assert!(matches!(
            read_file(&data, "oversized", 16),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData
        ));
        data.remove_file(CURRENT_SCHEMA_FILE)?;
        for epoch in [
            b"0\n", b"1\n", b"2\n", b"3\n", b"4\n", b"5\n", b"6\n", b"7\n", b"8\n",
        ] {
            let mut stale_schema = data.create(CURRENT_SCHEMA_FILE)?;
            stale_schema.write_all(epoch)?;
            stale_schema.sync_all()?;
            let error = match ensure_current_schema(&data) {
                Ok(()) => {
                    return Err(TestError::UnexpectedSuccess(
                        "stale schema epoch must be refused",
                    ));
                }
                Err(error) => error,
            };
            assert_schema_refusal(error, &["CURRENT_SCHEMA", "schema epoch"]);
            assert_eq!(read_file(&data, CURRENT_SCHEMA_FILE, 16)?, epoch);
        }
        Ok(())
    }

    // RCV-09
    #[test]
    fn schema_init_exempts_only_a_regular_lock_file() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        {
            let mut lock = data.create(super::fs::DATA_DIR_LOCK_FILE)?;
            lock.write_all(b"locked")?;
            lock.sync_all()?;
        }
        ensure_current_schema(&data)?;
        assert_eq!(read_file(&data, CURRENT_SCHEMA_FILE, 16)?, b"9\n");
        {
            let mut other = data.create("other")?;
            other.write_all(b"data")?;
            other.sync_all()?;
        }
        data.remove_file(CURRENT_SCHEMA_FILE)?;
        let error = match ensure_current_schema(&data) {
            Ok(()) => {
                return Err(TestError::UnexpectedSuccess(
                    "unmarked datadir with other entry must be refused",
                ));
            }
            Err(error) => error,
        };
        assert_schema_refusal(error, &["CURRENT_SCHEMA", "epoch 0"]);
        assert_eq!(read_file(&data, "other", 16)?, b"data");
        assert!(matches!(
            read_file(&data, CURRENT_SCHEMA_FILE, 16),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        ));
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        data.create_dir(super::fs::DATA_DIR_LOCK_FILE)?;
        let error = match ensure_current_schema(&data) {
            Ok(()) => {
                return Err(TestError::UnexpectedSuccess(
                    "directory lock path must be refused",
                ));
            }
            Err(error) => error,
        };
        assert_schema_refusal(error, &["CURRENT_SCHEMA", "epoch 0"]);
        assert!(matches!(
            read_file(&data, CURRENT_SCHEMA_FILE, 16),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        ));
        Ok(())
    }

    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox",
        windows
    ))]
    #[test]
    fn rename_noreplace_refuses_escape_but_keeps_same_dir_renames() -> TestResult {
        use std::io::Write as _;

        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        let root = CheckpointRoot::open_or_create(&data, CHECKPOINT_ROOT)?;

        root.create_dir("stage-a")?;
        super::fs::rename_noreplace(root.dir(), "stage-a", "stage-b")?;
        assert!(root.entry_exists("stage-b")?);
        assert!(!root.entry_exists("stage-a")?);

        let mut operator = root.create_file("operator-notes")?;
        operator.write_all(b"keep")?;
        drop(operator);

        root.create_dir("victim")?;
        let hostile_destinations = [
            "..",
            ".",
            "",
            "/",
            "/tmp/checkpoint-escape",
            "../escape",
            "a/b",
            "a/../b",
            "link/",
            "sub/CURRENT",
            ".hidden/../escape",
        ];
        for hostile in hostile_destinations {
            let error = match super::fs::rename_noreplace(root.dir(), "victim", hostile) {
                Ok(()) => panic!("destination {hostile:?} was accepted"),
                Err(error) => error,
            };
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidInput,
                "destination {hostile:?}"
            );
        }
        assert!(
            root.entry_exists("victim")?,
            "rejected destinations must not consume the source"
        );

        for hostile in ["../victim", "/tmp/victim", "a/b", "", ".", "..", "link/"] {
            let error = match super::fs::rename_noreplace(root.dir(), hostile, "fresh-dest") {
                Ok(()) => panic!("source {hostile:?} was accepted"),
                Err(error) => error,
            };
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidInput,
                "source {hostile:?}"
            );
        }
        assert!(!root.entry_exists("fresh-dest")?);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.path().join("outside-real");
            fs::create_dir(&outside)?;
            let root_path = dir.path().join(CHECKPOINT_ROOT);
            symlink(&outside, root_path.join("link"))?;
            let error = match super::fs::rename_noreplace(root.dir(), "victim", "link/escape") {
                Ok(()) => panic!("symlink-intermediate destination was accepted"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            let error = match super::fs::rename_noreplace(root.dir(), "link/escape", "fresh-dest") {
                Ok(()) => panic!("symlink-intermediate source was accepted"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                !outside.join("escape").exists(),
                "rename escaped through the symlink"
            );
            assert_eq!(
                fs::read(root_path.join("operator-notes"))?,
                b"keep",
                "operator data must survive"
            );
        }

        let collision = match super::fs::rename_noreplace(root.dir(), "victim", "operator-notes") {
            Ok(()) => panic!("rename onto operator data was accepted"),
            Err(collision) => collision,
        };
        assert_eq!(collision.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(root.entry_exists("victim")?);
        assert!(root.entry_exists("operator-notes")?);
        assert_eq!(
            fs::read(dir.path().join(CHECKPOINT_ROOT).join("operator-notes"))?,
            b"keep",
            "operator data must survive collision"
        );

        assert!(!dir.path().join("escape").exists());
        assert!(!dir.path().join("tmp").join("checkpoint-escape").exists());
        super::fs::rename_noreplace(root.dir(), "victim", "victim-promoted")?;
        assert!(root.entry_exists("victim-promoted")?);
        Ok(())
    }

    #[test]
    fn open_file_reads_regular_file() -> TestResult {
        use std::io::Read as _;

        let dir = tempdir()?;
        std::fs::write(dir.path().join("artifact.dat"), b"checkpoint-bytes")?;
        let cap_dir = open_root(dir.path())?;

        let mut file = super::fs::open_file(&cap_dir, "artifact.dat")?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"checkpoint-bytes");
        assert_eq!(
            read_file(&cap_dir, "artifact.dat", 1024)?,
            b"checkpoint-bytes"
        );

        let missing = match super::fs::open_file(&cap_dir, "missing.dat") {
            Err(error) => error,
            Ok(_) => {
                return Err(TestError::UnexpectedSuccess(
                    "opening a missing checkpoint entry must fail",
                ));
            }
        };
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_file_refuses_directory_entry() -> TestResult {
        let dir = tempdir()?;
        std::fs::create_dir(dir.path().join("gen-1"))?;
        let cap_dir = open_root(dir.path())?;

        let error = match super::fs::open_file(&cap_dir, "gen-1") {
            Err(error) => error,
            Ok(_) => {
                return Err(TestError::UnexpectedSuccess(
                    "opening a directory as a checkpoint entry must fail",
                ));
            }
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_file_refuses_fifo_without_blocking() -> TestResult {
        use std::os::unix::fs::FileTypeExt as _;

        let dir = tempdir()?;
        let fifo_path = dir.path().join("fifo.dat");
        let created = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()?;
        assert!(created.success(), "create isolated Unix FIFO");

        let cap_dir = open_root(dir.path())?;
        let worker_dir = cap_dir.try_clone()?;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let result = super::fs::open_file(&worker_dir, "fifo.dat").map(|_| ());
            let _ = sender.send(result.map_err(|error| error.kind()));
        });
        let observed = receiver.recv_timeout(std::time::Duration::from_secs(5));
        let rescue = if observed.is_err() {
            use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
            let mut options = cap_std::fs::OpenOptions::new();
            options
                .read(true)
                .write(true)
                .follow(FollowSymlinks::No)
                .nonblock(true);
            Some(cap_dir.open_with("fifo.dat", &options)?)
        } else {
            None
        };
        worker
            .join()
            .map_err(|_| TestError::WorkerPanicked("checkpoint open worker panicked"))?;
        drop(rescue);
        assert_eq!(
            observed
                .map_err(|_| TestError::Blocked("opening a substituted FIFO must not block"))?,
            Err(std::io::ErrorKind::InvalidData)
        );
        assert!(
            std::fs::symlink_metadata(&fifo_path)?.file_type().is_fifo(),
            "substituted FIFO is preserved, not consumed"
        );
        Ok(())
    }

    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox",
        windows
    ))]
    #[test]
    fn rename_noreplace_refuses_an_existing_destination_and_keeps_both_files() -> TestResult {
        let dir = tempdir()?;
        let data = open_root(dir.path())?;
        fs::write(dir.path().join("staged"), b"new")?;
        fs::write(dir.path().join("taken"), b"operator")?;

        let error = super::fs::rename_noreplace(&data, "staged", "taken")
            .err()
            .ok_or(TestError::Missing("rename over an existing file must fail"))?;
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(dir.path().join("taken"))?, b"operator");
        assert_eq!(fs::read(dir.path().join("staged"))?, b"new");

        super::fs::rename_noreplace(&data, "staged", "free")?;
        assert_eq!(fs::read(dir.path().join("free"))?, b"new");
        assert!(!dir.path().join("staged").exists());
        Ok(())
    }

    #[test]
    fn nonempty_write_ahead_log_refuses_digest() -> TestResult {
        let dir = tempdir()?;
        let image_path = dir.path().join("chainstate");
        std::fs::create_dir_all(&image_path)?;
        std::fs::write(image_path.join("000008.sst"), b"table")?;
        std::fs::write(image_path.join("000009.log"), b"unflushed")?;
        let image = open_root(&image_path)?;
        let Err(CheckpointError::Invalid(_)) = super::digest::digest_engine_dir(&image) else {
            return Err(TestError::Missing(
                "digest accepted a WAL carrying unflushed writes",
            ));
        };
        Ok(())
    }

    #[test]
    fn engine_manifest_byte_change_requires_resync() -> TestResult {
        let live_temp = tempfile::tempdir()?;
        let store = crate::RocksDbStore::open(live_temp.path().join("db"))?;
        {
            use crate::KvStore as _;
            use crate::utxo::record::{OwnedUtxoOut, UtxoRecord};
            use bitcoin_rs_consensus::primitives::Hash256;
            let txid = Hash256::from_le_bytes(&[7; 32]);
            let coin = UtxoRecord::from_owned_outputs(
                txid,
                &[OwnedUtxoOut {
                    vout: 0,
                    value: 1,
                    script_pubkey: vec![0x51],
                    coinbase: false,
                    height: 1,
                }],
            )
            .map_err(|error| crate::StorageError::IncompatibleData(error.to_string()))?;
            let mut batch = store.new_batch();
            batch.put(
                crate::ColumnFamily::Coins,
                &txid.to_le_bytes(),
                coin.bytes(),
            );
            store.write(batch)?;
        }
        let image_temp = tempfile::tempdir()?;
        let image_path = image_temp.path().join("chainstate");
        {
            use crate::KvStore as _;
            store.checkpoint(&image_path)?;
        }
        drop(store);
        let image = open_root(&image_path)?;
        let artifact = super::digest::digest_engine_dir(&image)?;
        let manifest_name = artifact
            .files
            .iter()
            .find(|file| file.file.starts_with("MANIFEST-"))
            .ok_or(TestError::Missing("checkpoint image has no manifest"))?
            .file
            .clone();
        let manifest_path = image_path.join(&manifest_name);
        let mut bytes = fs::read(&manifest_path)?;
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x01;
        fs::write(&manifest_path, &bytes)?;
        let Err(CheckpointError::Invalid(_)) =
            super::digest::verify_engine_artifact(&image, &artifact)
        else {
            return Err(TestError::Missing(
                "mutated engine manifest passed verification",
            ));
        };
        Ok(())
    }
}
pub use digest::{ENGINE_IMAGE_DIR, digest_engine_dir, verify_engine_artifact};
pub use format::{decode_hex, network_name};
pub use fs::{
    CURRENT_SCHEMA_FILE, CURRENT_SCHEMA_VERSION, create_file, current_schema_bytes,
    ensure_current_schema, open_data_dir, read_file, sync_dir,
};
pub use load::open_checkpoint_generation_at;
pub use load::open_current_checkpoint_at;
pub use publish::begin_publication_at;
#[cfg(any(test, feature = "test-seam"))]
pub use publish::begin_publication_at_with_failpoint;
pub use publish::clear_checkpoint_generations_at;
pub use publish::retire_checkpoint_generations_at;
pub fn open_checkpoint_store(
    dir: &std::path::Path,
) -> Result<std::sync::Arc<dyn crate::KvStore>, crate::StorageError> {
    #[cfg(any(test, feature = "test-seam"))]
    if dir.join(crate::memory_kv::MEMORY_KV_FILE).exists() {
        return Ok(std::sync::Arc::new(
            crate::memory_kv::MemoryKvStore::open_checkpoint(dir)?,
        ));
    }
    if let Some(backend) = crate::detect_engine(dir)? {
        match backend {
            crate::StorageBackend::RocksDb => {
                return Ok(std::sync::Arc::new(crate::RocksDbStore::open(dir)?));
            }
            #[cfg(feature = "surrealkv")]
            crate::StorageBackend::SurrealKv => {
                return Ok(std::sync::Arc::new(crate::SurrealKvStore::open(dir)?));
            }
            #[cfg(not(feature = "surrealkv"))]
            crate::StorageBackend::SurrealKv => {
                return Err(crate::StorageError::Backend(
                    "surrealkv feature not enabled".into(),
                ));
            }
            #[cfg(feature = "mdbx")]
            crate::StorageBackend::Mdbx => {
                return Ok(std::sync::Arc::new(crate::MdbxStore::open(dir)?));
            }
            #[cfg(not(feature = "mdbx"))]
            crate::StorageBackend::Mdbx => {
                return Err(crate::StorageError::Backend(
                    "mdbx feature not enabled".into(),
                ));
            }
        }
    }
    Err(crate::StorageError::IncompatibleData(
        "unrecognized checkpoint store".into(),
    ))
}

use cap_std::fs::File;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufWriter, Write};
use thiserror::Error;

pub const CHECKPOINT_ROOT: &str = "chainstate-checkpoints";
pub const HISTORICAL_CHECKPOINT_ROOT: &str = "assumeutxo-historical-checkpoints";
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckpointReference {
    pub generation: u64,
    pub manifest_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum CheckpointRetention {
    Replace,
    UntilReferenced,
}
pub const CURRENT_FILE: &str = "CURRENT";
pub const MANIFEST_FILE: &str = "manifest-v1.json";
pub const HEADERS_FILE: &str = "headers-v1.dat";
pub const COINSTATS_FILE: &str = "coinstats-v1.dat";
pub const CURRENT_FORMAT: &str = "bitcoin-rs-chainstate-current";
pub const MANIFEST_FORMAT: &str = "bitcoin-rs-chainstate-checkpoint";
pub const HEADER_CODEC: &str = "bitcoin-rs-canonical-headers";
pub const UTXO_CODEC: &str = "bitcoin-rs-utxo-spendable-v1";
pub const COINSTATS_CODEC: &str = "bitcoin-rs-coinstats-v1";
pub const CURRENT_VERSION: u32 = 1;
pub const MANIFEST_VERSION: u32 = 1;
pub const UTXO_VERSION: u32 = 4;
pub const COINSTATS_VERSION: u32 = 1;
pub const COINSTATS_MAGIC: [u8; 8] = *b"BRSSTAT\0";
/// `CoinStats` payload length in bytes, excluding its 16-byte header.
pub const COINSTATS_PAYLOAD_LEN: u32 = 804;
pub const COINSTATS_ARTIFACT_LEN: u64 = 820;
pub(crate) const MAX_CHECKPOINT_PAYLOAD_BYTES: u64 = 64_u64 * 1024 * 1024 * 1024;
pub(crate) const MAX_CHECKPOINT_METADATA_BYTES: u64 = 1024 * 1024;
const CHECKPOINT_WRITE_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentV1 {
    pub format: String,
    pub version: u32,
    pub generation: u64,
    pub directory: String,
    pub manifest_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointTipV1 {
    pub height: u32,
    /// Big-endian block hash encoded as lowercase hex.
    pub hash: String,
    /// Chainwork encoded as lowercase hex.
    pub chainwork: String,
    pub chain_tx_count: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadersArtifactV1 {
    pub file: String,
    pub codec: String,
    pub version: u32,
    pub bytes: u64,
    pub sha256: String,
    pub header_count: u64,
    pub best_chain_sha256: String,
    pub applied_chain_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoArtifactV1 {
    pub file: String,
    pub codec: String,
    pub version: u32,
    pub bytes: u64,
    pub sha256: String,
    pub record_count: u64,
    pub output_count: u64,
    pub muhash_trailer_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineFileV1 {
    /// Engine image file path relative to the image directory, `/`-separated.
    pub file: String,
    /// Content bytes of the file.
    pub bytes: u64,
    /// SHA-256 of the file content encoded as lowercase hex.
    pub sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineArtifactV1 {
    /// Directory holding the engine image, relative to the generation dir.
    pub dir: String,
    /// Total content bytes of every recorded image file.
    pub bytes: u64,
    /// SHA-256 over the sorted per-file records, encoded as lowercase hex.
    pub sha256: String,
    /// One record per image file, sorted by `file`.
    pub files: Vec<EngineFileV1>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoinStatsArtifactV1 {
    pub file: String,
    pub codec: String,
    pub version: u32,
    pub bytes: u64,
    pub sha256: String,
    pub height: u32,
    /// Total value of unspent outputs in satoshis.
    pub total_amount: u64,
    pub bogo_size: u64,
    pub tx_count: u64,
    pub utxo_count: u64,
    /// `MuHash` value encoded as lowercase hex.
    pub muhash: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointManifestV1 {
    pub format: String,
    pub version: u32,
    pub generation: u64,
    pub network: String,
    /// Network magic encoded as lowercase hex.
    pub network_magic: String,
    /// Genesis block hash encoded as lowercase hex.
    pub genesis_hash: String,
    pub applied_tip: CheckpointTipV1,
    pub best_header_tip: CheckpointTipV1,
    pub headers: HeadersArtifactV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utxo: Option<UtxoArtifactV1>,
    pub coinstats: CoinStatsArtifactV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineArtifactV1>,
}

#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("checkpoint I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("checkpoint JSON failed: {0}")]
    Json(#[from] sonic_rs::Error),
    #[error("checkpoint invariant failed: {0}")]
    Invalid(String),
    #[error("checkpoint storage error: {0}")]
    Storage(#[from] crate::StorageError),
}
#[derive(Debug, Error)]
pub enum CheckpointLoadError {
    #[error(
        "corrupt current-schema checkpoint: {0}; remove or replace the datadir and restart to perform a full resync"
    )]
    Corrupt(String),
    #[error(
        "checkpoint generation {generation} carries a utxo payload written by an earlier build, which this build refuses; run bitcoin-rs-storage-convert to convert the datadir"
    )]
    UtxoPayloadRetired { generation: u64 },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
#[cfg(any(test, feature = "test-seam"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointFailpoint {
    HeadersWrite,
    HeadersSync,
    UtxoWrite,
    UtxoSync,
    CoinStatsWrite,
    CoinStatsSync,
    ManifestWrite,
    ManifestSync,
    StageSync,
    GenerationRename,
    GenerationRootSync,
    CurrentTempWrite,
    CurrentTempSync,
    CurrentRename,
    CurrentRootSync,
}
pub(crate) struct GenerationPaths {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox",
        windows
    ))]
    pub staging: String,
    pub final_dir: String,
    pub current_temp: String,
    pub directory: String,
}
pub(crate) struct HashingWriter<'a> {
    file: BufWriter<&'a mut File>,
    hasher: Sha256,
    bytes: u64,
    #[cfg(any(test, feature = "test-seam"))]
    fail: bool,
}
impl<'a> HashingWriter<'a> {
    pub(crate) fn new(
        file: &'a mut File,
        #[cfg(any(test, feature = "test-seam"))] configured: Option<CheckpointFailpoint>,
        #[cfg(any(test, feature = "test-seam"))] boundary: Option<CheckpointFailpoint>,
    ) -> Self {
        Self {
            file: BufWriter::with_capacity(CHECKPOINT_WRITE_BUFFER_SIZE, file),
            hasher: Sha256::new(),
            bytes: 0,
            #[cfg(any(test, feature = "test-seam"))]
            fail: configured.is_some() && configured == boundary,
        }
    }

    pub(crate) fn finish(mut self) -> std::io::Result<(u64, [u8; 32])> {
        self.file.flush()?;
        Ok((self.bytes, self.hasher.finalize().into()))
    }
}
impl Write for HashingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        #[cfg(any(test, feature = "test-seam"))]
        if self.fail {
            return Err(std::io::Error::from_raw_os_error(28));
        }
        let written = self.file.write(bytes)?;
        self.hasher.update(&bytes[..written]);
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(written).map_err(std::io::Error::other)?)
            .ok_or_else(|| std::io::Error::other("checkpoint byte count overflow"))?;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointIdentity {
    pub network: bitcoin_rs_consensus::primitives::Network,
    pub genesis: bitcoin_rs_consensus::primitives::Hash256,
}

pub use load::{
    CheckpointOpen, classify_checkpoint_error, classify_checkpoint_io, coinstats_artifact_payload,
    corrupt_checkpoint, open_current_checkpoint, read_manifest, require_filename, verify_artifact,
};
#[cfg(any(test, feature = "test-seam"))]
pub use publish::begin_publication_with_failpoint;
pub use publish::{ArtifactDigest, CheckpointStage, begin_publication, commit_publication};
