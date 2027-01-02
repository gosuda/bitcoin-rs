#![cfg(any(feature = "mdbx", feature = "surrealkv"))]

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use bitcoin_rs_consensus::primitives::{Hash256, Network};
use bitcoin_rs_storage::checkpoint::{
    CHECKPOINT_ROOT, COINSTATS_CODEC, COINSTATS_FILE, CURRENT_FILE, CURRENT_FORMAT,
    CURRENT_VERSION, CheckpointManifestV1, CheckpointTipV1, CoinStatsArtifactV1, CurrentV1,
    HEADER_CODEC, HEADERS_FILE, HeadersArtifactV1, MANIFEST_FILE, MANIFEST_FORMAT,
    MANIFEST_VERSION, digest_engine_dir, verify_engine_artifact,
};
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::memory_kv::MemoryKvStore;
use bitcoin_rs_storage::{ColumnFamily, KvStore, StorageBackend, detect_engine};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use tempfile::tempdir;

use super::support::error::{TestError, TestResult};
use super::support::harness::{
    ConversionReport, NamespaceReport, compute_oracle_digest, parse_report, recursive_dir_digest,
    run_converter,
};
use super::support::oracle::{
    FamilyRows, LEGACY_V4_STATUS_LEN, assert_block_reads_in_current_format,
    assert_independent_files_copied_and_ignored_skipped, encode_v4_durable_head,
    read_rocksdb_all_rows, read_store_all_rows, write_ignored_files, write_independent_files,
    write_rocksdb_namespace, write_schema_marker,
};

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sample_head(height: u32) -> DurableHead {
    DurableHead {
        commit_id: u64::from(height) + 1,
        height,
        tip: Hash256::from_le_bytes(&[0x42; 32]),
        chain_tx_count: u64::from(height) + 1,
        body_extent: None,
        undo_extent: Some((height, Hash256::from_le_bytes(&[0x42; 32]))),
    }
}

#[derive(Clone, Copy)]
enum CheckpointImage {
    RocksDb,
    Memory,
    MetadataOnly,
}

fn stage_checkpoint_generation(
    root: &Path,
    generation: u64,
    source_epoch: u32,
    image: CheckpointImage,
) -> TestResult<(DurableHead, [u8; 32])> {
    let dir_name = format!("gen-{generation:020}");
    let gen_dir = root.join(CHECKPOINT_ROOT).join(&dir_name);
    fs::create_dir_all(&gen_dir)?;
    let engine_dir = gen_dir.join("chainstate");

    let head = sample_head(10);
    let head_bytes: Vec<u8> = if source_epoch == 9 {
        encode_v4_durable_head(&head, &[0_u8; LEGACY_V4_STATUS_LEN]).to_vec()
    } else {
        head.encode().to_vec()
    };

    match image {
        CheckpointImage::Memory => {
            fs::create_dir_all(&engine_dir)?;
            let mem = MemoryKvStore::new();
            mem.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head_bytes)?;
            mem.put(
                ColumnFamily::Coins,
                &[0x77; 32],
                &[1, 0, 0, 0, 0x81, 0x11, 0, 3, 50, 5, 6],
            )?;
            mem.checkpoint(&engine_dir)?;
        }
        CheckpointImage::RocksDb => {
            let scratch = tempdir()?;
            let scratch_db = scratch.path().join("db");
            write_rocksdb_namespace(
                &scratch_db,
                &[
                    (
                        ColumnFamily::UtxoMeta,
                        vec![(DURABLE_HEAD_KEY.to_vec(), head_bytes)],
                    ),
                    (
                        ColumnFamily::Coins,
                        vec![(vec![0x77; 32], vec![1, 0, 0, 0, 0x81, 0x11, 0, 3, 50, 5, 6])],
                    ),
                ],
            )?;
            let store = bitcoin_rs_storage::RocksDbStore::open_with_cache(&scratch_db, 0)?;
            store.checkpoint(&engine_dir)?;
        }
        CheckpointImage::MetadataOnly => {}
    }

    let headers_bytes = vec![0xAA; 80];
    let coinstats_bytes = vec![0xBB; 820];
    fs::write(gen_dir.join(HEADERS_FILE), &headers_bytes)?;
    fs::write(gen_dir.join(COINSTATS_FILE), &coinstats_bytes)?;

    let engine_artifact = if matches!(image, CheckpointImage::MetadataOnly) {
        None
    } else {
        let cap_engine = Dir::open_ambient_dir(&engine_dir, ambient_authority())?;
        let artifact = digest_engine_dir(&cap_engine)
            .map_err(|error| TestError::Assertion(format!("digest checkpoint engine: {error}")))?;
        drop(cap_engine);
        Some(artifact)
    };

    let manifest = CheckpointManifestV1 {
        format: MANIFEST_FORMAT.to_owned(),
        version: MANIFEST_VERSION,
        generation,
        network: "regtest".to_owned(),
        network_magic: hex_lower(&Network::Regtest.magic()),
        genesis_hash: Network::Regtest.genesis_block_hash().to_string_be(),
        applied_tip: CheckpointTipV1 {
            height: 10,
            hash: head.tip.to_string_be(),
            chainwork: "00".repeat(32),
            chain_tx_count: 11,
        },
        best_header_tip: CheckpointTipV1 {
            height: 10,
            hash: head.tip.to_string_be(),
            chainwork: "00".repeat(32),
            chain_tx_count: 11,
        },
        headers: HeadersArtifactV1 {
            file: HEADERS_FILE.to_owned(),
            codec: HEADER_CODEC.to_owned(),
            version: 2,
            bytes: u64::try_from(headers_bytes.len())?,
            sha256: hex_lower(&Sha256::digest(&headers_bytes)),
            header_count: 11,
            best_chain_sha256: "00".repeat(32),
            applied_chain_sha256: "00".repeat(32),
        },
        utxo: None,
        coinstats: CoinStatsArtifactV1 {
            file: COINSTATS_FILE.to_owned(),
            codec: COINSTATS_CODEC.to_owned(),
            version: 1,
            bytes: u64::try_from(coinstats_bytes.len())?,
            sha256: hex_lower(&Sha256::digest(&coinstats_bytes)),
            height: 10,
            total_amount: 5_000_000_000,
            bogo_size: 50,
            tx_count: 11,
            utxo_count: 1,
            muhash: "11".repeat(32),
        },
        engine: engine_artifact,
    };
    let manifest_bytes = sonic_rs::to_vec(&manifest)?;
    let manifest_sha256: [u8; 32] = Sha256::digest(&manifest_bytes).into();
    fs::write(gen_dir.join(MANIFEST_FILE), &manifest_bytes)?;

    let current = CurrentV1 {
        format: CURRENT_FORMAT.to_owned(),
        version: CURRENT_VERSION,
        generation,
        directory: dir_name,
        manifest_sha256: hex_lower(&manifest_sha256),
    };
    fs::write(
        root.join(CHECKPOINT_ROOT).join(CURRENT_FILE),
        sonic_rs::to_vec(&current)?,
    )?;
    Ok((head, manifest_sha256))
}

fn expected_checkpoint_rows(head: &DurableHead) -> Vec<FamilyRows> {
    ColumnFamily::ALL
        .iter()
        .map(|cf| {
            let rows = match cf {
                ColumnFamily::UtxoMeta => {
                    vec![(DURABLE_HEAD_KEY.to_vec(), head.encode().to_vec())]
                }
                ColumnFamily::Coins => {
                    vec![(vec![0x77; 32], vec![1, 0, 0, 0, 0x81, 0x11, 0, 3, 50, 5, 6])]
                }
                _ => Vec::new(),
            };
            (*cf, rows)
        })
        .collect()
}

fn assert_report_matches_rows(report: &NamespaceReport, rows: &[FamilyRows]) {
    assert_eq!(rows.len(), ColumnFamily::ALL.len());
    assert_eq!(report.families.len(), ColumnFamily::ALL.len());
    for ((cf, family_rows), family_report) in rows.iter().zip(report.families.iter()) {
        assert_eq!(family_report.family, cf.name());
        assert_eq!(family_report.row_count, family_rows.len() as u64);
        assert_eq!(family_report.digest, compute_oracle_digest(family_rows));
    }
}

#[cfg(feature = "surrealkv")]
fn read_surrealkv_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    let store = bitcoin_rs_storage::SurrealKvStore::open_with_cache(dir, 64 * 1024 * 1024)?;
    read_store_all_rows(&store)
}

#[cfg(not(feature = "surrealkv"))]
fn read_surrealkv_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    let _ = dir;
    Err(TestError::Assertion(
        "surrealkv rows requested without the surrealkv feature".into(),
    ))
}

#[cfg(feature = "mdbx")]
fn read_mdbx_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    let store = bitcoin_rs_storage::MdbxStore::open_with_cache(dir, 0)?;
    read_store_all_rows(&store)
}

#[cfg(not(feature = "mdbx"))]
fn read_mdbx_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    let _ = dir;
    Err(TestError::Assertion(
        "mdbx rows requested without the mdbx feature".into(),
    ))
}

fn read_engine_all_rows(dir: &Path, backend: StorageBackend) -> TestResult<Vec<FamilyRows>> {
    match backend {
        StorageBackend::RocksDb => read_rocksdb_all_rows(dir),
        StorageBackend::SurrealKv => read_surrealkv_all_rows(dir),
        StorageBackend::Mdbx => read_mdbx_all_rows(dir),
    }
}

fn read_memory_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    let bytes = fs::read(dir.join(bitcoin_rs_storage::memory_kv::MEMORY_KV_FILE))?;
    let store = MemoryKvStore::from_bytes(&bytes)?;
    read_store_all_rows(&store)
}

fn copy_engine_snapshot(source: &Path, destination: &Path) -> TestResult<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = destination.join(entry.file_name());
        if file_type.is_dir() {
            copy_engine_snapshot(&entry.path(), &target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            return Err(TestError::Assertion(format!(
                "unsupported engine entry '{}'",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn read_present_engine_rows(dir: &Path, backend: StorageBackend) -> TestResult<Vec<FamilyRows>> {
    if dir
        .join(bitcoin_rs_storage::memory_kv::MEMORY_KV_FILE)
        .is_file()
    {
        read_memory_all_rows(dir)
    } else {
        let snapshot = tempdir()?;
        copy_engine_snapshot(dir, snapshot.path())?;
        read_engine_all_rows(snapshot.path(), backend)
    }
}

fn assert_hop1_reports_match_intermediate(
    report: &ConversionReport,
    intermediate_root: &Path,
    intermediate: StorageBackend,
) -> TestResult<()> {
    for namespace_report in &report.namespaces {
        if namespace_report.engine == "empty" {
            assert!(namespace_report.families.is_empty());
            continue;
        }
        let rows = match namespace_report.namespace.as_str() {
            namespace @ ("chainstate" | "txindex") => {
                read_present_engine_rows(&intermediate_root.join(namespace), intermediate)?
            }
            namespace => {
                let checkpoint_prefix = format!("{CHECKPOINT_ROOT}/");
                let generation = namespace
                    .strip_prefix(&checkpoint_prefix)
                    .and_then(|rest| rest.strip_suffix("/chainstate"))
                    .ok_or_else(|| {
                        TestError::Assertion(format!(
                            "unexpected conversion report namespace {namespace}"
                        ))
                    })?;
                read_present_engine_rows(
                    &intermediate_root
                        .join(CHECKPOINT_ROOT)
                        .join(generation)
                        .join("chainstate"),
                    intermediate,
                )?
            }
        };
        assert_report_matches_rows(namespace_report, &rows);
    }
    Ok(())
}

fn verify_round_trip(intermediate: StorageBackend, use_memory_checkpoint: bool) -> TestResult<()> {
    let src_temp = tempdir()?;
    let mid_temp = tempdir()?;
    let dst_temp = tempdir()?;
    let src = src_temp.path();
    let mid = mid_temp.path().join("mid");
    let dst = dst_temp.path().join("final");

    write_schema_marker(src, 9)?;
    let indep = write_independent_files(src)?;
    write_ignored_files(src)?;

    let live_head = sample_head(12);
    let live_v4 = encode_v4_durable_head(&live_head, &[0_u8; LEGACY_V4_STATUS_LEN]);
    let expected_chainstate: Vec<FamilyRows> = vec![
        (
            ColumnFamily::UtxoMeta,
            vec![(DURABLE_HEAD_KEY.to_vec(), live_head.encode().to_vec())],
        ),
        (
            ColumnFamily::UndoData,
            vec![(b"u\x00\x00\x00\x0c".to_vec(), vec![3; 35])],
        ),
    ];
    let txindex_rows: Vec<FamilyRows> = vec![(
        ColumnFamily::BlockHeaders,
        vec![
            (b"header:00000001".to_vec(), vec![10_u8; 80]),
            (b"header:00000002".to_vec(), vec![11_u8; 80]),
        ],
    )];

    write_rocksdb_namespace(
        &src.join("chainstate"),
        &[
            (
                ColumnFamily::UtxoMeta,
                vec![(DURABLE_HEAD_KEY.to_vec(), live_v4.to_vec())],
            ),
            expected_chainstate[1].clone(),
        ],
    )?;
    write_rocksdb_namespace(&src.join("txindex"), &txindex_rows)?;
    let (ckpt_head, ckpt_manifest_sha256) = stage_checkpoint_generation(
        src,
        1,
        9,
        if use_memory_checkpoint {
            CheckpointImage::Memory
        } else {
            CheckpointImage::RocksDb
        },
    )?;
    stage_checkpoint_generation(src, 2, 9, CheckpointImage::MetadataOnly)?;
    let current = CurrentV1 {
        format: CURRENT_FORMAT.to_owned(),
        version: CURRENT_VERSION,
        generation: 1,
        directory: "gen-00000000000000000001".to_owned(),
        manifest_sha256: hex_lower(&ckpt_manifest_sha256),
    };
    fs::write(
        src.join(CHECKPOINT_ROOT).join(CURRENT_FILE),
        sonic_rs::to_vec(&current)?,
    )?;
    let src_ckpt_gen = src.join(CHECKPOINT_ROOT).join("gen-00000000000000000001");
    let src_meta_gen = src.join(CHECKPOINT_ROOT).join("gen-00000000000000000002");
    let src_headers_bytes = fs::read(src_ckpt_gen.join(HEADERS_FILE))?;
    let src_coinstats_bytes = fs::read(src_ckpt_gen.join(COINSTATS_FILE))?;
    let src_manifest_bytes = fs::read(src_ckpt_gen.join(MANIFEST_FILE))?;
    let src_meta_manifest_bytes = fs::read(src_meta_gen.join(MANIFEST_FILE))?;
    let src_meta_headers_bytes = fs::read(src_meta_gen.join(HEADERS_FILE))?;
    let src_meta_coinstats_bytes = fs::read(src_meta_gen.join(COINSTATS_FILE))?;
    let src_digest_before = recursive_dir_digest(src)?;

    let hop1 = parse_report(&run_converter(&[
        "--from",
        src.to_str().expect("UTF-8 path"),
        "--to",
        mid.to_str().expect("UTF-8 path"),
        "--to-engine",
        intermediate.as_str(),
    ])?)?;
    assert_eq!((hop1.source_epoch, hop1.target_epoch), (9, 1));
    assert_eq!(fs::read(mid.join("CURRENT_SCHEMA"))?, b"1\n");
    assert_eq!(recursive_dir_digest(src)?, src_digest_before);
    assert_eq!(detect_engine(&mid.join("chainstate"))?, Some(intermediate));
    if use_memory_checkpoint {
        assert!(
            mid.join(CHECKPOINT_ROOT)
                .join("gen-00000000000000000001/chainstate")
                .join(bitcoin_rs_storage::memory_kv::MEMORY_KV_FILE)
                .is_file()
        );
    } else {
        assert_eq!(
            detect_engine(
                &mid.join(CHECKPOINT_ROOT)
                    .join("gen-00000000000000000001/chainstate")
            )?,
            Some(intermediate)
        );
    }
    assert_hop1_reports_match_intermediate(&hop1, &mid, intermediate)?;

    let mid_digest_before = recursive_dir_digest(&mid)?;
    let hop2 = parse_report(&run_converter(&[
        "--from",
        mid.to_str().expect("UTF-8 path"),
        "--to",
        dst.to_str().expect("UTF-8 path"),
        "--to-engine",
        "rocksdb",
    ])?)?;
    assert_eq!((hop2.source_epoch, hop2.target_epoch), (1, 1));
    assert_eq!(fs::read(dst.join("CURRENT_SCHEMA"))?, b"1\n");
    assert_eq!(recursive_dir_digest(&mid)?, mid_digest_before);
    assert_independent_files_copied_and_ignored_skipped(&dst, &indep)?;
    assert_block_reads_in_current_format(&dst)?;

    let final_cs = read_rocksdb_all_rows(&dst.join("chainstate"))?;
    let chainstate_rep = hop2
        .namespaces
        .iter()
        .find(|n| n.namespace == "chainstate")
        .expect("chainstate report");
    assert_report_matches_rows(chainstate_rep, &final_cs);
    for (cf, expected) in &expected_chainstate {
        let (_, actual) = final_cs
            .iter()
            .find(|(c, _)| c == cf)
            .expect("chainstate CF");
        assert_eq!(actual, expected);
    }

    let final_tx = read_rocksdb_all_rows(&dst.join("txindex"))?;
    let txindex_rep = hop2
        .namespaces
        .iter()
        .find(|n| n.namespace == "txindex")
        .expect("txindex report");
    assert_report_matches_rows(txindex_rep, &final_tx);
    let (_, actual_hdrs) = final_tx
        .iter()
        .find(|(c, _)| *c == ColumnFamily::BlockHeaders)
        .expect("BlockHeaders CF");
    assert_eq!(actual_hdrs, &txindex_rows[0].1);

    let ckpt_gen = dst.join(CHECKPOINT_ROOT).join("gen-00000000000000000001");
    let current: CurrentV1 =
        sonic_rs::from_slice(&fs::read(dst.join(CHECKPOINT_ROOT).join(CURRENT_FILE))?)?;
    assert_eq!(current.format, CURRENT_FORMAT);
    assert_eq!(current.version, CURRENT_VERSION);
    assert_eq!(current.generation, 1);
    assert_eq!(current.directory, "gen-00000000000000000001");
    let manifest_bytes = fs::read(ckpt_gen.join(MANIFEST_FILE))?;
    assert_eq!(
        current.manifest_sha256,
        hex_lower(&Sha256::digest(&manifest_bytes))
    );
    let manifest: CheckpointManifestV1 = sonic_rs::from_slice(&manifest_bytes)?;
    let src_manifest: CheckpointManifestV1 = sonic_rs::from_slice(&src_manifest_bytes)?;
    assert_eq!(manifest.format, src_manifest.format);
    assert_eq!(manifest.version, src_manifest.version);
    assert_eq!(manifest.generation, src_manifest.generation);
    assert_eq!(manifest.network, src_manifest.network);
    assert_eq!(manifest.network_magic, src_manifest.network_magic);
    assert_eq!(manifest.genesis_hash, src_manifest.genesis_hash);
    assert_eq!(
        sonic_rs::to_vec(&manifest.utxo)?,
        sonic_rs::to_vec(&src_manifest.utxo)?
    );
    assert_ne!(
        hex_lower(&Sha256::digest(&manifest_bytes)),
        hex_lower(&Sha256::digest(&src_manifest_bytes)),
        "v4 head compaction must rewrite the engine artifact commitment"
    );
    assert_eq!(fs::read(ckpt_gen.join(HEADERS_FILE))?, src_headers_bytes);
    assert_eq!(
        fs::read(ckpt_gen.join(COINSTATS_FILE))?,
        src_coinstats_bytes
    );
    assert_eq!(
        sonic_rs::to_vec(&manifest.headers)?,
        sonic_rs::to_vec(&src_manifest.headers)?
    );
    assert_eq!(
        sonic_rs::to_vec(&manifest.coinstats)?,
        sonic_rs::to_vec(&src_manifest.coinstats)?
    );
    assert_eq!(
        sonic_rs::to_vec(&manifest.applied_tip)?,
        sonic_rs::to_vec(&src_manifest.applied_tip)?
    );
    assert_eq!(
        sonic_rs::to_vec(&manifest.best_header_tip)?,
        sonic_rs::to_vec(&src_manifest.best_header_tip)?
    );

    let meta_gen = dst.join(CHECKPOINT_ROOT).join("gen-00000000000000000002");
    assert!(!meta_gen.join("chainstate").try_exists()?);
    assert_eq!(
        fs::read(meta_gen.join(MANIFEST_FILE))?,
        src_meta_manifest_bytes
    );
    assert_eq!(
        fs::read(meta_gen.join(HEADERS_FILE))?,
        src_meta_headers_bytes
    );
    assert_eq!(
        fs::read(meta_gen.join(COINSTATS_FILE))?,
        src_meta_coinstats_bytes
    );
    let meta_manifest: CheckpointManifestV1 = sonic_rs::from_slice(&src_meta_manifest_bytes)?;
    assert!(meta_manifest.engine.is_none());

    let cap_ckpt_engine = Dir::open_ambient_dir(ckpt_gen.join("chainstate"), ambient_authority())?;
    verify_engine_artifact(
        &cap_ckpt_engine,
        manifest.engine.as_ref().expect("engine artifact"),
    )
    .map_err(|error| TestError::Assertion(format!("verify final checkpoint engine: {error}")))?;
    drop(cap_ckpt_engine);

    if use_memory_checkpoint {
        let mem_bytes = fs::read(
            ckpt_gen
                .join("chainstate")
                .join(bitcoin_rs_storage::memory_kv::MEMORY_KV_FILE),
        )?;
        let mem = MemoryKvStore::from_bytes(&mem_bytes)?;
        let ckpt_rows: Vec<FamilyRows> = ColumnFamily::ALL
            .iter()
            .map(|cf| {
                let rows = mem.iter_prefix(*cf, &[])?.collect::<Result<Vec<_>, _>>()?;
                Ok((*cf, rows))
            })
            .collect::<TestResult<Vec<_>>>()?;
        assert_eq!(ckpt_rows, expected_checkpoint_rows(&ckpt_head));
    } else {
        let ckpt_rows = read_rocksdb_all_rows(&ckpt_gen.join("chainstate"))?;
        assert_eq!(ckpt_rows, expected_checkpoint_rows(&ckpt_head));
    }
    Ok(())
}

// RCV-09, RCV-10
#[cfg(feature = "mdbx")]
#[test]
fn engine_copy_rocksdb_to_mdbx_and_back_is_identical() -> TestResult<()> {
    verify_round_trip(StorageBackend::Mdbx, false)
}

// RCV-09, RCV-10
#[cfg(feature = "surrealkv")]
#[test]
fn engine_copy_rocksdb_to_surrealkv_and_back_is_identical() -> TestResult<()> {
    verify_round_trip(StorageBackend::SurrealKv, false)
}

// RCV-09, RCV-10
#[test]
fn engine_copy_preserves_memory_checkpoint_across_engines() -> TestResult<()> {
    #[cfg(feature = "surrealkv")]
    verify_round_trip(StorageBackend::SurrealKv, true)?;
    #[cfg(feature = "mdbx")]
    verify_round_trip(StorageBackend::Mdbx, true)?;
    Ok(())
}
