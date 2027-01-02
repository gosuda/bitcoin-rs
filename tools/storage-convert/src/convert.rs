use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_storage::checkpoint::{
    CHECKPOINT_ROOT, CURRENT_FILE, CURRENT_FORMAT, CURRENT_SCHEMA_VERSION, CURRENT_VERSION,
    CheckpointManifestV1, CurrentV1, MANIFEST_FILE, MANIFEST_FORMAT, MANIFEST_VERSION, decode_hex,
    digest_engine_dir, read_file, verify_engine_artifact,
};
use bitcoin_rs_storage::durable_head::{
    CANONICAL_HEAD_PAYLOAD_LEN, DURABLE_HEAD_KEY, DURABLE_HEAD_MAGIC, DurableHead, crc32c,
    parse_payload,
};
use bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER;
use bitcoin_rs_storage::{ColumnFamily, KvStore, StorageBackend};
use cap_fs_ext::DirExt;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};

use crate::cli::CliArgs;
use crate::error::ConvertError;
use crate::fs_util::{
    copy_dir_recursive, create_file_no_follow, open_file_read_no_follow, publish_current_schema,
    sync_dir, validate_and_open_roots,
};
use crate::report::{ConversionReport, CopiedFileReport, FamilyReport, NamespaceReport};
use crate::source::{SourceNamespace, detect_engine};
use crate::target::{
    BatchWriter, FamilyDigest, compute_destination_digest, open_destination_store,
};

pub(crate) const PREVIOUS_SCHEMA_VERSION: u32 = 9;

const LEGACY_V4_HEAD_VERSION: u8 = 4;
const LEGACY_V4_STATUS_LEN: usize = 243;
const LEGACY_V4_PAYLOAD_LEN: usize = CANONICAL_HEAD_PAYLOAD_LEN + LEGACY_V4_STATUS_LEN;
const LEGACY_V4_FRAME_LEN: usize = 4 + 1 + 4 + LEGACY_V4_PAYLOAD_LEN;
const RETIRED_ACTIVATION_KEY: &[u8] = b"node:snapshot-activation";
const GENERATION_ENGINE_DIR: &str = "chainstate";
const CONVERT_STAGE_DIR: &str = ".convert-scratch";

struct NamespacePaths<'a> {
    name: &'a str,
    report_name: &'a str,
    dst_path: &'a Path,
    scratch_path: &'a Path,
    from_root: &'a Dir,
    to_root: &'a Dir,
}

pub(crate) fn run_conversion(args: CliArgs) -> Result<ConversionReport, ConvertError> {
    let target_engine = args.target_backend()?;
    let roots = validate_and_open_roots(&args)?;

    let source_epoch = read_source_epoch(&roots.from_dir)?;
    let target_epoch = match source_epoch {
        PREVIOUS_SCHEMA_VERSION | CURRENT_SCHEMA_VERSION => CURRENT_SCHEMA_VERSION,
        _ => return Err(ConvertError::UnknownEpoch(source_epoch)),
    };

    let mut namespaces_report = Vec::new();
    let (_, to) = args.convert_roots()?;
    for &(ns_name, rel_path) in &[("chainstate", "chainstate"), ("txindex", "txindex")] {
        let dst_path = to.join(rel_path);
        let scratch_path = to.join(".convert-src").join(rel_path);
        let paths = NamespacePaths {
            name: ns_name,
            report_name: ns_name,
            dst_path: &dst_path,
            scratch_path: &scratch_path,
            from_root: &roots.from_dir,
            to_root: &roots.to_dir,
        };
        namespaces_report.push(convert_namespace(paths, source_epoch, target_engine)?);
    }

    if let (Some(_), Some(pool_to_path)) = (&args.pool_from, &args.pool_to) {
        let pool_from_dir = roots.pool_from_dir.as_ref().ok_or_else(|| {
            ConvertError::InvalidOperation("missing pool source directory".into())
        })?;
        let pool_to_dir = roots.pool_to_dir.as_ref().ok_or_else(|| {
            ConvertError::InvalidOperation("missing pool target directory".into())
        })?;
        let dst_path = pool_to_path.join("ledger");
        let scratch_path = pool_to_path.join(".convert-src").join("ledger");
        let paths = NamespacePaths {
            name: "ledger",
            report_name: "ledger",
            dst_path: &dst_path,
            scratch_path: &scratch_path,
            from_root: pool_from_dir,
            to_root: pool_to_dir,
        };
        namespaces_report.push(convert_namespace(paths, source_epoch, target_engine)?);
    }

    let mut copied_files = Vec::new();
    copy_independent_files(&roots.from_dir, &roots.to_dir, &mut copied_files)?;

    let mut ctx = NestedImageContext {
        from_root: &roots.from_dir,
        to_root: &roots.to_dir,
        to_base: to,
        source_epoch,
        target_engine,
        copied_files: &mut copied_files,
        reports: &mut namespaces_report,
        checkpoint_generations: BTreeMap::new(),
    };
    convert_nested_checkpoint_images(&mut ctx)?;

    let carried_markers = copy_full_revalidation_marker(&roots.from_dir, &roots.to_dir)?;

    cleanup_scratch(&roots.to_dir)?;
    if let Some(pool_to_dir) = &roots.pool_to_dir {
        cleanup_scratch(pool_to_dir)?;
    }

    sync_dir(&roots.to_dir)?;
    if let Some(pool_to_dir) = &roots.pool_to_dir {
        sync_dir(pool_to_dir)?;
    }

    publish_current_schema(&roots.to_dir, target_epoch)?;

    Ok(ConversionReport {
        source_epoch,
        target_epoch,
        namespaces: namespaces_report,
        copied_files,
        carried_markers,
    })
}

fn read_source_epoch(from_dir: &Dir) -> Result<u32, ConvertError> {
    let file = match open_file_read_no_follow(from_dir, "CURRENT_SCHEMA") {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(ConvertError::UnknownEpoch(0));
        }
        Err(err) => return Err(ConvertError::Io(err)),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 16 {
        return Err(ConvertError::UnknownEpoch(0));
    }

    let mut buf = Vec::with_capacity(16);
    file.take(17).read_to_end(&mut buf)?;
    if buf.len() > 16 {
        return Err(ConvertError::UnknownEpoch(0));
    }

    let Some(digits) = buf.strip_suffix(b"\n") else {
        return Err(ConvertError::UnknownEpoch(0));
    };
    if digits.is_empty()
        || (digits.len() > 1 && digits[0] == b'0')
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(ConvertError::UnknownEpoch(0));
    }
    let text = std::str::from_utf8(digits).map_err(|_| ConvertError::UnknownEpoch(0))?;
    text.parse::<u32>()
        .map_err(|_| ConvertError::UnknownEpoch(0))
}

fn convert_utxo_meta_row<'a>(
    is_chainstate: bool,
    source_epoch: u32,
    key: &[u8],
    value: &'a [u8],
    scratch: &'a mut [u8; 111],
) -> Result<&'a [u8], ConvertError> {
    if !is_chainstate {
        return Ok(value);
    }
    if key == RETIRED_ACTIVATION_KEY {
        return Err(ConvertError::IncompatibleData(
            "retired snapshot activation marker refuses conversion".into(),
        ));
    }
    if key != DURABLE_HEAD_KEY {
        return Ok(value);
    }
    if source_epoch == PREVIOUS_SCHEMA_VERSION {
        let head = decode_settled_v4_head(value)?;
        *scratch = head.encode();
        return Ok(scratch.as_slice());
    }
    if DurableHead::decode(value).is_none() {
        return Err(ConvertError::IncompatibleData(
            "corrupt durable head frame".into(),
        ));
    }
    Ok(value)
}

fn decode_settled_v4_head(bytes: &[u8]) -> Result<DurableHead, ConvertError> {
    let header = DURABLE_HEAD_MAGIC.len() + 1 + 4;
    if bytes.len() != LEGACY_V4_FRAME_LEN
        || bytes[..DURABLE_HEAD_MAGIC.len()] != DURABLE_HEAD_MAGIC
        || bytes[DURABLE_HEAD_MAGIC.len()] != LEGACY_V4_HEAD_VERSION
    {
        return Err(ConvertError::IncompatibleData(
            "corrupt epoch 9 durable head frame".into(),
        ));
    }
    let checksum = u32::from_le_bytes(
        bytes[DURABLE_HEAD_MAGIC.len() + 1..header]
            .try_into()
            .map_err(|_| ConvertError::IncompatibleData("corrupt durable head checksum".into()))?,
    );
    let payload = &bytes[header..];
    if crc32c(payload) != checksum {
        return Err(ConvertError::IncompatibleData(
            "durable head checksum mismatch".into(),
        ));
    }
    if payload[CANONICAL_HEAD_PAYLOAD_LEN..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ConvertError::IncompatibleData(
            "unretired AssumeUTXO durable head status cannot convert; resync into a new datadir"
                .into(),
        ));
    }
    parse_payload(&payload[..CANONICAL_HEAD_PAYLOAD_LEN]).ok_or_else(|| {
        ConvertError::IncompatibleData("corrupt canonical durable head payload".into())
    })
}

fn convert_namespace(
    paths: NamespacePaths<'_>,
    source_epoch: u32,
    target_engine: StorageBackend,
) -> Result<NamespaceReport, ConvertError> {
    let src_dir = match paths.from_root.open_dir_nofollow(paths.name) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(NamespaceReport {
                namespace: paths.report_name.to_string(),
                engine: "empty".to_string(),
                families: Vec::new(),
            });
        }
        Err(err) => return Err(ConvertError::Io(err)),
    };

    let scratch_base_dir = open_or_create_dir_nofollow(paths.to_root, ".convert-src")?;
    let scratch_dir = open_or_create_dir_nofollow(&scratch_base_dir, paths.name)?;
    copy_dir_recursive(&src_dir, &scratch_dir)?;
    sync_dir(&scratch_dir)?;

    let Some(engine) = detect_engine(paths.scratch_path)? else {
        return Ok(NamespaceReport {
            namespace: paths.report_name.to_string(),
            engine: "empty".to_string(),
            families: Vec::new(),
        });
    };

    let dst_dir = open_or_create_dir_nofollow(paths.to_root, paths.name)?;
    let (source_ns, engine_label) = SourceNamespace::open(paths.scratch_path, Some(engine))?;
    let dest_store = open_destination_store(paths.dst_path, target_engine)?;

    let is_chainstate = paths.name == GENERATION_ENGINE_DIR;
    let mut family_reports = Vec::with_capacity(ColumnFamily::ALL.len());

    for cf in ColumnFamily::ALL.iter().copied() {
        let mut source_digest = FamilyDigest::new();
        let mut writer = BatchWriter::new(dest_store.as_ref());
        let mut head_buf = [0_u8; 111];

        let row_count = source_ns.for_each_row(cf, |key, value| {
            let converted = if cf == ColumnFamily::UtxoMeta {
                convert_utxo_meta_row(is_chainstate, source_epoch, key, value, &mut head_buf)?
            } else {
                value
            };
            source_digest.update(key, converted)?;
            writer.put(cf, key, converted)
        })?;
        writer.flush()?;

        family_reports.push(verified_family_report(
            dest_store.as_ref(),
            paths.report_name,
            cf,
            (row_count, source_digest.finalize_hex()),
        )?);
    }

    drop(dest_store);
    drop(source_ns);
    sync_dir(&dst_dir)?;

    Ok(NamespaceReport {
        namespace: paths.report_name.to_string(),
        engine: engine_label.to_string(),
        families: family_reports,
    })
}

fn verified_family_report(
    store: &dyn KvStore,
    namespace: &str,
    cf: ColumnFamily,
    expected: (u64, String),
) -> Result<FamilyReport, ConvertError> {
    if compute_destination_digest(store, cf)? != expected {
        return Err(ConvertError::DigestMismatch {
            namespace: namespace.to_owned(),
            family: cf.name().to_owned(),
        });
    }
    let (row_count, digest) = expected;
    Ok(FamilyReport {
        family: cf.name().to_owned(),
        row_count,
        digest,
    })
}

fn copy_independent_files(
    from_root: &Dir,
    to_root: &Dir,
    copied_files: &mut Vec<CopiedFileReport>,
) -> Result<(), ConvertError> {
    const INDEPENDENT_FILES: &[&str] = &[
        "peers.dat",
        "mempool-snapshot.dat",
        "fee-estimator-history.dat",
        "RULE_PROFILE",
    ];

    match from_root.open_dir_nofollow("blocks") {
        Ok(src_dir) => {
            to_root.create_dir("blocks")?;
            let dst_dir = to_root.open_dir_nofollow("blocks")?;
            copy_dir_recursive(&src_dir, &dst_dir)?;
            sync_dir(&dst_dir)?;
            collect_copied_files_from_dir(&src_dir, "blocks", copied_files)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ConvertError::Io(err)),
    }

    for &file_name in INDEPENDENT_FILES {
        copy_independent_file(from_root, to_root, file_name, file_name, copied_files)?;
    }
    copy_scoped_peers_books(from_root, to_root, copied_files)?;
    Ok(())
}

fn copy_independent_file(
    from_root: &Dir,
    to_root: &Dir,
    file_name: &str,
    report_path: &str,
    copied_files: &mut Vec<CopiedFileReport>,
) -> Result<(), ConvertError> {
    let mut src_file = match open_file_read_no_follow(from_root, file_name) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ConvertError::Io(err)),
    };
    let mut dst_file = create_file_no_follow(to_root, file_name)?;
    let bytes = io::copy(&mut src_file, &mut dst_file)?;
    dst_file.sync_all()?;
    copied_files.push(CopiedFileReport {
        path: report_path.to_string(),
        bytes,
    });
    Ok(())
}

fn is_scoped_peers_book(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("peers-") else {
        return false;
    };
    let Some(hex) = rest.strip_suffix(".dat") else {
        return false;
    };
    hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn copy_scoped_peers_books(
    from_root: &Dir,
    to_root: &Dir,
    copied_files: &mut Vec<CopiedFileReport>,
) -> Result<(), ConvertError> {
    let mut scoped: Vec<String> = Vec::new();
    for entry in from_root.entries()? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if is_scoped_peers_book(name) {
            scoped.push(name.to_string());
        }
    }
    scoped.sort();
    for name in &scoped {
        copy_independent_file(from_root, to_root, name, name, copied_files)?;
    }
    Ok(())
}

fn collect_copied_files_from_dir(
    dir: &Dir,
    prefix: &str,
    copied_files: &mut Vec<CopiedFileReport>,
) -> Result<(), ConvertError> {
    for entry in dir.entries()? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let rel_path = format!("{prefix}/{name_str}");
        if file_type.is_dir() {
            let child = dir.open_dir_nofollow(name_str)?;
            collect_copied_files_from_dir(&child, &rel_path, copied_files)?;
        } else if file_type.is_file() {
            let file = open_file_read_no_follow(dir, name_str)?;
            let meta = file.metadata()?;
            copied_files.push(CopiedFileReport {
                path: rel_path,
                bytes: meta.len(),
            });
        }
    }
    Ok(())
}

fn cleanup_scratch(dest_dir: &Dir) -> Result<(), ConvertError> {
    for name in [".convert-src", ".convert-scratch"] {
        match dest_dir.remove_dir_all(name) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ConvertError::Io(err)),
        }
    }
    Ok(())
}

struct NestedImageContext<'a> {
    from_root: &'a Dir,
    to_root: &'a Dir,
    to_base: &'a Path,
    source_epoch: u32,
    target_engine: StorageBackend,
    copied_files: &'a mut Vec<CopiedFileReport>,
    reports: &'a mut Vec<NamespaceReport>,
    checkpoint_generations: BTreeMap<u64, GenerationRecord>,
}

struct GenerationRecord {
    old_manifest_sha256: [u8; 32],
    new_manifest_sha256: Option<[u8; 32]>,
}

fn convert_nested_checkpoint_images(ctx: &mut NestedImageContext<'_>) -> Result<(), ConvertError> {
    convert_generation_root(ctx, CHECKPOINT_ROOT)?;
    rebind_root_current(ctx, CHECKPOINT_ROOT)
}

fn convert_generation_root(
    ctx: &mut NestedImageContext<'_>,
    root_name: &str,
) -> Result<(), ConvertError> {
    let src_root = match ctx.from_root.open_dir_nofollow(root_name) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ConvertError::Io(err)),
    };
    let dst_root = open_or_create_dir_nofollow(ctx.to_root, root_name)?;

    let mut generation_names = Vec::new();
    for entry in src_root.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(ConvertError::InvalidOperation(
                "non-UTF8 file name encountered in checkpoint root".into(),
            ));
        };
        let file_type = entry.file_type()?;
        if file_type.is_dir() && is_generation_dir_name(name_str) {
            generation_names.push(name_str.to_string());
        } else {
            let report_prefix = format!("{root_name}/{name_str}");
            let mut copy = GenerationCopy {
                src: &src_root,
                dst: &dst_root,
                report_prefix: &report_prefix,
                copied_files: &mut *ctx.copied_files,
            };
            copy_generation_root_entry(&mut copy, name_str, file_type)?;
        }
    }
    generation_names.sort();
    for name in &generation_names {
        convert_generation_image(&src_root, &dst_root, ctx, root_name, name)?;
    }
    sync_dir(&dst_root)?;
    Ok(())
}

struct GenerationCopy<'a> {
    src: &'a Dir,
    dst: &'a Dir,
    report_prefix: &'a str,
    copied_files: &'a mut Vec<CopiedFileReport>,
}

fn copy_generation_root_entry(
    ctx: &mut GenerationCopy<'_>,
    name: &str,
    file_type: cap_std::fs::FileType,
) -> Result<(), ConvertError> {
    if file_type.is_file() {
        copy_independent_file(ctx.src, ctx.dst, name, ctx.report_prefix, ctx.copied_files)?;
        return Ok(());
    }
    if !file_type.is_dir() {
        return Err(ConvertError::InvalidOperation(format!(
            "unsupported entry '{name}' in checkpoint root"
        )));
    }
    let child_src = ctx.src.open_dir_nofollow(name)?;
    let child_dst = open_or_create_dir_nofollow(ctx.dst, name)?;
    copy_dir_recursive(&child_src, &child_dst)?;
    collect_copied_files_from_dir(&child_src, ctx.report_prefix, ctx.copied_files)
}

fn is_generation_dir_name(name: &str) -> bool {
    match name.strip_prefix("gen-") {
        Some(digits) => digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn open_or_create_dir_nofollow(parent: &Dir, name: &str) -> Result<Dir, ConvertError> {
    match parent.open_dir_nofollow(name) {
        Ok(dir) => Ok(dir),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            parent.create_dir(name)?;
            Ok(parent.open_dir_nofollow(name)?)
        }
        Err(err) => Err(ConvertError::Io(err)),
    }
}

fn convert_generation_image(
    src_root: &Dir,
    dst_root: &Dir,
    ctx: &mut NestedImageContext<'_>,
    root_name: &str,
    name: &str,
) -> Result<(), ConvertError> {
    let src_gen = src_root.open_dir_nofollow(name)?;
    let dst_gen = open_or_create_dir_nofollow(dst_root, name)?;
    let manifest_bytes = read_file(&src_gen, MANIFEST_FILE, 1024 * 1024)
        .map_err(|_| ConvertError::MissingCheckpoint)?;
    let manifest: CheckpointManifestV1 =
        sonic_rs::from_slice(&manifest_bytes).map_err(|error| {
            ConvertError::IncompatibleData(format!(
                "checkpoint generation {name} manifest: {error}"
            ))
        })?;
    if manifest.format != MANIFEST_FORMAT || manifest.version != MANIFEST_VERSION {
        return Err(ConvertError::IncompatibleData(format!(
            "checkpoint generation {name} manifest is not a {MANIFEST_FORMAT} v{MANIFEST_VERSION} manifest"
        )));
    }
    if manifest.utxo.is_some() {
        return Err(ConvertError::IncompatibleData(format!(
            "checkpoint generation {name} carries a retired utxo payload"
        )));
    }
    if name != format!("gen-{:020}", manifest.generation) {
        return Err(ConvertError::IncompatibleData(format!(
            "checkpoint generation {name} does not match manifest generation {}",
            manifest.generation
        )));
    }
    let old_manifest_sha256: [u8; 32] = Sha256::digest(&manifest_bytes).into();
    let report_prefix = format!("{root_name}/{name}");
    let mut copy = GenerationCopy {
        src: &src_gen,
        dst: &dst_gen,
        report_prefix: &report_prefix,
        copied_files: &mut *ctx.copied_files,
    };
    copy_generation_sidecars(&mut copy, name)?;
    let engine_dir = match src_gen.open_dir_nofollow(GENERATION_ENGINE_DIR) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if manifest.engine.is_some() {
                return Err(ConvertError::MissingCheckpoint);
            }
            record_generation(ctx, manifest.generation, old_manifest_sha256, None)?;
            sync_dir(&dst_gen)?;
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => {
            return Err(ConvertError::IncompatibleData(format!(
                "checkpoint generation {name} has a malformed engine entry"
            )));
        }
        Err(err) => return Err(ConvertError::Io(err)),
    };
    if let Some(expected) = &manifest.engine {
        verify_engine_artifact(&engine_dir, expected).map_err(|error| {
            ConvertError::IncompatibleData(format!(
                "checkpoint generation {name} engine image: {error}"
            ))
        })?;
    }
    let memory_name = bitcoin_rs_storage::memory_kv::MEMORY_KV_FILE;
    let memory = match engine_dir.symlink_metadata(memory_name) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(ConvertError::IncompatibleData(
                    "checkpoint memory image must be a regular file".into(),
                ));
            }
            for entry in engine_dir.entries()? {
                if entry?.file_name() != std::ffi::OsStr::new(memory_name) {
                    return Err(ConvertError::IncompatibleData(
                        "checkpoint memory image contains unrelated engine files".into(),
                    ));
                }
            }
            let mut file = open_file_read_no_follow(&engine_dir, memory_name)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Some(bitcoin_rs_storage::memory_kv::MemoryKvStore::from_bytes(
                &bytes,
            )?)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let memory_image = memory.is_some();
    drop(engine_dir);

    let report_name = format!("{root_name}/{name}/{GENERATION_ENGINE_DIR}");
    let stage_base = ctx
        .to_base
        .join(root_name)
        .join(name)
        .join(CONVERT_STAGE_DIR);
    let scratch_path = stage_base.join(".convert-src").join(GENERATION_ENGINE_DIR);
    let stage_store_path = stage_base.join(GENERATION_ENGINE_DIR);
    let stage_dir = open_or_create_dir_nofollow(&dst_gen, CONVERT_STAGE_DIR)?;
    let paths = NamespacePaths {
        name: GENERATION_ENGINE_DIR,
        report_name: &report_name,
        dst_path: &stage_store_path,
        scratch_path: &scratch_path,
        from_root: &src_gen,
        to_root: &stage_dir,
    };

    let (report, store): (_, Box<dyn KvStore>) = if let Some(memory) = memory {
        let mut families = Vec::with_capacity(ColumnFamily::ALL.len());
        let mut head_buf = [0_u8; 111];
        for cf in ColumnFamily::ALL.iter().copied() {
            if cf == ColumnFamily::UtxoMeta {
                let mut expected = FamilyDigest::new();
                let mut count = 0_u64;
                let rows: Vec<_> = memory
                    .iter_prefix(cf, &[])?
                    .collect::<Result<_, _>>()
                    .map_err(ConvertError::Storage)?;
                for (key, value) in rows {
                    let converted =
                        convert_utxo_meta_row(true, ctx.source_epoch, &key, &value, &mut head_buf)?;
                    expected.update(&key, converted)?;
                    if converted != value.as_slice() {
                        memory.put(cf, &key, converted)?;
                    }
                    count = count.saturating_add(1);
                }
                families.push(verified_family_report(
                    &memory,
                    &report_name,
                    cf,
                    (count, expected.finalize_hex()),
                )?);
            } else {
                let (row_count, digest) = compute_destination_digest(&memory, cf)?;
                families.push(FamilyReport {
                    family: cf.name().to_owned(),
                    row_count,
                    digest,
                });
            }
        }
        (
            NamespaceReport {
                namespace: report_name,
                engine: "memory".to_owned(),
                families,
            },
            Box::new(memory),
        )
    } else {
        let report = convert_namespace(paths, ctx.source_epoch, ctx.target_engine)?;
        if report.engine == "empty" {
            if manifest.engine.is_some() {
                return Err(ConvertError::MissingCheckpoint);
            }
            record_generation(ctx, manifest.generation, old_manifest_sha256, None)?;
            drop(stage_dir);
            cleanup_scratch(&dst_gen)?;
            sync_dir(&dst_gen)?;
            return Ok(());
        }
        let store = open_destination_store(&stage_store_path, ctx.target_engine)?;
        (report, store)
    };

    store.flush()?;
    let generation_engine_path = ctx
        .to_base
        .join(root_name)
        .join(name)
        .join(GENERATION_ENGINE_DIR);
    store.checkpoint(&generation_engine_path)?;
    if memory_image {
        let destination = dst_gen.open_dir_nofollow(GENERATION_ENGINE_DIR)?;
        collect_copied_files_from_dir(
            &destination,
            &format!("{report_prefix}/{GENERATION_ENGINE_DIR}"),
            ctx.copied_files,
        )?;
    }
    drop(store);
    drop(stage_dir);
    cleanup_scratch(&dst_gen)?;
    sync_dir(&dst_gen)?;

    let chainstate_dir = dst_gen.open_dir_nofollow(GENERATION_ENGINE_DIR)?;
    let engine_artifact = digest_engine_dir(&chainstate_dir).map_err(|error| {
        ConvertError::IncompatibleData(format!("checkpoint engine image: {error}"))
    })?;
    drop(chainstate_dir);

    let mut published = manifest;
    published.engine = Some(engine_artifact);
    let published_bytes = sonic_rs::to_vec(&published).map_err(|error| {
        ConvertError::IncompatibleData(format!("checkpoint manifest encode: {error}"))
    })?;
    write_synced(
        &ctx.to_base.join(root_name).join(name).join(MANIFEST_FILE),
        &published_bytes,
    )?;
    record_generation(
        ctx,
        published.generation,
        old_manifest_sha256,
        Some(Sha256::digest(&published_bytes).into()),
    )?;
    ctx.reports.push(report);
    Ok(())
}

fn record_generation(
    ctx: &mut NestedImageContext<'_>,
    generation: u64,
    old_manifest_sha256: [u8; 32],
    new_manifest_sha256: Option<[u8; 32]>,
) -> Result<(), ConvertError> {
    if ctx.checkpoint_generations.contains_key(&generation) {
        return Err(ConvertError::IncompatibleData(format!(
            "checkpoint root {CHECKPOINT_ROOT} holds duplicate generation {generation}"
        )));
    }
    ctx.checkpoint_generations.insert(
        generation,
        GenerationRecord {
            old_manifest_sha256,
            new_manifest_sha256,
        },
    );
    Ok(())
}

fn rebind_root_current(ctx: &NestedImageContext<'_>, root_name: &str) -> Result<(), ConvertError> {
    let dst_root = match ctx.to_root.open_dir_nofollow(root_name) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ConvertError::Io(err)),
    };
    let bytes = match read_file(&dst_root, CURRENT_FILE, 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ConvertError::Io(err)),
    };
    let mut current: CurrentV1 = sonic_rs::from_slice(&bytes)
        .map_err(|error| ConvertError::IncompatibleData(error.to_string()))?;
    let Some(record) = ctx.checkpoint_generations.get(&current.generation) else {
        return Ok(());
    };
    let Some(new_manifest_sha256) = record.new_manifest_sha256 else {
        return Ok(());
    };
    let selected_sha256 = decode_hex::<32>(&current.manifest_sha256)
        .map_err(|error| ConvertError::IncompatibleData(error.to_string()))?;
    if current.format != CURRENT_FORMAT
        || current.version != CURRENT_VERSION
        || current.directory != format!("gen-{:020}", current.generation)
        || selected_sha256 != record.old_manifest_sha256
    {
        return Err(ConvertError::IncompatibleData(format!(
            "{root_name} CURRENT does not authenticate a converted generation"
        )));
    }
    current.manifest_sha256 = hex_encode(&new_manifest_sha256);
    let current_bytes = sonic_rs::to_vec(&current)
        .map_err(|error| ConvertError::IncompatibleData(error.to_string()))?;
    write_synced(
        &ctx.to_base.join(root_name).join(CURRENT_FILE),
        &current_bytes,
    )
}

fn copy_generation_sidecars(
    copy: &mut GenerationCopy<'_>,
    generation: &str,
) -> Result<(), ConvertError> {
    for entry in copy.src.entries()? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let child_name = entry.file_name();
        let Some(child) = child_name.to_str() else {
            return Err(ConvertError::InvalidOperation(
                "non-UTF8 file name encountered in checkpoint generation".into(),
            ));
        };
        if child == GENERATION_ENGINE_DIR {
            continue;
        }
        let report_path = format!("{}/{child}", copy.report_prefix);
        if file_type.is_file() {
            copy_independent_file(copy.src, copy.dst, child, &report_path, copy.copied_files)?;
        } else if file_type.is_dir() {
            let child_src = copy.src.open_dir_nofollow(child)?;
            let child_dst = open_or_create_dir_nofollow(copy.dst, child)?;
            copy_dir_recursive(&child_src, &child_dst)?;
            collect_copied_files_from_dir(&child_src, &report_path, copy.copied_files)?;
        } else {
            return Err(ConvertError::InvalidOperation(format!(
                "unsupported entry '{child}' in checkpoint generation {generation}"
            )));
        }
    }
    Ok(())
}

fn copy_full_revalidation_marker(
    from_dir: &Dir,
    to_dir: &Dir,
) -> Result<Vec<String>, ConvertError> {
    const REQUIRED_MARKER_BYTES: u64 = 9;
    let bytes = match read_file(from_dir, FULL_REVALIDATION_MARKER, REQUIRED_MARKER_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut copy = create_file_no_follow(to_dir, FULL_REVALIDATION_MARKER)?;
    copy.write_all(&bytes)?;
    copy.sync_all()?;
    sync_dir(to_dir)?;
    Ok(vec![FULL_REVALIDATION_MARKER.to_owned()])
}

static WRITE_SYNCED_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), ConvertError> {
    let parent = path.parent().ok_or_else(|| {
        ConvertError::IncompatibleData("checkpoint file path has no parent directory".into())
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        ConvertError::IncompatibleData("checkpoint file path has no file name".into())
    })?;
    let name = file_name.to_str().ok_or_else(|| {
        ConvertError::IncompatibleData("checkpoint file name is not UTF-8".into())
    })?;
    let dir = Dir::open_ambient_dir(parent, ambient_authority())?;
    let mut attempt = WRITE_SYNCED_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let (temporary, mut output) = loop {
        let candidate = format!("{name}.tmp.{}.{}", std::process::id(), attempt);
        match create_file_no_follow(&dir, &candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                attempt = attempt.wrapping_add(1);
            }
            Err(error) => return Err(error.into()),
        }
    };
    let written = (|| -> Result<(), ConvertError> {
        output.write_all(bytes)?;
        output.sync_all()?;
        drop(output);
        dir.rename(&temporary, &dir, name)?;
        sync_dir(&dir)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = dir.remove_file(&temporary);
    }
    written
}
