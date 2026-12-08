//! Core-framed archive builder shared by offline-import tests.
//!
//! The framing and manifest bytes defined here are the single owner of the
//! `core-framed-archive-manifest-v1` test format. Both the library tests and
//! the pool regression binary build their fixtures through this file.

use std::path::{Path, PathBuf};

/// Frame blocks into a core-framed corpus plus its manifest bytes.
#[expect(clippy::expect_used)]
pub(crate) fn frame_archive(
    blocks: &[bitcoin_rs_consensus::primitives::Block],
) -> (Vec<u8>, Vec<u8>) {
    use sha2::Digest as _;
    let magic = bitcoin_rs_consensus::primitives::Network::Regtest.magic();
    let mut corpus = Vec::new();
    let mut entries = Vec::new();
    let mut offset: u64 = 0;
    for (index, block) in blocks.iter().enumerate() {
        let payload = bitcoin_rs_consensus::primitives::BlockImage::from_local(block.clone());
        let raw = payload.bytes();
        let mut framed = Vec::with_capacity(8 + raw.len());
        framed.extend_from_slice(&magic);
        framed.extend_from_slice(
            &u32::try_from(raw.len())
                .expect("payload fits")
                .to_le_bytes(),
        );
        framed.extend_from_slice(raw);
        entries.push(format!(
            r#"{{"height":{index},"hash":"{hash}","offset":{offset},"payload_length":{len}}}"#,
            index = u32::try_from(index).expect("index fits"),
            hash = block.block_hash(),
            len = raw.len()
        ));
        offset += u64::try_from(framed.len()).expect("offset fits");
        corpus.extend_from_slice(&framed);
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(&corpus);
    let manifest = format!(
        r#"{{"schema":"core-framed-archive-manifest-v1","network":"regtest","network_magic":"fabfb5da","start_height":0,"stop_height":{stop},"archive_sha256":"{digest}","archive_bytes":{bytes},"blocks":[{blocks}]}}"#,
        stop = blocks.len() - 1,
        digest = bitcoin_rs_consensus::primitives::hex::hex_encode(&hasher.finalize()),
        bytes = corpus.len(),
        blocks = entries.join(",")
    );
    (corpus, manifest.into_bytes())
}

/// Write corpus and manifest bytes into a directory for an import run.
#[expect(clippy::expect_used)]
pub(crate) fn write_archive(dir: &Path, corpus: &[u8], manifest: &[u8]) -> (PathBuf, PathBuf) {
    let corpus_path = dir.join("corpus.bin");
    let manifest_path = dir.join("manifest.json");
    std::fs::write(&corpus_path, corpus).expect("write corpus");
    std::fs::write(&manifest_path, manifest).expect("write manifest");
    (corpus_path, manifest_path)
}
