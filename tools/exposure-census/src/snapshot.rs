use std::{io::BufReader, path::Path};

use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::utxo::{
    core_snapshot::CoreSnapshotStream,
    record::UtxoRecord,
    snapshot::{read_snapshot_metadata_v4, stream_snapshot_v4_body},
};
use clap::ValueEnum;
use serde::Serialize;

use crate::census::{Anchor, Error, Totals};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Format {
    NativeV4,
    CoreV2,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SnapshotInfo {
    pub format: Format,
    pub hash_serialized_3: String,
    pub total: Totals,
}

pub(crate) fn visit(
    path: &Path,
    format: Format,
    anchor: Anchor,
    commitment: Option<Hash256>,
    sink: impl FnMut(Hash256, &UtxoRecord) -> Result<(), Error>,
) -> Result<SnapshotInfo, Error> {
    let mut reader = BufReader::new(crate::census::open_input(path)?);
    let (hash, stats) = match format {
        Format::NativeV4 => {
            let metadata = read_snapshot_metadata_v4(&mut reader)?;
            if metadata.height != anchor.height || metadata.tip_hash != anchor.hash.0 {
                return Err(Error::Input(
                    "native snapshot anchor differs from requested height/hash".into(),
                ));
            }
            let expected = commitment.ok_or_else(|| {
                Error::Input(
                    "native-v4 needs --utxo-hash from the validated node at this anchor".into(),
                )
            })?;
            let snapshot = stream_snapshot_v4_body(&mut reader, metadata, sink)?;
            if snapshot.hash_serialized != expected {
                return Err(Error::Input(
                    "native snapshot UTXO commitment mismatch".into(),
                ));
            }
            (snapshot.hash_serialized, snapshot.coin_stats)
        }
        Format::CoreV2 => {
            let snapshot = CoreSnapshotStream::open(&mut reader, anchor.network)?;
            let pin = snapshot.anchor();
            if pin.height != anchor.height
                || pin.block_hash != anchor.hash.0
                || commitment.is_some_and(|h| h != pin.hash_serialized)
            {
                return Err(Error::Input(
                    "Core snapshot compiled anchor differs from request".into(),
                ));
            }
            let hash = pin.hash_serialized;
            let verified = snapshot.stream(sink)?;
            (hash, verified.coin_stats)
        }
    };
    Ok(SnapshotInfo {
        format,
        hash_serialized_3: hash.to_string_be(),
        total: Totals {
            outputs: stats.utxo_count,
            sats: stats.total_amount,
        },
    })
}
