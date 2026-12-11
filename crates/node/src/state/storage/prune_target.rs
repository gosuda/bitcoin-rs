use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_storage::KvStore;
use bitcoin_rs_storage::block_body::BlockBodyStore as BodyStore;
use bitcoin_rs_storage::pruning::BLOCK_DATA_CF;
use bitcoin_rs_wire::context::PruneServiceError;
use std::collections::BTreeMap;
use std::sync::Arc;

pub(super) fn select_target_height<S: KvStore>(
    store: &S,
    body_store: &Arc<dyn BodyStore>,
    applied_tip_height: u32,
    durable_tip_height: u32,
    target_size_bytes: u64,
) -> Result<Option<u32>, PruneServiceError> {
    if target_size_bytes == 0 {
        return Ok(None);
    }
    let max_line = applied_tip_height
        .min(durable_tip_height)
        .saturating_sub(CORE_REORG_SAFETY_MARGIN);
    if max_line == 0 {
        return Ok(None);
    }
    let mut per_height: BTreeMap<u32, u64> = BTreeMap::new();
    let mut total: u64 = 0;
    let rows = store
        .iter_prefix(BLOCK_DATA_CF, b"b")
        .map_err(|error| PruneServiceError::failed(error.to_string()))?;
    for row in rows {
        let (key, _) = row.map_err(|error| PruneServiceError::failed(error.to_string()))?;
        if key.len() != 37 || key[0] != b'b' {
            continue;
        }
        let mut height_bytes = [0_u8; 4];
        height_bytes.copy_from_slice(&key[1..5]);
        let height = u32::from_be_bytes(height_bytes);
        let mut hash_bytes = [0_u8; 32];
        hash_bytes.copy_from_slice(&key[5..37]);
        let hash = Hash256::from_le_bytes(&hash_bytes);
        let size = match body_store
            .block_body_metadata(height, hash)
            .map_err(|error| PruneServiceError::failed(error.to_string()))?
        {
            Some(metadata) => u64::try_from(metadata.body_size)
                .map_err(|_| PruneServiceError::failed("block body size does not fit u64"))?,
            None => 0,
        };
        per_height
            .entry(height)
            .and_modify(|entry| *entry = entry.saturating_add(size))
            .or_insert(size);
        total = total.saturating_add(size);
    }
    if total <= target_size_bytes {
        return Ok(None);
    }
    let mut remaining = total;
    let mut deleted_any = false;
    for (height, size) in &per_height {
        if *height >= max_line {
            if deleted_any {
                return Ok(Some(max_line));
            }
            return Ok(None);
        }
        if remaining <= target_size_bytes {
            let requested = (*height).min(max_line);
            if requested == 0 {
                return Ok(None);
            }
            if !deleted_any {
                return Ok(None);
            }
            return Ok(Some(requested));
        }
        remaining = remaining.saturating_sub(*size);
        deleted_any = true;
    }
    if deleted_any {
        return Ok(Some(max_line));
    }
    Ok(None)
}
