use super::{
    capability::COMPACT_FILTERS_WATERMARK_KEY, capability::IndexCapabilities,
    capability::IndexCapability, capability::IndexWatermark, capability::IndexWatermarks,
    capability::SCRIPT_HISTORY_WATERMARK_KEY, capability::SCRIPT_LIVE_WATERMARK_KEY,
    capability::TX_LOOKUP_WATERMARK_KEY, capability::WATERMARK_LEN, error::IndexError,
};
use bitcoin_rs_storage::{
    BufferedWriteBatch, ColumnFamily, KvStore, PrefixScanLimit, WriteCondition,
};
use tracing::debug;

/// Reserved `UtxoMeta` metadata keys: the `0x00` prefix is reserved for `TxIndex` metadata;
/// data row keys begin with ASCII letters and can never collide.
pub(super) const FORMAT_VERSION_KEY: &[u8] = crate::types::INDEX_FORMAT_VERSION_KEY;

/// On-disk format 11: `TxDir` txid rows with the key
/// `gen_id_BE8 || 0x01 || txid_prefix_8 || ordinal_BE4`, where `txid_prefix_8`
/// is the first eight bytes of the transaction id, `SpendDir` events with the
/// key `gen_id_BE8 || funding_txid_prefix_8 || vout_BE4 || spending_height_BE4 ||
/// spending_ordinal_BE4` and an empty value, where `funding_txid_prefix_8` is
/// the first eight bytes of the spent transaction id,
/// newest-first exact `ScriptHistory` occurrences, 43-byte
/// `ScriptLive` keys with u24 `vout`, 6-byte `TxPosition` locators, and
/// self-contained `ScriptLive` rows whose column value carries the full
/// script hash followed by the compact varint payload
/// `varint(compress_amount(value)) || varint((height << 1) | coinbase)`
/// (`PRJ-11`). Version 7 is reserved for the index-generation layout
/// (PRJ-05..09). Any older marker refuses start
/// (`UnsupportedTxIndexFormatVersion`), so startup recreates the derived
/// namespace and rebuilds it from chainstate; no in-place upgrade or dual-read
/// path exists. `bitcoin-rs-storage-convert rebuild-index` performs the same
/// reset offline. Every per-block tail log record carries the block hash anchor.
pub(super) const FORMAT_VERSION_VALUE: [u8; 4] = crate::types::INDEX_FORMAT_VERSION_VALUE;
pub(super) const LEGACY_FILTER_ROW_PREFIX: &[u8] = &[1, b'F'];

pub(super) const ORDINARY_STATE_REVISION_KEY: &[u8] = &[0x00, b'O'];

/// `[mask, process_epoch(u64 LE), base_version(u64 LE)]` (17 bytes).
/// `Idle(base_version + 1)`, which makes stale fences un-reusable (no ABA)
const RESET_CAPABILITIES_KEY: &[u8] = &[0x00, b'R'];

pub(super) const CONSUMER_CURSOR_KEY: &[u8] = &[0x00, b'C'];

const RESET_SCAN_LIMIT: PrefixScanLimit = PrefixScanLimit {
    max_rows: 1_000,
    max_bytes: 256 * 1024,
};

const RESET_IDLE_TAG: u8 = 0xFF;

const FULL_RESET_FLAG: u8 = 0x80;

const RESET_IDLE_LEN: usize = 1 + size_of::<u64>();

const RESET_CLAIM_LEN: usize = 1 + 2 * size_of::<u64>();

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ResetState {
    Idle {
        version: u64,
    },
    Claim {
        mask: u8,
        process_epoch: u64,
        base_version: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexWriteFence {
    state: IndexWriteFenceState,
    revision: Option<u64>,
    pub(super) watermarks: IndexWatermarks,
    pub(super) first_disconnected: Option<u32>,
}

impl IndexWriteFence {
    #[must_use]
    pub fn for_rollback(self, first_disconnected: u32) -> Self {
        Self {
            first_disconnected: Some(first_disconnected),
            ..self
        }
    }
    pub(crate) fn covers_filter_tip(&self, tip: &bitcoin_rs_chain::chain::TipSnapshot) -> bool {
        self.watermarks
            .compact_filters
            .is_some_and(|mark| mark.height == tip.height && mark.hash == tip.hash.to_le_bytes())
    }
    pub(super) fn committed(mut self) -> Self {
        self.revision = Some(self.revision.unwrap_or(0).saturating_add(1));
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IndexWriteFenceState {
    Absent,
    Idle([u8; RESET_IDLE_LEN]),
}

#[cfg(feature = "silent-payments")]
pub(super) struct TweakFence {
    state: IndexWriteFenceState,
    pub(super) publication: super::capability::TweakPublication,
}

#[cfg(feature = "silent-payments")]
impl TweakFence {
    pub(super) fn capture(
        snapshot: &dyn bitcoin_rs_storage::KvSnapshot,
    ) -> Result<Self, crate::types::TweakIndexError> {
        let state = match snapshot.get_bounded(
            ColumnFamily::UtxoMeta,
            RESET_CAPABILITIES_KEY,
            RESET_CLAIM_LEN,
        )? {
            None => IndexWriteFenceState::Absent,
            Some(bytes) => match parse_reset_state(&bytes)? {
                ResetState::Idle { version } => IndexWriteFenceState::Idle(encode_idle(version)),
                ResetState::Claim { .. } => return Err(IndexError::ResetInProgress.into()),
            },
        };
        Ok(Self {
            state,
            publication: super::capability::TweakPublication::read(snapshot)?,
        })
    }

    pub(super) fn commit(
        self,
        store: &dyn KvStore,
        watermark: Option<IndexWatermark>,
        mut batch: BufferedWriteBatch,
    ) -> Result<(), IndexError> {
        use super::capability::{TWEAK_PUBLICATION_KEY, TweakPublication};

        let revision = self.publication.revision;
        let expected = self.publication.to_bytes();
        let publication = if revision == 0 {
            WriteCondition::Absent {
                cf: ColumnFamily::UtxoMeta,
                key: TWEAK_PUBLICATION_KEY,
            }
        } else {
            WriteCondition::Equals {
                cf: ColumnFamily::UtxoMeta,
                key: TWEAK_PUBLICATION_KEY,
                expected: &expected,
            }
        };
        let next = TweakPublication {
            revision: revision
                .checked_add(1)
                .ok_or(IndexError::StateRevisionOverflow)?,
            watermark,
        };
        batch.put(
            ColumnFamily::UtxoMeta,
            TWEAK_PUBLICATION_KEY,
            &next.to_bytes(),
        );
        if !store.write_durable_if(&[reset_condition(&self.state), publication], batch)? {
            return Err(IndexError::StaleIndexState);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsumerCursorUpdate<'a> {
    Keep,
    Set(&'a [u8]),
    Clear,
}

fn encode_idle(version: u64) -> [u8; RESET_IDLE_LEN] {
    let mut value = [0_u8; RESET_IDLE_LEN];
    value[0] = RESET_IDLE_TAG;
    value[1..].copy_from_slice(&version.to_le_bytes());
    value
}

fn encode_claim(mask: u8, process_epoch: u64, base_version: u64) -> [u8; RESET_CLAIM_LEN] {
    let mut value = [0_u8; RESET_CLAIM_LEN];
    value[0] = mask;
    value[1..9].copy_from_slice(&process_epoch.to_le_bytes());
    value[9..].copy_from_slice(&base_version.to_le_bytes());
    value
}

fn reset_capability_mask(mask: u8) -> u8 {
    mask & !FULL_RESET_FLAG
}

fn valid_reset_mask(mask: u8) -> bool {
    let capabilities = reset_capability_mask(mask);
    capabilities != 0
        && IndexCapabilities::from_mask(capabilities).is_ok()
        && (mask & FULL_RESET_FLAG == 0 || capabilities == IndexCapabilities::ALL.to_mask())
}

fn decode_le_u64(bytes: &[u8]) -> Result<u64, IndexError> {
    let raw: [u8; size_of::<u64>()] = bytes
        .try_into()
        .map_err(|_| IndexError::InvalidResetMarker)?;
    Ok(u64::from_le_bytes(raw))
}

fn decode_state_revision(bytes: &[u8]) -> Result<u64, IndexError> {
    let raw: [u8; size_of::<u64>()] = bytes
        .try_into()
        .map_err(|_| IndexError::InvalidStateRevision)?;
    Ok(u64::from_le_bytes(raw))
}

fn parse_reset_state(bytes: &[u8]) -> Result<ResetState, IndexError> {
    match bytes {
        [RESET_IDLE_TAG, version @ ..] if version.len() == size_of::<u64>() => {
            Ok(ResetState::Idle {
                version: decode_le_u64(version)?,
            })
        }
        [mask, process_epoch_and_base @ ..]
            if process_epoch_and_base.len() == 2 * size_of::<u64>() && valid_reset_mask(*mask) =>
        {
            Ok(ResetState::Claim {
                mask: *mask,
                process_epoch: decode_le_u64(&process_epoch_and_base[..8])?,
                base_version: decode_le_u64(&process_epoch_and_base[8..])?,
            })
        }
        _ => Err(IndexError::InvalidResetMarker),
    }
}

impl<S: KvStore> super::IndexWriter<S> {
    pub(crate) fn check_startup_reset(store: &S) -> Result<(), IndexError> {
        if let Some(bytes) = store.get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?
            && let ResetState::Claim { mask, .. } = parse_reset_state(&bytes)?
            && mask & FULL_RESET_FLAG != 0
        {
            match store.get_bounded(
                ColumnFamily::UtxoMeta,
                super::capability::TWEAK_PUBLICATION_KEY,
                0,
            ) {
                Ok(None) => return Err(IndexError::FullResetRequired),
                Ok(Some(_)) | Err(bitcoin_rs_storage::BoundedReadError::Limit { .. }) => {}
                Err(error) => return Err(bitcoin_rs_storage::StorageError::backend(error).into()),
            }
        }
        Ok(())
    }
}

pub(super) fn capture_write_fence<S: KvStore>(
    store: &S,
    generation: u64,
) -> Result<IndexWriteFence, IndexError> {
    let snapshot = store.snapshot()?;
    let observed_reset = snapshot.get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?;
    let observed_revision = snapshot.get(ColumnFamily::UtxoMeta, ORDINARY_STATE_REVISION_KEY)?;
    let observed_tx_lookup = snapshot.get(ColumnFamily::UtxoMeta, TX_LOOKUP_WATERMARK_KEY)?;
    let observed_script_history =
        snapshot.get(ColumnFamily::UtxoMeta, SCRIPT_HISTORY_WATERMARK_KEY)?;
    let observed_script_live = snapshot.get(ColumnFamily::UtxoMeta, SCRIPT_LIVE_WATERMARK_KEY)?;
    let observed_filters = snapshot.get(ColumnFamily::UtxoMeta, COMPACT_FILTERS_WATERMARK_KEY)?;
    drop(snapshot);

    let state = match observed_reset.as_deref() {
        None => IndexWriteFenceState::Absent,
        Some(bytes) => match parse_reset_state(bytes) {
            Ok(ResetState::Idle { .. }) => IndexWriteFenceState::Idle(
                bytes
                    .try_into()
                    .map_err(|_| IndexError::InvalidResetMarker)?,
            ),
            Ok(ResetState::Claim { process_epoch, .. }) => {
                debug!(
                    process_epoch,
                    generation, "cooperatively completing pending capability reset claim"
                );
                resume_capability_reset(store, generation, ResetRequest::Resume)?;
                return Err(IndexError::ResetInProgress);
            }
            Err(error) => {
                ensure_raw_reset_live(store, generation, Some(bytes))?;
                return Err(error);
            }
        },
    };

    let decoded: Result<(Option<u64>, IndexWatermarks), IndexError> = (|| {
        let revision = observed_revision
            .as_deref()
            .map(decode_state_revision)
            .transpose()?;
        let watermarks = IndexWatermarks {
            tx_lookup: observed_tx_lookup
                .as_deref()
                .map(IndexWatermark::from_bytes)
                .transpose()?,
            script_history: observed_script_history
                .as_deref()
                .map(IndexWatermark::from_bytes)
                .transpose()?,
            compact_filters: observed_filters
                .as_deref()
                .map(IndexWatermark::from_bytes)
                .transpose()?,
            script_live: observed_script_live
                .as_deref()
                .map(IndexWatermark::from_bytes)
                .transpose()?,
        };
        Ok((revision, watermarks))
    })();
    ensure_reset_live(store, generation, &state)?;
    let (revision, watermarks) = decoded?;

    Ok(IndexWriteFence {
        state,
        revision,
        watermarks,
        first_disconnected: None,
    })
}

fn reset_condition(state: &IndexWriteFenceState) -> WriteCondition<'_> {
    match state {
        IndexWriteFenceState::Absent => WriteCondition::Absent {
            cf: ColumnFamily::UtxoMeta,
            key: RESET_CAPABILITIES_KEY,
        },
        IndexWriteFenceState::Idle(expected) => WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key: RESET_CAPABILITIES_KEY,
            expected,
        },
    }
}

fn ensure_reset_live<S: KvStore>(
    store: &S,
    generation: u64,
    state: &IndexWriteFenceState,
) -> Result<(), IndexError> {
    let current = store.get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?;
    let live = match (state, current.as_deref()) {
        (IndexWriteFenceState::Absent, None) => true,
        (IndexWriteFenceState::Idle(expected), Some(bytes)) => bytes == expected.as_slice(),
        _ => false,
    };
    if live {
        return Ok(());
    }
    resume_capability_reset(store, generation, ResetRequest::Resume)?;
    Err(IndexError::ResetInProgress)
}

fn ensure_raw_reset_live<S: KvStore>(
    store: &S,
    generation: u64,
    observed: Option<&[u8]>,
) -> Result<(), IndexError> {
    if store
        .get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?
        .as_deref()
        == observed
    {
        return Ok(());
    }
    resume_capability_reset(store, generation, ResetRequest::Resume)?;
    Err(IndexError::ResetInProgress)
}

#[derive(Clone, Copy)]
struct ExactResetClaim {
    bytes: [u8; RESET_CLAIM_LEN],
}

impl ExactResetClaim {
    fn from_observed(observed: &[u8]) -> Self {
        let mut bytes = [0_u8; RESET_CLAIM_LEN];
        bytes.copy_from_slice(observed);
        Self { bytes }
    }

    fn full(bytes: [u8; RESET_CLAIM_LEN]) -> Self {
        Self { bytes }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    fn with_mask(mut self, mask: u8) -> Self {
        self.bytes[0] = mask;
        self
    }

    fn condition(&self) -> WriteCondition<'_> {
        WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key: RESET_CAPABILITIES_KEY,
            expected: self.as_slice(),
        }
    }
}

struct ResetWork {
    mask: u8,
    claim: ExactResetClaim,
    revision: Option<u64>,
    next_reset: [u8; RESET_IDLE_LEN],
    next_revision: [u8; size_of::<u64>()],
}

fn prepare_reset_work(
    mask: u8,
    claim: ExactResetClaim,
    base_version: u64,
    revision: Option<u64>,
) -> Result<ResetWork, IndexError> {
    let next_reset_version = base_version
        .checked_add(1)
        .ok_or(IndexError::ResetVersionOverflow)?;
    let next_revision = revision
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(IndexError::StateRevisionOverflow)?;
    Ok(ResetWork {
        mask,
        claim,
        revision,
        next_reset: encode_idle(next_reset_version),
        next_revision: next_revision.to_le_bytes(),
    })
}

fn revision_condition(
    revision: Option<u64>,
    encoded: &[u8; size_of::<u64>()],
) -> WriteCondition<'_> {
    match revision {
        Some(_) => WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key: ORDINARY_STATE_REVISION_KEY,
            expected: encoded,
        },
        None => WriteCondition::Absent {
            cf: ColumnFamily::UtxoMeta,
            key: ORDINARY_STATE_REVISION_KEY,
        },
    }
}

fn watermark_condition<'a>(
    encoded: Option<&'a [u8; WATERMARK_LEN]>,
    key: &'static [u8],
) -> WriteCondition<'a> {
    match encoded {
        Some(expected) => WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key,
            expected,
        },
        None => WriteCondition::Absent {
            cf: ColumnFamily::UtxoMeta,
            key,
        },
    }
}

pub(super) fn commit_ordinary<S: KvStore>(
    store: &S,
    generation: u64,
    fence: &IndexWriteFence,
    mut batch: BufferedWriteBatch,
) -> Result<(), IndexError> {
    let next_revision = fence
        .revision
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(IndexError::StateRevisionOverflow)?;
    batch.put(
        ColumnFamily::UtxoMeta,
        ORDINARY_STATE_REVISION_KEY,
        &next_revision.to_le_bytes(),
    );
    let revision_bytes = fence.revision.unwrap_or(0).to_le_bytes();
    let tx_lookup = fence
        .watermarks
        .tx_lookup
        .map(|watermark| watermark.to_bytes());
    let script_history = fence
        .watermarks
        .script_history
        .map(|watermark| watermark.to_bytes());
    let script_live = fence
        .watermarks
        .script_live
        .map(|watermark| watermark.to_bytes());
    let compact_filters = fence.watermarks.compact_filters.map(|w| w.to_bytes());
    let conditions = [
        reset_condition(&fence.state),
        revision_condition(fence.revision, &revision_bytes),
        watermark_condition(tx_lookup.as_ref(), TX_LOOKUP_WATERMARK_KEY),
        watermark_condition(script_history.as_ref(), SCRIPT_HISTORY_WATERMARK_KEY),
        watermark_condition(script_live.as_ref(), SCRIPT_LIVE_WATERMARK_KEY),
        watermark_condition(compact_filters.as_ref(), COMPACT_FILTERS_WATERMARK_KEY),
    ];
    if store.write_durable_if(&conditions, batch)? {
        return Ok(());
    }
    ensure_reset_live(store, generation, &fence.state)?;
    Err(IndexError::StaleIndexState)
}

pub(super) fn ensure_fence_live<S: KvStore>(
    store: &S,
    generation: u64,
    fence: &IndexWriteFence,
) -> Result<(), IndexError> {
    let snapshot = store.snapshot()?;
    let current_reset = snapshot.get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?;
    let current_revision = snapshot.get(ColumnFamily::UtxoMeta, ORDINARY_STATE_REVISION_KEY)?;
    drop(snapshot);

    let reset_live = match (&fence.state, current_reset.as_deref()) {
        (IndexWriteFenceState::Absent, None) => true,
        (IndexWriteFenceState::Idle(expected), Some(bytes)) => bytes == expected.as_slice(),
        _ => false,
    };
    if !reset_live {
        resume_capability_reset(store, generation, ResetRequest::Resume)?;
        return Err(IndexError::ResetInProgress);
    }
    let revision_bytes = fence.revision.unwrap_or(0).to_le_bytes();
    let expected_revision: Option<&[u8]> = fence.revision.map(|_| revision_bytes.as_slice());
    if current_revision.as_deref() == expected_revision {
        return Ok(());
    }
    Err(IndexError::StaleIndexState)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ResetRequest {
    Resume,
    Capabilities(IndexCapabilities),
    Full,
}

fn acquire_capability_reset<S: KvStore>(
    store: &S,
    request: ResetRequest,
    generation: u64,
) -> Result<Option<ResetWork>, IndexError> {
    let requested_mask = match request {
        ResetRequest::Resume => 0,
        ResetRequest::Capabilities(selected) => selected.to_mask(),
        ResetRequest::Full => FULL_RESET_FLAG | IndexCapabilities::ALL.to_mask(),
    };
    loop {
        let snapshot = store.snapshot()?;
        let observed = snapshot.get(ColumnFamily::UtxoMeta, RESET_CAPABILITIES_KEY)?;
        let observed_revision =
            snapshot.get(ColumnFamily::UtxoMeta, ORDINARY_STATE_REVISION_KEY)?;
        drop(snapshot);

        let revision = match observed_revision
            .as_deref()
            .map(decode_state_revision)
            .transpose()
        {
            Ok(revision) => revision,
            Err(error) => {
                ensure_raw_reset_live(store, generation, observed.as_deref())?;
                return Err(error);
            }
        };
        let revision_bytes = revision.unwrap_or(0).to_le_bytes();

        let Some((current_mask, base_version, observed_claim)) =
            parse_observed_reset_state(store, generation, observed.as_deref(), requested_mask)?
        else {
            return Ok(None);
        };
        let mask = current_mask | requested_mask;
        if !valid_reset_mask(mask) {
            return Err(IndexError::InvalidResetMarker);
        }

        if let Some(claim) = observed_claim
            && mask == current_mask
            && request != ResetRequest::Full
        {
            return prepare_reset_work(mask, claim, base_version, revision).map(Some);
        }

        let claim = match observed_claim {
            Some(claim) => claim.with_mask(mask),
            None => ExactResetClaim::full(encode_claim(mask, generation, base_version)),
        };
        let work = prepare_reset_work(mask, claim, base_version, revision)?;
        let observed_reset_condition = match observed.as_deref() {
            Some(expected) => WriteCondition::Equals {
                cf: ColumnFamily::UtxoMeta,
                key: RESET_CAPABILITIES_KEY,
                expected,
            },
            None => WriteCondition::Absent {
                cf: ColumnFamily::UtxoMeta,
                key: RESET_CAPABILITIES_KEY,
            },
        };
        let conditions = [
            observed_reset_condition,
            revision_condition(revision, &revision_bytes),
        ];
        let mut batch = build_reset_batch(store, &work, mask)?;
        if request == ResetRequest::Full {
            super::rows::delete_all_tweak_rows(&mut batch);
            batch.delete(
                ColumnFamily::UtxoMeta,
                super::capability::TWEAK_PUBLICATION_KEY,
            );
        }
        if store.write_durable_if(&conditions, batch)? {
            return Ok(Some(work));
        }
    }
}

pub(super) fn resume_capability_reset<S: KvStore>(
    store: &S,
    generation: u64,
    mut request: ResetRequest,
) -> Result<(), IndexError> {
    loop {
        let Some(work) = acquire_capability_reset(store, request, generation)? else {
            return Ok(());
        };
        request = ResetRequest::Resume;
        let capabilities = IndexCapabilities::from_mask(reset_capability_mask(work.mask))?;
        let scans = reset_scan_families(store, capabilities)?;
        let revision_bytes = work.revision.unwrap_or(0).to_le_bytes();
        let conditions = [
            work.claim.condition(),
            revision_condition(work.revision, &revision_bytes),
        ];
        let scan_slices: Vec<(ColumnFamily, &[u8])> = scans
            .iter()
            .map(|(cf, prefix)| (*cf, prefix.as_slice()))
            .collect();
        let claim_changed = purge_family_scans(store, &scan_slices, &conditions)?;
        if claim_changed {
            continue;
        }

        let mut completion = store.new_batch();
        completion.put(
            ColumnFamily::UtxoMeta,
            RESET_CAPABILITIES_KEY,
            &work.next_reset,
        );
        completion.put(
            ColumnFamily::UtxoMeta,
            ORDINARY_STATE_REVISION_KEY,
            &work.next_revision,
        );
        if store.write_durable_if(&conditions, completion)? {
            return Ok(());
        }
    }
}
const TAIL_BOUND_CAPABILITIES: [IndexCapability; 3] = [
    IndexCapability::TxLookup,
    IndexCapability::ScriptHistory,
    IndexCapability::CompactFilters,
];

fn clears_shared_tail_logs<S: KvStore>(
    store: &S,
    capabilities: IndexCapabilities,
) -> Result<bool, IndexError> {
    if !TAIL_BOUND_CAPABILITIES
        .iter()
        .any(|capability| capabilities.contains(*capability))
    {
        return Ok(false);
    }
    for capability in TAIL_BOUND_CAPABILITIES {
        if !capabilities.contains(capability)
            && store
                .get(ColumnFamily::UtxoMeta, capability.watermark_key())?
                .is_some()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn build_reset_batch<S: KvStore>(
    store: &S,
    work: &ResetWork,
    mask: u8,
) -> Result<BufferedWriteBatch, IndexError> {
    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::UtxoMeta,
        RESET_CAPABILITIES_KEY,
        work.claim.as_slice(),
    );
    batch.put(
        ColumnFamily::UtxoMeta,
        FORMAT_VERSION_KEY,
        &FORMAT_VERSION_VALUE,
    );
    let capabilities = IndexCapabilities::from_mask(reset_capability_mask(mask))?;
    for capability in capabilities.iter() {
        batch.delete(ColumnFamily::UtxoMeta, capability.watermark_key());
        batch.delete(
            ColumnFamily::IdxMeta,
            &crate::segment::meta_gen_key(capability),
        );
        let (sealed_start, sealed_end) = crate::segment::sealed_gen_range(capability);
        batch.delete_range(ColumnFamily::IdxMeta, &sealed_start, &sealed_end);
    }
    if capabilities.contains(IndexCapability::CompactFilters) {
        batch.delete_range(
            ColumnFamily::IdxMeta,
            crate::segment::format::STALE_FILTER_PREFIX,
            b"filter/stale0",
        );
    }
    if clears_shared_tail_logs(store, capabilities)? {
        batch.delete_range(
            ColumnFamily::IdxMeta,
            crate::segment::tail::LOG_PREFIX,
            crate::segment::tail::LOG_END,
        );
    }
    crate::index::capability::delete_selected_floors(&mut batch, capabilities);
    batch.delete(ColumnFamily::UtxoMeta, CONSUMER_CURSOR_KEY);
    Ok(batch)
}

fn reset_scan_families<S: KvStore>(
    store: &S,
    capabilities: IndexCapabilities,
) -> Result<Vec<(ColumnFamily, Vec<u8>)>, IndexError> {
    let mut scans: Vec<(ColumnFamily, Vec<u8>)> = capabilities
        .iter()
        .flat_map(IndexCapability::column_families)
        .map(|&cf| (cf, Vec::new()))
        .collect();
    let unselected_cursor_remains = IndexCapability::ALL.into_iter().try_fold(
        false,
        |remains, capability| -> Result<bool, IndexError> {
            if capabilities.contains(capability) {
                return Ok(remains);
            }
            let published = store
                .get(ColumnFamily::UtxoMeta, capability.watermark_key())?
                .is_some();
            if published {
                scans.retain(|(family, _)| !capability.column_families().contains(family));
            }
            Ok(remains || published)
        },
    )?;
    if !unselected_cursor_remains {
        scans.push((ColumnFamily::BlockHeaders, Vec::new()));
    }
    if capabilities.contains(IndexCapability::CompactFilters) {
        scans.push((ColumnFamily::UtxoMeta, LEGACY_FILTER_ROW_PREFIX.to_vec()));
    }
    for capability in capabilities.iter() {
        if capability != IndexCapability::ScriptLive {
            scans.push((
                ColumnFamily::IdxMeta,
                crate::segment::meta_gen_key(capability),
            ));
        }
    }
    if clears_shared_tail_logs(store, capabilities)? {
        scans.push((
            ColumnFamily::IdxMeta,
            crate::segment::tail::LOG_PREFIX.to_vec(),
        ));
    }
    Ok(scans)
}

fn purge_family_scans<S: KvStore>(
    store: &S,
    scans: &[(ColumnFamily, &[u8])],
    conditions: &[WriteCondition<'_>],
) -> Result<bool, IndexError> {
    for &(cf, prefix) in scans {
        loop {
            let scan = store.scan_prefix_bounded(cf, prefix, RESET_SCAN_LIMIT)?;
            if scan.rows.is_empty() {
                if scan.complete {
                    break;
                }
                return Err(IndexError::ResetScanIncomplete);
            }
            let mut batch = store.new_batch();
            for (key, _) in scan.rows {
                batch.delete(cf, &key);
            }
            if !store.write_durable_if(conditions, batch)? {
                return Ok(true);
            }
            if scan.complete {
                break;
            }
        }
    }
    Ok(false)
}
fn parse_observed_reset_state<S: KvStore>(
    store: &S,
    generation: u64,
    observed: Option<&[u8]>,
    requested_mask: u8,
) -> Result<Option<(u8, u64, Option<ExactResetClaim>)>, IndexError> {
    match observed {
        Some(bytes) => match parse_reset_state(bytes) {
            Ok(ResetState::Idle { .. }) if requested_mask == 0 => Ok(None),
            Ok(ResetState::Idle { version }) => Ok(Some((0, version, None))),
            Ok(ResetState::Claim {
                mask, base_version, ..
            }) => Ok(Some((
                mask,
                base_version,
                Some(ExactResetClaim::from_observed(bytes)),
            ))),
            Err(error) => {
                ensure_raw_reset_live(store, generation, Some(bytes))?;
                Err(error)
            }
        },
        None if requested_mask == 0 => Ok(None),
        None => Ok(Some((0, 0, None))),
    }
}

#[cfg(all(test, feature = "silent-payments"))]
mod tweak_fence_tests {
    use super::*;
    use crate::types::TweakIndexError;
    use bitcoin_rs_storage::MemoryKvStore;
    use std::sync::Arc;

    // IDX-04, IDX-05
    #[test]
    fn interrupted_ordinary_reset_cannot_authorize_tweak_namespace_removal()
    -> Result<(), TweakIndexError> {
        let store = Arc::new(MemoryKvStore::new());
        let writer = crate::IndexWriter::open(Arc::clone(&store), 1)?;
        writer.reset_block_tweaks()?;
        store
            .put(
                ColumnFamily::UtxoMeta,
                RESET_CAPABILITIES_KEY,
                &encode_claim(IndexCapabilities::ALL.to_mask(), 1, 0),
            )
            .map_err(IndexError::from)?;
        crate::IndexWriter::check_startup_reset(store.as_ref())?;
        let reopened = crate::IndexWriter::open(Arc::clone(&store), 2)?;
        let before = TweakFence::capture(store.snapshot().map_err(IndexError::from)?.as_ref())?;
        assert_ne!(before.publication.revision, 0);
        assert_eq!(reopened.block_tweaks_watermark()?, None);
        Ok(())
    }

    // IDX-04, IDX-05
    #[test]
    fn reset_claims_distinguish_full_resets_without_tweak_publication()
    -> Result<(), TweakIndexError> {
        for (mask, expected) in [
            (IndexCapabilities::ALL.to_mask(), false),
            (FULL_RESET_FLAG | IndexCapabilities::ALL.to_mask(), true),
        ] {
            let store = Arc::new(MemoryKvStore::new());
            let writer = crate::IndexWriter::open(Arc::clone(&store), 1)?;
            drop(writer);
            store
                .put(
                    ColumnFamily::UtxoMeta,
                    RESET_CAPABILITIES_KEY,
                    &encode_claim(mask, 1, 0),
                )
                .map_err(IndexError::from)?;
            let result = crate::IndexWriter::check_startup_reset(store.as_ref());
            assert_eq!(
                matches!(result, Err(IndexError::FullResetRequired)),
                expected,
                "mask {mask:#x}"
            );
        }
        Ok(())
    }

    // IDX-04, IDX-10
    #[test]
    fn stale_tweak_publication_cannot_cross_empty_reset_or_namespace_reset()
    -> Result<(), TweakIndexError> {
        let store = Arc::new(MemoryKvStore::new());
        let writer = crate::IndexWriter::open(Arc::clone(&store), 1)?;
        let before = TweakFence::capture(store.snapshot().map_err(IndexError::from)?.as_ref())?;
        writer.reset_block_tweaks()?;
        let stale = Some(IndexWatermark {
            height: 0,
            hash: [7; 32],
        });
        assert!(matches!(
            before.commit(store.as_ref(), stale, store.new_batch()),
            Err(IndexError::StaleIndexState)
        ));
        let fenced = TweakFence::capture(store.snapshot().map_err(IndexError::from)?.as_ref())?;
        crate::IndexWriter::reset_index(store.as_ref(), 2)?;
        writer.reset_block_tweaks()?;
        assert!(matches!(
            fenced.commit(store.as_ref(), stale, store.new_batch()),
            Err(IndexError::StaleIndexState)
        ));
        assert_eq!(writer.block_tweaks_watermark()?, None);
        Ok(())
    }
}
