use super::{BlockSync, SyncFrontier};

/// Progress heights for sync telemetry.
///
/// `connected_height` is the in-memory frontier tip and
/// `applied_height` is the durable height. `header_height` is the
/// highest header height observed by the frontier.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct SyncProgressHeights {
    pub connected_height: u32,
    pub applied_height: u32,
    pub header_height: u32,
}

impl BlockSync {
    pub(super) fn progress_heights(&self, frontier: &SyncFrontier) -> SyncProgressHeights {
        let (connected_height, header_height) = frontier.heights();
        SyncProgressHeights {
            connected_height,
            applied_height: self.chain.durable_height(),
            header_height,
        }
    }

    pub fn emit_sync_progress(&self) {
        let now = std::time::Instant::now();
        let chain = self.observe_chain_frontier();
        let frontier = self.observe_frontier(chain, now);
        let plan = frontier.plan();
        let SyncProgressHeights {
            applied_height,
            connected_height,
            header_height,
        } = self.progress_heights(&frontier);
        let live_peers = frontier.usable_peers.len();
        let in_ibd = frontier.in_ibd;
        let gap = header_height.saturating_sub(applied_height);

        if let Some(reason) = plan.no_progress
            && reason != crate::p2p::sync::NoProgressReason::AtTip
        {
            let blocker = plan.body_source_blocker;
            log::warn!(
                "sync progress: frontier cannot advance: applied_height={applied_height} connected_height={connected_height} header_height={header_height} gap={gap} peers={live_peers} ibd={in_ibd} reason={reason} body_source={blocker:?}"
            );
            return;
        }
        if in_ibd {
            log::info!(
                "sync progress: applied_height={applied_height} connected_height={connected_height} header_height={header_height} gap={gap} peers={live_peers} ibd=true"
            );
        } else {
            log::info!(
                "sync progress: applied_height={applied_height} connected_height={connected_height} header_height={header_height} peers={live_peers} ibd=false"
            );
        }
    }

    /// INVARIANT: telemetry never decides initial block download from
    ///   heights. The applied and header heights, and `gap`, stay progress
    ///   facts only.
    pub(super) fn in_initial_block_download(&self) -> bool {
        self.ibd.is_active(
            bitcoin_rs_consensus::primitives::unix_time_secs(),
            self.chain.network(),
        )
    }

    pub(super) fn record_sync_metrics(&self) {
        let (
            pending_blocks,
            pending_bytes,
            received_blocks,
            received_bytes,
            pending_blocks_high_water,
            pending_bytes_high_water,
            staged_blocks_high_water,
            staged_bytes_high_water,
            staged_decoded_bytes,
            staged_retained_bytes,
            staged_retained_bytes_high_water,
            inbound_block_queue_depth,
            inbound_header_queue_depth,
        ) = {
            let scheduler = self.scheduler.lock();
            let window = &scheduler.window;
            let stager = &scheduler.stager;
            let (pending_blocks_high_water, pending_bytes_high_water) = window.pending_high_water();
            (
                window.pending_len(),
                window.pending_bytes(),
                stager.received_len(),
                stager.received_bytes(),
                pending_blocks_high_water,
                pending_bytes_high_water,
                stager.received_high_water(),
                stager.received_bytes_high_water(),
                stager.decoded_bytes(),
                stager.retained_attributed_bytes(),
                stager.retained_attributed_bytes_high_water(),
                self.inbound_blocks_rx.len(),
                self.inbound_headers_rx.len(),
            )
        };
        record_pending_gauges(
            (pending_blocks, pending_bytes),
            (pending_blocks_high_water, pending_bytes_high_water),
        );
        metrics::gauge!("node.sync.received_blocks").set(metric_count(received_blocks));
        metrics::gauge!("node.sync.received_bytes").set(metric_count(received_bytes));
        metrics::gauge!("node.sync.staged_blocks_high_water")
            .set(metric_count(staged_blocks_high_water));
        metrics::gauge!("node.sync.staged_bytes_high_water")
            .set(metric_count(staged_bytes_high_water));
        metrics::gauge!("node.sync.staged_decoded_bytes").set(metric_bytes(staged_decoded_bytes));
        metrics::gauge!("node.sync.staged_retained_bytes").set(metric_bytes(staged_retained_bytes));
        metrics::gauge!("node.sync.staged_retained_bytes_high_water")
            .set(metric_bytes(staged_retained_bytes_high_water));
        metrics::gauge!("node.sync.inbound_block_queue_depth")
            .set(metric_count(inbound_block_queue_depth));
        metrics::gauge!("node.sync.inbound_header_queue_depth")
            .set(metric_count(inbound_header_queue_depth));
    }

    pub(super) fn record_pending_sync_metrics(&self) {
        let (pending, high_water) = {
            let scheduler = self.scheduler.lock();
            let window = &scheduler.window;
            (
                (window.pending_len(), window.pending_bytes()),
                window.pending_high_water(),
            )
        };
        record_pending_gauges(pending, high_water);
    }
}

fn record_pending_gauges(
    (blocks, bytes): (usize, usize),
    (peak_blocks, peak_bytes): (usize, usize),
) {
    metrics::gauge!("node.sync.pending_blocks").set(metric_count(blocks));
    metrics::gauge!("node.sync.pending_bytes").set(metric_bytes(bytes));
    metrics::gauge!("node.sync.pending_blocks_high_water").set(metric_count(peak_blocks));
    metrics::gauge!("node.sync.pending_bytes_high_water").set(metric_bytes(peak_bytes));
}

pub(super) fn metric_count(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn metric_bytes(value: usize) -> f64 {
    let value = u64::try_from(value).unwrap_or(u64::MAX);
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    f64::from(high).mul_add(4_294_967_296.0, f64::from(low))
}

#[cfg(test)]
mod tests {
    use super::metric_bytes;

    #[test]
    fn metric_bytes_is_exact_across_the_u32_boundary() {
        assert_eq!(metric_bytes(0).to_bits(), 0.0_f64.to_bits());
        assert_eq!(metric_bytes(4_096).to_bits(), 4_096.0_f64.to_bits());
        if let Ok(above_u32) = usize::try_from(5_000_000_000_u64) {
            assert_eq!(
                metric_bytes(above_u32).to_bits(),
                5_000_000_000.0_f64.to_bits()
            );
        }
    }
}
