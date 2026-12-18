use super::DerivedIndexLifecycle;
use super::DerivedIndexOpenSpec;
use super::DerivedIndexRuntime;
use super::DerivedIndexWorker;
use super::Generation;
use super::namespace::NAMESPACE_REGISTRY;
use super::namespace::NamespaceRegistry;
use super::startup::fail_worker;
use super::startup::run_worker_with_open;
use arc_swap::ArcSwap;
use bitcoin_rs_chain::chain::{BlockTreeReader, TipReader};
use bitcoin_rs_consensus::latch::LatchWriter;
use bitcoin_rs_storage::block_body::BlockBodySource;
use bitcoin_rs_storage::block_body::BlockBodyStore;
use bitcoin_rs_storage::pruning::HistoryAccess;
use crossbeam_channel::Receiver;
use std::sync::Arc;
use std::thread;

impl DerivedIndexWorker {
    pub fn spawn_with_open(
        runtime: Arc<DerivedIndexRuntime>,
        spec: DerivedIndexOpenSpec,
        lifecycle: Arc<ArcSwap<DerivedIndexLifecycle>>,
        generation: Generation,
        applied_tip: TipReader,
        block_tree: BlockTreeReader,
        body_store: Option<Arc<dyn BlockBodyStore>>,
        history: HistoryAccess,
        body_source: Option<Arc<dyn BlockBodySource>>,
        chain_events: Arc<dyn crate::reconcile::ChainCursorSource>,
        reporter: Arc<dyn crate::runtime::IndexAheadSink>,
        shutdown: impl Into<bitcoin_rs_consensus::latch::LatchReader>,
        wake_rx: Receiver<()>,
    ) -> std::io::Result<Self> {
        if spec
            .enabled
            .contains(crate::IndexCapability::CompactFilters)
        {
            runtime.disconnected_filters.get_or_init(|| {
                super::disconnected_filters::Disconnects::new(spec.rollback_rebuild_cutover)
            });
        }
        let shutdown = shutdown.into();
        let namespace_key =
            NamespaceRegistry::validate_child(&spec.canonical_data_root, spec.namespace).ok();
        let runtime_for_thread = Arc::clone(&runtime);
        let generation_for_thread = generation.clone();
        let open_abandoned = LatchWriter::new();
        let open_abandoned_reader = open_abandoned.reader();
        let join_handle = thread::Builder::new()
            .name("bitcoin-rs-txindex".to_owned())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_worker_with_open(
                        &runtime_for_thread,
                        spec,
                        &lifecycle,
                        &generation_for_thread,
                        applied_tip,
                        block_tree,
                        body_store,
                        history,
                        body_source,
                        &chain_events,
                        reporter,
                        &shutdown,
                        &wake_rx,
                        &open_abandoned,
                    );
                }));
                match result {
                    Ok(()) => {}
                    Err(payload) => {
                        let message = payload
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                            .unwrap_or("txindex worker panicked during open");
                        tracing::error!(%message, "txindex worker panicked");
                        fail_worker(
                            &runtime_for_thread,
                            &lifecycle,
                            &generation_for_thread,
                            message,
                        );
                    }
                }
            })?;
        Ok(Self {
            runtime,
            join_handle: Some(join_handle),
            generation,
            namespace_key,
            open_abandoned: open_abandoned_reader,
        })
    }

    pub fn is_finished(&self) -> bool {
        self.join_handle
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
    }

    pub fn open_was_abandoned(&self) -> bool {
        self.open_abandoned.is_triggered()
    }

    pub fn join(mut self) {
        self.runtime.request_shutdown();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    pub fn detach(&mut self) {
        self.join_handle = None;
    }

    pub fn poison_namespace(&self) {
        if let Some(key) = &self.namespace_key {
            NAMESPACE_REGISTRY.poison(key, self.generation.id());
        }
    }
}

impl Drop for DerivedIndexWorker {
    fn drop(&mut self) {
        self.runtime.request_shutdown();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}
