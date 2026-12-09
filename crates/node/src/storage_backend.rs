use std::path::Path;
use std::sync::Arc;

use bitcoin_rs_storage::{KvStore, StorageBackend, StorageError, StoreGuard};

#[derive(Clone, Default)]
pub(crate) struct EngineCache {
    pub bytes: Option<u64>,
    pub shared: Option<Arc<bitcoin_rs_storage::RocksDbResources>>,
    #[cfg(feature = "surrealkv")]
    pub surreal_charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
}

pub(crate) trait StoreConsumer {
    type Output;
    type Error: From<StorageError>;

    fn consume<S>(self, store: Arc<S>) -> Result<Self::Output, Self::Error>
    where
        S: KvStore;
}

pub(crate) fn open_generic<C>(
    namespace: &str,
    backend: StorageBackend,
    path: &Path,
    cache: EngineCache,
    guard: &StoreGuard,
    consumer: C,
) -> Result<C::Output, C::Error>
where
    C: StoreConsumer,
{
    if let Some(found) = bitcoin_rs_storage::detect_engine(path)? {
        if found != backend {
            return Err(StorageError::Backend(format!(
                "{namespace} was created by {found}; start with --storage-backend {found} or convert with bitcoin-rs-storage-convert"
            ))
            .into());
        }
    }

    match backend {
        StorageBackend::RocksDb => {
            let opened = match cache.shared {
                Some(shared) => bitcoin_rs_storage::RocksDbStore::open_shared(path, shared)?,
                None => bitcoin_rs_storage::RocksDbStore::open_with_cache(
                    path,
                    cache
                        .bytes
                        .unwrap_or(bitcoin_rs_storage::ROCKSDB_DEFAULT_CACHE_BYTES),
                )?,
            };
            consumer.consume(Arc::new(opened.guarded_by(Arc::clone(guard))))
        }
        #[cfg(feature = "surrealkv")]
        StorageBackend::SurrealKv => {
            let cache_bytes = cache.bytes.unwrap_or(0);
            let opened = match cache.surreal_charge {
                Some(charge) => {
                    bitcoin_rs_storage::SurrealKvStore::open_budgeted(path, cache_bytes, charge)?
                }
                None => bitcoin_rs_storage::SurrealKvStore::open_with_cache(path, cache_bytes)?,
            };
            consumer.consume(Arc::new(opened.guarded_by(Arc::clone(guard))))
        }
        #[cfg(not(feature = "surrealkv"))]
        StorageBackend::SurrealKv => Err(unsupported(namespace, StorageBackend::SurrealKv).into()),
        #[cfg(feature = "mdbx")]
        StorageBackend::Mdbx => {
            let cache_bytes = cache.bytes.unwrap_or(0);
            consumer.consume(Arc::new(
                bitcoin_rs_storage::MdbxStore::open_with_cache(path, cache_bytes)?
                    .guarded_by(Arc::clone(guard)),
            ))
        }
        #[cfg(not(feature = "mdbx"))]
        StorageBackend::Mdbx => Err(unsupported(namespace, StorageBackend::Mdbx).into()),
    }
}

#[cfg(any(not(feature = "surrealkv"), not(feature = "mdbx")))]
fn unsupported(namespace: &str, backend: StorageBackend) -> StorageError {
    StorageError::Backend(format!(
        "unsupported storage backend for {namespace}: {backend}"
    ))
}
