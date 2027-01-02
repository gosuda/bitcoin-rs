use std::path::Path;

use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbStore, StorageBackend};

use crate::error::{ConvertError, EngineOpenError};

pub(crate) fn detect_engine(scratch_path: &Path) -> Result<Option<StorageBackend>, ConvertError> {
    bitcoin_rs_storage::detect_engine(scratch_path).map_err(|err| match err {
        bitcoin_rs_storage::StorageError::IncompatibleData(msg) => {
            ConvertError::IncompatibleData(msg)
        }
        other => ConvertError::Storage(other),
    })
}

pub(crate) enum SourceNamespace {
    Empty,
    Kv(Box<dyn KvStore>),
}

impl SourceNamespace {
    pub(crate) fn open(
        path: &Path,
        engine: Option<StorageBackend>,
    ) -> Result<(Self, &'static str), ConvertError> {
        let Some(engine) = engine else {
            return Ok((Self::Empty, "empty"));
        };

        match engine {
            StorageBackend::RocksDb => {
                let store = RocksDbStore::open(path)
                    .map_err(|e| ConvertError::EngineOpen(EngineOpenError::Storage(e)))?;
                Ok((Self::Kv(Box::new(store)), "rocksdb"))
            }
            StorageBackend::SurrealKv => {
                #[cfg(feature = "surrealkv")]
                {
                    let store =
                        bitcoin_rs_storage::SurrealKvStore::open_with_cache(path, 64 * 1024 * 1024)
                            .map_err(|e| ConvertError::EngineOpen(EngineOpenError::Storage(e)))?;
                    Ok((Self::Kv(Box::new(store)), "surrealkv"))
                }
                #[cfg(not(feature = "surrealkv"))]
                {
                    let _ = path;
                    Err(ConvertError::EngineNotCompiled {
                        engine: "surrealkv".to_string(),
                        feature: "surrealkv",
                    })
                }
            }
            StorageBackend::Mdbx => {
                #[cfg(feature = "mdbx")]
                {
                    let store = bitcoin_rs_storage::MdbxStore::open_with_cache(path, 0)
                        .map_err(|e| ConvertError::EngineOpen(EngineOpenError::Storage(e)))?;
                    Ok((Self::Kv(Box::new(store)), "mdbx"))
                }
                #[cfg(not(feature = "mdbx"))]
                {
                    let _ = path;
                    Err(ConvertError::EngineNotCompiled {
                        engine: "mdbx".to_string(),
                        feature: "mdbx",
                    })
                }
            }
        }
    }

    pub(crate) fn for_each_row<F>(&self, cf: ColumnFamily, mut f: F) -> Result<u64, ConvertError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), ConvertError>,
    {
        match self {
            Self::Empty => Ok(0),
            Self::Kv(store) => {
                let mut count = 0u64;
                for item in store.iter_prefix(cf, b"")? {
                    let (key, value) = item?;
                    f(&key, &value)?;
                    count = count.saturating_add(1);
                }
                Ok(count)
            }
        }
    }
}
