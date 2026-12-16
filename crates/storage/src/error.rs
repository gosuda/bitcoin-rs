use std::fmt::Display;

use crate::ColumnFamily;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("unknown column family {0:?}")]
    UnknownColumnFamily(ColumnFamily),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("block file append recovery did not complete: {0}")]
    BodyAppendRecovery(#[source] std::io::Error),
    #[error("backend-specific: {0}")]
    Backend(String),
    #[error("invalid operation: {0}")]
    InvalidOperation(&'static str),
    #[error("incompatible data: {0}")]
    IncompatibleData(String),
    /// A referenced block frame is malformed or truncated. Verification reads
    /// preserve this evidence; availability-only body reads still return `None`.
    #[error("corrupt block frame: {0}")]
    CorruptBlockFrame(&'static str),
}

impl StorageError {
    pub fn backend(error: impl Display) -> Self {
        Self::Backend(error.to_string())
    }
}

pub use bitcoin_rs_consensus::BoundedReadError;

impl From<StorageError> for BoundedReadError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::CorruptBlockFrame(evidence) => Self::CorruptFrame(evidence),
            error => Self::Storage(error.to_string()),
        }
    }
}

pub(crate) fn copy_bounded(bytes: &[u8], limit: usize) -> Result<Vec<u8>, BoundedReadError> {
    if bytes.len() > limit {
        return Err(BoundedReadError::Limit {
            size: bytes.len(),
            limit,
        });
    }
    Ok(bytes.to_vec())
}

pub(crate) fn check_row_size(
    key: &[u8],
    value: &[u8],
    limit: usize,
) -> Result<(), BoundedReadError> {
    let size = key.len().saturating_add(value.len());
    if size > limit {
        return Err(BoundedReadError::Limit { size, limit });
    }
    Ok(())
}

pub(crate) fn copy_row_bounded(
    key: &[u8],
    value: &[u8],
    limit: usize,
) -> Result<crate::KvPair, BoundedReadError> {
    check_row_size(key, value, limit)?;
    Ok((key.to_vec(), value.to_vec()))
}
