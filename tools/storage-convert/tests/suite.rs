#![expect(clippy::expect_used, reason = "test assertions")]

mod support;

mod convert_contract;
#[cfg(any(feature = "mdbx", feature = "surrealkv"))]
mod engine_copy;
mod rebuild_index;
