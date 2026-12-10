use alloc::sync::Arc;
use core::str::FromStr as _;

use bitcoin_rs_chain::quarantine::{
    ConsensusQuarantineReader, QuarantineState, QuarantineTransition,
};
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::recovery_evidence::{
    ConsensusQuarantineEvidence, ConsensusQuarantineRecord,
};
use sonic_rs::{JsonValueTrait as _, Value};

use crate::context::{ChainControlError, Context};
use crate::convert::typed_to_sonic;
use crate::error::RpcError;
use crate::handlers::{ensure_at_most_params, ensure_no_params, params_array, required_str};

const SET_ARGUMENT_COUNT: usize = 5;
const CLEAR_ARGUMENT_COUNT: usize = 1;

#[derive(serde::Serialize)]
struct StatusView<'a> {
    quarantined: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<bool>,
    record: Option<RecordView<'a>>,
    unsaved_record: Option<&'a str>,
    unreadable_record: Option<&'a str>,
    rejections: Vec<RejectionView>,
}

#[derive(serde::Serialize)]
struct RecordView<'a> {
    source: &'a str,
    reason: &'a str,
    set_at: u64,
    blockhash: Option<&'a str>,
    height: Option<u32>,
    detail: &'a str,
}

impl<'a> RecordView<'a> {
    fn new(record: &'a ConsensusQuarantineRecord) -> Self {
        Self {
            source: &record.source,
            reason: &record.reason,
            set_at: record.set_at,
            blockhash: record.block_hash.as_deref(),
            height: record.block_height,
            detail: &record.detail,
        }
    }
}

#[derive(serde::Serialize)]
struct RejectionView {
    hash: String,
    height: Option<u32>,
    parent: Option<String>,
    category: &'static str,
    reason: String,
    time: u64,
}

fn status(
    reader: &ConsensusQuarantineReader,
    state: &QuarantineState,
    changed: Option<bool>,
) -> Result<Value, RpcError> {
    let (record, unsaved_record, unreadable_record) = match state {
        QuarantineState::Clear => (None, None, None),
        QuarantineState::Set(record) => (Some(RecordView::new(record)), None, None),
        QuarantineState::UnsavedRecord { record, error } => {
            (Some(RecordView::new(record)), Some(error.as_str()), None)
        }
        QuarantineState::UnreadableRecord(detail) => (None, None, Some(detail.as_str())),
    };
    typed_to_sonic(&StatusView {
        quarantined: state.is_quarantined(),
        changed,
        record,
        unsaved_record,
        unreadable_record,
        rejections: reader
            .rejections()
            .into_iter()
            .map(|rejection| RejectionView {
                hash: rejection.hash.to_string_be(),
                height: rejection.height,
                parent: rejection.parent.map(|parent| parent.to_string_be()),
                category: rejection.category.as_str(),
                reason: rejection.reason,
                time: rejection.time,
            })
            .collect(),
    })
}

fn transition_result(
    ctx: &Context,
    result: Result<QuarantineTransition, ChainControlError>,
) -> Result<Value, RpcError> {
    match result {
        Ok(transition) => status(
            &ctx.chain.consensus_quarantine,
            &transition.state,
            Some(transition.changed),
        ),
        Err(ChainControlError::InvalidRequest(message)) => Err(RpcError::InvalidParameter(message)),
        Err(ChainControlError::Failed(message)) => Err(RpcError::Internal(message)),
        Err(error) => Err(RpcError::Misc(error.to_string())),
    }
}

fn optional_str(params: &Value, index: usize, label: &str) -> Result<Option<String>, RpcError> {
    match params_array(params)?.get(index) {
        None => Ok(None),
        Some(value) if value.is_null() => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or_else(|| RpcError::InvalidType(format!("{label} must be a string"))),
    }
}

pub(crate) fn getconsensusquarantine(
    ctx: &Arc<Context>,
    params: &Value,
) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let reader = &ctx.chain.consensus_quarantine;
    status(reader, &reader.state(), None)
}

pub(crate) fn setconsensusquarantine(
    ctx: &Arc<Context>,
    params: &Value,
) -> Result<Value, RpcError> {
    ensure_at_most_params(params, SET_ARGUMENT_COUNT)?;
    let source = required_str(params, 0, "source is required")?.to_owned();
    let reason = required_str(params, 1, "reason is required")?.to_owned();
    let block_hash = optional_str(params, 2, "blockhash")?
        .map(|text| {
            Hash256::from_str(&text)
                .map(|hash| hash.to_string_be())
                .map_err(|_| {
                    RpcError::InvalidParameter("blockhash must be 64 hex characters".to_owned())
                })
        })
        .transpose()?;
    let block_height = match params_array(params)?.get(3) {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|height| u32::try_from(height).ok())
                .ok_or_else(|| {
                    RpcError::InvalidParameter(
                        "height must be an integer from 0 to 4294967295".to_owned(),
                    )
                })?,
        ),
    };
    let detail = optional_str(params, 4, "detail")?.unwrap_or_default();
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or(RpcError::MethodDisabled(
            "setconsensusquarantine is unavailable",
        ))?;
    transition_result(
        ctx,
        control.set_consensus_quarantine(ConsensusQuarantineEvidence {
            source,
            reason,
            block_hash,
            block_height,
            detail,
        }),
    )
}

pub(crate) fn clearconsensusquarantine(
    ctx: &Arc<Context>,
    params: &Value,
) -> Result<Value, RpcError> {
    ensure_at_most_params(params, CLEAR_ARGUMENT_COUNT)?;
    let reason = required_str(params, 0, "reason is required")?;
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or(RpcError::MethodDisabled(
            "clearconsensusquarantine is unavailable",
        ))?;
    transition_result(ctx, control.clear_consensus_quarantine(reason))
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::quarantine::{ConsensusQuarantine, QuarantineTransition};
    use bitcoin_rs_consensus::primitives::{Hash256, Network};
    use bitcoin_rs_storage::recovery_evidence::{
        ConsensusQuarantineEvidence, QUARANTINE_REASON_MAX_BYTES,
    };
    use sonic_rs::{JsonValueTrait as _, Value, json};

    use crate::context::{ChainControl, ChainControlError, Context};
    use crate::error::RpcError;
    use crate::handlers::Handler;

    struct OwnerControl(ConsensusQuarantine);

    impl ChainControl for OwnerControl {
        fn dump_txoutset(
            &self,
            _path: &std::path::Path,
            _cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<crate::context::SnapshotExport, crate::context::SnapshotControlError> {
            Err(crate::context::SnapshotControlError::Unavailable(
                "not attached".to_owned(),
            ))
        }

        fn invalidate_block(&self, _hash: Hash256) -> Result<(), ChainControlError> {
            Err(ChainControlError::Unavailable)
        }

        fn verify_chain(
            &self,
            _check_level: u8,
            _nblocks: u32,
            _cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<bool, ChainControlError> {
            Err(ChainControlError::Unavailable)
        }

        fn set_consensus_quarantine(
            &self,
            evidence: ConsensusQuarantineEvidence,
        ) -> Result<QuarantineTransition, ChainControlError> {
            self.0
                .set(evidence, 1_700_000_000)
                .map_err(|error| ChainControlError::InvalidRequest(error.to_string()))
        }

        fn clear_consensus_quarantine(
            &self,
            reason: &str,
        ) -> Result<QuarantineTransition, ChainControlError> {
            self.0
                .clear(reason)
                .map_err(|error| ChainControlError::InvalidRequest(error.to_string()))
        }
    }

    fn handler() -> Handler {
        let owner = ConsensusQuarantine::detached(Network::Regtest);
        let mut ctx = Context::new();
        ctx.chain.consensus_quarantine = owner.reader();
        Handler::new(Arc::new(
            ctx.with_chain_control(Arc::new(OwnerControl(owner))),
        ))
    }

    fn quarantined(handler: &Handler) -> (Value, Value) {
        (
            handler
                .dispatch("getconsensusquarantine", &json!([]))
                .unwrap()["quarantined"]
                .clone(),
            handler.dispatch("getblockchaininfo", &json!([])).unwrap()["is_consensus_quarantined"]
                .clone(),
        )
    }

    // API-39
    #[test]
    fn a_set_with_unclean_text_quarantines_with_cleaned_evidence_and_a_missing_reason_changes_nothing()
     {
        let handler = handler();
        assert!(matches!(
            handler.dispatch("setconsensusquarantine", &json!(["operator"])),
            Err(RpcError::InvalidParams(_))
        ));
        assert_eq!(quarantined(&handler), (json!(false), json!(false)));

        let unclean = format!("line\nbreak{}", "x".repeat(QUARANTINE_REASON_MAX_BYTES));
        let set = handler
            .dispatch("setconsensusquarantine", &json!(["", unclean]))
            .unwrap();
        assert_eq!(set["changed"], json!(true));
        assert_eq!(set["record"]["source"], json!("unspecified"));
        let reason = set["record"]["reason"].as_str().unwrap();
        assert!(reason.starts_with("line break"));
        assert_eq!(reason.len(), QUARANTINE_REASON_MAX_BYTES);
        assert_eq!(quarantined(&handler), (json!(true), json!(true)));
    }

    // API-39
    #[test]
    fn quarantine_rpcs_keep_the_first_record_report_it_and_clear_once() {
        let handler = handler();
        assert_eq!(quarantined(&handler), (json!(false), json!(false)));

        let hash = "ab".repeat(32);
        let set = handler
            .dispatch(
                "setconsensusquarantine",
                &json!({"source": "monitor", "reason": "reference rejects", "blockhash": hash, "height": 840_000}),
            )
            .unwrap();
        assert_eq!(set["changed"], json!(true));
        assert_eq!(set["record"]["source"], json!("monitor"));
        assert_eq!(set["record"]["blockhash"], json!(hash));
        assert_eq!(set["record"]["height"], json!(840_000));
        assert_eq!(quarantined(&handler), (json!(true), json!(true)));

        let again = handler
            .dispatch(
                "setconsensusquarantine",
                &json!(["operator", "second report"]),
            )
            .unwrap();
        assert_eq!(again["changed"], json!(false));
        assert_eq!(again["record"]["reason"], json!("reference rejects"));

        for params in [
            json!(["operator", "reason", "not-a-hash"]),
            json!(["operator", "reason", null, 4_294_967_296_u64]),
        ] {
            assert!(
                matches!(
                    handler.dispatch("setconsensusquarantine", &params),
                    Err(RpcError::InvalidParameter(_))
                ),
                "{params:?} must be refused"
            );
        }
        assert!(matches!(
            handler.dispatch("clearconsensusquarantine", &json!([""])),
            Err(RpcError::InvalidParameter(_))
        ));

        let cleared = handler
            .dispatch("clearconsensusquarantine", &json!(["verified"]))
            .unwrap();
        assert_eq!(cleared["changed"], json!(true));
        assert_eq!(quarantined(&handler), (json!(false), json!(false)));
        let idle = handler
            .dispatch("clearconsensusquarantine", &json!({"reason": "again"}))
            .unwrap();
        assert_eq!(idle["changed"], json!(false));
        assert!(idle["record"].is_null());
    }
}
