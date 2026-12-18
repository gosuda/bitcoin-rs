use std::collections::VecDeque;
use std::time::{Duration, Instant};

use sonic_rs::{JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value, json};
use thiserror::Error;

use crate::rpc::{Bounded, Endpoint, MAX_TEXT_BYTES, RpcError, clamp, describe};

const MAX_INVALID_TIPS: usize = 16;
const MAX_REJECTIONS: usize = 64;
const MAX_WORK_DIGITS: usize = 64;
const MAX_SOURCE_BYTES: usize = 64;
const MAX_REASON_BYTES: usize = 512;
const MAX_DETAIL_BYTES: usize = 1024;
const MAX_HEIGHT: u64 = 0x7fff_ffff;
pub(crate) const SOURCE: &str = "divergence-monitor";
const NOT_SENT: &str = "no request sent because an earlier request has no answer";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Clear,
    Inconclusive,
    Suspected,
    Confirmed,
}

impl Status {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Inconclusive => "inconclusive",
            Self::Suspected => "suspected",
            Self::Confirmed => "confirmed",
        }
    }

    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            Self::Clear => 0,
            Self::Inconclusive => 3,
            Self::Suspected => 4,
            Self::Confirmed => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalVerdict {
    ConsensusInvalid,
    OperatorInvalidated,
    InvalidUnknownCategory,
}

impl LocalVerdict {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ConsensusInvalid => "consensus-invalid",
            Self::OperatorInvalidated => "operator-invalidated",
            Self::InvalidUnknownCategory => "invalid-unknown-category",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockId {
    pub(crate) hash: String,
    pub(crate) height: u64,
    pub(crate) parent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Finding {
    ReferenceAcceptsLocalRejects {
        block: BlockId,
        local_verdict: LocalVerdict,
        confirmations: u64,
    },
    LocalAcceptsReferenceRejects {
        block: BlockId,
        branch_start: u64,
        rejected_tip: String,
        confirmations: u64,
    },
    ChainsDifferAtBuriedHeight {
        height: u64,
        local_hash: String,
        reference_hash: String,
        ancestor_height: u64,
        ancestor_hash: String,
    },
    LocalTipStalled {
        local_height: u64,
        reference_height: u64,
        polls: usize,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct Graded {
    pub(crate) status: Status,
    pub(crate) finding: Finding,
}

impl Graded {
    fn json(&self) -> Value {
        let block = |block: &BlockId| json!({"hash": block.hash, "height": block.height, "parent": block.parent});
        let mut value = match &self.finding {
            Finding::ReferenceAcceptsLocalRejects {
                block: id,
                local_verdict,
                confirmations,
            } => json!({
                "kind": "reference-accepts-local-rejects",
                "block": block(id),
                "local_verdict": local_verdict.as_str(),
                "reference_verdict": "active-chain",
                "accepting_confirmations": confirmations,
            }),
            Finding::LocalAcceptsReferenceRejects {
                block: id,
                branch_start,
                rejected_tip,
                confirmations,
            } => json!({
                "kind": "local-accepts-reference-rejects",
                "block": block(id),
                "branch_start_height": branch_start,
                "rejected_tip": rejected_tip,
                "local_verdict": "active-chain",
                "reference_verdict": "invalid-branch",
                "accepting_confirmations": confirmations,
            }),
            Finding::ChainsDifferAtBuriedHeight {
                height,
                local_hash,
                reference_hash,
                ancestor_height,
                ancestor_hash,
            } => json!({
                "kind": "chains-differ-at-buried-height",
                "height": height,
                "local_hash": local_hash,
                "reference_hash": reference_hash,
                "ancestor": {"hash": ancestor_hash, "height": ancestor_height},
            }),
            Finding::LocalTipStalled {
                local_height,
                reference_height,
                polls,
            } => json!({
                "kind": "local-tip-stalled",
                "local_height": local_height,
                "reference_height": reference_height,
                "polls": polls,
            }),
        };
        if let Some(object) = value.as_object_mut() {
            object.insert("status", json!(self.status.as_str()));
        }
        value
    }
}

#[derive(Clone, Debug)]
struct NodeView {
    chain: String,
    genesis: String,
    height: u64,
    best: String,
    chainwork: String,
    initial_block_download: bool,
    version: String,
    invalid_tips: Vec<InvalidTip>,
}

#[derive(Clone, Debug)]
struct InvalidTip {
    hash: String,
    height: u64,
    branch_length: u64,
}

#[derive(Clone, Debug)]
struct Rejection {
    hash: String,
    verdict: LocalVerdict,
}

#[derive(Clone, Debug)]
struct QuarantineStatus {
    quarantined: bool,
    unsaved_record: Option<String>,
}

impl QuarantineStatus {
    fn parse(reply: &Value) -> Result<Self, RpcError> {
        let unsaved_record = match field(reply, "unsaved_record")? {
            reason if reason.is_null() => None,
            reason => Some(clamp(
                reason.as_str().ok_or(RpcError::Protocol(
                    "unsaved_record is neither null nor a string",
                ))?,
                MAX_TEXT_BYTES,
            )),
        };
        Ok(Self {
            quarantined: field(reply, "quarantined")?
                .as_bool()
                .ok_or(RpcError::Protocol("quarantined is not a boolean"))?,
            unsaved_record,
        })
    }

    const fn needs_request(&self) -> bool {
        !self.quarantined || self.unsaved_record.is_some()
    }
}

#[derive(Clone, Debug)]
struct LocalView {
    node: NodeView,
    quarantine: QuarantineStatus,
    rejections: Vec<Rejection>,
}

#[derive(Debug)]
pub(crate) struct ReferenceReport {
    pub(crate) name: String,
    pub(crate) status: Status,
    pub(crate) findings: Vec<Graded>,
    pub(crate) error: Option<String>,
    view: Option<NodeView>,
}

impl ReferenceReport {
    fn inconclusive(name: String, view: Option<NodeView>, error: String) -> Self {
        Self {
            name,
            status: Status::Inconclusive,
            findings: Vec::new(),
            error: Some(error),
            view,
        }
    }
}

#[derive(Debug)]
pub(crate) struct QuarantineRequest {
    pub(crate) quarantined: Option<bool>,
    pub(crate) unsaved_record: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) unanswered: bool,
}

impl QuarantineRequest {
    fn new(status: QuarantineStatus, error: Option<String>) -> Self {
        Self {
            quarantined: Some(status.quarantined),
            unsaved_record: status.unsaved_record,
            error,
            unanswered: false,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) status: Status,
    pub(crate) time: u64,
    settings: Settings,
    pub(crate) local_error: Option<String>,
    local: Option<LocalView>,
    pub(crate) references: Vec<ReferenceReport>,
    pub(crate) quarantine: Option<QuarantineRequest>,
}

impl Report {
    pub(crate) fn json(&self) -> Value {
        let node = |view: &NodeView| {
            json!({
                "chain": view.chain,
                "height": view.height,
                "best": view.best,
                "chainwork": view.chainwork,
                "initialblockdownload": view.initial_block_download,
                "version": view.version,
            })
        };
        let local = match (&self.local, &self.local_error) {
            (Some(local), _) => {
                let mut value = node(&local.node);
                if let Some(object) = value.as_object_mut() {
                    object.insert("quarantined", json!(local.quarantine.quarantined));
                    object.insert("unsaved_record", json!(local.quarantine.unsaved_record));
                }
                value
            }
            (None, error) => json!({"error": error}),
        };
        let references: Vec<Value> = self
            .references
            .iter()
            .map(|reference| {
                json!({
                    "name": reference.name,
                    "status": reference.status.as_str(),
                    "error": reference.error,
                    "node": reference.view.as_ref().map(node),
                    "findings": reference.findings.iter().map(Graded::json).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({
            "time": self.time,
            "status": self.status.as_str(),
            "settings": {
                "confirm_depth": self.settings.confirm_depth,
                "stall_polls": self.settings.stall_polls,
                "poll_budget_secs": self.settings.poll_budget.as_secs(),
                "set_quarantine": self.settings.set_quarantine,
            },
            "local": local,
            "references": references,
            "quarantine": self.quarantine.as_ref().map(|request| json!({
                "quarantined": request.quarantined,
                "unsaved_record": request.unsaved_record,
                "error": request.error,
            })),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    pub(crate) confirm_depth: u64,
    pub(crate) stall_polls: usize,
    pub(crate) set_quarantine: bool,
    pub(crate) poll_budget: Duration,
}

#[derive(Debug)]
pub(crate) struct Monitor {
    local: Endpoint,
    references: Vec<Endpoint>,
    settings: Settings,
    heights: Vec<VecDeque<(u64, u64)>>,
    unanswered_request: bool,
}

fn field<'a>(value: &'a Value, key: &'static str) -> Result<&'a Value, RpcError> {
    value
        .get(key)
        .ok_or(RpcError::Protocol("a required reply field is missing"))
}

fn text(value: &Value, key: &'static str) -> Result<String, RpcError> {
    field(value, key)?
        .as_str()
        .map(str::to_owned)
        .ok_or(RpcError::Protocol("a reply field is not a string"))
}

fn label(value: &Value, key: &'static str) -> Result<String, RpcError> {
    field(value, key)?
        .as_str()
        .map(|label| clamp(label, MAX_TEXT_BYTES))
        .ok_or(RpcError::Protocol("a reply field is not a string"))
}

fn number(value: &Value, key: &'static str) -> Result<u64, RpcError> {
    field(value, key)?
        .as_u64()
        .ok_or(RpcError::Protocol("a reply field is not a count"))
}

fn height(value: &Value, key: &'static str) -> Result<u64, RpcError> {
    Some(number(value, key)?)
        .filter(|height| *height <= MAX_HEIGHT)
        .ok_or(RpcError::Protocol(
            "a height is outside the block height range",
        ))
}

fn valid_hash(hash: String) -> Result<String, RpcError> {
    if hash.len() == 64
        && hash
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(hash)
    } else {
        Err(RpcError::Protocol(
            "a block hash is not 64 lowercase hexadecimal digits",
        ))
    }
}

fn hash(value: &Value, key: &'static str) -> Result<String, RpcError> {
    valid_hash(text(value, key)?)
}

fn hash_of(value: &Value) -> Result<String, RpcError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(RpcError::Protocol("a reply field is not a string"))
        .and_then(valid_hash)
}

fn work(value: &Value, key: &'static str) -> Result<String, RpcError> {
    let work = text(value, key)?;
    if (1..=MAX_WORK_DIGITS).contains(&work.len())
        && work
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(work)
    } else {
        Err(RpcError::Protocol(
            "chainwork is not 1 to 64 lowercase hexadecimal digits",
        ))
    }
}

fn block_hash(node: &Bounded<'_>, height: u64) -> Result<String, RpcError> {
    let hash = node
        .call("getblockhash", &json!([height]))?
        .as_str()
        .map(str::to_owned)
        .ok_or(RpcError::Protocol("getblockhash did not return a string"))?;
    valid_hash(hash)
}

struct ActiveHeader {
    confirmations: u64,
    height: u64,
    parent: Option<String>,
    chainwork: String,
}

fn block_header(node: &Bounded<'_>, requested: &str) -> Result<Value, RpcError> {
    let header = node.call("getblockheader", &json!([requested, true]))?;
    if hash(&header, "hash")? == requested {
        Ok(header)
    } else {
        Err(RpcError::Protocol(
            "getblockheader answered for another block",
        ))
    }
}

fn active_header(node: &Bounded<'_>, hash: &str) -> Result<Option<ActiveHeader>, RpcError> {
    let header = match block_header(node, hash) {
        Ok(header) => header,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => return Err(error),
    };
    let confirmations = field(&header, "confirmations")?
        .as_i64()
        .ok_or(RpcError::Protocol("confirmations is not an integer"))?;
    let parent = match header.get("previousblockhash") {
        Some(parent) if !parent.is_null() => Some(hash_of(parent)?),
        _ => None,
    };
    let height = height(&header, "height")?;
    let Some(confirmations) = u64::try_from(confirmations)
        .ok()
        .filter(|confirmations| *confirmations >= 1)
    else {
        return Ok(None);
    };
    Ok(Some(ActiveHeader {
        confirmations,
        height,
        parent,
        chainwork: work(&header, "chainwork")?,
    }))
}

fn observe(node: &Bounded<'_>) -> Result<NodeView, RpcError> {
    let info = node.call("getblockchaininfo", &json!([]))?;
    let version = label(&node.call("getnetworkinfo", &json!([]))?, "subversion")?;
    let tips = node.call("getchaintips", &json!([]))?;
    let mut invalid_tips = Vec::new();
    for tip in tips
        .as_array()
        .ok_or(RpcError::Protocol("getchaintips did not return an array"))?
        .iter()
    {
        if text(tip, "status")? == "invalid" {
            invalid_tips.push(InvalidTip {
                hash: hash(tip, "hash")?,
                height: height(tip, "height")?,
                branch_length: height(tip, "branchlen")?,
            });
        }
    }
    invalid_tips.sort_by_key(|tip| std::cmp::Reverse(tip.height));
    invalid_tips.truncate(MAX_INVALID_TIPS);
    Ok(NodeView {
        chain: label(&info, "chain")?,
        genesis: block_hash(node, 0)?,
        height: height(&info, "blocks")?,
        best: hash(&info, "bestblockhash")?,
        chainwork: work(&info, "chainwork")?,
        initial_block_download: field(&info, "initialblockdownload")?
            .as_bool()
            .ok_or(RpcError::Protocol("initialblockdownload is not a boolean"))?,
        version,
        invalid_tips,
    })
}

fn observe_local(node: &Bounded<'_>) -> Result<LocalView, RpcError> {
    let view = observe(node)?;
    let reply = node.call("getconsensusquarantine", &json!([]))?;
    let quarantine = QuarantineStatus::parse(&reply)?;
    let mut rejections = Vec::new();
    for entry in field(&reply, "rejections")?
        .as_array()
        .ok_or(RpcError::Protocol("rejections is not an array"))?
        .iter()
        .take(MAX_REJECTIONS)
    {
        let verdict = match field(entry, "category")?
            .as_str()
            .ok_or(RpcError::Protocol("a reply field is not a string"))?
        {
            "consensus-invalid" => LocalVerdict::ConsensusInvalid,
            "operator-invalidated" => LocalVerdict::OperatorInvalidated,
            _ => continue,
        };
        rejections.push(Rejection {
            hash: hash(entry, "hash")?,
            verdict,
        });
    }
    Ok(LocalView {
        node: view,
        quarantine,
        rejections,
    })
}

fn read_quarantine(node: &Endpoint) -> Result<QuarantineStatus, RpcError> {
    QuarantineStatus::parse(&node.call("getconsensusquarantine", &json!([]))?)
}

fn more_work(left: &str, right: &str) -> bool {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    (left.len(), left) > (right.len(), right)
}

fn last_common_height(
    local: &Bounded<'_>,
    reference: &Bounded<'_>,
    differing: u64,
) -> Result<(u64, String), RpcError> {
    let mut agree = 0;
    let mut differ = differing;
    while differ - agree > 1 {
        let middle = agree + (differ - agree) / 2;
        if block_hash(local, middle)? == block_hash(reference, middle)? {
            agree = middle;
        } else {
            differ = middle;
        }
    }
    Ok((agree, block_hash(local, agree)?))
}

#[derive(Debug, Error)]
enum ComparisonError {
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("the local chain changed during a branch probe")]
    LocalChainChanged,
}

fn rejected_branch_block(
    node: &Bounded<'_>,
    mut hash: String,
    mut header: ActiveHeader,
    branch_start: u64,
    reference_work: &str,
) -> Result<BlockId, ComparisonError> {
    if more_work(&header.chainwork, reference_work) {
        while header.height > branch_start {
            let parent = header
                .parent
                .take()
                .ok_or(RpcError::Protocol("a branch block has no parent"))?;
            let previous =
                active_header(node, &parent)?.ok_or(ComparisonError::LocalChainChanged)?;
            if previous.height + 1 != header.height {
                return Err(RpcError::Protocol("a branch parent has the wrong height").into());
            }
            if !more_work(&previous.chainwork, reference_work) {
                header.parent = Some(parent);
                break;
            }
            hash = parent;
            header = previous;
        }
    }
    Ok(BlockId {
        hash,
        height: header.height,
        parent: header.parent,
    })
}

pub(crate) fn stalled(window: &[(u64, u64)], polls: usize) -> bool {
    let Some(first) = window.first() else {
        return false;
    };
    polls >= 2
        && window.len() >= polls
        && window
            .iter()
            .all(|(local, reference)| *local == first.0 && reference > local)
}

fn compare(
    depth: u64,
    local: &LocalView,
    local_rpc: &Bounded<'_>,
    reference: &Bounded<'_>,
    view: &NodeView,
) -> Result<Vec<Graded>, ComparisonError> {
    let local_node = &local.node;
    if view.chain != local_node.chain || view.genesis != local_node.genesis {
        return Err(RpcError::Protocol("the reference serves another network").into());
    }
    let mut findings = Vec::new();
    let mut probes: Vec<(String, LocalVerdict)> = local
        .rejections
        .iter()
        .map(|rejection| (rejection.hash.clone(), rejection.verdict))
        .collect();
    for tip in &local_node.invalid_tips {
        if !probes.iter().any(|(hash, _)| *hash == tip.hash) {
            probes.push((tip.hash.clone(), LocalVerdict::InvalidUnknownCategory));
        }
    }
    let mut found_heights: Vec<u64> = Vec::new();
    for (hash, verdict) in probes {
        let Some(ActiveHeader {
            confirmations,
            height,
            parent,
            ..
        }) = active_header(reference, &hash)?
        else {
            continue;
        };
        if verdict == LocalVerdict::InvalidUnknownCategory {
            let tip = local_node.invalid_tips.iter().find(|tip| tip.hash == hash);
            let first = tip.map_or(height, |tip| {
                (tip.height + 1).saturating_sub(tip.branch_length)
            });
            if found_heights
                .iter()
                .any(|found| (first..=height).contains(found))
            {
                continue;
            }
        }
        found_heights.push(height);
        let confirmed = verdict == LocalVerdict::ConsensusInvalid
            && confirmations >= depth
            && more_work(&view.chainwork, &local_node.chainwork);
        findings.push(Graded {
            status: if confirmed {
                Status::Confirmed
            } else {
                Status::Suspected
            },
            finding: Finding::ReferenceAcceptsLocalRejects {
                block: BlockId {
                    hash,
                    height,
                    parent,
                },
                local_verdict: verdict,
                confirmations,
            },
        });
    }
    for tip in &view.invalid_tips {
        let Some(tip_header) = active_header(local_rpc, &tip.hash)? else {
            continue;
        };
        if tip_header.height != tip.height {
            return Err(RpcError::Protocol("the rejected tip has inconsistent heights").into());
        }
        let Some(branch_start) = (tip.height + 1)
            .checked_sub(tip.branch_length)
            .filter(|start| *start >= 1)
        else {
            continue;
        };
        let block = rejected_branch_block(
            local_rpc,
            tip.hash.clone(),
            tip_header,
            branch_start,
            &view.chainwork,
        )?;
        if block_hash(local_rpc, local_node.height)? != local_node.best {
            return Err(ComparisonError::LocalChainChanged);
        }
        let tip_header =
            active_header(local_rpc, &tip.hash)?.ok_or(ComparisonError::LocalChainChanged)?;
        if tip_header.height != tip.height {
            return Err(RpcError::Protocol("the rejected tip has inconsistent heights").into());
        }
        let confirmations = tip_header.confirmations + (tip.height - block.height);
        let confirmed = confirmations >= depth && more_work(&local_node.chainwork, &view.chainwork);
        findings.push(Graded {
            status: if confirmed {
                Status::Confirmed
            } else {
                Status::Suspected
            },
            finding: Finding::LocalAcceptsReferenceRejects {
                block,
                branch_start,
                rejected_tip: tip.hash.clone(),
                confirmations,
            },
        });
    }
    let lowest = local_node.height.min(view.height);
    if let Some(height) = (lowest + 1).checked_sub(depth) {
        let local_hash = block_hash(local_rpc, height)?;
        let reference_hash = block_hash(reference, height)?;
        if local_hash != reference_hash {
            let (ancestor_height, ancestor_hash) =
                last_common_height(local_rpc, reference, height)?;
            findings.push(Graded {
                status: Status::Suspected,
                finding: Finding::ChainsDifferAtBuriedHeight {
                    height,
                    local_hash,
                    reference_hash,
                    ancestor_height,
                    ancestor_hash,
                },
            });
        }
    }
    Ok(findings)
}

impl Monitor {
    pub(crate) fn new(local: Endpoint, references: Vec<Endpoint>, settings: Settings) -> Self {
        let heights = references.iter().map(|_| VecDeque::new()).collect();
        Self {
            local,
            references,
            settings,
            heights,
            unanswered_request: false,
        }
    }

    pub(crate) fn poll(&mut self, time: u64) -> Report {
        let settings = self.settings;
        let cutoff = Instant::now() + settings.poll_budget;
        let local_rpc = self.local.until(cutoff);
        let local = match observe_local(&local_rpc) {
            Ok(local) => local,
            Err(error) => {
                return Report {
                    status: Status::Inconclusive,
                    time,
                    settings,
                    local_error: Some(describe(&error)),
                    local: None,
                    references: self
                        .references
                        .iter()
                        .map(|endpoint| {
                            ReferenceReport::inconclusive(
                                endpoint.name().to_owned(),
                                None,
                                "the local node could not be read".to_owned(),
                            )
                        })
                        .collect(),
                    quarantine: None,
                };
            }
        };
        if !local.quarantine.quarantined {
            self.unanswered_request = false;
        }
        let mut references = Vec::with_capacity(self.references.len());
        for (index, endpoint) in self.references.iter().enumerate() {
            let reference = endpoint.until(cutoff);
            let name = reference.name().to_owned();
            let report = match observe(&reference) {
                Err(error) => ReferenceReport::inconclusive(name, None, describe(&error)),
                Ok(view) if view.initial_block_download => ReferenceReport::inconclusive(
                    name,
                    Some(view),
                    "the reference is in initial block download".to_owned(),
                ),
                Ok(view) => match compare(
                    settings.confirm_depth,
                    &local,
                    &local_rpc,
                    &reference,
                    &view,
                ) {
                    Err(error) => ReferenceReport::inconclusive(name, None, describe(&error)),
                    Ok(mut findings) => {
                        if let Some(window) = self.heights.get_mut(index) {
                            window.push_back((local.node.height, view.height));
                            while window.len() > settings.stall_polls {
                                window.pop_front();
                            }
                            let window: Vec<(u64, u64)> = window.iter().copied().collect();
                            if stalled(&window, settings.stall_polls) {
                                findings.push(Graded {
                                    status: Status::Suspected,
                                    finding: Finding::LocalTipStalled {
                                        local_height: local.node.height,
                                        reference_height: view.height,
                                        polls: window.len(),
                                    },
                                });
                            }
                        }
                        let behind = local.node.height.saturating_sub(view.height);
                        let lagging = findings.is_empty() && behind >= settings.confirm_depth;
                        ReferenceReport {
                            name,
                            status: findings.iter().map(|graded| graded.status).max().unwrap_or(
                                if lagging {
                                    Status::Inconclusive
                                } else {
                                    Status::Clear
                                },
                            ),
                            error: lagging.then(|| {
                                format!("the reference tip is {behind} blocks below the local tip")
                            }),
                            findings,
                            view: Some(view),
                        }
                    }
                },
            };
            references.push(report);
        }
        let status = if !references.is_empty()
            && references
                .iter()
                .all(|reference| reference.status == Status::Confirmed)
        {
            Status::Confirmed
        } else {
            references
                .iter()
                .map(|reference| reference.status.min(Status::Suspected))
                .max()
                .unwrap_or(Status::Clear)
        };
        let quarantine = (status == Status::Confirmed
            && settings.set_quarantine
            && local.quarantine.needs_request())
        .then(|| self.request_quarantine(&local, &references));
        if let Some(request) = &quarantine {
            self.unanswered_request = request.unanswered;
        }
        Report {
            status,
            time,
            settings,
            local_error: None,
            local: Some(local),
            references,
            quarantine,
        }
    }

    fn request_quarantine(
        &self,
        local: &LocalView,
        references: &[ReferenceReport],
    ) -> QuarantineRequest {
        if self.unanswered_request {
            return QuarantineRequest {
                unanswered: true,
                ..QuarantineRequest::new(local.quarantine.clone(), Some(NOT_SENT.to_owned()))
            };
        }
        let evidence = references.iter().find_map(|reference| {
            reference
                .findings
                .iter()
                .find(|graded| graded.status == Status::Confirmed)
                .map(|graded| (reference, &graded.finding))
        });
        let Some((reference, finding)) = evidence else {
            return QuarantineRequest::new(
                local.quarantine.clone(),
                Some("no confirmed finding to cite".to_owned()),
            );
        };
        let (direction, block, confirmations) = match finding {
            Finding::ReferenceAcceptsLocalRejects {
                block,
                confirmations,
                ..
            } => (
                "the reference accepts a block this node rejects",
                block,
                *confirmations,
            ),
            Finding::LocalAcceptsReferenceRejects {
                block,
                confirmations,
                ..
            } => (
                "this node accepts a block the reference rejects",
                block,
                *confirmations,
            ),
            Finding::ChainsDifferAtBuriedHeight { .. } | Finding::LocalTipStalled { .. } => {
                return QuarantineRequest::new(
                    local.quarantine.clone(),
                    Some("only verdict conflicts are confirmed".to_owned()),
                );
            }
        };
        let reference_view = reference.view.as_ref();
        let detail = format!(
            "reference={} accepting_confirmations={} local_height={} local_chainwork={} reference_height={} reference_chainwork={} local_version={} reference_version={}",
            reference.name,
            confirmations,
            local.node.height,
            local.node.chainwork,
            reference_view.map_or(0, |view| view.height),
            reference_view.map_or("unknown", |view| view.chainwork.as_str()),
            local.node.version,
            reference_view.map_or("unknown", |view| view.version.as_str()),
        );
        let params = json!([
            clamp(SOURCE, MAX_SOURCE_BYTES),
            clamp(
                &format!("confirmed consensus divergence: {direction}"),
                MAX_REASON_BYTES
            ),
            block.hash,
            block.height,
            clamp(&detail, MAX_DETAIL_BYTES),
        ]);
        match self
            .local
            .call("setconsensusquarantine", &params)
            .and_then(|reply| QuarantineStatus::parse(&reply))
        {
            Ok(status) => QuarantineRequest::new(status, None),
            Err(error) => {
                let unanswered = error.is_unanswered();
                let text = describe(&error);
                match read_quarantine(&self.local) {
                    Ok(status) => QuarantineRequest {
                        unanswered,
                        ..QuarantineRequest::new(status, Some(text))
                    },
                    Err(_) => QuarantineRequest {
                        quarantined: None,
                        unsaved_record: None,
                        error: Some(text),
                        unanswered,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use sonic_rs::{
        JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value, json,
    };
    use thiserror::Error;

    use super::{Finding, LocalVerdict, Monitor, Report, Settings, Status, stalled};
    use crate::rpc::{ConfigError, Endpoint};

    const READ_METHODS: [&str; 6] = [
        "getblockchaininfo",
        "getnetworkinfo",
        "getchaintips",
        "getblockhash",
        "getblockheader",
        "getconsensusquarantine",
    ];

    #[derive(Debug, Error)]
    enum TestError {
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        Config(#[from] ConfigError),
    }

    fn hash(tag: u8, height: u64) -> String {
        format!("{tag:02x}{height:062x}")
    }

    fn work(height: u64, offset: u64) -> String {
        format!("{:064x}", offset + 2 * (height + 1))
    }

    fn chain(fork: u64, tag: u8, tip: u64) -> Vec<String> {
        (0..=tip)
            .map(|height| hash(if height < fork { 0 } else { tag }, height))
            .collect()
    }

    #[derive(Debug, Default)]
    struct Model {
        network: &'static str,
        version: String,
        active: Vec<String>,
        chain_after_header: Option<(String, Vec<String>)>,
        headers: Vec<String>,
        invalid_tips: Vec<(String, u64, u64)>,
        side_tips: Vec<(String, u64, u64, &'static str)>,
        rejections: Vec<(String, u64, &'static str)>,
        quarantined: bool,
        unsaved_record: Option<&'static str>,
        write_fault: bool,
        quarantine_request: Option<Value>,
        set_requests: Vec<Value>,
        calls: Vec<String>,
        silent: bool,
        refuse_set: bool,
        hold_set: bool,
        close_set: bool,
        unreadable_after_set: bool,
        work_offset: u64,
        ibd: bool,
        delay: Duration,
        authorization: Option<String>,
        overrides: Vec<(&'static str, &'static str, Value)>,
        raw: Vec<(&'static str, &'static str, Vec<u8>)>,
    }

    impl Model {
        fn new(active: Vec<String>) -> Self {
            Self {
                network: "regtest",
                version: "/fake:1.0/".to_owned(),
                active,
                ..Self::default()
            }
        }

        fn tip(&self) -> u64 {
            u64::try_from(self.active.len())
                .unwrap_or(1)
                .saturating_sub(1)
        }

        fn height_of(hash: &str) -> u64 {
            u64::from_str_radix(&hash[2..], 16).unwrap_or(u64::MAX)
        }

        fn answer(&mut self, method: &str, params: &Value) -> Result<Value, (i64, &'static str)> {
            let mut reply = self.respond(method, params)?;
            for (target, key, value) in &self.overrides {
                if *target == method {
                    if let Some(object) = reply.as_object_mut() {
                        object.insert(key, value.clone());
                    }
                }
            }
            if let Some((_, replacement)) = self.chain_after_header.take_if(|(hash, _)| {
                method == "getblockheader"
                    && reply.get("hash").and_then(|hash| hash.as_str()) == Some(hash.as_str())
            }) {
                self.headers
                    .extend(std::mem::replace(&mut self.active, replacement));
            }
            Ok(reply)
        }

        fn respond(&mut self, method: &str, params: &Value) -> Result<Value, (i64, &'static str)> {
            self.calls.push(method.to_owned());
            let first = params.as_array().and_then(|array| array.first()).cloned();
            match method {
                "getblockchaininfo" => Ok(json!({
                    "chain": self.network,
                    "blocks": self.tip(),
                    "bestblockhash": self.active.last(),
                    "chainwork": work(self.tip(), self.work_offset),
                    "initialblockdownload": self.ibd,
                })),
                "getnetworkinfo" => Ok(json!({"subversion": self.version})),
                "getchaintips" => {
                    let mut tips = vec![json!({
                        "height": self.tip(),
                        "hash": self.active.last(),
                        "branchlen": 0,
                        "status": "active",
                    })];
                    for (tip, height, branch) in &self.invalid_tips {
                        tips.push(json!({
                            "height": height,
                            "hash": tip,
                            "branchlen": branch,
                            "status": "invalid",
                        }));
                    }
                    for (tip, height, branch, status) in &self.side_tips {
                        tips.push(json!({
                            "height": height,
                            "hash": tip,
                            "branchlen": branch,
                            "status": status,
                        }));
                    }
                    Ok(json!(tips))
                }
                "getblockhash" => first
                    .and_then(|height| height.as_u64())
                    .and_then(|height| usize::try_from(height).ok())
                    .and_then(|height| self.active.get(height))
                    .map(|hash| json!(hash))
                    .ok_or((-8, "Block height out of range")),
                "getblockheader" => {
                    let hash = first
                        .as_ref()
                        .and_then(|hash| hash.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let height = Self::height_of(&hash);
                    let parent = height.checked_sub(1).map(|parent| {
                        usize::try_from(parent)
                            .ok()
                            .and_then(|parent| self.active.get(parent))
                            .filter(|_| self.active.contains(&hash))
                            .cloned()
                            .unwrap_or_else(|| {
                                hash.get(..2)
                                    .map_or_else(String::new, |tag| format!("{tag}{parent:062x}"))
                            })
                    });
                    if self.active.contains(&hash) {
                        Ok(json!({
                            "hash": hash,
                            "height": height,
                            "confirmations": self.tip() + 1 - height,
                            "previousblockhash": parent,
                            "chainwork": work(height, self.work_offset),
                        }))
                    } else if self.headers.contains(&hash) {
                        Ok(json!({
                            "hash": hash,
                            "height": height,
                            "confirmations": -1,
                            "previousblockhash": parent,
                            "chainwork": work(height, self.work_offset),
                        }))
                    } else {
                        Err((-5, "Block not found"))
                    }
                }
                "getconsensusquarantine"
                    if self.unreadable_after_set
                        && self
                            .calls
                            .iter()
                            .any(|call| call == "setconsensusquarantine") =>
                {
                    Err((-32603, "unavailable"))
                }
                "getconsensusquarantine" => Ok(json!({
                    "quarantined": self.quarantined,
                    "record": null,
                    "unsaved_record": self.unsaved_record,
                    "unreadable_record": null,
                    "rejections": self.rejections.iter().map(|(hash, height, category)| json!({
                        "hash": hash,
                        "height": height,
                        "parent": null,
                        "category": category,
                        "reason": "fixture",
                        "time": 1,
                    })).collect::<Vec<_>>(),
                })),
                "setconsensusquarantine" if self.refuse_set => Err((-1, "refused")),
                "setconsensusquarantine" => self.set_quarantine(params),
                _ => Err((-32601, "Method not found")),
            }
        }

        fn set_quarantine(&mut self, params: &Value) -> Result<Value, (i64, &'static str)> {
            let argument = |index: usize| {
                params
                    .as_array()
                    .and_then(|array| array.get(index))
                    .filter(|value| !value.is_null())
            };
            if !argument(0).is_some_and(|source| source.is_str())
                || !argument(1).is_some_and(|reason| reason.is_str())
            {
                return Err((-32602, "source and reason are required"));
            }
            let hash_is_valid =
                argument(2).is_none_or(|hash| hash.as_str().is_some_and(is_lowercase_hash));
            let height_is_valid = argument(3).is_none_or(|height| {
                height
                    .as_u64()
                    .is_some_and(|height| u32::try_from(height).is_ok())
            });
            if !hash_is_valid || !height_is_valid {
                return Err((
                    -8,
                    "blockhash is not 64 lowercase hex digits or height is not a u32",
                ));
            }
            self.set_requests.push(params.clone());
            let changed = !self.quarantined;
            self.quarantined = true;
            if changed {
                self.quarantine_request = Some(params.clone());
            }
            if self.write_fault {
                self.unsaved_record = self.unsaved_record.or(Some("no space left on device"));
                return Err((
                    -32603,
                    "the consensus quarantine is set in memory, but its record could not be written",
                ));
            }
            self.unsaved_record = None;
            Ok(json!({"quarantined": true, "changed": changed, "unsaved_record": null}))
        }
    }

    fn is_text(report: &Value, outer: &str, inner: &str) -> bool {
        report
            .get(outer)
            .and_then(|value| value.get(inner))
            .is_some_and(|value| value.is_str())
    }

    fn is_lowercase_hash(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn assert_evidence_within_the_documented_limits(request: &Value) {
        let text = |index: usize| {
            request
                .get(index)
                .and_then(|value| value.as_str())
                .unwrap_or_default()
        };
        for (index, minimum, limit) in [(0, 1, 64), (1, 1, 512), (4, 0, 1024)] {
            let field = text(index);
            assert!(
                (minimum..=limit).contains(&field.len()) && !field.chars().any(char::is_control),
                "evidence field {index}: {field:?}"
            );
        }
        assert!(is_lowercase_hash(text(2)), "blockhash: {:?}", text(2));
        assert!(
            request
                .get(3)
                .and_then(|value| value.as_u64())
                .is_some_and(|height| u32::try_from(height).is_ok())
        );
    }

    struct FakeNode {
        address: SocketAddr,
        model: Arc<Mutex<Model>>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    fn set_is_held(model: &Mutex<Model>) -> bool {
        model
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hold_set
    }

    fn set_is_closed(model: &Mutex<Model>) -> bool {
        model
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close_set
    }

    fn serve(stream: TcpStream, model: &Mutex<Model>) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut length = 0;
        let mut authorization = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap_or(0);
                }
                if name.eq_ignore_ascii_case("authorization") {
                    value.trim().clone_into(&mut authorization);
                }
            }
        }
        if length == 0 {
            return Ok(());
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let request: Value = sonic_rs::from_slice(&body)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        let method = request
            .get("method")
            .and_then(|method| method.as_str())
            .ok_or(std::io::ErrorKind::InvalidData)?;
        let params = request.get("params").cloned().unwrap_or_default();
        let (status, envelope, delay) = {
            let mut model = model.lock().unwrap_or_else(PoisonError::into_inner);
            if model.silent {
                return Ok(());
            }
            let delay = model.delay;
            let raw = model
                .raw
                .iter()
                .find(|(target, _, _)| *target == method)
                .map(|(_, status, body)| (*status, body.clone()));
            if model
                .authorization
                .as_ref()
                .is_some_and(|expected| *expected != authorization)
            {
                ("401 Unauthorized", Vec::new(), delay)
            } else if let Some((status, body)) = raw {
                model.calls.push(method.to_owned());
                (status, body, delay)
            } else {
                match model.answer(method, &params) {
                    Ok(result) => (
                        "200 OK",
                        json!({"result": result, "error": null, "id": 1})
                            .to_string()
                            .into_bytes(),
                        delay,
                    ),
                    Err((code, message)) => (
                        "500 Internal Server Error",
                        json!({"result": null, "error": {"code": code, "message": message}, "id": 1})
                            .to_string()
                            .into_bytes(),
                        delay,
                    ),
                }
            }
        };
        if method == "setconsensusquarantine" {
            if set_is_closed(model) {
                return Ok(());
            }
            let patience = Instant::now() + Duration::from_secs(30);
            while Instant::now() < patience && set_is_held(model) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        std::thread::sleep(delay);
        let mut stream = stream;
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            envelope.len()
        )?;
        stream.write_all(&envelope)
    }

    impl FakeNode {
        fn start(model: Model) -> Result<Self, TestError> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let model = Arc::new(Mutex::new(model));
            let stop = Arc::new(AtomicBool::new(false));
            let worker = {
                let model = Arc::clone(&model);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        if let Ok(stream) = stream {
                            let model = Arc::clone(&model);
                            std::thread::spawn(move || {
                                let _ignored = serve(stream, &model);
                            });
                        }
                    }
                })
            };
            Ok(Self {
                address,
                model,
                stop,
                worker: Some(worker),
            })
        }

        fn endpoint(&self, auth: &tempfile::TempDir) -> Result<Endpoint, TestError> {
            self.endpoint_within(auth, Duration::from_secs(5))
        }

        fn endpoint_within(
            &self,
            auth: &tempfile::TempDir,
            timeout: Duration,
        ) -> Result<Endpoint, TestError> {
            Ok(Endpoint::new(
                &format!("http://{}", self.address),
                &auth.path().join("auth"),
                timeout,
            )?)
        }

        fn with<T>(&self, read: impl FnOnce(&mut Model) -> T) -> T {
            read(&mut self.model.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl Drop for FakeNode {
        fn drop(&mut self) {
            self.with(|model| model.hold_set = false);
            self.stop.store(true, Ordering::SeqCst);
            let _wake = TcpStream::connect(self.address);
            if let Some(worker) = self.worker.take() {
                let _joined = worker.join();
            }
        }
    }

    fn auth() -> Result<tempfile::TempDir, TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("auth"), "monitor:secret\n")?;
        Ok(dir)
    }

    const SETTINGS: Settings = Settings {
        confirm_depth: 6,
        stall_polls: 3,
        set_quarantine: true,
        poll_budget: Duration::from_secs(60),
    };

    fn poll_once(
        local: &FakeNode,
        references: &[&FakeNode],
        settings: Settings,
    ) -> Result<Report, TestError> {
        let auth = auth()?;
        let endpoints = references
            .iter()
            .map(|reference| reference.endpoint(&auth))
            .collect::<Result<Vec<_>, _>>()?;
        let mut monitor = Monitor::new(local.endpoint(&auth)?, endpoints, settings);
        let report = monitor.poll(1);
        assert_read_only(local, references);
        Ok(report)
    }

    fn assert_read_only(local: &FakeNode, references: &[&FakeNode]) {
        local.with(|model| {
            assert!(
                model
                    .calls
                    .iter()
                    .all(|call| READ_METHODS.contains(&call.as_str())
                        || call == "setconsensusquarantine")
            );
        });
        for reference in references {
            reference.with(|model| {
                assert!(
                    model
                        .calls
                        .iter()
                        .all(|call| READ_METHODS.contains(&call.as_str()))
                );
            });
        }
    }

    fn quarantine_calls(local: &FakeNode) -> usize {
        local.with(|model| {
            model
                .calls
                .iter()
                .filter(|call| *call == "setconsensusquarantine")
                .count()
        })
    }

    fn local_rejects(category: Option<&'static str>) -> Result<(FakeNode, FakeNode), TestError> {
        let mut local = Model::new(chain(5, 0, 4));
        local.headers = (5..=10).map(|height| hash(0, height)).collect();
        local.invalid_tips = vec![(hash(0, 10), 10, 6)];
        if let Some(category) = category {
            local.rejections = vec![(hash(0, 5), 5, category)];
        }
        Ok((
            FakeNode::start(local)?,
            FakeNode::start(Model::new(chain(11, 0, 10)))?,
        ))
    }

    fn reference_rejects(local_tip: u64) -> Result<(FakeNode, FakeNode), TestError> {
        let mut reference = Model::new(chain(5, 0, 4));
        reference.headers = (5..=local_tip).map(|height| hash(0, height)).collect();
        reference.invalid_tips = vec![(hash(0, local_tip), local_tip, local_tip - 4)];
        Ok((
            FakeNode::start(Model::new(chain(local_tip + 1, 0, local_tip)))?,
            FakeNode::start(reference)?,
        ))
    }

    // CORE-08
    #[test]
    fn ordinary_tip_differences_raise_no_alarm() -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let reference = FakeNode::start(Model::new(chain(10, 1, 11)))?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Clear);
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn side_branches_that_are_not_invalid_raise_no_alarm() -> Result<(), TestError> {
        let mut local = Model::new(chain(11, 0, 10));
        local.side_tips = vec![(hash(1, 11), 11, 2, "valid-fork")];
        let local = FakeNode::start(local)?;
        let mut reference = Model::new(chain(10, 1, 11));
        reference.side_tips = vec![(hash(0, 10), 10, 1, "valid-fork")];
        let reference = FakeNode::start(reference)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Clear);
        assert_eq!(quarantine_calls(&local), 0);

        let mut local = Model::new(chain(11, 0, 10));
        local.side_tips = vec![(hash(0, 11), 11, 1, "headers-only")];
        let local = FakeNode::start(local)?;
        let reference = FakeNode::start(Model::new(chain(12, 0, 11)))?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Clear);
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn an_unavailable_or_foreign_reference_is_inconclusive_and_never_quarantines()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        let mut foreign = Model::new(chain(11, 0, 10));
        foreign.network = "main";
        let foreign = FakeNode::start(foreign)?;
        assert_eq!(
            poll_once(&local, &[&foreign], SETTINGS)?.status,
            Status::Inconclusive
        );
        let mut silent = Model::new(chain(11, 0, 10));
        silent.silent = true;
        let silent = FakeNode::start(silent)?;
        assert_eq!(
            poll_once(&local, &[&silent], SETTINGS)?.status,
            Status::Inconclusive
        );
        assert_eq!(quarantine_calls(&local), 0);
        drop(reference);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_failed_local_observation_reports_every_reference_as_inconclusive() -> Result<(), TestError>
    {
        let mut local = Model::new(chain(11, 0, 10));
        local
            .overrides
            .push(("getblockchaininfo", "bestblockhash", json!("malformed")));
        let local = FakeNode::start(local)?;
        let references = [
            FakeNode::start(Model::new(chain(11, 0, 10)))?,
            FakeNode::start(Model::new(chain(11, 0, 10)))?,
        ];
        let report = poll_once(&local, &[&references[0], &references[1]], SETTINGS)?.json();
        assert_eq!(
            report.get("status").and_then(|status| status.as_str()),
            Some("inconclusive")
        );
        let local = report.get("local");
        assert!(
            local.is_some_and(|local| { local.get("error").is_some_and(|error| error.is_str()) })
        );
        assert!(local.is_some_and(|local| {
            local.get("quarantined").is_none() && local.get("unsaved_record").is_none()
        }));
        assert!(
            report
                .get("quarantine")
                .is_some_and(|quarantine| quarantine.is_null())
        );
        let rows = report
            .get("references")
            .and_then(|value| value.as_array())
            .unwrap_or_else(|| panic!("missing reference reports: {report}"));
        assert_eq!(rows.len(), references.len());
        for (row, reference) in rows.iter().zip(&references) {
            assert_eq!(
                row.get("name").and_then(|value| value.as_str()),
                Some(reference.address.to_string().as_str())
            );
            assert_eq!(
                row.get("status").and_then(|value| value.as_str()),
                Some("inconclusive")
            );
            assert!(row.get("node").is_some_and(|node| node.is_null()));
            assert!(
                row.get("findings")
                    .and_then(|value| value.as_array())
                    .is_some_and(|findings| findings.is_empty())
            );
            assert!(reference.with(|model| model.calls.is_empty()));
        }
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_rejection_without_a_string_category_makes_the_local_observation_inconclusive()
    -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let reference = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        for entry in [json!({}), json!({"category": null}), json!({"category": 1})] {
            local.with(|model| {
                model.overrides = vec![("getconsensusquarantine", "rejections", json!([entry]))];
            });
            let report = poll_once(&local, &[&reference], SETTINGS)?;
            assert_eq!(report.status, Status::Inconclusive);
            assert_eq!(report.status.exit_code(), 3);
            assert!(report.local_error.is_some());
            assert!(report.local.is_none());
            assert!(report.references.first().is_some_and(|row| {
                row.status == Status::Inconclusive && row.findings.is_empty()
            }));
        }
        assert_eq!(quarantine_calls(&local), 0);

        local.with(|model| {
            model.overrides.clear();
            model.rejections = vec![
                (hash(0, 10), 10, "operational-failure"),
                (hash(0, 9), 9, "future-category"),
            ];
        });
        assert_eq!(
            poll_once(&local, &[&reference], SETTINGS)?.status,
            Status::Clear
        );
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_buried_block_the_reference_accepts_and_local_finds_consensus_invalid_is_confirmed()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        let report = poll_once(
            &local,
            &[&reference],
            Settings {
                set_quarantine: false,
                ..SETTINGS
            },
        )?;
        assert_eq!(report.status, Status::Confirmed);
        let finding = report
            .references
            .first()
            .and_then(|reference| reference.findings.first());
        assert!(matches!(
            finding.map(|graded| &graded.finding),
            Some(Finding::ReferenceAcceptsLocalRejects { block, local_verdict: LocalVerdict::ConsensusInvalid, confirmations: 6 })
                if block.hash == hash(0, 5) && block.height == 5 && block.parent == Some(hash(0, 4))
        ));
        assert_eq!(quarantine_calls(&local), 0);
        assert!(report.quarantine.is_none());

        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(quarantine_calls(&local), 1);
        assert!(
            report
                .quarantine
                .is_some_and(|request| request.quarantined == Some(true))
        );
        let request = local
            .with(|model| model.quarantine_request.clone())
            .unwrap_or_default();
        assert_eq!(request.get(0).and_then(|v| v.as_str()), Some(super::SOURCE));
        assert_eq!(
            request.get(2).and_then(|v| v.as_str()),
            Some(hash(0, 5).as_str())
        );
        assert_eq!(request.get(3).and_then(|v| v.as_u64()), Some(5));
        assert_evidence_within_the_documented_limits(&request);

        poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(quarantine_calls(&local), 1);
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn an_operator_invalidation_or_an_unknown_local_category_is_only_suspected()
    -> Result<(), TestError> {
        for (category, verdict) in [
            (
                Some("operator-invalidated"),
                LocalVerdict::OperatorInvalidated,
            ),
            (None, LocalVerdict::InvalidUnknownCategory),
        ] {
            let (local, reference) = local_rejects(category)?;
            let report = poll_once(&local, &[&reference], SETTINGS)?;
            assert_eq!(report.status, Status::Suspected);
            let findings = &report
                .references
                .first()
                .map(|r| r.findings.clone())
                .unwrap_or_default();
            assert_eq!(findings.len(), 1);
            assert!(matches!(
                findings.first().map(|graded| &graded.finding),
                Some(Finding::ReferenceAcceptsLocalRejects { local_verdict, .. }) if *local_verdict == verdict
            ));
            assert_eq!(quarantine_calls(&local), 0);
        }
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_buried_local_block_inside_a_reference_invalid_branch_is_confirmed() -> Result<(), TestError>
    {
        let (local, reference) = reference_rejects(10)?;
        let report = poll_once(
            &local,
            &[&reference],
            Settings {
                set_quarantine: false,
                ..SETTINGS
            },
        )?;
        assert_eq!(report.status, Status::Confirmed);
        assert!(matches!(
            report.references.first().and_then(|r| r.findings.first()).map(|g| &g.finding),
            Some(Finding::LocalAcceptsReferenceRejects { block, branch_start: 5, rejected_tip, confirmations: 6 })
                if block.hash == hash(0, 5)
                    && block.parent == Some(hash(0, 4))
                    && *rejected_tip == hash(0, 10)
        ));
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_shallow_verdict_conflict_stays_suspected() -> Result<(), TestError> {
        let (local, reference) = reference_rejects(7)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Suspected);
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_reorg_during_a_rejected_branch_probe_is_inconclusive_and_never_quarantines()
    -> Result<(), TestError> {
        for (observed_tip, local_tip, fork) in [(7, 7, 5), (7, 7, 7), (10, 10, 8), (4, 7, 7)] {
            let mut local = Model::new(chain(11, 0, local_tip));
            local.chain_after_header = Some((hash(0, 7), chain(fork, 1, 15)));
            if observed_tip < local_tip {
                local.overrides = vec![
                    ("getblockchaininfo", "blocks", json!(observed_tip)),
                    (
                        "getblockchaininfo",
                        "bestblockhash",
                        json!(hash(0, observed_tip)),
                    ),
                    (
                        "getblockchaininfo",
                        "chainwork",
                        json!(work(observed_tip, 0)),
                    ),
                ];
            }
            let local = FakeNode::start(local)?;
            let mut reference = Model::new(chain(4, 0, 3));
            reference.invalid_tips = vec![(hash(0, 7), 7, 4)];
            let reference = FakeNode::start(reference)?;
            let report = poll_once(&local, &[&reference], SETTINGS)?;
            assert_eq!(
                report.status,
                Status::Inconclusive,
                "observed tip {observed_tip}, local tip {local_tip}, replacement fork {fork}"
            );
            assert!(report.references.first().is_some_and(|row| {
                row.status == Status::Inconclusive && row.findings.is_empty() && row.error.is_some()
            }));
            assert_eq!(quarantine_calls(&local), 0);
        }
        Ok(())
    }

    // CORE-08
    #[test]
    fn active_chains_that_differ_at_a_buried_height_are_suspected_with_their_ancestor()
    -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(5, 1, 10)))?;
        let reference = FakeNode::start(Model::new(chain(5, 2, 10)))?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Suspected);
        assert!(matches!(
            report.references.first().and_then(|r| r.findings.first()).map(|g| &g.finding),
            Some(Finding::ChainsDifferAtBuriedHeight { height: 5, ancestor_height: 4, ancestor_hash, .. })
                if *ancestor_hash == hash(0, 4)
        ));
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn confirmed_needs_every_reference_to_confirm() -> Result<(), TestError> {
        let (local, reference) = reference_rejects(10)?;
        let agreeing = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let report = poll_once(&local, &[&reference, &agreeing], SETTINGS)?;
        assert_eq!(report.status, Status::Suspected);
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_local_tip_held_below_the_reference_for_the_stall_window_is_suspected_while_the_stall_lasts()
    -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(6, 0, 5)))?;
        let reference = FakeNode::start(Model::new(chain(6, 0, 5)))?;
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint(&auth)?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        let mut statuses = Vec::new();
        for tip in [5, 6, 7, 8, 8, 8, 8] {
            reference.with(|model| model.active = chain(tip + 1, 0, tip));
            let report = monitor.poll(1);
            statuses.push(report.status);
            if tip == 8 {
                assert!(matches!(
                    report
                        .references
                        .first()
                        .and_then(|r| r.findings.first())
                        .map(|g| &g.finding),
                    Some(Finding::LocalTipStalled {
                        local_height: 5,
                        reference_height: 8,
                        polls: 3
                    })
                ));
            }
        }
        assert_eq!(
            statuses,
            [
                Status::Clear,
                Status::Clear,
                Status::Clear,
                Status::Suspected,
                Status::Suspected,
                Status::Suspected,
                Status::Suspected
            ]
        );
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_refused_quarantine_request_reports_the_state_read_back_from_the_node()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| model.refuse_set = true);
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Confirmed);
        assert!(
            report.quarantine.is_some_and(
                |request| request.quarantined == Some(false) && request.error.is_some()
            )
        );
        assert_eq!(
            local.with(|model| model.calls.last().cloned()),
            Some("getconsensusquarantine".to_owned())
        );
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_failed_request_whose_state_cannot_be_read_back_reports_the_quarantine_as_unknown()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| {
            model.write_fault = true;
            model.unreadable_after_set = true;
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Confirmed);
        assert!(local.with(|model| model.quarantined));
        let line = report.json();
        let request = line.get("quarantine");
        assert!(
            request
                .and_then(|request| request.get("quarantined"))
                .is_some_and(|quarantined| quarantined.is_null())
        );
        assert!(
            request
                .and_then(|request| request.get("error"))
                .is_some_and(|error| error.is_str())
        );
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_header_reply_for_another_block_is_malformed_and_never_quarantines() -> Result<(), TestError>
    {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        reference.with(|model| {
            model
                .overrides
                .push(("getblockheader", "hash", json!(hash(9, 5))));
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(
            report
                .references
                .first()
                .is_some_and(|reference| reference.findings.is_empty())
        );
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_set_that_cannot_write_its_record_is_repeated_until_the_node_answers_without_an_error()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| model.write_fault = true);
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint(&auth)?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        let mut outcomes = Vec::new();
        let mut status_lines = Vec::new();
        for poll in 0..4 {
            if poll == 2 {
                local.with(|model| model.write_fault = false);
            }
            let report = monitor.poll(1);
            assert_eq!(report.status, Status::Confirmed);
            status_lines.push(report.json());
            outcomes.push((
                quarantine_calls(&local),
                report.quarantine.map(|request| {
                    (
                        request.quarantined,
                        request.unsaved_record.is_some(),
                        request.error.is_some_and(|error| error.contains("-32603")),
                    )
                }),
            ));
        }
        assert_eq!(
            outcomes,
            [
                (1, Some((Some(true), true, true))),
                (2, Some((Some(true), true, true))),
                (3, Some((Some(true), false, false))),
                (3, None),
            ]
        );
        let unsaved_in_the_status_line: Vec<(bool, bool)> = status_lines
            .iter()
            .map(|line| {
                (
                    is_text(line, "local", "unsaved_record"),
                    is_text(line, "quarantine", "unsaved_record"),
                )
            })
            .collect();
        assert_eq!(
            unsaved_in_the_status_line,
            [(false, true), (true, true), (true, false), (false, false)]
        );
        local.with(|model| {
            assert_eq!(model.set_requests.len(), 3);
            model
                .set_requests
                .iter()
                .for_each(assert_evidence_within_the_documented_limits);
            assert_eq!(model.unsaved_record, None);
        });
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_request_that_has_no_answer_is_read_back_and_not_repeated_while_the_node_is_quarantined()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| {
            model.hold_set = true;
            model.write_fault = true;
        });
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint_within(&auth, Duration::from_secs(1))?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        let first = monitor.poll(1);
        assert_eq!(first.status, Status::Confirmed);
        assert_eq!(
            local.with(|model| model.calls.last().cloned()),
            Some("getconsensusquarantine".to_owned())
        );
        let has_no_answer = |report: &Report| {
            report
                .quarantine
                .as_ref()
                .is_some_and(|request| request.unanswered)
        };
        let mut unanswered = vec![has_no_answer(&first)];
        let mut status_lines = vec![first.json()];
        for _ in 0..2 {
            let report = monitor.poll(1);
            assert_eq!(report.status, Status::Confirmed);
            unanswered.push(has_no_answer(&report));
            status_lines.push(report.json());
        }
        assert_eq!(quarantine_calls(&local), 1);
        assert_eq!(unanswered, [true, true, true]);
        for line in &status_lines {
            assert_eq!(
                line.get("quarantine")
                    .and_then(|request| request.get("quarantined"))
                    .and_then(|quarantined| quarantined.as_bool()),
                Some(true)
            );
            assert!(is_text(line, "quarantine", "unsaved_record"));
            assert!(is_text(line, "quarantine", "error"));
        }
        local.with(|model| {
            model.hold_set = false;
            model.write_fault = false;
            model.quarantined = false;
            model.unsaved_record = None;
        });
        let cleared = monitor.poll(1);
        assert_eq!(quarantine_calls(&local), 2);
        assert!(cleared.quarantine.is_some_and(|request| {
            request.quarantined == Some(true)
                && request.unsaved_record.is_none()
                && request.error.is_none()
                && !request.unanswered
        }));
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_request_whose_connection_closes_before_a_reply_byte_has_no_answer_and_is_not_repeated()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| {
            model.close_set = true;
            model.write_fault = true;
        });
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint(&auth)?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        for _ in 0..3 {
            let report = monitor.poll(1);
            assert_eq!(report.status, Status::Confirmed);
            assert!(report.quarantine.is_some_and(|request| {
                request.unanswered
                    && request.quarantined == Some(true)
                    && request.unsaved_record.is_some()
                    && request.error.is_some()
            }));
        }
        assert_eq!(quarantine_calls(&local), 1);
        Ok(())
    }

    // CORE-09
    #[test]
    fn evidence_built_from_hostile_reference_text_stays_within_the_documented_limits()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        reference.with(|model| {
            model.version = format!("/\u{0}evil\n\u{7f}\u{85}:{}/", "€".repeat(2000));
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Confirmed);
        assert_eq!(quarantine_calls(&local), 1);
        let request = local
            .with(|model| model.quarantine_request.clone())
            .unwrap_or_default();
        assert_evidence_within_the_documented_limits(&request);
        let detail = request
            .get(4)
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        for kept in ["evil", "local_height=", "reference_chainwork="] {
            assert!(detail.contains(kept), "{kept} is missing from {detail:?}");
        }
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_block_hash_that_is_not_lowercase_hex_is_a_malformed_reply_and_is_never_sent_to_the_node()
    -> Result<(), TestError> {
        let upper = |height: u64| hash(0xab, height).to_uppercase();
        let mixed = |tip: u64| -> Vec<String> {
            (0..=tip)
                .map(|height| {
                    if height < 5 {
                        hash(0, height)
                    } else {
                        upper(height)
                    }
                })
                .collect()
        };

        let mut local = Model::new(chain(5, 0, 4));
        local.headers = (5..=10).map(upper).collect();
        local.invalid_tips = vec![(upper(10), 10, 6)];
        local.rejections = vec![(upper(5), 5, "consensus-invalid")];
        let local = FakeNode::start(local)?;
        let reference = FakeNode::start(Model::new(mixed(10)))?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert_eq!(quarantine_calls(&local), 0);

        let mut reference = Model::new(chain(5, 0, 4));
        reference.headers = (5..=10).map(upper).collect();
        reference.invalid_tips = vec![(upper(10), 10, 6)];
        let reference = FakeNode::start(reference)?;
        let local = FakeNode::start(Model::new(mixed(10)))?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_local_tip_that_stays_below_the_reference_for_the_window_is_a_stall() {
        assert!(stalled(&[(5, 6), (5, 6), (5, 7)], 3));
        assert!(stalled(&[(5, 7), (5, 7), (5, 7)], 3));
        assert!(!stalled(&[(5, 5), (5, 5), (5, 6)], 3));
        assert!(!stalled(&[(5, 5), (5, 6), (5, 7)], 3));
        assert!(!stalled(&[(5, 6), (5, 7)], 3));
        assert!(!stalled(&[(5, 5), (6, 6), (6, 7)], 3));
        assert!(!stalled(&[(5, 8), (6, 8), (6, 8)], 3));
        assert!(!stalled(&[(9, 5), (9, 6), (9, 7)], 3));
    }

    // CORE-08
    #[test]
    fn a_rejected_branch_names_its_first_block_with_more_work_than_the_reference_tip()
    -> Result<(), TestError> {
        let mut reference = Model::new(chain(5, 1, 5));
        reference.headers = (5..=10).map(|height| hash(3, height)).collect();
        reference.invalid_tips = vec![(hash(3, 10), 10, 6)];
        let reference = FakeNode::start(reference)?;
        let local = FakeNode::start(Model::new(chain(5, 3, 10)))?;
        for (depth, status) in [(6, Status::Suspected), (5, Status::Confirmed)] {
            let report = poll_once(
                &local,
                &[&reference],
                Settings {
                    confirm_depth: depth,
                    set_quarantine: false,
                    ..SETTINGS
                },
            )?;
            assert_eq!(report.status, status);
            assert!(matches!(
                report.references.first().and_then(|r| r.findings.first()).map(|g| &g.finding),
                Some(Finding::LocalAcceptsReferenceRejects { block, branch_start: 5, confirmations: 5, .. })
                    if block.hash == hash(3, 6) && block.parent == Some(hash(3, 5))
            ));
        }
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_verdict_conflict_whose_accepting_chain_has_less_work_stays_suspected()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        local.with(|model| model.work_offset = 100);
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Suspected);
        assert_eq!(quarantine_calls(&local), 0);

        let mut reference = Model::new(chain(5, 0, 4));
        reference.headers = (5..=7).map(|height| hash(0, height)).collect();
        reference.invalid_tips = vec![(hash(0, 7), 7, 3)];
        reference.work_offset = 100;
        let reference = FakeNode::start(reference)?;
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let report = poll_once(
            &local,
            &[&reference],
            Settings {
                confirm_depth: 4,
                ..SETTINGS
            },
        )?;
        assert_eq!(report.status, Status::Suspected);
        assert!(matches!(
            report.references.first().and_then(|r| r.findings.first()).map(|g| &g.finding),
            Some(Finding::LocalAcceptsReferenceRejects { block, branch_start: 5, confirmations: 4, .. })
                if block.hash == hash(0, 7)
        ));
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_height_outside_the_block_height_range_is_inconclusive() -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let mut reference = Model::new(chain(11, 0, 10));
        reference.invalid_tips = vec![(hash(0, 10), u64::MAX, 1)];
        let reference = FakeNode::start(reference)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(reference.with(|model| model.calls.contains(&"getchaintips".to_owned())));
        Ok(())
    }

    // CORE-08
    #[test]
    fn credentials_are_read_again_so_a_restarted_node_with_a_new_cookie_keeps_working()
    -> Result<(), TestError> {
        const FIRST: &str = "Basic X19jb29raWVfXzpmaXJzdA==";
        const SECOND: &str = "Basic X19jb29raWVfXzpzZWNvbmQ=";
        const THIRD: &str = "Basic X19jb29raWVfXzp0aGlyZA==";
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let reference = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let (local_dir, reference_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let cookie =
            |dir: &tempfile::TempDir, value: &str| std::fs::write(dir.path().join("auth"), value);
        let expect = |node: &FakeNode, header: &str| {
            node.with(|model| model.authorization = Some(header.to_owned()));
        };
        cookie(&local_dir, "__cookie__:first")?;
        cookie(&reference_dir, "__cookie__:first")?;
        expect(&local, FIRST);
        expect(&reference, FIRST);
        let mut monitor = Monitor::new(
            local.endpoint(&local_dir)?,
            vec![reference.endpoint(&reference_dir)?],
            SETTINGS,
        );
        assert_eq!(monitor.poll(1).status, Status::Clear);

        cookie(&local_dir, "__cookie__:second")?;
        cookie(&reference_dir, "__cookie__:second")?;
        expect(&local, SECOND);
        expect(&reference, SECOND);
        assert_eq!(monitor.poll(2).status, Status::Clear);

        expect(&reference, THIRD);
        let report = monitor.poll(3);
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.references.first().is_some_and(|reference| {
            reference.status == Status::Inconclusive
                && reference
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("401"))
        }));
        cookie(&reference_dir, "__cookie__:third")?;
        assert_eq!(monitor.poll(4).status, Status::Clear);

        std::fs::remove_file(local_dir.path().join("auth"))?;
        let report = monitor.poll(5);
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.local_error.is_some());
        cookie(&local_dir, "__cookie__:second")?;
        assert_eq!(monitor.poll(6).status, Status::Clear);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_reply_nested_far_past_the_depth_limit_leaves_the_reference_inconclusive()
    -> Result<(), TestError> {
        let depth = 100_000;
        let mut body = b"{\"result\":".to_vec();
        body.resize(body.len() + depth, b'[');
        body.resize(body.len() + depth, b']');
        body.extend_from_slice(b",\"error\":null,\"id\":1}");
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let mut hostile = Model::new(chain(11, 0, 10));
        hostile.raw = vec![("getblockchaininfo", "200 OK", body)];
        let reference = FakeNode::start(hostile)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.references.first().is_some_and(|reference| {
            reference.status == Status::Inconclusive && reference.error.is_some()
        }));
        assert_eq!(quarantine_calls(&local), 0);
        assert_every_string_is_short_and_clean(&report.json());
        Ok(())
    }

    fn assert_every_string_is_short_and_clean(value: &Value) {
        if let Some(text) = value.as_str() {
            assert!(text.len() <= 512, "{} bytes", text.len());
            assert!(!text.chars().any(char::is_control), "{text:?}");
        } else if let Some(array) = value.as_array() {
            array
                .iter()
                .for_each(assert_every_string_is_short_and_clean);
        } else if let Some(object) = value.as_object() {
            object
                .iter()
                .for_each(|(_, member)| assert_every_string_is_short_and_clean(member));
        }
    }

    fn text_of(report: &Value, path: &[&str]) -> usize {
        let mut cursor = report.clone();
        for key in path {
            cursor = cursor
                .get(*key)
                .cloned()
                .or_else(|| {
                    key.parse::<usize>()
                        .ok()
                        .and_then(|at| cursor.get(at).cloned())
                })
                .unwrap_or_default();
        }
        cursor.as_str().map_or(0, str::len)
    }

    // CORE-08
    #[test]
    fn text_from_the_nodes_stays_within_the_documented_limits_in_the_status_line()
    -> Result<(), TestError> {
        let hostile = format!("/\0evil\n\x7f\t:{}/", "x".repeat(3_000_000));
        let hostile_node = || {
            let mut model = Model::new(chain(11, 0, 10));
            model.overrides = vec![
                ("getnetworkinfo", "subversion", json!(hostile)),
                ("getblockchaininfo", "chain", json!(hostile)),
                ("getconsensusquarantine", "unsaved_record", json!(hostile)),
            ];
            model
        };
        let local = FakeNode::start(hostile_node())?;
        let reference = FakeNode::start(hostile_node())?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Clear);
        let line = report.json();
        assert_every_string_is_short_and_clean(&line);
        assert!(line.to_string().len() < 8 * 1024);
        for path in [
            ["local", "version"],
            ["local", "chain"],
            ["local", "unsaved_record"],
        ] {
            assert_eq!(text_of(&line, &path), 256, "{path:?}");
        }
        assert_eq!(text_of(&line, &["references", "0", "node", "version"]), 256);
        Ok(())
    }

    // CORE-08
    #[test]
    fn an_error_text_from_a_node_is_bounded_in_the_status_line() -> Result<(), TestError> {
        let message = "x\\n\\t".repeat(1_000_000);
        let body = format!(
            "{{\"result\":null,\"error\":{{\"code\":-8,\"message\":\"{message}\"}},\"id\":1}}"
        );
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let mut hostile = Model::new(chain(11, 0, 10));
        hostile.raw = vec![(
            "getchaintips",
            "500 Internal Server Error",
            body.into_bytes(),
        )];
        let reference = FakeNode::start(hostile)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        let line = report.json();
        assert_every_string_is_short_and_clean(&line);
        assert!(line.to_string().len() < 8 * 1024);
        assert!(text_of(&line, &["references", "0", "error"]) > 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_chainwork_or_hash_that_is_not_lowercase_hexadecimal_is_a_malformed_reply()
    -> Result<(), TestError> {
        let cases = [
            (
                "getblockchaininfo",
                "bestblockhash",
                json!("x".repeat(3_000_000)),
            ),
            (
                "getblockchaininfo",
                "bestblockhash",
                json!(hash(0, 10).to_uppercase()),
            ),
            ("getblockchaininfo", "chainwork", json!("g".repeat(64))),
            ("getblockchaininfo", "chainwork", json!("A".repeat(64))),
            (
                "getblockchaininfo",
                "chainwork",
                json!(format!("{:065x}", 1)),
            ),
            ("getblockchaininfo", "chainwork", json!("")),
            ("getblockchaininfo", "chainwork", json!(7)),
        ];
        for (method, key, value) in cases {
            let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
            let mut reference = Model::new(chain(11, 0, 10));
            reference.overrides = vec![(method, key, value.clone())];
            let reference = FakeNode::start(reference)?;
            let report = poll_once(&local, &[&reference], SETTINGS)?;
            assert_eq!(report.status, Status::Inconclusive, "{key}");
        }

        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        reference.with(|model| {
            model.overrides = vec![(
                "getblockheader",
                "previousblockhash",
                json!("not a hash ".repeat(100_000)),
            )];
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert_eq!(quarantine_calls(&local), 0);

        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let mut reference = Model::new(chain(11, 0, 10));
        reference.overrides = vec![("getblockchaininfo", "chainwork", json!("00"))];
        let reference = FakeNode::start(reference)?;
        assert_eq!(
            poll_once(&local, &[&reference], SETTINGS)?.status,
            Status::Clear
        );
        Ok(())
    }
    // CORE-08
    #[test]
    fn a_chain_tip_without_a_string_status_is_a_malformed_reply() -> Result<(), TestError> {
        for entry in [
            json!({"height": 10, "hash": hash(0, 10), "branchlen": 0}),
            json!({"height": 10, "hash": hash(0, 10), "branchlen": 0, "status": null}),
        ] {
            let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
            let mut hostile = Model::new(chain(11, 0, 10));
            hostile.raw = vec![(
                "getchaintips",
                "200 OK",
                json!({"result": [entry], "error": null, "id": 1})
                    .to_string()
                    .into_bytes(),
            )];
            let reference = FakeNode::start(hostile)?;
            let report = poll_once(&local, &[&reference], SETTINGS)?;
            assert_eq!(report.status, Status::Inconclusive);
            assert!(report.references.first().is_some_and(|reference| {
                reference.status == Status::Inconclusive && reference.error.is_some()
            }));
            assert_eq!(quarantine_calls(&local), 0);
        }
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_reference_in_initial_block_download_is_inconclusive_and_never_quarantines()
    -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        reference.with(|model| model.ibd = true);
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.references.first().is_some_and(|reference| {
            reference.status == Status::Inconclusive
                && reference.findings.is_empty()
                && reference.error.is_some()
        }));
        assert_eq!(quarantine_calls(&local), 0);

        reference.with(|model| model.ibd = false);
        assert_eq!(
            poll_once(&local, &[&reference], SETTINGS)?.status,
            Status::Confirmed
        );
        assert_eq!(quarantine_calls(&local), 1);
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_reference_frozen_far_behind_the_local_tip_is_inconclusive_and_never_clear()
    -> Result<(), TestError> {
        let mut local = Model::new(chain(31, 0, 30));
        local.rejections = vec![(hash(1, 20), 20, "consensus-invalid")];
        local.invalid_tips = vec![(hash(1, 22), 22, 3)];
        let local = FakeNode::start(local)?;
        let reference = FakeNode::start(Model::new(chain(4, 0, 3)))?;
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint(&auth)?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        for poll in 0..12 {
            assert_eq!(
                monitor.poll(poll).status,
                Status::Inconclusive,
                "poll {poll}"
            );
        }
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_reference_is_behind_when_its_tip_is_confirm_depth_blocks_below_the_local_tip()
    -> Result<(), TestError> {
        for (reference_tip, status) in [(5, Status::Clear), (4, Status::Inconclusive)] {
            let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
            let reference =
                FakeNode::start(Model::new(chain(reference_tip + 1, 0, reference_tip)))?;
            assert_eq!(
                poll_once(&local, &[&reference], SETTINGS)?.status,
                status,
                "reference tip {reference_tip}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_connection_without_a_request_body_is_not_an_rpc_call() -> Result<(), TestError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let model = Mutex::new(Model::new(chain(11, 0, 10)));
        for prefix in [
            b"".as_slice(),
            b"POST / HTTP/1.1\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        ] {
            let mut client = TcpStream::connect(listener.local_addr()?)?;
            let (peer, _) = listener.accept()?;
            client.write_all(prefix)?;
            client.shutdown(std::net::Shutdown::Write)?;
            serve(peer, &model)?;
        }
        let model = model.into_inner().unwrap_or_else(PoisonError::into_inner);
        assert!(model.calls.is_empty(), "unexpected RPCs: {:?}", model.calls);
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_poll_ends_at_its_time_budget_and_the_nodes_it_did_not_read_are_inconclusive()
    -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let mut slow = Model::new(chain(11, 0, 10));
        slow.delay = Duration::from_millis(1500);
        let slow = FakeNode::start(slow)?;
        let unread = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let report = poll_once(
            &local,
            &[&slow, &unread],
            Settings {
                poll_budget: Duration::from_secs(2),
                ..SETTINGS
            },
        )?;
        assert_eq!(report.status, Status::Inconclusive);
        assert_eq!(report.references.len(), 2);
        assert!(report.references.iter().all(|reference| {
            reference.status == Status::Inconclusive && reference.error.is_some()
        }));
        assert!(unread.with(|model| model.calls.is_empty()));
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_reference_that_fails_in_the_middle_of_its_comparison_has_no_finding()
    -> Result<(), TestError> {
        let mut local = Model::new(chain(11, 0, 10));
        local.rejections = vec![(hash(1, 5), 5, "consensus-invalid")];
        let local = FakeNode::start(local)?;
        let mut reference = Model::new(chain(5, 1, 12));
        reference.invalid_tips = vec![(hash(2, 9), 9, 2)];
        let reference = FakeNode::start(reference)?;
        let report = poll_once(
            &local,
            &[&reference],
            Settings {
                set_quarantine: false,
                ..SETTINGS
            },
        )?;
        assert_eq!(report.status, Status::Confirmed);
        assert!(report.references.first().is_some_and(|reference| {
            reference
                .findings
                .iter()
                .any(|graded| graded.status == Status::Confirmed)
        }));

        local.with(|model| {
            model.raw = vec![("getblockheader", "503 Service Unavailable", Vec::new())];
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.references.first().is_some_and(|reference| {
            reference.status == Status::Inconclusive
                && reference.findings.is_empty()
                && reference.error.is_some()
        }));
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08, CORE-09
    #[test]
    fn a_failed_or_malformed_version_reply_makes_the_node_inconclusive() -> Result<(), TestError> {
        let (local, reference) = local_rejects(Some("consensus-invalid"))?;
        assert_eq!(
            poll_once(
                &local,
                &[&reference],
                Settings {
                    set_quarantine: false,
                    ..SETTINGS
                },
            )?
            .status,
            Status::Confirmed
        );

        reference.with(|model| {
            model.raw = vec![("getnetworkinfo", "503 Service Unavailable", Vec::new())];
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.references.first().is_some_and(|reference| {
            reference.status == Status::Inconclusive
                && reference.findings.is_empty()
                && reference.error.is_some()
        }));

        reference.with(|model| {
            model.raw = Vec::new();
            model.overrides = vec![("getnetworkinfo", "subversion", json!(7))];
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);

        reference.with(|model| model.overrides = Vec::new());
        local.with(|model| {
            model.raw = vec![("getnetworkinfo", "503 Service Unavailable", Vec::new())];
        });
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Inconclusive);
        assert!(report.local_error.is_some());
        assert_eq!(quarantine_calls(&local), 0);
        Ok(())
    }

    // CORE-08
    #[test]
    fn at_most_sixteen_invalid_tips_and_sixty_four_rejections_are_examined_for_each_node()
    -> Result<(), TestError> {
        let mut local = Model::new(chain(11, 0, 10));
        local.rejections = (0..70)
            .map(|offset| (hash(1, 100 + offset), 100 + offset, "consensus-invalid"))
            .collect();
        local.invalid_tips = (0..20)
            .map(|offset| (hash(2, 200 + offset), 200 + offset, 1))
            .collect();
        let local = FakeNode::start(local)?;
        let mut reference = Model::new(chain(11, 0, 10));
        reference.invalid_tips = (0..20)
            .map(|offset| (hash(3, 300 + offset), 300 + offset, 1))
            .collect();
        let reference = FakeNode::start(reference)?;
        let report = poll_once(&local, &[&reference], SETTINGS)?;
        assert_eq!(report.status, Status::Clear);
        let headers = |node: &FakeNode| {
            node.with(|model| {
                model
                    .calls
                    .iter()
                    .filter(|call| *call == "getblockheader")
                    .count()
            })
        };
        assert_eq!(headers(&reference), 64 + 16);
        assert_eq!(headers(&local), 16);
        Ok(())
    }

    // CORE-08
    #[test]
    fn the_monitor_keeps_no_history_beyond_the_stall_window() -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let reference = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let auth = auth()?;
        let mut monitor = Monitor::new(
            local.endpoint(&auth)?,
            vec![reference.endpoint(&auth)?],
            SETTINGS,
        );
        for poll in 0..10 {
            monitor.poll(poll);
        }
        assert!(
            monitor
                .heights
                .iter()
                .all(|window| window.len() == SETTINGS.stall_polls)
        );
        Ok(())
    }

    // CORE-08
    #[test]
    fn the_status_line_carries_the_settings_that_grade_the_poll() -> Result<(), TestError> {
        let local = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let reference = FakeNode::start(Model::new(chain(11, 0, 10)))?;
        let line = poll_once(&local, &[&reference], SETTINGS)?.json();
        let settings = line.get("settings").cloned().unwrap_or_default();
        let count = |key: &str| settings.get(key).and_then(|value| value.as_u64());
        assert_eq!(count("confirm_depth"), Some(6));
        assert_eq!(count("stall_polls"), Some(3));
        assert_eq!(count("poll_budget_secs"), Some(60));
        assert_eq!(
            settings
                .get("set_quarantine")
                .and_then(|value| value.as_bool()),
            Some(true)
        );
        Ok(())
    }
}
