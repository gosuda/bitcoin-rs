#![allow(dead_code, reason = "each consumer uses a different subset")]

use bitcoin_rs_node::metrics::EvidenceIdentity;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntervalKind {
    Inside,
    Outside,
    DomainDefined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub kind: IntervalKind,
    pub start_ns: u64,
    pub end_ns: u64,
}

impl Interval {
    fn check(self) -> Result<(), EvidenceError> {
        if self.end_ns < self.start_ns {
            return Err(EvidenceError::InvertedInterval(self));
        }
        Ok(())
    }

    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        self.start_ns < other.end_ns && other.start_ns < self.end_ns
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum EvidenceError {
    #[error("digest {0:?} is not 64 lowercase hex characters")]
    MalformedDigest(String),
    #[error("ledger schema: {0}")]
    Schema(String),
    #[error("product sample carries no corpus identity")]
    MissingCorpus,
    #[error("sample missing required identity field {0}")]
    MissingIdentityField(&'static str),
    #[error("sample range stop_height ({stop_height}) precedes start_height ({start_height})")]
    InvalidRange { start_height: u32, stop_height: u32 },
    #[error("sample validation mode {0:?} is not full or assume-valid")]
    NonCanonicalValidationMode(String),
    #[error("full-validation sample cannot use nonzero assume_valid_height ({0})")]
    NonZeroAssumeValid(u32),
    #[error("indexed sample missing or inconsistent index_ready_elapsed_ns")]
    MissingIndexReadyTime,
    #[error("interval {0:?} ends before it starts")]
    InvertedInterval(Interval),
    #[error("samples differ in path, owner, interval kind, or identity")]
    MismatchedTreatment,
    #[error("index readiness is a milestone and cannot be summed")]
    IndexReadinessNotAdditive,
    #[error("intervals {0:?} and {1:?} overlap; nested or concurrent work is not an addend")]
    OverlappingIntervals(Interval, Interval),
    #[error("summed measurement overflows u64")]
    Overflow,
    #[error("cell {0:?} is not declared in the ledger")]
    UnknownCell(String),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub path: String,
    pub owner: String,
    pub source_commit: String,
    pub features: String,
    pub allocator: String,
    pub validation_mode: String,
    pub validation_engine: String,
    pub assume_valid_height: u32,
    pub start_height: u32,
    pub stop_height: u32,
    pub stop_hash: String,
    pub seed_blocks: u32,
    pub dbcache_mb: u64,
    pub rustc_version: String,
    pub profile: String,
    pub os: String,
    pub mount_fstype: String,
    pub indexes_enabled: bool,
    pub index_ready_elapsed_ns: Option<u64>,
    pub identity: EvidenceIdentity,
    pub interval: Interval,
    pub cpu_ns: Option<u64>,
    pub elapsed_ns: u64,
    pub rss_peak_bytes: Option<u64>,
    pub io_bytes: Option<u64>,
    pub storage_bytes: Option<u64>,
}

fn combine(
    left: Option<u64>,
    right: Option<u64>,
    join: impl Fn(u64, u64) -> Option<u64>,
) -> Result<Option<u64>, EvidenceError> {
    match (left, right) {
        (None, None) => Ok(None),
        (Some(left), Some(right)) => join(left, right).map(Some).ok_or(EvidenceError::Overflow),
        _ => Err(EvidenceError::MismatchedTreatment),
    }
}

impl Sample {
    pub fn check(&self) -> Result<(), EvidenceError> {
        let corpus = self
            .identity
            .corpus
            .as_ref()
            .ok_or(EvidenceError::MissingCorpus)?;
        for (name, value) in [
            ("source_commit", self.source_commit.as_str()),
            ("features", self.features.as_str()),
            ("allocator", self.allocator.as_str()),
            ("validation_mode", self.validation_mode.as_str()),
            ("validation_engine", self.validation_engine.as_str()),
            ("stop_hash", self.stop_hash.as_str()),
            ("rustc_version", self.rustc_version.as_str()),
            ("profile", self.profile.as_str()),
            ("os", self.os.as_str()),
            ("mount_fstype", self.mount_fstype.as_str()),
            ("version", self.identity.version.as_str()),
            ("corpus.id", corpus.id.as_str()),
            ("backend", self.identity.backend.as_str()),
            ("durability", self.identity.durability.as_str()),
            ("hardware", self.identity.hardware.as_str()),
        ] {
            let value = value.trim();
            if value.is_empty() || value == "unknown" {
                return Err(EvidenceError::MissingIdentityField(name));
            }
        }
        if self.stop_hash.parse::<bitcoin::BlockHash>().is_err()
            || self.stop_hash.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(EvidenceError::MalformedDigest(self.stop_hash.clone()));
        }
        if self.stop_height < self.start_height {
            return Err(EvidenceError::InvalidRange {
                start_height: self.start_height,
                stop_height: self.stop_height,
            });
        }
        match self.validation_mode.as_str() {
            "full" if self.assume_valid_height != 0 => {
                return Err(EvidenceError::NonZeroAssumeValid(self.assume_valid_height));
            }
            "full" | "assume-valid" => {}
            mode => return Err(EvidenceError::NonCanonicalValidationMode(mode.to_owned())),
        }
        if self.indexes_enabled
            && !self
                .index_ready_elapsed_ns
                .is_some_and(|ready| ready >= self.elapsed_ns)
        {
            return Err(EvidenceError::MissingIndexReadyTime);
        }
        self.interval.check()
    }

    fn same_treatment(&self, other: &Self) -> bool {
        self.path == other.path
            && self.owner == other.owner
            && self.source_commit == other.source_commit
            && self.features == other.features
            && self.allocator == other.allocator
            && self.validation_mode == other.validation_mode
            && self.validation_engine == other.validation_engine
            && self.assume_valid_height == other.assume_valid_height
            && self.start_height == other.start_height
            && self.stop_height == other.stop_height
            && self.stop_hash == other.stop_hash
            && self.seed_blocks == other.seed_blocks
            && self.dbcache_mb == other.dbcache_mb
            && self.rustc_version == other.rustc_version
            && self.profile == other.profile
            && self.os == other.os
            && self.mount_fstype == other.mount_fstype
            && self.indexes_enabled == other.indexes_enabled
            && self.identity == other.identity
            && self.interval.kind == other.interval.kind
    }

    pub fn sum(&self, other: &Self) -> Result<Self, EvidenceError> {
        self.check()?;
        other.check()?;
        if !self.same_treatment(other) {
            return Err(EvidenceError::MismatchedTreatment);
        }
        if self.interval.overlaps(other.interval) {
            return Err(EvidenceError::OverlappingIntervals(
                self.interval,
                other.interval,
            ));
        }
        if self.index_ready_elapsed_ns.is_some() || other.index_ready_elapsed_ns.is_some() {
            return Err(EvidenceError::IndexReadinessNotAdditive);
        }
        Ok(Self {
            path: self.path.clone(),
            owner: self.owner.clone(),
            source_commit: self.source_commit.clone(),
            features: self.features.clone(),
            allocator: self.allocator.clone(),
            validation_mode: self.validation_mode.clone(),
            validation_engine: self.validation_engine.clone(),
            assume_valid_height: self.assume_valid_height,
            start_height: self.start_height,
            stop_height: self.stop_height,
            stop_hash: self.stop_hash.clone(),
            seed_blocks: self.seed_blocks,
            dbcache_mb: self.dbcache_mb,
            rustc_version: self.rustc_version.clone(),
            profile: self.profile.clone(),
            os: self.os.clone(),
            mount_fstype: self.mount_fstype.clone(),
            indexes_enabled: self.indexes_enabled,
            index_ready_elapsed_ns: None,
            identity: self.identity.clone(),
            interval: Interval {
                kind: self.interval.kind,
                start_ns: self.interval.start_ns.min(other.interval.start_ns),
                end_ns: self.interval.end_ns.max(other.interval.end_ns),
            },
            cpu_ns: combine(self.cpu_ns, other.cpu_ns, u64::checked_add)?,
            elapsed_ns: self
                .elapsed_ns
                .checked_add(other.elapsed_ns)
                .ok_or(EvidenceError::Overflow)?,
            rss_peak_bytes: combine(self.rss_peak_bytes, other.rss_peak_bytes, |a, b| {
                Some(a.max(b))
            })?,
            io_bytes: combine(self.io_bytes, other.io_bytes, u64::checked_add)?,
            storage_bytes: combine(self.storage_bytes, other.storage_bytes, |a, b| {
                Some(a.max(b))
            })?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub id: String,
    pub samples: Vec<Sample>,
}

pub const LEDGER_SCHEMA: &str = "bitcoin-rs-ibd-ledger-v1";

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Ledger {
    pub schema: String,
    pub cells: Vec<Cell>,
    #[serde(flatten)]
    pub contract: std::collections::BTreeMap<String, toml::Value>,
}

impl Ledger {
    pub fn parse(text: &str) -> Result<Self, EvidenceError> {
        let ledger: Self =
            toml::from_str(text).map_err(|error| EvidenceError::Schema(error.to_string()))?;
        if ledger.schema != LEDGER_SCHEMA {
            return Err(EvidenceError::Schema(format!(
                "schema {} is not {LEDGER_SCHEMA}",
                ledger.schema
            )));
        }
        for cell in &ledger.cells {
            for sample in &cell.samples {
                sample.check()?;
            }
        }
        Ok(ledger)
    }

    pub fn record(&mut self, cell: &str, sample: Sample) -> Result<(), EvidenceError> {
        sample.check()?;
        let cell = self
            .cells
            .iter_mut()
            .find(|candidate| candidate.id == cell)
            .ok_or_else(|| EvidenceError::UnknownCell(cell.into()))?;
        cell.samples.push(sample);
        Ok(())
    }

    pub fn render(&self) -> Result<String, EvidenceError> {
        toml::to_string(self).map_err(|error| EvidenceError::Schema(error.to_string()))
    }
}

#[path = "../../../tools/benchmark-support/disk_backed_tmpdir.rs"]
pub(crate) mod disk_backed_tmpdir;
#[path = "../../../tools/benchmark-support/percentiles.rs"]
mod percentiles;

pub use percentiles::{PercentileError, Quantiles};

#[cfg(test)]
#[expect(clippy::expect_used, reason = "benchmark evidence rejection tests")]
mod tests {
    use super::*;
    use bitcoin_rs_node::metrics::{CorpusIdentity, Sha256Hex};

    const LEDGER_TOML: &str = r#"
schema = "bitcoin-rs-ibd-ledger-v1"

[[cells]]
id = "local_no_index.spend_heavy.x86_64.rocksdb"
samples = []

[[cells]]
id = "local_indexed.spend_heavy.x86_64.rocksdb"
samples = []

[[cells]]
id = "p2p_loopback.spend_heavy.x86_64.rocksdb"
samples = []
"#;
    const CELL: &str = "local_no_index.spend_heavy.x86_64.rocksdb";

    fn identity() -> EvidenceIdentity {
        EvidenceIdentity {
            binary_sha256: Sha256Hex([0x11; 32]),
            version: "0.15.0".into(),
            config_sha256: Sha256Hex([0x22; 32]),
            corpus: Some(CorpusIdentity {
                id: "C150".into(),
                manifest_sha256: Sha256Hex([0x33; 32]),
            }),
            backend: "rocksdb".into(),
            durability: "atomic-batch".into(),
            hardware: "test x1".into(),
        }
    }

    fn sample(start_ns: u64, end_ns: u64) -> Sample {
        Sample {
            path: "cell.wall".into(),
            owner: "node".into(),
            source_commit: "deadbeef".into(),
            features: "zmq".into(),
            allocator: "mimalloc".into(),
            validation_mode: "full".into(),
            validation_engine: "native".into(),
            assume_valid_height: 0,
            start_height: 101,
            stop_height: 164,
            stop_hash: "11".repeat(32),
            seed_blocks: 100,
            dbcache_mb: 256,
            rustc_version: "rustc 1.99.0".into(),
            profile: "release".into(),
            os: "linux".into(),
            mount_fstype: "ext4".into(),
            indexes_enabled: false,
            index_ready_elapsed_ns: None,
            identity: identity(),
            interval: Interval {
                kind: IntervalKind::Inside,
                start_ns,
                end_ns,
            },
            cpu_ns: Some(end_ns - start_ns),
            elapsed_ns: end_ns - start_ns,
            rss_peak_bytes: Some(1 << 20),
            io_bytes: Some(4096),
            storage_bytes: Some(1 << 30),
        }
    }

    fn ledger_without(field: &str) -> String {
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        ledger.record(CELL, sample(0, 10)).expect("record");
        let rendered = ledger.render().expect("render");
        let kept: Vec<&str> = rendered
            .lines()
            .filter(|line| !line.trim_start().starts_with(field))
            .collect();
        assert!(kept.len() < rendered.lines().count(), "{field} was present");
        kept.join("\n")
    }

    // IBD-01
    #[test]
    fn ledger_declares_all_three_matched_ibd_workload_domains() {
        let ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        let ids: Vec<&str> = ledger.cells.iter().map(|cell| cell.id.as_str()).collect();
        for prefix in ["local_no_index.", "local_indexed.", "p2p_loopback."] {
            assert!(
                ids.iter().any(|id| id.starts_with(prefix)),
                "missing matched IBD workload domain {prefix}"
            );
        }
    }

    // IBD-02
    #[test]
    fn evidence_without_an_identity_is_refused() {
        for field in [
            "binary_sha256",
            "version",
            "config_sha256",
            "backend",
            "durability",
            "hardware",
            "manifest_sha256",
            "source_commit",
            "features",
            "allocator",
            "validation_mode",
            "validation_engine",
            "stop_hash",
            "rustc_version",
            "profile",
            "os",
            "mount_fstype",
            "dbcache_mb",
        ] {
            let error = Ledger::parse(&ledger_without(field)).expect_err(field);
            assert!(
                matches!(error, EvidenceError::Schema(_)),
                "{field}: {error}"
            );
        }
        let error = Ledger::parse(&ledger_without("[cells.samples.identity.corpus]"))
            .expect_err("corpus-less sample");
        assert!(
            matches!(
                error,
                EvidenceError::Schema(_) | EvidenceError::MissingCorpus
            ),
            "{error}"
        );
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        let mut headless = sample(0, 10);
        headless.identity.corpus = None;
        assert_eq!(
            ledger.record(CELL, headless),
            Err(EvidenceError::MissingCorpus)
        );
        let mut blank_commit = sample(0, 10);
        blank_commit.source_commit = " ".into();
        assert_eq!(
            ledger.record(CELL, blank_commit),
            Err(EvidenceError::MissingIdentityField("source_commit"))
        );
        for (field, incomplete) in [
            (
                "stop_hash",
                Sample {
                    stop_hash: " ".into(),
                    ..sample(0, 10)
                },
            ),
            (
                "rustc_version",
                Sample {
                    rustc_version: "unknown".into(),
                    ..sample(0, 10)
                },
            ),
            (
                "os",
                Sample {
                    os: String::new(),
                    ..sample(0, 10)
                },
            ),
        ] {
            assert_eq!(
                ledger.record(CELL, incomplete),
                Err(EvidenceError::MissingIdentityField(field))
            );
        }
        type IdentityField = fn(&mut EvidenceIdentity) -> &mut String;
        let text_fields: [(&str, IdentityField); 5] = [
            ("version", |identity| &mut identity.version),
            ("corpus.id", |identity| {
                &mut identity.corpus.as_mut().expect("sample corpus").id
            }),
            ("backend", |identity| &mut identity.backend),
            ("durability", |identity| &mut identity.durability),
            ("hardware", |identity| &mut identity.hardware),
        ];
        for (field, field_mut) in text_fields {
            for value in [" \t", "unknown"] {
                let mut incomplete = sample(0, 10);
                *field_mut(&mut incomplete.identity) = value.into();
                assert_eq!(
                    ledger.record(CELL, incomplete),
                    Err(EvidenceError::MissingIdentityField(field)),
                    "{field} = {value:?}"
                );
            }
        }
        let mut bad_range = sample(0, 10);
        bad_range.start_height = 200;
        bad_range.stop_height = 100;
        assert!(matches!(
            ledger.record(CELL, bad_range),
            Err(EvidenceError::InvalidRange { .. })
        ));
    }

    // IBD-02
    #[test]
    fn evidence_refuses_an_unknown_source_commit() {
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        assert_eq!(
            ledger.record(
                CELL,
                Sample {
                    source_commit: "unknown".into(),
                    ..sample(0, 10)
                },
            ),
            Err(EvidenceError::MissingIdentityField("source_commit"))
        );
    }

    // IBD-02
    #[test]
    fn evidence_refuses_an_unknown_mount_fstype() {
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        assert_eq!(
            ledger.record(
                CELL,
                Sample {
                    mount_fstype: " unknown ".into(),
                    ..sample(0, 10)
                },
            ),
            Err(EvidenceError::MissingIdentityField("mount_fstype"))
        );
    }

    // IBD-02
    #[test]
    fn evidence_refuses_malformed_stop_block_hashes() {
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        for malformed in [
            "not-a-block-hash".to_owned(),
            "a".repeat(63),
            "+0".repeat(32),
            "AB".repeat(32),
            format!(" {}", "ab".repeat(32)),
        ] {
            assert_eq!(
                ledger.record(
                    CELL,
                    Sample {
                        stop_hash: malformed.clone(),
                        ..sample(0, 10)
                    },
                ),
                Err(EvidenceError::MalformedDigest(malformed))
            );
        }
    }

    #[test]
    fn placeholder_digests_never_parse() {
        assert!("unmeasured".parse::<Sha256Hex>().is_err());
        assert!("1".repeat(63).parse::<Sha256Hex>().is_err());
        assert!("A".repeat(64).parse::<Sha256Hex>().is_err());
        assert_eq!(
            "11".repeat(32).parse::<Sha256Hex>(),
            Ok(Sha256Hex([0x11; 32]))
        );
    }

    #[test]
    fn an_interval_never_ends_before_it_starts() {
        let inverted = Interval {
            kind: IntervalKind::Inside,
            start_ns: 10,
            end_ns: 9,
        };
        assert_eq!(
            inverted.check(),
            Err(EvidenceError::InvertedInterval(inverted))
        );
        let level = Interval {
            kind: IntervalKind::Inside,
            start_ns: 9,
            end_ns: 9,
        };
        assert_eq!(level.check(), Ok(()));
    }

    // IBD-03
    #[test]
    fn nested_and_concurrent_intervals_are_not_addends() {
        let outer = sample(0, 100);
        let nested = sample(10, 20);
        let concurrent = sample(90, 150);
        let disjoint = sample(100, 150);
        assert!(matches!(
            outer.sum(&nested),
            Err(EvidenceError::OverlappingIntervals(..))
        ));
        assert!(matches!(
            outer.sum(&concurrent),
            Err(EvidenceError::OverlappingIntervals(..))
        ));
        let mut different_kind = disjoint.clone();
        different_kind.interval.kind = IntervalKind::Outside;
        assert_eq!(
            outer.sum(&different_kind),
            Err(EvidenceError::MismatchedTreatment)
        );
        let mut invalid_operand = disjoint.clone();
        invalid_operand.source_commit.clear();
        assert_eq!(
            outer.sum(&invalid_operand),
            Err(EvidenceError::MissingIdentityField("source_commit"))
        );

        let total = outer.sum(&disjoint).expect("disjoint intervals add");
        assert_eq!(total.elapsed_ns, 150);
        assert_eq!(total.cpu_ns, Some(150));
        assert_eq!(total.rss_peak_bytes, Some(1 << 20));
        assert_eq!(total.interval.end_ns, 150);
        assert_eq!(total.index_ready_elapsed_ns, None);

        let mut unmeasured_cpu = disjoint.clone();
        unmeasured_cpu.cpu_ns = None;
        assert_eq!(
            outer.sum(&unmeasured_cpu),
            Err(EvidenceError::MismatchedTreatment)
        );
        for other in [
            Sample {
                stop_hash: "22".repeat(32),
                ..disjoint.clone()
            },
            Sample {
                rustc_version: "rustc 1.99.1".into(),
                ..disjoint.clone()
            },
            Sample {
                os: "freebsd".into(),
                ..disjoint.clone()
            },
        ] {
            assert_eq!(outer.sum(&other), Err(EvidenceError::MismatchedTreatment));
        }
        let mut other_build = disjoint;
        other_build.identity.binary_sha256 = Sha256Hex([0x44; 32]);
        assert_eq!(
            outer.sum(&other_build),
            Err(EvidenceError::MismatchedTreatment)
        );
    }

    // IBD-04
    #[test]
    fn full_validation_samples_reject_nonzero_assume_valid() {
        let mut weakened = sample(0, 10);
        weakened.assume_valid_height = 800_000;
        assert_eq!(
            weakened.check(),
            Err(EvidenceError::NonZeroAssumeValid(800_000))
        );
        for (mode, assume_valid_height) in [("FULL", 800_000), ("bogus", 0)] {
            let mut noncanonical = sample(0, 10);
            noncanonical.validation_mode = mode.into();
            noncanonical.assume_valid_height = assume_valid_height;
            assert_eq!(
                noncanonical.check(),
                Err(EvidenceError::NonCanonicalValidationMode(mode.into()))
            );
        }
    }

    // IBD-05
    #[test]
    fn indexed_samples_require_both_tip_and_index_readiness() {
        let mut missing_ready = sample(0, 100);
        missing_ready.indexes_enabled = true;
        missing_ready.index_ready_elapsed_ns = None;
        assert_eq!(
            missing_ready.check(),
            Err(EvidenceError::MissingIndexReadyTime)
        );

        let mut early_ready = sample(0, 100);
        early_ready.indexes_enabled = true;
        early_ready.index_ready_elapsed_ns = Some(50);
        assert_eq!(
            early_ready.check(),
            Err(EvidenceError::MissingIndexReadyTime)
        );

        let mut valid_indexed = sample(0, 100);
        valid_indexed.indexes_enabled = true;
        valid_indexed.index_ready_elapsed_ns = Some(140);
        assert_eq!(valid_indexed.check(), Ok(()));
        let mut next_indexed = sample(100, 150);
        next_indexed.indexes_enabled = true;
        next_indexed.index_ready_elapsed_ns = Some(200);
        assert_eq!(
            valid_indexed.sum(&next_indexed),
            Err(EvidenceError::IndexReadinessNotAdditive)
        );
    }

    // IBD-02, IBD-06
    #[test]
    fn repeated_samples_and_empty_cells_survive_a_round_trip() {
        let mut ledger = Ledger::parse(LEDGER_TOML).expect("ledger fixture");
        let measured_before = ledger
            .cells
            .iter()
            .filter(|cell| !cell.samples.is_empty())
            .count();
        let samples_before = ledger
            .cells
            .iter()
            .find(|cell| cell.id == CELL)
            .expect("cell under test")
            .samples
            .len();
        ledger.record(CELL, sample(0, 10)).expect("first run");
        ledger
            .record(CELL, sample(0, 10))
            .expect("identical second run");
        assert_eq!(
            ledger.record("offline.c150.x86_64.retired", sample(0, 10)),
            Err(EvidenceError::UnknownCell(
                "offline.c150.x86_64.retired".into()
            ))
        );

        let reparsed = Ledger::parse(&ledger.render().expect("render")).expect("round trip");
        assert_eq!(reparsed, ledger);
        let cell = reparsed
            .cells
            .iter()
            .find(|cell| cell.id == CELL)
            .expect("cell under test");
        assert_eq!(cell.samples.len(), samples_before + 2);
        let measured_after = reparsed
            .cells
            .iter()
            .filter(|cell| !cell.samples.is_empty())
            .count();
        assert_eq!(
            measured_after,
            measured_before + usize::from(samples_before == 0)
        );
        assert_eq!(reparsed.cells.len(), ledger.cells.len());
    }

    // IBD-06
    #[test]
    fn quantiles_are_exact_order_statistics_with_a_support_floor() {
        assert_eq!(
            Quantiles::of(&[]),
            Err(PercentileError::Empty),
            "an empty set is not a zero"
        );

        let single = Quantiles::of(&[7]).expect("one sample");
        assert_eq!(
            (single.p50, single.p95, single.p99, single.max),
            (7, 7, 7, 7)
        );
        assert!(!single.p99_supported());

        let ranks: Vec<u64> = (1..=100).rev().collect();
        let exact = Quantiles::of(&ranks).expect("100 samples");
        assert_eq!(
            (exact.n, exact.p50, exact.p95, exact.p99, exact.max),
            (100, 50, 95, 99, 100)
        );
        assert!(exact.p99_supported());
        assert!(
            !Quantiles::of(&ranks[..99])
                .expect("99 samples")
                .p99_supported()
        );

        let spread = Quantiles::of(&[40, 10, 30, 20]).expect("four samples");
        assert_eq!(
            (spread.p50, spread.p95, spread.p99, spread.max),
            (20, 40, 40, 40)
        );
    }
}
