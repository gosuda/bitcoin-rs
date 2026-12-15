use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use bitcoin_rs_wire::context::{LoggingControl, LoggingError};
use log::{Level, LevelFilter, Log, Metadata, Record};
use parking_lot::RwLock;

const CATEGORIES: &[(&str, &[&str])] = &[
    (
        "blockstorage",
        &["bitcoin_rs_storage", "bitcoin_rs_node::state::storage"],
    ),
    (
        "http",
        &[
            "bitcoin_rs_wire::server",
            "bitcoin_rs_wire::rest",
            "bitcoin_rs_wire::esplora",
        ],
    ),
    (
        "mempool",
        &["bitcoin_rs_mempool", "bitcoin_rs_node::tx_ingress"],
    ),
    (
        "mining",
        &[
            "bitcoin_rs_node::mining",
            "bitcoin_rs_node::pool",
            "bitcoin_rs_wire::mining",
        ],
    ),
    ("net", &["bitcoin_rs_p2p", "bitcoin_rs_node::p2p"]),
    ("reindex", &["bitcoin_rs_index", "projection"]),
    (
        "rpc",
        &["bitcoin_rs_wire::handlers", "bitcoin_rs_wire::context"],
    ),
    (
        "validation",
        &[
            "bitcoin_rs_chain",
            "bitcoin_rs_consensus",
            "bitcoin_rs_node::chain_effects",
        ],
    ),
    #[cfg(feature = "zmq")]
    ("zmq", &["bitcoin_rs_wire::zmq"]),
];

type Overrides = [Option<bool>; CATEGORIES.len()];

pub(super) struct Categories {
    defaults: [bool; CATEGORIES.len()],
    overrides: RwLock<Overrides>,
}

struct Control(Weak<Categories>);

impl Categories {
    pub(super) fn new(levels: &[(String, LevelFilter)]) -> Arc<Self> {
        let defaults = std::array::from_fn(|i| {
            CATEGORIES[i].1.iter().any(|&root| {
                threshold(levels, root) >= LevelFilter::Debug
                    || levels.iter().any(|(target, level)| {
                        target.starts_with(root) && *level >= LevelFilter::Debug
                    })
            })
        });
        Arc::new(Self {
            defaults,
            overrides: RwLock::new([None; CATEGORIES.len()]),
        })
    }

    pub(super) fn control(self: &Arc<Self>) -> Arc<dyn LoggingControl> {
        Arc::new(Control(Arc::downgrade(self)))
    }

    pub(super) fn override_level(&self, target: &str, level: Level) -> Option<bool> {
        let i = CATEGORIES
            .iter()
            .position(|(_, roots)| roots.iter().any(|root| target.starts_with(root)))?;
        let active = self.overrides.read()[i];
        match active {
            Some(true) if level <= Level::Debug => Some(true),
            Some(false) if level > Level::Info => Some(false),
            _ => None,
        }
    }
}

fn threshold(levels: &[(String, LevelFilter)], target: &str) -> LevelFilter {
    levels
        .iter()
        .find(|(prefix, _)| target.starts_with(prefix))
        .map_or(LevelFilter::Off, |(_, level)| *level)
}

pub(super) struct Logger<F> {
    pub(super) categories: Arc<Categories>,
    pub(super) levels: Vec<(String, LevelFilter)>,
    pub(super) emit: F,
}

impl<F: Fn(&Record<'_>) -> std::io::Result<()> + Send + Sync> Log for Logger<F> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let target = metadata.target();
        let level = metadata.level();
        self.categories
            .override_level(target, level)
            .unwrap_or_else(|| level <= threshold(&self.levels, target))
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) && (self.emit)(record).is_err() {
            metrics::counter!("node.log.write_failures").increment(1);
        }
    }

    fn flush(&self) {
        use std::io::Write as _;
        if std::io::stderr().flush().is_err() {
            metrics::counter!("node.log.write_failures").increment(1);
        }
    }
}

impl LoggingControl for Control {
    fn logging(
        &self,
        include: &[&str],
        exclude: &[&str],
    ) -> Result<BTreeMap<&'static str, bool>, LoggingError> {
        let categories = self.0.upgrade().ok_or(LoggingError::Unavailable)?;
        let mut requested = [None; CATEGORIES.len()];
        for (names, active) in [(include, true), (exclude, false)] {
            for &name in names {
                if matches!(name, "" | "1" | "all") {
                    requested.fill(Some(active));
                } else {
                    let index = CATEGORIES
                        .iter()
                        .position(|&(category, _)| category == name)
                        .ok_or_else(|| LoggingError::UnknownCategory(name.to_owned()))?;
                    requested[index] = Some(active);
                }
            }
        }
        let current = if include.is_empty() && exclude.is_empty() {
            *categories.overrides.read()
        } else {
            let mut overrides = categories.overrides.write();
            *overrides = std::array::from_fn(|i| requested[i].or(overrides[i]));
            *overrides
        };
        Ok(CATEGORIES
            .iter()
            .enumerate()
            .map(|(i, &(name, _))| (name, current[i].unwrap_or(categories.defaults[i])))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    fn with_logging(
        startup: &str,
        test: impl FnOnce(&dyn LoggingControl, &dyn Log) -> Result<(), LoggingError>,
    ) -> Result<(), LoggingError> {
        let levels = super::super::startup_levels(startup);
        let categories = Categories::new(&levels);
        let control = categories.control();
        let logger = Logger {
            levels,
            categories,
            emit: |_: &Record<'_>| -> std::io::Result<()> { panic!("unexpected record") },
        };
        test(control.as_ref(), &logger)
    }

    fn enabled(logger: &dyn Log, target: &str, level: Level) -> bool {
        logger.enabled(&Metadata::builder().level(level).target(target).build())
    }

    #[test]
    fn reload_controls_live_targets_without_replacing_startup_directives()
    -> Result<(), LoggingError> {
        let levels =
            super::super::startup_levels("warn,bitcoin_rs_chain::connect=trace,rocksdb=error");
        let categories = Categories::new(&levels);
        let control = categories.control();
        let messages = Mutex::new(Vec::new());
        let logger = Logger {
            levels,
            categories,
            emit: |record: &Record<'_>| {
                messages.lock().push(record.args().to_string());
                Ok(())
            },
        };
        let check = |expected: &[&str]| {
            for (level, target, text) in [
                (Level::Debug, "bitcoin_rs_p2p::listener", "listener"),
                (
                    Level::Debug,
                    "bitcoin_rs_node::p2p::sync::headers",
                    "headers",
                ),
                (Level::Info, "bitcoin_rs_p2p::listener", "net-info"),
                (Level::Trace, "bitcoin_rs_chain::connect", "connect"),
                (Level::Debug, "bitcoin_rs_wire::handlers::chain", "rpc"),
                (Level::Warn, "rocksdb", "rocks-warn"),
                (Level::Error, "rocksdb", "rocks-error"),
            ] {
                logger.log(
                    &Record::builder()
                        .level(level)
                        .target(target)
                        .args(format_args!("{text}"))
                        .build(),
                );
            }
            assert_eq!(std::mem::take(&mut *messages.lock()), expected);
        };
        let initial = control.logging(&[], &[])?;
        assert!(!initial["net"] && initial["validation"]);
        check(&["connect", "rocks-error"]);
        let updated = control.logging(&["net", "rpc", "validation"], &[])?;
        assert!(updated["net"] && updated["rpc"] && updated["validation"]);
        check(&[
            "listener",
            "headers",
            "net-info",
            "connect",
            "rpc",
            "rocks-error",
        ]);
        let updated = control.logging(&[], &["net"])?;
        assert!(!updated["net"] && updated["rpc"]);
        check(&["connect", "rpc", "rocks-error"]);
        Ok(())
    }

    #[test]
    fn exclusions_win_over_all_and_startup_debug_without_silencing_info() -> Result<(), LoggingError>
    {
        with_logging("debug", |logging, logger| {
            let status = logging.logging(&["all", "net"], &["net"])?;
            assert!(
                status
                    .iter()
                    .all(|(&name, &active)| active == (name != "net"))
            );
            assert!(!enabled(logger, "bitcoin_rs_p2p::handshake", Level::Debug));
            assert!(enabled(logger, "bitcoin_rs_p2p::handshake", Level::Info));
            assert!(enabled(
                logger,
                "bitcoin_rs_mempool::fee_history",
                Level::Debug
            ));
            assert!(enabled(logger, "bitcoin_rs_node::tx_ingress", Level::Debug));
            let status = logging.logging(&[], &["1"])?;
            assert!(status.values().all(|active| !active));
            assert!(!enabled(
                logger,
                "bitcoin_rs_node::tx_ingress",
                Level::Debug
            ));
            assert!(enabled(logger, "unrelated", Level::Debug));
            Ok(())
        })
    }

    #[test]
    fn all_aliases_enable_only_the_mapped_targets() -> Result<(), LoggingError> {
        with_logging("info", |logging, logger| {
            for alias in ["all", "1", ""] {
                let enabled_flags = logging.logging(&[alias], &[])?;
                assert!(enabled_flags.values().all(|active| *active));
                assert!(enabled(
                    logger,
                    "bitcoin_rs_node::state::storage",
                    Level::Debug
                ));
                assert!(!enabled(logger, "unrelated", Level::Debug));
                let disabled = logging.logging(&[], &[alias])?;
                assert!(disabled.values().all(|active| !active));
                assert!(!enabled(
                    logger,
                    "bitcoin_rs_node::state::storage",
                    Level::Debug
                ));
            }
            Ok(())
        })
    }

    #[test]
    fn unknown_categories_do_not_partially_apply_either_list() -> Result<(), LoggingError> {
        with_logging("info", |logging, logger| {
            let before = logging.logging(&["rpc"], &[])?;
            for (include, exclude) in [
                (&["net", "bad"][..], &[][..]),
                (&["net"][..], &["rpc", "bad"][..]),
            ] {
                assert!(
                    matches!(logging.logging(include, exclude), Err(LoggingError::UnknownCategory(name)) if name == "bad")
                );
                assert_eq!(logging.logging(&[], &[])?, before);
                assert!(!enabled(logger, "bitcoin_rs_p2p", Level::Debug));
                assert!(enabled(logger, "bitcoin_rs_wire::handlers", Level::Debug));
            }
            Ok(())
        })
    }

    #[test]
    fn detached_logger_cannot_report_or_mutate_logging() {
        let logging = Categories::new(&[]).control();
        for include in [&[][..], &["net"][..]] {
            assert!(matches!(
                logging.logging(include, &[]),
                Err(LoggingError::Unavailable)
            ));
        }
    }
}
