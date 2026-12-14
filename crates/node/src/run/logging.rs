use std::collections::BTreeMap;
use std::io::IsTerminal as _;
use std::sync::Arc;

use bitcoin_rs_wire::context::{LoggingControl, LoggingError};
use parking_lot::Mutex;
use tracing::Level;
use tracing_subscriber::{
    EnvFilter, Layer, Registry,
    filter::{FilterExt as _, LevelFilter, Targets},
    layer::{Filter, SubscriberExt},
    reload,
    util::SubscriberInitExt as _,
};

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
type RuntimeFilter = Box<dyn Filter<Registry> + Send + Sync>;

struct RuntimeLogging {
    startup: String,
    defaults: [bool; CATEGORIES.len()],
    overrides: Mutex<Overrides>,
    handle: reload::Handle<RuntimeFilter, Registry>,
}

pub(super) fn install(startup: String) -> Option<Arc<dyn LoggingControl>> {
    let (filter, logging) = RuntimeLogging::new(startup).ok()?;
    let subscriber = tracing_subscriber::registry();
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let installed = if std::io::stderr().is_terminal() {
        subscriber
            .with(output.with_target(true).with_filter(filter))
            .try_init()
    } else {
        subscriber
            .with(output.json().with_filter(filter))
            .try_init()
    };
    installed.ok()?;
    Some(Arc::new(logging))
}

fn startup_categories(startup: &str) -> [bool; CATEGORIES.len()] {
    let mut levels = Targets::new();
    for directive in startup.split(',') {
        let Ok(parsed) = directive.parse::<Targets>() else {
            continue;
        };
        if let Some(level) = parsed.default_level() {
            levels = levels.with_default(level);
        }
        levels = levels.with_targets(parsed.iter());
    }
    std::array::from_fn(|i| {
        CATEGORIES[i].1.iter().any(|&root| {
            levels.would_enable(root, &Level::DEBUG)
                || levels
                    .iter()
                    .any(|(target, level)| target.starts_with(root) && level >= LevelFilter::DEBUG)
        })
    })
}

impl RuntimeLogging {
    fn new(
        startup: String,
    ) -> Result<(reload::Layer<RuntimeFilter, Registry>, Self), LoggingError> {
        let initial: RuntimeFilter =
            Box::new(EnvFilter::try_new(&startup).map_err(|_| LoggingError::Unavailable)?);
        let (filter, handle) = reload::Layer::new(initial);
        let defaults = startup_categories(&startup);
        Ok((
            filter,
            Self {
                startup,
                defaults,
                overrides: Mutex::new([None; CATEGORIES.len()]),
                handle,
            },
        ))
    }

    fn filter(&self, overrides: &Overrides) -> Result<RuntimeFilter, LoggingError> {
        let startup = EnvFilter::try_new(&self.startup).map_err(|_| LoggingError::Unavailable)?;
        let mut include = Targets::new();
        let mut cap = Targets::new().with_default(LevelFilter::TRACE);
        for (&(_, targets), &active) in CATEGORIES.iter().zip(overrides) {
            match active {
                Some(true) => {
                    include =
                        include.with_targets(targets.iter().map(|&target| (target, Level::DEBUG)));
                }
                Some(false) => {
                    cap = cap.with_targets(targets.iter().map(|&target| (target, Level::INFO)));
                }
                None => {}
            }
        }
        Ok(startup.or(include).and(cap).boxed())
    }
}

impl LoggingControl for RuntimeLogging {
    fn logging(
        &self,
        include: &[&str],
        exclude: &[&str],
    ) -> Result<BTreeMap<&'static str, bool>, LoggingError> {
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
        let mut overrides = self.overrides.lock();
        let next = std::array::from_fn(|i| requested[i].or(overrides[i]));
        if next != *overrides {
            self.handle
                .reload(self.filter(&next)?)
                .map_err(|_| LoggingError::Unavailable)?;
            *overrides = next;
        } else {
            self.handle
                .with_current(|_| ())
                .map_err(|_| LoggingError::Unavailable)?;
        }
        drop(overrides);
        Ok(CATEGORIES
            .iter()
            .enumerate()
            .map(|(i, &(name, _))| (name, next[i].unwrap_or(self.defaults[i])))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use tracing_subscriber::filter::dynamic_filter_fn;

    use super::*;

    #[derive(Default)]
    struct Buffer(Mutex<Vec<u8>>);

    impl Write for &Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.lock().flush()
        }
    }

    #[derive(Default)]
    struct Capture {
        emitted: Arc<Buffer>,
        logged: Arc<Buffer>,
    }

    impl Capture {
        #[track_caller]
        fn assert_messages(&self, emitted: &[&str], logged: &[&str]) {
            for (buffer, expected) in [(&self.emitted, emitted), (&self.logged, logged)] {
                let mut bytes = buffer.0.lock();
                let actual = String::from_utf8_lossy(&bytes);
                assert!(
                    actual.lines().eq(expected.iter().copied()),
                    "expected {expected:?}, got {actual:?}"
                );
                bytes.clear();
            }
        }
    }

    fn with_logging(
        startup: &str,
        test: impl FnOnce(&dyn LoggingControl, &Capture) -> Result<(), LoggingError>,
    ) -> Result<(), LoggingError> {
        let (filter, logging) = RuntimeLogging::new(startup.to_owned())?;
        let capture = Capture::default();
        let output = |writer| {
            tracing_subscriber::fmt::layer()
                .without_time()
                .with_ansi(false)
                .with_level(false)
                .with_target(false)
                .with_writer(writer)
        };
        let logged = output(Arc::clone(&capture.logged)).with_filter(filter);
        let dynamic_control = output(Arc::clone(&capture.emitted))
            .with_filter(dynamic_filter_fn(|meta, _| meta.is_event()));
        let subscriber = tracing_subscriber::registry().with(logged.and_then(dynamic_control));
        tracing::subscriber::with_default(subscriber, || test(&logging, &capture))
    }

    #[test]
    fn reload_controls_live_targets_without_replacing_startup_directives()
    -> Result<(), LoggingError> {
        with_logging(
            "warn,bitcoin_rs_chain::connect=trace,rocksdb=error",
            |logging, capture| {
                let check = |expected: &[&str]| {
                    tracing::debug!(target: "bitcoin_rs_p2p::listener", "listener");
                    tracing::debug!(target: "bitcoin_rs_node::p2p::sync::headers", "headers");
                    tracing::info!(target: "bitcoin_rs_p2p::listener", "net-info");
                    tracing::trace!(target: "bitcoin_rs_chain::connect", "connect");
                    tracing::debug!(target: "bitcoin_rs_wire::handlers::chain", "rpc");
                    tracing::warn!(target: "rocksdb", "rocks-warn");
                    tracing::error!(target: "rocksdb", "rocks-error");
                    capture.assert_messages(
                        &[
                            "listener",
                            "headers",
                            "net-info",
                            "connect",
                            "rpc",
                            "rocks-warn",
                            "rocks-error",
                        ],
                        expected,
                    );
                };
                let initial = logging.logging(&[], &[])?;
                assert!(!initial["net"] && initial["validation"]);
                check(&["connect", "rocks-error"]);
                let updated = logging.logging(&["net", "rpc", "validation"], &[])?;
                assert!(updated["net"] && updated["rpc"] && updated["validation"]);
                check(&[
                    "listener",
                    "headers",
                    "net-info",
                    "connect",
                    "rpc",
                    "rocks-error",
                ]);
                let updated = logging.logging(&[], &["net"])?;
                assert!(!updated["net"] && updated["rpc"]);
                check(&["connect", "rpc", "rocks-error"]);
                Ok(())
            },
        )
    }

    #[test]
    fn exclusions_win_over_all_and_startup_debug_without_silencing_info() -> Result<(), LoggingError>
    {
        with_logging("debug", |logging, capture| {
            let check = |expected: &[&str]| {
                tracing::debug!(target: "bitcoin_rs_p2p::handshake", "handshake");
                tracing::info!(target: "bitcoin_rs_p2p::handshake", "net-info");
                tracing::debug!(target: "bitcoin_rs_mempool::fee_history", "fees");
                tracing::debug!(target: "bitcoin_rs_node::tx_ingress", "ingress");
                tracing::debug!(target: "unrelated", "unrelated");
                capture.assert_messages(
                    &["handshake", "net-info", "fees", "ingress", "unrelated"],
                    expected,
                );
            };
            let status = logging.logging(&["all", "net"], &["net"])?;
            assert!(
                status
                    .iter()
                    .all(|(&name, &active)| active == (name != "net"))
            );
            check(&["net-info", "fees", "ingress", "unrelated"]);
            let status = logging.logging(&[], &["1"])?;
            assert!(status.values().all(|active| !active));
            check(&["net-info", "unrelated"]);
            Ok(())
        })
    }

    #[test]
    fn all_aliases_enable_only_the_mapped_targets() -> Result<(), LoggingError> {
        with_logging("info", |logging, capture| {
            let check = |expected: &[&str]| {
                tracing::debug!(target: "bitcoin_rs_node::state::storage", "read");
                tracing::debug!(target: "unrelated", "unrelated");
                capture.assert_messages(&["read", "unrelated"], expected);
            };
            for alias in ["all", "1", ""] {
                let enabled = logging.logging(&[alias], &[])?;
                assert!(enabled.values().all(|active| *active));
                check(&["read"]);
                let disabled = logging.logging(&[], &[alias])?;
                assert!(disabled.values().all(|active| !active));
                check(&[]);
            }
            Ok(())
        })
    }

    #[test]
    fn unknown_categories_do_not_partially_apply_either_list() -> Result<(), LoggingError> {
        with_logging("info", |logging, capture| {
            let before = logging.logging(&["rpc"], &[])?;
            for (include, exclude) in [
                (&["net", "bad"][..], &[][..]),
                (&["net"][..], &["rpc", "bad"][..]),
            ] {
                assert!(matches!(
                    logging.logging(include, exclude),
                    Err(LoggingError::UnknownCategory(name)) if name == "bad"
                ));
                assert_eq!(logging.logging(&[], &[])?, before);
                tracing::debug!(target: "bitcoin_rs_p2p", "net");
                tracing::debug!(target: "bitcoin_rs_wire::handlers", "rpc");
                capture.assert_messages(&["net", "rpc"], &["rpc"]);
            }
            Ok(())
        })
    }

    #[test]
    fn detached_subscriber_cannot_report_or_mutate_logging() -> Result<(), LoggingError> {
        let (filter, logging) = RuntimeLogging::new("info".to_owned())?;
        drop(filter);
        for include in [&[][..], &["net"][..]] {
            assert!(matches!(
                logging.logging(include, &[]),
                Err(LoggingError::Unavailable)
            ));
        }
        Ok(())
    }
}
