use std::convert::Infallible;
use std::ffi::OsStr;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr as _;

use serde::Deserialize;
use serde::de::{Error as _, MapAccess, Visitor};

use crate::config::{ConfigError, NetworkSelection, NotificationConfig, ScriptIndexMode};
use bitcoin::hex::FromHex;
use bitcoin_rs_chain::ValidationMode;
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_storage::StorageBackend;

pub use bitcoin_rs_consensus::primitives::NetworkLabel;

pub fn parse_network(value: &str) -> std::result::Result<NetworkSelection, OptionParseError> {
    NetworkSelection::from_str(value)
}

pub fn parse_storage_backend(value: &str) -> std::result::Result<StorageBackend, OptionParseError> {
    StorageBackend::from_str(value).map_err(|_| OptionParseError::StorageBackend {
        value: value.to_owned(),
    })
}

pub fn parse_script_index(value: &str) -> std::result::Result<ScriptIndexMode, OptionParseError> {
    ScriptIndexMode::parse(value).ok_or_else(|| OptionParseError::InvalidValue {
        flag: "scriptindex",
        value: value.to_owned(),
        expected: "`utxo`, `full`, or a boolean",
    })
}

pub fn check_index_bundle_path(
    path: &std::path::Path,
) -> std::result::Result<(), IndexBundleDirError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(IndexBundleDirError::Empty);
    }
    if bytes.contains(&0) {
        return Err(IndexBundleDirError::Nul);
    }
    Ok(())
}

pub fn parse_index_bundle_dir(value: &str) -> std::result::Result<PathBuf, IndexBundleDirError> {
    let path = PathBuf::from(value);
    check_index_bundle_path(&path)?;
    Ok(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IndexBundleDirError {
    #[error("index bundle directory must not be empty")]
    Empty,
    #[error("index bundle directory must not contain a NUL byte")]
    Nul,
}

#[derive(Debug, thiserror::Error)]
pub enum OptionParseError {
    #[error("unknown network {value}")]
    Network { value: String },
    #[error("unsupported storage backend {value}")]
    StorageBackend { value: String },
    #[error("invalid {flag} value `{value}`: expected {expected}")]
    InvalidValue {
        flag: &'static str,
        value: String,
        expected: &'static str,
    },
    #[error(
        "expected a nonnegative BTC/kvB fee within MAX_MONEY with at most eight decimal places"
    )]
    RelayFee,
    #[error("p2p magic must be exactly eight hexadecimal characters")]
    P2pMagic,
    #[error("connect peer `{value}` must include a port")]
    ConnectPortMissing { value: String },
    #[error("connect peer `{value}` has an empty hostname")]
    ConnectHostEmpty { value: String },
    #[error("connect peer `{value}` has an invalid port: {reason}")]
    ConnectPortInvalid {
        value: String,
        reason: std::num::ParseIntError,
    },
    #[error("unknown network label: {value}")]
    NetworkLabel { value: String },
    #[error(
        "blank public allowlist value clears the configured restriction; unset the variable instead"
    )]
    BlankPublicAllowlist,
    #[error("blank onlynet value clears the configured restriction; unset the variable instead")]
    BlankOnlynetList,
    #[error("{expected}")]
    PeerNetwork { expected: &'static str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayFee(u64);

impl RelayFee {
    #[must_use]
    pub const fn sat_per_kvb(self) -> u64 {
        self.0
    }
}

impl std::str::FromStr for RelayFee {
    type Err = OptionParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if text.split_once('.').is_some_and(|(_, part)| part.len() > 8) {
            return Err(OptionParseError::RelayFee);
        }
        let amount = bitcoin::Amount::from_str_in(text, bitcoin::Denomination::Bitcoin)
            .map_err(|_| OptionParseError::RelayFee)?;
        if amount > bitcoin::Amount::MAX_MONEY {
            return Err(OptionParseError::RelayFee);
        }
        Ok(Self(amount.to_sat()))
    }
}

pub fn parse_validation_mode(value: &str) -> std::result::Result<ValidationMode, OptionParseError> {
    ValidationMode::parse(value).ok_or_else(|| OptionParseError::InvalidValue {
        flag: "validation-mode",
        value: value.to_owned(),
        expected: "`full` or `assume-valid`",
    })
}

pub fn parse_validation_engine(
    value: &str,
) -> std::result::Result<ValidationEngine, OptionParseError> {
    ValidationEngine::parse(value).ok_or_else(|| OptionParseError::InvalidValue {
        flag: "validation-engine",
        value: value.to_owned(),
        expected: "`native` or `kernel`",
    })
}

fn parse_bool(value: &str) -> Result<bool, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(ConfigError::InvalidBoolean(other.to_owned())),
    }
}

pub fn parse_p2p_magic(value: &str) -> std::result::Result<[u8; 4], OptionParseError> {
    let value = value.trim();
    <[u8; 4]>::from_hex(value).map_err(|_| OptionParseError::P2pMagic)
}

pub fn parse_connect_endpoint(value: &str) -> std::result::Result<String, OptionParseError> {
    let value = value.trim();
    if value.parse::<SocketAddr>().is_ok() {
        return Ok(value.to_owned());
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(OptionParseError::ConnectPortMissing {
            value: value.to_owned(),
        });
    };
    if host.is_empty() {
        return Err(OptionParseError::ConnectHostEmpty {
            value: value.to_owned(),
        });
    }
    port.parse::<u16>()
        .map_err(|reason| OptionParseError::ConnectPortInvalid {
            value: value.to_owned(),
            reason,
        })?;
    Ok(value.to_owned())
}

pub fn parse_peer_network(
    value: &str,
) -> std::result::Result<bitcoin_rs_p2p::PeerNetwork, OptionParseError> {
    value
        .parse()
        .map_err(|expected| OptionParseError::PeerNetwork { expected })
}
fn parse_peer_networks(value: &str) -> Result<Vec<bitcoin_rs_p2p::PeerNetwork>, OptionParseError> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|network| parse_peer_network(network.trim()))
        .collect()
}

fn parse_onlynet_list(value: &str) -> Result<Vec<bitcoin_rs_p2p::PeerNetwork>, OptionParseError> {
    if value.split(',').all(|part| part.trim().is_empty()) {
        return Err(OptionParseError::BlankOnlynetList);
    }
    parse_peer_networks(value)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct P2pBind {
    pub(crate) address: SocketAddr,
    pub(crate) onion: bool,
}

impl std::str::FromStr for P2pBind {
    type Err = std::net::AddrParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let tagged = value.strip_suffix("=onion");
        Ok(Self {
            address: tagged.unwrap_or(value).parse()?,
            onion: tagged.is_some(),
        })
    }
}

fn parse_p2p_binds(value: &str) -> Result<Vec<P2pBind>, std::net::AddrParseError> {
    value
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim().parse())
        .collect()
}

fn parse_rpc_binds(value: &str) -> Result<Vec<SocketAddr>, std::net::AddrParseError> {
    value.split(',').map(|part| part.trim().parse()).collect()
}

fn parse_connect_list(value: &str) -> Result<Vec<String>, OptionParseError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|part| parse_connect_endpoint(part.trim()))
        .collect()
}
fn parse_string_list(value: &str) -> Result<Vec<String>, OptionParseError> {
    let entries: Vec<String> = value
        .split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(OptionParseError::BlankPublicAllowlist);
    }
    Ok(entries)
}

pub fn parse_network_label(
    value: &str,
) -> std::result::Result<bitcoin_rs_consensus::primitives::NetworkLabel, OptionParseError> {
    match value {
        "ipv4" => Ok(bitcoin_rs_consensus::primitives::NetworkLabel::Ipv4),
        "ipv6" => Ok(bitcoin_rs_consensus::primitives::NetworkLabel::Ipv6),
        "onion" => Ok(bitcoin_rs_consensus::primitives::NetworkLabel::Onion),
        "i2p" => Ok(bitcoin_rs_consensus::primitives::NetworkLabel::I2p),
        other => Err(OptionParseError::NetworkLabel {
            value: other.to_owned(),
        }),
    }
}

pub fn parse_noban_subnet(
    value: &str,
) -> std::result::Result<bitcoin_rs_p2p::IpSubnet, bitcoin_rs_p2p::SubnetParseError> {
    value.parse()
}

fn parse_noban_list(
    value: &str,
) -> Result<Vec<bitcoin_rs_p2p::IpSubnet>, bitcoin_rs_p2p::SubnetParseError> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|part| parse_noban_subnet(part.trim()))
        .collect()
}

fn parse_text(value: &str) -> std::result::Result<String, Infallible> {
    Ok(value.to_owned())
}

fn parse_path(value: &str) -> std::result::Result<PathBuf, Infallible> {
    Ok(PathBuf::from(value))
}

fn parsed<T, E: Into<ConfigError>>(
    value: &str,
    grammar: fn(&str) -> std::result::Result<T, E>,
) -> Result<T, ConfigError> {
    grammar(value).map_err(Into::into)
}

fn environment_text<'a>(key: &str, value: &'a OsStr) -> Result<&'a str, ConfigError> {
    value.to_str().ok_or_else(|| ConfigError::EnvNotUtf8 {
        key: key.to_owned(),
    })
}

macro_rules! toml_row {
    ($key:ident, $($slot:ident).*, $map:ident, $matched:ident, native($want:literal)) => {
        if $key == $want {
            $($slot).* = Some($map.next_value()?);
            $matched = true;
        }
    };
    ($key:ident, $($slot:ident).*, $map:ident, $matched:ident, one_or_more($want:literal)) => {
        if $key == $want {
            #[derive(Deserialize)]
            #[serde(untagged)]
            enum OneOrMore<T> {
                One(T),
                Many(Vec<T>),
            }
            let entries = match $map.next_value()? {
                OneOrMore::One(entry) => vec![entry],
                OneOrMore::Many(entries) => entries,
            };
            if entries.is_empty() {
                return Err(A::Error::custom(concat!($want, " must not be empty")));
            }
            $($slot).* = Some(entries);
            $matched = true;
        }
    };
    ($key:ident, $($slot:ident).*, $map:ident, $matched:ident, text($want:literal, $gram:expr)) => {
        if $key == $want {
            let value: String = $map.next_value()?;
            $($slot).* = Some(
                $crate::options::parsed(&value, $gram)
                    .map_err($crate::options::toml_error::<_, A::Error>)?,
            );
            $matched = true;
        }
    };
    ($key:ident, $($slot:ident).*, $map:ident, $matched:ident, each($want:literal, $gram:expr)) => {
        if $key == $want {
            let values: Vec<String> = $map.next_value()?;
            $($slot).* = Some(
                values
                    .into_iter()
                    .map(|value| {
                        $crate::options::parsed(&value, $gram)
                            .map_err($crate::options::toml_error::<_, A::Error>)
                    })
                    .collect::<std::result::Result<_, _>>()?,
            );
            $matched = true;
        }
    };
    ($key:ident, $($slot:ident).*, $map:ident, $matched:ident, table($want:literal)) => {
        if $key == $want {
            $($slot).* = $map.next_value()?;
            $matched = true;
        }
    };
}

fn toml_error<E: fmt::Display, F: serde::de::Error>(error: E) -> F {
    F::custom(error)
}

macro_rules! emit_user_config {
    (
        fields {
            $(
                $(#[$fdoc:meta])*
                $fid:ident : $fty:ty {
                    cli[ $($fcli:tt)* ]
                    $( env[ $ekey:literal, $egram:expr ] )?
                    $( toml $tmode:ident ( $tkey:literal $(, $tgram:expr )? ) )?
                    $( conf[ $ckey:literal ] )?
                }
            )*
        }
        groups {
            $(
                $(#[$gdoc:meta])*
                group $gid:ident : $gty:ident $(table($gkey:literal))? $(#[$gattr:meta])*
                {
                    $(
                        $(#[$rdoc:meta])*
                        $rfield:ident as $rid:ident : $rty:ty {
                            cli[ $($gcli:tt)* ]
                            $( env[ $gekey:literal, $gegram:expr ] )?
                            $( toml $gtmode:ident ( $gtkey:literal $(, $gtgram:expr )? ) )?
                            $( conf[ $gckey:literal ] )?
                        }
                    )*
                }
            )*
        }
    ) => {
        $(
            $(#[$gdoc])*
            #[derive(Clone, Debug, Default)]
            $(#[$gattr])*
            pub struct $gty {
                $(
                    $(#[$rdoc])*
                    pub $rfield: $rty,
                )*
            }
        )*

        #[derive(Clone, Debug, Default)]
        pub struct UserConfig {
            $(
                $(#[$fdoc])*
                pub $fid: $fty,
            )*
            $(
                $(#[$gdoc])*
                pub $gid: $gty,
            )*
        }

        impl UserConfig {
            pub fn overlay(&mut self, upper: &Self) {
                $(
                    if upper.$fid.is_some() {
                        self.$fid.clone_from(&upper.$fid);
                    }
                )*
                $(
                    $(
                        if upper.$gid.$rfield.is_some() {
                            self.$gid.$rfield.clone_from(&upper.$gid.$rfield);
                        }
                    )*
                )*
                if upper.rpc.cookie.is_some() {
                    self.rpc.user = None;
                    self.rpc.password = None;
                } else if upper.rpc.user.is_some() || upper.rpc.password.is_some() {
                    self.rpc.cookie = None;
                }
            }

            pub fn apply_env(
                &mut self,
                key: &str,
                value: &OsStr,
            ) -> core::result::Result<(), $crate::config::ConfigError> {
                match key {
                    $(
                        $(
                            $ekey => {
                                let text = $crate::options::environment_text(key, value)?;
                                self.$fid = Some($crate::options::parsed(text, $egram)?);
                            }
                        )?
                    )*
                    $(
                        $(
                            $(
                                $gekey => {
                                    let text =
                                        $crate::options::environment_text(key, value)?;
                                    self.$gid.$rfield =
                                        Some($crate::options::parsed(text, $gegram)?);
                                }
                            )?
                        )*
                    )*
                    _ => {}
                }
                Ok(())
            }
        }

        impl<'de> Deserialize<'de> for UserConfig {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                const TOML_KEYS: &[&str] = &[
                    $(
                        $( $tkey, )?
                    )*
                    $(
                        $( $( $gtkey, )? )*
                        $( $gkey, )?
                    )*
                ];

                struct LayerVisitor;

                impl<'de> Visitor<'de> for LayerVisitor {
                    type Value = UserConfig;

                    fn expecting(
                        &self,
                        formatter: &mut fmt::Formatter<'_>,
                    ) -> fmt::Result {
                        formatter.write_str("a node configuration layer")
                    }

                    fn visit_map<A>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<UserConfig, A::Error>
                    where
                        A: MapAccess<'de>,
                    {
                        let mut config = UserConfig::default();
                        while let Some(key) = map.next_key::<String>()? {
                            let mut matched = false;
                            $(
                                $(
                                    toml_row!(
                                        key, config.$fid, map, matched,
                                        $tmode ( $tkey $(, $tgram )? )
                                    );
                                )?
                            )*
                            $(
                                $(
                                    $(
                                        toml_row!(
                                            key, config.$gid.$rfield, map, matched,
                                            $gtmode ( $gtkey $(, $gtgram )? )
                                        );
                                    )?
                                )*
                                $(
                                    toml_row!(
                                        key, config.$gid, map, matched, table($gkey)
                                    );
                                )?
                            )*
                            if !matched {
                                return Err(A::Error::unknown_field(&key, TOML_KEYS));
                            }
                        }
                        Ok(config)
                    }
                }

                deserializer.deserialize_map(LayerVisitor)
            }
        }
    };
}

#[macro_export]
macro_rules! option_rows {
    ($m:ident) => {
        $m! {
            fields {
                network: Option<NetworkSelection> {
                    cli[#[arg(long = "network", value_parser = parse_network)]]
                    env["BITCOIN_RS_NETWORK", parse_network]
                    toml text("network", parse_network)
                }
                data_dir: Option<PathBuf> {
                    cli[#[arg(long = "data-dir")]]
                    env["BITCOIN_RS_DATA_DIR", parse_path]
                    toml native("data_dir")
                }
                persist_mempool: Option<bool> {
                    cli[#[arg(long = "persist-mempool")]]
                    env["BITCOIN_RS_PERSIST_MEMPOOL", parse_bool]
                    toml native("persist_mempool")
                }
                minrelaytxfee: Option<$crate::options::RelayFee> {
                    cli[#[arg(long = "minrelaytxfee", value_name = "BTC/kvB")]]
                    env["BITCOIN_RS_MINRELAYTXFEE", str::parse]
                    toml text("minrelaytxfee", str::parse)
                    conf["minrelaytxfee"]
                }
                incrementalrelayfee: Option<$crate::options::RelayFee> {
                    cli[#[arg(long = "incrementalrelayfee", value_name = "BTC/kvB")]]
                    env["BITCOIN_RS_INCREMENTALRELAYFEE", str::parse]
                    toml text("incrementalrelayfee", str::parse)
                    conf["incrementalrelayfee"]
                }
                maxmempool: Option<u64> {
                    cli[#[arg(long = "maxmempool", value_name = "MB")]]
                    env["BITCOIN_RS_MAXMEMPOOL", str::parse]
                    toml native("maxmempool")
                    conf["maxmempool"]
                }
                dustrelayfee: Option<$crate::options::RelayFee> {
                    cli[#[arg(long = "dustrelayfee", value_name = "BTC/kvB")]]
                    env["BITCOIN_RS_DUSTRELAYFEE", str::parse]
                    toml text("dustrelayfee", str::parse)
                    conf["dustrelayfee"]
                }
                datacarrier: Option<bool> {
                    cli[#[arg(long = "datacarrier", num_args = 0..=1, default_missing_value = "true", value_parser = clap::builder::BoolishValueParser::new())]]
                    env["BITCOIN_RS_DATACARRIER", parse_bool]
                    toml native("datacarrier")
                    conf["datacarrier"]
                }
                datacarriersize: Option<usize> {
                    cli[#[arg(long = "datacarriersize", value_name = "BYTES")]]
                    env["BITCOIN_RS_DATACARRIERSIZE", str::parse]
                    toml native("datacarriersize")
                    conf["datacarriersize"]
                }
                permitbaremultisig: Option<bool> {
                    cli[#[arg(long = "permitbaremultisig", num_args = 0..=1, default_missing_value = "true", value_parser = clap::builder::BoolishValueParser::new())]]
                    env["BITCOIN_RS_PERMITBAREMULTISIG", parse_bool]
                    toml native("permitbaremultisig")
                    conf["permitbaremultisig"]
                }
                limitclustercount: Option<u64> {
                    cli[#[arg(long = "limitclustercount", value_name = "COUNT")]]
                    env["BITCOIN_RS_LIMITCLUSTERCOUNT", str::parse]
                    toml native("limitclustercount")
                    conf["limitclustercount"]
                }
                limitclustersize: Option<u64> {
                    cli[#[arg(long = "limitclustersize", value_name = "kvB")]]
                    env["BITCOIN_RS_LIMITCLUSTERSIZE", str::parse]
                    toml native("limitclustersize")
                    conf["limitclustersize"]
                }
                mempool_snapshot_max_mb: Option<u64> {
                    cli[#[arg(long = "mempool-snapshot-max-mb")]]
                    env["BITCOIN_RS_MEMPOOL_SNAPSHOT_MAX_MB", str::parse]
                    toml native("mempool_snapshot_max_mb")
                }
                mempool_snapshot_restore_timeout_secs: Option<u64> {
                    cli[#[arg(long = "mempool-snapshot-restore-timeout-secs")]]
                    env["BITCOIN_RS_MEMPOOL_SNAPSHOT_RESTORE_TIMEOUT_SECS", str::parse]
                    toml native("mempool_snapshot_restore_timeout_secs")
                }
                notifications: Option<NotificationConfig> {
                    cli[#[arg(skip)]]
                    toml native("notifications")
                }
            }
            groups {
                group storage: StorageOverrides {
                    backend as storage_backend: Option<StorageBackend> {
                        cli[#[arg(long = "storage-backend", value_parser = parse_storage_backend)]]
                        env["BITCOIN_RS_STORAGE_BACKEND", parse_storage_backend]
                        toml text("storage_backend", parse_storage_backend)
                    }
                    dbcache_mb as dbcache_mb: Option<u64> {
                        cli[#[arg(long = "dbcache-mb")]]
                        env["BITCOIN_RS_DBCACHE_MB", str::parse]
                        toml native("dbcache_mb")
                        conf["dbcache"]
                    }
                    prune_target_mb as prune_target_mb: Option<u64> {
                        cli[#[arg(long = "prune-target-mb")]]
                        env["BITCOIN_RS_PRUNE_TARGET_MB", str::parse]
                        toml native("prune_target_mb")
                        conf["prune"]
                    }
                }
                group p2p: P2pOverrides {
                    ua_comments as ua_comments: Option<Vec<String>> {
                        cli[#[arg(long = "uacomment", value_name = "COMMENT")]]
                        toml each("ua_comments", parse_text)
                        conf["uacomment"]
                    }
                    magic as p2p_magic: Option<[u8; 4]> {
                        cli[#[arg(long = "p2p-magic", value_parser = parse_p2p_magic)]]
                        env["BITCOIN_RS_P2P_MAGIC", parse_p2p_magic]
                        toml text("p2p_magic", parse_p2p_magic)
                    }
                    listen as p2p_listen: Option<Vec<$crate::options::P2pBind>> {
                        cli[#[arg(long = "p2p-listen", value_delimiter = ',', value_name = "IP:PORT[=onion]")]]
                        env["BITCOIN_RS_P2P_LISTEN", parse_p2p_binds]
                        toml each("p2p_listen", str::parse::<P2pBind>)
                        conf["bind"]
                    }
                    dns_seeds as dns_seeds_enabled: Option<bool> {
                        cli[#[arg(long = "dns-seeds-enabled")]]
                        env["BITCOIN_RS_DNS_SEEDS_ENABLED", parse_bool]
                        toml native("dns_seeds_enabled")
                        conf["dnsseed"]
                    }
                    asmap as asmap: Option<PathBuf> {
                        cli[#[arg(long = "asmap")]]
                        env["BITCOIN_RS_ASMAP", parse_path]
                        toml native("asmap")
                    }
                    noban_subnets as p2p_noban: Option<Vec<bitcoin_rs_p2p::IpSubnet>> {
                        cli[#[arg(long = "p2p-noban", value_delimiter = ',', value_parser = $crate::options::parse_noban_subnet)]]
                        env["BITCOIN_RS_P2P_NOBAN", parse_noban_list]
                        toml each("p2p_noban", parse_noban_subnet)
                    }
                    connect as connect: Option<Vec<String>> {
                        cli[#[arg(long = "connect", value_delimiter = ',', value_parser = parse_connect_endpoint)]]
                        env["BITCOIN_RS_CONNECT", parse_connect_list]
                        toml each("connect", parse_connect_endpoint)
                    }
                    proxy as proxy: Option<SocketAddr> {
                        cli[#[arg(long = "proxy")]]
                        env["BITCOIN_RS_PROXY", str::parse]
                        toml native("proxy")
                        conf["proxy"]
                    }
                    onion_proxy as onion_proxy: Option<SocketAddr> {
                        cli[#[arg(long = "onion-proxy")]]
                        env["BITCOIN_RS_ONION_PROXY", str::parse]
                        toml native("onion_proxy")
                        conf["onion"]
                    }
                    i2p_sam as i2p_sam: Option<SocketAddr> {
                        cli[#[arg(long = "i2p-sam")]]
                        env["BITCOIN_RS_I2P_SAM", str::parse]
                        toml native("i2p_sam")
                        conf["i2psam"]
                    }
                    tor_control as tor_control: Option<SocketAddr> {
                        cli[#[arg(long = "tor-control")]]
                        env["BITCOIN_RS_TOR_CONTROL", str::parse]
                        toml native("tor_control")
                        conf["torcontrol"]
                    }
                    tor_cookie as tor_cookie: Option<PathBuf> {
                        cli[#[arg(long = "tor-cookie")]]
                        env["BITCOIN_RS_TOR_COOKIE", parse_path]
                        toml native("tor_cookie")
                    }
                    i2p_accept as i2p_accept: Option<bool> {
                        cli[#[arg(long = "i2p-accept", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_I2P_ACCEPT", parse_bool]
                        toml native("i2p_accept")
                        conf["i2pacceptincoming"]
                    }
                    proxy_randomize_credentials as proxy_randomize_credentials: Option<bool> {
                        cli[#[arg(long = "proxy-randomize-credentials", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_PROXY_RANDOMIZE_CREDENTIALS", parse_bool]
                        toml native("proxy_randomize_credentials")
                        conf["proxyrandomize"]
                    }
                    overlay_port as overlay_port: Option<u16> {
                        cli[#[arg(long = "overlay-port")]]
                        env["BITCOIN_RS_OVERLAY_PORT", str::parse]
                        toml native("overlay_port")
                    }
                    onlynet as onlynet: Option<Vec<bitcoin_rs_p2p::PeerNetwork>> {
                        cli[#[arg(long = "onlynet", value_delimiter = ',', value_parser = $crate::options::parse_peer_network)]]
                        env["BITCOIN_RS_ONLYNET", parse_onlynet_list]
                        toml each("onlynet", parse_peer_network)
                        conf["onlynet"]
                    }
                    fast_sync as fast_sync: Option<bool> {
                        cli[#[arg(long = "fast-sync", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_FAST_SYNC", parse_bool]
                        toml native("fast_sync")
                    }
                    blocksonly as blocksonly: Option<bool> {
                        cli[#[arg(long = "blocksonly", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_BLOCKSONLY", parse_bool]
                        toml native("blocksonly")
                        conf["blocksonly"]
                    }
                    v2_transport as v2_transport: Option<bool> {
                        cli[#[arg(long = "v2transport", visible_alias = "v2-transport", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_V2_TRANSPORT", parse_bool]
                        toml native("v2_transport")
                        conf["v2transport"]
                    }
                    v2_only as v2_only: Option<bool> {
                        cli[#[arg(long = "v2only", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_V2_ONLY", parse_bool]
                        toml native("v2_only")
                        conf["v2only"]
                    }
                    package_relay as p2p_package_relay: Option<bool> {
                        cli[#[arg(long = "p2p-package-relay", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_P2P_PACKAGE_RELAY", parse_bool]
                        toml native("p2p_package_relay")
                    }
                    bip333_aliases as p2p_bip333_aliases: Option<bool> {
                        cli[#[arg(long = "p2p-bip333-aliases", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_P2P_BIP333_ALIASES", parse_bool]
                        toml native("p2p_bip333_aliases")
                    }
                    stale_tip_relay as p2p_stale_tip_relay: Option<bool> {
                        cli[#[arg(long = "p2p-stale-tip-relay", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_P2P_STALE_TIP_RELAY", parse_bool]
                        toml native("p2p_stale_tip_relay")
                    }
                    stale_tip_prefers_blocks as p2p_stale_tip_prefers_blocks: Option<bool> {
                        cli[#[arg(long = "p2p-stale-tip-prefers-blocks", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_P2P_STALE_TIP_PREFERS_BLOCKS", parse_bool]
                        toml native("p2p_stale_tip_prefers_blocks")
                    }
                }
                group rpc: RpcOverrides {
                    silent_payments as silent_payments: Option<bool> {
                        cli[#[arg(long = "silent-payments", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_SILENT_PAYMENTS", parse_bool]
                        toml native("silent_payments")
                    }
                    deprecated_rpc as deprecated_rpc: Option<String> {
                        cli[#[arg(long = "deprecatedrpc", value_parser = ["bip125"])]]
                        env["BITCOIN_RS_DEPRECATED_RPC", parse_text]
                        toml native("deprecated_rpc")
                        conf["deprecatedrpc"]
                    }
                    compressed_transactions as compressed_transactions: Option<bool> {
                        cli[#[arg(long = "compressed-transactions", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_COMPRESSED_TRANSACTIONS", parse_bool]
                        toml native("compressed_transactions")
                    }
                    bind as rpc_bind: Option<Vec<SocketAddr>> {
                        cli[#[arg(long = "rpc-bind", value_delimiter = ',', help = "RPC listener address (repeatable; IP:PORT or [IPv6]:PORT)")]]
                        env["BITCOIN_RS_RPC_BIND", parse_rpc_binds]
                        toml one_or_more("rpc_bind")
                        conf["rpcbind"]
                    }
                    public_bind as public_bind: Option<SocketAddr> {
                        cli[#[arg(long = "public-bind")]]
                        env["BITCOIN_RS_PUBLIC_BIND", str::parse]
                        toml native("public_bind")
                    }
                    max_connections as rpc_max_connections: Option<usize> {
                        cli[#[arg(long = "rpc-max-connections")]]
                        env["BITCOIN_RS_RPC_MAX_CONNECTIONS", str::parse]
                        toml native("rpc_max_connections")
                    }
                    public_max_connections as public_max_connections: Option<usize> {
                        cli[#[arg(long = "public-max-connections")]]
                        env["BITCOIN_RS_PUBLIC_MAX_CONNECTIONS", str::parse]
                        toml native("public_max_connections")
                    }
                    esplora_enabled as esplora_enabled: Option<bool> {
                        cli[#[arg(long = "esplora-enabled", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_ESPLORA_ENABLED", parse_bool]
                        toml native("esplora_enabled")
                    }
                    esplora_broadcast_enabled as esplora_broadcast_enabled: Option<bool> {
                        cli[#[arg(long = "esplora-broadcast-enabled", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_ESPLORA_BROADCAST_ENABLED", parse_bool]
                        toml native("esplora_broadcast_enabled")
                    }
                    public_allowed_hosts as public_allowed_hosts: Option<Vec<String>> {
                        cli[#[arg(long = "public-allowed-hosts", value_delimiter = ',')]]
                        env["BITCOIN_RS_PUBLIC_ALLOWED_HOSTS", parse_string_list]
                        toml native("public_allowed_hosts")
                    }
                    public_allowed_origins as public_allowed_origins: Option<Vec<String>> {
                        cli[#[arg(long = "public-allowed-origins", value_delimiter = ',')]]
                        env["BITCOIN_RS_PUBLIC_ALLOWED_ORIGINS", parse_string_list]
                        toml native("public_allowed_origins")
                    }
                    esplora_max_queries as esplora_max_queries: Option<usize> {
                        cli[#[arg(long = "esplora-max-queries")]]
                        env["BITCOIN_RS_ESPLORA_MAX_QUERIES", str::parse]
                        toml native("esplora_max_queries")
                    }
                    rest as rest: Option<bool> {
                        cli[#[arg(long = "rest")]]
                        env["BITCOIN_RS_REST", parse_bool]
                        toml native("rest")
                        conf["rest"]
                    }
                    user as rpc_user: Option<String> {
                        cli[#[arg(long = "rpc-user")]]
                        env["BITCOIN_RS_RPC_USER", parse_text]
                        toml native("rpc_user")
                        conf["rpcuser"]
                    }
                    password as rpc_password: Option<String> {
                        cli[#[arg(long = "rpc-password")]]
                        env["BITCOIN_RS_RPC_PASSWORD", parse_text]
                        toml native("rpc_password")
                        conf["rpcpassword"]
                    }
                    cookie as rpc_cookie: Option<PathBuf> {
                        cli[#[arg(long = "rpc-cookie")]]
                        env["BITCOIN_RS_RPC_COOKIE", parse_path]
                        toml native("rpc_cookie")
                        conf["rpccookiefile"]
                    }
                }
                group indexes: IndexOverrides {
                    scripthash_limit as scripthash_limit: Option<usize> {
                        cli[#[arg(long = "scripthash-limit")]]
                        env["BITCOIN_RS_SCRIPTHASH_LIMIT", str::parse]
                        toml native("scripthash_limit")
                        conf["scripthash-limit"]
                    }
                    txindex as txindex: Option<bool> {
                        cli[#[arg(long = "txindex")]]
                        env["BITCOIN_RS_TXINDEX", parse_bool]
                        toml native("txindex")
                        conf["txindex"]
                    }
                    blockfilterindex as blockfilterindex: Option<bool> {
                        cli[#[arg(long = "blockfilterindex", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_BLOCKFILTERINDEX", parse_bool]
                        toml native("blockfilterindex")
                        conf["blockfilterindex"]
                    }
                    script_index as script_index: Option<ScriptIndexMode> {
                        cli[#[arg(long = "scriptindex", visible_alias = "script-index", num_args = 0..=1, default_missing_value = "true", value_parser = parse_script_index)]]
                        env["BITCOIN_RS_SCRIPTINDEX", parse_script_index]
                        toml text("script_index", parse_script_index)
                    }
                    bundle_import as index_bundle_import: Option<PathBuf> {
                        cli[#[arg(long = "index-bundle-import", value_parser = $crate::options::parse_index_bundle_dir)]]
                        env["BITCOIN_RS_INDEX_BUNDLE_IMPORT", parse_index_bundle_dir]
                        toml text("index_bundle_import", parse_index_bundle_dir)
                    }
                    bundle_export as index_bundle_export: Option<PathBuf> {
                        cli[#[arg(long = "index-bundle-export", value_parser = $crate::options::parse_index_bundle_dir)]]
                        env["BITCOIN_RS_INDEX_BUNDLE_EXPORT", parse_index_bundle_dir]
                        toml text("index_bundle_export", parse_index_bundle_dir)
                    }
                }
                group observability: ObservabilityOverrides {
                    log_level as log_level: Option<String> {
                        cli[#[arg(long = "log-level")]]
                        env["BITCOIN_RS_LOG_LEVEL", parse_text]
                        toml native("log_level")
                    }
                    metrics_bind as metrics_bind: Option<SocketAddr> {
                        cli[#[arg(long = "metrics-bind")]]
                        env["BITCOIN_RS_METRICS_BIND", str::parse]
                        toml native("metrics_bind")
                    }
                }
                group validation: ValidationOverrides {
                    assume_valid_height as assume_valid_height: Option<u32> {
                        cli[#[arg(long = "assume-valid-height")]]
                        env["BITCOIN_RS_ASSUME_VALID_HEIGHT", str::parse]
                        toml native("assume_valid_height")
                    }
                    mode as validation_mode: Option<ValidationMode> {
                        cli[#[arg(long = "validation-mode", value_parser = parse_validation_mode)]]
                        env["BITCOIN_RS_VALIDATION_MODE", parse_validation_mode]
                        toml text("validation_mode", parse_validation_mode)
                    }
                    engine as validation_engine: Option<ValidationEngine> {
                        cli[#[arg(long = "validation-engine", value_parser = parse_validation_engine)]]
                        env["BITCOIN_RS_VALIDATION_ENGINE", parse_validation_engine]
                        toml text("validation_engine", parse_validation_engine)
                    }
                    bip360_p2mr_experiment as bip360_p2mr_experiment: Option<bool> {
                        cli[#[arg(long = "bip360-p2mr-experiment", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_BIP360_P2MR_EXPERIMENT", parse_bool]
                        toml native("bip360_p2mr_experiment")
                    }
                }
                group mining: MiningOverrides {
                    reserved_weight as block_reserved_weight: Option<u64> {
                        cli[#[arg(long = "block-reserved-weight")]]
                        env["BITCOIN_RS_BLOCK_RESERVED_WEIGHT", str::parse]
                        toml native("block_reserved_weight")
                    }
                    payout_address as mining_payout_address: Option<String> {
                        cli[#[arg(long = "mining-payout-address")]]
                        env["BITCOIN_RS_MINING_PAYOUT_ADDRESS", parse_text]
                        toml native("mining_payout_address")
                    }
                }
                group pool: PoolOverrides {
                    enabled as pool: Option<bool> {
                        cli[#[arg(long = "pool", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_POOL", parse_bool]
                        toml native("pool")
                    }
                    solo as pool_solo: Option<String> {
                        cli[#[arg(long = "pool-solo", value_name = "ADDRESS")]]
                        env["BITCOIN_RS_POOL_SOLO", parse_text]
                        toml native("pool_solo")
                    }
                    datadir as pool_datadir: Option<PathBuf> {
                        cli[#[arg(long = "pool-datadir")]]
                        env["BITCOIN_RS_POOL_DATADIR", parse_path]
                        toml native("pool_datadir")
                    }
                    v1_bind as pool_v1_bind: Option<SocketAddr> {
                        cli[#[arg(long = "pool-v1-bind")]]
                        env["BITCOIN_RS_POOL_V1_BIND", str::parse]
                        toml native("pool_v1_bind")
                    }
                    sv2_bind as pool_sv2_bind: Option<SocketAddr> {
                        cli[#[arg(long = "pool-sv2-bind")]]
                        env["BITCOIN_RS_POOL_SV2_BIND", str::parse]
                        toml native("pool_sv2_bind")
                    }
                    sv2_authority_key as pool_sv2_authority_key: Option<PathBuf> {
                        cli[#[arg(long = "pool-sv2-authority-key")]]
                        env["BITCOIN_RS_POOL_SV2_AUTHORITY_KEY", parse_path]
                        toml native("pool_sv2_authority_key")
                    }
                    allow_non_loopback as pool_allow_non_loopback: Option<bool> {
                        cli[#[arg(long = "pool-allow-non-loopback", num_args = 0..=1, default_missing_value = "true")]]
                        env["BITCOIN_RS_POOL_ALLOW_NON_LOOPBACK", parse_bool]
                        toml native("pool_allow_non_loopback")
                    }
                    max_connections as pool_max_connections: Option<u32> {
                        cli[#[arg(long = "pool-max-connections")]]
                        env["BITCOIN_RS_POOL_MAX_CONNECTIONS", str::parse]
                        toml native("pool_max_connections")
                    }
                    max_connections_per_ip as pool_max_connections_per_ip: Option<u32> {
                        cli[#[arg(long = "pool-max-connections-per-ip")]]
                        env["BITCOIN_RS_POOL_MAX_CONNECTIONS_PER_IP", str::parse]
                        toml native("pool_max_connections_per_ip")
                    }
                    share_difficulty as pool_share_difficulty: Option<String> {
                        cli[#[arg(long = "pool-share-difficulty")]]
                        env["BITCOIN_RS_POOL_SHARE_DIFFICULTY", parse_text]
                        toml native("pool_share_difficulty")
                    }
                    window_work as pool_window_work: Option<u64> {
                        cli[#[arg(long = "pool-window-work")]]
                        env["BITCOIN_RS_POOL_WINDOW_WORK", str::parse]
                        toml native("pool_window_work")
                    }
                    fee_bps as pool_fee_bps: Option<u16> {
                        cli[#[arg(long = "pool-fee-bps")]]
                        env["BITCOIN_RS_POOL_FEE_BPS", str::parse]
                        toml native("pool_fee_bps")
                    }
                    reward_script as pool_reward_script: Option<String> {
                        cli[#[arg(long = "pool-reward-script")]]
                        env["BITCOIN_RS_POOL_REWARD_SCRIPT", parse_text]
                        toml native("pool_reward_script")
                    }
                    maturity as pool_maturity: Option<u32> {
                        cli[#[arg(long = "pool-maturity")]]
                        env["BITCOIN_RS_POOL_MATURITY", str::parse]
                        toml native("pool_maturity")
                    }
                    payout_confirmations as pool_payout_confirmations: Option<u32> {
                        cli[#[arg(long = "pool-payout-confirmations")]]
                        env["BITCOIN_RS_POOL_PAYOUT_CONFIRMATIONS", str::parse]
                        toml native("pool_payout_confirmations")
                    }
                    reorg_watch_depth as pool_reorg_watch_depth: Option<u32> {
                        cli[#[arg(long = "pool-reorg-watch-depth")]]
                        env["BITCOIN_RS_POOL_REORG_WATCH_DEPTH", str::parse]
                        toml native("pool_reorg_watch_depth")
                    }
                    min_payout_sat as pool_min_payout_sat: Option<u64> {
                        cli[#[arg(long = "pool-min-payout-sat")]]
                        env["BITCOIN_RS_POOL_MIN_PAYOUT_SAT", str::parse]
                        toml native("pool_min_payout_sat")
                    }
                    max_payout_outputs as pool_max_payout_outputs: Option<u32> {
                        cli[#[arg(long = "pool-max-payout-outputs")]]
                        env["BITCOIN_RS_POOL_MAX_PAYOUT_OUTPUTS", str::parse]
                        toml native("pool_max_payout_outputs")
                    }
                }
            }
        }
    };
}

option_rows!(emit_user_config);

#[cfg(test)]
mod tests {
    use super::*;

    // POL-01
    #[test]
    fn relay_fee_requires_exact_nonnegative_btc_per_kvb() -> Result<(), OptionParseError> {
        for (text, sats) in [
            ("0", 0),
            ("0.00000001", 1),
            ("1.23000001", 123_000_001),
            ("21000000", 2_100_000_000_000_000),
        ] {
            assert_eq!(text.parse::<RelayFee>()?.sat_per_kvb(), sats);
        }
        for text in [
            "",
            "-1",
            "1e-8",
            "0.000000001",
            "0.000000010",
            "21000000.00000001",
            "184467440737.09551616",
        ] {
            assert!(text.parse::<RelayFee>().is_err(), "{text:?}");
        }
        Ok(())
    }

    #[test]
    fn parse_network_maps_an_unknown_name_to_the_network_variant() {
        let error = parse_network("bogus");
        assert!(
            matches!(&error, Err(OptionParseError::Network { value }) if value.as_str() == "bogus"),
            "--network is the only flag that names an unknown network, got {error:?}"
        );
        assert!(parse_network("regtest").is_ok());
    }

    #[test]
    fn parse_script_index_names_the_flag_it_rejected() {
        let error = parse_script_index("bogus");
        assert!(
            matches!(
                &error,
                Err(OptionParseError::InvalidValue {
                    flag,
                    value,
                    expected,
                }) if *flag == "scriptindex"
                    && value.as_str() == "bogus"
                    && *expected == "`utxo`, `full`, or a boolean"
            ),
            "the scriptindex grammar owns its rejected flag and its accepted values, got {error:?}"
        );
        assert!(parse_script_index("utxo").is_ok());
    }

    #[test]
    fn parse_connect_endpoint_separates_a_missing_port_from_an_empty_host_and_a_bad_port() {
        let missing = parse_connect_endpoint("peer");
        assert!(
            matches!(&missing, Err(OptionParseError::ConnectPortMissing { .. })),
            "a --connect value without a port is its own fault class, got {missing:?}"
        );
        let empty = parse_connect_endpoint(":8333");
        assert!(
            matches!(&empty, Err(OptionParseError::ConnectHostEmpty { .. })),
            "a --connect value with an empty host is its own fault class, got {empty:?}"
        );
        let port = parse_connect_endpoint("peer:99999");
        assert!(
            matches!(&port, Err(OptionParseError::ConnectPortInvalid { .. })),
            "a --connect value whose port exceeds u16 is its own fault class, got {port:?}"
        );
        assert!(
            matches!(
                &parse_connect_endpoint("peer:8333"),
                Ok(value) if value.as_str() == "peer:8333"
            ),
            "the accepted --connect grammar is host:port, returned unchanged"
        );
    }

    #[test]
    fn parse_p2p_magic_accepts_only_exactly_four_hex_bytes() {
        let short = parse_p2p_magic("zz");
        assert!(
            matches!(&short, Err(OptionParseError::P2pMagic)),
            "a short or non-hex --p2p-magic is its own fault class, got {short:?}"
        );
        assert!(
            matches!(&parse_p2p_magic(" eca5d404 "), Ok([0xec, 0xa5, 0xd4, 0x04])),
            "eight hexadecimal characters, optionally padded, are the only accepted --p2p-magic"
        );
    }

    // ARCH-03
    #[test]
    fn parse_storage_backend_accepts_the_three_engines_and_rejects_retired_names() {
        for (name, expected) in [
            ("rocksdb", StorageBackend::RocksDb),
            ("surrealkv", StorageBackend::SurrealKv),
            ("mdbx", StorageBackend::Mdbx),
        ] {
            assert!(
                matches!(parse_storage_backend(name), Ok(backend) if backend == expected),
                "{name} is a config-keys.md storage_backend value and must parse to {expected:?}"
            );
        }
        for retired in ["fjall", "redb"] {
            let error = parse_storage_backend(retired);
            assert!(
                matches!(
                    &error,
                    Err(OptionParseError::StorageBackend { value }) if value == retired
                ),
                "{retired} names a retired engine and is not an accepted storage_backend value, got {error:?}"
            );
        }
    }
}
