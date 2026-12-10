use std::net::SocketAddr;
use std::path::PathBuf;

use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_node::{NodeConfig, metrics::EvidenceIdentity};

fn normalize_loopback_port(address: &mut SocketAddr) {
    if address.ip().is_loopback() {
        address.set_port(0);
    }
}

pub(crate) fn print(mut config: NodeConfig, offline: bool) -> std::io::Result<()> {
    config.data_dir = PathBuf::from("<data-dir>");
    if !offline {
        normalize_loopback_port(&mut config.rpc.bind);
        if let Some(address) = &mut config.observability.metrics_bind {
            normalize_loopback_port(address);
        }
        for address in &mut config.p2p.listen {
            normalize_loopback_port(address);
        }
        for peer in &mut config.p2p.connect {
            if let Ok(mut address) = peer.parse::<SocketAddr>() {
                normalize_loopback_port(&mut address);
                *peer = address.to_string();
            }
        }
    }
    let identity = EvidenceIdentity::of_process(&config)?;
    let features = format!(
        "binary:{};node:{}",
        env!("IBD_BUILD_FEATURES"),
        EvidenceIdentity::node_features().join(",")
    );
    let source_commit = env!("IBD_BUILD_SOURCE_COMMIT");
    println!(
        "{}",
        sonic_rs::json!({
            "identity": identity,
            "revision": {
                "source": "binary-build",
                "commit": (!source_commit.is_empty()).then_some(source_commit),
                "dirty": env!("IBD_BUILD_SOURCE_DIRTY").parse::<bool>().ok(),
            },
            "minimum_chain_work": hex_encode(&config.network.minimum_chain_work()),
            "toolchain": {
                "rustc_version": env!("IBD_RUSTC_VERSION"),
                "profile": env!("IBD_BUILD_PROFILE"),
                "opt_level": env!("IBD_BUILD_OPT_LEVEL"),
                "features": features,
                "allocator": "mimalloc",
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            },
        })
    );
    Ok(())
}
