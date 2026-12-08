use std::env;
use std::process::Command;

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|error| panic!("Cargo did not set {name}: {error}"))
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_IBD_BENCH").is_none() {
        return;
    }
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = required_env("RUSTC");
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("read build rustc version: {error}"));
    assert!(
        version.status.success(),
        "build rustc did not report its version"
    );
    println!(
        "cargo:rustc-env=IBD_RUSTC_VERSION={}",
        String::from_utf8_lossy(&version.stdout).trim()
    );
    println!(
        "cargo:rustc-env=IBD_BUILD_PROFILE={}",
        required_env("PROFILE")
    );
    println!(
        "cargo:rustc-env=IBD_BUILD_OPT_LEVEL={}",
        required_env("OPT_LEVEL")
    );
    let mut features: Vec<_> = env::vars_os()
        .filter_map(|(key, _)| {
            key.to_str()?
                .strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort_unstable();
    println!("cargo:rustc-env=IBD_BUILD_FEATURES={}", features.join(","));
}
