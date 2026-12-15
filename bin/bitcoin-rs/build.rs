use std::env;
use std::path::Path;
use std::process::Command;

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|error| panic!("Cargo did not set {name}: {error}"))
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn source_revision() -> Option<(String, bool)> {
    let manifest = required_env("CARGO_MANIFEST_DIR");
    let root = Path::new(&manifest).join("../..");
    let git = root.join(".git");
    if !git.exists() {
        return None;
    }
    if git.is_file() {
        println!("cargo:rerun-if-changed={}", git.display());
    }
    if let Some(paths) = git_output(
        &root,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "HEAD",
            "--git-path",
            "index",
            "--git-path",
            "refs",
            "--git-path",
            "packed-refs",
            "--git-path",
            "reftable",
        ],
    ) {
        for path in paths.lines() {
            let path = Path::new(path);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
    let tracked = git_output(&root, &["ls-files", "-z"])?;
    for path in tracked.split_terminator('\0') {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    let commit = git_output(&root, &["rev-parse", "--verify", "HEAD"])?;
    let status = git_output(&root, &["status", "--porcelain", "--untracked-files=no"])?;
    Some((commit, !status.is_empty()))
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
    let revision = source_revision();
    let (commit, dirty) = match revision.as_ref() {
        Some((commit, true)) => (commit.trim(), "true"),
        Some((commit, false)) => (commit.trim(), "false"),
        None => ("", ""),
    };
    println!("cargo:rustc-env=IBD_BUILD_SOURCE_COMMIT={commit}");
    println!("cargo:rustc-env=IBD_BUILD_SOURCE_DIRTY={dirty}");
}
