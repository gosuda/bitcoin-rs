use std::env;
use std::path::Path;
use std::process::Command;

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("Cargo did not set {name}"))
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("--git-dir=.git")
        .arg("--work-tree=.")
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

fn watch(path: &Path) -> Option<()> {
    let path = path.to_str()?;
    if path.contains(['\r', '\n']) {
        return None;
    }
    println!("cargo:rerun-if-changed={path}");
    Some(())
}

fn source_revision() -> Option<(String, String, &'static str)> {
    let manifest = required_env("CARGO_MANIFEST_DIR");
    let manifest = Path::new(&manifest);
    if !manifest.ends_with("crates/node") {
        return None;
    }
    let root = manifest.parent()?.parent()?;
    let git = root.join(".git");
    if !git.is_dir() {
        watch(&git)?;
        if !git.is_file() {
            return None;
        }
    }
    let paths = git_output(
        root,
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
    )?;
    if paths.lines().count() != 5 {
        return None;
    }
    for path in paths.lines() {
        let path = Path::new(path);
        if path.exists() {
            watch(path)?;
        }
    }
    let tracked = git_output(
        root,
        &[
            "ls-files",
            "-z",
            "--with-tree=HEAD",
            "--error-unmatch",
            "--",
            ".",
            "Cargo.toml",
            "crates/node/Cargo.toml",
        ],
    )?;
    for path in tracked.split_terminator('\0') {
        watch(&root.join(path))?;
    }

    let status = git_output(
        root,
        &[
            "status",
            "--porcelain=v2",
            "--branch",
            "--no-ahead-behind",
            "--untracked-files=no",
        ],
    )?;
    let mut lines = status.lines();
    let commit = lines.next()?.strip_prefix("# branch.oid ")?;
    if !matches!(commit.len(), 40 | 64)
        || !commit
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let branch = match lines.next()?.strip_prefix("# branch.head ")? {
        "(detached)" => "HEAD",
        "" | "(unknown)" => return None,
        name => name,
    };
    let dirty = if lines.any(|line| !line.starts_with("# ")) {
        "true"
    } else {
        "false"
    };
    Some((commit.into(), branch.into(), dirty))
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_IBD_BENCH").is_none() {
        return;
    }
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = required_env("RUSTC");
    if Path::new(&rustc).is_file() {
        watch(Path::new(&rustc)).unwrap_or_else(|| panic!("invalid build rustc path"));
    }
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .unwrap_or_else(|_| panic!("cannot run build rustc"));
    let version = std::str::from_utf8(&version.stdout)
        .ok()
        .map(str::trim)
        .filter(|s| version.status.success() && !s.is_empty() && !s.contains(['\r', '\n']))
        .unwrap_or_else(|| panic!("build rustc did not report its version"));
    println!("cargo:rustc-env=IBD_RUSTC_VERSION={version}");
    println!(
        "cargo:rustc-env=IBD_BUILD_PROFILE={}",
        required_env("PROFILE")
    );
    println!(
        "cargo:rustc-env=IBD_BUILD_OPT_LEVEL={}",
        required_env("OPT_LEVEL")
    );
    let (commit, branch, dirty) = source_revision().unwrap_or_default();
    println!("cargo:rustc-env=IBD_BUILD_SOURCE_COMMIT={commit}");
    println!("cargo:rustc-env=IBD_BUILD_SOURCE_BRANCH={branch}");
    println!("cargo:rustc-env=IBD_BUILD_SOURCE_DIRTY={dirty}");
}
