use std::path::{Path, PathBuf};

use hashbrown::HashMap;

#[derive(Debug)]
enum NamespaceEntry {
    Active(u64),
    Poisoned(u64),
}

pub(super) struct NamespaceRegistry {
    entries: parking_lot::Mutex<HashMap<PathBuf, NamespaceEntry>>,
}

impl NamespaceRegistry {
    pub(super) fn new() -> Self {
        Self {
            entries: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn validate_child(root: &Path, child: &str) -> Result<PathBuf, String> {
        let path = Path::new(child);
        let mut components = path.components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
            || path.file_name() != Some(std::ffi::OsStr::new(child))
            || child.ends_with('.')
            || child.ends_with(' ')
        {
            return Err(format!(
                "namespace child {child:?} is not one directory name"
            ));
        }
        Ok(root.join(child))
    }

    pub(super) fn claim(&self, key: PathBuf, owner: u64) -> bool {
        let mut entries = self.entries.lock();
        match entries.get(&key) {
            None => {
                entries.insert(key, NamespaceEntry::Active(owner));
                true
            }
            Some(NamespaceEntry::Active(_) | NamespaceEntry::Poisoned(_)) => false,
        }
    }

    pub(super) fn release(&self, key: &Path, owner: u64) {
        let mut entries = self.entries.lock();
        if entries.get(key).is_some_and(|entry| {
            matches!(
                entry,
                NamespaceEntry::Active(current) | NamespaceEntry::Poisoned(current)
                    if *current == owner
            )
        }) {
            entries.remove(key);
        }
    }

    pub(super) fn poison(&self, key: &Path, owner: u64) {
        let mut entries = self.entries.lock();
        if let Some(NamespaceEntry::Active(current)) = entries.get(key) {
            if *current == owner {
                entries.insert(key.to_path_buf(), NamespaceEntry::Poisoned(owner));
            }
        }
    }

    pub(super) fn is_poisoned(&self, key: &Path) -> bool {
        matches!(
            self.entries.lock().get(key),
            Some(NamespaceEntry::Poisoned(_))
        )
    }
}

pub(super) static NAMESPACE_REGISTRY: std::sync::LazyLock<NamespaceRegistry> =
    std::sync::LazyLock::new(NamespaceRegistry::new);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_registry_claims_and_releases() {
        let registry = NamespaceRegistry::new();
        let key = PathBuf::from("/tmp/test-namespace-claim");

        assert!(registry.claim(key.clone(), 1));
        assert!(!registry.claim(key.clone(), 2));
        registry.release(&key, 2);
        assert!(matches!(
            registry.entries.lock().get(&key),
            Some(NamespaceEntry::Active(1))
        ));
        registry.release(&key, 1);
        assert!(registry.entries.lock().get(&key).is_none());
    }

    #[test]
    fn namespace_registry_poisons_on_abandon() {
        let registry = NamespaceRegistry::new();
        let key = PathBuf::from("/tmp/test-namespace-poison");

        assert!(registry.claim(key.clone(), 1));
        registry.poison(&key, 1);
        assert!(registry.is_poisoned(&key));
        assert!(!registry.claim(key, 2));
    }

    #[test]
    fn namespace_registry_poison_only_for_matching_owner() {
        let registry = NamespaceRegistry::new();
        let key = PathBuf::from("/tmp/test-namespace-poison-owner");

        assert!(registry.claim(key.clone(), 1));
        registry.poison(&key, 2);
        assert!(!registry.is_poisoned(&key));
        assert!(matches!(
            registry.entries.lock().get(&key),
            Some(NamespaceEntry::Active(1))
        ));
    }

    // EMB-01
    #[test]
    fn namespace_registry_reclaims_poison_only_after_proven_owner_exit() {
        let registry = NamespaceRegistry::new();
        let key = PathBuf::from("/tmp/test-namespace-reclaim");

        assert!(registry.claim(key.clone(), 1));
        registry.poison(&key, 1);
        assert!(registry.is_poisoned(&key));
        assert!(!registry.claim(key.clone(), 2));
        registry.release(&key, 2);
        assert!(registry.is_poisoned(&key));
        registry.release(&key, 1);
        assert!(!registry.is_poisoned(&key));
        assert!(registry.claim(key.clone(), 2));
        registry.release(&key, 2);
        assert!(registry.claim(key.clone(), 3));
        registry.release(&key, 3);
        assert!(registry.entries.lock().get(&key).is_none());
    }

    // EMB-01
    #[test]
    fn namespace_registry_release_clears_matching_owner_in_active_or_poisoned_state() {
        let registry = NamespaceRegistry::new();
        let key = PathBuf::from("/tmp/test-namespace-release-either-state");

        assert!(registry.claim(key.clone(), 1));
        registry.release(&key, 2);
        assert!(!registry.claim(key.clone(), 2));
        registry.release(&key, 1);
        assert!(registry.claim(key.clone(), 2));

        registry.poison(&key, 2);
        assert!(registry.is_poisoned(&key));
        registry.release(&key, 1);
        assert!(registry.is_poisoned(&key));
        registry.release(&key, 2);
        assert!(!registry.is_poisoned(&key));
        assert!(registry.claim(key, 3));
    }

    #[test]
    fn namespace_registry_validates_child() {
        let root = Path::new("/tmp");
        assert!(NamespaceRegistry::validate_child(root, "txindex").is_ok());
        assert!(NamespaceRegistry::validate_child(root, "").is_err());
        assert!(NamespaceRegistry::validate_child(root, ".").is_err());
        assert!(NamespaceRegistry::validate_child(root, "..").is_err());
        assert!(NamespaceRegistry::validate_child(root, "foo.").is_err());
        assert!(NamespaceRegistry::validate_child(root, "foo ").is_err());
        #[cfg(unix)]
        {
            assert!(NamespaceRegistry::validate_child(root, "foo/bar").is_err());
            assert!(NamespaceRegistry::validate_child(root, "/absolute").is_err());
        }
    }
}
