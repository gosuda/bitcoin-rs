use std::collections::HashSet;

use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

type Key = [u8; 32];

const LOCAL_ENTRIES: usize = 64;
const SHARED_BYTES: usize = 32 * 1024 * 1024;
const BUCKET_COUNT: usize = SHARED_BYTES / size_of::<Mutex<Bucket>>();
const WAYS: usize = 4;

static SHARED_BUCKETS: [Mutex<Bucket>; BUCKET_COUNT] =
    [const { Mutex::new(Bucket::EMPTY) }; BUCKET_COUNT];

struct Bucket {
    keys: [Key; WAYS],
    len: usize,
    next: usize,
}

impl Bucket {
    const EMPTY: Self = Self {
        keys: [[0; 32]; WAYS],
        len: 0,
        next: 0,
    };

    fn contains(&self, key: &Key) -> bool {
        self.keys[..self.len].contains(key)
    }

    fn insert(&mut self, key: Key) {
        if !self.contains(&key) {
            self.keys[self.next] = key;
            self.next = (self.next + 1) % WAYS;
            self.len = (self.len + 1).min(WAYS);
        }
    }
}

fn shared_bucket(key: &Key) -> &'static Mutex<Bucket> {
    let mut prefix = [0; size_of::<usize>()];
    prefix.copy_from_slice(&key[..size_of::<usize>()]);
    &SHARED_BUCKETS[usize::from_ne_bytes(prefix) % BUCKET_COUNT]
}

const DOMAIN: &[u8] = b"btcrs-sigcache-v1\x00";
const TAG_ECDSA: &[u8] = b"ecdsa-v1\x00";
const TAG_SCHNORR: &[u8] = b"schnorr-v1\x00";

#[derive(Debug)]
enum Storage {
    Local(Mutex<HashSet<Key>>),
    Shared,
}

#[derive(Debug)]
pub struct SignatureCache(Storage);

impl SignatureCache {
    #[must_use]
    pub fn new() -> Self {
        Self(Storage::Local(Mutex::default()))
    }

    #[must_use]
    pub fn shared() -> &'static Self {
        static SHARED: SignatureCache = SignatureCache(Storage::Shared);
        &SHARED
    }

    fn contains(&self, key: &Key) -> bool {
        match &self.0 {
            Storage::Local(keys) => keys.lock().contains(key),
            Storage::Shared => {
                #[cfg(test)]
                tests::SHARED_LOOKUPS.set(tests::SHARED_LOOKUPS.get() + 1);
                shared_bucket(key).lock().contains(key)
            }
        }
    }

    fn insert(&self, key: Key) {
        match &self.0 {
            Storage::Local(keys) => {
                let mut keys = keys.lock();
                if keys.len() < LOCAL_ENTRIES {
                    keys.insert(key);
                }
            }
            Storage::Shared => shared_bucket(&key).lock().insert(key),
        }
    }

    pub(super) fn verify(
        cache: Option<&Self>,
        key: impl FnOnce() -> Key,
        verify: impl FnOnce() -> bool,
    ) -> bool {
        let Some(cache) = cache else {
            return verify();
        };
        let key = key();
        if cache.contains(&key) {
            return true;
        }
        if !verify() {
            return false;
        }
        cache.insert(key);
        true
    }

    pub(super) fn ecdsa_key(message: &[u8; 32], sig: &[u8], pubkey: &[u8]) -> Key {
        cache_key(TAG_ECDSA, message, sig, pubkey)
    }

    pub(super) fn schnorr_key(message: &[u8; 32], sig: &[u8], pubkey: &[u8]) -> Key {
        cache_key(TAG_SCHNORR, message, sig, pubkey)
    }
}

impl Default for SignatureCache {
    fn default() -> Self {
        Self::new()
    }
}

fn cache_key(tag: &[u8], message: &[u8; 32], sig: &[u8], pubkey: &[u8]) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(tag);
    hasher.update(message);
    hasher.update(u64::try_from(sig.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(sig);
    hasher.update(
        u64::try_from(pubkey.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(pubkey);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::SignatureCache;

    thread_local! {
        pub(super) static SHARED_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn message(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    // SCR-06
    #[test]
    fn distinct_fields_miss() {
        let cache = SignatureCache::new();
        let key = SignatureCache::ecdsa_key(&message(1), &[0x30, 0x44], &[0x02, 0x03]);
        cache.insert(key);
        assert!(!cache.contains(&SignatureCache::ecdsa_key(
            &message(2),
            &[0x30, 0x44],
            &[0x02, 0x03]
        )));
        assert!(!cache.contains(&SignatureCache::ecdsa_key(
            &message(1),
            &[0x30, 0x45],
            &[0x02, 0x03]
        )));
        assert!(!cache.contains(&SignatureCache::ecdsa_key(
            &message(1),
            &[0x30, 0x44],
            &[0x02, 0x04]
        )));
    }

    #[test]
    fn algorithm_tags_do_not_alias() {
        let msg = message(7);
        let ecdsa = SignatureCache::ecdsa_key(&msg, &[0x01, 0x02], &[0x03]);
        let schnorr = SignatureCache::schnorr_key(&msg, &[0x01, 0x02], &[0x03]);
        assert_ne!(ecdsa, schnorr);
        let cache = SignatureCache::new();
        cache.insert(ecdsa);
        assert!(!cache.contains(&schnorr));
    }

    #[test]
    fn length_prefixes_prevent_split_aliasing() {
        let msg = message(9);
        let left = SignatureCache::ecdsa_key(&msg, &[0xAB], &[0xCD, 0xEF]);
        let right = SignatureCache::ecdsa_key(&msg, &[0xAB, 0xCD], &[0xEF]);
        assert_ne!(left, right);
    }

    #[test]
    fn at_capacity_existing_hits_work_and_new_entries_refused() {
        let cache = SignatureCache::new();
        let mut first = [0u8; 32];
        for i in 0u64..64 {
            let mut msg = [0u8; 32];
            msg[..8].copy_from_slice(&i.to_le_bytes());
            let key = SignatureCache::ecdsa_key(&msg, &[0x30], &[0x02]);
            if i == 0 {
                first = key;
            }
            cache.insert(key);
        }
        assert!(cache.contains(&first));
        let extra = SignatureCache::ecdsa_key(&[0xFF; 32], &[0x30], &[0x02]);
        assert!(!cache.contains(&extra));
        cache.insert(extra);
        assert!(!cache.contains(&extra));
        assert!(cache.contains(&first));
    }

    // SCR-06, VAL-02
    #[test]
    fn shared_bucket_eviction_never_accepts_an_empty_or_displaced_key() {
        let mut bucket = super::Bucket::EMPTY;
        let mut key = [0; 32];
        assert!(!bucket.contains(&key));
        for byte in 0..=u8::MAX {
            key[31] = byte;
            assert!(!bucket.contains(&key));
            bucket.insert(key);
            for recent in byte.saturating_sub(3)..=byte {
                key[31] = recent;
                assert!(bucket.contains(&key));
            }
            if let Some(displaced) = byte.checked_sub(4) {
                key[31] = displaced;
                assert!(!bucket.contains(&key));
            }
        }
        assert!(!bucket.contains(&[0; 32]));
        assert!(std::mem::size_of_val(&super::SHARED_BUCKETS) <= 32 * 1024 * 1024);
    }

    // SCR-06, VAL-02
    #[test]
    fn native_block_success_reaches_other_workers_but_not_isolated_caches() {
        use crate::block_view::{BlockFacts, BlockView};
        use crate::kernel::BlockScriptSource;
        use crate::primitives::{Amount, LockTime, SighashCache, Tx, TxIn, TxOut};
        use crate::script::{
            PreparedTransaction, ScriptErrCode, ScriptError, VerifyFlags, opcode, push_data,
        };
        use crate::verify_tx::{
            BlockScriptCache, ScriptStageTimings, prepare_block_script_checks,
            verify_block_input_scripts, verify_block_input_scripts_with_signature_cache,
            verify_prepared_units,
        };
        use secp256k1::{Message, PublicKey, SecretKey, ecdsa};

        const UNDEFINED_HASHTYPE: u8 = 0x41;
        let secret = SecretKey::from_secret_bytes([0x6d; 32])
            .unwrap_or_else(|error| panic!("fixture key: {error}"));
        let pubkey = PublicKey::from_secret_key(&secret).serialize();
        let mut code = push_data(&pubkey);
        code.push(opcode::OP_CHECKSIG);
        let mut tx = Tx {
            version: 2,
            lock_time: LockTime::from_consensus(748_163),
            inputs: vec![TxIn::default()],
            outputs: vec![TxOut::default()],
        };
        let digest = SighashCache::new(&tx)
            .legacy_signature_hash(0, &code, u32::from(UNDEFINED_HASHTYPE))
            .unwrap_or_else(|error| panic!("fixture digest: {error}"));
        let mut sig = ecdsa::sign(Message::from_digest(*digest.as_byte_array()), &secret)
            .serialize_der()
            .to_vec();
        sig.push(UNDEFINED_HASHTYPE);
        tx.inputs[0].script_sig = push_data(&sig).into();
        let prevout = TxOut {
            value: Amount::from_sat(57_631),
            script_pubkey: code.into(),
        };
        let rows = [(tx.inputs[0].previous_output, prevout)];
        let prepare = || {
            PreparedTransaction::new(&tx, &rows)
                .unwrap_or_else(|error| panic!("fixture prevout: {error}"))
        };
        let key = SignatureCache::ecdsa_key(digest.as_byte_array(), &sig, &pubkey);
        let block_view = || {
            let txs = core::slice::from_ref(&tx);
            let mut view = BlockView::from_facts(txs, BlockFacts::from_txids(txs, vec![tx.txid()]));
            view.set_resolved(vec![vec![Some(rows[0].1.clone())]]);
            view
        };
        let benchmark = || {
            verify_block_input_scripts_with_signature_cache(
                &mut block_view(),
                748_164,
                0,
                VerifyFlags::MANDATORY,
                &mut ScriptStageTimings::default(),
                &BlockScriptSource::Native,
                BlockScriptCache::Uncached,
                None,
            )
            .unwrap_or_else(|error| panic!("benchmark spend: {error}"));
        };
        benchmark();
        assert!(!SignatureCache::shared().contains(&key));
        verify_block_input_scripts(
            &mut block_view(),
            748_164,
            0,
            VerifyFlags::MANDATORY,
            &mut ScriptStageTimings::default(),
            &BlockScriptSource::Native,
            BlockScriptCache::Uncached,
        )
        .unwrap_or_else(|error| panic!("native block spend: {error}"));
        assert!(SignatureCache::shared().contains(&key));
        let lookups = SHARED_LOOKUPS.get();
        benchmark();
        assert_eq!(SHARED_LOOKUPS.get(), lookups);
        let unit = prepare_block_script_checks(
            &mut block_view(),
            748_164,
            0,
            VerifyFlags::MANDATORY,
            &BlockScriptSource::Native,
            None,
        )
        .unwrap_or_else(|error| panic!("prepare native block spend: {error}"));
        verify_prepared_units(&[unit])
            .unwrap_or_else(|failure| panic!("native block spend: {}", failure.error));
        assert!(SHARED_LOOKUPS.get() > lookups);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let shared = SignatureCache::shared();
                assert!(shared.contains(&key));
                assert!(!SignatureCache::new().contains(&key));
                assert_eq!(
                    prepare().verify_input(0, VerifyFlags::STANDARD, Some(shared)),
                    Err(ScriptError::Invalid {
                        code: ScriptErrCode::SigHashtype,
                    })
                );
            });
        });
    }
}
