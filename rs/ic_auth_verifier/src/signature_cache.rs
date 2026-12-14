//! Bounded in-process caches of verified signatures and subnet delegations.
//!
//! Canister signatures and delegated sessions present the same delegations and
//! subnet certificates on request after request. Caching verified outcomes
//! keeps expensive BLS pairings, CBOR parsing, HashTree hashing, and repeated
//! delegation checks off the hot path.
//!
//! - Uses [`RwLock`] so concurrent readers do not block each other on native
//!   multi-core servers while remaining zero-overhead on `wasm32`.
//! - Uses a two-generation cache (`current` + `previous`) with promotion on
//!   hit, keeping hot entries alive without an LRU crate or write locks on the
//!   common read path.
//! - Keeps subnet delegation certificates in a dedicated cache so high-churn
//!   user sessions can never evict the small set of IC subnet keys.
//!
//! Entries are keyed by a length-prefixed SHA-256 digest of all verification
//! inputs. The module is private on purpose: a hit skips cryptographic
//! verification, so only this crate may insert verified records.

use candid::Principal;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, RwLock},
};

/// A digest of the inputs of a successful verification.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SignatureCacheEntry([u8; 32]);

/// Verified subnet delegation payload cached independently from user sessions.
#[derive(Clone, Debug)]
pub struct VerifiedSubnet {
    pub public_key_der: [u8; 133],
    pub ranges: Arc<[(Principal, Principal)]>,
}

/// Two-generation bounded cache backed by a read-write lock.
///
/// Holds at most `2 * generation_capacity` entries across `current` and
/// `previous`. Reads in `current` take only a shared read lock. Reads hitting
/// `previous` best-effort promote the entry into `current` so hot keys survive
/// generation rotation.
pub struct BoundedCache<V> {
    inner: RwLock<Generations<V>>,
    generation_capacity: usize,
}

struct Generations<V> {
    current: HashMap<SignatureCacheEntry, V>,
    previous: HashMap<SignatureCacheEntry, V>,
}

impl<V> Generations<V> {
    fn insert_or_rotate(&mut self, entry: SignatureCacheEntry, value: V, capacity: usize) {
        if self.current.contains_key(&entry) {
            return;
        }
        if self.current.len() >= capacity {
            self.previous.clear();
            std::mem::swap(&mut self.current, &mut self.previous);
        }
        self.current.insert(entry, value);
    }
}

/// Process-wide cache of verified signatures (BLS, canister signatures storing
/// `cert_time_ns`, and non-canister delegation links).
pub type SignatureCache = BoundedCache<u128>;

/// Process-wide cache of verified subnet delegation certificates.
pub type SubnetDelegationCache = BoundedCache<VerifiedSubnet>;

#[cfg(target_arch = "wasm32")]
const SIG_GENERATION_CAPACITY: usize = 256;
#[cfg(not(target_arch = "wasm32"))]
const SIG_GENERATION_CAPACITY: usize = 2048;

const SUBNET_GENERATION_CAPACITY: usize = 64;

static GLOBAL_SIGS: LazyLock<SignatureCache> =
    LazyLock::new(|| BoundedCache::with_capacity(SIG_GENERATION_CAPACITY));

static GLOBAL_SUBNETS: LazyLock<SubnetDelegationCache> =
    LazyLock::new(|| BoundedCache::with_capacity(SUBNET_GENERATION_CAPACITY));

impl<V> BoundedCache<V> {
    /// Creates a two-generation cache where each generation holds up to
    /// `generation_capacity` entries (at least one).
    pub fn with_capacity(generation_capacity: usize) -> Self {
        let generation_capacity = generation_capacity.max(1);
        Self {
            generation_capacity,
            inner: RwLock::new(Generations {
                current: HashMap::with_capacity(generation_capacity),
                previous: HashMap::new(),
            }),
        }
    }

    /// Hashes the verification inputs into a collision-resistant cache key.
    pub fn entry(fields: &[&[u8]]) -> SignatureCacheEntry {
        let mut hasher = Sha256::new();
        // Length-prefix each field so different field splits or counts cannot collide.
        for field in fields {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        SignatureCacheEntry(hasher.finalize().into())
    }

    /// Inserts a verified entry into the current generation, rotating
    /// `current -> previous` when full.
    ///
    /// # Warning
    /// Only insert entries whose verification has actually succeeded.
    pub fn insert(&self, entry: SignatureCacheEntry, value: V) {
        self.write()
            .insert_or_rotate(entry, value, self.generation_capacity);
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Generations<V>> {
        self.inner.read().unwrap_or_else(|err| err.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Generations<V>> {
        self.inner.write().unwrap_or_else(|err| err.into_inner())
    }
}

impl<V: Clone> BoundedCache<V> {
    /// Looks up a cached value, taking only a shared read lock on the common
    /// current-generation hit path.
    pub fn get(&self, entry: &SignatureCacheEntry) -> Option<V> {
        let promoted = {
            let inner = self.read();
            if let Some(value) = inner.current.get(entry) {
                return Some(value.clone());
            }
            inner.previous.get(entry)?.clone()
        };

        // Best-effort promotion so hot keys survive the next rotation without
        // blocking readers if a writer holds the lock.
        if let Ok(mut inner) = self.inner.try_write() {
            inner.insert_or_rotate(*entry, promoted.clone(), self.generation_capacity);
        }
        Some(promoted)
    }

    pub fn contains(&self, entry: &SignatureCacheEntry) -> bool {
        self.get(entry).is_some()
    }
}

impl SignatureCache {
    pub fn global() -> &'static Self {
        &GLOBAL_SIGS
    }
}

impl SubnetDelegationCache {
    pub fn global() -> &'static Self {
        &GLOBAL_SUBNETS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(public_key: &[u8], signature: &[u8], msg: &[u8]) -> SignatureCacheEntry {
        SignatureCache::entry(&[public_key, signature, msg])
    }

    #[test]
    fn a_hit_requires_all_three_inputs_to_match() {
        let cache = BoundedCache::with_capacity(16);
        let entry = key(b"pk", b"sig", b"msg");
        assert_eq!(cache.get(&entry), None);

        cache.insert(entry, 42u128);
        assert_eq!(cache.get(&entry), Some(42));
        assert!(cache.contains(&entry));

        for other in [
            key(b"pk2", b"sig", b"msg"),
            key(b"pk", b"sig2", b"msg"),
            key(b"pk", b"sig", b"msg2"),
        ] {
            assert_eq!(cache.get(&other), None);
        }
    }

    #[test]
    fn field_lengths_are_bound_into_the_key() {
        assert_ne!(key(b"ab", b"c", b"d"), key(b"a", b"bc", b"d"));
        assert_ne!(
            SignatureCache::entry(&[b"ab"]),
            SignatureCache::entry(&[b"a", b"b"])
        );
        assert_ne!(SignatureCache::entry(&[]), SignatureCache::entry(&[b""]));
    }

    #[test]
    fn hot_entries_survive_rotation_while_cold_entries_evict() {
        let cache = BoundedCache::with_capacity(4);
        let hot = key(b"pk", b"sig", b"hot");
        let cold = key(b"pk", b"sig", b"cold");
        cache.insert(hot, 1u128);
        cache.insert(cold, 2u128);
        for i in 0u32..4 {
            cache.insert(key(b"pk", b"sig", &i.to_be_bytes()), u128::from(i));
        }
        // `hot` and `cold` rotated into `previous`; touching `hot` promotes it.
        assert_eq!(cache.get(&hot), Some(1));
        for i in 10u32..14 {
            cache.insert(key(b"pk", b"sig", &i.to_be_bytes()), u128::from(i));
        }
        assert_eq!(cache.get(&hot), Some(1));
        assert_eq!(cache.get(&cold), None);
    }

    #[test]
    fn cache_size_remains_bounded_across_rotations() {
        for capacity in [0, 1, 8] {
            let cache = BoundedCache::with_capacity(capacity);
            let limit = capacity.max(1);
            for i in 0..limit * 5 {
                cache.insert(key(b"pk", b"sig", &i.to_be_bytes()), i as u128);
            }
            let inner = cache.read();
            assert!(inner.current.len() <= limit);
            assert!(inner.previous.len() <= limit);
        }
    }

    #[test]
    fn reinserting_same_entry_does_not_rotate_early() {
        let cache = BoundedCache::with_capacity(2);
        let a = key(b"pk", b"sig", b"a");
        let b = key(b"pk", b"sig", b"b");
        cache.insert(a, 1u128);
        cache.insert(a, 1u128);
        cache.insert(b, 2u128);
        let inner = cache.read();
        assert_eq!(inner.current.len(), 2);
        assert!(inner.previous.is_empty());
    }
}
