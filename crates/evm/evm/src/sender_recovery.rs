use alloc::{boxed::Box, sync::Arc, vec::Vec};
use alloy_primitives::{Address, B256};
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    sync::atomic::{AtomicBool, Ordering},
};
use reth_primitives_traits::{
    transaction::{recover::recover_signers, signed::RecoveryError},
    SignedTransaction,
};

/// Number of entries retained in the default sender recovery cache: 524,288.
const SENDER_RECOVERY_CACHE_CAPACITY: usize = 1 << 19;

/// Entries per set. Keys that share a set evict each other only once all ways are full.
const WAYS: usize = 4;

/// Attempts to take a contended set lock before treating the access as a miss.
const LOCK_ATTEMPTS: usize = 64;

/// Shared cache of recovered transaction senders.
///
/// This bounded, low-contention cache shares recovered senders across transaction ingress and
/// payload execution. Repeated transactions reuse the recovered sender while still undergoing
/// the validation required by each caller.
///
/// The cache is 4-way set-associative. The default retains up to 524,288 transaction
/// hash-to-sender entries in about 28 MiB. Cloning the cache shares these entries rather than
/// allocating another cache.
///
/// Cached senders are trusted without re-checking the signature, so only senders recovered from
/// the transaction with the keyed hash are ever inserted, and a lookup returns a sender only
/// when the full stored hash equals the requested hash.
///
/// The cache keys on [`TxHashRef::tx_hash`](alloy_consensus::transaction::TxHashRef::tx_hash),
/// which returns a preloaded hash without checking it. Callers must only pass transactions whose
/// hash was computed from their own contents, such as freshly decoded ones.
#[derive(Clone, Debug)]
pub struct SenderRecoveryCache {
    sets: Arc<[CacheSet]>,
}

impl SenderRecoveryCache {
    /// Creates a sender recovery cache that retains at least `capacity` entries.
    ///
    /// The capacity is rounded up to a power-of-two number of 4-entry sets.
    pub fn new(capacity: usize) -> Self {
        let sets = capacity.div_ceil(WAYS).max(1).next_power_of_two();
        Self { sets: (0..sets).map(|_| CacheSet::default()).collect::<Box<[_]>>().into() }
    }

    /// Returns the number of entries the cache can retain.
    pub fn capacity(&self) -> usize {
        self.sets.len() * WAYS
    }

    /// Returns a cached sender for the transaction hash.
    #[inline]
    pub fn get(&self, tx_hash: &B256) -> Option<Address> {
        self.set(tx_hash).with(|entries| {
            entries
                .slots
                .iter()
                .find(|slot| slot.live && slot.hash == *tx_hash)
                .map(|slot| slot.sender)
        })?
    }

    /// Returns the cached sender or recovers and caches it on a miss.
    ///
    /// Failed recoveries are not cached.
    #[inline]
    pub fn recover<T: SignedTransaction>(&self, transaction: &T) -> Result<Address, RecoveryError> {
        self.recover_with(transaction, SignedTransaction::try_recover)
    }

    /// Returns the cached sender or uses the given recovery function on a cache miss.
    ///
    /// The recovery function must validate the transaction's signature. It can also prepare
    /// transaction-specific metadata alongside sender recovery. Failed recoveries are not cached.
    #[inline]
    pub fn recover_with<T: SignedTransaction>(
        &self,
        transaction: &T,
        recover: impl FnOnce(&T) -> Result<Address, RecoveryError>,
    ) -> Result<Address, RecoveryError> {
        let tx_hash = transaction.tx_hash();
        if let Some(sender) = self.get(tx_hash) {
            return Ok(sender)
        }
        let sender = recover(transaction)?;
        self.insert(*tx_hash, sender);
        Ok(sender)
    }

    /// Recovers the senders of the given transactions, in transaction order.
    ///
    /// Cached senders are reused. The remaining transactions are recovered together, in parallel
    /// when the `rayon` feature of `reth-primitives-traits` is enabled, and their senders are
    /// cached. Nothing is cached if any recovery fails.
    pub fn recover_signers<T: SignedTransaction>(
        &self,
        transactions: &[T],
    ) -> Result<Vec<Address>, RecoveryError> {
        let mut senders = Vec::with_capacity(transactions.len());
        let mut misses = Vec::new();
        for (index, transaction) in transactions.iter().enumerate() {
            match self.get(transaction.tx_hash()) {
                Some(sender) => senders.push(sender),
                None => {
                    // Placeholder that is overwritten once the miss has been recovered below.
                    senders.push(Address::ZERO);
                    misses.push(index);
                }
            }
        }

        if misses.is_empty() {
            return Ok(senders)
        }

        let recovered =
            recover_signers(misses.iter().map(|&index| &transactions[index]).collect::<Vec<_>>())?;
        for (index, sender) in misses.into_iter().zip(recovered) {
            self.insert(*transactions[index].tx_hash(), sender);
            senders[index] = sender;
        }

        Ok(senders)
    }

    /// Stores a sender recovered from the transaction with `tx_hash`.
    ///
    /// A contended set skips the insert; the next lookup recovers again.
    fn insert(&self, tx_hash: B256, sender: Address) {
        self.set(&tx_hash).with(|entries| entries.insert(tx_hash, sender));
    }

    #[inline]
    fn set(&self, tx_hash: &B256) -> &CacheSet {
        // Transaction hashes are uniformly distributed, so their low bytes select a set.
        let index = u64::from_le_bytes(tx_hash.0[..8].try_into().expect("8-byte prefix"));
        &self.sets[index as usize & (self.sets.len() - 1)]
    }
}

impl Default for SenderRecoveryCache {
    fn default() -> Self {
        Self::new(SENDER_RECOVERY_CACHE_CAPACITY)
    }
}

/// One set of the cache, guarded by a try-lock.
#[derive(Debug, Default)]
struct CacheSet {
    locked: AtomicBool,
    entries: UnsafeCell<SetEntries>,
}

// SAFETY: `entries` is only accessed through `CacheSet::with`, which holds `locked` exclusively
// for the duration of the access, and the entries are plain data without interior references.
unsafe impl Sync for CacheSet {}

impl CacheSet {
    /// Runs `f` with exclusive access to the set, or returns `None` if the lock stays contended.
    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut SetEntries) -> R) -> Option<R> {
        let mut attempts = 0;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            attempts += 1;
            if attempts == LOCK_ATTEMPTS {
                return None
            }
            spin_loop();
        }
        let _unlock = UnlockOnDrop(&self.locked);
        // SAFETY: the successful compare-exchange above grants exclusive access until `_unlock`
        // drops, and `f` cannot re-enter this set's lock without failing.
        Some(f(unsafe { &mut *self.entries.get() }))
    }
}

/// Releases a set lock when the access ends, including by unwinding.
struct UnlockOnDrop<'a>(&'a AtomicBool);

impl Drop for UnlockOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct SetEntries {
    slots: [Slot; WAYS],
    /// Next way to replace once every way is live.
    next_victim: u8,
}

impl SetEntries {
    fn insert(&mut self, hash: B256, sender: Address) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.live && slot.hash == hash) {
            slot.sender = sender;
            return
        }
        let way = self.slots.iter().position(|slot| !slot.live).unwrap_or_else(|| {
            let way = self.next_victim as usize;
            self.next_victim = ((way + 1) % WAYS) as u8;
            way
        });
        self.slots[way] = Slot { hash, sender, live: true };
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    hash: B256,
    sender: Address,
    live: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{transaction::TxHashRef, TxLegacy};
    use alloy_primitives::{Signature, U256};
    use reth_ethereum_primitives::{Transaction, TransactionSigned};

    #[test]
    fn recover_populates_cache() {
        let transaction = TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy::default()),
            Signature::test_signature(),
        );
        let cache = SenderRecoveryCache::new(4);
        let shared_cache = cache.clone();

        let sender = cache.recover(&transaction).unwrap();

        assert_eq!(shared_cache.get(transaction.tx_hash()), Some(sender));
        assert_eq!(shared_cache.recover(&transaction).unwrap(), sender);
    }

    #[test]
    fn custom_recovery_runs_only_on_cache_miss() {
        let transaction = TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy::default()),
            Signature::test_signature(),
        );
        let cache = SenderRecoveryCache::new(4);
        let mut recovered = None;

        let sender = cache
            .recover_with(&transaction, |tx| {
                let signer = tx.try_recover()?;
                recovered = Some(signer);
                Ok(signer)
            })
            .unwrap();

        assert_eq!(recovered, Some(sender));
        assert_eq!(cache.get(transaction.tx_hash()), Some(sender));
        assert_eq!(
            cache.recover_with(&transaction, |_| panic!("cache hit must skip recovery")).unwrap(),
            sender
        );
    }

    #[test]
    fn failed_custom_recovery_is_retried() {
        let transaction = TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy::default()),
            Signature::new(U256::ZERO, U256::ZERO, false),
        );
        let cache = SenderRecoveryCache::new(4);
        let mut attempts = 0;

        for _ in 0..2 {
            assert!(cache
                .recover_with(&transaction, |tx| {
                    attempts += 1;
                    tx.try_recover()
                })
                .is_err());
            assert_eq!(cache.get(transaction.tx_hash()), None);
        }
        assert_eq!(attempts, 2);
    }

    /// Returns a validly signed transaction whose sender depends on the nonce.
    fn signed_transaction(nonce: u64) -> TransactionSigned {
        TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy { nonce, ..Default::default() }),
            Signature::test_signature(),
        )
    }

    #[test]
    fn recover_signers_reuses_cached_senders_and_caches_misses() {
        let transactions: Vec<_> = (0..4).map(signed_transaction).collect();
        let recovered: Vec<_> =
            transactions.iter().map(|transaction| transaction.try_recover().unwrap()).collect();
        let cache = SenderRecoveryCache::default();

        // Stands in for a sender recovered by another component: it can only be returned if
        // the hit skipped signature recovery.
        let cached_sender = Address::repeat_byte(0xaa);
        cache.insert(*transactions[1].tx_hash(), cached_sender);

        let senders = cache.recover_signers(&transactions).unwrap();

        assert_eq!(senders, [recovered[0], cached_sender, recovered[2], recovered[3]]);
        for (transaction, sender) in transactions.iter().zip(&senders) {
            assert_eq!(cache.get(transaction.tx_hash()), Some(*sender));
        }
        assert!(cache.recover_signers::<TransactionSigned>(&[]).unwrap().is_empty());
    }

    #[test]
    fn recover_signers_rejects_invalid_signature_without_caching() {
        let valid = signed_transaction(0);
        let invalid = TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy::default()),
            Signature::new(U256::ZERO, U256::ZERO, false),
        );
        let cache = SenderRecoveryCache::default();

        assert!(cache.recover_signers(&[valid.clone(), invalid.clone()]).is_err());
        assert_eq!(cache.get(valid.tx_hash()), None);
        assert_eq!(cache.get(invalid.tx_hash()), None);
    }

    #[test]
    fn capacity_rounds_up_to_whole_sets() {
        assert_eq!(SenderRecoveryCache::new(0).capacity(), 4);
        assert_eq!(SenderRecoveryCache::new(4).capacity(), 4);
        assert_eq!(SenderRecoveryCache::new(5).capacity(), 8);
        assert_eq!(SenderRecoveryCache::default().capacity(), 1 << 19);
    }

    #[test]
    fn lookups_require_the_full_hash() {
        let cache = SenderRecoveryCache::new(4);
        let hash = B256::repeat_byte(0x11);
        cache.insert(hash, Address::repeat_byte(0xaa));

        // Same set and same leading bytes, different hash.
        let mut alias = hash;
        alias.0[31] ^= 1;
        assert_eq!(cache.get(&hash), Some(Address::repeat_byte(0xaa)));
        assert_eq!(cache.get(&alias), None);
    }

    #[test]
    fn full_sets_replace_ways_in_turn() {
        let cache = SenderRecoveryCache::new(4);
        let hashes: Vec<_> = (0..6u8).map(B256::with_last_byte).collect();
        for &hash in &hashes {
            cache.insert(hash, Address::with_last_byte(hash.0[31]));
        }
        let retained: Vec<_> = hashes.iter().map(|hash| cache.get(hash).is_some()).collect();
        assert_eq!(retained, [false, false, true, true, true, true]);
    }

    #[test]
    fn retains_over_99_percent_of_64k_active_senders() {
        let cache = SenderRecoveryCache::default();
        let hashes: Vec<_> =
            (0..65_536u64).map(|index| alloy_primitives::keccak256(index.to_be_bytes())).collect();
        for hash in &hashes {
            cache.insert(*hash, Address::from_slice(&hash[..20]));
        }
        let hits = hashes
            .iter()
            .filter(|hash| cache.get(hash) == Some(Address::from_slice(&hash[..20])))
            .count();
        assert!(hits * 1_000 > hashes.len() * 999, "hit rate {hits}/{}", hashes.len());
    }

    #[test]
    fn panic_while_holding_a_set_releases_its_lock() {
        let cache = SenderRecoveryCache::new(4);
        let hash = B256::repeat_byte(0x11);
        let sender = Address::repeat_byte(0xaa);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cache.set(&hash).with(|_| panic!("access failed"));
        }));
        assert!(panicked.is_err());

        cache.insert(hash, sender);
        assert_eq!(cache.get(&hash), Some(sender));
    }

    #[test]
    fn concurrent_access_never_returns_another_sender() {
        let cache = SenderRecoveryCache::new(64);
        std::thread::scope(|scope| {
            for thread in 0..4u64 {
                let cache = cache.clone();
                scope.spawn(move || {
                    for index in 0..20_000u64 {
                        let hash =
                            alloy_primitives::keccak256((index % 512 + thread).to_be_bytes());
                        let sender = Address::from_slice(&hash[..20]);
                        cache.insert(hash, sender);
                        if let Some(cached) = cache.get(&hash) {
                            assert_eq!(cached, sender);
                        }
                    }
                });
            }
        });
    }
}
