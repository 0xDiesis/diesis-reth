use alloy_primitives::{keccak256, Address, B256};
use core::borrow::Borrow;

#[cfg(feature = "std")]
use core::cell::Cell;

#[cfg(feature = "std")]
use std::{boxed::Box, thread_local, vec};

/// Trait for hashing keys in state.
pub trait KeyHasher: Default + Clone + Send + Sync + 'static {
    /// Hashes the given bytes into a 256-bit hash.
    fn hash_key<T: AsRef<[u8]>>(bytes: T) -> B256;

    /// Hashes a plain account key.
    fn hash_address(address: Address) -> B256 {
        Self::hash_key(address)
    }
}

/// A key hasher that uses the Keccak-256 hash function.
#[derive(Clone, Debug, Default)]
pub struct KeccakKeyHasher;

impl KeyHasher for KeccakKeyHasher {
    #[inline]
    fn hash_key<T: AsRef<[u8]>>(bytes: T) -> B256 {
        keccak256(bytes)
    }

    #[inline]
    fn hash_address(address: Address) -> B256 {
        hash_address(address)
    }
}

/// Hashes a plain account key using the current thread's Keccak cache on `std` builds.
#[inline]
pub fn hash_address(address: impl Borrow<Address>) -> B256 {
    let address = address.borrow();
    #[cfg(feature = "std")]
    return ADDRESS_HASHES.with(|cache| cache.hash(address.into_array()));
    #[cfg(not(feature = "std"))]
    keccak256(address)
}

/// Hashes a plain storage key using the current thread's Keccak cache on `std` builds.
#[inline]
pub fn hash_storage_key(slot: impl Borrow<B256>) -> B256 {
    let slot = slot.borrow();
    #[cfg(feature = "std")]
    return STORAGE_KEY_HASHES.with(|cache| cache.hash(slot.0));
    #[cfg(not(feature = "std"))]
    keccak256(slot)
}

/// Cumulative key-hash cache counters for the calling thread.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyHashCacheStats {
    /// Plain account keys found in the cache.
    pub address_hits: u64,
    /// Plain account keys hashed after an empty or colliding entry.
    pub address_misses: u64,
    /// Plain storage keys found in the cache.
    pub storage_key_hits: u64,
    /// Plain storage keys hashed after an empty or colliding entry.
    pub storage_key_misses: u64,
}

/// Reads key-hash cache counters for the calling thread without clearing them.
#[cfg(feature = "std")]
pub fn key_hash_cache_stats() -> KeyHashCacheStats {
    ADDRESS_HASHES.with(|address| {
        STORAGE_KEY_HASHES.with(|storage| KeyHashCacheStats {
            address_hits: address.hits.get(),
            address_misses: address.misses.get(),
            storage_key_hits: storage.hits.get(),
            storage_key_misses: storage.misses.get(),
        })
    })
}

#[cfg(feature = "std")]
const ADDRESS_CACHE_CAPACITY: usize = 1 << 11;
#[cfg(feature = "std")]
const STORAGE_KEY_CACHE_CAPACITY: usize = 1 << 12;

#[cfg(feature = "std")]
thread_local! {
    static ADDRESS_HASHES: KeyHashCache<20, ADDRESS_CACHE_CAPACITY> = KeyHashCache::new();
    static STORAGE_KEY_HASHES: KeyHashCache<32, STORAGE_KEY_CACHE_CAPACITY> = KeyHashCache::new();
}

#[cfg(feature = "std")]
struct KeyHashCache<const N: usize, const CAPACITY: usize> {
    // Heap-allocate the direct-mapped table so `.tbss` stays tiny and never overflows
    // small glibc pthread stacks (e.g. 2 MiB Tokio worker threads).
    entries: Box<[Cell<KeyHashEntry<N>>]>,
    hits: Cell<u64>,
    misses: Cell<u64>,
}

#[cfg(feature = "std")]
#[derive(Clone, Copy)]
struct KeyHashEntry<const N: usize> {
    key: [u8; N],
    hash: B256,
    occupied: bool,
}

#[cfg(feature = "std")]
impl<const N: usize, const CAPACITY: usize> KeyHashCache<N, CAPACITY> {
    fn new() -> Self {
        let empty = KeyHashEntry { key: [0; N], hash: B256::ZERO, occupied: false };
        let entries =
            (0..CAPACITY).map(|_| Cell::new(empty)).collect::<vec::Vec<_>>().into_boxed_slice();
        Self { entries, hits: Cell::new(0), misses: Cell::new(0) }
    }

    #[inline]
    fn hash(&self, key: [u8; N]) -> B256 {
        // Mix the entire key so leading-zero addresses and consecutively numbered slots spread
        // across the table. The mixed value only selects a slot and never establishes a hit.
        const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;
        let (words, tail) = key.as_chunks::<8>();
        let mut mixed = 0u64;
        for word in words {
            mixed = (mixed ^ u64::from_le_bytes(*word)).wrapping_mul(MULTIPLIER);
        }
        if let Some(word) = tail.first_chunk::<4>() {
            mixed = (mixed ^ u64::from(u32::from_le_bytes(*word))).wrapping_mul(MULTIPLIER);
        }
        let index = (mixed.rotate_left(CAPACITY.trailing_zeros()) as usize) & (CAPACITY - 1);
        let slot = &self.entries[index];
        let entry = slot.get();
        if entry.occupied && entry.key == key {
            self.hits.set(self.hits.get().wrapping_add(1));
            return entry.hash;
        }
        self.misses.set(self.misses.get().wrapping_add(1));
        let hash = keccak256(key);
        slot.set(KeyHashEntry { key, hash, occupied: true });
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keccak_key_hasher_always_hashes_regardless_of_length() {
        let addr = Address::repeat_byte(0x42);
        assert_eq!(KeccakKeyHasher::hash_key(addr), keccak256(addr));

        let slot = B256::repeat_byte(0x42);
        assert_eq!(KeccakKeyHasher::hash_key(slot), keccak256(slot));
        assert_ne!(KeccakKeyHasher::hash_key(slot), slot);
    }

    #[test]
    fn typed_key_hashes_match_keccak() {
        for byte in 0..=u8::MAX {
            let address = Address::with_last_byte(byte);
            let slot = B256::with_last_byte(byte);
            assert_eq!(hash_address(address), keccak256(address));
            assert_eq!(hash_storage_key(slot), keccak256(slot));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn typed_zero_keys_have_independent_counters() {
        let before = key_hash_cache_stats();
        for _ in 0..2 {
            assert_eq!(hash_address(Address::ZERO), keccak256(Address::ZERO));
            assert_eq!(hash_storage_key(B256::ZERO), keccak256(B256::ZERO));
        }
        assert_eq!(
            key_hash_cache_stats(),
            KeyHashCacheStats {
                address_hits: before.address_hits + 1,
                address_misses: before.address_misses + 1,
                storage_key_hits: before.storage_key_hits + 1,
                storage_key_misses: before.storage_key_misses + 1,
            }
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn colliding_keys_are_checked_in_full() {
        let cache = KeyHashCache::<32, 1>::new();
        let first = [0; 32];
        let mut second = first;
        second[31] = 1;
        for key in [first, second, first, first] {
            assert_eq!(cache.hash(key), keccak256(key));
        }
        assert_eq!(cache.hits.get(), 1);
        assert_eq!(cache.misses.get(), 3);
    }

    #[cfg(feature = "std")]
    #[test]
    fn key_hash_cache_stays_heap_allocated_and_bounded_per_thread() {
        assert!(core::mem::size_of::<KeyHashCache<32, STORAGE_KEY_CACHE_CAPACITY>>() <= 64);
        let per_thread_bytes = ADDRESS_CACHE_CAPACITY * core::mem::size_of::<KeyHashEntry<20>>() +
            STORAGE_KEY_CACHE_CAPACITY * core::mem::size_of::<KeyHashEntry<32>>();
        assert!(
            per_thread_bytes <= 512 * 1024,
            "per-thread key hash cache exceeded 512 KiB: {per_thread_bytes} bytes"
        );
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                assert_eq!(
                    hash_address(Address::repeat_byte(0x11)),
                    keccak256(Address::repeat_byte(0x11))
                );
                assert_eq!(
                    hash_storage_key(B256::repeat_byte(0x22)),
                    keccak256(B256::repeat_byte(0x22))
                );
            })
            .expect("spawn small-stack thread")
            .join()
            .expect("small-stack thread should not overflow TLS");
    }
}
