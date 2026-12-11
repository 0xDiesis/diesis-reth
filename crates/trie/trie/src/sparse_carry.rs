//! Bounded sparse trie reuse between authenticated, sequential state-root calculations.

use crate::{
    updates::{StorageTrieUpdates, TrieUpdates},
    DecodedMultiProofV2, HashedPostState, MultiProofTargetsV2, Nibbles, ProofTrieNodeV2,
    ProofV2Target, ProofV2TargetParent, TrieAccount, EMPTY_ROOT_HASH,
};
use alloy_primitives::{map::B256Map, B256};
use alloy_rlp::{decode_exact, encode};
use rayon::prelude::*;
use reth_primitives_traits::{Account, BlockHeader, SealedHeader};
use reth_storage_errors::provider::ProviderResult;
use reth_trie_sparse::{
    ArenaParallelSparseTrie, LeafUpdate, RevealableSparseTrie, SparseStateTrie, SparseTrie,
    TrieNodeEpoch,
};
use std::{
    collections::VecDeque,
    env,
    sync::{Arc, OnceLock},
};

const DEFAULT_MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_PROOF_ROUNDS: usize = 32;
const MAX_RETAINED_PARENTS: usize = 8;
/// Most storage slots handled by one batch of storage tries, and most targets in one storage proof
/// request. Update maps, proof targets and decoded proofs are not part of the byte budget, so this
/// keeps them from growing with the block. It leaves typical blocks in a single batch.
const MAX_STORAGE_BATCH_SLOTS: usize = 4_096;

/// Retains recent authenticated sparse MPT states for a block producer or verifier.
///
/// States are keyed by exact parent hash, root, height and storage generation. The attempt
/// owns its mutable trie so partial changes are never reused after a failure. Empty children
/// share their parent's trie. The byte budget covers retained states and the current attempt.
/// `DIESIS_RETH_SPARSE_MPT_CARRY=false` disables the default instance. The default budget is
/// 256 MiB unless `DIESIS_RETH_SPARSE_MPT_CARRY_MAX_BYTES` specifies another limit.
/// `DIESIS_RETH_SPARSE_MPT_CARRY_PARALLEL=true` updates and hashes storage tries across the rayon
/// pool; by default they are processed in order on the calling thread.
#[derive(Debug)]
pub struct SparseStateRootCarry {
    max_bytes: usize,
    parallel_storage: bool,
    retained: VecDeque<RetainedTrie>,
    pending: Option<PendingTrie>,
    stats: SparseStateRootCarryStats,
}

impl Default for SparseStateRootCarry {
    fn default() -> Self {
        static CONFIG: OnceLock<(usize, bool)> = OnceLock::new();
        let (max_bytes, parallel_storage) = *CONFIG.get_or_init(|| {
            let parallel = env::var("DIESIS_RETH_SPARSE_MPT_CARRY_PARALLEL")
                .is_ok_and(|value| value.eq_ignore_ascii_case("true"));
            if env::var("DIESIS_RETH_SPARSE_MPT_CARRY")
                .is_ok_and(|value| value == "0" || value.eq_ignore_ascii_case("false"))
            {
                return (0, parallel);
            }
            let max_bytes = env::var("DIESIS_RETH_SPARSE_MPT_CARRY_MAX_BYTES")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(DEFAULT_MAX_BYTES);
            (max_bytes, parallel)
        });
        Self::with_max_bytes(max_bytes).with_parallel_storage(parallel_storage)
    }
}

impl SparseStateRootCarry {
    /// Creates an enabled cache with the given byte budget. A zero budget disables carry.
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            parallel_storage: false,
            retained: VecDeque::new(),
            pending: None,
            stats: SparseStateRootCarryStats::new(),
        }
    }

    /// Sets whether storage tries are updated and hashed across the rayon pool.
    ///
    /// Results are identical either way; proof requests are batched in both modes.
    pub const fn with_parallel_storage(mut self, parallel: bool) -> Self {
        self.parallel_storage = parallel;
        self
    }

    /// Returns whether this instance can retain a sparse trie.
    pub const fn enabled(&self) -> bool {
        self.max_bytes != 0
    }

    /// Drops all retained parents and any speculative child, for example on unwind.
    pub fn clear(&mut self) {
        self.retained.clear();
        self.discard_pending();
    }

    /// Drops a rejected candidate while keeping any independently retained parent states.
    pub fn discard_pending(&mut self) {
        self.pending = None;
    }

    /// Returns counters for this cache instance.
    pub const fn stats(&self) -> SparseStateRootCarryStats {
        self.stats
    }

    /// Attempts a state-root calculation over the exact parent view.
    ///
    /// `multiproof` and `destroyed_storage` must read the same authenticated parent snapshot.
    /// `generation` must change when the caller switches storage or resets its engine. A cold
    /// result can prime the cache after comparison with the reference root. `None` asks the
    /// caller to use the reference walk. Call [`Self::promote`] only after accepting the child.
    pub fn calculate(
        &mut self,
        parent: &SealedHeader<impl BlockHeader>,
        generation: u64,
        post_state: &HashedPostState,
        mut multiproof: impl FnMut(MultiProofTargetsV2) -> ProviderResult<DecodedMultiProofV2>,
        mut destroyed_storage: impl FnMut(B256) -> ProviderResult<Vec<Nibbles>>,
    ) -> Option<SparseStateRootResult> {
        self.discard_pending();
        if !self.enabled() {
            return None;
        }

        let parent = StateIdentity::new(parent, generation);
        let entry = self.retained.iter().position(|entry| entry.identity == parent);
        let warm = entry.is_some();
        if !warm {
            self.stats.cold_misses += 1;
            if !self.retained.is_empty() {
                self.stats.parent_mismatches += 1;
            }
            if self.retained.back().is_some_and(|entry| entry.identity.generation != generation) {
                self.retained.clear();
            }
        }

        if post_state.is_empty() {
            if let Some(index) = entry &&
                let Some(entry) = self.retained.remove(index)
            {
                self.pending = Some(PendingTrie {
                    parent,
                    state_root: parent.root,
                    trie: Arc::clone(&entry.trie),
                });
                self.retained.push_back(entry);
                self.stats.warm_hits += 1;
            }
            return Some(SparseStateRootResult {
                state_root: parent.root,
                updates: TrieUpdates::default(),
                warm,
            });
        }

        let mut trie = if let Some(index) = entry {
            let entry = self.retained.remove(index).expect("exact parent is retained");
            let trie_bytes = entry.trie.bytes;
            if trie_bytes <= self.max_bytes / 2 {
                let trie = Arc::clone(&entry.trie);
                // Keep the exact parent ahead of older states when the mutable copy grows.
                self.retained.push_back(entry);
                reserve(&mut self.retained, trie_bytes, self.max_bytes);
                (*trie).clone()
            } else {
                self.retained.retain(|other| !Arc::ptr_eq(&entry.trie, &other.trie));
                reserve(&mut self.retained, trie_bytes, self.max_bytes);
                Arc::unwrap_or_clone(entry.trie)
            }
        } else {
            let trie = BoundedTrie::default();
            if trie.bytes > self.max_bytes {
                self.stats.cap_fallbacks += 1;
                return None;
            }
            reserve(&mut self.retained, trie.bytes, self.max_bytes);
            trie
        };
        let mut driver = ProofDriver {
            multiproof: &mut multiproof,
            max_bytes: self.max_bytes,
            bytes: trie.state.estimated_memory_bytes(),
            parallel: self.parallel_storage,
            max_batch_slots: MAX_STORAGE_BATCH_SLOTS,
            retained: &mut self.retained,
            stats: &mut self.stats,
        };
        let result =
            apply_child(&mut trie.state, parent, post_state, &mut driver, &mut destroyed_storage)
                .and_then(|result| {
                    trie.bytes = trie.state.estimated_memory_bytes();
                    driver.check_size(trie.bytes)?;
                    Ok(result)
                });
        let (state_root, updates) = match result {
            Ok(result) => result,
            Err(CarryFallback::Budget) => {
                self.stats.cap_fallbacks += 1;
                return None;
            }
            Err(CarryFallback::ProofRounds) => {
                self.stats.miss_heavy_fallbacks += 1;
                return None;
            }
            Err(CarryFallback::Proof) => {
                self.stats.proof_fallbacks += 1;
                return None;
            }
        };
        if warm {
            self.stats.warm_hits += 1;
        }
        self.pending = Some(PendingTrie { parent, state_root, trie: Arc::new(trie) });
        Some(SparseStateRootResult { state_root, updates, warm })
    }

    /// Promotes a computed trie only for the accepted direct child with the computed state root.
    /// Returns whether a pending trie was promoted.
    pub fn promote(&mut self, child: &SealedHeader<impl BlockHeader>, generation: u64) -> bool {
        if let Some(pending) = self.pending.take() &&
            pending.parent.generation == generation &&
            pending.parent.hash == child.parent_hash() &&
            pending.parent.number.checked_add(1) == Some(child.number()) &&
            pending.state_root == child.state_root()
        {
            let identity = StateIdentity::new(child, generation);
            self.retained.retain(|entry| entry.identity != identity);
            // The pending allocation was charged in calculate. Empty children share an
            // allocation, so promotion only needs to make room for another identity.
            if self.retained.len() == MAX_RETAINED_PARENTS {
                self.retained.pop_front();
            }
            self.retained.push_back(RetainedTrie { identity, trie: pending.trie });
            return true;
        }
        false
    }
}

/// Computed sparse root and updates. A cold result is used to seed carry after the reference run.
#[derive(Debug)]
pub struct SparseStateRootResult {
    /// The child's computed state root.
    pub state_root: B256,
    /// The immediate parent's effective trie changes.
    pub updates: TrieUpdates,
    /// Whether the calculation began from the retained exact parent.
    pub warm: bool,
}

/// Cumulative counters for a sparse state-root carry instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SparseStateRootCarryStats {
    /// Sparse results calculated from the retained parent.
    pub warm_hits: u64,
    /// Attempts without an exact retained parent.
    pub cold_misses: u64,
    /// Cold misses while a different parent or storage generation was retained.
    pub parent_mismatches: u64,
    /// Attempts aborted before retaining a trie over the byte budget.
    pub cap_fallbacks: u64,
    /// Attempts abandoned after reaching the proof round limit with unresolved paths.
    pub miss_heavy_fallbacks: u64,
    /// Attempts abandoned on incomplete, unavailable, or inconsistent proof data.
    pub proof_fallbacks: u64,
    /// Batched proof requests to the parent provider.
    pub proof_requests: u64,
}

impl SparseStateRootCarryStats {
    const fn new() -> Self {
        Self {
            warm_hits: 0,
            cold_misses: 0,
            parent_mismatches: 0,
            cap_fallbacks: 0,
            miss_heavy_fallbacks: 0,
            proof_fallbacks: 0,
            proof_requests: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StateIdentity {
    number: u64,
    hash: B256,
    root: B256,
    generation: u64,
}

impl StateIdentity {
    fn new(header: &SealedHeader<impl BlockHeader>, generation: u64) -> Self {
        Self { number: header.number(), hash: header.hash(), root: header.state_root(), generation }
    }
}

#[derive(Debug)]
struct RetainedTrie {
    identity: StateIdentity,
    trie: Arc<BoundedTrie>,
}

#[derive(Debug)]
struct PendingTrie {
    parent: StateIdentity,
    state_root: B256,
    trie: Arc<BoundedTrie>,
}

#[derive(Clone, Debug)]
struct BoundedTrie {
    state: SparseStateTrie,
    bytes: usize,
}

impl Default for BoundedTrie {
    fn default() -> Self {
        let blind = || {
            RevealableSparseTrie::Blind(Some(Box::new(
                ArenaParallelSparseTrie::default().with_verified_reveals(),
            )))
        };
        let mut state =
            SparseStateTrie::new().with_updates(true).with_default_storage_trie(blind());
        *state.trie_mut() = blind();
        Self { bytes: state.estimated_memory_bytes(), state }
    }
}

/// Applies a child state to the trie.
///
/// Dirty storage tries are detached and advanced in batches of at most
/// [`ProofDriver::max_batch_slots`] changed slots, or one larger trie: each proof round issues one
/// request for the batch's tries that still have blinded paths. Leaf updates, proof reveals and
/// hashing run per trie, across the rayon pool when the driver is parallel. Tries return to the
/// state trie in address order, so the result does not depend on batching or scheduling. Each
/// storage trie must still reproduce its parent root before its updates are applied.
fn apply_child(
    trie: &mut SparseStateTrie,
    parent: StateIdentity,
    post_state: &HashedPostState,
    driver: &mut ProofDriver<'_>,
    destroyed_storage: &mut impl FnMut(B256) -> ProviderResult<Vec<Nibbles>>,
) -> Result<(B256, TrieUpdates), CarryFallback> {
    let mut addresses: Vec<_> =
        post_state.accounts.keys().chain(post_state.storages.keys()).copied().collect();
    addresses.sort_unstable();
    addresses.dedup();
    // Resolve old account leaves first, including storage-only updates and exclusions.
    let touched = addresses.iter().map(|&address| (address, LeafUpdate::Touched)).collect();
    let other_bytes = driver.bytes - trie.trie_mut().estimated_memory_bytes();
    driver.apply(trie.trie_mut(), None, other_bytes, touched)?;
    if trie.root(TrieNodeEpoch::new(parent.number)).map_err(|_| CarryFallback::Proof)? !=
        parent.root
    {
        return Err(CarryFallback::Proof);
    }
    driver.check_size(other_bytes + trie.trie_mut().estimated_memory_bytes())?;
    let epoch = TrieNodeEpoch::new(parent.number.checked_add(1).ok_or(CarryFallback::Proof)?);
    let mut account_updates = B256Map::default();
    let mut storage_tries = B256Map::default();
    let mut jobs = Vec::new();
    let mut batch_slots = 0;
    for address in addresses {
        let old = trie
            .get_account_value(&address)
            .map(decode_exact::<TrieAccount>)
            .transpose()
            .map_err(|_| CarryFallback::Proof)?;
        let old_root = old.as_ref().map_or(EMPTY_ROOT_HASH, |account| account.storage_root);
        let account =
            post_state.accounts.get(&address).map_or_else(|| old.map(Account::from), Clone::clone);
        let Some(account) = account else {
            let map_bytes = trie.storage_trie_map_bytes();
            if let Some(storage_trie) = trie.take_storage_trie(&address) {
                driver.check_size(
                    driver.bytes - storage_trie.estimated_memory_bytes() - map_bytes +
                        trie.storage_trie_map_bytes(),
                )?;
            }
            if post_state.accounts.contains_key(&address) {
                let removed_nodes = destroyed_storage(address).map_err(|_| CarryFallback::Proof)?;
                if !removed_nodes.is_empty() {
                    storage_tries.insert(
                        address,
                        StorageTrieUpdates {
                            storage_nodes: Default::default(),
                            removed_nodes: removed_nodes.into_iter().collect(),
                        },
                    );
                }
                account_updates.insert(address, LeafUpdate::Changed(Vec::new()));
            }
            continue;
        };
        match post_state.storages.get(&address) {
            Some(storage) if !storage.is_empty() => {
                let slots = storage.storage.len();
                if !jobs.is_empty() && batch_slots + slots > driver.max_batch_slots {
                    apply_storage_batch(
                        trie,
                        parent.number,
                        epoch,
                        post_state,
                        driver,
                        std::mem::take(&mut jobs),
                        &mut account_updates,
                        &mut storage_tries,
                    )?;
                    batch_slots = 0;
                }
                batch_slots += slots;
                let mut storage_trie = trie.take_or_create_storage_trie(&address);
                if storage_trie.is_blind() && old_root == EMPTY_ROOT_HASH {
                    storage_trie
                        .reveal_root(crate::TrieNodeV2::EmptyRoot, None, true)
                        .map_err(|_| CarryFallback::Proof)?;
                }
                jobs.push(StorageJob::new(address, old_root, account, storage_trie));
            }
            _ => {
                account_updates.insert(
                    address,
                    LeafUpdate::Changed(encode(account.into_trie_account(old_root))),
                );
            }
        }
    }

    apply_storage_batch(
        trie,
        parent.number,
        epoch,
        post_state,
        driver,
        jobs,
        &mut account_updates,
        &mut storage_tries,
    )?;

    let other_bytes = driver.bytes - trie.trie_mut().estimated_memory_bytes();
    driver.apply(trie.trie_mut(), None, other_bytes, account_updates)?;
    let root = trie.root(epoch).map_err(|_| CarryFallback::Proof)?;
    let mut accounts =
        trie.trie_mut().as_revealed_mut().ok_or(CarryFallback::Proof)?.take_updates();
    accounts.updated_nodes.remove(&Nibbles::default());
    accounts.removed_nodes.remove(&Nibbles::default());
    Ok((
        root,
        TrieUpdates {
            account_nodes: accounts.updated_nodes,
            removed_nodes: accounts.removed_nodes,
            storage_tries,
        },
    ))
}

/// Applies the storage changes of one batch of detached tries, returns the tries to the state trie
/// and records the resulting account and storage updates.
#[expect(clippy::too_many_arguments)]
fn apply_storage_batch(
    trie: &mut SparseStateTrie,
    parent_number: u64,
    epoch: TrieNodeEpoch,
    post_state: &HashedPostState,
    driver: &mut ProofDriver<'_>,
    mut jobs: Vec<StorageJob>,
    account_updates: &mut B256Map<LeafUpdate>,
    storage_tries: &mut B256Map<StorageTrieUpdates>,
) -> Result<(), CarryFallback> {
    // Detached tries are charged on top of the remaining state trie until they are reinserted.
    let other_bytes = trie.estimated_memory_bytes();
    driver.check_size(other_bytes + StorageJob::bytes(&jobs))?;
    for job in &mut jobs {
        let storage = &post_state.storages[&job.address];
        job.pending = storage.storage.keys().map(|&slot| (slot, LeafUpdate::Touched)).collect();
    }
    driver.apply_storage(&mut jobs, other_bytes)?;
    let parent_epoch = TrieNodeEpoch::new(parent_number);
    for_each_job(&mut jobs, driver.parallel, |job| {
        // The detached trie must reproduce its authenticated parent root before any update.
        if job.trie.root(parent_epoch) == Some(job.old_root) {
            Ok(())
        } else {
            Err(CarryFallback::Proof)
        }
    })?;
    driver.check_size(other_bytes + StorageJob::bytes(&jobs))?;
    for job in &mut jobs {
        let storage = &post_state.storages[&job.address];
        job.pending = storage
            .storage
            .iter()
            .map(|(&slot, &value)| {
                let encoded = if value.is_zero() { Vec::new() } else { encode(value) };
                (slot, LeafUpdate::Changed(encoded))
            })
            .collect();
    }
    driver.apply_storage(&mut jobs, other_bytes)?;
    for_each_job(&mut jobs, driver.parallel, |job| {
        let revealed = job.trie.as_revealed_mut().ok_or(CarryFallback::Proof)?;
        job.storage_root = revealed.root(epoch);
        let collected = revealed.take_updates();
        job.updates = StorageTrieUpdates {
            storage_nodes: collected.updated_nodes,
            removed_nodes: collected.removed_nodes,
        };
        job.updates.storage_nodes.remove(&Nibbles::default());
        job.updates.removed_nodes.remove(&Nibbles::default());
        Ok(())
    })?;
    for job in jobs {
        if !job.updates.is_empty() {
            storage_tries.insert(job.address, job.updates);
        }
        account_updates.insert(
            job.address,
            LeafUpdate::Changed(encode(job.account.into_trie_account(job.storage_root))),
        );
        trie.insert_storage_trie(job.address, job.trie);
    }
    driver.check_size(trie.estimated_memory_bytes())
}

/// A storage trie detached from the state trie while its account's changes are applied.
struct StorageJob {
    address: B256,
    old_root: B256,
    account: Account,
    trie: RevealableSparseTrie,
    /// Leaf updates that have not been applied yet.
    pending: B256Map<LeafUpdate>,
    /// Whether the last update pass asked for proofs.
    active: bool,
    missing: B256Map<ProofV2TargetParent>,
    nodes: Vec<ProofTrieNodeV2>,
    storage_root: B256,
    updates: StorageTrieUpdates,
}

impl StorageJob {
    fn new(address: B256, old_root: B256, account: Account, trie: RevealableSparseTrie) -> Self {
        Self {
            address,
            old_root,
            account,
            trie,
            pending: B256Map::default(),
            active: false,
            missing: B256Map::default(),
            nodes: Vec::new(),
            storage_root: old_root,
            updates: StorageTrieUpdates::default(),
        }
    }

    fn bytes(jobs: &[Self]) -> usize {
        jobs.iter().map(|job| job.trie.estimated_memory_bytes()).sum()
    }
}

/// Runs `f` on every job, in order or across the rayon pool, stopping at the first failure.
fn for_each_job(
    jobs: &mut [StorageJob],
    parallel: bool,
    f: impl Fn(&mut StorageJob) -> Result<(), CarryFallback> + Send + Sync,
) -> Result<(), CarryFallback> {
    if parallel {
        jobs.par_iter_mut().try_for_each(f)
    } else {
        jobs.iter_mut().try_for_each(f)
    }
}

/// Serial reference for [`apply_child`]: one storage trie and proof request stream at a time.
#[cfg(test)]
fn apply_child_serial(
    trie: &mut SparseStateTrie,
    parent: StateIdentity,
    post_state: &HashedPostState,
    driver: &mut ProofDriver<'_>,
    destroyed_storage: &mut impl FnMut(B256) -> ProviderResult<Vec<Nibbles>>,
) -> Result<(B256, TrieUpdates), CarryFallback> {
    let mut addresses: Vec<_> =
        post_state.accounts.keys().chain(post_state.storages.keys()).copied().collect();
    addresses.sort_unstable();
    addresses.dedup();
    // Resolve old account leaves first, including storage-only updates and exclusions.
    let touched = addresses.iter().map(|&address| (address, LeafUpdate::Touched)).collect();
    let other_bytes = driver.bytes - trie.trie_mut().estimated_memory_bytes();
    driver.apply(trie.trie_mut(), None, other_bytes, touched)?;
    if trie.root(TrieNodeEpoch::new(parent.number)).map_err(|_| CarryFallback::Proof)? !=
        parent.root
    {
        return Err(CarryFallback::Proof);
    }
    driver.check_size(other_bytes + trie.trie_mut().estimated_memory_bytes())?;
    let epoch = TrieNodeEpoch::new(parent.number.checked_add(1).ok_or(CarryFallback::Proof)?);
    let mut account_updates = B256Map::default();
    let mut storage_tries = B256Map::default();
    for address in addresses {
        let old = trie
            .get_account_value(&address)
            .map(decode_exact::<TrieAccount>)
            .transpose()
            .map_err(|_| CarryFallback::Proof)?;
        let old_root = old.as_ref().map_or(EMPTY_ROOT_HASH, |account| account.storage_root);
        let account =
            post_state.accounts.get(&address).map_or_else(|| old.map(Account::from), Clone::clone);
        let Some(account) = account else {
            let map_bytes = trie.storage_trie_map_bytes();
            if let Some(storage_trie) = trie.take_storage_trie(&address) {
                driver.check_size(
                    driver.bytes - storage_trie.estimated_memory_bytes() - map_bytes +
                        trie.storage_trie_map_bytes(),
                )?;
            }
            if post_state.accounts.contains_key(&address) {
                let removed_nodes = destroyed_storage(address).map_err(|_| CarryFallback::Proof)?;
                if !removed_nodes.is_empty() {
                    storage_tries.insert(
                        address,
                        StorageTrieUpdates {
                            storage_nodes: Default::default(),
                            removed_nodes: removed_nodes.into_iter().collect(),
                        },
                    );
                }
                account_updates.insert(address, LeafUpdate::Changed(Vec::new()));
            }
            continue;
        };
        let mut storage_root = old_root;
        if let Some(storage) = post_state.storages.get(&address) &&
            !storage.is_empty()
        {
            // Track the detached storage trie as part of this attempt while it is updated.
            let map_bytes = trie.storage_trie_map_bytes();
            let existing = trie.take_storage_trie(&address);
            let other_bytes = driver.bytes -
                map_bytes -
                existing.as_ref().map_or(0, RevealableSparseTrie::estimated_memory_bytes) +
                trie.storage_trie_map_bytes();
            let mut storage_trie =
                existing.unwrap_or_else(|| trie.take_or_create_storage_trie(&address));
            driver.check_size(other_bytes + storage_trie.estimated_memory_bytes())?;
            let touched = storage.storage.keys().map(|&slot| (slot, LeafUpdate::Touched)).collect();
            if storage_trie.is_blind() && old_root == EMPTY_ROOT_HASH {
                storage_trie
                    .reveal_root(crate::TrieNodeV2::EmptyRoot, None, true)
                    .map_err(|_| CarryFallback::Proof)?;
                driver.check_size(other_bytes + storage_trie.estimated_memory_bytes())?;
            }
            driver.apply(&mut storage_trie, Some(address), other_bytes, touched)?;
            if storage_trie.root(TrieNodeEpoch::new(parent.number)) != Some(old_root) {
                return Err(CarryFallback::Proof);
            }
            driver.check_size(other_bytes + storage_trie.estimated_memory_bytes())?;
            let updates = storage
                .storage
                .iter()
                .map(|(&slot, &value)| {
                    let encoded = if value.is_zero() { Vec::new() } else { encode(value) };
                    (slot, LeafUpdate::Changed(encoded))
                })
                .collect();
            driver.apply(&mut storage_trie, Some(address), other_bytes, updates)?;
            let revealed = storage_trie.as_revealed_mut().ok_or(CarryFallback::Proof)?;
            storage_root = revealed.root(epoch);
            let collected = revealed.take_updates();
            let mut updates = StorageTrieUpdates {
                storage_nodes: collected.updated_nodes,
                removed_nodes: collected.removed_nodes,
            };
            updates.storage_nodes.remove(&Nibbles::default());
            updates.removed_nodes.remove(&Nibbles::default());
            if !updates.is_empty() {
                storage_tries.insert(address, updates);
            }
            let map_bytes = trie.storage_trie_map_bytes();
            let storage_bytes = storage_trie.estimated_memory_bytes();
            trie.insert_storage_trie(address, storage_trie);
            driver.check_size(
                other_bytes - map_bytes + trie.storage_trie_map_bytes() + storage_bytes,
            )?;
        }
        account_updates
            .insert(address, LeafUpdate::Changed(encode(account.into_trie_account(storage_root))));
    }

    let other_bytes = driver.bytes - trie.trie_mut().estimated_memory_bytes();
    driver.apply(trie.trie_mut(), None, other_bytes, account_updates)?;
    let root = trie.root(epoch).map_err(|_| CarryFallback::Proof)?;
    let mut accounts =
        trie.trie_mut().as_revealed_mut().ok_or(CarryFallback::Proof)?.take_updates();
    accounts.updated_nodes.remove(&Nibbles::default());
    accounts.removed_nodes.remove(&Nibbles::default());
    Ok((
        root,
        TrieUpdates {
            account_nodes: accounts.updated_nodes,
            removed_nodes: accounts.removed_nodes,
            storage_tries,
        },
    ))
}

#[derive(Debug)]
enum CarryFallback {
    Budget,
    ProofRounds,
    Proof,
}

struct ProofDriver<'a> {
    multiproof: &'a mut dyn FnMut(MultiProofTargetsV2) -> ProviderResult<DecodedMultiProofV2>,
    max_bytes: usize,
    bytes: usize,
    /// Whether storage trie work fans out across the rayon pool.
    parallel: bool,
    /// Most changed slots per storage batch and targets per storage proof request.
    max_batch_slots: usize,
    retained: &'a mut VecDeque<RetainedTrie>,
    stats: &'a mut SparseStateRootCarryStats,
}

impl ProofDriver<'_> {
    // Bulk trie operations may change arena capacity, replace leaves, or free subtries.
    // Check the resulting resident state before starting another operation.
    fn check_size(&mut self, bytes: usize) -> Result<(), CarryFallback> {
        if bytes > self.max_bytes {
            return Err(CarryFallback::Budget);
        }
        if bytes > self.bytes {
            reserve(self.retained, bytes, self.max_bytes);
        }
        self.bytes = bytes;
        Ok(())
    }

    fn apply(
        &mut self,
        trie: &mut RevealableSparseTrie,
        storage_address: Option<B256>,
        other_bytes: usize,
        mut updates: B256Map<LeafUpdate>,
    ) -> Result<(), CarryFallback> {
        // The current misses are batched together. A deletion can then expose a previously
        // unknown sibling needed to collapse its branch.
        if updates.is_empty() {
            return Ok(());
        }
        for round in 0..=MAX_PROOF_ROUNDS {
            let mut missing = B256Map::default();
            trie.update_leaves(&mut updates, |key, parent| {
                missing
                    .entry(key)
                    .and_modify(|current| *current = parent.min(*current))
                    .or_insert(parent);
            })
            .map_err(|_| CarryFallback::Proof)?;
            self.check_size(other_bytes + trie.estimated_memory_bytes())?;
            if missing.is_empty() {
                return Ok(());
            }
            if round == MAX_PROOF_ROUNDS {
                return Err(CarryFallback::ProofRounds);
            }
            let mut targets: Vec<_> = missing
                .into_iter()
                .map(|(key, parent)| ProofV2Target::new(key).with_parent(parent))
                .collect();
            targets.sort_unstable_by_key(|target| target.key());
            let targets = if let Some(address) = storage_address {
                MultiProofTargetsV2 {
                    storage_targets: B256Map::from_iter([(address, targets)]),
                    ..Default::default()
                }
            } else {
                MultiProofTargetsV2 { account_targets: targets, ..Default::default() }
            };
            self.stats.proof_requests += 1;
            let mut proof = (self.multiproof)(targets).map_err(|_| CarryFallback::Proof)?;
            let mut nodes = if let Some(address) = storage_address {
                proof.storage_proofs.remove(&address).ok_or(CarryFallback::Proof)?
            } else {
                proof.account_proofs
            };
            if nodes.is_empty() {
                return Err(CarryFallback::Proof);
            }
            trie.reveal_v2_proof_nodes(&mut nodes, true).map_err(|_| CarryFallback::Proof)?;
            self.check_size(other_bytes + trie.estimated_memory_bytes())?;
        }
        Err(CarryFallback::ProofRounds)
    }
}

impl ProofDriver<'_> {
    /// Applies each job's pending leaf updates, batching the jobs' proof targets into requests of
    /// at most `max_batch_slots` targets per round. Mirrors [`Self::apply`] per trie: a trie stops
    /// once an update pass needs no proofs, and every trie shares the round limit.
    fn apply_storage(
        &mut self,
        jobs: &mut [StorageJob],
        other_bytes: usize,
    ) -> Result<(), CarryFallback> {
        for job in jobs.iter_mut() {
            job.active = !job.pending.is_empty();
        }
        for round in 0..=MAX_PROOF_ROUNDS {
            for_each_job(jobs, self.parallel, |job| {
                if !job.active {
                    return Ok(());
                }
                let missing = &mut job.missing;
                missing.clear();
                job.trie
                    .update_leaves(&mut job.pending, |key, parent| {
                        missing
                            .entry(key)
                            .and_modify(|current| *current = parent.min(*current))
                            .or_insert(parent);
                    })
                    .map_err(|_| CarryFallback::Proof)?;
                job.active = !missing.is_empty();
                Ok(())
            })?;
            self.check_size(other_bytes + StorageJob::bytes(jobs))?;
            if jobs.iter().all(|job| !job.active) {
                return Ok(());
            }
            if round == MAX_PROOF_ROUNDS {
                return Err(CarryFallback::ProofRounds);
            }
            // Reveal each request's proofs before asking for the next, so that only one request's
            // decoded nodes are held at a time.
            let mut storage_targets = B256Map::default();
            let mut requested = 0;
            for index in 0..jobs.len() {
                let mut targets: Vec<_> = jobs[index]
                    .missing
                    .drain()
                    .map(|(key, parent)| ProofV2Target::new(key).with_parent(parent))
                    .collect();
                targets.sort_unstable_by_key(|target| target.key());
                let mut targets = targets.as_slice();
                while !targets.is_empty() {
                    let (chunk, rest) =
                        targets.split_at(targets.len().min(self.max_batch_slots - requested));
                    storage_targets.insert(jobs[index].address, chunk.to_vec());
                    requested += chunk.len();
                    targets = rest;
                    if requested == self.max_batch_slots {
                        self.reveal_storage(jobs, std::mem::take(&mut storage_targets))?;
                        self.check_size(other_bytes + StorageJob::bytes(jobs))?;
                        requested = 0;
                    }
                }
            }
            if !storage_targets.is_empty() {
                self.reveal_storage(jobs, storage_targets)?;
                self.check_size(other_bytes + StorageJob::bytes(jobs))?;
            }
        }
        Err(CarryFallback::ProofRounds)
    }

    /// Requests proofs for `storage_targets` and reveals them in the matching jobs.
    fn reveal_storage(
        &mut self,
        jobs: &mut [StorageJob],
        storage_targets: B256Map<Vec<ProofV2Target>>,
    ) -> Result<(), CarryFallback> {
        let expected = storage_targets.len();
        self.stats.proof_requests += 1;
        let mut proof =
            (self.multiproof)(MultiProofTargetsV2 { storage_targets, ..Default::default() })
                .map_err(|_| CarryFallback::Proof)?;
        let mut received = 0;
        for job in jobs.iter_mut() {
            job.nodes = proof.storage_proofs.remove(&job.address).unwrap_or_default();
            received += usize::from(!job.nodes.is_empty());
        }
        // Every requested trie needs a proof. One without targets must not receive any.
        if received != expected {
            return Err(CarryFallback::Proof);
        }
        for_each_job(jobs, self.parallel, |job| {
            if job.nodes.is_empty() {
                return Ok(());
            }
            let mut nodes = std::mem::take(&mut job.nodes);
            job.trie.reveal_v2_proof_nodes(&mut nodes, true).map_err(|_| CarryFallback::Proof)
        })
    }
}

// Drop least recently used states until the attempt fits. Empty-block aliases
// retain one allocation and share its charge.
fn reserve(retained: &mut VecDeque<RetainedTrie>, attempt_bytes: usize, max_bytes: usize) {
    let retained_bytes = |entries: &VecDeque<RetainedTrie>| {
        entries.iter().enumerate().fold(0usize, |bytes, (index, entry)| {
            if entries.iter().take(index).any(|other| Arc::ptr_eq(&entry.trie, &other.trie)) {
                bytes
            } else {
                bytes.saturating_add(entry.trie.bytes)
            }
        })
    };
    while retained_bytes(retained) > max_bytes - attempt_bytes {
        retained.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HashedStorage, ProofTrieNodeV2};
    use alloy_consensus::Header;
    use alloy_primitives::{keccak256, U256};

    #[test]
    fn active_proof_evicts_the_oldest_unrelated_parent() {
        let header = |number| {
            SealedHeader::seal_slow(Header {
                number,
                state_root: EMPTY_ROOT_HASH,
                ..Default::default()
            })
        };
        let blind_bytes = BoundedTrie::default().bytes;
        let mut carry = SparseStateRootCarry::with_max_bytes(6 * blind_bytes);
        for number in 0..6 {
            carry.retained.push_back(RetainedTrie {
                identity: StateIdentity::new(&header(number), 1),
                trie: Arc::new(BoundedTrie::default()),
            });
        }
        let parent = header(1);
        let change = HashedPostState::default()
            .with_accounts([(B256::ZERO, Some(Account { nonce: 1, ..Default::default() }))]);
        let result = carry.calculate(
            &parent,
            1,
            &change,
            |_| {
                Ok(DecodedMultiProofV2 {
                    account_proofs: vec![ProofTrieNodeV2::empty()],
                    ..Default::default()
                })
            },
            |_| unreachable!(),
        );
        assert!(result.is_some_and(|result| result.warm));
        assert_eq!(carry.stats().cap_fallbacks, 0);
        let retained: Vec<_> = carry.retained.iter().map(|entry| entry.identity.hash).collect();
        let lru = [0, 2, 3, 4, 5, 1].map(|number| header(number).hash());
        assert!((1..lru.len()).contains(&retained.len()));
        assert_eq!(retained, lru[lru.len() - retained.len()..]);
        assert!(
            retained.len() * blind_bytes + carry.pending.unwrap().trie.bytes <= carry.max_bytes
        );
    }

    #[test]
    fn parent_count_evicts_the_least_recently_used_identity() {
        let empty = HashedPostState::default();
        let mut parent =
            SealedHeader::seal_slow(Header { state_root: EMPTY_ROOT_HASH, ..Default::default() });
        let mut carry = SparseStateRootCarry::with_max_bytes(1024 * 1024);
        let mut headers = Vec::new();
        for number in 1..=8 {
            let change = HashedPostState::default().with_accounts([(
                B256::ZERO,
                Some(Account { nonce: number, ..Default::default() }),
            )]);
            let result = carry
                .calculate(
                    &parent,
                    1,
                    &change,
                    |_| {
                        assert_eq!(number, 1);
                        Ok(DecodedMultiProofV2 {
                            account_proofs: vec![ProofTrieNodeV2::empty()],
                            ..Default::default()
                        })
                    },
                    |_| unreachable!(),
                )
                .unwrap();
            assert_eq!(result.warm, number != 1);
            let child = SealedHeader::seal_slow(Header {
                number,
                parent_hash: parent.hash(),
                state_root: result.state_root,
                ..Default::default()
            });
            assert!(carry.promote(&child, 1));
            headers.push(child.clone());
            parent = child;
        }
        assert_eq!(carry.retained.len(), 8);

        // Access the oldest parent before promoting a sibling of block 2.
        let parent = &headers[0];
        assert!(carry
            .calculate(parent, 1, &empty, |_| unreachable!(), |_| unreachable!())
            .is_some_and(|result| result.warm));
        let sibling = SealedHeader::seal_slow(Header {
            number: parent.number + 1,
            parent_hash: parent.hash(),
            state_root: parent.state_root,
            ..Default::default()
        });
        assert!(carry.promote(&sibling, 1));
        let retained: Vec<_> = carry.retained.iter().map(|entry| entry.identity.hash).collect();
        let expected: Vec<_> =
            headers[2..].iter().chain([parent, &sibling]).map(SealedHeader::hash).collect();
        assert_eq!(retained, expected);
    }

    #[test]
    fn hot_storage_churn_stabilizes_resident_bytes() {
        let mut carry = SparseStateRootCarry::with_max_bytes(DEFAULT_MAX_BYTES);
        let mut parent =
            SealedHeader::seal_slow(Header { state_root: EMPTY_ROOT_HASH, ..Default::default() });
        let accounts: Vec<_> = (0..400u16).map(|index| keccak256(index.to_be_bytes())).collect();
        let alternating = [B256::with_last_byte(1), B256::with_last_byte(2)];
        let mut first_hundred = Vec::new();
        for number in 1..=1_000 {
            let active = (number % 2) as usize;
            let change = HashedPostState::default()
                .with_accounts(accounts.iter().map(|&address| {
                    (address, Some(Account { nonce: 256 + number, ..Default::default() }))
                }))
                .with_storages(accounts.iter().map(|&address| {
                    (
                        address,
                        HashedStorage::from_iter([
                            (B256::ZERO, U256::from(256 + number)),
                            (alternating[active], U256::from(256 + number)),
                            (alternating[1 - active], U256::ZERO),
                        ]),
                    )
                }));
            let result = carry
                .calculate(
                    &parent,
                    1,
                    &change,
                    |targets| {
                        assert_eq!(number, 1);
                        assert!(targets.storage_targets.is_empty());
                        Ok(DecodedMultiProofV2 {
                            account_proofs: vec![ProofTrieNodeV2::empty()],
                            ..Default::default()
                        })
                    },
                    |_| unreachable!(),
                )
                .unwrap_or_else(|| panic!("block {number}: {:?}", carry.stats()));
            assert_eq!(result.warm, number != 1);
            let pending = carry.pending.as_ref().unwrap();
            let bytes = pending.trie.bytes;
            let total_bytes: usize =
                carry.retained.iter().map(|entry| entry.trie.bytes).sum::<usize>() + bytes;
            assert!(total_bytes <= carry.max_bytes, "block {number}: {total_bytes} bytes");
            if number <= 100 {
                first_hundred.push(bytes);
            }
            if number >= MAX_RETAINED_PARENTS as u64 {
                assert!(carry.retained.len() >= MAX_RETAINED_PARENTS - 1);
                let baseline = first_hundred[7];
                assert!(
                    (baseline * 9 / 10..=baseline * 11 / 10).contains(&bytes),
                    "block {number}: {bytes} bytes, block 8: {baseline} bytes"
                );
            }
            let child = SealedHeader::seal_slow(Header {
                number,
                parent_hash: parent.hash(),
                state_root: result.state_root,
                ..Default::default()
            });
            assert!(carry.promote(&child, 1));
            parent = child;
        }
        assert_eq!(carry.stats().cap_fallbacks, 0);
        assert_eq!(carry.stats().warm_hits, 999);
        let settled = &first_hundred[7..];
        eprintln!(
            "resident trie bytes: block 1 {}, blocks 8–100 {}–{}, block 100 {}",
            first_hundred[0],
            settled.iter().min().unwrap(),
            settled.iter().max().unwrap(),
            first_hundred[99],
        );
    }

    #[test]
    fn growth_over_budget_clears_pending_candidate() {
        let parent =
            SealedHeader::seal_slow(Header { state_root: EMPTY_ROOT_HASH, ..Default::default() });
        let mut carry = SparseStateRootCarry::with_max_bytes(BoundedTrie::default().bytes);
        carry.retained.push_back(RetainedTrie {
            identity: StateIdentity::new(&parent, 1),
            trie: Arc::new(BoundedTrie::default()),
        });
        assert!(carry
            .calculate(
                &parent,
                1,
                &HashedPostState::default(),
                |_| unreachable!(),
                |_| unreachable!()
            )
            .is_some_and(|result| result.warm));
        assert!(carry.pending.is_some());

        let change = HashedPostState::default()
            .with_accounts([(B256::ZERO, Some(Account { nonce: 1, ..Default::default() }))]);
        assert!(carry
            .calculate(
                &parent,
                1,
                &change,
                |_| Ok(DecodedMultiProofV2 {
                    account_proofs: vec![ProofTrieNodeV2::empty()],
                    ..Default::default()
                }),
                |_| unreachable!(),
            )
            .is_none());
        assert_eq!(carry.stats().proof_requests, 1);
        assert_eq!(carry.stats().cap_fallbacks, 1);
        assert!(carry.pending.is_none());
        assert!(carry.retained.is_empty());
    }

    mod parity {
        use super::*;
        use crate::{
            hashed_cursor::mock::MockHashedCursorFactory, proof_v2::MultiProofCalculator,
            trie_cursor::mock::MockTrieCursorFactory, StateRoot,
        };
        use reth_storage_errors::provider::ProviderError;

        fn key(index: u64) -> B256 {
            keccak256(index.to_be_bytes())
        }

        fn account(nonce: u64) -> Option<Account> {
            Some(Account { nonce, balance: U256::from(nonce * 3), bytecode_hash: None })
        }

        fn slots(range: std::ops::Range<u64>, value: u64) -> HashedStorage {
            HashedStorage::from_iter(
                range.map(|slot| (key(10_000 + slot), U256::from(value + slot))),
            )
        }

        /// Trie cursors over `updates`, with an empty storage trie for every other test account.
        fn trie_cursors(updates: TrieUpdates) -> MockTrieCursorFactory {
            let mut storage_tries: B256Map<_> =
                storage_addresses().map(|address| (address, Default::default())).collect();
            storage_tries.extend(
                updates
                    .storage_tries
                    .into_iter()
                    .map(|(address, trie)| (address, trie.storage_nodes.into_iter().collect())),
            );
            MockTrieCursorFactory::new(updates.account_nodes.into_iter().collect(), storage_tries)
        }

        /// Addresses given an empty storage trie unless a test state provides one. The
        /// calculator opens its reusable storage cursors at the zero address.
        fn storage_addresses() -> impl Iterator<Item = B256> {
            (0..64).map(key).chain([B256::ZERO])
        }

        /// Hashed cursors over `state`.
        fn hashed_cursors(state: &HashedPostState) -> MockHashedCursorFactory {
            let accounts = state
                .accounts
                .iter()
                .filter_map(|(address, account)| account.map(|account| (*address, account)))
                .collect();
            let mut storages: B256Map<_> =
                storage_addresses().map(|address| (address, Default::default())).collect();
            for (address, storage) in &state.storages {
                storages.insert(
                    *address,
                    storage
                        .storage
                        .iter()
                        .filter(|(_, value)| !value.is_zero())
                        .map(|(slot, value)| (*slot, *value))
                        .collect(),
                );
            }
            MockHashedCursorFactory::new(accounts, storages)
        }

        /// Root and trie updates of `state` computed from leaves alone.
        fn reference(state: &HashedPostState) -> (B256, TrieUpdates) {
            StateRoot::new(trie_cursors(TrieUpdates::default()), hashed_cursors(state))
                .root_with_updates()
                .unwrap()
        }

        /// Applies `change` to `base`, dropping the storage of destroyed accounts.
        fn merged(base: &HashedPostState, change: &HashedPostState) -> HashedPostState {
            let mut state = base.clone();
            for (address, account) in &change.accounts {
                if account.is_none() {
                    state.storages.remove(address);
                }
            }
            state.extend(change.clone());
            state
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Mode {
            Serial,
            Batched,
            Parallel,
        }

        struct Outcome {
            root: B256,
            updates: TrieUpdates,
            proof_requests: u64,
            /// Number of storage tries in each request that carried storage targets.
            storage_requests: Vec<usize>,
            /// Largest number of storage targets in one request.
            max_targets: usize,
        }

        /// Applies `change` over `trie` with proofs served from the parent `state`.
        fn apply(
            trie: &mut BoundedTrie,
            number: u64,
            state: &HashedPostState,
            change: &HashedPostState,
            mode: Mode,
            max_batch_slots: usize,
        ) -> Outcome {
            let (root, updates) = reference(state);
            let mut calculator = MultiProofCalculator::new(
                trie_cursors(updates),
                hashed_cursors(state),
                Default::default(),
                Arc::new(Default::default()),
            );
            let mut storage_requests = Vec::new();
            let mut max_targets = 0;
            let mut multiproof = |targets: MultiProofTargetsV2| {
                if !targets.storage_targets.is_empty() {
                    storage_requests.push(targets.storage_targets.len());
                    max_targets =
                        max_targets.max(targets.storage_targets.values().map(Vec::len).sum());
                }
                calculator.multiproof(targets).map_err(ProviderError::other)
            };
            let mut destroyed =
                |address: B256| Ok(vec![Nibbles::from_nibbles([address.0[0] & 0x0f])]);
            let mut retained = VecDeque::new();
            let mut stats = SparseStateRootCarryStats::default();
            let mut driver = ProofDriver {
                multiproof: &mut multiproof,
                max_bytes: DEFAULT_MAX_BYTES,
                bytes: trie.state.estimated_memory_bytes(),
                parallel: mode == Mode::Parallel,
                max_batch_slots,
                retained: &mut retained,
                stats: &mut stats,
            };
            let identity = StateIdentity { number, hash: B256::ZERO, root, generation: 1 };
            let result = if mode == Mode::Serial {
                apply_child_serial(&mut trie.state, identity, change, &mut driver, &mut destroyed)
            } else {
                apply_child(&mut trie.state, identity, change, &mut driver, &mut destroyed)
            };
            let (root, updates) = result.unwrap_or_else(|error| panic!("{mode:?}: {error:?}"));
            Outcome {
                root,
                updates,
                proof_requests: stats.proof_requests,
                storage_requests,
                max_targets,
            }
        }

        /// A parent state, a child change and a grandchild change that cover the storage edge
        /// cases.
        fn scenario() -> (HashedPostState, HashedPostState, HashedPostState) {
            // Parent: large, small, single-slot and empty storage tries, plus many small
            // contracts so the parallel path has independent work.
            let mut parent = HashedPostState::default()
                .with_accounts((0..24).map(|index| (key(index), account(index + 1))))
                .with_storages([
                    (key(0), slots(0..64, 1)),
                    (key(1), slots(0..3, 2)),
                    (key(2), slots(7..8, 3)),
                    (key(4), slots(0..20, 4)),
                ]);
            parent.storages.extend((5..20).map(|index| (key(index), slots(0..2, index))));

            let mut first = HashedPostState::default().with_accounts([
                (key(0), account(100)),
                (key(1), account(101)),
                (key(3), account(103)),
                (key(4), None),
                (key(5), account(105)),
                (key(6), account(106)),
                (key(30), account(130)),
                (key(31), account(131)),
            ]);
            let mut hot = slots(0..10, 500);
            hot.storage.extend((10..20).map(|slot| (key(10_000 + slot), U256::ZERO)));
            hot.storage.extend(slots(64..69, 600).storage);
            first.storages.extend([
                (key(0), hot),
                // Every slot deleted: the storage trie becomes empty.
                (key(1), slots(0..3, 0).with_values_zeroed()),
                // Storage-only update without an account change.
                (key(2), slots(7..8, 900)),
                // First slots of an empty storage trie.
                (key(3), slots(0..4, 300)),
                // Account change with an empty storage update.
                (key(6), HashedStorage::default()),
                // New account with storage.
                (key(30), slots(0..6, 700)),
            ]);
            first.storages.extend((7..20).map(|index| (key(index), slots(1..2, 800 + index))));

            // Continue from the carried tries, deleting and re-adding slots.
            let mut second = HashedPostState::default()
                .with_accounts([(key(0), account(200)), (key(4), account(204))]);
            second.storages.extend([
                (key(0), slots(0..5, 0).with_values_zeroed()),
                (key(3), slots(0..4, 0).with_values_zeroed()),
                (key(4), slots(0..2, 1_000)),
                (key(30), slots(3..9, 1_100)),
            ]);
            second.storages.extend((8..20).map(|index| (key(index), slots(0..3, 1_200 + index))));
            (parent, first, second)
        }

        #[test]
        fn parallel_storage_application_matches_serial_reference() {
            let (parent, first, second) = scenario();
            let child = merged(&parent, &first);
            let grandchild = merged(&child, &second);

            let mut serial = BoundedTrie::default();
            let first_expected =
                apply(&mut serial, 1, &parent, &first, Mode::Serial, MAX_STORAGE_BATCH_SLOTS);
            assert_eq!(first_expected.root, reference(&child).0);
            let second_expected =
                apply(&mut serial, 2, &child, &second, Mode::Serial, MAX_STORAGE_BATCH_SLOTS);
            assert_eq!(second_expected.root, reference(&grandchild).0);

            for mode in [Mode::Batched, Mode::Parallel] {
                let mut trie = BoundedTrie::default();
                let actual = apply(&mut trie, 1, &parent, &first, mode, MAX_STORAGE_BATCH_SLOTS);
                // Serial requests one trie at a time. Batched requests cover every trie that needs
                // proofs, and a later round covers only the tries still blinded after the first
                // update pass.
                assert!(first_expected.storage_requests.iter().all(|&tries| tries == 1));
                let [first_round, later @ ..] = actual.storage_requests.as_slice() else {
                    panic!("{mode:?}: no storage requests")
                };
                assert!(*first_round > 1, "{mode:?}: {:?}", actual.storage_requests);
                assert!(
                    later.iter().any(|tries| tries < first_round),
                    "{mode:?}: {:?}",
                    actual.storage_requests
                );
                assert!(actual.storage_requests.len() < first_expected.storage_requests.len());
                assert_eq!(actual.root, first_expected.root, "{mode:?}");
                assert_eq!(actual.updates, first_expected.updates, "{mode:?}");
                assert!(
                    actual.proof_requests < first_expected.proof_requests,
                    "{mode:?}: batched {} vs serial {} proof requests",
                    actual.proof_requests,
                    first_expected.proof_requests
                );
                let actual = apply(&mut trie, 2, &child, &second, mode, MAX_STORAGE_BATCH_SLOTS);
                assert_eq!(actual.root, second_expected.root, "{mode:?}");
                assert_eq!(actual.updates, second_expected.updates, "{mode:?}");
            }
        }

        #[test]
        fn bounded_storage_batches_match_serial_reference() {
            let (parent, first, second) = scenario();
            let child = merged(&parent, &first);
            let mut serial = BoundedTrie::default();
            let full = MAX_STORAGE_BATCH_SLOTS;
            let first_expected = apply(&mut serial, 1, &parent, &first, Mode::Serial, full);
            let second_expected = apply(&mut serial, 2, &child, &second, Mode::Serial, full);

            // The largest trie changes 25 slots, so the small limits also split a single trie's
            // proof targets across requests.
            let mut unbounded_targets = 0;
            for limit in [full, 1, 3, 7, 25, 40] {
                for mode in [Mode::Batched, Mode::Parallel] {
                    let mut trie = BoundedTrie::default();
                    for (number, state, change, expected) in [
                        (1, &parent, &first, &first_expected),
                        (2, &child, &second, &second_expected),
                    ] {
                        let actual = apply(&mut trie, number, state, change, mode, limit);
                        let context = format!("{mode:?}, limit {limit}, block {number}");
                        assert_eq!(actual.root, expected.root, "{context}");
                        assert_eq!(actual.updates, expected.updates, "{context}");
                        assert!(actual.max_targets <= limit, "{context}: {}", actual.max_targets);
                        if limit == full {
                            unbounded_targets = unbounded_targets.max(actual.max_targets);
                        }
                    }
                }
            }
            assert!(unbounded_targets > 40, "every limit must bind: {unbounded_targets}");
        }

        trait ZeroValues {
            fn with_values_zeroed(self) -> Self;
        }

        impl ZeroValues for HashedStorage {
            fn with_values_zeroed(mut self) -> Self {
                self.storage.values_mut().for_each(|value| *value = U256::ZERO);
                self
            }
        }
    }
}
