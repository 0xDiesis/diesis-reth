//! Bounded sparse trie reuse between authenticated, sequential state-root calculations.

use crate::{
    updates::{StorageTrieUpdates, TrieUpdates},
    DecodedMultiProofV2, HashedPostState, MultiProofTargetsV2, Nibbles, ProofV2Target, TrieAccount,
    EMPTY_ROOT_HASH,
};
use alloy_primitives::{map::B256Map, B256};
use alloy_rlp::{decode_exact, encode};
use reth_primitives_traits::{Account, BlockHeader, SealedHeader};
use reth_storage_errors::provider::ProviderResult;
use reth_trie_sparse::{
    ArenaParallelSparseTrie, LeafUpdate, RevealableSparseTrie, SparseStateTrie, SparseTrie,
    TrieNodeEpoch,
};
use std::{env, sync::OnceLock};

const DEFAULT_MAX_BYTES: usize = 96 * 1024 * 1024;
// Reserve for arena nodes, hashed child references, leaf values, traversal scratch and vector
// growth. Charges are deliberately conservative and are not reclaimed until the entry is dropped.
const BYTES_PER_REVEALED_NODE: usize = 4096;
const BYTES_PER_INSERTION: usize = 8192;
const MAX_PROOF_ROUNDS: usize = 8;

/// A single retained sparse MPT for one sequential block producer or verifier.
///
/// A generation change, explicit invalidation, or different parent discards the old entry.
/// The trie is moved out for each attempt, so failures cannot leave a partially changed parent.
/// `DIESIS_RETH_SPARSE_MPT_CARRY=false` disables the default instance. The default budget is
/// 96 MiB unless `DIESIS_RETH_SPARSE_MPT_CARRY_MAX_BYTES` specifies another limit.
#[derive(Debug)]
pub struct SparseStateRootCarry {
    max_bytes: usize,
    entry: Option<RetainedTrie>,
    pending: Option<PendingTrie>,
    stats: SparseStateRootCarryStats,
}

impl Default for SparseStateRootCarry {
    fn default() -> Self {
        static CONFIG: OnceLock<usize> = OnceLock::new();
        let max_bytes = *CONFIG.get_or_init(|| {
            if env::var("DIESIS_RETH_SPARSE_MPT_CARRY")
                .is_ok_and(|value| value == "0" || value.eq_ignore_ascii_case("false"))
            {
                return 0;
            }
            env::var("DIESIS_RETH_SPARSE_MPT_CARRY_MAX_BYTES")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(DEFAULT_MAX_BYTES)
        });
        Self::with_max_bytes(max_bytes)
    }
}

impl SparseStateRootCarry {
    /// Creates an enabled cache with the given byte budget. A zero budget disables carry.
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self { max_bytes, entry: None, pending: None, stats: SparseStateRootCarryStats::new() }
    }

    /// Returns whether this instance can retain a sparse trie.
    pub const fn enabled(&self) -> bool {
        self.max_bytes != 0
    }

    /// Drops both the retained parent and any speculative child, for example on unwind.
    pub fn clear(&mut self) {
        self.entry = None;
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
        self.pending = None;
        if self.max_bytes == 0 {
            return None;
        }

        let parent = StateIdentity::new(parent, generation);
        let (mut trie, warm) = match self.entry.take() {
            Some(entry) if entry.identity == parent => (entry.trie, true),
            previous => {
                self.stats.cold_misses += 1;
                if previous.is_some() {
                    self.stats.parent_mismatches += 1;
                }
                (BoundedTrie::default(), false)
            }
        };

        // Leave temporary space for proof batches and the up-to-two new nodes per inserted leaf.
        let keys = post_state.chunking_length().saturating_add(post_state.storages.len());
        if trie.bytes.saturating_add(keys.saturating_mul(BYTES_PER_INSERTION)) > self.max_bytes {
            self.stats.cap_fallbacks += 1;
            return None;
        }
        let mut driver = ProofDriver {
            multiproof: &mut multiproof,
            max_bytes: self.max_bytes,
            bytes: &mut trie.bytes,
            remaining_targets: if warm { (keys / 2).max(64) } else { usize::MAX },
            stats: &mut self.stats,
        };
        let result =
            apply_child(&mut trie.state, parent, post_state, &mut driver, &mut destroyed_storage);
        let (state_root, updates) = match result {
            Ok(result) => result,
            Err(CarryFallback::Budget) => {
                self.stats.cap_fallbacks += 1;
                return None;
            }
            Err(CarryFallback::MissHeavy) => {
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
        self.pending = Some(PendingTrie { parent, state_root, trie });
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
            self.entry = Some(RetainedTrie {
                identity: StateIdentity::new(child, generation),
                trie: pending.trie,
            });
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
    /// Cold misses that evicted a different parent or storage generation.
    pub parent_mismatches: u64,
    /// Attempts aborted before retaining a trie over the byte budget.
    pub cap_fallbacks: u64,
    /// Attempts abandoned after too many missing paths.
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
    trie: BoundedTrie,
}

#[derive(Debug)]
struct PendingTrie {
    parent: StateIdentity,
    state_root: B256,
    trie: BoundedTrie,
}

#[derive(Debug)]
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
        Self { state, bytes: BYTES_PER_REVEALED_NODE * 2 }
    }
}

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
    if addresses.is_empty() {
        return Ok((parent.root, TrieUpdates::default()));
    }

    // Resolve old account leaves first, including storage-only updates and exclusions.
    let touched = addresses.iter().map(|&address| (address, LeafUpdate::Touched)).collect();
    driver.apply(trie.trie_mut(), None, touched)?;
    if trie.root(TrieNodeEpoch::new(parent.number)).map_err(|_| CarryFallback::Proof)? !=
        parent.root
    {
        return Err(CarryFallback::Proof);
    }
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
        let new_account = old.is_none();
        let account =
            post_state.accounts.get(&address).map_or_else(|| old.map(Account::from), Clone::clone);
        let Some(account) = account else {
            trie.take_storage_trie(&address);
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
        if new_account {
            driver.charge(BYTES_PER_INSERTION)?;
        }
        let mut storage_root = old_root;
        if let Some(storage) = post_state.storages.get(&address) &&
            !storage.is_empty()
        {
            let mut storage_trie = trie.take_or_create_storage_trie(&address);
            let touched = storage.storage.keys().map(|&slot| (slot, LeafUpdate::Touched)).collect();
            if storage_trie.is_blind() && old_root == EMPTY_ROOT_HASH {
                storage_trie
                    .reveal_root(crate::TrieNodeV2::EmptyRoot, None, true)
                    .map_err(|_| CarryFallback::Proof)?;
                driver.charge(BYTES_PER_REVEALED_NODE)?;
            }
            driver.apply(&mut storage_trie, Some(address), touched)?;
            if storage_trie.root(TrieNodeEpoch::new(parent.number)) != Some(old_root) {
                return Err(CarryFallback::Proof);
            }
            let mut updates = B256Map::default();
            for (&slot, &value) in &storage.storage {
                let existing = storage_trie
                    .as_revealed_ref()
                    .and_then(|trie| trie.get_leaf_value(&Nibbles::unpack(slot)));
                if !value.is_zero() && existing.is_none() {
                    driver.charge(BYTES_PER_INSERTION)?;
                }
                let encoded = if value.is_zero() { Vec::new() } else { encode(value) };
                updates.insert(slot, LeafUpdate::Changed(encoded));
            }
            driver.apply(&mut storage_trie, Some(address), updates)?;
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
            trie.insert_storage_trie(address, storage_trie);
        }
        account_updates
            .insert(address, LeafUpdate::Changed(encode(account.into_trie_account(storage_root))));
    }

    driver.apply(trie.trie_mut(), None, account_updates)?;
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

enum CarryFallback {
    Budget,
    MissHeavy,
    Proof,
}

struct ProofDriver<'a> {
    multiproof: &'a mut dyn FnMut(MultiProofTargetsV2) -> ProviderResult<DecodedMultiProofV2>,
    max_bytes: usize,
    bytes: &'a mut usize,
    remaining_targets: usize,
    stats: &'a mut SparseStateRootCarryStats,
}

impl ProofDriver<'_> {
    const fn charge(&mut self, bytes: usize) -> Result<(), CarryFallback> {
        *self.bytes = self.bytes.saturating_add(bytes);
        if *self.bytes > self.max_bytes {
            return Err(CarryFallback::Budget);
        }
        Ok(())
    }

    fn apply(
        &mut self,
        trie: &mut RevealableSparseTrie,
        storage_address: Option<B256>,
        mut updates: B256Map<LeafUpdate>,
    ) -> Result<(), CarryFallback> {
        for round in 0..=MAX_PROOF_ROUNDS {
            let mut missing = B256Map::default();
            trie.update_leaves(&mut updates, |key, parent| {
                missing
                    .entry(key)
                    .and_modify(|current| *current = parent.min(*current))
                    .or_insert(parent);
            })
            .map_err(|_| CarryFallback::Proof)?;
            if missing.is_empty() {
                return Ok(());
            }
            if round == MAX_PROOF_ROUNDS {
                return Err(CarryFallback::MissHeavy);
            }
            self.remaining_targets = self
                .remaining_targets
                .checked_sub(missing.len())
                .ok_or(CarryFallback::MissHeavy)?;
            let mut targets: Vec<_> = missing
                .into_iter()
                .map(|(key, parent)| ProofV2Target::new(key).with_parent(parent))
                .collect();
            targets.sort_unstable_by_key(|target| target.key());
            for batch in targets.chunks(32) {
                // A target can reveal at most one 64-nibble path and its root.
                let max_growth = batch.len().saturating_mul(65 * BYTES_PER_REVEALED_NODE);
                if self.bytes.saturating_add(max_growth) > self.max_bytes {
                    return Err(CarryFallback::Budget);
                }
                let targets = if let Some(address) = storage_address {
                    MultiProofTargetsV2 {
                        storage_targets: B256Map::from_iter([(address, batch.to_vec())]),
                        ..Default::default()
                    }
                } else {
                    MultiProofTargetsV2 { account_targets: batch.to_vec(), ..Default::default() }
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
                self.charge(nodes.len().saturating_mul(BYTES_PER_REVEALED_NODE))?;
                trie.reveal_v2_proof_nodes(&mut nodes, true).map_err(|_| CarryFallback::Proof)?;
            }
        }
        Err(CarryFallback::MissHeavy)
    }
}
