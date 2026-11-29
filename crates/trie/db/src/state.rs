use crate::{DatabaseHashedCursorFactory, DatabaseTrieCursorFactory};
use alloy_primitives::{map::B256Map, Address, BlockNumber, B256};
use reth_db_api::{
    models::{AccountBeforeTx, BlockNumberAddress},
    transaction::DbTx,
};
use reth_execution_errors::StateRootError;
use reth_storage_api::{ChangeSetReader, DBProvider, StorageChangeSetReader, StorageSettingsCache};
use reth_storage_errors::provider::ProviderError;
use reth_trie::{
    hash_address, hash_storage_key, hashed_cursor::HashedPostStateCursorFactory,
    trie_cursor::InMemoryTrieCursorFactory, updates::TrieUpdates, HashedPostStateSorted,
    HashedStorageSorted, StateRoot, StateRootProgress, TrieInputSorted,
};
use std::{
    collections::HashSet,
    ops::{Bound, RangeBounds, RangeInclusive},
};
use tracing::{debug, instrument};

/// Extends [`StateRoot`] with operations specific for working with a database transaction.
pub trait DatabaseStateRoot<'a, TX>: Sized {
    /// Create a new [`StateRoot`] instance.
    fn from_tx(tx: &'a TX) -> Self;

    /// Given a block number range, identifies all the accounts and storage keys that
    /// have changed.
    ///
    /// # Returns
    ///
    /// An instance of state root calculator with account and storage prefixes loaded.
    fn incremental_root_calculator(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<Self, StateRootError>;

    /// Computes the state root of the trie with the changed account and storage prefixes and
    /// existing trie nodes.
    ///
    /// # Returns
    ///
    /// The updated state root.
    fn incremental_root(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<B256, StateRootError>;

    /// Computes the state root of the trie with the changed account and storage prefixes and
    /// existing trie nodes collecting updates in the process.
    ///
    /// Ignores the threshold.
    ///
    /// # Returns
    ///
    /// The updated state root and the trie updates.
    fn incremental_root_with_updates(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<(B256, TrieUpdates), StateRootError>;

    /// Computes the state root of the trie with the changed account and storage prefixes and
    /// existing trie nodes collecting updates in the process.
    ///
    /// # Returns
    ///
    /// The intermediate progress of state root computation.
    fn incremental_root_with_progress(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<StateRootProgress, StateRootError>;

    /// Calculate the state root for this [`HashedPostStateSorted`].
    /// Internally, this method retrieves prefixsets and uses them
    /// to calculate incremental state root.
    ///
    /// # Example
    ///
    /// ```
    /// use alloy_primitives::U256;
    /// use reth_db::test_utils::create_test_rw_db;
    /// use reth_db_api::database::Database;
    /// use reth_primitives_traits::Account;
    /// use reth_trie::{updates::TrieUpdates, HashedPostState, StateRoot};
    /// use reth_trie_db::{DatabaseStateRoot, LegacyKeyAdapter};
    ///
    /// // Initialize the database
    /// let db = create_test_rw_db();
    ///
    /// // Initialize hashed post state
    /// let mut hashed_state = HashedPostState::default();
    /// hashed_state.accounts.insert(
    ///     [0x11; 32].into(),
    ///     Some(Account { nonce: 1, balance: U256::from(10), ..Default::default() }),
    /// );
    ///
    /// // Calculate the state root
    /// let tx = db.tx().expect("failed to create transaction");
    /// let state_root = <StateRoot<
    ///     reth_trie_db::DatabaseTrieCursorFactory<_, LegacyKeyAdapter>,
    ///     reth_trie_db::DatabaseHashedCursorFactory<_>,
    /// > as DatabaseStateRoot<_>>::overlay_root(&tx, &hashed_state.into_sorted());
    /// ```
    ///
    /// # Returns
    ///
    /// The state root for this [`HashedPostStateSorted`].
    fn overlay_root(tx: &'a TX, post_state: &HashedPostStateSorted)
        -> Result<B256, StateRootError>;

    /// Calculates the state root for this [`HashedPostStateSorted`] and returns it alongside trie
    /// updates. See [`Self::overlay_root`] for more info.
    fn overlay_root_with_updates(
        tx: &'a TX,
        post_state: &HashedPostStateSorted,
    ) -> Result<(B256, TrieUpdates), StateRootError>;

    /// Calculates the state root for provided [`HashedPostStateSorted`] using cached intermediate
    /// nodes.
    fn overlay_root_from_nodes(tx: &'a TX, input: TrieInputSorted) -> Result<B256, StateRootError>;

    /// Calculates the state root and trie updates for provided [`HashedPostStateSorted`] using
    /// cached intermediate nodes.
    fn overlay_root_from_nodes_with_updates(
        tx: &'a TX,
        input: TrieInputSorted,
    ) -> Result<(B256, TrieUpdates), StateRootError>;
}

/// Extends [`HashedPostStateSorted`] with operations specific for working with a database
/// transaction.
pub trait DatabaseHashedPostState: Sized {
    /// Initializes [`HashedPostStateSorted`] from reverts. Iterates over state reverts in the
    /// specified range and aggregates them into sorted hashed state.
    fn from_reverts(
        provider: &(impl ChangeSetReader + StorageChangeSetReader),
        range: impl RangeBounds<BlockNumber>,
    ) -> Result<HashedPostStateSorted, ProviderError>;
}

impl<'a, TX: DbTx, A: crate::TrieTableAdapter> DatabaseStateRoot<'a, TX>
    for StateRoot<DatabaseTrieCursorFactory<&'a TX, A>, DatabaseHashedCursorFactory<&'a TX>>
{
    fn from_tx(tx: &'a TX) -> Self {
        Self::new(DatabaseTrieCursorFactory::new(tx), DatabaseHashedCursorFactory::new(tx))
    }

    fn incremental_root_calculator(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<Self, StateRootError> {
        let loaded_prefix_sets =
            crate::prefix_set::load_prefix_sets_with_provider(provider, range)?;
        Ok(Self::from_tx(provider.tx_ref()).with_prefix_sets(loaded_prefix_sets))
    }

    fn incremental_root(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<B256, StateRootError> {
        debug!(target: "trie::loader", ?range, "incremental state root");
        Self::incremental_root_calculator(provider, range)?.root()
    }

    fn incremental_root_with_updates(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<(B256, TrieUpdates), StateRootError> {
        debug!(target: "trie::loader", ?range, "incremental state root");
        Self::incremental_root_calculator(provider, range)?.root_with_updates()
    }

    fn incremental_root_with_progress(
        provider: &'a (impl ChangeSetReader
                 + StorageChangeSetReader
                 + StorageSettingsCache
                 + DBProvider<Tx = TX>),
        range: RangeInclusive<BlockNumber>,
    ) -> Result<StateRootProgress, StateRootError> {
        debug!(target: "trie::loader", ?range, "incremental state root with progress");
        Self::incremental_root_calculator(provider, range)?.root_with_progress()
    }

    fn overlay_root(
        tx: &'a TX,
        post_state: &HashedPostStateSorted,
    ) -> Result<B256, StateRootError> {
        let prefix_sets = post_state.construct_prefix_sets().freeze();
        StateRoot::new(
            DatabaseTrieCursorFactory::<_, A>::new(tx),
            HashedPostStateCursorFactory::new(DatabaseHashedCursorFactory::new(tx), post_state),
        )
        .with_prefix_sets(prefix_sets)
        .root()
    }

    fn overlay_root_with_updates(
        tx: &'a TX,
        post_state: &HashedPostStateSorted,
    ) -> Result<(B256, TrieUpdates), StateRootError> {
        let prefix_sets = post_state.construct_prefix_sets().freeze();
        StateRoot::new(
            DatabaseTrieCursorFactory::<_, A>::new(tx),
            HashedPostStateCursorFactory::new(DatabaseHashedCursorFactory::new(tx), post_state),
        )
        .with_prefix_sets(prefix_sets)
        .root_with_updates()
    }

    fn overlay_root_from_nodes(tx: &'a TX, input: TrieInputSorted) -> Result<B256, StateRootError> {
        StateRoot::new(
            InMemoryTrieCursorFactory::new(
                DatabaseTrieCursorFactory::<_, A>::new(tx),
                input.nodes.as_ref(),
            ),
            HashedPostStateCursorFactory::new(
                DatabaseHashedCursorFactory::new(tx),
                input.state.as_ref(),
            ),
        )
        .with_prefix_sets(input.prefix_sets.freeze())
        .root()
    }

    fn overlay_root_from_nodes_with_updates(
        tx: &'a TX,
        input: TrieInputSorted,
    ) -> Result<(B256, TrieUpdates), StateRootError> {
        StateRoot::new(
            InMemoryTrieCursorFactory::new(
                DatabaseTrieCursorFactory::<_, A>::new(tx),
                input.nodes.as_ref(),
            ),
            HashedPostStateCursorFactory::new(
                DatabaseHashedCursorFactory::new(tx),
                input.state.as_ref(),
            ),
        )
        .with_prefix_sets(input.prefix_sets.freeze())
        .root_with_updates()
    }
}

impl DatabaseHashedPostState for HashedPostStateSorted {
    /// Builds a sorted hashed post-state from reverts.
    ///
    /// Reads MDBX data directly into Vecs, using `HashSet`s only to track seen keys.
    /// This avoids intermediate `HashMap` allocations since MDBX data is already sorted.
    ///
    /// - Reads the first occurrence of each changed account/storage slot in the range.
    /// - Addresses are always keccak256-hashed.
    /// - Storage keys are always plain and are hashed via `keccak256`.
    /// - Returns keys already ordered for trie iteration.
    #[instrument(target = "trie::db", skip(provider), fields(range))]
    fn from_reverts(
        provider: &(impl ChangeSetReader + StorageChangeSetReader),
        range: impl RangeBounds<BlockNumber>,
    ) -> Result<Self, ProviderError> {
        // Extract concrete start/end values to use for both account and storage changesets.
        let start = match range.start_bound() {
            Bound::Included(&n) => n,
            Bound::Excluded(&n) => n + 1,
            Bound::Unbounded => 0,
        };

        let end = match range.end_bound() {
            Bound::Included(&n) => n + 1,
            Bound::Excluded(&n) => n,
            Bound::Unbounded => BlockNumber::MAX,
        };

        // Iterate over account changesets and record value before first occurring account change
        let mut accounts = Vec::new();
        let mut seen_accounts = HashSet::new();
        for entry in provider.account_changesets_range(start..end)? {
            let (_, AccountBeforeTx { address, info }) = entry;
            if seen_accounts.insert(address) {
                accounts.push((hash_address(address), info));
            }
        }
        accounts.sort_unstable_by_key(|(hash, _)| *hash);

        // Read storages into B256Map<Vec<_>> with HashSet to track seen keys.
        // Only keep the first (oldest) occurrence of each (address, slot) pair.
        let mut storages = B256Map::<Vec<_>>::default();
        let mut seen_storage_keys = HashSet::new();

        if start < end {
            let end_inclusive = end.saturating_sub(1);
            // Rows are ordered by `BlockNumberAddress`, so all slots of one account arrive
            // consecutively and the address hash can be reused across them.
            let mut last_address: Option<(Address, B256)> = None;
            for (BlockNumberAddress((_, address)), storage) in
                provider.storage_changesets_range(start..=end_inclusive)?
            {
                if seen_storage_keys.insert((address, storage.key)) {
                    let hashed_address = match last_address {
                        Some((last, hashed)) if last == address => hashed,
                        _ => {
                            let hashed = hash_address(address);
                            last_address = Some((address, hashed));
                            hashed
                        }
                    };
                    storages
                        .entry(hashed_address)
                        .or_default()
                        .push((hash_storage_key(storage.key), storage.value));
                }
            }
        }

        // Sort storage slots and convert to HashedStorageSorted
        let hashed_storages = storages
            .into_iter()
            .map(|(address, mut slots)| {
                slots.sort_unstable_by_key(|(slot, _)| *slot);
                (address, HashedStorageSorted { storage_slots: slots })
            })
            .collect();

        Ok(Self::new(accounts, hashed_storages))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use alloy_primitives::{hex, keccak256, map::HashMap, Address, B256, U256};
    use evm2::evm::AccountInfo;
    use reth_db_api::{
        cursor::DbCursorRO,
        models::{AccountBeforeTx, BlockNumberAddress, StorageBeforeTx, StorageSettings},
        tables,
        transaction::DbTxMut,
    };
    use reth_execution_errors::StateRootError;
    use reth_primitives_traits::{Account, SealedHeader, StorageEntry};
    use reth_provider::{
        test_utils::create_test_provider_factory, StateWriter, StaticFileProviderFactory,
        StaticFileSegment, StaticFileWriter, TrieWriter,
    };
    use reth_storage_api::StorageSettingsCache;
    use reth_trie::{
        proof_v2::MultiProofCalculator,
        trie_cursor::{TrieCursorFactory, TrieCursorIter},
        HashedPostState, HashedPostStateSorted, HashedStorage, KeccakKeyHasher,
        SparseStateRootCarry, SparseStateRootResult, StateRoot, EMPTY_ROOT_HASH,
    };
    use reth_trie_common::bundle_state::BundleState;

    fn overlay_root_for_provider<TX: reth_db_api::transaction::DbTx>(
        provider: &impl StorageSettingsCache,
        tx: &TX,
        sorted: &HashedPostStateSorted,
    ) -> Result<B256, StateRootError> {
        crate::with_adapter!(provider, |A| {
            type S<'a, TX> = StateRoot<
                crate::DatabaseTrieCursorFactory<&'a TX, A>,
                crate::DatabaseHashedCursorFactory<&'a TX>,
            >;
            S::overlay_root(tx, sorted)
        })
    }

    #[test]
    fn sparse_carry_matches_legacy_trie_rows() -> Result<(), Box<dyn std::error::Error>> {
        check_sparse_carry::<crate::LegacyKeyAdapter>(StorageSettings::v1())
    }

    #[test]
    fn sparse_carry_matches_packed_trie_rows() -> Result<(), Box<dyn std::error::Error>> {
        check_sparse_carry::<crate::PackedKeyAdapter>(StorageSettings::v2())
    }

    #[test]
    fn sparse_carry_persists_identical_rows_after_fragmented_proofs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        type Adapter = crate::PackedKeyAdapter;
        let reference = create_test_provider_factory();
        let sparse = create_test_provider_factory();
        let base = HashedPostState::default().with_accounts(
            std::iter::once(B256::ZERO)
                .chain((0..32).map(|depth| {
                    let mut key = B256::ZERO;
                    key[depth / 2] = if depth % 2 == 0 { 0x10 } else { 0x01 };
                    key
                }))
                .map(|key| (key, Some(Account { nonce: 1, ..Default::default() }))),
        );
        let sorted = base.into_sorted();
        let mut parent_root = EMPTY_ROOT_HASH;
        for factory in [&reference, &sparse] {
            factory.set_storage_settings_cache(StorageSettings::v2());
            let writer = factory.provider_rw()?;
            let (root, updates) = reference_root_and_updates::<Adapter>(writer.tx_ref(), &sorted)?;
            parent_root = root;
            writer.write_hashed_state(&sorted)?;
            writer.write_trie_updates_sorted(&updates.into_sorted())?;
            writer.commit()?;
        }
        let parent =
            SealedHeader::seal_slow(Header { state_root: parent_root, ..Default::default() });
        let change = HashedPostState::default()
            .with_accounts([(B256::ZERO, Some(Account { nonce: 2, ..Default::default() }))]);
        let sorted = change.clone_into_sorted();
        let reference_writer = reference.provider_rw()?;
        let candidate_writer = sparse.provider_rw()?;
        let (root, updates) =
            reference_root_and_updates::<Adapter>(reference_writer.tx_ref(), &sorted)?;
        let mut proofs = MultiProofCalculator::new(
            DatabaseTrieCursorFactory::<_, Adapter>::new(candidate_writer.tx_ref()),
            DatabaseHashedCursorFactory::new(candidate_writer.tx_ref()),
            Default::default(),
            Default::default(),
        );
        let mut carry = SparseStateRootCarry::with_max_bytes(1024 * 1024);
        assert!(carry
            .calculate(
                &parent,
                1,
                &change,
                |targets| {
                    let mut proof = proofs.multiproof(targets)?;
                    // Each response reveals one authenticated level of a 33-node path.
                    proof.account_proofs.sort_unstable_by_key(|node| node.path.len());
                    proof.account_proofs.truncate(1);
                    Ok(proof)
                },
                |_| unreachable!(),
            )
            .is_none());
        assert_eq!(carry.stats().proof_requests, 32);
        assert_eq!(carry.stats().miss_heavy_fallbacks, 1);
        assert_eq!(carry.stats().cap_fallbacks, 0);
        assert_eq!(carry.stats().proof_fallbacks, 0);
        let child = SealedHeader::seal_slow(Header {
            parent_hash: parent.hash(),
            number: 1,
            state_root: root,
            ..Default::default()
        });
        assert!(!carry.promote(&child, 1));
        let mut reveal = 2;
        let candidate = carry
            .calculate(
                &parent,
                1,
                &change,
                |targets| {
                    let mut proof = proofs.multiproof(targets)?;
                    proof.account_proofs.sort_unstable_by_key(|node| node.path.len());
                    proof.account_proofs.truncate(reveal);
                    reveal = 1;
                    Ok(proof)
                },
                |_| unreachable!(),
            )
            .expect("the deep account path fits within the proof round limit");
        drop(proofs);
        assert_eq!(carry.stats().proof_requests, 64);
        assert_eq!(candidate.state_root, root);
        reference_writer.write_hashed_state(&sorted)?;
        reference_writer.write_trie_updates_sorted(&updates.into_sorted())?;
        candidate_writer.write_hashed_state(&sorted)?;
        candidate_writer.write_trie_updates_sorted(&candidate.updates.into_sorted())?;
        reference_writer.commit()?;
        candidate_writer.commit()?;
        assert_persisted_tries_equal(reference.provider()?.tx_ref(), sparse.provider()?.tx_ref())?;
        Ok(())
    }

    #[test]
    fn sparse_carry_batches_large_warm_account_and_storage_proofs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        type Adapter = crate::PackedKeyAdapter;
        let reference = create_test_provider_factory();
        let sparse = create_test_provider_factory();
        let contract = B256::ZERO;
        let keys: Vec<_> = (0u8..96).map(|index| keccak256([index])).collect();
        let account = |nonce| Some(Account { nonce, ..Default::default() });
        let state = |nonce| {
            HashedPostState::default()
                .with_accounts(keys.iter().map(|&key| (key, account(nonce))))
                .with_storages([(
                    contract,
                    HashedStorage::from_iter(keys.iter().map(|&slot| (slot, U256::from(nonce)))),
                )])
        };
        let mut base = state(1);
        base.accounts.insert(contract, account(1));
        let base = base.into_sorted();
        let mut root = EMPTY_ROOT_HASH;
        for factory in [&reference, &sparse] {
            factory.set_storage_settings_cache(StorageSettings::v2());
            let writer = factory.provider_rw()?;
            let (base_root, updates) =
                reference_root_and_updates::<Adapter>(writer.tx_ref(), &base)?;
            root = base_root;
            writer.write_hashed_state(&base)?;
            writer.write_trie_updates_sorted(&updates.into_sorted())?;
            writer.commit()?;
        }
        let mut parent = SealedHeader::seal_slow(Header { state_root: root, ..Default::default() });
        let mut carry = SparseStateRootCarry::with_max_bytes(16 * 1024 * 1024);
        let mut fragmented_carry = SparseStateRootCarry::with_max_bytes(16 * 1024 * 1024);
        for (index, change) in
            [HashedPostState::default().with_accounts([(contract, account(2))]), state(3), state(4)]
                .into_iter()
                .enumerate()
        {
            let sorted = change.clone_into_sorted();
            let reference_writer = reference.provider_rw()?;
            let candidate_writer = sparse.provider_rw()?;
            let (root, updates) =
                reference_root_and_updates::<Adapter>(reference_writer.tx_ref(), &sorted)?;
            let mut proofs = MultiProofCalculator::new(
                DatabaseTrieCursorFactory::<_, Adapter>::new(candidate_writer.tx_ref()),
                DatabaseHashedCursorFactory::new(candidate_writer.tx_ref()),
                Default::default(),
                Default::default(),
            );
            let mut batches = Vec::new();
            let candidate = carry.calculate(
                &parent,
                1,
                &change,
                |targets| {
                    let slots =
                        targets.storage_targets.get(&contract).map_or(&[][..], Vec::as_slice);
                    assert_eq!(targets.storage_targets.len(), usize::from(!slots.is_empty()));
                    for batch in [targets.account_targets.as_slice(), slots] {
                        assert!(batch.windows(2).all(|pair| pair[0].key() < pair[1].key()));
                    }
                    batches.push((targets.account_targets.len(), slots.len()));
                    Ok(proofs.multiproof(targets)?)
                },
                |_| unreachable!(),
            );
            assert_eq!(carry.stats().miss_heavy_fallbacks, 0);
            let candidate = candidate.expect("sparse carry completes the block");
            assert_eq!(candidate.warm, index != 0);
            match index {
                0 => assert_eq!(batches, [(1, 0)]),
                1 => {
                    assert_eq!(batches.len(), 2);
                    let [(accounts, 0), (0, slots)] = batches.as_slice() else {
                        panic!("expected one account and one storage batch, got {batches:?}");
                    };
                    assert!(*accounts > 64);
                    assert_eq!(*slots, keys.len());
                }
                _ => assert!(batches.is_empty()),
            }
            // Compare the raw sparse updates against revealing the same paths in smaller batches.
            let fragmented = fragmented_carry
                .calculate(
                    &parent,
                    1,
                    &change,
                    |mut targets| {
                        targets.account_targets.truncate(32);
                        if let Some(slots) = targets.storage_targets.get_mut(&contract) {
                            slots.truncate(32);
                        }
                        Ok(proofs.multiproof(targets)?)
                    },
                    |_| unreachable!(),
                )
                .expect("sparse carry completes the block with fragmented proofs");
            drop(proofs);
            assert_eq!(candidate.updates, fragmented.updates);
            assert_eq!(candidate.state_root, fragmented.state_root);
            assert_eq!(candidate.state_root, root);
            reference_writer.write_hashed_state(&sorted)?;
            reference_writer.write_trie_updates_sorted(&updates.into_sorted())?;
            candidate_writer.write_hashed_state(&sorted)?;
            candidate_writer.write_trie_updates_sorted(&candidate.updates.into_sorted())?;
            // The reference walk can rewrite unchanged rows. Compare the encoded result.
            assert_persisted_tries_equal(reference_writer.tx_ref(), candidate_writer.tx_ref())?;
            reference_writer.commit()?;
            candidate_writer.commit()?;

            let child = SealedHeader::seal_slow(Header {
                parent_hash: parent.hash(),
                number: parent.number + 1,
                state_root: root,
                ..Default::default()
            });
            assert!(carry.promote(&child, 1));
            assert!(fragmented_carry.promote(&child, 1));
            parent = child;
        }
        assert_eq!(carry.stats().warm_hits, 2);
        assert_eq!(carry.stats().parent_mismatches, 0);
        Ok(())
    }

    #[test]
    fn sparse_carry_matches_reference_across_hot_blocks() -> Result<(), Box<dyn std::error::Error>>
    {
        type Adapter = crate::PackedKeyAdapter;
        let reference = create_test_provider_factory();
        let sparse = create_test_provider_factory();
        for factory in [&reference, &sparse] {
            factory.set_storage_settings_cache(StorageSettings::v2());
        }

        let accounts: Vec<_> = (0..100u8).map(|index| keccak256([index])).collect();
        // The common prefix leaves a non-root storage branch to persist.
        let mut anchor = B256::ZERO;
        anchor[0] = 0x01;
        let alternating = [0x10, 0x20].map(|nibble| {
            let mut slot = B256::ZERO;
            slot[1] = nibble;
            slot
        });
        let mut parent =
            SealedHeader::seal_slow(Header { state_root: EMPTY_ROOT_HASH, ..Default::default() });
        let mut carry = SparseStateRootCarry::with_max_bytes(16 * 1024 * 1024);

        for number in 1..=100 {
            let active = number as usize % alternating.len();
            let change = HashedPostState::default()
                .with_accounts(accounts.iter().map(|&address| {
                    (address, Some(Account { nonce: number, ..Default::default() }))
                }))
                .with_storages(accounts.iter().map(|&address| {
                    (
                        address,
                        HashedStorage::from_iter([
                            (anchor, U256::from(number)),
                            (B256::ZERO, U256::from(number)),
                            (alternating[active], U256::from(number)),
                            (alternating[1 - active], U256::ZERO),
                        ]),
                    )
                }));
            let sorted = change.clone_into_sorted();
            let reference_writer = reference.provider_rw()?;
            let candidate_writer = sparse.provider_rw()?;
            let (root, updates) =
                reference_root_and_updates::<Adapter>(reference_writer.tx_ref(), &sorted)?;
            let candidate = sparse_attempt::<Adapter>(
                &mut carry,
                &parent,
                1,
                &change,
                candidate_writer.tx_ref(),
            )?;
            assert_eq!(candidate.state_root, root, "block {number}");
            assert_eq!(candidate.warm, number > 1, "block {number}");
            assert!(!updates.storage_tries.is_empty(), "block {number}");
            // The reference may mark a rewritten row as removed before reinserting it.
            let updates = updates.into_sorted();
            let candidate_updates = candidate.updates.into_sorted();
            assert_eq!(candidate_updates, updates, "block {number}");

            reference_writer.write_hashed_state(&sorted)?;
            reference_writer.write_trie_updates_sorted(&updates)?;
            candidate_writer.write_hashed_state(&sorted)?;
            candidate_writer.write_trie_updates_sorted(&candidate_updates)?;
            reference_writer.commit()?;
            candidate_writer.commit()?;
            assert_persisted_tries_equal(
                reference.provider()?.tx_ref(),
                sparse.provider()?.tx_ref(),
            )?;

            let child = SealedHeader::seal_slow(Header {
                parent_hash: parent.hash(),
                number,
                state_root: root,
                ..Default::default()
            });
            assert!(carry.promote(&child, 1));
            parent = child;
        }
        assert_eq!(carry.stats().warm_hits, 99);
        assert_eq!(carry.stats().cap_fallbacks, 0);
        Ok(())
    }

    fn check_sparse_carry<A: crate::TrieTableAdapter>(
        settings: StorageSettings,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let reference = create_test_provider_factory();
        let sparse = create_test_provider_factory();
        let fork = create_test_provider_factory();
        let fork_reference = create_test_provider_factory();
        for factory in [&reference, &sparse, &fork_reference, &fork] {
            factory.set_storage_settings_cache(settings);
        }
        let mut carry = SparseStateRootCarry::with_max_bytes(96 * 1024 * 1024);
        let genesis =
            SealedHeader::seal_slow(Header { state_root: EMPTY_ROOT_HASH, ..Default::default() });
        let address = |first, last| {
            let mut key = B256::with_last_byte(last);
            key[0] = first;
            key
        };
        let account =
            |nonce| Some(Account { nonce, balance: U256::from(10), ..Default::default() });
        let a = address(0x10, 1);
        let b = address(0x10, 2);
        let c = address(0xf0, 3);
        let s1 = address(0x20, 1);
        let s2 = address(0x20, 2);
        let s3 = address(0x60, 3);
        let s4 = address(0x90, 4);
        let changes = [
            HashedPostState::default()
                .with_accounts([(a, account(1)), (b, account(2)), (c, account(3))])
                .with_storages([(
                    a,
                    HashedStorage::from_iter([
                        (s1, U256::ONE),
                        (s2, U256::from(2)),
                        (s3, U256::from(3)),
                    ]),
                )]),
            HashedPostState::default(),
            HashedPostState::default().with_accounts([(b, account(4))]).with_storages([(
                a,
                HashedStorage::from_iter([(s1, U256::ZERO), (s4, U256::ZERO)]),
            )]),
            HashedPostState::default().with_accounts([(a, None)]).with_storages([(
                a,
                HashedStorage::from_iter([(s2, U256::ZERO), (s3, U256::ZERO)]),
            )]),
            HashedPostState::default()
                .with_accounts([(a, account(5)), (c, account(6))])
                .with_storages([(
                    a,
                    HashedStorage::from_iter([(s1, U256::from(5)), (s2, U256::ONE)]),
                )]),
        ];
        let mut parent = genesis;
        let mut fork_parent = None;
        // Advance past the eight-parent window so the first block's fork must be reseeded.
        let empty_tail = std::iter::repeat_with(HashedPostState::default).take(4);
        for (index, change) in changes.into_iter().chain(empty_tail).enumerate() {
            let sorted = change.clone_into_sorted();
            let provider = reference.provider_rw()?;
            let candidate = sparse.provider_rw()?;
            let (root, reference_updates) =
                reference_root_and_updates::<A>(provider.tx_ref(), &sorted)?;
            let result = sparse_attempt::<A>(&mut carry, &parent, 1, &change, candidate.tx_ref())?;
            assert_eq!(result.state_root, root, "block {}", parent.number + 1);
            assert_eq!(result.warm, index != 0);

            let reference_updates = reference_updates.into_sorted();
            provider.write_hashed_state(&sorted)?;
            provider.write_trie_updates_sorted(&reference_updates)?;
            candidate.write_hashed_state(&sorted)?;
            candidate.write_trie_updates_sorted(&result.updates.into_sorted())?;
            assert_persisted_tries_equal(provider.tx_ref(), candidate.tx_ref())?;
            provider.commit()?;
            candidate.commit()?;
            let child = SealedHeader::seal_slow(Header {
                parent_hash: parent.hash(),
                number: parent.number + 1,
                state_root: root,
                ..Default::default()
            });
            assert!(carry.promote(&child, 1));
            parent = child;

            if index == 0 {
                for factory in [&fork, &fork_reference] {
                    let fork_writer = factory.provider_rw()?;
                    fork_writer.write_hashed_state(&sorted)?;
                    fork_writer.write_trie_updates_sorted(&reference_updates)?;
                    fork_writer.commit()?;
                }
                fork_parent = Some(parent.clone());
            }
        }
        assert_eq!(carry.stats().warm_hits, 8);
        assert_eq!(carry.stats().cold_misses, 1);

        let fork_parent = fork_parent.unwrap();
        let fork_view = fork.provider_rw()?;
        let fork_reference_view = fork_reference.provider_rw()?;
        let fork_change = HashedPostState::default().with_accounts([(a, account(15))]);
        let sorted = fork_change.clone_into_sorted();
        let (fork_root, fork_updates) =
            reference_root_and_updates::<A>(fork_reference_view.tx_ref(), &sorted)?;
        let fork_result =
            sparse_attempt::<A>(&mut carry, &fork_parent, 1, &fork_change, fork_view.tx_ref())?;
        assert_eq!(fork_result.state_root, fork_root);
        assert!(!fork_result.warm);
        fork_reference_view.write_hashed_state(&sorted)?;
        fork_reference_view.write_trie_updates_sorted(&fork_updates.into_sorted())?;
        fork_view.write_hashed_state(&sorted)?;
        fork_view.write_trie_updates_sorted(&fork_result.updates.into_sorted())?;
        assert_persisted_tries_equal(fork_reference_view.tx_ref(), fork_view.tx_ref())?;
        fork_reference_view.commit()?;
        fork_view.commit()?;
        assert_eq!(carry.stats().parent_mismatches, 1);
        let fork_child = SealedHeader::seal_slow(Header {
            parent_hash: fork_parent.hash(),
            number: fork_parent.number + 1,
            state_root: fork_root,
            ..Default::default()
        });
        assert!(carry.promote(&fork_child, 1));

        // The fork was seeded with only the account path for `a`, so this block needs new
        // account and storage proofs from the exact retained parent.
        let warm_change = HashedPostState::default()
            .with_accounts([(c, account(16))])
            .with_storages([(a, HashedStorage::from_iter([(s3, U256::from(17))]))]);
        let sorted = warm_change.clone_into_sorted();
        let fork_view = fork.provider_rw()?;
        let fork_reference_view = fork_reference.provider_rw()?;
        let (warm_root, warm_updates) =
            reference_root_and_updates::<A>(fork_reference_view.tx_ref(), &sorted)?;
        let previous_proofs = carry.stats().proof_requests;
        let warm_result =
            sparse_attempt::<A>(&mut carry, &fork_child, 1, &warm_change, fork_view.tx_ref())?;
        assert!(warm_result.warm);
        assert_eq!(warm_result.state_root, warm_root);
        assert!(carry.stats().proof_requests >= previous_proofs + 2);
        fork_reference_view.write_hashed_state(&sorted)?;
        fork_reference_view.write_trie_updates_sorted(&warm_updates.into_sorted())?;
        fork_view.write_hashed_state(&sorted)?;
        fork_view.write_trie_updates_sorted(&warm_result.updates.into_sorted())?;
        assert_persisted_tries_equal(fork_reference_view.tx_ref(), fork_view.tx_ref())?;
        assert!(!carry.promote(&parent, 1));

        let view = sparse.provider()?;
        let mut capped = SparseStateRootCarry::with_max_bytes(1024);
        assert!(capped
            .calculate(&parent, 1, &fork_change, |_| unreachable!(), |_| unreachable!())
            .is_none());
        assert_eq!(capped.stats().cap_fallbacks, 1);
        let reseeded = sparse_attempt::<A>(&mut carry, &parent, 1, &fork_change, view.tx_ref())?;
        let child = SealedHeader::seal_slow(Header {
            parent_hash: parent.hash(),
            number: parent.number + 1,
            state_root: reseeded.state_root,
            ..Default::default()
        });
        assert!(carry.promote(&child, 1));
        // The same header hash and root must still miss after a generation change.
        assert!(carry
            .calculate(
                &child,
                2,
                &HashedPostState::default(),
                |_| unreachable!(),
                |_| unreachable!()
            )
            .is_some_and(|result| !result.warm));
        assert_eq!(carry.stats().parent_mismatches, 2);
        carry.clear();
        assert!(!carry.promote(&child, 2));
        Ok(())
    }

    fn reference_root_and_updates<A: crate::TrieTableAdapter>(
        tx: &impl DbTx,
        state: &HashedPostStateSorted,
    ) -> Result<(B256, TrieUpdates), StateRootError> {
        StateRoot::<DatabaseTrieCursorFactory<_, A>, _>::overlay_root_with_updates(tx, state)
    }

    fn sparse_attempt<A: crate::TrieTableAdapter>(
        carry: &mut SparseStateRootCarry,
        parent: &SealedHeader<Header>,
        generation: u64,
        state: &HashedPostState,
        tx: &impl DbTx,
    ) -> Result<SparseStateRootResult, Box<dyn std::error::Error>> {
        let trie = DatabaseTrieCursorFactory::<_, A>::new(tx);
        let mut proofs = MultiProofCalculator::new(
            &trie,
            DatabaseHashedCursorFactory::new(tx),
            Default::default(),
            Default::default(),
        );
        carry
            .calculate(
                parent,
                generation,
                state,
                |targets| Ok(proofs.multiproof(targets)?),
                |address| {
                    let mut cursor = trie.storage_trie_cursor(address)?;
                    TrieCursorIter::new(&mut cursor).map(|entry| Ok(entry?.0)).collect()
                },
            )
            .ok_or_else(|| {
                std::io::Error::other(format!("sparse attempt fell back: {:?}", carry.stats()))
                    .into()
            })
    }

    fn assert_persisted_tries_equal(
        reference: &impl DbTx,
        sparse: &impl DbTx,
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            reference
                .cursor_read::<tables::RawTable<tables::AccountsTrie>>()?
                .walk(None)?
                .collect::<Result<Vec<_>, _>>()?,
            sparse
                .cursor_read::<tables::RawTable<tables::AccountsTrie>>()?
                .walk(None)?
                .collect::<Result<Vec<_>, _>>()?,
        );
        assert_eq!(
            reference
                .cursor_dup_read::<tables::RawDupSort<tables::StoragesTrie>>()?
                .walk(None)?
                .collect::<Result<Vec<_>, _>>()?,
            sparse
                .cursor_dup_read::<tables::RawDupSort<tables::StoragesTrie>>()?
                .walk(None)?
                .collect::<Result<Vec<_>, _>>()?,
        );
        Ok(())
    }

    /// Overlay root calculation works with sorted state.
    #[test]
    fn overlay_root_with_sorted_state() {
        let factory = create_test_provider_factory();
        let provider = factory.provider_rw().unwrap();

        let mut hashed_state = HashedPostState::default();
        hashed_state.accounts.insert(
            B256::with_last_byte(1),
            Some(Account { nonce: 1, balance: U256::from(10), ..Default::default() }),
        );
        hashed_state.accounts.insert(B256::with_last_byte(2), None);
        hashed_state.storages.insert(
            B256::with_last_byte(1),
            HashedStorage::from_iter([(B256::with_last_byte(3), U256::from(30))]),
        );

        let sorted = hashed_state.into_sorted();
        let overlay_root =
            overlay_root_for_provider(&*provider, provider.tx_ref(), &sorted).unwrap();

        // Just verify it produces a valid root
        assert!(!overlay_root.is_zero());
    }

    /// Builds hashed state from a bundle and checks the known state root.
    #[test]
    fn from_bundle_state_with_rayon() {
        let address1 = Address::with_last_byte(1);
        let address2 = Address::with_last_byte(2);
        let slot1 = U256::from(1015);
        let slot2 = U256::from(2015);

        let account1 = AccountInfo { nonce: 1, ..Default::default() };
        let account2 = AccountInfo { nonce: 2, ..Default::default() };

        let bundle_state = BundleState::builder(2..=2)
            .state_present_account_info(address1, account1)
            .state_present_account_info(address2, account2)
            .state_storage(address1, HashMap::from_iter([(slot1, (U256::ZERO, U256::from(10)))]))
            .state_storage(address2, HashMap::from_iter([(slot2, (U256::ZERO, U256::from(20)))]))
            .build();
        assert_eq!(bundle_state.reverts.len(), 1);

        let post_state = HashedPostState::from_bundle_state::<KeccakKeyHasher>(&bundle_state.state);
        assert_eq!(post_state.accounts.len(), 2);
        assert_eq!(post_state.storages.len(), 2);

        let factory = create_test_provider_factory();
        let provider = factory.provider_rw().unwrap();
        let sorted = post_state.into_sorted();
        assert_eq!(
            overlay_root_for_provider(&*provider, provider.tx_ref(), &sorted).unwrap(),
            hex!("b464525710cafcf5d4044ac85b72c08b1e76231b8d91f288fe438cc41d8eaafd")
        );
    }

    /// Verifies `from_reverts` keeps first occurrence per key and preserves ordering guarantees.
    #[test]
    fn from_reverts_keeps_first_occurrence_and_ordering() {
        let factory = create_test_provider_factory();
        let provider = factory.provider_rw().unwrap();

        let address1 = Address::with_last_byte(1);
        let address2 = Address::with_last_byte(2);
        let slot1 = B256::with_last_byte(11);
        let slot2 = B256::with_last_byte(22);

        // Account changesets: only first occurrence per address should be kept.
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                1,
                AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 1, ..Default::default() }),
                },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                2,
                AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 2, ..Default::default() }),
                },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(3, AccountBeforeTx { address: address2, info: None })
            .unwrap();

        // Storage changesets: only first occurrence per slot should be kept, and slots sorted.
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((1, address1)),
                StorageEntry { key: slot2, value: U256::from(200) },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((2, address1)),
                StorageEntry { key: slot1, value: U256::from(100) },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((3, address1)),
                StorageEntry { key: slot1, value: U256::from(999) }, // should be ignored
            )
            .unwrap();

        let sorted = HashedPostStateSorted::from_reverts(&*provider, 1..=3).unwrap();

        // Verify first occurrences were kept (nonce 1, not 2)
        assert_eq!(sorted.accounts.len(), 2);
        let hashed_addr1 = keccak256(address1);
        let account1 = sorted.accounts.iter().find(|(addr, _)| *addr == hashed_addr1).unwrap();
        assert_eq!(account1.1.as_ref().unwrap().nonce, 1);

        // Ordering guarantees - accounts sorted by hashed address
        assert!(sorted.accounts.windows(2).all(|w| w[0].0 <= w[1].0));

        // Ordering guarantees - storage slots sorted by hashed slot
        for storage in sorted.storages.values() {
            assert!(storage.storage_slots.windows(2).all(|w| w[0].0 <= w[1].0));
        }
    }

    /// Empty block range returns empty state.
    #[test]
    fn from_reverts_empty_range() {
        let factory = create_test_provider_factory();
        let provider = factory.provider_rw().unwrap();

        // Insert data outside the query range
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                100,
                AccountBeforeTx {
                    address: Address::with_last_byte(1),
                    info: Some(Account { nonce: 1, ..Default::default() }),
                },
            )
            .unwrap();

        // Query a range with no data
        let sorted = HashedPostStateSorted::from_reverts(&*provider, 1..=10).unwrap();
        assert!(sorted.accounts.is_empty());
        assert!(sorted.storages.is_empty());
    }

    #[test]
    fn from_reverts_with_hashed_state() {
        let factory = create_test_provider_factory();

        factory.set_storage_settings_cache(StorageSettings::v2());

        let provider = factory.provider_rw().unwrap();

        let address1 = Address::with_last_byte(1);
        let address2 = Address::with_last_byte(2);

        let plain_slot1 = B256::with_last_byte(11);
        let plain_slot2 = B256::with_last_byte(22);
        let hashed_slot1 = keccak256(plain_slot1);
        let hashed_slot2 = keccak256(plain_slot2);

        {
            let sf = factory.static_file_provider();

            // Write account changesets to static files (v2 reads from here)
            let mut aw = sf.latest_writer(StaticFileSegment::AccountChangeSets).unwrap();
            aw.append_account_changeset(vec![], 0).unwrap();
            aw.append_account_changeset(
                vec![AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 1, ..Default::default() }),
                }],
                1,
            )
            .unwrap();
            aw.append_account_changeset(
                vec![AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 2, ..Default::default() }),
                }],
                2,
            )
            .unwrap();
            aw.append_account_changeset(vec![AccountBeforeTx { address: address2, info: None }], 3)
                .unwrap();
            aw.commit().unwrap();

            let mut writer = sf.latest_writer(StaticFileSegment::StorageChangeSets).unwrap();
            writer.append_storage_changeset(vec![], 0).unwrap();
            writer
                .append_storage_changeset(
                    vec![StorageBeforeTx {
                        address: address1,
                        key: plain_slot2,
                        value: U256::from(200),
                    }],
                    1,
                )
                .unwrap();
            writer
                .append_storage_changeset(
                    vec![StorageBeforeTx {
                        address: address1,
                        key: plain_slot1,
                        value: U256::from(100),
                    }],
                    2,
                )
                .unwrap();
            writer
                .append_storage_changeset(
                    vec![StorageBeforeTx {
                        address: address1,
                        key: plain_slot1,
                        value: U256::from(999),
                    }],
                    3,
                )
                .unwrap();
            writer.commit().unwrap();
        }

        let sorted = HashedPostStateSorted::from_reverts(&*provider, 1..=3).unwrap();

        assert_eq!(sorted.accounts.len(), 2);

        let hashed_addr1 = keccak256(address1);
        let hashed_addr2 = keccak256(address2);

        let account1 = sorted.accounts.iter().find(|(addr, _)| *addr == hashed_addr1).unwrap();
        assert_eq!(account1.1.as_ref().unwrap().nonce, 1);

        let account2 = sorted.accounts.iter().find(|(addr, _)| *addr == hashed_addr2).unwrap();
        assert!(account2.1.is_none());

        assert!(sorted.accounts.windows(2).all(|w| w[0].0 <= w[1].0));

        let storage = sorted.storages.get(&hashed_addr1).expect("storage for address1");
        assert_eq!(storage.storage_slots.len(), 2);

        let found_slot1 = storage.storage_slots.iter().find(|(k, _)| *k == hashed_slot1).unwrap();
        assert_eq!(found_slot1.1, U256::from(100));

        let found_slot2 = storage.storage_slots.iter().find(|(k, _)| *k == hashed_slot2).unwrap();
        assert_eq!(found_slot2.1, U256::from(200));

        assert_ne!(hashed_slot1, plain_slot1);
        assert_ne!(hashed_slot2, plain_slot2);

        assert!(storage.storage_slots.windows(2).all(|w| w[0].0 <= w[1].0));
    }

    #[test]
    fn from_reverts_legacy_keccak_hashes_all_keys() {
        let factory = create_test_provider_factory();
        let provider = factory.provider_rw().unwrap();

        let address1 = Address::with_last_byte(1);
        let address2 = Address::with_last_byte(2);
        let plain_slot1 = B256::with_last_byte(11);
        let plain_slot2 = B256::with_last_byte(22);

        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                1,
                AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 10, ..Default::default() }),
                },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                2,
                AccountBeforeTx {
                    address: address2,
                    info: Some(Account { nonce: 20, ..Default::default() }),
                },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::AccountChangeSets>(
                3,
                AccountBeforeTx {
                    address: address1,
                    info: Some(Account { nonce: 99, ..Default::default() }),
                },
            )
            .unwrap();

        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((1, address1)),
                StorageEntry { key: plain_slot1, value: U256::from(100) },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((2, address1)),
                StorageEntry { key: plain_slot2, value: U256::from(200) },
            )
            .unwrap();
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((3, address2)),
                StorageEntry { key: plain_slot1, value: U256::from(300) },
            )
            .unwrap();

        let sorted = HashedPostStateSorted::from_reverts(&*provider, 1..=3).unwrap();

        let expected_hashed_addr1 = keccak256(address1);
        let expected_hashed_addr2 = keccak256(address2);
        assert_eq!(sorted.accounts.len(), 2);

        let account1 =
            sorted.accounts.iter().find(|(addr, _)| *addr == expected_hashed_addr1).unwrap();
        assert_eq!(account1.1.as_ref().unwrap().nonce, 10);

        let account2 =
            sorted.accounts.iter().find(|(addr, _)| *addr == expected_hashed_addr2).unwrap();
        assert_eq!(account2.1.as_ref().unwrap().nonce, 20);

        assert!(sorted.accounts.windows(2).all(|w| w[0].0 <= w[1].0));

        let expected_hashed_slot1 = keccak256(plain_slot1);
        let expected_hashed_slot2 = keccak256(plain_slot2);

        assert_ne!(expected_hashed_slot1, plain_slot1);
        assert_ne!(expected_hashed_slot2, plain_slot2);

        let storage1 = sorted.storages.get(&expected_hashed_addr1).expect("storage for address1");
        assert_eq!(storage1.storage_slots.len(), 2);
        assert!(storage1
            .storage_slots
            .iter()
            .any(|(k, v)| *k == expected_hashed_slot1 && *v == U256::from(100)));
        assert!(storage1
            .storage_slots
            .iter()
            .any(|(k, v)| *k == expected_hashed_slot2 && *v == U256::from(200)));
        assert!(storage1.storage_slots.windows(2).all(|w| w[0].0 <= w[1].0));

        let storage2 = sorted.storages.get(&expected_hashed_addr2).expect("storage for address2");
        assert_eq!(storage2.storage_slots.len(), 1);
        assert_eq!(storage2.storage_slots[0].0, expected_hashed_slot1);
        assert_eq!(storage2.storage_slots[0].1, U256::from(300));
    }
}
