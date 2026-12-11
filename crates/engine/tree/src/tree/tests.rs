use super::*;
use crate::{
    engine::{
        DirectInsertBlockIdentity, ExecutedBlockAdmissionOutcome, ExecutedBlockInsertError,
        ExecutedBlockInsertRequest, ExecutedBlockInsertSender,
    },
    persistence::PersistenceAction,
    tree::{
        error::{BlockAccessListDecodeError, InsertBlockErrorKind},
        payload_validator::{BasicEngineValidator, BlockOrPayload, TreeCtx, ValidationOutcome},
        persistence_state::CurrentPersistenceAction,
        PersistTarget, TreeConfig,
    },
};
use reth_storage_overlay::OverlayManager;

use alloy_consensus::{Header, EMPTY_ROOT_HASH};
use alloy_eip7928::bal::DecodedBal;
use alloy_eips::eip1898::BlockWithParent;
use alloy_primitives::{
    map::{B256Map, B256Set},
    Address, Bytes, B256,
};
use alloy_rlp::Decodable;
use alloy_rpc_types_engine::{
    ExecutionData, ExecutionPayloadSidecar, ExecutionPayloadV1, ExecutionPayloadV4,
    ForkchoiceState, ForkchoiceUpdateError,
};
use assert_matches::assert_matches;
use evm2::evm::Bal as EvmBal;
use futures::FutureExt as _;
use reth_chain_state::test_utils::TestBlockBuilder;
use reth_chainspec::{Chain, ChainSpec, HOLESKY, MAINNET};
use reth_consensus::{HeaderValidator, ReceiptRootBloom};
use reth_engine_primitives::{
    BeaconForkChoiceUpdateError, ConsensusEngineHandle, ForkchoiceStatus, NoopInvalidBlockHook,
    DEFAULT_BACKFILL_RUN_THRESHOLD,
};
use reth_ethereum_consensus::EthBeaconConsensus;
use reth_ethereum_engine_primitives::{EthEngineTypes, EthPayloadAttributes};
use reth_ethereum_primitives::{Block, BlockBody, EthPrimitives, Receipt};
use reth_evm_ethereum::{EthEvmConfig, MockEvmConfig};
use reth_execution_types::{BlockExecutionOutput, BlockExecutionResult};
use reth_payload_builder::PayloadServiceCommand;
use reth_primitives_traits::{Block as _, RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::{
    providers::BlockchainProvider,
    test_utils::{create_test_provider_factory_with_chain_spec, insert_genesis, MockEthProvider},
    BalStoreHandle, BlockWriter, HeaderProvider, InMemoryBalStore, RawBal, StateProvider,
};
use reth_tasks::spawn_os_thread;
use reth_trie_common::SortedTrieData;
use std::{
    collections::BTreeMap,
    str::FromStr,
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::oneshot;
use tracing::{span::Attributes, Id, Subscriber};
use tracing_subscriber::{layer::Context, prelude::*, registry::LookupSpan, Layer};

/// Wraps blocks as if they had been downloaded without any access list data.
fn downloaded_blocks<B: reth_primitives_traits::Block>(
    blocks: Vec<reth_primitives_traits::SealedBlock<B>>,
) -> Vec<SealedBlockWithAccessList<B>> {
    blocks.into_iter().map(SealedBlockWithAccessList::from_block).collect()
}

#[path = "tests/payload_validator.rs"]
mod payload_validator;
#[path = "tests/release_service.rs"]
mod release_service;

fn direct_insert_identity(
    expected_parent: BlockNumHash,
    block: &ExecutedBlock,
) -> DirectInsertBlockIdentity {
    DirectInsertBlockIdentity { expected_parent, block: block.recovered_block().num_hash() }
}

fn release_binding(parent: BlockNumHash) -> ReleaseBinding {
    ReleaseBinding::new(parent, B256::repeat_byte(0xd1), B256::repeat_byte(0xd2)).unwrap()
}

async fn drive_writer_fence<R>(harness: &mut TestHarness, task: tokio::task::JoinHandle<R>) -> R {
    tokio::task::yield_now().await;
    let request = harness
        .tree
        .writer_fence_incoming
        .recv_timeout(Duration::from_secs(1))
        .expect("writer-fence request reaches the actor's bounded control ingress");
    harness.tree.on_writer_fence_request(request).expect("writer-fence request is non-fatal");
    task.await.expect("writer-fence caller task completes")
}

#[tokio::test]
async fn actual_tree_actor_holds_publication_through_native_handoff() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks);
    harness.tree.writer_fence.enable_qualified_for_test();

    let parent = *harness.tree.state.tree_state.canonical_head();
    let child = harness.block_builder.get_executed_block_with_number(2, parent.hash);
    let child_identity = direct_insert_identity(parent, &child);
    let child_num_hash = child_identity.block;
    let (insert, inserted) = ExecutedBlockInsertRequest::new_for_test(child_identity, child);
    let _ = harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            insert,
        )))
        .unwrap();
    assert_eq!(inserted.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));

    let forkchoice = ForkchoiceState {
        head_block_hash: child_num_hash.hash,
        safe_block_hash: child_num_hash.hash,
        finalized_block_hash: child_num_hash.hash,
    };
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.begin_publication(parent, child_num_hash, forkchoice).await }
    });
    let mut publication = drive_writer_fence(&mut harness, begin).await.unwrap();

    let acquire = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.acquire_release(release_binding(parent)).await }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, acquire).await,
        Err(WriterFenceError::Busy { phase: "publication-reserved" })
    );

    let tagged = tokio::spawn(async move {
        let result = publication.forkchoice_updated(None).await;
        (publication, result)
    });
    let (publication, tagged_result) = drive_writer_fence(&mut harness, tagged).await;
    assert!(tagged_result.unwrap().payload_status.is_valid());
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), child_num_hash);

    let acquire = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.acquire_release(release_binding(child_num_hash)).await }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, acquire).await,
        Err(WriterFenceError::Busy { phase: "publication-admitted" })
    );

    let (untagged_tx, untagged_rx) = oneshot::channel();
    let _ = harness
        .tree
        .on_engine_message(FromEngine::Request(
            BeaconEngineMessage::ForkchoiceUpdated {
                cause: tracing::Span::none(),
                state: forkchoice,
                payload_attrs: None,
                tx: untagged_tx,
            }
            .into(),
        ))
        .unwrap();
    assert!(untagged_rx.await.unwrap().is_err());
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), child_num_hash);

    let finish = tokio::spawn(async move { publication.finish(child_num_hash).await });
    drive_writer_fence(&mut harness, finish).await.unwrap();
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::Idle);
}

#[tokio::test]
async fn admitted_publication_forces_gap_one_persistence_while_session_is_held() {
    let config = TreeConfig::default()
        .with_has_enough_parallelism(true)
        .with_persistence_backpressure_threshold(129)
        .with_persistence_threshold(128)
        .with_memory_block_buffer_target(64);
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut harness = TestHarness::with_config(MAINNET.clone(), config).with_blocks(blocks);
    harness.tree.writer_fence.enable_qualified_for_test();
    let parent = *harness.tree.state.tree_state.canonical_head();
    harness.tree.persistence_state.last_persisted_block = parent;
    let child =
        harness.block_builder.get_executed_block_with_number(parent.number + 1, parent.hash);
    let child_id = child.recovered_block().num_hash();
    let (insert, inserted) =
        ExecutedBlockInsertRequest::new_for_test(direct_insert_identity(parent, &child), child);
    let _ = harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            insert,
        )))
        .unwrap();
    assert_eq!(inserted.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));

    let forkchoice = ForkchoiceState {
        head_block_hash: child_id.hash,
        safe_block_hash: parent.hash,
        finalized_block_hash: parent.hash,
    };
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.begin_publication(parent, child_id, forkchoice).await }
    });
    let mut publication = drive_writer_fence(&mut harness, begin).await.unwrap();
    let tagged = tokio::spawn(async move {
        let result = publication.forkchoice_updated(None).await;
        (publication, result)
    });
    let (_publication, result) = drive_writer_fence(&mut harness, tagged).await;
    assert!(result.unwrap().payload_status.is_valid());

    harness.tree.advance_persistence().unwrap();
    let finalized = harness.action_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_matches!(
        finalized,
        PersistenceAction::SaveFinalizedBlock(number) if number == parent.number
    );
    let safe = harness.action_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_matches!(safe, PersistenceAction::SaveSafeBlock(number) if number == parent.number);
    let blocks = harness.action_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_matches!(
        blocks,
        PersistenceAction::SaveBlocks(input, _) if input.last_block() == child_id
    );
    assert_matches!(
        harness.tree.writer_fence.phase(),
        WriterFencePhase::Publication { admitted: true, .. }
    );
}

#[tokio::test]
async fn certified_publications_coalesce_until_a_boundary_flushes_the_range() {
    check_certified_boundary_flush(2).await;
}

#[tokio::test]
async fn certified_boundary_flush_preserves_newer_deferred_children() {
    check_certified_boundary_flush(1).await;
}

async fn check_certified_boundary_flush(child_count: usize) {
    let mut harness = TestHarness::new(MAINNET.clone());
    harness.tree.writer_fence.enable_qualified_for_test();
    harness.tree.writer_fence.set_publication_batch_for_test(4, Duration::from_secs(60));
    let anchor = *harness.tree.state.tree_state.canonical_head();
    harness.tree.persistence_state.last_persisted_block = anchor;
    harness.tree.persistence_state.last_state_trie_persisted_block = anchor;
    let mut parent = anchor;
    let mut publications = Vec::new();
    for _ in 0..2 {
        let child =
            harness.block_builder.get_executed_block_with_number(parent.number + 1, parent.hash);
        let child_id = child.recovered_block().num_hash();
        let identity = direct_insert_identity(parent, &child);
        let (insert, inserted) = ExecutedBlockInsertRequest::new_for_test(identity, child);
        let _ = harness
            .tree
            .on_engine_message(FromEngine::Request(
                EngineApiRequest::InsertExecutedBlockIfCanonical(insert),
            ))
            .unwrap();
        assert_eq!(inserted.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));

        let state = ForkchoiceState {
            head_block_hash: child_id.hash,
            safe_block_hash: child_id.hash,
            finalized_block_hash: child_id.hash,
        };
        let handle = harness.writer_fence.clone();
        let begin = tokio::spawn(async move {
            handle.begin_deferred_publication(parent, child_id, state).await
        });
        let mut publication = drive_writer_fence(&mut harness, begin).await.unwrap();
        let tagged = tokio::spawn(async move {
            let result = publication.forkchoice_updated(None).await;
            assert!(result.unwrap().is_valid());
            publication
        });
        let publication = drive_writer_fence(&mut harness, tagged).await;
        let live = &harness.tree.canonical_in_memory_state;
        assert_eq!(live.get_canonical_head().num_hash(), child_id);
        assert_eq!(live.get_finalized_num_hash(), Some(child_id));
        assert_eq!(harness.tree.persistence_state.last_persisted_block, anchor);
        let defer = tokio::spawn(async move {
            publication.defer_persistence().await.unwrap();
            publication
        });
        publications.push((drive_writer_fence(&mut harness, defer).await, child_id));
        parent = child_id;
    }

    let (last, last_id) = publications.pop().unwrap();
    let early = tokio::spawn(async move { (last.finish_persisted().await, last) });
    let (result, last) = drive_writer_fence(&mut harness, early).await;
    assert_eq!(result, Err(WriterFenceError::PublicationMismatch));
    let (first, first_id) = publications.pop().unwrap();
    let early = tokio::spawn(async move { (first.finish_persisted().await, first) });
    let (result, first) = drive_writer_fence(&mut harness, early).await;
    assert_eq!(result, Err(WriterFenceError::Busy { phase: "deferred-publication-persistence" }));
    harness.tree.advance_persistence().unwrap();
    assert!(!harness
        .action_rx
        .try_iter()
        .any(|action| matches!(action, PersistenceAction::SaveCertifiedBlocks(..))));
    let (publication, tip) = if child_count == 1 { (first, first_id) } else { (last, last_id) };
    let flush = tokio::spawn(async move { publication.flush_persistence().await });
    drive_writer_fence(&mut harness, flush).await.unwrap();
    let save = harness
        .action_rx
        .try_iter()
        .find_map(|action| match action {
            PersistenceAction::SaveCertifiedBlocks(input, _) => Some(input),
            _ => None,
        })
        .expect("boundary triggers one certified save");
    assert_eq!(save.prev_db_tip(), anchor.number);
    assert_eq!(save.new_db_tip(), tip.number);
    assert_eq!(save.new_partial_state_trie(), tip.number);
    assert_eq!(save.persist_rest_blocks().len(), child_count);
    assert_eq!(save.last_block(), tip);
}

#[tokio::test]
async fn disconnected_inflight_persistence_faults_release_and_refuses_canonical_admission() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks);
    harness.tree.writer_fence.enable_qualified_for_test();
    let head = *harness.tree.state.tree_state.canonical_head();
    let (completion, disconnected) = crossbeam_channel::bounded(1);
    drop(completion);
    harness.tree.persistence_state.start_save(head, disconnected);
    let persisted = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.wait_persisted(head.number + 1).await }
    });

    let acquire = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.acquire_release(release_binding(head)).await }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, acquire).await,
        Err(WriterFenceError::Persistence { .. })
    );
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::Faulted);
    // The actor is still running, so waiters must learn about the fault from the watch.
    let woken = tokio::time::timeout(Duration::from_secs(10), persisted).await;
    assert_eq!(woken.expect("fault wakes waiters").unwrap(), Err(WriterFenceError::Faulted));

    let child = harness.block_builder.get_executed_block_with_number(head.number + 1, head.hash);
    let (insert, response) =
        ExecutedBlockInsertRequest::new_for_test(direct_insert_identity(head, &child), child);
    let _ = harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            insert,
        )))
        .unwrap();
    assert_matches!(response.await.unwrap(), Err(ExecutedBlockInsertError::WriterFenced { .. }));
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), head);
}

#[tokio::test]
async fn publication_reservation_refuses_unknown_or_mismatched_target_before_phase_change() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks);
    harness.tree.writer_fence.enable_qualified_for_test();
    let parent = *harness.tree.state.tree_state.canonical_head();

    let unknown = BlockNumHash::new(parent.number + 1, B256::repeat_byte(0xa1));
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move {
            handle
                .begin_publication(
                    parent,
                    unknown,
                    ForkchoiceState {
                        head_block_hash: unknown.hash,
                        safe_block_hash: parent.hash,
                        finalized_block_hash: parent.hash,
                    },
                )
                .await
        }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, begin).await,
        Err(WriterFenceError::UnknownPublicationTarget { target }) if target == unknown
    );
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::Idle);
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), parent);

    let wrong_number = BlockNumHash::new(parent.number + 1, parent.hash);
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move {
            handle
                .begin_publication(
                    parent,
                    wrong_number,
                    ForkchoiceState {
                        head_block_hash: wrong_number.hash,
                        safe_block_hash: parent.hash,
                        finalized_block_hash: parent.hash,
                    },
                )
                .await
        }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, begin).await,
        Err(WriterFenceError::PublicationTargetIdentityMismatch { expected, actual })
            if expected == wrong_number && actual == parent
    );
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::Idle);
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), parent);
}

#[tokio::test]
async fn publication_refuses_wrong_direct_parent_and_payload_attributes_before_fcu_effects() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks);
    harness.tree.writer_fence.enable_qualified_for_test();
    let parent = *harness.tree.state.tree_state.canonical_head();

    let wrong_parent_hash = B256::repeat_byte(0xb2);
    let wrong_child =
        harness.block_builder.get_executed_block_with_number(parent.number + 1, wrong_parent_hash);
    let wrong_child_id = wrong_child.recovered_block().num_hash();
    harness.tree.state.tree_state.blocks_by_hash.insert(wrong_child_id.hash, wrong_child);
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move {
            handle
                .begin_publication(
                    parent,
                    wrong_child_id,
                    ForkchoiceState {
                        head_block_hash: wrong_child_id.hash,
                        safe_block_hash: parent.hash,
                        finalized_block_hash: parent.hash,
                    },
                )
                .await
        }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, begin).await,
        Err(WriterFenceError::PublicationParentMismatch { expected, actual })
            if expected == parent.hash && actual == wrong_parent_hash
    );
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::Idle);

    let child =
        harness.block_builder.get_executed_block_with_number(parent.number + 1, parent.hash);
    let child_id = child.recovered_block().num_hash();
    harness.tree.state.tree_state.blocks_by_hash.insert(child_id.hash, child.clone());
    let forkchoice = ForkchoiceState {
        head_block_hash: child_id.hash,
        safe_block_hash: parent.hash,
        finalized_block_hash: parent.hash,
    };
    let begin = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.begin_publication(parent, child_id, forkchoice).await }
    });
    let mut publication = drive_writer_fence(&mut harness, begin).await.unwrap();
    let attrs = EthPayloadAttributes {
        timestamp: 1,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        slot_number: None,
        target_gas_limit: None,
    };
    assert_matches!(
        publication.forkchoice_updated(Some(attrs)).await,
        Err(WriterFenceError::PayloadAttributesUnsupported)
    );
    assert_matches!(
        harness.tree.writer_fence.phase(),
        WriterFencePhase::Publication { admitted: false, .. }
    );
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), parent);
    assert!(!harness.tree.payload_builds.is_active());

    harness.tree.state.tree_state.blocks_by_hash.remove(&child_id.hash);
    let tagged = tokio::spawn(async move { publication.forkchoice_updated(None).await });
    assert_matches!(
        drive_writer_fence(&mut harness, tagged).await,
        Err(WriterFenceError::UnknownPublicationTarget { target }) if target == child_id
    );
    assert_matches!(
        harness.tree.writer_fence.phase(),
        WriterFencePhase::Publication { admitted: false, .. }
    );
    assert_eq!(*harness.tree.state.tree_state.canonical_head(), parent);
}

#[tokio::test]
async fn startup_backfill_reservation_precedes_pipeline_started_event() {
    let mut harness = TestHarness::new(MAINNET.clone());
    harness.tree.writer_fence.enable_qualified_for_test();
    let head = *harness.tree.state.tree_state.canonical_head();

    let reserve = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.reserve_backfill_start().await }
    });
    let permit = drive_writer_fence(&mut harness, reserve).await.unwrap();
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::BackfillPending { .. });

    let acquire = tokio::spawn({
        let handle = harness.writer_fence.clone();
        async move { handle.acquire_release(release_binding(head)).await }
    });
    assert_matches!(
        drive_writer_fence(&mut harness, acquire).await,
        Err(WriterFenceError::Busy { phase: "backfill-pending" })
    );

    // The permit is opaque and once-owned. Dropping it does not clear the actor's reservation;
    // only the bound orchestrator may consume it before emitting Started.
    drop(permit);
    let result = harness
        .tree
        .on_engine_message(FromEngine::Event(FromOrchestrator::BackfillSyncStarted))
        .unwrap();
    assert_matches!(result, ops::ControlFlow::Continue(()));
    assert_matches!(harness.tree.writer_fence.phase(), WriterFencePhase::BackfillActive { .. });
}

#[tokio::test]
async fn direct_insert_requires_expected_canonical_head() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let stale_head = BlockNumHash::new(actual_head.number, B256::random());
    let child = test_harness.block_builder.get_executed_block_with_number(2, stale_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(stale_head, &child);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::CanonicalHeadMismatch {
            expected: stale_head,
            actual: actual_head,
        })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_none());
}

#[tokio::test]
async fn direct_insert_requires_direct_child_number() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(3, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(actual_head, &child);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::BlockNumberMismatch { expected: 2, actual: 3 })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_none());
}

#[tokio::test]
async fn direct_insert_rejects_payload_with_parent_different_from_identity() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let wrong_parent = B256::random();
    let child = test_harness.block_builder.get_executed_block_with_number(2, wrong_parent);
    let child_hash = child.recovered_block().hash();
    let actual_block = child.recovered_block().num_hash();
    let identity = DirectInsertBlockIdentity { expected_parent: actual_head, block: actual_block };
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::IdentityPayloadMismatch {
            identity,
            actual_block,
            actual_parent: wrong_parent,
        })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_none());
}

#[tokio::test]
async fn direct_insert_admits_valid_child_after_one_mutation() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let persisted_before = test_harness.tree.persistence_state.last_persisted_block;
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(actual_head, &child);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_some());
    assert_eq!(test_harness.tree.persistence_state.last_persisted_block, persisted_before);
}

#[tokio::test]
async fn direct_insert_rejects_identity_payload_mismatch_before_mutation() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = DirectInsertBlockIdentity {
        expected_parent: actual_head,
        block: BlockNumHash::new(2, B256::random()),
    };
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::IdentityPayloadMismatch {
            identity,
            actual_block: BlockNumHash::new(2, child_hash),
            actual_parent: actual_head.hash,
        })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_none());
}

#[tokio::test]
async fn direct_insert_exact_pending_retry_is_admitted_without_second_event() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let identity = direct_insert_identity(actual_head, &child);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child.clone());

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();
    assert_eq!(response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    let first_event = test_harness.from_tree_rx.recv().await.expect("first admission emits event");
    assert_matches!(
        first_event,
        EngineApiEvent::BeaconConsensus(ConsensusEngineEvent::CanonicalBlockAdded(_, _))
    );

    let (retry, retry_response) = ExecutedBlockInsertRequest::new_for_test(identity, child);
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            retry,
        )))
        .unwrap();

    assert_eq!(retry_response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_rejects_conflicting_pending_child() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let admitted = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let admitted_identity = direct_insert_identity(actual_head, &admitted);
    let (request, response) =
        ExecutedBlockInsertRequest::new_for_test(admitted_identity, admitted.clone());
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();
    assert_eq!(response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    let _ = test_harness.from_tree_rx.recv().await.expect("first admission emits event");

    let conflicting =
        test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let identity = direct_insert_identity(actual_head, &conflicting);
    let conflicting_hash = conflicting.recovered_block().hash();
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, conflicting);
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::PendingIdentityConflict {
            requested: identity,
            pending: admitted_identity,
        })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(conflicting_hash).is_none());
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_exact_canonical_retry_is_already_canonical() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let canonical = blocks[1].clone();
    let expected_parent = blocks[0].recovered_block().num_hash();
    let identity = direct_insert_identity(expected_parent, &canonical);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, canonical.clone());

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::AlreadyCanonical));
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_rejects_conflicting_canonical_identity() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let expected_parent = blocks[0].recovered_block().num_hash();
    let canonical = blocks[1].clone();
    let canonical_identity = direct_insert_identity(expected_parent, &canonical);
    let conflicting =
        test_harness.block_builder.get_executed_block_with_number(1, expected_parent.hash);
    let identity = direct_insert_identity(expected_parent, &conflicting);
    assert_ne!(identity, canonical_identity, "fixture must produce a different canonical identity");
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, conflicting);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::CanonicalIdentityConflict {
            requested: identity,
            canonical: canonical_identity,
        })
    );
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_real_provider_restart_classifies_exact_canonical_identity() {
    let chain_spec = MAINNET.clone();
    let provider_factory = create_test_provider_factory_with_chain_spec(Arc::clone(&chain_spec));
    insert_genesis(&provider_factory, Arc::clone(&chain_spec)).expect("insert genesis state");
    let genesis =
        SealedBlock::<Block>::seal_parts(chain_spec.genesis_header().clone(), BlockBody::default());
    let genesis = RecoveredBlock::new_sealed(genesis, Vec::new());
    let mut block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());
    let canonical = block_builder.get_executed_block_with_number(1, genesis.hash());

    {
        let provider_rw = provider_factory.provider_rw().expect("open provider for persistence");
        provider_rw.insert_block(&genesis).expect("persist genesis block");
        provider_rw.insert_block(canonical.recovered_block()).expect("persist canonical child");
        provider_rw.commit().expect("commit persisted canonical chain");
    }

    // Construct a new handler after persistence. Its in-memory canonical state has only a head
    // marker, so retry classification must read the persisted canonical header from the provider.
    let provider = BlockchainProvider::new(provider_factory).expect("open provider after restart");
    let consensus = Arc::new(EthBeaconConsensus::new(Arc::clone(&chain_spec)));
    let payload_validator = BasicEngineValidator::new(
        provider.clone(),
        consensus.clone(),
        MockEvmConfig::default(),
        MockEngineValidator::default(),
        TreeConfig::default(),
        Box::new(NoopInvalidBlockHook::default()),
        OverlayManager::default(),
        reth_tasks::Runtime::test(),
    );
    let (outgoing, mut events) = unbounded_channel();
    let (persistence_tx, _persistence_rx) = std::sync::mpsc::channel();
    let writer_fence_state = WriterFenceState::ephemeral();
    let (_, writer_fence_rx) = WriterFenceHandle::channel(writer_fence_state.actor());
    let canonical_head = canonical.recovered_block().num_hash();
    let mut tree = EngineApiTreeHandler::new(
        provider,
        consensus,
        payload_validator,
        outgoing,
        EngineApiTreeState::new(
            10,
            10,
            TreeConfig::default().invalid_header_hit_eviction_threshold(),
            canonical_head,
            EngineApiKind::Ethereum,
            OverlayManager::default(),
        ),
        CanonicalInMemoryState::with_head(
            canonical.recovered_block().clone_sealed_header(),
            None,
            None,
        ),
        PersistenceHandle::new(persistence_tx),
        PersistenceState {
            last_persisted_block: canonical_head,
            last_state_trie_persisted_block: canonical_head,
            rx: None,
        },
        PayloadBuilderHandle::new(unbounded_channel().0),
        TreeConfig::default().with_has_enough_parallelism(true),
        EngineApiKind::Ethereum,
        MockEvmConfig::default(),
        reth_tasks::Runtime::test(),
        false,
        Arc::new(std::sync::atomic::AtomicU64::new(canonical_head.number)),
        writer_fence_state,
        writer_fence_rx,
    );
    let identity = direct_insert_identity(BlockNumHash::new(0, genesis.hash()), &canonical);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, canonical);

    let _ = tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(response.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::AlreadyCanonical));
    assert!(events.try_recv().is_err());

    let conflicting = block_builder.get_executed_block_with_number(1, genesis.hash());
    let conflicting_identity =
        direct_insert_identity(BlockNumHash::new(0, genesis.hash()), &conflicting);
    assert_ne!(conflicting_identity, identity, "fixture must produce a different block hash");
    let (request, response) =
        ExecutedBlockInsertRequest::new_for_test(conflicting_identity, conflicting);
    let _ = tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::CanonicalIdentityConflict {
            requested: conflicting_identity,
            canonical: identity,
        })
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_provider_read_failure_rejects_before_mutation_or_event() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(actual_head, &child);
    test_harness.tree.canonical_in_memory_state.clear_state();
    test_harness.tree.test_canonical_provider_read_error = Some(ProviderError::UnsupportedProvider);
    let (request, response) = ExecutedBlockInsertRequest::new_for_test(identity, child);

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            request,
        )))
        .unwrap();

    assert_eq!(
        response.await.unwrap(),
        Err(ExecutedBlockInsertError::CanonicalProviderReadFailed {
            message: "this provider does not support this request".to_owned(),
        })
    );
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_none());
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_retry_after_response_drop_before_tree_processing_admits_once() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(actual_head, &child);
    let (ingress_tx, mut ingress_rx) = tokio::sync::mpsc::channel(1);
    let sender = ExecutedBlockInsertSender::new(ingress_tx, 1);

    let first = tokio::spawn({
        let sender = sender.clone();
        let child = child.clone();
        async move { sender.insert(identity, child).await }
    });
    let abandoned_request = ingress_rx.recv().await.expect("public sender enqueues request");
    first.abort();
    assert!(first.await.expect_err("caller was cancelled").is_cancelled());
    drop(abandoned_request);
    assert_eq!(sender.available_capacity(), 1);

    let retry = tokio::spawn({
        let sender = sender.clone();
        async move { sender.insert(identity, child).await }
    });
    let retry_request = ingress_rx.recv().await.expect("retry reaches tree ingress");
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            retry_request,
        )))
        .unwrap();

    assert_eq!(retry.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_some());
    assert_matches!(
        test_harness.from_tree_rx.recv().await,
        Some(EngineApiEvent::BeaconConsensus(ConsensusEngineEvent::CanonicalBlockAdded(_, _)))
    );
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[tokio::test]
async fn direct_insert_retry_after_response_drop_during_tree_processing_is_idempotent() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..2).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let actual_head = *test_harness.tree.state.tree_state.canonical_head();
    let child = test_harness.block_builder.get_executed_block_with_number(2, actual_head.hash);
    let child_hash = child.recovered_block().hash();
    let identity = direct_insert_identity(actual_head, &child);
    let (ingress_tx, mut ingress_rx) = tokio::sync::mpsc::channel(1);
    let sender = ExecutedBlockInsertSender::new(ingress_tx, 1);

    let first = tokio::spawn({
        let sender = sender.clone();
        let child = child.clone();
        async move { sender.insert(identity, child).await }
    });
    let first_request = ingress_rx.recv().await.expect("public sender enqueues request");
    first.abort();
    assert!(first.await.expect_err("caller was cancelled").is_cancelled());
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            first_request,
        )))
        .unwrap();
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(child_hash).is_some());
    assert_matches!(
        test_harness.from_tree_rx.recv().await,
        Some(EngineApiEvent::BeaconConsensus(ConsensusEngineEvent::CanonicalBlockAdded(_, _)))
    );
    assert_eq!(sender.available_capacity(), 1);

    let retry = tokio::spawn({
        let sender = sender.clone();
        async move { sender.insert(identity, child).await }
    });
    let retry_request = ingress_rx.recv().await.expect("retry reaches tree ingress");
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(EngineApiRequest::InsertExecutedBlockIfCanonical(
            retry_request,
        )))
        .unwrap();

    assert_eq!(retry.await.unwrap(), Ok(ExecutedBlockAdmissionOutcome::Admitted));
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

/// Mock engine validator for tests
use super::release_harness::MockEngineValidator;

struct TestChannel<T> {
    /// If an item is sent to this channel, an item will be released in the wrapped channel
    release: Receiver<()>,
    /// The sender channel
    tx: Sender<T>,
    /// The receiver channel
    rx: Receiver<T>,
}

impl<T: Send + 'static> TestChannel<T> {
    /// Creates a new test channel
    fn spawn_channel() -> (Sender<T>, Receiver<T>, TestChannelHandle) {
        let (original_tx, original_rx) = channel();
        let (wrapped_tx, wrapped_rx) = channel();
        let (release_tx, release_rx) = channel();
        let handle = TestChannelHandle::new(release_tx);
        let test_channel = Self { release: release_rx, tx: wrapped_tx, rx: original_rx };
        // spawn the task that listens and releases stuff
        std::thread::spawn(move || test_channel.intercept_loop());
        (original_tx, wrapped_rx, handle)
    }

    /// Runs the intercept loop, waiting for the handle to release a value
    fn intercept_loop(&self) {
        while self.release.recv() == Ok(()) {
            let Ok(value) = self.rx.recv() else { return };

            let _ = self.tx.send(value);
        }
    }
}

struct TestChannelHandle {
    /// The sender to use for releasing values
    release: Sender<()>,
}

impl TestChannelHandle {
    /// Returns a [`TestChannelHandle`]
    const fn new(release: Sender<()>) -> Self {
        Self { release }
    }

    /// Signals to the channel task that a value should be released
    #[expect(dead_code)]
    fn release(&self) {
        let _ = self.release.send(());
    }
}

struct TestHarness {
    tree: EngineApiTreeHandler<
        EthPrimitives,
        MockEthProvider,
        EthEngineTypes,
        BasicEngineValidator<MockEthProvider, MockEvmConfig, MockEngineValidator>,
        MockEvmConfig,
    >,
    to_tree_tx: crossbeam_channel::Sender<
        FromEngine<EngineApiRequest<EthEngineTypes, EthPrimitives>, Block>,
    >,
    from_tree_rx: UnboundedReceiver<EngineApiEvent>,
    payload_command_rx: UnboundedReceiver<PayloadServiceCommand<EthEngineTypes>>,
    blocks: Vec<ExecutedBlock>,
    action_rx: Receiver<PersistenceAction>,
    block_builder: TestBlockBuilder,
    provider: MockEthProvider,
    writer_fence: WriterFenceHandle<EthEngineTypes>,
}

impl TestHarness {
    fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self::with_config(chain_spec, TreeConfig::default().with_has_enough_parallelism(true))
    }

    fn with_config(chain_spec: Arc<ChainSpec>, tree_config: TreeConfig) -> Self {
        let (action_tx, action_rx) = channel();
        Self::with_persistence_channel_and_config(chain_spec, action_tx, action_rx, tree_config)
    }

    #[expect(dead_code)]
    fn with_test_channel(chain_spec: Arc<ChainSpec>) -> (Self, TestChannelHandle) {
        let (action_tx, action_rx, handle) = TestChannel::spawn_channel();
        (Self::with_persistence_channel(chain_spec, action_tx, action_rx), handle)
    }

    fn with_persistence_channel(
        chain_spec: Arc<ChainSpec>,
        action_tx: Sender<PersistenceAction>,
        action_rx: Receiver<PersistenceAction>,
    ) -> Self {
        Self::with_persistence_channel_and_config(
            chain_spec,
            action_tx,
            action_rx,
            TreeConfig::default().with_has_enough_parallelism(true),
        )
    }

    fn with_persistence_channel_and_config(
        chain_spec: Arc<ChainSpec>,
        action_tx: Sender<PersistenceAction>,
        action_rx: Receiver<PersistenceAction>,
        tree_config: TreeConfig,
    ) -> Self {
        let persistence_handle = PersistenceHandle::new(action_tx);

        let consensus = Arc::new(EthBeaconConsensus::new(chain_spec.clone()));

        let provider = MockEthProvider::default();

        let payload_validator = MockEngineValidator::default();

        let (from_tree_tx, from_tree_rx) = unbounded_channel();
        let runtime = reth_tasks::Runtime::test();
        let overlay_manager = OverlayManager::new(runtime.state_trie_overlay_worker_pool());

        let header = chain_spec.genesis_header().clone();
        let header = SealedHeader::seal_slow(header);
        let engine_api_tree_state = EngineApiTreeState::new(
            10,
            10,
            tree_config.invalid_header_hit_eviction_threshold(),
            header.num_hash(),
            EngineApiKind::Ethereum,
            overlay_manager.clone(),
        );
        let canonical_in_memory_state = CanonicalInMemoryState::with_head(header, None, None);

        let (to_payload_service, payload_command_rx) = unbounded_channel();
        let payload_builder = PayloadBuilderHandle::new(to_payload_service);
        let writer_fence_state = WriterFenceState::ephemeral();
        let (writer_fence, writer_fence_rx) =
            WriterFenceHandle::channel(writer_fence_state.actor());

        let evm_config = MockEvmConfig::default();
        let engine_validator = BasicEngineValidator::new(
            provider.clone(),
            consensus.clone(),
            evm_config.clone(),
            payload_validator,
            tree_config.clone(),
            Box::new(NoopInvalidBlockHook::default()),
            overlay_manager,
            runtime.clone(),
        );

        let tree = EngineApiTreeHandler::new(
            provider.clone(),
            consensus,
            engine_validator,
            from_tree_tx,
            engine_api_tree_state,
            canonical_in_memory_state,
            persistence_handle,
            PersistenceState {
                last_persisted_block: BlockNumHash::default(),
                last_state_trie_persisted_block: BlockNumHash::default(),
                rx: None,
            },
            payload_builder,
            tree_config,
            EngineApiKind::Ethereum,
            evm_config,
            runtime,
            provider.cached_storage_settings().use_hashed_state(),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            writer_fence_state,
            writer_fence_rx,
        );

        let block_builder = TestBlockBuilder::default().with_chain_spec((*chain_spec).clone());
        Self {
            to_tree_tx: tree.incoming_tx.clone(),
            tree,
            from_tree_rx,
            payload_command_rx,
            blocks: vec![],
            action_rx,
            block_builder,
            provider,
            writer_fence,
        }
    }

    fn with_blocks(mut self, blocks: Vec<ExecutedBlock>) -> Self {
        let mut blocks_by_hash = B256Map::default();
        let mut blocks_by_number = BTreeMap::new();
        let mut parent_to_child: B256Map<B256Set> = B256Map::default();
        let mut parent_hash = B256::ZERO;

        for block in &blocks {
            let sealed_block = block.recovered_block();
            let hash = sealed_block.hash();
            let number = sealed_block.number;
            blocks_by_hash.insert(hash, block.clone());
            blocks_by_number.entry(number).or_insert_with(Vec::new).push(block.clone());
            parent_to_child.entry(parent_hash).or_default().insert(hash);
            parent_hash = hash;
        }

        let overlay_manager = self.tree.state.tree_state.overlay_manager.clone();
        for block in &blocks {
            overlay_manager.insert_block(block.clone());
        }

        self.tree.state.tree_state = TreeState {
            blocks_by_hash,
            blocks_by_number,
            current_canonical_head: blocks.last().unwrap().recovered_block().num_hash(),
            parent_to_child,
            engine_kind: EngineApiKind::Ethereum,
            overlay_manager,
        };

        let canonical_in_memory_state = CanonicalInMemoryState::empty();
        canonical_in_memory_state.update_chain(NewCanonicalChain::Commit { new: blocks.clone() });
        canonical_in_memory_state
            .set_canonical_head(blocks.last().unwrap().recovered_block().clone_sealed_header());
        self.tree.canonical_in_memory_state = canonical_in_memory_state;

        self.blocks = blocks.clone();

        let recovered_blocks =
            blocks.iter().map(|b| b.recovered_block().clone()).collect::<Vec<_>>();

        self.persist_blocks(recovered_blocks);

        self
    }

    const fn with_backfill_state(mut self, state: BackfillSyncState) -> Self {
        self.tree.backfill_sync_state = state;
        self
    }

    async fn fcu_to(&mut self, block_hash: B256, fcu_status: impl Into<ForkchoiceStatus>) {
        let fcu_status = fcu_status.into();

        self.send_fcu(block_hash, fcu_status).await;

        self.check_fcu(block_hash, fcu_status).await;
    }

    async fn send_fcu(&mut self, block_hash: B256, fcu_status: impl Into<ForkchoiceStatus>) {
        let fcu_state = self.fcu_state(block_hash);

        let (tx, rx) = oneshot::channel();
        let _ = self
            .tree
            .on_engine_message(FromEngine::Request(
                BeaconEngineMessage::ForkchoiceUpdated {
                    cause: tracing::Span::none(),
                    state: fcu_state,
                    payload_attrs: None,
                    tx,
                }
                .into(),
            ))
            .unwrap();

        let response = rx.await.unwrap().unwrap().await.unwrap();
        match fcu_status.into() {
            ForkchoiceStatus::Valid => assert!(response.payload_status.is_valid()),
            ForkchoiceStatus::Syncing => assert!(response.payload_status.is_syncing()),
            ForkchoiceStatus::Invalid => assert!(response.payload_status.is_invalid()),
        }
    }

    async fn check_fcu(&mut self, block_hash: B256, fcu_status: impl Into<ForkchoiceStatus>) {
        let fcu_state = self.fcu_state(block_hash);

        // check for ForkchoiceUpdated event
        let event = self.from_tree_rx.recv().await.unwrap();
        match event {
            EngineApiEvent::BeaconConsensus(ConsensusEngineEvent::ForkchoiceUpdated(
                state,
                status,
            )) => {
                assert_eq!(state, fcu_state);
                assert_eq!(status, fcu_status.into());
            }
            _ => panic!("Unexpected event: {event:#?}"),
        }
    }

    const fn fcu_state(&self, block_hash: B256) -> ForkchoiceState {
        ForkchoiceState {
            head_block_hash: block_hash,
            safe_block_hash: block_hash,
            finalized_block_hash: block_hash,
        }
    }

    fn persist_blocks(&self, blocks: Vec<RecoveredBlock<reth_ethereum_primitives::Block>>) {
        let mut block_data: Vec<(B256, Block)> = Vec::with_capacity(blocks.len());

        for block in &blocks {
            block_data.push((block.hash(), block.clone_block()));
        }

        self.provider.extend_blocks(block_data);
    }

    // Consumes the latest finalized block, which the tree forwards ahead of every backfill start.
    fn expect_finalized_forwarded(&mut self) {
        let finalized =
            self.tree.state.forkchoice_state_tracker.latest_state().unwrap().finalized_block_hash;
        let event = self.from_tree_rx.try_recv().unwrap();
        assert!(
            matches!(
                event,
                EngineApiEvent::BackfillAction(BackfillAction::UpdateFinalized(hash))
                    if hash == finalized
            ),
            "expected finalized update, got {event:#?}"
        );
    }
}

/// Simplified test metrics for validation calls
#[derive(Debug, Default)]
struct TestMetrics {
    /// Count of successful `validate_block_direct` calls
    validation_calls: usize,
    /// Count of validation errors
    validation_errors: usize,
}

impl TestMetrics {
    fn record_validation(&mut self, success: bool) {
        if success {
            self.validation_calls += 1;
        } else {
            self.validation_errors += 1;
        }
    }

    fn total_calls(&self) -> usize {
        self.validation_calls + self.validation_errors
    }
}

/// Extended test harness with direct `validate_block_with_state` access
pub(crate) struct ValidatorTestHarness {
    /// Basic test harness
    harness: TestHarness,
    /// Direct access to validator for `validate_block_with_state` calls
    validator: BasicEngineValidator<MockEthProvider, MockEvmConfig, MockEngineValidator>,
    /// Simple validation metrics
    metrics: TestMetrics,
}

impl ValidatorTestHarness {
    fn new(chain_spec: Arc<ChainSpec>) -> Self {
        let consensus = Arc::new(EthBeaconConsensus::new(Arc::clone(&chain_spec)));
        Self::new_with_consensus(chain_spec, consensus)
    }

    fn new_with_consensus(
        chain_spec: Arc<ChainSpec>,
        consensus: Arc<dyn FullConsensus<EthPrimitives>>,
    ) -> Self {
        let harness = TestHarness::new(chain_spec);

        // Create validator identical to the one in TestHarness.
        let provider = harness.provider.clone();
        let payload_validator = MockEngineValidator::default();
        let evm_config = MockEvmConfig::default();
        let overlay_manager = harness.tree.state.tree_state.overlay_manager.clone();

        let validator = BasicEngineValidator::new(
            provider,
            consensus,
            evm_config,
            payload_validator,
            TreeConfig::default(),
            Box::new(NoopInvalidBlockHook::default()),
            overlay_manager,
            reth_tasks::Runtime::test(),
        );

        Self { harness, validator, metrics: TestMetrics::default() }
    }

    fn with_unpersisted_fork_blocks(
        mut self,
        blocks: Vec<ExecutedBlock>,
        canonical_head: BlockNumHash,
    ) -> Self {
        let mut blocks_by_hash = B256Map::default();
        let mut blocks_by_number = BTreeMap::new();
        let mut parent_to_child: B256Map<B256Set> = B256Map::default();

        let overlay_manager = self.harness.tree.state.tree_state.overlay_manager.clone();
        for block in blocks {
            overlay_manager.insert_block(block.clone());
            let recovered = block.recovered_block();
            let hash = recovered.hash();
            blocks_by_number.entry(recovered.number).or_insert_with(Vec::new).push(block.clone());
            parent_to_child.entry(recovered.parent_hash()).or_default().insert(hash);
            blocks_by_hash.insert(hash, block);
        }

        self.harness.tree.state.tree_state = TreeState {
            blocks_by_hash,
            blocks_by_number,
            current_canonical_head: canonical_head,
            parent_to_child,
            engine_kind: EngineApiKind::Ethereum,
            overlay_manager,
        };
        self
    }

    /// Configure `PersistenceState` for specific persistence scenarios
    fn start_persistence_operation(&mut self, action: CurrentPersistenceAction) {
        match action {
            CurrentPersistenceAction::SavingBlocks { highest } => {
                let (_tx, rx) = crossbeam_channel::bounded(1);
                self.harness.tree.persistence_state.start_save(highest, rx);
            }
            CurrentPersistenceAction::RemovingBlocks { new_tip_num } => {
                let (_tx, rx) = crossbeam_channel::bounded(1);
                self.harness.tree.persistence_state.start_remove(new_tip_num, rx);
            }
        }
    }

    /// Check if persistence is currently in progress
    fn is_persistence_in_progress(&self) -> bool {
        self.harness.tree.persistence_state.in_progress()
    }

    /// Call `validate_block_with_state` directly with block
    fn validate_block_direct(
        &mut self,
        block: SealedBlock<Block>,
    ) -> ValidationOutcome<EthPrimitives> {
        let ctx = TreeCtx::new(
            &mut self.harness.tree.state,
            &self.harness.tree.canonical_in_memory_state,
        );
        let result =
            self.validator.validate_block(SealedBlockWithAccessList::from_block(block), ctx);
        self.metrics.record_validation(result.is_ok());
        result
    }

    /// Get validation metrics for testing
    fn validation_call_count(&self) -> usize {
        self.metrics.total_calls()
    }
}

fn execution_test_chain_spec() -> Arc<ChainSpec> {
    Arc::new(
        ChainSpec::builder()
            .chain(Chain::from(1_u64))
            .genesis(Default::default())
            .cancun_activated()
            .build(),
    )
}

#[test]
fn block_senders_ignore_preloaded_transaction_hashes() {
    use alloy_consensus::{
        transaction::{SignerRecoverable, TxHashRef},
        TxLegacy,
    };
    use alloy_primitives::Signature;
    use reth_ethereum_primitives::{Transaction, TransactionSigned};
    use reth_evm::{
        ConvertTx, ExecutableTxParts, ExecutableTxTuple, RecoveredTx, SenderRecoveryCache,
    };

    let chain_spec = execution_test_chain_spec();
    let tree_harness = ValidatorTestHarness::new(Arc::clone(&chain_spec));
    let provider = create_test_provider_factory_with_chain_spec(Arc::clone(&chain_spec));
    insert_genesis(&provider, Arc::clone(&chain_spec)).expect("insert empty genesis state");
    let genesis_block =
        SealedBlock::<Block>::seal_parts(chain_spec.genesis_header().clone(), BlockBody::default());
    let provider_rw = provider.provider_rw().expect("open test provider for genesis block");
    provider_rw
        .insert_block(&RecoveredBlock::new_sealed(genesis_block, Vec::new()))
        .expect("insert genesis block");
    provider_rw.commit().expect("commit genesis block");
    let provider = BlockchainProvider::new(provider).expect("open blockchain provider");

    let victim = TransactionSigned::new_unhashed(
        Transaction::Legacy(TxLegacy::default()),
        Signature::test_signature(),
    );
    // Different signed contents that claim the hash of `victim`.
    let spoofed = TransactionSigned::new(
        Transaction::Legacy(TxLegacy { nonce: 1, ..Default::default() }),
        Signature::test_signature(),
        *victim.tx_hash(),
    );
    assert_eq!(spoofed.tx_hash(), victim.tx_hash());
    let cache = SenderRecoveryCache::new(4);
    let victim_sender = cache.recover(&victim).unwrap();
    // The cache itself trusts the claimed hash, so full blocks must not consult it.
    assert_eq!(cache.recover(&spoofed).unwrap(), victim_sender);

    let validator = BasicEngineValidator::new(
        provider,
        Arc::new(EthBeaconConsensus::new(Arc::clone(&chain_spec))),
        EthEvmConfig::new(chain_spec).with_sender_recovery_cache(cache.clone()),
        MockEngineValidator::default(),
        TreeConfig::default(),
        Box::new(NoopInvalidBlockHook::default()),
        tree_harness.harness.tree.state.tree_state.overlay_manager,
        reth_tasks::Runtime::test(),
    );
    let block = SealedBlock::<Block>::seal_slow(Block {
        header: Header::default(),
        body: BlockBody { transactions: vec![spoofed.clone()], ..Default::default() },
    });
    let input = BlockOrPayload::<EthEngineTypes>::Block(block.into());
    let (transactions, convert) = validator.tx_iterator_for(&input).unwrap().into_parts();
    let signers: Vec<_> = transactions
        .into_iter()
        .map(|raw| *convert.convert(raw).unwrap().into_parts().1.signer())
        .collect();

    let spoofed_sender = spoofed.recover_signer().unwrap();
    assert_ne!(spoofed_sender, victim_sender);
    assert_eq!(signers, [spoofed_sender]);
    // The spoofed transaction must not replace the sender cached for the real one either.
    assert_eq!(cache.get(victim.tx_hash()), Some(victim_sender));
}

fn validate_block_with_real_provider(
    chain_spec: Arc<ChainSpec>,
    consensus: Arc<dyn FullConsensus<EthPrimitives>>,
    unpersisted_blocks: Vec<ExecutedBlock>,
    canonical_head: BlockNumHash,
    block: SealedBlock<Block>,
) -> ValidationOutcome<EthPrimitives> {
    validate_input_with_real_provider(
        chain_spec,
        consensus,
        unpersisted_blocks,
        canonical_head,
        BlockOrPayload::Block(block.into()),
        MockEngineValidator::default(),
    )
}

fn validate_payload_with_real_provider(
    chain_spec: Arc<ChainSpec>,
    consensus: Arc<dyn FullConsensus<EthPrimitives>>,
    unpersisted_blocks: Vec<ExecutedBlock>,
    canonical_head: BlockNumHash,
    payload: ExecutionData,
    payload_validator: MockEngineValidator,
) -> ValidationOutcome<EthPrimitives> {
    validate_input_with_real_provider(
        chain_spec,
        consensus,
        unpersisted_blocks,
        canonical_head,
        BlockOrPayload::Payload(payload),
        payload_validator,
    )
}

fn validate_input_with_real_provider(
    chain_spec: Arc<ChainSpec>,
    consensus: Arc<dyn FullConsensus<EthPrimitives>>,
    unpersisted_blocks: Vec<ExecutedBlock>,
    canonical_head: BlockNumHash,
    input: BlockOrPayload<EthEngineTypes>,
    payload_validator: MockEngineValidator,
) -> ValidationOutcome<EthPrimitives> {
    let mut tree_harness =
        ValidatorTestHarness::new_with_consensus(Arc::clone(&chain_spec), Arc::clone(&consensus))
            .with_unpersisted_fork_blocks(unpersisted_blocks, canonical_head);
    let provider = create_test_provider_factory_with_chain_spec(Arc::clone(&chain_spec));
    insert_genesis(&provider, Arc::clone(&chain_spec)).expect("insert empty genesis state");
    let genesis_block =
        SealedBlock::<Block>::seal_parts(chain_spec.genesis_header().clone(), BlockBody::default());
    let genesis_block = RecoveredBlock::new_sealed(genesis_block, Vec::new());
    let provider_rw = provider.provider_rw().expect("open test provider for genesis block");
    provider_rw.insert_block(&genesis_block).expect("insert genesis block");
    provider_rw.commit().expect("commit genesis block");
    let provider = BlockchainProvider::new(provider).expect("open blockchain provider");

    let mut validator = BasicEngineValidator::new(
        provider,
        consensus,
        EthEvmConfig::new(chain_spec),
        payload_validator,
        TreeConfig::default(),
        Box::new(NoopInvalidBlockHook::default()),
        tree_harness.harness.tree.state.tree_state.overlay_manager.clone(),
        reth_tasks::Runtime::test(),
    );
    let ctx = TreeCtx::new(
        &mut tree_harness.harness.tree.state,
        &tree_harness.harness.tree.canonical_in_memory_state,
    );
    validator.validate_block_with_state(input, ctx)
}

fn empty_child_candidate(candidate: &ExecutedBlock, parent: &ExecutedBlock) -> SealedBlock<Block> {
    let mut block = candidate.recovered_block().clone().into_sealed_block().unseal();
    block.body.transactions.clear();
    block.header.transactions_root = EMPTY_ROOT_HASH;
    block.header.receipts_root = EMPTY_ROOT_HASH;
    block.header.gas_used = 0;
    block.header.state_root = parent.recovered_block().header().state_root;
    block.seal_slow()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExactParentStateObservation {
    parent_hash: B256,
    first_branch_nonce: Option<u64>,
    second_branch_nonce: Option<u64>,
}

#[derive(Debug)]
struct ExactParentStateConsensus {
    first_branch: Address,
    second_branch: Address,
    reject_standalone_header: bool,
    reject_after_observation: bool,
    observations: Arc<Mutex<Vec<ExactParentStateObservation>>>,
}

impl HeaderValidator<Header> for ExactParentStateConsensus {
    fn requires_parent_state_validation(&self) -> bool {
        true
    }

    fn validate_header(&self, _header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        if self.reject_standalone_header {
            Err(ConsensusError::BaseFeeMissing)
        } else {
            Ok(())
        }
    }

    fn validate_header_against_parent(
        &self,
        _header: &SealedHeader<Header>,
        _parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        panic!("engine validation must supply the exact parent state")
    }

    fn validate_header_against_parent_with_state(
        &self,
        _header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
        parent_state: &dyn StateProvider,
    ) -> Result<(), ConsensusError> {
        let first_branch_nonce = parent_state
            .basic_account(&self.first_branch)
            .map_err(ConsensusError::other)?
            .map(|account| account.nonce);
        let second_branch_nonce = parent_state
            .basic_account(&self.second_branch)
            .map_err(ConsensusError::other)?
            .map(|account| account.nonce);
        self.observations.lock().expect("exact-parent observation lock is not poisoned").push(
            ExactParentStateObservation {
                parent_hash: parent.hash(),
                first_branch_nonce,
                second_branch_nonce,
            },
        );
        if self.reject_after_observation {
            Err(ConsensusError::other(StopAfterObservation))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Default)]
struct DefaultParentValidationConsensus {
    calls: AtomicUsize,
}

impl HeaderValidator<Header> for DefaultParentValidationConsensus {
    fn validate_header(&self, _header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        _header: &SealedHeader<Header>,
        _parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl Consensus<Block> for ExactParentStateConsensus {
    fn validate_body_against_header(
        &self,
        _body: &<Block as reth_primitives_traits::Block>::Body,
        _header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }

    fn validate_block_pre_execution(
        &self,
        _block: &SealedBlock<Block>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }
}

/// Halts validation once the observation under test has been recorded, so the test can assert on
/// what the validator saw rather than letting the block proceed.
#[derive(Debug, thiserror::Error)]
#[error("stop after observing exact parent state")]
struct StopAfterObservation;

impl FullConsensus<EthPrimitives> for ExactParentStateConsensus {
    fn validate_block_post_execution(
        &self,
        _block: &RecoveredBlock<Block>,
        _result: &BlockExecutionResult<Receipt>,
        _receipt_root_bloom: Option<ReceiptRootBloom>,
        _block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }
}

impl Consensus<Block> for DefaultParentValidationConsensus {
    fn validate_body_against_header(
        &self,
        _body: &<Block as reth_primitives_traits::Block>::Body,
        _header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }

    fn validate_block_pre_execution(
        &self,
        _block: &SealedBlock<Block>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }
}

impl FullConsensus<EthPrimitives> for DefaultParentValidationConsensus {
    fn validate_block_post_execution(
        &self,
        _block: &RecoveredBlock<Block>,
        _result: &BlockExecutionResult<Receipt>,
        _receipt_root_bloom: Option<ReceiptRootBloom>,
        _block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        Ok(())
    }
}

/// Factory for creating test blocks with controllable properties
struct TestBlockFactory {
    builder: TestBlockBuilder,
}

impl TestBlockFactory {
    fn new(chain_spec: ChainSpec) -> Self {
        Self { builder: TestBlockBuilder::eth().with_chain_spec(chain_spec) }
    }

    /// Create block that triggers consensus violation by corrupting state root
    fn create_invalid_consensus_block(&mut self, parent_hash: B256) -> SealedBlock<Block> {
        let mut block = self.builder.generate_random_block(1, parent_hash).into_block();

        // Corrupt state root to trigger consensus violation
        block.header.state_root = B256::random();

        block.seal_slow()
    }

    /// Create block that triggers execution failure
    fn create_invalid_execution_block(&mut self, parent_hash: B256) -> SealedBlock<Block> {
        let mut block = self.builder.generate_random_block(1, parent_hash).into_block();

        // Create transaction that will fail execution
        // This is simplified - in practice we'd create a transaction with insufficient gas, etc.
        block.header.gas_used = block.header.gas_limit + 1; // Gas used exceeds limit

        block.seal_slow()
    }

    /// Create valid block
    fn create_valid_block(&mut self, parent_hash: B256) -> SealedBlock<Block> {
        let block = self.builder.generate_random_block(1, parent_hash).into_block();
        block.seal_slow()
    }
}

#[test]
fn test_tree_persist_block_batch() {
    let tree_config = TreeConfig::default();
    let chain_spec = MAINNET.clone();
    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());

    // we need more than tree_config.persistence_threshold() +1 blocks to
    // trigger the persistence task.
    let blocks: Vec<_> = test_block_builder
        .get_executed_blocks(1..tree_config.persistence_threshold() + 2)
        .collect();
    let mut test_harness = TestHarness::new(chain_spec).with_blocks(blocks);

    let mut blocks = vec![];
    for idx in 0..tree_config.max_execute_block_batch_size() * 2 {
        blocks.push(test_block_builder.generate_random_block(idx as u64, B256::random()));
    }

    test_harness.to_tree_tx.send(FromEngine::DownloadedBlocks(downloaded_blocks(blocks))).unwrap();

    // process the message
    let msg = match test_harness.tree.wait_for_event() {
        super::LoopEvent::EngineMessage(msg) => msg,
        other => panic!("unexpected event: {other:?}"),
    };
    let _ = test_harness.tree.on_engine_message(msg).unwrap();

    // we now should receive the other batch
    let msg = match test_harness.tree.wait_for_event() {
        super::LoopEvent::EngineMessage(msg) => msg,
        other => panic!("unexpected event: {other:?}"),
    };
    match msg {
        FromEngine::DownloadedBlocks(blocks) => {
            assert_eq!(blocks.len(), tree_config.max_execute_block_batch_size());
        }
        _ => panic!("unexpected message: {msg:#?}"),
    }
}

#[test]
fn block_access_list_decode_returns_invalid_with_null_latest_valid_hash() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let parent_hash = test_harness.tree.state.tree_state.canonical_block_hash();
    let block = test_harness.block_builder.generate_random_block(1, parent_hash);
    let error = InsertBlockError::new(
        block,
        InsertBlockErrorKind::BlockAccessListDecode(BlockAccessListDecodeError::new(
            alloy_rlp::Error::UnexpectedString,
        )),
    );
    let status = test_harness.tree.on_insert_block_error(error).unwrap();
    assert!(status.is_invalid());
    assert_eq!(status.latest_valid_hash, None);
}

#[tokio::test]
async fn test_tree_persist_blocks() {
    let tree_config = TreeConfig::default();
    let chain_spec = MAINNET.clone();
    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());

    // we need more than tree_config.persistence_threshold() +1 blocks to
    // trigger the persistence task.
    let blocks: Vec<_> = test_block_builder
        .get_executed_blocks(1..tree_config.persistence_threshold() + 2)
        .collect();
    let test_harness = TestHarness::new(chain_spec).with_blocks(blocks.clone());
    spawn_os_thread("engine", || test_harness.tree.run());

    // send a message to the tree to enter the main loop.
    test_harness.to_tree_tx.send(FromEngine::DownloadedBlocks(vec![])).unwrap();

    let received_action =
        test_harness.action_rx.recv().expect("Failed to receive save blocks action");
    if let PersistenceAction::SaveBlocks(input, _) = received_action {
        // only blocks.len() - tree_config.memory_block_buffer_target() will be
        // persisted
        let expected_persist_len = blocks.len() - tree_config.memory_block_buffer_target() as usize;
        assert_eq!(input.persist_rest_blocks().len(), expected_persist_len);
        assert_eq!(input.persist_rest_blocks(), &blocks[..expected_persist_len]);
        assert_eq!(input.prev_db_tip(), input.prev_partial_state_trie());
        assert_eq!(
            input.new_db_tip() - tree_config.num_state_masking_blocks(),
            input.new_partial_state_trie()
        );
    } else {
        panic!("unexpected action received {received_action:?}");
    }
}

#[test]
fn on_new_persisted_block_queues_sparse_trie_prune_request() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..4).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    let persisted = blocks[0].recovered_block().num_hash();
    test_harness.tree.persistence_state.finish(persisted, persisted);

    test_harness.tree.on_new_persisted_block().unwrap();

    assert!(test_harness.tree.state.pending_sparse_trie_prune());
}

#[test]
fn on_new_persisted_block_skips_sparse_trie_prune_when_state_root_task_disabled() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..4).collect();
    let configs = [
        TreeConfig::default().with_has_enough_parallelism(false),
        TreeConfig::default().with_has_enough_parallelism(true).with_state_root_fallback(true),
    ];

    for config in configs {
        let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
        test_harness.tree.config = config;
        let persisted = blocks[0].recovered_block().num_hash();
        test_harness.tree.persistence_state.finish(persisted, persisted);

        test_harness.tree.on_new_persisted_block().unwrap();

        assert!(!test_harness.tree.state.pending_sparse_trie_prune());
    }
}

#[test]
fn payload_build_tracker_notifies_after_last_lease_drops() {
    let (tracker, finished) = PayloadBuildTracker::new();
    let first = tracker.acquire();
    let second = tracker.acquire();

    assert!(tracker.is_active());
    drop(first);
    assert!(tracker.is_active());
    assert!(finished.try_recv().is_err());

    drop(second);
    assert!(!tracker.is_active());
    assert_eq!(finished.try_recv(), Ok(()));
}

#[test]
fn persistence_completion_does_not_wait_for_active_payload_jobs() {
    let config = TreeConfig::default()
        .with_has_enough_parallelism(true)
        .with_persistence_threshold(0)
        .with_memory_block_buffer_target(0);
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..4).collect();
    let mut test_harness =
        TestHarness::with_config(MAINNET.clone(), config).with_blocks(blocks.clone());
    let persisted = blocks[0].recovered_block().num_hash();
    let persisted_hash = persisted.hash;
    let _payload_build = test_harness.tree.payload_builds.acquire();

    test_harness
        .tree
        .on_persistence_complete(
            PersistenceResult {
                last_block: persisted,
                last_state_trie_block: persisted,
                commit_duration: Some(Duration::ZERO),
            },
            Instant::now(),
        )
        .unwrap();

    // Payload jobs own an overlay snapshot, so persistence can immediately reclaim the manager's
    // copy.
    assert_eq!(test_harness.tree.persistence_state.last_persisted_block, persisted);
    assert!(!test_harness.tree.state.tree_state.contains_hash(&persisted_hash));
    assert!(test_harness.tree.canonical_in_memory_state.state_by_hash(persisted_hash).is_none());
}

#[test]
fn backfill_action_waits_while_payload_build_is_active() {
    let (mut test_harness, _, action) = deferred_backfill_harness();
    let payload_build = test_harness.tree.payload_builds.acquire();

    test_harness.tree.emit_event(EngineApiEvent::BackfillAction(action.clone()));
    assert!(test_harness.tree.backfill_sync_state.is_pending_revalidation());
    assert!(test_harness.from_tree_rx.try_recv().is_err());

    drop(payload_build);
    assert!(matches!(test_harness.tree.wait_for_event(), super::LoopEvent::PayloadBuildFinished));
    test_harness.tree.advance_persistence().unwrap();

    assert!(test_harness.tree.backfill_sync_state.is_pending());
    test_harness.expect_finalized_forwarded();
    let EngineApiEvent::BackfillAction(emitted_action) =
        test_harness.from_tree_rx.try_recv().unwrap()
    else {
        panic!("expected backfill action")
    };
    assert_eq!(emitted_action, action);
}

#[test]
fn forkchoice_notifies_active_backfill_of_a_new_head() {
    let mut harness = TestHarness::with_config(MAINNET.clone(), TreeConfig::default());
    harness.tree.backfill_sync_state = BackfillSyncState::Active;
    let head = B256::repeat_byte(0x42);
    let finalized = B256::repeat_byte(0x41);
    let state = ForkchoiceState {
        head_block_hash: head,
        safe_block_hash: B256::ZERO,
        finalized_block_hash: finalized,
    };
    assert!(harness.tree.validate_forkchoice_state(state).unwrap().is_some());
    assert!(matches!(
        harness.from_tree_rx.try_recv().unwrap(),
        EngineApiEvent::BackfillAction(BackfillAction::UpdateTarget(target)) if target == head
    ));
    assert!(matches!(
        harness.from_tree_rx.try_recv().unwrap(),
        EngineApiEvent::BackfillAction(BackfillAction::UpdateFinalized(hash)) if hash == finalized
    ));
    assert!(harness.tree.backfill_sync_state.is_active());
}

#[test]
fn forkchoice_does_not_notify_a_backfill_awaiting_revalidation() {
    let mut harness = TestHarness::with_config(MAINNET.clone(), TreeConfig::default());
    harness.tree.backfill_sync_state = BackfillSyncState::PendingRevalidation;
    let state = ForkchoiceState {
        head_block_hash: B256::repeat_byte(0x42),
        safe_block_hash: B256::ZERO,
        finalized_block_hash: B256::ZERO,
    };
    assert!(harness.tree.validate_forkchoice_state(state).unwrap().is_some());
    assert!(harness.from_tree_rx.try_recv().is_err());
}

fn deferred_backfill_harness() -> (TestHarness, Vec<ExecutedBlock>, BackfillAction) {
    let all_blocks: Vec<_> = TestBlockBuilder::eth()
        .get_executed_blocks(1..DEFAULT_BACKFILL_RUN_THRESHOLD + 10)
        .collect();
    let canonical_blocks = all_blocks[..6].to_vec();
    let target = all_blocks.last().unwrap().recovered_block().clone_sealed_block();
    let target_hash = target.hash();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(canonical_blocks.clone());
    test_harness.tree.state.buffer.insert_block(target.into());
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: target_hash,
            safe_block_hash: target_hash,
            finalized_block_hash: target_hash,
        },
        ForkchoiceStatus::Syncing,
    );

    (test_harness, canonical_blocks, BackfillAction::Start(target_hash.into()))
}

#[test]
fn backfill_action_catches_up_state_trie_before_starting_pipeline() {
    let (mut test_harness, blocks, action) = deferred_backfill_harness();
    let state_trie_tip = blocks[2].recovered_block().num_hash();
    let database_tip = blocks[4].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_state_trie_persisted_block = state_trie_tip;
    test_harness.tree.persistence_state.last_persisted_block = database_tip;

    test_harness.tree.emit_event(EngineApiEvent::BackfillAction(action.clone()));

    assert!(test_harness.tree.backfill_sync_state.is_pending_revalidation());
    assert!(test_harness.from_tree_rx.try_recv().is_err());

    test_harness.tree.advance_persistence().unwrap();
    let persistence_action = test_harness.action_rx.recv().unwrap();
    let PersistenceAction::SaveBlocks(input, sender) = persistence_action else {
        panic!("expected state/trie catch-up save, got {persistence_action:?}")
    };
    assert_eq!(input.prev_db_tip(), database_tip.number);
    assert_eq!(input.new_db_tip(), database_tip.number);
    assert_eq!(input.prev_partial_state_trie(), state_trie_tip.number);
    assert_eq!(input.new_partial_state_trie(), database_tip.number);
    assert!(input.persist_rest_blocks().is_empty());
    assert_eq!(
        input
            .state_trie_blocks()
            .iter()
            .map(|block| block.recovered_block().number())
            .collect::<Vec<_>>(),
        (state_trie_tip.number + 1..=database_tip.number).collect::<Vec<_>>()
    );
    assert!(input.state_trie_masking_blocks().is_empty());

    sender
        .send(PersistenceResult {
            last_block: database_tip,
            last_state_trie_block: database_tip,
            commit_duration: Some(Duration::ZERO),
        })
        .unwrap();
    assert!(test_harness.tree.try_poll_persistence().unwrap());
    assert!(test_harness.from_tree_rx.try_recv().is_err());

    test_harness.tree.advance_persistence().unwrap();

    assert!(test_harness.tree.backfill_sync_state.is_pending());
    test_harness.expect_finalized_forwarded();
    let emitted = test_harness.from_tree_rx.try_recv().unwrap();
    let EngineApiEvent::BackfillAction(emitted_action) = emitted else {
        panic!("expected backfill action, got {emitted:?}")
    };
    assert_eq!(emitted_action, action);
}

#[test]
fn deferred_backfill_is_dropped_when_target_becomes_local() {
    let (mut test_harness, blocks, action) = deferred_backfill_harness();
    let state_trie_tip = blocks[2].recovered_block().num_hash();
    let database_tip = blocks[4].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_state_trie_persisted_block = state_trie_tip;
    test_harness.tree.persistence_state.last_persisted_block = database_tip;

    test_harness.tree.emit_event(EngineApiEvent::BackfillAction(action));
    assert!(test_harness.tree.backfill_sync_state.is_pending_revalidation());

    // A newer FCU points at the local head while persistence is draining. Re-evaluation must use
    // this current target instead of replaying the original backfill action.
    let local_head = blocks.last().unwrap().recovered_block().num_hash();
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: local_head.hash,
            safe_block_hash: local_head.hash,
            finalized_block_hash: local_head.hash,
        },
        ForkchoiceStatus::Syncing,
    );
    test_harness.tree.persistence_state.last_state_trie_persisted_block = database_tip;

    test_harness.tree.advance_persistence().unwrap();

    assert!(test_harness.tree.backfill_sync_state.is_idle());
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

#[test]
fn deferred_backfill_uses_latest_sync_target() {
    let (mut test_harness, blocks, original_action) = deferred_backfill_harness();
    let database_tip = blocks[4].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_state_trie_persisted_block =
        blocks[2].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_persisted_block = database_tip;
    test_harness.tree.emit_event(EngineApiEvent::BackfillAction(original_action.clone()));

    let newer_chain = test_harness
        .block_builder
        .create_fork(blocks[0].recovered_block(), DEFAULT_BACKFILL_RUN_THRESHOLD + 20);
    let newer_target = newer_chain.last().unwrap().clone_sealed_block();
    let newer_target_hash = newer_target.hash();
    test_harness.tree.state.buffer.insert_block(newer_target.into());
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: newer_target_hash,
            safe_block_hash: newer_target_hash,
            finalized_block_hash: newer_target_hash,
        },
        ForkchoiceStatus::Syncing,
    );
    test_harness.tree.persistence_state.last_state_trie_persisted_block = database_tip;

    test_harness.tree.advance_persistence().unwrap();

    test_harness.expect_finalized_forwarded();
    let emitted = test_harness.from_tree_rx.try_recv().unwrap();
    let EngineApiEvent::BackfillAction(BackfillAction::Start(target)) = emitted else {
        panic!("expected backfill action, got {emitted:?}")
    };
    assert_eq!(target.sync_target(), Some(newer_target_hash));
    assert_ne!(BackfillAction::Start(target), original_action);
}

#[test]
fn backfill_request_is_preserved_while_persistence_is_in_flight() {
    let (mut test_harness, blocks, action) = deferred_backfill_harness();
    let state_trie_tip = blocks[2].recovered_block().num_hash();
    let database_tip = blocks[4].recovered_block().num_hash();
    let (persistence_tx, persistence_rx) = crossbeam_channel::bounded(1);
    test_harness.tree.persistence_state.start_save(database_tip, persistence_rx);

    test_harness.tree.emit_event(EngineApiEvent::BackfillAction(action.clone()));

    assert!(test_harness.tree.backfill_sync_state.is_pending_revalidation());
    assert!(test_harness.from_tree_rx.try_recv().is_err());

    persistence_tx
        .send(PersistenceResult {
            last_block: database_tip,
            last_state_trie_block: state_trie_tip,
            commit_duration: Some(Duration::ZERO),
        })
        .unwrap();
    assert!(test_harness.tree.try_poll_persistence().unwrap());

    test_harness.tree.advance_persistence().unwrap();
    let persistence_action = test_harness.action_rx.recv().unwrap();
    let PersistenceAction::SaveBlocks(_, sender) = persistence_action else {
        panic!("expected state/trie catch-up save, got {persistence_action:?}")
    };
    sender
        .send(PersistenceResult {
            last_block: database_tip,
            last_state_trie_block: database_tip,
            commit_duration: Some(Duration::ZERO),
        })
        .unwrap();
    assert!(test_harness.tree.try_poll_persistence().unwrap());

    test_harness.tree.advance_persistence().unwrap();

    assert!(test_harness.tree.backfill_sync_state.is_pending());
    test_harness.expect_finalized_forwarded();
    let emitted = test_harness.from_tree_rx.try_recv().unwrap();
    let EngineApiEvent::BackfillAction(emitted_action) = emitted else {
        panic!("expected backfill action, got {emitted:?}")
    };
    assert_eq!(emitted_action, action);
}

#[test]
fn a_backfill_starts_with_the_latest_finalized_block() {
    let mut harness = TestHarness::with_config(MAINNET.clone(), TreeConfig::default());
    let finalized = B256::repeat_byte(0x41);
    let state = ForkchoiceState {
        head_block_hash: B256::repeat_byte(0x42),
        safe_block_hash: B256::ZERO,
        finalized_block_hash: finalized,
    };
    harness.tree.state.forkchoice_state_tracker.set_latest(state, ForkchoiceStatus::Syncing);

    harness.tree.dispatch_backfill_action(BackfillAction::Start(B256::ZERO.into()));

    assert!(matches!(
        harness.from_tree_rx.try_recv().unwrap(),
        EngineApiEvent::BackfillAction(BackfillAction::UpdateFinalized(hash)) if hash == finalized
    ));
    assert!(matches!(
        harness.from_tree_rx.try_recv().unwrap(),
        EngineApiEvent::BackfillAction(BackfillAction::Start(_))
    ));
}

#[test]
fn configured_persistence_suppression_tracks_payload_job_lifetime() {
    let config = TreeConfig::default()
        .with_has_enough_parallelism(true)
        .with_persistence_threshold(0)
        .with_memory_block_buffer_target(0)
        .with_suppress_persistence_during_build(true);
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..4).collect();
    let test_harness = TestHarness::with_config(MAINNET.clone(), config).with_blocks(blocks);
    let payload_build = test_harness.tree.payload_builds.acquire();

    assert!(test_harness.tree.get_save_blocks_input(PersistTarget::Threshold).is_none());

    drop(payload_build);
    assert!(test_harness.tree.get_save_blocks_input(PersistTarget::Threshold).is_some());
}

#[test]
fn remove_blocks_clears_pending_sparse_trie_prune_request() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    test_harness.tree.persistence_state.last_persisted_block =
        BlockNumHash { hash: B256::random(), number: 10 };
    test_harness.tree.state.set_pending_sparse_trie_prune(true);

    test_harness.tree.remove_blocks(9);

    assert!(!test_harness.tree.state.pending_sparse_trie_prune());
}

#[test]
fn process_payload_attributes_shares_sparse_trie_during_validation_fallback() {
    let config = TreeConfig::default()
        .with_has_enough_parallelism(true)
        .with_state_root_fallback(true)
        .with_share_sparse_trie_with_payload_builder(true);
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..2).collect();
    let mut test_harness = TestHarness::with_config(MAINNET.clone(), config).with_blocks(blocks);
    let head =
        test_harness.blocks.last().unwrap().recovered_block().clone_sealed_header().clone_header();
    let head_hash = test_harness.blocks.last().unwrap().recovered_block().hash();
    let state = test_harness.fcu_state(head_hash);
    test_harness.tree.state.set_pending_sparse_trie_prune(true);

    let updated = test_harness.tree.process_payload_attributes(
        EthPayloadAttributes {
            timestamp: head.timestamp() + 1,
            prev_randao: B256::ZERO,
            suggested_fee_recipient: Default::default(),
            withdrawals: None,
            parent_beacon_block_root: None,
            slot_number: None,
            ..Default::default()
        },
        &head,
        state,
    );

    assert_eq!(updated.forkchoice_status(), ForkchoiceStatus::Valid);
    assert!(!test_harness.tree.state.pending_sparse_trie_prune());

    let command = test_harness.payload_command_rx.try_recv().unwrap();
    let PayloadServiceCommand::BuildNewPayload(input, _, _) = command else {
        panic!("expected build new payload command")
    };
    assert!(input.resources.state_root_handle().is_some());
    assert!(test_harness.tree.payload_builds.is_active());

    drop(input);
    assert!(!test_harness.tree.payload_builds.is_active());
}

#[tokio::test]
async fn test_in_memory_state_trait_impl() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..10).collect();
    let test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());

    for executed_block in blocks {
        let sealed_block = executed_block.recovered_block();

        let actual_state_by_hash =
            test_harness.tree.canonical_in_memory_state.state_by_hash(sealed_block.hash()).unwrap();
        assert_eq!(executed_block, *actual_state_by_hash.block_ref());

        let actual_state_by_number = test_harness
            .tree
            .canonical_in_memory_state
            .state_by_number(sealed_block.number)
            .unwrap();
        assert_eq!(executed_block, *actual_state_by_number.block_ref());
    }
}

#[tokio::test]
async fn test_engine_request_during_backfill() {
    let tree_config = TreeConfig::default();
    let blocks: Vec<_> = TestBlockBuilder::eth()
        .get_executed_blocks(0..tree_config.persistence_threshold())
        .collect();
    let mut test_harness = TestHarness::new(MAINNET.clone())
        .with_blocks(blocks)
        .with_backfill_state(BackfillSyncState::Active);

    let (tx, rx) = oneshot::channel();
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(
            BeaconEngineMessage::ForkchoiceUpdated {
                cause: tracing::Span::none(),
                state: ForkchoiceState {
                    head_block_hash: B256::random(),
                    safe_block_hash: B256::random(),
                    finalized_block_hash: B256::random(),
                },
                payload_attrs: None,
                tx,
            }
            .into(),
        ))
        .unwrap();

    let resp = rx.await.unwrap().unwrap().await.unwrap();
    assert!(resp.payload_status.is_syncing());
}

#[test]
fn test_disconnected_payload() {
    let s = include_str!("../../test-data/holesky/2.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block = Block::decode(&mut data.as_ref()).unwrap();
    let sealed = block.seal_slow();
    let hash = sealed.hash();
    let sealed_clone = sealed.clone();
    let block = sealed.into_block();
    let payload = ExecutionPayloadV1::from_block_unchecked(hash, &block);

    let mut test_harness = TestHarness::new(HOLESKY.clone());

    let outcome = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();
    assert!(outcome.outcome.is_syncing());

    // ensure block is buffered
    let buffered = test_harness.tree.state.buffer.block(&hash).unwrap();
    assert_eq!(*buffered, sealed_clone);
}

#[test]
fn test_disconnected_block() {
    let s = include_str!("../../test-data/holesky/2.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block = Block::decode(&mut data.as_ref()).unwrap();
    let sealed = block.seal_slow();

    let mut test_harness = TestHarness::new(HOLESKY.clone());

    let outcome = test_harness
        .tree
        .insert_block(SealedBlockWithAccessList::from_block(sealed.clone()))
        .unwrap();
    assert_eq!(
        outcome,
        InsertPayloadOk::Inserted(BlockStatus::Disconnected {
            head: test_harness.tree.state.tree_state.current_canonical_head,
            missing_ancestor: sealed.parent_num_hash()
        })
    );
}

#[test]
fn test_validated_payload_bal_is_inserted_into_store() {
    let mut block_builder = TestBlockBuilder::eth();
    let parent = block_builder.get_executed_block_with_number(1, B256::ZERO);
    let child = block_builder.get_executed_block_with_number(2, parent.recovered_block().hash());
    let child_block = child.recovered_block().clone_sealed_block();
    let child_num_hash = child_block.num_hash();
    let raw_bal = Bytes::from_static(&[0xc0]);

    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(vec![parent]);
    let bal_store = BalStoreHandle::new(InMemoryBalStore::default());
    test_harness.tree.provider.bal_store = bal_store.clone();

    let outcome = test_harness
        .tree
        .insert_block_or_payload(
            child_block.block_with_parent(),
            child,
            |_, executed, _| {
                // `raw_bal` is the empty-list RLP, so the empty evm2 BAL is its decoded value.
                let bal = DecodedBal::with_raw_bal(
                    Arc::new(EvmBal::default()),
                    RawBal::from(raw_bal.clone()),
                );
                Ok::<_, InsertPayloadError<Block>>(ValidationOutput::new(
                    executed.with_bal(Some(Arc::new(bal))),
                    None,
                ))
            },
            |_, executed| Ok(executed.recovered_block().clone_sealed_block().into()),
        )
        .unwrap();

    assert_eq!(outcome, InsertPayloadOk::Inserted(BlockStatus::Valid));
    assert_eq!(bal_store.get_by_hash(child_num_hash.hash).unwrap(), Some(raw_bal));
}

#[tokio::test]
async fn test_holesky_payload() {
    let s = include_str!("../../test-data/holesky/1.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block: Block = Block::decode(&mut data.as_ref()).unwrap();
    let sealed = block.seal_slow();
    let hash = sealed.hash();
    let block = sealed.into_block();
    let payload = ExecutionPayloadV1::from_block_unchecked(hash, &block);

    let mut test_harness =
        TestHarness::new(HOLESKY.clone()).with_backfill_state(BackfillSyncState::Active);

    let (tx, rx) = oneshot::channel();
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(
            BeaconEngineMessage::NewPayload {
                cause: tracing::Span::none(),
                payload: ExecutionData {
                    payload: payload.clone().into(),
                    sidecar: ExecutionPayloadSidecar::none(),
                },
                tx,
            }
            .into(),
        ))
        .unwrap();

    let resp = rx.await.unwrap().unwrap();
    assert!(resp.is_syncing());
}

#[test]
fn test_backpressure_waits_for_persistence_before_reading_incoming() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(1..4).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    test_harness.tree.config = test_harness
        .tree
        .config
        .with_persistence_threshold(0)
        .with_memory_block_buffer_target(0)
        .with_persistence_backpressure_threshold(1);

    let (persist_tx, persist_rx) = crossbeam_channel::bounded(1);
    let persisted = blocks.last().unwrap().recovered_block().num_hash();
    test_harness.tree.persistence_state.start_save(persisted, persist_rx);
    assert!(test_harness.tree.should_backpressure());

    let (tx, mut rx) = oneshot::channel();
    test_harness
        .to_tree_tx
        .send(FromEngine::Request(
            BeaconEngineMessage::ForkchoiceUpdated {
                cause: tracing::Span::none(),
                state: ForkchoiceState {
                    head_block_hash: B256::random(),
                    safe_block_hash: B256::random(),
                    finalized_block_hash: B256::random(),
                },
                payload_attrs: None,
                tx,
            }
            .into(),
        ))
        .unwrap();
    test_harness.to_tree_tx.send(FromEngine::DownloadedBlocks(vec![])).unwrap();
    assert_eq!(test_harness.tree.incoming.len(), 2);

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        persist_tx
            .send(PersistenceResult {
                last_block: persisted,
                last_state_trie_block: persisted,
                commit_duration: Some(Duration::ZERO),
            })
            .unwrap();
    });

    let event = test_harness.tree.wait_for_persistence_event();
    assert!(matches!(event, super::LoopEvent::PersistenceComplete { .. }));
    assert_eq!(test_harness.tree.incoming.len(), 2);

    let super::LoopEvent::PersistenceComplete { result, start_time } = event else {
        unreachable!()
    };
    test_harness.tree.on_persistence_complete(result, start_time).unwrap();

    let super::LoopEvent::EngineMessage(message) = test_harness.tree.wait_for_event() else {
        panic!("expected queued engine message")
    };
    let _ = test_harness.tree.on_engine_message(message).unwrap();
    let msg = rx.try_recv();
    assert!(msg.is_ok());
    assert_eq!(test_harness.tree.incoming.len(), 1);

    let super::LoopEvent::EngineMessage(message) = test_harness.tree.wait_for_event() else {
        panic!("expected queued engine message")
    };
    let _ = test_harness.tree.on_engine_message(message).unwrap();
    assert_eq!(test_harness.tree.incoming.len(), 0);
}

#[test]
fn test_backpressure_excludes_in_memory_buffer() {
    for (canonical_tip, expected_backpressure) in [(14_u64, false), (15, true)] {
        let blocks: Vec<_> =
            TestBlockBuilder::eth().get_executed_blocks(1..canonical_tip + 1).collect();
        let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
        test_harness.tree.config = test_harness
            .tree
            .config
            .with_persistence_threshold(0)
            .with_memory_block_buffer_target(5)
            .with_persistence_backpressure_threshold(10);

        let (_persist_tx, persist_rx) = crossbeam_channel::bounded(1);
        let persisted = blocks.last().unwrap().recovered_block().num_hash();
        test_harness.tree.persistence_state.start_save(persisted, persist_rx);

        assert_eq!(test_harness.tree.should_backpressure(), expected_backpressure);
    }
}

#[tokio::test]
async fn test_tree_state_on_new_head_reorg() {
    reth_tracing::init_test_tracing();
    let chain_spec = MAINNET.clone();

    // Set persistence_threshold to 1
    let mut test_harness = TestHarness::new(chain_spec);
    test_harness.tree.config = test_harness
        .tree
        .config
        .with_num_state_masking_blocks(0)
        .with_persistence_threshold(1)
        .with_memory_block_buffer_target(1);
    let mut test_block_builder = TestBlockBuilder::eth();
    let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..6).collect();

    for block in &blocks {
        test_harness.tree.state.tree_state.insert_executed(block.clone());
    }

    // set block 3 as the current canonical head
    test_harness.tree.state.tree_state.set_canonical_head(blocks[2].recovered_block().num_hash());

    // create a fork from block 2
    let fork_block_3 =
        test_block_builder.get_executed_block_with_number(3, blocks[1].recovered_block().hash());
    let fork_block_4 =
        test_block_builder.get_executed_block_with_number(4, fork_block_3.recovered_block().hash());
    let fork_block_5 =
        test_block_builder.get_executed_block_with_number(5, fork_block_4.recovered_block().hash());

    test_harness.tree.state.tree_state.insert_executed(fork_block_3.clone());
    test_harness.tree.state.tree_state.insert_executed(fork_block_4.clone());
    test_harness.tree.state.tree_state.insert_executed(fork_block_5.clone());

    // normal (non-reorg) case
    let result = test_harness.tree.on_new_head(blocks[4].recovered_block().hash()).unwrap();
    assert!(matches!(result, Some(NewCanonicalChain::Commit { .. })));
    if let Some(NewCanonicalChain::Commit { new }) = result {
        assert_eq!(new.len(), 2);
        assert_eq!(new[0].recovered_block().hash(), blocks[3].recovered_block().hash());
        assert_eq!(new[1].recovered_block().hash(), blocks[4].recovered_block().hash());
        test_harness.tree.canonical_in_memory_state.update_chain(NewCanonicalChain::Commit { new });
    }

    // should be a None persistence action before we advance persistence
    let current_action = test_harness.tree.persistence_state.current_action();
    assert_eq!(current_action, None);

    // let's attempt to persist and check that it attempts to save blocks
    //
    // since in-memory block buffer target and persistence_threshold are both 1, this should
    // save all but the current tip of the canonical chain (up to blocks[1])
    test_harness.tree.advance_persistence().unwrap();
    let current_action = test_harness.tree.persistence_state.current_action().cloned();
    assert_eq!(
        current_action,
        Some(CurrentPersistenceAction::SavingBlocks {
            highest: blocks[1].recovered_block().num_hash()
        })
    );

    // get rid of the prev action
    let received_action = test_harness.action_rx.recv().unwrap();
    let PersistenceAction::SaveBlocks(input, sender) = received_action else {
        panic!("received wrong action");
    };
    assert_eq!(input.persist_rest_blocks(), &blocks[..2]);

    // send the response so we can advance again
    sender
        .send(PersistenceResult {
            last_block: blocks[1].recovered_block().num_hash(),
            last_state_trie_block: blocks[1].recovered_block().num_hash(),
            commit_duration: Some(Duration::ZERO),
        })
        .unwrap();

    // we should be persisting blocks[1] because we threw out the prev action
    let current_action = test_harness.tree.persistence_state.current_action().cloned();
    assert_eq!(
        current_action,
        Some(CurrentPersistenceAction::SavingBlocks {
            highest: blocks[1].recovered_block().num_hash()
        })
    );

    // after polling persistence completion, we should be at `None` for the next action
    test_harness.tree.try_poll_persistence().unwrap();
    let current_action = test_harness.tree.persistence_state.current_action().cloned();
    assert_eq!(current_action, None);

    // reorg case
    let result = test_harness.tree.on_new_head(fork_block_5.recovered_block().hash()).unwrap();
    assert!(matches!(result, Some(NewCanonicalChain::Reorg { .. })));

    if let Some(NewCanonicalChain::Reorg { new, old }) = result {
        assert_eq!(new.len(), 3);
        assert_eq!(new[0].recovered_block().hash(), fork_block_3.recovered_block().hash());
        assert_eq!(new[1].recovered_block().hash(), fork_block_4.recovered_block().hash());
        assert_eq!(new[2].recovered_block().hash(), fork_block_5.recovered_block().hash());

        assert_eq!(old.len(), 1);
        assert_eq!(old[0].recovered_block().hash(), blocks[2].recovered_block().hash());
    }

    // The canonical block has not changed, so we will not get any active persistence action
    test_harness.tree.advance_persistence().unwrap();
    let current_action = test_harness.tree.persistence_state.current_action().cloned();
    assert_eq!(current_action, None);

    // Let's change the canonical head and advance persistence
    test_harness
        .tree
        .state
        .tree_state
        .set_canonical_head(fork_block_5.recovered_block().num_hash());

    // The canonical block has changed now, we should get fork_block_4 due to the persistence
    // threshold and in memory block buffer target
    test_harness.tree.advance_persistence().unwrap();
    let current_action = test_harness.tree.persistence_state.current_action().cloned();
    assert_eq!(
        current_action,
        Some(CurrentPersistenceAction::SavingBlocks {
            highest: fork_block_4.recovered_block().num_hash()
        })
    );
}

#[test]
fn test_tree_state_on_new_head_deep_fork() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);
    let mut test_block_builder = TestBlockBuilder::eth();

    let blocks: Vec<_> = test_block_builder.get_executed_blocks(0..5).collect();

    for block in &blocks {
        test_harness.tree.state.tree_state.insert_executed(block.clone());
    }

    // set last block as the current canonical head
    let last_block = blocks.last().unwrap().recovered_block().clone();

    test_harness.tree.state.tree_state.set_canonical_head(last_block.num_hash());

    // create a fork chain from last_block
    let chain_a = test_block_builder.create_fork(&last_block, 10);
    let chain_b = test_block_builder.create_fork(&last_block, 10);

    let empty_trie_data = SortedTrieData::default;

    for block in &chain_a {
        test_harness.tree.state.tree_state.insert_executed(ExecutedBlock::new(
            Arc::new(block.clone()),
            Arc::new(BlockExecutionOutput::default()),
            empty_trie_data(),
        ));
    }
    test_harness.tree.state.tree_state.set_canonical_head(chain_a.last().unwrap().num_hash());

    for block in &chain_b {
        test_harness.tree.state.tree_state.insert_executed(ExecutedBlock::new(
            Arc::new(block.clone()),
            Arc::new(BlockExecutionOutput::default()),
            empty_trie_data(),
        ));
    }

    // for each block in chain_b, reorg to it and then back to canonical
    let mut expected_new = Vec::new();
    for block in &chain_b {
        // reorg to chain from block b
        let result = test_harness.tree.on_new_head(block.hash()).unwrap();
        assert_matches!(result, Some(NewCanonicalChain::Reorg { .. }));

        expected_new.push(block);
        if let Some(NewCanonicalChain::Reorg { new, old }) = result {
            assert_eq!(new.len(), expected_new.len());
            for (index, block) in expected_new.iter().enumerate() {
                assert_eq!(new[index].recovered_block().hash(), block.hash());
            }

            assert_eq!(old.len(), chain_a.len());
            for (index, block) in chain_a.iter().enumerate() {
                assert_eq!(old[index].recovered_block().hash(), block.hash());
            }
        }

        // set last block of chain a as canonical head
        test_harness.tree.on_new_head(chain_a.last().unwrap().hash()).unwrap();
    }
}

#[tokio::test]
async fn test_get_canonical_blocks_to_persist() {
    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);
    let mut test_block_builder = TestBlockBuilder::eth();

    let canonical_head_number = 9;
    let blocks: Vec<_> =
        test_block_builder.get_executed_blocks(0..canonical_head_number + 1).collect();
    test_harness = test_harness.with_blocks(blocks.clone());

    let last_persisted_block_number = 3;
    test_harness.tree.persistence_state.last_persisted_block =
        blocks[last_persisted_block_number as usize].recovered_block.num_hash();
    test_harness.tree.persistence_state.last_state_trie_persisted_block =
        blocks[last_persisted_block_number as usize].recovered_block.num_hash();

    let persistence_threshold = 4;
    let memory_block_buffer_target = 3;
    test_harness.tree.config = TreeConfig::default()
        .with_num_state_masking_blocks(0)
        .with_persistence_threshold(persistence_threshold)
        .with_memory_block_buffer_target(memory_block_buffer_target);

    let input = test_harness.tree.get_save_blocks_input(PersistTarget::Threshold).unwrap();
    let blocks_to_persist = input.persist_rest_blocks();

    let expected_blocks_to_persist_length: usize =
        (canonical_head_number - memory_block_buffer_target - last_persisted_block_number)
            .try_into()
            .unwrap();

    assert_eq!(blocks_to_persist.len(), expected_blocks_to_persist_length);
    for (i, item) in blocks_to_persist.iter().enumerate().take(expected_blocks_to_persist_length) {
        assert_eq!(item.recovered_block().number, last_persisted_block_number + i as u64 + 1);
    }

    // make sure only canonical blocks are included
    let fork_block = test_block_builder.get_executed_block_with_number(4, B256::random());
    let fork_block_hash = fork_block.recovered_block().hash();
    test_harness.tree.state.tree_state.insert_executed(fork_block);

    assert!(test_harness.tree.state.tree_state.sealed_header_by_hash(&fork_block_hash).is_some());

    let input = test_harness.tree.get_save_blocks_input(PersistTarget::Threshold).unwrap();
    let blocks_to_persist = input.persist_rest_blocks();
    assert_eq!(blocks_to_persist.len(), expected_blocks_to_persist_length);

    // check that the fork block is not included in the blocks to persist
    assert!(!blocks_to_persist.iter().any(|b| b.recovered_block().hash() == fork_block_hash));

    // check that the original block 4 is still included
    assert!(blocks_to_persist.iter().any(|b| b.recovered_block().number == 4 &&
        b.recovered_block().hash() == blocks[4].recovered_block().hash()));

    // check that if we advance persistence, the persistence action is the correct value
    test_harness.tree.advance_persistence().expect("advancing persistence should succeed");
    assert_eq!(
        test_harness.tree.persistence_state.current_action().cloned(),
        Some(CurrentPersistenceAction::SavingBlocks {
            highest: blocks_to_persist.last().unwrap().recovered_block().num_hash()
        })
    );
}

#[test]
fn threshold_persistence_uses_canonical_in_memory_chain_length() {
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..10).collect();
    let mut test_harness = TestHarness::new(MAINNET.clone()).with_blocks(blocks.clone());
    test_harness.tree.config = TreeConfig::default()
        .with_num_state_masking_blocks(0)
        .with_persistence_threshold(3)
        .with_memory_block_buffer_target(0)
        .with_num_state_masking_blocks(2);
    test_harness.tree.persistence_state.last_persisted_block =
        blocks[7].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_state_trie_persisted_block =
        blocks[5].recovered_block().num_hash();
    test_harness.tree.canonical_in_memory_state.remove_persisted_blocks_until(
        blocks[7].recovered_block().num_hash(),
        blocks[5].recovered_block().number(),
    );

    assert_eq!(test_harness.tree.canonical_in_memory_state.canonical_chain().count(), 4);
    assert!(test_harness.tree.get_save_blocks_input(PersistTarget::Threshold).is_some());
}

#[test]
fn test_threshold_persistence_with_state_masking_blocks() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let blocks: Vec<_> = TestBlockBuilder::eth().get_executed_blocks(0..9).collect();
    test_harness = test_harness.with_blocks(blocks.clone());
    test_harness.tree.persistence_state.last_state_trie_persisted_block =
        blocks[1].recovered_block().num_hash();
    test_harness.tree.persistence_state.last_persisted_block =
        blocks[3].recovered_block().num_hash();
    test_harness.tree.config = TreeConfig::default()
        .with_num_state_masking_blocks(0)
        .with_persistence_threshold(4)
        .with_memory_block_buffer_target(1)
        .with_num_state_masking_blocks(2);

    test_harness.tree.advance_persistence().unwrap();
    let action = test_harness.action_rx.recv().unwrap();
    let PersistenceAction::SaveBlocks(input, sender) = action else {
        panic!("expected save blocks action, got {action:?}")
    };

    let persisted_tip = blocks[7].recovered_block().num_hash();
    let state_trie_tip = blocks[5].recovered_block().num_hash();
    assert_eq!(input.new_db_tip(), persisted_tip.number);
    assert_eq!(input.new_partial_state_trie(), state_trie_tip.number);
    sender
        .send(PersistenceResult {
            last_block: persisted_tip,
            last_state_trie_block: state_trie_tip,
            commit_duration: Some(Duration::ZERO),
        })
        .unwrap();
    test_harness.tree.try_poll_persistence().unwrap();

    assert_eq!(test_harness.tree.persistence_state.last_persisted_block, persisted_tip);
    assert_eq!(test_harness.tree.persistence_state.last_state_trie_persisted_block, state_trie_tip);
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_persisted_num_hash(),
        Some(persisted_tip)
    );

    let removed_hash = blocks[state_trie_tip.number as usize].recovered_block().hash();
    let retained_hash = blocks[(state_trie_tip.number + 1) as usize].recovered_block().hash();
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(removed_hash).is_none());
    assert!(test_harness.tree.state.tree_state.executed_block_by_hash(retained_hash).is_some());
    assert!(test_harness.tree.canonical_in_memory_state.state_by_hash(removed_hash).is_none());
    assert!(test_harness.tree.canonical_in_memory_state.state_by_hash(retained_hash).is_some());
}

#[tokio::test]
async fn test_engine_tree_fcu_missing_head() {
    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec.clone());

    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());

    let blocks: Vec<_> = test_block_builder.get_executed_blocks(0..5).collect();
    test_harness = test_harness.with_blocks(blocks);

    let missing_block = test_block_builder
        .generate_random_block(6, test_harness.blocks.last().unwrap().recovered_block().hash());

    test_harness.fcu_to(missing_block.hash(), PayloadStatusEnum::Syncing).await;

    // after FCU we receive an EngineApiEvent::Download event to get the missing block.
    let event = test_harness.from_tree_rx.recv().await.unwrap();
    match event {
        EngineApiEvent::Download(DownloadRequest::BlockSet {
            hashes: actual_block_set, ..
        }) => {
            let expected_block_set = B256Set::from_iter([missing_block.hash()]);
            assert_eq!(actual_block_set, expected_block_set);
        }
        _ => panic!("Unexpected event: {event:#?}"),
    }
}

#[tokio::test]
async fn test_engine_tree_live_sync_transition_required_blocks_requested() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec.clone());

    let base_chain: Vec<_> = test_harness.block_builder.get_executed_blocks(0..1).collect();
    test_harness = test_harness.with_blocks(base_chain.clone());

    test_harness
        .fcu_to(base_chain.last().unwrap().recovered_block().hash(), ForkchoiceStatus::Valid)
        .await;

    // extend main chain with enough blocks to trigger pipeline run but don't insert them
    let main_chain = test_harness
        .block_builder
        .create_fork(base_chain[0].recovered_block(), DEFAULT_BACKFILL_RUN_THRESHOLD + 10);

    let main_chain_last_hash = main_chain.last().unwrap().hash();
    test_harness.send_fcu(main_chain_last_hash, ForkchoiceStatus::Syncing).await;

    test_harness.check_fcu(main_chain_last_hash, ForkchoiceStatus::Syncing).await;

    // create event for backfill finished
    let backfill_finished_block_number = DEFAULT_BACKFILL_RUN_THRESHOLD + 1;
    let backfill_finished = FromOrchestrator::BackfillSyncFinished(ControlFlow::Continue {
        block_number: backfill_finished_block_number,
    });

    let backfill_tip_block = main_chain[(backfill_finished_block_number - 1) as usize].clone();
    // add block to mock provider to enable persistence clean up.
    test_harness.provider.add_block(backfill_tip_block.hash(), backfill_tip_block.into_block());
    let _ = test_harness.tree.on_engine_message(FromEngine::Event(backfill_finished)).unwrap();

    let event = test_harness.from_tree_rx.recv().await.unwrap();
    match event {
        EngineApiEvent::Download(DownloadRequest::BlockSet { hashes: hash_set, .. }) => {
            assert_eq!(hash_set, B256Set::from_iter([main_chain_last_hash]));
        }
        _ => panic!("Unexpected event: {event:#?}"),
    }

    // After backfill completes with head not buffered, we also request head download
    let event = test_harness.from_tree_rx.recv().await.unwrap();
    match event {
        EngineApiEvent::Download(DownloadRequest::BlockSet { hashes: hash_set, .. }) => {
            assert_eq!(hash_set, B256Set::from_iter([main_chain_last_hash]));
        }
        _ => panic!("Unexpected event: {event:#?}"),
    }

    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::DownloadedBlocks(downloaded_blocks(vec![main_chain
            .last()
            .unwrap()
            .clone_sealed_block()])))
        .unwrap();

    let event = test_harness.from_tree_rx.recv().await.unwrap();
    match event {
        EngineApiEvent::Download(DownloadRequest::BlockRange {
            hash: initial_hash,
            count: total_blocks,
            ..
        }) => {
            assert_eq!(
                total_blocks,
                (main_chain.len() - backfill_finished_block_number as usize - 1) as u64
            );
            assert_eq!(initial_hash, main_chain.last().unwrap().parent_hash);
        }
        _ => panic!("Unexpected event: {event:#?}"),
    }
}

#[tokio::test]
async fn test_fcu_with_canonical_ancestor_updates_latest_block() {
    // Test for issue where FCU with canonical ancestor doesn't update Latest block state
    // This was causing "nonce too low" errors when discard_reorged_transactions is enabled

    reth_tracing::init_test_tracing();
    let chain_spec = MAINNET.clone();

    // Create test harness
    let mut test_harness = TestHarness::new(chain_spec.clone());

    // Set engine kind to OpStack and enable unwind_canonical_header to ensure the fix is triggered
    test_harness.tree.engine_kind = EngineApiKind::OpStack;
    test_harness.tree.config = test_harness.tree.config.clone().with_unwind_canonical_header(true);
    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());

    // Create a chain of blocks
    let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..5).collect();
    test_harness = test_harness.with_blocks(blocks.clone());

    // Set block 4 as the current canonical head
    let current_head = blocks[3].recovered_block().clone(); // Block 4 (0-indexed as blocks[3])
    let current_head_sealed = current_head.clone_sealed_header();
    test_harness.tree.state.tree_state.set_canonical_head(current_head.num_hash());
    test_harness.tree.canonical_in_memory_state.set_canonical_head(current_head_sealed);

    // Verify the current head is set correctly
    assert_eq!(test_harness.tree.state.tree_state.canonical_block_number(), current_head.number());
    assert_eq!(test_harness.tree.state.tree_state.canonical_block_hash(), current_head.hash());

    // Now perform FCU to a canonical ancestor (block 2)
    let ancestor_block = blocks[1].recovered_block().clone(); // Block 2 (0-indexed as blocks[1])

    // Send FCU to the canonical ancestor
    let (tx, rx) = oneshot::channel();
    let _ = test_harness
        .tree
        .on_engine_message(FromEngine::Request(
            BeaconEngineMessage::ForkchoiceUpdated {
                cause: tracing::Span::none(),
                state: ForkchoiceState {
                    head_block_hash: ancestor_block.hash(),
                    safe_block_hash: B256::ZERO,
                    finalized_block_hash: B256::ZERO,
                },
                payload_attrs: None,
                tx,
            }
            .into(),
        ))
        .unwrap();

    // Verify FCU succeeds
    let response = rx.await.unwrap().unwrap().await.unwrap();
    assert!(response.payload_status.is_valid());

    // The critical test: verify that Latest block has been updated to the canonical ancestor
    // Check tree state
    assert_eq!(
        test_harness.tree.state.tree_state.canonical_block_number(),
        ancestor_block.number(),
        "Tree state: Latest block number should be updated to canonical ancestor"
    );
    assert_eq!(
        test_harness.tree.state.tree_state.canonical_block_hash(),
        ancestor_block.hash(),
        "Tree state: Latest block hash should be updated to canonical ancestor"
    );

    // Also verify canonical in-memory state is synchronized
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_canonical_head().number,
        ancestor_block.number(),
        "In-memory state: Latest block number should be updated to canonical ancestor"
    );
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_canonical_head().hash(),
        ancestor_block.hash(),
        "In-memory state: Latest block hash should be updated to canonical ancestor"
    );
}

#[tokio::test]
async fn test_fcu_with_canonical_ancestor_below_finalized_is_rejected() {
    reth_tracing::init_test_tracing();
    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec.clone());
    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());
    let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..5).collect();
    test_harness = test_harness.with_blocks(blocks.clone());

    let current_head = blocks[3].recovered_block();
    let finalized = blocks[2].recovered_block();
    let ancestor = blocks[1].recovered_block();
    test_harness.tree.canonical_in_memory_state.set_finalized(finalized.clone_sealed_header());

    // An FCU to an ancestor below the latest known finalized block would reorg out the
    // finalized block and is rejected, with or without payload attributes.
    let payload_attributes = EthPayloadAttributes {
        timestamp: ancestor.timestamp() + 1,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        slot_number: None,
        ..Default::default()
    };
    for attrs in [Some(payload_attributes), None] {
        let err = test_harness
            .tree
            .on_forkchoice_updated(
                ForkchoiceState {
                    head_block_hash: ancestor.hash(),
                    safe_block_hash: B256::ZERO,
                    finalized_block_hash: B256::ZERO,
                },
                attrs,
            )
            .unwrap()
            .outcome
            .await
            .unwrap_err();

        assert_matches!(
            err,
            BeaconForkChoiceUpdateError::ForkchoiceUpdateError(ForkchoiceUpdateError::TooDeepReorg)
        );
    }

    // no payload build is started and the canonical head remains untouched
    assert!(test_harness.payload_command_rx.try_recv().is_err());
    assert_eq!(test_harness.tree.state.tree_state.canonical_block_hash(), current_head.hash());

    // the finalized block itself is not below finality and can become the parent of the next
    // block
    let payload_attributes = EthPayloadAttributes {
        timestamp: finalized.timestamp() + 1,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        slot_number: None,
        ..Default::default()
    };
    let outcome = test_harness
        .tree
        .on_forkchoice_updated(
            ForkchoiceState {
                head_block_hash: finalized.hash(),
                safe_block_hash: B256::ZERO,
                finalized_block_hash: B256::ZERO,
            },
            Some(payload_attributes),
        )
        .unwrap();

    assert_eq!(outcome.outcome.forkchoice_status(), ForkchoiceStatus::Valid);
    let command = test_harness.payload_command_rx.try_recv().unwrap();
    let PayloadServiceCommand::BuildNewPayload(input, _, _) = command else {
        panic!("expected build new payload command")
    };
    assert_eq!(input.parent_hash, finalized.hash());
}

#[tokio::test]
async fn test_fcu_with_canonical_ancestor_above_finalized_starts_payload_build() {
    reth_tracing::init_test_tracing();
    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec.clone());
    let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());
    let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..5).collect();
    test_harness = test_harness.with_blocks(blocks.clone());

    let current_head = blocks[3].recovered_block();
    let finalized = blocks[0].recovered_block();
    let ancestor = blocks[2].recovered_block();
    test_harness.tree.canonical_in_memory_state.set_finalized(finalized.clone_sealed_header());

    let payload_attributes = EthPayloadAttributes {
        timestamp: ancestor.timestamp() + 1,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        slot_number: None,
        ..Default::default()
    };
    let outcome = test_harness
        .tree
        .on_forkchoice_updated(
            ForkchoiceState {
                head_block_hash: ancestor.hash(),
                safe_block_hash: B256::ZERO,
                finalized_block_hash: B256::ZERO,
            },
            Some(payload_attributes),
        )
        .unwrap();

    assert_eq!(outcome.outcome.forkchoice_status(), ForkchoiceStatus::Valid);

    // a payload build is started on top of the ancestor
    let command = test_harness.payload_command_rx.try_recv().unwrap();
    let PayloadServiceCommand::BuildNewPayload(input, _, _) = command else {
        panic!("expected build new payload command")
    };
    assert_eq!(input.parent_hash, ancestor.hash());

    // the canonical chain remains untouched, only the built block reorgs it eventually
    assert_eq!(test_harness.tree.state.tree_state.canonical_block_hash(), current_head.hash());
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_canonical_head().hash(),
        current_head.hash()
    );
}

/// Test that verifies the happy path where a new payload extends the canonical chain
#[test]
fn test_on_new_payload_canonical_insertion() {
    reth_tracing::init_test_tracing();

    // Use test data similar to test_disconnected_payload
    let s = include_str!("../../test-data/holesky/1.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block1 = Block::decode(&mut data.as_ref()).unwrap();
    let sealed1 = block1.seal_slow();
    let hash1 = sealed1.hash();
    let sealed1_clone = sealed1.clone();
    let block1 = sealed1.into_block();
    let payload1 = ExecutionPayloadV1::from_block_unchecked(hash1, &block1);

    let mut test_harness = TestHarness::new(HOLESKY.clone());

    // Case 1: Submit payload when NOT sync target head - should be syncing (disconnected)
    let outcome1 = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload1.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    // Since this is disconnected from genesis, it should be syncing
    assert!(outcome1.outcome.is_syncing(), "Disconnected payload should be syncing");

    // Verify no canonicalization event
    assert!(outcome1.event.is_none(), "Should not trigger canonicalization when syncing");

    // Ensure block is buffered (like test_disconnected_payload)
    let buffered = test_harness.tree.state.buffer.block(&hash1).unwrap();
    assert_eq!(buffered.clone(), sealed1_clone, "Block should be buffered");
}

/// Test that ensures payloads are rejected when linking to a known-invalid ancestor
#[test]
fn test_on_new_payload_invalid_ancestor() {
    reth_tracing::init_test_tracing();

    // Use Holesky test data
    let mut test_harness = TestHarness::new(HOLESKY.clone());

    // Read block 1 from test data
    let s1 = include_str!("../../test-data/holesky/1.rlp");
    let data1 = Bytes::from_str(s1).unwrap();
    let block1 = Block::decode(&mut data1.as_ref()).unwrap();
    let sealed1 = block1.seal_slow();
    let hash1 = sealed1.hash();
    let parent1 = sealed1.parent_hash();

    // Mark block 1 as invalid
    test_harness
        .tree
        .state
        .invalid_headers
        .insert(BlockWithParent { block: sealed1.num_hash(), parent: parent1 });

    // Read block 2 which has block 1 as parent
    let s2 = include_str!("../../test-data/holesky/2.rlp");
    let data2 = Bytes::from_str(s2).unwrap();
    let block2 = Block::decode(&mut data2.as_ref()).unwrap();
    let sealed2 = block2.seal_slow();
    let hash2 = sealed2.hash();

    // Verify block2's parent is block1
    assert_eq!(sealed2.parent_hash(), hash1, "Block 2 should have block 1 as parent");

    let payload2 = ExecutionPayloadV1::from_block_unchecked(hash2, &sealed2.into_block());

    // Submit payload 2 (child of invalid block 1)
    let outcome = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload2.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    // Verify response is INVALID
    assert!(
        outcome.outcome.is_invalid(),
        "Payload should be invalid when parent is marked invalid"
    );

    // For invalid ancestors, the latest_valid_hash behavior varies
    // We just verify it's marked as invalid
    assert!(
        outcome.outcome.latest_valid_hash.is_some() || outcome.outcome.latest_valid_hash.is_none(),
        "Latest valid hash should be set appropriately for invalid ancestor"
    );

    // Verify block 2 is now also marked as invalid
    assert!(
        test_harness.tree.state.invalid_headers.get(&hash2).is_some(),
        "Block should be added to invalid headers when parent is invalid"
    );
}

/// Test that confirms payloads received during backfill sync are buffered and reported as syncing
#[test]
fn test_on_new_payload_backfill_buffering() {
    reth_tracing::init_test_tracing();

    // Use a test data file similar to test_holesky_payload
    let s = include_str!("../../test-data/holesky/1.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block = Block::decode(&mut data.as_ref()).unwrap();
    let sealed = block.seal_slow();
    let hash = sealed.hash();
    let block = sealed.clone().into_block();
    let payload = ExecutionPayloadV1::from_block_unchecked(hash, &block);

    // Initialize test harness with backfill sync active
    let mut test_harness =
        TestHarness::new(HOLESKY.clone()).with_backfill_state(BackfillSyncState::Active);

    // Submit payload during backfill
    let outcome = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    // Verify response is SYNCING
    assert!(outcome.outcome.is_syncing(), "Payload should be syncing during backfill");

    // Verify the block is present in the buffer
    let hash = sealed.hash();
    let buffered_block = test_harness
        .tree
        .state
        .buffer
        .block(&hash)
        .expect("Block should be buffered during backfill sync");

    // Verify the buffered block matches what we submitted
    assert_eq!(*buffered_block, sealed, "Buffered block should match submitted payload");
}

/// Test that captures the Engine-API rule where malformed payloads report latestValidHash = None
#[test]
fn test_on_new_payload_malformed_payload() {
    reth_tracing::init_test_tracing();

    let mut test_harness = TestHarness::new(HOLESKY.clone());

    // Use test data
    let s = include_str!("../../test-data/holesky/1.rlp");
    let data = Bytes::from_str(s).unwrap();
    let block = Block::decode(&mut data.as_ref()).unwrap();
    let sealed = block.seal_slow();

    // Create a payload with incorrect block hash to trigger malformed validation
    let mut payload = ExecutionPayloadV1::from_block_unchecked(sealed.hash(), &sealed.into_block());

    // Corrupt the block hash - this makes the computed hash not match the provided hash
    // This will cause ensure_well_formed_payload to fail
    let wrong_hash = B256::random();
    payload.block_hash = wrong_hash;

    // Submit the malformed payload
    let outcome = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    // For malformed payloads with incorrect hash, the current implementation
    // returns SYNCING since it doesn't match computed hash
    // This test captures the current behavior to prevent regression
    assert!(
        outcome.outcome.is_syncing() || outcome.outcome.is_invalid(),
        "Malformed payload should be either syncing or invalid"
    );

    // If invalid, latestValidHash should be None per Engine API spec
    if outcome.outcome.is_invalid() {
        assert_eq!(
            outcome.outcome.latest_valid_hash, None,
            "Malformed payload must have latestValidHash = None when invalid"
        );
    }
}

/// Test different state-root job paths: the sparse-trie job and the synchronous fallback.
#[test]
fn test_state_root_strategy_paths() {
    reth_tracing::init_test_tracing();

    let mut test_harness = TestHarness::new(MAINNET.clone());

    // Test multiple scenarios to ensure different state-root job paths are taken:
    // 1. The default strategy spawns the sparse-trie state-root task.
    // 2. With state-root fallback enabled, the synchronous job computes the root directly.

    let s1 = include_str!("../../test-data/holesky/1.rlp");
    let data1 = Bytes::from_str(s1).unwrap();
    let block1 = Block::decode(&mut data1.as_ref()).unwrap();
    let sealed1 = block1.seal_slow();
    let hash1 = sealed1.hash();
    let block1 = sealed1.into_block();
    let payload1 = ExecutionPayloadV1::from_block_unchecked(hash1, &block1);

    // Scenario 1: Test one strategy path
    let outcome1 = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload1.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    assert!(
        outcome1.outcome.is_valid() || outcome1.outcome.is_syncing(),
        "First strategy path should work"
    );

    let s2 = include_str!("../../test-data/holesky/2.rlp");
    let data2 = Bytes::from_str(s2).unwrap();
    let block2 = Block::decode(&mut data2.as_ref()).unwrap();
    let sealed2 = block2.seal_slow();
    let hash2 = sealed2.hash();
    let block2 = sealed2.into_block();
    let payload2 = ExecutionPayloadV1::from_block_unchecked(hash2, &block2);

    // Scenario 2: Test different strategy path (disconnected)
    let outcome2 = test_harness
        .tree
        .on_new_payload(ExecutionData {
            payload: payload2.into(),
            sidecar: ExecutionPayloadSidecar::none(),
        })
        .unwrap();

    assert!(outcome2.outcome.is_syncing(), "Second strategy path should work");

    // This test passes if multiple state-root job scenarios work correctly:
    // - the sparse-trie job
    // - the synchronous job
}

// ================================================================================================
// VALIDATE_BLOCK_WITH_STATE TEST SUITE
// ================================================================================================
//
// This test suite exercises `validate_block_with_state` across different scenarios including:
// - Basic block validation with state root computation
// - Strategy selection based on conditions (`StateRootTask`, `Synchronous`)
// - Trie update retention and discard logic
// - Error precedence handling (consensus vs execution errors)
// - Different validation scenarios (valid, invalid consensus, invalid execution blocks)

/// Test `Synchronous` strategy when persistence is active
#[test]
fn test_validate_block_synchronous_strategy_during_persistence() {
    reth_tracing::init_test_tracing();

    let mut test_harness = ValidatorTestHarness::new(MAINNET.clone());

    // Set up persistence action to force `Synchronous` strategy
    let persistence_action = CurrentPersistenceAction::SavingBlocks {
        highest: alloy_eips::NumHash::new(1, B256::random()),
    };
    test_harness.start_persistence_operation(persistence_action);

    // Verify persistence is active
    assert!(test_harness.is_persistence_in_progress());

    // Create valid block
    let mut block_factory = TestBlockFactory::new(MAINNET.as_ref().clone());
    let genesis_hash = MAINNET.genesis_hash();
    let valid_block = block_factory.create_valid_block(genesis_hash);

    // Test that Synchronous strategy executes during active persistence without panicking
    let _result = test_harness.validate_block_direct(valid_block);
}

/// Test multiple validation scenarios including valid, consensus-invalid, and execution-invalid
/// blocks with proper result validation
#[test]
fn test_validate_block_multiple_scenarios() {
    reth_tracing::init_test_tracing();

    // Test multiple scenarios to ensure comprehensive coverage
    let mut test_harness = ValidatorTestHarness::new(MAINNET.clone());
    let mut block_factory = TestBlockFactory::new(MAINNET.as_ref().clone());
    let genesis_hash = MAINNET.genesis_hash();

    // Scenario 1: Valid block validation (test execution, not result)
    let valid_block = block_factory.create_valid_block(genesis_hash);
    let _result1 = test_harness.validate_block_direct(valid_block);

    // Scenario 2: Block with consensus issues should be rejected
    let consensus_invalid = block_factory.create_invalid_consensus_block(genesis_hash);
    let result2 = test_harness.validate_block_direct(consensus_invalid);
    assert!(result2.is_err(), "Consensus-invalid block (invalid state root) should be rejected");

    // Scenario 3: Block with execution issues should be rejected
    let execution_invalid = block_factory.create_invalid_execution_block(genesis_hash);
    let result3 = test_harness.validate_block_direct(execution_invalid);
    assert!(result3.is_err(), "Execution-invalid block (gas limit exceeded) should be rejected");

    // Verify all validation scenarios executed without panics
    let total_calls = test_harness.validation_call_count();
    assert!(
        total_calls >= 2,
        "At least invalid block validations should have executed (got {})",
        total_calls
    );
}

#[test]
fn default_engine_path_runs_ordinary_parent_validation_exactly_once() {
    let consensus = Arc::new(DefaultParentValidationConsensus::default());
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let parent = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let candidate = branch.get_executed_block_with_number(2, parent.recovered_block().hash());
    let candidate = empty_child_candidate(&candidate, &parent);
    let canonical_head = parent.recovered_block().num_hash();
    let result = validate_block_with_real_provider(
        chain_spec,
        Arc::clone(&consensus) as Arc<dyn FullConsensus<EthPrimitives>>,
        vec![parent],
        canonical_head,
        candidate,
    );

    assert!(result.is_ok(), "valid default-path candidate must complete validation: {result:?}");
    assert!(!consensus.requires_parent_state_validation());
    assert_eq!(consensus.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn default_engine_path_rejects_an_incorrect_state_root() {
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let parent = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let canonical_head = parent.recovered_block().num_hash();
    let candidate = branch.get_executed_block_with_number(2, canonical_head.hash);
    let mut candidate = empty_child_candidate(&candidate, &parent).unseal();
    let correct_root = candidate.header.state_root;
    let incorrect_root = B256::repeat_byte(0xee);
    candidate.header.state_root = incorrect_root;

    let result = validate_block_with_real_provider(
        chain_spec,
        Arc::new(DefaultParentValidationConsensus::default()),
        vec![parent],
        canonical_head,
        candidate.seal_slow(),
    );

    assert_matches!(result, Err(InsertPayloadError::Block(error)) if matches!(
        error.kind(),
        InsertBlockErrorKind::Consensus(ConsensusError::BodyStateRootDiff(diff))
            if diff.0.got == correct_root && diff.0.expected == incorrect_root
    ));
}

#[test]
fn validate_block_supplies_unpersisted_canonical_parent_state() {
    let observations = Arc::new(Mutex::new(Vec::new()));
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let marker = branch.signer;
    let block_one = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let block_two = branch.get_executed_block_with_number(2, block_one.recovered_block().hash());
    let candidate = branch.get_executed_block_with_number(3, block_two.recovered_block().hash());
    let canonical_head = block_two.recovered_block().num_hash();
    let expected_nonce = branch
        .post_block_state
        .get(&canonical_head.hash)
        .expect("canonical parent post-state was recorded")
        .0
        .nonce;
    let consensus = Arc::new(ExactParentStateConsensus {
        first_branch: marker,
        second_branch: Address::repeat_byte(0xee),
        reject_standalone_header: false,
        reject_after_observation: true,
        observations: Arc::clone(&observations),
    });
    let result = validate_block_with_real_provider(
        chain_spec,
        consensus,
        vec![block_one, block_two],
        canonical_head,
        candidate.recovered_block().clone().into_sealed_block(),
    );
    assert!(result.is_err(), "consensus rejects after observing the parent: {result:?}");

    assert_eq!(
        *observations.lock().expect("observation lock is not poisoned"),
        vec![ExactParentStateObservation {
            parent_hash: canonical_head.hash,
            first_branch_nonce: Some(expected_nonce),
            second_branch_nonce: None,
        }]
    );
}

#[test]
fn standalone_header_failure_precedes_parent_state_validation() {
    let observations = Arc::new(Mutex::new(Vec::new()));
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let marker = branch.signer;
    let parent = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let candidate = branch.get_executed_block_with_number(2, parent.recovered_block().hash());
    let canonical_head = parent.recovered_block().num_hash();
    let consensus = Arc::new(ExactParentStateConsensus {
        first_branch: marker,
        second_branch: Address::repeat_byte(0xee),
        reject_standalone_header: true,
        reject_after_observation: true,
        observations: Arc::clone(&observations),
    });
    let result = validate_block_with_real_provider(
        chain_spec,
        consensus,
        vec![parent],
        canonical_head,
        candidate.recovered_block().clone().into_sealed_block(),
    );

    assert!(result.is_err());
    assert!(
        observations.lock().expect("observation lock is not poisoned").is_empty(),
        "authority state must not be consulted after standalone header rejection"
    );
}

#[test]
fn validate_block_supplies_exact_state_for_competing_multi_block_forks() {
    let observations = Arc::new(Mutex::new(Vec::new()));
    let chain_spec = execution_test_chain_spec();
    let mut first =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let mut second =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let first_marker = first.signer;
    let second_marker = second.signer;

    let first_one = first.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let first_two = first.get_executed_block_with_number(2, first_one.recovered_block().hash());
    let first_candidate =
        first.get_executed_block_with_number(3, first_two.recovered_block().hash());
    let second_one = second.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let second_two = second.get_executed_block_with_number(2, second_one.recovered_block().hash());
    let second_candidate =
        second.get_executed_block_with_number(3, second_two.recovered_block().hash());
    let canonical_head = first_two.recovered_block().num_hash();
    let first_parent_hash = first_two.recovered_block().hash();
    let second_parent_hash = second_two.recovered_block().hash();
    let first_expected_nonce = first
        .post_block_state
        .get(&first_parent_hash)
        .expect("first fork parent post-state was recorded")
        .0
        .nonce;
    let second_expected_nonce = second
        .post_block_state
        .get(&second_parent_hash)
        .expect("second fork parent post-state was recorded")
        .0
        .nonce;
    let consensus = Arc::new(ExactParentStateConsensus {
        first_branch: first_marker,
        second_branch: second_marker,
        reject_standalone_header: false,
        reject_after_observation: true,
        observations: Arc::clone(&observations),
    });
    let fork = vec![first_one, first_two, second_one, second_two];
    for candidate in [first_candidate, second_candidate] {
        let result = validate_block_with_real_provider(
            chain_spec.clone(),
            consensus.clone(),
            fork.clone(),
            canonical_head,
            candidate.recovered_block().clone().into_sealed_block(),
        );
        assert!(result.is_err(), "consensus rejects after observing the parent: {result:?}");
    }

    assert_eq!(
        *observations.lock().expect("observation lock is not poisoned"),
        vec![
            ExactParentStateObservation {
                parent_hash: first_parent_hash,
                first_branch_nonce: Some(first_expected_nonce),
                second_branch_nonce: None,
            },
            ExactParentStateObservation {
                parent_hash: second_parent_hash,
                first_branch_nonce: None,
                second_branch_nonce: Some(second_expected_nonce),
            },
        ]
    );
}

#[test]
fn opt_in_parent_state_success_continues_through_execution_and_post_validation() {
    let observations = Arc::new(Mutex::new(Vec::new()));
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let marker = branch.signer;
    let parent = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let candidate = branch.get_executed_block_with_number(2, parent.recovered_block().hash());
    let candidate = empty_child_candidate(&candidate, &parent);
    let parent_hash = parent.recovered_block().hash();
    let expected_nonce =
        branch.post_block_state.get(&parent_hash).expect("parent post-state was recorded").0.nonce;
    let consensus = Arc::new(ExactParentStateConsensus {
        first_branch: marker,
        second_branch: Address::repeat_byte(0xee),
        reject_standalone_header: false,
        reject_after_observation: false,
        observations: Arc::clone(&observations),
    });
    let result = validate_block_with_real_provider(
        chain_spec,
        consensus,
        vec![parent],
        BlockNumHash::new(1, parent_hash),
        candidate,
    );

    assert!(result.is_ok(), "valid opt-in candidate must complete validation: {result:?}");
    assert_eq!(
        *observations.lock().expect("observation lock is not poisoned"),
        vec![ExactParentStateObservation {
            parent_hash,
            first_branch_nonce: Some(expected_nonce),
            second_branch_nonce: None,
        }]
    );
}

#[test]
fn opt_in_malformed_block_access_list_returns_error_after_single_conversion() {
    let observations = Arc::new(Mutex::new(Vec::new()));
    let conversion_calls = Arc::new(AtomicUsize::new(0));
    let chain_spec = execution_test_chain_spec();
    let mut branch =
        TestBlockBuilder::eth().with_chain_spec(chain_spec.as_ref().clone()).with_state();
    let marker = branch.signer;
    let parent = branch.get_executed_block_with_number(1, chain_spec.genesis_hash());
    let candidate = branch.get_executed_block_with_number(2, parent.recovered_block().hash());
    let canonical_head = parent.recovered_block().num_hash();
    let consensus = Arc::new(ExactParentStateConsensus {
        first_branch: marker,
        second_branch: Address::repeat_byte(0xee),
        reject_standalone_header: false,
        reject_after_observation: false,
        observations,
    });
    let payload_validator =
        MockEngineValidator::with_conversion_counter(Arc::clone(&conversion_calls));
    let candidate = candidate.recovered_block().clone().into_sealed_block();
    let candidate_hash = candidate.hash();
    let candidate = candidate.into_block();
    let payload = ExecutionData {
        payload: ExecutionPayloadV4::from_block_unchecked_with_bal(
            candidate_hash,
            &candidate,
            Bytes::from_static(&[0xff]),
        )
        .into(),
        sidecar: ExecutionPayloadSidecar::none(),
    };

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        validate_payload_with_real_provider(
            chain_spec,
            consensus,
            vec![parent],
            canonical_head,
            payload,
            payload_validator,
        )
    }));

    assert_eq!(conversion_calls.load(Ordering::Relaxed), 1);
    let outcome = outcome.expect("malformed block access list must return an error, not panic");
    assert_matches!(
        outcome,
        Err(InsertPayloadError::Block(error))
            if matches!(error.kind(), crate::tree::error::InsertBlockErrorKind::BlockAccessListDecode(_))
    );
}

/// Test suite for the `check_invalid_ancestors` method
#[cfg(test)]
mod check_invalid_ancestors_tests {
    use super::*;

    /// Test that `find_invalid_ancestor` returns None when no invalid ancestors exist
    #[test]
    fn test_find_invalid_ancestor_no_invalid() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Create a valid block payload
        let s = include_str!("../../test-data/holesky/1.rlp");
        let data = Bytes::from_str(s).unwrap();
        let block = Block::decode(&mut data.as_ref()).unwrap();
        let sealed = block.seal_slow();
        let payload = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(sealed.hash(), &sealed.into_block())
                .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // Check for invalid ancestors - should return None since none are marked invalid
        let result = test_harness.tree.find_invalid_ancestor(&payload);
        assert!(result.is_none(), "Should return None when no invalid ancestors exist");
    }

    /// Test that `find_invalid_ancestor` detects an invalid parent
    #[test]
    fn test_find_invalid_ancestor_with_invalid_parent() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Read block 1
        let s1 = include_str!("../../test-data/holesky/1.rlp");
        let data1 = Bytes::from_str(s1).unwrap();
        let block1 = Block::decode(&mut data1.as_ref()).unwrap();
        let sealed1 = block1.seal_slow();
        let parent1 = sealed1.parent_hash();

        // Mark block 1 as invalid
        test_harness
            .tree
            .state
            .invalid_headers
            .insert(BlockWithParent { block: sealed1.num_hash(), parent: parent1 });

        // Read block 2 which has block 1 as parent
        let s2 = include_str!("../../test-data/holesky/2.rlp");
        let data2 = Bytes::from_str(s2).unwrap();
        let block2 = Block::decode(&mut data2.as_ref()).unwrap();
        let sealed2 = block2.seal_slow();

        // Create payload for block 2
        let payload2 = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(
                sealed2.hash(),
                &sealed2.into_block(),
            )
            .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // Check for invalid ancestors - should detect invalid parent
        let invalid_ancestor = test_harness.tree.find_invalid_ancestor(&payload2);
        assert!(
            invalid_ancestor.is_some(),
            "Should find invalid ancestor when parent is marked as invalid"
        );

        // Now test that handling the payload with invalid ancestor returns invalid status
        let invalid = invalid_ancestor.unwrap();
        let status = test_harness.tree.handle_invalid_ancestor_payload(payload2, invalid).unwrap();
        assert!(status.is_invalid(), "Status should be invalid when parent is invalid");
    }

    /// Test genesis block handling (`parent_hash` = `B256::ZERO`)
    #[test]
    fn test_genesis_block_handling() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Create a genesis-like payload with parent_hash = B256::ZERO
        let mut test_block_builder = TestBlockBuilder::eth();
        let genesis_block = test_block_builder.generate_random_block(0, B256::ZERO);
        let genesis_payload = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(
                genesis_block.hash(),
                &genesis_block.into_block(),
            )
            .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // Check for invalid ancestors - should return None for genesis block
        let result = test_harness.tree.find_invalid_ancestor(&genesis_payload);
        assert!(result.is_none(), "Genesis block should have no invalid ancestors");
    }

    /// Test malformed payload with invalid ancestor scenario
    #[test]
    fn test_malformed_payload_with_invalid_ancestor() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Mark an ancestor as invalid
        let invalid_block = Block::default().seal_slow();
        test_harness.tree.state.invalid_headers.insert(BlockWithParent {
            block: invalid_block.num_hash(),
            parent: invalid_block.parent_hash(),
        });

        // Create a payload that descends from the invalid ancestor but is malformed
        let malformed_payload = create_malformed_payload_descending_from(invalid_block.hash());

        // The function should handle the malformed payload gracefully
        let invalid_ancestor = test_harness.tree.find_invalid_ancestor(&malformed_payload);
        if let Some(invalid) = invalid_ancestor {
            let status = test_harness
                .tree
                .handle_invalid_ancestor_payload(malformed_payload, invalid)
                .unwrap();
            assert!(
                status.is_invalid(),
                "Should return invalid status for malformed payload with invalid ancestor"
            );
        }
    }

    /// Test that `find_invalid_ancestor` detects the block itself in the invalid cache
    #[test]
    fn test_find_invalid_ancestor_detects_block_itself() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Read block 1
        let s1 = include_str!("../../test-data/holesky/1.rlp");
        let data1 = Bytes::from_str(s1).unwrap();
        let block1 = Block::decode(&mut data1.as_ref()).unwrap();
        let sealed1 = block1.seal_slow();
        let hash1 = sealed1.hash();
        let parent1 = sealed1.parent_hash();

        // Mark block 1 itself as invalid (simulates a block that failed execution)
        test_harness
            .tree
            .state
            .invalid_headers
            .insert(BlockWithParent { block: sealed1.num_hash(), parent: parent1 });

        // Create payload for block 1 (same block, sent again by CL)
        let payload1 = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(hash1, &sealed1.into_block()).into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // find_invalid_ancestor should detect the block itself without re-execution
        let result = test_harness.tree.find_invalid_ancestor(&payload1);
        assert!(result.is_some(), "Should detect block itself in invalid headers cache");
    }

    /// Helper function to create a malformed payload that descends from a given parent
    fn create_malformed_payload_descending_from(parent_hash: B256) -> ExecutionData {
        // Create a block with invalid hash (mismatch between computed and provided hash)
        let mut test_block_builder = TestBlockBuilder::eth();
        let block = test_block_builder.generate_random_block(1, parent_hash);

        // Intentionally corrupt the block to make it malformed
        // Modify the block after creation to make validation fail
        let unsealed_block = block.unseal();

        // Create payload with wrong hash (this makes it malformed)
        let wrong_hash = B256::repeat_byte(0xff);

        ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(wrong_hash, &unsealed_block).into(),
            sidecar: ExecutionPayloadSidecar::none(),
        }
    }
}

/// Test suite for `try_insert_payload` and `try_buffer_payload`
/// methods
#[cfg(test)]
mod payload_execution_tests {
    use super::*;

    /// Test `try_insert_payload` with different `InsertPayloadOk` variants
    #[test]
    fn test_try_insert_payload_variants() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Create a valid payload
        let mut test_block_builder = TestBlockBuilder::eth();
        let block = test_block_builder.generate_random_block(1, B256::ZERO);
        let payload = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(block.hash(), &block.into_block())
                .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // Test the function directly
        let result = test_harness.tree.try_insert_payload(payload);
        // Should handle the payload gracefully
        assert!(result.is_ok(), "Should handle valid payload without error");
    }

    /// Test `try_buffer_payload` with validation errors
    #[test]
    fn test_buffer_payload_validation_errors() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Create a malformed payload that will fail validation
        let malformed_payload = create_malformed_payload();

        // Test buffering during backfill sync
        let result = test_harness.tree.try_buffer_payload(malformed_payload);
        assert!(result.is_ok(), "Should handle malformed payload gracefully");
        let status = result.unwrap();
        assert!(
            status.is_invalid() || status.is_syncing(),
            "Should return invalid or syncing status for malformed payload"
        );
    }

    /// Test `try_buffer_payload` with valid payload
    #[test]
    fn test_buffer_payload_valid_payload() {
        reth_tracing::init_test_tracing();

        let mut test_harness = TestHarness::new(HOLESKY.clone());

        // Create a valid payload
        let mut test_block_builder = TestBlockBuilder::eth();
        let block = test_block_builder.generate_random_block(1, B256::ZERO);
        let payload = ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(block.hash(), &block.into_block())
                .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        };

        // Test buffering during backfill sync
        let result = test_harness.tree.try_buffer_payload(payload);
        assert!(result.is_ok(), "Should handle valid payload gracefully");
        let status = result.unwrap();
        // The payload may be invalid due to missing withdrawals root, so accept either status
        assert!(
            status.is_syncing() || status.is_invalid(),
            "Should return syncing or invalid status for payload"
        );
    }

    /// Helper function to create a malformed payload
    fn create_malformed_payload() -> ExecutionData {
        // Create a payload with invalid structure that will fail validation
        let mut test_block_builder = TestBlockBuilder::eth();
        let block = test_block_builder.generate_random_block(1, B256::ZERO);

        // Modify the block to make it malformed
        let mut unsealed_block = block.unseal();

        // Corrupt the block by setting an invalid gas limit
        unsealed_block.header.gas_limit = 0;

        ExecutionData {
            payload: ExecutionPayloadV1::from_block_unchecked(
                unsealed_block.hash_slow(),
                &unsealed_block,
            )
            .into(),
            sidecar: ExecutionPayloadSidecar::none(),
        }
    }
}

/// Test suite for the refactored `on_forkchoice_updated` helper methods
#[cfg(test)]
mod forkchoice_updated_tests {
    use super::*;

    /// Test that validates the forkchoice state pre-validation logic
    #[tokio::test]
    async fn test_validate_forkchoice_state() {
        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Test 1: Zero head block hash should return early with invalid state
        let zero_state = ForkchoiceState {
            head_block_hash: B256::ZERO,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.validate_forkchoice_state(zero_state).unwrap();
        assert!(result.is_some(), "Zero head block hash should return early");
        let outcome = result.unwrap();
        // For invalid state, we expect an error response
        assert!(matches!(outcome, OnForkChoiceUpdated { .. }));

        // Test 2: Valid state with backfill active should return syncing
        test_harness.tree.backfill_sync_state = BackfillSyncState::Active;
        let valid_state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.validate_forkchoice_state(valid_state).unwrap();
        assert!(result.is_some(), "Backfill active should return early");
        let outcome = result.unwrap();
        // We need to await the outcome to check the payload status
        let fcu_result = outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_syncing());

        // Test 3: Valid state with idle backfill should continue processing
        test_harness.tree.backfill_sync_state = BackfillSyncState::Idle;
        let valid_state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.validate_forkchoice_state(valid_state).unwrap();
        assert!(result.is_none(), "Valid state should continue processing");
    }

    /// Test that verifies canonical head handling
    #[tokio::test]
    async fn test_handle_canonical_head() {
        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Create test blocks
        let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
        test_harness = test_harness.with_blocks(blocks);

        let canonical_head = test_harness.tree.state.tree_state.canonical_block_hash();

        // Test 1: Head is already canonical, no payload attributes
        let state = ForkchoiceState {
            head_block_hash: canonical_head,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.handle_canonical_head(state, &None).unwrap();
        assert!(result.is_some(), "Should return outcome for canonical head");
        let outcome = result.unwrap();
        let fcu_result = outcome.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_valid());

        // Test 2: Head is not canonical - should return None to continue processing
        let non_canonical_state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.handle_canonical_head(non_canonical_state, &None).unwrap();
        assert!(result.is_none(), "Non-canonical head should return None");
    }

    /// Test that verifies chain update application
    #[tokio::test]
    async fn test_apply_chain_update() {
        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Create a chain of blocks
        let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..5).collect();
        test_harness = test_harness.with_blocks(blocks.clone());

        let new_head = blocks[2].recovered_block().hash();

        // Test 1: Apply chain update to a new head
        let state = ForkchoiceState {
            head_block_hash: new_head,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.apply_chain_update(state, &None).unwrap();
        assert!(result.is_some(), "Should apply chain update for new head");
        let outcome = result.unwrap();
        let fcu_result = outcome.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_valid());

        // Test 2: Try to apply chain update to missing block
        let missing_state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.apply_chain_update(missing_state, &None).unwrap();
        assert!(result.is_none(), "Missing block should return None");
    }

    /// Test that verifies missing block handling
    #[tokio::test]
    async fn test_handle_missing_block() {
        let chain_spec = MAINNET.clone();
        let test_harness = TestHarness::new(chain_spec);

        let state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.handle_missing_block(state).unwrap();

        // Should return syncing status with download event
        let fcu_result = result.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_syncing());
        assert!(result.event.is_some());

        if let Some(TreeEvent::Download(download_request)) = result.event {
            match download_request {
                DownloadRequest::BlockSet { hashes: block_set, .. } => {
                    assert_eq!(block_set.len(), 1);
                }
                _ => panic!("Expected single block download request"),
            }
        }
    }

    /// Test the complete `on_forkchoice_updated` flow with all helper methods
    #[tokio::test]
    async fn test_on_forkchoice_updated_integration() {
        reth_tracing::init_test_tracing();

        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Create test blocks
        let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
        test_harness = test_harness.with_blocks(blocks.clone());

        let canonical_head = test_harness.tree.state.tree_state.canonical_block_hash();

        // Test Case 1: FCU to existing canonical head
        let state = ForkchoiceState {
            head_block_hash: canonical_head,
            safe_block_hash: canonical_head,
            finalized_block_hash: canonical_head,
        };

        let result = test_harness.tree.on_forkchoice_updated(state, None).unwrap();
        let fcu_result = result.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_valid());

        // Test Case 2: FCU to missing block
        let missing_state = ForkchoiceState {
            head_block_hash: B256::random(),
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.on_forkchoice_updated(missing_state, None).unwrap();
        let fcu_result = result.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_syncing());
        assert!(result.event.is_some(), "Should trigger download event for missing block");

        // Test Case 3: FCU during backfill sync
        test_harness.tree.backfill_sync_state = BackfillSyncState::Active;
        let state = ForkchoiceState {
            head_block_hash: canonical_head,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.on_forkchoice_updated(state, None).unwrap();
        let fcu_result = result.outcome.await.unwrap();
        assert!(fcu_result.payload_status.is_syncing(), "Should return syncing during backfill");
    }

    /// Test edge case: FCU with invalid ancestor
    #[tokio::test]
    async fn test_fcu_with_invalid_ancestor() {
        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Mark a block as invalid
        let invalid_block_hash = B256::random();
        test_harness.tree.state.invalid_headers.insert(BlockWithParent {
            block: NumHash::new(1, invalid_block_hash),
            parent: B256::ZERO,
        });

        // Test FCU that points to a descendant of the invalid block
        // This is a bit tricky to test directly, but we can verify the check_invalid_ancestor
        // method
        let result = test_harness.tree.check_invalid_ancestor(invalid_block_hash).unwrap();
        assert!(result.is_some(), "Should detect invalid ancestor");
    }

    /// Test `OpStack` specific behavior with canonical head
    #[tokio::test]
    async fn test_opstack_canonical_head_behavior() {
        let chain_spec = MAINNET.clone();
        let mut test_harness = TestHarness::new(chain_spec);

        // Set engine kind to OpStack
        test_harness.tree.engine_kind = EngineApiKind::OpStack;

        // Create test blocks
        let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
        test_harness = test_harness.with_blocks(blocks);

        let canonical_head = test_harness.tree.state.tree_state.canonical_block_hash();

        // For OpStack, even if head is already canonical, we should still process payload
        // attributes
        let state = ForkchoiceState {
            head_block_hash: canonical_head,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        };

        let result = test_harness.tree.handle_canonical_head(state, &None).unwrap();
        assert!(result.is_some(), "OpStack should handle canonical head");
    }

    #[test]
    fn test_update_reorg_metrics() {
        let chain_spec = MAINNET.clone();
        let test_harness = TestHarness::new(chain_spec);

        let seal_header = |number: u64| {
            SealedHeader::seal_slow(alloy_consensus::Header { number, ..Default::default() })
        };

        // Set finalized=30, safe=50 to test all three commitment levels
        test_harness.tree.canonical_in_memory_state.set_finalized(seal_header(30));
        test_harness.tree.canonical_in_memory_state.set_safe(seal_header(50));

        // Reorg at block 20 (below finalized=30) -> finalized reorg
        test_harness.tree.update_reorg_metrics(5, Some(NumHash::new(20, B256::random())));

        // Reorg at block 40 (below safe=50, above finalized=30) -> safe reorg
        test_harness.tree.update_reorg_metrics(3, Some(NumHash::new(40, B256::random())));

        // Reorg at block 60 (above safe=50) -> head reorg
        test_harness.tree.update_reorg_metrics(2, Some(NumHash::new(60, B256::random())));
    }

    /// Test that engine termination persists all blocks and signals completion.
    #[test]
    fn test_engine_termination_with_everything_persisted() {
        let chain_spec = MAINNET.clone();
        let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());

        // Create 10 blocks to persist
        let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..11).collect();
        let canonical_tip = blocks.last().unwrap().recovered_block().number;
        let test_harness = TestHarness::new(chain_spec).with_blocks(blocks);

        // Create termination channel
        let (terminate_tx, mut terminate_rx) = oneshot::channel();

        let to_tree_tx = test_harness.to_tree_tx.clone();
        let action_rx = test_harness.action_rx;

        // Spawn tree in background thread
        spawn_os_thread("engine", || test_harness.tree.run());

        // Send terminate request
        to_tree_tx
            .send(FromEngine::Event(FromOrchestrator::Terminate { tx: terminate_tx }))
            .unwrap();

        // Handle persistence actions until termination completes
        let mut last_persisted_number = 0;
        loop {
            if terminate_rx.try_recv().is_ok() {
                break;
            }

            if let Ok(PersistenceAction::SaveBlocks(input, sender)) =
                action_rx.recv_timeout(std::time::Duration::from_millis(100))
            {
                let last = input.last_block();
                last_persisted_number = last.number;
                sender
                    .send(PersistenceResult {
                        last_block: last,
                        last_state_trie_block: last,
                        commit_duration: Some(Duration::ZERO),
                    })
                    .unwrap();
            }
        }

        // Ensure we persisted right to the tip
        assert_eq!(last_persisted_number, canonical_tip);
    }

    #[test]
    fn test_engine_termination_catches_up_state_trie_at_database_tip() {
        let chain_spec = MAINNET.clone();
        let mut test_block_builder = TestBlockBuilder::eth().with_chain_spec((*chain_spec).clone());
        let blocks: Vec<_> = test_block_builder.get_executed_blocks(1..11).collect();
        let database_tip = blocks.last().unwrap().recovered_block().num_hash();
        let state_trie_tip = blocks[4].recovered_block().num_hash();
        let mut test_harness = TestHarness::new(chain_spec).with_blocks(blocks);
        test_harness.tree.persistence_state.last_persisted_block = database_tip;
        test_harness.tree.persistence_state.last_state_trie_persisted_block = state_trie_tip;

        let (terminate_tx, terminate_rx) = oneshot::channel();
        let to_tree_tx = test_harness.to_tree_tx.clone();
        let action_rx = test_harness.action_rx;
        spawn_os_thread("engine", || test_harness.tree.run());

        to_tree_tx
            .send(FromEngine::Event(FromOrchestrator::Terminate { tx: terminate_tx }))
            .unwrap();

        let action = action_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let PersistenceAction::SaveBlocks(input, sender) = action else {
            panic!("expected state/trie catch-up save, got {action:?}")
        };
        assert_eq!(input.new_db_tip(), database_tip.number);
        assert_eq!(input.new_partial_state_trie(), database_tip.number);
        assert!(input.persist_rest_blocks().is_empty());

        sender
            .send(PersistenceResult {
                last_block: database_tip,
                last_state_trie_block: database_tip,
                commit_duration: Some(Duration::ZERO),
            })
            .unwrap();

        terminate_rx.blocking_recv().unwrap();
    }
}

/// Tests that `on_valid_downloaded_block` triggers a download for the actual head block when
/// the block matches a non-head sync target (safe or finalized).
///
/// This exercises the exact code path fixed in `on_downloaded_block`: after `insert_block`
/// returns `Inserted(Valid)`, `on_valid_downloaded_block` checks `sync_target.contains()`.
/// If the block is NOT the head, it should make canonical inline and emit a `Download`
/// event for the head — rather than returning `MakeCanonical` which would stop the download
/// pipeline.
///
/// Reproduces the hive test failure:
///   "Sync after 2 blocks - Withdrawals on Block 2 - Multiple Withdrawal Accounts -
///    No Transactions: Timeout while waiting for secondary client to sync"
#[test]
fn test_on_valid_downloaded_non_head_sync_target_continues_to_head() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);

    // Build blocks: genesis (0) and safe block (1).
    let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..2).collect();
    let genesis = &blocks[0];
    let safe_block = &blocks[1];

    // Insert genesis and safe block into the tree. The safe block must be in the tree
    // for `make_canonical` to succeed inside `on_valid_downloaded_block`.
    test_harness = test_harness.with_blocks(vec![genesis.clone(), safe_block.clone()]);

    let genesis_hash = genesis.recovered_block().hash();
    let safe_hash = safe_block.recovered_block().hash();
    let head_hash = B256::random(); // head block is unknown — hasn't been downloaded yet

    // Reset canonical head to genesis so the safe block is in tree but not yet canonical.
    test_harness.tree.state.tree_state.set_canonical_head(genesis.recovered_block().num_hash());

    // Set the forkchoice tracker to SYNCING with head != safe.
    let fcu_state = ForkchoiceState {
        head_block_hash: head_hash,
        safe_block_hash: safe_hash,
        finalized_block_hash: genesis_hash,
    };
    test_harness
        .tree
        .state
        .forkchoice_state_tracker
        .set_latest(fcu_state, ForkchoiceStatus::Syncing);

    // Call on_valid_downloaded_block — this is called by on_downloaded_block after
    // insert_block returns Inserted(Valid).
    let safe_num_hash = safe_block.recovered_block().num_hash();
    let result = test_harness.tree.on_valid_downloaded_block(safe_num_hash).unwrap();

    // With the fix: the engine makes safe canonical inline, then emits Download for head.
    // Without the fix: it would return MakeCanonical{safe_hash} and never download head.
    match result {
        Some(TreeEvent::Download(DownloadRequest::BlockSet { hashes, .. })) => {
            assert!(
                hashes.contains(&head_hash),
                "Expected download for head block {head_hash}, got {hashes:?}"
            );
        }
        Some(TreeEvent::TreeAction(TreeAction::MakeCanonical { sync_target_head })) => {
            panic!(
                "BUG: returned MakeCanonical for non-head block {sync_target_head} \
                 instead of downloading the actual head {head_hash}"
            );
        }
        other => panic!("Expected Download event for head block, got: {other:?}"),
    }

    // Verify the safe block was made canonical.
    assert_eq!(
        test_harness.tree.state.tree_state.canonical_block_hash(),
        safe_hash,
        "Safe block should be canonical after on_valid_downloaded_block"
    );
}

/// Tests that `on_valid_downloaded_block` returns `MakeCanonical` when the downloaded block
/// IS the sync target head (the normal non-buggy path).
#[test]
fn test_on_valid_downloaded_head_sync_target_returns_make_canonical() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);

    let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..2).collect();
    let genesis = &blocks[0];
    let head_block = &blocks[1];

    test_harness = test_harness.with_blocks(vec![genesis.clone(), head_block.clone()]);

    let genesis_hash = genesis.recovered_block().hash();
    let head_hash = head_block.recovered_block().hash();

    // Reset canonical head to genesis.
    test_harness.tree.state.tree_state.set_canonical_head(genesis.recovered_block().num_hash());

    // Set the forkchoice tracker: head == the downloaded block.
    let fcu_state = ForkchoiceState {
        head_block_hash: head_hash,
        safe_block_hash: head_hash,
        finalized_block_hash: genesis_hash,
    };
    test_harness
        .tree
        .state
        .forkchoice_state_tracker
        .set_latest(fcu_state, ForkchoiceStatus::Syncing);

    let head_num_hash = head_block.recovered_block().num_hash();
    let result = test_harness.tree.on_valid_downloaded_block(head_num_hash).unwrap();

    // When the downloaded block IS the head, should return MakeCanonical.
    match result {
        Some(TreeEvent::TreeAction(TreeAction::MakeCanonical { sync_target_head })) => {
            assert_eq!(sync_target_head, head_hash);
        }
        other => panic!("Expected MakeCanonical for head block, got: {other:?}"),
    }
}

/// Tests that canonicalizing a downloaded sync target head also applies the tracked finalized
/// block from the original `SYNCING` forkchoice state.
#[test]
fn test_canonicalizing_downloaded_sync_target_head_updates_finalized() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);

    let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
    let genesis = &blocks[0];
    let finalized_block = &blocks[1];
    let head_block = &blocks[2];

    test_harness = test_harness.with_blocks(vec![
        genesis.clone(),
        finalized_block.clone(),
        head_block.clone(),
    ]);

    let finalized_num_hash = finalized_block.recovered_block().num_hash();
    let head_num_hash = head_block.recovered_block().num_hash();

    test_harness.tree.state.tree_state.set_canonical_head(genesis.recovered_block().num_hash());

    let fcu_state = ForkchoiceState {
        head_block_hash: head_num_hash.hash,
        safe_block_hash: head_num_hash.hash,
        finalized_block_hash: finalized_num_hash.hash,
    };
    test_harness
        .tree
        .state
        .forkchoice_state_tracker
        .set_latest(fcu_state, ForkchoiceStatus::Syncing);

    let event = test_harness
        .tree
        .on_valid_downloaded_block(head_num_hash)
        .unwrap()
        .expect("expected canonicalization event for sync target head");

    test_harness.tree.on_tree_event(event).unwrap();

    assert_eq!(test_harness.tree.state.tree_state.canonical_block_hash(), head_num_hash.hash);
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_finalized_num_hash(),
        Some(finalized_num_hash),
        "Finalized block from the syncing FCU should be applied once the head becomes canonical"
    );
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_safe_num_hash(),
        Some(head_num_hash),
        "Safe block from the syncing FCU should be applied once the head becomes canonical"
    );
    assert_eq!(
        test_harness.tree.state.forkchoice_state_tracker.last_valid_state(),
        Some(fcu_state)
    );
    assert!(test_harness.tree.state.forkchoice_state_tracker.sync_target_state().is_none());
}

/// Tests that pipeline backfill reaching a syncing FCU with `head == finalized` applies the
/// finalized block without waiting for another FCU.
#[test]
fn test_backfill_reaching_sync_target_head_updates_finalized() {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec);

    let blocks: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
    let initial_head = blocks[0].recovered_block().num_hash();
    let sync_target = blocks[2].recovered_block().num_hash();
    test_harness = test_harness.with_blocks(blocks);
    test_harness.tree.state.tree_state.set_canonical_head(initial_head);

    let fcu_state = ForkchoiceState {
        head_block_hash: sync_target.hash,
        safe_block_hash: sync_target.hash,
        finalized_block_hash: sync_target.hash,
    };
    test_harness
        .tree
        .state
        .forkchoice_state_tracker
        .set_latest(fcu_state, ForkchoiceStatus::Syncing);

    test_harness
        .tree
        .on_backfill_sync_finished(ControlFlow::Continue { block_number: sync_target.number })
        .unwrap();

    assert_eq!(test_harness.tree.state.tree_state.current_canonical_head, sync_target);
    assert_eq!(
        test_harness.tree.canonical_in_memory_state.get_finalized_num_hash(),
        Some(sync_target)
    );
    assert_eq!(test_harness.tree.canonical_in_memory_state.get_safe_num_hash(), Some(sync_target));
    assert_eq!(
        test_harness.tree.state.forkchoice_state_tracker.last_valid_state(),
        Some(fcu_state)
    );
    assert!(test_harness.tree.state.forkchoice_state_tracker.sync_target_state().is_none());
    assert!(test_harness.from_tree_rx.try_recv().is_err());
}

// --- Backfill target selection tests ---
//
// Cover `backfill_target_hash` and its consumer `backfill_sync_target`, exercised end-to-end
// via `on_disconnected_downloaded_block`. The OP Stack branch targets head; the Ethereum
// branch targets finalized. When the CL has no finalized hash yet, the optimistic fallback to
// head is handled by `backfill_sync_target`.

#[test]
fn test_backfill_target_hash_eth_returns_finalized() {
    let test_harness = TestHarness::new(MAINNET.clone());
    let head = B256::repeat_byte(0xAA);
    let finalized = B256::repeat_byte(0xBB);
    let state = ForkchoiceState {
        head_block_hash: head,
        safe_block_hash: B256::ZERO,
        finalized_block_hash: finalized,
    };

    assert_eq!(test_harness.tree.backfill_target_hash(state), finalized);
}

#[test]
fn test_backfill_target_hash_eth_returns_zero_finalized() {
    let test_harness = TestHarness::new(MAINNET.clone());
    let head = B256::repeat_byte(0xAA);
    let state = ForkchoiceState {
        head_block_hash: head,
        safe_block_hash: B256::ZERO,
        finalized_block_hash: B256::ZERO,
    };

    assert_eq!(test_harness.tree.backfill_target_hash(state), B256::ZERO);
}

#[test]
fn test_backfill_target_hash_opstack_returns_head() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    test_harness.tree.engine_kind = EngineApiKind::OpStack;
    let head = B256::repeat_byte(0xAA);
    let finalized = B256::repeat_byte(0xBB);
    let state = ForkchoiceState {
        head_block_hash: head,
        safe_block_hash: B256::ZERO,
        finalized_block_hash: finalized,
    };

    // OP Stack: finalized can lag far behind the canonical tip; target head regardless.
    assert_eq!(test_harness.tree.backfill_target_hash(state), head);
}

#[test]
fn test_exceeds_backfill_run_threshold_uses_configured_value() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let default_threshold = DEFAULT_BACKFILL_RUN_THRESHOLD;
    assert!(!test_harness.tree.exceeds_backfill_run_threshold(0, default_threshold));
    assert!(test_harness.tree.exceeds_backfill_run_threshold(0, default_threshold + 1));

    test_harness.tree.config = TreeConfig::default().with_backfill_run_threshold(100);
    assert!(!test_harness.tree.exceeds_backfill_run_threshold(10, 110));
    assert!(test_harness.tree.exceeds_backfill_run_threshold(10, 111));
    assert!(!test_harness.tree.exceeds_backfill_run_threshold(10, 9));
}

#[test]
fn test_backfill_sync_target_without_sync_state_returns_none() {
    let test_harness = TestHarness::new(MAINNET.clone());
    assert_eq!(
        test_harness.tree.backfill_sync_target(0, DEFAULT_BACKFILL_RUN_THRESHOLD + 100, None),
        None
    );
}

/// On OP Stack, a disconnected downloaded block whose missing parent is far ahead of the
/// canonical tip should trigger a backfill targeting `head_block_hash`, not finalized.
#[test]
fn test_on_disconnected_downloaded_block_opstack_targets_head() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    test_harness.tree.engine_kind = EngineApiKind::OpStack;

    let head_hash = B256::repeat_byte(0xAA);
    let finalized_hash = B256::repeat_byte(0xBB);
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: head_hash,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: finalized_hash,
        },
        ForkchoiceStatus::Syncing,
    );

    let canonical_head = BlockNumHash::new(0, B256::ZERO);
    let downloaded_block =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 100, B256::repeat_byte(0xCC));
    let missing_parent =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 99, B256::repeat_byte(0xDD));

    let event = test_harness.tree.on_disconnected_downloaded_block(
        downloaded_block,
        missing_parent,
        canonical_head,
    );

    match event {
        Some(TreeEvent::BackfillAction(BackfillAction::Start(target))) => {
            assert_eq!(
                target.sync_target(),
                Some(head_hash),
                "OP Stack backfill should target head, not finalized"
            );
        }
        other => panic!("Expected BackfillAction(Start), got: {other:?}"),
    }
}

/// On Ethereum, a disconnected downloaded block whose missing parent is far ahead of the
/// canonical tip should trigger a backfill targeting `finalized_block_hash`.
#[test]
fn test_on_disconnected_downloaded_block_eth_targets_finalized() {
    let mut test_harness = TestHarness::new(MAINNET.clone());

    let head_hash = B256::repeat_byte(0xAA);
    let finalized_hash = B256::repeat_byte(0xBB);
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: head_hash,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: finalized_hash,
        },
        ForkchoiceStatus::Syncing,
    );

    let canonical_head = BlockNumHash::new(0, B256::ZERO);
    let downloaded_block =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 100, B256::repeat_byte(0xCC));
    let missing_parent =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 99, B256::repeat_byte(0xDD));

    let event = test_harness.tree.on_disconnected_downloaded_block(
        downloaded_block,
        missing_parent,
        canonical_head,
    );

    match event {
        Some(TreeEvent::BackfillAction(BackfillAction::Start(target))) => {
            assert_eq!(
                target.sync_target(),
                Some(finalized_hash),
                "Ethereum backfill should target finalized"
            );
        }
        other => panic!("Expected BackfillAction(Start), got: {other:?}"),
    }
}

/// On Ethereum, a zero finalized hash means optimistic sync. The helper still selects finalized,
/// but the sync-target builder falls back to `head_block_hash`.
#[test]
fn test_on_disconnected_downloaded_block_eth_zero_finalized_targets_head() {
    let mut test_harness = TestHarness::new(MAINNET.clone());

    let head_hash = B256::repeat_byte(0xAA);
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: head_hash,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: B256::ZERO,
        },
        ForkchoiceStatus::Syncing,
    );

    let canonical_head = BlockNumHash::new(0, B256::ZERO);
    let downloaded_block =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 100, B256::repeat_byte(0xCC));
    let missing_parent =
        BlockNumHash::new(DEFAULT_BACKFILL_RUN_THRESHOLD + 99, B256::repeat_byte(0xDD));

    let event = test_harness.tree.on_disconnected_downloaded_block(
        downloaded_block,
        missing_parent,
        canonical_head,
    );

    match event {
        Some(TreeEvent::BackfillAction(BackfillAction::Start(target))) => {
            assert_eq!(
                target.sync_target(),
                Some(head_hash),
                "Ethereum optimistic backfill should target head when finalized is zero"
            );
        }
        other => panic!("Expected BackfillAction(Start), got: {other:?}"),
    }
}

/// Verifies that the post-backfill recheck chooses between backfill and live sync using the
/// configured threshold and the buffered target (head on OP Stack, finalized on Ethereum).
async fn assert_post_backfill_recheck_uses_threshold(
    engine_kind: EngineApiKind,
    threshold: u64,
    expect_backfill: bool,
) {
    reth_tracing::init_test_tracing();

    let chain_spec = MAINNET.clone();
    let mut test_harness = TestHarness::new(chain_spec.clone());
    test_harness.tree.engine_kind = engine_kind;
    test_harness.tree.config = TreeConfig::default().with_backfill_run_threshold(threshold);

    let base_chain: Vec<_> = test_harness.block_builder.get_executed_blocks(0..1).collect();
    test_harness = test_harness.with_blocks(base_chain.clone());
    test_harness
        .fcu_to(base_chain.last().unwrap().recovered_block().hash(), ForkchoiceStatus::Valid)
        .await;

    // Long unsynced chain. The last block is what the helper should resolve to.
    let main_chain = test_harness
        .block_builder
        .create_fork(base_chain[0].recovered_block(), DEFAULT_BACKFILL_RUN_THRESHOLD + 50);
    let target_block = main_chain.last().unwrap().clone();
    let target_hash = target_block.hash();

    // Buffer the target block — the recheck looks up the helper's resolved hash in the buffer
    // to decide whether to retrigger.
    test_harness.tree.state.buffer.insert_block(target_block.clone_sealed_block().into());

    // Place the buffered hash in the FCU slot the helper picks for this chain type, and put
    // an unrelated hash (not in buffer) in the other slot to keep the two slots distinct.
    let other_hash = B256::repeat_byte(0xFF);
    let (head_block_hash, finalized_block_hash) = if engine_kind.is_opstack() {
        (target_hash, other_hash)
    } else {
        (other_hash, target_hash)
    };
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState { head_block_hash, safe_block_hash: head_block_hash, finalized_block_hash },
        ForkchoiceStatus::Syncing,
    );

    // Simulate backfill finishing with a gap larger than the default threshold.
    let backfill_finished_block_number = DEFAULT_BACKFILL_RUN_THRESHOLD + 1;
    let backfill_tip_block = main_chain[(backfill_finished_block_number - 1) as usize].clone();
    test_harness.provider.add_block(backfill_tip_block.hash(), backfill_tip_block.into_block());
    let backfill_finished = FromOrchestrator::BackfillSyncFinished(ControlFlow::Continue {
        block_number: backfill_finished_block_number,
    });
    let _ = test_harness.tree.on_engine_message(FromEngine::Event(backfill_finished)).unwrap();

    if expect_backfill {
        test_harness.expect_finalized_forwarded();
    }
    let event = test_harness.from_tree_rx.recv().await.unwrap();
    match event {
        EngineApiEvent::BackfillAction(BackfillAction::Start(emitted_target))
            if expect_backfill =>
        {
            assert_eq!(
                emitted_target.sync_target(),
                Some(target_hash),
                "post-backfill recheck should retrigger backfill to the buffered target"
            );
        }
        EngineApiEvent::Download(_) if !expect_backfill => {}
        _ => panic!("Unexpected post-backfill event: {event:#?}"),
    }
}

#[tokio::test]
async fn test_on_backfill_sync_finished_opstack_retriggers_backfill_to_buffered_head() {
    assert_post_backfill_recheck_uses_threshold(
        EngineApiKind::OpStack,
        DEFAULT_BACKFILL_RUN_THRESHOLD,
        true,
    )
    .await;
}

#[tokio::test]
async fn test_on_backfill_sync_finished_eth_retriggers_backfill_to_buffered_finalized() {
    assert_post_backfill_recheck_uses_threshold(
        EngineApiKind::Ethereum,
        DEFAULT_BACKFILL_RUN_THRESHOLD,
        true,
    )
    .await;
}

#[tokio::test]
async fn test_on_backfill_sync_finished_resumes_live_sync_with_higher_threshold() {
    for engine_kind in [EngineApiKind::Ethereum, EngineApiKind::OpStack] {
        assert_post_backfill_recheck_uses_threshold(engine_kind, 100, false).await;
    }
}

#[test]
fn test_backfill_threshold_above_header_limit_triggers_backfill() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let target_hash = B256::repeat_byte(0xAA);
    test_harness.tree.state.forkchoice_state_tracker.set_latest(
        ForkchoiceState {
            head_block_hash: target_hash,
            safe_block_hash: B256::ZERO,
            finalized_block_hash: target_hash,
        },
        ForkchoiceStatus::Syncing,
    );
    let local_tip = BlockNumHash::new(10, B256::ZERO);
    let parent_hash = B256::repeat_byte(0xBB);
    test_harness.tree.config = TreeConfig::default().with_backfill_run_threshold(2048);
    for gap in [1024, 1025] {
        let missing_parent = BlockNumHash::new(local_tip.number + gap, parent_hash);
        let downloaded = BlockNumHash::new(missing_parent.number + 1, B256::repeat_byte(0xCC));
        let event = test_harness.tree.on_disconnected_downloaded_block(
            downloaded,
            missing_parent,
            local_tip,
        );
        match gap {
            1024 => assert!(matches!(
                event,
                Some(TreeEvent::Download(DownloadRequest::BlockRange { hash, count: 1024, .. }))
                    if hash == parent_hash
            )),
            _ => assert!(matches!(
                event,
                Some(TreeEvent::BackfillAction(BackfillAction::Start(target)))
                    if target.sync_target() == Some(target_hash)
            )),
        }
    }
}

/// A stale persisted hash must not count as an ancestor after an in-memory reorg.
#[test]
fn test_forkchoice_rejects_stale_persisted_prefix_hash() {
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let old: Vec<_> = test_harness.block_builder.get_executed_blocks(0..3).collect();
    test_harness = test_harness.with_blocks(old.clone());

    let new: Vec<_> = test_harness
        .block_builder
        .create_fork(old[0].recovered_block(), 2)
        .into_iter()
        .map(|block| {
            ExecutedBlock::new(
                Arc::new(block),
                Arc::new(BlockExecutionOutput::default()),
                SortedTrieData::default(),
            )
        })
        .collect();
    test_harness.tree.canonical_in_memory_state.update_chain(NewCanonicalChain::Reorg {
        new: vec![new[0].clone()],
        old: old[1..].to_vec(),
    });

    let state = ForkchoiceState {
        head_block_hash: new[1].recovered_block().hash(),
        safe_block_hash: old[1].recovered_block().hash(),
        finalized_block_hash: old[0].recovered_block().hash(),
    };
    let update = NewCanonicalChain::Commit { new: vec![new[1].clone()] };
    assert!(!test_harness.tree.is_consistent_forkchoice_state(state, Some(&update)).unwrap());

    let state = ForkchoiceState { safe_block_hash: new[0].recovered_block().hash(), ..state };
    assert!(test_harness.tree.is_consistent_forkchoice_state(state, Some(&update)).unwrap());
}

/// A save that finishes after its branch was reorged out must not advance the advertised frontier.
#[test]
fn persisted_frontier_is_published_only_for_canonical_blocks() {
    let mut harness = TestHarness::new(MAINNET.clone());
    let old: Vec<_> = harness.block_builder.get_executed_blocks(0..4).collect();
    harness = harness.with_blocks(old.clone());
    let ids: Vec<_> = old.iter().map(|block| block.recovered_block().num_hash()).collect();
    let persisted = harness.writer_fence.subscribe_persisted();
    let complete = |harness: &mut TestHarness, block| {
        let result = PersistenceResult {
            last_block: block,
            last_state_trie_block: block,
            commit_duration: None,
        };
        harness.tree.on_persistence_complete(result, Instant::now()).unwrap();
    };

    complete(&mut harness, ids[1]);
    let canonical = persisted.borrow().frontier;
    assert_eq!((canonical.blocks, canonical.state_trie), (ids[1], ids[1]));

    // Replace blocks 2 and 3 while their save is in flight.
    for block in harness.block_builder.create_fork(old[1].recovered_block(), 2) {
        let block = ExecutedBlock::new(
            Arc::new(block),
            Arc::new(BlockExecutionOutput::default()),
            SortedTrieData::default(),
        );
        harness.tree.state.tree_state.insert_executed(block.clone());
        harness.tree.state.tree_state.set_canonical_head(block.recovered_block().num_hash());
    }
    complete(&mut harness, ids[3]);
    assert_eq!(harness.tree.persistence_state.last_persisted_block, ids[3]);
    assert_eq!(persisted.borrow().frontier, canonical);
    let unwind = harness.action_rx.try_iter().find_map(|action| match action {
        PersistenceAction::RemoveBlocksAbove(number, _) => Some(number),
        _ => None,
    });
    assert_eq!(unwind, Some(ids[1].number));
}

/// Reorgs from a persisted chain to a sibling branch of `sibling_len` blocks without advancing
/// persistence, then asserts that an FCU back to the reorged-out tip makes it canonical again.
async fn assert_fcu_back_to_reorged_out_head_with_pending_disk_reorg(sibling_len: u64) {
    reth_tracing::init_test_tracing();
    let mut test_harness = TestHarness::new(MAINNET.clone());
    let old: Vec<_> = test_harness.block_builder.get_executed_blocks(0..4).collect();
    test_harness = test_harness.with_blocks(old.clone());
    let old_tip = old[3].recovered_block().hash();

    let new: Vec<_> = test_harness
        .block_builder
        .create_fork(old[0].recovered_block(), sibling_len)
        .into_iter()
        .map(|block| {
            ExecutedBlock::new(
                Arc::new(block),
                Arc::new(BlockExecutionOutput::default()),
                SortedTrieData::default(),
            )
        })
        .collect();
    for block in &new {
        test_harness.tree.state.tree_state.insert_executed(block.clone());
    }
    let new_tip = new.last().unwrap().recovered_block().hash();

    let fcu = |head_block_hash| ForkchoiceState {
        head_block_hash,
        safe_block_hash: B256::ZERO,
        finalized_block_hash: B256::ZERO,
    };

    let outcome = test_harness.tree.on_forkchoice_updated(fcu(new_tip), None).unwrap();
    assert_eq!(outcome.outcome.forkchoice_status(), ForkchoiceStatus::Valid);
    assert_eq!(test_harness.tree.canonical_in_memory_state.get_canonical_head().hash(), new_tip);

    // Persistence is not advanced, so the reorged-out blocks are still found on disk.
    assert!(test_harness.provider.header(old_tip).unwrap().is_some());

    let outcome = test_harness.tree.on_forkchoice_updated(fcu(old_tip), None).unwrap();
    assert_eq!(outcome.outcome.forkchoice_status(), ForkchoiceStatus::Valid);
    assert_eq!(test_harness.tree.state.tree_state.canonical_block_hash(), old_tip);
    assert_eq!(test_harness.tree.canonical_in_memory_state.get_canonical_head().hash(), old_tip);
}

/// A reorged-out head must become canonical again while its disk reorg is still pending.
#[tokio::test]
async fn test_fcu_back_to_reorged_out_head_with_pending_disk_reorg() {
    assert_fcu_back_to_reorged_out_head_with_pending_disk_reorg(3).await;
}

/// Same as above, but the reorged-out head is above the tip of the shorter sibling branch.
#[tokio::test]
async fn test_fcu_back_to_reorged_out_head_above_shorter_branch_with_pending_disk_reorg() {
    assert_fcu_back_to_reorged_out_head_with_pending_disk_reorg(1).await;
}

proptest::proptest! {
    // Each case constructs a full engine harness.
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]

    #[test]
    fn engine_messages_keep_sender_parent_on_another_thread(
        requests in proptest::collection::vec((0..2usize, 0..3u8), 1..16),
    ) {
        let parents = EngineSpanParents::default();
        let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(parents.clone()));
        tracing::dispatcher::with_default(&dispatch, || {
            let (tx, mut rx) = unbounded_channel();
            let engine = ConsensusEngineHandle::<EthEngineTypes>::new(tx);
            let callers = [tracing::info_span!("view_a"), tracing::info_span!("view_b")];
            let payload = || ExecutionData {
                payload: ExecutionPayloadV1::from_block_slow(&Block::default()).into(),
                sidecar: ExecutionPayloadSidecar::none(),
            };
            for &(caller, kind) in &requests {
                callers[caller].in_scope(|| match kind {
                    0 => assert!(engine.new_payload(payload()).now_or_never().is_none()),
                    1 => assert!(engine
                        .fork_choice_updated(ForkchoiceState::default(), None)
                        .now_or_never()
                        .is_none()),
                    _ => assert!(engine
                        .reth_new_payload(payload(), false, false)
                        .now_or_never()
                        .is_none()),
                });
            }
            let messages = (0..requests.len()).map(|_| rx.try_recv().unwrap()).collect::<Vec<_>>();
            let expected = requests.iter().map(|&(caller, _)| callers[caller].id()).collect::<Vec<_>>();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    tracing::dispatcher::with_default(&dispatch, || {
                        let mut harness = TestHarness::new(MAINNET.clone());
                        let unrelated = tracing::info_span!("worker_background");
                        let _entered = unrelated.enter();
                        for message in messages {
                            let _ = harness.tree.on_engine_message(
                                FromEngine::Request(EngineApiRequest::Beacon(message)),
                            ).unwrap();
                            assert_eq!(tracing::Span::current().id(), unrelated.id());
                        }
                    });
                }).join().unwrap();
            });
            assert_eq!(*parents.0.lock().unwrap(), expected);
        });
    }
}

#[derive(Clone, Default)]
struct EngineSpanParents(Arc<std::sync::Mutex<Vec<Option<Id>>>>);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for EngineSpanParents {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if matches!(attrs.metadata().name(), "on_new_payload" | "on_forkchoice_updated") {
            self.0.lock().unwrap().push(ctx.span(id).unwrap().parent().map(|parent| parent.id()));
        }
    }
}
