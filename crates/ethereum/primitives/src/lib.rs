//! Standalone crate for ethereum-specific Reth primitive types.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

// Feature-only dep: activated by `reth-codec` feature for downstream consumers.
#[cfg(feature = "reth-codec")]
use reth_codecs as _;

mod receipt;
pub use receipt::*;

pub mod tx_ml_dsa;
pub use tx_ml_dsa::{SignedMlDsa, TxMlDsa, ML_DSA_TX_TYPE_ID};

mod transaction;
#[cfg(feature = "rpc")]
pub use transaction::DiesisRpcTransaction;
pub use transaction::{DiesisTxEnvelope, PooledTransactionVariant, Transaction, TransactionSigned};

mod tx_type;
pub use tx_type::DiesisTxType;
/// Diesis-aware transaction type used by receipts and execution paths.
pub type TxType = DiesisTxType;

pub use alloy_consensus::transaction::PooledTransaction;

/// Type alias for the ethereum block
pub type Block = alloy_consensus::Block<TransactionSigned>;

/// Type alias for the ethereum blockbody
pub type BlockBody = alloy_consensus::BlockBody<TransactionSigned>;

/// Helper struct that specifies the ethereum
/// [`NodePrimitives`](reth_primitives_traits::NodePrimitives) types.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct EthPrimitives;

impl reth_primitives_traits::NodePrimitives for EthPrimitives {
    type Block = crate::Block;
    type BlockHeader = alloy_consensus::Header;
    type BlockBody = crate::BlockBody;
    type SignedTx = crate::TransactionSigned;
    type Receipt = crate::Receipt;
}
