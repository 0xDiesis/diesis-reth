//! RPC receipt response builder, extends a layer one receipt with layer two data.

use crate::EthApiError;
use alloy_consensus::{ReceiptEnvelope, Transaction, TxReceipt};
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, TxKind};
use alloy_rpc_types_eth::{Header as RpcHeader, Log, TransactionReceipt, TransactionRequest};
use reth_chainspec::EthChainSpec;
pub use reth_ethereum_primitives::{
    DiesisReceiptEnvelope, DiesisRpcReceipt, DiesisRpcTransaction, DiesisTxEnvelope,
};
use reth_ethereum_primitives::{DiesisTxType, Receipt};
use reth_primitives_traits::{NodePrimitives, SealedHeaderFor, TransactionMeta};
use reth_rpc_convert::{
    transaction::{ConvertReceiptInput, ReceiptConverter},
    RpcTypes,
};
use std::sync::Arc;

/// Builds an [`TransactionReceipt`] obtaining the inner receipt envelope from the given closure.
///
/// The closure is fallible so chain-specific receipt types without an
/// Ethereum envelope representation (e.g. Diesis ML-DSA `0x70` receipts) can
/// surface a typed RPC error instead of panicking on data that legitimately
/// appears in canonical blocks.
pub fn build_receipt<N, E>(
    input: ConvertReceiptInput<'_, N>,
    blob_params: Option<BlobParams>,
    build_rpc_receipt: impl FnOnce(N::Receipt, usize, TransactionMeta) -> Result<E, EthApiError>,
) -> Result<TransactionReceipt<E>, EthApiError>
where
    N: NodePrimitives,
{
    let ConvertReceiptInput { tx, meta, receipt, gas_used, next_log_index } = input;
    let from = tx.signer();

    let blob_gas_used = tx.blob_gas_used();
    // Blob gas price should only be present if the transaction is a blob transaction
    let blob_gas_price =
        blob_gas_used.and_then(|_| Some(blob_params?.calc_blob_fee(meta.excess_blob_gas?)));

    let (contract_address, to) = match tx.kind() {
        TxKind::Create => (Some(from.create(tx.nonce())), None),
        TxKind::Call(addr) => (None, Some(Address(*addr))),
    };

    Ok(TransactionReceipt {
        inner: build_rpc_receipt(receipt, next_log_index, meta)?,
        transaction_hash: meta.tx_hash,
        transaction_index: Some(meta.index),
        block_hash: Some(meta.block_hash),
        block_number: Some(meta.block_number),
        from,
        to,
        gas_used,
        contract_address,
        effective_gas_price: tx.effective_gas_price(meta.base_fee),
        // EIP-4844 fields
        blob_gas_price,
        blob_gas_used,
    })
}

/// Converter for Ethereum receipts.
#[derive(derive_more::Debug)]
pub struct EthReceiptConverter<
    ChainSpec,
    Builder = fn(Receipt, usize, TransactionMeta) -> Result<ReceiptEnvelope<Log>, EthApiError>,
> {
    chain_spec: Arc<ChainSpec>,
    #[debug(skip)]
    build_rpc_receipt: Builder,
}

impl<ChainSpec, Builder> Clone for EthReceiptConverter<ChainSpec, Builder>
where
    Builder: Clone,
{
    fn clone(&self) -> Self {
        Self {
            chain_spec: self.chain_spec.clone(),
            build_rpc_receipt: self.build_rpc_receipt.clone(),
        }
    }
}

/// Receipt converter for Diesis RPC that handles both standard Ethereum (`0x0..=0x4`) and
/// ML-DSA (`0x70`) receipts without rejecting mixed blocks.
pub type DiesisReceiptConverter<ChainSpec> = EthReceiptConverter<
    ChainSpec,
    fn(Receipt, usize, TransactionMeta) -> Result<DiesisReceiptEnvelope<Log>, EthApiError>,
>;

/// Diesis-aware RPC network type for [`reth_rpc_convert::RpcConverter`].
///
/// Mirrors [`alloy_network::Ethereum`] while using [`DiesisRpcTransaction`] and
/// [`DiesisRpcReceipt`] so blocks containing `0x70` ML-DSA transactions serve cleanly over
/// `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getBlockReceipts`,
/// `eth_getTransactionByHash`, and `eth_getTransactionReceipt`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiesisRpcNetwork;

impl RpcTypes for DiesisRpcNetwork {
    type Header = RpcHeader;
    type Receipt = DiesisRpcReceipt;
    type Log = Log;
    type TransactionResponse = DiesisRpcTransaction;
    type TransactionRequest = TransactionRequest;
}

impl<ChainSpec> EthReceiptConverter<ChainSpec> {
    /// Creates a new converter with the given chain spec.
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self { chain_spec, build_rpc_receipt: build_ethereum_receipt_envelope }
    }

    /// Creates a Diesis-aware receipt converter that supports Ethereum (`0x0..=0x4`) and
    /// ML-DSA (`0x70`) receipts.
    pub const fn new_diesis(chain_spec: Arc<ChainSpec>) -> DiesisReceiptConverter<ChainSpec> {
        EthReceiptConverter { chain_spec, build_rpc_receipt: build_diesis_receipt_envelope }
    }

    /// Sets new builder for the converter.
    pub fn with_builder<Builder>(
        self,
        build_rpc_receipt: Builder,
    ) -> EthReceiptConverter<ChainSpec, Builder> {
        EthReceiptConverter { chain_spec: self.chain_spec, build_rpc_receipt }
    }
}

fn map_receipt_with_rpc_logs(
    receipt: Receipt,
    next_log_index: usize,
    meta: TransactionMeta,
) -> (DiesisTxType, alloy_consensus::ReceiptWithBloom<alloy_consensus::Receipt<Log>>) {
    let mut log_index = next_log_index;
    let tx_type = receipt.tx_type;
    let receipt = receipt
        .map_logs(|log| {
            let idx = log_index;
            log_index += 1;
            Log {
                inner: log,
                block_hash: Some(meta.block_hash),
                block_number: Some(meta.block_number),
                block_timestamp: Some(meta.timestamp),
                transaction_hash: Some(meta.tx_hash),
                transaction_index: Some(meta.index),
                log_index: Some(idx as u64),
                removed: false,
            }
        })
        .into_with_bloom()
        .map_receipt(Into::into);
    (tx_type, receipt)
}

/// Builds a [`DiesisReceiptEnvelope`] for any Diesis receipt, including ML-DSA (`0x70`).
pub fn build_diesis_receipt_envelope(
    receipt: Receipt,
    next_log_index: usize,
    meta: TransactionMeta,
) -> Result<DiesisReceiptEnvelope<Log>, EthApiError> {
    let (tx_type, receipt) = map_receipt_with_rpc_logs(receipt, next_log_index, meta);
    Ok(DiesisReceiptEnvelope::from_typed(tx_type, receipt))
}

fn build_ethereum_receipt_envelope(
    receipt: Receipt,
    next_log_index: usize,
    meta: TransactionMeta,
) -> Result<ReceiptEnvelope<Log>, EthApiError> {
    let (tx_type, receipt) = map_receipt_with_rpc_logs(receipt, next_log_index, meta);

    match tx_type {
        DiesisTxType::Legacy => Ok(ReceiptEnvelope::Legacy(receipt)),
        DiesisTxType::Eip2930 => Ok(ReceiptEnvelope::Eip2930(receipt)),
        DiesisTxType::Eip1559 => Ok(ReceiptEnvelope::Eip1559(receipt)),
        DiesisTxType::Eip4844 => Ok(ReceiptEnvelope::Eip4844(receipt)),
        DiesisTxType::Eip7702 => Ok(ReceiptEnvelope::Eip7702(receipt)),
        DiesisTxType::MlDsa => Err(EthApiError::Unsupported(
            "MlDsa receipts cannot be converted to Ethereum receipt envelopes",
        )),
    }
}

impl<N, ChainSpec, Builder, Rpc> ReceiptConverter<N> for EthReceiptConverter<ChainSpec, Builder>
where
    N: NodePrimitives,
    ChainSpec: EthChainSpec + 'static,
    Builder: Fn(N::Receipt, usize, TransactionMeta) -> Result<Rpc, EthApiError> + 'static,
{
    type RpcReceipt = TransactionReceipt<Rpc>;
    type RpcLog = Log;
    type Error = EthApiError;

    fn convert_log(
        &self,
        log: Log,
        _receipt: &N::Receipt,
        _header: &SealedHeaderFor<N>,
    ) -> Result<Self::RpcLog, Self::Error> {
        Ok(log)
    }

    fn convert_receipts(
        &self,
        inputs: Vec<ConvertReceiptInput<'_, N>>,
    ) -> Result<Vec<Self::RpcReceipt>, Self::Error> {
        let mut receipts = Vec::with_capacity(inputs.len());
        let blob_params = inputs
            .first()
            .and_then(|input| self.chain_spec.blob_params_at_timestamp(input.meta.timestamp));

        for input in inputs {
            receipts.push(build_receipt(input, blob_params, &self.build_rpc_receipt)?);
        }

        Ok(receipts)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;

    use super::*;

    #[test]
    fn ml_dsa_receipt_returns_typed_unsupported_error() {
        let receipt = Receipt {
            tx_type: DiesisTxType::MlDsa,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
            success: true,
        };
        let meta = TransactionMeta {
            tx_hash: B256::repeat_byte(0x11),
            index: 0,
            block_hash: B256::repeat_byte(0x22),
            block_number: 1,
            base_fee: Some(1),
            excess_blob_gas: None,
            timestamp: 1,
        };

        let error = build_ethereum_receipt_envelope(receipt, 0, meta)
            .expect_err("ML-DSA must not be mislabeled as an Ethereum receipt envelope");
        assert!(matches!(error, EthApiError::Unsupported(_)));
    }

    #[test]
    fn diesis_receipt_converter_handles_mixed_ecdsa_and_ml_dsa_block() {
        use alloy_consensus::TxEip1559;
        use alloy_eips::{eip2930::AccessList, Typed2718};
        use alloy_primitives::{keccak256, Bytes, Signature, U256};
        use reth_chainspec::MAINNET;
        use reth_ethereum_primitives::{
            tx_ml_dsa::{ML_DSA_44_PUBKEY_LEN, ML_DSA_44_SIGNATURE_LEN},
            EthPrimitives, Transaction as ConsensusTx, TransactionSigned, TxMlDsa,
            ML_DSA_TX_TYPE_ID,
        };
        use reth_primitives_traits::Recovered;

        fn assert_rpc_types<T: RpcTypes>() {}
        assert_rpc_types::<DiesisRpcNetwork>();

        let ecdsa_sender = Address::with_last_byte(0x10);
        let ecdsa_tx = TransactionSigned::new_unhashed(
            ConsensusTx::Eip1559(TxEip1559 {
                chain_id: 1,
                nonce: 0,
                gas_limit: 21_000,
                max_fee_per_gas: 20,
                max_priority_fee_per_gas: 2,
                to: TxKind::Call(Address::with_last_byte(0x20)),
                value: U256::from(1u64),
                access_list: AccessList::default(),
                input: Bytes::new(),
            }),
            Signature::test_signature(),
        );

        let pubkey = Bytes::from(vec![0xaa; ML_DSA_44_PUBKEY_LEN]);
        let ml_dsa_sender = Address::from_slice(&keccak256(&pubkey)[12..]);
        let ml_dsa_tx = TransactionSigned::new_unhashed(
            ConsensusTx::MlDsa(TxMlDsa {
                chain_id: 1,
                nonce: 0,
                max_priority_fee_per_gas: 3,
                max_fee_per_gas: 30,
                gas_limit: 1_000_000,
                to: TxKind::Call(Address::with_last_byte(0x30)),
                value: U256::from(5u64),
                input: Bytes::new(),
                access_list: AccessList::default(),
                sender: ml_dsa_sender,
                ml_dsa_level: 44,
                pubkey,
                ml_dsa_signature: Bytes::from(vec![0xbb; ML_DSA_44_SIGNATURE_LEN]),
            }),
            Signature::new(U256::ZERO, U256::ZERO, false),
        );

        let block_hash = B256::repeat_byte(0x22);
        let inputs = vec![
            ConvertReceiptInput::<EthPrimitives> {
                receipt: Receipt {
                    tx_type: DiesisTxType::Eip1559,
                    cumulative_gas_used: 21_000,
                    logs: Vec::new(),
                    success: true,
                },
                tx: Recovered::new_unchecked(&ecdsa_tx, ecdsa_sender),
                gas_used: 21_000,
                next_log_index: 0,
                meta: TransactionMeta {
                    tx_hash: *ecdsa_tx.hash(),
                    index: 0,
                    block_hash,
                    block_number: 7,
                    base_fee: Some(10),
                    excess_blob_gas: None,
                    timestamp: 1_700_000_000,
                },
            },
            ConvertReceiptInput::<EthPrimitives> {
                receipt: Receipt {
                    tx_type: DiesisTxType::MlDsa,
                    cumulative_gas_used: 964_712,
                    logs: Vec::new(),
                    success: true,
                },
                tx: Recovered::new_unchecked(&ml_dsa_tx, ml_dsa_sender),
                gas_used: 943_712,
                next_log_index: 0,
                meta: TransactionMeta {
                    tx_hash: *ml_dsa_tx.hash(),
                    index: 1,
                    block_hash,
                    block_number: 7,
                    base_fee: Some(10),
                    excess_blob_gas: None,
                    timestamp: 1_700_000_000,
                },
            },
        ];

        let converter = EthReceiptConverter::new_diesis(MAINNET.clone());
        let rpc_receipts = converter
            .convert_receipts(inputs)
            .expect("mixed ECDSA + 0x70 block receipts must convert cleanly");
        assert_eq!(rpc_receipts.len(), 2);

        assert_eq!(rpc_receipts[0].inner.ty(), 2);
        assert_eq!(rpc_receipts[0].from, ecdsa_sender);
        let json_0 = serde_json::to_value(&rpc_receipts[0]).unwrap();
        assert_eq!(json_0["type"], "0x2");
        let roundtrip_0: DiesisRpcReceipt = serde_json::from_value(json_0).unwrap();
        assert_eq!(roundtrip_0, rpc_receipts[0]);

        assert_eq!(rpc_receipts[1].inner.ty(), ML_DSA_TX_TYPE_ID);
        assert_eq!(rpc_receipts[1].from, ml_dsa_sender);
        assert_eq!(rpc_receipts[1].gas_used, 943_712);
        let json_1 = serde_json::to_value(&rpc_receipts[1]).unwrap();
        assert_eq!(json_1["type"], "0x70");
        assert_eq!(json_1["status"], "0x1");
        let roundtrip_1: DiesisRpcReceipt = serde_json::from_value(json_1).unwrap();
        assert_eq!(roundtrip_1, rpc_receipts[1]);
    }
}
