pub use alloy_consensus::{EthereumReceipt, TxTy};

use alloc::vec::Vec;
use alloy_consensus::{
    error::ValueError, Eip658Value, Receipt as AlloyReceipt, ReceiptEnvelope, ReceiptWithBloom,
    TxReceipt,
};
#[cfg(feature = "serde")]
use alloy_eips::eip2718::LEGACY_TX_TYPE_ID;
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718},
    Typed2718,
};
use alloy_primitives::{bytes::BufMut, Bloom, Log};
use alloy_rlp::{Decodable, Encodable};
use core::fmt;

use crate::DiesisTxType;

/// Raw ethereum receipt.
pub type Receipt<T = DiesisTxType> = EthereumReceipt<T>;

#[cfg(feature = "rpc")]
/// Receipt representation for RPC.
pub type RpcReceipt<T = DiesisTxType> = EthereumReceipt<T, alloy_rpc_types_eth::Log>;

/// Diesis-aware RPC transaction receipt supporting both standard Ethereum (`0x0..=0x4`) and
/// ML-DSA (`0x70`) receipt envelopes.
#[cfg(feature = "rpc")]
pub type DiesisRpcReceipt =
    alloy_rpc_types_eth::TransactionReceipt<DiesisReceiptEnvelope<alloy_rpc_types_eth::Log>>;

/// Receipt envelope supporting Ethereum transaction types (`0x0..=0x4`) and Diesis ML-DSA
/// (`0x70`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "type"))]
pub enum DiesisReceiptEnvelope<T = Log> {
    /// Receipt envelope with no type flag (legacy `0x0`).
    #[cfg_attr(feature = "serde", serde(rename = "0x0", alias = "0x00"))]
    Legacy(ReceiptWithBloom<AlloyReceipt<T>>),
    /// EIP-2930 receipt envelope (`0x1`).
    #[cfg_attr(feature = "serde", serde(rename = "0x1", alias = "0x01"))]
    Eip2930(ReceiptWithBloom<AlloyReceipt<T>>),
    /// EIP-1559 receipt envelope (`0x2`).
    #[cfg_attr(feature = "serde", serde(rename = "0x2", alias = "0x02"))]
    Eip1559(ReceiptWithBloom<AlloyReceipt<T>>),
    /// EIP-4844 receipt envelope (`0x3`).
    #[cfg_attr(feature = "serde", serde(rename = "0x3", alias = "0x03"))]
    Eip4844(ReceiptWithBloom<AlloyReceipt<T>>),
    /// EIP-7702 receipt envelope (`0x4`).
    #[cfg_attr(feature = "serde", serde(rename = "0x4", alias = "0x04"))]
    Eip7702(ReceiptWithBloom<AlloyReceipt<T>>),
    /// Diesis ML-DSA receipt envelope (`0x70`).
    #[cfg_attr(feature = "serde", serde(rename = "0x70"))]
    MlDsa(ReceiptWithBloom<AlloyReceipt<T>>),
}

#[cfg(feature = "serde")]
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for DiesisReceiptEnvelope<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct ReceiptEnvelopeHelper<T> {
            #[serde(default, rename = "type", with = "alloy_serde::quantity::opt")]
            ty: Option<u8>,
            #[serde(flatten)]
            receipt: ReceiptWithBloom<AlloyReceipt<T>>,
        }

        let helper = ReceiptEnvelopeHelper::<T>::deserialize(deserializer)?;
        let ty = DiesisTxType::try_from(helper.ty.unwrap_or(LEGACY_TX_TYPE_ID))
            .map_err(serde::de::Error::custom)?;
        Ok(Self::from_typed(ty, helper.receipt))
    }
}

impl<T> DiesisReceiptEnvelope<T> {
    /// Creates the envelope for a given [`DiesisTxType`] and receipt.
    pub fn from_typed<R>(tx_type: DiesisTxType, receipt: R) -> Self
    where
        R: Into<ReceiptWithBloom<AlloyReceipt<T>>>,
    {
        match tx_type {
            DiesisTxType::Legacy => Self::Legacy(receipt.into()),
            DiesisTxType::Eip2930 => Self::Eip2930(receipt.into()),
            DiesisTxType::Eip1559 => Self::Eip1559(receipt.into()),
            DiesisTxType::Eip4844 => Self::Eip4844(receipt.into()),
            DiesisTxType::Eip7702 => Self::Eip7702(receipt.into()),
            DiesisTxType::MlDsa => Self::MlDsa(receipt.into()),
        }
    }

    /// Converts the receipt's log type by applying a function to each log.
    pub fn map_logs<U>(self, f: impl FnMut(T) -> U) -> DiesisReceiptEnvelope<U> {
        match self {
            Self::Legacy(r) => DiesisReceiptEnvelope::Legacy(r.map_logs(f)),
            Self::Eip2930(r) => DiesisReceiptEnvelope::Eip2930(r.map_logs(f)),
            Self::Eip1559(r) => DiesisReceiptEnvelope::Eip1559(r.map_logs(f)),
            Self::Eip4844(r) => DiesisReceiptEnvelope::Eip4844(r.map_logs(f)),
            Self::Eip7702(r) => DiesisReceiptEnvelope::Eip7702(r.map_logs(f)),
            Self::MlDsa(r) => DiesisReceiptEnvelope::MlDsa(r.map_logs(f)),
        }
    }

    /// Returns the [`DiesisTxType`] of this receipt envelope.
    pub const fn tx_type(&self) -> DiesisTxType {
        match self {
            Self::Legacy(_) => DiesisTxType::Legacy,
            Self::Eip2930(_) => DiesisTxType::Eip2930,
            Self::Eip1559(_) => DiesisTxType::Eip1559,
            Self::Eip4844(_) => DiesisTxType::Eip4844,
            Self::Eip7702(_) => DiesisTxType::Eip7702,
            Self::MlDsa(_) => DiesisTxType::MlDsa,
        }
    }

    /// Returns a reference to the inner [`ReceiptWithBloom`].
    pub const fn as_receipt_with_bloom(&self) -> &ReceiptWithBloom<AlloyReceipt<T>> {
        match self {
            Self::Legacy(r) |
            Self::Eip2930(r) |
            Self::Eip1559(r) |
            Self::Eip4844(r) |
            Self::Eip7702(r) |
            Self::MlDsa(r) => r,
        }
    }

    /// Consumes `self` and returns the underlying [`AlloyReceipt`].
    pub fn into_receipt(self) -> AlloyReceipt<T> {
        match self {
            Self::Legacy(r) |
            Self::Eip2930(r) |
            Self::Eip1559(r) |
            Self::Eip4844(r) |
            Self::Eip7702(r) |
            Self::MlDsa(r) => r.receipt,
        }
    }

    /// Returns true if the transaction succeeded.
    pub const fn is_success(&self) -> bool {
        self.status()
    }

    /// Returns the coerced status of the receipt.
    pub const fn status(&self) -> bool {
        self.as_receipt_with_bloom().receipt.status.coerce_status()
    }

    /// Returns the cumulative gas used at this receipt.
    pub const fn cumulative_gas_used(&self) -> u64 {
        self.as_receipt_with_bloom().receipt.cumulative_gas_used
    }

    /// Returns the receipt logs.
    pub fn logs(&self) -> &[T] {
        &self.as_receipt_with_bloom().receipt.logs
    }

    /// Returns the receipt logs bloom filter.
    pub const fn logs_bloom(&self) -> &Bloom {
        &self.as_receipt_with_bloom().logs_bloom
    }
}

impl<T> From<ReceiptEnvelope<T>> for DiesisReceiptEnvelope<T> {
    fn from(value: ReceiptEnvelope<T>) -> Self {
        match value {
            ReceiptEnvelope::Legacy(r) => Self::Legacy(r),
            ReceiptEnvelope::Eip2930(r) => Self::Eip2930(r),
            ReceiptEnvelope::Eip1559(r) => Self::Eip1559(r),
            ReceiptEnvelope::Eip4844(r) => Self::Eip4844(r),
            ReceiptEnvelope::Eip7702(r) => Self::Eip7702(r),
        }
    }
}

impl<T> TryFrom<DiesisReceiptEnvelope<T>> for ReceiptEnvelope<T> {
    type Error = ValueError<DiesisReceiptEnvelope<T>>;

    fn try_from(value: DiesisReceiptEnvelope<T>) -> Result<Self, Self::Error> {
        match value {
            DiesisReceiptEnvelope::Legacy(r) => Ok(Self::Legacy(r)),
            DiesisReceiptEnvelope::Eip2930(r) => Ok(Self::Eip2930(r)),
            DiesisReceiptEnvelope::Eip1559(r) => Ok(Self::Eip1559(r)),
            DiesisReceiptEnvelope::Eip4844(r) => Ok(Self::Eip4844(r)),
            DiesisReceiptEnvelope::Eip7702(r) => Ok(Self::Eip7702(r)),
            DiesisReceiptEnvelope::MlDsa(r) => Err(ValueError::new_static(
                DiesisReceiptEnvelope::MlDsa(r),
                "ML-DSA receipts are not representable as Ethereum receipt envelopes",
            )),
        }
    }
}

impl<T> TxReceipt for DiesisReceiptEnvelope<T>
where
    T: Clone + fmt::Debug + PartialEq + Eq + Send + Sync,
{
    type Log = T;

    fn status_or_post_state(&self) -> Eip658Value {
        self.as_receipt_with_bloom().receipt.status
    }

    fn status(&self) -> bool {
        Self::status(self)
    }

    fn bloom(&self) -> Bloom {
        *self.logs_bloom()
    }

    fn cumulative_gas_used(&self) -> u64 {
        Self::cumulative_gas_used(self)
    }

    fn logs(&self) -> &[T] {
        Self::logs(self)
    }

    fn into_logs(self) -> Vec<Self::Log> {
        self.into_receipt().logs
    }
}

impl<T> Typed2718 for DiesisReceiptEnvelope<T> {
    fn ty(&self) -> u8 {
        self.tx_type().ty()
    }
}

impl<T> IsTyped2718 for DiesisReceiptEnvelope<T> {
    fn is_type(type_id: u8) -> bool {
        DiesisTxType::try_from(type_id).is_ok()
    }
}

impl<T: Encodable + Send + Sync> Encodable2718 for DiesisReceiptEnvelope<T> {
    fn type_flag(&self) -> Option<u8> {
        (!self.tx_type().is_legacy()).then(|| self.ty())
    }

    fn encode_2718_len(&self) -> usize {
        self.as_receipt_with_bloom().length() + usize::from(!self.tx_type().is_legacy())
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        if let Some(ty) = self.type_flag() {
            out.put_u8(ty);
        }
        self.as_receipt_with_bloom().encode(out);
    }
}

impl<T: Decodable> Decodable2718 for DiesisReceiptEnvelope<T> {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        let tx_type = DiesisTxType::try_from(ty)?;
        if tx_type.is_legacy() {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        let receipt = ReceiptWithBloom::<AlloyReceipt<T>>::decode(buf)?;
        Ok(Self::from_typed(tx_type, receipt))
    }

    fn fallback_decode(buf: &mut &[u8]) -> Eip2718Result<Self> {
        let receipt = ReceiptWithBloom::<AlloyReceipt<T>>::decode(buf)?;
        Ok(Self::Legacy(receipt))
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::TransactionSigned;
    use alloy_consensus::{ReceiptWithBloom, TxType};
    use alloy_eips::eip2718::{Decodable2718, Encodable2718};
    use alloy_primitives::{
        address, b256, bytes, hex_literal::hex, Address, Bloom, Bytes, Log, LogData,
    };
    use alloy_rlp::{Decodable, Encodable};
    use reth_codecs::Compact;
    use reth_primitives_traits::proofs::{
        calculate_receipt_root, calculate_transaction_root, calculate_withdrawals_root,
    };

    #[test]
    fn ml_dsa_receipt_preserves_the_wire_and_compact_encodings() {
        let receipt = Receipt {
            tx_type: DiesisTxType::MlDsa,
            success: true,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
        };
        let with_bloom = ReceiptWithBloom { receipt: receipt.clone(), logs_bloom: Bloom::ZERO };

        let mut expected = vec![0x70, 0xf9, 0x01, 0x08, 0x01, 0x82, 0x52, 0x08, 0xb9, 0x01, 0x00];
        expected.extend([0; 256]);
        expected.push(0xc0);
        assert_eq!(with_bloom.encoded_2718(), expected);
        assert_eq!(ReceiptWithBloom::<Receipt>::decode_2718_exact(&expected).unwrap(), with_bloom);

        let mut compact = Vec::new();
        receipt.to_compact(&mut compact);
        assert_eq!(compact, [0x17, 0x70, 0x52, 0x08, 0x00]);
        let (decoded, remainder) = Receipt::from_compact(&compact, compact.len());
        assert_eq!(decoded, receipt);
        assert!(remainder.is_empty());
    }

    /// Ethereum full block.
    ///
    /// Withdrawals can be optionally included at the end of the RLP encoded message.
    pub(crate) type Block<T = TransactionSigned> = alloy_consensus::Block<T>;

    #[test]
    #[cfg(feature = "reth-codec")]
    fn test_decode_receipt() {
        reth_codecs::test_utils::test_decode::<Receipt<TxType>>(&hex!(
            "c428b52ffd23fc42696156b10200f034792b6a94c3850215c2fef7aea361a0c31b79d9a32652eefc0d4e2e730036061cff7344b6fc6132b50cda0ed810a991ae58ef013150c12b2522533cb3b3a8b19b7786a8b5ff1d3cdc84225e22b02def168c8858df"
        ));
    }

    // Test vector from: https://eips.ethereum.org/EIPS/eip-2481
    #[test]
    fn encode_legacy_receipt() {
        let expected = hex!(
            "f901668001b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f85ff85d940000000000000000000000000000000000000011f842a0000000000000000000000000000000000000000000000000000000000000deada0000000000000000000000000000000000000000000000000000000000000beef830100ff"
        );

        let mut data = Vec::with_capacity(expected.length());
        let receipt = ReceiptWithBloom {
            receipt: Receipt {
                tx_type: TxType::Legacy,
                cumulative_gas_used: 0x1u64,
                logs: vec![Log::new_unchecked(
                    Address::with_last_byte(0x11),
                    vec![
                        b256!("0x000000000000000000000000000000000000000000000000000000000000dead"),
                        b256!("0x000000000000000000000000000000000000000000000000000000000000beef"),
                    ],
                    bytes!("0100ff"),
                )],
                success: false,
            },
            logs_bloom: Bloom::ZERO,
        };

        receipt.encode(&mut data);

        // check that the rlp length equals the length of the expected rlp
        assert_eq!(receipt.length(), expected.len());
        assert_eq!(data, expected);
    }

    // Test vector from: https://eips.ethereum.org/EIPS/eip-2481
    #[test]
    fn decode_legacy_receipt() {
        let data = hex!(
            "f901668001b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f85ff85d940000000000000000000000000000000000000011f842a0000000000000000000000000000000000000000000000000000000000000deada0000000000000000000000000000000000000000000000000000000000000beef830100ff"
        );

        // EIP658Receipt
        let expected = ReceiptWithBloom {
            receipt: Receipt {
                tx_type: TxType::Legacy,
                cumulative_gas_used: 0x1u64,
                logs: vec![Log::new_unchecked(
                    Address::with_last_byte(0x11),
                    vec![
                        b256!("0x000000000000000000000000000000000000000000000000000000000000dead"),
                        b256!("0x000000000000000000000000000000000000000000000000000000000000beef"),
                    ],
                    bytes!("0100ff"),
                )],
                success: false,
            },
            logs_bloom: Bloom::ZERO,
        };

        let receipt = ReceiptWithBloom::decode(&mut &data[..]).unwrap();
        assert_eq!(receipt, expected);
    }

    #[test]
    fn gigantic_receipt() {
        let receipt = Receipt {
            cumulative_gas_used: 16747627,
            success: true,
            tx_type: TxType::Legacy,
            logs: vec![
                Log::new_unchecked(
                    address!("0x4bf56695415f725e43c3e04354b604bcfb6dfb6e"),
                    vec![b256!(
                        "0xc69dc3d7ebff79e41f525be431d5cd3cc08f80eaf0f7819054a726eeb7086eb9"
                    )],
                    Bytes::from(vec![1; 0xffffff]),
                ),
                Log::new_unchecked(
                    address!("0xfaca325c86bf9c2d5b413cd7b90b209be92229c2"),
                    vec![b256!(
                        "0x8cca58667b1e9ffa004720ac99a3d61a138181963b294d270d91c53d36402ae2"
                    )],
                    Bytes::from(vec![1; 0xffffff]),
                ),
            ],
        };

        let mut data = vec![];
        receipt.to_compact(&mut data);
        let (decoded, _) = Receipt::<TxType>::from_compact(&data[..], data.len());
        assert_eq!(decoded, receipt);
    }

    #[test]
    fn test_encode_2718_length() {
        let receipt = ReceiptWithBloom {
            receipt: Receipt {
                tx_type: TxType::Eip1559,
                success: true,
                cumulative_gas_used: 21000,
                logs: vec![],
            },
            logs_bloom: Bloom::default(),
        };

        let encoded = receipt.encoded_2718();
        assert_eq!(
            encoded.len(),
            receipt.encode_2718_len(),
            "Encoded length should match the actual encoded data length"
        );

        // Test for legacy receipt as well
        let legacy_receipt = ReceiptWithBloom {
            receipt: Receipt {
                tx_type: TxType::Legacy,
                success: true,
                cumulative_gas_used: 21000,
                logs: vec![],
            },
            logs_bloom: Bloom::default(),
        };

        let legacy_encoded = legacy_receipt.encoded_2718();
        assert_eq!(
            legacy_encoded.len(),
            legacy_receipt.encode_2718_len(),
            "Encoded length for legacy receipt should match the actual encoded data length"
        );
    }

    #[test]
    fn check_transaction_root() {
        let data = &hex!(
            "f90262f901f9a092230ce5476ae868e98c7979cfc165a93f8b6ad1922acf2df62e340916efd49da01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347942adc25665018aa1fe0e6bc666dac8fc2697ff9baa02307107a867056ca33b5087e77c4174f47625e48fb49f1c70ced34890ddd88f3a08151d548273f6683169524b66ca9fe338b9ce42bc3540046c828fd939ae23bcba0c598f69a5674cae9337261b669970e24abc0b46e6d284372a239ec8ccbf20b0ab901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000083020000018502540be40082a8618203e800a00000000000000000000000000000000000000000000000000000000000000000880000000000000000f863f861800a8405f5e10094100000000000000000000000000000000000000080801ba07e09e26678ed4fac08a249ebe8ed680bf9051a5e14ad223e4b2b9d26e0208f37a05f6e3f188e3e6eab7d7d3b6568f5eac7d687b08d307d3154ccd8c87b4630509bc0"
        );
        let block_rlp = &mut data.as_slice();
        let block: Block = Block::decode(block_rlp).unwrap();

        let tx_root = calculate_transaction_root(&block.body.transactions);
        assert_eq!(block.transactions_root, tx_root, "Must be the same");
    }

    #[test]
    fn check_withdrawals_root() {
        // Single withdrawal, amount 0
        // https://github.com/ethereum/tests/blob/9760400e667eba241265016b02644ef62ab55de2/BlockchainTests/EIPTests/bc4895-withdrawals/amountIs0.json
        let data = &hex!(
            "f90238f90219a0151934ad9b654c50197f37018ee5ee9bb922dec0a1b5e24a6d679cb111cdb107a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347942adc25665018aa1fe0e6bc666dac8fc2697ff9baa0046119afb1ab36aaa8f66088677ed96cd62762f6d3e65642898e189fbe702d51a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b90100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008001887fffffffffffffff8082079e42a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b42188000000000000000009a048a703da164234812273ea083e4ec3d09d028300cd325b46a6a75402e5a7ab95c0c0d9d8808094c94f5374fce5edbc8e2a8697c15331677e6ebf0b80"
        );
        let block: Block = Block::decode(&mut data.as_slice()).unwrap();
        assert!(block.body.withdrawals.is_some());
        let withdrawals = block.body.withdrawals.as_ref().unwrap();
        assert_eq!(withdrawals.len(), 1);
        let withdrawals_root = calculate_withdrawals_root(withdrawals);
        assert_eq!(block.withdrawals_root, Some(withdrawals_root));

        // 4 withdrawals, identical indices
        // https://github.com/ethereum/tests/blob/9760400e667eba241265016b02644ef62ab55de2/BlockchainTests/EIPTests/bc4895-withdrawals/twoIdenticalIndex.json
        let data = &hex!(
            "f9028cf90219a0151934ad9b654c50197f37018ee5ee9bb922dec0a1b5e24a6d679cb111cdb107a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347942adc25665018aa1fe0e6bc666dac8fc2697ff9baa0ccf7b62d616c2ad7af862d67b9dcd2119a90cebbff8c3cd1e5d7fc99f8755774a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b90100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008001887fffffffffffffff8082079e42a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b42188000000000000000009a0a95b9a7b58a6b3cb4001eb0be67951c5517141cb0183a255b5cae027a7b10b36c0c0f86cda808094c94f5374fce5edbc8e2a8697c15331677e6ebf0b822710da028094c94f5374fce5edbc8e2a8697c15331677e6ebf0b822710da018094c94f5374fce5edbc8e2a8697c15331677e6ebf0b822710da028094c94f5374fce5edbc8e2a8697c15331677e6ebf0b822710"
        );
        let block: Block = Block::decode(&mut data.as_slice()).unwrap();
        assert!(block.body.withdrawals.is_some());
        let withdrawals = block.body.withdrawals.as_ref().unwrap();
        assert_eq!(withdrawals.len(), 4);
        let withdrawals_root = calculate_withdrawals_root(withdrawals);
        assert_eq!(block.withdrawals_root, Some(withdrawals_root));
    }
    #[test]
    fn check_receipt_root_optimism() {
        let logs = vec![Log {
            address: Address::ZERO,
            data: LogData::new_unchecked(vec![], Default::default()),
        }];
        let bloom = Bloom::with_last_byte(1);
        let receipt = ReceiptWithBloom {
            receipt: Receipt {
                tx_type: TxType::Eip2930,
                success: true,
                cumulative_gas_used: 102068,
                logs,
            },
            logs_bloom: bloom,
        };
        let receipt = vec![receipt];
        let root = calculate_receipt_root(&receipt);
        assert_eq!(
            root,
            b256!("0xfe70ae4a136d98944951b2123859698d59ad251a381abc9960fa81cae3d0d4a0")
        );
    }

    // Ensures that reth and alloy receipts encode to the same JSON
    #[test]
    #[cfg(feature = "rpc")]
    fn test_receipt_serde() {
        // `TxReceipt` provides `into_with_bloom`; it is not otherwise in scope
        // under the feature set selected when this crate is built alongside
        // `reth-rpc-eth-types` (feature unification).
        use alloy_consensus::{ReceiptEnvelope, TxReceipt};

        let input = r#"{"status":"0x1","cumulativeGasUsed":"0x175cc0e","logs":[{"address":"0xa18b9ca2a78660d44ab38ae72e72b18792ffe413","topics":["0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925","0x000000000000000000000000e7e7d8006cbff47bc6ac2dabf592c98e97502708","0x0000000000000000000000007a250d5630b4cf539739df2c5dacb4c659f2488d"],"data":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","blockHash":"0xbf9e6a368a399f996a0f0b27cab4191c028c3c99f5f76ea08a5b70b961475fcb","blockNumber":"0x164b59f","blockTimestamp":"0x68c9a713","transactionHash":"0x533aa9e57865675bb94f41aa2895c0ac81eee69686c77af16149c301e19805f1","transactionIndex":"0x14d","logIndex":"0x238","removed":false}],"logsBloom":"0x00000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000400000040000000000000004000000000000000000000000000000000000000000000020000000000000000000000000080000000000000000000000000200000020000000000000000000000000000000000000000000000000000000000000020000010000000000000000000000000000000000000000000000000000000000000","type":"0x2","transactionHash":"0x533aa9e57865675bb94f41aa2895c0ac81eee69686c77af16149c301e19805f1","transactionIndex":"0x14d","blockHash":"0xbf9e6a368a399f996a0f0b27cab4191c028c3c99f5f76ea08a5b70b961475fcb","blockNumber":"0x164b59f","gasUsed":"0xb607","effectiveGasPrice":"0x4a3ee768","from":"0xe7e7d8006cbff47bc6ac2dabf592c98e97502708","to":"0xa18b9ca2a78660d44ab38ae72e72b18792ffe413","contractAddress":null}"#;
        let receipt: RpcReceipt<TxType> = serde_json::from_str(input).unwrap();
        let envelope: ReceiptEnvelope<alloy_rpc_types_eth::Log> =
            serde_json::from_str(input).unwrap();

        assert_eq!(envelope, receipt.clone().into());

        let json_envelope = serde_json::to_value(&envelope).unwrap();
        let json_receipt = serde_json::to_value(receipt.into_with_bloom()).unwrap();
        assert_eq!(json_envelope, json_receipt);
    }

    #[test]
    fn diesis_receipt_envelope_2718_roundtrip_ml_dsa() {
        let receipt = AlloyReceipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 120_000,
            logs: Vec::<Log>::new(),
        };
        let env =
            DiesisReceiptEnvelope::MlDsa(ReceiptWithBloom { receipt, logs_bloom: Bloom::ZERO });
        assert_eq!(env.ty(), crate::ML_DSA_TX_TYPE_ID);
        assert_eq!(env.tx_type(), DiesisTxType::MlDsa);

        let encoded = env.encoded_2718();
        assert_eq!(encoded[0], crate::ML_DSA_TX_TYPE_ID);
        assert_eq!(encoded.len(), env.encode_2718_len());
        let decoded = DiesisReceiptEnvelope::decode_2718_exact(&encoded).unwrap();
        assert_eq!(decoded, env);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn diesis_receipt_envelope_serde_roundtrip_ml_dsa() {
        let receipt = AlloyReceipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 250_000,
            logs: Vec::<Log>::new(),
        };
        let env =
            DiesisReceiptEnvelope::MlDsa(ReceiptWithBloom { receipt, logs_bloom: Bloom::ZERO });
        let value = serde_json::to_value(&env).unwrap();
        assert_eq!(value["type"], "0x70");
        assert_eq!(value["status"], "0x1");
        let roundtrip: DiesisReceiptEnvelope<Log> = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip, env);
    }
}
