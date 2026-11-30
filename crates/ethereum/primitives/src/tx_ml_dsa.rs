//! ML-DSA (FIPS 204) post-quantum transaction type.
//!
//! This module defines [`TxMlDsa`], a custom transaction type (type byte `0x70`)
//! for transactions signed with ML-DSA instead of ECDSA. Key differences from
//! standard Ethereum transaction types:
//!
//! - ML-DSA cannot recover the public key from a signature, so `sender` is an explicit field in the
//!   transaction body.
//! - The ML-DSA signature lives inside the transaction struct (`ml_dsa_signature`), not in the
//!   outer `TransactionSigned::signature` field.
//! - The full public key can be carried on first-use transactions, then omitted on subsequent
//!   transactions once registry verification can use the cached key.

use alloc::vec::Vec;
use alloy_consensus::{
    transaction::{SignerRecoverable, TxHashRef},
    SignableTransaction, Signed, Transaction, Typed2718,
};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718, IsTyped2718},
    eip2930::AccessList,
};
use alloy_primitives::{
    bytes::BufMut, keccak256, Address, Bytes, ChainId, Signature, TxHash, TxKind, B256, U256,
};
use alloy_rlp::{Decodable, Encodable, Header};
use core::{
    fmt,
    hash::{Hash, Hasher},
    mem,
    ops::Deref,
};
use reth_primitives_traits::{sync::OnceLock, transaction::signed::RecoveryError, InMemorySize};

/// Type identifier for ML-DSA post-quantum transactions.
pub const ML_DSA_TX_TYPE_ID: u8 = 0x70;
/// ML-DSA-44 public key length in bytes.
pub const ML_DSA_44_PUBKEY_LEN: usize = 1312;
/// ML-DSA-65 public key length in bytes.
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
/// ML-DSA-87 public key length in bytes.
pub const ML_DSA_87_PUBKEY_LEN: usize = 2592;
/// ML-DSA-44 signature length in bytes.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-87 signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Verification gas for an ML-DSA-44 transaction signature.
pub const ML_DSA_44_VERIFY_GAS: u64 = 3_000;
/// Verification gas for an ML-DSA-65 transaction signature.
pub const ML_DSA_65_VERIFY_GAS: u64 = 4_500;
/// Verification gas for an ML-DSA-87 transaction signature.
pub const ML_DSA_87_VERIFY_GAS: u64 = 6_500;
/// Base registry write gas for first-use ML-DSA public key registration (2 metadata slots).
pub const ML_DSA_REGISTRY_WRITE_BASE_GAS: u64 = 40_000;
/// Per-byte registry write gas for first-use ML-DSA public key registration (`20_000 / 32`).
pub const ML_DSA_REGISTRY_WRITE_PER_BYTE_GAS: u64 = 625;
/// Cold `SLOAD` gas charged per storage slot read from the ML-DSA key registry.
pub const ML_DSA_REGISTRY_SLOAD_GAS: u64 = 2_100;
/// Witness calldata gas per zero byte in `pubkey` or `ml_dsa_signature`.
pub const ML_DSA_WITNESS_ZERO_BYTE_GAS: u64 = 4;
/// Witness calldata gas per non-zero byte in `pubkey` or `ml_dsa_signature`.
pub const ML_DSA_WITNESS_NONZERO_BYTE_GAS: u64 = 16;

/// How an ML-DSA transaction supplies the public key needed for verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaPublicKeyMode {
    /// The transaction carries the full public key and can be used for first-use registration.
    Inline,
    /// The transaction omits the public key and expects a previously registered key for `sender`.
    Cached,
}

/// Why an ML-DSA transaction's declared sender cannot be used as its signer.
///
/// These are stateless checks only. Passing them does not authenticate the sender: the
/// ML-DSA signature and, for cached-key transactions, the registry key are checked by the
/// node's pool validator and executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlDsaDeclaredSenderError {
    /// The security level or key material lengths are malformed.
    KeyMaterialShape(alloy_rlp::Error),
    /// The declared sender is the zero address.
    ZeroSender,
    /// The inline public key hashes to an address other than the declared sender.
    InlineKeyAddressMismatch,
}

impl fmt::Display for MlDsaDeclaredSenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMaterialShape(err) => write!(f, "invalid ML-DSA key material shape: {err}"),
            Self::ZeroSender => f.write_str("ML-DSA sender is the zero address"),
            Self::InlineKeyAddressMismatch => {
                f.write_str("ML-DSA inline public key does not hash to the declared sender")
            }
        }
    }
}

impl core::error::Error for MlDsaDeclaredSenderError {}

/// Returns the expected public key length for an ML-DSA security level.
pub const fn expected_pubkey_len(level: u8) -> Option<usize> {
    match level {
        44 => Some(ML_DSA_44_PUBKEY_LEN),
        65 => Some(ML_DSA_65_PUBKEY_LEN),
        87 => Some(ML_DSA_87_PUBKEY_LEN),
        _ => None,
    }
}

/// Returns the expected signature length for an ML-DSA security level.
pub const fn expected_signature_len(level: u8) -> Option<usize> {
    match level {
        44 => Some(ML_DSA_44_SIGNATURE_LEN),
        65 => Some(ML_DSA_65_SIGNATURE_LEN),
        87 => Some(ML_DSA_87_SIGNATURE_LEN),
        _ => None,
    }
}

/// Returns the verification gas for an ML-DSA security level.
pub const fn ml_dsa_verify_gas(level: u8) -> Option<u64> {
    match level {
        44 => Some(ML_DSA_44_VERIFY_GAS),
        65 => Some(ML_DSA_65_VERIFY_GAS),
        87 => Some(ML_DSA_87_VERIFY_GAS),
        _ => None,
    }
}

/// Returns the first-use key registry write gas for an ML-DSA security level
/// (`40_000 + 625 * pk_len`).
pub const fn ml_dsa_registry_write_gas(level: u8) -> Option<u64> {
    match expected_pubkey_len(level) {
        Some(pk_len) => Some(
            ML_DSA_REGISTRY_WRITE_BASE_GAS + ML_DSA_REGISTRY_WRITE_PER_BYTE_GAS * pk_len as u64,
        ),
        None => None,
    }
}

/// Returns the cached-key registry read gas for an ML-DSA security level
/// (`(2 + pk_len.div_ceil(32)) * 2_100`).
pub const fn ml_dsa_registry_read_gas(level: u8) -> Option<u64> {
    match expected_pubkey_len(level) {
        Some(pk_len) => Some((2 + pk_len.div_ceil(32) as u64) * ML_DSA_REGISTRY_SLOAD_GAS),
        None => None,
    }
}

/// Returns the calldata gas charged for ML-DSA witness bytes (`pubkey` and `ml_dsa_signature`):
/// 4 gas per zero byte and 16 gas per non-zero byte.
pub fn ml_dsa_witness_calldata_gas(pubkey: &[u8], signature: &[u8]) -> u64 {
    let mut gas = 0u64;
    for &byte in pubkey.iter().chain(signature.iter()) {
        let byte_gas =
            if byte == 0 { ML_DSA_WITNESS_ZERO_BYTE_GAS } else { ML_DSA_WITNESS_NONZERO_BYTE_GAS };
        gas = gas.saturating_add(byte_gas);
    }
    gas
}

/// An ML-DSA (FIPS 204) post-quantum transaction.
///
/// Follows the EIP-1559 fee market model but uses ML-DSA signatures instead of
/// ECDSA. The sender address is explicit because ML-DSA does not support public
/// key recovery from signatures.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TxMlDsa {
    /// Chain ID for replay protection.
    pub chain_id: ChainId,
    /// Transaction nonce.
    pub nonce: u64,
    /// Maximum priority fee per gas (tip to the block producer).
    pub max_priority_fee_per_gas: u128,
    /// Maximum total fee per gas the sender is willing to pay.
    pub max_fee_per_gas: u128,
    /// Gas limit for this transaction.
    pub gas_limit: u64,
    /// Destination address (or create sentinel).
    pub to: TxKind,
    /// Value transferred in wei.
    pub value: U256,
    /// Calldata or init code.
    pub input: Bytes,
    /// EIP-2930 access list.
    pub access_list: AccessList,
    /// Explicit sender address (ML-DSA has no key recovery).
    pub sender: Address,
    /// ML-DSA security level: 44, 65, or 87.
    pub ml_dsa_level: u8,
    /// Full ML-DSA public key on first transaction, empty after registration.
    pub pubkey: Bytes,
    /// ML-DSA signature bytes.
    pub ml_dsa_signature: Bytes,
}

impl TxMlDsa {
    // -----------------------------------------------------------------------
    // RLP helpers – signing fields (the subset that gets hashed)
    // -----------------------------------------------------------------------

    /// RLP-encodes only the signing fields (no `ml_dsa_signature`).
    ///
    /// Signing fields: `chain_id`, nonce, `max_priority_fee_per_gas`, `max_fee_per_gas`,
    /// `gas_limit`, to, value, input, `access_list`, sender, `ml_dsa_level`, `pubkey`.
    pub fn rlp_encode_signing_fields(&self, out: &mut dyn BufMut) {
        self.chain_id.encode(out);
        self.nonce.encode(out);
        self.max_priority_fee_per_gas.encode(out);
        self.max_fee_per_gas.encode(out);
        self.gas_limit.encode(out);
        self.to.encode(out);
        self.value.encode(out);
        self.input.0.encode(out);
        self.access_list.encode(out);
        self.sender.encode(out);
        self.ml_dsa_level.encode(out);
        self.pubkey.0.encode(out);
    }

    /// Returns the RLP-encoded length of the signing fields (no RLP header).
    pub fn rlp_signing_fields_length(&self) -> usize {
        self.chain_id.length() +
            self.nonce.length() +
            self.max_priority_fee_per_gas.length() +
            self.max_fee_per_gas.length() +
            self.gas_limit.length() +
            self.to.length() +
            self.value.length() +
            self.input.0.length() +
            self.access_list.length() +
            self.sender.length() +
            self.ml_dsa_level.length() +
            self.pubkey.0.length()
    }

    // -----------------------------------------------------------------------
    // RLP helpers – all fields (signing fields + ml_dsa_signature)
    // -----------------------------------------------------------------------

    /// Returns the RLP-encoded length of all fields (no RLP header).
    pub fn rlp_encoded_fields_length(&self) -> usize {
        self.rlp_signing_fields_length() + self.ml_dsa_signature.0.length()
    }

    /// Returns whether this transaction carries inline public key material or
    /// expects key lookup from the sender registry.
    pub fn public_key_mode(&self) -> MlDsaPublicKeyMode {
        if self.pubkey.is_empty() {
            MlDsaPublicKeyMode::Cached
        } else {
            MlDsaPublicKeyMode::Inline
        }
    }

    /// Returns true when this transaction carries the full public key bytes.
    pub fn has_inline_pubkey(&self) -> bool {
        self.public_key_mode() == MlDsaPublicKeyMode::Inline
    }

    /// Validates only the deterministic shape of ML-DSA key material.
    ///
    /// This does not verify the ML-DSA signature or bind `sender` to a key registry.
    /// Higher layers must do that with `signature_hash()`, `pubkey`, and registry state.
    pub fn validate_key_material_shape(&self) -> alloy_rlp::Result<()> {
        validate_pubkey_len(&self.pubkey, self.ml_dsa_level)?;
        validate_signature_len(&self.ml_dsa_signature, self.ml_dsa_level)
    }

    /// RLP-encodes all fields (signing fields + `ml_dsa_signature`).
    pub fn rlp_encode_fields(&self, out: &mut dyn BufMut) {
        self.rlp_encode_signing_fields(out);
        self.ml_dsa_signature.0.encode(out);
    }

    /// Decodes all fields from RLP bytes (assumes the RLP list header has
    /// already been consumed).
    pub fn rlp_decode_fields(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let chain_id = Decodable::decode(buf)?;
        let nonce = Decodable::decode(buf)?;
        let max_priority_fee_per_gas = Decodable::decode(buf)?;
        let max_fee_per_gas = Decodable::decode(buf)?;
        let gas_limit = Decodable::decode(buf)?;
        let to = Decodable::decode(buf)?;
        let value = Decodable::decode(buf)?;
        let input = Decodable::decode(buf)?;
        let access_list = Decodable::decode(buf)?;
        let sender = Decodable::decode(buf)?;
        let ml_dsa_level = Decodable::decode(buf)?;
        let pubkey = decode_pubkey_field(buf, ml_dsa_level)?;
        let ml_dsa_signature = decode_signature_field(buf, ml_dsa_level)?;

        Ok(Self {
            chain_id,
            nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to,
            value,
            input,
            access_list,
            sender,
            ml_dsa_level,
            pubkey,
            ml_dsa_signature,
        })
    }

    // -----------------------------------------------------------------------
    // Signing hash
    // -----------------------------------------------------------------------

    /// Computes the signing hash: `keccak256(0x70 || rlp_list([signing_fields]))`.
    ///
    /// The inline public key bytes are signed because their presence can affect
    /// first-use key registration semantics. The ML-DSA signature bytes are not signed.
    pub fn signature_hash(&self) -> B256 {
        let mut buf = alloc::vec::Vec::with_capacity(1 + self.rlp_signing_payload_length());
        buf.put_u8(ML_DSA_TX_TYPE_ID);
        let header = Header { list: true, payload_length: self.rlp_signing_fields_length() };
        header.encode(&mut buf);
        self.rlp_encode_signing_fields(&mut buf);
        keccak256(&buf)
    }

    // -----------------------------------------------------------------------
    // EIP-2718 encoding / decoding
    // -----------------------------------------------------------------------

    /// EIP-2718 encode: `0x70 || rlp_list([all_fields])`.
    pub fn eip2718_encode(&self, out: &mut dyn BufMut) {
        out.put_u8(ML_DSA_TX_TYPE_ID);
        let header = Header { list: true, payload_length: self.rlp_encoded_fields_length() };
        header.encode(out);
        self.rlp_encode_fields(out);
    }

    /// Returns the length of the EIP-2718 encoding.
    pub fn eip2718_encoded_length(&self) -> usize {
        let fields_len = self.rlp_encoded_fields_length();
        let header = Header { list: true, payload_length: fields_len };
        // 1 byte type + header + fields
        1 + header.length() + fields_len
    }

    /// Decodes from EIP-2718 body bytes (after the type byte has already been
    /// consumed).
    pub fn eip2718_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let remaining = buf.len();

        let tx = Self::rlp_decode_fields(buf)?;

        if buf.len() + header.payload_length != remaining {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }

        Ok(tx)
    }

    // -----------------------------------------------------------------------
    // Transaction hash
    // -----------------------------------------------------------------------

    /// Computes the transaction hash: `keccak256(eip2718_encoded)`.
    pub fn tx_hash(&self) -> TxHash {
        let mut buf = alloc::vec::Vec::with_capacity(self.eip2718_encoded_length());
        self.eip2718_encode(&mut buf);
        keccak256(&buf)
    }

    // -----------------------------------------------------------------------
    // Size estimation
    // -----------------------------------------------------------------------

    /// Returns the sender this transaction declares, after stateless checks only.
    ///
    /// ML-DSA cannot recover a key from a signature, so sender recovery for type `0x70`
    /// returns this declared sender. It checks the key material shape, rejects the zero
    /// address and, when the public key is inline, requires `keccak256(pubkey)[12..]` to
    /// equal `sender`. It performs no signature verification.
    ///
    /// The returned address is a **declared, unauthenticated** identity. Code must not treat
    /// it as authenticated until the node's ML-DSA check has verified the signature against
    /// the inline key or the sender's registered key (pool admission and block execution do
    /// this).
    pub fn declared_sender(&self) -> Result<Address, RecoveryError> {
        self.validate_key_material_shape().map_err(|err| {
            RecoveryError::from_source(MlDsaDeclaredSenderError::KeyMaterialShape(err))
        })?;
        if self.sender.is_zero() {
            return Err(RecoveryError::from_source(MlDsaDeclaredSenderError::ZeroSender));
        }
        if self.has_inline_pubkey() && keccak256(&self.pubkey)[12..] != self.sender[..] {
            return Err(RecoveryError::from_source(
                MlDsaDeclaredSenderError::InlineKeyAddressMismatch,
            ));
        }
        Ok(self.sender)
    }

    /// Returns a heuristic for the in-memory size of this transaction.
    pub fn size(&self) -> usize {
        mem::size_of::<Self>() +
            self.access_list.size() +
            self.input.len() +
            self.pubkey.len() +
            self.ml_dsa_signature.len()
    }

    /// Returns the ML-DSA intrinsic gas surcharge beyond standard Ethereum intrinsic gas:
    /// `verify_gas + witness_calldata_gas(pubkey, ml_dsa_signature) + registry_write_or_read_gas`.
    ///
    /// Returns `None` if [`Self::ml_dsa_level`] is unsupported.
    pub fn intrinsic_gas_surcharge(&self) -> Option<u64> {
        let verify_gas = ml_dsa_verify_gas(self.ml_dsa_level)?;
        let registry_gas = if self.has_inline_pubkey() {
            ml_dsa_registry_write_gas(self.ml_dsa_level)?
        } else {
            ml_dsa_registry_read_gas(self.ml_dsa_level)?
        };
        let witness_gas = ml_dsa_witness_calldata_gas(&self.pubkey, &self.ml_dsa_signature);
        Some(verify_gas.saturating_add(witness_gas).saturating_add(registry_gas))
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    /// Length of the signing payload: header + signing fields.
    fn rlp_signing_payload_length(&self) -> usize {
        let fields_len = self.rlp_signing_fields_length();
        let header = Header { list: true, payload_length: fields_len };
        header.length() + fields_len
    }
}

fn decode_pubkey_field(buf: &mut &[u8], level: u8) -> alloy_rlp::Result<Bytes> {
    let bytes = Header::decode_bytes(buf, false)?;
    validate_pubkey_len(bytes, level)?;
    Ok(Bytes::copy_from_slice(bytes))
}

fn decode_signature_field(buf: &mut &[u8], level: u8) -> alloy_rlp::Result<Bytes> {
    let bytes = Header::decode_bytes(buf, false)?;
    validate_signature_len(bytes, level)?;
    Ok(Bytes::copy_from_slice(bytes))
}

fn validate_pubkey_len(bytes: &[u8], level: u8) -> alloy_rlp::Result<()> {
    let expected_len = expected_pubkey_len(level)
        .ok_or(alloy_rlp::Error::Custom("unsupported ML-DSA security level"))?;
    if !bytes.is_empty() && bytes.len() != expected_len {
        return Err(alloy_rlp::Error::Custom("invalid ML-DSA public key length"));
    }
    Ok(())
}

fn validate_signature_len(bytes: &[u8], level: u8) -> alloy_rlp::Result<()> {
    let expected_len = expected_signature_len(level)
        .ok_or(alloy_rlp::Error::Custom("unsupported ML-DSA security level"))?;
    if bytes.len() != expected_len {
        return Err(alloy_rlp::Error::Custom("invalid ML-DSA signature length"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// alloy_consensus::Transaction
// ---------------------------------------------------------------------------

impl Transaction for TxMlDsa {
    #[inline]
    fn chain_id(&self) -> Option<ChainId> {
        Some(self.chain_id)
    }

    #[inline]
    fn nonce(&self) -> u64 {
        self.nonce
    }

    #[inline]
    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    #[inline]
    fn gas_price(&self) -> Option<u128> {
        None
    }

    #[inline]
    fn max_fee_per_gas(&self) -> u128 {
        self.max_fee_per_gas
    }

    #[inline]
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        Some(self.max_priority_fee_per_gas)
    }

    #[inline]
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        None
    }

    #[inline]
    fn priority_fee_or_price(&self) -> u128 {
        self.max_priority_fee_per_gas
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        alloy_eips::eip1559::calc_effective_gas_price(
            self.max_fee_per_gas,
            self.max_priority_fee_per_gas,
            base_fee,
        )
    }

    #[inline]
    fn is_dynamic_fee(&self) -> bool {
        true
    }

    #[inline]
    fn kind(&self) -> TxKind {
        self.to
    }

    #[inline]
    fn is_create(&self) -> bool {
        self.to.is_create()
    }

    #[inline]
    fn value(&self) -> U256 {
        self.value
    }

    #[inline]
    fn input(&self) -> &Bytes {
        &self.input
    }

    #[inline]
    fn access_list(&self) -> Option<&AccessList> {
        Some(&self.access_list)
    }

    #[inline]
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        None
    }

    #[inline]
    fn authorization_list(&self) -> Option<&[alloy_eips::eip7702::SignedAuthorization]> {
        None
    }
}

// ---------------------------------------------------------------------------
// Typed2718
// ---------------------------------------------------------------------------

impl Typed2718 for TxMlDsa {
    fn ty(&self) -> u8 {
        ML_DSA_TX_TYPE_ID
    }
}

// ---------------------------------------------------------------------------
// SignableTransaction<Signature>
//
// The ECDSA `Signature` is a dummy for type-system compatibility — the real
// signature lives in `self.ml_dsa_signature`.
// ---------------------------------------------------------------------------

impl SignableTransaction<Signature> for TxMlDsa {
    fn set_chain_id(&mut self, chain_id: ChainId) {
        self.chain_id = chain_id;
    }

    fn encode_for_signing(&self, out: &mut dyn alloy_rlp::BufMut) {
        // 0x70 || rlp_list([signing_fields])
        out.put_u8(ML_DSA_TX_TYPE_ID);
        let header = Header { list: true, payload_length: self.rlp_signing_fields_length() };
        header.encode(out);
        self.rlp_encode_signing_fields(out);
    }

    fn payload_len_for_signature(&self) -> usize {
        // 1 byte type prefix + header + signing fields
        1 + self.rlp_signing_payload_length()
    }

    fn into_signed(self, _signature: Signature) -> Signed<Self, Signature> {
        // The outer ECDSA signature is intentionally unused — the real ML-DSA
        // signature is carried in `self.ml_dsa_signature`.
        let hash = self.tx_hash();
        Signed::new_unchecked(self, Signature::new(U256::ZERO, U256::ZERO, false), hash)
    }
}

// ---------------------------------------------------------------------------
// Arbitrary
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for TxMlDsa {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        use alloy_primitives::Address;

        // Pick a valid ML-DSA security level.
        let ml_dsa_level = *u.choose(&[44u8, 65, 87])?;
        let pubkey_len = expected_pubkey_len(ml_dsa_level).expect("valid ML-DSA level");
        let signature_len = expected_signature_len(ml_dsa_level).expect("valid ML-DSA level");
        let pubkey = if u.arbitrary()? { arbitrary_bytes(u, pubkey_len)? } else { Bytes::new() };

        Ok(Self {
            chain_id: u.arbitrary()?,
            nonce: u.arbitrary()?,
            max_priority_fee_per_gas: u.arbitrary()?,
            max_fee_per_gas: u.arbitrary()?,
            gas_limit: u.arbitrary()?,
            to: u.arbitrary()?,
            value: u.arbitrary()?,
            input: u.arbitrary()?,
            access_list: u.arbitrary()?,
            sender: Address::arbitrary(u)?,
            ml_dsa_level,
            pubkey,
            ml_dsa_signature: arbitrary_bytes(u, signature_len)?,
        })
    }
}

#[cfg(any(test, feature = "arbitrary"))]
fn arbitrary_bytes<'a>(
    u: &mut arbitrary::Unstructured<'a>,
    len: usize,
) -> arbitrary::Result<Bytes> {
    let fill = u.arbitrary()?;
    Ok(Bytes::from(alloc::vec![fill; len]))
}

// ---------------------------------------------------------------------------
// Compact codec (RLP-based)
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "reth-codec"))]
impl reth_codecs::Compact for TxMlDsa {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: alloy_primitives::bytes::BufMut + AsMut<[u8]>,
    {
        let mut rlp_buf = alloc::vec::Vec::new();
        let header =
            alloy_rlp::Header { list: true, payload_length: self.rlp_encoded_fields_length() };
        header.encode(&mut rlp_buf);
        self.rlp_encode_fields(&mut rlp_buf);
        buf.put_slice(&rlp_buf);
        rlp_buf.len()
    }

    fn from_compact(buf: &[u8], _len: usize) -> (Self, &[u8]) {
        let mut remainder = buf;
        let header =
            alloy_rlp::Header::decode(&mut remainder).expect("invalid TxMlDsa compact header");
        assert!(header.list, "invalid TxMlDsa compact payload header");
        assert!(remainder.len() >= header.payload_length, "truncated TxMlDsa compact payload");
        let (mut body, rest) = remainder.split_at(header.payload_length);
        let tx = Self::rlp_decode_fields(&mut body).expect("invalid TxMlDsa compact fields");
        assert!(body.is_empty(), "TxMlDsa compact decode left trailing field bytes");
        (tx, rest)
    }
}

/// A signed ML-DSA (`0x70`) transaction paired with its lazily cached transaction hash.
///
/// Unlike ECDSA transactions wrapped in [`Signed`], ML-DSA transactions carry their signature
/// inside [`TxMlDsa::ml_dsa_signature`] and do not have an outer secp256k1 signature.
#[derive(Debug, Clone, Eq)]
pub struct SignedMlDsa {
    hash: OnceLock<TxHash>,
    tx: TxMlDsa,
}

impl SignedMlDsa {
    /// Creates a new [`SignedMlDsa`] with a precomputed hash.
    ///
    /// Caution: assumes `hash` equals `tx.tx_hash()`.
    pub fn new_unchecked(tx: TxMlDsa, hash: TxHash) -> Self {
        Self { hash: hash.into(), tx }
    }

    /// Creates a new [`SignedMlDsa`] whose hash is computed lazily on first access.
    pub const fn new_unhashed(tx: TxMlDsa) -> Self {
        Self { hash: OnceLock::new(), tx }
    }

    /// Returns a reference to the inner [`TxMlDsa`].
    #[inline]
    pub const fn tx(&self) -> &TxMlDsa {
        &self.tx
    }

    /// Consumes `self` and returns the inner [`TxMlDsa`].
    #[inline]
    pub fn into_tx(self) -> TxMlDsa {
        self.tx
    }

    /// Returns the canonical transaction hash (`keccak256(0x70 || rlp_list([...]))`).
    #[inline]
    pub fn hash(&self) -> &TxHash {
        self.hash.get_or_init(|| self.tx.tx_hash())
    }

    /// Splits `self` into the inner [`TxMlDsa`] and its canonical transaction hash.
    pub fn into_parts(self) -> (TxMlDsa, TxHash) {
        let hash = *self.hash.get_or_init(|| self.tx.tx_hash());
        (self.tx, hash)
    }
}

impl PartialEq for SignedMlDsa {
    fn eq(&self, other: &Self) -> bool {
        self.tx == other.tx && self.tx_hash() == other.tx_hash()
    }
}

impl Hash for SignedMlDsa {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.tx.hash(state);
    }
}

impl Deref for SignedMlDsa {
    type Target = TxMlDsa;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl AsRef<TxMlDsa> for SignedMlDsa {
    #[inline]
    fn as_ref(&self) -> &TxMlDsa {
        &self.tx
    }
}

impl From<TxMlDsa> for SignedMlDsa {
    #[inline]
    fn from(tx: TxMlDsa) -> Self {
        Self::new_unhashed(tx)
    }
}

impl From<SignedMlDsa> for TxMlDsa {
    #[inline]
    fn from(value: SignedMlDsa) -> Self {
        value.tx
    }
}

impl TxHashRef for SignedMlDsa {
    #[inline]
    fn tx_hash(&self) -> &TxHash {
        self.hash()
    }
}

impl Typed2718 for SignedMlDsa {
    #[inline]
    fn ty(&self) -> u8 {
        ML_DSA_TX_TYPE_ID
    }
}

impl IsTyped2718 for SignedMlDsa {
    #[inline]
    fn is_type(type_id: u8) -> bool {
        type_id == ML_DSA_TX_TYPE_ID
    }
}

impl Transaction for SignedMlDsa {
    #[inline]
    fn chain_id(&self) -> Option<ChainId> {
        self.tx.chain_id()
    }

    #[inline]
    fn nonce(&self) -> u64 {
        self.tx.nonce()
    }

    #[inline]
    fn gas_limit(&self) -> u64 {
        self.tx.gas_limit()
    }

    #[inline]
    fn gas_price(&self) -> Option<u128> {
        self.tx.gas_price()
    }

    #[inline]
    fn max_fee_per_gas(&self) -> u128 {
        self.tx.max_fee_per_gas()
    }

    #[inline]
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.tx.max_priority_fee_per_gas()
    }

    #[inline]
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.tx.max_fee_per_blob_gas()
    }

    #[inline]
    fn priority_fee_or_price(&self) -> u128 {
        self.tx.priority_fee_or_price()
    }

    #[inline]
    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.tx.effective_gas_price(base_fee)
    }

    #[inline]
    fn is_dynamic_fee(&self) -> bool {
        self.tx.is_dynamic_fee()
    }

    #[inline]
    fn kind(&self) -> TxKind {
        self.tx.kind()
    }

    #[inline]
    fn is_create(&self) -> bool {
        self.tx.is_create()
    }

    #[inline]
    fn value(&self) -> U256 {
        self.tx.value()
    }

    #[inline]
    fn input(&self) -> &Bytes {
        self.tx.input()
    }

    #[inline]
    fn access_list(&self) -> Option<&AccessList> {
        self.tx.access_list()
    }

    #[inline]
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.tx.blob_versioned_hashes()
    }

    #[inline]
    fn authorization_list(&self) -> Option<&[alloy_eips::eip7702::SignedAuthorization]> {
        self.tx.authorization_list()
    }
}

impl Encodable2718 for SignedMlDsa {
    #[inline]
    fn type_flag(&self) -> Option<u8> {
        Some(ML_DSA_TX_TYPE_ID)
    }

    #[inline]
    fn encode_2718_len(&self) -> usize {
        self.tx.eip2718_encoded_length()
    }

    #[inline]
    fn encode_2718(&self, out: &mut dyn BufMut) {
        self.tx.eip2718_encode(out);
    }

    #[inline]
    fn trie_hash(&self) -> B256 {
        *self.tx_hash()
    }
}

impl Decodable2718 for SignedMlDsa {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != ML_DSA_TX_TYPE_ID {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        let tx = TxMlDsa::eip2718_decode(buf).map_err(Eip2718Error::RlpError)?;
        Ok(Self::new_unhashed(tx))
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(Eip2718Error::UnexpectedType(0))
    }
}

impl Encodable for SignedMlDsa {
    #[inline]
    fn encode(&self, out: &mut dyn BufMut) {
        self.network_encode(out);
    }

    #[inline]
    fn length(&self) -> usize {
        self.network_len()
    }
}

impl Decodable for SignedMlDsa {
    #[inline]
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Self::network_decode(buf).map_err(Into::into)
    }
}

impl SignerRecoverable for SignedMlDsa {
    #[inline]
    fn recover_signer(&self) -> Result<Address, RecoveryError> {
        self.tx.declared_sender()
    }

    #[inline]
    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError> {
        self.tx.declared_sender()
    }

    #[inline]
    fn recover_unchecked_with_buf(&self, _buf: &mut Vec<u8>) -> Result<Address, RecoveryError> {
        self.tx.declared_sender()
    }
}

impl InMemorySize for SignedMlDsa {
    #[inline]
    fn size(&self) -> usize {
        self.tx.size() + mem::size_of::<OnceLock<TxHash>>()
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for SignedMlDsa {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::new_unhashed(TxMlDsa::arbitrary(u)?))
    }
}

#[cfg(feature = "serde")]
mod signed_ml_dsa_serde {
    use super::*;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SignedMlDsaSerdeHelper {
        #[serde(rename = "type", with = "alloy_serde::quantity")]
        ty: u8,
        #[serde(with = "alloy_serde::quantity")]
        chain_id: ChainId,
        #[serde(with = "alloy_serde::quantity")]
        nonce: u64,
        #[serde(with = "alloy_serde::quantity")]
        max_priority_fee_per_gas: u128,
        #[serde(with = "alloy_serde::quantity")]
        max_fee_per_gas: u128,
        #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
        gas_limit: u64,
        #[serde(default)]
        to: TxKind,
        value: U256,
        input: Bytes,
        #[serde(deserialize_with = "alloy_serde::null_as_default")]
        access_list: AccessList,
        sender: Address,
        #[serde(with = "alloy_serde::quantity")]
        ml_dsa_level: u8,
        pubkey: Bytes,
        ml_dsa_signature: Bytes,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hash: Option<TxHash>,
    }

    impl Serialize for SignedMlDsa {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let helper = SignedMlDsaSerdeHelper {
                ty: ML_DSA_TX_TYPE_ID,
                chain_id: self.tx.chain_id,
                nonce: self.tx.nonce,
                max_priority_fee_per_gas: self.tx.max_priority_fee_per_gas,
                max_fee_per_gas: self.tx.max_fee_per_gas,
                gas_limit: self.tx.gas_limit,
                to: self.tx.to,
                value: self.tx.value,
                input: self.tx.input.clone(),
                access_list: self.tx.access_list.clone(),
                sender: self.tx.sender,
                ml_dsa_level: self.tx.ml_dsa_level,
                pubkey: self.tx.pubkey.clone(),
                ml_dsa_signature: self.tx.ml_dsa_signature.clone(),
                hash: Some(*self.tx_hash()),
            };
            helper.serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for SignedMlDsa {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let helper = SignedMlDsaSerdeHelper::deserialize(deserializer)?;
            if helper.ty != ML_DSA_TX_TYPE_ID {
                return Err(serde::de::Error::custom("unexpected transaction type for ML-DSA"));
            }
            let tx = TxMlDsa {
                chain_id: helper.chain_id,
                nonce: helper.nonce,
                max_priority_fee_per_gas: helper.max_priority_fee_per_gas,
                max_fee_per_gas: helper.max_fee_per_gas,
                gas_limit: helper.gas_limit,
                to: helper.to,
                value: helper.value,
                input: helper.input,
                access_list: helper.access_list,
                sender: helper.sender,
                ml_dsa_level: helper.ml_dsa_level,
                pubkey: helper.pubkey,
                ml_dsa_signature: helper.ml_dsa_signature,
            };
            Ok(Self::new_unhashed(tx))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Address, Bytes, TxKind, B256, U256};

    /// Helper to create a sample transaction for testing.
    fn sample_tx() -> TxMlDsa {
        TxMlDsa {
            chain_id: 1,
            nonce: 42,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(Address::with_last_byte(0x42)),
            value: U256::from(1_000_000_000_000_000_000u128),
            input: Bytes::from(vec![0xca, 0xfe]),
            access_list: AccessList::default(),
            sender: Address::with_last_byte(0x01),
            ml_dsa_level: 65,
            pubkey: Bytes::from(vec![0xaa; ML_DSA_65_PUBKEY_LEN]),
            ml_dsa_signature: Bytes::from(vec![0xbb; ML_DSA_65_SIGNATURE_LEN]),
        }
    }

    fn decode_encoded_body(tx: &TxMlDsa) -> alloy_rlp::Result<TxMlDsa> {
        let mut buf = alloc::vec::Vec::new();
        tx.eip2718_encode(&mut buf);
        let mut body = &buf[1..];
        TxMlDsa::eip2718_decode(&mut body)
    }

    #[test]
    fn tx_type_is_0x70() {
        assert_eq!(ML_DSA_TX_TYPE_ID, 0x70);
        let tx = sample_tx();
        assert_eq!(tx.ty(), 0x70);
    }

    #[test]
    fn signature_hash_deterministic() {
        let tx = sample_tx();
        let h1 = tx.signature_hash();
        let h2 = tx.signature_hash();
        assert_eq!(h1, h2, "Signature hash must be deterministic");
        assert_ne!(h1, B256::ZERO, "Signature hash must not be zero");
    }

    #[test]
    fn signature_hash_changes_with_nonce() {
        let mut tx1 = sample_tx();
        tx1.nonce = 1;
        let mut tx2 = sample_tx();
        tx2.nonce = 2;
        assert_ne!(
            tx1.signature_hash(),
            tx2.signature_hash(),
            "Different nonces must produce different signature hashes"
        );
    }

    #[test]
    fn eip2718_roundtrip() {
        let tx = sample_tx();

        // Encode
        let mut buf = alloc::vec::Vec::new();
        tx.eip2718_encode(&mut buf);

        // Consume the type byte
        let mut slice = &buf[..];
        assert_eq!(slice[0], ML_DSA_TX_TYPE_ID);
        slice = &slice[1..];

        // Decode
        let decoded = TxMlDsa::eip2718_decode(&mut slice).expect("decode should succeed");
        assert!(slice.is_empty(), "all bytes should be consumed");
        assert_eq!(decoded, tx, "roundtrip should produce identical transaction");
    }

    #[test]
    fn eip2718_rejects_unsupported_ml_dsa_level_before_signature_decode() {
        let mut tx = sample_tx();
        tx.ml_dsa_level = 99;
        tx.pubkey = Bytes::new();

        let err = decode_encoded_body(&tx).expect_err("unsupported level must be rejected");
        assert!(matches!(err, alloy_rlp::Error::Custom("unsupported ML-DSA security level")));
    }

    #[test]
    fn eip2718_rejects_invalid_ml_dsa_pubkey_length() {
        let mut tx = sample_tx();
        tx.pubkey = Bytes::from(vec![0xaa; ML_DSA_65_PUBKEY_LEN - 1]);

        let err = decode_encoded_body(&tx).expect_err("bad pubkey length must be rejected");
        assert!(matches!(err, alloy_rlp::Error::Custom("invalid ML-DSA public key length")));
    }

    #[test]
    fn eip2718_rejects_invalid_ml_dsa_signature_length() {
        let mut tx = sample_tx();
        tx.ml_dsa_signature = Bytes::from(vec![0xbb; ML_DSA_65_SIGNATURE_LEN - 1]);

        let err = decode_encoded_body(&tx).expect_err("bad signature length must be rejected");
        assert!(matches!(err, alloy_rlp::Error::Custom("invalid ML-DSA signature length")));
    }

    #[test]
    fn eip2718_accepts_cached_key_transaction_with_empty_pubkey() {
        let mut tx = sample_tx();
        tx.pubkey = Bytes::new();

        let decoded = decode_encoded_body(&tx).expect("empty pubkey is valid for cached-key txs");
        assert_eq!(decoded.pubkey.len(), 0);
        assert_eq!(decoded.ml_dsa_signature.len(), ML_DSA_65_SIGNATURE_LEN);
    }

    #[test]
    fn public_key_mode_names_registration_shape() {
        let mut tx = sample_tx();
        assert_eq!(tx.public_key_mode(), MlDsaPublicKeyMode::Inline);
        assert!(tx.has_inline_pubkey());

        tx.pubkey = Bytes::new();
        assert_eq!(tx.public_key_mode(), MlDsaPublicKeyMode::Cached);
        assert!(!tx.has_inline_pubkey());
    }

    #[test]
    fn validate_key_material_shape_accepts_all_supported_levels() {
        for (level, pubkey_len, signature_len) in [
            (44, ML_DSA_44_PUBKEY_LEN, ML_DSA_44_SIGNATURE_LEN),
            (65, ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SIGNATURE_LEN),
            (87, ML_DSA_87_PUBKEY_LEN, ML_DSA_87_SIGNATURE_LEN),
        ] {
            let mut tx = sample_tx();
            tx.ml_dsa_level = level;
            tx.pubkey = Bytes::from(vec![0xaa; pubkey_len]);
            tx.ml_dsa_signature = Bytes::from(vec![0xbb; signature_len]);

            tx.validate_key_material_shape().expect("supported level with exact lengths is valid");

            tx.pubkey = Bytes::new();
            tx.validate_key_material_shape()
                .expect("cached-key transaction may omit inline public key");
        }
    }

    #[test]
    fn validate_key_material_shape_rejects_malformed_direct_construction() {
        let mut tx = sample_tx();
        tx.pubkey = Bytes::from(vec![0xaa; ML_DSA_65_PUBKEY_LEN - 1]);
        let err = tx.validate_key_material_shape().expect_err("bad public key must fail");
        assert!(matches!(err, alloy_rlp::Error::Custom("invalid ML-DSA public key length")));

        let mut tx = sample_tx();
        tx.ml_dsa_signature = Bytes::from(vec![0xbb; ML_DSA_65_SIGNATURE_LEN - 1]);
        let err = tx.validate_key_material_shape().expect_err("bad signature must fail");
        assert!(matches!(err, alloy_rlp::Error::Custom("invalid ML-DSA signature length")));

        let mut tx = sample_tx();
        tx.ml_dsa_level = 99;
        let err = tx.validate_key_material_shape().expect_err("unsupported level must fail");
        assert!(matches!(err, alloy_rlp::Error::Custom("unsupported ML-DSA security level")));
    }

    #[test]
    fn signature_hash_binds_inline_key_material() {
        let inline = sample_tx();
        let mut cached = inline.clone();
        cached.pubkey = Bytes::new();
        assert_ne!(
            inline.signature_hash(),
            cached.signature_hash(),
            "public key registration bytes are part of the signed payload"
        );
    }

    #[test]
    fn signature_hash_is_independent_of_signature_bytes() {
        let mut tx = sample_tx();
        let original = tx.signature_hash();
        tx.ml_dsa_signature = Bytes::from(vec![0x11; ML_DSA_65_SIGNATURE_LEN]);
        assert_eq!(
            tx.signature_hash(),
            original,
            "ML-DSA signature bytes are not part of the signed payload"
        );
    }

    #[test]
    fn compact_decode_returns_outer_remainder_after_exact_payload() {
        use reth_codecs::Compact;

        let tx = sample_tx();
        let mut encoded = Vec::new();
        tx.to_compact(&mut encoded);
        encoded.extend_from_slice(&[0xde, 0xad]);

        let (decoded, rest) = TxMlDsa::from_compact(&encoded, encoded.len());
        assert_eq!(decoded, tx);
        assert_eq!(rest, &[0xde, 0xad]);
    }

    #[test]
    #[should_panic(expected = "invalid TxMlDsa compact payload header")]
    fn compact_rejects_non_list_header() {
        use reth_codecs::Compact;

        let mut encoded = Vec::new();
        Header { list: false, payload_length: 0 }.encode(&mut encoded);
        let _ = TxMlDsa::from_compact(&encoded, encoded.len());
    }

    #[test]
    #[should_panic(expected = "invalid TxMlDsa compact header")]
    fn compact_rejects_truncated_rlp_payload() {
        use reth_codecs::Compact;

        let tx = sample_tx();
        let mut original = Vec::new();
        tx.to_compact(&mut original);
        let mut body = original.as_slice();
        let header = Header::decode(&mut body).expect("valid compact header");

        let mut malformed = Vec::new();
        Header { list: true, payload_length: header.payload_length + 1 }.encode(&mut malformed);
        malformed.extend_from_slice(body);

        let _ = TxMlDsa::from_compact(&malformed, malformed.len());
    }

    #[test]
    #[should_panic(expected = "TxMlDsa compact decode left trailing field bytes")]
    fn compact_rejects_header_payload_length_mismatch() {
        use reth_codecs::Compact;

        let tx = sample_tx();
        let mut original = Vec::new();
        tx.to_compact(&mut original);
        let mut body = original.as_slice();
        let header = Header::decode(&mut body).expect("valid compact header");

        let mut malformed = Vec::new();
        Header { list: true, payload_length: header.payload_length + 1 }.encode(&mut malformed);
        malformed.extend_from_slice(body);
        malformed.push(0);

        let _ = TxMlDsa::from_compact(&malformed, malformed.len());
    }

    #[test]
    fn tx_hash_matches_keccak_of_encoded() {
        let tx = sample_tx();

        let hash = tx.tx_hash();

        let mut buf = alloc::vec::Vec::new();
        tx.eip2718_encode(&mut buf);
        let expected = keccak256(&buf);

        assert_eq!(hash, expected, "tx_hash must equal keccak256(eip2718_encoded)");
    }

    #[test]
    fn chain_id_required() {
        let tx = sample_tx();
        assert_eq!(Transaction::chain_id(&tx), Some(1), "chain_id() must return Some");
    }

    #[test]
    fn is_dynamic_fee() {
        let tx = sample_tx();
        assert!(
            Transaction::is_dynamic_fee(&tx),
            "ML-DSA transactions follow EIP-1559 and must be dynamic-fee"
        );
    }

    fn declared_sender_error(err: &RecoveryError) -> Option<&MlDsaDeclaredSenderError> {
        core::error::Error::source(err)?.downcast_ref()
    }

    fn inline_key_tx_bound_to_its_address() -> TxMlDsa {
        let mut tx = sample_tx();
        tx.sender = Address::from_slice(&keccak256(&tx.pubkey)[12..]);
        tx
    }

    #[test]
    fn declared_sender_returns_sender_bound_to_inline_key() {
        let tx = inline_key_tx_bound_to_its_address();
        assert_eq!(tx.declared_sender().expect("inline key matches sender"), tx.sender);
    }

    #[test]
    fn declared_sender_returns_sender_for_cached_key() {
        let mut tx = sample_tx();
        tx.pubkey = Bytes::new();
        assert_eq!(tx.declared_sender().expect("cached key declares sender"), tx.sender);
    }

    #[test]
    fn declared_sender_rejects_zero_sender() {
        let mut tx = sample_tx();
        tx.pubkey = Bytes::new();
        tx.sender = Address::ZERO;
        let err = tx.declared_sender().expect_err("zero sender must fail");
        assert_eq!(declared_sender_error(&err), Some(&MlDsaDeclaredSenderError::ZeroSender));
    }

    #[test]
    fn declared_sender_rejects_inline_key_address_mismatch() {
        let mut tx = inline_key_tx_bound_to_its_address();
        tx.sender = Address::with_last_byte(0x01);
        let err = tx.declared_sender().expect_err("inline key for another address must fail");
        assert_eq!(
            declared_sender_error(&err),
            Some(&MlDsaDeclaredSenderError::InlineKeyAddressMismatch)
        );
    }

    #[test]
    fn declared_sender_rejects_bad_key_material_shape() {
        let bound = inline_key_tx_bound_to_its_address();

        let mut short_signature = bound.clone();
        short_signature.ml_dsa_signature = Bytes::from(vec![0xbb; ML_DSA_65_SIGNATURE_LEN - 1]);
        let mut short_pubkey = bound.clone();
        short_pubkey.pubkey = Bytes::from(vec![0xaa; ML_DSA_65_PUBKEY_LEN - 1]);
        short_pubkey.sender = Address::from_slice(&keccak256(&short_pubkey.pubkey)[12..]);
        let mut unsupported_level = bound;
        unsupported_level.ml_dsa_level = 99;

        for (tx, expected) in [
            (short_signature, "invalid ML-DSA signature length"),
            (short_pubkey, "invalid ML-DSA public key length"),
            (unsupported_level, "unsupported ML-DSA security level"),
        ] {
            let err = tx.declared_sender().expect_err("malformed key material must fail");
            assert_eq!(
                declared_sender_error(&err),
                Some(&MlDsaDeclaredSenderError::KeyMaterialShape(alloy_rlp::Error::Custom(
                    expected
                )))
            );
        }
    }

    #[test]
    fn intrinsic_gas_surcharge_matches_inline_and_cached_formulas() {
        for (level, pk_len, sig_len, verify_gas, write_gas, read_gas) in [
            (44u8, ML_DSA_44_PUBKEY_LEN, ML_DSA_44_SIGNATURE_LEN, 3_000u64, 860_000u64, 90_300u64),
            (
                65u8,
                ML_DSA_65_PUBKEY_LEN,
                ML_DSA_65_SIGNATURE_LEN,
                4_500u64,
                1_260_000u64,
                132_300u64,
            ),
            (
                87u8,
                ML_DSA_87_PUBKEY_LEN,
                ML_DSA_87_SIGNATURE_LEN,
                6_500u64,
                1_660_000u64,
                174_300u64,
            ),
        ] {
            assert_eq!(ml_dsa_verify_gas(level), Some(verify_gas));
            assert_eq!(ml_dsa_registry_write_gas(level), Some(write_gas));
            assert_eq!(ml_dsa_registry_read_gas(level), Some(read_gas));

            // Inline pubkey (all non-zero) + signature (half zero, half non-zero).
            let mut sig = vec![0xbb; sig_len];
            for byte in sig.iter_mut().take(100) {
                *byte = 0;
            }
            let expected_inline_witness =
                pk_len as u64 * 16 + 100 * 4 + (sig_len as u64 - 100) * 16;
            let expected_cached_witness = 100 * 4 + (sig_len as u64 - 100) * 16;

            let mut tx = sample_tx();
            tx.ml_dsa_level = level;
            tx.pubkey = Bytes::from(vec![0xaa; pk_len]);
            tx.ml_dsa_signature = Bytes::from(sig);
            assert_eq!(
                tx.intrinsic_gas_surcharge(),
                Some(verify_gas + expected_inline_witness + write_gas)
            );

            tx.pubkey = Bytes::new();
            assert_eq!(
                tx.intrinsic_gas_surcharge(),
                Some(verify_gas + expected_cached_witness + read_gas)
            );
        }

        let mut bad = sample_tx();
        bad.ml_dsa_level = 99;
        assert_eq!(bad.intrinsic_gas_surcharge(), None);
    }

    #[test]
    fn signed_ml_dsa_2718_and_rlp_roundtrip() {
        let tx = inline_key_tx_bound_to_its_address();
        let signed = SignedMlDsa::new_unhashed(tx.clone());
        let encoded = signed.encoded_2718();
        assert_eq!(encoded.len(), signed.encode_2718_len());

        let decoded = SignedMlDsa::decode_2718_exact(&encoded).expect("valid 0x70 decodes");
        assert_eq!(decoded, signed);
        assert_eq!(*decoded.tx_hash(), tx.tx_hash());
        assert_eq!(decoded.recover_signer().unwrap(), tx.sender);

        // Malformed 0x70 body reports RlpError, not UnexpectedType(0x70).
        let truncated = &encoded[..encoded.len() - 10];
        let err = SignedMlDsa::decode_2718_exact(truncated).unwrap_err();
        assert!(matches!(err, Eip2718Error::RlpError(_)));
    }
}
