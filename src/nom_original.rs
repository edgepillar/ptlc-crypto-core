//! Exact-byte binding and read-only decoding of a selected NoM send original.

extern crate alloc;

use alloc::vec::Vec;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::{
    nom_send::{SendError, UserSend},
    nom_unlock::UnlockCall,
};

pub const MAX_ORIGINAL_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalError {
    Size,
    OriginalDigest,
    Encoding,
    Send(SendError),
}

impl From<SendError> for OriginalError {
    fn from(error: SendError) -> Self {
        Self::Send(error)
    }
}

// Field numbers follow the pinned NoM user-send schema. Descendants are read
// as opaque length-delimited fields because this profile refuses any of them.
#[derive(Message)]
struct WireSend {
    #[prost(uint64, tag = "1")]
    version: u64,
    #[prost(uint64, tag = "2")]
    chain_id: u64,
    #[prost(uint64, tag = "3")]
    block_type: u64,
    #[prost(message, optional, tag = "4")]
    hash: Option<WireBytes>,
    #[prost(message, optional, tag = "5")]
    previous_hash: Option<WireBytes>,
    #[prost(uint64, tag = "6")]
    height: u64,
    #[prost(message, optional, tag = "7")]
    momentum: Option<WireHashHeight>,
    #[prost(message, optional, tag = "8")]
    sender: Option<WireBytes>,
    #[prost(message, optional, tag = "9")]
    destination: Option<WireBytes>,
    #[prost(bytes = "vec", tag = "10")]
    amount: Vec<u8>,
    #[prost(bytes = "vec", tag = "11")]
    token: Vec<u8>,
    #[prost(message, optional, tag = "12")]
    from_block_hash: Option<WireBytes>,
    #[prost(bytes = "vec", repeated, tag = "13")]
    descendants: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "14")]
    data: Vec<u8>,
    #[prost(uint64, tag = "15")]
    fused_plasma: u64,
    #[prost(uint64, tag = "17")]
    difficulty: u64,
    #[prost(bytes = "vec", tag = "18")]
    nonce: Vec<u8>,
    #[prost(uint64, tag = "19")]
    base_plasma: u64,
    #[prost(uint64, tag = "20")]
    total_plasma: u64,
    #[prost(message, optional, tag = "21")]
    changes_hash: Option<WireBytes>,
    #[prost(bytes = "vec", tag = "22")]
    account_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "23")]
    signature: Vec<u8>,
}

#[derive(Message)]
struct WireBytes {
    #[prost(bytes = "vec", tag = "1")]
    value: Vec<u8>,
}

#[derive(Message)]
struct WireHashHeight {
    #[prost(message, optional, tag = "1")]
    hash: Option<WireBytes>,
    #[prost(uint64, tag = "2")]
    height: u64,
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], OriginalError> {
    bytes.try_into().map_err(|_| OriginalError::Encoding)
}

fn wrapped<const N: usize>(field: &Option<WireBytes>) -> Result<[u8; N], OriginalError> {
    fixed(&field.as_ref().ok_or(OriginalError::Encoding)?.value)
}

/// An exact original and the account-verified public fields decoded from it.
pub struct VerifiedOriginalSend<'a> {
    original: &'a [u8],
    original_digest: [u8; 32],
    hash: [u8; 32],
    height: u64,
    previous_hash: [u8; 32],
    amount: [u8; 32],
    acknowledgement: ([u8; 32], u64),
    chain_id: u64,
    sender: [u8; 20],
    contract: [u8; 20],
    data: Vec<u8>,
}

impl VerifiedOriginalSend<'_> {
    pub fn original(&self) -> &[u8] {
        self.original
    }

    pub fn original_digest(&self) -> &[u8; 32] {
        &self.original_digest
    }

    pub fn block_hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The sender address and account height included in the verified hash.
    pub fn account_position(&self) -> ([u8; 20], u64) {
        (self.sender, self.height)
    }

    /// The predecessor hash committed by the verified account signature.
    pub fn previous_hash(&self) -> &[u8; 32] {
        &self.previous_hash
    }

    pub fn amount(&self) -> &[u8; 32] {
        &self.amount
    }

    pub fn acknowledgement(&self) -> ([u8; 32], u64) {
        self.acknowledgement
    }

    pub(crate) fn call(&self) -> UnlockCall<'_> {
        UnlockCall {
            chain_id: self.chain_id,
            contract: self.contract,
            sender: self.sender,
            data: &self.data,
        }
    }
}

/// Bind one supplied original to the two independently selected digests.
/// The original remains the supplied byte slice throughout verification.
pub fn verify_original_send<'a>(
    original: &'a [u8],
    selected_original_digest: &[u8; 32],
    selected_block_hash: &[u8; 32],
) -> Result<VerifiedOriginalSend<'a>, OriginalError> {
    if original.is_empty() || original.len() > MAX_ORIGINAL_BYTES {
        return Err(OriginalError::Size);
    }
    let original_digest: [u8; 32] = Sha256::digest(original).into();
    if &original_digest != selected_original_digest {
        return Err(OriginalError::OriginalDigest);
    }
    let wire = WireSend::decode(original).map_err(|_| OriginalError::Encoding)?;
    if !wire.descendants.is_empty() {
        return Err(SendError::Profile.into());
    }
    let momentum = wire.momentum.as_ref().ok_or(OriginalError::Encoding)?;
    let _: [u8; 32] = wrapped(&wire.changes_hash)?;
    let amount_start = 32usize
        .checked_sub(wire.amount.len())
        .ok_or(OriginalError::Encoding)?;
    let mut amount = [0; 32];
    amount[amount_start..].copy_from_slice(&wire.amount);
    let send = UserSend {
        version: wire.version,
        chain_id: wire.chain_id,
        block_type: wire.block_type,
        previous_hash: wrapped(&wire.previous_hash)?,
        height: wire.height,
        momentum_hash: wrapped(&momentum.hash)?,
        momentum_height: momentum.height,
        sender: wrapped(&wire.sender)?,
        destination: wrapped(&wire.destination)?,
        amount,
        token: fixed(&wire.token)?,
        from_block_hash: wrapped(&wire.from_block_hash)?,
        descendant_hashes: &[],
        data: &wire.data,
        fused_plasma: wire.fused_plasma,
        difficulty: wire.difficulty,
        nonce: fixed(&wire.nonce)?,
    };
    let verified = send.verify(
        selected_block_hash,
        &wrapped(&wire.hash)?,
        &fixed(&wire.account_key)?,
        &fixed(&wire.signature)?,
    )?;
    Ok(VerifiedOriginalSend {
        original,
        original_digest,
        hash: *verified.block_hash(),
        height: send.height,
        previous_hash: send.previous_hash,
        amount: send.amount,
        acknowledgement: verified.acknowledgement(),
        chain_id: send.chain_id,
        sender: send.sender,
        contract: send.destination,
        data: wire.data,
    })
}
