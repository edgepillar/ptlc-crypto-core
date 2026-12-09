//! Public verification of the typed fields of a NoM user send.

use ed25519_dalek::{Signature, VerifyingKey};
use sha3::{Digest, Sha3_256};

use crate::nom_unlock::UnlockCall;

const USER_SEND: u64 = 2;
const USER_RECEIVE: u64 = 3;
const MAX_DATA_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendError {
    Profile,
    Hash,
    Sender,
    Signature,
}

/// Hash-bearing fields of a decoded account block.
/// `amount` is an unsigned 32-byte big-endian value. The caller selects the
/// decoding of the original and retains the original bytes separately.
#[derive(Clone, Copy)]
pub struct AccountBlock<'a> {
    pub version: u64,
    pub chain_id: u64,
    pub block_type: u64,
    pub previous_hash: [u8; 32],
    pub height: u64,
    pub momentum_hash: [u8; 32],
    pub momentum_height: u64,
    pub sender: [u8; 20],
    pub destination: [u8; 20],
    pub amount: [u8; 32],
    pub token: [u8; 10],
    pub from_block_hash: [u8; 32],
    pub descendant_hashes: &'a [[u8; 32]],
    pub data: &'a [u8],
    pub fused_plasma: u64,
    pub difficulty: u64,
    pub nonce: [u8; 8],
}

/// Existing user-send input type. Its verifier only accepts user sends.
pub type UserSend<'a> = AccountBlock<'a>;

/// Public send fields bound to the selected hash and the sender's account key.
pub struct VerifiedUserSend<'a> {
    hash: [u8; 32],
    height: u64,
    amount: [u8; 32],
    acknowledgement: ([u8; 32], u64),
    call: UnlockCall<'a>,
}

impl<'a> VerifiedUserSend<'a> {
    pub fn block_hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The sender address and account height included in the verified hash.
    pub fn account_position(&self) -> ([u8; 20], u64) {
        (self.call.sender, self.height)
    }

    pub fn amount(&self) -> &[u8; 32] {
        &self.amount
    }

    pub fn acknowledgement(&self) -> ([u8; 32], u64) {
        self.acknowledgement
    }

    pub(crate) fn call(&self) -> &UnlockCall<'a> {
        &self.call
    }
}

impl<'a> AccountBlock<'a> {
    /// Recompute the NoM account identifier, including ordered descendants.
    pub fn computed_hash(&self) -> [u8; 32] {
        let mut children = Sha3_256::new();
        for child in self.descendant_hashes {
            children.update(child);
        }
        let mut hash = Sha3_256::new();
        hash.update(self.version.to_be_bytes());
        hash.update(self.chain_id.to_be_bytes());
        hash.update(self.block_type.to_be_bytes());
        hash.update(self.previous_hash);
        hash.update(self.height.to_be_bytes());
        hash.update(self.momentum_hash);
        hash.update(self.momentum_height.to_be_bytes());
        hash.update(self.sender);
        hash.update(self.destination);
        hash.update(self.amount);
        hash.update(self.token);
        hash.update(self.from_block_hash);
        hash.update(children.finalize());
        hash.update(Sha3_256::digest(self.data));
        hash.update(self.fused_plasma.to_be_bytes());
        hash.update(self.difficulty.to_be_bytes());
        hash.update(self.nonce);
        hash.finalize().into()
    }

    /// Verify the declared user send against an independently selected block
    /// hash, account public key and outer Ed25519 signature.
    pub fn verify(
        &self,
        selected_hash: &[u8; 32],
        advertised_hash: &[u8; 32],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<VerifiedUserSend<'a>, SendError> {
        if self.version != 1
            || self.block_type != USER_SEND
            || self.from_block_hash != [0; 32]
            || !self.descendant_hashes.is_empty()
            || self.data.len() > MAX_DATA_BYTES
        {
            return Err(SendError::Profile);
        }
        let hash =
            self.verify_user_signature(selected_hash, advertised_hash, public_key, signature)?;
        Ok(VerifiedUserSend {
            hash,
            height: self.height,
            amount: self.amount,
            acknowledgement: (self.momentum_hash, self.momentum_height),
            call: UnlockCall {
                chain_id: self.chain_id,
                contract: self.destination,
                sender: self.sender,
                data: self.data,
            },
        })
    }

    /// Check an empty-data user receive and its account authorization.
    pub fn verify_receive(
        &self,
        selected_hash: &[u8; 32],
        advertised_hash: &[u8; 32],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), SendError> {
        if self.version != 1
            || self.block_type != USER_RECEIVE
            || self.from_block_hash == [0; 32]
            || !self.descendant_hashes.is_empty()
            || !self.data.is_empty()
            || self.amount != [0; 32]
            || self.token != [0; 10]
            || self.destination != [0; 20]
        {
            return Err(SendError::Profile);
        }
        self.verify_user_signature(selected_hash, advertised_hash, public_key, signature)
            .map(|_| ())
    }

    fn verify_user_signature(
        &self,
        selected_hash: &[u8; 32],
        advertised_hash: &[u8; 32],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<[u8; 32], SendError> {
        let hash = self.computed_hash();
        if &hash != selected_hash || &hash != advertised_hash || hash == [0; 32] {
            return Err(SendError::Hash);
        }
        let producer = Sha3_256::digest(public_key);
        if self.sender[0] != 0 || self.sender[1..] != producer[..19] {
            return Err(SendError::Sender);
        }
        let key = VerifyingKey::from_bytes(public_key).map_err(|_| SendError::Signature)?;
        key.verify_strict(&hash, &Signature::from_bytes(signature))
            .map_err(|_| SendError::Signature)?;
        Ok(hash)
    }
}
