//! Offline witness verification for the source-pinned fixed-recipient NoM profile.

use sha3::{Digest, Sha3_256};

use crate::{AdaptorPoint, CompletionSecret, Error, PreSignature, VerificationKey};

#[cfg(feature = "nom-original")]
pub mod recovery;

pub const PTLC_CONTRACT: [u8; 20] = [
    0x01, 0xb3, 0xb6, 0xe5, 0xad, 0xcb, 0x4c, 0x15, 0xff, 0x06, 0x31, 0x8c, 0x63, 0x18, 0xc6, 0x31,
    0x8c, 0x63, 0x18, 0xc6,
];
const BIP340_POINT_TYPE: u8 = 1;
const UNLOCK: [u8; 4] = [0xd3, 0x37, 0x91, 0xd3];
const PROXY_UNLOCK: [u8; 4] = [0x8b, 0xff, 0xc2, 0x16];
const WORD_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnlockError {
    Chain,
    Contract,
    Entry,
    Destination,
    Amount,
    Encoding,
    Core(Error),
}

impl From<Error> for UnlockError {
    fn from(error: Error) -> Self {
        Self::Core(error)
    }
}

/// Public fields of a supplied NoM send and its canonical ABI data.
/// The caller establishes the provenance of these fields.
pub struct UnlockCall<'a> {
    pub chain_id: u64,
    pub contract: [u8; 20],
    pub sender: [u8; 20],
    pub data: &'a [u8],
}

/// The retained context of a BIP340 entry with a fixed payable destination.
pub struct FixedUnlock {
    chain_id: u64,
    entry_id: [u8; 32],
    destination: [u8; 20],
    message: [u8; 32],
}

fn word_is(word: &[u8], value: u8) -> bool {
    word[..WORD_BYTES - 1].iter().all(|byte| *byte == 0) && word[WORD_BYTES - 1] == value
}

#[cfg(feature = "nom-send")]
fn require_zero_unlock_amount(amount: &[u8; 32]) -> Result<(), UnlockError> {
    if amount != &[0; 32] {
        return Err(UnlockError::Amount);
    }
    Ok(())
}

impl FixedUnlock {
    pub fn new(
        chain_id: u64,
        entry_id: [u8; 32],
        destination: [u8; 20],
    ) -> Result<Self, UnlockError> {
        if destination[0] != 0 || destination == [0; 20] {
            return Err(UnlockError::Destination);
        }
        let mut hash = Sha3_256::new();
        hash.update(b"zenon-ptlc-unlock:v1");
        hash.update(chain_id.to_be_bytes());
        hash.update(PTLC_CONTRACT);
        hash.update([BIP340_POINT_TYPE]);
        hash.update(entry_id);
        hash.update(destination);
        Ok(Self {
            chain_id,
            entry_id,
            destination,
            message: hash.finalize().into(),
        })
    }

    pub fn message(&self) -> &[u8; 32] {
        &self.message
    }

    fn witness<'a>(&self, call: &UnlockCall<'a>) -> Result<&'a [u8], UnlockError> {
        if call.chain_id != self.chain_id {
            return Err(UnlockError::Chain);
        }
        if call.contract != PTLC_CONTRACT {
            return Err(UnlockError::Contract);
        }
        let (selector, args) = call.data.split_at_checked(4).ok_or(UnlockError::Encoding)?;
        let (destination, offset_word) = match selector {
            s if s == UNLOCK && args.len() == 5 * WORD_BYTES => (&call.sender[..], WORD_BYTES),
            s if s == PROXY_UNLOCK && args.len() == 6 * WORD_BYTES => {
                let address_start = 2 * WORD_BYTES - self.destination.len();
                if args[WORD_BYTES..address_start]
                    .iter()
                    .any(|byte| *byte != 0)
                {
                    return Err(UnlockError::Encoding);
                }
                (&args[address_start..2 * WORD_BYTES], 2 * WORD_BYTES)
            }
            _ => return Err(UnlockError::Encoding),
        };
        if args[..WORD_BYTES] != self.entry_id {
            return Err(UnlockError::Entry);
        }
        if destination != self.destination {
            return Err(UnlockError::Destination);
        }
        let head = offset_word + WORD_BYTES;
        if !word_is(&args[offset_word..head], head as u8)
            || !word_is(&args[head..head + WORD_BYTES], 64)
        {
            return Err(UnlockError::Encoding);
        }
        Ok(&args[head + WORD_BYTES..])
    }

    /// Recover a witness for the retained entry key and adaptor pre-signature.
    /// Success verifies the cryptographic evidence in the supplied send data.
    /// The caller checks the account authorization and zero amount for a raw call.
    pub fn extract_from_call(
        &self,
        entry_key: &VerificationKey,
        adaptor: &AdaptorPoint,
        pre: &PreSignature,
        call: &UnlockCall<'_>,
    ) -> Result<CompletionSecret, UnlockError> {
        let witness = self.witness(call)?;
        let verified = pre.verify(entry_key, adaptor, &self.message)?;
        let mut secret = verified.extract(witness)?;
        Ok(CompletionSecret::from_mut_bytes(&mut secret)?)
    }

    /// Recover a witness from send fields already bound to an account signature.
    #[cfg(feature = "nom-send")]
    pub fn extract_from_send(
        &self,
        entry_key: &VerificationKey,
        adaptor: &AdaptorPoint,
        pre: &PreSignature,
        send: &crate::nom_send::VerifiedUserSend<'_>,
    ) -> Result<CompletionSecret, UnlockError> {
        require_zero_unlock_amount(send.amount())?;
        self.extract_from_call(entry_key, adaptor, pre, send.call())
    }

    /// Recover a witness from the account-verified fields of a selected original.
    #[cfg(feature = "nom-original")]
    pub fn extract_from_original(
        &self,
        entry_key: &VerificationKey,
        adaptor: &AdaptorPoint,
        pre: &PreSignature,
        send: &crate::nom_original::VerifiedOriginalSend<'_>,
    ) -> Result<CompletionSecret, UnlockError> {
        require_zero_unlock_amount(send.amount())?;
        self.extract_from_call(entry_key, adaptor, pre, &send.call())
    }

    /// Verify the public completion on an account-verified zero-amount original.
    /// The caller selects the original bytes, entry key and fixed recipient.
    #[cfg(feature = "nom-original")]
    pub fn verify_original_completion(
        &self,
        entry_key: &VerificationKey,
        adaptor: &AdaptorPoint,
        pre: &PreSignature,
        send: &crate::nom_original::VerifiedOriginalSend<'_>,
    ) -> Result<(), UnlockError> {
        require_zero_unlock_amount(send.amount())?;
        let call = send.call();
        let signature = self.witness(&call)?;
        pre.verify(entry_key, adaptor, &self.message)?
            .verify_completion(signature)?;
        Ok(())
    }
}
