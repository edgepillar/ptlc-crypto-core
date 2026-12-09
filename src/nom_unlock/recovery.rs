//! Offline recovery for an agreed pair of fixed-recipient NoM entries.

use super::{FixedUnlock, UnlockCall, UnlockError, require_zero_unlock_amount};
use crate::{
    AdaptorPoint, CompletionSecret, PreSignature, SIGNATURE_BYTES, VerificationKey,
    VerifiedPreSignature, nom_original::VerifiedOriginalSend, nom_send::VerifiedUserSend,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    DifferentChains,
    SameEntry,
    Short(UnlockError),
    Long(UnlockError),
    CompletionMismatch,
}

/// One leg's retained unlock context, entry key and canonical pre-signature.
pub struct RecoveryLeg<'a> {
    pub unlock: &'a FixedUnlock,
    pub entry_key: &'a VerificationKey,
    pub pre_signature: &'a PreSignature,
}

/// Public completion and the original that disclosed its witness.
pub struct RecoveredCompletion {
    pub signature: [u8; SIGNATURE_BYTES],
    pub short_block_hash: [u8; 32],
    pub short_original_digest: [u8; 32],
}

/// The short and long legs checked against one full compressed adaptor point.
pub struct FixedRecovery<'a> {
    short: &'a FixedUnlock,
    long: &'a FixedUnlock,
    short_pre: VerifiedPreSignature<'a>,
    long_pre: VerifiedPreSignature<'a>,
}

impl<'a> FixedRecovery<'a> {
    pub fn chain_id(&self) -> u64 {
        self.short.chain_id
    }

    /// Verify the pre-signatures of two distinct entries on the same chain.
    /// The caller selects the roles, entry keys and adaptor from agreed terms.
    pub fn new(
        short: RecoveryLeg<'a>,
        long: RecoveryLeg<'a>,
        adaptor: &'a AdaptorPoint,
    ) -> Result<Self, RecoveryError> {
        if short.unlock.chain_id != long.unlock.chain_id {
            return Err(RecoveryError::DifferentChains);
        }
        if short.unlock.entry_id == long.unlock.entry_id {
            return Err(RecoveryError::SameEntry);
        }
        let short_pre = short
            .pre_signature
            .verify(short.entry_key, adaptor, short.unlock.message())
            .map_err(|error| RecoveryError::Short(error.into()))?;
        let long_pre = long
            .pre_signature
            .verify(long.entry_key, adaptor, long.unlock.message())
            .map_err(|error| RecoveryError::Long(error.into()))?;
        Ok(Self {
            short: short.unlock,
            long: long.unlock,
            short_pre,
            long_pre,
        })
    }

    /// Check the short witness without extracting the adaptor secret.
    pub fn check_short_original(
        &self,
        original: &VerifiedOriginalSend<'_>,
    ) -> Result<(), RecoveryError> {
        self.check_short_call(original.amount(), &original.call())
    }

    /// Check an account-verified send decoded from an observation.
    pub fn check_short_send(&self, send: &VerifiedUserSend<'_>) -> Result<(), RecoveryError> {
        self.check_short_call(send.amount(), send.call())
    }

    fn check_short_call(
        &self,
        amount: &[u8; 32],
        call: &UnlockCall<'_>,
    ) -> Result<(), RecoveryError> {
        require_zero_unlock_amount(amount).map_err(RecoveryError::Short)?;
        let signature = self.short.witness(call).map_err(RecoveryError::Short)?;
        self.short_pre
            .validate_completion(signature)
            .map_err(|error| RecoveryError::Short(error.into()))?;
        Ok(())
    }

    /// Check a retained long completion without access to its account original.
    pub fn check_long_completion(
        &self,
        completion: &[u8; SIGNATURE_BYTES],
    ) -> Result<(), RecoveryError> {
        self.long_pre
            .validate_completion(completion)
            .map_err(|error| RecoveryError::Long(error.into()))?;
        Ok(())
    }

    /// Recover the public long completion from an account-verified short original.
    /// The caller establishes when the selected original is admissible evidence.
    pub fn recover_from_short(
        &self,
        original: &VerifiedOriginalSend<'_>,
    ) -> Result<RecoveredCompletion, RecoveryError> {
        Ok(RecoveredCompletion {
            signature: self.recover_from_call(original.amount(), &original.call())?,
            short_block_hash: *original.block_hash(),
            short_original_digest: *original.original_digest(),
        })
    }

    /// Recover a public completion from an account-verified observed send.
    pub fn recover_from_short_send(
        &self,
        send: &VerifiedUserSend<'_>,
    ) -> Result<[u8; SIGNATURE_BYTES], RecoveryError> {
        self.recover_from_call(send.amount(), send.call())
    }

    fn recover_from_call(
        &self,
        amount: &[u8; 32],
        call: &UnlockCall<'_>,
    ) -> Result<[u8; SIGNATURE_BYTES], RecoveryError> {
        require_zero_unlock_amount(amount).map_err(RecoveryError::Short)?;
        let signature = self.short.witness(call).map_err(RecoveryError::Short)?;
        let mut bytes = self
            .short_pre
            .extract(signature)
            .map_err(|error| RecoveryError::Short(error.into()))?;
        let witness = CompletionSecret::from_mut_bytes(&mut bytes)
            .map_err(|error| RecoveryError::Short(error.into()))?;
        self.long_pre
            .complete(&witness)
            .map_err(|error| RecoveryError::Long(error.into()))
    }

    /// Check a separately selected long original against the retained completion.
    /// This check also works after reopening the caller's trusted journal.
    pub fn check_long_original(
        &self,
        retained_completion: &[u8; SIGNATURE_BYTES],
        original: &VerifiedOriginalSend<'_>,
    ) -> Result<(), RecoveryError> {
        require_zero_unlock_amount(original.amount()).map_err(RecoveryError::Long)?;
        let signature = self
            .long
            .witness(&original.call())
            .map_err(RecoveryError::Long)?;
        if signature != retained_completion {
            return Err(RecoveryError::CompletionMismatch);
        }
        self.check_long_completion(retained_completion)
    }
}
