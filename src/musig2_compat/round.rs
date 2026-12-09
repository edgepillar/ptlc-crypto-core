//! Local commitment validation for public MuSig2 adaptor signing inputs.

use musig2::secp::Point;
use sha2::{Digest, Sha256};

use super::alloc::{collections::BTreeSet, vec::Vec};
use super::{
    AggregateContext, AggregateError, KeyTweak, PublicContribution, checked_group,
    decode_public_nonce, verify_and_aggregate,
};
use crate::PreSignature;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoundError {
    SignerCount,
    DuplicateSigner,
    DuplicateCommitment,
    DuplicateNonce,
    SignerIndex,
    PublicNonce(usize),
    CommitmentMismatch(usize),
    Aggregate(AggregateError),
}

impl From<AggregateError> for RoundError {
    fn from(error: AggregateError) -> Self {
        Self::Aggregate(error)
    }
}

/// The caller supplies the locally agreed context and a unique round ID.
pub struct PreparedRound<'a> {
    ordered_keys: &'a [[u8; 33]],
    context: AggregateContext<'a>,
    digest: [u8; 32],
}

impl<'a> PreparedRound<'a> {
    pub fn new(
        round_id: &[u8; 32],
        ordered_keys: &'a [[u8; 33]],
        context: AggregateContext<'a>,
    ) -> Result<Self, RoundError> {
        let count = u32::try_from(ordered_keys.len()).map_err(|_| RoundError::SignerCount)?;
        if count < 2 {
            return Err(RoundError::SignerCount);
        }
        let mut seen = BTreeSet::new();
        let mut points = Vec::with_capacity(ordered_keys.len());
        for (index, key) in ordered_keys.iter().enumerate() {
            if !seen.insert(key) {
                return Err(RoundError::DuplicateSigner);
            }
            let point =
                Point::from_slice(key).map_err(|_| AggregateError::ParticipantKey(index))?;
            if &point.serialize() != key {
                return Err(AggregateError::ParticipantKey(index).into());
            }
            points.push(point);
        }
        checked_group(points.into_iter(), &context)?;

        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/v1/musig2/round-context\0");
        hash.update(round_id);
        hash.update(context.expected_key.0.to_xonly_bytes());
        hash.update(context.adaptor_point.0.to_bytes());
        hash.update(context.message);
        match context.tweak {
            KeyTweak::Untweaked => hash.update([0]),
            KeyTweak::TaprootScriptRoot(root) => {
                hash.update([1]);
                hash.update(root);
            }
        }
        hash.update(count.to_be_bytes());
        for key in ordered_keys {
            hash.update(key);
        }
        Ok(Self {
            ordered_keys,
            context,
            digest: hash.finalize().into(),
        })
    }

    pub fn nonce_commitment(
        &self,
        index: usize,
        public_nonce: &[u8; 66],
    ) -> Result<[u8; 32], RoundError> {
        if index >= self.ordered_keys.len() {
            return Err(RoundError::SignerIndex);
        }
        decode_public_nonce(public_nonce).ok_or(RoundError::PublicNonce(index))?;
        let index = u32::try_from(index).map_err(|_| RoundError::SignerIndex)?;
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/v1/musig2/nonce-commitment\0");
        hash.update(self.digest);
        hash.update(index.to_be_bytes());
        hash.update(public_nonce);
        Ok(hash.finalize().into())
    }

    /// Freeze the ordered commitments selected through the caller's channel.
    pub fn freeze(self, commitments: &[[u8; 32]]) -> Result<CommittedRound<'a>, RoundError> {
        if commitments.len() != self.ordered_keys.len() {
            return Err(RoundError::SignerCount);
        }
        let mut seen = BTreeSet::new();
        if !commitments.iter().all(|value| seen.insert(value)) {
            return Err(RoundError::DuplicateCommitment);
        }
        Ok(CommittedRound {
            prepared: self,
            commitments: commitments.to_vec(),
        })
    }
}

pub struct CommittedRound<'a> {
    prepared: PreparedRound<'a>,
    commitments: Vec<[u8; 32]>,
}

impl<'a> CommittedRound<'a> {
    pub fn reveal(self, nonces: &[[u8; 66]]) -> Result<RevealedRound<'a>, RoundError> {
        if nonces.len() != self.commitments.len() {
            return Err(RoundError::SignerCount);
        }
        let mut seen = BTreeSet::new();
        let mut hash = Sha256::new();
        hash.update(b"Zenon/PTLC/v1/musig2/revealed-round\0");
        hash.update(self.prepared.digest);
        for (index, (nonce, expected)) in nonces.iter().zip(&self.commitments).enumerate() {
            if !seen.insert(nonce) {
                return Err(RoundError::DuplicateNonce);
            }
            if &self.prepared.nonce_commitment(index, nonce)? != expected {
                return Err(RoundError::CommitmentMismatch(index));
            }
            hash.update(expected);
        }
        Ok(RevealedRound {
            prepared: self.prepared,
            nonces: nonces.to_vec(),
            digest: hash.finalize().into(),
        })
    }
}

/// Immutable public inputs whose nonce openings matched the frozen commitments.
pub struct RevealedRound<'a> {
    prepared: PreparedRound<'a>,
    nonces: Vec<[u8; 66]>,
    digest: [u8; 32],
}

impl RevealedRound<'_> {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn public_nonce(&self, index: usize) -> Option<&[u8; 66]> {
        self.nonces.get(index)
    }

    /// Use the already checked public nonce at each position in the roster.
    pub fn aggregate(&self, partials: &[[u8; 32]]) -> Result<PreSignature, RoundError> {
        if partials.len() != self.nonces.len() {
            return Err(RoundError::SignerCount);
        }
        let contributions: Vec<_> = self
            .nonces
            .iter()
            .zip(partials)
            .map(|(&nonce, &partial_signature)| PublicContribution {
                nonce,
                partial_signature,
            })
            .collect();
        Ok(verify_and_aggregate(
            self.prepared.ordered_keys,
            &contributions,
            &self.prepared.context,
        )?)
    }
}
