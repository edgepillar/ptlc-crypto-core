#![no_std]
#![forbid(unsafe_code)]

//! Offline building blocks for the Zenon PTLC v1 single-signer profile.

use core::fmt;

use schnorr_fun::{
    Message, Schnorr, Signature,
    adaptor::{Adaptor, EncryptedSignature},
    fun::{
        Point, Scalar,
        marker::{EvenY, NonZero, Normal, Public, Secret},
    },
};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

pub mod signing;
pub mod taproot;

#[cfg(feature = "musig2")]
pub mod musig2_compat;

#[cfg(feature = "nom-unlock")]
pub mod nom_unlock;

#[cfg(feature = "nom-send")]
pub mod nom_send;

#[cfg(feature = "nom-original")]
pub mod nom_original;

#[cfg(all(feature = "nonce-journal", unix))]
pub mod nonce_journal;

#[cfg(test)]
mod test_vectors;

pub const PRESIGNATURE_BYTES: usize = 65;
pub const SIGNATURE_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Point,
    Scalar,
    PreSignature,
    Witness,
    NonceMismatch,
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "unexpected byte length",
            Self::Point => "invalid point encoding",
            Self::Scalar => "invalid scalar encoding",
            Self::PreSignature => "pre-signature verification failed",
            Self::Witness => "witness does not match the adaptor point",
            Self::NonceMismatch => "completion nonce does not match the pre-signature",
            Self::Signature => "completed signature verification failed",
        })
    }
}

impl core::error::Error for Error {}

/// A validated BIP340 x-only verification key.
pub struct VerificationKey(Point<EvenY, Public, NonZero>);

impl VerificationKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        Point::from_xonly_bytes(bytes).map(Self).ok_or(Error::Point)
    }

    /// Serialize the 32-byte BIP340 x-only key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_xonly_bytes()
    }
}

/// A validated finite adaptor point with its full SEC1 parity.
pub struct AdaptorPoint(Point<Normal, Public, NonZero>);

impl AdaptorPoint {
    pub fn from_bytes(bytes: [u8; 33]) -> Result<Self, Error> {
        if !matches!(bytes[0], 2 | 3) {
            return Err(Error::Point);
        }
        Point::from_bytes(bytes).map(Self).ok_or(Error::Point)
    }
}

/// An owned witness buffer that is wiped on drop.
pub struct CompletionSecret(Zeroizing<[u8; 32]>);

impl CompletionSecret {
    /// Copy the witness into the owned buffer and wipe the original input.
    /// The input is also wiped when scalar validation fails.
    pub fn from_mut_bytes(input: &mut [u8; 32]) -> Result<Self, Error> {
        let bytes = Zeroizing::new(*input);
        input.zeroize();
        Scalar::<Secret, NonZero>::from_bytes(*bytes).ok_or(Error::Scalar)?;
        Ok(Self(bytes))
    }

    /// Borrow the witness bytes for an explicit export.
    /// Any copy made from them is the caller's to wipe.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A decoded canonical v1 wire value. Verification binds it to a context.
pub struct PreSignature(EncryptedSignature);

impl PreSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let wire: &[u8; PRESIGNATURE_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
        let nonce = wire[..33].try_into().map_err(|_| Error::Length)?;
        let scalar = wire[33..].try_into().map_err(|_| Error::Length)?;
        let AdaptorPoint(raw_nonce) = AdaptorPoint::from_bytes(nonce)?;
        let (r, needs_negation) = raw_nonce.into_point_with_even_y();
        let s_hat = Scalar::<Public, NonZero>::from_bytes(scalar).ok_or(Error::Scalar)?;
        Ok(Self(EncryptedSignature {
            R: r,
            s_hat: s_hat.mark_zero(),
            needs_negation,
        }))
    }

    /// Build a canonical wire value from the three `schnorr_fun` fields.
    pub fn from_parts(
        nonce_x: [u8; 32],
        scalar: [u8; 32],
        needs_negation: bool,
    ) -> Result<Self, Error> {
        let mut wire = [0; PRESIGNATURE_BYTES];
        wire[0] = if needs_negation { 3 } else { 2 };
        wire[1..33].copy_from_slice(&nonce_x);
        wire[33..].copy_from_slice(&scalar);
        Self::from_bytes(&wire)
    }

    pub fn to_bytes(&self) -> [u8; PRESIGNATURE_BYTES] {
        let mut wire = [0; PRESIGNATURE_BYTES];
        wire[0] = if self.0.needs_negation { 3 } else { 2 };
        wire[1..33].copy_from_slice(&self.0.R.to_xonly_bytes());
        wire[33..].copy_from_slice(&self.0.s_hat.to_bytes());
        wire
    }

    pub fn verify<'a>(
        &'a self,
        key: &'a VerificationKey,
        adaptor: &'a AdaptorPoint,
        message: &'a [u8; 32],
    ) -> Result<VerifiedPreSignature<'a>, Error> {
        let schnorr = Schnorr::<Sha256>::verify_only();
        if !schnorr.verify_encrypted_signature(&key.0, &adaptor.0, Message::raw(message), &self.0) {
            return Err(Error::PreSignature);
        }
        Ok(VerifiedPreSignature {
            pre: self,
            key,
            adaptor,
            message,
        })
    }
}

/// A pre-signature tied to its verified key, adaptor point, and digest.
pub struct VerifiedPreSignature<'a> {
    pre: &'a PreSignature,
    key: &'a VerificationKey,
    adaptor: &'a AdaptorPoint,
    message: &'a [u8; 32],
}

impl VerifiedPreSignature<'_> {
    pub fn complete(&self, witness: &CompletionSecret) -> Result<[u8; SIGNATURE_BYTES], Error> {
        let schnorr = Schnorr::<Sha256>::verify_only();
        let scalar = Scalar::from_bytes(*witness.0).ok_or(Error::Scalar)?;
        if schnorr.encryption_key_for(&scalar) != self.adaptor.0 {
            return Err(Error::Witness);
        }
        let signature = schnorr.decrypt_signature(scalar, self.pre.0.clone());
        if !schnorr.verify(&self.key.0, Message::raw(self.message), &signature) {
            return Err(Error::Signature);
        }
        Ok(signature.to_bytes())
    }

    /// Check a BIP340 completion against this pre-signature's nonce and context.
    pub fn verify_completion(&self, bytes: &[u8]) -> Result<(), Error> {
        self.validate_completion(bytes).map(|_| ())
    }

    fn validate_completion(&self, bytes: &[u8]) -> Result<Signature, Error> {
        let wire: [u8; SIGNATURE_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
        if wire[..32] != self.pre.0.R.to_xonly_bytes() {
            return Err(Error::NonceMismatch);
        }
        let signature = Signature::from_bytes(wire).ok_or(Error::Signature)?;
        let schnorr = Schnorr::<Sha256>::verify_only();
        if !schnorr.verify(&self.key.0, Message::raw(self.message), &signature) {
            return Err(Error::Signature);
        }
        Ok(signature)
    }

    /// Recover the witness disclosed by a valid matching BIP340 signature.
    /// The witness is returned in an owned buffer that is wiped on drop.
    pub fn extract(&self, bytes: &[u8]) -> Result<CompletionSecret, Error> {
        let signature = self.validate_completion(bytes)?;
        self.recover_witness(&signature)
    }

    /// Recover `t = s - s_hat` (negated with the nonce) and require `t*G = T`.
    /// A zero difference fails this check because the adaptor point is finite.
    fn recover_witness(&self, signature: &Signature) -> Result<CompletionSecret, Error> {
        Schnorr::<Sha256>::verify_only()
            .recover_decryption_key(&self.adaptor.0, &self.pre.0, signature)
            .map(|scalar| CompletionSecret(Zeroizing::new(scalar.to_bytes())))
            .ok_or(Error::Witness)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{bytes, hex, v1};

    #[test]
    fn witness_recovery_refuses_the_spec_extracted_witness_vectors() {
        let suite = v1();
        let positives = suite["positive"].as_array().unwrap();
        let mut checked = 0;
        for row in suite["negative"].as_array().unwrap() {
            if row["check"] != "extracted_witness" {
                continue;
            }
            assert_eq!(row["error"], "witness", "{}", row["id"]);
            let base = positives.iter().find(|v| v["id"] == row["base"]).unwrap();
            let pre = PreSignature::from_bytes(&hex(&base["wire"])).unwrap();
            let key = VerificationKey::from_bytes(bytes(&base["public_key"])).unwrap();
            let point = AdaptorPoint::from_bytes(bytes(&base["adaptor_point"])).unwrap();
            let message = bytes(&base["message"]);
            let verified = pre.verify(&key, &point, &message).unwrap();

            // The specification supplies the completion scalar directly to the
            // recovery step, so the arithmetic guard is checked in isolation.
            let mut wire = [0; SIGNATURE_BYTES];
            wire[..32].copy_from_slice(&pre.0.R.to_xonly_bytes());
            wire[32..].copy_from_slice(&bytes::<32>(&row["value"]));
            let signature = Signature::from_bytes(wire).unwrap();
            let recovered = verified.recover_witness(&signature);
            assert_eq!(recovered.err(), Some(Error::Witness), "{}", row["id"]);
            // Public extraction refuses the same bytes earlier, at BIP340 verification.
            assert_eq!(verified.extract(&wire).err(), Some(Error::Signature));
            checked += 1;
        }
        assert_eq!(checked, 1);
    }
}
