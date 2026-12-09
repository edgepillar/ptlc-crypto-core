//! Single-signer pre-signatures with the Zenon PTLC v1 nonce transcript.

use schnorr_fun::{
    Message, Schnorr,
    adaptor::EncryptedSignature,
    fun::{
        G, Point, Scalar, g,
        marker::{EvenY, NonZero, Public, Secret},
        s,
    },
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{AdaptorPoint, PreSignature, VerificationKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningError {
    SecretScalar,
    ZeroNonce,
    AdaptedPointAtInfinity,
    ZeroPreSignature,
}

/// An owned single-signer key buffer wiped on drop.
pub struct SigningKey(Zeroizing<[u8; 32]>);

impl SigningKey {
    /// Copy a canonical nonzero scalar and clear the caller's input.
    pub fn from_mut_bytes(input: &mut [u8; 32]) -> Result<Self, SigningError> {
        let secret = Zeroizing::new(*input);
        input.zeroize();
        Scalar::<Secret, NonZero>::from_bytes(*secret).ok_or(SigningError::SecretScalar)?;
        Ok(Self(secret))
    }

    fn scalar(&self) -> Scalar<Secret, NonZero> {
        Scalar::from_bytes(*self.0).expect("validated signing key")
    }

    /// Derive the BIP340 x-only verification key.
    pub fn verification_key(&self) -> VerificationKey {
        let (_, public) = Schnorr::<Sha256>::verify_only()
            .new_keypair(self.scalar())
            .as_tuple();
        VerificationKey(public)
    }

    /// Produce a canonical v1 pre-signature for a 32-byte message digest.
    /// Supply the BIP340 auxiliary input separately for this call.
    pub fn pre_sign(
        &self,
        adaptor: &AdaptorPoint,
        message: &[u8; 32],
        auxiliary: &[u8; 32],
    ) -> Result<PreSignature, SigningError> {
        self.pre_sign_with_key(adaptor, message, auxiliary)
            .map(|(signature, _)| signature)
    }

    /// Return the pre-signature and the exact verification key used for it.
    pub fn pre_sign_with_key(
        &self,
        adaptor: &AdaptorPoint,
        message: &[u8; 32],
        auxiliary: &[u8; 32],
    ) -> Result<(PreSignature, VerificationKey), SigningError> {
        let schnorr = Schnorr::<Sha256>::verify_only();
        let (secret, public) = schnorr.new_keypair(self.scalar()).as_tuple();
        let auxiliary_hash = Zeroizing::new(tagged(b"BIP0340/aux", &[auxiliary]));
        let mut masked = Zeroizing::new(secret.to_bytes());
        for (byte, mask) in masked.iter_mut().zip(auxiliary_hash.iter()) {
            *byte ^= mask;
        }
        let digest = Zeroizing::new(tagged(
            b"Zenon/PTLC/v1/adaptor/nonce",
            &[
                &masked[..],
                &public.to_xonly_bytes(),
                &adaptor.0.to_bytes(),
                message,
            ],
        ));
        let (mut nonce, point, needs_negation) = adapted_nonce(&digest, adaptor)?;
        nonce.conditional_negate(needs_negation);
        let challenge = schnorr.challenge(&point, &public, Message::raw(message));
        let pre = s!(nonce + challenge * secret)
            .non_zero()
            .ok_or(SigningError::ZeroPreSignature)?;
        let signature = PreSignature(EncryptedSignature {
            R: point,
            s_hat: pre.public().mark_zero(),
            needs_negation,
        });
        Ok((signature, VerificationKey(public)))
    }
}

fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let prefix = Sha256::digest(tag);
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(prefix);
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// The reduced nonce, the even-y adapted nonce point and its negation flag.
type AdaptedNonce = (Scalar<Secret, NonZero>, Point<EvenY, Public>, bool);

fn adapted_nonce(digest: &[u8; 32], adaptor: &AdaptorPoint) -> Result<AdaptedNonce, SigningError> {
    let nonce = Scalar::<Secret, _>::from_bytes_mod_order(*digest)
        .non_zero()
        .ok_or(SigningError::ZeroNonce)?;
    let adapted = g!(nonce * G + { adaptor.0 })
        .non_zero()
        .ok_or(SigningError::AdaptedPointAtInfinity)?;
    let (point, needs_negation) = adapted.into_point_with_even_y();
    Ok((nonce, point.public(), needs_negation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_reduced_nonce_and_infinite_adapted_point() {
        let adaptor = AdaptorPoint(G.normalize());
        let zero = [0; 32];
        let order = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        assert_eq!(
            adapted_nonce(&zero, &adaptor).err(),
            Some(SigningError::ZeroNonce)
        );
        assert_eq!(
            adapted_nonce(&order, &adaptor).err(),
            Some(SigningError::ZeroNonce)
        );
        let mut negative_one = order;
        negative_one[31] -= 1;
        assert_eq!(
            adapted_nonce(&negative_one, &adaptor).err(),
            Some(SigningError::AdaptedPointAtInfinity)
        );
        let mut order_plus_one = order;
        order_plus_one[31] += 1;
        let (nonce, _, _) = adapted_nonce(&order_plus_one, &adaptor).unwrap();
        assert_eq!(nonce, Scalar::<Secret, NonZero>::one());
    }

    #[test]
    fn nonce_reduction_matches_the_spec_boundary_vectors() {
        use crate::test_vectors::{bytes, nonce_boundaries};

        let suite = nonce_boundaries();
        let adaptor = AdaptorPoint::from_bytes(bytes(&suite["adaptor_point"])).unwrap();
        let rows = suite["cases"].as_array().unwrap();
        for row in rows {
            let outcome = adapted_nonce(&bytes(&row["nonce_hash"]), &adaptor);
            match row["error"].as_str() {
                Some("zero_nonce") => {
                    assert_eq!(
                        outcome.err(),
                        Some(SigningError::ZeroNonce),
                        "{}",
                        row["id"]
                    )
                }
                Some("infinity") => assert_eq!(
                    outcome.err(),
                    Some(SigningError::AdaptedPointAtInfinity),
                    "{}",
                    row["id"]
                ),
                Some(other) => panic!("unexpected nonce boundary error {other}"),
                None => {
                    let (nonce, point, needs_negation) = outcome.unwrap();
                    let expected = bytes::<32>(&row["nonce_scalar"]);
                    assert_eq!(nonce.to_bytes(), expected, "{}", row["id"]);
                    let mut adapted = [if needs_negation { 3 } else { 2 }; 33];
                    adapted[1..].copy_from_slice(&point.to_xonly_bytes());
                    assert_eq!(adapted, bytes::<33>(&row["adapted_nonce"]), "{}", row["id"]);
                }
            }
        }
        assert_eq!(rows.len(), 6);
    }
}
