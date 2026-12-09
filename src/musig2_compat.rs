//! Verified conversion between the pinned MuSig2 encoding and the v1 wire.

extern crate alloc;

use alloc::vec::Vec;
use musig2::{
    AdaptorSignature, AggNonce, BinaryEncoding, KeyAggContext, PartialSignature, PubNonce, adaptor,
    secp::{Point, Scalar},
};

use crate::{
    AdaptorPoint, Error, PRESIGNATURE_BYTES, PreSignature, VerificationKey, VerifiedPreSignature,
};

pub mod round;

fn points(key: &VerificationKey, adaptor: &AdaptorPoint) -> Result<(Point, Point), Error> {
    let public = Point::lift_x(key.0.to_xonly_bytes()).map_err(|_| Error::Point)?;
    let encryption = Point::from_slice(&adaptor.0.to_bytes()).map_err(|_| Error::Point)?;
    Ok((public, encryption))
}

/// Verify an explicitly selected legacy MuSig2 encoding and convert it to v1.
///
/// The legacy wire stores the unadapted nonce. The v1 wire stores that point
/// plus the full adaptor point. Both forms share the same scalar bytes.
pub fn import_legacy(
    bytes: &[u8],
    key: &VerificationKey,
    adaptor_point: &AdaptorPoint,
    message: &[u8; 32],
) -> Result<PreSignature, Error> {
    let wire: &[u8; PRESIGNATURE_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
    let nonce = Point::from_slice(&wire[..33]).map_err(|_| Error::Point)?;
    let scalar = Scalar::from_slice(&wire[33..]).map_err(|_| Error::Scalar)?;
    let (public, encryption) = points(key, adaptor_point)?;
    let adapted = (nonce + encryption).into_option().ok_or(Error::Point)?;
    let signature = AdaptorSignature::new(nonce, scalar);
    adaptor::verify_single(public, &signature, message, encryption)
        .map_err(|_| Error::PreSignature)?;

    let canonical = PreSignature::from_parts(
        adapted.serialize_xonly(),
        scalar.serialize(),
        adapted.serialize()[0] == 3,
    )?;
    canonical.verify(key, adaptor_point, message)?;
    Ok(canonical)
}

/// Convert a verified v1 signature to the explicitly selected legacy wire.
pub fn export_legacy(
    verified: &VerifiedPreSignature<'_>,
) -> Result<[u8; PRESIGNATURE_BYTES], Error> {
    let (public, encryption) = points(verified.key, verified.adaptor)?;
    let encoded = verified.pre.to_bytes();
    let adapted = Point::from_slice(&encoded[..33]).map_err(|_| Error::Point)?;
    let nonce = (adapted - encryption).into_option().ok_or(Error::Point)?;
    let scalar = Scalar::from_slice(&encoded[33..]).map_err(|_| Error::Scalar)?;
    let signature = AdaptorSignature::new(nonce, scalar);
    adaptor::verify_single(public, &signature, verified.message, encryption)
        .map_err(|_| Error::PreSignature)?;
    Ok(signature.to_bytes())
}

/// The explicit group-key construction used by the public signing context.
#[derive(Clone, Copy)]
pub enum KeyTweak {
    Untweaked,
    TaprootScriptRoot([u8; 32]),
}

/// Public data supplied by one signer at its position in the agreed roster.
pub struct PublicContribution {
    pub nonce: [u8; 66],
    pub partial_signature: [u8; 32],
}

/// Expected public inputs from the caller's authenticated session.
pub struct AggregateContext<'a> {
    pub expected_key: &'a VerificationKey,
    pub adaptor_point: &'a AdaptorPoint,
    pub message: &'a [u8; 32],
    pub tweak: KeyTweak,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AggregateError {
    ContributionCount,
    ParticipantKey(usize),
    PublicNonce(usize),
    PartialSignature(usize),
    GroupKey,
    UnexpectedGroupKey,
    FinalSignature,
    Conversion(Error),
}

struct Contributor {
    key: Point,
    nonce: PubNonce,
    partial: PartialSignature,
}

pub(crate) fn decode_public_nonce(bytes: &[u8; 66]) -> Option<PubNonce> {
    let nonce = PubNonce::from_bytes(bytes).ok()?;
    (&nonce.to_bytes() == bytes).then_some(nonce)
}

fn checked_group(
    ordered_keys: impl Iterator<Item = Point>,
    context: &AggregateContext<'_>,
) -> Result<(KeyAggContext, Point), AggregateError> {
    let keys = KeyAggContext::new(ordered_keys).map_err(|_| AggregateError::GroupKey)?;
    let keys = match context.tweak {
        KeyTweak::Untweaked => keys,
        KeyTweak::TaprootScriptRoot(root) => keys
            .with_taproot_tweak(&root)
            .map_err(|_| AggregateError::GroupKey)?,
    };
    let (expected, encryption) =
        points(context.expected_key, context.adaptor_point).map_err(AggregateError::Conversion)?;
    let group_key: Point = keys.aggregated_pubkey();
    if group_key.serialize_xonly() != expected.serialize_xonly() {
        return Err(AggregateError::UnexpectedGroupKey);
    }
    Ok((keys, encryption))
}

/// Verify every public contribution and return the canonical v1 pre-signature.
///
/// The keys and contributions must follow the agreed signer order. The group
/// key is checked against the independently supplied expected key before the
/// partial signatures are used.
pub fn verify_and_aggregate(
    ordered_keys: &[[u8; 33]],
    contributions: &[PublicContribution],
    context: &AggregateContext<'_>,
) -> Result<PreSignature, AggregateError> {
    if ordered_keys.is_empty() || ordered_keys.len() != contributions.len() {
        return Err(AggregateError::ContributionCount);
    }
    let participants = ordered_keys
        .iter()
        .zip(contributions)
        .enumerate()
        .map(|(index, (key, member))| {
            Ok(Contributor {
                key: Point::from_slice(key).map_err(|_| AggregateError::ParticipantKey(index))?,
                nonce: decode_public_nonce(&member.nonce)
                    .ok_or(AggregateError::PublicNonce(index))?,
                partial: PartialSignature::from_slice(&member.partial_signature)
                    .map_err(|_| AggregateError::PartialSignature(index))?,
            })
        })
        .collect::<Result<Vec<_>, AggregateError>>()?;
    let (keys, encryption) = checked_group(participants.iter().map(|member| member.key), context)?;

    let nonce = AggNonce::sum(participants.iter().map(|member| &member.nonce));
    for (index, member) in participants.iter().enumerate() {
        adaptor::verify_partial(
            &keys,
            member.partial,
            &nonce,
            encryption,
            member.key,
            &member.nonce,
            context.message,
        )
        .map_err(|_| AggregateError::PartialSignature(index))?;
    }
    let aggregate = adaptor::aggregate_partial_signatures(
        &keys,
        &nonce,
        encryption,
        participants.iter().map(|member| member.partial),
        context.message,
    )
    .map_err(|_| AggregateError::FinalSignature)?;
    import_legacy(
        &aggregate.to_bytes(),
        context.expected_key,
        context.adaptor_point,
        context.message,
    )
    .map_err(AggregateError::Conversion)
}
