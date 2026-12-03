//! Verified conversion between the pinned MuSig2 encoding and the v1 wire.

use musig2::{
    AdaptorSignature, BinaryEncoding, adaptor,
    secp::{Point, Scalar},
};

use crate::{
    AdaptorPoint, Error, PRESIGNATURE_BYTES, PreSignature, VerificationKey,
    VerifiedPreSignature,
};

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
pub fn export_legacy(verified: &VerifiedPreSignature<'_>) -> Result<[u8; PRESIGNATURE_BYTES], Error> {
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
