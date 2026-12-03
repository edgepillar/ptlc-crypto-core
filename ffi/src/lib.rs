//! A public-data C ABI for the PTLC v1 verifier.

use ptlc_crypto_core::{AdaptorPoint, PRESIGNATURE_BYTES, PreSignature, VerificationKey};

const VALID: u32 = 0;
const INVALID_ENCODING: u32 = 1;
const INVALID_PRESIGNATURE: u32 = 2;

#[repr(C)]
pub struct VerifyInput {
    pub pre_signature: [u8; PRESIGNATURE_BYTES],
    pub public_key: [u8; 32],
    pub adaptor_point: [u8; 33],
    pub message: [u8; 32],
}

// SAFETY: This unique symbol and its C layout are specified in the public header.
#[unsafe(no_mangle)]
pub extern "C" fn ptlc_crypto_core_v1_verify(input: VerifyInput) -> u32 {
    let (Ok(pre), Ok(key), Ok(point)) = (
        PreSignature::from_bytes(&input.pre_signature),
        VerificationKey::from_bytes(input.public_key),
        AdaptorPoint::from_bytes(input.adaptor_point),
    ) else {
        return INVALID_ENCODING;
    };
    match pre.verify(&key, &point, &input.message) {
        Ok(_) => VALID,
        Err(_) => INVALID_PRESIGNATURE,
    }
}
