//! Public-data browser bindings for canonical v1 and legacy MuSig2 artifacts.

use ptlc_crypto_core::{
    AdaptorPoint, Error, PreSignature, VerificationKey, musig2_compat::import_legacy,
};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

fn context(
    public_key: &[u8],
    adaptor_point: &[u8],
    message: &[u8],
) -> Result<(VerificationKey, AdaptorPoint, [u8; 32]), Error> {
    Ok((
        VerificationKey::from_bytes(public_key.try_into().map_err(|_| Error::Length)?)?,
        AdaptorPoint::from_bytes(adaptor_point.try_into().map_err(|_| Error::Length)?)?,
        message.try_into().map_err(|_| Error::Length)?,
    ))
}

/// Return true for a canonical pre-signature verified in the given context.
#[wasm_bindgen(js_name = verifyV1)]
pub fn verify_v1(wire: &[u8], public_key: &[u8], adaptor_point: &[u8], message: &[u8]) -> bool {
    let (Ok(pre), Ok((key, point, digest))) = (
        PreSignature::from_bytes(wire),
        context(public_key, adaptor_point, message),
    ) else {
        return false;
    };
    pre.verify(&key, &point, &digest).is_ok()
}

/// Check a canonical v1 pre-signature and its public BIP340 completion.
#[wasm_bindgen(js_name = verifyCompletionV1)]
pub fn verify_completion_v1(
    wire: &[u8],
    public_key: &[u8],
    adaptor_point: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let (Ok(pre), Ok((key, point, digest))) = (
        PreSignature::from_bytes(wire),
        context(public_key, adaptor_point, message),
    ) else {
        return false;
    };
    pre.verify(&key, &point, &digest)
        .and_then(|verified| verified.verify_completion(signature))
        .is_ok()
}

/// Return the canonical v1 wire after verifying the legacy MuSig2 artifact.
#[wasm_bindgen(js_name = importMuSig2)]
pub fn import_musig2(
    wire: &[u8],
    public_key: &[u8],
    adaptor_point: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, JsError> {
    let (key, point, digest) =
        context(public_key, adaptor_point, message).map_err(|e| JsError::new(&e.to_string()))?;
    let pre = import_legacy(wire, &key, &point, &digest)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(pre.to_bytes().to_vec())
}
