//! Public-data browser bindings for PTLC pre-signatures and NoM originals.
#![forbid(unsafe_code)]

use js_sys::Uint8Array;
use ptlc_crypto_core::{
    AdaptorPoint, Error, PRESIGNATURE_BYTES, PreSignature, SIGNATURE_BYTES, VerificationKey,
    musig2_compat::import_legacy,
    nom_original::{MAX_ORIGINAL_BYTES, verify_original_send}, nom_unlock::FixedUnlock,
};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

fn context(
    public_key: &Uint8Array,
    adaptor_point: &Uint8Array,
    message: &Uint8Array,
) -> Result<(VerificationKey, AdaptorPoint, [u8; 32]), Error> {
    Ok((
        VerificationKey::from_bytes(fixed(public_key).ok_or(Error::Length)?)?,
        AdaptorPoint::from_bytes(fixed(adaptor_point).ok_or(Error::Length)?)?,
        fixed(message).ok_or(Error::Length)?,
    ))
}

/// Return true for a canonical pre-signature verified in the given context.
#[wasm_bindgen(js_name = verifyV1)]
pub fn verify_v1(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
) -> bool {
    let Some(wire) = fixed::<PRESIGNATURE_BYTES>(wire) else {
        return false;
    };
    let (Ok(pre), Ok((key, point, digest))) = (
        PreSignature::from_bytes(&wire),
        context(public_key, adaptor_point, message),
    ) else {
        return false;
    };
    pre.verify(&key, &point, &digest).is_ok()
}

/// Check a canonical v1 pre-signature and its public BIP340 completion.
#[wasm_bindgen(js_name = verifyCompletionV1)]
pub fn verify_completion_v1(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] signature: &Uint8Array,
) -> bool {
    let (Some(wire), Some(signature)) = (
        fixed::<PRESIGNATURE_BYTES>(wire),
        fixed::<SIGNATURE_BYTES>(signature),
    ) else {
        return false;
    };
    let (Ok(pre), Ok((key, point, digest))) = (
        PreSignature::from_bytes(&wire),
        context(public_key, adaptor_point, message),
    ) else {
        return false;
    };
    pre.verify(&key, &point, &digest)
        .and_then(|verified| verified.verify_completion(&signature))
        .is_ok()
}

fn fixed<const N: usize>(input: &Uint8Array) -> Option<[u8; N]> {
    if input.length() as usize != N {
        return None;
    }
    let mut bytes = [0; N];
    // TypedArray.set also accepts number arrays.
    input.copy_to(&mut bytes);
    Some(bytes)
}

/// Verify a public completion in a separately selected NoM Unlock original.
/// The chain identifier is eight big-endian bytes.
#[wasm_bindgen(js_name = verifyNoMUnlockOriginalV1)]
pub fn verify_nom_unlock_original_v1(
    original: &Uint8Array,
    original_digest: &Uint8Array,
    block_hash: &Uint8Array,
    chain_id: &Uint8Array,
    entry_id: &Uint8Array,
    recipient: &Uint8Array,
    wire: &Uint8Array,
    entry_key: &Uint8Array,
    adaptor_point: &Uint8Array,
) -> bool {
    let length = original.length();
    if length == 0 || length as usize > MAX_ORIGINAL_BYTES {
        return false;
    }
    let (Some(digest), Some(hash), Some(chain), Some(entry), Some(destination),
        Some(pre_wire), Some(key), Some(point)) = (
        fixed(original_digest), fixed(block_hash), fixed(chain_id), fixed(entry_id), fixed(recipient),
        fixed::<PRESIGNATURE_BYTES>(wire), fixed(entry_key), fixed(adaptor_point),
    ) else {
        return false;
    };
    let (Ok(unlock), Ok(pre), Ok(key), Ok(adaptor)) = (
        FixedUnlock::new(u64::from_be_bytes(chain), entry, destination),
        PreSignature::from_bytes(&pre_wire),
        VerificationKey::from_bytes(key),
        AdaptorPoint::from_bytes(point),
    ) else {
        return false;
    };
    let bytes = original.subarray(0, length).to_vec();
    verify_original_send(&bytes, &digest, &hash).is_ok_and(|send| {
        unlock.verify_original_completion(&key, &adaptor, &pre, &send).is_ok()
    })
}

/// Return the canonical v1 wire after verifying the legacy MuSig2 artifact.
#[wasm_bindgen(js_name = importMuSig2)]
pub fn import_musig2(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
) -> Result<Vec<u8>, JsError> {
    let (key, point, digest) =
        context(public_key, adaptor_point, message).map_err(|e| JsError::new(&e.to_string()))?;
    let wire = fixed::<PRESIGNATURE_BYTES>(wire)
        .ok_or_else(|| JsError::new(&Error::Length.to_string()))?;
    let pre = import_legacy(&wire, &key, &point, &digest)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(pre.to_bytes().to_vec())
}
