//! Browser bindings for PTLC pre-signatures and NoM originals.
#![forbid(unsafe_code)]

use js_sys::{Array, ArrayBuffer, Reflect, Uint8Array};
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, Error, PRESIGNATURE_BYTES, PreSignature, SIGNATURE_BYTES,
    VerificationKey,
    musig2_compat::import_legacy,
    nom_original::{MAX_ORIGINAL_BYTES, verify_original_send},
    nom_unlock::FixedUnlock,
    signing::{SigningError, SigningKey},
};
use wasm_bindgen::{JsCast, JsError, JsValue, prelude::wasm_bindgen};
use zeroize::Zeroizing;

const BYTE_LENGTH: &str = "unexpected byte length";
const BYTE_VALUE: &str = "invalid byte value";

fn consume_secret(input: &Uint8Array, bytes: &mut [u8; 32], label: &str) -> Result<(), JsError> {
    let value: &JsValue = input.as_ref();
    if !ArrayBuffer::is_view(value) || !value.is_instance_of::<Uint8Array>() {
        return Err(JsError::new(&format!("expected a Uint8Array {label}")));
    }
    let buffer = input.buffer();
    let value: &JsValue = buffer.as_ref();
    if !value.is_instance_of::<ArrayBuffer>() {
        return Err(JsError::new(&format!(
            "expected an unshared {label} buffer"
        )));
    }
    if input.length() != 32 {
        return Err(JsError::new(BYTE_LENGTH));
    }
    let view = Uint8Array::new_with_byte_offset_and_length(&buffer, input.byte_offset(), 32);
    view.copy_to(bytes);
    view.fill(0, 0, 32);
    Ok(())
}

/// Consume a private key view and return the 65-byte Zenon v1 pre-signature.
/// The 32-byte key view is cleared before checking the remaining arguments.
#[wasm_bindgen(js_name = preSignV1)]
pub fn pre_sign_v1(
    signing_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] auxiliary: &Uint8Array,
) -> Result<Vec<u8>, JsError> {
    let (signature, _) = pre_sign(signing_key, adaptor_point, message, auxiliary)?;
    Ok(signature.to_bytes().to_vec())
}

/// The two public outputs of one v1 pre-signing operation.
#[wasm_bindgen]
pub struct PreSignedV1 {
    public_key: [u8; 32],
    pre_signature: [u8; PRESIGNATURE_BYTES],
}

#[wasm_bindgen]
impl PreSignedV1 {
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    #[wasm_bindgen(getter, js_name = preSignature)]
    pub fn pre_signature(&self) -> Vec<u8> {
        self.pre_signature.to_vec()
    }
}

/// Consume a private key view and return the matching public key and v1 wire.
#[wasm_bindgen(js_name = preSignV1WithKey)]
pub fn pre_sign_v1_with_key(
    signing_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] auxiliary: &Uint8Array,
) -> Result<PreSignedV1, JsError> {
    let (pre_signature, public_key) = pre_sign(signing_key, adaptor_point, message, auxiliary)?;
    Ok(PreSignedV1 {
        public_key: public_key.to_bytes(),
        pre_signature: pre_signature.to_bytes(),
    })
}

fn pre_sign(
    signing_key: &Uint8Array,
    adaptor_point: &Uint8Array,
    message: &Uint8Array,
    auxiliary: &Uint8Array,
) -> Result<(PreSignature, VerificationKey), JsError> {
    let mut key_bytes = Zeroizing::new([0; 32]);
    consume_secret(signing_key, &mut key_bytes, "signing key")?;
    let key = SigningKey::from_mut_bytes(&mut key_bytes)
        .map_err(|_| JsError::new("invalid signing scalar"))?;
    let adaptor = AdaptorPoint::from_bytes(fixed(adaptor_point).map_err(JsError::new)?)
        .map_err(|_| JsError::new("invalid point encoding"))?;
    let message = fixed(message).map_err(JsError::new)?;
    let auxiliary = fixed(auxiliary).map_err(JsError::new)?;
    key.pre_sign_with_key(&adaptor, &message, &auxiliary)
        .map_err(|error| {
            JsError::new(match error {
                SigningError::SecretScalar => "invalid signing scalar",
                SigningError::ZeroNonce => "zero nonce scalar",
                SigningError::AdaptedPointAtInfinity => "adapted point at infinity",
                SigningError::ZeroPreSignature => "zero pre-signature scalar",
            })
        })
}

fn context(
    public_key: &Uint8Array,
    adaptor_point: &Uint8Array,
    message: &Uint8Array,
) -> Result<(VerificationKey, AdaptorPoint, [u8; 32]), &'static str> {
    Ok((
        VerificationKey::from_bytes(fixed(public_key)?).map_err(|_| "invalid point encoding")?,
        AdaptorPoint::from_bytes(fixed(adaptor_point)?).map_err(|_| "invalid point encoding")?,
        fixed(message)?,
    ))
}

fn core_error(error: Error) -> JsError {
    JsError::new(&error.to_string())
}

fn parse_pre_signature(wire: &Uint8Array) -> Result<PreSignature, JsError> {
    let wire = fixed::<PRESIGNATURE_BYTES>(wire).map_err(JsError::new)?;
    PreSignature::from_bytes(&wire).map_err(core_error)
}

/// Verify the v1 context and complete its pre-signature with a consumed witness.
/// The caller's witness view is cleared before checking the public arguments.
#[wasm_bindgen(js_name = completeV1)]
pub fn complete_v1(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
    witness: &Uint8Array,
) -> Result<Vec<u8>, JsError> {
    let mut bytes = Zeroizing::new([0; 32]);
    consume_secret(witness, &mut bytes, "witness")?;
    let witness = CompletionSecret::from_mut_bytes(&mut bytes).map_err(core_error)?;
    let pre = parse_pre_signature(wire)?;
    let (key, point, digest) = context(public_key, adaptor_point, message).map_err(JsError::new)?;
    let verified = pre.verify(&key, &point, &digest).map_err(core_error)?;
    verified
        .complete(&witness)
        .map(|bytes| bytes.to_vec())
        .map_err(core_error)
}

/// Extract the witness from a valid BIP340 completion of a verified v1 pre-signature.
/// The returned JavaScript array is under the caller's custody.
#[wasm_bindgen(js_name = extractV1)]
pub fn extract_v1(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] signature: &Uint8Array,
) -> Result<Uint8Array, JsError> {
    let pre = parse_pre_signature(wire)?;
    let (key, point, digest) = context(public_key, adaptor_point, message).map_err(JsError::new)?;
    let signature = fixed::<SIGNATURE_BYTES>(signature).map_err(JsError::new)?;
    let verified = pre.verify(&key, &point, &digest).map_err(core_error)?;
    let witness = verified.extract(&signature).map_err(core_error)?;
    Ok(Uint8Array::from(witness.expose_secret().as_slice()))
}

/// Return true for a canonical pre-signature verified in the given context.
#[wasm_bindgen(js_name = verifyV1)]
pub fn verify_v1(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] wire: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] public_key: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] adaptor_point: &Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array | number[]")] message: &Uint8Array,
) -> bool {
    let Ok(wire) = fixed::<PRESIGNATURE_BYTES>(wire) else {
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
    let (Ok(wire), Ok(signature)) = (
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

fn fixed<const N: usize>(input: &Uint8Array) -> Result<[u8; N], &'static str> {
    let value: &JsValue = input.as_ref();
    let is_view = ArrayBuffer::is_view(value);
    let mut bytes = [0; N];
    if is_view && value.is_instance_of::<Uint8Array>() {
        if input.length() as usize != N {
            return Err(BYTE_LENGTH);
        }
        input.copy_to(&mut bytes);
        return Ok(bytes);
    }
    if !is_view && !Array::is_array(value) {
        return Err("expected a byte array");
    }
    // Read numbers without the conversions performed by TypedArray.set.
    // This also admits byte views created in a different JavaScript realm.
    let length = Reflect::get(value, &JsValue::from_str("length"))
        .ok()
        .and_then(|length| length.as_f64());
    if length != Some(N as f64) {
        return Err(BYTE_LENGTH);
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        let number = Reflect::get_u32(value, index as u32)
            .ok()
            .and_then(|element| element.as_f64())
            .ok_or(BYTE_VALUE)?;
        *byte = number as u8;
        if f64::from(*byte) != number {
            return Err(BYTE_VALUE);
        }
    }
    Ok(bytes)
}

/// Verify a public completion in a separately selected NoM Unlock original.
/// The chain identifier is eight big-endian bytes.
#[wasm_bindgen(js_name = verifyNoMUnlockOriginalV1)]
// The positional JavaScript signature is part of the published package.
#[allow(clippy::too_many_arguments)]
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
    // wasm-bindgen does not check the type of an imported JS class argument.
    // Refuse other values here: an Array or null would make subarray throw, and
    // another typed array would be truncated to bytes by the copy below.
    let value: &JsValue = original.as_ref();
    if !ArrayBuffer::is_view(value) || !value.is_instance_of::<Uint8Array>() {
        return false;
    }
    let length = original.length();
    if length == 0 || length as usize > MAX_ORIGINAL_BYTES {
        return false;
    }
    let (
        Ok(digest),
        Ok(hash),
        Ok(chain),
        Ok(entry),
        Ok(destination),
        Ok(pre_wire),
        Ok(key),
        Ok(point),
    ) = (
        fixed(original_digest),
        fixed(block_hash),
        fixed(chain_id),
        fixed(entry_id),
        fixed(recipient),
        fixed::<PRESIGNATURE_BYTES>(wire),
        fixed(entry_key),
        fixed(adaptor_point),
    )
    else {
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
        unlock
            .verify_original_completion(&key, &adaptor, &pre, &send)
            .is_ok()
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
    let (key, point, digest) = context(public_key, adaptor_point, message).map_err(JsError::new)?;
    let wire = fixed::<PRESIGNATURE_BYTES>(wire).map_err(JsError::new)?;
    let pre =
        import_legacy(&wire, &key, &point, &digest).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(pre.to_bytes().to_vec())
}
