//! Public-data C bindings for PTLC v1 verification, completions and MuSig2 import.

use ptlc_crypto_core::{
    AdaptorPoint, Error, PRESIGNATURE_BYTES, PreSignature, SIGNATURE_BYTES, VerificationKey,
    musig2_compat::import_legacy,
};

const VALID: u32 = 0;
const INVALID_ENCODING: u32 = 1;
const INVALID_PRESIGNATURE: u32 = 2;
const INVALID_COMPLETION: u32 = 3;
const COMPLETION_NONCE_MISMATCH: u32 = 4;

#[repr(C)]
pub struct VerifyInput {
    pub pre_signature: [u8; PRESIGNATURE_BYTES],
    pub public_key: [u8; 32],
    pub adaptor_point: [u8; 33],
    pub message: [u8; 32],
}

#[repr(C)]
pub struct CompletionInput {
    pub verification: VerifyInput,
    pub signature: [u8; SIGNATURE_BYTES],
}

impl VerifyInput {
    fn context(&self) -> Result<(VerificationKey, AdaptorPoint), Error> {
        Ok((
            VerificationKey::from_bytes(self.public_key)?,
            AdaptorPoint::from_bytes(self.adaptor_point)?,
        ))
    }
}

#[repr(C)]
pub struct ImportResult {
    pub status: u8,
    pub pre_signature: [u8; PRESIGNATURE_BYTES],
}

const _: () = {
    assert!(core::mem::size_of::<VerifyInput>() == 162);
    assert!(core::mem::size_of::<CompletionInput>() == 226);
    assert!(core::mem::offset_of!(CompletionInput, signature) == 162);
    assert!(core::mem::size_of::<ImportResult>() == 66);
};

// SAFETY: This unique symbol and its C layout are specified in the public header.
#[unsafe(no_mangle)]
pub extern "C" fn ptlc_crypto_core_v1_verify(input: VerifyInput) -> u32 {
    verify(&input, None)
}

// SAFETY: This unique symbol and its C layout are specified in the public header.
#[unsafe(no_mangle)]
pub extern "C" fn ptlc_crypto_core_v1_verify_completion(input: CompletionInput) -> u32 {
    verify(&input.verification, Some(&input.signature))
}

fn verify(input: &VerifyInput, signature: Option<&[u8; SIGNATURE_BYTES]>) -> u32 {
    let (Ok(pre), Ok((key, point))) = (
        PreSignature::from_bytes(&input.pre_signature),
        input.context(),
    ) else {
        return INVALID_ENCODING;
    };
    let Ok(verified) = pre.verify(&key, &point, &input.message) else {
        return INVALID_PRESIGNATURE;
    };
    match signature.map(|bytes| verified.verify_completion(bytes)) {
        None | Some(Ok(())) => VALID,
        Some(Err(Error::NonceMismatch)) => COMPLETION_NONCE_MISMATCH,
        Some(Err(_)) => INVALID_COMPLETION,
    }
}

// SAFETY: This unique symbol and its C layout are specified in the public header.
#[unsafe(no_mangle)]
pub extern "C" fn ptlc_crypto_core_v1_musig2_import(input: VerifyInput) -> ImportResult {
    let imported = input.context().and_then(|(key, point)| {
        import_legacy(&input.pre_signature, &key, &point, &input.message)
    });
    let (status, pre_signature) = match imported {
        Ok(pre) => (VALID, pre.to_bytes()),
        Err(Error::Length | Error::Point | Error::Scalar) => (INVALID_ENCODING, [0; PRESIGNATURE_BYTES]),
        Err(_) => (INVALID_PRESIGNATURE, [0; PRESIGNATURE_BYTES]),
    };
    ImportResult { status: status as u8, pre_signature }
}
