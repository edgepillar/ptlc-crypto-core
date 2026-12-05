//! Public-data C bindings for PTLC v1 verification, NoM originals and MuSig2 import.
#![deny(unsafe_code)]

use ptlc_crypto_core::{
    AdaptorPoint, Error, PRESIGNATURE_BYTES, PreSignature, SIGNATURE_BYTES, VerificationKey,
    musig2_compat::import_legacy,
    nom_original::{MAX_ORIGINAL_BYTES, verify_original_send},
    nom_unlock::FixedUnlock,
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

#[repr(C)]
pub struct NomUnlockOriginalInput {
    pub original_digest: [u8; 32],
    pub block_hash: [u8; 32],
    pub chain_id_be: [u8; 8],
    pub entry_id: [u8; 32],
    pub recipient: [u8; 20],
    pub pre_signature: [u8; PRESIGNATURE_BYTES],
    pub entry_key: [u8; 32],
    pub adaptor_point: [u8; 33],
    pub original_length_be: [u8; 2],
    pub original: [u8; MAX_ORIGINAL_BYTES],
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
    assert!(core::mem::offset_of!(NomUnlockOriginalInput, original_length_be) == 254);
    assert!(core::mem::offset_of!(NomUnlockOriginalInput, original) == 256);
    assert!(core::mem::size_of::<NomUnlockOriginalInput>() == 8448);
};

macro_rules! export_c {
    (fn $name:ident($input:ident: $input_type:ty) -> $output:ty $body:block) => {
        #[expect(unsafe_code, reason = "The C header requires this exact linker symbol")]
        // SAFETY: The public C header specifies each unique symbol and its by-value layout.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($input: $input_type) -> $output {
            {
                #![forbid(unsafe_code)]
                $body
            }
        }
    };
}

export_c! {
    fn ptlc_crypto_core_v1_verify(input: VerifyInput) -> u32 {
        verify(&input, None)
    }
}

export_c! {
    fn ptlc_crypto_core_v1_verify_completion(input: CompletionInput) -> u32 {
        verify(&input.verification, Some(&input.signature))
    }
}

export_c! {
    fn ptlc_crypto_core_v1_verify_nom_unlock_original(input: NomUnlockOriginalInput) -> u8 {
        let length = usize::from(u16::from_be_bytes(input.original_length_be));
        let Some(original) = input.original.get(..length) else {
            return 0;
        };
        let (Ok(unlock), Ok(pre), Ok(key), Ok(adaptor)) = (
            FixedUnlock::new(u64::from_be_bytes(input.chain_id_be), input.entry_id, input.recipient),
            PreSignature::from_bytes(&input.pre_signature),
            VerificationKey::from_bytes(input.entry_key),
            AdaptorPoint::from_bytes(input.adaptor_point),
        ) else {
            return 0;
        };
        let valid = verify_original_send(original, &input.original_digest, &input.block_hash)
            .is_ok_and(|send| unlock.verify_original_completion(&key, &adaptor, &pre, &send).is_ok());
        u8::from(valid)
    }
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

export_c! {
    fn ptlc_crypto_core_v1_musig2_import(input: VerifyInput) -> ImportResult {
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
}
