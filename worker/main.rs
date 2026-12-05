#![forbid(unsafe_code)]

use std::{
    io::{self, ErrorKind, Read, Write},
    process::ExitCode,
};

use ptlc_crypto_core::{
    AdaptorPoint, PRESIGNATURE_BYTES, PreSignature, SIGNATURE_BYTES, VerificationKey,
    musig2_compat::import_legacy,
};

const VERSION: u8 = 1;
const VERIFY_V1: u8 = 1;
const IMPORT_MUSIG2: u8 = 2;
const VERIFY_COMPLETION: u8 = 3;
const ACCEPT: u8 = 0;
const REFUSE: u8 = 1;
const REQUEST_BYTES: usize = 2 + 32 + 33 + 32 + PRESIGNATURE_BYTES;
const COMPLETION_REQUEST_BYTES: usize = REQUEST_BYTES + SIGNATURE_BYTES;

fn read_field(input: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    match input.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

fn read_request<'a>(
    input: &mut impl Read,
    request: &'a mut [u8; COMPLETION_REQUEST_BYTES],
) -> io::Result<Option<&'a [u8]>> {
    if !read_field(input, &mut request[..2])? {
        return Ok(None);
    }
    let len = if request[..2] == [VERSION, VERIFY_COMPLETION] {
        COMPLETION_REQUEST_BYTES
    } else {
        REQUEST_BYTES
    };
    if !read_field(input, &mut request[2..len])? || read_field(input, &mut [0])? {
        return Ok(None);
    }
    Ok(Some(&request[..len]))
}

fn canonical(request: &[u8]) -> Option<PreSignature> {
    if request[0] != VERSION {
        return None;
    }
    let key = VerificationKey::from_bytes(request[2..34].try_into().ok()?).ok()?;
    let point = AdaptorPoint::from_bytes(request[34..67].try_into().ok()?).ok()?;
    let message = request[67..99].try_into().ok()?;
    let wire = &request[99..REQUEST_BYTES];
    match request[1] {
        VERIFY_V1 | VERIFY_COMPLETION => {
            let pre = PreSignature::from_bytes(wire).ok()?;
            let verified = pre.verify(&key, &point, message).ok()?;
            if request[1] == VERIFY_COMPLETION {
                verified.verify_completion(&request[REQUEST_BYTES..]).ok()?;
            }
            Some(pre)
        }
        IMPORT_MUSIG2 => import_legacy(wire, &key, &point, message).ok(),
        _ => None,
    }
}

fn run(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let mut request = [0; COMPLETION_REQUEST_BYTES];
    if let Some(pre) = read_request(input, &mut request)?.and_then(canonical) {
        let mut reply = [0; 2 + PRESIGNATURE_BYTES];
        reply[..2].copy_from_slice(&[VERSION, ACCEPT]);
        reply[2..].copy_from_slice(&pre.to_bytes());
        output.write_all(&reply)?;
    } else {
        output.write_all(&[VERSION, REFUSE])?;
    }
    output.flush()
}

fn main() -> ExitCode {
    match run(&mut io::stdin().lock(), &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
