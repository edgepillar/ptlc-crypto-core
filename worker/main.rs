#![forbid(unsafe_code)]

use std::{
    io::{self, ErrorKind, Read, Write},
    process::ExitCode,
};

use ptlc_crypto_core::{
    AdaptorPoint, PRESIGNATURE_BYTES, PreSignature, VerificationKey,
    musig2_compat::import_legacy,
};

const VERSION: u8 = 1;
const VERIFY_V1: u8 = 1;
const IMPORT_MUSIG2: u8 = 2;
const ACCEPT: u8 = 0;
const REFUSE: u8 = 1;
const REQUEST_BYTES: usize = 2 + 32 + 33 + 32 + PRESIGNATURE_BYTES;

fn read_request(input: &mut impl Read) -> io::Result<Option<[u8; REQUEST_BYTES]>> {
    let mut request = [0; REQUEST_BYTES];
    match input.read_exact(&mut request) {
        Ok(()) => (),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    match input.read_exact(&mut [0]) {
        Ok(()) => Ok(None),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(Some(request)),
        Err(error) => Err(error),
    }
}

fn canonical(request: &[u8; REQUEST_BYTES]) -> Option<PreSignature> {
    if request[0] != VERSION {
        return None;
    }
    let key = VerificationKey::from_bytes(request[2..34].try_into().ok()?).ok()?;
    let point = AdaptorPoint::from_bytes(request[34..67].try_into().ok()?).ok()?;
    let message = request[67..99].try_into().ok()?;
    let wire = &request[99..];
    match request[1] {
        VERIFY_V1 => {
            let pre = PreSignature::from_bytes(wire).ok()?;
            pre.verify(&key, &point, message).ok()?;
            Some(pre)
        }
        IMPORT_MUSIG2 => import_legacy(wire, &key, &point, message).ok(),
        _ => None,
    }
}

fn run(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let request = read_request(input)?;
    if let Some(pre) = request.as_ref().and_then(canonical) {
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
