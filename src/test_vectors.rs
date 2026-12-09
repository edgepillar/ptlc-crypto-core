//! Readers for the published specification fixtures used by unit tests.

extern crate std;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::vec::Vec;

const V1: &[u8] = include_bytes!("../tests/v1.json");
const V1_SHA256: &str = "076896083259783b3e3a8181455d5e0b7c47962979ecbce64c5e549213a1f563";
const NONCE_BOUNDARIES: &[u8] = include_bytes!("../tests/nonce_boundaries_v1.json");
const NONCE_BOUNDARIES_SHA256: &str =
    "767e3414d76fb75509536c884631812e8066f8e00f0eb3882c8d43a5ead184d3";

fn decode(text: &str) -> Vec<u8> {
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
        .collect()
}

pub(crate) fn hex(value: &Value) -> Vec<u8> {
    decode(value.as_str().unwrap())
}

pub(crate) fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn read(raw: &[u8], digest: &str, schema: &str) -> Value {
    let actual: [u8; 32] = Sha256::digest(raw).into();
    assert_eq!(actual.as_slice(), decode(digest).as_slice());
    let value: Value = serde_json::from_slice(raw).unwrap();
    assert_eq!(value["schema"], schema);
    assert_eq!(value["public_synthetic"], true);
    value
}

/// zenon-ptlc-spec `vectors/v1.json` at b877a19.
pub(crate) fn v1() -> Value {
    read(V1, V1_SHA256, "zenon-ptlc-adaptor-v1")
}

/// zenon-ptlc-spec `vectors/nonce_boundaries_v1.json` at b877a19.
pub(crate) fn nonce_boundaries() -> Value {
    read(
        NONCE_BOUNDARIES,
        NONCE_BOUNDARIES_SHA256,
        "zenon-ptlc-adaptor-nonce-boundaries-v1",
    )
}
