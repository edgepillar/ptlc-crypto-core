#![cfg(feature = "verify-worker")]

use std::{
    io::Write,
    process::{Command, Stdio},
};

use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature, VerificationKey, musig2_compat::import_legacy,
    signing::SigningKey,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const WORKER: &str = env!("CARGO_BIN_EXE_ptlc-verify-worker");
const V1_FIXTURE: &[u8] = include_bytes!("v1.json");
const MUSIG2_FIXTURE: &[u8] = include_bytes!("musig2_public_v1.json");

fn read_fixture(raw: &[u8], digest: &str) -> Value {
    assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
    serde_json::from_slice(raw).unwrap()
}

fn v1_fixture() -> Value {
    read_fixture(
        V1_FIXTURE,
        "076896083259783b3e3a8181455d5e0b7c47962979ecbce64c5e549213a1f563",
    )
}

fn musig2_fixture() -> Value {
    read_fixture(
        MUSIG2_FIXTURE,
        "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3",
    )
}

fn bytes<const N: usize>(field: &Value) -> [u8; N] {
    let hex = field.as_str().unwrap();
    assert!(hex.is_ascii() && hex.len() == 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn envelope(operation: u8, row: &Value, wire: &[u8; 65]) -> Vec<u8> {
    [
        &[1, operation][..],
        &bytes::<32>(&row["public_key"]),
        &bytes::<33>(&row["adaptor_point"]),
        &bytes::<32>(&row["message"]),
        wire,
    ]
    .concat()
}

fn completion_envelope(row: &Value, wire: &[u8; 65], signature: &[u8; 64]) -> Vec<u8> {
    let mut request = envelope(3, row, wire);
    request.extend_from_slice(signature);
    request
}

fn exchange(request: &[u8]) -> Vec<u8> {
    let mut child = Command::new(WORKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(request).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    output.stdout
}

#[test]
fn process_accepts_six_v1_and_two_legacy_vectors() {
    let v1 = v1_fixture();
    let positives = v1["positive"].as_array().unwrap();
    assert_eq!(positives.len(), 6);
    for row in positives {
        let wire = bytes::<65>(&row["wire"]);
        let reply = exchange(&envelope(1, row, &wire));
        assert_eq!(reply, [b"\x01\x00".as_slice(), &wire].concat());
    }

    let legacy = musig2_fixture();
    let positives = legacy["vectors"].as_array().unwrap();
    assert_eq!(positives.len(), 2);
    for row in positives {
        let wire = bytes::<65>(&row["legacy_wire"]);
        let reply = exchange(&envelope(2, row, &wire));
        assert_eq!(reply.len(), 67);
        assert_eq!(&reply[..2], &[1, 0]);
        let key = VerificationKey::from_bytes(bytes(&row["public_key"])).unwrap();
        let point = AdaptorPoint::from_bytes(bytes(&row["adaptor_point"])).unwrap();
        let message = bytes(&row["message"]);
        let expected = import_legacy(&wire, &key, &point, &message).unwrap();
        assert_eq!(&reply[2..], &expected.to_bytes());
        let returned = PreSignature::from_bytes(&reply[2..]).unwrap();
        let verified = returned.verify(&key, &point, &message).unwrap();
        assert!(
            verified
                .extract(&bytes::<64>(&row["completed_signature"]))
                .is_ok()
        );
    }
}

#[test]
fn process_verifies_public_completions_for_the_selected_pre_signature() {
    let fixtures = v1_fixture();
    let positives = fixtures["positive"].as_array().unwrap();
    assert_eq!(positives.len(), 6);
    for row in positives {
        let wire = bytes(&row["wire"]);
        let signature = bytes(&row["completed_signature"]);
        assert_eq!(
            exchange(&completion_envelope(row, &wire, &signature)),
            [b"\x01\x00".as_slice(), &wire].concat()
        );
    }

    let row = &positives[0];
    let wire = bytes(&row["wire"]);
    let signature: [u8; 64] = bytes(&row["completed_signature"]);
    let mut wrong_signature = signature;
    wrong_signature[63] ^= 1;
    assert_eq!(
        exchange(&completion_envelope(row, &wire, &wrong_signature)),
        [1, 1]
    );

    let mut wrong_message = completion_envelope(row, &wire, &signature);
    wrong_message[67] ^= 1;
    assert_eq!(exchange(&wrong_message), [1, 1]);

    let signer = SigningKey::from_mut_bytes(&mut bytes(&row["signing_scalar"])).unwrap();
    let witness = CompletionSecret::from_mut_bytes(&mut bytes(&row["adaptor_scalar"])).unwrap();
    let adaptor = AdaptorPoint::from_bytes(bytes(&row["adaptor_point"])).unwrap();
    let message = bytes(&row["message"]);
    let mut auxiliary: [u8; 32] = bytes(&row["auxiliary"]);
    auxiliary[0] ^= 1;
    let other_pre = signer.pre_sign(&adaptor, &message, &auxiliary).unwrap();
    let key = signer.verification_key();
    let other = other_pre
        .verify(&key, &adaptor, &message)
        .unwrap()
        .complete(&witness)
        .unwrap();
    assert_ne!(&other[..32], &signature[..32]);
    assert_eq!(
        exchange(&completion_envelope(row, &other_pre.to_bytes(), &other)),
        [b"\x01\x00".as_slice(), &other_pre.to_bytes()].concat()
    );
    assert_eq!(exchange(&completion_envelope(row, &wire, &other)), [1, 1]);
}

#[test]
fn process_refuses_completion_frames_with_the_wrong_length() {
    let fixtures = v1_fixture();
    let row = &fixtures["positive"][0];
    let mut request = completion_envelope(
        row,
        &bytes(&row["wire"]),
        &bytes(&row["completed_signature"]),
    );
    assert_eq!(request.len(), 228);
    for length in [1, 163, 164, 165, 227] {
        assert_eq!(exchange(&request[..length]), [1, 1]);
    }
    request.push(0);
    assert_eq!(exchange(&request), [1, 1]);

    request.truncate(228);
    request[1] = 1;
    assert_eq!(exchange(&request), [1, 1]);
}

#[test]
fn process_refuses_truncation_trailing_bytes_versions_and_operations() {
    let fixtures = v1_fixture();
    let row = &fixtures["positive"][0];
    let valid = envelope(1, row, &bytes(&row["wire"]));
    assert_eq!(valid.len(), 164);

    for end in [0, 1, 2, 33, 66, 98, 163] {
        assert_eq!(exchange(&valid[..end]), [1, 1]);
    }
    let mut unknown_version = valid.clone();
    unknown_version[0] = 2;
    let mut unknown_operation = valid.clone();
    unknown_operation[1] = 0;
    let mut trailing = valid.clone();
    trailing.push(0);
    let concatenated = [valid.as_slice(), &valid].concat();
    for invalid in [unknown_version, unknown_operation, trailing, concatenated] {
        assert_eq!(exchange(&invalid), [1, 1]);
    }
}

#[test]
fn process_refuses_invalid_contexts_and_pre_signatures_in_both_modes() {
    let v1 = v1_fixture();
    let legacy = musig2_fixture();
    let other = bytes::<32>(&v1["positive"][1]["public_key"]);
    for (operation, row, field) in [
        (1, &v1["positive"][0], "wire"),
        (2, &legacy["vectors"][0], "legacy_wire"),
    ] {
        let original = envelope(operation, row, &bytes(&row[field]));
        assert_ne!(&original[2..34], &other);
        let mut wrong_key = original.clone();
        wrong_key[2..34].copy_from_slice(&other);
        let mut wrong_message = original.clone();
        wrong_message[67] ^= 1;
        let mut wrong_point_parity = original.clone();
        wrong_point_parity[34] ^= 1;
        let mut invalid_point = original.clone();
        invalid_point[34] = 4;
        let mut invalid_wire = original.clone();
        invalid_wire[99] = 4;
        let mut zero_scalar = original.clone();
        zero_scalar[132..].fill(0);
        let mut wrong_encoding = original;
        wrong_encoding[1] = 3 - operation;
        for invalid in [
            wrong_key,
            wrong_message,
            wrong_point_parity,
            invalid_point,
            invalid_wire,
            zero_scalar,
            wrong_encoding,
        ] {
            assert_eq!(exchange(&invalid), [1, 1]);
        }
    }
}

#[cfg(unix)]
#[test]
fn process_reports_input_transport_failure_by_exit_status() {
    let directory = std::fs::File::open(std::env::temp_dir()).unwrap();
    let output = Command::new(WORKER)
        .stdin(Stdio::from(directory))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}
