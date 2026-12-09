#![cfg(feature = "nom-original")]

use ptlc_crypto_core::{
    nom_original::{OriginalError, verify_original_send},
    nom_send::SendError,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture() -> Value {
    let raw = include_bytes!("nom_original_v1.json");
    let digest = "edcc3975e31a9bf51950de5ba969e41e5c1bb8dab34e2b7a6e4079640024c813";
    assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
    serde_json::from_slice(raw).unwrap()
}

fn hex(field: &Value) -> Vec<u8> {
    let text = field.as_str().unwrap();
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn fixed<const N: usize>(field: &Value) -> [u8; N] {
    hex(field).try_into().unwrap()
}

fn original<'a>(cases: &'a [Value], leg: &Value) -> &'a Value {
    cases
        .iter()
        .find(|row| &row["leg"] == leg && row["kind"] == "original")
        .unwrap()
}

#[test]
fn verifies_each_selected_original_and_keeps_its_exact_bytes() {
    let suite = fixture();
    let cases = suite["cases"].as_array().unwrap();
    let valid: Vec<_> = cases
        .iter()
        .filter(|row| row["expected"] == "valid")
        .collect();
    assert_eq!(valid.len(), 12);
    for row in valid {
        let wire = hex(&row["wire_hex"]);
        let digest = fixed(&row["wire_sha256"]);
        let hash = fixed(&row["block_hash"]);
        let send = verify_original_send(&wire, &digest, &hash).unwrap();
        assert_eq!(send.original(), wire.as_slice(), "{}", row["id"]);
        assert_eq!(send.original().as_ptr(), wire.as_ptr());
        assert_eq!(send.original_digest(), &digest);
        assert_eq!(send.block_hash(), &hash);
    }
}

#[test]
fn refuses_alias_substitution_and_a_different_selected_block() {
    let suite = fixture();
    let cases = suite["cases"].as_array().unwrap();
    let aliases: Vec<_> = cases
        .iter()
        .filter(|row| row["expected"] == "valid" && row["kind"] != "original")
        .collect();
    assert_eq!(aliases.len(), 10);
    for row in aliases {
        let base = original(cases, &row["leg"]);
        let wire = hex(&row["wire_hex"]);
        assert_eq!(row["block_hash"], base["block_hash"]);
        assert_ne!(row["wire_sha256"], base["wire_sha256"]);
        assert_eq!(
            verify_original_send(
                &wire,
                &fixed(&base["wire_sha256"]),
                &fixed(&base["block_hash"])
            )
            .err(),
            Some(OriginalError::OriginalDigest)
        );
    }
    let base = original(cases, &Value::from("long"));
    let other = original(cases, &Value::from("short"));
    assert_ne!(base["block_hash"], other["block_hash"]);
    assert_eq!(
        verify_original_send(
            &hex(&base["wire_hex"]),
            &fixed(&base["wire_sha256"]),
            &fixed(&other["block_hash"])
        )
        .err(),
        Some(OriginalError::Send(SendError::Hash))
    );
}

#[test]
fn refuses_invalid_selected_originals_and_bounds_the_wire() {
    let suite = fixture();
    let cases = suite["cases"].as_array().unwrap();
    let invalid: Vec<_> = cases
        .iter()
        .filter(|row| row["expected"] != "valid")
        .collect();
    assert_eq!(invalid.len(), 12);
    for row in invalid {
        let expected = match row["expected"].as_str().unwrap() {
            "encoding" => OriginalError::Encoding,
            "hash" => OriginalError::Send(SendError::Hash),
            "signature" => OriginalError::Send(SendError::Signature),
            _ => panic!("unexpected frozen test case"),
        };
        assert_eq!(
            verify_original_send(
                &hex(&row["wire_hex"]),
                &fixed(&row["wire_sha256"]),
                &fixed(&row["block_hash"])
            )
            .err(),
            Some(expected),
            "{}",
            row["id"]
        );
    }
    assert_eq!(
        verify_original_send(&[], &[0; 32], &[0; 32]).err(),
        Some(OriginalError::Size)
    );
    assert_eq!(
        verify_original_send(&[0; 8193], &[0; 32], &[0; 32]).err(),
        Some(OriginalError::Size)
    );
    let base = original(cases, &Value::from("long"));
    let mut with_descendant = hex(&base["wire_hex"]);
    with_descendant.extend_from_slice(&[0x6a, 0]);
    let digest = Sha256::digest(&with_descendant).into();
    assert_eq!(
        verify_original_send(&with_descendant, &digest, &fixed(&base["block_hash"])).err(),
        Some(OriginalError::Send(SendError::Profile))
    );
}

#[cfg(feature = "musig2")]
#[test]
fn selected_original_recovers_the_matching_fixed_recipient_witness() {
    use ptlc_crypto_core::{
        AdaptorPoint, VerificationKey,
        musig2_compat::import_legacy,
        nom_unlock::{
            FixedUnlock, UnlockError,
            recovery::{FixedRecovery, RecoveryError, RecoveryLeg},
        },
    };

    let suite = fixture();
    let cases = suite["cases"].as_array().unwrap();
    let signed_raw = include_bytes!("nom_send_v1.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(signed_raw)),
        "0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496"
    );
    let signed: Value = serde_json::from_slice(signed_raw).unwrap();
    let contexts = signed["vectors"].as_array().unwrap();
    assert_eq!(contexts.len(), 2);
    for index in 0..2 {
        let leg = &contexts[index];
        let other = &contexts[1 - index];
        let selected = original(cases, &leg["leg"]);
        let other_selected = original(cases, &other["leg"]);
        assert_eq!(selected["wire_sha256"], leg["fixture_original_sha256"]);
        assert_eq!(
            other_selected["wire_sha256"],
            other["fixture_original_sha256"]
        );
        let call = hex(&selected["wire_hex"]);
        let other_call = hex(&other_selected["wire_hex"]);
        let verified = verify_original_send(
            &call,
            &fixed(&selected["wire_sha256"]),
            &fixed(&leg["hash"]),
        )
        .unwrap();
        let other_verified = verify_original_send(
            &other_call,
            &fixed(&other_selected["wire_sha256"]),
            &fixed(&other["hash"]),
        )
        .unwrap();
        assert_eq!(
            verified.previous_hash(),
            &fixed::<32>(&leg["block"]["previous_hash_hex"])
        );
        assert_eq!(
            other_verified.previous_hash(),
            &fixed::<32>(&other["block"]["previous_hash_hex"])
        );
        let context = |row: &Value| {
            FixedUnlock::new(
                row["block"]["chain_id"].as_str().unwrap().parse().unwrap(),
                fixed(&row["entry_id"]),
                fixed(&row["block"]["address_hex"]),
            )
            .unwrap()
        };
        let local = context(leg);
        let remote = context(other);
        let adaptor = AdaptorPoint::from_bytes(fixed(&leg["adaptor_point"])).unwrap();
        let key = VerificationKey::from_bytes(fixed(&leg["entry_key"])).unwrap();
        let other_key = VerificationKey::from_bytes(fixed(&other["entry_key"])).unwrap();
        let pre = import_legacy(
            &hex(&leg["legacy_pre_signature"]),
            &key,
            &adaptor,
            local.message(),
        )
        .unwrap();
        let other_pre = import_legacy(
            &hex(&other["legacy_pre_signature"]),
            &other_key,
            &adaptor,
            remote.message(),
        )
        .unwrap();
        local
            .verify_original_completion(&key, &adaptor, &pre, &verified)
            .unwrap();
        assert_eq!(
            local.verify_original_completion(&key, &adaptor, &pre, &other_verified),
            Err(UnlockError::Entry)
        );
        assert!(matches!(
            local.verify_original_completion(&key, &adaptor, &other_pre, &verified),
            Err(UnlockError::Core(_))
        ));
        let witness = local
            .extract_from_original(&key, &adaptor, &pre, &verified)
            .unwrap();
        let remote_pre = other_pre
            .verify(&other_key, &adaptor, remote.message())
            .unwrap();
        assert_eq!(
            remote_pre.complete(&witness).unwrap(),
            fixed::<64>(&other["completed_signature"])
        );
        assert_eq!(
            local
                .extract_from_original(&key, &adaptor, &pre, &other_verified)
                .err(),
            Some(UnlockError::Entry)
        );

        let short = || RecoveryLeg {
            unlock: &local,
            entry_key: &key,
            pre_signature: &pre,
        };
        let long = || RecoveryLeg {
            unlock: &remote,
            entry_key: &other_key,
            pre_signature: &other_pre,
        };
        let pair = FixedRecovery::new(short(), long(), &adaptor).unwrap();
        let completion = pair.recover_from_short(&verified).unwrap();
        assert_eq!(
            completion.signature,
            fixed::<64>(&other["completed_signature"])
        );
        assert_eq!(&completion.short_block_hash, verified.block_hash());
        assert_eq!(
            &completion.short_original_digest,
            verified.original_digest()
        );
        assert_eq!(
            pair.recover_from_short(&other_verified).err(),
            Some(RecoveryError::Short(UnlockError::Entry))
        );

        let reopened_pair = FixedRecovery::new(short(), long(), &adaptor).unwrap();
        reopened_pair
            .check_long_original(&completion.signature, &other_verified)
            .unwrap();
        assert_eq!(
            reopened_pair.check_long_original(&completion.signature, &verified),
            Err(RecoveryError::Long(UnlockError::Entry))
        );
        let mut mismatched = completion.signature;
        mismatched[63] ^= 1;
        assert_eq!(
            reopened_pair.check_long_original(&mismatched, &other_verified),
            Err(RecoveryError::CompletionMismatch)
        );

        assert_eq!(
            FixedRecovery::new(short(), short(), &adaptor).err(),
            Some(RecoveryError::SameEntry)
        );
        let chain = other["block"]["chain_id"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let different_chain = FixedUnlock::new(
            chain + 1,
            fixed(&other["entry_id"]),
            fixed(&other["block"]["address_hex"]),
        )
        .unwrap();
        let foreign = RecoveryLeg {
            unlock: &different_chain,
            ..long()
        };
        assert_eq!(
            FixedRecovery::new(short(), foreign, &adaptor).err(),
            Some(RecoveryError::DifferentChains)
        );
        let substituted = RecoveryLeg {
            pre_signature: &pre,
            ..long()
        };
        assert!(matches!(
            FixedRecovery::new(short(), substituted, &adaptor).err(),
            Some(RecoveryError::Long(UnlockError::Core(_)))
        ));
        let mut opposite_adaptor = fixed::<33>(&leg["adaptor_point"]);
        opposite_adaptor[0] ^= 1;
        let opposite_adaptor = AdaptorPoint::from_bytes(opposite_adaptor).unwrap();
        assert!(matches!(
            FixedRecovery::new(short(), long(), &opposite_adaptor).err(),
            Some(RecoveryError::Short(UnlockError::Core(_)))
        ));
    }
}
