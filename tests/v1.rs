use ptlc_crypto_core::{AdaptorPoint, CompletionSecret, Error, PreSignature, VerificationKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &[u8] = include_bytes!("v1.json");

fn vectors() -> Value {
    let expected = "0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571";
    assert_eq!(format!("{:x}", Sha256::digest(VECTORS)), expected);
    let vectors: Value = serde_json::from_slice(VECTORS).unwrap();
    assert_eq!(vectors["schema"], "zenon-ptlc-adaptor-v1");
    assert_eq!(vectors["public_synthetic"], true);
    vectors
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.is_ascii() && text.len() % 2 == 0);
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
        .collect()
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn parameters(row: &Value) -> (PreSignature, VerificationKey, AdaptorPoint, [u8; 32]) {
    (
        PreSignature::from_bytes(&hex(&row["wire"])).unwrap(),
        VerificationKey::from_bytes(bytes(&row["public_key"])).unwrap(),
        AdaptorPoint::from_bytes(bytes(&row["adaptor_point"])).unwrap(),
        bytes(&row["message"]),
    )
}

#[test]
fn shared_wire_completion_and_extraction() {
    let suite = vectors();
    let rows = suite["positive"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    for row in rows {
        let (pre, key, point, message) = parameters(row);
        assert_eq!(pre.to_bytes(), bytes::<65>(&row["wire"]));
        let fields = &row["schnorr_fun"];
        let reconstructed = PreSignature::from_parts(
            bytes(&fields["r_x_hex"]),
            bytes(&fields["s_hat_hex"]),
            fields["needs_negation"].as_bool().unwrap(),
        )
        .unwrap();
        assert_eq!(reconstructed.to_bytes(), pre.to_bytes());
        let verified = pre.verify(&key, &point, &message).unwrap();
        let mut input = bytes::<32>(&row["adaptor_scalar"]);
        let witness = CompletionSecret::from_mut_bytes(&mut input).unwrap();
        assert_eq!(input, [0; 32]);
        let signature = verified.complete(&witness).unwrap();
        assert_eq!(signature, bytes::<64>(&row["completed_signature"]));
        assert_eq!(
            verified.extract(&signature).unwrap(),
            bytes::<32>(&row["adaptor_scalar"])
        );
    }
}

#[test]
fn shared_refusal_cases_at_core_entry_points() {
    let suite = vectors();
    let positives = suite["positive"].as_array().unwrap();
    let mut checked = 0;
    for row in suite["negative"].as_array().unwrap() {
        let kind = row["check"].as_str().unwrap();
        let actual = match kind {
            "wire" => PreSignature::from_bytes(&hex(&row["value"])).err(),
            "adaptor" => <[u8; 33]>::try_from(hex(&row["value"]))
                .map_err(|_| Error::Length)
                .and_then(AdaptorPoint::from_bytes)
                .err(),
            "witness" => {
                let mut input = bytes(&row["value"]);
                CompletionSecret::from_mut_bytes(&mut input).err()
            }
            "completion" => {
                let base = positives.iter().find(|v| v["id"] == row["base"]).unwrap();
                let (pre, key, point, message) = parameters(base);
                pre.verify(&key, &point, &message)
                    .unwrap()
                    .extract(&hex(&row["value"]))
                    .err()
            }
            _ => continue,
        };
        let expected = match row["error"].as_str().unwrap() {
            "length" => Error::Length,
            "prefix" | "point" => Error::Point,
            "scalar" => Error::Scalar,
            "nonce_mismatch" => Error::NonceMismatch,
            other => panic!("unexpected refusal category {other}"),
        };
        assert_eq!(actual, Some(expected), "{}", row["id"]);
        checked += 1;
    }
    assert_eq!(checked, 12);
}

#[test]
fn strict_context_and_witness_checks() {
    let suite = vectors();
    let row = &suite["positive"][0];
    let (pre, key, point, message) = parameters(row);
    let mut wrong_message = message;
    wrong_message[0] ^= 1;
    assert!(matches!(
        pre.verify(&key, &point, &wrong_message),
        Err(Error::PreSignature)
    ));

    let verified = pre.verify(&key, &point, &message).unwrap();
    let mut input = bytes::<32>(&row["adaptor_scalar"]);
    input[31] ^= 1;
    let wrong_witness = CompletionSecret::from_mut_bytes(&mut input).unwrap();
    assert_eq!(verified.complete(&wrong_witness), Err(Error::Witness));

    let mut bad_signature = bytes::<64>(&row["completed_signature"]);
    bad_signature[63] ^= 1;
    assert_eq!(verified.extract(&bad_signature), Err(Error::Signature));

    let mut invalid_scalar = [0xff; 32];
    assert!(matches!(
        CompletionSecret::from_mut_bytes(&mut invalid_scalar),
        Err(Error::Scalar)
    ));
    assert_eq!(invalid_scalar, [0; 32]);
}

#[cfg(feature = "musig2")]
mod legacy {
    use super::{bytes, parameters, vectors};
    use ptlc_crypto_core::musig2_compat::{
        AggregateContext, AggregateError, KeyTweak, PublicContribution, export_legacy,
        import_legacy, verify_and_aggregate,
    };
    use ptlc_crypto_core::{AdaptorPoint, CompletionSecret, Error, VerificationKey};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    fn aggregate_records() -> Value {
        let raw = include_bytes!("musig2_public_v1.json");
        let digest = "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3";
        assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
        let value: Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(value["vectors"].as_array().unwrap().len(), 2);
        value
    }

    #[test]
    fn shared_v1_vectors_round_trip_through_musig2() {
        let suite = vectors();
        let rows = suite["positive"].as_array().unwrap();
        for row in rows {
            let (canonical, key, point, message) = parameters(row);
            let verified = canonical.verify(&key, &point, &message).unwrap();
            let legacy = export_legacy(&verified).unwrap();
            let wire = canonical.to_bytes();
            assert_ne!(legacy[..33], wire[..33]);
            assert_eq!(legacy[33..], wire[33..]);
            let restored = import_legacy(&legacy, &key, &point, &message).unwrap();
            assert_eq!(restored.to_bytes(), wire);
        }
    }

    #[test]
    fn frozen_aggregate_records_match_their_completions() {
        let suite = aggregate_records();
        let records = suite["vectors"].as_array().unwrap();
        for row in records {
            let key = VerificationKey::from_bytes(bytes(&row["public_key"])).unwrap();
            let point = AdaptorPoint::from_bytes(bytes(&row["adaptor_point"])).unwrap();
            let message = bytes(&row["message"]);
            let legacy = bytes::<65>(&row["legacy_wire"]);
            let signature = bytes::<64>(&row["completed_signature"]);
            let canonical = import_legacy(&legacy, &key, &point, &message).unwrap();
            let verified = canonical.verify(&key, &point, &message).unwrap();
            assert_eq!(export_legacy(&verified).unwrap(), legacy);
            let mut witness = verified.extract(&signature).unwrap();
            let secret = CompletionSecret::from_mut_bytes(&mut witness).unwrap();
            assert_eq!(verified.complete(&secret).unwrap(), signature);

            let mut other_message = message;
            other_message[0] ^= 1;
            assert!(matches!(
                import_legacy(&legacy, &key, &point, &other_message),
                Err(Error::PreSignature)
            ));
            let mut invalid = legacy;
            invalid[33..].fill(0);
            assert!(matches!(
                import_legacy(&invalid, &key, &point, &message),
                Err(Error::Scalar)
            ));
        }
    }

    #[test]
    fn frozen_ordered_contributions_aggregate_with_context_checks() {
        let raw = include_bytes!("musig2_contributions_v1.json");
        let digest = "057d2faadd40fbec9afcf6f31430d6acbf373b9cb7cb5605df6134982547d611";
        assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
        let suite: Value = serde_json::from_slice(raw).unwrap();
        let aggregate = aggregate_records();
        let sessions = suite["vectors"].as_array().unwrap();
        assert_eq!(sessions.len(), 2);

        for (session, fixture) in sessions.iter().zip(aggregate["vectors"].as_array().unwrap()) {
            assert_eq!(session["name"], fixture["name"]);
            let key = VerificationKey::from_bytes(bytes(&fixture["public_key"])).unwrap();
            let point = AdaptorPoint::from_bytes(bytes(&fixture["adaptor_point"])).unwrap();
            let message = bytes(&fixture["message"]);
            let tweak = if session["taproot_merkle_root"].is_null() {
                KeyTweak::Untweaked
            } else {
                KeyTweak::TaprootScriptRoot(bytes(&session["taproot_merkle_root"]))
            };
            let context = AggregateContext {
                expected_key: &key,
                adaptor_point: &point,
                message: &message,
                tweak,
            };
            let mut roster: [[u8; 33]; 2] =
                std::array::from_fn(|index| bytes(&session["ordered_keys"][index]));
            let mut contributions: [PublicContribution; 2] =
                std::array::from_fn(|index| PublicContribution {
                    nonce: bytes(&session["public_nonces"][index]),
                    partial_signature: bytes(&session["partial_signatures"][index]),
                });
            let pre = verify_and_aggregate(&roster, &contributions, &context).unwrap();
            let verified = pre.verify(&key, &point, &message).unwrap();
            assert_eq!(export_legacy(&verified).unwrap(), bytes::<65>(&fixture["legacy_wire"]));
            let completed = bytes::<64>(&fixture["completed_signature"]);
            assert!(verified.extract(&completed).is_ok());

            assert!(matches!(
                verify_and_aggregate(&roster, &contributions[..1], &context),
                Err(AggregateError::ContributionCount)
            ));
            roster.swap(0, 1);
            assert!(matches!(
                verify_and_aggregate(&roster, &contributions, &context),
                Err(AggregateError::UnexpectedGroupKey)
            ));
            roster.swap(0, 1);
            contributions[0].partial_signature[31] ^= 1;
            assert!(matches!(
                verify_and_aggregate(&roster, &contributions, &context),
                Err(AggregateError::PartialSignature(0))
            ));
        }
    }
}
