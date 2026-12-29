use ptlc_crypto_core::signing::{SigningError, SigningKey};
use ptlc_crypto_core::{AdaptorPoint, CompletionSecret, Error, PreSignature, VerificationKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &[u8] = include_bytes!("v1.json");

fn vectors() -> Value {
    let expected = "076896083259783b3e3a8181455d5e0b7c47962979ecbce64c5e549213a1f563";
    assert_eq!(format!("{:x}", Sha256::digest(VECTORS)), expected);
    let vectors: Value = serde_json::from_slice(VECTORS).unwrap();
    assert_eq!(vectors["schema"], "zenon-ptlc-adaptor-v1");
    assert_eq!(vectors["public_synthetic"], true);
    vectors
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.is_ascii() && text.len().is_multiple_of(2));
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
        assert_eq!(verified.verify_completion(&signature), Ok(()));
        assert_eq!(
            verified.extract(&signature).unwrap().expose_secret(),
            &bytes::<32>(&row["adaptor_scalar"])
        );
    }
}

#[test]
fn pre_signs_the_shared_v1_vectors_with_the_named_nonce_transcript() {
    let suite = vectors();
    for row in suite["positive"].as_array().unwrap() {
        let (_, key, adaptor, message) = parameters(row);
        let mut input = bytes(&row["signing_scalar"]);
        let signer = SigningKey::from_mut_bytes(&mut input).unwrap();
        assert_eq!(input, [0; 32]);
        let signed = signer
            .pre_sign(&adaptor, &message, &bytes(&row["auxiliary"]))
            .unwrap();
        assert_eq!(
            signed.to_bytes(),
            bytes::<65>(&row["wire"]),
            "{}",
            row["id"]
        );
        assert!(signed.verify(&key, &adaptor, &message).is_ok());
        assert!(
            signed
                .verify(&signer.verification_key(), &adaptor, &message)
                .is_ok()
        );
        let (paired, public) = signer
            .pre_sign_with_key(&adaptor, &message, &bytes(&row["auxiliary"]))
            .unwrap();
        assert_eq!(paired.to_bytes(), signed.to_bytes());
        assert_eq!(public.to_bytes(), bytes::<32>(&row["public_key"]));
    }
    let mut invalid = [0xff; 32];
    assert_eq!(
        SigningKey::from_mut_bytes(&mut invalid).err(),
        Some(SigningError::SecretScalar)
    );
    assert_eq!(invalid, [0; 32]);
}

#[test]
fn shared_refusal_cases_at_core_entry_points() {
    let suite = vectors();
    let positives = suite["positive"].as_array().unwrap();
    let base = |row: &Value| parameters(positives.iter().find(|v| v["id"] == row["base"]).unwrap());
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
                let (pre, key, point, message) = base(row);
                let verified = pre.verify(&key, &point, &message).unwrap();
                let signature = hex(&row["value"]);
                let public_error = verified.verify_completion(&signature).err();
                assert_eq!(public_error, verified.extract(&signature).err());
                public_error
            }
            "message" => {
                let (pre, key, point, _) = base(row);
                <[u8; 32]>::try_from(hex(&row["value"]))
                    .map_err(|_| Error::Length)
                    .and_then(|message| pre.verify(&key, &point, &message).map(|_| ()))
                    .err()
            }
            // The recovery step takes this scalar directly. A unit test in
            // src/lib.rs checks it, because public extraction verifies the
            // BIP340 signature first.
            "extracted_witness" => continue,
            // Ed25519 keys, NoM addresses, reclaim entries and schnorr_fun
            // field records are checked by other layers.
            "ed25519_key" | "nom_user_address" | "reclaim_entry" | "fields" => continue,
            other => panic!("unexpected refusal check {other}"),
        };
        let expected = match row["error"].as_str().unwrap() {
            "length" => Error::Length,
            "prefix" | "point" => Error::Point,
            "scalar" => Error::Scalar,
            "presignature" => Error::PreSignature,
            "nonce_mismatch" => Error::NonceMismatch,
            "signature" => Error::Signature,
            other => panic!("unexpected refusal category {other}"),
        };
        assert_eq!(actual, Some(expected), "{}", row["id"]);
        checked += 1;
    }
    assert_eq!(checked, 15);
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
    assert_eq!(
        verified.verify_completion(&bad_signature),
        Err(Error::Signature)
    );
    assert_eq!(
        verified.extract(&bad_signature).err(),
        Some(Error::Signature)
    );

    let mut invalid_scalar = [0xff; 32];
    assert!(matches!(
        CompletionSecret::from_mut_bytes(&mut invalid_scalar),
        Err(Error::Scalar)
    ));
    assert_eq!(invalid_scalar, [0; 32]);
}

#[test]
fn valid_signature_with_a_different_nonce_does_not_complete() {
    let suite = vectors();
    let rows = suite["positive"].as_array().unwrap();
    let even = rows
        .iter()
        .find(|row| row["id"] == "adaptor-parity-even")
        .unwrap();
    let odd = rows
        .iter()
        .find(|row| row["id"] == "adaptor-parity-odd")
        .unwrap();
    assert_eq!(even["public_key"], odd["public_key"]);
    assert_eq!(even["message"], odd["message"]);

    let even_sig = bytes::<64>(&even["completed_signature"]);
    let odd_sig = bytes::<64>(&odd["completed_signature"]);
    assert_ne!(even_sig[..32], odd_sig[..32]);
    for (row, expected, other) in [(even, even_sig, odd_sig), (odd, odd_sig, even_sig)] {
        let (pre, key, point, message) = parameters(row);
        let verified = pre.verify(&key, &point, &message).unwrap();
        assert_eq!(verified.verify_completion(&expected), Ok(()));
        assert_eq!(
            verified.verify_completion(&other),
            Err(Error::NonceMismatch)
        );
    }
}

#[test]
fn a_completion_has_one_length() {
    let suite = vectors();
    let row = &suite["positive"][0];
    let (pre, key, point, message) = parameters(row);
    let verified = pre.verify(&key, &point, &message).unwrap();
    let mut longer = hex(&row["completed_signature"]);
    longer.push(0);
    for wire in [&longer[..], &longer[..63], &[]] {
        assert_eq!(verified.verify_completion(wire), Err(Error::Length));
        assert_eq!(verified.extract(wire).err(), Some(Error::Length));
    }
}

/// Test vectors 5 and 14 of BIP340: a key that is not on the curve, and one
/// beyond the field.
#[test]
fn a_verification_key_is_a_point() {
    for key in [
        "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
    ] {
        let key = bytes(&Value::from(key));
        assert_eq!(VerificationKey::from_bytes(key).err(), Some(Error::Point));
    }
}

#[cfg(feature = "musig2")]
mod legacy {
    use super::{bytes, parameters, vectors};
    use ptlc_crypto_core::musig2_compat::{
        AggregateContext, AggregateError, KeyTweak, PublicContribution, export_legacy,
        import_legacy,
        round::{PreparedRound, RoundError},
        verify_and_aggregate,
    };
    use ptlc_crypto_core::{AdaptorPoint, Error, VerificationKey};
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
            let secret = verified.extract(&signature).unwrap();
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

    fn contribution_records() -> Value {
        let raw = include_bytes!("musig2_contributions_v1.json");
        let digest = "057d2faadd40fbec9afcf6f31430d6acbf373b9cb7cb5605df6134982547d611";
        assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
        serde_json::from_slice(raw).unwrap()
    }

    #[test]
    fn frozen_ordered_contributions_aggregate_with_context_checks() {
        let suite = contribution_records();
        let aggregate = aggregate_records();
        let sessions = suite["vectors"].as_array().unwrap();
        assert_eq!(sessions.len(), 2);

        for (session, fixture) in sessions
            .iter()
            .zip(aggregate["vectors"].as_array().unwrap())
        {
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
            assert_eq!(
                export_legacy(&verified).unwrap(),
                bytes::<65>(&fixture["legacy_wire"])
            );
            let completed = bytes::<64>(&fixture["completed_signature"]);
            assert!(verified.extract(&completed).is_ok());

            assert!(matches!(
                verify_and_aggregate(&roster, &contributions[..1], &context),
                Err(AggregateError::ContributionCount)
            ));
            assert!(matches!(
                verify_and_aggregate(&[], &[], &context),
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

    struct RoundFixture {
        id: [u8; 32],
        ordered_keys: [[u8; 33]; 2],
        nonces: [[u8; 66]; 2],
        commitments: [[u8; 32]; 2],
        digest: [u8; 32],
        partials: [[u8; 32]; 2],
        key: VerificationKey,
        adaptor_bytes: [u8; 33],
        adaptor: AdaptorPoint,
        message: [u8; 32],
        tweak: KeyTweak,
        legacy_wire: [u8; 65],
    }

    impl RoundFixture {
        fn load(index: usize) -> Self {
            let raw = include_bytes!("musig2_round_bindings_v1.json");
            let digest = "50458dd05a2c81d6bb44ed8bd30da9e0fccaa1728146531a520802280365e099";
            assert_eq!(format!("{:x}", Sha256::digest(raw)), digest);
            let rounds: Value = serde_json::from_slice(raw).unwrap();
            let contributions = contribution_records();
            let aggregates = aggregate_records();
            let round = &rounds["vectors"][index];
            let session = &contributions["vectors"][index];
            let aggregate = &aggregates["vectors"][index];
            assert_eq!(round["name"], session["name"]);
            assert_eq!(round["name"], aggregate["name"]);
            let adaptor_bytes = bytes(&aggregate["adaptor_point"]);
            Self {
                id: bytes(&round["round_id"]),
                ordered_keys: std::array::from_fn(|i| bytes(&session["ordered_keys"][i])),
                nonces: std::array::from_fn(|i| bytes(&session["public_nonces"][i])),
                commitments: std::array::from_fn(|i| bytes(&round["nonce_commitments"][i])),
                digest: bytes(&round["revealed_round_digest"]),
                partials: std::array::from_fn(|i| bytes(&session["partial_signatures"][i])),
                key: VerificationKey::from_bytes(bytes(&aggregate["public_key"])).unwrap(),
                adaptor_bytes,
                adaptor: AdaptorPoint::from_bytes(adaptor_bytes).unwrap(),
                message: bytes(&aggregate["message"]),
                tweak: match &session["taproot_merkle_root"] {
                    Value::Null => KeyTweak::Untweaked,
                    root => KeyTweak::TaprootScriptRoot(bytes(root)),
                },
                legacy_wire: bytes(&aggregate["legacy_wire"]),
            }
        }

        fn context(&self) -> AggregateContext<'_> {
            AggregateContext {
                expected_key: &self.key,
                adaptor_point: &self.adaptor,
                message: &self.message,
                tweak: self.tweak,
            }
        }

        fn prepare(&self) -> PreparedRound<'_> {
            PreparedRound::new(&self.id, &self.ordered_keys, self.context()).unwrap()
        }
    }

    #[test]
    fn round_openings_and_aggregates_match_independent_vectors() {
        for i in 0..2 {
            let fixture = RoundFixture::load(i);
            let prepared = fixture.prepare();
            for (index, nonce) in fixture.nonces.iter().enumerate() {
                assert_eq!(
                    prepared.nonce_commitment(index, nonce).unwrap(),
                    fixture.commitments[index]
                );
            }
            let mut commitments = fixture.commitments;
            let committed = prepared.freeze(&commitments).unwrap();
            commitments.swap(0, 1);
            let revealed = committed.reveal(&fixture.nonces).unwrap();
            assert_eq!(revealed.digest(), &fixture.digest);
            let pre = revealed.aggregate(&fixture.partials).unwrap();
            let verified = pre
                .verify(&fixture.key, &fixture.adaptor, &fixture.message)
                .unwrap();
            assert_eq!(export_legacy(&verified).unwrap(), fixture.legacy_wire);
            let mut invalid = fixture.partials;
            invalid[0][31] ^= 1;
            assert!(matches!(
                revealed.aggregate(&invalid),
                Err(RoundError::Aggregate(AggregateError::PartialSignature(0)))
            ));
            assert!(matches!(
                revealed.aggregate(&fixture.partials[..1]),
                Err(RoundError::SignerCount)
            ));
        }
    }

    #[test]
    fn round_rejects_changed_context_and_openings() {
        let f = RoundFixture::load(0);
        let mut changed_id = f.id;
        changed_id[0] ^= 1;
        let mut changed_message = f.message;
        changed_message[0] ^= 1;
        let mut changed_adaptor = f.adaptor_bytes;
        changed_adaptor[0] ^= 1;
        let changed_adaptor = AdaptorPoint::from_bytes(changed_adaptor).unwrap();
        let contexts = [
            (&changed_id, f.context()),
            (
                &f.id,
                AggregateContext {
                    message: &changed_message,
                    ..f.context()
                },
            ),
            (
                &f.id,
                AggregateContext {
                    adaptor_point: &changed_adaptor,
                    ..f.context()
                },
            ),
        ];
        for (id, context) in contexts {
            let round = PreparedRound::new(id, &f.ordered_keys, context).unwrap();
            assert!(matches!(
                round.freeze(&f.commitments).unwrap().reveal(&f.nonces),
                Err(RoundError::CommitmentMismatch(0))
            ));
        }
        let no_tweak = AggregateContext {
            tweak: KeyTweak::Untweaked,
            ..f.context()
        };
        assert!(matches!(
            PreparedRound::new(&f.id, &f.ordered_keys, no_tweak),
            Err(RoundError::Aggregate(AggregateError::UnexpectedGroupKey))
        ));
        let reversed = [f.ordered_keys[1], f.ordered_keys[0]];
        assert!(matches!(
            PreparedRound::new(&f.id, &reversed, f.context()),
            Err(RoundError::Aggregate(AggregateError::UnexpectedGroupKey))
        ));
        assert!(matches!(
            PreparedRound::new(&f.id, &[f.ordered_keys[0]; 2], f.context()),
            Err(RoundError::DuplicateSigner)
        ));
        assert!(matches!(
            PreparedRound::new(&f.id, &f.ordered_keys[..1], f.context()),
            Err(RoundError::SignerCount)
        ));
        assert!(matches!(
            f.prepare().freeze(&[f.commitments[0]; 2]),
            Err(RoundError::DuplicateCommitment)
        ));
        assert!(matches!(
            f.prepare().nonce_commitment(2, &f.nonces[0]),
            Err(RoundError::SignerIndex)
        ));
        assert!(matches!(
            f.prepare().nonce_commitment(0, &[0; 66]),
            Err(RoundError::PublicNonce(0))
        ));
        assert!(matches!(
            f.prepare().freeze(&f.commitments[..1]),
            Err(RoundError::SignerCount)
        ));
        assert!(matches!(
            f.prepare()
                .freeze(&f.commitments)
                .unwrap()
                .reveal(&f.nonces[..1]),
            Err(RoundError::SignerCount)
        ));
        let swapped = [f.nonces[1], f.nonces[0]];
        assert!(matches!(
            f.prepare().freeze(&f.commitments).unwrap().reveal(&swapped),
            Err(RoundError::CommitmentMismatch(0))
        ));
        let prepared = f.prepare();
        let reflected = [
            f.commitments[0],
            prepared.nonce_commitment(1, &f.nonces[0]).unwrap(),
        ];
        assert!(matches!(
            prepared
                .freeze(&reflected)
                .unwrap()
                .reveal(&[f.nonces[0]; 2]),
            Err(RoundError::DuplicateNonce)
        ));
    }

    /// The curve library also reads a point that starts with 5, as the one
    /// with an even y. So a key or a nonce would have two spellings, and one
    /// nonce could pass for two.
    #[test]
    fn round_refuses_another_spelling_of_a_key_or_nonce() {
        let f = RoundFixture::load(0);
        for signer in 0..2 {
            let mut keys = f.ordered_keys;
            keys[signer][0] = 5;
            assert!(matches!(
                PreparedRound::new(&f.id, &keys, f.context()),
                Err(RoundError::Aggregate(AggregateError::ParticipantKey(i))) if i == signer
            ));
            for start in [0, 33] {
                let mut nonce = f.nonces[signer];
                nonce[start] = 5;
                assert!(matches!(
                    f.prepare().nonce_commitment(signer, &nonce),
                    Err(RoundError::PublicNonce(i)) if i == signer
                ));
            }
        }
    }

    #[cfg(all(feature = "nonce-journal", unix))]
    #[test]
    fn round_journal_checks_the_local_nonce_and_records_the_round_digest() {
        use ptlc_crypto_core::nonce_journal::{NonceJournal, NonceUseError};
        use std::{env, fs, os::unix::fs::DirBuilderExt, process};

        let f = RoundFixture::load(1);
        let round = f
            .prepare()
            .freeze(&f.commitments)
            .unwrap()
            .reveal(&f.nonces)
            .unwrap();
        let dir = env::temp_dir().join(format!("ptlc-bound-round-{}", process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let journal = NonceJournal::open(&dir).unwrap();
        assert!(matches!(
            journal.consume_round_before(&round, 0, &f.nonces[1], || panic!("wrong signer")),
            Err(NonceUseError::UnexpectedLocalNonce)
        ));
        assert_eq!(dir.read_dir().unwrap().count(), 0);
        journal
            .consume_round_before(&round, 0, &f.nonces[0], || ())
            .unwrap();
        let record = dir.read_dir().unwrap().next().unwrap().unwrap();
        let record = fs::read(record.path()).unwrap();
        assert_eq!(
            record,
            [b"PTLC-NONCE-USE-v1\0".as_slice(), &f.digest].concat()
        );
        assert!(matches!(
            journal.consume_round_before(&round, 0, &f.nonces[0], || panic!("retried signer")),
            Err(NonceUseError::AlreadyUsed)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(feature = "nonce-journal", unix))]
    #[test]
    fn anchored_round_consumption_binds_the_checked_nonce_and_digest() {
        use ptlc_crypto_core::nonce_journal::{
            NonceUseError,
            anchored::{AnchorError, AnchoredNonceJournal},
        };
        use std::{env, fs, os::unix::fs::DirBuilderExt, process};

        let f = RoundFixture::load(1);
        let round = f
            .prepare()
            .freeze(&f.commitments)
            .unwrap()
            .reveal(&f.nonces)
            .unwrap();
        let dir = env::temp_dir().join(format!("ptlc-anchored-round-{}", process::id()));
        let primary = dir.join("primary");
        let anchor = dir.join("anchor");
        for path in [&primary, &anchor] {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)
                .unwrap();
        }
        let mut journal = AnchoredNonceJournal::initialize(&primary, &anchor, &f.id).unwrap();
        assert!(matches!(
            journal.consume_round_before(&round, 0, &f.nonces[1], || panic!("wrong signer")),
            Err(AnchorError::Nonce(NonceUseError::UnexpectedLocalNonce))
        ));
        journal
            .consume_round_before(&round, 0, &f.nonces[0], || {
                let local = fs::read(primary.join("nonce-chain-v1")).unwrap();
                assert_eq!(local, fs::read(anchor.join("nonce-chain-v1")).unwrap());
                assert_eq!(&local[local.len() - 64..local.len() - 32], &f.digest);
            })
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
