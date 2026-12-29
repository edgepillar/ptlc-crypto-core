#![cfg(feature = "nom-original")]

use ptlc_crypto_core::{
    Error,
    nom_original::{OriginalError, VerifiedOriginalSend, verify_original_send},
    nom_send::SendError,
    nom_unlock::{
        UnlockError,
        recovery::{FixedRecovery, RecoveryError, RecoveryLeg},
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "support/unlock.rs"]
mod unlock;
use unlock::{ONE, Unlock};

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
        AdaptorPoint, VerificationKey, musig2_compat::import_legacy, nom_unlock::FixedUnlock,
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

/// An original in its wire form, field by field.
struct Wire(Vec<u8>);

impl Wire {
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    fn number(&mut self, field: u64, value: u64) {
        self.varint(field << 3);
        self.varint(value);
    }

    fn bytes(&mut self, field: u64, value: &[u8]) {
        self.varint(field << 3 | 2);
        self.varint(value.len() as u64);
        self.0.extend_from_slice(value);
    }

    /// Bytes in a message of their own.
    fn wrapped(&mut self, field: u64, value: &[u8]) {
        let mut inner = Wire(Vec::new());
        inner.bytes(1, value);
        self.bytes(field, &inner.0);
    }
}

/// What an original of [`Unlock::block`] has on the wire besides the block.
struct Original<'a> {
    amount: &'a [u8],
    named_hash: Option<[u8; 32]>,
    changes_hash: Option<[u8; 32]>,
}

impl Default for Original<'_> {
    fn default() -> Self {
        Self {
            amount: &[],
            named_hash: None,
            changes_hash: Some([0x41; 32]),
        }
    }
}

impl Original<'_> {
    /// The wire of the block, which its account signed, and its hash.
    fn write(&self, unlock: &Unlock) -> (Vec<u8>, [u8; 32]) {
        let mut amount = [0; 32];
        // An amount too long for the block has no hash of its own.
        if let Some(start) = 32usize.checked_sub(self.amount.len()) {
            amount[start..].copy_from_slice(self.amount);
        }
        let block = unlock.block(amount);
        let hash = block.computed_hash();
        let mut momentum = Wire(Vec::new());
        momentum.wrapped(1, &block.momentum_hash);
        momentum.number(2, block.momentum_height);
        let mut wire = Wire(Vec::new());
        wire.number(1, block.version);
        wire.number(2, block.chain_id);
        wire.number(3, block.block_type);
        wire.wrapped(4, &self.named_hash.unwrap_or(hash));
        wire.wrapped(5, &block.previous_hash);
        wire.number(6, block.height);
        wire.bytes(7, &momentum.0);
        wire.wrapped(8, &block.sender);
        wire.wrapped(9, &block.destination);
        wire.bytes(10, self.amount);
        wire.bytes(11, &block.token);
        wire.wrapped(12, &block.from_block_hash);
        wire.bytes(14, block.data);
        wire.number(15, block.fused_plasma);
        wire.number(17, block.difficulty);
        wire.bytes(18, &block.nonce);
        if let Some(changes) = self.changes_hash {
            wire.wrapped(21, &changes);
        }
        wire.bytes(22, &unlock.account.public_key());
        wire.bytes(23, &unlock.account.sign(&hash));
        (wire.0, hash)
    }
}

/// Run `then` on the verified original.
fn verified<T>(
    original: Original<'_>,
    unlock: &Unlock,
    then: impl FnOnce(&VerifiedOriginalSend<'_>) -> T,
) -> Result<T, OriginalError> {
    let (wire, hash) = original.write(unlock);
    verify_original_send(&wire, &Sha256::digest(&wire).into(), &hash).map(|send| then(&send))
}

#[test]
fn a_verified_original_tells_the_fields_that_its_hash_covers() {
    let unlock = Unlock::new(1);
    let original = Original {
        amount: &[1],
        ..Original::default()
    };
    verified(original, &unlock, |send| {
        assert_eq!(send.account_position(), (unlock.account.address, 22));
        assert_eq!(send.previous_hash(), &[0x21; 32]);
        assert_eq!(send.acknowledgement(), ([0x23; 32], 24));
        assert_eq!(send.amount(), &ONE);
    })
    .unwrap();
}

#[test]
fn an_original_is_complete_and_names_its_own_hash() {
    let unlock = Unlock::new(1);
    let refused = |original| verified(original, &unlock, |_| ()).unwrap_err();
    assert_eq!(
        refused(Original {
            changes_hash: None,
            ..Original::default()
        }),
        OriginalError::Encoding
    );
    assert_eq!(
        refused(Original {
            amount: &[0; 33],
            ..Original::default()
        }),
        OriginalError::Encoding
    );
    assert_eq!(
        refused(Original {
            named_hash: Some([1; 32]),
            ..Original::default()
        }),
        OriginalError::Send(SendError::Hash)
    );
}

/// The completion at the end of a call.
fn completion(unlock: &Unlock) -> [u8; 64] {
    *unlock.data.last_chunk().unwrap()
}

/// The same call with a completion that does not verify.
fn with_a_wrong_completion(mut unlock: Unlock) -> Unlock {
    *unlock.data.last_mut().unwrap() ^= 1;
    unlock
}

fn leg(unlock: &Unlock) -> RecoveryLeg<'_> {
    RecoveryLeg {
        unlock: &unlock.context,
        entry_key: &unlock.key,
        pre_signature: &unlock.pre,
    }
}

/// The contract refuses an Unlock that sends an amount, and one whose
/// signature does not verify. The account can sign either all the same.
#[test]
fn an_original_that_the_contract_refuses_is_no_evidence() {
    let (short, long) = (Unlock::new(1), Unlock::new(2));
    let pair = FixedRecovery::new(leg(&short), leg(&long), &short.adaptor).unwrap();
    let alone = |unlock: &Unlock, send: &VerifiedOriginalSend<'_>| {
        let Unlock {
            context,
            key,
            adaptor,
            pre,
            ..
        } = unlock;
        let checked = context.verify_original_completion(key, adaptor, pre, send);
        let witness = context.extract_from_original(key, adaptor, pre, send);
        assert_eq!(checked.err(), witness.err());
        checked
    };
    let one = || Original {
        amount: &[1],
        ..Original::default()
    };

    verified(Original::default(), &short, |send| {
        assert_eq!(alone(&short, send), Ok(()));
        assert_eq!(pair.check_short_original(send), Ok(()));
        let recovered = pair.recover_from_short(send).unwrap();
        assert_eq!(recovered.signature, completion(&long));
    })
    .unwrap();
    verified(Original::default(), &long, |send| {
        assert_eq!(pair.check_long_original(&completion(&long), send), Ok(()));
    })
    .unwrap();

    verified(one(), &short, |send| {
        assert_eq!(alone(&short, send), Err(UnlockError::Amount));
        let refused = RecoveryError::Short(UnlockError::Amount);
        assert_eq!(pair.check_short_original(send), Err(refused));
        assert_eq!(pair.recover_from_short(send).err(), Some(refused));
    })
    .unwrap();
    verified(one(), &long, |send| {
        assert_eq!(
            pair.check_long_original(&completion(&long), send),
            Err(RecoveryError::Long(UnlockError::Amount))
        );
    })
    .unwrap();

    let wrong = UnlockError::Core(Error::Signature);
    let bad_short = with_a_wrong_completion(Unlock::new(1));
    verified(Original::default(), &bad_short, |send| {
        assert_eq!(alone(&bad_short, send), Err(wrong));
        let refused = RecoveryError::Short(wrong);
        assert_eq!(pair.check_short_original(send), Err(refused));
        assert_eq!(pair.recover_from_short(send).err(), Some(refused));
    })
    .unwrap();
    // The caller may have kept the same wrong completion.
    let bad_long = with_a_wrong_completion(Unlock::new(2));
    let refused = Err(RecoveryError::Long(wrong));
    assert_eq!(pair.check_long_completion(&completion(&bad_long)), refused);
    verified(Original::default(), &bad_long, |send| {
        assert_eq!(
            pair.check_long_original(&completion(&bad_long), send),
            refused
        );
    })
    .unwrap();
}
