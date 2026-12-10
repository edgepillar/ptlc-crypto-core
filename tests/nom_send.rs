#![cfg(feature = "nom-send")]

use ptlc_crypto_core::nom_send::{SendError, UserSend, VerifiedUserSend};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture() -> Value {
    let raw = include_bytes!("nom_send_v1.json");
    let digest = "0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496";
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

fn bytes<const N: usize>(field: &Value) -> [u8; N] {
    hex(field).try_into().unwrap()
}

fn number(field: &Value) -> u64 {
    field.as_str().unwrap().parse().unwrap()
}

struct SignedFixture<'a> {
    row: &'a Value,
    data: Vec<u8>,
    hash: [u8; 32],
    key: [u8; 32],
    signature: [u8; 64],
}

impl<'a> SignedFixture<'a> {
    fn load(row: &'a Value) -> Self {
        Self {
            row,
            data: hex(&row["block"]["data_hex"]),
            hash: bytes(&row["hash"]),
            key: bytes(&row["account_key"]),
            signature: bytes(&row["account_signature"]),
        }
    }

    fn block(&self) -> UserSend<'_> {
        let b = &self.row["block"];
        assert!(b["descendant_hashes_hex"].as_array().unwrap().is_empty());
        UserSend {
            version: number(&b["version"]),
            chain_id: number(&b["chain_id"]),
            block_type: number(&b["block_type"]),
            previous_hash: bytes(&b["previous_hash_hex"]),
            height: number(&b["height"]),
            momentum_hash: bytes(&b["momentum_hash_hex"]),
            momentum_height: number(&b["momentum_height"]),
            sender: bytes(&b["address_hex"]),
            destination: bytes(&b["to_address_hex"]),
            amount: bytes(&b["amount_hex"]),
            token: bytes(&b["token_standard_hex"]),
            from_block_hash: bytes(&b["from_block_hash_hex"]),
            descendant_hashes: &[],
            data: &self.data,
            fused_plasma: number(&b["fused_plasma"]),
            difficulty: number(&b["difficulty"]),
            nonce: bytes(&b["nonce_hex"]),
        }
    }

    fn verify(&self) -> VerifiedUserSend<'_> {
        self.block()
            .verify(&self.hash, &self.hash, &self.key, &self.signature)
            .unwrap()
    }
}

#[test]
fn verifies_public_signatures_of_both_frozen_user_sends() {
    let suite = fixture();
    let rows = suite["vectors"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let send = SignedFixture::load(row);
        assert_eq!(send.verify().block_hash(), &send.hash);
    }
}

#[test]
fn rejects_changed_calldata_even_after_rehashing_and_refuses_wrong_sender() {
    let suite = fixture();
    let rows = suite["vectors"].as_array().unwrap();
    for index in 0..2 {
        let row = &rows[index];
        let send = SignedFixture::load(row);
        let data = hex(&row["altered_data"]);
        let rehashed = bytes(&row["altered_data_hash"]);
        let other_key = bytes(&rows[1 - index]["account_key"]);
        let bad_signature = bytes(&row["altered_signature"]);
        let changed = UserSend {
            data: &data,
            ..send.block()
        };
        assert_eq!(
            changed
                .verify(&send.hash, &send.hash, &send.key, &send.signature)
                .err(),
            Some(SendError::Hash)
        );
        assert_eq!(
            changed
                .verify(&send.hash, &rehashed, &send.key, &send.signature)
                .err(),
            Some(SendError::Hash)
        );
        assert_eq!(
            changed
                .verify(&rehashed, &rehashed, &send.key, &send.signature)
                .err(),
            Some(SendError::Signature)
        );
        assert_eq!(
            send.block()
                .verify(&send.hash, &send.hash, &other_key, &send.signature)
                .err(),
            Some(SendError::Sender)
        );
        assert_eq!(
            send.block()
                .verify(&send.hash, &send.hash, &send.key, &bad_signature)
                .err(),
            Some(SendError::Signature)
        );
    }
}

#[test]
fn binds_all_send_fields_and_refuses_another_block_profile() {
    let suite = fixture();
    let send = SignedFixture::load(&suite["vectors"][0]);
    let block = send.block();
    let mutations: [fn(&mut UserSend<'_>); 12] = [
        |b| b.chain_id ^= 1,
        |b| b.previous_hash[0] ^= 1,
        |b| b.height ^= 1,
        |b| b.momentum_hash[0] ^= 1,
        |b| b.momentum_height ^= 1,
        |b| b.sender[1] ^= 1,
        |b| b.destination[1] ^= 1,
        |b| b.amount[31] ^= 1,
        |b| b.token[0] ^= 1,
        |b| b.fused_plasma ^= 1,
        |b| b.difficulty ^= 1,
        |b| b.nonce[0] ^= 1,
    ];
    for mutate in mutations {
        let mut changed = block;
        mutate(&mut changed);
        assert_eq!(
            changed
                .verify(&send.hash, &send.hash, &send.key, &send.signature)
                .err(),
            Some(SendError::Hash)
        );
    }
    let oversized = [0; 4097];
    for unsupported in [
        UserSend {
            version: 2,
            ..block
        },
        UserSend {
            block_type: 4,
            ..block
        },
        UserSend {
            from_block_hash: [1; 32],
            ..block
        },
        UserSend {
            descendant_hashes: &[[1; 32]],
            ..block
        },
        UserSend {
            data: &oversized,
            ..block
        },
    ] {
        assert_eq!(
            unsupported
                .verify(&send.hash, &send.hash, &send.key, &send.signature)
                .err(),
            Some(SendError::Profile)
        );
    }
}

#[cfg(feature = "musig2")]
#[test]
fn verified_user_send_recovers_only_the_matching_unlock_witness() {
    use ptlc_crypto_core::{
        AdaptorPoint, VerificationKey,
        musig2_compat::import_legacy,
        nom_unlock::{FixedUnlock, UnlockError},
    };

    let suite = fixture();
    let rows = suite["vectors"].as_array().unwrap();
    for index in 0..2 {
        let observed = SignedFixture::load(&rows[index]);
        let other = SignedFixture::load(&rows[1 - index]);
        let block = observed.block();
        let other_block = other.block();
        let context = FixedUnlock::new(
            block.chain_id,
            bytes(&observed.row["entry_id"]),
            block.sender,
        )
        .unwrap();
        let other_context = FixedUnlock::new(
            other_block.chain_id,
            bytes(&other.row["entry_id"]),
            other_block.sender,
        )
        .unwrap();
        let key = VerificationKey::from_bytes(bytes(&observed.row["entry_key"])).unwrap();
        let other_key = VerificationKey::from_bytes(bytes(&other.row["entry_key"])).unwrap();
        let adaptor = AdaptorPoint::from_bytes(bytes(&observed.row["adaptor_point"])).unwrap();
        let pre = import_legacy(
            &hex(&observed.row["legacy_pre_signature"]),
            &key,
            &adaptor,
            context.message(),
        )
        .unwrap();
        let other_pre = import_legacy(
            &hex(&other.row["legacy_pre_signature"]),
            &other_key,
            &adaptor,
            other_context.message(),
        )
        .unwrap();
        let witness = context
            .extract_from_send(&key, &adaptor, &pre, &observed.verify())
            .unwrap();
        let other_pre = other_pre
            .verify(&other_key, &adaptor, other_context.message())
            .unwrap();
        assert_eq!(
            other_pre.complete(&witness).unwrap(),
            bytes::<64>(&other.row["completed_signature"])
        );
        assert_eq!(
            context
                .extract_from_send(&key, &adaptor, &pre, &other.verify())
                .err(),
            Some(UnlockError::Entry)
        );
    }
}
