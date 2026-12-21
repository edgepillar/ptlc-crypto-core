#![cfg(feature = "nom-unlock")]

use ptlc_crypto_core::nom_unlock::{FixedUnlock, UnlockError};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture() -> Value {
    let raw = include_bytes!("nom_unlock_v1.json");
    let digest = "b3b79711be9821a966919547b882d1aa2a176b84e6a5293a10fcac3f22e0212c";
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

fn chain(row: &Value) -> u64 {
    row["chain_id"].as_str().unwrap().parse().unwrap()
}

#[test]
fn fixed_unlock_matches_all_pinned_bip340_messages() {
    let suite = fixture();
    let rows = suite["message_cases"].as_array().unwrap();
    assert_eq!(rows.len(), 16);
    for row in rows {
        assert_eq!(row["payable"], true);
        let context = FixedUnlock::new(
            chain(row),
            bytes(&row["entry_id"]),
            bytes(&row["recipient"]),
        )
        .unwrap();
        assert_eq!(
            context.message(),
            &bytes::<32>(&row["message"]),
            "{}",
            row["id"]
        );
        assert_ne!(context.message(), &bytes::<32>(&row["legacy_message"]));
    }
    for first in [0x01, 0x02, 0xff] {
        let mut destination = [0; 20];
        destination[0] = first;
        assert!(matches!(
            FixedUnlock::new(1, [0x77; 32], destination),
            Err(UnlockError::Destination)
        ));
    }
    assert!(matches!(
        FixedUnlock::new(1, [0x77; 32], [0; 20]),
        Err(UnlockError::Destination)
    ));
}

#[cfg(feature = "musig2")]
mod witnesses {
    use super::{FixedUnlock, UnlockError, bytes, chain, fixture, hex};
    use ptlc_crypto_core::{
        AdaptorPoint, CompletionSecret, Error, PreSignature, VerificationKey,
        musig2_compat::import_legacy,
        nom_unlock::{PTLC_CONTRACT, UnlockCall},
    };
    use serde_json::Value;

    struct Leg {
        context: FixedUnlock,
        chain: u64,
        entry_id: [u8; 32],
        recipient: [u8; 20],
        key: VerificationKey,
        adaptor: AdaptorPoint,
        pre: PreSignature,
        signature: [u8; 64],
        direct: Vec<u8>,
        proxy: Vec<u8>,
    }

    impl Leg {
        fn load(row: &Value) -> Self {
            let chain = chain(row);
            let entry_id = bytes(&row["entry_id"]);
            let recipient = bytes(&row["recipient"]);
            let context = FixedUnlock::new(chain, entry_id, recipient).unwrap();
            let key = VerificationKey::from_bytes(bytes(&row["key"])).unwrap();
            let adaptor = AdaptorPoint::from_bytes(bytes(&row["adaptor_point"])).unwrap();
            let pre = import_legacy(
                &hex(&row["legacy_pre_signature"]),
                &key,
                &adaptor,
                context.message(),
            )
            .unwrap();
            assert_eq!(context.message(), &bytes::<32>(&row["message"]));
            Self {
                context,
                chain,
                entry_id,
                recipient,
                key,
                adaptor,
                pre,
                signature: bytes(&row["completed_signature"]),
                direct: hex(&row["unlock_call"]),
                proxy: hex(&row["proxy_unlock_call"]),
            }
        }

        fn call<'a>(&self, sender: [u8; 20], data: &'a [u8]) -> UnlockCall<'a> {
            UnlockCall {
                chain_id: self.chain,
                contract: PTLC_CONTRACT,
                sender,
                data,
            }
        }

        fn extract(&self, call: &UnlockCall<'_>) -> Result<CompletionSecret, UnlockError> {
            self.context
                .extract_from_call(&self.key, &self.adaptor, &self.pre, call)
        }
    }

    fn legs() -> [Leg; 2] {
        let suite = fixture();
        let rows = suite["completed_legs"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        std::array::from_fn(|index| Leg::load(&rows[index]))
    }

    #[test]
    fn either_nom_leg_recovers_the_other_from_direct_and_proxy_evidence() {
        let [long, short] = legs();
        for (observed, other) in [(&long, &short), (&short, &long)] {
            let other_pre = other
                .pre
                .verify(&other.key, &other.adaptor, other.context.message())
                .unwrap();
            for call in [
                observed.call(observed.recipient, &observed.direct),
                observed.call(other.recipient, &observed.proxy),
            ] {
                let witness = observed.extract(&call).unwrap();
                assert_eq!(other_pre.complete(&witness).unwrap(), other.signature);
            }
        }
    }

    #[test]
    fn refuses_wrong_chain_contract_entry_and_recipient() {
        let [leg, other] = legs();
        let direct = leg.call(leg.recipient, &leg.direct);
        let wrong_chain = UnlockCall {
            chain_id: leg.chain ^ 1,
            ..direct
        };
        assert_eq!(leg.extract(&wrong_chain).err(), Some(UnlockError::Chain));
        let wrong_contract = UnlockCall {
            contract: [0; 20],
            ..direct
        };
        assert_eq!(
            leg.extract(&wrong_contract).err(),
            Some(UnlockError::Contract)
        );
        let wrong_sender = UnlockCall {
            sender: other.recipient,
            ..direct
        };
        assert_eq!(
            leg.extract(&wrong_sender).err(),
            Some(UnlockError::Destination)
        );

        let mut proxy = leg.proxy.clone();
        proxy[4 + 44..4 + 64].copy_from_slice(&other.recipient);
        assert_eq!(
            leg.extract(&leg.call(leg.recipient, &proxy)).err(),
            Some(UnlockError::Destination)
        );
        let mut direct_bytes = leg.direct.clone();
        direct_bytes[4] ^= 1;
        assert_eq!(
            leg.extract(&leg.call(leg.recipient, &direct_bytes)).err(),
            Some(UnlockError::Entry)
        );

        let changed_context = FixedUnlock::new(leg.chain, leg.entry_id, other.recipient).unwrap();
        let call = leg.call(other.recipient, &leg.direct);
        assert_eq!(
            changed_context
                .extract_from_call(&leg.key, &leg.adaptor, &leg.pre, &call)
                .err(),
            Some(UnlockError::Core(Error::PreSignature))
        );
    }

    fn word(value: u64) -> [u8; 32] {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word
    }

    /// go-zenon's contract reads more than the canonical packing: an
    /// address from the last 20 bytes of its word, and a witness through an
    /// offset that may point at its own word, which then reads as the
    /// length. Anyone may publish such a ProxyUnlock, and it discloses the
    /// witness all the same. These used to be refused as encodings.
    #[test]
    fn reads_proxy_unlocks_as_the_contract_does() {
        let [leg, other] = legs();
        let other_pre = other
            .pre
            .verify(&other.key, &other.adaptor, other.context.message())
            .unwrap();
        let mut padded = leg.proxy.clone();
        padded[4 + 32..4 + 44].fill(0xee);
        // Id, destination, an offset word of 64 that is also the length
        // word, the witness, and a word the contract does not read.
        let mut overlapping = leg.proxy[..4 + 64].to_vec();
        overlapping.extend(word(64));
        overlapping.extend(&leg.signature);
        overlapping.extend([0xee; 32]);
        assert_eq!(overlapping.len(), leg.proxy.len());
        for data in [&padded, &overlapping] {
            let witness = leg.extract(&leg.call(other.recipient, data)).unwrap();
            assert_eq!(other_pre.complete(&witness).unwrap(), other.signature);
        }
        // An offset or a length that reaches past the call.
        for (at, value) in [(4 + 64, 6 * 32), (4 + 64, 1 << 63), (4 + 96, 65)] {
            let mut data = leg.proxy.clone();
            data[at..at + 32].copy_from_slice(&word(value));
            assert_eq!(
                leg.extract(&leg.call(other.recipient, &data)).err(),
                Some(UnlockError::Encoding)
            );
        }
    }

    #[test]
    fn refuses_noncanonical_abi_and_invalid_or_cross_leg_witnesses() {
        let [leg, other] = legs();
        let mut extended = leg.direct.clone();
        extended.push(0);
        for data in [
            extended.as_slice(),
            &leg.direct[..leg.direct.len() - 1],
            &leg.direct[..3],
        ] {
            assert_eq!(
                leg.extract(&leg.call(leg.recipient, data)).err(),
                Some(UnlockError::Encoding)
            );
        }
        for offset in [0, 4 + 32, 4 + 63, 4 + 95] {
            let mut data = leg.direct.clone();
            data[offset] ^= 1;
            assert_eq!(
                leg.extract(&leg.call(leg.recipient, &data)).err(),
                Some(UnlockError::Encoding)
            );
        }
        // The contract needs a 64-byte witness, so an offset at its own
        // word, which then reads as the length 32, gives none.
        let mut short = leg.direct[..4 + 32].to_vec();
        short.extend(word(32));
        short.extend(&leg.signature);
        short.extend([0xee; 32]);
        assert_eq!(
            leg.extract(&leg.call(leg.recipient, &short)).err(),
            Some(UnlockError::Encoding)
        );

        let mut changed_signature = leg.direct.clone();
        *changed_signature.last_mut().unwrap() ^= 1;
        assert_eq!(
            leg.extract(&leg.call(leg.recipient, &changed_signature))
                .err(),
            Some(UnlockError::Core(Error::Signature))
        );
        changed_signature[4 + 96..].copy_from_slice(&other.signature);
        assert_eq!(
            leg.extract(&leg.call(leg.recipient, &changed_signature))
                .err(),
            Some(UnlockError::Core(Error::NonceMismatch))
        );
    }
}
