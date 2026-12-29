use ed25519_dalek::Signer;
use ptlc_crypto_core::{
    AdaptorPoint, CompletionSecret, PreSignature, VerificationKey,
    nom_send::AccountBlock,
    nom_unlock::{FixedUnlock, PTLC_CONTRACT},
    signing::SigningKey,
};
use sha3::{Digest, Sha3_256};

/// An amount of one unit.
pub const ONE: [u8; 32] = {
    let mut amount = [0; 32];
    amount[31] = 1;
    amount
};

/// The key and address of a synthetic account.
pub struct Account {
    key: ed25519_dalek::SigningKey,
    pub address: [u8; 20],
}

impl Account {
    pub fn new(seed: u8) -> Self {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut address = [0; 20];
        let hash = Sha3_256::digest(key.verifying_key().as_bytes());
        address[1..].copy_from_slice(&hash[..19]);
        Self { key, address }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        self.key.sign(hash).to_bytes()
    }
}

/// An entry that an account may unlock, and the call that does it.
pub struct Unlock {
    pub account: Account,
    pub context: FixedUnlock,
    pub key: VerificationKey,
    pub adaptor: AdaptorPoint,
    pub pre: PreSignature,
    pub data: Vec<u8>,
}

impl Unlock {
    /// Entries of different numbers have the same adaptor point.
    pub fn new(number: u8) -> Self {
        let account = Account::new(number);
        let entry = [number; 32];
        let context = FixedUnlock::new(69, entry, account.address).unwrap();
        // The witness is 3, so the adaptor point is 3G.
        let mut witness = [0; 32];
        witness[31] = 3;
        let mut point = [0; 33];
        point[0] = 2;
        let x = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
        for (i, byte) in point[1..].iter_mut().enumerate() {
            *byte = u8::from_str_radix(&x[2 * i..2 * i + 2], 16).unwrap();
        }
        let adaptor = AdaptorPoint::from_bytes(point).unwrap();
        let signer = SigningKey::from_mut_bytes(&mut [number; 32]).unwrap();
        let (pre, key) = signer
            .pre_sign_with_key(&adaptor, context.message(), &[0; 32])
            .unwrap();
        let completion = pre
            .verify(&key, &adaptor, context.message())
            .unwrap()
            .complete(&CompletionSecret::from_mut_bytes(&mut witness).unwrap())
            .unwrap();
        let word = |value: u8| {
            let mut word = [0; 32];
            word[31] = value;
            word
        };
        let data = [
            &[0xd3, 0x37, 0x91, 0xd3],
            &entry[..],
            &word(64),
            &word(64),
            &completion,
        ]
        .concat();
        Self {
            account,
            context,
            key,
            adaptor,
            pre,
            data,
        }
    }

    /// The send of the call, with all fields but the ones of a receive set.
    pub fn block(&self, amount: [u8; 32]) -> AccountBlock<'_> {
        AccountBlock {
            version: 1,
            chain_id: 69,
            block_type: 2,
            previous_hash: [0x21; 32],
            height: 22,
            momentum_hash: [0x23; 32],
            momentum_height: 24,
            sender: self.account.address,
            destination: PTLC_CONTRACT,
            amount,
            token: [0x25; 10],
            from_block_hash: [0; 32],
            descendant_hashes: &[],
            data: &self.data,
            fused_plasma: 26,
            difficulty: 27,
            nonce: [0x28; 8],
        }
    }
}
