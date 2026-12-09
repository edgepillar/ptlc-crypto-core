//! Public BIP341 commitments to two base-version tapscript leaves.

use schnorr_fun::fun::{
    G, Point, Scalar, g,
    marker::{EvenY, NonZero, Public, Zero},
};
use sha2::{Digest, Sha256};

use crate::Error;

const TAPSCRIPT_VERSION: u8 = 0xc0;

/// The output key and both control blocks for an exact two-leaf tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TwoLeafCommitment {
    internal_key: [u8; 32],
    leaf_hashes: [[u8; 32]; 2],
    merkle_root: [u8; 32],
    compressed_output: [u8; 33],
}

impl TwoLeafCommitment {
    /// Commit to both public scripts using the even-Y lift of the internal key.
    pub fn new(
        internal_key: [u8; 32],
        first_script: &[u8],
        second_script: &[u8],
    ) -> Result<Self, Error> {
        let internal: Point<EvenY, Public, NonZero> =
            Point::from_xonly_bytes(internal_key).ok_or(Error::Point)?;
        let leaf_hashes = [tapleaf_hash(first_script), tapleaf_hash(second_script)];
        let mut ordered = leaf_hashes;
        ordered.sort_unstable();
        let mut branch = tagged(b"TapBranch");
        branch.update(ordered[0]);
        branch.update(ordered[1]);
        let merkle_root: [u8; 32] = branch.finalize().into();

        let mut tweak_hash = tagged(b"TapTweak");
        tweak_hash.update(internal_key);
        tweak_hash.update(merkle_root);
        let tweak = Scalar::<Public, Zero>::from_bytes(tweak_hash.finalize().into())
            .ok_or(Error::Scalar)?;
        let output = g!(internal + tweak * G)
            .normalize()
            .non_zero()
            .ok_or(Error::Point)?;
        Ok(Self {
            internal_key,
            leaf_hashes,
            merkle_root,
            compressed_output: output.to_bytes(),
        })
    }

    pub fn leaf_hashes(&self) -> [[u8; 32]; 2] {
        self.leaf_hashes
    }

    pub fn merkle_root(&self) -> [u8; 32] {
        self.merkle_root
    }

    pub fn script_pubkey(&self) -> [u8; 34] {
        let mut script = [0; 34];
        script[..2].copy_from_slice(&[0x51, 32]); // Version 1 and the x-only output key.
        script[2..].copy_from_slice(&self.compressed_output[1..]);
        script
    }

    /// Return the one-sibling control blocks in the original script order.
    pub fn control_blocks(&self) -> [[u8; 65]; 2] {
        let mut block = [0; 65];
        block[0] = TAPSCRIPT_VERSION | (self.compressed_output[0] & 1);
        block[1..33].copy_from_slice(&self.internal_key);
        let mut blocks = [block; 2];
        blocks[0][33..].copy_from_slice(&self.leaf_hashes[1]);
        blocks[1][33..].copy_from_slice(&self.leaf_hashes[0]);
        blocks
    }
}

fn tagged(label: &[u8]) -> Sha256 {
    let tag = Sha256::digest(label);
    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(tag);
    hash
}

fn tapleaf_hash(script: &[u8]) -> [u8; 32] {
    let size = script.len() as u64;
    let mut hash = tagged(b"TapLeaf");
    hash.update([TAPSCRIPT_VERSION]);
    match size {
        0..=252 => hash.update([size as u8]),
        253..=0xffff => {
            hash.update([253]);
            hash.update((size as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            hash.update([254]);
            hash.update((size as u32).to_le_bytes());
        }
        _ => {
            hash.update([255]);
            hash.update(size.to_le_bytes());
        }
    }
    hash.update(script);
    hash.finalize().into()
}
