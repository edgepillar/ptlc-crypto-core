use ptlc_crypto_core::{Error, taproot::TwoLeafCommitment};
use sha2::{Digest, Sha256};

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn bip341_wallet_case_four_matches_the_output_and_both_control_blocks() {
    let internal = bytes("f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8");
    let first: [u8; 34] =
        bytes("2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac");
    let second: [u8; 8] = bytes("07546170726f6f74");
    let commitment = TwoLeafCommitment::new(internal, &first, &second).unwrap();
    assert_eq!(
        commitment.leaf_hashes(),
        [
            bytes("64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89"),
            bytes("2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb"),
        ]
    );
    assert_eq!(
        commitment.merkle_root(),
        bytes("ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc")
    );
    assert_eq!(
        commitment.script_pubkey(),
        bytes("512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220")
    );
    let control = [
        bytes(concat!(
            "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
            "2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb"
        )),
        bytes(concat!(
            "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
            "64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89"
        )),
    ];
    assert_eq!(commitment.control_blocks(), control);
    let reversed = TwoLeafCommitment::new(internal, &second, &first).unwrap();
    assert_eq!(reversed.script_pubkey(), commitment.script_pubkey());
    assert_eq!(reversed.control_blocks(), [control[1], control[0]]);
    assert_eq!(
        TwoLeafCommitment::new([0xff; 32], &first, &second),
        Err(Error::Point)
    );
}

/// The output key of the BIP341 case above has an odd y. This one has an even
/// y, which the first byte of each control block has to tell. The values come
/// from a Python calculation that reproduces the BIP341 case.
#[test]
fn an_output_key_with_an_even_y_shows_in_the_control_blocks() {
    let internal = bytes("f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8");
    let commitment = TwoLeafCommitment::new(internal, &[0x51], &[0x51; 3]).unwrap();
    assert_eq!(
        commitment.script_pubkey(),
        bytes("51200dfa1171c0ef8f04e611a71c8c816db96c83c4dcab38618dbe29c99893abe17f")
    );
    let control = [
        bytes(concat!(
            "c0f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
            "99d7c2926f8fbab29a9397b5956ed8fbf8de4586d9a6cffd9f4791e0a103e948"
        )),
        bytes(concat!(
            "c0f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
            "a85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675"
        )),
    ];
    assert_eq!(commitment.control_blocks(), control);
}

/// A leaf hash covers the script's length as Bitcoin writes it: in one byte
/// up to 252, and then in two or four bytes behind a marker.
#[test]
fn a_leaf_hash_covers_the_length_as_bitcoin_writes_it() {
    let internal = bytes("f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8");
    let lengths: [(usize, &[u8]); 5] = [
        (0, &[0]),
        (252, &[252]),
        (253, &[253, 253, 0]),
        (0xffff, &[253, 0xff, 0xff]),
        (0x1_0000, &[254, 0, 0, 1, 0]),
    ];
    for (length, written) in lengths {
        let script = vec![0x51; length];
        let tag = Sha256::digest(b"TapLeaf");
        let leaf = [&tag[..], &tag[..], &[0xc0], written, &script[..]].concat();
        let commitment = TwoLeafCommitment::new(internal, &script, &[0x52]).unwrap();
        assert_eq!(
            commitment.leaf_hashes()[0],
            <[u8; 32]>::from(Sha256::digest(leaf)),
            "{length}"
        );
    }
}
