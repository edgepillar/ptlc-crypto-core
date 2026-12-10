use ptlc_crypto_core::{Error, taproot::TwoLeafCommitment};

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
