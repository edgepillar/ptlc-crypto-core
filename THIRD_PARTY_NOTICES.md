# Third-party notices

The crate calls the pinned [`schnorr_fun`](https://github.com/LLFourn/secp256kfun/tree/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce)
adaptor signature API. Consult the dependency's 0BSD license and the notices
for code embedded in its `secp256kfun` backend. The `sha2`, `zeroize`, and
test-only `serde_json` packages retain their upstream licenses.

The public Taproot commitment code implements the BIP341 specification
using the same pinned secp256k1 dependency. The conformance test independently
reconstructs the fourth-indexed BIP341 wallet vector's two-leaf output and
control blocks from its public parameters. The BIP text carries BSD-3-Clause.
[Pinned BIP341 wallet vectors](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0341/wallet-test-vectors.json).

The optional MuSig2 bridge uses the `k256` backend of the pinned
[`musig2` 0.4.1](https://github.com/conduition/musig2/tree/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30).
The package carries the upstream [Unlicense](https://github.com/conduition/musig2/blob/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30/LICENSE).

The optional NoM profile uses RustCrypto [`sha3` 0.10.8](https://docs.rs/sha3/0.10.8/sha3/)
with [`keccak`](https://docs.rs/keccak/0.1.6/keccak/) in its dependency graph.
Both packages retain their MIT or Apache 2.0 license terms.

The optional account signature verifier uses [`ed25519-dalek` 2.2.0](https://docs.rs/ed25519-dalek/2.2.0/ed25519_dalek/)
and its [`curve25519-dalek` dependency](https://docs.rs/curve25519-dalek/4.1.3/curve25519_dalek/).
Both retain their upstream BSD 3-Clause licenses.

Exact account-block decoding uses [`prost` 0.14.1](https://crates.io/crates/prost/0.14.1)
and `prost-derive` under Apache 2.0 terms. The NoM protobuf field layout is
attributed to the pinned go-zenon source in the README.

The browser package uses [`wasm-bindgen` 0.2.130](https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130)
and [`js-sys` 0.3.107](https://crates.io/crates/js-sys/0.3.107) for the WASM
and typed array boundary. It selects the [JavaScript backend in `getrandom` 0.2.17](https://docs.rs/getrandom/0.2.17/getrandom/#webassembly-support).
These packages retain their upstream MIT or Apache 2.0 license terms.
