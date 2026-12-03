# Third-party notices

The crate calls the pinned [`schnorr_fun`](https://github.com/LLFourn/secp256kfun/tree/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce)
adaptor signature API. Consult the dependency's 0BSD license and the notices
for code embedded in its `secp256kfun` backend. The `sha2`, `zeroize`, and
test-only `serde_json` packages retain their upstream licenses.

The optional MuSig2 bridge uses the `k256` backend of the pinned
[`musig2` 0.4.1](https://github.com/conduition/musig2/tree/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30).
The package carries the upstream [Unlicense](https://github.com/conduition/musig2/blob/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30/LICENSE).

The browser package uses [`wasm-bindgen` 0.2.130](https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130)
and selects the [JavaScript backend in `getrandom` 0.2.17](https://docs.rs/getrandom/0.2.17/getrandom/#webassembly-support).
Both packages retain their upstream MIT or Apache 2.0 license terms.
