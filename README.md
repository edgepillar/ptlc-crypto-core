# PTLC Crypto Core

This Phase 1 prototype implements the single-signer adaptor signature codec,
verification, completion, and extraction defined by the Zenon PTLC v1 draft.
Its public API accepts an x-only verification key, a 33-byte compressed adaptor
point, and a 32-byte BIP340 message digest. A verified pre-signature retains
that context for completion and extraction.

The library uses the pinned `schnorr_fun` implementation and forbids unsafe
code in its own source. `CompletionSecret::from_mut_bytes` clears its caller
buffer and keeps its owned bytes in a `Zeroizing` wrapper. The dependency's
scalar type is copyable and the prototype has no guarantee for its internal
temporary copies. Application and core use remain **NO-GO** pending independent
review.

## Offline tests

```sh
cargo test --offline
```

The `tests/v1.json` fixture is a byte-for-byte copy from `zenon-ptlc-spec`
revision `91c2522b7ba60b1720936ececb2a7b1d1e217a83`. Its SHA-256 is
`0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571`.
The tests use public synthetic inputs. The Cargo Git dependency and registry
packages must be available locally for the offline run.

The [native verification record](evidence/native.json) covers three tests,
six positive rows, and twelve refusal rows at the typed core entry points.
It records the original source hashes, the resolved dependency lock, and the
test output digest. The managed build staged the exact pinned dependency
tree and resolved it through a local path in its scratch manifest.

## Target builds

The core library also builds offline for `wasm32-unknown-unknown` with the
matching Rust target standard library. The [Wasm verification record](evidence/wasm.json)
identifies the compiled library archive and its WebAssembly object members.
A browser export package still needs its own verification.

The [C header](ffi/include/ptlc_crypto_core.h) exposes public pre-signature
verification through a fixed-size request passed by value. The export is in
a separate crate. Its symbol declaration uses Rust's `unsafe(no_mangle)`
attribute and the wrapper contains no unsafe blocks or pointer dereferences.
The [C ABI smoke record](evidence/c-abi.json) covers a valid pre-signature,
a wrong message, and an invalid encoding on macOS ARM64. The smoke run linked
the wrapper to the core library from the verified native build.

MuSig2 compatibility and a browser export package remain pending.

## License

Licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).
See [third-party notices](THIRD_PARTY_NOTICES.md) for dependency attribution.
