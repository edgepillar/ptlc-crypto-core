# PTLC Crypto Core

This Phase 1 prototype implements the single-signer adaptor signature codec,
pre-signing, verification, completion, and extraction defined by the Zenon
PTLC v1 draft.
Its public API accepts an x-only verification key, a 33-byte compressed adaptor
point, and a 32-byte BIP340 message digest. A verified pre-signature retains
that context for completion and extraction.

The library uses the pinned `schnorr_fun` implementation and forbids unsafe
code in its own source. `CompletionSecret::from_mut_bytes` clears its caller
buffer and keeps its owned bytes in a `Zeroizing` wrapper.
`VerifiedPreSignature::extract` returns the recovered witness in the same
type, so it can complete another leg without a bare copy. `expose_secret`
borrows the bytes for an explicit export. The dependency's
scalar type is copyable and the prototype has no guarantee for its internal
temporary copies. Application and core use remain **NO-GO** pending independent
review.

The verification records linked below live in release
[`evidence-archive-v1`](https://github.com/edgepillar/ptlc-crypto-core/releases/tag/evidence-archive-v1),
outside the source tree. New results belong in CI artifacts.

`signing::SigningKey` uses the `Zenon/PTLC/v1/adaptor/nonce` transcript with
the full compressed adaptor point and a caller-supplied 32-byte BIP340
auxiliary input. It clears the caller's key buffer and wipes the owned key,
masked scalar bytes and nonce digest on drop. The signing path keeps
scalars marked secret through pre-signature generation and rejects a zero
reduced nonce, an infinite adapted point and a zero pre-signature scalar.
The byte-for-byte conformance tests use the six public synthetic v1 vectors.

The public `taproot::TwoLeafCommitment` computes the BIP341 leaf hashes,
branch commitment, output script and one-sibling control blocks for two
base-version tapscripts. It uses the pinned public secp256k1 operations.
[BIP341](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0341.mediawiki).

## Offline tests

```sh
cargo test --offline
```

The `tests/v1.json` and `tests/nonce_boundaries_v1.json` fixtures are
byte-for-byte copies from `zenon-ptlc-spec` revision
[`b877a19`](https://github.com/edgepillar/zenon-ptlc-spec/tree/b877a1956485f4196b172e3c62a065e3c7ee9d2e/vectors).
Their SHA-256 digests are
`076896083259783b3e3a8181455d5e0b7c47962979ecbce64c5e549213a1f563` and
`767e3414d76fb75509536c884631812e8066f8e00f0eb3882c8d43a5ead184d3`.
The core tests check every refusal row whose check has a core entry point,
and fail on an unknown check. The `extracted_witness` row and the nonce
boundary rows go to the private recovery and nonce reduction steps in the
unit tests. The previous fixture named revision `91c2522`, which the
specification repository no longer contains. Its bytes match revisions
`789fcce` through `a62e2cb`.
The tests use public synthetic inputs. The Cargo Git dependency and registry
packages must be available locally for the offline run. The committed
`Cargo.lock`, `wasm/Cargo.lock` and `ffi/Cargo.lock` files pin the complete
dependency graph of each crate. CI fetches them with `cargo fetch --locked`, so
a dependency change needs a reviewed lock file update.

The [native verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/native.json) covers three tests,
six positive rows, and twelve refusal rows at the typed core entry points.
It records the original source hashes, the resolved dependency lock, and the
test output digest. The managed build staged the exact pinned dependency
tree and resolved it through a local path in its scratch manifest.

## Target builds

The [v0.1 local target record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/v01-local-targets.json) pins the
tested Rust, verification worker, WASM and C ABI artifacts. It lists the
C ABI's earlier revision because the subsequent code change is confined
to the browser binding. The core review and Console integration each
have their own acceptance checks.

The core library also builds offline for `wasm32-unknown-unknown` with its
default feature set and the matching Rust target standard library. The
[Wasm verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/wasm.json) identifies the compiled
library archive and its WebAssembly object members.

The [C header](ffi/include/ptlc_crypto_core.h) exposes v1 verification and
legacy MuSig2 import through the same 162-byte request passed by value.
Verification returns the existing `PTLC_V1` status. Import returns a 66-byte
result with the status followed by the canonical v1 pre-signature on success
or 65 zero bytes on refusal. The Rust bindings declare the ABI symbols with
`unsafe(no_mangle)` and pass no pointers across the boundary.
The C export macro confines the lint exception to the symbol attribute and
forbids unsafe Rust in the exported bodies. The WASM binding crate forbids
unsafe Rust in its source.
[Native and browser binding verification](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/binding-unsafe-lint-qualification.json).

`ptlc_crypto_core_v1_verify_completion` takes the same verification request
followed by the 64-byte public BIP340 signature in a 226-byte value. It
verifies the pre-signature before checking the completion. Status `3`
reports an invalid signature with the expected nonce bytes. Status `4`
reports a nonce mismatch before signature verification.

Build the macOS library with a relative install ID so it carries no build path.

```sh
CARGO_PROFILE_RELEASE_STRIP=none cargo rustc --offline --release --manifest-path ffi/Cargo.toml -- \
  -C link-arg=-Wl,-install_name,@rpath/libptlc_crypto_core_ffi.dylib
python3 -B ffi/tests/abi_vectors.py tests/v1.json tests/musig2_public_v1.json ffi/target/abi-cases.bin
```

The C, Go `cgo`, and Dart FFI conformance drivers under `ffi/tests` read the
same 18-case corpus. Each record carries the operation, expected status,
162-byte request, and 65-byte expected import output. Operation `1` selects
verification and operation `2` selects import. The corpus checks the full
returned wire against an independent calculation using only public points.
Generate the extended 36-case corpus with the same arguments and
`--with-completions`. Operation `3` uses the final 65 bytes for the
64-byte completion followed by a zero byte. The original 18 records
keep their encoding. All three callers accept either corpus.

The C and C++ drivers can also check the seven published v1 refusal vectors
that fit the fixed-size ABI. Generate a separate corpus by adding
`--spec-refusals` to `abi_vectors.py`, then pass `--spec-refusals` before the
corpus path to the compiled driver. This covers six malformed 65-byte wires
and a 64-byte completion with a mismatched nonce.
The [published v1 fixture](https://github.com/edgepillar/zenon-ptlc-spec/blob/b877a1956485f4196b172e3c62a065e3c7ee9d2e/vectors/v1.json)
supplies the exact bytes used by the drivers.

Run the three callers against a local macOS build from the repository root.

```sh
ffi_lib_dir="$PWD/ffi/target/release"
cc -I ffi/include ffi/tests/conformance.c -L "$ffi_lib_dir" \
  -lptlc_crypto_core_ffi -Wl,-rpath,"$ffi_lib_dir" -o ffi/target/abi-c
ffi/target/abi-c ffi/target/abi-cases.bin
(cd ffi && CGO_LDFLAGS="'-L$ffi_lib_dir' '-Wl,-rpath,$ffi_lib_dir'" \
  GOPROXY=off GOTOOLCHAIN=local go run -mod=readonly tests/conformance.go target/abi-cases.bin)
dart ffi/tests/conformance.dart "$ffi_lib_dir/libptlc_crypto_core_ffi.dylib" ffi/target/abi-cases.bin
```

The [C ABI conformance record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/c-abi-conformance.json) identifies the
tested library and corpus. The [original C ABI smoke record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/c-abi.json)
covers the initial three verifier cases.
The [completion ABI record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/ffi-public-completion-native.json) covers
both corpora through all three callers on macOS ARM64 and records the relative
install ID of the tested library.

`ptlc_crypto_core_v1_verify_nom_unlock_original` checks a selected NoM
protobuf account-block original and its fixed-recipient Unlock completion.
It takes a separate 8,448-byte value and returns `1` on success or `0` on
refusal. Supply the independently selected original SHA-256 and NoM block
hash, the big-endian chain ID, the entry ID, the payable recipient, the
canonical v1 pre-signature, the entry key and the compressed adaptor point.
Set the original byte length as a two-byte big-endian value and initialize
the full input. Verification reads only the selected prefix of the
8,192-byte original array.

Success binds the account-verified zero-amount original and the public
BIP340 completion to the supplied context. Chain inclusion, confirmation
time and contract receive outcome require independent evidence. The ABI
returns a verification result and exposes no signing or witness output.

Use the same library build for the NoM original conformance drivers.

```sh
python3 -B ffi/tests/nom_original_vectors.py tests/nom_send_v1.json tests/nom_original_v1.json ffi/target/nom-original-cases.bin
cc -I ffi/include ffi/tests/nom_original.c -L "$ffi_lib_dir" \
  -lptlc_crypto_core_ffi -Wl,-rpath,"$ffi_lib_dir" -o ffi/target/nom-original-c
ffi/target/nom-original-c ffi/target/nom-original-cases.bin
(cd ffi && CGO_LDFLAGS="'-L$ffi_lib_dir' '-Wl,-rpath,$ffi_lib_dir'" \
  GOPROXY=off GOTOOLCHAIN=local go run -mod=readonly tests/nom_original.go target/nom-original-cases.bin)
dart ffi/tests/nom_original.dart "$ffi_lib_dir/libptlc_crypto_core_ffi.dylib" ffi/target/nom-original-cases.bin
```

The corpus checks both swap legs, alternate protobuf encodings with the
same block hash, exact-byte selection, the fixed completion context and
original length bounds.

The [NoM original ABI record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-original-native-abi.json) covers
12 accepted originals and 46 refusals per caller on macOS ARM64, alongside
both existing ABI corpora.

Applications can import the Go package as
`github.com/edgepillar/ptlc-crypto-core/ffi/go`, with `ffi` as the module
root. Enable cgo and link the matching native library using the search
path for the target platform. Supply fixed byte arrays in `Verification`.
`Verify`, `VerifyCompletion` and `ImportLegacy` return the C ABI status.
`VerifyNoMUnlockOriginal` takes the selected public terms and the
serialized original separately.

For Dart, use a path dependency on `ffi/dart` and import
`package:ptlc_crypto_core/ptlc_crypto_core.dart`. Open the matching
native library with `DynamicLibrary.open` and pass it to `PtlcVerifier`.
Its methods accept `Uint8List` values and check fixed field widths before
calling the ABI. Supply the NoM chain ID as eight big-endian bytes.
Both clients reject empty and oversized originals before copying them
to the native request. The conformance drivers above use these clients
against the same corpus as the direct C driver.

The same fixture drivers compile as strict C11 and C++20. For C++,
pass `-x c++ -std=c++20 -pedantic-errors` to `clang++` and use the
same sources, library and fixtures shown above. The
[C and C++ ABI record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/c-and-cxx-abi-conformance.json) binds
both callers to the retained macOS ARM64 library and all three corpora.

The [Linux ARM64 guest runner](ffi/tests/linux-arm64-guest.sh) uses an
isolated musl guest with pinned Cargo dependencies and the same fixture
corpora. It builds the shared library offline. To select a single caller,
pass `c11` or `c++20`. The C++ driver compiles as C++20 and links through
the C ABI with exceptions and RTTI disabled.
[Linux ARM64 ABI verification](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/linux-arm64-c-and-cxx-abi-conformance.json).

The [zero-amount recovery requalification](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-zero-amount-consumers.json)
binds the rebuilt native and browser artifacts to the same core revision.
C, Go, Dart, Node and WebKit passed the NoM original checks. The public C
header and generated TypeScript declarations match their prior digests.

### Native verification worker

The optional `ptlc-verify-worker` binary handles one public verification
request over stdin and returns one binary response over stdout. Build it with
the existing cached dependencies.

```sh
cargo build --offline --release --features verify-worker --bin ptlc-verify-worker
cargo test --offline --release --features verify-worker --test verify_worker
```

Verification and import requests are 164 bytes. A completion check appends
the 64-byte BIP340 signature for a total of 228 bytes.

| Field | Bytes | Value |
| --- | ---: | --- |
| Version | 1 | `01` |
| Operation | 1 | `01` verifies canonical v1. `02` verifies and imports legacy MuSig2. `03` verifies a v1 completion. |
| Verification key | 32 | BIP340 x-only encoding |
| Adaptor point | 33 | Compressed SEC1 including parity |
| Message | 32 | BIP340 digest |
| Pre-signature | 65 | Canonical v1 for `01` and `03`, legacy MuSig2 for `02` |
| Completion | 64 | BIP340 signature for `03` only |

Close stdin after sending the frame. Extra or missing bytes refuse the request.
Operation `03` verifies the pre-signature in the supplied context and checks
that the completion uses its exact nonce and validates for the same key and
message.
An accepted request returns `01 00` followed by the 65-byte canonical v1
pre-signature. A refused request returns `01 01`. A failed pipe or other I/O
error exits with status 1. The caller checks the entire response and process
exit status, and controls the process deadline. The worker accepts public
inputs and uses the existing core verification APIs in its own process.

The [native worker verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/native-verifier-worker.json)
identifies the tested release binary, process tests, and artifact privacy checks.

## MuSig2 compatibility

Enable the `musig2` feature to convert a pinned legacy MuSig2 pre-signature
into the v1 wire. The legacy wire carries the compressed point `R`. The v1
wire carries `R + T`, where `T` is the adaptor point. Both carry the same
scalar. Import verifies the key, digest, and adaptor point in both backends.
Export takes a verified v1 pre-signature and verifies the converted wire in
MuSig2. The conversion requires finite nonce points and a nonzero scalar.

The [test fixture](tests/musig2_public_v1.json) selects public fields from
two aggregate pre-signatures in the frozen research reference. All six v1
vectors round-tripped through both backends. Both aggregate artifacts
matched their recorded completions. Run the feature tests offline with
`cargo test --offline --features musig2`. [Native evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/musig2.json).

### Public contribution aggregation

`verify_and_aggregate` takes the agreed signer order, the corresponding public
nonces and partial signatures, and the expected group key, adaptor point and
message digest. It checks the derived group key, verifies each contribution,
and aggregates the verified set into the canonical v1 wire. The caller
authenticates the roster and nonce commitments before using this API.

The [public contribution fixture](tests/musig2_contributions_v1.json) selects
the roster, nonces and partial signatures from the same frozen Bitcoin and
NoM test rounds as the aggregate records. It covers a Taproot script-root
tweak and an untweaked group key. Both rounds reproduced their recorded
aggregate pre-signatures and accepted the recorded completions. The tests also
refused missing contributions, changed signer order and invalid partial
signatures. [Native aggregation evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/public-aggregation.json).

### Public round binding

`PreparedRound` takes an agreed round ID, ordered signer roster, expected
group key, message digest, adaptor point, and explicit tweak. It recomputes
the verification key. Callers freeze the commitments received through their
authenticated channel before accepting reveals. Opening checks require the
canonical nonce pair at its committed position. The resulting `RevealedRound`
supplies those exact public nonces when it verifies and aggregates partials.

The hashes below identify local prototype records. Every hash uses SHA-256.
`D(name)` is the ASCII string `Zenon/PTLC/v1/musig2/` followed by the name and
a NUL byte. Integers use four bytes in big-endian order.

| Hash | Concatenated inputs |
| --- | --- |
| Context | `D("round-context")`, 32-byte round ID, x-only group key, full 33-byte adaptor point, message digest, tweak encoding, signer count, ordered compressed signer keys |
| Commitment | `D("nonce-commitment")`, context hash, zero-based signer index, 66-byte public nonce |
| Revealed round | `D("revealed-round")`, context hash, ordered commitments |

Tweak encoding uses `00` for an untweaked key and `01` followed by the 32-byte
script root for a Taproot script-root tweak. The caller binds its unique round
ID to the intended operation and authenticates the sender of each commitment.
The [round fixture](tests/musig2_round_bindings_v1.json) combines the frozen
public Bitcoin and NoM rounds with independently computed SHA-256 values.
The [verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/musig2-round-binding.json) covers checked
openings, aggregate parity, refusal cases, and the handoff to the nonce journal.

### Host nonce journal prototype

The Unix-only `nonce-journal` feature adds a one-use record around a local
producer callback. The record's name hashes the canonical public nonce pair
under `Zenon/PTLC/v1/musig2/nonce-use` followed by a NUL byte. An atomic
exclusive create reserves that name. The callback runs after the file and
directory sync. Matching names, including empty or partial records, block
production across sessions and restarts. The context digest is retained in the
record for diagnosis. If production is interrupted, the output remains unknown
and the nonce stays consumed. The journal stores public metadata only.

`consume_round_before` checks the public nonce from the caller's local
custody against that signer's verified reveal. It retains the revealed-round
digest in the one-use entry before calling the producer.

The caller provisions one persistent private directory on a local filesystem
for all producers in the pool and binds the callback to the recorded public
nonce. Entry deletion, restoration from an older snapshot, and using a second
directory can defeat the one-use check. The basic marker format depends on a
stable directory. The secret nonce lifecycle and authenticated private signing
session remain open. BIP 327
requires single use of each secret nonce. [MuSig2 specification](https://bips.dev/327/).

Run `cargo test --offline --features nonce-journal` with `TMPDIR` set to an
owned scratch directory. The cases use synthetic callbacks and preserve their
marker files there for inspection. They exercise retry refusal after an
incomplete record, concurrent producers, and a child process killed after
sync but before returning output. [Native journal evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nonce-journal.json).

### Independently retained nonce checkpoint

`AnchoredNonceJournal` initializes or opens a pair of private directories for
one nonce pool. Each directory contains one `nonce-chain-v1` file. The caller
assigns a stable 32-byte pool ID, provisions the directories with exclusive
access, and retains the checkpoint independently of the primary restore
scope. An advisory lock on both files serializes cooperating owners.

The header consists of `PTLC-ANCHORED-NONCE-v1`, a NUL byte, and the pool ID.
Each 96-byte entry contains the nonce identity, the context digest, and a link
digest. The first link uses the header's SHA-256 as its predecessor. The link
is SHA-256 of `Zenon/PTLC/v1/musig2/anchored-use` followed by a NUL byte, the
predecessor digest, the nonce identity, and the context digest. Each file holds
at most 16,384 entries in this prototype.

The journal checks exact agreement, the pool ID, chain links, and unique
nonce identities before admitting a producer. Both appends sync before it
calls the producer. A failed append or observed path or length change
quarantines that instance. Opening the journal requires matching histories.

`reconcile_prefix` is an explicit recovery operation with both logs locked.
It validates the pool, hash links, and unique nonce identities in both
histories. If a valid shorter history is an exact prefix, it appends and syncs
the missing entries, then rereads both logs. An already matching pair needs
no write. Missing files, torn entries, and competing histories are refused.
The recovery operation leaves the longer log intact and keeps every copied
nonce marked as used. It returns no producer output.

Retaining one current copy detects the other copy's restoration. A matched
rollback of both copies to a valid older history defeats that detection.
The caller controls the filesystem, provisioning, and restore boundary.
The basic marker format and the anchored format use dedicated directories.
The [native anchored-journal record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/anchored-nonce-journal.json)
covers one-sided restore, torn records, ownership exclusion, and process crash
after both records sync.
The [prefix recovery record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/anchored-prefix-recovery.json) covers a
process crash between the two syncs, explicit recovery in both directions,
and preservation of rejected histories.

## Fixed-recipient NoM unlock evidence

The `nom-unlock` feature implements the BIP340 fixed-recipient profile from
go-zenon 0.0.11-rc3.
`FixedUnlock` derives SHA3-256 over the ASCII domain `zenon-ptlc-unlock:v1`,
the big-endian chain ID, the PTLC contract address, point type `1`, the
entry ID, and the payable 20-byte destination.
[Pinned message definition](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L421-L429).

`extract_from_call` takes the retained entry key, adaptor point and pre-signature
along with supplied send metadata and the call data as sent. It checks the chain,
contract and entry. `Unlock` binds the destination to the sender. `ProxyUnlock`
binds it to the address in the call. Both methods require a 64-byte BIP340
witness. A matching pre-signature and completed signature yield a witness in
the core's zeroizing buffer.

The call data is read as go-zenon's contract reads it
([`vm/abi/unpack.go` at e4d3b59](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/vm/abi/unpack.go)).
The call must have the canonical length, which the node requires. Within it,
an address is the last 20 bytes of its word. The witness is found through its
offset word and its length word, which may be the same word. Anyone may publish
a `ProxyUnlock`, so a reader that refused these forms could miss a witness the
contract accepted. Version 0.1.0 refused them.

The caller establishes send provenance, entry state and the retained key. This
profile verifies witness disclosure. Receive execution, payout and finality
require their own evidence. The [NoM fixture](tests/nom_unlock_v1.json) selects
two public synthetic legs and the point type `1` message rows from the frozen
PR #138 corpus. [Native NoM verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-unlock.json).

```sh
cargo test --offline --features nom-unlock,musig2 --test nom_unlock
```

### Account signature and send hash

`nom-send` adds `UserSend::verify` for version 1 user sends with empty
descendants and a zero source-send hash. It computes the SHA3-256 hash of the
306-byte NoM hash preimage, compares it with both the selected and advertised
hashes, derives the sender address from the account key, and verifies the
Ed25519 signature over the computed hash with `verify_strict`. The research
profile caps send data at 4,096 bytes. The verifier consumes typed fields
from a caller-provided decoder. The exact original serialization and its
provenance remain separate evidence. [Pinned account-block hash source](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/account_block.go#L283-L303).

The frozen corpus contains variants with the same node hash and valid account
signature but different SHA-256 digests of the original bytes.
[Original-byte conformance corpus](https://github.com/edgepillar/ptlc-research/blob/e6ee348c6520a2a0862e421347547dfeca346356/compatibility/fixtures/nom_signed_originals_v1.json).

`FixedUnlock::extract_from_send` takes a verified send, requires zero
attached amount and checks its inner BIP340 witness against the retained
lock and recipient. Both verification
layers operate offline. The caller still establishes chain inclusion and
receive execution. [Signed-send fixture](tests/nom_send_v1.json).
[Native verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-send.json).

```sh
cargo test --offline --features nom-send,musig2 --test nom_send
```

### Exact account-block originals

`nom-original` adds `verify_original_send`. It accepts a bounded protobuf
original and two independently selected hashes. It first checks SHA-256 of
the exact bytes. It then decodes the pinned NoM field layout and verifies the
account-block hash and outer account signature with `UserSend::verify`.
The returned value retains the supplied byte slice and both digests.
[Pinned protobuf schema](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/chain/nom/protobuf.proto).

The research profile accepts up to 8,192 original bytes and requires the
version 1 user-send shape. The same node hash can identify several valid
protobuf encodings. Each encoding requires its own independently selected
original digest. `FixedUnlock::extract_from_original` requires zero attached
amount and validates the inner witness from the decoded call of the verified
original.
[Original-byte fixture](tests/nom_original_v1.json).
[Native verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-original.json).

```sh
cargo test --offline --features nom-original,musig2 --test nom_original
```

### Paired recovery

`nom_unlock::recovery::FixedRecovery` checks the two retained pre-signatures
against distinct fixed-recipient entries on one chain and a single compressed
adaptor point. The caller supplies the roles and keys from the agreed terms.
`recover_from_short` verifies and extracts the witness from an account-verified
short original. It returns the long leg's public BIP340 completion together
with the short block hash and original digest. Its witness buffer is wiped
on drop.

`check_long_original` checks a separately selected, account-verified long
original against the retained completion. It validates the entry, recipient,
pre-signature nonce and BIP340 signature without deriving the witness again.
Both paired-recovery legs require an account-verified zero-amount Unlock or
ProxyUnlock. This requirement applies to short admission, extraction and the
long original check.
[Pinned Unlock and ProxyUnlock validation](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L455-L525).
The caller selects the exact originals, establishes their observation
provenance, and enforces its durable recovery and handoff policy. This
interface issues no account signature or chain outcome.
[Paired recovery verification record](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-paired-recovery.json).

## Browser package

Use the `ptlc-web-<commit>` artifact from the matching `main` run of
**Target qualification**. Verify `source-sha` against the intended commit
and check the manifest with `sha256sum -c SHA256SUMS` or
`shasum -a 256 -c SHA256SUMS`. Keep the JavaScript and WASM files together
with both generated `.d.ts` files. Import `ptlc_crypto_core.js` from the
application. For TypeScript consumers, include `ESNext.Disposable` in the
compiler libraries for the generated disposal method. The archive includes
both repository licenses and the third-party notices.

Build the `wasm` consumer with the WebAssembly target installed and the
matching `wasm-bindgen` 0.2.130 CLI available. The package uses the release
profile in `wasm/Cargo.toml`. With Rust 1.100.0 it is about 185 KB, against
1.58 MB for a debug build, and verifies a completion about 15 times faster.

```sh
cargo build --offline --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown
wasm-bindgen --target web --remove-name-section --out-dir wasm/pkg --out-name ptlc_crypto_core \
  wasm/target/wasm32-unknown-unknown/release/ptlc_crypto_core_web.wasm
node wasm/tests/smoke.mjs wasm/pkg/ptlc_crypto_core.js wasm/pkg/ptlc_crypto_core_bg.wasm \
  tests/v1.json tests/musig2_public_v1.json tests/nom_send_v1.json tests/nom_original_v1.json
```

`verifyV1` checks public v1 bytes and `importMuSig2` imports a verified legacy
artifact. The browser entry points check exact input lengths before copying
into WASM memory. They accept number arrays and typed-array views, including
views with a nonzero byte offset. Number arrays must contain an integer from
0 through 255 at every index. `verifyCompletionV1(wire, publicKey, adaptorPoint, message, signature)`
checks the pre-signature and returns whether the 64-byte BIP340 signature
matches its exact nonce and context. The return value is a boolean. The native
equivalent is `VerifiedPreSignature::verify_completion`, which reports the
reason for refusal. [BIP340 verification](https://github.com/bitcoin/bips/blob/13283d7a644ba8e98efe41b937e921aa25328352/bip-0340.mediawiki#verification).

`preSignV1(signingKey, adaptorPoint, message, auxiliary)` returns the
65-byte v1 wire as a `Uint8Array`. Pass a dedicated 32-byte signing-key
`Uint8Array` view backed by an unshared buffer. The selected view is
cleared when the binding consumes it, including after an invalid scalar
or a refused public context. The auxiliary input is 32 bytes and is
supplied by the caller. Backups and other copies of key bytes remain
under the caller's custody.

`preSignV1WithKey(signingKey, adaptorPoint, message, auxiliary)` uses the
same consuming operation and returns a `PreSignedV1` result. Use its
`publicKey` and `preSignature` properties as the 32-byte verification
key and 65-byte wire for the selected context. Each getter returns bytes
owned by the caller. Call `free()` on the result after reading them.

`completeV1(wire, publicKey, adaptorPoint, message, witness)` returns the
64-byte BIP340 signature after verifying the pre-signature and its context.
It consumes and clears a dedicated unshared 32-byte witness view before
checking the other inputs. `extractV1(wire, publicKey, adaptorPoint, message,
signature)` verifies the exact nonce and signature before returning the
32-byte witness. Both functions throw on refused inputs. The caller owns the
extracted view and clears it after use. Chain provenance and the policy for
acting on the witness remain with the caller.

The signing probe checks pre-signing, completion and extraction against all
six public synthetic v1 vectors.

```sh
node wasm/tests/signing.mjs wasm/pkg/ptlc_crypto_core.js wasm/pkg/ptlc_crypto_core_bg.wasm tests/v1.json
```

The Node.js and WebKit checks consume the twelve published `wire`, `adaptor`,
`message`, and `completion` refusal cases directly from `tests/v1.json`.
Hosted qualification checks the generated declarations with a strict
TypeScript consumer. It passes the exact Node-tested JavaScript and WASM
files to a separate macOS WKWebView job. The second job checks the source
revision and the SHA-256 manifest before running the same fixtures in its
nonpersistent browser. The workflow retains the package manifest and the
WKWebView result as run artifacts. The build maps runner paths to relative
names and scans the JavaScript, WASM and declarations for local path
prefixes before upload.

`verifyNoMUnlockOriginalV1(original, originalDigest, blockHash, chainIdBytes,
entryId, recipient, wire, entryKey, adaptorPoint)` checks a public completion
in a selected zero-amount NoM Unlock or ProxyUnlock original. Supply eight
big-endian chain identifier bytes, both independently selected 32-byte
digests, the selected entry and recipient, and the canonical v1 pre-signature
and public keys as `Uint8Array` values. The function returns `false` unless the
original is a `Uint8Array` from the same JavaScript realm, so an array, another
typed array or `null` is refused instead of throwing or being truncated to
bytes. It checks the original's 8,192-byte limit before copying it, then
verifies the account signature and the completion in the derived
fixed-recipient context. It returns a boolean.
The caller establishes the expected digests, terms, inclusion and receive
outcome separately. [Pinned Unlock rules](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L455-L525).

Node.js and a nonpersistent WKWebView used the same generated package.
Each accepted 12 independently selected original encodings and refused 46
cases. The refusal coverage includes substitution of different original
bytes with the same node hash. Four native original tests also passed.
[NoM original browser verification](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/nom-original-browser.json).
The browser cases now also refuse five values per leg that are not a
`Uint8Array`, so the current suite expects 56 refusals.

The browser consumer selects the JavaScript backend of `getrandom`
for the transitive MuSig2 dependency. The standalone build failure without
that backend is retained in the MuSig2 evidence.

The same generated module and Wasm binary passed in a nonpersistent macOS
WKWebView and Node.js. Each host passed six v1 vectors, two MuSig2 aggregate
artifacts, and twenty refusal checks. [Web package evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/browser-package.json)
and [WebKit evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/webkit.json).

The completion check passed in Node.js and a nonpersistent macOS WKWebView.
Each host accepted eight matching completions and refused twenty cases.
Two refusals used signatures valid for the same key and message with a
different pre-signature nonce. The selected native suite passed five
tests. [Completion verification evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/public-completion.json).

The Rust Wasm verifier and the pinned PTLC Console `adaptorVerify` function
both accepted six shared v1 vectors and the sixteen legacy Dart fixtures
from the Console repository. The probe runs the Console's original TypeScript
and exact registry dependencies offline. [Console comparison evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/console-parity.json).

The completion comparison uses the public fields of the same fixtures. The
Console's existing BIP340 verifier and the current Wasm bindings accepted
all 22 completed signatures. Wasm checked their pre-signature binding with
both typed bytes and number arrays. The Console modules and their three
dependencies were checked against the retained source and registry pins.
[Console public completion evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/console-public-completion-parity.json).

The browser probe bundles the same comparison with the original Console
TypeScript and pinned Wasm package using Vite. WebKit passed all 22 cases
with the Wasm media type and with a generic binary media type. Each run
loaded the original Wasm bytes from the built asset.
[Vite and WebKit evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/console-vite-webkit-completion.json).

Use `wasm/tests/console-browser.mjs` as the probe's Vite entry. Alias
`console-curve` to the pinned Console `web/src/ptlc/curve.ts`. Stage the
wasm-bindgen JavaScript and Wasm files alongside `console-cases.mjs` and
`console-public-fixtures.json`. Supply `v1` and `dart` arrays in that JSON,
using the public `wire`, `public_key`, `adaptor_point`, `message` and
`completed_signature` fields. Set Vite's `assetsInlineLimit` to zero and
load the output in the nonpersistent WebKit result probe.

A local pilot connected `preSignV1WithKey`, completion verification and
witness extraction to the pinned Console `Secrets` view. Six synthetic
sessions completed and recovered the expected witness in a nonpersistent
WKWebView. Changing the selected signer, adaptor point or message refused
completion and hid the witness in all 18 checks. Upstream adoption and
production qualification remain open.
[Console Secrets pilot evidence](https://github.com/edgepillar/ptlc-crypto-core/blob/evidence-archive-v1/evidence/console-secrets-wasm-pilot.json).

## License

Licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).
See [third-party notices](THIRD_PARTY_NOTICES.md) for dependency attribution.
