<h1 align="center" id="top">
  <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg"><br>
  <b>crypt-io</b>
  <br><sub><sup>ARCHITECTURE</sup></sub>
</h1>

<p align="center">
    <i>How the crate is organised, what each module does, how
    algorithm dispatch works, and which decisions are deliberate.</i>
</p>

<hr>

## Layout

```text
crypt-io/
├── src/
│   ├── lib.rs            ← module wiring, lint set, public re-exports
│   ├── error.rs          ← Error enum + Result alias
│   ├── tag.rs            ← Tag<N> with constant-time equality
│   ├── rng.rs            ← OS random source (mod-rand or getrandom)
│   ├── wipe.rs           ← buffer wiping: public wipe / wipe_vec, internal helpers
│   ├── otp.rs            ← HOTP / TOTP and legacy HMAC-SHA1 (1.5.0, opt-in)
│   ├── kex.rs            ← X25519 and the pre-shared-key Handshake (1.12.0, opt-in)
│   ├── aead/             ← Algorithm-agile AEAD surface
│   │   ├── mod.rs        ← Crypt + KeyedCrypt + Algorithm + sealed format + generate_key
│   │   ├── engine.rs     ← a key set up for one cipher: RustCrypto, or AWS-LC (1.6.0)
│   │   ├── backend.rs    ← wire layout, nonces and error mapping over an engine
│   │   ├── chacha20.rs   ← ChaCha20 / XChaCha20-Poly1305 known-answer tests
│   │   ├── aes_gcm.rs    ← AES-256-GCM known-answer tests
│   │   └── gcm_siv.rs    ← AesGcmSiv: AES-256-GCM-SIV, caller nonce (1.11.0, opt-in)
│   ├── hash/             ← Hash functions
│   │   ├── mod.rs        ← Module docs, re-exports, output-length constants
│   │   ├── blake3_impl.rs← BLAKE3 + Blake3Hasher + XOF
│   │   └── sha2_impl.rs  ← SHA-256 / SHA-512 + streamers
│   ├── mac/              ← Message Authentication Codes
│   │   ├── mod.rs        ← Module docs, re-exports, output-length constants
│   │   ├── hmac_impl.rs  ← HMAC-SHA256 / HMAC-SHA512 + streamers + verify
│   │   └── blake3_impl.rs← BLAKE3 keyed + Blake3Mac + verify
│   ├── kdf/              ← Key Derivation Functions
│   │   ├── mod.rs        ← Module docs, re-exports
│   │   ├── hkdf_impl.rs  ← HKDF-SHA256 / HKDF-SHA512
│   │   ├── pbkdf2_impl.rs← PBKDF2-HMAC-SHA256 on raw SHA-256 states (1.3.0)
│   │   └── argon2_impl.rs← Argon2id + Argon2Params + Argon2Policy + PHC check
│   ├── sign/             ← Signatures over AWS-LC (1.3.0, opt-in); pure-Rust Ed25519 (1.8.0), P-256 (1.9.0)
│   │   ├── mod.rs        ← Module docs, re-exports, backend error mapping
│   │   ├── cose.rs       ← COSE_Key CBOR parser + CosePublicKey (1.5.0)
│   │   ├── p256.rs       ← EcdsaP256PublicKey (1.5.0), EcdsaP256SigningKey (1.9.0); picks the backend
│   │   ├── p256/aws.rs   ← P-256 checks on AWS-LC (`sign-p256`)
│   │   ├── p256/pure.rs  ← P-256 on p256/ecdsa + own RFC 6979, SPKI and PKCS#8 code (1.9.0)
│   │   ├── ed25519.rs    ← Ed25519SigningKey, Ed25519PublicKey (1.4.0); picks the backend
│   │   ├── ed25519/aws.rs  ← Ed25519 on AWS-LC (`sign-ed25519`)
│   │   ├── ed25519/pure.rs ← Ed25519 on ed25519-dalek + own PKCS#8 reader (1.8.0)
│   │   └── rsa.rs        ← RsaSigningKey, RsaPublicKey (1.4.0); PKCS#1 v1.5, SHA-256
│   └── stream/           ← Chunked AEAD with STREAM construction
│       ├── mod.rs        ← Re-exports, public constants
│       ├── frame.rs      ← Header layout, v2 key schedule, per-chunk nonce
│       ├── aead.rs       ← Per-chunk encrypt/decrypt primitives
│       ├── encryptor.rs  ← StreamEncryptor (with _into variants)
│       ├── decryptor.rs  ← StreamDecryptor (with _into variants)
│       └── file.rs       ← encrypt_file / decrypt_file (std-only)
├── benches/              ← criterion benches (aead, hash, mac, kdf, stream, pbkdf2, sign)
├── examples/             ← runnable examples (aead, mac, kdf, stream, profile_alloc)
├── fuzz/                 ← cargo-fuzz workspace (11 targets; cose_key and otp_check since 1.5.0)
├── tests/                ← integration tests (stream, into_apis, kat, regressions, properties, v1_1,
│                            hmac_hkdf, pbkdf2, sign, verify; generated vectors in tests/data/)
└── docs/                 ← public docs (API, PERFORMANCE, SECURITY, this file, ...)
```

<hr>

## Module responsibilities

### `aead/` — single-shot authenticated encryption

The user-facing entry point. `Crypt` is the algorithm-agile
handle; it stores **only** the algorithm choice (a single byte),
never key bytes. Per-call:

1. `Crypt::encrypt(key, plaintext)` calls
   `Crypt::encrypt_with_aad(key, plaintext, &[])`.
2. `Engine::new(algorithm, key)` checks the key length (must be
   32 bytes) and sets the key up for the cipher (see
   [Algorithm dispatch](#algorithm-dispatch)).
3. `backend` (one implementation for every cipher):
   - draw a fresh nonce of the cipher's length (12 or 24 bytes)
     from the OS CSPRNG (`rng::fill`)
   - write `nonce || plaintext` into one buffer and encrypt in
     place with the engine
   - append the tag and return `nonce || ciphertext || tag`

The `_into` variants write into a caller-supplied buffer instead
of a fresh `Vec`. `KeyedCrypt` (1.6.0) keeps the engine from step 2
and runs only step 3 per call. `seal` / `open` use the same backend with a
2-byte `version || algorithm` prefix that is also fed into the
associated data. See
[`PERFORMANCE.md`](PERFORMANCE.md) for the measured impact.

### `hash/` — one-shot + streaming hashes

Three algorithms, two API shapes each (one-shot free function,
streaming type). BLAKE3 additionally exposes XOF mode for
variable-length output. The module deliberately does **not**
provide keyed hashing — keyed BLAKE3 lives in `mac::Blake3Mac` so
the "hash-as-MAC" footgun is impossible.

### `mac/` — authentication tags with constant-time verification

Three MACs (HMAC-SHA256, HMAC-SHA512, BLAKE3 keyed) with the
same compute / verify / streaming triad each. Verification is
**always** constant-time:

- HMAC verify compares with `subtle::ConstantTimeEq`. HMAC and
  HKDF are built in crypt-io over `sha2` (`src/hmac_core.rs`) since
  1.2.2; see [Dependency rationale](#dependency-rationale).
- BLAKE3 keyed verify routes through `blake3::Hash` equality
  (constant-time per upstream docs).

Module documentation explicitly forbids `tag == expected`
comparisons on secret-equivalent tags. The `*_verify` paths
exist precisely so callers don't write that code.

### `kdf/` — key derivation

Two algorithms with different threat models:

- **HKDF** (`hkdf_sha256`, `hkdf_sha512`) for deriving subkeys
  from high-entropy input. Single-call extract-then-expand;
  optional salt, mandatory `info` context for domain separation.
- **Argon2id** (`argon2_hash` + `argon2_check`) for password
  hashing. Salt is generated internally per call from the OS
  CSPRNG and embedded in the returned PHC string. A PHC string's
  variant and costs are checked against an `Argon2Policy` before
  any work is done.

- **PBKDF2-HMAC-SHA256** (`pbkdf2_hmac_sha256`, 1.3.0) for SCRAM
  and existing PBKDF2 hashes. `U_1` goes through the in-crate HMAC;
  every later round is two `sha2::block_api::compress256` calls on
  the precomputed `K ^ ipad` / `K ^ opad` states and a block whose
  padding never changes (a 32-byte message after a 64-byte key
  block). The iteration count is capped before any work.

The module overview explicitly distinguishes them and points
callers at the right one for their input shape.

### `otp` — one-time passwords (1.5.0, opt-in)

HOTP / TOTP over HMAC-SHA1 from `src/hmac_core.rs` (the same HMAC as
`mac-hmac`, over the `sha1` crate; 1.5 and 1.6 used `aws-lc-rs`). The
truncation is generic over the hash, so tests pin the RFC 6238 SHA-256
and SHA-512 rows through it too. The HMAC key is set up once per check and reused for every candidate in the window; every
candidate is rendered as ASCII digits and compared with `subtle`, and
the matched counter is selected without branching on the comparison.

### `sign/` — signatures (1.3.0, opt-in)

`Ed25519SigningKey` and `RsaSigningKey` wrap `aws-lc-rs` key pairs.
No `aws-lc-rs` type is public: backend errors map to `Error::Sign`
in one place (`sign::key_rejected`), so the backend can be replaced
in 1.x. `RsaSigningKey` computes its SPKI encoding and exact modulus
size once, at parse time, so the accessors cannot fail. The public-key
types (1.4.0) hold an `aws-lc-rs` `ParsedPublicKey`, so a key is parsed
once and each check is only the verification; `RsaPublicKey` reads the
exact modulus size at parse time and enforces its range there. The module
needs `std` and a C toolchain (AWS-LC), which is why it is behind
features that neither the default set nor `preset-all` enables.

Ed25519 has two backends behind the same types (1.8.0):
`ed25519/aws.rs` and `ed25519/pure.rs`, each with the same small
`SigningKey` / `PublicKey` surface; `ed25519.rs` picks one at compile
time (AWS-LC if `sign-ed25519` is on, otherwise pure). The pure backend
copies AWS-LC's behaviour rather than `ed25519-dalek`'s defaults: a
public key is decoded lazily and a non-canonical encoding fails every
check, and PKCS#8 is read by crypt-io's own strict DER reader (the
rules AWS-LC applies: v1, or v2 with an optional matching public key,
attributes skipped, bytes after the document ignored). With both
features on, unit tests in `ed25519.rs` run the two backends against
each other on keys, signatures, odd keys, malformed signatures and
PKCS#8 documents.

P-256 follows the same pattern (1.9.0): `p256/aws.rs` checks, and
`p256/pure.rs` checks and signs. `EcdsaP256PublicKey` uses AWS-LC if
`sign-p256` is on, otherwise pure; `EcdsaP256SigningKey` always uses
the pure backend, because AWS-LC's ECDSA signing draws a random nonce
and crypt-io signs deterministically. From RustCrypto crypt-io takes
only the curve arithmetic (`p256`). The rest is its own: the ECDSA
sign and verify equations (FIPS 186-5 section 6.4), RFC 6979 nonces
over `hmac_core`'s HMAC-SHA256, the strict DER signature reader, and
the SPKI and PKCS#8 readers and the PKCS#8 writer, all matched to
AWS-LC (what it accepts, what it refuses) by differential tests in
`p256.rs` and the `p256_pkcs8` fuzz target. The `ecdsa` crate is not
used: in 0.17 its low-level functions come only with its `rfc6979`
dependency, which pulls the `hmac` crate.

**This feature needs Rust 1.87**; the rest of crypt-io keeps 1.85. It
uses `p256` 0.14 on purpose. `p256` 0.13 builds on 1.85 but sits on
`crypto-bigint` 0.5, which RUSTSEC-2026-0387 flags for timing leaks in
operations meant to be constant time, with fixes only from 0.7.6.
`p256` 0.14 uses `crypto-bigint` 0.7.9 or later and `ctutils` 0.4.5
or later (both carry the constant-time fixes, both need Rust 1.87).
CI builds every other feature on 1.85 and this one on 1.87 and
stable.

### `stream/` — chunked AEAD for data that doesn't fit in memory

Implements the [STREAM
construction](https://eprint.iacr.org/2015/189.pdf) — per-chunk
AEAD with a counter + last-flag byte in the nonce. Defeats:

- **Truncation** (cutting off the end) via the last-flag byte
- **Reordering / duplication** via the chunk counter
- **Header tampering** by binding the header (and the v2 salt)
  into every chunk's AAD
- **Nonce reuse across streams** (format v2) by encrypting each
  stream under its own HKDF-SHA256 subkey, derived from the
  caller's key and a 32-byte random salt

Frame format documented in detail in
[`FILE_FORMAT.md`](FILE_FORMAT.md).

The `_into` variants (encrypt + decrypt) take a caller-supplied
output buffer to avoid per-call allocation; useful for the
encrypt path where files can be large and `Vec` growth becomes a
hot loop.

<hr>

## Algorithm dispatch

`Algorithm` is a `#[non_exhaustive]` enum with three variants in
1.1 (`XChaCha20Poly1305` was added in 1.1.0). Since 1.6.0 dispatch
goes through `aead::engine::Engine`, an enum holding a key already
set up for its cipher (or `AlgorithmNotEnabled` when the algorithm's
feature is off):

- RustCrypto `ChaCha20Poly1305`, `XChaCha20Poly1305` or `Aes256Gcm`
  by default;
- with `aead-aws-lc`, an AWS-LC `LessSafeKey` for ChaCha20-Poly1305
  and AES-256-GCM (XChaCha20-Poly1305 stays on RustCrypto; AWS-LC
  does not offer it).

Both produce standard AEAD bytes, so the choice never changes the
wire format; tests run every engine against the RustCrypto reference
and every KAT. `Crypt` builds an engine per call; `KeyedCrypt` and
the stream types build one and reuse it. A new algorithm in 1.x needs
a new `Algorithm` variant, one `Engine` variant, an algorithm byte,
and KAT tests. The stream module's per-chunk primitives
(`src/stream/aead.rs`) use the same engine.

<hr>

## Error handling

`Error` is `#[non_exhaustive]` with ten variants in 1.1:

- `InvalidKey { expected, actual }` — wrong key length
- `InvalidCiphertext(String)` — malformed input that's not a
  cryptographic failure (e.g. truncated header)
- `AuthenticationFailed` — opaque cryptographic failure (wrong
  key, tampered bytes, AAD mismatch, etc.)
- `AlgorithmNotEnabled(&'static str)` — selected algorithm
  disabled at compile time
- `RandomFailure(&'static str)` — OS RNG could not produce a
  nonce
- `Mac(&'static str)` — MAC operation init failed (unreachable
  in practice — HMAC accepts any key length, BLAKE3 keyed takes
  a typed key)
- `Kdf(&'static str)` — KDF parameter validation or PHC parse
  failure
- `Io(&'static str)` *(1.1.0)* — file-helper I/O failure (1.0.x
  used `Mac`)
- `InvalidInput(&'static str)` *(1.1.0)* — a bad argument, such as
  an out-of-range chunk size or the same file as input and output
- `LimitExceeded(&'static str)` *(1.1.0)* — an encrypt-side size
  limit (1.0.x reported these as `AuthenticationFailed` or
  `InvalidCiphertext`, which looked like tampering)

**Redaction-clean by design.** No variant carries key bytes,
plaintext, nonces, or tag bytes.

**A mismatch is an error.** The `*_check` functions (1.1.0) return
`Err(AuthenticationFailed)` when a tag or password does not match,
so `check(..)?;` rejects it. The older `*_verify` functions return
`Ok(false)` instead, which `?` silently discards; they are
deprecated.

**`AuthenticationFailed` opacity is intentional.** Wrong key,
tampered ciphertext, tampered tag, AAD mismatch, header
tampering, truncation, reorder — all surface as the same
variant. Splitting them into distinct variants would let an
attacker tell how close they are to a forgery.

<hr>

## Dependency rationale

Every dependency is a deliberate choice. The full list:

| Dep | Why |
|---|---|
| `chacha20poly1305` | ChaCha20-Poly1305 primitive. RustCrypto. |
| `aes-gcm` | AES-256-GCM primitive with AES-NI / ARMv8 dispatch. RustCrypto. |
| `aes-gcm-siv` *(opt, `aead-aes-gcm-siv`)* | AES-256-GCM-SIV (RFC 8452), 1.11.0. RustCrypto; shares `aes`, `ctr` and `polyval` with `aes-gcm`, so it adds one crate. |
| `blake3` | BLAKE3 hash + XOF + keyed. Official BLAKE3 crate. |
| `sha2` | SHA-256 / SHA-512 with SHA-NI dispatch. RustCrypto. Also the hash under crypt-io's own HMAC and HKDF (`src/hmac_core.rs`): the `hmac` and `hkdf` crates were dropped in 1.2.2, because `hmac` 0.13 pulls in `ctutils` and every `ctutils` release that fixes RUSTSEC-2026-0385 needs Rust 1.87, above the MSRV. |
| `sha1` *(opt, `otp`)* | SHA-1, only under HMAC-SHA1 for HOTP / TOTP (1.7.0). RustCrypto, the same `digest` generation as `sha2`. |
| `argon2` | Argon2id with PHC framework. RustCrypto. |
| `aes` | Direct dependency only so `zeroize` can turn on `aes/zeroize` (AES round keys). RustCrypto. |
| `subtle` | Constant-time equality for `Tag` and the HMAC checks. |
| `mod-rand` *(with `std`)* | Portfolio CSPRNG (Tier 3 = OS-backed). |
| `getrandom` *(opt)* | OS CSPRNG for `no_std` builds, or in place of `mod-rand`. |
| `aws-lc-rs` *(opt, `sign-*`, `aead-aws-lc`)* | Signatures and (1.6.0, `aead-aws-lc`) the faster AEAD engine (AWS-LC, the backend tls-net uses). Default features off; `aws-lc-sys` on, plus `ring-io` (pure Rust, `untrusted`) for `sign-rsa` so the modulus size is exact. Rust 1.71. Needs a C compiler, and NASM or `prebuilt-nasm` on Windows x86-64. |
| `p256` *(opt, `sign-p256-pure`)* | P-256 field and scalar arithmetic in pure Rust (1.9.0), 0.14, over `crypto-bigint` 0.7 and `ctutils`; Rust 1.87 (see the `sign/` section for why). Default features off; `arithmetic` on, so no `ecdsa`, `rfc6979` or `hmac`. No C, no `std`. |
| `ed25519-dalek` *(opt, `sign-ed25519-pure`)* | Ed25519 in pure Rust (1.8.0), over `curve25519-dalek`. Default features off; `fast` (precomputed tables) and `zeroize` (key wiped on drop) on. No C, no `std`; Rust 1.85. Its `pkcs8` feature is not used. |
| `curve25519-dalek` *(opt, `kex-x25519-pure`)* | X25519 (1.12.0): the Montgomery ladder and fixed-base multiplication. The same crate `ed25519-dalek` uses, 5.x. Default features off; `precomputed-tables` on (public keys about four times faster). No `digest`, so no `ctutils`. No C, no `std`; Rust 1.85. |
| `zeroize` *(opt)* | Volatile writes for `wipe` / `wipe_vec`; wiping of the stream types' key copy and buffer, the BLAKE3 keyed MAC state and `_into` failure buffers; enables upstream `zeroize` in `aes`, `aes-gcm`, `sha2`, `argon2`, `blake3` (default on). |

All RustCrypto and BLAKE3 dependencies have their default
features off; crypt-io's `std` feature forwards to their `std`
features, so a `default-features = false` build is `no_std`.

1.0.1 removed `error-forge`, `log-io`, `metrics-lib` and
`async-trait`: no code used them. The `logging`, `metrics` and
`async-trait` features remain as empty features so existing
feature lists keep resolving.

Dev dependencies for tests + benches + the alloc profile:

- `criterion` — benches
- `proptest` — property tests
- `hex` — test vector parsing
- `mod-alloc` — heap profiler for `examples/profile_alloc.rs`

<hr>

## Build profiles

```toml
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
strip = "symbols"

[profile.bench]
opt-level = 3
lto = "fat"
codegen-units = 1
debug = true        # keep symbols so flamegraphs map back to source
```

These produce the numbers in [`PERFORMANCE.md`](PERFORMANCE.md).
Reducing `opt-level` or disabling LTO will cost 10-30%
throughput on the AEAD paths.

<hr>

## What's intentionally NOT in here

Documented elsewhere but worth restating in one place:

- **No asymmetric encryption** (RSA-OAEP, ECIES). Signing (1.3.0) and
  checking (1.4.0) with Ed25519 and RSA are in `sign`, and X25519 key
  exchange (1.12.0) is in `kex`, behind features. `kex` has one
  handshake (fresh X25519 keys plus a pre-shared key); full protocols
  with identity keys (Noise, TLS) are for `snow` and `rustls`.
- **No PGP / GPG**. Use `sequoia-openpgp`.
- **No TLS**. Use `rustls`.
- **No general RNG surface**. Use `mod-rand` or `getrandom`
  directly. The only randomness crypt-io hands out is
  `generate_key()` for 256-bit keys.
- **No key storage.** `Crypt` takes the key on every call. Since
  1.6.0 `Crypt::keyed` returns a `KeyedCrypt` that holds one key
  already set up for its cipher, for hot paths that use one key for
  many messages; it is a cache of the key schedule, not a key store.
  Keeping keys (rotation, sealing at rest, access control) is
  `key-vault`'s job.
- **No `hash::*::with_key`**. Keyed hashing lives in `mac::*`.
- **No "raw" / "unauthenticated" cipher modes** (CTR, CBC).
  Authentication is non-negotiable.
- **No nonce-misuse-resistant variants** (SIV modes).
  Internally generated random nonces remove caller nonce
  mistakes, but 96-bit ones can still collide: keep each key
  below 2^32 single-shot ChaCha20-Poly1305 / AES-256-GCM messages
  or use XChaCha20-Poly1305 (see
  [`SECURITY.md`](SECURITY.md#known-caveats)).

<hr>

<sub>crypt-io architecture — Copyright (c) 2026 James Gober. Apache-2.0 OR MIT.</sub>
