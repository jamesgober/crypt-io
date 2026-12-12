<h1 align="center" id="top">
  <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg"><br>
  <b>crypt-io</b>
  <br><sub><sup>1.0 STABILITY CONTRACT</sup></sub>
</h1>

<p align="center">
    <i>What <code>crypt-io 1.0.0</code> commits to. What can change in
    <code>1.x</code> minor releases. What can never change without a
    <code>2.0</code>.</i>
</p>

<hr>

## What "1.0 stable" means here

When `crypt-io 1.0.0` ships, every item listed in
[§ The Frozen Surface](#the-frozen-surface) is **locked under
semver**:

- **Patch (`1.0.x`)** — bug fixes only. No API changes, no
  behavior changes that downstream code can observe.
- **Minor (`1.x.0`)** — additive only. New algorithms, new
  features, new methods. Existing items keep their signatures and
  behavior. New `Algorithm` / `Error` enum variants land here
  (both enums are `#[non_exhaustive]` so this doesn't break
  match sites that include a wildcard arm).
- **Major (`2.0.0`)** — anything else. Removed methods,
  renamed types, changed default behavior, raised MSRV, dropped
  algorithm support, broken wire format.

The 1.x branch will not break you. If you depend on `1.x` and
write match sites with a wildcard arm, `cargo update` is always
safe.

<hr>

## The Frozen Surface

### Top-level types

- **`Crypt`** — algorithm-agile encryption handle. Frozen
  constructors:
  - `Crypt::new() -> Crypt` *(default = ChaCha20-Poly1305)*
  - `Crypt::with_algorithm(Algorithm) -> Crypt`
  - `Crypt::aes_256_gcm() -> Crypt` *(feature `aead-aes-gcm`)*
- **`Algorithm`** — `#[non_exhaustive]` enum. Frozen variants:
  `ChaCha20Poly1305`, `Aes256Gcm`.
- **`Error`** — `#[non_exhaustive]` enum. Frozen variants:
  `InvalidKey`, `InvalidCiphertext`, `AuthenticationFailed`,
  `AlgorithmNotEnabled`, `RandomFailure`, `Mac`, `Kdf`.
- **`Result<T>`** — alias for `core::result::Result<T, Error>`.

### AEAD methods on `Crypt`

Frozen signatures, frozen wire format (see
[`FILE_FORMAT.md`](FILE_FORMAT.md)):

- `encrypt(&self, key, plaintext) -> Result<Vec<u8>>`
- `encrypt_with_aad(&self, key, plaintext, aad) -> Result<Vec<u8>>`
- `decrypt(&self, key, ciphertext) -> Result<Vec<u8>>`
- `decrypt_with_aad(&self, key, ciphertext, aad) -> Result<Vec<u8>>`
- `encrypt_into(&self, key, plaintext, out) -> Result<()>`
- `encrypt_with_aad_into(&self, key, plaintext, aad, out) -> Result<()>`
- `decrypt_into(&self, key, ciphertext, out) -> Result<()>`
- `decrypt_with_aad_into(&self, key, ciphertext, aad, out) -> Result<()>`
- `algorithm(&self) -> Algorithm`

### Hashing — `crypt_io::hash`

Frozen free functions and types (feature-gated as documented in
[API.md](API.md)):

- `hash::blake3(data) -> [u8; 32]`
- `hash::blake3_long(data, len) -> Vec<u8>` *(XOF)*
- `hash::sha256(data) -> [u8; 32]`
- `hash::sha512(data) -> [u8; 64]`
- `hash::Blake3Hasher`, `hash::Sha256Hasher`, `hash::Sha512Hasher` —
  each with `new`, `update`, `finalize`; `Blake3Hasher` additionally
  has `finalize_xof(len)`.
- Constants: `BLAKE3_OUTPUT_LEN`, `SHA256_OUTPUT_LEN`,
  `SHA512_OUTPUT_LEN`.

### MAC — `crypt_io::mac`

- `mac::hmac_sha256(key, data) -> Result<[u8; 32]>`
- `mac::hmac_sha256_verify(key, data, expected) -> Result<bool>`
- `mac::hmac_sha512(key, data) -> Result<[u8; 64]>`
- `mac::hmac_sha512_verify(key, data, expected) -> Result<bool>`
- `mac::blake3_keyed(key: &[u8; 32], data) -> [u8; 32]`
- `mac::blake3_keyed_verify(key, data, expected) -> bool`
- `mac::HmacSha256`, `mac::HmacSha512`, `mac::Blake3Mac` — each with
  `new`, `update`, `finalize`, `verify`.
- Constants: `HMAC_SHA256_OUTPUT_LEN`, `HMAC_SHA512_OUTPUT_LEN`,
  `BLAKE3_MAC_OUTPUT_LEN`, `BLAKE3_MAC_KEY_LEN`.

### KDF — `crypt_io::kdf`

- `kdf::hkdf_sha256(ikm, salt, info, len) -> Result<Vec<u8>>`
- `kdf::hkdf_sha512(ikm, salt, info, len) -> Result<Vec<u8>>`
- `kdf::argon2_hash(password) -> Result<String>`
- `kdf::argon2_hash_with_params(password, params) -> Result<String>`
- `kdf::argon2_verify(phc, password) -> Result<bool>`
- `kdf::Argon2Params` struct with public `m_cost`, `t_cost`,
  `p_cost`, `output_len` fields; `Default` impl matches OWASP.
- Constants: `HKDF_MAX_OUTPUT_SHA256`, `HKDF_MAX_OUTPUT_SHA512`,
  `ARGON2_DEFAULT_OUTPUT_LEN`, `ARGON2_DEFAULT_SALT_LEN`.

### Streaming — `crypt_io::stream`

- `stream::StreamEncryptor` — `new`, `new_with_chunk_size`,
  `chunk_size`, `chunk_size_log2`, `update`, `finalize`,
  `update_into`, `finalize_into`.
- `stream::StreamDecryptor` — same shape.
- `stream::encrypt_file(in, out, key, algorithm) -> Result<()>`
  *(feature `std`)*
- `stream::decrypt_file(in, out, key) -> Result<()>` *(feature `std`)*
- Constants: `HEADER_LEN`, `TAG_LEN`, `DEFAULT_CHUNK_SIZE_LOG2`,
  `MIN_CHUNK_SIZE_LOG2`, `MAX_CHUNK_SIZE_LOG2`.
- Wire format: see [`FILE_FORMAT.md`](FILE_FORMAT.md). Every
  stream written by a 1.x release decrypts with every later 1.x
  release. 1.0 originally also promised the reverse (a 1.0 reader
  for 1.x output). 1.1.0 withdraws that for streams: it writes
  stream format v2 by default, which removes v1's limit of about
  2^12 streams per key, and 1.0.x readers reject v2 cleanly with
  `InvalidCiphertext`. 1.1 can still write v1
  (`StreamFormat::V1`) for fleets that have 1.0.x readers.

### Added in 1.1.0 (covered by the same promise)

- `Algorithm::XChaCha20Poly1305`, `Crypt::xchacha20_poly1305()`,
  `XCHACHA20_NONCE_LEN`, `XCHACHA20_TAG_LEN`.
- Sealed single-shot format: `Crypt::seal`, `seal_with_aad`,
  `open`, `open_with_aad`, `sealed_algorithm`; constants
  `SEALED_HEADER_LEN`, `SEALED_VERSION`.
- `Crypt::decrypt_zeroizing`, `decrypt_with_aad_zeroizing`,
  `generate_key()`, re-export `Zeroizing` *(feature `zeroize`)*.
- `Tag<N>` with constant-time equality.
- `Error::Io`, `Error::InvalidInput`, `Error::LimitExceeded`.
- `mac::hmac_sha256_check`, `hmac_sha512_check`,
  `blake3_keyed_check`, and `check` on `HmacSha256`, `HmacSha512`,
  `Blake3Mac`.
- `kdf::argon2_check`, `argon2_check_with_policy`,
  `argon2_hash_with_policy`, `Argon2Policy`,
  `Argon2Params::validate`, `hkdf_sha256_into`, `hkdf_sha512_into`.
- `hash::blake3_long_into`.
- `stream::StreamFormat`, `StreamEncryptor::new_with_format`,
  `algorithm()` and `format()` on both stream types,
  `stream::SALT_LEN`, `frame::VERSION_2`, `frame::SALT_LEN`,
  `frame::V2_KDF_INFO`.
- Features `getrandom`; `default-features = false` builds as
  `no_std` + `alloc`.

### Added in 1.2.0 (covered by the same promise)

- `wipe(&mut [u8])` and `wipe_vec(&mut Vec<u8>)` at the crate root,
  available with every feature set. With `zeroize` the writes are
  volatile; without it they are best effort.

### Added in 1.3.0 (covered by the same promise)

- `kdf::pbkdf2_hmac_sha256`, `kdf::PBKDF2_MAX_ITERATIONS`,
  `kdf::PBKDF2_SHA256_OUTPUT_LEN` *(feature `kdf-pbkdf2`)*.
- `sign::Ed25519SigningKey` (`from_pkcs8_der`, `from_seed`, `sign`,
  `public_key`), `sign::ED25519_SIGNATURE_LEN`,
  `ED25519_PUBLIC_KEY_LEN`, `ED25519_SEED_LEN` *(feature
  `sign-ed25519`)*.
- `sign::RsaSigningKey` (`from_pkcs8_der`, `from_pkcs1_der`,
  `sign_pkcs1v15_sha256`, `modulus_bits`, `public_key_der`),
  `sign::RSA_MIN_MODULUS_BITS`, `RSA_MAX_MODULUS_BITS` *(feature
  `sign-rsa`)*.
- `Error::Sign`.
- Features `kdf-pbkdf2`, `sign-ed25519`, `sign-rsa`, `sign-all`,
  `prebuilt-nasm`; `kdf-all` now includes `kdf-pbkdf2`.
- The signing backend (AWS-LC through `aws-lc-rs`) is an
  implementation detail: no `aws-lc-rs` type appears in the API, so
  1.x may change it. Signatures are part of the promise: the same key
  and message give the same bytes (PKCS#1 v1.5 and Ed25519 are both
  deterministic), checked against RFC 8032, RFC 8463 and NIST CAVP
  vectors.

### Added in 1.4.0 (covered by the same promise)

- `sign::Ed25519PublicKey` (`from_bytes`, `check`, `to_bytes`)
  *(feature `sign-ed25519`)*.
- `sign::RsaPublicKey` (`from_der`, `from_der_allow_1024`,
  `check_pkcs1v15_sha256`, `modulus_bits`) and
  `sign::RSA_MIN_MODULUS_BITS_LEGACY` *(feature `sign-rsa`)*.
- A failed check is `Error::AuthenticationFailed`; a key that cannot
  be used is `Error::Sign`. Which key encodings and signature encodings
  are accepted is part of the promise, pinned by `tests/verify.rs`
  (NIST CAVP SigVer15, Wycheproof, RFC 8463).

### Added in 1.5.0 (covered by the same promise)

- `otp::{hotp, totp, hotp_check, totp_check, hmac_sha1_legacy}` and
  `otp::{TOTP_STEP_SECONDS, OTP_MIN_SECRET_LEN, OTP_MIN_DIGITS,
  OTP_MAX_DIGITS, OTP_MAX_WINDOW, HMAC_SHA1_OUTPUT_LEN}` *(feature
  `otp`)*. Codes for a given secret and time are fixed by RFC 4226 /
  6238 and pinned by their appendices.
- `sign::EcdsaP256PublicKey` (`from_sec1`, `from_coordinates`,
  `from_der`, `check_sha256`, `check_sha256_fixed`),
  `sign::P256_SEC1_UNCOMPRESSED_LEN`, `P256_FIXED_SIGNATURE_LEN`
  *(feature `sign-p256`)*.
- `sign::CosePublicKey` (`from_cose_key`, `algorithm`, `check`;
  `#[non_exhaustive]` enum), `sign::COSE_ALG_ES256`, `COSE_ALG_EDDSA`,
  `COSE_ALG_RS256`, `sign::RsaPublicKey::from_components`.
- Features `sign-p256` and `otp`; `sign-all` now includes `sign-p256`.

### Added in 1.6.0 (covered by the same promise)

- `Crypt::keyed` and `KeyedCrypt` (`algorithm`, `encrypt`,
  `encrypt_with_aad`, `encrypt_into`, `encrypt_with_aad_into`,
  `decrypt`, `decrypt_with_aad`, `decrypt_zeroizing`, `decrypt_into`,
  `decrypt_with_aad_into`, `seal`, `seal_with_aad`, `open`,
  `open_with_aad`). Its bytes are the single-shot and sealed formats
  above; its `open` refuses a buffer sealed under another algorithm.
- `kdf::hkdf_sha256_zeroizing`, `kdf::hkdf_sha512_zeroizing`
  *(features `kdf-hkdf` + `zeroize`)*.
- `StreamDecryptor::update_zeroizing`, `finalize_zeroizing`
  *(feature `zeroize`)*.
- `Argon2Policy::with_max_work`, `Argon2Policy::max_work`.
- Feature `aead-aws-lc` (same bytes, AWS-LC engine).

### Changed in 1.6.0 (tighter limits on untrusted input)

These follow the rule in [What can change in 1.x](#what-can-change-in-1x)
for limits that protect against hostile input. No wire format changed.

- The default `Argon2Policy` caps `m` at 256 MiB (was 1 GiB) and adds a
  total-work cap, `m * t` at most 1 GiB-pass. A stored hash above them
  needs a policy with higher caps (`with_max_cost`).
- `argon2_hash_with_params` refuses parameters that fail
  `Argon2Params::validate`. Use `argon2_hash_with_policy` for tests
  with tiny parameters.
- `pbkdf2_hmac_sha256` caps total work (iterations times 32-byte output
  blocks) at `PBKDF2_MAX_ITERATIONS`, not iterations alone. 32-byte
  outputs, the SCRAM case, are unaffected.
- COSE Ed25519 keys of small order are refused.
- `preset-minimal` includes `zeroize`.

### Changed in 1.7.0 (no API change)

- The `otp` feature no longer pulls AWS-LC: HMAC-SHA1 is crypt-io's own
  HMAC over `sha1`. Same functions, same codes. `otp` still turns on
  `std`.
- `Tag` equality, the HMAC checks and the OTP checks share a faster
  constant-time compare (about 15 times faster for a 16-byte tag).

### Added in 1.12.0 (covered by the same promise)

- Feature `kex-x25519-pure`: the `kex` module. `X25519SecretKey`
  (`generate`, `from_bytes`, `to_bytes`, `public_key`,
  `diffie_hellman`), `X25519PublicKey` (`from_bytes`, `as_bytes`,
  `to_bytes`, `From<[u8; 32]>`), `X25519SharedSecret` (`as_bytes`),
  `Role`, `Handshake` (`new`, `with_secret`, `public_key`, `role`,
  `finish`), `SessionKeys` (`send_key`, `receive_key`, `session_id`),
  and the constants `X25519_KEY_LEN` and `MIN_PSK_LEN`.
- X25519 output is RFC 7748 exactly. The handshake derivation (label
  `crypt-io kex x25519-psk v1`, documented in `docs/KEX.md`) is frozen:
  the same keys, pre-shared key and context give the same session keys
  and session id on every platform and 1.x release, so both ends of a
  link can run different 1.x versions. A new derivation would get a new
  label and its own API.

### Added in 1.11.0 (covered by the same promise)

- Feature `aead-aes-gcm-siv`: `aead::AesGcmSiv` (`new`, `seal`,
  `seal_into`, `open`, `open_into`, `Debug`) and
  `aead::AES_GCM_SIV_NONCE_LEN` / `AES_GCM_SIV_TAG_LEN`.
- Output is RFC 8452 exactly (`ciphertext || tag`, no header) and
  deterministic: for a given key, nonce, associated data and plaintext,
  `seal` returns the same bytes on every platform, backend and 1.x
  release.
- `aead-all` includes `aead-aes-gcm-siv`.

### Added in 1.10.0 (covered by the same promise)

- `stream::ChunkDecryptor`, `stream::plaintext_len` and (with `std`)
  `stream::StreamReader`: random access into the existing stream
  formats, which do not change.

### Added in 1.9.0 (covered by the same promise)

- Feature `sign-p256-pure`: `sign::EcdsaP256SigningKey` (`generate`,
  `from_bytes`, `from_pkcs8_der`, `to_pkcs8_der`, `to_bytes`,
  `public_key_sec1`, `sign_sha256_fixed`, `Debug`) and
  `sign::P256_SCALAR_LEN`, plus the existing `sign::EcdsaP256PublicKey`
  and the P-256 COSE case in pure Rust.
- Signatures are RFC 6979 deterministic: for a given key and message,
  `sign_sha256_fixed` returns the same 64 bytes in every 1.x release.
  `to_pkcs8_der` keeps its 138-byte layout.
- `EcdsaP256PublicKey` gives the same answer on both backends for every
  key and signature, and `from_pkcs8_der` accepts what AWS-LC's reader
  accepts; a difference is a bug. With `sign-p256` also on, AWS-LC
  checks and the pure-Rust code signs.

### Added in 1.8.0 (covered by the same promise)

- Feature `sign-ed25519-pure`: the existing `sign::Ed25519SigningKey`,
  `sign::Ed25519PublicKey` and Ed25519 COSE keys in pure Rust. No new
  types or functions. Both backends give the same answer for every
  input (keys, PKCS#8 documents, signatures, checks, errors); a
  difference between them is a bug. With `sign-ed25519` also on,
  AWS-LC is used.
- `Ed25519PublicKey::from_bytes` is documented as it behaves on both
  backends: it takes any 32 bytes, and a key that is not a point or not
  canonically encoded fails every check.

### Deprecated in 1.1.0 (kept for all of 1.x)

- `mac::hmac_sha256_verify`, `mac::hmac_sha512_verify`,
  `mac::blake3_keyed_verify`, `kdf::argon2_verify`. Use the
  `*_check` functions. They return `Ok(false)` / `false` on a
  mismatch, so `verify(..)?;` accepts forgeries.

<hr>

## MSRV policy

- **1.0 MSRV is Rust 1.85** (edition 2024).
- **1.x will not raise MSRV without a minor version bump.** Within
  a given minor (e.g. `1.3.x`), every patch release keeps the
  same MSRV as the minor's `.0` release.
- **MSRV raises are minor-version events**, not patch. If you pin
  `crypt-io = "=1.3.0"` you'll never see an MSRV change without
  opting in.
- **A feature added later may need a newer Rust** when its
  dependencies leave no choice; the crate's MSRV and every existing
  feature stay where they are. So far: `sign-p256-pure` (1.9.0) needs
  Rust 1.87, because the `crypto-bigint` releases that fix
  RUSTSEC-2026-0387 do.

<hr>

## Wire format guarantees

- **Stream-encrypt wire formats** ([`FILE_FORMAT.md`](FILE_FORMAT.md))
  are frozen for the 1.x series. A file encrypted by 1.0.0
  decrypts cleanly with 1.x.y for any x ≥ 0, y ≥ 0, and a v2
  file written by 1.1 decrypts with every later 1.x. New formats
  use a new version byte, which older readers reject.
- **Single-shot AEAD wire format** (`nonce || ciphertext || tag`)
  is frozen — ChaCha20-Poly1305 and AES-256-GCM use a 12-byte
  nonce, XChaCha20-Poly1305 a 24-byte nonce, all a 16-byte tag.
  Algorithm choice is **not** stored in these bytes; callers are
  responsible for routing ciphertexts to the right algorithm, or
  use the sealed format.
- **Sealed single-shot format** (1.1.0;
  `0x01 || algorithm || nonce || ciphertext || tag`) is frozen.
- **AES-256-GCM-SIV output** (1.11.0, `AesGcmSiv`) is RFC 8452
  `ciphertext || tag` with no header or nonce, and is frozen.
- **The `kex` handshake derivation** (1.12.0) is frozen, as above.
- **Argon2id PHC string format** is whatever the upstream
  `password-hash` crate emits — currently
  `$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`. This is
  interoperable with every other Argon2id implementation; we
  don't change it.

<hr>

## What can change in 1.x

- **New `Algorithm` variants** — e.g. XChaCha20-Poly1305 (longer
  nonce), AES-256-SIV (nonce-misuse-resistant). Existing
  variants keep their semantics.
- **New `Error` variants** — for new failure modes in newly
  added algorithms. Both `Error` and `Algorithm` are
  `#[non_exhaustive]`; match sites must include a wildcard arm.
- **New module surface** — e.g. `kdf::scrypt`, `mac::cmac_aes`
  if there's demand.
- **New `*_into` / `*_with_aad` variants** — additive ergonomics.
- **Performance** — `1.x.0` may improve throughput, allocation
  count, or memory usage. Will not reduce them.
- **Tighter resource limits on untrusted input** — a minor release
  may lower a default cap (Argon2 or PBKDF2 cost, buffer sizes) when
  the old one let hostile input cost too much. Each change is listed
  in the release notes with the setting that restores the old
  behaviour, where one exists.
- **Dependency versions** — minor bumps of upstream RustCrypto
  crates may land in patch releases (they're security-relevant
  and version-pinning would block urgent fixes). Major bumps of
  RustCrypto crates are minor-version events.

<hr>

## What requires a 2.0

- Removing any method listed in [§ The Frozen Surface](#the-frozen-surface).
- Renaming any item listed there.
- Changing the wire format of single-shot AEAD or stream encrypt.
- Changing the meaning of any `Error` variant (re-using the same
  variant for a different failure mode).
- Changing the default `Algorithm` (currently `ChaCha20Poly1305`).
- Removing an algorithm.
- Removing a Cargo feature flag.
- Removing a default feature.
- Raising MSRV beyond what the user expects from the documented
  policy.

<hr>

## Migration policy

- **1.x → 1.x+1** is always cargo-update-safe.
- **1.x → 2.x** ships with a `MIGRATION.md` document. Breaking
  changes are documented item-by-item; mechanical replacements
  (e.g. `Method::a → Method::b`) are spelled out; rationale is
  given for every removal. The current `1.x` line will receive
  security patches for **at least 12 months** after the `2.0`
  release.

<hr>

## How this contract is enforced

- **`cargo-semver-checks`** is run against the last published
  release before every release. A patch release must report "no
  semver update required".
- **The CI matrix** builds and tests on Rust 1.85 (the MSRV,
  declared as `rust-version` in `Cargo.toml`) and on stable, on
  Linux, macOS and Windows. Bumping MSRV without bumping the
  minor version is a contract violation.
- **The `tests/into_apis.rs`, `tests/stream.rs` and
  `tests/kat.rs` suites** lock in the wire-format invariants.
  `tests/kat.rs` decrypts frozen stream bytes produced from the
  raw upstream primitives, so any change that breaks
  cross-version decrypt fails the gate.

<hr>

<sub>crypt-io 1.0 stability contract — Copyright (c) 2026 James Gober. Apache-2.0 OR MIT.</sub>
