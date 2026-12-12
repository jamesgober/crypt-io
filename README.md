<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>crypt-io</b>
    <br>
    <sub>
        <sup>ENCRYPTION SUITE FOR RUST</sup>
    </sub>
</h1> 

<p align="center">
    <a href="https://crates.io/crates/crypt-io"><img src="https://img.shields.io/crates/v/crypt-io.svg" alt="Crates.io"></a>
    <a href="https://crates.io/crates/crypt-io"><img alt="downloads" src="https://img.shields.io/crates/d/crypt-io.svg?color=0099ff"></a>
    <a href="https://docs.rs/crypt-io"><img src="https://docs.rs/crypt-io/badge.svg" alt="Documentation"></a>
    <a href="https://github.com/jamesgober/crypt-io/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/jamesgober/crypt-io/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md" title="MSRV"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
</p>

<p align="center">
    <b>AEAD encryption, hashing, message authentication, key derivation, signatures and key exchange for Rust</b>
    <br>
    <i>Algorithm-agile. RustCrypto-backed primitives. Simple API. REPS-disciplined.</i>
</p>

<br>

<p>
    <strong>crypt-io</strong> is a focused encryption library that wraps battle-tested cryptographic primitives (from RustCrypto and the BLAKE3 team) behind a clean, hard-to-misuse API. Built from the ground up with REPS discipline, algorithm agility, and tight portfolio integration (<code>mod-rand</code> for CSPRNG nonces), it targets the symmetric-crypto needs that <i>most</i> applications actually have: encrypt some data, hash some data, authenticate a tag, derive a key.
</p>

<p>
    Unlike monolithic crypto crates that try to be everything, <strong>crypt-io</strong> stays focused. No asymmetric encryption, no PGP, no TLS — those are different problems best solved by purpose-built crates. Signatures (Ed25519, RSA) are available behind opt-in features since 1.3.0, and X25519 key exchange since 1.12.0. <strong>crypt-io</strong> is the foundation primitive that handles the 95% case with a clean API where the easy path is also the secure path: constant-time verification for MACs, fresh nonces per call for AEAD, redaction-clean errors, and a hash module that deliberately won't let you accidentally use a raw hash as a MAC.
</p>

<hr>

## Installation

```toml
[dependencies]
crypt-io = "1"
```

Or:

```bash
cargo add crypt-io
```

**MSRV:** Rust 1.85 (edition 2024). Older toolchains will not build. One exception: the `sign-p256-pure` feature (1.9.0) needs Rust 1.87. With an MSRV-aware resolver (edition 2024 / resolver 3) Cargo picks compatible versions by itself. In a workspace that still uses resolver 2 on Rust 1.85 to 1.87, run `cargo update -p sha2 --precise 0.11.0` (`sha2` 0.11.1 needs 1.88).

**`no_std`:** since 1.1.0, `default-features = false` builds as `no_std` + `alloc`; add the `getrandom` feature for anything that needs fresh randomness. See [`docs/PLATFORM-NOTES.md`](docs/PLATFORM-NOTES.md#no_std-110).

<hr>

## Quick start

### AEAD round-trip

```rust
use crypt_io::Crypt;

let key = [0u8; 32];                  // your 256-bit key
let crypt = Crypt::new();             // ChaCha20-Poly1305 by default

let ciphertext = crypt.encrypt(&key, b"plaintext data")?;
let recovered  = crypt.decrypt(&key, &ciphertext)?;
assert_eq!(&*recovered, b"plaintext data");
# Ok::<(), crypt_io::Error>(())
```

### AES-256-GCM (when you want hardware acceleration)

```rust
use crypt_io::Crypt;

let key = [0u8; 32];
let crypt = Crypt::aes_256_gcm();     // requires `aead-aes-gcm` (default-on)

let ciphertext = crypt.encrypt(&key, b"hello AES")?;
let recovered  = crypt.decrypt(&key, &ciphertext)?;
# Ok::<(), crypt_io::Error>(())
```

### XChaCha20-Poly1305, sealed buffers and fresh keys

```rust
use crypt_io::{generate_key, Algorithm, Crypt};

let key = generate_key()?;                    // 32 random bytes, wiped on drop
let crypt = Crypt::xchacha20_poly1305();      // 24-byte nonces: no 2^32-message limit

// `seal` records the format version and algorithm in the output, so
// `open` works whatever algorithm wrote it.
let sealed = crypt.seal(&*key, b"record")?;
assert_eq!(Crypt::sealed_algorithm(&sealed)?, Algorithm::XChaCha20Poly1305);
let record = Crypt::new().open(&*key, &sealed)?;
# Ok::<(), crypt_io::Error>(())
```

### One key, many messages (1.6.0)

```rust
use crypt_io::Crypt;

let key = [0x42u8; 32];
let keyed = Crypt::new().keyed(&key)?;        // key set up once
for record in [&b"a"[..], b"b", b"c"] {
    let ct = keyed.encrypt(record)?;          // same bytes as Crypt::encrypt
    assert_eq!(keyed.decrypt(&ct)?, record);
}
# Ok::<(), crypt_io::Error>(())
```

`KeyedCrypt` skips the per-call key setup (AES key expansion, GHASH key), which is most of the cost of a short message. Its `open` accepts only buffers sealed under its own algorithm. For more speed, the `aead-aws-lc` feature runs ChaCha20-Poly1305 and AES-256-GCM on AWS-LC with the same bytes on the wire (it needs a C compiler; see [`docs/API.md`](docs/API.md#cargo-features)).

### Hashing

```rust
use crypt_io::hash;

let digest = hash::blake3(b"the quick brown fox");   // [u8; 32]
let sha256 = hash::sha256(b"the quick brown fox");   // [u8; 32]
let sha512 = hash::sha512(b"the quick brown fox");   // [u8; 64]
let xof    = hash::blake3_long(b"input", 128);       // Vec<u8>, 128 bytes
```

### MAC with a constant-time check

```rust
use crypt_io::mac;

let key  = b"shared secret";
let data = b"message to authenticate";

let tag = mac::hmac_sha256(key, data)?;
mac::hmac_sha256_check(key, data, &tag)?;   // Err(AuthenticationFailed) on a mismatch
// Never `tag == expected_tag` on arrays: use `*_check`, or wrap the tag in `crypt_io::Tag`.
# Ok::<(), crypt_io::Error>(())
```

> **Use `*_check`, not `*_verify`.** The 1.0 functions `hmac_sha256_verify`, `hmac_sha512_verify` and `argon2_verify` return `Ok(false)` on a mismatch, so `verify(..)?;` compiles and accepts forged tags and wrong passwords. They are deprecated since 1.1.0; the `*_check` replacements return an error instead.

BLAKE3 keyed mode, with a typed key:

```rust
use crypt_io::mac;

let key = [0x42u8; 32];
let tag = mac::blake3_keyed(&key, b"message");
mac::blake3_keyed_check(&key, b"message", &tag)?;
# Ok::<(), crypt_io::Error>(())
```

### Streaming (large or chunked inputs)

```rust
use crypt_io::hash::Blake3Hasher;

let mut h = Blake3Hasher::new();
h.update(b"first chunk ");
h.update(b"second chunk");
let digest = h.finalize();
```

### Key derivation

Deriving a subkey from a master:

```rust
use crypt_io::kdf;

let master = [0x42u8; 32];
let session_key = kdf::hkdf_sha256_zeroizing(&master, Some(b"salt"), b"app:session:v1", 32)?;
assert_eq!(session_key.len(), 32);                    // wiped when dropped (1.6.0)
# Ok::<(), crypt_io::Error>(())
```

Hashing a password (Argon2id, OWASP-recommended defaults):

```rust,no_run
use crypt_io::kdf;

let phc = kdf::argon2_hash(b"correct horse battery staple")?;
kdf::argon2_check(&phc, b"correct horse battery staple")?;   // Err(AuthenticationFailed) if wrong
# Ok::<(), crypt_io::Error>(())
```

The PHC string's variant and costs are checked against a limit before any work is done (by default at most 256 MiB, and memory times passes at most 1 GiB); use `kdf::argon2_check_with_policy` with an `Argon2Policy` to raise or lower those limits. `kdf::argon2_hash_with_params` refuses parameters below the OWASP minimums.

PBKDF2-HMAC-SHA256 where a protocol fixes it, such as SCRAM-SHA-256 (feature `kdf-pbkdf2`, pure Rust, 1.3.0):

```rust,ignore
use crypt_io::kdf;

let mut salted_password = [0u8; 32];
kdf::pbkdf2_hmac_sha256(b"pencil", &salt, 4096, &mut salted_password)?;   // iterations x blocks at most kdf::PBKDF2_MAX_ITERATIONS
```

### Encrypt a file

```rust,no_run
use crypt_io::Algorithm;
use crypt_io::stream;

let key = [0u8; 32];
stream::encrypt_file("input.bin", "output.enc", &key, Algorithm::ChaCha20Poly1305)?;
stream::decrypt_file("output.enc", "decrypted.bin", &key)?;
# Ok::<(), crypt_io::Error>(())
```

Chunked AEAD with the STREAM construction — works for files of any size, detects tampering / truncation / reordering. `decrypt_file` writes to a temporary file and only renames it into place once the whole stream has been authenticated. For in-memory streaming (network sockets, buffered I/O), use `StreamEncryptor` / `StreamDecryptor` directly; their `update` output is not end-authenticated until `finalize` returns `Ok`.

### Read part of an encrypted file (1.10.0)

```rust,no_run
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use crypt_io::stream::StreamReader;

let key = [0u8; 32];
let mut reader = StreamReader::new(&key, File::open("output.enc")?)?;
let total = reader.plaintext_len();          // checked against the final chunk

reader.seek(SeekFrom::Start(1_000_000))?;    // e.g. Range: bytes=1000000-1000099
let mut part = [0u8; 100];
reader.read_exact(&mut part)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

`StreamReader` decrypts only the chunks a read lands in, so serving a byte range costs one or two chunks, not the whole file. It works on any stream, with the same guarantees: a chunk only opens at its own position, and a file that was cut short or padded fails when the reader is opened. Without `std`, `ChunkDecryptor` opens one chunk at a time and `stream::plaintext_len` gives the plaintext length from the file length alone. Neither of those checks the length for you: the length of a stored file is whatever is on disk, so open the final chunk before you send a length or any bytes.

### Same input, same bytes: AES-256-GCM-SIV (1.11.0)

```rust
use crypt_io::aead::AesGcmSiv;                 // feature `aead-aes-gcm-siv`

let siv = AesGcmSiv::new(&[0x42; 32]);
let nonce = [0u8; 12];                         // yours to pick, e.g. from a record id
let sealed = siv.seal(&nonce, b"record 17", b"audit entry")?;
assert_eq!(sealed, siv.seal(&nonce, b"record 17", b"audit entry")?);
let entry = siv.open(&nonce, b"record 17", &sealed)?;
assert_eq!(&entry[..], b"audit entry");
# Ok::<(), crypt_io::Error>(())
```

AES-256-GCM-SIV ([RFC 8452](https://datatracker.ietf.org/doc/html/rfc8452)) takes the nonce from you, and the same key, nonce, associated data and plaintext give the same bytes on every machine. Use it when several places must produce identical ciphertext (replicas, a replayed log), or when nonces can repeat (ids reused after a restore from backup): a repeated nonce only shows whether two messages were equal, it does not expose the key or the plaintext. The output is plain RFC 8452, `ciphertext || tag`, and stays that way for all of 1.x. Pure Rust, AES-NI / ARMv8 when the CPU has them, and no `std` or random source needed.

### Wiping secrets

```rust
let mut token = *b"session token";
crypt_io::wipe(&mut token);                  // every byte is now zero

let mut body = b"response body".to_vec();
crypt_io::wipe_vec(&mut body);               // zeroes the whole capacity, length 0
assert!(body.is_empty());
```

With the default `zeroize` feature the writes are volatile, so the compiler cannot drop them. Both functions work without `std` (`default-features = false, features = ["zeroize"]`). New in 1.2.0.

### Signatures (opt-in, 1.3.0; checks 1.4.0; P-256 and passkeys 1.5.0; pure-Rust Ed25519 1.8.0; P-256 signing 1.9.0)

```toml
[dependencies]
crypt-io = { version = "1.9", features = ["sign-ed25519", "sign-rsa", "sign-p256"] }
```

```rust,ignore
use crypt_io::sign::{Ed25519PublicKey, Ed25519SigningKey, RsaPublicKey, RsaSigningKey};

// Ed25519 (RFC 8032): DKIM ed25519-sha256, JOSE EdDSA.
let key = Ed25519SigningKey::from_pkcs8_der(&pkcs8_der)?;
let signature: [u8; 64] = key.sign(message);
let dns_p_value: [u8; 32] = key.public_key();

// RSA PKCS#1 v1.5 with SHA-256, 2048 to 8192 bits: DKIM rsa-sha256, JOSE RS256.
let rsa = RsaSigningKey::from_pkcs1_der(&pkcs1_der)?;    // or from_pkcs8_der
let signature: Vec<u8> = rsa.sign_pkcs1v15_sha256(message)?;
let spki: &[u8] = rsa.public_key_der();                  // SubjectPublicKeyInfo

// Checking (1.4.0). A forged signature is Err(AuthenticationFailed).
Ed25519PublicKey::from_bytes(&dns_p_value)?.check(message, &signature)?;
let verifier = RsaPublicKey::from_der(spki)?;            // 2048 to 8192 bits
verifier.check_pkcs1v15_sha256(message, &rsa_signature)?;
// DKIM verifiers must still accept 1024-bit keys (RFC 8301):
let legacy = RsaPublicKey::from_der_allow_1024(&dkim_p)?;

// Passkeys (1.5.0): the stored COSE credential key, ES256 / EdDSA / RS256.
let passkey = crypt_io::sign::CosePublicKey::from_cose_key(&credential_public_key)?;
passkey.check(&authenticator_data_and_client_data_hash, &assertion_signature)?;
```

Ed25519 only, with no C compiler (static musl binaries, `no_std` targets):

```toml
[dependencies]
crypt-io = { version = "1.9", features = ["sign-ed25519-pure"] }
```

`sign-ed25519-pure` (1.8.0) gives the same `Ed25519SigningKey` and `Ed25519PublicKey` in pure Rust, over `ed25519-dalek`. Every input gets the same answer as on AWS-LC: the same keys and PKCS#8 documents, the same signatures, the same checks and errors. Signing is constant time and the seed is wiped on drop. On Linux x86-64 it signs in about 10 µs (AWS-LC 4.5 µs) and checks in about 21 µs (AWS-LC 20 µs). If `sign-ed25519` is also on, AWS-LC is used.

P-256 signing, for Web Push (VAPID, RFC 8292) and JOSE `ES256`, also with no C compiler:

```toml
[dependencies]
crypt-io = { version = "1.9", features = ["sign-p256-pure"] }   # needs Rust 1.87
```

```rust,ignore
use crypt_io::sign::EcdsaP256SigningKey;

// Once: make the VAPID key and store it.
let key = EcdsaP256SigningKey::generate()?;
let stored = key.to_pkcs8_der();                  // PKCS#8, wiped on drop

// Per push: an ES256 JWT signed with it, and the public key.
let key = EcdsaP256SigningKey::from_pkcs8_der(&stored)?;
let jwt = format!("{}.{}", b64url(br#"{"typ":"JWT","alg":"ES256"}"#), b64url(&claims));
let signature: [u8; 64] = key.sign_sha256_fixed(jwt.as_bytes());   // r || s
let authorization = format!(
    "vapid t={jwt}.{}, k={}",
    b64url(&signature),
    b64url(&key.public_key_sec1()),               // 65 bytes, 0x04 || x || y
);
```

`sign-p256-pure` (1.9.0, needs Rust 1.87) adds `EcdsaP256SigningKey` and gives the same `EcdsaP256PublicKey` as `sign-p256`, in pure Rust over the RustCrypto `p256` crate. Signatures are deterministic (RFC 6979), signing is constant time, and the private key is wiped on drop. Keys load from PKCS#8 or the raw 32-byte scalar (a JWK `d`). The checks accept the same keys and signatures as AWS-LC. With `std` it signs in about 42 µs on Linux and Windows x86-64 and checks in about 120 µs (AWS-LC checks in 28 µs). If `sign-p256` is also on, AWS-LC checks and the pure-Rust code signs.

### One-time passwords (opt-in, 1.5.0)

```rust,ignore
use crypt_io::otp;

let code = otp::totp(&secret, unix_seconds, 6)?;                    // what the app shows
let step = otp::totp_check(&secret, "492039", unix_seconds, 6, 1)?;  // ±30 s; store `step`
```

HOTP (RFC 4226) and TOTP (RFC 6238) with HMAC-SHA1, which every authenticator app uses (feature `otp`; pure Rust since 1.7.0, before that AWS-LC). Checks are constant time and return the matched step, so a replay guard is one comparison. HMAC-SHA1 is legacy and exists only in this module. Secrets must be at least 16 bytes (128 bits, as RFC 4226 requires); older 10-byte (80-bit) enrolments are refused on purpose, so re-enrol those users.

The signing features (except `sign-ed25519-pure` and `sign-p256-pure`) and `aead-aws-lc` use AWS-LC (through `aws-lc-rs`, the backend tls-net uses), which is C and assembly: they need a C compiler, and on Windows x86-64 either NASM or the `prebuilt-nasm` feature. The first build takes about 15 to 25 seconds longer. The default build does not include them and stays pure Rust. Private keys are cleansed when dropped, `Debug` never prints them, and RSA keys below 2048 bits are refused.

### Key exchange: X25519 with a pre-shared key (opt-in, 1.12.0)

```rust,ignore
use crypt_io::kex::{Handshake, Role};

let hs = Handshake::new(Role::Initiator)?;              // fresh X25519 key for this connection
send(hs.public_key().as_bytes());                       // 32 bytes to the peer
let keys = hs.finish(&peer_public, &psk, b"media link v1")?;
// keys.send_key() seals what you send, keys.receive_key() opens what you get
```

For two services that already share a secret and want forward secrecy on the link: if the shared secret leaks later, recorded traffic stays sealed. Each side makes a fresh X25519 key per connection, and the X25519 result and the shared secret go through HKDF-SHA256 into one key per direction, bound to both public keys and to a context string that names your protocol. The first message sealed under the new keys proves the peer has the same shared secret. Plain X25519 (RFC 7748) is there too (`X25519SecretKey::diffie_hellman`). Low-order peer keys are refused, and keys are wiped on drop. Feature `kex-x25519-pure`: pure Rust over `curve25519-dalek`, no C compiler, no `std`. See [`docs/KEX.md`](docs/KEX.md) for the details and the plan for a post-quantum hybrid with ML-KEM-768.

### Usage limits

- **Single-shot ChaCha20-Poly1305 / AES-256-GCM:** at most 2^32 messages per key (random 96-bit nonces). Use XChaCha20-Poly1305 above that.
- **Streams and files:** no practical limit per key with stream format v2, the default since 1.1.0 (each stream gets its own subkey). Format v1, written by 1.0.x, is limited to about 2^12 (4,096) streams per key. crypt-io 1.0.x cannot read v2; see [`docs/FILE_FORMAT.md`](docs/FILE_FORMAT.md).

See [`docs/SECURITY.md`](docs/SECURITY.md#known-caveats) for the numbers behind these limits.

See [`docs/API.md`](docs/API.md) for the full reference.

<hr>

## Design philosophy

**crypt-io** is intentionally focused:

- **Symmetric crypto first,** done well; signatures behind opt-in features.
- **No reinvention.** Primitives come from RustCrypto and BLAKE3 (battle-tested, widely audited), and from AWS-LC and `ed25519-dalek` for the opt-in signatures.
- **Simple API.** Encrypt in two lines. Hash in one. The easy path is the secure path.
- **Algorithm agility.** ChaCha20-Poly1305 by default, AES-256-GCM when you want hardware acceleration, XChaCha20-Poly1305 for very high message counts. Same `Crypt` API either way. AES-256-GCM-SIV (opt-in) when the same input must give the same bytes.
- **Constant-time discipline.** MAC checks use upstream constant-time comparators, never `==`, and `Tag` makes `==` constant-time when you compare tags yourself.
- **Hash ≠ MAC.** `Blake3Hasher` has no `with_key`. The only way to produce a keyed tag is through the `mac` module. This separation is deliberate.
- **Redaction-clean errors.** No variant of `Error` ever contains key material, plaintext, ciphertext, nonces, or tag bytes.
- **REPS-disciplined.** Every commit passes `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features`, and `cargo doc` with `-D warnings`.

What we explicitly do NOT do:

- Implement crypto primitives from scratch (use battle-tested upstreams)
- Asymmetric encryption and key exchange (RSA-OAEP, ECDH, X25519)
- PGP/GPG (use `sequoia-openpgp`)
- TLS (use `rustls`)
- Random number generation (use `mod-rand`)
- UUID generation (use `id-forge`)
- Key storage (use `key-vault`)

<hr>

## When to use crypt-io

**Good fit:**

- Encrypting data for storage (databases, file systems, caches)
- Encrypting API tokens or session data
- Authenticating messages, audit logs, signed records
- Hashing for integrity checks, fingerprinting, content-addressed storage
- HMAC signatures for outgoing requests (AWS SigV4, JWT HS256/HS512, webhooks)
- DKIM and JWT signing with Ed25519 or RSA, and SCRAM-SHA-256 client authentication (PBKDF2)
- Forward-secret keys for service-to-service links that share a secret (X25519 + pre-shared key)
- Composing with `key-vault` for in-memory key handling

**Wrong fit:**

- TLS connections — use [`rustls`](https://crates.io/crates/rustls)
- OpenPGP interop — use [`sequoia-openpgp`](https://crates.io/crates/sequoia-openpgp)
- Full handshake protocols with identity keys (Noise, TLS) — use [`snow`](https://crates.io/crates/snow) or [`rustls`](https://crates.io/crates/rustls)
- Random number generation — use [`mod-rand`](https://crates.io/crates/mod-rand)

<hr>

## Performance

Measured on a reference machine (AMD Ryzen 9 9950X3D, AES-NI + SHA-NI + AVX-512, WSL2 Ubuntu, Rust 1.85.0). Full methodology + per-suite tables in [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

| Operation                                    | Target     | Measured   | Status |
|----------------------------------------------|-----------:|-----------:|:---:|
| ChaCha20-Poly1305 encrypt, 1 KiB             | < 2 µs     | 1.72 µs    | ✅ |
| AES-256-GCM encrypt, 1 KiB (HW accel)        | < 1 µs     | 944 ns     | ✅ |
| BLAKE3 hash, 1 KiB                           | < 500 ns   | 1.07 µs    | ⚠️ revised |
| BLAKE3 hash, 64 KiB                          | —          | 11.24 GiB/s| ✅ |
| SHA-256 hash, 1 KiB (SHA-NI)                 | < 2 µs     | 426 ns     | ✅ |
| HMAC-SHA256, 1 KiB                           | < 3 µs     | 565 ns     | ✅ |
| HKDF-SHA256, 32-byte output                  | < 5 µs     | 304 ns     | ✅ |
| Argon2id, default params                     | ~100 ms    | ~9 ms (Zen 5 too fast — tune `t_cost`) | ⚠️ |
| Stream encrypt, 1 MiB plaintext              | > 1 GiB/s  | 932-999 MiB/s | ⚠️ marginal |

Reproduce: `cargo bench --all-features` (numbers vary by hardware — see PERFORMANCE.md for the portable analysis).

<hr>

## Documentation

- [`docs/API.md`](docs/API.md) — complete public-API reference.
- [`docs/STABILITY-1.0.md`](docs/STABILITY-1.0.md) — what the 1.0 contract freezes, the MSRV policy, what can change in 1.x vs 2.0.
- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model, algorithm rationale, vulnerability reporting.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — module layout, algorithm dispatch, dependency rationale.
- [`docs/PLATFORM-NOTES.md`](docs/PLATFORM-NOTES.md) — hardware acceleration per platform + cross-compile guide.
- [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) — measured throughput, contract-check matrix, parameter-choice guidance.
- [`docs/KEX.md`](docs/KEX.md) — the X25519 handshake: derivation, reasoning, and the ML-KEM-768 hybrid plan.
- [`docs/FILE_FORMAT.md`](docs/FILE_FORMAT.md) — stream (v1, v2) and sealed wire format specs, with test vectors.
- [`CHANGELOG.md`](CHANGELOG.md) — per-version Added / Changed / Security entries.
- [`docs/release/`](docs/release) — per-release notes (`v0.2.0.md`, `v0.3.0.md`, …, `v1.12.0.md`).

<hr>

## Standards

- **REPS** (Rust Efficiency & Performance Standards) governs every decision. See [`REPS.md`](REPS.md).
- **MSRV:** Rust 1.85.
- **Edition:** 2024.
- **Cross-platform:** Linux, macOS, Windows (CI matrix on stable + MSRV).

<hr>

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

<!-- FOOT COPYRIGHT
################################################# -->
<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>JAMES GOBER.</strong></sup>
</div>
