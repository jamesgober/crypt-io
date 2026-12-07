<h1 align="center" id="top">
  <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg"><br>
  <b>crypt-io</b>
  <br><sub><sup>PERFORMANCE</sup></sub>
</h1>

<p align="center">
    <i>Measured throughput for the operations in <code>crypt-io</code> on
    the reference machine documented below. The TL;DR table was measured
    on 0.8 to 1.3 (each row says where it is newer); later sections
    compare each release with the one before. Reproduce locally with
    <code>cargo bench --all-features</code>.</i>
</p>

<hr>

## TL;DR

Numbers below are for the **`_into` zero-allocation paths** introduced
in 0.10.0 where they apply (AEAD encrypt, stream encrypt). The
allocating paths (`encrypt`, `update`) are slower at large sizes
because of the per-call `Vec` allocation; the 0.10.0 `_into`
variants take a caller-supplied buffer and run with zero
steady-state allocations.

| Operation | Algorithm | Throughput @ 1 KiB | Throughput @ 64 KiB | @ 1 MiB |
|---|---|---|---|---|
| AEAD `encrypt_into` | ChaCha20-Poly1305 | 590 MiB/s | **1.51 GiB/s** | **1.45 GiB/s** |
| AEAD `encrypt_into` | AES-256-GCM       | 1.18 GiB/s | **1.63 GiB/s** | **1.59 GiB/s** |
| AEAD decrypt | ChaCha20-Poly1305 | 627 MiB/s | **1.48 GiB/s** | 1.49 GiB/s |
| AEAD decrypt | AES-256-GCM       | 1.27 GiB/s | **1.59 GiB/s** | 1.60 GiB/s |
| Hash         | BLAKE3            | 914 MiB/s | **11.24 GiB/s** | 11.83 GiB/s |
| Hash         | SHA-256 (SHA-NI)  | 2.24 GiB/s | 2.49 GiB/s | 2.45 GiB/s |
| Hash         | SHA-512           | 968 MiB/s | 1.11 GiB/s | 1.05 GiB/s |
| MAC          | HMAC-SHA256       | 1.69 GiB/s | 2.43 GiB/s | 2.50 GiB/s |
| MAC          | HMAC-SHA512       | 709 MiB/s | 1.02 GiB/s | 1.03 GiB/s |
| MAC          | BLAKE3 keyed      | 990 MiB/s | **11.74 GiB/s** | 11.57 GiB/s |
| KDF          | HKDF-SHA256 (32 B output) | 304 ns | — | — |
| KDF          | HKDF-SHA512 (32 B output) | 1.06 µs | — | — |
| KDF          | Argon2id (OWASP defaults) | ~9 ms / hash | — | — |
| KDF          | Argon2id (test params) | 8.2 µs / hash | — | — |
| KDF          | PBKDF2-HMAC-SHA256, 4,096 iterations (1.3.0) | 265 µs | — | — |
| KDF          | PBKDF2-HMAC-SHA256, 600,000 iterations (1.3.0) | 38.9 ms | — | — |
| Sign         | Ed25519, 32 B message (Linux) | 4.8 µs | — | — |
| Sign         | RSA-2048 PKCS#1 v1.5 SHA-256 (Linux) | 192 µs | — | — |
| Check        | Ed25519, 32 B message (Linux, 1.4.0) | 23 µs | — | — |
| Check        | RSA-2048 PKCS#1 v1.5 SHA-256 (Linux, 1.4.0) | 22 µs | — | — |
| Stream `_into` | ChaCha20-Poly1305 | — | — | **1.40 GiB/s** |
| Stream `_into` | AES-256-GCM | — | — | **1.54 GiB/s** |

### 0.10.0 wrapping-overhead close: allocating vs `_into`

| Operation @ 1 MiB | Allocating (0.9.0) | `_into` (0.10.0) | Speedup |
|---|---:|---:|---:|
| `Crypt::encrypt` ChaCha20-Poly1305 | 1.05 GiB/s | **1.45 GiB/s** | **+38%** |
| `Crypt::encrypt` AES-256-GCM       | 1.08 GiB/s | **1.59 GiB/s** | **+47%** |
| `StreamEncryptor` ChaCha20-Poly1305 | 932 MiB/s | **1.40 GiB/s** | **+54%** |
| `StreamEncryptor` AES-256-GCM       | 999 MiB/s | **1.54 GiB/s** | **+55%** |

**Allocations per call** (counting allocator; 0.10.0 measured with
`mod-alloc` over 10,000 iterations, rechecked on 1.6.0):

| Operation | 0.10.0 | Since 1.1.0 |
|---|---:|---:|
| `Crypt::encrypt` (any algo, any size) | 2 | 1 |
| `Crypt::decrypt` | 1 | 1 |
| `Crypt::encrypt_into` / `decrypt_into` (steady state) | **0** | **0** |
| `KeyedCrypt::encrypt_into` / `decrypt_into` (1.6.0, steady state) | | **0** |

The `_into` path is **zero-allocation in the steady state**:
caller-supplied buffer grows once on first call, every subsequent
call reuses the capacity. Stream encrypt now lands cleanly over
the 1 GiB/s contract target for both algorithms at 1 MiB plaintext.

> **Single reference machine.** AES-NI machines without SHA-NI will
> see SHA-256 ~3-5× slower; CPUs without AES-NI fall back to a
> constant-time software path that's ~3-4× slower than the numbers
> above. ChaCha20-Poly1305 and BLAKE3 are SIMD-friendly on any
> modern CPU and don't depend on dedicated crypto instructions.

<hr>

### 1.1.0 against 1.0.1

Measured with an interleaved A/B harness that links 1.0.1 and 1.1.0
into one binary and alternates them for 41 rounds per case (median of
the per-round time ratio), so background load affects both sides
equally. Windows 11, same reference CPU, default features. Below 1.0
means 1.1.0 is faster.

| Case | 1.1.0 / 1.0.1 | Why |
|---|---|---|
| Stream round trip, 1 KiB | 0.21 – 0.29 | Drop wiped the whole 64 KiB buffer capacity; it now wipes only the bytes the buffer ever held. |
| Stream round trip, 16 KiB | 0.69 – 0.75 | Same. |
| `StreamDecryptor::update`, 10 MiB | 0.68 – 0.71 | Output is sized once up front instead of growing. |
| `StreamEncryptor` 1 – 10 MiB | 0.88 – 0.97 | Full chunks are encrypted straight from the input. |
| `Crypt::encrypt`, 64 KiB – 1 MiB | 0.50 – 0.78 | One allocation and no extra copy (was two allocations). |
| `encrypt_into` / `decrypt` / `decrypt_into`, all sizes | 0.98 – 1.02 | Unchanged. |
| `hmac_sha256_check` vs `hmac_sha256_verify` | 0.60 – 0.85 | |
| SHA-512, HMAC-SHA512, BLAKE3, Argon2id | 0.96 – 1.04 | Within noise. |
| SHA-256, 64 B / 1 KiB | 1.12 – 1.24 / 1.04 | About 6 – 18 ns per call: `sha2` 0.11 plus wiping the hash state on drop (`zeroize`). |
| HKDF-SHA256, 32 B | 1.05 – 1.07 | About 20 – 35 ns, same cause. |

The v2 stream key schedule (one HKDF-SHA256 per stream, about
0.3 µs) is included in the stream rows. The small SHA-256 / HKDF cost
comes from the `hmac` 0.13 / `sha2` 0.11 upgrade that 1.1.0 needs to
wipe HMAC state, and from the wiping itself; building with
`default-features = false` and without `zeroize` removes the wiping
part.

## Reference machine

| | |
|---|---|
| **CPU** | AMD Ryzen 9 9950X3D (Zen 5, 16-core, 32-thread, 5.7 GHz boost) |
| **CPU flags** | `aes` (AES-NI), `sha_ni` (SHA-NI), `avx2`, `avx512f`, `avx512vbmi2`, `vaes` |
| **OS** | WSL2 Ubuntu (kernel 6.6.87.2 on Windows 11) |
| **Rust** | `1.85.0` (the MSRV, `rust-version` in `Cargo.toml`) |
| **Build profile** | `[profile.bench]` — `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `debug = true` |
| **Date** | 2026-05-22 |

The Zen 5 chip is generous to both AEADs: AES-NI is full-throughput
on the AES-256-GCM path, and the wide AVX-512 register file gives
BLAKE3 its 11 GiB/s number at 64 KiB.

<hr>

## Methodology

- **Harness:** [`criterion`](https://crates.io/crates/criterion) 0.5 with `harness = false` per the standard pattern.
- **Reps:** 100 samples per benchmark (criterion default), 3 s warm-up.
- **Black-box discipline:** every iteration wraps inputs in `criterion::black_box(...)` so the optimiser doesn't constant-fold the call away.
- **Throughput:** plotted per-byte via `Throughput::Bytes`, so different input sizes can be compared directly.
- **Sizes:** 64 B (short token), 1 KiB (typical row/message), 64 KiB (file chunk / network packet), 1 MiB (bulk transfer chunk). HKDF additionally at 32 / 64 / 128-byte output lengths.
- **Argon2id default-params:** sample size dialed down to 10 (~100 s per group), measurement time extended to 15 s — each iteration is intentionally slow.
- **Argon2id fast-params** (8 KiB / 1 / 1 / 32) — also benched for comparison against unit-test cost (the wrapper has effectively zero overhead vs upstream).

Reproduce:

```bash
cargo bench --all-features                    # all five suites
cargo bench --bench aead --all-features       # just AEAD
cargo bench --bench hash --all-features       # just hashing
cargo bench --bench mac --all-features        # just MAC
cargo bench --bench kdf --all-features        # KDF (slow — Argon2id default)
cargo bench --bench stream --all-features     # streaming
```

Filter further:

```bash
cargo bench --bench aead -- chacha20          # only ChaCha20-Poly1305
cargo bench --bench hash -- blake3            # only BLAKE3
```

<hr>

## AEAD

`Crypt::encrypt` / `Crypt::decrypt` — single-shot AEAD with internal nonce generation, AAD = `&[]`.

### ChaCha20-Poly1305

| Size | Encrypt (ns/iter) | Encrypt throughput | Decrypt (ns/iter) | Decrypt throughput |
|---:|---:|---:|---:|---:|
| 64 B | 1 217 | 50.1 MiB/s | 1 084 | 56.3 MiB/s |
| 1 KiB | 1 724 | 566 MiB/s | 1 558 | 627 MiB/s |
| 64 KiB | 42 229 | **1.45 GiB/s** | 41 155 | **1.48 GiB/s** |
| 1 MiB | 934 130 | 1.05 GiB/s | 655 010 | **1.49 GiB/s** |

ChaCha20 is the safe default on any platform — no hardware
dependency, no timing-side-channel risk. Peaks at 64 KiB chunk
size where the stream cipher's per-call setup is amortised but
the data still fits in L2 cache.

### AES-256-GCM

| Size | Encrypt (ns/iter) | Encrypt throughput | Decrypt (ns/iter) | Decrypt throughput |
|---:|---:|---:|---:|---:|
| 64 B | 334 | 183 MiB/s | 186 | 328 MiB/s |
| 1 KiB | 944 | 1.01 GiB/s | 753 | **1.27 GiB/s** |
| 64 KiB | 39 287 | **1.55 GiB/s** | 38 368 | **1.59 GiB/s** |
| 1 MiB | 901 240 | 1.08 GiB/s | 609 020 | **1.60 GiB/s** |

AES-256-GCM wins decisively at small sizes (~3-5× faster than
ChaCha20-Poly1305 at 64 B) thanks to AES-NI's per-block throughput.
At medium-to-large sizes the two converge — both saturate around
1.5 GiB/s on this machine.

### Contract check

The 1.0 performance contract from the ROADMAP, with the measured
values:

| Operation | Target | Measured | Status |
|---|---:|---:|:---:|
| ChaCha20-Poly1305 encrypt, 1 KiB | < 2 µs | 1.72 µs | ✅ |
| ChaCha20-Poly1305 decrypt, 1 KiB | < 2 µs | 1.56 µs | ✅ |
| AES-256-GCM encrypt, 1 KiB (HW accel) | < 1 µs | 944 ns | ✅ |

<a href="#top">↑ TOP</a>

<hr>

## Hashing

`hash::blake3` / `hash::sha256` / `hash::sha512` — one-shot
fixed-output hashes.

| Size | BLAKE3 | SHA-256 | SHA-512 |
|---:|---:|---:|---:|
| 64 B | 75 ns / **813 MiB/s** | 59 ns / 1005 MiB/s | 126 ns / 486 MiB/s |
| 1 KiB | 1.07 µs / 914 MiB/s | 426 ns / **2.24 GiB/s** | 1.01 µs / 968 MiB/s |
| 64 KiB | 5.43 µs / **11.24 GiB/s** | 24.5 µs / 2.49 GiB/s | 55.1 µs / 1.11 GiB/s |
| 1 MiB | 82.5 µs / **11.83 GiB/s** | 399 µs / 2.45 GiB/s | 927 µs / 1.05 GiB/s |

Two interesting things on this machine:

1. **BLAKE3 at small sizes is setup-cost dominated.** The 1.07 µs at
   1 KiB is dominated by the per-call constant overhead; BLAKE3's
   tree structure only starts paying off once SIMD-parallel
   chunks (1 KiB each internally) fire. At 64 KiB+ the picture
   inverts dramatically — 11.2 GiB/s, ~4.5× faster than SHA-256.
2. **SHA-256 with SHA-NI is fast at small sizes.** Below 1 KiB
   SHA-256 actually beats BLAKE3 on this hardware. If your
   workload is "lots of small hashes" (per-row fingerprints,
   token IDs) and you control the SHA-NI hardware, SHA-256 is
   not unreasonable.

### Contract check

| Operation | Target | Measured | Status |
|---|---:|---:|:---:|
| SHA-256, 1 KiB | < 2 µs | 426 ns | ✅ |
| BLAKE3, 1 KiB | < 500 ns | 1.07 µs | ⚠️ **target revised** |

The < 500 ns BLAKE3 target was set before measurement. On real
hardware BLAKE3's small-input cost is dominated by setup
(`Hasher::new()` initialisation + per-call overhead). At medium-to-
large inputs BLAKE3 dominates — 11+ GiB/s at 64 KiB. The contract
will be updated for 1.0 to reflect the actual shape: BLAKE3 wins
*above* ~4 KiB; SHA-256 wins below on SHA-NI hardware.

<a href="#top">↑ TOP</a>

<hr>

## MAC

`mac::hmac_sha256` / `mac::hmac_sha512` / `mac::blake3_keyed` —
one-shot authentication tags.

| Size | HMAC-SHA256 | HMAC-SHA512 | BLAKE3 keyed |
|---:|---:|---:|---:|
| 64 B | 176 ns / 347 MiB/s | 478 ns / 128 MiB/s | 71 ns / **864 MiB/s** |
| 1 KiB | 565 ns / **1.69 GiB/s** | 1.38 µs / 709 MiB/s | 987 ns / 990 MiB/s |
| 64 KiB | 25.1 µs / 2.43 GiB/s | 60.0 µs / 1.02 GiB/s | 5.20 µs / **11.74 GiB/s** |
| 1 MiB | 390 µs / 2.50 GiB/s | 952 µs / 1.03 GiB/s | 84.4 µs / **11.57 GiB/s** |

HMAC-SHA256 is the universal interop pick (JWT HS256, AWS SigV4,
TLS PRF) and is well-served by SHA-NI on this hardware. BLAKE3
keyed wins at every input size — by ~12× at 64 KiB+ — when
you control both sides of the wire and don't need spec interop.

### Constant-time verify

`*_verify` cost at 1 KiB:

| Algorithm | Cost | Notes |
|---|---:|---|
| `mac::hmac_sha256_verify` | 571 ns | Effectively identical to `hmac_sha256` — verify is "compute + constant-time compare". |
| `mac::blake3_keyed_verify` | 1.06 µs | ~7% overhead over plain `blake3_keyed` (tag-byte CT compare). |

### Contract check

| Operation | Target | Measured | Status |
|---|---:|---:|:---:|
| HMAC-SHA256, 1 KiB | < 3 µs | 565 ns | ✅ |

<a href="#top">↑ TOP</a>

<hr>

## KDF

### HKDF

`kdf::hkdf_sha256` / `kdf::hkdf_sha512` — extract-then-expand
with 4-byte info and 4-byte salt.

| Output length | HKDF-SHA256 | HKDF-SHA512 |
|---:|---:|---:|
| 32 B | **304 ns** | 1.06 µs |
| 64 B | 416 ns | 1.07 µs |
| 128 B | 576 ns | 1.40 µs |

HKDF-SHA256 dominates at the typical 32-byte subkey derivation —
half a microsecond for an entire key-splitting operation,
SHA-NI-accelerated. HKDF-SHA512 is ~3× slower because SHA-512's
64-bit word size is awkward on SHA-NI (which is SHA-256-only on
this CPU).

### Contract check

| Operation | Target | Measured | Status |
|---|---:|---:|:---:|
| HKDF-SHA256, 32-byte output | < 5 µs | 304 ns | ✅ |

### Argon2id

`kdf::argon2_hash` / `kdf::argon2_verify` — password-derived
keys. Two parameter sets:

| Parameter set | Hash cost | Verify cost |
|---|---:|---:|
| `Argon2Params::default()` (OWASP: 19 MiB / 2 / 1 / 32) | **8.9 ms** | 8.9 ms |
| Test params (8 KiB / 1 / 1 / 32) | 8.2 µs | 8.1 µs |

> ⚠️ **OWASP defaults run faster than the design intent on this
> CPU.** The 19 MiB / 2 / 1 parameter set was calibrated for an
> assumed ~100 ms per hash on a "modern CPU". On this Zen 5 chip
> (with DDR5 + huge L3) it runs in ~9 ms — about 11× faster than
> the intended brute-force-resistance budget. **For
> production deployments on modern server hardware, raise
> `t_cost` to 8+ or `m_cost` to 64 MiB+ to maintain the ~100 ms
> target.** Use `kdf::argon2_hash_with_params` to override.

The "test params" set proves the wrapper overhead is negligible
— hash and verify are nearly identical cost, both within
microseconds of the upstream `argon2` crate.

<a href="#top">↑ TOP</a>

### PBKDF2-HMAC-SHA256 (1.3.0)

`kdf::pbkdf2_hmac_sha256`, 32-byte output, `cargo bench --bench
pbkdf2 --features kdf-pbkdf2`. Measured on the reference machine
under Windows 11 (MSVC, Rust 1.99), with other build sessions running
in parallel, so treat the last digit as noise:

| Iterations | Time | Per iteration |
|---:|---:|---:|
| 4,096 (SCRAM-SHA-256 minimum) | 265 µs | 65 ns |
| 600,000 (OWASP 2023) | 38.9 ms | 65 ns |

Each iteration is two SHA-256 compressions (SHA-NI through `sha2`).
In an interleaved A/B in one process (600,000 iterations, three
rounds), crypt-io took 40 to 43 ms and AWS-LC's PBKDF2 (`aws-lc-rs`
1.19) 52 to 71 ms for the same output: crypt-io was 1.27 to 1.65 times
faster.

### Signatures (1.3.0) and checks (1.4.0)

`cargo bench --bench sign --features sign-all` (add `prebuilt-nasm`
on Windows without NASM). Same machine, 32-byte message, 2048-bit RSA
key, other build sessions running in parallel:

| Operation | Linux (WSL2, gcc) | Windows 11 (MSVC) |
|---|---:|---:|
| `Ed25519SigningKey::sign` | 4.8 µs | 47 µs |
| `Ed25519PublicKey::check` | 23 µs | 153 µs |
| `RsaSigningKey::sign_pkcs1v15_sha256` | 192 µs | 225 µs |
| `RsaPublicKey::check_pkcs1v15_sha256` | 22 µs | 21 µs |

All of it is AWS-LC's cost: A/B runs against `aws-lc-rs` called
directly measured the crypt-io wrapper within noise for signing and
checking. On Windows, AWS-LC's MSVC build does not use its s2n-bignum
Ed25519 assembly, which makes Ed25519 about 10 times slower there; RSA
is close on both. (1.3.0's notes gave the Windows Ed25519 figure only,
42 µs.) Keys are parsed once, outside the timed loop.

### ES256, COSE keys and OTP (1.5.0)

Measured on Linux (WSL2) while other build sessions held the machine at
100% CPU (load average about 50 on 32 threads), so the absolute
numbers are upper bounds; the ratios within one run are the useful
part. `cargo bench --bench sign --bench otp --features sign-all,otp`:

| Operation | Time under load | Relative to `Ed25519PublicKey::check`, same run |
|---|---:|---:|
| `CosePublicKey::check`, ES256 WebAuthn assertion | 132 µs | 1.8× |
| `CosePublicKey::from_cose_key`, ES256 key | 5.5 µs | 0.07× |
| `otp::totp` | 0.74 µs | 0.01× |
| `otp::totp_check`, window 1 (3 candidates) | 1.7 µs | 0.02× |

Estimate from the quiet 1.4.0 baseline (Ed25519 check 23 µs on
Linux): an ES256 check about 40 µs. Parse a COSE key once per
credential, not per assertion.

<a href="#top">↑ TOP</a>

<hr>

## Streaming

`StreamEncryptor` / `StreamDecryptor` end-to-end at the default
64 KiB chunk size. Throughput numbers cover the whole pipeline —
header build, per-chunk encrypt, finalize, per-chunk decrypt,
finalize — so framing and chunking overhead is included.

| Operation | ChaCha20-Poly1305 | AES-256-GCM |
|---|---:|---:|
| Encrypt 1 MiB | 932 MiB/s | 999 MiB/s |
| Decrypt 1 MiB | 1.19 GiB/s | 1.30 GiB/s |
| Encrypt 10 MiB | 845 MiB/s | 897 MiB/s |
| Decrypt 10 MiB | 555 MiB/s | 565 MiB/s |

Stream throughput is ~80-95% of the underlying AEAD throughput at
1 MiB. These rows were measured on 0.8.0, when each chunk decrypt
produced a fresh `Vec<u8>`, which explains the gap at 10 MiB decrypt.
That is gone: since 1.1.0 `StreamDecryptor::update` sizes its output
once (0.68-0.71 of the 1.0.1 time at 10 MiB, see "1.1.0 against
1.0.1"), `update_into` reuses the caller's buffer, and since 1.6.0
the key is set up once per stream rather than once per chunk.

### Contract check

| Operation | Target | Measured (0.9 allocating) | Measured (0.10 `_into`) | Status |
|---|---:|---:|---:|:---:|
| Stream encrypt throughput, 1 MiB plaintext | > 1 GiB/s | 999 MiB/s (AES) / 932 MiB/s (ChaCha20) | **1.54 GiB/s (AES) / 1.40 GiB/s (ChaCha20)** | ✅ over target |
| Stream decrypt throughput, 1 MiB plaintext | > 1 GiB/s | 1.30 GiB/s (AES) / 1.19 GiB/s (ChaCha20) | (decrypt path unchanged) | ✅ |

**0.10.0 closes the stream-encrypt gap.** The `_into` path takes a
caller-supplied buffer, removes the per-call `Vec` allocation, and
pushes throughput **+54% / +55%** over the allocating path at 1 MiB
— well over the 1 GiB/s contract target for both algorithms.

### 1.6.0: AWS-LC AEAD backend and KeyedCrypt

Measured with an A/B harness that links 1.5.0 and 1.6.0 into one
binary: each case runs 41 rounds of alternating batches and reports the
median of the per-round time ratio, repeated three times (the ranges
below span the three). Windows 11, same reference CPU, Rust 1.99,
release build with fat LTO, while other work kept the machine busy, so
only the ratios are meaningful. **Above 1.0 means 1.6.0 is faster.**

Default build (RustCrypto engine):

| Case | 64 B | 1 KiB | 16 KiB |
|---|---|---|---|
| `Crypt` encrypt / decrypt, every algorithm | 0.95 – 1.03 | 0.97 – 1.07 | 0.97 – 1.05 |
| `KeyedCrypt` AES-256-GCM encrypt / decrypt | 1.78 – 1.93 | 1.15 – 1.18 | 0.99 – 1.06 |
| `KeyedCrypt` ChaCha20 / XChaCha20 | 0.96 – 1.05 | 0.96 – 1.05 | 0.97 – 1.04 |

`KeyedCrypt` pays off for AES-GCM, whose key setup (round keys and the
GHASH key) is most of the cost of a short message; ChaCha20's setup is
a key copy, so there is nothing to save. Streams on the default build
are unchanged (0.89 – 1.15 at 1 MiB, within this machine's noise).

With `aead-aws-lc`:

| Case | 64 B | 1 KiB | 16 KiB |
|---|---|---|---|
| `Crypt` ChaCha20-Poly1305 encrypt / decrypt | 3.75 – 4.69 | 2.86 – 3.03 | 2.12 – 2.24 |
| `KeyedCrypt` ChaCha20-Poly1305 | 4.82 – 6.08 | 3.25 – 3.36 | 2.17 – 2.29 |
| `Crypt` AES-256-GCM encrypt | **0.85 – 0.89** | 1.52 – 1.60 | 2.40 – 2.63 |
| `Crypt` AES-256-GCM decrypt | 0.99 – 1.01 | 1.61 – 1.74 | 2.53 – 2.79 |
| `KeyedCrypt` AES-256-GCM | 1.87 – 2.43 | 2.26 – 2.62 | 2.49 – 2.96 |
| XChaCha20-Poly1305 (stays on RustCrypto) | 0.94 – 1.07 | 0.94 – 1.07 | 0.98 – 1.02 |

| Stream, ChaCha20-Poly1305, 1 MiB | 1 KiB chunks | 64 KiB chunks |
|---|---|---|
| `aead-aws-lc` | 1.88 – 2.27 | 1.46 – 1.89 |

AWS-LC's AES key setup costs more than RustCrypto's, so a per-call
AES-256-GCM encrypt of a 64-byte message is slower with `aead-aws-lc`;
use `KeyedCrypt` (about twice as fast as 1.5.0 there) when messages are
short and the key repeats. Allocations per call are unchanged (see the
table above; `tests/alloc_bounds.rs` checks them).

Argon2id at the new default ceiling (256 MiB, 4 passes, the most the
default policy accepts) took 0.8 to 0.9 s on the busy machine, about 10
to 40 times the default parameters in the same run. 1.5.0's default
ceiling allowed 64 times that much work.

### 1.9.0: pure-Rust P-256

`sign-p256-pure` signing, and its check against `sign-p256` (AWS-LC),
the same public API: release build, 10,000 operations per round, three
rounds, 64-byte messages, one key. Rounds agreed within 15%.

| Platform | Operation | pure Rust, `std` | AWS-LC |
|---|---|---:|---:|
| Linux x86-64 (WSL2) | sign | 41.6 – 45.4 µs | not offered |
| Linux x86-64 (WSL2) | check | 120.4 – 128.9 µs | 27.5 – 31.4 µs |
| Linux x86-64 (WSL2) | `from_bytes` | 37.2 – 38.0 µs | |
| Windows 11 (MSVC) | sign | 42.2 – 43.8 µs | not offered |
| Windows 11 (MSVC) | check | 114.8 – 120.3 µs | 27.3 – 29.3 µs |
| Windows 11 (MSVC) | `from_bytes` | 37.8 – 39.5 µs | |

`std` turns on `p256`'s precomputed base-point tables; without them
(`no_std`) signing and `from_bytes` take about 120 µs. AWS-LC signs
with random nonces only, so there is no signing column. Its check is
about four times faster (assembly), which is why AWS-LC serves the
checks when both P-256 features are on.

### 1.8.0: pure-Rust Ed25519

`sign-ed25519-pure` against `sign-ed25519` (AWS-LC), the same public
API: release build, 20,000 operations per round, three rounds, 64-byte
messages, one key. Rounds agreed within 10%.

| Platform | Backend | Sign | Check |
|---|---|---:|---:|
| Linux x86-64 (WSL2) | AWS-LC | 4.4 – 4.8 µs | 19.5 – 20.4 µs |
| Linux x86-64 (WSL2) | pure Rust | 10.0 – 10.5 µs | 21.1 – 21.5 µs |
| Windows 11 (MSVC) | AWS-LC | 26.9 – 29.1 µs | 92.0 – 96.4 µs |
| Windows 11 (MSVC) | pure Rust | 10.2 – 10.3 µs | 20.9 – 21.1 µs |

On Linux, AWS-LC signs about twice as fast (its assembly); checks cost
about the same. On Windows the MSVC build of AWS-LC has no fast
Ed25519 assembly, so the pure-Rust backend is about 2.7 times faster
to sign and 4.5 times faster to check there.

### 1.7.0: pure-Rust OTP and the constant-time compare

Same A/B method (1.6.0 and 1.7.0 in one binary, alternating, median of
41 rounds, three repeats; Windows 11, Rust 1.99, fat LTO, busy
machine). The ranges span the three repeats.

| Case | 1.6.0 | 1.7.0 | 1.6.0 / 1.7.0 |
|---|---:|---:|---:|
| `Tag<16> == [u8; 16]` | 48 – 51 ns | 3.2 – 3.4 ns | 15.2 – 15.4 |
| `Tag<32> == [u8; 32]` | 94 – 99 ns | 3.2 – 3.4 ns | 28.7 – 29.8 |
| `Tag<64> == [u8; 64]` | 196 – 203 ns | 3.4 – 3.5 ns | 57.6 – 58.1 |
| `otp::totp`, 6 digits | 221 – 223 ns | 121 – 122 ns | 1.82 – 1.84 |
| `otp::totp_check`, window 1 | 588 – 599 ns | 345 – 346 ns | 1.69 – 1.73 |
| `otp::hmac_sha1_legacy`, 64 B | 238 – 251 ns | 140 – 141 ns | 1.70 – 1.77 |

The compare costs the same for equal and unequal inputs and no longer
grows with the tag length: what is left is the one `subtle` barrier
and the loop around the measurement. 1.6.0 used `subtle`'s byte-wise
slice compare, one barrier per byte. OTP is faster on RustCrypto
`sha1` than it was on AWS-LC, mostly because AWS-LC's HMAC key setup
costs more than the hash of a short message.

<a href="#top">↑ TOP</a>

<hr>

## Wrapping overhead vs upstream

`crypt-io` is a thin layer over RustCrypto. To check the overhead
isn't material, compare these numbers against the upstream
crates' own benches:

- [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) —
  RustCrypto's bench reports ~1.5-1.6 GiB/s at 1 MiB on similar
  hardware. On 0.9 we measured 1.05 GiB/s for encrypt and
  1.49 GiB/s for decrypt; the encrypt-side gap was a second
  allocation and copy, removed in 1.1.0, and `encrypt_into`
  measures 1.45 GiB/s. Decrypt is within noise.
- [`aes-gcm`](https://crates.io/crates/aes-gcm) — upstream reports
  ~2 GiB/s at 1 MiB on Zen-class hardware with AES-NI. We measure
  1.08 / 1.60 GiB/s on 0.9 (same encrypt-side gap, closed since),
  decrypt within noise.
- [`blake3`](https://crates.io/crates/blake3) — upstream reports
  ~10-12 GiB/s on Zen 5 with AVX-512. We measure 11.83 GiB/s at
  1 MiB. Essentially zero overhead — BLAKE3's API is itself
  allocation-free for the default 32-byte digest, and we just
  call through.
- [`sha2`](https://crates.io/crates/sha2) — upstream with SHA-NI
  reports ~2.5-3.0 GiB/s for SHA-256 on Zen 5. We measure 2.45 GiB/s
  at 1 MiB. Within noise.
- [`argon2`](https://crates.io/crates/argon2) — wrapping overhead
  not measurable: we just call through to one upstream function.
- HMAC and HKDF — built in crypt-io over `sha2` since 1.2.2, with
  the same structure as the `hmac` / `hkdf` crates they replace
  (key pads hashed once per key, one inner and one outer hash per
  tag). Within a few percent of 1.2.1 on short inputs (the extra
  wipes cost about 10-20 ns), as fast or faster on long ones; tag
  checks compare a `u64` at a time with `subtle`. Numbers in
  [`docs/release/v1.2.2.md`](release/v1.2.2.md).

Most of our overhead in 0.9.0 and earlier was **per-call
allocation** for the output `Vec<u8>`. **0.10.0 closes this gap**
with the `_into` API family — `Crypt::encrypt_into`,
`Crypt::decrypt_into`, `StreamEncryptor::update_into` /
`finalize_into`, `StreamDecryptor::update_into` / `finalize_into`.
Each writes into a caller-supplied `Vec<u8>` and runs with **zero
steady-state allocations** (verified by `mod-alloc` profile in
`examples/profile_alloc.rs`). Wall-clock impact: +38-55% on the
encrypt paths at 1 MiB.

<a href="#top">↑ TOP</a>

<hr>

## Choosing parameters for your hardware

If you're deploying on:

- **Server-class x86_64 with AES-NI + SHA-NI (Intel Ice Lake+,
  AMD Zen 3+)** — pick `AES-256-GCM` for AEAD, `SHA-256` for
  interop hashing. Both run on the dedicated instructions, at about
  1.6 GiB/s (AES-256-GCM) and 2.5 GiB/s (SHA-256) on the reference
  machine, well below memory bandwidth; `aead-aws-lc` (1.6.0) is
  faster still for AEAD. Raise Argon2id `t_cost` to maintain the
  ~100 ms password-hash budget.
- **Server-class x86_64 without SHA-NI (older Xeon, AMD Zen 1/2)**
  — same AEAD pick (`AES-256-GCM`), but use **BLAKE3** for
  hashing — SHA-256 will be ~3× slower without SHA-NI.
- **ARMv8 server (AWS Graviton, modern Apple Silicon)** — both
  AEADs are hardware-accelerated (AES via the crypto extensions,
  ChaCha20 via NEON). Pick by interop need; BLAKE3 dominates
  hashing.
- **CPUs without AES-NI / crypto extensions** (older ARM, RISC-V,
  embedded x86) — **ChaCha20-Poly1305** is the only safe choice.
  AES-256-GCM falls back to a constant-time software path that's
  3-4× slower than ChaCha20 there.

<a href="#top">↑ TOP</a>

<hr>

<sub>crypt-io performance — Copyright (c) 2026 James Gober. Apache-2.0 OR MIT.</sub>
