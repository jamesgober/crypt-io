//! Digital signatures: signing (1.3.0), checking (1.4.0), ECDSA P-256
//! and WebAuthn COSE keys (1.5.0), pure-Rust Ed25519 (1.8.0), pure-Rust
//! P-256 signing (1.9.0).
//!
//! | Algorithm | Sign | Check | Signature | Feature |
//! |---|---|---|---|---|
//! | Ed25519 ([RFC 8032]) | `Ed25519SigningKey` | `Ed25519PublicKey` | 64 bytes | `sign-ed25519` or `sign-ed25519-pure` |
//! | RSA PKCS#1 v1.5 with SHA-256 ([RFC 8017]) | `RsaSigningKey` (2048 to 8192 bits) | `RsaPublicKey` (2048 to 8192 bits; 1024 with `from_der_allow_1024`) | modulus size | `sign-rsa` |
//! | ECDSA P-256 with SHA-256 | `EcdsaP256SigningKey` (`sign-p256-pure` only) | `EcdsaP256PublicKey` | DER, or 64-byte `r \|\| s` | `sign-p256` or `sign-p256-pure` |
//!
//! `CosePublicKey` parses a WebAuthn credential key (COSE `ES256`,
//! `EdDSA`, `RS256`) and checks assertion signatures with whichever of
//! the three it is.
//!
//! Both are what DKIM (RFC 6376, RFC 8463) and JOSE (`EdDSA`, `RS256`)
//! sign with. A check returns `Err(Error::AuthenticationFailed)` when the
//! signature does not match, so `key.check(..)?;` rejects forgeries; a
//! key that cannot be parsed is `Error::Sign`, so the two cases stay
//! apart (DKIM reports them as `fail` and `permerror`). Prefer Ed25519 for anything new: smaller keys and
//! signatures, much faster, and deterministic. Use RSA where a peer
//! requires it.
//!
//! # Backend and build cost
//!
//! `sign-ed25519`, `sign-rsa` and `sign-p256` use AWS-LC through
//! `aws-lc-rs`, the same backend tls-net uses; crypt-io's types sit in
//! front of it so the backend can be swapped without an API change.
//! AWS-LC is C and assembly, so these features are off by default and
//! need:
//!
//! - a C compiler on every platform;
//! - on Windows x86-64, NASM on the `PATH`, or the `prebuilt-nasm`
//!   feature (uses the assembled objects that ship with `aws-lc-sys`);
//! - `std`, which the features turn on.
//!
//! The first build of `aws-lc-sys` adds roughly 15 to 25 seconds on a
//! fast machine (measured: about 16 s debug, 24 s release on 32 cores);
//! later builds reuse it. The default build is unaffected and stays
//! pure Rust.
//!
//! `sign-ed25519-pure` (1.8.0) gives the same Ed25519 types in pure Rust
//! (over `ed25519-dalek`): no C compiler, so it builds for static musl
//! targets, and no `std`. Every input gets the same answer as on AWS-LC:
//! the same keys and documents accepted, the same signatures, the same
//! checks and errors. On Linux x86-64 it signs in about 10 µs (AWS-LC
//! 4.5 µs) and checks in about 21 µs (AWS-LC 20 µs). If both Ed25519
//! features are on, AWS-LC is used.
//!
//! `sign-p256-pure` (1.9.0, Rust 1.87) does the same for P-256 (over the
//! `RustCrypto` `p256` crate) and adds signing: `EcdsaP256SigningKey`, with
//! deterministic RFC 6979 nonces, for Web Push VAPID (RFC 8292) and JOSE
//! `ES256`. `EcdsaP256PublicKey` accepts the same keys and signatures as
//! on AWS-LC; if both P-256 features are on, AWS-LC checks and the pure
//! backend signs.
//!
//! # Key handling
//!
//! - Private keys live inside AWS-LC, which overwrites (cleanses) every
//!   allocation when it frees it, so dropping a signing key wipes it.
//!   crypt-io keeps no copy of its own.
//! - With `sign-ed25519-pure`, the seed and the expanded key are wiped
//!   when the key is dropped (`zeroize`, always on for this backend).
//!   Signing is constant time on both backends. The same holds for the
//!   P-256 scalar with `sign-p256-pure`.
//! - The bytes you parse a key from (PKCS#8, PKCS#1, a seed) stay in
//!   your buffer; wipe it with [`crate::wipe`] once the key is built.
//! - `Debug` never prints private key material.
//! - RSA signing uses AWS-LC's blinded, constant-time implementation.
//!
//! # Example
//!
//! ```
//! # #[cfg(any(feature = "sign-ed25519", feature = "sign-ed25519-pure"))] {
//! use crypt_io::sign::Ed25519SigningKey;
//!
//! let seed = [0x42u8; 32];   // in practice: from a PKCS#8 file or a KMS
//! let key = Ed25519SigningKey::from_seed(&seed)?;
//! let signature: [u8; 64] = key.sign(b"message");
//! let public_key: [u8; 32] = key.public_key();
//!
//! // The receiving side:
//! use crypt_io::sign::Ed25519PublicKey;
//! let verifier = Ed25519PublicKey::from_bytes(&public_key)?;
//! verifier.check(b"message", &signature)?;
//! # }
//! # Ok::<(), crypt_io::Error>(())
//! ```
//!
//! [RFC 8032]: https://datatracker.ietf.org/doc/html/rfc8032
//! [RFC 8017]: https://datatracker.ietf.org/doc/html/rfc8017

mod cose;
#[cfg(any(feature = "sign-ed25519", feature = "sign-ed25519-pure"))]
mod ed25519;
#[cfg(any(feature = "sign-p256", feature = "sign-p256-pure"))]
mod p256;
#[cfg(feature = "sign-rsa")]
mod rsa;

pub use self::cose::{COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_RS256, CosePublicKey};
#[cfg(any(feature = "sign-p256", feature = "sign-p256-pure"))]
pub use self::p256::{EcdsaP256PublicKey, P256_FIXED_SIGNATURE_LEN, P256_SEC1_UNCOMPRESSED_LEN};
#[cfg(feature = "sign-p256-pure")]
pub use self::p256::{EcdsaP256SigningKey, P256_SCALAR_LEN};

#[cfg(any(feature = "sign-ed25519", feature = "sign-ed25519-pure"))]
pub use self::ed25519::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN, Ed25519PublicKey,
    Ed25519SigningKey,
};
#[cfg(feature = "sign-rsa")]
pub use self::rsa::{
    RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS, RSA_MIN_MODULUS_BITS_LEGACY, RsaPublicKey,
    RsaSigningKey,
};

/// Map an `aws-lc-rs` key rejection to crypt-io's error, without
/// exposing the backend's type.
#[cfg(any(feature = "sign-ed25519", feature = "sign-rsa", feature = "sign-p256"))]
fn key_rejected(e: aws_lc_rs::error::KeyRejected) -> crate::Error {
    crate::Error::Sign(match e.description_() {
        "TooSmall" => "key rejected: RSA modulus smaller than 2048 bits",
        "TooLarge" => "key rejected: RSA modulus larger than 8192 bits",
        "WrongAlgorithm" => "key rejected: not a key for this algorithm",
        "InconsistentComponents" => "key rejected: inconsistent key components",
        "InvalidEncoding" => "key rejected: invalid encoding",
        _ => "key rejected",
    })
}
