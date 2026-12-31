//! ECDSA P-256 with SHA-256 (FIPS 186-5, SEC 1): checks (1.5.0) and,
//! with `sign-p256-pure`, signing (1.9.0).
//!
//! Two backends serve [`EcdsaP256PublicKey`]: AWS-LC (`sign-p256`) and
//! pure Rust over the `RustCrypto` `p256` crate (`sign-p256-pure`). With
//! both features on, AWS-LC serves it and the pure backend only takes
//! part in tests. `EcdsaP256SigningKey` exists only with
//! `sign-p256-pure`: its RFC 6979 nonces are crypt-io's own.

use core::fmt;

use crate::error::{Error, Result};

#[cfg(feature = "sign-p256")]
mod aws;
#[cfg(feature = "sign-p256-pure")]
#[cfg_attr(feature = "sign-p256", allow(dead_code))]
mod pure;

#[cfg(feature = "sign-p256")]
use self::aws as backend;
#[cfg(not(feature = "sign-p256"))]
use self::pure as backend;

/// Length of an uncompressed SEC1 P-256 point (`0x04 || x || y`).
pub const P256_SEC1_UNCOMPRESSED_LEN: usize = 65;

/// Length of a fixed-size (`r || s`) P-256 signature, as JOSE uses.
pub const P256_FIXED_SIGNATURE_LEN: usize = 64;

/// Length of a raw P-256 private key (the big-endian scalar, as SEC 1
/// and a JWK `d` member hold it). New in 1.9.0.
#[cfg(feature = "sign-p256-pure")]
pub const P256_SCALAR_LEN: usize = 32;

/// An ECDSA P-256 public key for checking SHA-256 signatures: WebAuthn
/// and COSE `ES256` (DER signatures) and JOSE `ES256` (fixed `r || s`).
///
/// Prefer Ed25519 for keys you create; this type exists for keys other
/// parties choose, above all passkeys, most of which are P-256. To sign
/// with P-256 (Web Push VAPID, JOSE `ES256`), see
/// `EcdsaP256SigningKey` (`sign-p256-pure`, 1.9.0).
///
/// The point is checked to be on the curve when the key is parsed, and
/// the key is parsed once, so each check costs only the verification.
///
/// **Signatures are not unique.** ECDSA is malleable: when `(r, s)`
/// checks, so does `(r, n - s)`, and both are valid (this type, like
/// AWS-LC and Wycheproof, does not require low `s`). Never use signature
/// bytes as a replay or deduplication key; key replays on the signed
/// data instead (for WebAuthn, the challenge).
/// The key is public: it is `Clone`, and `Debug` prints only the type
/// name. The type is `Send` and `Sync`.
///
/// New in 1.5.0. Requires the `sign-p256` feature (AWS-LC) or, since
/// 1.9.0, `sign-p256-pure` (pure Rust, no C compiler). Both accept the
/// same keys and signatures.
///
/// # Example
///
/// ```no_run
/// use crypt_io::sign::EcdsaP256PublicKey;
///
/// # let (point, authenticator_data_and_hash, signature) = (Vec::<u8>::new(), Vec::<u8>::new(), Vec::<u8>::new());
/// let key = EcdsaP256PublicKey::from_sec1(&point)?;          // 0x04 || x || y
/// key.check_sha256(&authenticator_data_and_hash, &signature)?;   // WebAuthn: DER signature
/// # Ok::<(), crypt_io::Error>(())
/// ```
#[derive(Clone)]
pub struct EcdsaP256PublicKey {
    inner: backend::PublicKey,
}

impl EcdsaP256PublicKey {
    /// Parse a SEC1 point (SEC 1 section 2.3.3): uncompressed
    /// (`0x04 || x || y`, 65 bytes) or compressed (`0x02` / `0x03 || x`,
    /// 33 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::Sign`] if the bytes are not a P-256 point of either form,
    /// or the point is not on the curve.
    pub fn from_sec1(point: &[u8]) -> Result<Self> {
        let well_formed = match point.first() {
            Some(0x04) => point.len() == P256_SEC1_UNCOMPRESSED_LEN,
            Some(0x02 | 0x03) => point.len() == 33,
            _ => false,
        };
        if !well_formed {
            return Err(Error::Sign("key rejected: not a SEC1 P-256 point"));
        }
        Self::parse(point)
    }

    /// Parse the two 32-byte affine coordinates, as a COSE `EC2` key
    /// (`-2` / `-3`) or a JWK (`x` / `y`, base64url-decoded) carries
    /// them.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`] if the point is not on the curve.
    pub fn from_coordinates(x: &[u8; 32], y: &[u8; 32]) -> Result<Self> {
        let mut point = [0u8; P256_SEC1_UNCOMPRESSED_LEN];
        point[0] = 0x04;
        point[1..33].copy_from_slice(x);
        point[33..].copy_from_slice(y);
        Self::parse(&point)
    }

    /// Parse a DER `SubjectPublicKeyInfo` (RFC 5480): the
    /// `-----BEGIN PUBLIC KEY-----` body of a P-256 key.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`] if `der` is not a P-256 `SubjectPublicKeyInfo`
    /// (another curve is refused).
    pub fn from_der(der: &[u8]) -> Result<Self> {
        if der.first() != Some(&0x30) {
            return Err(Error::Sign("key rejected: not a SubjectPublicKeyInfo"));
        }
        Self::parse(der)
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        backend::PublicKey::parse(bytes).map(|inner| Self { inner })
    }

    /// Check a DER-encoded ECDSA signature (`SEQUENCE { r, s }`) of
    /// SHA-256(`message`). This is the form WebAuthn, COSE `ES256` in
    /// WebAuthn, X.509 and TLS use.
    ///
    /// For a WebAuthn assertion, `message` is `authenticatorData ||
    /// SHA-256(clientDataJSON)`.
    ///
    /// # Errors
    ///
    /// [`Error::AuthenticationFailed`](crate::Error::AuthenticationFailed)
    /// for a wrong or altered signature, a different message, or a
    /// signature that is not strict DER.
    pub fn check_sha256(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        if self.inner.check_der(message, signature) {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed)
        }
    }

    /// Check a fixed-size signature (`r || s`, 32 bytes each, IEEE
    /// P1363) of SHA-256(`message`): the JOSE `ES256` form (RFC 7518
    /// section 3.4).
    ///
    /// # Errors
    ///
    /// [`Error::AuthenticationFailed`](crate::Error::AuthenticationFailed)
    /// for a wrong or altered signature, a different message, or a
    /// signature that is not exactly 64 bytes.
    pub fn check_sha256_fixed(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() == P256_FIXED_SIGNATURE_LEN && self.inner.check_fixed(message, signature)
        {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed)
        }
    }
}

impl fmt::Debug for EcdsaP256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256PublicKey").finish_non_exhaustive()
    }
}

/// An ECDSA P-256 private key for signing SHA-256 messages: Web Push
/// VAPID tokens (RFC 8292) and JOSE / JWT `ES256` (RFC 7518).
///
/// Signatures are deterministic (RFC 6979): the same key and message
/// always give the same 64 bytes, so signing needs no randomness and a
/// weak random source cannot leak the key. Signing is constant time. The
/// private scalar is wiped when the key is dropped. `Debug` prints only
/// the public key. The type is `Send` and `Sync`, so one key can sign
/// from many threads.
///
/// Signatures check with [`EcdsaP256PublicKey`] on either backend.
///
/// New in 1.9.0. Requires the `sign-p256-pure` feature (pure Rust, no C
/// compiler, no `std`), which needs Rust 1.87.
///
/// # Example
///
/// ```
/// use crypt_io::sign::{EcdsaP256PublicKey, EcdsaP256SigningKey};
///
/// let key = EcdsaP256SigningKey::from_bytes(&[7u8; 32])?;
/// let signature = key.sign_sha256_fixed(b"header.payload");   // r || s
///
/// // The `k` of a VAPID `Authorization` header: 65 bytes, base64url.
/// let public = key.public_key_sec1();
/// EcdsaP256PublicKey::from_sec1(&public)?.check_sha256_fixed(b"header.payload", &signature)?;
/// # Ok::<(), crypt_io::Error>(())
/// ```
#[cfg(feature = "sign-p256-pure")]
pub struct EcdsaP256SigningKey {
    inner: pure::SigningKey,
}

#[cfg(feature = "sign-p256-pure")]
impl EcdsaP256SigningKey {
    /// A new random key, from the operating system's random source.
    ///
    /// Requires `std` or the `getrandom` feature.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if the random source fails.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn generate() -> Result<Self> {
        pure::SigningKey::generate().map(|inner| Self { inner })
    }

    /// Take a raw private key: the 32-byte big-endian scalar, as SEC 1
    /// and a JWK `d` member (base64url-decoded) hold it. Web Push
    /// libraries often store VAPID keys this way.
    ///
    /// The bytes stay in your buffer; wipe it with
    /// [`crate::wipe`] once the key is built.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`] if the scalar is zero or not below the group
    /// order.
    pub fn from_bytes(scalar: &[u8; P256_SCALAR_LEN]) -> Result<Self> {
        pure::SigningKey::from_bytes(scalar).map(|inner| Self { inner })
    }

    /// Parse an unencrypted PKCS#8 private key (RFC 5208 v1 or RFC 5958
    /// v2, DER) holding an RFC 5915 `ECPrivateKey` on P-256: what
    /// `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`
    /// writes (the `-----BEGIN PRIVATE KEY-----` body).
    ///
    /// The reader is strict DER and takes the documents AWS-LC takes: the
    /// scalar may be shorter or longer than 32 bytes (some encoders drop
    /// or add leading zeros), and a public key, in any SEC1 form, must
    /// match the private key.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`] if the document is malformed, is not an EC key on
    /// P-256, or its private and public keys do not match.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        pure::SigningKey::from_pkcs8_der(der).map(|inner| Self { inner })
    }

    /// The private key as PKCS#8 v1 DER (138 bytes), the layout OpenSSL
    /// and AWS-LC write: the curve named in the algorithm and the public
    /// key included. [`from_pkcs8_der`](Self::from_pkcs8_der) reads it
    /// back. The buffer is wiped when dropped.
    #[must_use]
    pub fn to_pkcs8_der(&self) -> crate::Zeroizing<alloc::vec::Vec<u8>> {
        self.inner.to_pkcs8_der()
    }

    /// The raw private key: the 32-byte big-endian scalar. The array is
    /// wiped when dropped.
    #[must_use]
    pub fn to_bytes(&self) -> crate::Zeroizing<[u8; P256_SCALAR_LEN]> {
        self.inner.to_bytes()
    }

    /// The public key as an uncompressed SEC1 point (`0x04 || x || y`,
    /// 65 bytes): the `applicationServerKey` of a Web Push subscription
    /// and the `k` parameter of a VAPID `Authorization` header (both
    /// base64url).
    #[must_use]
    pub fn public_key_sec1(&self) -> [u8; P256_SEC1_UNCOMPRESSED_LEN] {
        self.inner.public_key_sec1()
    }

    /// Sign SHA-256(`message`) and return the fixed-size signature
    /// (`r || s`, 32 bytes each, IEEE P1363): the JOSE `ES256` form
    /// (RFC 7518 section 3.4) a VAPID JWT carries.
    ///
    /// Deterministic (RFC 6979 with HMAC-SHA256) and constant time.
    /// `s` is not normalized to the low half, as RFC 6979 and AWS-LC
    /// leave it.
    #[must_use]
    pub fn sign_sha256_fixed(&self, message: &[u8]) -> [u8; P256_FIXED_SIGNATURE_LEN] {
        self.inner.sign_fixed(message)
    }
}

#[cfg(feature = "sign-p256-pure")]
impl fmt::Debug for EcdsaP256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256SigningKey")
            .field("public_key", &Hex(self.public_key_sec1()))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "sign-p256-pure")]
struct Hex([u8; P256_SEC1_UNCOMPRESSED_LEN]);

#[cfg(feature = "sign-p256-pure")]
impl fmt::Debug for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// The AWS-LC and pure-Rust backends against each other (both features
/// on, as in `--all-features`).
#[cfg(all(test, feature = "sign-p256", feature = "sign-p256-pure"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::trivially_copy_pass_by_ref
)]
mod cross_backend {
    use super::{aws, pure};
    use alloc::vec::Vec;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    };

    /// Group order n, big endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64: deterministic test data, not for keys.
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                *b = self.next().to_le_bytes()[0];
            }
        }
        fn array<const L: usize>(&mut self) -> [u8; L] {
            let mut a = [0u8; L];
            self.fill(&mut a);
            a
        }
    }

    /// Big-endian `a - b`, `a >= b`.
    fn sub(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut v = i16::from(a[i]) - i16::from(b[i]) - borrow;
            borrow = i16::from(v < 0);
            if v < 0 {
                v += 256;
            }
            out[i] = u8::try_from(v).unwrap();
        }
        out
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![tag];
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            out.extend_from_slice(&[0x81, u8::try_from(body.len()).unwrap()]);
        }
        out.extend_from_slice(body);
        out
    }

    /// A minimal DER INTEGER for a big-endian unsigned value.
    fn int(value: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = value.iter().copied().skip_while(|b| *b == 0).collect();
        if v.is_empty() || v[0] >= 0x80 {
            v.insert(0, 0);
        }
        der(0x02, &v)
    }

    fn to_der(fixed: &[u8; 64]) -> Vec<u8> {
        let mut body = int(&fixed[..32]);
        body.extend_from_slice(&int(&fixed[32..]));
        der(0x30, &body)
    }

    fn compress(point: &[u8; 65]) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = 0x02 | (point[64] & 1);
        out[1..].copy_from_slice(&point[1..33]);
        out
    }

    fn hybrid(point: &[u8; 65], wrong_bit: bool) -> [u8; 65] {
        let mut out = *point;
        out[0] = 0x06 | ((point[64] & 1) ^ u8::from(wrong_bit));
        out
    }

    fn spki(point: &[u8]) -> Vec<u8> {
        let mut bits = alloc::vec![0u8];
        bits.extend_from_slice(point);
        let mut body = der(0x30, &hex("06072a8648ce3d020106082a8648ce3d030107"));
        body.extend_from_slice(&der(0x03, &bits));
        der(0x30, &body)
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The same answer from both backends for a key and every signature.
    fn same_checks(key: &[u8], message: &[u8], sigs: &[Vec<u8>]) -> Option<(usize, usize)> {
        let a = aws::PublicKey::parse(key).ok();
        let p = pure::PublicKey::parse(key).ok();
        assert_eq!(a.is_some(), p.is_some(), "key {key:02x?}");
        let (a, p) = (a?, p?);
        let (mut der_ok, mut fixed_ok) = (0, 0);
        for sig in sigs {
            let d = a.check_der(message, sig);
            assert_eq!(d, p.check_der(message, sig), "DER sig {sig:02x?}");
            let f = a.check_fixed(message, sig);
            assert_eq!(f, p.check_fixed(message, sig), "fixed sig {sig:02x?}");
            der_ok += usize::from(d);
            fixed_ok += usize::from(f);
        }
        Some((der_ok, fixed_ok))
    }

    #[test]
    fn pure_signatures_check_on_aws_lc_and_back() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let random = SystemRandom::new();
        for len in [0usize, 1, 31, 32, 33, 64, 100, 1000] {
            for _ in 0..8 {
                let d: [u8; 32] = rng.array();
                let Ok(key) = pure::SigningKey::from_bytes(&d) else {
                    continue;
                };
                let mut message = alloc::vec![0u8; len];
                rng.fill(&mut message);
                let public = key.public_key_sec1();
                let a = aws::PublicKey::parse(&public).unwrap();
                let p = pure::PublicKey::parse(&public).unwrap();

                // Pure signs, AWS-LC checks.
                let sig = key.sign_fixed(&message);
                assert!(a.check_fixed(&message, &sig));
                assert!(a.check_der(&message, &to_der(&sig)));
                assert!(p.check_fixed(&message, &sig));
                assert!(p.check_der(&message, &to_der(&sig)));

                // AWS-LC loads the pure key's PKCS#8, signs (random
                // nonces), pure checks.
                let der = key.to_pkcs8_der();
                for alg in [
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    &ECDSA_P256_SHA256_ASN1_SIGNING,
                ] {
                    let pair = EcdsaKeyPair::from_pkcs8(alg, &der).unwrap();
                    assert_eq!(pair.public_key().as_ref(), public);
                    let sig = pair.sign(&random, &message).unwrap();
                    if core::ptr::eq(alg, &ECDSA_P256_SHA256_FIXED_SIGNING) {
                        assert!(p.check_fixed(&message, sig.as_ref()));
                    } else {
                        assert!(p.check_der(&message, sig.as_ref()));
                    }
                }
            }
        }
    }

    #[test]
    fn aws_lc_pkcs8_loads_in_pure() {
        let random = SystemRandom::new();
        for _ in 0..16 {
            let doc =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
            let key = pure::SigningKey::from_pkcs8_der(doc.as_ref()).unwrap();
            assert_eq!(key.public_key_sec1().as_slice(), pair.public_key().as_ref());
            assert_eq!(key.to_pkcs8_der().as_slice(), doc.as_ref());
        }
    }

    /// PKCS#8 variants: does each backend load the key?
    #[test]
    fn same_pkcs8_rules() {
        let d = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let key = pure::SigningKey::from_bytes(&d.clone().try_into().unwrap()).unwrap();
        let public = key.public_key_sec1();
        let other = pure::SigningKey::from_bytes(&[7u8; 32])
            .unwrap()
            .public_key_sec1();
        let alg = hex("301306072a8648ce3d020106082a8648ce3d030107");
        let curve = hex("a00a06082a8648ce3d030107");

        let ec = |version: &[u8],
                  scalar: &[u8],
                  params: Option<&[u8]>,
                  pk: Option<&[u8]>,
                  extra: &[u8]| {
            let mut body = der(0x02, version);
            body.extend_from_slice(&der(0x04, scalar));
            if let Some(params) = params {
                body.extend_from_slice(params);
            }
            if let Some(pk) = pk {
                let mut bits = alloc::vec![0u8];
                bits.extend_from_slice(pk);
                body.extend_from_slice(&der(0xa1, &der(0x03, &bits)));
            }
            body.extend_from_slice(extra);
            der(0x30, &body)
        };
        let outer = |version: u8, alg: &[u8], ec: &[u8], extra: &[u8], after: &[u8]| {
            let mut body = der(0x02, &[version]);
            body.extend_from_slice(alg);
            body.extend_from_slice(&der(0x04, ec));
            body.extend_from_slice(extra);
            let mut out = der(0x30, &body);
            out.extend_from_slice(after);
            out
        };
        let base = ec(&[1], &d, None, Some(&public), &[]);
        let mut short = d.clone();
        short[0] = 0;
        let short_key = pure::SigningKey::from_bytes(&short.clone().try_into().unwrap())
            .unwrap()
            .public_key_sec1();
        let mut padded = alloc::vec![0u8];
        padded.extend_from_slice(&d);
        let mut zeros40 = alloc::vec![0u8; 8];
        zeros40.extend_from_slice(&d);
        let mut off_curve = public;
        off_curve[64] ^= 1;
        let mut pk_v2 = alloc::vec![0u8];
        pk_v2.extend_from_slice(&public);

        let cases: Vec<(&str, Vec<u8>)> = alloc::vec![
            ("base", outer(0, &alg, &base, &[], &[])),
            (
                "curve in key",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, Some(&curve), Some(&public), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "no public key",
                outer(0, &alg, &ec(&[1], &d, None, None, &[]), &[], &[])
            ),
            (
                "compressed public key",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, None, Some(&compress(&public)), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "wrong public key",
                outer(0, &alg, &ec(&[1], &d, None, Some(&other), &[]), &[], &[])
            ),
            ("v2 outer", outer(1, &alg, &base, &[], &[])),
            (
                "v2 with [1] public key",
                outer(1, &alg, &base, &der(0x81, &pk_v2), &[])
            ),
            ("v3 outer", outer(2, &alg, &base, &[], &[])),
            ("attributes", outer(0, &alg, &base, &der(0xa0, &[]), &[])),
            ("trailing byte after", outer(0, &alg, &base, &[], &[0])),
            (
                "trailing element inside",
                outer(0, &alg, &base, &der(0x05, &[]), &[])
            ),
            (
                "inner version 0",
                outer(0, &alg, &ec(&[0], &d, None, Some(&public), &[]), &[], &[])
            ),
            (
                "inner version 2",
                outer(0, &alg, &ec(&[2], &d, None, Some(&public), &[]), &[], &[])
            ),
            (
                "inner trailing",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, None, Some(&public), &der(0x05, &[])),
                    &[],
                    &[]
                )
            ),
            (
                "hybrid public key",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, None, Some(&hybrid(&public, false)), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "hybrid public key, wrong bit",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, None, Some(&hybrid(&public, true)), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "off-curve public key",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &d, None, Some(&off_curve), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "empty scalar",
                outer(0, &alg, &ec(&[1], &[], None, None, &[]), &[], &[])
            ),
            (
                "40-byte scalar, zeros",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &zeros40, None, Some(&public), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "31-byte scalar",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &short[1..], None, Some(&short_key), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "33-byte scalar",
                outer(
                    0,
                    &alg,
                    &ec(&[1], &padded, None, Some(&public), &[]),
                    &[],
                    &[]
                )
            ),
            (
                "zero scalar",
                outer(0, &alg, &ec(&[1], &[0u8; 32], None, None, &[]), &[], &[])
            ),
            (
                "scalar n",
                outer(0, &alg, &ec(&[1], &N, None, None, &[]), &[], &[])
            ),
            (
                "params P-384",
                outer(
                    0,
                    &alg,
                    &ec(
                        &[1],
                        &d,
                        Some(&hex("a00706052b81040022")),
                        Some(&public),
                        &[]
                    ),
                    &[],
                    &[]
                )
            ),
            (
                "alg NULL params",
                outer(0, &hex("300b06072a8648ce3d02010500"), &base, &[], &[])
            ),
            (
                "alg no params",
                outer(0, &hex("300906072a8648ce3d0201"), &base, &[], &[])
            ),
            (
                "alg P-384",
                outer(
                    0,
                    &hex("301006072a8648ce3d020106052b81040022"),
                    &base,
                    &[],
                    &[]
                )
            ),
            (
                "alg Ed25519",
                outer(0, &hex("300506032b6570"), &base, &[], &[])
            ),
        ];
        let mut differ = Vec::new();
        for (name, der) in &cases {
            let a = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der).is_ok();
            let p = pure::SigningKey::from_pkcs8_der(der);
            if a != p.is_ok() {
                differ.push((*name, a, p.err()));
            }
        }
        assert!(differ.is_empty(), "backends differ on {differ:?}");
    }

    /// Public keys and signatures: SEC1 forms, SPKI forms, DER
    /// encodings, out-of-range values and high `s`.
    #[test]
    fn same_key_and_signature_rules() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let key = pure::SigningKey::from_bytes(&[0x42u8; 32]).unwrap();
        let public = key.public_key_sec1();
        let message = b"rules";
        let sig = key.sign_fixed(message);
        let (r, s) = (&sig[..32], &sig[32..]);
        let high_s = sub(&N, s);
        let mut sigs: Vec<Vec<u8>> = alloc::vec![sig.to_vec(), to_der(&sig)];
        let mut high = [0u8; 64];
        high[..32].copy_from_slice(r);
        high[32..].copy_from_slice(&high_s);
        sigs.push(high.to_vec());
        sigs.push(to_der(&high));
        // DER encodings that are not the shortest form, or carry more.
        let good = to_der(&sig);
        let mut long_len = alloc::vec![0x30, 0x81];
        long_len.extend_from_slice(&good[1..]);
        sigs.push(long_len);
        let mut trailing = good.clone();
        trailing.push(0);
        sigs.push(trailing);
        let mut padded_r = alloc::vec![0x02, 33 + u8::from(r[0] >= 0x80), 0];
        if r[0] >= 0x80 {
            padded_r.push(0);
        }
        padded_r.extend_from_slice(r);
        padded_r.extend_from_slice(&int(s));
        sigs.push(der(0x30, &padded_r));
        let mut indefinite = alloc::vec![0x30, 0x80];
        indefinite.extend_from_slice(&good[2..]);
        indefinite.extend_from_slice(&[0, 0]);
        sigs.push(indefinite);
        // r or s of 0 or n, r + n.
        for (a, b) in [([0u8; 32], s), (N, s)] {
            let mut f = [0u8; 64];
            f[..32].copy_from_slice(&a);
            f[32..].copy_from_slice(b);
            sigs.push(f.to_vec());
            sigs.push(to_der(&f));
        }
        for b in [[0u8; 32], N] {
            let mut f = [0u8; 64];
            f[..32].copy_from_slice(r);
            f[32..].copy_from_slice(&b);
            sigs.push(f.to_vec());
            sigs.push(to_der(&f));
        }
        // Negative r (top bit set, no leading zero).
        let mut neg = alloc::vec![0x02, 32, 0x80 | r[0]];
        neg.extend_from_slice(&r[1..]);
        neg.extend_from_slice(&int(s));
        sigs.push(der(0x30, &neg));
        // Random bit flips of both forms, and random bytes.
        for _ in 0..200 {
            let mut f = sig.to_vec();
            let i = usize::try_from(rng.next() % 64).unwrap();
            f[i] ^= 1 << (rng.next() % 8);
            sigs.push(f);
            let mut d = good.clone();
            let i = usize::try_from(rng.next() % d.len() as u64).unwrap();
            d[i] ^= 1 << (rng.next() % 8);
            sigs.push(d);
            let len = usize::try_from(rng.next() % 80).unwrap();
            let mut x = alloc::vec![0u8; len];
            rng.fill(&mut x);
            sigs.push(x);
        }

        let mut keys: Vec<Vec<u8>> = alloc::vec![
            public.to_vec(),
            compress(&public).to_vec(),
            spki(&public),
            spki(&compress(&public)),
        ];
        // Hybrid form (0x06 / 0x07).
        for wrong_bit in [false, true] {
            let h = hybrid(&public, wrong_bit);
            keys.push(h.to_vec());
            keys.push(spki(&h));
        }
        // Identity, off-curve, x >= p, truncated.
        keys.push(alloc::vec![0]);
        let mut off = public.to_vec();
        off[64] ^= 1;
        keys.push(off.clone());
        keys.push(spki(&off));
        keys.push(public[..64].to_vec());
        keys.push(alloc::vec![0x04; 65]);
        // SPKI variants.
        let base = spki(&public);
        let mut after = base.clone();
        after.push(0);
        keys.push(after);
        let mut unused = base.clone();
        let at = unused.len() - 66;
        unused[at] = 1;
        keys.push(unused);
        let mut bits = alloc::vec![0u8];
        bits.extend_from_slice(&public);
        for alg in [
            "300b06072a8648ce3d02010500",
            "300906072a8648ce3d0201",
            "301006072a8648ce3d020106052b81040022",
            "301506072a8648ce3d020106082a8648ce3d0301070500",
        ] {
            let mut body = hex(alg);
            body.extend_from_slice(&der(0x03, &bits));
            keys.push(der(0x30, &body));
        }

        for key in &keys {
            let _ = same_checks(key, message, &sigs);
        }
        // The real key accepts exactly: fixed, DER, high-s fixed, high-s DER.
        assert_eq!(same_checks(&public, message, &sigs), Some((2, 2)));
    }
}

#[cfg(all(test, feature = "sign-p256", feature = "sign-p256-pure"))]
// Generated data shared with tests/: held to the test files' lints, not the library's.
#[allow(clippy::pedantic, clippy::all)]
#[path = "../../tests/data/v15_vectors.rs"]
mod wycheproof_vectors;

/// Every Wycheproof ECDSA P-256 SHA-256 case (DER and fixed `r || s`)
/// through both backends at once: each must give the published verdict,
/// and the two must agree on every case.
#[cfg(all(test, feature = "sign-p256", feature = "sign-p256-pure"))]
#[allow(clippy::unwrap_used)]
mod wycheproof_both_backends {
    use super::wycheproof_vectors as vectors;
    use super::{aws, pure};
    use alloc::vec::Vec;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn run(groups: &[vectors::WycheEcdsaGroup], der: bool) -> (usize, usize, usize) {
        let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
        for g in groups {
            for key in [h(g.sec1), h(g.spki)] {
                let a = aws::PublicKey::parse(&key).unwrap();
                let p = pure::PublicKey::parse(&key).unwrap();
                for &(id, message, signature, result) in g.tests {
                    let (m, s) = (h(message), h(signature));
                    let (on_aws, on_pure) = if der {
                        (a.check_der(&m, &s), p.check_der(&m, &s))
                    } else {
                        (a.check_fixed(&m, &s), p.check_fixed(&m, &s))
                    };
                    assert_eq!(
                        on_aws, on_pure,
                        "tcId {id}: AWS-LC {on_aws}, pure {on_pure}"
                    );
                    match result {
                        "valid" => {
                            assert!(on_aws, "tcId {id} refused");
                            valid += 1;
                        }
                        "invalid" => {
                            assert!(!on_aws, "tcId {id} accepted");
                            invalid += 1;
                        }
                        _ => acceptable += 1,
                    }
                }
            }
        }
        (valid, invalid, acceptable)
    }

    #[test]
    fn der_signatures() {
        let (valid, invalid, acceptable) = run(vectors::WYCHEPROOF_P256_DER, true);
        assert!(valid > 0 && invalid > 0);
        assert_eq!(acceptable, 0);
    }

    #[test]
    fn fixed_signatures() {
        let (valid, invalid, acceptable) = run(vectors::WYCHEPROOF_P256_P1363, false);
        assert!(valid > 0 && invalid > 0);
        assert_eq!(acceptable, 0);
    }
}
