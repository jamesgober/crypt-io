//! Ed25519 signing and checking (RFC 8032, pure mode).
//!
//! Two backends serve the same types: AWS-LC (`sign-ed25519`, 1.3.0)
//! and pure Rust over `ed25519-dalek` (`sign-ed25519-pure`, 1.8.0), which
//! needs no C compiler. With both features on, AWS-LC serves the types
//! and the pure backend only takes part in tests.

use core::fmt;

use crate::error::{Error, Result};

#[cfg(feature = "sign-ed25519")]
mod aws;
#[cfg(feature = "sign-ed25519-pure")]
#[cfg_attr(feature = "sign-ed25519", allow(dead_code))]
mod pure;

#[cfg(feature = "sign-ed25519")]
use self::aws as backend;
#[cfg(not(feature = "sign-ed25519"))]
use self::pure as backend;

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Length of an Ed25519 public key in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 private key seed in bytes.
pub const ED25519_SEED_LEN: usize = 32;

/// An Ed25519 private key (RFC 8032).
///
/// Signatures are deterministic: the same key and message always give
/// the same 64 bytes. DKIM's `ed25519-sha256` (RFC 8463) signs the
/// SHA-256 of the canonicalized header data with this, and JOSE calls
/// it `EdDSA`.
///
/// The private key is wiped when the key is dropped: AWS-LC cleanses it,
/// and the pure-Rust backend zeroizes it. Signing is constant time.
/// `Debug` prints only the public key. The type is `Send` and `Sync`, so
/// one key can sign from many threads.
///
/// New in 1.3.0. Requires the `sign-ed25519` feature (AWS-LC) or, since
/// 1.8.0, `sign-ed25519-pure` (pure Rust, no C compiler). Both give the
/// same keys and signatures.
///
/// # Example
///
/// ```
/// use crypt_io::sign::Ed25519SigningKey;
///
/// // RFC 8032 section 7.1, test 1.
/// let seed = [
///     0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
///     0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
///     0x1c, 0xae, 0x7f, 0x60,
/// ];
/// let key = Ed25519SigningKey::from_seed(&seed)?;
/// let signature = key.sign(b"");
/// assert_eq!(&signature[..4], &[0xe5, 0x56, 0x43, 0x00]);
/// # Ok::<(), crypt_io::Error>(())
/// ```
pub struct Ed25519SigningKey {
    inner: backend::SigningKey,
}

impl Ed25519SigningKey {
    /// Parse an unencrypted PKCS#8 private key (RFC 5208 v1 or
    /// RFC 5958 v2, DER). This is what `openssl genpkey -algorithm
    /// ed25519` writes (base64 between the PEM lines). If a v2 document
    /// carries the public key, it must match the private key.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`](crate::Error::Sign) if `der` is not a valid
    /// Ed25519 PKCS#8 document.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        backend::SigningKey::from_pkcs8_der(der).map(|inner| Self { inner })
    }

    /// Build a key from its 32-byte private seed (RFC 8032 section 5.1.5;
    /// the "secret key" in the RFC's test vectors).
    ///
    /// A public key is also 32 bytes; passing one here gives a working
    /// but wrong key that no check can detect. Prefer
    /// [`from_pkcs8_der`](Self::from_pkcs8_der) when you have the
    /// PKCS#8 file.
    ///
    /// # Errors
    ///
    /// [`Error::Sign`](crate::Error::Sign) if the backend cannot build
    /// the key (it does not reject any seed value).
    pub fn from_seed(seed: &[u8; ED25519_SEED_LEN]) -> Result<Self> {
        backend::SigningKey::from_seed(seed).map(|inner| Self { inner })
    }

    /// Sign `message`.
    ///
    /// # Panics
    ///
    /// Only if AWS-LC fails internally (for example, cannot allocate),
    /// which does not happen for a valid key; the same contract as
    /// `aws-lc-rs`. The pure-Rust backend never panics here.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        self.inner.sign(message)
    }

    /// The 32-byte public key, as published in a DKIM `p=` record
    /// (base64) or a JWK `x` member (base64url).
    #[must_use]
    pub fn public_key(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.inner.public_key()
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("public_key", &Hex(self.public_key()))
            .finish_non_exhaustive()
    }
}

/// Encodings of the eight Ed25519 points of small order (orders 1, 2, 4
/// and 8), including the two non-canonical ones (y = p, y = p + 1), with
/// the sign bit masked off. The same list libsodium uses.
const SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Whether `key` encodes a point of small order (see [`SMALL_ORDER`]).
/// With such a key one signature checks for every message, so it binds
/// its owner to nothing. Used by the COSE (passkey) path, which has no
/// reason to accept one. The keys are public, so the comparison need not
/// be constant time.
pub(crate) fn is_small_order(key: [u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
    SMALL_ORDER
        .iter()
        .any(|bad| key[..31] == bad[..31] && key[31] & 0x7f == bad[31])
}

/// An Ed25519 public key, parsed once, for checking signatures (RFC 8032).
///
/// Build it from the 32-byte key a DKIM `p=` record (base64) or a JWK
/// `x` member (base64url) carries, then call [`check`](Self::check) for
/// each signature. Parsing happens once, so checking many signatures
/// with one key costs only the verification.
///
/// The key is public: it is `Clone`, and `Debug` prints it in hex. The
/// type is `Send` and `Sync`.
///
/// New in 1.4.0. Requires the `sign-ed25519` feature or, since 1.8.0,
/// `sign-ed25519-pure`; both accept and reject the same keys and
/// signatures.
///
/// # Example
///
/// ```
/// use crypt_io::sign::{Ed25519PublicKey, Ed25519SigningKey};
///
/// let signing = Ed25519SigningKey::from_seed(&[7u8; 32])?;
/// let signature = signing.sign(b"message");
///
/// let public = Ed25519PublicKey::from_bytes(&signing.public_key())?;
/// public.check(b"message", &signature)?;
/// assert_eq!(
///     public.check(b"tampered", &signature),
///     Err(crypt_io::Error::AuthenticationFailed)
/// );
/// # Ok::<(), crypt_io::Error>(())
/// ```
#[derive(Clone)]
pub struct Ed25519PublicKey {
    inner: backend::PublicKey,
    bytes: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl Ed25519PublicKey {
    /// Take a raw 32-byte Ed25519 public key.
    ///
    /// The point is decoded lazily, as AWS-LC does: bytes that are not a
    /// point, or not its canonical encoding (`y` at or above the field
    /// prime, or `x = 0` with the sign bit set), make a key that fails
    /// every [`check`](Self::check) with `AuthenticationFailed`.
    ///
    /// Keys of small order are accepted, as RFC 8032 allows: with one, a
    /// single signature checks for every message, so it cannot be forged
    /// for an honest key but binds its owner to nothing. Where a
    /// signature must tie a key holder to one message (audit logs,
    /// non-repudiation), refuse such keys at registration.
    /// [`CosePublicKey`](super::CosePublicKey) already does (1.6.0). Keys
    /// of mixed order are accepted too.
    ///
    /// # Errors
    ///
    /// None on either backend today; the `Result` leaves room for a
    /// stricter one.
    pub fn from_bytes(public_key: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self> {
        backend::PublicKey::from_bytes(public_key).map(|inner| Self {
            inner,
            bytes: *public_key,
        })
    }

    /// Check that `signature` is this key's Ed25519 signature of
    /// `message`.
    ///
    /// # Errors
    ///
    /// [`Error::AuthenticationFailed`](crate::Error::AuthenticationFailed)
    /// if it is not: a wrong or altered signature, a different message,
    /// or a signature that is not 64 bytes. Non-canonical signatures
    /// (`S` not reduced, RFC 8032 section 5.1.7) are rejected.
    pub fn check(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let Ok(signature) = <&[u8; ED25519_SIGNATURE_LEN]>::try_from(signature) else {
            return Err(Error::AuthenticationFailed);
        };
        if self.inner.check(message, signature) {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed)
        }
    }

    /// The 32 key bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.bytes
    }
}

impl PartialEq for Ed25519PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Ed25519PublicKey {}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ed25519PublicKey")
            .field(&Hex(self.bytes))
            .finish()
    }
}

struct Hex([u8; ED25519_PUBLIC_KEY_LEN]);

impl fmt::Debug for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alloc::format;

    const SEED: [u8; 32] = [7u8; 32];

    #[cfg(feature = "sign-ed25519")]
    #[test]
    fn sign_verifies_with_the_public_key() {
        use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
        let key = Ed25519SigningKey::from_seed(&SEED).unwrap();
        let sig = key.sign(b"hello");
        UnparsedPublicKey::new(&ED25519, key.public_key())
            .verify(b"hello", &sig)
            .unwrap();
        assert!(
            UnparsedPublicKey::new(&ED25519, key.public_key())
                .verify(b"hellO", &sig)
                .is_err()
        );
    }

    #[test]
    fn debug_shows_only_the_public_key() {
        let key = Ed25519SigningKey::from_seed(&SEED).unwrap();
        let text = format!("{key:?}");
        assert!(text.starts_with("Ed25519SigningKey { public_key: "));
        assert!(!text.contains(&"07".repeat(32)));
    }

    #[test]
    fn is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<Ed25519SigningKey>();
    }

    #[test]
    fn rejects_garbage_pkcs8() {
        assert!(matches!(
            Ed25519SigningKey::from_pkcs8_der(&[0x30, 0x03, 0x02, 0x01, 0x00]),
            Err(crate::Error::Sign(_))
        ));
        assert!(Ed25519SigningKey::from_pkcs8_der(&[]).is_err());
    }
}

/// The AWS-LC and pure-Rust backends against each other (both features
/// on, as in `--all-features`).
#[cfg(all(test, feature = "sign-ed25519", feature = "sign-ed25519-pure"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::trivially_copy_pass_by_ref,
    clippy::too_many_lines
)]
mod cross_backend {
    use super::{aws, pure};
    use alloc::vec::Vec;

    /// Group order L, little endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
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
        fn array<const N: usize>(&mut self) -> [u8; N] {
            let mut a = [0u8; N];
            self.fill(&mut a);
            a
        }
    }

    /// Little-endian 256-bit `a + b` (no overflow for these inputs).
    fn add(a: &[u8], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(a[i]) + u16::from(b[i]) + carry;
            out[i] = v.to_le_bytes()[0];
            carry = v >> 8;
        }
        out
    }

    fn same_check(key: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> Option<bool> {
        let a = aws::PublicKey::from_bytes(key).ok();
        let p = pure::PublicKey::from_bytes(key).ok();
        let a = a.map(|k| k.check(message, sig));
        let p = p.map(|k| k.check(message, sig));
        // A key one backend cannot parse checks nothing on the other.
        assert_eq!(
            a.unwrap_or(false),
            p.unwrap_or(false),
            "key {key:02x?} sig {sig:02x?}"
        );
        a
    }

    #[test]
    fn same_keys_and_signatures_both_ways() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for len in [0usize, 1, 31, 32, 63, 64, 111, 112, 127, 128, 1000] {
            for _ in 0..8 {
                let seed: [u8; 32] = rng.array();
                let mut message = alloc::vec![0u8; len];
                rng.fill(&mut message);
                let a = aws::SigningKey::from_seed(&seed).unwrap();
                let p = pure::SigningKey::from_seed(&seed).unwrap();
                assert_eq!(a.public_key(), p.public_key());
                let sig = a.sign(&message);
                assert_eq!(sig, p.sign(&message), "deterministic, same bytes");
                let key = a.public_key();
                assert!(
                    aws::PublicKey::from_bytes(&key)
                        .unwrap()
                        .check(&message, &sig)
                );
                assert!(
                    pure::PublicKey::from_bytes(&key)
                        .unwrap()
                        .check(&message, &sig)
                );
            }
        }
    }

    /// Keys that do not decode, small-order keys and non-canonical
    /// encodings: both backends take any 32 bytes, then give the same
    /// answer for every check.
    #[test]
    fn same_checks_on_odd_keys() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let mut keys: Vec<[u8; 32]> = (0..200).map(|_| rng.array()).collect();
        // Every small-order encoding, both sign bits.
        for bad in super::SMALL_ORDER {
            keys.push(bad);
            let mut b = bad;
            b[31] |= 0x80;
            keys.push(b);
        }
        // Non-canonical y (p to 2^255 - 1), both sign bits.
        for i in 0u8..19 {
            let mut k = [0xffu8; 32];
            k[0] = 0xed + i;
            k[31] = 0x7f;
            keys.push(k);
            k[31] = 0xff;
            keys.push(k);
        }
        let (mut usable, mut unusable) = (0, 0);
        for k in &keys {
            assert!(aws::PublicKey::from_bytes(k).is_ok());
            assert!(pure::PublicKey::from_bytes(k).is_ok());
            let mut sigs: Vec<[u8; 64]> = alloc::vec![[0u8; 64], rng.array()];
            for r in super::SMALL_ORDER {
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(&r);
                sigs.push(sig);
            }
            let mut any = false;
            for sig in &sigs {
                for m in [&b""[..], b"a", b"message"] {
                    any |= same_check(k, m, sig) == Some(true);
                }
            }
            // A decodable key still verifies its own (R = identity,
            // S = 0) signature only if small order; count the rest.
            if any {
                usable += 1;
            } else {
                unusable += 1;
            }
        }
        assert!(usable > 0 && unusable > 0);
    }

    #[test]
    fn same_checks_on_malformed_signatures() {
        let mut rng = Rng(0x0bad_cafe_f00d_d00d);
        let (mut ok, mut rejected) = (0, 0);
        let mut tally = |r: Option<bool>| {
            if r == Some(true) {
                ok += 1;
            } else {
                rejected += 1;
            }
        };
        for round in 0..8 {
            let seed: [u8; 32] = rng.array();
            let signer = aws::SigningKey::from_seed(&seed).unwrap();
            let key = signer.public_key();
            let message = round.to_string().into_bytes();
            let sig = signer.sign(&message);
            tally(same_check(&key, &message, &sig));

            // S + L: the same signature with S not reduced.
            let mut big = sig;
            big[32..].copy_from_slice(&add(&sig[32..], &L));
            tally(same_check(&key, &message, &big));
            // S = L, S = L + 1, S with the top bits set.
            let mut s_l = sig;
            s_l[32..].copy_from_slice(&L);
            tally(same_check(&key, &message, &s_l));
            let mut one = [0u8; 32];
            one[0] = 1;
            s_l[32..].copy_from_slice(&add(&L, &one));
            tally(same_check(&key, &message, &s_l));
            let mut top = sig;
            top[63] |= 0xe0;
            tally(same_check(&key, &message, &top));
            // Every single-bit flip of the signature.
            for bit in 0..512 {
                let mut flipped = sig;
                flipped[bit / 8] ^= 1 << (bit % 8);
                tally(same_check(&key, &message, &flipped));
            }
            // Random signatures.
            tally(same_check(&key, &message, &rng.array()));
        }
        // Small-order keys with the signature (R = identity, S = 0),
        // and R from the same list, over a few messages.
        for bad in super::SMALL_ORDER {
            for r in super::SMALL_ORDER {
                for m in [&b""[..], b"a", b"message"] {
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(&r);
                    tally(same_check(&bad, m, &sig));
                }
            }
        }
        assert!(ok > 0 && rejected > 0);
    }

    /// PKCS#8 documents both ways: accepted or not, the same key, and
    /// the same error.
    #[test]
    fn same_pkcs8_results() {
        let h = |s: &str| hex::decode(s).unwrap();
        let seed = [0x42u8; 32];
        let pk = aws::SigningKey::from_seed(&seed).unwrap().public_key();
        let with = |prefix: &str, tail: &[u8]| {
            let mut d = h(prefix);
            d.extend_from_slice(&seed);
            d.extend_from_slice(tail);
            d
        };
        let mut v2 = alloc::vec![0x81, 0x21, 0x00];
        v2.extend_from_slice(&pk);
        let mut v2_wrong = v2.clone();
        v2_wrong[3] ^= 1;
        let cat = |parts: &[&[u8]]| parts.concat();
        let off_curve = h("c3fc73bb00ee675f0ba51ec82579f14862ec25cf8e637b9dda79abc68b841fc5");
        let docs: Vec<(&str, Vec<u8>)> = alloc::vec![
            ("v1", with("302e020100300506032b657004220420", &[])),
            ("v2 with key", with("3051020101300506032b657004220420", &v2)),
            (
                "v2 without key",
                with("302e020101300506032b657004220420", &[])
            ),
            (
                "v2 wrong key",
                with("3051020101300506032b657004220420", &v2_wrong)
            ),
            (
                "v2 zero key",
                with(
                    "3051020101300506032b657004220420",
                    &cat(&[&[0x81, 0x21, 0x00], &[0; 32]])
                )
            ),
            (
                "v2 off-curve key",
                with(
                    "3051020101300506032b657004220420",
                    &cat(&[&[0x81, 0x21, 0x00], &off_curve])
                )
            ),
            ("v1 with key", with("3051020100300506032b657004220420", &v2)),
            (
                "v1 attributes",
                with("3030020100300506032b657004220420", &[0xa0, 0x00])
            ),
            (
                "v1 attributes, any content",
                with(
                    "3033020100300506032b657004220420",
                    &[0xa0, 0x03, 0xff, 0xff, 0xff]
                )
            ),
            (
                "v2 attributes, no key",
                with("3030020101300506032b657004220420", &[0xa0, 0x00])
            ),
            (
                "v2 attributes and key",
                with(
                    "3053020101300506032b657004220420",
                    &cat(&[&[0xa0, 0x00], &v2])
                )
            ),
            (
                "v2 key then attributes",
                with(
                    "3053020101300506032b657004220420",
                    &cat(&[&v2, &[0xa0, 0x00]])
                )
            ),
            (
                "v2 key twice",
                with("3074020101300506032b657004220420", &cat(&[&v2, &v2]))
            ),
            (
                "v2 element after key",
                with(
                    "3053020101300506032b657004220420",
                    &cat(&[&v2, &[0x05, 0x00]])
                )
            ),
            (
                "v1 element after seed",
                with("3030020100300506032b657004220420", &[0x05, 0x00])
            ),
            (
                "attributes, long length",
                with(
                    "3033020100300506032b657004220420",
                    &[0xa0, 0x81, 0x02, 0x05, 0x00]
                )
            ),
            (
                "attributes, tag 80",
                with("3030020100300506032b657004220420", &[0x80, 0x00])
            ),
            (
                "key, 31 bytes",
                with(
                    "3050020101300506032b657004220420",
                    &cat(&[&[0x81, 0x20, 0x00], &pk[..31]])
                )
            ),
            (
                "key, 33 bytes",
                with(
                    "3052020101300506032b657004220420",
                    &cat(&[&[0x81, 0x22, 0x00], &pk, &[0]])
                )
            ),
            (
                "key, unused bits",
                with(
                    "3051020101300506032b657004220420",
                    &cat(&[&[0x81, 0x21, 0x01], &pk])
                )
            ),
            (
                "key, constructed tag",
                with(
                    "3051020101300506032b657004220420",
                    &cat(&[&[0xa1, 0x21, 0x00], &pk])
                )
            ),
            (
                "key, BIT STRING tag",
                with(
                    "3051020101300506032b657004220420",
                    &cat(&[&[0x03, 0x21, 0x00], &pk])
                )
            ),
            ("version 2", with("302e020102300506032b657004220420", &[])),
            (
                "version 0, two bytes",
                with("302f02020000300506032b657004220420", &[])
            ),
            ("version -1", with("302e0201ff300506032b657004220420", &[])),
            ("X25519 OID", with("302e020100300506032b656e04220420", &[])),
            (
                "NULL parameters",
                with("3030020100300706032b6570050004220420", &[])
            ),
            (
                "seed, 31 bytes",
                h(
                    "302d020100300506032b65700421041f4242424242424242424242424242424242424242424242424242424242424242"
                )
            ),
            (
                "seed, 33 bytes",
                with("302f020100300506032b657004230421", &[0x42])
            ),
            (
                "outer, long length",
                with("30812e020100300506032b657004220420", &[])
            ),
            (
                "outer, SET tag",
                with("312e020100300506032b657004220420", &[])
            ),
            (
                "outer, length too long",
                with("302f020100300506032b657004220420", &[])
            ),
            (
                "outer, length too short",
                with("302d020100300506032b657004220420", &[])
            ),
            (
                "bytes after, one",
                with("302e020100300506032b657004220420", &[0])
            ),
            (
                "bytes after, 100",
                with("302e020100300506032b657004220420", &[0xff; 100])
            ),
            (
                "bytes after, element",
                with("302e020100300506032b657004220420", &[0x30, 0x00])
            ),
            (
                "truncated",
                with("302e020100300506032b657004220420", &[])[..40].to_vec()
            ),
            (
                "empty SEQUENCE body",
                alloc::vec![0x30, 0x03, 0x02, 0x01, 0x00]
            ),
            ("empty", Vec::new()),
        ];
        let mut accepted = 0;
        for (name, der) in &docs {
            let a = aws::SigningKey::from_pkcs8_der(der).map(|k| k.public_key());
            let p = pure::SigningKey::from_pkcs8_der(der).map(|k| k.public_key());
            assert_eq!(a, p, "{name}");
            if let Ok(key) = a {
                assert_eq!(key, pk, "{name}");
                accepted += 1;
            }
        }
        assert_eq!(accepted, 10);
    }
}

#[cfg(all(test, feature = "sign-ed25519", feature = "sign-ed25519-pure"))]
// Generated data shared with tests/: held to the test files' lints, not the library's.
#[allow(clippy::pedantic, clippy::all)]
#[path = "../../tests/data/verify_vectors.rs"]
mod wycheproof_vectors;

/// Every Wycheproof Ed25519 case through both backends at once: each must
/// give the published verdict, and the two must agree on every case,
/// "acceptable" ones included.
#[cfg(all(test, feature = "sign-ed25519", feature = "sign-ed25519-pure"))]
#[allow(clippy::unwrap_used)]
mod wycheproof_both_backends {
    use super::wycheproof_vectors as vectors;
    use super::{ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, aws, pure};
    use alloc::vec::Vec;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn every_case() {
        let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
        for g in vectors::WYCHEPROOF_ED25519 {
            let key: [u8; ED25519_PUBLIC_KEY_LEN] = h(g.public_key).try_into().unwrap();
            let a = aws::PublicKey::from_bytes(&key).unwrap();
            let p = pure::PublicKey::from_bytes(&key).unwrap();
            for &(id, message, signature, result) in g.tests {
                let m = h(message);
                let (on_aws, on_pure) = match <[u8; ED25519_SIGNATURE_LEN]>::try_from(h(signature))
                {
                    Ok(s) => (a.check(&m, &s), p.check(&m, &s)),
                    // The public check refuses any other length first.
                    Err(_) => (false, false),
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
        assert!(valid > 0 && invalid > 0, "{valid} {invalid} {acceptable}");
    }
}
