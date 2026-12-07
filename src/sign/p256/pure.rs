//! ECDSA P-256 with SHA-256 in pure Rust (`sign-p256-pure`, 1.9.0).
//!
//! Curve arithmetic comes from the `RustCrypto` `p256` crate. Everything
//! above it is crypt-io's own, so that the rules are the ones AWS-LC
//! applies and no further crates are needed:
//!
//! - the ECDSA equations (FIPS 186-5 section 6.4), a dozen lines;
//! - RFC 6979 deterministic nonces over crypt-io's HMAC-SHA256;
//! - strict DER for signatures (`SEQUENCE { INTEGER r, INTEGER s }`),
//!   `SubjectPublicKeyInfo` and PKCS#8 private keys.
//!
//! Signing is constant time: fixed-base scalar multiplication and
//! scalar inversion in `p256` do not branch on secrets. Checking works
//! on public values only and uses the faster variable-time routines.
//! The private scalar is wiped when the key is dropped.

// Secrets (the scalar, nonce inputs) are passed by reference, not
// copied around the stack.
#![allow(clippy::trivially_copy_pass_by_ref)]

use ::p256::elliptic_curve::Field as _;
use ::p256::elliptic_curve::ops::{Invert, MulByGeneratorVartime, Reduce};
use ::p256::elliptic_curve::point::AffineCoordinates;
use ::p256::elliptic_curve::sec1::ToSec1Point;
use ::p256::elliptic_curve::{Group, PrimeField};
use ::p256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{P256_FIXED_SIGNATURE_LEN, P256_SEC1_UNCOMPRESSED_LEN};
use crate::error::{Error, Result};
use crate::hmac_core::HmacSha256;

const INVALID_ENCODING: Error = Error::Sign("key rejected: invalid encoding");
const WRONG_ALGORITHM: Error = Error::Sign("key rejected: not a key for this algorithm");
const INCONSISTENT: Error = Error::Sign("key rejected: inconsistent key components");

/// `id-ecPublicKey` (RFC 5480): 1.2.840.10045.2.1.
const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1` / `prime256v1` (RFC 5480): 1.2.840.10045.3.1.7.
const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

// ---------------------------------------------------------------------
// Public keys and checks
// ---------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct PublicKey(ProjectivePoint);

impl PublicKey {
    /// A SEC1 point (compressed or uncompressed) or a DER
    /// `SubjectPublicKeyInfo`.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let point = if bytes.first() == Some(&0x30) {
            parse_spki(bytes)?
        } else {
            bytes
        };
        decode_point(point)
            .map(|key| Self(key.to_projective()))
            .ok_or(INVALID_ENCODING)
    }

    pub(super) fn check_der(&self, message: &[u8], signature: &[u8]) -> bool {
        parse_der_signature(signature).is_some_and(|(r, s)| self.verify(message, &r, &s))
    }

    pub(super) fn check_fixed(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != P256_FIXED_SIGNATURE_LEN {
            return false;
        }
        let (r, s) = signature.split_at(32);
        self.verify(message, &field_bytes(r), &field_bytes(s))
    }

    /// FIPS 186-5 section 6.4.2: `r` and `s` must be in `1..n`, and the
    /// x-coordinate of `[u1]G + [u2]Q`, reduced mod `n`, must be `r`.
    /// `s` may be high, as on AWS-LC.
    fn verify(&self, message: &[u8], r: &FieldBytes, s: &FieldBytes) -> bool {
        let r = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(*r));
        let s = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(*s));
        let (Some(r), Some(s)) = (r, s) else {
            return false;
        };
        let z = reduce(&field_bytes(&Sha256::digest(message)));
        let s_inv = *s.invert_vartime();
        let point = ProjectivePoint::mul_by_generator_and_mul_add_vartime(
            &(z * s_inv),
            &(*r * s_inv),
            &self.0,
        );
        if bool::from(point.is_identity()) {
            return false;
        }
        reduce(&point.to_affine().x()) == *r
    }
}

/// A 32-byte big-endian value reduced mod `n` (the `bits2int` and
/// `int2octets` steps for P-256, where `qlen` = 256).
fn reduce(bytes: &FieldBytes) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(bytes)
}

/// A SEC1 point: compressed, uncompressed or hybrid (`0x06` / `0x07`,
/// uncompressed with the parity of `y` in the tag, which AWS-LC also
/// takes). The identity is refused.
fn decode_point(point: &[u8]) -> Option<::p256::PublicKey> {
    match point {
        [tag @ (0x06 | 0x07), xy @ ..] if xy.len() == 64 => {
            if (xy[63] & 1) != (tag & 1) {
                return None;
            }
            let mut plain = [0u8; P256_SEC1_UNCOMPRESSED_LEN];
            plain[0] = 0x04;
            plain[1..].copy_from_slice(xy);
            ::p256::PublicKey::from_sec1_bytes(&plain).ok()
        }
        _ => ::p256::PublicKey::from_sec1_bytes(point).ok(),
    }
}

/// `SubjectPublicKeyInfo` for an EC key on P-256 (RFC 5480): the SEC1
/// point inside it.
fn parse_spki(der: &[u8]) -> Result<&[u8]> {
    // Bytes after the SEQUENCE are ignored, as AWS-LC ignores them.
    let (body, _after) = read(der, 0x30)?;
    let (algorithm, rest) = read(body, 0x30)?;
    let (point, rest) = read(rest, 0x03)?;
    if !rest.is_empty() {
        return Err(INVALID_ENCODING);
    }
    check_algorithm(algorithm)?;
    match point {
        [0, point @ ..] => Ok(point),
        _ => Err(INVALID_ENCODING),
    }
}

/// `AlgorithmIdentifier { id-ecPublicKey, namedCurve secp256r1 }`.
fn check_algorithm(algorithm: &[u8]) -> Result<()> {
    let (oid, params) = read(algorithm, 0x06)?;
    if oid != EC_PUBLIC_KEY_OID {
        return Err(WRONG_ALGORITHM);
    }
    let (curve, rest) = read(params, 0x06).map_err(|_| INVALID_ENCODING)?;
    if !rest.is_empty() {
        return Err(INVALID_ENCODING);
    }
    if curve != P256_OID {
        return Err(WRONG_ALGORITHM);
    }
    Ok(())
}

/// A strict DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`),
/// nothing after it: `r` and `s` as 32-byte big-endian values (the range
/// check is the caller's).
fn parse_der_signature(der: &[u8]) -> Option<(FieldBytes, FieldBytes)> {
    let (body, after) = read(der, 0x30).ok()?;
    if !after.is_empty() {
        return None;
    }
    let (r, rest) = read_unsigned(body)?;
    let (s, rest) = read_unsigned(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((r, s))
}

/// A positive DER `INTEGER` of at most 32 bytes, as a big-endian field
/// element.
fn read_unsigned(input: &[u8]) -> Option<(FieldBytes, &[u8])> {
    let (value, rest) = read(input, 0x02).ok()?;
    let value = match value {
        // Empty, or negative.
        [] => return None,
        [first, ..] if *first >= 0x80 => return None,
        // A leading zero is allowed only before a byte with the top bit
        // set (DER: shortest form).
        [0, next, ..] if *next < 0x80 => return None,
        [0, digits @ ..] => digits,
        _ => value,
    };
    if value.len() > 32 {
        return None;
    }
    let mut out = FieldBytes::default();
    out[32 - value.len()..].copy_from_slice(value);
    Some((out, rest))
}

// ---------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------

/// The private scalar (wiped on drop by `SecretKey`) and the public
/// point, kept encoded.
pub(super) struct SigningKey {
    secret: SecretKey,
    public: [u8; P256_SEC1_UNCOMPRESSED_LEN],
}

impl SigningKey {
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub(super) fn generate() -> Result<Self> {
        // A random 256-bit value is below the group order with
        // probability 1 - 2^-32, so this loop all but never repeats.
        for _ in 0..64 {
            let mut bytes = Zeroizing::new([0u8; 32]);
            crate::rng::fill(&mut bytes[..])?;
            if let Ok(key) = Self::from_bytes(&bytes) {
                return Ok(key);
            }
        }
        Err(Error::RandomFailure("P-256 key generation"))
    }

    pub(super) fn from_bytes(scalar: &[u8; 32]) -> Result<Self> {
        let secret =
            SecretKey::from_bytes(&FieldBytes::from(*scalar)).map_err(|_| INVALID_ENCODING)?;
        let public = encode_public(&secret);
        Ok(Self { secret, public })
    }

    pub(super) fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let (scalar, public_key) = parse_pkcs8(der)?;
        let key = Self::from_bytes(&scalar)?;
        if let Some(public_key) = public_key {
            // Any SEC1 form, as long as it is this key's point.
            let point = decode_point(public_key).ok_or(INVALID_ENCODING)?;
            if point != key.secret.public_key() {
                return Err(INCONSISTENT);
            }
        }
        Ok(key)
    }

    pub(super) fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut bytes = self.secret.to_bytes();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&bytes);
        bytes.zeroize();
        out
    }

    pub(super) fn to_pkcs8_der(&self) -> Zeroizing<alloc::vec::Vec<u8>> {
        // RFC 5958 v1 with RFC 5915 `ECPrivateKey` inside, the layout
        // OpenSSL and AWS-LC write: curve named in the algorithm, not
        // repeated in the key, and the public key included.
        const HEAD: [u8; 36] = [
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
            0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
        ];
        const PUBLIC: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];
        let mut der = Zeroizing::new(alloc::vec::Vec::with_capacity(138));
        der.extend_from_slice(&HEAD);
        der.extend_from_slice(&self.to_bytes()[..]);
        der.extend_from_slice(&PUBLIC);
        der.extend_from_slice(&self.public);
        der
    }

    pub(super) fn public_key_sec1(&self) -> [u8; P256_SEC1_UNCOMPRESSED_LEN] {
        self.public
    }

    /// FIPS 186-5 section 6.4.1 with `k` from RFC 6979. Names as in
    /// the standard.
    #[allow(clippy::many_single_char_names)]
    pub(super) fn sign_fixed(&self, message: &[u8]) -> [u8; P256_FIXED_SIGNATURE_LEN] {
        let h1 = field_bytes(&Sha256::digest(message));
        let z = reduce(&h1);
        let mut d = *self.secret.to_nonzero_scalar();
        let mut x = self.to_bytes();
        let mut nonces = Rfc6979::new(&x, &h1);
        x.zeroize();
        let (r, s) = loop {
            let mut k = nonces.next();
            // Constant-time inversion and fixed-base multiplication.
            let mut k_inv = *k.invert();
            let point = ProjectivePoint::mul_by_generator(&*k).to_affine();
            let r = reduce(&point.x());
            let s = k_inv * (z + r * d);
            k.zeroize();
            k_inv.zeroize();
            // `r` or `s` of zero: take the next nonce (RFC 6979 3.4).
            if !bool::from(r.is_zero()) && !bool::from(s.is_zero()) {
                break (r, s);
            }
        };
        d.zeroize();
        let mut out = [0u8; P256_FIXED_SIGNATURE_LEN];
        out[..32].copy_from_slice(&r.to_repr());
        out[32..].copy_from_slice(&s.to_repr());
        out
    }
}

fn encode_public(secret: &SecretKey) -> [u8; P256_SEC1_UNCOMPRESSED_LEN] {
    let point = secret.public_key().to_sec1_point(false);
    let mut out = [0u8; P256_SEC1_UNCOMPRESSED_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

fn field_bytes(bytes: &[u8]) -> FieldBytes {
    let mut out = FieldBytes::default();
    out.copy_from_slice(bytes);
    out
}

/// RFC 6979 section 3.2 nonces for P-256 with HMAC-SHA256. `qlen` and
/// `hlen` are both 256, so `bits2int` is the identity on 32 bytes and
/// `bits2octets(h1)` is `h1 mod q`.
struct Rfc6979 {
    k: Zeroizing<[u8; 32]>,
    v: Zeroizing<[u8; 32]>,
    /// A candidate was handed out, so the next call must first advance
    /// `K` and `V` (step h.3).
    used: bool,
}

impl Rfc6979 {
    fn new(x: &[u8; 32], h1: &FieldBytes) -> Self {
        // bits2octets(h1): h1 mod q, as 32 bytes.
        let h1 = reduce(h1).to_repr();
        let mut state = Self {
            k: Zeroizing::new([0u8; 32]),
            v: Zeroizing::new([1u8; 32]),
            used: false,
        };
        for round in [0x00, 0x01] {
            *state.k = state.mac(&[&state.v[..], &[round], &x[..], &h1[..]]);
            *state.v = state.mac(&[&state.v[..]]);
        }
        state
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = HmacSha256::new(&self.k[..]);
        for part in parts {
            mac.update(part);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&mac.finalize());
        out
    }

    /// The next candidate `k` in `1..q` (step h).
    fn next(&mut self) -> NonZeroScalar {
        loop {
            if self.used {
                *self.k = self.mac(&[&self.v[..], &[0x00]]);
                *self.v = self.mac(&[&self.v[..]]);
            }
            self.used = true;
            *self.v = self.mac(&[&self.v[..]]);
            let candidate =
                Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(FieldBytes::from(*self.v)));
            if let Some(k) = candidate {
                return k;
            }
        }
    }
}

/// The private scalar, left-padded to 32 bytes, and the SEC1 public key
/// if the key carries one.
type Pkcs8Parts<'a> = (Zeroizing<[u8; 32]>, Option<&'a [u8]>);

/// PKCS#8 (RFC 5208 v1 / RFC 5958 v2) around an RFC 5915
/// `ECPrivateKey` on P-256: the private scalar, and the public point if
/// the key carries one.
fn parse_pkcs8(der: &[u8]) -> Result<Pkcs8Parts<'_>> {
    let (body, _after) = read(der, 0x30)?;
    let (version, rest) = read(body, 0x02)?;
    if !matches!(version, [0 | 1]) {
        return Err(INVALID_ENCODING);
    }
    let (algorithm, rest) = read(rest, 0x30)?;
    check_algorithm(algorithm)?;
    let (private_key, mut rest) = read(rest, 0x04)?;
    // Attributes may follow. A v2 `[1]` public key here is refused, as
    // AWS-LC refuses it for EC keys: the point belongs in the
    // `ECPrivateKey`.
    if rest.first() == Some(&0xa0) {
        rest = read(rest, 0xa0)?.1;
    }
    if !rest.is_empty() {
        return Err(INVALID_ENCODING);
    }

    // ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING,
    //   [0] parameters OPTIONAL, [1] publicKey OPTIONAL }
    let (ec, after) = read(private_key, 0x30)?;
    if !after.is_empty() {
        return Err(INVALID_ENCODING);
    }
    let (version, rest) = read(ec, 0x02)?;
    if version != [1] {
        return Err(INVALID_ENCODING);
    }
    let (scalar, mut rest) = read(rest, 0x04)?;
    // RFC 5915 fixes the length at 32 bytes, but some encoders drop
    // leading zeros or add them: take any length, as AWS-LC does, and
    // let the range check refuse zero.
    let start = scalar.iter().position(|b| *b != 0).unwrap_or(scalar.len());
    let digits = &scalar[start..];
    if digits.len() > 32 {
        return Err(INVALID_ENCODING);
    }
    let mut padded = Zeroizing::new([0u8; 32]);
    padded[32 - digits.len()..].copy_from_slice(digits);
    if rest.first() == Some(&0xa0) {
        let (params, after) = read(rest, 0xa0)?;
        let (curve, extra) = read(params, 0x06)?;
        if !extra.is_empty() {
            return Err(INVALID_ENCODING);
        }
        if curve != P256_OID {
            return Err(WRONG_ALGORITHM);
        }
        rest = after;
    }
    let mut public_key = None;
    if rest.first() == Some(&0xa1) {
        let (wrapped, after) = read(rest, 0xa1)?;
        let (bits, extra) = read(wrapped, 0x03)?;
        if !extra.is_empty() {
            return Err(INVALID_ENCODING);
        }
        match bits {
            [0, point @ ..] => public_key = Some(point),
            _ => return Err(INVALID_ENCODING),
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(INVALID_ENCODING);
    }
    Ok((padded, public_key))
}

/// One DER element with the given tag: its contents and what follows.
/// Lengths must be in their shortest form.
fn read(input: &[u8], tag: u8) -> Result<(&[u8], &[u8])> {
    let [found, first, rest @ ..] = input else {
        return Err(INVALID_ENCODING);
    };
    if *found != tag {
        return Err(INVALID_ENCODING);
    }
    let (len, rest) = match *first {
        n @ 0..=0x7f => (usize::from(n), rest),
        0x81 => match rest {
            [n, rest @ ..] if *n >= 0x80 => (usize::from(*n), rest),
            _ => return Err(INVALID_ENCODING),
        },
        0x82 => match rest {
            [hi, lo, rest @ ..] if *hi != 0 => ((usize::from(*hi) << 8) | usize::from(*lo), rest),
            _ => return Err(INVALID_ENCODING),
        },
        _ => return Err(INVALID_ENCODING),
    };
    if rest.len() < len {
        return Err(INVALID_ENCODING);
    }
    Ok(rest.split_at(len))
}
