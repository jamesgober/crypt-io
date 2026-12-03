//! Ed25519 in pure Rust over `ed25519-dalek` (`sign-ed25519-pure`, 1.8.0).
//!
//! Builds with no C compiler, so static musl binaries can sign and
//! check. Signing is constant time (fixed-base scalar multiplication
//! over precomputed tables). The signing key and the expanded key made
//! for each signature are wiped on drop (`ed25519-dalek`'s `zeroize`
//! support); the seed is read in place from a PKCS#8 document, never
//! copied.
//!
//! Every input gets the same answer as on AWS-LC, and the tests run both
//! backends against each other:
//!
//! - Checking: `S` must be below the group order, `R` is compared byte
//!   for byte with `[S]B - [k]A` (cofactorless), small-order keys are
//!   accepted, and a key that does not decode, or whose encoding is not
//!   the canonical one, fails every check.
//! - PKCS#8: the same documents are accepted (v1, and v2 with or without
//!   the public key) and refused, with the same messages.

// Fixed-size arrays by reference: the same signatures as the AWS-LC
// backend, so `super` calls either one the same way.
#![allow(clippy::trivially_copy_pass_by_ref)]

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};

use super::{ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN};
use crate::error::{Error, Result};

const INVALID_ENCODING: Error = Error::Sign("key rejected: invalid encoding");
const WRONG_ALGORITHM: Error = Error::Sign("key rejected: not a key for this algorithm");

pub(super) struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    pub(super) fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let (seed, public_key) = parse_pkcs8(der)?;
        let key = ed25519_dalek::SigningKey::from_bytes(seed);
        if let Some(public_key) = public_key {
            if key.verifying_key().as_bytes() != public_key {
                return Err(INVALID_ENCODING);
            }
        }
        Ok(Self(key))
    }

    // Same signature as the AWS-LC backend, which can fail.
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn from_seed(seed: &[u8; ED25519_SEED_LEN]) -> Result<Self> {
        Ok(Self(ed25519_dalek::SigningKey::from_bytes(seed)))
    }

    pub(super) fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }

    pub(super) fn public_key(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.0.verifying_key().to_bytes()
    }
}

/// A public key as given. Like AWS-LC, any 32 bytes are taken here; a
/// key that does not decode, or is not canonically encoded, fails every
/// check.
#[derive(Clone)]
pub(super) struct PublicKey(Option<VerifyingKey>);

impl PublicKey {
    // Same signature as the AWS-LC backend.
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn from_bytes(public_key: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self> {
        let key = VerifyingKey::from_bytes(public_key)
            .ok()
            .filter(|key| key.to_edwards().compress().as_bytes() == public_key);
        Ok(Self(key))
    }

    pub(super) fn check(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        // `verify`, not `verify_strict`: the same rules as AWS-LC (see
        // the module docs).
        self.0.as_ref().is_some_and(|key| {
            key.verify(message, &Signature::from_bytes(signature))
                .is_ok()
        })
    }
}

/// The Ed25519 `OneAsymmetricKey` (RFC 5958, RFC 8410): the seed, and
/// the public key if the document carries one. Read the way AWS-LC reads
/// it: strict DER inside the outer `SEQUENCE`, attributes skipped, bytes
/// after the outer `SEQUENCE` ignored.
fn parse_pkcs8(der: &[u8]) -> Result<(&[u8; ED25519_SEED_LEN], Option<&[u8]>)> {
    const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

    let (body, _after) = read(der, 0x30)?;
    let (version, rest) = read(body, 0x02)?;
    let v2 = match version {
        [0] => false,
        [1] => true,
        _ => return Err(INVALID_ENCODING),
    };

    let (algorithm, rest) = read(rest, 0x30)?;
    let (oid, params) = read(algorithm, 0x06)?;
    if oid != ED25519_OID {
        return Err(WRONG_ALGORITHM);
    }
    if !params.is_empty() {
        return Err(INVALID_ENCODING);
    }

    let (private_key, mut rest) = read(rest, 0x04)?;
    let (seed, extra) = read(private_key, 0x04)?;
    if !extra.is_empty() {
        return Err(INVALID_ENCODING);
    }
    let seed: &[u8; ED25519_SEED_LEN] = seed.try_into().map_err(|_| INVALID_ENCODING)?;

    if rest.first() == Some(&0xa0) {
        rest = read(rest, 0xa0)?.1;
    }
    let mut public_key = None;
    if rest.first() == Some(&0x81) {
        let (bits, after) = read(rest, 0x81)?;
        match bits {
            [0, key @ ..] if v2 && key.len() == ED25519_PUBLIC_KEY_LEN => public_key = Some(key),
            _ => return Err(INVALID_ENCODING),
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(INVALID_ENCODING);
    }
    Ok((seed, public_key))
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
