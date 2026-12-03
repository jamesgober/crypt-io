//! Ed25519 on AWS-LC (`sign-ed25519`, 1.3.0).
//!
//! The private key lives inside AWS-LC, which cleanses every allocation
//! when it frees it.

// Fixed-size arrays by reference: the same signatures as the pure-Rust
// backend, so `super` calls either one the same way.
#![allow(clippy::trivially_copy_pass_by_ref)]

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, ParsedPublicKey};

use super::{ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN};
use crate::error::Result;
use crate::sign::key_rejected;

pub(super) struct SigningKey(Ed25519KeyPair);

impl SigningKey {
    pub(super) fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        Ed25519KeyPair::from_pkcs8(der)
            .map(Self)
            .map_err(key_rejected)
    }

    pub(super) fn from_seed(seed: &[u8; ED25519_SEED_LEN]) -> Result<Self> {
        Ed25519KeyPair::from_seed_unchecked(seed)
            .map(Self)
            .map_err(key_rejected)
    }

    pub(super) fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        let signature = self.0.sign(message);
        let mut out = [0u8; ED25519_SIGNATURE_LEN];
        out.copy_from_slice(signature.as_ref());
        out
    }

    pub(super) fn public_key(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        let mut out = [0u8; ED25519_PUBLIC_KEY_LEN];
        out.copy_from_slice(self.0.public_key().as_ref());
        out
    }
}

#[derive(Clone)]
pub(super) struct PublicKey(ParsedPublicKey);

impl PublicKey {
    pub(super) fn from_bytes(public_key: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self> {
        ParsedPublicKey::new(&ED25519, public_key)
            .map(Self)
            .map_err(key_rejected)
    }

    pub(super) fn check(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        self.0.verify_sig(message, signature).is_ok()
    }
}
