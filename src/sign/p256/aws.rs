//! ECDSA P-256 checks on AWS-LC (`sign-p256`, 1.5.0).

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ParsedPublicKey};

use crate::error::Result;

#[derive(Clone)]
pub(super) struct PublicKey {
    der: ParsedPublicKey,
    fixed: ParsedPublicKey,
}

impl PublicKey {
    /// A SEC1 point or a DER `SubjectPublicKeyInfo`.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let der = ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, bytes)
            .map_err(crate::sign::key_rejected)?;
        let fixed = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, bytes)
            .map_err(crate::sign::key_rejected)?;
        Ok(Self { der, fixed })
    }

    pub(super) fn check_der(&self, message: &[u8], signature: &[u8]) -> bool {
        self.der.verify_sig(message, signature).is_ok()
    }

    pub(super) fn check_fixed(&self, message: &[u8], signature: &[u8]) -> bool {
        self.fixed.verify_sig(message, signature).is_ok()
    }
}
