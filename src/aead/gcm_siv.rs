//! AES-256-GCM-SIV ([RFC 8452]): deterministic, nonce-misuse-resistant
//! AEAD.
//!
//! [RFC 8452]: https://datatracker.ietf.org/doc/html/rfc8452
//!
//! The cipher is `aes_gcm_siv::Aes256GcmSiv` (`RustCrypto`, pure Rust).
//! It uses AES-NI + CLMUL on x86 / x86_64 and the ARMv8 crypto
//! extensions on aarch64 when the CPU has them, and a constant-time
//! software path otherwise. Every path produces the same bytes.
//!
//! The handle keeps only the AES key schedule of the key-generating
//! key. The `aead-aes-gcm-siv` feature turns on `zeroize`, so that
//! schedule is wiped when the handle is dropped (`aes/zeroize`). The
//! per-message subkeys are derived on each call and wiped by the
//! upstream crate; the POLYVAL key inside `polyval` 0.6 has the same
//! limit as the GHASH key of AES-256-GCM (see `docs/SECURITY.md`).

use alloc::vec::Vec;
use core::fmt;

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Key, Nonce, Tag};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::wipe::{reserve_wiping, wipe};

/// Length of an AES-256-GCM-SIV nonce, in bytes. Equal to `12`.
/// New in 1.11.0.
pub const AES_GCM_SIV_NONCE_LEN: usize = 12;

/// Length of an AES-256-GCM-SIV authentication tag, in bytes. Equal to
/// `16`. New in 1.11.0.
pub const AES_GCM_SIV_TAG_LEN: usize = 16;

/// Longest plaintext or associated data RFC 8452 allows: 2^36 bytes.
const MAX_LEN: u64 = 1 << 36;

/// AES-256-GCM-SIV ([RFC 8452]) with a caller-chosen nonce.
///
/// [RFC 8452]: https://datatracker.ietf.org/doc/html/rfc8452
///
/// The output depends only on the key, nonce, associated data and
/// plaintext, so the same input gives the same bytes on every machine
/// and every run. That makes it the right choice when several parties
/// must produce identical ciphertext (replicas sealing the same record,
/// a log that is replayed), or when nonces may repeat (ids reused after
/// a restore). A repeated nonce reveals only whether two whole messages
/// (with their associated data) were equal; it does not leak the key,
/// the authentication key or any plaintext, unlike AES-GCM or
/// ChaCha20-Poly1305.
///
/// Output is RFC 8452 exactly: `ciphertext || tag`, the ciphertext the
/// same length as the plaintext and a 16-byte tag. There is no header,
/// version byte or nonce in it; the caller stores or derives the nonce.
/// This format is frozen for 1.x.
///
/// Unique nonces are still better where you can have them: with a
/// repeated nonce an observer learns which messages repeat.
///
/// New in 1.11.0. Needs the `aead-aes-gcm-siv` feature; works without
/// `std` and without a random source.
///
/// # Example
///
/// ```
/// use crypt_io::aead::AesGcmSiv;
///
/// let siv = AesGcmSiv::new(&[0x42; 32]);
/// let nonce = [7u8; 12];
///
/// let sealed = siv.seal(&nonce, b"record 17", b"audit entry").unwrap();
/// // Deterministic: the same input seals to the same bytes.
/// assert_eq!(sealed, siv.seal(&nonce, b"record 17", b"audit entry").unwrap());
///
/// let opened = siv.open(&nonce, b"record 17", &sealed).unwrap();
/// assert_eq!(&opened[..], b"audit entry");
/// ```
pub struct AesGcmSiv {
    cipher: Aes256GcmSiv,
}

impl AesGcmSiv {
    /// Build a handle from a 32-byte key. The key schedule is computed
    /// once here and reused for every call.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key)),
        }
    }

    /// Encrypt `plaintext` and return `ciphertext || tag`
    /// (`plaintext.len() + 16` bytes).
    ///
    /// # Errors
    ///
    /// [`Error::LimitExceeded`] if `plaintext` or `aad` is longer than
    /// 2^36 bytes (the RFC 8452 limit).
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_into(nonce, aad, plaintext, &mut out)?;
        Ok(out)
    }

    /// Encrypt `plaintext` and append `ciphertext || tag` to `out`.
    /// Anything already in `out` is kept.
    ///
    /// # Errors
    ///
    /// [`Error::LimitExceeded`] if `plaintext` or `aad` is longer than
    /// 2^36 bytes. `out` is then unchanged.
    pub fn seal_into(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if plaintext.len() as u64 > MAX_LEN || aad.len() as u64 > MAX_LEN {
            return Err(Error::LimitExceeded(
                "aes-gcm-siv: plaintext or associated data longer than 2^36 bytes",
            ));
        }
        let start = out.len();
        // The plaintext is copied into `out` before it is encrypted, so
        // grow `out` first in a way that never leaves an old copy of
        // `out` (or of the plaintext) in freed memory.
        reserve_wiping(out, plaintext.len() + AES_GCM_SIV_TAG_LEN);
        out.extend_from_slice(plaintext);
        let Ok(tag) =
            self.cipher
                .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut out[start..])
        else {
            // Unreachable after the length check above, but never leave
            // the plaintext copy behind.
            wipe(&mut out[start..]);
            out.truncate(start);
            return Err(Error::LimitExceeded(
                "aes-gcm-siv: plaintext or associated data longer than 2^36 bytes",
            ));
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Check and decrypt `ciphertext || tag`, returning the plaintext in
    /// a buffer that is wiped when dropped.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidCiphertext`] if `sealed` is shorter than the
    ///   16-byte tag.
    /// - [`Error::AuthenticationFailed`] if the key, nonce, associated
    ///   data, ciphertext or tag do not match. No plaintext is returned.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        self.open_into(nonce, aad, sealed, &mut out)?;
        Ok(out)
    }

    /// Check and decrypt `ciphertext || tag`, appending the plaintext to
    /// `out`. Anything already in `out` is kept.
    ///
    /// On any error the contents of `out` are unchanged (its capacity
    /// may have grown) and no plaintext is left in it.
    ///
    /// # Errors
    ///
    /// Same as [`open`](Self::open).
    pub fn open_into(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let Some(body_len) = sealed.len().checked_sub(AES_GCM_SIV_TAG_LEN) else {
            return Err(Error::InvalidCiphertext(alloc::format!(
                "aes-gcm-siv: {} bytes is shorter than the {AES_GCM_SIV_TAG_LEN}-byte tag",
                sealed.len()
            )));
        };
        // Nothing longer than the RFC 8452 limit can have been sealed.
        if body_len as u64 > MAX_LEN || aad.len() as u64 > MAX_LEN {
            return Err(Error::AuthenticationFailed);
        }
        let (body, tag) = sealed.split_at(body_len);
        let start = out.len();
        reserve_wiping(out, body_len);
        out.extend_from_slice(body);
        let checked = self.cipher.decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            &mut out[start..],
            Tag::from_slice(tag),
        );
        if checked.is_err() {
            // The tag is computed over the plaintext, so the body is
            // decrypted before the check. Upstream encrypts it again on
            // failure; wipe it anyway and put `out` back as it was.
            wipe(&mut out[start..]);
            out.truncate(start);
            return Err(Error::AuthenticationFailed);
        }
        Ok(())
    }
}

impl fmt::Debug for AesGcmSiv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmSiv")
            .field("algorithm", &"AES-256-GCM-SIV")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_key_material() {
        let siv = AesGcmSiv::new(&[0xab; 32]);
        let shown = alloc::format!("{siv:?}");
        assert_eq!(shown, "AesGcmSiv { algorithm: \"AES-256-GCM-SIV\", .. }");
    }

    #[test]
    fn short_input_is_invalid_ciphertext() {
        let siv = AesGcmSiv::new(&[1; 32]);
        for n in 0..AES_GCM_SIV_TAG_LEN {
            let err = siv.open(&[0; 12], b"", &alloc::vec![0u8; n]).unwrap_err();
            assert!(matches!(err, Error::InvalidCiphertext(_)), "{n}: {err:?}");
        }
    }
}
