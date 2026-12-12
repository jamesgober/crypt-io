//! Key exchange: X25519 (RFC 7748) and a small pre-shared-key handshake
//! built on it (`kex-x25519-pure`, 1.12.0).
//!
//! Pure Rust over `curve25519-dalek` (the curve crate `ed25519-dalek`
//! already uses), with no C compiler and no `std`.
//!
//! # X25519
//!
//! [`X25519SecretKey`] is 32 random bytes, clamped when used (RFC 7748
//! section 5). [`X25519PublicKey`] is the 32-byte u-coordinate; any 32
//! bytes are taken, and the top bit is ignored, as the RFC says.
//! [`X25519SecretKey::diffie_hellman`] refuses a peer key that gives an
//! all-zero shared secret, which is what every low-order point (and its
//! non-canonical encodings) gives. Secret keys, shared secrets and
//! session keys are wiped when dropped.
//!
//! # Handshake
//!
//! [`Handshake`] is for two services that already share a secret and
//! want forward secrecy on their link: if the pre-shared key leaks
//! later, recorded traffic stays sealed. Each side makes a fresh X25519
//! key per connection, sends its 32-byte public key, and derives the
//! same pair of keys, one per direction:
//!
//! ```text
//! dh   = X25519(own ephemeral secret, peer ephemeral public)   all-zero refused
//! prk  = HKDF-Extract(salt = psk, ikm = dh)                    HKDF-SHA256
//! okm  = HKDF-Expand(prk, info, 96)
//! info = "crypt-io kex x25519-psk v1" || initiator public || responder public || context
//!
//! okm[0..32]   initiator -> responder key
//! okm[32..64]  responder -> initiator key
//! okm[64..96]  session id (not secret)
//! ```
//!
//! Both public keys and the caller's `context` are bound into every
//! key. Nothing in the handshake proves the peer holds the pre-shared
//! key: the first message sealed under the new keys does that, because
//! it only opens on a peer that derived the same keys. Treat a failed
//! first open as a failed handshake.
//!
//! ```
//! # fn main() -> crypt_io::Result<()> {
//! # #[cfg(any(feature = "std", feature = "getrandom"))]
//! # {
//! use crypt_io::kex::{Handshake, Role};
//!
//! let psk = [7u8; 32]; // the secret both services already share
//!
//! let client = Handshake::new(Role::Initiator)?;
//! let server = Handshake::new(Role::Responder)?;
//!
//! // Each side sends its public key to the other.
//! let client_public = *client.public_key();
//! let server_public = *server.public_key();
//!
//! let client_keys = client.finish(&server_public, &psk, b"media link v1")?;
//! let server_keys = server.finish(&client_public, &psk, b"media link v1")?;
//!
//! assert_eq!(client_keys.send_key(), server_keys.receive_key());
//! assert_eq!(client_keys.receive_key(), server_keys.send_key());
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! The keys are 32 bytes, the size every AEAD in this crate takes. A
//! link that seals many messages under one key should use counter
//! nonces or XChaCha20-Poly1305 (random 192-bit nonces).
//!
//! `docs/KEX.md` in the repository has the reasoning, and the design of
//! a later hybrid mode with ML-KEM-768 for post-quantum protection.

use core::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::Zeroizing;

use crate::ct::ct_eq;
use crate::error::{Error, Result};
use crate::wipe::wipe;

/// Length of X25519 secret keys, public keys and shared secrets, and of
/// each handshake output.
pub const X25519_KEY_LEN: usize = 32;

/// Shortest pre-shared key [`Handshake::finish`] takes.
pub const MIN_PSK_LEN: usize = 32;

const LOW_ORDER: Error =
    Error::InvalidInput("x25519: peer public key has low order (all-zero shared secret)");

/// Domain label at the start of the handshake's HKDF info.
const HANDSHAKE_LABEL: &[u8] = b"crypt-io kex x25519-psk v1";

/// An X25519 secret key. Wiped on drop; never printed.
pub struct X25519SecretKey {
    bytes: [u8; X25519_KEY_LEN],
}

impl X25519SecretKey {
    /// A new random key from the OS random source.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if the random source fails.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn generate() -> Result<Self> {
        let mut key = Self {
            bytes: [0u8; X25519_KEY_LEN],
        };
        crate::rng::fill(&mut key.bytes)?;
        Ok(key)
    }

    /// A key from its 32 bytes. Any 32 bytes are a valid key; they are
    /// clamped when used (RFC 7748 section 5). The caller wipes its own
    /// copy.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; X25519_KEY_LEN]) -> Self {
        Self { bytes: *bytes }
    }

    /// The key's 32 bytes, as given (not clamped), in a buffer that is
    /// wiped on drop.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; X25519_KEY_LEN]> {
        Zeroizing::new(self.bytes)
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        let mut point = MontgomeryPoint::mul_base_clamped(self.bytes);
        let public = X25519PublicKey(point.0);
        wipe(&mut point.0);
        public
    }

    /// The X25519 shared secret with `peer`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the result is all zero, which happens
    /// exactly when `peer` is a low-order point. A peer that sends one is
    /// either broken or attacking; drop the connection.
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> Result<X25519SharedSecret> {
        let mut point = MontgomeryPoint(peer.0).mul_clamped(self.bytes);
        let shared = X25519SharedSecret(point.0);
        wipe(&mut point.0);
        if bool::from(ct_eq(&shared.0, &[0u8; X25519_KEY_LEN])) {
            return Err(LOW_ORDER);
        }
        Ok(shared)
    }
}

impl Drop for X25519SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SecretKey(<redacted>)")
    }
}

/// An X25519 public key: the 32-byte u-coordinate. Not secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct X25519PublicKey([u8; X25519_KEY_LEN]);

impl X25519PublicKey {
    /// A public key from its 32 bytes, as received. Any 32 bytes are
    /// taken; a low-order key is refused later, by
    /// [`X25519SecretKey::diffie_hellman`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The key's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }

    /// The key's bytes, copied.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.0
    }
}

impl From<[u8; X25519_KEY_LEN]> for X25519PublicKey {
    fn from(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

/// The result of [`X25519SecretKey::diffie_hellman`]. Never all zero.
/// Wiped on drop; never printed.
///
/// Raw X25519 output is not a key: run it through a KDF (HKDF, keyed
/// BLAKE3) with both public keys before using it, or use [`Handshake`],
/// which does that.
pub struct X25519SharedSecret([u8; X25519_KEY_LEN]);

impl X25519SharedSecret {
    /// The shared secret's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

impl Drop for X25519SharedSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SharedSecret(<redacted>)")
    }
}

/// Which end of the link a [`Handshake`] is. The two sides must take
/// different roles; usually the side that connects is the initiator.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Role {
    /// The side that opened the connection.
    Initiator,
    /// The side that accepted it.
    Responder,
}

/// One side of an X25519 + pre-shared-key handshake. See the
/// [module docs](self) for the derivation.
///
/// Use each `Handshake` for one connection: [`finish`](Self::finish)
/// consumes it, and its ephemeral secret is wiped.
pub struct Handshake {
    role: Role,
    secret: X25519SecretKey,
    public: X25519PublicKey,
}

impl Handshake {
    /// Start a handshake with a fresh ephemeral key from the OS random
    /// source.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if the random source fails.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn new(role: Role) -> Result<Self> {
        Ok(Self::with_secret(role, X25519SecretKey::generate()?))
    }

    /// Start a handshake with an ephemeral key made elsewhere: a build
    /// without a random source, or a test with fixed keys. The key must
    /// be fresh and used for this one handshake; reusing it gives up
    /// forward secrecy.
    #[must_use]
    pub fn with_secret(role: Role, secret: X25519SecretKey) -> Self {
        let public = secret.public_key();
        Self {
            role,
            secret,
            public,
        }
    }

    /// The public key to send to the peer.
    #[must_use]
    pub const fn public_key(&self) -> &X25519PublicKey {
        &self.public
    }

    /// This side's role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Finish with the peer's public key, the pre-shared key and a
    /// `context` that names the protocol and its version (for example
    /// `b"media link v1"`), so that two protocols sharing one pre-shared
    /// key never get the same session keys. Both sides must pass the
    /// same `psk` and `context`.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if `psk` is shorter than [`MIN_PSK_LEN`]
    ///   bytes, `context` is empty, `peer` is this side's own public key
    ///   (a reflected handshake), or `peer` is a low-order point.
    pub fn finish(self, peer: &X25519PublicKey, psk: &[u8], context: &[u8]) -> Result<SessionKeys> {
        if psk.len() < MIN_PSK_LEN {
            return Err(Error::InvalidInput(
                "handshake: pre-shared key shorter than 32 bytes",
            ));
        }
        if context.is_empty() {
            return Err(Error::InvalidInput("handshake: context is empty"));
        }
        if peer.0 == self.public.0 {
            return Err(Error::InvalidInput(
                "handshake: peer sent this side's own public key",
            ));
        }
        let shared = self.secret.diffie_hellman(peer)?;
        let (initiator, responder) = match self.role {
            Role::Initiator => (&self.public, peer),
            Role::Responder => (peer, &self.public),
        };

        let mut okm = [0u8; 3 * X25519_KEY_LEN];
        crate::hmac_core::hkdf::<sha2::Sha256, 64>(
            Some(psk),
            shared.as_bytes(),
            &[HANDSHAKE_LABEL, &initiator.0, &responder.0, context],
            &mut okm,
        );
        let mut keys = SessionKeys {
            send: [0u8; X25519_KEY_LEN],
            receive: [0u8; X25519_KEY_LEN],
            session_id: [0u8; X25519_KEY_LEN],
        };
        let (to_responder, rest) = okm.split_at(X25519_KEY_LEN);
        let (to_initiator, session_id) = rest.split_at(X25519_KEY_LEN);
        let (send, receive) = match self.role {
            Role::Initiator => (to_responder, to_initiator),
            Role::Responder => (to_initiator, to_responder),
        };
        keys.send.copy_from_slice(send);
        keys.receive.copy_from_slice(receive);
        keys.session_id.copy_from_slice(session_id);
        wipe(&mut okm);
        Ok(keys)
    }
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("role", &self.role)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// The keys a [`Handshake`] gives one side: one to seal what it sends,
/// one to open what it receives, and a session id. Wiped on drop; never
/// printed.
pub struct SessionKeys {
    send: [u8; X25519_KEY_LEN],
    receive: [u8; X25519_KEY_LEN],
    session_id: [u8; X25519_KEY_LEN],
}

impl SessionKeys {
    /// The key for messages this side sends. Equals the peer's
    /// [`receive_key`](Self::receive_key).
    #[must_use]
    pub const fn send_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.send
    }

    /// The key for messages this side receives. Equals the peer's
    /// [`send_key`](Self::send_key).
    #[must_use]
    pub const fn receive_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.receive
    }

    /// A 32-byte id both sides share for this session, for logs,
    /// associated data, or a signature that binds the session to a
    /// long-term identity. Not secret, and says nothing about the keys.
    #[must_use]
    pub const fn session_id(&self) -> &[u8; X25519_KEY_LEN] {
        &self.session_id
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        wipe(&mut self.send);
        wipe(&mut self.receive);
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys").finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn handshake_pair(psk_a: &[u8], psk_b: &[u8]) -> (SessionKeys, SessionKeys) {
        let a = Handshake::with_secret(Role::Initiator, X25519SecretKey::from_bytes(&[1u8; 32]));
        let b = Handshake::with_secret(Role::Responder, X25519SecretKey::from_bytes(&[2u8; 32]));
        let (pa, pb) = (*a.public_key(), *b.public_key());
        (
            a.finish(&pb, psk_a, b"test").unwrap(),
            b.finish(&pa, psk_b, b"test").unwrap(),
        )
    }

    #[test]
    fn directions_match_and_differ() {
        let (a, b) = handshake_pair(&[9u8; 32], &[9u8; 32]);
        assert_eq!(a.send_key(), b.receive_key());
        assert_eq!(a.receive_key(), b.send_key());
        assert_ne!(a.send_key(), a.receive_key());
        assert_eq!(a.session_id(), b.session_id());
    }

    #[test]
    fn different_psk_different_keys() {
        let (a, b) = handshake_pair(&[9u8; 32], &[8u8; 32]);
        assert_ne!(a.send_key(), b.receive_key());
        assert_ne!(a.session_id(), b.session_id());
    }

    #[test]
    fn debug_redacts() {
        let key = X25519SecretKey::from_bytes(&[0x41; 32]);
        assert_eq!(alloc::format!("{key:?}"), "X25519SecretKey(<redacted>)");
        let (a, _) = handshake_pair(&[9u8; 32], &[9u8; 32]);
        assert_eq!(alloc::format!("{a:?}"), "SessionKeys { .. }");
    }
}
