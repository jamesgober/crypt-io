//! X25519 and the pre-shared-key handshake (`kex-x25519-pure`, 1.12.0).
//!
//! - RFC 7748 section 5.2 (both single vectors, 1 and 1000 iterations)
//!   and section 6.1 (the Alice and Bob exchange).
//! - Every Wycheproof X25519 case: the shared value must match, and the
//!   31 cases whose shared value is all zero (low-order public keys)
//!   must be refused.
//! - A handshake known-answer vector, derived independently with
//!   Python's `hmac` and `hashlib` from the RFC 7748 section 6.1 keys.

#![cfg(feature = "kex-x25519-pure")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "data/x25519_vectors.rs"]
mod x25519_vectors;

use crypt_io::Error;
use crypt_io::kex::{Handshake, Role, X25519PublicKey, X25519SecretKey};

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> crypt_io::Result<[u8; 32]> {
    let key = X25519SecretKey::from_bytes(scalar);
    key.diffie_hellman(&X25519PublicKey::from_bytes(*u))
        .map(|s| *s.as_bytes())
}

const ALICE_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const ALICE_BOB_SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

#[test]
fn rfc7748_section_5_2_vectors() {
    let cases = [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ];
    for (scalar, u, out) in cases {
        assert_eq!(x25519(&h32(scalar), &h32(u)).unwrap(), h32(out));
    }
}

#[test]
fn rfc7748_section_5_2_iterated() {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for i in 1..=1000 {
        let next = x25519(&k, &u).unwrap();
        u = k;
        k = next;
        if i == 1 {
            assert_eq!(
                k,
                h32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
            );
        }
    }
    assert_eq!(
        k,
        h32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[test]
fn rfc7748_section_6_1_exchange() {
    let alice = X25519SecretKey::from_bytes(&h32(ALICE_SECRET));
    let bob = X25519SecretKey::from_bytes(&h32(BOB_SECRET));
    assert_eq!(alice.public_key().to_bytes(), h32(ALICE_PUBLIC));
    assert_eq!(bob.public_key().to_bytes(), h32(BOB_PUBLIC));
    let ab = alice.diffie_hellman(&bob.public_key()).unwrap();
    let ba = bob.diffie_hellman(&alice.public_key()).unwrap();
    assert_eq!(ab.as_bytes(), &h32(ALICE_BOB_SHARED));
    assert_eq!(ba.as_bytes(), &h32(ALICE_BOB_SHARED));
    assert_eq!(*alice.to_bytes(), h32(ALICE_SECRET));
}

#[test]
fn wycheproof_x25519() {
    let mut refused = 0;
    for &(tc, private, public, shared) in x25519_vectors::WYCHEPROOF_X25519 {
        let got = x25519(&h32(private), &h32(public));
        if shared.bytes().all(|b| b == b'0') {
            assert!(
                matches!(got, Err(Error::InvalidInput(_))),
                "tcId {tc}: all-zero shared secret must be refused"
            );
            refused += 1;
        } else {
            assert_eq!(got.unwrap(), h32(shared), "tcId {tc}");
        }
    }
    assert_eq!(x25519_vectors::WYCHEPROOF_X25519.len(), 518);
    assert_eq!(refused, 31);
}

#[test]
fn low_order_points_refused() {
    // The canonical low-order u-coordinates (0, 1, the two points of
    // order 8, p - 1) and the non-canonical encodings p, p + 1.
    let points = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let key = X25519SecretKey::from_bytes(&[0x5a; 32]);
    for p in points {
        let err = key
            .diffie_hellman(&X25519PublicKey::from_bytes(h32(p)))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)), "{p}");
    }
}

#[test]
fn high_bit_of_public_key_ignored() {
    let alice = X25519SecretKey::from_bytes(&h32(ALICE_SECRET));
    let mut bob_public = h32(BOB_PUBLIC);
    bob_public[31] |= 0x80;
    let shared = alice
        .diffie_hellman(&X25519PublicKey::from_bytes(bob_public))
        .unwrap();
    assert_eq!(shared.as_bytes(), &h32(ALICE_BOB_SHARED));
}

const PSK: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const CONTEXT: &[u8] = b"crypt-io test v1";

fn fixed_pair() -> (Handshake, Handshake) {
    (
        Handshake::with_secret(
            Role::Initiator,
            X25519SecretKey::from_bytes(&h32(ALICE_SECRET)),
        ),
        Handshake::with_secret(
            Role::Responder,
            X25519SecretKey::from_bytes(&h32(BOB_SECRET)),
        ),
    )
}

#[test]
fn handshake_known_answer() {
    let (alice, bob) = fixed_pair();
    assert_eq!(alice.role(), Role::Initiator);
    assert_eq!(alice.public_key().to_bytes(), h32(ALICE_PUBLIC));
    let (pa, pb) = (*alice.public_key(), *bob.public_key());
    let a = alice.finish(&pb, &PSK, CONTEXT).unwrap();
    let b = bob.finish(&pa, &PSK, CONTEXT).unwrap();

    let to_responder = h32("2934bc3a462665f421ce8a06de5b2c5e9391629b94d7d80a4fe47f7ae0ad374f");
    let to_initiator = h32("a5130ff41a2d099fa4aabaf54f96c6df8d884cbafb5e966f0c89bff841dade07");
    let session_id = h32("abbdbae8898d1a5c3e576b0310dd20e6eb84872af2847c1f9c1ab144a56f35e3");
    assert_eq!(a.send_key(), &to_responder);
    assert_eq!(a.receive_key(), &to_initiator);
    assert_eq!(b.send_key(), &to_initiator);
    assert_eq!(b.receive_key(), &to_responder);
    assert_eq!(a.session_id(), &session_id);
    assert_eq!(b.session_id(), &session_id);
}

#[test]
fn handshake_inputs_change_keys() {
    let reference = {
        let (alice, bob) = fixed_pair();
        alice.finish(bob.public_key(), &PSK, CONTEXT).unwrap()
    };
    // Another context.
    let (alice, bob) = fixed_pair();
    let other = alice
        .finish(bob.public_key(), &PSK, b"crypt-io test v2")
        .unwrap();
    assert_ne!(other.send_key(), reference.send_key());
    // Another pre-shared key, longer than the minimum.
    let (alice, bob) = fixed_pair();
    let other = alice.finish(bob.public_key(), &[1u8; 64], CONTEXT).unwrap();
    assert_ne!(other.send_key(), reference.send_key());
    // Roles swapped on the same keys: the directions swap.
    let alice = Handshake::with_secret(
        Role::Responder,
        X25519SecretKey::from_bytes(&h32(ALICE_SECRET)),
    );
    let other = alice
        .finish(&X25519PublicKey::from_bytes(h32(BOB_PUBLIC)), &PSK, CONTEXT)
        .unwrap();
    assert_ne!(other.send_key(), reference.send_key());
    assert_ne!(other.receive_key(), reference.receive_key());
}

#[test]
fn handshake_refuses_bad_input() {
    let (alice, bob) = fixed_pair();
    let pb = *bob.public_key();
    let err = alice.finish(&pb, &PSK[..31], CONTEXT).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let (alice, _) = fixed_pair();
    let err = alice.finish(&pb, &PSK, b"").unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let (alice, _) = fixed_pair();
    let own = *alice.public_key();
    let err = alice.finish(&own, &PSK, CONTEXT).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let (alice, _) = fixed_pair();
    let err = alice
        .finish(&X25519PublicKey::from_bytes([0u8; 32]), &PSK, CONTEXT)
        .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));
}

#[cfg(any(feature = "std", feature = "getrandom"))]
#[test]
fn handshake_fresh_keys_each_time() {
    let a1 = Handshake::new(Role::Initiator).unwrap();
    let a2 = Handshake::new(Role::Initiator).unwrap();
    assert_ne!(a1.public_key(), a2.public_key());
    let b = Handshake::new(Role::Responder).unwrap();
    let pb = *b.public_key();
    let pa = *a1.public_key();
    let ka = a1.finish(&pb, &PSK, CONTEXT).unwrap();
    let kb = b.finish(&pa, &PSK, CONTEXT).unwrap();
    assert_eq!(ka.send_key(), kb.receive_key());
    assert_eq!(ka.receive_key(), kb.send_key());
}

#[cfg(all(feature = "aead-chacha20", any(feature = "std", feature = "getrandom")))]
#[test]
fn handshake_keys_seal_and_open() {
    use crypt_io::Crypt;

    let a = Handshake::new(Role::Initiator).unwrap();
    let b = Handshake::new(Role::Responder).unwrap();
    let (pa, pb) = (*a.public_key(), *b.public_key());
    let ka = a.finish(&pb, &PSK, CONTEXT).unwrap();
    let kb = b.finish(&pa, &PSK, CONTEXT).unwrap();

    let crypt = Crypt::new();
    let sealed = crypt.encrypt(ka.send_key(), b"hello").unwrap();
    assert_eq!(crypt.decrypt(kb.receive_key(), &sealed).unwrap(), b"hello");
    // The other direction's key does not open it.
    assert!(crypt.decrypt(kb.send_key(), &sealed).is_err());
}
