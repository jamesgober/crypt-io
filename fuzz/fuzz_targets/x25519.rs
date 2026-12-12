//! Fuzz `kex` against AWS-LC's X25519.
//!
//! - Any secret and any peer key: the public key and the shared secret
//!   must equal AWS-LC's, and both must refuse the same peer keys (the
//!   ones that give an all-zero result).
//! - The handshake: two sides with fuzzed keys, pre-shared key and
//!   context must agree on both keys and the session id, or both refuse.

#![no_main]

use arbitrary::Arbitrary;
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use crypt_io::kex::{Handshake, Role, X25519PublicKey, X25519SecretKey};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    secret: [u8; 32],
    peer_secret: [u8; 32],
    peer: [u8; 32],
    psk: Vec<u8>,
    context: Vec<u8>,
}

fuzz_target!(|input: Input| {
    // Raw X25519 against AWS-LC.
    let ours = X25519SecretKey::from_bytes(&input.secret);
    let lc = PrivateKey::from_private_key(&X25519, &input.secret).expect("AWS-LC key");
    let lc_public = lc.compute_public_key().expect("AWS-LC public key");
    assert_eq!(ours.public_key().as_bytes().as_slice(), lc_public.as_ref());

    let got = ours.diffie_hellman(&X25519PublicKey::from_bytes(input.peer));
    let want = agree(&lc, UnparsedPublicKey::new(&X25519, input.peer), (), |k| {
        Ok(k.to_vec())
    });
    match (got, want) {
        (Ok(a), Ok(b)) => assert_eq!(a.as_bytes().as_slice(), b.as_slice()),
        (Err(_), Err(())) => {}
        (a, b) => panic!("disagree with AWS-LC: ours {:?}, AWS-LC ok: {}", a.is_ok(), b.is_ok()),
    }

    // The handshake: both sides agree, or both refuse.
    let a = Handshake::with_secret(Role::Initiator, X25519SecretKey::from_bytes(&input.secret));
    let b = Handshake::with_secret(
        Role::Responder,
        X25519SecretKey::from_bytes(&input.peer_secret),
    );
    let (pa, pb) = (*a.public_key(), *b.public_key());
    match (
        a.finish(&pb, &input.psk, &input.context),
        b.finish(&pa, &input.psk, &input.context),
    ) {
        (Ok(ka), Ok(kb)) => {
            assert!(input.psk.len() >= 32 && !input.context.is_empty());
            assert_eq!(ka.send_key(), kb.receive_key());
            assert_eq!(ka.receive_key(), kb.send_key());
            assert_eq!(ka.session_id(), kb.session_id());
            assert_ne!(ka.send_key(), ka.receive_key());
        }
        (Err(_), Err(_)) => {
            assert!(input.psk.len() < 32 || input.context.is_empty() || pa == pb);
        }
        (x, y) => panic!("sides disagree: {:?} / {:?}", x.is_ok(), y.is_ok()),
    }
});
