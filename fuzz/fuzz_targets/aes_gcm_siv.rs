//! Fuzz `aead::AesGcmSiv` against AWS-LC's AES-256-GCM-SIV.
//!
//! - Hostile bytes: `open` must agree with AWS-LC (both accept or both
//!   refuse), and anything that opens must seal back to the same bytes.
//! - Real messages: `seal` must equal AWS-LC byte for byte, be
//!   deterministic, and open back to the plaintext.
//! - A flipped bit or a cut anywhere must fail, and leave the `_into`
//!   output buffer exactly as it was.

#![no_main]

use arbitrary::Arbitrary;
use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use crypt_io::Error;
use crypt_io::aead::{AES_GCM_SIV_TAG_LEN, AesGcmSiv};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    key: [u8; 32],
    nonce: [u8; 12],
    aad: Vec<u8>,
    plaintext: Vec<u8>,
    hostile: Vec<u8>,
    flip_at: u16,
    flip_bit: u8,
    cut_at: u16,
    prefix: Vec<u8>,
}

fn lc_seal(lc: &LessSafeKey, nonce: [u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut buf = pt.to_vec();
    lc.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf)
        .expect("AWS-LC seal");
    buf
}

fn lc_open(lc: &LessSafeKey, nonce: [u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let mut buf = sealed.to_vec();
    lc.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf)
        .ok()
        .map(|pt| pt.to_vec())
}

fuzz_target!(|input: Input| {
    let siv = AesGcmSiv::new(&input.key);
    let lc = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, &input.key).expect("AWS-LC key"));
    let nonce = &input.nonce;
    let aad = &input.aad[..];

    // Hostile bytes.
    let ours = siv.open(nonce, aad, &input.hostile);
    let theirs = lc_open(&lc, input.nonce, aad, &input.hostile);
    match (&ours, &theirs) {
        (Ok(a), Some(b)) => {
            assert_eq!(&a[..], &b[..]);
            assert_eq!(siv.seal(nonce, aad, a).expect("seal"), input.hostile);
        }
        (Err(e), None) => {
            if input.hostile.len() < AES_GCM_SIV_TAG_LEN {
                assert!(matches!(e, Error::InvalidCiphertext(_)), "{e:?}");
            } else {
                assert!(matches!(e, Error::AuthenticationFailed), "{e:?}");
            }
        }
        _ => panic!("crypt-io and AWS-LC disagree on hostile input: {:?} vs {:?}", ours.is_ok(), theirs.is_some()),
    }

    // Real message.
    let sealed = siv.seal(nonce, aad, &input.plaintext).expect("seal");
    assert_eq!(sealed, lc_seal(&lc, input.nonce, aad, &input.plaintext));
    assert_eq!(sealed, siv.seal(nonce, aad, &input.plaintext).expect("seal again"));
    assert_eq!(&siv.open(nonce, aad, &sealed).expect("open")[..], &input.plaintext[..]);

    let mut out = input.prefix.clone();
    siv.seal_into(nonce, aad, &input.plaintext, &mut out).expect("seal_into");
    assert_eq!(&out[..input.prefix.len()], &input.prefix[..]);
    assert_eq!(&out[input.prefix.len()..], &sealed[..]);

    let mut out = input.prefix.clone();
    siv.open_into(nonce, aad, &sealed, &mut out).expect("open_into");
    assert_eq!(&out[..input.prefix.len()], &input.prefix[..]);
    assert_eq!(&out[input.prefix.len()..], &input.plaintext[..]);

    // One flipped bit.
    let mut bad = sealed.clone();
    let at = usize::from(input.flip_at) % bad.len();
    bad[at] ^= 1 << (input.flip_bit % 8);
    let mut out = input.prefix.clone();
    let err = siv.open_into(nonce, aad, &bad, &mut out).expect_err("flipped bit opened");
    assert!(matches!(err, Error::AuthenticationFailed), "{err:?}");
    assert_eq!(out, input.prefix);

    // Cut short.
    let cut = usize::from(input.cut_at) % sealed.len();
    let mut out = input.prefix.clone();
    assert!(siv.open_into(nonce, aad, &sealed[..cut], &mut out).is_err());
    assert_eq!(out, input.prefix);
});
