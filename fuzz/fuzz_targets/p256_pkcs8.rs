//! Fuzz `sign::EcdsaP256SigningKey::from_pkcs8_der`, crypt-io's own
//! PKCS#8 / RFC 5915 reader for P-256, against AWS-LC's: both must load
//! the same inputs, to the same key. A loaded key must write itself out
//! and read back unchanged, and its signatures must check. **Never
//! panic.**

#![no_main]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use crypt_io::sign::{EcdsaP256PublicKey, EcdsaP256SigningKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|der: &[u8]| {
    let ours = EcdsaP256SigningKey::from_pkcs8_der(der);
    let theirs = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der);
    assert_eq!(
        ours.is_ok(),
        theirs.is_ok(),
        "crypt-io {:?}, AWS-LC {:?}",
        ours.as_ref().err(),
        theirs.as_ref().err()
    );
    let (Ok(key), Ok(pair)) = (ours, theirs) else {
        return;
    };
    let public = key.public_key_sec1();
    assert_eq!(public.as_slice(), pair.public_key().as_ref());

    let written = key.to_pkcs8_der();
    let again = EcdsaP256SigningKey::from_pkcs8_der(&written).expect("own PKCS#8 reads back");
    assert_eq!(again.public_key_sec1(), public);
    assert_eq!(*again.to_bytes(), *key.to_bytes());
    assert_eq!(again.to_pkcs8_der().as_slice(), written.as_slice());

    let signature = key.sign_sha256_fixed(der);
    EcdsaP256PublicKey::from_sec1(&public)
        .expect("own public key parses")
        .check_sha256_fixed(der, &signature)
        .expect("own signature checks");
});
