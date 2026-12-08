//! AES-256-GCM-SIV (`crypt_io::aead::AesGcmSiv`): RFC 8452 vectors,
//! identical output on every backend, tamper and truncation checks.
//!
//! The `chained_output_is_pinned` test is the cross-backend check. CI
//! runs this file a second time with the hardware AES and POLYVAL paths
//! compiled out (`--cfg aes_force_soft --cfg polyval_force_soft`), and
//! on x86_64 and aarch64, and every run must reach the same pinned value.

#![cfg(feature = "aead-aes-gcm-siv")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crypt_io::Error;
use crypt_io::aead::{AES_GCM_SIV_NONCE_LEN, AES_GCM_SIV_TAG_LEN, AesGcmSiv};

struct Vector {
    key: &'static str,
    nonce: &'static str,
    aad: &'static str,
    plaintext: &'static str,
    ciphertext: &'static str,
}

/// RFC 8452 Appendix C.2, AEAD_AES_256_GCM_SIV. `ciphertext` is the
/// RFC "Result": ciphertext followed by the 16-byte tag.
const RFC8452_C2: &[Vector] = &[
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "",
        ciphertext: "07f5f4169bbf55a8400cd47ea6fd400f",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "0100000000000000",
        ciphertext: "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "010000000000000000000000",
        ciphertext: "9aab2aeb3faa0a34aea8e2b18ca50da9ae6559e48fd10f6e5c9ca17e",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "01000000000000000000000000000000",
        ciphertext: "85a01b63025ba19b7fd3ddfc033b3e76c9eac6fa700942702e90862383c6c366",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "0100000000000000000000000000000002000000000000000000000000000000",
        ciphertext: "4a6a9db4c8c6549201b9edb53006cba821ec9cf850948a7c86c68ac7539d027fe819e63abcd020b006a976397632eb5d",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "010000000000000000000000000000000200000000000000000000000000000003000000000000000000000000000000",
        ciphertext: "c00d121893a9fa603f48ccc1ca3c57ce7499245ea0046db16c53c7c66fe717e39cf6c748837b61f6ee3adcee17534ed5790bc96880a99ba804bd12c0e6a22cc4",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "",
        plaintext: "01000000000000000000000000000000020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
        ciphertext: "c2d5160a1f8683834910acdafc41fbb1632d4a353e8b905ec9a5499ac34f96c7e1049eb080883891a4db8caaa1f99dd004d80487540735234e3744512c6f90ce112864c269fc0d9d88c61fa47e39aa08",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "0200000000000000",
        ciphertext: "1de22967237a813291213f267e3b452f02d01ae33e4ec854",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "020000000000000000000000",
        ciphertext: "163d6f9cc1b346cd453a2e4cc1a4a19ae800941ccdc57cc8413c277f",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "02000000000000000000000000000000",
        ciphertext: "c91545823cc24f17dbb0e9e807d5ec17b292d28ff61189e8e49f3875ef91aff7",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "0200000000000000000000000000000003000000000000000000000000000000",
        ciphertext: "07dad364bfc2b9da89116d7bef6daaaf6f255510aa654f920ac81b94e8bad365aea1bad12702e1965604374aab96dbbc",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
        ciphertext: "c67a1f0f567a5198aa1fcc8e3f21314336f7f51ca8b1af61feac35a86416fa47fbca3b5f749cdf564527f2314f42fe2503332742b228c647173616cfd44c54eb",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "01",
        plaintext: "02000000000000000000000000000000030000000000000000000000000000000400000000000000000000000000000005000000000000000000000000000000",
        ciphertext: "67fd45e126bfb9a79930c43aad2d36967d3f0e4d217c1e551f59727870beefc98cb933a8fce9de887b1e40799988db1fc3f91880ed405b2dd298318858467c895bde0285037c5de81e5b570a049b62a0",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "010000000000000000000000",
        plaintext: "02000000",
        ciphertext: "22b3f4cd1835e517741dfddccfa07fa4661b74cf",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "010000000000000000000000000000000200",
        plaintext: "0300000000000000000000000000000004000000",
        ciphertext: "43dd0163cdb48f9fe3212bf61b201976067f342bb879ad976d8242acc188ab59cabfe307",
    },
    Vector {
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        nonce: "030000000000000000000000",
        aad: "0100000000000000000000000000000002000000",
        plaintext: "030000000000000000000000000000000400",
        ciphertext: "462401724b5ce6588d5a54aae5375513a075cfcdf5042112aa29685c912fc2056543",
    },
    Vector {
        key: "e66021d5eb8e4f4066d4adb9c33560e4f46e44bb3da0015c94f7088736864200",
        nonce: "e0eaf5284d884a0e77d31646",
        aad: "",
        plaintext: "",
        ciphertext: "169fbb2fbf389a995f6390af22228a62",
    },
    Vector {
        key: "bae8e37fc83441b16034566b7a806c46bb91c3c5aedb64a6c590bc84d1a5e269",
        nonce: "e4b47801afc0577e34699b9e",
        aad: "4fbdc66f14",
        plaintext: "671fdd",
        ciphertext: "0eaccb93da9bb81333aee0c785b240d319719d",
    },
    Vector {
        key: "6545fc880c94a95198874296d5cc1fd161320b6920ce07787f86743b275d1ab3",
        nonce: "2f6d1f0434d8848c1177441f",
        aad: "6787f3ea22c127aaf195",
        plaintext: "195495860f04",
        ciphertext: "a254dad4f3f96b62b84dc40c84636a5ec12020ec8c2c",
    },
    Vector {
        key: "d1894728b3fed1473c528b8426a582995929a1499e9ad8780c8d63d0ab4149c0",
        nonce: "9f572c614b4745914474e7c7",
        aad: "489c8fde2be2cf97e74e932d4ed87d",
        plaintext: "c9882e5386fd9f92ec",
        ciphertext: "0df9e308678244c44bc0fd3dc6628dfe55ebb0b9fb2295c8c2",
    },
    Vector {
        key: "a44102952ef94b02b805249bac80e6f61455bfac8308a2d40d8c845117808235",
        nonce: "5c9e940fea2f582950a70d5a",
        aad: "0da55210cc1c1b0abde3b2f204d1e9f8b06bc47f",
        plaintext: "1db2316fd568378da107b52b",
        ciphertext: "8dbeb9f7255bf5769dd56692404099c2587f64979f21826706d497d5",
    },
    Vector {
        key: "9745b3d1ae06556fb6aa7890bebc18fe6b3db4da3d57aa94842b9803a96e07fb",
        nonce: "6de71860f762ebfbd08284e4",
        aad: "f37de21c7ff901cfe8a69615a93fdf7a98cad481796245709f",
        plaintext: "21702de0de18baa9c9596291b08466",
        ciphertext: "793576dfa5c0f88729a7ed3c2f1bffb3080d28f6ebb5d3648ce97bd5ba67fd",
    },
    Vector {
        key: "b18853f68d833640e42a3c02c25b64869e146d7b233987bddfc240871d7576f7",
        nonce: "028ec6eb5ea7e298342a94d4",
        aad: "9c2159058b1f0fe91433a5bdc20e214eab7fecef4454a10ef0657df21ac7",
        plaintext: "b202b370ef9768ec6561c4fe6b7e7296fa85",
        ciphertext: "857e16a64915a787637687db4a9519635cdd454fc2a154fea91f8363a39fec7d0a49",
    },
    Vector {
        key: "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23",
        nonce: "688089e55540db1872504e1c",
        aad: "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541",
        plaintext: "ced532ce4159b035277d4dfbb7db62968b13cd4eec",
        ciphertext: "626660c26ea6612fb17ad91e8e767639edd6c9faee9d6c7029675b89eaf4ba1ded1a286594",
    },
];

/// RFC 8452 Appendix C.3, counter wrap tests (AES-256).
const RFC8452_C3: &[Vector] = &[
    Vector {
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "000000000000000000000000",
        aad: "",
        plaintext: "000000000000000000000000000000004db923dc793ee6497c76dcc03a98e108",
        ciphertext: "f3f80f2cf0cb2dd9c5984fcda908456cc537703b5ba70324a6793a7bf218d3eaffffffff000000000000000000000000",
    },
    Vector {
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "000000000000000000000000",
        aad: "",
        plaintext: "eb3640277c7ffd1303c7a542d02d3e4c0000000000000000",
        ciphertext: "18ce4f0b8cb4d0cac65fea8f79257b20888e53e72299e56dffffffff000000000000000000000000",
    },
];

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex")
}

fn key_of(v: &Vector) -> [u8; 32] {
    h(v.key).try_into().unwrap()
}

fn nonce_of(v: &Vector) -> [u8; 12] {
    h(v.nonce).try_into().unwrap()
}

fn check_vectors(vectors: &[Vector]) {
    for (i, v) in vectors.iter().enumerate() {
        let siv = AesGcmSiv::new(&key_of(v));
        let nonce = nonce_of(v);
        let (aad, pt, ct) = (h(v.aad), h(v.plaintext), h(v.ciphertext));

        assert_eq!(siv.seal(&nonce, &aad, &pt).unwrap(), ct, "seal, vector {i}");
        assert_eq!(
            &siv.open(&nonce, &aad, &ct).unwrap()[..],
            &pt[..],
            "open, vector {i}"
        );

        let mut out = b"prefix".to_vec();
        siv.seal_into(&nonce, &aad, &pt, &mut out).unwrap();
        assert_eq!(&out[..6], b"prefix");
        assert_eq!(&out[6..], &ct[..], "seal_into, vector {i}");

        let mut out = b"prefix".to_vec();
        siv.open_into(&nonce, &aad, &ct, &mut out).unwrap();
        assert_eq!(&out[..6], b"prefix");
        assert_eq!(&out[6..], &pt[..], "open_into, vector {i}");
    }
}

#[test]
fn constants() {
    assert_eq!(AES_GCM_SIV_NONCE_LEN, 12);
    assert_eq!(AES_GCM_SIV_TAG_LEN, 16);
}

#[test]
fn rfc8452_appendix_c2() {
    check_vectors(RFC8452_C2);
}

#[test]
fn rfc8452_appendix_c3_counter_wrap() {
    check_vectors(RFC8452_C3);
}

/// Seal a long, varied sequence of messages where each key and nonce
/// comes from everything sealed before it, and fold every output byte
/// into a 32-byte state. Any difference in any output byte changes the
/// final state. Lengths cover every partial block up to 300 bytes and
/// the edges around 512, 4 KiB and 64 KiB.
fn chained_output() -> [u8; 32] {
    chained_output_with(|_, _, _, _, _| {})
}

/// [`chained_output`], calling `each(key, nonce, aad, plaintext, sealed)`
/// for every message.
fn chained_output_with(
    mut each: impl FnMut(&[u8; 32], &[u8; 12], &[u8], &[u8], &[u8]),
) -> [u8; 32] {
    let mut state = [0x5au8; 32];
    let lengths = (0..=300usize).chain([511, 512, 513, 4095, 4096, 4097, 65_535, 65_536, 65_537]);
    for len in lengths {
        let siv = AesGcmSiv::new(&state);
        let nonce: [u8; 12] = state[..12].try_into().unwrap();
        let aad: Vec<u8> = (0..len % 53)
            .map(|i| state[i % 32] ^ u8::try_from(i % 256).unwrap())
            .collect();
        let pt: Vec<u8> = (0..len)
            .map(|i| state[(i * 7) % 32].wrapping_add(u8::try_from(i % 256).unwrap()))
            .collect();
        let sealed = siv.seal(&nonce, &aad, &pt).unwrap();
        assert_eq!(sealed.len(), len + AES_GCM_SIV_TAG_LEN);
        assert_eq!(&siv.open(&nonce, &aad, &sealed).unwrap()[..], &pt[..]);
        each(&state, &nonce, &aad, &pt, &sealed);
        for (i, b) in sealed.iter().enumerate() {
            state[i % 32] = state[i % 32].rotate_left(3) ^ b;
        }
    }
    state
}

#[test]
fn chained_output_is_pinned() {
    assert_eq!(
        hex::encode(chained_output()),
        "13d39caae0eb99ae371448862c11b8d21110f3140b5f549a333238c7fd5328d4"
    );
}

/// Same bytes as AWS-LC's independent AES-256-GCM-SIV for every message
/// of the chained sequence, and each opens the other's output.
#[cfg(feature = "aead-aws-lc")]
#[test]
fn matches_aws_lc() {
    use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
    let mut count = 0;
    let state = chained_output_with(|key, nonce, aad, pt, sealed| {
        let lc = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, key).unwrap());
        let mut theirs = pt.to_vec();
        lc.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut theirs,
        )
        .unwrap();
        assert_eq!(theirs, sealed, "message {count}");
        let mut ours = sealed.to_vec();
        let opened = lc
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut ours,
            )
            .unwrap();
        assert_eq!(opened, pt);
        count += 1;
    });
    assert_eq!(count, 310);
    assert_eq!(state, chained_output());
}

#[test]
fn deterministic_and_nonce_reuse_reveals_only_equality() {
    let siv = AesGcmSiv::new(&[9; 32]);
    let nonce = [1u8; 12];
    let a = siv.seal(&nonce, b"ctx", b"same message").unwrap();
    assert_eq!(a, siv.seal(&nonce, b"ctx", b"same message").unwrap());
    // A fresh handle with the same key gives the same bytes.
    assert_eq!(
        a,
        AesGcmSiv::new(&[9; 32])
            .seal(&nonce, b"ctx", b"same message")
            .unwrap()
    );

    // Same nonce, different message or associated data: the outputs
    // share no keystream (the tag is the counter IV), so they differ
    // everywhere, not just where the inputs differ.
    let b = siv.seal(&nonce, b"ctx", b"same messagf").unwrap();
    let c = siv.seal(&nonce, b"ctY", b"same message").unwrap();
    for other in [&b, &c] {
        assert_ne!(a[..12], other[..12], "first bytes must differ too");
        assert_ne!(a[a.len() - 16..], other[other.len() - 16..]);
    }
}

#[test]
fn every_bit_flip_fails_and_leaves_out_alone() {
    let siv = AesGcmSiv::new(&[3; 32]);
    let nonce = [4u8; 12];
    let sealed = siv
        .seal(&nonce, b"aad", b"thirty-three bytes of plaintext!!")
        .unwrap();
    let mut bad = sealed.clone();
    for byte in 0..bad.len() {
        for bit in 0..8 {
            bad[byte] ^= 1 << bit;
            let mut out = b"keep me".to_vec();
            let err = siv.open_into(&nonce, b"aad", &bad, &mut out).unwrap_err();
            assert!(
                matches!(err, Error::AuthenticationFailed),
                "{byte}/{bit}: {err:?}"
            );
            assert_eq!(out, b"keep me");
            bad[byte] ^= 1 << bit;
        }
    }
    assert_eq!(bad, sealed);
}

#[test]
fn wrong_key_nonce_or_aad_fails() {
    let siv = AesGcmSiv::new(&[5; 32]);
    let nonce = [6u8; 12];
    let sealed = siv.seal(&nonce, b"aad", b"payload").unwrap();
    assert!(siv.open(&nonce, b"aad", &sealed).is_ok());

    let mut other_key = [5u8; 32];
    other_key[31] ^= 1;
    let mut other_nonce = nonce;
    other_nonce[11] ^= 1;
    let attempts = [
        AesGcmSiv::new(&other_key).open(&nonce, b"aad", &sealed),
        siv.open(&other_nonce, b"aad", &sealed),
        siv.open(&nonce, b"aaD", &sealed),
        siv.open(&nonce, b"", &sealed),
        siv.open(&nonce, b"aad\0", &sealed),
    ];
    for (i, r) in attempts.into_iter().enumerate() {
        assert!(matches!(r, Err(Error::AuthenticationFailed)), "attempt {i}");
    }
}

#[test]
fn truncation_and_extension_fail() {
    let siv = AesGcmSiv::new(&[7; 32]);
    let nonce = [8u8; 12];
    let sealed = siv.seal(&nonce, b"", &[0xee; 40]).unwrap();
    for cut in 0..sealed.len() {
        let mut out = vec![1, 2, 3];
        let err = siv
            .open_into(&nonce, b"", &sealed[..cut], &mut out)
            .unwrap_err();
        if cut < AES_GCM_SIV_TAG_LEN {
            assert!(matches!(err, Error::InvalidCiphertext(_)), "{cut}: {err:?}");
        } else {
            assert!(matches!(err, Error::AuthenticationFailed), "{cut}: {err:?}");
        }
        assert_eq!(out, [1, 2, 3]);
    }
    for extra in [&[0u8][..], &[0, 0], &sealed[..16]] {
        let mut longer = sealed.clone();
        longer.extend_from_slice(extra);
        assert!(matches!(
            siv.open(&nonce, b"", &longer),
            Err(Error::AuthenticationFailed)
        ));
    }
}

#[test]
fn empty_inputs_round_trip() {
    let siv = AesGcmSiv::new(&[0; 32]);
    let nonce = [0u8; 12];
    let sealed = siv.seal(&nonce, b"", b"").unwrap();
    assert_eq!(sealed.len(), AES_GCM_SIV_TAG_LEN);
    assert!(siv.open(&nonce, b"", &sealed).unwrap().is_empty());
    let mut out = Vec::new();
    siv.open_into(&nonce, b"", &sealed, &mut out).unwrap();
    assert!(out.is_empty());
}

#[test]
fn handle_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<AesGcmSiv>();
}
