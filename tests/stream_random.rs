//! Random access into encrypted streams: `ChunkDecryptor`,
//! `plaintext_len` and `StreamReader`. Covers the same attacks as
//! `tests/stream.rs` (reordering, repeating, truncating, padding,
//! tampering) when chunks are opened directly.

#![cfg(all(
    feature = "stream",
    feature = "std",
    feature = "aead-chacha20",
    feature = "aead-aes-gcm"
))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, BufReader, Cursor, ErrorKind, Read, Seek, SeekFrom};

use crypt_io::stream::{
    self, ChunkDecryptor, HEADER_LEN, SALT_LEN, StreamDecryptor, StreamEncryptor, StreamFormat,
    StreamReader, TAG_LEN,
};
use crypt_io::{Algorithm, Error};

const KEY: [u8; 32] = [0x42; 32];
/// 1 KiB chunks keep multi-chunk streams small.
const LOG2: u8 = 10;
const CHUNK: usize = 1 << LOG2;
const FRAME: usize = CHUNK + TAG_LEN;

fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + i / 7) % 251).unwrap())
        .collect()
}

fn encrypt(alg: Algorithm, format: StreamFormat, pt: &[u8]) -> Vec<u8> {
    let (mut enc, header) = StreamEncryptor::new_with_format(&KEY, alg, LOG2, format).unwrap();
    let mut wire = header.to_vec();
    wire.extend(enc.update(pt).unwrap());
    wire.extend(enc.finalize().unwrap());
    wire
}

/// Every (algorithm, format) pair the encryptor writes.
fn suites() -> Vec<(Algorithm, StreamFormat)> {
    vec![
        (Algorithm::ChaCha20Poly1305, StreamFormat::V1),
        (Algorithm::Aes256Gcm, StreamFormat::V1),
        (Algorithm::ChaCha20Poly1305, StreamFormat::V2),
        (Algorithm::Aes256Gcm, StreamFormat::V2),
        (Algorithm::XChaCha20Poly1305, StreamFormat::V2),
    ]
}

/// Plaintext lengths around the chunk edges, including the exact
/// multiple that ends in an empty final chunk.
const LENGTHS: [usize; 9] = [
    0,
    1,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    3 * CHUNK - 1,
    3 * CHUNK,
    5 * CHUNK + 77,
];

fn chunk_bytes<'a>(wire: &'a [u8], dec: &ChunkDecryptor, i: u64) -> &'a [u8] {
    let r = dec.chunk_range(i).unwrap();
    &wire[usize::try_from(r.start).unwrap()..usize::try_from(r.end).unwrap()]
}

#[test]
fn every_chunk_opens_at_its_index_and_matches_the_plaintext() {
    for (alg, format) in suites() {
        for len in LENGTHS {
            let pt = plaintext(len);
            let wire = encrypt(alg, format, &pt);
            let dec = ChunkDecryptor::new(&KEY, &wire, wire.len() as u64).unwrap();
            assert_eq!(dec.plaintext_len(), len as u64);
            assert_eq!(dec.chunk_count(), (len / CHUNK + 1) as u64);
            assert_eq!(dec.chunk_size(), CHUNK);
            assert_eq!(dec.algorithm(), alg);
            assert_eq!(dec.format(), format);
            // Open in reverse to show order does not matter.
            let mut joined = vec![Vec::new(); usize::try_from(dec.chunk_count()).unwrap()];
            for i in (0..dec.chunk_count()).rev() {
                let got = dec.open_chunk(i, chunk_bytes(&wire, &dec, i)).unwrap();
                let start = usize::try_from(i).unwrap() * CHUNK;
                assert_eq!(
                    got,
                    &pt[start..(start + CHUNK).min(len)],
                    "{alg:?} {format:?} {len} chunk {i}"
                );
                joined[usize::try_from(i).unwrap()] = got;
            }
            assert_eq!(joined.concat(), pt);
        }
    }
}

#[test]
fn plaintext_len_needs_no_key_and_matches() {
    for (alg, format) in suites() {
        for len in LENGTHS {
            let wire = encrypt(alg, format, &plaintext(len));
            assert_eq!(
                stream::plaintext_len(&wire[..HEADER_LEN], wire.len() as u64).unwrap(),
                len as u64,
                "{alg:?} {format:?} {len}"
            );
        }
    }
}

#[test]
fn plaintext_len_rejects_lengths_no_stream_can_have() {
    let wire = encrypt(
        Algorithm::ChaCha20Poly1305,
        StreamFormat::V2,
        &plaintext(3 * CHUNK + 5),
    );
    let head = &wire[..HEADER_LEN];
    let body_start = (HEADER_LEN + SALT_LEN) as u64;
    // Too short for even an empty final chunk.
    for n in [0, 10, body_start, body_start + TAG_LEN as u64 - 1] {
        assert!(
            matches!(
                stream::plaintext_len(head, n),
                Err(Error::InvalidCiphertext(_))
            ),
            "{n}"
        );
    }
    // Ending on a chunk boundary, or less than a tag after one.
    for k in 1..4u64 {
        for extra in 0..TAG_LEN as u64 {
            let n = body_start + k * FRAME as u64 + extra;
            assert!(
                matches!(
                    stream::plaintext_len(head, n),
                    Err(Error::InvalidCiphertext(_))
                ),
                "{n}"
            );
        }
    }
    // A malformed header.
    let mut bad = head.to_vec();
    bad[0] ^= 1;
    assert!(matches!(
        stream::plaintext_len(&bad, wire.len() as u64),
        Err(Error::InvalidCiphertext(_))
    ));
}

/// Reordered or repeated chunks: chunk j's bytes never open as chunk i.
#[test]
fn chunks_only_open_at_their_own_index() {
    for (alg, format) in suites() {
        // Four full chunks, which all have the same length, and a
        // shorter final chunk.
        let wire = encrypt(alg, format, &plaintext(4 * CHUNK + 300));
        let dec = ChunkDecryptor::new(&KEY, &wire, wire.len() as u64).unwrap();
        let n = dec.chunk_count();
        for i in 0..n {
            for j in 0..n {
                let bytes = chunk_bytes(&wire, &dec, j);
                let r = dec.open_chunk(i, bytes);
                if i == j {
                    assert!(r.is_ok(), "{alg:?} {format:?} {i}");
                } else if bytes.len() as u64
                    == dec.chunk_range(i).unwrap().end - dec.chunk_range(i).unwrap().start
                {
                    assert!(
                        matches!(r, Err(Error::AuthenticationFailed)),
                        "{alg:?} {format:?} {j} as {i}"
                    );
                } else {
                    assert!(
                        matches!(r, Err(Error::InvalidCiphertext(_))),
                        "{alg:?} {format:?} {j} as {i}"
                    );
                }
            }
        }
    }
}

/// Cutting the stream anywhere leaves a final chunk that does not open,
/// or a length that no stream has. The chunks before the cut still open
/// as themselves.
#[test]
fn truncation_never_opens_as_a_final_chunk() {
    for (alg, format) in suites() {
        let pt = plaintext(3 * CHUNK + 200);
        let wire = encrypt(alg, format, &pt);
        let body_start = if format == StreamFormat::V1 {
            HEADER_LEN
        } else {
            HEADER_LEN + SALT_LEN
        };
        for cut in body_start..wire.len() {
            let Ok(dec) = ChunkDecryptor::new(&KEY, &wire, cut as u64) else {
                continue;
            };
            let last = dec.chunk_count() - 1;
            let r = dec.open_chunk(last, chunk_bytes(&wire, &dec, last));
            assert!(
                matches!(r, Err(Error::AuthenticationFailed)),
                "{alg:?} {format:?} cut at {cut}"
            );
            for i in 0..last {
                let got = dec.open_chunk(i, chunk_bytes(&wire, &dec, i)).unwrap();
                let s = usize::try_from(i).unwrap() * CHUNK;
                assert_eq!(got, &pt[s..s + CHUNK]);
            }
            assert!(
                StreamReader::new(&KEY, Cursor::new(&wire[..cut])).is_err(),
                "{alg:?} {format:?} {cut}"
            );
        }
    }
}

/// The true final chunk never opens as a non-final chunk, however the
/// length is padded to make room for it.
#[test]
fn true_final_chunk_never_opens_as_non_final() {
    for (alg, format) in suites() {
        for len in [CHUNK + 1, 2 * CHUNK + 500, 3 * CHUNK] {
            let wire = encrypt(alg, format, &plaintext(len));
            let honest = ChunkDecryptor::new(&KEY, &wire, wire.len() as u64).unwrap();
            let last = honest.chunk_count() - 1;
            let final_bytes = chunk_bytes(&wire, &honest, last).to_vec();
            // Pad the stream so the old final chunk sits in a full,
            // non-final frame, followed by an empty final chunk.
            let mut padded = wire.clone();
            padded.resize(wire.len() + (FRAME - final_bytes.len()) + TAG_LEN, 0);
            let dec = ChunkDecryptor::new(&KEY, &padded, padded.len() as u64).unwrap();
            assert_eq!(dec.chunk_count(), last + 2);
            // The final chunk's bytes, as they are, are the wrong length
            // for a non-final chunk.
            assert!(matches!(
                dec.open_chunk(last, &final_bytes),
                Err(Error::InvalidCiphertext(_))
            ));
            // Padded out to a frame (zeros before or after), the tag no
            // longer verifies.
            let mut after = final_bytes.clone();
            after.resize(FRAME, 0);
            let mut before = vec![0u8; FRAME - final_bytes.len()];
            before.extend_from_slice(&final_bytes);
            for frame in [after, before] {
                assert!(
                    matches!(
                        dec.open_chunk(last, &frame),
                        Err(Error::AuthenticationFailed)
                    ),
                    "{alg:?} {format:?} {len}"
                );
            }
            assert!(matches!(
                dec.open_chunk(last, chunk_bytes(&padded, &dec, last)),
                Err(Error::AuthenticationFailed)
            ));
            assert!(StreamReader::new(&KEY, Cursor::new(&padded)).is_err());
        }
    }
}

#[test]
fn tampering_fails_only_the_chunk_it_touches() {
    let pt = plaintext(4 * CHUNK + 10);
    for (alg, format) in suites() {
        let mut wire = encrypt(alg, format, &pt);
        let dec = ChunkDecryptor::new(&KEY, &wire, wire.len() as u64).unwrap();
        let r = dec.chunk_range(2).unwrap();
        wire[usize::try_from(r.start).unwrap() + 5] ^= 0x80;
        for i in 0..dec.chunk_count() {
            let got = dec.open_chunk(i, chunk_bytes(&wire, &dec, i));
            assert_eq!(got.is_err(), i == 2, "{alg:?} {format:?} chunk {i}");
        }
        let mut reader = StreamReader::new(&KEY, Cursor::new(&wire)).unwrap();
        let mut buf = vec![0u8; 100];
        reader.seek(SeekFrom::Start(2 * CHUNK as u64 + 10)).unwrap();
        assert_eq!(
            reader.read(&mut buf).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        reader.seek(SeekFrom::Start(3 * CHUNK as u64)).unwrap();
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(buf, &pt[3 * CHUNK..3 * CHUNK + 100]);
    }
}

#[test]
fn header_salt_or_key_changes_fail_every_chunk() {
    let pt = plaintext(2 * CHUNK + 10);
    for (alg, format) in suites() {
        let wire = encrypt(alg, format, &pt);
        let mut wrong_key = KEY;
        wrong_key[0] ^= 1;
        let dec = ChunkDecryptor::new(&wrong_key, &wire, wire.len() as u64).unwrap();
        for i in 0..dec.chunk_count() {
            assert!(matches!(
                dec.open_chunk(i, chunk_bytes(&wire, &dec, i)),
                Err(Error::AuthenticationFailed)
            ));
        }
        // v1: the nonce prefix lives in header bytes 16..23. v2: flip a
        // salt byte.
        let at = if format == StreamFormat::V1 {
            16
        } else {
            HEADER_LEN + 3
        };
        let mut head = wire.clone();
        head[at] ^= 1;
        let dec = ChunkDecryptor::new(&KEY, &head, wire.len() as u64).unwrap();
        for i in 0..dec.chunk_count() {
            assert!(matches!(
                dec.open_chunk(i, chunk_bytes(&wire, &dec, i)),
                Err(Error::AuthenticationFailed)
            ));
        }
        assert!(StreamReader::new(&wrong_key, Cursor::new(&wire)).is_err());
    }
}

#[test]
fn chunk_decryptor_input_checks() {
    let wire = encrypt(
        Algorithm::ChaCha20Poly1305,
        StreamFormat::V2,
        &plaintext(CHUNK + 1),
    );
    assert!(matches!(
        ChunkDecryptor::new(&[0u8; 31], &wire, wire.len() as u64),
        Err(Error::InvalidKey {
            expected: 32,
            actual: 31
        })
    ));
    // A v2 head without its full salt.
    assert!(matches!(
        ChunkDecryptor::new(&KEY, &wire[..HEADER_LEN + SALT_LEN - 1], wire.len() as u64),
        Err(Error::InvalidCiphertext(_))
    ));
    let dec = ChunkDecryptor::new(&KEY, &wire[..HEADER_LEN + SALT_LEN], wire.len() as u64).unwrap();
    assert_eq!(dec.chunk_count(), 2);
    assert!(dec.chunk_range(2).is_none());
    assert!(matches!(
        dec.open_chunk(2, &wire[..FRAME]),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        dec.open_chunk(u64::MAX, &wire[..FRAME]),
        Err(Error::InvalidInput(_))
    ));
    // A v1 head is just the header.
    let v1 = encrypt(
        Algorithm::ChaCha20Poly1305,
        StreamFormat::V1,
        &plaintext(10),
    );
    let dec = ChunkDecryptor::new(&KEY, &v1[..HEADER_LEN], v1.len() as u64).unwrap();
    assert_eq!(dec.open_chunk(0, &v1[HEADER_LEN..]).unwrap(), plaintext(10));
    // Debug shows no key material.
    let shown = format!("{dec:?}");
    assert!(
        shown.contains("ChunkDecryptor") && !shown.contains("nonce") && !shown.contains("engine")
    );
}

#[test]
fn open_chunk_into_appends_and_leaves_out_alone_on_error() {
    let pt = plaintext(2 * CHUNK + 3);
    let wire = encrypt(Algorithm::Aes256Gcm, StreamFormat::V2, &pt);
    let dec = ChunkDecryptor::new(&KEY, &wire, wire.len() as u64).unwrap();
    let mut out = b"prefix".to_vec();
    dec.open_chunk_into(1, chunk_bytes(&wire, &dec, 1), &mut out)
        .unwrap();
    assert_eq!(&out[..6], b"prefix");
    assert_eq!(&out[6..], &pt[CHUNK..2 * CHUNK]);
    let before = out.clone();
    assert!(
        dec.open_chunk_into(0, chunk_bytes(&wire, &dec, 1), &mut out)
            .is_err()
    );
    assert_eq!(out, before);
}

#[test]
fn reader_matches_the_sequential_decryptor_at_every_offset() {
    for (alg, format) in suites() {
        for len in LENGTHS {
            let pt = plaintext(len);
            let wire = encrypt(alg, format, &pt);
            let mut reader = StreamReader::new(&KEY, Cursor::new(&wire)).unwrap();
            assert_eq!(reader.plaintext_len(), len as u64);

            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            assert_eq!(all, pt, "{alg:?} {format:?} {len}");

            let mut seq = StreamDecryptor::new(&KEY, &wire).unwrap();
            let mut expect = seq.update(&wire[HEADER_LEN..]).unwrap();
            expect.extend(seq.finalize().unwrap());
            assert_eq!(all, expect);

            // Ranges that start and end anywhere, including across
            // chunk edges.
            for start in (0..=len).step_by(97) {
                for want in [0usize, 1, 50, CHUNK, 2 * CHUNK + 3] {
                    reader.seek(SeekFrom::Start(start as u64)).unwrap();
                    let mut buf = vec![0u8; want];
                    let mut got = 0;
                    while got < want {
                        let n = reader.read(&mut buf[got..]).unwrap();
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    let end = (start + want).min(len);
                    assert_eq!(
                        &buf[..got],
                        &pt[start..end],
                        "{alg:?} {format:?} {len} {start}+{want}"
                    );
                }
            }
        }
    }
}

#[test]
fn reader_seek_semantics() {
    let pt = plaintext(3 * CHUNK + 17);
    let wire = encrypt(Algorithm::ChaCha20Poly1305, StreamFormat::V2, &pt);
    let mut reader = StreamReader::new(&KEY, Cursor::new(&wire)).unwrap();
    let len = pt.len() as u64;

    assert_eq!(reader.seek(SeekFrom::End(-10)).unwrap(), len - 10);
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, &pt[pt.len() - 10..]);

    assert_eq!(reader.seek(SeekFrom::Current(-20)).unwrap(), len - 20);
    assert_eq!(reader.stream_position().unwrap(), len - 20);
    reader.seek(SeekFrom::Start(5)).unwrap();
    assert_eq!(
        reader.seek(SeekFrom::Current(CHUNK as i64)).unwrap(),
        CHUNK as u64 + 5
    );
    let mut one = [0u8; 1];
    reader.read_exact(&mut one).unwrap();
    assert_eq!(one[0], pt[CHUNK + 5]);

    // Past the end: allowed, reads return nothing.
    assert_eq!(reader.seek(SeekFrom::End(100)).unwrap(), len + 100);
    assert_eq!(reader.read(&mut one).unwrap(), 0);
    reader.seek(SeekFrom::Start(u64::MAX)).unwrap();
    assert_eq!(reader.read(&mut one).unwrap(), 0);

    // Before the start: an error, position unchanged.
    reader.seek(SeekFrom::Start(7)).unwrap();
    assert_eq!(
        reader.seek(SeekFrom::Current(-8)).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        reader
            .seek(SeekFrom::End(-(len as i64) - 1))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(reader.stream_position().unwrap(), 7);

    assert_eq!(reader.chunks().chunk_count(), 4);
    assert!(format!("{reader:?}").starts_with("StreamReader"));
}

#[test]
fn reader_finds_a_stream_inside_a_larger_source() {
    let pt = plaintext(2 * CHUNK + 9);
    let wire = encrypt(Algorithm::XChaCha20Poly1305, StreamFormat::V2, &pt);
    let mut source = b"some other data first".to_vec();
    let at = source.len() as u64;
    source.extend_from_slice(&wire);
    let mut cursor = Cursor::new(source);
    cursor.seek(SeekFrom::Start(at)).unwrap();
    let mut reader = StreamReader::new(&KEY, cursor).unwrap();
    reader.seek(SeekFrom::Start(CHUNK as u64 - 4)).unwrap();
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf).unwrap();
    assert_eq!(buf, pt[CHUNK - 4..CHUNK + 4]);
}

#[test]
fn reader_rejects_short_and_bad_sources() {
    let wire = encrypt(
        Algorithm::ChaCha20Poly1305,
        StreamFormat::V2,
        &plaintext(100),
    );
    for cut in [
        0,
        5,
        HEADER_LEN,
        HEADER_LEN + 10,
        HEADER_LEN + SALT_LEN,
        HEADER_LEN + SALT_LEN + TAG_LEN - 1,
    ] {
        assert!(
            matches!(
                StreamReader::new(&KEY, Cursor::new(&wire[..cut])),
                Err(Error::InvalidCiphertext(_))
            ),
            "{cut}"
        );
    }
    assert!(matches!(
        StreamReader::new(&[0u8; 16], Cursor::new(&wire)),
        Err(Error::InvalidKey { .. })
    ));
    // Appending bytes moves the final chunk: it no longer opens.
    let mut longer = wire.clone();
    longer.push(0);
    assert!(matches!(
        StreamReader::new(&KEY, Cursor::new(&longer)),
        Err(Error::AuthenticationFailed)
    ));
}

/// Counts what the reader asks of its source, and can fail one read.
struct Source {
    inner: Cursor<Vec<u8>>,
    read: u64,
    seeks: u64,
    fail_read_at: Option<u64>,
}

impl Source {
    fn new(wire: Vec<u8>) -> Self {
        Self {
            inner: Cursor::new(wire),
            read: 0,
            seeks: 0,
            fail_read_at: None,
        }
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.fail_read_at == Some(self.inner.position()) {
            self.fail_read_at = None;
            // Fail after moving the position, as a real source might.
            self.inner.set_position(self.inner.position() + 3);
            return Err(io::Error::new(ErrorKind::TimedOut, "slow disk"));
        }
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

impl Seek for Source {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.seeks += 1;
        self.inner.seek(to)
    }
}

#[test]
fn reading_in_order_needs_no_seeks() {
    let pt = plaintext(64 * CHUNK + 5);
    let wire = encrypt(Algorithm::ChaCha20Poly1305, StreamFormat::V2, &pt);
    let mut src = Source::new(wire.clone());
    {
        // Behind a BufReader, every seek would throw its buffer away.
        let mut reader = StreamReader::new(&KEY, BufReader::new(&mut src)).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, pt);
    }
    // `new`: find the length, go back, then the final chunk; the read
    // from the start: one seek back to chunk 0, then none.
    assert!(src.seeks <= 6, "{} seeks", src.seeks);
    // Before the in-order read starts, `new` has read the head (one
    // BufReader fill) and the final chunk.
    assert!(
        src.read <= wire.len() as u64 + 8 * 1024 + 2 * FRAME as u64,
        "source read {} bytes for a {}-byte stream",
        src.read,
        wire.len()
    );
}

#[test]
fn reader_recovers_from_a_failed_source_read() {
    let pt = plaintext(4 * CHUNK + 9);
    let wire = encrypt(Algorithm::Aes256Gcm, StreamFormat::V1, &pt);
    let mut src = Source::new(wire);
    // The first byte of chunk 1.
    src.fail_read_at = Some((HEADER_LEN + FRAME) as u64);
    let mut reader = StreamReader::new(&KEY, src).unwrap();
    let mut buf = vec![0u8; 3 * CHUNK];
    reader.read_exact(&mut buf[..CHUNK]).unwrap();
    let err = reader.read(&mut buf[CHUNK..]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    // The source moved during the failed read; the reader must not
    // trust its old idea of where the source is.
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, &pt[CHUNK..]);
}
