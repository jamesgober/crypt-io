//! Fuzz random access into streams: `ChunkDecryptor`, `plaintext_len`
//! and `StreamReader`.
//!
//! Two halves:
//!
//! 1. Attacker-controlled bytes as a stream, with an arbitrary claimed
//!    length. Nothing may panic.
//! 2. A real stream, damaged by one mutation (truncate, pad, flip a
//!    bit, swap or repeat a chunk, or none). Then:
//!    - any chunk that opens at index `i` is exactly plaintext chunk
//!      `i` of the original;
//!    - `StreamReader` reads the whole stream if and only if the
//!      sequential `StreamDecryptor` does, and both give the original
//!      plaintext;
//!    - an undamaged stream reads back at arbitrary offsets.

#![no_main]

use std::io::{Cursor, Read, Seek, SeekFrom};

use arbitrary::Arbitrary;
use crypt_io::Algorithm;
use crypt_io::stream::{
    self, ChunkDecryptor, HEADER_LEN, StreamDecryptor, StreamEncryptor, StreamFormat,
    StreamReader,
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Mutation {
    None,
    Truncate(u16),
    Pad(u8),
    FlipBit(u16),
    SwapChunks(u8, u8),
    RepeatChunk(u8),
}

#[derive(Arbitrary, Debug)]
struct Input {
    // Half 1.
    raw_key: Vec<u8>,
    raw_stream: Vec<u8>,
    raw_claimed_len: u32,
    // Half 2.
    suite: u8,
    plaintext_len: u16,
    fill: u8,
    mutation: Mutation,
    reads: Vec<(u16, u16)>,
}

const LOG2: u8 = 10;
const CHUNK: usize = 1 << LOG2;
const FRAME: usize = CHUNK + 16;

fuzz_target!(|input: Input| {
    attacker_bytes(&input);
    damaged_stream(&input);
});

fn attacker_bytes(input: &Input) {
    let claimed = u64::from(input.raw_claimed_len);
    let _ = stream::plaintext_len(&input.raw_stream, claimed);
    let _ = stream::plaintext_len(&input.raw_stream, input.raw_stream.len() as u64);
    if let Ok(dec) = ChunkDecryptor::new(&input.raw_key, &input.raw_stream, claimed) {
        let _ = dec.plaintext_len();
        // Bounded: a claimed length can describe millions of chunks.
        for i in (0..dec.chunk_count()).take(64) {
            let r = dec.chunk_range(i).unwrap();
            let s = usize::try_from(r.start).unwrap_or(usize::MAX);
            let e = usize::try_from(r.end).unwrap_or(usize::MAX);
            let bytes = input.raw_stream.get(s..e).unwrap_or(&input.raw_stream);
            let _ = dec.open_chunk(i, bytes);
        }
        let _ = dec.open_chunk(dec.chunk_count(), &[]);
    }
    if let Ok(mut reader) = StreamReader::new(&input.raw_key, Cursor::new(&input.raw_stream)) {
        let mut out = Vec::new();
        let _ = reader.read_to_end(&mut out);
    }
}

fn damaged_stream(input: &Input) {
    let key = [0x5au8; 32];
    let (alg, format) = match input.suite % 5 {
        0 => (Algorithm::ChaCha20Poly1305, StreamFormat::V1),
        1 => (Algorithm::Aes256Gcm, StreamFormat::V1),
        2 => (Algorithm::ChaCha20Poly1305, StreamFormat::V2),
        3 => (Algorithm::Aes256Gcm, StreamFormat::V2),
        _ => (Algorithm::XChaCha20Poly1305, StreamFormat::V2),
    };
    // Up to 8 chunks.
    let len = usize::from(input.plaintext_len) % (8 * CHUNK + 1);
    let pt: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(input.fill))
        .collect();
    let (mut enc, header) = StreamEncryptor::new_with_format(&key, alg, LOG2, format).unwrap();
    let mut wire = header.to_vec();
    wire.extend(enc.update(&pt).unwrap());
    wire.extend(enc.finalize().unwrap());
    let body_start = wire.len() - (len / CHUNK) * FRAME - (len % CHUNK + 16);

    let mut damaged = wire.clone();
    let frames = (damaged.len() - body_start) / FRAME;
    match input.mutation {
        Mutation::None => {}
        Mutation::Truncate(n) => damaged.truncate(usize::from(n) % damaged.len()),
        Mutation::Pad(n) => damaged.resize(damaged.len() + usize::from(n) + 1, 0),
        Mutation::FlipBit(n) => {
            let bit = usize::from(n) % (damaged.len() * 8);
            damaged[bit / 8] ^= 1 << (bit % 8);
        }
        Mutation::SwapChunks(a, b) if frames > 0 => {
            let (a, b) = (usize::from(a) % frames, usize::from(b) % frames);
            let fa = damaged[body_start + a * FRAME..][..FRAME].to_vec();
            let fb = damaged[body_start + b * FRAME..][..FRAME].to_vec();
            damaged[body_start + a * FRAME..][..FRAME].copy_from_slice(&fb);
            damaged[body_start + b * FRAME..][..FRAME].copy_from_slice(&fa);
        }
        Mutation::RepeatChunk(a) if frames > 0 => {
            let a = usize::from(a) % frames;
            let at = body_start + a * FRAME;
            let f = damaged[at..at + FRAME].to_vec();
            damaged.splice(at..at, f);
        }
        Mutation::SwapChunks(..) | Mutation::RepeatChunk(_) => {}
    }
    let intact = damaged == wire;

    // Chunk by chunk: whatever opens is the original chunk at that index.
    if let Ok(dec) = ChunkDecryptor::new(&key, &damaged, damaged.len() as u64) {
        for i in 0..dec.chunk_count() {
            let r = dec.chunk_range(i).unwrap();
            let bytes = &damaged[r.start as usize..r.end as usize];
            match dec.open_chunk(i, bytes) {
                Ok(got) => {
                    let s = i as usize * CHUNK;
                    assert!(s <= len, "chunk {i} opened past the original end");
                    assert_eq!(got, &pt[s..(s + CHUNK).min(len)], "chunk {i} changed");
                }
                Err(_) => assert!(!intact, "intact chunk {i} failed"),
            }
        }
    } else {
        assert!(!intact);
    }

    // Whole stream: random access and sequential agree.
    let sequential = (|| {
        let mut d = StreamDecryptor::new(&key, damaged.get(..HEADER_LEN)?).ok()?;
        let mut out = d.update(&damaged[HEADER_LEN..]).ok()?;
        out.extend(d.finalize().ok()?);
        Some(out)
    })();
    let random = (|| {
        let mut r = StreamReader::new(&key, Cursor::new(&damaged)).ok()?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).ok()?;
        Some(out)
    })();
    assert_eq!(sequential.is_some(), random.is_some(), "readers disagree");
    if let Some(out) = &random {
        assert_eq!(out, &pt);
    }
    assert!(!intact || random.is_some());

    // Ranges on an intact stream.
    if intact {
        let mut r = StreamReader::new(&key, Cursor::new(&damaged)).unwrap();
        assert_eq!(r.plaintext_len(), len as u64);
        for &(start, want) in input.reads.iter().take(16) {
            let start = usize::from(start) % (len + 2);
            let want = usize::from(want) % (3 * CHUNK);
            r.seek(SeekFrom::Start(start as u64)).unwrap();
            let mut buf = vec![0u8; want];
            let mut got = 0;
            loop {
                let n = r.read(&mut buf[got..]).unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            let s = start.min(len);
            let e = (start + want).min(len);
            assert_eq!(&buf[..got], &pt[s..e]);
        }
    }
}
