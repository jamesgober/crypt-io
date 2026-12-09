//! `StreamReader` memory: a source that claims more bytes than it holds
//! cannot make the reader allocate for them, and a reader keeps one
//! chunk-sized buffer, not two. Own test binary for the counting
//! allocator.

#![cfg(all(feature = "stream", feature = "std", feature = "aead-chacha20"))]
#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crypt_io::stream::{
    HEADER_LEN, SALT_LEN, StreamEncryptor, StreamFormat, StreamReader, TAG_LEN,
};
use crypt_io::{Algorithm, Error};

struct Counting;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to `System` and only counts sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let now = NOW.fetch_add(l.size(), Ordering::SeqCst) + l.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Ordering::SeqCst);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The counters see every thread, so each test holds this from start
/// to end: no other test allocates while one measures.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = NOW.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let r = f();
    (r, PEAK.load(Ordering::SeqCst) - base)
}

const KEY: [u8; 32] = [0x42; 32];
const MIB: usize = 1 << 20;

/// A source that reports `claimed` bytes but holds only `data`.
struct Lying {
    data: Vec<u8>,
    claimed: u64,
    pos: u64,
}

impl Read for Lying {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let p = usize::try_from(self.pos).unwrap().min(self.data.len());
        let n = buf.len().min(self.data.len() - p);
        buf[..n].copy_from_slice(&self.data[p..p + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Lying {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = match to {
            SeekFrom::Start(n) => n,
            SeekFrom::End(d) => self.claimed.checked_add_signed(d).unwrap(),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).unwrap(),
        };
        Ok(self.pos)
    }
}

/// A forged v2 head with 16 MiB chunks, in a source that claims a
/// stream of almost one full frame.
fn forged_head() -> (Vec<u8>, u64) {
    let (_, header) =
        StreamEncryptor::new_with_format(&KEY, Algorithm::ChaCha20Poly1305, 24, StreamFormat::V2)
            .unwrap();
    let mut head = header.to_vec();
    head.resize(HEADER_LEN + SALT_LEN, 0x11);
    let claimed = (HEADER_LEN + SALT_LEN + (1 << 24) + TAG_LEN - 1) as u64;
    (head, claimed)
}

#[test]
fn a_lying_source_cannot_make_the_reader_allocate() {
    let _alone = alone();
    let (head, claimed) = forged_head();
    let src = Lying {
        data: head,
        claimed,
        pos: 0,
    };
    let (r, peak) = peak_during(|| StreamReader::new(&KEY, src));
    assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
    assert!(peak < MIB, "allocated {peak} bytes for 56 real bytes");
}

#[test]
fn junk_of_one_chunk_costs_about_one_chunk() {
    let _alone = alone();
    let (mut file, claimed) = forged_head();
    file.resize(usize::try_from(claimed).unwrap(), 0x5a);
    let (r, peak) = peak_during(|| StreamReader::new(&KEY, Cursor::new(&file)));
    assert!(matches!(r, Err(Error::AuthenticationFailed)), "{r:?}");
    // One 16 MiB buffer, plus the copy while it last grew (8 + 16 MiB at
    // worst); never a second buffer of ciphertext on top.
    assert!(peak <= 25 * MIB, "peak {peak} bytes");
}

#[test]
fn a_reader_holds_one_chunk() {
    let _alone = alone();
    let pt = vec![7u8; 4 * 65_536 + 100];
    let (mut enc, header) = StreamEncryptor::new(&KEY, Algorithm::ChaCha20Poly1305).unwrap();
    let mut wire = header.to_vec();
    wire.extend(enc.update(&pt).unwrap());
    wire.extend(enc.finalize().unwrap());
    let (out, peak) = peak_during(|| {
        let mut reader = StreamReader::new(&KEY, Cursor::new(&wire)).unwrap();
        let mut buf = [0u8; 4096];
        let mut sum = 0u64;
        loop {
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break sum;
            }
            sum += n as u64;
        }
    });
    assert_eq!(out, pt.len() as u64);
    // One 64 KiB chunk buffer and the key schedule, not two buffers.
    assert!(peak < 65_536 + 32 * 1024, "peak {peak} bytes");
}
