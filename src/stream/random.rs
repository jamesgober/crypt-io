//! Random access into an encrypted stream.
//!
//! [`ChunkDecryptor`] opens any one chunk by its index, and
//! [`plaintext_len`] gives the plaintext length from the stream length
//! without decrypting anything. With `std`, `StreamReader` wraps any
//! `Read + Seek` source and reads plaintext from any offset, which is
//! what serving an HTTP Range request from an encrypted file needs.
//!
//! The wire format is unchanged. Chunk `i` is opened under the nonce
//! for counter `i`, and the last-chunk flag is taken from the stream
//! length, never from the caller, so the STREAM guarantees hold here
//! too:
//!
//! - A chunk opened under the wrong index (reordered or repeated
//!   chunks) fails authentication.
//! - A stream cut short ends on bytes that cannot open as its final
//!   chunk: either the length is not a valid stream length at all, or
//!   the computed final chunk is a non-final chunk (or part of one) and
//!   fails authentication under the final-chunk nonce.
//! - The true final chunk never opens as a non-final chunk: a non-final
//!   chunk must be exactly one full frame, and the final chunk's tag
//!   only verifies under the final-chunk nonce.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use crate::aead::Algorithm;
use crate::aead::engine::Engine;
use crate::error::{Error, Result};
use crate::wipe::wipe;

use super::aead::decrypt_chunk_append;
use super::frame::{
    HEADER_LEN, MAX_AAD_LEN, MAX_NONCE_LEN, NONCE_PREFIX_LEN, ParsedHeader, SALT_LEN, StreamFormat,
    TAG_LEN, chunk_nonce, chunk_size_from_log2, derive_v2, parse_header,
};

/// Most chunks a stream can have: the chunk counter is 32 bits.
const MAX_CHUNKS: u64 = 1 << 32;

/// Where the chunks of a stream of a given length sit.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// Offset of chunk 0: the header, plus the salt for v2.
    body_start: u64,
    chunk_size: u64,
    /// `chunk_size + TAG_LEN`: the length of every non-final chunk.
    frame: u64,
    chunks: u64,
    /// Ciphertext length of the final chunk, tag included.
    last_len: u64,
}

impl Layout {
    fn new(parsed: &ParsedHeader, stream_len: u64) -> Result<Self> {
        let body_start = match parsed.format {
            StreamFormat::V1 => HEADER_LEN as u64,
            StreamFormat::V2 => (HEADER_LEN + SALT_LEN) as u64,
        };
        let chunk_size = chunk_size_from_log2(parsed.chunk_size_log2) as u64;
        let frame = chunk_size + TAG_LEN as u64;
        let Some(body) = stream_len
            .checked_sub(body_start)
            .filter(|&b| b >= TAG_LEN as u64)
        else {
            return Err(Error::InvalidCiphertext(alloc::format!(
                "stream too short ({stream_len} bytes, need at least {})",
                body_start + TAG_LEN as u64
            )));
        };
        let last_len = body % frame;
        if last_len < TAG_LEN as u64 {
            // A stream always ends on a final chunk that is at least a
            // tag and shorter than a full frame.
            return Err(Error::InvalidCiphertext(alloc::format!(
                "stream length {stream_len} does not end on a final chunk"
            )));
        }
        let chunks = body / frame + 1;
        if chunks > MAX_CHUNKS {
            return Err(Error::InvalidCiphertext(alloc::string::String::from(
                "stream has more chunks than its 32-bit counter allows",
            )));
        }
        Ok(Self {
            body_start,
            chunk_size,
            frame,
            chunks,
            last_len,
        })
    }

    fn plaintext_len(&self) -> u64 {
        (self.chunks - 1) * self.chunk_size + self.last_len - TAG_LEN as u64
    }

    fn chunk_range(&self, index: u64) -> Option<Range<u64>> {
        if index >= self.chunks {
            return None;
        }
        let start = self.body_start + index * self.frame;
        let len = if index + 1 == self.chunks {
            self.last_len
        } else {
            self.frame
        };
        Some(start..start + len)
    }
}

/// Plaintext length of a stream, from its header and its total length
/// in bytes (header, salt and every chunk). Nothing is decrypted and no
/// key is needed. New in 1.10.0.
///
/// The result is only as trustworthy as `stream_len`. A stream that
/// was cut short or padded reports a different length here, and the
/// difference only shows up as an authentication failure when its
/// final chunk is opened. The length of a stored file proves nothing
/// (anyone who can cut or pad the file sets it), so open the final
/// chunk with [`ChunkDecryptor`] before sending this length or any
/// bytes, as `StreamReader::new` (with `std`) does.
///
/// # Errors
///
/// [`Error::InvalidCiphertext`] if the header is malformed (see
/// [`StreamDecryptor::new`](super::StreamDecryptor::new)) or
/// `stream_len` is not the length of any valid stream with this header.
///
/// # Example
///
/// ```
/// # #[cfg(all(feature = "stream", feature = "aead-chacha20", feature = "std"))] {
/// use crypt_io::Algorithm;
/// use crypt_io::stream::{self, StreamEncryptor};
///
/// let key = [7u8; 32];
/// let (mut enc, header) = StreamEncryptor::new(&key, Algorithm::ChaCha20Poly1305)?;
/// let mut wire = header.to_vec();
/// wire.extend(enc.update(&[0u8; 100_000])?);
/// wire.extend(enc.finalize()?);
///
/// assert_eq!(stream::plaintext_len(&wire, wire.len() as u64)?, 100_000);
/// # }
/// # Ok::<(), crypt_io::Error>(())
/// ```
pub fn plaintext_len(header: &[u8], stream_len: u64) -> Result<u64> {
    Ok(Layout::new(&parse_header(header)?, stream_len)?.plaintext_len())
}

/// Opens the chunks of an encrypted stream one at a time, in any
/// order. New in 1.10.0.
///
/// Built from the key, the start of the stream (the 24-byte header,
/// plus the 32-byte salt for format v2) and the stream's total length.
/// From those it knows how many chunks there are, where each one sits
/// ([`chunk_range`](Self::chunk_range)) and which one is final.
/// [`open_chunk`](Self::open_chunk) then decrypts chunk `i` from its
/// bytes alone.
///
/// Every opened chunk is authentic and belongs at index `i` of this
/// stream: bytes from another position, another stream or another key
/// fail with [`Error::AuthenticationFailed`]. The stream length is not
/// authenticated until the final chunk opens. The length of a stored
/// file counts as untrusted (anyone who can cut or pad the file sets
/// it), so open the final chunk (index `chunk_count() - 1`) before
/// relying on [`plaintext_len`](Self::plaintext_len) or sending any
/// plaintext. `StreamReader` (with `std`) does this for you.
///
/// With the `zeroize` feature (on by default) the key schedule is wiped
/// on drop. `Debug` never shows key material.
///
/// # Example
///
/// ```
/// # #[cfg(all(feature = "stream", feature = "aead-chacha20", feature = "std"))] {
/// use crypt_io::Algorithm;
/// use crypt_io::stream::{ChunkDecryptor, StreamEncryptor};
///
/// let key = [7u8; 32];
/// let plaintext: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
/// let (mut enc, header) = StreamEncryptor::new(&key, Algorithm::ChaCha20Poly1305)?;
/// let mut wire = header.to_vec();
/// wire.extend(enc.update(&plaintext)?);
/// wire.extend(enc.finalize()?);
///
/// let chunks = ChunkDecryptor::new(&key, &wire, wire.len() as u64)?;
/// assert_eq!(chunks.chunk_count(), 4); // 3 full 64 KiB chunks + 1
///
/// // Decrypt only the third chunk.
/// let range = chunks.chunk_range(2).unwrap();
/// let bytes = &wire[range.start as usize..range.end as usize];
/// let third = chunks.open_chunk(2, bytes)?;
/// assert_eq!(third, &plaintext[2 * 65_536..3 * 65_536]);
///
/// // The same bytes under another index do not open.
/// assert!(chunks.open_chunk(1, bytes).is_err());
/// # }
/// # Ok::<(), crypt_io::Error>(())
/// ```
pub struct ChunkDecryptor {
    algorithm: Algorithm,
    format: StreamFormat,
    /// The stream key: the caller's key for v1, the subkey for v2.
    engine: alloc::boxed::Box<Engine>,
    nonce_base: [u8; MAX_NONCE_LEN],
    nonce_len: usize,
    /// `header` (v1) or `header || salt` (v2).
    aad: [u8; MAX_AAD_LEN],
    aad_len: usize,
    layout: Layout,
}

impl ChunkDecryptor {
    /// Build a chunk decryptor.
    ///
    /// `head` is the start of the stream: at least the 24-byte header
    /// and, for format v2, the 32-byte salt after it ([`HEADER_LEN`] +
    /// [`SALT_LEN`] bytes always covers both). Extra bytes are ignored,
    /// so the whole stream can be passed. `stream_len` is the total
    /// length of the stream in bytes, header included.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidKey`] if `key` is not 32 bytes.
    /// - [`Error::InvalidCiphertext`] if the header is malformed, `head`
    ///   stops before the end of the salt, or `stream_len` is not the
    ///   length of any valid stream with this header.
    pub fn new(key: &[u8], head: &[u8], stream_len: u64) -> Result<Self> {
        if key.len() != 32 {
            return Err(Error::InvalidKey {
                expected: 32,
                actual: key.len(),
            });
        }
        let parsed = parse_header(head)?;
        let layout = Layout::new(&parsed, stream_len)?;
        let nonce_len = parsed.algorithm.nonce_len();
        let mut aad = [0u8; MAX_AAD_LEN];
        aad[..HEADER_LEN].copy_from_slice(&parsed.raw);
        let mut nonce_base = [0u8; MAX_NONCE_LEN];
        let (engine, aad_len) = match parsed.format {
            StreamFormat::V1 => {
                nonce_base[..NONCE_PREFIX_LEN].copy_from_slice(&parsed.nonce_prefix);
                (Engine::new(parsed.algorithm, key)?, HEADER_LEN)
            }
            StreamFormat::V2 => {
                let Some(salt) = head.get(HEADER_LEN..HEADER_LEN + SALT_LEN) else {
                    return Err(Error::InvalidCiphertext(alloc::format!(
                        "stream head too short for the v2 salt ({} bytes, need {})",
                        head.len(),
                        HEADER_LEN + SALT_LEN
                    )));
                };
                aad[HEADER_LEN..HEADER_LEN + SALT_LEN].copy_from_slice(salt);
                let mut master = [0u8; 32];
                master.copy_from_slice(key);
                let mut subkey = [0u8; 32];
                derive_v2(
                    &master,
                    &parsed.raw,
                    salt,
                    nonce_len,
                    &mut subkey,
                    &mut nonce_base,
                );
                wipe(&mut master);
                let engine = Engine::new(parsed.algorithm, &subkey);
                wipe(&mut subkey);
                (engine?, HEADER_LEN + SALT_LEN)
            }
        };
        Ok(Self {
            algorithm: parsed.algorithm,
            format: parsed.format,
            engine: alloc::boxed::Box::new(engine),
            nonce_base,
            nonce_len,
            aad,
            aad_len,
            layout,
        })
    }

    /// Number of chunks in the stream, the final one included. Always
    /// at least 1.
    #[must_use]
    pub fn chunk_count(&self) -> u64 {
        self.layout.chunks
    }

    /// Plaintext length of the whole stream. See the type docs for when
    /// it can be trusted.
    #[must_use]
    pub fn plaintext_len(&self) -> u64 {
        self.layout.plaintext_len()
    }

    /// Plaintext bytes per chunk. Every chunk but the last holds exactly
    /// this many, so plaintext offset `n` lives in chunk
    /// `n / chunk_size`.
    #[must_use]
    pub fn chunk_size(&self) -> usize {
        // At most 2^24: it came from a validated `chunk_size_log2`.
        #[allow(clippy::cast_possible_truncation)]
        let size = self.layout.chunk_size as usize;
        size
    }

    /// Algorithm encoded in the header.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Format version of the stream (read from the header).
    #[must_use]
    pub fn format(&self) -> StreamFormat {
        self.format
    }

    /// Byte range of chunk `index` within the stream (counted from the
    /// first header byte), tag included. `None` if `index` is not less
    /// than [`chunk_count`](Self::chunk_count).
    #[must_use]
    pub fn chunk_range(&self, index: u64) -> Option<Range<u64>> {
        self.layout.chunk_range(index)
    }

    /// Decrypt chunk `index` from its bytes (exactly the
    /// [`chunk_range`](Self::chunk_range) of the stream) and return its
    /// plaintext. The returned `Vec` is yours to wipe; to have it wiped
    /// on drop, use [`open_chunk_into`](Self::open_chunk_into) with a
    /// `Zeroizing<Vec<u8>>`.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if `index` is not less than
    ///   [`chunk_count`](Self::chunk_count).
    /// - [`Error::InvalidCiphertext`] if `chunk` is not the length
    ///   chunk `index` has in this stream.
    /// - [`Error::AuthenticationFailed`] if the bytes are not chunk
    ///   `index` of this stream under this key: tampered, taken from
    ///   another position or stream, a non-final chunk where the stream
    ///   length says the final one belongs, or a wrong key.
    pub fn open_chunk(&self, index: u64, chunk: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.open_chunk_into(index, chunk, &mut out)?;
        Ok(out)
    }

    /// [`open_chunk`](Self::open_chunk), appending the plaintext to
    /// `out`. On error `out` is left as it was on entry. If `out` has to
    /// grow, its old allocation is wiped before it is freed.
    ///
    /// # Errors
    ///
    /// As [`open_chunk`](Self::open_chunk).
    pub fn open_chunk_into(&self, index: u64, chunk: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let (range, nonce) = self.locate(index)?;
        if chunk.len() as u64 != range.end - range.start {
            return Err(Error::InvalidCiphertext(alloc::format!(
                "chunk {index} is {} bytes, expected {}",
                chunk.len(),
                range.end - range.start
            )));
        }
        decrypt_chunk_append(
            &self.engine,
            &nonce[..self.nonce_len],
            chunk,
            &self.aad[..self.aad_len],
            out,
        )
    }

    /// Byte range of chunk `index` and the nonce it opens under. The
    /// last-chunk flag comes from the layout, never from the caller.
    fn locate(&self, index: u64) -> Result<(Range<u64>, [u8; MAX_NONCE_LEN])> {
        let Some(range) = self.layout.chunk_range(index) else {
            return Err(Error::InvalidInput("stream: chunk index out of range"));
        };
        let is_final = index + 1 == self.layout.chunks;
        // `index < chunks <= 2^32`, so it fits.
        let counter = u32::try_from(index).map_err(|_| {
            Error::InvalidCiphertext(alloc::string::String::from("stream chunk index too large"))
        })?;
        let nonce = chunk_nonce(&self.nonce_base, self.nonce_len, counter, is_final);
        Ok((range, nonce))
    }

    /// Check chunk `index` and decrypt it in place: `body` holds the
    /// chunk's ciphertext (its range minus the tag) and `tag` its last
    /// 16 bytes. On any error `body` is wiped.
    #[cfg(feature = "std")]
    fn open_chunk_in_place(&self, index: u64, body: &mut [u8], tag: &[u8]) -> Result<()> {
        let checked = self.locate(index).and_then(|(range, nonce)| {
            if (body.len() + tag.len()) as u64 != range.end - range.start || tag.len() != TAG_LEN {
                return Err(Error::InvalidCiphertext(alloc::format!(
                    "chunk {index} is {} bytes, expected {}",
                    body.len() + tag.len(),
                    range.end - range.start
                )));
            }
            self.engine
                .open_in_place(
                    &nonce[..self.nonce_len],
                    &self.aad[..self.aad_len],
                    body,
                    tag,
                )
                .map_err(|()| Error::AuthenticationFailed)
        });
        if checked.is_err() {
            wipe(body);
        }
        checked
    }
}

impl fmt::Debug for ChunkDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkDecryptor")
            .field("algorithm", &self.algorithm)
            .field("format", &self.format)
            .field("chunk_size", &self.layout.chunk_size)
            .field("chunk_count", &self.layout.chunks)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
pub use self::reader::StreamReader;

#[cfg(feature = "std")]
mod reader {
    use alloc::vec::Vec;
    use core::fmt;
    use std::io::{self, Read, Seek, SeekFrom};

    use crate::error::{Error, Result};
    use crate::wipe::wipe_vec_upto;

    use super::super::frame::{HEADER_LEN, SALT_LEN, StreamFormat, TAG_LEN, parse_header};
    use super::ChunkDecryptor;

    /// Reads plaintext from an encrypted stream at any offset. New in
    /// 1.10.0.
    ///
    /// Wraps a `Read + Seek` source holding a stream (a file, or a
    /// cursor over bytes) and implements [`Read`] and [`Seek`] over the
    /// plaintext. Seeking is free; a read decrypts only the chunk it
    /// lands in, and keeps that chunk for the next read. This is how to
    /// answer an HTTP Range request from an encrypted file without
    /// decrypting it from the start.
    ///
    /// [`new`](Self::new) opens the final chunk before returning, so the
    /// stream length, and with it [`plaintext_len`](Self::plaintext_len),
    /// is authenticated from the start: a stream that was cut short or
    /// padded fails there. A chunk that fails to open later (tampered
    /// bytes) fails the read that needed it with
    /// [`io::ErrorKind::InvalidData`]; reads elsewhere in the stream
    /// still work.
    ///
    /// The stream may start anywhere in the source: it is taken to begin
    /// at the source's position when `new` is called. The decrypted
    /// chunk is wiped when it is replaced and on drop; bytes copied out
    /// by `read` are the caller's.
    ///
    /// A reader holds one buffer of at most one chunk (64 KiB by
    /// default). Each chunk is read into it and decrypted in place, and
    /// the buffer grows only as bytes actually arrive from the source, so
    /// a source that claims more bytes than it has cannot make the reader
    /// allocate for them. Reading chunks in order costs no seeks.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(all(feature = "stream", feature = "aead-chacha20"))] {
    /// use std::io::{Cursor, Read, Seek, SeekFrom};
    /// use crypt_io::Algorithm;
    /// use crypt_io::stream::{StreamEncryptor, StreamReader};
    ///
    /// let key = [7u8; 32];
    /// let plaintext: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
    /// let (mut enc, header) = StreamEncryptor::new(&key, Algorithm::ChaCha20Poly1305)?;
    /// let mut wire = header.to_vec();
    /// wire.extend(enc.update(&plaintext)?);
    /// wire.extend(enc.finalize()?);
    ///
    /// let mut reader = StreamReader::new(&key, Cursor::new(wire))?;
    /// assert_eq!(reader.plaintext_len(), 300_000);
    ///
    /// // Bytes 200,000..200,100, as for `Range: bytes=200000-200099`.
    /// reader.seek(SeekFrom::Start(200_000)).unwrap();
    /// let mut part = vec![0u8; 100];
    /// reader.read_exact(&mut part).unwrap();
    /// assert_eq!(part, &plaintext[200_000..200_100]);
    /// # }
    /// # Ok::<(), crypt_io::Error>(())
    /// ```
    pub struct StreamReader<R> {
        inner: R,
        chunks: ChunkDecryptor,
        /// Position of the stream's first byte in `inner`.
        base: u64,
        /// Plaintext position for the next read.
        pos: u64,
        /// Index of the chunk held in `plain`, if any.
        cached: Option<u64>,
        /// The decrypted chunk; while a chunk loads, its ciphertext.
        plain: Vec<u8>,
        /// Largest length `plain` ever reached; bounds what to wipe.
        plain_high_water: usize,
        /// Where `inner` is now, when known, so reading chunks in order
        /// needs no seek.
        source_pos: Option<u64>,
    }

    impl<R: Read + Seek> StreamReader<R> {
        /// Start reading the stream that begins at `inner`'s current
        /// position and runs to its end. Reads the header (and v2 salt),
        /// finds the stream length, and opens the final chunk.
        ///
        /// # Errors
        ///
        /// - [`Error::InvalidKey`] if `key` is not 32 bytes.
        /// - [`Error::InvalidCiphertext`] if the header is malformed or
        ///   the length is not a valid stream length.
        /// - [`Error::AuthenticationFailed`] if the final chunk does not
        ///   open: the stream was cut short, padded or tampered with, or
        ///   the key is wrong.
        /// - [`Error::Io`] if reading or seeking `inner` fails.
        pub fn new(key: &[u8], mut inner: R) -> Result<Self> {
            if key.len() != 32 {
                return Err(Error::InvalidKey {
                    expected: 32,
                    actual: key.len(),
                });
            }
            let base = inner
                .stream_position()
                .map_err(|_| Error::Io("stream: seek input"))?;
            let end = inner
                .seek(io::SeekFrom::End(0))
                .map_err(|_| Error::Io("stream: seek input"))?;
            let stream_len = end.saturating_sub(base);
            let _ = inner
                .seek(SeekFrom::Start(base))
                .map_err(|_| Error::Io("stream: seek input"))?;

            let mut head = [0u8; HEADER_LEN + SALT_LEN];
            read_head(&mut inner, &mut head[..HEADER_LEN])?;
            if parse_header(&head)?.format == StreamFormat::V2 {
                read_head(&mut inner, &mut head[HEADER_LEN..])?;
            }
            let chunks = ChunkDecryptor::new(key, &head, stream_len)?;

            let mut reader = Self {
                inner,
                chunks,
                base,
                pos: 0,
                cached: None,
                plain: Vec::new(),
                plain_high_water: 0,
                source_pos: None,
            };
            let last = reader.chunks.chunk_count() - 1;
            reader.load(last).map_err(|e| match e {
                LoadError::Io(_) => Error::Io("stream: read input"),
                LoadError::Crypto(e) => e,
            })?;
            Ok(reader)
        }

        /// Plaintext length of the stream, authenticated by
        /// [`new`](Self::new).
        #[must_use]
        pub fn plaintext_len(&self) -> u64 {
            self.chunks.plaintext_len()
        }

        /// The chunk decryptor underneath, for its chunk layout and
        /// stream metadata.
        #[must_use]
        pub fn chunks(&self) -> &ChunkDecryptor {
            &self.chunks
        }

        /// Make chunk `index` the one held in `plain`.
        fn load(&mut self, index: u64) -> core::result::Result<(), LoadError> {
            if self.cached == Some(index) {
                return Ok(());
            }
            self.cached = None;
            self.plain_high_water = self.plain_high_water.max(self.plain.len());
            wipe_vec_upto(&mut self.plain, self.plain_high_water);

            let Some(range) = self.chunks.chunk_range(index) else {
                return Err(LoadError::Crypto(Error::InvalidInput(
                    "stream: chunk index out of range",
                )));
            };
            // At most one frame (2^24 + 16 bytes), and at least a tag.
            #[allow(clippy::cast_possible_truncation)]
            let body_len = (range.end - range.start) as usize - TAG_LEN;
            let at = self.base + range.start;
            // Unknown until this read completes.
            if self.source_pos.take() != Some(at) {
                let _ = self
                    .inner
                    .seek(SeekFrom::Start(at))
                    .map_err(LoadError::Io)?;
            }
            // Only ciphertext goes into `plain` here, so a failed read
            // needs no wipe.
            let mut tag = [0u8; TAG_LEN];
            let read = read_growing(&mut self.inner, &mut self.plain, body_len)
                .and_then(|()| self.inner.read_exact(&mut tag));
            if let Err(e) = read {
                self.plain.clear();
                return Err(LoadError::Io(e));
            }
            self.source_pos = Some(at + range.end - range.start);
            self.plain_high_water = self.plain_high_water.max(self.plain.len());
            if let Err(e) = self
                .chunks
                .open_chunk_in_place(index, &mut self.plain, &tag)
            {
                // `open_chunk_in_place` wiped the buffer.
                self.plain.clear();
                return Err(LoadError::Crypto(e));
            }
            self.cached = Some(index);
            Ok(())
        }
    }

    enum LoadError {
        Io(io::Error),
        Crypto(Error),
    }

    impl From<LoadError> for io::Error {
        fn from(e: LoadError) -> Self {
            match e {
                LoadError::Io(e) => e,
                LoadError::Crypto(e) => io::Error::new(io::ErrorKind::InvalidData, e),
            }
        }
    }

    /// Read exactly `len` bytes into the empty `buf`. The allocation
    /// grows only as bytes arrive (from 64 KiB or the capacity `buf`
    /// already has, doubling, never past `len`), so a source that claims
    /// more bytes than it holds cannot make the reader allocate for the
    /// rest.
    fn read_growing<R: Read>(inner: &mut R, buf: &mut Vec<u8>, len: usize) -> io::Result<()> {
        let mut goal = buf.capacity().max(64 * 1024);
        while buf.len() < len {
            let at = buf.len();
            let to = goal.min(len);
            buf.reserve_exact(to - at);
            buf.resize(to, 0);
            inner.read_exact(&mut buf[at..])?;
            goal = to.saturating_mul(2);
        }
        Ok(())
    }

    fn read_head<R: Read>(inner: &mut R, buf: &mut [u8]) -> Result<()> {
        inner.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                Error::InvalidCiphertext(alloc::string::String::from(
                    "stream too short for its header",
                ))
            } else {
                Error::Io("stream: read input")
            }
        })
    }

    impl<R: Read + Seek> Read for StreamReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.pos >= self.plaintext_len() {
                return Ok(0);
            }
            let chunk_size = self.chunks.chunk_size() as u64;
            let index = self.pos / chunk_size;
            self.load(index)?;
            // Below `chunk_size`, so it fits.
            #[allow(clippy::cast_possible_truncation)]
            let offset = (self.pos - index * chunk_size) as usize;
            let available = &self.plain[offset..];
            let n = available.len().min(buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl<R: Read + Seek> Seek for StreamReader<R> {
        /// Positions are plaintext offsets. Seeking past the end is
        /// allowed (reads there return 0 bytes); seeking before 0 is an
        /// [`io::ErrorKind::InvalidInput`] error. Nothing is read or
        /// decrypted until the next read.
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let (from, delta) = match to {
                SeekFrom::Start(n) => {
                    self.pos = n;
                    return Ok(n);
                }
                SeekFrom::End(d) => (self.plaintext_len(), d),
                SeekFrom::Current(d) => (self.pos, d),
            };
            match from.checked_add_signed(delta) {
                Some(n) => {
                    self.pos = n;
                    Ok(n)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "seek to a negative or overflowing position",
                )),
            }
        }
    }

    impl<R> fmt::Debug for StreamReader<R> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("StreamReader")
                .field("chunks", &self.chunks)
                .field("position", &self.pos)
                .finish_non_exhaustive()
        }
    }

    impl<R> Drop for StreamReader<R> {
        fn drop(&mut self) {
            self.plain_high_water = self.plain_high_water.max(self.plain.len());
            wipe_vec_upto(&mut self.plain, self.plain_high_water);
        }
    }
}

#[cfg(all(test, any(feature = "std", feature = "getrandom")))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The salt arrives after the header, so the layout of a v2 stream
    /// starts 32 bytes later than v1.
    #[test]
    fn layout_matches_both_formats() {
        let key = [3u8; 32];
        for format in [StreamFormat::V1, StreamFormat::V2] {
            let (mut enc, header) = super::super::StreamEncryptor::new_with_format(
                &key,
                Algorithm::ChaCha20Poly1305,
                10,
                format,
            )
            .unwrap();
            let mut wire = header.to_vec();
            wire.extend(enc.update(&[1u8; 2500]).unwrap());
            wire.extend(enc.finalize().unwrap());
            let p = parse_header(&wire).unwrap();
            let l = Layout::new(&p, wire.len() as u64).unwrap();
            assert_eq!(l.chunks, 3);
            assert_eq!(l.plaintext_len(), 2500);
            assert_eq!(l.chunk_range(2).unwrap().end, wire.len() as u64);
            assert!(l.chunk_range(3).is_none());
        }
    }

    /// A final chunk that fills a whole frame is not allowed by the
    /// format (crypt-io's encoder adds an empty final chunk instead).
    /// Both readers reject it the same way, even with valid tags.
    #[test]
    fn full_frame_final_chunk_is_rejected_by_both_readers() {
        let key = [9u8; 32];
        let header = super::super::frame::build_header_v1(Algorithm::ChaCha20Poly1305, 10, &[1; 7]);
        let parsed = parse_header(&header).unwrap();
        let engine = Engine::new(Algorithm::ChaCha20Poly1305, &key).unwrap();
        let mut base = [0u8; MAX_NONCE_LEN];
        base[..NONCE_PREFIX_LEN].copy_from_slice(&parsed.nonce_prefix);
        let mut wire = header.to_vec();
        // Chunk 0 full and non-final, chunk 1 full and final.
        for (counter, last) in [(0u32, false), (1u32, true)] {
            let nonce = chunk_nonce(&base, 12, counter, last);
            super::super::aead::encrypt_chunk_append(
                &engine,
                &nonce[..12],
                &[0x33; 1024],
                &header,
                &mut wire,
            )
            .unwrap();
        }
        assert_eq!(wire.len(), HEADER_LEN + 2 * (1024 + TAG_LEN));

        let mut seq = super::super::StreamDecryptor::new(&key, &wire).unwrap();
        let mut out = seq.update(&wire[HEADER_LEN..]).unwrap();
        assert!(matches!(seq.finalize(), Err(Error::AuthenticationFailed)));
        crate::wipe::wipe_vec(&mut out);
        assert!(matches!(
            ChunkDecryptor::new(&key, &wire, wire.len() as u64),
            Err(Error::InvalidCiphertext(_))
        ));
        #[cfg(feature = "std")]
        assert!(matches!(
            StreamReader::new(&key, std::io::Cursor::new(&wire)),
            Err(Error::InvalidCiphertext(_))
        ));
    }

    #[test]
    fn layout_rejects_more_chunks_than_the_counter() {
        let h = super::super::frame::build_header_v1(Algorithm::ChaCha20Poly1305, 10, &[0; 7]);
        let p = parse_header(&h).unwrap();
        let frame = 1024 + TAG_LEN as u64;
        let max = HEADER_LEN as u64 + (MAX_CHUNKS - 1) * frame + TAG_LEN as u64;
        assert_eq!(Layout::new(&p, max).unwrap().chunks, MAX_CHUNKS);
        assert!(matches!(
            Layout::new(&p, max + frame),
            Err(Error::InvalidCiphertext(_))
        ));
    }
}
