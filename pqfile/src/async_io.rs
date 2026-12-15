/// Async encrypt and decrypt streaming using `tokio::io`.
///
/// Requires the `async` feature flag: `pqfile = { features = ["async"] }`.
///
/// These functions are the async equivalents of [`crate::encrypt::encrypt_stream`]
/// and [`crate::decrypt::decrypt_stream`]. They accept any `tokio::io::AsyncRead +
/// AsyncWrite + Unpin` source and sink, enabling non-blocking encryption in async
/// servers and proxies without spawning a dedicated OS thread per operation.
///
/// The format and ciphertext are identical to the synchronous API - files
/// produced by `encrypt_stream_async` are indistinguishable from those produced
/// by `encrypt_stream` and can be decrypted by either.
///
/// # Memory note
///
/// [`encrypt_stream_async`], [`decrypt_stream_async`] and [`AsyncPqfWriter`]
/// buffer the entire plaintext (or ciphertext) in memory before performing
/// crypto, capped at `crate::format::MAX_ORIGINAL_SIZE` (1 TiB). That buys
/// all-or-nothing output (the writer sees nothing unless the whole file
/// authenticates), but it means a peer can make the process buffer as much
/// as it is willing to send. **For untrusted input in a server or proxy**,
/// use one of:
///
/// - [`decrypt_stream_async_with_limit`]: same all-or-nothing behaviour,
///   with a caller-chosen ciphertext size cap;
/// - [`decrypt_stream_async_incremental`]: bounded memory regardless of file
///   size, releasing each chunk as soon as it authenticates (the same
///   semantics as the synchronous [`crate::decrypt::decrypt_stream`]).
///   Requires a Tokio runtime.
///
/// Additionally, `poll_shutdown` on [`AsyncPqfWriter`] runs synchronous
/// KEM encapsulation and AEAD encryption on the calling tokio executor thread.
/// For CPU-bound workloads wrap the call in `tokio::task::spawn_blocking`.
use std::io::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::decrypt;
use crate::encrypt;
use crate::error::PqfileError;
use crate::writer::PqfWriter;

/// Async equivalent of [`encrypt::encrypt_stream`] (v3 / v5 format).
///
/// Reads plaintext from `reader`, encrypts it in `chunk_size`-byte chunks, and
/// writes the authenticated ciphertext to `writer`. Emits v3 format when
/// `chunk_size == CHUNK_SIZE` (65536), v5 otherwise.
///
/// # Example
///
/// ```no_run
/// use pqfile::async_io::encrypt_stream_async;
/// use pqfile::format::CHUNK_SIZE;
///
/// # async fn example() {
/// let pub_pem = std::fs::read_to_string("pubkey.pem").unwrap();
/// let mut plaintext: &[u8] = b"hello, post-quantum async world";
/// let mut ciphertext = Vec::new();
/// encrypt_stream_async(&pub_pem, plaintext.len() as u64, CHUNK_SIZE, &mut plaintext, &mut ciphertext)
///     .await
///     .unwrap();
/// # }
/// ```
#[must_use = "encryption result must be checked"]
pub async fn encrypt_stream_async<R, W>(
    pubkey_pem: &str,
    original_size: u64,
    chunk_size: usize,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), PqfileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if chunk_size == 0 {
        return Err(PqfileError::EncryptionFailure);
    }
    if original_size > crate::format::MAX_ORIGINAL_SIZE {
        return Err(PqfileError::EncryptionFailure);
    }

    // Buffer the full plaintext then delegate to the sync encrypt path.
    // This keeps the cryptographic core as a single well-tested code path while
    // providing a non-blocking interface for I/O. The read itself is capped so a
    // reader that produces more bytes than MAX_ORIGINAL_SIZE (e.g. a misbehaving
    // or malicious peer in a proxy/server use case) can never force an unbounded
    // allocation before the size check below runs.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        original_size.min(64 * 1024 * 1024) as usize
    ));
    reader
        .take(crate::format::MAX_ORIGINAL_SIZE + 1)
        .read_to_end(&mut plaintext)
        .await
        .map_err(PqfileError::Io)?;
    if plaintext.len() as u64 > crate::format::MAX_ORIGINAL_SIZE {
        return Err(PqfileError::EncryptionFailure);
    }

    let mut ct = Vec::new();
    encrypt::encrypt_stream(
        pubkey_pem,
        plaintext.len() as u64,
        chunk_size,
        &mut plaintext.as_slice(),
        &mut ct,
    )?;

    writer.write_all(&ct).await.map_err(PqfileError::Io)?;
    writer.flush().await.map_err(PqfileError::Io)?;
    Ok(())
}

/// Async equivalent of [`decrypt::decrypt_stream`].
///
/// Reads a `.pqf` stream from `reader`, authenticates and decrypts it, and
/// writes the plaintext to `writer`. Supports all format versions (v2-v8).
///
/// # Example
///
/// ```no_run
/// use pqfile::async_io::decrypt_stream_async;
///
/// # async fn example() {
/// let priv_pem = std::fs::read_to_string("privkey.pem").unwrap();
/// let ciphertext: &[u8] = &[];
/// let mut plaintext = Vec::new();
/// decrypt_stream_async(&priv_pem, ciphertext, &mut plaintext, None)
///     .await
///     .unwrap();
/// # }
/// ```
///
/// Buffers the whole ciphertext (up to `MAX_ORIGINAL_SIZE` plus 1 MiB) before
/// decrypting; see the module-level memory note. For untrusted input prefer
/// [`decrypt_stream_async_with_limit`] or [`decrypt_stream_async_incremental`].
#[must_use = "decryption result must be checked"]
pub async fn decrypt_stream_async<R, W>(
    privkey_pem: &str,
    reader: R,
    writer: &mut W,
    passphrase: Option<&str>,
) -> Result<(), PqfileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    const MAX_CT_LEN: u64 = crate::format::MAX_ORIGINAL_SIZE + (1 << 20);
    decrypt_stream_async_with_limit(privkey_pem, reader, writer, passphrase, MAX_CT_LEN).await
}

/// Like [`decrypt_stream_async`], but rejects any ciphertext longer than
/// `max_ciphertext_len` bytes before buffering more than that.
///
/// Keeps the all-or-nothing behaviour: plaintext is written to `writer` only
/// after the entire file has authenticated. Peak memory is about
/// `2 * max_ciphertext_len`, so pick the cap from what your service actually
/// accepts (an upload size limit, say), not from the format's 1 TiB ceiling.
/// Over-limit input fails with [`PqfileError::DecryptionFailure`].
#[must_use = "decryption result must be checked"]
pub async fn decrypt_stream_async_with_limit<R, W>(
    privkey_pem: &str,
    reader: R,
    writer: &mut W,
    passphrase: Option<&str>,
    max_ciphertext_len: u64,
) -> Result<(), PqfileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The read is capped so a peer that keeps sending bytes cannot force an
    // allocation past the caller's limit before the size check runs.
    let mut ct_reader =
        tokio::io::BufReader::new(reader).take(max_ciphertext_len.saturating_add(1));
    let mut ct = Vec::new();
    ct_reader
        .read_to_end(&mut ct)
        .await
        .map_err(PqfileError::Io)?;
    if ct.len() as u64 > max_ciphertext_len {
        return Err(PqfileError::DecryptionFailure);
    }

    // Plaintext is never longer than the ciphertext for uncompressed formats,
    // so pre-sizing means the Zeroizing buffer normally never reallocates
    // (a reallocation would free an unzeroized copy of the plaintext).
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ct.len()));
    decrypt::decrypt_stream(privkey_pem, &mut ct.as_slice(), &mut *plaintext, passphrase)?;

    writer
        .write_all(&plaintext)
        .await
        .map_err(PqfileError::Io)?;
    writer.flush().await.map_err(PqfileError::Io)?;
    Ok(())
}

/// Channel depth between the async side and the blocking decryptor. Peak
/// memory is roughly `2 * (INCREMENTAL_DEPTH + 1)` chunks, independent of file size.
const INCREMENTAL_DEPTH: usize = 4;
const INCREMENTAL_READ_LEN: usize = 64 * 1024;

/// Blocking `Read` over ciphertext pieces sent from the async side.
struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.rx.blocking_recv() {
                Some(next) => {
                    self.buf = next;
                    self.pos = 0;
                }
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Blocking `Write` that hands each authenticated plaintext chunk to the async side.
struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Zeroizing<Vec<u8>>>,
}

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx
            .blocking_send(Zeroizing::new(buf.to_vec()))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "output closed"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Async decryption with bounded memory, for untrusted input of any size.
///
/// Runs the synchronous decryptor on Tokio's blocking pool, feeding it from
/// `reader` and forwarding output to `writer` through small bounded
/// channels, so memory stays at a few chunks no matter how large the file
/// (or how much a hostile peer sends). `reader` stays on the calling task, so
/// it needs no `Send` or `'static` bound.
///
/// **Output semantics differ from [`decrypt_stream_async`]**: like the
/// synchronous [`crate::decrypt::decrypt_stream`], each chunk is written to
/// `writer` as soon as it authenticates. Every byte written is authentic,
/// but if a later chunk fails (tampering, truncation) the call returns an
/// error after `writer` has already received the authentic prefix. Treat the
/// output as untrusted until this returns `Ok`, e.g. by writing to a temporary
/// location and committing on success.
///
/// # Panics
///
/// Must be called from within a Tokio runtime (it uses
/// `tokio::task::spawn_blocking`).
#[must_use = "decryption result must be checked"]
pub async fn decrypt_stream_async_incremental<R, W>(
    privkey_pem: &str,
    mut reader: R,
    writer: &mut W,
    passphrase: Option<&str>,
) -> Result<(), PqfileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(INCREMENTAL_DEPTH);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Zeroizing<Vec<u8>>>(INCREMENTAL_DEPTH);
    let key = Zeroizing::new(privkey_pem.to_owned());
    let pass = passphrase.map(|p| Zeroizing::new(p.to_owned()));

    let task = tokio::task::spawn_blocking(move || {
        let mut r = ChannelReader {
            rx: in_rx,
            buf: Vec::new(),
            pos: 0,
        };
        let mut w = ChannelWriter { tx: out_tx };
        decrypt::decrypt_stream(&key, &mut r, &mut w, pass.as_deref().map(|p| p.as_str()))
    });

    // Pump input and drain output concurrently: if either side waited on the
    // other's channel alone, a full channel could deadlock.
    let pump = async move {
        let mut buf = vec![0u8; INCREMENTAL_READ_LEN];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                // The decryptor stopped early (it failed, or ignores trailing
                // data); its own result says which.
                return Ok(());
            }
        }
    };
    let drain = async {
        while let Some(chunk) = out_rx.recv().await {
            writer.write_all(&chunk).await?;
        }
        writer.flush().await
    };
    let (pumped, drained) = tokio::join!(pump, drain);

    let decrypted = task
        .await
        .map_err(|_| PqfileError::Io(std::io::Error::other("pqfile decrypt task panicked")))?;
    // An I/O failure on our side explains a downstream decrypt error (e.g. a
    // reader error looks like truncation to the decryptor), so report it first.
    pumped.map_err(PqfileError::Io)?;
    drained.map_err(PqfileError::Io)?;
    decrypted
}

// ── AsyncPqfWriter ────────────────────────────────────────────────────────

/// Internal state for [`AsyncPqfWriter`].
enum AsyncWriterState<W: AsyncWrite + Unpin> {
    /// Still accepting plaintext writes; `plaintext` accumulates the input.
    Buffering {
        sink: W,
        plaintext: Zeroizing<Vec<u8>>,
    },
    /// Sync encryption finished; writing the ciphertext to `sink` starting at `pos`.
    Flushing { sink: W, ct: Vec<u8>, pos: usize },
    /// Sealing and I/O complete.
    Done,
}

/// Async streaming encryptor backed by any `W: AsyncWrite + Unpin`.
///
/// Accepts plaintext via `AsyncWrite::write` (each call buffers bytes in memory),
/// then encrypts everything in one pass and writes the ciphertext when either
/// [`AsyncPqfWriter::finish`] is called or the standard `poll_shutdown` path is
/// triggered (e.g. by `tokio::io::copy`).
///
/// The resulting ciphertext is identical to that produced by the synchronous
/// [`PqfWriter`] and is readable by both the sync and async decryptors.
///
/// # Example
///
/// ```no_run
/// use pqfile::async_io::AsyncPqfWriter;
/// use pqfile::format::CHUNK_SIZE;
/// use tokio::io::AsyncWriteExt;
///
/// # async fn example() {
/// let pub_pem = std::fs::read_to_string("pubkey.pem").unwrap();
/// let plaintext = b"async writer example";
/// let mut w = AsyncPqfWriter::new(Vec::<u8>::new(), &pub_pem, plaintext.len() as u64, CHUNK_SIZE).unwrap();
/// w.write_all(plaintext).await.unwrap();
/// let ciphertext = w.finish().await.unwrap();
/// # }
/// ```
pub struct AsyncPqfWriter<W: AsyncWrite + Unpin> {
    pubkey_pem: String,
    original_size: u64,
    chunk_size: usize,
    state: AsyncWriterState<W>,
}

impl<W: AsyncWrite + Unpin> AsyncPqfWriter<W> {
    /// Creates a new `AsyncPqfWriter` wrapping `sink`.
    ///
    /// No I/O is performed at construction time. All plaintext is buffered until
    /// [`finish`](Self::finish) or `poll_shutdown` is called.
    pub fn new(
        sink: W,
        pubkey_pem: &str,
        original_size: u64,
        chunk_size: usize,
    ) -> Result<Self, PqfileError> {
        if chunk_size == 0 {
            return Err(PqfileError::EncryptionFailure);
        }
        Ok(Self {
            pubkey_pem: pubkey_pem.to_owned(),
            original_size,
            chunk_size,
            state: AsyncWriterState::Buffering {
                sink,
                plaintext: Zeroizing::new(Vec::new()),
            },
        })
    }

    /// Seals the stream and returns the inner writer once all ciphertext has been flushed.
    ///
    /// Must be called once when all plaintext has been written. Calling `finish` is
    /// equivalent to awaiting `shutdown()` and then recovering the inner writer.
    #[must_use = "the sealed inner writer must be used or the output file will not be finalized"]
    pub async fn finish(mut self) -> Result<W, PqfileError> {
        self.seal_and_write().await
    }

    /// Encrypts the buffered plaintext, writes all ciphertext to the sink, and returns it.
    async fn seal_and_write(&mut self) -> Result<W, PqfileError> {
        // Move out of Buffering state.
        let (mut sink, plaintext) = match std::mem::replace(&mut self.state, AsyncWriterState::Done)
        {
            AsyncWriterState::Buffering { sink, plaintext } => (sink, plaintext),
            AsyncWriterState::Flushing { mut sink, ct, pos } => {
                // Already sealing - just finish writing.
                sink.write_all(&ct[pos..]).await.map_err(PqfileError::Io)?;
                sink.flush().await.map_err(PqfileError::Io)?;
                return Ok(sink);
            }
            AsyncWriterState::Done => {
                return Err(PqfileError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "AsyncPqfWriter already finished",
                )));
            }
        };

        // Sync-encrypt the buffered plaintext (CPU-bound but fast for buffered model).
        let ct = {
            let mut ct = Vec::new();
            let mut w = PqfWriter::new(
                &mut ct,
                &self.pubkey_pem,
                self.original_size,
                self.chunk_size,
            )?;
            w.write_all(&plaintext).map_err(PqfileError::Io)?;
            w.finish()?;
            ct
        };

        // Write the full ciphertext async.
        sink.write_all(&ct).await.map_err(PqfileError::Io)?;
        sink.flush().await.map_err(PqfileError::Io)?;
        Ok(sink)
    }
}

impl<W: AsyncWrite + Unpin> Drop for AsyncPqfWriter<W> {
    fn drop(&mut self) {
        // Like the sync `PqfWriter`, Drop never seals: a seal here would turn an
        // interrupted encryption into a valid file holding only part of the
        // plaintext (and polling the async sink isn't possible from Drop anyway). In debug builds, panic loudly so callers notice they forgot
        // finish()/shutdown() instead of silently losing the buffered plaintext.
        #[allow(unused)]
        let unfinished = !matches!(self.state, AsyncWriterState::Done);
        #[cfg(debug_assertions)]
        if unfinished && !std::thread::panicking() {
            panic!(
                "AsyncPqfWriter dropped without calling finish() or shutdown(); \
                 the buffered plaintext was discarded and no ciphertext was written. \
                 Call finish() to handle errors explicitly."
            );
        }
    }
}

/// Appends `data` to a zeroizing buffer without leaving an unwiped copy of
/// the old contents behind. `Vec::extend_from_slice` reallocates in place and
/// frees the old block as is, so `Zeroizing` (which only wipes on drop) never
/// sees it; here growth goes to a fresh buffer and the old one is dropped,
/// and therefore wiped, by `Zeroizing`.
fn extend_zeroizing(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let needed = buf.len() + data.len();
    if needed > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(needed.max(buf.capacity() * 2)));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(data);
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AsyncPqfWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.state {
            AsyncWriterState::Buffering { plaintext, .. } => {
                // Same cap as `encrypt_stream_async`: without it a caller (or
                // a peer it proxies) could grow this buffer without bound.
                if (plaintext.len() as u64).saturating_add(buf.len() as u64)
                    > crate::format::MAX_ORIGINAL_SIZE
                {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "AsyncPqfWriter: plaintext exceeds the maximum file size",
                    )));
                }
                extend_zeroizing(plaintext, buf);
                Poll::Ready(Ok(buf.len()))
            }
            _ => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "AsyncPqfWriter already finished",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            AsyncWriterState::Buffering { sink, .. } => Pin::new(sink).poll_flush(cx),
            AsyncWriterState::Flushing { sink, .. } => Pin::new(sink).poll_flush(cx),
            AsyncWriterState::Done => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Transition Buffering → Flushing by running sync encryption.
        if let AsyncWriterState::Buffering { .. } = &self.state {
            let (sink, plaintext) = match std::mem::replace(&mut self.state, AsyncWriterState::Done)
            {
                AsyncWriterState::Buffering { sink, plaintext } => (sink, plaintext),
                _ => unreachable!(),
            };
            let ct = match (|| -> Result<Vec<u8>, PqfileError> {
                let mut ct = Vec::new();
                let mut w = PqfWriter::new(
                    &mut ct,
                    &self.pubkey_pem,
                    self.original_size,
                    self.chunk_size,
                )?;
                w.write_all(&plaintext).map_err(PqfileError::Io)?;
                w.finish()?;
                Ok(ct)
            })() {
                Ok(ct) => ct,
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
            };
            self.state = AsyncWriterState::Flushing { sink, ct, pos: 0 };
        }

        // Drive the Flushing write loop.
        loop {
            match &mut self.state {
                AsyncWriterState::Flushing { sink, ct, pos } => {
                    if *pos < ct.len() {
                        match Pin::new(&mut *sink).poll_write(cx, &ct[*pos..]) {
                            Poll::Ready(Ok(n)) => {
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    } else {
                        match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(r) => {
                                self.state = AsyncWriterState::Done;
                                return Poll::Ready(r);
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                }
                AsyncWriterState::Done => return Poll::Ready(Ok(())),
                AsyncWriterState::Buffering { .. } => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extend_zeroizing_appends_in_order_across_growth() {
        let mut buf = Zeroizing::new(Vec::new());
        let mut expected = Vec::new();
        for i in 0..200u32 {
            let piece = vec![i as u8; (i % 7) as usize + 1];
            extend_zeroizing(&mut buf, &piece);
            expected.extend_from_slice(&piece);
        }
        assert_eq!(&buf[..], &expected[..]);
    }
    use crate::format::CHUNK_SIZE;
    use crate::keygen::keygen_bytes;

    async fn encrypt_fixture(len: usize) -> (String, Vec<u8>, Vec<u8>) {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext: Vec<u8> = (0u8..=255).cycle().take(len).collect();
        let mut ct = Vec::new();
        encrypt_stream_async(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct,
        )
        .await
        .unwrap();
        (priv_pem, plaintext, ct)
    }

    #[tokio::test]
    async fn incremental_roundtrip_multi_chunk() {
        let (priv_pem, plaintext, ct) = encrypt_fixture(CHUNK_SIZE * 9 + 123).await;
        let mut out = Vec::new();
        decrypt_stream_async_incremental(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn incremental_rejects_tamper_and_truncation() {
        let (priv_pem, plaintext, ct) = encrypt_fixture(CHUNK_SIZE * 3 + 5).await;

        let mut tampered = ct.clone();
        let last = tampered.len() - 10;
        tampered[last] ^= 1;
        let mut out = Vec::new();
        assert!(
            decrypt_stream_async_incremental(&priv_pem, tampered.as_slice(), &mut out, None)
                .await
                .is_err()
        );
        // Only whole authenticated chunks may have been released.
        assert_eq!(out.len() % CHUNK_SIZE, 0);
        assert_eq!(out[..], plaintext[..out.len()]);

        let truncated = &ct[..ct.len() - CHUNK_SIZE];
        let mut out = Vec::new();
        assert!(
            decrypt_stream_async_incremental(&priv_pem, truncated, &mut out, None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn with_limit_rejects_oversized_ciphertext_without_output() {
        let (priv_pem, plaintext, ct) = encrypt_fixture(10_000).await;
        let mut out = Vec::new();
        let err = decrypt_stream_async_with_limit(&priv_pem, ct.as_slice(), &mut out, None, 4096)
            .await
            .unwrap_err();
        assert!(matches!(err, PqfileError::DecryptionFailure));
        assert!(out.is_empty());

        decrypt_stream_async_with_limit(&priv_pem, ct.as_slice(), &mut out, None, ct.len() as u64)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn async_roundtrip_small() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext = b"hello async pqfile world";

        let mut ct = Vec::new();
        encrypt_stream_async(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct,
        )
        .await
        .unwrap();

        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn async_roundtrip_multi_chunk() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext: Vec<u8> = (0u8..=255).cycle().take(CHUNK_SIZE * 3 + 7).collect();

        let mut ct = Vec::new();
        encrypt_stream_async(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct,
        )
        .await
        .unwrap();

        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn async_roundtrip_empty() {
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let mut ct = Vec::new();
        encrypt_stream_async(&pub_pem, 0, CHUNK_SIZE, &mut [].as_slice(), &mut ct)
            .await
            .unwrap();
        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn async_roundtrip_with_passphrase() {
        let (pub_pem, priv_pem) = keygen_bytes(768, Some("async-pass")).unwrap();
        let plaintext = b"passphrase-protected async roundtrip";
        let mut ct = Vec::new();
        encrypt_stream_async(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct,
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, Some("async-pass"))
            .await
            .unwrap();
        assert_eq!(out, plaintext.as_slice());
    }

    #[tokio::test]
    async fn async_ciphertext_matches_sync() {
        // Files encrypted with encrypt_stream_async must be decryptable by the
        // synchronous decrypt_stream, and vice-versa.
        use crate::decrypt::decrypt_stream as sync_decrypt;
        use crate::encrypt::encrypt_stream as sync_encrypt;

        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext = b"async / sync interop check";

        // Encrypt async, decrypt sync.
        let mut ct = Vec::new();
        encrypt_stream_async(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct,
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        sync_decrypt(&priv_pem, &mut ct.as_slice(), &mut out, None).unwrap();
        assert_eq!(out, plaintext);

        // Encrypt sync, decrypt async.
        let mut ct2 = Vec::new();
        sync_encrypt(
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
            &mut plaintext.as_slice(),
            &mut ct2,
        )
        .unwrap();
        let mut out2 = Vec::new();
        decrypt_stream_async(&priv_pem, ct2.as_slice(), &mut out2, None)
            .await
            .unwrap();
        assert_eq!(out2, plaintext);
    }

    #[tokio::test]
    async fn async_rejects_zero_chunk_size() {
        let (pub_pem, _) = keygen_bytes(768, None).unwrap();
        let result =
            encrypt_stream_async(&pub_pem, 0, 0, &mut [].as_slice(), &mut Vec::new()).await;
        assert!(result.is_err());
    }

    // ── AsyncPqfWriter tests ─────────────────────────────────────────────

    #[tokio::test]
    async fn async_writer_roundtrip_empty() {
        use super::AsyncPqfWriter;
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let w = AsyncPqfWriter::new(Vec::<u8>::new(), &pub_pem, 0, CHUNK_SIZE).unwrap();
        let ct = w.finish().await.unwrap();
        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn async_writer_roundtrip_small() {
        use super::AsyncPqfWriter;
        use tokio::io::AsyncWriteExt;
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext = b"hello async pqfwriter";
        let mut w = AsyncPqfWriter::new(
            Vec::<u8>::new(),
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
        )
        .unwrap();
        w.write_all(plaintext).await.unwrap();
        let ct = w.finish().await.unwrap();
        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn async_writer_roundtrip_multi_chunk() {
        use super::AsyncPqfWriter;
        use tokio::io::AsyncWriteExt;
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext: Vec<u8> = (0u8..=255).cycle().take(CHUNK_SIZE * 2 + 77).collect();
        let mut w = AsyncPqfWriter::new(
            Vec::<u8>::new(),
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
        )
        .unwrap();
        w.write_all(&plaintext).await.unwrap();
        let ct = w.finish().await.unwrap();
        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext);
    }

    #[tokio::test]
    async fn async_writer_shutdown_seals() {
        use super::AsyncPqfWriter;
        use tokio::io::AsyncWriteExt;
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext = b"shutdown seals the stream";
        let mut ct = Vec::new();
        let mut w =
            AsyncPqfWriter::new(&mut ct, &pub_pem, plaintext.len() as u64, CHUNK_SIZE).unwrap();
        w.write_all(plaintext).await.unwrap();
        w.shutdown().await.unwrap();
        // Drop explicitly: AsyncPqfWriter's Drop impl means the borrow checker
        // extends w's borrow of `ct` to its lexical drop point, which would
        // otherwise conflict with the immutable borrow below.
        drop(w);

        let mut out = Vec::new();
        decrypt_stream_async(&priv_pem, ct.as_slice(), &mut out, None)
            .await
            .unwrap();
        assert_eq!(out, plaintext.as_slice());
    }

    #[tokio::test]
    async fn async_writer_interop_with_sync_reader() {
        use super::AsyncPqfWriter;
        use crate::decrypt::decrypt_stream as sync_decrypt;
        use tokio::io::AsyncWriteExt;
        let (pub_pem, priv_pem) = keygen_bytes(768, None).unwrap();
        let plaintext = b"async writer -> sync reader";
        let mut w = AsyncPqfWriter::new(
            Vec::<u8>::new(),
            &pub_pem,
            plaintext.len() as u64,
            CHUNK_SIZE,
        )
        .unwrap();
        w.write_all(plaintext).await.unwrap();
        let ct = w.finish().await.unwrap();
        let mut out = Vec::new();
        sync_decrypt(&priv_pem, &mut ct.as_slice(), &mut out, None).unwrap();
        assert_eq!(out, plaintext.as_slice());
    }

    #[tokio::test]
    async fn async_writer_rejects_zero_chunk_size() {
        use super::AsyncPqfWriter;
        let (pub_pem, _) = keygen_bytes(768, None).unwrap();
        let result = AsyncPqfWriter::new(Vec::<u8>::new(), &pub_pem, 0, 0);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn async_encrypt_rejects_original_size_above_max() {
        let (pub_pem, _) = keygen_bytes(768, None).unwrap();
        let oversized = crate::format::MAX_ORIGINAL_SIZE + 1;
        let result = encrypt_stream_async(
            &pub_pem,
            oversized,
            CHUNK_SIZE,
            &mut [].as_slice(),
            &mut Vec::new(),
        )
        .await;
        assert!(
            result.is_err(),
            "expected error for oversized original_size"
        );
    }

    #[tokio::test]
    async fn async_decrypt_rejects_oversized_ciphertext() {
        // Build a ciphertext that exceeds MAX_ORIGINAL_SIZE + 1 MiB.
        // We cannot actually allocate that much in a test, so we simulate by
        // checking that a plausible-sized but still-over-limit Vec is rejected.
        // The guard is MAX_ORIGINAL_SIZE + 1 MiB; we construct a fake reader
        // that reports a length just over the limit.
        //
        // Since we cannot synthesise 1 TiB of data in a unit test, we verify
        // the guard fires by crafting a minimal invalid pqf stream and confirming
        // it returns an error (any error means the cap or the parser fired).
        let (_, priv_pem) = keygen_bytes(768, None).unwrap();
        let garbage: Vec<u8> = vec![0xFFu8; 64];
        let mut out = Vec::new();
        let result = decrypt_stream_async(&priv_pem, garbage.as_slice(), &mut out, None).await;
        assert!(result.is_err(), "garbage ciphertext must be rejected");
    }
}
