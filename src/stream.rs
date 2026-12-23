//! [`stream_secret`]: move secret bytes from a reader to a writer through a wiped chunk.

use std::io::{self, ErrorKind, Read, Write};

use zeroize::Zeroize;

use crate::{Fixed, RevealSecret, RevealSecretMut};

/// Bytes read at a time. Internal: not part of the API, and free to change.
const CHUNK_LEN: usize = 8192;

/// Copies everything from `reader` to `writer` through a chunk that is zeroized: a
/// replacement for [`std::io::copy`] when the bytes are secret.
///
/// `io::copy` can stage the bytes in a buffer of its own, which nothing wipes. This reads
/// into an 8 KiB [`Fixed`] chunk on the stack instead, and zeroizes the whole chunk after
/// each write. The chunk is also wiped when the call ends, whether it returns `Ok`, returns
/// an error or unwinds from a panic.
///
/// **Only that chunk is wiped.** The source and the output are not, nor is any buffer inside
/// `reader` or `writer` (a [`BufReader`](std::io::BufReader), a
/// [`BufWriter`](std::io::BufWriter), [`Stdin`](std::io::Stdin)), nor the operating system's
/// file cache. Nothing is encrypted. As with every wrapper, no wipe runs under
/// `panic = "abort"` or after `process::exit`.
///
/// Like `io::copy`'s read and write loop, it reads until end of file, returns the number of
/// bytes copied, retries [`ErrorKind::Interrupted`] and does not flush `writer`. It sets no
/// size limit, so bound untrusted input with [`Read::take`].
///
/// # Performance
///
/// Zeroizing the whole chunk costs about a microsecond per read, however few bytes the read
/// returned. That is small beside full reads and large for a reader that returns a few bytes
/// at a time. It also never uses the operating system's in-kernel copy, which `io::copy` can
/// use between files and sockets on Linux; if the bytes need no protection in this process,
/// use `io::copy` there.
///
/// # Errors
///
/// Returns the first error from `reader` or `writer`, other than `Interrupted`. Bytes
/// already written stay written, and the byte count is lost. After a writer error, the bytes
/// of the last read are gone from `reader` and may be only partly written.
///
/// # Examples
///
/// A file too big to hold in memory, into an encryptor:
///
/// ```rust
/// use secure_gate::stream_secret;
///
/// let file: &[u8] = &[7; 100_000]; // stands in for a `File`
/// let mut encryptor = Vec::new(); // stands in for an encryptor from another crate
/// let copied = stream_secret(&mut &*file, &mut encryptor)?;
/// assert_eq!(copied, 100_000);
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// A secret of unknown length, into a wrapper. The two wipes compose: this function wipes
/// its chunk, and the wrapper's own [`Write`] wipes each buffer it outgrows.
///
/// ```rust
/// use secure_gate::{Dynamic, SecretLen, stream_secret};
/// use std::io::Read;
///
/// let source: &[u8] = b"a secret of unknown length";
/// let mut secret = Dynamic::<Vec<u8>>::new(Vec::new());
/// stream_secret(&mut source.take(1024), &mut secret)?;
/// assert_eq!(secret.len(), 26);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn stream_secret<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    let mut chunk = Fixed::<[u8; CHUNK_LEN]>::new_with(|_| {});
    let mut total = 0u64;
    loop {
        match chunk.with_secret_mut(|c| reader.read(c)) {
            // Returns before the `zeroize` below on purpose: a reader may have written to
            // the chunk even here, and `Fixed`'s drop wipes it on the way out.
            Ok(0) => return Ok(total),
            Ok(n) => {
                chunk.with_secret(|c| writer.write_all(&c[..n]))?;
                total += n as u64;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        // The whole chunk, not `..n`: a reader may write past the count it returns, or
        // write and then report `Interrupted`.
        chunk.zeroize();
    }
}
