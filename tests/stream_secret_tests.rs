//! `stream_secret`: what it copies, how it fails, and that each read gets a zeroed chunk.
//!
//! The wipe when the call ends is `Fixed`'s drop. The chunk is on the stack, and safe code
//! cannot read it after the call returns, so these tests do not observe that one.
#![cfg(feature = "std")]

use std::io::{self, ErrorKind, Read, Write};

use secure_gate::{Dynamic, RevealSecret, SecretLen, stream_secret};

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 + 1).collect()
}

/// One call's behavior for [`Scripted`].
enum Step {
    /// Return this many bytes of the data.
    Give(usize),
    /// Fill the whole buffer, then fail with this kind.
    Fail(ErrorKind),
}

/// Follows a script, and fails the test if it is ever handed a buffer that is not all
/// zeros. On every call it also dirties the bytes past the count it reports.
struct Scripted {
    data: Vec<u8>,
    offset: usize,
    steps: std::vec::IntoIter<Step>,
    calls: usize,
}

impl Scripted {
    fn new(data: Vec<u8>, steps: Vec<Step>) -> Self {
        Self {
            data,
            offset: 0,
            steps: steps.into_iter(),
            calls: 0,
        }
    }
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(
            buf.iter().all(|&b| b == 0),
            "read {} was handed a chunk that still held bytes",
            self.calls
        );
        self.calls += 1;
        buf.fill(0xAA);
        match self.steps.next() {
            Some(Step::Give(n)) => {
                let n = n.min(buf.len()).min(self.data.len() - self.offset);
                buf[..n].copy_from_slice(&self.data[self.offset..self.offset + n]);
                self.offset += n;
                Ok(n)
            }
            Some(Step::Fail(kind)) => Err(kind.into()),
            None => Ok(0),
        }
    }
}

/// Takes a few bytes per call, so `write_all` has to loop, and reports `Interrupted` first.
#[derive(Default)]
struct Trickle {
    out: Vec<u8>,
    interrupted: bool,
    flushes: usize,
}

impl Write for Trickle {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(7);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn copies_input_larger_than_the_chunk() {
    for len in [1, 8191, 8192, 8193, 100_000] {
        let data = pattern(len);
        let mut out = Vec::new();
        let copied = stream_secret(&mut data.as_slice(), &mut out).unwrap();
        assert_eq!(copied, len as u64);
        assert_eq!(out, data);
    }
}

#[test]
fn empty_input_writes_nothing() {
    let mut out = Vec::new();
    assert_eq!(stream_secret(&mut io::empty(), &mut out).unwrap(), 0);
    assert!(out.is_empty());
}

#[test]
fn every_read_gets_a_zeroed_chunk_across_short_reads_and_interrupts() {
    let data = pattern(9000);
    let mut reader = Scripted::new(
        data.clone(),
        vec![
            Step::Give(5000),
            Step::Fail(ErrorKind::Interrupted),
            Step::Give(1),
            Step::Give(3999),
        ],
    );
    let mut writer = Trickle::default();
    let copied = stream_secret(&mut reader, &mut writer).unwrap();
    assert_eq!(copied, 9000);
    assert_eq!(writer.out, data);
    assert_eq!(writer.flushes, 0, "like `io::copy`, it does not flush");
    assert_eq!(reader.calls, 5, "four scripted calls and the end of file");
}

#[test]
fn a_reader_error_is_returned_after_the_bytes_already_written() {
    let data = pattern(100);
    let mut reader = Scripted::new(
        data.clone(),
        vec![Step::Give(100), Step::Fail(ErrorKind::BrokenPipe)],
    );
    let mut out = Vec::new();
    let err = stream_secret(&mut reader, &mut out).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    assert_eq!(out, data);
}

#[test]
fn a_writer_error_is_returned() {
    let data = pattern(100);
    let mut too_small = [0u8; 40];
    let err = stream_secret(&mut data.as_slice(), &mut too_small.as_mut_slice()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WriteZero);
    assert_eq!(too_small[..], data[..40]);
}

#[test]
fn fills_a_wrapper_and_stops_at_take() {
    let data = pattern(20_000);
    let mut secret = Dynamic::<Vec<u8>>::new(Vec::new());
    let copied = stream_secret(&mut data.as_slice().take(10_000), &mut secret).unwrap();
    assert_eq!(copied, 10_000);
    assert_eq!(secret.len(), 10_000);
    secret.with_secret(|s| assert_eq!(s[..], data[..10_000]));
}

#[test]
fn streams_a_wrapper_out_through_as_reader() {
    let secret = Dynamic::<Vec<u8>>::new(pattern(20_000));
    let mut out = Vec::new();
    stream_secret(&mut secret.as_reader(), &mut out).unwrap();
    assert_eq!(out, pattern(20_000));
}

#[test]
fn accepts_trait_objects() {
    let mut source: &[u8] = b"dyn";
    let mut out = Vec::new();
    let reader: &mut dyn Read = &mut source;
    let writer: &mut dyn Write = &mut out;
    assert_eq!(stream_secret(reader, writer).unwrap(), 3);
    assert_eq!(out, b"dyn");
}
