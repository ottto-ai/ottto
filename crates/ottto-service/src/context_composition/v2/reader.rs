//! Whole-line reader with a frozen file extent.
//!
//! Reads a transcript from a saved offset up to the length the file had when
//! the read started, so bytes appended during the read wait for the next run.
//! Only lines that end in `\n` are handed out; a partial last line stays
//! unread. Size alone never skips a record.

use super::checkpoint::{sample, Fingerprint, FINGERPRINT_BYTES};
use crate::snapshots::compressed_rollout;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

#[cfg(not(test))]
type ReaderFile = std::io::Take<Box<dyn Read>>;

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_LINE_AT: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
struct ReaderFile(std::io::Take<Box<dyn Read>>);
#[cfg(test)]
impl Read for ReaderFile {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.0.read(buffer)?;
        super::checkpoint::record_transcript_read(read as u64);
        Ok(read)
    }
}

const READ_BUFFER_BYTES: usize = 256 * 1024;

pub(super) enum LineEvent<'a> {
    /// A complete line, without its `\n`.
    Line(&'a [u8]),
}

pub(super) struct LineReader {
    reader: BufReader<ReaderFile>,
    /// Offset of the first byte not yet consumed.
    pos: u64,
    /// The length at open: nothing past it is read.
    end: u64,
    line: Vec<u8>,
    credit: usize,
    samples: Option<(Vec<u8>, VecDeque<u8>)>,
}

impl LineReader {
    #[cfg(test)]
    pub(super) fn open(file: File, offset: u64, end: u64) -> std::io::Result<Self> {
        Self::with_buffer(file, offset, end, false, false)
    }

    /// Small head probes should not prefetch the composition reader's large buffer.
    pub(super) fn with_buffer(
        mut file: File,
        offset: u64,
        end: u64,
        compressed: bool,
        probe: bool,
    ) -> std::io::Result<Self> {
        let capacity = if probe { 8192 } else { READ_BUFFER_BYTES };
        // Probes stop at their limit. Only a full read must prove decoder EOF.
        let full = compressed && !probe;
        let (input, credit) = if compressed {
            compressed_rollout(file, if full { end } else { u64::MAX })?
        } else {
            file.seek(SeekFrom::Start(offset))?;
            (Box::new(file) as Box<dyn Read>, 0)
        };
        let file = input.take(if full {
            u64::MAX
        } else {
            end.saturating_sub(offset)
        });
        #[cfg(test)]
        let file = ReaderFile(file);
        Ok(Self {
            reader: BufReader::with_capacity(capacity, file),
            pos: if compressed { 0 } else { offset },
            credit,
            samples: full.then(Default::default),
            end: end.max(offset),
            line: Vec::new(),
        })
    }

    pub(super) fn samples(&mut self) -> Option<(Fingerprint, Fingerprint)> {
        self.samples
            .as_mut()
            .map(|(head, tail)| (sample(head), sample(tail.make_contiguous())))
    }

    /// The offset after the last consumed byte: the checkpoint offset.
    pub(super) fn position(&self) -> u64 {
        self.pos
    }

    /// Bytes held for the current line (for memory accounting).
    pub(super) fn buffer_bytes(&self) -> usize {
        self.line.capacity() + self.reader.capacity() + self.credit
    }

    /// The next event, or `None` when no complete line remains before the
    /// length at open.
    pub(super) fn next_event(&mut self) -> std::io::Result<Option<LineEvent<'_>>> {
        crate::snapshots::release_line_buffer(&mut self.line);
        let remaining = self.end - self.pos;
        #[cfg(test)]
        if remaining > 0 && FAIL_LINE_AT.get() == Some(self.pos) {
            FAIL_LINE_AT.set(None);
            return Err(std::io::Error::other("injected line read failure"));
        }
        let read = (&mut self.reader)
            .take(remaining)
            .read_until(b'\n', &mut self.line)?;
        crate::local_resource_diagnostics::jsonl::line_buffer(self.line.capacity());
        if self.line.last() == Some(&b'\n') {
            if let Some((head, tail)) = &mut self.samples {
                let n = FINGERPRINT_BYTES as usize;
                head.extend_from_slice(&self.line[..read.min(n - head.len())]);
                tail.drain(..(tail.len() + read).saturating_sub(n).min(tail.len()));
                tail.extend(&self.line[read.saturating_sub(n)..]);
            }
            self.pos += read as u64;
            self.line.pop();
            crate::local_resource_diagnostics::jsonl::line(self.line.len());
            return Ok(Some(LineEvent::Line(&self.line)));
        }
        if self.samples.is_some()
            && (read as u64 != remaining || !self.reader.fill_buf()?.is_empty())
        {
            return Err(std::io::Error::other("rollout length changed"));
        }
        // A partial last line (or the file shrank under us): leave it.
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
