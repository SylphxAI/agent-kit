//! Byte-stream redaction for a finite set of canonical credential encodings.
use std::io::{self, Write};

use aho_corasick::{AhoCorasick, MatchKind};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use url::form_urlencoded;
use zeroize::Zeroizing;

use super::{Error, Result};

pub struct Scrubber {
    matcher: AhoCorasick,
    hold: usize,
    marker: [u8; 3],
}

impl Scrubber {
    /// Call on decompressed response bytes. No guarantee for arbitrary
    /// transformations, nested encodings, or secrets not supplied by the host.
    pub fn new(secrets: &[&str]) -> Result<Self> {
        if secrets.is_empty()
            || secrets.len() > 16
            || secrets.iter().any(|s| s.is_empty() || s.len() > 1024)
        {
            return Err(Error::Scrub);
        }
        let mut patterns = Zeroizing::new(Vec::new());
        for s in secrets {
            let raw = s.as_bytes();
            patterns.push(raw.to_vec());
            for b64 in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                patterns.push(b64.encode(raw).into_bytes());
            }
            patterns.push(
                form_urlencoded::byte_serialize(raw)
                    .collect::<String>()
                    .into_bytes(),
            );
            for hex in [b"0123456789ABCDEF", b"0123456789abcdef"] {
                patterns.push(
                    raw.iter()
                        .flat_map(|b| [b'%', hex[(b >> 4) as usize], hex[(b & 15) as usize]])
                        .collect(),
                );
                // Standard URI-style canonical encoding, with no form-space substitution.
                patterns.push(
                    raw.iter()
                        .flat_map(|b| {
                            let mut bytes = [0; 3];
                            let n = if b.is_ascii_alphanumeric() || b"-._~".contains(b) {
                                bytes[0] = *b;
                                1
                            } else {
                                bytes = [b'%', hex[(b >> 4) as usize], hex[(b & 15) as usize]];
                                3
                            };
                            bytes.into_iter().take(n)
                        })
                        .collect(),
                );
            }
        }
        // A delimiter absent from every pattern prevents forming a new match
        // across a replacement, including when a secret is inside another secret.
        let marker = b"*#!|;:@^`=()[]{}<>\"'"
            .iter()
            .copied()
            .find(|b| patterns.iter().all(|p| !p.contains(b)))
            .ok_or(Error::Scrub)?;
        let hold = patterns.iter().map(Vec::len).max().ok_or(Error::Scrub)? - 1;
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns.iter())
            .map_err(|_| Error::Scrub)?;
        Ok(Self {
            matcher,
            hold,
            marker: [marker; 3],
        })
    }

    pub fn stream<W: Write>(&self, output: W) -> Stream<'_, W> {
        Stream {
            scrubber: self,
            buffer: Zeroizing::new(Vec::with_capacity(self.hold + 4096)),
            output,
            failed: false,
        }
    }
}

pub struct Stream<'a, W> {
    scrubber: &'a Scrubber,
    buffer: Zeroizing<Vec<u8>>,
    output: W,
    failed: bool,
}

impl<W: Write> Stream<'_, W> {
    pub fn push(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(4096) {
            self.buffer.extend_from_slice(chunk);
            self.flush_prefix(false)?;
        }
        Ok(())
    }

    /// Call only after a complete response. On abort just drop the stream.
    pub fn finish(mut self) -> io::Result<W> {
        self.flush_prefix(true)?;
        Ok(self.output)
    }

    fn flush_prefix(&mut self, final_chunk: bool) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("scrub stream failed"));
        }
        // Latch closed on write failure; never resend an ambiguous partial write.
        self.failed = true;
        let n = self.buffer.len();
        let eligible = if final_chunk {
            n
        } else {
            n.saturating_sub(self.scrubber.hold)
        };
        let mut cursor = 0;
        for m in self
            .scrubber
            .matcher
            .find_iter(self.buffer.as_slice())
            .take_while(|m| m.start() < eligible)
        {
            self.output.write_all(&self.buffer[cursor..m.start()])?;
            self.output.write_all(&self.scrubber.marker)?;
            cursor = m.end();
        }
        if cursor < eligible {
            self.output.write_all(&self.buffer[cursor..eligible])?;
            cursor = eligible;
        }
        self.buffer.copy_within(cursor.., 0);
        let rest = n - cursor;
        self.buffer[rest..].fill(0);
        self.buffer.truncate(rest);
        self.failed = false;
        Ok(())
    }
}
