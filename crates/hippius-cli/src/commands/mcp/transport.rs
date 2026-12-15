//! Stdio framing for `hippius mcp`: auto-detects newline-delimited JSON-RPC 2.0 lines (`2024-11-05`
//! through `2025-11-25` MCP stdio transport) and `Content-Length: <N>\r\n\r\n` frames on each
//! inbound message, replying in the same framing.

use std::io::{self, BufRead, Write};

use serde_json::Value;

/// Maximum inbound JSON-RPC message payload accepted (`16 MiB`).
pub(super) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum `Content-Length` header block size accepted (`8 KiB`).
pub(super) const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Wire framing detected on an inbound message and echoed on its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framing {
    /// Newline-delimited JSON (`{...}\n`).
    Line,
    /// `Content-Length: <bytes>\r\n\r\n{...}`.
    ContentLength,
}

/// Outcome of reading one message from the MCP input stream.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReadOutcome {
    /// Clean end of stream before another message began.
    Eof,
    /// A complete message payload and the framing it arrived in.
    Frame { framing: Framing, payload: Vec<u8> },
    /// A malformed or oversized frame; `fatal` indicates stream boundaries cannot be recovered.
    ProtocolError {
        framing: Framing,
        code: i32,
        message: String,
        fatal: bool,
    },
}

/// Reads the next MCP message using default `16 MiB` payload and `8 KiB` header caps.
#[cfg(test)]
pub(super) fn read_frame(reader: &mut dyn BufRead) -> io::Result<ReadOutcome> {
    read_frame_with_limits(reader, MAX_FRAME_BYTES, MAX_HEADER_BYTES)
}

/// Reads the next MCP message, auto-detecting `Content-Length` vs newline-delimited JSON from the
/// first non-ASCII-whitespace byte.
pub(super) fn read_frame_with_limits(
    reader: &mut dyn BufRead,
    max_frame_bytes: usize,
    max_header_bytes: usize,
) -> io::Result<ReadOutcome> {
    let first = loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(ReadOutcome::Eof);
        }
        let ws = buf.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if ws > 0 {
            reader.consume(ws);
        } else {
            break buf[0];
        }
    };
    if matches!(first, b'C' | b'c') {
        read_content_length_frame(reader, max_frame_bytes, max_header_bytes)
    } else {
        read_line_frame(reader, max_frame_bytes)
    }
}

fn read_line_frame(reader: &mut dyn BufRead, max_frame_bytes: usize) -> io::Result<ReadOutcome> {
    let mut payload = Vec::new();
    let mut overflow = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let (take_len, found_nl) = match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (buf.len(), false),
        };
        let keep = max_frame_bytes
            .saturating_add(1)
            .saturating_sub(payload.len())
            .min(take_len);
        payload.extend_from_slice(&buf[..keep]);
        overflow |= keep < take_len;
        reader.consume(take_len);
        if found_nl {
            break;
        }
    }
    while matches!(payload.last(), Some(b'\n' | b'\r')) {
        payload.pop();
    }
    if overflow || payload.len() > max_frame_bytes {
        return Ok(ReadOutcome::ProtocolError {
            framing: Framing::Line,
            code: -32600,
            message: format!("JSON-RPC line exceeds maximum {max_frame_bytes} bytes"),
            fatal: false,
        });
    }
    Ok(ReadOutcome::Frame {
        framing: Framing::Line,
        payload,
    })
}

fn read_content_length_frame(
    reader: &mut dyn BufRead,
    max_frame_bytes: usize,
    max_header_bytes: usize,
) -> io::Result<ReadOutcome> {
    let mut total_header = 0_usize;
    let mut content_length: Option<usize> = None;
    loop {
        let remaining = max_header_bytes.saturating_sub(total_header);
        let Some(line) = read_header_line(reader, remaining)? else {
            return Ok(ReadOutcome::ProtocolError {
                framing: Framing::ContentLength,
                code: -32600,
                message: format!("MCP header block exceeds maximum {max_header_bytes} bytes"),
                fatal: true,
            });
        };
        if line.is_empty() {
            return Ok(ReadOutcome::ProtocolError {
                framing: Framing::ContentLength,
                code: -32700,
                message: "unexpected EOF while reading MCP headers".to_owned(),
                fatal: true,
            });
        }
        total_header = total_header.saturating_add(line.len());
        let trimmed = trim_crlf(&line);
        if trimmed.is_empty() {
            break;
        }
        let header_str = String::from_utf8_lossy(trimmed);
        let Some((name, val)) = header_str.split_once(':') else {
            return Ok(ReadOutcome::ProtocolError {
                framing: Framing::ContentLength,
                code: -32700,
                message: "malformed MCP header line".to_owned(),
                fatal: true,
            });
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let Ok(parsed) = val.trim().parse::<usize>() else {
                return Ok(ReadOutcome::ProtocolError {
                    framing: Framing::ContentLength,
                    code: -32700,
                    message: "invalid Content-Length header value".to_owned(),
                    fatal: true,
                });
            };
            content_length = Some(parsed);
        }
    }
    let Some(len) = content_length else {
        return Ok(ReadOutcome::ProtocolError {
            framing: Framing::ContentLength,
            code: -32700,
            message: "missing Content-Length header".to_owned(),
            fatal: true,
        });
    };
    if len > max_frame_bytes {
        return Ok(ReadOutcome::ProtocolError {
            framing: Framing::ContentLength,
            code: -32600,
            message: format!("Content-Length {len} exceeds maximum {max_frame_bytes} bytes"),
            fatal: true,
        });
    }
    let mut payload = vec![0_u8; len];
    match reader.read_exact(&mut payload) {
        Ok(()) => Ok(ReadOutcome::Frame {
            framing: Framing::ContentLength,
            payload,
        }),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(ReadOutcome::ProtocolError {
            framing: Framing::ContentLength,
            code: -32700,
            message: "unexpected EOF while reading Content-Length body".to_owned(),
            fatal: true,
        }),
        Err(err) => Err(err),
    }
}

fn read_header_line(reader: &mut dyn BufRead, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(Some(line));
        }
        let (take_len, found_nl) = match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (buf.len(), false),
        };
        if line.len().saturating_add(take_len) > max_bytes.saturating_add(1) {
            return Ok(None);
        }
        line.extend_from_slice(&buf[..take_len]);
        reader.consume(take_len);
        if found_nl {
            return Ok(Some(line));
        }
    }
}

fn trim_crlf(mut line: &[u8]) -> &[u8] {
    while let Some((&last, head)) = line.split_last() {
        if matches!(last, b'\r' | b'\n') {
            line = head;
        } else {
            break;
        }
    }
    line
}

/// Writes `value` in `framing` to `writer` and flushes it. Returns `Ok(false)` when `writer`
/// reports `BrokenPipe` so the server exits `0` cleanly.
pub(super) fn write_frame(
    writer: &mut dyn Write,
    framing: Framing,
    value: &Value,
) -> io::Result<bool> {
    let encoded = serde_json::to_vec(value).expect("JSON-RPC response serializes");
    let write_res = match framing {
        Framing::Line => writer
            .write_all(&encoded)
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush()),
        Framing::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", encoded.len());
            writer
                .write_all(header.as_bytes())
                .and_then(|()| writer.write_all(&encoded))
                .and_then(|()| writer.flush())
        }
    };
    match write_res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}
