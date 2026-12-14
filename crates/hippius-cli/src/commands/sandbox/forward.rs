//! `hipc sandbox forward`: authenticated local loopback port forwarding (`127.0.0.1:<local_port>`
//! -> `127.0.0.1:<remote_port>` inside the attested SEV-SNP guest VM over end-to-end TLS 1.3 mTLS,
//! exposing zero public ports).

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::sandbox::{AgentExecRequest, SandboxAgentClient};
use hippius::{Error, Result, phrase};
use serde_json::{Value, json};

use super::{AgentConnect, AgentOptions, AgentStep, connect_verified_agent};
use crate::cli::{SandboxForward, SandboxId};
use crate::commands::Printed;
use crate::context::Context;
use crate::output;

/// Maximum inbound request size forwarded per local connection (`4 MiB`).
pub(super) const MAX_FORWARD_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum outbound response size captured per forwarded connection (`16 MiB`).
const MAX_FORWARD_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Multi-runtime loopback TCP relay executed inside the guest over `/v1/exec` with zero shell
/// interpolation of request bytes (passed via `stdin_b64`): tries `python3`, then `node`, then
/// `/bin/bash` `/dev/tcp`, half-closing the write side (`SHUT_WR`) when supported so both HTTP/1.1
/// and raw TCP servers flush and complete immediately.
const FORWARD_GUEST_RELAY_SH: &str = r#"
set -eu
port="$1"
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
data = sys.stdin.buffer.read()
if data:
    s.sendall(data)
s.shutdown(socket.SHUT_WR)
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    sys.stdout.buffer.write(chunk)
sys.stdout.buffer.flush()
s.close()
' "$port"
elif command -v node >/dev/null 2>&1; then
  exec node -e '
const fs = require("node:fs");
const net = require("node:net");
const data = fs.readFileSync(0);
const sock = net.createConnection({ host: "127.0.0.1", port: Number(process.argv[1]), allowHalfOpen: true }, () => {
  sock.end(data);
});
sock.on("data", (c) => process.stdout.write(c));
sock.on("error", (e) => { process.stderr.write(String(e)); process.exit(111); });
' "$port"
else
  exec /bin/bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1" && cat >&3 && cat <&3' _ "$port"
fi
"#;

pub(super) fn run(ctx: &Context<'_>, args: &SandboxForward) -> Result<Printed> {
    let roots = TrustRoots::amd_builtin();
    run_with_connect(ctx, args, &AgentConnect::production(&roots), None)
}

pub(super) fn run_with_connect(
    ctx: &Context<'_>,
    args: &SandboxForward,
    connect: &AgentConnect<'_>,
    prebound: Option<TcpListener>,
) -> Result<Printed> {
    let (local_port, remote_port) = resolve_ports(args)?;
    let id = &args.sandbox.sandbox_id;
    // The local port is bound before any request is sent, so a port in use fails first; a dry
    // run binds nothing.
    let listener = match prebound {
        _ if ctx.dry_run() => None,
        Some(l) => Some(l),
        None => {
            let bind_addr = SocketAddr::new(args.bind, local_port);
            Some(TcpListener::bind(bind_addr).map_err(|err| {
                Error::usage(
                    format!(
                        "cannot bind local forwarder on {}: {}",
                        phrase::quote(bind_addr),
                        phrase::io_reason(&err)
                    ),
                    "choose an unused `--local-port` (or `--local-port 0` to assign a free port)",
                )
            })?)
        }
    };
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let listener = listener.expect("only a dry run binds no listener, and it returned above");
    let bound_addr = listener.local_addr().map_err(map_forward_io_err)?;
    // One `?` for both steps: a lost stdout and a failed loop end the forward the same way.
    let served = announce_listening(
        ctx,
        &json!({"listening": {
            "sandbox_id": id.as_str(),
            "bind": bound_addr.ip().to_string(),
            "local_port": bound_addr.port(),
            "remote_port": remote_port,
        }}),
        &format!(
            "forwarding `http://{bound_addr}` to `127.0.0.1:{remote_port}` in the sandbox `{id}` \
             over verified RA-TLS mTLS"
        ),
        output::write_line,
    )
    .and_then(|()| {
        forward_loop(
            ctx,
            &listener,
            &agent,
            (id, remote_port),
            args.max_connections,
        )
    })?;
    Ok(Printed::Document(json!({
        "sandbox_id": id.as_str(),
        "bind": bound_addr.ip().to_string(),
        "local_port": bound_addr.port(),
        "remote_port": remote_port,
        "connections_served": served,
    })))
}

/// Says where the forwarder listens, before its first accept, in every mode: JSON mode writes
/// `ready`, a one-line `{"listening": ...}` document, on stdout ahead of the final document, and
/// text mode writes `text` as a note that `--quiet` does not drop. Without it, a caller that runs
/// the forwarder in the background cannot learn the port `--local-port 0` picked.
fn announce_listening(
    ctx: &Context<'_>,
    ready: &Value,
    text: &str,
    write: impl FnOnce(&[u8]) -> io::Result<()>,
) -> Result<()> {
    match ctx.mode() {
        output::Mode::Text => {
            Context::device_notice(text);
            Ok(())
        }
        output::Mode::Json => match write(format!("{ready}\n").as_bytes()) {
            Ok(()) => Ok(()),
            // A reader that closed stdout chose not to read it; the forwarder still serves.
            Err(lost) if lost.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(lost) => Err(Error::internal(format!(
                "cannot write to stdout where the forwarder listens: {}",
                phrase::io_reason(&lost)
            ))),
        },
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_forward_io_err(err: io::Error) -> Error {
    Error::internal(format!("local port forward socket failure: {err}"))
}

pub(super) fn resolve_ports(args: &SandboxForward) -> Result<(u16, u16)> {
    if let Some(pair) = args.port_map {
        return Ok(pair);
    }
    match (args.local_port, args.remote_port) {
        (Some(local), Some(remote)) => Ok((local, remote)),
        _ => Err(Error::usage(
            "`hipc sandbox forward` requires `<LOCAL_PORT>:<REMOTE_PORT>` or both `--local-port \
             <PORT>` and `--remote-port <PORT>`",
            "pass `8080:8000` or `--local-port 8080 --remote-port 8000`",
        )),
    }
}

fn forward_loop(
    ctx: &Context<'_>,
    listener: &TcpListener,
    agent: &SandboxAgentClient<'_>,
    (sandbox_id, remote_port): (&SandboxId, u16),
    max_connections: Option<u64>,
) -> Result<u64> {
    let mut served = 0_u64;
    let empty_env = BTreeMap::new();
    let sh_args = [
        "-c".to_owned(),
        FORWARD_GUEST_RELAY_SH.to_owned(),
        "_".to_owned(),
        remote_port.to_string(),
    ];
    while max_connections.is_none_or(|cap| served < cap) {
        let (mut local_sock, _) = listener.accept().map_err(map_forward_io_err)?;
        served += 1;
        let (req_bytes, is_http) = match read_inbound_request(&mut local_sock) {
            Ok(pair) => pair,
            Err(err) => {
                if err.kind() == io::ErrorKind::InvalidData {
                    write_http_error(
                        &mut local_sock,
                        400,
                        "Bad Request",
                        "invalid or oversized forwarded HTTP request (4 MiB limit)",
                    );
                }
                drop(local_sock.shutdown(Shutdown::Both));
                continue;
            }
        };
        if req_bytes.is_empty() {
            drop(local_sock.shutdown(Shutdown::Both));
            continue;
        }
        let stdin_b64 = to_b64(&req_bytes);
        ctx.mark_written();
        let exec_res = agent.exec(
            &AgentExecRequest {
                exec_id: None,
                cmd: "/bin/sh",
                args: &sh_args,
                cwd: None,
                env: &empty_env,
                stdin_b64: Some(&stdin_b64),
                timeout_s: Some(60),
                max_output_bytes: Some(MAX_FORWARD_RESPONSE_BYTES),
            },
            &mut super::noop_sink,
            &mut super::noop_sink,
        )?;
        if !exec_res.truncated && !exec_res.stdout.is_empty() {
            drop(local_sock.write_all(&exec_res.stdout));
        } else if (exec_res.truncated || exec_res.exit_code != Some(0)) && is_http {
            write_http_error(
                &mut local_sock,
                502,
                "Bad Gateway",
                &format!(
                    "service on 127.0.0.1:{remote_port} inside sandbox {} did not return a valid \
                     response",
                    sandbox_id.as_str()
                ),
            );
        }
        drop(local_sock.flush());
        drop(local_sock.shutdown(Shutdown::Both));
    }
    Ok(served)
}

fn write_http_error(sock: &mut TcpStream, code: u16, reason: &str, detail: &str) {
    let body = json!({"error": detail}).to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    drop(sock.write_all(head.as_bytes()));
}

/// Reads one inbound HTTP/1.x request (framing on `\r\n\r\n` + `Content-Length` / chunked
/// terminator and normalizing `Connection: close`) or raw TCP payload up to `4 MiB`.
fn read_inbound_request(sock: &mut TcpStream) -> io::Result<(Vec<u8>, bool)> {
    read_inbound_request_with_limit(sock, MAX_FORWARD_REQUEST_BYTES, Duration::from_secs(10))
}

fn read_inbound_request_with_limit(
    sock: &mut TcpStream,
    max_bytes: usize,
    initial_timeout: Duration,
) -> io::Result<(Vec<u8>, bool)> {
    sock.set_read_timeout(Some(initial_timeout))?;
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 8192];
    let mut http_plan: Option<(usize, HttpBodyPlan)> = None;

    loop {
        match sock.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "forwarded request exceeds 4 MiB",
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
                if http_plan.is_none()
                    && let Some(pos) = buf.windows(4).take(65_536).position(|w| w == b"\r\n\r\n")
                    && looks_like_http_request(&buf[..pos])
                {
                    http_plan = Some((pos, parse_http_body_plan(&buf[..pos])?));
                }
                if let Some((hdr_end, plan)) = http_plan {
                    let body = &buf[hdr_end + 4..];
                    match plan {
                        HttpBodyPlan::Fixed(want) if body.len() >= want => {
                            return Ok((
                                normalize_http_connection_close(&buf, hdr_end, want),
                                true,
                            ));
                        }
                        HttpBodyPlan::Chunked => {
                            if let Some(consumed) = chunked_body_complete(body)? {
                                return Ok((
                                    normalize_http_connection_close(&buf, hdr_end, consumed),
                                    true,
                                ));
                            }
                        }
                        HttpBodyPlan::Fixed(_) => {}
                    }
                } else {
                    // For raw non-HTTP TCP clients that keep the socket open after sending a
                    // frame, switch to a short read window once bytes have arrived.
                    sock.set_read_timeout(Some(Duration::from_millis(40)))?;
                }
            }
            Err(err) if is_raw_idle_eof(&err, !buf.is_empty(), http_plan.is_some()) => break,
            Err(err) => return Err(err),
        }
    }
    Ok((buf, http_plan.is_some()))
}

fn is_raw_idle_eof(err: &io::Error, has_bytes: bool, is_http: bool) -> bool {
    has_bytes
        && !is_http
        && matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
}

#[derive(Clone, Copy)]
enum HttpBodyPlan {
    Fixed(usize),
    Chunked,
}

fn looks_like_http_request(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let first = text.lines().next().unwrap_or_default();
    let mut parts = first.split(' ');
    let (Some(method), Some(_target), Some(proto)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && proto.starts_with("HTTP/1.")
}

fn parse_http_body_plan(head: &[u8]) -> io::Result<HttpBodyPlan> {
    let text = std::str::from_utf8(head).unwrap_or_default();
    let mut seen_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in text.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header line",
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            let last_coding = val
                .rsplit(',')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if last_coding != "chunked" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported Transfer-Encoding",
                ));
            }
            seen_chunked = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            let len: usize = val.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
            })?;
            if len > MAX_FORWARD_REQUEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Content-Length exceeds 4 MiB",
                ));
            }
            if content_len.is_some_and(|prev| prev != len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting duplicate Content-Length headers",
                ));
            }
            content_len = Some(len);
        }
    }
    if seen_chunked && content_len.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ambiguous Content-Length with Transfer-Encoding",
        ));
    }
    if seen_chunked {
        return Ok(HttpBodyPlan::Chunked);
    }
    Ok(HttpBodyPlan::Fixed(content_len.unwrap_or(0)))
}

/// Stateful RFC 9112 chunked body parser returning `Ok(Some(total_bytes))` once the terminal `0`
/// chunk and any optional trailer block (`...\r\n\r\n`) have arrived, `Ok(None)` if more bytes are
/// needed, or `Err(InvalidData)` on malformed chunk framing.
fn chunked_body_complete(body: &[u8]) -> io::Result<Option<usize>> {
    let mut pos = 0_usize;
    loop {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk size"))?;
        let hex_part = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        pos += rel_crlf + 2;
        if size == 0 {
            if body[pos..].starts_with(b"\r\n") {
                return Ok(Some(pos + 2));
            }
            if let Some(end_trailers) = body[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos + end_trailers + 4));
            }
            return Ok(None);
        }
        let next = pos.saturating_add(size).saturating_add(2);
        if body.len() < next {
            return Ok(None);
        }
        if &body[pos + size..next] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        pos = next;
    }
}

fn normalize_http_connection_close(buf: &[u8], hdr_end: usize, body_len: usize) -> Vec<u8> {
    let head = std::str::from_utf8(&buf[..hdr_end]).unwrap_or_default();
    let mut out = String::with_capacity(hdr_end + 32);
    for (idx, line) in head.split("\r\n").enumerate() {
        if idx > 0
            && line
                .split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection"))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut raw = out.into_bytes();
    let end = (hdr_end + 4 + body_len).min(buf.len());
    raw.extend_from_slice(&buf[hdr_end + 4..end]);
    raw
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::cli::SandboxTarget;

    #[test]
    fn the_listening_document_is_one_flushed_line_and_a_lost_stdout_is_internal() {
        use clap::Parser as _;

        let cli = crate::cli::Cli::try_parse_from(["hipc", "version"]).unwrap();
        let terminal = output::Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &terminal,
            output::Mode::Json,
            &[],
            crate::spec::Asks::Never,
        );
        let ready = json!({"listening": {"local_port": 43121}});
        let mut written = Vec::new();
        announce_listening(&ctx, &ready, "unused in JSON mode", |bytes| {
            written.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(written, b"{\"listening\":{\"local_port\":43121}}\n");

        // A reader that closed stdout does not stop the forwarder; any other loss is `internal`.
        announce_listening(&ctx, &ready, "", |_| {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        })
        .unwrap();
        let lost = announce_listening(&ctx, &ready, "", |_| Err(io::Error::other("disk full")))
            .unwrap_err();
        assert_eq!(lost.code(), hippius::Code::Internal);
        assert!(lost.message().contains("where the forwarder listens"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises HTTP Content-Length/chunked framing, smuggling refusals, and socket splits in one test"
    )]
    fn http_framing_connection_normalization_and_port_resolution_cover_every_branch() {
        let base_args = SandboxForward {
            sandbox: SandboxTarget {
                sandbox_id: SandboxId::parse("sbx_1").unwrap(),
            },
            port_map: None,
            local_port: None,
            remote_port: None,
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            max_connections: Some(1),
            direct: false,
            owner_key_file: None,
        };
        assert_eq!(
            resolve_ports(&base_args).unwrap_err().code(),
            hippius::Code::Usage
        );
        let mapped = SandboxForward {
            port_map: Some((8080, 8000)),
            ..base_args
        };
        assert_eq!(resolve_ports(&mapped).unwrap(), (8080, 8000));

        assert!(looks_like_http_request(
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1"
        ));
        assert!(!looks_like_http_request(b"\xff\x00"));
        assert!(!looks_like_http_request(b"PING"));
        assert!(!looks_like_http_request(b"bad line format"));

        assert!(matches!(
            parse_http_body_plan(b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip, chunked").unwrap(),
            HttpBodyPlan::Chunked
        ));
        assert!(matches!(
            parse_http_body_plan(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5")
                .unwrap(),
            HttpBodyPlan::Fixed(5)
        ));
        for bad_hdr in [
            &b"POST /x HTTP/1.1\r\nMalformedNoColon"[..],
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip",
            b"POST /x HTTP/1.1\r\nContent-Length: nope",
            b"POST /x HTTP/1.1\r\nContent-Length: 99999999",
            b"POST /x HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4",
        ] {
            assert!(parse_http_body_plan(bad_hdr).is_err());
        }
        assert_eq!(chunked_body_complete(b"0\r\n\r\n").unwrap(), Some(5));
        assert_eq!(
            chunked_body_complete(b"3;ext=1\r\nabc\r\n0\r\nX-Trailer: ok\r\n\r\n").unwrap(),
            Some(34)
        );
        assert_eq!(chunked_body_complete(b"3").unwrap(), None);
        assert_eq!(chunked_body_complete(b"3\r\nab").unwrap(), None);
        assert_eq!(chunked_body_complete(b"0\r\nX-Trailer: inc").unwrap(), None);
        assert!(chunked_body_complete(b"\xff\r\n").is_err());
        assert!(chunked_body_complete(b"ZZ\r\n").is_err());
        assert!(chunked_body_complete(b"1\r\naXX").is_err());

        assert_eq!(
            map_forward_io_err(io::Error::other("sock")).code(),
            hippius::Code::Internal
        );
        assert!(is_raw_idle_eof(
            &io::Error::new(io::ErrorKind::TimedOut, "t"),
            true,
            false
        ));
        assert!(!is_raw_idle_eof(
            &io::Error::new(io::ErrorKind::TimedOut, "t"),
            true,
            true
        ));
        assert!(!is_raw_idle_eof(&io::Error::other("e"), true, false));

        let raw = b"POST /api HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nhi";
        let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let norm = normalize_http_connection_close(raw, hdr_end, 2);
        let norm_str = std::str::from_utf8(&norm).unwrap();
        assert!(norm_str.contains("Connection: close\r\n\r\nhi"));
        assert!(!norm_str.contains("keep-alive"));

        // Exercise read_inbound_request_with_limit: oversized raw payload, split HTTP POST body,
        // and idle timeout with 0 bytes.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            let mut c1 = TcpStream::connect(addr).unwrap();
            c1.write_all(b"0123456789abcdef").unwrap();
            drop(c1);

            let mut c2 = TcpStream::connect(addr).unwrap();
            c2.write_all(
                b"POST /p HTTP/1.1\r\nX-Extra: 1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab",
            )
            .unwrap();
            c2.flush().unwrap();
            std::thread::sleep(Duration::from_millis(25));
            c2.write_all(b"\r\n0\r\n\r\n").unwrap();
            drop(c2);

            let mut c2b = TcpStream::connect(addr).unwrap();
            c2b.write_all(b"POST /p HTTP/1.1\r\nContent-Length: 4\r\n\r\nab")
                .unwrap();
            c2b.flush().unwrap();
            std::thread::sleep(Duration::from_millis(25));
            c2b.write_all(b"cd").unwrap();
            drop(c2b);

            let _c3 = TcpStream::connect(addr).unwrap();
            std::thread::sleep(Duration::from_millis(80));
        });
        let (mut s1, _) = listener.accept().unwrap();
        assert_eq!(
            read_inbound_request_with_limit(&mut s1, 8, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let (mut s2, _) = listener.accept().unwrap();
        let (b2, is_h2) =
            read_inbound_request_with_limit(&mut s2, 1024, Duration::from_secs(1)).unwrap();
        assert!(is_h2);
        assert!(b2.ends_with(b"2\r\nab\r\n0\r\n\r\n"));
        let (mut s2b, _) = listener.accept().unwrap();
        let (b2b, is_h2b) =
            read_inbound_request_with_limit(&mut s2b, 1024, Duration::from_secs(1)).unwrap();
        assert!(is_h2b);
        assert!(b2b.ends_with(b"\r\n\r\nabcd"));
        let (mut s3, _) = listener.accept().unwrap();
        assert!(read_inbound_request_with_limit(&mut s3, 1024, Duration::from_millis(20)).is_err());
        writer.join().unwrap();
    }
}
