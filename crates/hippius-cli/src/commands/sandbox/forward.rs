//! `hippius sandbox forward`: authenticated local loopback port forwarding
//! (`127.0.0.1:<local_port>`
//! -> `127.0.0.1:<remote_port>` inside the attested SEV-SNP guest VM over end-to-end TLS 1.3 mTLS,
//! exposing zero public ports).
//!
//! Each local connection carries one request and one response: the request is read in full (at
//! most 4 MiB), relayed through one `/v1/exec` call that runs [`FORWARD_GUEST_RELAY_SH`] in the
//! guest, and the response the guest service writes before it closes (at most 16 MiB) is written
//! back. A WebSocket or other `Upgrade`, a protocol whose server speaks first, and a second round
//! trip on one connection cannot be carried. An HTTP request is relayed only when its `Host` is a
//! loopback name or one `--allow-host` gives ([`host_allowed`]).
//!
//! Threads: one acceptor thread takes connections off the listener and starts one reader thread
//! per connection, so a client that connects and sends nothing holds only its own reader. Each
//! reader hands its connection and request to the calling thread over a channel, and the calling
//! thread relays them one at a time: the agent client borrows the command's [`Context`] and
//! [`hippius::Client`], which are not `Sync`. At most [`MAX_PENDING_CONNECTIONS`] connections
//! wait at once; a connection past that answers `503` at once.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::sandbox::ws_tunnel::tolerate_disconnected_sockopt;
use hippius::sandbox::{AgentExecRequest, AgentExecResult};
use hippius::{Code, Error, Result, phrase};
use serde_json::{Value, json};

use super::{AgentConnect, AgentOptions, AgentStep, connect_verified_agent};
use crate::cli::SandboxForward;
use crate::commands::Printed;
use crate::context::Context;
use crate::output;

/// Maximum inbound request size forwarded per local connection (`4 MiB`).
pub(super) const MAX_FORWARD_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum outbound response size captured per forwarded connection (`16 MiB`).
const MAX_FORWARD_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Longest HTTP request head read before the request is refused (`64 KiB`, arbitrary: larger than
/// any head a browser or HTTP client sends).
const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;

/// The error kind of a request head larger than [`MAX_HTTP_HEAD_BYTES`], answered `431`. Every
/// other refused request is `InvalidData`, answered `400`.
const HEAD_TOO_LARGE: io::ErrorKind = io::ErrorKind::FileTooLarge;

/// The guest relay's `timeout_s` on `/v1/exec`, in seconds: how long the guest service may take to
/// answer one request (arbitrary).
const FORWARD_RELAY_TIMEOUT_SECS: u64 = 60;

/// How long a new connection may take to send its first bytes, and an HTTP request head its next
/// ones (arbitrary). The wait holds only that connection's reader thread.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection that is not HTTP may pause before its request is taken as complete
/// (arbitrary: a loopback client writes one request in one burst).
const RAW_IDLE_TIMEOUT: Duration = Duration::from_millis(40);

/// How long one connection may take to send its whole request (arbitrary: a loopback client sends
/// the 4 MiB limit in well under a second). It bounds how long a connection holds its place among
/// the [`MAX_PENDING_CONNECTIONS`], however slowly its bytes arrive.
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// How long one connection may take to read its whole answer (arbitrary: 16 MiB at 2.3 Mbit/s).
/// The answers are written by the one relaying thread, so a client that reads slowly or stops
/// must not hold the others back.
const ANSWER_DEADLINE: Duration = Duration::from_secs(60);

/// Connections read or waiting to be relayed at once (arbitrary: a browser opens at most six per
/// host, so this leaves room for several tabs). One more answers `503`.
const MAX_PENDING_CONNECTIONS: usize = 32;

/// Multi-runtime loopback TCP relay executed inside the guest over `/v1/exec` with zero shell
/// interpolation of request bytes (passed via `stdin_b64`): tries `python3`, then `node`, then
/// `/bin/bash` `/dev/tcp`. Its arguments are the port and the framing, `http` or `raw`. An HTTP
/// request already says `Connection: close`, so its write side stays open until the service
/// closes (a service may take a half-close for a disconnect); a raw request half-closes the write
/// side (`SHUT_WR`) so the service sees its end. The python relay takes a raw service that is
/// silent for 30 seconds as done, since many raw protocols keep the connection open; otherwise
/// only the connect has a timeout, and the agent's `timeout_s` bounds the rest.
const FORWARD_GUEST_RELAY_SH: &str = r#"
set -eu
port="$1"
framing="$2"
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
s.settimeout(None)
data = sys.stdin.buffer.read()
if data:
    s.sendall(data)
if sys.argv[2] == "raw":
    s.shutdown(socket.SHUT_WR)
    s.settimeout(30)
while True:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        break
    if not chunk:
        break
    sys.stdout.buffer.write(chunk)
sys.stdout.buffer.flush()
s.close()
' "$port" "$framing"
elif command -v node >/dev/null 2>&1; then
  exec node -e '
const fs = require("node:fs");
const net = require("node:net");
const data = fs.readFileSync(0);
const raw = process.argv[2] === "raw";
const sock = net.createConnection({ host: "127.0.0.1", port: Number(process.argv[1]), allowHalfOpen: true }, () => {
  if (raw) { sock.end(data); } else { sock.write(data); }
});
sock.on("data", (c) => process.stdout.write(c));
sock.on("end", () => sock.end());
sock.on("error", (e) => { process.stderr.write(String(e)); process.exit(111); });
' "$port" "$framing"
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
    // The socket deadline covers the ticket, both handshakes, and the relay's own `timeout_s`, so
    // a slow service ends in the relay's `timed_out` answer rather than a lost connection.
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: Duration::from_secs(FORWARD_RELAY_TIMEOUT_SECS + super::EXEC_HTTP_MARGIN_SECS)
            .max(ctx.request_timeout()),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let listener = listener.expect("only a dry run binds no listener, and it returned above");
    let bound_addr = listener.local_addr().map_err(map_forward_io_err)?;
    let empty_env = BTreeMap::new();
    let mut relay = |request: &[u8], is_http: bool| {
        let stdin_b64 = to_b64(request);
        let sh_args = relay_args(remote_port, is_http);
        ctx.mark_written();
        agent.exec(
            &AgentExecRequest {
                exec_id: None,
                cmd: "/bin/sh",
                args: &sh_args,
                cwd: None,
                env: &empty_env,
                stdin_b64: Some(&stdin_b64),
                timeout_s: Some(FORWARD_RELAY_TIMEOUT_SECS),
                max_output_bytes: Some(MAX_FORWARD_RESPONSE_BYTES),
            },
            &mut super::noop_sink,
            &mut super::noop_sink,
        )
    };
    let target = format!("127.0.0.1:{remote_port} inside sandbox {id}");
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
            &listener,
            &mut relay,
            &target,
            (args.max_connections, MAX_PENDING_CONNECTIONS),
            &args.allow_host,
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

/// The `/bin/sh` argv that runs [`FORWARD_GUEST_RELAY_SH`] against `remote_port`.
fn relay_args(remote_port: u16, is_http: bool) -> [String; 5] {
    [
        "-c".to_owned(),
        FORWARD_GUEST_RELAY_SH.to_owned(),
        "_".to_owned(),
        remote_port.to_string(),
        if is_http { "http" } else { "raw" }.to_owned(),
    ]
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
            "`hippius sandbox forward` requires `<LOCAL_PORT>:<REMOTE_PORT>` or both `--local-port \
             <PORT>` and `--remote-port <PORT>`",
            "pass `8080:8000` or `--local-port 8080 --remote-port 8000`",
        )),
    }
}

/// Relays one request through the guest: the request bytes and whether they are HTTP, to the
/// exec result of the relay script.
type Relay<'r> = dyn FnMut(&[u8], bool) -> Result<AgentExecResult> + 'r;

/// What the acceptor and reader threads hand to the relaying thread.
enum Inbound {
    /// A connection and the request read from it.
    Request(TcpStream, io::Result<(Vec<u8>, bool)>),
    /// `accept` failed, and the acceptor stopped.
    AcceptFailed(io::Error),
}

/// What the acceptor, the readers, and the relaying thread share.
struct Gate {
    /// Set by the relaying thread when it stops; the acceptor reads it after each `accept`.
    stop: AtomicBool,
    /// Connections being read or waiting to be relayed, at most `max_pending`.
    pending: AtomicUsize,
    max_pending: usize,
}

impl Gate {
    /// Admits one more connection, or `false` when `max_pending` are already pending.
    fn admit(&self) -> bool {
        // `Relaxed`: the count only bounds memory; the channel orders the requests themselves.
        let admitted = self.pending.fetch_add(1, Ordering::Relaxed) < self.max_pending;
        if !admitted {
            self.pending.fetch_sub(1, Ordering::Relaxed);
        }
        admitted
    }

    fn release(&self) {
        self.pending.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves connections until `max_connections` requests were relayed (forever without a cap), or
/// until a relay fails in a way no retry fixes. `max_pending` bounds the connections being read or
/// waiting to be relayed (see the module docs).
fn forward_loop(
    listener: &TcpListener,
    relay: &mut Relay<'_>,
    target: &str,
    (max_connections, max_pending): (Option<u64>, usize),
    allow_host: &[String],
) -> Result<u64> {
    let acceptor = listener.try_clone().map_err(map_forward_io_err)?;
    let wake_addr = listener.local_addr().map_err(map_forward_io_err)?;
    let gate = Arc::new(Gate {
        stop: AtomicBool::new(false),
        pending: AtomicUsize::new(0),
        max_pending,
    });
    // Never full: the gate admits at most `max_pending` requests, and the acceptor sends at most
    // one `AcceptFailed`.
    let (tx, rx) = sync_channel(max_pending + 1);
    let accept_thread = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || accept_connections(&acceptor, &gate, &tx))
    };
    let served = relay_connections(&rx, &gate, relay, target, (max_connections, allow_host));
    // The acceptor reads `stop` after its next `accept`, which this connection completes; the
    // listener is bound to a loopback address, so it can always be dialled. `SeqCst` pairs with
    // the acceptor's load.
    gate.stop.store(true, Ordering::SeqCst);
    drop(TcpStream::connect(wake_addr));
    drop(accept_thread.join());
    served
}

/// Accepts connections until `stop` is set, starting a reader thread for each one, and sends
/// [`Inbound::AcceptFailed`] when `accept` fails.
fn accept_connections(listener: &TcpListener, gate: &Gate, tx: &SyncSender<Inbound>) {
    if let Err(err) = accept_until_stopped(listener, gate, tx) {
        drop(tx.send(Inbound::AcceptFailed(err)));
    }
}

fn accept_until_stopped(
    listener: &TcpListener,
    gate: &Gate,
    tx: &SyncSender<Inbound>,
) -> io::Result<()> {
    loop {
        let (mut sock, _) = listener.accept()?;
        if gate.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        if !gate.admit() {
            write_http_error(
                &mut sock,
                503,
                "Service Unavailable",
                "too many open connections",
            );
            continue;
        }
        let tx = tx.clone();
        thread::spawn(move || {
            let request = read_inbound_request(&mut sock);
            // A send fails only once the relaying thread has stopped, and the gate with it; the
            // connection then closes.
            drop(tx.send(Inbound::Request(sock, request)));
        });
    }
}

/// Relays the requests the readers send, one at a time, and answers each connection.
fn relay_connections(
    rx: &Receiver<Inbound>,
    gate: &Gate,
    relay: &mut Relay<'_>,
    target: &str,
    (max_connections, allow_host): (Option<u64>, &[String]),
) -> Result<u64> {
    let mut served = 0_u64;
    while max_connections.is_none_or(|cap| served < cap) {
        let inbound = rx
            .recv()
            .expect("the acceptor holds a sender until the relay loop ends");
        let (mut sock, request) = match inbound {
            Inbound::Request(sock, request) => (sock, request),
            Inbound::AcceptFailed(err) => return Err(map_forward_io_err(err)),
        };
        gate.release();
        match request {
            Ok((bytes, true)) if !host_allowed(&bytes, allow_host) => write_http_error(
                &mut sock,
                403,
                "Forbidden",
                "the Host of this request is not a loopback name; pass `--allow-host <host>` to \
                 `hippius sandbox forward` to relay it",
            ),
            Ok((bytes, true)) if requests_upgrade(&bytes) => write_http_error(
                &mut sock,
                501,
                "Not Implemented",
                "hippius sandbox forward carries one request and one response per connection, and \
                 cannot switch protocols (Upgrade)",
            ),
            Ok((bytes, is_http)) if !bytes.is_empty() => {
                served += 1;
                let relayed = relay(&bytes, is_http);
                answer(&mut sock, relayed.as_ref(), is_http, target);
                if let Err(err) = relayed {
                    keep_serving(err)?;
                }
            }
            Err(err) if err.kind() == HEAD_TOO_LARGE => write_http_error(
                &mut sock,
                431,
                "Request Header Fields Too Large",
                "the forwarded HTTP request head is larger than 64 KiB",
            ),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => write_http_error(
                &mut sock,
                400,
                "Bad Request",
                "invalid or oversized forwarded HTTP request (4 MiB limit)",
            ),
            Ok(_) | Err(_) => {}
        }
        drop(sock.flush());
        drop(sock.shutdown(Shutdown::Both));
    }
    Ok(served)
}

/// Whether the forward goes on after a relay failed with `err`: it does after a failure a later
/// request may not meet (a timeout, a lost connection, a rate limit, an agent `5xx`), and ends on
/// one every later request meets (a refused token, a sandbox that is gone or not ready).
fn keep_serving(err: Error) -> Result<()> {
    match err.code() {
        Code::Timeout | Code::Unavailable | Code::RateLimited | Code::Internal => Ok(()),
        _ => Err(err),
    }
}

/// Writes the guest's answer, or for an HTTP request that got none, a `502` or a `504`.
fn answer(
    sock: &mut TcpStream,
    relayed: std::result::Result<&AgentExecResult, &Error>,
    is_http: bool,
    target: &str,
) {
    let failure = match relayed {
        // What the service wrote is passed on even when the relay ran out of time, as from a
        // service that answers but keeps its connection open.
        Ok(res) if !res.truncated && !res.stdout.is_empty() => {
            write_answer(sock, &res.stdout, ANSWER_DEADLINE);
            None
        }
        Ok(res) if res.timed_out => Some((504, "Gateway Timeout", "did not answer in time")),
        Ok(res) if res.truncated => Some((502, "Bad Gateway", "answered more than 16 MiB")),
        Ok(res) if res.exit_code != Some(0) => {
            Some((502, "Bad Gateway", "did not return a valid response"))
        }
        Ok(_) => None,
        Err(err) if err.code() == Code::Timeout => {
            Some((504, "Gateway Timeout", "could not be reached in time"))
        }
        Err(_) => Some((502, "Bad Gateway", "could not be reached")),
    };
    if let Some((code, reason, what)) = failure.filter(|_| is_http) {
        write_http_error(
            sock,
            code,
            reason,
            &format!("the service on {target} {what}"),
        );
    }
}

/// Whether an HTTP/1.x request asks to switch protocols (an `Upgrade` header, as a WebSocket
/// handshake sends), which one request and one response per connection cannot carry. An offer of
/// `h2c` alone is relayed: the request says `Connection: close` and not `Connection: Upgrade`, so
/// the service answers it in HTTP/1.1.
fn requests_upgrade(request: &[u8]) -> bool {
    request_headers(request).any(|(key, value)| {
        key.eq_ignore_ascii_case("upgrade") && !value.eq_ignore_ascii_case("h2c")
    })
}

/// Whether every `Host` of an HTTP/1.x request is, whatever its port, a name of this machine's
/// loopback interface (`localhost`, `127.0.0.0/8`, `[::1]`) or one of `allowed`, the lowercase
/// `--allow-host` names. A request without a `Host` passes.
fn host_allowed(request: &[u8], allowed: &[String]) -> bool {
    request_headers(request)
        .filter(|(key, _)| key.eq_ignore_ascii_case("host"))
        .all(|(_, value)| {
            let name = match value.rsplit_once(':') {
                Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
                _ => &value,
            };
            let name = name.to_ascii_lowercase();
            let v6 = name.strip_prefix('[').and_then(|v6| v6.strip_suffix(']'));
            let loopback = v6
                .unwrap_or(&name)
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() && ip.is_ipv6() == v6.is_some());
            name == "localhost" || loopback || allowed.contains(&name)
        })
}

/// The header lines of an HTTP/1.x request, each a trimmed name and value. A line also ends at a
/// bare LF, which many services accept. Bytes that are not UTF-8 are replaced.
fn request_headers(request: &[u8]) -> impl Iterator<Item = (String, String)> {
    let head_end = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(request.len());
    request[..head_end]
        .split(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = String::from_utf8_lossy(line);
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
}

/// Writes `bytes` to a local client, giving up when it has not taken them all by `deadline`.
fn write_answer(sock: &mut TcpStream, mut bytes: &[u8], deadline: Duration) {
    let start = Instant::now();
    while !bytes.is_empty() {
        let left = deadline.saturating_sub(start.elapsed());
        // A zero timeout is refused, which ends the write. macOS also refuses one on a socket its
        // peer reset, whose write would fail too.
        let written = sock
            .set_write_timeout(Some(left))
            .and_then(|()| sock.write(bytes));
        match written {
            Ok(n) if n > 0 => bytes = &bytes[n..],
            // A stopped and continued process gets this on a socket with a timeout (Linux).
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

fn write_http_error(sock: &mut TcpStream, code: u16, reason: &str, detail: &str) {
    let body = json!({"error": detail}).to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    write_answer(sock, head.as_bytes(), ANSWER_DEADLINE);
}

/// Reads one inbound HTTP/1.x request (framing on `\r\n\r\n` + `Content-Length` / chunked
/// terminator and normalizing `Connection: close`) or raw TCP payload up to `4 MiB`.
fn read_inbound_request(sock: &mut TcpStream) -> io::Result<(Vec<u8>, bool)> {
    read_inbound_request_with_limit(
        sock,
        MAX_FORWARD_REQUEST_BYTES,
        (FIRST_BYTE_TIMEOUT, REQUEST_DEADLINE),
    )
}

/// Reads one request. Bytes that may still become an HTTP request head keep `initial_timeout`
/// between reads, so a head split across slow segments is read whole; other bytes switch to
/// [`RAW_IDLE_TIMEOUT`], after which the request is taken as complete. A request that has not ended
/// `deadline` after the call fails with [`io::ErrorKind::TimedOut`].
fn read_inbound_request_with_limit(
    sock: &mut TcpStream,
    max_bytes: usize,
    (initial_timeout, deadline): (Duration, Duration),
) -> io::Result<(Vec<u8>, bool)> {
    let start = Instant::now();
    let mut pause = initial_timeout;
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 8192];
    let mut http_plan: Option<(usize, HttpBodyPlan)> = None;

    loop {
        let left = deadline.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        tolerate_disconnected_sockopt(sock.set_read_timeout(Some(pause.min(left))))?;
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
                    && let Some(pos) = buf
                        .windows(4)
                        .take(MAX_HTTP_HEAD_BYTES)
                        .position(|w| w == b"\r\n\r\n")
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
                } else if may_be_http_head(&buf) {
                    if buf.len() > MAX_HTTP_HEAD_BYTES {
                        return Err(HEAD_TOO_LARGE.into());
                    }
                } else {
                    // For raw non-HTTP TCP clients that keep the socket open after sending a
                    // frame, switch to a short read window once bytes have arrived.
                    pause = RAW_IDLE_TIMEOUT;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if ends_raw_request(&err, !buf.is_empty(), may_be_http(&buf, http_plan)) => {
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok((buf, http_plan.is_some()))
}

fn may_be_http(buf: &[u8], http_plan: Option<(usize, HttpBodyPlan)>) -> bool {
    http_plan.is_some() || may_be_http_head(buf)
}

/// Whether `buf`, the first bytes of a connection with no complete head yet, may still become an
/// HTTP/1.x request head: its first line looks like a request line, or, before the line ends, it
/// starts with a method and a space, and with a `/` after it unless the method is uppercase.
fn may_be_http_head(buf: &[u8]) -> bool {
    if let Some(line_end) = buf.windows(2).position(|w| w == b"\r\n") {
        return looks_like_http_request(&buf[..line_end]);
    }
    let method_len = buf.iter().take_while(|&&b| is_token_byte(b)).count();
    let uppercase = buf[..method_len].iter().all(u8::is_ascii_uppercase);
    method_len > 0
        && buf.get(method_len) == Some(&b' ')
        && (uppercase || buf.get(method_len + 1) == Some(&b'/'))
}

fn ends_raw_request(err: &io::Error, has_bytes: bool, is_http: bool) -> bool {
    has_bytes
        && !is_http
        && matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
        )
}

#[derive(Clone, Copy)]
enum HttpBodyPlan {
    Fixed(usize),
    Chunked,
}

/// Whether the first line of `head` is an HTTP/1.x request line: a method, which can be any token
/// in any case, a target, and the version. What the other lines hold does not count.
fn looks_like_http_request(head: &[u8]) -> bool {
    let line = head.split(|&b| b == b'\r' || b == b'\n').next();
    let parts: Vec<&[u8]> = line.unwrap_or_default().split(|&b| b == b' ').collect();
    let [method, _, .., proto] = parts.as_slice() else {
        return false;
    };
    !method.is_empty() && method.iter().all(|&b| is_token_byte(b)) && proto.starts_with(b"HTTP/1.")
}

/// Whether `b` may stand in an HTTP token, such as a method (RFC 9110, section 5.6.2).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn parse_http_body_plan(head: &[u8]) -> io::Result<HttpBodyPlan> {
    let text = String::from_utf8_lossy(head);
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
            // `parse` alone takes a leading `+`.
            let len = Some(val)
                .filter(|val| val.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|val| val.parse::<usize>().ok())
                .ok_or_else(|| {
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
        // `from_str_radix` alone takes a leading `+`.
        let size = Some(hex_part)
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| usize::from_str_radix(hex, 16).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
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

/// The request with its `Connection` header replaced by `Connection: close`, cut after `body_len`
/// body bytes. Every other byte of the head is kept, UTF-8 or not.
fn normalize_http_connection_close(buf: &[u8], hdr_end: usize, body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len() + 32);
    // Each line keeps its line ending but the last, whose CRLF starts the blank line.
    for line in buf[..hdr_end + 2].split_inclusive(|&b| b == b'\n') {
        let key = line.split(|&b| b == b':').next().unwrap_or_default();
        if !key.trim_ascii().eq_ignore_ascii_case(b"connection") {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    let end = (hdr_end + 4 + body_len).min(buf.len());
    out.extend_from_slice(&buf[hdr_end + 4..end]);
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hippius::Failure;

    use super::*;
    use crate::cli::{SandboxId, SandboxTarget};

    #[test]
    fn raw_request_keeps_bytes_sent_before_a_reset() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();
        rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
        client.write_all(b"raw payload").unwrap();
        drop(client);
        let (bytes, is_http) = read_inbound_request(&mut reader).unwrap();
        assert_eq!(bytes, b"raw payload");
        assert!(!is_http);
    }

    #[test]
    fn the_listening_document_is_one_flushed_line_and_a_lost_stdout_is_internal() {
        use clap::Parser as _;

        let cli = crate::cli::Cli::try_parse_from(["hippius", "version"]).unwrap();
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
            allow_host: Vec::new(),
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
        assert!(looks_like_http_request(
            b"brew /a b HTTP/1.1\r\nX-Name: \xe9"
        ));
        assert!(!looks_like_http_request(b"\xff\x00"));
        assert!(!looks_like_http_request(b" / HTTP/1.1"));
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
            b"POST /x HTTP/1.1\r\nContent-Length: +5",
            b"POST /x HTTP/1.1\r\nContent-Length:",
            b"POST /x HTTP/1.1\r\nContent-Length: 99999999999999999999999",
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
        for bad_size in ["ZZ", "+5", "-0", "", ";x", "fffffffffffffffff"] {
            let body = format!("{bad_size}\r\nabcde\r\n0\r\n\r\n");
            assert!(
                chunked_body_complete(body.as_bytes()).is_err(),
                "{bad_size}"
            );
        }
        assert!(chunked_body_complete(b"1\r\naXX").is_err());

        assert_eq!(
            map_forward_io_err(io::Error::other("sock")).code(),
            hippius::Code::Internal
        );
        assert!(ends_raw_request(
            &io::Error::new(io::ErrorKind::TimedOut, "t"),
            true,
            false
        ));
        assert!(!ends_raw_request(
            &io::Error::new(io::ErrorKind::TimedOut, "t"),
            true,
            true
        ));
        assert!(!ends_raw_request(&io::Error::other("e"), true, false));
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert!(!ends_raw_request(&reset, false, false));
        assert!(!ends_raw_request(&reset, true, true));

        let raw = b"POST /api HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nhi";
        let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let norm = normalize_http_connection_close(raw, hdr_end, 2);
        assert_eq!(
            norm.as_slice(),
            b"POST /api HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
        );
        // A head that is not UTF-8 is framed like any other, its bytes unchanged.
        let latin = b"GET / HTTP/1.1\r\nX-Name: \xe9\r\n\r\n";
        assert_eq!(
            normalize_http_connection_close(latin, latin.len() - 4, 0),
            b"GET / HTTP/1.1\r\nX-Name: \xe9\r\nConnection: close\r\n\r\n"
        );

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
            read_inbound_request_with_limit(&mut s1, 8, (Duration::from_secs(1), REQUEST_DEADLINE))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let (mut s2, _) = listener.accept().unwrap();
        let (b2, is_h2) = read_inbound_request_with_limit(
            &mut s2,
            1024,
            (Duration::from_secs(1), REQUEST_DEADLINE),
        )
        .unwrap();
        assert!(is_h2);
        assert!(b2.ends_with(b"2\r\nab\r\n0\r\n\r\n"));
        let (mut s2b, _) = listener.accept().unwrap();
        let (b2b, is_h2b) = read_inbound_request_with_limit(
            &mut s2b,
            1024,
            (Duration::from_secs(1), REQUEST_DEADLINE),
        )
        .unwrap();
        assert!(is_h2b);
        assert!(b2b.ends_with(b"\r\n\r\nabcd"));
        let (mut s3, _) = listener.accept().unwrap();
        assert!(
            read_inbound_request_with_limit(
                &mut s3,
                1024,
                (Duration::from_millis(20), REQUEST_DEADLINE)
            )
            .is_err()
        );
        writer.join().unwrap();
    }

    fn exec_result(stdout: &[u8], exit_code: Option<i64>) -> AgentExecResult {
        AgentExecResult {
            exit_code,
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(1),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        }
    }

    /// Sends `request` on a new connection to `addr` and reads the answer to its end.
    fn exchange(addr: SocketAddr, request: &[u8]) -> String {
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.write_all(request).unwrap();
        let mut answer = String::new();
        sock.read_to_string(&mut answer).unwrap();
        answer
    }

    /// Issue #160: a failed relay answers its own connection with `502` or `504` and the forward
    /// goes on, a client that sends nothing holds no other connection back, and only a failure
    /// every later request would meet (here a refused token) ends the forward.
    #[test]
    fn a_failed_relay_answers_502_or_504_and_the_forward_keeps_serving() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let timed_out = AgentExecResult {
            timed_out: true,
            ..exec_result(b"", None)
        };
        let late_answer = AgentExecResult {
            timed_out: true,
            ..exec_result(b"HTTP/1.1 200 OK\r\n\r\nlate", None)
        };
        let truncated = AgentExecResult {
            truncated: true,
            ..exec_result(b"HTTP/1.1 200 OK\r\n", Some(0))
        };
        let mut answers = vec![
            Ok(exec_result(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                Some(0),
            )),
            Err(Error::new(Failure::Unavailable, "the tunnel was reset")),
            Err(Error::new(Failure::Timeout, "the ticket took too long")),
            Ok(timed_out),
            Ok(late_answer),
            Ok(truncated),
            Ok(exec_result(b"", Some(111))),
            Ok(exec_result(b"", Some(0))),
            Err(Error::new(Failure::Unavailable, "the tunnel was reset")),
            Err(Error::new(Failure::Auth, "the token was refused")),
        ];
        answers.reverse();
        let mut relayed = Vec::new();
        let mut relay = |request: &[u8], is_http: bool| {
            relayed.push((String::from_utf8_lossy(request).into_owned(), is_http));
            answers
                .pop()
                .expect("one scripted answer per relayed request")
        };
        let client = thread::spawn(move || {
            // Connected first and silent throughout: it holds only its own reader.
            let idle = TcpStream::connect(addr).unwrap();
            let get =
                |path: &str| exchange(addr, format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes());
            assert!(get("/ok").ends_with("\r\n\r\nok"));
            for (path, status, what) in [
                ("/down", "502 Bad Gateway", "sbx_1 could not be reached\""),
                (
                    "/ticket",
                    "504 Gateway Timeout",
                    "sbx_1 could not be reached in time",
                ),
                (
                    "/slow",
                    "504 Gateway Timeout",
                    "sbx_1 did not answer in time",
                ),
                ("/late", "200 OK", "\r\n\r\nlate"),
                (
                    "/huge",
                    "502 Bad Gateway",
                    "sbx_1 answered more than 16 MiB",
                ),
                (
                    "/broken",
                    "502 Bad Gateway",
                    "sbx_1 did not return a valid response",
                ),
            ] {
                let answer = get(path);
                assert!(
                    answer.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                    "{answer}"
                );
                assert!(answer.contains(what), "{answer}");
            }
            assert_eq!(get("/empty"), "");
            // A raw TCP request gets no HTTP error; its connection only closes.
            assert_eq!(exchange(addr, b"PING"), "");
            let upgrade = exchange(
                addr,
                b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            );
            assert!(
                upgrade.starts_with("HTTP/1.1 501 Not Implemented\r\n"),
                "{upgrade}"
            );
            assert!(get("/auth").starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
            drop(idle);
        });
        let ended = forward_loop(
            &listener,
            &mut relay,
            "127.0.0.1:8000 inside sandbox sbx_1",
            (None, MAX_PENDING_CONNECTIONS),
            &[],
        )
        .unwrap_err();
        client.join().unwrap();
        assert_eq!(ended.code(), hippius::Code::Auth);
        // The upgrade was answered here and never relayed.
        assert_eq!(relayed.len(), 10);
        assert!(relayed.iter().all(|(request, _)| !request.contains("/ws")));
        assert_eq!(relayed[8], ("PING".to_owned(), false));
        assert!(relayed[0].0.ends_with("Connection: close\r\n\r\n") && relayed[0].1);
    }

    /// Issue #160: a connection that sends nothing or a refused request does not count toward
    /// `--max-connections`; only a relayed request does.
    #[test]
    fn only_relayed_requests_count_toward_max_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut relay = |_: &[u8], _: bool| -> Result<AgentExecResult> {
            Ok(exec_result(b"HTTP/1.1 204 No Content\r\n\r\n", Some(0)))
        };
        let client = thread::spawn(move || {
            drop(TcpStream::connect(addr).unwrap());
            let bad = exchange(addr, b"POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n");
            assert!(bad.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{bad}");
            for _ in 0..2 {
                let answer = exchange(addr, b"GET / HTTP/1.1\r\n\r\n");
                assert_eq!(answer, "HTTP/1.1 204 No Content\r\n\r\n");
            }
        });
        let served = forward_loop(&listener, &mut relay, "test", (Some(2), 4), &[]).unwrap();
        client.join().unwrap();
        assert_eq!(served, 2);
    }

    /// A connection past the pending bound answers `503` at once, and a failed `accept` ends the
    /// forward as `internal`.
    #[test]
    fn a_connection_past_the_pending_bound_gets_503_and_a_failed_accept_ends_the_forward() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut relay =
            |_: &[u8], _: bool| -> Result<AgentExecResult> { Ok(exec_result(b"PONG", Some(0))) };
        let client = thread::spawn(move || {
            let mut first = TcpStream::connect(addr).unwrap();
            // Sends nothing, so the forwarder closes it with nothing unread (no reset).
            let mut refused = String::new();
            TcpStream::connect(addr)
                .unwrap()
                .read_to_string(&mut refused)
                .unwrap();
            assert!(
                refused.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{refused}"
            );
            first.write_all(b"PING").unwrap();
            let mut answer = String::new();
            first.read_to_string(&mut answer).unwrap();
            assert_eq!(answer, "PONG");
        });
        assert_eq!(
            forward_loop(&listener, &mut relay, "test", (Some(1), 1), &[]).unwrap(),
            1
        );
        client.join().unwrap();

        // A non-blocking listener's `accept` fails with `WouldBlock` at once.
        listener.set_nonblocking(true).unwrap();
        let failed = forward_loop(&listener, &mut relay, "test", (None, 1), &[]).unwrap_err();
        assert_eq!(failed.code(), hippius::Code::Internal);
        assert!(
            failed
                .message()
                .contains("local port forward socket failure")
        );
    }

    /// Issue #160: an HTTP head split across segments further apart than the raw idle window is
    /// read whole, a head over 64 KiB is refused, and a head that stops arriving is not relayed
    /// cut short.
    #[test]
    fn a_split_http_head_is_read_whole_and_an_endless_or_stalled_head_is_refused() {
        assert!(may_be_http_head(b"GET "));
        assert!(may_be_http_head(b"get /"));
        assert!(!may_be_http_head(b"hello world"));
        assert!(may_be_http_head(b"GET /x HTTP/1.1\r\nHost"));
        assert!(!may_be_http_head(b"PING"));
        assert!(!may_be_http_head(b"SSH-2.0-OpenSSH\r\n"));
        assert!(!may_be_http_head(b""));
        assert!(requests_upgrade(
            b"GET / HTTP/1.1\r\nupgrade : WebSocket\r\n\r\n"
        ));
        assert!(!requests_upgrade(b"GET / HTTP/1.1\r\nUpgrade: h2c\r\n\r\n"));
        assert!(!requests_upgrade(
            b"POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\nUpgrade: no\r\n"
        ));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pause = RAW_IDLE_TIMEOUT * 3;
        let writer = thread::spawn(move || {
            let mut split = TcpStream::connect(addr).unwrap();
            split
                .write_all(b"GET /split HTTP/1.1\r\nHost: x\r\n")
                .unwrap();
            thread::sleep(pause);
            split.write_all(b"\r\n").unwrap();

            let mut method_only = TcpStream::connect(addr).unwrap();
            method_only.write_all(b"GET ").unwrap();
            thread::sleep(pause);
            method_only.write_all(b"/m HTTP/1.1\r\n\r\n").unwrap();

            let mut endless = TcpStream::connect(addr).unwrap();
            let mut head = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
            head.resize(MAX_HTTP_HEAD_BYTES + 1024, b'a');
            // The reader stops before the end, so the last writes may fail.
            drop(endless.write_all(&head));

            let mut stalled = TcpStream::connect(addr).unwrap();
            stalled.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
            thread::sleep(pause * 10);
            drop((split, method_only, endless, stalled));
        });
        let next = || listener.accept().unwrap().0;
        let (split, is_http) = read_inbound_request_with_limit(
            &mut next(),
            1024,
            (Duration::from_secs(5), REQUEST_DEADLINE),
        )
        .unwrap();
        assert!(is_http);
        assert!(split.starts_with(b"GET /split HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
        let (method_only, is_http) = read_inbound_request_with_limit(
            &mut next(),
            1024,
            (Duration::from_secs(5), REQUEST_DEADLINE),
        )
        .unwrap();
        assert!(is_http);
        assert!(method_only.starts_with(b"GET /m HTTP/1.1\r\n"));
        let endless = read_inbound_request_with_limit(
            &mut next(),
            MAX_FORWARD_REQUEST_BYTES,
            (Duration::from_secs(5), REQUEST_DEADLINE),
        )
        .unwrap_err();
        assert_eq!(endless.kind(), HEAD_TOO_LARGE);
        assert!(
            read_inbound_request_with_limit(&mut next(), 1024, (pause, REQUEST_DEADLINE)).is_err()
        );
        writer.join().unwrap();
    }

    #[test]
    fn an_http_request_is_relayed_only_for_a_loopback_or_an_allowed_host() {
        let allowed = ["app.localhost".to_owned(), "[2001:db8::1]".to_owned()];
        let request = |host: &str| format!("GET / HTTP/1.1\r\n{host}\r\n\r\nHost: body.test");
        for host in [
            "Host: localhost",
            "Host: LOCALHOST:8080",
            "Host: 127.0.0.1:65535",
            "host:127.1.2.3",
            "Host: [::1]:8080",
            "Host: [::1]",
            "Host: App.LocalHost:1",
            "Host: [2001:db8::1]:443",
            "X-Host: other.test",
        ] {
            assert!(host_allowed(request(host).as_bytes(), &allowed), "{host}");
        }
        for host in [
            "Host: other.test",
            "Host: other.test:8080",
            "Host: localhost.other.test",
            "Host: 127.0.0.1.other.test",
            "Host: 192.0.2.1",
            "Host: ::1",
            "Host: [::2]",
            "Host: [127.0.0.1]",
            "Host: localhost:http",
            "Host:",
            "Host : other.test",
            "Host: localhost\r\nHost: other.test",
            "X: 1\nHost: other.test",
        ] {
            assert!(!host_allowed(request(host).as_bytes(), &allowed), "{host}");
        }
    }

    /// A request refused for its `Host` is answered `403`, whatever its method and whatever else
    /// its head holds, a head over the limit `431`; neither is relayed or counted.
    #[test]
    fn another_host_gets_403_and_a_large_head_431_and_neither_is_relayed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut relayed = 0;
        let mut relay = |_: &[u8], is_http: bool| -> Result<AgentExecResult> {
            relayed += 1;
            Ok(exec_result(if is_http { b"http" } else { b"raw" }, Some(0)))
        };
        let client = thread::spawn(move || {
            for request in [
                &b"GET / HTTP/1.1\r\nHost: other.test:80\r\n\r\n"[..],
                b"brew / HTTP/1.1\r\nHost: other.test\r\n\r\n",
                b"GET / HTTP/1.1\r\nX-Name: \xe9\r\nHost: other.test\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: other.test\r\nUpgrade: websocket\r\n\r\n",
            ] {
                let answer = exchange(addr, request);
                assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
                assert!(answer.contains("--allow-host <host>"), "{answer}");
            }
            for method in ["GET", "brew"] {
                // One byte over the limit, so the forwarder has read it all when it answers.
                let mut head = format!("{method} /").into_bytes();
                head.resize(MAX_HTTP_HEAD_BYTES + 1, b'a');
                let answer = exchange(addr, &head);
                assert!(
                    answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
                    "{answer}"
                );
            }
            let allowed = b"GET / HTTP/1.1\r\nHost: app.test:8080\r\n\r\n";
            assert_eq!(exchange(addr, allowed), "http");
            assert_eq!(exchange(addr, b"GET / HTTP/1.0\r\n\r\n"), "http");
            assert_eq!(exchange(addr, b"hello Host: other.test"), "raw");
        });
        let hosts = ["app.test".to_owned()];
        let served = forward_loop(&listener, &mut relay, "test", (Some(3), 4), &hosts).unwrap();
        client.join().unwrap();
        assert_eq!((served, relayed), (3, 3));
    }

    /// A request whose deadline has passed before the first read fails as timed out, without
    /// reading.
    #[test]
    fn a_request_past_its_deadline_is_not_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let late = read_inbound_request_with_limit(
            &mut server,
            MAX_FORWARD_REQUEST_BYTES,
            (Duration::from_secs(1), Duration::ZERO),
        )
        .unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
    }

    /// A connection that keeps sending, or keeps its answer waiting, ends at its deadline however
    /// short its pauses are.
    #[test]
    fn a_slow_request_and_a_slow_reader_end_at_their_deadlines() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let sender = thread::spawn(move || {
            client
                .write_all(b"POST / HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n")
                .unwrap();
            // Ends when the server closes the connection.
            while client.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(5));
            }
        });
        let late = read_inbound_request_with_limit(
            &mut server,
            MAX_FORWARD_REQUEST_BYTES,
            (Duration::from_secs(60), Duration::from_millis(100)),
        )
        .unwrap_err();
        assert!(matches!(
            late.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        drop(server);
        sender.join().unwrap();

        // More than the socket buffers hold, to a client that never reads.
        let silent = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let answer = vec![b'x'; 64 * 1024 * 1024];
        write_answer(&mut server, &answer, Duration::from_millis(100));
        drop(server);
        let mut got = Vec::new();
        drop((&silent).read_to_end(&mut got));
        assert!(got.len() < answer.len());
    }

    /// Issue #163 and #162: the guest relay script runs under dash and busybox `sh` (or `sh`),
    /// keeps an HTTP request's write side open until the service answers, and half-closes a raw
    /// one so the service sees its end.
    #[test]
    fn the_guest_relay_script_carries_an_http_and_a_raw_request_under_a_posix_shell() {
        use std::process::{Command, Stdio};

        let cases: [(&str, &[u8], &[u8]); 2] = [
            (
                "http",
                b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
                b"HTTP/1.1 200 OK\r\n\r\nok",
            ),
            ("raw", b"PING", b"PONG"),
        ];
        for shell in crate::commands::sandbox::posix_shells() {
            for (framing, request, answer) in cases {
                let service = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = service.local_addr().unwrap().port().to_string();
                let server = thread::spawn(move || {
                    let (mut sock, _) = service.accept().unwrap();
                    let mut got = Vec::new();
                    let mut buf = [0_u8; 1024];
                    // An HTTP request is read to the end of its head, a raw one to the half-close.
                    loop {
                        let n = sock.read(&mut buf).unwrap();
                        got.extend_from_slice(&buf[..n]);
                        if n == 0 || got.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    sock.write_all(answer).unwrap();
                    got
                });
                let mut child = Command::new(shell[0])
                    .args(&shell[1..])
                    .args(["-c", FORWARD_GUEST_RELAY_SH, "_", port.as_str(), framing])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(request).unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success(), "{shell:?} {framing}");
                assert_eq!(out.stdout, answer, "{shell:?} {framing}");
                assert_eq!(server.join().unwrap(), request, "{shell:?} {framing}");
            }
        }
        assert_eq!(relay_args(8000, false)[4], "raw");
    }
}
