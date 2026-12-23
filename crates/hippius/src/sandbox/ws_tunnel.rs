//! Minimal RFC 6455 WebSocket L4 byte-stream transport for confidential sandbox RA-TLS mTLS
//! tunneling (`POST /api/compute/sandboxes/<id>/tunnel-ticket/` -> `WsByteStream`).
//!
//! `WsByteStream` carries opaque encrypted TLS 1.3 mTLS bytes between `SandboxAgentClient` and the
//! guest agent inside the SEV-SNP VM without terminating or inspecting inner TLS on the bridge.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde::Deserialize;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs};
use ureq::unversioned::transport::time::Instant as UreqInstant;
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector as _, Either, LazyBuffers,
    NextTimeout, RustlsConnector, ShutdownHandle, Transport, TransportAdapter,
};
use zeroize::Zeroizing;

use crate::app_verify::ratls::IO_TIMED_OUT;
use crate::client::proxy_from_env;
use crate::encode::percent_encode;
use crate::error::{Error, Failure, Result};
use crate::url::without_query_values;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum HTTP/1.1 `101 Switching Protocols` response header bytes accepted on WebSocket upgrade.
pub const MAX_WS_UPGRADE_HEADER_BYTES: usize = 8192;

/// Maximum plaintext bytes packed into one client-masked `BINARY` WebSocket frame (`64 KiB`).
pub const MAX_WS_WRITE_CHUNK_BYTES: usize = 65_536;

/// Hard upper bound on an incoming server WebSocket frame payload (`128 KiB`).
pub const MAX_WS_SERVER_FRAME_BYTES: usize = 131_072;

/// Maximum RFC 6455 control frame payload (`PING`, `PONG`, `CLOSE`).
pub const MAX_WS_CONTROL_FRAME_BYTES: usize = 125;

/// Downlink byte threshold at which `WsByteStream` emits `{"type":"ack","bytes":<n>}` (`256 KiB`).
pub const WS_ACK_THRESHOLD_BYTES: u64 = 262_144;

/// Client idle heartbeat interval (`25s`), well below the bridge's `60s` idle timer.
pub const DEFAULT_WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);

/// Hermes / Agent Core `{"type":"ping"}` keepalive interval (`30s`), matching `agentcore/tunnel.py`.
pub const HERMES_WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) const OPCODE_TEXT: u8 = 0x01;
pub(crate) const OPCODE_BINARY: u8 = 0x02;
pub(crate) const OPCODE_CLOSE: u8 = 0x08;
pub(crate) const OPCODE_PING: u8 = 0x09;
pub(crate) const OPCODE_PONG: u8 = 0x0a;

struct ParsedWsUrl {
    use_tls: bool,
    bare_host: String,
    port: u16,
    host_header: String,
    request_target: Zeroizing<String>,
    origin_uri: String,
}

#[derive(Debug, Default, Deserialize)]
struct WsControlMessage {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

enum StdinMsg {
    Chunk(Vec<u8>),
    Eof,
    Err(String),
}

#[derive(Debug)]
pub(crate) enum PollFrame {
    Idle,
    Eof,
    Frame(u8, Vec<u8>),
}

/// Thin `ureq` transport over an already-connected `TcpStream` that forwards raw `io::Error`s
/// untouched (preserving `TimedOut` / `WouldBlock` for heartbeat polling).
#[derive(Debug)]
struct RawTcpTransport {
    sock: TcpStream,
    buffers: LazyBuffers,
}

impl RawTcpTransport {
    fn new(sock: TcpStream) -> Self {
        Self {
            sock,
            buffers: LazyBuffers::new(16 * 1024, 16 * 1024),
        }
    }
}

impl Transport for RawTcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        _timeout: NextTimeout,
    ) -> std::result::Result<(), ureq::Error> {
        self.sock.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, _timeout: NextTimeout) -> std::result::Result<bool, ureq::Error> {
        let amount = self.sock.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        true
    }
}

enum OuterIo {
    Plain(TcpStream),
    Tls(Box<TransportAdapter>),
}

impl Read for OuterIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for OuterIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

/// Minimal RFC 6455 WebSocket byte-stream adapter implementing [`Read`] and [`Write`] for carrying
/// end-to-end RA-TLS mTLS bytes to a confidential sandbox guest agent.
pub struct WsByteStream {
    transport: OuterIo,
    raw_sock: TcpStream,
    deadline: Instant,
    heartbeat_interval: Duration,
    last_activity_sent: Instant,
    raw_read_buf: Vec<u8>,
    pending_binary: Vec<u8>,
    pending_offset: usize,
    unacked_down: u64,
    emit_downlink_acks: bool,
    remote_eof: bool,
}

impl fmt::Debug for WsByteStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsByteStream")
            .field("unacked_down", &self.unacked_down)
            .field("remote_eof", &self.remote_eof)
            .finish_non_exhaustive()
    }
}

impl WsByteStream {
    /// Connects to `ws_url` (`wss://...`, or loopback `ws://127.0.0.1|localhost|[::1]`), appends
    /// `?ticket=<url_encoded_ticket>`, completes the RFC 6455 HTTP/1.1 `101` upgrade using
    /// `WebPKI` root certificates, and waits for the server's `{"type":"ready"}` control frame.
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Validation`] error on malformed or non-loopback `ws://` URLs, or an
    /// auth/rate-limit/timeout/unavailable [`Error`] if TLS, HTTP upgrade, or server readiness
    /// fails.
    pub fn connect(ws_url: &str, ticket: &str, deadline: Instant) -> Result<Self> {
        let config = tunnel_config(ws_url, proxy_from_env)?;
        Self::connect_with_config(
            (ws_url, ticket, None),
            deadline,
            &config,
            DEFAULT_WS_HEARTBEAT_INTERVAL,
        )
    }

    /// Connects to `ws_url` enforcing scheme and host parity against `api_origin_url` (an
    /// `https://` API origin requires `wss://` on the same bare host; plain `ws://` loopback is
    /// permitted only when `api_origin_url` is `http://` loopback).
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Validation`] error if `ws_url` downgrades `https://` to `ws://` or
    /// points to a different host than `api_origin_url`, or an auth/rate-limit/timeout/unavailable
    /// [`Error`] if TLS, HTTP upgrade, or server readiness fails.
    pub fn connect_for_api(
        ws_url: &str,
        ticket: &str,
        api_origin_url: &str,
        deadline: Instant,
    ) -> Result<Self> {
        let config = tunnel_config(ws_url, proxy_from_env)?;
        Self::connect_with_config(
            (ws_url, ticket, Some(api_origin_url)),
            deadline,
            &config,
            DEFAULT_WS_HEARTBEAT_INTERVAL,
        )
    }

    /// Connects to a guardian unlock WebSocket `ws_url`, enforcing scheme and host parity against
    /// `api_origin_url` while also permitting the dedicated `unlock.<parent>` sibling subdomain
    /// when `api_origin_url` is `https://api.<parent>` (`<parent>` containing `.`).
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Validation`] error if `ws_url` downgrades `https://` to `ws://` or
    /// points to an untrusted host, or an auth/rate-limit/timeout/unavailable [`Error`] if TLS,
    /// HTTP upgrade, or server readiness fails.
    pub fn connect_unlock_for_api(
        ws_url: &str,
        ticket: &str,
        api_origin_url: &str,
        deadline: Instant,
    ) -> Result<Self> {
        let config = tunnel_config(ws_url, proxy_from_env)?;
        Self::connect_with_config_inner(
            (ws_url, ticket, Some(api_origin_url), true, true),
            deadline,
            &config,
            DEFAULT_WS_HEARTBEAT_INTERVAL,
        )
    }

    /// Connects to a VM SSH terminal WebSocket `ws_url` (`POST /api/compute/vms/<vm_id>/ssh-ticket/`),
    /// enforcing scheme and host parity against `api_origin_url` and completing the RFC 6455
    /// HTTP/1.1 `101` upgrade without waiting for a separate `{"type":"ready"}` control frame
    /// (since `TerminalConsumer` streams raw binary SSH bytes directly after upgrade).
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Validation`] error if `ws_url` downgrades `https://` to `ws://` or
    /// points to a different host than `api_origin_url`, or an auth/rate-limit/timeout/unavailable
    /// [`Error`] if TLS or HTTP upgrade fails.
    pub fn connect_terminal_for_api(
        ws_url: &str,
        ticket: &str,
        api_origin_url: &str,
        deadline: Instant,
    ) -> Result<Self> {
        let config = tunnel_config(ws_url, proxy_from_env)?;
        Self::connect_with_config_inner(
            (ws_url, ticket, Some(api_origin_url), false, false),
            deadline,
            &config,
            DEFAULT_WS_HEARTBEAT_INTERVAL,
        )
    }

    /// Connects to a Hermes `agentcore/tunnel.py` L4 `WebSocket` tunnel `ws_url`, enforcing scheme
    /// and host parity against `api_origin_url`, awaiting `{"type":"ready"}`, disabling downlink
    /// `ack` text frames (since `agentcore/tunnel.py` accepts only `{"type":"ping"}` text frames),
    /// and sending `{"type":"ping"}` keepalives every 30 seconds.
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Validation`] error if `ws_url` downgrades `https://` to `ws://` or
    /// points to a different host than `api_origin_url`, or an auth/rate-limit/timeout/unavailable
    /// [`Error`] if TLS, HTTP upgrade, or server readiness fails.
    pub fn connect_hermes_for_api(
        ws_url: &str,
        ticket: &str,
        api_origin_url: &str,
        deadline: Instant,
    ) -> Result<Self> {
        Self::connect_hermes_with_heartbeat(
            ws_url,
            ticket,
            api_origin_url,
            deadline,
            HERMES_WS_HEARTBEAT_INTERVAL,
        )
    }

    /// Connects to a Hermes `WebSocket` tunnel with a custom `heartbeat_interval` for
    /// `{"type":"ping"}` text keepalives.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if URL validation, TCP/TLS connection, HTTP `101` upgrade, or awaiting
    /// `{"type":"ready"}` fails.
    pub fn connect_hermes_with_heartbeat(
        ws_url: &str,
        ticket: &str,
        api_origin_url: &str,
        deadline: Instant,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        let config = tunnel_config(ws_url, proxy_from_env)?;
        let mut stream = Self::connect_with_config_inner(
            (ws_url, ticket, Some(api_origin_url), false, true),
            deadline,
            &config,
            heartbeat_interval,
        )?;
        stream.emit_downlink_acks = false;
        Ok(stream)
    }

    #[cfg(test)]
    pub(crate) fn connect_terminal_with_config(
        (ws_url, ticket, api_origin_url): (&str, &str, Option<&str>),
        deadline: Instant,
        tls_ureq_config: &ureq::config::Config,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        Self::connect_with_config_inner(
            (ws_url, ticket, api_origin_url, false, false),
            deadline,
            tls_ureq_config,
            heartbeat_interval,
        )
    }

    pub(crate) fn connect_with_config(
        (ws_url, ticket, api_origin_url): (&str, &str, Option<&str>),
        deadline: Instant,
        tls_ureq_config: &ureq::config::Config,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        Self::connect_with_config_inner(
            (ws_url, ticket, api_origin_url, false, true),
            deadline,
            tls_ureq_config,
            heartbeat_interval,
        )
    }

    fn connect_with_config_inner(
        (ws_url, ticket, api_origin_url, allow_unlock_sibling, await_ready): (
            &str,
            &str,
            Option<&str>,
            bool,
            bool,
        ),
        deadline: Instant,
        tls_ureq_config: &ureq::config::Config,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        // Every connection, whatever built its config, reaches ureq's rustls connector through
        // here, and ureq takes rustls's process-default provider.
        crate::tls::install_default();
        let parsed =
            parse_ws_url_for_api_inner(ws_url, ticket, api_origin_url, allow_unlock_sibling)?;
        let (transport, raw_sock) = connect_outer(&parsed, deadline, tls_ureq_config)?;
        let mut stream = Self {
            transport,
            raw_sock,
            deadline,
            heartbeat_interval,
            last_activity_sent: Instant::now(),
            raw_read_buf: Vec::new(),
            pending_binary: Vec::new(),
            pending_offset: 0,
            unacked_down: 0,
            emit_downlink_acks: true,
            remote_eof: false,
        };
        stream.perform_ws_upgrade(&parsed)?;
        if await_ready {
            stream.await_server_ready()?;
        }
        Ok(stream)
    }

    /// Updates the overall operation deadline enforced across underlying reads and writes.
    ///
    /// # Errors
    ///
    /// Returns a [`Failure::Timeout`] error if `deadline` has already expired.
    pub fn set_deadline(&mut self, deadline: Instant) -> Result<()> {
        let _left = remaining_deadline(deadline)?;
        self.deadline = deadline;
        Ok(())
    }

    fn arm_write(&self) -> io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("sandbox tunnel write {IO_TIMED_OUT}"),
            ));
        }
        tolerate_disconnected_sockopt(self.raw_sock.set_write_timeout(Some(left)))
    }

    fn perform_ws_upgrade(&mut self, parsed: &ParsedWsUrl) -> Result<()> {
        let mut key_bytes = [0_u8; 16];
        getrandom::getrandom(&mut key_bytes).map_err(ws_random_err)?;
        let sec_ws_key = Base64::encode_string(&key_bytes);
        let expected_accept = compute_ws_accept(&sec_ws_key);

        let request = Zeroizing::new(format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {sec_ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: hipc/{}\r\n\r\n",
            parsed.request_target.as_str(),
            parsed.host_header,
            env!("CARGO_PKG_VERSION"),
        ));
        self.arm_write().map_err(map_upgrade_io_err)?;
        self.transport
            .write_all(request.as_bytes())
            .and_then(|()| self.transport.flush())
            .map_err(map_upgrade_io_err)?;
        self.last_activity_sent = Instant::now();

        let mut buf = Vec::new();
        let mut chunk = [0_u8; 2048];
        let header_end = loop {
            if let Some(pos) = buf
                .windows(4)
                .take(MAX_WS_UPGRADE_HEADER_BYTES + 1)
                .position(|w| w == b"\r\n\r\n")
            {
                break pos;
            }
            if buf.len() > MAX_WS_UPGRADE_HEADER_BYTES {
                return Err(Error::new(
                    Failure::Unavailable,
                    "sandbox tunnel WebSocket upgrade headers exceeded 8 KiB",
                ));
            }
            let left = remaining_deadline(self.deadline)?;
            tolerate_disconnected_sockopt(self.raw_sock.set_read_timeout(Some(left)))
                .map_err(map_upgrade_io_err)?;
            let n = self
                .transport
                .read(&mut chunk)
                .map_err(map_upgrade_io_err)?;
            if n == 0 {
                return Err(Error::new(
                    Failure::Unavailable,
                    "sandbox tunnel closed the connection before completing WebSocket upgrade",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        verify_upgrade_headers(&buf[..header_end], &expected_accept)?;
        self.raw_read_buf.extend_from_slice(&buf[header_end + 4..]);
        Ok(())
    }

    fn await_server_ready(&mut self) -> Result<()> {
        loop {
            let Some((opcode, payload)) = self.read_server_frame().map_err(map_upgrade_io_err)?
            else {
                return Err(Error::new(
                    Failure::Unavailable,
                    "sandbox tunnel closed before sending `ready`",
                )
                .with_hint(
                    "run `hippius sandbox list` to check the sandbox's status, then retry",
                ));
            };
            match opcode {
                OPCODE_TEXT => {
                    let msg: WsControlMessage = serde_json::from_slice(&payload).map_err(|_| {
                        Error::new(
                            Failure::Unavailable,
                            "sandbox tunnel sent malformed JSON before `ready`",
                        )
                    })?;
                    return match msg.kind.as_deref() {
                        Some("ready") => Ok(()),
                        Some("error") => Err(map_tunnel_error_code(
                            msg.code.as_deref().unwrap_or("unknown"),
                        )),
                        other => Err(Error::new(
                            Failure::Unavailable,
                            format!(
                                "sandbox tunnel sent unexpected initial frame `{}` instead of \
                                 `ready`",
                                other.unwrap_or("unknown")
                            ),
                        )),
                    };
                }
                OPCODE_PING => {
                    self.write_masked_frame(OPCODE_PONG, &payload)
                        .and_then(|()| self.maybe_send_idle_ping())
                        .map_err(map_upgrade_io_err)?;
                }
                OPCODE_PONG => {}
                OPCODE_CLOSE => {
                    return Err(Error::new(
                        Failure::Unavailable,
                        "sandbox tunnel closed before becoming `ready`",
                    )
                    .with_hint(
                        "run `hippius sandbox list` to check the sandbox's status, then retry",
                    ));
                }
                other => {
                    return Err(Error::new(
                        Failure::Unavailable,
                        format!(
                            "sandbox tunnel sent unexpected opcode `0x{other:02x}` before `ready`"
                        ),
                    ));
                }
            }
        }
    }

    pub(crate) fn write_masked_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0_u8; 4];
        getrandom::getrandom(&mut mask).map_err(ws_random_io_err)?;
        let len = payload.len();
        let mut frame = Vec::with_capacity(14 + len);
        frame.push(0x80 | (opcode & 0x0f));
        if len <= 125 {
            let len_u8 = u8::try_from(len).expect("len <= 125 fits u8");
            frame.push(0x80 | len_u8);
        } else if let Ok(len_u16) = u16::try_from(len) {
            frame.push(0x80 | 0x7e);
            frame.extend_from_slice(&len_u16.to_be_bytes());
        } else {
            frame.push(0x80 | 0x7f);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[i & 3]);
        }
        self.arm_write()?;
        self.transport.write_all(&frame)?;
        self.transport.flush()?;
        if opcode != OPCODE_PONG {
            self.last_activity_sent = Instant::now();
        }
        Ok(())
    }

    pub(crate) fn maybe_send_idle_ping(&mut self) -> io::Result<()> {
        if Instant::now().saturating_duration_since(self.last_activity_sent)
            >= self.heartbeat_interval
        {
            self.write_masked_frame(OPCODE_TEXT, b"{\"type\":\"ping\"}")?;
        }
        Ok(())
    }

    fn fill_raw_bytes(&mut self, at_frame_boundary: bool) -> io::Result<usize> {
        let mut tmp = [0_u8; 16 * 1024];
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("sandbox tunnel read {IO_TIMED_OUT}"),
                ));
            }
            if at_frame_boundary {
                self.maybe_send_idle_ping()?;
            }
            let elapsed_hb = Instant::now().saturating_duration_since(self.last_activity_sent);
            let rem_hb = self
                .heartbeat_interval
                .saturating_sub(elapsed_hb)
                .max(Duration::from_millis(1));
            let wait = if at_frame_boundary {
                left.min(rem_hb)
            } else {
                left
            };
            tolerate_disconnected_sockopt(self.raw_sock.set_read_timeout(Some(wait)))?;
            match self.transport.read(&mut tmp) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.raw_read_buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(err) => {
                    let is_timeout = matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    );
                    if !is_timeout {
                        return Err(err);
                    }
                    if at_frame_boundary && Instant::now() < self.deadline {
                        self.write_masked_frame(OPCODE_TEXT, b"{\"type\":\"ping\"}")?;
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("sandbox tunnel read {IO_TIMED_OUT}"),
                    ));
                }
            }
        }
    }

    fn ensure_raw_bytes(&mut self, needed: usize, allow_clean_eof: bool) -> io::Result<bool> {
        while self.raw_read_buf.len() < needed {
            let at_boundary = allow_clean_eof && self.raw_read_buf.is_empty();
            let n = self.fill_raw_bytes(at_boundary)?;
            if n == 0 {
                if at_boundary {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sandbox tunnel closed mid-frame",
                ));
            }
        }
        Ok(true)
    }

    pub(crate) fn read_server_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        if !self.ensure_raw_bytes(2, true)? {
            return Ok(None);
        }
        let b0 = self.raw_read_buf[0];
        let b1 = self.raw_read_buf[1];
        let fin = (b0 & 0x80) != 0;
        let rsv = b0 & 0x70;
        let opcode = b0 & 0x0f;
        if rsv != 0 || !fin {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sandbox tunnel sent invalid WebSocket FIN/RSV header bits",
            ));
        }
        if (b1 & 0x80) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sandbox tunnel server sent a masked WebSocket frame",
            ));
        }
        let len7 = (b1 & 0x7f) as usize;
        let (header_len, payload_len) = if len7 <= 125 {
            (2, len7)
        } else if len7 == 126 {
            let _present = self.ensure_raw_bytes(4, false)?;
            let ext = u16::from_be_bytes([self.raw_read_buf[2], self.raw_read_buf[3]]) as usize;
            (4, ext)
        } else {
            let _present = self.ensure_raw_bytes(10, false)?;
            let mut raw_len = [0_u8; 8];
            raw_len.copy_from_slice(&self.raw_read_buf[2..10]);
            let len64 = u64::from_be_bytes(raw_len);
            let ext = usize::try_from(len64).unwrap_or(usize::MAX);
            (10, ext)
        };
        if payload_len > MAX_WS_SERVER_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sandbox tunnel frame length `{payload_len}` exceeds \
                     `{MAX_WS_SERVER_FRAME_BYTES}` bytes"
                ),
            ));
        }
        if opcode >= 0x08 && payload_len > MAX_WS_CONTROL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sandbox tunnel control frame exceeds 125 bytes",
            ));
        }
        let total_len = header_len + payload_len;
        let _present = self.ensure_raw_bytes(total_len, false)?;
        let payload = self.raw_read_buf[header_len..total_len].to_vec();
        self.raw_read_buf.drain(..total_len);
        Ok(Some((opcode, payload)))
    }

    /// Pumps bidirectional raw bytes between `stdin` / `stdout` and this WebSocket binary stream
    /// until either the remote endpoint closes the WebSocket or `stdin` reaches EOF and trailing
    /// server frames drain (`hippius compute vms ssh-proxy`).
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if the WebSocket transport fails, if the server sends an error control
    /// frame or `4xxx` application close code, if reading `stdin` fails, or if writing `stdout`
    /// fails with an error other than [`io::ErrorKind::BrokenPipe`].
    pub fn pump_stdio(
        &mut self,
        stdin: Box<dyn Read + Send>,
        stdout: &mut dyn Write,
    ) -> Result<()> {
        self.pump_stdio_with_timeouts(
            stdin,
            stdout,
            (
                Duration::from_millis(10),
                Duration::from_secs(30),
                Duration::from_secs(2),
            ),
        )
    }

    pub(crate) fn pump_stdio_with_timeouts(
        &mut self,
        mut stdin: Box<dyn Read + Send>,
        stdout: &mut dyn Write,
        (poll_slice, io_timeout, eof_drain): (Duration, Duration, Duration),
    ) -> Result<()> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<StdinMsg>(32);
        drop(std::thread::spawn(move || {
            forward_stdin_loop(&mut *stdin, &tx);
        }));

        let mut stdin_eof_at: Option<Instant> = None;
        loop {
            while stdin_eof_at.is_none() {
                match rx.try_recv() {
                    Ok(StdinMsg::Chunk(chunk)) => {
                        self.deadline = Instant::now() + io_timeout;
                        self.write_masked_frame(OPCODE_BINARY, &chunk)
                            .map_err(map_upgrade_io_err)?;
                    }
                    Ok(StdinMsg::Eof) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        stdin_eof_at = Some(Instant::now());
                    }
                    Ok(StdinMsg::Err(detail)) => {
                        self.send_close_best_effort(io_timeout);
                        return Err(Error::internal(format!(
                            "cannot read local SSH proxy stdin: {detail}"
                        )));
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                }
            }

            match self
                .try_poll_server_frame(poll_slice, io_timeout)
                .map_err(map_upgrade_io_err)?
            {
                PollFrame::Eof => return Ok(()),
                PollFrame::Frame(opcode, payload) => {
                    if let Some(ts) = stdin_eof_at.as_mut() {
                        *ts = Instant::now();
                    }
                    if self.handle_terminal_frame(opcode, &payload, stdout, io_timeout)? {
                        return Ok(());
                    }
                }
                PollFrame::Idle => {
                    if let Some(eof_at) = stdin_eof_at
                        && eof_at.elapsed() >= eof_drain
                    {
                        self.send_close_best_effort(io_timeout);
                        return Ok(());
                    }
                    if Instant::now().saturating_duration_since(self.last_activity_sent)
                        >= self.heartbeat_interval
                    {
                        self.deadline = Instant::now() + io_timeout;
                        self.write_masked_frame(OPCODE_PING, b"")
                            .map_err(map_upgrade_io_err)?;
                    }
                }
            }
        }
    }

    pub(crate) fn try_poll_server_frame(
        &mut self,
        poll_slice: Duration,
        io_timeout: Duration,
    ) -> io::Result<PollFrame> {
        if self.raw_read_buf.is_empty() {
            let mut tmp = [0_u8; 16 * 1024];
            tolerate_disconnected_sockopt(self.raw_sock.set_read_timeout(Some(poll_slice)))?;
            match self.transport.read(&mut tmp) {
                Ok(0) => return Ok(PollFrame::Eof),
                Ok(n) => self.raw_read_buf.extend_from_slice(&tmp[..n]),
                Err(err) => return classify_poll_read_err(err),
            }
        }
        self.deadline = Instant::now() + io_timeout;
        let (opcode, payload) = self
            .read_server_frame()?
            .expect("non-empty raw_read_buf yields a frame or UnexpectedEof");
        Ok(PollFrame::Frame(opcode, payload))
    }

    fn handle_terminal_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        stdout: &mut dyn Write,
        io_timeout: Duration,
    ) -> Result<bool> {
        match opcode {
            OPCODE_BINARY => {
                if !payload.is_empty() && write_stdout_or_broken_pipe(stdout, payload)? {
                    self.send_close_best_effort(io_timeout);
                    return Ok(true);
                }
                Ok(false)
            }
            OPCODE_PING => {
                self.deadline = Instant::now() + io_timeout;
                self.write_masked_frame(OPCODE_PONG, payload)
                    .map_err(map_upgrade_io_err)?;
                Ok(false)
            }
            OPCODE_PONG => Ok(false),
            OPCODE_TEXT => {
                let msg: WsControlMessage = serde_json::from_slice(payload).map_err(|_| {
                    Error::new(
                        Failure::Unavailable,
                        "the SSH WebSocket tunnel sent malformed JSON control frame",
                    )
                })?;
                match msg.kind.as_deref() {
                    Some("closed") => Ok(true),
                    Some("error") => Err(map_terminal_control_error(
                        msg.code.as_deref(),
                        msg.message.as_deref(),
                    )),
                    _ => Ok(false),
                }
            }
            OPCODE_CLOSE => {
                if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    if let Some(err) = map_ws_close_code(code) {
                        return Err(err);
                    }
                }
                self.send_close_best_effort(io_timeout);
                Ok(true)
            }
            other => Err(Error::new(
                Failure::Unavailable,
                format!("the SSH WebSocket tunnel sent unsupported opcode `0x{other:02x}`"),
            )),
        }
    }

    pub(crate) fn send_close_best_effort(&mut self, io_timeout: Duration) {
        self.deadline = Instant::now() + io_timeout;
        drop(self.write_masked_frame(OPCODE_CLOSE, &[0x03, 0xe8]));
    }

    pub(crate) fn arm_io_timeout(&mut self, io_timeout: Duration) {
        self.deadline = Instant::now() + io_timeout;
    }

    pub(crate) fn maybe_send_text_ping(&mut self, io_timeout: Duration) -> io::Result<()> {
        if Instant::now().saturating_duration_since(self.last_activity_sent)
            >= self.heartbeat_interval
        {
            self.deadline = Instant::now() + io_timeout;
            self.write_masked_frame(OPCODE_TEXT, b"{\"type\":\"ping\"}")?;
        }
        Ok(())
    }
}

fn forward_stdin_loop(stdin: &mut dyn Read, tx: &std::sync::mpsc::SyncSender<StdinMsg>) {
    let mut buf = vec![0_u8; MAX_WS_WRITE_CHUNK_BYTES];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => {
                drop(tx.send(StdinMsg::Eof));
                break;
            }
            Ok(n) => {
                if tx.send(StdinMsg::Chunk(buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                drop(tx.send(StdinMsg::Err(err.to_string())));
                break;
            }
        }
    }
}

/// Passes on the result of arming a socket timeout, except an OS `EINVAL`, which it drops.
///
/// macOS refuses every `setsockopt` with `EINVAL` once the socket can neither receive nor
/// send, as after the peer resets the connection (`sosetoptlock` in XNU,
/// <https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/uipc_socket.c#L4749-L4755>);
/// Linux arms it. Bytes the peer sent before the reset stay readable, and a read or write on
/// such a socket returns at once (those bytes, EOF, `ECONNRESET` or `EPIPE`), so it needs no
/// timeout and the next call reports the socket's real state. std's own refusal of a zero
/// duration is also `InvalidInput` but carries no OS code, so it still fails.
///
/// # Errors
///
/// Returns the original error for any failure other than an OS `EINVAL`.
pub fn tolerate_disconnected_sockopt(armed: io::Result<()>) -> io::Result<()> {
    match armed {
        Err(err) if err.kind() == io::ErrorKind::InvalidInput && err.raw_os_error().is_some() => {
            Ok(())
        }
        other => other,
    }
}

fn classify_poll_read_err(err: io::Error) -> io::Result<PollFrame> {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Ok(PollFrame::Idle)
    } else {
        Err(err)
    }
}

fn write_stdout_or_broken_pipe(stdout: &mut dyn Write, payload: &[u8]) -> Result<bool> {
    match stdout.write_all(payload).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(Error::internal(format!(
            "cannot write SSH tunnel bytes to stdout: {err}"
        ))),
    }
}

fn map_terminal_control_error(code: Option<&str>, message: Option<&str>) -> Error {
    if let Some(code) = code.filter(|s| !s.is_empty()) {
        return map_tunnel_error_code(code);
    }
    let detail = message
        .filter(|s| !s.is_empty())
        .unwrap_or("the terminal gateway closed the connection");
    Error::new(
        Failure::Unavailable,
        format!("the VM SSH tunnel failed: {detail}"),
    )
    .with_hint("run `hippius compute vms list` to verify the VM is `running`, then retry")
}

fn map_ws_close_code(code: u16) -> Option<Error> {
    let (failure, detail, hint) = match code {
        4001 => (
            Failure::Auth,
            "the single-use SSH tunnel ticket was rejected or expired (`4001`)",
            "run `hippius compute vms ssh` again to mint a fresh single-use ticket",
        ),
        4003 => (
            Failure::Permission,
            "the SSH tunnel denied access to this VM (`4003`)",
            "check that the account or project holds `vms:operator` access",
        ),
        4004 => (
            Failure::NotFound,
            "the VM was not found on the SSH tunnel (`4004`)",
            "run `hippius compute vms list` to see the account's VMs",
        ),
        4408 => (
            Failure::Timeout,
            "the SSH tunnel closed after prolonged inactivity (`4408`)",
            "run `hippius compute vms ssh` again to open a new session",
        ),
        4409 => (
            Failure::Conflict,
            "the VM is not running or its private overlay address is not ready yet (`4409`)",
            "wait until `hippius compute vms get` shows `running`, then retry",
        ),
        4502 => (
            Failure::Unavailable,
            "the VM SSH gateway is temporarily unavailable (`4502`)",
            "retry in a few seconds, or check `hippius status`",
        ),
        _ => return None,
    };
    Some(Error::new(failure, detail).with_hint(hint))
}

impl Write for WsByteStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = &buf[..buf.len().min(MAX_WS_WRITE_CHUNK_BYTES)];
        self.write_masked_frame(OPCODE_BINARY, chunk)?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.transport.flush()
    }
}

impl Read for WsByteStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending_offset < self.pending_binary.len() {
            let avail = &self.pending_binary[self.pending_offset..];
            let take = avail.len().min(buf.len());
            buf[..take].copy_from_slice(&avail[..take]);
            self.pending_offset += take;
            if self.pending_offset >= self.pending_binary.len() {
                self.pending_binary.clear();
                self.pending_offset = 0;
            }
            return Ok(take);
        }
        if self.remote_eof {
            return Ok(0);
        }
        loop {
            let Some((opcode, payload)) = self.read_server_frame()? else {
                self.remote_eof = true;
                return Ok(0);
            };
            match opcode {
                OPCODE_BINARY => {
                    if payload.is_empty() {
                        continue;
                    }
                    if self.emit_downlink_acks {
                        self.unacked_down = self.unacked_down.saturating_add(payload.len() as u64);
                        if self.unacked_down >= WS_ACK_THRESHOLD_BYTES {
                            let ack =
                                format!("{{\"type\":\"ack\",\"bytes\":{}}}", self.unacked_down);
                            self.write_masked_frame(OPCODE_TEXT, ack.as_bytes())?;
                            self.unacked_down = 0;
                        }
                    }
                    let take = payload.len().min(buf.len());
                    buf[..take].copy_from_slice(&payload[..take]);
                    if take < payload.len() {
                        self.pending_binary = payload;
                        self.pending_offset = take;
                    }
                    return Ok(take);
                }
                OPCODE_TEXT => {
                    let msg: WsControlMessage = serde_json::from_slice(&payload).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sandbox tunnel sent invalid JSON control frame",
                        )
                    })?;
                    match msg.kind.as_deref() {
                        Some("closed") => {
                            self.remote_eof = true;
                            return Ok(0);
                        }
                        Some("error") => {
                            let code = msg.code.as_deref().unwrap_or("unknown");
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!(
                                    "sandbox tunnel error (`{code}`): {}",
                                    tunnel_error_summary(code)
                                ),
                            ));
                        }
                        _ => {}
                    }
                }
                OPCODE_PING => {
                    self.write_masked_frame(OPCODE_PONG, &payload)?;
                    self.maybe_send_idle_ping()?;
                }
                OPCODE_PONG => {}
                OPCODE_CLOSE => {
                    self.remote_eof = true;
                    return Ok(0);
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("sandbox tunnel sent unsupported WebSocket opcode `0x{other:02x}`"),
                    ));
                }
            }
        }
    }
}

/// Computes `Base64(SHA-1(sec_ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` per RFC 6455.
pub fn compute_ws_accept(sec_ws_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_ws_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    Base64::encode_string(sha1.as_ref())
}

/// Validates that `ws_url` and `ticket` satisfy WebSocket scheme and bare-host parity against
/// `api_origin_url` without dialing the network.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `ticket` or `ws_url` is malformed, downgrades
/// `https://` to `ws://`, or points to a different host than `api_origin_url`.
pub fn validate_ws_url_for_api(ws_url: &str, ticket: &str, api_origin_url: &str) -> Result<()> {
    parse_ws_url_for_api_inner(ws_url, ticket, Some(api_origin_url), false).map(drop)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

fn is_allowed_plain_ws_host(bare_host: &str) -> bool {
    bare_host == "127.0.0.1" || bare_host == "::1" || bare_host.eq_ignore_ascii_case("localhost")
}

/// Builds the HTTP/1.1 `GET` request target for `base_path`, preserving any query string while
/// avoiding a duplicate `ticket=` parameter when the server's `ws_url` already includes
/// `?ticket=<encoded_ticket>`.
fn build_ws_request_target(base_path: &str, ticket: &str) -> Zeroizing<String> {
    if let Some((_path_only, query)) = base_path.split_once('?')
        && query
            .split('&')
            .any(|pair| pair.starts_with("ticket=") && pair.len() > "ticket=".len())
    {
        return Zeroizing::new(base_path.to_owned());
    }
    let sep = if base_path.contains('?') { '&' } else { '?' };
    let encoded_ticket = Zeroizing::new(percent_encode(ticket));
    Zeroizing::new(format!(
        "{base_path}{sep}ticket={}",
        encoded_ticket.as_str()
    ))
}

fn parse_ws_url(ws_url: &str, ticket: &str) -> Result<ParsedWsUrl> {
    if ticket.is_empty() || ticket.chars().any(char::is_control) {
        return Err(Error::new(
            Failure::Validation,
            "sandbox tunnel ticket is empty or holds control characters",
        ));
    }
    let redacted_url = without_query_values(ws_url);
    if ws_url.is_empty()
        || ws_url.contains('#')
        || ws_url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid sandbox tunnel URL `{redacted_url}`"),
        ));
    }
    let Some((scheme_raw, rest)) = ws_url.split_once("://") else {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid sandbox tunnel URL `{redacted_url}`: missing scheme"),
        ));
    };
    let use_tls = match scheme_raw.to_ascii_lowercase().as_str() {
        "wss" => true,
        "ws" => false,
        _ => {
            return Err(Error::new(
                Failure::Validation,
                format!("unsupported sandbox tunnel scheme in `{redacted_url}`: expected `wss://`"),
            ));
        }
    };
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid sandbox tunnel authority in `{redacted_url}`"),
        ));
    }
    let default_port = if use_tls { 443 } else { 80 };
    let (bare_host, port, formatted_host) =
        parse_authority(authority, default_port, &redacted_url)?;
    if !use_tls && !is_allowed_plain_ws_host(&bare_host) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing unencrypted `ws://` sandbox tunnel URL `{redacted_url}`; non-loopback \
                 tunnel endpoints must use `wss://`"
            ),
        ));
    }
    let host_header = if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    };
    let base_path = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    let request_target = build_ws_request_target(&base_path, ticket);
    let https_scheme = if use_tls { "https" } else { "http" };
    let origin_uri = format!("{https_scheme}://{host_header}/");
    Ok(ParsedWsUrl {
        use_tls,
        bare_host,
        port,
        host_header,
        request_target,
        origin_uri,
    })
}

fn parse_authority(
    authority: &str,
    default_port: u16,
    redacted_url: &str,
) -> Result<(String, u16, String)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, rest)) = after_open.split_once(']') else {
            return Err(Error::new(
                Failure::Validation,
                format!("unclosed IPv6 literal in sandbox tunnel URL `{redacted_url}`"),
            ));
        };
        if ipv6_host.is_empty() || ipv6_host.parse::<IpAddr>().is_err() {
            return Err(Error::new(
                Failure::Validation,
                format!("invalid IPv6 literal in sandbox tunnel URL `{redacted_url}`"),
            ));
        }
        let port = parse_optional_port(rest, default_port, redacted_url)?;
        return Ok((ipv6_host.to_owned(), port, format!("[{ipv6_host}]")));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h,
            parse_optional_port(&format!(":{p}"), default_port, redacted_url)?,
        ),
        _ => (authority, default_port),
    };
    if host.is_empty() || host.contains(':') {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid host in sandbox tunnel URL `{redacted_url}`"),
        ));
    }
    Ok((host.to_owned(), port, host.to_owned()))
}

fn parse_optional_port(rest: &str, default_port: u16, redacted_url: &str) -> Result<u16> {
    if rest.is_empty() {
        return Ok(default_port);
    }
    let Some(digits) = rest.strip_prefix(':') else {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid port in sandbox tunnel URL `{redacted_url}`"),
        ));
    };
    match digits.parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(Error::new(
            Failure::Validation,
            format!("invalid port in sandbox tunnel URL `{redacted_url}`"),
        )),
    }
}

fn is_allowed_https_ws_host(
    ws_bare_host: &str,
    api_bare_host: &str,
    allow_unlock_sibling: bool,
) -> bool {
    if ws_bare_host.eq_ignore_ascii_case(api_bare_host) {
        return true;
    }
    if allow_unlock_sibling
        && api_bare_host.len() > 4
        && api_bare_host.as_bytes()[..4].eq_ignore_ascii_case(b"api.")
    {
        let parent = &api_bare_host[4..];
        if parent.contains('.') && !parent.starts_with('.') && !parent.ends_with('.') {
            return ws_bare_host.eq_ignore_ascii_case(&format!("unlock.{parent}"));
        }
    }
    false
}

#[cfg(test)]
fn parse_ws_url_for_api(
    ws_url: &str,
    ticket: &str,
    api_origin_url: Option<&str>,
) -> Result<ParsedWsUrl> {
    parse_ws_url_for_api_inner(ws_url, ticket, api_origin_url, false)
}

fn parse_ws_url_for_api_inner(
    ws_url: &str,
    ticket: &str,
    api_origin_url: Option<&str>,
    allow_unlock_sibling: bool,
) -> Result<ParsedWsUrl> {
    let parsed = parse_ws_url(ws_url, ticket)?;
    let Some(api_origin) = api_origin_url else {
        return Ok(parsed);
    };
    let redacted_api = without_query_values(api_origin);
    let Some((api_scheme, api_rest)) = api_origin.split_once("://") else {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid API origin URL `{redacted_api}`"),
        ));
    };
    let split = api_rest.find(['/', '?']).unwrap_or(api_rest.len());
    let api_authority = &api_rest[..split];
    let (api_bare_host, _, _) = parse_authority(api_authority, 443, &redacted_api)?;
    if api_scheme.eq_ignore_ascii_case("https") {
        if !parsed.use_tls {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "refusing `ws://` sandbox tunnel downgrade for `https://` API origin \
                     `{redacted_api}`; expected `wss://`"
                ),
            ));
        }
        if !is_allowed_https_ws_host(&parsed.bare_host, &api_bare_host, allow_unlock_sibling) {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "sandbox tunnel host `{}` does not match configured API host `{api_bare_host}`",
                    parsed.bare_host
                ),
            ));
        }
        return Ok(parsed);
    }
    if api_scheme.eq_ignore_ascii_case("http")
        && is_allowed_plain_ws_host(&api_bare_host)
        && is_allowed_plain_ws_host(&parsed.bare_host)
    {
        return Ok(parsed);
    }
    Err(Error::new(
        Failure::Validation,
        format!("refusing sandbox tunnel URL incompatible with API origin `{redacted_api}`"),
    ))
}

fn validate_resolved_addrs(addrs: &[SocketAddr], use_tls: bool, bare_host: &str) -> Result<()> {
    if addrs.is_empty() {
        return Err(Error::new(
            Failure::Unavailable,
            format!("sandbox tunnel host `{bare_host}` resolved to no socket addresses"),
        ));
    }
    if !use_tls && let Some(bad) = addrs.iter().find(|a| !a.ip().is_loopback()) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing unencrypted `ws://` sandbox tunnel to non-loopback address `{}`",
                bad.ip()
            ),
        ));
    }
    Ok(())
}

/// Connects to the first of `addrs` that answers; `target` names what is dialed in an error.
fn connect_first_reachable(
    addrs: &[SocketAddr],
    deadline: Instant,
    target: &str,
) -> Result<TcpStream> {
    let mut last_detail = "no reachable address".to_owned();
    for (idx, addr) in addrs.iter().enumerate() {
        let left = remaining_deadline(deadline)?;
        let rem_addrs = u32::try_from(addrs.len() - idx).unwrap_or(1);
        let attempt = (left / rem_addrs).max(Duration::from_millis(50)).min(left);
        match TcpStream::connect_timeout(addr, attempt) {
            Ok(sock) => return Ok(sock),
            Err(err) => last_detail = err.to_string(),
        }
    }
    Err(Error::new(
        Failure::Unavailable,
        format!("cannot connect to {target}: {last_detail}"),
    ))
}

/// Dials the first of `addrs` that answers and arms both timeouts with the time left. Returns
/// the socket and a second handle to it, through which the reader sets its timeouts.
fn dial(addrs: &[SocketAddr], deadline: Instant, target: &str) -> Result<(TcpStream, TcpStream)> {
    let sock = connect_first_reachable(addrs, deadline, target)?;
    drop(sock.set_nodelay(true));
    let raw_sock = sock.try_clone().map_err(map_upgrade_io_err)?;
    let left = remaining_deadline(deadline)?;
    tolerate_disconnected_sockopt(raw_sock.set_read_timeout(Some(left)))
        .and_then(|()| tolerate_disconnected_sockopt(raw_sock.set_write_timeout(Some(left))))
        .map_err(map_upgrade_io_err)?;
    Ok((sock, raw_sock))
}

fn dial_tunnel_host(parsed: &ParsedWsUrl, deadline: Instant) -> Result<(TcpStream, TcpStream)> {
    let resolved: Vec<SocketAddr> = (parsed.bare_host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|err| {
            Error::new(
                Failure::Unavailable,
                format!(
                    "cannot resolve sandbox tunnel host `{}`: {err}",
                    parsed.bare_host
                ),
            )
        })?
        .collect();
    validate_resolved_addrs(&resolved, parsed.use_tls, &parsed.bare_host)?;
    let target = format!("sandbox tunnel at `{}`", parsed.host_header);
    dial(&resolved, deadline, &target)
}

/// The settings of the tunnel connection to `ws_url`: the proxy the API client uses for an
/// `https` origin, `NO_PROXY` included, and its user agent on the proxy's `CONNECT`. A loopback
/// `ws://` URL goes direct, so `proxy_from_env` is not asked for one.
///
/// # Errors
///
/// `usage` when a proxy variable names a proxy `hippius` does not use, as [`proxy_from_env`] says.
fn tunnel_config(
    ws_url: &str,
    proxy_from_env: impl FnOnce() -> Result<Option<ureq::Proxy>>,
) -> Result<ureq::config::Config> {
    let is_plain = ws_url
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("ws://"));
    let proxy = if is_plain { None } else { proxy_from_env()? };
    Ok(ureq::config::Config::builder()
        .proxy(proxy)
        .user_agent(concat!("hipc/", env!("CARGO_PKG_VERSION")))
        .build())
}

/// Opens the connection the WebSocket runs on. A `wss://` URL goes through the proxy `config`
/// names, unless its `NO_PROXY` exempts the host; a `ws://` one is loopback and goes direct, as
/// the API client does with a plain `http` origin.
fn connect_outer(
    parsed: &ParsedWsUrl,
    deadline: Instant,
    config: &ureq::config::Config,
) -> Result<(OuterIo, TcpStream)> {
    if !parsed.use_tls {
        let (sock, raw_sock) = dial_tunnel_host(parsed, deadline)?;
        return Ok((OuterIo::Plain(sock), raw_sock));
    }
    let uri = tls_uri(&parsed.origin_uri)?;
    let proxied = connect_through_proxy(&uri, deadline, config)?;
    let (transport, raw_sock) = if let Some(proxied) = proxied {
        proxied
    } else {
        let (sock, raw_sock) = dial_tunnel_host(parsed, deadline)?;
        (RawTcpTransport::new(sock).boxed(), raw_sock)
    };
    let tls_adapter = wrap_ureq_rustls(transport, &uri, config)?;
    Ok((OuterIo::Tls(Box::new(tls_adapter)), raw_sock))
}

/// What the proxy's dial came to, left by the connector chain for [`connect_through_proxy`]:
/// the second handle to the socket, or the error `ureq` cannot carry.
type Dialed = Arc<Mutex<Option<Result<TcpStream>>>>;

/// Opens a `CONNECT` tunnel to `uri` through the proxy of `config`, or returns `None` when it
/// names none or its `NO_PROXY` exempts the host. `ureq`'s own connector decides that and speaks
/// to the proxy, as it does for the API client; only the dial is ours, since the reader needs a
/// handle to the socket.
fn connect_through_proxy(
    uri: &ureq::http::Uri,
    deadline: Instant,
    config: &ureq::config::Config,
) -> Result<Option<(Box<dyn Transport>, TcpStream)>> {
    let dialed = Dialed::default();
    let run_connector = {
        let dialed = Arc::clone(&dialed);
        move |details: &ConnectionDetails<'_>| {
            // Host and port only: the proxy's URL can hold a password.
            let host = details.uri.host().unwrap_or_default();
            let result = dial(&details.addrs, deadline, &format!("the proxy `{host}`"));
            let (sock, raw_sock) = match result {
                Ok((sock, raw_sock)) => (Some(sock), Ok(raw_sock)),
                Err(err) => (None, Err(err)),
            };
            *dialed.lock().unwrap_or_else(PoisonError::into_inner) = Some(raw_sock);
            let sock = sock.ok_or(ureq::Error::ConnectionFailed)?;
            // TLS to the proxy itself, when its URL is `https`.
            RustlsConnector::default()
                .connect(details, Some(RawTcpTransport::new(sock)))?
                .map(Transport::boxed)
                .ok_or(ureq::Error::ConnectionFailed)
        }
    };
    let connected = with_details(uri, config, Arc::new(run_connector), |details| {
        ConnectProxyConnector::default().connect(details, None::<()>)
    });
    let dialed = dialed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .transpose()?;
    Ok(connected.map_err(map_proxy_err)?.map(|transport| {
        let raw_sock = dialed.expect("a proxied connection runs the connector, which dials");
        (transport.boxed(), raw_sock)
    }))
}

fn tls_uri(origin_uri: &str) -> Result<ureq::http::Uri> {
    origin_uri.try_into().map_err(|err| {
        Error::new(
            Failure::Validation,
            format!("invalid sandbox tunnel TLS URI: {err}"),
        )
    })
}

fn unused_run_connector(
    _details: &ConnectionDetails<'_>,
) -> std::result::Result<Box<dyn Transport>, ureq::Error> {
    Err(ureq::Error::ConnectionFailed)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "matches ureq ConnectionDetails::register_shutdown signature"
)]
fn noop_register_shutdown(
    _handle: Weak<dyn ShutdownHandle>,
) -> std::result::Result<(), ureq::Error> {
    Ok(())
}

/// How `ureq` opens a connection to a proxy (`ConnectionDetails::run_connector`).
type RunConnector = dyn Fn(&ConnectionDetails<'_>) -> std::result::Result<Box<dyn Transport>, ureq::Error>
    + Send
    + Sync;

/// Runs `connect`, one of `ureq`'s connectors, for a connection to `uri`. No address of `uri` is
/// given: a TLS connector takes none, and a `CONNECT` proxy resolves the host itself.
fn with_details<R>(
    uri: &ureq::http::Uri,
    config: &ureq::config::Config,
    run_connector: Arc<RunConnector>,
    connect: impl FnOnce(&ConnectionDetails<'_>) -> R,
) -> R {
    connect(&ConnectionDetails {
        uri,
        addrs: ResolvedSocketAddrs::from_fn(|_| (Ipv4Addr::UNSPECIFIED, 0).into()),
        config,
        request_level: false,
        resolver: &DefaultResolver::default(),
        now: UreqInstant::now(),
        timeout: NextTimeout::default(),
        current_time: Arc::new(UreqInstant::now),
        run_connector,
        register_shutdown: Arc::new(noop_register_shutdown),
    })
}

fn wrap_ureq_rustls(
    transport: Box<dyn Transport>,
    uri: &ureq::http::Uri,
    config: &ureq::config::Config,
) -> Result<TransportAdapter> {
    let connected = with_details(uri, config, Arc::new(unused_run_connector), |details| {
        RustlsConnector::default().connect(details, Some(transport))
    });
    match connected {
        Ok(Some(Either::B(tls_transport))) => Ok(TransportAdapter::new(
            tls_transport.boxed(),
            Arc::new(UreqInstant::now),
        )),
        Ok(Some(Either::A(_)) | None) => Err(Error::new(
            Failure::Unavailable,
            "sandbox tunnel failed to negotiate outer TLS",
        )),
        Err(err) => Err(map_outer_tls_err(err)),
    }
}

/// The error of a proxy that did not open the tunnel. `ureq`'s text for it names the answer's
/// status, never the proxy's URL.
fn map_proxy_err(err: ureq::Error) -> Error {
    let error = match err {
        ureq::Error::Io(io_err) => map_upgrade_io_err(io_err),
        other => Error::new(
            Failure::Unavailable,
            format!("the proxy did not open a connection for the sandbox tunnel: {other}"),
        ),
    };
    error.with_hint(
        "allow `CONNECT` to the host of the tunnel on its port in the proxy, or exempt the host with \
         `NO_PROXY` if this machine can reach it directly",
    )
}

fn map_outer_tls_err(err: ureq::Error) -> Error {
    match err {
        ureq::Error::Io(io_err) => map_upgrade_io_err(io_err),
        other => Error::new(
            Failure::Unavailable,
            format!("sandbox tunnel outer TLS handshake failed: {other}"),
        ),
    }
}

fn verify_upgrade_headers(head_bytes: &[u8], expected_accept: &str) -> Result<()> {
    let head = std::str::from_utf8(head_bytes).map_err(|_| {
        Error::new(
            Failure::Unavailable,
            "sandbox tunnel WebSocket upgrade response headers are not UTF-8",
        )
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let code_str = status_line.split(' ').nth(1).unwrap_or_default();
    let status: u16 = match (status_line.starts_with("HTTP/1.1 "), code_str.parse()) {
        (true, Ok(code)) if code_str.len() == 3 && (100..600).contains(&code) => code,
        _ => {
            return Err(Error::new(
                Failure::Unavailable,
                format!("malformed HTTP upgrade status from sandbox tunnel: {status_line:?}"),
            ));
        }
    };
    if status != 101 {
        return Err(map_upgrade_status_error(status));
    }
    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut accept_ok = false;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            return Err(Error::new(
                Failure::Unavailable,
                "malformed HTTP header in sandbox tunnel upgrade response",
            ));
        };
        let key = name.trim();
        let value = val.trim();
        if key.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            has_upgrade = true;
        } else if key.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            has_connection_upgrade = true;
        } else if key.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_ok = ct_eq_bytes(value.as_bytes(), expected_accept.as_bytes());
        }
    }
    if !has_upgrade || !has_connection_upgrade {
        return Err(Error::new(
            Failure::Unavailable,
            "sandbox tunnel `101` response is missing `Upgrade: websocket` or `Connection: Upgrade`",
        ));
    }
    if !accept_ok {
        return Err(Error::new(
            Failure::Unavailable,
            "sandbox tunnel `101` response carried an invalid `Sec-WebSocket-Accept` digest",
        ));
    }
    Ok(())
}

fn map_upgrade_status_error(status: u16) -> Error {
    let (failure, hint) = match status {
        401 => (
            Failure::Auth,
            "run the sandbox command again to request a fresh single-use tunnel ticket",
        ),
        403 => (
            Failure::Permission,
            "check `hippius sandbox get` and verify the token has `sandbox` access",
        ),
        404 => (
            Failure::NotFound,
            "run `hippius sandbox list` to check whether the sandbox still exists",
        ),
        429 => (
            Failure::RateLimited,
            "wait for active sandbox tunnel sessions to finish, then retry",
        ),
        400 | 410 | 422 => (
            Failure::Validation,
            "run `hippius sandbox list` to check whether the sandbox is still `ready`",
        ),
        _ => (
            Failure::Unavailable,
            "retry the sandbox command, or check `hippius status` if the tunnel bridge is unavailable",
        ),
    };
    Error::new(
        failure,
        format!("sandbox tunnel rejected WebSocket upgrade with HTTP `{status}`"),
    )
    .with_hint(hint)
}

/// Maps a bridge `{"type":"error","code":"..."}` frame to a typed [`Error`] with an actionable
/// hint.
pub fn map_tunnel_error_code(code: &str) -> Error {
    let summary = tunnel_error_summary(code);
    let (failure, hint) = match code {
        "unreachable" => (
            Failure::Unavailable,
            "run `hippius sandbox list` to verify the sandbox is still `ready`, then retry",
        ),
        "not-ready" => (
            Failure::Validation,
            "wait until `hippius sandbox get` reports status `ready`, then retry",
        ),
        "too-many" => (
            Failure::RateLimited,
            "wait for another active command on this sandbox to finish, then retry",
        ),
        "revoked" => (
            Failure::Auth,
            "run the sandbox command again to mint a fresh single-use tunnel ticket",
        ),
        "idle" => (
            Failure::Timeout,
            "run the sandbox command again to open a new tunnel session",
        ),
        "session-limit" => (
            Failure::Timeout,
            "run a new command to open a fresh tunnel session",
        ),
        "overflow" => (
            Failure::Unavailable,
            "retry the sandbox command; flow-control window limits were exceeded",
        ),
        _ => (
            Failure::Unavailable,
            "run `hippius sandbox list` to check the sandbox's status, then retry",
        ),
    };
    Error::new(
        failure,
        format!("sandbox tunnel failed (`{code}`): {summary}"),
    )
    .with_hint(hint)
}

pub(crate) fn tunnel_error_summary(code: &str) -> &'static str {
    match code {
        "unreachable" => "the tunnel bridge could not reach the sandbox guest agent",
        "not-ready" => "the sandbox is not in `ready` state",
        "too-many" => "too many concurrent tunnel sessions are open for this sandbox",
        "revoked" => "the single-use tunnel ticket expired or was already used",
        "idle" => "the tunnel session closed after prolonged inactivity",
        "overflow" => "the tunnel flow-control window overflowed",
        "session-limit" => "the tunnel session reached its maximum duration",
        _ => "the tunnel bridge closed the session",
    }
}

fn remaining_deadline(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Error::new(
            Failure::Timeout,
            format!("sandbox tunnel connection {IO_TIMED_OUT}"),
        ));
    }
    Ok(left)
}

fn ws_random_err(err: getrandom::Error) -> Error {
    Error::internal(format!("cannot generate WebSocket key randomness: {err}"))
}

fn ws_random_io_err(err: getrandom::Error) -> io::Error {
    io::Error::other(format!("cannot generate WebSocket frame mask: {err}"))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_upgrade_io_err(err: io::Error) -> Error {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Error::new(
            Failure::Timeout,
            format!("sandbox tunnel connection {IO_TIMED_OUT}"),
        )
    } else {
        Error::new(
            Failure::Unavailable,
            format!("sandbox tunnel connection failed: {err}"),
        )
    }
}

#[cfg(test)]
mod tests;
