//! End-to-end TLS 1.3 stream encryption and full-duplex TCP splicing over the `agentcore/tunnel.py`
//! binary `WebSocket` relay for `hippius hermes tunnel`.
//!
//! Each local connection accepted by `hippius hermes tunnel` opens a single-use `WebSocket`
//! tunnel (`{"type":"ready"}` handshake + 30-second `{"type":"ping"}` text keepalives, with zero
//! `ack` text frames), negotiates TLS 1.3 directly with `hermes-gate` (`:443` inside the SEV-SNP
//! CVM), and splices raw HTTP/1.1 or `WebSocket` bytes bidirectionally so neither
//! `hippius-backend` nor `agentcore-bridge` ever sees plaintext.

#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ProtocolVersion, SignatureScheme,
};
use serde::Deserialize;

use crate::app_verify::amd::ct_eq;
use crate::app_verify::der::parse_x509;
use crate::app_verify::owner::decode_hex32_lower;
use crate::app_verify::ratls::{inspect_leaf, spki_sha256};
use crate::error::{Error, Failure, Result};
use crate::sandbox::map_tunnel_error_code;
use crate::sandbox::ws_tunnel::{
    MAX_WS_WRITE_CHUNK_BYTES, OPCODE_BINARY, OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT,
    PollFrame, WsByteStream,
};

/// Default SNI server name offered on the inner TLS 1.3 handshake to `hermes-gate`.
pub const HERMES_TLS_SERVER_NAME: &str = "hermes.local";

/// Poll slice for non-blocking `WebSocket` frame reads during full-duplex splicing (`5ms`).
const DEFAULT_POLL_SLICE: Duration = Duration::from_millis(5);

/// Per-frame socket read/write timeout once a frame or TLS write is in flight (`30s`).
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Trailing drain window after the local TCP caller closes its write half (`500ms`).
const DEFAULT_EOF_DRAIN: Duration = Duration::from_millis(500);

/// Local TCP read chunk size (`16 KiB`, matching one TLS 1.3 record).
const LOCAL_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Timing parameters for [`splice_hermes_tls_stream_with_timings`].
#[derive(Debug, Clone, Copy)]
pub struct HermesSpliceTimings {
    /// Non-blocking `WebSocket` poll slice between local-channel checks.
    pub poll_slice: Duration,
    /// Socket read/write timeout for active `WebSocket` frames.
    pub io_timeout: Duration,
    /// Drain window after local TCP half-close (`EOF`).
    pub eof_drain: Duration,
}

impl Default for HermesSpliceTimings {
    fn default() -> Self {
        Self {
            poll_slice: DEFAULT_POLL_SLICE,
            io_timeout: DEFAULT_IO_TIMEOUT,
            eof_drain: DEFAULT_EOF_DRAIN,
        }
    }
}

/// Byte counters transferred across one completed [`splice_hermes_tls_stream`] session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HermesSpliceStats {
    /// Plaintext bytes read from the local caller and encrypted to `hermes-gate`.
    pub bytes_up: u64,
    /// Plaintext bytes decrypted from `hermes-gate` and written to the local caller.
    pub bytes_down: u64,
}

#[derive(Debug, Default, Deserialize)]
struct TunnelControlFrame {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

enum LocalChunk {
    Data(Vec<u8>),
    Eof,
    Err,
}

/// Parses an optional 64-character lowercase (or uppercase) hex SHA-256 `SubjectPublicKeyInfo`
/// pin into 32 bytes.
///
/// # Errors
///
/// Returns a `usage` [`Error`] if `hex_str` is not 64 ASCII hex digits.
pub fn parse_spki_pin_hex(hex_str: &str, flag_or_field: &str) -> Result<[u8; 32]> {
    let lower = hex_str.trim().to_ascii_lowercase();
    decode_hex32_lower(&lower).ok_or_else(|| {
        Error::usage(
            format!(
                "`{flag_or_field}` must be a 64-character hexadecimal SHA-256 digest of the \
                 `hermes-gate` TLS public key"
            ),
            format!("pass `{flag_or_field}` 64 hex characters (`0-9`, `a-f`)"),
        )
    })
}

/// Custom TLS 1.3 `ServerCertVerifier` for the authenticated instance tunnel to `hermes-gate`
/// (`:443` inside the SEV-SNP CVM).
///
/// Enforces TLS 1.3 exclusively, validates X.509 end-entity structure and `webpki` SPKI agreement
/// (plus X.509 self-signature when self-signed), optionally pins the leaf SPKI SHA-256 in constant
/// time, and verifies the TLS 1.3 `CertificateVerify` handshake signature against the leaf SPKI.
#[derive(Debug)]
pub struct HermesGateTlsVerifier {
    algs: WebPkiSupportedAlgorithms,
    expected_spki_sha256: Option<[u8; 32]>,
}

impl HermesGateTlsVerifier {
    /// Creates a new [`HermesGateTlsVerifier`] with optional constant-time leaf SPKI SHA-256
    /// pinning.
    pub const fn new(
        algs: WebPkiSupportedAlgorithms,
        expected_spki_sha256: Option<[u8; 32]>,
    ) -> Self {
        Self {
            algs,
            expected_spki_sha256,
        }
    }
}

impl ServerCertVerifier for HermesGateTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let leaf_spki_sha = if intermediates.is_empty() {
            let leaf = inspect_leaf(end_entity.as_ref(), &self.algs)
                .map_err(|e| rustls::Error::General(format!("hermes-gate TLS: {e}")))?;
            leaf.spki_sha256
        } else {
            validate_non_self_signed_leaf(end_entity)?
        };
        if let Some(expected) = &self.expected_spki_sha256
            && !ct_eq(&leaf_spki_sha, expected)
        {
            return Err(rustls::Error::General(
                "hermes-gate TLS: server leaf SPKI SHA-256 does not match pinned digest".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "hermes-gate TLS: TLS 1.2 is refused; TLS 1.3 is required".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let parsed = parse_x509(cert.as_ref())
            .map_err(|e| rustls::Error::General(format!("hermes-gate TLS leaf SPKI: {e}")))?;
        let spki = SubjectPublicKeyInfoDer::from(parsed.spki_raw);
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn validate_non_self_signed_leaf(
    end_entity: &CertificateDer<'_>,
) -> std::result::Result<[u8; 32], rustls::Error> {
    let parsed = parse_x509(end_entity.as_ref())
        .map_err(|e| rustls::Error::General(format!("hermes-gate TLS: {e}")))?;
    if parsed.is_ca {
        return Err(rustls::Error::General(
            "hermes-gate TLS: server certificate is a CA, not an end-entity".to_owned(),
        ));
    }
    let ee = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|e| rustls::Error::General(format!("hermes-gate TLS webpki: {e:?}")))?;
    if ee.subject_public_key_info().as_ref() != parsed.spki_raw {
        return Err(rustls::Error::General(
            "hermes-gate TLS: certificate parsers disagree on SubjectPublicKeyInfo".to_owned(),
        ));
    }
    Ok(spki_sha256(parsed.spki_raw))
}

/// Builds the `rustls` TLS 1.3 [`ClientConfig`] for `hermes-gate` over the instance tunnel:
/// `ring` provider, TLS 1.3 only, [`HermesGateTlsVerifier`], no resumption, and no 0-RTT early
/// data.
pub fn hermes_tls_client_config(expected_spki_sha256: Option<[u8; 32]>) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(HermesGateTlsVerifier::new(algs, expected_spki_sha256));
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Arc::new(cfg)
}

/// Establishes TLS 1.3 with `hermes-gate` over `ws` (which has already completed its `101`
/// upgrade and received `{"type":"ready"}`) and splices raw HTTP/1.1 or `WebSocket` bytes
/// bidirectionally with `local_tcp` using default timings.
///
/// # Errors
///
/// Returns an [`Error`] if the inner TLS 1.3 handshake fails or if the `WebSocket` tunnel reports
/// an application error frame.
pub fn splice_hermes_tls_stream(
    local_tcp: TcpStream,
    ws: &mut WsByteStream,
    tls_config: Arc<ClientConfig>,
) -> Result<HermesSpliceStats> {
    splice_hermes_tls_stream_with_timings(local_tcp, ws, tls_config, HermesSpliceTimings::default())
}

/// Establishes TLS 1.3 with `hermes-gate` over `ws` and splices bytes bidirectionally with
/// `local_tcp` using explicit [`HermesSpliceTimings`].
///
/// # Errors
///
/// Returns an [`Error`] if the inner TLS 1.3 handshake fails or if the `WebSocket` tunnel reports
/// an application error frame.
pub fn splice_hermes_tls_stream_with_timings(
    local_tcp: TcpStream,
    ws: &mut WsByteStream,
    tls_config: Arc<ClientConfig>,
    timings: HermesSpliceTimings,
) -> Result<HermesSpliceStats> {
    drop(local_tcp.set_nodelay(true));
    let server_name =
        ServerName::try_from(HERMES_TLS_SERVER_NAME).expect("static DNS name is valid");
    let mut tls_conn = ClientConnection::new(tls_config, server_name)
        .map_err(|e| Error::internal(format!("cannot initialize TLS 1.3 client state: {e}")))?;

    complete_tls13_handshake(&mut tls_conn, ws, timings.io_timeout)?;

    let mut local_reader = local_tcp.try_clone().map_err(|e| {
        Error::new(
            Failure::Unavailable,
            format!("cannot clone local tunnel socket: {e}"),
        )
    })?;
    let mut local_writer = local_tcp;
    let (tx, rx) = sync_channel::<LocalChunk>(32);

    std::thread::scope(|scope| {
        drop(scope.spawn(move || {
            read_local_socket_loop(&mut local_reader, &tx);
        }));
        let res = pump_bidirectional(&mut local_writer, &rx, &mut tls_conn, ws, timings);
        drop(local_writer.shutdown(Shutdown::Both));
        res
    })
}

fn complete_tls13_handshake(
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    io_timeout: Duration,
) -> Result<()> {
    ws.arm_io_timeout(io_timeout);
    while tls_conn.is_handshaking() {
        let _io = tls_conn.complete_io(ws).map_err(|err| {
            Error::new(
                Failure::Validation,
                format!("hermes-gate TLS 1.3 handshake over tunnel failed: {err}"),
            )
        })?;
    }
    if tls_conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(Error::new(
            Failure::Validation,
            "hermes-gate tunnel did not negotiate TLS 1.3",
        ));
    }
    flush_tls_to_ws(tls_conn, ws, io_timeout)
}

fn read_local_socket_loop(reader: &mut TcpStream, tx: &SyncSender<LocalChunk>) {
    let mut buf = [0_u8; LOCAL_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                drop(tx.send(LocalChunk::Eof));
                break;
            }
            Ok(n) => {
                if tx.send(LocalChunk::Data(buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                drop(tx.send(LocalChunk::Err));
                break;
            }
        }
    }
}

fn pump_bidirectional(
    local_writer: &mut TcpStream,
    rx: &Receiver<LocalChunk>,
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    timings: HermesSpliceTimings,
) -> Result<HermesSpliceStats> {
    let mut stats = HermesSpliceStats::default();
    let mut local_eof_at: Option<Instant> = None;

    loop {
        if drain_local_uplink(
            rx,
            tls_conn,
            ws,
            (&mut stats, &mut local_eof_at),
            timings.io_timeout,
        )? {
            return Ok(stats);
        }

        let polled = ws
            .try_poll_server_frame(timings.poll_slice, timings.io_timeout)
            .map_err(|e| {
                Error::new(
                    Failure::Unavailable,
                    format!("the Hermes WebSocket tunnel read failed: {e}"),
                )
            })?;

        match polled {
            PollFrame::Eof => return Ok(stats),
            PollFrame::Frame(opcode, payload) => {
                if let Some(ts) = local_eof_at.as_mut() {
                    *ts = Instant::now();
                }
                if handle_server_ws_frame(
                    (opcode, &payload),
                    local_writer,
                    tls_conn,
                    ws,
                    (&mut stats, timings.io_timeout),
                )? {
                    return Ok(stats);
                }
            }
            PollFrame::Idle => {
                if let Some(eof_at) = local_eof_at
                    && eof_at.elapsed() >= timings.eof_drain
                {
                    ws.send_close_best_effort(timings.io_timeout);
                    return Ok(stats);
                }
                ws.maybe_send_text_ping(timings.io_timeout).map_err(|e| {
                    Error::new(
                        Failure::Unavailable,
                        format!("the Hermes WebSocket keepalive ping failed: {e}"),
                    )
                })?;
            }
        }
    }
}

fn drain_local_uplink(
    rx: &Receiver<LocalChunk>,
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    (stats, local_eof_at): (&mut HermesSpliceStats, &mut Option<Instant>),
    io_timeout: Duration,
) -> Result<bool> {
    while local_eof_at.is_none() {
        match rx.try_recv() {
            Ok(LocalChunk::Data(chunk)) => {
                tls_conn.writer().write_all(&chunk).map_err(|e| {
                    Error::internal(format!("the TLS 1.3 buffer write failed: {e}"))
                })?;
                stats.bytes_up = stats.bytes_up.saturating_add(chunk.len() as u64);
                flush_tls_to_ws(tls_conn, ws, io_timeout)?;
            }
            Ok(LocalChunk::Eof) | Err(TryRecvError::Disconnected) => {
                tls_conn.send_close_notify();
                flush_tls_to_ws(tls_conn, ws, io_timeout)?;
                *local_eof_at = Some(Instant::now());
            }
            Ok(LocalChunk::Err) => {
                ws.send_close_best_effort(io_timeout);
                return Ok(true);
            }
            Err(TryRecvError::Empty) => break,
        }
    }
    Ok(false)
}

fn flush_tls_to_ws(
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    io_timeout: Duration,
) -> Result<()> {
    while tls_conn.wants_write() {
        let mut encrypted = Vec::with_capacity(16 * 1024 + 512);
        tls_conn
            .write_tls(&mut encrypted)
            .map_err(|e| Error::internal(format!("the TLS 1.3 record encode failed: {e}")))?;
        for chunk in encrypted.chunks(MAX_WS_WRITE_CHUNK_BYTES) {
            if !chunk.is_empty() {
                ws.arm_io_timeout(io_timeout);
                ws.write_masked_frame(OPCODE_BINARY, chunk).map_err(|e| {
                    Error::new(
                        Failure::Unavailable,
                        format!("the Hermes WebSocket binary write failed: {e}"),
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn handle_server_ws_frame(
    (opcode, payload): (u8, &[u8]),
    local_writer: &mut TcpStream,
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    (stats, io_timeout): (&mut HermesSpliceStats, Duration),
) -> Result<bool> {
    match opcode {
        OPCODE_BINARY => {
            handle_binary_tls_frame(payload, local_writer, tls_conn, ws, (stats, io_timeout))
        }
        OPCODE_PING => {
            ws.arm_io_timeout(io_timeout);
            ws.write_masked_frame(OPCODE_PONG, payload).map_err(|e| {
                Error::new(
                    Failure::Unavailable,
                    format!("the Hermes WebSocket pong write failed: {e}"),
                )
            })?;
            Ok(false)
        }
        OPCODE_PONG => Ok(false),
        OPCODE_TEXT => {
            let msg: TunnelControlFrame = serde_json::from_slice(payload).map_err(|_| {
                Error::new(
                    Failure::Unavailable,
                    "the Hermes WebSocket tunnel sent malformed JSON control frame",
                )
            })?;
            match msg.kind.as_deref() {
                Some("closed") => Ok(true),
                Some("error") => Err(map_tunnel_error_code(
                    msg.code.as_deref().unwrap_or("unknown"),
                )),
                _ => Ok(false),
            }
        }
        OPCODE_CLOSE => {
            ws.send_close_best_effort(io_timeout);
            Ok(true)
        }
        other => Err(Error::new(
            Failure::Unavailable,
            format!("the Hermes WebSocket tunnel sent unsupported opcode `0x{other:02x}`"),
        )),
    }
}

fn handle_binary_tls_frame(
    payload: &[u8],
    local_writer: &mut TcpStream,
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    (stats, io_timeout): (&mut HermesSpliceStats, Duration),
) -> Result<bool> {
    let payload_len = payload.len() as u64;
    let mut cursor = Cursor::new(payload);
    while cursor.position() < payload_len {
        let n = tls_conn
            .read_tls(&mut cursor)
            .map_err(|e| Error::internal(format!("the TLS 1.3 buffer read failed: {e}")))?;
        if n == 0 {
            break;
        }
        let io_state = tls_conn.process_new_packets().map_err(|e| {
            Error::new(
                Failure::Validation,
                format!("hermes-gate TLS 1.3 record decryption failed: {e}"),
            )
        })?;
        flush_tls_to_ws(tls_conn, ws, io_timeout)?;
        let mut plain = [0_u8; LOCAL_READ_CHUNK_BYTES];
        loop {
            match tls_conn.reader().read(&mut plain) {
                Ok(0) => break,
                Ok(read_n) => {
                    if local_writer
                        .write_all(&plain[..read_n])
                        .and_then(|()| local_writer.flush())
                        .is_err()
                    {
                        ws.send_close_best_effort(io_timeout);
                        return Ok(true);
                    }
                    stats.bytes_down = stats.bytes_down.saturating_add(read_n as u64);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    return Err(Error::new(
                        Failure::Validation,
                        format!("hermes-gate TLS 1.3 plaintext read failed: {err}"),
                    ));
                }
            }
        }
        if io_state.peer_has_closed() {
            drop(local_writer.shutdown(Shutdown::Write));
            ws.send_close_best_effort(io_timeout);
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
