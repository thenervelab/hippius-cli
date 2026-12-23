//! Direct HTTP (`:9080`) and TLS 1.3 RA-TLS (`:9443` and `tls.port`) transport, custom X.509
//! leaf verifier, `IpGate` rate-limit pacing, and `KeptSession` owner requests.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, ProtocolVersion,
    SignatureScheme,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::encode::hex;

use super::cbor::{Cbor, decode_canonical, encode_canonical};
use super::der::{encode_tlv, parse_x509, whole_tlv};
use super::fetch::{FetchError, FetchErrorKind, io_kind};
use super::owner::{
    LogsQuery, MAX_LOGS_BYTES, MAX_SECRETS_BODY_BYTES, OWNER_KEY_HEADER, OWNER_NONCE_PATH,
    OWNER_SECRETS_NONCE_PATH, OWNER_SECRETS_PATH, OWNER_SIGNATURE_HEADER, OwnerKey,
    decode_hex32_lower, sanitize_logs,
};
use super::yaml::parse_strict;

/// Default plain-HTTP runner port (`:9080`).
pub const DEFAULT_HTTP_PORT: u16 = 9080;
/// Default RA-TLS evidence and owner port (`:9443`).
pub const DEFAULT_EVIDENCE_PORT: u16 = 9443;
/// Runner attestation evidence HTTP path.
pub const EVIDENCE_PATH: &str = "/.well-known/hippius/app-evidence";
/// Required ALPN token on `:9443` distinguishing the evidence endpoint from `tls.port`.
pub const EVIDENCE_ALPN: &[u8] = b"hippius-evidence/1";
/// Dotted TCG DICE `tcg-dice-conceptual-message-wrapper` OID (`2.23.133.5.4.9`).
pub const RA_TLS_EVIDENCE_OID: &str = "2.23.133.5.4.9";
/// Raw DER OID value bytes (without outer `0x06 0x06` header) for `2.23.133.5.4.9`.
pub const RA_TLS_EVIDENCE_OID_BYTES: [u8; 6] = [0x67, 0x81, 0x05, 0x05, 0x04, 0x09];
/// Media type inside the RA-TLS DICE CMW 2-element CBOR array.
pub const CMW_TYPE: &str = "application/vnd.hippius.app-evidence.v1+json";
/// All-zero 32-byte nonce bound in boot-time certificate extensions.
pub const CERT_NONCE: [u8; 32] = [0_u8; 32];
/// Required observation state for boot-time certificate extensions.
pub const CERT_OBSERVATION_STATE: &str = "starting";
/// Maximum DER `extnValue` payload size accepted for OID `2.23.133.5.4.9` (32 KiB).
pub const MAX_EXTENSION_LEN: usize = 32 * 1024;
/// Minimum spacing between successive poll connections to one VM IP (`1.6s`).
pub const DEFAULT_POLL_GAP: Duration = Duration::from_millis(1600);
/// Refill pause before opening a multi-request `KeptSession` to `:9443` (`2.0s`).
pub const DEFAULT_PRE_KEEP_PAUSE: Duration = Duration::from_millis(2000);

/// How a transport error from this module ends when a socket read or write ran out of time.
/// The OS reports that as `WouldBlock` on Unix, whose text reads like a refused connection.
pub const IO_TIMED_OUT: &str = "timed out waiting for the peer";

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_NONCE_BODY: usize = 1024;

/// Cap on the runner's answer to `POST /secrets`, in bytes. Arbitrary: well above any
/// answer the runner sends (a short JSON object), so a `200` that delivered the secrets is
/// never refused for its size, and small enough to bound the read.
const MAX_SECRETS_ANSWER: usize = 64 * 1024;

/// Computes the SHA-256 digest of a DER `SubjectPublicKeyInfo`.
pub fn spki_sha256(spki_der: &[u8]) -> [u8; 32] {
    Sha256::digest(spki_der).into()
}

/// Encodes `evidence_json` into the DER `DiceConceptualMessageWrapper` `extnValue` payload.
///
/// # Errors
///
/// Returns an error if CBOR encoding fails or the encoded extension exceeds 32 KiB.
pub fn encode_cmw_extension(evidence_json: &[u8]) -> Result<Vec<u8>, String> {
    let cmw = encode_canonical(&Cbor::Array(vec![
        Cbor::Text(CMW_TYPE.to_owned()),
        Cbor::Bytes(evidence_json.to_vec()),
    ]))
    .expect("2-item CBOR array has no duplicate map keys");
    let out = encode_tlv(0x30, &encode_tlv(0x04, &cmw));
    if out.len() > MAX_EXTENSION_LEN {
        return Err(format!(
            "RA-TLS extension {} bytes > {MAX_EXTENSION_LEN}",
            out.len()
        ));
    }
    Ok(out)
}

/// Decodes a DER `DiceConceptualMessageWrapper` `extnValue` payload into its inner evidence JSON.
///
/// # Errors
///
/// Returns an error if `extn_value` exceeds 32 KiB, fails minimal DER framing, or is not a
/// canonical CBOR `[CMW_TYPE, bytes]` record.
pub fn decode_cmw_extension(extn_value: &[u8]) -> Result<Vec<u8>, String> {
    if extn_value.len() > MAX_EXTENSION_LEN {
        return Err(format!(
            "RA-TLS extension {} bytes > {MAX_EXTENSION_LEN}",
            extn_value.len()
        ));
    }
    let seq =
        whole_tlv(extn_value, 0x30).map_err(|e| format!("DiceConceptualMessageWrapper: {e}"))?;
    let cmw = whole_tlv(seq, 0x04).map_err(|e| format!("RA-TLS cmw OCTET STRING: {e}"))?;
    let item = decode_canonical(cmw).map_err(|e| format!("RA-TLS CMW CBOR: {}", e.as_str()))?;
    let Cbor::Array(items) = item else {
        return Err("RA-TLS CMW must be a 2-item CBOR array".to_owned());
    };
    let [Cbor::Text(ty), Cbor::Bytes(evidence_bytes)] = items.as_slice() else {
        return Err("RA-TLS CMW record must be [type: text, value: bytes]".to_owned());
    };
    if ty != CMW_TYPE {
        return Err(format!("RA-TLS CMW type must be {CMW_TYPE}"));
    }
    Ok(evidence_bytes.clone())
}

/// Verified fields extracted from a self-signed RA-TLS end-entity leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLeaf {
    /// Raw DER `SubjectPublicKeyInfo` (`SEQUENCE` TLV included).
    pub spki_der: Vec<u8>,
    /// SHA-256 of `spki_der`.
    pub spki_sha256: [u8; 32],
    /// Optional raw `extnValue` contents of OID `2.23.133.5.4.9`.
    pub ra_tls_extension: Option<Vec<u8>>,
}

/// Parses and validates a self-signed RA-TLS X.509v3 end-entity certificate, extracting its
/// `spki_der` and OID `2.23.133.5.4.9` extension via `super::der::parse_x509` and cross-checking
/// `spki_der` against `rustls_webpki`.
///
/// # Errors
///
/// Returns an error if X.509 DER parsing fails, the certificate is a CA, has an unknown critical
/// extension, is not self-signed, fails self-signature verification, or disagrees with `webpki`.
pub fn inspect_leaf(der: &[u8], algs: &WebPkiSupportedAlgorithms) -> Result<VerifiedLeaf, String> {
    let parsed = parse_x509(der).map_err(|e| format!("server certificate: {e}"))?;
    if parsed.is_ca {
        return Err("server certificate is a CA, not an end-entity".to_owned());
    }
    if parsed.has_unknown_critical_ext {
        return Err("server certificate carries an unknown critical extension".to_owned());
    }
    if parsed.issuer_raw != parsed.subject_raw {
        return Err("server certificate is not self-signed (issuer != subject)".to_owned());
    }
    let alg = algs
        .all
        .iter()
        .find(|a| {
            a.public_key_alg_id().as_ref() == parsed.key_alg_body
                && a.signature_alg_id().as_ref() == parsed.sig_alg_body
        })
        .ok_or_else(|| "server certificate key/signature algorithm is not supported".to_owned())?;
    alg.verify_signature(parsed.public_key_bits, parsed.tbs_raw, parsed.signature)
        .map_err(|_| "server certificate self-signature does not verify".to_owned())?;

    let cert_der = CertificateDer::from(der);
    let ee = webpki::EndEntityCert::try_from(&cert_der)
        .map_err(|e| format!("server certificate rejected by webpki: {e:?}"))?;
    check_webpki_spki(parsed.spki_raw, ee.subject_public_key_info().as_ref())?;

    let ra_tls_extension = parsed
        .extension(&RA_TLS_EVIDENCE_OID_BYTES)
        .map(|ext| ext.value.to_vec());
    Ok(VerifiedLeaf {
        spki_der: parsed.spki_raw.to_vec(),
        spki_sha256: spki_sha256(parsed.spki_raw),
        ra_tls_extension,
    })
}

fn check_webpki_spki(spki_raw: &[u8], webpki_spki: &[u8]) -> Result<(), String> {
    if webpki_spki != spki_raw {
        return Err("certificate parsers disagree on SubjectPublicKeyInfo".to_owned());
    }
    let spki_ref = SubjectPublicKeyInfoDer::from(spki_raw);
    webpki::RawPublicKeyEntity::try_from(&spki_ref)
        .map(|_| ())
        .map_err(|e| format!("server SubjectPublicKeyInfo rejected by webpki: {e:?}"))
}

/// Custom TLS 1.3 `ServerCertVerifier` for RA-TLS: enforces a single self-signed end-entity leaf,
/// rejects TLS 1.2, and verifies `CertificateVerify` over the leaf `spki_der` extracted by
/// `super::der::parse_x509` via [`verify_tls13_signature_with_raw_key`].
#[derive(Debug)]
pub struct RaTlsVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl RaTlsVerifier {
    /// Builds a new [`RaTlsVerifier`] backed by `algs`.
    pub const fn new(algs: WebPkiSupportedAlgorithms) -> Self {
        Self { algs }
    }
}

impl ServerCertVerifier for RaTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(format!(
                "RA-TLS: expected a single self-signed leaf certificate, got {}",
                intermediates.len() + 1
            )));
        }
        inspect_leaf(end_entity.as_ref(), &self.algs)
            .map_err(|e| rustls::Error::General(format!("RA-TLS: {e}")))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "RA-TLS: TLS 1.2 is refused".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = leaf_spki_for_tls13(cert.as_ref())?;
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn leaf_spki_for_tls13(der: &[u8]) -> Result<SubjectPublicKeyInfoDer<'_>, rustls::Error> {
    let parsed =
        parse_x509(der).map_err(|e| rustls::Error::General(format!("RA-TLS leaf SPKI: {e}")))?;
    Ok(SubjectPublicKeyInfoDer::from(parsed.spki_raw))
}

/// Builds the TLS 1.3 client configuration for the app's `tls.port`: aws-lc-rs provider, TLS 1.3
/// only, [`RaTlsVerifier`], no client auth, no resumption, no 0-RTT, and no ALPN.
///
/// # Errors
///
/// Returns an error if `rustls` rejects the TLS 1.3 protocol configuration.
#[expect(
    clippy::unnecessary_wraps,
    reason = "public API returns Result for caller compatibility"
)]
pub fn app_client_config() -> Result<Arc<ClientConfig>, String> {
    crate::tls::install_default();
    let provider = Arc::new(crate::tls::provider());
    let algs = provider.signature_verification_algorithms;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the aws-lc-rs provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RaTlsVerifier::new(algs)))
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Builds the TLS 1.3 client configuration for `:9443`, offering ONLY `ALPN = b"hippius-evidence/1"`.
///
/// # Errors
///
/// Returns an error if [`app_client_config`] fails.
pub fn evidence_client_config() -> Result<Arc<ClientConfig>, String> {
    let mut cfg = (*app_client_config()?).clone();
    cfg.alpn_protocols = vec![EVIDENCE_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

fn parse_scheme_host_port(
    url: &str,
    scheme: &str,
    default_port: Option<u16>,
) -> Result<(String, u16), String> {
    let prefix = format!("{scheme}://");
    let rest = url
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("{url}: expected {scheme}://<host>:<port>"))?
        .trim_end_matches('/');
    let (host, port_opt) = if let Some(v6) = rest.strip_prefix('[') {
        if let Some((h, p)) = v6.split_once("]:") {
            (h, Some(p))
        } else if let Some(h) = v6.strip_suffix(']') {
            (h, None)
        } else {
            return Err(format!("{url}: malformed IPv6 host"));
        }
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h, Some(p))
    } else {
        (rest, None)
    };
    if host.is_empty() || host.contains(['/', '?', '#', '@']) {
        return Err(format!("{url}: invalid host"));
    }
    let port = match (port_opt, default_port) {
        (Some(p), _) => p
            .parse::<u16>()
            .ok()
            .filter(|&n| n != 0)
            .ok_or_else(|| format!("{url}: invalid port"))?,
        (None, Some(d)) => d,
        (None, None) => return Err(format!("{url}: missing port")),
    };
    Ok((host.to_owned(), port))
}

/// Parses `tls://<host>:<port>` (IPv6 in brackets), requiring an explicit non-zero port.
///
/// # Errors
///
/// Returns an error if the scheme, host, or port is missing or invalid.
pub fn parse_tls_url(url: &str) -> Result<(String, u16), String> {
    parse_scheme_host_port(url, "tls", None)
}

/// Parses `http://<host>[:<port>]` (defaulting to `:9080` when the port is omitted).
///
/// # Errors
///
/// Returns an error if the scheme, host, or port is invalid.
pub fn parse_http_url(url: &str) -> Result<(String, u16), String> {
    parse_scheme_host_port(url, "http", Some(DEFAULT_HTTP_PORT))
}

/// Formats `/.well-known/hippius/app-evidence?nonce=<64 lowercase hex>`.
pub fn evidence_request_target(nonce: &[u8; 32]) -> String {
    format!("{EVIDENCE_PATH}?nonce={}", hex(nonce))
}

/// Paces connections to one VM IP so `:9080`/`:9443`'s shared per-IP token bucket (`1.0/s`, burst
/// `5.0`) never trips `429` during polling (`1.6s` gap) or before a kept burst (`2.0s` pause).
#[derive(Debug)]
pub struct IpGate {
    last_touch: Option<Instant>,
    poll_gap: Duration,
    pre_keep_pause: Duration,
}

impl Default for IpGate {
    fn default() -> Self {
        Self::new()
    }
}

impl IpGate {
    /// Creates an [`IpGate`] with [`DEFAULT_POLL_GAP`] (`1.6s`) and [`DEFAULT_PRE_KEEP_PAUSE`] (`2.0s`).
    pub const fn new() -> Self {
        Self::with_timings(DEFAULT_POLL_GAP, DEFAULT_PRE_KEEP_PAUSE)
    }

    /// Creates an [`IpGate`] with explicit `poll_gap` and `pre_keep_pause` durations.
    pub const fn with_timings(poll_gap: Duration, pre_keep_pause: Duration) -> Self {
        Self {
            last_touch: None,
            poll_gap,
            pre_keep_pause,
        }
    }

    /// Returns the configured poll spacing duration.
    pub const fn poll_gap(&self) -> Duration {
        self.poll_gap
    }

    /// Returns the configured pre-keep refill pause duration.
    pub const fn pre_keep_pause(&self) -> Duration {
        self.pre_keep_pause
    }

    /// Records that a connection or request to the gated IP just completed.
    pub fn mark_touched(&mut self) {
        self.last_touch = Some(Instant::now());
    }

    fn wait_gap(&mut self, gap: Duration, deadline: Instant) -> Result<(), FetchError> {
        if let Some(last) = self.last_touch {
            let target = last + gap;
            let now = Instant::now();
            if target > now {
                if target > deadline {
                    return Err(FetchError::new(
                        FetchErrorKind::Timeout,
                        "overall deadline expired while pacing IP rate limit",
                    ));
                }
                std::thread::sleep(target.saturating_duration_since(now));
            }
        }
        if Instant::now() >= deadline {
            return Err(FetchError::new(
                FetchErrorKind::Timeout,
                "overall deadline expired",
            ));
        }
        self.last_touch = Some(Instant::now());
        Ok(())
    }

    /// Waits until at least `poll_gap` (`1.6s`) has elapsed since the previous touch.
    ///
    /// # Errors
    ///
    /// Returns a [`FetchErrorKind::Timeout`] error if `deadline` would be exceeded before the
    /// gap completes.
    pub fn wait_poll(&mut self, deadline: Instant) -> Result<(), FetchError> {
        self.wait_gap(self.poll_gap, deadline)
    }

    /// Waits until at least `pre_keep_pause` (`2.0s`) has elapsed since the previous touch before
    /// opening a multi-request [`KeptSession`].
    ///
    /// # Errors
    ///
    /// Returns a [`FetchErrorKind::Timeout`] error if `deadline` would be exceeded before the
    /// refill pause completes.
    pub fn wait_pre_keep(&mut self, deadline: Instant) -> Result<(), FetchError> {
        self.wait_gap(self.pre_keep_pause, deadline)
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline passed"));
    }
    Ok(left)
}

fn arm(sock: &TcpStream, deadline: Instant) -> io::Result<()> {
    let left = remaining(deadline)?;
    sock.set_read_timeout(Some(left))?;
    sock.set_write_timeout(Some(left))
}

fn recv_resolved(
    rx: &std::sync::mpsc::Receiver<io::Result<Vec<SocketAddr>>>,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    rx.recv_timeout(timeout)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS resolution timed out"))?
}

fn resolve(host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let wait = remaining(deadline)?;
    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::spawn(move || {
        let res = (name.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect);
        drop(tx.send(res));
    });
    recv_resolved(&rx, wait)
}

fn connect_tcp(
    host: &str,
    port: u16,
    label: &str,
    deadline: Instant,
) -> Result<TcpStream, FetchError> {
    let failed = |e: &io::Error| FetchError::new(io_kind(e), format!("{label} {host}:{port}: {e}"));
    let addrs = resolve(host, port, deadline).map_err(|e| failed(&e))?;
    let mut last = FetchError::new(
        FetchErrorKind::Connect,
        format!("{label} {host}:{port}: no address resolved"),
    );
    for addr in addrs {
        match remaining(deadline).and_then(|left| TcpStream::connect_timeout(&addr, left)) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = failed(&e),
        }
    }
    Err(last)
}

fn find_crlf2(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct HttpReq<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a [(&'a str, &'a str)],
    body: Option<&'a [u8]>,
    keep_alive: bool,
}

fn format_http_request(host: &str, req: &HttpReq<'_>) -> Result<String, FetchError> {
    if req.path.is_empty() || !req.path.starts_with('/') || req.path.contains(['\r', '\n', ' ']) {
        return Err(protocol("invalid HTTP request-target"));
    }
    let host_hdr = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut extra = String::new();
    if let Some(body) = req.body {
        extra.push_str("Content-Type: application/json\r\n");
        extra.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for &(k, v) in req.headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err(protocol("HTTP header contains a line break"));
        }
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let conn = if req.keep_alive {
        "keep-alive"
    } else {
        "close"
    };
    Ok(format!(
        "{} {} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\n{extra}Connection: {conn}\r\n\r\n",
        req.method, req.path
    ))
}

fn read_http_response(
    read_some: &mut dyn FnMut(&mut [u8]) -> io::Result<usize>,
    keep_alive: bool,
    limit: usize,
) -> Result<(u16, Vec<u8>), FetchError> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    let header_end = loop {
        if let Some(i) = find_crlf2(&buf) {
            break i;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(protocol("response headers exceed 16 KiB"));
        }
        let n = read_some(&mut chunk).map_err(io_err)?;
        if n == 0 {
            return Err(FetchError::new(
                FetchErrorKind::Connect,
                "connection closed before response headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| protocol("response headers are not UTF-8"))?
        .to_owned();
    let mut body = buf[header_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code_str = status.split(' ').nth(1).unwrap_or_default();
    let code: u16 = match (status.starts_with("HTTP/1."), code_str.parse()) {
        (true, Ok(c)) if code_str.len() == 3 && (100..600).contains(&c) => c,
        _ => return Err(protocol(format!("malformed HTTP status line {status:?}"))),
    };
    // A refusal's body is not read: the caller reports the status, which it types.
    if !keep_alive && code != 200 {
        return Ok((code, Vec::new()));
    }
    let (content_length, chunked) = body_framing(lines)?;
    if keep_alive {
        let n = content_length.ok_or_else(|| protocol("missing Content-Length on keep-alive"))?;
        if n > limit {
            return Err(too_large(limit));
        }
        while body.len() < n {
            let k = read_some(&mut chunk).map_err(io_err)?;
            if k == 0 {
                return Err(truncated());
            }
            body.extend_from_slice(&chunk[..k]);
        }
        if body.len() != n {
            return Err(protocol(
                "unexpected trailing bytes after keep-alive response",
            ));
        }
        return Ok((code, body));
    }
    let raw_limit = limit.saturating_mul(2).saturating_add(4096);
    match content_length {
        Some(n) if n > limit => Err(too_large(limit)),
        Some(n) => {
            while body.len() < n {
                let k = read_some(&mut chunk).map_err(io_err)?;
                if k == 0 {
                    return Err(truncated());
                }
                body.extend_from_slice(&chunk[..k]);
            }
            body.truncate(n);
            Ok((code, body))
        }
        None => {
            loop {
                if body.len() > raw_limit {
                    return Err(too_large(limit));
                }
                let k = read_some(&mut chunk).map_err(io_err)?;
                if k == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..k]);
            }
            let out = if chunked { dechunk(&body)? } else { body };
            if out.len() > limit {
                return Err(too_large(limit));
            }
            Ok((code, out))
        }
    }
}

/// The body framing the response headers `lines` declare: its `Content-Length`, and whether
/// it is chunked.
fn body_framing<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<(Option<usize>, bool), FetchError> {
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(protocol(format!("malformed HTTP header {line:?}")));
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "content-length" {
            let n: usize = v.parse().map_err(|_| protocol("invalid Content-Length"))?;
            if content_length.replace(n).is_some() {
                return Err(protocol("duplicate Content-Length header"));
            }
        } else if k == "transfer-encoding" {
            if !v.eq_ignore_ascii_case("chunked") {
                return Err(protocol(format!("unsupported Transfer-Encoding {v:?}")));
            }
            chunked = true;
        }
    }
    if chunked && content_length.is_some() {
        return Err(protocol("response carries both Content-Length and chunked"));
    }
    Ok((content_length, chunked))
}

fn dechunk(mut input: &[u8]) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    loop {
        let nl = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| protocol("chunked body missing size CRLF"))?;
        let line = std::str::from_utf8(&input[..nl])
            .map_err(|_| protocol("chunked size line is not UTF-8"))?;
        let size_hex = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| protocol("invalid chunked hex length"))?;
        input = &input[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        let (data, rest) = input
            .split_at_checked(size)
            .ok_or_else(|| protocol("truncated HTTP chunk"))?;
        input = rest
            .strip_prefix(b"\r\n")
            .ok_or_else(|| protocol("HTTP chunk missing trailing CRLF"))?;
        out.extend_from_slice(data);
    }
}

fn retry_eintr(op: &mut dyn FnMut() -> io::Result<usize>) -> io::Result<usize> {
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

fn protocol(message: impl Into<String>) -> FetchError {
    FetchError::new(FetchErrorKind::Protocol, message)
}

/// A TLS check of this client refused the session: the handshake state, the leaf, or the
/// negotiated ALPN.
fn tls_refused(why: impl Into<String>) -> FetchError {
    FetchError::new(FetchErrorKind::Tls, why)
}

fn too_large(limit: usize) -> FetchError {
    FetchError::new(
        FetchErrorKind::TooLarge,
        format!("response body exceeds {limit} bytes"),
    )
}

fn truncated() -> FetchError {
    FetchError::new(FetchErrorKind::Connect, "response body truncated")
}

/// A failed socket read or write. A timeout reads [`IO_TIMED_OUT`]; a rustls error that
/// [`read_tls_once`] carried through `io::Error` keeps its own kind ([`tls_kind`]).
#[expect(
    clippy::needless_pass_by_value,
    reason = "signature matches Result::map_err(io_err)"
)]
fn io_err(e: io::Error) -> FetchError {
    if let Some(tls) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return FetchError::new(tls_kind(tls), tls.to_string());
    }
    match io_kind(&e) {
        FetchErrorKind::Timeout => FetchError::new(FetchErrorKind::Timeout, IO_TIMED_OUT),
        kind => FetchError::new(kind, e.to_string()),
    }
}

/// The kind of a rustls failure: an alert the peer sent ends the connection from its side,
/// and every other failure is one of the TLS checks of this client, [`RaTlsVerifier`]'s
/// included (it reports through [`rustls::Error::General`]).
const fn tls_kind(err: &rustls::Error) -> FetchErrorKind {
    match err {
        rustls::Error::AlertReceived(_) => FetchErrorKind::Connect,
        _ => FetchErrorKind::Tls,
    }
}

fn http_get_inner(
    sock: &mut TcpStream,
    host: &str,
    path: &str,
    limit: usize,
    deadline: Instant,
) -> Result<(u16, Vec<u8>), FetchError> {
    let req = format_http_request(
        host,
        &HttpReq {
            method: "GET",
            path,
            headers: &[],
            body: None,
            keep_alive: false,
        },
    )?;
    arm(sock, deadline).map_err(io_err)?;
    sock.write_all(req.as_bytes()).map_err(io_err)?;
    let mut read_some = |buf: &mut [u8]| -> io::Result<usize> {
        arm(sock, deadline)?;
        retry_eintr(&mut || sock.read(buf))
    };
    read_http_response(&mut read_some, false, limit)
}

/// Performs an armed plain-HTTP/1.1 `GET <path>` (`Connection: close`) against `host:port` (e.g.
/// `:9080`), returning the `200` body capped at `limit` bytes.
///
/// # Errors
///
/// Returns an error if resolution, TCP connect, request write, status (`!= 200`, with
/// [`FetchError::status`] set), framing, size cap, or `deadline` fails.
pub fn http_get(
    host: &str,
    port: u16,
    path: &str,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    let request = format!("GET http://{host}:{port}{path}");
    let mut sock = connect_tcp(host, port, "HTTP", deadline)?;
    match http_get_inner(&mut sock, host, path, limit, deadline) {
        Ok((200, body)) => Ok(body),
        Ok((status, _)) => Err(FetchError::refused(&request, status)),
        Err(why) => Err(why.within(&request)),
    }
}

/// Fetches attestation evidence over plain HTTP (`:9080` `GET /.well-known/hippius/app-evidence?nonce=<hex>`).
///
/// # Errors
///
/// Returns an error if [`http_get`] fails.
pub fn fetch_http_evidence(
    host: &str,
    port: u16,
    nonce: &[u8; 32],
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FetchError> {
    let target = evidence_request_target(nonce);
    http_get(host, port, &target, limit, deadline)
}

fn flush_tls(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
) -> io::Result<()> {
    while conn.wants_write() {
        arm(sock, deadline)?;
        retry_eintr(&mut || conn.write_tls(sock))?;
    }
    Ok(())
}

fn read_tls_once(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
) -> io::Result<usize> {
    arm(sock, deadline)?;
    let n = retry_eintr(&mut || conn.read_tls(sock))?;
    // The rustls error rides inside the `io::Error`, so `io_err` can still tell its kind.
    conn.process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(n)
}

/// Plaintext bytes handed to rustls before each flush of a kept session: the 16 KiB maximum
/// TLS record payload (RFC 8446, section 5.1), well under rustls' 64 KiB send buffer.
const SEND_CHUNK: usize = 16 * 1024;

/// An open TLS 1.3 RA-TLS connection whose handshake and leaf SPKI have been verified, kept open
/// for channel-bound owner `/logs` or `/secrets` exchanges on the same session.
pub struct KeptSession {
    conn: ClientConnection,
    sock: TcpStream,
    host: String,
    deadline: Instant,
    leaf: VerifiedLeaf,
    evidence_alpn: bool,
}

impl fmt::Debug for KeptSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeptSession")
            .field("host", &self.host)
            .field("spki_sha256", &hex(&self.leaf.spki_sha256))
            .field("evidence_alpn", &self.evidence_alpn)
            .finish_non_exhaustive()
    }
}

fn check_handshake_state<'a>(
    proto: Option<ProtocolVersion>,
    kind: Option<HandshakeKind>,
    certs: Option<&'a [CertificateDer<'a>]>,
) -> Result<&'a CertificateDer<'a>, &'static str> {
    if proto != Some(ProtocolVersion::TLSv1_3) {
        return Err("not TLS 1.3");
    }
    if !matches!(
        kind,
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
    ) {
        return Err("not a full TLS 1.3 handshake");
    }
    let Some(certs) = certs else {
        return Err("missing peer certificate");
    };
    let [leaf_der] = certs else {
        return Err("expected exactly one leaf certificate");
    };
    Ok(leaf_der)
}

fn connect_ra_tls_on_sock(
    host: &str,
    mut sock: TcpStream,
    name: ServerName<'static>,
    cfg: Arc<ClientConfig>,
    deadline: Instant,
) -> Result<KeptSession, FetchError> {
    let mut conn = ClientConnection::new(cfg, name).expect("valid TLS 1.3 ClientConfig");
    while conn.is_handshaking() {
        flush_tls(&mut conn, &mut sock, deadline).map_err(io_err)?;
        let n = read_tls_once(&mut conn, &mut sock, deadline).map_err(io_err)?;
        if n == 0 {
            return Err(FetchError::new(
                FetchErrorKind::Connect,
                "connection closed during handshake",
            ));
        }
    }
    flush_tls(&mut conn, &mut sock, deadline).map_err(io_err)?;
    let (proto, kind, certs) = (
        conn.protocol_version(),
        conn.handshake_kind(),
        conn.peer_certificates(),
    );
    let leaf_der = check_handshake_state(proto, kind, certs).map_err(tls_refused)?;
    let algs = crate::tls::provider().signature_verification_algorithms;
    let leaf = inspect_leaf(leaf_der.as_ref(), &algs).map_err(tls_refused)?;
    let evidence_alpn = conn.alpn_protocol() == Some(EVIDENCE_ALPN);
    Ok(KeptSession {
        conn,
        sock,
        host: host.to_owned(),
        deadline,
        leaf,
        evidence_alpn,
    })
}

/// Connects and completes a full TLS 1.3 RA-TLS handshake to `host:port` before `deadline`.
///
/// # Errors
///
/// Returns an error if TCP connect, TLS 1.3 handshake, full-handshake check, single-certificate
/// check, or [`inspect_leaf`] fails ([`FetchErrorKind::Tls`] for a check this client makes).
pub fn connect_ra_tls(
    host: &str,
    port: u16,
    cfg: Arc<ClientConfig>,
    deadline: Instant,
) -> Result<KeptSession, FetchError> {
    let context = format!("TLS to {host}:{port}");
    let name =
        ServerName::try_from(host.to_owned()).map_err(|e| protocol(format!("{context}: {e}")))?;
    let sock = connect_tcp(host, port, "TLS to", deadline)?;
    connect_ra_tls_on_sock(host, sock, name, cfg, deadline).map_err(|e| e.within(&context))
}

/// Outcome of an owner `/logs` or `/secrets` exchange on a [`KeptSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerHttpError {
    /// The runner returned a non-200 HTTP refusal (`status` and terminal-safe `message`).
    Refused {
        /// HTTP status code returned by the runner.
        status: u16,
        /// Terminal-safe refusal description.
        message: String,
    },
    /// Transport, framing, ALPN, or nonce parsing failed on the bound connection, or the
    /// request could not be formed; the [`FetchError`] says which kind of failure it was.
    Failed(FetchError),
}

fn owner_refusal(op: &str, code: u16, body: &[u8]) -> OwnerHttpError {
    let raw_detail = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    let safe_detail = String::from_utf8_lossy(&sanitize_logs(raw_detail.as_bytes())).into_owned();
    let why = match code {
        400 => "bad request",
        401 => "unauthenticated (missing or expired session nonce)",
        403 => "forbidden (key not in owner_keys or invalid signature)",
        404 => "not found (endpoint disabled in compose or container absent)",
        409 => "conflict (VM is not awaiting secrets or secrets already provisioned)",
        413 => "payload too large",
        429 => "rate-limited",
        503 => "unavailable on the VM",
        _ => "refused",
    };
    OwnerHttpError::Refused {
        status: code,
        message: format!("{op}: HTTP {code}: {why} [{safe_detail}]"),
    }
}

fn owner_failed(op: &str, why: impl fmt::Display) -> OwnerHttpError {
    OwnerHttpError::Failed(protocol(format!("{op}: {why}")))
}

fn parse_nonce_response(op: &str, body: &[u8]) -> Result<[u8; 32], OwnerHttpError> {
    let val =
        parse_strict(body).map_err(|_| owner_failed(op, "nonce response is not strict JSON"))?;
    let hex_str = val
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| owner_failed(op, "missing string `nonce` field"))?;
    decode_hex32_lower(hex_str)
        .ok_or_else(|| owner_failed(op, "server nonce is not 64 lowercase hex digits"))
}

impl KeptSession {
    /// Target host string of this session.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Verified leaf certificate metadata from the TLS 1.3 handshake.
    pub const fn leaf(&self) -> &VerifiedLeaf {
        &self.leaf
    }

    /// Raw DER `SubjectPublicKeyInfo` of the peer leaf certificate.
    pub fn spki_der(&self) -> &[u8] {
        &self.leaf.spki_der
    }

    /// SHA-256 of the peer leaf certificate's DER `SubjectPublicKeyInfo`.
    pub const fn spki_sha256(&self) -> &[u8; 32] {
        &self.leaf.spki_sha256
    }

    /// Borrows the leaf certificate's OID `2.23.133.5.4.9` `extnValue` if present.
    pub fn ra_tls_extension(&self) -> Option<&[u8]> {
        self.leaf.ra_tls_extension.as_deref()
    }

    /// Takes the leaf certificate's OID `2.23.133.5.4.9` `extnValue` if present.
    pub const fn take_ra_tls_extension(&mut self) -> Option<Vec<u8>> {
        self.leaf.ra_tls_extension.take()
    }

    /// Whether the server negotiated `ALPN = b"hippius-evidence/1"`.
    pub const fn evidence_alpn(&self) -> bool {
        self.evidence_alpn
    }

    /// Returns the active overall socket deadline.
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Updates the socket deadline for subsequent reads and writes on this session.
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    /// Requires that this session negotiated `ALPN = b"hippius-evidence/1"`.
    ///
    /// # Errors
    ///
    /// Returns a [`FetchErrorKind::Tls`] error if the server did not negotiate
    /// `hippius-evidence/1`.
    pub fn require_evidence_alpn(&self) -> Result<(), FetchError> {
        if self.evidence_alpn {
            Ok(())
        } else {
            Err(tls_refused(format!(
                "TLS to {}: server did not negotiate ALPN hippius-evidence/1",
                self.host
            )))
        }
    }

    /// Writes `bytes` one TLS record's worth at a time, sending each before the next. rustls
    /// buffers at most 64 KiB of outgoing data by default (`DEFAULT_BUFFER_LIMIT` in rustls
    /// 0.23), so one `write_all` of a larger body stops with `WriteZero`. After a flush its
    /// buffer is empty, and a chunk of [`SEND_CHUNK`] bytes always fits.
    fn send_tls(&mut self, bytes: &[u8]) -> io::Result<()> {
        for chunk in bytes.chunks(SEND_CHUNK) {
            self.conn.writer().write_all(chunk)?;
            flush_tls(&mut self.conn, &mut self.sock, self.deadline)?;
        }
        Ok(())
    }

    fn request_inner(
        &mut self,
        req: &HttpReq<'_>,
        limit: usize,
    ) -> Result<(u16, Vec<u8>), FetchError> {
        let head = format_http_request(&self.host, req)?;
        self.send_tls(head.as_bytes()).map_err(io_err)?;
        if let Some(body) = req.body {
            self.send_tls(body).map_err(io_err)?;
        }
        let deadline = self.deadline;
        let conn = &mut self.conn;
        let sock = &mut self.sock;
        let mut read_some = |buf: &mut [u8]| -> io::Result<usize> {
            loop {
                match conn.reader().read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    done => return done,
                }
                read_tls_once(conn, sock, deadline)?;
            }
        };
        read_http_response(&mut read_some, req.keep_alive, limit)
    }

    fn request(&mut self, req: &HttpReq<'_>, limit: usize) -> Result<(u16, Vec<u8>), FetchError> {
        self.request_inner(req, limit)
            .map_err(|why| why.within(&format!("{} {} over RA-TLS", req.method, req.path)))
    }

    /// Sends `GET <path>` (`Connection: close`) and returns the `200` body capped at `limit`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure, non-200 status (with [`FetchError::status`]
    /// set), malformed framing, or oversize body.
    pub fn get_close(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, FetchError> {
        let answer = self.request(
            &HttpReq {
                method: "GET",
                path,
                headers: &[],
                body: None,
                keep_alive: false,
            },
            limit,
        )?;
        match answer {
            (200, body) => Ok(body),
            (status, _) => Err(FetchError::refused(
                &format!("GET {path} over RA-TLS"),
                status,
            )),
        }
    }

    /// Sends `GET <path>` (`Connection: keep-alive`) and returns `(status, body)`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure, missing `Content-Length`, or oversize body.
    pub fn get_keep_alive(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
        limit: usize,
    ) -> Result<(u16, Vec<u8>), FetchError> {
        self.request(
            &HttpReq {
                method: "GET",
                path,
                headers,
                body: None,
                keep_alive: true,
            },
            limit,
        )
    }

    /// Sends `POST <path>` (`Connection: keep-alive`) with JSON `body` and returns `(status, body)`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure, missing `Content-Length`, or oversize body.
    pub fn post_keep_alive(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        limit: usize,
    ) -> Result<(u16, Vec<u8>), FetchError> {
        self.request(
            &HttpReq {
                method: "POST",
                path,
                headers,
                body: Some(body),
                keep_alive: true,
            },
            limit,
        )
    }

    /// Fetches `/logs/nonce` and sends a signed `GET /logs?...` (`HIPPIUS_APP_OWNER_REQ_V1`) on
    /// this bound RA-TLS session, returning terminal-scrubbed container log bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OwnerHttpError::Refused`] on non-200 runner statuses or
    /// [`OwnerHttpError::Failed`] on ALPN, query, nonce, or transport failures.
    pub fn fetch_logs(
        &mut self,
        vm_id: &str,
        key: &OwnerKey,
        query: &LogsQuery,
    ) -> Result<Vec<u8>, OwnerHttpError> {
        let failed = |e: FetchError| OwnerHttpError::Failed(e.within("owner logs"));
        let target = query.target().map_err(|e| owner_failed("owner logs", e))?;
        self.require_evidence_alpn().map_err(failed)?;
        let (code, nonce_body) = self
            .get_keep_alive(OWNER_NONCE_PATH, &[], MAX_NONCE_BODY)
            .map_err(failed)?;
        if code != 200 {
            return Err(owner_refusal("owner logs", code, &nonce_body));
        }
        let nonce = parse_nonce_response("owner logs", &nonce_body)?;
        let (pub_hdr, sig_hdr) = key
            .sign_logs_request(vm_id, &self.leaf.spki_sha256, &target, &nonce)
            .map_err(|e| owner_failed("owner logs", e))?;
        let headers = [
            (OWNER_KEY_HEADER, pub_hdr.as_str()),
            (OWNER_SIGNATURE_HEADER, sig_hdr.as_str()),
        ];
        let (code, body) = self
            .get_keep_alive(&target, &headers, MAX_LOGS_BYTES)
            .map_err(failed)?;
        if code != 200 {
            return Err(owner_refusal("owner logs", code, &body));
        }
        Ok(sanitize_logs(&body))
    }

    /// Fetches `/secrets/nonce` and sends a signed `POST /secrets` (`HIPPIUS_APP_OWNER_BODY_REQ_V1`)
    /// on this bound RA-TLS session.
    ///
    /// # Errors
    ///
    /// Returns [`OwnerHttpError::Refused`] on non-200 runner statuses or
    /// [`OwnerHttpError::Failed`] on ALPN, payload cap, nonce, or transport failures.
    pub fn push_secrets(
        &mut self,
        vm_id: &str,
        key: &OwnerKey,
        payload: &[u8],
    ) -> Result<(), OwnerHttpError> {
        if payload.len() > MAX_SECRETS_BODY_BYTES {
            return Err(OwnerHttpError::Failed(FetchError::new(
                FetchErrorKind::TooLarge,
                format!("push-secrets: payload exceeds {MAX_SECRETS_BODY_BYTES} bytes"),
            )));
        }
        let failed = |e: FetchError| OwnerHttpError::Failed(e.within("push-secrets"));
        self.require_evidence_alpn().map_err(failed)?;
        let (code, nonce_body) = self
            .get_keep_alive(OWNER_SECRETS_NONCE_PATH, &[], MAX_NONCE_BODY)
            .map_err(failed)?;
        if code != 200 {
            return Err(owner_refusal("push-secrets", code, &nonce_body));
        }
        let nonce = parse_nonce_response("push-secrets", &nonce_body)?;
        let (pub_hdr, sig_hdr) = key
            .sign_secrets_request(vm_id, &self.leaf.spki_sha256, &nonce, payload)
            .map_err(|e| owner_failed("push-secrets", e))?;
        let headers = [
            (OWNER_KEY_HEADER, pub_hdr.as_str()),
            (OWNER_SIGNATURE_HEADER, sig_hdr.as_str()),
        ];
        let (code, resp_body) = self
            .post_keep_alive(OWNER_SECRETS_PATH, &headers, payload, MAX_SECRETS_ANSWER)
            .map_err(failed)?;
        if code != 200 {
            return Err(owner_refusal("push-secrets", code, &resp_body));
        }
        Ok(())
    }
}

/// Raw attestation evidence and channel-binding facts fetched over RA-TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaTlsEvidenceFetch {
    /// Raw JSON body returned by `GET /.well-known/hippius/app-evidence?nonce=<hex>`.
    pub evidence: Vec<u8>,
    /// DER `SubjectPublicKeyInfo` of the `:9443` leaf certificate.
    pub spki_der: Vec<u8>,
    /// SHA-256 of `spki_der`.
    pub spki_sha256: [u8; 32],
    /// Raw OID `2.23.133.5.4.9` `extnValue` contents from the `:9443` leaf, if present.
    pub cert_extension: Option<Vec<u8>>,
    /// SHA-256 of `tls.port`'s leaf SPKI when `port != evidence_port`.
    pub app_port_spki_sha256: Option<[u8; 32]>,
    /// Whether `:9443` negotiated `ALPN = b"hippius-evidence/1"`.
    pub evidence_alpn: bool,
}

/// Performs an RA-TLS evidence fetch against `host:port` (direct `:9443` with
/// `ALPN = b"hippius-evidence/1"`, or `tls.port` without ALPN followed by secondary `:9443`),
/// optionally keeping the `:9443` [`KeptSession`] open for `/logs` or `/secrets`.
///
/// # Errors
///
/// Returns an error on TLS handshake failure, non-200 status (with [`FetchError::status`]
/// set), framing error, or deadline expiry.
#[expect(
    clippy::too_many_arguments,
    reason = "public RA-TLS transport entrypoint takes endpoint ports, challenge, cap, keep flag, and deadline"
)]
pub fn fetch_ratls_evidence(
    host: &str,
    port: u16,
    evidence_port: u16,
    nonce: &[u8; 32],
    limit: usize,
    keep: bool,
    deadline: Instant,
) -> Result<(RaTlsEvidenceFetch, Option<KeptSession>), FetchError> {
    let evidence_cfg = evidence_client_config().map_err(protocol)?;
    let (mut session, app_port_spki_sha256) = if port == evidence_port {
        (connect_ra_tls(host, port, evidence_cfg, deadline)?, None)
    } else {
        let app_cfg = app_client_config().map_err(protocol)?;
        let app_sess = connect_ra_tls(host, port, app_cfg, deadline)?;
        let app_spki = *app_sess.spki_sha256();
        drop(app_sess);
        let ev_sess = connect_ra_tls(host, evidence_port, evidence_cfg, deadline)?;
        (ev_sess, Some(app_spki))
    };
    let target = evidence_request_target(nonce);
    let evidence = if keep {
        match session.get_keep_alive(&target, &[], limit)? {
            (200, body) => body,
            (code, _) => {
                return Err(FetchError::refused(
                    &format!("GET {target} over RA-TLS"),
                    code,
                ));
            }
        }
    } else {
        session.get_close(&target, limit)?
    };
    let spki_der = session.spki_der().to_vec();
    let spki_hash = *session.spki_sha256();
    let cert_extension = session.take_ra_tls_extension();
    let evidence_alpn = session.evidence_alpn();
    Ok((
        RaTlsEvidenceFetch {
            evidence,
            spki_der,
            spki_sha256: spki_hash,
            cert_extension,
            app_port_spki_sha256,
            evidence_alpn,
        },
        keep.then_some(session),
    ))
}

/// Runs [`fetch_ratls_evidence`] gated by `gate` (`wait_pre_keep` when `keep == true`, else
/// `wait_poll`), marking `gate` touched on completion.
///
/// # Errors
///
/// Returns an error if pacing exceeds `deadline` or [`fetch_ratls_evidence`] fails.
#[expect(
    clippy::too_many_arguments,
    reason = "gated wrapper mirrors fetch_ratls_evidence parameters alongside the IpGate"
)]
pub fn fetch_ratls_evidence_gated(
    gate: &mut IpGate,
    host: &str,
    port: u16,
    evidence_port: u16,
    nonce: &[u8; 32],
    limit: usize,
    keep: bool,
    deadline: Instant,
) -> Result<(RaTlsEvidenceFetch, Option<KeptSession>), FetchError> {
    if keep {
        gate.wait_pre_keep(deadline)?;
    } else {
        gate.wait_poll(deadline)?;
    }
    let out = fetch_ratls_evidence(host, port, evidence_port, nonce, limit, keep, deadline);
    gate.mark_touched();
    out
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use ed25519_dalek::{Signature, VerifyingKey};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use super::super::owner::{owner_body_request_message, owner_request_message};
    use super::*;

    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

    fn rdn_cn(cn: &[u8]) -> Vec<u8> {
        let atav = encode_tlv(
            0x30,
            &[encode_tlv(0x06, OID_CN), encode_tlv(0x0c, cn)].concat(),
        );
        encode_tlv(0x30, &encode_tlv(0x31, &atav))
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CertFault {
        None,
        Ca,
        DiffIssuer,
        DupExt,
        CritRatls,
    }

    #[derive(Clone, Copy)]
    struct CertOpts<'a> {
        extn_value: Option<&'a [u8]>,
        fault: CertFault,
    }

    fn build_p256_cert(opts: CertOpts<'_>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();

        let spki_alg = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, OID_EC_PUBLIC_KEY),
                encode_tlv(0x06, OID_SECP256R1),
            ]
            .concat(),
        );
        let mut pub_bits = vec![0x00];
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let spki_der = encode_tlv(0x30, &[spki_alg, encode_tlv(0x03, &pub_bits)].concat());

        let sig_alg = encode_tlv(0x30, &encode_tlv(0x06, OID_ECDSA_SHA256));
        let issuer = rdn_cn(if opts.fault == CertFault::DiffIssuer {
            b"other-ca"
        } else {
            b"hippius-ratls"
        });
        let subject = rdn_cn(b"hippius-ratls");
        let validity = encode_tlv(
            0x30,
            &[
                encode_tlv(0x17, b"260101000000Z"),
                encode_tlv(0x17, b"360101000000Z"),
            ]
            .concat(),
        );

        let mut exts = Vec::new();
        if opts.fault == CertFault::Ca {
            let bc = encode_tlv(0x30, &encode_tlv(0x01, &[0xff]));
            exts.extend_from_slice(&encode_tlv(
                0x30,
                &[
                    encode_tlv(0x06, OID_BASIC_CONSTRAINTS),
                    encode_tlv(0x01, &[0xff]),
                    encode_tlv(0x04, &bc),
                ]
                .concat(),
            ));
        }
        if let Some(ev) = opts.extn_value {
            let mut ext_fields = encode_tlv(0x06, &RA_TLS_EVIDENCE_OID_BYTES);
            if opts.fault == CertFault::CritRatls {
                ext_fields.extend_from_slice(&encode_tlv(0x01, &[0xff]));
            }
            ext_fields.extend_from_slice(&encode_tlv(0x04, ev));
            let ext_entry = encode_tlv(0x30, &ext_fields);
            exts.extend_from_slice(&ext_entry);
            if opts.fault == CertFault::DupExt {
                exts.extend_from_slice(&ext_entry);
            }
        }

        let mut tbs_body = [
            encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])),
            encode_tlv(0x02, &[0x01]),
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki_der.clone(),
        ]
        .concat();
        if !exts.is_empty() {
            tbs_body.extend_from_slice(&encode_tlv(0xa3, &encode_tlv(0x30, &exts)));
        }
        let tbs = encode_tlv(0x30, &tbs_body);
        let sig = kp.sign(&rng, &tbs).unwrap();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = encode_tlv(0x30, &[tbs, sig_alg, encode_tlv(0x03, &sig_bits)].concat());
        (cert_der, pkcs8.as_ref().to_vec(), spki_der)
    }

    #[test]
    fn leaf_inspector_and_cmw_extension_enforce_strict_ratls_rules() {
        let ev_json = br#"{"format":"hippius.app-evidence.v1"}"#;
        let ext = encode_cmw_extension(ev_json).unwrap();
        assert_eq!(decode_cmw_extension(&ext).unwrap(), ev_json);
        assert!(encode_cmw_extension(&vec![b'x'; MAX_EXTENSION_LEN + 1]).is_err());

        let algs = crate::tls::provider().signature_verification_algorithms;
        let base = CertOpts {
            extn_value: Some(&ext),
            fault: CertFault::None,
        };
        let (cert, _, spki) = build_p256_cert(base);
        let leaf = inspect_leaf(&cert, &algs).unwrap();
        assert_eq!(leaf.spki_der, spki);
        assert_eq!(leaf.spki_sha256, spki_sha256(&spki));
        assert_eq!(leaf.ra_tls_extension.as_deref(), Some(ext.as_slice()));

        for fault in [
            CertFault::Ca,
            CertFault::DiffIssuer,
            CertFault::DupExt,
            CertFault::CritRatls,
        ] {
            let (bad_cert, _, _) = build_p256_cert(CertOpts { fault, ..base });
            assert!(inspect_leaf(&bad_cert, &algs).is_err());
        }
        let mut tampered = cert;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(inspect_leaf(&tampered, &algs).is_err());
    }

    #[test]
    fn urls_chunked_and_ip_gate_pacing() {
        assert_eq!(
            parse_tls_url("tls://203.0.113.7:9443").unwrap(),
            ("203.0.113.7".to_owned(), 9443)
        );
        assert_eq!(
            parse_tls_url("tls://[2001:db8::1]:443/").unwrap(),
            ("2001:db8::1".to_owned(), 443)
        );
        assert_eq!(
            parse_http_url("http://127.0.0.1").unwrap(),
            ("127.0.0.1".to_owned(), 9080)
        );
        assert!(parse_tls_url("tls://host").is_err());
        assert!(parse_tls_url("tls://host:0").is_err());
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(dechunk(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());

        let default_gate = IpGate::new();
        assert_eq!(default_gate.poll_gap(), Duration::from_millis(1600));
        assert_eq!(default_gate.pre_keep_pause(), Duration::from_millis(2000));

        let mut gate = IpGate::with_timings(Duration::from_millis(25), Duration::from_millis(45));
        let deadline = Instant::now() + Duration::from_secs(5);
        gate.wait_poll(deadline).unwrap();
        let t0 = Instant::now();
        gate.wait_poll(deadline).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(20));
        let t1 = Instant::now();
        gate.wait_pre_keep(deadline).unwrap();
        assert!(t1.elapsed() >= Duration::from_millis(40));
        assert!(
            gate.wait_pre_keep(Instant::now() + Duration::from_millis(5))
                .is_err()
        );
    }

    #[derive(Debug)]
    struct FixedResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    fn server_cfg(cert_der: Vec<u8>, pkcs8_der: Vec<u8>, alpn: bool) -> Arc<ServerConfig> {
        let provider = Arc::new(crate::tls::provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));
        let signing_key = provider.key_provider.load_private_key(key).unwrap();
        let ck = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(cert_der)],
            signing_key,
        ));
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedResolver(ck)));
        if alpn {
            cfg.alpn_protocols = vec![EVIDENCE_ALPN.to_vec()];
        }
        Arc::new(cfg)
    }

    fn read_srv_req(conn: &mut ServerConnection, sock: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 4096];
        let hdr_end = loop {
            while let Ok(n @ 1..) = conn.reader().read(&mut tmp) {
                buf.extend_from_slice(&tmp[..n]);
            }
            if let Some(i) = find_crlf2(&buf) {
                break i;
            }
            assert!(
                conn.read_tls(sock).unwrap() != 0,
                "unexpected EOF reading request"
            );
            conn.process_new_packets().unwrap();
        };
        let head = std::str::from_utf8(&buf[..hdr_end]).unwrap().to_owned();
        let mut body = buf[hdr_end + 4..].to_vec();
        let cl = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while body.len() < cl {
            conn.read_tls(sock).unwrap();
            conn.process_new_packets().unwrap();
            while let Ok(n @ 1..) = conn.reader().read(&mut tmp) {
                body.extend_from_slice(&tmp[..n]);
            }
        }
        (head, body)
    }

    fn write_srv_resp(conn: &mut ServerConnection, sock: &mut TcpStream, code: u16, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        conn.writer().write_all(head.as_bytes()).unwrap();
        conn.writer().write_all(body).unwrap();
        while conn.wants_write() {
            conn.write_tls(sock).unwrap();
        }
    }

    #[test]
    fn http_9080_evidence_and_ratls_relay_rejection() {
        // 1. Plain HTTP :9080 evidence fetch.
        let http_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_ln.local_addr().unwrap().port();
        let nonce = [0xab_u8; 32];
        let want_path = evidence_request_target(&nonce);
        let http_thr = std::thread::spawn(move || {
            let (mut s, _) = http_ln.accept().unwrap();
            let mut b = [0_u8; 1024];
            let n = s.read(&mut b).unwrap();
            let req = std::str::from_utf8(&b[..n]).unwrap();
            assert!(req.starts_with(&format!("GET {want_path} HTTP/1.1\r\n")));
            let body = br#"{"ok":true}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            s.write_all(resp.as_bytes()).unwrap();
            s.write_all(body).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let got_http = fetch_http_evidence("127.0.0.1", http_port, &nonce, 1024, deadline).unwrap();
        assert_eq!(got_http, br#"{"ok":true}"#);
        http_thr.join().unwrap();

        // issue 147: a VM that answers with another status hands it back, typed.
        let teapot_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let teapot_port = teapot_ln.local_addr().unwrap().port();
        let teapot_thr = std::thread::spawn(move || {
            let (mut s, _) = teapot_ln.accept().unwrap();
            let mut b = [0_u8; 1024];
            assert!(s.read(&mut b).unwrap() > 0);
            s.write_all(b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let teapot = fetch_http_evidence("127.0.0.1", teapot_port, &nonce, 1024, deadline);
        let teapot = teapot.unwrap_err();
        assert_eq!(teapot.status(), Some(418));
        assert!(teapot.message().ends_with(": HTTP 418"), "{teapot:?}");
        teapot_thr.join().unwrap();

        // 2. Mismatched cert vs TLS signing key (relay / MITM) fails CertificateVerify.
        let ext = encode_cmw_extension(br#"{"boot":1}"#).unwrap();
        let opts = CertOpts {
            extn_value: Some(&ext),
            fault: CertFault::None,
        };
        let (cert_a, _, _) = build_p256_cert(opts);
        let (_, pkcs8_b, _) = build_p256_cert(opts);
        let bad_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_port = bad_ln.local_addr().unwrap().port();
        let bad_cfg = server_cfg(cert_a, pkcs8_b, true);
        let bad_thr = std::thread::spawn(move || {
            let (mut s, _) = bad_ln.accept().unwrap();
            let mut c = ServerConnection::new(bad_cfg).unwrap();
            while c.is_handshaking() {
                while c.wants_write() && c.write_tls(&mut s).is_ok() {}
                if c.is_handshaking()
                    && (c.read_tls(&mut s).unwrap_or(0) == 0 || c.process_new_packets().is_err())
                {
                    return;
                }
            }
        });
        let bad = connect_ra_tls(
            "127.0.0.1",
            bad_port,
            evidence_client_config().unwrap(),
            deadline,
        )
        .unwrap_err();
        assert_eq!(bad.kind(), FetchErrorKind::Tls, "{bad}");
        bad_thr.join().unwrap();
    }

    /// Serves one connection with `answer` after reading the request, then closes it.
    fn answer_once(answer: &'static [u8]) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0_u8; 1024];
            assert!(s.read(&mut b).unwrap() > 0);
            s.write_all(answer).unwrap();
        });
        (port, served)
    }

    // An owner exchange keeps the session open, so its answer is framed by `Content-Length`
    // alone: one over the cap is refused before the body is read, and one at the cap is read
    // whole. The `POST /secrets` answer is the largest the owner path reads.
    #[test]
    fn a_keep_alive_answer_over_its_cap_is_too_large() {
        let answer = |length: usize, body: &[u8]| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
            let mut pieces = vec![head.into_bytes()];
            pieces.extend(body.chunks(4096).map(<[u8]>::to_vec));
            let mut it = pieces.into_iter();
            read_http_response(
                &mut |dst| {
                    let src = it.next().unwrap_or_default();
                    dst[..src.len()].copy_from_slice(&src);
                    Ok(src.len())
                },
                true,
                MAX_SECRETS_ANSWER,
            )
        };
        let over = answer(MAX_SECRETS_ANSWER + 1, &[]).unwrap_err();
        assert_eq!(over.kind(), FetchErrorKind::TooLarge, "{over}");
        let full = vec![b'x'; MAX_SECRETS_ANSWER];
        assert_eq!(answer(MAX_SECRETS_ANSWER, &full).unwrap(), (200, full));
    }

    // The kind of each failure comes from where it failed, not from its message.
    #[test]
    fn a_failed_read_carries_its_kind() {
        let deadline = || Instant::now() + Duration::from_secs(10);
        let kind_of = |answer: &'static [u8], limit| {
            let (port, served) = answer_once(answer);
            let err = http_get("127.0.0.1", port, "/x", limit, deadline()).unwrap_err();
            served.join().unwrap();
            err.kind()
        };
        let teapot = b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(kind_of(teapot, 16), FetchErrorKind::Status(418));
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        assert_eq!(kind_of(big, 16), FetchErrorKind::TooLarge);
        assert_eq!(kind_of(b"SPDY/9 200\r\n\r\n", 16), FetchErrorKind::Protocol);
        let cut = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        assert_eq!(kind_of(cut, 16), FetchErrorKind::Connect);
        assert_eq!(kind_of(b"HTTP/1.1 2", 16), FetchErrorKind::Connect);

        // Nothing listens on a port just released.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let refused = http_get("127.0.0.1", port, "/x", 16, deadline()).unwrap_err();
        assert_eq!(refused.kind(), FetchErrorKind::Connect, "{refused}");
        assert_eq!(refused.status(), None);
        assert_eq!(refused.to_string(), refused.message());

        // A peer that ends the handshake with an alert (here: no ALPN in common) closed the
        // connection from its side; it failed none of this client's checks.
        let opts = CertOpts {
            extn_value: None,
            fault: CertFault::None,
        };
        let (cert, pkcs8, _) = build_p256_cert(opts);
        let mut cfg = (*server_cfg(cert, pkcs8, false)).clone();
        cfg.alpn_protocols = vec![b"other/1".to_vec()];
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut c = ServerConnection::new(cfg).unwrap();
            // The ClientHello is one small record, written at once by the client.
            assert!(c.read_tls(&mut s).unwrap() > 0);
            assert!(c.process_new_packets().is_err(), "no ALPN in common");
            while c.wants_write() && c.write_tls(&mut s).is_ok() {}
        });
        let alert = connect_ra_tls(
            "127.0.0.1",
            port,
            evidence_client_config().unwrap(),
            deadline(),
        )
        .unwrap_err();
        assert_eq!(alert.kind(), FetchErrorKind::Connect, "{alert}");
        served.join().unwrap();
    }

    fn complete_srv_handshake(conn: &mut ServerConnection, sock: &mut TcpStream) {
        while conn.is_handshaking() {
            while conn.wants_write() {
                conn.write_tls(sock).unwrap();
            }
            if conn.is_handshaking() && conn.read_tls(sock).unwrap() > 0 {
                conn.process_new_packets().unwrap();
            }
        }
    }

    fn parse_owner_sig_hdr(head: &str) -> Signature {
        let sig_line = head
            .lines()
            .find_map(|l| l.strip_prefix("x-hippius-owner-signature: "))
            .unwrap();
        let sig_bytes: [u8; 64] = (0..64)
            .map(|i| u8::from_str_radix(&sig_line[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        Signature::from_bytes(&sig_bytes)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one kept session carries the evidence, logs, and two secrets pushes, the second over 64 KiB"
    )]
    fn ratls_dual_port_kept_session_logs_and_secrets() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let nonce = [0xab_u8; 32];
        let ext = encode_cmw_extension(br#"{"boot":1}"#).unwrap();
        let (cert_a, pkcs8_a, spki_a) = build_p256_cert(CertOpts {
            extn_value: Some(&ext),
            fault: CertFault::None,
        });
        let app_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let app_port = app_ln.local_addr().unwrap().port();
        let ev_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let ev_port = ev_ln.local_addr().unwrap().port();
        let app_cfg = server_cfg(cert_a.clone(), pkcs8_a.clone(), false);
        let ev_cfg = server_cfg(cert_a, pkcs8_a, true);
        let expected_spki_hash = spki_sha256(&spki_a);

        let owner = OwnerKey::parse(hex(&[0x77; 32]).as_bytes()).unwrap();
        let owner_vk = VerifyingKey::from_bytes(&owner.public_key_bytes()).unwrap();

        let srv_thr = std::thread::spawn(move || {
            let (mut asock, _) = app_ln.accept().unwrap();
            let mut aconn = ServerConnection::new(app_cfg).unwrap();
            complete_srv_handshake(&mut aconn, &mut asock);
            assert_eq!(aconn.alpn_protocol(), None);

            let (mut esock, _) = ev_ln.accept().unwrap();
            let mut econn = ServerConnection::new(ev_cfg).unwrap();
            complete_srv_handshake(&mut econn, &mut esock);
            assert_eq!(econn.alpn_protocol(), Some(EVIDENCE_ALPN));

            let (h1, _) = read_srv_req(&mut econn, &mut esock);
            assert!(h1.starts_with("GET /.well-known/hippius/app-evidence?nonce="));
            write_srv_resp(&mut econn, &mut esock, 200, br#"{"ev":1}"#);

            let lnonce = [0x21_u8; 32];
            let (h2, _) = read_srv_req(&mut econn, &mut esock);
            assert!(h2.starts_with("GET /logs/nonce HTTP/1.1\r\n"));
            write_srv_resp(
                &mut econn,
                &mut esock,
                200,
                format!(r#"{{"nonce":"{}"}}"#, hex(&lnonce)).as_bytes(),
            );

            let (h3, _) = read_srv_req(&mut econn, &mut esock);
            let lmsg = owner_request_message(
                "hipc-vm-1",
                &expected_spki_hash,
                "GET",
                "/logs?service=web&tail=5",
                &lnonce,
            )
            .unwrap();
            owner_vk
                .verify_strict(&lmsg, &parse_owner_sig_hdr(&h3))
                .unwrap();
            write_srv_resp(&mut econn, &mut esock, 200, b"hello \x1b[31mred\n");

            let snonce = [0x34_u8; 32];
            let (h4, _) = read_srv_req(&mut econn, &mut esock);
            assert!(h4.starts_with("GET /secrets/nonce HTTP/1.1\r\n"));
            write_srv_resp(
                &mut econn,
                &mut esock,
                200,
                format!(r#"{{"nonce":"{}"}}"#, hex(&snonce)).as_bytes(),
            );

            let (h5, b5) = read_srv_req(&mut econn, &mut esock);
            let body_sha: [u8; 32] = Sha256::digest(&b5).into();
            let smsg = owner_body_request_message(
                "hipc-vm-1",
                &expected_spki_hash,
                "POST",
                "/secrets",
                &snonce,
                &body_sha,
            )
            .unwrap();
            owner_vk
                .verify_strict(&smsg, &parse_owner_sig_hdr(&h5))
                .unwrap();
            write_srv_resp(&mut econn, &mut esock, 200, br#"{"ok":true}"#);

            // issue 149: a body past rustls' 64 KiB send buffer arrives whole.
            let (h6, _) = read_srv_req(&mut econn, &mut esock);
            assert!(h6.starts_with("GET /secrets/nonce HTTP/1.1\r\n"));
            write_srv_resp(
                &mut econn,
                &mut esock,
                200,
                format!(r#"{{"nonce":"{}"}}"#, hex(&snonce)).as_bytes(),
            );
            let (_, b7) = read_srv_req(&mut econn, &mut esock);
            assert_eq!(b7.len(), 300 * 1024);
            assert!(b7.iter().all(|&b| b == b'x'));
            write_srv_resp(&mut econn, &mut esock, 200, br#"{"ok":true}"#);
        });

        let (fetched, kept) =
            fetch_ratls_evidence("127.0.0.1", app_port, ev_port, &nonce, 4096, true, deadline)
                .unwrap();
        assert_eq!(fetched.evidence, br#"{"ev":1}"#);
        assert_eq!(fetched.spki_sha256, expected_spki_hash);
        assert_eq!(fetched.app_port_spki_sha256, Some(expected_spki_hash));
        assert!(fetched.evidence_alpn);
        assert_eq!(fetched.cert_extension.as_deref(), Some(ext.as_slice()));

        let mut kept = kept.unwrap();
        let q = LogsQuery {
            service: "web".to_owned(),
            since: None,
            tail: Some(5),
        };
        let logs = kept.fetch_logs("hipc-vm-1", &owner, &q).unwrap();
        assert_eq!(logs, b"hello \\x1b[31mred\n");
        kept.push_secrets("hipc-vm-1", &owner, br#"{"v":1,"secrets":{"K":"dg=="}}"#)
            .unwrap();
        kept.push_secrets("hipc-vm-1", &owner, &vec![b'x'; 300 * 1024])
            .unwrap();
        srv_thr.join().unwrap();
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers CMW, leaf verifier, in-memory TLS 1.2 refusal, IpGate, and owner refusals"
    )]
    fn cmw_verifier_http_framing_and_refusal_branches() {
        // CMW decode errors.
        assert!(decode_cmw_extension(&vec![0; MAX_EXTENSION_LEN + 1]).is_err());
        assert!(decode_cmw_extension(&encode_tlv(0x04, &[])).is_err());
        assert!(decode_cmw_extension(&encode_tlv(0x30, &encode_tlv(0x02, &[1]))).is_err());
        assert!(decode_cmw_extension(&encode_tlv(0x30, &encode_tlv(0x04, &[0xff]))).is_err());
        let wrap_cbor =
            |c: Cbor| encode_tlv(0x30, &encode_tlv(0x04, &encode_canonical(&c).unwrap()));
        assert!(decode_cmw_extension(&wrap_cbor(Cbor::Uint(1))).is_err());
        assert!(decode_cmw_extension(&wrap_cbor(Cbor::Array(vec![Cbor::Uint(1)]))).is_err());
        assert!(
            decode_cmw_extension(&wrap_cbor(Cbor::Array(vec![
                Cbor::Text("wrong".to_owned()),
                Cbor::Bytes(vec![]),
            ])))
            .is_err()
        );

        // inspect_leaf + check_webpki_spki + RaTlsVerifier branches.
        let algs = crate::tls::provider().signature_verification_algorithms;
        let (no_ext_cert, _, _) = build_p256_cert(CertOpts {
            extn_value: None,
            fault: CertFault::None,
        });
        assert!(
            inspect_leaf(&no_ext_cert, &algs)
                .unwrap()
                .ra_tls_extension
                .is_none()
        );
        let empty_algs = WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        };
        assert!(inspect_leaf(&no_ext_cert, &empty_algs).is_err());
        assert!(check_webpki_spki(b"a", b"b").is_err());
        assert!(check_webpki_spki(b"bad", b"bad").is_err());

        // X.509 v1 cert (no [0] version) passes parse_x509 + self-sig, rejected by webpki (requires v3).
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let spki_alg = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, OID_EC_PUBLIC_KEY),
                encode_tlv(0x06, OID_SECP256R1),
            ]
            .concat(),
        );
        let spki = encode_tlv(
            0x30,
            &[
                spki_alg,
                encode_tlv(
                    0x03,
                    &[vec![0x00], kp.public_key().as_ref().to_vec()].concat(),
                ),
            ]
            .concat(),
        );
        let sig_alg = encode_tlv(0x30, &encode_tlv(0x06, OID_ECDSA_SHA256));
        let val = encode_tlv(
            0x30,
            &[
                encode_tlv(0x17, b"260101000000Z"),
                encode_tlv(0x17, b"360101000000Z"),
            ]
            .concat(),
        );
        let tbs = encode_tlv(
            0x30,
            &[
                encode_tlv(0x02, &[0x01]),
                sig_alg.clone(),
                rdn_cn(b"x"),
                val,
                rdn_cn(b"x"),
                spki,
            ]
            .concat(),
        );
        let sig = kp.sign(&rng, &tbs).unwrap();
        let v1_cert = encode_tlv(
            0x30,
            &[
                tbs,
                sig_alg,
                encode_tlv(0x03, &[vec![0x00], sig.as_ref().to_vec()].concat()),
            ]
            .concat(),
        );
        assert!(inspect_leaf(&v1_cert, &algs).is_err());

        // In-memory TLS 1.2 handshake invokes RaTlsVerifier::verify_tls12_signature and fails.
        let (tls12_cert, tls12_key, _) = build_p256_cert(CertOpts {
            extn_value: None,
            fault: CertFault::None,
        });
        let prov12 = Arc::new(crate::tls::provider());
        let sk12 = prov12
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls12_key)))
            .unwrap();
        let ck12 = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(tls12_cert)],
            sk12,
        ));
        let scfg12 = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&prov12))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(FixedResolver(ck12))),
        );
        let ccfg12 = Arc::new(
            ClientConfig::builder_with_provider(prov12)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(RaTlsVerifier::new(algs)))
                .with_no_client_auth(),
        );
        let sname = ServerName::try_from("localhost").unwrap();
        let mut cli12 = ClientConnection::new(ccfg12, sname.clone()).unwrap();
        let mut srv12 = ServerConnection::new(scfg12).unwrap();
        let mut wire = Vec::new();
        cli12.write_tls(&mut wire).unwrap();
        srv12.read_tls(&mut wire.as_slice()).unwrap();
        srv12.process_new_packets().unwrap();
        wire.clear();
        while srv12.wants_write() {
            srv12.write_tls(&mut wire).unwrap();
        }
        cli12.read_tls(&mut wire.as_slice()).unwrap();
        assert!(cli12.process_new_packets().is_err());

        let verifier = RaTlsVerifier::new(algs);
        let dummy_cert = CertificateDer::from(b"bad".to_vec());
        assert!(
            verifier
                .verify_server_cert(
                    &dummy_cert,
                    std::slice::from_ref(&dummy_cert),
                    &sname,
                    &[],
                    UnixTime::now()
                )
                .is_err()
        );
        assert!(
            verifier
                .verify_server_cert(&dummy_cert, &[], &sname, &[], UnixTime::now())
                .is_err()
        );
        assert!(leaf_spki_for_tls13(b"bad").is_err());

        // URL parsing, IpGate, retry_eintr, recv_resolved, and check_handshake_state.
        assert!(parse_tls_url("http://x:1").is_err());
        assert_eq!(
            parse_http_url("http://[::1]").unwrap(),
            ("::1".to_owned(), 9080)
        );
        assert!(parse_http_url("http://[::1").is_err());
        assert!(parse_http_url("http://:80").is_err());
        let mut g = IpGate::default();
        g.mark_touched();
        let mut g_zero = IpGate::with_timings(Duration::ZERO, Duration::ZERO);
        g_zero.mark_touched();
        g_zero
            .wait_poll(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        assert!(IpGate::new().wait_poll(past).is_err());

        let mut eintr_tries = 0_u8;
        let got_n = retry_eintr(&mut || {
            eintr_tries += 1;
            if eintr_tries == 1 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(7)
            }
        })
        .unwrap();
        assert_eq!(got_n, 7);

        let (_tx, rx) = std::sync::mpsc::channel::<io::Result<Vec<SocketAddr>>>();
        assert!(recv_resolved(&rx, Duration::ZERO).is_err());
        assert!(connect_tcp("localhost", 9, "HTTP", past).is_err());

        let one_cert = [CertificateDer::from(no_ext_cert)];
        assert!(
            check_handshake_state(
                Some(ProtocolVersion::TLSv1_2),
                Some(HandshakeKind::Full),
                Some(&one_cert)
            )
            .is_err()
        );
        assert!(
            check_handshake_state(
                Some(ProtocolVersion::TLSv1_3),
                Some(HandshakeKind::Resumed),
                Some(&one_cert)
            )
            .is_err()
        );
        assert!(
            check_handshake_state(
                Some(ProtocolVersion::TLSv1_3),
                Some(HandshakeKind::Full),
                None
            )
            .is_err()
        );
        assert!(
            check_handshake_state(
                Some(ProtocolVersion::TLSv1_3),
                Some(HandshakeKind::Full),
                Some(&[])
            )
            .is_err()
        );
        assert!(
            check_handshake_state(
                Some(ProtocolVersion::TLSv1_3),
                Some(HandshakeKind::Full),
                Some(&one_cert)
            )
            .is_ok()
        );

        for code in [400, 401, 403, 404, 409, 413, 429, 503, 500] {
            assert!(
                matches!(owner_refusal("op", code, br#"{"error":"e"}"#), OwnerHttpError::Refused { status, .. } if status == code)
            );
        }
        assert!(parse_nonce_response("op", b"bad").is_err());
        assert!(parse_nonce_response("op", b"{}").is_err());
        assert!(parse_nonce_response("op", br#"{"nonce":"zz"}"#).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers HTTP/1.1 framing matrix and multi-connection RA-TLS KeptSession server"
    )]
    fn http_response_parser_and_kept_session_edge_cases() {
        // format_http_request + read_http_response + dechunk error/framing paths.
        assert!(
            format_http_request(
                "h",
                &HttpReq {
                    method: "GET",
                    path: "bad",
                    headers: &[],
                    body: None,
                    keep_alive: false
                }
            )
            .is_err()
        );
        assert!(
            format_http_request(
                "::1",
                &HttpReq {
                    method: "GET",
                    path: "/x",
                    headers: &[("K\r\n", "v")],
                    body: None,
                    keep_alive: false
                }
            )
            .is_err()
        );
        assert!(
            format_http_request(
                "::1",
                &HttpReq {
                    method: "GET",
                    path: "/x",
                    headers: &[],
                    body: None,
                    keep_alive: false
                }
            )
            .unwrap()
            .contains("Host: [::1]")
        );

        let run_resp = |chunks: Vec<io::Result<&[u8]>>, keep: bool, limit: usize| {
            let mut it = chunks.into_iter();
            read_http_response(
                &mut |dst| match it.next() {
                    Some(Ok(src)) => {
                        dst[..src.len()].copy_from_slice(src);
                        Ok(src.len())
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(0),
                },
                keep,
                limit,
            )
        };
        let big_hdr = vec![b'a'; 6000];
        assert!(
            run_resp(
                vec![Ok(&big_hdr), Ok(&big_hdr), Ok(&big_hdr), Ok(b"x")],
                false,
                64
            )
            .is_err()
        );
        assert!(run_resp(vec![Err(io::Error::other("io"))], false, 64).is_err());
        assert!(run_resp(vec![Ok(b"HTTP/1.1 200 OK\r\n")], false, 64).is_err());
        assert!(run_resp(vec![Ok(b"\xff\r\n\r\n")], false, 64).is_err());
        assert!(run_resp(vec![Ok(b"BAD\r\n\r\n")], false, 64).is_err());
        let refused = run_resp(vec![Ok(b"HTTP/1.1 404 Not Found\r\n\r\n")], false, 64);
        assert_eq!(refused.unwrap(), (404, Vec::new()));
        assert!(run_resp(vec![Ok(b"HTTP/1.1 200 OK\r\nno-colon\r\n\r\n")], false, 64).is_err());
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n")],
                false,
                64
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![Ok(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
                )],
                false,
                64
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n")],
                false,
                64
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![Ok(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
                )],
                false,
                64
            )
            .is_err()
        );

        // keep_alive branches.
        assert!(run_resp(vec![Ok(b"HTTP/1.1 200 OK\r\n\r\n")], true, 64).is_err());
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")],
                true,
                5
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![
                    Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"),
                    Err(io::Error::other("io"))
                ],
                true,
                64
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")],
                true,
                64
            )
            .is_err()
        );
        assert_eq!(
            run_resp(
                vec![
                    Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"),
                    Ok(b"cd")
                ],
                true,
                64
            )
            .unwrap()
            .1,
            b"abcd"
        );
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc")],
                true,
                64
            )
            .is_err()
        );

        // close branches (Content-Length + EOF/chunked).
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")],
                false,
                5
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![
                    Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"),
                    Err(io::Error::other("io"))
                ],
                false,
                64
            )
            .is_err()
        );
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")],
                false,
                64
            )
            .is_err()
        );
        assert_eq!(
            run_resp(
                vec![
                    Ok(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"),
                    Ok(b"cd")
                ],
                false,
                64
            )
            .unwrap()
            .1,
            b"abcd"
        );
        let big_eof = vec![b'x'; 4200];
        assert!(run_resp(vec![Ok(b"HTTP/1.1 200 OK\r\n\r\n"), Ok(&big_eof)], false, 4).is_err());
        assert!(
            run_resp(
                vec![Ok(b"HTTP/1.1 200 OK\r\n\r\n"), Err(io::Error::other("io"))],
                false,
                64
            )
            .is_err()
        );
        assert_eq!(
            run_resp(vec![Ok(b"HTTP/1.1 200 OK\r\n\r\n"), Ok(b"eof")], false, 64)
                .unwrap()
                .1,
            b"eof"
        );
        assert_eq!(
            run_resp(
                vec![Ok(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"
                )],
                false,
                64
            )
            .unwrap()
            .1,
            b"hi"
        );
        assert!(
            run_resp(
                vec![Ok(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhi!!\r\n0\r\n\r\n"
                )],
                false,
                2
            )
            .is_err()
        );

        assert!(dechunk(b"no-crlf").is_err());
        assert!(dechunk(b"\xff\r\n").is_err());
        assert!(dechunk(b"zz\r\n").is_err());
        assert!(dechunk(b"5\r\nab").is_err());
        assert!(dechunk(b"2\r\nabXX").is_err());

        // Plain HTTP bad path / localhost resolution, TLS EOF during handshake, invalid ServerName,
        // KeptSession accessors, non-ALPN refusals, non-200 owner responses, and gated fetch.
        let deadline = Instant::now() + Duration::from_secs(10);
        let h_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let h_port = h_ln.local_addr().unwrap().port();
        let h_thr = std::thread::spawn(move || {
            drop(h_ln.accept().unwrap());
            drop(h_ln.accept().unwrap());
        });
        assert!(http_get("localhost", h_port, "bad-path", 64, deadline).is_err());
        assert!(http_get("127.0.0.1", h_port, "/x", 64, deadline).is_err());
        h_thr.join().unwrap();
        // Listener is dropped now: connection refused exercises connect_tcp error path.
        assert!(http_get("127.0.0.1", h_port, "/x", 64, deadline).is_err());

        assert!(connect_ra_tls("bad host", 443, app_client_config().unwrap(), deadline).is_err());
        let eof_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let eof_port = eof_ln.local_addr().unwrap().port();
        let eof_thr = std::thread::spawn(move || {
            let (mut s, _) = eof_ln.accept().unwrap();
            // The whole ClientHello record is read, so closing sends a FIN and not a reset
            // for unread data: the client must see a clean EOF mid-handshake. Its size depends
            // on the key shares offered (about 1.2 KB more with the post-quantum one).
            let mut header = [0_u8; 5];
            s.read_exact(&mut header).unwrap();
            let mut client_hello =
                vec![0_u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            s.read_exact(&mut client_hello).unwrap();
        });
        assert!(
            connect_ra_tls(
                "127.0.0.1",
                eof_port,
                app_client_config().unwrap(),
                deadline
            )
            .is_err()
        );
        eof_thr.join().unwrap();

        let ext = encode_cmw_extension(br#"{"b":1}"#).unwrap();
        let (cert, pkcs8, _) = build_p256_cert(CertOpts {
            extn_value: Some(&ext),
            fault: CertFault::None,
        });
        let no_alpn_cfg = server_cfg(cert.clone(), pkcs8.clone(), false);
        let alpn_cfg = server_cfg(cert, pkcs8, true);
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        let owner = OwnerKey::parse(hex(&[0x55; 32]).as_bytes()).unwrap();

        let srv = std::thread::spawn(move || {
            // Conn 1: non-ALPN session exercises accessors + ALPN refusal.
            let (mut s1, _) = ln.accept().unwrap();
            let mut c1 = ServerConnection::new(no_alpn_cfg).unwrap();
            complete_srv_handshake(&mut c1, &mut s1);

            // Conn 2: gated keep=false (get_close).
            let (mut s2, _) = ln.accept().unwrap();
            let mut c2 = ServerConnection::new(Arc::clone(&alpn_cfg)).unwrap();
            complete_srv_handshake(&mut c2, &mut s2);
            let _ = read_srv_req(&mut c2, &mut s2);
            write_srv_resp(&mut c2, &mut s2, 200, br#"{"ev":2}"#);
            c2.send_close_notify();
            while c2.wants_write() {
                c2.write_tls(&mut s2).unwrap();
            }

            // Conn 2b: keep=false answered 429 (issue 147: the status is typed).
            let (mut s2b, _) = ln.accept().unwrap();
            let mut c2b = ServerConnection::new(Arc::clone(&alpn_cfg)).unwrap();
            complete_srv_handshake(&mut c2b, &mut s2b);
            let _ = read_srv_req(&mut c2b, &mut s2b);
            write_srv_resp(&mut c2b, &mut s2b, 429, br#"{"error":"slow"}"#);

            // Conn 3: gated keep=true returning 503 on evidence.
            let (mut s3, _) = ln.accept().unwrap();
            let mut c3 = ServerConnection::new(Arc::clone(&alpn_cfg)).unwrap();
            complete_srv_handshake(&mut c3, &mut s3);
            let _ = read_srv_req(&mut c3, &mut s3);
            write_srv_resp(&mut c3, &mut s3, 503, br#"{"error":"busy"}"#);

            // Conn 4: kept session exercising non-200 nonce + non-200 logs/secrets + bad vm_id.
            let (mut s4, _) = ln.accept().unwrap();
            let mut c4 = ServerConnection::new(alpn_cfg).unwrap();
            complete_srv_handshake(&mut c4, &mut s4);
            let n_body = format!(r#"{{"nonce":"{}"}}"#, hex(&[0x12; 32]));
            // 1) /logs/nonce -> 429
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 429, br#"{"error":"slow"}"#);
            // 2) /logs/nonce -> 200 (then client fails on bad vm_id before sending /logs)
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 200, n_body.as_bytes());
            // 3) /logs/nonce -> 200, /logs -> 404
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 200, n_body.as_bytes());
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 404, br#"{"error":"gone"}"#);
            // 4) /secrets/nonce -> 409
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 409, br#"{"error":"done"}"#);
            // 5) /secrets/nonce -> 200 (then client fails on bad vm_id)
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 200, n_body.as_bytes());
            // 6) /secrets/nonce -> 200, POST /secrets -> 403
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 200, n_body.as_bytes());
            let _ = read_srv_req(&mut c4, &mut s4);
            write_srv_resp(&mut c4, &mut s4, 403, br#"{"error":"forbidden"}"#);
        });

        let mut sess1 =
            connect_ra_tls("127.0.0.1", port, app_client_config().unwrap(), deadline).unwrap();
        assert_eq!(sess1.host(), "127.0.0.1");
        assert_ne!(sess1.leaf().spki_der, [] as [u8; 0]);
        assert_eq!(sess1.ra_tls_extension(), Some(ext.as_slice()));
        sess1.set_deadline(deadline);
        assert_eq!(sess1.deadline(), deadline);
        assert!(format!("{sess1:?}").contains("KeptSession"));
        assert!(sess1.get_close("bad-path", 64).is_err());
        assert!(sess1.require_evidence_alpn().is_err());
        let ok_q = LogsQuery {
            service: "web".to_owned(),
            since: None,
            tail: None,
        };
        let bad_q = LogsQuery {
            service: String::new(),
            since: None,
            tail: None,
        };
        assert!(sess1.fetch_logs("vm-1", &owner, &bad_q).is_err());
        assert!(sess1.fetch_logs("vm-1", &owner, &ok_q).is_err());
        assert!(
            sess1
                .push_secrets("vm-1", &owner, &vec![0; MAX_SECRETS_BODY_BYTES + 1])
                .is_err()
        );
        assert!(sess1.push_secrets("vm-1", &owner, b"{}").is_err());
        drop(sess1);

        let mut gate = IpGate::with_timings(Duration::ZERO, Duration::ZERO);
        let (f2, k2) = fetch_ratls_evidence_gated(
            &mut gate,
            "127.0.0.1",
            port,
            port,
            &[1; 32],
            1024,
            false,
            deadline,
        )
        .unwrap();
        assert_eq!(f2.evidence, br#"{"ev":2}"#);
        assert!(k2.is_none());
        let mut gated = |keep| {
            fetch_ratls_evidence_gated(
                &mut gate,
                "127.0.0.1",
                port,
                port,
                &[1; 32],
                1024,
                keep,
                deadline,
            )
            .err()
            .and_then(|e| e.status())
        };
        assert_eq!(gated(false), Some(429));
        assert_eq!(gated(true), Some(503));

        let mut sess4 = connect_ra_tls(
            "127.0.0.1",
            port,
            evidence_client_config().unwrap(),
            deadline,
        )
        .unwrap();
        assert!(matches!(
            sess4.fetch_logs("vm-1", &owner, &ok_q),
            Err(OwnerHttpError::Refused { status: 429, .. })
        ));
        assert!(matches!(
            sess4.fetch_logs("BAD", &owner, &ok_q),
            Err(OwnerHttpError::Failed(_))
        ));
        assert!(matches!(
            sess4.fetch_logs("vm-1", &owner, &ok_q),
            Err(OwnerHttpError::Refused { status: 404, .. })
        ));
        assert!(matches!(
            sess4.push_secrets("vm-1", &owner, b"{}"),
            Err(OwnerHttpError::Refused { status: 409, .. })
        ));
        assert!(matches!(
            sess4.push_secrets("BAD", &owner, b"{}"),
            Err(OwnerHttpError::Failed(_))
        ));
        assert!(matches!(
            sess4.push_secrets("vm-1", &owner, b"{}"),
            Err(OwnerHttpError::Refused { status: 403, .. })
        ));
        drop(sess4);
        srv.join().unwrap();
    }

    // The kernel completes the connection from the listen queue, and nothing ever answers.
    #[test]
    fn a_silent_peer_is_reported_as_timed_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let deadline = || Instant::now() + Duration::from_millis(300);
        let plain = http_get("127.0.0.1", port, "/x", 16, deadline()).unwrap_err();
        assert!(plain.message().ends_with(IO_TIMED_OUT), "{plain:?}");
        assert_eq!(plain.kind(), FetchErrorKind::Timeout);
        let cfg = evidence_client_config().unwrap();
        let tls = connect_ra_tls("127.0.0.1", port, cfg, deadline()).unwrap_err();
        assert!(tls.message().ends_with(IO_TIMED_OUT), "{tls}");
        assert_eq!(tls.kind(), FetchErrorKind::Timeout);
    }
}
