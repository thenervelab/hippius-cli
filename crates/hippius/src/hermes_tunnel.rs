//! TLS 1.3 stream encryption and full-duplex TCP splicing over the `agentcore/tunnel.py` binary
//! `WebSocket` relay for `hippius hermes tunnel`.
//!
//! Each local connection accepted by `hippius hermes tunnel` opens a single-use `WebSocket`
//! tunnel (`{"type":"ready"}` handshake + 30-second `{"type":"ping"}` text keepalives, with zero
//! `ack` text frames), negotiates TLS 1.3 with the server holding the pinned key, and splices raw
//! HTTP/1.1 or `WebSocket` bytes bidirectionally through the relay.
//!
//! # What the pin proves
//!
//! The handshake is pinned to one SPKI SHA-256 digest with `ServerName`
//! `<vm_id>.hermes.hippius.internal`. The relay sees only ciphertext as long as that pin names
//! `hermes-gate`'s key. Nothing here checks that it does: `hippius-backend` supplies
//! `gate_tls_cert_pem` and `gate_tls_spki_sha256` and asserts that the key lives in `hermes-gate`
//! (`:443` inside the SEV-SNP CVM), but no attestation report binding the key reaches the client.
//! A pin the backend alone supplies therefore protects only against the relay, not against the
//! backend, which could hand out a key of its own and read the traffic. The caller decides where
//! the pin comes from: a digest the user checked out of band, or one recorded on first use with
//! [`store_hermes_gate_pin`] and held to on every later run.

#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read, Write as _};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::Deserialize;

use crate::app_verify::amd::ct_eq;
use crate::app_verify::der::{parse_x509, take_tlv, whole_tlv};
use crate::app_verify::owner::decode_hex32_lower;
use crate::app_verify::ratls::inspect_leaf;
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::private_file::{self, Guarded, NamedBy, PrivateFile};
use crate::sandbox::map_tunnel_error_code;
use crate::sandbox::ws_tunnel::{
    MAX_WS_WRITE_CHUNK_BYTES, OPCODE_BINARY, OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT,
    PollFrame, WsByteStream,
};

/// Internal DNS suffix bound into every `hermes-gate` X.509 certificate SAN (`<vm_id>.hermes.hippius.internal`).
pub const HERMES_GATE_DOMAIN_SUFFIX: &str = "hermes.hippius.internal";

/// Maximum uplink chunks drained from the local TCP socket before polling downlink `WebSocket`
/// frames, preventing a sustained upload from starving downlink frames or keepalive pings.
pub const MAX_UPLINK_CHUNKS_PER_PASS: usize = 16;

/// Poll slice for non-blocking `WebSocket` frame reads during full-duplex splicing (`5ms`).
const DEFAULT_POLL_SLICE: Duration = Duration::from_millis(5);

/// Per-frame socket read/write timeout once a frame or TLS write is in flight (`30s`).
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Trailing drain window after the local TCP caller closes its write half (`500ms`).
const DEFAULT_EOF_DRAIN: Duration = Duration::from_millis(500);

/// Local TCP read chunk size (`16 KiB`, matching one TLS 1.3 record).
const LOCAL_READ_CHUNK_BYTES: usize = 16 * 1024;

/// DER OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// DER OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// DER OID `2.5.29.37` (`id-ce-extKeyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];

/// DER OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";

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

/// Authenticated trust material for a `hermes-gate` TLS 1.3 handshake (`vm_id` is always required;
/// at least one of `cert_pem` or `spki_sha256` must be populated — unpinned certificates are
/// never accepted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HermesGateTrust {
    /// Pinned X.509 certificate PEM (`gate_tls_cert_pem`), optionally cross-checked against an
    /// explicit SPKI SHA-256 pin (`--pin-spki-sha256` or `gate_tls_spki_sha256`).
    CertPem {
        /// PEM-encoded `hermes-gate` server certificate.
        cert_pem: String,
        /// Optional expected 32-byte SPKI SHA-256 digest.
        spki_sha256: Option<[u8; 32]>,
    },
    /// Pinned 32-byte SHA-256 digest of `hermes-gate`'s DER `SubjectPublicKeyInfo`.
    SpkiPin([u8; 32]),
}

/// Built `rustls` TLS 1.3 client configuration and canonical SNI `ServerName`
/// (`<vm_id>.hermes.hippius.internal`) for one `hermes-gate` instance.
#[derive(Debug, Clone)]
pub struct HermesGateTlsClient {
    /// TLS 1.3 `ClientConfig` pinned strictly to the target instance.
    pub config: Arc<ClientConfig>,
    /// Canonical `ServerName` (`<vm_id>.hermes.hippius.internal`).
    pub server_name: ServerName<'static>,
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

/// Formats the canonical `hermes-gate` TLS hostname `<vm_id>.hermes.hippius.internal` and parses
/// it into a `rustls` [`ServerName`].
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `vm_id` cannot form a valid DNS `ServerName`.
pub fn hermes_gate_server_name(vm_id: &str) -> Result<ServerName<'static>> {
    let trimmed = vm_id.trim();
    if trimmed.is_empty() || trimmed.contains('.') {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid Hermes instance `vm_id` `{trimmed}` for TLS server name"),
        ));
    }
    let dns = format!("{trimmed}.{HERMES_GATE_DOMAIN_SUFFIX}");
    ServerName::try_from(dns.clone()).map_err(|_| {
        Error::new(
            Failure::Validation,
            format!("invalid Hermes TLS DNS server name `{dns}`"),
        )
    })
}

/// Parses a 64-character hexadecimal SHA-256 `SubjectPublicKeyInfo` pin into 32 bytes.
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

/// Resolves fail-closed [`HermesGateTrust`] from optional `cert_pem` (`gate_tls_cert_pem`) and
/// optional `spki_sha256` (`--pin-spki-sha256` or `gate_tls_spki_sha256`).
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error when neither `cert_pem` nor `spki_sha256` is available.
pub fn resolve_hermes_gate_trust(
    cert_pem: Option<&str>,
    spki_sha256: Option<[u8; 32]>,
) -> Result<HermesGateTrust> {
    let clean_pem = cert_pem.map(str::trim).filter(|s| !s.is_empty());
    match (clean_pem, spki_sha256) {
        (Some(pem), pin) => Ok(HermesGateTrust::CertPem {
            cert_pem: pem.to_owned(),
            spki_sha256: pin,
        }),
        (None, Some(pin)) => Ok(HermesGateTrust::SpkiPin(pin)),
        (None, None) => Err(Error::new(
            Failure::Validation,
            "refusing unauthenticated Hermes tunnel TLS handshake: server provided neither \
             `gate_tls_cert_pem` nor `gate_tls_spki_sha256`, and `--pin-spki-sha256` was not passed",
        )
        .with_hint(
            "wait until the Hermes instance finishes provisioning its TLS certificate, or pass \
             `--pin-spki-sha256 <HEX64>`",
        )),
    }
}

/// The SPKI SHA-256 digest of the self-signed `hermes-gate` certificate `cert_pem`, after its
/// signature and structure are checked. Says nothing about who holds the key.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `cert_pem` is not one valid certificate.
pub fn hermes_gate_cert_spki_sha256(cert_pem: &str) -> Result<[u8; 32]> {
    let cert_der = decode_single_cert_pem(cert_pem)?;
    let algs = crate::tls::ring_provider().signature_verification_algorithms;
    inspect_leaf(cert_der.as_ref(), &algs)
        .map(|leaf| leaf.spki_sha256)
        .map_err(|e| {
            Error::new(
                Failure::Validation,
                format!("invalid `gate_tls_cert_pem`: {e}"),
            )
        })
}

/// The directory, beside the config file, that holds one pinned `hermes-gate` key per `vm_id`.
const PIN_DIRECTORY: &str = "hermes-gate-pins";

/// The pin file as messages name it.
const PIN_FILE: Guarded = Guarded {
    what: "the Hermes gate pin file",
    holds: "a pinned TLS key digest",
    included: None,
    named_by: NamedBy::Variable("HIPPIUS_CONFIG"),
};

/// The file that pins `vm_id`'s `hermes-gate` key: `hermes-gate-pins/<vm_id>` in the directory
/// of the config file `config_path`.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `vm_id` is empty or holds a character other than
/// an ASCII letter, a digit, `-`, or `_`, so no `vm_id` can name a path outside the directory.
pub fn hermes_gate_pin_path(config_path: &Path, vm_id: &str) -> Result<PathBuf> {
    let safe = !vm_id.is_empty()
        && vm_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !safe {
        return Err(Error::new(
            Failure::Validation,
            format!("invalid Hermes instance `vm_id` `{vm_id}` for a pin file name"),
        ));
    }
    Ok(private_file::directory(config_path)
        .join(PIN_DIRECTORY)
        .join(vm_id))
}

/// The `hermes-gate` key digest pinned in `path`, or `None` when nothing is pinned there. The
/// file and its directory are held to the config file's checks. Creates nothing.
///
/// # Errors
///
/// `usage` when a check refuses the file, or when it holds anything but 64 hex digits.
pub fn load_hermes_gate_pin(path: &Path) -> Result<Option<[u8; 32]>> {
    let Some(raw) = PrivateFile::load(path, PIN_FILE)? else {
        return Ok(None);
    };
    parse_stored_pin(path, &raw).map(Some)
}

/// Pins `pin` in `path` when nothing is pinned there yet, creating the file with mode `0600`
/// and its directories with mode `0700`, under the file's lock. A pin already there is never
/// replaced: the same pin passes, and another one is refused, so a key the backend changes
/// after the first use cannot take over.
///
/// # Errors
///
/// `usage` when a check refuses the file or the write fails; [`Failure::Validation`] when
/// another pin is already recorded.
pub fn store_hermes_gate_pin(path: &Path, pin: [u8; 32]) -> Result<()> {
    let file = PrivateFile::ensure(path, PIN_FILE)?;
    let _lock = file.lock()?;
    if let Some(raw) = file.read()? {
        let stored = parse_stored_pin(path, &raw)?;
        if !ct_eq(&stored, &pin) {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "{} already pins the `hermes-gate` TLS key `{}`, not `{}`",
                    crate::phrase::quote_path(path),
                    hex(&stored),
                    hex(&pin)
                ),
            ));
        }
        return Ok(());
    }
    file.write(format!("{}\n", hex(&pin)).as_bytes())
}

fn parse_stored_pin(path: &Path, raw: &[u8]) -> Result<[u8; 32]> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|text| decode_hex32_lower(text.trim()))
        .ok_or_else(|| {
            let shown = crate::phrase::quote_path(path);
            Error::usage(
                format!("{} {shown} is not 64 lowercase hex digits", PIN_FILE.what),
                format!(
                    "remove {shown}, check the instance's key out of band, and pass it with \
                     `--pin-spki-sha256`"
                ),
            )
        })
}

/// Decodes a single X.509 certificate from PEM (`-----BEGIN CERTIFICATE-----`).
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `pem` does not contain exactly one valid base64 DER
/// certificate block.
pub fn decode_single_cert_pem(pem: &str) -> Result<CertificateDer<'static>> {
    let trimmed = pem.trim();
    let Some(after_begin) = trimmed.strip_prefix(PEM_CERT_BEGIN) else {
        return Err(Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: missing `-----BEGIN CERTIFICATE-----` header",
        ));
    };
    let Some((b64_block, trailing)) = after_begin.split_once(PEM_CERT_END) else {
        return Err(Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: missing `-----END CERTIFICATE-----` footer",
        ));
    };
    if !trailing.trim().is_empty() {
        return Err(Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: unexpected trailing data after certificate block",
        ));
    }
    if !b64_block.is_ascii() {
        return Err(Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: non-ASCII characters in PEM body",
        ));
    }
    let compact: String = b64_block
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: empty certificate body",
        ));
    }
    let der = Base64::decode_vec(&compact).map_err(|_| {
        Error::new(
            Failure::Validation,
            "invalid `gate_tls_cert_pem`: malformed base64 in certificate body",
        )
    })?;
    Ok(CertificateDer::from(der))
}

/// Custom TLS 1.3 `ServerCertVerifier` used ONLY when authenticating `hermes-gate` via an explicit
/// 32-byte `gate_tls_spki_sha256` pin without a full `gate_tls_cert_pem`.
///
/// Requires:
/// 1. Single self-signed X.509v3 end-entity leaf passing `inspect_leaf` (signature + `webpki` SPKI
///    agreement + `is_ca == false` + no unknown critical extensions).
/// 2. Constant-time `spki_sha256` equality against `expected_spki_sha256`.
/// 3. Current wall-clock time within `[not_before_unix, not_after_unix]`.
/// 4. Subject `CN == vm_id`, SAN DNS name `<vm_id>.hermes.hippius.internal`, and `serverAuth` EKU
///    (when EKU extension is present).
/// 5. TLS 1.3 `CertificateVerify` handshake signature over the leaf SPKI (TLS 1.2 is refused).
#[derive(Debug)]
pub struct HermesPinnedSpkiVerifier {
    algs: WebPkiSupportedAlgorithms,
    expected_spki_sha256: [u8; 32],
    expected_vm_id: String,
    expected_dns_san: String,
}

impl HermesPinnedSpkiVerifier {
    /// Creates a new [`HermesPinnedSpkiVerifier`] bound to `expected_spki_sha256` and `vm_id`.
    pub fn new(
        algs: WebPkiSupportedAlgorithms,
        expected_spki_sha256: [u8; 32],
        vm_id: &str,
    ) -> Self {
        Self {
            algs,
            expected_spki_sha256,
            expected_vm_id: vm_id.to_owned(),
            expected_dns_san: format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}"),
        }
    }
}

impl ServerCertVerifier for HermesPinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "hermes-gate TLS: expected a single self-signed end-entity certificate".to_owned(),
            ));
        }
        let leaf = inspect_leaf(end_entity.as_ref(), &self.algs).map_err(map_x509_err)?;
        if !ct_eq(&leaf.spki_sha256, &self.expected_spki_sha256) {
            return Err(rustls::Error::General(
                "hermes-gate TLS: server leaf SPKI SHA-256 does not match pinned digest".to_owned(),
            ));
        }
        verify_leaf_identity_and_validity(
            end_entity.as_ref(),
            &self.expected_vm_id,
            &self.expected_dns_san,
            now,
        )?;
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
        let parsed = parse_x509(cert.as_ref()).map_err(map_x509_err)?;
        let spki = SubjectPublicKeyInfoDer::from(parsed.spki_raw);
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn map_x509_err<E: std::fmt::Display>(err: E) -> rustls::Error {
    rustls::Error::General(format!("hermes-gate TLS certificate: {err}"))
}

fn verify_leaf_identity_and_validity(
    cert_der: &[u8],
    expected_vm_id: &str,
    expected_dns_san: &str,
    now: UnixTime,
) -> std::result::Result<(), rustls::Error> {
    let parsed = parse_x509(cert_der).map_err(map_x509_err)?;
    let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    if now_secs < parsed.not_before_unix || now_secs > parsed.not_after_unix {
        return Err(rustls::Error::General(
            "hermes-gate TLS: server certificate is expired or not yet valid".to_owned(),
        ));
    }
    let has_cn = subject_has_cn(parsed.subject_raw, expected_vm_id)?;
    let has_san = match parsed.extension(OID_SUBJECT_ALT_NAME) {
        Some(ext) => san_has_dns_name(ext.value, expected_dns_san)?,
        None => false,
    };
    if !has_cn || !has_san {
        return Err(rustls::Error::General(format!(
            "hermes-gate TLS: certificate must bind CN `{expected_vm_id}` and SAN `{expected_dns_san}`"
        )));
    }
    if let Some(eku_ext) = parsed.extension(OID_EXT_KEY_USAGE)
        && !eku_has_server_auth(eku_ext.value)?
    {
        return Err(rustls::Error::General(
            "hermes-gate TLS: ExtendedKeyUsage does not permit serverAuth".to_owned(),
        ));
    }
    Ok(())
}

fn subject_has_cn(
    subject_raw: &[u8],
    expected_cn: &str,
) -> std::result::Result<bool, rustls::Error> {
    let mut seq = whole_tlv(subject_raw, 0x30).map_err(map_x509_err)?;
    while !seq.is_empty() {
        let (rdn, rest_seq) = take_tlv(seq).map_err(map_x509_err)?;
        seq = rest_seq;
        if rdn.tag != 0x31 {
            return Err(rustls::Error::General(
                "hermes-gate subject RDN is not a SET".to_owned(),
            ));
        }
        let mut set_bytes = rdn.value;
        while !set_bytes.is_empty() {
            let (atav, rest_set) = take_tlv(set_bytes).map_err(map_x509_err)?;
            set_bytes = rest_set;
            if atav.tag != 0x30 {
                return Err(rustls::Error::General(
                    "hermes-gate subject ATAV is not a SEQUENCE".to_owned(),
                ));
            }
            let (oid, val_rest) = take_tlv(atav.value).map_err(map_x509_err)?;
            let (val, tail) = take_tlv(val_rest).map_err(map_x509_err)?;
            if oid.tag == 0x06
                && oid.value == OID_COMMON_NAME
                && tail.is_empty()
                && matches!(val.tag, 0x0c | 0x13 | 0x16)
                && val.value == expected_cn.as_bytes()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn san_has_dns_name(
    ext_val: &[u8],
    expected_dns: &str,
) -> std::result::Result<bool, rustls::Error> {
    let mut names = whole_tlv(ext_val, 0x30).map_err(map_x509_err)?;
    while !names.is_empty() {
        let (gn, rest) = take_tlv(names).map_err(map_x509_err)?;
        names = rest;
        // dNSName is [2] IMPLICIT IA5String (tag 0x82)
        if gn.tag == 0x82
            && let Ok(dns) = std::str::from_utf8(gn.value)
            && dns.eq_ignore_ascii_case(expected_dns)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn eku_has_server_auth(ext_val: &[u8]) -> std::result::Result<bool, rustls::Error> {
    let mut oids = whole_tlv(ext_val, 0x30).map_err(map_x509_err)?;
    while !oids.is_empty() {
        let (oid, rest) = take_tlv(oids).map_err(map_x509_err)?;
        oids = rest;
        if oid.tag == 0x06 && oid.value == OID_KP_SERVER_AUTH {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Builds an authenticated TLS 1.3 [`HermesGateTlsClient`] for `vm_id` from `trust`:
/// - [`HermesGateTrust::CertPem`]: decodes `cert_pem`, verifies its X.509 self-signature,
///   `CN == vm_id`, SAN `<vm_id>.hermes.hippius.internal`, and optional `spki_sha256` pin, and
///   builds a standard `rustls` [`ClientConfig`] with a [`RootCertStore`] containing ONLY that
///   certificate (so `rustls-webpki` enforces SAN, validity window, server-auth EKU, and TLS 1.3
///   `CertificateVerify` signature).
/// - [`HermesGateTrust::SpkiPin`]: builds a TLS 1.3 [`ClientConfig`] backed by
///   [`HermesPinnedSpkiVerifier`], enforcing exact SPKI SHA-256 match, valid signature,
///   `CN == vm_id`, SAN `<vm_id>.hermes.hippius.internal`, validity window, and server-auth EKU.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if `vm_id` or `cert_pem` is malformed, fails X.509/SAN
/// checks, or disagrees with `spki_sha256`.
pub fn build_hermes_tls_client(
    vm_id: &str,
    trust: &HermesGateTrust,
) -> Result<HermesGateTlsClient> {
    let server_name = hermes_gate_server_name(vm_id)?;
    let expected_dns = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    let provider = Arc::new(crate::tls::ring_provider());
    let algs = provider.signature_verification_algorithms;

    let mut cfg = match trust {
        HermesGateTrust::CertPem {
            cert_pem,
            spki_sha256: maybe_pin,
        } => {
            let cert_der = decode_single_cert_pem(cert_pem)?;
            let leaf = inspect_leaf(cert_der.as_ref(), &algs).map_err(|e| {
                Error::new(
                    Failure::Validation,
                    format!("invalid `gate_tls_cert_pem`: {e}"),
                )
            })?;
            if let Some(pin) = maybe_pin
                && !ct_eq(&leaf.spki_sha256, pin)
            {
                return Err(Error::new(
                    Failure::Validation,
                    "`gate_tls_cert_pem` SPKI SHA-256 does not match pinned digest",
                ));
            }
            verify_leaf_identity_and_validity(
                cert_der.as_ref(),
                vm_id,
                &expected_dns,
                UnixTime::now(),
            )
            .map_err(|e| Error::new(Failure::Validation, e.to_string()))?;

            let mut roots = RootCertStore::empty();
            roots
                .add(cert_der)
                .expect("webpki-verified leaf certificate is valid for RootCertStore");
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("ring provider supports TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        HermesGateTrust::SpkiPin(pin) => {
            let verifier = Arc::new(HermesPinnedSpkiVerifier::new(algs, *pin, vm_id));
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("ring provider supports TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
    };

    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(HermesGateTlsClient {
        config: Arc::new(cfg),
        server_name,
    })
}

/// Establishes authenticated TLS 1.3 with `hermes-gate` over `ws` (which has already completed its
/// `101` upgrade and received `{"type":"ready"}`) and splices raw HTTP/1.1 or `WebSocket` bytes
/// bidirectionally with `local_tcp` using default timings.
///
/// # Errors
///
/// Returns an [`Error`] if the inner TLS 1.3 handshake fails or if the `WebSocket` tunnel reports
/// an application error frame.
pub fn splice_hermes_tls_stream(
    local_tcp: TcpStream,
    ws: &mut WsByteStream,
    tls_client: &HermesGateTlsClient,
) -> Result<HermesSpliceStats> {
    splice_hermes_tls_stream_with_timings(local_tcp, ws, tls_client, HermesSpliceTimings::default())
}

/// Establishes authenticated TLS 1.3 with `hermes-gate` over `ws` and splices bytes
/// bidirectionally with `local_tcp` using explicit [`HermesSpliceTimings`].
///
/// # Errors
///
/// Returns an [`Error`] if the inner TLS 1.3 handshake fails or if the `WebSocket` tunnel reports
/// an application error frame.
pub fn splice_hermes_tls_stream_with_timings(
    local_tcp: TcpStream,
    ws: &mut WsByteStream,
    tls_client: &HermesGateTlsClient,
    timings: HermesSpliceTimings,
) -> Result<HermesSpliceStats> {
    drop(local_tcp.set_nodelay(true));
    let mut tls_conn = ClientConnection::new(
        Arc::clone(&tls_client.config),
        tls_client.server_name.clone(),
    )
    .expect("TLS 1.3 ClientConnection creation with valid ServerName succeeds");

    complete_tls13_handshake(&mut tls_conn, ws, timings.io_timeout)?;

    let mut local_reader = local_tcp.try_clone().map_err(map_hermes_ws_io_err)?;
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

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_hermes_ws_io_err(err: io::Error) -> Error {
    Error::new(
        Failure::Unavailable,
        format!("the Hermes WebSocket tunnel I/O failed: {err}"),
    )
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_tls_handshake_err(err: io::Error) -> Error {
    Error::new(
        Failure::Validation,
        format!("hermes-gate TLS 1.3 handshake over tunnel failed: {err}"),
    )
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_tls_decrypt_err(err: rustls::Error) -> Error {
    Error::new(
        Failure::Validation,
        format!("hermes-gate TLS 1.3 record decryption failed: {err}"),
    )
}

fn complete_tls13_handshake(
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    io_timeout: Duration,
) -> Result<()> {
    ws.arm_io_timeout(io_timeout);
    while tls_conn.is_handshaking() {
        let _io = tls_conn.complete_io(ws).map_err(map_tls_handshake_err)?;
    }
    flush_tls_to_ws(tls_conn, ws, io_timeout)
}

fn classify_local_read(res: io::Result<usize>, buf: &[u8]) -> Option<LocalChunk> {
    match res {
        Ok(0) => Some(LocalChunk::Eof),
        Ok(n) => Some(LocalChunk::Data(buf[..n].to_vec())),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => None,
        Err(_) => Some(LocalChunk::Err),
    }
}

fn read_local_socket_loop(reader: &mut dyn Read, tx: &SyncSender<LocalChunk>) {
    let mut buf = [0_u8; LOCAL_READ_CHUNK_BYTES];
    loop {
        if let Some(chunk) = classify_local_read(reader.read(&mut buf), &buf) {
            let is_terminal = !matches!(chunk, LocalChunk::Data(_));
            if tx.send(chunk).is_err() || is_terminal {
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
            .map_err(map_hermes_ws_io_err)?;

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
                ws.maybe_send_text_ping(timings.io_timeout)
                    .map_err(map_hermes_ws_io_err)?;
            }
        }
    }
}

/// Drains at most [`MAX_UPLINK_CHUNKS_PER_PASS`] (`16`) local uplink chunks per pass so sustained
/// local uploads yield back to [`WsByteStream::try_poll_server_frame`] and never starve downlink
/// `WebSocket` frames.
fn drain_local_uplink(
    rx: &Receiver<LocalChunk>,
    tls_conn: &mut ClientConnection,
    ws: &mut WsByteStream,
    (stats, local_eof_at): (&mut HermesSpliceStats, &mut Option<Instant>),
    io_timeout: Duration,
) -> Result<bool> {
    let mut drained = 0_usize;
    while local_eof_at.is_none() && drained < MAX_UPLINK_CHUNKS_PER_PASS {
        match rx.try_recv() {
            Ok(LocalChunk::Data(chunk)) => {
                drained += 1;
                tls_conn
                    .writer()
                    .write_all(&chunk)
                    .expect("rustls in-memory plaintext buffer write is infallible");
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
            .expect("Vec<u8> TLS record buffer write is infallible");
        for chunk in encrypted.chunks(MAX_WS_WRITE_CHUNK_BYTES) {
            ws.arm_io_timeout(io_timeout);
            ws.write_masked_frame(OPCODE_BINARY, chunk)
                .map_err(map_hermes_ws_io_err)?;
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
            ws.write_masked_frame(OPCODE_PONG, payload)
                .map_err(map_hermes_ws_io_err)?;
            Ok(false)
        }
        OPCODE_PONG => Ok(false),
        OPCODE_TEXT => {
            let msg: TunnelControlFrame =
                serde_json::from_slice(payload).map_err(map_control_json_err)?;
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

fn map_control_json_err(err: serde_json::Error) -> Error {
    drop(err);
    Error::new(
        Failure::Unavailable,
        "the Hermes WebSocket tunnel sent malformed JSON control frame",
    )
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
        let _n = tls_conn
            .read_tls(&mut cursor)
            .expect("Cursor<&[u8]> TLS record buffer read is infallible");
        let io_state = tls_conn
            .process_new_packets()
            .map_err(map_tls_decrypt_err)?;
        flush_tls_to_ws(tls_conn, ws, io_timeout)?;
        let mut plain = [0_u8; LOCAL_READ_CHUNK_BYTES];
        while let Ok(read_n) = tls_conn.reader().read(&mut plain) {
            if read_n == 0 {
                break;
            }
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
