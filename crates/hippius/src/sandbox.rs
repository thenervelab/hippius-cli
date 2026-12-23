//! Confidential sandbox RA-TLS mTLS client (over the zero-install WebSocket L4 byte tunnel or
//! direct private-network `wt0:8443`), Ed25519 owner identity, and local AMD SEV-SNP attestation
//! verification.
//!
//! Every workload operation (`exec`, `files/{write,read,list,delete}`, and `secrets`) verifies
//! the sandbox's AMD SEV-SNP attestation chain (`ARK -> ASK -> VCEK -> report`), `REPORT_DATA`
//! binding to `ratls_spki_sha256`, and `hippius.sandbox_owner_pk` in `measured_cmdline` locally
//! before opening an end-to-end TLS 1.3 mTLS connection pinned to `ratls_spki_sha256`.

#![forbid(unsafe_code)]

pub mod receipt;
pub mod ws_tunnel;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use self::receipt::{
    SANDBOX_EXEC_RECEIPT_DOMAIN, SANDBOX_EXEC_RECEIPT_SCHEMA, SandboxExecReceipt,
    SandboxReceiptInput, SandboxReceiptVerdict, sign_sandbox_exec_receipt,
    verify_sandbox_exec_receipt, verify_sandbox_exec_receipt_with_roots,
};
pub use self::ws_tunnel::{
    WsByteStream, compute_ws_accept, map_tunnel_error_code, validate_ws_url_for_api,
};

use base64ct::{Base64, Encoding as _};
use ed25519_dalek::{Signer as _, SigningKey};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, ProtocolVersion,
    SignatureScheme, StreamOwned,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

use crate::app_verify::amd::{
    CertInputs, ChainTime, Product, ReportTcbs, TrustRoots, builtin_floor, check_tcb, ct_eq,
    parse_report, verify_chain,
};
use crate::app_verify::der::{encode_tlv, parse_x509};
use crate::app_verify::owner::{OwnerKey, decode_hex32_lower};
use crate::app_verify::ratls::{IO_TIMED_OUT, inspect_leaf};
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::private_file::{Guarded, NamedBy, PrivateFile};
use crate::routes::sandboxes::{SandboxAttestationView, SandboxStatus, SandboxView};

/// Default port of the sandbox guest agent on the `NetBird` `wt0` interface.
pub const DEFAULT_AGENT_PORT: u16 = 8443;

/// Domain tag bound into the sandbox guest SEV-SNP `REPORT_DATA` (`SHA-512`).
pub const SANDBOX_REPORT_DATA_DOMAIN: &[u8] = b"HIPPIUS_SANDBOX_AGENT_V1";

/// The variable that names the `dm-verity.root` digests to accept.
const VERITY_ROOTS_VARIABLE: &str = "HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS";

const POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;
const POLICY_DEBUG_BIT: u64 = 1 << 19;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FILE_READ_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_NDJSON_LINE_BYTES: usize = 24 * 1024 * 1024;
const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const HARD_MAX_EXEC_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Returns the default path of the reusable sandbox Ed25519 owner key:
/// `$HOME/.config/hippius/sandbox_owner.key`.
///
/// # Errors
///
/// Returns a `usage` error if `HOME` is unset or empty.
pub fn default_owner_key_path(home: Option<PathBuf>) -> Result<PathBuf> {
    match home.filter(|h| !h.as_os_str().is_empty()) {
        Some(home) => Ok(home
            .join(".config")
            .join("hippius")
            .join("sandbox_owner.key")),
        None => Err(Error::usage(
            "`HOME` is not set, so the sandbox owner key has no default path",
            "pass `--owner-key-file <path>` to name an Ed25519 key file",
        )),
    }
}

/// Reusable client Ed25519 identity for sandbox ownership and TLS 1.3 mTLS authentication.
///
/// `SigningKey` clears its seed on drop (`ed25519-dalek`'s `zeroize` feature). `Debug` prints
/// only the public key hex.
pub struct SandboxOwnerKey(SigningKey);

impl fmt::Debug for SandboxOwnerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SandboxOwnerKey")
            .field(&self.public_key_hex())
            .finish()
    }
}

impl SandboxOwnerKey {
    /// Generates a fresh random Ed25519 owner key using OS CSPRNG (`getrandom`).
    ///
    /// # Errors
    ///
    /// Returns an `internal` error if OS randomness fails.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(&mut *seed).map_err(os_random_err)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Loads an existing Ed25519 owner key from `path` (PKCS#8 PEM, OpenSSH PEM, or 64 lowercase
    /// hex seed, mode `0600`).
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if the file is missing, insecure, or malformed.
    pub fn load(path: &Path, flag: &'static str) -> Result<Self> {
        let owner = OwnerKey::load(path, flag)?;
        Ok(Self(owner.signing_key().clone()))
    }

    /// Loads an existing owner key from `explicit` (`--owner-key-file`) or the default path
    /// (`~/.config/hippius/sandbox_owner.key`).
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if the key file does not exist or fails permission/parse checks.
    pub fn load_existing(explicit: Option<&Path>, home: Option<PathBuf>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path, "--owner-key-file");
        }
        let path = default_owner_key_path(home)?;
        let guarded = default_key_guarded();
        let Some(bytes) = PrivateFile::load(&path, guarded)? else {
            return Err(Error::usage(
                format!(
                    "the sandbox owner key file `{}` does not exist",
                    path.display()
                ),
                "pass `--owner-key-file <path>` to name the key that launched the sandbox; the \
                 first `hippius sandbox create` that runs on this machine writes this file",
            ));
        };
        Self::parse_bytes(&bytes, "--owner-key-file")
    }

    /// Loads the owner key a `hippius sandbox create --dry-run` names: the `explicit`
    /// (`--owner-key-file`) key, or `~/.config/hippius/sandbox_owner.key` when it exists. `None`
    /// when no key file exists yet: a real launch would generate one, so a dry run cannot know
    /// its public key. Generates, writes, and creates nothing.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `HOME` is unset, or if the key file exists but fails its
    /// permission or format checks.
    pub fn load_if_present(explicit: Option<&Path>, home: Option<PathBuf>) -> Result<Option<Self>> {
        if let Some(path) = explicit {
            return Self::load(path, "--owner-key-file").map(Some);
        }
        let path = default_owner_key_path(home)?;
        PrivateFile::load(&path, default_key_guarded())?
            .map(|bytes| Self::parse_bytes(&bytes, "--owner-key-file"))
            .transpose()
    }

    /// Loads the owner key for `hippius sandbox create`:
    /// - If `explicit` (`--owner-key-file`) is given, loads that existing key file.
    /// - Otherwise loads `~/.config/hippius/sandbox_owner.key`, and if missing, generates a fresh
    ///   key and writes it with mode `0600` under an exclusive lock.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error on invalid permissions/format or an `internal` error if key
    /// generation or writing fails.
    pub fn load_or_create_for_launch(
        explicit: Option<&Path>,
        home: Option<PathBuf>,
    ) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path, "--owner-key-file");
        }
        let path = default_owner_key_path(home)?;
        let guarded = default_key_guarded();
        let file = PrivateFile::ensure(&path, guarded)?;
        let _lock = file.lock()?;
        if let Some(bytes) = file.read()? {
            return Self::parse_bytes(&bytes, "--owner-key-file");
        }
        let key = Self::generate()?;
        let seed = Zeroizing::new(key.0.to_bytes());
        let encoded = Zeroizing::new(format!("{}\n", hex(&*seed)));
        file.write(encoded.as_bytes())?;
        Ok(key)
    }

    fn parse_bytes(bytes: &[u8], flag: &'static str) -> Result<Self> {
        let owner = OwnerKey::parse(bytes).map_err(|why| {
            Error::usage(
                format!("the sandbox owner key file: {why}"),
                format!(
                    "pass `{flag}` a mode-0600 Ed25519 key file (PKCS#8 PEM, unencrypted OpenSSH \
                     PEM, or 64 lowercase hex seed)"
                ),
            )
        })?;
        Ok(Self(owner.signing_key().clone()))
    }

    /// Returns the 64 lowercase hex digits of the Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex(self.0.verifying_key().as_bytes())
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs `message` with this Ed25519 owner key and returns the 64-byte signature.
    pub fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }

    /// Builds a minimal self-signed DER X.509v3 client certificate for this Ed25519 key in
    /// memory, suitable for TLS 1.3 mTLS authentication to the sandbox agent.
    pub fn self_signed_client_cert_der(&self) -> CertificateDer<'static> {
        let pk = self.0.verifying_key().to_bytes();
        // Ed25519 AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 }
        let oid_ed25519 = encode_tlv(0x06, &[0x2b, 0x65, 0x70]);
        let alg_id = encode_tlv(0x30, &oid_ed25519);

        // version: [0] EXPLICIT INTEGER 2 (v3)
        let version = encode_tlv(0xa0, &[0x02, 0x01, 0x02]);

        // serialNumber: positive 16-byte INTEGER derived from pk
        let mut serial_bytes = [0_u8; 16];
        serial_bytes.copy_from_slice(&pk[..16]);
        serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
        let serial = encode_tlv(0x02, &serial_bytes);

        // issuer & subject: CN=hippius-sandbox-owner
        let cn_oid = encode_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = encode_tlv(0x0c, b"hippius-sandbox-owner");
        let atv = encode_tlv(0x30, &[cn_oid, cn_val].concat());
        let rdn = encode_tlv(0x31, &atv);
        let name = encode_tlv(0x30, &rdn);

        // validity: UTCTime 2020-01-01 to GeneralizedTime 2099-12-31 (RFC 5280 compliant)
        let not_before = encode_tlv(0x17, b"200101000000Z");
        let not_after = encode_tlv(0x18, b"20991231235959Z");
        let validity = encode_tlv(0x30, &[not_before, not_after].concat());

        // subjectPublicKeyInfo: SEQUENCE { alg_id, BIT STRING (0 unused bits || pk) }
        let mut spki_bits = Vec::with_capacity(33);
        spki_bits.push(0x00);
        spki_bits.extend_from_slice(&pk);
        let spki = encode_tlv(
            0x30,
            &[alg_id.as_slice(), &encode_tlv(0x03, &spki_bits)].concat(),
        );

        // extensions: BasicConstraints(cA=FALSE, critical), KeyUsage(digitalSignature, critical),
        // ExtendedKeyUsage(clientAuth)
        let bc_ext = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, &[0x55, 0x1d, 0x13]),
                encode_tlv(0x01, &[0xff]),
                encode_tlv(0x04, &encode_tlv(0x30, &[])),
            ]
            .concat(),
        );
        let ku_ext = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, &[0x55, 0x1d, 0x0f]),
                encode_tlv(0x01, &[0xff]),
                encode_tlv(0x04, &encode_tlv(0x03, &[0x07, 0x80])),
            ]
            .concat(),
        );
        let eku_client_auth = encode_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        let eku_ext = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, &[0x55, 0x1d, 0x25]),
                encode_tlv(0x04, &encode_tlv(0x30, &eku_client_auth)),
            ]
            .concat(),
        );
        let extensions = encode_tlv(0xa3, &encode_tlv(0x30, &[bc_ext, ku_ext, eku_ext].concat()));

        let tbs_body = [
            version,
            serial,
            alg_id.clone(),
            name.clone(),
            validity,
            name,
            spki,
            extensions,
        ]
        .concat();
        let tbs = encode_tlv(0x30, &tbs_body);

        let sig = self.0.sign(&tbs).to_bytes();
        let mut sig_bits = Vec::with_capacity(65);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);
        let sig_tlv = encode_tlv(0x03, &sig_bits);

        CertificateDer::from(encode_tlv(0x30, &[tbs, alg_id, sig_tlv].concat()))
    }

    /// Encodes the Ed25519 private seed as RFC 8410 PKCS#8 v1 DER for `rustls`.
    pub fn pkcs8_private_key_der(&self) -> PrivateKeyDer<'static> {
        let seed = Zeroizing::new(self.0.to_bytes());
        let mut der = Zeroizing::new(Vec::with_capacity(48));
        // SEQUENCE (46 bytes) { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING seed } }
        der.extend_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der.extend_from_slice(&*seed);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut *der)))
    }
}

fn os_random_err(err: getrandom::Error) -> Error {
    Error::internal(format!("cannot generate sandbox owner key: {err}"))
}

fn default_key_guarded() -> Guarded {
    Guarded {
        what: "the sandbox owner key file",
        holds: "an Ed25519 private key",
        included: Some("the sandbox owner key"),
        named_by: NamedBy::Flag("--owner-key-file"),
    }
}

/// Returns `true` if `ip` is in the RFC 6598 CGNAT range (`100.64.0.0/10`) used by `NetBird`
/// `wt0` overlay addresses.
pub const fn is_netbird_cgnat_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0b1100_0000) == 64
}

/// Verified direct `NetBird` endpoint (`100.64.0.0/10:8443`) and pinned RA-TLS leaf SPKI SHA-256
/// for a ready sandbox.
///
/// Fields are private so callers cannot construct an endpoint targeting an arbitrary IP or port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSandboxEndpoint {
    wt0_ip: Ipv4Addr,
    #[cfg(any(test, feature = "test-support"))]
    test_override: Option<SocketAddr>,
    ratls_spki_sha256: [u8; 32],
    product: Product,
}

impl VerifiedSandboxEndpoint {
    /// Overrides the dialed socket address in tests to talk to a loopback mock TLS 1.3 agent.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn with_test_override(mut self, addr: SocketAddr) -> Self {
        self.test_override = Some(addr);
        self
    }

    /// Verified `NetBird` `wt0` IPv4 address in `100.64.0.0/10`.
    pub const fn wt0_ip(&self) -> Ipv4Addr {
        self.wt0_ip
    }

    /// Direct agent socket address, hardcoded to port `8443`.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.wt0_ip), DEFAULT_AGENT_PORT)
    }

    /// Verified 32-byte SHA-256 of the guest RA-TLS leaf `SubjectPublicKeyInfo`.
    pub const fn ratls_spki_sha256(&self) -> &[u8; 32] {
        &self.ratls_spki_sha256
    }

    /// Verified AMD EPYC product family (`Milan`, `Genoa`, or `Turin`).
    pub const fn product(&self) -> Product {
        self.product
    }

    fn connect_addr(&self) -> Result<SocketAddr> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(addr) = self.test_override {
            return Ok(addr);
        }
        if !is_netbird_cgnat_v4(self.wt0_ip) {
            return Err(attestation_err(format!(
                "refusing connection to non-private-network IP `{}`",
                self.wt0_ip
            )));
        }
        Ok(self.socket_addr())
    }

    fn host_header(&self) -> String {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(addr) = self.test_override {
            return addr.ip().to_string();
        }
        if self.wt0_ip.is_unspecified() {
            return "127.0.0.1".to_owned();
        }
        self.wt0_ip.to_string()
    }
}

/// Optional local pinning policy for [`verify_sandbox_attestation_with_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxAttestationPolicy {
    /// When set, requires the SEV-SNP launch measurement to equal this 96-char lowercase hex.
    pub expected_measurement_hex: Option<String>,
    /// When non-empty, requires `measured_cmdline`'s `dm-verity.root` to match one of these
    /// 64-char lowercase hex digests.
    pub allowed_verity_roots: Vec<String>,
}

impl SandboxAttestationPolicy {
    /// Builds a policy from `HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS` (comma-separated 64-char
    /// lowercase hex digests), or one that names no root when the variable is unset.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if the variable is set but not UTF-8, holds an entry that is not
    /// 64 lowercase hex digits, or holds no entry at all: a caller who set it wants the check.
    pub fn from_env() -> Result<Self> {
        std::env::var_os(VERITY_ROOTS_VARIABLE).map_or_else(
            || Ok(Self::default()),
            |raw| Self::parse_allowed_verity_roots(&raw),
        )
    }

    fn parse_allowed_verity_roots(raw: &OsStr) -> Result<Self> {
        let malformed = || {
            Error::usage(
                format!(
                    "`{VERITY_ROOTS_VARIABLE}` must hold one or more comma-separated 64-character \
                     lowercase hex digests"
                ),
                format!(
                    "set `{VERITY_ROOTS_VARIABLE}` to the `dm-verity.root` digests to accept, or \
                     unset it to leave the root out of the check"
                ),
            )
        };
        let mut roots = Vec::new();
        let raw = raw.to_str().ok_or_else(malformed)?;
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if decode_hex32_lower(item).is_none() {
                return Err(malformed());
            }
            roots.push(item.to_owned());
        }
        if roots.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            expected_measurement_hex: None,
            allowed_verity_roots: roots,
        })
    }
}

/// Computes the expected 64-byte sandbox SEV-SNP `REPORT_DATA`:
/// `SHA-512("HIPPIUS_SANDBOX_AGENT_V1" || u16_be(len(vm_id)) || vm_id || agent_pk_32 ||
/// ratls_spki_sha256_32 || secrets_kem_pk_32 || server_nonce_32)`.
///
/// # Errors
///
/// Returns an error if `vm_id` is empty or longer than `u16::MAX` bytes.
pub fn compute_sandbox_report_data(
    vm_id: &str,
    agent_pk: &[u8; 32],
    ratls_spki_sha256: &[u8; 32],
    secrets_kem_pk: &[u8; 32],
    server_nonce: &[u8; 32],
) -> std::result::Result<[u8; 64], String> {
    let vm_bytes = vm_id.as_bytes();
    let vm_len = u16::try_from(vm_bytes.len())
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| "invalid vm_id length for REPORT_DATA".to_owned())?;
    let mut hasher = Sha512::new();
    hasher.update(SANDBOX_REPORT_DATA_DOMAIN);
    hasher.update(vm_len.to_be_bytes());
    hasher.update(vm_bytes);
    hasher.update(agent_pk);
    hasher.update(ratls_spki_sha256);
    hasher.update(secrets_kem_pk);
    hasher.update(server_nonce);
    Ok(hasher.finalize().into())
}

/// Locally verifies a sandbox's SEV-SNP attestation material returned by
/// `GET /api/compute/sandboxes/<id>/` before any direct connection to `https://<wt0_ip>:8443`.
///
/// Checks:
/// 1. Sandbox status is `ready` and exposes a valid `agent_endpoint` / `wt0_ip`.
/// 2. `owner_ed25519_pk` (when present) and `hippius.sandbox_owner_pk` in `measured_cmdline`
///    match `owner_pk_hex`.
/// 3. `attestation.verified` is `true` and `ratls_cert_b64` (when present) parses as a valid
///    self-signed leaf whose SPKI SHA-256 matches `ratls_spki_sha256`.
/// 4. Raw 1184-byte SEV-SNP report passes `parse_report`, `vmpl == 0`, debug/migrate policy bits
///    clear, AMD `ARK -> ASK -> VCEK -> report` chain verification, VCEK hwID/CPUID/TCB floor
///    checks, and constant-time `REPORT_DATA` binding to `ratls_spki_sha256`.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the sandbox is not ready or fails any attestation
/// or ownership check.
pub fn verify_sandbox_attestation(
    view: &SandboxView,
    owner_pk_hex: &str,
    roots: &TrustRoots,
) -> Result<VerifiedSandboxEndpoint> {
    let policy = SandboxAttestationPolicy::from_env()?;
    verify_sandbox_attestation_with_policy(view, owner_pk_hex, roots, &policy)
}

/// Locally verifies a sandbox's SEV-SNP attestation material with an explicit
/// [`SandboxAttestationPolicy`] (measurement and/or `dm-verity.root` pinning) for direct
/// `https://<wt0_ip>:8443` access (`--direct`).
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the sandbox is not ready or fails any attestation,
/// network, or policy check.
pub fn verify_sandbox_attestation_with_policy(
    view: &SandboxView,
    owner_pk_hex: &str,
    roots: &TrustRoots,
    policy: &SandboxAttestationPolicy,
) -> Result<VerifiedSandboxEndpoint> {
    verify_sandbox_attestation_inner(view, owner_pk_hex, roots, policy, true)
}

/// Locally verifies a sandbox's SEV-SNP attestation material before connecting over the
/// zero-install WebSocket L4 byte tunnel.
///
/// Runs the identical AMD `ARK -> ASK -> VCEK -> report` chain, TCB floor, `measured_cmdline`
/// `owner`, `nonce`, and `vm_id` binding, and `REPORT_DATA` binding to `ratls_spki_sha256` as
/// [`verify_sandbox_attestation`], while permitting `wt0_ip` and `agent_endpoint` to be omitted
/// when routing over the tunnel (still validating them fail-closed when present).
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the sandbox is not ready or fails any attestation
/// or ownership check.
pub fn verify_sandbox_tunnel_attestation(
    view: &SandboxView,
    owner_pk_hex: &str,
    roots: &TrustRoots,
) -> Result<VerifiedSandboxEndpoint> {
    let policy = SandboxAttestationPolicy::from_env()?;
    verify_sandbox_tunnel_attestation_with_policy(view, owner_pk_hex, roots, &policy)
}

/// Locally verifies a sandbox's SEV-SNP attestation material for WebSocket L4 tunnel access with
/// an explicit [`SandboxAttestationPolicy`].
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the sandbox is not ready or fails any attestation
/// or policy check.
pub fn verify_sandbox_tunnel_attestation_with_policy(
    view: &SandboxView,
    owner_pk_hex: &str,
    roots: &TrustRoots,
    policy: &SandboxAttestationPolicy,
) -> Result<VerifiedSandboxEndpoint> {
    verify_sandbox_attestation_inner(view, owner_pk_hex, roots, policy, false)
}

fn verify_sandbox_attestation_inner(
    view: &SandboxView,
    owner_pk_hex: &str,
    roots: &TrustRoots,
    policy: &SandboxAttestationPolicy,
    require_wt0_ip: bool,
) -> Result<VerifiedSandboxEndpoint> {
    if view.status != Some(SandboxStatus::Ready) {
        let state = view
            .status
            .as_ref()
            .map_or("unknown", SandboxStatus::as_str);
        return Err(Error::new(
            Failure::Validation,
            format!("sandbox is in status `{state}`, not `ready`, so agent calls cannot proceed"),
        ));
    }
    let has_wt0 = matches!(view.wt0_ip.as_deref(), Some(s) if !s.is_empty())
        || matches!(view.agent_endpoint.as_deref(), Some(s) if !s.is_empty());
    let wt0_ip = if require_wt0_ip || has_wt0 {
        resolve_agent_wt0_ip(view)?
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    if let Some(bound_pk) = view.owner_ed25519_pk.as_deref()
        && !bound_pk.eq_ignore_ascii_case(owner_pk_hex)
    {
        return Err(attestation_err(
            "sandbox `owner_ed25519_pk` does not match this client's Ed25519 owner key",
        ));
    }
    let att = view
        .attestation
        .as_ref()
        .ok_or_else(|| attestation_err("sandbox document carries no `attestation` block"))?;
    let time = ChainTime::live_now().map_err(Error::internal)?;
    let (ratls_spki_sha256, product) =
        verify_attestation_block(view, att, owner_pk_hex, (roots, time), policy)?;
    Ok(VerifiedSandboxEndpoint {
        wt0_ip,
        #[cfg(any(test, feature = "test-support"))]
        test_override: None,
        ratls_spki_sha256,
        product,
    })
}

fn resolve_agent_wt0_ip(view: &SandboxView) -> Result<Ipv4Addr> {
    let raw_ip = if let Some(wt0) = view.wt0_ip.as_deref().filter(|s| !s.is_empty()) {
        wt0
    } else if let Some(endpoint) = view.agent_endpoint.as_deref().filter(|s| !s.is_empty()) {
        endpoint
            .strip_prefix("https://")
            .and_then(|rest| rest.strip_suffix(&format!(":{DEFAULT_AGENT_PORT}")))
            .ok_or_else(|| {
                attestation_err(format!(
                    "`agent_endpoint` must be `https://<wt0_ip>:{DEFAULT_AGENT_PORT}`"
                ))
            })?
    } else {
        return Err(attestation_err(
            "sandbox document carries neither `agent_endpoint` nor `wt0_ip`",
        ));
    };
    let ip: Ipv4Addr = raw_ip.parse().map_err(|_| {
        attestation_err(
            "`wt0_ip` must be a bare IPv4 address in `100.64.0.0/10` (no IPv6/hostnames)",
        )
    })?;
    if !is_netbird_cgnat_v4(ip) {
        return Err(attestation_err(format!(
            "`wt0_ip` `{ip}` is outside the private network CGNAT range `100.64.0.0/10`"
        )));
    }
    if let Some(endpoint) = view.agent_endpoint.as_deref().filter(|s| !s.is_empty()) {
        let expected = format!("https://{ip}:{DEFAULT_AGENT_PORT}");
        if endpoint != expected {
            return Err(attestation_err(format!(
                "`agent_endpoint` must equal `{expected}`"
            )));
        }
    }
    Ok(ip)
}

pub(crate) fn verify_attestation_block(
    view: &SandboxView,
    att: &SandboxAttestationView,
    owner_pk_hex: &str,
    (roots, time): (&TrustRoots, ChainTime),
    policy: &SandboxAttestationPolicy,
) -> Result<([u8; 32], Product)> {
    if att.verified != Some(true) {
        return Err(attestation_err("sandbox attestation is not verified"));
    }
    let spki_hex = att
        .ratls_spki_sha256
        .as_deref()
        .ok_or_else(|| attestation_err("missing `attestation.ratls_spki_sha256`"))?;
    let expected_spki = decode_hex32_lower(spki_hex).ok_or_else(|| {
        attestation_err("`attestation.ratls_spki_sha256` is not 64 lowercase hex")
    })?;
    let agent_pk_hex = att
        .agent_ed25519_pk
        .as_deref()
        .ok_or_else(|| attestation_err("missing `attestation.agent_ed25519_pk`"))?;
    let agent_pk = decode_hex32_lower(agent_pk_hex)
        .ok_or_else(|| attestation_err("`attestation.agent_ed25519_pk` is not 64 lowercase hex"))?;

    if let Some(cert_b64) = att.ratls_cert_b64.as_deref().filter(|s| !s.is_empty()) {
        let cert_der = Base64::decode_vec(cert_b64)
            .map_err(|_| attestation_err("`attestation.ratls_cert_b64` is not valid base64"))?;
        let algs = crate::tls::provider().signature_verification_algorithms;
        let leaf = inspect_leaf(&cert_der, &algs)
            .map_err(|why| attestation_err(format!("invalid `ratls_cert_b64`: {why}")))?;
        if !ct_eq(&leaf.spki_sha256, &expected_spki) {
            return Err(attestation_err(
                "`attestation.ratls_cert_b64` SPKI SHA-256 does not match `ratls_spki_sha256`",
            ));
        }
    }

    let cmdline = att
        .measured_cmdline
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("missing `attestation.measured_cmdline`"))?;
    let parsed_cmd = verify_measured_cmdline(cmdline, owner_pk_hex, &policy.allowed_verity_roots)?;
    let vm_id = resolve_vm_id(view.vm_id.as_deref(), parsed_cmd.vm_id)?;

    let kem_b64 = att
        .secrets_kem_pk_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("missing `attestation.secrets_kem_pk_b64`"))?;
    let kem_bytes = Base64::decode_vec(kem_b64)
        .map_err(|_| attestation_err("`attestation.secrets_kem_pk_b64` is not valid base64"))?;
    let kem_pk: [u8; 32] = kem_bytes
        .try_into()
        .map_err(|_| attestation_err("`attestation.secrets_kem_pk_b64` must decode to 32 bytes"))?;

    let report_nonce = match att.attest_nonce.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => decode_hex32_lower(raw)
            .ok_or_else(|| attestation_err("`attestation.attest_nonce` is not 64 lowercase hex"))?,
        None => parsed_cmd.server_nonce,
    };
    let expected_rd =
        compute_sandbox_report_data(&vm_id, &agent_pk, &expected_spki, &kem_pk, &report_nonce)
            .map_err(attestation_err)?;
    let product = verify_snp_report_and_chain(att, &expected_rd, roots, policy, time)?;
    Ok((expected_spki, product))
}

fn decode_hex48_lower(s: &str) -> Option<[u8; 48]> {
    if s.len() != 96 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; 48];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

fn verify_snp_report_and_chain(
    att: &SandboxAttestationView,
    expected_rd: &[u8; 64],
    roots: &TrustRoots,
    policy: &SandboxAttestationPolicy,
    time: ChainTime,
) -> Result<Product> {
    let snp_b64 = att
        .snp_report_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("missing `attestation.snp_report_b64`"))?;
    let snp_raw = Base64::decode_vec(snp_b64)
        .map_err(|_| attestation_err("`attestation.snp_report_b64` is not valid base64"))?;
    let vcek_b64 = att
        .vcek_cert_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("missing `attestation.vcek_cert_b64`"))?;
    let vcek_der = Base64::decode_vec(vcek_b64)
        .map_err(|_| attestation_err("`attestation.vcek_cert_b64` is not valid base64"))?;

    let parsed = parse_report(&snp_raw)
        .map_err(|why| attestation_err(format!("SEV-SNP report rejected: {why}")))?;
    if parsed.vmpl != 0 {
        return Err(attestation_err(format!(
            "SEV-SNP report VMPL is {}, expected 0",
            parsed.vmpl
        )));
    }
    if (parsed.policy & POLICY_DEBUG_BIT) != 0 {
        return Err(attestation_err(
            "SEV-SNP guest policy has debug mode enabled",
        ));
    }
    if (parsed.policy & POLICY_MIGRATE_MA_BIT) != 0 {
        return Err(attestation_err(
            "SEV-SNP guest policy allows migration agent",
        ));
    }
    let att_meas_hex = att
        .measurement
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("missing `attestation.measurement`"))?;
    let att_meas = decode_hex48_lower(att_meas_hex)
        .ok_or_else(|| attestation_err("`attestation.measurement` is not 96 lowercase hex"))?;
    if !ct_eq(&parsed.measurement, &att_meas) {
        return Err(attestation_err(
            "SEV-SNP report measurement does not match `attestation.measurement`",
        ));
    }
    if let Some(pinned_hex) = policy.expected_measurement_hex.as_deref() {
        let pinned = decode_hex48_lower(pinned_hex)
            .ok_or_else(|| attestation_err("`expected_measurement_hex` is not 96 lowercase hex"))?;
        if !ct_eq(&parsed.measurement, &pinned) {
            return Err(attestation_err(
                "SEV-SNP report measurement does not match pinned `expected_measurement_hex`",
            ));
        }
    }
    if !ct_eq(&parsed.report_data, expected_rd) {
        return Err(attestation_err(
            "SEV-SNP `REPORT_DATA` does not bind this `ratls_spki_sha256` and sandbox identity",
        ));
    }

    let certs = CertInputs {
        vcek_der: Some(vcek_der),
        ask_der: None,
        ark_der: None,
        fetched_vceks: Vec::new(),
    };
    let chain = verify_chain(&parsed, &certs, roots, time)
        .map_err(|why| attestation_err(format!("AMD ARK->ASK->VCEK verification failed: {why}")))?;
    let tcbs = ReportTcbs {
        reported: parsed.reported_tcb,
        launch: parsed.launch_tcb,
        current: parsed.current_tcb,
        committed: parsed.committed_tcb,
        signing_key: chain.signing_key_tcb,
    };
    check_sandbox_tcb(&tcbs, chain.product)?;
    if let Some(prod) = att.product.as_deref().filter(|s| !s.is_empty())
        && !chain.product.label().eq_ignore_ascii_case(prod)
    {
        return Err(attestation_err(format!(
            "SEV-SNP chain product `{}` does not match `attestation.product` `{prod}`",
            chain.product.label()
        )));
    }
    Ok(chain.product)
}

fn check_sandbox_tcb(tcbs: &ReportTcbs, product: Product) -> Result<()> {
    check_tcb(tcbs, builtin_floor(product))
        .map_err(|why| attestation_err(format!("SEV-SNP TCB check failed: {why}")))
}

struct ParsedCmdline<'a> {
    server_nonce: [u8; 32],
    vm_id: &'a str,
}

fn verify_measured_cmdline<'a>(
    cmdline: &'a str,
    owner_pk_hex: &str,
    allowed_verity_roots: &[String],
) -> Result<ParsedCmdline<'a>> {
    let mut owner_count = 0_usize;
    let mut nonce: Option<[u8; 32]> = None;
    let mut vm_id: Option<&'a str> = None;
    let mut verity_root: Option<[u8; 32]> = None;
    for token in cmdline.split_whitespace() {
        if let Some(val) = token.strip_prefix("hippius.sandbox_owner_pk=") {
            owner_count += 1;
            if owner_count > 1 {
                return Err(attestation_err(
                    "`measured_cmdline` contains duplicate `hippius.sandbox_owner_pk`",
                ));
            }
            if !val.eq_ignore_ascii_case(owner_pk_hex) {
                return Err(attestation_err(
                    "`measured_cmdline` binds a different `hippius.sandbox_owner_pk`",
                ));
            }
        } else if let Some(val) = token.strip_prefix("hippius.sandbox_nonce=") {
            let decoded = decode_hex32_lower(val).ok_or_else(|| {
                attestation_err("`hippius.sandbox_nonce` in `measured_cmdline` is not 64 hex")
            })?;
            if nonce.replace(decoded).is_some() {
                return Err(attestation_err(
                    "`measured_cmdline` contains duplicate `hippius.sandbox_nonce`",
                ));
            }
        } else if let Some(val) = token.strip_prefix("hippius.vm_id=") {
            if val.is_empty() {
                return Err(attestation_err(
                    "`hippius.vm_id` in `measured_cmdline` is empty",
                ));
            }
            if vm_id.replace(val).is_some() {
                return Err(attestation_err(
                    "`measured_cmdline` contains duplicate `hippius.vm_id`",
                ));
            }
        } else if let Some(val) = token.strip_prefix("dm-verity.root=") {
            let decoded = decode_hex32_lower(val).ok_or_else(|| {
                attestation_err("`dm-verity.root` in `measured_cmdline` is not 64 hex")
            })?;
            if verity_root.replace(decoded).is_some() {
                return Err(attestation_err(
                    "`measured_cmdline` contains duplicate `dm-verity.root`",
                ));
            }
        }
    }
    if owner_count != 1 {
        return Err(attestation_err(
            "`measured_cmdline` does not bind `hippius.sandbox_owner_pk` to this client's key",
        ));
    }
    let server_nonce = nonce.ok_or_else(|| {
        attestation_err("`measured_cmdline` does not bind `hippius.sandbox_nonce`")
    })?;
    let vm_id =
        vm_id.ok_or_else(|| attestation_err("`measured_cmdline` does not bind `hippius.vm_id`"))?;
    if !allowed_verity_roots.is_empty() {
        let got = verity_root.ok_or_else(|| {
            attestation_err("`measured_cmdline` carries no `dm-verity.root` matching allowed roots")
        })?;
        let matched = allowed_verity_roots
            .iter()
            .filter_map(|r| decode_hex32_lower(r))
            .any(|want| ct_eq(&got, &want));
        if !matched {
            return Err(attestation_err(
                "`measured_cmdline` `dm-verity.root` is not in the allowed verity roots list",
            ));
        }
    }
    Ok(ParsedCmdline {
        server_nonce,
        vm_id,
    })
}

fn resolve_vm_id(view_vm_id: Option<&str>, cmd_vm_id: &str) -> Result<String> {
    let view_id = view_vm_id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| attestation_err("sandbox document carries no `vm_id`"))?;
    if view_id != cmd_vm_id {
        return Err(attestation_err(
            "sandbox `vm_id` does not match `hippius.vm_id` in `measured_cmdline`",
        ));
    }
    Ok(cmd_vm_id.to_owned())
}

fn attestation_err(msg: impl Into<String>) -> Error {
    Error::new(
        Failure::Validation,
        format!(
            "local SEV-SNP attestation verification failed: {}",
            msg.into()
        ),
    )
}

/// Custom TLS 1.3 `ServerCertVerifier` that enforces a single self-signed end-entity leaf whose
/// DER SPKI SHA-256 equals `expected_spki_sha256` (pinned from the verified SEV-SNP report).
#[derive(Debug)]
struct PinnedRaTlsVerifier {
    algs: WebPkiSupportedAlgorithms,
    expected_spki_sha256: [u8; 32],
}

impl ServerCertVerifier for PinnedRaTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "sandbox RA-TLS: expected a single self-signed leaf certificate".to_owned(),
            ));
        }
        let leaf = inspect_leaf(end_entity.as_ref(), &self.algs)
            .map_err(|e| rustls::Error::General(format!("sandbox RA-TLS: {e}")))?;
        if !ct_eq(&leaf.spki_sha256, &self.expected_spki_sha256) {
            return Err(rustls::Error::General(
                "sandbox RA-TLS: server leaf SPKI SHA-256 does not match attested `ratls_spki_sha256`"
                    .to_owned(),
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
            "sandbox RA-TLS: TLS 1.2 is refused".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let spki = parse_leaf_spki(cert.as_ref())?;
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn parse_leaf_spki(
    cert_der: &[u8],
) -> std::result::Result<SubjectPublicKeyInfoDer<'_>, rustls::Error> {
    let parsed = parse_x509(cert_der)
        .map_err(|e| rustls::Error::General(format!("sandbox RA-TLS leaf SPKI: {e}")))?;
    Ok(SubjectPublicKeyInfoDer::from(parsed.spki_raw))
}

/// Request payload for `POST /v1/exec` on the direct sandbox agent.
#[derive(Debug, Serialize)]
pub struct AgentExecRequest<'a> {
    /// Optional client-chosen execution identifier for cancellation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<&'a str>,
    /// Executable name or path.
    pub cmd: &'a str,
    /// Command arguments.
    #[serde(skip_serializing_if = "slice_is_empty")]
    pub args: &'a [String],
    /// Optional working directory inside the sandbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<&'a str>,
    /// Optional per-command environment variables.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: &'a BTreeMap<String, String>,
    /// Optional base64-encoded stdin bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin_b64: Option<&'a str>,
    /// Execution timeout in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
    /// Optional output capture limit in bytes on `/v1/exec` (up to `16 MiB`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
}

fn slice_is_empty(s: &&[String]) -> bool {
    s.is_empty()
}

/// Aggregated result of a direct `POST /v1/exec` NDJSON stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentExecResult {
    /// Process exit code (`None` when killed by a signal or timed out).
    pub exit_code: Option<i64>,
    /// Signal name or number, when reported in the `done` event.
    pub signal: Option<String>,
    /// Whether the command timed out.
    pub timed_out: bool,
    /// Whether output was truncated by the agent.
    pub truncated: bool,
    /// Execution duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// Raw stdout bytes collected from `stdout` NDJSON events.
    pub stdout: Vec<u8>,
    /// Raw stderr bytes collected from `stderr` NDJSON events.
    pub stderr: Vec<u8>,
}

/// Request payload for `POST /v1/files/write` on the direct sandbox agent.
#[derive(Debug, Serialize)]
pub struct AgentFileWriteRequest<'a> {
    /// Absolute confined path inside the sandbox.
    pub path: &'a str,
    /// Base64-encoded file chunk bytes.
    pub content_b64: &'a str,
    /// Optional octal mode string (e.g. `"0755"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'a str>,
    /// Whether to append (`true`) or truncate/create (`false`).
    pub append: bool,
}

#[derive(Debug, Serialize)]
struct AgentFileReadRequest<'a> {
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct AgentPathRequest<'a> {
    path: &'a str,
}

#[derive(Debug, Serialize)]
struct AgentSecretsRequest<'a> {
    env: &'a BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct NdjsonEvent {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data_b64: Option<String>,
    #[serde(default)]
    exit_code: Option<i64>,
    /// The agent sends a number (`15`) or a name (`"SIGTERM"`); both are kept as text, so the
    /// exec document's `signal` stays a string.
    #[serde(default, deserialize_with = "signal_text")]
    signal: Option<String>,
    #[serde(default)]
    timed_out: Option<bool>,
    #[serde(default)]
    truncated: Option<bool>,
    #[serde(default)]
    duration_ms: Option<u64>,
}

/// A `done` event's `signal`: a string, an integer written as its decimal text, or null.
fn signal_text<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Signal {
        Name(String),
        Number(i64),
    }
    Ok(
        Option::<Signal>::deserialize(deserializer)?.map(|signal| match signal {
            Signal::Name(name) => name,
            Signal::Number(number) => number.to_string(),
        }),
    )
}

enum SandboxTransportStream {
    Direct(TcpStream),
    Tunnel(Box<WsByteStream>),
}

impl SandboxTransportStream {
    fn arm(&mut self, deadline: Instant) -> Result<()> {
        match self {
            Self::Direct(sock) => arm(sock, deadline),
            Self::Tunnel(ws) => ws.set_deadline(deadline),
        }
    }
}

impl Read for SandboxTransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.read(buf),
            Self::Tunnel(ws) => ws.read(buf),
        }
    }
}

impl Write for SandboxTransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.write(buf),
            Self::Tunnel(ws) => ws.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Direct(sock) => sock.flush(),
            Self::Tunnel(ws) => ws.flush(),
        }
    }
}

enum AgentTransport<'a> {
    Direct,
    Tunnel(Box<dyn Fn(Instant) -> Result<WsByteStream> + 'a>),
}

/// End-to-end TLS 1.3 mTLS client to a verified sandbox agent (over the zero-install WebSocket L4
/// byte tunnel or direct `https://<wt0_ip>:8443`).
pub struct SandboxAgentClient<'a> {
    endpoint: VerifiedSandboxEndpoint,
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
    transport: AgentTransport<'a>,
}

impl fmt::Debug for SandboxAgentClient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxAgentClient")
            .field("endpoint", &self.endpoint)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

fn build_mtls_config(
    expected_spki_sha256: [u8; 32],
    owner_key: &SandboxOwnerKey,
) -> Arc<ClientConfig> {
    crate::tls::install_default();
    let provider = Arc::new(crate::tls::provider());
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(PinnedRaTlsVerifier {
        algs,
        expected_spki_sha256,
    });
    let cert = owner_key.self_signed_client_cert_der();
    let key = owner_key.pkcs8_private_key_der();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the aws-lc-rs provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)
        .expect("self-signed Ed25519 client cert matches its own PKCS#8 key");
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Arc::new(cfg)
}

impl SandboxAgentClient<'static> {
    /// Builds a direct mTLS client (`https://<wt0_ip>:8443`) pinned to
    /// `endpoint.ratls_spki_sha256` and authenticating with `owner_key`'s self-signed Ed25519
    /// X.509 client certificate.
    pub fn new(
        endpoint: VerifiedSandboxEndpoint,
        owner_key: &SandboxOwnerKey,
        timeout: Duration,
    ) -> Self {
        let tls_config = build_mtls_config(endpoint.ratls_spki_sha256, owner_key);
        Self {
            endpoint,
            tls_config,
            timeout,
            transport: AgentTransport::Direct,
        }
    }
}

impl<'a> SandboxAgentClient<'a> {
    /// Builds a zero-install WebSocket L4 byte-tunneled mTLS client pinned to
    /// `endpoint.ratls_spki_sha256` and authenticating with `owner_key`'s self-signed Ed25519
    /// X.509 client certificate. `dial` opens one authenticated [`WsByteStream`] per connection.
    pub fn new_tunnel(
        endpoint: VerifiedSandboxEndpoint,
        owner_key: &SandboxOwnerKey,
        timeout: Duration,
        dial: Box<dyn Fn(Instant) -> Result<WsByteStream> + 'a>,
    ) -> Self {
        let tls_config = build_mtls_config(endpoint.ratls_spki_sha256, owner_key);
        Self {
            endpoint,
            tls_config,
            timeout,
            transport: AgentTransport::Tunnel(dial),
        }
    }

    /// Returns the verified endpoint this client connects to.
    pub const fn endpoint(&self) -> &VerifiedSandboxEndpoint {
        &self.endpoint
    }

    /// Runs `POST /v1/exec` and streams NDJSON `stdout` / `stderr` / `done` events.
    ///
    /// # Errors
    ///
    /// Returns an error on connection/TLS failure, non-2xx HTTP status, malformed NDJSON, or
    /// missing `done` event.
    pub fn exec(
        &self,
        req: &AgentExecRequest<'_>,
        on_stdout: &mut dyn FnMut(&[u8]),
        on_stderr: &mut dyn FnMut(&[u8]),
    ) -> Result<AgentExecResult> {
        let max_total_bytes = req
            .max_output_bytes
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(DEFAULT_MAX_EXEC_OUTPUT_BYTES)
            .min(HARD_MAX_EXEC_OUTPUT_BYTES);
        let body = serde_json::to_vec(req).expect("AgentExecRequest serializes to JSON");
        let deadline = Instant::now() + self.timeout;
        let mut stream = self.connect_mtls(deadline)?;
        let host = self.endpoint.host_header();
        let target = (&*host, "/v1/exec", "application/x-ndjson, application/json");
        write_http_post(&mut stream, target, &body, deadline)?;
        read_ndjson_exec(&mut stream, deadline, max_total_bytes, on_stdout, on_stderr)
    }

    /// Cancels an in-flight command via `POST /v1/exec/{exec_id}/cancel`.
    ///
    /// # Errors
    ///
    /// Returns an error if `exec_id` is invalid or the agent rejects the request.
    pub fn exec_cancel(&self, exec_id: &str) -> Result<Value> {
        if exec_id.is_empty()
            || exec_id.len() > 64
            || !exec_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::usage(
                "invalid `exec_id` for cancellation",
                "pass an alphanumeric execution id",
            ));
        }
        self.post_json_bytes(&format!("/v1/exec/{exec_id}/cancel"), b"{}")
    }

    /// Writes or appends a chunk via `POST /v1/files/write`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure or non-2xx agent response.
    pub fn file_write(&self, req: &AgentFileWriteRequest<'_>) -> Result<Value> {
        let body = serde_json::to_vec(req).expect("AgentFileWriteRequest serializes to JSON");
        self.post_json_bytes("/v1/files/write", &body)
    }

    /// Reads a file via `POST /v1/files/read` and returns its raw bytes.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure, non-2xx status, or invalid base64 content.
    pub fn file_read(&self, path: &str, max_bytes: Option<u64>) -> Result<Vec<u8>> {
        let req = AgentFileReadRequest { path, max_bytes };
        let body = serde_json::to_vec(&req).expect("AgentFileReadRequest serializes to JSON");
        let deadline = Instant::now() + self.timeout;
        let mut stream = self.connect_mtls(deadline)?;
        let host = self.endpoint.host_header();
        let target = (
            &*host,
            "/v1/files/read",
            "application/json, application/octet-stream",
        );
        write_http_post(&mut stream, target, &body, deadline)?;
        let resp = read_http_response(&mut stream, deadline, MAX_FILE_READ_RESPONSE_BYTES)?;
        if !(200..300).contains(&resp.status) {
            return Err(agent_http_error(resp.status, &resp.body));
        }
        if resp.content_type.as_deref().is_some_and(is_raw_bytes) {
            return Ok(resp.body);
        }
        let doc: Value = serde_json::from_slice(&resp.body).map_err(|err| {
            Error::internal(format!("sandbox agent returned invalid JSON: {err}"))
        })?;
        let content_b64 = doc
            .get("content_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::internal("sandbox agent `/v1/files/read` response has no `content_b64`")
            })?;
        Base64::decode_vec(content_b64).map_err(|_| {
            Error::internal("sandbox agent `/v1/files/read` returned invalid base64 `content_b64`")
        })
    }

    /// Lists a directory via `POST /v1/files/list`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure or non-2xx agent response.
    pub fn file_list(&self, path: &str) -> Result<Value> {
        let body = serde_json::to_vec(&AgentPathRequest { path })
            .expect("AgentPathRequest serializes to JSON");
        self.post_json_bytes("/v1/files/list", &body)
    }

    /// Deletes a file inside the sandbox via `POST /v1/files/delete`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure or non-2xx agent response.
    pub fn file_delete(&self, path: &str) -> Result<Value> {
        let body = serde_json::to_vec(&AgentPathRequest { path })
            .expect("AgentPathRequest serializes to JSON");
        self.post_json_bytes("/v1/files/delete", &body)
    }

    /// Delivers environment secrets directly to the attested sandbox via `POST /v1/secrets`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure or non-2xx agent response.
    pub fn push_secrets(&self, env: &BTreeMap<String, String>) -> Result<Value> {
        let body = serde_json::to_vec(&AgentSecretsRequest { env })
            .expect("AgentSecretsRequest serializes to JSON");
        self.post_json_bytes("/v1/secrets", &body)
    }

    fn post_json_bytes(&self, path: &str, body: &[u8]) -> Result<Value> {
        let deadline = Instant::now() + self.timeout;
        let mut stream = self.connect_mtls(deadline)?;
        let host = self.endpoint.host_header();
        let target = (&*host, path, "application/json");
        write_http_post(&mut stream, target, body, deadline)?;
        let resp = read_http_response(&mut stream, deadline, MAX_JSON_RESPONSE_BYTES)?;
        if !(200..300).contains(&resp.status) {
            return Err(agent_http_error(resp.status, &resp.body));
        }
        if resp.body.is_empty() {
            return Ok(serde_json::json!({"ok": true}));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|err| Error::internal(format!("sandbox agent returned invalid JSON: {err}")))
    }

    fn connect_mtls(
        &self,
        deadline: Instant,
    ) -> Result<StreamOwned<ClientConnection, SandboxTransportStream>> {
        let (mut sock, peer_label) = match &self.transport {
            AgentTransport::Direct => {
                let addr = self.endpoint.connect_addr()?;
                let left = remaining(deadline)?;
                let tcp = TcpStream::connect_timeout(&addr, left).map_err(|err| {
                    Error::new(
                        Failure::Unavailable,
                        format!("cannot connect to sandbox agent at {addr}: {err}"),
                    )
                    .with_hint(
                        "omit `--direct` to connect through the encrypted tunnel, or ensure this \
                         device is connected to the account's private network so the `wt0` \
                         address is reachable",
                    )
                })?;
                (SandboxTransportStream::Direct(tcp), addr.to_string())
            }
            AgentTransport::Tunnel(dial) => {
                let ws = dial(deadline)?;
                (
                    SandboxTransportStream::Tunnel(Box::new(ws)),
                    "sandbox tunnel".to_owned(),
                )
            }
        };
        sock.arm(deadline)?;
        let sni = ServerName::IpAddress(IpAddr::V4(self.endpoint.wt0_ip).into());
        let mut conn = ClientConnection::new(Arc::clone(&self.tls_config), sni)
            .expect("valid TLS 1.3 ClientConfig and IP ServerName");
        let mut stream = StreamOwned::new(conn, sock);
        while stream.conn.is_handshaking() {
            stream.sock.arm(deadline)?;
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|err| map_tls_io_err(&err, &peer_label))?;
        }
        conn = stream.conn;
        check_tls_handshake(conn.protocol_version(), conn.handshake_kind())?;
        Ok(StreamOwned::new(conn, stream.sock))
    }
}

fn check_tls_handshake(
    version: Option<ProtocolVersion>,
    kind: Option<HandshakeKind>,
) -> Result<()> {
    if version != Some(ProtocolVersion::TLSv1_3) {
        return Err(Error::new(
            Failure::Validation,
            "sandbox agent did not negotiate TLS 1.3",
        ));
    }
    if kind != Some(HandshakeKind::Full) {
        return Err(Error::new(
            Failure::Validation,
            "sandbox agent did not perform a full TLS 1.3 handshake",
        ));
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Error::new(
            Failure::Timeout,
            format!("sandbox agent request {IO_TIMED_OUT}"),
        ));
    }
    Ok(left)
}

fn arm(sock: &TcpStream, deadline: Instant) -> Result<()> {
    let left = remaining(deadline)?;
    sock.set_read_timeout(Some(left))
        .and_then(|()| sock.set_write_timeout(Some(left)))
        .map_err(socket_timeout_err)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn socket_timeout_err(err: io::Error) -> Error {
    Error::new(Failure::Unavailable, format!("socket timeout error: {err}"))
}

fn map_tls_io_err(err: &io::Error, peer: impl fmt::Display) -> Error {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        return Error::new(
            Failure::Timeout,
            format!("sandbox agent at {peer} {IO_TIMED_OUT}"),
        );
    }
    let text = err.to_string();
    if text.contains("sandbox RA-TLS:") {
        return Error::new(Failure::Validation, text);
    }
    Error::new(
        Failure::Unavailable,
        format!("TLS 1.3 mTLS handshake with sandbox agent at {peer} failed: {text}"),
    )
}

fn format_host_header(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn write_http_post(
    stream: &mut StreamOwned<ClientConnection, SandboxTransportStream>,
    (host, path, accept): (&str, &str, &str),
    body: &[u8],
    deadline: Instant,
) -> Result<()> {
    let host_hdr = format_host_header(host);
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: {accept}\r\nContent-Type: \
         application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.sock.arm(deadline)?;
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(map_stream_io_err)
}

struct HttpHead {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    content_type: Option<String>,
    leftover: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn read_http_head(
    stream: &mut StreamOwned<ClientConnection, SandboxTransportStream>,
    deadline: Instant,
) -> Result<HttpHead> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(Error::internal(
                "sandbox agent response headers exceed 16 KiB",
            ));
        }
        stream.sock.arm(deadline)?;
        let n = stream.read(&mut chunk).map_err(map_stream_io_err)?;
        if n == 0 {
            return Err(Error::new(
                Failure::Unavailable,
                "sandbox agent closed the connection before response headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| Error::internal("sandbox agent response headers are not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let code_str = status_line.split(' ').nth(1).unwrap_or_default();
    let status: u16 = match (status_line.starts_with("HTTP/1."), code_str.parse()) {
        (true, Ok(c)) if code_str.len() == 3 && (100..600).contains(&c) => c,
        _ => {
            return Err(Error::internal(format!(
                "malformed HTTP status line from sandbox agent: {status_line:?}"
            )));
        }
    };
    let mut content_length = None;
    let mut chunked = false;
    let mut content_type = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(Error::internal(format!(
                "malformed HTTP header from sandbox agent: {line:?}"
            )));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "content-length" {
            let n: usize = val
                .parse()
                .map_err(|_| Error::internal("invalid Content-Length from sandbox agent"))?;
            content_length = Some(n);
        } else if key == "transfer-encoding" && val.eq_ignore_ascii_case("chunked") {
            chunked = true;
        } else if key == "content-type" {
            content_type = Some(val.to_ascii_lowercase());
        }
    }
    Ok(HttpHead {
        status,
        content_length,
        chunked,
        content_type,
        leftover: buf[header_end + 4..].to_vec(),
    })
}

fn read_http_response(
    stream: &mut StreamOwned<ClientConnection, SandboxTransportStream>,
    deadline: Instant,
    limit: usize,
) -> Result<HttpResponse> {
    let head = read_http_head(stream, deadline)?;
    let mut body = Vec::new();
    let mut reader = HttpBodyReader::new(
        stream,
        deadline,
        head.chunked,
        head.content_length,
        head.leftover,
    );
    let mut buf = [0_u8; 8192];
    loop {
        let n = reader.read_chunk(&mut buf)?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > limit {
            return Err(Error::internal(format!(
                "sandbox agent response exceeded {limit} bytes"
            )));
        }
        body.extend_from_slice(&buf[..n]);
    }
    if reader.end == Some(BodyEnd::CutShort)
        && !ends_by_itself(head.status, head.content_type.as_deref(), &body)
    {
        return Err(Error::new(
            Failure::Unavailable,
            "the sandbox agent connection ended without a close, so its response may be incomplete",
        ));
    }
    Ok(HttpResponse {
        status: head.status,
        content_type: head.content_type,
        body,
    })
}

/// Whether an answer with no framing of its own is whole though the connection ended without a
/// TLS `close_notify`: an error, whose status is the answer; a `204`, which has no body; or a
/// JSON object, which does not parse when it is cut. Any other body, such as the raw bytes of a
/// file, looks the same cut or whole.
fn ends_by_itself(status: u16, content_type: Option<&str>, body: &[u8]) -> bool {
    !(200..300).contains(&status)
        || status == 204
        || (!content_type.is_some_and(is_raw_bytes)
            && serde_json::from_slice::<serde_json::Map<String, Value>>(body).is_ok())
}

/// Whether `content_type` (in lower case) marks a body as a file's raw bytes.
fn is_raw_bytes(content_type: &str) -> bool {
    content_type.starts_with("application/octet-stream")
}

fn read_ndjson_exec(
    stream: &mut StreamOwned<ClientConnection, SandboxTransportStream>,
    deadline: Instant,
    max_total_bytes: usize,
    on_stdout: &mut dyn FnMut(&[u8]),
    on_stderr: &mut dyn FnMut(&[u8]),
) -> Result<AgentExecResult> {
    read_ndjson_exec_with_limit(
        stream,
        deadline,
        (MAX_NDJSON_LINE_BYTES, max_total_bytes),
        on_stdout,
        on_stderr,
    )
}

fn read_ndjson_exec_with_limit(
    stream: &mut StreamOwned<ClientConnection, SandboxTransportStream>,
    deadline: Instant,
    (max_line_bytes, max_total_bytes): (usize, usize),
    on_stdout: &mut dyn FnMut(&[u8]),
    on_stderr: &mut dyn FnMut(&[u8]),
) -> Result<AgentExecResult> {
    let head = read_http_head(stream, deadline)?;
    if !(200..300).contains(&head.status) {
        let mut err_body = Vec::new();
        let mut reader = HttpBodyReader::new(
            stream,
            deadline,
            head.chunked,
            head.content_length,
            head.leftover,
        );
        let mut buf = [0_u8; 4096];
        while let Ok(n) = reader.read_chunk(&mut buf) {
            if n == 0 || err_body.len() >= 64 * 1024 {
                break;
            }
            err_body.extend_from_slice(&buf[..n]);
        }
        return Err(agent_http_error(head.status, &err_body));
    }
    let mut reader = HttpBodyReader::new(
        stream,
        deadline,
        head.chunked,
        head.content_length,
        head.leftover,
    );
    let mut line_buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut done: Option<NdjsonEvent> = None;

    let mut sinks = NdjsonSinks {
        on_stdout,
        on_stderr,
        max_total_bytes,
    };
    loop {
        let n = reader.read_chunk(&mut chunk)?;
        if n > 0 {
            line_buf.extend_from_slice(&chunk[..n]);
        }
        while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
            let line = line_buf[..pos].to_vec();
            line_buf.drain(..=pos);
            process_ndjson_line(&line, (&mut stdout, &mut stderr), &mut done, &mut sinks)?;
        }
        if line_buf.len() > max_line_bytes {
            return Err(Error::internal(
                "sandbox agent NDJSON line exceeded 24 MiB limit",
            ));
        }
        if n == 0 {
            if !line_buf.is_empty() {
                let tail = std::mem::take(&mut line_buf);
                process_ndjson_line(&tail, (&mut stdout, &mut stderr), &mut done, &mut sinks)?;
            }
            break;
        }
    }

    let final_event = done.ok_or_else(|| {
        Error::new(
            Failure::Unavailable,
            "sandbox agent `/v1/exec` stream ended without a `done` event",
        )
    })?;
    Ok(AgentExecResult {
        exit_code: final_event.exit_code,
        signal: final_event.signal,
        timed_out: final_event.timed_out.unwrap_or(false),
        truncated: final_event.truncated.unwrap_or(false),
        duration_ms: final_event.duration_ms,
        stdout,
        stderr,
    })
}

struct NdjsonSinks<'a> {
    on_stdout: &'a mut dyn FnMut(&[u8]),
    on_stderr: &'a mut dyn FnMut(&[u8]),
    max_total_bytes: usize,
}

fn check_ndjson_output_budget(
    stdout_len: usize,
    stderr_len: usize,
    added: usize,
    max_total_bytes: usize,
) -> Result<()> {
    if stdout_len.saturating_add(stderr_len).saturating_add(added) > max_total_bytes {
        return Err(Error::internal(
            "sandbox agent `/v1/exec` output exceeded client memory limit",
        ));
    }
    Ok(())
}

fn process_ndjson_line(
    raw: &[u8],
    (stdout, stderr): (&mut Vec<u8>, &mut Vec<u8>),
    done: &mut Option<NdjsonEvent>,
    sinks: &mut NdjsonSinks<'_>,
) -> Result<()> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() {
        return Ok(());
    }
    let event: NdjsonEvent = serde_json::from_slice(trimmed).map_err(|err| {
        Error::internal(format!("sandbox agent emitted invalid NDJSON event: {err}"))
    })?;
    match event.kind.as_str() {
        "stdout" => {
            if let Some(b64) = event.data_b64.as_deref() {
                let bytes = Base64::decode_vec(b64).map_err(|_| {
                    Error::internal("sandbox agent emitted invalid base64 in `stdout` event")
                })?;
                check_ndjson_output_budget(
                    stdout.len(),
                    stderr.len(),
                    bytes.len(),
                    sinks.max_total_bytes,
                )?;
                (sinks.on_stdout)(&bytes);
                stdout.extend_from_slice(&bytes);
            }
        }
        "stderr" => {
            if let Some(b64) = event.data_b64.as_deref() {
                let bytes = Base64::decode_vec(b64).map_err(|_| {
                    Error::internal("sandbox agent emitted invalid base64 in `stderr` event")
                })?;
                check_ndjson_output_budget(
                    stdout.len(),
                    stderr.len(),
                    bytes.len(),
                    sinks.max_total_bytes,
                )?;
                (sinks.on_stderr)(&bytes);
                stderr.extend_from_slice(&bytes);
            }
        }
        "done" => {
            *done = Some(event);
        }
        _ => {}
    }
    Ok(())
}

/// Incremental HTTP/1.1 body reader supporting `Transfer-Encoding: chunked`, `Content-Length`,
/// and close-delimited responses.
struct HttpBodyReader<'a> {
    stream: &'a mut StreamOwned<ClientConnection, SandboxTransportStream>,
    deadline: Instant,
    chunked: bool,
    remaining_fixed: Option<usize>,
    buf: Vec<u8>,
    chunk_rem: usize,
    chunk_expect_crlf: bool,
    end: Option<BodyEnd>,
}

/// How a body ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyEnd {
    /// Its framing said so, or the peer closed the TLS session.
    Clean,
    /// The connection ended without a TLS `close_notify`. A body with `Content-Length` or
    /// chunked framing refuses that, so only a close-delimited one is read to this end.
    CutShort,
}

impl<'a> HttpBodyReader<'a> {
    fn new(
        stream: &'a mut StreamOwned<ClientConnection, SandboxTransportStream>,
        deadline: Instant,
        chunked: bool,
        content_length: Option<usize>,
        leftover: Vec<u8>,
    ) -> Self {
        Self {
            stream,
            deadline,
            chunked,
            remaining_fixed: content_length,
            buf: leftover,
            chunk_rem: 0,
            chunk_expect_crlf: false,
            end: None,
        }
    }

    fn read_chunk(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.end.is_some() {
            return Ok(0);
        }
        if self.chunked {
            return self.read_chunked(out);
        }
        if let Some(rem) = self.remaining_fixed {
            if rem == 0 {
                self.end = Some(BodyEnd::Clean);
                return Ok(0);
            }
            if self.buf.is_empty() && self.fill_raw(out.len().min(rem))? == 0 {
                return Err(Error::new(
                    Failure::Unavailable,
                    "sandbox agent response body was truncated",
                ));
            }
            let take = self.buf.len().min(out.len()).min(rem);
            out[..take].copy_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
            self.remaining_fixed = Some(rem - take);
            return Ok(take);
        }
        if self.buf.is_empty() && self.fill_raw(out.len())? == 0 {
            self.end.get_or_insert(BodyEnd::Clean);
            return Ok(0);
        }
        let take = self.buf.len().min(out.len());
        out[..take].copy_from_slice(&self.buf[..take]);
        self.buf.drain(..take);
        Ok(take)
    }

    fn read_chunked(&mut self, out: &mut [u8]) -> Result<usize> {
        loop {
            if self.chunk_rem > 0 {
                if self.buf.is_empty() {
                    let n = self.fill_raw(out.len().min(self.chunk_rem))?;
                    if n == 0 {
                        return Err(Error::new(
                            Failure::Unavailable,
                            "sandbox agent chunked response ended unexpectedly",
                        ));
                    }
                }
                let take = self.buf.len().min(out.len()).min(self.chunk_rem);
                out[..take].copy_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                self.chunk_rem -= take;
                if self.chunk_rem == 0 {
                    self.chunk_expect_crlf = true;
                }
                return Ok(take);
            }
            if self.chunk_expect_crlf {
                while self.buf.len() < 2 {
                    if self.fill_raw(4096)? == 0 {
                        return Err(Error::internal("truncated CRLF in chunked response"));
                    }
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err(Error::internal("missing CRLF after chunk in response"));
                }
                self.buf.drain(..2);
                self.chunk_expect_crlf = false;
            }
            let crlf = loop {
                if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                if self.buf.len() > 1024 {
                    return Err(Error::internal("oversized chunk size line from agent"));
                }
                if self.fill_raw(4096)? == 0 {
                    return Err(Error::new(
                        Failure::Unavailable,
                        "sandbox agent chunked stream closed before terminator",
                    ));
                }
            };
            let size_line = std::str::from_utf8(&self.buf[..crlf])
                .map_err(|_| Error::internal("non-UTF-8 chunk size line from agent"))?;
            let size_hex = size_line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| Error::internal("invalid hex chunk size from agent"))?;
            self.buf.drain(..crlf + 2);
            if size == 0 {
                self.end = Some(BodyEnd::Clean);
                return Ok(0);
            }
            self.chunk_rem = size;
        }
    }

    fn fill_raw(&mut self, max: usize) -> Result<usize> {
        let mut tmp = [0_u8; 8192];
        let want = max.clamp(1, tmp.len());
        self.stream.sock.arm(self.deadline)?;
        match self.stream.read(&mut tmp[..want]) {
            Ok(0) => Ok(0),
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(n)
            }
            // rustls returns UnexpectedEof when the peer closes TCP without TLS close_notify.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                self.end = Some(BodyEnd::CutShort);
                Ok(0)
            }
            Err(err) => Err(map_stream_io_err(err)),
        }
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly as a function pointer to Result::map_err"
)]
fn map_stream_io_err(err: io::Error) -> Error {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Error::new(
            Failure::Timeout,
            format!("sandbox agent request {IO_TIMED_OUT}"),
        )
    } else {
        Error::new(
            Failure::Unavailable,
            format!("sandbox agent I/O error: {err}"),
        )
    }
}

fn agent_http_error(status: u16, body: &[u8]) -> Error {
    let parsed = serde_json::from_slice::<Value>(body).ok();
    let msg = parsed
        .as_ref()
        .and_then(|v| {
            v.get("error")
                .or_else(|| v.get("detail"))
                .and_then(Value::as_str)
        })
        .map_or_else(
            || format!("sandbox agent answered HTTP `{status}`"),
            |detail| format!("sandbox agent answered HTTP `{status}`: {detail}"),
        );
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("error").or_else(|| v.get("detail")))
        .and_then(Value::as_str);
    let (failure, hint) = match (status, detail.and_then(agent_client_mistake)) {
        // The agent answers a mistake in the request, such as a path that does not exist, with
        // `500 io_error` and the guest's strerror text; a retry never helps, so the text decides.
        (500, Some(mistake)) => mistake,
        (401, _) => (Failure::Auth, None),
        (403, _) => (Failure::Permission, None),
        (404, _) => (Failure::NotFound, None),
        (408, _) => (Failure::Timeout, None),
        (409 | 412, _) => (Failure::Conflict, None),
        (429, _) => (Failure::RateLimited, None),
        (425 | 502..=504, _) => (Failure::Unavailable, None),
        // A redirect is not followed, so it is the agent's mistake, as any other 5xx is.
        (..=399 | 500.., _) => (Failure::Internal, None),
        _ => (Failure::Validation, None),
    };
    // The status goes in `http_status`, so a caller branches on it and not on the message.
    let err = Error::new(failure, msg).with_http(status, None);
    let err = match hint {
        Some(hint) => err.with_hint(hint),
        None => err,
    };
    match parsed {
        Some(doc) => err.with_details(doc),
        None => err,
    }
}

/// The failure, and a hint, of an agent `500` whose text is a guest error the request caused:
/// a path that does not exist, a directory where a file was expected, or a directory that is
/// not empty. `None` for any other text, which stays `internal`.
fn agent_client_mistake(detail: &str) -> Option<(Failure, Option<&'static str>)> {
    if detail.contains("No such file or directory") {
        Some((
            Failure::NotFound,
            Some("run `hippius sandbox ls <sandbox_id> <directory>` to see what exists"),
        ))
    } else if detail.contains("Directory not empty") {
        Some((
            Failure::Validation,
            Some(
                "delete the files inside the directory first, or run `hippius sandbox exec \
                 <sandbox_id> -- rm -r <path>`",
            ),
        ))
    } else if detail.contains("Is a directory") || detail.contains("path is a directory") {
        Some((
            Failure::Validation,
            Some(
                "name a regular file; to copy a directory, pack it with `hippius sandbox exec \
                 <sandbox_id> -- tar -czf <archive> <directory>` and copy the archive",
            ),
        ))
    } else if detail.contains("Not a directory") {
        Some((
            Failure::Validation,
            Some("run `hippius sandbox ls <sandbox_id> <directory>` to see what exists"),
        ))
    } else {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
mod tests;
