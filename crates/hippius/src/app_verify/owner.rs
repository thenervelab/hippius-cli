//! Ed25519 owner keys, signed RA-TLS owner requests (`GET /logs` and `POST /secrets`),
//! container log escape scrubbing, and zero-knowledge owner secrets payload validation.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use base64ct::{Base64, Encoding as _};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::app_secrets::{is_secret_name, quote_name};
use crate::encode::hex;
use crate::error::{Error, Result};
use crate::private_file::{Guarded, NamedBy, PrivateFile};

use super::amd::ct_eq;
use super::cbor::{Cbor, encode_canonical};
use super::der::{take_tlv, whole_tlv};
use super::yaml::parse_strict;

/// Domain tag for bodyless signed owner requests (`GET /logs`).
pub const OWNER_REQ_DOMAIN: &str = "HIPPIUS_APP_OWNER_REQ_V1";
/// Domain tag for body-carrying signed owner requests (`POST /secrets`).
pub const OWNER_BODY_REQ_DOMAIN: &str = "HIPPIUS_APP_OWNER_BODY_REQ_V1";
/// ALPN protocol string bound into every signed owner request.
pub const EVIDENCE_ALPN_STR: &str = "hippius-evidence/1";
/// HTTP header carrying `ed25519:<64 lowercase hex>`.
pub const OWNER_KEY_HEADER: &str = "x-hippius-owner-key";
/// HTTP header carrying the 64-byte Ed25519 signature as 128 lowercase hex digits.
pub const OWNER_SIGNATURE_HEADER: &str = "x-hippius-owner-signature";
/// Single-use server nonce endpoint for owner logs.
pub const OWNER_NONCE_PATH: &str = "/logs/nonce";
/// Signed owner logs endpoint.
pub const OWNER_LOGS_PATH: &str = "/logs";
/// Single-use server nonce endpoint for owner secrets.
pub const OWNER_SECRETS_NONCE_PATH: &str = "/secrets/nonce";
/// Signed owner secrets provisioning endpoint.
pub const OWNER_SECRETS_PATH: &str = "/secrets";
/// Reserved secret name for customer key derivation (`derive_key: true`).
pub const APP_MASTER_SEED: &str = "APP_MASTER_SEED";
/// Maximum response body accepted from `GET /logs` (16 MiB).
pub const MAX_LOGS_BYTES: usize = 16 * 1024 * 1024;
/// Maximum wire payload accepted by `POST /secrets` (384 KiB).
pub const MAX_SECRETS_BODY_BYTES: usize = 384 * 1024;
/// Maximum owner private key file size (4 KiB).
pub const MAX_OWNER_KEY_BYTES: usize = 4096;
/// Maximum `tail` line count accepted by the runner.
pub const MAX_TAIL: u32 = 10_000;

const PKCS8_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE", " KEY-----");
const PKCS8_END: &str = concat!("-----END ", "PRIVATE", " KEY-----");
const OPENSSH_BEGIN: &str = concat!("-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----");
const OPENSSH_END: &str = concat!("-----END ", "OPENSSH ", "PRIVATE KEY-----");
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Decodes 64 lowercase ASCII hex digits into 32 bytes.
pub(crate) fn decode_hex32_lower(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; 32];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

/// Returns `true` when `bytes` decodes to a torsion-free Ed25519 point of prime order.
pub fn is_valid_owner_public_key(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes)
        .is_ok_and(|vk| !vk.is_weak() && vk.to_edwards().is_torsion_free())
}

/// Parses an `ed25519:<64 lowercase hex>` owner public key and rejects small-order points.
pub fn parse_owner_public_key(s: &str) -> Option<[u8; 32]> {
    let raw = decode_hex32_lower(s.strip_prefix("ed25519:")?)?;
    is_valid_owner_public_key(&raw).then_some(raw)
}

/// An Ed25519 owner signing key (`SigningKey` clears its seed on drop via `ed25519-dalek`'s
/// `zeroize` feature). `Debug` prints only the public key identifier.
pub struct OwnerKey(SigningKey);

impl fmt::Debug for OwnerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnerKey")
            .field(&self.public_key_id())
            .finish()
    }
}

impl OwnerKey {
    /// Reads and validates an owner private key from a `0600` private file named by `flag`.
    ///
    /// # Errors
    ///
    /// Returns a `usage` [`Error`] if the file is missing, a symlink, open to group/others, in a
    /// directory writable by others, larger than 4 KiB, or not a valid Ed25519 private key.
    /// Never echoes secret key bytes or a missing path that might hold pasted key material.
    pub fn load(path: &Path, flag: &'static str) -> Result<Self> {
        let hint = format!(
            "pass `{flag}` a mode-0600 Ed25519 key file (PKCS#8 PEM, unencrypted OpenSSH PEM, or 64 lowercase hex seed)"
        );
        let guarded = Guarded {
            what: "the owner key file",
            holds: "an Ed25519 private key",
            included: None,
            named_by: NamedBy::Flag(flag),
        };
        let Some(bytes) = PrivateFile::load(path, guarded)? else {
            return Err(Error::usage(
                format!(
                    "the owner key file `{flag}` names does not exist; the path is not repeated \
                     here, in case it is a key passed in place of the file"
                ),
                hint,
            ));
        };
        Self::parse(&bytes).map_err(|why| Error::usage(format!("the owner key file: {why}"), hint))
    }

    /// Parses an Ed25519 owner private key from PKCS#8 PEM, unencrypted OpenSSH Ed25519 PEM, or a
    /// 64 lowercase hex seed, zeroizing intermediate buffers and rejecting small-order public keys.
    ///
    /// # Errors
    ///
    /// Returns a description containing no secret material if `bytes` is oversized, malformed,
    /// encrypted, not Ed25519, or derives a small-order public key.
    pub fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        if bytes.len() > MAX_OWNER_KEY_BYTES {
            return Err(format!("larger than {MAX_OWNER_KEY_BYTES} bytes"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_owned())?;
        let trimmed = text.trim();
        let (seed, expected_pk) = if trimmed.len() == 64
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let mut seed = Zeroizing::new([0_u8; 32]);
            let Some(mut decoded) = decode_hex32_lower(trimmed) else {
                return Err("64-character hex seed must use lowercase hex digits".to_owned());
            };
            seed.copy_from_slice(&decoded);
            zeroize::Zeroize::zeroize(&mut decoded);
            (seed, None)
        } else if let Some(body) = trimmed
            .strip_prefix(PKCS8_BEGIN)
            .and_then(|r| r.strip_suffix(PKCS8_END))
        {
            parse_pkcs8_pem_body(body)?
        } else if let Some(body) = trimmed
            .strip_prefix(OPENSSH_BEGIN)
            .and_then(|r| r.strip_suffix(OPENSSH_END))
        {
            parse_openssh_pem_body(body)?
        } else {
            return Err(
                "expected PKCS#8 Ed25519 PEM, unencrypted OpenSSH Ed25519 PEM, or 64 lowercase hex seed"
                    .to_owned(),
            );
        };
        let signing = SigningKey::from_bytes(&seed);
        let vk = signing.verifying_key();
        if let Some(pk) = expected_pk
            && !ct_eq(vk.as_bytes(), &pk)
        {
            return Err("embedded Ed25519 public key does not match private seed".to_owned());
        }
        Ok(Self(signing))
    }

    /// Returns the raw 32-byte Ed25519 verifying key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) const fn signing_key(&self) -> &SigningKey {
        &self.0
    }

    /// Returns the `x-hippius-owner-key` header value (`ed25519:<64 lowercase hex>`).
    pub fn public_key_id(&self) -> String {
        format!("ed25519:{}", hex(self.0.verifying_key().as_bytes()))
    }

    /// Signs `msg` with Ed25519 and returns 128 lowercase hex digits.
    pub fn sign_message(&self, msg: &[u8]) -> String {
        hex(&self.0.sign(msg).to_bytes())
    }

    /// Signs a `GET /logs?...` request (`HIPPIUS_APP_OWNER_REQ_V1`), returning
    /// `(x-hippius-owner-key, x-hippius-owner-signature)`.
    ///
    /// # Errors
    ///
    /// Returns an error if canonical CBOR encoding of the preimage fails.
    pub fn sign_logs_request(
        &self,
        vm_id: &str,
        spki_sha256: &[u8; 32],
        target: &str,
        server_nonce: &[u8; 32],
    ) -> std::result::Result<(String, String), String> {
        let msg = owner_request_message(vm_id, spki_sha256, "GET", target, server_nonce)?;
        Ok((self.public_key_id(), self.sign_message(&msg)))
    }

    /// Signs a `POST /secrets` request (`HIPPIUS_APP_OWNER_BODY_REQ_V1`), binding the SHA-256 of
    /// `body`, and returning `(x-hippius-owner-key, x-hippius-owner-signature)`.
    ///
    /// # Errors
    ///
    /// Returns an error if canonical CBOR encoding of the preimage fails.
    pub fn sign_secrets_request(
        &self,
        vm_id: &str,
        spki_sha256: &[u8; 32],
        server_nonce: &[u8; 32],
        body: &[u8],
    ) -> std::result::Result<(String, String), String> {
        let body_sha256: [u8; 32] = Sha256::digest(body).into();
        let msg = owner_body_request_message(
            vm_id,
            spki_sha256,
            "POST",
            OWNER_SECRETS_PATH,
            server_nonce,
            &body_sha256,
        )?;
        Ok((self.public_key_id(), self.sign_message(&msg)))
    }
}

fn strip_pem_whitespace(body: &str) -> std::result::Result<Zeroizing<String>, String> {
    if !body.is_ascii() {
        return Err("non-ASCII byte in PEM body".to_owned());
    }
    let mut b64 = Zeroizing::new(String::with_capacity(body.len()));
    for ch in body.chars() {
        if !ch.is_ascii_whitespace() {
            b64.push(ch);
        }
    }
    if b64.is_empty() {
        return Err("empty PEM body".to_owned());
    }
    Ok(b64)
}

type ParsedSeed = (Zeroizing<[u8; 32]>, Option<[u8; 32]>);

fn parse_pkcs8_pem_body(body: &str) -> std::result::Result<ParsedSeed, String> {
    let b64 = strip_pem_whitespace(body)?;
    let mut der_buf = Zeroizing::new([0_u8; 128]);
    let der = Base64::decode(&b64, der_buf.as_mut_slice())
        .map_err(|_| "invalid base64 in PKCS#8 PEM".to_owned())?;
    let seq = whole_tlv(der, 0x30).map_err(|_| "not a valid Ed25519 PKCS#8 key".to_owned())?;
    let (ver, rest) = take_tlv(seq).map_err(|_| "truncated PKCS#8 version".to_owned())?;
    if ver.tag != 0x02 || (ver.value != [0x00] && ver.value != [0x01]) {
        return Err("unsupported PKCS#8 version".to_owned());
    }
    let (alg, rest) = take_tlv(rest).map_err(|_| "truncated PKCS#8 algorithm".to_owned())?;
    if alg.tag != 0x30 || whole_tlv(alg.value, 0x06) != Ok(OID_ED25519) {
        return Err("PKCS#8 algorithm is not Ed25519".to_owned());
    }
    let (priv_oct, mut tail) = take_tlv(rest).map_err(|_| "truncated PKCS#8 key".to_owned())?;
    if priv_oct.tag != 0x04 {
        return Err("PKCS#8 privateKey is not an OCTET STRING".to_owned());
    }
    let curve_key = whole_tlv(priv_oct.value, 0x04)
        .map_err(|_| "Ed25519 CurvePrivateKey malformed".to_owned())?;
    if curve_key.len() != 32 {
        return Err("Ed25519 seed in PKCS#8 is not 32 bytes".to_owned());
    }
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(curve_key);
    if tail.first() == Some(&0xa0) {
        let (_, next) = take_tlv(tail).map_err(|_| "malformed PKCS#8 attributes".to_owned())?;
        tail = next;
    }
    let mut embedded_pk = None;
    if tail.first() == Some(&0x81) {
        if ver.value != [0x01] {
            return Err("PKCS#8 publicKey [1] requires v2 OneAsymmetricKey".to_owned());
        }
        let (pk_tlv, next) = take_tlv(tail).map_err(|_| "malformed PKCS#8 publicKey".to_owned())?;
        let [0x00, pk_bytes @ ..] = pk_tlv.value else {
            return Err("PKCS#8 publicKey BIT STRING must have 0 unused bits".to_owned());
        };
        let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes) else {
            return Err("PKCS#8 Ed25519 publicKey must be 32 bytes".to_owned());
        };
        embedded_pk = Some(pk_arr);
        tail = next;
    }
    if !tail.is_empty() {
        return Err("trailing bytes in PKCS#8 PrivateKeyInfo".to_owned());
    }
    Ok((seed, embedded_pk))
}

fn take_ssh_u32(input: &[u8]) -> std::result::Result<(u32, &[u8]), String> {
    let s = input
        .get(..4)
        .ok_or_else(|| "truncated OpenSSH key".to_owned())?;
    Ok((u32::from_be_bytes([s[0], s[1], s[2], s[3]]), &input[4..]))
}

fn take_ssh_str(input: &[u8]) -> std::result::Result<(&[u8], &[u8]), String> {
    let (len, rest) = take_ssh_u32(input)?;
    let n = usize::try_from(len).unwrap_or(usize::MAX);
    let val = rest
        .get(..n)
        .ok_or_else(|| "truncated OpenSSH string".to_owned())?;
    Ok((val, &rest[n..]))
}

fn parse_openssh_pem_body(body: &str) -> std::result::Result<ParsedSeed, String> {
    let b64 = strip_pem_whitespace(body)?;
    let mut raw_buf = Zeroizing::new(vec![0_u8; b64.len()]);
    let raw = Base64::decode(&b64, raw_buf.as_mut_slice())
        .map_err(|_| "invalid base64 in OpenSSH PEM".to_owned())?;
    let rest = raw
        .strip_prefix(OPENSSH_MAGIC)
        .ok_or_else(|| "missing openssh-key-v1 magic".to_owned())?;
    let (cipher, rest) = take_ssh_str(rest)?;
    let (kdf, rest) = take_ssh_str(rest)?;
    let (kdf_opts, rest) = take_ssh_str(rest)?;
    if cipher != b"none" || kdf != b"none" || !kdf_opts.is_empty() {
        return Err("encrypted OpenSSH private keys are not supported".to_owned());
    }
    let (nkeys, rest) = take_ssh_u32(rest)?;
    if nkeys != 1 {
        return Err("OpenSSH key file must contain exactly 1 key".to_owned());
    }
    let (pub_blob, rest) = take_ssh_str(rest)?;
    let (pub_kt, pub_rem) = take_ssh_str(pub_blob)?;
    let (outer_pk, pub_tail) = take_ssh_str(pub_rem)?;
    if pub_kt != b"ssh-ed25519" || outer_pk.len() != 32 || !pub_tail.is_empty() {
        return Err("OpenSSH public key entry is not ssh-ed25519".to_owned());
    }
    let (priv_blob, outer_tail) = take_ssh_str(rest)?;
    if !outer_tail.is_empty() || !priv_blob.len().is_multiple_of(8) {
        return Err("malformed OpenSSH private section framing".to_owned());
    }
    let (check1, priv_rest) = take_ssh_u32(priv_blob)?;
    let (check2, priv_rest) = take_ssh_u32(priv_rest)?;
    if check1 != check2 {
        return Err("OpenSSH checkint mismatch".to_owned());
    }
    let (priv_kt, priv_rest) = take_ssh_str(priv_rest)?;
    let (inner_pk, priv_rest) = take_ssh_str(priv_rest)?;
    let (sk, priv_rest) = take_ssh_str(priv_rest)?;
    let (_comment, pad) = take_ssh_str(priv_rest)?;
    if priv_kt != b"ssh-ed25519" || inner_pk.len() != 32 || sk.len() != 64 {
        return Err("OpenSSH private key entry is not ssh-ed25519".to_owned());
    }
    if pad.len() >= 8
        || pad
            .iter()
            .enumerate()
            .any(|(i, &b)| usize::from(b) != i + 1)
    {
        return Err("invalid OpenSSH deterministic padding".to_owned());
    }
    if !ct_eq(outer_pk, inner_pk) || !ct_eq(&sk[32..64], inner_pk) {
        return Err("OpenSSH Ed25519 public key halves disagree".to_owned());
    }
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(&sk[..32]);
    let pk_arr: [u8; 32] = inner_pk.try_into().expect("checked 32 bytes");
    Ok((seed, Some(pk_arr)))
}

fn valid_vm_id(vm_id: &str) -> bool {
    !vm_id.is_empty()
        && vm_id.len() <= 64
        && vm_id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Encodes the canonical CBOR preimage for a bodyless owner request (`HIPPIUS_APP_OWNER_REQ_V1`,
/// e.g. `GET /logs?...`).
///
/// # Errors
///
/// Returns an error if `vm_id` is invalid or canonical CBOR encoding fails.
pub fn owner_request_message(
    vm_id: &str,
    spki_sha256: &[u8; 32],
    method: &str,
    target: &str,
    server_nonce: &[u8; 32],
) -> std::result::Result<Vec<u8>, String> {
    if !valid_vm_id(vm_id) {
        return Err("invalid vm_id for owner request".to_owned());
    }
    Ok(encode_canonical(&Cbor::Array(vec![
        Cbor::Text(OWNER_REQ_DOMAIN.to_owned()),
        Cbor::Text(EVIDENCE_ALPN_STR.to_owned()),
        Cbor::Text(vm_id.to_owned()),
        Cbor::Bytes(spki_sha256.to_vec()),
        Cbor::Text(method.to_owned()),
        Cbor::Text(target.to_owned()),
        Cbor::Bytes(server_nonce.to_vec()),
    ]))
    .expect("flat CBOR array has no duplicate map keys"))
}

/// Encodes the canonical CBOR preimage for a body-carrying owner request
/// (`HIPPIUS_APP_OWNER_BODY_REQ_V1`, e.g. `POST /secrets`), binding `body_sha256`.
///
/// # Errors
///
/// Returns an error if `vm_id` is invalid or canonical CBOR encoding fails.
#[expect(
    clippy::too_many_arguments,
    reason = "HIPPIUS_APP_OWNER_BODY_REQ_V1 signs these six protocol fields in wire order"
)]
pub fn owner_body_request_message(
    vm_id: &str,
    spki_sha256: &[u8; 32],
    method: &str,
    target: &str,
    server_nonce: &[u8; 32],
    body_sha256: &[u8; 32],
) -> std::result::Result<Vec<u8>, String> {
    if !valid_vm_id(vm_id) {
        return Err("invalid vm_id for owner body request".to_owned());
    }
    Ok(encode_canonical(&Cbor::Array(vec![
        Cbor::Text(OWNER_BODY_REQ_DOMAIN.to_owned()),
        Cbor::Text(EVIDENCE_ALPN_STR.to_owned()),
        Cbor::Text(vm_id.to_owned()),
        Cbor::Bytes(spki_sha256.to_vec()),
        Cbor::Text(method.to_owned()),
        Cbor::Text(target.to_owned()),
        Cbor::Bytes(server_nonce.to_vec()),
        Cbor::Bytes(body_sha256.to_vec()),
    ]))
    .expect("flat CBOR array has no duplicate map keys"))
}

/// Query parameters for `GET /logs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogsQuery {
    /// Compose service name (`[A-Za-z0-9_.-]{1,63}`).
    pub service: String,
    /// Optional lower timestamp bound in Unix seconds.
    pub since: Option<u64>,
    /// Optional line count cap (`1..=10000`).
    pub tail: Option<u32>,
}

impl LogsQuery {
    /// Builds the exact HTTP request-target signed and sent over RA-TLS.
    ///
    /// # Errors
    ///
    /// Returns an error if `service` is not a valid compose service name or `tail` is outside
    /// `1..=10000`.
    pub fn target(&self) -> std::result::Result<String, String> {
        let ok = !self.service.is_empty()
            && self.service.len() <= 63
            && self
                .service
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !ok {
            return Err("invalid compose service name for /logs".to_owned());
        }
        let mut out = format!("{OWNER_LOGS_PATH}?service={}", self.service);
        if let Some(since) = self.since {
            out.push_str(&format!("&since={since}"));
        }
        if let Some(tail) = self.tail {
            if !(1..=MAX_TAIL).contains(&tail) {
                return Err(format!("tail {tail} outside 1..={MAX_TAIL}"));
            }
            out.push_str(&format!("&tail={tail}"));
        }
        Ok(out)
    }
}

/// Scrubs untrusted container log bytes for terminal safety: preserves `\n`, `\t`, and printable
/// text while escaping every C0/DEL/C1 control byte (ANSI CSI/OSC/title/hyperlink sequences, CR,
/// ESC) and invisible bidi/format/separator code points, replacing invalid UTF-8 with U+FFFD.
pub fn sanitize_logs(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let cp = u32::from(c);
        let invisible = matches!(
            cp,
            0x00ad
                | 0x034f
                | 0x061c
                | 0x115f..=0x1160
                | 0x17b4..=0x17b5
                | 0x180b..=0x180f
                | 0x200b..=0x200f
                | 0x2028..=0x202f
                | 0x2060..=0x206f
                | 0x3164
                | 0xfe00..=0xfe0f
                | 0xfeff
                | 0xffa0
                | 0xfff9..=0xfffb
                | 0xe0000..=0xe007f
                | 0xe0100..=0xe01ef
        );
        match c {
            '\n' | '\t' => out.push(c),
            _ if c.is_control() && cp < 0x100 => out.push_str(&format!("\\x{cp:02x}")),
            _ if c.is_control() || invisible => out.push_str(&format!("\\u{{{cp:04x}}}")),
            _ => out.push(c),
        }
    }
    out.into_bytes()
}

/// Validates `APP_MASTER_SEED` as 64 lowercase hex characters decoding to 32 non-zero bytes.
///
/// # Errors
///
/// Returns an error containing no secret material if `text` is not 64 lowercase hex digits or
/// decodes to 32 zero bytes.
pub fn validate_master_seed_hex(text: &str) -> std::result::Result<Zeroizing<[u8; 32]>, String> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    let Some(mut decoded) = decode_hex32_lower(text) else {
        return Err("`APP_MASTER_SEED` must be 64 lowercase hex characters".to_owned());
    };
    seed.copy_from_slice(&decoded);
    zeroize::Zeroize::zeroize(&mut decoded);
    if seed.iter().all(|&b| b == 0) {
        return Err("`APP_MASTER_SEED` must be 32 non-zero bytes".to_owned());
    }
    Ok(seed)
}

/// Loads and validates a `0600` owner secrets file against `declared_secrets` and `derive_key`,
/// returning the compact wire payload `{"v":1,"secrets":{...}}` wrapped in [`Zeroizing`].
///
/// # Errors
///
/// Returns a `usage` [`Error`] if the file fails private-file checks, exceeds 384 KiB, or fails
/// [`build_secrets_payload`]. Never echoes secret values or a missing path.
pub fn load_secrets_payload(
    path: &Path,
    flag: &'static str,
    declared_secrets: &BTreeSet<String>,
    derive_key: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let hint = format!("pass `{flag}` a mode-0600 JSON object matching `x-hippius.secrets`");
    let guarded = Guarded {
        what: "the secrets file",
        holds: "secret values",
        included: None,
        named_by: NamedBy::Flag(flag),
    };
    let Some(bytes) = PrivateFile::load(path, guarded)? else {
        return Err(Error::usage(
            format!(
                "the secrets file `{flag}` names does not exist; the path is not repeated here, \
                 in case it is a secret passed in place of the file"
            ),
            hint,
        ));
    };
    build_secrets_payload(&bytes, declared_secrets, derive_key)
        .map_err(|why| Error::usage(format!("the secrets file: {why}"), hint))
}

/// Parses strict JSON secrets (either `{"v":1,"secrets":{"NAME":"<base64>"}}` or flat
/// `{"NAME":"<utf-8>"}`), enforces 1:1 membership with `declared_secrets` and `APP_MASTER_SEED`
/// rules when `derive_key` is `true`, and encodes compact wire JSON `{"v":1,"secrets":{...}}`.
///
/// # Errors
///
/// Returns an error containing no secret values if `raw` exceeds 384 KiB, is not strict JSON,
/// disagrees with `declared_secrets`, or supplies an invalid `APP_MASTER_SEED`.
pub fn build_secrets_payload(
    raw: &[u8],
    declared_secrets: &BTreeSet<String>,
    derive_key: bool,
) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    if raw.len() > MAX_SECRETS_BODY_BYTES {
        return Err(format!("exceeds {MAX_SECRETS_BODY_BYTES} bytes"));
    }
    let parsed = crate::secret::SecretValue::new(
        parse_strict(raw)
            .map_err(|_| "not strict JSON (syntax error, null, or duplicate key)".to_owned())?,
    );
    let Value::Object(root) = parsed.as_value() else {
        return Err("expected a JSON object".to_owned());
    };

    let mut decoded_map: BTreeMap<String, Zeroizing<Vec<u8>>> = BTreeMap::new();
    if let Some(wrapped) = root.get("secrets") {
        if root.keys().any(|k| k != "secrets" && k != "v") {
            return Err("unknown top-level key alongside `secrets`".to_owned());
        }
        if let Some(ver) = root.get("v")
            && ver.as_u64() != Some(1)
        {
            return Err("`v` must be 1".to_owned());
        }
        let Value::Object(sec_obj) = wrapped else {
            return Err("`secrets` must be a JSON object".to_owned());
        };
        for (name, val) in sec_obj {
            if !is_secret_name(name) {
                return Err(format!("invalid secret name {}", quote_name(name)));
            }
            let Some(b64_str) = val.as_str() else {
                return Err(format!("secret `{name}` must be a base64 string"));
            };
            let mut buf = Zeroizing::new(vec![0_u8; b64_str.len()]);
            let n = Base64::decode(b64_str, buf.as_mut_slice())
                .map_err(|_| format!("secret `{name}` is not canonical padded base64"))?
                .len();
            buf.truncate(n);
            decoded_map.insert(name.clone(), buf);
        }
    } else {
        for (name, val) in root {
            if !is_secret_name(name) {
                return Err(format!("invalid secret name {}", quote_name(name)));
            }
            let Some(s) = val.as_str() else {
                return Err(format!("secret `{name}` must be a string"));
            };
            let raw_val =
                if name == APP_MASTER_SEED && (derive_key || decode_hex32_lower(s).is_some()) {
                    let seed = validate_master_seed_hex(s)?;
                    Zeroizing::new(seed.to_vec())
                } else {
                    Zeroizing::new(s.as_bytes().to_vec())
                };
            decoded_map.insert(name.clone(), raw_val);
        }
    }

    for name in decoded_map.keys() {
        if !declared_secrets.contains(name) {
            return Err(format!(
                "secret `{name}` is not declared in `x-hippius.secrets`"
            ));
        }
    }
    for name in declared_secrets {
        if !decoded_map.contains_key(name) {
            return Err(format!(
                "declared secret `{name}` is missing from secrets file"
            ));
        }
    }
    if derive_key {
        let Some(seed) = decoded_map.get(APP_MASTER_SEED) else {
            return Err("`APP_MASTER_SEED` is required when `derive_key: true`".to_owned());
        };
        if seed.len() != 32 || seed.iter().all(|&b| b == 0) {
            return Err("`APP_MASTER_SEED` must be 32 non-zero bytes".to_owned());
        }
    }

    let out = secrets_payload_json(&decoded_map);
    if out.len() > MAX_SECRETS_BODY_BYTES {
        return Err(format!(
            "encoded payload exceeds {MAX_SECRETS_BODY_BYTES} bytes"
        ));
    }
    Ok(out)
}

/// The body of `POST /secrets`: each secret's bytes in base64, under its name.
fn secrets_payload_json(secrets: &BTreeMap<String, Zeroizing<Vec<u8>>>) -> Zeroizing<Vec<u8>> {
    const OPEN: &[u8] = b"{\"v\":1,\"secrets\":{";
    const CLOSE: &[u8] = b"}}";
    // Reserved whole, so the secrets are only ever in one buffer.
    let entry_len = |(name, bytes): (&String, &Zeroizing<Vec<u8>>)| {
        name.len() + bytes.len().div_ceil(3) * 4 + "\"\":\"\",".len()
    };
    let entries: usize = secrets.iter().map(entry_len).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(OPEN.len() + entries + CLOSE.len()));
    out.extend_from_slice(OPEN);
    for (idx, (name, bytes)) in secrets.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"\":\"");
        let enc = Zeroizing::new(Base64::encode_string(bytes.as_slice()));
        out.extend_from_slice(enc.as_bytes());
        out.push(b'"');
    }
    out.extend_from_slice(CLOSE);
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    use ed25519_dalek::Signature;

    use super::super::der::encode_tlv;
    use super::*;

    fn ssh_str(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + bytes.len());
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(bytes);
        out
    }

    fn build_openssh_pem(seed: &[u8; 32], pk: &[u8; 32], cipher: &[u8], check2: u32) -> String {
        let mut pub_blob = ssh_str(b"ssh-ed25519");
        pub_blob.extend_from_slice(&ssh_str(pk));

        let mut sk64 = [0_u8; 64];
        sk64[..32].copy_from_slice(seed);
        sk64[32..].copy_from_slice(pk);

        let mut priv_blob = Vec::new();
        priv_blob.extend_from_slice(&0x1122_3344_u32.to_be_bytes());
        priv_blob.extend_from_slice(&check2.to_be_bytes());
        priv_blob.extend_from_slice(&ssh_str(b"ssh-ed25519"));
        priv_blob.extend_from_slice(&ssh_str(pk));
        priv_blob.extend_from_slice(&ssh_str(&sk64));
        priv_blob.extend_from_slice(&ssh_str(b"owner@test"));
        let pad_len = (8 - (priv_blob.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_blob.push(u8::try_from(i).unwrap());
        }

        let mut raw = OPENSSH_MAGIC.to_vec();
        raw.extend_from_slice(&ssh_str(cipher));
        raw.extend_from_slice(&ssh_str(b"none"));
        raw.extend_from_slice(&ssh_str(b""));
        raw.extend_from_slice(&1_u32.to_be_bytes());
        raw.extend_from_slice(&ssh_str(&pub_blob));
        raw.extend_from_slice(&ssh_str(&priv_blob));
        format!(
            "{OPENSSH_BEGIN}\n{}\n{OPENSSH_END}\n",
            Base64::encode_string(&raw)
        )
    }

    #[test]
    fn parses_hex_pkcs8_and_openssh_keys_and_rejects_weak_or_encrypted() {
        let seed = [0x4a_u8; 32];
        let seed_hex = hex(&seed);
        let k_hex = OwnerKey::parse(seed_hex.as_bytes()).unwrap();
        let pk = k_hex.public_key_bytes();
        assert!(!format!("{k_hex:?}").contains(&seed_hex));
        assert!(format!("{k_hex:?}").contains(&k_hex.public_key_id()));

        // Uppercase hex seed is rejected without echoing secret material.
        let upper = seed_hex.to_ascii_uppercase();
        let err_up = OwnerKey::parse(upper.as_bytes()).unwrap_err();
        assert!(!err_up.contains(&upper) && !err_up.contains(&seed_hex));

        // PKCS#8 v1 and v2 (OneAsymmetricKey with [1] publicKey).
        let alg = encode_tlv(0x30, &encode_tlv(0x06, OID_ED25519));
        let priv_oct = encode_tlv(0x04, &encode_tlv(0x04, &seed));
        let v1_der = encode_tlv(
            0x30,
            &[encode_tlv(0x02, &[0x00]), alg.clone(), priv_oct.clone()].concat(),
        );
        let v1_pem = format!(
            "{PKCS8_BEGIN}\n{}\n{PKCS8_END}",
            Base64::encode_string(&v1_der)
        );
        assert_eq!(
            OwnerKey::parse(v1_pem.as_bytes())
                .unwrap()
                .public_key_bytes(),
            pk
        );

        let mut pk_bits = vec![0x00];
        pk_bits.extend_from_slice(&pk);
        let v2_der = encode_tlv(
            0x30,
            &[
                encode_tlv(0x02, &[0x01]),
                alg,
                priv_oct,
                encode_tlv(0x81, &pk_bits),
            ]
            .concat(),
        );
        let v2_pem = format!(
            "{PKCS8_BEGIN}\n{}\n{PKCS8_END}",
            Base64::encode_string(&v2_der)
        );
        assert_eq!(
            OwnerKey::parse(v2_pem.as_bytes())
                .unwrap()
                .public_key_bytes(),
            pk
        );

        // Tampered PKCS#8 v2 embedded public key is rejected.
        pk_bits[1] ^= 0x01;
        let bad_v2 = encode_tlv(
            0x30,
            &[
                encode_tlv(0x02, &[0x01]),
                encode_tlv(0x30, &encode_tlv(0x06, OID_ED25519)),
                encode_tlv(0x04, &encode_tlv(0x04, &seed)),
                encode_tlv(0x81, &pk_bits),
            ]
            .concat(),
        );
        let bad_v2_pem = format!(
            "{PKCS8_BEGIN}\n{}\n{PKCS8_END}",
            Base64::encode_string(&bad_v2)
        );
        assert!(OwnerKey::parse(bad_v2_pem.as_bytes()).is_err());

        // Unencrypted OpenSSH Ed25519 PEM succeeds; encrypted or mismatched checkint fails.
        let ssh_ok = build_openssh_pem(&seed, &pk, b"none", 0x1122_3344);
        assert_eq!(
            OwnerKey::parse(ssh_ok.as_bytes())
                .unwrap()
                .public_key_bytes(),
            pk
        );
        let ssh_enc = build_openssh_pem(&seed, &pk, b"aes256-ctr", 0x1122_3344);
        assert!(OwnerKey::parse(ssh_enc.as_bytes()).is_err());
        let ssh_chk = build_openssh_pem(&seed, &pk, b"none", 0x1122_3345);
        assert!(OwnerKey::parse(ssh_chk.as_bytes()).is_err());

        // Small-order Ed25519 public keys (identity [1, 0..] and order-2 point) are rejected.
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        assert!(!is_valid_owner_public_key(&identity));
        assert!(parse_owner_public_key(&format!("ed25519:{}", hex(&identity))).is_none());
        let mut order2 = [0xff_u8; 32];
        order2[0] = 0xec;
        order2[31] = 0x7f;
        assert!(!is_valid_owner_public_key(&order2));
        assert!(parse_owner_public_key(&k_hex.public_key_id()).is_some());
    }

    #[test]
    fn signs_canonical_logs_and_secrets_requests_and_scrubs_logs() {
        let key = OwnerKey::parse(hex(&[0x11; 32]).as_bytes()).unwrap();
        let vk = VerifyingKey::from_bytes(&key.public_key_bytes()).unwrap();
        let q = LogsQuery {
            service: "web".to_owned(),
            since: Some(5),
            tail: Some(10),
        };
        let target = q.target().unwrap();
        assert_eq!(target, "/logs?service=web&since=5&tail=10");
        for bad in ["", "a&b", "a b", "a?b", &"x".repeat(64)] {
            assert!(
                LogsQuery {
                    service: bad.to_owned(),
                    since: None,
                    tail: None,
                }
                .target()
                .is_err()
            );
        }

        let msg =
            owner_request_message("hipc-app-1", &[0x11; 32], "GET", &target, &[0x22; 32]).unwrap();
        assert_eq!(&msg[..3], &[0x87, 0x78, 24]);
        let (_, sig_hex) = key
            .sign_logs_request("hipc-app-1", &[0x11; 32], &target, &[0x22; 32])
            .unwrap();
        let sig_bytes: [u8; 64] = (0..64)
            .map(|i| u8::from_str_radix(&sig_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        vk.verify_strict(&msg, &Signature::from_bytes(&sig_bytes))
            .unwrap();

        let payload = br#"{"v":1,"secrets":{"API_KEY":"c2VjcmV0"}}"#;
        let body_sha: [u8; 32] = Sha256::digest(payload).into();
        let bmsg = owner_body_request_message(
            "hipc-app-1",
            &[0x11; 32],
            "POST",
            OWNER_SECRETS_PATH,
            &[0x33; 32],
            &body_sha,
        )
        .unwrap();
        assert_eq!(bmsg[0], 0x88);
        assert_ne!(
            bmsg,
            owner_request_message(
                "hipc-app-1",
                &[0x11; 32],
                "POST",
                OWNER_SECRETS_PATH,
                &[0x33; 32]
            )
            .unwrap()
        );
        let (_, bsig_hex) = key
            .sign_secrets_request("hipc-app-1", &[0x11; 32], &[0x33; 32], payload)
            .unwrap();
        let bsig: [u8; 64] = (0..64)
            .map(|i| u8::from_str_radix(&bsig_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        vk.verify_strict(&bmsg, &Signature::from_bytes(&bsig))
            .unwrap();

        let raw =
            b"ok\tline\n\x1b[2J\x1b]0;pwned\x07\rover\x7f\xc2\x9b31m \xe2\x80\xaeevil \xff end\n";
        let scrubbed = String::from_utf8(sanitize_logs(raw)).unwrap();
        assert_eq!(
            scrubbed,
            "ok\tline\n\\x1b[2J\\x1b]0;pwned\\x07\\x0dover\\x7f\\x9b31m \\u{202e}evil \u{fffd} end\n"
        );
        assert_eq!(
            sanitize_logs("café 日本\n".as_bytes()),
            "café 日本\n".as_bytes()
        );
    }

    #[test]
    fn validates_master_seed_and_private_files() {
        let mut declared = BTreeSet::from(["API_KEY".to_owned(), APP_MASTER_SEED.to_owned()]);
        let valid_seed = "01".repeat(32);
        let flat = format!(r#"{{"API_KEY":"hello","APP_MASTER_SEED":"{valid_seed}"}}"#);
        let wire = build_secrets_payload(flat.as_bytes(), &declared, true).unwrap();
        let wire_str = std::str::from_utf8(&wire).unwrap();
        assert!(wire_str.starts_with(r#"{"v":1,"secrets":{"#));
        // Round-trips through wrapped base64 form.
        assert_eq!(
            build_secrets_payload(&wire, &declared, true)
                .unwrap()
                .as_slice(),
            wire.as_slice()
        );

        // Zero seed, uppercase hex seed, or 32-char non-hex ASCII rejected when derive_key: true.
        let zero = format!(
            r#"{{"API_KEY":"hello","APP_MASTER_SEED":"{}"}}"#,
            "00".repeat(32)
        );
        assert!(build_secrets_payload(zero.as_bytes(), &declared, true).is_err());
        let upper = format!(
            r#"{{"API_KEY":"hello","APP_MASTER_SEED":"{}"}}"#,
            "0A".repeat(32)
        );
        assert!(build_secrets_payload(upper.as_bytes(), &declared, true).is_err());
        let ascii32 = format!(
            r#"{{"API_KEY":"hello","APP_MASTER_SEED":"{}"}}"#,
            "z".repeat(32)
        );
        assert!(build_secrets_payload(ascii32.as_bytes(), &declared, true).is_err());

        // Missing or extra secret rejected; private file mode check enforced.
        declared.insert("EXTRA".to_owned());
        assert!(build_secrets_payload(flat.as_bytes(), &declared, true).is_err());

        skip_if_root!();
        let dir = std::env::temp_dir().join(format!("hippius-owner-test-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let kf = dir.join("owner.key");
        std::fs::write(&kf, hex(&[0x55; 32])).unwrap();
        std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(OwnerKey::load(&kf, "--owner-key").is_err());
        std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OwnerKey::load(&kf, "--owner-key").is_ok());
        assert!(OwnerKey::load(&dir.join("missing.key"), "--owner-key").is_err());
        let bad_kf = dir.join("bad.key");
        std::fs::write(&bad_kf, b"not-a-key").unwrap();
        std::fs::set_permissions(&bad_kf, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OwnerKey::load(&bad_kf, "--owner-key").is_err());

        // load_secrets_payload missing, invalid, and valid 0600 file.
        let sec_decl = BTreeSet::from(["API_KEY".to_owned()]);
        assert!(
            load_secrets_payload(&dir.join("missing.json"), "--file", &sec_decl, false).is_err()
        );
        assert!(load_secrets_payload(&bad_kf, "--file", &sec_decl, false).is_err());
        let sf = dir.join("secrets.json");
        std::fs::write(&sf, br#"{"API_KEY":"val"}"#).unwrap();
        std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_secrets_payload(&sf, "--file", &sec_decl, false).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_secrets_payload_is_written_into_one_buffer() {
        let names = ["FIRST", "SECOND", "THIRD"].map(str::to_owned);
        let secrets: serde_json::Map<String, serde_json::Value> = names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), "v".repeat(1_000 * i + 1).into()))
            .collect();
        let raw = serde_json::to_vec(&secrets).unwrap();
        let payload = build_secrets_payload(&raw, &BTreeSet::from(names), false).unwrap();
        // A buffer that grew would have doubled. The spare byte is the last entry's comma.
        assert_eq!(payload.capacity(), payload.len() + 1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "closed table of PKCS#8, OpenSSH, and secrets payload error branches"
    )]
    fn pkcs8_openssh_and_secrets_error_branches() {
        let seed = [0x4a_u8; 32];
        let pk = OwnerKey::parse(hex(&seed).as_bytes())
            .unwrap()
            .public_key_bytes();
        assert!(OwnerKey::parse(&vec![b'a'; MAX_OWNER_KEY_BYTES + 1]).is_err());
        assert!(OwnerKey::parse(&[0xff]).is_err());
        assert!(OwnerKey::parse(b"unrecognized-key-text").is_err());

        let pkcs8_wrap = |b64_body: &str| format!("{PKCS8_BEGIN}\n{b64_body}\n{PKCS8_END}");
        assert!(OwnerKey::parse(pkcs8_wrap("é").as_bytes()).is_err());
        assert!(OwnerKey::parse(pkcs8_wrap("   ").as_bytes()).is_err());
        assert!(OwnerKey::parse(pkcs8_wrap("%%%").as_bytes()).is_err());

        let alg = encode_tlv(0x30, &encode_tlv(0x06, OID_ED25519));
        let priv_oct = encode_tlv(0x04, &encode_tlv(0x04, &seed));
        let v0 = encode_tlv(0x02, &[0x00]);
        let v1 = encode_tlv(0x02, &[0x01]);
        let mut pk_bits = vec![0x00];
        pk_bits.extend_from_slice(&pk);

        // Valid v1 PKCS#8 with [0] attributes.
        let with_attr = encode_tlv(
            0x30,
            &[
                v0.clone(),
                alg.clone(),
                priv_oct.clone(),
                encode_tlv(0xa0, &[]),
            ]
            .concat(),
        );
        assert!(OwnerKey::parse(pkcs8_wrap(&Base64::encode_string(&with_attr)).as_bytes()).is_ok());

        for bad_der in [
            encode_tlv(0x04, &[1]),
            encode_tlv(0x30, &[]),
            encode_tlv(0x30, &encode_tlv(0x02, &[0x02])),
            encode_tlv(0x30, &v0),
            encode_tlv(
                0x30,
                &[v0.clone(), encode_tlv(0x30, &encode_tlv(0x06, &[1, 2]))].concat(),
            ),
            encode_tlv(0x30, &[v0.clone(), alg.clone()].concat()),
            encode_tlv(
                0x30,
                &[v0.clone(), alg.clone(), encode_tlv(0x02, &[1])].concat(),
            ),
            encode_tlv(
                0x30,
                &[
                    v0.clone(),
                    alg.clone(),
                    encode_tlv(0x04, &[0x02, 0x01, 0x00]),
                ]
                .concat(),
            ),
            encode_tlv(
                0x30,
                &[
                    v0.clone(),
                    alg.clone(),
                    encode_tlv(0x04, &encode_tlv(0x04, &[1; 31])),
                ]
                .concat(),
            ),
            encode_tlv(
                0x30,
                &[v0.clone(), alg.clone(), priv_oct.clone(), vec![0xa0, 0x05]].concat(),
            ),
            encode_tlv(
                0x30,
                &[
                    v0.clone(),
                    alg.clone(),
                    priv_oct.clone(),
                    encode_tlv(0x81, &pk_bits),
                ]
                .concat(),
            ),
            encode_tlv(
                0x30,
                &[v1.clone(), alg.clone(), priv_oct.clone(), vec![0x81, 0x05]].concat(),
            ),
            encode_tlv(
                0x30,
                &[
                    v1.clone(),
                    alg.clone(),
                    priv_oct.clone(),
                    encode_tlv(0x81, &[0x01, 0x00]),
                ]
                .concat(),
            ),
            encode_tlv(
                0x30,
                &[
                    v1,
                    alg.clone(),
                    priv_oct.clone(),
                    encode_tlv(0x81, &[0x00, 0x01]),
                ]
                .concat(),
            ),
            encode_tlv(0x30, &[v0, alg, priv_oct, encode_tlv(0x02, &[0])].concat()),
        ] {
            let pem = pkcs8_wrap(&Base64::encode_string(&bad_der));
            assert!(OwnerKey::parse(pem.as_bytes()).is_err());
        }

        // OpenSSH PEM error branches.
        let ssh_wrap = |b64_body: &str| format!("{OPENSSH_BEGIN}\n{b64_body}\n{OPENSSH_END}");
        assert!(OwnerKey::parse(ssh_wrap("%%%").as_bytes()).is_err());
        assert!(
            OwnerKey::parse(ssh_wrap(&Base64::encode_string(b"wrong-magic")).as_bytes()).is_err()
        );
        assert!(take_ssh_u32(&[1, 2]).is_err());
        assert!(take_ssh_str(&[0, 0, 0, 5, 1]).is_err());

        let pub_ok = [ssh_str(b"ssh-ed25519"), ssh_str(&pk)].concat();
        let mut sk64 = [0_u8; 64];
        sk64[..32].copy_from_slice(&seed);
        sk64[32..].copy_from_slice(&pk);
        let mk_ssh = |nkeys: u32, pub_b: Vec<u8>, priv_b: Vec<u8>, extra: &[u8]| {
            let mut r = OPENSSH_MAGIC.to_vec();
            r.extend_from_slice(&ssh_str(b"none"));
            r.extend_from_slice(&ssh_str(b"none"));
            r.extend_from_slice(&ssh_str(b""));
            r.extend_from_slice(&nkeys.to_be_bytes());
            r.extend_from_slice(&ssh_str(&pub_b));
            r.extend_from_slice(&ssh_str(&priv_b));
            r.extend_from_slice(extra);
            ssh_wrap(&Base64::encode_string(&r))
        };
        let mk_priv = |kt: &[u8], in_pk: &[u8], pad_override: Option<Vec<u8>>| {
            let mut p = Vec::new();
            p.extend_from_slice(&0x11_u32.to_be_bytes());
            p.extend_from_slice(&0x11_u32.to_be_bytes());
            p.extend_from_slice(&ssh_str(kt));
            p.extend_from_slice(&ssh_str(in_pk));
            p.extend_from_slice(&ssh_str(&sk64));
            p.extend_from_slice(&ssh_str(b"c"));
            if let Some(pad) = pad_override {
                p.extend_from_slice(&pad);
            } else {
                let n = (8 - (p.len() % 8)) % 8;
                for i in 1..=n {
                    p.push(u8::try_from(i).unwrap());
                }
            }
            p
        };
        for bad_ssh in [
            mk_ssh(2, pub_ok.clone(), mk_priv(b"ssh-ed25519", &pk, None), &[]),
            mk_ssh(
                1,
                [ssh_str(b"ssh-rsa"), ssh_str(&pk)].concat(),
                mk_priv(b"ssh-ed25519", &pk, None),
                &[],
            ),
            mk_ssh(1, pub_ok.clone(), vec![1, 2, 3], &[]),
            mk_ssh(1, pub_ok.clone(), mk_priv(b"ssh-rsa", &pk, None), &[]),
            mk_ssh(
                1,
                pub_ok,
                mk_priv(b"ssh-ed25519", &pk, Some(vec![9; 4])),
                &[],
            ),
            mk_ssh(
                1,
                [ssh_str(b"ssh-ed25519"), ssh_str(&[0xaa; 32])].concat(),
                mk_priv(b"ssh-ed25519", &pk, None),
                &[],
            ),
        ] {
            assert!(OwnerKey::parse(bad_ssh.as_bytes()).is_err());
        }

        // Request signing invalid vm_id, LogsQuery tail=0/None, sanitize_logs tag & variation selectors,
        // and build_secrets_payload validation branches.
        let key = OwnerKey::parse(hex(&seed).as_bytes()).unwrap();
        assert!(owner_request_message("BAD", &[0; 32], "GET", "/logs", &[0; 32]).is_err());
        assert!(
            owner_body_request_message("BAD", &[0; 32], "POST", "/secrets", &[0; 32], &[0; 32])
                .is_err()
        );
        assert!(
            key.sign_secrets_request("BAD", &[0; 32], &[0; 32], b"{}")
                .is_err()
        );
        assert!(
            LogsQuery {
                service: "web".to_owned(),
                since: None,
                tail: Some(0)
            }
            .target()
            .is_err()
        );
        assert_eq!(
            LogsQuery {
                service: "web".to_owned(),
                since: None,
                tail: None
            }
            .target()
            .unwrap(),
            "/logs?service=web"
        );
        let tags_scrubbed =
            String::from_utf8(sanitize_logs("a\u{E0001}\u{E0100}b".as_bytes())).unwrap();
        assert!(tags_scrubbed.contains("\\u{e0001}") && tags_scrubbed.contains("\\u{e0100}"));

        let decl = BTreeSet::from(["A".to_owned()]);
        assert!(
            build_secrets_payload(&vec![b' '; MAX_SECRETS_BODY_BYTES + 1], &decl, false).is_err()
        );
        for bad_json in [
            &b"not-json"[..],
            b"[]",
            br#"{"secrets":{},"x":1}"#,
            br#"{"v":2,"secrets":{}}"#,
            br#"{"secrets":[]}"#,
            br#"{"secrets":{"bad-name":"YQ=="}}"#,
            br#"{"secrets":{"A":123}}"#,
            br#"{"secrets":{"A":"not!b64"}}"#,
            br#"{"bad-name":"x"}"#,
            br#"{"A":123}"#,
            br#"{"UNDECLARED":"x"}"#,
            br#"{"A":"x"}"#,
        ] {
            let need_key = bad_json == br#"{"A":"x"}"#;
            assert!(build_secrets_payload(bad_json, &decl, need_key).is_err());
        }
        // ~300 KiB raw value < 384 KiB input cap, but base64-encoded wire payload > 384 KiB cap.
        let huge = format!(r#"{{"A":"{}"}}"#, "x".repeat(310 * 1024));
        assert!(build_secrets_payload(huge.as_bytes(), &decl, false).is_err());
        let seed_decl = BTreeSet::from([APP_MASTER_SEED.to_owned()]);
        assert!(
            build_secrets_payload(
                br#"{"v":1,"secrets":{"APP_MASTER_SEED":"AAAA"}}"#,
                &seed_decl,
                true,
            )
            .is_err()
        );
    }
}
