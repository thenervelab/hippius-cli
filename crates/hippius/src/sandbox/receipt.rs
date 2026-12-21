//! Confidential sandbox execution receipts (`hippius.sandbox-exec-receipt.v1`): the sandbox
//! owner's signed statement of one command run, its exit code, and its input and output digests,
//! carried with the sandbox's AMD SEV-SNP attestation evidence.
//!
//! The client that ran the command signs the receipt with the owner's Ed25519 key
//! (`HIPPIUS_SANDBOX_EXEC_RECEIPT_V1`); the guest signs nothing in it. So a verifier names the
//! owner key it trusts, and the verdict says what that owner states.

#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{AgentExecResult, SandboxAttestationPolicy, SandboxOwnerKey, verify_attestation_block};
use crate::app_verify::amd::{ChainTime, TrustRoots, ct_eq};
use crate::app_verify::owner::decode_hex32_lower;
use crate::digest::sha256_hex;
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::routes::sandboxes::{SandboxAttestationView, SandboxStatus, SandboxView};
use crate::time::rfc3339_seconds;

/// Schema identifier of a sandbox execution receipt.
pub const SANDBOX_EXEC_RECEIPT_SCHEMA: &str = "hippius.sandbox-exec-receipt.v1";

/// Domain tag bound into the Ed25519 execution receipt signature.
pub const SANDBOX_EXEC_RECEIPT_DOMAIN: &str = "HIPPIUS_SANDBOX_EXEC_RECEIPT_V1";

/// Inputs required to construct and sign a [`SandboxExecReceipt`] after verified mTLS command
/// execution.
#[derive(Debug)]
pub struct SandboxReceiptInput<'a> {
    /// Public sandbox identifier (`sbx_...`).
    pub sandbox_id: &'a str,
    /// Verified sandbox view carrying `vm_id` and the SEV-SNP `attestation` block.
    pub view: &'a SandboxView,
    /// Executed command and arguments (`[cmd, ...args]`).
    pub argv: &'a [String],
    /// Optional working directory inside the sandbox.
    pub cwd: Option<&'a str>,
    /// Raw stdin bytes delivered to the command (`&[]` when none).
    pub stdin_bytes: &'a [u8],
    /// Aggregated NDJSON execution result received over pinned RA-TLS mTLS.
    pub result: &'a AgentExecResult,
    /// UTC RFC 3339 timestamp when execution completed.
    pub executed_at: &'a str,
    /// Owner Ed25519 signing key bound into `measured_cmdline`.
    pub owner_key: &'a SandboxOwnerKey,
}

/// Portable JSON execution receipt bundling raw AMD SEV-SNP hardware attestation evidence,
/// pinned RA-TLS identity, command/input/output SHA-256 digests, and the owner's Ed25519
/// `HIPPIUS_SANDBOX_EXEC_RECEIPT_V1` signature.
///
/// A field this type does not name is refused: the signature covers the named fields only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxExecReceipt {
    /// Receipt schema version (`"hippius.sandbox-exec-receipt.v1"`).
    pub schema: String,
    /// Public sandbox identifier (`sbx_...`).
    pub sandbox_id: String,
    /// Confidential VM identifier bound into `REPORT_DATA` and `measured_cmdline`.
    pub vm_id: String,
    /// AMD EPYC product family (`Milan`, `Genoa`, or `Turin`).
    pub product: String,
    /// 96 lowercase hex digits of the 48-byte SEV-SNP launch measurement.
    pub measurement: String,
    /// 64 lowercase hex digits of the owner's Ed25519 public key.
    pub owner_public_key_hex: String,
    /// 64 lowercase hex digits of the guest agent's Ed25519 public key.
    pub agent_ed25519_pk: String,
    /// 64 lowercase hex digits of the guest RA-TLS leaf SPKI SHA-256.
    pub ratls_spki_sha256: String,
    /// Optional base64 DER of the guest's self-signed RA-TLS leaf certificate.
    #[serde(default)]
    pub ratls_cert_b64: Option<String>,
    /// Base64 32-byte X25519 KEM public key bound into `REPORT_DATA`.
    pub secrets_kem_pk_b64: String,
    /// Optional 64 lowercase hex `attest_nonce` bound into `REPORT_DATA`.
    #[serde(default)]
    pub attest_nonce: Option<String>,
    /// Measured guest kernel command line binding `hippius.sandbox_owner_pk` and `hippius.vm_id`.
    pub measured_cmdline: String,
    /// Base64 1184-byte raw AMD SEV-SNP `AttestationReport`.
    pub snp_report_b64: String,
    /// Base64 DER AMD VCEK certificate for this chip and TCB.
    pub vcek_cert_b64: String,
    /// Command and arguments executed inside the attested guest.
    pub argv: Vec<String>,
    /// Working directory inside the sandbox, when set.
    #[serde(default)]
    pub cwd: Option<String>,
    /// 64 lowercase hex SHA-256 digest of stdin bytes.
    pub stdin_sha256: String,
    /// 64 lowercase hex SHA-256 digest of stdout bytes.
    pub stdout_sha256: String,
    /// 64 lowercase hex SHA-256 digest of stderr bytes.
    pub stderr_sha256: String,
    /// Process exit code (`None` when terminated by signal or timed out).
    pub exit_code: Option<i64>,
    /// Signal name or number when terminated by a signal.
    #[serde(default)]
    pub signal: Option<String>,
    /// Whether execution timed out.
    pub timed_out: bool,
    /// Whether output was truncated (receipts require `truncated == false`).
    #[serde(default)]
    pub truncated: bool,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// UTC RFC 3339 timestamp when execution finished.
    pub executed_at: String,
    /// Signature domain tag (`"HIPPIUS_SANDBOX_EXEC_RECEIPT_V1"`).
    pub signature_domain: String,
    /// 128 lowercase hex digits of the 64-byte Ed25519 signature over the canonical receipt.
    pub signature_hex: String,
}

/// Structured offline verification verdict returned by [`verify_sandbox_exec_receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SandboxReceiptVerdict {
    /// Always `true` on an `Ok` return (verification fails closed with [`Failure::Validation`]).
    pub verified: bool,
    /// Verified schema identifier.
    pub schema: String,
    /// Sandbox identifier from the receipt.
    pub sandbox_id: String,
    /// Verified VM identifier bound into `REPORT_DATA` and `measured_cmdline`.
    pub vm_id: String,
    /// Verified AMD EPYC processor family (`Milan`, `Genoa`, or `Turin`).
    pub product: String,
    /// Verified 96 lowercase hex SEV-SNP launch measurement.
    pub measurement: String,
    /// Verified 64 lowercase hex RA-TLS leaf SPKI SHA-256 bound into `REPORT_DATA`.
    pub ratls_spki_sha256: String,
    /// Verified 64 lowercase hex Ed25519 public key of the receipt signer and sandbox owner.
    pub owner_public_key_hex: String,
    /// Verified command argv vector.
    pub argv: Vec<String>,
    /// Verified working directory, when present.
    pub cwd: Option<String>,
    /// Verified 64 lowercase hex SHA-256 of stdin bytes.
    pub stdin_sha256: String,
    /// Verified 64 lowercase hex SHA-256 of stdout bytes.
    pub stdout_sha256: String,
    /// Verified 64 lowercase hex SHA-256 of stderr bytes.
    pub stderr_sha256: String,
    /// Verified command exit code.
    pub exit_code: Option<i64>,
    /// Verified termination signal, when present.
    pub signal: Option<String>,
    /// Verified timeout flag.
    pub timed_out: bool,
    /// Verified truncation flag (`false`).
    pub truncated: bool,
    /// Verified execution duration in milliseconds.
    pub duration_ms: u64,
    /// Verified UTC RFC 3339 execution timestamp.
    pub executed_at: String,
}

/// Builds and signs a [`SandboxExecReceipt`] from a verified sandbox view and mTLS command result.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the sandbox view is missing required attestation
/// fields, `argv` is empty, or `executed_at` is not valid RFC 3339.
pub fn sign_sandbox_exec_receipt(input: &SandboxReceiptInput<'_>) -> Result<SandboxExecReceipt> {
    if input.sandbox_id.is_empty() || input.argv.is_empty() || input.argv[0].is_empty() {
        return Err(sign_err("the `sandbox_id` or `argv` is empty"));
    }
    if input.result.truncated {
        return Err(sign_err(
            "the command output was truncated, so its digests would be incomplete",
        ));
    }
    if rfc3339_seconds(input.executed_at).is_none() {
        return Err(sign_err("`executed_at` is not a valid RFC 3339 timestamp"));
    }
    let vm_id = input
        .view
        .vm_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| sign_err("sandbox document carries no `vm_id`"))?;
    let att = input
        .view
        .attestation
        .as_ref()
        .ok_or_else(|| sign_err("sandbox document carries no `attestation` block"))?;
    let req_field = |opt: Option<&str>, name: &str| -> Result<String> {
        opt.filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| sign_err(format!("sandbox attestation is missing `{name}`")))
    };
    let product = req_field(att.product.as_deref(), "product")?;
    let measurement = req_field(att.measurement.as_deref(), "measurement")?;
    let agent_ed25519_pk = req_field(att.agent_ed25519_pk.as_deref(), "agent_ed25519_pk")?;
    let ratls_spki_sha256 = req_field(att.ratls_spki_sha256.as_deref(), "ratls_spki_sha256")?;
    let secrets_kem_pk_b64 = req_field(att.secrets_kem_pk_b64.as_deref(), "secrets_kem_pk_b64")?;
    let measured_cmdline = req_field(att.measured_cmdline.as_deref(), "measured_cmdline")?;
    let snp_report_b64 = req_field(att.snp_report_b64.as_deref(), "snp_report_b64")?;
    let vcek_cert_b64 = req_field(att.vcek_cert_b64.as_deref(), "vcek_cert_b64")?;

    let mut receipt = SandboxExecReceipt {
        schema: SANDBOX_EXEC_RECEIPT_SCHEMA.to_owned(),
        sandbox_id: input.sandbox_id.to_owned(),
        vm_id: vm_id.to_owned(),
        product,
        measurement,
        owner_public_key_hex: input.owner_key.public_key_hex(),
        agent_ed25519_pk,
        ratls_spki_sha256,
        ratls_cert_b64: non_empty_opt(att.ratls_cert_b64.as_deref()),
        secrets_kem_pk_b64,
        attest_nonce: non_empty_opt(att.attest_nonce.as_deref()),
        measured_cmdline,
        snp_report_b64,
        vcek_cert_b64,
        argv: input.argv.to_vec(),
        cwd: non_empty_opt(input.cwd),
        stdin_sha256: sha256_hex(input.stdin_bytes),
        stdout_sha256: sha256_hex(&input.result.stdout),
        stderr_sha256: sha256_hex(&input.result.stderr),
        exit_code: input.result.exit_code,
        signal: non_empty_opt(input.result.signal.as_deref()),
        timed_out: input.result.timed_out,
        truncated: false,
        duration_ms: input.result.duration_ms.unwrap_or(0),
        executed_at: input.executed_at.to_owned(),
        signature_domain: SANDBOX_EXEC_RECEIPT_DOMAIN.to_owned(),
        signature_hex: String::new(),
    };
    let transcript = canonical_receipt_transcript(&receipt);
    let sig = input.owner_key.sign_message(&transcript);
    receipt.signature_hex = hex(&sig);
    Ok(receipt)
}

/// Verifies a `hippius.sandbox-exec-receipt.v1` JSON receipt offline against the built-in AMD
/// SEV-SNP root certificates (`ARK -> ASK -> VCEK -> snp_report_b64`, `DEBUG=0`, `VMPL=0`, strict
/// TCB floor, `REPORT_DATA -> ratls_spki_sha256` binding) and verifies the Ed25519
/// `HIPPIUS_SANDBOX_EXEC_RECEIPT_V1` signature of the owner `expected_owner_pk` names (64
/// lowercase hex), the key the verifier trusts.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the receipt is malformed or fails any hardware
/// attestation, policy, or Ed25519 signature check.
pub fn verify_sandbox_exec_receipt(
    receipt_json: &[u8],
    policy: &SandboxAttestationPolicy,
    expected_owner_pk: &str,
) -> Result<SandboxReceiptVerdict> {
    verify_sandbox_exec_receipt_with_roots(
        receipt_json,
        policy,
        expected_owner_pk,
        &TrustRoots::amd_builtin(),
    )
}

/// Offline receipt verifier accepting custom [`TrustRoots`] (used with synthetic AMD roots in unit
/// tests and [`TrustRoots::amd_builtin`] in production).
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the receipt is malformed or fails any hardware
/// attestation, policy, or Ed25519 signature check.
pub fn verify_sandbox_exec_receipt_with_roots(
    receipt_json: &[u8],
    policy: &SandboxAttestationPolicy,
    expected_owner_pk: &str,
    roots: &TrustRoots,
) -> Result<SandboxReceiptVerdict> {
    let receipt: SandboxExecReceipt = serde_json::from_slice(receipt_json)
        .map_err(|err| receipt_err(format!("invalid receipt JSON: {err}")))?;
    let (verifying_key, sig_bytes) = validate_receipt_envelope(&receipt, expected_owner_pk)?;

    // Verify full AMD ARK -> ASK -> VCEK -> snp_report_b64 chain, DEBUG=0, VMPL=0, TCB floor,
    // measured_cmdline binding to owner_public_key_hex & vm_id, and REPORT_DATA -> ratls_spki_sha256.
    let att = SandboxAttestationView {
        verified: Some(true),
        product: Some(receipt.product.clone()),
        measurement: Some(receipt.measurement.clone()),
        agent_ed25519_pk: Some(receipt.agent_ed25519_pk.clone()),
        ratls_spki_sha256: Some(receipt.ratls_spki_sha256.clone()),
        ratls_cert_b64: receipt.ratls_cert_b64.clone(),
        secrets_kem_pk_b64: Some(receipt.secrets_kem_pk_b64.clone()),
        snp_report_b64: Some(receipt.snp_report_b64.clone()),
        vcek_cert_b64: Some(receipt.vcek_cert_b64.clone()),
        measured_cmdline: Some(receipt.measured_cmdline.clone()),
        attest_nonce: receipt.attest_nonce.clone(),
    };
    let view = SandboxView {
        sandbox_id: Some(receipt.sandbox_id.clone()),
        id: None,
        vm_id: Some(receipt.vm_id.clone()),
        status: Some(SandboxStatus::Ready),
        error: None,
        owner_ed25519_pk: Some(receipt.owner_public_key_hex.clone()),
        wt0_ip: None,
        agent_endpoint: None,
        netbird_setup: None,
        attestation: None,
        persistent: None,
        paused_at: None,
        template: None,
        flavor: None,
        size: None,
        converted_vm_id: None,
        converted_at: None,
    };
    let (_spki, product) = verify_attestation_block(
        &view,
        &att,
        &receipt.owner_public_key_hex,
        (roots, ChainTime::Recorded),
        policy,
    )?;

    let signature = Signature::from_bytes(&sig_bytes);
    let transcript = canonical_receipt_transcript(&receipt);
    verifying_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| {
            receipt_err("Ed25519 `HIPPIUS_SANDBOX_EXEC_RECEIPT_V1` signature verification failed")
        })?;

    Ok(SandboxReceiptVerdict {
        verified: true,
        schema: receipt.schema,
        sandbox_id: receipt.sandbox_id,
        vm_id: receipt.vm_id,
        product: product.label().to_owned(),
        measurement: receipt.measurement,
        ratls_spki_sha256: receipt.ratls_spki_sha256,
        owner_public_key_hex: receipt.owner_public_key_hex,
        argv: receipt.argv,
        cwd: receipt.cwd,
        stdin_sha256: receipt.stdin_sha256,
        stdout_sha256: receipt.stdout_sha256,
        stderr_sha256: receipt.stderr_sha256,
        exit_code: receipt.exit_code,
        signal: receipt.signal,
        timed_out: receipt.timed_out,
        truncated: receipt.truncated,
        duration_ms: receipt.duration_ms,
        executed_at: receipt.executed_at,
    })
}

fn validate_receipt_envelope(
    receipt: &SandboxExecReceipt,
    expected_owner_pk: &str,
) -> Result<(VerifyingKey, [u8; 64])> {
    if receipt.schema != SANDBOX_EXEC_RECEIPT_SCHEMA {
        return Err(receipt_err(format!(
            "unsupported receipt `schema` `{}`; expected `{SANDBOX_EXEC_RECEIPT_SCHEMA}`",
            receipt.schema
        )));
    }
    if receipt.truncated {
        return Err(receipt_err(
            "receipt marks command output as `truncated`, so its output digests are incomplete",
        ));
    }
    if receipt.signature_domain != SANDBOX_EXEC_RECEIPT_DOMAIN {
        return Err(receipt_err(format!(
            "unsupported receipt `signature_domain` `{}`; expected `{SANDBOX_EXEC_RECEIPT_DOMAIN}`",
            receipt.signature_domain
        )));
    }
    if receipt.sandbox_id.is_empty() || receipt.argv.is_empty() || receipt.argv[0].is_empty() {
        return Err(receipt_err(
            "receipt `sandbox_id` and `argv` must be non-empty",
        ));
    }
    if rfc3339_seconds(&receipt.executed_at).is_none() {
        return Err(receipt_err(
            "receipt `executed_at` is not a valid RFC 3339 timestamp",
        ));
    }
    let owner_pk_bytes = decode_hex32_lower(&receipt.owner_public_key_hex)
        .ok_or_else(|| receipt_err("`owner_public_key_hex` is not 64 lowercase hex"))?;
    let want_bytes = decode_hex32_lower(expected_owner_pk)
        .ok_or_else(|| receipt_err("`--expected-owner-pk` must be 64 lowercase hex characters"))?;
    if !ct_eq(&owner_pk_bytes, &want_bytes) {
        return Err(receipt_err(
            "receipt `owner_public_key_hex` does not match `--expected-owner-pk`",
        ));
    }
    for (label, digest) in [
        ("stdin_sha256", &receipt.stdin_sha256),
        ("stdout_sha256", &receipt.stdout_sha256),
        ("stderr_sha256", &receipt.stderr_sha256),
    ] {
        if decode_hex32_lower(digest).is_none() {
            return Err(receipt_err(format!(
                "receipt `{label}` is not 64 lowercase hex"
            )));
        }
    }
    let sig_bytes = decode_hex64_lower(&receipt.signature_hex)
        .ok_or_else(|| receipt_err("receipt `signature_hex` is not 128 lowercase hex"))?;
    let verifying_key = VerifyingKey::from_bytes(&owner_pk_bytes)
        .map_err(|_| receipt_err("`owner_public_key_hex` is not a valid Ed25519 public key"))?;
    Ok((verifying_key, sig_bytes))
}

fn canonical_receipt_transcript(r: &SandboxExecReceipt) -> Vec<u8> {
    let mut out = Vec::with_capacity(2048);
    out.extend_from_slice(SANDBOX_EXEC_RECEIPT_DOMAIN.as_bytes());
    out.push(0);
    for field in [
        r.schema.as_str(),
        r.sandbox_id.as_str(),
        r.vm_id.as_str(),
        r.product.as_str(),
        r.measurement.as_str(),
        r.owner_public_key_hex.as_str(),
        r.agent_ed25519_pk.as_str(),
        r.ratls_spki_sha256.as_str(),
        r.secrets_kem_pk_b64.as_str(),
        r.measured_cmdline.as_str(),
        r.snp_report_b64.as_str(),
        r.vcek_cert_b64.as_str(),
        r.stdin_sha256.as_str(),
        r.stdout_sha256.as_str(),
        r.stderr_sha256.as_str(),
        r.executed_at.as_str(),
    ] {
        push_lp(&mut out, field.as_bytes());
    }
    push_opt_lp(&mut out, r.ratls_cert_b64.as_deref());
    push_opt_lp(&mut out, r.attest_nonce.as_deref());
    push_opt_lp(&mut out, r.cwd.as_deref());
    push_opt_lp(&mut out, r.signal.as_deref());
    let argc = u32::try_from(r.argv.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&argc.to_be_bytes());
    for arg in &r.argv {
        push_lp(&mut out, arg.as_bytes());
    }
    match r.exit_code {
        Some(code) => {
            out.push(1);
            out.extend_from_slice(&code.to_be_bytes());
        }
        None => out.push(0),
    }
    out.push(u8::from(r.timed_out));
    out.push(u8::from(r.truncated));
    out.extend_from_slice(&r.duration_ms.to_be_bytes());
    out
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_lp(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(val) => {
            out.push(1);
            push_lp(out, val.as_bytes());
        }
        None => out.push(0),
    }
}

fn decode_hex64_lower(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; 64];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

fn non_empty_opt(opt: Option<&str>) -> Option<String> {
    match opt {
        Some(s) if !s.is_empty() => Some(s.to_owned()),
        _ => None,
    }
}

/// A refusal to sign a receipt, named as signing: nothing was verified.
fn sign_err(msg: impl Into<String>) -> Error {
    Error::new(
        Failure::Validation,
        format!("cannot sign the sandbox execution receipt: {}", msg.into()),
    )
}

fn receipt_err(msg: impl Into<String>) -> Error {
    Error::new(
        Failure::Validation,
        format!(
            "sandbox execution receipt verification failed: {}",
            msg.into()
        ),
    )
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding as _};
    use serde_json::json;

    use super::*;
    use crate::app_verify::amd::Product;
    use crate::app_verify::amd::tests::{PAST, SyntheticAmd, VALID};
    use crate::app_verify::ratls::inspect_leaf;
    use crate::sandbox::{compute_sandbox_report_data, verify_sandbox_tunnel_attestation};
    use crate::view::view_of;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises end-to-end receipt signing, offline AMD chain verification, and every tamper case"
    )]
    fn sign_and_verify_receipt_checks_amd_chain_and_ed25519_and_rejects_every_tamper() {
        let owner = SandboxOwnerKey::generate().unwrap();
        let agent = SandboxOwnerKey::generate().unwrap();
        let agent_cert = agent.self_signed_client_cert_der();
        let algs = crate::tls::ring_provider().signature_verification_algorithms;
        let agent_leaf = inspect_leaf(agent_cert.as_ref(), &algs).unwrap();

        // The VCEK has expired since: a receipt is a record of a run, and stays valid.
        let amd = SyntheticAmd::valid_in(Product::Genoa, [VALID, VALID, PAST]);
        let vm_id = "vm-sbx-rcpt-1";
        let kem_pk = [0x44_u8; 32];
        let server_nonce = [0x55_u8; 32];
        let measurement = [0xab_u8; 48];
        let rd = compute_sandbox_report_data(
            vm_id,
            &agent.public_key_bytes(),
            &agent_leaf.spki_sha256,
            &kem_pk,
            &server_nonce,
        )
        .unwrap();
        let report = amd.sign_report(measurement, rd, 0x30000, 0);
        let cmdline = format!(
            "console=ttyS0 hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} \
             hippius.sandbox_nonce={}",
            owner.public_key_hex(),
            hex(&server_nonce)
        );
        let doc = json!({
            "sandbox_id": "sbx_rcpt_1",
            "vm_id": vm_id,
            "status": "ready",
            "owner_ed25519_pk": owner.public_key_hex(),
            "attestation": {
                "verified": true,
                "product": "Genoa",
                "measurement": hex(&measurement),
                "agent_ed25519_pk": agent.public_key_hex(),
                "ratls_spki_sha256": hex(&agent_leaf.spki_sha256),
                "ratls_cert_b64": Base64::encode_string(agent_cert.as_ref()),
                "secrets_kem_pk_b64": Base64::encode_string(&kem_pk),
                "snp_report_b64": Base64::encode_string(&report),
                "vcek_cert_b64": Base64::encode_string(&amd.vcek_der),
                "measured_cmdline": cmdline,
            }
        });
        let view: SandboxView = view_of(&doc);
        let live = verify_sandbox_tunnel_attestation(&view, &owner.public_key_hex(), &amd.roots);
        let expired = live.unwrap_err();
        assert!(expired.message().contains("the VCEK"), "{expired}");
        let exec_res = AgentExecResult {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(42),
            stdout: b"result=42\n".to_vec(),
            stderr: Vec::new(),
        };
        let argv = vec![
            "python3".to_owned(),
            "-c".to_owned(),
            "print(42)".to_owned(),
        ];

        let receipt = sign_sandbox_exec_receipt(&SandboxReceiptInput {
            sandbox_id: "sbx_rcpt_1",
            view: &view,
            argv: &argv,
            cwd: Some("/workspace"),
            stdin_bytes: b"",
            result: &exec_res,
            executed_at: "2026-12-13T10:00:00Z",
            owner_key: &owner,
        })
        .unwrap();
        assert_eq!(receipt.schema, SANDBOX_EXEC_RECEIPT_SCHEMA);
        assert_eq!(receipt.stdout_sha256, sha256_hex(b"result=42\n"));
        let raw_json = serde_json::to_vec_pretty(&receipt).unwrap();

        // Valid offline verification with synthetic roots + measurement & owner_pk pinning.
        let policy = SandboxAttestationPolicy {
            expected_measurement_hex: Some(hex(&measurement)),
            allowed_verity_roots: Vec::new(),
        };
        let verdict = verify_sandbox_exec_receipt_with_roots(
            &raw_json,
            &policy,
            &owner.public_key_hex(),
            &amd.roots,
        )
        .unwrap();
        assert!(verdict.verified);
        assert_eq!(verdict.product, "Genoa");
        assert_eq!(verdict.exit_code, Some(0));

        // Builtin AMD roots reject the synthetic VCEK chain (covers verify_sandbox_exec_receipt).
        assert!(
            verify_sandbox_exec_receipt(
                &raw_json,
                &SandboxAttestationPolicy::default(),
                &owner.public_key_hex()
            )
            .is_err()
        );

        // Also cover exit_code == None and optional fields == None in transcript.
        let mut no_opt_doc = doc.clone();
        no_opt_doc["attestation"]["ratls_cert_b64"] = json!("");
        let no_opt_view: SandboxView = view_of(&no_opt_doc);
        let no_code_res = AgentExecResult {
            exit_code: None,
            signal: Some("SIGTERM".to_owned()),
            timed_out: true,
            duration_ms: None,
            ..exec_res.clone()
        };
        let trunc_res = AgentExecResult {
            truncated: true,
            ..exec_res.clone()
        };
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "sbx_rcpt_1",
                view: &view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &trunc_res,
                executed_at: "2026-12-13T10:00:00Z",
                owner_key: &owner,
            })
            .is_err()
        );
        let r2 = sign_sandbox_exec_receipt(&SandboxReceiptInput {
            sandbox_id: "sbx_rcpt_1",
            view: &no_opt_view,
            argv: &argv,
            cwd: None,
            stdin_bytes: b"in",
            result: &no_code_res,
            executed_at: "2026-12-13T10:00:00Z",
            owner_key: &owner,
        })
        .unwrap();
        let r2_bytes = serde_json::to_vec(&r2).unwrap();
        let v2 = verify_sandbox_exec_receipt_with_roots(
            &r2_bytes,
            &SandboxAttestationPolicy::default(),
            &owner.public_key_hex(),
            &amd.roots,
        )
        .unwrap();
        assert_eq!(v2.exit_code, None);
        assert!(v2.timed_out);

        // Sign input validation errors.
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "",
                view: &view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &exec_res,
                executed_at: "2026-12-13T10:00:00Z",
                owner_key: &owner,
            })
            .is_err()
        );
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "sbx_1",
                view: &view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &exec_res,
                executed_at: "not-a-timestamp",
                owner_key: &owner,
            })
            .is_err()
        );
        let no_vm_view: SandboxView = view_of(&json!({"attestation": doc["attestation"]}));
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "sbx_1",
                view: &no_vm_view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &exec_res,
                executed_at: "2026-12-13T10:00:00Z",
                owner_key: &owner,
            })
            .is_err()
        );
        let no_att_view: SandboxView = view_of(&json!({"vm_id": vm_id}));
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "sbx_1",
                view: &no_att_view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &exec_res,
                executed_at: "2026-12-13T10:00:00Z",
                owner_key: &owner,
            })
            .is_err()
        );
        let mut missing_prod_doc = doc;
        missing_prod_doc["attestation"]["product"] = json!("");
        let missing_prod_view: SandboxView = view_of(&missing_prod_doc);
        assert!(
            sign_sandbox_exec_receipt(&SandboxReceiptInput {
                sandbox_id: "sbx_1",
                view: &missing_prod_view,
                argv: &argv,
                cwd: None,
                stdin_bytes: b"",
                result: &exec_res,
                executed_at: "2026-12-13T10:00:00Z",
                owner_key: &owner,
            })
            .is_err()
        );

        // Verify tamper & malformed cases.
        assert!(
            verify_sandbox_exec_receipt_with_roots(
                b"{bad",
                &SandboxAttestationPolicy::default(),
                &owner.public_key_hex(),
                &amd.roots,
            )
            .is_err()
        );
        assert!(
            verify_sandbox_exec_receipt_with_roots(
                &raw_json,
                &SandboxAttestationPolicy::default(),
                "not-hex",
                &amd.roots,
            )
            .is_err()
        );
        assert!(
            verify_sandbox_exec_receipt_with_roots(
                &raw_json,
                &SandboxAttestationPolicy::default(),
                &"11".repeat(32),
                &amd.roots,
            )
            .is_err()
        );

        for mutate in [
            Box::new(|r: &mut SandboxExecReceipt| r.schema = "bad".to_owned())
                as Box<dyn Fn(&mut SandboxExecReceipt)>,
            Box::new(|r| r.truncated = true),
            Box::new(|r| r.signature_domain = "bad".to_owned()),
            Box::new(|r| r.sandbox_id.clear()),
            Box::new(|r| r.executed_at = "bad".to_owned()),
            Box::new(|r| r.owner_public_key_hex = "bad".to_owned()),
            // Non-curve 32-byte point (y = 2 has no square root for x^2 on Edwards25519)
            Box::new(|r| r.owner_public_key_hex = format!("02{}", "00".repeat(31))),
            Box::new(|r| r.stdout_sha256 = "bad".to_owned()),
            Box::new(|r| r.signature_hex = "bad".to_owned()),
            Box::new(|r| r.signature_hex = "ZZ".repeat(64)),
            // Tamper stdout_sha256 with valid hex -> Ed25519 signature check rejects!
            Box::new(|r| r.stdout_sha256 = "00".repeat(32)),
            // Tamper exit_code -> Ed25519 signature check rejects!
            Box::new(|r| r.exit_code = Some(1)),
        ] {
            let mut tampered = receipt.clone();
            mutate(&mut tampered);
            let bytes = serde_json::to_vec(&tampered).unwrap();
            assert!(
                verify_sandbox_exec_receipt_with_roots(
                    &bytes,
                    &SandboxAttestationPolicy::default(),
                    // The key it names, so a changed owner key is refused on its own account too.
                    &tampered.owner_public_key_hex,
                    &amd.roots,
                )
                .is_err()
            );
        }
    }
    /// Every field a receipt has had since 0.25.0, as that release wrote them, nulls included.
    const RECEIPT_0_25: &str = r#"{
  "schema": "hippius.sandbox-exec-receipt.v1",
  "sandbox_id": "sbx_rcpt_1",
  "vm_id": "vm-sbx-rcpt-1",
  "product": "Genoa",
  "measurement": "ab",
  "owner_public_key_hex": "cd",
  "agent_ed25519_pk": "ef",
  "ratls_spki_sha256": "01",
  "ratls_cert_b64": null,
  "secrets_kem_pk_b64": "AA==",
  "attest_nonce": null,
  "measured_cmdline": "console=ttyS0",
  "snp_report_b64": "AA==",
  "vcek_cert_b64": "AA==",
  "argv": ["uname", "-a"],
  "cwd": null,
  "stdin_sha256": "02",
  "stdout_sha256": "03",
  "stderr_sha256": "04",
  "exit_code": null,
  "signal": null,
  "timed_out": false,
  "truncated": false,
  "duration_ms": 42,
  "executed_at": "2026-12-13T10:00:00Z",
  "signature_domain": "HIPPIUS_SANDBOX_EXEC_RECEIPT_V1",
  "signature_hex": "05"
}"#;

    #[test]
    fn a_receipt_of_0_25_0_parses_and_one_with_another_field_is_refused() {
        let receipt: SandboxExecReceipt = serde_json::from_str(RECEIPT_0_25).unwrap();
        // This release writes the same document, field for field.
        assert_eq!(
            serde_json::to_string_pretty(&receipt).unwrap(),
            RECEIPT_0_25.replace(r#"["uname", "-a"]"#, "[\n    \"uname\",\n    \"-a\"\n  ]")
        );

        let noted = RECEIPT_0_25.replacen('{', r#"{"note": "approved","#, 1);
        let error = verify_sandbox_exec_receipt(
            noted.as_bytes(),
            &SandboxAttestationPolicy::default(),
            &"cd".repeat(32),
        )
        .unwrap_err();
        assert_eq!(error.code(), crate::Code::Validation);
        let message = error.message();
        assert!(message.contains("unknown field `note`"), "{message}");
    }
}
