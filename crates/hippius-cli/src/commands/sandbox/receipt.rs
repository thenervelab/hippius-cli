//! `hippius sandbox exec --receipt-out <PATH>` and `hippius sandbox verify-receipt --receipt-file
//! <PATH> --expected-owner-pk <HEX>`: mode-`0600` execution receipts signed by the sandbox's owner
//! (`hippius.sandbox-exec-receipt.v1`), and their offline Ed25519 + AMD SEV-SNP verification
//! (`auth: none`).

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hippius::app_verify::TrustRoots;
use hippius::routes::sandboxes::SandboxView;
use hippius::sandbox::{
    AgentExecResult, SandboxAttestationPolicy, SandboxOwnerKey, SandboxReceiptInput,
    SandboxReceiptVerdict, sign_sandbox_exec_receipt, verify_sandbox_exec_receipt_with_roots,
};
use hippius::{Error, Result, format_rfc3339_utc};

use crate::cli::{SandboxId, SandboxVerifyReceipt};
use crate::commands::files::{self, NewFileError};
use crate::commands::{Input, Printed, local_dry_run, object};
use crate::context::Context;
use crate::output;

/// Maximum receipt file size accepted by `hippius sandbox verify-receipt` (`1 MiB`).
const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;

pub(super) fn write_exec_receipt(
    path: &Path,
    (sandbox_id, view): (&SandboxId, &SandboxView),
    (argv, cwd): (&[String], Option<&str>),
    result: &AgentExecResult,
    owner_key: &SandboxOwnerKey,
) -> Result<()> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let executed_at = format_rfc3339_utc(now_secs);
    let receipt = sign_sandbox_exec_receipt(&SandboxReceiptInput {
        sandbox_id: sandbox_id.as_str(),
        view,
        argv,
        cwd,
        stdin_bytes: b"",
        result,
        executed_at: &executed_at,
        owner_key,
    })?;
    let mut encoded =
        serde_json::to_vec_pretty(&receipt).expect("SandboxExecReceipt serializes to valid JSON");
    encoded.push(b'\n');
    files::write_new(path, &encoded).map_err(map_receipt_write_error)
}

fn map_receipt_write_error(error: NewFileError) -> Error {
    match error {
        NewFileError::Create(message) => Error::usage(
            message,
            "pass `--receipt-out` a new file in a directory that exists and no other user can write",
        ),
        NewFileError::Write(message) => Error::internal(message),
    }
}

pub(super) fn verify_cmd(ctx: &Context<'_>, args: &SandboxVerifyReceipt) -> Result<Printed> {
    verify_cmd_with_roots(ctx, args, &TrustRoots::amd_builtin())
}

pub(super) fn verify_cmd_with_roots(
    ctx: &Context<'_>,
    args: &SandboxVerifyReceipt,
    roots: &TrustRoots,
) -> Result<Printed> {
    let raw = Input {
        path: &args.receipt_file,
        flag: "--receipt-file",
        what: "execution receipt",
    }
    .read(MAX_RECEIPT_BYTES)?;
    let mut policy = SandboxAttestationPolicy::from_env()?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "verify_sandbox_receipt",
            object([(
                "receipt_file",
                args.receipt_file.to_string_lossy().into_owned().into(),
            )]),
        )));
    }
    if let Some(meas) = args.expected_measurement.as_ref() {
        policy.expected_measurement_hex = Some(meas.clone());
    }
    let verdict =
        verify_sandbox_exec_receipt_with_roots(&raw, &policy, &args.expected_owner_pk, roots)?;
    Ok(render_verdict(ctx, &verdict))
}

fn render_verdict(ctx: &Context<'_>, verdict: &SandboxReceiptVerdict) -> Printed {
    match ctx.mode() {
        output::Mode::Json => {
            let doc =
                serde_json::to_value(verdict).expect("SandboxReceiptVerdict serializes to JSON");
            Printed::Document(doc)
        }
        output::Mode::Text => {
            let exit_display = match verdict.exit_code {
                Some(c) => c.to_string(),
                None => "none".to_owned(),
            };
            let summary = format!(
                "verified      true\n\
                 schema        {}\n\
                 sandbox_id    {}\n\
                 vm_id         {}\n\
                 product       {}\n\
                 measurement   {}\n\
                 owner_pk      {}\n\
                 exit_code     {exit_display}\n\
                 stdout_sha256 {}\n\
                 executed_at   {}\n",
                verdict.schema,
                verdict.sandbox_id,
                verdict.vm_id,
                verdict.product,
                verdict.measurement,
                verdict.owner_public_key_hex,
                verdict.stdout_sha256,
                verdict.executed_at,
            );
            Printed::Body(summary.into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use hippius::Code;

    use super::*;

    #[test]
    fn map_receipt_write_error_and_render_verdict_none_exit_code_are_covered() {
        assert_eq!(
            map_receipt_write_error(NewFileError::Create("exists".to_owned())).code(),
            Code::Usage
        );
        assert_eq!(
            map_receipt_write_error(NewFileError::Write("full".to_owned())).code(),
            Code::Internal
        );
        let cli = crate::cli::Cli::try_parse_from(["hippius", "version"]).unwrap();
        let terminal = crate::output::Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &terminal,
            crate::output::Mode::Text,
            &[],
            crate::spec::Asks::Never,
        );
        let verdict = SandboxReceiptVerdict {
            verified: true,
            schema: "hippius.sandbox-exec-receipt.v1".to_owned(),
            sandbox_id: "sbx_1".to_owned(),
            vm_id: "vm-1".to_owned(),
            product: "Genoa".to_owned(),
            measurement: "ab".repeat(48),
            ratls_spki_sha256: "cd".repeat(32),
            owner_public_key_hex: "ef".repeat(32),
            argv: vec!["sleep".to_owned()],
            cwd: None,
            stdin_sha256: "00".repeat(32),
            stdout_sha256: "11".repeat(32),
            stderr_sha256: "22".repeat(32),
            exit_code: None,
            signal: Some("SIGTERM".to_owned()),
            timed_out: false,
            truncated: false,
            duration_ms: 5,
            executed_at: "2026-12-13T10:00:00Z".to_owned(),
        };
        assert!(matches!(render_verdict(&ctx, &verdict), Printed::Body(_)));
    }
}
