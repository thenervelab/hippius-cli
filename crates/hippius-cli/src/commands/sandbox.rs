//! `hipc sandbox`: launch, inspect, extend, and destroy single-use confidential AMD SEV-SNP
//! sandboxes via the control plane, and execute commands, copy/list/delete files, and deliver
//! `--env` secrets directly over `NetBird` (`https://<wt0_ip>:8443`) TLS 1.3 mTLS after local
//! SEV-SNP attestation verification.

mod cp;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::routes::compute;
use hippius::routes::sandboxes::{
    self, NetbirdSetupView, SandboxCreateBody, SandboxExtendBody, SandboxStatus, SandboxView,
};
use hippius::sandbox::{
    AgentExecRequest, AgentExecResult, SandboxAgentClient, SandboxOwnerKey,
    verify_sandbox_attestation,
};
use hippius::{Client, Code, Error, Failure, Request, Result, SideEffects, phrase, view_of};
use serde_json::{Value, json};

use crate::cli::{
    Sandbox, SandboxCreate, SandboxExec, SandboxExtend, SandboxId, SandboxList, SandboxLs,
    SandboxRm, SandboxStatusFilter, SandboxTarget,
};
use crate::commands::compute::balance_hint;
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
use crate::commands::{self, Printed, keyed_list, print_body, print_keyed_list, with_query};
use crate::context::{Context, Gate, Step, Write, WritePlan};
use crate::output;

/// Command that lists the account's sandboxes, named in 404 and poll hints.
pub(super) const SANDBOX_LIST_COMMAND: &str = "hipc sandbox list";

/// Poll interval while waiting for a newly launched sandbox to reach `ready` (`1.5s`).
const SANDBOX_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// Default `--wait-timeout` in seconds for `hipc sandbox create` (`180s`).
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 180;

/// Default command timeout in seconds on direct `POST /v1/exec` (`60s`).
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;

/// Extra socket margin above a command's `timeout_s` so the client receives the `done` event
/// with `timed_out: true`.
const EXEC_HTTP_MARGIN_SECS: u64 = 15;

/// Bounds on `env` maps and `cmd` payloads.
const MAX_ENV_ENTRIES: usize = 64;
const MAX_ENV_BYTES: usize = 16 * 1024;
const MAX_CMD_ARGS: usize = 256;
const MAX_CMD_BYTES: usize = 64 * 1024;

pub(crate) fn run(ctx: &Context<'_>, command: &Sandbox) -> Result<Printed> {
    match command {
        Sandbox::Create(args) => create(ctx, args),
        Sandbox::List(args) => list(ctx, args),
        Sandbox::Get(target) => get(ctx, target),
        Sandbox::Exec(args) => exec(ctx, args),
        Sandbox::Cp(args) => cp::run(ctx, args),
        Sandbox::Ls(args) => ls(ctx, args),
        Sandbox::Rm(args) => rm(ctx, args),
        Sandbox::Extend(args) => extend(ctx, args),
        Sandbox::Delete(target) => delete(ctx, target),
    }
}

pub(super) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub(super) enum AgentStep {
    DryRun(Printed),
    Connected(SandboxAgentClient),
}

/// Fetches `GET /api/compute/sandboxes/<id>/`, verifies the SEV-SNP attestation chain and
/// `hippius.sandbox_owner_pk` locally, and returns a pinned TLS 1.3 mTLS agent client.
pub(super) fn connect_verified_agent(
    ctx: &Context<'_>,
    id: &SandboxId,
    owner_key_file: Option<&Path>,
    timeout: Duration,
    roots: &TrustRoots,
) -> Result<AgentStep> {
    let owner_key = SandboxOwnerKey::load_existing(owner_key_file, home_dir())?;
    let client = ctx.load_authed_client()?;
    let request = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for direct mTLS access"));
    let response = match map_result(ctx, ctx.call(&client, &request, Gate::Open))? {
        Step::DryRun(doc) => return Ok(AgentStep::DryRun(doc.into())),
        Step::Sent(response) => response,
    };
    let doc = response.document()?;
    let view: SandboxView = view_of(&doc);
    let endpoint = verify_sandbox_attestation(&view, &owner_key.public_key_hex(), roots)?;
    let agent = SandboxAgentClient::new(endpoint, &owner_key, timeout)?;
    Ok(AgentStep::Connected(agent))
}

fn list(ctx: &Context<'_>, args: &SandboxList) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let limit = args.limit.map(|n| n.to_string());
    let request = with_query(
        Request::to(&sandboxes::SANDBOXES, []).about("list the confidential sandboxes"),
        &[
            ("status", args.status.map(SandboxStatusFilter::code)),
            ("limit", limit.as_deref()),
        ],
    );
    map_result(ctx, print_keyed_list(ctx, &client, &request, "sandboxes"))
}

fn get(ctx: &Context<'_>, target: &SandboxTarget) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &target.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}`"));
    map_result(ctx, print_body(ctx, &client, &request, Gate::Open))
}

fn create(ctx: &Context<'_>, args: &SandboxCreate) -> Result<Printed> {
    let env = build_env_map(&args.env)?;
    let preview_key = SandboxOwnerKey::load_or_create_for_launch(
        args.owner_key_file.as_deref(),
        home_dir(),
        false,
    )?;
    let preview_pk = preview_key.public_key_hex();
    let client = ctx.load_authed_client()?;
    let action = create_action(args);
    let preview_req = build_create_request(args, &preview_pk, &action);
    let checked = match ctx.check_write(&client, &WritePlan::new(&[], &preview_req))? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let confirmed = ctx.confirm_write(
        checked,
        &action,
        Some(
            "the sandbox VM is billed per second from attested ready (minimum 60 seconds once \
             ready) until it expires or is destroyed",
        ),
    )?;
    // Persist the auto-generated key ONLY after confirmation passes (never on dry-run or
    // confirmation_required).
    let owner_key = SandboxOwnerKey::load_or_create_for_launch(
        args.owner_key_file.as_deref(),
        home_dir(),
        true,
    )?;
    let owner_pk_hex = owner_key.public_key_hex();
    let request = build_create_request(args, &owner_pk_hex, &action);
    let response = map_result(ctx, ctx.send_confirmed(&client, &request, &confirmed))?;
    let launched = response.document()?;
    let launched_view: SandboxView = view_of(&launched);
    if let Some(nb) = launched_view.netbird_setup.as_ref() {
        note_netbird_setup(ctx, nb);
    }
    if args.no_wait {
        return Ok(Printed::Document(launched));
    }
    let timeout = Duration::from_secs(args.wait_timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));
    let ready_doc = wait_for_ready(ctx, &client, launched, timeout)?;
    if !env.is_empty() {
        deliver_create_env(
            ctx,
            &owner_key,
            &ready_doc,
            &env,
            &TrustRoots::amd_builtin(),
        )?;
    }
    Ok(Printed::Document(ready_doc))
}

fn build_create_request(args: &SandboxCreate, owner_pk_hex: &str, action: &str) -> Request {
    let body = SandboxCreateBody {
        owner_ed25519_pk: owner_pk_hex,
        template: args.template.as_deref(),
        flavor: args.flavor.as_deref(),
        region: args.region.as_deref(),
        ttl_seconds: args.ttl,
        request_netbird_setup_key: args.request_netbird_setup_key.then_some(true),
    };
    Request::to(&sandboxes::SANDBOX_CREATE, [])
        .json(&body)
        .about(action)
}

fn deliver_create_env(
    ctx: &Context<'_>,
    owner_key: &SandboxOwnerKey,
    ready_doc: &Value,
    env: &BTreeMap<String, String>,
    roots: &TrustRoots,
) -> Result<()> {
    let view: SandboxView = view_of(ready_doc);
    let endpoint = verify_sandbox_attestation(&view, &owner_key.public_key_hex(), roots)
        .map_err(|err| err.after_write(ready_doc.clone()))?;
    let agent = SandboxAgentClient::new(endpoint, owner_key, ctx.request_timeout())
        .map_err(|err| err.after_write(ready_doc.clone()))?;
    agent
        .push_secrets(env)
        .map_err(|err| err.after_write(ready_doc.clone()))?;
    Ok(())
}

/// Prints `NetBird` enrollment guidance to stderr notes when the launch response indicates this
/// device is not yet enrolled or includes a minted setup key. Never writes setup keys to files.
fn note_netbird_setup(ctx: &Context<'_>, nb: &NetbirdSetupView) {
    if nb.enrolled == Some(true) && nb.setup_key.is_none() && nb.command.is_none() {
        return;
    }
    let expiry = nb
        .expires_in
        .map_or_else(String::new, |s| format!(" (expires in {s}s)"));
    if let Some(cmd) = nb.command.as_deref().filter(|s| !s.is_empty()) {
        ctx.note(&format!(
            "enroll this device in NetBird for direct sandbox access{expiry}: {}",
            phrase::quote(cmd)
        ));
    } else if let Some(key) = nb.setup_key.as_deref().filter(|s| !s.is_empty()) {
        let mgmt = nb
            .management_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(String::new, |u| format!(" --management-url {u}"));
        let cmd = format!("netbird up --setup-key {key}{mgmt}");
        ctx.note(&format!(
            "enroll this device in NetBird for direct sandbox access{expiry}: {}",
            phrase::quote(&cmd)
        ));
    } else if nb.enrolled == Some(false) {
        ctx.note(
            "this account has no enrolled NetBird client device yet; enroll with `netbird up` \
             or re-run with `--request-netbird-setup-key` before running direct sandbox commands",
        );
    }
}

fn create_action(args: &SandboxCreate) -> String {
    let flavor = args.flavor.as_deref().unwrap_or("small");
    let template = args.template.as_deref().unwrap_or("ubuntu-24.04");
    let mut action = format!(
        "launch a confidential sandbox of flavor {} from template {}",
        phrase::quote(flavor),
        phrase::quote(template)
    );
    if let Some(region) = args.region.as_deref() {
        action.push_str(&format!(" in region {}", phrase::quote(region)));
    }
    if let Some(ttl) = args.ttl {
        action.push_str(&format!(" with a TTL of {}", phrase::count(ttl, "second")));
    }
    action
}

fn wait_for_ready(
    ctx: &Context<'_>,
    client: &Client,
    launched: Value,
    timeout: Duration,
) -> Result<Value> {
    let parsed: SandboxView = view_of(&launched);
    let Some(id) = parsed.resolved_id().map(str::to_owned) else {
        return Err(Error::internal(
            "the sandbox launch answer has no `sandbox_id`, so it cannot be waited on",
        )
        .with_hint(format!(
            "run `{SANDBOX_LIST_COMMAND}` to find the new sandbox"
        ))
        .after_write(launched));
    };
    let named = format!("the sandbox {}", phrase::quote(&id));
    let hint = match crate::cli::as_argument(&id, SandboxId::parse) {
        Some(arg) => format!("run `hipc sandbox get {arg}` to see where the sandbox stands"),
        None => format!("run `{SANDBOX_LIST_COMMAND}` to find the new sandbox"),
    };
    if matches!(sandbox_state(&launched), SandboxTurn::Waiting) {
        if let Err(rule) = SandboxId::parse(&id) {
            return Err(Error::internal(format!(
                "the launch answer names {named}, which `hipc` cannot poll: {rule}"
            ))
            .with_hint(hint)
            .after_write(launched));
        }
        ctx.note(&format!("launched {named}; waiting until it is ready"));
    }
    let request = Request::to(&sandboxes::SANDBOX, [&id]).about(format!("poll {named}"));
    let schedule = Schedule {
        first: SANDBOX_POLL_INTERVAL,
        interval: SANDBOX_POLL_INTERVAL,
        deadline: Instant::now() + timeout,
    };
    let wait = SandboxWait {
        doc: launched,
        id: &id,
        named: &named,
        hint: &hint,
        timeout,
    };
    poll_until(ctx, client, &request, schedule, wait)
}

#[derive(Debug, PartialEq, Eq)]
enum SandboxTurn {
    Ready,
    Ended(&'static str, Option<String>),
    Waiting,
}

fn sandbox_state(doc: &Value) -> SandboxTurn {
    let view: SandboxView = view_of(doc);
    let err = view.error.filter(|e| !e.trim().is_empty());
    match view.status {
        Some(SandboxStatus::Ready) => SandboxTurn::Ready,
        Some(SandboxStatus::Failed) => SandboxTurn::Ended("failed", err),
        Some(SandboxStatus::Stopping) => SandboxTurn::Ended("stopping", err),
        Some(SandboxStatus::Stopped) => SandboxTurn::Ended("stopped", err),
        Some(SandboxStatus::Suspended | SandboxStatus::Other(_)) | None => SandboxTurn::Waiting,
    }
}

struct SandboxWait<'a> {
    doc: Value,
    id: &'a str,
    named: &'a str,
    hint: &'a str,
    timeout: Duration,
}

impl Wait for SandboxWait<'_> {
    type Output = Value;

    fn next(&mut self) -> Turn<Value> {
        match sandbox_state(&self.doc) {
            SandboxTurn::Ready => Turn::Stop(Ok(std::mem::take(&mut self.doc))),
            SandboxTurn::Ended(status, detail) => {
                let mut msg = format!(
                    "{} reached {} instead of `ready`",
                    self.named,
                    phrase::quote(status)
                );
                if let Some(reason) = detail {
                    msg.push_str(&format!(": the API says {}", phrase::quote(reason)));
                }
                Turn::Stop(Err(Error::new(Failure::PartialFailure, msg)
                    .with_hint(self.hint)
                    .after_write(std::mem::take(&mut self.doc))))
            }
            SandboxTurn::Waiting => Turn::Poll,
        }
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        let view: SandboxView = view_of(&answer);
        match view.resolved_id() {
            Some(id) if id == self.id => {
                self.doc = answer;
                Ok(())
            }
            Some(other) => Err(Error::internal(format!(
                "the poll of {} answered with the document of the sandbox {}",
                self.named,
                phrase::quote(other)
            ))
            .with_hint(self.hint)
            .after_write(std::mem::take(&mut self.doc))),
            None => Err(Error::internal(format!(
                "the poll of {} answered without a `sandbox_id`",
                self.named
            ))
            .with_hint(self.hint)
            .after_write(std::mem::take(&mut self.doc))),
        }
    }

    fn timed_out(mut self) -> Result<Value> {
        let after = phrase::count(self.timeout.as_secs(), "second");
        Err(Error::new(
            Failure::Timeout,
            format!("{} was not ready after {after}", self.named),
        )
        .with_hint(self.hint)
        .after_write(std::mem::take(&mut self.doc)))
    }

    fn failed(mut self, error: Error) -> Error {
        error
            .with_hint(self.hint)
            .after_write(std::mem::take(&mut self.doc))
    }
}

fn exec(ctx: &Context<'_>, args: &SandboxExec) -> Result<Printed> {
    let env = build_env_map(&args.env)?;
    let (cmd_exe, cmd_args): (String, Vec<String>) = if args.shell {
        let joined = args.cmd.join(" ");
        validate_shell_cmd(&joined)?;
        ("/bin/bash".to_owned(), vec!["-lc".to_owned(), joined])
    } else {
        validate_argv_cmd(&args.cmd)?;
        (args.cmd[0].clone(), args.cmd[1..].to_vec())
    };
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
    let socket_timeout = Duration::from_secs(timeout_secs.saturating_add(EXEC_HTTP_MARGIN_SECS))
        .max(ctx.request_timeout());
    let id = &args.sandbox.sandbox_id;
    let agent = match connect_verified_agent(
        ctx,
        id,
        args.owner_key_file.as_deref(),
        socket_timeout,
        &TrustRoots::amd_builtin(),
    )? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let req = AgentExecRequest {
        exec_id: None,
        cmd: &cmd_exe,
        args: &cmd_args,
        cwd: args.cwd.as_deref(),
        env: &env,
        stdin_b64: None,
        timeout_s: Some(timeout_secs),
    };
    let result = agent.exec(&req, &mut |_| {}, &mut |_| {})?;
    finish_exec(ctx, id, &result)
}

fn finish_exec(ctx: &Context<'_>, id: &SandboxId, result: &AgentExecResult) -> Result<Printed> {
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let doc = json!({
        "exit_code": result.exit_code,
        "signal": result.signal,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "duration_ms": result.duration_ms,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_b64": to_b64(&result.stdout),
        "stderr_b64": to_b64(&result.stderr),
    });
    note_guest_stderr(ctx, &stderr);
    if result.truncated {
        ctx.run_warning(&format!(
            "the command output from the sandbox `{id}` exceeded the capture limit and was \
             truncated; redirect large output to a file inside the sandbox and download it with \
             `hipc sandbox cp`"
        ));
    }
    if let Some(failure) = exec_failure(id, result, &doc) {
        return Err(output::flush_text_stdout_before_failure(
            ctx.mode(),
            &stdout,
            failure,
        ));
    }
    Ok(match ctx.mode() {
        output::Mode::Json => Printed::Document(doc),
        output::Mode::Text => Printed::Body(result.stdout.clone()),
    })
}

fn ls(ctx: &Context<'_>, args: &SandboxLs) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let agent = match connect_verified_agent(
        ctx,
        id,
        args.owner_key_file.as_deref(),
        ctx.request_timeout(),
        &TrustRoots::amd_builtin(),
    )? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let mut answer = agent.file_list(&args.path)?;
    if let Value::Object(fields) = &mut answer {
        fields.shift_remove("ok");
        fields
            .entry("path")
            .or_insert_with(|| Value::String(args.path.clone()));
    }
    let dummy_req = Request::to(&sandboxes::SANDBOX, [&id]).about(format!(
        "list {} in the sandbox `{id}`",
        phrase::quote(&args.path)
    ));
    let envelope = keyed_list(answer, &dummy_req, "entries")?;
    Ok(Printed::Document(envelope))
}

fn rm(ctx: &Context<'_>, args: &SandboxRm) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let agent = match connect_verified_agent(
        ctx,
        id,
        args.owner_key_file.as_deref(),
        ctx.request_timeout(),
        &TrustRoots::amd_builtin(),
    )? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let answer = agent.file_delete(&args.path)?;
    Ok(Printed::Document(answer))
}

fn extend(ctx: &Context<'_>, args: &SandboxExtend) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &args.sandbox.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX_EXTEND, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&SandboxExtendBody {
            ttl_seconds: args.ttl,
        })
        .about(format!(
            "extend the sandbox `{id}` by {}",
            phrase::count(args.ttl, "second")
        ));
    let gate = Gate::Confirm {
        consequence: Some("the sandbox can stay running and billed for the added time"),
    };
    map_result(ctx, print_body(ctx, &client, &request, gate))
}

fn delete(ctx: &Context<'_>, target: &SandboxTarget) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &target.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX_DELETE, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("destroy the sandbox `{id}` and erase its disk"));
    let gate = Gate::Confirm {
        consequence: Some("the VM is stopped at once and everything on its disk is lost"),
    };
    map_result(ctx, print_body(ctx, &client, &request, gate))
}

pub(super) fn map_result<T>(ctx: &Context<'_>, result: Result<T>) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(err) => Err(map_sandbox_error(ctx, err)),
    }
}

/// Replaces `Client`'s generic `410` retired-route hint when `410` reports an expired sandbox TTL,
/// and adds the runway hint on `402 compute_runway`.
pub(super) fn map_sandbox_error(ctx: &Context<'_>, error: Error) -> Error {
    let slug = error
        .details()
        .map(view_of::<compute::Refusal>)
        .unwrap_or_default();
    if error.code() == Code::Validation && slug.is("sandbox_expired") {
        let hint = commands::run_hint(ctx, "sandbox create --yes", "to launch a new sandbox");
        error.with_hint(hint)
    } else if error.code() == Code::PaymentRequired && slug.is("compute_runway") {
        balance_hint(error)
    } else {
        error
    }
}

fn build_env_map(pairs: &[(String, String)]) -> Result<BTreeMap<String, String>> {
    if pairs.len() > MAX_ENV_ENTRIES {
        return Err(Error::usage(
            format!(
                "`--env` is given {} times, and a sandbox accepts at most {MAX_ENV_ENTRIES} \
                 environment entries",
                pairs.len()
            ),
            format!("pass at most {MAX_ENV_ENTRIES} `--env` entries"),
        ));
    }
    let mut env = BTreeMap::new();
    let mut total_bytes = 0_usize;
    for (key, value) in pairs {
        if env.contains_key(key) {
            return Err(Error::usage(
                format!("the environment variable `{key}` is given more than once"),
                format!("pass `--env {key}=...` once"),
            ));
        }
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if total_bytes > MAX_ENV_BYTES {
            return Err(Error::usage(
                format!(
                    "the `--env` entries exceed `{MAX_ENV_BYTES}` bytes in total, the most the \
                     sandbox agent accepts"
                ),
                "shorten the `--env` values, or copy large inputs as a file with `hipc sandbox cp`",
            ));
        }
        env.insert(key.clone(), value.clone());
    }
    Ok(env)
}

fn validate_shell_cmd(cmd: &str) -> Result<()> {
    if cmd.trim().is_empty() || cmd.len() > MAX_CMD_BYTES {
        return Err(Error::usage(
            format!(
                "the `--shell` command must be non-empty and at most `{MAX_CMD_BYTES}` bytes of \
                 UTF-8 text"
            ),
            "pass a non-empty command after `--`, or copy a script into the sandbox with `hipc \
             sandbox cp`",
        ));
    }
    Ok(())
}

fn validate_argv_cmd(argv: &[String]) -> Result<()> {
    let total: usize = argv.iter().map(String::len).sum();
    if argv.is_empty() || argv.len() > MAX_CMD_ARGS || argv[0].is_empty() || total > MAX_CMD_BYTES {
        return Err(Error::usage(
            format!(
                "the command takes 1 to {MAX_CMD_ARGS} arguments with a non-empty executable name \
                 and at most `{MAX_CMD_BYTES}` bytes in total"
            ),
            "pass a non-empty executable name and at most 256 arguments after `--`",
        ));
    }
    Ok(())
}

fn note_guest_stderr(ctx: &Context<'_>, stderr: &str) {
    if stderr.is_empty() {
        return;
    }
    for line in stderr.lines() {
        ctx.note(&format!("stderr: {}", phrase::quote(line)));
    }
}

fn exec_failure(id: &SandboxId, result: &AgentExecResult, doc: &Value) -> Option<Error> {
    if result.timed_out {
        return Some(
            Error::new(
                Failure::Timeout,
                format!("the command in the sandbox `{id}` timed out"),
            )
            .with_details(doc.clone())
            .with_side_effects(SideEffects::Partial),
        );
    }
    match result.exit_code {
        Some(0) => None,
        Some(code) => Some(
            Error::new(
                Failure::Validation,
                format!("the command in the sandbox `{id}` exited with code `{code}`"),
            )
            .with_details(doc.clone())
            .with_side_effects(SideEffects::Partial),
        ),
        None => {
            let reason = match result.signal.as_deref() {
                Some(sig) if !sig.is_empty() => {
                    format!("was terminated by signal {}", phrase::quote(sig))
                }
                _ => "ended without an exit code".to_owned(),
            };
            Some(
                Error::new(
                    Failure::Validation,
                    format!("the command in the sandbox `{id}` {reason}"),
                )
                .with_details(doc.clone())
                .with_side_effects(SideEffects::Partial),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use serde_json::json;

    use super::*;

    fn test_ctx() -> (crate::cli::Cli, crate::output::Terminal, Vec<String>) {
        let cli = crate::cli::Cli::try_parse_from(["hipc", "version"]).unwrap();
        let terminal = crate::output::Terminal::detect();
        (cli, terminal, Vec::new())
    }

    #[test]
    fn env_and_cmd_validators_enforce_bounds_and_reject_duplicates() {
        let too_many: Vec<(String, String)> = (0..65)
            .map(|i| (format!("K_{i}"), "1".to_owned()))
            .collect();
        assert_eq!(build_env_map(&too_many).unwrap_err().code(), Code::Usage);

        let dup = vec![
            ("FOO".to_owned(), "1".to_owned()),
            ("FOO".to_owned(), "2".to_owned()),
        ];
        let dup_err = build_env_map(&dup).unwrap_err();
        assert!(dup_err.message().contains("`FOO` is given more than once"));

        let huge = vec![("BIG".to_owned(), "x".repeat(MAX_ENV_BYTES))];
        assert_eq!(build_env_map(&huge).unwrap_err().code(), Code::Usage);

        assert!(validate_shell_cmd("   ").is_err());
        assert!(validate_shell_cmd(&"x".repeat(MAX_CMD_BYTES + 1)).is_err());
        assert!(validate_shell_cmd("echo ok").is_ok());

        assert!(validate_argv_cmd(&[]).is_err());
        assert!(validate_argv_cmd(&[String::new()]).is_err());
        let many_args: Vec<String> = (0..257).map(|_| "a".to_owned()).collect();
        assert!(validate_argv_cmd(&many_args).is_err());
        assert!(validate_argv_cmd(&["x".repeat(MAX_CMD_BYTES + 1)]).is_err());
        assert!(validate_argv_cmd(&["python3".to_owned()]).is_ok());
    }

    #[test]
    fn sandbox_state_and_exec_failure_classify_every_outcome() {
        assert_eq!(
            sandbox_state(&json!({"status": "ready"})),
            SandboxTurn::Ready
        );
        assert_eq!(
            sandbox_state(&json!({"status": "booting"})),
            SandboxTurn::Waiting
        );
        assert_eq!(
            sandbox_state(&json!({"status": "suspended"})),
            SandboxTurn::Waiting
        );
        assert_eq!(
            sandbox_state(&json!({"status": "failed", "error": "attestation failed"})),
            SandboxTurn::Ended("failed", Some("attestation failed".to_owned()))
        );
        assert_eq!(
            sandbox_state(&json!({"status": "stopping", "error": ""})),
            SandboxTurn::Ended("stopping", None)
        );
        assert_eq!(
            sandbox_state(&json!({"status": "stopped"})),
            SandboxTurn::Ended("stopped", None)
        );

        let id = SandboxId::parse("sbx_123").unwrap();
        let base = AgentExecResult {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(10),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert!(exec_failure(&id, &base, &json!({})).is_none());

        let timed = AgentExecResult {
            exit_code: None,
            timed_out: true,
            ..base.clone()
        };
        assert_eq!(
            exec_failure(&id, &timed, &json!({})).unwrap().code(),
            Code::Timeout
        );

        let nonzero = AgentExecResult {
            exit_code: Some(2),
            ..base.clone()
        };
        let nz_err = exec_failure(&id, &nonzero, &json!({})).unwrap();
        assert_eq!(nz_err.code(), Code::Validation);
        assert!(nz_err.message().contains("exited with code `2`"));

        let sig = AgentExecResult {
            exit_code: None,
            signal: Some("SIGKILL".to_owned()),
            ..base.clone()
        };
        let sig_err = exec_failure(&id, &sig, &json!({})).unwrap();
        assert!(sig_err.message().contains("terminated by signal `SIGKILL`"));

        let unknown = AgentExecResult {
            exit_code: None,
            signal: Some(String::new()),
            ..base
        };
        let unk_err = exec_failure(&id, &unknown, &json!({})).unwrap();
        assert!(unk_err.message().contains("ended without an exit code"));
    }

    #[test]
    fn map_sandbox_error_rewrites_410_expired_and_402_runway_hints() {
        let (cli, terminal, words) = test_ctx();
        let ctx = Context::new(
            &cli.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );

        let expired = Error::new(Failure::Validation, "expired")
            .with_details(json!({"code": "sandbox_expired", "error": "Sandbox TTL has expired."}));
        let mapped_exp = map_sandbox_error(&ctx, expired);
        assert!(
            mapped_exp
                .hint()
                .unwrap()
                .contains("hipc sandbox create --yes")
        );

        let runway = Error::new(Failure::PaymentRequired, "low balance")
            .with_details(json!({"code": "compute_runway"}));
        let mapped_rw = map_sandbox_error(&ctx, runway);
        assert!(mapped_rw.hint().unwrap().contains("hipc billing summary"));

        let other = Error::new(Failure::NotFound, "missing");
        assert!(map_sandbox_error(&ctx, other).hint().is_none());
    }
}
