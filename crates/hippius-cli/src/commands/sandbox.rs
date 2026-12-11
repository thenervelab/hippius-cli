//! `hipc sandbox`: launch, inspect, execute commands, copy and list files, extend lifetime,
//! and destroy single-use confidential AMD SEV-SNP sandboxes.

mod cp;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use hippius::routes::compute;
use hippius::routes::sandboxes::{
    self, ExecCmd, SandboxCreateBody, SandboxExecAnswer, SandboxExecBody, SandboxExtendBody,
    SandboxStatus, SandboxView,
};
use hippius::{Client, Code, Error, Failure, Request, Result, SideEffects, phrase, view_of};
use serde_json::Value;

use crate::cli::{
    Sandbox, SandboxCreate, SandboxExec, SandboxExtend, SandboxId, SandboxList, SandboxLs,
    SandboxStatusFilter, SandboxTarget,
};
use crate::commands::compute::balance_hint;
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
use crate::commands::{
    self, Printed, keyed_list, print_body, print_keyed_list, print_list_with, with_query,
};
use crate::context::{self, Context, Gate, Step};
use crate::output;

/// Command that lists the account's sandboxes, named in 404 and poll hints.
pub(super) const SANDBOX_LIST_COMMAND: &str = "hipc sandbox list";

/// Poll interval while waiting for a newly launched sandbox to reach `ready` (`1.5s`).
const SANDBOX_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// Poll interval while waiting for an asynchronous `202 Accepted` `sandbox exec` to reach
/// `completed` (`1.0s`).
const EXEC_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Default `--wait-timeout` in seconds for `hipc sandbox create` (`180s`).
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 180;

/// Default server `timeout_s` on `POST .../exec/` (`25s`).
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 25;

/// Extra margin added above a command's `timeout_s` so the HTTP client does not abandon the
/// request before the server returns the timed-out exec envelope.
const EXEC_HTTP_MARGIN_SECS: u64 = 15;

/// Server limits on `env` maps and `cmd` payloads (`sandboxes/views.py`).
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
        Sandbox::Extend(args) => extend(ctx, args),
        Sandbox::Kill(target) => kill(ctx, target),
    }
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
    let client = ctx.load_authed_client()?;
    let body = SandboxCreateBody {
        template: args.template.as_deref(),
        flavor: args.flavor.as_deref(),
        region: args.region.as_deref(),
        ttl_seconds: args.ttl,
        env: &env,
    };
    let request = Request::to(&sandboxes::SANDBOX_CREATE, [])
        .json(&body)
        .about(create_action(args));
    let gate = Gate::Confirm {
        consequence: Some(
            "the sandbox VM is billed per second from attested ready (minimum 60 seconds once \
             ready) until it expires or is destroyed",
        ),
    };
    let response = match map_result(ctx, ctx.call(&client, &request, gate))? {
        Step::DryRun(doc) => return Ok(doc.into()),
        Step::Sent(response) => response,
    };
    let launched = response.document()?;
    if args.no_wait {
        return Ok(Printed::Document(launched));
    }
    let timeout = Duration::from_secs(args.wait_timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));
    wait_for_ready(ctx, &client, launched, timeout)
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
) -> Result<Printed> {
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
    type Output = Printed;

    fn next(&mut self) -> Turn<Printed> {
        match sandbox_state(&self.doc) {
            SandboxTurn::Ready => Turn::Stop(Ok(Printed::Document(std::mem::take(&mut self.doc)))),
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

    fn timed_out(mut self) -> Result<Printed> {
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
    let shell_joined;
    let cmd = if args.shell {
        shell_joined = args.cmd.join(" ");
        validate_shell_cmd(&shell_joined)?;
        ExecCmd::Shell(&shell_joined)
    } else {
        validate_argv_cmd(&args.cmd)?;
        ExecCmd::Argv(&args.cmd)
    };
    let poll_window = Duration::from_secs(
        args.timeout
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .saturating_add(EXEC_HTTP_MARGIN_SECS),
    );
    let client = client_with_min_timeout(ctx, poll_window)?;
    let id = &args.sandbox.sandbox_id;
    let body = SandboxExecBody {
        cmd,
        cwd: args.cwd.as_deref(),
        env: &env,
        timeout_s: args.timeout,
    };
    let request = Request::to(&sandboxes::SANDBOX_EXEC, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&body)
        .about(format!("execute a command in the sandbox `{id}`"));
    let response = match map_result(ctx, ctx.call(&client, &request, Gate::Open))? {
        Step::DryRun(doc) => return Ok(doc.into()),
        Step::Sent(response) => response,
    };
    let mut doc = match response.status() {
        200 => response.document()?,
        202 => poll_async_exec(ctx, &client, id, response.document()?, poll_window)?,
        other => {
            return Err(
                response.refused(&format!("the API answered `{other}`, not `200` or `202`"))
            );
        }
    };
    commands::drop_next_step(&mut doc);
    let parsed: SandboxExecAnswer = view_of(&doc);
    note_guest_stderr(ctx, parsed.stderr.as_deref().unwrap_or(""));
    if parsed.truncated == Some(true) {
        ctx.run_warning(&format!(
            "the command output from the sandbox `{id}` exceeded the capture limit and was \
             truncated; redirect large output to a file inside the sandbox and download it with \
             `hipc sandbox cp`"
        ));
    }
    let stdout = parsed.stdout.clone().unwrap_or_default();
    if let Some(failure) = exec_failure(id, &parsed, &doc) {
        return Err(output::flush_text_stdout_before_failure(
            ctx.mode(),
            &stdout,
            failure,
        ));
    }
    Ok(match ctx.mode() {
        output::Mode::Json => Printed::Document(doc),
        output::Mode::Text => Printed::Body(stdout.into_bytes()),
    })
}

fn is_valid_exec_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn poll_async_exec(
    ctx: &Context<'_>,
    client: &Client,
    sandbox_id: &SandboxId,
    accepted: Value,
    timeout: Duration,
) -> Result<Value> {
    let parsed: SandboxExecAnswer = view_of(&accepted);
    let Some(exec_id) = parsed
        .exec_id
        .as_deref()
        .filter(|s| is_valid_exec_id(s))
        .map(str::to_owned)
    else {
        return Err(Error::internal(format!(
            "cannot execute a command in the sandbox `{sandbox_id}`: the `202` answer has no \
             valid `exec_id`"
        ))
        .with_side_effects(SideEffects::Partial));
    };
    let request = Request::to(&sandboxes::SANDBOX_EXEC_POLL, [&sandbox_id, &exec_id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!(
            "poll the command `{exec_id}` in the sandbox `{sandbox_id}`"
        ));
    let schedule = Schedule {
        first: EXEC_POLL_INTERVAL,
        interval: EXEC_POLL_INTERVAL,
        deadline: Instant::now() + timeout,
    };
    let wait = ExecWait {
        doc: accepted,
        sandbox_id,
        exec_id: &exec_id,
        timeout,
    };
    map_result(ctx, poll_until(ctx, client, &request, schedule, wait))
}

struct ExecWait<'a> {
    doc: Value,
    sandbox_id: &'a SandboxId,
    exec_id: &'a str,
    timeout: Duration,
}

impl Wait for ExecWait<'_> {
    type Output = Value;

    fn next(&mut self) -> Turn<Value> {
        let parsed: SandboxExecAnswer = view_of(&self.doc);
        match parsed.status.as_deref() {
            Some("completed") => Turn::Stop(Ok(std::mem::take(&mut self.doc))),
            Some("failed") => Turn::Stop(Err(Error::new(
                Failure::Unavailable,
                format!(
                    "the command `{}` in the sandbox `{}` failed before completing",
                    self.exec_id, self.sandbox_id
                ),
            )
            .with_details(std::mem::take(&mut self.doc))
            .with_side_effects(SideEffects::Partial))),
            _ => Turn::Poll,
        }
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        let parsed: SandboxExecAnswer = view_of(&answer);
        if parsed.exec_id.as_deref() != Some(self.exec_id) {
            return Err(Error::internal(format!(
                "the poll of `{}` in the sandbox `{}` answered without matching `exec_id`",
                self.exec_id, self.sandbox_id
            ))
            .with_side_effects(SideEffects::Partial));
        }
        self.doc = answer;
        Ok(())
    }

    fn timed_out(self) -> Result<Value> {
        let after = phrase::count(self.timeout.as_secs(), "second");
        Err(Error::new(
            Failure::Timeout,
            format!(
                "the command `{}` in the sandbox `{}` did not complete within {after}",
                self.exec_id, self.sandbox_id
            ),
        )
        .with_side_effects(SideEffects::Partial))
    }

    fn failed(self, error: Error) -> Error {
        error.with_side_effects(SideEffects::Partial)
    }
}

fn ls(ctx: &Context<'_>, args: &SandboxLs) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &args.sandbox.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX_FILES_LIST, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .query("path", &args.path)
        .about(format!(
            "list {} in the sandbox `{id}`",
            phrase::quote(&args.path)
        ));
    let printed = print_list_with(ctx, &client, &request, |response| {
        directory_envelope(response.json()?, &request)
    });
    map_result(ctx, printed)
}

fn directory_envelope(mut answer: Value, request: &Request) -> Result<Value> {
    if let Value::Object(fields) = &mut answer {
        fields.shift_remove("ok");
    }
    keyed_list(answer, request, "entries")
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

fn kill(ctx: &Context<'_>, target: &SandboxTarget) -> Result<Printed> {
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

/// Builds an authenticated [`Client`] whose timeout is at least `min_timeout`, so a long
/// `sandbox exec --timeout` call does not hit the default 30-second HTTP client timeout first.
fn client_with_min_timeout(ctx: &Context<'_>, min_timeout: Duration) -> Result<Client> {
    let config = context::config()?;
    let settings = config.settings(&ctx.overrides()?)?;
    let timeout = ctx.request_timeout().max(min_timeout);
    Ok(Client::new(&settings, timeout)?.requiring_token())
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
                     sandbox API accepts"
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

fn exec_failure(id: &SandboxId, parsed: &SandboxExecAnswer, doc: &Value) -> Option<Error> {
    if parsed.timed_out == Some(true) {
        return Some(
            Error::new(
                Failure::Timeout,
                format!("the command in the sandbox `{id}` timed out"),
            )
            .with_details(doc.clone())
            .with_side_effects(SideEffects::Partial),
        );
    }
    match parsed.exit_code {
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
            let reason = match parsed.signal.as_deref() {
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
        let ok_doc = json!({"exit_code": 0, "timed_out": false});
        assert!(exec_failure(&id, &view_of(&ok_doc), &ok_doc).is_none());

        let timeout_doc = json!({"exit_code": null, "timed_out": true});
        let t_err = exec_failure(&id, &view_of(&timeout_doc), &timeout_doc).unwrap();
        assert_eq!(t_err.code(), Code::Timeout);

        let nonzero_doc = json!({"exit_code": 2, "timed_out": false});
        let nz_err = exec_failure(&id, &view_of(&nonzero_doc), &nonzero_doc).unwrap();
        assert_eq!(nz_err.code(), Code::Validation);
        assert!(nz_err.message().contains("exited with code `2`"));

        let sig_doc = json!({"exit_code": null, "signal": "SIGKILL", "timed_out": false});
        let sig_err = exec_failure(&id, &view_of(&sig_doc), &sig_doc).unwrap();
        assert!(sig_err.message().contains("terminated by signal `SIGKILL`"));

        let unknown_doc = json!({"exit_code": null, "signal": "", "timed_out": false});
        let unk_err = exec_failure(&id, &view_of(&unknown_doc), &unknown_doc).unwrap();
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

    #[test]
    fn async_exec_wait_validates_exec_id_and_handles_all_poll_outcomes() {
        assert!(is_valid_exec_id("exc_0123456789abcdef01234567"));
        assert!(!is_valid_exec_id(""));
        assert!(!is_valid_exec_id("exc/evil"));
        assert!(!is_valid_exec_id(&"a".repeat(65)));

        let sbx = SandboxId::parse("sbx_123").unwrap();
        let mut wait = ExecWait {
            doc: json!({"exec_id": "exc_1", "status": "running"}),
            sandbox_id: &sbx,
            exec_id: "exc_1",
            timeout: Duration::from_secs(75),
        };
        assert!(matches!(wait.next(), Turn::Poll));

        let mismatch = wait
            .take(json!({"exec_id": "exc_other", "status": "completed"}))
            .unwrap_err();
        assert_eq!(mismatch.code(), Code::Internal);
        assert!(matches!(mismatch.side_effects(), SideEffects::Partial));

        wait.take(json!({"exec_id": "exc_1", "status": "completed", "exit_code": 0}))
            .unwrap();
        assert!(matches!(wait.next(), Turn::Stop(Ok(_))));

        let mut fail_wait = ExecWait {
            doc: json!({"exec_id": "exc_1", "status": "failed", "error": "agent lost"}),
            sandbox_id: &sbx,
            exec_id: "exc_1",
            timeout: Duration::from_secs(75),
        };
        assert!(matches!(
            fail_wait.next(),
            Turn::Stop(Err(err))
                if err.code() == Code::Unavailable
                    && matches!(err.side_effects(), SideEffects::Partial)
        ));

        let to_wait = ExecWait {
            doc: json!({"exec_id": "exc_1", "status": "running"}),
            sandbox_id: &sbx,
            exec_id: "exc_1",
            timeout: Duration::from_secs(75),
        };
        let to_err = to_wait.timed_out().unwrap_err();
        assert_eq!(to_err.code(), Code::Timeout);
        assert!(matches!(to_err.side_effects(), SideEffects::Partial));

        let poll_err_wait = ExecWait {
            doc: json!({"exec_id": "exc_1", "status": "running"}),
            sandbox_id: &sbx,
            exec_id: "exc_1",
            timeout: Duration::from_secs(75),
        };
        let net_err = poll_err_wait.failed(Error::new(Failure::Unavailable, "502"));
        assert!(matches!(net_err.side_effects(), SideEffects::Partial));
    }
}
