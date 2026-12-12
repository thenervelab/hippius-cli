//! `hipc sandbox`: launch, inspect, extend, and destroy single-use confidential AMD SEV-SNP
//! sandboxes via the control plane, and execute commands, copy/list/delete files, and deliver
//! `--env` secrets end-to-end encrypted over TLS 1.3 mTLS after local SEV-SNP attestation
//! verification (via the zero-install WebSocket L4 byte tunnel by default, or directly over
//! `https://<wt0_ip>:8443` with `--direct`).

mod cp;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::routes::{
    EmptyBody, compute,
    sandboxes::{
        self, NetbirdSetupView, SandboxCreateBody, SandboxExtendBody, SandboxStatus,
        SandboxTunnelTicketView, SandboxView,
    },
};
use hippius::sandbox::{
    AgentExecRequest, AgentExecResult, SandboxAgentClient, SandboxOwnerKey, WsByteStream,
    verify_sandbox_attestation, verify_sandbox_tunnel_attestation,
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
use crate::context::{Context, Gate, Write, WritePlan};
use crate::output;

/// Command that lists the account's sandboxes, named in 404 and poll hints.
pub(super) const SANDBOX_LIST_COMMAND: &str = "hipc sandbox list";

const SANDBOX_ID_STAND_IN: &str = "sbx_000000000000000000000000";
const SANDBOX_ID_PLACEHOLDER: &str = "<the sandbox_id the launch returns>";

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

pub(super) enum AgentStep<'a> {
    DryRun(Printed),
    Connected(SandboxAgentClient<'a>),
}

#[derive(Clone, Copy)]
pub(super) struct AgentOptions<'a> {
    pub(super) owner_key_file: Option<&'a Path>,
    pub(super) direct: bool,
    pub(super) timeout: Duration,
}

pub(super) struct AgentConnect<'a> {
    pub(super) roots: &'a TrustRoots,
    #[cfg(test)]
    pub(super) dial_override: Option<std::net::SocketAddr>,
    #[cfg(test)]
    pub(super) config_path: Option<&'a Path>,
}

impl<'a> AgentConnect<'a> {
    pub(super) fn production(roots: &'a TrustRoots) -> Self {
        Self {
            roots,
            #[cfg(test)]
            dial_override: None,
            #[cfg(test)]
            config_path: None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "test config_path override reads self")
    )]
    pub(super) fn load_client(&self, ctx: &Context<'_>) -> Result<Client> {
        #[cfg(test)]
        if let Some(path) = self.config_path {
            return ctx.authed_client(&hippius::ConfigFile::load(path.to_path_buf())?);
        }
        ctx.load_authed_client()
    }

    #[cfg(test)]
    fn apply_override(
        &self,
        endpoint: hippius::sandbox::VerifiedSandboxEndpoint,
    ) -> hippius::sandbox::VerifiedSandboxEndpoint {
        match self.dial_override {
            Some(addr) => endpoint.with_test_override(addr),
            None => endpoint,
        }
    }
}

fn build_tunnel_ticket_request(id: &dyn fmt::Display) -> Request {
    Request::to(&sandboxes::SANDBOX_TUNNEL_TICKET, [id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&EmptyBody {})
        .changes_nothing()
        .about(format!(
            "mint a single-use L4 tunnel ticket for the sandbox `{id}`"
        ))
}

fn mint_and_connect_ws_tunnel(
    ctx: &Context<'_>,
    client: &Client,
    id: &str,
    deadline: Instant,
) -> Result<WsByteStream> {
    let ticket_req = build_tunnel_ticket_request(&id);
    let resp = map_result(ctx, ctx.send(client, &ticket_req))?;
    let doc = resp.document()?;
    let ticket_view: SandboxTunnelTicketView = serde_json::from_value(doc).map_err(|_| {
        resp.refused("a `tunnel-ticket` body missing `ticket`, `ws_url`, or `expires_in`")
    })?;
    WsByteStream::connect_for_api(
        &ticket_view.ws_url,
        &ticket_view.ticket,
        client.origin_str(),
        deadline,
    )
}

/// Fetches `GET /api/compute/sandboxes/<id>/`, verifies the SEV-SNP attestation chain and
/// `hippius.sandbox_owner_pk` locally, and returns a pinned TLS 1.3 mTLS agent client (over the
/// zero-install L4 WebSocket byte tunnel by default, or direct TCP `wt0:8443` when `opts.direct`
/// is `true`).
pub(super) fn connect_verified_agent<'a>(
    ctx: &'a Context<'_>,
    id: &SandboxId,
    opts: AgentOptions<'_>,
    connect: &AgentConnect<'_>,
) -> Result<AgentStep<'a>> {
    let owner_key = SandboxOwnerKey::load_existing(opts.owner_key_file, home_dir())?;
    let client = connect.load_client(ctx)?;
    let request = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for mTLS attestation"));
    if ctx.dry_run() {
        return if opts.direct {
            ctx.dry_run_of(&client, &[&request])
                .map(|doc| AgentStep::DryRun(doc.into()))
        } else {
            let ticket_req = build_tunnel_ticket_request(&id);
            ctx.dry_run_of(&client, &[&request, &ticket_req])
                .map(|doc| AgentStep::DryRun(doc.into()))
        };
    }
    let response = map_result(ctx, ctx.send(&client, &request))?;
    let doc = response.document()?;
    let view: SandboxView = view_of(&doc);
    if opts.direct {
        let endpoint =
            verify_sandbox_attestation(&view, &owner_key.public_key_hex(), connect.roots)?;
        #[cfg(test)]
        let endpoint = connect.apply_override(endpoint);
        let agent = SandboxAgentClient::new(endpoint, &owner_key, opts.timeout);
        Ok(AgentStep::Connected(agent))
    } else {
        let endpoint =
            verify_sandbox_tunnel_attestation(&view, &owner_key.public_key_hex(), connect.roots)?;
        let id_str = id.as_str().to_owned();
        let agent = SandboxAgentClient::new_tunnel(
            endpoint,
            &owner_key,
            opts.timeout,
            Box::new(move |deadline| mint_and_connect_ws_tunnel(ctx, &client, &id_str, deadline)),
        );
        Ok(AgentStep::Connected(agent))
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
    let roots = TrustRoots::amd_builtin();
    create_with_connect(ctx, args, &AgentConnect::production(&roots))
}

fn create_with_connect(
    ctx: &Context<'_>,
    args: &SandboxCreate,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let env = build_env_map(&args.env)?;
    let key_file = args.owner_key_file.as_deref();
    let preview_key = SandboxOwnerKey::load_or_create_for_launch(key_file, home_dir(), false)?;
    let preview_pk = preview_key.public_key_hex();
    let client = connect.load_client(ctx)?;
    let action = create_action(args);
    let preview_req = build_create_request(args, &preview_pk, &action);
    let checked = match ctx.check_write(&client, &WritePlan::new(&[], &preview_req))? {
        Write::DryRun(doc) if env.is_empty() || args.direct => return Ok(doc.into()),
        Write::DryRun(_) => {
            let ticket_req = build_tunnel_ticket_request(&SANDBOX_ID_STAND_IN);
            let doc = ctx.dry_run_of(&client, &[&preview_req, &ticket_req])?;
            return Ok(doc
                .with_placeholder_in_urls(SANDBOX_ID_STAND_IN, SANDBOX_ID_PLACEHOLDER)
                .into());
        }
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
    let owner_key = SandboxOwnerKey::load_or_create_for_launch(key_file, home_dir(), true)?;
    let owner_pk_hex = owner_key.public_key_hex();
    let request = build_create_request(args, &owner_pk_hex, &action);
    let response = map_result(ctx, ctx.send_confirmed(&client, &request, &confirmed))?;
    let launched = response.document()?;
    let launched_view: SandboxView = view_of(&launched);
    if (args.request_netbird_setup_key || args.direct)
        && let Some(nb) = launched_view.netbird_setup.as_ref()
    {
        note_private_network_setup(ctx, nb);
    }
    if args.no_wait {
        return Ok(Printed::Document(launched));
    }
    let timeout = Duration::from_secs(args.wait_timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));
    let ready_doc = wait_for_ready(ctx, &client, launched, timeout)?;
    if !env.is_empty() {
        deliver_create_env(
            ctx,
            (&owner_key, &client),
            &ready_doc,
            (&env, args.direct),
            connect,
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
    (owner_key, client): (&SandboxOwnerKey, &Client),
    ready_doc: &Value,
    (env, direct): (&BTreeMap<String, String>, bool),
    connect: &AgentConnect<'_>,
) -> Result<()> {
    let view: SandboxView = view_of(ready_doc);
    if direct {
        let endpoint =
            verify_sandbox_attestation(&view, &owner_key.public_key_hex(), connect.roots)
                .map_err(|err| err.after_write(ready_doc.clone()))?;
        #[cfg(test)]
        let endpoint = connect.apply_override(endpoint);
        let agent = SandboxAgentClient::new(endpoint, owner_key, ctx.request_timeout());
        agent
            .push_secrets(env)
            .map_err(|err| err.after_write(ready_doc.clone()))?;
    } else {
        let endpoint =
            verify_sandbox_tunnel_attestation(&view, &owner_key.public_key_hex(), connect.roots)
                .map_err(|err| err.after_write(ready_doc.clone()))?;
        let Some(id) = view.resolved_id().map(str::to_owned) else {
            return Err(Error::internal(
                "the ready sandbox document has no `sandbox_id`, so `--env` secrets could not be \
                 delivered",
            )
            .after_write(ready_doc.clone()));
        };
        let agent = SandboxAgentClient::new_tunnel(
            endpoint,
            owner_key,
            ctx.request_timeout(),
            Box::new(|deadline| mint_and_connect_ws_tunnel(ctx, client, &id, deadline)),
        );
        agent
            .push_secrets(env)
            .map_err(|err| err.after_write(ready_doc.clone()))?;
    }
    Ok(())
}

/// Prints private-network enrollment guidance to stderr notes when `--request-netbird-setup-key`
/// or `--direct` was explicitly passed on `hipc sandbox create`. Never writes setup keys to files.
fn note_private_network_setup(ctx: &Context<'_>, nb: &NetbirdSetupView) {
    if nb.enrolled == Some(true) && nb.setup_key.is_none() && nb.command.is_none() {
        return;
    }
    let expiry = nb
        .expires_in
        .map_or_else(String::new, |s| format!(" (expires in {s}s)"));
    if let Some(cmd) = nb.command.as_deref().filter(|s| !s.is_empty()) {
        ctx.note(&format!(
            "enroll this device in the account's isolated private network for `--direct` sandbox \
             access{expiry}: {}",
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
            "enroll this device in the account's isolated private network for `--direct` sandbox \
             access{expiry}: {}",
            phrase::quote(&cmd)
        ));
    } else if nb.enrolled == Some(false) {
        ctx.note(
            "this account has no enrolled private-network client device yet; omit `--direct` to \
             use the default zero-install encrypted tunnel, or re-run with \
             `--request-netbird-setup-key` to enroll this device",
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
    let roots = TrustRoots::amd_builtin();
    exec_with_connect(ctx, args, &AgentConnect::production(&roots))
}

fn exec_with_connect(
    ctx: &Context<'_>,
    args: &SandboxExec,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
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
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: socket_timeout,
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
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
    let roots = TrustRoots::amd_builtin();
    ls_with_connect(ctx, args, &AgentConnect::production(&roots))
}

fn ls_with_connect(
    ctx: &Context<'_>,
    args: &SandboxLs,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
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
    let roots = TrustRoots::amd_builtin();
    rm_with_connect(ctx, args, &AgentConnect::production(&roots))
}

fn rm_with_connect(
    ctx: &Context<'_>,
    args: &SandboxRm,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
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

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers all NetBird note, wait, and finish_exec branches in one test"
    )]
    fn netbird_notes_wait_state_and_finish_exec_cover_every_branch() {
        let (cli, terminal, words) = test_ctx();
        let text_ctx = Context::new(
            &cli.global,
            &terminal,
            crate::output::Mode::Text,
            &words,
            crate::spec::Asks::Never,
        );
        let json_ctx = Context::new(
            &cli.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );

        // note_private_network_setup branches
        note_private_network_setup(
            &text_ctx,
            &NetbirdSetupView {
                enrolled: Some(true),
                setup_key: None,
                expires_in: None,
                management_url: None,
                command: None,
            },
        );
        note_private_network_setup(
            &text_ctx,
            &NetbirdSetupView {
                enrolled: Some(false),
                setup_key: Some("NB-KEY".to_owned()),
                expires_in: Some(300),
                management_url: Some("https://nb.example".to_owned()),
                command: None,
            },
        );
        note_private_network_setup(
            &text_ctx,
            &NetbirdSetupView {
                enrolled: Some(false),
                setup_key: Some("NB-KEY".to_owned()),
                expires_in: None,
                management_url: None,
                command: None,
            },
        );
        note_private_network_setup(
            &text_ctx,
            &NetbirdSetupView {
                enrolled: Some(false),
                setup_key: None,
                expires_in: None,
                management_url: None,
                command: None,
            },
        );

        // wait_for_ready error paths and already-ready fast path
        let dummy_cfg = hippius::ConfigFile::load(
            std::env::temp_dir().join("hipc-sandbox-wait-nonexistent.toml"),
        )
        .unwrap();
        let dummy_client = text_ctx.authed_client(&dummy_cfg).unwrap();
        assert_eq!(
            wait_for_ready(&text_ctx, &dummy_client, json!({}), Duration::from_secs(1))
                .unwrap_err()
                .code(),
            Code::Internal
        );
        assert_eq!(
            wait_for_ready(
                &text_ctx,
                &dummy_client,
                json!({"sandbox_id": "bad id!", "status": "booting"}),
                Duration::from_secs(1),
            )
            .unwrap_err()
            .code(),
            Code::Internal
        );
        let ready = wait_for_ready(
            &text_ctx,
            &dummy_client,
            json!({"sandbox_id": "sbx_ready", "status": "ready"}),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(ready["status"], json!("ready"));

        // SandboxWait trait methods
        let mut wait_ended = SandboxWait {
            doc: json!({"sandbox_id": "sbx_1", "status": "failed", "error": "oom"}),
            id: "sbx_1",
            named: "the sandbox `sbx_1`",
            hint: "hint",
            timeout: Duration::from_secs(10),
        };
        assert!(matches!(wait_ended.next(), Turn::Stop(Err(_))));

        let mut wait_no_err = SandboxWait {
            doc: json!({"sandbox_id": "sbx_1", "status": "stopped"}),
            id: "sbx_1",
            named: "the sandbox `sbx_1`",
            hint: "hint",
            timeout: Duration::from_secs(10),
        };
        assert!(matches!(wait_no_err.next(), Turn::Stop(Err(_))));

        let mut wait_take = SandboxWait {
            doc: json!({"sandbox_id": "sbx_1", "status": "booting"}),
            id: "sbx_1",
            named: "the sandbox `sbx_1`",
            hint: "hint",
            timeout: Duration::from_secs(10),
        };
        assert_eq!(
            wait_take
                .take(json!({"sandbox_id": "sbx_other"}))
                .unwrap_err()
                .code(),
            Code::Internal
        );
        assert_eq!(
            wait_take.take(json!({})).unwrap_err().code(),
            Code::Internal
        );
        assert_eq!(wait_take.timed_out().unwrap_err().code(), Code::Timeout);

        let wait_fail = SandboxWait {
            doc: json!({"sandbox_id": "sbx_1", "status": "booting"}),
            id: "sbx_1",
            named: "the sandbox `sbx_1`",
            hint: "hint",
            timeout: Duration::from_secs(10),
        };
        let failed = wait_fail.failed(Error::new(Failure::Unavailable, "net down"));
        assert_eq!(failed.hint(), Some("hint"));

        // finish_exec + note_guest_stderr + flush_text_stdout_before_failure
        let id = SandboxId::parse("sbx_123").unwrap();
        let ok_res = AgentExecResult {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            truncated: true,
            duration_ms: Some(7),
            stdout: b"hi\n".to_vec(),
            stderr: b"warn1\nwarn2\n".to_vec(),
        };
        assert!(matches!(
            finish_exec(&json_ctx, &id, &ok_res).unwrap(),
            Printed::Document(_)
        ));
        assert!(matches!(
            finish_exec(&text_ctx, &id, &ok_res).unwrap(),
            Printed::Body(_)
        ));

        let fail_res = AgentExecResult {
            exit_code: Some(1),
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(3),
            stdout: b"partial".to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(
            finish_exec(&text_ctx, &id, &fail_res).unwrap_err().code(),
            Code::Validation
        );
    }

    fn hex_lower(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes
            .iter()
            .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
                write!(out, "{b:02x}").unwrap();
                out
            })
    }

    fn spawn_mock_control_plane(responses: Vec<String>) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for body in responses {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 4096];
                drop(sock.read(&mut buf));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).unwrap();
            }
        });
        (port, handle)
    }

    struct FailRead;

    impl std::io::Read for FailRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failed"))
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises verified mTLS create/exec/ls/rm/cp flows against one mock agent"
    )]
    fn verified_mtls_create_exec_ls_rm_and_cp_flows_run_end_to_end() {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::commands::compute::app_engine::test_support::AttestedEnv;

        let att_env = AttestedEnv::new("sandbox-mtls");
        let dir = std::env::temp_dir().join(format!("hipc-sbx-mtls-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = dir.canonicalize().unwrap();

        let owner_seed = [0x33_u8; 32];
        let owner_key_path = dir.join("owner.key");
        std::fs::write(&owner_key_path, format!("{}\n", hex_lower(&owner_seed))).unwrap();
        std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = SandboxOwnerKey::load(&owner_key_path, "--owner-key-file").unwrap();

        let agent_key = SandboxOwnerKey::generate().unwrap();
        let req_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let req_count_srv = std::sync::Arc::clone(&req_count);
        let (agent_addr, agent_spki, agent_handle) =
            hippius::sandbox::test_support::spawn_mock_agent(
                &agent_key,
                11,
                move |first_line, _body| {
                    let n = req_count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 8 {
                        let body = r#"{"error":"agent write failed"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if n == 9 {
                        let body = r#"{"error":"secrets failed"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if n == 10 {
                        let body = "[]";
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if first_line.starts_with("POST /v1/exec HTTP/1.1") {
                        let l1 = format!(
                            "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                            to_b64(b"ok\n")
                        );
                        let l2 = format!(
                            "{{\"type\":\"stderr\",\"data_b64\":\"{}\"}}\n",
                            to_b64(b"note\n")
                        );
                        let l3 = "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":5}\n";
                        let payload = format!("{l1}{l2}{l3}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        )
                    } else if first_line.starts_with("POST /v1/files/read HTTP/1.1") {
                        let body =
                            format!("{{\"content_b64\":\"{}\"}}", to_b64(b"downloaded-bytes"));
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if first_line.starts_with("POST /v1/files/list HTTP/1.1") {
                        let body = r#"{"ok":true,"entries":[{"name":"a.txt","size":5}]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let body = r#"{"ok":true}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                },
            );

        let vm_id = "vm-sbx-99";
        let kem_pk = [0x44_u8; 32];
        let server_nonce = [0x55_u8; 32];
        let rd = hippius::sandbox::compute_sandbox_report_data(
            vm_id,
            &agent_key.public_key_bytes(),
            &agent_spki,
            &kem_pk,
            &server_nonce,
        )
        .unwrap();
        let report = att_env.sign_report(rd);
        let cmdline = format!(
            "console=ttyS0 hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
            owner.public_key_hex(),
            hex_lower(&server_nonce)
        );
        let ready_doc = json!({
            "sandbox_id": "sbx_99",
            "vm_id": vm_id,
            "status": "ready",
            "owner_ed25519_pk": owner.public_key_hex(),
            "wt0_ip": "100.64.0.10",
            "agent_endpoint": "https://100.64.0.10:8443",
            "attestation": {
                "verified": true,
                "product": "Genoa",
                "measurement": hex_lower(&att_env.measurement),
                "agent_ed25519_pk": agent_key.public_key_hex(),
                "ratls_spki_sha256": hex_lower(&agent_spki),
                "secrets_kem_pk_b64": to_b64(&kem_pk),
                "snp_report_b64": to_b64(&report),
                "vcek_cert_b64": to_b64(&att_env.vcek_der),
                "measured_cmdline": cmdline,
            }
        });
        let ready_str = ready_doc.to_string();

        // 9 control-plane calls: create, exec(shell), ls, rm, cp upload (1m), cp upload (1m+1), cp download, cp upload error, ls non-object error
        let (ctrl_port, ctrl_handle) = spawn_mock_control_plane(vec![ready_str; 9]);
        let api_url = format!("http://127.0.0.1:{ctrl_port}");
        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[profiles.default]\napi_url = \"{api_url}\"\ntoken = \
                 \"tok_unit_0123456789abcdef0123456789ab\"\ntoken_origin = \"{api_url}\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let connect = AgentConnect {
            roots: &att_env.roots,
            dial_override: Some(agent_addr),
            config_path: Some(&cfg_path),
        };
        let client_for_env = connect
            .load_client(&Context::new(
                &crate::cli::Cli::try_parse_from(["hipc", "version"])
                    .unwrap()
                    .global,
                &crate::output::Terminal::detect(),
                crate::output::Mode::Json,
                &[],
                crate::spec::Asks::Never,
            ))
            .unwrap();
        let terminal = crate::output::Terminal::detect();
        let words: Vec<String> = Vec::new();
        let cli_yes = crate::cli::Cli::try_parse_from(["hipc", "--yes", "version"]).unwrap();
        let ctx_yes = Context::new(
            &cli_yes.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );

        // 1. create_with_connect (--direct) with --env -> deliver_create_env -> POST /v1/secrets (agent req #1)
        let create_args = SandboxCreate {
            template: Some("ubuntu-24.04".to_owned()),
            flavor: Some("small".to_owned()),
            region: None,
            ttl: None,
            env: vec![("SECRET".to_owned(), "val".to_owned())],
            wait: false,
            no_wait: false,
            wait_timeout: Some(5),
            owner_key_file: Some(owner_key_path.clone()),
            direct: true,
            request_netbird_setup_key: false,
        };
        assert!(create_with_connect(&ctx_yes, &create_args, &connect).is_ok());

        // 2. exec_with_connect (--direct) with --shell (agent req #2)
        let id = SandboxId::parse("sbx_99").unwrap();
        let exec_args = SandboxExec {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            shell: true,
            direct: true,
            cwd: Some("/workspace".to_owned()),
            timeout: Some(10),
            env: Vec::new(),
            owner_key_file: Some(owner_key_path.clone()),
            cmd: vec!["echo".to_owned(), "ok".to_owned()],
        };
        assert!(exec_with_connect(&ctx_yes, &exec_args, &connect).is_ok());

        // 3. ls_with_connect (--direct) (agent req #3)
        let ls_args = SandboxLs {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            path: "/workspace".to_owned(),
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        };
        assert!(ls_with_connect(&ctx_yes, &ls_args, &connect).is_ok());

        // 4. rm_with_connect (--direct) (agent req #4)
        let rm_args = SandboxRm {
            sandbox: SandboxTarget { sandbox_id: id },
            path: "/workspace/a.txt".to_owned(),
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        };
        assert!(rm_with_connect(&ctx_yes, &rm_args, &connect).is_ok());

        // 5. cp upload exact 1 MiB (--direct) (agent req #5)
        let exact_1m = dir.join("exact_1m.bin");
        std::fs::write(&exact_1m, vec![b'a'; cp::UPLOAD_CHUNK_BYTES]).unwrap();
        assert!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: exact_1m.to_string_lossy().into_owned(),
                    dst: "sbx_99:/workspace/exact.bin".to_owned(),
                    mode: Some("0644".to_owned()),
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .is_ok()
        );

        // 6. cp upload 1 MiB + 1 byte -> 2 chunks (--direct) (agent req #6, #7)
        let two_chunks = dir.join("two_chunks.bin");
        std::fs::write(&two_chunks, vec![b'b'; cp::UPLOAD_CHUNK_BYTES + 1]).unwrap();
        assert!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: two_chunks.to_string_lossy().into_owned(),
                    dst: "sbx_99:/workspace/two.bin".to_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .is_ok()
        );

        // 7. cp download (--direct) (agent req #8)
        let dl_path = dir.join("downloaded.bin");
        assert!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: "sbx_99:/workspace/out.bin".to_owned(),
                    dst: dl_path.to_string_lossy().into_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .is_ok()
        );
        assert_eq!(std::fs::read(&dl_path).unwrap(), b"downloaded-bytes");

        // 8. cp upload error (agent req #8 -> 500)
        assert_eq!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: exact_1m.to_string_lossy().into_owned(),
                    dst: "sbx_99:/workspace/fail.bin".to_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .unwrap_err()
            .code(),
            Code::Unavailable
        );

        // 9. deliver_create_env attestation error & push_secrets error (agent req #9 -> 500)
        let mut env_map = BTreeMap::new();
        env_map.insert("K".to_owned(), "V".to_owned());
        assert_eq!(
            deliver_create_env(
                &ctx_yes,
                (&owner, &client_for_env),
                &json!({"status": "booting"}),
                (&env_map, true),
                &connect
            )
            .unwrap_err()
            .code(),
            Code::Validation
        );
        assert_eq!(
            deliver_create_env(
                &ctx_yes,
                (&owner, &client_for_env),
                &ready_doc,
                (&env_map, true),
                &connect
            )
            .unwrap_err()
            .code(),
            Code::Unavailable
        );

        // 10. ls_with_connect non-object JSON array response (agent req #10 -> [])
        assert!(ls_with_connect(&ctx_yes, &ls_args, &connect).is_ok());

        // Cover AgentConnect::production().apply_override (None) and load_client (None)
        let prod_connect = AgentConnect::production(&att_env.roots);
        let verified_ep = verify_sandbox_attestation(
            &view_of(&ready_doc),
            &owner.public_key_hex(),
            &att_env.roots,
        )
        .unwrap();
        assert_eq!(
            prod_connect.apply_override(verified_ep.clone()),
            verified_ep
        );
        drop(prod_connect.load_client(&ctx_yes));

        // Cover send_upload_chunks read_chunk error closure
        let dummy_agent = SandboxAgentClient::new(verified_ep, &owner, Duration::from_secs(1));
        let dummy_input = commands::Input {
            path: Path::new("fail.bin"),
            flag: "<SRC>",
            what: "file to upload",
        };
        let sbx_id = SandboxId::parse("sbx_99").unwrap();
        assert_eq!(
            cp::send_upload_chunks(
                &dummy_agent,
                (&dummy_input, &mut FailRead),
                (&sbx_id, "/workspace/fail.bin", None),
            )
            .unwrap_err()
            .code(),
            Code::Usage
        );

        // cp local/local, remote/remote, download dry-run, and check_download_target error branches
        assert_eq!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: "./a".to_owned(),
                    dst: "./b".to_owned(),
                    mode: None,
                    direct: false,
                    owner_key_file: None,
                },
                &connect,
            )
            .unwrap_err()
            .code(),
            Code::Usage
        );
        assert_eq!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: "sbx_99:/workspace/a".to_owned(),
                    dst: "sbx_99:/workspace/b".to_owned(),
                    mode: None,
                    direct: false,
                    owner_key_file: None,
                },
                &connect,
            )
            .unwrap_err()
            .code(),
            Code::Usage
        );

        let cli_dry = crate::cli::Cli::try_parse_from(["hipc", "--dry-run", "version"]).unwrap();
        let ctx_dry = Context::new(
            &cli_dry.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );
        let dry_dl = dir.join("dry_dl.bin");
        assert!(
            cp::run_with_connect(
                &ctx_dry,
                &crate::cli::SandboxCp {
                    src: "sbx_99:/workspace/a".to_owned(),
                    dst: dry_dl.to_string_lossy().into_owned(),
                    mode: None,
                    direct: false,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .is_ok()
        );
        assert!(
            cp::run_with_connect(
                &ctx_dry,
                &crate::cli::SandboxCp {
                    src: "sbx_99:/workspace/a".to_owned(),
                    dst: dry_dl.to_string_lossy().into_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path),
                },
                &connect,
            )
            .is_ok()
        );

        // check_download_target errors: "-", dir/, existing file, world-writable parent, missing parent
        let world_dir = dir.join("world");
        std::fs::create_dir(&world_dir).unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        for bad_dst in [
            "-".to_owned(),
            format!("{}/", dir.display()),
            dl_path.to_string_lossy().into_owned(),
            world_dir.join("out.bin").to_string_lossy().into_owned(),
            dir.join("no_such_dir/out.bin")
                .to_string_lossy()
                .into_owned(),
        ] {
            assert_eq!(
                cp::run_with_connect(
                    &ctx_dry,
                    &crate::cli::SandboxCp {
                        src: "sbx_99:/workspace/a".to_owned(),
                        dst: bad_dst.clone(),
                        mode: None,
                        direct: false,
                        owner_key_file: None,
                    },
                    &connect,
                )
                .unwrap_err()
                .code(),
                Code::Usage,
                "{bad_dst}"
            );
        }

        ctrl_handle.join().unwrap();
        agent_handle.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises default zero-install WS L4 tunnel create/exec/ls/cp and ticket error branches"
    )]
    fn ws_l4_tunnel_default_create_exec_ls_cp_and_ticket_error_flows_run_end_to_end() {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::commands::compute::app_engine::test_support::AttestedEnv;

        let att_env = AttestedEnv::new("sandbox-ws-tunnel");
        let dir = std::env::temp_dir().join(format!("hipc-sbx-ws-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = dir.canonicalize().unwrap();

        let owner_seed = [0x66_u8; 32];
        let owner_key_path = dir.join("owner.key");
        std::fs::write(&owner_key_path, format!("{}\n", hex_lower(&owner_seed))).unwrap();
        std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = SandboxOwnerKey::load(&owner_key_path, "--owner-key-file").unwrap();

        let agent_key = SandboxOwnerKey::generate().unwrap();
        let req_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let req_count_srv = std::sync::Arc::clone(&req_count);
        let (agent_addr, agent_spki, agent_handle) =
            hippius::sandbox::test_support::spawn_mock_agent(
                &agent_key,
                5,
                move |first_line, _body| {
                    let n = req_count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 4 {
                        let body = r#"{"error":"secrets tunnel 500"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if first_line.starts_with("POST /v1/exec HTTP/1.1") {
                        let payload = "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":2}\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        )
                    } else {
                        let body = r#"{"ok":true,"entries":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                },
            );
        let (ws_port, ws_handle) =
            hippius::sandbox::test_support::spawn_mock_ws_tunnel_bridge(agent_addr, "tkt_cli_", 5);

        let vm_id = "vm-sbx-ws-1";
        let kem_pk = [0x44_u8; 32];
        let server_nonce = [0x55_u8; 32];
        let rd = hippius::sandbox::compute_sandbox_report_data(
            vm_id,
            &agent_key.public_key_bytes(),
            &agent_spki,
            &kem_pk,
            &server_nonce,
        )
        .unwrap();
        let report = att_env.sign_report(rd);
        let cmdline = format!(
            "console=ttyS0 hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
            owner.public_key_hex(),
            hex_lower(&server_nonce)
        );
        // Zero-install tunnel document omits `wt0_ip` and `agent_endpoint`!
        let ready_doc = json!({
            "sandbox_id": "sbx_ws_1",
            "vm_id": vm_id,
            "status": "ready",
            "owner_ed25519_pk": owner.public_key_hex(),
            "attestation": {
                "verified": true,
                "product": "Genoa",
                "measurement": hex_lower(&att_env.measurement),
                "agent_ed25519_pk": agent_key.public_key_hex(),
                "ratls_spki_sha256": hex_lower(&agent_spki),
                "secrets_kem_pk_b64": to_b64(&kem_pk),
                "snp_report_b64": to_b64(&report),
                "vcek_cert_b64": to_b64(&att_env.vcek_der),
                "measured_cmdline": cmdline,
            }
        });
        let ready_str = ready_doc.to_string();
        let mk_tkt = |n: usize| {
            json!({
                "ticket": format!("tkt_cli_{n}"),
                "ws_url": format!("ws://127.0.0.1:{ws_port}/ws/sandboxes/sbx_ws_1/tunnel"),
                "expires_in": 60,
            })
            .to_string()
        };

        // Sequence of control-plane responses:
        // 1. create_with_connect: SANDBOX_CREATE -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_0
        // 2. exec_with_connect: SANDBOX -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_1
        // 3. cp 2-chunk upload: SANDBOX -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_2, SANDBOX_TUNNEL_TICKET -> tkt_3
        // 4. ls_with_connect malformed ticket body: SANDBOX -> ready_str, SANDBOX_TUNNEL_TICKET -> "{}"
        // 5. create_with_connect push_secrets 500: SANDBOX_CREATE -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_4
        let responses = vec![
            ready_str.clone(),
            mk_tkt(0),
            ready_str.clone(),
            mk_tkt(1),
            ready_str.clone(),
            mk_tkt(2),
            mk_tkt(3),
            ready_str.clone(),
            "{}".to_owned(),
            ready_str,
            mk_tkt(4),
        ];
        let (ctrl_port, ctrl_handle) = spawn_mock_control_plane(responses);
        let api_url = format!("http://127.0.0.1:{ctrl_port}");
        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[profiles.default]\napi_url = \"{api_url}\"\ntoken = \
                 \"tok_unit_0123456789abcdef0123456789ab\"\ntoken_origin = \"{api_url}\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let connect = AgentConnect {
            roots: &att_env.roots,
            dial_override: None,
            config_path: Some(&cfg_path),
        };
        let terminal = crate::output::Terminal::detect();
        let words: Vec<String> = Vec::new();
        let cli_yes = crate::cli::Cli::try_parse_from(["hipc", "--yes", "version"]).unwrap();
        let ctx_yes = Context::new(
            &cli_yes.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );
        let cli_dry = crate::cli::Cli::try_parse_from(["hipc", "--dry-run", "version"]).unwrap();
        let ctx_dry = Context::new(
            &cli_dry.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );

        let create_args = SandboxCreate {
            template: None,
            flavor: None,
            region: None,
            ttl: None,
            env: vec![("SECRET".to_owned(), "val".to_owned())],
            wait: false,
            no_wait: false,
            wait_timeout: Some(5),
            owner_key_file: Some(owner_key_path.clone()),
            direct: false,
            request_netbird_setup_key: false,
        };
        assert!(create_with_connect(&ctx_dry, &create_args, &connect).is_ok());
        assert!(create_with_connect(&ctx_yes, &create_args, &connect).is_ok());

        let id = SandboxId::parse("sbx_ws_1").unwrap();
        let exec_args = SandboxExec {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            shell: false,
            direct: false,
            cwd: None,
            timeout: Some(10),
            env: Vec::new(),
            owner_key_file: Some(owner_key_path.clone()),
            cmd: vec!["true".to_owned()],
        };
        assert!(exec_with_connect(&ctx_yes, &exec_args, &connect).is_ok());

        let two_chunks = dir.join("two_chunks_ws.bin");
        std::fs::write(&two_chunks, vec![b'z'; cp::UPLOAD_CHUNK_BYTES + 1]).unwrap();
        assert!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: two_chunks.to_string_lossy().into_owned(),
                    dst: "sbx_ws_1:/workspace/two.bin".to_owned(),
                    mode: None,
                    direct: false,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect,
            )
            .is_ok()
        );

        // Malformed `tunnel-ticket` response body -> Internal
        let ls_args = SandboxLs {
            sandbox: SandboxTarget { sandbox_id: id },
            path: "/workspace".to_owned(),
            direct: false,
            owner_key_file: Some(owner_key_path),
        };
        assert_eq!(
            ls_with_connect(&ctx_yes, &ls_args, &connect)
                .unwrap_err()
                .code(),
            Code::Internal
        );

        // deliver_create_env (`direct: false`) error paths: non-ready, missing sandbox_id, and
        // create_with_connect error propagation on 500
        let client_for_env = connect.load_client(&ctx_yes).unwrap();
        let mut env_map = BTreeMap::new();
        env_map.insert("K".to_owned(), "V".to_owned());
        assert_eq!(
            deliver_create_env(
                &ctx_yes,
                (&owner, &client_for_env),
                &json!({"status": "booting"}),
                (&env_map, false),
                &connect,
            )
            .unwrap_err()
            .code(),
            Code::Validation
        );
        let mut no_id_doc = ready_doc;
        no_id_doc
            .as_object_mut()
            .unwrap()
            .shift_remove("sandbox_id");
        assert_eq!(
            deliver_create_env(
                &ctx_yes,
                (&owner, &client_for_env),
                &no_id_doc,
                (&env_map, false),
                &connect,
            )
            .unwrap_err()
            .code(),
            Code::Internal
        );
        assert_eq!(
            create_with_connect(&ctx_yes, &create_args, &connect)
                .unwrap_err()
                .code(),
            Code::Unavailable
        );

        ctrl_handle.join().unwrap();
        ws_handle.join().unwrap();
        agent_handle.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }
}
