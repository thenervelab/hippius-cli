//! `hippius sandbox`: launch, inspect, extend, and destroy single-use confidential AMD SEV-SNP
//! sandboxes via the control plane, and execute commands, copy/list/delete files, and deliver
//! `--env` secrets end-to-end encrypted over TLS 1.3 mTLS after local SEV-SNP attestation
//! verification (via the zero-install WebSocket L4 byte tunnel by default, or directly over
//! `https://<wt0_ip>:8443` with `--direct`).

mod convert;
mod cp;
mod forward;
mod jobs;
mod receipt;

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
    AgentExecRequest, AgentExecResult, SandboxAgentClient, SandboxAttestationPolicy,
    SandboxOwnerKey, WsByteStream, verify_sandbox_attestation, verify_sandbox_tunnel_attestation,
};
use hippius::{Client, Code, Error, Failure, Request, Result, SideEffects, phrase, view_of};
use serde_json::{Value, json};

use crate::cli::{
    Sandbox, SandboxCreate, SandboxDelete, SandboxExec, SandboxExtend, SandboxId, SandboxList,
    SandboxLs, SandboxRm, SandboxStart, SandboxStatusFilter, SandboxStop, SandboxTarget,
};
use crate::commands::compute::balance_hint;
use crate::commands::files::{Unsafe, private_dir};
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
use crate::commands::{self, Printed, keyed_list, print_body, print_keyed_list, with_query};
use crate::context::{Context, Gate, Write, WritePlan};
use crate::output;

/// Command that lists the account's sandboxes, named in 404 and poll hints.
pub(super) const SANDBOX_LIST_COMMAND: &str = "hippius sandbox list";

const SANDBOX_ID_STAND_IN: &str = "sbx_000000000000000000000000";
const SANDBOX_ID_PLACEHOLDER: &str = "<the sandbox_id the launch returns>";
const OWNER_PK_PLACEHOLDER: &str = "<the public key of the owner key hippius generates>";

/// Poll interval while waiting for a newly launched sandbox to reach `ready` (`1.5s`).
const SANDBOX_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// Default `--wait-timeout` in seconds for `hippius sandbox create` (`180s`).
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
        Sandbox::Jobs(sub) => jobs::run(ctx, sub),
        Sandbox::Forward(args) => forward::run(ctx, args),
        Sandbox::VerifyReceipt(args) => receipt::verify_cmd(ctx, args),
        Sandbox::Cp(args) => cp::run(ctx, args),
        Sandbox::Ls(args) => ls(ctx, args),
        Sandbox::Rm(args) => rm(ctx, args),
        Sandbox::Extend(args) => extend(ctx, args),
        Sandbox::Stop(args) => stop_sandbox(ctx, args),
        Sandbox::Start(args) => start_sandbox(ctx, args),
        Sandbox::ConvertToVm(args) => convert::run(ctx, args),
        Sandbox::Delete(args) => delete(ctx, args),
    }
}

pub(super) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub(super) fn noop_sink(_: &[u8]) {}

/// The POSIX shells on this machine that the embedded guest scripts are tested under, as argv
/// prefixes: dash (the `/bin/sh` of Debian and Ubuntu templates) and busybox `sh` (Alpine), else
/// `sh`, at most two of them. Empty when there is none, and the tests that use it then run nothing.
#[cfg(test)]
fn posix_shells() -> Vec<&'static [&'static str]> {
    let candidates: [&'static [&'static str]; 3] = [&["dash"], &["busybox", "sh"], &["sh"]];
    candidates
        .into_iter()
        .filter(|argv| {
            std::process::Command::new(argv[0])
                .args(&argv[1..])
                .args(["-c", "true"])
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .take(2)
        .collect()
}

pub(super) enum AgentStep<'a> {
    DryRun(Printed),
    Connected(SandboxAgentClient<'a>),
}

pub(super) enum AgentFullStep<'a> {
    DryRun(Printed),
    Connected(Box<(SandboxAgentClient<'a>, SandboxOwnerKey, SandboxView)>),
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
        // Refused before the first request, so a malformed variable sends nothing (tenet 4).
        SandboxAttestationPolicy::from_env()?;
        #[cfg(test)]
        if let Some(path) = self.config_path {
            return ctx.authed_client(&hippius::ConfigFile::load(path.to_path_buf())?);
        }
        ctx.load_authed_client()
    }

    #[cfg(test)]
    pub(super) fn apply_override(
        &self,
        endpoint: hippius::sandbox::VerifiedSandboxEndpoint,
    ) -> hippius::sandbox::VerifiedSandboxEndpoint {
        match self.dial_override {
            Some(addr) => endpoint.with_test_override(addr),
            None => endpoint,
        }
    }
}

pub(super) fn build_tunnel_ticket_request(id: &dyn fmt::Display) -> Request {
    Request::to(&sandboxes::SANDBOX_TUNNEL_TICKET, [id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&EmptyBody {})
        .changes_nothing()
        .about(format!(
            "mint a single-use L4 tunnel ticket for the sandbox `{id}`"
        ))
}

pub(super) fn mint_and_connect_ws_tunnel(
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

pub(super) fn verify_connected_agent_from_client<'a>(
    ctx: &'a Context<'_>,
    id: &SandboxId,
    (owner_key, client): (SandboxOwnerKey, Client),
    (direct, timeout): (bool, Duration),
    connect: &AgentConnect<'_>,
) -> Result<SandboxAgentClient<'a>> {
    let (_, agent, _, _) =
        verify_connected_agent_full(ctx, id, (owner_key, client), (direct, timeout), connect)?;
    Ok(agent)
}

/// Refuses `doc`, the API's answer for the sandbox `id`, when it describes another sandbox or
/// names none: what a command reads from it, such as the agent's address and key, would be
/// another sandbox's.
pub(super) fn check_document_names(doc: &Value, id: &SandboxId) -> Result<()> {
    let view: SandboxView = view_of(doc);
    let answered = match view.resolved_id() {
        Some(named) if named == id.as_str() => return Ok(()),
        Some(other) => format!("with the document of the sandbox {}", phrase::quote(other)),
        None => "without a `sandbox_id`".to_owned(),
    };
    Err(Error::internal(format!(
        "the API answered for the sandbox `{id}` {answered}"
    ))
    .with_hint(format!("run `hippius sandbox get {id}` to see the answer")))
}

fn verify_connected_agent_full<'a>(
    ctx: &'a Context<'_>,
    id: &SandboxId,
    (owner_key, client): (SandboxOwnerKey, Client),
    (direct, timeout): (bool, Duration),
    connect: &AgentConnect<'_>,
) -> Result<(Value, SandboxAgentClient<'a>, SandboxOwnerKey, SandboxView)> {
    let request = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for mTLS attestation"));
    let response = map_result(ctx, ctx.send(&client, &request))?;
    let doc = response.document()?;
    check_document_names(&doc, id)?;
    let view: SandboxView = view_of(&doc);
    let hinted = |error| with_not_ready_hint(error, &view, id);
    let agent = if direct {
        let endpoint =
            verify_sandbox_attestation(&view, &owner_key.public_key_hex(), connect.roots)
                .map_err(hinted)?;
        #[cfg(test)]
        let endpoint = connect.apply_override(endpoint);
        SandboxAgentClient::new(endpoint, &owner_key, timeout)
    } else {
        let endpoint =
            verify_sandbox_tunnel_attestation(&view, &owner_key.public_key_hex(), connect.roots)
                .map_err(hinted)?;
        let id_str = id.as_str().to_owned();
        SandboxAgentClient::new_tunnel(
            endpoint,
            &owner_key,
            timeout,
            Box::new(move |deadline| mint_and_connect_ws_tunnel(ctx, &client, &id_str, deadline)),
        )
    };
    Ok((doc, agent, owner_key, view))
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
    match connect_verified_agent_full(ctx, id, opts, connect)? {
        AgentFullStep::DryRun(printed) => Ok(AgentStep::DryRun(printed)),
        AgentFullStep::Connected(boxed) => Ok(AgentStep::Connected(boxed.0)),
    }
}

fn connect_verified_agent_full<'a>(
    ctx: &'a Context<'_>,
    id: &SandboxId,
    opts: AgentOptions<'_>,
    connect: &AgentConnect<'_>,
) -> Result<AgentFullStep<'a>> {
    let client = connect.load_client(ctx)?;
    let request = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for mTLS attestation"));
    // A dry run names no value of the owner key, so it neither reads nor needs the key file.
    if ctx.dry_run() {
        return if opts.direct {
            ctx.dry_run_of(&client, &[&request])
                .map(|doc| AgentFullStep::DryRun(doc.into()))
        } else {
            let ticket_req = build_tunnel_ticket_request(&id);
            ctx.dry_run_of(&client, &[&request, &ticket_req])
                .map(|doc| AgentFullStep::DryRun(doc.into()))
        };
    }
    let owner_key = SandboxOwnerKey::load_existing(opts.owner_key_file, home_dir())?;
    let (_doc, agent, owner_key, view) = verify_connected_agent_full(
        ctx,
        id,
        (owner_key, client),
        (opts.direct, opts.timeout),
        connect,
    )?;
    Ok(AgentFullStep::Connected(Box::new((agent, owner_key, view))))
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
    let env = build_env_map(&args.env, &args.env_file)?;
    let key_file = args.owner_key_file.as_deref();
    // With no key file yet, the real run generates the key, so a dry run cannot know its
    // public half and names a placeholder rather than a key nobody will send.
    let preview_pk = if let Some(key) = SandboxOwnerKey::load_if_present(key_file, home_dir())? {
        key.public_key_hex()
    } else {
        check_new_key_parent(home_dir())?;
        OWNER_PK_PLACEHOLDER.to_owned()
    };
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
    let owner_key = SandboxOwnerKey::load_or_create_for_launch(key_file, home_dir())?;
    let owner_pk_hex = owner_key.public_key_hex();
    let request = build_create_request(args, &owner_pk_hex, &action);
    // From here a signal may end the run after the launch went out (#228), so it reports what
    // may have been done instead of ending silently, until this returns.
    let _sent = crate::interrupt::report_on_signal(
        ctx.mode(),
        launch_interrupted(args.idempotency_key.as_deref()),
    );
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
    let _waiting = crate::interrupt::report_on_signal(ctx.mode(), wait_interrupted(&launched));
    // The launch answer alone holds the one-time `netbird_setup` block; the polled documents
    // do not, so it is carried into whatever document the command prints, success or failure.
    let netbird_setup = launched.get("netbird_setup").cloned();
    let carry = |doc: &mut Value| carry_netbird_setup(doc, netbird_setup.as_ref());
    let timeout = Duration::from_secs(args.wait_timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));
    let mut ready_doc = wait_for_ready(ctx, &client, launched, timeout)
        .map_err(|err| err.with_stdout_edited(carry))?;
    carry(&mut ready_doc);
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

/// Refuses to generate the owner key under a `~/.config` that another user can write. The
/// `hippius` directory in it is held to the config directory's checks; this one is a directory
/// the person made, so it is held to [`private_dir`]'s rule, which passes the 0775 of a private
/// group. A missing one is created with mode 0700.
fn check_new_key_parent(home: Option<PathBuf>) -> Result<()> {
    let parent = home.map(|home| home.join(".config"));
    let Some((parent, metadata)) = parent.and_then(|dir| {
        let metadata = std::fs::metadata(&dir).ok()?;
        Some((dir, metadata))
    }) else {
        return Ok(());
    };
    private_dir(&metadata).map_err(|refused| key_parent_error(&parent, refused))
}

fn key_parent_error(parent: &Path, refused: Unsafe) -> Error {
    let elsewhere = "`--owner-key-file <path>` to name an Ed25519 key file elsewhere";
    // Only the owner can `chmod` a directory.
    let hint = match refused {
        Unsafe::Foreign => format!("pass {elsewhere}, or set `HOME` to your own home directory"),
        Unsafe::Writable => {
            let shown = phrase::shell_word(&parent.to_string_lossy());
            format!("run `chmod go-w {shown}`, or pass {elsewhere}")
        }
    };
    let (dir, why) = (phrase::quote(parent.display()), refused.why());
    Error::usage(
        format!(
            "the directory {dir} {why}, so hippius does not create the sandbox owner key in it"
        ),
        hint,
    )
}

fn build_create_request(args: &SandboxCreate, owner_pk_hex: &str, action: &str) -> Request {
    let body = SandboxCreateBody {
        owner_ed25519_pk: owner_pk_hex,
        template: args.template.as_deref(),
        flavor: args.flavor.as_deref(),
        region: args.region.as_deref(),
        ttl_seconds: args.ttl,
        request_netbird_setup_key: args.request_netbird_setup_key.then_some(true),
        persistent: args.persistent,
    };
    let req = Request::to(&sandboxes::SANDBOX_CREATE, [])
        .json(&body)
        .about(action);
    match args.idempotency_key.as_deref() {
        Some(key) => req.idempotency_key(key),
        None => req,
    }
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
                "the ready sandbox document has no `sandbox_id`, so the environment could not be \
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

/// Puts the launch answer's `netbird_setup` block into `doc`, the document printed after the
/// wait, unless it holds one of its own.
fn carry_netbird_setup(doc: &mut Value, netbird_setup: Option<&Value>) {
    if let (Value::Object(fields), Some(block)) = (doc, netbird_setup) {
        fields
            .entry("netbird_setup")
            .or_insert_with(|| block.clone());
    }
}

/// Prints private-network enrollment guidance to stderr notes when `--request-netbird-setup-key`
/// or `--direct` was explicitly passed on `hippius sandbox create`. The one-time setup key itself
/// is printed only in the result's `netbird_setup` block, never on stderr, and never written to a
/// file.
fn note_private_network_setup(ctx: &Context<'_>, nb: &NetbirdSetupView) {
    if nb.enrolled == Some(true) && nb.setup_key.is_none() && nb.command.is_none() {
        return;
    }
    let expiry = nb
        .expires_in
        .map_or_else(String::new, |s| format!(" (expires in {s}s)"));
    let has_key = [nb.command.as_deref(), nb.setup_key.as_deref()]
        .into_iter()
        .flatten()
        .any(|s| !s.is_empty());
    if has_key {
        ctx.note(&format!(
            "enroll this device in the account's isolated private network for `--direct` sandbox \
             access{expiry}: run `netbird up` with the one-time setup key the result holds in \
             `netbird_setup`"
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
    let kind = if args.persistent {
        "persistent confidential sandbox"
    } else {
        "confidential sandbox"
    };
    let mut action = format!(
        "launch a {kind} of flavor {} from template {}",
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

/// The hint that names the command showing where the launched sandbox `id` stands.
fn stands_hint(id: &str) -> String {
    match crate::cli::as_argument(id, SandboxId::parse) {
        Some(arg) => format!("run `hippius sandbox get {arg}` to see where the sandbox stands"),
        None => format!("run `{SANDBOX_LIST_COMMAND}` to find the new sandbox"),
    }
}

/// What a signal prints once the launch may have been sent and before its answer came: a
/// sandbox may run, and be billed, with no id to show for it. `unavailable`, as a launch whose
/// connection broke after it was sent is, and `partial`. The API deduplicates launches on the
/// `--idempotency-key`, so with a key the hint names a repeat with the same one.
fn launch_interrupted(idempotency_key: Option<&str>) -> Error {
    let hint = match idempotency_key {
        Some(key) => format!(
            "run `{SANDBOX_LIST_COMMAND}` to see whether it was launched before running the \
             command again with the same `--idempotency-key {}`, which the API deduplicates on",
            phrase::shell_word(key)
        ),
        None => format!(
            "run `{SANDBOX_LIST_COMMAND}` to see whether it was launched before running the \
             command again"
        ),
    };
    let error = Error::new(
        Failure::Unavailable,
        "the run was interrupted after the sandbox launch was sent and before its answer came, \
         so a sandbox may have been launched and billed",
    )
    .with_side_effects(SideEffects::Partial)
    .with_hint(hint);
    match idempotency_key {
        Some(key) => error.with_details(json!({ "idempotency_key": key })),
        None => error,
    }
}

/// What a signal prints once the launch was answered: the launch answer on stdout, so its id is
/// not lost, and `partial_failure`, as a wait that ends before `ready` is.
fn wait_interrupted(launched: &Value) -> Error {
    let view: SandboxView = view_of(launched);
    let (named, hint) = view.resolved_id().map_or_else(
        || {
            let list = format!("run `{SANDBOX_LIST_COMMAND}` to find the new sandbox");
            ("a sandbox".to_owned(), list)
        },
        |id| {
            (
                format!("the sandbox {}", phrase::quote(id)),
                stands_hint(id),
            )
        },
    );
    Error::new(
        Failure::PartialFailure,
        format!(
            "the run was interrupted after it launched {named}, which runs and is billed until it \
             expires or is deleted"
        ),
    )
    .with_hint(hint)
    .after_write(launched.clone())
}

pub(super) fn wait_for_ready(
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
    let hint = stands_hint(&id);
    if matches!(sandbox_state(&launched), SandboxTurn::Waiting) {
        if let Err(rule) = SandboxId::parse(&id) {
            return Err(Error::internal(format!(
                "the launch answer names {named}, which `hippius` cannot poll: {rule}"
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
        Some(SandboxStatus::Paused) => SandboxTurn::Ended("paused", err),
        Some(
            SandboxStatus::Starting
            | SandboxStatus::Provisioning
            | SandboxStatus::Suspended
            | SandboxStatus::Other(_),
        )
        | None => SandboxTurn::Waiting,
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
    let env = build_env_map(&args.env, &args.env_file)?;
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
    let (agent, owner_key, view) = match connect_verified_agent_full(ctx, id, opts, connect)? {
        AgentFullStep::DryRun(printed) => return Ok(printed),
        AgentFullStep::Connected(boxed) => *boxed,
    };
    if args.detach {
        return jobs::exec_detach(
            ctx,
            &agent,
            id,
            (&cmd_exe, &cmd_args),
            (args.cwd.as_deref(), &env),
        );
    }
    let req = AgentExecRequest {
        exec_id: None,
        cmd: &cmd_exe,
        args: &cmd_args,
        cwd: args.cwd.as_deref(),
        env: &env,
        stdin_b64: None,
        timeout_s: Some(timeout_secs),
        max_output_bytes: None,
    };
    ctx.mark_written();
    // Ending this run does not end the command: the agent runs it until it exits or its timeout
    // ends it (#234), so a signal says so instead of ending the run silently. Disarmed once the
    // answer is in, so a signal while the receipt is written ends the run the default way.
    let running =
        crate::interrupt::report_on_signal(ctx.mode(), exec_interrupted(id, timeout_secs));
    let result = agent.exec(&req, &mut noop_sink, &mut noop_sink);
    drop(running);
    let result = result?;
    if let Some(receipt_path) = args.receipt_out.as_deref() {
        let mut full_argv = Vec::with_capacity(1 + cmd_args.len());
        full_argv.push(cmd_exe);
        full_argv.extend(cmd_args);
        let written = receipt::write_exec_receipt(
            receipt_path,
            (id, &view),
            (&full_argv, args.cwd.as_deref()),
            &result,
            &owner_key,
        );
        if let Err(lost) = written {
            return Err(receipt_failure(ctx, id, &result, &lost));
        }
    }
    finish_exec(ctx, id, &result)
}

/// What a signal prints while a foreground command runs in the sandbox `id` (#234). The agent
/// does not stop a command whose caller went away, and `hippius` knows no agent route that stops
/// it by an id (`POST /v1/exec/{exec_id}/cancel` in the library is unconfirmed on a live agent),
/// so this claims nothing about the command beyond that it may still run, and names the commands
/// that find and stop it; it sends none of them, since stopping a process is the caller's call.
fn exec_interrupted(id: &SandboxId, timeout_secs: u64) -> Error {
    Error::new(
        Failure::Unavailable,
        format!(
            "the run was interrupted while the command ran in the sandbox `{id}`, which may still \
             be running it until it exits or its timeout of {} ends it",
            phrase::count(timeout_secs, "second")
        ),
    )
    .with_side_effects(SideEffects::Partial)
    .with_hint(format!(
        "run `hippius sandbox exec {id} -- ps -eo pid,etime,args` to find the command, then \
         `hippius sandbox exec {id} -- kill <pid>` to stop it"
    ))
    .with_details(json!({ "sandbox_id": id.as_str(), "timeout_s": timeout_secs }))
}

/// The exec document of `result`, printed on success and kept in `error.details` or on stdout
/// on a failure.
fn exec_document(result: &AgentExecResult) -> Value {
    json!({
        "exit_code": result.exit_code,
        "signal": result.signal,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "duration_ms": result.duration_ms,
        "stdout": String::from_utf8_lossy(&result.stdout),
        "stderr": String::from_utf8_lossy(&result.stderr),
        "stdout_b64": to_b64(&result.stdout),
        "stderr_b64": to_b64(&result.stderr),
    })
}

/// The failure of an exec whose command ran but whose `--receipt-out` receipt could not be
/// signed or written: `partial_failure`, with the result printed first so a command that already
/// ran is not run again for it (tenet 3). JSON mode prints the exec document on stdout; text mode
/// prints the command's own stdout, as a successful exec does. `details` holds the receipt's
/// error.
fn receipt_failure(
    ctx: &Context<'_>,
    id: &SandboxId,
    result: &AgentExecResult,
    lost: &Error,
) -> Error {
    let failure = Error::new(
        Failure::PartialFailure,
        format!(
            "the command in the sandbox `{id}` ran, but its execution receipt was not written: {}",
            lost.message()
        ),
    )
    .with_hint(
        "use the result printed on stdout rather than run the command again; to get a receipt, \
         pass `--receipt-out` a new file in a directory you can write, and make sure the output \
         is not truncated",
    )
    .with_details(json!({"receipt_error": lost.to_json()["error"]}));
    match ctx.mode() {
        output::Mode::Json => failure.after_write(exec_document(result)),
        output::Mode::Text => output::flush_text_stdout_before_failure(
            ctx.mode(),
            &String::from_utf8_lossy(&result.stdout),
            failure.with_side_effects(SideEffects::Partial),
        ),
    }
}

fn finish_exec(ctx: &Context<'_>, id: &SandboxId, result: &AgentExecResult) -> Result<Printed> {
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let doc = exec_document(result);
    note_guest_stderr(ctx, &stderr);
    if result.truncated {
        ctx.run_warning(&format!(
            "the command output from the sandbox `{id}` exceeded the capture limit and was \
             truncated; redirect large output to a file inside the sandbox and download it with \
             `hippius sandbox cp`"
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
    let client = connect.load_client(ctx)?;
    let get_req = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for mTLS attestation"));
    let action = format!("delete {} in the sandbox `{id}`", phrase::quote(&args.path));
    let ticket_req = build_tunnel_ticket_request(&id);
    let plan = if args.direct {
        WritePlan::new(&[], &get_req)
    } else {
        WritePlan::new(&[&get_req], &ticket_req)
    };
    let checked = match ctx.check_write(&client, &plan)? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let owner_key = SandboxOwnerKey::load_existing(args.owner_key_file.as_deref(), home_dir())?;
    let _confirmed = ctx.confirm_write(
        checked,
        &action,
        Some("the file is removed from the sandbox's disk and cannot be restored"),
    )?;
    let agent = verify_connected_agent_from_client(
        ctx,
        id,
        (owner_key, client),
        (args.direct, ctx.request_timeout()),
        connect,
    )?;
    ctx.mark_written();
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
    map_result(ctx, print_body(ctx, &client, &request, gate)).map_err(|err| {
        if err.code() == Code::Conflict && err.hint().is_none() {
            err.with_hint(format!(
                "run `hippius sandbox get {id}` to see its status; a sandbox that has stopped \
                 cannot be extended, so run `hippius sandbox create` to launch a new one"
            ))
        } else {
            err
        }
    })
}

fn stop_sandbox(ctx: &Context<'_>, args: &SandboxStop) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &args.sandbox.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX_STOP, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&EmptyBody {})
        .about(format!("pause the sandbox `{id}`"));
    let request = match args.idempotency_key.as_deref() {
        Some(key) => request.idempotency_key(key),
        None => request,
    };
    let gate = Gate::Confirm {
        consequence: Some(
            "running processes inside the sandbox stop while its encrypted disk is retained",
        ),
    };
    map_result(ctx, print_body(ctx, &client, &request, gate))
        .map_err(|err| not_persistent_stop_error(err, id))
}

/// Rewords the API's refusal of a stop of a sandbox that is not persistent: only a persistent
/// sandbox keeps a disk to pause with, so the message says that this one has none. The live API
/// (2026-12-17) answers 409 `{"error": "sandbox_not_persistent", "code":
/// "sandbox_not_persistent", "detail": "Only persistent sandboxes can be paused..."}`; the slug
/// is matched in `error` or `code`, whatever the status that carries it.
fn not_persistent_stop_error(error: Error, id: &SandboxId) -> Error {
    let said = error
        .details()
        .is_some_and(|details| view_of::<compute::Refusal>(details).is("sandbox_not_persistent"));
    if !said {
        return error;
    }
    error
        .with_message(format!(
            "cannot pause the sandbox `{id}`: it is not persistent, so it has no disk to keep \
             while paused"
        ))
        .with_hint(format!(
            "end it with `hippius sandbox delete {id} --yes`, or launch a sandbox that can be \
             paused and resumed with `hippius sandbox create --persistent`"
        ))
}

fn start_sandbox(ctx: &Context<'_>, args: &SandboxStart) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &args.sandbox.sandbox_id;
    let action = format!("resume the paused persistent sandbox `{id}`");
    let request = Request::to(&sandboxes::SANDBOX_START, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .json(&EmptyBody {})
        .about(&action);
    let request = match args.idempotency_key.as_deref() {
        Some(key) => request.idempotency_key(key),
        None => request,
    };
    let checked = match ctx.check_write(&client, &WritePlan::new(&[], &request))? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let confirmed = ctx.confirm_write(
        checked,
        &action,
        Some("per-second VM billing resumes once the sandbox reaches `ready`"),
    )?;
    let response = map_result(ctx, ctx.send_confirmed(&client, &request, &confirmed))?;
    let started = response.document()?;
    if args.no_wait {
        return Ok(Printed::Document(started));
    }
    check_document_names(&started, id).map_err(|err| err.after_write(started.clone()))?;
    let timeout = Duration::from_secs(args.wait_timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));
    let ready_doc = wait_for_ready(ctx, &client, started, timeout)?;
    Ok(Printed::Document(ready_doc))
}

fn delete(ctx: &Context<'_>, args: &SandboxDelete) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let id = &args.sandbox.sandbox_id;
    let request = Request::to(&sandboxes::SANDBOX_DELETE, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("destroy the sandbox `{id}` and erase its disk"));
    let request = match args.idempotency_key.as_deref() {
        Some(key) => request.idempotency_key(key),
        None => request,
    };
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
    } else if error.code() == Code::RateLimited && slug.is("trial_daily_account_limit") {
        // A quota over a rolling 24 hours, not a burst limit: a retry soon meets the same
        // refusal. A launch that failed counts, and the list shows it too.
        error.not_retryable().with_hint(
            "the promo-trial sandbox launch limit, 3 in any 24 hours, is reached; add funds to the \
             balance in the console to launch more now, or launch again 24 hours after the oldest \
             of the last 3 launches (`created_at` in `hippius sandbox list`)",
        )
    } else {
        error
    }
}

/// Adds a hint to a refusal of a sandbox that is not `ready`, which no retry fixes: one that
/// names how to resume a paused sandbox, wait for a starting one, or find or launch another.
fn with_not_ready_hint(error: Error, view: &SandboxView, id: &SandboxId) -> Error {
    let hint = match view.status {
        Some(SandboxStatus::Ready) => return error,
        Some(SandboxStatus::Paused) => {
            format!("run `hippius sandbox start {id} --yes` to resume the paused sandbox")
        }
        Some(SandboxStatus::Stopped | SandboxStatus::Stopping | SandboxStatus::Failed) => format!(
            "run `{SANDBOX_LIST_COMMAND} --status ready` to find a ready sandbox, or `hippius \
             sandbox create` to launch a new one; this one has ended"
        ),
        Some(
            SandboxStatus::Starting
            | SandboxStatus::Provisioning
            | SandboxStatus::Suspended
            | SandboxStatus::Other(_),
        )
        | None => format!(
            "wait until `hippius sandbox get {id}` shows the status `ready`, then run the command \
             again"
        ),
    };
    error.with_hint(hint)
}

/// The environment of `--env` and of the files `--env-file` names. A name given twice is refused,
/// wherever the two are, so neither flag overrides the other.
fn build_env_map(
    pairs: &[(String, String)],
    files: &[PathBuf],
) -> Result<BTreeMap<String, String>> {
    let mut pairs = pairs.to_vec();
    for file in files {
        let entries = hippius::load_env_file(file, "--env-file")?;
        let entries = entries.into_iter();
        pairs.extend(entries.map(|(key, mut value)| (key, std::mem::take(&mut *value))));
    }
    if pairs.len() > MAX_ENV_ENTRIES {
        return Err(Error::usage(
            format!(
                "`--env` and `--env-file` give {} environment entries, and a sandbox accepts at \
                 most {MAX_ENV_ENTRIES}",
                pairs.len()
            ),
            format!("pass at most {MAX_ENV_ENTRIES} environment entries"),
        ));
    }
    let mut env = BTreeMap::new();
    let mut total_bytes = 0_usize;
    for (key, value) in pairs {
        if env.contains_key(&key) {
            return Err(Error::usage(
                format!("the environment variable `{key}` is given more than once"),
                format!("give `{key}` once, in `--env` or in one `--env-file`"),
            ));
        }
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if total_bytes > MAX_ENV_BYTES {
            return Err(Error::usage(
                format!(
                    "the environment entries exceed `{MAX_ENV_BYTES}` bytes in total, the most \
                     the sandbox agent accepts"
                ),
                "shorten the values, or copy large inputs as a file with `hippius sandbox cp`",
            ));
        }
        env.insert(key, value);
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
            "pass a non-empty command after `--`, or copy a script into the sandbox with `hippius \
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

    #[test]
    fn a_key_parent_is_told_to_chmod_only_by_its_owner() {
        let dir = Path::new("/home/a b/.config");
        let hint = |refused| key_parent_error(dir, refused).hint().unwrap().to_owned();
        assert!(
            hint(Unsafe::Writable).starts_with("run `chmod go-w '/home/a b/.config'`, or pass")
        );
        assert!(hint(Unsafe::Foreign).starts_with("pass `--owner-key-file <path>`"));
    }

    fn test_ctx() -> (crate::cli::Cli, crate::output::Terminal, Vec<String>) {
        let cli = crate::cli::Cli::try_parse_from(["hippius", "version"]).unwrap();
        let terminal = crate::output::Terminal::detect();
        (cli, terminal, Vec::new())
    }

    #[test]
    fn env_and_cmd_validators_enforce_bounds_and_reject_duplicates() {
        let too_many: Vec<(String, String)> = (0..65)
            .map(|i| (format!("K_{i}"), "1".to_owned()))
            .collect();
        assert_eq!(
            build_env_map(&too_many, &[]).unwrap_err().code(),
            Code::Usage
        );

        let dup = vec![
            ("FOO".to_owned(), "1".to_owned()),
            ("FOO".to_owned(), "2".to_owned()),
        ];
        let dup_err = build_env_map(&dup, &[]).unwrap_err();
        assert!(dup_err.message().contains("`FOO` is given more than once"));

        let huge = vec![("BIG".to_owned(), "x".repeat(MAX_ENV_BYTES))];
        assert_eq!(build_env_map(&huge, &[]).unwrap_err().code(), Code::Usage);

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
            sandbox_state(&json!({"status": "paused", "error": ""})),
            SandboxTurn::Ended("paused", None)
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
                .contains("hippius sandbox create --yes")
        );

        let runway = Error::new(Failure::PaymentRequired, "low balance")
            .with_details(json!({"code": "compute_runway"}));
        let mapped_rw = map_sandbox_error(&ctx, runway);
        assert!(
            mapped_rw
                .hint()
                .unwrap()
                .contains("hippius billing summary")
        );

        let other = Error::new(Failure::NotFound, "missing");
        assert!(map_sandbox_error(&ctx, other).hint().is_none());

        // The promo-trial daily launch cap is a quota: never retryable, and the hint says so.
        let trial = Error::new(Failure::RateLimited, "daily cap").with_details(
            json!({"code": "trial_daily_account_limit", "error": "Promo-trial daily launch limit (3) reached for this account.", "limit": 3}),
        );
        let mapped_trial = map_sandbox_error(&ctx, trial);
        assert_eq!(mapped_trial.code(), Code::RateLimited);
        assert!(!mapped_trial.is_retryable());
        let trial_hint = mapped_trial.hint().unwrap();
        assert!(
            trial_hint.contains("24 hours after the oldest"),
            "{trial_hint}"
        );
        assert!(!trial_hint.contains("midnight"), "{trial_hint}");
        assert!(!trial_hint.contains("wait a minute"));
        let burst = Error::new(Failure::RateLimited, "slow down")
            .with_details(json!({"code": "throttled"}));
        assert!(map_sandbox_error(&ctx, burst).hint().is_none());
    }

    #[test]
    fn a_sandbox_that_is_not_ready_gets_a_hint_by_its_status() {
        let id = SandboxId::parse(SANDBOX_ID_STAND_IN).unwrap();
        let hint_of = |status: &str| {
            let view: SandboxView = view_of(&json!({"status": status}));
            with_not_ready_hint(Error::new(Failure::Validation, "not ready"), &view, &id)
                .hint()
                .map(str::to_owned)
        };
        assert_eq!(hint_of("ready"), None);
        assert!(hint_of("paused").unwrap().contains("hippius sandbox start"));
        for ended in ["stopped", "stopping", "failed"] {
            let hint = hint_of(ended).unwrap();
            assert!(
                hint.contains("hippius sandbox list --status ready"),
                "{hint}"
            );
            assert!(hint.contains("hippius sandbox create"), "{hint}");
        }
        for waiting in ["starting", "provisioning", "suspended", "booting"] {
            assert!(hint_of(waiting).unwrap().contains("hippius sandbox get"));
        }
        let no_status: SandboxView = view_of(&json!({}));
        assert!(
            with_not_ready_hint(Error::new(Failure::Validation, "x"), &no_status, &id)
                .hint()
                .unwrap()
                .contains("shows the status `ready`")
        );
    }

    #[test]
    fn the_launch_netbird_setup_block_is_carried_into_the_printed_document() {
        let block = json!({"setup_key": "NB-KEY", "expires_in": 600});
        let mut ready = json!({"sandbox_id": "sbx_1", "status": "ready"});
        carry_netbird_setup(&mut ready, Some(&block));
        assert_eq!(ready["netbird_setup"], block);
        // A document with its own block keeps it; nothing to carry changes nothing.
        let mut own = json!({"netbird_setup": {"enrolled": true}});
        carry_netbird_setup(&mut own, Some(&block));
        assert_eq!(own["netbird_setup"], json!({"enrolled": true}));
        let mut plain = json!({"status": "ready"});
        carry_netbird_setup(&mut plain, None);
        assert_eq!(plain, json!({"status": "ready"}));
        let mut not_object = json!("ready");
        carry_netbird_setup(&mut not_object, Some(&block));
        assert_eq!(not_object, json!("ready"));
    }

    /// The failures a signal prints after the launch went out (#228): `partial`, never
    /// retryable, and a hint that checks before launching again.
    #[test]
    fn an_interrupted_launch_reports_what_may_have_been_done() {
        let sent = launch_interrupted(Some("idem-1"));
        assert_eq!(sent.code(), Code::Unavailable);
        assert!(matches!(sent.side_effects(), SideEffects::Partial));
        assert!(!sent.is_retryable());
        assert!(sent.stdout().is_none());
        assert_eq!(sent.details(), Some(&json!({"idempotency_key": "idem-1"})));
        let hint = sent.hint().unwrap();
        assert!(
            hint.starts_with("run `hippius sandbox list` to see whether"),
            "{hint}"
        );
        assert!(hint.contains("`--idempotency-key idem-1`"), "{hint}");
        let keyless = launch_interrupted(None);
        assert_eq!(keyless.details(), None);
        assert!(!keyless.hint().unwrap().contains("--idempotency-key"));

        let launched = json!({"sandbox_id": "sbx_0123456789abcdef01234567", "status": "pending"});
        let waiting = wait_interrupted(&launched);
        assert_eq!(waiting.code(), Code::PartialFailure);
        assert!(matches!(waiting.side_effects(), SideEffects::Partial));
        assert_eq!(waiting.stdout(), Some(&launched));
        assert!(waiting.message().contains("`sbx_0123456789abcdef01234567`"));
        assert_eq!(
            waiting.hint(),
            Some(
                "run `hippius sandbox get sbx_0123456789abcdef01234567` to see where the sandbox stands"
            )
        );
        // An answer with no id still goes to stdout, and the hint lists the sandboxes.
        let no_id = wait_interrupted(&json!({"status": "pending"}));
        assert!(no_id.message().contains("launched a sandbox,"));
        assert_eq!(
            no_id.hint(),
            Some("run `hippius sandbox list` to find the new sandbox")
        );
    }

    /// Ctrl-C on a foreground exec (#234): the run says the command may still be running, with
    /// its timeout, and names the two commands that find and stop it, both of which parse.
    #[test]
    fn issue_234_an_interrupted_exec_says_the_command_may_still_run() {
        let id = SandboxId::parse("sbx_0123456789abcdef01234567").unwrap();
        let interrupted = exec_interrupted(&id, 90);
        assert_eq!(interrupted.code(), Code::Unavailable);
        assert!(matches!(interrupted.side_effects(), SideEffects::Partial));
        assert!(!interrupted.is_retryable());
        assert!(interrupted.stdout().is_none());
        assert_eq!(
            interrupted.message(),
            "the run was interrupted while the command ran in the sandbox \
             `sbx_0123456789abcdef01234567`, which may still be running it until it exits or its \
             timeout of 90 seconds ends it"
        );
        assert_eq!(
            interrupted.details(),
            Some(&json!({"sandbox_id": "sbx_0123456789abcdef01234567", "timeout_s": 90}))
        );
        let hint = interrupted.hint().unwrap();
        assert_eq!(
            hint,
            "run `hippius sandbox exec sbx_0123456789abcdef01234567 -- ps -eo pid,etime,args` to \
             find the command, then `hippius sandbox exec sbx_0123456789abcdef01234567 -- kill \
             <pid>` to stop it"
        );
        for command in hint.split('`').skip(1).step_by(2) {
            let words = command.replace("<pid>", "4242");
            let parsed = crate::cli::Cli::try_parse_from(words.split(' '));
            assert!(parsed.is_ok(), "{command}: {parsed:?}");
        }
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
            std::env::temp_dir().join("hippius-sandbox-wait-nonexistent.toml"),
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
        let dir = std::env::temp_dir().join(format!("hippius-sbx-mtls-{}", std::process::id()));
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
                16,
                move |first_line, body| {
                    let n = req_count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 12 {
                        let body = r#"{"error":"agent write failed"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if n == 14 {
                        let body = r#"{"error":"secrets failed"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if n == 15 {
                        let body = "[]";
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    if first_line.starts_with("POST /v1/exec HTTP/1.1") {
                        // A download first resolves and stats its path (agent req #10, #11).
                        let cmd = serde_json::from_slice::<Value>(body).unwrap()["cmd"].clone();
                        let out: &[u8] = match cmd.as_str() {
                            Some("realpath") => b"/workspace/out.bin\n",
                            Some("stat") => b"16:regular file\n",
                            _ => b"ok\n",
                        };
                        let l1 =
                            format!("{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n", to_b64(out));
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
                &crate::cli::Cli::try_parse_from(["hippius", "version"])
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
        let cli_yes = crate::cli::Cli::try_parse_from(["hippius", "--yes", "version"]).unwrap();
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
            env_file: Vec::new(),
            idempotency_key: Some("idem-create-1".to_owned()),
            wait: false,
            no_wait: false,
            wait_timeout: Some(5),
            owner_key_file: Some(owner_key_path.clone()),
            direct: true,
            request_netbird_setup_key: false,
            persistent: false,
        };
        assert!(create_with_connect(&ctx_yes, &create_args, &connect).is_ok());
        drop(crate::interrupt::take_armed_here());

        // 2. exec_with_connect (--direct) with --shell + --receipt-out (agent req #2)
        let receipt_path = dir.join("exec-receipt.json");
        let id = SandboxId::parse("sbx_99").unwrap();
        let exec_args = SandboxExec {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            shell: true,
            detach: false,
            receipt_out: Some(receipt_path.clone()),
            direct: true,
            cwd: Some("/workspace".to_owned()),
            timeout: Some(10),
            env: Vec::new(),
            env_file: Vec::new(),
            owner_key_file: Some(owner_key_path.clone()),
            cmd: vec!["echo".to_owned(), "ok".to_owned()],
        };
        assert!(exec_with_connect(&ctx_yes, &exec_args, &connect).is_ok());
        assert!(receipt_path.exists());
        // A signal during the command reports it may still run (#234), and the report is
        // disarmed before the run returns.
        assert_eq!(
            crate::interrupt::take_armed_here(),
            [Some(exec_interrupted(&id, 10).message().to_owned()), None]
        );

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

        // 5. cp upload of exactly one chunk, via a part file and `mv` (agent req #5, #6)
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

        // 6. cp upload of one chunk + 1 byte: 2 chunks and `mv` (agent req #7, #8, #9)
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

        // 7. cp download (--direct) (agent req #10, #11, #12)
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

        // 8. cp upload error (agent req #13 -> 500, then the part file's `rm` #14)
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
            Code::Internal
        );

        // 9. deliver_create_env attestation error & push_secrets error (agent req #15 -> 500)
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
            Code::Internal
        );

        // 10. ls_with_connect non-object JSON array response (agent req #16 -> [])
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

        // A source whose first read fails is a usage error, with nothing sent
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

        let cli_dry = crate::cli::Cli::try_parse_from(["hippius", "--dry-run", "version"]).unwrap();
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
        let dir = std::env::temp_dir().join(format!("hippius-sbx-ws-{}", std::process::id()));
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
                6,
                move |first_line, _body| {
                    let n = req_count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 5 {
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
            hippius::sandbox::test_support::spawn_mock_ws_tunnel_bridge(agent_addr, "tkt_cli_", 6);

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
        // 3. cp 2-chunk upload: SANDBOX -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_2, tkt_3 for
        //    the chunks and tkt_4 for the `mv` of the part file
        // 4. ls_with_connect malformed ticket body: SANDBOX -> ready_str, SANDBOX_TUNNEL_TICKET -> "{}"
        // 5. create_with_connect push_secrets 500: SANDBOX_CREATE -> ready_str, SANDBOX_TUNNEL_TICKET -> tkt_5
        let responses = vec![
            ready_str.clone(),
            mk_tkt(0),
            ready_str.clone(),
            mk_tkt(1),
            ready_str.clone(),
            mk_tkt(2),
            mk_tkt(3),
            mk_tkt(4),
            ready_str.clone(),
            "{}".to_owned(),
            ready_str,
            mk_tkt(5),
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
        let cli_yes = crate::cli::Cli::try_parse_from(["hippius", "--yes", "version"]).unwrap();
        let ctx_yes = Context::new(
            &cli_yes.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );
        let cli_dry = crate::cli::Cli::try_parse_from(["hippius", "--dry-run", "version"]).unwrap();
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
            env_file: Vec::new(),
            idempotency_key: None,
            wait: false,
            no_wait: false,
            wait_timeout: Some(5),
            owner_key_file: Some(owner_key_path.clone()),
            direct: false,
            request_netbird_setup_key: false,
            persistent: false,
        };
        assert!(create_with_connect(&ctx_dry, &create_args, &connect).is_ok());
        assert!(create_with_connect(&ctx_yes, &create_args, &connect).is_ok());

        let id = SandboxId::parse("sbx_ws_1").unwrap();
        let exec_args = SandboxExec {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            shell: false,
            detach: false,
            receipt_out: None,
            direct: false,
            cwd: None,
            timeout: Some(10),
            env: Vec::new(),
            env_file: Vec::new(),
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
            Code::Internal
        );

        ctrl_handle.join().unwrap();
        ws_handle.join().unwrap();
        agent_handle.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises detached jobs, port forwarding, offline receipt verification, and cp too_large fallback"
    )]
    fn detached_jobs_port_forward_verify_receipt_and_cp_too_large_run_end_to_end() {
        use std::io::{Read as _, Write as _};
        use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
        use std::os::unix::fs::PermissionsExt as _;

        use crate::cli::{
            SandboxForward, SandboxJobGet, SandboxJobId, SandboxJobLogs, SandboxJobs,
            SandboxJobsList, SandboxVerifyReceipt,
        };
        use crate::commands::compute::app_engine::test_support::AttestedEnv;

        let att_env = AttestedEnv::new("sandbox-lot2");
        let dir = std::env::temp_dir().join(format!("hippius-sbx-lot2-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = dir.canonicalize().unwrap();

        let owner_seed = [0x77_u8; 32];
        let owner_key_path = dir.join("owner.key");
        std::fs::write(&owner_key_path, format!("{}\n", hex_lower(&owner_seed))).unwrap();
        std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = SandboxOwnerKey::load(&owner_key_path, "--owner-key-file").unwrap();

        let agent_key = SandboxOwnerKey::generate().unwrap();
        let step = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let step_srv = std::sync::Arc::clone(&step);
        let (agent_addr, agent_spki, agent_handle) =
            hippius::sandbox::test_support::spawn_mock_agent(
                &agent_key,
                27,
                move |_first_line, body| {
                    let n = step_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 26 {
                        // The production agent sends a numeric `signal` when `--timeout` kills
                        // the command.
                        let killed = "{\"type\":\"done\",\"exit_code\":null,\"signal\":15,\"timed_out\":true,\"duration_ms\":2000}\n";
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{killed}",
                            killed.len()
                        );
                    }
                    if (18..=23).contains(&n) {
                        let err = r#"{"error":"agent 500"}"#;
                        return format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                            err.len()
                        );
                    }
                    if n == 24 || n == 25 {
                        let trunc = "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"truncated\":true,\"duration_ms\":1}\n";
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{trunc}",
                            trunc.len()
                        );
                    }
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let (code, out): (i64, Vec<u8>) = match n {
                        // 1, 4: exec --detach non-zero / jobs list fail
                        1 | 4 => (1, Vec::new()),
                        // 2: exec --detach invalid pid
                        2 => (0, b"not-a-pid\n".to_vec()),
                        // 3: jobs list ok
                        3 => (
                            0,
                            b"job_12345\t1234\t1\t\t0\t2026-12-13T10:00:00Z\t5\t0\t{\"cmd\":[\"sleep\",\"10\"],\"cwd\":\"/workspace\"}\n".to_vec(),
                        ),
                        // 5: jobs get ok
                        5 => (
                            0,
                            b"job_12345\t1234\t0\t0\t0\t2026-12-13T10:00:00Z\t5\t0\t{\"cmd\":[\"true\"],\"cwd\":\"/workspace\"}\n".to_vec(),
                        ),
                        // 6, 10, 13: jobs get / logs / kill 404
                        6 | 10 | 13 => (44, Vec::new()),
                        // 7, 11, 14: jobs get / logs / kill fail
                        7 | 11 | 14 => (2, Vec::new()),
                        // 8: jobs logs json ok
                        8 => (0, b"line1\nline2\n".to_vec()),
                        // 9: jobs logs text --stderr ok
                        9 => (0, b"errline\n".to_vec()),
                        // 12: jobs kill ok
                        12 => (0, b"1234\t0\n".to_vec()),
                        // 15: forward conn #3 (HTTP GET -> 200 OK)
                        15 => (
                            0,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                .to_vec(),
                        ),
                        // 16: forward conn #4 (chunked HTTP POST, guest port closed -> 502)
                        16 => (111, Vec::new()),
                        // 17: forward conn #5 (raw non-HTTP TCP echo)
                        17 => {
                            let _ = req;
                            (0, b"PONG".to_vec())
                        }
                        _ => (0, b"1234\n".to_vec()),
                    };
                    let l1 = format!(
                        "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                        to_b64(&out)
                    );
                    let l2 = format!(
                        "{{\"type\":\"done\",\"exit_code\":{code},\"timed_out\":false,\"duration_ms\":2}}\n"
                    );
                    let payload = format!("{l1}{l2}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    )
                },
            );
        // The cp downloads run on their own mock agent, so its request count is exact: realpath,
        // stat, a `413` read and one `dd` for the large file; realpath, stat and a `404` read for
        // the missing one; realpath alone for the symlink; realpath, stat and one `dd` for the
        // file over 16 MiB.
        let agent_key_cp = SandboxOwnerKey::generate().unwrap();
        let cp_req_seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cp_req_srv = std::sync::Arc::clone(&cp_req_seq);
        let (cp_addr, cp_spki, cp_handle) = hippius::sandbox::test_support::spawn_mock_agent(
            &agent_key_cp,
            11,
            move |first_line, body| {
                let k = cp_req_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if first_line.starts_with("POST /v1/files/read HTTP/1.1") {
                    if k == 6 {
                        let nf = r#"{"error":"missing"}"#;
                        return format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{nf}",
                            nf.len()
                        );
                    }
                    // No `too_large` slug: the status alone sends the download to chunks.
                    let err = r#"{"error":"payload rejected"}"#;
                    return format!(
                        "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                        err.len()
                    );
                }
                let req: Value = serde_json::from_slice(body).unwrap();
                // `realpath -e -- <path>` resolves a path to itself, but `link.bin` to a file
                // outside the allowed roots.
                let resolved = match req["args"][2].as_str().unwrap_or_default() {
                    "/workspace/link.bin" => "/etc/passwd\n".to_owned(),
                    path => format!("{path}\n"),
                };
                let huge = String::from_utf8_lossy(body).contains("/workspace/huge.bin");
                let out: &[u8] = match req["cmd"].as_str().unwrap_or_default() {
                    "realpath" => resolved.as_bytes(),
                    "stat" if huge => b"16777217:regular file\n",
                    "stat" => b"6:regular file\n",
                    _ => b"chunk!",
                };
                let l1 = format!("{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n", to_b64(out));
                let l2 =
                    "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":1}\n";
                let payload = format!("{l1}{l2}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            },
        );

        let mk_ready_str = |ak: &SandboxOwnerKey, spki: [u8; 32]| {
            let vm_id = "vm-lot2-1";
            let kem_pk = [0x44_u8; 32];
            let nonce = [0x55_u8; 32];
            let rd = hippius::sandbox::compute_sandbox_report_data(
                vm_id,
                &ak.public_key_bytes(),
                &spki,
                &kem_pk,
                &nonce,
            )
            .unwrap();
            let report = att_env.sign_report(rd);
            let cmdline = format!(
                "hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
                owner.public_key_hex(),
                hex_lower(&nonce)
            );
            json!({
                "sandbox_id": "sbx_lot2",
                "vm_id": vm_id,
                "status": "ready",
                "owner_ed25519_pk": owner.public_key_hex(),
                "wt0_ip": "100.64.0.10",
                "agent_endpoint": "https://100.64.0.10:8443",
                "attestation": {
                    "verified": true,
                    "product": "Genoa",
                    "measurement": hex_lower(&att_env.measurement),
                    "agent_ed25519_pk": ak.public_key_hex(),
                    "ratls_spki_sha256": hex_lower(&spki),
                    "secrets_kem_pk_b64": to_b64(&kem_pk),
                    "snp_report_b64": to_b64(&report),
                    "vcek_cert_b64": to_b64(&att_env.vcek_der),
                    "measured_cmdline": cmdline,
                }
            })
            .to_string()
        };

        let ready_main = mk_ready_str(&agent_key, agent_spki);
        let ready_cp = mk_ready_str(&agent_key_cp, cp_spki);
        // 25 control-plane GETs on main (16 + 9 error-branch calls; a forward whose port is in
        // use fails before its GET) + 4 on cp
        let mut ctrl_replies = vec![ready_main; 25];
        ctrl_replies.extend(vec![ready_cp; 4]);
        let (ctrl_port, ctrl_handle) = spawn_mock_control_plane(ctrl_replies);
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
        let terminal = crate::output::Terminal::detect();
        let words: Vec<String> = Vec::new();
        let cli_yes = crate::cli::Cli::try_parse_from(["hippius", "--yes", "version"]).unwrap();
        let ctx_yes = Context::new(
            &cli_yes.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Always,
        );
        let ctx_text = Context::new(
            &cli_yes.global,
            &terminal,
            crate::output::Mode::Text,
            &words,
            crate::spec::Asks::Always,
        );
        let cli_no = crate::cli::Cli::try_parse_from(["hippius", "--no-input", "version"]).unwrap();
        let ctx_no = Context::new(
            &cli_no.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Always,
        );
        let cli_dry = crate::cli::Cli::try_parse_from(["hippius", "--dry-run", "version"]).unwrap();
        let ctx_dry = Context::new(
            &cli_dry.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Always,
        );

        let id = SandboxId::parse("sbx_lot2").unwrap();
        let jid = SandboxJobId::parse("job_12345").unwrap();

        // 0..=2: exec --detach (ok, non-zero, invalid pid)
        let detach_args = SandboxExec {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            cwd: Some("/workspace".to_owned()),
            env: Vec::new(),
            env_file: Vec::new(),
            timeout: None,
            shell: false,
            detach: true,
            receipt_out: None,
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
            cmd: vec!["sleep".to_owned(), "10".to_owned()],
        };
        let det_doc = printed_doc(exec_with_connect(&ctx_yes, &detach_args, &connect).unwrap());
        assert_eq!(det_doc["pid"], json!(1234));
        assert_eq!(det_doc["status"], json!("running"));
        assert_eq!(
            exec_with_connect(&ctx_yes, &detach_args, &connect)
                .unwrap_err()
                .code(),
            Code::Validation
        );
        assert_eq!(
            exec_with_connect(&ctx_yes, &detach_args, &connect)
                .unwrap_err()
                .code(),
            Code::Internal
        );

        // 3..=4: jobs list (dry-run, ok, fail)
        let list_cmd = SandboxJobs::List(SandboxJobsList {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        });
        assert!(jobs::run_with_connect(&ctx_dry, &list_cmd, &connect).is_ok());
        assert!(jobs::run_with_connect(&ctx_yes, &list_cmd, &connect).is_ok());
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &list_cmd, &connect)
                .unwrap_err()
                .code(),
            Code::Unavailable
        );

        // 5..=7: jobs get (dry-run, ok, 404, fail)
        let get_cmd = SandboxJobs::Get(SandboxJobGet {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            job_id: jid.clone(),
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        });
        assert!(jobs::run_with_connect(&ctx_dry, &get_cmd, &connect).is_ok());
        assert!(jobs::run_with_connect(&ctx_yes, &get_cmd, &connect).is_ok());
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &get_cmd, &connect)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &get_cmd, &connect)
                .unwrap_err()
                .code(),
            Code::Unavailable
        );

        // 8..=11: jobs logs (dry-run, json ok, text --stderr --tail ok, 404, fail)
        let logs_stdout = SandboxJobs::Logs(SandboxJobLogs {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            job_id: jid.clone(),
            tail: None,
            stderr: false,
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        });
        let logs_stderr = SandboxJobs::Logs(SandboxJobLogs {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            job_id: jid.clone(),
            tail: Some(5),
            stderr: true,
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        });
        assert!(jobs::run_with_connect(&ctx_dry, &logs_stdout, &connect).is_ok());
        assert!(jobs::run_with_connect(&ctx_yes, &logs_stdout, &connect).is_ok());
        assert!(matches!(
            jobs::run_with_connect(&ctx_text, &logs_stderr, &connect).unwrap(),
            Printed::Body(_)
        ));
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &logs_stdout, &connect)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &logs_stdout, &connect)
                .unwrap_err()
                .code(),
            Code::Unavailable
        );

        // 12..=14: jobs kill (dry-run direct & tunnel, confirmation_required, ok, 404, fail)
        let kill_tunnel = SandboxJobs::Kill(SandboxJobGet {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            job_id: jid.clone(),
            direct: false,
            owner_key_file: Some(owner_key_path.clone()),
        });
        let kill_direct = SandboxJobs::Kill(SandboxJobGet {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            job_id: jid,
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        });
        assert!(jobs::run_with_connect(&ctx_dry, &kill_tunnel, &connect).is_ok());
        assert!(jobs::run_with_connect(&ctx_dry, &kill_direct, &connect).is_ok());
        assert_eq!(
            jobs::run_with_connect(&ctx_no, &kill_tunnel, &connect)
                .unwrap_err()
                .code(),
            Code::ConfirmationRequired
        );
        assert_eq!(
            jobs::run_with_connect(&ctx_no, &kill_direct, &connect)
                .unwrap_err()
                .code(),
            Code::ConfirmationRequired
        );
        assert!(jobs::run_with_connect(&ctx_yes, &kill_direct, &connect).is_ok());
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &kill_direct, &connect)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            jobs::run_with_connect(&ctx_yes, &kill_direct, &connect)
                .unwrap_err()
                .code(),
            Code::Unavailable
        );

        // 15..=17: forward (dry-run, bind collision error, and 5 local connections: empty close,
        // oversized Content-Length 400, HTTP GET 200, chunked HTTP POST -> 502, raw TCP -> PONG);
        // only the 3 relayed ones count toward `--max-connections`.
        let prebound = TcpListener::bind("127.0.0.1:0").unwrap();
        let fwd_addr = prebound.local_addr().unwrap();
        let fwd_args = SandboxForward {
            sandbox: SandboxTarget {
                sandbox_id: id.clone(),
            },
            port_map: None,
            local_port: Some(fwd_addr.port()),
            remote_port: Some(8000),
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            max_connections: Some(3),
            allow_host: Vec::new(),
            direct: true,
            owner_key_file: Some(owner_key_path.clone()),
        };
        assert!(forward::run_with_connect(&ctx_dry, &fwd_args, &connect, None).is_ok());
        // Port already occupied by `prebound` -> bind error without prebound!
        assert_eq!(
            forward::run_with_connect(&ctx_yes, &fwd_args, &connect, None)
                .unwrap_err()
                .code(),
            Code::Usage
        );

        let client_driver = std::thread::spawn(move || {
            // Conn 1: immediate EOF (empty request)
            drop(TcpStream::connect(fwd_addr).unwrap());

            // Conn 2: oversized Content-Length -> local 400 without hitting guest
            let mut s2 = TcpStream::connect(fwd_addr).unwrap();
            s2.write_all(
                b"POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\n",
            )
            .unwrap();
            let mut r2 = String::new();
            s2.read_to_string(&mut r2).unwrap();
            assert!(r2.starts_with("HTTP/1.1 400"), "{r2}");

            // Conn 3: HTTP GET -> guest 200 OK (agent #15)
            let mut s3 = TcpStream::connect(fwd_addr).unwrap();
            s3.write_all(
                b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
            )
            .unwrap();
            let mut r3 = String::new();
            s3.read_to_string(&mut r3).unwrap();
            assert!(r3.ends_with("\r\n\r\nok"), "{r3}");

            // Conn 4: Chunked HTTP POST -> guest exit 111 -> 502 Bad Gateway (agent #16)
            let mut s4 = TcpStream::connect(fwd_addr).unwrap();
            s4.write_all(
                b"POST /submit HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
            )
            .unwrap();
            let mut r4 = String::new();
            s4.read_to_string(&mut r4).unwrap();
            assert!(r4.starts_with("HTTP/1.1 502"), "{r4}");

            // Conn 5: Raw non-HTTP TCP payload (socket kept open briefly so 40ms window triggers!) -> guest PONG (agent #17)
            let mut s5 = TcpStream::connect(fwd_addr).unwrap();
            s5.write_all(b"PING").unwrap();
            s5.flush().unwrap();
            let mut r5 = Vec::new();
            s5.read_to_end(&mut r5).unwrap();
            assert_eq!(r5, b"PONG");
        });
        let fwd_doc = printed_doc(
            forward::run_with_connect(&ctx_text, &fwd_args, &connect, Some(prebound)).unwrap(),
        );
        assert_eq!(fwd_doc["connections_served"], json!(3));
        client_driver.join().unwrap();

        // Exercise HTTP 500 transport errors on exec_detach, jobs list/get/logs/kill, and forward
        // (slots 18..=23) plus truncated receipt refusal (slot 24)!
        assert!(exec_with_connect(&ctx_yes, &detach_args, &connect).is_err());
        assert!(jobs::run_with_connect(&ctx_yes, &list_cmd, &connect).is_err());
        assert!(jobs::run_with_connect(&ctx_yes, &get_cmd, &connect).is_err());
        assert!(jobs::run_with_connect(&ctx_yes, &logs_stdout, &connect).is_err());
        assert!(jobs::run_with_connect(&ctx_yes, &kill_direct, &connect).is_err());
        let prebound_500 = TcpListener::bind("127.0.0.1:0").unwrap();
        let fwd_500_addr = prebound_500.local_addr().unwrap();
        let drv_500 = std::thread::spawn(move || {
            let mut s = TcpStream::connect(fwd_500_addr).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).unwrap();
            answer
        });
        // An agent `500` answers that connection `502`, and the forward keeps serving (#160).
        let fwd_one = SandboxForward {
            max_connections: Some(1),
            ..fwd_args
        };
        let fwd_500_doc = printed_doc(
            forward::run_with_connect(&ctx_yes, &fwd_one, &connect, Some(prebound_500)).unwrap(),
        );
        assert_eq!(fwd_500_doc["connections_served"], json!(1));
        assert!(
            drv_500
                .join()
                .unwrap()
                .starts_with("HTTP/1.1 502 Bad Gateway\r\n")
        );
        let trunc_exec = SandboxExec {
            detach: false,
            receipt_out: Some(dir.join("trunc-rcpt.json")),
            ..detach_args
        };
        // The command ran before its receipt was refused, so the result is kept on stdout and
        // the failure is `partial_failure`, never a plain refusal that drops it.
        let lost_receipt = exec_with_connect(&ctx_yes, &trunc_exec, &connect).unwrap_err();
        assert_eq!(lost_receipt.code(), Code::PartialFailure);
        assert!(matches!(lost_receipt.side_effects(), SideEffects::Partial));
        assert!(
            lost_receipt
                .message()
                .contains("ran, but its execution receipt was not written")
        );
        assert_eq!(lost_receipt.stdout().unwrap()["truncated"], json!(true));
        assert_eq!(
            lost_receipt.details().unwrap()["receipt_error"]["message"],
            json!(
                "cannot sign the sandbox execution receipt: the command output was truncated, so \
                 its digests would be incomplete"
            )
        );
        assert!(!dir.join("trunc-rcpt.json").exists());
        // Text mode prints the command's own stdout rather than the exec document (slot 25).
        let lost_text = exec_with_connect(&ctx_text, &trunc_exec, &connect).unwrap_err();
        assert_eq!(lost_text.code(), Code::PartialFailure);
        assert!(matches!(lost_text.side_effects(), SideEffects::Partial));
        assert!(lost_text.stdout().is_none());
        // A command killed by `--timeout` ends with a numeric signal: a `timeout` with the
        // signal as text, never `internal` (slot 26).
        let killed_exec = SandboxExec {
            receipt_out: None,
            ..trunc_exec
        };
        let killed = exec_with_connect(&ctx_yes, &killed_exec, &connect).unwrap_err();
        assert_eq!(killed.code(), Code::Timeout);
        assert_eq!(killed.details().unwrap()["signal"], json!("15"));
        assert_eq!(killed.details().unwrap()["timed_out"], json!(true));
        agent_handle.join().unwrap();

        // Test cp download seamless `too_large` fallback via `cp::run_with_connect`!
        let connect_cp = AgentConnect {
            roots: &att_env.roots,
            dial_override: Some(cp_addr),
            config_path: Some(&cfg_path),
        };
        let large_dst = dir.join("large_dl.bin");
        let cp_doc = printed_doc(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: "sbx_lot2:/workspace/large.bin".to_owned(),
                    dst: large_dst.to_string_lossy().into_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect_cp,
            )
            .unwrap(),
        );
        assert_eq!(cp_doc["bytes"], json!(6));
        assert_eq!(std::fs::read(&large_dst).unwrap(), b"chunk!");
        // Non-too_large error (404) from `/v1/files/read` propagates directly
        assert_eq!(
            cp::run_with_connect(
                &ctx_yes,
                &crate::cli::SandboxCp {
                    src: "sbx_lot2:/workspace/missing.bin".to_owned(),
                    dst: dir.join("missing_dl.bin").to_string_lossy().into_owned(),
                    mode: None,
                    direct: true,
                    owner_key_file: Some(owner_key_path.clone()),
                },
                &connect_cp,
            )
            .unwrap_err()
            .code(),
            Code::NotFound
        );
        // A small file is checked as a large one is: a symlink out of the allowed roots is
        // refused before its bytes are read (the mock's count holds no `files/read` for it).
        let link_dst = dir.join("link_dl.bin");
        let link = cp::run_with_connect(
            &ctx_yes,
            &crate::cli::SandboxCp {
                src: "sbx_lot2:/workspace/link.bin".to_owned(),
                dst: link_dst.to_string_lossy().into_owned(),
                mode: None,
                direct: true,
                owner_key_file: Some(owner_key_path.clone()),
            },
            &connect_cp,
        )
        .unwrap_err();
        assert_eq!(link.code(), Code::Validation);
        assert!(link.message().contains("/etc/passwd"), "{}", link.message());
        assert!(!link_dst.exists());
        assert_eq!(cp_req_seq.load(std::sync::atomic::Ordering::SeqCst), 8);
        // A file over 16 MiB goes straight to `dd` chunks, with no `files/read` first: the mock's
        // first chunk is short, so the download fails after realpath, stat and one `dd`.
        let huge = cp::run_with_connect(
            &ctx_yes,
            &crate::cli::SandboxCp {
                src: "sbx_lot2:/workspace/huge.bin".to_owned(),
                dst: dir.join("huge_dl.bin").to_string_lossy().into_owned(),
                mode: None,
                direct: true,
                owner_key_file: Some(owner_key_path),
            },
            &connect_cp,
        )
        .unwrap_err();
        let msg = huge.message();
        assert!(msg.contains("shrank mid-transfer"), "{msg}");
        assert_eq!(cp_req_seq.load(std::sync::atomic::Ordering::SeqCst), 11);
        assert_eq!(printed_doc(Printed::Body(b"{}".to_vec())), json!({}));
        cp_handle.join().unwrap();

        // Test receipt::write_exec_receipt + receipt::verify_cmd_with_roots (dry-run, JSON, and Text!)
        let rcpt_file = dir.join("verified-receipt.json");
        let view_for_rcpt: SandboxView = serde_json::from_str(&ready_cp_doc_for_rcpt(
            &att_env,
            &owner,
            &agent_key_cp,
            cp_spki,
        ))
        .unwrap();
        let argv = vec!["python3".to_owned(), "-V".to_owned()];
        let sample_res = AgentExecResult {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(9),
            stdout: b"Python 3.12.3\n".to_vec(),
            stderr: Vec::new(),
        };
        receipt::write_exec_receipt(
            &rcpt_file,
            (&id, &view_for_rcpt),
            (&argv, Some("/workspace")),
            &sample_res,
            &owner,
        )
        .unwrap();
        let verify_args = SandboxVerifyReceipt {
            receipt_file: rcpt_file,
            expected_measurement: Some(hex_lower(&att_env.measurement)),
            expected_owner_pk: owner.public_key_hex(),
        };
        assert!(receipt::verify_cmd_with_roots(&ctx_dry, &verify_args, &att_env.roots).is_ok());
        let v_json = printed_doc(
            receipt::verify_cmd_with_roots(&ctx_yes, &verify_args, &att_env.roots).unwrap(),
        );
        assert_eq!(v_json["verified"], json!(true));
        assert!(matches!(
            receipt::verify_cmd_with_roots(&ctx_text, &verify_args, &att_env.roots).unwrap(),
            Printed::Body(_)
        ));
        assert!(receipt::verify_cmd(&ctx_yes, &verify_args).is_err());

        ctrl_handle.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    fn printed_doc(p: Printed) -> Value {
        match p {
            Printed::Document(d) | Printed::List(d) => d,
            Printed::Body(b) | Printed::Raw(b) => serde_json::from_slice(&b).unwrap_or_default(),
        }
    }

    fn ready_cp_doc_for_rcpt(
        att_env: &crate::commands::compute::app_engine::test_support::AttestedEnv,
        owner: &SandboxOwnerKey,
        ak: &SandboxOwnerKey,
        spki: [u8; 32],
    ) -> String {
        let vm_id = "vm-rcpt-unit";
        let kem_pk = [0x44_u8; 32];
        let nonce = [0x55_u8; 32];
        let rd = hippius::sandbox::compute_sandbox_report_data(
            vm_id,
            &ak.public_key_bytes(),
            &spki,
            &kem_pk,
            &nonce,
        )
        .unwrap();
        let report = att_env.sign_report(rd);
        json!({
            "sandbox_id": "sbx_lot2",
            "vm_id": vm_id,
            "status": "ready",
            "owner_ed25519_pk": owner.public_key_hex(),
            "attestation": {
                "verified": true,
                "product": "Genoa",
                "measurement": hex_lower(&att_env.measurement),
                "agent_ed25519_pk": ak.public_key_hex(),
                "ratls_spki_sha256": hex_lower(&spki),
                "secrets_kem_pk_b64": to_b64(&kem_pk),
                "snp_report_b64": to_b64(&report),
                "vcek_cert_b64": to_b64(&att_env.vcek_der),
                "measured_cmdline": format!(
                    "hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
                    owner.public_key_hex(),
                    hex_lower(&nonce)
                ),
            }
        })
        .to_string()
    }
}
