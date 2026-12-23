//! Device-code browser sign-in (`hippius auth login --web`): local `--scopes` and `--label`
//! validation, hostname sanitization, headless/SSH detection, response validation,
//! best-effort orphan-PAT revocation, and RFC 8628 polling.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use hippius::routes;
use hippius::routes::auth::DEFAULT_SCOPES;
use hippius::{
    Client, Code, ConfigFile, Error, Failure, Given, Request, Result, SecretValue, SideEffects,
    Slot, Source, Token, TokenMetadata, has_full_prefixed_token, has_prefixed_token,
    rfc3339_seconds, view_of,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::logout::CONSOLE_TOKENS;
use super::{Login, Waited};
use crate::cli::LoginArgs;
use crate::commands::{self, Printed, object, poll};
use crate::context::Context;
use crate::extensions;
use crate::hidden::DiscardTyped;

/// Maximum number of scope items accepted on `--scopes` or from the server.
const MAX_SCOPES: usize = 16;

/// Hint listing all canonical scopes and the `s3` / `s3:read` aliases.
const VALID_SCOPES_HINT: &str = "pass one or more of `account`, `account:read`, `billing`, \
    `billing:read`, `compute`, `compute:read`, `dns`, `dns:read`, `read`, `registry`, \
    `registry:read`, `sandbox`, `sandbox:read`, `storage`, or `storage:read` (`s3` and `s3:read` \
    alias `storage` and `storage:read`)";

/// How long the sign-in waits for the browser opener to exit before it polls anyway, so an
/// opener that fails at once is still noted. Arbitrary: `xdg-open` and `open` hand the address
/// to a running browser well within it, and one that stays in the foreground (an `xdg-open`
/// that runs the browser itself) delays the first poll by no more than this.
const OPENER_GRACE: Duration = Duration::from_secs(2);

/// Hint for an invalid `--label`.
const VALID_LABEL_HINT: &str = "pass `--label` 1 to 64 characters of `A-Z`, `a-z`, `0-9`, `.`, \
    `_`, or `-`, such as `macbook-pro`";

/// Runs `hippius auth login --web`.
pub(super) fn login_web(ctx: &Context<'_>, args: &LoginArgs) -> Result<Printed> {
    let scopes = resolve_scopes(args.scopes.as_deref())?;
    let label = resolve_label(args.label.as_deref())?;
    let login = Login::new(ctx, None)?;
    let replaces = login.config.has_non_empty_token(&login.profile);
    let opens_browser = detect_should_open_browser(ctx, args.no_browser);
    let client = Client::unauthenticated(&login.target, ctx.request_timeout())?;
    if ctx.dry_run() {
        return dry_run_web(
            ctx,
            &login,
            &client,
            (&label, &scopes, replaces, opens_browser),
        );
    }
    ctx.confirm_origin(
        &login.target,
        "sign in through the browser and store the token for",
        "the token is then sent there and nowhere else",
    )?;
    if replaces {
        login.confirm_replace(ctx, "a different one")?;
    }
    // The token is minted only once the user approves, so a config that cannot store it is
    // refused first, before anything is sent, rather than after the browser.
    ConfigFile::check_writable(&login.path)?;
    // Nothing below reads the terminal, so what is typed there is dropped when the command ends.
    let _discard = ctx.can_prompt().then_some(DiscardTyped);
    let (start, received) = start_device_flow(ctx, &client, &label, &scopes)?;
    Context::device_notice(&first_note(ctx, &start, &label));
    maybe_open_browser(
        &start.verification_uri,
        opens_browser,
        &browser_opener(),
        OPENER_GRACE,
    );
    let approved = poll_for_token(ctx, &client, &login.target, (&start, received), &scopes)?;
    ctx.mark_written();
    let metadata = TokenMetadata {
        token_id: Some(approved.token_id.clone()),
        label: Some(approved.label.clone()),
        scopes: Some(approved.scopes.clone()),
    };
    let mut doc = match login.store_with_metadata(ctx, &approved.token, &metadata, Waited::SignIn) {
        Ok(doc) => doc,
        Err(store_err) => {
            let revoked = revoke_orphaned_pat(ctx, &login.target, approved.token);
            return Err(unstored_pat_error(
                ctx,
                store_err,
                &approved.token_id,
                revoked,
            ));
        }
    };
    if let Value::Object(fields) = &mut doc {
        fields.extend(object([
            ("token_id", json!(approved.token_id)),
            ("label", json!(approved.label)),
            ("scopes", json!(approved.scopes)),
            ("created_at", json!(approved.created_at)),
            ("expires_at", json!(approved.expires_at)),
        ]));
    }
    if replaces {
        ctx.run_warning(&replaced_warning(&login));
    }
    if login.overrides.token.is_some() {
        ctx.warning(super::ENV_TOKEN_WINS_WARNING);
    } else if let Some(command) = ctx.next_command("auth status") {
        ctx.note(&format!(
            "signed in and stored the token; run `{command}` to see the signed-in user"
        ));
    }
    Ok(Printed::Document(doc))
}

/// The note that asks for the approval: the address, the code, and the label the console lists
/// the token under. A person who can be asked is told how to store a token they already hold,
/// since nothing typed here is read.
fn first_note(ctx: &Context<'_>, start: &ValidatedStart, label: &str) -> String {
    let mut note = format!(
        "open `{}` in a browser and enter the code `{}`; the console lists the new token as \
         `{label}`",
        start.verification_uri, start.user_code
    );
    if ctx.can_prompt()
        && let Some(command) = ctx.next_command("auth login --paste")
    {
        note += &format!(
            "; nothing typed here is read: to store a token you already hold, stop this command \
             and run `{command}`"
        );
    }
    note
}

/// The warning after a sign-in replaced the token `login` read before it: that token is no
/// longer stored, and still works for whoever holds a copy. It is named by its `token_id` when
/// the profile held one.
fn replaced_warning(login: &Login) -> String {
    let id = login
        .config
        .stored_tokens()
        .into_iter()
        .find(|stored| stored.profile == login.profile && stored.extension.is_none())
        .and_then(|stored| stored.metadata.token_id)
        .filter(|id| is_valid_token_id(id))
        .map_or_else(String::new, |id| format!(" `{id}`"));
    format!(
        "this sign-in did not revoke the token{id} it replaced; if that one is still valid, revoke \
         it at `{CONSOLE_TOKENS}`"
    )
}

fn dry_run_web(
    ctx: &Context<'_>,
    login: &Login,
    client: &Client,
    (label, scopes, replaces, opens_browser): (&str, &[String], bool, bool),
) -> Result<Printed> {
    let start_req = Request::to(&routes::auth::DEVICE_START, [])
        .json(&routes::auth::DeviceStartBody { label, scopes });
    let poll_req =
        Request::to(&routes::auth::DEVICE_POLL, []).json(&routes::auth::DevicePollBody {
            device_code: "<the device_code the start returns>",
        });
    // No `action`: that names a dry run of a local change, which lists no requests.
    let mut extra = login.dry_run(&super::placeholder_token(), replaces)?;
    extra.extend(object([
        ("scopes", json!(scopes)),
        ("label", label.into()),
        ("opens_browser", opens_browser.into()),
    ]));
    let dry = ctx.dry_run_of(client, &[&start_req, &poll_req])?;
    Ok(Printed::from(dry.with_fields(extra)))
}

/// Best-effort self-revocation of a newly minted personal access token that could not be
/// persisted locally (for example after a concurrent `config.toml` edit or a contract mismatch
/// in the remaining response fields).
fn revoke_orphaned_pat(ctx: &Context<'_>, origin: &Given, token: Token) -> bool {
    let revoke_client = Client::for_stored_token(token, origin, ctx.request_timeout())
        .expect("the login target origin was validated by Login::new");
    let request = Request::to(&routes::auth::TOKEN_REVOKE_SELF, [])
        .json(&routes::EmptyBody {})
        .about("revoke the unstored browser token")
        .exchanges_credential();
    // Only the API saying so counts: a `401` on a token issued a moment ago proves nothing
    // about it, so it is reported as not revoked, with the console named.
    ctx.send(&revoke_client, &request)
        .is_ok_and(|response| says_revoked(&response))
}

/// Whether an answer of the self-revocation says the token is revoked: `200` with `revoked`
/// true, as the API answers. Any other success, such as a `204` from something in between,
/// proves nothing about the token.
pub(super) fn says_revoked(response: &hippius::Response) -> bool {
    response.status() == 200
        && response
            .json()
            .is_ok_and(|answer| answer.get("revoked") == Some(&Value::Bool(true)))
}

/// `err`, for a `200` of the poll that cannot be read as an approval, or a failure after a poll
/// whose answer was lost: the API may have issued a token nobody holds, so the failure is
/// `partial` and not retryable, and the hint names where to remove it.
fn unread_approval(ctx: &Context<'_>, err: Error) -> Error {
    ctx.mark_written();
    err.not_retryable()
        .with_side_effects(SideEffects::Partial)
        .with_hint(format!(
            "remove the token this sign-in may have created in the console at \
             `{CONSOLE_TOKENS}`, then sign in again"
        ))
}

/// `store_err`, the failure to store the token the sign-in minted, once the token was revoked
/// or not. The store's code is kept, except `usage`: a token was minted, so the run is not one
/// that sent nothing (exit 2), and it exits 1 `internal`, as a logout's failed removal after a
/// revoke does. Its hint is kept too, such as the `chmod` that fixes the config directory, so
/// running the sign-in again does not fail the same way.
fn unstored_pat_error(ctx: &Context<'_>, store_err: Error, token_id: &str, revoked: bool) -> Error {
    let outcome = if revoked {
        format!("the newly issued token `{token_id}` was revoked on the server")
    } else {
        format!("could not revoke the newly issued token `{token_id}` on the server")
    };
    let message = format!("{}; {outcome}", store_err.message());
    let rerun = rerun_web_hint(ctx);
    let fix = match store_err.hint() {
        Some(hint) if store_err.code() == Code::Usage => format!("{hint}, then {rerun}"),
        _ => rerun,
    };
    let hint = if revoked {
        fix
    } else {
        format!("revoke `{token_id}` at `{CONSOLE_TOKENS}`, then {fix}")
    };
    let error = match store_err.code() {
        Code::Usage => Error::internal(message),
        _ => store_err.with_message(message),
    };
    error
        .with_side_effects(SideEffects::Partial)
        .with_hint(hint)
}

/// Validates, normalizes (`s3` -> `storage`, `s3:read` -> `storage:read`), deduplicates, and
/// sorts `--scopes` locally before any network call.
pub(super) fn resolve_scopes(given: Option<&[String]>) -> Result<Vec<String>> {
    let Some(items) = given else {
        return Ok(DEFAULT_SCOPES.iter().map(|s| (*s).to_owned()).collect());
    };
    if items.is_empty() {
        return Err(Error::usage(
            "`--scopes` requires at least one scope",
            VALID_SCOPES_HINT,
        ));
    }
    if items.len() > MAX_SCOPES {
        return Err(Error::usage(
            format!("`--scopes` takes at most {MAX_SCOPES} scopes"),
            VALID_SCOPES_HINT,
        ));
    }
    let mut normalized = BTreeSet::new();
    for raw in items {
        if raw.is_empty() {
            return Err(Error::usage(
                "`--scopes` cannot hold an empty scope",
                VALID_SCOPES_HINT,
            ));
        }
        if !is_scope_token(raw) {
            return Err(Error::usage(
                "a scope from `--scopes` must be 1 to 64 characters of `a-z`, `0-9`, `:`, `_`, \
                 and `-`; the value is not repeated here, in case it is a secret",
                VALID_SCOPES_HINT,
            ));
        }
        let Some(canonical) = canonical_scope(raw) else {
            let message = if raw.len() < 20 {
                format!("unknown scope `{raw}` from `--scopes`")
            } else {
                "unknown scope from `--scopes`; the value is not repeated here, in case it is a \
                 secret"
                    .to_owned()
            };
            return Err(Error::usage(message, VALID_SCOPES_HINT));
        };
        normalized.insert(canonical);
    }
    Ok(normalized.into_iter().map(str::to_owned).collect())
}

fn is_scope_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'_' | b'-')
        })
}

fn canonical_scope(value: &str) -> Option<&'static str> {
    Some(match value {
        "account" => "account",
        "account:read" => "account:read",
        "billing" => "billing",
        "billing:read" => "billing:read",
        "compute" => "compute",
        "compute:read" => "compute:read",
        "dns" => "dns",
        "dns:read" => "dns:read",
        "read" => "read",
        "registry" => "registry",
        "registry:read" => "registry:read",
        "sandbox" => "sandbox",
        "sandbox:read" => "sandbox:read",
        "storage" | "s3" => "storage",
        "storage:read" | "s3:read" => "storage:read",
        _ => return None,
    })
}

/// Validates an explicit `--label` (`[A-Za-z0-9._-]{1,64}`), or derives a clean machine label
/// from the kernel nodename (`uname`), never reading usernames, working directories, or
/// environment variables.
pub(super) fn resolve_label(given: Option<&str>) -> Result<String> {
    if let Some(label) = given {
        if is_valid_cli_label(label) {
            return Ok(label.to_owned());
        }
        return Err(Error::usage(
            "the label from `--label` must be 1 to 64 ASCII letters, digits, `.`, `_`, or `-`; \
             it is not repeated here, in case it is a secret",
            VALID_LABEL_HINT,
        ));
    }
    Ok(sanitize_hostname(
        rustix::system::uname().nodename().to_bytes(),
    ))
}

fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_valid_cli_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(is_label_byte)
}

/// Server-returned token labels may also include single spaces (`[A-Za-z0-9._ -]{1,64}`,
/// non-empty once trimmed) if edited in the Console approval page.
fn is_valid_server_label(value: &str) -> bool {
    let trimmed = value.trim();
    // A label is printed and stored in the clear, so one that holds a token or a device code is
    // refused as malformed, and the token it came with is revoked.
    !trimmed.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| is_label_byte(b) || b == b' ')
        && !has_full_prefixed_token(value)
}

/// Sanitizes raw hostname bytes to `[A-Za-z0-9._-]{1,64}` with leading and trailing
/// punctuation trimmed, falling back to `"hippius"` when nothing usable remains.
fn sanitize_hostname(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for &b in raw {
        if is_label_byte(b) {
            out.push(char::from(b));
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let punctuation = ['.', '_', '-'];
    let trimmed = out.trim_matches(punctuation);
    let end = trimmed.len().min(64);
    let capped = trimmed[..end].trim_end_matches(punctuation);
    if capped.is_empty() {
        "hippius".to_owned()
    } else {
        capped.to_owned()
    }
}

/// Process facts that decide whether `hippius auth login --web` attempts to open a local browser.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent fact of the process environment, as in output::Terminal"
)]
struct BrowserEnv {
    no_browser: bool,
    no_input: bool,
    automation: bool,
    stderr_tty: bool,
    ssh: bool,
    has_linux_display: bool,
    is_linux: bool,
}

const fn should_open_browser(env: BrowserEnv) -> bool {
    if env.no_browser || env.no_input || env.automation || !env.stderr_tty || env.ssh {
        return false;
    }
    !env.is_linux || env.has_linux_display
}

fn is_non_empty_env_value(value: Option<&OsStr>) -> bool {
    match value {
        Some(raw) => !raw.to_string_lossy().trim().is_empty(),
        None => false,
    }
}

fn has_non_empty_env(name: &str) -> bool {
    is_non_empty_env_value(std::env::var_os(name).as_deref())
}

fn detect_should_open_browser(ctx: &Context<'_>, no_browser: bool) -> bool {
    let ssh = has_non_empty_env("SSH_CONNECTION")
        || has_non_empty_env("SSH_CLIENT")
        || has_non_empty_env("SSH_TTY");
    let has_linux_display = has_non_empty_env("DISPLAY") || has_non_empty_env("WAYLAND_DISPLAY");
    should_open_browser(BrowserEnv {
        no_browser,
        no_input: ctx.no_input(),
        automation: ctx.is_automation(),
        stderr_tty: ctx.stderr_is_terminal(),
        ssh,
        has_linux_display,
        is_linux: cfg!(target_os = "linux"),
    })
}

/// The system's own opener on macOS, by its path; elsewhere `xdg-open` has no fixed place, so
/// it is looked up on `PATH`.
const fn browser_opener_program(is_macos: bool) -> &'static str {
    if is_macos {
        "/usr/bin/open"
    } else {
        "xdg-open"
    }
}

/// The opener to start. A debug build starts the program `HIPPIUS_TEST_BROWSER_OPENER` names, so
/// the test suite opens no browser on macOS, where the opener is not looked up on `PATH`. A
/// release build has no such variable, as with the poll interval (`commands::poll`).
fn browser_opener() -> OsString {
    #[cfg(debug_assertions)]
    if let Some(program) = crate::context::env_os("HIPPIUS_TEST_BROWSER_OPENER") {
        return program;
    }
    browser_opener_program(cfg!(target_os = "macos")).into()
}

/// Starts `program` on `verification_uri` and says whether it opened a browser: `false` when it
/// cannot be started, or exits with a failure within `grace`. One still running after `grace`
/// is taken to have opened it: an opener may stay in the foreground as long as the browser
/// does, and the sign-in must poll on schedule meanwhile (hippius-cli#151). A thread waits for
/// it, so it is reaped whenever it exits, and is left running when `hippius` exits first. The
/// opener and the browser it starts get no `HIPPIUS_*` or `HIPC_*` variable.
fn run_browser_opener(program: &OsStr, verification_uri: &str, grace: Duration) -> bool {
    let spawned = extensions::scrubbed(Path::new(program))
        .arg(verification_uri)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    let (exited, exit) = mpsc::channel();
    // A thread that cannot be started drops the closure and its sender, so the wait below ends
    // at once, disconnected, and the opener is taken to have opened the browser.
    let _reaper = std::thread::Builder::new().spawn(move || {
        // The receiver is gone once `grace` ran out; the opener is reaped all the same.
        let _late = exited.send(child.wait().is_ok_and(|status| status.success()));
    });
    exit.recv_timeout(grace).unwrap_or(true)
}

fn maybe_open_browser(uri: &str, should_open: bool, program: &OsStr, grace: Duration) {
    if should_open && !run_browser_opener(program, uri, grace) {
        Context::device_notice(&format!(
            "could not open a browser automatically; open `{uri}` manually"
        ));
    }
}

/// A validated answer from `POST /api/auth/device/start/`.
struct ValidatedStart {
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

fn start_device_flow(
    ctx: &Context<'_>,
    client: &Client,
    label: &str,
    scopes: &[String],
) -> Result<(ValidatedStart, Instant)> {
    let request = Request::to(&routes::auth::DEVICE_START, [])
        .json(&routes::auth::DeviceStartBody { label, scopes })
        .about("start the browser sign-in")
        .exchanges_credential();
    let response = ctx.send(client, &request)?;
    // The code lives `expires_in` seconds from this answer, whatever opening the browser takes.
    let received = Instant::now();
    if response.status() != 200 {
        return Err(response.refused(&format!(
            "the API answered `{}`, not `200`",
            response.status()
        )));
    }
    let secret_doc = SecretValue::new(response.document()?);
    let answer: routes::auth::DeviceStartAnswer = view_of(secret_doc.as_value());
    Ok((validate_start(answer, client.origin_str())?, received))
}

fn validate_start(
    answer: routes::auth::DeviceStartAnswer,
    api_origin: &str,
) -> Result<ValidatedStart> {
    let Some(device_code) = answer.device_code else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered without `device_code`",
        ));
    };
    if device_code.is_empty()
        || device_code.len() > 256
        || !device_code.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered with a malformed `device_code`",
        ));
    }
    let Some(user_code) = answer.user_code else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered without `user_code`",
        ));
    };
    if !is_valid_user_code(&user_code) {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered with a malformed `user_code`",
        ));
    }
    let Some(verification_uri) = answer.verification_uri else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered without `verification_uri`",
        ));
    };
    let Some(address) = WebAddress::parse(&verification_uri) else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered with an unsafe `verification_uri`",
        ));
    };
    if !address.serves_sign_in_of(api_origin) {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered with a `verification_uri` on an \
             unexpected host",
        )
        .with_hint(
            "create a token in the console of that API and store it with `hippius auth login \
             --token-file <path>`",
        ));
    }
    let Some(raw_expires) = answer.expires_in else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered without `expires_in`",
        ));
    };
    let expires_in = raw_expires.clamp(1, 1800);
    // RFC 8628 defines `interval` as a minimum wait between polls: enforce a 5s floor without
    // capping larger server-requested intervals.
    let interval = match answer.interval {
        Some(secs) => secs.max(5),
        None => 5,
    };
    Ok(ValidatedStart {
        device_code,
        user_code,
        verification_uri,
        expires_in,
        interval,
    })
}

fn is_valid_user_code(code: &str) -> bool {
    (4..=32).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

/// The default API origin, and the host of the console that approves its sign-ins.
const DEFAULT_ORIGIN: &str = "https://api.hippius.com";
const CONSOLE_HOST: &str = "console.hippius.com";

/// The scheme, host, and port of a web address whose whole text is safe to show in a note and
/// to hand to a browser.
struct WebAddress<'a> {
    scheme: &'a str,
    host: &'a str,
    port: Option<u16>,
}

impl<'a> WebAddress<'a> {
    /// Parses an `https://` or `http://` address of at most 2048 characters: a host name or a
    /// bracketed IPv6 address, an optional port, and a path of letters, digits, and
    /// `/ - . _ ~ % : + , =`, none of which a shell expands. `None` for anything else: a query
    /// string, a fragment, credentials, or an embedded `hipc_pat_` / `hipc_dev_` token (literal
    /// or percent-encoded).
    fn parse(text: &'a str) -> Option<Self> {
        if text.len() > 2048 || has_prefixed_token(text) {
            return None;
        }
        let (scheme, rest) = text.split_once("://")?;
        if !matches!(scheme, "https" | "http") {
            return None;
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~%:+,=".contains(&b))
        {
            return None;
        }
        let (host, after) = if let Some(open) = authority.strip_prefix('[') {
            let (address, after) = open.split_once(']')?;
            address.parse::<std::net::Ipv6Addr>().ok()?;
            (&authority[..address.len() + 2], after)
        } else {
            let at = authority.find(':').unwrap_or(authority.len());
            let (host, after) = authority.split_at(at);
            let is_host_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
            if host.is_empty() || !host.bytes().all(is_host_byte) {
                return None;
            }
            (host, after)
        };
        let port = if after.is_empty() {
            None
        } else {
            let digits = after.strip_prefix(':')?;
            // `parse` alone would take a leading `+`.
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse::<u16>().ok().filter(|port| *port != 0)?)
        };
        Some(Self { scheme, host, port })
    }

    /// Whether this address may serve the approval page of the API at `api_origin`. For the
    /// default API that is the Hippius console over `https`, and nothing else. For another API
    /// it is that console too, the API's own host, the `console.` host beside an `api.` one, or
    /// this machine, over `https`, or over plain `http` on this machine when the API itself is
    /// reached so.
    fn serves_sign_in_of(&self, api_origin: &str) -> bool {
        let is = |host: &str| self.host.eq_ignore_ascii_case(host);
        let on_console = self.scheme == "https" && is(CONSOLE_HOST);
        if api_origin == DEFAULT_ORIGIN {
            return on_console && matches!(self.port, None | Some(443));
        }
        let on_this_machine = is("127.0.0.1") || is("localhost") || is("[::1]");
        match self.scheme {
            "https" => {
                let beside_api = WebAddress::parse(api_origin).is_some_and(|api| {
                    let domain = api.host.split_once('.');
                    let console = domain.filter(|(name, _)| name.eq_ignore_ascii_case("api"));
                    is(api.host) || console.is_some_and(|(_, at)| is(&format!("console.{at}")))
                });
                on_console || on_this_machine || beside_api
            }
            _ => on_this_machine && api_origin.starts_with("http://"),
        }
    }
}

/// Updates the minimum poll interval in seconds for `authorization_pending` (`slow_down =
/// false`) or `slow_down` (`slow_down = true`, RFC 8628 section 3.5: `+5s` persisted for all
/// remaining polls), with a 5s floor and no upper cap so the server's minimum is always
/// honoured.
const fn next_poll_interval(current: u64, slow_down: bool, server_interval: Option<u64>) -> u64 {
    let base = if slow_down {
        current.saturating_add(5)
    } else {
        current
    };
    let candidate = match server_interval {
        Some(asked) if asked > base => asked,
        _ => base,
    };
    if candidate < 5 { 5 } else { candidate }
}

#[derive(Debug)]
struct ApprovedToken {
    token: Token,
    token_id: String,
    label: String,
    scopes: Vec<String>,
    created_at: String,
    expires_at: Option<String>,
}

/// Polls until the sign-in is approved or fails. A poll whose answer was lost may have been
/// the one that issued the token, so any failure after it says so, whatever ended the flow.
fn poll_for_token(
    ctx: &Context<'_>,
    client: &Client,
    origin: &Given,
    started: (&ValidatedStart, Instant),
    requested_scopes: &[String],
) -> Result<ApprovedToken> {
    let mut answer_lost = false;
    let polled = poll_until_answered(
        ctx,
        client,
        (origin, requested_scopes),
        started,
        &mut answer_lost,
    );
    match polled {
        // One that is `partial` already says what became of the token.
        Err(err) if answer_lost && matches!(err.side_effects(), SideEffects::None) => {
            Err(unread_approval(ctx, err))
        }
        polled => polled,
    }
}

/// The poll loop of [`poll_for_token`]. Sets `answer_lost` once a poll may have been sent and
/// its answer did not come ([`Error::answer_was_lost`]).
fn poll_until_answered(
    ctx: &Context<'_>,
    client: &Client,
    (origin, requested_scopes): (&Given, &[String]),
    (start, received): (&ValidatedStart, Instant),
    answer_lost: &mut bool,
) -> Result<ApprovedToken> {
    let device_code = start.device_code.as_str();
    let code_redactions = hippius::redactions([device_code]);
    let request = Request::to(&routes::auth::DEVICE_POLL, [])
        .json(&routes::auth::DevicePollBody { device_code })
        .about("poll the browser sign-in")
        .exchanges_credential();
    let deadline = received + Duration::from_secs(start.expires_in);
    let mut interval_secs = start.interval;
    let mut failures = 0_u32;
    let mut retry_pause: Option<(Duration, bool)> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let (pause, from_retry_after) = match retry_pause.take() {
            Some(pair) => pair,
            None => (poll::paced(Duration::from_secs(interval_secs)), false),
        };
        if !left.is_zero() {
            std::thread::sleep(pause.min(left));
        }
        if (from_retry_after && pause > left) || Instant::now() >= deadline {
            return Err(device_expired_error(ctx));
        }
        let sent = ctx.send(client, &request);
        *answer_lost |= sent.as_ref().is_err_and(Error::answer_was_lost);
        match sent {
            Ok(response) => {
                return handle_poll_2xx(ctx, origin, &response, requested_scopes, &code_redactions);
            }
            Err(error) if error.http_status() == Some(400) => {
                let poll_err: routes::auth::DevicePollError = match error.details() {
                    Some(details) => view_of(details),
                    None => routes::auth::DevicePollError::default(),
                };
                match poll_err.error.as_deref() {
                    // The code is unused so far, so no earlier poll issued a token.
                    Some("authorization_pending") => {
                        *answer_lost = false;
                        failures = 0;
                        interval_secs = next_poll_interval(interval_secs, false, poll_err.interval);
                    }
                    Some("slow_down") => {
                        failures = 0;
                        interval_secs = next_poll_interval(interval_secs, true, poll_err.interval);
                    }
                    Some("access_denied") => {
                        *answer_lost = false;
                        return Err(poll_terminal_error(
                            Error::new(Failure::Auth, "sign-in was denied in the console")
                                .with_hint(rerun_web_hint(ctx)),
                            error.details(),
                            &code_redactions,
                        ));
                    }
                    Some("expired_token") => {
                        return Err(poll_terminal_error(
                            device_expired_error(ctx),
                            error.details(),
                            &code_redactions,
                        ));
                    }
                    Some("invalid_grant") => {
                        return Err(poll_terminal_error(
                            Error::new(
                                Failure::Auth,
                                "cannot complete the browser sign-in: the device code is not \
                                 valid or was already used",
                            )
                            .with_hint(rerun_web_hint(ctx)),
                            error.details(),
                            &code_redactions,
                        ));
                    }
                    _ => return Err(error.redacted_all(&code_redactions)),
                }
            }
            Err(error) if error.is_retryable() && failures < poll::MAX_POLL_FAILURES => {
                failures += 1;
                let base_pause = poll::paced(Duration::from_secs(interval_secs));
                retry_pause = Some(poll::after(error.retry_after_ms(), base_pause));
            }
            Err(error) => return Err(error.redacted_all(&code_redactions)),
        }
    }
}

fn poll_terminal_error(base: Error, details: Option<&Value>, redactions: &[String]) -> Error {
    let with_details = match details {
        Some(value) => base.with_details(value.clone()),
        None => base,
    };
    with_details.redacted_all(redactions)
}

fn device_expired_error(ctx: &Context<'_>) -> Error {
    Error::new(
        Failure::Timeout,
        "the device code expired before sign-in completed",
    )
    .with_hint(rerun_web_hint(ctx))
}

fn rerun_web_hint(ctx: &Context<'_>) -> String {
    commands::run_hint(ctx, "auth login --web", "to start a new browser sign-in")
}

fn handle_poll_2xx(
    ctx: &Context<'_>,
    origin: &Given,
    response: &hippius::Response,
    requested_scopes: &[String],
    code_redactions: &[String],
) -> Result<ApprovedToken> {
    if response.status() != 200 {
        let err = response
            .refused(&format!(
                "the API answered `{}`, not `200`",
                response.status()
            ))
            .redacted_all(code_redactions);
        if let Ok(doc) = response.json() {
            let secret_doc = SecretValue::new(doc);
            let answer: routes::auth::DevicePollAnswer = view_of(secret_doc.as_value());
            if let Some(raw) = answer.access_token.as_deref()
                && let Some(orphan) = header_safe_bearer(raw)
            {
                let token_id = valid_token_id(&answer);
                return Err(revoke_and_annotate(
                    ctx,
                    origin,
                    (orphan, token_id.as_deref()),
                    err,
                ));
            }
        }
        return Err(err);
    }
    let doc = match response.document() {
        Ok(doc) => doc,
        Err(error) => return Err(unread_approval(ctx, error.redacted_all(code_redactions))),
    };
    let secret_doc = SecretValue::new(doc);
    let answer: routes::auth::DevicePollAnswer = view_of(secret_doc.as_value());
    let token_id = valid_token_id(&answer);
    match validate_approved(answer, requested_scopes) {
        Ok(approved) => Ok(approved),
        Err((Some(orphan), err)) => Err(revoke_and_annotate(
            ctx,
            origin,
            (orphan, token_id.as_deref()),
            err,
        )),
        Err((None, err)) => Err(unread_approval(ctx, err)),
    }
}

/// The `token_id` of an answer, when it is one that can be shown.
fn valid_token_id(answer: &routes::auth::DevicePollAnswer) -> Option<String> {
    answer
        .token_id
        .clone()
        .filter(|token_id| is_valid_token_id(token_id))
}

/// `err`, which refuses an answer that held a token, once that token was revoked or not. One
/// that was not is still valid, so the hint names where to revoke it, by `token_id` when the
/// answer gave one.
fn revoke_and_annotate(
    ctx: &Context<'_>,
    origin: &Given,
    (orphan, token_id): (Token, Option<&str>),
    err: Error,
) -> Error {
    ctx.mark_written();
    if revoke_orphaned_pat(ctx, origin, orphan) {
        let message = format!(
            "{}; the issued token was revoked on the server",
            err.message()
        );
        return err
            .with_message(message)
            .with_side_effects(SideEffects::Partial);
    }
    let message = format!(
        "{}; could not revoke the issued token on the server",
        err.message()
    );
    let which = token_id.map_or_else(
        || "the token this sign-in created".to_owned(),
        |token_id| format!("`{token_id}`"),
    );
    err.with_message(message)
        .with_side_effects(SideEffects::Partial)
        .with_hint(format!(
            "revoke {which} at `{CONSOLE_TOKENS}`, then sign in again"
        ))
}

/// Builds a [`Token`] only when `text` is already non-empty visible ASCII without leading or
/// trailing whitespace (never trimming `text`), so any header-safe bearer credential can be
/// self-revoked while whitespace-padded strings are rejected as malformed.
fn header_safe_bearer(text: &str) -> Option<Token> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(Token::new(text, &Source::Default).expect("non-empty graphic ASCII is a valid Token"))
}

fn parse_pat_token(raw: Option<&str>) -> std::result::Result<Token, (Option<Token>, Error)> {
    let Some(raw_token) = raw else {
        return Err((
            None,
            Error::internal(
                "cannot complete the browser sign-in: the API answered without `access_token`",
            ),
        ));
    };
    let Some(token) = header_safe_bearer(raw_token) else {
        return Err((
            None,
            Error::internal(
                "cannot complete the browser sign-in: the API answered with a malformed \
                 `access_token`",
            ),
        ));
    };
    if !is_valid_pat_token(raw_token) {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered with an `access_token` \
                 that is not a `hipc_pat_` personal access token",
            ),
        ));
    }
    Ok(token)
}

/// Validates the `200` device-poll approval body strictly against the backend contract.
/// When `access_token` is a header-safe bearer credential and the `hipc_pat_` prefix or a
/// later metadata field fails validation, returns `Some(token)` alongside the error so the
/// caller can immediately self-revoke the unstored credential.
fn validate_approved(
    answer: routes::auth::DevicePollAnswer,
    requested_scopes: &[String],
) -> std::result::Result<ApprovedToken, (Option<Token>, Error)> {
    let token = parse_pat_token(answer.access_token.as_deref().map(String::as_str))?;
    // `hippius` sends every token as `Authorization: Token`, so one issued for another scheme
    // would be stored and then refused on every request.
    if answer.token_type.as_deref() != Some("Token") {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered with a `token_type` \
                 other than `Token`",
            ),
        ));
    }
    let Some(token_id) = answer.token_id else {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered without `token_id`",
            ),
        ));
    };
    if !is_valid_token_id(&token_id) {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered with a malformed `token_id`",
            ),
        ));
    }
    let Some(label) = answer.label else {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered without `label`",
            ),
        ));
    };
    if !is_valid_server_label(&label) {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered with a malformed `label`",
            ),
        ));
    }
    let Some(scopes) = validate_granted_scopes(answer.scopes.as_deref(), requested_scopes) else {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered without valid granted \
                 `scopes` within the requested set",
            ),
        ));
    };
    let Some(created_at) = answer.created_at else {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered without `created_at`",
            ),
        ));
    };
    if rfc3339_seconds(&created_at).is_none() {
        return Err((
            Some(token),
            Error::internal(
                "cannot complete the browser sign-in: the API answered with a malformed \
                 `created_at` timestamp",
            ),
        ));
    }
    let expires_at = match answer.expires_at {
        Slot::Null => None,
        Slot::Value(ts) if rfc3339_seconds(&ts).is_some() => Some(ts),
        Slot::Missing | Slot::Other | Slot::Value(_) => {
            return Err((
                Some(token),
                Error::internal(
                    "cannot complete the browser sign-in: the API answered with a malformed \
                     `expires_at` timestamp",
                ),
            ));
        }
    };
    Ok(ApprovedToken {
        token,
        token_id,
        label,
        scopes,
        created_at,
        expires_at,
    })
}

fn is_valid_pat_token(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("hipc_pat_") else {
        return false;
    };
    rest.len() >= 8
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_token_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("tok_") else {
        return false;
    };
    (16..=64).contains(&hex.len())
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn validate_granted_scopes(
    server: Option<&[String]>,
    requested_scopes: &[String],
) -> Option<Vec<String>> {
    let items = server?;
    if items.is_empty() || items.len() > MAX_SCOPES {
        return None;
    }
    let mut granted = BTreeSet::new();
    for item in items {
        if !is_scope_token(item) {
            return None;
        }
        let canonical = canonical_scope(item)?;
        if !requested_scopes.iter().any(|req| req == canonical) {
            return None;
        }
        granted.insert(canonical.to_owned());
    }
    Some(granted.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use hippius::Code;

    use super::*;

    #[test]
    fn scopes_default_normalize_deduplicate_and_reject_invalid() {
        assert_eq!(
            resolve_scopes(None).unwrap(),
            ["billing", "compute", "dns", "read", "registry", "storage"]
        );
        let input = [
            "s3".to_owned(),
            "s3:read".to_owned(),
            "compute".to_owned(),
            "storage".to_owned(),
            "account".to_owned(),
            "account:read".to_owned(),
            "billing".to_owned(),
            "billing:read".to_owned(),
            "compute:read".to_owned(),
            "dns".to_owned(),
            "dns:read".to_owned(),
            "read".to_owned(),
            "registry".to_owned(),
            "registry:read".to_owned(),
            "sandbox".to_owned(),
            "sandbox:read".to_owned(),
        ];
        assert_eq!(
            resolve_scopes(Some(&input)).unwrap(),
            [
                "account",
                "account:read",
                "billing",
                "billing:read",
                "compute",
                "compute:read",
                "dns",
                "dns:read",
                "read",
                "registry",
                "registry:read",
                "sandbox",
                "sandbox:read",
                "storage",
                "storage:read",
            ]
        );

        let empty: [String; 0] = [];
        assert_eq!(
            resolve_scopes(Some(&empty)).unwrap_err().code(),
            Code::Usage
        );
        let too_many: Vec<String> = (0..17).map(|_| "read".to_owned()).collect();
        assert_eq!(
            resolve_scopes(Some(&too_many)).unwrap_err().code(),
            Code::Usage
        );
        assert_eq!(
            resolve_scopes(Some(&[String::new()])).unwrap_err().code(),
            Code::Usage
        );
        for bad_chars in ["Compute", "read write", "a/b", &"a".repeat(65)] {
            let err = resolve_scopes(Some(&[bad_chars.to_owned()])).unwrap_err();
            assert_eq!(err.code(), Code::Usage);
            assert!(err.hint().unwrap().contains("`storage`"));
        }
        let short_unknown = resolve_scopes(Some(&[" bogus ".trim().to_owned()])).unwrap_err();
        assert!(short_unknown.message().contains("`bogus`"));
        let long_secret = "tok_secret_pasted_into_scopes_0123456789";
        let long_unknown = resolve_scopes(Some(&[long_secret.to_owned()])).unwrap_err();
        assert!(!long_unknown.message().contains("tok_secret"));
    }

    #[test]
    fn label_validation_and_hostname_sanitization_cover_edge_cases() {
        assert_eq!(
            resolve_label(Some("MacBook_Pro.1-dev")).unwrap(),
            "MacBook_Pro.1-dev"
        );
        assert_ne!(resolve_label(None).unwrap(), "");
        for bad in ["", "bad label", "host\n", "café", &"a".repeat(65)] {
            let err = resolve_label(Some(bad)).unwrap_err();
            assert_eq!(err.code(), Code::Usage);
            assert!(!err.message().contains("bad label"));
            assert!(err.hint().unwrap().contains("`macbook-pro`"));
        }
        assert!(is_valid_server_label("MacBook Pro"));
        assert!(!is_valid_server_label("   "));
        // A token or a device code is never a label.
        assert!(!is_valid_server_label(
            "hipc_dev_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v"
        ));
        // A label that only holds a prefix is a name, not a token (hippius-cli#150).
        assert!(is_valid_server_label("hipc_dev_box"));
        assert!(is_valid_server_label("my hipc_pat_laptop"));

        assert_eq!(sanitize_hostname(b""), "hippius");
        assert_eq!(sanitize_hostname(b"...---___"), "hippius");
        assert_eq!(sanitize_hostname(b"\xff\xfe"), "hippius");
        assert_eq!(
            sanitize_hostname(b"  ..Julien's MacBook Pro.local.. \n"),
            "Julien-s-MacBook-Pro.local"
        );
        let mut sixty_five = vec![b'a'; 63];
        sixty_five.push(b'.');
        sixty_five.push(b'b');
        assert_eq!(sanitize_hostname(&sixty_five), "a".repeat(63));
    }

    #[test]
    fn browser_detection_and_opener_selection_cover_all_platforms() {
        let base = BrowserEnv {
            no_browser: false,
            no_input: false,
            automation: false,
            stderr_tty: true,
            ssh: false,
            has_linux_display: true,
            is_linux: true,
        };
        assert!(should_open_browser(base));
        assert!(!should_open_browser(BrowserEnv {
            no_browser: true,
            ..base
        }));
        assert!(!should_open_browser(BrowserEnv {
            no_input: true,
            ..base
        }));
        assert!(!should_open_browser(BrowserEnv {
            automation: true,
            ..base
        }));
        assert!(!should_open_browser(BrowserEnv {
            stderr_tty: false,
            ..base
        }));
        assert!(!should_open_browser(BrowserEnv { ssh: true, ..base }));
        assert!(!should_open_browser(BrowserEnv {
            has_linux_display: false,
            is_linux: true,
            ..base
        }));
        assert!(should_open_browser(BrowserEnv {
            has_linux_display: false,
            is_linux: false,
            ..base
        }));

        assert!(!is_non_empty_env_value(None));
        assert!(!is_non_empty_env_value(Some(OsStr::new(""))));
        assert!(!is_non_empty_env_value(Some(OsStr::new("   "))));
        assert!(is_non_empty_env_value(Some(OsStr::new(":0"))));

        assert_eq!(browser_opener_program(true), "/usr/bin/open");
        assert_eq!(browser_opener_program(false), "xdg-open");

        let uri = "https://console.hippius.com/auth/device";
        maybe_open_browser(uri, false, OsStr::new("false"), OPENER_GRACE);
        maybe_open_browser(uri, true, OsStr::new("true"), OPENER_GRACE);
        maybe_open_browser(uri, true, OsStr::new("false"), OPENER_GRACE);
        maybe_open_browser(
            uri,
            true,
            OsStr::new("/nonexistent/hippius-no-such-browser-opener"),
            OPENER_GRACE,
        );
        assert!(run_browser_opener(OsStr::new("true"), uri, OPENER_GRACE));
        assert!(!run_browser_opener(OsStr::new("false"), uri, OPENER_GRACE));
        assert!(!run_browser_opener(
            OsStr::new("/nonexistent/hippius-no-such-browser-opener"),
            uri,
            OPENER_GRACE
        ));
    }

    /// An opener that stays in the foreground does not hold up the sign-in: the call returns
    /// while it still runs, and says it opened the browser (hippius-cli#151).
    #[test]
    fn issue_151_an_opener_that_blocks_is_not_waited_for() {
        let dir = std::env::temp_dir().join(format!("hippius-opener-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        let release = dir.join("release");
        let done = dir.join("done");
        let opener = dir.join("opener");
        // Waits until the test releases it, at most 60 seconds, then says it ran to its end.
        std::fs::write(
            &opener,
            format!(
                "#!/bin/sh\ni=0\nwhile [ ! -e '{}' ] && [ $i -lt 600 ]; do sleep 0.1; \
                 i=$((i+1)); done\n: > '{}'\n",
                release.display(),
                done.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&opener, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let opened = run_browser_opener(
            opener.as_os_str(),
            "https://console.hippius.com/auth/device",
            Duration::from_millis(50),
        );
        assert!(opened);
        assert!(!done.exists(), "the call returned before the opener ended");
        std::fs::write(&release, "").unwrap();
        // Waits for the opener to end, so no `sh` is left polling a removed directory.
        for _ in 0..600 {
            if done.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Whether `uri` is taken as the approval page of the API at `api_origin`.
    fn taken(uri: &str, api_origin: &str) -> bool {
        WebAddress::parse(uri).is_some_and(|address| address.serves_sign_in_of(api_origin))
    }

    #[test]
    fn the_approval_page_is_on_the_console_the_api_host_or_this_machine() {
        let origins = [
            "https://api.hippius.com",
            "https://api.example.com:8443",
            "http://127.0.0.1:8000",
        ];
        for (uri, expected) in [
            (
                "https://console.hippius.com/auth/device",
                [true, true, true],
            ),
            ("https://Console.Hippius.com:443", [true, true, true]),
            ("https://console.hippius.com:8443/auth", [false, true, true]),
            ("https://api.example.com/auth/device", [false, true, false]),
            ("https://api.example.com:9443/auth", [false, true, false]),
            ("https://console.example.com/auth", [false, true, false]),
            ("https://console.api.example.com/auth", [false; 3]),
            ("https://localhost:3000/auth/device", [false, true, true]),
            ("http://127.0.0.1:8080/auth/device", [false, false, true]),
            ("http://[::1]:8080/auth/device", [false, false, true]),
            ("http://localhost:3000/auth/device", [false, false, true]),
            ("https://example.com/auth/device", [false; 3]),
            ("https://console.hippius.com.example.com/auth", [false; 3]),
            ("http://console.hippius.com/auth/device", [false; 3]),
            ("http://api.example.com/auth/device", [false; 3]),
        ] {
            assert_eq!(origins.map(|origin| taken(uri, origin)), expected, "{uri}");
        }
    }

    #[test]
    fn an_address_unsafe_to_show_or_open_is_not_parsed() {
        for bad in [
            "",
            &format!("https://console.hippius.com/{}", "a".repeat(2048)),
            "https://console.hippius.com/auth/device?code=SECRET",
            "https://console.hippius.com/auth/device#frag",
            "https://user:pass@console.hippius.com/auth/device",
            "https://console.hippius.com\\evil",
            "https://console.hippius.com/auth/\u{1b}[31m",
            "https://console.hippius.com/auth/hipc_dev_leaked123",
            "https://console.hippius.com/auth/hipc%5Fpat%5Fleaked123",
            "https://console.hippius.com/auth/`id`",
            "https://console.hippius.com/auth/$(id)",
            "https://console.hippius.com/auth/'a'",
            "https://console.hippius.com/auth/\"a\"",
            "https://console.hippius.com/auth/a;b",
            "https://console.hippius.com/auth/a&b",
            "https://console.hippius.com/auth/a|b",
            "https://console.hippius.com/auth/a b",
            "ftp://console.hippius.com/auth/device",
            "console.hippius.com/auth/device",
            "https:///auth/device",
            "https://[unclosed/auth",
            "https://[not-ipv6]/auth",
            "https://[::1]extra/auth",
            "https://bad_host/auth",
            "https://console.hippius.com:/auth",
            "https://console.hippius.com:abc/auth",
            "https://console.hippius.com:+443/auth",
            "https://console.hippius.com:0/auth",
            "https://console.hippius.com:65536/auth",
        ] {
            assert!(WebAddress::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn start_validator_clamps_expiry_and_preserves_higher_intervals() {
        let valid = || routes::auth::DeviceStartAnswer {
            device_code: Some(Zeroizing::new("hipc_dev_valid_12345".to_owned())),
            user_code: Some("WDJB-MJHT".to_owned()),
            verification_uri: Some("https://console.hippius.com/auth/device".to_owned()),
            expires_in: Some(0),
            interval: Some(1),
        };
        let clamped = validate_start(valid(), DEFAULT_ORIGIN).unwrap();
        assert_eq!((clamped.expires_in, clamped.interval), (1, 5));
        let high = validate_start(
            routes::auth::DeviceStartAnswer {
                expires_in: Some(99_999),
                interval: Some(120),
                ..valid()
            },
            DEFAULT_ORIGIN,
        )
        .unwrap();
        assert_eq!((high.expires_in, high.interval), (1800, 120));
        let default_iv = validate_start(
            routes::auth::DeviceStartAnswer {
                interval: None,
                ..valid()
            },
            DEFAULT_ORIGIN,
        )
        .unwrap();
        assert_eq!(default_iv.interval, 5);

        for invalid in [
            routes::auth::DeviceStartAnswer {
                device_code: None,
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                device_code: Some(Zeroizing::new("bad code".to_owned())),
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                user_code: None,
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                user_code: Some("bad\u{1b}code".to_owned()),
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                verification_uri: None,
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                verification_uri: Some("http://localhost:3000/device".to_owned()),
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                expires_in: None,
                ..valid()
            },
        ] {
            assert!(validate_start(invalid, DEFAULT_ORIGIN).is_err());
        }
    }

    #[test]
    fn poll_interval_and_strict_approved_validators_enforce_contract() {
        assert_eq!(next_poll_interval(5, false, None), 5);
        assert_eq!(next_poll_interval(5, false, Some(2)), 5);
        assert_eq!(next_poll_interval(5, false, Some(12)), 12);
        assert_eq!(next_poll_interval(12, false, Some(8)), 12);
        assert_eq!(next_poll_interval(5, false, Some(120)), 120);
        assert_eq!(next_poll_interval(2, false, None), 5);
        assert_eq!(next_poll_interval(5, true, None), 10);
        assert_eq!(next_poll_interval(5, true, Some(8)), 10);
        assert_eq!(next_poll_interval(5, true, Some(20)), 20);
        assert_eq!(next_poll_interval(58, true, None), 63);

        let requested = vec!["compute".to_owned(), "storage".to_owned()];
        let valid_approved = || routes::auth::DevicePollAnswer {
            access_token: Some(Zeroizing::new("hipc_pat_0123456789abcdef".to_owned())),
            token_type: Some("Token".to_owned()),
            token_id: Some("tok_a1b2c3d4e5f60718293a".to_owned()),
            label: Some("MacBook Pro".to_owned()),
            scopes: Some(vec!["s3".to_owned()]),
            created_at: Some("2026-12-08T10:01:12Z".to_owned()),
            expires_at: Slot::Null,
        };
        let ok = validate_approved(valid_approved(), &requested).unwrap();
        assert_eq!(ok.token_id, "tok_a1b2c3d4e5f60718293a");
        assert_eq!(ok.label, "MacBook Pro");
        assert_eq!(ok.scopes, ["storage"]);
        assert_eq!(ok.expires_at, None);

        let with_exp = validate_approved(
            routes::auth::DevicePollAnswer {
                expires_at: Slot::Value("2027-01-01T00:00:00Z".to_owned()),
                ..valid_approved()
            },
            &requested,
        )
        .unwrap();
        assert_eq!(with_exp.expires_at.as_deref(), Some("2027-01-01T00:00:00Z"));

        // Missing, empty, or whitespace-containing `access_token` values return `(None, Error)`.
        for not_header_safe in [
            routes::auth::DevicePollAnswer {
                access_token: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new(String::new())),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("bad token".to_owned())),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new(" hipc_pat_0123456789abcdef ".to_owned())),
                ..valid_approved()
            },
        ] {
            let (orphan, _) = validate_approved(not_header_safe, &requested).unwrap_err();
            assert!(orphan.is_none());
        }

        // Header-safe `access_token` values failing `hipc_pat_` validation still yield `Some(tok)`
        // for immediate self-revocation.
        for wrong_pat in [
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("not_pat_0123456789abcdef".to_owned())),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("hipc_pat_short".to_owned())),
                ..valid_approved()
            },
        ] {
            let (orphan, _) = validate_approved(wrong_pat, &requested).unwrap_err();
            assert!(orphan.is_some());
        }

        let no_details = poll_terminal_error(Error::internal("x"), None, &[]);
        assert!(no_details.details().is_none());
    }

    #[test]
    fn approved_metadata_violations_yield_orphan_pat_for_revocation() {
        let requested = vec!["compute".to_owned(), "storage".to_owned()];
        let valid_approved = || routes::auth::DevicePollAnswer {
            access_token: Some(Zeroizing::new("hipc_pat_0123456789abcdef".to_owned())),
            token_type: Some("Token".to_owned()),
            token_id: Some("tok_a1b2c3d4e5f60718293a".to_owned()),
            label: Some("devbox".to_owned()),
            scopes: Some(vec!["compute".to_owned()]),
            created_at: Some("2026-12-08T10:01:12Z".to_owned()),
            expires_at: Slot::Null,
        };
        let too_many_scopes: Vec<String> = (0..17).map(|_| "compute".to_owned()).collect();
        for bad in [
            routes::auth::DevicePollAnswer {
                token_type: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                token_type: Some("Bearer".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                label: Some("hipc_pat_0123456789abcdefghijklmnopqrstuvwxyzABCDEF".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                token_id: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                token_id: Some("bad_prefix_0123456789abcdef".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                token_id: Some("tok_short".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                label: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                label: Some("bad\nlabel".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: Some(Vec::new()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: Some(too_many_scopes),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: Some(vec!["BAD SCOPE".to_owned()]),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: Some(vec!["unknown".to_owned()]),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                scopes: Some(vec!["account".to_owned()]),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                created_at: None,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                created_at: Some("not-rfc3339".to_owned()),
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                expires_at: Slot::Missing,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                expires_at: Slot::Other,
                ..valid_approved()
            },
            routes::auth::DevicePollAnswer {
                expires_at: Slot::Value("not-rfc3339".to_owned()),
                ..valid_approved()
            },
        ] {
            let (orphan, _) = validate_approved(bad, &requested).unwrap_err();
            assert!(orphan.is_some());
        }
    }
}
