//! Device-code browser sign-in (`hipc auth login --web`): local `--scopes` and `--label`
//! validation, hostname sanitization, headless/SSH detection, response validation, and
//! RFC 8628 polling.

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hippius::routes;
use hippius::{
    Client, Error, Failure, Request, Result, SecretValue, Source, Token, TokenMetadata, view_of,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Login;
use crate::cli::LoginArgs;
use crate::commands::{self, Printed, local_dry_run, object, poll};
use crate::context::{self, Context};

/// Default scopes requested when `--scopes` is omitted: every product scope except `account`.
const DEFAULT_SCOPES: [&str; 5] = ["billing", "compute", "read", "registry", "storage"];

/// Maximum number of scope items accepted on `--scopes`.
const MAX_SCOPES: usize = 16;

/// Hint listing all canonical scopes and the `s3` / `s3:read` aliases.
const VALID_SCOPES_HINT: &str = "pass one or more of `account`, `account:read`, `billing`, \
    `billing:read`, `compute`, `compute:read`, `read`, `registry`, `registry:read`, `storage`, \
    or `storage:read` (`s3` and `s3:read` alias `storage` and `storage:read`)";

/// Hint for an invalid `--label`.
const VALID_LABEL_HINT: &str = "pass `--label` 1 to 64 characters of `A-Z`, `a-z`, `0-9`, `.`, \
    `_`, or `-`, such as `macbook-pro`";

/// Runs `hipc auth login --web`.
pub(super) fn login_web(ctx: &Context<'_>, args: &LoginArgs) -> Result<Printed> {
    let scopes = resolve_scopes(args.scopes.as_deref())?;
    let label = resolve_label(args.label.as_deref())?;
    let login = Login::new(ctx)?;
    let replaces = login.config.has_non_empty_token(&login.profile);
    let opens_browser = detect_should_open_browser(ctx, args.no_browser);
    if ctx.dry_run() {
        let mut fields = login.dry_run(&super::placeholder_token(), replaces)?;
        fields.extend(object([
            ("scopes", json!(scopes)),
            ("label", label.into()),
            ("opens_browser", opens_browser.into()),
        ]));
        return Ok(Printed::Document(local_dry_run("store_token", fields)));
    }
    ctx.confirm_origin(
        &login.target,
        "sign in through the browser and store the token for",
        "the token is then sent there and nowhere else",
    )?;
    if replaces {
        login.confirm_replace(ctx, "a different one")?;
    }
    let client = Client::unauthenticated(&login.target, ctx.request_timeout())?;
    let start = start_device_flow(ctx, &client, &label, &scopes)?;
    ctx.note(&format!(
        "open `{}` in a browser and enter the code `{}`",
        start.verification_uri, start.user_code
    ));
    let opener = browser_opener_program(cfg!(target_os = "macos"));
    maybe_open_browser(ctx, &start.verification_uri, opens_browser, opener);
    let approved = poll_for_token(ctx, &client, &start, (&label, &scopes))?;
    let metadata = TokenMetadata {
        token_id: approved.token_id.clone(),
        label: Some(approved.label.clone()),
        scopes: Some(approved.scopes.clone()),
    };
    let mut doc = login.store_with_metadata(ctx, &approved.token, &metadata)?;
    if let Value::Object(fields) = &mut doc {
        fields.extend(object([
            ("token_id", json!(approved.token_id)),
            ("label", json!(approved.label)),
            ("scopes", json!(approved.scopes)),
            ("created_at", json!(approved.created_at)),
            ("expires_at", json!(approved.expires_at)),
        ]));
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
        "read" => "read",
        "registry" => "registry",
        "registry:read" => "registry:read",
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
        if is_valid_label(label) {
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

fn is_valid_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(is_label_byte)
}

/// Sanitizes raw hostname bytes to `[A-Za-z0-9._-]{1,64}` with leading and trailing
/// punctuation trimmed, falling back to `"hipc"` when nothing usable remains.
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
        "hipc".to_owned()
    } else {
        capped.to_owned()
    }
}

/// Process facts that decide whether `hipc auth login --web` attempts to open a local browser.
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

fn detect_should_open_browser(ctx: &Context<'_>, no_browser: bool) -> bool {
    let ssh = context::env_os("SSH_CONNECTION").is_some()
        || context::env_os("SSH_CLIENT").is_some()
        || context::env_os("SSH_TTY").is_some();
    let has_linux_display =
        context::env_os("DISPLAY").is_some() || context::env_os("WAYLAND_DISPLAY").is_some();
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

const fn browser_opener_program(is_macos: bool) -> &'static str {
    if is_macos { "open" } else { "xdg-open" }
}

fn run_browser_opener(program: &str, verification_uri: &str) -> bool {
    let status = Command::new(program)
        .arg(verification_uri)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    matches!(status, Ok(exit) if exit.success())
}

fn maybe_open_browser(ctx: &Context<'_>, uri: &str, should_open: bool, program: &str) {
    if should_open && !run_browser_opener(program, uri) {
        ctx.note(&format!(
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
) -> Result<ValidatedStart> {
    let request = Request::to(&routes::auth::DEVICE_START, [])
        .json(&routes::auth::DeviceStartBody { label, scopes })
        .about("start the browser sign-in")
        .changes_nothing();
    let response = ctx.send(client, &request)?;
    let secret_doc = SecretValue::new(response.document()?);
    let answer: routes::auth::DeviceStartAnswer = view_of(secret_doc.as_value());
    validate_start(answer)
}

fn validate_start(answer: routes::auth::DeviceStartAnswer) -> Result<ValidatedStart> {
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
    if !is_valid_verification_uri(&verification_uri) {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered with an unsafe `verification_uri`",
        ));
    }
    let Some(raw_expires) = answer.expires_in else {
        return Err(Error::internal(
            "cannot start the browser sign-in: the API answered without `expires_in`",
        ));
    };
    let expires_in = raw_expires.clamp(1, 1800);
    let interval = match answer.interval {
        Some(secs) => secs.clamp(5, 60),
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

/// Validates `verification_uri`: visible ASCII, no query string (`?`), no fragment (`#`), no
/// credentials (`@`), and `https://` (or `http://` strictly to `127.0.0.1`, `[::1]`, or
/// `localhost` for local loopback mock servers).
fn is_valid_verification_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 2048 || !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if uri.contains(['?', '#', '@', '\\']) {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    let authority = match rest.split_once('/') {
        Some((auth, _)) => auth,
        None => rest,
    };
    let (host, after) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        if authority[1..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (&authority[..=end], &authority[end + 1..])
    } else {
        let (host, after) = match authority.find(':') {
            Some(at) => (&authority[..at], &authority[at..]),
            None => (authority, ""),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return false;
        }
        (host, after)
    };
    if !after.is_empty() {
        let Some(port) = after.strip_prefix(':') else {
            return false;
        };
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(num) = port.parse::<u16>() else {
            return false;
        };
        if num == 0 {
            return false;
        }
    }
    match scheme {
        "https" => true,
        "http" => {
            host.eq_ignore_ascii_case("127.0.0.1")
                || host.eq_ignore_ascii_case("localhost")
                || host.eq_ignore_ascii_case("[::1]")
        }
        _ => false,
    }
}

/// Updates the poll interval in seconds for `authorization_pending` (`slow_down = false`) or
/// `slow_down` (`slow_down = true`, RFC 8628 section 3.5: `+5s` persisted for all remaining
/// polls), clamped to `5..=60`.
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
    if candidate < 5 {
        5
    } else if candidate > 60 {
        60
    } else {
        candidate
    }
}

struct ApprovedToken {
    token: Token,
    token_id: Option<String>,
    label: String,
    scopes: Vec<String>,
    created_at: Option<String>,
    expires_at: Option<String>,
}

fn poll_for_token(
    ctx: &Context<'_>,
    client: &Client,
    start: &ValidatedStart,
    fallback: (&str, &[String]),
) -> Result<ApprovedToken> {
    let device_code = start.device_code.as_str();
    let code_redactions = hippius::redactions([device_code]);
    let request = Request::to(&routes::auth::DEVICE_POLL, [])
        .json(&routes::auth::DevicePollBody { device_code })
        .about("poll the browser sign-in")
        .changes_nothing();
    let deadline = Instant::now() + Duration::from_secs(start.expires_in);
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
        match ctx.send(client, &request) {
            Ok(response) => {
                let doc = match response.document() {
                    Ok(doc) => doc,
                    Err(error) => return Err(error.redacted_all(&code_redactions)),
                };
                let secret_doc = SecretValue::new(doc);
                let answer: routes::auth::DevicePollAnswer = view_of(secret_doc.as_value());
                return validate_approved(answer, fallback.0, fallback.1);
            }
            Err(error) if error.http_status() == Some(400) => {
                let poll_err: routes::auth::DevicePollError = match error.details() {
                    Some(details) => view_of(details),
                    None => routes::auth::DevicePollError::default(),
                };
                match poll_err.error.as_deref() {
                    Some("authorization_pending") => {
                        failures = 0;
                        interval_secs = next_poll_interval(interval_secs, false, poll_err.interval);
                    }
                    Some("slow_down") => {
                        failures = 0;
                        interval_secs = next_poll_interval(interval_secs, true, poll_err.interval);
                    }
                    Some("access_denied") => {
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

fn validate_approved(
    answer: routes::auth::DevicePollAnswer,
    fallback_label: &str,
    fallback_scopes: &[String],
) -> Result<ApprovedToken> {
    let Some(raw_token) = answer.access_token else {
        return Err(Error::internal(
            "cannot complete the browser sign-in: the API answered without `access_token`",
        ));
    };
    let Ok(token) = Token::new(&raw_token, &Source::Default) else {
        return Err(Error::internal(
            "cannot complete the browser sign-in: the API answered with a malformed `access_token`",
        ));
    };
    let token_id = match answer.token_id {
        Some(id) if is_clean_id(&id) => Some(id),
        _ => None,
    };
    let label = match answer.label {
        Some(lbl) if is_valid_label(&lbl) => lbl,
        _ => fallback_label.to_owned(),
    };
    let scopes = normalize_approved_scopes(answer.scopes.as_deref(), fallback_scopes);
    let created_at = match answer.created_at {
        Some(ts) if is_clean_timestamp(&ts) => Some(ts),
        _ => None,
    };
    let expires_at = match answer.expires_at {
        Some(ts) if is_clean_timestamp(&ts) => Some(ts),
        _ => None,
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

fn is_clean_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_clean_timestamp(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn normalize_approved_scopes(server: Option<&[String]>, fallback: &[String]) -> Vec<String> {
    let Some(items) = server else {
        return fallback.to_vec();
    };
    if items.is_empty() || items.len() > 32 || !items.iter().all(|s| is_scope_token(s)) {
        return fallback.to_vec();
    }
    let mut sorted = BTreeSet::new();
    for item in items {
        let name = match canonical_scope(item) {
            Some(known) => known.to_owned(),
            None => item.clone(),
        };
        sorted.insert(name);
    }
    sorted.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use hippius::Code;

    use super::*;
    use crate::cli::Cli;
    use crate::output::{Mode, Terminal};
    use crate::spec::Asks;

    #[test]
    fn scopes_default_normalize_deduplicate_and_reject_invalid() {
        assert_eq!(
            resolve_scopes(None).unwrap(),
            ["billing", "compute", "read", "registry", "storage"]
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
            "read".to_owned(),
            "registry".to_owned(),
            "registry:read".to_owned(),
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
                "read",
                "registry",
                "registry:read",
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

        assert_eq!(sanitize_hostname(b""), "hipc");
        assert_eq!(sanitize_hostname(b"...---___"), "hipc");
        assert_eq!(sanitize_hostname(b"\xff\xfe"), "hipc");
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

        assert_eq!(browser_opener_program(true), "open");
        assert_eq!(browser_opener_program(false), "xdg-open");

        let cli = Cli::try_parse_from(["hipc", "--quiet", "version"]).unwrap();
        let terminal = Terminal::detect();
        let ctx = Context::new(&cli.global, &terminal, Mode::Text, &[], Asks::Never);
        maybe_open_browser(
            &ctx,
            "https://console.hippius.com/auth/device",
            false,
            "false",
        );
        maybe_open_browser(
            &ctx,
            "https://console.hippius.com/auth/device",
            true,
            "true",
        );
        maybe_open_browser(
            &ctx,
            "https://console.hippius.com/auth/device",
            true,
            "false",
        );
        maybe_open_browser(
            &ctx,
            "https://console.hippius.com/auth/device",
            true,
            "/nonexistent/hipc-no-such-browser-opener",
        );
    }

    #[test]
    fn verification_uri_and_start_validators_reject_unsafe_fields() {
        for good in [
            "https://console.hippius.com/auth/device",
            "https://console.hippius.com:8443/auth/device",
            "https://console.hippius.com",
            "http://127.0.0.1:8080/auth/device",
            "http://[::1]:8080/auth/device",
            "http://localhost:3000/auth/device",
        ] {
            assert!(is_valid_verification_uri(good), "{good}");
        }
        for bad in [
            "",
            &format!("https://console.hippius.com/{}", "a".repeat(2048)),
            "https://console.hippius.com/auth/device?code=SECRET",
            "https://console.hippius.com/auth/device#frag",
            "https://user:pass@console.hippius.com/auth/device",
            "https://console.hippius.com\\evil",
            "https://console.hippius.com/auth/\u{1b}[31m",
            "http://console.hippius.com/auth/device",
            "ftp://console.hippius.com/auth/device",
            "console.hippius.com/auth/device",
            "https:///auth/device",
            "https://[unclosed/auth",
            "https://[not-ipv6]/auth",
            "https://[::1]extra/auth",
            "https://bad_host/auth",
            "https://console.hippius.com:/auth",
            "https://console.hippius.com:abc/auth",
            "https://console.hippius.com:0/auth",
            "https://console.hippius.com:65536/auth",
        ] {
            assert!(!is_valid_verification_uri(bad), "{bad}");
        }

        let valid = || routes::auth::DeviceStartAnswer {
            device_code: Some(Zeroizing::new("hipc_dev_valid_12345".to_owned())),
            user_code: Some("WDJB-MJHT".to_owned()),
            verification_uri: Some("https://console.hippius.com/auth/device".to_owned()),
            expires_in: Some(0),
            interval: Some(1),
        };
        let clamped = validate_start(valid()).unwrap();
        assert_eq!((clamped.expires_in, clamped.interval), (1, 5));
        let high = validate_start(routes::auth::DeviceStartAnswer {
            expires_in: Some(99_999),
            interval: None,
            ..valid()
        })
        .unwrap();
        assert_eq!((high.expires_in, high.interval), (1800, 5));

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
                verification_uri: Some("http://evil.example/device".to_owned()),
                ..valid()
            },
            routes::auth::DeviceStartAnswer {
                expires_in: None,
                ..valid()
            },
        ] {
            assert!(validate_start(invalid).is_err());
        }
    }

    #[test]
    fn poll_interval_and_approved_validators_normalize_and_clamp() {
        assert_eq!(next_poll_interval(5, false, None), 5);
        assert_eq!(next_poll_interval(5, false, Some(2)), 5);
        assert_eq!(next_poll_interval(5, false, Some(12)), 12);
        assert_eq!(next_poll_interval(12, false, Some(8)), 12);
        assert_eq!(next_poll_interval(5, false, Some(120)), 60);
        assert_eq!(next_poll_interval(2, false, None), 5);
        assert_eq!(next_poll_interval(5, true, None), 10);
        assert_eq!(next_poll_interval(5, true, Some(8)), 10);
        assert_eq!(next_poll_interval(5, true, Some(20)), 20);
        assert_eq!(next_poll_interval(58, true, None), 60);

        let fallback_scopes = vec!["compute".to_owned()];
        assert!(
            validate_approved(
                routes::auth::DevicePollAnswer::default(),
                "devbox",
                &fallback_scopes,
            )
            .is_err()
        );
        assert!(
            validate_approved(
                routes::auth::DevicePollAnswer {
                    access_token: Some(Zeroizing::new("bad token".to_owned())),
                    ..routes::auth::DevicePollAnswer::default()
                },
                "devbox",
                &fallback_scopes,
            )
            .is_err()
        );

        let approved = validate_approved(
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("hipc_pat_0123456789abcdef".to_owned())),
                token_id: Some("bad id!".to_owned()),
                label: Some("bad label!".to_owned()),
                scopes: Some(vec!["s3".to_owned(), "future:scope".to_owned()]),
                created_at: Some("bad ts".to_owned()),
                expires_at: Some("2027-01-01T00:00:00Z".to_owned()),
            },
            "devbox",
            &fallback_scopes,
        )
        .unwrap();
        assert_eq!(approved.token_id, None);
        assert_eq!(approved.label, "devbox");
        assert_eq!(approved.scopes, ["future:scope", "storage"]);
        assert_eq!(approved.created_at, None);
        assert_eq!(approved.expires_at.as_deref(), Some("2027-01-01T00:00:00Z"));

        let fallback_used = validate_approved(
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("hipc_pat_0123456789abcdef".to_owned())),
                token_id: Some("tok_ok_1".to_owned()),
                label: Some("macbook".to_owned()),
                scopes: Some(vec!["BAD SCOPE".to_owned()]),
                created_at: Some("2026-12-08T10:00:00Z".to_owned()),
                expires_at: None,
            },
            "devbox",
            &fallback_scopes,
        )
        .unwrap();
        assert_eq!(fallback_used.token_id.as_deref(), Some("tok_ok_1"));
        assert_eq!(fallback_used.label, "macbook");
        assert_eq!(fallback_used.scopes, fallback_scopes);
        assert_eq!(
            fallback_used.created_at.as_deref(),
            Some("2026-12-08T10:00:00Z")
        );

        let none_scopes = validate_approved(
            routes::auth::DevicePollAnswer {
                access_token: Some(Zeroizing::new("hipc_pat_0123456789abcdef".to_owned())),
                scopes: None,
                ..routes::auth::DevicePollAnswer::default()
            },
            "devbox",
            &fallback_scopes,
        )
        .unwrap();
        assert_eq!(none_scopes.scopes, fallback_scopes);

        let no_details = poll_terminal_error(Error::internal("x"), None, &[]);
        assert!(no_details.details().is_none());
    }
}
