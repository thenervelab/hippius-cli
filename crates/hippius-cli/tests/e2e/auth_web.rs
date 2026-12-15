//! End-to-end tests for `hippius auth login --web` (device-code browser sign-in) and
//! `hippius auth logout [--local-only]` (server-side self-revocation).

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hippius::routes::{account, auth};
use serde_json::{Value, json};

use crate::common::terminal::{Screen, pty};
use crate::common::{
    self, ACCOUNTS, Hippius, Home, ME, MEMBER, PROJECT, Reply, Server, no_server, route_each_of,
    route_of,
};

const DEV_CODE: &str = "hipc_dev_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v";
const PAT_TOKEN: &str = "hipc_pat_0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
/// What the self-revocation answers once the token is revoked.
const REVOKED: &str = r#"{"revoked":true,"token_id":"tok_a1b2c3d4e5f60718293a"}"#;
/// The `token_id` the browser sign-in stores beside its token, which marks a token the logout
/// revokes by default.
const TOKEN_ID: &str = "tok_a1b2c3d4e5f60718293a";

fn start_json(verification_uri: &str, expires_in: u64, interval: u64) -> String {
    json!({
        "device_code": DEV_CODE,
        "user_code": "WDJB-MJHT",
        "verification_uri": verification_uri,
        "verification_uri_complete": format!("{verification_uri}?code=WDJB-MJHT"),
        "expires_in": expires_in,
        "interval": interval,
        "label": "macbook-pro",
        "scopes": ["billing", "compute", "dns", "read", "registry", "storage"],
    })
    .to_string()
}

fn approved_json(label: &str, scopes: &[&str]) -> String {
    json!({
        "access_token": PAT_TOKEN,
        "token_type": "Token",
        "token_id": "tok_a1b2c3d4e5f60718293a",
        "label": label,
        "scopes": scopes,
        "created_at": "2026-12-08T10:01:12Z",
        "expires_at": null,
    })
    .to_string()
}

#[test]
fn web_login_polls_unauthenticated_stores_metadata_and_manual_login_clears_it() {
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_each_of(
            &auth::DEVICE_POLL,
            [],
            vec![
                Reply::json(400, r#"{"error":"authorization_pending","interval":5}"#),
                Reply::json(400, r#"{"error":"slow_down","interval":10}"#),
                Reply::json(200, &approved_json("devbox", &["compute", "storage"])),
            ],
        ),
        route_of(&account::ACCOUNTS, [], Reply::json(200, ACCOUNTS)),
        route_of(&account::USER, [], Reply::json(200, ME)),
    ]);

    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"old-stored-token-0000\"\ntoken_origin = \"{}\"\n",
        server.url()
    ));

    let run = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .env("HIPPIUS_PROJECT", PROJECT)
        .run(&[
            "--output",
            "text",
            "auth",
            "login",
            "--web",
            "--no-browser",
            "--scopes",
            "s3,compute",
            "--scopes",
            "storage",
            "--label",
            "devbox",
            "--yes",
        ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stderr().contains(
        "note: open `https://console.hippius.com/auth/device` in a browser and enter the code \
             `WDJB-MJHT`; the console lists the new token as `devbox`\n"
    ));
    assert!(run.stderr().contains("warning: `HIPPIUS_TOKEN` is set"));
    assert!(
        run.stderr().contains(
            "warning: this sign-in did not revoke the token it replaced; if that one is still \
             valid, revoke it at `https://console.hippius.com/dashboard/settings`\n"
        ),
        "{}",
        run.stderr()
    );
    for leaked in [PAT_TOKEN, DEV_CODE] {
        assert!(!run.stdout().contains(leaked) && !run.stderr().contains(leaked));
    }

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[0].json(),
        json!({"label": "devbox", "scopes": ["compute", "storage"]})
    );
    assert_eq!(requests[1].json(), json!({"device_code": DEV_CODE}));
    for req in &requests {
        assert_eq!(req.header("authorization"), None);
        assert_eq!(req.header("x-hippius-account"), None);
        assert_eq!(req.header("x-hippius-project"), None);
    }

    let status = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(status["token_source"], "config");
    assert_eq!(status["token_id"], "tok_a1b2c3d4e5f60718293a");
    assert_eq!(status["token_label"], "devbox");
    assert_eq!(status["scopes"], json!(["compute", "storage"]));
    assert_eq!(status["token_preview"], "CDEF");

    // Replacing with `--token-file` clears stale `token_id`, `token_label`, and `scopes`.
    let manual = home.file("manual.tok", b"manual-replacement-token-9876\n");
    Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "login",
            "--token-file",
            manual.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    let after = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(after["token_id"], Value::Null);
    assert_eq!(after["token_label"], Value::Null);
    assert_eq!(after["scopes"], Value::Null);
    assert_eq!(after["token_preview"], "9876");
}

#[test]
fn web_login_prints_verification_notice_even_in_json_and_quiet_modes() {
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("ci-box", &["read"])),
        ),
    ]);
    let home = Home::new();
    let run = Hippius::tokenless(&home, &server).run(&[
        "--json",
        "--quiet",
        "auth",
        "login",
        "--web",
        "--no-browser",
        "--label",
        "ci-box",
        "--yes",
    ]);
    let doc = run.ok_with_notes();
    assert_eq!(doc["token_stored"], true);
    assert_eq!(doc.get("warnings"), None);
    assert_eq!(doc["token_id"], "tok_a1b2c3d4e5f60718293a");
    assert_eq!(
        run.stderr(),
        "note: open `https://console.hippius.com/auth/device` in a browser and enter the code \
         `WDJB-MJHT`; the console lists the new token as `ci-box`\n"
    );
}

#[test]
fn web_login_dry_run_and_preflight_guards_send_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();

    let dry = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--web", "--dry-run"])
        .ok();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    assert_eq!(
        dry["requests"][0]["url"],
        "https://api.hippius.com/api/auth/device/start/"
    );
    assert_eq!(
        dry["requests"][1]["url"],
        "https://api.hippius.com/api/auth/device/poll/"
    );
    assert!(dry.get("action").is_none());
    assert_eq!(dry["profile"], "default");
    assert_eq!(dry["token_stored"], true);
    assert_eq!(dry["replaces_token"], false);
    assert_eq!(dry["token_origin"], "https://api.hippius.com");
    assert_eq!(
        dry["scopes"],
        json!(["billing", "compute", "dns", "read", "registry", "storage"])
    );
    assert!(dry["label"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(dry["opens_browser"], false);

    let opt_in_dry = Hippius::new(&home)
        .run(&[
            "--dry-run",
            "auth",
            "login",
            "--web",
            "--scopes",
            "compute,dns,dns:read,sandbox,sandbox:read",
        ])
        .ok();
    assert_eq!(
        opt_in_dry["scopes"],
        json!(["compute", "dns", "dns:read", "sandbox", "sandbox:read"])
    );
    assert!(!home.config().exists());

    for args in [
        &[
            "auth",
            "login",
            "--web",
            "--scopes",
            "invalid_scope",
            "--yes",
        ][..],
        &["auth", "login", "--web", "--scopes", "BAD!", "--yes"],
        &["auth", "login", "--web", "--scopes", "", "--yes"],
        &["auth", "login", "--web", "--label", "bad label", "--yes"],
    ] {
        Hippius::tokenless(&home, &server)
            .run(args)
            .fails(2, "usage");
    }

    Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--web", "--no-browser"])
        .fails(2, "confirmation_required");

    home.write_config(
        "[profiles.default]\ntoken = \"existing-tok-1234\"\ntoken_origin = \"https://api.hippius.com\"\n",
    );
    let dry_replace = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--web", "--dry-run"])
        .ok();
    assert_eq!(dry_replace["replaces_token"], true);
    Hippius::without_api_url(&home)
        .run(&["auth", "login", "--web", "--no-browser"])
        .fails(2, "confirmation_required");

    assert!(server.requests().is_empty());
}

#[test]
fn web_login_handles_denied_expired_and_invalid_grant_responses() {
    let home = Home::new();

    let denied_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(200, &start_json("http://127.0.0.1:8080/device", 600, 5)),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(400, r#"{"error":"access_denied"}"#),
        ),
    ]);
    let err = Hippius::tokenless(&home, &denied_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "auth");
    assert_eq!(err["message"], "sign-in was denied in the console");
    assert!(err["hint"].as_str().unwrap().contains("auth login --web"));
    assert!(!home.config().exists());

    let expired_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(200, &start_json("http://[::1]:8080/device", 600, 5)),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(400, r#"{"error":"expired_token"}"#),
        ),
    ]);
    let err = Hippius::tokenless(&home, &expired_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "timeout");
    assert_eq!(
        err["message"],
        "the device code expired before sign-in completed"
    );

    let deadline_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(200, &start_json("http://localhost:8080/device", 1, 5)),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(503, r#"{"detail":"busy"}"#).header("Retry-After", "5"),
        ),
    ]);
    let err = Hippius::tokenless(&home, &deadline_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "timeout");
    assert_eq!(err["side_effects"], "partial");
    assert_eq!(
        err["message"],
        "the device code expired before sign-in completed"
    );
}

#[test]
fn web_login_recovers_from_transient_503_and_scrubs_upstream_leaks() {
    let home = Home::new();
    let encoded_pat = "hipc%5Fpat%5F0123456789abcdef";
    let invalid_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(
                400,
                &format!(
                    r#"{{"error":"invalid_grant","detail":"leaked {DEV_CODE}, {PAT_TOKEN}, and {encoded_pat}"}}"#
                ),
            ),
        ),
    ]);
    let run = Hippius::tokenless(&home, &invalid_srv).run(&[
        "auth",
        "login",
        "--web",
        "--no-browser",
        "--yes",
    ]);
    let err = run.fails_with_notes(1, "auth");
    for secret in [DEV_CODE, PAT_TOKEN, encoded_pat] {
        assert!(!run.stderr().contains(secret));
    }
    assert!(
        err["details"]["detail"]
            .as_str()
            .unwrap()
            .contains("<redacted>")
    );

    let recover_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_each_of(
            &auth::DEVICE_POLL,
            [],
            vec![
                Reply::json(503, r#"{"detail":"restarting"}"#),
                Reply::json(200, &approved_json("laptop", &["read"])),
            ],
        ),
    ]);
    let ok_home = Home::new();
    let ok_run = Hippius::tokenless(&ok_home, &recover_srv).run(&[
        "--output",
        "text",
        "auth",
        "login",
        "--web",
        "--no-browser",
        "--yes",
    ]);
    assert_eq!(ok_run.code(), Some(0), "{}", ok_run.stderr());
    assert!(
        ok_run
            .stderr()
            .contains("signed in and stored the token; run ")
    );
}

#[test]
fn web_login_rejects_malformed_poll_bodies_without_leaking_device_code() {
    let home = Home::new();
    // A `200` that cannot be read, or a 5xx, may have issued a token nobody holds, so it is
    // `partial` and names the console; an answer that is not an approval changed nothing.
    for (reply, expected_code, side_effects) in [
        (
            Reply::bytes(200, "text/plain", b"not json"),
            "internal",
            "partial",
        ),
        (
            Reply::json(200, r#"{"access_token":" hipc_pat_0123456789abcdef "}"#),
            "internal",
            "partial",
        ),
        (
            Reply::json(400, r#"{"error":"weird_error"}"#),
            "validation",
            "none",
        ),
        (
            Reply::bytes(400, "text/plain", b"bad request"),
            "validation",
            "none",
        ),
        (
            Reply::json(500, r#"{"detail":"boom"}"#),
            "internal",
            "partial",
        ),
    ] {
        let srv = Server::start(vec![
            route_of(
                &auth::DEVICE_START,
                [],
                Reply::json(
                    200,
                    &start_json("https://console.hippius.com/auth/device", 600, 5),
                ),
            ),
            route_of(&auth::DEVICE_POLL, [], reply),
        ]);
        let run = Hippius::tokenless(&home, &srv).run(&[
            "auth",
            "login",
            "--web",
            "--no-browser",
            "--yes",
        ]);
        let err = run.fails_with_notes(1, expected_code);
        assert_eq!(err["side_effects"], side_effects);
        assert_eq!(
            err["hint"]
                .as_str()
                .is_some_and(|hint| hint.contains("https://console.hippius.com/dashboard/settings")),
            side_effects == "partial"
        );
        assert!(!run.stderr().contains(DEV_CODE));
    }
}

#[test]
fn web_login_requires_exact_200_and_revokes_non_pat_bearers() {
    let home = Home::new();

    // 1. `device/start` returning `201` is rejected before printing any code or polling.
    let start_201 = Server::start(vec![route_of(
        &auth::DEVICE_START,
        [],
        Reply::json(
            201,
            &start_json("https://console.hippius.com/auth/device", 600, 5),
        ),
    )]);
    let err_start = Hippius::tokenless(&home, &start_201)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails(1, "internal");
    assert!(
        err_start["message"]
            .as_str()
            .unwrap()
            .contains("the API answered `201`, not `200`")
    );

    // 2. `device/poll` returning `201` with a bearer token revokes it and fails `internal`.
    let poll_201_tok = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(201, &approved_json("desktop", &["compute"])),
        ),
        route_of(&auth::TOKEN_REVOKE_SELF, [], Reply::json(200, REVOKED)),
    ]);
    let err_201 = Hippius::tokenless(&home, &poll_201_tok)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "internal");
    assert_eq!(err_201["side_effects"], "partial");
    assert!(
        err_201["message"]
            .as_str()
            .unwrap()
            .contains("the issued token was revoked on the server")
    );
    assert_eq!(poll_201_tok.requests().len(), 3);

    // 3. `device/poll` returning `202` without a bearer token fails `internal` with `none`.
    for reply in [
        Reply::json(202, r#"{"status":"queued"}"#),
        Reply::bytes(202, "text/plain", b"queued"),
    ] {
        let poll_202 = Server::start(vec![
            route_of(
                &auth::DEVICE_START,
                [],
                Reply::json(
                    200,
                    &start_json("https://console.hippius.com/auth/device", 600, 5),
                ),
            ),
            route_of(&auth::DEVICE_POLL, [], reply),
        ]);
        let err_202 = Hippius::tokenless(&home, &poll_202)
            .run(&["auth", "login", "--web", "--no-browser", "--yes"])
            .fails_with_notes(1, "internal");
        assert_eq!(err_202["side_effects"], "none");
    }
}

#[test]
fn web_login_revokes_wrong_prefix_bearer_and_notes_failed_cleanup() {
    let home = Home::new();
    let non_pat_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, r#"{"access_token":"not_a_pat_token_12345"}"#),
        ),
        route_of(
            &auth::TOKEN_REVOKE_SELF,
            [],
            Reply::json(500, r#"{"detail":"down"}"#),
        ),
    ]);
    let err_non_pat = Hippius::tokenless(&home, &non_pat_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "internal");
    assert_eq!(err_non_pat["side_effects"], "partial");
    assert!(
        err_non_pat["message"]
            .as_str()
            .unwrap()
            .contains("could not revoke the issued token on the server")
    );
    assert_eq!(
        err_non_pat["hint"],
        "revoke the token this sign-in created at \
         `https://console.hippius.com/dashboard/settings`, then sign in again"
    );
    assert_eq!(
        non_pat_srv.requests()[2].header("authorization"),
        Some("Token not_a_pat_token_12345")
    );
}

/// On macOS `hippius` runs `/usr/bin/open`, not the first `open` on `PATH`, so a debug build is
/// told to run the stand-in in `bin`; elsewhere it finds the stand-in on `PATH`.
fn opener_override(bin: &std::path::Path) -> Option<(&'static str, std::path::PathBuf)> {
    cfg!(target_os = "macos").then(|| ("HIPPIUS_TEST_BROWSER_OPENER", bin.join("open")))
}

/// Stand-ins for `xdg-open` and `open` in `bin`: each logs its arguments to `opened_log` and
/// its environment to `env_log`, and fails while `fail_flag` exists.
fn write_openers(
    bin: &std::path::Path,
    opened_log: &std::path::Path,
    env_log: &std::path::Path,
    fail_flag: &std::path::Path,
) {
    for tool in ["xdg-open", "open"] {
        let path = bin.join(tool);
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nenv > '{}'\n[ ! -e '{}' ]\n",
            opened_log.display(),
            env_log.display(),
            fail_flag.display()
        );
        std::fs::write(&path, script).expect("write the stand-in opener");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("make the stand-in opener executable");
    }
}

#[test]
fn web_login_in_a_pty_spawns_or_skips_browser_opener() {
    let home = Home::new();
    let bin = home.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let opened_log = home.path().join("opened.log");
    let env_log = home.path().join("env.log");
    let fail_flag = home.path().join("fail-opener");
    write_openers(&bin, &opened_log, &env_log, &fail_flag);
    let path_env = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let make_server = || {
        Server::start(vec![
            route_of(
                &auth::DEVICE_START,
                [],
                Reply::json(
                    200,
                    &start_json("https://console.hippius.com/auth/device", 600, 5),
                ),
            ),
            route_of(
                &auth::DEVICE_POLL,
                [],
                Reply::json(200, &approved_json("desktop", &["compute"])),
            ),
        ])
    };
    let run_pty = |home: &Home, url: &str, extra_env: &[(&str, &str)]| -> (Option<i32>, String) {
        let (master, terminal) = pty();
        let side = || Stdio::from(terminal.try_clone().unwrap());
        let mut cmd = common::command(home);
        cmd.env("HIPPIUS_API_URL", url)
            .env("PATH", &path_env)
            .env("DISPLAY", ":99")
            .env("HIPPIUS_TOKEN_ORIGIN", url)
            .envs(opener_override(&bin))
            .envs(extra_env.iter().copied())
            .args(["--output", "text", "auth", "login", "--web", "--yes"])
            .stdin(side())
            .stdout(side())
            .stderr(side());
        let child = cmd.spawn().unwrap();
        drop(cmd);
        let keyboard = std::fs::File::from(master);
        let screen = Screen::read(&keyboard);
        let status = common::finish(child, None, &["auth", "login", "--web"]).status;
        let shown = screen.close();
        drop(terminal);
        (status.code(), shown)
    };

    let srv1 = make_server();
    let (code, shown) = run_pty(&home, srv1.url(), &[]);
    assert_eq!(code, Some(0), "{shown}");
    assert_eq!(
        std::fs::read_to_string(&opened_log).unwrap(),
        "https://console.hippius.com/auth/device\n"
    );
    assert!(!shown.contains("could not open a browser automatically"));
    // The opener, and so the browser, gets the environment without `hippius`'s own variables.
    let opener_env = std::fs::read_to_string(&env_log).unwrap();
    assert!(opener_env.contains("DISPLAY=:99\n"), "{opener_env}");
    assert!(
        !opener_env
            .lines()
            .any(|line| line.starts_with("HIPPIUS_") || line.starts_with("HIPC_")),
        "{opener_env}"
    );

    std::fs::write(&fail_flag, "1").unwrap();
    let srv2 = make_server();
    let (code, shown) = run_pty(&home, srv2.url(), &[]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(
            "note: could not open a browser automatically; open \
             `https://console.hippius.com/auth/device` manually"
        ),
        "{shown}"
    );

    std::fs::remove_file(&opened_log).unwrap();
    let mut headless: Vec<&[(&str, &str)]> =
        vec![&[("SSH_CONNECTION", "10.0.0.1 1234 10.0.0.2 22")]];
    if cfg!(target_os = "linux") {
        headless.push(&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "   ")]);
    }
    for headless_env in headless {
        let srv = make_server();
        let (code, _) = run_pty(&home, srv.url(), headless_env);
        assert_eq!(code, Some(0));
        assert!(!opened_log.exists(), "opener must not run when headless");
    }
}

/// A login with no flag at a terminal is the browser sign-in: it shows the address and the
/// code, polls, and stores the token, and never asks for a pasted one. Its dry run names the
/// two requests of that sign-in. Over SSH no browser is opened.
#[test]
fn a_bare_login_at_a_terminal_signs_in_through_the_browser() {
    let run_pty = |home: &Home, url: &str, flags: &[&str]| -> (Option<i32>, String) {
        let (master, terminal) = pty();
        let side = || Stdio::from(terminal.try_clone().unwrap());
        let mut cmd = common::command(home);
        cmd.env("HIPPIUS_API_URL", url)
            .env("SSH_CONNECTION", "10.0.0.1 1234 10.0.0.2 22")
            .args(["--output", "text"])
            .args(flags)
            .args(["auth", "login"])
            .stdin(side())
            .stdout(side())
            .stderr(side());
        let child = cmd.spawn().unwrap();
        drop(cmd);
        let keyboard = std::fs::File::from(master);
        let screen = Screen::read(&keyboard);
        let status = common::finish(child, None, &["auth", "login"]).status;
        let shown = screen.close();
        drop(terminal);
        (status.code(), shown)
    };
    let home = Home::new();
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"])),
        ),
    ]);

    let (code, shown) = run_pty(&home, server.url(), &["--dry-run"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("/api/auth/device/start/"), "{shown}");
    assert!(shown.contains("/api/auth/device/poll/"), "{shown}");
    assert!(server.requests().is_empty());
    assert!(!home.config().exists());

    let (code, shown) = run_pty(&home, server.url(), &["--yes"]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(
            "open `https://console.hippius.com/auth/device` in a browser and enter the code \
             `WDJB-MJHT`; the console lists the new token as `"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "`; nothing typed here is read: to store a token you already hold, stop this command \
             and run `hippius --api-url {} auth login --paste`",
            server.url()
        )),
        "{shown}"
    );
    assert!(!shown.contains("paste the token"), "{shown}");
    assert!(!shown.contains(PAT_TOKEN), "{shown}");
    assert!(home.config_text().contains(PAT_TOKEN));
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].header("authorization"), None);
    assert_eq!(requests[1].json(), json!({"device_code": DEV_CODE}));
}

/// What is typed while the browser sign-in waits is discarded before it exits, so the next
/// prompt starts empty: the next line read from the terminal is the one typed after.
#[test]
fn what_is_typed_while_the_sign_in_waits_is_discarded() {
    let approved = Arc::new(AtomicBool::new(false));
    let ready = Arc::clone(&approved);
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::from_fn(move |_| {
                if ready.load(Ordering::SeqCst) {
                    Reply::json(200, &approved_json("desktop", &["compute"]))
                } else {
                    Reply::json(400, r#"{"error":"authorization_pending"}"#)
                }
            }),
        ),
    ]);
    let home = Home::new();
    let (master, terminal) = pty();
    let side = || Stdio::from(terminal.try_clone().unwrap());
    let mut cmd = common::command(&home);
    cmd.env("HIPPIUS_API_URL", server.url())
        .args(["--output", "text", "auth", "login", "--no-browser", "--yes"])
        .stdin(side())
        .stdout(side())
        .stderr(side());
    let child = cmd.spawn().unwrap();
    drop(cmd);
    let mut keyboard = std::fs::File::from(master);
    let screen = Screen::read(&keyboard);
    screen.wait_until("the code", |shown| shown.contains("WDJB-MJHT"), || false);
    keyboard.write_all(b"typed-while-waiting\r").unwrap();
    // The terminal shows a line once it holds it.
    screen.wait_until(
        "the typed line",
        |shown| shown.contains("typed-while-waiting"),
        || false,
    );
    approved.store(true, Ordering::SeqCst);
    let status = common::finish(child, None, &["auth", "login"]).status;
    keyboard.write_all(b"typed-after\r").unwrap();
    let mut line = String::new();
    BufReader::new(&terminal).read_line(&mut line).unwrap();
    let shown = screen.close();
    assert_eq!(status.code(), Some(0), "{shown}");
    assert_eq!(line, "typed-after\n");
}

/// Once a poll may have been sent and its answer did not come, a token may have been issued
/// that nobody holds, so a later failure of any kind is `partial`, is not retryable, and names
/// the console. A poll that went through in the end is a sign-in as any other.
#[test]
fn a_failure_after_a_lost_poll_answer_names_the_token_it_may_have_created() {
    let cut_short = Reply::raw(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{",
    );
    let used = || Reply::json(400, r#"{"error":"invalid_grant"}"#);
    let gateway = |status| Reply::json(status, "{}");
    for (replies, code) in [
        (vec![gateway(502), used()], "auth"),
        (vec![gateway(504), used()], "auth"),
        (vec![cut_short, used()], "auth"),
        (vec![Reply::never(), used()], "auth"),
        (
            vec![
                gateway(502),
                Reply::json(400, r#"{"error":"expired_token"}"#),
            ],
            "timeout",
        ),
        (
            vec![gateway(502), Reply::json(400, r#"{"error":"other"}"#)],
            "validation",
        ),
        (vec![gateway(503)], "unavailable"),
    ] {
        let home = Home::new();
        let server = Server::start(vec![
            route_of(
                &auth::DEVICE_START,
                [],
                Reply::json(
                    200,
                    &start_json("https://console.hippius.com/auth/device", 600, 5),
                ),
            ),
            route_each_of(&auth::DEVICE_POLL, [], replies),
        ]);
        let error = Hippius::tokenless(&home, &server)
            .run(&[
                "--request-timeout",
                "1",
                "auth",
                "login",
                "--web",
                "--no-browser",
                "--yes",
            ])
            .fails_with_notes(1, code);
        assert_eq!(error["side_effects"], "partial", "{error}");
        assert_eq!(error["retryable"], false, "{error}");
        assert_eq!(
            error["hint"],
            "remove the token this sign-in may have created in the console at \
             `https://console.hippius.com/dashboard/settings`, then sign in again"
        );
        assert!(!home.config().exists());
    }
}

/// A later answer that says the code is unused, or that the sign-in was denied, shows that no
/// token was issued, so the failure changed nothing.
#[test]
fn a_failure_after_a_poll_that_shows_no_token_was_issued_changed_nothing() {
    let refused = |error| Reply::json(400, &format!(r#"{{"error":"{error}"}}"#));
    let lost = || Reply::json(502, "{}");
    for (replies, code) in [
        (vec![lost(), refused("access_denied")], "auth"),
        (
            vec![
                lost(),
                refused("authorization_pending"),
                refused("expired_token"),
            ],
            "timeout",
        ),
    ] {
        let home = Home::new();
        let start = start_json("https://console.hippius.com/auth/device", 600, 5);
        let server = Server::start(vec![
            route_of(&auth::DEVICE_START, [], Reply::json(200, &start)),
            route_each_of(&auth::DEVICE_POLL, [], replies),
        ]);
        let error = Hippius::tokenless(&home, &server)
            .run(&["auth", "login", "--web", "--no-browser", "--yes"])
            .fails_with_notes(1, code);
        assert_eq!(error["side_effects"], "none", "{error}");
        let hint = error["hint"].as_str().unwrap();
        assert!(
            hint.ends_with("auth login --web` to start a new browser sign-in"),
            "{hint}"
        );
    }
}

/// A sign-in that replaces a token an earlier one stored names it by its `token_id`, in the
/// `warnings` of the JSON document too: it is stored nowhere now, and may still be valid.
#[test]
fn a_sign_in_names_the_token_it_replaced() {
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"])),
        ),
    ]);
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"old-stored-token-0000\"\ntoken_origin = \"{}\"\n\
         token_id = \"tok_00112233445566778899\"\n",
        server.url()
    ));
    let doc = Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .ok_with_notes();
    assert_eq!(
        doc["warnings"],
        json!([
            "this sign-in did not revoke the token `tok_00112233445566778899` it replaced; if \
             that one is still valid, revoke it at `https://console.hippius.com/dashboard/settings`"
        ])
    );
    assert_eq!(server.requests().len(), 2);
}

/// An address for the approval on a host that is neither the console, the API's own, nor this
/// machine is not shown, and nothing is polled.
#[test]
fn an_approval_address_on_another_host_is_refused() {
    let server = Server::start(vec![route_of(
        &auth::DEVICE_START,
        [],
        Reply::json(200, &start_json("https://example.com/auth/device", 600, 5)),
    )]);
    let home = Home::new();
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails(1, "internal");
    assert_eq!(
        error["message"],
        "cannot start the browser sign-in: the API answered with a `verification_uri` on an \
         unexpected host"
    );
    assert!(error["hint"].as_str().unwrap().contains("--token-file"));
    assert_eq!(server.requests().len(), 1);
}

/// An approval address that is not a plain web address (another scheme, a query string, a
/// control byte) is not shown, and nothing is polled.
#[test]
fn an_approval_address_that_is_not_a_plain_web_address_is_refused() {
    for address in [
        "javascript:alert(1)",
        "ftp://console.hippius.com/auth/device",
        "https://console.hippius.com/auth/device?next=https://example.com",
        "https://console.hippius.com/auth\u{1b}[2J/device",
    ] {
        let server = Server::start(vec![route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(200, &start_json(address, 600, 5)),
        )]);
        let home = Home::new();
        let error = Hippius::tokenless(&home, &server)
            .run(&["auth", "login", "--web", "--no-browser", "--yes"])
            .fails(1, "internal");
        assert_eq!(
            error["message"],
            "cannot start the browser sign-in: the API answered with an unsafe `verification_uri`",
            "{address}"
        );
        assert_eq!(server.requests().len(), 1, "{address}");
    }
}

/// A flag only the browser sign-in takes starts it without `--web`, also where nobody can be
/// asked, and `--name` is `--label`. `--paste` asks for a token at a terminal only.
#[test]
fn a_browser_flag_starts_the_sign_in_and_paste_needs_a_terminal() {
    for flags in [
        &["--no-browser"][..],
        &["--scopes", "compute"],
        &["--name", "devbox"],
    ] {
        let home = Home::new();
        let server = Server::start(vec![
            route_of(
                &auth::DEVICE_START,
                [],
                Reply::json(
                    200,
                    &start_json("https://console.hippius.com/auth/device", 600, 5),
                ),
            ),
            route_of(
                &auth::DEVICE_POLL,
                [],
                Reply::json(200, &approved_json("devbox", &["compute"])),
            ),
        ]);
        let args = [&["auth", "login"][..], flags, &["--yes"]].concat();
        Hippius::tokenless(&home, &server)
            .run(&args)
            .ok_with_notes();
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{flags:?}");
        if flags.contains(&"--name") {
            assert_eq!(requests[0].json()["label"], "devbox");
        }
        assert!(home.config_text().contains(PAT_TOKEN), "{flags:?}");
    }
    let home = Home::new();
    let error = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--paste"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`--token-file` is required when nobody at a terminal can be asked for the token"
    );
    assert!(!home.config().exists());
}

/// A browser sign-in into a config directory that cannot be written is refused before
/// anything is sent, with the `chmod` that fixes it. One that becomes unwritable while the
/// sign-in waits keeps that `chmod` in its hint once the minted token is revoked, and exits 1,
/// since a token was minted (hippius-cli#152).
#[test]
fn issue_152_web_login_checks_the_config_before_the_sign_in() {
    let home = Home::new();
    let dir = home.config().parent().unwrap().to_owned();
    let chmod = |dir: &std::path::Path, mode: u32| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
            .expect("chmod the config directory");
    };
    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o500);
    let server = Server::start(vec![]);
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails(2, "usage");
    chmod(&dir, 0o700);
    assert_eq!(error["side_effects"], "none");
    assert_eq!(error["hint"], format!("run `chmod 700 {}`", dir.display()));
    assert!(server.requests().is_empty());

    let locked = dir.clone();
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"]))
                .before(move || chmod(&locked, 0o500)),
        ),
        route_of(&auth::TOKEN_REVOKE_SELF, [], Reply::json(200, REVOKED)),
    ]);
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "internal");
    chmod(&dir, 0o700);
    assert_eq!(error["side_effects"], "partial");
    assert!(
        error["message"].as_str().unwrap().ends_with(
            "the newly issued token `tok_a1b2c3d4e5f60718293a` was revoked on the server"
        ),
        "{error}"
    );
    let hint = error["hint"].as_str().unwrap();
    assert!(
        hint.starts_with(&format!(
            "run `chmod 700 {}`, then run `hippius ",
            dir.display()
        )) && hint.ends_with("auth login --web` to start a new browser sign-in"),
        "{hint}"
    );
    assert_eq!(server.requests().len(), 3);
    assert!(!home.config().exists());
}

/// An opener that stays in the foreground does not hold up the sign-in: it polls on schedule
/// and stores the token while the opener still runs (hippius-cli#151).
#[test]
fn issue_151_a_browser_opener_that_blocks_does_not_stop_the_polls() {
    let home = Home::new();
    let bin = home.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let release = home.path().join("release");
    let ended = home.path().join("ended");
    let path = bin.join("open");
    // Waits until the test releases it, at most 60 seconds: longer than the code lives.
    let script = format!(
        "#!/bin/sh\ni=0\nwhile [ ! -e '{}' ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); \
         done\necho ended >> '{}'\n",
        release.display(),
        ended.display()
    );
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let server = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 20, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"])),
        ),
    ]);
    let (master, terminal) = pty();
    let side = || Stdio::from(terminal.try_clone().unwrap());
    let mut cmd = common::command(&home);
    cmd.env("HIPPIUS_API_URL", server.url())
        .env("HIPPIUS_TEST_BROWSER_OPENER", bin.join("open"))
        .env("DISPLAY", ":99")
        .args(["--output", "text", "auth", "login", "--web", "--yes"])
        .stdin(side())
        .stdout(side())
        .stderr(side());
    let child = cmd.spawn().unwrap();
    drop(cmd);
    let keyboard = std::fs::File::from(master);
    let screen = Screen::read(&keyboard);
    let status = common::finish(child, None, &["auth", "login", "--web"]).status;
    let shown = screen.close();
    drop(terminal);
    std::fs::write(&release, "").unwrap();
    // Waits for the opener to see it, so no `sh` is left polling once the home is removed.
    for _ in 0..600 {
        if std::fs::read_to_string(&ended).is_ok_and(|text| text.lines().count() == 1) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(status.code(), Some(0), "{shown}");
    assert!(
        !shown.contains("could not open a browser automatically"),
        "{shown}"
    );
    assert_eq!(server.requests().len(), 2);
    assert!(home.config_text().contains(PAT_TOKEN));
}

#[test]
fn web_login_revokes_orphaned_pat_on_cas_race_or_contract_mismatch() {
    // 1. Concurrent config edit while `poll` is returning `200`: `revoke-self` succeeds (`204`).
    let cas_home = Home::new();
    let config_path = cas_home.config();
    let cas_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"])).before(move || {
                let dir = config_path.parent().unwrap();
                std::fs::create_dir_all(dir).unwrap();
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                std::fs::write(
                    &config_path,
                    "[profiles.default]\ntoken = \"concurrent-winner-token\"\n",
                )
                .unwrap();
                std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }),
        ),
        route_of(&auth::TOKEN_REVOKE_SELF, [], Reply::json(200, REVOKED)),
    ]);
    let cas_err = Hippius::tokenless(&cas_home, &cas_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "conflict");
    assert_eq!(cas_err["side_effects"], "partial");
    // No question was asked with `--yes`: the sign-in is what waited (hippius-cli#152).
    assert!(
        cas_err["message"].as_str().unwrap().starts_with(
            "the stored token of the profile `default` changed while the sign-in waited, so it \
             was left in place; the newly issued token `tok_a1b2c3d4e5f60718293a` was revoked on \
             the server"
        ),
        "{cas_err}"
    );
    assert!(cas_home.config_text().contains("concurrent-winner-token"));
    assert!(!cas_home.config_text().contains(PAT_TOKEN));
    assert_eq!(
        cas_srv.requests()[2].header("authorization"),
        Some(&*format!("Token {PAT_TOKEN}"))
    );

    // 2. Concurrent config edit AND `revoke-self` fails (`500`): hint directs user to console.
    let cas_fail_home = Home::new();
    let fail_cfg = cas_fail_home.config();
    let cas_fail_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["compute"])).before(move || {
                let dir = fail_cfg.parent().unwrap();
                std::fs::create_dir_all(dir).unwrap();
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                std::fs::write(
                    &fail_cfg,
                    "[profiles.default]\ntoken = \"concurrent-winner-2\"\n",
                )
                .unwrap();
                std::fs::set_permissions(&fail_cfg, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }),
        ),
        route_of(
            &auth::TOKEN_REVOKE_SELF,
            [],
            Reply::json(500, r#"{"detail":"down"}"#),
        ),
    ]);
    let fail_err = Hippius::tokenless(&cas_fail_home, &cas_fail_srv)
        .run(&["auth", "login", "--web", "--no-browser", "--yes"])
        .fails_with_notes(1, "conflict");
    assert_eq!(fail_err["side_effects"], "partial");
    assert!(
        fail_err["message"]
            .as_str()
            .unwrap()
            .contains("could not revoke the newly issued token")
    );
    assert!(
        fail_err["hint"]
            .as_str()
            .unwrap()
            .contains("https://console.hippius.com/dashboard/settings")
    );
}

#[test]
fn web_login_revokes_pat_on_scope_escalation_and_blocks_encoded_argv_secrets() {
    // Server returns `account` scope when only `compute` was requested -> refused + self-revoked!
    let home = Home::new();
    let bad_scope_srv = Server::start(vec![
        route_of(
            &auth::DEVICE_START,
            [],
            Reply::json(
                200,
                &start_json("https://console.hippius.com/auth/device", 600, 5),
            ),
        ),
        route_of(
            &auth::DEVICE_POLL,
            [],
            Reply::json(200, &approved_json("desktop", &["account"])),
        ),
        route_of(
            &auth::TOKEN_REVOKE_SELF,
            [],
            Reply::json(401, r#"{"detail":"already gone"}"#),
        ),
    ]);
    let err = Hippius::tokenless(&home, &bad_scope_srv)
        .run(&[
            "auth",
            "login",
            "--web",
            "--no-browser",
            "--scopes",
            "compute",
            "--yes",
        ])
        .fails_with_notes(1, "internal");
    assert_eq!(err["side_effects"], "partial");
    assert_eq!(
        err["hint"],
        format!(
            "revoke `{TOKEN_ID}` at `https://console.hippius.com/dashboard/settings`, then sign \
             in again"
        )
    );
    assert!(!home.config().exists());
    assert_eq!(bad_scope_srv.requests().len(), 3);

    for secret in [
        PAT_TOKEN,
        DEV_CODE,
        "hipc%5Fpat%5F0123456789abcdef",
        "hipc%5fdev%5fa1b2c3d4e5f60718",
    ] {
        let run = Hippius::new(&home).run(&["--profile", secret, "version"]);
        let err = run.fails(2, "usage");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .contains("the command line holds an API token")
        );
        assert!(!run.stderr().contains(secret));
    }
}

/// A name that holds `hipc_pat_` or `hipc_dev_` with a short body is a name, not a token: the
/// command line check asks for a body as long as an issued token's (hippius-cli#150).
#[test]
fn a_name_holding_a_token_prefix_is_not_refused_as_a_token() {
    let home = Home::new();
    let doc = Hippius::new(&home)
        .run(&["--json", "--profile", "hipc_dev_team", "version"])
        .ok();
    assert!(doc["version"].is_string());
    let doc = Hippius::tokenless(&home, &Server::start(vec![]))
        .run(&[
            "--json",
            "auth",
            "login",
            "--web",
            "--dry-run",
            "--label",
            "my-hipc_dev_box",
        ])
        .ok();
    assert_eq!(doc["dry_run"], true);
    // A flag that only starts with a prefix is an unknown flag, which clap names.
    let run = Hippius::new(&home).run(&["--json", "version", "--hipc_pat_zzz"]);
    let err = run.fails(2, "usage");
    let message = err["message"].as_str().unwrap();
    assert!(!message.contains("holds an API token"), "{message}");
    assert!(message.contains("--hipc_pat_zzz"), "{message}");
}

#[test]
fn logout_revokes_stored_token_and_handles_204_401_and_409_legacy() {
    let bound_srv = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, REVOKED),
    )]);
    let other_srv = Server::start(vec![]);
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_origin = \"{}\"\n\
         token_id = \"tok_abc\"\ntoken_label = \"box\"\ntoken_scopes = [\"read\"]\n",
        bound_srv.url()
    ));
    let doc = Hippius::new(&home)
        .env("HIPPIUS_API_URL", other_srv.url())
        .with_env_token(other_srv.url(), "env-token-must-never-be-revoked")
        .run(&["--json", "auth", "logout", "--yes"])
        .ok();
    assert_eq!(doc["profile"], "default");
    assert_eq!(doc["token_stored"], false);
    assert_eq!(doc["server_revoked"], true);
    assert!(
        doc["warnings"][0]
            .as_str()
            .unwrap()
            .contains("`HIPPIUS_TOKEN` is set in the environment and was not revoked")
    );
    assert!(other_srv.requests().is_empty());
    let req = bound_srv.only_request();
    assert_eq!(
        req.header("authorization"),
        Some(&*format!("Token {PAT_TOKEN}"))
    );
    assert_eq!(req.json(), json!({}));
    assert!(!home.config_text().contains(PAT_TOKEN));
    assert!(!home.config_text().contains("tok_abc"));

    let srv_401 = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(401, r#"{"detail":"Invalid token."}"#),
    )]);
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        srv_401.url()
    ));
    let doc = Hippius::tokenless(&home, &srv_401)
        .run(&["auth", "logout", "--yes"])
        .ok();
    assert_eq!(doc["server_revoked"], false);
    assert!(!home.config_text().contains(PAT_TOKEN));

    let srv_409 = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(409, r#"{"error":"legacy_token_not_self_revocable"}"#),
    )]);
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"0123456789abcdef0123456789abcdef01234567\"\n\
         token_origin = \"{}\"\n",
        srv_409.url()
    ));
    let text_run = Hippius::tokenless(&home, &srv_409)
        .run(&["--output", "text", "auth", "logout", "--revoke", "--yes"]);
    assert_eq!(text_run.code(), Some(0), "{}", text_run.stderr());
    assert!(
        text_run
            .stderr()
            .contains("warning: the stored token was a legacy account-wide token")
    );
    assert!(!home.config_text().contains("0123456789abcdef"));
}

/// A config file the removal could not write is refused before the revoke, which cannot be
/// taken back: the token stays valid and stored, and nothing is sent.
#[test]
fn logout_refuses_a_read_only_config_before_it_revokes() {
    let server = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, REVOKED),
    )]);
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        server.url()
    ));
    std::fs::set_permissions(home.config(), std::fs::Permissions::from_mode(0o400)).unwrap();
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "logout", "--yes"])
        .fails(2, "usage");
    assert_eq!(error["side_effects"], "none");
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .starts_with("run `chmod 600 "),
        "{error}"
    );
    assert!(server.requests().is_empty());
    assert!(home.config_text().contains(PAT_TOKEN));
}

/// A success of the self-revocation that does not say the token is revoked, such as a `204` or
/// `revoked` false, proves nothing: the logout fails and the stored token stays.
#[test]
fn logout_keeps_the_token_when_the_revocation_is_not_confirmed() {
    for (status, body) in [
        (204, ""),
        (200, r#"{"revoked":false}"#),
        (200, "not json"),
        (201, REVOKED),
    ] {
        let server = Server::start(vec![route_of(
            &auth::TOKEN_REVOKE_SELF,
            [],
            Reply::bytes(status, "application/json", body.as_bytes()),
        )]);
        let home = Home::new();
        home.write_config(&format!(
            "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
            server.url()
        ));
        let run = Hippius::against(&home, &server).run(&["auth", "logout", "--yes"]);
        assert_eq!(run.code(), Some(1), "{status} {body}: {}", run.stderr());
        assert!(
            run.stderr()
                .contains("did not confirm that the token is revoked"),
            "{status} {body}: {}",
            run.stderr()
        );
        assert!(home.config_text().contains(PAT_TOKEN), "{status} {body}");
    }
}

#[test]
fn logout_fails_closed_on_5xx_other_409_and_network_errors() {
    let home = Home::new();
    let srv_500 = Server::start(vec![route_each_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        vec![
            Reply::json(500, r#"{"detail":"db down"}"#),
            Reply::json(409, r#"{"error":"some_other_conflict"}"#),
            Reply::bytes(409, "text/plain", b"plain conflict"),
        ],
    )]);
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        srv_500.url()
    ));
    let err_500 = Hippius::tokenless(&home, &srv_500)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "internal");
    assert!(
        err_500["hint"]
            .as_str()
            .unwrap()
            .contains("hippius auth logout --local-only --yes")
    );
    assert!(home.config_text().contains(PAT_TOKEN));

    let err_409 = Hippius::tokenless(&home, &srv_500)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "conflict");
    assert!(
        err_409["hint"]
            .as_str()
            .unwrap()
            .contains("hippius auth logout --local-only --yes")
    );
    assert!(home.config_text().contains(PAT_TOKEN));

    Hippius::tokenless(&home, &srv_500)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "conflict");
    assert!(home.config_text().contains(PAT_TOKEN));
}

#[test]
fn logout_handles_concurrent_config_changes_and_local_only_fallback() {
    let home = Home::new();
    // Concurrent config removal or replacement while `revoke-self` is in flight:
    let cleared_path = home.config();
    let srv_cleared = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, r#"{"revoked":true}"#).before(move || {
            std::fs::write(&cleared_path, "[profiles.default]\n").unwrap();
            std::fs::set_permissions(&cleared_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }),
    )]);
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        srv_cleared.url()
    ));
    let cleared_doc = Hippius::tokenless(&home, &srv_cleared)
        .run(&["auth", "logout", "--yes"])
        .ok();
    assert_eq!(cleared_doc["server_revoked"], true);

    let swapped_path = home.config();
    let srv_swapped = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, r#"{"revoked":true}"#).before(move || {
            std::fs::write(
                &swapped_path,
                "[profiles.default]\ntoken = \"swapped-during-revoke\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&swapped_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }),
    )]);
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        srv_swapped.url()
    ));
    let swapped_err = Hippius::tokenless(&home, &srv_swapped)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "conflict");
    assert_eq!(swapped_err["side_effects"], "partial");
    assert!(home.config_text().contains("swapped-during-revoke"));

    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        no_server()
    ));
    let err_net = Hippius::new(&home)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "unavailable");
    assert!(
        err_net["hint"]
            .as_str()
            .unwrap()
            .contains("hippius auth logout --local-only --yes")
    );
    assert!(home.config_text().contains(PAT_TOKEN));

    let local_ok = Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--yes"])
        .ok();
    assert_eq!(
        local_ok,
        json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": false,
            "extensions": [],
            "warnings": [
                "the stored token was removed locally only; it stays valid on the server until \
                 it is revoked or rotated at `https://console.hippius.com/dashboard/settings`",
            ],
        })
    );
    assert!(!home.config_text().contains(PAT_TOKEN));
}

#[test]
fn logout_distinguishes_revoked_vs_unrevoked_local_write_failures() {
    // 1. After `200` server revocation, a local config permission/TOML error exits 1 (never 2)
    // with `side_effects: "partial"`.
    let chmod_home = Home::new();
    let chmod_cfg = chmod_home.config();
    let srv_200 = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, r#"{"revoked":true}"#).before(move || {
            std::fs::set_permissions(&chmod_cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        }),
    )]);
    chmod_home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PAT_TOKEN}\"\ntoken_id = \"{TOKEN_ID}\"\ntoken_origin = \"{}\"\n",
        srv_200.url()
    ));
    let chmod_err = Hippius::tokenless(&chmod_home, &srv_200)
        .run(&["auth", "logout", "--yes"])
        .fails(1, "internal");
    assert_eq!(chmod_err["side_effects"], "partial");
    assert!(
        chmod_err["message"]
            .as_str()
            .unwrap()
            .contains("was revoked on the server, and removing it locally failed")
    );
    assert!(chmod_err["hint"].as_str().unwrap().contains("chmod 600"));

    // 2. After `409 legacy_token_not_self_revocable` (`server_revoked == false`), a concurrent
    // CAS swap reports `side_effects: "none"`, never claims the token was revoked, and emits no
    // premature warning claiming the token was removed locally.
    let legacy_home = Home::new();
    let legacy_cfg = legacy_home.config();
    let srv_legacy = Server::start(vec![route_of(
        &auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(409, r#"{"error":"legacy_token_not_self_revocable"}"#).before(move || {
            std::fs::write(
                &legacy_cfg,
                "[profiles.default]\ntoken = \"swapped-after-legacy-409\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&legacy_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        }),
    )]);
    legacy_home.write_config(&format!(
        "[profiles.default]\ntoken = \"0123456789abcdef0123456789abcdef01234567\"\n\
         token_origin = \"{}\"\n",
        srv_legacy.url()
    ));
    let run = Hippius::tokenless(&legacy_home, &srv_legacy)
        .run(&["--json", "auth", "logout", "--revoke", "--yes"]);
    let err = run.fails(2, "usage");
    assert_eq!(err["side_effects"], "none");
    assert!(!run.stderr().contains("was revoked on the server"));
    assert!(!run.stderr().contains("was removed locally only"));
    assert!(
        legacy_home
            .config_text()
            .contains("swapped-after-legacy-409")
    );
}
