//! End-to-end stdio tests for `hippius mcp`, `--read-only`, and `--pin-scope`: real child
//! `hippius` runs, newline-delimited and `Content-Length` JSON-RPC 2.0 framing, a one-time
//! secret kept in a `0600` `secret_file` and out of the output, a `nano` sandbox dry run,
//! `--read-only` refusing writes, `--pin-scope` refusing a change of scope, and the exit on
//! EOF, on a closed stdout, and on a full one.
//!
//! Each session is written to stdin whole and read back from the run's output, so every run
//! goes through the harness: its deadline, the secret and voice checks of its output, and the
//! check of each request the commands the tools ran sent.

use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::{billing, s3, support};
use serde_json::{Value, json};

use crate::common::{Hippius, Home, Reply, Server, route_of};

/// The JSON-RPC 2.0 request `id` calling `method` with `params`, as one line.
fn request(id: u64, method: &str, params: &Value) -> String {
    format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    )
}

/// The `tools/call` request `id` of the tool `name` with `arguments`, as one line.
fn tool_call(id: u64, name: &str, arguments: &Value) -> String {
    request(
        id,
        "tools/call",
        &json!({"name": name, "arguments": arguments}),
    )
}

/// The frames of `stdout`, in order: each `Content-Length` frame's body, or each line.
fn frames(stdout: &str) -> Vec<Value> {
    let mut frames = Vec::new();
    let mut rest = stdout;
    while !rest.is_empty() {
        let body = if let Some(framed) = rest.strip_prefix("Content-Length: ") {
            let (len, after) = framed
                .split_once("\r\n\r\n")
                .expect("a Content-Length header ends in a blank line");
            let len: usize = len.parse().expect("a Content-Length is a number");
            let (body, after) = after.split_at(len);
            rest = after;
            body
        } else {
            let (line, after) = rest
                .split_once('\n')
                .expect("a line frame ends in a newline");
            rest = after;
            line
        };
        frames.push(serde_json::from_str(body).expect("each frame is JSON"));
    }
    frames
}

/// The text of a tool's result.
fn text(reply: &Value) -> &str {
    reply["result"]["content"][0]["text"]
        .as_str()
        .expect("a tool result is text")
}

/// The server of the session in both framings: the reads its tools send, and an S3 token
/// whose one-time `secret` is `one_time_secret`.
fn session_server(one_time_secret: &str) -> Server {
    Server::start(vec![
        route_of(
            &support::SERVICES_STATUS,
            [],
            Reply::json(200, r#"{"compute":{"enabled":true},"s3":{"enabled":true}}"#),
        ),
        route_of(
            &billing::BALANCE,
            [],
            Reply::json(200, r#"{"balance":"42.50"}"#),
        ),
        route_of(
            &billing::FREE_TIER,
            [],
            Reply::json(200, r#"{"tier":"paid_starter","welcome_bonus":"5.00"}"#),
        ),
        route_of(
            &s3::BUCKET_USAGE_DAILY,
            [],
            Reply::json(
                200,
                r#"{"from":"2026-12-01","to":"2026-12-15","currency":"credits","items":[{"day":"2026-12-14","bucket_name":"photos","gib_hours":"24.000000","final":true}],"next_page_token":null}"#,
            ),
        ),
        route_of(
            &s3::SUB_TOKEN_CREATE,
            [],
            Reply::json(
                201,
                &json!({
                    "id": "0f8fad5b-d9cb-469f-a165-70867728950e",
                    "access_key_id": "hip_SUB123",
                    "secret": one_time_secret,
                })
                .to_string(),
            ),
        ),
    ])
}

#[test]
fn dry_run_of_mcp_prints_local_action_without_blocking_on_stdin() {
    let home = Home::new();
    let doc = Hippius::new(&home).run(&["--dry-run", "mcp"]).ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["action"], "serve_mcp");
    assert_eq!(doc["transport"], "stdio");
    assert_eq!(doc["read_only"], false);

    let ro_doc = Hippius::new(&home)
        .run(&["--dry-run", "mcp", "--read-only"])
        .ok();
    assert_eq!(ro_doc["read_only"], true);
    assert_eq!(ro_doc["pin_scope"], false);

    let pinned_doc = Hippius::new(&home)
        .run(&["--dry-run", "mcp", "--pin-scope"])
        .ok();
    assert_eq!(pinned_doc["pin_scope"], true);
    assert_eq!(pinned_doc["read_only"], false);
}

/// One session in both framings: a reply in the framing of its request, no reply to a
/// notification, real `hippius` runs behind the tools, and a one-time secret that reaches
/// its `secret_file` alone.
#[test]
fn stdio_mcp_round_trips_both_framings_executes_real_subcommands_and_keeps_secrets_off_stdout() {
    let home = Home::new();
    let one_time_secret = "s3_super_secret_value_never_on_stdout_9999";
    let srv = session_server(one_time_secret);
    let secret_file = home.path().join("mcp-s3.secret");
    let status_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "hippius_status", "arguments": { "section": "services" } }
    })
    .to_string();
    let session = [
        request(
            1,
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "1.0.0" }
            }),
        ),
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        ),
        format!("Content-Length: {}\r\n\r\n{status_body}", status_body.len()),
        tool_call(3, "hippius_billing", &json!({ "action": "balance" })),
        tool_call(
            4,
            "hippius_s3_tokens",
            &json!({
                "action": "create",
                "kind": "sub",
                "secret_file": secret_file.to_str().expect("the test home is UTF-8"),
                "buckets": ["photos"],
                "actions": ["read"],
                "confirm": true
            }),
        ),
        tool_call(
            5,
            "hippius_sandbox_create",
            &json!({ "template": "python-3.12", "flavor": "nano", "dry_run": true }),
        ),
        tool_call(
            6,
            "hippius_s3_buckets",
            &json!({
                "action": "usage",
                "from": "2026-12-01",
                "to": "2026-12-15",
                "bucket_name": "photos",
                "page_token": "-cursor123"
            }),
        ),
        tool_call(7, "hippius_billing", &json!({ "action": "free_tier" })),
    ]
    .concat();

    // Stdin closes after the session, which ends `hippius mcp` with exit 0.
    let run = Hippius::against(&home, &srv)
        .stdin(session.as_bytes())
        .run(&["--api-url", srv.url(), "mcp"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(run.stderr(), "");
    for output in [run.stdout(), run.stderr()] {
        assert!(!output.contains(one_time_secret), "{output}");
    }
    // The reply to a line is a line, and to a `Content-Length` frame one too.
    let (_, after_the_first_line) = run.stdout().split_once('\n').expect("a first line");
    assert!(
        after_the_first_line.starts_with("Content-Length: "),
        "{}",
        run.stdout()
    );

    let replies = frames(run.stdout());
    let ids: Vec<&Value> = replies.iter().map(|reply| &reply["id"]).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "hippius");
    for reply in &replies[1..] {
        assert_eq!(reply["result"]["isError"], false, "{reply}");
    }
    assert!(text(&replies[1]).contains("\"compute\""));
    assert!(text(&replies[4]).contains("\"nano\""));
    assert!(text(&replies[5]).contains("\"gib_hours\""));
    assert!(text(&replies[6]).contains("\"paid_starter\""));

    assert_eq!(
        std::fs::read_to_string(&secret_file).unwrap(),
        one_time_secret
    );
    let mode = std::fs::metadata(&secret_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

/// `--read-only` refuses a write even with `confirm: true`, sending nothing, and still runs
/// its dry run.
#[test]
fn read_only_mcp_blocks_writes_and_previews_them() {
    let home = Home::new();
    let srv = Server::start(vec![]);
    let session = [
        tool_call(
            1,
            "hippius_s3_buckets",
            &json!({ "action": "create", "bucket_name": "photos", "confirm": true }),
        ),
        tool_call(
            2,
            "hippius_s3_buckets",
            &json!({ "action": "create", "bucket_name": "photos", "dry_run": true }),
        ),
    ]
    .concat();

    let run = Hippius::against(&home, &srv)
        .stdin(session.as_bytes())
        .run(&["--api-url", srv.url(), "mcp", "--read-only"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(run.stderr(), "");
    let replies = frames(run.stdout());
    assert_eq!(replies.len(), 2, "{}", run.stdout());
    assert_eq!(replies[0]["result"]["isError"], true);
    assert!(text(&replies[0]).contains("read_only_mode"));
    assert_eq!(replies[1]["result"]["isError"], false, "{}", replies[1]);
    assert!(srv.requests().is_empty());
}

/// `--pin-scope` leaves the scope arguments out of `tools/list` and refuses them, a
/// `profile`, and the commands that store a selection in the profile, sending nothing and
/// leaving the config file as it was; the same `account use` on a server without the flag
/// stores the account.
#[test]
fn pinned_mcp_keeps_every_call_in_its_scope() {
    const ACCOUNT: &str = "acct_0a1b2c3d4e5f60718293";
    let home = Home::new();
    let srv = Server::start(vec![]);
    let account_use = json!({ "command": ["account", "use"], "args": [ACCOUNT] });
    let session = [
        request(1, "tools/list", &json!({})),
        tool_call(2, "hippius_status", &json!({ "account": ACCOUNT })),
        tool_call(3, "hippius_status", &json!({ "profile": "work" })),
        tool_call(4, "hippius_cli_run", &account_use),
    ]
    .concat();

    let run = Hippius::against(&home, &srv)
        .stdin(session.as_bytes())
        .run(&["--api-url", srv.url(), "mcp", "--pin-scope"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(run.stderr(), "");
    let replies = frames(run.stdout());
    assert_eq!(replies.len(), 4, "{}", run.stdout());
    let tools = replies[0]["result"]["tools"]
        .as_array()
        .expect("tools/list lists tools");
    assert_ne!(tools.len(), 0);
    for tool in tools {
        let props = tool["inputSchema"]["properties"]
            .as_object()
            .expect("each tool has properties");
        for key in ["account", "project", "billing", "profile"] {
            assert!(!props.contains_key(key), "{key} in {}", tool["name"]);
        }
    }
    for (reply, needle) in [
        (&replies[1], "`account` is refused"),
        (&replies[2], "`profile` is not a tool argument"),
        (&replies[3], "stores a selection in the profile"),
    ] {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert!(text(reply).contains(needle), "{}", text(reply));
    }
    assert!(srv.requests().is_empty());
    assert!(!home.config_text().contains(ACCOUNT));

    let run = Hippius::against(&home, &srv)
        .stdin(tool_call(1, "hippius_cli_run", &account_use).as_bytes())
        .run(&["--api-url", srv.url(), "mcp"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let replies = frames(run.stdout());
    assert_eq!(replies[0]["result"]["isError"], false, "{}", replies[0]);
    assert!(home.config_text().contains(ACCOUNT));
}

/// A client that closed its end of stdout ends the server with exit 0 and nothing on
/// stderr: the reply it can no longer write is no error.
#[test]
fn mcp_exits_zero_when_its_stdout_is_closed() {
    let home = Home::new();
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let run = Hippius::new(&home)
        .stdout_to(std::fs::File::from(std::os::fd::OwnedFd::from(writer)))
        .stdin(request(1, "ping", &json!({})).as_bytes())
        .run(&["mcp"]);
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    assert_eq!(run.stderr(), "");
}

#[cfg(target_os = "linux")]
#[test]
fn full_stdout_on_mcp_reports_internal_error() {
    let home = Home::new();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    Hippius::new(&home)
        .stdout_to(full)
        .stdin(request(1, "ping", &json!({})).as_bytes())
        .run(&["mcp"])
        .fails(1, "internal");
}
