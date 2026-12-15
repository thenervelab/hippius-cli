//! End-to-end stdio pipe tests for `hippius mcp` and `hippius mcp --read-only`: exercises real
//! child
//! `hippius` execution (`std::env::current_exe()`), newline-delimited and `Content-Length` JSON-RPC
//! 2.0 framing, `0600` `--secret-file` safety (zero secrets on stdout), `nano` sandbox dry-run,
//! `--read-only` mutation blocking, and clean `0` exits on EOF and `BrokenPipe`.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;

use hippius::routes::{billing, s3, support};
use serde_json::{Value, json};

use crate::common::{self, Hippius, Home, Reply, Server, TOKEN, route_of};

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
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises end-to-end stdio line + Content-Length MCP session, 0600 secret_file isolation, and nano dry-run"
)]
fn stdio_mcp_round_trips_both_framings_executes_real_subcommands_and_keeps_secrets_off_stdout() {
    let home = Home::new();
    let one_time_secret = "s3_super_secret_value_never_on_stdout_9999";
    let srv = Server::start(vec![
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
    ]);

    let mut cmd = common::command(&home);
    cmd.env("HIPPIUS_TOKEN", TOKEN)
        .env("HIPPIUS_TOKEN_ORIGIN", srv.url())
        .args(["--api-url", srv.url(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn hippius mcp");
    let mut stdin = child.stdin.take().expect("mcp stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));

    // 1. `initialize` using newline-delimited JSON-RPC
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "e2e-test", "version": "1.0.0" }
        }
    });
    writeln!(stdin, "{init_req}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "hippius");

    // 2. Notification produces no stdout frame, followed by `Content-Length` framed `tools/call`!
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    let status_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "hippius_status", "arguments": { "section": "services" } }
    })
    .to_string();
    write!(
        stdin,
        "Content-Length: {}\r\n\r\n{status_body}",
        status_body.len()
    )
    .unwrap();
    stdin.flush().unwrap();

    // Verify response arrives with matching `Content-Length` framing!
    let mut cl_header = String::new();
    stdout.read_line(&mut cl_header).unwrap();
    assert!(
        cl_header.starts_with("Content-Length: "),
        "expected Content-Length header, got {cl_header:?}"
    );
    let len: usize = cl_header
        .trim()
        .strip_prefix("Content-Length: ")
        .unwrap()
        .parse()
        .unwrap();
    let mut blank = String::new();
    stdout.read_line(&mut blank).unwrap();
    assert_eq!(blank, "\r\n");
    let mut body_bytes = vec![0_u8; len];
    stdout.read_exact(&mut body_bytes).unwrap();
    let status_resp: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(status_resp["id"], 2);
    assert_eq!(status_resp["result"]["isError"], false);
    assert!(
        status_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"compute\"")
    );

    // 3. `hippius_billing` balance + `hippius_s3_tokens` create with `secret_file` (mode 0600, ZERO secret on stdout!)
    let secret_file = home.path().join("mcp-s3.secret");
    for req in [
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "hippius_billing", "arguments": { "action": "balance" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "hippius_s3_tokens",
                "arguments": {
                    "action": "create",
                    "kind": "sub",
                    "secret_file": secret_file.to_str().unwrap(),
                    "buckets": ["photos"],
                    "actions": ["read"],
                    "confirm": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "hippius_sandbox_create",
                "arguments": {
                    "template": "python-3.12",
                    "flavor": "nano",
                    "dry_run": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "hippius_s3_buckets",
                "arguments": {
                    "action": "usage",
                    "from": "2026-12-01",
                    "to": "2026-12-15",
                    "bucket_name": "photos",
                    "page_token": "-cursor123"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "hippius_billing",
                "arguments": { "action": "free_tier" }
            }
        }),
    ] {
        writeln!(stdin, "{req}").unwrap();
    }
    stdin.flush().unwrap();

    for expected_id in [3, 4, 5, 6, 7] {
        line.clear();
        stdout.read_line(&mut line).unwrap();
        assert!(
            !line.contains(one_time_secret),
            "secret leaked onto MCP stdout!"
        );
        assert!(!line.contains(TOKEN), "API token leaked onto MCP stdout!");
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["id"], expected_id);
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        if expected_id == 5 {
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("\"nano\"")
            );
        }
        if expected_id == 6 {
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("\"gib_hours\"")
            );
        }
        if expected_id == 7 {
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("\"paid_starter\"")
            );
        }
    }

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

    // 4. Closing stdin terminates `hippius mcp` cleanly with exit code 0!
    drop(stdin);
    let status = child.wait().expect("wait for hippius mcp");
    assert_eq!(status.code(), Some(0));
}

#[test]
fn read_only_mcp_blocks_writes_and_exits_zero_on_closed_stdout_pipe() {
    let home = Home::new();
    let srv = Server::start(vec![]);

    let mut cmd = common::command(&home);
    cmd.env("HIPPIUS_TOKEN", TOKEN)
        .env("HIPPIUS_TOKEN_ORIGIN", srv.url())
        .args(["--api-url", srv.url(), "mcp", "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn hippius mcp --read-only");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    // Write attempt with `confirm: true` is blocked in `--read-only` mode without hitting the server!
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "hippius_s3_buckets",
                "arguments": { "action": "create", "bucket_name": "photos", "confirm": true }
            }
        })
    )
    .unwrap();
    // Dry-run preview IS allowed in `--read-only` mode!
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "hippius_s3_buckets",
                "arguments": { "action": "create", "bucket_name": "photos", "dry_run": true }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut l1 = String::new();
    stdout.read_line(&mut l1).unwrap();
    let r1: Value = serde_json::from_str(&l1).unwrap();
    assert_eq!(r1["result"]["isError"], true);
    assert!(
        r1["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("read_only_mode")
    );

    let mut l2 = String::new();
    stdout.read_line(&mut l2).unwrap();
    let r2: Value = serde_json::from_str(&l2).unwrap();
    assert_eq!(r2["result"]["isError"], false);
    assert!(srv.requests().is_empty());

    // Close stdout BEFORE sending another request so `hippius mcp` encounters `BrokenPipe` on write
    // and must still exit `0`!
    drop(stdout);
    drop(writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"})
    ));
    drop(stdin);
    let status = child.wait().expect("wait after broken pipe");
    assert_eq!(status.code(), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn full_stdout_on_mcp_reports_internal_error() {
    let home = Home::new();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let mut cmd = common::command(&home);
    cmd.arg("mcp")
        .stdin(Stdio::piped())
        .stdout(full)
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn hippius mcp to /dev/full");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        )
        .unwrap();
    }
    let out = child.wait_with_output().expect("wait for /dev/full mcp");
    assert_eq!(out.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out.stderr).expect("json error on stderr");
    assert_eq!(err["error"]["code"], "internal");
}
