//! Tool execution, `hippius schema` search, safety gates (`--read-only`, `confirm`, `--reveal` ban,
//! interactive/daemon command block), and child `hippius` command invocation for `hippius mcp`.

use std::ffi::OsString;
use std::io::{self, Read as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::Parser as _;
use serde_json::{Map, Value, json};

use crate::cli::{self, Cli, Sandbox};
use crate::commands::files;

/// Maximum bytes captured per stream (`stdout` / `stderr`) from a child `hippius` process (`8 MiB`).
pub(super) const MAX_CHILD_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Inherited global settings from the `hippius mcp` invocation.
#[derive(Debug, Clone)]
pub(super) struct ServerConfig {
    pub(super) read_only: bool,
    /// Whether a tool call's `account`, `project`, and `billing` arguments are refused.
    pub(super) pin_scope: bool,
    pub(super) api_url: Option<String>,
    pub(super) profile: Option<String>,
    pub(super) account: Option<String>,
    pub(super) project: Option<String>,
    pub(super) billing: Option<String>,
    pub(super) request_timeout: u64,
}

/// Captured exit status, stdout, and stderr from a child `hippius` invocation.
#[derive(Debug, Clone)]
pub(super) struct RunOutput {
    pub(super) exit_code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// Injectable runner closure used to execute child `hippius` commands.
pub(super) type RunnerFn<'a> = &'a mut dyn FnMut(&[OsString]) -> io::Result<RunOutput>;

#[derive(Debug, Default)]
struct ScopeOverrides {
    account: Option<String>,
    project: Option<String>,
    billing: Option<String>,
}

#[derive(Debug, Default)]
struct CallGates {
    dry_run: bool,
    confirm: bool,
    scopes: ScopeOverrides,
}

/// Reads at most `limit` bytes from `reader`, immediately killing `child` if `limit` is exceeded
/// so the sibling stream pipe closes and cannot deadlock waiting for EOF.
pub(super) fn read_bounded_utf8<R: io::Read>(
    reader: R,
    limit: usize,
    child: &std::sync::Mutex<std::process::Child>,
) -> io::Result<(String, bool)> {
    let mut buf = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut buf)?;
    let truncated = buf.len() > limit;
    if truncated {
        buf.truncate(limit);
        drop(child.lock().expect("child mutex").kill());
    }
    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

/// Spawns `cmd` with closed `stdin` and captures at most `limit` bytes from each of `stdout` and
/// `stderr`, terminating the child immediately if either stream exceeds `limit`.
pub(super) fn run_command_bounded(cmd: &mut Command, limit: usize) -> io::Result<RunOutput> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let out_pipe = child.stdout.take().expect("piped stdout");
    let err_pipe = child.stderr.take().expect("piped stderr");
    let child_mu = std::sync::Mutex::new(child);
    let (out_res, err_res) = std::thread::scope(|s| {
        let out_t = s.spawn(|| read_bounded_utf8(out_pipe, limit, &child_mu));
        let err_r = read_bounded_utf8(err_pipe, limit, &child_mu);
        (out_t.join().expect("stdout reader thread"), err_r)
    });
    let (stdout, out_trunc) = out_res?;
    let (mut stderr, err_trunc) = err_res?;
    if out_trunc || err_trunc {
        stderr.push_str("\nerror: child command output exceeded MCP capture limit");
    }
    let status = child_mu.into_inner().expect("child mutex").wait()?;
    let exit_code = if out_trunc || err_trunc {
        1
    } else {
        status.code().unwrap_or(1)
    };
    Ok(RunOutput {
        exit_code,
        stdout,
        stderr,
    })
}

/// Production child runner: invokes `std::env::current_exe()` with `AI_AGENT=1`, closed stdin,
/// and bounded `8 MiB` stream capture so no subcommand can touch MCP stdout or exhaust RAM.
pub(super) fn run_current_exe(argv: &[OsString]) -> io::Result<RunOutput> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(argv).env("AI_AGENT", "1");
    run_command_bounded(&mut cmd, MAX_CHILD_STREAM_BYTES)
}

pub(super) fn tool_ok(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).expect("tool JSON serializes");
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

pub(super) fn tool_ok_raw_text(raw_json: &str) -> Value {
    let text = match serde_json::from_str::<Value>(raw_json) {
        Ok(parsed) => serde_json::to_string_pretty(&parsed).expect("parsed JSON serializes"),
        Err(_) => raw_json.trim().to_owned(),
    };
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

pub(super) fn tool_err(code: &str, message: impl Into<String>, hint: Option<&str>) -> Value {
    let body = json!({
        "error": {
            "code": code,
            "message": message.into(),
            "hint": hint,
        }
    });
    let text = serde_json::to_string_pretty(&body).expect("error JSON serializes");
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true,
    })
}

fn opt_str(args: &Map<String, Value>, key: &str) -> Result<Option<String>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.chars().any(char::is_control) {
                Err(tool_err(
                    "invalid_argument",
                    format!("`{key}` cannot contain control characters"),
                    None,
                ))
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(tool_err(
            "invalid_argument",
            format!("`{key}` must be a string"),
            None,
        )),
    }
}

fn opt_non_flag_str(args: &Map<String, Value>, key: &str) -> Result<Option<String>, Value> {
    let Some(val) = opt_str(args, key)? else {
        return Ok(None);
    };
    if val.starts_with('-') {
        return Err(tool_err(
            "invalid_argument",
            format!("`{key}` cannot start with `-`"),
            None,
        ));
    }
    Ok(Some(val))
}

fn req_non_flag_str(args: &Map<String, Value>, key: &str) -> Result<String, Value> {
    match opt_non_flag_str(args, key)? {
        Some(v) => Ok(v),
        None => Err(tool_err(
            "invalid_argument",
            format!("missing required non-empty string `{key}`"),
            None,
        )),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(tool_err(
            "invalid_argument",
            format!("`{key}` must be a boolean"),
            None,
        )),
    }
}

fn opt_u64(args: &Map<String, Value>, key: &str) -> Result<Option<u64>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => match n.as_u64() {
            Some(v) => Ok(Some(v)),
            None => Err(tool_err(
                "invalid_argument",
                format!("`{key}` must be a non-negative integer"),
                None,
            )),
        },
    }
}

fn req_u64(args: &Map<String, Value>, key: &str) -> Result<u64, Value> {
    match opt_u64(args, key)? {
        Some(v) if v > 0 => Ok(v),
        _ => Err(tool_err(
            "invalid_argument",
            format!("`{key}` must be a positive integer"),
            None,
        )),
    }
}

fn opt_str_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(tool_err(
                        "invalid_argument",
                        format!("every entry in `{key}` must be a string"),
                        None,
                    ));
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(tool_err(
            "invalid_argument",
            format!("`{key}` must be an array of strings"),
            None,
        )),
    }
}

fn opt_u64_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<u64>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(v) = item.as_u64().filter(|&n| n > 0) else {
                    return Err(tool_err(
                        "invalid_argument",
                        format!("every entry in `{key}` must be a positive integer"),
                        None,
                    ));
                };
                out.push(v);
            }
            Ok(out)
        }
        Some(_) => Err(tool_err(
            "invalid_argument",
            format!("`{key}` must be an array of positive integers"),
            None,
        )),
    }
}

fn parse_gates(args: &Map<String, Value>, cfg: &ServerConfig) -> Result<CallGates, Value> {
    // A profile holds its own token, so a call that named one would act as another user.
    if args.contains_key("profile") {
        return Err(tool_err(
            "invalid_argument",
            "`profile` is not a tool argument: every call runs in the profile the server \
             started with",
            Some("start another server with `hippius --profile <name> mcp` to use another profile"),
        ));
    }
    if cfg.pin_scope
        && let Some(key) = ["account", "project", "billing"]
            .into_iter()
            .find(|key| args.contains_key(*key))
    {
        return Err(tool_err(
            "invalid_argument",
            format!("`{key}` is refused: this server was started with --pin-scope"),
            Some("leave it out; every call runs in the scope the server acts in"),
        ));
    }
    Ok(CallGates {
        dry_run: opt_bool(args, "dry_run")?.unwrap_or(false),
        confirm: opt_bool(args, "confirm")?.unwrap_or(false),
        scopes: ScopeOverrides {
            account: opt_non_flag_str(args, "account")?,
            project: opt_non_flag_str(args, "project")?,
            billing: opt_non_flag_str(args, "billing")?,
        },
    })
}

/// Dispatches an MCP `tools/call` invocation; returns `Err(msg)` only when `tool_name` does not
/// exist (mapped to JSON-RPC `-32602` by the caller).
pub(super) fn call_tool(
    tool_name: &str,
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, String> {
    let outcome = match tool_name {
        "hippius_status" => handle_status(args, cfg, schema_doc, runner),
        "hippius_billing" => handle_billing(args, cfg, schema_doc, runner),
        "hippius_s3_buckets" => handle_s3_buckets(args, cfg, schema_doc, runner),
        "hippius_s3_tokens" => handle_s3_tokens(args, cfg, schema_doc, runner),
        "hippius_hub" => handle_hub(args, cfg, schema_doc, runner),
        "hippius_sandbox_create" => handle_sandbox_create(args, cfg, schema_doc, runner),
        "hippius_sandbox_manage" => handle_sandbox_manage(args, cfg, schema_doc, runner),
        "hippius_sandbox_exec" => handle_sandbox_exec(args, cfg, schema_doc, runner),
        "hippius_sandbox_files" => handle_sandbox_files(args, cfg, schema_doc, runner),
        "hippius_sandbox_jobs" => handle_sandbox_jobs(args, cfg, schema_doc, runner),
        "hippius_sandbox_convert_to_vm" => handle_sandbox_convert(args, cfg, schema_doc, runner),
        "hippius_compute_vms" => handle_compute_vms(args, cfg, schema_doc, runner),
        "hippius_dns_zones" => handle_dns_zones(args, cfg, schema_doc, runner),
        "hippius_dns_records" => handle_dns_records(args, cfg, schema_doc, runner),
        "hippius_cdn" => handle_cdn(args, cfg, schema_doc, runner),
        "hippius_cli_search" => handle_cli_search(args, schema_doc),
        "hippius_cli_run" => handle_cli_run(args, cfg, schema_doc, runner),
        _ => return Err(format!("unknown tool `{tool_name}`")),
    };
    Ok(match outcome {
        Ok(val) | Err(val) => val,
    })
}

fn find_schema_command<'a>(schema_doc: &'a Value, path: &[String]) -> Option<&'a Value> {
    schema_doc["commands"].as_array()?.iter().find(|cmd| {
        cmd["path"].as_array().is_some_and(|arr| {
            arr.len() == path.len()
                && arr
                    .iter()
                    .zip(path)
                    .all(|(v, p)| v.as_str() == Some(p.as_str()))
        })
    })
}

fn execute_validated(
    (cfg, schema_doc): (&ServerConfig, &Value),
    runner: RunnerFn<'_>,
    command_path: &[String],
    cmd_args: &[String],
    gates: &CallGates,
) -> Result<Value, Value> {
    let Some(row) = find_schema_command(schema_doc, command_path) else {
        return Err(tool_err(
            "unknown_command",
            format!(
                "`hippius {}` is not a command in `hippius schema`",
                command_path.join(" ")
            ),
            Some("call `hippius_cli_search` to discover valid command paths"),
        ));
    };
    let effect = row["effect"].as_str().unwrap_or("non_idempotent");
    if cfg.read_only && !gates.dry_run && effect != "read_only" {
        return Err(tool_err(
            "read_only_mode",
            format!(
                "`hippius mcp` is running with `--read-only`, so mutating command `hippius {}` (effect \
                 `{effect}`) is blocked",
                command_path.join(" ")
            ),
            Some("pass `\"dry_run\": true` to preview planned requests without sending anything"),
        ));
    }
    let needs_confirm = row["confirmation"].as_bool().unwrap_or(false);
    if needs_confirm && !gates.dry_run && !gates.confirm {
        let about = row["about"].as_str().unwrap_or("");
        let when = row["confirmation_when"].as_str();
        let detail = match when {
            Some(cond) => format!(" (confirmed when {cond})"),
            None => String::new(),
        };
        return Err(tool_err(
            "confirmation_required",
            format!(
                "`hippius {}` requires confirmation (`{about}`{detail}), and `confirm: true` was not \
                 passed",
                command_path.join(" ")
            ),
            Some(
                "run with `\"dry_run\": true` first to preview, obtain explicit user approval, \
                 then pass `\"confirm\": true`",
            ),
        ));
    }

    let may_hold_secret = row["reveal"].as_bool().unwrap_or(false) && !gates.dry_run;
    let argv = build_child_argv(cfg, command_path, cmd_args, gates, needs_confirm);
    let out = runner(&argv).map_err(|err| {
        tool_err(
            "internal",
            format!("failed to invoke `hippius`: {err}"),
            None,
        )
    })?;
    Ok(format_run_output(&out, may_hold_secret))
}

fn build_child_argv(
    cfg: &ServerConfig,
    command_path: &[String],
    cmd_args: &[String],
    gates: &CallGates,
    needs_confirm: bool,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        OsString::from("--output"),
        OsString::from("json"),
        OsString::from("--no-input"),
        OsString::from(format!("--request-timeout={}", cfg.request_timeout)),
    ];
    if let Some(url) = cfg.api_url.as_deref() {
        argv.push(OsString::from(format!("--api-url={url}")));
    }
    if let Some(profile) = cfg.profile.as_deref() {
        argv.push(OsString::from(format!("--profile={profile}")));
    }
    if let Some(account) = gates.scopes.account.as_deref().or(cfg.account.as_deref()) {
        argv.push(OsString::from(format!("--account={account}")));
    }
    if let Some(project) = gates.scopes.project.as_deref().or(cfg.project.as_deref()) {
        argv.push(OsString::from(format!("--project={project}")));
    }
    if let Some(billing) = gates.scopes.billing.as_deref().or(cfg.billing.as_deref()) {
        argv.push(OsString::from(format!("--billing={billing}")));
    }
    if gates.dry_run {
        argv.push(OsString::from("--dry-run"));
    } else if gates.confirm && needs_confirm {
        argv.push(OsString::from("--yes"));
    }
    argv.extend(command_path.iter().map(OsString::from));
    argv.extend(cmd_args.iter().map(OsString::from));
    argv
}

fn format_run_output(out: &RunOutput, may_hold_secret: bool) -> Value {
    if out.exit_code == 0 {
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() {
            return tool_ok(&json!({}));
        }
        return tool_ok_raw_text(trimmed);
    }
    // Tenet 9 safety: when a secret-issuing command fails to write `--secret-file` or
    // `--credentials-dir` after minting, `hippius` falls back to printing the secret on stdout so
    // it is not lost at a terminal. Never surface that fallback stdout in an MCP transcript.
    let partial = {
        let t = out.stdout.trim();
        if t.is_empty() {
            None
        } else if may_hold_secret {
            Some(json!({ "redacted_secret_fallback": true }))
        } else {
            Some(serde_json::from_str::<Value>(t).unwrap_or_else(|_| Value::String(t.to_owned())))
        }
    };
    let parsed_err = out
        .stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{'))
        .and_then(|line| serde_json::from_str::<Value>(line).ok());
    let payload = match (parsed_err, partial) {
        (Some(mut err_obj), Some(part)) => {
            if let Value::Object(map) = &mut err_obj {
                map.insert("partial_result".to_owned(), part);
            }
            err_obj
        }
        (Some(err_obj), None) => err_obj,
        (None, part) => json!({
            "error": {
                "code": "internal",
                "exit_code": out.exit_code,
                "message": out.stderr.trim(),
            },
            "partial_result": part,
        }),
    };
    let text = serde_json::to_string_pretty(&payload).expect("error JSON serializes");
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true,
    })
}

fn path_vec(words: &[&str]) -> Vec<String> {
    words.iter().map(|&w| w.to_owned()).collect()
}

fn handle_status(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let section = opt_non_flag_str(args, "section")?;
    let cmd = match section.as_deref().unwrap_or("services") {
        "services" => path_vec(&["status"]),
        "auth" => path_vec(&["auth", "status"]),
        "account" => path_vec(&["account", "get"]),
        other => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown `section` `{other}`; expected `services`, `auth`, or `account`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &[], &gates)
}

fn handle_billing(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "balance" => path_vec(&["billing", "balance"]),
        "free_tier" => path_vec(&["billing", "free-tier"]),
        "pro_status" => path_vec(&["billing", "pro", "status"]),
        "summary" => path_vec(&["billing", "summary"]),
        "subscriptions" => path_vec(&["billing", "subscriptions"]),
        "public_prices" => path_vec(&["compute", "public-prices"]),
        "compute_prices" => path_vec(&["compute", "prices"]),
        "transactions" => {
            if let Some(limit) = opt_u64(args, "limit")? {
                cmd_args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            if let Some(token) = opt_non_flag_str(args, "page_token")? {
                cmd_args.extend(["--page-token".to_owned(), token]);
            }
            if let Some(search) = opt_str(args, "search")? {
                cmd_args.push(format!("--search={search}"));
            }
            path_vec(&["billing", "transactions", "list"])
        }
        "invoices" => {
            if let Some(limit) = opt_u64(args, "limit")? {
                cmd_args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            if let Some(token) = opt_non_flag_str(args, "page_token")? {
                cmd_args.extend(["--page-token".to_owned(), token]);
            }
            path_vec(&["billing", "invoices", "list"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown billing `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_s3_buckets(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "list" => path_vec(&["s3", "buckets", "list"]),
        "plans" => path_vec(&["s3", "plans"]),
        "subscription_get" => path_vec(&["s3", "subscription", "get"]),
        "get" => {
            let bucket = req_non_flag_str(args, "bucket_name")?;
            cmd_args.extend(["--".to_owned(), bucket]);
            path_vec(&["s3", "buckets", "acl", "get"])
        }
        "create" => {
            let bucket = req_non_flag_str(args, "bucket_name")?;
            if let Some(region) = opt_non_flag_str(args, "region")? {
                cmd_args.push(format!("--region={region}"));
            }
            cmd_args.extend(["--".to_owned(), bucket]);
            path_vec(&["s3", "buckets", "create"])
        }
        "delete" => {
            let bucket = req_non_flag_str(args, "bucket_name")?;
            cmd_args.extend(["--".to_owned(), bucket]);
            path_vec(&["s3", "buckets", "delete"])
        }
        "objects_list" => {
            let bucket = req_non_flag_str(args, "bucket_name")?;
            if let Some(prefix) = opt_str(args, "prefix")? {
                cmd_args.push(format!("--prefix={prefix}"));
            }
            if let Some(delim) = opt_str(args, "delimiter")? {
                cmd_args.push(format!("--delimiter={delim}"));
            }
            if let Some(limit) = opt_u64(args, "limit")? {
                cmd_args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            if let Some(token) = opt_non_flag_str(args, "page_token")? {
                cmd_args.extend(["--page-token".to_owned(), token]);
            }
            cmd_args.extend(["--".to_owned(), bucket]);
            path_vec(&["s3", "buckets", "objects", "list"])
        }
        "usage" => {
            for (key, flag) in [
                ("from", "--from"),
                ("to", "--to"),
                ("bucket_name", "--bucket"),
                ("bucket_id", "--bucket-id"),
            ] {
                if let Some(v) = opt_non_flag_str(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            if let Some(limit) = opt_u64(args, "limit")? {
                cmd_args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            if let Some(token) = opt_str(args, "page_token")? {
                cmd_args.push(format!("--page-token={token}"));
            }
            if opt_bool(args, "all")?.unwrap_or(false) {
                cmd_args.push("--all".to_owned());
            }
            path_vec(&["s3", "buckets", "usage"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown S3 buckets `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn require_secret_file(args: &Map<String, Value>) -> Result<String, Value> {
    req_non_flag_str(args, "secret_file")
}

fn build_s3_token_create_args(args: &Map<String, Value>) -> Result<Vec<String>, Value> {
    let kind = req_non_flag_str(args, "kind")?;
    let secret_file = require_secret_file(args)?;
    let mut cmd_args = vec![
        format!("--kind={kind}"),
        format!("--secret-file={secret_file}"),
    ];
    if let Some(name) = opt_str(args, "name")? {
        cmd_args.push(format!("--name={name}"));
    }
    if let Some(scope_type) = opt_non_flag_str(args, "scope_type")? {
        cmd_args.push(format!("--scope-type={scope_type}"));
    }
    for b in opt_str_vec(args, "buckets")? {
        cmd_args.push(format!("--bucket={b}"));
    }
    for a in opt_str_vec(args, "actions")? {
        cmd_args.push(format!("--action={a}"));
    }
    for p in opt_str_vec(args, "prefixes")? {
        cmd_args.push(format!("--prefix={p}"));
    }
    Ok(cmd_args)
}

fn handle_s3_tokens(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    match action.as_str() {
        "list" => {
            let mut cmd_args = Vec::new();
            if let Some(status) = opt_non_flag_str(args, "status")? {
                cmd_args.push(format!("--status={status}"));
            }
            execute_validated(
                (cfg, schema_doc),
                runner,
                &path_vec(&["s3", "tokens", "list"]),
                &cmd_args,
                &gates,
            )
        }
        "get" => {
            let token_id = req_non_flag_str(args, "token_id")?;
            if gates.dry_run {
                return execute_validated(
                    (cfg, schema_doc),
                    runner,
                    &path_vec(&["s3", "tokens", "list"]),
                    &[],
                    &gates,
                );
            }
            let list_result = execute_validated(
                (cfg, schema_doc),
                runner,
                &path_vec(&["s3", "tokens", "list"]),
                &[],
                &gates,
            )?;
            filter_s3_token_from_list(&list_result, &token_id)
        }
        "create" => {
            let cmd_args = build_s3_token_create_args(args)?;
            execute_validated(
                (cfg, schema_doc),
                runner,
                &path_vec(&["s3", "tokens", "create"]),
                &cmd_args,
                &gates,
            )
        }
        "rotate" => {
            let kind = req_non_flag_str(args, "kind")?;
            let token_id = req_non_flag_str(args, "token_id")?;
            let secret_file = require_secret_file(args)?;
            let cmd_args = vec![
                format!("--kind={kind}"),
                format!("--secret-file={secret_file}"),
                "--".to_owned(),
                token_id,
            ];
            execute_validated(
                (cfg, schema_doc),
                runner,
                &path_vec(&["s3", "tokens", "rotate"]),
                &cmd_args,
                &gates,
            )
        }
        "delete" => {
            let kind = req_non_flag_str(args, "kind")?;
            let token_id = req_non_flag_str(args, "token_id")?;
            let cmd_args = vec![format!("--kind={kind}"), "--".to_owned(), token_id];
            execute_validated(
                (cfg, schema_doc),
                runner,
                &path_vec(&["s3", "tokens", "revoke"]),
                &cmd_args,
                &gates,
            )
        }
        _ => Err(tool_err(
            "invalid_argument",
            format!("unknown S3 tokens `action` `{action}`"),
            None,
        )),
    }
}

fn filter_s3_token_from_list(list_result: &Value, token_id: &str) -> Result<Value, Value> {
    if list_result["isError"].as_bool() == Some(true) {
        return Ok(list_result.clone());
    }
    let text = list_result["content"][0]["text"].as_str().unwrap_or("{}");
    let parsed: Value = serde_json::from_str(text).unwrap_or_default();
    for item in parsed["items"].as_array().into_iter().flatten() {
        let matches = ["id", "token_id", "access_key_id"]
            .iter()
            .any(|k| item[k].as_str() == Some(token_id));
        if matches {
            return Ok(tool_ok(item));
        }
    }
    Err(tool_err(
        "not_found",
        format!("no S3 token matching `{token_id}` found"),
        Some("call `hippius_s3_tokens` with `action: \"list\"` to see existing tokens"),
    ))
}

fn handle_hub(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "plans" => path_vec(&["hub", "plans"]),
        "subscription_get" => path_vec(&["hub", "subscription", "get"]),
        "namespace_get" => path_vec(&["hub", "namespace", "get"]),
        "namespace_create" => {
            let ns = req_non_flag_str(args, "namespace")?;
            if let Some(secret_file) = opt_non_flag_str(args, "secret_file")? {
                cmd_args.push(format!("--secret-file={secret_file}"));
            }
            cmd_args.extend(["--".to_owned(), ns]);
            path_vec(&["hub", "namespace", "create"])
        }
        "keys_list" => path_vec(&["hub", "keys", "list"]),
        "keys_get" => {
            let id = req_u64(args, "key_id")?;
            cmd_args.push(id.to_string());
            path_vec(&["hub", "keys", "get"])
        }
        "keys_create" => {
            let name = req_non_flag_str(args, "name")?;
            let role = req_non_flag_str(args, "role")?;
            let secret_file = require_secret_file(args)?;
            cmd_args.extend([
                format!("--name={name}"),
                format!("--role={role}"),
                format!("--secret-file={secret_file}"),
            ]);
            if let Some(days) = opt_u64(args, "expires_in")? {
                cmd_args.extend(["--expires-in".to_owned(), days.to_string()]);
            }
            path_vec(&["hub", "keys", "create"])
        }
        "keys_rotate" => {
            let id = req_u64(args, "key_id")?;
            let secret_file = require_secret_file(args)?;
            cmd_args.extend([id.to_string(), format!("--secret-file={secret_file}")]);
            path_vec(&["hub", "keys", "rotate"])
        }
        "keys_delete" => {
            let id = req_u64(args, "key_id")?;
            cmd_args.push(id.to_string());
            path_vec(&["hub", "keys", "delete"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown Hub `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_sandbox_create(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let mut cmd_args = Vec::new();
    if let Some(tpl) = opt_non_flag_str(args, "template")? {
        cmd_args.push(format!("--template={tpl}"));
    }
    if let Some(flavor) = opt_non_flag_str(args, "flavor")? {
        cmd_args.push(format!("--flavor={flavor}"));
    }
    if let Some(region) = opt_non_flag_str(args, "region")? {
        cmd_args.push(format!("--region={region}"));
    }
    if let Some(ttl) = opt_u64(args, "ttl")? {
        cmd_args.extend(["--ttl".to_owned(), ttl.to_string()]);
    }
    if let Some(idem) = opt_non_flag_str(args, "idempotency_key")? {
        cmd_args.push(format!("--idempotency-key={idem}"));
    }
    if opt_bool(args, "persistent")?.unwrap_or(false) {
        cmd_args.push("--persistent".to_owned());
    }
    if opt_bool(args, "direct")?.unwrap_or(false) {
        cmd_args.push("--direct".to_owned());
    }
    if opt_bool(args, "no_wait")?.unwrap_or(false) {
        cmd_args.push("--no-wait".to_owned());
    } else if let Some(wt) = opt_u64(args, "wait_timeout")? {
        cmd_args.extend(["--wait-timeout".to_owned(), wt.to_string()]);
    }
    execute_validated(
        (cfg, schema_doc),
        runner,
        &path_vec(&["sandbox", "create"]),
        &cmd_args,
        &gates,
    )
}

fn handle_sandbox_manage(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    if action == "templates" {
        return Ok(tool_ok(&json!({
            "templates": ["ubuntu-24.04", "python-3.12", "node-22"],
            "flavors": [
                {"code": "nano", "resource_class": "sandbox-nano", "vcpus": 1, "memory_gib": 2, "disk_gib": 4},
                {"code": "small", "resource_class": "sandbox-small", "default": true},
                {"code": "medium", "resource_class": "sandbox-medium"},
                {"code": "large", "resource_class": "sandbox-large"},
            ]
        })));
    }
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "list" => {
            if let Some(status) = opt_non_flag_str(args, "status")? {
                cmd_args.push(format!("--status={status}"));
            }
            if let Some(limit) = opt_u64(args, "limit")? {
                cmd_args.extend(["--limit".to_owned(), limit.to_string()]);
            }
            path_vec(&["sandbox", "list"])
        }
        "get" => {
            let id = req_non_flag_str(args, "sandbox_id")?;
            cmd_args.extend(["--".to_owned(), id]);
            path_vec(&["sandbox", "get"])
        }
        "stop" => {
            let id = req_non_flag_str(args, "sandbox_id")?;
            cmd_args.extend(["--".to_owned(), id]);
            path_vec(&["sandbox", "stop"])
        }
        "start" => {
            let id = req_non_flag_str(args, "sandbox_id")?;
            if opt_bool(args, "no_wait")?.unwrap_or(false) {
                cmd_args.push("--no-wait".to_owned());
            } else if let Some(wt) = opt_u64(args, "wait_timeout")? {
                cmd_args.extend(["--wait-timeout".to_owned(), wt.to_string()]);
            }
            cmd_args.extend(["--".to_owned(), id]);
            path_vec(&["sandbox", "start"])
        }
        "extend" => {
            let id = req_non_flag_str(args, "sandbox_id")?;
            let ttl = req_u64(args, "ttl")?;
            cmd_args.extend(["--ttl".to_owned(), ttl.to_string(), "--".to_owned(), id]);
            path_vec(&["sandbox", "extend"])
        }
        "delete" => {
            let id = req_non_flag_str(args, "sandbox_id")?;
            cmd_args.extend(["--".to_owned(), id]);
            path_vec(&["sandbox", "delete"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown sandbox `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_sandbox_exec(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let id = req_non_flag_str(args, "sandbox_id")?;
    let command = opt_str_vec(args, "command")?;
    if command.is_empty() || command[0].trim().is_empty() {
        return Err(tool_err(
            "invalid_argument",
            "`command` must be a non-empty array starting with a non-empty executable",
            None,
        ));
    }
    let mut cmd_args = vec![id];
    if let Some(cwd) = opt_non_flag_str(args, "cwd")? {
        cmd_args.push(format!("--cwd={cwd}"));
    }
    if let Some(timeout) = opt_u64(args, "timeout")? {
        cmd_args.extend(["--timeout".to_owned(), timeout.to_string()]);
    }
    if opt_bool(args, "shell")?.unwrap_or(false) {
        cmd_args.push("--shell".to_owned());
    }
    if opt_bool(args, "detach")?.unwrap_or(false) {
        cmd_args.push("--detach".to_owned());
    }
    if let Some(rcpt) = opt_non_flag_str(args, "receipt_out")? {
        cmd_args.push(format!("--receipt-out={rcpt}"));
    }
    if opt_bool(args, "direct")?.unwrap_or(false) {
        cmd_args.push("--direct".to_owned());
    }
    cmd_args.push("--".to_owned());
    cmd_args.extend(command);
    execute_validated(
        (cfg, schema_doc),
        runner,
        &path_vec(&["sandbox", "exec"]),
        &cmd_args,
        &gates,
    )
}

fn handle_sandbox_files(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let id = req_non_flag_str(args, "sandbox_id")?;
    if id.contains(':') {
        return Err(tool_err(
            "invalid_argument",
            "`sandbox_id` cannot contain `:`",
            None,
        ));
    }
    let mut cmd_args = Vec::new();
    if opt_bool(args, "direct")?.unwrap_or(false) {
        cmd_args.push("--direct".to_owned());
    }
    let cmd = match action.as_str() {
        "upload" => {
            let local = req_non_flag_str(args, "local_path")?;
            let remote = req_non_flag_str(args, "remote_path")?;
            if let Some(mode) = opt_non_flag_str(args, "mode")? {
                cmd_args.extend(["--mode".to_owned(), mode]);
            }
            cmd_args.extend(["--".to_owned(), local, format!("{id}:{remote}")]);
            path_vec(&["sandbox", "cp"])
        }
        "download" => {
            let local = req_non_flag_str(args, "local_path")?;
            let remote = req_non_flag_str(args, "remote_path")?;
            cmd_args.extend(["--".to_owned(), format!("{id}:{remote}"), local]);
            path_vec(&["sandbox", "cp"])
        }
        "ls" => {
            let remote =
                opt_non_flag_str(args, "remote_path")?.unwrap_or_else(|| "/workspace".to_owned());
            cmd_args.extend(["--".to_owned(), id, remote]);
            path_vec(&["sandbox", "ls"])
        }
        "rm" => {
            let remote = req_non_flag_str(args, "remote_path")?;
            cmd_args.extend(["--".to_owned(), id, remote]);
            path_vec(&["sandbox", "rm"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown sandbox files `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_sandbox_jobs(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let id = req_non_flag_str(args, "sandbox_id")?;
    let mut cmd_args = Vec::new();
    if opt_bool(args, "direct")?.unwrap_or(false) {
        cmd_args.push("--direct".to_owned());
    }
    let cmd = match action.as_str() {
        "list" => {
            cmd_args.extend(["--".to_owned(), id]);
            path_vec(&["sandbox", "jobs", "list"])
        }
        "get" => {
            let job_id = req_non_flag_str(args, "job_id")?;
            cmd_args.extend(["--".to_owned(), id, job_id]);
            path_vec(&["sandbox", "jobs", "get"])
        }
        "logs" => {
            let job_id = req_non_flag_str(args, "job_id")?;
            if let Some(tail) = opt_u64(args, "tail")? {
                cmd_args.extend(["--tail".to_owned(), tail.to_string()]);
            }
            if opt_bool(args, "stderr")?.unwrap_or(false) {
                cmd_args.push("--stderr".to_owned());
            }
            cmd_args.extend(["--".to_owned(), id, job_id]);
            path_vec(&["sandbox", "jobs", "logs"])
        }
        "kill" => {
            let job_id = req_non_flag_str(args, "job_id")?;
            cmd_args.extend(["--".to_owned(), id, job_id]);
            path_vec(&["sandbox", "jobs", "kill"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown sandbox jobs `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_sandbox_convert(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let id = req_non_flag_str(args, "sandbox_id")?;
    let mut cmd_args = Vec::new();
    if let Some(name) = opt_non_flag_str(args, "name")? {
        cmd_args.push(format!("--name={name}"));
    }
    if let Some(flavor) = opt_non_flag_str(args, "flavor")? {
        cmd_args.push(format!("--flavor={flavor}"));
    }
    for key_id in opt_u64_vec(args, "ssh_key_ids")? {
        cmd_args.extend(["--ssh-key-id".to_owned(), key_id.to_string()]);
    }
    if let Some(id_file) = opt_non_flag_str(args, "ssh_identity_file")? {
        cmd_args.push(format!("--ssh-identity-file={id_file}"));
    }
    for (key, flag) in [
        ("sealed", "--sealed"),
        ("keep_sandbox", "--keep-sandbox"),
        ("skip_files", "--skip-files"),
        ("force_new", "--force-new"),
        ("direct", "--direct"),
    ] {
        if opt_bool(args, key)?.unwrap_or(false) {
            cmd_args.push(flag.to_owned());
        }
    }
    if opt_bool(args, "no_wait")?.unwrap_or(false) {
        cmd_args.push("--no-wait".to_owned());
    } else if let Some(wt) = opt_u64(args, "wait_timeout")? {
        cmd_args.extend(["--wait-timeout".to_owned(), wt.to_string()]);
    }
    cmd_args.extend(["--".to_owned(), id]);
    execute_validated(
        (cfg, schema_doc),
        runner,
        &path_vec(&["sandbox", "convert-to-vm"]),
        &cmd_args,
        &gates,
    )
}

fn handle_compute_vms(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "list" => path_vec(&["compute", "vms", "list"]),
        "flavors" => path_vec(&["compute", "flavors"]),
        "images" => path_vec(&["compute", "images"]),
        "get" | "start" | "stop" | "reboot" | "delete" => {
            let vm_id = req_non_flag_str(args, "vm_id")?;
            cmd_args.extend(["--".to_owned(), vm_id]);
            path_vec(&["compute", "vms", action.as_str()])
        }
        "create" => {
            let flavor = req_non_flag_str(args, "flavor")?;
            cmd_args.push(format!("--flavor={flavor}"));
            if let Some(name) = opt_non_flag_str(args, "name")? {
                cmd_args.push(format!("--name={name}"));
            }
            if let Some(image) = opt_non_flag_str(args, "image")? {
                cmd_args.push(format!("--image={image}"));
            }
            if let Some(region) = opt_non_flag_str(args, "region")? {
                cmd_args.push(format!("--region={region}"));
            }
            let key_ids = opt_u64_vec(args, "ssh_key_ids")?;
            let key_file = opt_non_flag_str(args, "ssh_public_key_file")?;
            if key_ids.is_empty() && key_file.is_none() {
                return Err(tool_err(
                    "invalid_argument",
                    "`compute vms create` requires `ssh_key_ids` or `ssh_public_key_file`",
                    None,
                ));
            }
            for id in key_ids {
                cmd_args.extend(["--ssh-key-id".to_owned(), id.to_string()]);
            }
            if let Some(kf) = key_file {
                cmd_args.push(format!("--ssh-public-key-file={kf}"));
            }
            for (key, flag) in [
                ("public_ip", "--public-ip"),
                ("open_ssh", "--open-ssh"),
                ("sealed", "--sealed"),
                ("wait", "--wait"),
                ("no_wait", "--no-wait"),
            ] {
                if opt_bool(args, key)?.unwrap_or(false) {
                    cmd_args.push(flag.to_owned());
                }
            }
            if let Some(wt) = opt_u64(args, "wait_timeout")? {
                cmd_args.extend(["--wait-timeout".to_owned(), wt.to_string()]);
            }
            path_vec(&["compute", "vms", "create"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown compute VMs `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_dns_zones(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "list" => path_vec(&["dns", "zones", "list"]),
        "get" | "verify" | "delete" => {
            let zone_id = req_non_flag_str(args, "zone_id")?;
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["dns", "zones", action.as_str()])
        }
        "create" => {
            let domain = req_non_flag_str(args, "domain")?;
            if let Some(tier) = opt_non_flag_str(args, "tier")? {
                cmd_args.push(format!("--tier={tier}"));
            }
            if opt_bool(args, "no_scan")?.unwrap_or(false) {
                cmd_args.push("--no-scan".to_owned());
            }
            cmd_args.extend(["--".to_owned(), domain]);
            path_vec(&["dns", "zones", "create"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown DNS zones `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn handle_dns_records(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let zone_id = req_non_flag_str(args, "zone_id")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "list" => {
            if let Some(rt) = opt_non_flag_str(args, "record_type")? {
                cmd_args.push(format!("--record-type={rt}"));
            }
            if let Some(q) = opt_str(args, "query")? {
                cmd_args.push(format!("--query={q}"));
            }
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["dns", "records", "list"])
        }
        "get" | "delete" => {
            let record_id = req_non_flag_str(args, "record_id")?;
            cmd_args.extend(["--".to_owned(), zone_id, record_id]);
            path_vec(&["dns", "records", action.as_str()])
        }
        "create" => {
            let name = req_non_flag_str(args, "name")?;
            cmd_args.push(format!("--name={name}"));
            append_dns_record_fields(args, &mut cmd_args, true)?;
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["dns", "records", "create"])
        }
        "update" => {
            let record_id = req_non_flag_str(args, "record_id")?;
            if let Some(name) = opt_non_flag_str(args, "name")? {
                cmd_args.push(format!("--name={name}"));
            }
            append_dns_record_fields(args, &mut cmd_args, false)?;
            cmd_args.extend(["--".to_owned(), zone_id, record_id]);
            path_vec(&["dns", "records", "update"])
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown DNS records `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn append_dns_record_fields(
    args: &Map<String, Value>,
    cmd_args: &mut Vec<String>,
    is_create: bool,
) -> Result<(), Value> {
    if is_create {
        if let Some(rt) = opt_non_flag_str(args, "record_type")? {
            cmd_args.push(format!("--record-type={rt}"));
        }
        for (key, flag) in [
            ("target_s3_bucket", "--target-s3-bucket"),
            ("target_vm", "--target-vm"),
            ("target_app", "--target-app"),
            ("target_mode", "--target-mode"),
        ] {
            if let Some(v) = opt_non_flag_str(args, key)? {
                cmd_args.push(format!("{flag}={v}"));
            }
        }
    }
    if let Some(content) = opt_str(args, "content")? {
        cmd_args.push(format!("--content={content}"));
    }
    if let Some(ttl) = opt_u64(args, "ttl")? {
        cmd_args.extend(["--ttl".to_owned(), ttl.to_string()]);
    }
    if let Some(prio) = opt_u64(args, "priority")? {
        cmd_args.extend(["--priority".to_owned(), prio.to_string()]);
    }
    match (opt_bool(args, "proxied")?, is_create) {
        (Some(true), _) => cmd_args.push("--proxied".to_owned()),
        (Some(false), false) => cmd_args.push("--no-proxied".to_owned()),
        (Some(false), true) | (None, _) => {}
    }
    if let Some(comment) = opt_str(args, "comment")? {
        cmd_args.push(format!("--comment={comment}"));
    }
    Ok(())
}

fn handle_cdn(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let action = req_non_flag_str(args, "action")?;
    let mut cmd_args = Vec::new();
    let cmd = match action.as_str() {
        "zones_list" => path_vec(&["cdn", "zones", "list"]),
        "zones_get" => {
            let zone_id = req_non_flag_str(args, "zone_id")?;
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["cdn", "zones", "get"])
        }
        "zones_create" => {
            let name = req_non_flag_str(args, "name")?;
            let bucket = req_non_flag_str(args, "bucket")?;
            let public = opt_bool(args, "public")?.unwrap_or(false);
            if !public && !gates.dry_run {
                return Err(tool_err(
                    "public_required",
                    "creating a CDN zone publishes its origin bucket or prefix publicly, and \
                     `public: true` was not passed",
                    Some("confirm with the user and pass `\"public\": true`"),
                ));
            }
            cmd_args.extend([format!("--name={name}"), format!("--bucket={bucket}")]);
            if public {
                cmd_args.push("--public".to_owned());
            }
            if let Some(prefix) = opt_str(args, "prefix")? {
                cmd_args.push(format!("--prefix={prefix}"));
            }
            if let Some(cap) = opt_non_flag_str(args, "monthly_cap")? {
                cmd_args.push(format!("--monthly-cap={cap}"));
            }
            path_vec(&["cdn", "zones", "create"])
        }
        "hostnames_list" => {
            let zone_id = req_non_flag_str(args, "zone_id")?;
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["cdn", "hostnames", "list"])
        }
        "hostnames_create" => {
            let zone_id = req_non_flag_str(args, "zone_id")?;
            let hostname = req_non_flag_str(args, "hostname")?;
            cmd_args.extend(["--".to_owned(), zone_id, hostname]);
            path_vec(&["cdn", "hostnames", "create"])
        }
        "stats" => {
            let zone_id = req_non_flag_str(args, "zone_id")?;
            for (key, flag) in [
                ("from", "--from"),
                ("to", "--to"),
                ("step", "--step"),
                ("region", "--region"),
            ] {
                if let Some(v) = opt_non_flag_str(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            cmd_args.extend(["--".to_owned(), zone_id]);
            path_vec(&["cdn", "stats"])
        }
        "waf_get" | "waf_status" | "waf_analytics" | "waf_events" | "waf_update" => {
            build_cdn_waf_args(action.as_str(), args, &mut cmd_args)?
        }
        _ => {
            return Err(tool_err(
                "invalid_argument",
                format!("unknown CDN `action` `{action}`"),
                None,
            ));
        }
    };
    execute_validated((cfg, schema_doc), runner, &cmd, &cmd_args, &gates)
}

fn build_cdn_waf_args(
    action: &str,
    args: &Map<String, Value>,
    cmd_args: &mut Vec<String>,
) -> Result<Vec<String>, Value> {
    let zone_id = req_non_flag_str(args, "zone_id")?;
    let leaf = match action {
        "waf_get" => "get",
        "waf_status" => "status",
        "waf_analytics" => {
            for (key, flag) in [
                ("from", "--from"),
                ("to", "--to"),
                ("step", "--step"),
                ("group_by", "--group-by"),
            ] {
                if let Some(v) = opt_non_flag_str(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            "analytics"
        }
        "waf_events" => {
            for (key, flag) in [
                ("from", "--from"),
                ("to", "--to"),
                ("rule_id", "--rule-id"),
                ("rule_action", "--action"),
                ("ip", "--ip"),
            ] {
                if let Some(v) = opt_non_flag_str(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            "events"
        }
        _ => {
            for (key, flag) in [
                ("mode", "--mode"),
                ("tier", "--tier"),
                ("aof_shield", "--aof-shield"),
            ] {
                if let Some(v) = opt_non_flag_str(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            for (key, flag) in [
                ("aof_enum_rate_limit", "--aof-enum-rate-limit"),
                ("event_sampling", "--event-sampling"),
            ] {
                if let Some(v) = opt_bool(args, key)? {
                    cmd_args.push(format!("{flag}={v}"));
                }
            }
            "update"
        }
    };
    cmd_args.extend(["--".to_owned(), zone_id]);
    Ok(path_vec(&["cdn", "waf", leaf]))
}

fn handle_cli_search(args: &Map<String, Value>, schema_doc: &Value) -> Result<Value, Value> {
    let query = opt_str(args, "query")?.map(|q| q.to_ascii_lowercase());
    let service = opt_non_flag_str(args, "service")?;
    let effect = opt_non_flag_str(args, "effect")?;
    let raw_limit = opt_u64(args, "limit")?.unwrap_or(25);
    if !(1..=100).contains(&raw_limit) {
        return Err(tool_err(
            "invalid_argument",
            "`limit` must be between `1` and `100`",
            None,
        ));
    }
    let limit = usize::try_from(raw_limit).expect("1..=100 fits usize");
    let tokens: Vec<&str> = query
        .as_deref()
        .map(|q| q.split_whitespace().collect())
        .unwrap_or_default();

    let commands = schema_doc["commands"]
        .as_array()
        .expect("schema contains commands");
    let mut matches = Vec::new();
    for cmd in commands {
        if !matches_cli_filters(cmd, service.as_deref(), effect.as_deref(), &tokens) {
            continue;
        }
        matches.push(format_search_row(cmd));
    }
    let total = matches.len();
    matches.truncate(limit);
    Ok(tool_ok(&json!({
        "total_matches": total,
        "returned": matches.len(),
        "commands": matches,
    })))
}

fn matches_cli_filters(
    cmd: &Value,
    service: Option<&str>,
    effect: Option<&str>,
    tokens: &[&str],
) -> bool {
    let path_arr = cmd["path"].as_array().expect("path is array");
    if let Some(svc) = service {
        let row_svc = if path_arr.len() <= 1 && path_arr[0].as_str() != Some("api") {
            "top"
        } else {
            path_arr[0].as_str().unwrap_or("")
        };
        if row_svc != svc {
            return false;
        }
    }
    if let Some(eff) = effect
        && cmd["effect"].as_str() != Some(eff)
    {
        return false;
    }
    if tokens.is_empty() {
        return true;
    }
    let path_str = path_arr
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let about = cmd["about"].as_str().unwrap_or("").to_ascii_lowercase();
    let routes_str = cmd["routes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r["path"].as_str())
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    tokens
        .iter()
        .all(|tok| path_str.contains(tok) || about.contains(tok) || routes_str.contains(tok))
}

fn format_search_row(cmd: &Value) -> Value {
    let about = cmd["about"].as_str().unwrap_or("");
    let no_routes = cmd["routes"].as_array().is_none_or(Vec::is_empty);
    let auth = if no_routes || about.contains("needs no token") {
        "none"
    } else {
        "required"
    };
    json!({
        "path": cmd["path"],
        "about": cmd["about"],
        "effect": cmd["effect"],
        "auth": auth,
        "confirmation": cmd["confirmation"],
        "confirmation_when": cmd["confirmation_when"],
        "reveal": cmd["reveal"],
        "reveal_when": cmd["reveal_when"],
        "guards": cmd["guards"],
        "arguments": cmd["args"],
        "flags": cmd["flags"],
        "routes": cmd["routes"],
    })
}

fn handle_cli_run(
    args: &Map<String, Value>,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Result<Value, Value> {
    let gates = parse_gates(args, cfg)?;
    let command = opt_str_vec(args, "command")?;
    if command.is_empty() {
        return Err(tool_err(
            "invalid_argument",
            "`command` must be a non-empty array of command path words",
            Some("call `hippius_cli_search` to find valid command paths"),
        ));
    }
    if cfg.pin_scope && stores_scope(&command) {
        return Err(tool_err(
            "forbidden_command",
            format!(
                "`hippius {}` is refused: it stores a selection in the profile, and this server \
                 was started with --pin-scope",
                command.join(" ")
            ),
            Some("have the user run it in their own terminal, then restart the server"),
        ));
    }
    let raw_args = opt_str_vec(args, "args")?;
    validate_cli_run_command_and_args(&command, &raw_args, gates.dry_run)?;
    let (raw_args, _env_file) = env_in_a_file(&std::env::temp_dir(), &command, raw_args)?;
    execute_validated((cfg, schema_doc), runner, &command, &raw_args, &gates)
}

/// Whether `command` stores an account, project, or billing account selection in the
/// profile, which every later call reads: on a server started with `--pin-scope` it would
/// move the scope the server pins. `hippius_cli_run` takes only the canonical command path
/// (`find_schema_command`), so no alias reaches these commands.
fn stores_scope(command: &[String]) -> bool {
    let words: Vec<&str> = command.iter().map(String::as_str).collect();
    matches!(
        words.as_slice(),
        ["account", "use"] | ["account", "projects" | "billing-accounts", "use"]
    )
}

/// The private directory of one `--env-file`, removed with the file when dropped.
#[derive(Debug)]
pub(super) struct EnvFile {
    pub(super) dir: PathBuf,
}

impl Drop for EnvFile {
    fn drop(&mut self) {
        // Best effort: nothing can be done about a directory that cannot be removed.
        drop(std::fs::remove_dir_all(&self.dir));
    }
}

/// `raw_args` with the `--env` values of a sandbox command moved to a mode-0600 `--env-file` in a
/// new directory under `base`, so no value that may be secret is in argv (tenet 9).
/// The file lasts as long as the returned [`EnvFile`]; a signal that ends the process leaves it.
/// Arguments that the command line refuses, or
/// that hold no `--env`, are returned as they are.
pub(super) fn env_in_a_file(
    base: &Path,
    command: &[String],
    raw_args: Vec<String>,
) -> Result<(Vec<String>, Option<EnvFile>), Value> {
    let words = ["hippius"]
        .into_iter()
        .chain(command.iter().map(String::as_str));
    let words = words.chain(raw_args.iter().map(String::as_str));
    let env = match Cli::try_parse_from(words).map(|cli| cli.command) {
        Ok(cli::Command::Sandbox(Sandbox::Create(args))) => args.env,
        Ok(cli::Command::Sandbox(Sandbox::Exec(args))) => args.env,
        _ => Vec::new(),
    };
    if env.is_empty() {
        return Ok((raw_args, None));
    }
    // The flags end where the sandboxed command starts, so the first `env.len()` are hippius's.
    let mut left = env.len();
    let mut words = raw_args.into_iter();
    let mut kept = Vec::new();
    while let Some(word) = words.next() {
        if left > 0 && word == "--env" {
            left -= 1;
            words.next();
        } else if left > 0 && word.starts_with("--env=") {
            left -= 1;
        } else {
            kept.push(word);
        }
    }

    // Kept on one line: neither failure can be made to happen in a test.
    #[rustfmt::skip]
    let Ok(nonce) = hippius::new_idempotency_key() else { return Err(env_failure(NO_NAME)) };
    let file = EnvFile {
        dir: base.join(format!("hippius-mcp-env-{nonce}")),
    };
    let made = std::fs::DirBuilder::new().mode(0o700).create(&file.dir);
    if let Err(err) = made {
        return Err(env_failure(&format!(
            "cannot create a directory for the `--env` values: {err}"
        )));
    }
    let path = file.dir.join("env.json");
    // Written entry by entry, so the child refuses a name given twice as it does in `--env`.
    let entries: Vec<String> = env
        .iter()
        .map(|(name, value)| format!("{}:{}", json!(name), json!(value)))
        .collect();
    let written = files::write_new(&path, format!("{{{}}}", entries.join(",")).as_bytes());
    #[rustfmt::skip]
    let Ok(()) = written else { return Err(env_failure(NO_WRITE)) };
    kept.insert(0, format!("--env-file={}", path.display()));
    Ok((kept, Some(file)))
}

const NO_NAME: &str = "cannot name a directory for the `--env` values";
const NO_WRITE: &str = "cannot write the `--env` values to a private file";

fn env_failure(why: &str) -> Value {
    tool_err("internal", why, None)
}

fn validate_cli_run_command_and_args(
    command: &[String],
    raw_args: &[String],
    dry_run: bool,
) -> Result<(), Value> {
    let words: Vec<&str> = command.iter().map(String::as_str).collect();
    validate_cli_run_daemon_commands(&words, raw_args, dry_run)?;
    validate_cli_run_flags(&words, raw_args)
}

fn validate_cli_run_daemon_commands(
    words: &[&str],
    raw_args: &[String],
    dry_run: bool,
) -> Result<(), Value> {
    match words {
        ["mcp"] => Err(tool_err(
            "forbidden_command",
            "cannot invoke `hippius mcp` recursively from `hippius_cli_run`",
            None,
        )),
        ["completions"] => Err(tool_err(
            "forbidden_command",
            "`hippius completions` generates interactive shell completion scripts and is not run \
             via MCP",
            None,
        )),
        ["sandbox", "forward"] => Err(tool_err(
            "forbidden_command",
            "`hippius sandbox forward` is a long-lived local port-forwarding daemon",
            None,
        )),
        ["hermes", "tunnel"] if !dry_run && !before_dd_has(raw_args, "--max-connections") => {
            Err(tool_err(
                "forbidden_command",
                "`hippius hermes tunnel` without `--max-connections` is a long-lived local \
                 loopback tunnel daemon",
                Some("have the user run `hippius hermes tunnel <vm_id>` in their own terminal"),
            ))
        }
        ["compute", "vms", "ssh-proxy"] => Err(tool_err(
            "forbidden_command",
            "`hippius compute vms ssh-proxy` is a raw binary OpenSSH ProxyCommand stream",
            None,
        )),
        ["compute", "vms", "ssh"] if !dry_run && !has_remote_cmd_after_dd(raw_args) => {
            Err(tool_err(
                "forbidden_command",
                "interactive `hippius compute vms ssh` without a remote command after `--` cannot \
                 run over MCP",
                Some("pass a non-interactive remote command after `\"--\"` in `args`"),
            ))
        }
        ["compute", "seal", "agent"] if !dry_run && !before_dd_has(raw_args, "--once") => {
            Err(tool_err(
                "forbidden_command",
                "`hippius compute seal agent` without `--once` runs an unbounded polling daemon",
                Some("include `\"--once\"` in `args`"),
            ))
        }
        _ => Ok(()),
    }
}

fn validate_cli_run_flags(words: &[&str], raw_args: &[String]) -> Result<(), Value> {
    for word in args_before_dd(raw_args) {
        if word.chars().any(char::is_control) {
            return Err(tool_err(
                "invalid_argument",
                "`args` entries cannot contain control characters",
                None,
            ));
        }
        let flag_name = word.split_once('=').map_or(word.as_str(), |(f, _)| f);
        if flag_name == "--reveal" {
            return Err(tool_err(
                "reveal_forbidden",
                "`--reveal` is never permitted over MCP because it prints one-time secrets into \
                 the transcript",
                Some("pass `--secret-file <path>` or `--credentials-dir <dir>` instead"),
            ));
        }
        if words == ["auth", "login"] && flag_name == "--paste" {
            return Err(tool_err(
                "forbidden_flag",
                "`--paste` requires an interactive terminal prompt",
                Some("have the user run `hippius auth login` in their own terminal"),
            ));
        }
        if matches!(
            flag_name,
            "--yes"
                | "--no-input"
                | "--dry-run"
                | "--output"
                | "--json"
                | "--profile"
                | "--account"
                | "--project"
                | "--billing"
                | "--api-url"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
        ) {
            return Err(tool_err(
                "forbidden_flag",
                format!(
                    "`{flag_name}` cannot be passed in raw `args`; use the typed `confirm` and \
                     `dry_run` fields on `hippius_cli_run`, and its `account`, `project`, and \
                     `billing` fields where the server offers them"
                ),
                None,
            ));
        }
    }
    Ok(())
}

fn args_before_dd(raw_args: &[String]) -> &[String] {
    match raw_args.iter().position(|w| w == "--") {
        Some(idx) => &raw_args[..idx],
        None => raw_args,
    }
}

/// Whether the flag `target` is given before `--`, alone or with its value joined to it
/// (`--max-connections=5`), the two spellings clap takes for a long flag.
fn before_dd_has(raw_args: &[String], target: &str) -> bool {
    args_before_dd(raw_args).iter().any(|w| {
        w.strip_prefix(target)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    })
}

fn has_remote_cmd_after_dd(raw_args: &[String]) -> bool {
    match raw_args.iter().position(|w| w == "--") {
        Some(idx) => raw_args[idx + 1..].iter().any(|w| !w.trim().is_empty()),
        None => false,
    }
}
