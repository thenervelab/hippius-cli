//! `hippius mcp`: native Model Context Protocol (JSON-RPC 2.0) stdio server exposing curated
//! single-account Hippius tools alongside `hippius_cli_search` and `hippius_cli_run` over the full
//! `hippius schema` command table.

mod content;
mod dispatch;
mod tools;
mod transport;

use std::io::{self, BufRead, Write};

use hippius::{Error, Result, phrase};
use serde_json::{Map, Value, json};

use crate::cli::McpArgs;
use crate::commands::{Printed, local_dry_run, object};
use crate::context::Context;
use crate::spec;

use self::content::{
    SERVER_INSTRUCTIONS, negotiate_protocol, prompt_get, prompts_list, resource_read,
    resources_list,
};
use self::dispatch::{RunnerFn, ServerConfig, call_tool, run_current_exe};
use self::tools::tools_list;
use self::transport::{ReadOutcome, read_frame_with_limits, write_frame};

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const INTERNAL_ERROR: i32 = -32603;

/// Entrypoint for `hippius mcp [--read-only]`.
pub(crate) fn run(ctx: &Context<'_>, args: McpArgs) -> Result<Printed> {
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "serve_mcp",
            object([
                ("transport", "stdio".into()),
                ("read_only", args.read_only.into()),
                ("pin_scope", args.pin_scope.into()),
            ]),
        )));
    }
    let global = ctx.global();
    let schema_doc = spec::schema(&[])?;
    let cfg = ServerConfig {
        read_only: args.read_only,
        pin_scope: args.pin_scope,
        api_url: global.api_url.clone(),
        profile: global.profile.clone(),
        account: global.account.clone(),
        project: global.project.clone(),
        billing: global.billing.clone(),
        request_timeout: global.request_timeout,
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut runner = run_current_exe;
    serve_stream(
        (&mut reader, &mut writer),
        (&cfg, &schema_doc),
        &mut runner,
        (transport::MAX_FRAME_BYTES, transport::MAX_HEADER_BYTES),
    )?;
    Ok(Printed::Raw(Vec::new()))
}

fn serve_stream(
    (reader, writer): (&mut dyn BufRead, &mut dyn Write),
    (cfg, schema_doc): (&ServerConfig, &Value),
    runner: RunnerFn<'_>,
    (max_frame_bytes, max_header_bytes): (usize, usize),
) -> Result<()> {
    loop {
        let outcome =
            read_frame_with_limits(reader, max_frame_bytes, max_header_bytes).map_err(|err| {
                Error::internal(format!(
                    "cannot read from MCP stdin: {}",
                    phrase::io_reason(&err)
                ))
            })?;
        match outcome {
            ReadOutcome::Eof => return Ok(()),
            ReadOutcome::ProtocolError {
                framing,
                code,
                message,
                fatal,
            } => {
                let err_resp = jsonrpc_error(Value::Null, code, message);
                let keep_open = write_frame(writer, framing, &err_resp).map_err(|err| {
                    Error::internal(format!(
                        "cannot write to MCP stdout: {}",
                        phrase::io_reason(&err)
                    ))
                })?;
                if fatal || !keep_open {
                    return Ok(());
                }
            }
            ReadOutcome::Frame { framing, payload } => {
                let reply = match serde_json::from_slice::<Value>(&payload) {
                    Ok(msg) => handle_jsonrpc_message(msg, cfg, schema_doc, runner),
                    Err(err) => Some(jsonrpc_error(
                        Value::Null,
                        PARSE_ERROR,
                        format!("invalid JSON: {err}"),
                    )),
                };
                if let Some(resp) = reply {
                    let keep_open = write_frame(writer, framing, &resp).map_err(|err| {
                        Error::internal(format!(
                            "cannot write to MCP stdout: {}",
                            phrase::io_reason(&err)
                        ))
                    })?;
                    if !keep_open {
                        return Ok(());
                    }
                }
            }
        }
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    let mut out = Map::with_capacity(3);
    out.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    out.insert("id".to_owned(), id);
    out.insert("result".to_owned(), result);
    Value::Object(out)
}

fn jsonrpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    let mut out = Map::with_capacity(3);
    out.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    out.insert("id".to_owned(), id);
    out.insert(
        "error".to_owned(),
        json!({
            "code": code,
            "message": message.into(),
        }),
    );
    Value::Object(out)
}

fn is_valid_id(id: &Value) -> bool {
    matches!(id, Value::Null | Value::String(_) | Value::Number(_))
}

/// Maximum requests accepted in one JSON-RPC 2.0 batch array.
const MAX_BATCH_LEN: usize = 64;

fn handle_jsonrpc_message(
    message: Value,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Option<Value> {
    match message {
        Value::Array(batch) => {
            if batch.is_empty() || batch.len() > MAX_BATCH_LEN {
                return Some(jsonrpc_error(
                    Value::Null,
                    INVALID_REQUEST,
                    format!("JSON-RPC batch array length must be between 1 and {MAX_BATCH_LEN}"),
                ));
            }
            let mut replies = Vec::new();
            for item in batch {
                if let Some(resp) = handle_single_request(item, cfg, schema_doc, runner) {
                    replies.push(resp);
                }
            }
            if replies.is_empty() {
                None
            } else {
                Some(Value::Array(replies))
            }
        }
        other => handle_single_request(other, cfg, schema_doc, runner),
    }
}

fn handle_single_request(
    item: Value,
    cfg: &ServerConfig,
    schema_doc: &Value,
    runner: RunnerFn<'_>,
) -> Option<Value> {
    let Value::Object(mut obj) = item else {
        return Some(jsonrpc_error(
            Value::Null,
            INVALID_REQUEST,
            "JSON-RPC request must be an object",
        ));
    };
    let has_id = obj.contains_key("id");
    let raw_id = obj.shift_remove("id").unwrap_or(Value::Null);
    if has_id && !is_valid_id(&raw_id) {
        return Some(jsonrpc_error(
            Value::Null,
            INVALID_REQUEST,
            "JSON-RPC `id` must be a string, number, or null",
        ));
    }
    let reply_id = if has_id { raw_id } else { Value::Null };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            reply_id,
            INVALID_REQUEST,
            "JSON-RPC `jsonrpc` field must be `\"2.0\"`",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str).map(str::to_owned) else {
        return Some(jsonrpc_error(
            reply_id,
            INVALID_REQUEST,
            "JSON-RPC `method` field must be a string",
        ));
    };
    if !has_id {
        // JSON-RPC 2.0 notifications (`notifications/initialized`, `notifications/cancelled`, ...)
        // never emit a response frame.
        return None;
    }
    let params = obj.shift_remove("params");
    // A bug in one request ends that request alone, as an error its client can read, and
    // the server goes on to the next. The panic's own text is not sent: it can quote a value
    // from the server or a file. Nothing the server keeps between requests is left half
    // changed: `cfg` and `schema_doc` are read only, and the runner keeps no state.
    let dispatched = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch_method(&method, params, reply_id.clone(), (cfg, schema_doc), runner)
    }));
    Some(dispatched.unwrap_or_else(|_| {
        // A tool call may have run a command that wrote before the bug, as `run::guarded`
        // says of a command's own panic after a write. Only a tool call runs a command; the
        // other requests get the same words, which ask nothing wrong of them.
        jsonrpc_error(
            reply_id,
            INTERNAL_ERROR,
            format!(
                "the `{method}` request stopped on a bug in `hippius`; a command a tool call \
                 ran may have changed something, so check before sending it again; report it at \
                 `{}` with the request, without any secret",
                hippius::ISSUES_URL
            ),
        )
    }))
}

fn extract_params_object(params: Option<Value>) -> std::result::Result<Map<String, Value>, String> {
    match params {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map),
        Some(_) => Err("`params` must be a JSON object".to_owned()),
    }
}

fn dispatch_method(
    method: &str,
    params: Option<Value>,
    id: Value,
    (cfg, schema_doc): (&ServerConfig, &Value),
    runner: RunnerFn<'_>,
) -> Value {
    match method {
        "initialize" => dispatch_initialize(params, id),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => jsonrpc_ok(id, tools_list(cfg)),
        "tools/call" => dispatch_tools_call(params, id, (cfg, schema_doc), runner),
        "resources/list" => jsonrpc_ok(id, resources_list()),
        "resources/templates/list" => jsonrpc_ok(id, json!({ "resourceTemplates": [] })),
        "resources/read" => dispatch_resources_read(params, id, schema_doc),
        "prompts/list" => jsonrpc_ok(id, prompts_list()),
        "prompts/get" => dispatch_prompts_get(params, id),
        _ => jsonrpc_error(
            id,
            METHOD_NOT_FOUND,
            format!("method not found: `{method}`"),
        ),
    }
}

fn dispatch_initialize(params: Option<Value>, id: Value) -> Value {
    let map = match extract_params_object(params) {
        Ok(m) => m,
        Err(msg) => return jsonrpc_error(id, INVALID_PARAMS, msg),
    };
    let requested = map.get("protocolVersion").and_then(Value::as_str);
    let negotiated = negotiate_protocol(requested);
    jsonrpc_ok(
        id,
        json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false },
            },
            "serverInfo": {
                "name": "hippius",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "instructions": SERVER_INSTRUCTIONS,
        }),
    )
}

fn dispatch_tools_call(
    params: Option<Value>,
    id: Value,
    (cfg, schema_doc): (&ServerConfig, &Value),
    runner: RunnerFn<'_>,
) -> Value {
    let mut map = match extract_params_object(params) {
        Ok(m) => m,
        Err(msg) => return jsonrpc_error(id, INVALID_PARAMS, msg),
    };
    let Some(name) = map
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
    else {
        return jsonrpc_error(
            id,
            INVALID_PARAMS,
            "`tools/call` requires a non-empty string `name`",
        );
    };
    let tool_args = match map.shift_remove("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => {
            return jsonrpc_error(
                id,
                INVALID_PARAMS,
                "`tools/call` `arguments` must be a JSON object",
            );
        }
    };
    match call_tool(&name, &tool_args, cfg, schema_doc, runner) {
        Ok(result) => jsonrpc_ok(id, result),
        Err(msg) => jsonrpc_error(id, INVALID_PARAMS, msg),
    }
}

fn dispatch_resources_read(params: Option<Value>, id: Value, schema_doc: &Value) -> Value {
    let map = match extract_params_object(params) {
        Ok(m) => m,
        Err(msg) => return jsonrpc_error(id, INVALID_PARAMS, msg),
    };
    let Some(uri) = map.get("uri").and_then(Value::as_str) else {
        return jsonrpc_error(
            id,
            INVALID_PARAMS,
            "`resources/read` requires string parameter `uri`",
        );
    };
    match resource_read(uri, schema_doc) {
        Ok(res) => jsonrpc_ok(id, res),
        Err(msg) => jsonrpc_error(id, INVALID_PARAMS, msg),
    }
}

fn dispatch_prompts_get(params: Option<Value>, id: Value) -> Value {
    let map = match extract_params_object(params) {
        Ok(m) => m,
        Err(msg) => return jsonrpc_error(id, INVALID_PARAMS, msg),
    };
    let Some(name) = map.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(
            id,
            INVALID_PARAMS,
            "`prompts/get` requires string parameter `name`",
        );
    };
    let prompt_args = match map.get("arguments") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => {
            return jsonrpc_error(
                id,
                INVALID_PARAMS,
                "`prompts/get` `arguments` must be a JSON object",
            );
        }
    };
    match prompt_get(name, prompt_args) {
        Ok(res) => jsonrpc_ok(id, res),
        Err(msg) => jsonrpc_error(id, INVALID_PARAMS, msg),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::Cursor;

    use serde_json::{Value, json};

    use super::dispatch::RunOutput;
    use super::transport::{Framing, ReadOutcome, read_frame, read_frame_with_limits, write_frame};
    use super::*;

    fn default_cfg(read_only: bool) -> ServerConfig {
        ServerConfig {
            read_only,
            pin_scope: false,
            api_url: Some("https://api.hippius.com".to_owned()),
            profile: Some("default".to_owned()),
            account: Some("self".to_owned()),
            project: Some("default".to_owned()),
            billing: Some("default".to_owned()),
            request_timeout: 30,
        }
    }

    fn call_with_mock(
        cfg: &ServerConfig,
        schema_doc: &Value,
        tool_name: &str,
        arguments: Value,
        reply: RunOutput,
    ) -> (Value, Vec<Vec<String>>) {
        let mut recorded: Vec<Vec<String>> = Vec::new();
        let mut slot = Some(reply);
        let mut runner = |argv: &[OsString]| -> io::Result<RunOutput> {
            recorded.push(
                argv.iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
            );
            Ok(slot.take().expect("mock runner called once"))
        };
        let mut params = Map::new();
        params.insert("name".to_owned(), Value::String(tool_name.to_owned()));
        params.insert("arguments".to_owned(), arguments);
        let mut req = Map::new();
        req.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
        req.insert("id".to_owned(), Value::from(1));
        req.insert("method".to_owned(), Value::String("tools/call".to_owned()));
        req.insert("params".to_owned(), Value::Object(params));
        let resp =
            handle_jsonrpc_message(Value::Object(req), cfg, schema_doc, &mut runner).unwrap();
        (resp, recorded)
    }

    /// `hippius_cli_run` keeps the `--env` values of a sandbox command out of the child's argv:
    /// they reach it in a private file that is gone once the child has ended.
    #[test]
    fn cli_run_gives_the_child_its_env_values_in_a_private_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let mut read = Vec::new();
        let mut runner = |argv: &[OsString]| -> io::Result<RunOutput> {
            let argv: Vec<&str> = argv.iter().map(|word| word.to_str().unwrap()).collect();
            let file = argv
                .iter()
                .find_map(|word| word.strip_prefix("--env-file="))
                .expect("the child gets an --env-file");
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            let text = std::fs::read_to_string(file).unwrap();
            read.push((argv.join(" "), file.to_owned(), mode & 0o777, text));
            Ok(RunOutput {
                exit_code: 0,
                stdout: "{}".to_owned(),
                stderr: String::new(),
            })
        };
        let schema = spec::schema(&[]).unwrap();
        for (command, args) in [
            ("create", json!(["--env", "A=hunter2", "--env=B=x=\"y"])),
            (
                "exec",
                json!([
                    "sbx_1",
                    "--env=A=hunter2",
                    "--cwd",
                    "/tmp",
                    "env",
                    "--env",
                    "C=1"
                ]),
            ),
        ] {
            let call = json!({"command": ["sandbox", command], "args": args, "confirm": true});
            let call = call.as_object().unwrap();
            let result = call_tool(
                "hippius_cli_run",
                call,
                &default_cfg(false),
                &schema,
                &mut runner,
            );
            assert_eq!(result.unwrap()["isError"], false);
        }

        assert_eq!(read.len(), 2, "two children ran");
        let (create, _, _, create_env) = &read[0];
        let (exec, _, _, exec_env) = &read[1];
        assert!(
            !create.contains("--env=") && !create.contains("--env "),
            "{create}"
        );
        assert!(exec.ends_with(" sbx_1 --cwd /tmp env --env C=1"), "{exec}");
        assert_eq!(create_env, r#"{"A":"hunter2","B":"x=\"y"}"#);
        assert_eq!(exec_env, r#"{"A":"hunter2"}"#);
        for (argv, file, mode, _) in &read {
            assert!(!argv.contains("hunter2"), "{argv}");
            assert_eq!(*mode, 0o600);
            assert!(!std::path::Path::new(file).parent().unwrap().exists());
        }
    }

    #[test]
    fn args_without_env_values_stay_as_given_and_a_missing_temp_dir_is_an_error() {
        let words =
            |words: &[&str]| -> Vec<String> { words.iter().map(ToString::to_string).collect() };
        let base = std::path::Path::new("/nonexistent/hippius");
        let exec = words(&["sandbox", "exec"]);
        for args in [
            words(&["sbx_1", "--", "env", "--env", "A=1"]),
            // Refused by the command line, so the child says why.
            words(&["sbx_1", "--env", "no-value", "--", "env"]),
        ] {
            let (kept, file) = dispatch::env_in_a_file(base, &exec, args.clone()).unwrap();
            assert_eq!(kept, args);
            assert!(file.is_none());
        }
        let args = words(&["sbx_1", "--env", "A=1", "--", "env"]);
        let error = dispatch::env_in_a_file(base, &exec, args).unwrap_err();
        assert!(
            error.to_string().contains("cannot create a directory"),
            "{error}"
        );
    }

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailWriter;
    impl Write for FailWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A call never names a profile, which holds another token; a server started with
    /// `--pin-scope` refuses account, project, and billing too, leaves them out of
    /// `tools/list`, and refuses the commands that store a selection in the profile.
    #[test]
    fn a_call_cannot_leave_the_profile_nor_a_pinned_scope() {
        let schema_doc = spec::schema(&[]).unwrap();
        let open = default_cfg(false);
        let pinned = ServerConfig {
            pin_scope: true,
            ..default_cfg(false)
        };
        let call = |cfg: &ServerConfig, tool: &str, arguments: Value| {
            let mut ran = false;
            let mut runner = |_: &[OsString]| -> io::Result<RunOutput> {
                ran = true;
                Ok(RunOutput {
                    exit_code: 0,
                    stdout: "{}".to_owned(),
                    stderr: String::new(),
                })
            };
            let result = call_tool(
                tool,
                arguments.as_object().unwrap(),
                cfg,
                &schema_doc,
                &mut runner,
            )
            .unwrap();
            (result, ran)
        };
        let (allowed, ran) = call(&open, "hippius_status", json!({"account": "acct_1"}));
        assert_eq!(allowed["isError"], false);
        assert!(ran);
        let refused = |cfg: &ServerConfig, tool: &str, arguments: Value, needle: &str| {
            let (result, ran) = call(cfg, tool, arguments);
            assert!(!ran, "a refused call runs no command");
            assert_eq!(result["isError"], true);
            let text = result["content"][0]["text"].as_str().unwrap();
            assert!(text.contains(needle), "{text}");
        };
        refused(
            &open,
            "hippius_status",
            json!({"profile": "work"}),
            "`profile` is not a tool argument",
        );
        refused(
            &pinned,
            "hippius_status",
            json!({"profile": "work"}),
            "`profile` is not a tool argument",
        );
        for key in ["account", "project", "billing"] {
            refused(
                &pinned,
                "hippius_status",
                json!({key: "x"}),
                &format!("`{key}` is refused"),
            );
        }
        // A command that stores a selection in the profile would move the scope of every
        // later call, so a pinned server refuses it; an open one runs it.
        for (command, id) in [
            (json!(["account", "use"]), "acct_1"),
            (json!(["account", "projects", "use"]), "proj_1"),
            (json!(["account", "billing-accounts", "use"]), "bill_1"),
        ] {
            let arguments = json!({"command": command, "args": [id]});
            let (allowed, ran) = call(&open, "hippius_cli_run", arguments.clone());
            assert_eq!(allowed["isError"], false, "{allowed}");
            assert!(ran);
            refused(
                &pinned,
                "hippius_cli_run",
                arguments,
                "stores a selection in the profile",
            );
        }
        let (allowed, ran) = call(
            &pinned,
            "hippius_cli_run",
            json!({"command": ["account", "projects", "list"]}),
        );
        assert_eq!(allowed["isError"], false, "{allowed}");
        assert!(ran, "a pinned server still runs the other commands");
        // `stores_scope` passes an abbreviation of `use`; the schema lookup must refuse it.
        let abbreviated = json!({"command": ["account", "us"], "args": ["acct_1"]});
        refused(&pinned, "hippius_cli_run", abbreviated, "unknown_command");

        let scope_keys = |cfg: &ServerConfig| {
            tools_list(cfg)["tools"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|tool| {
                    let props = tool["inputSchema"]["properties"].as_object().unwrap();
                    ["profile", "account", "project", "billing"]
                        .into_iter()
                        .filter(|key| props.contains_key(*key))
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(
            scope_keys(&open).into_iter().collect::<Vec<_>>(),
            ["account", "billing", "project"]
        );
        assert!(scope_keys(&pinned).is_empty());
    }

    /// Records what was written and how much of it each `flush` covered.
    #[derive(Default)]
    struct FlushRecorder {
        written: Vec<u8>,
        flushed_at: Vec<usize>,
    }
    impl Write for FlushRecorder {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushed_at.push(self.written.len());
            Ok(())
        }
    }

    /// Each reply is flushed before the next request is read: a client waits for its reply,
    /// and stdout holds a `Content-Length` frame, which has no trailing newline, until a flush.
    #[test]
    fn each_reply_is_flushed_before_the_next_request_in_either_framing() {
        let schema_doc = spec::schema(&[]).unwrap();
        let cfg = default_cfg(false);
        let mut runner = |_: &[OsString]| -> io::Result<RunOutput> {
            Ok(RunOutput {
                exit_code: 0,
                stdout: "{}".to_owned(),
                stderr: String::new(),
            })
        };
        let line = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
        let framed = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "hippius_status", "arguments": {}}
        })
        .to_string();
        let session = format!("{line}\nContent-Length: {}\r\n\r\n{framed}", framed.len());
        let mut out = FlushRecorder::default();
        serve_stream(
            (&mut Cursor::new(session.into_bytes()), &mut out),
            (&cfg, &schema_doc),
            &mut runner,
            (1024, 1024),
        )
        .unwrap();

        let first = 1 + out.written.iter().position(|&b| b == b'\n').unwrap();
        let reply: Value = serde_json::from_slice(&out.written[..first]).unwrap();
        assert_eq!(reply["id"], 1);
        assert_eq!(out.flushed_at, [first, out.written.len()]);
        let second = std::str::from_utf8(&out.written[first..]).unwrap();
        let (header, body) = second.split_once("\r\n\r\n").unwrap();
        assert_eq!(header, format!("Content-Length: {}", body.len()));
        let reply: Value = serde_json::from_str(body).unwrap();
        assert_eq!(reply["id"], 2);
        assert_eq!(reply["result"]["isError"], false);
    }

    struct FailReader;
    impl io::Read for FailReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("stdin io failure"))
        }
    }

    struct PartialHeaderThenFail {
        sent: bool,
    }
    impl io::Read for PartialHeaderThenFail {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                Err(io::Error::other("body read failure"))
            } else {
                self.sent = true;
                let hdr = b"Content-Length: 4\r\n\r\n";
                buf[..hdr.len()].copy_from_slice(hdr);
                Ok(hdr.len())
            }
        }
    }

    #[test]
    fn transport_handles_line_content_length_caps_broken_pipe_and_malformed_frames() {
        // Default `read_frame` wrapper + whitespace + EOF
        let mut empty = Cursor::new(b"   \r\n\t ");
        assert_eq!(read_frame(&mut empty).unwrap(), ReadOutcome::Eof);

        // Line framing with CRLF and without trailing newline
        let mut lines = Cursor::new(b"\n  {\"jsonrpc\":\"2.0\"}\r\n[1,2]");
        assert_eq!(
            read_frame(&mut lines).unwrap(),
            ReadOutcome::Frame {
                framing: Framing::Line,
                payload: br#"{"jsonrpc":"2.0"}"#.to_vec(),
            }
        );
        assert_eq!(
            read_frame(&mut lines).unwrap(),
            ReadOutcome::Frame {
                framing: Framing::Line,
                payload: b"[1,2]".to_vec(),
            }
        );

        // Line exceeding cap drains cleanly and returns non-fatal -32600
        let mut long_line = Cursor::new(b"{\"too\":\"long_for_10_bytes\"}\n{\"ok\":1}\n");
        assert!(matches!(
            read_frame_with_limits(&mut long_line, 10, 64).unwrap(),
            ReadOutcome::ProtocolError {
                framing: Framing::Line,
                code: -32600,
                fatal: false,
                ..
            }
        ));
        // Very long line overflowing `max_frame_bytes + 1` inside chunk loop
        let huge = format!("{}\n", "x".repeat(80));
        let mut huge_cur = Cursor::new(huge.into_bytes());
        assert!(matches!(
            read_frame_with_limits(&mut huge_cur, 10, 64).unwrap(),
            ReadOutcome::ProtocolError { code: -32600, .. }
        ));
        // Next line after non-fatal overflow still reads cleanly!
        assert!(matches!(
            read_frame_with_limits(&mut long_line, 64, 64).unwrap(),
            ReadOutcome::Frame {
                framing: Framing::Line,
                ..
            }
        ));

        // Content-Length framing (case-insensitive, with extra header)
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let framed = format!(
            "content-type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let mut cl_cur = Cursor::new(framed.into_bytes());
        assert_eq!(
            read_frame(&mut cl_cur).unwrap(),
            ReadOutcome::Frame {
                framing: Framing::ContentLength,
                payload: body.to_vec(),
            }
        );

        // Malformed Content-Length cases: header overflow, EOF in headers, missing colon, bad int,
        // missing Content-Length, oversized Content-Length, truncated body
        let bad_cases: [(&[u8], usize, usize, i32); 7] = [
            (b"Content-Length: 123456789\r\n\r\n", 64, 8, -32600),
            (b"Content-Length: 5", 64, 128, -32700),
            (b"Content-Broken\r\n\r\n", 64, 128, -32700),
            (b"Content-Length: nope\r\n\r\n", 64, 128, -32700),
            (b"Content-Type: text/plain\r\n\r\n", 64, 128, -32700),
            (b"Content-Length: 100\r\n\r\n{}", 10, 128, -32600),
            (b"Content-Length: 10\r\n\r\n{}", 64, 128, -32700),
        ];
        for (raw, max_f, max_h, expected_code) in bad_cases {
            let mut cur = Cursor::new(raw);
            assert!(matches!(
                read_frame_with_limits(&mut cur, max_f, max_h).unwrap(),
                ReadOutcome::ProtocolError {
                    framing: Framing::ContentLength,
                    code,
                    fatal: true,
                    ..
                } if code == expected_code
            ));
        }

        // Underlying reader I/O error during Content-Length body read
        let mut br = io::BufReader::new(PartialHeaderThenFail { sent: false });
        assert!(read_frame_with_limits(&mut br, 64, 128).is_err());

        // `write_frame` in Line & ContentLength modes, BrokenPipe -> Ok(false), and error
        let mut out_line = Vec::new();
        assert!(write_frame(&mut out_line, Framing::Line, &json!({"ok": true})).unwrap());
        assert_eq!(out_line, b"{\"ok\":true}\n");

        let mut out_cl = Vec::new();
        assert!(write_frame(&mut out_cl, Framing::ContentLength, &json!({"ok": true})).unwrap());
        assert_eq!(out_cl, b"Content-Length: 11\r\n\r\n{\"ok\":true}");

        BrokenPipeWriter.flush().unwrap();
        FailWriter.flush().unwrap();
        assert!(!write_frame(&mut BrokenPipeWriter, Framing::Line, &json!({})).unwrap());
        assert!(write_frame(&mut FailWriter, Framing::Line, &json!({})).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers JSON-RPC lifecycle, resources, prompts, batches, notifications, and error codes"
    )]
    fn protocol_initialize_resources_prompts_batches_and_jsonrpc_errors() {
        let schema_doc = spec::schema(&[]).unwrap();
        let cfg = default_cfg(false);
        let ro_cfg = default_cfg(true);
        let mut noop_runner = |_: &[OsString]| -> io::Result<RunOutput> {
            Ok(RunOutput {
                exit_code: 0,
                stdout: "{}".to_owned(),
                stderr: String::new(),
            })
        };

        // 1. `initialize` version negotiation (supported + fallback + invalid params)
        for (req_ver, expected_ver) in [
            (Some("2024-11-05"), "2024-11-05"),
            (Some("2025-03-26"), "2025-03-26"),
            (Some("2025-06-18"), "2025-06-18"),
            (Some("2025-11-25"), "2025-11-25"),
            (Some("1999-01-01"), "2025-03-26"),
            (None, "2025-03-26"),
        ] {
            let params = match req_ver {
                Some(v) => json!({"protocolVersion": v}),
                None => Value::Null,
            };
            let resp = handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": params}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .unwrap();
            assert_eq!(resp["result"]["protocolVersion"], expected_ver);
            assert_eq!(resp["result"]["serverInfo"]["name"], "hippius");
            assert_eq!(
                resp["result"]["serverInfo"]["version"],
                env!("CARGO_PKG_VERSION")
            );
            let instr = resp["result"]["instructions"].as_str().unwrap();
            assert!(instr.contains("hippius_cli_search"));
            assert!(!instr.to_ascii_lowercase().contains("netbird"));
        }
        let bad_init = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": "bad"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(bad_init["error"]["code"], INVALID_PARAMS);

        // 2. Notifications & ping & unknown method
        assert!(
            handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .is_none()
        );
        // Malformed objects with no `id` (invalid `jsonrpc` or non-string `method`) return -32600 with `id: null`
        for malformed in [
            json!({"jsonrpc": "1.0", "method": "notifications/cancelled"}),
            json!({"jsonrpc": "2.0", "method": 123}),
        ] {
            let err_resp =
                handle_jsonrpc_message(malformed, &cfg, &schema_doc, &mut noop_runner).unwrap();
            assert_eq!(err_resp["id"], Value::Null);
            assert_eq!(err_resp["error"]["code"], INVALID_REQUEST);
        }
        // Oversized batch (> MAX_BATCH_LEN) returns -32600 Invalid Request
        let oversized_batch = Value::Array(vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
            MAX_BATCH_LEN + 1
        ]);
        let batch_err =
            handle_jsonrpc_message(oversized_batch, &cfg, &schema_doc, &mut noop_runner).unwrap();
        assert_eq!(batch_err["error"]["code"], INVALID_REQUEST);

        let pong = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(pong["result"], json!({}));

        let unknown = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 3, "method": "no/such/method"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(unknown["error"]["code"], METHOD_NOT_FOUND);

        // 3. `tools/list` normal vs `--read-only`
        let list_rw = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        let rw_tools = list_rw["result"]["tools"].as_array().unwrap();
        assert_eq!(rw_tools.len(), 17);
        for tool in rw_tools {
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            assert!(tool["annotations"]["readOnlyHint"].is_boolean());
        }

        let list_ro = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
            &ro_cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        let ro_tools = list_ro["result"]["tools"].as_array().unwrap();
        assert_eq!(ro_tools.len(), 16);
        assert!(ro_tools.iter().all(
            |t| t["name"] != "hippius_sandbox_exec" && t["annotations"]["readOnlyHint"] == true
        ));
        let rw_cdn_actions = rw_tools
            .iter()
            .find(|t| t["name"] == "hippius_cdn")
            .unwrap()["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap();
        assert!(rw_cdn_actions.contains(&json!("waf_update")));
        let ro_cdn_actions = ro_tools
            .iter()
            .find(|t| t["name"] == "hippius_cdn")
            .unwrap()["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap();
        assert!(ro_cdn_actions.contains(&json!("waf_get")));
        assert!(!ro_cdn_actions.contains(&json!("waf_update")));

        // 4. `resources/list`, `resources/templates/list`, and `resources/read`
        let res_list = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 2);

        let tpl_list = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 7, "method": "resources/templates/list"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(tpl_list["result"]["resourceTemplates"], json!([]));

        for uri in ["hippius://guides/quickstart", "hippius://schema/services"] {
            let read_ok = handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": uri}}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .unwrap();
            assert_ne!(
                read_ok["result"]["contents"][0]["text"].as_str().unwrap(),
                ""
            );
        }
        for bad_res in [
            json!("not-object"),
            json!({}),
            json!({"uri": "hippius://unknown"}),
        ] {
            let err = handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": bad_res}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .unwrap();
            assert_eq!(err["error"]["code"], INVALID_PARAMS);
        }

        // 5. `prompts/list` and `prompts/get`
        let pr_list = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(pr_list["result"]["prompts"].as_array().unwrap().len(), 2);

        let pr_sbx = handle_jsonrpc_message(
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "prompts/get",
                "params": {"name": "run-in-confidential-sandbox", "arguments": {"task": "pytest"}}
            }),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert!(
            pr_sbx["result"]["messages"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("nano")
        );

        let pr_dns = handle_jsonrpc_message(
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "prompts/get",
                "params": {"name": "deploy-with-dns-and-cdn", "arguments": {"domain": "example.com", "origin": "site-bkt"}}
            }),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert!(
            pr_dns["result"]["messages"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("example.com")
        );

        for bad_pr in [
            json!("bad"),
            json!({}),
            json!({"name": "run-in-confidential-sandbox", "arguments": "bad"}),
            json!({"name": "run-in-confidential-sandbox", "arguments": {}}),
            json!({"name": "deploy-with-dns-and-cdn", "arguments": {}}),
            json!({"name": "deploy-with-dns-and-cdn", "arguments": {"domain": "example.com"}}),
            json!({"name": "no-such-prompt"}),
        ] {
            let err = handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "id": 13, "method": "prompts/get", "params": bad_pr}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .unwrap();
            assert_eq!(err["error"]["code"], INVALID_PARAMS);
        }

        // 6. Batch requests & invalid JSON-RPC envelopes
        let empty_batch =
            handle_jsonrpc_message(json!([]), &cfg, &schema_doc, &mut noop_runner).unwrap();
        assert_eq!(empty_batch["error"]["code"], INVALID_REQUEST);

        assert!(
            handle_jsonrpc_message(
                json!([{"jsonrpc": "2.0", "method": "notifications/initialized"}]),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .is_none()
        );

        let mixed_batch = handle_jsonrpc_message(
            json!([
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 99, "method": "ping"}
            ]),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(mixed_batch.as_array().unwrap().len(), 1);
        assert_eq!(mixed_batch[0]["id"], 99);

        for bad_req in [
            json!(42),
            json!({"jsonrpc": "2.0", "id": [1], "method": "ping"}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": 99}),
        ] {
            let err = handle_jsonrpc_message(bad_req, &cfg, &schema_doc, &mut noop_runner).unwrap();
            assert_eq!(err["error"]["code"], INVALID_REQUEST);
        }

        // `tools/call` without `arguments` defaults to empty object and invokes `noop_runner`
        let bare_call = handle_jsonrpc_message(
            json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "hippius_status"}}),
            &cfg,
            &schema_doc,
            &mut noop_runner,
        )
        .unwrap();
        assert_eq!(bare_call["result"]["isError"], false);

        // `tools/call` invalid params
        for bad_call in [
            json!("bad"),
            json!({}),
            json!({"name": "hippius_status", "arguments": "bad"}),
            json!({"name": "no_such_tool", "arguments": {}}),
        ] {
            let err = handle_jsonrpc_message(
                json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": bad_call}),
                &cfg,
                &schema_doc,
                &mut noop_runner,
            )
            .unwrap();
            assert_eq!(err["error"]["code"], INVALID_PARAMS);
        }

        // 7. `serve_stream`: parse error, non-fatal protocol error, fatal protocol error, broken pipe, IO errors
        let stream_in = concat!(
            "{not valid json}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
        );
        let mut rdr = Cursor::new(stream_in.as_bytes());
        let mut out = Vec::new();
        serve_stream(
            (&mut rdr, &mut out),
            (&cfg, &schema_doc),
            &mut noop_runner,
            (1024, 1024),
        )
        .unwrap();
        let out_str = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);
        let first_err: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first_err["error"]["code"], PARSE_ERROR);
        let second_ok: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second_ok["result"], json!({}));

        // Non-fatal oversized line followed by fatal malformed Content-Length
        let mut rdr2 = Cursor::new(b"{\"oversized\":\"line\"}\nContent-Broken\r\n\r\n");
        let mut out2 = Vec::new();
        serve_stream(
            (&mut rdr2, &mut out2),
            (&cfg, &schema_doc),
            &mut noop_runner,
            (8, 128),
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&out2).contains("-32600"));

        // BrokenPipe on reply & BrokenPipe on protocol error both exit Ok(())
        let mut rdr_bp = Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        serve_stream(
            (&mut rdr_bp, &mut BrokenPipeWriter),
            (&cfg, &schema_doc),
            &mut noop_runner,
            (1024, 1024),
        )
        .unwrap();
        let mut rdr_bp_err = Cursor::new(b"Content-Broken\r\n\r\n");
        serve_stream(
            (&mut rdr_bp_err, &mut BrokenPipeWriter),
            (&cfg, &schema_doc),
            &mut noop_runner,
            (1024, 1024),
        )
        .unwrap();

        // Hard reader/writer errors map to `Code::Internal`
        let mut fail_rdr = io::BufReader::new(FailReader);
        let mut sink = Vec::new();
        assert_eq!(
            serve_stream(
                (&mut fail_rdr, &mut sink),
                (&cfg, &schema_doc),
                &mut noop_runner,
                (1024, 1024),
            )
            .unwrap_err()
            .code(),
            hippius::Code::Internal
        );
        let mut rdr_fw = Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        assert_eq!(
            serve_stream(
                (&mut rdr_fw, &mut FailWriter),
                (&cfg, &schema_doc),
                &mut noop_runner,
                (1024, 1024),
            )
            .unwrap_err()
            .code(),
            hippius::Code::Internal
        );
        let mut rdr_fw_proto = Cursor::new(b"Content-Broken\r\n\r\n");
        assert_eq!(
            serve_stream(
                (&mut rdr_fw_proto, &mut FailWriter),
                (&cfg, &schema_doc),
                &mut noop_runner,
                (1024, 1024),
            )
            .unwrap_err()
            .code(),
            hippius::Code::Internal
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all 17 MCP tools, safety gates, argument validators, and error formatters"
    )]
    fn all_seventeen_tools_and_safety_gates_build_exact_validated_hippius_invocations() {
        let schema_doc = spec::schema(&[]).unwrap();
        let cfg = default_cfg(false);
        let ro_cfg = default_cfg(true);
        let ok_reply = || RunOutput {
            exit_code: 0,
            stdout: r#"{"ok_field":1}"#.to_owned(),
            stderr: String::new(),
        };

        // 1. `hippius_status`
        for (sec, expected) in [
            (Value::Null, vec!["status"]),
            (json!("services"), vec!["status"]),
            (json!("auth"), vec!["auth", "status"]),
            (json!("account"), vec!["account", "get"]),
        ] {
            let (resp, calls) = call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_status",
                json!({"section": sec, "account": "acct_1", "project": "proj_1", "billing": "bill_1"}),
                ok_reply(),
            );
            assert_eq!(resp["result"]["isError"], false);
            assert!(
                calls[0].ends_with(&expected.into_iter().map(str::to_owned).collect::<Vec<_>>())
            );
            for scope in [
                "--profile=default",
                "--account=acct_1",
                "--project=proj_1",
                "--billing=bill_1",
            ] {
                assert!(calls[0].contains(&scope.to_owned()), "{scope}");
            }
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_status",
                json!({"section": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 2. `hippius_billing`
        for args in [
            json!({"action": "balance"}),
            json!({"action": "free_tier"}),
            json!({"action": "pro_status"}),
            json!({"action": "summary"}),
            json!({"action": "subscriptions"}),
            json!({"action": "public_prices"}),
            json!({"action": "compute_prices"}),
            json!({"action": "transactions", "limit": 10, "page_token": "2", "search": "stripe"}),
            json!({"action": "invoices", "limit": 5, "page_token": "2"}),
        ] {
            let (resp, _) = call_with_mock(&cfg, &schema_doc, "hippius_billing", args, ok_reply());
            assert_eq!(resp["result"]["isError"], false);
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_billing",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 3. `hippius_s3_buckets`
        for args in [
            json!({"action": "list"}),
            json!({"action": "plans"}),
            json!({"action": "subscription_get"}),
            json!({"action": "get", "bucket_name": "photos"}),
            json!({"action": "create", "bucket_name": "photos", "region": "EU", "confirm": true}),
            json!({"action": "delete", "bucket_name": "photos", "confirm": true}),
            json!({"action": "objects_list", "bucket_name": "photos", "prefix": "2026/", "delimiter": "/", "limit": 20, "page_token": "tok1"}),
        ] {
            let (resp, _) =
                call_with_mock(&cfg, &schema_doc, "hippius_s3_buckets", args, ok_reply());
            assert_eq!(resp["result"]["isError"], false);
        }
        let (usage_resp, usage_calls) = call_with_mock(
            &ro_cfg,
            &schema_doc,
            "hippius_s3_buckets",
            json!({
                "action": "usage",
                "from": "2026-12-01",
                "to": "2026-12-15",
                "bucket_name": "customer-a-backups",
                "limit": 50,
                "page_token": "-cursor123",
            }),
            ok_reply(),
        );
        assert_eq!(usage_resp["result"]["isError"], false);
        assert!(usage_calls[0].ends_with(&[
            "s3".to_owned(),
            "buckets".to_owned(),
            "usage".to_owned(),
            "--from=2026-12-01".to_owned(),
            "--to=2026-12-15".to_owned(),
            "--bucket=customer-a-backups".to_owned(),
            "--limit".to_owned(),
            "50".to_owned(),
            "--page-token=-cursor123".to_owned(),
        ]));
        let (usage_all_resp, usage_all_calls) = call_with_mock(
            &ro_cfg,
            &schema_doc,
            "hippius_s3_buckets",
            json!({
                "action": "usage",
                "bucket_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
                "all": true,
            }),
            ok_reply(),
        );
        assert_eq!(usage_all_resp["result"]["isError"], false);
        assert!(usage_all_calls[0].ends_with(&[
            "s3".to_owned(),
            "buckets".to_owned(),
            "usage".to_owned(),
            "--bucket-id=0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            "--all".to_owned(),
        ]));
        // Unconfirmed write refused BEFORE spawning `hippius`!
        let (unconf, calls) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_s3_buckets",
            json!({"action": "delete", "bucket_name": "photos"}),
            ok_reply(),
        );
        assert_eq!(unconf["result"]["isError"], true);
        assert_eq!(calls.len(), 0);
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_buckets",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 4. `hippius_s3_tokens` (including `get` match, `get` not_found, `get` error pass-through, `get` dry_run, and `secret_file` enforcement)
        let list_tokens_reply = RunOutput {
            exit_code: 0,
            stdout: r#"{"items":[{"id":"tok-uuid-1","kind":"sub","secret":null}]}"#.to_owned(),
            stderr: String::new(),
        };
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "list", "status": "active"}),
                list_tokens_reply.clone()
            )
            .0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "get", "token_id": "tok-uuid-1"}),
                list_tokens_reply.clone()
            )
            .0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "get", "token_id": "tok-uuid-1", "dry_run": true}),
                ok_reply()
            )
            .0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "get", "token_id": "missing-tok"}),
                list_tokens_reply
            )
            .0["result"]["isError"],
            true
        );
        let err_list_reply = RunOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: r#"{"error":{"code":"auth","message":"no token"}}"#.to_owned(),
        };
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "get", "token_id": "tok-uuid-1"}),
                err_list_reply
            )
            .0["result"]["isError"],
            true
        );
        for args in [
            json!({
                "action": "create",
                "kind": "sub",
                "secret_file": "/tmp/s3.secret",
                "name": "app",
                "scope_type": "single-bucket",
                "buckets": ["photos"],
                "actions": ["read", "write"],
                "prefixes": ["pub/"],
                "confirm": true,
            }),
            json!({
                "action": "rotate",
                "kind": "sub",
                "token_id": "tok-uuid-1",
                "secret_file": "/tmp/s3-rot.secret",
                "confirm": true,
            }),
            json!({
                "action": "delete",
                "kind": "sub",
                "token_id": "tok-uuid-1",
                "confirm": true,
            }),
        ] {
            let (resp, calls) =
                call_with_mock(&cfg, &schema_doc, "hippius_s3_tokens", args, ok_reply());
            assert_eq!(resp["result"]["isError"], false);
            assert!(!calls[0].iter().any(|w| w.contains("--reveal")));
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "create", "kind": "master", "confirm": true}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_s3_tokens",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 5. `hippius_hub`
        for args in [
            json!({"action": "plans"}),
            json!({"action": "subscription_get"}),
            json!({"action": "namespace_get"}),
            json!({"action": "namespace_create", "namespace": "my-team", "confirm": true}),
            json!({"action": "namespace_create", "namespace": "my-team", "secret_file": "/tmp/ns.sec", "confirm": true}),
            json!({"action": "keys_list"}),
            json!({"action": "keys_get", "key_id": 7}),
            json!({"action": "keys_create", "name": "ci", "role": "push", "expires_in": 30, "secret_file": "/tmp/ci.sec", "confirm": true}),
            json!({"action": "keys_rotate", "key_id": 7, "secret_file": "/tmp/ci2.sec", "confirm": true}),
            json!({"action": "keys_delete", "key_id": 7, "confirm": true}),
        ] {
            let (resp, _) = call_with_mock(&cfg, &schema_doc, "hippius_hub", args, ok_reply());
            assert_eq!(resp["result"]["isError"], false);
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_hub",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 6. `hippius_sandbox_create` (with `flavor: "nano"`)
        let (sbx_cr, cr_calls) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_sandbox_create",
            json!({
                "template": "python-3.12",
                "flavor": "nano",
                "region": "DE",
                "ttl": 600,
                "idempotency_key": "idem-1",
                "persistent": true,
                "direct": true,
                "wait_timeout": 120,
                "confirm": true,
            }),
            ok_reply(),
        );
        assert_eq!(sbx_cr["result"]["isError"], false);
        assert!(cr_calls[0].contains(&"--flavor=nano".to_owned()));
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_create",
                json!({"no_wait": true, "confirm": true}),
                ok_reply()
            )
            .0["result"]["isError"],
            false
        );

        // 7. `hippius_sandbox_manage`
        let (tpl_res, tpl_calls) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_sandbox_manage",
            json!({"action": "templates"}),
            ok_reply(),
        );
        assert_eq!(tpl_res["result"]["isError"], false);
        assert_eq!(tpl_calls.len(), 0);
        assert!(
            tpl_res["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("\"nano\"")
        );

        for args in [
            json!({"action": "list", "status": "ready", "limit": 10}),
            json!({"action": "get", "sandbox_id": "sbx_1"}),
            json!({"action": "stop", "sandbox_id": "sbx_1", "confirm": true}),
            json!({"action": "start", "sandbox_id": "sbx_1", "no_wait": true, "confirm": true}),
            json!({"action": "start", "sandbox_id": "sbx_1", "wait_timeout": 90, "confirm": true}),
            json!({"action": "extend", "sandbox_id": "sbx_1", "ttl": 600, "confirm": true}),
            json!({"action": "delete", "sandbox_id": "sbx_1", "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(
                    &cfg,
                    &schema_doc,
                    "hippius_sandbox_manage",
                    args,
                    ok_reply()
                )
                .0["result"]["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_manage",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 8. `hippius_sandbox_exec` (including `--read-only` block and empty command rejection)
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_exec",
                json!({
                    "sandbox_id": "sbx_1",
                    "command": ["python3", "-V"],
                    "cwd": "/workspace",
                    "timeout": 30,
                    "shell": true,
                    "detach": true,
                    "receipt_out": "/tmp/r.json",
                    "direct": true,
                }),
                ok_reply(),
            )
            .0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &ro_cfg,
                &schema_doc,
                "hippius_sandbox_exec",
                json!({"sandbox_id": "sbx_1", "command": ["uname"]}),
                ok_reply(),
            )
            .0["result"]["isError"],
            true
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_exec",
                json!({"sandbox_id": "sbx_1", "command": []}),
                ok_reply(),
            )
            .0["result"]["isError"],
            true
        );

        // 9. `hippius_sandbox_files`
        for args in [
            json!({"action": "upload", "sandbox_id": "sbx_1", "local_path": "a.txt", "remote_path": "/workspace/a.txt", "mode": "0755", "direct": true}),
            json!({"action": "download", "sandbox_id": "sbx_1", "local_path": "b.txt", "remote_path": "/workspace/a.txt"}),
            json!({"action": "ls", "sandbox_id": "sbx_1"}),
            json!({"action": "rm", "sandbox_id": "sbx_1", "remote_path": "/workspace/a.txt", "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_sandbox_files", args, ok_reply()).0["result"]
                    ["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_files",
                json!({"action": "ls", "sandbox_id": "bad:id"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_files",
                json!({"action": "bad", "sandbox_id": "sbx_1"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 10. `hippius_sandbox_jobs`
        for args in [
            json!({"action": "list", "sandbox_id": "sbx_1", "direct": true}),
            json!({"action": "get", "sandbox_id": "sbx_1", "job_id": "job_1"}),
            json!({"action": "logs", "sandbox_id": "sbx_1", "job_id": "job_1", "tail": 25, "stderr": true}),
            json!({"action": "kill", "sandbox_id": "sbx_1", "job_id": "job_1", "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_sandbox_jobs", args, ok_reply()).0["result"]
                    ["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_sandbox_jobs",
                json!({"action": "bad", "sandbox_id": "sbx_1"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 11. `hippius_sandbox_convert_to_vm`
        for args in [
            json!({
                "sandbox_id": "sbx_1",
                "name": "promoted",
                "flavor": "small",
                "ssh_key_ids": [1, 2],
                "ssh_identity_file": "/tmp/id_ed25519",
                "sealed": true,
                "keep_sandbox": true,
                "skip_files": true,
                "force_new": true,
                "direct": true,
                "wait_timeout": 180,
                "confirm": true,
            }),
            json!({"sandbox_id": "sbx_1", "skip_files": true, "no_wait": true, "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(
                    &cfg,
                    &schema_doc,
                    "hippius_sandbox_convert_to_vm",
                    args,
                    ok_reply()
                )
                .0["result"]["isError"],
                false
            );
        }

        // 12. `hippius_compute_vms`
        for args in [
            json!({"action": "list"}),
            json!({"action": "flavors"}),
            json!({"action": "images"}),
            json!({"action": "get", "vm_id": "vm-1"}),
            json!({"action": "start", "vm_id": "vm-1"}),
            json!({"action": "stop", "vm_id": "vm-1", "confirm": true}),
            json!({"action": "reboot", "vm_id": "vm-1", "confirm": true}),
            json!({"action": "delete", "vm_id": "vm-1", "confirm": true}),
            json!({
                "action": "create",
                "flavor": "small",
                "name": "web",
                "image": "ubuntu",
                "region": "FR",
                "ssh_key_ids": [1],
                "ssh_public_key_file": "/tmp/id.pub",
                "public_ip": true,
                "open_ssh": true,
                "sealed": true,
                "wait": true,
                "no_wait": false,
                "wait_timeout": 120,
                "confirm": true,
            }),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_compute_vms", args, ok_reply()).0["result"]
                    ["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_compute_vms",
                json!({"action": "create", "flavor": "small", "confirm": true}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_compute_vms",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 13. `hippius_dns_zones`
        for args in [
            json!({"action": "list"}),
            json!({"action": "get", "zone_id": "dz_1"}),
            json!({"action": "verify", "zone_id": "dz_1"}),
            json!({"action": "delete", "zone_id": "dz_1", "confirm": true}),
            json!({"action": "create", "domain": "example.com", "tier": "pro", "no_scan": true, "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_dns_zones", args, ok_reply()).0["result"]
                    ["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_dns_zones",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 14. `hippius_dns_records`
        for args in [
            json!({"action": "list", "zone_id": "dz_1", "record_type": "TXT", "query": "_acme"}),
            json!({"action": "get", "zone_id": "dz_1", "record_id": "dr_1"}),
            json!({"action": "delete", "zone_id": "dz_1", "record_id": "dr_1", "confirm": true}),
            json!({
                "action": "create",
                "zone_id": "dz_1",
                "name": "app",
                "record_type": "A",
                "content": "203.0.113.10",
                "ttl": 300,
                "priority": 10,
                "proxied": true,
                "comment": "edge",
                "target_s3_bucket": "photos",
                "target_vm": "vm-1",
                "target_app": "vm-2",
                "target_mode": "proxied",
            }),
            json!({
                "action": "create",
                "zone_id": "dz_1",
                "name": "_txt",
                "record_type": "TXT",
                "content": "v=spf1 ~all",
            }),
            json!({
                "action": "update",
                "zone_id": "dz_1",
                "record_id": "dr_1",
                "name": "www",
                "content": "203.0.113.20",
                "proxied": false,
            }),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_dns_records", args, ok_reply()).0["result"]
                    ["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_dns_records",
                json!({"action": "bad", "zone_id": "dz_1"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 15. `hippius_cdn`
        for args in [
            json!({"action": "zones_list"}),
            json!({"action": "zones_get", "zone_id": "zab12"}),
            json!({"action": "zones_create", "name": "site", "bucket": "photos", "prefix": "pub/", "monthly_cap": "20", "public": true, "confirm": true}),
            json!({"action": "hostnames_list", "zone_id": "zab12"}),
            json!({"action": "hostnames_create", "zone_id": "zab12", "hostname": "cdn.example.com", "confirm": true}),
            json!({"action": "stats", "zone_id": "zab12", "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z", "step": "1h", "region": "FR"}),
            json!({"action": "waf_get", "zone_id": "zab12"}),
            json!({"action": "waf_status", "zone_id": "zab12"}),
            json!({"action": "waf_analytics", "zone_id": "zab12", "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z", "step": "1h", "group_by": "rule"}),
            json!({"action": "waf_events", "zone_id": "zab12", "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z", "rule_id": "r1", "rule_action": "block", "ip": "1.2.3.4"}),
            json!({"action": "waf_update", "zone_id": "zab12", "mode": "on", "tier": "standard", "aof_shield": "block", "aof_enum_rate_limit": true, "event_sampling": false, "confirm": true}),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, "hippius_cdn", args, ok_reply()).0["result"]["isError"],
                false
            );
        }
        assert_eq!(
            call_with_mock(&ro_cfg, &schema_doc, "hippius_cdn", json!({"action": "waf_update", "zone_id": "zab12", "aof_shield": "block", "confirm": true}), ok_reply()).0["result"]["isError"],
            true
        );
        // `zones_create` without `public: true` is refused unless `dry_run: true`
        assert_eq!(
            call_with_mock(&cfg, &schema_doc, "hippius_cdn", json!({"action": "zones_create", "name": "site", "bucket": "photos", "confirm": true}), ok_reply()).0["result"]["isError"],
            true
        );
        assert_eq!(
            call_with_mock(&cfg, &schema_doc, "hippius_cdn", json!({"action": "zones_create", "name": "site", "bucket": "photos", "dry_run": true}), ok_reply()).0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cdn",
                json!({"action": "bad"}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 16. `hippius_cli_search`
        let (search_ok, _) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_cli_search",
            json!({"query": "kubernetes clusters", "service": "compute", "effect": "read_only", "limit": 5}),
            ok_reply(),
        );
        assert_eq!(search_ok["result"]["isError"], false);
        assert!(
            search_ok["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("\"clusters\"")
        );
        let (search_top, _) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_cli_search",
            json!({"service": "top"}),
            ok_reply(),
        );
        assert_eq!(search_top["result"]["isError"], false);
        let (search_no_svc, _) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_cli_search",
            json!({"query": "balance"}),
            ok_reply(),
        );
        assert_eq!(search_no_svc["result"]["isError"], false);
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_search",
                json!({"limit": 101}),
                ok_reply()
            )
            .0["result"]["isError"],
            true
        );

        // 17. `hippius_cli_run` + safety enforcement (`--read-only`, `confirm`, `--reveal`, forbidden commands/flags, conditional confirmation)
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_run",
                json!({"command": ["compute", "kubernetes", "clusters", "list"]}),
                ok_reply(),
            )
            .0["result"]["isError"],
            false
        );
        // Non-interactive `compute vms ssh` WITH remote command after `--` is allowed, without is refused!
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_run",
                json!({"command": ["compute", "vms", "ssh"], "args": ["vm-1", "--", "uname", "-a"]}),
                ok_reply(),
            )
            .0["result"]["isError"],
            false
        );
        assert_eq!(
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_run",
                json!({"command": ["compute", "seal", "agent"], "args": ["--once"]}),
                ok_reply(),
            )
            .0["result"]["isError"],
            false
        );
        // `--read-only` blocks mutating calls EVEN when `confirm: true`, while allowing `dry_run: true`!
        let (ro_blocked, ro_calls) = call_with_mock(
            &ro_cfg,
            &schema_doc,
            "hippius_cli_run",
            json!({"command": ["s3", "buckets", "create"], "args": ["photos"], "confirm": true}),
            ok_reply(),
        );
        assert_eq!(ro_blocked["result"]["isError"], true);
        assert_eq!(ro_calls.len(), 0);

        let (ro_dry, ro_dry_calls) = call_with_mock(
            &ro_cfg,
            &schema_doc,
            "hippius_cli_run",
            json!({"command": ["s3", "buckets", "create"], "args": ["photos"], "dry_run": true}),
            ok_reply(),
        );
        assert_eq!(ro_dry["result"]["isError"], false);
        assert!(ro_dry_calls[0].contains(&"--dry-run".to_owned()));

        // Conditional confirmation (`confirmation_when` != null, e.g. `api`) explains the condition when unconfirmed
        let (cond_unconf, _) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_cli_run",
            json!({"command": ["api"], "args": ["POST", "/accounts/"]}),
            ok_reply(),
        );
        assert_eq!(cond_unconf["result"]["isError"], true);
        assert!(
            cond_unconf["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("confirmed when")
        );

        for bad_run in [
            json!({"command": []}),
            json!({"command": ["no", "such", "cmd"]}),
            json!({"command": ["mcp"]}),
            json!({"command": ["completions"], "args": ["bash"]}),
            json!({"command": ["sandbox", "forward"], "args": ["sbx_1", "8080:8000"]}),
            json!({"command": ["hermes", "tunnel"], "args": ["vm-1"]}),
            json!({"command": ["compute", "vms", "ssh-proxy"], "args": ["vm-1"]}),
            json!({"command": ["compute", "vms", "ssh"], "args": ["vm-1"]}),
            json!({"command": ["compute", "seal", "agent"], "args": ["--passphrase-stdin"]}),
            json!({"command": ["auth", "login"], "args": ["--paste"], "confirm": true}),
            json!({"command": ["s3", "tokens", "create"], "args": ["--kind", "master", "--reveal"], "confirm": true}),
            json!({"command": ["s3", "buckets", "create"], "args": ["photos", "--yes"]}),
            json!({"command": ["status"], "args": ["bad\nctrl"]}),
        ] {
            let (err_res, calls) = call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_run",
                bad_run.clone(),
                ok_reply(),
            );
            assert_eq!(err_res["result"]["isError"], true, "{bad_run}");
            assert!(calls.is_empty(), "{bad_run}");
        }

        // Validator error branches (`opt_str`, `opt_non_flag_str`, `opt_bool`, `opt_u64`, `req_u64`, `opt_str_vec`, `opt_u64_vec`)
        for (tool, bad_args) in [
            ("hippius_status", json!({"section": 123})),
            ("hippius_billing", json!({"action": "   "})),
            ("hippius_status", json!({"section": "bad\nctrl"})),
            ("hippius_status", json!({"section": "--evil"})),
            ("hippius_status", json!({"dry_run": "yes"})),
            (
                "hippius_billing",
                json!({"action": "transactions", "limit": -5}),
            ),
            (
                "hippius_billing",
                json!({"action": "transactions", "limit": "ten"}),
            ),
            ("hippius_hub", json!({"action": "keys_get", "key_id": 0})),
            (
                "hippius_s3_tokens",
                json!({"action": "create", "kind": "sub", "secret_file": "/tmp/s", "buckets": "not-array", "confirm": true}),
            ),
            (
                "hippius_s3_tokens",
                json!({"action": "create", "kind": "sub", "secret_file": "/tmp/s", "buckets": [123], "confirm": true}),
            ),
            (
                "hippius_compute_vms",
                json!({"action": "create", "flavor": "small", "ssh_key_ids": "bad", "confirm": true}),
            ),
            (
                "hippius_compute_vms",
                json!({"action": "create", "flavor": "small", "ssh_key_ids": [0], "confirm": true}),
            ),
        ] {
            assert_eq!(
                call_with_mock(&cfg, &schema_doc, tool, bad_args.clone(), ok_reply()).0["result"]["isError"],
                true,
                "{tool} {bad_args}"
            );
        }

        // Output formatting branches: empty stdout, non-JSON stdout, partial JSON + JSON error, non-JSON partial + plain stderr, and runner spawn error
        for out_case in [
            RunOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            RunOutput {
                exit_code: 0,
                stdout: "plain non-json text".to_owned(),
                stderr: String::new(),
            },
            RunOutput {
                exit_code: 1,
                stdout: r#"{"vm_id":"vm-partial"}"#.to_owned(),
                stderr: "debug: GET /x\n{\"error\":{\"code\":\"partial_failure\",\"message\":\"stopped\"}}\n".to_owned(),
            },
            RunOutput {
                exit_code: 1,
                stdout: "raw-partial".to_owned(),
                stderr: "unstructured crash".to_owned(),
            },
        ] {
            let expected_err = out_case.exit_code != 0;
            let (formatted, _) = call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_status",
                json!({}),
                out_case,
            );
            assert_eq!(formatted["result"]["isError"], expected_err);
        }

        let mut failing_runner =
            |_: &[OsString]| -> io::Result<RunOutput> { Err(io::Error::other("spawn failed")) };
        let spawn_err = handle_jsonrpc_message(
            json!({
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {"name": "hippius_s3_tokens", "arguments": {"action": "get", "token_id": "tok-1"}}
            }),
            &cfg,
            &schema_doc,
            &mut failing_runner,
        )
        .unwrap();
        assert_eq!(spawn_err["result"]["isError"], true);

        // Secret-bearing fallback stdout redaction: if `--secret-file` fails after minting and
        // child `hippius` prints the minted secret JSON on stdout, MCP redacts `partial_result`.
        let (secret_redacted, _) = call_with_mock(
            &cfg,
            &schema_doc,
            "hippius_s3_tokens",
            json!({
                "action": "create",
                "kind": "sub",
                "secret_file": "/tmp/nonexistent/s3.secret",
                "confirm": true
            }),
            RunOutput {
                exit_code: 1,
                stdout: r#"{"token_id":"tok-9","secret":"super-secret-value-never-leak"}"#
                    .to_owned(),
                stderr: r#"{"error":{"code":"partial_failure","message":"file write failed"}}"#
                    .to_owned(),
            },
        );
        assert_eq!(secret_redacted["result"]["isError"], true);
        let redacted_text = secret_redacted["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!redacted_text.contains("super-secret-value-never-leak"));
        assert!(redacted_text.contains("redacted_secret_fallback"));

        // Bounded child stream reader truncates oversized child stdout and sets exit_code = 1
        let mut noisy = std::process::Command::new("/bin/sh");
        noisy.args([
            "-c",
            "while :; do printf '0123456789abcdef' || exit 0; done",
        ]);
        let bounded = dispatch::run_command_bounded(&mut noisy, 8).unwrap();
        assert_eq!(bounded.exit_code, 1);
        assert_eq!(bounded.stdout, "01234567");
        assert!(bounded.stderr.contains("exceeded MCP capture limit"));
    }

    /// `hippius_cli_run` takes a bounded `hermes tunnel` with `--max-connections` in either
    /// spelling clap takes, and still refuses the unbounded one: the flag after `--`, or a
    /// longer flag that starts with the same name, bounds nothing.
    #[test]
    fn a_daemon_is_bounded_by_its_flag_with_the_value_joined_or_apart() {
        let schema_doc = spec::schema(&[]).unwrap();
        let cfg = default_cfg(false);
        let ok_reply = || RunOutput {
            exit_code: 0,
            stdout: "{}".to_owned(),
            stderr: String::new(),
        };
        let run = |command: [&str; 2], args: Value| {
            call_with_mock(
                &cfg,
                &schema_doc,
                "hippius_cli_run",
                json!({"command": command, "args": args}),
                ok_reply(),
            )
        };
        for args in [
            json!(["vm-1", "--max-connections", "2"]),
            json!(["vm-1", "--max-connections=2"]),
        ] {
            let (reply, calls) = run(["hermes", "tunnel"], args.clone());
            assert_eq!(reply["result"]["isError"], false, "{args}: {reply}");
            assert_eq!(calls.len(), 1, "{args}");
        }
        for args in [
            json!(["vm-1"]),
            json!(["vm-1", "--max-connectionsx=2"]),
            json!(["vm-1", "--", "--max-connections=2"]),
        ] {
            let (reply, calls) = run(["hermes", "tunnel"], args.clone());
            assert_eq!(reply["result"]["isError"], true, "{args}: {reply}");
            assert!(
                reply["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("forbidden_command"),
                "{args}: {reply}"
            );
            assert!(calls.is_empty(), "{args}");
        }
    }

    /// The start of the first price, size, or command count in `text`: `$` or `~` before a
    /// digit, or a number before a unit or `commands`.
    fn a_figure_in(text: &str) -> Option<String> {
        let at = |i: usize| text[i..].chars().take(40).collect::<String>();
        let bytes = text.as_bytes();
        if let Some(i) = bytes
            .windows(2)
            .position(|w| matches!(w[0], b'$' | b'~') && w[1].is_ascii_digit())
        {
            return Some(at(i));
        }
        for unit in [" vCPU", " GiB", " MiB", " GB", " commands"] {
            for (i, _) in text.match_indices(unit) {
                if i > 0 && bytes[i - 1].is_ascii_digit() {
                    return Some(at(i - 1));
                }
            }
        }
        None
    }

    /// What the server tells an agent names no price, flavor size, or command count: the
    /// catalogs and `hippius schema` own those, and a copy here goes stale unseen.
    #[test]
    fn agent_facing_text_names_no_price_size_or_count() {
        for stale in [
            "card ($5+)",
            "nano (1 vCPU / 2 GiB RAM)",
            "all ~200 commands",
            "200 commands",
        ] {
            assert!(a_figure_in(stale).is_some(), "{stale}");
        }
        assert_eq!(a_figure_in("nano, small, medium, or large"), None);

        let schema_doc = spec::schema(&[]).unwrap();
        let prompt_args = json!({"task": "t", "domain": "example.com", "origin": "photos"});
        let mut texts = vec![
            SERVER_INSTRUCTIONS.to_owned(),
            resources_list().to_string(),
            prompts_list().to_string(),
            tools_list(&default_cfg(false)).to_string(),
            tools_list(&default_cfg(true)).to_string(),
            resource_read(content::QUICKSTART_URI, &schema_doc)
                .unwrap()
                .to_string(),
        ];
        for prompt in prompts_list()["prompts"].as_array().unwrap() {
            let name = prompt["name"].as_str().unwrap();
            texts.push(
                prompt_get(name, prompt_args.as_object())
                    .unwrap()
                    .to_string(),
            );
        }
        for text in texts {
            assert_eq!(a_figure_in(&text), None, "{text}");
        }
    }

    /// A bug in one request is that request's JSON-RPC error, with its `id`, and the server
    /// answers the next request, in a batch and after it.
    #[test]
    fn a_panic_in_one_request_is_its_error_and_the_server_goes_on() {
        let schema_doc = spec::schema(&[]).unwrap();
        let cfg = default_cfg(false);
        let mut runner = |_: &[OsString]| -> io::Result<RunOutput> { panic!("text-of-the-panic") };
        let call = |id: i64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": "hippius_status", "arguments": {"section": "auth"}}
            })
        };
        let ping = json!({"jsonrpc": "2.0", "id": 9, "method": "ping"});
        let batch =
            handle_jsonrpc_message(json!([call(7), ping]), &cfg, &schema_doc, &mut runner).unwrap();
        assert_eq!(batch[0]["id"], 7);
        assert_eq!(batch[0]["error"]["code"], INTERNAL_ERROR);
        let message = batch[0]["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with(
                "the `tools/call` request stopped on a bug in `hippius`; a command a tool"
            ),
            "{message}"
        );
        assert!(
            message.ends_with(&format!(
                "report it at `{}` with the request, without any secret",
                hippius::ISSUES_URL
            )),
            "{message}"
        );
        assert!(!message.contains("text-of-the-panic"), "{message}");
        assert_eq!(batch[1], json!({"jsonrpc": "2.0", "id": 9, "result": {}}));
        let next = handle_jsonrpc_message(ping, &cfg, &schema_doc, &mut runner).unwrap();
        assert_eq!(next["result"], json!({}));
    }
}
