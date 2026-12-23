//! MCP `tools/list` definitions, JSON Schemas (`additionalProperties: false`), and tool
//! annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).

use serde_json::{Map, Value, json};

use crate::commands::mcp::dispatch::ServerConfig;

fn annotations(
    read_only_mode: bool,
    (ro, destructive, idempotent, open_world): (bool, bool, bool, bool),
) -> Value {
    let effective_ro = read_only_mode || ro;
    let effective_destructive = !read_only_mode && destructive;
    json!({
        "readOnlyHint": effective_ro,
        "destructiveHint": effective_destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    })
}

fn add_scope_props(props: &mut Map<String, Value>, include_project: bool, include_billing: bool) {
    props.insert(
        "account".to_owned(),
        json!({"type": "string", "description": "Optional account id (or self) override."}),
    );
    if include_project {
        props.insert(
            "project".to_owned(),
            json!({"type": "string", "description": "Optional project id (or default) override."}),
        );
    }
    if include_billing {
        props.insert(
            "billing".to_owned(),
            json!({"type": "string", "description": "Optional billing account id (or default) override."}),
        );
    }
}

fn add_write_gate_props(props: &mut Map<String, Value>) {
    props.insert(
        "dry_run".to_owned(),
        json!({"type": "boolean", "description": "Preview planned HTTP requests without sending anything."}),
    );
    props.insert(
        "confirm".to_owned(),
        json!({"type": "boolean", "description": "Confirm a mutating or billed operation after explicit user approval."}),
    );
}

fn tool_obj(
    name: &str,
    description: &str,
    props: Map<String, Value>,
    required: &[&str],
    ann: Value,
) -> Value {
    let mut schema = Map::with_capacity(4);
    schema.insert("type".to_owned(), Value::String("object".to_owned()));
    schema.insert("properties".to_owned(), Value::Object(props));
    schema.insert("required".to_owned(), json!(required));
    schema.insert("additionalProperties".to_owned(), Value::Bool(false));

    let mut out = Map::with_capacity(4);
    out.insert("name".to_owned(), Value::String(name.to_owned()));
    out.insert(
        "description".to_owned(),
        Value::String(description.to_owned()),
    );
    out.insert("inputSchema".to_owned(), Value::Object(schema));
    out.insert("annotations".to_owned(), ann);
    Value::Object(out)
}

/// Builds the full `tools/list` payload for the server's `read_only` mode, leaving out the
/// scope arguments a server started with `--pin-scope` refuses.
pub(super) fn tools_list(cfg: &ServerConfig) -> Value {
    let mut tools = Vec::with_capacity(17);
    tools.extend(account_and_storage_tools(cfg.read_only));
    tools.extend(sandbox_tools(cfg.read_only));
    tools.extend(compute_dns_cdn_and_cli_tools(cfg.read_only));
    if cfg.pin_scope {
        for tool in &mut tools {
            if let Some(props) = tool
                .pointer_mut("/inputSchema/properties")
                .and_then(Value::as_object_mut)
            {
                for key in ["account", "project", "billing"] {
                    props.shift_remove(key);
                }
            }
        }
    }
    json!({ "tools": tools })
}

fn account_and_storage_tools(ro: bool) -> Vec<Value> {
    let mut status_p = Map::new();
    status_p.insert(
        "section".to_owned(),
        json!({
            "type": "string",
            "enum": ["services", "auth", "account"],
            "description": "Status view: services (hippius status), auth (hippius auth status), or account (hippius account get).",
        }),
    );
    add_scope_props(&mut status_p, true, true);

    let mut billing_p = Map::new();
    billing_p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["balance", "free_tier", "pro_status", "summary", "subscriptions", "public_prices", "compute_prices", "transactions", "invoices"],
            "description": "Read-only billing, free-tier allowance, Pro plan, or pricing query.",
        }),
    );
    billing_p.insert(
        "limit".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 500, "description": "Page size for transactions or invoices."}),
    );
    billing_p.insert(
        "page_token".to_owned(),
        json!({"type": "string", "description": "Pagination token from next_page_token."}),
    );
    billing_p.insert(
        "search".to_owned(),
        json!({"type": "string", "description": "Search filter for transactions."}),
    );
    add_scope_props(&mut billing_p, false, true);

    vec![
        tool_obj(
            "hippius_status",
            "Inspect active Hippius account, authentication state, and enabled product services.",
            status_p,
            &[],
            annotations(ro, (true, false, true, true)),
        ),
        tool_obj(
            "hippius_billing",
            "Read credit balance, free-tier allowances and exposure gate, Hippius Pro plan status, compute burn rate summary, subscriptions, public/account compute prices, transactions, and invoices.",
            billing_p,
            &["action"],
            annotations(ro, (true, false, true, true)),
        ),
        build_s3_buckets_tool(ro),
        build_s3_tokens_tool(ro),
        build_hub_tool(ro),
    ]
}

fn build_s3_buckets_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["list", "get", "create", "delete", "objects_list", "usage", "plans", "subscription_get"],
            "description": "S3 bucket, daily usage, or plan action (get reads the bucket policy via s3 buckets acl get; usage reads daily per-bucket usage and cost via s3 buckets usage).",
        }),
    );
    p.insert(
        "bucket_name".to_owned(),
        json!({"type": "string", "description": "Target S3 bucket name (3..63 chars; optional filter on usage)."}),
    );
    p.insert(
        "bucket_id".to_owned(),
        json!({"type": "string", "description": "Optional bucket UUID filter on usage (including deleted buckets)."}),
    );
    p.insert(
        "from".to_owned(),
        json!({"type": "string", "description": "Optional first UTC day (YYYY-MM-DD) on usage."}),
    );
    p.insert(
        "to".to_owned(),
        json!({"type": "string", "description": "Optional last UTC day (YYYY-MM-DD, inclusive) on usage."}),
    );
    p.insert(
        "region".to_owned(),
        json!({"type": "string", "description": "Optional S3 region on bucket create."}),
    );
    p.insert(
        "prefix".to_owned(),
        json!({"type": "string", "description": "Optional object key prefix on objects_list."}),
    );
    p.insert(
        "delimiter".to_owned(),
        json!({"type": "string", "description": "Optional folder delimiter (such as /) on objects_list."}),
    );
    p.insert(
        "limit".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 1000, "description": "Page size (1..1000) on objects_list or usage."}),
    );
    p.insert(
        "page_token".to_owned(),
        json!({"type": "string", "description": "Pagination token on objects_list or usage."}),
    );
    p.insert(
        "all".to_owned(),
        json!({"type": "boolean", "description": "Follow every page and return one JSON array on usage."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_s3_buckets",
        "List, inspect policy, create, or delete S3 buckets, read daily per-bucket storage usage and cost, list bucket objects, or read S3 plans and subscription.",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_s3_tokens_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["list", "get", "create", "rotate", "delete"],
            "description": "S3 token action (create and rotate write the secret to secret_file with mode 0600, never stdout).",
        }),
    );
    p.insert(
        "kind".to_owned(),
        json!({"type": "string", "enum": ["master", "sub"], "description": "Token collection: master or sub."}),
    );
    p.insert(
        "token_id".to_owned(),
        json!({"type": "string", "description": "Token UUID for get, rotate, or delete."}),
    );
    p.insert(
        "secret_file".to_owned(),
        json!({"type": "string", "description": "New local file path (mode 0600) where create/rotate writes the one-time secret."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Optional token label on create."}),
    );
    p.insert(
        "scope_type".to_owned(),
        json!({"type": "string", "enum": ["single-bucket", "multi-bucket", "global"], "description": "Sub-token bucket scope."}),
    );
    p.insert(
        "buckets".to_owned(),
        json!({"type": "array", "items": {"type": "string"}, "description": "Allowed bucket names for a sub-token."}),
    );
    p.insert(
        "actions".to_owned(),
        json!({"type": "array", "items": {"type": "string"}, "description": "Allowed sub-token actions (read, write)."}),
    );
    p.insert(
        "prefixes".to_owned(),
        json!({"type": "array", "items": {"type": "string"}, "description": "Optional key prefixes for a sub-token."}),
    );
    p.insert(
        "status".to_owned(),
        json!({"type": "string", "enum": ["active", "suspended", "revoked", "expired"], "description": "Optional status filter on list."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_s3_tokens",
        "List, inspect, create, rotate, or revoke S3 master and scoped sub-tokens without exposing secrets in chat.",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_hub_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["plans", "subscription_get", "namespace_get", "namespace_create", "keys_list", "keys_get", "keys_create", "keys_rotate", "keys_delete"],
            "description": "Hub registry plan, namespace, or scoped CI key action.",
        }),
    );
    p.insert(
        "namespace".to_owned(),
        json!({"type": "string", "description": "Registry namespace name for namespace_create."}),
    );
    p.insert(
        "key_id".to_owned(),
        json!({"type": "integer", "minimum": 1, "description": "Hub CI key id for keys_get, keys_rotate, or keys_delete."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Single-word CI key name for keys_create."}),
    );
    p.insert(
        "role".to_owned(),
        json!({"type": "string", "enum": ["read", "push", "push-delete", "admin"], "description": "CI key role for keys_create."}),
    );
    p.insert(
        "expires_in".to_owned(),
        json!({"type": "integer", "minimum": 1, "description": "Optional expiration in days for keys_create."}),
    );
    p.insert(
        "secret_file".to_owned(),
        json!({"type": "string", "description": "New local file path (mode 0600) required on keys_create and keys_rotate (optional on namespace_create)."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, false, false);
    tool_obj(
        "hippius_hub",
        "Manage Hub registry plans, subscriptions, namespaces, and scoped CI keys (writing secrets only to secret_file).",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn sandbox_tools(ro: bool) -> Vec<Value> {
    let mut out = vec![build_sandbox_create_tool(ro), build_sandbox_manage_tool(ro)];
    if !ro {
        out.push(build_sandbox_exec_tool());
    }
    out.push(build_sandbox_files_tool(ro));
    out.push(build_sandbox_jobs_tool(ro));
    out.push(build_sandbox_convert_tool(ro));
    out
}

fn build_sandbox_create_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "template".to_owned(),
        json!({"type": "string", "enum": ["ubuntu-24.04", "python-3.12", "node-22"], "description": "Sandbox base template."}),
    );
    p.insert(
        "flavor".to_owned(),
        json!({"type": "string", "enum": ["nano", "small", "medium", "large"], "description": "Sandbox size: nano, small (default), medium, or large."}),
    );
    p.insert(
        "ttl".to_owned(),
        json!({"type": "integer", "minimum": 60, "maximum": 86400, "description": "Sandbox lifetime in seconds."}),
    );
    p.insert(
        "persistent".to_owned(),
        json!({"type": "boolean", "description": "Create a persistent sandbox supporting stop and start."}),
    );
    p.insert(
        "region".to_owned(),
        json!({"type": "string", "description": "Optional two-letter ISO country code, such as DE."}),
    );
    p.insert(
        "idempotency_key".to_owned(),
        json!({"type": "string", "description": "Optional client idempotency key."}),
    );
    p.insert(
        "no_wait".to_owned(),
        json!({"type": "boolean", "description": "Return immediately after launch without polling for ready."}),
    );
    p.insert(
        "wait_timeout".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 3600, "description": "Max seconds to wait for ready."}),
    );
    p.insert(
        "direct".to_owned(),
        json!({"type": "boolean", "description": "Connect directly over the enrolled isolated private network."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_create",
        "Launch an AMD SEV-SNP confidential sandbox (nano, small, medium, or large; ubuntu-24.04, python-3.12, or node-22).",
        p,
        &[],
        annotations(ro, (false, false, false, true)),
    )
}

fn build_sandbox_manage_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["list", "get", "templates", "stop", "start", "extend", "delete"],
            "description": "Sandbox lifecycle operation.",
        }),
    );
    p.insert(
        "sandbox_id".to_owned(),
        json!({"type": "string", "description": "Sandbox id (sbx_...) for get, stop, start, extend, or delete."}),
    );
    p.insert(
        "status".to_owned(),
        json!({"type": "string", "description": "Optional status filter on list (ready, paused, stopped, ...)."}),
    );
    p.insert(
        "limit".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 50, "description": "Max sandboxes on list."}),
    );
    p.insert(
        "ttl".to_owned(),
        json!({"type": "integer", "minimum": 60, "maximum": 86400, "description": "Seconds to add on extend."}),
    );
    p.insert(
        "no_wait".to_owned(),
        json!({"type": "boolean", "description": "Skip waiting for ready on start."}),
    );
    p.insert(
        "wait_timeout".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 3600, "description": "Max seconds to poll on start."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_manage",
        "List or inspect sandboxes, list available templates/flavors, or stop, start, extend, and delete a sandbox.",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_sandbox_exec_tool() -> Value {
    let mut p = Map::new();
    p.insert(
        "sandbox_id".to_owned(),
        json!({"type": "string", "description": "Target ready sandbox id (sbx_...)."}),
    );
    p.insert(
        "command".to_owned(),
        json!({"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "Executable and arguments to run inside the sandbox."}),
    );
    p.insert(
        "cwd".to_owned(),
        json!({"type": "string", "description": "Working directory inside /workspace, /home/sandbox, or /tmp."}),
    );
    p.insert(
        "timeout".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 3600, "description": "Foreground execution timeout in seconds."}),
    );
    p.insert(
        "shell".to_owned(),
        json!({"type": "boolean", "description": "Execute command under /bin/bash -lc."}),
    );
    p.insert(
        "detach".to_owned(),
        json!({"type": "boolean", "description": "Start in a detached background job and return job_id immediately."}),
    );
    p.insert(
        "receipt_out".to_owned(),
        json!({"type": "string", "description": "Optional new path to write a signed mode-0600 execution receipt."}),
    );
    p.insert(
        "direct".to_owned(),
        json!({"type": "boolean", "description": "Connect directly over the enrolled isolated private network."}),
    );
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_exec",
        "Execute a foreground or detached command inside an attested confidential sandbox over pinned TLS 1.3 RA-TLS mTLS.",
        p,
        &["sandbox_id", "command"],
        annotations(false, (false, false, false, true)),
    )
}

fn build_sandbox_files_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({"type": "string", "enum": ["upload", "download", "ls", "rm"], "description": "File transfer, directory list, or file removal inside /workspace, /home/sandbox, or /tmp."}),
    );
    p.insert(
        "sandbox_id".to_owned(),
        json!({"type": "string", "description": "Target sandbox id (sbx_...)."}),
    );
    p.insert(
        "local_path".to_owned(),
        json!({"type": "string", "description": "Local file path for upload or download."}),
    );
    p.insert(
        "remote_path".to_owned(),
        json!({"type": "string", "description": "Absolute guest path inside /workspace, /home/sandbox, or /tmp."}),
    );
    p.insert(
        "mode".to_owned(),
        json!({"type": "string", "description": "Optional octal file permissions (such as 0755) on upload."}),
    );
    p.insert(
        "direct".to_owned(),
        json!({"type": "boolean", "description": "Connect directly over the enrolled isolated private network."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_files",
        "Upload, download, list, or delete files inside a confidential sandbox over end-to-end RA-TLS mTLS.",
        p,
        &["action", "sandbox_id"],
        annotations(ro, (false, true, true, true)),
    )
}

fn build_sandbox_jobs_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({"type": "string", "enum": ["list", "get", "logs", "kill"], "description": "Detached background job operation."}),
    );
    p.insert(
        "sandbox_id".to_owned(),
        json!({"type": "string", "description": "Target sandbox id (sbx_...)."}),
    );
    p.insert(
        "job_id".to_owned(),
        json!({"type": "string", "description": "Background job id (job_...) for get, logs, or kill."}),
    );
    p.insert(
        "tail".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 100_000, "description": "Optional trailing line limit on logs."}),
    );
    p.insert(
        "stderr".to_owned(),
        json!({"type": "boolean", "description": "Read stderr.log instead of stdout.log on logs."}),
    );
    p.insert(
        "direct".to_owned(),
        json!({"type": "boolean", "description": "Connect directly over the enrolled isolated private network."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_jobs",
        "List, inspect, tail logs from, or kill detached background jobs inside a confidential sandbox.",
        p,
        &["action", "sandbox_id"],
        annotations(ro, (false, true, true, true)),
    )
}

fn build_sandbox_convert_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "sandbox_id".to_owned(),
        json!({"type": "string", "description": "Source sandbox id (sbx_...) to promote into a persistent VM."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Optional label for the new VM."}),
    );
    p.insert(
        "flavor".to_owned(),
        json!({"type": "string", "description": "Optional target VM flavor (nano sandboxes default to small when omitted)."}),
    );
    p.insert(
        "ssh_key_ids".to_owned(),
        json!({"type": "array", "items": {"type": "integer", "minimum": 1}, "description": "Stored SSH key ids to install on the VM."}),
    );
    p.insert(
        "ssh_identity_file".to_owned(),
        json!({"type": "string", "description": "Private SSH identity file whose .pub key is installed on the VM."}),
    );
    p.insert(
        "sealed".to_owned(),
        json!({"type": "boolean", "description": "Launch the VM with customer-held disk-key custody (key_mode customer)."}),
    );
    p.insert(
        "keep_sandbox".to_owned(),
        json!({"type": "boolean", "description": "Keep the source sandbox instead of deleting it after migration."}),
    );
    p.insert(
        "skip_files".to_owned(),
        json!({"type": "boolean", "description": "Skip exporting /workspace and /home/sandbox into the new VM."}),
    );
    p.insert(
        "force_new".to_owned(),
        json!({"type": "boolean", "description": "Launch another VM even if this sandbox was already converted."}),
    );
    p.insert(
        "no_wait".to_owned(),
        json!({"type": "boolean", "description": "Return right after convert-to-vm (requires skip_files: true)."}),
    );
    p.insert(
        "wait_timeout".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 3600, "description": "Max seconds to wait for running."}),
    );
    p.insert(
        "direct".to_owned(),
        json!({"type": "boolean", "description": "Export files directly over the enrolled isolated private network."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_sandbox_convert_to_vm",
        "Promote a ready or paused confidential sandbox into a full persistent Ubuntu 24.04 VM.",
        p,
        &["sandbox_id"],
        annotations(ro, (false, true, false, true)),
    )
}

fn compute_dns_cdn_and_cli_tools(ro: bool) -> Vec<Value> {
    vec![
        build_compute_vms_tool(ro),
        build_dns_zones_tool(ro),
        build_dns_records_tool(ro),
        build_cdn_tool(ro),
        build_cli_search_tool(ro),
        build_cli_run_tool(ro),
    ]
}

fn build_compute_vms_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": ["list", "get", "flavors", "images", "create", "start", "stop", "reboot", "delete"],
            "description": "Confidential VM catalog or lifecycle operation.",
        }),
    );
    p.insert(
        "vm_id".to_owned(),
        json!({"type": "string", "description": "Target VM id for get, start, stop, reboot, or delete."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Optional VM label on create."}),
    );
    p.insert(
        "flavor".to_owned(),
        json!({"type": "string", "description": "VM flavor code from flavors (required on create)."}),
    );
    p.insert(
        "image".to_owned(),
        json!({"type": "string", "description": "Optional OS image code from images on create."}),
    );
    p.insert(
        "region".to_owned(),
        json!({"type": "string", "description": "Optional two-letter ISO country code on create."}),
    );
    p.insert(
        "ssh_key_ids".to_owned(),
        json!({"type": "array", "items": {"type": "integer", "minimum": 1}, "description": "Stored SSH key ids from compute ssh-keys list on create."}),
    );
    p.insert(
        "ssh_public_key_file".to_owned(),
        json!({"type": "string", "description": "OpenSSH public key file path on create."}),
    );
    p.insert(
        "public_ip".to_owned(),
        json!({"type": "boolean", "description": "Attach a dedicated public IPv4 on create."}),
    );
    p.insert(
        "open_ssh".to_owned(),
        json!({"type": "boolean", "description": "Open TCP port 22 on an attached public IPv4 on create."}),
    );
    p.insert(
        "sealed".to_owned(),
        json!({"type": "boolean", "description": "Launch in customer-held disk-key custody (key_mode customer) on create."}),
    );
    p.insert(
        "wait".to_owned(),
        json!({"type": "boolean", "description": "Wait until the VM reaches running on create."}),
    );
    p.insert(
        "no_wait".to_owned(),
        json!({"type": "boolean", "description": "Return immediately after create without polling."}),
    );
    p.insert(
        "wait_timeout".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 3600, "description": "Max seconds to poll on create."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_compute_vms",
        "List VM flavors and OS images, or list, inspect, launch (including --sealed), start, stop, reboot, and delete VMs.",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_dns_zones_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({"type": "string", "enum": ["list", "get", "create", "verify", "delete"], "description": "Authoritative DNS zone action."}),
    );
    p.insert(
        "zone_id".to_owned(),
        json!({"type": "string", "description": "DNS zone id (dz_...) for get, verify, or delete."}),
    );
    p.insert(
        "domain".to_owned(),
        json!({"type": "string", "description": "Registrable domain (such as example.com) for create."}),
    );
    p.insert(
        "tier".to_owned(),
        json!({"type": "string", "enum": ["free", "pro"], "description": "Optional DNS zone tier on create."}),
    );
    p.insert(
        "no_scan".to_owned(),
        json!({"type": "boolean", "description": "Skip scanning existing public DNS records on create."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_dns_zones",
        "List, inspect, claim, verify delegation for, or delete Authoritative DNS zones on hippiusdns.com.",
        p,
        &["action"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_dns_records_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({"type": "string", "enum": ["list", "get", "create", "update", "delete"], "description": "DNS resource record action."}),
    );
    p.insert(
        "zone_id".to_owned(),
        json!({"type": "string", "description": "Target DNS zone id (dz_...)."}),
    );
    p.insert(
        "record_id".to_owned(),
        json!({"type": "string", "description": "DNS record id (dr_...) for get, update, or delete."}),
    );
    p.insert(
        "record_type".to_owned(),
        json!({"type": "string", "enum": ["A", "AAAA", "CNAME", "ALIAS", "MX", "TXT", "SRV", "CAA", "NS", "TLSA"], "description": "DNS record type."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Relative record owner name (@ for apex, or subdomain)."}),
    );
    p.insert(
        "content".to_owned(),
        json!({"type": "string", "description": "Record content value."}),
    );
    p.insert(
        "ttl".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 604_800, "description": "Record TTL in seconds."}),
    );
    p.insert(
        "priority".to_owned(),
        json!({"type": "integer", "minimum": 0, "maximum": 65535, "description": "Priority for MX records."}),
    );
    p.insert(
        "proxied".to_owned(),
        json!({"type": "boolean", "description": "Enable or disable Anycast HTTP/HTTPS proxying."}),
    );
    p.insert(
        "comment".to_owned(),
        json!({"type": "string", "description": "Optional record comment."}),
    );
    p.insert(
        "query".to_owned(),
        json!({"type": "string", "description": "Optional search query on list."}),
    );
    p.insert(
        "target_s3_bucket".to_owned(),
        json!({"type": "string", "description": "Optional linked Hippius S3 bucket on create."}),
    );
    p.insert(
        "target_vm".to_owned(),
        json!({"type": "string", "description": "Optional linked Hippius Compute VM id on create."}),
    );
    p.insert(
        "target_app".to_owned(),
        json!({"type": "string", "description": "Optional linked Hippius App Engine vm_id on create."}),
    );
    p.insert(
        "target_mode".to_owned(),
        json!({"type": "string", "enum": ["direct_ratls", "proxied", "dns_only"], "description": "Optional routing mode for target_vm or target_app."}),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_dns_records",
        "List, inspect, create, update, or delete DNS records inside an Authoritative DNS zone.",
        p,
        &["action", "zone_id"],
        annotations(ro, (false, true, false, true)),
    )
}

fn build_cdn_tool(ro: bool) -> Value {
    let mut actions = vec![
        "zones_list",
        "zones_get",
        "zones_create",
        "hostnames_list",
        "hostnames_create",
        "stats",
        "waf_get",
        "waf_status",
        "waf_analytics",
        "waf_events",
    ];
    if !ro {
        actions.push("waf_update");
    }
    let mut p = Map::new();
    p.insert(
        "action".to_owned(),
        json!({
            "type": "string",
            "enum": actions,
            "description": "Anycast CDN zone, custom hostname, WAF, or traffic stats action.",
        }),
    );
    p.insert(
        "zone_id".to_owned(),
        json!({"type": "string", "description": "CDN zone id for zones_get, hostnames_list, hostnames_create, stats, or waf_* actions."}),
    );
    p.insert(
        "name".to_owned(),
        json!({"type": "string", "description": "Zone label on zones_create."}),
    );
    p.insert(
        "bucket".to_owned(),
        json!({"type": "string", "description": "Origin S3 bucket name on zones_create."}),
    );
    p.insert(
        "prefix".to_owned(),
        json!({"type": "string", "description": "Optional bucket folder prefix ending in / on zones_create."}),
    );
    p.insert(
        "monthly_cap".to_owned(),
        json!({"type": "string", "description": "Optional monthly spend cap in credits on zones_create."}),
    );
    p.insert(
        "public".to_owned(),
        json!({"type": "boolean", "description": "Acknowledge publishing the origin bucket/prefix publicly on zones_create."}),
    );
    p.insert(
        "hostname".to_owned(),
        json!({"type": "string", "description": "Custom domain on hostnames_create."}),
    );
    p.insert(
        "from".to_owned(),
        json!({"type": "string", "description": "Optional RFC 3339 start timestamp on stats, waf_analytics, or waf_events."}),
    );
    p.insert(
        "to".to_owned(),
        json!({"type": "string", "description": "Optional RFC 3339 end timestamp on stats, waf_analytics, or waf_events."}),
    );
    p.insert(
        "step".to_owned(),
        json!({"type": "string", "enum": ["5m", "1h", "1d"], "description": "Optional series step on stats or waf_analytics."}),
    );
    p.insert(
        "region".to_owned(),
        json!({"type": "string", "description": "Optional serving region filter on stats."}),
    );
    add_cdn_waf_props(&mut p, ro);
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, false);
    tool_obj(
        "hippius_cdn",
        "Manage Hippius Anycast CDN zones, custom hostnames, WAF & Managed AOF Shield, and traffic analytics.",
        p,
        &["action"],
        annotations(ro, (false, false, false, true)),
    )
}

fn add_cdn_waf_props(p: &mut Map<String, Value>, ro: bool) {
    p.insert(
        "group_by".to_owned(),
        json!({"type": "string", "enum": ["rule", "action", "country"], "description": "Optional counter grouping on waf_analytics."}),
    );
    p.insert(
        "rule_id".to_owned(),
        json!({"type": "string", "description": "Optional rule id filter on waf_events."}),
    );
    p.insert(
        "rule_action".to_owned(),
        json!({"type": "string", "enum": ["block", "allow", "log"], "description": "Optional matched rule action filter on waf_events."}),
    );
    p.insert(
        "ip".to_owned(),
        json!({"type": "string", "description": "Optional visitor IPv4/IPv6 filter on waf_events."}),
    );
    if !ro {
        p.insert(
            "mode".to_owned(),
            json!({"type": "string", "enum": ["off", "log", "on"], "description": "WAF mode on waf_update."}),
        );
        p.insert(
            "tier".to_owned(),
            json!({"type": "string", "enum": ["standard", "advanced"], "description": "WAF tier on waf_update."}),
        );
        p.insert(
            "aof_shield".to_owned(),
            json!({"type": "string", "enum": ["off", "log", "block"], "description": "Managed AOF Shield ruleset mode on waf_update."}),
        );
        p.insert(
            "aof_enum_rate_limit".to_owned(),
            json!({"type": "boolean", "description": "Enable or disable the Managed AOF enumeration rate limit on waf_update."}),
        );
        p.insert(
            "event_sampling".to_owned(),
            json!({"type": "boolean", "description": "Enable or disable matched request event sampling on waf_update."}),
        );
    }
}

fn build_cli_search_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "query".to_owned(),
        json!({"type": "string", "description": "Optional substring or keywords matched across command path, short help, flags, and routes."}),
    );
    p.insert(
        "service".to_owned(),
        json!({
            "type": "string",
            "enum": ["account", "auth", "billing", "compute", "sandbox", "s3", "hub", "drive", "dns", "cdn", "network", "support", "api", "top"],
            "description": "Optional service group filter.",
        }),
    );
    p.insert(
        "effect".to_owned(),
        json!({"type": "string", "enum": ["read_only", "idempotent", "non_idempotent"], "description": "Optional command effect filter."}),
    );
    p.insert(
        "limit".to_owned(),
        json!({"type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum commands to return (default 25, max 100)."}),
    );
    tool_obj(
        "hippius_cli_search",
        "Search every hippius command in hippius schema by keyword, service, and effect, returning arguments, flags, confirmation, and reveal rules.",
        p,
        &[],
        annotations(ro, (true, false, true, false)),
    )
}

fn build_cli_run_tool(ro: bool) -> Value {
    let mut p = Map::new();
    p.insert(
        "command".to_owned(),
        json!({
            "type": "array",
            "items": {"type": "string"},
            "minItems": 1,
            "description": "Exact command path from hippius schema, such as [\"compute\", \"kubernetes\", \"clusters\", \"list\"].",
        }),
    );
    p.insert(
        "args".to_owned(),
        json!({
            "type": "array",
            "items": {"type": "string"},
            "description": "Command-specific flags and positional values (--reveal, --yes, --output, --json, --no-input, and --dry-run are rejected here).",
        }),
    );
    add_write_gate_props(&mut p);
    add_scope_props(&mut p, true, true);
    tool_obj(
        "hippius_cli_run",
        "Execute any non-interactive hippius command from hippius schema with typed dry_run and confirm safety gates and zero --reveal exposure.",
        p,
        &["command"],
        annotations(ro, (false, true, false, true)),
    )
}
