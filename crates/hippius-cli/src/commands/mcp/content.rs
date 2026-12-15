//! Protocol negotiation, server instructions, MCP resources, and MCP prompts for `hippius mcp`.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// MCP protocol versions directly echoed during `initialize`.
const SUPPORTED_PROTOCOLS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// Default MCP protocol version returned when a client requests an unknown revision.
const DEFAULT_PROTOCOL: &str = "2025-03-26";

pub(super) const QUICKSTART_URI: &str = "hippius://guides/quickstart";
pub(super) const SERVICES_URI: &str = "hippius://schema/services";

/// High-signal single-MCP instructions returned in `initialize.instructions`.
pub(super) const SERVER_INSTRUCTIONS: &str = "\
Hippius Cloud MCP server (`hippius mcp`) exposes the full Hippius control plane from one authenticated \
account:\n\
- Account & Billing: inspect credit balance, burn rate, public/account compute prices, invoices, \
transactions, x402 programmatic payments, and Bittensor Subnet 75 Gamma credit conversions \
(`hippius_status`, `hippius_billing`).\n\
- S3 Object Storage (`s3.hippius.com`): manage buckets, plans, object listings, and scoped S3 \
tokens (`hippius_s3_buckets`, `hippius_s3_tokens`). Token secrets are always written to a mode-0600 \
`secret_file` on disk and never exposed in chat.\n\
- Hub Registry (`registry.hippius.com`): manage Hub plans, namespaces, OCI/model repositories, and \
scoped CI keys (`hippius_hub`), writing one-time secrets strictly to `secret_file`.\n\
- AMD SEV-SNP Confidential Sandboxes: launch hardware-attested sandboxes in `nano` (1 vCPU / 2 GiB \
RAM / 4 GiB encrypted NVMe), `small`, `medium`, or `large` flavors (`hippius_sandbox_create`), run foreground or detached \
commands over pinned TLS 1.3 RA-TLS mTLS (`hippius_sandbox_exec`, `hippius_sandbox_jobs`), copy or \
inspect files (`hippius_sandbox_files`), pause/resume persistent sandboxes (`hippius_sandbox_manage`), \
and promote a sandbox into a full persistent VM (`hippius_sandbox_convert_to_vm`).\n\
- Confidential VMs: inspect flavors/images and manage VMs, including `--sealed` customer-held \
disk-key custody (`hippius_compute_vms`).\n\
- Authoritative DNS (`hippiusdns.com`) & CDN: manage DNS zones, records, and offline ECDSA P-256 \
DNSSEC (`hippius_dns_zones`, `hippius_dns_records`), plus CDN zones, custom hostnames, and traffic \
stats (`hippius_cdn`).\n\
- Universal CLI Discovery & Execution: call `hippius_cli_search` to search all ~200 `hippius` commands \
(Kubernetes, PostgreSQL databases, App Engine, GitHub Actions runners, isolated private network, \
support, billing, and seal vault) and `hippius_cli_run` to execute any non-interactive command.\n\
Safety contract: preview mutating calls with `dry_run: true`, obtain explicit user approval before \
passing `confirm: true` on confirmed operations, and never ask users to paste API tokens, seed \
phrases, or private keys into chat.";

const QUICKSTART_MARKDOWN: &str = "\
# Hippius Agent Quickstart

## 1. Authentication & Status
- Verify active authentication and service state with `hippius_status` (`section: \"auth\"` or `\"services\"`).
- If unauthenticated, ask the user to run `hippius auth login` in their own terminal (or set `HIPPIUS_TOKEN` in headless CI). Never ask for tokens or 12/24-word recovery phrases in chat.

## 2. Balance, Free Tier, Pricing, x402 & Gamma
- Check credit balance, free-tier allowances/exposure gate (`\"free_tier\"`), Pro plan status (`\"pro_status\"`), and hourly burn rate via `hippius_billing` (`action: \"balance\"`, `\"free_tier\"`, `\"pro_status\"`, or `\"summary\"`).
- Read public compute/VM/sandbox pricing without a token via `hippius_billing` (`action: \"public_prices\"`).
- Discover Gamma (Subnet 75), native hAlpha, card ($5+), Bitcoin, x402 USDC ($1+), or Pro subscription billing commands with `hippius_cli_search` (`service: \"billing\"`).

## 3. S3 Object Storage & Hub Registry
- Manage buckets with `hippius_s3_buckets` and scoped sub-tokens with `hippius_s3_tokens` (pass `secret_file` in a private directory so secrets stay in mode-`0600` files off chat, then run `hippius s3 configure` via `hippius_cli_run`).
- Manage Hub namespaces and scoped CI keys with `hippius_hub` (requiring `secret_file` for key creation/rotation).

## 4. Confidential Sandboxes (`nano`..`large`) & Promotion to VM
- Launch an AMD SEV-SNP attested sandbox with `hippius_sandbox_create` (`flavor: \"nano\"` for 1 vCPU / 2 GiB RAM / 4 GiB encrypted NVMe, `\"small\"`, `\"medium\"`, or `\"large\"`; templates `\"ubuntu-24.04\"`, `\"python-3.12\"`, `\"node-22\"`).
- Execute commands (`hippius_sandbox_exec`), manage detached background jobs (`hippius_sandbox_jobs`), and transfer files (`hippius_sandbox_files`) end-to-end encrypted over RA-TLS mTLS.
- Pause/resume `--persistent` sandboxes (`hippius_sandbox_manage`) or promote a sandbox into a persistent Ubuntu 24.04 VM (`hippius_sandbox_convert_to_vm`, automatically mapping `nano` sandboxes to `small` VMs when `flavor` is omitted).

## 5. Confidential & Sealed VMs
- List flavors/images and manage VMs via `hippius_compute_vms` (supports `sealed: true` customer-held disk-key custody).

## 6. Authoritative DNS (`hippiusdns.com`) & CDN
- Create and verify DNS zones (`hippius_dns_zones`) and records (`hippius_dns_records`), and front S3 buckets with Anycast CDN zones and custom hostnames (`hippius_cdn`).

## 7. Universal CLI Search & Run
- Use `hippius_cli_search` + `hippius_cli_run` for Managed Kubernetes, Managed PostgreSQL, App Engine, GitHub Actions runners, isolated private network, and all other `hippius` commands.
- Always preview writes with `dry_run: true` and obtain user confirmation before setting `confirm: true`.
";

/// Negotiates the MCP protocol version for `initialize`.
pub(super) fn negotiate_protocol(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in &SUPPORTED_PROTOCOLS {
            if supported == req {
                return supported;
            }
        }
    }
    DEFAULT_PROTOCOL
}

/// Builds the `resources/list` result payload.
pub(super) fn resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": QUICKSTART_URI,
                "name": "Hippius Agent Quickstart",
                "description": "Concise agent quickstart for auth, billing (x402/Gamma), S3, Hub, Confidential Sandboxes (nano..large and convert-to-vm), Sealed VMs, Authoritative DNS, and CDN.",
                "mimeType": "text/markdown",
            },
            {
                "uri": SERVICES_URI,
                "name": "Hippius CLI Service Summary",
                "description": "Service-by-service command counts and effect breakdown derived from hippius schema.",
                "mimeType": "application/json",
            }
        ]
    })
}

#[derive(Default)]
struct ServiceStats {
    total: usize,
    read_only: usize,
    idempotent: usize,
    non_idempotent: usize,
    sample_paths: Vec<String>,
}

/// Builds the `resources/read` result payload for `uri`.
pub(super) fn resource_read(uri: &str, schema_doc: &Value) -> Result<Value, String> {
    match uri {
        QUICKSTART_URI => Ok(json!({
            "contents": [{
                "uri": QUICKSTART_URI,
                "mimeType": "text/markdown",
                "text": QUICKSTART_MARKDOWN,
            }]
        })),
        SERVICES_URI => {
            let summary = build_services_summary(schema_doc);
            let text =
                serde_json::to_string_pretty(&summary).expect("service summary serializes to JSON");
            Ok(json!({
                "contents": [{
                    "uri": SERVICES_URI,
                    "mimeType": "application/json",
                    "text": text,
                }]
            }))
        }
        _ => Err(format!(
            "unknown resource URI `{uri}`; available URIs: `{QUICKSTART_URI}`, `{SERVICES_URI}`"
        )),
    }
}

fn build_services_summary(schema_doc: &Value) -> Value {
    let mut by_service: BTreeMap<String, ServiceStats> = BTreeMap::new();
    let commands = schema_doc["commands"]
        .as_array()
        .expect("schema document contains commands array");
    for cmd in commands {
        let path_arr = cmd["path"].as_array().expect("command path is an array");
        let service = if path_arr.len() <= 1 {
            "top".to_owned()
        } else {
            path_arr[0]
                .as_str()
                .expect("command path segment is string")
                .to_owned()
        };
        let joined = path_arr
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let stats = by_service.entry(service).or_default();
        stats.total += 1;
        match cmd["effect"].as_str() {
            Some("read_only") => stats.read_only += 1,
            Some("idempotent") => stats.idempotent += 1,
            _ => stats.non_idempotent += 1,
        }
        if stats.sample_paths.len() < 4 {
            stats.sample_paths.push(format!("hippius {joined}"));
        }
    }
    let services: Vec<Value> = by_service
        .into_iter()
        .map(|(service, st)| {
            json!({
                "service": service,
                "total_commands": st.total,
                "read_only": st.read_only,
                "idempotent": st.idempotent,
                "non_idempotent": st.non_idempotent,
                "examples": st.sample_paths,
            })
        })
        .collect();
    json!({
        "schema_version": schema_doc["schema_version"],
        "total_commands": commands.len(),
        "services": services,
    })
}

/// Builds the `prompts/list` result payload.
pub(super) fn prompts_list() -> Value {
    json!({
        "prompts": [
            {
                "name": "run-in-confidential-sandbox",
                "description": "Launch an AMD SEV-SNP confidential sandbox, execute a task over hardware-attested RA-TLS mTLS, and destroy or promote it.",
                "arguments": [
                    {
                        "name": "task",
                        "description": "Workload or command to execute inside the confidential sandbox.",
                        "required": true,
                    },
                    {
                        "name": "template",
                        "description": "Sandbox base template: ubuntu-24.04, python-3.12, or node-22.",
                        "required": false,
                    },
                    {
                        "name": "flavor",
                        "description": "Sandbox flavor: nano (1 vCPU / 2 GiB RAM / 4 GiB encrypted NVMe), small, medium, or large (default nano).",
                        "required": false,
                    }
                ]
            },
            {
                "name": "deploy-with-dns-and-cdn",
                "description": "Set up an Authoritative DNS zone on hippiusdns.com and front an origin with Hippius CDN.",
                "arguments": [
                    {
                        "name": "domain",
                        "description": "Domain or custom hostname to configure, such as app.example.com.",
                        "required": true,
                    },
                    {
                        "name": "origin",
                        "description": "Origin S3 bucket name or Hippius compute target identifier.",
                        "required": true,
                    }
                ]
            }
        ]
    })
}

/// Renders one MCP prompt by `name` and `arguments`.
pub(super) fn prompt_get(name: &str, args: Option<&Map<String, Value>>) -> Result<Value, String> {
    let get_str = |key: &str| -> Option<&str> {
        args.and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    match name {
        "run-in-confidential-sandbox" => {
            let Some(task) = get_str("task") else {
                return Err(
                    "prompt `run-in-confidential-sandbox` requires non-empty string argument `task`"
                        .to_owned(),
                );
            };
            let template = get_str("template").unwrap_or("python-3.12");
            let flavor = get_str("flavor").unwrap_or("nano");
            let text = format!(
                "Run the following task inside a hardware-attested Hippius AMD SEV-SNP Confidential \
                 Sandbox using template `{template}` and flavor `{flavor}`:\n\n\
                 Task: {task}\n\n\
                 Steps:\n\
                 1. Preview `hippius_sandbox_create` with `template: \"{template}\"`, `flavor: \
                 \"{flavor}\"`, and `dry_run: true`, then ask for confirmation before launching \
                 with `confirm: true`.\n\
                 2. Upload any required input files with `hippius_sandbox_files` (`action: \
                 \"upload\"`) and execute the workload via `hippius_sandbox_exec`.\n\
                 3. When complete, ask whether to destroy the sandbox (`hippius_sandbox_manage` \
                 `action: \"delete\"`) or promote it to a persistent VM \
                 (`hippius_sandbox_convert_to_vm`)."
            );
            Ok(json!({
                "description": format!("Run task in confidential sandbox ({template}, {flavor})"),
                "messages": [{
                    "role": "user",
                    "content": { "type": "text", "text": text },
                }]
            }))
        }
        "deploy-with-dns-and-cdn" => {
            let Some(domain) = get_str("domain") else {
                return Err(
                    "prompt `deploy-with-dns-and-cdn` requires non-empty string argument `domain`"
                        .to_owned(),
                );
            };
            let Some(origin) = get_str("origin") else {
                return Err(
                    "prompt `deploy-with-dns-and-cdn` requires non-empty string argument `origin`"
                        .to_owned(),
                );
            };
            let text = format!(
                "Configure Hippius Authoritative DNS (`hippiusdns.com`) and Hippius Anycast CDN \
                 for domain `{domain}` backed by origin `{origin}`:\n\n\
                 1. Inspect existing DNS zones (`hippius_dns_zones` `action: \"list\"`) and CDN \
                 zones (`hippius_cdn` `action: \"zones_list\"`).\n\
                 2. Preview creating any missing DNS zone, CDN zone (requires `public: true` \
                 because a CDN zone publishes its origin bucket or prefix), custom hostname, and \
                 DNS records using `dry_run: true`.\n\
                 3. Present the exact changes and assigned `*.ns.hippiusdns.com` nameservers, and \
                 wait for explicit user confirmation before executing writes with `confirm: true`."
            );
            Ok(json!({
                "description": format!("Deploy {domain} on Hippius DNS and CDN ({origin})"),
                "messages": [{
                    "role": "user",
                    "content": { "type": "text", "text": text },
                }]
            }))
        }
        _ => Err(format!(
            "unknown prompt `{name}`; available prompts: `run-in-confidential-sandbox`, \
             `deploy-with-dns-and-cdn`"
        )),
    }
}
