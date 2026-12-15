# @hippius/mcp — Official Hippius MCP Server

> A copy of [thenervelab/hippius-mcp](https://github.com/thenervelab/hippius-mcp), which is where the launcher is released and where its version tags are.

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for [Hippius](https://hippius.com), giving coding and autonomous agents one unified toolset across:

- **Confidential Sandboxes (AMD SEV-SNP)** — launch ephemeral or `--persistent` (`stop`/`start`) hardware-attested VMs (`nano` `1 vCPU / 2 GiB` `$0.020/hr`, `small` `1 vCPU / 4 GiB` `$0.039/hr`, `medium`, `large`), execute commands and background jobs over end-to-end TLS 1.3 Ed25519 RA-TLS mTLS, transfer files up to 512 MiB, verify owner-signed execution receipts offline, and promote sandboxes to full Confidential VMs (`convert-to-vm`).
- **Confidential VMs & Sealed Self-Custody (`--sealed`)** — AMD SEV-SNP virtual machines, customer-held Zero-KBS LUKS2 disk keys, Managed Kubernetes, Managed PostgreSQL, App Engine, and GitHub Actions Runners.
- **Object Storage (S3) & Hub Registry** — S3-compatible buckets, scoped credentials (written directly to mode-`0600` local files, never exposed in chat transcripts), and OCI / model registry namespaces.
- **Authoritative DNS (`hippiusdns.com`) & CDN/WAF** — DNSSEC-signed zones, records, custom hostnames, and edge caching.
- **Accounts, Projects & Billing** — live balances, compute price catalogs, USDC `x402` on Base, Bittensor SN75 Gamma, TAO, and card top-ups.
- **Everything else** — `hippius_cli_search` and `hippius_cli_run` find and run any non-interactive command in `hippius schema`, so the whole CLI is reachable without loading it all into your agent's context.

The server itself is the `hippius` CLI, run as `hippius mcp` over stdio. This repository holds `@hippius/mcp`, a zero-dependency Node.js (`>= 20`) launcher that finds an installed `hippius`, or downloads a pinned and verified release of it, and starts `hippius mcp`.

## Release status: `hipc` is becoming `hippius`

The CLI command is being renamed from `hipc` to `hippius`. No release ships the `hippius` command yet, and 0.28.0 on PyPI and Homebrew still installs `hipc`.

| Snippet | Works today | Needs the first release with `hippius` |
|---|---|---|
| `uvx --from hippius hipc mcp` | yes | becomes `uvx --from hippius hippius mcp` |
| `npx -y github:thenervelab/hippius-mcp#v0.28.0` | yes, that tag runs `hipc` 0.28.0 | a new tag will run `hippius` |
| `hippius mcp`, `hippius auth login`, `brew install thenervelab/tap/hippius` | no | yes |
| The launcher in this version, without a `hippius` on `PATH` | no, it refuses to download | yes |

Snippets below that need the release are marked **after the release**. All others work today.

## MCP or CLI?

- **Your agent can run shell commands:** use the CLI directly. It can filter lists and read only the help it needs, so it uses less context. In one test of the same tasks, the MCP server used about 70% more context than the CLI.
- **Your agent has no shell** (Claude Desktop and other chat clients): use this MCP server.
- **You want the guard rails:** the MCP server also suits agents with a shell when you want its confirmation step, its read-only mode and its refusal to return secrets.

## Setup

### Claude Code

```sh
# uvx, from the PyPI package `hippius`:
claude mcp add hippius -- uvx --from hippius hipc mcp

# Or Node.js 20+, pinned to a release tag of this repository:
claude mcp add hippius -- npx -y github:thenervelab/hippius-mcp#v0.28.0
```

**After the release**, with the CLI installed:

```sh
claude mcp add hippius -- hippius mcp
```

`@hippius/mcp` is not on npm: install it from GitHub, as above.

### Cursor / Claude Desktop / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "hippius": {
      "command": "uvx",
      "args": ["--from", "hippius", "hipc", "mcp"]
    }
  }
}
```

### OpenAI Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.hippius]
command = "uvx"
args = ["--from", "hippius", "hipc", "mcp"]
```

### Install the CLI

**After the release**, either of these installs the `hippius` command:

```sh
pip install --upgrade hippius
```

```sh
brew trust thenervelab/tap
brew install thenervelab/tap/hippius
```

## Authentication

Sign in once, in your own terminal. It opens a browser and stores a scoped token in `~/.hippius/config.toml` (mode `0600`), which the MCP server then uses:

```sh
uvx --from hippius hipc auth login --web --scopes billing,compute,dns,read,registry,storage,sandbox,account
uvx --from hippius hipc auth status
```

**After the release**, with the CLI installed:

```sh
hippius auth login --web --scopes billing,compute,dns,read,registry,storage,sandbox,account
```

`sandbox` and `account` are not in the default scopes, so name them: `sandbox` is needed to create and manage sandboxes, `account` to add SSH keys and create projects, among others. Leave out what your agent does not need.

### With a token instead

Where no browser sign-in is possible, create a scoped token in the [console](https://console.hippius.com/dashboard/settings) and pass it as `HIPPIUS_TOKEN`. It takes precedence over a stored sign-in.

```json
{
  "mcpServers": {
    "hippius": {
      "command": "uvx",
      "args": ["--from", "hippius", "hipc", "mcp"],
      "env": {
        "HIPPIUS_TOKEN": "<your-scoped-token>"
      }
    }
  }
}
```

Keep a file that holds a real token out of git, and never paste a token or key into a chat.

## Tools

`tools/list` on 0.28.0 returns these 17 tools, or 16 with `--read-only`, which leaves out `hippius_sandbox_exec`:

| Area | Tools |
|---|---|
| Account and billing | `hippius_status`, `hippius_billing` |
| S3 storage | `hippius_s3_buckets`, `hippius_s3_tokens` |
| Hub registry | `hippius_hub` |
| Sandboxes | `hippius_sandbox_create`, `hippius_sandbox_manage`, `hippius_sandbox_exec`, `hippius_sandbox_files`, `hippius_sandbox_jobs`, `hippius_sandbox_convert_to_vm` |
| Virtual machines | `hippius_compute_vms` |
| DNS | `hippius_dns_zones`, `hippius_dns_records` |
| CDN | `hippius_cdn` |
| Every other command | `hippius_cli_search`, `hippius_cli_run` |

Kubernetes, PostgreSQL, App Engine, runners, private networks and support have no tool of their own: reach them through the last two.

## Safety controls

- **Read-only mode:** add `--read-only` after `mcp`, or at the end of the `npx` line. Only reads and `dry_run` previews are allowed.
- **Confirmation:** a command that `hippius schema` marks as confirmed is refused until the call passes `"confirm": true`; `"dry_run": true` previews it. Not every write is marked: for example, creating a DNS record and running a command in a sandbox go ahead without it. Use `--read-only` if nothing may change.
- **No secrets in chat:** `--reveal` is blocked. Tools that create credentials write them to a local file, mode `0600`, that you name in `secret_file`.

## Launcher settings

These apply to the launcher in this version. The `v0.28.0` tag uses the older `HIPC_*` names.

| Variable | Effect |
|---|---|
| `HIPPIUS_BIN` | Run this `hippius` binary. Fails if it is missing or too old. |
| `HIPPIUS_MCP_NO_BOOTSTRAP=1` | Never download; fail if no `hippius` is installed. |
| `HIPPIUS_MCP_CLI_VERSION` | Download this release instead of the pinned one. It has no compiled-in digest, so it is checked with `cosign`, or only against the release's `SHA256SUMS` over HTTPS if `cosign` is absent. |
| `HIPPIUS_INSTALL_REQUIRE_COSIGN=1` | Refuse to download without `cosign` 3.0 or later. |
| `HIPPIUS_INSTALL_SKIP_SIGNATURE=1` | Skip the `cosign` check. A pinned digest is still enforced. |

The pinned release is checked against a SHA-256 digest compiled into the launcher, and against its Sigstore bundle when `cosign` 3.0 or later is installed. With no digest for your platform, the launcher refuses to download.

## Troubleshooting

- **`no release to download`:** the launcher found no `hippius`, and no release ships one yet. Use `uvx --from hippius hipc mcp`.
- **`no API token is configured`:** sign in as shown under [Authentication](#authentication), then restart the MCP client.
- **A call is refused for a missing scope:** run `auth login` again with that scope in `--scopes`. `sandbox` and `account` are the ones most often missing.
- **`hipc` is installed but the launcher does not find it:** this launcher looks only for `hippius`.
- **`hippius` is on `PATH` but is ignored:** it may be the retired IPFS Python SDK (`hippius` 0.2.x), which installed a command of the same name. Check with `pip show hippius`, and upgrade it after the release.
- **`uvx` runs an old version:** add `--refresh`, as in `uvx --refresh --from hippius hipc mcp`.
- **`confirmation_required`:** expected. Review the `dry_run` preview, then have the agent repeat the call with `"confirm": true`.

More: [docs.hippius.com/cli/mcp](https://docs.hippius.com/cli/mcp).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
