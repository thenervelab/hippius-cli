# @hippius/mcp — Official Hippius MCP Server

Official [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for [Hippius](https://hippius.com), giving coding and autonomous agents one unified toolset across:

- **Confidential Sandboxes (AMD SEV-SNP)** — launch ephemeral or `--persistent` (`stop`/`start`) hardware-attested VMs (`nano` `1 vCPU / 2 GiB` `$0.020/hr`, `small` `1 vCPU / 4 GiB` `$0.039/hr`, `medium`, `large`), execute commands and background jobs over end-to-end TLS 1.3 Ed25519 RA-TLS mTLS, transfer files up to 512 MiB, verify owner-signed execution receipts offline, and promote sandboxes to full Confidential VMs (`convert-to-vm`).
- **Confidential VMs & Sealed Self-Custody (`--sealed`)** — AMD SEV-SNP virtual machines, customer-held Zero-KBS LUKS2 disk keys, Managed Kubernetes, Managed PostgreSQL, App Engine, and GitHub Actions Runners.
- **Object Storage (S3) & Hub Registry** — S3-compatible buckets, scoped credentials (written directly to mode-`0600` local files, never exposed in chat transcripts), and OCI / model registry namespaces.
- **Authoritative DNS (`hippiusdns.com`) & CDN/WAF** — DNSSEC-signed zones, records, custom hostnames, and edge caching.
- **Accounts, Projects & Billing** — live balances, compute price catalogs, USDC `x402` on Base, Bittensor SN75 Gamma, TAO, and card top-ups.
- **Universal `hipc` Discovery (`hippius_cli_search` + `hippius_cli_run`)** — Cloudflare-style search and execution over all ~200 commands in `hipc schema` without flooding your agent's context window.

`@hippius/mcp` is a zero-dependency Node.js (`>= 20`) launcher that invokes a verified `hipc mcp` (`0.29.0+`) binary on `PATH` (or bootstraps the pinned `v0.29.0` `hipc` release into `~/.cache/hippius/bin/hipc`, verifying both its compiled-in SHA-256 digest and its Sigstore `cosign` bundle when `cosign >= 3` is installed).

## Quick Setup (1 Line)

### Claude Code

```sh
# Via Python / uvx from PyPI (`hippius` binary wheel):
claude mcp add hippius -- uvx --from "hippius>=0.29.0" hipc mcp

# Or via Node / npx pinned to release tag v0.29.0 (auto-bootstraps hipc v0.29.0 if not installed):
claude mcp add hippius -- npx -y github:thenervelab/hippius-mcp#v0.29.0

# Or directly when hipc is installed (`pip install -U hippius` or `brew install thenervelab/tap/hipc`):
claude mcp add hippius -- hipc mcp
```

### Cursor / Claude Desktop / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "hippius": {
      "command": "npx",
      "args": ["-y", "github:thenervelab/hippius-mcp#v0.29.0"]
    }
  }
}
```

### OpenAI Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.hippius]
command = "npx"
args = ["-y", "github:thenervelab/hippius-mcp#v0.29.0"]
```

## Authentication

Sign in once on your machine (stores a mode-`0600` scoped personal access token in `~/.hippius/config.toml`), or pass `HIPPIUS_TOKEN` in the MCP server environment:

```sh
pip install --upgrade hippius
hipc auth login --web --scopes billing,compute,dns,read,registry,storage,sandbox
```

> **Warning:** On PyPI, always install **`hippius`**, never `hipc` (`pip install hipc` on PyPI is an unrelated third-party package).

## Safety Controls

- **Read-only mode:** pass `--read-only` (`hipc mcp --read-only` or `npx -y github:thenervelab/hippius-mcp#v0.29.0 --read-only`) to disable all mutating calls and allow only reads and `--dry-run` previews.
- **Explicit write confirmation:** mutating or billable operations require `"confirm": true` (or `"dry_run": true` to preview requests without spending).
- **Zero raw secrets in chat context:** `--reveal` is blocked in MCP; credential creation tools write secrets directly to mode-`0600` local files via `secret_file`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
