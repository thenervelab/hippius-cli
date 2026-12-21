# hippius

`hippius` is the Hippius command-line tool for people and AI agents
(`https://console.hippius.com` · `https://docs.hippius.com`).

It ships as a self-contained native binary wheel (`maturin`, zero runtime Python dependencies)
for **macOS** (`arm64` Apple Silicon and `x86_64` Intel) and **Linux** (`x86_64` and `aarch64`,
statically linked `musl` compatible with both `glibc` and `musl` distributions), installing the
`hippius` executable directly onto your `PATH`.

Versions 0.2.x of this package were the IPFS SDK, which is retired. Upgrading replaces it, and its
`hippius` command, with this one.

## Install

```sh
pip install --upgrade hippius
# or isolated in its own tool environment:
uv tool install hippius
pipx install hippius
```

Alternative channels (Sigstore-signed installer and Homebrew):

```sh
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
# or with Homebrew:
brew trust thenervelab/tap && brew install thenervelab/tap/hippius
```

Verify installation:

```sh
hippius --version
```

## What `hippius` Manages

- **Accounts, Projects & Billing** — device-code & token login (`hippius auth login`), projects, RBAC teams, credit balances, Stripe / TAO / Gamma / x402 top-ups (`hippius account`, `hippius billing`).
- **Object Storage (S3) & Hub** — S3-compatible buckets and scoped tokens (`hippius s3`), OCI & model registry namespaces (`hippius hub`).
- **Confidential Sandboxes (AMD SEV-SNP)** — hardware-attested code execution (`hippius sandbox create`, `exec`, `cp`, `jobs`, `forward`, `--persistent` `stop`/`start`, owner-signed receipts with `verify-receipt --expected-owner-pk`, and `hippius sandbox convert-to-vm`, which moves `/workspace` and `/home/sandbox` to a new VM).
- **Confidential VMs & Sealed Self-Custody (`--sealed`)** — AMD SEV-SNP VMs, customer-held Zero-KBS LUKS2 disk keys (`hippius compute seal`, `hippius compute vms create --sealed`, `hippius compute vms unlock`, `hippius compute backups export`), and zero-install OpenSSH (`hippius compute vms ssh`).
- **Managed Kubernetes, PostgreSQL, App Engine, Runners, CDN/WAF & Authoritative DNS** — `hippius compute kubernetes`, `databases`, `app-engine`, `runners`, `hippius cdn`, `hippius dns`.

For the Python Confidential Sandboxes SDK (`hippius-sandbox`, which wraps `hippius`):

```sh
pip install "git+https://github.com/thenervelab/hippius-cli.git@v0.33.0#subdirectory=sdk/python"
```

Documentation: https://docs.hippius.com · Agent index: https://docs.hippius.com/llms.txt · Source: https://github.com/thenervelab/hippius-cli
