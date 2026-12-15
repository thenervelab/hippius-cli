# hippius

`hippius` is the official PyPI distribution of **`hipc`**, the Hippius command-line tool for
people and AI agents (`https://console.hippius.com` · `https://docs.hippius.com`).

It ships as a self-contained native binary wheel (`maturin`, zero runtime Python dependencies)
for **macOS** (`arm64` Apple Silicon and `x86_64` Intel) and **Linux** (`x86_64` and `aarch64`,
statically linked `musl` compatible with both `glibc` and `musl` distributions), installing the
`hipc` executable directly onto your `PATH`.

> **Warning:** Always install **`hippius`**, never `hipc` (`pip install hipc` on PyPI is an
> unrelated third-party package, not Hippius).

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
brew trust thenervelab/tap && brew install thenervelab/tap/hipc
```

Verify installation:

```sh
hipc --version
```

## What `hipc` Manages

- **Accounts, Projects & Billing** — device-code & token login (`hipc auth login`), projects, RBAC teams, credit balances, Stripe / TAO / Gamma / x402 top-ups (`hipc account`, `hipc billing`).
- **Object Storage (S3) & Hub** — S3-compatible buckets and scoped tokens (`hipc s3`), OCI & model registry namespaces (`hipc hub`).
- **Confidential Sandboxes (AMD SEV-SNP)** — hardware-attested code execution (`hipc sandbox create`, `exec`, `cp`, `jobs`, `forward`, `--persistent` `stop`/`start`, `verify-receipt`, and lossless `hipc sandbox convert-to-vm`).
- **Confidential VMs & Sealed Self-Custody (`--sealed`)** — AMD SEV-SNP VMs, customer-held Zero-KBS LUKS2 disk keys (`hipc compute seal`, `hipc compute vms create --sealed`, `hipc compute vms unlock`, `hipc compute backups export`), and zero-install OpenSSH (`hipc compute vms ssh`).
- **Managed Kubernetes, PostgreSQL, App Engine, Runners, CDN/WAF & Authoritative DNS** — `hipc compute kubernetes`, `databases`, `app-engine`, `runners`, `hipc cdn`, `hipc dns`.

For the Python Confidential Sandboxes SDK (`hippius-sandbox`, which wraps `hipc`):

```sh
pip install "git+https://github.com/thenervelab/hippius-cli.git#subdirectory=sdk/python"
```

Documentation: https://docs.hippius.com · Agent index: https://docs.hippius.com/llms.txt · Source: https://github.com/thenervelab/hippius-cli
