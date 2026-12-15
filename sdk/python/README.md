# hippius-sandbox (Official Python SDK)

Typed, zero-dependency Python client for Hippius Confidential Sandboxes, wrapping the `hipc` binary so every command, background job, file transfer, and execution receipt automatically verifies the sandbox's AMD SEV-SNP hardware attestation chain (`ARK -> ASK -> VCEK -> report`) and communicates end-to-end encrypted over pinned TLS 1.3 Ed25519 RA-TLS mTLS.

## Prerequisites

Install the `hipc` CLI binary (`0.27.1` or newer) from PyPI, Homebrew, or the signed installer:

```sh
pip install --upgrade hippius
# or with uv / pipx:
uv tool install hippius
# or with Homebrew:
brew trust thenervelab/tap && brew install thenervelab/tap/hipc
# or with the signed release installer:
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
```

> **Warning:** Do **not** run `pip install hipc` — `hipc` on PyPI is an unrelated third-party package, not Hippius.

## Install

Install `hippius-sandbox` directly from GitHub:

```sh
pip install "git+https://github.com/thenervelab/hippius-cli.git#subdirectory=sdk/python"
```

## Quick Start

```python
from hippius_sandbox import Sandbox

with Sandbox.create(template="python-3.12", flavor="small", ttl=900) as sbx:
    res = sbx.exec(["python3", "-c", "print(6 * 7)"], receipt_out="receipt.json")
    print(res.stdout)  # "42\n"

    verdict = Sandbox.verify_receipt("receipt.json")
    assert verdict.verified

    job = sbx.exec_detach(["python3", "-m", "http.server", "8000"], cwd="/workspace")
    print(job.job_id, job.pid)
    sbx.kill_job(job.job_id)
```
