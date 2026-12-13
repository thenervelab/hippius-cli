# hippius-sandbox (Official Python SDK)

Typed, zero-dependency Python client for Hippius Confidential Sandboxes, wrapping the `hipc` binary so every command, background job, file transfer, and execution receipt automatically verifies the sandbox's AMD SEV-SNP hardware attestation chain (`ARK -> ASK -> VCEK -> report`) and communicates end-to-end encrypted over pinned TLS 1.3 Ed25519 RA-TLS mTLS.

## Prerequisites

Install the `hipc` CLI binary (`0.25.0` or newer):

```sh
pip install hippius-cli
# or: brew trust thenervelab/tap && brew install thenervelab/tap/hipc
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
