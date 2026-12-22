# hippius-sandbox (Official Python SDK)

Typed, zero-dependency Python client for Hippius Confidential Sandboxes, wrapping the `hippius` binary so every command, background job, and file transfer automatically verifies the sandbox's AMD SEV-SNP hardware attestation chain (`ARK -> ASK -> VCEK -> report`) and communicates end-to-end encrypted over pinned TLS 1.3 Ed25519 RA-TLS mTLS. An execution receipt is the sandbox owner's signed statement of a command and its result.

## Prerequisites

Install the `hippius` CLI binary (`0.29.0` or newer; `0.28.0` and earlier installed `hipc`), from PyPI, Homebrew, or the signed installer:

```sh
pip install --upgrade hippius
# or with uv / pipx:
uv tool install hippius
# or with Homebrew:
brew trust thenervelab/tap && brew install thenervelab/tap/hippius
# or with the signed release installer:
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
```

Passing `env` needs a `hippius` newer than 0.28.0: the values go to it in a private `--env-file` in the temporary directory, removed when the call returns, never on its command line. A process that a signal other than Ctrl-C ends can leave that file, readable by your user only.

The SDK runs the `hippius` named in the `hippius_bin` option, else the path in the `HIPPIUS_BIN` environment variable, else the first `hippius` on `PATH`. Before it passes that program a token or any other argument, it runs `hippius --version`, with no `HIPPIUS_*` variable in its environment, and raises `HippiusBinaryError` unless the answer is `hippius` `0.29.0` or newer (`MIN_CLI_VERSION`). That refuses the unrelated `hippius` script of the retired IPFS Python SDK (`pip install hippius==0.2.x`), which would otherwise receive `HIPPIUS_TOKEN`. If that package is what `PATH` finds, upgrade it with `pip install --upgrade hippius` or set `HIPPIUS_BIN` to the CLI. The answer must be exactly `hippius X.Y.Z`, so prerelease and dev builds of the CLI (`0.34.0-rc1`, `0.34.0-dev`) are refused too: point `HIPPIUS_BIN` at a release. The check runs once per executable file, and again when the file changes.

## Install

Install `hippius-sandbox` directly from GitHub:

```sh
pip install "git+https://github.com/thenervelab/hippius-cli.git@v0.33.0#subdirectory=sdk/python"
```

## Quick Start

```python
from hippius_sandbox import Sandbox

with Sandbox.create(template="python-3.12", flavor="nano", ttl=900) as sbx:
    res = sbx.exec(["python3", "-c", "print(6 * 7)"], receipt_out="receipt.json")
    print(res.stdout)  # "42\n"

    # Whoever verifies a receipt names the owner it must come from.
    verdict = Sandbox.verify_receipt(
        "receipt.json", expected_owner_pk=sbx.data["owner_ed25519_pk"]
    )
    assert verdict.verified

    job = sbx.exec_detach(["python3", "-m", "http.server", "8000"], cwd="/workspace")
    print(job.job_id, job.pid)
    sbx.kill_job(job.job_id)
```

The `http.server` above listens on port 8000 inside the sandbox, which the internet cannot reach. To reach it from your machine while it runs, run `hippius sandbox forward <sandbox_id> 8080:8000` and open `http://127.0.0.1:8080/`. The forward carries one request of up to 4 MiB and one answer of up to 16 MiB per connection, within 60 seconds, with no keep-alive, and answers a WebSocket with `501` and a `Host` other than `localhost` or a loopback address with `403`. To serve the internet, convert the sandbox to a VM with `convert_to_vm()`.
