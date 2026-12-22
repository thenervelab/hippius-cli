# @hippius/sandbox (Official TypeScript SDK)

Typed, zero-dependency TypeScript/Node.js client for Hippius Confidential Sandboxes, wrapping the `hippius` binary so every command, background job, and file transfer automatically verifies the sandbox's AMD SEV-SNP hardware attestation chain (`ARK -> ASK -> VCEK -> report`) and communicates end-to-end encrypted over pinned TLS 1.3 Ed25519 RA-TLS mTLS. An execution receipt is the sandbox owner's signed statement of a command and its result.

## Prerequisites

Install the `hippius` CLI binary (`0.29.0` or newer; `0.28.0` and earlier installed `hipc`):

```sh
pip install --upgrade hippius
# or with Homebrew:
brew trust thenervelab/tap && brew install thenervelab/tap/hippius
# or with the signed release installer:
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
```

Passing `env` needs a `hippius` newer than 0.28.0: the values go to it in a private `--env-file` in the temporary directory, removed when it ends, never on its command line. A process that is killed outright can leave that file, readable by your user only.

The SDK runs the `hippius` named in the `hippiusBin` option, else the path in the `HIPPIUS_BIN` environment variable, else the first `hippius` on `PATH`. Before it passes that program a token or any other argument, it runs `hippius --version`, with no `HIPPIUS_*` variable in its environment, and throws `HippiusBinaryError` unless the answer is `hippius` `0.29.0` or newer (`MIN_CLI_VERSION`). That refuses the unrelated `hippius` script of the retired IPFS Python SDK (`pip install hippius==0.2.x`), which would otherwise receive `HIPPIUS_TOKEN`. If that package is what `PATH` finds, upgrade it with `pip install --upgrade hippius` or set `HIPPIUS_BIN` to the CLI. The answer must be exactly `hippius X.Y.Z`, so prerelease and dev builds of the CLI (`0.34.0-rc1`, `0.34.0-dev`) are refused too: point `HIPPIUS_BIN` at a release. The check runs once per executable file, and again when the file changes.

## Quick Start

```ts
import { Sandbox } from "@hippius/sandbox";

const sbx = await Sandbox.create({ template: "node-22", flavor: "nano", ttl: 900 });
try {
  const res = await sbx.exec(["node", "-e", "console.log(6 * 7)"], {
    receiptOut: "receipt.json",
  });
  console.log(res.stdout); // "42\n"

  // Whoever verifies a receipt names the owner it must come from.
  const verdict = await Sandbox.verifyReceipt("receipt.json", {
    expectedOwnerPk: String(sbx.data.owner_ed25519_pk),
  });
  console.log(verdict.verified); // true

  const job = await sbx.execDetach(["node", "-e", "setInterval(() => {}, 1000)"]);
  await sbx.killJob(job.job_id);
} finally {
  await sbx.delete();
}
```

`Sandbox` also implements `[Symbol.asyncDispose]()` for TypeScript 5.2+ `await using`.
