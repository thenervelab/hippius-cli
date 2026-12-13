# @hippius/sandbox (Official TypeScript SDK)

Typed, zero-dependency TypeScript/Node.js client for Hippius Confidential Sandboxes, wrapping the `hipc` binary so every command, background job, file transfer, and execution receipt automatically verifies the sandbox's AMD SEV-SNP hardware attestation chain (`ARK -> ASK -> VCEK -> report`) and communicates end-to-end encrypted over pinned TLS 1.3 Ed25519 RA-TLS mTLS.

## Prerequisites

Install the `hipc` CLI binary (`0.25.0` or newer):

```sh
brew trust thenervelab/tap && brew install thenervelab/tap/hipc
# or: pip install hippius-cli
```

## Quick Start

```ts
import { Sandbox } from "@hippius/sandbox";

const sbx = await Sandbox.create({ template: "node-22", flavor: "small", ttl: 900 });
try {
  const res = await sbx.exec(["node", "-e", "console.log(6 * 7)"], {
    receiptOut: "receipt.json",
  });
  console.log(res.stdout); // "42\n"

  const verdict = await Sandbox.verifyReceipt("receipt.json");
  console.log(verdict.verified); // true

  const job = await sbx.execDetach(["node", "-e", "setInterval(() => {}, 1000)"]);
  await sbx.killJob(job.job_id);
} finally {
  await sbx.delete();
}
```

`Sandbox` also implements `[Symbol.asyncDispose]()` for TypeScript 5.2+ `await using`.
