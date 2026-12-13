import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { HipcError, Sandbox } from "../src/index.ts";

const FAKE_HIPC = `#!/usr/bin/env node
const fs = require("node:fs");
const logPath = process.env.FAKE_HIPC_LOG;
const args = process.argv.slice(2);
fs.appendFileSync(logPath, JSON.stringify({
  argv: args,
  hasToken: Boolean(process.env.HIPPIUS_TOKEN),
  tokenOrigin: process.env.HIPPIUS_TOKEN_ORIGIN || null,
}) + "\\n");

const idx = args.indexOf("sandbox");
const sub = args[idx + 1];

if (sub === "create") {
  process.stdout.write(JSON.stringify({
    sandbox_id: "sbx_ts_1",
    vm_id: "vm-ts-1",
    status: "ready",
    template: "node-22",
    flavor: "small",
    expires_at: "2026-12-13T12:00:00Z",
    attestation: { verified: true, product: "Genoa" },
  }));
} else if (sub === "get") {
  process.stdout.write(JSON.stringify({ sandbox_id: args[idx + 2], vm_id: "vm-ts-1", status: "ready" }));
} else if (sub === "list") {
  process.stdout.write(JSON.stringify({ items: [{ sandbox_id: "sbx_ts_1", status: "ready" }], next_page_token: null }));
} else if (sub === "exec") {
  if (args.includes("--detach")) {
    process.stdout.write(JSON.stringify({ job_id: "job_ts_1", sandbox_id: "sbx_ts_1", pid: 9001, status: "running" }));
  } else if (args.includes("fail-cmd")) {
    process.stdout.write(JSON.stringify({ sandbox_id: "sbx_ts_1", partial: true }));
    process.stderr.write(JSON.stringify({
      error: {
        code: "validation",
        message: "exited with code 7",
        hint: null,
        http_status: null,
        retryable: false,
        side_effects: "partial",
        details: {
          exit_code: 7,
          stdout: "partial-ts",
          stderr: "err-ts",
          stdout_b64: "",
          stderr_b64: "",
          duration_ms: 4,
          timed_out: false,
          truncated: false,
          signal: null,
        },
      },
    }) + "\\n");
    process.exit(1);
  } else {
    process.stdout.write(JSON.stringify({
      exit_code: 0,
      stdout: "42\\n",
      stderr: "",
      stdout_b64: "NDIK",
      stderr_b64: "",
      duration_ms: 9,
      timed_out: false,
      truncated: false,
      signal: null,
    }));
  }
} else if (sub === "jobs") {
  const action = args[idx + 2];
  if (action === "list") {
    process.stdout.write(JSON.stringify({ items: [{ job_id: "job_ts_1", sandbox_id: "sbx_ts_1", pid: 9001, status: "running" }] }));
  } else if (action === "get") {
    process.stdout.write(JSON.stringify({ job_id: args[idx + 4], sandbox_id: args[idx + 3], pid: 9001, status: "succeeded", exit_code: 0 }));
  } else if (action === "logs") {
    process.stdout.write(JSON.stringify({ job_id: args[idx + 4], sandbox_id: args[idx + 3], stream: "stdout", output: "listening\\n", output_b64: "", bytes: 10 }));
  } else if (action === "kill") {
    process.stdout.write(JSON.stringify({ job_id: args[idx + 4], sandbox_id: args[idx + 3], pid: 9001, status: "killed" }));
  }
} else if (sub === "cp") {
  const src = args[idx + 2];
  const dst = args[idx + 3];
  const direction = src.startsWith("sbx_") ? "download" : "upload";
  process.stdout.write(JSON.stringify({
    direction,
    sandbox_id: "sbx_ts_1",
    local_path: direction === "download" ? dst : src,
    remote_path: "/workspace/file.bin",
    bytes: 512,
    chunks: 1,
  }));
} else if (sub === "ls") {
  process.stdout.write(JSON.stringify({ path: "/workspace", items: [{ name: "index.mjs", size: 120 }], next_page_token: null }));
} else if (sub === "rm") {
  process.stdout.write(JSON.stringify({ ok: true }));
} else if (sub === "extend") {
  process.stdout.write(JSON.stringify({ sandbox_id: "sbx_ts_1", status: "ready", expires_at: "2026-12-13T14:00:00Z" }));
} else if (sub === "delete") {
  process.stdout.write(JSON.stringify({ sandbox_id: "sbx_ts_1", status: "stopped" }));
} else if (sub === "verify-receipt") {
  process.stdout.write(JSON.stringify({
    verified: true,
    schema: "hippius.sandbox-exec-receipt.v1",
    sandbox_id: "sbx_ts_1",
    vm_id: "vm-ts-1",
    product: "Genoa",
    measurement: "ab".repeat(48),
    ratls_spki_sha256: "cd".repeat(32),
    owner_public_key_hex: "ef".repeat(32),
    argv: ["node", "-v"],
    cwd: "/workspace",
    stdin_sha256: "00".repeat(32),
    stdout_sha256: "11".repeat(32),
    stderr_sha256: "22".repeat(32),
    exit_code: 0,
    timed_out: false,
    duration_ms: 9,
    executed_at: "2026-12-13T10:00:00Z",
  }));
}
`;

test("Sandbox TypeScript SDK covers lifecycle, jobs, files, receipts, AsyncDisposable, and token hygiene", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hipc-ts-sdk-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const binPath = path.join(tmpDir, "fake-hipc.js");
  fs.writeFileSync(binPath, FAKE_HIPC, { mode: 0o700 });
  process.env.FAKE_HIPC_LOG = logPath;

  const secretToken = "hipc_pat_ts_secret_token_value";
  const baseOpts = {
    hipcBin: binPath,
    apiUrl: "https://api.hippius.com",
    token: secretToken,
    project: "proj_0123456789abcdef0123",
  };

  try {
    const sbx = await Sandbox.create({
      ...baseOpts,
      template: "node-22",
      flavor: "small",
      ttl: 900,
      idempotencyKey: "idem-ts-1",
      env: { NODE_ENV: "production" },
    });
    assert.equal(sbx.sandboxId, "sbx_ts_1");
    assert.equal(sbx.vmId, "vm-ts-1");
    assert.equal(sbx.status, "ready");
    assert.equal(sbx.template, "node-22");
    assert.equal(sbx.flavor, "small");

    const res = await sbx.exec(["node", "-e", "console.log(42)"], {
      cwd: "/workspace",
      receiptOut: path.join(tmpDir, "rcpt.json"),
    });
    assert.equal(res.exit_code, 0);
    assert.equal(res.stdout, "42\n");

    await assert.rejects(() => sbx.exec(["fail-cmd"]), (err) => {
      assert.ok(err instanceof HipcError);
      assert.equal(err.code, "validation");
      assert.deepEqual(err.partialResult, { sandbox_id: "sbx_ts_1", partial: true });
      return true;
    });
    const unchecked = await sbx.exec(["fail-cmd"], { check: false });
    assert.equal(unchecked.exit_code, 7);
    assert.equal(unchecked.stdout, "partial-ts");

    const job = await sbx.execDetach(["node", "server.js"], { cwd: "/workspace" });
    assert.equal(job.job_id, "job_ts_1");
    assert.equal(job.pid, 9001);

    const jobs = await sbx.jobs();
    assert.equal(jobs.length, 1);
    const gotJob = await sbx.getJob("job_ts_1");
    assert.equal(gotJob.status, "succeeded");
    const logs = await sbx.jobLogs("job_ts_1", { tail: 50 });
    assert.equal(logs.output, "listening\n");
    const killed = await sbx.killJob("job_ts_1");
    assert.equal(killed.status, "killed");

    const up = await sbx.upload(path.join(tmpDir, "in.bin"), "/workspace/file.bin", "0755");
    assert.equal(up.direction, "upload");
    const dl = await sbx.download("/workspace/file.bin", path.join(tmpDir, "out.bin"));
    assert.equal(dl.direction, "download");

    const files = await sbx.listFiles("/workspace");
    assert.equal(files[0].name, "index.mjs");
    const removed = await sbx.removeFile("/workspace/file.bin");
    assert.equal(removed.ok, true);

    await sbx.extend(600);
    assert.equal(sbx.expiresAt, "2026-12-13T14:00:00Z");
    await sbx.refresh();
    await sbx[Symbol.asyncDispose]();

    const listed = await Sandbox.list({ ...baseOpts, status: "ready", limit: 10 });
    assert.equal(listed.length, 1);
    const fetched = await Sandbox.get("sbx_ts_1", baseOpts);
    assert.equal(fetched.sandboxId, "sbx_ts_1");

    const verdict = await Sandbox.verifyReceipt(path.join(tmpDir, "rcpt.json"), {
      hipcBin: binPath,
      expectedMeasurement: "ab".repeat(48),
      expectedOwnerPk: "ef".repeat(32),
    });
    assert.equal(verdict.verified, true);
    assert.equal(verdict.product, "Genoa");

    // Fallback id, string command shell mode, direct + ownerKeyFile flags, and input validation
    assert.throws(() => new Sandbox({ sandbox_id: "" }));
    const directSbx = new Sandbox(
      { sandbox_id: "", id: "sbx_ts_direct", size: "large" },
      {
        hipcBin: binPath,
        profile: "work",
        account: "acct_0123456789abcdef0123",
        ownerKeyFile: path.join(tmpDir, "owner.key"),
        direct: true,
        requestTimeout: 45,
      },
    );
    assert.equal(directSbx.sandboxId, "sbx_ts_direct");
    assert.equal(directSbx.flavor, "large");
    await assert.rejects(() => directSbx.exec([]));
    await assert.rejects(() => directSbx.exec("   "));
    const shellRes = await directSbx.exec("echo hi", { timeout: 15, env: { K: "V" } });
    assert.equal(shellRes.exit_code, 0);
    await directSbx.delete("idem-del-ts");

    const calls = fs
      .readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.ok(calls.length > 10);
    for (const call of calls) {
      assert.ok(!call.argv.join(" ").includes(secretToken));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
