import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { HipcError, Sandbox } from "../src/index.js";

const SDK_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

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
const tailArgs = args.slice(idx + 2);

function positionalsAfterDd(items) {
  const dd = items.indexOf("--");
  if (dd === -1) {
    process.stderr.write("missing \`--\` before positional operands\\n");
    process.exit(2);
  }
  return items.slice(dd + 1);
}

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
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ sandbox_id: pos[0], vm_id: "vm-ts-1", status: "ready" }));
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
  const action = tailArgs[0];
  const rest = tailArgs.slice(1);
  const pos = positionalsAfterDd(rest);
  if (action === "list") {
    process.stdout.write(JSON.stringify({ items: [{ job_id: "job_ts_1", sandbox_id: pos[0], pid: 9001, status: "running" }] }));
  } else if (action === "get") {
    process.stdout.write(JSON.stringify({ job_id: pos[1], sandbox_id: pos[0], pid: 9001, status: "succeeded", exit_code: 0 }));
  } else if (action === "logs") {
    const preFlags = rest.slice(0, rest.indexOf("--"));
    const stream = preFlags.includes("--stderr") ? "stderr" : "stdout";
    process.stdout.write(JSON.stringify({ job_id: pos[1], sandbox_id: pos[0], stream, output: "listening\\n", output_b64: "", bytes: 10 }));
  } else if (action === "kill") {
    process.stdout.write(JSON.stringify({ job_id: pos[1], sandbox_id: pos[0], pid: 9001, status: "killed" }));
  }
} else if (sub === "cp") {
  const pos = positionalsAfterDd(tailArgs);
  const src = pos[0];
  const dst = pos[1];
  const direction = src.startsWith("sbx_") ? "download" : "upload";
  const remoteSpec = direction === "download" ? src : dst;
  const remotePath = remoteSpec.slice(remoteSpec.indexOf(":") + 1);
  process.stdout.write(JSON.stringify({
    direction,
    sandbox_id: "sbx_ts_1",
    local_path: direction === "download" ? dst : src,
    remote_path: remotePath,
    bytes: 512,
    chunks: 1,
  }));
} else if (sub === "ls") {
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ path: pos[1], items: [{ name: "index.mjs", size: 120 }], next_page_token: null }));
} else if (sub === "rm") {
  // \`hipc sandbox rm\` deletes, so it refuses without \`--yes\`.
  if (!args.includes("--yes")) {
    process.stderr.write(JSON.stringify({ error: { code: "confirmation_required" } }));
    process.exit(2);
  }
  positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ ok: true }));
} else if (sub === "extend") {
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ sandbox_id: pos[0], status: "ready", expires_at: "2026-12-13T14:00:00Z" }));
} else if (sub === "stop") {
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ sandbox_id: pos[0], status: "paused", persistent: true, paused_at: "2026-12-14T12:00:00Z" }));
} else if (sub === "start") {
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ sandbox_id: pos[0], status: "ready", persistent: true, paused_at: null }));
} else if (sub === "convert-to-vm") {
  const pos = positionalsAfterDd(tailArgs);
  const keep = tailArgs.includes("--keep-sandbox");
  const skip = tailArgs.includes("--skip-files");
  const sealed = tailArgs.includes("--sealed");
  process.stdout.write(JSON.stringify({
    sandbox_id: pos[0],
    vm_id: "vm-promoted-ts-1",
    status: "running",
    key_mode: sealed ? "customer" : "hippius",
    files_migrated: !skip,
    archive_sha256: skip ? null : "ab".repeat(32),
    sandbox_deleted: !keep,
    ssh_command: "hipc compute vms ssh vm-promoted-ts-1",
  }));
} else if (sub === "delete") {
  const pos = positionalsAfterDd(tailArgs);
  process.stdout.write(JSON.stringify({ sandbox_id: pos[0], status: "stopped" }));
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
    assert.equal((await sbx.listJobs()).length, 1);
    const gotJob = await sbx.getJob("job_ts_1");
    assert.equal(gotJob.status, "succeeded");
    const logs = await sbx.jobLogs("job_ts_1", { tail: 50, stderr: true });
    assert.equal(logs.stream, "stderr");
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
    await sbx.stop("idem-stop-ts");
    assert.equal(sbx.status, "paused");
    assert.equal(sbx.persistent, true);
    assert.equal(sbx.pausedAt, "2026-12-14T12:00:00Z");
    await sbx.start({ wait: true, waitTimeout: 120, idempotencyKey: "idem-start-ts" });
    assert.equal(sbx.status, "ready");
    assert.equal(sbx.pausedAt, null);
    await sbx.refresh();
    await sbx[Symbol.asyncDispose]();

    const pSbx = await Sandbox.create({ ...baseOpts, flavor: "nano", persistent: true, wait: false });
    assert.equal(pSbx.sandboxId, "sbx_ts_1");
    await pSbx.start({ wait: false });
    const conv = await pSbx.convertToVm({
      name: "promoted-ts",
      flavor: "medium",
      sshKeyIds: [1, 2],
      sealed: true,
      sealPassphrase: "ts-seal-passphrase",
      keepSandbox: true,
      waitTimeout: 180,
    });
    assert.equal(conv.vm_id, "vm-promoted-ts-1");
    assert.equal(conv.key_mode, "customer");
    assert.equal(conv.files_migrated, true);
    assert.equal(conv.sandbox_deleted, false);
    assert.equal(pSbx.convertedVmId, "vm-promoted-ts-1");
    assert.equal(pSbx.convertedAt, null);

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
    assert.throws(() => new Sandbox({ sandbox_id: "" }), TypeError);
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

test("Sandbox TypeScript SDK prevents CLI flag injection and rejects invalid sandbox_id / job_id", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hipc-ts-flag-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const binPath = path.join(tmpDir, "fake-hipc.js");
  fs.writeFileSync(binPath, FAKE_HIPC, { mode: 0o700 });
  process.env.FAKE_HIPC_LOG = logPath;

  try {
    const opts = {
      hipcBin: binPath,
      direct: true,
      ownerKeyFile: path.join(tmpDir, "owner.key"),
    };

    for (const badSbx of ["", "--help", "vm_123", "sbx_bad/id", `sbx_${"a".repeat(61)}`, "sbx_bad\n"]) {
      assert.throws(() => new Sandbox({ sandbox_id: badSbx }, opts), TypeError);
      await assert.rejects(() => Sandbox.get(badSbx, opts), TypeError);
    }

    const sbx = new Sandbox({ sandbox_id: "sbx_valid-01_OK" }, opts);
    for (const badJob of ["", "--yes", "sbx_123", "job_../etc", `job_${"a".repeat(61)}`, "job_bad\n"]) {
      await assert.rejects(() => sbx.getJob(badJob), TypeError);
      await assert.rejects(() => sbx.jobLogs(badJob), TypeError);
      await assert.rejects(() => sbx.killJob(badJob), TypeError);
    }

    const up = await sbx.upload("-bundle.tar", "/workspace/b.tar", "0640");
    assert.equal(up.direction, "upload");
    assert.equal(up.local_path, "-bundle.tar");
    assert.equal(up.remote_path, "/workspace/b.tar");

    const dl = await sbx.download("/workspace/b.tar", "-out.tar");
    assert.equal(dl.direction, "download");
    assert.equal(dl.local_path, "-out.tar");
    assert.equal(dl.remote_path, "/workspace/b.tar");

    const calls = fs
      .readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.equal(calls.length, 2);

    const upArgv = calls[0].argv;
    const upDd = upArgv.indexOf("--");
    assert.deepEqual(upArgv.slice(upDd + 1), ["-bundle.tar", "sbx_valid-01_OK:/workspace/b.tar"]);
    assert.ok(upArgv.slice(0, upDd).includes("--mode"));
    assert.ok(upArgv.slice(0, upDd).includes("--direct"));

    const dlArgv = calls[1].argv;
    const dlDd = dlArgv.indexOf("--");
    assert.deepEqual(dlArgv.slice(dlDd + 1), ["sbx_valid-01_OK:/workspace/b.tar", "-out.tar"]);

    for (const badOpts of [
      { name: "--evil" },
      { flavor: "-small" },
      { flavor: "bad space" },
      { sshIdentityFile: "--owner-key-file=/etc/passwd" },
      { sshKeyIds: [0] },
      { sshKeyIds: [-2] },
      { sshKeyIds: [1.5] },
      { waitTimeout: 0 },
    ]) {
      await assert.rejects(() => sbx.convertToVm(badOpts), TypeError);
    }
    assert.ok(dlArgv.slice(0, dlDd).includes("--direct"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("@hippius/sandbox loads cleanly via node_modules package resolution (symlinked and installed)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hipc-ts-nm-"));
  try {
    const checkScript = [
      'import { Sandbox, HipcError } from "@hippius/sandbox";',
      'const sbx = new Sandbox({ sandbox_id: "sbx_pkg_ok" });',
      'if (sbx.sandboxId !== "sbx_pkg_ok" || typeof HipcError !== "function") process.exit(1);',
      'process.stdout.write("PKG_OK");',
    ].join(" ");

    // 1. Symlinked node_modules/@hippius/sandbox (both default & --preserve-symlinks)
    const symApp = path.join(tmpDir, "sym-app");
    fs.mkdirSync(path.join(symApp, "node_modules", "@hippius"), { recursive: true });
    fs.symlinkSync(SDK_ROOT, path.join(symApp, "node_modules", "@hippius", "sandbox"), "dir");

    const outSym = execFileSync(process.execPath, ["--input-type=module", "-e", checkScript], {
      cwd: symApp,
      encoding: "utf8",
    });
    assert.equal(outSym, "PKG_OK");

    const outPreserve = execFileSync(
      process.execPath,
      ["--preserve-symlinks", "--input-type=module", "-e", checkScript],
      { cwd: symApp, encoding: "utf8" },
    );
    assert.equal(outPreserve, "PKG_OK");

    // 2. Real installed node_modules/@hippius/sandbox directory (realpath inside node_modules)
    const realApp = path.join(tmpDir, "real-app");
    const pkgDir = path.join(realApp, "node_modules", "@hippius", "sandbox");
    fs.mkdirSync(path.join(pkgDir, "src"), { recursive: true });
    fs.copyFileSync(path.join(SDK_ROOT, "package.json"), path.join(pkgDir, "package.json"));
    fs.copyFileSync(path.join(SDK_ROOT, "src", "index.js"), path.join(pkgDir, "src", "index.js"));
    fs.copyFileSync(path.join(SDK_ROOT, "src", "index.d.ts"), path.join(pkgDir, "src", "index.d.ts"));

    const outReal = execFileSync(process.execPath, ["--input-type=module", "-e", checkScript], {
      cwd: realApp,
      encoding: "utf8",
    });
    assert.equal(outReal, "PKG_OK");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
