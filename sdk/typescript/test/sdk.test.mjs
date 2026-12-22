import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { HippiusBinaryError, HippiusError, MIN_CLI_VERSION, Sandbox } from "../src/index.js";

const SDK_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const FAKE_HIPPIUS = `#!/usr/bin/env node
const fs = require("node:fs");
// The SDK's version probe, which runs before every new executable and is not logged.
if (process.argv.length === 3 && process.argv[2] === "--version") {
  process.stdout.write("hippius 0.33.0\\n");
  process.exit(0);
}
const logPath = process.env.FAKE_HIPPIUS_LOG;
const args = process.argv.slice(2);
const envFile = args.find((a) => a.startsWith("--env-file="))?.slice("--env-file=".length) ?? null;
fs.appendFileSync(logPath, JSON.stringify({
  argv: args,
  hasToken: Boolean(process.env.HIPPIUS_TOKEN),
  tokenOrigin: process.env.HIPPIUS_TOKEN_ORIGIN || null,
  envFile,
  envMode: envFile && fs.statSync(envFile).mode & 0o777,
  env: envFile && JSON.parse(fs.readFileSync(envFile, "utf8")),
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
  // \`hippius sandbox rm\` deletes, so it refuses without \`--yes\`.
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
    ssh_command: "hippius compute vms ssh vm-promoted-ts-1",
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

test("env values go in a private file that is removed", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-sdk-env-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const binPath = path.join(tmpDir, "fake-hippius.js");
  fs.writeFileSync(binPath, FAKE_HIPPIUS, { mode: 0o700 });
  process.env.FAKE_HIPPIUS_LOG = logPath;
  try {
    const env = { API_SECRET: "top_secret", TEXT: 'two\nlines "\u00e9"' };
    const sbx = await Sandbox.create({ hippiusBin: binPath, env });
    await sbx.exec(["true"], { env });
    await sbx.execDetach(["true"], { env });
    await assert.rejects(sbx.exec(["fail-cmd"], { env }), HippiusError);
    await sbx.exec(["true"], { env: {} });

    const calls = fs.readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const without = calls.pop();
    assert.equal(calls.length, 4);
    for (const call of calls) {
      assert.ok(!JSON.stringify(call.argv).includes("top_secret"));
      assert.ok(!call.argv.some((arg) => arg.startsWith("--env=")));
      assert.deepEqual(call.env, env);
      assert.equal(call.envMode, 0o600);
      assert.ok(!fs.existsSync(path.dirname(call.envFile)));
    }
    assert.equal(without.envFile, null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    delete process.env.FAKE_HIPPIUS_LOG;
  }
});

test("Sandbox TypeScript SDK covers lifecycle, jobs, files, receipts, AsyncDisposable, and token hygiene", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-sdk-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const binPath = path.join(tmpDir, "fake-hippius.js");
  fs.writeFileSync(binPath, FAKE_HIPPIUS, { mode: 0o700 });
  process.env.FAKE_HIPPIUS_LOG = logPath;

  const secretToken = "hipc_pat_ts_secret_token_value";
  const baseOpts = {
    hippiusBin: binPath,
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
      assert.ok(err instanceof HippiusError);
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
      hippiusBin: binPath,
      expectedMeasurement: "ab".repeat(48),
      expectedOwnerPk: "ef".repeat(32),
    });
    assert.equal(verdict.verified, true);
    assert.equal(verdict.product, "Genoa");
    await assert.rejects(Sandbox.verifyReceipt("rcpt.json", { hippiusBin: binPath }), TypeError);

    // Fallback id, string command shell mode, direct + ownerKeyFile flags, and input validation
    assert.throws(() => new Sandbox({ sandbox_id: "" }), TypeError);
    const directSbx = new Sandbox(
      { sandbox_id: "", id: "sbx_ts_direct", size: "large" },
      {
        hippiusBin: binPath,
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-flag-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const binPath = path.join(tmpDir, "fake-hippius.js");
  fs.writeFileSync(binPath, FAKE_HIPPIUS, { mode: 0o700 });
  process.env.FAKE_HIPPIUS_LOG = logPath;

  try {
    const opts = {
      hippiusBin: binPath,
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
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-nm-"));
  try {
    const checkScript = [
      'import { Sandbox, HippiusError } from "@hippius/sandbox";',
      'const sbx = new Sandbox({ sandbox_id: "sbx_pkg_ok" });',
      'if (sbx.sandboxId !== "sbx_pkg_ok" || typeof HippiusError !== "function") process.exit(1);',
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

test("a signal removes the environment files and leaves the end to the program's own listener", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-signal-"));
  try {
    const bin = path.join(tmpDir, "hippius");
    fs.writeFileSync(
      bin,
      '#!/bin/sh\nif [ "$1" = --version ]; then echo "hippius 0.33.0"; exit 0; fi\nexec sleep 5\n',
      { mode: 0o755 },
    );
    const temp = path.join(tmpDir, "tmp");
    fs.mkdirSync(temp);
    const calls = 12;
    const written = () =>
      fs.readdirSync(temp).filter((dir) => fs.existsSync(path.join(temp, dir, "env.json"))).length;
    const own = (add) =>
      `process.${add}("SIGTERM", () => setTimeout(() => { console.log("closed"); process.exit(7); }, 100));`;
    for (const [listener, ended, printed] of [
      ["", [null, "SIGTERM"], ""],
      [own("on"), [7, null], "closed\n"],
      [own("once"), [7, null], "closed\n"],
    ]) {
      const script = [
        `import { Sandbox } from ${JSON.stringify(path.join(SDK_ROOT, "src", "index.js"))};`,
        listener,
        `const sbx = new Sandbox({ sandbox_id: "sbx_1" }, { hippiusBin: ${JSON.stringify(bin)} });`,
        `const call = () => sbx.exec(["true"], { env: { NAME: "value" } }).catch(() => {});`,
        `await Promise.all(Array.from({ length: ${calls} }, call));`,
      ].join("\n");
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
        env: { ...process.env, TMPDIR: temp },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      const exit = new Promise((resolve) => child.on("close", (...how) => resolve(how)));
      for (let i = 0; i < 400 && written() < calls; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      assert.equal(written(), calls);
      child.kill("SIGTERM");
      assert.deepEqual(await exit, ended);
      assert.deepEqual([stdout, stderr], [printed, ""]);
      assert.deepEqual(fs.readdirSync(temp), []);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// Records every call and whether it saw the token, and answers `--version` with `version`, as
// the `hippius` script of the retired PyPI `hippius` 0.2.x answers with its own version.
function recordingHippius(dir, version) {
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, "hippius");
  fs.writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require("node:fs");
fs.appendFileSync(process.env.FAKE_HIPPIUS_LOG, JSON.stringify({
  argv: process.argv.slice(2),
  token: process.env.HIPPIUS_TOKEN ?? null,
}) + "\\n");
if (process.argv[2] === "--version") {
  process.stdout.write(${JSON.stringify(`${version}\n`)});
  process.exit(0);
}
process.stdout.write(JSON.stringify({ sandbox_id: "sbx_probe_1", status: "ready" }));
`,
    { mode: 0o700 },
  );
  return bin;
}

test("the version probe refuses an old or foreign hippius before the token is sent, and honours HIPPIUS_BIN", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hippius-ts-probe-"));
  const logPath = path.join(tmpDir, "calls.jsonl");
  const saved = { PATH: process.env.PATH, HIPPIUS_BIN: process.env.HIPPIUS_BIN, HIPPIUS_TOKEN: process.env.HIPPIUS_TOKEN };
  const secret = "SECRET-TOKEN-probe";
  const calls = () =>
    fs.existsSync(logPath)
      ? fs.readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l))
      : [];
  const onlyProbes = () => {
    for (const call of calls()) {
      assert.deepEqual(call, { argv: ["--version"], token: null });
    }
  };
  const get = (opts = {}) => Sandbox.get("sbx_probe_1", { token: secret, ...opts });
  process.env.FAKE_HIPPIUS_LOG = logPath;
  delete process.env.HIPPIUS_BIN;
  // A token inherited from the parent environment must not reach the probe either.
  process.env.HIPPIUS_TOKEN = secret;
  try {
    const legacy = recordingHippius(path.join(tmpDir, "legacy"), "hippius 0.2.77");
    const good = recordingHippius(path.join(tmpDir, "good"), `hippius ${MIN_CLI_VERSION}`);

    // The legacy PyPI `hippius` first on PATH: refused, and only the token-free probe ran.
    process.env.PATH = [path.dirname(legacy), saved.PATH].join(path.delimiter);
    await assert.rejects(get(), (err) => {
      assert.ok(err instanceof HippiusBinaryError);
      assert.match(err.message, /0\.2\.77/);
      assert.match(err.message, new RegExp(MIN_CLI_VERSION.replaceAll(".", "\\.")));
      return true;
    });
    assert.equal(calls().length, 1);
    onlyProbes();

    // Unparseable, prerelease, or no output, and a missing path: refused too.
    for (const [name, out] of [
      ["garbage", "usage: hippius [-h]"],
      ["rc", "hippius 0.28.0-rc1"],
      ["empty", ""],
      ["bare", "0.33.0"],
      ["vprefix", "hippius v0.33.0"],
      ["other", "hipc 0.33.0"],
    ]) {
      const bin = recordingHippius(path.join(tmpDir, name), out);
      await assert.rejects(get({ hippiusBin: bin }), HippiusBinaryError);
    }
    await assert.rejects(get({ hippiusBin: path.join(tmpDir, "missing", "hippius") }), HippiusBinaryError);
    onlyProbes();

    // HIPPIUS_BIN wins over PATH, and a current hippius gets the token after the probe.
    fs.rmSync(logPath);
    process.env.HIPPIUS_BIN = good;
    const sbx = await get();
    assert.equal(sbx.sandboxId, "sbx_probe_1");
    const [probe, call] = calls();
    assert.deepEqual(probe, { argv: ["--version"], token: null });
    assert.equal(call.token, secret);
    assert.deepEqual(call.argv.slice(-3), ["get", "--", "sbx_probe_1"]);

    // hippiusBin: null falls back like undefined, here to HIPPIUS_BIN.
    fs.rmSync(logPath);
    assert.equal((await get({ hippiusBin: null })).sandboxId, "sbx_probe_1");
    delete process.env.HIPPIUS_BIN;
    process.env.PATH = [path.dirname(good), saved.PATH].join(path.delimiter);
    assert.equal((await get({ hippiusBin: null })).sandboxId, "sbx_probe_1");
    process.env.HIPPIUS_BIN = good;

    // An explicit hippiusBin wins over HIPPIUS_BIN, and HIPPIUS_BIN is probed like PATH.
    fs.rmSync(logPath);
    await assert.rejects(get({ hippiusBin: legacy }), HippiusBinaryError);
    process.env.HIPPIUS_BIN = legacy;
    await assert.rejects(get(), /HIPPIUS_BIN/);
    onlyProbes();
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    delete process.env.FAKE_HIPPIUS_LOG;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
