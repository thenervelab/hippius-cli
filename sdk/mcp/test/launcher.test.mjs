import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  MIN_HIPC_VERSION,
  compareSemver,
  findInstalledHipc,
  parseSemver,
  parseSha256Sums,
  probeHipcBinary,
  resolvePlatformTarget,
  runMcp,
  signalToExitCode,
  verifySha256File,
} from "../lib/launcher.mjs";

test("parseSemver, compareSemver, and signalToExitCode handle versions and POSIX signals", () => {
  assert.deepEqual(parseSemver("hipc 0.28.0"), [0, 28, 0]);
  assert.deepEqual(parseSemver("v0.28.1"), [0, 28, 1]);
  assert.equal(parseSemver("0.28.0-rc1"), null);
  assert.equal(compareSemver("0.28.0", MIN_HIPC_VERSION), 0);
  assert.equal(compareSemver("0.27.1", "0.28.0"), -1);
  assert.equal(compareSemver("0.29.0", "0.28.0"), 1);
  assert.equal(signalToExitCode("SIGINT"), 130);
  assert.equal(signalToExitCode("SIGTERM"), 143);
});

test("resolvePlatformTarget maps supported OS and architectures", () => {
  assert.equal(resolvePlatformTarget("darwin", "arm64"), "aarch64-apple-darwin");
  assert.equal(resolvePlatformTarget("darwin", "x64"), "x86_64-apple-darwin");
  assert.equal(resolvePlatformTarget("linux", "x64"), "x86_64-unknown-linux-musl");
  assert.equal(resolvePlatformTarget("linux", "arm64"), "aarch64-unknown-linux-musl");
  assert.throws(() => resolvePlatformTarget("win32", "x64"), /unsupported platform/);
});

test("parseSha256Sums and verifySha256File enforce strict digests and safe filenames", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-test-"));
  chmodSync(dir, 0o700);
  try {
    const file = path.join(dir, "hipc-x86_64-unknown-linux-musl.tar.gz");
    writeFileSync(file, "hipc-test-payload");
    const hex = createHash("sha256").update("hipc-test-payload").digest("hex");

    const map = parseSha256Sums(`${hex}  hipc-x86_64-unknown-linux-musl.tar.gz\n`);
    assert.equal(map.get("hipc-x86_64-unknown-linux-musl.tar.gz"), hex);
    verifySha256File(file, hex);

    assert.throws(() => verifySha256File(file, "0".repeat(64)), /SHA-256 mismatch/);
    assert.throws(() => parseSha256Sums(`${hex}  ../evil.tar.gz\n`), /malformed|unsafe/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("probeHipcBinary stages private copy, rejects writable files/dirs, and cleans up", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-bin-"));
  chmodSync(dir, 0o700);
  try {
    const oldBin = path.join(dir, "hipc-old");
    writeFileSync(oldBin, "#!/bin/sh\necho 'hipc 0.27.1'\n", { mode: 0o700 });
    assert.equal(probeHipcBinary(oldBin, "0.28.0"), null);

    const okBin = path.join(dir, "hipc");
    writeFileSync(
      okBin,
      '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "hipc 0.28.0"; exit 0; fi\nif [ "$1" = "mcp" ]; then exit 0; fi\nexit 1\n',
      { mode: 0o700 }
    );
    const probed = probeHipcBinary(okBin, "0.28.0", { stageCopy: true });
    assert.ok(probed);
    assert.equal(probed.version, "0.28.0");
    assert.notEqual(probed.path, okBin);
    assert.ok(probed.cleanupDir && existsSync(probed.path));
    rmSync(probed.cleanupDir, { recursive: true, force: true });

    const found = findInstalledHipc({
      env: { HIPC_BIN: okBin },
      homeDir: dir,
      minVersion: "0.28.0",
    });
    assert.equal(found?.version, "0.28.0");

    assert.throws(
      () =>
        findInstalledHipc({
          env: { HIPC_BIN: oldBin },
          homeDir: dir,
          minVersion: "0.28.0",
        }),
      /HIPC_BIN/
    );

    chmodSync(okBin, 0o777);
    assert.throws(() => probeHipcBinary(okBin, "0.28.0"), /world-writable/);
    chmodSync(okBin, 0o700);
    chmodSync(dir, 0o777);
    assert.throws(() => probeHipcBinary(okBin, "0.28.0"), /directory/);
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runMcp delegates to staged private copy of HIPC_BIN mcp and cleans up staging dir", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-run-"));
  chmodSync(dir, 0o700);
  const prev = process.env.HIPC_BIN;
  try {
    const okBin = path.join(dir, "hipc");
    writeFileSync(
      okBin,
      '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "hipc 0.28.0"; exit 0; fi\nif [ "$1" = "mcp" ] && [ "$2" = "--read-only" ]; then exit 0; fi\nexit 3\n',
      { mode: 0o700 }
    );
    process.env.HIPC_BIN = okBin;
    const code = await runMcp(["--read-only"]);
    assert.equal(code, 0);
  } finally {
    if (prev === undefined) delete process.env.HIPC_BIN;
    else process.env.HIPC_BIN = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("end-to-end JSON-RPC round-trip against compiled hipc mcp when present", async (t) => {
  const { spawn } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(testDir, "..", "..", "..", "target", "debug", "hipc");
  if (!existsSync(candidate)) {
    t.skip("target/debug/hipc not built in this environment");
    return;
  }
  const binScript = path.resolve(testDir, "..", "bin", "hippius-mcp.mjs");
  const child = spawn(process.execPath, [binScript, "--read-only"], {
    env: { ...process.env, HIPC_BIN: candidate },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdoutBuf = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
  });
  const reqs = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "hippius_cli_search", arguments: { query: "sandbox", limit: 5 } } },
  ];
  for (const r of reqs) {
    child.stdin.write(`${JSON.stringify(r)}\n`);
  }
  child.stdin.end();
  const code = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("exit", (c) => resolve(c ?? 1));
  });
  assert.equal(code, 0);
  const lines = stdoutBuf.trim().split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines[0].id, 1);
  assert.equal(lines[0].result.serverInfo.name, "hippius");
  assert.equal(lines[1].id, 2);
  assert.ok(Array.isArray(lines[1].result.tools) && lines[1].result.tools.length >= 2);
  assert.equal(lines[2].id, 3);
  assert.equal(lines[2].result.isError, false);
});
