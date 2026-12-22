import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { EventEmitter } from "node:events";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";

import {
  isTurnedOn,
  MIN_CLI_VERSION,
  PINNED_CLI_VERSION,
  PINNED_TARBALL_SHA256,
  bootstrapCli,
  compareSemver,
  downloadHttps,
  findInstalledCli,
  parseSemver,
  parseSha256Sums,
  probeCliBinary,
  resolvePlatformTarget,
  runMcp,
  signalToExitCode,
  verifySha256File,
} from "../lib/launcher.mjs";

test("parseSemver, compareSemver, and signalToExitCode handle versions and POSIX signals", () => {
  assert.deepEqual(parseSemver("hippius 0.28.0"), [0, 28, 0]);
  assert.deepEqual(parseSemver("v0.28.1"), [0, 28, 1]);
  assert.equal(parseSemver("hipc 0.28.0"), null, "the old binary prefix is not accepted");
  assert.equal(parseSemver("0.28.0-rc1"), null);
  assert.equal(compareSemver("0.29.0", MIN_CLI_VERSION), 0);
  assert.equal(compareSemver("0.27.1", "0.28.0"), -1);
  assert.equal(compareSemver("0.29.0", "0.28.0"), 1);
  assert.equal(signalToExitCode("SIGINT"), 130);
  assert.equal(signalToExitCode("SIGTERM"), 143);
});

test("findInstalledCli ignores hipc and skips the IPFS-era hippius 0.2.x on PATH", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-path-"));
  chmodSync(dir, 0o700);
  // Newer than any real install, so a `hippius` on the test machine cannot match.
  const minVersion = "999.0.0";
  try {
    const [oldDir, sdkDir, cliDir] = ["hipc", "sdk", "cli"].map((n) => path.join(dir, n));
    for (const d of [oldDir, sdkDir, cliDir]) mkdirSync(d, { mode: 0o700 });
    writeFileSync(path.join(oldDir, "hipc"), "#!/bin/sh\necho 'hipc 999.0.0'\n", { mode: 0o700 });
    writeFileSync(path.join(oldDir, "hippius"), "#!/bin/sh\necho 'hipc 999.0.0'\n", { mode: 0o700 });
    writeFileSync(path.join(sdkDir, "hippius"), "#!/bin/sh\necho 'hippius 0.2.77'\n", { mode: 0o700 });
    const PATH = [oldDir, sdkDir].join(path.delimiter);
    assert.equal(findInstalledCli({ env: { PATH }, homeDir: dir, minVersion }), null);
    assert.equal(
      findInstalledCli({ env: { PATH, HIPC_BIN: path.join(oldDir, "hipc") }, homeDir: dir, minVersion }),
      null,
      "HIPC_BIN is not read"
    );

    const cli = path.join(cliDir, "hippius");
    writeFileSync(cli, "#!/bin/sh\necho 'hippius 999.0.0'\n", { mode: 0o700 });
    const found = findInstalledCli({
      env: { PATH: [PATH, cliDir].join(path.delimiter) },
      homeDir: dir,
      minVersion,
    });
    assert.equal(found?.version, "999.0.0");
    assert.equal(found?.path, realpathSync(cli));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A `download` stand-in that serves `files` by URL basename and records what was asked for. */
function fakeDownload(files) {
  const urls = [];
  const download = async (url, dest) => {
    urls.push(url);
    const body = files[path.posix.basename(url)];
    if (body === undefined) throw new Error(`HTTP 404 fetching ${url}`);
    writeFileSync(dest, body);
    return url;
  };
  return { download, urls };
}

test("bootstrapCli fails closed while no release or no digest is pinned", async () => {
  const homeDir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-unpinned-"));
  const { download, urls } = fakeDownload({});
  const target = resolvePlatformTarget();
  const skip = { HIPPIUS_INSTALL_SKIP_SIGNATURE: "1" };
  try {
    for (const env of [{}, skip]) {
      await assert.rejects(
        bootstrapCli({ env, homeDir, download, pinnedVersion: null, pinnedShas: {} }),
        /no release to download.*uvx --from hippius hippius mcp.*HIPPIUS_BIN/
      );
    }
    for (const pinnedShas of [{}, { [target]: "" }, { [target]: "abc123" }]) {
      for (const env of [{}, skip, { HIPPIUS_MCP_CLI_VERSION: "v1.2.3" }]) {
        await assert.rejects(
          bootstrapCli({ env, homeDir, download, pinnedVersion: "1.2.3", pinnedShas }),
          /refusing to download hippius v1\.2\.3: this launcher has no pinned SHA-256 digest.*pip install -U hippius' or 'brew install thenervelab\/tap\/hippius/
        );
      }
    }
    assert.deepEqual(urls, [], "nothing is downloaded");
    assert.equal(existsSync(path.join(homeDir, ".cache")), false, "nothing is written");
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

test("bootstrapCli installs hippius only when the tarball matches the pinned digest", async () => {
  const homeDir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-pinned-"));
  const target = resolvePlatformTarget();
  const tarballName = `hippius-${target}.tar.gz`;
  try {
    writeFileSync(path.join(homeDir, "hippius"), "#!/bin/sh\necho 'hippius 1.2.3'\n", { mode: 0o700 });
    execFileSync("tar", ["-czf", path.join(homeDir, tarballName), "-C", homeDir, "hippius"]);
    const tarball = readFileSync(path.join(homeDir, tarballName));
    const digest = createHash("sha256").update(tarball).digest("hex");
    const { download, urls } = fakeDownload({
      SHA256SUMS: `${digest}  ${tarballName}\n`,
      [tarballName]: tarball,
    });
    const opts = {
      // Keeps the test off the machine's own cosign; the pinned digest still applies.
      env: { HIPPIUS_INSTALL_SKIP_SIGNATURE: "1" },
      homeDir,
      download,
      pinnedVersion: "1.2.3",
    };
    const cached = path.join(homeDir, ".cache", "hippius", "bin", "hippius");

    await assert.rejects(
      bootstrapCli({ ...opts, pinnedShas: { [target]: "0".repeat(64) } }),
      /does not match compiled-in pinned digest/
    );
    assert.equal(existsSync(cached), false);

    // A tampered tarball served with the genuine SHA256SUMS: refused by the tarball's own digest,
    // for the pinned release and for another release named in HIPPIUS_MCP_CLI_VERSION (which
    // has no compiled-in digest and relies on SHA256SUMS alone).
    const tampered = Buffer.from(tarball);
    tampered[tampered.length - 1] ^= 0xff;
    const tamperedDownload = fakeDownload({
      SHA256SUMS: `${digest}  ${tarballName}\n`,
      [tarballName]: tampered,
    }).download;
    await assert.rejects(
      bootstrapCli({ ...opts, download: tamperedDownload, pinnedShas: { [target]: digest } }),
      /SHA-256 mismatch for hippius-/
    );
    await assert.rejects(
      bootstrapCli({
        ...opts,
        env: { ...opts.env, HIPPIUS_MCP_CLI_VERSION: "1.2.4" },
        download: tamperedDownload,
        pinnedShas: { [target]: digest },
      }),
      /SHA-256 mismatch for hippius-/
    );
    assert.equal(existsSync(cached), false);

    const got = await bootstrapCli({ ...opts, pinnedShas: { [target]: digest } });
    rmSync(got.cleanupDir, { recursive: true, force: true });
    assert.equal(got.version, "1.2.3");
    assert.ok(existsSync(cached));
    assert.equal(
      urls.at(-1),
      `https://github.com/thenervelab/hippius-cli/releases/download/v1.2.3/${tarballName}`
    );
  } finally {
    rmSync(homeDir, { recursive: true, force: true });
  }
});

/**
 * An `https.get` stand-in: `routes` maps a full URL to `{ status, location?, body? }`. Records
 * each URL it was asked for, so a test can see that a refused hop was never fetched.
 */
function fakeHttpsGet(routes) {
  const fetched = [];
  const get = (url, _opts, onResponse) => {
    const req = new EventEmitter();
    req.destroy = (err) => {
      if (err) req.emit("error", err);
    };
    const href = url.toString();
    fetched.push(href);
    process.nextTick(() => {
      const route = routes[href];
      if (!route) {
        req.emit("error", new Error(`unexpected fetch of ${href}`));
        return;
      }
      const res = Readable.from(route.body === undefined ? [] : [Buffer.from(route.body)]);
      res.statusCode = route.status;
      res.headers = route.location ? { location: route.location } : {};
      res.complete = false;
      res.on("end", () => {
        res.complete = true;
      });
      onResponse(res);
    });
    return req;
  };
  return { get, fetched };
}

test("downloadHttps checks scheme and host on every redirect hop", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-dl-"));
  chmodSync(dir, 0o700);
  const dest = path.join(dir, "out");
  const start = "https://github.com/thenervelab/hippius-cli/releases/download/v1.2.3/SHA256SUMS";
  const asset = "https://release-assets.githubusercontent.com/asset/1";
  try {
    // The positive control: an allowlisted redirect is followed and the body written.
    const ok = fakeHttpsGet({
      [start]: { status: 302, location: asset },
      [asset]: { status: 200, body: "payload" },
    });
    assert.equal(await downloadHttps(start, dest, { httpsGet: ok.get }), asset);
    assert.equal(readFileSync(dest, "utf8"), "payload");
    assert.deepEqual(ok.fetched, [start, asset]);

    for (const [location, why] of [
      ["https://evil.example/hippius.tar.gz", /refusing untrusted download host: evil\.example/],
      ["http://objects.githubusercontent.com/asset/1", /refusing non-HTTPS download URL: http:/],
      ["//evil.example/asset", /refusing untrusted download host: evil\.example/],
    ]) {
      const bad = fakeHttpsGet({ [start]: { status: 302, location } });
      await assert.rejects(downloadHttps(start, path.join(dir, "bad"), { httpsGet: bad.get }), why);
      assert.deepEqual(bad.fetched, [start], `${location} is never fetched`);
    }
    assert.equal(existsSync(path.join(dir, "bad")), false);

    // A host taken off the allowlist is refused even as the first URL.
    const none = fakeHttpsGet({});
    await assert.rejects(
      downloadHttps(start, dest, { httpsGet: none.get, allowedHosts: new Set(["example.org"]) }),
      /refusing untrusted download host: github\.com/
    );
    assert.deepEqual(none.fetched, []);

    // Redirect loops end at maxRedirects.
    const loop = fakeHttpsGet({ [start]: { status: 302, location: start } });
    await assert.rejects(
      downloadHttps(start, dest, { httpsGet: loop.get, maxRedirects: 2 }),
      /too many redirects/
    );
    assert.equal(loop.fetched.length, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("release pin is complete, and server.json and package.json agree with it", () => {
  const server = JSON.parse(readFileSync(new URL("../server.json", import.meta.url), "utf8"));
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const pypi = server.packages.find((p) => p.registryType === "pypi");
  const npm = server.packages.find((p) => p.registryType === "npm");
  const command = pypi.runtimeArguments.at(-2).value;
  // 0.29.0 was the first release with the `hippius` binary, so the launcher must keep a pin.
  assert.notEqual(PINNED_CLI_VERSION, null);
  const targets = [
    ["darwin", "arm64"],
    ["darwin", "x64"],
    ["linux", "x64"],
    ["linux", "arm64"],
  ].map(([platform, arch]) => resolvePlatformTarget(platform, arch));
  assert.deepEqual(Object.keys(PINNED_TARBALL_SHA256).sort(), targets.sort());
  for (const digest of Object.values(PINNED_TARBALL_SHA256)) assert.match(digest, /^[0-9a-f]{64}$/);
  assert.ok(compareSemver(MIN_CLI_VERSION, "0.29.0") >= 0, "releases before 0.29.0 ship only hipc");
  assert.ok(compareSemver(PINNED_CLI_VERSION, MIN_CLI_VERSION) >= 0);
  assert.deepEqual([pypi.version, command], [PINNED_CLI_VERSION, "hippius"]);
  assert.deepEqual([server.version, npm.version], [pkg.version, pkg.version]);
});

test("isTurnedOn reads the install switches as install.sh does", () => {
  for (const off of [undefined, "", "0", "false", "No", "OFF"]) {
    assert.equal(isTurnedOn(off), false, String(off));
  }
  for (const on of ["1", "true", "yes", "on", "0\n", "2"]) {
    assert.equal(isTurnedOn(on), true, on);
  }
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
    const file = path.join(dir, "hippius-x86_64-unknown-linux-musl.tar.gz");
    writeFileSync(file, "hippius-test-payload");
    const hex = createHash("sha256").update("hippius-test-payload").digest("hex");

    const map = parseSha256Sums(`${hex}  hippius-x86_64-unknown-linux-musl.tar.gz\n`);
    assert.equal(map.get("hippius-x86_64-unknown-linux-musl.tar.gz"), hex);
    verifySha256File(file, hex);

    assert.throws(() => verifySha256File(file, "0".repeat(64)), /SHA-256 mismatch/);
    assert.throws(() => parseSha256Sums(`${hex}  ../evil.tar.gz\n`), /malformed|unsafe/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("probeCliBinary stages private copy, rejects writable files/dirs, and cleans up", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-bin-"));
  chmodSync(dir, 0o700);
  try {
    const oldBin = path.join(dir, "hippius-old");
    writeFileSync(oldBin, "#!/bin/sh\necho 'hippius 0.27.1'\n", { mode: 0o700 });
    assert.equal(probeCliBinary(oldBin, "0.28.0"), null);

    const okBin = path.join(dir, "hippius");
    writeFileSync(
      okBin,
      '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "hippius 0.28.0"; exit 0; fi\nif [ "$1" = "mcp" ]; then exit 0; fi\nexit 1\n',
      { mode: 0o700 }
    );
    const probed = probeCliBinary(okBin, "0.28.0", { stageCopy: true });
    assert.ok(probed);
    assert.equal(probed.version, "0.28.0");
    assert.notEqual(probed.path, okBin);
    assert.ok(probed.cleanupDir && existsSync(probed.path));
    rmSync(probed.cleanupDir, { recursive: true, force: true });

    const found = findInstalledCli({
      env: { HIPPIUS_BIN: okBin },
      homeDir: dir,
      minVersion: "0.28.0",
    });
    assert.equal(found?.version, "0.28.0");

    assert.throws(
      () =>
        findInstalledCli({
          env: { HIPPIUS_BIN: oldBin },
          homeDir: dir,
          minVersion: "0.28.0",
        }),
      /HIPPIUS_BIN/
    );

    chmodSync(okBin, 0o777);
    assert.throws(() => probeCliBinary(okBin, "0.28.0"), /world-writable/);
    chmodSync(okBin, 0o700);
    chmodSync(dir, 0o777);
    assert.throws(() => probeCliBinary(okBin, "0.28.0"), /directory/);
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runMcp delegates to staged private copy of HIPPIUS_BIN mcp and cleans up staging dir", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-run-"));
  chmodSync(dir, 0o700);
  const prev = process.env.HIPPIUS_BIN;
  try {
    const okBin = path.join(dir, "hippius");
    writeFileSync(
      okBin,
      `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "hippius ${MIN_CLI_VERSION}"; exit 0; fi\nif [ "$1" = "mcp" ] && [ "$2" = "--read-only" ]; then exit 0; fi\nexit 3\n`,
      { mode: 0o700 }
    );
    process.env.HIPPIUS_BIN = okBin;
    const code = await runMcp(["--read-only"]);
    assert.equal(code, 0);
  } finally {
    if (prev === undefined) delete process.env.HIPPIUS_BIN;
    else process.env.HIPPIUS_BIN = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("end-to-end JSON-RPC round-trip against compiled hippius mcp when present", async (t) => {
  const { spawn } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(testDir, "..", "..", "..", "target", "debug", "hippius");
  if (!existsSync(candidate)) {
    t.skip("target/debug/hippius not built in this environment");
    return;
  }
  const binScript = path.resolve(testDir, "..", "bin", "hippius-mcp.mjs");
  const child = spawn(process.execPath, [binScript, "--read-only"], {
    env: { ...process.env, HIPPIUS_BIN: candidate },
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
