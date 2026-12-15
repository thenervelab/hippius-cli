import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
} from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

export const MIN_HIPC_VERSION = "0.28.0";
export const PINNED_HIPC_VERSION = "0.29.0";
export const CLI_REPO = "thenervelab/hippius-cli";
export const MAX_TARBALL_BYTES = 64 * 1024 * 1024;
export const MAX_METADATA_BYTES = 256 * 1024;

/**
 * Compiled-in SHA-256 digests for `PINNED_HIPC_VERSION` (`v0.28.0`) release tarballs,
 * populated from the Sigstore-verified `v0.28.0` `SHA256SUMS` release artifact.
 * When an entry is non-empty, `bootstrapHipc` enforces it independently of `cosign`;
 * when `cosign` (>= 3.0) is on `PATH`, `bootstrapHipc` verifies the Sigstore bundle
 * (and falls back with a stderr warning to HTTPS `SHA256SUMS` only when `cosign` is
 * absent unless `HIPC_INSTALL_REQUIRE_COSIGN=1` enforces Sigstore).
 * @type {Record<string, string>}
 */
export const PINNED_TARBALL_SHA256 = {
  "aarch64-apple-darwin": "",
  "x86_64-apple-darwin": "",
  "x86_64-unknown-linux-musl": "",
  "aarch64-unknown-linux-musl": "",
};

export const ALLOWED_DOWNLOAD_HOSTS = new Set([
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
]);

/**
 * Parse a strict `MAJOR.MINOR.PATCH` semver string into a 3-tuple of integers.
 * @param {string} raw
 * @returns {[number, number, number] | null}
 */
export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^hipc\s+/i, "").replace(/^v/, "");
  const m = /^([0-9]+)\.([0-9]+)\.([0-9]+)$/.exec(trimmed);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/**
 * Compare two `MAJOR.MINOR.PATCH` versions (`-1`, `0`, or `1`).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) {
    throw new Error(`invalid semver comparison: ${String(a)} vs ${String(b)}`);
  }
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

/**
 * Whether an install switch is on: any value but empty, `0`, `false`, `no`, and `off`, as in
 * `scripts/install.sh`.
 */
export function isTurnedOn(value) {
  return !/^(|0|false|no|off)$/i.test(value ?? "");
}

/**
 * Map `(process.platform, process.arch)` to a `hipc` release target triple.
 * @param {string} platform
 * @param {string} arch
 * @returns {string}
 */
export function resolvePlatformTarget(platform = process.platform, arch = process.arch) {
  if (platform === "darwin" && arch === "arm64") return "aarch64-apple-darwin";
  if (platform === "darwin" && arch === "x64") return "x86_64-apple-darwin";
  if (platform === "linux" && arch === "x64") return "x86_64-unknown-linux-musl";
  if (platform === "linux" && arch === "arm64") return "aarch64-unknown-linux-musl";
  throw new Error(
    `unsupported platform ${platform}/${arch}; hipc supports macOS (arm64, x64) and Linux (x64, arm64)`
  );
}

/**
 * Parse a `SHA256SUMS` document into a map of `filename -> lowercase sha256 hex`.
 * Rejects path separators and malformed digests.
 * @param {string} text
 * @returns {Map<string, string>}
 */
export function parseSha256Sums(text) {
  const out = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = /^([0-9a-fA-F]{64})\s+\*?([A-Za-z0-9._-]+)$/.exec(line);
    if (!m) {
      throw new Error(`malformed line in SHA256SUMS: ${line}`);
    }
    const [, digest, filename] = m;
    if (filename === "." || filename === ".." || filename.includes("/")) {
      throw new Error(`unsafe filename in SHA256SUMS: ${filename}`);
    }
    out.set(filename, digest.toLowerCase());
  }
  return out;
}

/**
 * Compute SHA-256 of a local file and compare against expected lowercase hex digest.
 * @param {string} filePath
 * @param {string} expectedHex
 */
export function verifySha256File(filePath, expectedHex) {
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
    throw new Error(`invalid expected SHA-256 digest: ${expectedHex}`);
  }
  const actual = createHash("sha256").update(readFileSync(filePath)).digest("hex");
  if (actual !== expectedHex) {
    throw new Error(
      `SHA-256 mismatch for ${path.basename(filePath)}: expected ${expectedHex}, got ${actual}`
    );
  }
}

/**
 * Verify file and parent-directory ownership & non-group/world-writable permissions on POSIX.
 * @param {string} resolvedPath
 */
export function assertSafeExecutablePermissions(resolvedPath) {
  if (process.platform === "win32") return;
  const uid = typeof process.geteuid === "function" ? process.geteuid() : null;
  const st = statSync(resolvedPath);
  if (!st.isFile()) {
    throw new Error(`hipc candidate is not a regular file: ${resolvedPath}`);
  }
  if ((st.mode & 0o002) !== 0) {
    throw new Error(`refusing world-writable hipc binary: ${resolvedPath}`);
  }
  if (uid !== null && uid !== 0 && st.uid !== 0 && st.uid !== uid) {
    throw new Error(`refusing hipc binary owned by untrusted uid ${st.uid}: ${resolvedPath}`);
  }
  const parentDir = path.dirname(resolvedPath);
  const pst = statSync(parentDir);
  if ((pst.mode & 0o002) !== 0) {
    throw new Error(
      `refusing hipc binary in world-writable directory: ${parentDir}`
    );
  }
  if (uid !== null && uid !== 0 && pst.uid !== 0 && pst.uid !== uid) {
    throw new Error(
      `refusing hipc binary in directory owned by untrusted uid ${pst.uid}: ${parentDir}`
    );
  }
}

/**
 * Validate a candidate `hipc` binary, stage an immutable private copy in a `0700` temp dir
 * when `stageCopy` is true (closing any pathname TOCTOU gap between probe and spawn),
 * and verify `--version >= minVersion`.
 * @param {string} binPath
 * @param {string} minVersion
 * @param {{ stageCopy?: boolean }} opts
 * @returns {{ path: string, version: string, cleanupDir: string | null } | null}
 */
export function probeHipcBinary(binPath, minVersion = MIN_HIPC_VERSION, opts = {}) {
  let cleanupDir = null;
  try {
    if (!existsSync(binPath)) return null;
    const real = realpathSync(binPath);
    assertSafeExecutablePermissions(real);

    let targetPath = real;
    if (opts.stageCopy) {
      cleanupDir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-exec-"));
      chmodSync(cleanupDir, 0o700);
      targetPath = path.join(cleanupDir, "hipc");
      copyFileSync(real, targetPath);
      chmodSync(targetPath, 0o700);
    }

    const stdout = execFileSync(targetPath, ["--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
    }).trim();
    const parsed = parseSemver(stdout);
    if (!parsed) {
      if (cleanupDir) rmSync(cleanupDir, { recursive: true, force: true });
      return null;
    }
    const normalized = parsed.join(".");
    if (compareSemver(normalized, minVersion) < 0) {
      if (cleanupDir) rmSync(cleanupDir, { recursive: true, force: true });
      return null;
    }
    return { path: targetPath, version: normalized, cleanupDir };
  } catch (err) {
    if (cleanupDir) rmSync(cleanupDir, { recursive: true, force: true });
    if (err instanceof Error && err.message.startsWith("refusing ")) {
      throw err;
    }
    return null;
  }
}

/**
 * Locate an installed `hipc` binary meeting `minVersion`.
 * If `env.HIPC_BIN` is explicitly set, fails closed when that path is missing or too old.
 * @param {{ env?: NodeJS.ProcessEnv, homeDir?: string, minVersion?: string, stageCopy?: boolean }} opts
 * @returns {{ path: string, version: string, cleanupDir: string | null } | null}
 */
export function findInstalledHipc(opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? os.homedir();
  const minVersion = opts.minVersion ?? MIN_HIPC_VERSION;
  const stageCopy = opts.stageCopy ?? false;

  if (env.HIPC_BIN) {
    const probed = probeHipcBinary(env.HIPC_BIN, minVersion, { stageCopy });
    if (!probed) {
      throw new Error(
        `HIPC_BIN (${env.HIPC_BIN}) is missing, not executable, or older than hipc ${minVersion}`
      );
    }
    return probed;
  }

  const candidates = [];
  for (const dir of (env.PATH ?? "").split(path.delimiter)) {
    if (dir) candidates.push(path.join(dir, "hipc"));
  }
  candidates.push(
    path.join(homeDir, ".local", "bin", "hipc"),
    path.join(homeDir, ".cache", "hippius", "bin", "hipc"),
    "/opt/homebrew/bin/hipc",
    "/usr/local/bin/hipc"
  );

  const seen = new Set();
  for (const candidate of candidates) {
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    try {
      const probed = probeHipcBinary(candidate, minVersion, { stageCopy });
      if (probed) return probed;
    } catch (err) {
      // Skip untrusted PATH entries when scanning PATH, except inside user's own cache/local dir.
      if (
        candidate.startsWith(path.join(homeDir, ".cache", "hippius")) ||
        candidate.startsWith(path.join(homeDir, ".local", "bin"))
      ) {
        throw err;
      }
    }
  }
  return null;
}

/**
 * Download an HTTPS URL to `destFile` using `stream/promises` `pipeline`,
 * enforcing TLS 1.2+, an explicit host allowlist, total byte cap, wall-clock deadline,
 * and `res.complete` truncation check.
 * @param {string} urlStr
 * @param {string} destFile
 * @param {{ maxBytes?: number, timeoutMs?: number, maxRedirects?: number }} opts
 * @returns {Promise<string>}
 */
export function downloadHttps(urlStr, destFile, opts = {}) {
  const maxBytes = opts.maxBytes ?? MAX_TARBALL_BYTES;
  const timeoutMs = opts.timeoutMs ?? 90_000;
  const maxRedirects = opts.maxRedirects ?? 5;

  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "https:") {
      reject(new Error(`refusing non-HTTPS download URL: ${urlStr}`));
      return;
    }
    if (!ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname)) {
      reject(new Error(`refusing untrusted download host: ${parsed.hostname}`));
      return;
    }

    let settled = false;
    const finishErr = (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(wallTimer);
        reject(err);
      }
    };
    const finishOk = (val) => {
      if (!settled) {
        settled = true;
        clearTimeout(wallTimer);
        resolve(val);
      }
    };

    const req = https.get(
      parsed,
      {
        minVersion: "TLSv1.2",
        headers: { "User-Agent": "@hippius/mcp" },
      },
      (res) => {
        const code = res.statusCode ?? 0;
        if (code >= 300 && code < 400 && res.headers.location) {
          res.resume();
          if (maxRedirects <= 0) {
            finishErr(new Error(`too many redirects fetching ${urlStr}`));
            return;
          }
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed).toString();
          } catch (e) {
            finishErr(e);
            return;
          }
          clearTimeout(wallTimer);
          settled = true;
          downloadHttps(nextUrl, destFile, {
            maxBytes,
            timeoutMs,
            maxRedirects: maxRedirects - 1,
          }).then(resolve, reject);
          return;
        }
        if (code !== 200) {
          res.resume();
          finishErr(new Error(`HTTP ${code} fetching ${urlStr}`));
          return;
        }

        let seenBytes = 0;
        const limiter = new Transform({
          transform(chunk, _enc, cb) {
            seenBytes += chunk.length;
            if (seenBytes > maxBytes) {
              cb(new Error(`download exceeded ${maxBytes} bytes: ${urlStr}`));
              return;
            }
            cb(null, chunk);
          },
        });
        const out = createWriteStream(destFile, { mode: 0o600 });
        pipeline(res, limiter, out)
          .then(() => {
            if (!res.complete) {
              finishErr(new Error(`truncated HTTP response fetching ${urlStr}`));
              return;
            }
            finishOk(urlStr);
          })
          .catch(finishErr);
      }
    );

    const wallTimer = setTimeout(() => {
      req.destroy(new Error(`wall-clock timeout (${timeoutMs}ms) fetching ${urlStr}`));
    }, timeoutMs);
    req.on("error", finishErr);
  });
}

/**
 * Bootstrap `hipc` from official signed GitHub Releases into `~/.cache/hippius/bin/hipc`.
 * Defaults to `PINNED_HIPC_VERSION` (`0.28.0`) and enforces either the compiled-in
 * `PINNED_TARBALL_SHA256[target]` digest or Sigstore `cosign >= 3` verification
 * (failing closed if neither is available unless `HIPC_INSTALL_SKIP_SIGNATURE=1` is set).
 * All log lines go strictly to `stderr` so `stdout` stays clean for MCP JSON-RPC frames.
 * @param {{ env?: NodeJS.ProcessEnv, homeDir?: string, minVersion?: string, pinnedShas?: Record<string, string> }} opts
 * @returns {Promise<{ path: string, version: string, cleanupDir: string | null }>}
 */
export async function bootstrapHipc(opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? os.homedir();
  const minVersion = opts.minVersion ?? MIN_HIPC_VERSION;
  const pinnedShas = opts.pinnedShas ?? PINNED_TARBALL_SHA256;

  if (env.HIPPIUS_MCP_NO_BOOTSTRAP === "1") {
    throw new Error(
      `hipc >= ${minVersion} not found and HIPPIUS_MCP_NO_BOOTSTRAP=1 is set; install via 'pip install -U hippius' or 'brew install thenervelab/tap/hipc'`
    );
  }

  const target = resolvePlatformTarget();
  const requestedRaw = env.HIPPIUS_MCP_HIPC_VERSION?.trim() || PINNED_HIPC_VERSION;
  const parsedVer = parseSemver(requestedRaw);
  if (!parsedVer) {
    throw new Error(`invalid hipc version: ${requestedRaw}`);
  }
  const normalizedVer = parsedVer.join(".");
  if (compareSemver(normalizedVer, minVersion) < 0) {
    throw new Error(`requested hipc ${normalizedVer} is older than required ${minVersion}`);
  }
  const tag = `v${normalizedVer}`;
  const pinnedDigest =
    normalizedVer === PINNED_HIPC_VERSION && /^[0-9a-f]{64}$/.test(pinnedShas[target] ?? "")
      ? pinnedShas[target]
      : null;

  const cacheRoot = path.join(homeDir, ".cache", "hippius");
  const cacheBinDir = path.join(cacheRoot, "bin");
  mkdirSync(cacheBinDir, { recursive: true, mode: 0o700 });
  chmodSync(cacheRoot, 0o700);
  chmodSync(cacheBinDir, 0o700);

  const tmpDir = mkdtempSync(path.join(cacheBinDir, ".bootstrap-"));
  chmodSync(tmpDir, 0o700);
  try {
    const tarballName = `hipc-${target}.tar.gz`;
    const baseUrl = `https://github.com/${CLI_REPO}/releases/download/${tag}`;
    const sumsPath = path.join(tmpDir, "SHA256SUMS");
    const bundlePath = path.join(tmpDir, "SHA256SUMS.sigstore.json");
    const tarballPath = path.join(tmpDir, tarballName);

    process.stderr.write(`[hippius-mcp] bootstrapping hipc ${tag} (${target})...\n`);
    await downloadHttps(`${baseUrl}/SHA256SUMS`, sumsPath, { maxBytes: MAX_METADATA_BYTES });
    await downloadHttps(`${baseUrl}/${tarballName}`, tarballPath, { maxBytes: MAX_TARBALL_BYTES });

    const requireCosign =
      isTurnedOn(env.HIPC_INSTALL_REQUIRE_COSIGN) || isTurnedOn(env.HIPC_INSTALL_REQUIRE_SIGNATURE);
    const skipSignature = env.HIPC_INSTALL_SKIP_SIGNATURE === "1";
    if (requireCosign && skipSignature) {
      throw new Error(
        "HIPC_INSTALL_REQUIRE_COSIGN=1 and HIPC_INSTALL_SKIP_SIGNATURE=1 cannot both be set"
      );
    }

    let hasCosign = false;
    if (!skipSignature) {
      try {
        const cosignOut = execFileSync("cosign", ["version"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          timeout: 5000,
        });
        hasCosign = true;
        const cm = /v?([0-9]+)\.[0-9]+\.[0-9]+/.exec(cosignOut);
        if (cm && Number(cm[1]) < 3) {
          throw new Error(
            `cosign >= 3.0 is required to verify Sigstore bundles (found ${cm[0]})`
          );
        }
      } catch (err) {
        if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") {
          hasCosign = false;
        } else {
          throw err;
        }
      }
    }

    if (!skipSignature && hasCosign) {
      await downloadHttps(`${baseUrl}/SHA256SUMS.sigstore.json`, bundlePath, {
        maxBytes: MAX_METADATA_BYTES,
      });
      execFileSync(
        "cosign",
        [
          "verify-blob",
          sumsPath,
          "--bundle",
          bundlePath,
          "--certificate-identity",
          `https://github.com/${CLI_REPO}/.github/workflows/release.yml@refs/tags/${tag}`,
          "--certificate-oidc-issuer",
          "https://token.actions.githubusercontent.com",
        ],
        { stdio: ["ignore", "ignore", "pipe"], timeout: 15_000 }
      );
    } else if (requireCosign) {
      throw new Error("HIPC_INSTALL_REQUIRE_COSIGN=1 requires cosign >= 3.0 on PATH");
    } else if (!pinnedDigest && !skipSignature) {
      process.stderr.write(
        `[hippius-mcp] warning: cosign >= 3.0 not found on PATH; verifying ${tag} SHA256SUMS over HTTPS (set HIPC_INSTALL_REQUIRE_COSIGN=1 to require Sigstore)\n`
      );
    }

    const sums = parseSha256Sums(readFileSync(sumsPath, "utf8"));
    const expectedHash = sums.get(tarballName);
    if (!expectedHash) {
      throw new Error(`${tarballName} not found in ${tag} SHA256SUMS`);
    }
    if (pinnedDigest && expectedHash !== pinnedDigest) {
      throw new Error(
        `SHA256SUMS digest for ${tarballName} (${expectedHash}) does not match compiled-in pinned digest (${pinnedDigest})`
      );
    }
    verifySha256File(tarballPath, pinnedDigest ?? expectedHash);

    const extractDir = path.join(tmpDir, "extract");
    mkdirSync(extractDir, { mode: 0o700 });
    execFileSync("tar", ["-xzf", tarballPath, "-C", extractDir, "--no-same-owner", "hipc"], {
      stdio: ["ignore", "ignore", "pipe"],
      timeout: 15_000,
    });

    const extractedBin = path.join(extractDir, "hipc");
    const lst = lstatSync(extractedBin);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.nlink !== 1) {
      throw new Error("extracted hipc archive member is not a standalone regular file");
    }
    chmodSync(extractedBin, 0o700);

    const finalBin = path.join(cacheBinDir, `hipc-${normalizedVer}`);
    const activeBin = path.join(cacheBinDir, "hipc");
    renameSync(extractedBin, finalBin);
    const stageActive = path.join(tmpDir, "hipc-active");
    copyFileSync(finalBin, stageActive);
    chmodSync(stageActive, 0o700);
    renameSync(stageActive, activeBin);

    const probed = probeHipcBinary(activeBin, minVersion, { stageCopy: true });
    if (!probed) {
      throw new Error(`downloaded hipc ${tag} failed --version verification`);
    }
    return probed;
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Convert a POSIX signal name into its conventional shell exit status (`128 + signum`).
 * @param {NodeJS.Signals} signal
 * @returns {number}
 */
export function signalToExitCode(signal) {
  const num = os.constants.signals[signal];
  return typeof num === "number" ? 128 + num : 128;
}

/**
 * Resolve or bootstrap `hipc`, then launch an isolated private copy of `hipc mcp`
 * inheriting stdio pipes cleanly.
 * @param {string[]} extraArgs
 * @returns {Promise<number>}
 */
export async function runMcp(extraArgs = process.argv.slice(2)) {
  let resolved = findInstalledHipc({ stageCopy: true });
  if (!resolved) {
    resolved = await bootstrapHipc();
  }

  return new Promise((resolve, reject) => {
    let childExited = false;
    const cleanup = () => {
      if (resolved?.cleanupDir) {
        rmSync(resolved.cleanupDir, { recursive: true, force: true });
      }
    };

    const child = spawn(resolved.path, ["mcp", ...extraArgs], {
      stdio: "inherit",
      env: process.env,
    });
    const forwardSignal = (sig) => {
      if (!childExited) {
        try {
          child.kill(sig);
        } catch {
          // Child already terminated.
        }
      }
    };
    process.on("SIGINT", forwardSignal);
    process.on("SIGTERM", forwardSignal);
    child.on("error", (err) => {
      childExited = true;
      process.off("SIGINT", forwardSignal);
      process.off("SIGTERM", forwardSignal);
      cleanup();
      reject(err);
    });
    child.on("exit", (code, signal) => {
      childExited = true;
      process.off("SIGINT", forwardSignal);
      process.off("SIGTERM", forwardSignal);
      cleanup();
      if (signal) {
        resolve(signalToExitCode(signal));
      } else {
        resolve(code ?? 1);
      }
    });
  });
}
