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

/**
 * Oldest CLI the launcher accepts. `mcp` first shipped in 0.28.0, where the binary still had
 * its old name, so every native CLI called `hippius` passes; the check is what rejects the
 * unrelated `hippius` script of the retired IPFS Python SDK (PyPI `hippius` 0.2.x).
 */
export const MIN_CLI_VERSION = "0.29.0";

/**
 * CLI release the launcher downloads when no `hippius` is installed. While it is `null`,
 * `bootstrapCli` refuses to download.
 *
 * To move the pin, in one commit: set this to the new version, fill all four
 * `PINNED_TARBALL_SHA256` entries from that release's `SHA256SUMS` (after checking its
 * Sigstore bundle), and set the `server.json` PyPI version to match. The "release pin" test
 * fails on a partial update.
 * @type {string | null}
 */
export const PINNED_CLI_VERSION = "0.33.0";

/** Binary name, release tarball prefix and tar member name, kept in one place. */
export const CLI_BIN_NAME = "hippius";
export const CLI_REPO = "thenervelab/hippius-cli";
export const MAX_TARBALL_BYTES = 64 * 1024 * 1024;
export const MAX_METADATA_BYTES = 256 * 1024;

/**
 * Compiled-in SHA-256 digests of the `PINNED_CLI_VERSION` release tarballs, keyed by target
 * triple and taken from that release's Sigstore-verified `SHA256SUMS`. `bootstrapCli` enforces
 * them independently of `cosign`, and refuses to download the pinned version on a target that
 * has no digest here. Digests of the old `hipc-<target>.tar.gz` tarballs do not apply.
 * @type {Record<string, string>}
 */
export const PINNED_TARBALL_SHA256 = {
  "aarch64-apple-darwin": "5882297266251af53ae8e570f3f956f0d0a35c5549dce2df02745b78a97ff687",
  "aarch64-unknown-linux-musl": "58ae0c7c836b75a065c288173ac383ba410fa2f68a6591f00964d434a4d78038",
  "x86_64-apple-darwin": "4f1d9f3e9f52ca3cafa707a9a15b16643de2eb6a6bb92951c2eedcafd261f130",
  "x86_64-unknown-linux-musl": "e639f98f3743f091979263c00c06c5c7860fb594b1b4566ce38aad69538284ed",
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
  const trimmed = raw.trim().replace(/^hippius\s+/i, "").replace(/^v/, "");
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
 * Map `(process.platform, process.arch)` to a `hippius` release target triple.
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
    `unsupported platform ${platform}/${arch}; hippius supports macOS (arm64, x64) and Linux (x64, arm64)`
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
    throw new Error(`hippius candidate is not a regular file: ${resolvedPath}`);
  }
  if ((st.mode & 0o002) !== 0) {
    throw new Error(`refusing world-writable hippius binary: ${resolvedPath}`);
  }
  if (uid !== null && uid !== 0 && st.uid !== 0 && st.uid !== uid) {
    throw new Error(`refusing hippius binary owned by untrusted uid ${st.uid}: ${resolvedPath}`);
  }
  const parentDir = path.dirname(resolvedPath);
  const pst = statSync(parentDir);
  if ((pst.mode & 0o002) !== 0) {
    throw new Error(
      `refusing hippius binary in world-writable directory: ${parentDir}`
    );
  }
  if (uid !== null && uid !== 0 && pst.uid !== 0 && pst.uid !== uid) {
    throw new Error(
      `refusing hippius binary in directory owned by untrusted uid ${pst.uid}: ${parentDir}`
    );
  }
}

/**
 * Validate a candidate `hippius` binary, stage an immutable private copy in a `0700` temp dir
 * when `stageCopy` is true (closing any pathname TOCTOU gap between probe and spawn),
 * and verify `--version >= minVersion`.
 * @param {string} binPath
 * @param {string} minVersion
 * @param {{ stageCopy?: boolean }} opts
 * @returns {{ path: string, version: string, cleanupDir: string | null } | null}
 */
export function probeCliBinary(binPath, minVersion = MIN_CLI_VERSION, opts = {}) {
  let cleanupDir = null;
  try {
    if (!existsSync(binPath)) return null;
    const real = realpathSync(binPath);
    assertSafeExecutablePermissions(real);

    let targetPath = real;
    if (opts.stageCopy) {
      cleanupDir = mkdtempSync(path.join(os.tmpdir(), "hippius-mcp-exec-"));
      chmodSync(cleanupDir, 0o700);
      targetPath = path.join(cleanupDir, CLI_BIN_NAME);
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
 * Locate an installed `hippius` binary meeting `minVersion`.
 * If `env.HIPPIUS_BIN` is explicitly set, fails closed when that path is missing or too old.
 * @param {{ env?: NodeJS.ProcessEnv, homeDir?: string, minVersion?: string, stageCopy?: boolean }} opts
 * @returns {{ path: string, version: string, cleanupDir: string | null } | null}
 */
export function findInstalledCli(opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? os.homedir();
  const minVersion = opts.minVersion ?? MIN_CLI_VERSION;
  const stageCopy = opts.stageCopy ?? false;

  if (env.HIPPIUS_BIN) {
    const probed = probeCliBinary(env.HIPPIUS_BIN, minVersion, { stageCopy });
    if (!probed) {
      throw new Error(
        `HIPPIUS_BIN (${env.HIPPIUS_BIN}) is missing, not executable, or older than hippius ${minVersion}`
      );
    }
    return probed;
  }

  const candidates = [];
  for (const dir of (env.PATH ?? "").split(path.delimiter)) {
    if (dir) candidates.push(path.join(dir, CLI_BIN_NAME));
  }
  candidates.push(
    path.join(homeDir, ".local", "bin", CLI_BIN_NAME),
    path.join(homeDir, ".cache", "hippius", "bin", CLI_BIN_NAME),
    "/opt/homebrew/bin/hippius",
    "/usr/local/bin/hippius"
  );

  const seen = new Set();
  for (const candidate of candidates) {
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    try {
      const probed = probeCliBinary(candidate, minVersion, { stageCopy });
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
 * How to get a `hippius` binary, for error messages.
 * @param {string} minVersion
 * @param {string | null} pinnedVersion
 * @returns {string}
 */
function installHint(minVersion, pinnedVersion) {
  if (pinnedVersion === null) {
    return (
      "run 'uvx --from hippius hippius mcp', or install hippius ('pip install -U hippius') " +
      "and put it on PATH or set HIPPIUS_BIN"
    );
  }
  return (
    `install hippius >= ${minVersion} yourself ('pip install -U hippius' or ` +
    "'brew install thenervelab/tap/hippius') " +
    "and put it on PATH or set HIPPIUS_BIN, or run 'uvx --from hippius hippius mcp'"
  );
}

/**
 * Download an HTTPS URL to `destFile` using `stream/promises` `pipeline`,
 * enforcing TLS 1.2+, an explicit host allowlist, total byte cap, wall-clock deadline,
 * and `res.complete` truncation check. Every redirect hop is checked against the same scheme
 * and host rules. `httpsGet` and `allowedHosts` exist for tests; callers leave them unset.
 * @param {string} urlStr
 * @param {string} destFile
 * @param {{ maxBytes?: number, timeoutMs?: number, maxRedirects?: number, httpsGet?: typeof https.get, allowedHosts?: ReadonlySet<string> }} opts
 * @returns {Promise<string>}
 */
export function downloadHttps(urlStr, destFile, opts = {}) {
  const maxBytes = opts.maxBytes ?? MAX_TARBALL_BYTES;
  const timeoutMs = opts.timeoutMs ?? 90_000;
  const maxRedirects = opts.maxRedirects ?? 5;
  const httpsGet = opts.httpsGet ?? https.get;
  const allowedHosts = opts.allowedHosts ?? ALLOWED_DOWNLOAD_HOSTS;

  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "https:") {
      reject(new Error(`refusing non-HTTPS download URL: ${urlStr}`));
      return;
    }
    if (!allowedHosts.has(parsed.hostname)) {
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

    const req = httpsGet(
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
            httpsGet,
            allowedHosts,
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
 * Bootstrap `hippius` from official signed GitHub Releases into `~/.cache/hippius/bin/hippius`.
 * Defaults to `PINNED_CLI_VERSION` and always enforces its compiled-in
 * `PINNED_TARBALL_SHA256[target]` digest. Fails closed, before any network or disk access,
 * when no release is pinned or the pinned release has no digest for this target; no
 * environment variable bypasses that. The Sigstore bundle is checked as well when
 * `cosign >= 3` is on PATH. Another version, named explicitly in `HIPPIUS_MCP_CLI_VERSION`,
 * has no compiled-in digest: it is checked with `cosign`, or against the HTTPS `SHA256SUMS`
 * with a warning when `cosign` is absent (`HIPPIUS_INSTALL_REQUIRE_COSIGN=1` refuses that).
 * All log lines go strictly to `stderr` so `stdout` stays clean for MCP JSON-RPC frames.
 * @param {{ env?: NodeJS.ProcessEnv, homeDir?: string, minVersion?: string, pinnedVersion?: string | null, pinnedShas?: Record<string, string>, download?: typeof downloadHttps }} opts
 * @returns {Promise<{ path: string, version: string, cleanupDir: string | null }>}
 */
export async function bootstrapCli(opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? os.homedir();
  const minVersion = opts.minVersion ?? MIN_CLI_VERSION;
  const pinnedVersion = opts.pinnedVersion === undefined ? PINNED_CLI_VERSION : opts.pinnedVersion;
  const pinnedShas = opts.pinnedShas ?? PINNED_TARBALL_SHA256;
  const download = opts.download ?? downloadHttps;

  if (env.HIPPIUS_MCP_NO_BOOTSTRAP === "1") {
    throw new Error(
      `hippius >= ${minVersion} not found and HIPPIUS_MCP_NO_BOOTSTRAP=1 is set; ${installHint(minVersion, pinnedVersion)}`
    );
  }

  const target = resolvePlatformTarget();
  const requestedRaw = env.HIPPIUS_MCP_CLI_VERSION?.trim() || pinnedVersion;
  if (!requestedRaw) {
    throw new Error(
      `hippius >= ${minVersion} not found, and this launcher has no release to download; ${installHint(minVersion, pinnedVersion)}`
    );
  }
  const parsedVer = parseSemver(requestedRaw);
  if (!parsedVer) {
    throw new Error(`invalid hippius version: ${requestedRaw}`);
  }
  const normalizedVer = parsedVer.join(".");
  if (compareSemver(normalizedVer, minVersion) < 0) {
    throw new Error(`requested hippius ${normalizedVer} is older than required ${minVersion}`);
  }
  const tag = `v${normalizedVer}`;
  let pinnedDigest = null;
  if (normalizedVer === pinnedVersion) {
    if (!/^[0-9a-f]{64}$/.test(pinnedShas[target] ?? "")) {
      throw new Error(
        `refusing to download hippius ${tag}: this launcher has no pinned SHA-256 digest for ${target}; ${installHint(minVersion, pinnedVersion)}`
      );
    }
    pinnedDigest = pinnedShas[target];
  }

  const cacheRoot = path.join(homeDir, ".cache", "hippius");
  const cacheBinDir = path.join(cacheRoot, "bin");
  mkdirSync(cacheBinDir, { recursive: true, mode: 0o700 });
  chmodSync(cacheRoot, 0o700);
  chmodSync(cacheBinDir, 0o700);

  const tmpDir = mkdtempSync(path.join(cacheBinDir, ".bootstrap-"));
  chmodSync(tmpDir, 0o700);
  try {
    const tarballName = `${CLI_BIN_NAME}-${target}.tar.gz`;
    const baseUrl = `https://github.com/${CLI_REPO}/releases/download/${tag}`;
    const sumsPath = path.join(tmpDir, "SHA256SUMS");
    const bundlePath = path.join(tmpDir, "SHA256SUMS.sigstore.json");
    const tarballPath = path.join(tmpDir, tarballName);

    process.stderr.write(`[hippius-mcp] bootstrapping hippius ${tag} (${target})...\n`);
    await download(`${baseUrl}/SHA256SUMS`, sumsPath, { maxBytes: MAX_METADATA_BYTES });
    await download(`${baseUrl}/${tarballName}`, tarballPath, { maxBytes: MAX_TARBALL_BYTES });

    const requireCosign =
      isTurnedOn(env.HIPPIUS_INSTALL_REQUIRE_COSIGN) || isTurnedOn(env.HIPPIUS_INSTALL_REQUIRE_SIGNATURE);
    const skipSignature = env.HIPPIUS_INSTALL_SKIP_SIGNATURE === "1";
    if (requireCosign && skipSignature) {
      throw new Error(
        "HIPPIUS_INSTALL_REQUIRE_COSIGN=1 and HIPPIUS_INSTALL_SKIP_SIGNATURE=1 cannot both be set"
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
      await download(`${baseUrl}/SHA256SUMS.sigstore.json`, bundlePath, {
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
      throw new Error("HIPPIUS_INSTALL_REQUIRE_COSIGN=1 requires cosign >= 3.0 on PATH");
    } else if (!pinnedDigest && !skipSignature) {
      process.stderr.write(
        `[hippius-mcp] warning: cosign >= 3.0 not found on PATH; verifying ${tag} SHA256SUMS over HTTPS (set HIPPIUS_INSTALL_REQUIRE_COSIGN=1 to require Sigstore)\n`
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
    execFileSync("tar", ["-xzf", tarballPath, "-C", extractDir, "--no-same-owner", CLI_BIN_NAME], {
      stdio: ["ignore", "ignore", "pipe"],
      timeout: 15_000,
    });

    const extractedBin = path.join(extractDir, CLI_BIN_NAME);
    const lst = lstatSync(extractedBin);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.nlink !== 1) {
      throw new Error("extracted hippius archive member is not a standalone regular file");
    }
    chmodSync(extractedBin, 0o700);

    const finalBin = path.join(cacheBinDir, `${CLI_BIN_NAME}-${normalizedVer}`);
    const activeBin = path.join(cacheBinDir, CLI_BIN_NAME);
    renameSync(extractedBin, finalBin);
    const stageActive = path.join(tmpDir, `${CLI_BIN_NAME}-active`);
    copyFileSync(finalBin, stageActive);
    chmodSync(stageActive, 0o700);
    renameSync(stageActive, activeBin);

    const probed = probeCliBinary(activeBin, minVersion, { stageCopy: true });
    if (!probed) {
      throw new Error(`downloaded hippius ${tag} failed --version verification`);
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
 * Resolve or bootstrap `hippius`, then launch an isolated private copy of `hippius mcp`
 * inheriting stdio pipes cleanly.
 * @param {string[]} extraArgs
 * @returns {Promise<number>}
 */
export async function runMcp(extraArgs = process.argv.slice(2)) {
  let resolved = findInstalledCli({ stageCopy: true });
  if (!resolved) {
    resolved = await bootstrapCli();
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
