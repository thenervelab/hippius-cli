import { execFile } from "node:child_process";
import { accessSync, constants as fsConstants, rmSync, statSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const SANDBOX_ID_RE = /^sbx_[A-Za-z0-9_-]{1,60}$/;
const JOB_ID_RE = /^job_[A-Za-z0-9_-]{1,60}$/;

function validateSandboxId(sandboxId) {
  if (typeof sandboxId !== "string" || !SANDBOX_ID_RE.test(sandboxId)) {
    throw new TypeError(
      "invalid `sandboxId`: expected `sbx_` followed by 1..60 ASCII letters, digits, `_`, or `-`",
    );
  }
  return sandboxId;
}

function validateJobId(jobId) {
  if (typeof jobId !== "string" || !JOB_ID_RE.test(jobId)) {
    throw new TypeError(
      "invalid `jobId`: expected `job_` followed by 1..60 ASCII letters, digits, `_`, or `-`",
    );
  }
  return jobId;
}

function validateNonFlagString(val, fieldName, allowSpaces = false) {
  if (typeof val !== "string" || val.length === 0 || val.startsWith("-")) {
    throw new TypeError(
      `invalid \`${fieldName}\`: expected a non-empty string not starting with \`-\``,
    );
  }
  if (/[\x00\r\n]/.test(val) || (!allowSpaces && /\s/.test(val))) {
    throw new TypeError(
      `invalid \`${fieldName}\`: contains control or disallowed whitespace characters`,
    );
  }
  return val;
}

function validatePositiveInt(val, fieldName) {
  if (typeof val !== "number" || !Number.isInteger(val) || val <= 0) {
    throw new TypeError(`invalid \`${fieldName}\`: expected a positive integer`);
  }
  return val;
}

export class HippiusError extends Error {
  constructor(shape, exitCode, partialResult = null) {
    super(`[${shape.code}] ${shape.message}`);
    this.name = "HippiusError";
    this.code = shape.code;
    this.exitCode = exitCode;
    this.hint = shape.hint;
    this.httpStatus = shape.http_status;
    this.retryable = shape.retryable;
    this.sideEffects = shape.side_effects;
    this.details = shape.details;
    this.partialResult = partialResult;
  }
}

function isRecord(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function parsePartialStdout(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return trimmed;
  }
}

function parseHippiusError(stderr, exitCode, stdout = "") {
  const partialResult = parsePartialStdout(stdout);
  const lines = stderr.split(/\r?\n/).reverse();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) {
      continue;
    }
    try {
      const parsed = JSON.parse(trimmed);
      if (isRecord(parsed) && isRecord(parsed.error)) {
        const err = parsed.error;
        return new HippiusError(
          {
            code: typeof err.code === "string" ? err.code : "internal",
            message: typeof err.message === "string" ? err.message : "hippius command failed",
            hint: typeof err.hint === "string" ? err.hint : null,
            http_status: typeof err.http_status === "number" ? err.http_status : null,
            retryable: Boolean(err.retryable),
            side_effects: typeof err.side_effects === "string" ? err.side_effects : "none",
            details: err.details ?? null,
          },
          exitCode,
          partialResult,
        );
      }
    } catch {
      // Ignore non-JSON stderr line
    }
  }
  return new HippiusError(
    {
      code: "internal",
      message: stderr.trim() || `hippius exited with status ${String(exitCode)}`,
      hint: null,
      http_status: null,
      retryable: false,
      side_effects: "none",
      details: null,
    },
    exitCode,
    partialResult,
  );
}

const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];
// The private directories of the calls that run now. One listener per signal serves them all.
const heldDirs = new Set();

function onSignal(signal) {
  for (const dir of heldDirs) {
    rmSync(dir, { recursive: true, force: true });
    releasePrivateDir(dir);
  }
  // With no other listener the signal ends the process, as it would without this one.
  if (process.listenerCount(signal) === 0) {
    process.kill(process.pid, signal);
  }
}

function holdPrivateDir(dir) {
  if (heldDirs.size === 0) {
    // First, since a `once` listener that ran before is no longer counted.
    SIGNALS.forEach((name) => process.prependListener(name, onSignal));
  }
  heldDirs.add(dir);
}

function releasePrivateDir(dir) {
  if (heldDirs.delete(dir) && heldDirs.size === 0) {
    SIGNALS.forEach((name) => process.off(name, onSignal));
  }
}

// Runs `hippius sandbox create` or `exec` with the sandbox variables `sandboxEnv`, which go in a
// mode-0600 `--env-file` in a new private directory, removed once `hippius` ended or a
// signal ends this process, and never on argv.
async function runHippiusWithEnvFile(options, args, sandboxEnv) {
  const entries = Object.entries(sandboxEnv ?? {}).map(([key, value]) => [key, String(value)]);
  if (entries.length === 0) {
    return await runHippius(options, args);
  }
  // `mkdtemp` makes the directory with mode 0700.
  const privateDir = await mkdtemp(path.join(tmpdir(), "hippius-sandbox-"));
  holdPrivateDir(privateDir);
  try {
    const file = path.join(privateDir, "env.json");
    await writeFile(file, JSON.stringify(Object.fromEntries(entries)), { flag: "wx", mode: 0o600 });
    // After `sandbox create` or `sandbox exec`, before any `--`.
    return await runHippius(options, [...args.slice(0, 2), `--env-file=${file}`, ...args.slice(2)]);
  } finally {
    await rm(privateDir, { recursive: true, force: true });
    releasePrivateDir(privateDir);
  }
}

/**
 * Oldest `hippius` the SDK runs, as in the `@hippius/mcp` launcher. 0.29.0 is the first release
 * whose binary is called `hippius`; the check rejects the unrelated `hippius` script that the
 * retired IPFS Python SDK (PyPI `hippius` 0.2.x) installs, before any token or secret reaches it.
 */
export const MIN_CLI_VERSION = "0.29.0";

const CLI_VERSION_RE = /^hippius ([0-9]+)\.([0-9]+)\.([0-9]+)$/;

/**
 * The `hippius` executable is missing, unusable, or older than `MIN_CLI_VERSION`. Thrown before
 * the SDK runs any command with it, so no token or secret reached it.
 */
export class HippiusBinaryError extends Error {
  constructor(message) {
    super(message);
    this.name = "HippiusBinaryError";
  }
}

function parseCliVersion(text) {
  const m = CLI_VERSION_RE.exec(String(text).trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function versionAtLeast(version, minimum) {
  for (let i = 0; i < 3; i += 1) {
    if (version[i] !== minimum[i]) return version[i] > minimum[i];
  }
  return true;
}

function isExecutableFile(candidate) {
  try {
    accessSync(candidate, fsConstants.X_OK);
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function which(requested) {
  if (requested.includes("/") || requested.includes(path.sep)) {
    const abs = path.resolve(requested);
    return isExecutableFile(abs) ? abs : null;
  }
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, requested);
    if (isExecutableFile(candidate)) return candidate;
  }
  return null;
}

// Executables that passed the probe, keyed by path and file identity, so a replaced file is
// probed again.
const probedBins = new Set();

// Returns the path of a `hippius` that answers `--version` with MIN_CLI_VERSION or later. The probe
// runs with no `HIPPIUS_*` variable in its environment, so a rejected program never sees a token.
async function resolveHippiusBin(options) {
  let requested;
  let source;
  if (options.hippiusBin != null) {
    [requested, source] = [options.hippiusBin, "`hippiusBin`"];
  } else if (process.env.HIPPIUS_BIN) {
    [requested, source] = [process.env.HIPPIUS_BIN, "HIPPIUS_BIN"];
  } else {
    [requested, source] = ["hippius", "PATH"];
  }
  const resolved = which(String(requested));
  if (resolved === null) {
    throw new HippiusBinaryError(
      `hippius executable not found (${source}: ${requested}); install hippius >= ${MIN_CLI_VERSION} ` +
        "and put it on PATH, or set HIPPIUS_BIN to its path",
    );
  }
  let st;
  try {
    st = statSync(resolved);
  } catch (err) {
    throw new HippiusBinaryError(`cannot stat hippius executable ${resolved}: ${String(err)}`);
  }
  const key = [resolved, st.dev, st.ino, st.size, st.mtimeMs].join("\0");
  if (probedBins.has(key)) {
    return resolved;
  }

  const probeEnv = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("HIPPIUS_")),
  );
  const { failure, stdout } = await new Promise((resolve) => {
    execFile(
      resolved,
      ["--version"],
      { env: probeEnv, timeout: 10_000, maxBuffer: 64 * 1024 },
      (error, out) => resolve({ failure: error, stdout: String(out ?? "") }),
    );
  });
  const version = failure ? null : parseCliVersion(stdout);
  if (version === null || !versionAtLeast(version, MIN_CLI_VERSION.split(".").map(Number))) {
    const reported = stdout.trim().slice(0, 80) || String(failure?.message ?? "no output");
    throw new HippiusBinaryError(
      `refusing ${resolved} (${source}): \`--version\` reported ${JSON.stringify(reported)}, but the ` +
        `hippius CLI >= ${MIN_CLI_VERSION} is required (the PyPI \`hippius\` 0.2.x IPFS SDK installs an ` +
        "unrelated `hippius` script); install the CLI, or set HIPPIUS_BIN to it",
    );
  }
  probedBins.add(key);
  return resolved;
}

async function runHippius(options, args, extraEnv = undefined) {
  const bin = await resolveHippiusBin(options);
  const argv = ["--output", "json", "--no-input"];
  if (options.apiUrl) {
    argv.push(`--api-url=${options.apiUrl}`);
  }
  if (options.profile) {
    argv.push(`--profile=${options.profile}`);
  }
  if (options.account) {
    argv.push(`--account=${options.account}`);
  }
  if (options.project) {
    argv.push(`--project=${options.project}`);
  }
  if (options.requestTimeout !== undefined) {
    argv.push("--request-timeout", String(options.requestTimeout));
  }
  argv.push(...args);

  const env = { ...process.env };
  if (options.token !== undefined) {
    // Never pass tokens on argv where `ps` exposes them (hippius Tenet 8), and always bind
    // HIPPIUS_TOKEN_ORIGIN explicitly so an inherited HIPPIUS_API_URL/HIPPIUS_TOKEN_ORIGIN cannot
    // redirect the programmatic token to another host.
    env.HIPPIUS_TOKEN = options.token;
    env.HIPPIUS_TOKEN_ORIGIN = options.apiUrl ?? "https://api.hippius.com";
  }
  if (extraEnv) {
    Object.assign(env, extraEnv);
  }

  return await new Promise((resolve, reject) => {
    execFile(
      bin,
      argv,
      { env, maxBuffer: 64 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          const code = typeof error.code === "number" ? error.code : 1;
          reject(parseHippiusError(stderr, code, stdout));
          return;
        }
        const trimmed = stdout.trim();
        if (!trimmed) {
          resolve({});
          return;
        }
        try {
          resolve(JSON.parse(trimmed));
        } catch (parseErr) {
          reject(
            new HippiusError(
              {
                code: "internal",
                message: `failed to parse hippius JSON output: ${String(parseErr)}`,
                hint: null,
                http_status: null,
                retryable: false,
                side_effects: "none",
                details: null,
              },
              1,
            ),
          );
        }
      },
    );
  });
}

function normalizeCmd(cmd) {
  if (typeof cmd === "string") {
    if (!cmd.trim()) {
      throw new Error("cmd must not be empty");
    }
    return [cmd];
  }
  if (!Array.isArray(cmd) || cmd.length === 0 || !cmd[0]) {
    throw new Error("cmd must contain at least one non-empty executable argument");
  }
  return cmd.map((part) => String(part));
}

export class Sandbox {
  #doc;
  #options;

  constructor(data, options = {}) {
    if (!isRecord(data)) {
      throw new TypeError("sandbox document must be an object");
    }
    const resolvedId = validateSandboxId(data.sandbox_id || data.id);
    this.#doc = { ...data, sandbox_id: resolvedId };
    this.#options = options;
  }

  get sandboxId() {
    return this.#doc.sandbox_id;
  }

  get vmId() {
    return typeof this.#doc.vm_id === "string" ? this.#doc.vm_id : null;
  }

  get status() {
    return typeof this.#doc.status === "string" ? this.#doc.status : null;
  }

  get template() {
    return typeof this.#doc.template === "string" ? this.#doc.template : null;
  }

  get flavor() {
    const val = this.#doc.flavor ?? this.#doc.size;
    return typeof val === "string" ? val : null;
  }

  get expiresAt() {
    return typeof this.#doc.expires_at === "string" ? this.#doc.expires_at : null;
  }

  get persistent() {
    return Boolean(this.#doc.persistent);
  }

  get pausedAt() {
    return typeof this.#doc.paused_at === "string" ? this.#doc.paused_at : null;
  }

  get convertedVmId() {
    return typeof this.#doc.converted_vm_id === "string" ? this.#doc.converted_vm_id : null;
  }

  get convertedAt() {
    return typeof this.#doc.converted_at === "string" ? this.#doc.converted_at : null;
  }

  get attestation() {
    return isRecord(this.#doc.attestation) ? this.#doc.attestation : null;
  }

  get data() {
    return { ...this.#doc };
  }

  async [Symbol.asyncDispose]() {
    try {
      await this.delete();
    } catch (err) {
      if (!(err instanceof HippiusError) || err.code !== "not_found") {
        throw err;
      }
    }
  }

  static async create(options = {}) {
    const args = ["sandbox", "create", "--yes"];
    const template = options.template ?? "python-3.12";
    const flavor = options.flavor ?? "small";
    if (template) {
      args.push(`--template=${template}`);
    }
    if (flavor) {
      args.push(`--flavor=${flavor}`);
    }
    if (options.region) {
      args.push(`--region=${options.region}`);
    }
    if (options.ttl !== undefined) {
      args.push("--ttl", String(options.ttl));
    }
    if (options.idempotencyKey) {
      args.push(`--idempotency-key=${options.idempotencyKey}`);
    }
    if (options.ownerKeyFile) {
      args.push(`--owner-key-file=${options.ownerKeyFile}`);
    }
    if (options.direct) {
      args.push("--direct");
    }
    if (options.persistent) {
      args.push("--persistent");
    }
    if (options.wait === false) {
      args.push("--no-wait");
    } else if (options.waitTimeout !== undefined) {
      args.push("--wait-timeout", String(options.waitTimeout));
    }
    const raw = await runHippiusWithEnvFile(options, args, options.env);
    return new Sandbox(raw, options);
  }

  static async get(sandboxId, options = {}) {
    const validId = validateSandboxId(sandboxId);
    const raw = await runHippius(options, ["sandbox", "get", "--", validId]);
    return new Sandbox(raw, options);
  }

  static async list(options = {}) {
    const args = ["sandbox", "list"];
    if (options.status) {
      args.push(`--status=${options.status}`);
    }
    if (options.limit !== undefined) {
      args.push("--limit", String(options.limit));
    }
    const raw = await runHippius(options, args);
    const items = isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
    return items
      .filter((item) => isRecord(item) && typeof item.sandbox_id === "string")
      .map((item) => new Sandbox(item, options));
  }

  static async verifyReceipt(receiptFile, options) {
    if (!options?.expectedOwnerPk) {
      throw new TypeError("verifyReceipt requires options.expectedOwnerPk");
    }
    const args = [
      "sandbox",
      "verify-receipt",
      `--receipt-file=${receiptFile}`,
      `--expected-owner-pk=${options.expectedOwnerPk}`,
    ];
    if (options.expectedMeasurement) {
      args.push(`--expected-measurement=${options.expectedMeasurement}`);
    }
    return await runHippius({ hippiusBin: options.hippiusBin }, args);
  }

  #workloadFlags() {
    const flags = [];
    if (this.#options.direct) {
      flags.push("--direct");
    }
    if (this.#options.ownerKeyFile) {
      flags.push(`--owner-key-file=${this.#options.ownerKeyFile}`);
    }
    return flags;
  }

  async refresh() {
    const raw = await runHippius(this.#options, ["sandbox", "get", "--", this.sandboxId]);
    if (isRecord(raw)) {
      this.#doc = { ...raw, sandbox_id: this.sandboxId };
    }
    return this;
  }

  async exec(cmd, options = {}) {
    const useShell = Boolean(options.shell) || typeof cmd === "string";
    const argvParts = normalizeCmd(cmd);
    const args = ["sandbox", "exec", this.sandboxId, ...this.#workloadFlags()];
    if (options.cwd) {
      args.push(`--cwd=${options.cwd}`);
    }
    if (options.timeout !== undefined) {
      args.push("--timeout", String(options.timeout));
    }
    if (useShell) {
      args.push("--shell");
    }
    if (options.receiptOut) {
      args.push(`--receipt-out=${options.receiptOut}`);
    }
    args.push("--", ...argvParts);
    try {
      return await runHippiusWithEnvFile(this.#options, args, options.env);
    } catch (err) {
      if (
        options.check === false &&
        err instanceof HippiusError &&
        isRecord(err.details) &&
        typeof err.details.stdout === "string"
      ) {
        return err.details;
      }
      throw err;
    }
  }

  async execDetach(cmd, options = {}) {
    const useShell = Boolean(options.shell) || typeof cmd === "string";
    const argvParts = normalizeCmd(cmd);
    const args = [
      "sandbox",
      "exec",
      this.sandboxId,
      "--detach",
      ...this.#workloadFlags(),
    ];
    if (options.cwd) {
      args.push(`--cwd=${options.cwd}`);
    }
    if (useShell) {
      args.push("--shell");
    }
    args.push("--", ...argvParts);
    return await runHippiusWithEnvFile(this.#options, args, options.env);
  }

  async jobs() {
    const raw = await runHippius(this.#options, [
      "sandbox",
      "jobs",
      "list",
      ...this.#workloadFlags(),
      "--",
      this.sandboxId,
    ]);
    return isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
  }

  async listJobs() {
    return await this.jobs();
  }

  async getJob(jobId) {
    const validJobId = validateJobId(jobId);
    return await runHippius(this.#options, [
      "sandbox",
      "jobs",
      "get",
      ...this.#workloadFlags(),
      "--",
      this.sandboxId,
      validJobId,
    ]);
  }

  async jobLogs(jobId, options = {}) {
    const validJobId = validateJobId(jobId);
    const args = ["sandbox", "jobs", "logs", ...this.#workloadFlags()];
    if (options.tail !== undefined) {
      args.push("--tail", String(options.tail));
    }
    if (options.stderr) {
      args.push("--stderr");
    }
    args.push("--", this.sandboxId, validJobId);
    return await runHippius(this.#options, args);
  }

  async killJob(jobId) {
    const validJobId = validateJobId(jobId);
    const raw = await runHippius(this.#options, [
      "sandbox",
      "jobs",
      "kill",
      "--yes",
      ...this.#workloadFlags(),
      "--",
      this.sandboxId,
      validJobId,
    ]);
    return isRecord(raw) ? raw : {};
  }

  async upload(localPath, remotePath, mode) {
    if (typeof localPath !== "string" || !localPath) {
      throw new TypeError("localPath must be a non-empty string");
    }
    if (typeof remotePath !== "string" || !remotePath) {
      throw new TypeError("remotePath must be a non-empty string");
    }
    const args = ["sandbox", "cp", ...this.#workloadFlags()];
    if (mode) {
      args.push("--mode", mode);
    }
    args.push("--", localPath, `${this.sandboxId}:${remotePath}`);
    return await runHippius(this.#options, args);
  }

  async download(remotePath, localPath) {
    if (typeof remotePath !== "string" || !remotePath) {
      throw new TypeError("remotePath must be a non-empty string");
    }
    if (typeof localPath !== "string" || !localPath) {
      throw new TypeError("localPath must be a non-empty string");
    }
    return await runHippius(this.#options, [
      "sandbox",
      "cp",
      ...this.#workloadFlags(),
      "--",
      `${this.sandboxId}:${remotePath}`,
      localPath,
    ]);
  }

  async listFiles(path = "/workspace") {
    const raw = await runHippius(this.#options, [
      "sandbox",
      "ls",
      ...this.#workloadFlags(),
      "--",
      this.sandboxId,
      path,
    ]);
    return isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
  }

  async removeFile(path) {
    const raw = await runHippius(this.#options, [
      "sandbox",
      "rm",
      "--yes",
      ...this.#workloadFlags(),
      "--",
      this.sandboxId,
      path,
    ]);
    return isRecord(raw) ? raw : {};
  }

  async extend(ttlSeconds) {
    const raw = await runHippius(this.#options, [
      "sandbox",
      "extend",
      "--ttl",
      String(ttlSeconds),
      "--yes",
      "--",
      this.sandboxId,
    ]);
    if (isRecord(raw)) {
      this.#doc = { ...this.#doc, ...raw, sandbox_id: this.sandboxId };
    }
    return this;
  }

  async stop(idempotencyKey) {
    const args = ["sandbox", "stop", "--yes"];
    if (idempotencyKey) {
      args.push(`--idempotency-key=${idempotencyKey}`);
    }
    args.push("--", this.sandboxId);
    const raw = await runHippius(this.#options, args);
    if (isRecord(raw)) {
      this.#doc = { ...this.#doc, ...raw, sandbox_id: this.sandboxId };
    }
    return this;
  }

  async start(options = {}) {
    const args = ["sandbox", "start", "--yes"];
    if (options.idempotencyKey) {
      args.push(`--idempotency-key=${options.idempotencyKey}`);
    }
    if (options.wait === false) {
      args.push("--no-wait");
    } else if (options.waitTimeout !== undefined) {
      args.push("--wait-timeout", String(options.waitTimeout));
    }
    args.push("--", this.sandboxId);
    const raw = await runHippius(this.#options, args);
    if (isRecord(raw)) {
      this.#doc = { ...this.#doc, ...raw, sandbox_id: this.sandboxId };
    }
    return this;
  }

  async convertToVm(options = {}) {
    if (!isRecord(options)) {
      throw new TypeError("`options` must be an object");
    }
    const args = ["sandbox", "convert-to-vm", "--yes", ...this.#workloadFlags()];
    if (options.name !== undefined) {
      args.push("--name", validateNonFlagString(options.name, "name", true));
    }
    if (options.flavor !== undefined) {
      args.push("--flavor", validateNonFlagString(options.flavor, "flavor", false));
    }
    if (options.sshKeyIds !== undefined) {
      if (!Array.isArray(options.sshKeyIds)) {
        throw new TypeError("invalid `sshKeyIds`: expected an array of positive integers");
      }
      for (const keyId of options.sshKeyIds) {
        args.push("--ssh-key-id", String(validatePositiveInt(keyId, "sshKeyIds")));
      }
    }
    if (options.sshIdentityFile !== undefined) {
      args.push(
        "--ssh-identity-file",
        validateNonFlagString(options.sshIdentityFile, "sshIdentityFile", true),
      );
    }
    if (options.sealed) {
      args.push("--sealed");
    }
    if (options.keepSandbox) {
      args.push("--keep-sandbox");
    }
    if (options.skipFiles) {
      args.push("--skip-files");
    }
    if (options.forceNew) {
      args.push("--force-new");
    }
    if (options.wait === false) {
      args.push("--no-wait");
    } else if (options.waitTimeout !== undefined) {
      args.push("--wait-timeout", String(validatePositiveInt(options.waitTimeout, "waitTimeout")));
    }
    args.push("--", this.sandboxId);
    const extraEnv =
      options.sealPassphrase !== undefined
        ? { HIPPIUS_SEAL_PASSPHRASE: String(options.sealPassphrase) }
        : undefined;
    const raw = await runHippius(this.#options, args, extraEnv);
    const record = isRecord(raw) ? raw : {};
    const result = {
      sandbox_id: typeof record.sandbox_id === "string" ? record.sandbox_id : this.sandboxId,
      vm_id: typeof record.vm_id === "string" ? record.vm_id : "",
      status: typeof record.status === "string" ? record.status : "",
      key_mode: typeof record.key_mode === "string" ? record.key_mode : "hippius",
      files_migrated: Boolean(record.files_migrated),
      archive_sha256: typeof record.archive_sha256 === "string" ? record.archive_sha256 : null,
      sandbox_deleted: Boolean(record.sandbox_deleted),
      ssh_command: typeof record.ssh_command === "string" ? record.ssh_command : "",
      ...record,
    };
    this.#doc = {
      ...this.#doc,
      converted_vm_id: result.vm_id || null,
      ...(result.sandbox_deleted ? { status: "stopped" } : {}),
    };
    return result;
  }

  async delete(idempotencyKey) {
    const args = ["sandbox", "delete", "--yes"];
    if (idempotencyKey) {
      args.push(`--idempotency-key=${idempotencyKey}`);
    }
    args.push("--", this.sandboxId);
    const raw = await runHippius(this.#options, args);
    if (isRecord(raw)) {
      this.#doc = { ...this.#doc, ...raw, sandbox_id: this.sandboxId };
      return raw;
    }
    return {};
  }
}
