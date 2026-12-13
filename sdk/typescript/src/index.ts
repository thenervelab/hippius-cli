import { execFile } from "node:child_process";

export interface SandboxClientOptions {
  readonly hipcBin?: string;
  readonly apiUrl?: string;
  readonly profile?: string;
  readonly account?: string;
  readonly project?: string;
  readonly token?: string;
  readonly ownerKeyFile?: string;
  readonly direct?: boolean;
  readonly requestTimeout?: number;
}

export interface SandboxCreateOptions extends SandboxClientOptions {
  readonly template?: "ubuntu-24.04" | "python-3.12" | "node-22" | string;
  readonly flavor?: "small" | "medium" | "large" | string;
  readonly region?: string;
  readonly ttl?: number;
  readonly env?: Readonly<Record<string, string>>;
  readonly idempotencyKey?: string;
  readonly wait?: boolean;
  readonly waitTimeout?: number;
}

export interface SandboxListOptions extends SandboxClientOptions {
  readonly status?:
    | "pending"
    | "booting"
    | "attesting"
    | "ready"
    | "suspended"
    | "stopped"
    | "failed";
  readonly limit?: number;
}

export interface SandboxExecOptions {
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly timeout?: number;
  readonly shell?: boolean;
  readonly receiptOut?: string;
  readonly check?: boolean;
}

export interface SandboxDetachOptions {
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly shell?: boolean;
}

export interface SandboxJobLogsOptions {
  readonly tail?: number;
  readonly stderr?: boolean;
}

export interface SandboxVerifyReceiptOptions {
  readonly expectedMeasurement?: string;
  readonly expectedOwnerPk?: string;
  readonly hipcBin?: string;
}

export interface SandboxDocument {
  readonly sandbox_id: string;
  readonly id?: string;
  readonly vm_id?: string | null;
  readonly status?: string | null;
  readonly template?: string | null;
  readonly flavor?: string | null;
  readonly size?: string | null;
  readonly region?: string | null;
  readonly expires_at?: string | null;
  readonly billed?: boolean;
  readonly failed_by?: "platform" | "client" | null;
  readonly is_promo_trial?: boolean;
  readonly attestation?: Readonly<Record<string, unknown>> | null;
  readonly [key: string]: unknown;
}

export interface ExecResult {
  readonly exit_code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly stdout_b64: string;
  readonly stderr_b64: string;
  readonly duration_ms: number | null;
  readonly timed_out: boolean;
  readonly truncated: boolean;
  readonly signal: string | null;
}

export interface DetachedJob {
  readonly job_id: string;
  readonly sandbox_id: string;
  readonly pid: number;
  readonly status: string;
  readonly exit_code?: number | null;
  readonly cmd?: readonly string[];
  readonly cwd?: string;
  readonly started_at?: string | null;
  readonly stdout_bytes?: number;
  readonly stderr_bytes?: number;
}

export interface JobLog {
  readonly job_id: string;
  readonly sandbox_id: string;
  readonly stream: "stdout" | "stderr" | string;
  readonly output: string;
  readonly output_b64: string;
  readonly bytes: number;
}

export interface TransferResult {
  readonly direction: "upload" | "download" | string;
  readonly sandbox_id: string;
  readonly local_path: string;
  readonly remote_path: string;
  readonly bytes: number;
  readonly chunks: number;
}

export interface DirectoryEntry {
  readonly name: string;
  readonly size?: number | null;
  readonly type?: string;
  readonly is_dir?: boolean;
  readonly [key: string]: unknown;
}

export interface ReceiptVerification {
  readonly verified: boolean;
  readonly schema: string;
  readonly sandbox_id: string;
  readonly vm_id: string;
  readonly product: string;
  readonly measurement: string;
  readonly ratls_spki_sha256: string;
  readonly owner_public_key_hex: string;
  readonly argv: readonly string[];
  readonly cwd: string | null;
  readonly stdin_sha256: string;
  readonly stdout_sha256: string;
  readonly stderr_sha256: string;
  readonly exit_code: number | null;
  readonly timed_out: boolean;
  readonly duration_ms: number;
  readonly executed_at: string;
}

export interface HipcErrorShape {
  readonly code: string;
  readonly message: string;
  readonly hint: string | null;
  readonly http_status: number | null;
  readonly retryable: boolean;
  readonly side_effects: string;
  readonly details: unknown;
}

export class HipcError extends Error {
  public readonly code: string;
  public readonly exitCode: number;
  public readonly hint: string | null;
  public readonly httpStatus: number | null;
  public readonly retryable: boolean;
  public readonly sideEffects: string;
  public readonly details: unknown;
  public readonly partialResult: unknown;

  public constructor(shape: HipcErrorShape, exitCode: number, partialResult: unknown = null) {
    super(`[${shape.code}] ${shape.message}`);
    this.name = "HipcError";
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

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function parsePartialStdout(stdout: string): unknown {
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

function parseHipcError(stderr: string, exitCode: number, stdout = ""): HipcError {
  const partialResult = parsePartialStdout(stdout);
  const lines = stderr.split(/\r?\n/).reverse();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) {
      continue;
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isRecord(parsed) && isRecord(parsed.error)) {
        const err = parsed.error;
        return new HipcError(
          {
            code: typeof err.code === "string" ? err.code : "internal",
            message: typeof err.message === "string" ? err.message : "hipc command failed",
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
  return new HipcError(
    {
      code: "internal",
      message: stderr.trim() || `hipc exited with status ${String(exitCode)}`,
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

async function runHipc(options: SandboxClientOptions, args: readonly string[]): Promise<unknown> {
  const bin = options.hipcBin ?? "hipc";
  const argv: string[] = ["--output", "json", "--no-input"];
  if (options.apiUrl) {
    argv.push("--api-url", options.apiUrl);
  }
  if (options.profile) {
    argv.push("--profile", options.profile);
  }
  if (options.account) {
    argv.push("--account", options.account);
  }
  if (options.project) {
    argv.push("--project", options.project);
  }
  if (options.requestTimeout !== undefined) {
    argv.push("--request-timeout", String(options.requestTimeout));
  }
  argv.push(...args);

  const env: NodeJS.ProcessEnv = { ...process.env };
  if (options.token !== undefined) {
    // Never pass tokens on argv where `ps` exposes them (hipc Tenet 8), and always bind
    // HIPPIUS_TOKEN_ORIGIN explicitly so an inherited HIPPIUS_API_URL/HIPPIUS_TOKEN_ORIGIN cannot
    // redirect the programmatic token to another host.
    env.HIPPIUS_TOKEN = options.token;
    env.HIPPIUS_TOKEN_ORIGIN = options.apiUrl ?? "https://api.hippius.com";
  }

  return await new Promise<unknown>((resolve, reject) => {
    execFile(
      bin,
      argv,
      { env, maxBuffer: 64 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          const code = typeof error.code === "number" ? error.code : 1;
          reject(parseHipcError(stderr, code, stdout));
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
            new HipcError(
              {
                code: "internal",
                message: `failed to parse hipc JSON output: ${String(parseErr)}`,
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

function normalizeCmd(cmd: readonly string[] | string): string[] {
  if (typeof cmd === "string") {
    if (!cmd.trim()) {
      throw new Error("cmd must not be empty");
    }
    return [cmd];
  }
  if (cmd.length === 0 || !cmd[0]) {
    throw new Error("cmd must contain at least one non-empty executable argument");
  }
  return [...cmd];
}

export class Sandbox {
  private doc: SandboxDocument;
  private readonly options: SandboxClientOptions;

  public constructor(data: SandboxDocument, options: SandboxClientOptions = {}) {
    const resolvedId = data.sandbox_id || data.id;
    if (!resolvedId) {
      throw new Error("sandbox document is missing `sandbox_id`");
    }
    this.doc = { ...data, sandbox_id: resolvedId };
    this.options = options;
  }

  public get sandboxId(): string {
    return this.doc.sandbox_id;
  }

  public get vmId(): string | null {
    return typeof this.doc.vm_id === "string" ? this.doc.vm_id : null;
  }

  public get status(): string | null {
    return typeof this.doc.status === "string" ? this.doc.status : null;
  }

  public get template(): string | null {
    return typeof this.doc.template === "string" ? this.doc.template : null;
  }

  public get flavor(): string | null {
    const val = this.doc.flavor ?? this.doc.size;
    return typeof val === "string" ? val : null;
  }

  public get expiresAt(): string | null {
    return typeof this.doc.expires_at === "string" ? this.doc.expires_at : null;
  }

  public get attestation(): Readonly<Record<string, unknown>> | null {
    return isRecord(this.doc.attestation) ? this.doc.attestation : null;
  }

  public get data(): SandboxDocument {
    return { ...this.doc };
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    try {
      await this.delete();
    } catch (err) {
      if (!(err instanceof HipcError) || err.code !== "not_found") {
        throw err;
      }
    }
  }

  public static async create(options: SandboxCreateOptions = {}): Promise<Sandbox> {
    const args: string[] = ["sandbox", "create", "--yes"];
    const template = options.template ?? "python-3.12";
    const flavor = options.flavor ?? "small";
    if (template) {
      args.push("--template", template);
    }
    if (flavor) {
      args.push("--flavor", flavor);
    }
    if (options.region) {
      args.push("--region", options.region);
    }
    if (options.ttl !== undefined) {
      args.push("--ttl", String(options.ttl));
    }
    if (options.idempotencyKey) {
      args.push("--idempotency-key", options.idempotencyKey);
    }
    if (options.ownerKeyFile) {
      args.push("--owner-key-file", options.ownerKeyFile);
    }
    if (options.direct) {
      args.push("--direct");
    }
    if (options.wait === false) {
      args.push("--no-wait");
    } else if (options.waitTimeout !== undefined) {
      args.push("--wait-timeout", String(options.waitTimeout));
    }
    if (options.env) {
      for (const [key, value] of Object.entries(options.env)) {
        args.push("--env", `${key}=${value}`);
      }
    }
    const raw = await runHipc(options, args);
    return new Sandbox(raw as SandboxDocument, options);
  }

  public static async get(
    sandboxId: string,
    options: SandboxClientOptions = {},
  ): Promise<Sandbox> {
    const raw = await runHipc(options, ["sandbox", "get", sandboxId]);
    return new Sandbox(raw as SandboxDocument, options);
  }

  public static async list(options: SandboxListOptions = {}): Promise<Sandbox[]> {
    const args: string[] = ["sandbox", "list"];
    if (options.status) {
      args.push("--status", options.status);
    }
    if (options.limit !== undefined) {
      args.push("--limit", String(options.limit));
    }
    const raw = await runHipc(options, args);
    const items = isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
    return items
      .filter((item): item is SandboxDocument => isRecord(item) && typeof item.sandbox_id === "string")
      .map((item) => new Sandbox(item, options));
  }

  public static async verifyReceipt(
    receiptFile: string,
    options: SandboxVerifyReceiptOptions = {},
  ): Promise<ReceiptVerification> {
    const args: string[] = ["sandbox", "verify-receipt", "--receipt-file", receiptFile];
    if (options.expectedMeasurement) {
      args.push("--expected-measurement", options.expectedMeasurement);
    }
    if (options.expectedOwnerPk) {
      args.push("--expected-owner-pk", options.expectedOwnerPk);
    }
    const raw = await runHipc({ hipcBin: options.hipcBin }, args);
    return raw as ReceiptVerification;
  }

  private workloadFlags(): string[] {
    const flags: string[] = [];
    if (this.options.direct) {
      flags.push("--direct");
    }
    if (this.options.ownerKeyFile) {
      flags.push("--owner-key-file", this.options.ownerKeyFile);
    }
    return flags;
  }

  public async refresh(): Promise<Sandbox> {
    const raw = await runHipc(this.options, ["sandbox", "get", this.sandboxId]);
    this.doc = raw as SandboxDocument;
    return this;
  }

  public async exec(
    cmd: readonly string[] | string,
    options: SandboxExecOptions = {},
  ): Promise<ExecResult> {
    const useShell = Boolean(options.shell) || typeof cmd === "string";
    const argvParts = normalizeCmd(cmd);
    const args: string[] = ["sandbox", "exec", this.sandboxId, ...this.workloadFlags()];
    if (options.cwd) {
      args.push("--cwd", options.cwd);
    }
    if (options.timeout !== undefined) {
      args.push("--timeout", String(options.timeout));
    }
    if (useShell) {
      args.push("--shell");
    }
    if (options.receiptOut) {
      args.push("--receipt-out", options.receiptOut);
    }
    if (options.env) {
      for (const [key, value] of Object.entries(options.env)) {
        args.push("--env", `${key}=${value}`);
      }
    }
    args.push("--", ...argvParts);
    try {
      const raw = await runHipc(this.options, args);
      return raw as ExecResult;
    } catch (err) {
      if (
        options.check === false &&
        err instanceof HipcError &&
        isRecord(err.details) &&
        typeof err.details.stdout === "string"
      ) {
        return err.details as unknown as ExecResult;
      }
      throw err;
    }
  }

  public async execDetach(
    cmd: readonly string[] | string,
    options: SandboxDetachOptions = {},
  ): Promise<DetachedJob> {
    const useShell = Boolean(options.shell) || typeof cmd === "string";
    const argvParts = normalizeCmd(cmd);
    const args: string[] = [
      "sandbox",
      "exec",
      this.sandboxId,
      "--detach",
      ...this.workloadFlags(),
    ];
    if (options.cwd) {
      args.push("--cwd", options.cwd);
    }
    if (useShell) {
      args.push("--shell");
    }
    if (options.env) {
      for (const [key, value] of Object.entries(options.env)) {
        args.push("--env", `${key}=${value}`);
      }
    }
    args.push("--", ...argvParts);
    const raw = await runHipc(this.options, args);
    return raw as DetachedJob;
  }

  public async jobs(): Promise<DetachedJob[]> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "jobs",
      "list",
      this.sandboxId,
      ...this.workloadFlags(),
    ]);
    const items = isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
    return items as DetachedJob[];
  }

  public async getJob(jobId: string): Promise<DetachedJob> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "jobs",
      "get",
      this.sandboxId,
      jobId,
      ...this.workloadFlags(),
    ]);
    return raw as DetachedJob;
  }

  public async jobLogs(
    jobId: string,
    options: SandboxJobLogsOptions = {},
  ): Promise<JobLog> {
    const args: string[] = [
      "sandbox",
      "jobs",
      "logs",
      this.sandboxId,
      jobId,
      ...this.workloadFlags(),
    ];
    if (options.tail !== undefined) {
      args.push("--tail", String(options.tail));
    }
    if (options.stderr) {
      args.push("--stderr");
    }
    const raw = await runHipc(this.options, args);
    return raw as JobLog;
  }

  public async killJob(jobId: string): Promise<Record<string, unknown>> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "jobs",
      "kill",
      this.sandboxId,
      jobId,
      "--yes",
      ...this.workloadFlags(),
    ]);
    return isRecord(raw) ? raw : {};
  }

  public async upload(
    localPath: string,
    remotePath: string,
    mode?: string,
  ): Promise<TransferResult> {
    const args: string[] = [
      "sandbox",
      "cp",
      localPath,
      `${this.sandboxId}:${remotePath}`,
      ...this.workloadFlags(),
    ];
    if (mode) {
      args.push("--mode", mode);
    }
    const raw = await runHipc(this.options, args);
    return raw as TransferResult;
  }

  public async download(remotePath: string, localPath: string): Promise<TransferResult> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "cp",
      `${this.sandboxId}:${remotePath}`,
      localPath,
      ...this.workloadFlags(),
    ]);
    return raw as TransferResult;
  }

  public async listFiles(path = "/workspace"): Promise<DirectoryEntry[]> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "ls",
      this.sandboxId,
      path,
      ...this.workloadFlags(),
    ]);
    const items = isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
    return items as DirectoryEntry[];
  }

  public async removeFile(path: string): Promise<Record<string, unknown>> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "rm",
      this.sandboxId,
      path,
      ...this.workloadFlags(),
    ]);
    return isRecord(raw) ? raw : {};
  }

  public async extend(ttlSeconds: number): Promise<Sandbox> {
    const raw = await runHipc(this.options, [
      "sandbox",
      "extend",
      this.sandboxId,
      "--ttl",
      String(ttlSeconds),
      "--yes",
    ]);
    this.doc = raw as SandboxDocument;
    return this;
  }

  public async delete(idempotencyKey?: string): Promise<Record<string, unknown>> {
    const args: string[] = ["sandbox", "delete", this.sandboxId, "--yes"];
    if (idempotencyKey) {
      args.push("--idempotency-key", idempotencyKey);
    }
    const raw = await runHipc(this.options, args);
    if (isRecord(raw)) {
      this.doc = { ...this.doc, ...(raw as SandboxDocument) };
      return raw;
    }
    return {};
  }
}
