/// <reference lib="esnext.disposable" />

/** Oldest `hippius` CLI the SDK runs (`"0.29.0"`). */
export declare const MIN_CLI_VERSION: string;

/**
 * The `hippius` executable is missing, unusable, or older than `MIN_CLI_VERSION`. Thrown before
 * the SDK runs any command with it, so no token or secret reached it.
 */
export declare class HippiusBinaryError extends Error {
  constructor(message: string);
}

export interface SandboxClientOptions {
  /**
   * The `hippius` executable to run. Default: the `HIPPIUS_BIN` environment variable if set,
   * else the first `hippius` on `PATH`. Either way it must answer `--version` with
   * `MIN_CLI_VERSION` or later, or `HippiusBinaryError` is thrown before any command, token, or
   * secret is passed to it.
   */
  readonly hippiusBin?: string;
  readonly apiUrl?: string;
  readonly profile?: string;
  readonly account?: string;
  readonly project?: string;
  readonly token?: string;
  readonly ownerKeyFile?: string;
  readonly direct?: boolean;
  readonly requestTimeout?: number;
}

export type SandboxFlavor = "nano" | "small" | "medium" | "large";

export interface SandboxCreateOptions extends SandboxClientOptions {
  readonly template?: "ubuntu-24.04" | "python-3.12" | "node-22" | string;
  readonly flavor?: SandboxFlavor | (string & {});
  readonly region?: string;
  readonly ttl?: number;
  readonly env?: Readonly<Record<string, string>>;
  readonly idempotencyKey?: string;
  readonly persistent?: boolean;
  readonly wait?: boolean;
  readonly waitTimeout?: number;
}

export interface SandboxStartOptions {
  readonly wait?: boolean;
  readonly waitTimeout?: number;
  readonly idempotencyKey?: string;
}

export interface SandboxConvertToVmOptions {
  readonly name?: string;
  readonly flavor?: string;
  readonly sshKeyIds?: readonly number[];
  readonly sshIdentityFile?: string;
  readonly sealed?: boolean;
  readonly keepSandbox?: boolean;
  readonly skipFiles?: boolean;
  readonly forceNew?: boolean;
  readonly sealPassphrase?: string;
  readonly wait?: boolean;
  readonly waitTimeout?: number;
}

export type ConvertToVmOptions = SandboxConvertToVmOptions;

export interface ConvertedVmResult {
  readonly sandbox_id: string;
  readonly vm_id: string;
  readonly status: string;
  readonly key_mode?: string;
  readonly files_migrated: boolean;
  readonly archive_sha256: string | null;
  readonly sandbox_deleted: boolean;
  readonly ssh_command: string;
  readonly [key: string]: unknown;
}

export type ConvertToVmResult = ConvertedVmResult;

export interface SandboxListOptions extends SandboxClientOptions {
  readonly status?:
    | "pending"
    | "provisioning"
    | "starting"
    | "booting"
    | "attesting"
    | "ready"
    | "paused"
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
  /** The public key of the owner whose receipt this must be, from that owner. */
  readonly expectedOwnerPk: string;
  readonly expectedMeasurement?: string;
  readonly hippiusBin?: string;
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
  readonly persistent?: boolean;
  readonly paused_at?: string | null;
  readonly converted_vm_id?: string | null;
  readonly converted_at?: string | null;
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

export interface HippiusErrorShape {
  readonly code: string;
  readonly message: string;
  readonly hint: string | null;
  readonly http_status: number | null;
  readonly retryable: boolean;
  readonly side_effects: string;
  readonly details: unknown;
}

export declare class HippiusError extends Error {
  readonly code: string;
  readonly exitCode: number;
  readonly hint: string | null;
  readonly httpStatus: number | null;
  readonly retryable: boolean;
  readonly sideEffects: string;
  readonly details: unknown;
  readonly partialResult: unknown;
  constructor(shape: HippiusErrorShape, exitCode: number, partialResult?: unknown);
}

export declare class Sandbox {
  constructor(data: SandboxDocument, options?: SandboxClientOptions);
  get sandboxId(): string;
  get vmId(): string | null;
  get status(): string | null;
  get template(): string | null;
  get flavor(): string | null;
  get expiresAt(): string | null;
  get persistent(): boolean;
  get pausedAt(): string | null;
  get convertedVmId(): string | null;
  get convertedAt(): string | null;
  get attestation(): Readonly<Record<string, unknown>> | null;
  get data(): SandboxDocument;
  [Symbol.asyncDispose](): Promise<void>;
  static create(options?: SandboxCreateOptions): Promise<Sandbox>;
  static get(sandboxId: string, options?: SandboxClientOptions): Promise<Sandbox>;
  static list(options?: SandboxListOptions): Promise<Sandbox[]>;
  static verifyReceipt(
    receiptFile: string,
    options: SandboxVerifyReceiptOptions,
  ): Promise<ReceiptVerification>;
  refresh(): Promise<Sandbox>;
  exec(cmd: readonly string[] | string, options?: SandboxExecOptions): Promise<ExecResult>;
  execDetach(
    cmd: readonly string[] | string,
    options?: SandboxDetachOptions,
  ): Promise<DetachedJob>;
  jobs(): Promise<DetachedJob[]>;
  listJobs(): Promise<DetachedJob[]>;
  getJob(jobId: string): Promise<DetachedJob>;
  jobLogs(jobId: string, options?: SandboxJobLogsOptions): Promise<JobLog>;
  killJob(jobId: string): Promise<Record<string, unknown>>;
  upload(localPath: string, remotePath: string, mode?: string): Promise<TransferResult>;
  download(remotePath: string, localPath: string): Promise<TransferResult>;
  listFiles(path?: string): Promise<DirectoryEntry[]>;
  removeFile(path: string): Promise<Record<string, unknown>>;
  extend(ttlSeconds: number): Promise<Sandbox>;
  stop(idempotencyKey?: string): Promise<Sandbox>;
  start(options?: SandboxStartOptions): Promise<Sandbox>;
  convertToVm(options?: SandboxConvertToVmOptions): Promise<ConvertedVmResult>;
  delete(idempotencyKey?: string): Promise<Record<string, unknown>>;
}
