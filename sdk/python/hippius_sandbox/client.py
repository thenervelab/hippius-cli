"""Typed Python wrapper driving `hippius --output json` for Hippius Confidential Sandboxes."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Mapping, Sequence

SandboxFlavor = Literal["nano", "small", "medium", "large"]

_SANDBOX_ID_RE = re.compile(r"^sbx_[A-Za-z0-9_-]{1,60}$")
_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{1,60}$")


def _validate_sandbox_id(sandbox_id: object) -> str:
    if not isinstance(sandbox_id, str) or not _SANDBOX_ID_RE.fullmatch(sandbox_id):
        raise ValueError(
            "invalid `sandbox_id`: expected `sbx_` followed by 1..60 ASCII letters, digits, `_`, or `-`"
        )
    return sandbox_id


def _validate_job_id(job_id: object) -> str:
    if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
        raise ValueError(
            "invalid `job_id`: expected `job_` followed by 1..60 ASCII letters, digits, `_`, or `-`"
        )
    return job_id


MIN_CLI_VERSION = "0.29.0"
"""Oldest `hippius` the SDK runs, as in the `@hippius/mcp` launcher.

0.29.0 is the first release whose binary is called `hippius`. The check rejects the unrelated
`hippius` script that the retired IPFS Python SDK (PyPI `hippius` 0.2.x) installs, before any
token or secret reaches it.
"""

_CLI_VERSION_RE = re.compile(r"^hippius ([0-9]+)\.([0-9]+)\.([0-9]+)$")


class HippiusBinaryError(RuntimeError):
    """The `hippius` executable is missing, unusable, or older than `MIN_CLI_VERSION`.

    Raised before the SDK runs any command with it, so no token or secret reached it.
    """


class HippiusError(RuntimeError):
    """Structured error raised when `hippius` exits with a non-zero status."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        exit_code: int,
        hint: str | None = None,
        http_status: int | None = None,
        retryable: bool = False,
        side_effects: str = "none",
        details: Any = None,
        partial_result: Any = None,
    ) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.hint = hint
        self.http_status = http_status
        self.retryable = retryable
        self.side_effects = side_effects
        self.details = details
        self.partial_result = partial_result


@dataclass(frozen=True)
class SandboxClientOptions:
    """Connection and profile options shared across `hippius sandbox` invocations.

    `hippius_bin` is the `hippius` executable to run. When it is `None`, the SDK uses the
    `HIPPIUS_BIN` environment variable if set, else the first `hippius` on `PATH`. Either way it
    must answer `--version` with `MIN_CLI_VERSION` or later, or `HippiusBinaryError` is raised
    before any command, token, or secret is passed to it.
    """

    hippius_bin: str | None = None
    api_url: str | None = None
    profile: str | None = None
    account: str | None = None
    project: str | None = None
    token: str | None = field(default=None, repr=False)
    owner_key_file: str | Path | None = None
    direct: bool = False
    request_timeout: int | None = None


@dataclass(frozen=True)
class ExecResult:
    """Foreground command result returned by `Sandbox.exec`."""

    exit_code: int | None
    stdout: str
    stderr: str
    stdout_b64: str
    stderr_b64: str
    duration_ms: int | None
    timed_out: bool
    truncated: bool
    signal: str | None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecResult:
        return cls(
            exit_code=data.get("exit_code"),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            stdout_b64=str(data.get("stdout_b64", "")),
            stderr_b64=str(data.get("stderr_b64", "")),
            duration_ms=data.get("duration_ms"),
            timed_out=bool(data.get("timed_out", False)),
            truncated=bool(data.get("truncated", False)),
            signal=data.get("signal"),
        )


@dataclass(frozen=True)
class DetachedJob:
    """Detached background job inside `/tmp/.hippius-jobs/<job_id>/`."""

    job_id: str
    sandbox_id: str
    pid: int
    status: str
    exit_code: int | None = None
    cmd: tuple[str, ...] = ()
    cwd: str = "/workspace"
    started_at: str | None = None
    stdout_bytes: int = 0
    stderr_bytes: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DetachedJob:
        raw_cmd = data.get("cmd")
        cmd_tuple = tuple(str(x) for x in raw_cmd) if isinstance(raw_cmd, list) else ()
        return cls(
            job_id=str(data["job_id"]),
            sandbox_id=str(data["sandbox_id"]),
            pid=int(data.get("pid", 0)),
            status=str(data.get("status", "unknown")),
            exit_code=data.get("exit_code"),
            cmd=cmd_tuple,
            cwd=str(data.get("cwd", "/workspace")),
            started_at=data.get("started_at"),
            stdout_bytes=int(data.get("stdout_bytes", 0)),
            stderr_bytes=int(data.get("stderr_bytes", 0)),
        )


@dataclass(frozen=True)
class JobLog:
    """Captured stdout or stderr log slice from a detached background job."""

    job_id: str
    sandbox_id: str
    stream: str
    output: str
    output_b64: str
    bytes: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JobLog:
        return cls(
            job_id=str(data["job_id"]),
            sandbox_id=str(data["sandbox_id"]),
            stream=str(data.get("stream", "stdout")),
            output=str(data.get("output", "")),
            output_b64=str(data.get("output_b64", "")),
            bytes=int(data.get("bytes", 0)),
        )


@dataclass(frozen=True)
class TransferResult:
    """Upload or download summary returned by `Sandbox.upload` and `Sandbox.download`."""

    direction: str
    sandbox_id: str
    local_path: str
    remote_path: str
    bytes: int
    chunks: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TransferResult:
        return cls(
            direction=str(data["direction"]),
            sandbox_id=str(data["sandbox_id"]),
            local_path=str(data["local_path"]),
            remote_path=str(data["remote_path"]),
            bytes=int(data.get("bytes", 0)),
            chunks=int(data.get("chunks", 1)),
        )


@dataclass(frozen=True)
class DirectoryEntry:
    """Entry returned by `Sandbox.list_files`."""

    name: str
    size: int | None
    is_dir: bool
    raw: dict[str, Any]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DirectoryEntry:
        kind = str(data.get("type", data.get("kind", "")))
        is_dir = bool(data.get("is_dir", kind == "dir" or kind == "directory"))
        size_val = data.get("size")
        return cls(
            name=str(data.get("name", data.get("path", ""))),
            size=int(size_val) if isinstance(size_val, int) else None,
            is_dir=is_dir,
            raw=dict(data),
        )


@dataclass(frozen=True)
class ReceiptVerification:
    """Offline verification verdict for a `hippius.sandbox-exec-receipt.v1` receipt."""

    verified: bool
    schema: str
    sandbox_id: str
    vm_id: str
    product: str
    measurement: str
    ratls_spki_sha256: str
    owner_public_key_hex: str
    argv: tuple[str, ...]
    cwd: str | None
    stdin_sha256: str
    stdout_sha256: str
    stderr_sha256: str
    exit_code: int | None
    timed_out: bool
    duration_ms: int
    executed_at: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReceiptVerification:
        raw_argv = data.get("argv")
        argv = tuple(str(x) for x in raw_argv) if isinstance(raw_argv, list) else ()
        return cls(
            verified=bool(data.get("verified", False)),
            schema=str(data["schema"]),
            sandbox_id=str(data["sandbox_id"]),
            vm_id=str(data["vm_id"]),
            product=str(data["product"]),
            measurement=str(data["measurement"]),
            ratls_spki_sha256=str(data["ratls_spki_sha256"]),
            owner_public_key_hex=str(data["owner_public_key_hex"]),
            argv=argv,
            cwd=data.get("cwd"),
            stdin_sha256=str(data["stdin_sha256"]),
            stdout_sha256=str(data["stdout_sha256"]),
            stderr_sha256=str(data["stderr_sha256"]),
            exit_code=data.get("exit_code"),
            timed_out=bool(data.get("timed_out", False)),
            duration_ms=int(data.get("duration_ms", 0)),
            executed_at=str(data["executed_at"]),
        )


def _validate_non_flag_str(val: object, field_name: str, *, allow_spaces: bool = False) -> str:
    if not isinstance(val, str) or not val or val.startswith("-"):
        raise ValueError(f"invalid `{field_name}`: must be a non-empty string not starting with `-`")
    if any(ch in val for ch in ("\x00", "\r", "\n")) or (
        not allow_spaces and any(ch.isspace() for ch in val)
    ):
        raise ValueError(f"invalid `{field_name}`: contains control or disallowed whitespace characters")
    return val


def _validate_positive_int(val: object, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError(f"invalid `{field_name}`: expected a positive integer")
    return val


def _run_hippius_with_env_file(
    options: SandboxClientOptions,
    args: Sequence[str],
    env: Mapping[str, str] | None,
) -> Any:
    """Runs `hippius sandbox create` or `exec` with the sandbox variables `env`.

    They go in a mode-0600 `--env-file` in a new private directory, removed once `hippius` ended,
    and never on argv.
    """
    if not env:
        return _run_hippius(options, args)
    entries = {str(key): str(value) for key, value in env.items()}
    # `mkdtemp` makes the directory with mode 0700.
    with tempfile.TemporaryDirectory(prefix="hippius-sandbox-") as private_dir:
        path = os.path.join(private_dir, "env.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(fd, "w", encoding="utf-8") as file:
            json.dump(entries, file)
        # After `sandbox create` or `sandbox exec`, before any `--`.
        return _run_hippius(options, [*args[:2], f"--env-file={path}", *args[2:]])


def _parse_cli_version(text: str) -> tuple[int, int, int] | None:
    match = _CLI_VERSION_RE.fullmatch(text.strip())
    if match is None:
        return None
    return (int(match[1]), int(match[2]), int(match[3]))


# Executables that passed the probe, keyed by path and file identity, so a replaced file is
# probed again.
_probed_bins: dict[tuple[str, int, int, int, int], str] = {}


def _resolve_hippius_bin(options: SandboxClientOptions) -> str:
    """Returns the path of a `hippius` that answers `--version` with `MIN_CLI_VERSION` or later.

    The probe runs with no `HIPPIUS_*` variable in its environment, so a rejected program never
    sees a token. Raises `HippiusBinaryError` otherwise.
    """
    if options.hippius_bin is not None:
        requested, source = options.hippius_bin, "`hippius_bin`"
    elif os.environ.get("HIPPIUS_BIN"):
        requested, source = os.environ["HIPPIUS_BIN"], "HIPPIUS_BIN"
    else:
        requested, source = "hippius", "PATH"
    resolved = shutil.which(requested)
    if resolved is None:
        raise HippiusBinaryError(
            f"hippius executable not found ({source}: {requested}); install hippius "
            f">= {MIN_CLI_VERSION} and put it on PATH, or set HIPPIUS_BIN to its path"
        )
    try:
        st = os.stat(resolved)
    except OSError as exc:
        raise HippiusBinaryError(f"cannot stat hippius executable {resolved}: {exc}") from exc
    key = (resolved, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    if key in _probed_bins:
        return resolved

    probe_env = {k: v for k, v in os.environ.items() if not k.startswith("HIPPIUS_")}
    try:
        proc = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            # A foreign program may print anything; undecodable bytes must not escape as an error.
            encoding="utf-8",
            errors="replace",
            check=False,
            env=probe_env,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HippiusBinaryError(f"`{resolved} --version` failed: {exc}") from exc
    version = _parse_cli_version(proc.stdout) if proc.returncode == 0 else None
    minimum = tuple(int(part) for part in MIN_CLI_VERSION.split("."))
    if version is None or version < minimum:
        reported = proc.stdout.strip()[:80] or f"exit status {proc.returncode}"
        raise HippiusBinaryError(
            f"refusing {resolved} ({source}): `--version` reported {reported!r}, but the "
            f"hippius CLI >= {MIN_CLI_VERSION} is required (the PyPI `hippius` 0.2.x IPFS SDK "
            "installs an unrelated `hippius` script); install the CLI, or set HIPPIUS_BIN to it"
        )
    _probed_bins[key] = resolved
    return resolved


def _run_hippius(
    options: SandboxClientOptions,
    args: Sequence[str],
    *,
    extra_env: Mapping[str, str] | None = None,
) -> Any:
    argv: list[str] = [_resolve_hippius_bin(options), "--output", "json", "--no-input"]
    if options.api_url:
        argv.extend(["--api-url", options.api_url])
    if options.profile:
        argv.extend(["--profile", options.profile])
    if options.account:
        argv.extend(["--account", options.account])
    if options.project:
        argv.extend(["--project", options.project])
    if options.request_timeout is not None:
        argv.extend(["--request-timeout", str(options.request_timeout)])
    argv.extend(args)

    child_env = os.environ.copy()
    if options.token is not None:
        # Never pass tokens on argv where `ps` exposes them (hippius Tenet 8), and always bind the
        # token origin explicitly so an inherited HIPPIUS_API_URL/HIPPIUS_TOKEN_ORIGIN cannot
        # redirect the programmatic token to another host.
        child_env["HIPPIUS_TOKEN"] = options.token
        child_env["HIPPIUS_TOKEN_ORIGIN"] = options.api_url or "https://api.hippius.com"
    if extra_env:
        child_env.update(extra_env)

    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
        env=child_env,
    )
    if proc.returncode != 0:
        raise _parse_hippius_error(proc.stderr, proc.returncode, proc.stdout)
    stdout = proc.stdout.strip()
    return json.loads(stdout) if stdout else {}


def _parse_partial_stdout(stdout: str) -> Any:
    stripped = stdout.strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return stripped


def _parse_hippius_error(stderr: str, returncode: int, stdout: str = "") -> HippiusError:
    partial = _parse_partial_stdout(stdout)
    for line in reversed(stderr.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        err = parsed.get("error")
        if isinstance(err, dict):
            return HippiusError(
                code=str(err.get("code", "internal")),
                message=str(err.get("message", "hippius command failed")),
                exit_code=returncode,
                hint=err.get("hint"),
                http_status=err.get("http_status"),
                retryable=bool(err.get("retryable", False)),
                side_effects=str(err.get("side_effects", "none")),
                details=err.get("details"),
                partial_result=partial,
            )
    return HippiusError(
        code="internal",
        message=stderr.strip() or f"hippius exited with status {returncode}",
        exit_code=returncode,
        partial_result=partial,
    )


def _normalize_cmd(cmd: Sequence[str] | str) -> list[str]:
    if isinstance(cmd, str):
        if not cmd.strip():
            raise ValueError("cmd must not be empty")
        return [cmd]
    items = [str(part) for part in cmd]
    if not items or not items[0]:
        raise ValueError("cmd must contain at least one non-empty executable argument")
    return items


class Sandbox:
    """High-level handle to a hardware-attested Hippius Confidential Sandbox."""

    def __init__(self, data: Mapping[str, Any], options: SandboxClientOptions) -> None:
        resolved_id = data.get("sandbox_id") or data.get("id")
        self._sandbox_id = _validate_sandbox_id(resolved_id)
        self._data: dict[str, Any] = dict(data)
        self._options = options

    @property
    def sandbox_id(self) -> str:
        return self._sandbox_id

    @property
    def vm_id(self) -> str | None:
        val = self._data.get("vm_id")
        return str(val) if isinstance(val, str) else None

    @property
    def status(self) -> str | None:
        val = self._data.get("status")
        return str(val) if isinstance(val, str) else None

    @property
    def template(self) -> str | None:
        val = self._data.get("template")
        return str(val) if isinstance(val, str) else None

    @property
    def flavor(self) -> str | None:
        val = self._data.get("flavor") or self._data.get("size")
        return str(val) if isinstance(val, str) else None

    @property
    def expires_at(self) -> str | None:
        val = self._data.get("expires_at")
        return str(val) if isinstance(val, str) else None

    @property
    def persistent(self) -> bool:
        return bool(self._data.get("persistent", False))

    @property
    def paused_at(self) -> str | None:
        val = self._data.get("paused_at")
        return str(val) if isinstance(val, str) else None

    @property
    def converted_vm_id(self) -> str | None:
        val = self._data.get("converted_vm_id")
        return str(val) if isinstance(val, str) else None

    @property
    def converted_at(self) -> str | None:
        val = self._data.get("converted_at")
        return str(val) if isinstance(val, str) else None

    @property
    def attestation(self) -> dict[str, Any] | None:
        att = self._data.get("attestation")
        return dict(att) if isinstance(att, Mapping) else None

    @property
    def data(self) -> dict[str, Any]:
        return dict(self._data)

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            self.delete()
        except HippiusError as err:
            if err.code != "not_found":
                raise

    @classmethod
    def create(
        cls,
        *,
        template: str | None = "python-3.12",
        flavor: SandboxFlavor | str | None = "small",
        region: str | None = None,
        ttl: int | None = None,
        env: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        persistent: bool = False,
        wait: bool = True,
        wait_timeout: int | None = None,
        options: SandboxClientOptions | None = None,
        hippius_bin: str | None = None,
        api_url: str | None = None,
        profile: str | None = None,
        account: str | None = None,
        project: str | None = None,
        token: str | None = None,
        owner_key_file: str | Path | None = None,
        direct: bool = False,
        request_timeout: int | None = None,
    ) -> Sandbox:
        opts = options or SandboxClientOptions(
            hippius_bin=hippius_bin,
            api_url=api_url,
            profile=profile,
            account=account,
            project=project,
            token=token,
            owner_key_file=owner_key_file,
            direct=direct,
            request_timeout=request_timeout,
        )
        args: list[str] = ["sandbox", "create", "--yes"]
        if template:
            args.append(f"--template={template}")
        if flavor:
            args.append(f"--flavor={flavor}")
        if region:
            args.append(f"--region={region}")
        if ttl is not None:
            args.extend(["--ttl", str(ttl)])
        if idempotency_key:
            args.append(f"--idempotency-key={idempotency_key}")
        if opts.owner_key_file is not None:
            args.append(f"--owner-key-file={opts.owner_key_file}")
        if opts.direct:
            args.append("--direct")
        if persistent:
            args.append("--persistent")
        if not wait:
            args.append("--no-wait")
        elif wait_timeout is not None:
            args.extend(["--wait-timeout", str(wait_timeout)])
        doc = _run_hippius_with_env_file(opts, args, env)
        return cls(doc, opts)

    @classmethod
    def get(
        cls,
        sandbox_id: str,
        *,
        options: SandboxClientOptions | None = None,
        hippius_bin: str | None = None,
        api_url: str | None = None,
        profile: str | None = None,
        account: str | None = None,
        project: str | None = None,
        token: str | None = None,
        owner_key_file: str | Path | None = None,
        direct: bool = False,
        request_timeout: int | None = None,
    ) -> Sandbox:
        valid_id = _validate_sandbox_id(sandbox_id)
        opts = options or SandboxClientOptions(
            hippius_bin=hippius_bin,
            api_url=api_url,
            profile=profile,
            account=account,
            project=project,
            token=token,
            owner_key_file=owner_key_file,
            direct=direct,
            request_timeout=request_timeout,
        )
        doc = _run_hippius(opts, ["sandbox", "get", "--", valid_id])
        return cls(doc, opts)

    @classmethod
    def list(
        cls,
        *,
        status: str | None = None,
        limit: int | None = None,
        options: SandboxClientOptions | None = None,
        hippius_bin: str | None = None,
        api_url: str | None = None,
        profile: str | None = None,
        account: str | None = None,
        project: str | None = None,
        token: str | None = None,
        owner_key_file: str | Path | None = None,
        direct: bool = False,
        request_timeout: int | None = None,
    ) -> list[Sandbox]:
        opts = options or SandboxClientOptions(
            hippius_bin=hippius_bin,
            api_url=api_url,
            profile=profile,
            account=account,
            project=project,
            token=token,
            owner_key_file=owner_key_file,
            direct=direct,
            request_timeout=request_timeout,
        )
        args: list[str] = ["sandbox", "list"]
        if status:
            args.append(f"--status={status}")
        if limit is not None:
            args.extend(["--limit", str(limit)])
        doc = _run_hippius(opts, args)
        items = doc.get("items", [])
        return [cls(item, opts) for item in items if isinstance(item, Mapping)]

    @staticmethod
    def verify_receipt(
        receipt_file: str | Path,
        *,
        expected_owner_pk: str,
        expected_measurement: str | None = None,
        hippius_bin: str | None = None,
    ) -> ReceiptVerification:
        """Verify offline that the owner of `expected_owner_pk` signed the receipt.

        Get the key from that owner (`owner_ed25519_pk` of the sandbox), not from the receipt.
        """
        opts = SandboxClientOptions(hippius_bin=hippius_bin)
        args: list[str] = [
            "sandbox",
            "verify-receipt",
            f"--receipt-file={receipt_file}",
            f"--expected-owner-pk={expected_owner_pk}",
        ]
        if expected_measurement:
            args.append(f"--expected-measurement={expected_measurement}")
        doc = _run_hippius(opts, args)
        return ReceiptVerification.from_dict(doc)

    def _workload_flags(self) -> list[str]:
        flags: list[str] = []
        if self._options.direct:
            flags.append("--direct")
        if self._options.owner_key_file is not None:
            flags.append(f"--owner-key-file={self._options.owner_key_file}")
        return flags

    def refresh(self) -> Sandbox:
        doc = _run_hippius(self._options, ["sandbox", "get", "--", self._sandbox_id])
        self._data = dict(doc)
        return self

    def exec(
        self,
        cmd: Sequence[str] | str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int | None = None,
        shell: bool = False,
        receipt_out: str | Path | None = None,
        check: bool = True,
    ) -> ExecResult:
        use_shell = shell or isinstance(cmd, str)
        argv_parts = _normalize_cmd(cmd)
        args: list[str] = ["sandbox", "exec", self._sandbox_id, *self._workload_flags()]
        if cwd:
            args.append(f"--cwd={cwd}")
        if timeout is not None:
            args.extend(["--timeout", str(timeout)])
        if use_shell:
            args.append("--shell")
        if receipt_out is not None:
            args.append(f"--receipt-out={receipt_out}")
        args.append("--")
        args.extend(argv_parts)
        try:
            doc = _run_hippius_with_env_file(self._options, args, env)
            return ExecResult.from_dict(doc)
        except HippiusError as err:
            if not check and isinstance(err.details, Mapping) and "stdout" in err.details:
                return ExecResult.from_dict(err.details)
            raise

    def exec_detach(
        self,
        cmd: Sequence[str] | str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        shell: bool = False,
    ) -> DetachedJob:
        use_shell = shell or isinstance(cmd, str)
        argv_parts = _normalize_cmd(cmd)
        args: list[str] = [
            "sandbox",
            "exec",
            self._sandbox_id,
            "--detach",
            *self._workload_flags(),
        ]
        if cwd:
            args.append(f"--cwd={cwd}")
        if use_shell:
            args.append("--shell")
        args.append("--")
        args.extend(argv_parts)
        doc = _run_hippius_with_env_file(self._options, args, env)
        return DetachedJob.from_dict(doc)

    def jobs(self) -> list[DetachedJob]:
        args = ["sandbox", "jobs", "list", *self._workload_flags(), "--", self._sandbox_id]
        doc = _run_hippius(self._options, args)
        items = doc.get("items", [])
        return [DetachedJob.from_dict(item) for item in items if isinstance(item, Mapping)]

    def list_jobs(self) -> list[DetachedJob]:
        return self.jobs()

    def get_job(self, job_id: str) -> DetachedJob:
        valid_job_id = _validate_job_id(job_id)
        args = [
            "sandbox",
            "jobs",
            "get",
            *self._workload_flags(),
            "--",
            self._sandbox_id,
            valid_job_id,
        ]
        doc = _run_hippius(self._options, args)
        return DetachedJob.from_dict(doc)

    def job_logs(
        self,
        job_id: str,
        *,
        tail: int | None = None,
        stderr: bool = False,
    ) -> JobLog:
        valid_job_id = _validate_job_id(job_id)
        args = ["sandbox", "jobs", "logs", *self._workload_flags()]
        if tail is not None:
            args.extend(["--tail", str(tail)])
        if stderr:
            args.append("--stderr")
        args.extend(["--", self._sandbox_id, valid_job_id])
        doc = _run_hippius(self._options, args)
        return JobLog.from_dict(doc)

    def kill_job(self, job_id: str) -> dict[str, Any]:
        valid_job_id = _validate_job_id(job_id)
        args = [
            "sandbox",
            "jobs",
            "kill",
            "--yes",
            *self._workload_flags(),
            "--",
            self._sandbox_id,
            valid_job_id,
        ]
        return dict(_run_hippius(self._options, args))

    def upload(
        self,
        local_path: str | Path,
        remote_path: str,
        *,
        mode: str | None = None,
    ) -> TransferResult:
        local_str = str(local_path)
        if not local_str:
            raise ValueError("local_path must not be empty")
        if not remote_path:
            raise ValueError("remote_path must not be empty")
        args = ["sandbox", "cp", *self._workload_flags()]
        if mode:
            args.extend(["--mode", mode])
        args.extend(["--", local_str, f"{self._sandbox_id}:{remote_path}"])
        doc = _run_hippius(self._options, args)
        return TransferResult.from_dict(doc)

    def download(
        self,
        remote_path: str,
        local_path: str | Path,
    ) -> TransferResult:
        local_str = str(local_path)
        if not remote_path:
            raise ValueError("remote_path must not be empty")
        if not local_str:
            raise ValueError("local_path must not be empty")
        args = [
            "sandbox",
            "cp",
            *self._workload_flags(),
            "--",
            f"{self._sandbox_id}:{remote_path}",
            local_str,
        ]
        doc = _run_hippius(self._options, args)
        return TransferResult.from_dict(doc)

    def list_files(self, path: str = "/workspace") -> list[DirectoryEntry]:
        args = ["sandbox", "ls", *self._workload_flags(), "--", self._sandbox_id, path]
        doc = _run_hippius(self._options, args)
        items = doc.get("items", [])
        return [DirectoryEntry.from_dict(item) for item in items if isinstance(item, Mapping)]

    def remove_file(self, path: str) -> dict[str, Any]:
        args = ["sandbox", "rm", "--yes", *self._workload_flags(), "--", self._sandbox_id, path]
        return dict(_run_hippius(self._options, args))

    def extend(self, ttl_seconds: int) -> Sandbox:
        doc = _run_hippius(
            self._options,
            ["sandbox", "extend", "--ttl", str(ttl_seconds), "--yes", "--", self._sandbox_id],
        )
        self._data = dict(doc)
        return self

    def stop(self, *, idempotency_key: str | None = None) -> Sandbox:
        """Pause a persistent sandbox while retaining its encrypted disk."""
        args = ["sandbox", "stop", "--yes"]
        if idempotency_key:
            args.append(f"--idempotency-key={idempotency_key}")
        args.extend(["--", self._sandbox_id])
        doc = _run_hippius(self._options, args)
        self._data = {**self._data, **dict(doc), "sandbox_id": self._sandbox_id}
        return self

    def start(
        self,
        *,
        wait: bool = True,
        wait_timeout: int | None = None,
        idempotency_key: str | None = None,
    ) -> Sandbox:
        """Resume a paused persistent sandbox."""
        args = ["sandbox", "start", "--yes"]
        if idempotency_key:
            args.append(f"--idempotency-key={idempotency_key}")
        if not wait:
            args.append("--no-wait")
        elif wait_timeout is not None:
            args.extend(["--wait-timeout", str(wait_timeout)])
        args.extend(["--", self._sandbox_id])
        doc = _run_hippius(self._options, args)
        self._data = {**self._data, **dict(doc), "sandbox_id": self._sandbox_id}
        return self

    def convert_to_vm(
        self,
        *,
        name: str | None = None,
        flavor: str | None = None,
        ssh_key_ids: Sequence[int] | None = None,
        ssh_identity_file: str | os.PathLike[str] | None = None,
        sealed: bool = False,
        keep_sandbox: bool = False,
        skip_files: bool = False,
        force_new: bool = False,
        seal_passphrase: str | None = None,
        wait: bool = True,
        wait_timeout: int | None = None,
    ) -> dict[str, Any]:
        """Promote this sandbox into a full persistent VM via `hippius sandbox convert-to-vm`.

        Moves `/workspace` and `/home/sandbox`, as an archive of at most 512 MiB; not `/tmp`,
        detached jobs, or the sandbox's `env` secrets. Without `flavor`, a `nano` sandbox becomes
        a `small` VM, billed until it is deleted. `wait=False` requires `skip_files=True`.
        If SIGINT or SIGTERM ends `hippius` once the VM launch was sent, it reports the VM (its
        `vm_id` once the launch was answered) before it dies by the signal, and removes its
        plaintext archive of the files; the VM runs, billed, until it is deleted.
        """
        args: list[str] = ["sandbox", "convert-to-vm", "--yes", *self._workload_flags()]
        if name is not None:
            checked_name = _validate_non_flag_str(name, "name", allow_spaces=True)
            args.extend(["--name", checked_name])
        if flavor is not None:
            checked_flavor = _validate_non_flag_str(flavor, "flavor", allow_spaces=False)
            args.extend(["--flavor", checked_flavor])
        if ssh_key_ids is not None:
            if isinstance(ssh_key_ids, (str, bytes)):
                raise ValueError("invalid `ssh_key_ids`: expected a sequence of positive integers")
            for key_id in ssh_key_ids:
                checked_id = _validate_positive_int(key_id, "ssh_key_ids")
                args.extend(["--ssh-key-id", str(checked_id)])
        if ssh_identity_file is not None:
            id_str = _validate_non_flag_str(
                os.fspath(ssh_identity_file), "ssh_identity_file", allow_spaces=True
            )
            args.extend(["--ssh-identity-file", id_str])
        if sealed:
            args.append("--sealed")
        if keep_sandbox:
            args.append("--keep-sandbox")
        if skip_files:
            args.append("--skip-files")
        if force_new:
            args.append("--force-new")
        if not wait:
            args.append("--no-wait")
        elif wait_timeout is not None:
            checked_timeout = _validate_positive_int(wait_timeout, "wait_timeout")
            args.extend(["--wait-timeout", str(checked_timeout)])
        args.extend(["--", self._sandbox_id])
        extra_env = (
            {"HIPPIUS_SEAL_PASSPHRASE": seal_passphrase} if seal_passphrase is not None else None
        )
        doc = dict(_run_hippius(self._options, args, extra_env=extra_env))
        vm_id = doc.get("vm_id")
        if isinstance(vm_id, str) and vm_id:
            self._data["converted_vm_id"] = vm_id
        if doc.get("sandbox_deleted") is True:
            self._data["status"] = "stopped"
        return doc

    def delete(self, *, idempotency_key: str | None = None) -> dict[str, Any]:
        args = ["sandbox", "delete", "--yes"]
        if idempotency_key:
            args.append(f"--idempotency-key={idempotency_key}")
        args.extend(["--", self._sandbox_id])
        doc = dict(_run_hippius(self._options, args))
        self._data = doc
        return doc
