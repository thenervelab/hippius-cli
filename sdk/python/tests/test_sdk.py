"""Unit tests for the `hippius-sandbox` Python SDK using a stub `hippius` executable."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hippius_sandbox import (  # noqa: E402
    MIN_CLI_VERSION,
    HippiusBinaryError,
    HippiusError,
    Sandbox,
    SandboxClientOptions,
    SandboxFlavor,
)


FAKE_HIPPIUS_SCRIPT = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys

    # The SDK's version probe, which runs before every new executable and is not logged.
    if sys.argv[1:] == ["--version"]:
        print("hippius 0.33.0")
        sys.exit(0)

    log_path = os.environ["FAKE_HIPPIUS_LOG"]
    env_file = next(
        (a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--env-file=")), None
    )
    env_mode = env_entries = None
    if env_file is not None:
        env_mode = os.stat(env_file).st_mode & 0o777
        with open(env_file, encoding="utf-8") as fh:
            env_entries = json.load(fh)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "argv": sys.argv[1:],
            "has_token": "HIPPIUS_TOKEN" in os.environ,
            "token_origin": os.environ.get("HIPPIUS_TOKEN_ORIGIN"),
            "env_file": env_file,
            "env_mode": env_mode,
            "env": env_entries,
        }) + "\\n")

    args = sys.argv[1:]
    if "sandbox" not in args:
        sys.exit(2)
    idx = args.index("sandbox")
    sub = args[idx + 1]
    tail_args = args[idx + 2:]

    def positionals_after_dd(items):
        if "--" not in items:
            sys.stderr.write("missing `--` before positional operands\\n")
            sys.exit(2)
        dd = items.index("--")
        return items[dd + 1:]

    if sub == "create":
        print(json.dumps({
            "sandbox_id": "sbx_py_1",
            "vm_id": "vm-py-1",
            "status": "ready",
            "template": "python-3.12",
            "flavor": "small",
            "expires_at": "2026-12-13T12:00:00Z",
            "attestation": {"verified": True, "product": "Genoa"},
        }))
    elif sub == "get":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"sandbox_id": pos[0], "vm_id": "vm-py-1", "status": "ready"}))
    elif sub == "list":
        print(json.dumps({"items": [{"sandbox_id": "sbx_py_1", "status": "ready"}], "next_page_token": None}))
    elif sub == "exec":
        if "--detach" in args:
            print(json.dumps({"job_id": "job_abc123", "sandbox_id": "sbx_py_1", "pid": 4242, "status": "running"}))
        elif "fail-cmd" in args:
            print(json.dumps({"sandbox_id": "sbx_py_1", "partial": True}))
            sys.stderr.write(json.dumps({
                "error": {
                    "code": "validation",
                    "message": "the command exited with code `3`",
                    "request_id": None,
                    "hint": None,
                    "retryable": False,
                    "side_effects": "partial",
                    "http_status": None,
                    "retry_after_ms": None,
                    "details": {
                        "exit_code": 3,
                        "stdout": "bad-out",
                        "stderr": "bad-err",
                        "stdout_b64": "YmFkLW91dA==",
                        "stderr_b64": "YmFkLWVycg==",
                        "duration_ms": 8,
                        "timed_out": False,
                        "truncated": False,
                        "signal": None,
                    },
                }
            }) + "\\n")
            sys.exit(1)
        else:
            print(json.dumps({
                "exit_code": 0,
                "stdout": "42\\n",
                "stderr": "",
                "stdout_b64": "NDIK",
                "stderr_b64": "",
                "duration_ms": 11,
                "timed_out": False,
                "truncated": False,
                "signal": None,
            }))
    elif sub == "jobs":
        action = tail_args[0]
        pos = positionals_after_dd(tail_args[1:])
        if action == "list":
            print(json.dumps({
                "items": [{
                    "job_id": "job_abc123",
                    "sandbox_id": pos[0],
                    "pid": 4242,
                    "status": "running",
                    "exit_code": None,
                    "cmd": ["python3", "-m", "http.server"],
                    "cwd": "/workspace",
                    "started_at": "2026-12-13T10:00:00Z",
                    "stdout_bytes": 10,
                    "stderr_bytes": 0,
                }],
                "next_page_token": None,
            }))
        elif action == "get":
            print(json.dumps({
                "job_id": pos[1],
                "sandbox_id": pos[0],
                "pid": 4242,
                "status": "succeeded",
                "exit_code": 0,
                "cmd": ["true"],
                "cwd": "/workspace",
                "started_at": "2026-12-13T10:00:00Z",
                "stdout_bytes": 5,
                "stderr_bytes": 0,
            }))
        elif action == "logs":
            stream = "stderr" if "--stderr" in tail_args[:tail_args.index("--")] else "stdout"
            print(json.dumps({
                "job_id": pos[1],
                "sandbox_id": pos[0],
                "stream": stream,
                "output": "serving...\\n",
                "output_b64": "c2VydmluZy4uLgo=",
                "bytes": 11,
            }))
        elif action == "kill":
            print(json.dumps({"job_id": pos[1], "sandbox_id": pos[0], "pid": 4242, "status": "killed", "already_exited": False}))
    elif sub == "cp":
        pos = positionals_after_dd(tail_args)
        src, dst = pos[0], pos[1]
        direction = "download" if src.startswith("sbx_") else "upload"
        remote_spec = src if direction == "download" else dst
        remote_path = remote_spec.split(":", 1)[1]
        print(json.dumps({
            "direction": direction,
            "sandbox_id": "sbx_py_1",
            "local_path": dst if direction == "download" else src,
            "remote_path": remote_path,
            "bytes": 1024,
            "chunks": 1,
        }))
    elif sub == "ls":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"path": pos[1], "items": [{"name": "app.py", "size": 99, "type": "file"}], "next_page_token": None}))
    elif sub == "rm":
        # `hippius sandbox rm` deletes, so it refuses without `--yes`.
        if "--yes" not in args:
            print(json.dumps({"error": {"code": "confirmation_required"}}), file=sys.stderr)
            sys.exit(2)
        _ = positionals_after_dd(tail_args)
        print(json.dumps({"ok": True}))
    elif sub == "extend":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"sandbox_id": pos[0], "status": "ready", "expires_at": "2026-12-13T13:00:00Z"}))
    elif sub == "stop":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"sandbox_id": pos[0], "status": "paused", "persistent": True, "paused_at": "2026-12-14T12:00:00Z"}))
    elif sub == "start":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"sandbox_id": pos[0], "status": "ready", "persistent": True, "paused_at": None}))
    elif sub == "convert-to-vm":
        pos = positionals_after_dd(tail_args)
        keep = "--keep-sandbox" in tail_args
        skip = "--skip-files" in tail_args
        sealed = "--sealed" in tail_args
        print(json.dumps({
            "sandbox_id": pos[0],
            "vm_id": "vm-promoted-py-1",
            "status": "running",
            "key_mode": "customer" if sealed else "hippius",
            "files_migrated": not skip,
            "archive_sha256": None if skip else ("ab" * 32),
            "sandbox_deleted": not keep,
            "ssh_command": "hippius compute vms ssh vm-promoted-py-1",
        }))
    elif sub == "delete":
        pos = positionals_after_dd(tail_args)
        print(json.dumps({"sandbox_id": pos[0], "status": "stopped"}))
    elif sub == "verify-receipt":
        print(json.dumps({
            "verified": True,
            "schema": "hippius.sandbox-exec-receipt.v1",
            "sandbox_id": "sbx_py_1",
            "vm_id": "vm-py-1",
            "product": "Genoa",
            "measurement": "ab" * 48,
            "ratls_spki_sha256": "cd" * 32,
            "owner_public_key_hex": "ef" * 32,
            "argv": ["python3", "-V"],
            "cwd": "/workspace",
            "stdin_sha256": "00" * 32,
            "stdout_sha256": "11" * 32,
            "stderr_sha256": "22" * 32,
            "exit_code": 0,
            "timed_out": False,
            "duration_ms": 11,
            "executed_at": "2026-12-13T10:00:00Z",
        }))
    """
)


class SandboxPythonSdkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.log_path = self.dir / "calls.jsonl"
        self.hippius_path = self.dir / "fake_hippius.py"
        self.hippius_path.write_text(FAKE_HIPPIUS_SCRIPT, encoding="utf-8")
        self.hippius_path.chmod(stat.S_IRWXU)
        self.prev_log = os.environ.get("FAKE_HIPPIUS_LOG")
        os.environ["FAKE_HIPPIUS_LOG"] = str(self.log_path)

    def tearDown(self) -> None:
        if self.prev_log is None:
            os.environ.pop("FAKE_HIPPIUS_LOG", None)
        else:
            os.environ["FAKE_HIPPIUS_LOG"] = self.prev_log
        self.tmp.cleanup()

    def _logged_calls(self) -> list[dict[str, object]]:
        return [
            json.loads(line)
            for line in self.log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_env_values_go_in_a_private_file_that_is_removed(self) -> None:
        env = {"API_SECRET": "top_secret", "TEXT": 'two\nlines "\u00e9"'}
        opts = SandboxClientOptions(hippius_bin=str(self.hippius_path))
        sbx = Sandbox.create(env=env, options=opts)
        sbx.exec(["true"], env=env)
        sbx.exec_detach(["true"], env=env)
        with self.assertRaises(HippiusError):
            sbx.exec(["fail-cmd"], env=env)
        sbx.exec(["true"], env={})

        *with_env, without = self._logged_calls()
        self.assertEqual(len(with_env), 4)
        for call in with_env:
            argv = call["argv"]
            self.assertNotIn("top_secret", json.dumps(argv))
            self.assertFalse([arg for arg in argv if arg.startswith("--env=")])
            self.assertEqual(call["env"], env)
            self.assertEqual(call["env_mode"], 0o600)
            self.assertFalse(Path(call["env_file"]).parent.exists())
        self.assertIsNone(without["env_file"])

    def test_full_lifecycle_jobs_files_receipts_and_token_hygiene(self) -> None:
        secret_tok = "hipc_pat_unit_test_secret_value"
        opts = SandboxClientOptions(
            hippius_bin=str(self.hippius_path),
            api_url="https://api.hippius.com",
            token=secret_tok,
            project="proj_0123456789abcdef0123",
        )
        with Sandbox.create(
            template="python-3.12",
            flavor="small",
            ttl=900,
            env={"API_SECRET": "top_secret"},
            idempotency_key="idem-sdk-1",
            options=opts,
        ) as sbx:
            self.assertEqual(sbx.sandbox_id, "sbx_py_1")
            self.assertEqual(sbx.vm_id, "vm-py-1")
            self.assertEqual(sbx.status, "ready")
            self.assertEqual(sbx.template, "python-3.12")
            self.assertEqual(sbx.flavor, "small")
            self.assertIsNotNone(sbx.attestation)

            res = sbx.exec(
                ["python3", "-c", "print(42)"],
                cwd="/workspace",
                receipt_out=self.dir / "rcpt.json",
            )
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.stdout, "42\n")

            # Non-zero exit raises HippiusError by default, and returns ExecResult when check=False
            with self.assertRaises(HippiusError) as ctx:
                sbx.exec(["fail-cmd"])
            self.assertEqual(ctx.exception.code, "validation")
            self.assertEqual(ctx.exception.partial_result["partial"], True)
            unchecked = sbx.exec(["fail-cmd"], check=False)
            self.assertEqual(unchecked.exit_code, 3)
            self.assertEqual(unchecked.stdout, "bad-out")

            job = sbx.exec_detach(["python3", "-m", "http.server", "8000"], cwd="/workspace")
            self.assertEqual(job.job_id, "job_abc123")
            self.assertEqual(job.pid, 4242)

            jobs = sbx.jobs()
            self.assertEqual(len(jobs), 1)
            inspected = sbx.get_job("job_abc123")
            self.assertEqual(inspected.status, "succeeded")
            logs = sbx.job_logs("job_abc123", tail=20, stderr=True)
            self.assertEqual(logs.stream, "stderr")
            self.assertEqual(logs.output, "serving...\n")
            killed = sbx.kill_job("job_abc123")
            self.assertEqual(killed["status"], "killed")

            up = sbx.upload(self.dir / "local.bin", "/workspace/data.bin", mode="0644")
            self.assertEqual(up.direction, "upload")
            dl = sbx.download("/workspace/data.bin", self.dir / "out.bin")
            self.assertEqual(dl.direction, "download")

            entries = sbx.list_files("/workspace")
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].name, "app.py")
            self.assertTrue(sbx.remove_file("/workspace/data.bin")["ok"])

            sbx.extend(600)
            self.assertEqual(sbx.expires_at, "2026-12-13T13:00:00Z")
            sbx.stop(idempotency_key="idem-stop-1")
            self.assertEqual(sbx.status, "paused")
            self.assertTrue(sbx.persistent)
            self.assertEqual(sbx.paused_at, "2026-12-14T12:00:00Z")
            sbx.start(wait=True, wait_timeout=120, idempotency_key="idem-start-1")
            self.assertEqual(sbx.status, "ready")
            self.assertIsNone(sbx.paused_at)
            sbx.refresh()

        p_sbx = Sandbox.create(persistent=True, flavor="nano", wait=False, options=opts)
        nano_flavor: SandboxFlavor = "nano"
        self.assertEqual(nano_flavor, "nano")
        self.assertEqual(p_sbx.sandbox_id, "sbx_py_1")
        p_sbx.start(wait=False)
        conv = p_sbx.convert_to_vm(
            name="promoted-py",
            flavor="medium",
            ssh_key_ids=[1, 2],
            sealed=True,
            seal_passphrase="secret-seal-passphrase",
            keep_sandbox=True,
            wait_timeout=180,
        )
        self.assertEqual(conv["vm_id"], "vm-promoted-py-1")
        self.assertEqual(conv["key_mode"], "customer")
        self.assertTrue(conv["files_migrated"])
        self.assertFalse(conv["sandbox_deleted"])
        self.assertEqual(conv["ssh_command"], "hippius compute vms ssh vm-promoted-py-1")
        self.assertEqual(p_sbx.converted_vm_id, "vm-promoted-py-1")
        self.assertIsNone(p_sbx.converted_at)

        listed = Sandbox.list(status="ready", limit=10, options=opts)
        self.assertEqual(len(listed), 1)
        fetched = Sandbox.get("sbx_py_1", options=opts)
        self.assertEqual(fetched.sandbox_id, "sbx_py_1")

        verdict = Sandbox.verify_receipt(
            self.dir / "rcpt.json",
            expected_owner_pk="ef" * 32,
            expected_measurement="ab" * 48,
            hippius_bin=str(self.hippius_path),
        )
        self.assertTrue(verdict.verified)
        self.assertEqual(verdict.product, "Genoa")
        verify_argv = self._logged_calls()[-1]["argv"]
        self.assertIn("--expected-owner-pk=" + "ef" * 32, verify_argv)  # type: ignore[arg-type]

        # Verify token was NEVER passed on argv in any call!
        calls = self._logged_calls()
        self.assertGreater(len(calls), 10)
        for call in calls:
            self.assertNotIn(secret_tok, " ".join(call["argv"]))  # type: ignore[arg-type]

    def test_validation_edge_cases_and_not_found_context_exit(self) -> None:
        with self.assertRaises(ValueError):
            Sandbox({}, SandboxClientOptions())

        sbx = Sandbox(
            {"id": "sbx_fallback_id", "size": "medium"},
            SandboxClientOptions(
                hippius_bin=str(self.hippius_path),
                profile="work",
                account="acct_0123456789abcdef0123",
                owner_key_file=self.dir / "owner.key",
                direct=True,
                request_timeout=45,
            ),
        )
        self.assertEqual(sbx.sandbox_id, "sbx_fallback_id")
        self.assertEqual(sbx.flavor, "medium")
        self.assertEqual(sbx.data["id"], "sbx_fallback_id")
        with self.assertRaises(ValueError):
            sbx.exec([])
        with self.assertRaises(ValueError):
            sbx.exec("   ")
        res = sbx.exec("echo hi", timeout=15, env={"K": "V"})
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(len(sbx.list_jobs()), 1)
        sbx.delete(idempotency_key="idem-del-py")

    def test_flag_injection_hardening_and_id_validation(self) -> None:
        opts = SandboxClientOptions(
            hippius_bin=str(self.hippius_path),
            direct=True,
            owner_key_file=self.dir / "owner.key",
        )
        for bad_sbx in ("", "--help", "vm_123", "sbx_bad/id", "sbx_" + "a" * 61, "sbx_bad\n"):
            with self.assertRaises(ValueError):
                Sandbox({"sandbox_id": bad_sbx}, opts)
            with self.assertRaises(ValueError):
                Sandbox.get(bad_sbx, options=opts)

        sbx = Sandbox({"sandbox_id": "sbx_valid-01_OK"}, opts)
        for bad_job in ("", "--yes", "sbx_123", "job_../etc", "job_" + "a" * 61, "job_bad\n"):
            with self.assertRaises(ValueError):
                sbx.get_job(bad_job)
            with self.assertRaises(ValueError):
                sbx.job_logs(bad_job)
            with self.assertRaises(ValueError):
                sbx.kill_job(bad_job)

        # Leading-hyphen local filenames must appear strictly after `--` so clap never treats them as flags
        up = sbx.upload("-bundle.tar", "/workspace/b.tar", mode="0640")
        self.assertEqual(up.direction, "upload")
        self.assertEqual(up.local_path, "-bundle.tar")
        self.assertEqual(up.remote_path, "/workspace/b.tar")

        dl = sbx.download("/workspace/b.tar", "-out.tar")
        self.assertEqual(dl.direction, "download")
        self.assertEqual(dl.local_path, "-out.tar")
        self.assertEqual(dl.remote_path, "/workspace/b.tar")

        calls = self._logged_calls()
        self.assertEqual(len(calls), 2)
        up_argv: list[str] = calls[0]["argv"]  # type: ignore[assignment]
        dl_argv: list[str] = calls[1]["argv"]  # type: ignore[assignment]
        up_dd = up_argv.index("--")
        self.assertEqual(up_argv[up_dd + 1 :], ["-bundle.tar", "sbx_valid-01_OK:/workspace/b.tar"])
        self.assertIn("--mode", up_argv[:up_dd])
        self.assertIn("--direct", up_argv[:up_dd])

        dl_dd = dl_argv.index("--")
        self.assertEqual(dl_argv[dl_dd + 1 :], ["sbx_valid-01_OK:/workspace/b.tar", "-out.tar"])
        self.assertIn("--direct", dl_argv[:dl_dd])

        # Flag injection & positive int validation on convert_to_vm
        for bad_kwargs in (
            {"name": "--evil"},
            {"flavor": "-small"},
            {"flavor": "bad space"},
            {"ssh_identity_file": "--owner-key-file=/etc/passwd"},
            {"ssh_key_ids": [0]},
            {"ssh_key_ids": [-1]},
            {"ssh_key_ids": [True]},
            {"wait_timeout": 0},
        ):
            with self.assertRaises(ValueError):
                sbx.convert_to_vm(**bad_kwargs)  # type: ignore[arg-type]


# Records every call, whether it saw the token, and answers `--version` with
# FAKE_VERSION_OUTPUT, like the `hippius` script of the retired PyPI `hippius` 0.2.x does.
RECORDING_HIPPIUS_SCRIPT = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys

    with open(os.environ["FAKE_HIPPIUS_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "argv": sys.argv[1:],
            "token": os.environ.get("HIPPIUS_TOKEN"),
            "seal": os.environ.get("HIPPIUS_SEAL_PASSPHRASE"),
        }) + "\\n")
    if sys.argv[1:] == ["--version"]:
        print(os.environ.get("FAKE_VERSION_OUTPUT", ""))
        sys.exit(0)
    print(json.dumps({"sandbox_id": "sbx_probe_1", "status": "ready"}))
    """
)


class HippiusBinaryProbeTests(unittest.TestCase):
    SECRET = "SECRET-TOKEN-probe"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.log_path = self.dir / "calls.jsonl"
        self.saved = {k: os.environ.get(k) for k in ("FAKE_HIPPIUS_LOG", "FAKE_VERSION_OUTPUT", "HIPPIUS_BIN", "PATH", "HIPPIUS_TOKEN")}
        os.environ["FAKE_HIPPIUS_LOG"] = str(self.log_path)
        os.environ.pop("HIPPIUS_BIN", None)
        # A token inherited from the parent environment must not reach the probe either.
        os.environ["HIPPIUS_TOKEN"] = self.SECRET

    def tearDown(self) -> None:
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _fake(self, subdir: str, version_output: str) -> Path:
        d = self.dir / subdir
        d.mkdir()
        path = d / "hippius"
        # The version is baked in, so two fakes on one machine answer differently.
        path.write_text(
            RECORDING_HIPPIUS_SCRIPT.replace(
                'os.environ.get("FAKE_VERSION_OUTPUT", "")', repr(version_output)
            ),
            encoding="utf-8",
        )
        path.chmod(stat.S_IRWXU)
        return path

    def _calls(self) -> list[dict[str, object]]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines()]

    def _get(self, **kwargs: object) -> Sandbox:
        opts = SandboxClientOptions(token=self.SECRET, **kwargs)  # type: ignore[arg-type]
        return Sandbox.get("sbx_probe_1", options=opts)

    def test_legacy_pypi_hippius_on_path_is_refused_before_the_token_is_sent(self) -> None:
        legacy = self._fake("legacy", "hippius 0.2.77")
        os.environ["PATH"] = f"{legacy.parent}{os.pathsep}{self.saved['PATH'] or ''}"
        with self.assertRaises(HippiusBinaryError) as ctx:
            self._get()
        self.assertIn(MIN_CLI_VERSION, str(ctx.exception))
        self.assertIn("0.2.77", str(ctx.exception))
        calls = self._calls()
        self.assertEqual([c["argv"] for c in calls], [["--version"]], "only the probe ran")
        self.assertTrue(all(c["token"] is None for c in calls), "no token reached it")

    def test_unparseable_or_failing_version_is_refused(self) -> None:
        for name, output in (
            ("garbage", "usage: hippius [-h]"),
            ("empty", ""),
            ("rc", "hippius 0.28.0-rc1"),
            ("bare", "0.33.0"),
            ("vprefix", "hippius v0.33.0"),
            ("other", "hipc 0.33.0"),
        ):
            fake = self._fake(name, output)
            with self.assertRaises(HippiusBinaryError):
                self._get(hippius_bin=str(fake))
        self.assertTrue(all(c["argv"] == ["--version"] and c["token"] is None for c in self._calls()))
        with self.assertRaises(HippiusBinaryError):
            self._get(hippius_bin=str(self.dir / "missing" / "hippius"))

        # Output that is not UTF-8 is refused as a binary error, not a UnicodeDecodeError.
        raw = self.dir / "raw" / "hippius"
        raw.parent.mkdir()
        raw.write_text(
            "#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'\\xff\\xfe hippius 0.33.0\\n')\n",
            encoding="utf-8",
        )
        raw.chmod(stat.S_IRWXU)
        with self.assertRaises(HippiusBinaryError):
            self._get(hippius_bin=str(raw))

    def test_a_current_hippius_passes_and_receives_the_token(self) -> None:
        good = self._fake("good", f"hippius {MIN_CLI_VERSION}")
        os.environ["PATH"] = f"{good.parent}{os.pathsep}{self.saved['PATH'] or ''}"
        self.assertEqual(self._get().sandbox_id, "sbx_probe_1")
        probe, call = self._calls()
        self.assertEqual(probe, {"argv": ["--version"], "token": None, "seal": None})
        self.assertEqual(call["token"], self.SECRET)
        self.assertEqual(call["argv"][-3:], ["get", "--", "sbx_probe_1"])  # type: ignore[index]

    def test_hippius_bin_overrides_path_and_is_checked_too(self) -> None:
        legacy = self._fake("legacy", "hippius 0.2.77")
        good = self._fake("good", "hippius 0.33.0")
        os.environ["PATH"] = f"{legacy.parent}{os.pathsep}{self.saved['PATH'] or ''}"
        os.environ["HIPPIUS_BIN"] = str(good)
        self.assertEqual(self._get().sandbox_id, "sbx_probe_1")
        self.assertEqual([c["argv"][0] for c in self._calls()], ["--version", "--output"])

        # An explicit `hippius_bin` wins over HIPPIUS_BIN, and HIPPIUS_BIN is probed like PATH.
        self.log_path.unlink()
        with self.assertRaises(HippiusBinaryError):
            self._get(hippius_bin=str(legacy))
        os.environ["HIPPIUS_BIN"] = str(legacy)
        with self.assertRaises(HippiusBinaryError) as ctx:
            self._get()
        self.assertIn("HIPPIUS_BIN", str(ctx.exception))
        self.assertTrue(all(c["argv"] == ["--version"] and c["token"] is None for c in self._calls()))


if __name__ == "__main__":
    unittest.main()
