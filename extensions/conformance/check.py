#!/usr/bin/env python3
"""Check a hippius extension binary against hippius extension contract v1.

Usage: python3 check.py BINARY [--contract PATH]

BINARY is the extension program, such as ./dist/hippius-drive/hippius-drive. The script runs it
about a dozen times, each with a clean environment, a temporary HOME, stdin closed, and a
sentinel token in HIPPIUS_TOKEN, and checks what it prints and how it exits:

- `__hippius metadata` and `__hippius schema`: their shape, and every leaf's last word on hippius's
  verb shelf (or a noun leaf that only reads).
- The JSON error object and exit code of each refusal the contract fixes: an unknown
  command, `files delete` without `--yes`, `key import` with no terminal and at a terminal
  with `CI` or `AI_AGENT` set, `HIPPIUS_EXT_CONTRACT=99`, and a handoff whose Drive URL, from the
  environment (`HIPPIUS_SERVER_URL`), names another host: the refusal must name that host, and
  the same handoff without it must not be refused the same way.
- Text mode's `error:` lines, exit codes 0, 1, and 2 only, and the token in no output,
  `--debug` included.

No case needs the network: each refusal must come before any request. The runs point the
proxy variables at a closed local port, so a run that does try to connect fails rather than
reach a server; a handoff run must ignore them anyway. contract-v1.json beside this script
holds hippius's error table and verb shelf; hippius's own tests keep it equal to the binary's.

Exit status: 0 when every check passes, 1 when one fails, 2 on a usage error. Python 3.10 or
later, standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import pty
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TIMEOUT_SECONDS = 120
# A run with a terminal on stdin and stderr: a program that prompts there hangs, so it gets less.
TTY_TIMEOUT_SECONDS = 10
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
TEXT_LABELS = ("error: ", "hint: ", "note: ", "warning: ", "debug: ")
# A host no handoff may send to: `.invalid` never resolves (RFC 2606). A refusal of it names it.
ELSEWHERE_HOST = "drive.conformance.invalid"
ELSEWHERE = f"https://{ELSEWHERE_HOST}"


def dead_proxy() -> str:
    """A loopback origin that refuses every connection, for the proxy variables: never a fixed
    port such as 9, where something may listen. Linux refuses a connection to a socket that is
    bound and not listening, so that socket is held for the life of the kit and no other
    socket can take its port. Elsewhere a connection to such a socket is dropped rather than
    refused, so the port is bound and released; the kit starts no server that could take it."""
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]
    if sys.platform.startswith("linux"):
        _HELD.append(held)
    else:
        held.close()
    return f"http://127.0.0.1:{port}"


_HELD: list[socket.socket] = []
DEAD_PROXY = dead_proxy()


class Checker:
    def __init__(self, binary: str, contract: dict[str, Any], home: Path) -> None:
        self.binary = binary
        self.contract = contract
        self.home = home
        self.token = "hipc_pat_conformance_" + secrets.token_hex(16)
        self.failures: list[str] = []
        self.passed = 0
        self.outputs: list[tuple[str, str]] = []
        self.codes = {row["code"]: row["exit"] for row in contract["errors"]}
        self.metadata: dict[str, Any] = {}

    # -- running ---------------------------------------------------------------------------

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "LANG": "C.UTF-8",
            "HIPPIUS_TOKEN": self.token,
        }
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"):
            env[name] = DEAD_PROXY
        env.update(extra or {})
        return env

    def run(
        self,
        label: str,
        args: list[str],
        extra: dict[str, str] | None = None,
        tty: bool = False,
    ):
        """Runs the program with stdout a pipe; stdin closed, or, with `tty`, stdin and stderr
        a terminal (a pty), so only the environment can make it refuse to prompt."""
        if tty:
            return self.run_on_a_terminal(label, args, extra)
        try:
            done = subprocess.run(
                [self.binary, *args],
                env=self.env(extra),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=TIMEOUT_SECONDS,
                cwd=self.home,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self.fail(label, f"did not finish within {TIMEOUT_SECONDS} seconds")
            return None
        return self.finished(label, done.returncode, done.stdout, done.stderr)

    def run_on_a_terminal(self, label: str, args: list[str], extra: dict[str, str] | None):
        """The run with stdin and stderr on a pty. Both outputs are read while the program
        runs, under one deadline: macOS may drop what is left on the pty once the program's
        side closes, and a program that waits for input must not hang the check. The program
        starts in a session of its own, so it has no controlling terminal and cannot open the
        developer's `/dev/tty`."""
        main, child = pty.openpty()
        try:
            process = subprocess.Popen(
                [self.binary, *args],
                env=self.env(extra),
                stdin=child,
                stdout=subprocess.PIPE,
                stderr=child,
                cwd=self.home,
                start_new_session=True,
            )
        finally:
            os.close(child)
        assert process.stdout is not None
        stdout_fd = process.stdout.fileno()
        output = {main: b"", stdout_fd: b""}
        open_fds = set(output)
        deadline = time.monotonic() + TTY_TIMEOUT_SECONDS
        timed_out = False
        try:
            while open_fds:
                left = deadline - time.monotonic()
                if left <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select(list(open_fds), [], [], left)
                for fd in ready:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:  # EIO on Linux: the program's side of the pty is closed
                        chunk = b""
                    if chunk:
                        output[fd] += chunk
                    else:
                        open_fds.discard(fd)
            if not timed_out:
                try:
                    process.wait(timeout=max(deadline - time.monotonic(), 0.1))
                except subprocess.TimeoutExpired:
                    timed_out = True
        finally:
            if timed_out:
                process.kill()
                process.wait()
            process.stdout.close()
            os.close(main)
        if timed_out:
            self.outputs.append((label, b"".join(output.values()).decode("utf-8", "replace")))
            self.fail(
                label,
                f"did not finish within {TTY_TIMEOUT_SECONDS} seconds: a prompt waits for "
                "input that no one gives",
            )
            return None
        # The terminal turns each newline into CR LF.
        err = output[main].replace(b"\r\n", b"\n")
        return self.finished(label, process.returncode, output[stdout_fd], err)

    def finished(self, label: str, code: int, stdout: bytes, stderr: bytes):
        out = stdout.decode("utf-8", "replace")
        err = stderr.decode("utf-8", "replace")
        self.outputs.append((label, out + err))
        if code not in (0, 1, 2):
            self.fail(label, f"exit code {code}; only 0, 1, and 2 exist")
        return code, out, err

    # -- reporting -------------------------------------------------------------------------

    def fail(self, label: str, why: str) -> None:
        self.failures.append(f"{label}: {why}")
        print(f"FAIL {label}: {why}")

    def ok(self, label: str) -> None:
        self.passed += 1
        print(f"ok   {label}")

    # -- the checks ------------------------------------------------------------------------

    def check_metadata(self) -> None:
        label = "__hippius metadata"
        ran = self.run(label, ["__hippius", "metadata"], {"HIPPIUS_TOKEN": ""})
        if ran is None:
            return
        code, out, _ = ran
        if code != 0:
            return self.fail(label, f"exit {code}, expected 0")
        doc = parse_json(out)
        if not isinstance(doc, dict):
            return self.fail(label, "stdout is not one JSON object")
        problems = []
        if doc.get("contract") != 1 or isinstance(doc.get("contract"), bool):
            problems.append("contract is not the number 1")
        for field in ("name", "about"):
            if not nonempty_str(doc.get(field)):
                problems.append(f"{field} is not a non-empty string")
        for field in ("version", "min_host"):
            if not (isinstance(doc.get(field), str) and SEMVER.match(doc[field])):
                problems.append(f"{field} is not a version X.Y.Z")
        groups = doc.get("groups")
        if not (isinstance(groups, list) and groups and all(nonempty_str(g) for g in groups)):
            problems.append("groups is not a non-empty list of names")
        if problems:
            return self.fail(label, "; ".join(problems))
        self.metadata = doc
        self.ok(label)

    def check_schema(self) -> None:
        label = "__hippius schema"
        ran = self.run(label, ["__hippius", "schema"], {"HIPPIUS_TOKEN": ""})
        if ran is None:
            return
        code, out, _ = ran
        if code != 0:
            return self.fail(label, f"exit {code}, expected 0")
        doc = parse_json(out)
        commands = doc.get("commands") if isinstance(doc, dict) else None
        if not (isinstance(commands, list) and commands):
            return self.fail(label, "no non-empty commands array")
        groups = set(self.metadata.get("groups", []))
        verbs, nouns = set(self.contract["verbs"]), set(self.contract["nouns"])
        effects = set(self.contract["effects"])
        problems, seen = [], set()
        for command in commands:
            path = command.get("path") if isinstance(command, dict) else None
            if not (isinstance(path, list) and len(path) >= 2 and all(nonempty_str(w) for w in path)):
                problems.append(f"a command's path is not a list of two words or more: {path!r}")
                continue
            where = " ".join(path)
            if groups and path[0] not in groups:
                problems.append(f"{where}: starts in no group of the metadata")
            seen.add(path[0])
            if not nonempty_str(command.get("about")):
                problems.append(f"{where}: no about")
            effect = command.get("effect")
            if effect not in effects:
                problems.append(f"{where}: effect {effect!r} is not one of {sorted(effects)}")
            if not isinstance(command.get("confirmation"), bool):
                problems.append(f"{where}: confirmation is not a boolean")
            for field in ("flags", "args"):
                if not isinstance(command.get(field), list):
                    problems.append(f"{where}: {field} is not a list")
            word = path[-1]
            if word in nouns:
                if effect != "read":
                    problems.append(f"{where}: a noun leaf must only read")
            elif word not in verbs:
                problems.append(f"{where}: {word!r} is not on hippius's verb shelf")
            if effect == "delete" and command.get("confirmation") is not True:
                problems.append(f"{where}: a delete must need --yes")
        missing = groups - seen
        if missing:
            problems.append(f"no command in the groups {sorted(missing)}")
        if problems:
            return self.fail(label, "; ".join(problems))
        self.ok(label)

    def expect_error(
        self,
        label: str,
        args: list[str],
        code: str,
        extra: dict[str, str] | None = None,
        hint_has: str | None = None,
        names: str | None = None,
        tty: bool = False,
    ) -> dict[str, Any] | None:
        """Checks that the run fails with `code`, and returns its error object. `names` is a
        word the message, hint, or details must hold, so the refusal is the one meant and not
        another that the same run also meets."""
        ran = self.run(label, args, extra, tty)
        if ran is None:
            return None
        exit_code, out, err = ran
        problems = []
        expected_exit = self.codes[code]
        if exit_code != expected_exit:
            problems.append(f"exit {exit_code}, expected {expected_exit}")
        if out:
            problems.append(f"stdout is not empty: {out[:200]!r}")
        error = error_object(err)
        if error is None:
            problems.append(f"stderr is not one JSON error object: {err[:300]!r}")
        else:
            problems.extend(self.error_problems(error))
            if error.get("code") != code:
                problems.append(f"code {error.get('code')!r}, expected {code!r}")
            if hint_has and hint_has not in (error.get("hint") or ""):
                problems.append(f"the hint does not name {hint_has!r}")
            said = json.dumps([error.get("message"), error.get("hint"), error.get("details")])
            if names and names not in said:
                problems.append(
                    f"the message, hint, and details do not name {names!r}, so the refusal "
                    "may be for another reason"
                )
        if problems:
            self.fail(label, "; ".join(problems))
            return None
        self.ok(label)
        return error

    def check_handoff_control(self, refusal: dict[str, Any] | None) -> None:
        """The same handoff with no foreign Drive URL is not refused the same way: a program
        that refuses every handoff run (say, for no enrolled drive) fails here."""
        label = "handoff with no foreign Drive URL is not that refusal"
        if refusal is None:
            return self.fail(label, "the foreign-host refusal failed, so there is nothing to compare")
        ran = self.run(label, ["files", "list"], self.handoff_env())
        if ran is None:
            return
        _, _, err = ran
        error = error_object(err)
        if error is not None and (
            error.get("message") == refusal.get("message") or ELSEWHERE_HOST in json.dumps(error)
        ):
            return self.fail(label, f"refused as the foreign host was: {error.get('message')!r}")
        self.ok(label)

    def error_problems(self, error: dict[str, Any]) -> list[str]:
        problems = []
        fields = self.contract["error_fields"]
        if list(error) != fields:
            problems.append(f"fields {list(error)}, expected {fields}")
        code = error.get("code")
        if code not in self.codes:
            problems.append(f"code {code!r} is not in hippius's table")
        if not nonempty_str(error.get("message")):
            problems.append("message is not a non-empty string")
        for field in ("hint", "request_id"):
            if error.get(field) is not None and not isinstance(error.get(field), str):
                problems.append(f"{field} is neither a string nor null")
        if self.codes.get(code) == 2 and not nonempty_str(error.get("hint")):
            problems.append("an exit-2 failure has no hint")
        if not isinstance(error.get("retryable"), bool):
            problems.append("retryable is not a boolean")
        if error.get("side_effects") not in ("none", "partial"):
            problems.append("side_effects is not none or partial")
        for field in ("http_status", "retry_after_ms"):
            value = error.get(field)
            if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                problems.append(f"{field} is neither an integer nor null")
        if error.get("details") is not None and not isinstance(error.get("details"), dict):
            problems.append("details is neither an object nor null")
        return problems

    def check_text_mode(self) -> None:
        label = "text mode: an unknown command"
        ran = self.run(label, ["--output", "text", "files", "no-such-verb"])
        if ran is None:
            return
        exit_code, out, err = ran
        lines = [line for line in err.splitlines() if line]
        problems = []
        if exit_code != 2:
            problems.append(f"exit {exit_code}, expected 2")
        if out:
            problems.append("stdout is not empty")
        if not lines or not lines[0].startswith("error: "):
            problems.append(f"stderr does not start with 'error: ': {err[:200]!r}")
        unlabelled = [line for line in lines if not line.startswith(TEXT_LABELS)]
        if unlabelled:
            problems.append(f"lines without a label: {unlabelled[:3]!r}")
        if problems:
            return self.fail(label, "; ".join(problems))
        self.ok(label)

    def handoff_env(self, **extra: str) -> dict[str, str]:
        env = {
            "HIPPIUS_EXT_HANDOFF": "1",
            "HIPPIUS_EXT_CONTRACT": "1",
            "HIPPIUS_EXT_VERSION": self.metadata.get("min_host", "0.21.0"),
            "HIPPIUS_EXT_PROFILE": "default",
            "HIPPIUS_TOKEN_ORIGIN": self.contract["token_origin"],
        }
        env.update(extra)
        return env

    def check_no_token(self) -> None:
        label = "no token in any output"
        leaks = [where for where, text in self.outputs if self.token in text]
        if leaks:
            return self.fail(label, f"the token is printed by: {leaks}")
        self.ok(label)

    def run_all(self) -> None:
        self.check_metadata()
        self.check_schema()
        self.expect_error("an unknown command", ["files", "no-such-verb"], "usage")
        self.expect_error(
            "an unknown command, --debug", ["--debug", "files", "no-such-verb"], "usage"
        )
        self.expect_error(
            "files delete without --yes",
            ["files", "delete", "conformance/x"],
            "confirmation_required",
            hint_has="--yes",
        )
        self.expect_error("key import with no terminal", ["key", "import"], "usage")
        for name in ("AI_AGENT", "CI"):
            self.expect_error(
                f"key import at a terminal with {name} set",
                ["key", "import"],
                "usage",
                {name: "1"},
                tty=True,
            )
        self.expect_error(
            "HIPPIUS_EXT_CONTRACT=99",
            ["files", "list"],
            "extension_incompatible",
            {"HIPPIUS_EXT_CONTRACT": "99"},
            hint_has="hippius drive install",
        )
        refusal = self.expect_error(
            "handoff with HIPPIUS_SERVER_URL elsewhere, --debug",
            ["--debug", "files", "list"],
            "usage",
            self.handoff_env(HIPPIUS_SERVER_URL=ELSEWHERE),
            names=ELSEWHERE_HOST,
        )
        self.check_handoff_control(refusal)
        self.check_text_mode()
        self.check_no_token()


def parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def error_object(stderr: str) -> dict[str, Any] | None:
    """The one JSON error object on stderr. `--debug` lines (`debug: ...`) may come before it
    (tenet 4), and are left out; the token check still reads them."""
    kept = "\n".join(line for line in stderr.splitlines() if not line.startswith("debug: "))
    doc = parse_json(kept)
    if isinstance(doc, dict) and list(doc) == ["error"] and isinstance(doc["error"], dict):
        return doc["error"]
    return None


def nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary", help="the extension program to check")
    parser.add_argument(
        "--contract",
        default=str(HERE / "contract-v1.json"),
        help="the contract file (default: contract-v1.json beside this script)",
    )
    args = parser.parse_args(argv)
    binary = os.path.abspath(args.binary) if os.sep in args.binary else args.binary
    with open(args.contract, encoding="utf-8") as file:
        contract = json.load(file)
    if contract.get("contract") != 1:
        print(f"check.py: {args.contract} is not contract 1", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="hippius-conformance-") as home:
        os.chmod(home, 0o700)
        checker = Checker(binary, contract, Path(home))
        checker.run_all()
    total = checker.passed + len(checker.failures)
    print(f"\n{checker.passed} of {total} checks passed")
    return 1 if checker.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
