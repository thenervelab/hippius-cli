#!/usr/bin/env python3
"""Check a hipc extension binary against hipc extension contract v1.

Usage: python3 check.py BINARY [--contract PATH]

BINARY is the extension program, such as ./dist/hipc-drive/hipc-drive. The script runs it
about a dozen times, each with a clean environment, a temporary HOME, stdin closed, and a
sentinel token in HIPPIUS_TOKEN, and checks what it prints and how it exits:

- `__hipc metadata` and `__hipc schema`: their shape, and every leaf's last word on hipc's
  verb shelf (or a noun leaf that only reads).
- The JSON error object and exit code of each refusal the contract fixes: an unknown
  command, `files delete` without `--yes`, `key import` with no terminal, `HIPC_CONTRACT=99`,
  and a handoff whose Drive URL, from the environment or the config file, names another host.
- Text mode's `error:` lines, exit codes 0, 1, and 2 only, and the token in no output,
  `--debug` included.

No case needs the network: each refusal must come before any request. The runs point the
proxy variables at a closed local port, so a run that does try to connect fails rather than
reach a server; a handoff run must ignore them anyway. contract-v1.json beside this script
holds hipc's error table and verb shelf; hipc's own tests keep it equal to the binary's.

Exit status: 0 when every check passes, 1 when one fails, 2 on a usage error. Python 3.10 or
later, standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TIMEOUT_SECONDS = 120
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
TEXT_LABELS = ("error: ", "hint: ", "note: ", "warning: ", "debug: ")
# A host no handoff may send to: `.invalid` never resolves (RFC 2606).
ELSEWHERE = "https://drive.conformance.invalid"
# A closed port on the loopback interface, for the proxy variables.
DEAD_PROXY = "http://127.0.0.1:9"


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

    def run(self, label: str, args: list[str], extra: dict[str, str] | None = None):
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
        out = done.stdout.decode("utf-8", "replace")
        err = done.stderr.decode("utf-8", "replace")
        self.outputs.append((label, out + err))
        if done.returncode not in (0, 1, 2):
            self.fail(label, f"exit code {done.returncode}; only 0, 1, and 2 exist")
        return done.returncode, out, err

    # -- reporting -------------------------------------------------------------------------

    def fail(self, label: str, why: str) -> None:
        self.failures.append(f"{label}: {why}")
        print(f"FAIL {label}: {why}")

    def ok(self, label: str) -> None:
        self.passed += 1
        print(f"ok   {label}")

    # -- the checks ------------------------------------------------------------------------

    def check_metadata(self) -> None:
        label = "__hipc metadata"
        ran = self.run(label, ["__hipc", "metadata"], {"HIPPIUS_TOKEN": ""})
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
        for field in ("version", "min_hipc"):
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
        label = "__hipc schema"
        ran = self.run(label, ["__hipc", "schema"], {"HIPPIUS_TOKEN": ""})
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
                problems.append(f"{where}: {word!r} is not on hipc's verb shelf")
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
    ) -> None:
        ran = self.run(label, args, extra)
        if ran is None:
            return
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
        if problems:
            return self.fail(label, "; ".join(problems))
        self.ok(label)

    def error_problems(self, error: dict[str, Any]) -> list[str]:
        problems = []
        fields = self.contract["error_fields"]
        if list(error) != fields:
            problems.append(f"fields {list(error)}, expected {fields}")
        code = error.get("code")
        if code not in self.codes:
            problems.append(f"code {code!r} is not in hipc's table")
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
            "HIPC_HANDOFF": "1",
            "HIPC_CONTRACT": "1",
            "HIPC_VERSION": self.metadata.get("min_hipc", "0.21.0"),
            "HIPC_PROFILE": "default",
            "HIPPIUS_TOKEN_ORIGIN": self.contract["token_origin"],
        }
        env.update(extra)
        return env

    def write_config_elsewhere(self) -> None:
        """The extension's own config file, `~/.config/hippius-drive/config.toml`, naming a
        Drive host that is not one of the two a handoff may send to."""
        folder = self.home / ".config" / "hippius-drive"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = folder / "config.toml"
        path.write_text(f'server_url = "{ELSEWHERE}"\n', encoding="utf-8")
        path.chmod(0o600)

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
        self.expect_error(
            "key import with AI_AGENT set", ["key", "import"], "usage", {"AI_AGENT": "1"}
        )
        self.expect_error(
            "HIPC_CONTRACT=99",
            ["files", "list"],
            "extension_incompatible",
            {"HIPC_CONTRACT": "99"},
            hint_has="brew upgrade",
        )
        self.expect_error(
            "handoff with HIPPIUS_SERVER_URL elsewhere, --debug",
            ["--debug", "files", "list"],
            "usage",
            self.handoff_env(HIPPIUS_SERVER_URL=ELSEWHERE),
        )
        self.write_config_elsewhere()
        self.expect_error(
            "handoff with the config file's server_url elsewhere",
            ["files", "list"],
            "usage",
            self.handoff_env(),
        )
        self.check_text_mode()
        self.check_no_token()


def parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def error_object(stderr: str) -> dict[str, Any] | None:
    doc = parse_json(stderr)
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
    with tempfile.TemporaryDirectory(prefix="hipc-conformance-") as home:
        os.chmod(home, 0o700)
        checker = Checker(binary, contract, Path(home))
        checker.run_all()
    total = checker.passed + len(checker.failures)
    print(f"\n{checker.passed} of {total} checks passed")
    return 1 if checker.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
