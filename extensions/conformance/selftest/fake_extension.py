#!/usr/bin/env python3
"""A minimal extension that meets contract v1, for check.py's own tests (test_check.py).

`FAKE_BREAK` names one way to break it, so the tests see check.py fail: `token` prints the
token, `exit` exits 3, `verb` adds an off-shelf leaf, `yes` deletes without `--yes`, `host`
refuses every handoff run alike without naming the host, `same` refuses every handoff run with
one message and the host it read in `details` (the default one when none is set), `agent`
prompts at a terminal though `CI` or `AI_AGENT` is set.
"""

import json
import os
import sys

BREAK = os.environ.get("FAKE_BREAK", "")
HOSTS = ("https://eu-central-1-arion.hippius.com", "https://us-east-1-arion.hippius.com")
FIELDS = ("code", "message", "request_id", "hint", "retryable", "side_effects",
          "http_status", "retry_after_ms", "details")


def fail(code, message, hint, exit_code=2, details=None):
    if BREAK == "token":
        message += " " + os.environ.get("HIPPIUS_TOKEN", "")
    if "--debug" in sys.argv:
        print("debug: GET https://eu-central-1-arion.hippius.com/ (not sent)", file=sys.stderr)
    if "--output" in sys.argv and "text" in sys.argv:
        print(f"error: {message}\nhint: {hint}", file=sys.stderr)
    else:
        error = dict.fromkeys(FIELDS)
        error.update(code=code, message=message, hint=hint, retryable=False, side_effects="none",
                     details=details)
        print(json.dumps({"error": error}), file=sys.stderr)
    sys.exit(3 if BREAK == "exit" else exit_code)


def leaf(path, effect, confirmation=False):
    return {"path": path, "about": "A leaf", "effect": effect,
            "confirmation": confirmation, "flags": [], "args": []}


def main():
    words = [w for w in sys.argv[1:] if not w.startswith("--")]
    if words[:2] == ["__hipc", "metadata"]:
        print(json.dumps({"contract": 1, "name": "drive", "version": "0.3.0",
                          "min_hipc": "0.21.0", "groups": ["files", "key"], "about": "Drive"}))
        return
    if words[:2] == ["__hipc", "schema"]:
        commands = [leaf(["files", "list"], "read"), leaf(["files", "delete"], "delete", True),
                    leaf(["key", "status"], "read"), leaf(["key", "import"], "write")]
        if BREAK == "verb":
            commands.append(leaf(["files", "destroy"], "delete", True))
        print(json.dumps({"commands": commands}))
        return
    if os.environ.get("HIPC_CONTRACT", "1") != "1":
        fail("extension_incompatible", "this hipc-drive speaks contract 1",
             "ask the user to run `brew upgrade thenervelab/tap/hipc-drive`")
    if os.environ.get("HIPC_HANDOFF") == "1" and BREAK == "host":
        fail("usage", "no drive is enrolled", "run `hipc-drive key import` in a terminal")
    if os.environ.get("HIPC_HANDOFF") == "1":
        server = os.environ.get("HIPPIUS_SERVER_URL")
        config = os.path.expanduser("~/.config/hippius-drive/config.toml")
        if os.path.exists(config) and not server:
            server = open(config, encoding="utf-8").read().split('"')[1]
        if BREAK == "same":
            fail("usage", "the Drive URL names another host", "unset `HIPPIUS_SERVER_URL`",
                 details={"server": server or HOSTS[0]})
        if server and server.rstrip("/") not in HOSTS:
            fail("usage", f"the Drive URL names another host, `{server}`",
                 "unset `HIPPIUS_SERVER_URL`")
    if words == ["files", "delete", "conformance/x"]:
        if BREAK != "yes" and "--yes" not in sys.argv:
            fail("confirmation_required", "this would delete `conformance/x`, and `--yes` was "
                 "not passed", "pass `--yes` to confirm")
        return
    if words == ["key", "import"]:
        program = BREAK != "agent" and (os.environ.get("CI") is not None
                                         or os.environ.get("AI_AGENT", "") not in ("", "0"))
        if program or not (os.isatty(0) and os.isatty(2)):
            fail("usage", "`key import` runs only at a terminal", "run it in your own terminal")
        print("recovery phrase: ", end="", file=sys.stderr, flush=True)
        sys.stdin.readline()
        print("{}")
        return
    if words == ["files", "list"]:
        print(json.dumps({"items": [], "next_page_token": None}))
        return
    fail("usage", f"no command `{' '.join(words)}`", "run `hipc-drive --help`")


main()
