"""check.py against a fake extension that meets the contract, and against each way to break it.

Run: python3 -m unittest discover -s extensions/conformance/selftest
"""

import os
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE.parent / "check.py"
FAKE = HERE / "fake_extension.py"


def check(breaks=""):
    env = dict(os.environ, FAKE_BREAK=breaks)
    # check.py clears the environment of its runs, so the defect rides in a wrapper script.
    wrapper = HERE / f".fake-{breaks or 'ok'}"
    wrapper.write_text(f"#!/bin/sh\nFAKE_BREAK='{breaks}' exec '{sys.executable}' '{FAKE}' \"$@\"\n")
    wrapper.chmod(0o755)
    try:
        return subprocess.run([sys.executable, str(CHECK), str(wrapper)], env=env,
                              capture_output=True, text=True, check=False)
    finally:
        wrapper.unlink()


class CheckTest(unittest.TestCase):
    def test_a_conforming_extension_passes(self):
        done = check()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("FAIL", done.stdout)

    def test_each_defect_fails_its_check(self):
        for breaks, failed in [
            ("token", "FAIL no token in any output"),
            ("exit", "only 0, 1, and 2 exist"),
            ("verb", "'destroy' is not on hippius's verb shelf"),
            ("yes", "FAIL files delete without --yes"),
            ("host", "FAIL handoff with no foreign Drive URL is not that refusal"),
            (
                "same",
                "FAIL handoff with no foreign Drive URL is not that refusal: refused as the "
                "foreign host was",
            ),
            ("agent", "FAIL key import at a terminal with AI_AGENT set"),
        ]:
            with self.subTest(breaks=breaks):
                done = check(breaks)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn(failed, done.stdout)


if __name__ == "__main__":
    unittest.main()
