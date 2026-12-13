# hippius

This package builds the binary-only wheel for `hipc`, the command-line tool for the Hippius
console: accounts, billing, S3, Drive and Hub plans, CDN zones, Authoritative DNS, and
confidential compute and sandboxes. It is a single binary with no Python code.

Until `PYPI_PUBLISH` is enabled on `thenervelab/hippius-cli` (`hippius` on PyPI currently
serves the legacy 0.2.77 Python SDK), install `hipc` via one of the two live channels:

```sh
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
# or with Homebrew:
brew trust thenervelab/tap && brew install thenervelab/tap/hipc
```

To install the official Python Confidential Sandboxes SDK (`hippius-sandbox`, which wraps
`hipc`), install directly from GitHub:

```sh
pip install "git+https://github.com/thenervelab/hippius-cli.git#subdirectory=sdk/python"
```

**Warning:** do **not** run `pip install hipc` — `hipc` on PyPI is an unrelated third-party
package, not Hippius.

Wheels are built for macOS (Apple silicon and Intel) and Linux (x86_64 and aarch64).
