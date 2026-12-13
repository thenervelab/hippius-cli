# hippius

This package installs `hipc`, the command-line tool for the Hippius console: accounts,
billing, S3, Drive and Hub plans, CDN zones, Authoritative DNS, and confidential compute and
sandboxes. It is a single binary with no Python code.

```sh
pip install hippius-cli            # or: uv tool install hippius-cli, pipx install hippius-cli
uvx --from hippius hipc --version  # or via the `hippius` wheel once PYPI_PUBLISH is enabled
hipc --help
```

Install `hippius-cli` (or `hippius` once `PYPI_PUBLISH` is enabled) to get the `hipc` command.
Warning: `pip install hipc` on PyPI installs an unrelated third-party package, not Hippius.

Wheels exist for macOS (Apple silicon and Intel) and Linux (x86_64 and aarch64).
