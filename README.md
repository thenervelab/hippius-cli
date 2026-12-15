# hipc

`hipc` is the Hippius command line, for people and coding agents. It drives everything the console at https://console.hippius.com manages: accounts, projects, and teams, billing and plans, S3 buckets and tokens, the Hub registry, confidential VMs, single-use confidential sandboxes, and App Engine apps, managed Kubernetes and PostgreSQL, GitHub Actions runners, CDN and WAF, Authoritative DNS, the private network, and support. Apart from files copied into or out of a confidential sandbox (`hipc sandbox cp`) and support attachments, it does not move storage data: S3 objects go through an S3 client such as the AWS CLI or rclone, Drive files through the Drive apps, and Hub models and container images through stock `huggingface_hub` (`hf`), `docker`, or `oras`.

At a terminal it talks to a person. On a pipe it talks to a program: output is JSON, an error is one JSON object, and nothing prompts or pages. [TENETS.md](TENETS.md) is the contract.

## Install

macOS (Apple silicon and Intel) and Linux (x86_64 and aarch64).

If Homebrew has the IPFS-era `hipc` 0.0.x (`brew list --versions hipc` shows it), run `brew uninstall hipc` first, so the old one does not come first on `PATH`, or move it onto this one with Homebrew as below.

```sh
# into ~/.local/bin, no root, verifies the release's cosign signature when cosign >= 3.0 is on
# PATH (falls back with a warning to SHA-256 verification when cosign is not installed unless
# HIPC_INSTALL_REQUIRE_COSIGN=1 is set; HIPC_INSTALL_SKIP_SIGNATURE=1 skips signature checks)
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
```

Or with Homebrew:

```sh
brew trust thenervelab/tap
brew install thenervelab/tap/hipc
```

- Homebrew: version 6.0.0 and later load a formula from a third-party tap only once the tap or the formula is trusted. Installing by the full name trusts that formula, but a command that names it by its short name, such as `brew upgrade hipc`, is refused until then, so the `brew trust` line trusts the whole tap. Homebrew before 6.0.0 does not need it, and one before 5.1.15 answers it with `Unknown command: brew trust`, which is harmless: the install line still runs. Each release updates the formula, and `brew upgrade hipc` installs it. The tap's `hipc` was the IPFS-era tool of that name, version 0.0.x. On a machine that has it, `brew trust thenervelab/tap` and then `brew upgrade hipc` move it onto this one.
- Python SDK (`hippius-sandbox`, wraps `hipc`): `pip install "git+https://github.com/thenervelab/hippius-cli.git@v0.28.0#subdirectory=sdk/python"`.
- PyPI (`hippius`, native binary wheels for macOS Apple silicon/Intel and static Linux x86_64/aarch64): `pip install --upgrade hippius`, `uv tool install hippius`, or `pipx install hippius` (installs the `hipc` command, superseding the retired 0.2.x IPFS Python SDK). **Do not run** `pip install hipc`: `hipc` on PyPI is an unrelated third-party package, not Hippius.

Then check it:

```sh
hipc version
```

## Log in

Sign in through your browser with a device code, or paste a token created at https://console.hippius.com/dashboard/settings (or from the 12-word access-key sign-in at https://docs.hippius.com/use/wallet-login; `hipc` never asks for your 12 words):

```sh
hipc auth login                     # approve in the browser; --no-browser on headless/SSH hosts
hipc auth login --paste             # or paste a token at the hidden prompt
hipc auth status
```

The token never goes on the command line. `hipc auth logout --yes` revokes the token `hipc auth login --web` stored on the server and removes it locally; a token stored from a file or pasted may be in use elsewhere, so it is removed locally only unless `--revoke` is passed (`hipc auth logout --local-only --yes` removes every token locally without revoking it). A logout also clears the profile's account, project, and billing selections. For a single run, set `HIPPIUS_TOKEN` instead.

## First commands

```sh
hipc account get
hipc billing balance
hipc s3 buckets list
hipc compute vms list --json
hipc s3 buckets create photos --dry-run
```

- `--dry-run` shows the requests and sends nothing.
- A command that spends money, deletes, revokes, rotates, or cancels asks first, and needs `--yes` outside a terminal.
- A command that prints a secret needs `--reveal`.
- `--help` works at every level, from `hipc --help` down to one command, and every page ends with examples.

## For agents

Point the agent at [docs/agents.md](docs/agents.md), about 2,000 tokens. From there it finds a command with `hipc --help` and `hipc schema s3 buckets`, previews a write with `--dry-run`, and asks the user before it adds `--yes`. Output is JSON on a pipe, and a failure is one JSON object on stderr with a `code` and a `hint`.

## Read more

- [docs/getting-started.md](docs/getting-started.md): install options, login, text and JSON, accounts and projects, profiles, completions.
- [docs/agents.md](docs/agents.md): how an agent finds and runs a command for its user.
- [docs/user-journeys.md](docs/user-journeys.md): fourteen scenarios with their commands in order.
- [TENETS.md](TENETS.md): the contract, tenet by tenet.

`hipc completions bash` (or `zsh`, `fish`, `elvish`, `powershell`) prints a completion script.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), and [ARCHITECTURE.md](ARCHITECTURE.md) for how the code is laid out. Report a security problem privately, as [SECURITY.md](SECURITY.md) says. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
