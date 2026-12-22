# Getting started

From nothing to a logged-in `hippius`. The [README](../README.md) is the short version; [agents.md](agents.md) is the version for programs.

## Install

macOS (Apple silicon and Intel) and Linux (x86_64 and aarch64). The retired IPFS SDK (`hippius` 0.2.x on PyPI) also installed a command named `hippius`. `pip show hippius` shows its version: upgrade it as below or run `pip uninstall hippius`, so the old one does not come first on `PATH`.

```sh
curl -q --proto '=https' --tlsv1.2 -fsSL https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh | sh
```

- The script installs to `~/.local/bin` (or `$HIPPIUS_INSTALL_DIR`) with no root, verifies the release's `cosign` signature when `cosign` 3.0 or later is on `PATH` (falling back with a `warning:` to `SHA256SUMS` verification over HTTPS when `cosign` is absent unless `HIPPIUS_INSTALL_REQUIRE_COSIGN=1` enforces signature checks, or skipping signature checks when `HIPPIUS_INSTALL_SKIP_SIGNATURE=1` opts out), and checks `SHA256SUMS`. End the pipe with `sh -s -- 0.29.0` to pin a version that ships `hippius`; the releases up to 0.28.0 hold `hipc`, which the script does not install.
- Homebrew: trust the tap, then install by the full name:

  ```sh
  brew trust thenervelab/tap
  brew install thenervelab/tap/hippius
  ```

  Homebrew 6.0.0 and later load a formula from a third-party tap only once the tap or the formula is trusted. Installing by the full name trusts that formula, but a command that names it by its short name, such as `brew upgrade hippius`, is refused until then, so the `brew trust` line trusts the whole tap. Homebrew before 6.0.0 does not need it, and one before 5.1.15 answers it with `Unknown command: brew trust`, which is harmless: the install line still runs. Each release updates the formula, and `brew upgrade hippius` installs it.
- Python SDK (`hippius-sandbox`, wraps `hippius`): `pip install "git+https://github.com/thenervelab/hippius-cli.git@v0.33.0#subdirectory=sdk/python"`.
- PyPI (`hippius`, native binary wheels for macOS Apple silicon/Intel and static Linux x86_64/aarch64): `pip install --upgrade hippius`, `uv tool install hippius`, or `pipx install hippius`. It installs the `hippius` command and replaces the retired 0.2.x IPFS SDK.
- From source: `cargo install --locked --git https://github.com/thenervelab/hippius-cli --tag v0.33.0 hippius-cli`. It needs a C compiler (`cc`) on `PATH`, for the TLS crypto library aws-lc.
- To uninstall, remove the binary; remove `~/.hippius` too to forget the token.

Then run `hippius version`.

### An older `hipc` or `hip` binary

The command was `hipc` up to 0.28.0, and `hip` in the pre-releases. The install script leaves the old one in place, and it never updates again. Remove `~/.local/bin/hipc` and its completion files (`~/.local/share/bash-completion/completions/hipc`, `~/.zfunc/_hipc`, `~/.config/fish/completions/hipc.fish`), and the same for `hip`, then write new ones as [Shell completions](#shell-completions) shows. The config in `~/.hippius` and the `HIPPIUS_*` variables carry over.

## Verifying a download

Each release has a tarball per target, `hippius-<target>.tar.gz`, and a `SHA256SUMS` signed by the release workflow. The macOS binaries are not notarized: after a browser download, run `xattr -d com.apple.quarantine ./hippius`. Check a download with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.0 or later (each release's notes print these lines filled in):

```sh
version=0.29.0                            # the release you downloaded, without the v
file=hippius-aarch64-apple-darwin.tar.gz  # the tarball you downloaded, or install.sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/thenervelab/hippius-cli/.github/workflows/release.yml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
awk -v f="$file" '$2 == f' SHA256SUMS | shasum -a 256 -c -
```

Expect `Verified OK` and `: OK` (`sha256sum -c -` works on Linux too). Anything else: do not use the file.

## Log in

Sign in through your browser with a device code (which mints a scoped personal access token for this machine), or create an API token in [Settings](https://console.hippius.com/dashboard/settings) after signing in at https://console.hippius.com (or via https://docs.hippius.com/use/wallet-login for a 12-word access key; `hippius` never asks for your 12 words):

```sh
hippius auth login                     # approve in the browser; prints URL + code on stderr
hippius auth login --paste             # or paste an existing token at the hidden prompt
hippius auth status
```

- At a terminal, `hippius auth login` starts the browser sign-in (`--web` starts it anywhere else, such as in a script that prints the code for a person). It requests every scope except `account` and `sandbox` by default (`--scopes compute,storage` requests specific scopes, and `--label devbox` sets the machine label; over SSH or with `--no-browser` it prints the URL and code on stderr without opening a browser).
- With manual token login, the token comes from the prompt of `--paste`, stdin, or a file, never the command line. The prompt appears only at a terminal; a script passes `--token-file <path>`, or `--token-file -` for stdin. On macOS, `pbpaste | hippius auth login --token-file -` works too.
- It is stored in `~/.hippius/config.toml` (mode `0600`) and sent only to the API it was stored for. `hippius auth status` shows its last four characters and any stored `token_id`, `token_label`, and `scopes`, never the token.
- `hippius auth logout --yes` revokes the token `hippius auth login --web` stored on the server and removes it from `config.toml`, with the profile's account, project, and billing selections. A token stored from `--token-file` or `--paste` may be in use elsewhere, so it is removed locally only, with a warning, unless you pass `--revoke`; pass `hippius auth logout --local-only --yes` to remove every token locally without revoking it on the server.
- For one run or a pipeline, set `HIPPIUS_TOKEN` instead; it is stored nowhere, and it is sent only to `https://api.hippius.com` unless `HIPPIUS_TOKEN_ORIGIN` names another origin.
- For CI, store only the token, as the runner's `HIPPIUS_TOKEN` secret. Never put a 12-word access key on a runner: it controls the whole account.

## First commands

```sh
hippius account get
hippius billing balance
hippius s3 buckets list
hippius status
hippius s3 buckets create photos --dry-run
hippius s3 buckets create photos --yes
```

- Reads change nothing. `--dry-run` shows the requests and sends nothing.
- A command that spends money, deletes, revokes, rotates, or cancels asks first, and needs `--yes` outside a terminal. So do opening or closing a support ticket, `hippius network get` (the first call creates the private network), `hippius hub namespace create`, and `hippius auth logout`.
- A command that prints a secret needs `--reveal`, and prints it once.
- `--help` works at every level: `hippius --help` lists the services, `hippius compute --help` the resources of one, and a command's own `--help` its flags, ending with examples. [user-journeys.md](user-journeys.md) has twelve scenarios in order.

## Text and JSON

At a terminal `hippius` prints text; on a pipe, or with `CI` or `AI_AGENT` set, JSON. `--json` and `--output text` force one. A list is one page, `{"items":[...],"next_page_token":null}`; `--limit` sets its size, `--page-token` fetches the next, and `--all` fetches every page:

```sh
hippius compute vms list --json | jq -r '.items[].vm_id'
hippius billing transactions list --all
```

A failure is an `error:` line on stderr, with a `hint:` when `hippius` knows the fix, or one JSON object in JSON mode. Exit `1` means the API or the runtime failed; exit `2` means change the command, and nothing was sent.

## Accounts, projects, and billing accounts

One token can act in your own account and in any shared account you were added to. Pick one with `--account` for a command, or `hippius account use` for every later one; `self` goes back:

```sh
hippius account list
hippius account use acct_0123456789abcdef0123
hippius account use self
```

Projects and billing accounts work the same way, with `--project`, `--billing`, `hippius account projects use`, `hippius account billing-accounts use`, and `default` to go back. Switching accounts clears both. A command that cannot take one refuses it rather than act in the wrong place.

```sh
hippius account projects create --name web
hippius account projects use proj_0a1b2c3d4e5f60718293
hippius billing balance --billing bill_9f8e7d6c5b4a39281706
```

Creating or renaming a project or billing account is free; archiving, budgets, limits, and transfers need `--yes`.

## Profiles and the config file

The config is `~/.hippius/config.toml`, or `HIPPIUS_CONFIG`. `hippius` refuses it when others can read it, and the error names the `chmod` that fixes it. `--profile work` (or `HIPPIUS_PROFILE=work`) keeps a second token. Each setting comes from the flag, then the `HIPPIUS_*` variable, then the profile.

## Shell completions

```sh
# bash, with the bash-completion package
mkdir -p ~/.local/share/bash-completion/completions
hippius completions bash > ~/.local/share/bash-completion/completions/hippius

# zsh: put fpath=(~/.zfunc $fpath) before compinit in ~/.zshrc
mkdir -p ~/.zfunc
hippius completions zsh > ~/.zfunc/_hippius

# fish
mkdir -p ~/.config/fish/completions
hippius completions fish > ~/.config/fish/completions/hippius.fish
```

`elvish` and `powershell` work the same way: print the script with `hippius completions elvish` or `hippius completions powershell` and load it from your shell's profile.

## Moving data

`hippius` is the control plane and copies no bytes. S3 objects go through the AWS CLI, boto3, or rclone, with the profile `hippius s3 configure` writes. Drive files go through the Drive apps, and Hub blobs through `hippius-hub`, `docker`, or `oras`.

## Next

- [agents.md](agents.md): how an agent finds and runs a command, and the output and error contract.
- [user-journeys.md](user-journeys.md): fourteen scenarios with their commands in order.
- [TENETS.md](../TENETS.md): the rules `hippius` keeps.
