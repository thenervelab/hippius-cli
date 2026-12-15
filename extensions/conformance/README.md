# Extension conformance kit

`check.py` checks a `hippius` extension program, such as `hipc-drive`, against extension contract v1: what `hippius` will rely on when it runs the extension under `hippius drive files` and `hippius drive key`. hippius-cli owns the kit; the extension's repository runs it in CI, against the program it is about to release.

```text
python3 check.py path/to/hipc-drive
```

It needs Python 3.10 or later and nothing else, and no network: each case is a refusal that must come before any request, and every run has the proxy variables pointed at a closed local port. Each run gets a clean environment, a temporary `HOME`, stdin closed, stdout a pipe (so `--output auto` is JSON), and a sentinel token in `HIPPIUS_TOKEN`. Exit 0 means every check passed, 1 that one failed (each `FAIL` line says why), 2 a usage error.

## What it checks

- `__hipc metadata`: exit 0, with no token, one JSON object with `contract` 1, `name`, `version` and `min_hipc` as `X.Y.Z`, a non-empty `groups`, and `about`.
- `__hipc schema`: exit 0, a non-empty `commands` array; each command has a `path` of two words or more starting in a group of the metadata, `about`, `effect` (`read`, `write`, or `delete`), a boolean `confirmation`, and `flags` and `args` lists. A leaf's last word is on `hippius`'s verb shelf, or is one of its noun leaves and only reads. A `delete` needs `--yes`. Every group has a command.
- The JSON error object, every field present in order, a code from `hippius`'s table with that code's exit code, an empty stdout, and a hint on every exit-2 failure, for: an unknown command (`usage`, 2), `files delete` without `--yes` (`confirmation_required`, 2), `key import` with stdin closed, and with stdin and stderr on a terminal (a pty) but `AI_AGENT` or `CI` set (`usage`, 2; a run that prompts there fails after 10 seconds), `HIPC_CONTRACT=99` (`extension_incompatible`, 2, hint naming `brew upgrade`), and a handoff (`HIPC_HANDOFF=1`) whose Drive URL names another host, `drive.conformance.invalid`, from `HIPPIUS_SERVER_URL` or from `server_url` in `~/.config/hippius-drive/config.toml` (`usage`, 2). The refusal must name that host in its message, hint, or details, and a control run, the same handoff without a foreign URL, must not be refused with the same message. `debug: ` lines before the error object are allowed (tenet 4) and still read by the token check.
- Text mode (`--output text`): an `error:` line first, and every stderr line labelled.
- Exit codes 0, 1, and 2 only, and the token in no output of any run, `--debug` runs included.

Two orders the cases assume: `files delete` refuses for `--yes` before it reads a token or a key, and a handoff refuses a host before it reads a key. A refusal for any other reason fails the check, since its code differs.

The handoff cases see the refusal, not where a request would have gone; the host check and the control run catch a program that refuses every handoff alike, not one that refuses correctly and sends elsewhere anyway. Review the handoff code too. The control run expects a refusal before any request, such as for no enrolled drive in its empty `HOME`.

## The contract file

`contract-v1.json` holds what the checks compare against: `hippius`'s error codes with their exit codes, the error object's fields, the verb shelf (tenet 2 of `TENETS.md`) and noun leaves, the effects, the token origin, and the two Drive hosts a handoff may send to. A test in hippius-cli (`spec::tests::the_conformance_contract_file_is_the_binarys_tables`) fails when the file differs from the binary's own tables, so the file at a `hippius` release tag is that release's contract.

## In the extension's CI

Check out hippius-cli at the release tag of the oldest `hippius` the extension supports (its `min_hipc`), build or unpack the extension, and run the script:

```yaml
- uses: actions/checkout@<commit sha>  # pin it, as every action
  with:
    repository: thenervelab/hippius-cli
    ref: v0.21.0  # the extension's min_hipc
    path: hippius-cli
    persist-credentials: false
- run: python3 hippius-cli/extensions/conformance/check.py dist/hipc-drive/hipc-drive
```

Run it on each platform the release builds, against the frozen program, not the source tree: the frozen build is what Homebrew installs. Until a `hippius` release holds the kit, use a commit of hippius-cli's `main`.

## The kit's own tests

`selftest/` holds a fake extension that meets the contract, and a test that runs `check.py` against it and against each of a few ways to break it. hippius-cli's CI runs them:

```text
python3 -m unittest discover -s extensions/conformance/selftest
```
