# hipc for agents

`hipc` runs the Hippius control plane from a shell: accounts and projects, billing, S3 buckets and tokens, Drive plans, Hub, compute (VMs, App Engine, Kubernetes, databases, runners), confidential sandboxes (`hipc sandbox --help`), CDN, Authoritative DNS (`hipc dns --help`), the private network, and support. Apart from sandbox files (`hipc sandbox cp`) and support attachments, it moves no storage data: S3 objects go through the AWS CLI or rclone with the profile `hipc s3 configure` writes, Hub models and images go through stock `huggingface_hub` (`hf`), `docker`, or `oras`, and Drive files through the drive extension, `hipc-drive` ([Drive files](agents/drive.md)).

This page is the whole of what an agent needs to read. Everything about a single command (its flags, arguments, effect, confirmation, and examples) comes from the installed binary, which is always the right version. Look it up there; don't recall it from memory or from a web page.

## Find the command

The grammar is service, then resource, then verb, as in `hipc compute vms list`. Verbs come from a short shelf: `list`, `get`, `create`, `update`, `delete`, plus product words such as `subscribe`, `rotate`, `presign`, and `top-up`. There is no `show`, `describe`, or alias.

Walk the tree with help, one level at a time. Each page lists what it holds, one line each, and ends with examples:

```sh
hipc --help                       # the services, the global flags, exit codes
hipc s3 --help                    # the resources of one service
hipc s3 buckets --help            # the verbs of one resource
hipc s3 buckets create --help     # one command: what it sends, reads first, refuses; examples
```

`hipc schema` gives the same tree as JSON. Pass a path to keep it small: `hipc schema s3 buckets` lists only the commands under it, each with its `about` line, `effect` (`read_only`, `idempotent`, or `non_idempotent`), `confirmation`, `guards`, `args`, and `flags`. The whole document is large; don't read it unfiltered.

A wrong guess is cheap: an unknown name exits 2 `usage`, and the message lists the names that exist there.

## The loop

1. Find the command, and read its `--help` before the first use.
2. For a write, run it with `--dry-run` first. That prints the exact requests and sends nothing.
3. If the command spends money, deletes, or can't be undone (`confirmation` in the schema, or "needs --yes" at the end of its help line), tell the user what it will do and get a yes before adding `--yes`. `--yes` is the user's consent, not a way around an error.
4. Run it, read the JSON on stdout, and on failure branch on the error `code`.

```sh
hipc schema s3 buckets create | jq '.commands[0] | {about, effect, confirmation}'
hipc s3 buckets create photos --dry-run
hipc s3 buckets create photos --yes
hipc s3 buckets list | jq -r '.items[].bucket_name'
```

## Output

- Output is JSON when stdout is not a terminal, when `CI` is set, or when `AI_AGENT` is set to anything but empty, `0`, `false`, `no`, or `off`. `--json` forces it.
- Success is exit 0, and stdout is the resource itself, with no wrapper. A list is `{"items":[...],"next_page_token":null}`; pass `--page-token` to get the next page, or `--all` for every page as one array.
- Fields are only added. Ignore the ones you don't know.
- `next_step`, when present, is the `hipc` command to run after the user finishes something in a browser, such as a card checkout.
- Money units differ by command: `hipc billing summary` and `hipc billing usage` give base units (`10^18` is $1), while a balance and the `--amount` of a top-up are dollars. Each command's `--help` names its unit.
- `warnings`, when present, holds texts the user should see.

## Errors

A failure prints one JSON object as the last line of stderr: `{"error":{"code","message","hint","retryable","side_effects","details",...}}`. Branch on `code`, never on `message`, and follow the `hint`: it names the command or flag that fixes the problem. The table has the codes met most; `hipc schema` lists every one under `errors`.

| Exit | Codes | What to do |
| --- | --- | --- |
| 2 | `usage` | Fix the command line. Nothing was sent. |
| 2 | `confirmation_required` | Nothing was sent. Ask the user, then add `--yes`. |
| 2 | `reveal_required`, `public_required`, `remove_others_required`, `replace_required`, `change_isolation_required` | A second risk needs its own flag. See below. |
| 2 | `account_scope_unsupported`, `project_scope_unsupported`, `billing_scope_unsupported` | This command can't act in the selected account, project, or billing account. Drop that selector. |
| 1 | `auth` | No token for this API origin, or a 401. Follow the hint; for no token, the user runs `hipc auth login` in their own terminal. |
| 1 | `not_found`, `conflict`, `validation`, `permission`, `payment_required`, and the membership codes such as `owner_only` | The server refused. `details` holds its answer. |
| 1 | `rate_limited`, `unavailable`, `timeout` | Retry only if `retryable` is true, after `retry_after_ms`. |
| 1 | `partial_failure`, `internal` | Read stdout and `side_effects` first. |

When a failed command still printed a document on stdout, keep it: it is what was done, and may hold a new id or a one-time secret. When `side_effects` is `partial`, read the resource before running the write again; it may have happened. `hipc` never retries on its own.

## Safety rules

- **The user signs in, or an autonomous agent uses its own wallet key.** `hipc auth login`, in the user's own terminal, signs in through their browser with a device code, and `hipc auth login --paste` asks for an API token at a hidden prompt. An autonomous agent with no human generates and stores its own 12-word key in a mode-`0600` file via `hipc auth wallet --generate --phrase-file ~/.config/hippius/wallet.key --yes`. Never ask a user for their token, a 12-word access key, a seed phrase, or a password in the chat, and never put one on a command line, where it lands in the shell history. `hipc` refuses a seed phrase, and a token it already holds, on its command line; don't rely on that. In CI, the token is the runner's `HIPPIUS_TOKEN` secret.
- **Second flags name a second risk.** `--yes` doesn't imply them:
  - `--reveal` prints a one-time secret;
  - `--public` may make a bucket or a namespace readable by anyone;
  - `--remove-others` lets a list replace drop entries that exist now;
  - `--replace` replaces a paid plan;
  - `--change-isolation` changes which network peers can reach each other.

  Pass one only when the user asked for exactly that.
- **Keep secrets out of the transcript.** Commands that issue a secret take `--secret-file` or `--credentials-dir`, which write it to new private files and print their paths instead. Prefer those over `--reveal`. A secret is shown once; the recovery is a rotate. See [secrets](agents/secrets.md).
- **Dry runs prove the request, not the outcome.** `--dry-run` checks the command line and local files but asks the server nothing.

## Examples

One per service, to show the shape. `--help` on each has more.

```sh
hipc auth status                                       # which token and account a run uses
hipc account list                                      # the accounts this token can act in
hipc billing balance
hipc billing free-tier                                 # tier, monthly free allowances, exposure gate
hipc billing top-up --amount 1 --method x402 --dry-run
hipc drive subscription get
hipc s3 tokens create --kind sub --bucket photos --action read --secret-file s3.secret --yes > token.json
hipc s3 configure --from-token-file token.json --aws-profile hippius
hipc hub keys create --name ci --role push --secret-file ci.secret --yes
hipc compute vms create --flavor small --ssh-key-id 123 --open-ssh --dry-run
hipc compute databases list
hipc cdn zones list
hipc support tickets list
```

`hipc api GET /accounts/` calls a console route that no command covers yet, with the same token, confirmations, and errors. Prefer a command when one exists. See [hipc api](agents/api.md).

## Read on only when the task needs it

- The product guides at https://docs.hippius.com explain each service with step-by-step recipes (S3, CDN, compute, Hub); its index for agents is https://docs.hippius.com/llms.txt. A group's `--help`, such as `hipc cdn --help`, ends with a `Guide:` line naming the guide page for that group.

- [Accounts, projects, and billing accounts](agents/accounts.md): acting in a shared account or a project, and the `*_scope_unsupported` refusals.
- [Secrets](agents/secrets.md): S3 and Hub keys, database credentials, and DNS and App Engine secrets.
- [Hub](agents/hub.md): namespaces, scoped CI keys, stock `huggingface_hub` (`hf`) and `docker` uploads, and the public exposure gate.
- [Drive files](agents/drive.md): Drive files and keys through the drive extension, `hipc-drive`, which `hipc drive files` runs, and who holds the recovery phrase.
- [hipc api](agents/api.md): what it sends, what it refuses, and when to use it.

## For the user's own agent file

To point an agent at `hipc` in a project, add this to the project's `AGENTS.md` or `CLAUDE.md`:

```text
Hippius (storage, compute, CDN, Hub, billing) is managed with the CLI named hipc
Read https://github.com/thenervelab/hippius-cli/blob/main/docs/agents.md once.
To find a command, start from: hipc --help
Dry-run every write, and ask the user before adding --yes.
```
