# Hub

Read this when the user mentions Hippius Hub, model weights, or an OCI container registry namespace.

`hipc` manages the Hub namespace, its plan, and its scoped CI keys with the API token. Stock `huggingface_hub` (`hf`), `docker`, and `oras` move models and container images; the old `hippius_hub` client is retired.

| Task | `hipc` |
| --- | --- |
| List plans | `hipc hub plans` |
| Check a namespace name | `hipc hub namespace availability my-models` |
| Create the namespace | `hipc hub namespace create my-models --yes` |
| Read provisioning status | `hipc hub namespace status` |
| Read the active namespace | `hipc hub namespace get` |
| Set namespace visibility | `hipc hub namespace update --visibility private --yes` |
| List repositories | `hipc hub repositories list` |
| List artifacts in a repo | `hipc hub artifacts list my-models/app` |
| Read storage usage | `hipc hub usage` |
| List CI keys | `hipc hub keys list` |
| Create a scoped CI key | `hipc hub keys create --name ci --role push --secret-file ci.secret --yes` |
| Inspect, rotate, or delete a key | `hipc hub keys get 12`, `hipc hub keys rotate 12 --secret-file new.secret --yes`, `hipc hub keys delete 12 --yes` |
| Subscribe to a paid plan | `hipc hub subscription subscribe --plan Builder --yes` |
| Read active subscriptions | `hipc hub subscription get` |

The keys the console calls CI keys are the keys group, as in `hipc hub keys list`. Wallet-only accounts activate with a `$1` deposit via `x402` USDC, Gamma, TAO, or hAlpha (`$5` minimum by card) using `hipc billing top-up`; OAuth accounts include private Hub storage in their free allowance. Public Hub repositories and public visibility (`hipc hub namespace update --visibility public --public --yes`) require passing the public exposure gate (`public_exposure_locked`: `$5` in total payments, or `7` days after the first `$1` payment; inspect via `hipc billing free-tier`). Subscribing while a paid plan is active needs `--replace`, which cancels the active paid plans first. Pass a CI key's secret file to `hf` (`HF_TOKEN`) or `docker login --password-stdin`.
