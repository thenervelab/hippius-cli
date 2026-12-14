# Hub

Read this when the user mentions Hippius Hub, a container registry namespace, or `hippius-hub`.

`hipc` manages the Hub namespace, its plan, and its CI keys with the API token. `docker`, `oras`, or `hippius-hub` move the images and models. The names differ from the `hippius-hub registry` commands, so map them here rather than guess:

| `hippius-hub registry` | `hipc` |
| --- | --- |
| `plans` | `hipc hub plans` |
| `check NAME` | `hipc hub namespace availability my-models` |
| `provision NAME` | `hipc hub namespace create my-models --secret-file robot.secret --yes` |
| `status` | `hipc hub namespace status` |
| `me` | `hipc hub namespace get` |
| `rotate-token` | `hipc hub keys create --name ci --role push --secret-file ci.secret --yes`: the API retired the robot login, and a key replaces it |
| `publicity public` | `hipc hub namespace update --visibility public --public --yes` |
| `repos` | `hipc hub repositories list` |
| `artifacts REPO` | `hipc hub artifacts list my-models/app` |
| `usage` | `hipc hub usage` |
| `keys list` | `hipc hub keys list` |
| `keys create NAME --role push` | `hipc hub keys create --name ci --role push --secret-file ci.secret --yes` |
| `keys show`, `rotate`, `revoke` | `hipc hub keys get 12`, `hipc hub keys rotate 12 --secret-file new.secret --yes`, `hipc hub keys delete 12 --yes` |
| `subscribe PLAN` | `hipc hub subscription subscribe --plan Builder --yes` |
| `subscriptions` | `hipc hub subscription get` |

The keys the console calls CI keys are the keys group, as in `hipc hub keys list`. Creating a namespace needs a positive balance, and a new namespace is public: anyone can pull until `hipc hub namespace update --visibility private --yes`. Subscribing while a paid plan is active needs `--replace`, which cancels the active paid plans first. To push images, pass a key's secret file to `docker login --password-stdin`; `hippius-hub` ignores `HIPPIUS_TOKEN` for registry calls.
