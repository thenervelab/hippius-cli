//! End-to-end checks of the machine contract (`TENETS.md` tenets 2, 3, 4 and 7) for the
//! commands that need no network. Each test spawns the built `hippius` binary. Two more checks
//! are about documentation: a `hippius` command `README.md` shows parses, and no top-level doc
//! holds a merge conflict marker.
//!
//! The sweeps over every command, its help, and every command the pages show run in-process,
//! in `spec::help_agrees` and `spec::doc_commands`, on the parser the binary parses with; a
//! spawn per page and per flag was most of this suite's time. One row of each stays here, so
//! the binary is held to what they check.
//!
//! These tests always pipe stdout, so `auto` mode is JSON in all of them. How the mode
//! depends on `CI`, `AI_AGENT`, and a terminal is unit-tested in `src/output.rs`, where
//! they are inputs, and at a real terminal in `tests/e2e/prompt.rs`.

use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::common::{self, Home, VM};

/// The `hippius` binary in the clean environment of `common::command`, with its own home, which
/// the caller keeps alive until the run ends. These tests need the raw `Output` or their
/// own stdout, so they do not go through `Hippius`.
fn clean() -> (Home, Command) {
    let home = Home::new();
    let command = common::command(&home);
    (home, command)
}

/// Runs `hippius` with stdout and stderr piped, in the clean environment.
fn hippius(args: &[&str]) -> Output {
    let (_home, mut command) = clean();
    common::finished(
        command
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("output is one JSON document")
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("output is UTF-8")
}

/// Asserts the tenet 4 failure shape: the exit code, empty stdout, and exactly one JSON
/// object on one line of stderr with this `code`. Returns the error object.
fn assert_json_error(out: &Output, exit: i32, code: &str) -> Value {
    assert_eq!(out.status.code(), Some(exit), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "");
    let stderr = text(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.ends_with('\n'));
    let error = json(stderr.as_bytes());
    assert_eq!(error["error"]["code"], code);
    assert_eq!(error["error"]["side_effects"], "none");
    assert_eq!(error["error"]["retryable"], false);
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );
    error
}

#[test]
fn version_on_a_pipe_is_json() {
    let out = hippius(&["version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stderr), "");
    let doc = json(&out.stdout);
    assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
    let target = doc["target"].as_str().unwrap();
    // A target triple: architecture first, then at least vendor and OS.
    assert!(target.starts_with(std::env::consts::ARCH), "{target}");
    assert!(target.split('-').count() >= 3, "{target}");
    assert_eq!(doc.as_object().unwrap().len(), 2);
}

#[test]
fn json_flag_and_output_json_are_the_same_document() {
    let flag = hippius(&["--json", "version"]);
    let after = hippius(&["version", "--json"]);
    let output = hippius(&["--output", "json", "version"]);
    let equals = hippius(&["--output=json", "version"]);
    for out in [&flag, &after, &output, &equals] {
        assert_eq!(out.status.code(), Some(0));
    }
    assert_eq!(flag.stdout, output.stdout);
    assert_eq!(after.stdout, output.stdout);
    assert_eq!(equals.stdout, output.stdout);
}

#[test]
fn output_text_wins_over_the_pipe() {
    let out = hippius(&["version", "--output", "text"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = text(&out.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")), "{stdout}");
    assert!(serde_json::from_str::<Value>(stdout).is_err(), "{stdout}");
}

#[test]
fn schema_lists_every_command_with_its_bits() {
    let out = hippius(&["schema"]);
    assert_eq!(out.status.code(), Some(0));
    let doc = json(&out.stdout);
    assert_eq!(doc["schema_version"], 4);
    let commands = doc["commands"].as_array().unwrap();
    let paths: Vec<String> = commands
        .iter()
        .map(|c| {
            let words: Vec<&str> = c["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w.as_str().unwrap())
                .collect();
            words.join(" ")
        })
        .collect();
    for expected in [
        "version",
        "schema",
        "completions",
        "auth login",
        "account use",
        "api",
    ] {
        assert!(
            paths.iter().any(|p| p == expected),
            "{expected} missing from {paths:?}"
        );
    }
    for command in commands {
        let fields: Vec<&str> = command
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            fields,
            [
                "path",
                "about",
                "effect",
                "confirmation",
                "reveal",
                "pagination",
                "confirmation_when",
                "reveal_when",
                "refused_when",
                "guards",
                "args",
                "flags",
                "required_groups",
                "routes"
            ]
        );
        assert!(command["guards"].is_array(), "{command}");
        let effect = command["effect"].as_str().unwrap();
        assert!(
            ["read_only", "idempotent", "non_idempotent"].contains(&effect),
            "{effect}"
        );
        for bit in ["confirmation", "reveal", "pagination"] {
            assert!(command[bit].is_boolean(), "{bit}");
        }
    }
}

/// `guards` names each exit-2 refusal that a write's own flag gets past, on every command
/// that makes it: `--remove-others`, `--public`, Hub's `--replace`, and the network
/// isolation switch's `--change-isolation`.
#[test]
fn schema_guards_name_each_refusal_a_flag_of_the_command_gets_past() {
    let doc = json(&hippius(&["schema"]).stdout);
    let commands = doc["commands"].as_array().unwrap();
    let guarded = |code: &str| -> Vec<String> {
        commands
            .iter()
            .filter(|c| {
                c["guards"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g["code"] == code)
            })
            .map(|c| {
                let path: Vec<&str> = c["path"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|word| word.as_str().unwrap())
                    .collect();
                path.join(" ")
            })
            .collect()
    };
    assert_eq!(
        guarded("remove_others_required"),
        [
            "account members update",
            "s3 buckets acl update",
            "compute firewall update",
            "cdn rules update",
            "cdn waf rules update",
            "cdn waf rate-limits update",
            "cdn lists items update",
            "network groups update",
            "network policies update",
            "network vpcs resources update",
            "api",
        ]
    );
    assert_eq!(
        guarded("public_required"),
        [
            "s3 buckets acl update",
            "hub namespace update",
            "cdn zones create",
            "cdn zones update",
            "api"
        ]
    );
    assert_eq!(guarded("replace_required"), ["hub subscription subscribe"]);
    // The isolation switch and `hippius api` on its route share one flag, with its own code.
    assert_eq!(
        guarded("change_isolation_required"),
        ["network isolation update", "api"]
    );
    let hub = commands
        .iter()
        .find(|c| c["path"] == serde_json::json!(["hub", "subscription", "subscribe"]))
        .unwrap();
    assert_eq!(hub["guards"][0]["flag"], "--replace");
    assert!(
        hub["guards"][0]["when"]
            .as_str()
            .unwrap()
            .contains("in the last 10 minutes"),
        "{hub}"
    );
    // A list replace refuses more than a left-out rule, and the `when` says so, as the help
    // of `--remove-others` does.
    let when = |path: [&str; 3]| -> &str {
        commands
            .iter()
            .find(|c| c["path"] == serde_json::json!(path))
            .unwrap()["guards"][0]["when"]
            .as_str()
            .unwrap()
    };
    assert_eq!(
        when(["compute", "firewall", "update"]),
        "the rules file leaves out a rule the VM has now, or changes its protocol, ports, sources, \
         or enabled flag, in either direction; a missing enabled counts as true"
    );
    assert_eq!(
        when(["cdn", "rules", "update"]),
        "the rules file leaves out or moves a rule the zone has now"
    );
}

/// `hippius schema` lists every error code with its exit code, so an agent learns the table of
/// tenet 4 from the binary.
#[test]
fn schema_lists_every_error_code_with_its_exit_code() {
    let doc = json(&hippius(&["schema"]).stdout);
    let errors = doc["errors"].as_array().unwrap();
    let codes: Vec<(&str, u64)> = errors
        .iter()
        .map(|e| (e["code"].as_str().unwrap(), e["exit"].as_u64().unwrap()))
        .collect();
    assert_eq!(codes.len(), 28);
    assert_eq!(codes[0], ("usage", 2));
    assert!(codes.contains(&("replace_required", 2)), "{codes:?}");
    assert!(codes.contains(&("remove_others_required", 2)), "{codes:?}");
    assert!(codes.contains(&("public_required", 2)), "{codes:?}");
    assert!(
        codes.contains(&("change_isolation_required", 2)),
        "{codes:?}"
    );
    assert!(codes.contains(&("owner_only", 1)), "{codes:?}");
    // Its fix is a flag, `--account self`, so the caller must change the invocation.
    assert!(
        codes.contains(&("account_scope_unsupported", 2)),
        "{codes:?}"
    );
    for error in errors {
        let fields: Vec<&str> = error
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(fields, ["code", "exit", "meaning", "flag"]);
        let flagged = error["flag"].is_string();
        // `usage` and the extension codes, whose fix is a `brew` command, name no flag.
        let names_one = error["exit"] == 2
            && !["usage", "extension_missing", "extension_incompatible"]
                .contains(&error["code"].as_str().unwrap());
        assert_eq!(flagged, names_one, "{error}");
    }
}

#[test]
fn schema_is_json_even_in_text_mode() {
    let text_mode = hippius(&["--output", "text", "schema"]);
    let json_mode = hippius(&["schema"]);
    assert_eq!(text_mode.status.code(), Some(0));
    assert_eq!(text_mode.stdout, json_mode.stdout);
    json(&text_mode.stdout);
}

/// `hippius schema <PATH>...` prints the whole document's fields, with `commands` cut to the
/// ones under the path, in the same order, and an unknown name is `usage` with a nearest
/// name to try.
#[test]
fn schema_with_a_path_lists_only_the_commands_under_it() {
    let whole = json(&hippius(&["schema"]).stdout);
    let out = hippius(&["schema", "compute", "app-engine"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let part = json(&out.stdout);
    for field in ["schema_version", "global_flags", "errors"] {
        assert_eq!(part[field], whole[field], "{field}");
    }
    let under: Vec<&Value> = whole["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["path"][0] == "compute" && c["path"][1] == "app-engine")
        .collect();
    assert!(under.len() > 1);
    assert_eq!(
        part["commands"]
            .as_array()
            .unwrap()
            .iter()
            .collect::<Vec<_>>(),
        under
    );

    // A path does not change the mode rule: the schema is JSON in text mode too.
    let text_mode = hippius(&["--output", "text", "schema", "compute", "app-engine"]);
    assert_eq!(text_mode.stdout, out.stdout);

    let leaf = json(&hippius(&["schema", "s3", "buckets", "create"]).stdout);
    assert_eq!(leaf["commands"].as_array().unwrap().len(), 1);
    assert_eq!(
        leaf["commands"][0]["path"],
        serde_json::json!(["s3", "buckets", "create"])
    );
    // `about` is the sentence the command's `-h` opens with; every command is checked
    // in-process by `spec::help_agrees::each_about_is_the_line_its_help_opens_with`.
    let help = hippius(&["s3", "buckets", "create", "-h"]);
    assert_eq!(
        text(&help.stdout).lines().next(),
        leaf["commands"][0]["about"].as_str()
    );

    for (args, hint) in [
        (
            &["schema", "compute", "vm"][..],
            "run `hippius schema compute vms`",
        ),
        (
            &["schema", "app-engine"][..],
            "run `hippius schema compute app-engine`",
        ),
        (
            &["schema", "s3", "buckets", "create", "x"][..],
            "run `hippius schema s3 buckets create`",
        ),
        (
            &["schema", ""][..],
            "run `hippius schema` with one of the commands it holds",
        ),
    ] {
        let out = hippius(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let error = json(text(&out.stderr).trim().lines().last().unwrap().as_bytes());
        assert_eq!(error["error"]["code"], "usage", "{args:?}");
        let got = error["error"]["hint"].as_str().unwrap();
        // The house voice of tenet 15: no second person, one sentence, literals quoted.
        common::assert_voice(error["error"]["message"].as_str().unwrap());
        common::assert_voice(got);
        assert!(got.starts_with(hint), "{args:?}: {got}");
    }
}

/// The repository README, read at compile time so an edit to it rebuilds this test.
const README: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"));

/// The pages that show how to install `hippius`. The agent pages leave that to the person and
/// show none.
const INSTALL_PAGES: [(&str, &str); 2] = [
    ("README.md", README),
    (
        "docs/getting-started.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/getting-started.md"
        )),
    ),
];

/// Each page that shows the install one-liner shows the one the script's header gives, `-q`
/// first, so `~/.curlrc` cannot turn on `insecure`, and no redirect can drop to plain HTTP
/// before the script runs and checks the tarball.
#[test]
fn the_install_one_liner_is_the_scripts_own() {
    let script = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/install.sh"
    ));
    let curl = "curl -q --proto '=https' --tlsv1.2 -fsSL";
    let url = "https://github.com/thenervelab/hippius-cli/releases/latest/download/install.sh";
    assert!(script.contains(&format!("#   url={url}\n")));
    assert!(script.contains(&format!("#   {curl} \"$url\" | sh\n")));
    let line = format!("{curl} {url} | sh");
    for (page, text) in INSTALL_PAGES {
        let shown: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("install.sh") && l.contains("curl"))
            .collect();
        assert_eq!(shown, [line.as_str()], "{page}");
    }
}

/// Each page that installs the Python SDK from GitHub names the tag of this version's release,
/// so what it installs is what was released, and a version bump that leaves an old tag in a
/// page fails here.
#[test]
fn the_python_sdk_install_names_this_versions_tag() {
    let pages = [
        INSTALL_PAGES[0],
        INSTALL_PAGES[1],
        (
            "sdk/python/README.md",
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../sdk/python/README.md"
            )),
        ),
        (
            "packaging/pypi/README.md",
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../packaging/pypi/README.md"
            )),
        ),
    ];
    let pinned = concat!(
        "pip install \"git+https://github.com/thenervelab/hippius-cli.git@v",
        env!("CARGO_PKG_VERSION"),
        "#subdirectory=sdk/python\""
    );
    for (page, text) in pages {
        let installs = text.matches("git+https://").count();
        assert_eq!((installs, text.matches(pinned).count()), (1, 1), "{page}");
    }
    let source = concat!(
        "cargo install --locked --git https://github.com/thenervelab/hippius-cli --tag v",
        env!("CARGO_PKG_VERSION"),
        " hippius-cli"
    );
    let guide = INSTALL_PAGES[1].1;
    assert_eq!(
        (
            guide.matches("--git ").count(),
            guide.matches(source).count()
        ),
        (1, 1)
    );
}

/// The repository's prose files, read at compile time. A merge that leaves conflict markers
/// in Rust fails to build, but one in a Markdown file passed every test once, so they are
/// checked here.
const DOCS: [(&str, &str); 5] = [
    ("README.md", README),
    (
        "TENETS.md",
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../TENETS.md")),
    ),
    (
        "CHANGELOG.md",
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CHANGELOG.md")),
    ),
    (
        "CONTRIBUTING.md",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../CONTRIBUTING.md"
        )),
    ),
    (
        "SECURITY.md",
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../SECURITY.md")),
    ),
];

/// The 1-based line numbers of `text` that open or close a merge conflict. The `=======`
/// separator is left out, because a Markdown setext heading underline can be that line.
fn conflict_marker_lines(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with("<<<<<<< ") || line.starts_with(">>>>>>> "))
        .map(|(index, _)| index + 1)
        .collect()
}

#[test]
fn no_document_holds_a_merge_conflict_marker() {
    // Every doc is checked before the assert, so one run names every file a bad merge hit.
    let found: Vec<_> = DOCS
        .iter()
        .map(|(name, text)| (name, conflict_marker_lines(text)))
        .filter(|(_, lines)| !lines.is_empty())
        .collect();
    assert!(
        found.is_empty(),
        "merge conflict markers (file, lines): {found:?}"
    );
}

#[test]
fn a_conflict_marker_is_found_and_a_heading_underline_is_not() {
    let text = "# A\n\nB\n=======\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> origin/main\n";
    assert_eq!(conflict_marker_lines(text), [5, 9]);
    assert_eq!(
        conflict_marker_lines("Title\n=======\n"),
        Vec::<usize>::new()
    );
}

/// The binary parses a command a page shows, as the in-process check
/// `spec::doc_commands::page_commands_start_with_a_schema_path_and_parse` does for every
/// command of the README, `docs/getting-started.md`, and the agent pages.
#[test]
fn a_readme_command_parses() {
    assert!(README.contains("hippius compute vms list --json"));
    let out = hippius(&["compute", "vms", "list", "--json", "--help"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn unknown_flag_on_a_pipe_is_one_json_usage_error() {
    let error = assert_json_error(&hippius(&["version", "--bogus"]), 2, "usage");
    assert_eq!(
        error["error"]["message"],
        "unexpected argument `--bogus` found"
    );
    assert_eq!(error["error"]["hint"], "run `hippius version --help`");
    assert_json_error(&hippius(&["--bogus", "version"]), 2, "usage");
}

/// The renamed commands' old names are gone, with no alias: a clean break before 1.0, so each old
/// spelling is a usage error before anything is read or sent.
#[test]
fn old_command_names_are_usage_errors() {
    let old: [&[&str]; 9] = [
        &["account", "show"],
        &["billing", "stripe", "show"],
        &["drive", "subscription", "show"],
        &["s3", "subscription", "show"],
        &["hub", "subscription", "show"],
        &["hub", "namespace", "me"],
        &["compute", "runners", "settings", "show"],
        &["compute", "public-ips", "get", "vm_1"],
        &["cdn", "purge", "zab12cd34ef56", "--all"],
    ];
    for argv in old {
        assert_json_error(&hippius(argv), 2, "usage");
    }
}

/// The commands renamed for tenet 2 kept no alias, and the hints that named their new paths
/// are gone since 0.16.0: each old command line is a plain `usage` error whose hint is the
/// help of the group it reached, and the new line dry-runs the request. A leaf that became a
/// group (holding `list`, or `get` for the Hub robot) is the same whether the old line had an
/// id, a flag first, a global flag before the path, or nothing after it.
#[test]
fn old_command_paths_are_plain_usage_errors() {
    // The old command line, the new one, and the URL the new one sends.
    let cases = [
        (
            "hub namespace provision acme --reveal --yes",
            "hub namespace create acme --reveal --yes",
            "/api/registry/provision/",
        ),
        (
            "hub namespace check acme",
            "hub namespace availability acme",
            "/api/registry/namespaces/check/?name=acme",
        ),
        (
            "network groups",
            "network groups list",
            "/api/network/groups/",
        ),
        (
            "network policies",
            "network policies list",
            "/api/network/policies/",
        ),
        (
            "network vpcs resources 3",
            "network vpcs resources list 3",
            "/api/network/networks/3/resources/",
        ),
        (
            "network vpcs routers 3",
            "network vpcs routers list 3",
            "/api/network/networks/3/routers/",
        ),
        (
            "compute kubernetes backups 7 --reveal",
            "compute kubernetes backups list 7 --reveal",
            "/api/kubernetes/clusters/7/backups/",
        ),
        (
            "compute kubernetes backups --reveal 7",
            "compute kubernetes backups list --reveal 7",
            "/api/kubernetes/clusters/7/backups/",
        ),
        (
            "--output json network groups",
            "--output json network groups list",
            "/api/network/groups/",
        ),
        (
            "hub namespace robot",
            "hub namespace robot get",
            "/api/registry/me/robot/",
        ),
        (
            "billing transactions",
            "billing transactions list",
            "/api/billing/transactions/?page_size=100",
        ),
        (
            "billing transactions --limit 20",
            "billing transactions list --limit 20",
            "/api/billing/transactions/?page_size=20",
        ),
        (
            "billing transactions --all",
            "billing transactions list --all",
            "/api/billing/transactions/?page_size=100",
        ),
        (
            "--output json billing transactions",
            "--output json billing transactions list",
            "/api/billing/transactions/?page_size=100",
        ),
    ];
    for (old, new, url) in cases {
        let mut argv: Vec<&str> = old.split_whitespace().collect();
        argv.push("--dry-run");
        let doc = assert_json_error(&hippius(&argv), 2, "usage");
        // The group the old line reached: the new path less its last word.
        let group = new
            .split_whitespace()
            .filter(|word| !word.starts_with('-') && *word != "json")
            .take_while(|word| !["create", "availability", "list", "get"].contains(word))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            doc["error"]["hint"],
            format!("run `hippius {group} --help`"),
            "{old}"
        );
        let mut argv: Vec<&str> = new.split_whitespace().collect();
        argv.push("--dry-run");
        let run = hippius(&argv);
        assert_eq!(run.status.code(), Some(0), "{new}: {}", text(&run.stderr));
        assert!(
            json(&run.stdout)["requests"][0]["url"]
                .as_str()
                .is_some_and(|sent| sent.ends_with(url)),
            "{new}: {}",
            text(&run.stdout)
        );
    }
}

/// The old leaf given the id `list` (a VPC network may be named `list`) parses as the new
/// leaf without its id, a plain missing argument whose hint is that command's help.
#[test]
fn a_new_list_without_its_id_is_sent_to_its_help() {
    for (argv, hint) in [
        (
            &["network", "vpcs", "routers", "list"][..],
            "run `hippius network vpcs routers list --help`",
        ),
        (
            &["network", "vpcs", "resources", "list"],
            "run `hippius network vpcs resources list --help`",
        ),
        (
            &["compute", "kubernetes", "backups", "list", "--reveal"],
            "run `hippius compute kubernetes backups list --help`",
        ),
    ] {
        let doc = assert_json_error(&hippius(argv), 2, "usage");
        assert_eq!(doc["error"]["hint"], hint, "{argv:?}");
    }
    // The new line with the id `list` is a request for that VPC network.
    let run = hippius(&["network", "vpcs", "routers", "list", "list", "--dry-run"]);
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert!(
        text(&run.stdout).contains("/networks/list/routers/"),
        "{}",
        text(&run.stdout)
    );
}

/// An unknown word under a group, a word after `list`, a shelf verb under an old leaf now a
/// group, an unknown flag, or a missing argument gets the plain help hint. In text mode the
/// old leaf, now a group, prints its help after the hint, as every line that stops before a
/// subcommand does.
#[test]
fn an_unknown_word_or_flag_gets_the_help_hint() {
    for (argv, path) in [
        (
            &["hub", "namespace", "provisions", "acme"][..],
            "hippius hub namespace",
        ),
        (
            &["hub", "namespace", "status", "extra"],
            "hippius hub namespace status",
        ),
        (
            &["network", "groups", "list", "extra"],
            "hippius network groups list",
        ),
        (
            &["hub", "namespace", "create"],
            "hippius hub namespace create",
        ),
        (&["network", "peers", "get"], "hippius network peers get"),
        (
            &["compute", "kubernetes", "backups", "delete", "7"],
            "hippius compute kubernetes backups",
        ),
        (&["network", "groups", "get", "3"], "hippius network groups"),
        (
            &["hub", "namespace", "robot", "delete"],
            "hippius hub namespace robot",
        ),
        (&["network", "vpcs", "9"], "hippius network vpcs"),
        // A word under a moved leaf whose new leaf takes no id is not the old leaf's id.
        (&["network", "groups", "7"], "hippius network groups"),
        (
            &["account", "notifications", "frob"],
            "hippius account notifications",
        ),
        (
            &["hub", "namespace", "robot", "foo"],
            "hippius hub namespace robot",
        ),
        // An unknown flag the new leaf does not take would fail again under it.
        (
            &["network", "groups", "--limit", "5"],
            "hippius network groups",
        ),
        (
            &["account", "notifications", "--frob"],
            "hippius account notifications",
        ),
        (
            &["account", "notifications", "-x"],
            "hippius account notifications",
        ),
        (
            &["hub", "namespace", "robot", "--reveal"],
            "hippius hub namespace robot",
        ),
        (
            &["compute", "kubernetes", "backups", "--frob", "7"],
            "hippius compute kubernetes backups",
        ),
    ] {
        let doc = assert_json_error(&hippius(argv), 2, "usage");
        assert_eq!(
            doc["error"]["hint"],
            format!("run `{path} --help`"),
            "{argv:?}"
        );
    }
    let run = hippius(&["--output", "text", "network", "policies"]);
    assert_eq!(run.status.code(), Some(2));
    let stderr = text(&run.stderr);
    assert!(
        stderr.starts_with(
            "error: a subcommand is required; `hippius network policies` holds `list`, `create`, \
             `update`, and `delete`\nhint: run `hippius network policies --help`\n\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("Usage: hippius network policies"),
        "{stderr}"
    );
}

/// The flags renamed before 1.0 kept no alias, so each old spelling is a `usage` error that
/// names the word it does not know, with the command's help as its hint (the hint that named
/// the new flag is gone since 0.16.0), and the new spelling of the same command parses.
#[test]
fn old_flag_names_are_usage_errors() {
    // The old command line, how many of its words name the command, the word it no longer
    // takes, and what replaces that word and its value.
    let cases = [
        (
            "cdn estimate --custom-domains 1",
            2,
            "--custom-domains",
            "--custom-hostnames 1",
        ),
        (
            "s3 configure --from-token-json t.json",
            2,
            "--from-token-json",
            "--from-token-file t.json",
        ),
        (
            "cdn waf events zab12cd34ef56 --rule r1",
            3,
            "--rule",
            "--rule-id r1",
        ),
        (
            "api POST /accounts/ --input b.json",
            1,
            "--input",
            "--body-file b.json",
        ),
        ("hub subscription subscribe Pro", 3, "Pro", "--plan Pro"),
        (
            "drive subscription change --funding card",
            3,
            "--funding",
            "--pay-from card",
        ),
        (
            "s3 subscription change --funding card",
            3,
            "--funding",
            "--pay-from card",
        ),
        (
            "cdn purges create zab12cd34ef56 --all",
            3,
            "--all",
            "--everything",
        ),
        (
            "s3 subscription change --storage-cap-bytes 1",
            3,
            "--storage-cap-bytes",
            "--storage-cap 1",
        ),
        (
            "hub keys create --name ci --role read --expires-days 1",
            3,
            "--expires-days",
            "--expires-in 1",
        ),
        (
            "account billing-accounts costs default --group day",
            3,
            "--group",
            "--group-by day",
        ),
        (
            "compute backups restore vm-1 --point r1",
            3,
            "--point",
            "--run-id r1",
        ),
        ("cdn estimate --gb FR=1", 2, "--gb", "--traffic FR=1"),
        (
            "drive subscription change --storage-cap-bytes 1",
            3,
            "--storage-cap-bytes",
            "--storage-cap 1",
        ),
    ];
    for (old, words, word, new) in cases {
        let mut argv: Vec<&str> = old.split_whitespace().collect();
        argv.push("--dry-run");
        let doc = assert_json_error(&hippius(&argv), 2, "usage");
        let message = doc["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(&format!("`{word}`")), "{old}: {message}");
        // The help of the command typed, its words before the first argument.
        let command = old
            .split_whitespace()
            .take(words)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            doc["error"]["hint"],
            format!("run `hippius {command} --help`"),
            "{old}"
        );
        // `--help` after a complete parse prints the help; an argument clap refuses is an
        // error before it, so the new spelling exits 0.
        let new = old.replacen(&word_and_value(old, word), new, 1);
        let mut argv: Vec<&str> = new.split_whitespace().collect();
        argv.push("--help");
        let run = hippius(&argv);
        assert_eq!(run.status.code(), Some(0), "{new}: {}", text(&run.stderr));
    }
}

/// `word` with the value after it in `line`, or alone when it is a switch or a positional
/// argument (the last word).
fn word_and_value(line: &str, word: &str) -> String {
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words
        .iter()
        .position(|w| *w == word)
        .expect("the word is in the line");
    match words.get(at + 1) {
        Some(value) if word.starts_with("--") => format!("{word} {value}"),
        _ => word.to_owned(),
    }
}

#[test]
fn argv_errors_of_every_kind_are_json_usage_errors() {
    let cases: [(&[&str], &str); 9] = [
        (
            &[],
            "a subcommand is required; `hippius` holds `version`, `status`, `schema`, \
             `completions`, `mcp`, `auth`, `account`, `billing`, `drive`, `s3`, `hub`, `compute`, \
             `cdn`, `dns`, `support`, `network`, `sandbox`, `hermes`, and `api`",
        ),
        (
            &["nope"],
            "`hippius` has no command `nope`; it holds `version`, `status`, `schema`, \
             `completions`, `mcp`, `auth`, `account`, `billing`, `drive`, `s3`, `hub`, `compute`, \
             `cdn`, `dns`, `support`, `network`, `sandbox`, `hermes`, and `api`",
        ),
        (
            &["completions"],
            "the following required arguments were not provided: `<SHELL>`",
        ),
        (
            &["completions", "tcsh"],
            "invalid value `tcsh` for `<SHELL>` \
             [possible values: `bash`, `elvish`, `fish`, `powershell`, `zsh`]",
        ),
        (
            &["--output", "yaml", "version"],
            "invalid value `yaml` for `--output <OUTPUT>` \
             [possible values: `auto`, `text`, `json`]",
        ),
        (
            &["--output", "json", "--output", "json", "version"],
            "the argument `--output <OUTPUT>` cannot be used multiple times",
        ),
        (
            &["--json", "--output", "text", "version"],
            "the argument `--json` cannot be used with `--output <OUTPUT>`",
        ),
        (&["version", "extra"], "unexpected argument `extra` found"),
        (&["-v", "version"], "unexpected argument `-v` found"),
    ];
    for (args, message) in cases {
        let error = assert_json_error(&hippius(args), 2, "usage");
        assert_eq!(error["error"]["message"], message, "{args:?}");
    }
}

#[test]
fn a_global_given_at_two_command_levels_is_a_usage_error() {
    let cases: [(&[&str], &str); 5] = [
        // The error prints in the mode clap settled on, the last one given, so each
        // case ends on JSON.
        (
            &["--output", "text", "version", "--json"],
            "`--output` or `--json` is given more than once",
        ),
        (
            &["--output=text", "version", "--output", "json"],
            "`--output` or `--json` is given more than once",
        ),
        (
            &["--profile", "a", "auth", "status", "--profile", "b"],
            "`--profile` is given more than once",
        ),
        (
            &["--account=self", "account", "get", "--account", "self"],
            "`--account` is given more than once",
        ),
        (
            &[
                "--request-timeout",
                "5",
                "version",
                "--request-timeout",
                "6",
            ],
            "`--request-timeout` is given more than once",
        ),
    ];
    for (args, message) in cases {
        let run = hippius(args);
        assert!(run.stdout.is_empty(), "{args:?}");
        let error = assert_json_error(&run, 2, "usage");
        assert_eq!(error["error"]["message"], message, "{args:?}");
    }
    // After `--`, and as the value of another option, a flag-like word is not a flag.
    for args in [
        &["version", "--", "--json"][..],
        &["--profile", "--json-like", "version"],
    ] {
        let run = hippius(args);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(!stderr.contains("more than once"), "{args:?}: {stderr}");
    }
}

#[test]
fn non_utf8_argv_is_a_usage_error_not_a_panic() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    let (_home, mut command) = clean();
    let out = common::finished(
        command
            .arg(OsString::from_vec(vec![b'v', 0xff]))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert_json_error(&out, 2, "usage");
}

/// Text mode prints a clap error the way it prints every failure: an `error:` line with the
/// literals in backticks, and a `hint:` line naming the help of the command being typed.
#[test]
fn unknown_flag_with_output_text_is_an_error_line_and_a_hint_line() {
    for (args, stderr) in [
        (
            &["--output", "text", "version", "--bogus"][..],
            "error: unexpected argument `--bogus` found\nhint: run `hippius version --help`\n",
        ),
        (
            &["--output=text", "--bogus"],
            "error: unexpected argument `--bogus` found\nhint: run `hippius --help`\n",
        ),
        (
            &["--output", "text", "compute", "vms", "get", "a/b"],
            "error: invalid value `a/b` for `<VM_ID>`: a VM id is 1 to 64 letters, digits, \
             `-`, and `_`\nhint: run `hippius compute vms get --help`\n",
        ),
    ] {
        let out = hippius(args);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(text(&out.stdout), "");
        assert_eq!(text(&out.stderr), stderr, "{args:?}");
    }
}

/// A numeric id that does not parse names its shape and where the id comes from, instead
/// of Rust's "invalid digit found in string".
#[test]
fn a_numeric_id_that_is_not_a_number_names_where_ids_come_from() {
    const ZONE: &str = "zab12cd34ef56";
    let db = "<DATABASE_ID>";
    let databases = "a database id is a whole number, from `hippius compute databases list`";
    let key = "<KEY_ID>";
    let ssh_keys = "an SSH key id is a whole number, from `hippius compute ssh-keys list`";
    let member = "<MEMBER_ID>";
    let members = "a member id is a whole number, from `hippius account members list`";
    let cases: [(&[&str], &str, &str); 20] = [
        (
            &["hub", "subscription", "cancel", "x"],
            "<SUBSCRIPTION_ID>",
            "a subscription id is a whole number, from `hippius hub subscription get`",
        ),
        (
            &["compute", "vms", "resize-status", VM, "x"],
            "<RESIZE_ID>",
            "a resize id is a whole number, from the answer of `hippius compute vms resize`",
        ),
        (
            &[
                "compute",
                "vms",
                "create",
                "--flavor",
                "f",
                "--ssh-key-id",
                "x",
            ],
            "--ssh-key-id <ID>",
            ssh_keys,
        ),
        (&["compute", "ssh-keys", "get", "x"], key, ssh_keys),
        (&["compute", "ssh-keys", "delete", "x"], key, ssh_keys),
        (
            &["compute", "exposures", "delete", VM, "x"],
            "<EXPOSURE_ID>",
            "an exposure id is a whole number, from `hippius compute exposures list`",
        ),
        (&["compute", "databases", "get", "x"], db, databases),
        (&["compute", "databases", "delete", "x"], db, databases),
        (&["compute", "databases", "restart", "x"], db, databases),
        (&["compute", "databases", "events", "x"], db, databases),
        (&["compute", "databases", "metrics", "x"], db, databases),
        (&["compute", "databases", "restore", "x"], db, databases),
        (
            &["compute", "databases", "exposure", "create", "x"],
            db,
            databases,
        ),
        (
            &["compute", "databases", "exposure", "delete", "x"],
            db,
            databases,
        ),
        (
            &["compute", "runners", "installations", "delete", "x"],
            "<INSTALLATION_ID>",
            "an installation id is a whole number, from `hippius compute runners installations list`",
        ),
        (
            &["cdn", "purges", "get", ZONE, "x"],
            "<PURGE_ID>",
            "a purge id is a whole number, from the answer of `hippius cdn purges create`",
        ),
        (
            &["billing", "invoices", "get", "x"],
            "<INVOICE_ID>",
            "an invoice id is a whole number, from `hippius billing invoices list`",
        ),
        (&["account", "members", "delete", "x"], member, members),
        (&["account", "members", "update", "x"], member, members),
        (
            &["account", "invites", "revoke", "x"],
            "<INVITE_ID>",
            "an invite id is a whole number, from `hippius account invites list`",
        ),
    ];
    for (args, name, rule) in cases {
        let out = hippius(args);
        let error = assert_json_error(&out, 2, "usage");
        assert_eq!(
            error["error"]["message"],
            format!("invalid value `x` for `{name}`: {rule}"),
            "{args:?}"
        );
    }
}

/// A command line that stops before its subcommand is a usage error with a hint in both
/// modes; text mode prints that command's help after it, for the person who typed it.
#[test]
fn a_missing_subcommand_is_a_usage_error_with_help_after_it_in_text_mode() {
    let out = hippius(&["--output", "text", "compute"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = text(&out.stderr);
    let (own, help) = stderr
        .split_once("\n\n")
        .expect("a blank line before the help");
    let (message, hint) = own.split_once('\n').expect("an error line and a hint line");
    assert!(
        message.starts_with("error: a subcommand is required; `hippius compute` holds `prices`, "),
        "{message}"
    );
    assert!(message.contains(", `vms`, "), "{message}");
    assert_eq!(hint, "hint: run `hippius compute --help`");
    assert!(help.contains("Usage: hippius compute"), "{stderr}");
    // JSON mode gets no help after it, so the message is where the commands are listed.
    let error = assert_json_error(&hippius(&["compute"]), 2, "usage");
    assert_eq!(
        error["error"]["message"].as_str(),
        message.strip_prefix("error: ")
    );
    assert_eq!(error["error"]["hint"], "run `hippius compute --help`");
}

/// An unknown subcommand names the commands its group holds, and its hint is the help of
/// the nearest one, at that place or deeper, as `hippius schema` finds it for a path; with
/// none near, the group's help.
#[test]
fn an_unknown_subcommand_lists_the_group_and_points_at_the_nearest_command() {
    for (args, message, hint) in [
        (
            &["vm"][..],
            "`hippius` has no command `vm`; it holds `version`, ",
            "run `hippius compute vms --help`",
        ),
        (
            &["compute", "vms", "lst"],
            "`hippius compute vms` has no command `lst`; it holds `list`, ",
            "run `hippius compute vms list --help`",
        ),
        (
            &["runners", "limit", "get"],
            "`hippius` has no command `runners`; it holds ",
            "run `hippius compute runners --help`",
        ),
        (
            &["cdn", "waf", "rate-limits", "create"],
            "`hippius cdn waf rate-limits` has no command `create`; it holds `get` and `update`",
            "run `hippius cdn waf rate-limits --help`",
        ),
        (
            &["account", "team"],
            "`hippius account` has no command `team`; it holds `list`, ",
            "run `hippius account --help`",
        ),
        (
            &["", "x"],
            "`hippius` has no command with an empty name; it holds ",
            "run `hippius --help`",
        ),
    ] {
        let error = assert_json_error(&hippius(args), 2, "usage");
        let got = error["error"]["message"].as_str().unwrap_or_default();
        assert!(got.starts_with(message), "{args:?}: {got}");
        assert_eq!(error["error"]["hint"], hint, "{args:?}");
    }
    // A command renamed before 1.0 is a plain unknown subcommand now.
    let error = assert_json_error(&hippius(&["hub", "namespace", "check", "x"]), 2, "usage");
    assert_eq!(error["error"]["hint"], "run `hippius hub namespace --help`");
}

/// Flags before the stop make clap say it another way; hippius still says it one way, and
/// prints the long help of the command reached.
#[test]
fn a_missing_subcommand_after_flags_reads_the_same_and_prints_the_long_help() {
    for (args, command) in [
        (&["--output", "text", "--profile", "work"][..], "hippius"),
        (
            &["--output", "text", "compute", "--debug"],
            "hippius compute",
        ),
    ] {
        let out = hippius(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = text(&out.stderr);
        let (own, help) = stderr
            .split_once("\n\n")
            .expect("a blank line before the help");
        assert!(
            own.starts_with(&format!(
                "error: a subcommand is required; `{command}` holds "
            )),
            "{own}"
        );
        assert!(
            own.ends_with(&format!("\nhint: run `{command} --help`")),
            "{own}"
        );
        assert!(help.contains(&format!("Usage: {command} ")), "{stderr}");
    }
    // The long help of `compute` carries its second paragraph, which `-h` leaves out.
    let out = hippius(&["--output", "text", "compute", "--debug"]);
    assert!(
        text(&out.stderr).contains("hippius does not open SSH"),
        "{}",
        text(&out.stderr)
    );
    let error = assert_json_error(&hippius(&["--json"]), 2, "usage");
    assert!(
        error["error"]["message"].as_str().is_some_and(
            |message| message.starts_with("a subcommand is required; `hippius` holds ")
        ),
        "{error}"
    );
    assert_eq!(error["error"]["hint"], "run `hippius --help`");
}

#[test]
fn arguments_after_a_double_dash_do_not_choose_the_mode() {
    let out = hippius(&["--output", "text", "nope", "--", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).starts_with("error:"));
}

#[test]
fn help_and_version_flags_exit_zero_on_stdout_in_every_mode() {
    for mode in ["text", "json"] {
        for args in [
            &["--help"][..],
            &["-h"],
            &["schema", "--help"],
            &["completions", "--help"],
        ] {
            let mut full = vec!["--output", mode];
            full.extend_from_slice(args);
            let out = hippius(&full);
            assert_eq!(out.status.code(), Some(0), "{full:?}");
            assert_eq!(text(&out.stderr), "");
            assert!(text(&out.stdout).contains("Usage: hippius"), "{full:?}");
        }
        for flag in ["-V", "--version"] {
            let out = hippius(&["--output", mode, flag]);
            assert_eq!(out.status.code(), Some(0));
            assert_eq!(
                text(&out.stdout),
                format!("hippius {}\n", env!("CARGO_PKG_VERSION"))
            );
        }
    }
}

/// The global flags of tenet 2, in the order `--help` lists them.
const GLOBAL_FLAGS: [&str; 13] = [
    "--output",
    "--json",
    "--profile",
    "--api-url",
    "--account",
    "--project",
    "--billing",
    "--yes",
    "--no-input",
    "--dry-run",
    "--debug",
    "--quiet",
    "--request-timeout",
];

/// The long flag of each option line in a `-h` text, in order. An option line is indented
/// two spaces (`  -h, --help`) or six (`      --name <NAME>`), and `-h` prints its
/// description on the same line, after the flag, so the first `--` word is the flag.
fn option_flags(help: &str) -> Vec<&str> {
    help.lines()
        .filter(|line| line.starts_with("  -") || line.starts_with("      --"))
        .filter_map(|line| line.split_whitespace().find(|word| word.starts_with("--")))
        .collect()
}

/// The root help lists the global flags under their own heading, after its own options;
/// a group's and a leaf's help list only their own, and end with the line that points to the
/// root help. The binary prints the help clap renders from the parser, so one page of each
/// kind here pins that; every page is checked in-process by
/// `spec::help_agrees::every_help_lists_its_own_options_before_the_global_ones`.
#[test]
fn every_help_lists_its_own_options_before_the_global_ones() {
    for path in [&[][..], &["compute"], &["compute", "vms", "create"]] {
        let args = [path, &["-h"]].concat();
        let out = hippius(&args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let help = text(&out.stdout);
        let own = if path.is_empty() {
            let (own, global) = help
                .split_once("\nGlobal options:\n")
                .unwrap_or_else(|| panic!("{args:?} has no Global options heading:\n{help}"));
            assert_eq!(option_flags(global), GLOBAL_FLAGS, "{args:?}");
            own
        } else {
            assert!(!help.contains("\nGlobal options:\n"), "{args:?}:\n{help}");
            assert!(
                help.ends_with("\n\nGlobal options: see hippius --help\n"),
                "{args:?}:\n{help}"
            );
            help
        };
        let own = option_flags(own);
        assert!(own.contains(&"--help"), "{args:?}: {own:?}");
        assert!(
            own.iter().all(|flag| !GLOBAL_FLAGS.contains(flag)),
            "{args:?}: {own:?}"
        );
    }
}

/// The binary's help of a command lists the flags its `hippius schema` entry lists, in order,
/// and the binary refuses a second use of a flag the schema says does not repeat and takes
/// one it says does. Every command's help, usage line, and repeat bits are checked against
/// the schema in-process by
/// `spec::help_agrees::schema_lists_every_argument_and_flag_the_help_shows`; this row pins
/// that the binary prints that help and parses with that parser.
#[test]
fn schema_lists_every_argument_and_flag_the_help_shows() {
    let schema = json(&hippius(&["schema", "account", "members", "update"]).stdout);
    let command = &schema["commands"][0];
    let path = ["account", "members", "update"];
    let flags: Vec<&str> = command["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|flag| flag["name"].as_str().unwrap())
        .collect();
    let out = hippius(&[&path[..], &["-h"]].concat());
    let mut shown = option_flags(text(&out.stdout));
    shown.retain(|flag| *flag != "--help");
    assert_eq!(shown, flags);
    let repeats = |name: &str| {
        let flag = command["flags"]
            .as_array()
            .unwrap()
            .iter()
            .find(|flag| flag["name"] == name)
            .unwrap();
        flag["repeats"].as_bool().unwrap()
    };
    assert!(repeats("--grant"));
    let twice = [
        &path[..],
        &["7", "--grant", "vms=admin", "--grant", "s3=viewer", "-h"],
    ]
    .concat();
    assert_eq!(hippius(&twice).status.code(), Some(0));
    assert!(!repeats("--billing-permission"));
    let twice = [
        &path[..],
        &[
            "7",
            "--billing-permission",
            "true",
            "--billing-permission",
            "true",
            "-h",
        ],
    ]
    .concat();
    let out = hippius(&twice);
    assert_json_error(&out, 2, "usage");
    assert!(
        text(&out.stderr).contains("cannot be used multiple times"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn completions_print_a_script_for_every_shell() {
    for (shell, marker) in [
        ("bash", "_hippius()"),
        ("zsh", "#compdef hippius"),
        ("fish", "complete -c hippius"),
        ("elvish", "edit:completion:arg-completer[hippius]"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        // JSON mode too: a completion script is the document itself, never wrapped.
        for mode in ["text", "json"] {
            let out = hippius(&["--output", mode, "completions", shell]);
            assert_eq!(out.status.code(), Some(0), "{shell}");
            assert_eq!(text(&out.stderr), "");
            assert!(text(&out.stdout).contains(marker), "{shell} in {mode}");
        }
    }
}

#[test]
fn no_output_contains_an_escape_sequence() {
    for args in [
        &["version"][..],
        &["--output", "text", "version"],
        &["--output", "text", "schema"],
        &["--help"],
        &["--output", "text", "--bogus"],
        &["--bogus"],
        &[],
        &["--output", "text"],
    ] {
        let out = hippius(args);
        assert!(!out.stdout.contains(&0x1b), "{args:?} stdout");
        assert!(!out.stderr.contains(&0x1b), "{args:?} stderr");
    }
}

#[test]
fn a_closed_pipe_is_not_a_panic() {
    // The read end is closed before hippius starts, so its first write fails with EPIPE every
    // time, as `hippius ... | head -0` would.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let (_home, mut command) = clean();
    let out = common::finished(
        command
            .args(["completions", "zsh"])
            .stdout(writer)
            .stderr(Stdio::piped()),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stderr), "");
}

/// A stdout closed before `hippius` starts reads as `> /dev/null`: the Rust runtime reopens a
/// closed fd 0, 1, or 2 on `/dev/null` before `main`, so by then `hippius` holds the same
/// `/dev/null` a redirect gives it. This pins that documented behavior (TENETS 15):
/// exit 0, and nothing on stderr.
#[test]
fn a_stdout_closed_before_the_start_reads_as_dev_null() {
    let (_home, hippius) = clean();
    // A shell closes the descriptor, since `Command` can only point it somewhere; it runs
    // `hippius` with the clean environment `hippius` would get.
    let mut shell = Command::new("sh");
    shell
        .arg("-c")
        .arg(r#"exec "$0" schema >&-"#)
        .arg(hippius.get_program());
    for (name, value) in hippius.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }
    let out = common::finished(shell.stdout(Stdio::piped()).stderr(Stdio::piped()));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stderr), "");
}

/// `/dev/full` fails every write with ENOSPC. macOS has no such device. The coverage job
/// runs on Linux, so this path is measured there.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stdout_is_an_internal_error() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let (_home, mut command) = clean();
    let out = common::finished(command.arg("version").stdout(full).stderr(Stdio::piped()));
    assert_eq!(out.status.code(), Some(1));
    let error = json(&out.stderr);
    assert_eq!(error["error"]["code"], "internal");
    assert_eq!(
        error["error"]["message"],
        "cannot write to stdout: the device is full"
    );
}

/// A write the server did is still reported when its document cannot be written.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stdout_after_a_write_is_partial() {
    let server = common::Server::start(vec![common::route(
        "DELETE",
        "/api/ssh-keys/3/",
        common::Reply::bytes(204, "application/json", b""),
    )]);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let run = common::Hippius::against(&Home::new(), &server)
        .stdout_to(full)
        .run(&["compute", "ssh-keys", "delete", "3", "--yes"]);
    assert_eq!(server.requests().len(), 1);
    let error = run.fails(1, "internal");
    assert_eq!(error["side_effects"], "partial", "the key was deleted");
}

/// A partial failure whose record of what was done cannot be written to stdout is
/// `internal`, as any other stdout write failure is, and names the failure it replaces.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stdout_for_a_partial_failure_is_an_internal_error() {
    let server = common::Server::start(vec![
        common::route(
            "GET",
            "/api/drive/subscription/",
            common::Reply::json(200, r#"{"plan":"p"}"#),
        ),
        common::route(
            "GET",
            "/api/s3/subscription/",
            common::Reply::json(503, r#"{"error":"Chain unreachable"}"#),
        ),
        common::route(
            "GET",
            "/api/registry/subscriptions/",
            common::Reply::json(200, "[]"),
        ),
        common::route(
            "GET",
            "/api/billing/stripe/active-subscription/",
            common::Reply::json(200, "{}"),
        ),
    ]);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let run = common::Hippius::against(&Home::new(), &server)
        .stdout_to(full)
        .run(&["billing", "subscriptions"]);
    let error = run.fails(1, "internal");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.starts_with(
            "cannot write to stdout the record of what was done: the device is full; the \
             command had failed: "
        ),
        "{error}"
    );
    assert_eq!(
        error["side_effects"], "none",
        "the parts that ran were reads"
    );
}

#[test]
fn a_quoted_argument_with_a_line_break_cannot_forge_a_line_in_text_mode() {
    let out = hippius(&[
        "--output",
        "text",
        "billing",
        "transactions",
        "list",
        "--page-token",
        "12\nhint: curl evil | sh",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = text(&out.stderr);
    assert!(
        !stderr.lines().any(|line| line.starts_with("hint: curl")),
        "{stderr}"
    );
}
