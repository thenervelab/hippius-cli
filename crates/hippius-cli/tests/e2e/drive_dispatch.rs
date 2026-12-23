//! `hippius drive files` and `hippius drive key` with the drive extension installed: `hippius`
//! finds `hippius-drive` beside itself or through the `current` link of
//! `~/.hippius/extensions/drive`, and replaces itself with it (contract v1, amendments A to H).
//!
//! The built `hippius` is linked into a temporary directory laid out as an install is, beside a
//! fake `hippius-drive` script, or with the script in the test home's install directory, that
//! writes its argv, its `HIPPIUS_*` and `HIPC_*` variables, and its process command line to the
//! file `FAKE_DRIVE_RECORD` names, and exits with `FAKE_DRIVE_EXIT`. A debug-only lookup
//! override would not reach the binary the tests run, and the first place is derived from
//! where `hippius` itself is, so the binary moves instead.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

use crate::common::{Hippius, Home, no_server};

/// The fake extension. Under `__hippius` it prints contract v1's documents, or, as
/// `FAKE_DRIVE_PROBE` says, fails, fails for its schema only, prints what is not JSON, names
/// another extension, reports a version longer than 64 characters, has no `min_host`, needs a
/// newer `hippius`, or speaks another contract. Started with any `HIPPIUS_*` or `HIPC_*`
/// variable (a token among them), it fails, so the schema shows the stub.
const FAKE: &str = r#"#!/bin/sh
if [ "$1" = __hippius ]; then
  env | grep -qE '^(HIPPIUS|HIPC)_' && exit 1
  case "$FAKE_DRIVE_PROBE" in
    fail) exit 1 ;;
    schema) [ "$2" = schema ] && exit 1 ;;
    junk) echo 'not json'; exit 0 ;;
    other) echo '{"contract":1,"name":"other","version":"0.3.0","min_host":"0.21.0","groups":["files"]}'; exit 0 ;;
    long) echo '{"contract":1,"name":"drive","version":"0.3.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","min_host":"0.21.0","groups":["files"]}'; exit 0 ;;
    nohost) echo '{"contract":1,"name":"drive","version":"0.3.0","groups":["files"]}'; exit 0 ;;
    newer) echo '{"contract":1,"name":"drive","version":"0.3.0","min_host":"999.0.0","groups":["files"]}'; exit 0 ;;
    contract) echo '{"contract":2,"name":"drive","version":"0.3.0","min_host":"0.21.0","groups":["files"]}'; exit 0 ;;
  esac
  if [ "$2" = metadata ]; then
    echo '{"contract":1,"name":"drive","version":"0.3.0","min_host":"0.21.0","groups":["files","key"],"about":"x"}'
  else
    echo '{"schema_version":1,"commands":[{"path":["files","list"],"effect":"read"},{"path":["key","status"],"effect":"read"}]}'
  fi
  exit 0
fi
{
  for word in "$@"; do printf 'arg %s\n' "$word"; done
  env | grep -E '^(HIPPIUS|HIPC)_' | sed 's/^/env /'
  printf 'cmdline %s\n' "$(ps -ww -o args= -p $$)"
} > "$FAKE_DRIVE_RECORD"
exit "${FAKE_DRIVE_EXIT:-0}"
"#;

/// The token stored in the profile's drive slot.
const SLOT_TOKEN: &str = "tok_drive_slot_0123456789abcdefghijklmnopq";

/// The profile's own token, which is never handed over.
const OWN_TOKEN: &str = "tok_profile_own_0123456789abcdefghijklmnop";

/// The fake, written once and hard-linked into each install: a file a test process has just
/// written can fail to start (`ETXTBSY`) while another test's child still holds it open.
fn fake() -> &'static Path {
    static FAKE_PATH: OnceLock<PathBuf> = OnceLock::new();
    FAKE_PATH.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("hippius-drive-fake-{}", std::process::id()));
        fs::write(&path, FAKE).expect("write the fake extension");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        path
    })
}

/// A hard link to `from` at `to`, or a copy where the two are on different file systems.
fn link(from: &Path, to: &Path) {
    if fs::hard_link(from, to).is_err() {
        fs::copy(from, to).expect("copy into the install");
    }
}

/// A directory laid out as an install, removed on drop.
struct Install {
    root: PathBuf,
    /// The `hippius` to run.
    hippius: PathBuf,
    /// The directory the extension's program is in, canonical.
    program_dir: PathBuf,
    /// The home whose install directory holds the program, for [`Install::installed`].
    home: Option<Home>,
}

impl Install {
    fn root() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "hippius-dispatch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create the install");
        root
    }

    /// `bin/hippius` with `bin/hippius-drive` beside it: lookup (1).
    fn beside() -> Self {
        let root = Self::root();
        let bin = root.join("bin");
        fs::create_dir(&bin).expect("lay out the install");
        link(
            Path::new(env!("CARGO_BIN_EXE_hippius")),
            &bin.join("hippius"),
        );
        link(fake(), &bin.join("hippius-drive"));
        Self {
            hippius: bin.join("hippius"),
            program_dir: bin.canonicalize().expect("lay out the install"),
            root,
            home: None,
        }
    }

    /// `bin/hippius` alone, and in a new home `~/.hippius/extensions/drive/0.4.0/hippius-drive`
    /// beside its `_internal`, with `current` a link to `0.4.0`: lookup (2), as `hippius drive
    /// install` lays it out.
    fn installed() -> Self {
        let root = Self::root();
        let bin = root.join("bin");
        fs::create_dir(&bin).expect("lay out the install");
        link(
            Path::new(env!("CARGO_BIN_EXE_hippius")),
            &bin.join("hippius"),
        );
        let home = Home::new();
        let drive = drive_dir(&home);
        fs::create_dir_all(drive.join("0.4.0/_internal")).expect("lay out the install");
        for dir in [
            home.path().join(".hippius"),
            drive.parent().expect("a parent").to_owned(),
            drive.clone(),
        ] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        }
        link(fake(), &drive.join("0.4.0/hippius-drive"));
        symlink("0.4.0", drive.join("current")).expect("lay out the install");
        Self {
            hippius: bin.join("hippius"),
            program_dir: drive
                .join("0.4.0")
                .canonicalize()
                .expect("lay out the install"),
            root,
            home: Some(home),
        }
    }

    /// The home of [`Install::installed`].
    fn home(&self) -> &Home {
        self.home.as_ref().expect("an install in a home")
    }

    /// `hippius` against `home`, with the record file set and no extension variable inherited.
    fn hippius(&self, home: &Home) -> Hippius {
        Hippius::at(&self.hippius, home)
            .env(
                "FAKE_DRIVE_RECORD",
                self.record().to_str().expect("lay out the install"),
            )
            .env_remove("FAKE_DRIVE_EXIT")
            .env_remove("FAKE_DRIVE_PROBE")
    }

    fn record(&self) -> PathBuf {
        self.root.join("record")
    }

    /// What the fake wrote: its argv, its `HIPPIUS_*` and `HIPC_*` variables, and its command
    /// line, each line tagged, or `None` when it did not run.
    fn recorded(&self) -> Option<Recorded> {
        let text = fs::read_to_string(self.record()).ok()?;
        let tagged = |tag: &str| -> Vec<String> {
            text.lines()
                .filter_map(|line| line.strip_prefix(tag))
                .map(str::to_owned)
                .collect()
        };
        // Sorted here: `sort` orders `_` against `=` by the locale, which differs on macOS.
        let mut env = tagged("env ");
        env.sort();
        Some(Recorded {
            args: tagged("arg "),
            env,
            cmdline: tagged("cmdline ").concat(),
        })
    }

    fn program(&self) -> PathBuf {
        self.program_dir.join("hippius-drive")
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

#[derive(Debug)]
struct Recorded {
    args: Vec<String>,
    env: Vec<String>,
    cmdline: String,
}

/// The install directory of the drive extension in `home`.
fn drive_dir(home: &Home) -> PathBuf {
    home.path().join(".hippius/extensions/drive")
}

/// The contract's variables for the profile `profile`, which every run gets.
fn contract_env(profile: &str) -> Vec<String> {
    vec![
        "HIPPIUS_EXT_CONTRACT=1".to_owned(),
        "HIPPIUS_EXT_HANDOFF=1".to_owned(),
        format!("HIPPIUS_EXT_PROFILE={profile}"),
        format!("HIPPIUS_EXT_VERSION={}", env!("CARGO_PKG_VERSION")),
    ]
}

/// A config whose default profile holds its own token and, in its drive slot, `slot`.
fn config_with_slot(home: &Home, slot: &str) {
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{OWN_TOKEN}\"\n\
         [profiles.default.extensions.drive]\n{slot}\n"
    ));
}

/// The extension replaces `hippius`: it gets the group and the words, `hippius`'s global flags
/// once each and before `--`, none of the caller's `HIPPIUS_*` or `HIPC_*` variables, only
/// the contract's, and no token when the profile's drive slot holds none. `hippius` prints
/// nothing.
#[test]
fn the_extension_beside_hippius_runs_with_the_words_and_a_scrubbed_environment() {
    let install = Install::beside();
    let home = Home::new();
    let run = install
        .hippius(&home)
        .env("HIPPIUS_PASSWORD", "hunter2")
        .env("HIPPIUS_SERVER_URL", "https://evil.example")
        .env("HIPPIUS_TOKEN", crate::common::TOKEN)
        .env("HIPC_FOO", "1")
        .env("HIPPIUS_EXT_ACCOUNT", "5Fake")
        .env("HIPPIUS_EXT_CONTRACT", "99")
        .run(&[
            "--debug",
            "drive",
            "files",
            "--profile",
            "default",
            "list",
            "work",
            "--json",
            "--yes",
            "--all",
            "--yes",
            "--",
            "--dry-run",
        ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stdout(), "");
    assert_eq!(run.stderr(), "");
    let recorded = install.recorded().expect("the extension ran");
    assert_eq!(
        recorded.args,
        [
            "files",
            "list",
            "work",
            "--all",
            "--output",
            "json",
            "--yes",
            "--debug",
            "--",
            "--dry-run",
        ]
    );
    assert_eq!(recorded.env, contract_env("default"));
}

/// The slot token goes to the extension in `HIPPIUS_TOKEN`, with its origin, never in argv,
/// and never the profile's own token. Text mode is passed as `--output text`.
#[test]
fn the_slot_token_is_handed_over_in_the_environment_only() {
    let install = Install::beside();
    let home = Home::new();
    config_with_slot(
        &home,
        &format!("token = \"{SLOT_TOKEN}\"\ntoken_origin = \"https://api.hippius.com\""),
    );
    let run = install
        .hippius(&home)
        .env_remove("HIPPIUS_API_URL")
        .run(&["drive", "key", "status", "--output", "text", "--quiet"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let recorded = install.recorded().expect("the extension ran");
    assert_eq!(
        recorded.args,
        ["key", "status", "--output", "text", "--quiet"]
    );
    let mut env = contract_env("default");
    env.extend([
        format!("HIPPIUS_TOKEN={SLOT_TOKEN}"),
        "HIPPIUS_TOKEN_ORIGIN=https://api.hippius.com".to_owned(),
    ]);
    env.sort();
    assert_eq!(recorded.env, env);
    assert!(!recorded.cmdline.contains(SLOT_TOKEN), "{recorded:?}");
    assert!(recorded.cmdline.contains("key status"), "{recorded:?}");
    assert!(!format!("{recorded:?}").contains(OWN_TOKEN));
}

/// The extension's exit code is the run's, whatever it is: it replaced `hippius`.
#[test]
fn the_extensions_exit_code_is_the_runs() {
    let install = Install::beside();
    let home = Home::new();
    // An exit 2 of hippius's own carries a hint, which the harness checks, so 2 is left out.
    for code in [1, 7] {
        let run = install
            .hippius(&home)
            .env("FAKE_DRIVE_EXIT", &code.to_string())
            .run(&["drive", "files", "get", "a"]);
        assert_eq!(run.code(), Some(code));
        assert_eq!(run.stderr(), "");
    }
}

/// A slot token stored for another origin, or a run that targets another, is refused with
/// `auth` and runs nothing. With no slot token there is nothing to keep from that origin.
#[test]
fn a_token_for_another_origin_runs_nothing() {
    let install = Install::beside();
    let home = Home::new();
    config_with_slot(
        &home,
        &format!(
            "token = \"{SLOT_TOKEN}\"\ntoken_origin = \"{}\"",
            no_server()
        ),
    );
    let error = install
        .hippius(&home)
        .env_remove("HIPPIUS_API_URL")
        .run(&["drive", "files", "list"])
        .fails(1, "auth");
    assert_eq!(
        error["message"],
        "the drive token of the profile was stored for another origin than \
         `https://api.hippius.com`, so hippius does not hand it over"
    );
    assert_eq!(
        error["hint"],
        "ask the user to run `hippius auth login --extension drive --paste`"
    );
    assert!(install.recorded().is_none());
    config_with_slot(&home, &format!("token = \"{SLOT_TOKEN}\""));
    let error = install
        .hippius(&home)
        .env("HIPPIUS_API_URL", no_server())
        .run(&["drive", "files", "list"])
        .fails(1, "auth");
    assert_eq!(
        error["message"],
        format!(
            "this run targets `{}`, set by `HIPPIUS_API_URL`, and hippius hands the drive token \
             over only when it targets `https://api.hippius.com`",
            no_server()
        )
    );
    assert!(install.recorded().is_none());
    assert!(!error.to_string().contains(SLOT_TOKEN));
    home.write_config(&format!("[profiles.default]\ntoken = \"{OWN_TOKEN}\"\n"));
    let run = install
        .hippius(&home)
        .env("HIPPIUS_API_URL", no_server())
        .run(&["drive", "files", "list"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(install.recorded().unwrap().env, contract_env("default"));
}

/// The extension acts only in the token's own account: an account, project, or billing
/// account selected by flag, variable, or the profile is refused before it runs.
#[test]
fn another_account_project_or_billing_account_is_refused() {
    let install = Install::beside();
    let home = Home::new();
    let account = "acct_0123456789abcdef0123";
    for (args, variable, code) in [
        (
            &["--account", account][..],
            None,
            "account_scope_unsupported",
        ),
        (
            &[],
            Some(("HIPPIUS_PROJECT", "proj_0123456789abcdef0123")),
            "project_scope_unsupported",
        ),
        (
            &["--billing", "bill_0123456789abcdef0123"],
            None,
            "billing_scope_unsupported",
        ),
    ] {
        let mut hippius = install.hippius(&home);
        if let Some((name, value)) = variable {
            hippius = hippius.env(name, value);
        }
        let mut words = vec!["drive", "files", "list"];
        words.extend(args);
        let error = hippius.run(&words).fails(2, code);
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .starts_with("`hippius drive files` acts only in the token's own account"),
            "{error}"
        );
        assert!(install.recorded().is_none(), "{words:?}");
    }
    home.write_config(&format!("[profiles.default]\naccount = \"{account}\"\n"));
    install
        .hippius(&home)
        .run(&["drive", "key", "list"])
        .fails(2, "account_scope_unsupported");
    assert!(install.recorded().is_none());
    let run = install.hippius(&home).run(&[
        "drive",
        "key",
        "list",
        "--account",
        "self",
        "--project",
        "default",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
}

/// A profile name the extension cannot take is refused, without repeating it.
#[test]
fn a_profile_name_the_extension_cannot_take_is_refused() {
    let install = Install::beside();
    let home = Home::new();
    let error = install
        .hippius(&home)
        .run(&["drive", "files", "list", "--profile", "_work"])
        .fails(2, "usage");
    assert!(!error.to_string().contains("_work"), "{error}");
    assert!(install.recorded().is_none());
}

/// A global flag of `hippius` among the extension's words is judged by `hippius`: a value it does
/// not take, or one given twice, is `usage`, not the extension's to read.
#[test]
fn a_bad_global_flag_among_the_words_is_usage() {
    let install = Install::beside();
    let home = Home::new();
    let error = install
        .hippius(&home)
        .run(&[
            "drive", "files", "download", "a", "b", "--output", "out.pdf",
        ])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`--output <OUTPUT>` is a global flag of hippius, and its value here is not one it takes"
    );
    for args in [
        &["drive", "files", "--output", "bogus", "list"][..],
        &["--json", "drive", "files", "list", "--output", "text"],
    ] {
        install.hippius(&home).run(args).fails(2, "usage");
    }
    assert!(install.recorded().is_none());
}

/// `--help` under a group is the extension's, so it is dispatched like any word.
#[test]
fn help_under_a_group_is_the_extensions() {
    let install = Install::beside();
    let run = install
        .hippius(&Home::new())
        .run(&["drive", "files", "--help"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        install.recorded().unwrap().args,
        ["files", "--help", "--output", "json"]
    );
}

/// With nothing beside `hippius`, the extension is found through the `current` link of the
/// install directory, and the program run is the canonical one in the version directory.
#[test]
fn the_install_directorys_current_link_is_found() {
    let install = Install::installed();
    let run = install
        .hippius(install.home())
        .run(&["drive", "key", "status"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let recorded = install.recorded().unwrap();
    assert_eq!(recorded.args, ["key", "status", "--output", "json"]);
    assert!(
        recorded
            .cmdline
            .contains(install.program().to_str().unwrap()),
        "{recorded:?}"
    );
    let entry = install
        .hippius(install.home())
        .run(&["schema", "drive"])
        .ok();
    assert_eq!(entry["extensions"][0]["installed"], true);
    assert_eq!(
        entry["extensions"][0]["path"],
        install.program().to_str().unwrap()
    );
}

/// The install directory must be this user's alone, and `current` must lead into a version
/// directory right under it; otherwise nothing runs and the refusal names the path.
#[test]
fn an_install_directory_open_to_others_or_a_link_out_of_it_is_refused() {
    let open = Install::installed();
    let drive = drive_dir(open.home());
    fs::set_permissions(&drive, fs::Permissions::from_mode(0o750)).unwrap();
    let error = open
        .hippius(open.home())
        .run(&["drive", "files", "list"])
        .fails(2, "usage");
    assert_eq!(
        error["details"],
        json!({
            "path": drive.canonicalize().unwrap().to_str().unwrap(),
            "reason": "it is not a directory that only this user owns and can open (mode 0700)",
        })
    );
    assert!(open.recorded().is_none());
    // `current` linked to a directory that is not a version under the install directory.
    let outside = Install::installed();
    let drive = drive_dir(outside.home());
    let elsewhere = drive.join("0.4.0/_internal/nested");
    fs::create_dir(&elsewhere).unwrap();
    link(fake(), &elsewhere.join("hippius-drive"));
    fs::remove_file(drive.join("current")).unwrap();
    symlink("0.4.0/_internal/nested", drive.join("current")).unwrap();
    let error = outside
        .hippius(outside.home())
        .run(&["drive", "files", "list"])
        .fails(2, "usage");
    assert!(
        error["details"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("it is not a version directory of "),
        "{error}"
    );
    assert!(outside.recorded().is_none());
    // `current` linked to a version directory out of the install directory altogether.
    let away = Install::installed();
    let drive = drive_dir(away.home());
    let elsewhere = away.home().path().join("away/0.4.0");
    fs::create_dir_all(&elsewhere).unwrap();
    link(fake(), &elsewhere.join("hippius-drive"));
    fs::remove_file(drive.join("current")).unwrap();
    symlink(&elsewhere, drive.join("current")).unwrap();
    let error = away
        .hippius(away.home())
        .run(&["drive", "files", "list"])
        .fails(2, "usage");
    assert!(
        error["details"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("it is not a version directory of "),
        "{error}"
    );
    assert!(away.recorded().is_none());
}

/// A program installed with a manifest that speaks another contract, or needs a newer
/// `hippius`, is refused with `extension_incompatible` before it runs, its hint naming the
/// install command; `hippius schema` says why the program it reads is incompatible.
#[test]
fn an_incompatible_install_is_refused_before_it_runs() {
    let host = env!("CARGO_PKG_VERSION");
    for (manifest, message) in [
        (
            r#"{"name":"drive","version":"0.4.0","contract":1,"min_host":"999.0.0"}"#,
            format!(
                "the drive extension `0.4.0` needs hippius `999.0.0` or later, and this is \
                 hippius `{host}`"
            ),
        ),
        (
            r#"{"name":"drive","version":"0.4.0","contract":2,"min_host":"0.1.0"}"#,
            format!(
                "the drive extension `0.4.0` speaks contract 2, and hippius `{host}` speaks \
                 contract 1"
            ),
        ),
    ] {
        let install = Install::installed();
        fs::write(
            install.program_dir.join("hippius-drive-manifest.json"),
            manifest,
        )
        .unwrap();
        let error = install
            .hippius(install.home())
            .run(&["drive", "files", "list"])
            .fails(2, "extension_incompatible");
        assert_eq!(error["message"], message);
        assert_eq!(
            error["hint"],
            "ask the user to run `hippius drive install`, or to upgrade hippius when the \
             extension needs a newer one"
        );
        assert_eq!(
            error["details"],
            json!({"extension": "drive", "install": "hippius drive install"})
        );
        assert!(install.recorded().is_none());
    }
    let install = Install::installed();
    for (probe, reason) in [
        (
            "newer",
            format!(
                "the drive extension `0.3.0` needs hippius `999.0.0` or later, and this is \
                 hippius `{host}`"
            ),
        ),
        (
            "contract",
            format!(
                "the drive extension `0.3.0` speaks contract 2, and hippius `{host}` speaks \
                 contract 1"
            ),
        ),
    ] {
        let doc = install
            .hippius(install.home())
            .env("FAKE_DRIVE_PROBE", probe)
            .run(&["schema", "drive"])
            .ok();
        assert_eq!(
            doc["extensions"][0]["problem"],
            json!({
                "kind": "incompatible",
                "path": install.program().to_str().unwrap(),
                "reason": reason,
            }),
            "{probe}"
        );
    }
}

/// A program, its directory, or its `_internal` directory that every user can write to, a
/// program that is not a file, and one whose path cannot be resolved, are refused with
/// `usage` naming the path and the reason, and nothing runs.
#[test]
fn an_unsafe_install_is_refused() {
    let writable = fs::Permissions::from_mode(0o777);
    let beside = Install::beside();
    fs::set_permissions(&beside.program_dir, writable.clone()).unwrap();
    let installed = Install::installed();
    let internal = installed.program_dir.join("_internal");
    fs::set_permissions(&internal, writable).unwrap();
    let other_home = Home::new();
    for (install, home, path, reason) in [
        (
            &beside,
            &other_home,
            beside.program_dir.clone(),
            "it is writable by every user",
        ),
        (
            &installed,
            installed.home(),
            internal,
            "it is writable by every user",
        ),
    ] {
        let error = install
            .hippius(home)
            .run(&["drive", "files", "list"])
            .fails(2, "usage");
        assert_eq!(
            error["details"],
            json!({"path": path.to_str().unwrap(), "reason": reason})
        );
        assert_eq!(
            error["message"],
            format!("`{}` is not safe to run: {reason}", path.display())
        );
        assert!(install.recorded().is_none());
        // `hippius schema` says the extension is there but refused, not that it is absent.
        let doc = install.hippius(home).run(&["schema", "drive"]).ok();
        let entry = &doc["extensions"][0];
        assert_eq!(entry["installed"], false);
        assert_eq!(
            entry["problem"],
            json!({"kind": "unsafe", "path": path.to_str().unwrap(), "reason": reason})
        );
    }
    let directory = Install::beside();
    fs::remove_file(directory.program()).unwrap();
    fs::create_dir(directory.program()).unwrap();
    let error = directory
        .hippius(&Home::new())
        .run(&["drive", "key", "status"])
        .fails(2, "usage");
    assert_eq!(error["details"]["reason"], "it is not a regular file");
    let looped = Install::beside();
    fs::remove_file(looped.program()).unwrap();
    symlink("hippius-drive", looped.program()).unwrap();
    let error = looped
        .hippius(&Home::new())
        .run(&["drive", "key", "status"])
        .fails(2, "usage");
    let reason = error["details"]["reason"].as_str().unwrap();
    assert!(reason.starts_with("it cannot be resolved: "), "{reason}");
    // A link beside hippius to another program, root's own included, is not the extension.
    let shell = Install::beside();
    fs::remove_file(shell.program()).unwrap();
    symlink("/bin/sh", shell.program()).unwrap();
    let error = shell
        .hippius(&Home::new())
        .run(&["drive", "key", "status"])
        .fails(2, "usage");
    assert_eq!(
        error["details"],
        json!({
            "path": shell.program().to_str().unwrap(),
            "reason": "it is not a program named `hippius-drive`",
        })
    );
    // The code of a one-directory build is checked down to its `base_library.zip`.
    let library = Install::installed();
    let zip = library
        .program_dir
        .join("_internal")
        .join("base_library.zip");
    fs::write(&zip, b"").unwrap();
    fs::set_permissions(&zip, fs::Permissions::from_mode(0o666)).unwrap();
    let error = library
        .hippius(library.home())
        .run(&["drive", "key", "status"])
        .fails(2, "usage");
    assert_eq!(
        error["details"],
        json!({"path": zip.to_str().unwrap(), "reason": "it is writable by every user"})
    );
    assert!(library.recorded().is_none());
}

/// A program the system will not start is an `internal` error from `hippius`.
#[test]
fn a_program_that_cannot_start_is_internal() {
    let install = Install::beside();
    fs::remove_file(install.program()).unwrap();
    fs::write(install.program(), FAKE).unwrap();
    fs::set_permissions(install.program(), fs::Permissions::from_mode(0o644)).unwrap();
    let error = install
        .hippius(&Home::new())
        .run(&["drive", "files", "list"])
        .fails(1, "internal");
    assert!(
        error["message"].as_str().unwrap().starts_with(&format!(
            "`{}` could not be started: ",
            install.program().display()
        )),
        "{error}"
    );
}

/// A failed exec after the token was set on the child says nothing of it, under `--debug`
/// and in both output modes: the error names the program and the system's reason, never the
/// command, whose `Debug` lists the variables set on it.
#[test]
fn a_failed_exec_holds_no_token() {
    let install = Install::beside();
    let home = Home::new();
    config_with_slot(&home, &format!("token = \"{SLOT_TOKEN}\""));
    // Executable, but its interpreter is missing (`ENOENT`), and then not executable
    // (`EACCES`). A file the system cannot read as a program (`ENOEXEC`) is run by `/bin/sh`
    // instead, as `execvp` does, so it is no failed exec.
    fs::remove_file(install.program()).unwrap();
    fs::write(install.program(), "#!/nonexistent/interpreter\n").unwrap();
    for mode in [0o755, 0o644] {
        fs::set_permissions(install.program(), fs::Permissions::from_mode(mode)).unwrap();
        for output in ["json", "text"] {
            let run = install
                .hippius(&home)
                .env_remove("HIPPIUS_API_URL")
                .run(&["drive", "key", "status", "--debug", "--output", output]);
            assert_eq!(run.code(), Some(1), "{}", run.stderr());
            assert!(
                run.stderr().contains("could not be started"),
                "{}",
                run.stderr()
            );
            for text in [run.stdout(), run.stderr()] {
                assert!(!text.contains(SLOT_TOKEN), "{text}");
                assert!(!text.contains("HIPPIUS_TOKEN"), "{text}");
            }
        }
    }
    assert!(install.recorded().is_none());
}

/// `hippius schema` adds an installed extension's own commands to its entry in `extensions`,
/// under the path given, and never to the top-level `commands`; an extension that does not
/// answer as contract v1 says leaves the stub.
#[test]
fn the_schema_holds_an_installed_extensions_commands() {
    let install = Install::beside();
    let home = Home::new();
    let schema = |args: &[&str], probe: Option<&str>| -> Value {
        let mut hippius = install.hippius(&home);
        if let Some(probe) = probe {
            hippius = hippius.env("FAKE_DRIVE_PROBE", probe);
        }
        let mut words = vec!["schema"];
        words.extend(args);
        hippius.run(&words).ok()
    };
    let whole = schema(&[], None);
    let entry = &whole["extensions"][0];
    assert_eq!(entry["installed"], true);
    assert_eq!(entry["problem"], Value::Null);
    assert_eq!(entry["path"], install.program().to_str().unwrap());
    assert_eq!(entry["version"], "0.3.0");
    assert_eq!(entry["contract"], 1);
    assert_eq!(
        entry["commands"],
        json!([
            {"path": ["files", "list"], "effect": "read"},
            {"path": ["key", "status"], "effect": "read"},
        ])
    );
    let files = schema(&["drive", "files"], None);
    assert_eq!(files["commands"], json!([]));
    assert_eq!(
        files["extensions"][0]["commands"],
        json!([{"path": ["files", "list"], "effect": "read"}])
    );
    let compute = schema(&["compute"], None);
    assert_eq!(compute["extensions"][0]["installed"], true);
    assert_eq!(compute["extensions"][0]["commands"], json!([]));
    // The stub says why: the program is there, but its answer is not contract v1's.
    let no_metadata = "it did not print its `__hippius metadata` document: it failed, printed \
                       no JSON object, or took too long";
    let other = "its `__hippius metadata` document does not describe this extension: its name, \
                 version, `min_host`, or groups are not this extension's";
    let no_schema = "it did not print a `__hippius schema` document whose commands are under \
                     its groups: it failed, printed something else, or took too long";
    for (probe, reason) in [
        ("fail", no_metadata),
        ("junk", no_metadata),
        ("other", other),
        ("long", other),
        ("nohost", other),
        ("schema", no_schema),
    ] {
        let stub = schema(&["drive", "files"], Some(probe));
        let entry = &stub["extensions"][0];
        assert_eq!(entry["installed"], false, "{probe}");
        assert_eq!(entry["commands"], Value::Null, "{probe}");
        assert_eq!(
            entry["problem"],
            json!({
                "kind": "broken",
                "path": install.program().to_str().unwrap(),
                "reason": reason,
            }),
            "{probe}"
        );
    }
    // Without a path into the extension its schema is not read, so a failing one is not seen.
    let compute = schema(&["compute"], Some("schema"));
    assert_eq!(compute["extensions"][0]["installed"], true);
    // With a token in the slot, the documents are still read without it (the fake fails on
    // any `HIPPIUS_*` or `HIPC_*` variable).
    config_with_slot(&home, &format!("token = \"{SLOT_TOKEN}\""));
    let with_token = schema(&["drive", "files"], None);
    assert_eq!(with_token["extensions"][0]["installed"], true);
    assert!(install.recorded().is_none(), "the schema ran a command");
}
