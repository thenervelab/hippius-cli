//! The first-party extensions `hippius` names: a closed list compiled into the binary
//! (`TENETS.md` tenet 1).
//!
//! An extension is a separate program that serves groups mounted under a core group, such as
//! `hippius drive files`. Homebrew installs it; `hippius` never does. The parser holds each mounted
//! group as a stub that takes any arguments. A call to one runs the extension's program when
//! it is installed in one of the two places [`lookup`] reads, by replacing `hippius` with it
//! ([`dispatch`]), and is refused with `extension_missing`, which names the install command,
//! when it is not. The help, the completions, and `hippius schema`'s `extensions` array name each
//! extension from [`EXTENSIONS`]; the schema adds an installed one's own commands ([`probe`]).

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

mod dispatch;
mod lookup;
mod probe;

pub(crate) use dispatch::CONTRACT;

/// One first-party extension.
#[derive(Debug)]
pub(crate) struct Extension {
    /// Its name, as the error and `hippius schema` give it.
    pub(crate) name: &'static str,
    /// The program it installs, which runs on its own with the same grammar.
    pub(crate) binary: &'static str,
    /// The core group its groups mount under, as a command path.
    pub(crate) parent: &'static [&'static str],
    /// The groups it serves under [`Extension::parent`], each with its short help.
    pub(crate) groups: &'static [(&'static str, &'static str)],
    /// What it does, in one sentence.
    pub(crate) about: &'static str,
    /// The command that installs it.
    pub(crate) install: &'static str,
    /// The page that tells an agent how to use it.
    pub(crate) guide: &'static str,
}

/// Every extension `hippius` names. A new one is a contract change (tenet 1).
pub(crate) const EXTENSIONS: [Extension; 1] = [Extension {
    name: "drive",
    binary: "hipc-drive",
    parent: &["drive"],
    groups: &[
        (
            "files",
            "Upload, download, list, search, move, and delete Drive files, encrypted on this \
             machine",
        ),
        (
            "key",
            "The Drive keys that decrypt and sign for the drives the user enrolled: list, status, \
             import at a terminal, and delete",
        ),
    ],
    about: "Drive files, encrypted and signed on this machine, and the Drive keys",
    install: "brew install thenervelab/tap/hipc-drive",
    guide: "https://github.com/thenervelab/hippius-cli/blob/main/docs/agents/drive.md",
}];

/// The extension and group that `path`, a command path such as `["drive", "files", "list"]`,
/// starts in, when it starts in one.
pub(crate) fn mounted<S: AsRef<str>>(path: &[S]) -> Option<(&'static Extension, &'static str)> {
    EXTENSIONS.iter().find_map(|extension| {
        let depth = extension.parent.len();
        let (head, rest) = (path.get(..depth)?, path.get(depth)?);
        let parent = head
            .iter()
            .zip(extension.parent)
            .all(|(word, parent)| word.as_ref() == *parent);
        let group = extension
            .groups
            .iter()
            .find(|(group, _)| *group == rest.as_ref())?;
        parent.then_some((extension, group.0))
    })
}

/// The extension `--extension` names, which has a token slot in each profile.
///
/// # Errors
///
/// `usage` for a name not on [`EXTENSIONS`]. The name is not repeated, in case it is a secret
/// given in its place (tenet 9).
pub(crate) fn named(name: &str) -> hippius::Result<&'static Extension> {
    EXTENSIONS
        .iter()
        .find(|extension| extension.name == name)
        .ok_or_else(|| {
            let flags: Vec<String> = EXTENSIONS
                .iter()
                .map(|extension| format!("`--extension {}`", extension.name))
                .collect();
            hippius::Error::usage(
                "`--extension` names no extension hippius knows; the value is not repeated here, \
                 in case it is a secret",
                format!("pass {}", hippius::phrase::join(&flags, "or")),
            )
        })
}

/// The refusal of a command under `path` that an extension serves: `extension_missing`, which
/// names the install command, or `None` for a core command.
pub(crate) fn refusal<S: AsRef<str>>(path: &[S]) -> Option<hippius::Error> {
    let (extension, group) = mounted(path)?;
    Some(missing(extension, group))
}

/// `extension_missing` for `group` of `extension`, which names the install command.
fn missing(extension: &Extension, group: &str) -> hippius::Error {
    let command = ["hippius"]
        .iter()
        .chain(extension.parent)
        .chain([&group])
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    hippius::Error::extension_missing(
        &command,
        extension.name,
        extension.binary,
        extension.install,
    )
}

/// The short help of a mounted group, as `--help` lists it: what it does, then that it is an
/// extension's and how to install it, in `hippius`'s voice (tenet 15).
///
/// # Panics
///
/// When no extension mounts `group` under `parent`, which the parser's tests rule out.
pub(crate) fn group_about(parent: &[&str], group: &str) -> String {
    let path: Vec<&str> = parent.iter().copied().chain([group]).collect();
    let (extension, _) = mounted(&path).expect("an extension mounts the group");
    let about = extension
        .groups
        .iter()
        .find(|(name, _)| *name == group)
        .map(|(_, about)| *about)
        .expect("the group is the extension's");
    // Help is static, built before anything is looked up, so it says how to install the
    // extension without saying whether it is.
    format!(
        "{about} ({} extension: {})",
        extension.name, extension.install
    )
}

/// Runs the command of `args`, the whole command line, whose path starts in `group` of
/// `extension`: its program replaces `hippius`, so this returns only the error that kept it from
/// running: `extension_missing` when it is not installed, the refusal of an unsafe program or
/// of what it may not run with, or the `internal` error of a failed exec.
pub(crate) fn run(
    args: &[OsString],
    terminal: &crate::output::Terminal,
    extension: &Extension,
    group: &str,
) -> hippius::Error {
    match lookup::find(extension.binary) {
        Ok(Some(program)) => dispatch::run(&program, args, terminal, extension, group),
        Ok(None) => missing(extension, group),
        Err(refused) => refused,
    }
}

/// The extensions a command of which, run with `settings`, would run and be handed the token
/// in the profile's slot ([`dispatch::hands_a_token`]). For `hippius auth status` with no token
/// of its own, which says those commands need no login.
pub(crate) fn handed_a_token(
    config: &hippius::ConfigFile,
    settings: &hippius::Settings,
) -> Vec<&'static Extension> {
    EXTENSIONS
        .iter()
        .filter(|extension| dispatch::hands_a_token(config, settings, extension))
        .collect()
}

/// [`refusal`], only when the extension is not installed: for a command line clap refuses,
/// whose words under an installed extension's group are judged like any other.
pub(crate) fn refusal_when_missing<S: AsRef<str>>(path: &[S]) -> Option<hippius::Error> {
    let (extension, _) = mounted(path)?;
    matches!(lookup::find(extension.binary), Ok(None))
        .then(|| refusal(path))
        .flatten()
}

/// A command for `program`, without any `HIPPIUS_*` or `HIPC_*` variable of this process:
/// the extension gets only what `hippius` sets for it (contract v1, amendment 2), so a variable
/// meant for `hippius`, or a password or server URL meant for the extension on its own, does not
/// reach a run `hippius` started (tenet 8). The browser opener of `hippius auth login` runs so too.
pub(crate) fn scrubbed(program: &Path) -> Command {
    let mut command = Command::new(program);
    for (name, _) in std::env::vars_os() {
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b"HIPPIUS_") || bytes.starts_with(b"HIPC_") {
            command.env_remove(&name);
        }
    }
    command
}

/// The `extensions` array of `hippius schema`: each extension's name, program, the core group its
/// groups mount under (`parent`, a command path) and the groups, what it does, its install
/// command, and its guide; then whether it is `installed`, its program's `path`, `version`,
/// `contract`, and `commands`, from the program itself, which are `false` and null when it is
/// not installed or does not answer as contract v1 says. `commands` holds the extension's
/// commands under `prefix`, the path `hippius schema` was given, each with its path below the
/// extension's parent (`["files", "list"]`), and none for a path outside the parent. `problem`
/// says why a program that is there gives the stub: `{"kind": "unsafe", "path", "reason"}`
/// when the lookup refuses to run it, `{"kind": "broken", "path", "reason"}` when it does not
/// answer as contract v1 says; it is null otherwise, so an absent extension is told apart.
pub(crate) fn schema<S: AsRef<str>>(prefix: &[S]) -> Value {
    EXTENSIONS
        .iter()
        .map(|extension| {
            let groups: Vec<&str> = extension.groups.iter().map(|(group, _)| *group).collect();
            let mut entry = json!({
                "name": extension.name,
                "binary": extension.binary,
                "parent": extension.parent,
                "groups": groups,
                "about": extension.about,
                "install": extension.install,
                "guide": extension.guide,
                "installed": false,
                "path": null,
                "version": null,
                "contract": null,
                "commands": null,
                "problem": null,
            });
            match lookup::find(extension.binary) {
                Ok(None) => {}
                // The lookup's refusal holds the path and the reason in its details.
                Err(refused) => {
                    let details = refused.details().cloned().unwrap_or_default();
                    entry["problem"] = json!({
                        "kind": "unsafe",
                        "path": details["path"],
                        "reason": details["reason"],
                    });
                }
                Ok(Some(program)) => {
                    match probe::describe(extension, &program, within(extension, prefix).as_deref())
                    {
                        Ok(installed) => {
                            for (key, value) in installed {
                                entry[key.as_str()] = value;
                            }
                        }
                        Err(reason) => {
                            entry["problem"] = json!({
                                "kind": "broken",
                                "path": program.display().to_string(),
                                "reason": reason,
                            });
                        }
                    }
                }
            }
            entry
        })
        .collect()
}

/// The path below `extension`'s parent that `prefix`, a `hippius schema` path, selects: all of
/// it for no path or the parent, the rest of a path under the parent, `None` for another.
fn within<S: AsRef<str>>(extension: &Extension, prefix: &[S]) -> Option<Vec<String>> {
    let words: Vec<&str> = prefix.iter().map(AsRef::as_ref).collect();
    let depth = extension.parent.len().min(words.len());
    (words[..depth] == extension.parent[..depth]).then(|| {
        words[depth..]
            .iter()
            .map(|word| (*word).to_owned())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path starts in an extension's group only under its parent, at any depth below the
    /// group; the parent alone, a sibling, and another parent are core paths.
    #[test]
    fn mounted_reads_the_group_under_its_parent() {
        let found = |path: &[&str]| mounted(path).map(|(extension, group)| (extension.name, group));
        assert_eq!(found(&["drive", "files"]), Some(("drive", "files")));
        assert_eq!(
            found(&["drive", "key", "create", "--x"]),
            Some(("drive", "key"))
        );
        assert_eq!(found(&["drive"]), None);
        assert_eq!(found(&["drive", "plans"]), None);
        assert_eq!(found(&["s3", "files"]), None);
        assert_eq!(found(&[]), None);
    }

    /// The refusal names the command, the extension, and its install command, and a core
    /// path has none.
    #[test]
    fn a_mounted_group_is_refused_with_its_install_command() {
        let error = refusal(&["drive", "key", "status"]).expect("a mounted group");
        assert_eq!(error.code(), hippius::Code::ExtensionMissing);
        assert_eq!(
            error.message(),
            "`hippius drive key` needs the drive extension, which is not installed"
        );
        assert!(refusal(&["drive", "plans"]).is_none());
        // The unit test binary has no extension beside it.
        assert_eq!(
            refusal_when_missing(&["drive", "key"]).map(|error| error.code()),
            Some(hippius::Code::ExtensionMissing)
        );
        assert!(refusal_when_missing(&["drive", "plans"]).is_none());
    }

    /// `--extension` takes a name on the list, and refuses another without repeating it.
    #[test]
    fn an_extension_is_named_from_the_list() {
        assert_eq!(named("drive").map(|e| e.binary).ok(), Some("hipc-drive"));
        let error = named("hipc_pat_notanextension").unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        assert!(!error.message().contains("hipc_pat_"));
        assert_eq!(error.hint(), Some("pass `--extension drive`"));
    }

    /// Not installed, the entry is the stub: what the registry says, then `installed` false
    /// and null for what only the program can say.
    #[test]
    fn the_schema_entry_has_the_contract_fields() {
        assert_eq!(
            schema::<&str>(&[]),
            json!([{
                "name": "drive",
                "binary": "hipc-drive",
                "parent": ["drive"],
                "groups": ["files", "key"],
                "about": "Drive files, encrypted and signed on this machine, and the Drive keys",
                "install": "brew install thenervelab/tap/hipc-drive",
                "guide": "https://github.com/thenervelab/hippius-cli/blob/main/docs/agents/drive.md",
                "installed": false,
                "path": null,
                "version": null,
                "contract": null,
                "commands": null,
                "problem": null,
            }])
        );
    }

    /// A `hippius schema` path selects the extension's commands below its parent: all of them
    /// for no path or the parent, those under the rest of a path under it, none for another.
    #[test]
    fn a_schema_path_selects_the_extensions_commands() {
        let drive = &EXTENSIONS[0];
        let at = |prefix: &[&str]| within(drive, prefix);
        assert_eq!(at(&[]), Some(vec![]));
        assert_eq!(at(&["drive"]), Some(vec![]));
        assert_eq!(
            at(&["drive", "files", "list"]),
            Some(vec!["files".to_owned(), "list".to_owned()])
        );
        assert_eq!(at(&["compute"]), None);
        assert_eq!(at(&["compute", "vms"]), None);
    }

    /// The child gets no `HIPPIUS_*` or `HIPC_*` variable of this process, and keeps the rest.
    #[test]
    fn the_scrubbed_command_removes_hippius_and_hippius_variables() {
        let command = scrubbed(Path::new("/bin/true"));
        let removed: Vec<_> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        let expected: Vec<String> = std::env::vars_os()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .filter(|name| name.starts_with("HIPPIUS_") || name.starts_with("HIPC_"))
            .collect();
        assert_eq!(removed.len(), expected.len(), "{removed:?}");
        assert!(command.get_envs().all(|(_, value)| value.is_none()));
    }

    /// Each group an extension serves is a subcommand of its parent in the parser, and every
    /// such subcommand is one: so `--help` lists it and a page's `hippius drive files ...` parses.
    /// It takes any words, its own `--help` included, which belong to the extension.
    #[test]
    fn the_parser_holds_each_group_as_a_stub_that_takes_any_words() {
        let mut parser = crate::cli::parse_command();
        for extension in &EXTENSIONS {
            for (group, _) in extension.groups {
                let mut argv = vec!["hippius"];
                argv.extend(extension.parent);
                argv.extend([*group, "list", "--help", "-x", "--overwrite"]);
                // `expect`, not a closure that formats the error: a closure no run calls is an
                // uncovered function for the coverage gate.
                let matches = parser
                    .try_get_matches_from_mut(&argv)
                    .expect("the stub takes any words");
                let mut at = &matches;
                let mut path = Vec::new();
                while let Some((name, sub)) = at.subcommand() {
                    path.push(name.to_owned());
                    at = sub;
                }
                assert_eq!(mounted(&path).map(|(_, found)| found), Some(*group));
                let words: Vec<String> = at
                    .get_many::<std::ffi::OsString>("args")
                    .expect("the stub has the words")
                    .map(|word| word.to_string_lossy().into_owned())
                    .collect();
                assert_eq!(words, ["list", "--help", "-x", "--overwrite"]);
            }
        }
        let drive = parser
            .find_subcommand("drive")
            .expect("drive is a core group");
        let stubs: Vec<&str> = drive
            .get_subcommands()
            .filter(|sub| sub.is_disable_help_flag_set())
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(stubs, ["files", "key"]);
    }

    /// `hippius schema` lists no command under an extension's group, and a path into one prints
    /// the document with no commands and the extension in `extensions`, not a usage error.
    #[test]
    fn the_schema_names_the_extension_and_none_of_its_commands() {
        let whole = crate::spec::schema(&[]).expect("the whole schema");
        let under: Vec<&Value> = whole["commands"]
            .as_array()
            .expect("commands")
            .iter()
            .filter(|command| {
                let path = command["path"].as_array().expect("a path");
                let words: Vec<&str> = path.iter().filter_map(Value::as_str).collect();
                mounted(&words).is_some()
            })
            .collect();
        assert!(under.is_empty(), "{under:?}");
        assert_eq!(whole["extensions"], schema::<&str>(&[]));
        for path in [&["drive", "files"][..], &["drive", "key", "create"]] {
            let words: Vec<String> = path.iter().map(|word| (*word).to_owned()).collect();
            let doc = crate::spec::schema(&words).expect("a path into an extension's group");
            assert_eq!(doc["commands"], json!([]), "{path:?}");
            assert_eq!(doc["extensions"], schema::<&str>(&[]), "{path:?}");
            assert_eq!(doc["errors"], whole["errors"], "{path:?}");
        }
    }

    /// The short help of a group says what it does, then whose it is and how to install it,
    /// and not whether it is installed: help is static.
    #[test]
    fn the_group_help_names_the_extension_and_its_install_command() {
        assert_eq!(
            group_about(&["drive"], "key"),
            "The Drive keys that decrypt and sign for the drives the user enrolled: list, status, \
             import at a terminal, and delete (drive extension: brew install \
             thenervelab/tap/hipc-drive)"
        );
    }
}
