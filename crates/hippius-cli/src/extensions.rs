//! The first-party extensions `hipc` names: a closed list compiled into the binary
//! (`TENETS.md` tenet 1).
//!
//! An extension is a separate program that serves groups mounted under a core group, such as
//! `hipc drive files`. Homebrew installs it; `hipc` never does. This is the signpost stage:
//! the parser holds each mounted group as a stub that takes any arguments, and a call to one
//! is refused with `extension_missing`, which names the install command. `hipc` looks for no
//! program and runs none, so nothing here reads `PATH`, a file, or the network. The help, the
//! completions, and `hipc schema`'s `extensions` array name each extension from [`EXTENSIONS`].

use serde_json::{Value, json};

/// One first-party extension.
#[derive(Debug)]
pub(crate) struct Extension {
    /// Its name, as the error and `hipc schema` give it.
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

/// Every extension `hipc` names. A new one is a contract change (tenet 1).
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
                "`--extension` names no extension hipc knows; the value is not repeated here, \
                 in case it is a secret",
                format!("pass {}", hippius::phrase::join(&flags, "or")),
            )
        })
}

/// The refusal of a command under `path` that an extension serves: `extension_missing`, which
/// names the install command, or `None` for a core command.
pub(crate) fn refusal<S: AsRef<str>>(path: &[S]) -> Option<hippius::Error> {
    let (extension, group) = mounted(path)?;
    let command = ["hipc"]
        .iter()
        .chain(extension.parent)
        .chain([&group])
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    Some(hippius::Error::extension_missing(
        &command,
        extension.name,
        extension.binary,
        extension.install,
    ))
}

/// The short help of a mounted group, as `--help` lists it: what it does, then that it is an
/// extension's and how to install it, in `hipc`'s voice (tenet 15).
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
    format!(
        "{about} ({} extension, not installed: {})",
        extension.name, extension.install
    )
}

/// The `extensions` array of `hipc schema`: each extension's name, program, the core group its
/// groups mount under (`parent`, a command path) and the groups, what it does, its install
/// command, and its guide.
pub(crate) fn schema() -> Value {
    EXTENSIONS
        .iter()
        .map(|extension| {
            let groups: Vec<&str> = extension.groups.iter().map(|(group, _)| *group).collect();
            json!({
                "name": extension.name,
                "binary": extension.binary,
                "parent": extension.parent,
                "groups": groups,
                "about": extension.about,
                "install": extension.install,
                "guide": extension.guide,
            })
        })
        .collect()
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
            "`hipc drive key` needs the drive extension, which is not installed"
        );
        assert!(refusal(&["drive", "plans"]).is_none());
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

    #[test]
    fn the_schema_entry_has_the_contract_fields() {
        assert_eq!(
            schema(),
            json!([{
                "name": "drive",
                "binary": "hipc-drive",
                "parent": ["drive"],
                "groups": ["files", "key"],
                "about": "Drive files, encrypted and signed on this machine, and the Drive keys",
                "install": "brew install thenervelab/tap/hipc-drive",
                "guide": "https://github.com/thenervelab/hippius-cli/blob/main/docs/agents/drive.md",
            }])
        );
    }

    /// Each group an extension serves is a subcommand of its parent in the parser, and every
    /// such subcommand is one: so `--help` lists it and a page's `hipc drive files ...` parses.
    /// It takes any words, its own `--help` included, which belong to the extension.
    #[test]
    fn the_parser_holds_each_group_as_a_stub_that_takes_any_words() {
        let mut parser = crate::cli::parse_command();
        for extension in &EXTENSIONS {
            for (group, _) in extension.groups {
                let mut argv = vec!["hipc"];
                argv.extend(extension.parent);
                argv.extend([*group, "list", "--help", "-x", "--overwrite"]);
                let matches = parser
                    .try_get_matches_from_mut(&argv)
                    .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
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

    /// `hipc schema` lists no command under an extension's group, and a path into one prints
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
        assert_eq!(whole["extensions"], schema());
        for path in [&["drive", "files"][..], &["drive", "key", "create"]] {
            let words: Vec<String> = path.iter().map(|word| (*word).to_owned()).collect();
            let doc = crate::spec::schema(&words).expect("a path into an extension's group");
            assert_eq!(doc["commands"], json!([]), "{path:?}");
            assert_eq!(doc["extensions"], schema(), "{path:?}");
            assert_eq!(doc["errors"], whole["errors"], "{path:?}");
        }
    }

    /// The short help of a group says what it does, then whose it is and how to install it.
    #[test]
    fn the_group_help_names_the_extension_and_its_install_command() {
        assert_eq!(
            group_about(&["drive"], "key"),
            "The Drive keys that decrypt and sign for the drives the user enrolled: list, status, \
             import at a terminal, and delete (drive extension, not installed: brew install \
             thenervelab/tap/hipc-drive)"
        );
    }
}
