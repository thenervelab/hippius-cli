//! The environment variables a `--env-file` gives a sandbox command: one JSON object of name to
//! string in a private file, held to the checks of the config file as the secrets of an App
//! Engine app are (the `app_secrets` module says why). A name given twice is refused, and a value
//! is taken exactly as the file holds it.

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::phrase::quote_path;
use crate::private_file::{Guarded, NamedBy};
use crate::private_object::load_private_texts;

/// Reads the variables of the file at `path`, named by `flag`, in the file's order. Each value is
/// cleared when dropped.
///
/// # Errors
///
/// `usage` for a file that is missing, a symlink, not a regular file, another user's, open to the
/// group or others, in a directory others can write, larger than 1 MiB, or not one JSON object of
/// distinct names ([`is_env_name`]) to strings without a NUL byte. No message holds a value.
pub fn load_env_file(path: &Path, flag: &'static str) -> Result<Vec<(String, Zeroizing<String>)>> {
    let guarded = Guarded {
        what: "the environment file",
        holds: "environment variables that may be secret",
        included: None,
        named_by: NamedBy::Flag(flag),
    };
    let hint =
        format!("pass `{flag}` a mode-0600 JSON object of each variable's name to its value");
    let env = load_private_texts(
        path,
        guarded,
        ("an environment variable", &hint),
        quote_name,
    )?;
    let problem = env.iter().find_map(|(name, value)| {
        if !is_env_name(name) {
            Some(
                "has a name that is not 1 to 128 ASCII letters, digits, and `_`, not starting \
                 with a digit"
                    .to_owned(),
            )
        } else if value.contains('\0') {
            Some(format!("sets `{name}` to a value with a NUL byte"))
        } else {
            None
        }
    });
    match problem {
        Some(problem) => Err(Error::usage(
            format!("{} {} {problem}", guarded.what, quote_path(path)),
            hint,
        )),
        None => Ok(env),
    }
}

/// Whether `name` is the name of an environment variable the sandbox agent takes: an ASCII letter
/// or `_`, then letters, digits, and `_`, at most 128 bytes.
pub fn is_env_name(name: &str) -> bool {
    let first = name.as_bytes().first();
    name.len() <= 128
        && first.is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `name` in backticks when it is a variable's name. Anything else may be a value pasted in the
/// wrong place, so it is described, not quoted.
fn quote_name(name: &str) -> String {
    if is_env_name(name) {
        format!("`{name}`")
    } else {
        "a variable whose name hippius does not print".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const FLAG: &str = "--env-file";

    #[test]
    fn an_environment_file_is_a_private_json_object_of_names_to_strings() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base.join(format!("hippius-env-file-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("env.json");
        let load = |text: &str| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            load_env_file(&path, FLAG)
        };

        let env = load(r#"{"b_1": " two\nlines ", "_A": ""}"#).unwrap();
        let env: Vec<(&str, &str)> = env
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(env, [("b_1", " two\nlines "), ("_A", "")]);

        for (text, why) in [
            (r#"["hunter2"]"#, "is not a JSON object"),
            (
                r#"{"A": "hunter2", "A": "x"}"#,
                "names an environment variable twice",
            ),
            (r#"{"A": 1}"#, "sets `A` to something other than a string"),
            (
                r#"{"hunter2-": 1}"#,
                "sets a variable whose name hippius does not print to something",
            ),
            (r#"{"hunter2-": "x"}"#, "has a name that is not 1 to 128"),
            (
                r#"{"A": "hunter2\u0000"}"#,
                "sets `A` to a value with a NUL",
            ),
        ] {
            let refused = load(text).unwrap_err();
            assert_eq!(refused.code(), crate::Code::Usage);
            assert!(refused.message().contains(why), "{}", refused.message());
            assert!(!refused.message().contains("hunter2"));
            assert!(
                refused
                    .hint()
                    .unwrap()
                    .starts_with("pass `--env-file` a mode-0600 JSON")
            );
        }

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open = load_env_file(&path, FLAG).unwrap_err();
        assert!(open.message().contains("permission bits for the group"));
        let missing = load_env_file(Path::new("hunter2"), FLAG).unwrap_err();
        assert!(!missing.message().contains("hunter2"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_environment_name_is_a_c_identifier_of_at_most_128_bytes() {
        for good in ["A", "_", "a1_B", &"A".repeat(128)] {
            assert!(is_env_name(good), "{good}");
        }
        for bad in ["", "1A", "A-B", "A B", "é", &"A".repeat(129)] {
            assert!(!is_env_name(bad), "{bad}");
        }
    }
}
