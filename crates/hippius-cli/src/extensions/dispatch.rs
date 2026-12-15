//! Runs a command of a group an extension serves: its program, found by
//! [`super::lookup::find`], replaces `hippius` (contract v1, amendments A, B, F and H).
//!
//! `hippius` reads its own global flags anywhere before `--`, its config, and the profile's
//! extension token, refuses what the extension must not run with, and then `exec`s the
//! program, so the extension's exit code, signals and terminal are its own. `hippius` prints
//! nothing on that path; any output after it is the extension's.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use clap::Parser as _;
use hippius::{ConfigFile, Error, ExtensionToken, Failure, Given, Result, Settings};

use super::Extension;
use crate::cli::{Cli, Global};
use crate::context::{self, Context};
use crate::output::{Mode, Terminal};

/// The extension contract `hippius` speaks, which `HIPC_CONTRACT` names.
pub(crate) const CONTRACT: u64 = 1;

/// The global flags of `hippius` that take no value. `--json` counts as `--output json`.
const SWITCHES: [&str; 6] = ["json", "yes", "no-input", "dry-run", "debug", "quiet"];

/// The one origin a token handed to an extension belongs to (tenet 8).
const TOKEN_ORIGIN: &str = "https://api.hippius.com";

/// The hint of a refusal about the extension's token: the user stores a new one.
const LOGIN_HINT: &str = "ask the user to run `hippius auth login --extension drive --paste`";

/// Runs `group` of `extension` with the words of `args`, the whole command line, by
/// replacing this process with `program`. It returns only when it does not: with the
/// refusal, or the `internal` error of an exec that failed.
pub(crate) fn run(
    program: &Path,
    args: &[OsString],
    terminal: &Terminal,
    extension: &Extension,
    group: &str,
) -> Error {
    let checked = command(program, args, terminal, extension, group).and_then(|command| {
        // Checked again right before it runs: reading the config took time.
        super::lookup::recheck(program, extension.binary).map(|()| command)
    });
    match checked {
        Ok(mut command) => exec(&mut command, program),
        Err(error) => error,
    }
}

/// The command that runs `program` for this command line, with its argv and environment.
fn command(
    program: &Path,
    args: &[OsString],
    terminal: &Terminal,
    extension: &Extension,
    group: &str,
) -> Result<Command> {
    let (globals, words) = split(args, extension.parent.len() + 1);
    let global = parse_globals(&globals)?;
    let mode = terminal.resolve(&global);
    let ctx = Context::new(&global, terminal, mode, &[], crate::spec::Asks::Never);
    let config = context::config()?;
    let settings = config.settings(&ctx.overrides()?)?;
    check_profile_name(&settings.profile, extension)?;
    check_scope(&settings, extension, group)?;
    let token = handed_token(&config, &settings, extension)?;
    let mut command = scrubbed_with_contract(program, &settings.profile);
    command.args(child_args(group, words, &global, mode));
    if let Some(token) = token {
        // Sets `HIPPIUS_TOKEN` and `HIPPIUS_TOKEN_ORIGIN`; `command` is never formatted after
        // this, since its `Debug` lists the variables set on it.
        token.hand_to(&mut command);
    }
    Ok(command)
}

/// The words of `args`, the whole command line, split into `hippius`'s global flags with their
/// values, and the words after the first `depth` command words (`drive files`), which are the
/// extension's. A global flag is taken anywhere before `--` (tenet 2 reserves the names under
/// an extension's group), and, as clap does, a value that starts with `-` is not taken.
pub(crate) fn split(args: &[OsString], depth: usize) -> (Vec<OsString>, Vec<OsString>) {
    let mut globals: Vec<OsString> = Vec::new();
    let mut rest = Vec::new();
    let mut words = args.iter().skip(1).peekable();
    while let Some(word) = words.next() {
        let Some(flag) = word.to_str().and_then(|text| text.strip_prefix("--")) else {
            rest.push(word.clone());
            continue;
        };
        if flag.is_empty() {
            rest.push(word.clone());
            rest.extend(words.by_ref().cloned());
            break;
        }
        let (name, inline) = flag
            .split_once('=')
            .map_or((flag, false), |(name, _)| (name, true));
        if SWITCHES.contains(&name) {
            // A switch given twice says the same thing twice.
            if !globals.contains(word) {
                globals.push(word.clone());
            }
        } else if crate::cli::GLOBAL_VALUE_OPTIONS.contains(&name) {
            globals.push(word.clone());
            let value_next = words
                .peek()
                .is_some_and(|next| !next.to_string_lossy().starts_with('-'));
            if !inline && value_next {
                globals.extend(words.next().cloned());
            }
        } else {
            rest.push(word.clone());
        }
    }
    let words = rest.split_off(depth.min(rest.len()));
    (globals, words)
}

/// The global flags `globals` give, read by the same parser as any `hippius` command.
///
/// # Errors
///
/// `usage` for a flag whose value `hippius` does not take, naming the flag and never the value,
/// which may be a word of the extension's that was meant for it.
fn parse_globals(globals: &[OsString]) -> Result<Global> {
    let argv = ["hippius".into(), "version".into()]
        .into_iter()
        .chain(globals.iter().cloned());
    Cli::try_parse_from::<_, OsString>(argv)
        .map(|cli| cli.global)
        .map_err(|error| {
            let flag = error
                .get(clap::error::ContextKind::InvalidArg)
                .map(|flag| format!("`{flag}`"));
            let flag = flag.as_deref().unwrap_or("a global flag");
            Error::usage(
                format!(
                    "{flag} is a global flag of hippius, and its value here is not one it takes"
                ),
                "see `hippius --help` for the global flags, which mean the same under an \
                 extension's group; pass the extension's own option under another name",
            )
        })
}

/// The extension's argv after its program name: the group, the words, and the global flags
/// that apply to it once each, before a `--` so the extension reads them as flags (contract
/// v1, amendment B). `--output` is resolved, so the extension prints what `hippius` would.
pub(crate) fn child_args(
    group: &str,
    mut words: Vec<OsString>,
    global: &Global,
    mode: Mode,
) -> Vec<OsString> {
    let end = words
        .iter()
        .position(|word| word == "--")
        .unwrap_or(words.len());
    let after = words.split_off(end);
    let output = match mode {
        Mode::Json => "json",
        Mode::Text => "text",
    };
    let switches = [
        (global.yes, "--yes"),
        (global.dry_run, "--dry-run"),
        (global.no_input, "--no-input"),
        (global.quiet, "--quiet"),
        (global.debug, "--debug"),
    ];
    let flags = ["--output", output]
        .into_iter()
        .chain(
            switches
                .into_iter()
                .filter(|(set, _)| *set)
                .map(|(_, flag)| flag),
        )
        .map(OsString::from);
    std::iter::once(OsString::from(group))
        .chain(words)
        .chain(flags)
        .chain(after)
        .collect()
}

/// Whether `profile` is a name the extension takes in `HIPC_PROFILE` (contract v1, amendment
/// H): a letter or digit, then up to 63 letters, digits, `_`, `.`, or `-`.
pub(crate) fn is_extension_profile_name(profile: &str) -> bool {
    let mut chars = profile.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && profile.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Refuses a profile whose name the extension cannot take, before it runs. The name is not
/// repeated (tenet 9: a value given in place of a name may be a secret).
fn check_profile_name(profile: &str, extension: &Extension) -> Result<()> {
    if is_extension_profile_name(profile) {
        return Ok(());
    }
    Err(Error::usage(
        format!(
            "the {} extension takes only a profile whose name starts with a letter or digit \
             and has at most 64 letters, digits, `_`, `.`, or `-`, and the selected profile's \
             name does not",
            extension.name
        ),
        "pass `--profile <NAME>` with such a name, after `hippius auth login --profile <NAME>`",
    ))
}

/// Refuses an account, project, or billing account other than the token's own, by flag,
/// variable, or the profile (tenet 12): an extension acts only in the token's own account.
fn check_scope(settings: &Settings, extension: &Extension, group: &str) -> Result<()> {
    let command = ["hippius"]
        .iter()
        .chain(extension.parent)
        .chain([&group])
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    let what = format!("`{command}` acts only in the token's own account");
    if let hippius::Selection::Member(account) = &settings.account {
        return Err(account.refusal(&what));
    }
    if let Some(project) = &settings.project {
        return Err(project.refusal(&what));
    }
    if let Some(billing) = &settings.billing {
        return Err(billing.refusal(&what));
    }
    Ok(())
}

/// Whether a command of `extension`, run with `settings`, would get past the refusals before
/// it runs and be handed the slot's token: a profile name it takes, no account, project, or
/// billing account other than the token's own, and a slot token stored for and run against
/// the default origin.
pub(super) fn hands_a_token(
    config: &ConfigFile,
    settings: &Settings,
    extension: &Extension,
) -> bool {
    // The group only names the command in a refusal, which is dropped here; the scope check
    // refuses every group alike.
    check_profile_name(&settings.profile, extension).is_ok()
        && check_scope(settings, extension, "").is_ok()
        && matches!(handed_token(config, settings, extension), Ok(Some(_)))
}

/// The token `hippius` hands the extension, or `None` when the profile holds none for it: the
/// extension then runs without one, and a command of it that needs one says so (contract v1,
/// amendment A). Never the profile's own token, and only when both the token and this run
/// are for the default origin, the one the extension's token belongs to (tenet 8).
///
/// # Errors
///
/// `auth` when the token was stored for another origin, or this run targets one.
fn handed_token(
    config: &ConfigFile,
    settings: &Settings,
    extension: &Extension,
) -> Result<Option<ExtensionToken>> {
    // A slot that cannot be read (`usage`) blocks every command of the extension, `key` and
    // `--dry-run` included: it is read before anything runs, and storing it again fixes it.
    let Some(slot) = config.extension_token(&settings.profile, extension.name)? else {
        return Ok(None);
    };
    // The origin is normalized, so the default one is spelled exactly so.
    if slot.origin() != TOKEN_ORIGIN {
        return Err(Error::new(
            Failure::Auth,
            format!(
                "the {} token of the profile was stored for another origin than `{}`, so hippius \
                 does not hand it over",
                extension.name, TOKEN_ORIGIN
            ),
        )
        .with_hint(LOGIN_HINT));
    }
    let target = Given {
        value: settings.api_url.clone(),
        source: settings.api_url_source.clone(),
    };
    if !hippius::is_default_origin(&target)? {
        return Err(Error::new(
            Failure::Auth,
            format!(
                "this run targets `{}`, set by {}, and hippius hands the {} token over only when it \
                 targets `{}`",
                settings.api_url, settings.api_url_source, extension.name, TOKEN_ORIGIN
            ),
        )
        .with_hint(format!(
            "run it against `{TOKEN_ORIGIN}`: drop `--api-url`, unset HIPPIUS_API_URL, or use a \
             profile without `api_url`"
        )));
    }
    Ok(Some(slot))
}

/// [`super::scrubbed`], with the variables of the contract: `HIPC_HANDOFF`, `HIPC_CONTRACT`,
/// `HIPC_VERSION`, and `HIPC_PROFILE`.
fn scrubbed_with_contract(program: &Path, profile: &str) -> Command {
    let mut command = super::scrubbed(program);
    command
        .env("HIPC_HANDOFF", "1")
        .env("HIPC_CONTRACT", CONTRACT.to_string())
        .env("HIPC_VERSION", env!("CARGO_PKG_VERSION"))
        .env("HIPC_PROFILE", profile);
    command
}

/// Replaces this process with `command`; returns the `internal` error of an exec that
/// failed, before anything ran. The error names the program and the system's reason only:
/// `command`'s `Debug` lists the variables set on it, the token among them, so it is never
/// formatted.
#[cfg(unix)]
fn exec(command: &mut Command, program: &Path) -> Error {
    use std::os::unix::process::CommandExt as _;
    let failed = command.exec();
    Error::internal(format!(
        "`{}` could not be started: {failed}",
        program.display()
    ))
}

/// No release of `hippius` for another system runs an extension: [`super::lookup::find`]
/// refuses one there, and this keeps the refusal should a program reach here.
#[cfg(not(unix))]
fn exec(_: &mut Command, _: &Path) -> Error {
    Error::usage(
        "hippius runs extensions only on Linux and macOS",
        "run the extension's program on its own",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<OsString> {
        std::iter::once("hippius")
            .chain(line.split(' '))
            .map(OsString::from)
            .collect()
    }

    fn strings(words: &[OsString]) -> Vec<&str> {
        words.iter().map(|word| word.to_str().unwrap()).collect()
    }

    /// Every global flag is taken out, anywhere before `--`, with its value, joined or not;
    /// the command words are dropped, and everything after `--` is the extension's.
    #[test]
    fn the_global_flags_are_taken_out_of_the_words() {
        let (globals, rest) = split(
            &words(
                "--debug drive files --profile p list --json a --yes --output=text b \
                 --request-timeout 5 --api-url -x --yes --dry-run -- --yes c",
            ),
            2,
        );
        assert_eq!(
            strings(&globals),
            [
                "--debug",
                "--profile",
                "p",
                "--json",
                "--yes",
                "--output=text",
                "--request-timeout",
                "5",
                "--api-url",
                "--dry-run",
            ]
        );
        assert_eq!(strings(&rest), ["list", "a", "b", "-x", "--", "--yes", "c"]);
        let (globals, rest) = split(&words("drive files --overwrite --profile"), 2);
        assert_eq!(strings(&globals), ["--profile"]);
        assert_eq!(strings(&rest), ["--overwrite"]);
        let (globals, rest) = split(&words("drive"), 2);
        assert!(globals.is_empty() && rest.is_empty());
    }

    /// A word that is not UTF-8 is the extension's.
    #[test]
    fn a_word_that_is_not_text_is_kept() {
        use std::os::unix::ffi::OsStringExt as _;
        let odd = OsString::from_vec(vec![b'-', b'-', 0xff]);
        let args = [
            OsString::from("hippius"),
            "drive".into(),
            "key".into(),
            odd.clone(),
        ];
        let (globals, rest) = split(&args, 2);
        assert_eq!(globals, [] as [OsString; 0]);
        assert_eq!(rest, [odd]);
    }

    /// The flags are read as `hippius` reads them, and a bad value names the flag only.
    #[test]
    fn the_global_flags_are_parsed_as_hippius_parses_them() {
        let global = parse_globals(&[
            "--json".into(),
            "--profile=work".into(),
            "--yes".into(),
            "--quiet".into(),
        ])
        .unwrap();
        assert!(global.json && global.yes && global.quiet && !global.debug);
        assert_eq!(global.profile.as_deref(), Some("work"));
        for (given, flag) in [
            (&["--output", "out.pdf"][..], "--output <OUTPUT>"),
            (&["--request-timeout", "0"], "--request-timeout <SECONDS>"),
            (&["--yes=1"], "--yes"),
        ] {
            let given: Vec<OsString> = given.iter().map(OsString::from).collect();
            let error = parse_globals(&given).unwrap_err();
            assert_eq!(error.code(), hippius::Code::Usage);
            assert_eq!(
                error.message(),
                format!(
                    "`{flag}` is a global flag of hippius, and its value here is not one it takes"
                )
            );
        }
        let error = parse_globals(&["--profile".into()]).unwrap_err();
        assert!(error.message().starts_with('`'), "{}", error.message());
        let error =
            parse_globals(&["--json".into(), "--output".into(), "text".into()]).unwrap_err();
        assert_eq!(
            error.message(),
            "`--json` is a global flag of hippius, and its value here is not one it takes"
        );
    }

    /// The group comes first, then the words, then the flags once each, before `--`.
    #[test]
    fn the_child_argv_reemits_the_flags_that_apply() {
        let global = parse_globals(&[
            "--yes".into(),
            "--dry-run".into(),
            "--no-input".into(),
            "--quiet".into(),
            "--debug".into(),
            "--profile=x".into(),
        ])
        .unwrap();
        let args = child_args(
            "files",
            words("list a -- --b")[1..].to_vec(),
            &global,
            Mode::Text,
        );
        assert_eq!(
            strings(&args),
            [
                "files",
                "list",
                "a",
                "--output",
                "text",
                "--yes",
                "--dry-run",
                "--no-input",
                "--quiet",
                "--debug",
                "--",
                "--b"
            ]
        );
        let global = parse_globals(&[]).unwrap();
        let args = child_args("key", Vec::new(), &global, Mode::Json);
        assert_eq!(strings(&args), ["key", "--output", "json"]);
    }

    /// The names the extension's profile rule allows (contract v1, amendment H).
    #[test]
    fn the_profile_name_follows_the_extensions_rule() {
        for good in ["default", "a", "Work_2.prod-1", &"a".repeat(64)] {
            assert!(is_extension_profile_name(good), "{good}");
        }
        for bad in ["", ".hidden", "_x", "-x", "..", "a b", "é", &"a".repeat(65)] {
            assert!(!is_extension_profile_name(bad), "{bad}");
        }
    }

    /// The switches and value options here are every global flag of `hippius`, so none can
    /// reach the extension as a word.
    #[test]
    fn every_global_flag_is_known() {
        use clap::CommandFactory as _;
        let mut known: Vec<&str> = SWITCHES
            .iter()
            .chain(crate::cli::GLOBAL_VALUE_OPTIONS.iter())
            .copied()
            .collect();
        known.sort_unstable();
        let command = Cli::command();
        let mut globals: Vec<&str> = command
            .get_arguments()
            .filter(|arg| arg.is_global_set())
            .filter_map(clap::Arg::get_long)
            .collect();
        globals.sort_unstable();
        assert_eq!(known, globals);
        assert_eq!(known.len(), 13);
    }
}
