//! Where `hippius` finds an extension's program, and whether it is safe to run (contract v1,
//! amendment E).
//!
//! Two places only, both derived from where `hippius` itself is: the directory of its own
//! executable, and, for a Homebrew install, the formula's `opt` link under the prefix that
//! holds `hippius`'s own Cellar. No `PATH` scan and no guessed prefix: a program another user,
//! or a repository's `.envrc`, put on the search path must not receive the token (tenet 8).

use std::fs;
use std::path::{Path, PathBuf};

use hippius::Result;
use serde_json::json;

/// The canonical path of `binary`, checked safe to run, or `None` when neither place holds
/// it. The caller runs that exact path, never the name.
///
/// # Errors
///
/// `usage` when a place holds it but it is not safe to run ([`unsafe_program`]).
pub(crate) fn find(binary: &str) -> Result<Option<PathBuf>> {
    // The canonical path, so a symlink to `hippius` (Homebrew's `bin/hippius`) is read as the
    // Cellar path the Homebrew place is derived from.
    let exe = std::env::current_exe().and_then(fs::canonicalize).ok();
    let places = exe
        .as_deref()
        .map_or_else(Vec::new, |exe| places(exe, binary));
    let hippius_owner = exe.as_deref().and_then(owner);
    for place in places {
        if let Some(program) = canonical_if_present(&place)? {
            return checked(&place, program, binary, hippius_owner).map(Some);
        }
    }
    Ok(None)
}

/// Where `binary` is looked for, in order, given `exe`, the canonical path of `hippius`.
pub(crate) fn places(exe: &Path, binary: &str) -> Vec<PathBuf> {
    let beside = exe.parent().map(|dir| dir.join(binary));
    let brew =
        homebrew_prefix(exe).map(|prefix| prefix.join("opt").join(binary).join("bin").join(binary));
    beside.into_iter().chain(brew).collect()
}

/// The Homebrew prefix of `exe` when it is `<prefix>/Cellar/hippius/<version>/bin/hippius`, the
/// path Homebrew installs the `hippius` formula's program at.
fn homebrew_prefix(exe: &Path) -> Option<&Path> {
    let bin = exe.parent()?;
    let formula = bin.parent()?.parent()?;
    let cellar = formula.parent()?;
    let named = |path: &Path, name: &str| path.file_name().is_some_and(|found| found == name);
    let in_cellar = named(exe, "hippius")
        && named(bin, "bin")
        && named(formula, "hippius")
        && named(cellar, "Cellar");
    in_cellar.then(|| cellar.parent()).flatten()
}

/// Checks `program`, a path [`find`] returned for `binary`, again, right before it runs: it
/// must still be its own canonical path and still be safe, so a swap between the lookup and
/// the exec is refused rather than run.
///
/// # Errors
///
/// `usage` when it is no longer safe to run ([`unsafe_program`]).
pub(crate) fn recheck(program: &Path, binary: &str) -> Result<()> {
    let hippius_owner = std::env::current_exe()
        .and_then(fs::canonicalize)
        .ok()
        .as_deref()
        .and_then(owner);
    match canonical_if_present(program)? {
        Some(canonical) if canonical == program => {
            checked(program, canonical, binary, hippius_owner).map(drop)
        }
        _ => Err(unsafe_program(program, "it changed since hippius found it")),
    }
}

/// The refusal of a program `hippius` will not run: `usage`, with the path and why in the
/// details.
pub(crate) fn unsafe_program(path: &Path, reason: &str) -> hippius::Error {
    hippius::Error::usage(
        format!("`{}` is not safe to run: {reason}", path.display()),
        "ask the user to reinstall the extension (`brew reinstall thenervelab/tap/hipc-drive`), \
         or to make it and its directory writable only by their owner",
    )
    .with_details(json!({
        "path": path.display().to_string(),
        "reason": reason,
    }))
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The program: a regular file.
    Program,
    /// A directory its code is loaded from.
    Directory,
}

/// Why a path whose owner and mode bits are `stat` (`None` when they cannot be read) is not
/// safe for a process of `euid` to run or load code from, or `None`. Its owner must be that
/// user, root, or the owner of `hippius`'s own executable (`hippius_owner`: a Homebrew prefix often
/// belongs to another user than the one who runs it), and it must not be writable by every
/// user. A group-writable one is accepted, since Homebrew makes its prefix group-writable.
pub(crate) fn unsafe_reason(
    stat: Option<(u32, u32)>,
    kind: Kind,
    euid: u32,
    hippius_owner: Option<u32>,
) -> Option<String> {
    const FILE_TYPE: u32 = 0o170_000;
    const REGULAR_FILE: u32 = 0o100_000;
    let Some((owner, mode)) = stat else {
        return Some("it cannot be read".to_owned());
    };
    if kind == Kind::Program && mode & FILE_TYPE != REGULAR_FILE {
        return Some("it is not a regular file".to_owned());
    }
    if mode & 0o002 != 0 {
        return Some("it is writable by every user".to_owned());
    }
    let trusted = owner == euid || owner == 0 || Some(owner) == hippius_owner;
    (!trusted).then(|| {
        format!(
            "it belongs to the user {owner}, who is not this user, root, or the owner of hippius"
        )
    })
}

#[cfg(unix)]
fn owner(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(path).ok().map(|metadata| metadata.uid())
}

/// `program`, the canonical path of `place`, when it is named `binary` and it, its
/// directory, the directory `place` itself is in, and the `_internal` directory a
/// one-directory build loads its code from beside it (with that build's
/// `base_library.zip`), are safe to run ([`unsafe_reason`]).
///
/// The name keeps a link beside `hippius` from pointing at another program that passes the
/// owner check, such as `/bin/sh` (Homebrew's `bin/hipc-drive -> ../libexec/hipc-drive`
/// keeps it); the link's own directory keeps a link someone else put there from running.
#[cfg(unix)]
fn checked(
    place: &Path,
    program: PathBuf,
    binary: &str,
    hippius_owner: Option<u32>,
) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    if program.file_name().is_none_or(|name| name != binary) {
        return Err(unsafe_program(
            place,
            &format!("it is not a program named `{binary}`"),
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    let dir = program.parent().map(Path::to_path_buf).unwrap_or_default();
    // A place always has a parent: it is a directory joined with the program's name.
    let place_dir = place
        .parent()
        .map(canonical_if_present)
        .transpose()?
        .flatten();
    // The build's code, which the program loads after it starts: as much the program as the
    // file itself. Canonical, so a symlink to it is checked where it points.
    let internal = canonical_if_present(&dir.join("_internal"))?;
    let library = match &internal {
        Some(internal) => canonical_if_present(&internal.join("base_library.zip"))?,
        None => None,
    };
    let paths = [
        (Some(&program), Kind::Program),
        (Some(&dir), Kind::Directory),
        (place_dir.as_ref(), Kind::Directory),
        (internal.as_ref(), Kind::Directory),
        (library.as_ref(), Kind::Program),
    ];
    for (path, kind) in paths {
        let Some(path) = path else { continue };
        let stat = fs::metadata(path)
            .ok()
            .map(|metadata| (metadata.uid(), metadata.mode()));
        if let Some(reason) = unsafe_reason(stat, kind, euid, hippius_owner) {
            return Err(unsafe_program(path, &reason));
        }
    }
    Ok(program)
}

/// The canonical path of `path`, or `None` when nothing is there; any other failure to
/// resolve it (a symlink loop, a directory that cannot be read) is a refusal, not an absence.
fn canonical_if_present(path: &Path) -> Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(canonical) => Ok(Some(canonical)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unsafe_program(
            path,
            &format!("it cannot be resolved: {error}"),
        )),
    }
}

#[cfg(not(unix))]
fn owner(_: &Path) -> Option<u32> {
    None
}

/// No release of `hippius` for another system runs an extension (tenet 13 ships no such
/// binary), so a program found there is refused rather than run unchecked.
#[cfg(not(unix))]
fn checked(_: &Path, program: PathBuf, _: &str, _: Option<u32>) -> Result<PathBuf> {
    Err(unsafe_program(
        &program,
        "hippius runs extensions only on Linux and macOS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The owner must be the user, root, or `hippius`'s owner; every-user-writable is refused
    /// whoever owns it, and group-writable is not. The program must be a regular file, and a
    /// path that cannot be read is refused.
    #[test]
    fn the_owner_and_mode_decide_whether_a_file_is_safe() {
        let euid = 1000;
        let program =
            |owner, mode, hippius| unsafe_reason(Some((owner, mode)), Kind::Program, euid, hippius);
        assert_eq!(program(1000, 0o100_755, None), None);
        assert_eq!(program(0, 0o100_755, None), None);
        assert_eq!(program(1001, 0o100_775, Some(1001)), None);
        assert_eq!(
            unsafe_reason(Some((1000, 0o040_775)), Kind::Directory, euid, Some(1001)),
            None
        );
        assert_eq!(
            program(1002, 0o100_755, Some(1001)).as_deref(),
            Some(
                "it belongs to the user 1002, who is not this user, root, or the owner of hippius"
            )
        );
        assert!(program(1002, 0o100_755, None).is_some());
        for owner in [0, 1000, 1001] {
            assert_eq!(
                program(owner, 0o100_757, Some(1001)).as_deref(),
                Some("it is writable by every user")
            );
        }
        assert_eq!(
            program(1000, 0o040_755, None).as_deref(),
            Some("it is not a regular file")
        );
        assert_eq!(
            unsafe_reason(None, Kind::Directory, euid, None).as_deref(),
            Some("it cannot be read")
        );
    }

    /// Beside `hippius` first; then the `opt` link of the prefix, only when `hippius` is the
    /// program of a Cellar keg, whatever its version.
    #[test]
    fn the_places_are_beside_hippius_and_the_homebrew_opt_link() {
        let at = |exe: &str| places(Path::new(exe), "hipc-drive");
        assert_eq!(
            at("/opt/homebrew/Cellar/hippius/0.21.0/bin/hippius"),
            [
                PathBuf::from("/opt/homebrew/Cellar/hippius/0.21.0/bin/hipc-drive"),
                PathBuf::from("/opt/homebrew/opt/hipc-drive/bin/hipc-drive"),
            ]
        );
        assert_eq!(
            at("/home/linuxbrew/.linuxbrew/Cellar/hippius/1.0.0_1/bin/hippius")[1],
            PathBuf::from("/home/linuxbrew/.linuxbrew/opt/hipc-drive/bin/hipc-drive")
        );
        for exe in [
            "/home/u/.local/bin/hippius",
            "/opt/homebrew/Cellar/hippius/0.21.0/bin/hippius-old",
            "/opt/homebrew/Cellar/hippius/0.21.0/libexec/hippius",
            "/opt/homebrew/Cellar/other/0.21.0/bin/hippius",
            "/opt/homebrew/Kegs/hippius/0.21.0/bin/hippius",
            "/bin/hippius",
        ] {
            assert_eq!(at(exe).len(), 1, "{exe}");
        }
        assert_eq!(at("/"), [] as [PathBuf; 0]);
    }

    /// The refusal names the path and the reason in its details, not only in the message.
    #[test]
    fn an_unsafe_program_is_a_usage_error_with_the_path_and_reason() {
        let error = unsafe_program(Path::new("/x/hipc-drive"), "it is writable by every user");
        assert_eq!(error.code(), hippius::Code::Usage);
        assert_eq!(
            error.message(),
            "`/x/hipc-drive` is not safe to run: it is writable by every user"
        );
        assert_eq!(
            error.details(),
            Some(&json!({"path": "/x/hipc-drive", "reason": "it is writable by every user"}))
        );
    }

    /// A program that is gone, or whose path no longer resolves to itself, is refused right
    /// before it would run.
    #[test]
    fn a_program_that_changed_since_the_lookup_is_refused() {
        let error = recheck(Path::new("/nonexistent/hipc-drive"), "hipc-drive").unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        assert_eq!(
            error.details(),
            Some(&json!({
                "path": "/nonexistent/hipc-drive",
                "reason": "it changed since hippius found it",
            }))
        );
        // `/bin/../bin/sh` resolves to another path than itself.
        let error = recheck(Path::new("/bin/../bin/sh"), "sh").unwrap_err();
        assert_eq!(
            error.details().unwrap()["reason"],
            "it changed since hippius found it"
        );
    }

    /// Nothing there is absent; a path that cannot be resolved for another reason is refused
    /// with that reason.
    #[test]
    fn only_a_missing_path_is_absent() {
        assert_eq!(
            canonical_if_present(Path::new("/nonexistent/x")).unwrap(),
            None
        );
        assert!(canonical_if_present(Path::new("/")).unwrap().is_some());
        // A path through a regular file is `NotADirectory`, not `NotFound`.
        let error = canonical_if_present(Path::new("/dev/null/x")).unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        let reason = error.details().unwrap()["reason"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(reason.starts_with("it cannot be resolved: "), "{reason}");
    }

    /// The unit test binary has no extension beside it and is not in a Cellar.
    #[test]
    fn no_extension_is_found_beside_the_test_binary() {
        assert!(find("hipc-drive-absent").unwrap().is_none());
    }
}
