//! What `hippius sandbox create` and `hippius sandbox convert-to-vm` print when SIGINT or SIGTERM
//! ends them once their launch may have been sent (tenet 4): without it, Ctrl-C after the launch
//! left a billed sandbox or VM and printed nothing, not even its id (#228, #239). It also removes
//! the plaintext archive of a sandbox's files that `convert-to-vm` keeps in the temporary
//! directory, which an interrupt would otherwise leave behind (#239).
//!
//! `hippius` otherwise installs no signal handler. Here one is installed only once a launch is
//! about to go out or such an archive is made, so an interrupt before then still ends `hippius`
//! the default way, having sent nothing. After it, the signal removes the directories registered
//! with [`remove_on_signal`], prints the failure armed last, its record of what was done on stdout
//! included, and naming a directory it could not remove, and then `hippius` dies by that same
//! signal, as the default action would, so a shell loop or a supervisor sees the interrupt and
//! stops. A signal that was ignored when `hippius` started (a background job's SIGINT, a `nohup`)
//! stays ignored on Linux, and SIGHUP is never caught.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Mutex, Once, PoisonError};

use hippius::{Error, phrase};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::output::{self, Mode};

/// The failure a signal prints, set by [`report_on_signal`] and cleared when its [`Armed`] drops.
static REPORT: Mutex<Option<(Mode, Error)>> = Mutex::new(None);

/// The directories a signal removes, set by [`remove_on_signal`], each with the mode a failure
/// to remove it is printed in; each leaves when its [`Removal`] drops.
static REMOVE: Mutex<Vec<(Mode, PathBuf)>> = Mutex::new(Vec::new());

/// Starts the thread that waits for the signals, once.
static WATCH: Once = Once::new();

/// Until the guard it returns is dropped, SIGINT or SIGTERM prints `error` as
/// [`output::failure`] prints it, then ends `hippius` by the signal. A later call replaces
/// `error`. A signal ignored when `hippius` started is left ignored on Linux; when the handler cannot be
/// installed, the signals keep their default action, as before.
pub(crate) fn report_on_signal(mode: Mode, error: Error) -> Armed {
    *REPORT.lock().unwrap_or_else(PoisonError::into_inner) = Some((mode, error));
    watch();
    Armed
}

/// Until the guard it returns is dropped, SIGINT or SIGTERM removes `dir` and all it holds
/// before it ends `hippius`. A directory it cannot remove is named in the failure the signal
/// prints, in `mode` when no failure is armed. The caller removes `dir` itself on every other
/// path, before it drops the guard.
pub(crate) fn remove_on_signal(mode: Mode, dir: PathBuf) -> Removal {
    let mut dirs = REMOVE.lock().unwrap_or_else(PoisonError::into_inner);
    dirs.push((mode, dir.clone()));
    drop(dirs);
    watch();
    Removal { dir }
}

/// Whether a signal now would remove `dir`.
#[cfg(test)]
pub(crate) fn removes_on_signal(dir: &std::path::Path) -> bool {
    let dirs = REMOVE.lock().unwrap_or_else(PoisonError::into_inner);
    dirs.iter().any(|(_, registered)| registered == dir)
}

/// Starts the thread that waits for SIGINT and SIGTERM, once.
fn watch() {
    WATCH.call_once(|| {
        let ignored = ignored_signals();
        let caught: Vec<i32> = [SIGINT, SIGTERM]
            .into_iter()
            .filter(|&signal| !is_set(ignored, signal))
            .collect();
        drop(Signals::new(caught).map(|mut signals| {
            std::thread::spawn(move || end(signals.forever().next()));
        }));
    });
}

/// Clears the armed report when dropped: a signal from then on ends `hippius` printing nothing,
/// as the default action does. The command drops it before it returns, so the failure or the
/// document it returns is printed alone.
#[derive(Debug)]
#[must_use = "the report is disarmed when this is dropped"]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        *REPORT.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Takes `dir` out of the directories a signal removes when dropped.
#[derive(Debug)]
#[must_use = "the directory leaves the signal's removals when this is dropped"]
pub(crate) struct Removal {
    dir: PathBuf,
}

impl Drop for Removal {
    fn drop(&mut self) {
        let mut dirs = REMOVE.lock().unwrap_or_else(PoisonError::into_inner);
        dirs.retain(|(_, dir)| *dir != self.dir);
    }
}

/// Removes the registered directories, prints the armed failure, if any, and ends `hippius` by
/// `signal`. `None` (the signals were closed, which nothing does) reads as SIGINT.
fn end(signal: Option<i32>) {
    let signal = signal.unwrap_or(SIGINT);
    let dirs = REMOVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let left = remove_all(&dirs);
    let report = REPORT.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some((mode, error)) = final_report(report, &left) {
        output::failure(mode, &error);
    }
    die(signal);
}

/// Removes each directory of `dirs` and all it holds, and returns those still there. One that
/// is already gone, as when the command removed it as the signal came, counts as removed.
fn remove_all(dirs: &[(Mode, PathBuf)]) -> Vec<(Mode, PathBuf)> {
    dirs.iter()
        .filter(|(_, dir)| {
            std::fs::remove_dir_all(dir).is_err_and(|err| err.kind() != ErrorKind::NotFound)
        })
        .cloned()
        .collect()
}

/// The failure a signal prints: the armed `report`, its message naming the directories `left`
/// that could not be removed, or, with none armed, an `internal` failure naming them.
fn final_report(report: Option<(Mode, Error)>, left: &[(Mode, PathBuf)]) -> Option<(Mode, Error)> {
    let Some((first_mode, _)) = left.first() else {
        return report;
    };
    let named: Vec<String> = left
        .iter()
        .map(|(_, dir)| phrase::quote(dir.display()))
        .collect();
    let kept = format!(
        "the temporary directory {} holds a sandbox's files unencrypted and could not be removed",
        named.join(", ")
    );
    let Some((mode, error)) = report else {
        let removal: Vec<String> = left
            .iter()
            .map(|(_, dir)| phrase::shell_word(&dir.to_string_lossy()))
            .collect();
        let error = Error::internal(format!("the run was interrupted, and {kept}"))
            .with_hint(format!("run `rm -rf {}`", removal.join(" ")));
        return Some((*first_mode, error));
    };
    let message = format!("{}; {kept}", error.message());
    Some((mode, error.with_message(message)))
}

/// Dies by `signal`, its default action restored, as if no handler had caught it; exits with
/// `128 +` its number, what a shell reports for it, only if that returns.
#[cfg(not(coverage))]
#[expect(
    clippy::exit,
    reason = "the signal ends the run from this thread while `main` still waits on the launch"
)]
fn die(signal: i32) {
    drop(signal_hook::low_level::emulate_default_handler(signal));
    std::process::exit(128 + signal);
}

/// Under `cargo llvm-cov`, exits with `128 +` the signal's number instead: a process that dies by
/// a signal writes no coverage profile, so the lines of the run that printed the report would
/// count as never run. The e2e tests take either ending as the signal.
#[cfg(coverage)]
#[expect(
    clippy::exit,
    reason = "the signal ends the run from this thread while `main` still waits on the launch"
)]
fn die(signal: i32) {
    std::process::exit(128 + signal);
}

/// Whether `signal` is set in `mask`, a signal mask whose bit `n - 1` stands for signal `n`.
fn is_set(mask: u64, signal: i32) -> bool {
    (mask >> (signal - 1)) & 1 == 1
}

/// The signals this process ignores, as a mask ([`is_set`]): the `SigIgn` line of
/// `/proc/self/status`, or none when it cannot be read.
#[cfg(target_os = "linux")]
fn ignored_signals() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| sig_ign(&status))
        .unwrap_or(0)
}

/// No signal reads as ignored where `/proc` is missing (macOS): std and the safe crates cannot
/// read a signal's disposition, and macOS's `ps -o sigignore=` does not report it, so there an
/// ignored SIGINT or SIGTERM is caught once the launch is sent.
#[cfg(not(target_os = "linux"))]
fn ignored_signals() -> u64 {
    0
}

/// The mask of the `SigIgn:` line of a `/proc/<pid>/status` document.
#[cfg(any(target_os = "linux", test))]
fn sig_ign(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ignored_mask_is_read_from_proc_status() {
        let status = "Name:\thippius\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000002\n";
        let mask = sig_ign(status).unwrap();
        assert!(is_set(mask, SIGINT));
        assert!(!is_set(mask, SIGTERM));
        assert_eq!(sig_ign("Name:\thippius\n"), None);
        assert_eq!(sig_ign("SigIgn:\tzz\n"), None);
    }

    /// The signal path removes a registered directory and what it holds, counts one already
    /// gone as removed, and names one it cannot remove (#239).
    #[test]
    fn the_signal_removes_registered_directories_and_names_those_left() {
        let base = std::env::temp_dir().join(format!("hippius-interrupt-{}", std::process::id()));
        std::fs::create_dir_all(base.join("archive")).unwrap();
        std::fs::write(base.join("archive").join("promote.tgz"), b"plaintext").unwrap();
        // A file is no directory, so `remove_dir_all` fails on it.
        std::fs::write(base.join("not-a-dir"), b"").unwrap();
        let (archive, file, gone) = (
            base.join("archive"),
            base.join("not-a-dir"),
            base.join("gone"),
        );

        let removal = remove_on_signal(Mode::Json, archive.clone());
        assert!(removes_on_signal(&archive));
        drop(removal);
        assert!(!removes_on_signal(&archive));

        let dirs = [
            (Mode::Json, archive.clone()),
            (Mode::Json, gone),
            (Mode::Json, file.clone()),
        ];
        let left = remove_all(&dirs);
        assert!(!archive.exists());
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].1, file);

        assert!(final_report(None, &[]).is_none());
        let armed = Error::new(hippius::Failure::Unavailable, "interrupted");
        let (_, kept) = final_report(Some((Mode::Text, armed)), &[]).unwrap();
        assert_eq!(kept.message(), "interrupted");

        let shown = phrase::quote(file.display());
        let armed = Error::new(hippius::Failure::Unavailable, "interrupted").with_hint("look");
        let (_, named) = final_report(Some((Mode::Text, armed)), &left).unwrap();
        assert_eq!(
            named.message(),
            format!(
                "interrupted; the temporary directory {shown} holds a sandbox's files \
                 unencrypted and could not be removed"
            )
        );
        assert_eq!(named.hint(), Some("look"));

        let (_, alone) = final_report(None, &left).unwrap();
        assert_eq!(alone.code(), hippius::Code::Internal);
        assert_eq!(
            alone.message(),
            format!(
                "the run was interrupted, and the temporary directory {shown} holds a \
                 sandbox's files unencrypted and could not be removed"
            )
        );
        let rm = phrase::shell_word(&file.to_string_lossy());
        assert_eq!(alone.hint(), Some(format!("run `rm -rf {rm}`").as_str()));
        std::fs::remove_dir_all(&base).unwrap();
    }
}
