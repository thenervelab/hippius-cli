//! What `hippius sandbox create` and `hippius sandbox convert-to-vm` print when SIGINT or SIGTERM
//! ends them once their launch may have been sent (tenet 4): without it, Ctrl-C after the launch
//! left a billed sandbox or VM and printed nothing, not even its id (#228, #239); `hippius hermes
//! launch` the same, which also lost the instance's one-time dashboard password (#288). And what a
//! foreground `hippius sandbox exec` prints when one ends it while the command runs in the
//! sandbox, where the command goes on running (#234). It also removes the plaintext archive of a
//! sandbox's files that `convert-to-vm` keeps in the temporary directory, which an interrupt
//! would otherwise leave behind (#239).
//!
//! `hippius` otherwise installs no signal handler. Here one is installed only once the launch or
//! the command is about to go out, or such an archive is made, so an interrupt before then still
//! ends `hippius` the default way, having sent nothing. After it, the signal removes the
//! directories registered with [`remove_on_signal`], prints the failure armed last, its record of
//! what was done on stdout included, and naming a directory it could not remove, and then
//! `hippius` dies by that same signal, as the default action would, so a shell loop or a
//! supervisor sees the interrupt and stops. A signal that was
//! ignored when `hippius` started (a background job's SIGINT, a `nohup`) stays ignored on Linux,
//! and SIGHUP is never caught.
//!
//! The report always wins over what the interrupted command does next. The signal usually lands
//! on the main thread, where a blocking read with a timeout then fails with `EINTR` (signal(7):
//! such a read is never restarted) and the command would return that error, dropping its
//! [`Armed`] guard, before the watcher thread wakes. So the handler itself records the signal
//! ([`CAUGHT`]), and a guard dropped after that does not discard the report: it prints it and
//! dies by the signal in the watcher's place ([`release`]). [`ENDING`] lets one thread print.
//!
//! Lock order: [`ENDING`] first, then [`REPORT`] or [`REMOVE`], never those two together
//! ([`finish`] reads [`REMOVE`] while it holds [`ENDING`]). A thread takes the report only while it holds
//! [`ENDING`] (or after waiting for it in vain, when the holder took it already), so the report
//! is taken once, by the thread that then prints it or, with no signal caught, discards it.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, Once, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use hippius::{Error, phrase};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::output::{self, Mode};

/// The failure a signal prints, set by [`report_on_signal`] and cleared when its [`Armed`] drops.
static REPORT: Mutex<Option<(Mode, Error)>> = Mutex::new(None);

/// The directories a signal removes, set by [`remove_on_signal`], each with the mode a failure
/// to remove it is printed in; each leaves when its [`Removal`] drops.
static REMOVE: Mutex<Vec<(Mode, PathBuf)>> = Mutex::new(Vec::new());

/// The number of the signal caught, set inside the signal handler, or 0 before one is.
static CAUGHT: AtomicUsize = AtomicUsize::new(0);

/// Held by the thread that prints the report and dies, so the report is printed once.
static ENDING: Mutex<()> = Mutex::new(());

/// How long a thread that would end the run waits for another one already printing the report
/// before it dies without waiting more (arbitrary: a report is a few KiB, written in
/// milliseconds unless stderr or stdout is a pipe nobody reads).
const ENDING_WAIT: Duration = Duration::from_secs(5);

/// Starts the thread that waits for the signals, once.
static WATCH: Once = Once::new();

/// Until the guard it returns is dropped, SIGINT or SIGTERM prints `error` as
/// [`output::failure`] prints it, then ends `hippius` by the signal. A later call replaces
/// `error`. Once a signal is caught, dropping the guard ends the run that way too, so an error
/// the signal caused in the command (`EINTR`) is never printed in the report's place. A signal
/// ignored when `hippius` started is left ignored on Linux; when the handler cannot be
/// installed, the signals keep their default action, as before.
pub(crate) fn report_on_signal(mode: Mode, error: Error) -> Armed {
    #[cfg(test)]
    ARMED_HERE.with_borrow_mut(|armed| armed.push(Some(error.message().to_owned())));
    #[cfg(test)]
    ARMED_STDOUT_HERE.with_borrow_mut(|armed| armed.push(error.stdout().cloned()));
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

/// Installs the handler and starts the thread that waits for SIGINT and SIGTERM, once.
fn watch() {
    WATCH.call_once(|| {
        let ignored = ignored_signals();
        let caught: Vec<i32> = [SIGINT, SIGTERM]
            .into_iter()
            .filter(|&signal| !is_set(ignored, signal))
            .collect();
        install(
            &caught,
            |signals| {
                let mut signals = Signals::new(signals)?;
                // A thread that cannot start is an error, not a panic that would poison `WATCH`.
                std::thread::Builder::new().spawn(move || end(signals.forever().next()))?;
                Ok(())
            },
            |signal| {
                let number = usize::try_from(signal).expect("SIGINT and SIGTERM are positive");
                drop(signal_hook::flag::register_usize(signal, &CAUGHT, number));
            },
        );
    });
}

/// Starts the watcher of `signals` (`watch`), then, only once it runs, has the handler record
/// each one (`record`). A recorded signal with no watcher would end nothing: the guard's drop
/// would be the only way out, and after it Ctrl-C would do nothing. So when the watcher cannot
/// be started, nothing is recorded and the signals keep their default action.
fn install(
    signals: &[i32],
    watch: impl FnOnce(&[i32]) -> std::io::Result<()>,
    mut record: impl FnMut(i32),
) {
    if watch(signals).is_ok() {
        signals.iter().copied().for_each(&mut record);
    }
}

/// Clears the armed report when dropped: a signal from then on ends `hippius` printing nothing,
/// as the default action does. The command drops it before it returns, so the failure or the
/// document it returns is printed alone. Dropped after a signal was caught, it ends the run
/// instead ([`release`]).
#[derive(Debug)]
#[must_use = "the report is disarmed when this is dropped"]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        #[cfg(test)]
        ARMED_HERE.with_borrow_mut(|armed| armed.push(None));
        release(Disarm::Report);
    }
}

/// Takes `dir` out of the directories a signal removes when dropped; dropped after a signal was
/// caught, it ends the run instead ([`release`]).
#[derive(Debug)]
#[must_use = "the directory leaves the signal's removals when this is dropped"]
pub(crate) struct Removal {
    dir: PathBuf,
}

impl Drop for Removal {
    fn drop(&mut self) {
        // First, so that once a signal was caught the run ends with `dir` still listed, and
        // removed, whether or not the caller removed it already.
        release(Disarm::Directory);
        let mut dirs = REMOVE.lock().unwrap_or_else(PoisonError::into_inner);
        dirs.retain(|(_, dir)| *dir != self.dir);
    }
}

/// What a dropped guard gives up.
#[derive(Debug, Clone, Copy)]
enum Disarm {
    /// The armed report ([`Armed`]).
    Report,
    /// One directory to remove ([`Removal`]), which leaves the report armed.
    Directory,
}

/// What a guard does when dropped. With no signal caught, an [`Armed`] discards the report and a
/// [`Removal`] does nothing more. Once one was caught, either ends the run as the watcher thread
/// would ([`finish`]) and does not return, so an error the signal caused in the command
/// (`EINTR`) is never printed in the report's place. An [`Armed`] takes the report before it
/// reads [`CAUGHT`]: read first, a signal landing between the two would let the watcher print
/// the report while the command goes on to print its success.
fn release(disarm: Disarm) {
    let ending = lock_within(&ENDING, ENDING_WAIT);
    let report = match disarm {
        Disarm::Report => take_report(),
        Disarm::Directory => None,
    };
    let caught = CAUGHT.load(Ordering::SeqCst);
    if caught != 0 {
        let signal = i32::try_from(caught).expect("only a signal number is stored");
        finish(signal, ending.is_some(), report.or_else(take_report));
    }
}

/// Takes the armed report, leaving none.
fn take_report() -> Option<(Mode, Error)> {
    REPORT.lock().unwrap_or_else(PoisonError::into_inner).take()
}

#[cfg(test)]
thread_local! {
    /// What this thread armed (the failure's message) and disarmed (`None`), in order. The
    /// armed report is process-wide, and other tests arm theirs in parallel, so a test reads
    /// this to see what the command it ran armed, and when.
    static ARMED_HERE: std::cell::RefCell<Vec<Option<String>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Takes what this thread armed and disarmed since the last call ([`ARMED_HERE`]).
#[cfg(test)]
pub(crate) fn take_armed_here() -> Vec<Option<String>> {
    ARMED_HERE.with_borrow_mut(std::mem::take)
}

#[cfg(test)]
thread_local! {
    /// The document each failure this thread armed prints on stdout, if any, in order, so a
    /// test can see that no armed report holds a secret it should not.
    static ARMED_STDOUT_HERE: std::cell::RefCell<Vec<Option<serde_json::Value>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Takes the stdout documents of what this thread armed since the last call
/// ([`ARMED_STDOUT_HERE`]).
#[cfg(test)]
pub(crate) fn take_armed_stdout_here() -> Vec<Option<serde_json::Value>> {
    ARMED_STDOUT_HERE.with_borrow_mut(std::mem::take)
}

/// Removes the registered directories, prints the armed failure, if any, and ends `hippius` by
/// `signal`. `None` (the signals were closed, which nothing does) reads as SIGINT. Only the
/// first thread here prints; another waits for it to end the run, for up to [`ENDING_WAIT`],
/// then dies without printing.
fn end(signal: Option<i32>) -> ! {
    let ending = lock_within(&ENDING, ENDING_WAIT);
    let report = ending.as_ref().and_then(|_| take_report());
    finish(signal.unwrap_or(SIGINT), ending.is_some(), report)
}

/// Ends `hippius` by `signal`. A thread that holds [`ENDING`] (`ending`) first removes the
/// registered directories and prints `report`, naming a directory it could not remove. This
/// does not return, so the caller's guard of [`ENDING`] stays held until the process ends, and a
/// second thread never prints over the first.
fn finish(signal: i32, ending: bool, report: Option<(Mode, Error)>) -> ! {
    if ending {
        let dirs = REMOVE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let left = remove_all(&dirs);
        if let Some((mode, error)) = final_report(report, &left) {
            output::failure(mode, &error);
        }
    }
    die(signal)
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

/// Locks `mutex`, trying again every 10 ms for up to `wait`; `None` if it stays held.
fn lock_within(mutex: &Mutex<()>, wait: Duration) -> Option<MutexGuard<'_, ()>> {
    let until = Instant::now() + wait;
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() >= until => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Dies by `signal`, its default action restored, as if no handler had caught it; exits with
/// `128 +` its number, what a shell reports for it, only if that returns.
#[cfg(not(coverage))]
#[expect(
    clippy::exit,
    reason = "the signal ends the run from whichever thread reaches `end` first"
)]
fn die(signal: i32) -> ! {
    drop(signal_hook::low_level::emulate_default_handler(signal));
    std::process::exit(128 + signal);
}

/// Under `cargo llvm-cov`, exits with `128 +` the signal's number instead: a process that dies by
/// a signal writes no coverage profile, so the lines of the run that printed the report would
/// count as never run. The e2e tests take either ending as the signal.
#[cfg(coverage)]
#[expect(
    clippy::exit,
    reason = "the signal ends the run from whichever thread reaches `end` first"
)]
fn die(signal: i32) -> ! {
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

    #[test]
    fn signals_are_recorded_only_once_their_watcher_runs() {
        for (runs, expected) in [(true, vec![SIGINT, SIGTERM]), (false, Vec::new())] {
            let mut recorded = Vec::new();
            let no_watcher = || std::io::Error::other("no watcher");
            install(
                &[SIGINT, SIGTERM],
                |_| runs.then_some(()).ok_or_else(no_watcher),
                |signal| recorded.push(signal),
            );
            assert_eq!(recorded, expected);
        }
    }

    #[test]
    fn a_thread_waits_for_the_one_printing_the_report_then_gives_up() {
        let ending = Mutex::new(());
        let held = ending.lock().unwrap();
        assert!(lock_within(&ending, Duration::from_millis(30)).is_none());
        drop(held);
        assert!(lock_within(&ending, Duration::from_millis(30)).is_some());
        // A thread that panicked holding it does not stop the report.
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _held = ending.lock().unwrap();
                    panic!("poison the lock");
                })
                .join()
        });
        assert!(poisoned.is_err());
        assert!(lock_within(&ending, Duration::from_millis(30)).is_some());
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

    /// Set in the environment of the child run of
    /// [`child_drops_its_guard_right_after_a_real_sigint`].
    const CHILD: &str = "HIPPIUS_INTERRUPT_TEST_CHILD";

    /// The child half of [`a_guard_dropped_after_a_real_sigint_prints_the_report_and_dies`]:
    /// a real SIGINT reaches this thread, whose command then fails and drops its guard at once,
    /// as one whose read the signal ended with `EINTR` does, before the watcher thread wakes.
    #[test]
    #[ignore = "a child process of the test below runs it"]
    fn child_drops_its_guard_right_after_a_real_sigint() {
        // Run by hand (`--ignored`), it would end the test run by SIGINT.
        let child = std::env::var_os(CHILD);
        assert!(child.is_some(), "only its parent test runs it");
        let error = Error::new(hippius::Failure::Unavailable, "the armed report")
            .with_side_effects(hippius::SideEffects::Partial);
        let armed = report_on_signal(Mode::Json, error);
        // A signal raised by a thread at itself is handled before `raise` returns.
        signal_hook::low_level::raise(SIGINT).unwrap();
        // Ends the run; a run that went on would exit 0, which the parent refuses.
        drop(armed);
    }

    /// The report wins over the command's own failure, however the threads race (#234): the run
    /// prints the report once, nothing else, and dies by SIGINT.
    #[test]
    fn a_guard_dropped_after_a_real_sigint_prints_the_report_and_dies() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupt::tests::child_drops_its_guard_right_after_a_real_sigint",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        #[cfg(not(coverage))]
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(output.status.signal(), Some(SIGINT), "{stderr}");
        }
        #[cfg(coverage)]
        assert_eq!(output.status.code(), Some(128 + SIGINT), "{stderr}");
        let error: serde_json::Value =
            serde_json::from_str(&stderr).expect("one JSON error object");
        assert_eq!(error["error"]["message"], "the armed report");
        assert_eq!(error["error"]["side_effects"], "partial");
        assert!(!stderr.contains("Interrupted system call"), "{stderr}");
    }

    /// The child half of [`a_removal_dropped_after_a_real_sigint_removes_the_directory`]: as
    /// [`child_drops_its_guard_right_after_a_real_sigint`], with a directory to remove and no
    /// report armed, as `convert-to-vm` has while it downloads the archive.
    #[test]
    #[ignore = "a child process of the test below runs it"]
    fn child_drops_its_removal_right_after_a_real_sigint() {
        let dir = std::env::var_os(CHILD).map(PathBuf::from);
        let dir = dir.expect("only its parent test runs it");
        let removal = remove_on_signal(Mode::Json, dir);
        signal_hook::low_level::raise(SIGINT).unwrap();
        drop(removal);
    }

    /// A directory to remove is removed when its guard is dropped after a real SIGINT, and the
    /// run, with no report armed, prints nothing and dies by the signal (#239).
    #[test]
    fn a_removal_dropped_after_a_real_sigint_removes_the_directory() {
        let dir = std::env::temp_dir().join(format!("hippius-removal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("promote.tgz"), b"plaintext").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupt::tests::child_drops_its_removal_right_after_a_real_sigint",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, &dir)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        #[cfg(not(coverage))]
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(output.status.signal(), Some(SIGINT), "{stderr}");
        }
        #[cfg(coverage)]
        assert_eq!(output.status.code(), Some(128 + SIGINT), "{stderr}");
        assert!(!dir.exists(), "{stderr}");
        assert_eq!(stderr, "", "nothing but the signal ends the run");
    }

    /// The child half of [`a_thread_that_cannot_end_the_run_dies_without_printing`]: another
    /// thread holds [`ENDING`], as one printing the report does, when a real SIGINT comes.
    #[test]
    #[ignore = "a child process of the test below runs it"]
    fn child_signalled_while_another_thread_ends_the_run() {
        assert!(
            std::env::var_os(CHILD).is_some(),
            "only its parent test runs it"
        );
        let (held, holding) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ending = ENDING.lock().unwrap();
            held.send(()).unwrap();
            loop {
                std::thread::park();
            }
        });
        holding.recv().unwrap();
        let error = Error::new(hippius::Failure::Unavailable, "the armed report");
        let armed = report_on_signal(Mode::Json, error);
        signal_hook::low_level::raise(SIGINT).unwrap();
        // Waits `ENDING_WAIT` for the holder, then dies by the signal without printing.
        drop(armed);
    }

    /// A thread that finds another one ending the run waits for it, then dies by the signal
    /// without printing over it, even with a report armed.
    #[test]
    fn a_thread_that_cannot_end_the_run_dies_without_printing() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupt::tests::child_signalled_while_another_thread_ends_the_run",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        #[cfg(not(coverage))]
        {
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(output.status.signal(), Some(SIGINT), "{stderr}");
        }
        #[cfg(coverage)]
        assert_eq!(output.status.code(), Some(128 + SIGINT), "{stderr}");
        assert_eq!(stderr, "", "only the thread that holds the lock prints");
    }
}
