//! What `hippius sandbox create` prints when SIGINT or SIGTERM ends it once the launch may have
//! been sent (tenet 4): without it, Ctrl-C after the launch left a billed sandbox and printed
//! nothing, not even its id (#228). And what a foreground `hippius sandbox exec` prints when one
//! ends it while the command runs in the sandbox, where the command goes on running (#234).
//!
//! `hippius` otherwise installs no signal handler. Here one is installed only once the launch or
//! the command is about to go out, so an interrupt before then still ends `hippius` the default
//! way, having sent nothing. After it, the signal prints the failure armed last, its record of
//! what was done on stdout included, and then `hippius` dies by that same signal, as the default
//! action would, so a shell loop or a supervisor sees the interrupt and stops. A signal that was
//! ignored when `hippius` started (a background job's SIGINT, a `nohup`) stays ignored on Linux,
//! and SIGHUP is never caught.
//!
//! The report always wins over what the interrupted command does next. The signal usually lands
//! on the main thread, where a blocking read with a timeout then fails with `EINTR` (signal(7):
//! such a read is never restarted) and the command would return that error, dropping its
//! [`Armed`] guard, before the watcher thread wakes. So the handler itself records the signal
//! ([`CAUGHT`]), and a guard dropped after that does not clear the report: it prints it and dies
//! by the signal in the watcher's place ([`end_if_caught`]). [`ENDING`] lets one thread print.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, Once, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use hippius::Error;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::output::{self, Mode};

/// The failure a signal prints, set by [`report_on_signal`] and cleared when its [`Armed`] drops.
static REPORT: Mutex<Option<(Mode, Error)>> = Mutex::new(None);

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
    *REPORT.lock().unwrap_or_else(PoisonError::into_inner) = Some((mode, error));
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
                std::thread::spawn(move || end(signals.forever().next()));
                Ok(())
            },
            |signal| {
                let number = usize::try_from(signal).expect("SIGINT and SIGTERM are positive");
                drop(signal_hook::flag::register_usize(signal, &CAUGHT, number));
            },
        );
    });
    Armed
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
/// instead ([`end_if_caught`]).
#[derive(Debug)]
#[must_use = "the report is disarmed when this is dropped"]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        #[cfg(test)]
        ARMED_HERE.with_borrow_mut(|armed| armed.push(None));
        end_if_caught();
        *REPORT.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// When a signal was caught, prints the armed report and dies by the signal, as the watcher
/// thread would, and does not return; otherwise does nothing.
fn end_if_caught() {
    let caught = CAUGHT.load(Ordering::SeqCst);
    if caught != 0 {
        end(Some(
            i32::try_from(caught).expect("only a signal number is stored"),
        ));
    }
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

/// Prints the armed failure, if any, and ends `hippius` by `signal`. `None` (the signals were
/// closed, which nothing does) reads as SIGINT. Only the first thread here prints; another
/// waits for it to end the run, for up to [`ENDING_WAIT`], then dies without printing.
fn end(signal: Option<i32>) -> ! {
    let signal = signal.unwrap_or(SIGINT);
    // Held until the process ends, so a second thread never prints over the first.
    let ending = lock_within(&ENDING, ENDING_WAIT);
    if ending.is_some() {
        let report = REPORT.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((mode, error)) = report {
            output::failure(mode, &error);
        }
    }
    die(signal)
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
        let mut recorded = Vec::new();
        install(
            &[SIGINT, SIGTERM],
            |_| Ok(()),
            |signal| recorded.push(signal),
        );
        assert_eq!(recorded, [SIGINT, SIGTERM]);
        let mut recorded = Vec::new();
        install(
            &[SIGINT, SIGTERM],
            |_| Err(std::io::Error::other("no watcher")),
            |signal| recorded.push(signal),
        );
        assert_eq!(recorded, Vec::<i32>::new());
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
}
