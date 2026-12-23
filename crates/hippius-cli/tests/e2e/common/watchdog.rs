//! A deadline on every `hippius` process a test starts: a run that waits for input nobody types,
//! or for a server that never answers, is killed and fails its test by name, instead of
//! holding the whole test binary until the CI job's time limit.

use std::io::{ErrorKind, Read, Write as _};
use std::process::{Child, Command, Output};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long one `hippius` process may run, in seconds. Arbitrary, chosen far beyond the slowest
/// run a test makes: 30 s, the default `--request-timeout` a [`super::Reply::never`] waits
/// out, plus a VM wait's 2 s polls, on a loaded host running a debug build.
pub(crate) const RUN_DEADLINE: Duration = Duration::from_secs(120);

/// How long the output pipes may stay open once `hippius` has ended, in seconds. Arbitrary: a
/// process that `hippius` started and that still holds its stdout or stderr (a mock `ssh`, a
/// browser opener) would otherwise keep the pipe readers, and so the test, waiting for ever.
const DRAIN: Duration = Duration::from_secs(10);

/// Waits for `child`, which runs `hippius <args>`, writing `stdin` to its piped stdin and
/// reading its piped stdout and stderr meanwhile, so no pipe fills while another is
/// waited on. A pipe the child does not have reads as empty.
///
/// Past [`RUN_DEADLINE`] the child is killed and the test fails, naming itself, the
/// arguments, and the stderr read so far. When a pipe is still open [`DRAIN`] after the child
/// ended or was killed, the test fails naming the run and which of the two happened, rather
/// than wait on it; the stderr is then unread, as a process still holds it.
pub(crate) fn finish(child: Child, stdin: Option<Vec<u8>>, args: &[&str]) -> Output {
    finish_within(RUN_DEADLINE, DRAIN, child, stdin, args)
}

/// [`finish`] with the deadline `limit` and the drain limit `drain_limit`.
fn finish_within(
    limit: Duration,
    drain_limit: Duration,
    mut child: Child,
    stdin: Option<Vec<u8>>,
    args: &[&str],
) -> Output {
    let deadline = Instant::now() + limit;
    let writer = stdin.map(|bytes| {
        let mut pipe = child.stdin.take().expect("a piped stdin");
        std::thread::spawn(move || {
            // `hippius` may refuse, and exit, before it reads its stdin, closing the pipe while
            // this write is under way; what it did is in its output, which is what a test
            // checks.
            if let Err(error) = pipe.write_all(&bytes) {
                assert_eq!(
                    error.kind(),
                    ErrorKind::BrokenPipe,
                    "write hippius's stdin: {error}"
                );
            }
        })
    });
    let (closed, eof) = mpsc::channel();
    let stdout = child.stdout.take().map(|pipe| drain(pipe, closed.clone()));
    let stderr = child.stderr.take().map(|pipe| drain(pipe, closed.clone()));
    drop(closed);
    // The pipes close when `hippius` exits, so this mostly waits on them, checking for the
    // exit every 50 ms in case a process `hippius` started keeps a pipe open.
    let pipes = usize::from(stdout.is_some()) + usize::from(stderr.is_some());
    let mut closed = 0;
    let exited = loop {
        if let Some(status) = child.try_wait().expect("poll hippius") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        if closed < pipes {
            if eof
                .recv_timeout(left(deadline).min(Duration::from_millis(50)))
                .is_ok()
            {
                closed += 1;
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let status = exited.unwrap_or_else(|| {
        child.kill().expect("kill a hippius past its deadline");
        child.wait().expect("reap the killed hippius")
    });
    // Only `hippius` is killed: a process it started may still hold a pipe, and a reader of
    // that pipe would never return. Such a test fails here, its reader threads left behind,
    // after one wait of `drain_limit` shared by both pipes.
    let drained_by = Instant::now() + drain_limit;
    while closed < pipes && eof.recv_timeout(left(drained_by)).is_ok() {
        closed += 1;
    }
    if closed < pipes {
        let how = match exited {
            Some(_) => "ended".to_owned(),
            None => format!("still ran after {limit:?} and was killed"),
        };
        panic!(
            "{}: `hippius {}` {how}, but a process it started still held its stdout or stderr \
             open {drain_limit:?} later",
            std::thread::current().name().unwrap_or("a test"),
            args.join(" ")
        );
    }
    let joined = |reader: Option<JoinHandle<Vec<u8>>>| {
        reader.map_or_else(Vec::new, |r| {
            r.join().expect("a pipe reader does not panic")
        })
    };
    let output = Output {
        status,
        stdout: joined(stdout),
        stderr: joined(stderr),
    };
    if let Some(Err(panic)) = writer.map(JoinHandle::join) {
        std::panic::resume_unwind(panic);
    }
    assert!(
        exited.is_some(),
        "{}: `hippius {}` still ran after {limit:?} and was killed; its stderr: {}",
        std::thread::current().name().unwrap_or("a test"),
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Runs `command`, a `hippius` run built some other way than [`super::Hippius`], to its end under
/// the deadline of every run, and checks its output as [`super::Hippius::run`] checks every
/// run's. The caller pipes stdout and stderr, or sends them elsewhere.
pub(crate) fn finished(command: &mut Command) -> Output {
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let child = command
        .spawn()
        .expect("the hippius binary built by cargo runs");
    super::check_output(finish(child, None, &args))
}

/// The time left until `deadline`, zero once it has passed.
fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Reads `pipe` to its end on a thread of its own, then says so on `closed`.
fn drain(mut pipe: impl Read + Send + 'static, closed: mpsc::Sender<()>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        drop(pipe.read_to_end(&mut bytes));
        closed.send(()).ok();
        bytes
    })
}

/// A run past its deadline is killed, and the test fails naming the run; a run that ends
/// in time keeps its output.
#[test]
fn a_run_past_its_deadline_is_killed_and_named() {
    use std::process::{Command, Stdio};

    // `sh` stands in for a `hippius` that waits for ever, and a short limit for the real one.
    let spawn = |script: &str| {
        Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh")
    };
    let limit = Duration::from_millis(300);
    let waiting = spawn("echo started >&2; exec sleep 600");
    let failed = std::panic::catch_unwind(|| finish_within(limit, DRAIN, waiting, None, &["wait"]))
        .expect_err("a run past its deadline fails");
    let message = failed
        .downcast_ref::<String>()
        .expect("a formatted message");
    assert!(
        message
            .contains("`hippius wait` still ran after 300ms and was killed; its stderr: started"),
        "{message}"
    );
    let echo = spawn("cat; echo done >&2");
    let output = finish_within(
        RUN_DEADLINE,
        DRAIN,
        echo,
        Some(b"typed".to_vec()),
        &["echo"],
    );
    assert_eq!(output.stdout, b"typed");
    assert_eq!(output.stderr, b"done\n");
    assert!(output.status.success());
}

/// A run whose child left a process holding its stdout fails, naming the run and whether it
/// ended or was killed, instead of waiting for that process.
#[test]
fn a_pipe_held_past_the_run_fails_the_test_instead_of_hanging() {
    use std::process::{Command, Stdio};

    // `sh` stands in for a `hippius` that starts a process which outlives it, as a mock
    // `ssh` can; the process holds stdout and stderr for 5 seconds, past the 200 ms drain.
    let started = Instant::now();
    let child = Command::new("sh")
        .args(["-c", "sleep 5 & exit 0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sh");
    let drain = Duration::from_millis(200);
    let failed =
        std::panic::catch_unwind(|| finish_within(RUN_DEADLINE, drain, child, None, &["leak"]))
            .expect_err("a held pipe fails the run");
    let message = failed
        .downcast_ref::<String>()
        .expect("a formatted message");
    assert!(
        message.contains("`hippius leak` ended, but a process it started still held its stdout"),
        "{message}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "it did not wait for the process"
    );

    // Past the deadline as well: the killed run is named as killed, not as ended.
    let started = Instant::now();
    let child = Command::new("sh")
        .args(["-c", "sleep 5 & exec sleep 600"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sh");
    let limit = Duration::from_millis(300);
    let failed = std::panic::catch_unwind(|| finish_within(limit, drain, child, None, &["stuck"]))
        .expect_err("a killed run with a held pipe fails");
    let message = failed
        .downcast_ref::<String>()
        .expect("a formatted message");
    assert!(
        message.contains(
            "`hippius stuck` still ran after 300ms and was killed, but a process it started \
             still held its stdout or stderr open 200ms later"
        ),
        "{message}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "it did not wait for the process"
    );
}
