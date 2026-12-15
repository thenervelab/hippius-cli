//! What an installed extension says about itself, for `hippius schema` (contract v1, amendments
//! F and G): its `__hipc metadata` and `__hipc schema` documents.
//!
//! Each is read from a child started with no input, the scrubbed environment and no token, a
//! cap on what it may print, and a deadline after which it is killed: `hippius schema` touches no
//! network and must not hang on a broken install. Anything unexpected leaves the extension's
//! entry as the stub, with a `problem` that says which document failed.

use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use super::Extension;

/// The longest `version` an extension may report; a longer one leaves the stub.
const MAX_VERSION_CHARS: usize = 64;

/// How long an extension has to answer `__hipc metadata` and `__hipc schema`, both together.
const DEADLINE: Duration = Duration::from_secs(10);

/// The most an extension's document may hold.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// How often a child that closed its output is checked for its exit.
const EXIT_POLL: Duration = Duration::from_millis(10);

/// Why an installed extension's `__hipc metadata` gives no entry: it printed no JSON object
/// by the deadline, exit 0, within the cap.
const NO_METADATA: &str = "it did not print its `__hipc metadata` document: it failed, \
     printed no JSON object, or took too long";

/// Why an installed extension's metadata gives no entry: it is another extension's, another
/// contract's, or names a group the extension does not serve.
const OTHER_METADATA: &str =
    "its `__hipc metadata` document does not describe this extension under contract v1";

/// Why an installed extension's `__hipc schema` gives no entry.
const NO_SCHEMA: &str = "it did not print a `__hipc schema` document whose commands \
     are under its groups: it failed, printed something else, or took too long";

/// The fields of an installed extension's `hippius schema` entry: `installed`, `path`,
/// `version`, `contract`, and `commands`, the extension's commands under `within` (a path
/// below its parent, such as `["files"]`; `None` reads no command), or, when it does not
/// answer as contract v1 says, why not.
pub(crate) fn describe(
    extension: &Extension,
    program: &Path,
    within: Option<&[String]>,
) -> Result<Map<String, Value>, &'static str> {
    // One deadline for both documents, so `hippius schema` waits at most that long in all.
    let until = Instant::now() + DEADLINE;
    let metadata = document(program, "metadata", until).ok_or(NO_METADATA)?;
    let groups: Vec<&str> = extension.groups.iter().map(|(group, _)| *group).collect();
    let speaks = metadata["name"] == extension.name
        && metadata["contract"] == super::CONTRACT
        && metadata["version"]
            .as_str()
            .is_some_and(|version| version.chars().count() <= MAX_VERSION_CHARS)
        && metadata["groups"].as_array().is_some_and(|served| {
            served
                .iter()
                .all(|group| group.as_str().is_some_and(|group| groups.contains(&group)))
        });
    if !speaks {
        return Err(OTHER_METADATA);
    }
    let commands = match within {
        Some(within) => document(program, "schema", until)
            .and_then(|schema| commands(&schema, &groups, within))
            .ok_or(NO_SCHEMA)?,
        None => Vec::new(),
    };
    let fields = json!({
        "installed": true,
        "path": program.display().to_string(),
        "version": metadata["version"],
        "contract": metadata["contract"],
        "commands": commands,
    });
    Ok(fields.as_object().cloned().unwrap_or_default())
}

/// The commands of `schema`, an extension's `__hipc schema` document, whose path starts with
/// `within`, or `None` when one of them has no path or a path outside `groups`.
fn commands(schema: &Value, groups: &[&str], within: &[String]) -> Option<Vec<Value>> {
    let all = schema["commands"].as_array()?;
    let mut kept = Vec::new();
    for command in all {
        let path: Vec<&str> = command["path"]
            .as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()?;
        if !path.first().is_some_and(|group| groups.contains(group)) {
            return None;
        }
        if path.starts_with(&within.iter().map(String::as_str).collect::<Vec<_>>()) {
            kept.push(command.clone());
        }
    }
    Some(kept)
}

/// The JSON object `program __hipc <name>` prints by `until`, or `None`.
fn document(program: &Path, name: &str, until: Instant) -> Option<Value> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    let bytes = capture(program, &["__hipc", name], left, MAX_BYTES)?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

/// What `program args` prints on stdout when it exits 0 within `deadline` and prints at most
/// `max` bytes, else `None`. Its stdin is empty, its stderr is dropped, and its environment
/// has no `HIPPIUS_*` or `HIPC_*` variable ([`super::scrubbed`]); a child past the deadline or
/// the cap is killed.
pub(crate) fn capture(
    program: &Path,
    args: &[&str],
    deadline: Duration,
    max: usize,
) -> Option<Vec<u8>> {
    let started = Instant::now();
    let mut child = super::scrubbed(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    // Read on a thread, so the deadline holds while the child neither writes nor exits. One
    // byte past the cap tells a full document from a cut one.
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
        let read = stdout.take(limit).read_to_end(&mut bytes);
        let _receiver_may_be_gone = send.send(read.map(|_| bytes));
    });
    let read = receive.recv_timeout(deadline).ok().and_then(Result::ok);
    let mut exited = None;
    while read.as_ref().is_some_and(|bytes| bytes.len() <= max) && started.elapsed() < deadline {
        exited = child.try_wait().ok().flatten();
        if exited.is_some() {
            break;
        }
        std::thread::sleep(EXIT_POLL);
    }
    if exited.is_none() {
        let _gone_already = child.kill();
    }
    let _reaped = child.wait();
    exited.filter(std::process::ExitStatus::success).and(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SH: &str = "/bin/sh";

    fn run(script: &str, deadline: Duration, max: usize) -> Option<Vec<u8>> {
        capture(Path::new(SH), &["-c", script], deadline, max)
    }

    /// A child that prints and exits 0 in time gives its output; one that fails, prints too
    /// much, never ends, or keeps running after closing its output gives none.
    #[test]
    fn a_capture_holds_the_deadline_the_cap_and_the_exit_code() {
        let long = Duration::from_secs(10);
        let short = Duration::from_millis(300);
        assert_eq!(run("printf hi", long, 2).as_deref(), Some(&b"hi"[..]));
        assert_eq!(run("printf hi; exit 1", long, 2), None);
        assert_eq!(run("printf toolong", long, 2), None);
        let started = Instant::now();
        assert_eq!(run("sleep 5", short, 2), None);
        assert_eq!(run("printf hi; exec >&-; sleep 5", short, 2), None);
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(
            capture(Path::new("/nonexistent/hipc-drive"), &[], long, 2),
            None
        );
    }

    /// A document asked for after the shared deadline has passed is not read at all.
    #[test]
    fn no_document_is_read_past_the_shared_deadline() {
        assert_eq!(document(Path::new(SH), "metadata", Instant::now()), None);
    }

    /// The child gets no `HIPPIUS_*` or `HIPC_*` variable, whatever the parent has.
    #[test]
    fn a_capture_runs_with_the_scrubbed_environment() {
        let env = run("env", Duration::from_secs(10), MAX_BYTES).unwrap();
        let env = String::from_utf8(env).unwrap();
        assert!(env.lines().any(|line| line.starts_with("PATH=")), "{env}");
        assert!(
            !env.lines()
                .any(|line| line.starts_with("HIPPIUS_") || line.starts_with("HIPC_")),
            "{env}"
        );
    }

    /// Only commands under the path are kept, and a command outside the extension's groups,
    /// or without a path, spoils the whole document.
    #[test]
    fn the_commands_are_filtered_and_checked() {
        let schema = json!({"commands": [
            {"path": ["files", "list"]},
            {"path": ["files", "get"]},
            {"path": ["key", "status"]},
        ]});
        let groups = ["files", "key"];
        let paths = |within: &[&str]| {
            let within: Vec<String> = within.iter().map(|word| (*word).to_owned()).collect();
            commands(&schema, &groups, &within)
                .unwrap()
                .iter()
                .map(|command| command["path"].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(&[]).len(), 3);
        assert_eq!(paths(&["files"]).len(), 2);
        assert_eq!(paths(&["key", "status"]), [json!(["key", "status"])]);
        assert_eq!(paths(&["plans"]), [] as [Value; 0]);
        for bad in [
            json!({"commands": [{"path": ["shares", "list"]}]}),
            json!({"commands": [{"path": []}]}),
            json!({"commands": [{"path": [1]}]}),
            json!({"commands": [{}]}),
            json!({"commands": {}}),
        ] {
            assert_eq!(commands(&bad, &groups, &[]), None, "{bad}");
        }
    }
}
