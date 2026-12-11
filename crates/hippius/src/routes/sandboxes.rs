//! Single-use confidential AMD SEV-SNP sandboxes: launch, inspection, command execution,
//! file copy and listing, TTL extension, and destruction.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::routes::Route;
use crate::view::field;

routes! {
    /// Lists the account's confidential sandboxes.
    SANDBOXES: 0 = Route::get("/api/compute/sandboxes/").scoped().project();

    /// Launches a confidential sandbox.
    SANDBOX_CREATE: 0 = Route::post("/api/compute/sandboxes/").scoped().project();

    /// Reads one confidential sandbox, with its phases, attestation, and cost.
    SANDBOX: 1 = Route::get("/api/compute/sandboxes/{sandbox_id}/").scoped().project();

    /// Destroys a confidential sandbox at once and erases its disk key.
    SANDBOX_DELETE: 1 = Route::delete("/api/compute/sandboxes/{sandbox_id}/").scoped().project();

    /// Runs a command inside a ready sandbox.
    SANDBOX_EXEC: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/exec/")
        .scoped()
        .project();

    /// Polls an asynchronous command execution inside a sandbox.
    SANDBOX_EXEC_POLL: 2 = Route::get("/api/compute/sandboxes/{sandbox_id}/exec/{exec_id}/")
        .scoped()
        .project();

    /// Downloads a file from a ready sandbox.
    SANDBOX_FILES: 1 = Route::get("/api/compute/sandboxes/{sandbox_id}/files/")
        .scoped()
        .project();

    /// Uploads or appends a file chunk into a ready sandbox.
    SANDBOX_FILE_WRITE: 1 = Route::put("/api/compute/sandboxes/{sandbox_id}/files/")
        .scoped()
        .project();

    /// Lists a directory inside a ready sandbox.
    SANDBOX_FILES_LIST: 1 = Route::get("/api/compute/sandboxes/{sandbox_id}/files/list/")
        .scoped()
        .project();

    /// Extends the TTL of an active sandbox.
    SANDBOX_EXTEND: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/extend/")
        .scoped()
        .project();
}

/// The body of [`SANDBOX_CREATE`]: only the flags given are sent, leaving defaults to the
/// server (`ubuntu-24.04`, `small`, `900` seconds).
#[derive(Debug, Serialize)]
pub struct SandboxCreateBody<'a> {
    /// The base image template (`ubuntu-24.04`, `python-3.12`, `node-22`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<&'a str>,
    /// The VM size (`small`, `medium`, `large`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavor: Option<&'a str>,
    /// Optional two-letter ISO country code, such as `DE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<&'a str>,
    /// Lifetime in seconds (`60..=86400`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// Non-secret environment variables passed at launch.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: &'a BTreeMap<String, String>,
}

/// The `cmd` field of [`SandboxExecBody`]: either an argv vector or a shell command string.
#[derive(Debug, Clone, Copy)]
pub enum ExecCmd<'a> {
    /// Direct argv execution, without a shell.
    Argv(&'a [String]),
    /// Command string run under `/bin/bash -lc`.
    Shell(&'a str),
}

impl Serialize for ExecCmd<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Argv(argv) => argv.serialize(serializer),
            Self::Shell(command) => command.serialize(serializer),
        }
    }
}

/// The body of [`SANDBOX_EXEC`].
#[derive(Debug, Serialize)]
pub struct SandboxExecBody<'a> {
    /// The command to execute.
    pub cmd: ExecCmd<'a>,
    /// Optional working directory inside the sandbox (server default `/workspace`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<&'a str>,
    /// Extra non-secret environment variables for this command.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: &'a BTreeMap<String, String>,
    /// Execution timeout in seconds (`1..=300`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

/// The body of [`SANDBOX_EXTEND`].
#[derive(Debug, Serialize)]
pub struct SandboxExtendBody {
    /// Seconds to add to the sandbox's lifetime (`>= 60`).
    pub ttl_seconds: u64,
}

vocabulary! {
    /// The `status` of a confidential sandbox, of the values a launch wait acts on.
    SandboxStatus {
        /// Ready to accept commands and file operations.
        Ready = "ready",
        /// Agent heartbeat lost for more than 45 s; VM is kept alive and billed until its end.
        /// Reconnect resumes `ready`; `exec`, `files`, and `extend` return 409; contact support
        /// for a manual credit request.
        Suspended = "suspended",
        /// Reserved/unused in v1; delete transitions directly to stopped.
        Stopping = "stopping",
        /// Stopped and destroyed.
        Stopped = "stopped",
        /// Boot, attestation, or unrecoverable guest failure.
        Failed = "failed",
    }
}

/// A sandbox object returned by [`SANDBOX_CREATE`] or [`SANDBOX`], as far as the launch wait
/// decides on it.
#[derive(Debug, Default, Deserialize)]
pub struct SandboxView {
    /// The sandbox's public id (`sbx_...`).
    #[serde(default, deserialize_with = "field")]
    pub sandbox_id: Option<String>,
    /// Fallback id field (`id`), equal to `sandbox_id`.
    #[serde(default, deserialize_with = "field")]
    pub id: Option<String>,
    /// Current lifecycle state.
    #[serde(default, deserialize_with = "field")]
    pub status: Option<SandboxStatus>,
    /// Terminal error description, when `status` is `failed`.
    #[serde(default, deserialize_with = "field")]
    pub error: Option<String>,
}

impl SandboxView {
    /// The sandbox's identifier from `sandbox_id`, falling back to `id`.
    pub fn resolved_id(&self) -> Option<&str> {
        self.sandbox_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.id.as_deref().filter(|s| !s.is_empty()))
    }
}

/// The answer of [`SANDBOX_EXEC`] (synchronous `200` or asynchronous `202`) and
/// [`SANDBOX_EXEC_POLL`], as far as `hipc sandbox exec` decides polling, output, and exit code.
#[derive(Debug, Default, Deserialize)]
pub struct SandboxExecAnswer {
    /// Asynchronous execution identifier (`exc_...`) returned on `202` and poll answers.
    #[serde(default, deserialize_with = "field")]
    pub exec_id: Option<String>,
    /// Asynchronous execution lifecycle state (`running`, `completed`, `failed`).
    #[serde(default, deserialize_with = "field")]
    pub status: Option<String>,
    /// Process exit status (`0` on success; `None` when killed by a signal or timed out).
    #[serde(default, deserialize_with = "field")]
    pub exit_code: Option<i64>,
    /// Termination signal name or number, when killed by a signal.
    #[serde(default, deserialize_with = "field")]
    pub signal: Option<String>,
    /// Whether the command exceeded `timeout_s`.
    #[serde(default, deserialize_with = "field")]
    pub timed_out: Option<bool>,
    /// Whether captured command output hit the server's `max_output_bytes` ceiling and was cut
    /// short.
    #[serde(default, deserialize_with = "field")]
    pub truncated: Option<bool>,
    /// Decoded UTF-8 stdout text.
    #[serde(default, deserialize_with = "field")]
    pub stdout: Option<String>,
    /// Decoded UTF-8 stderr text.
    #[serde(default, deserialize_with = "field")]
    pub stderr: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::view::view_of;

    #[test]
    fn sandbox_bodies_serialize_only_given_fields_in_wire_order() {
        let empty_env = BTreeMap::new();
        let bare = SandboxCreateBody {
            template: None,
            flavor: None,
            region: None,
            ttl_seconds: None,
            env: &empty_env,
        };
        assert_eq!(serde_json::to_string(&bare).unwrap(), "{}");

        let mut env = BTreeMap::new();
        env.insert("FOO".to_owned(), "bar".to_owned());
        let full = SandboxCreateBody {
            template: Some("python-3.12"),
            flavor: Some("medium"),
            region: Some("DE"),
            ttl_seconds: Some(900),
            env: &env,
        };
        assert_eq!(
            serde_json::to_string(&full).unwrap(),
            r#"{"template":"python-3.12","flavor":"medium","region":"DE","ttl_seconds":900,"env":{"FOO":"bar"}}"#
        );

        let argv = vec!["python3".to_owned(), "-c".to_owned(), "print(1)".to_owned()];
        let exec_argv = SandboxExecBody {
            cmd: ExecCmd::Argv(&argv),
            cwd: None,
            env: &empty_env,
            timeout_s: None,
        };
        assert_eq!(
            serde_json::to_string(&exec_argv).unwrap(),
            r#"{"cmd":["python3","-c","print(1)"]}"#
        );

        let exec_shell = SandboxExecBody {
            cmd: ExecCmd::Shell("echo 1"),
            cwd: Some("/workspace/app"),
            env: &env,
            timeout_s: Some(60),
        };
        assert_eq!(
            serde_json::to_string(&exec_shell).unwrap(),
            r#"{"cmd":"echo 1","cwd":"/workspace/app","env":{"FOO":"bar"},"timeout_s":60}"#
        );

        let extend = SandboxExtendBody { ttl_seconds: 600 };
        assert_eq!(
            serde_json::to_string(&extend).unwrap(),
            r#"{"ttl_seconds":600}"#
        );
    }

    #[test]
    fn sandbox_views_read_statuses_ids_and_exec_outcomes() {
        for status in [
            "ready",
            "suspended",
            "stopping",
            "stopped",
            "failed",
            "pending",
            "booting",
            "attesting",
        ] {
            let parsed: SandboxView = view_of(&json!({
                "id": "sbx_fallback",
                "sandbox_id": "sbx_primary",
                "status": status,
                "error": "",
            }));
            assert_eq!(parsed.resolved_id(), Some("sbx_primary"));
            let st = parsed.status.unwrap();
            assert_eq!(st.as_str(), status);
            let is_other = matches!(status, "pending" | "booting" | "attesting");
            assert_eq!(matches!(st, SandboxStatus::Other(_)), is_other);
        }

        let fallback: SandboxView = view_of(&json!({"id": "sbx_only"}));
        assert_eq!(fallback.resolved_id(), Some("sbx_only"));
        let missing: SandboxView = view_of(&json!({}));
        assert_eq!(missing.resolved_id(), None);

        let exec: SandboxExecAnswer = view_of(&json!({
            "exec_id": "exc_0123456789abcdef01234567",
            "status": "completed",
            "exit_code": 0,
            "signal": null,
            "timed_out": false,
            "truncated": true,
            "stdout": "1\n",
            "stderr": "",
        }));
        assert_eq!(
            exec.exec_id.as_deref(),
            Some("exc_0123456789abcdef01234567")
        );
        assert_eq!(exec.status.as_deref(), Some("completed"));
        assert_eq!(exec.exit_code, Some(0));
        assert_eq!(exec.signal, None);
        assert_eq!(exec.timed_out, Some(false));
        assert_eq!(exec.truncated, Some(true));
        assert_eq!(exec.stdout.as_deref(), Some("1\n"));
        assert_eq!(exec.stderr.as_deref(), Some(""));
    }
}
