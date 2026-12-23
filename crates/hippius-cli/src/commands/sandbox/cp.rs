//! `hippius sandbox cp`: 12 MiB chunked file upload (`POST /v1/files/write`, `append=false` then
//! `append=true`; a file of 12 MiB or more goes to a part file beside the destination, renamed over
//! it with `mv -f -T` once whole) and file download (`realpath` and `stat` first, then
//! `POST /v1/files/read` up to 16 MiB, or 12 MiB chunked reads up to 512 MiB) end-to-end encrypted between
//! the local machine and a ready confidential sandbox over TLS 1.3 mTLS (reusing the verified
//! SEV-SNP pinned RA-TLS endpoint across all chunks).

use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::sandbox::{
    AgentExecRequest, AgentExecResult, AgentFileWriteRequest, SandboxAgentClient,
};
use hippius::{Code, Error, Failure, Result, SideEffects, phrase};
use rustix::fs::{AtFlags, Mode, OFlags};
use serde_json::{Value, json};

use super::{AgentConnect, AgentOptions, AgentStep, connect_verified_agent};
use crate::cli::sandbox::{guest_path, is_confinement_root};
use crate::cli::{SandboxCp, SandboxId};
use crate::commands::files::{self, NewFileError};
use crate::commands::{Input, Printed};
use crate::context::Context;

/// Maximum raw bytes sent or read per chunk (`12 MiB` -> `16 MiB` base64, safely under the guest
/// agent's `16 MiB` raw / `24 MiB` HTTP body cap).
pub(super) const UPLOAD_CHUNK_BYTES: usize = 12 * 1024 * 1024;

/// Maximum total file size accepted by `hippius sandbox cp` for uploads and downloads (`512 MiB`).
pub(super) const MAX_TRANSFER_BYTES: u64 = 512 * 1024 * 1024;

/// Largest file in bytes read with one `POST /v1/files/read` (`16 MiB`, the agent's raw cap that
/// [`UPLOAD_CHUNK_BYTES`] is sized under); a larger one goes straight to chunked reads. No agent
/// source or recorded agent answer pins this cap, so an agent that refuses a smaller file as too
/// large still gets chunks ([`is_file_too_large_error`]).
const SINGLE_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Block size in bytes passed to `dd` during chunked large-file downloads (`1 MiB`).
const DD_BLOCK_BYTES: u64 = 1_048_576;

/// Output capture limit requested on `/v1/exec` for each `12 MiB` `dd` chunk (`16 MiB`).
const EXEC_CHUNK_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Seconds one chunk may take on top of `--request-timeout`: a full chunk is 16 MiB of base64 on
/// the wire, which takes 134 seconds at 1 Mbit/s, the slowest link this allows for (arbitrary).
/// It is also more than the 120 seconds a `dd` chunk may run in the guest.
const CHUNK_TRANSFER_ALLOWANCE_SECS: u64 = 135;

/// The deadline of one chunk's request: `--request-timeout` plus the transfer allowance, so a
/// slow uplink is not refused a full chunk.
fn chunk_timeout(request_timeout: Duration) -> Duration {
    request_timeout.saturating_add(Duration::from_secs(CHUNK_TRANSFER_ALLOWANCE_SECS))
}

/// Names `--request-timeout` in the hint of a chunk that ran out of time.
fn with_timeout_hint(err: Error) -> Error {
    if err.code() != Code::Timeout {
        return err;
    }
    err.with_hint(format!(
        "pass a larger `--request-timeout`: each chunk of up to 12 MiB may take it plus \
         {CHUNK_TRANSFER_ALLOWANCE_SECS} seconds"
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    Local(PathBuf),
    Remote { sandbox_id: SandboxId, path: String },
}

pub(super) fn run(ctx: &Context<'_>, args: &SandboxCp) -> Result<Printed> {
    let roots = TrustRoots::amd_builtin();
    run_with_connect(ctx, args, &AgentConnect::production(&roots))
}

pub(super) fn run_with_connect(
    ctx: &Context<'_>,
    args: &SandboxCp,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let src = parse_endpoint(&args.src, "`<SRC>`")?;
    let dst = parse_endpoint(&args.dst, "`<DST>`")?;
    match (src, dst) {
        (Endpoint::Local(local_src), Endpoint::Remote { sandbox_id, path }) => {
            // A root is a directory, so no write can land there, and the part file of a large
            // upload would go to its parent, outside the roots.
            if is_confinement_root(&path) {
                return Err(Error::usage(
                    format!(
                        "`<DST>` `{path}` is a directory the sandbox is confined to, and \
                         `hippius sandbox cp` writes a file"
                    ),
                    format!("name a file inside it, such as `{sandbox_id}:{path}/file.txt`"),
                ));
            }
            upload(
                ctx,
                &local_src,
                (&sandbox_id, &path),
                (
                    args.mode.as_deref(),
                    args.owner_key_file.as_deref(),
                    args.direct,
                ),
                connect,
            )
        }
        (Endpoint::Remote { sandbox_id, path }, Endpoint::Local(local_dst)) => {
            if args.mode.is_some() {
                return Err(Error::usage(
                    "`--mode` sets permissions on an uploaded sandbox file, and cannot be used \
                     when downloading to a local path",
                    "omit `--mode` when `<SRC>` is a sandbox path",
                ));
            }
            download(
                ctx,
                (&sandbox_id, &path),
                &local_dst,
                (args.owner_key_file.as_deref(), args.direct),
                connect,
            )
        }
        (Endpoint::Local(_), Endpoint::Local(_)) => Err(Error::usage(
            "neither `<SRC>` nor `<DST>` names a sandbox path (`<sandbox_id>:/abs/path`)",
            "name a sandbox path on one side, such as `hippius sandbox cp file.txt \
             sbx_123:/workspace/file.txt`",
        )),
        (Endpoint::Remote { .. }, Endpoint::Remote { .. }) => Err(Error::usage(
            "both `<SRC>` and `<DST>` name a sandbox path, and `hippius sandbox cp` copies between \
             a local file and one sandbox",
            "make either `<SRC>` or `<DST>` a local file path",
        )),
    }
}

/// Classifies `raw` as either a local filesystem path or `<sandbox_id>:/abs/path`.
fn parse_endpoint(raw: &str, arg_name: &str) -> Result<Endpoint> {
    if raw.is_empty() {
        return Err(Error::usage(
            format!("{arg_name} cannot be empty"),
            "pass a local file path or `<sandbox_id>:/abs/path`",
        ));
    }
    if raw.starts_with('/') || raw.starts_with("./") || raw.starts_with("../") {
        return Ok(Endpoint::Local(PathBuf::from(raw)));
    }
    if let Some((prefix, remote_path)) = raw.split_once(':')
        && !prefix.is_empty()
        && !prefix.contains('/')
    {
        let sandbox_id = SandboxId::parse(prefix).map_err(|why| {
            Error::usage(
                format!("invalid sandbox id in {arg_name}: {why}"),
                "run `hippius sandbox list` to see the account's sandbox ids, or prefix a local file \
                 name containing `:` with `./`",
            )
        })?;
        let path = guest_path(remote_path).map_err(|why| {
            Error::usage(
                format!("invalid sandbox path in {arg_name}: {why}"),
                format!(
                    "write the sandbox path as `{}:/workspace/file.txt`",
                    sandbox_id.as_str()
                ),
            )
        })?;
        return Ok(Endpoint::Remote { sandbox_id, path });
    }
    Ok(Endpoint::Local(PathBuf::from(raw)))
}

fn upload(
    ctx: &Context<'_>,
    local_src: &Path,
    (sandbox_id, remote_path): (&SandboxId, &str),
    (mode, owner_key_file, direct): (Option<&str>, Option<&Path>, bool),
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let input = Input {
        path: local_src,
        flag: "<SRC>",
        what: "file to upload",
    };
    let mut file = input.open_upload_source(owner_key_file)?;
    let initial_len = file.metadata().map_or(0, |m| m.len());
    check_upload_size(&input, initial_len, 0, MAX_TRANSFER_BYTES)?;
    let opts = AgentOptions {
        owner_key_file,
        direct,
        timeout: chunk_timeout(ctx.request_timeout()),
    };
    let agent = match connect_verified_agent(ctx, sandbox_id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    ctx.mark_written();
    send_upload_chunks(&agent, (&input, &mut file), (sandbox_id, remote_path, mode))
}

pub(super) fn send_upload_chunks(
    agent: &SandboxAgentClient<'_>,
    (input, reader): (&Input<'_>, &mut dyn Read),
    (sandbox_id, remote_path, mode): (&SandboxId, &str, Option<&str>),
) -> Result<Printed> {
    send_upload_chunks_with_size(
        agent,
        (input, reader),
        (sandbox_id, remote_path, mode),
        UPLOAD_CHUNK_BYTES,
    )
}

/// Uploads `reader` to `remote_path`. A file of less than one chunk is one write to
/// `remote_path`. A larger one is written to a part file beside it, then renamed over it once
/// every chunk landed, so a failed chunk or rename leaves `remote_path` as it was; the part file
/// is then removed, best effort.
pub(super) fn send_upload_chunks_with_size(
    agent: &SandboxAgentClient<'_>,
    (input, reader): (&Input<'_>, &mut dyn Read),
    (sandbox_id, remote_path, mode): (&SandboxId, &str, Option<&str>),
    chunk_bytes: usize,
) -> Result<Printed> {
    let first = read_chunk(input, reader, chunk_bytes)?;
    let one_chunk = first.len() < chunk_bytes;
    let mut reader = std::io::Cursor::new(first).chain(reader);
    let part = if one_chunk {
        None
    } else {
        Some(guest_part_path(remote_path)?)
    };
    let target = part.as_deref().unwrap_or(remote_path);
    let mut sent = send_chunks(agent, (input, &mut reader), (target, mode), chunk_bytes);
    if let Some(part) = &part {
        sent = sent.and_then(|sent| rename_part(agent, part, remote_path).map(|()| sent));
        if sent.is_err() {
            discard_part(agent, part);
        }
    }
    let (bytes, chunks) = sent?;
    Ok(Printed::Document(json!({
        "direction": "upload",
        "sandbox_id": sandbox_id.as_str(),
        "local_path": input.path.to_string_lossy(),
        "remote_path": remote_path,
        "bytes": bytes,
        "chunks": chunks,
    })))
}

/// Writes `reader` to `path` in chunks of `chunk_bytes`, the first with `mode` and
/// `append=false`, the rest with `append=true`. Returns the bytes and the chunks sent.
fn send_chunks(
    agent: &SandboxAgentClient<'_>,
    (input, reader): (&Input<'_>, &mut dyn Read),
    (path, mode): (&str, Option<&str>),
    chunk_bytes: usize,
) -> Result<(u64, u64)> {
    let mut offset = 0_u64;
    let mut chunks = 0_u64;
    loop {
        let chunk =
            read_chunk(input, reader, chunk_bytes).map_err(|err| after_chunks(err, chunks))?;
        if chunks > 0 && chunk.is_empty() {
            break;
        }
        let chunk_len = chunk.len();
        let next_offset = offset.saturating_add(chunk_len as u64);
        check_upload_size(input, next_offset, chunks, MAX_TRANSFER_BYTES)?;
        let append = chunks > 0;
        let chunk_mode = if append { None } else { mode };
        let content_b64 = to_b64(&chunk);
        let req = AgentFileWriteRequest {
            path,
            content_b64: &content_b64,
            mode: chunk_mode,
            append,
        };
        let _answer = agent
            .file_write(&req)
            .map_err(|err| after_chunks(with_timeout_hint(err), chunks))?;
        offset = next_offset;
        chunks += 1;
        if chunk_len < chunk_bytes {
            break;
        }
    }
    Ok((offset, chunks))
}

/// A new part file name in the directory of `remote_path`, so the rename over it stays on one
/// file system: `<dir>/.hippius-cp-<uuid>.part`.
fn guest_part_path(remote_path: &str) -> Result<String> {
    // `guest_path` made `remote_path` absolute, so it has a `/`.
    let dir = &remote_path[..remote_path.rfind('/').unwrap_or(0)];
    Ok(format!(
        "{dir}/.hippius-cp-{}.part",
        hippius::new_idempotency_key()?
    ))
}

/// Renames the uploaded part file `part` over `remote_path` with `mv -f -T`: GNU `-T` fails on a
/// directory at `remote_path` rather than moving the part file into it.
fn rename_part(agent: &SandboxAgentClient<'_>, part: &str, remote_path: &str) -> Result<()> {
    let args = ["-f", "-T", "--", part, remote_path].map(str::to_owned);
    let res = guest_exec(agent, "mv", &args).map_err(|err| after_chunks(err, 1))?;
    if res.exit_code == Some(0) && !res.timed_out {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&res.stderr);
    let why = match stderr.trim() {
        _ if res.timed_out => "`mv` timed out",
        "" => "`mv` failed and wrote nothing on stderr",
        stderr => stderr,
    };
    Err(Error::internal(format!(
        "cannot rename the uploaded part file over {} in the sandbox: {why}",
        phrase::quote(remote_path)
    ))
    .with_side_effects(SideEffects::Partial)
    .with_hint(hippius::CHECK_FIRST_HINT))
}

/// Removes the part file `part` of a failed upload, best effort: the upload's own error is the
/// one reported.
fn discard_part(agent: &SandboxAgentClient<'_>, part: &str) {
    let args = ["-f", "--", part].map(str::to_owned);
    drop(guest_exec(agent, "rm", &args));
}

/// Runs `cmd` with `args` in the guest, with no stdin, environment or working directory, for at
/// most 120 seconds.
fn guest_exec(
    agent: &SandboxAgentClient<'_>,
    cmd: &str,
    args: &[String],
) -> Result<AgentExecResult> {
    agent
        .exec(
            &AgentExecRequest {
                exec_id: None,
                cmd,
                args,
                cwd: None,
                env: &BTreeMap::new(),
                stdin_b64: None,
                timeout_s: Some(120),
                max_output_bytes: Some(EXEC_CHUNK_MAX_OUTPUT_BYTES),
            },
            &mut super::noop_sink,
            &mut super::noop_sink,
        )
        .map_err(with_timeout_hint)
}

fn check_upload_size(
    input: &Input<'_>,
    next_offset: u64,
    chunks_sent: u64,
    max_bytes: u64,
) -> Result<()> {
    if next_offset <= max_bytes {
        return Ok(());
    }
    Err(after_chunks(input.too_large(max_bytes), chunks_sent))
}

fn after_chunks(err: Error, chunks_sent: u64) -> Error {
    if chunks_sent == 0 {
        return err;
    }
    if err.code().exit_code() == 2 {
        let hint = err.hint().unwrap_or(hippius::CHECK_FIRST_HINT).to_owned();
        Error::internal(err.message().to_owned())
            .with_side_effects(SideEffects::Partial)
            .with_hint(hint)
    } else {
        err.with_side_effects(SideEffects::Partial)
    }
}

fn read_chunk(input: &Input<'_>, reader: &mut dyn Read, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    match reader.take(limit as u64).read_to_end(&mut buf) {
        Ok(_) => Ok(buf),
        Err(err) => Err(input.unreadable(&err)),
    }
}

fn download(
    ctx: &Context<'_>,
    (sandbox_id, remote_path): (&SandboxId, &str),
    local_dst: &Path,
    (owner_key_file, direct): (Option<&Path>, bool),
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    check_download_target(local_dst)?;
    let opts = AgentOptions {
        owner_key_file,
        direct,
        timeout: chunk_timeout(ctx.request_timeout()),
    };
    let agent = match connect_verified_agent(ctx, sandbox_id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    download_verified(
        &agent,
        (sandbox_id, remote_path),
        local_dst,
        map_download_write_error,
    )
}

/// Downloads `remote_path` into the new file `local_dst`. It first checks, whatever the size,
/// that `remote_path` is a regular file inside the allowed roots and not a symlink
/// ([`verify_remote_regular_file`], two `/v1/exec` calls), then reads a file of at most
/// [`SINGLE_READ_BYTES`] with one `POST /v1/files/read`, written with [`files::write_new`]
/// (`write_err` says a failed write), and a larger one in `dd` chunks ([`download_chunks`]). The
/// size, not the agent's answer, picks the chunks; an agent that still refuses the single read
/// as too large ([`is_file_too_large_error`]) also gets chunks.
pub(super) fn download_verified(
    agent: &SandboxAgentClient<'_>,
    (sandbox_id, remote_path): (&SandboxId, &str),
    local_dst: &Path,
    write_err: fn(NewFileError) -> Error,
) -> Result<Printed> {
    let size = verify_remote_regular_file(agent, sandbox_id, remote_path)?;
    if size <= SINGLE_READ_BYTES {
        match agent.file_read(remote_path, None) {
            Ok(bytes) => {
                files::write_new(local_dst, &bytes).map_err(write_err)?;
                return Ok(Printed::Document(json!({
                    "direction": "download",
                    "sandbox_id": sandbox_id.as_str(),
                    "remote_path": remote_path,
                    "local_path": local_dst.to_string_lossy(),
                    "bytes": bytes.len(),
                    "chunks": 1_u64,
                })));
            }
            Err(err) if !is_file_too_large_error(&err) => return Err(with_timeout_hint(err)),
            Err(_too_large) => {}
        }
    }
    download_chunks(
        agent,
        (sandbox_id, remote_path, size),
        local_dst,
        UPLOAD_CHUNK_BYTES,
    )
}

/// Returns `true` when `/v1/files/read` failed because the guest file exceeds the single-read cap:
/// the agent answered `413`, or its body's `code` or `error` is `too_large`. The message text is
/// never read: it is the agent's own words.
pub(super) fn is_file_too_large_error(err: &Error) -> bool {
    if err.http_status() == Some(413) {
        return true;
    }
    err.code() == Code::Validation
        && err.details().is_some_and(|details| {
            ["code", "error"].into_iter().any(|key| {
                details
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case("too_large"))
            })
        })
}

fn is_confined_regular_realpath(resolved: &str) -> bool {
    resolved.starts_with("/workspace/")
        || resolved.starts_with("/home/sandbox/")
        || resolved.starts_with("/tmp/")
}

struct PartFileCleanup<'a> {
    dir: &'a File,
    part_name: String,
    active: bool,
}

impl Drop for PartFileCleanup<'_> {
    fn drop(&mut self) {
        if self.active {
            let _best_effort = rustix::fs::unlinkat(self.dir, &self.part_name, AtFlags::empty());
        }
    }
}

fn verify_remote_regular_file(
    agent: &SandboxAgentClient<'_>,
    sandbox_id: &SandboxId,
    remote_path: &str,
) -> Result<u64> {
    if !is_confined_regular_realpath(remote_path) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "sandbox download path {} is not a regular file path inside `/workspace/`, \
                 `/home/sandbox/`, or `/tmp/`",
                phrase::quote(remote_path)
            ),
        ));
    }
    let empty_env = BTreeMap::new();
    let realpath_args = ["-e".to_owned(), "--".to_owned(), remote_path.to_owned()];
    let realpath_res = agent.exec(
        &AgentExecRequest {
            exec_id: None,
            cmd: "realpath",
            args: &realpath_args,
            cwd: None,
            env: &empty_env,
            stdin_b64: None,
            timeout_s: Some(30),
            max_output_bytes: Some(8192),
        },
        &mut super::noop_sink,
        &mut super::noop_sink,
    )?;
    if realpath_res.timed_out || realpath_res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::NotFound,
            format!(
                "cannot resolve {} in the sandbox `{sandbox_id}`",
                phrase::quote(remote_path)
            ),
        ));
    }
    let resolved_cow = String::from_utf8_lossy(&realpath_res.stdout);
    let resolved = resolved_cow.trim_end_matches(['\r', '\n']);
    if !is_confined_regular_realpath(resolved) || resolved != remote_path {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing sandbox download of {}: path resolves to {} (symlinks and unconfined \
                 targets are refused)",
                phrase::quote(remote_path),
                phrase::quote(resolved)
            ),
        ));
    }

    let stat_args = [
        "-c".to_owned(),
        "%s:%F".to_owned(),
        "--".to_owned(),
        remote_path.to_owned(),
    ];
    let stat_res = agent.exec(
        &AgentExecRequest {
            exec_id: None,
            cmd: "stat",
            args: &stat_args,
            cwd: None,
            env: &empty_env,
            stdin_b64: None,
            timeout_s: Some(30),
            max_output_bytes: Some(8192),
        },
        &mut super::noop_sink,
        &mut super::noop_sink,
    )?;
    if stat_res.timed_out || stat_res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::NotFound,
            format!(
                "cannot stat {} in the sandbox `{sandbox_id}`",
                phrase::quote(remote_path)
            ),
        ));
    }
    parse_stat_output(&stat_res.stdout, remote_path)
}

/// Downloads `remote_path`, which [`verify_remote_regular_file`] found to be a regular file of
/// `expected_size` bytes, in `dd` chunks into a part file, then gives the synced part file the
/// name `local_dst`, which must not exist.
fn download_chunks(
    agent: &SandboxAgentClient<'_>,
    (sandbox_id, remote_path, expected_size): (&SandboxId, &str, u64),
    local_dst: &Path,
    chunk_bytes: usize,
) -> Result<Printed> {
    let (dir, mut part_file, part_name, dst_file_name) = open_part_file(local_dst)?;
    let mut guard = PartFileCleanup {
        dir: &dir,
        part_name: part_name.clone(),
        active: true,
    };
    let chunks = copy_chunks(
        agent,
        (sandbox_id, remote_path, expected_size),
        (&mut part_file, local_dst),
        chunk_bytes,
    )?;
    rustix::fs::linkat(&dir, &part_name, &dir, dst_file_name, AtFlags::empty()).map_err(|e| {
        Error::usage(
            format!(
                "cannot create {}: {}",
                phrase::quote(local_dst.display()),
                phrase::io_reason(&e.into())
            ),
            "pass `<DST>` a new file path that does not already exist",
        )
    })?;
    let _best_effort = rustix::fs::unlinkat(&dir, &part_name, AtFlags::empty());
    guard.active = false;
    // The file's bytes are synced; a failed sync of the directory leaves only the new name at
    // risk in a crash, and the file is already there under it, so it is not reported.
    drop(dir.sync_all());

    Ok(Printed::Document(json!({
        "direction": "download",
        "sandbox_id": sandbox_id.as_str(),
        "remote_path": remote_path,
        "local_path": local_dst.to_string_lossy(),
        "bytes": expected_size,
        "chunks": chunks.max(1),
    })))
}

/// The part file of a chunked download: written chunk by chunk, then given mode `0600` and
/// synced before it takes the destination's name, so a test can fail either step.
trait PartFile: std::io::Write {
    /// Sets mode `0600` and syncs the file ([`File::sync_all`]).
    fn make_private_and_sync(&self) -> std::io::Result<()>;
}

impl PartFile for File {
    fn make_private_and_sync(&self) -> std::io::Result<()> {
        // Created 0600, which a umask only narrows; set again so the mode never depends on it.
        self.set_permissions(Permissions::from_mode(0o600))
            .and_then(|()| self.sync_all())
    }
}

/// Copies `expected_size` bytes of `remote_path` into `part` in `dd` chunks of `chunk_bytes`,
/// then gives it mode `0600` and syncs it: a write, chmod or sync that fails is an error, never a
/// short file reported as a download. Returns the number of chunks.
fn copy_chunks(
    agent: &SandboxAgentClient<'_>,
    (sandbox_id, remote_path, expected_size): (&SandboxId, &str, u64),
    (part, local_dst): (&mut dyn PartFile, &Path),
    chunk_bytes: usize,
) -> Result<u64> {
    let mut offset = 0_u64;
    let mut chunks = 0_u64;
    let bs_bytes = if (chunk_bytes as u64).is_multiple_of(DD_BLOCK_BYTES) {
        DD_BLOCK_BYTES
    } else {
        chunk_bytes as u64
    };
    while offset < expected_size {
        let want = (expected_size - offset).min(chunk_bytes as u64);
        let skip = offset / bs_bytes;
        let count = want.div_ceil(bs_bytes);
        let dd_args = [
            format!("if={remote_path}"),
            format!("bs={bs_bytes}"),
            format!("skip={skip}"),
            format!("count={count}"),
            "status=none".to_owned(),
        ];
        let mut dd_res = guest_exec(agent, "dd", &dd_args)?;
        // `dd` reads whole blocks, so a file that grew since `stat` (the log of a running job)
        // gives the last chunk more than `want` bytes: the copy keeps the bytes that existed at
        // `stat`. A short chunk means the file shrank, and fails.
        if dd_res.timed_out
            || dd_res.truncated
            || dd_res.exit_code != Some(0)
            || (dd_res.stdout.len() as u64) < want
        {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "chunked download of {} from the sandbox `{sandbox_id}` failed or shrank \
                     mid-transfer",
                    phrase::quote(remote_path)
                ),
            ));
        }
        dd_res
            .stdout
            .truncate(usize::try_from(want).expect("a chunk is at most `chunk_bytes`, a `usize`"));
        write_part_chunk(part, &dd_res.stdout, local_dst)?;
        offset += want;
        chunks += 1;
    }
    part.make_private_and_sync()
        .map_err(|e| map_part_io_err(local_dst, e))?;
    Ok(chunks)
}

fn write_part_chunk(writer: &mut dyn std::io::Write, bytes: &[u8], dst: &Path) -> Result<()> {
    writer.write_all(bytes).map_err(|e| map_part_io_err(dst, e))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed cleanly from map_err on std::io::Error"
)]
fn map_part_io_err(local_dst: &Path, err: std::io::Error) -> Error {
    Error::internal(format!(
        "cannot write {}: {}",
        phrase::quote(local_dst.display()),
        phrase::io_reason(&err)
    ))
}

fn parse_stat_output(stdout: &[u8], remote_path: &str) -> Result<u64> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| Error::internal("sandbox `stat` returned non-UTF-8 metadata"))?
        .trim();
    let Some((size_raw, kind_raw)) = text.split_once(':') else {
        return Err(Error::internal("malformed `stat` output from sandbox"));
    };
    if !matches!(kind_raw, "regular file" | "regular empty file") {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "sandbox path {} is `{kind_raw}`, not a regular file",
                phrase::quote(remote_path)
            ),
        ));
    }
    let size: u64 = size_raw
        .parse()
        .map_err(|_| Error::internal("invalid byte size in sandbox `stat` output"))?;
    if size > MAX_TRANSFER_BYTES {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "sandbox file {} is `{size}` bytes, exceeding the 512 MiB `hippius sandbox cp` limit",
                phrase::quote(remote_path)
            ),
        ));
    }
    Ok(size)
}

fn open_part_file(local_dst: &Path) -> Result<(File, File, String, &std::ffi::OsStr)> {
    let name = phrase::quote(local_dst.display());
    let dst_file_name = local_dst.file_name().unwrap_or_default();
    let dot = Path::new(".");
    let parent = local_dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dot);
    let (dir, metadata) = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .map(File::from)
    .and_then(|dir| dir.metadata().map(|m| (dir, m)))
    .map_err(|e| {
        Error::usage(
            format!("cannot create {name}: {}", phrase::io_reason(&e)),
            "pass `<DST>` a new file in a directory that exists and no other user can write",
        )
    })?;
    files::private_dir(&metadata).map_err(|_| {
        Error::usage(
            format!("cannot create {name}: its directory is not private to the current user"),
            "pass `<DST>` a new file in a directory that exists and no other user can write",
        )
    })?;
    let nonce = hippius::new_idempotency_key()?;
    let part_name = format!(".hippius-cp-{}-{nonce}.part", std::process::id());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let part_file = rustix::fs::openat(&dir, &part_name, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(|e| map_part_io_err(local_dst, e.into()))?;
    Ok((dir, part_file, part_name, dst_file_name))
}

fn check_download_target(dst: &Path) -> Result<()> {
    const HINT: &str =
        "name a destination directory owned by the current user that no other user can write";
    let text = dst.to_string_lossy();
    if text == "-" {
        return Err(Error::usage(
            "a downloaded sandbox file is written only to a local file, never to stdout",
            "pass `<DST>` a new local file path",
        ));
    }
    if text.ends_with('/') || text.ends_with("/.") || dst.file_name().is_none() {
        return Err(Error::usage(
            "that `<DST>` path names a directory, not a file",
            "pass `<DST>` the local file path to create, such as `./output.txt`",
        ));
    }
    if std::fs::symlink_metadata(dst).is_ok() {
        return Err(Error::usage(
            format!(
                "{} already exists, and `hippius` never overwrites an existing local file",
                phrase::quote(dst.display())
            ),
            "name a new path for `<DST>`, or move the existing file away first",
        ));
    }
    let dot = Path::new(".");
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dot);
    match std::fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {
            // The private check runs either way, so both refusals share the one error below.
            let private = files::private_dir_refusal(parent, &metadata)
                .err()
                .zip(Some(HINT.to_owned()));
            match world_writable_refusal(dst, parent, metadata.permissions().mode()).or(private) {
                Some((why, hint)) => Err(Error::usage(why, hint)),
                None => Ok(()),
            }
        }
        _ => Err(Error::usage(
            format!(
                "the parent directory of {} does not exist",
                phrase::quote(dst.display())
            ),
            "create the directory first, or name a file in a directory that exists",
        )),
    }
}

/// Refuses a download into a directory every user can write, the sticky `/tmp` included, which
/// [`files::private_dir`] passes: a file copied out of a confidential sandbox does not land
/// where any local user can list it, or race its name with a file or link of their own.
/// Returns the refusal's message and hint.
fn world_writable_refusal(dst: &Path, parent: &Path, mode: u32) -> Option<(String, String)> {
    if mode & 0o002 == 0 {
        return None;
    }
    let name = dst.file_name().unwrap_or_default().to_string_lossy();
    let name = phrase::shell_word(&name);
    Some((
        format!(
            "the directory {} is writable by every user (mode {:04o}), and `hippius sandbox cp` \
             never downloads a sandbox file into one",
            phrase::quote(parent.display()),
            mode & 0o7777
        ),
        format!(
            "pass `<DST>` a path in a directory only you can write, such as `~/{name}` in your \
             home directory, or `./{name}` when the current directory is your own"
        ),
    ))
}

fn map_download_write_error(error: NewFileError) -> Error {
    match error {
        NewFileError::Create(message) => Error::usage(
            message,
            "pass `<DST>` a new file in a directory that exists and no other user can write",
        ),
        NewFileError::Write(message) => Error::internal(message),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use hippius::sandbox::{SandboxAgentClient, SandboxOwnerKey, verify_sandbox_attestation};
    use hippius::view_of;

    use super::*;
    use crate::commands::compute::app_engine::test_support::AttestedEnv;

    struct BrokenReader;

    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk read error"))
        }
    }

    struct BrokenWriter;

    impl std::io::Write for BrokenWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A part file whose writes land but whose sync fails, as a disk does that reports a delayed
    /// write error (`EIO`) only at `fsync`.
    struct UnsyncedPart(Vec<u8>);

    impl std::io::Write for UnsyncedPart {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl PartFile for UnsyncedPart {
        fn make_private_and_sync(&self) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(
                rustix::io::Errno::IO.raw_os_error(),
            ))
        }
    }

    /// [`download_verified`]'s chunked path with chunks of `chunk_bytes`, so a test can split a
    /// small file into several chunks.
    fn download_chunked(
        agent: &SandboxAgentClient<'_>,
        (sandbox_id, remote_path): (&SandboxId, &str),
        local_dst: &Path,
        chunk_bytes: usize,
    ) -> Result<Printed> {
        let size = verify_remote_regular_file(agent, sandbox_id, remote_path)?;
        download_chunks(
            agent,
            (sandbox_id, remote_path, size),
            local_dst,
            chunk_bytes,
        )
    }

    /// A client of the mock agent at `addr` (key `ak`, certificate digest `spki`), attested by
    /// `att_env` for `owner`.
    fn attested_client<'a>(
        att_env: &AttestedEnv,
        owner: &'a SandboxOwnerKey,
        (ak, spki, addr): (&SandboxOwnerKey, [u8; 32], std::net::SocketAddr),
    ) -> SandboxAgentClient<'a> {
        let vm_id = "vm-cp-1";
        let kem_pk = [0x44_u8; 32];
        let nonce = [0x55_u8; 32];
        let rd = hippius::sandbox::compute_sandbox_report_data(
            vm_id,
            &ak.public_key_bytes(),
            &spki,
            &kem_pk,
            &nonce,
        )
        .unwrap();
        let report = att_env.sign_report(rd);
        let hex_s = |b: &[u8]| -> String {
            use std::fmt::Write as _;
            b.iter().fold(String::new(), |mut s, x| {
                write!(s, "{x:02x}").unwrap();
                s
            })
        };
        let view: hippius::routes::sandboxes::SandboxView = view_of(&json!({
            "sandbox_id": "sbx_dl",
            "vm_id": vm_id,
            "status": "ready",
            "owner_ed25519_pk": owner.public_key_hex(),
            "wt0_ip": "100.64.0.10",
            "agent_endpoint": "https://100.64.0.10:8443",
            "attestation": {
                "verified": true,
                "product": "Genoa",
                "measurement": hex_s(&att_env.measurement),
                "agent_ed25519_pk": ak.public_key_hex(),
                "ratls_spki_sha256": hex_s(&spki),
                "secrets_kem_pk_b64": to_b64(&kem_pk),
                "snp_report_b64": to_b64(&report),
                "vcek_cert_b64": to_b64(&att_env.vcek_der),
                "measured_cmdline": format!(
                    "hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
                    owner.public_key_hex(),
                    hex_s(&nonce)
                ),
            }
        }));
        let ep = verify_sandbox_attestation(&view, &owner.public_key_hex(), &att_env.roots)
            .unwrap()
            .with_test_override(addr);
        SandboxAgentClient::new(ep, owner, Duration::from_secs(5))
    }

    /// Issue #155: a chunk may take `--request-timeout` plus the transfer allowance, and a chunk
    /// that runs out of time names `--request-timeout` in its hint.
    #[test]
    fn a_chunk_gets_the_transfer_allowance_and_a_timeout_hint_names_the_flag() {
        assert_eq!(
            chunk_timeout(Duration::from_secs(30)),
            Duration::from_secs(30 + CHUNK_TRANSFER_ALLOWANCE_SECS)
        );
        let late = with_timeout_hint(Error::new(Failure::Timeout, "the chunk took too long"));
        assert_eq!(late.code(), Code::Timeout);
        assert!(
            late.hint()
                .unwrap()
                .contains("pass a larger `--request-timeout`")
        );
        let refused = with_timeout_hint(Error::new(Failure::Validation, "refused"));
        assert_eq!(refused.hint(), None);
        // After the first chunk, the hint is kept and the side effects are partial.
        let partial = after_chunks(late, 1);
        assert!(matches!(partial.side_effects(), SideEffects::Partial));
        assert!(partial.hint().unwrap().contains("--request-timeout"));
    }

    #[test]
    fn endpoint_parser_distinguishes_local_and_remote_paths() {
        assert_eq!(UPLOAD_CHUNK_BYTES, 12_582_912);
        assert_eq!(
            parse_endpoint("./local:colon.txt", "`<SRC>`").unwrap(),
            Endpoint::Local(PathBuf::from("./local:colon.txt"))
        );
        assert_eq!(
            parse_endpoint("../up:colon.txt", "`<SRC>`").unwrap(),
            Endpoint::Local(PathBuf::from("../up:colon.txt"))
        );
        assert_eq!(
            parse_endpoint("/abs/local:colon.txt", "`<SRC>`").unwrap(),
            Endpoint::Local(PathBuf::from("/abs/local:colon.txt"))
        );
        assert_eq!(
            parse_endpoint("plain/local.txt", "`<SRC>`").unwrap(),
            Endpoint::Local(PathBuf::from("plain/local.txt"))
        );

        let remote = parse_endpoint("sbx_123:///workspace/./app.py", "`<DST>`").unwrap();
        assert!(matches!(
            &remote,
            Endpoint::Remote { sandbox_id, path }
                if sandbox_id.as_str() == "sbx_123" && path == "/workspace/app.py"
        ));

        for bad in [
            "",
            "sbx.bad:/workspace/a",
            "sbx_123:relative/path",
            "sbx_123: /workspace/a",
            "sbx_123:/workspace/../etc/passwd",
        ] {
            assert_eq!(
                parse_endpoint(bad, "`<SRC>`").unwrap_err().code(),
                Code::Usage,
                "{bad}"
            );
        }
    }

    #[test]
    fn chunk_error_too_large_detector_and_stat_parser_cover_every_branch() {
        let input = Input {
            path: Path::new("broken.bin"),
            flag: "<SRC>",
            what: "file to upload",
        };
        let err = read_chunk(&input, &mut BrokenReader, 128).unwrap_err();
        assert_eq!(err.code(), Code::Usage);
        assert!(err.message().contains("disk read error"));

        let mid_read = after_chunks(read_chunk(&input, &mut BrokenReader, 128).unwrap_err(), 1);
        assert_eq!(mid_read.code(), Code::Internal);
        assert!(matches!(mid_read.side_effects(), SideEffects::Partial));

        let first = after_chunks(Error::new(Failure::Unavailable, "down"), 0);
        assert!(matches!(first.side_effects(), SideEffects::None));

        let mid_net = after_chunks(Error::new(Failure::Unavailable, "down"), 1);
        assert!(matches!(mid_net.side_effects(), SideEffects::Partial));

        let create_err = map_download_write_error(NewFileError::Create("exists".to_owned()));
        assert_eq!(create_err.code(), Code::Usage);
        let write_err = map_download_write_error(NewFileError::Write("full".to_owned()));
        assert_eq!(write_err.code(), Code::Internal);

        assert!(check_upload_size(&input, 100, 0, 100).is_ok());
        assert_eq!(
            check_upload_size(&input, 101, 0, 100).unwrap_err().code(),
            Code::Usage
        );
        let after_first = check_upload_size(&input, 101, 1, 100).unwrap_err();
        assert_eq!(after_first.code(), Code::Internal);
        assert!(matches!(after_first.side_effects(), SideEffects::Partial));

        // is_file_too_large_error variants
        assert!(!is_file_too_large_error(&Error::new(
            Failure::NotFound,
            "too_large"
        )));
        assert!(is_file_too_large_error(
            &Error::new(Failure::Validation, "err").with_details(json!({"code": "too_large"}))
        ));
        assert!(is_file_too_large_error(
            &Error::new(Failure::Validation, "err").with_details(json!({"error": "too_large"}))
        ));
        assert_eq!(
            write_part_chunk(&mut BrokenWriter, b"x", Path::new("out.bin"))
                .unwrap_err()
                .code(),
            Code::Internal
        );
        std::io::Write::flush(&mut BrokenWriter).unwrap();
        // The agent's words are not read: only its status or its body's slug decide (an agent
        // `413` sets the status; the mock agent of `commands::sandbox::tests` answers one).
        assert!(!is_file_too_large_error(&Error::new(
            Failure::Validation,
            "sandbox agent answered HTTP `413`: file exceeds max_bytes"
        )));
        assert!(!is_file_too_large_error(
            &Error::new(Failure::Validation, "err").with_details(json!({"code": "other"}))
        ));
        assert!(!is_file_too_large_error(&Error::new(
            Failure::Validation,
            "bad path"
        )));

        // parse_stat_output branches
        assert_eq!(
            parse_stat_output(b"1024:regular file\n", "/workspace/a").unwrap(),
            1024
        );
        assert_eq!(
            parse_stat_output(b"0:regular empty file\n", "/workspace/e").unwrap(),
            0
        );
        assert!(parse_stat_output(b"\xff", "/workspace/a").is_err());
        assert!(parse_stat_output(b"bad", "/workspace/a").is_err());
        assert!(parse_stat_output(b"10:777:symbolic link\n", "/workspace/a").is_err());
        assert!(parse_stat_output(b"nope:regular file\n", "/workspace/a").is_err());
        assert!(
            parse_stat_output(
                format!("{}:regular file\n", MAX_TRANSFER_BYTES + 1).as_bytes(),
                "/workspace/a"
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises multi-chunk dd download happy path, mode bits, and symlink/size/cleanup refusals"
    )]
    fn chunked_download_streams_blocks_atomically_and_cleans_up_on_every_error() {
        let att_env = AttestedEnv::new("cp-chunked-dl");
        let dir = std::env::temp_dir().join(format!("hippius-cp-dl-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        let owner = SandboxOwnerKey::generate().unwrap();
        let agent_key = SandboxOwnerKey::generate().unwrap();
        let payload = b"0123456789abcdefXYZ".to_vec();
        let payload_srv = payload.clone();

        let step = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let step_srv = std::sync::Arc::clone(&step);
        let (agent_addr, agent_spki, handle) = hippius::sandbox::test_support::spawn_mock_agent(
            &agent_key,
            13,
            move |_first_line, body| {
                let n = step_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req: Value = serde_json::from_slice(body).unwrap();
                let cmd = req["cmd"].as_str().unwrap_or_default();
                let (code, out): (i64, Vec<u8>) = match (n, cmd) {
                    // Happy 3-chunk download (0..=4) and linkat collision onto existing `dst_ok` (10..=12)
                    (0 | 10, "realpath") => (0, b"/workspace/big.bin\n".to_vec()),
                    (1, "stat") => (
                        0,
                        format!("{}:regular file\n", payload_srv.len()).into_bytes(),
                    ),
                    (2, "dd") => (0, payload_srv[0..8].to_vec()),
                    (3, "dd") => (0, payload_srv[8..16].to_vec()),
                    // The file grew since `stat`: the extra bytes are not copied.
                    (4, "dd") => (0, [&payload_srv[16..19], b"grown".as_slice()].concat()),
                    (5, "realpath") | (8, "stat") => (1, Vec::new()),
                    (6, "realpath") => (0, b"/etc/passwd\n".to_vec()),
                    (7, "realpath") => (0, b"/home/sandbox/f.bin\n".to_vec()),
                    (11, "stat") => (0, b"1:regular file\n".to_vec()),
                    _ => (0, b"x".to_vec()),
                };
                let l1 = format!(
                    "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                    to_b64(&out)
                );
                let l2 = format!(
                    "{{\"type\":\"done\",\"exit_code\":{code},\"timed_out\":false,\"duration_ms\":1}}\n"
                );
                let ndjson = format!("{l1}{l2}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ndjson}",
                    ndjson.len()
                )
            },
        );
        // Spawn a third mock agent returning HTTP 500 on realpath, stat, and dd (covers ? branches!)
        let agent_key3 = SandboxOwnerKey::generate().unwrap();
        let seq3 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seq3_srv = std::sync::Arc::clone(&seq3);
        let (agent_addr3, agent_spki3, handle3) = hippius::sandbox::test_support::spawn_mock_agent(
            &agent_key3,
            6,
            move |_first_line, _body| {
                let idx = seq3_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // 0: realpath 500; 1..=2: realpath 200, stat 500; 3..=5: realpath 200, stat 200, dd 500
                let out: Option<&[u8]> = match idx {
                    1 | 3 => Some(b"/tmp/e500.bin\n"),
                    4 => Some(b"4:regular file\n"),
                    _ => None,
                };
                if let Some(bytes) = out {
                    let l1 = format!(
                        "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                        to_b64(bytes)
                    );
                    let l2 = "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":1}\n";
                    let ndjson = format!("{l1}{l2}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ndjson}",
                        ndjson.len()
                    )
                } else {
                    let body = r#"{"error":"exec 500"}"#;
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
            },
        );
        let agent_key2 = SandboxOwnerKey::generate().unwrap();
        let (agent_addr2, agent_spki2, handle2) = hippius::sandbox::test_support::spawn_mock_agent(
            &agent_key2,
            3,
            move |_first_line, body| {
                let req: Value = serde_json::from_slice(body).unwrap();
                let cmd = req["cmd"].as_str().unwrap_or_default();
                let out: Vec<u8> = match cmd {
                    "realpath" => b"/tmp/short.bin\n".to_vec(),
                    "stat" => b"10:regular file\n".to_vec(),
                    _ => b"short".to_vec(),
                };
                let l1 = format!(
                    "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                    to_b64(&out)
                );
                let l2 =
                    "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":1}\n";
                let ndjson = format!("{l1}{l2}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ndjson}",
                    ndjson.len()
                )
            },
        );

        // A fourth answers one `dd` chunk, for a part file whose sync fails.
        let agent_key4 = SandboxOwnerKey::generate().unwrap();
        let (agent_addr4, agent_spki4, handle4) = hippius::sandbox::test_support::spawn_mock_agent(
            &agent_key4,
            1,
            move |_first_line, _body| {
                let l1 = format!(
                    "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                    to_b64(b"8 bytes!")
                );
                let l2 =
                    "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":1}\n";
                let ndjson = format!("{l1}{l2}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ndjson}",
                    ndjson.len()
                )
            },
        );

        let mk_client = |ak: &SandboxOwnerKey, spki: [u8; 32], addr: std::net::SocketAddr| {
            attested_client(&att_env, &owner, (ak, spki, addr))
        };

        let client = mk_client(&agent_key, agent_spki, agent_addr);
        let id = SandboxId::parse("sbx_dl").unwrap();

        // Unconfined root `/workspace` (directory root, no trailing file) rejected immediately
        assert_eq!(
            download_chunked(&client, (&id, "/workspace"), &dir.join("bad0"), 8)
                .unwrap_err()
                .code(),
            Code::Validation
        );

        // Happy 3-chunk download with 0755 -> 0700 mode
        let dst_ok = dir.join("big.bin");
        let printed = download_chunked(&client, (&id, "/workspace/big.bin"), &dst_ok, 8).unwrap();
        assert!(
            matches!(&printed, Printed::Document(doc) if doc["bytes"] == 19 && doc["chunks"] == 3)
        );
        assert_eq!(std::fs::read(&dst_ok).unwrap(), payload);
        assert_eq!(
            std::fs::metadata(&dst_ok).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Negative cases: realpath fail, symlink escape, stat fail, and linkat EEXIST on dst_ok!
        assert_eq!(
            download_chunked(&client, (&id, "/workspace/missing"), &dir.join("m1"), 8)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            download_chunked(&client, (&id, "/workspace/link"), &dir.join("m2"), 8)
                .unwrap_err()
                .code(),
            Code::Validation
        );
        assert_eq!(
            download_chunked(&client, (&id, "/home/sandbox/f.bin"), &dir.join("m3"), 8)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        // Slot 9: realpath mismatch
        assert_eq!(
            download_chunked(&client, (&id, "/tmp/other.bin"), &dir.join("m4"), 8)
                .unwrap_err()
                .code(),
            Code::Validation
        );
        // Slots 10..=12: linkat refuses overwriting already-existing `dst_ok`!
        assert_eq!(
            download_chunked(&client, (&id, "/workspace/big.bin"), &dst_ok, 8)
                .unwrap_err()
                .code(),
            Code::Usage
        );
        handle.join().unwrap();

        // dd short read triggers PartFileCleanup and leaves no `.part` or destination file behind!
        let client2 = mk_client(&agent_key2, agent_spki2, agent_addr2);
        let dst_fail = dir.join("short_out.bin");
        assert_eq!(
            download_chunked(&client2, (&id, "/tmp/short.bin"), &dst_fail, 12 * 1_048_576)
                .unwrap_err()
                .code(),
            Code::Validation
        );
        assert!(!dst_fail.exists());
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(entries.is_empty(), "{entries:?}");
        handle2.join().unwrap();

        let client3 = mk_client(&agent_key3, agent_spki3, agent_addr3);
        for k in 0..3 {
            assert_eq!(
                download_chunked(
                    &client3,
                    (&id, "/tmp/e500.bin"),
                    &dir.join(format!("e500_{k}.bin")),
                    8
                )
                .unwrap_err()
                .code(),
                Code::Internal
            );
        }
        handle3.join().unwrap();

        // Every chunk written, a sync that fails is an error, not a download (#268).
        let client4 = mk_client(&agent_key4, agent_spki4, agent_addr4);
        let mut part = UnsyncedPart(Vec::new());
        let unsynced = copy_chunks(
            &client4,
            (&id, "/workspace/eight.bin", 8),
            (&mut part, Path::new("eight.bin")),
            8,
        )
        .unwrap_err();
        assert_eq!(part.0, b"8 bytes!");
        std::io::Write::flush(&mut part).unwrap();
        assert_eq!(unsynced.code(), Code::Internal);
        let msg = unsynced.message();
        assert!(
            msg.starts_with("cannot write `eight.bin`") && msg.contains("Input/output error"),
            "{msg}"
        );
        handle4.join().unwrap();

        // open_part_file missing parent, world-writable parent, and read-only parent errors
        assert_eq!(
            open_part_file(&dir.join("nonexistent_sub/a.bin"))
                .unwrap_err()
                .code(),
            Code::Usage
        );
        let world_sub = dir.join("world_sub");
        std::fs::create_dir(&world_sub).unwrap();
        std::fs::set_permissions(&world_sub, Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            open_part_file(&world_sub.join("a.bin")).unwrap_err().code(),
            Code::Usage
        );
        let ro_sub = dir.join("ro_sub");
        std::fs::create_dir(&ro_sub).unwrap();
        std::fs::set_permissions(&ro_sub, Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            open_part_file(&ro_sub.join("a.bin")).unwrap_err().code(),
            Code::Internal
        );
        std::fs::set_permissions(&ro_sub, Permissions::from_mode(0o700)).unwrap();

        drop(std::fs::remove_dir_all(&dir));
    }

    /// hippius-cli#240: a download into a directory every user can write is refused, the sticky
    /// `/tmp` mode included, and the refusal names the mode and a safe path.
    #[test]
    fn download_target_in_a_world_writable_directory_is_refused_even_when_sticky() {
        let dir = std::env::temp_dir().join(format!("hippius-cp-world-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        for (mode, shown) in [(0o777, "mode 0777"), (0o1777, "mode 1777")] {
            let open = dir.join(format!("open-{mode:o}"));
            std::fs::create_dir(&open).unwrap();
            std::fs::set_permissions(&open, Permissions::from_mode(mode)).unwrap();
            let err = check_download_target(&open.join("out.bin")).unwrap_err();
            assert_eq!(err.code(), Code::Usage);
            assert!(err.message().contains(shown), "{}", err.message());
            assert!(err.message().contains("writable by every user"));
            assert_eq!(
                err.hint(),
                Some(
                    "pass `<DST>` a path in a directory only you can write, such as `~/out.bin` \
                     in your home directory, or `./out.bin` when the current directory is your \
                     own"
                )
            );
        }

        // A private directory still passes, and a name that needs quoting is quoted in the hint.
        assert!(check_download_target(&dir.join("out.bin")).is_ok());
        let err =
            world_writable_refusal(Path::new("/tmp/a b"), Path::new("/tmp"), 0o41777).unwrap();
        assert!(err.1.contains("`~/'a b'`"));

        drop(std::fs::remove_dir_all(&dir));
    }

    /// The mock agent of the part-file upload test: it records each request body in `seen` and
    /// answers by its index.
    fn spawn_part_upload_agent(
        agent_key: &SandboxOwnerKey,
        seen: &std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
    ) -> (std::net::SocketAddr, [u8; 32], std::thread::JoinHandle<()>) {
        let seen_srv = std::sync::Arc::clone(seen);
        // 0..=2: write, write, mv; 3..=6: write, write, `mv` exit 1, rm; 7..=10: write, write,
        // `mv` HTTP 500, rm; 11..=13: write, write HTTP 500, rm; 14: one write; 15..=16: write,
        // then a local read fails, rm; 17..=20: write, write, `mv` times out, rm; 21..=24: write,
        // write, `mv` exit 1 with no stderr, rm.
        hippius::sandbox::test_support::spawn_mock_agent(agent_key, 25, move |line, body| {
            let mut seen = seen_srv.lock().unwrap();
            let n = seen.len();
            seen.push(serde_json::from_slice(body).unwrap());
            let (status, kind, answer) = match n {
                9 | 12 => (
                    "500 Internal Server Error",
                    "json",
                    r#"{"error":"boom"}"#.to_owned(),
                ),
                19 => (
                    "200 OK",
                    "x-ndjson",
                    "{\"type\":\"done\",\"exit_code\":null,\"timed_out\":true,\"duration_ms\":1}\n"
                        .to_owned(),
                ),
                23 => (
                    "200 OK",
                    "x-ndjson",
                    "{\"type\":\"done\",\"exit_code\":1,\"timed_out\":false,\"duration_ms\":1}\n"
                        .to_owned(),
                ),
                _ if line.starts_with("POST /v1/exec ") => {
                    // Only the `mv` at 5 fails here; its stderr is the one read.
                    let code = i32::from(n == 5);
                    let stderr = to_b64(b"mv: cannot overwrite directory\n");
                    let answer = format!(
                        "{{\"type\":\"stderr\",\"data_b64\":\"{stderr}\"}}\n{{\"type\":\"done\",\"exit_code\":{code},\"timed_out\":false,\"duration_ms\":1}}\n"
                    );
                    ("200 OK", "x-ndjson", answer)
                }
                _ => ("200 OK", "json", r#"{"ok":true}"#.to_owned()),
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/{kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
        })
    }

    /// An upload of more than one chunk (#268) writes a part file beside the destination
    /// and renames it over it with `mv -f -T`; a failed chunk or rename removes the part file and
    /// never writes the destination. An upload under one chunk writes the destination directly.
    #[test]
    fn a_chunked_upload_lands_through_a_part_file_renamed_over_the_destination() {
        let att_env = AttestedEnv::new("cp-part-upload");
        let owner = SandboxOwnerKey::generate().unwrap();
        let agent_key = SandboxOwnerKey::generate().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let (addr, spki, handle) = spawn_part_upload_agent(&agent_key, &seen);
        let client = attested_client(&att_env, &owner, (&agent_key, spki, addr));
        let id = SandboxId::parse("sbx_dl").unwrap();
        let input = Input {
            path: Path::new("six.bin"),
            flag: "<SRC>",
            what: "file to upload",
        };
        let dst = "/workspace/d/six.bin";
        let upload = |bytes: &[u8]| {
            send_upload_chunks_with_size(
                &client,
                (&input, &mut &*bytes),
                (&id, dst, Some("0640")),
                4,
            )
        };

        assert!(matches!(
            upload(b"sixsix").unwrap(),
            Printed::Document(doc) if doc["bytes"] == json!(6) && doc["chunks"] == json!(2)
        ));
        let refused = upload(b"sixsix").unwrap_err();
        assert_eq!(refused.code(), Code::Internal);
        assert!(matches!(refused.side_effects(), SideEffects::Partial));
        let rename_failed =
            "cannot rename the uploaded part file over `/workspace/d/six.bin` in the sandbox: ";
        assert_eq!(
            refused.message(),
            format!("{rename_failed}mv: cannot overwrite directory")
        );
        for _ in ["mv answers 500", "second write answers 500"] {
            let failed = upload(b"sixsix").unwrap_err();
            assert!(matches!(failed.side_effects(), SideEffects::Partial));
        }
        assert!(matches!(
            upload(b"abc").unwrap(),
            Printed::Document(doc) if doc["chunks"] == json!(1)
        ));
        let mut unreadable = b"sixs".chain(BrokenReader);
        let unread =
            send_upload_chunks_with_size(&client, (&input, &mut unreadable), (&id, dst, None), 4)
                .unwrap_err();
        assert!(matches!(unread.side_effects(), SideEffects::Partial));
        for why in ["`mv` timed out", "`mv` failed and wrote nothing on stderr"] {
            let failed = upload(b"sixsix").unwrap_err();
            assert_eq!(failed.message(), format!("{rename_failed}{why}"));
            assert!(matches!(failed.side_effects(), SideEffects::Partial));
        }
        handle.join().unwrap();

        let seen = seen.lock().unwrap();
        let mut parts = Vec::new();
        for (first, mv, rm) in [
            (0, Some(2), None),
            (3, Some(5), Some(6)),
            (7, Some(9), Some(10)),
            (11, None, Some(13)),
            (17, Some(19), Some(20)),
            (21, Some(23), Some(24)),
        ] {
            let part = seen[first]["path"].as_str().unwrap().to_owned();
            assert!(
                part.starts_with("/workspace/d/.hippius-cp-")
                    && Path::new(&part).extension() == Some("part".as_ref()),
                "{part}"
            );
            assert_eq!(seen[first]["mode"], json!("0640"));
            assert_eq!(seen[first]["append"], json!(false));
            assert_eq!(seen[first + 1]["path"], json!(part));
            assert_eq!(seen[first + 1]["append"], json!(true));
            if let Some(mv) = mv {
                assert_eq!(seen[mv]["cmd"], json!("mv"));
                assert_eq!(seen[mv]["args"], json!(["-f", "-T", "--", part, dst]));
            }
            if let Some(rm) = rm {
                assert_eq!(seen[rm]["cmd"], json!("rm"));
                assert_eq!(seen[rm]["args"], json!(["-f", "--", part]));
            }
            parts.push(part);
        }
        parts.sort();
        parts.dedup();
        assert_eq!(parts.len(), 6, "every upload has its own part file");
        assert_eq!(seen[14]["path"], json!(dst));
        assert_eq!(seen[16]["args"], json!(["-f", "--", seen[15]["path"]]));
        assert_eq!(seen.len(), 25);
    }
}
