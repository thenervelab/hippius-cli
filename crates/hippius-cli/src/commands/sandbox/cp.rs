//! `hipc sandbox cp`: chunked file upload (`POST /v1/files/write`, `append=false` then
//! `append=true`) and file download (`POST /v1/files/read`) end-to-end encrypted between the local
//! machine and a ready confidential sandbox over TLS 1.3 mTLS (via the zero-install L4 byte tunnel
//! by default, or `https://<wt0_ip>:8443` with `--direct`).

use std::io::Read;
use std::path::{Path, PathBuf};

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::sandbox::{AgentFileWriteRequest, SandboxAgentClient};
use hippius::{Error, Result, SideEffects, phrase};
use serde_json::json;

use super::{AgentConnect, AgentOptions, AgentStep, connect_verified_agent};
use crate::cli::sandbox::guest_path;
use crate::cli::{SandboxCp, SandboxId};
use crate::commands::files::{self, NewFileError};
use crate::commands::{Input, Printed};
use crate::context::Context;

/// Maximum raw bytes sent per `POST /v1/files/write` JSON chunk (`1 MiB`).
pub(super) const UPLOAD_CHUNK_BYTES: usize = 1_048_576;

/// Maximum total local file size accepted by `hipc sandbox cp` (`512 MiB`).
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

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
        (Endpoint::Local(local_src), Endpoint::Remote { sandbox_id, path }) => upload(
            ctx,
            &local_src,
            (&sandbox_id, &path),
            (
                args.mode.as_deref(),
                args.owner_key_file.as_deref(),
                args.direct,
            ),
            connect,
        ),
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
            "name a sandbox path on one side, such as `hipc sandbox cp file.txt \
             sbx_123:/workspace/file.txt`",
        )),
        (Endpoint::Remote { .. }, Endpoint::Remote { .. }) => Err(Error::usage(
            "both `<SRC>` and `<DST>` name a sandbox path, and `hipc sandbox cp` copies between \
             a local file and one sandbox",
            "make either `<SRC>` or `<DST>` a local file path",
        )),
    }
}

/// Classifies `raw` as either a local filesystem path or `<sandbox_id>:/abs/path`.
///
/// An argument starting with `/`, `./`, or `../`, or one whose part before `:` contains a `/`, is
/// always a local path (so `/tmp/a:b` and `./a:b` stay local). Otherwise `prefix:rest` is parsed
/// as `<sandbox_id>:<guest_abs_path>`.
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
                "run `hipc sandbox list` to see the account's sandbox ids, or prefix a local file \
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
    let mut file = input.open_regular_file()?;
    let initial_len = file.metadata().map_or(0, |m| m.len());
    check_upload_size(&input, initial_len, 0, MAX_UPLOAD_BYTES)?;
    let opts = AgentOptions {
        owner_key_file,
        direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, sandbox_id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    send_upload_chunks(&agent, (&input, &mut file), (sandbox_id, remote_path, mode))
}

pub(super) fn send_upload_chunks(
    agent: &SandboxAgentClient<'_>,
    (input, reader): (&Input<'_>, &mut dyn Read),
    (sandbox_id, remote_path, mode): (&SandboxId, &str, Option<&str>),
) -> Result<Printed> {
    let mut offset = 0_u64;
    let mut chunks = 0_u64;
    loop {
        let chunk = read_chunk(input, reader, UPLOAD_CHUNK_BYTES)
            .map_err(|err| after_chunks(err, chunks))?;
        if chunks > 0 && chunk.is_empty() {
            break;
        }
        let chunk_len = chunk.len();
        let next_offset = offset.saturating_add(chunk_len as u64);
        check_upload_size(input, next_offset, chunks, MAX_UPLOAD_BYTES)?;
        let append = chunks > 0;
        let chunk_mode = if append { None } else { mode };
        let content_b64 = to_b64(&chunk);
        let req = AgentFileWriteRequest {
            path: remote_path,
            content_b64: &content_b64,
            mode: chunk_mode,
            append,
        };
        let _answer = agent
            .file_write(&req)
            .map_err(|err| after_chunks(err, chunks))?;
        offset = next_offset;
        chunks += 1;
        if chunk_len < UPLOAD_CHUNK_BYTES {
            break;
        }
    }
    Ok(Printed::Document(json!({
        "direction": "upload",
        "sandbox_id": sandbox_id.as_str(),
        "local_path": input.path.to_string_lossy(),
        "remote_path": remote_path,
        "bytes": offset,
        "chunks": chunks,
    })))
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
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, sandbox_id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let bytes = agent.file_read(remote_path, None)?;
    files::write_new(local_dst, &bytes).map_err(map_download_write_error)?;
    Ok(Printed::Document(json!({
        "direction": "download",
        "sandbox_id": sandbox_id.as_str(),
        "remote_path": remote_path,
        "local_path": local_dst.to_string_lossy(),
        "bytes": bytes.len(),
    })))
}

fn check_download_target(dst: &Path) -> Result<()> {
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
                "{} already exists, and `hipc` never overwrites an existing local file",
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
            if let Err(why) = files::private_dir_refusal(parent, &metadata) {
                return Err(Error::usage(
                    why,
                    "name a destination directory owned by the current user that no other user \
                     can write",
                ));
            }
            Ok(())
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

    use hippius::{Code, Failure};

    use super::*;

    struct BrokenReader;

    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk read error"))
        }
    }

    #[test]
    fn endpoint_parser_distinguishes_local_and_remote_paths() {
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
    fn chunk_error_and_download_error_helpers_cover_every_branch() {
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
    }
}
