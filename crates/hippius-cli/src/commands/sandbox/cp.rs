//! `hipc sandbox cp`: chunked file upload (`<= 1.5 MiB` per `PUT`, `append=false` then
//! `append=true`) and raw-byte file download (`GET`) between the local machine and a ready
//! confidential sandbox.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hippius::routes::sandboxes;
use hippius::{Client, Code, Error, Request, Result, SideEffects, phrase};
use serde_json::json;

use super::{SANDBOX_LIST_COMMAND, map_result};
use crate::cli::sandbox::guest_path;
use crate::cli::{SandboxCp, SandboxId};
use crate::commands::files::{self, NewFileError};
use crate::commands::{Input, Printed, poll, with_query};
use crate::context::{Context, Gate, Step};

/// Maximum bytes sent per `PUT .../files/` request (`1.5 MiB` = `1_572_864` bytes), safely
/// below the API's `2 MiB` (`2_097_152` bytes) per-chunk ceiling.
pub(super) const UPLOAD_CHUNK_BYTES: usize = 1_572_864;

/// Maximum total local file size accepted by `hipc sandbox cp` (`512 MiB`).
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum `Retry-After` delay accepted per chunk on a `429` before failing immediately (`65s`).
const MAX_CHUNK_RETRY_AFTER_MS: u64 = 65_000;

/// Bounded per-chunk backoff schedule (seconds) when a `429` arrives without `Retry-After`; totals
/// `75s`, spanning the sandbox API's 60-second rate-limit window (`180` RPCs/min, so uploads over
/// `270 MiB` cross at least one window).
const CHUNK_RATE_LIMIT_BACKOFF_SECS: [u64; 8] = [1, 2, 4, 8, 15, 15, 15, 15];

#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    Local(PathBuf),
    Remote { sandbox_id: SandboxId, path: String },
}

pub(super) fn run(ctx: &Context<'_>, args: &SandboxCp) -> Result<Printed> {
    let src = parse_endpoint(&args.src, "`<SRC>`")?;
    let dst = parse_endpoint(&args.dst, "`<DST>`")?;
    match (src, dst) {
        (Endpoint::Local(local_src), Endpoint::Remote { sandbox_id, path }) => {
            upload(ctx, &local_src, (&sandbox_id, &path), args.mode.as_deref())
        }
        (Endpoint::Remote { sandbox_id, path }, Endpoint::Local(local_dst)) => {
            if args.mode.is_some() {
                return Err(Error::usage(
                    "`--mode` sets permissions on an uploaded sandbox file, and cannot be used \
                     when downloading to a local path",
                    "omit `--mode` when `<SRC>` is a sandbox path",
                ));
            }
            download(ctx, (&sandbox_id, &path), &local_dst)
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
    mode: Option<&str>,
) -> Result<Printed> {
    let input = Input {
        path: local_src,
        flag: "<SRC>",
        what: "file to upload",
    };
    let mut file = input.open_regular_file()?;
    let initial_len = file.metadata().map_or(0, |m| m.len());
    check_upload_size(&input, initial_len, 0, MAX_UPLOAD_BYTES)?;
    let filename = local_src
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let client = ctx.load_authed_client()?;
    if ctx.dry_run() {
        return dry_run_upload(
            ctx,
            &client,
            (&input, &mut file, &filename),
            (sandbox_id, remote_path, mode),
        );
    }
    send_upload_chunks(
        ctx,
        &client,
        (&input, &mut file, &filename),
        (sandbox_id, remote_path, mode),
    )
}

fn dry_run_upload(
    ctx: &Context<'_>,
    client: &Client,
    (input, reader, filename): (&Input<'_>, &mut dyn Read, &str),
    (sandbox_id, remote_path, mode): (&SandboxId, &str, Option<&str>),
) -> Result<Printed> {
    let mut requests = Vec::new();
    let mut offset = 0_u64;
    loop {
        let chunk = read_chunk(input, reader, UPLOAD_CHUNK_BYTES)?;
        if offset > 0 && chunk.is_empty() {
            break;
        }
        let chunk_len = chunk.len();
        let next_offset = offset.saturating_add(chunk_len as u64);
        check_upload_size(input, next_offset, 0, MAX_UPLOAD_BYTES)?;
        let append = offset > 0;
        let chunk_mode = if append { None } else { mode };
        requests.push(build_put_request(
            (sandbox_id, remote_path),
            (append, chunk_mode),
            (filename, offset, Vec::new(), chunk_len),
        ));
        offset = next_offset;
        if chunk_len < UPLOAD_CHUNK_BYTES {
            break;
        }
    }
    let refs: Vec<&Request> = requests.iter().collect();
    ctx.dry_run_of(client, &refs).map(Printed::from)
}

fn send_upload_chunks(
    ctx: &Context<'_>,
    client: &Client,
    (input, reader, filename): (&Input<'_>, &mut dyn Read, &str),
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
        let request = build_put_request(
            (sandbox_id, remote_path),
            (append, chunk_mode),
            (filename, offset, chunk, chunk_len),
        );
        let response = send_chunk_checked(ctx, client, &request, chunks)?;
        let _verified = verify_chunk_response(&response, chunks)?;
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

/// Sends one `PUT .../files/` chunk, retrying `429 Too Many Requests` across the sandbox RPC rate
/// window. Retrying a `429` is safe even on `append=true` because the rate limiter rejects the
/// request before reading the body or forwarding the chunk to the sandbox agent; `5xx` and
/// transport errors are never retried.
fn send_chunk_checked(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    chunks_sent: u64,
) -> Result<hippius::Response> {
    let mut attempt = 0_u32;
    loop {
        match map_result(ctx, ctx.send(client, request)) {
            Ok(response) => return Ok(response),
            Err(err) if err.code() == Code::RateLimited => {
                let Some(pause) = chunk_429_pause(
                    attempt,
                    err.retry_after_ms(),
                    err.retry_after_exceeds_limit(),
                ) else {
                    return Err(after_chunks(err, chunks_sent));
                };
                attempt += 1;
                std::thread::sleep(pause);
            }
            Err(err) => return Err(after_chunks(err, chunks_sent)),
        }
    }
}

fn chunk_429_pause(
    attempt: u32,
    retry_after_ms: Option<u64>,
    exceeds_limit: bool,
) -> Option<Duration> {
    if exceeds_limit {
        return None;
    }
    let idx = usize::try_from(attempt).ok()?;
    let fallback_secs = *CHUNK_RATE_LIMIT_BACKOFF_SECS.get(idx)?;
    match retry_after_ms {
        Some(ms) if ms > MAX_CHUNK_RETRY_AFTER_MS => None,
        Some(ms) => Some(poll::paced(Duration::from_millis(ms.max(1)))),
        None => Some(poll::paced(Duration::from_secs(fallback_secs))),
    }
}

fn verify_chunk_response(
    response: &hippius::Response,
    chunks_sent: u64,
) -> Result<serde_json::Value> {
    match response.document() {
        Ok(doc) => Ok(doc),
        Err(err) => Err(after_chunks(err, chunks_sent)),
    }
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

fn build_put_request(
    (sandbox_id, remote_path): (&SandboxId, &str),
    (append, mode): (bool, Option<&str>),
    (filename, offset, bytes, chunk_len): (&str, u64, Vec<u8>, usize),
) -> Request {
    let append_str = if append { "true" } else { "false" };
    let shown = json!({
        "filename": filename,
        "offset": offset,
        "bytes": chunk_len,
    });
    let base = Request::to(&sandboxes::SANDBOX_FILE_WRITE, [&sandbox_id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!(
            "upload {} ({chunk_len} bytes, append `{append_str}`) to {} in the sandbox `{sandbox_id}`",
            phrase::quote(filename),
            phrase::quote(remote_path)
        ));
    with_query(
        base,
        &[
            ("path", Some(remote_path)),
            ("append", Some(append_str)),
            ("mode", mode),
            ("mkdirs", Some("true")),
        ],
    )
    .octet_stream(bytes, shown)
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
) -> Result<Printed> {
    check_download_target(local_dst)?;
    let client = ctx.load_authed_client()?;
    let request = Request::to(&sandboxes::SANDBOX_FILES, [&sandbox_id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .accept("*/*")
        .query("path", remote_path)
        .about(format!(
            "download {} from the sandbox `{sandbox_id}`",
            phrase::quote(remote_path)
        ));
    let response = match map_result(ctx, ctx.call(&client, &request, Gate::Open))? {
        Step::DryRun(doc) => return Ok(doc.into()),
        Step::Sent(response) => response,
    };
    let bytes = response.bytes();
    files::write_new(local_dst, bytes).map_err(map_download_write_error)?;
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

    use hippius::Failure;

    use super::*;

    struct BrokenReader;

    struct FailOnSecondChunkReader {
        remaining_first: usize,
    }

    impl Read for FailOnSecondChunkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.remaining_first == 0 {
                return Err(io::Error::other("mid-upload disk read error"));
            }
            let take = buf.len().min(self.remaining_first);
            buf[..take].fill(0x41);
            self.remaining_first -= take;
            Ok(take)
        }
    }

    #[test]
    fn mid_upload_local_read_failure_reports_partial_side_effects() {
        use clap::Parser as _;
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::with_capacity(UPLOAD_CHUNK_BYTES + 1024);
            let mut req_buf = [0_u8; 16 * 1024];
            let mut target_total = None;
            while target_total.is_none_or(|want| received.len() < want) {
                let n = stream.read(&mut req_buf).unwrap();
                received.extend_from_slice(&req_buf[..n]);
                if target_total.is_none()
                    && let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    target_total = Some(pos + 4 + UPLOAD_CHUNK_BYTES);
                }
            }
            let body = r#"{"ok":true,"size":1572864,"append":false}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let api_url = format!("http://{addr}");
        let cli =
            crate::cli::Cli::try_parse_from(["hipc", "--api-url", &api_url, "version"]).unwrap();
        let terminal = crate::output::Terminal::detect();
        let words = Vec::new();
        let ctx = Context::new(
            &cli.global,
            &terminal,
            crate::output::Mode::Json,
            &words,
            crate::spec::Asks::Never,
        );
        let origin = hippius::Given {
            value: api_url,
            source: hippius::Source::Flag("--api-url"),
        };
        let tok = hippius::Token::new("tok_test_mid_read", &hippius::Source::Default).unwrap();
        let client = Client::for_stored_token(tok, &origin, Duration::from_secs(10)).unwrap();

        let input = Input {
            path: Path::new("flaky.bin"),
            flag: "<SRC>",
            what: "file to upload",
        };
        let mut reader = FailOnSecondChunkReader {
            remaining_first: UPLOAD_CHUNK_BYTES,
        };
        let sbx = SandboxId::parse("sbx_123").unwrap();
        let err = send_upload_chunks(
            &ctx,
            &client,
            (&input, &mut reader, "flaky.bin"),
            (&sbx, "/workspace/flaky.bin", None),
        )
        .unwrap_err();
        handle.join().unwrap();

        assert_eq!(err.code(), Code::Internal);
        assert!(matches!(err.side_effects(), SideEffects::Partial));
        assert!(err.message().contains("mid-upload disk read error"));
    }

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
        assert_eq!(
            parse_endpoint("dir/sub:file.txt", "`<SRC>`").unwrap(),
            Endpoint::Local(PathBuf::from("dir/sub:file.txt"))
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

        // Once at least one chunk has been sent, a local read failure becomes `internal` with
        // `side_effects: partial` via `after_chunks`, never exit 2 `usage`.
        let mid_read = after_chunks(read_chunk(&input, &mut BrokenReader, 128).unwrap_err(), 1);
        assert_eq!(mid_read.code(), Code::Internal);
        assert!(matches!(mid_read.side_effects(), SideEffects::Partial));

        let first = after_chunks(Error::new(Failure::Unavailable, "down"), 0);
        assert!(matches!(first.side_effects(), SideEffects::None));

        let mid_net = after_chunks(Error::new(Failure::Unavailable, "down"), 1);
        assert!(matches!(mid_net.side_effects(), SideEffects::Partial));

        let mid_usage = after_chunks(Error::usage("grew past 512 MiB", "shorten it"), 2);
        assert_eq!(mid_usage.code(), Code::Internal);
        assert!(matches!(mid_usage.side_effects(), SideEffects::Partial));
        assert_eq!(mid_usage.hint(), Some("shorten it"));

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

        assert!(chunk_429_pause(0, None, false).is_some());
        assert!(chunk_429_pause(0, Some(2_000), false).is_some());
        assert!(chunk_429_pause(0, None, true).is_none());
        assert!(chunk_429_pause(0, Some(MAX_CHUNK_RETRY_AFTER_MS + 1), false).is_none());
        assert!(chunk_429_pause(8, None, false).is_none());
    }
}
