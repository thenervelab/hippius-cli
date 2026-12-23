//! `hippius sandbox exec --detach` and `hippius sandbox jobs list|get|logs|kill`: detached
//! background jobs recorded under `/tmp/.hippius-jobs/<job_id>/` (mode `0700`) inside a verified
//! confidential sandbox VM over end-to-end TLS 1.3 mTLS.

use std::collections::BTreeMap;

use hippius::app_verify::{TrustRoots, to_b64};
use hippius::routes::sandboxes;
use hippius::sandbox::{AgentExecRequest, AgentExecResult, SandboxAgentClient};
use hippius::{Error, Failure, Request, Result, SideEffects, phrase};
use serde_json::{Value, json};

use super::{
    AgentConnect, AgentOptions, AgentStep, SANDBOX_LIST_COMMAND, build_tunnel_ticket_request,
    connect_verified_agent, verify_connected_agent_from_client,
};
use crate::cli::{
    SandboxId, SandboxJobGet, SandboxJobId, SandboxJobLogs, SandboxJobs, SandboxJobsList,
};
use crate::commands::Printed;
use crate::context::{Context, Write, WritePlan};
use crate::output;

const JOB_LOG_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
const JOB_NOT_FOUND_EXIT: i64 = 44;
/// The exit code of every script when `jobs_root_sh` refuses the jobs directory.
const JOBS_ROOT_REFUSED_EXIT: i64 = 45;

/// The POSIX `sh` function `check_root`, shared by every script: exits `45` unless the jobs
/// directory `$root` is a directory, not a symlink to one, that the current user owns and no other
/// user can enter, as the launcher makes it. `ls -ldn` gives both in every POSIX userland, where
/// `stat` has no common syntax.
macro_rules! jobs_root_sh {
    () => {
        r#"
root=/tmp/.hippius-jobs
check_root() {
  if [ ! -L "$root" ] && [ -d "$root" ]; then
    set -- $(ls -ldn "$root")
    case "$1" in
      drwx------*) [ "$3" != "$(id -u)" ] || return 0 ;;
    esac
  fi
  exit 45
}
"#
    };
}

/// POSIX `sh` launcher that records `meta.json` from stdin without shell expansion, detaches a
/// background session/process group writing `stdout.log`, `stderr.log`, and atomic `exit_code`,
/// and prints the detached `pid`.
const DETACH_LAUNCH_SH: &str = concat!(
    jobs_root_sh!(),
    r#"
set -eu
umask 077
job_id="$1"
shift
dir="$root/$job_id"
mkdir "$root" 2>/dev/null || true
check_root
mkdir "$dir"
cat >"$dir/meta.json"
: >"$dir/stdout.log"
: >"$dir/stderr.log"
date -u +%Y-%m-%dT%H:%M:%SZ >"$dir/started_at"
runner='
  dir="$1"
  shift
  rc=0
  "$@" </dev/null >>"$dir/stdout.log" 2>>"$dir/stderr.log" || rc=$?
  printf "%s\n" "$rc" >"$dir/exit_code.tmp"
  mv -f "$dir/exit_code.tmp" "$dir/exit_code"
'
if command -v setsid >/dev/null 2>&1; then
  setsid /bin/sh -c "$runner" _ "$dir" "$@" </dev/null >/dev/null 2>&1 &
else
  nohup /bin/sh -c "$runner" _ "$dir" "$@" </dev/null >/dev/null 2>&1 &
fi
pid=$!
if [ -r "/proc/$pid/stat" ]; then
  awk -F') ' 'NR==1 { split($NF, a, " "); print a[20] }' "/proc/$pid/stat" >"$dir/starttime" 2>/dev/null || true
fi
printf '%s\n' "$pid" >"$dir/pid"
printf '%s\n' "$pid"
"#
);

/// The POSIX `sh` function `group_alive`, shared by the scripts that judge whether a job runs:
/// whether a process of the job's process group `$pid` runs (the launcher starts the job in its
/// own session, so the runner's pid is the group id), or, when `$own` is `1` (the default), the
/// runner `$pid` itself, which covers a launch without `setsid`. Zombies do not count. It reads
/// `/proc`, else falls back to `kill -0`.
macro_rules! group_alive_sh {
    () => {
        r#"
group_alive() {
  if [ -r /proc/self/stat ]; then
    cat /proc/[0-9]*/stat 2>/dev/null | awk -F') ' -v g="$pid" -v own="${own:-1}" '
      { split($1, p, " "); split($NF, a, " ") }
      ((own && p[1] == g) || a[3] == g) && a[1] != "Z" { f = 1 }
      END { exit !f }'
  else
    kill -0 "-$pid" 2>/dev/null || { [ "${own:-1}" = 1 ] && kill -0 "$pid" 2>/dev/null; }
  fi
}
"#
    };
}

/// POSIX `sh` inspector emitting one tab-delimited line per job in `/tmp/.hippius-jobs/`, for each
/// directory there whose name is a job id ([`SandboxJobId`]).
const JOBS_LIST_SH: &str = concat!(
    jobs_root_sh!(),
    group_alive_sh!(),
    r#"
set -eu
LC_ALL=C
export LC_ALL
[ -e "$root" ] || [ -L "$root" ] || exit 0
check_root
# A record's text without the characters that separate the fields and rows below.
field() { tr -d '\t\n\r' 2>/dev/null <"$dir/$1" || true; }
for dir in "$root"/job_*; do
  [ -d "$dir" ] || continue
  jid="${dir##*/}"
  case "${jid#job_}" in '' | *[!A-Za-z0-9_-]*) continue ;; esac
  [ "${#jid}" -le 64 ] || continue
  pid=$(field pid)
  pid=${pid:-0}
  ec=$(field exit_code)
  alive=0
  if [ -z "$ec" ] && [ "$pid" -gt 0 ] 2>/dev/null && group_alive; then
    alive=1
    if [ -s "$dir/starttime" ] && [ -r "/proc/$pid/stat" ]; then
      cur_st=$(awk -F') ' 'NR==1 { split($NF, a, " "); print a[20] }' "/proc/$pid/stat" 2>/dev/null || true)
      want_st=$(cat "$dir/starttime" 2>/dev/null || true)
      [ -n "$cur_st" ] && [ "$cur_st" != "$want_st" ] && alive=0
    fi
  fi
  # A runner that ended since the first read has written its exit code by now.
  [ -z "$ec" ] && [ "$alive" = 0 ] && ec=$(field exit_code)
  killed=0
  [ -f "$dir/killed" ] && killed=1
  started=$(field started_at)
  out_b=$(wc -c <"$dir/stdout.log" 2>/dev/null | tr -d ' ' || printf '0')
  err_b=$(wc -c <"$dir/stderr.log" 2>/dev/null | tr -d ' ' || printf '0')
  meta=$(tr -d '\n\r' <"$dir/meta.json" 2>/dev/null || printf '{}')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$jid" "$pid" "$alive" "$ec" "$killed" "$started" "$out_b" "$err_b" "$meta"
done
"#
);

/// POSIX `sh` inspector for one `<job_id>` (exits `44` if absent).
const JOB_GET_SH: &str = concat!(
    jobs_root_sh!(),
    group_alive_sh!(),
    r#"
set -eu
jid="$1"
dir="$root/$jid"
[ -d "$dir" ] || exit 44
check_root
pid=$(cat "$dir/pid" 2>/dev/null || printf '0')
ec=$(cat "$dir/exit_code" 2>/dev/null || true)
alive=0
if [ -z "$ec" ] && [ "$pid" -gt 0 ] 2>/dev/null && group_alive; then
  alive=1
  if [ -s "$dir/starttime" ] && [ -r "/proc/$pid/stat" ]; then
    cur_st=$(awk -F') ' 'NR==1 { split($NF, a, " "); print a[20] }' "/proc/$pid/stat" 2>/dev/null || true)
    want_st=$(cat "$dir/starttime" 2>/dev/null || true)
    [ -n "$cur_st" ] && [ "$cur_st" != "$want_st" ] && alive=0
  fi
fi
# A runner that ended since the first read has written its exit code by now.
[ -z "$ec" ] && [ "$alive" = 0 ] && ec=$(cat "$dir/exit_code" 2>/dev/null || true)
killed=0
[ -f "$dir/killed" ] && killed=1
started=$(cat "$dir/started_at" 2>/dev/null || true)
out_b=$(wc -c <"$dir/stdout.log" 2>/dev/null | tr -d ' ' || printf '0')
err_b=$(wc -c <"$dir/stderr.log" 2>/dev/null | tr -d ' ' || printf '0')
meta=$(tr -d '\n\r' <"$dir/meta.json" 2>/dev/null || printf '{}')
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$jid" "$pid" "$alive" "$ec" "$killed" "$started" "$out_b" "$err_b" "$meta"
"#
);

/// POSIX `sh` log reader for one `<job_id>` (exits `44` if absent).
const JOB_LOGS_SH: &str = concat!(
    jobs_root_sh!(),
    r#"
set -eu
dir="$root/$1"
[ -d "$dir" ] || exit 44
check_root
file="$dir/$2"
[ -f "$file" ] || exit 0
if [ -n "$3" ]; then
  tail -n "$3" "$file"
else
  cat "$file"
fi
"#
);

/// POSIX `sh` (dash, busybox, bash) process-group terminator for one `<job_id>` (exits `44` if
/// absent). It prints `<pid>\t<outcome>\t<exit_code>\t<killed>`, where the outcome is `0` when it
/// stopped the job, `1` when nothing of the job was running, and `2` when its process group still
/// runs after SIGKILL. The group is signalled as `kill -TERM "-$pid"`, the one form dash accepts
/// (it rejects `kill -TERM -- -<pid>`). SIGTERM gets about 3 seconds, then SIGKILL does, so a job
/// that ignores SIGTERM still stops. Once the runner recorded an exit code, only the group counts
/// and is signalled, never the bare pid, which may have been reused. Before signalling, it
/// compares the runner's `/proc/<pid>/stat` start time with the one recorded at launch, so a
/// reused pid is never signalled.
const JOB_KILL_SH: &str = concat!(
    jobs_root_sh!(),
    group_alive_sh!(),
    r#"
set -eu
dir="$root/$1"
[ -d "$dir" ] || exit 44
check_root
pid=$(cat "$dir/pid" 2>/dev/null || printf '0')
case "$pid" in '' | *[!0-9]*) pid=0 ;; esac
ec=$(cat "$dir/exit_code" 2>/dev/null || true)
own=1
[ -n "$ec" ] && own=0
killed=0
[ -f "$dir/killed" ] && killed=1
report() {
  # A runner that ended since the first read has written its exit code by now.
  [ -z "$ec" ] && ec=$(cat "$dir/exit_code" 2>/dev/null || true)
  printf '%s\t%s\t%s\t%s\n' "$pid" "$1" "$ec" "$killed"
  exit 0
}
[ "$pid" -gt 0 ] && group_alive || report 1
if [ -s "$dir/starttime" ] && [ -r "/proc/$pid/stat" ]; then
  cur_st=$(awk -F') ' 'NR==1 { split($NF, a, " "); print a[20] }' "/proc/$pid/stat" 2>/dev/null || true)
  want_st=$(cat "$dir/starttime" 2>/dev/null || true)
  [ -n "$cur_st" ] && [ "$cur_st" != "$want_st" ] && report 1
fi
: >"$dir/killed"
killed=1
tick=0.1
tries=30
sleep "$tick" 2>/dev/null || { tick=1; tries=3; }
for sig in TERM KILL; do
  kill "-$sig" "-$pid" 2>/dev/null || { [ "$own" = 1 ] && kill "-$sig" "$pid" 2>/dev/null; } || true
  i=0
  while [ "$i" -lt "$tries" ] && group_alive; do
    sleep "$tick"
    i=$((i + 1))
  done
  group_alive || report 0
done
report 2
"#
);

pub(super) fn run(ctx: &Context<'_>, sub: &SandboxJobs) -> Result<Printed> {
    let roots = TrustRoots::amd_builtin();
    run_with_connect(ctx, sub, &AgentConnect::production(&roots))
}

pub(super) fn run_with_connect(
    ctx: &Context<'_>,
    sub: &SandboxJobs,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    match sub {
        SandboxJobs::List(args) => list_jobs(ctx, args, connect),
        SandboxJobs::Get(args) => get_job(ctx, args, connect),
        SandboxJobs::Logs(args) => job_logs(ctx, args, connect),
        SandboxJobs::Kill(args) => kill_job(ctx, args, connect),
    }
}

pub(super) fn exec_detach(
    ctx: &Context<'_>,
    agent: &SandboxAgentClient<'_>,
    sandbox_id: &SandboxId,
    (cmd_exe, cmd_args): (&str, &[String]),
    (cwd, env): (Option<&str>, &BTreeMap<String, String>),
) -> Result<Printed> {
    let job_id = generate_job_id()?;
    let mut full_argv = Vec::with_capacity(1 + cmd_args.len());
    full_argv.push(cmd_exe.to_owned());
    full_argv.extend_from_slice(cmd_args);
    let meta = json!({
        "job_id": job_id,
        "sandbox_id": sandbox_id.as_str(),
        "cmd": full_argv,
        "cwd": cwd.unwrap_or("/workspace"),
    });
    let meta_b64 = to_b64(meta.to_string().as_bytes());
    let mut sh_args = Vec::with_capacity(4 + full_argv.len());
    sh_args.push("-c".to_owned());
    sh_args.push(DETACH_LAUNCH_SH.to_owned());
    sh_args.push("_".to_owned());
    sh_args.push(job_id.clone());
    sh_args.extend(full_argv);

    ctx.mark_written();
    let res = agent.exec(
        &AgentExecRequest {
            exec_id: None,
            cmd: "/bin/sh",
            args: &sh_args,
            cwd,
            env,
            stdin_b64: Some(&meta_b64),
            timeout_s: Some(30),
            max_output_bytes: None,
        },
        &mut super::noop_sink,
        &mut super::noop_sink,
    )?;
    let res = refuse_jobs_root(sandbox_id, res)?;
    if res.timed_out || res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "failed to start detached background job in the sandbox `{sandbox_id}`: {}",
                String::from_utf8_lossy(&res.stderr).trim()
            ),
        ));
    }
    let pid_text = std::str::from_utf8(&res.stdout).unwrap_or_default().trim();
    let pid: u64 = pid_text.parse().map_err(|_| {
        Error::internal(format!(
            "detached launcher in the sandbox `{sandbox_id}` returned invalid pid {pid_text:?}"
        ))
    })?;
    Ok(Printed::Document(json!({
        "job_id": job_id,
        "sandbox_id": sandbox_id.as_str(),
        "pid": pid,
        "status": "running",
    })))
}

/// Runs one of the job scripts in the sandbox, as the `/bin/sh` argv `sh_args`.
fn run_job_script(
    agent: &SandboxAgentClient<'_>,
    sandbox_id: &SandboxId,
    sh_args: &[String],
    max_output_bytes: Option<u64>,
) -> Result<AgentExecResult> {
    let res = agent.exec(
        &AgentExecRequest {
            exec_id: None,
            cmd: "/bin/sh",
            args: sh_args,
            cwd: None,
            env: &BTreeMap::new(),
            stdin_b64: None,
            timeout_s: Some(30),
            max_output_bytes,
        },
        &mut super::noop_sink,
        &mut super::noop_sink,
    )?;
    refuse_jobs_root(sandbox_id, res)
}

/// The result of a job script, or the error of one that refused the jobs directory.
fn refuse_jobs_root(sandbox_id: &SandboxId, res: AgentExecResult) -> Result<AgentExecResult> {
    if res.exit_code != Some(JOBS_ROOT_REFUSED_EXIT) {
        return Ok(res);
    }
    Err(Error::new(
        Failure::Validation,
        format!(
            "`/tmp/.hippius-jobs` in the sandbox `{sandbox_id}` is not a directory that only its \
             owner, the user commands run as, can enter, so no job is recorded or read there"
        ),
    )
    .with_hint(format!(
        "look at it with `hippius sandbox exec {sandbox_id} -- ls -ldn /tmp/.hippius-jobs`; once it is \
         moved away, the next `hippius sandbox exec --detach` makes a new one"
    )))
}

fn generate_job_id() -> Result<String> {
    let uuid = hippius::new_idempotency_key()?.replace('-', "");
    Ok(format!("job_{}", &uuid[..24]))
}

fn list_jobs(
    ctx: &Context<'_>,
    args: &SandboxJobsList,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let sh_args = ["-c".to_owned(), JOBS_LIST_SH.to_owned()];
    let res = run_job_script(&agent, id, &sh_args, None)?;
    if res.timed_out || res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::Unavailable,
            format!("cannot list background jobs in the sandbox `{id}`"),
        ));
    }
    let text = std::str::from_utf8(&res.stdout).unwrap_or_default();
    let mut items = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        items.push(parse_job_row(line, id.as_str())?);
    }
    Ok(Printed::Document(json!({
        "items": items,
        "next_page_token": Value::Null,
    })))
}

fn get_job(ctx: &Context<'_>, args: &SandboxJobGet, connect: &AgentConnect<'_>) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let sh_args = [
        "-c".to_owned(),
        JOB_GET_SH.to_owned(),
        "_".to_owned(),
        args.job_id.as_str().to_owned(),
    ];
    let res = run_job_script(&agent, id, &sh_args, None)?;
    if res.exit_code == Some(JOB_NOT_FOUND_EXIT) {
        return Err(job_not_found(id, &args.job_id));
    }
    if res.timed_out || res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::Unavailable,
            format!("cannot inspect job `{}` in the sandbox `{id}`", args.job_id),
        ));
    }
    let text = std::str::from_utf8(&res.stdout).unwrap_or_default();
    Ok(Printed::Document(parse_job_row(text.trim(), id.as_str())?))
}

fn job_logs(
    ctx: &Context<'_>,
    args: &SandboxJobLogs,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let opts = AgentOptions {
        owner_key_file: args.owner_key_file.as_deref(),
        direct: args.direct,
        timeout: ctx.request_timeout(),
    };
    let agent = match connect_verified_agent(ctx, id, opts, connect)? {
        AgentStep::DryRun(printed) => return Ok(printed),
        AgentStep::Connected(agent) => agent,
    };
    let (stream_label, log_file) = if args.stderr {
        ("stderr", "stderr.log")
    } else {
        ("stdout", "stdout.log")
    };
    let tail_arg = args.tail.map_or_else(String::new, |n| n.to_string());
    let sh_args = [
        "-c".to_owned(),
        JOB_LOGS_SH.to_owned(),
        "_".to_owned(),
        args.job_id.as_str().to_owned(),
        log_file.to_owned(),
        tail_arg,
    ];
    let res = run_job_script(&agent, id, &sh_args, Some(JOB_LOG_MAX_OUTPUT_BYTES))?;
    if res.exit_code == Some(JOB_NOT_FOUND_EXIT) {
        return Err(job_not_found(id, &args.job_id));
    }
    if res.timed_out || res.truncated || res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::Unavailable,
            format!(
                "cannot read logs of job `{}` in the sandbox `{id}` (use `--tail <LINES>` or `hippius \
                 sandbox cp` for logs over 16 MiB)",
                args.job_id
            ),
        ));
    }
    Ok(match ctx.mode() {
        output::Mode::Json => Printed::Document(json!({
            "job_id": args.job_id.as_str(),
            "sandbox_id": id.as_str(),
            "stream": stream_label,
            "output": String::from_utf8_lossy(&res.stdout),
            "output_b64": to_b64(&res.stdout),
            "bytes": res.stdout.len(),
        })),
        output::Mode::Text => Printed::Body(res.stdout),
    })
}

fn kill_job(
    ctx: &Context<'_>,
    args: &SandboxJobGet,
    connect: &AgentConnect<'_>,
) -> Result<Printed> {
    let id = &args.sandbox.sandbox_id;
    let client = connect.load_client(ctx)?;
    let get_req = Request::to(&sandboxes::SANDBOX, [&id])
        .listed_by(SANDBOX_LIST_COMMAND)
        .about(format!("get the sandbox `{id}` for mTLS attestation"));
    let action = format!(
        "terminate the background job `{}` in the sandbox `{id}`",
        args.job_id
    );
    let ticket_req = build_tunnel_ticket_request(&id);
    let plan = if args.direct {
        WritePlan::new(&[], &get_req)
    } else {
        WritePlan::new(&[&get_req], &ticket_req)
    };
    let checked = match ctx.check_write(&client, &plan)? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    // A dry run names no value of the owner key, so the key file is read only after it.
    let owner_key = hippius::sandbox::SandboxOwnerKey::load_existing(
        args.owner_key_file.as_deref(),
        super::home_dir(),
    )?;
    let _confirmed = ctx.confirm_write(
        checked,
        &action,
        Some("the running background process group stops immediately"),
    )?;

    let agent = verify_connected_agent_from_client(
        ctx,
        id,
        (owner_key, client),
        (args.direct, ctx.request_timeout()),
        connect,
    )?;
    let sh_args = [
        "-c".to_owned(),
        JOB_KILL_SH.to_owned(),
        "_".to_owned(),
        args.job_id.as_str().to_owned(),
    ];
    ctx.mark_written();
    let res = run_job_script(&agent, id, &sh_args, None)?;
    if res.exit_code == Some(JOB_NOT_FOUND_EXIT) {
        return Err(job_not_found(id, &args.job_id));
    }
    if res.timed_out || res.exit_code != Some(0) {
        return Err(Error::new(
            Failure::Unavailable,
            format!(
                "cannot terminate job `{}` in the sandbox `{id}`",
                args.job_id
            ),
        ));
    }
    let line = std::str::from_utf8(&res.stdout).unwrap_or_default().trim();
    kill_document(line, id, &args.job_id).map(Printed::Document)
}

/// The `jobs kill` document of [`JOB_KILL_SH`]'s output line. A job that was no longer running
/// keeps its own status (`succeeded`, `failed`, `killed`, or `lost`); a job whose process group outlived
/// SIGKILL is an error, since signals were sent and it still runs. A line the script cannot have
/// printed is `internal`, with `side_effects` `partial`, since the signals may have been sent:
/// it is never read as a kill.
fn kill_document(line: &str, sandbox_id: &SandboxId, job_id: &SandboxJobId) -> Result<Value> {
    let garbled = || {
        Error::internal(format!(
            "cannot read what `jobs kill` did to the job `{job_id}` in the sandbox `{sandbox_id}`"
        ))
        .with_side_effects(SideEffects::Partial)
        .with_hint(format!(
            "run `hippius sandbox jobs get {sandbox_id} {job_id}` to see whether it stopped"
        ))
    };
    let mut cols = line.split('\t');
    let pid: u64 = cols
        .next()
        .and_then(|pid| pid.parse().ok())
        .ok_or_else(garbled)?;
    let outcome = cols.next().ok_or_else(garbled)?;
    let exit_code: Option<i64> = match cols.next() {
        None | Some("") => None,
        Some(ec) => Some(ec.parse().map_err(|_| garbled())?),
    };
    let killed = cols.next() == Some("1");
    let status = match outcome {
        "0" => "killed",
        "1" => job_status(exit_code, killed, false),
        "2" => return Err(still_running(sandbox_id, job_id)),
        _ => return Err(garbled()),
    };
    Ok(json!({
        "job_id": job_id.as_str(),
        "sandbox_id": sandbox_id.as_str(),
        "pid": pid,
        "status": status,
        "already_exited": outcome == "1",
    }))
}

fn still_running(sandbox_id: &SandboxId, job_id: &SandboxJobId) -> Error {
    Error::new(
        Failure::Unavailable,
        format!(
            "the background job `{job_id}` in the sandbox `{sandbox_id}` still runs after SIGTERM \
             and SIGKILL"
        ),
    )
    .with_side_effects(SideEffects::Partial)
    .with_hint(format!(
        "run `hippius sandbox jobs get {sandbox_id} {job_id}` to see whether it stopped, then `hippius \
         sandbox jobs kill` again"
    ))
}

/// A job's status from its recorded exit code, its `killed` marker, and whether its runner lives.
/// A job that is gone with neither an exit code nor the marker is `lost`: no `jobs kill` stopped
/// it, and how it ended was not recorded.
fn job_status(exit_code: Option<i64>, killed: bool, alive: bool) -> &'static str {
    match exit_code {
        None if alive => "running",
        None if !killed => "lost",
        Some(0) => "succeeded",
        Some(_) if !killed => "failed",
        Some(_) | None => "killed",
    }
}

fn job_not_found(sandbox_id: &SandboxId, job_id: &SandboxJobId) -> Error {
    Error::new(
        Failure::NotFound,
        format!(
            "background job {} was not found in the sandbox `{sandbox_id}`",
            phrase::quote(job_id.as_str())
        ),
    )
    .with_hint(format!(
        "run `hippius sandbox jobs list {sandbox_id}` to see recorded jobs"
    ))
}

/// A number of a job row: empty, as the scripts print a record file that is missing or empty
/// (a log not yet written), reads as 0; anything else that is not a number is `internal`, never 0.
fn job_count(col: &str, field: &str) -> Result<u64> {
    if col.is_empty() {
        return Ok(0);
    }
    col.parse()
        .map_err(|_| Error::internal(format!("invalid `{field}` in sandbox job record")))
}

fn parse_job_row(line: &str, sandbox_id: &str) -> Result<Value> {
    let cols: Vec<&str> = line.splitn(9, '\t').collect();
    if cols.len() < 9 {
        return Err(Error::internal("malformed background job row from sandbox"));
    }
    let job_id = cols[0];
    let pid = job_count(cols[1], "pid")?;
    let alive = cols[2] == "1";
    let exit_code: Option<i64> = if cols[3].is_empty() {
        None
    } else {
        Some(
            cols[3]
                .parse()
                .map_err(|_| Error::internal("invalid `exit_code` in sandbox job record"))?,
        )
    };
    let killed = cols[4] == "1";
    let started_at = if cols[5].is_empty() {
        Value::Null
    } else {
        Value::String(cols[5].to_owned())
    };
    let stdout_bytes = job_count(cols[6], "stdout_bytes")?;
    let stderr_bytes = job_count(cols[7], "stderr_bytes")?;
    let meta: Value = serde_json::from_str(cols[8]).unwrap_or_else(|_| json!({}));
    let status = job_status(exit_code, killed, alive);
    Ok(json!({
        "job_id": job_id,
        "sandbox_id": sandbox_id,
        "pid": pid,
        "status": status,
        "exit_code": exit_code,
        "cmd": meta.get("cmd").cloned().unwrap_or_else(|| json!([])),
        "cwd": meta.get("cwd").cloned().unwrap_or_else(|| json!("/workspace")),
        "started_at": started_at,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_job_row_and_job_id_generator_classify_every_status() {
        let j1 = generate_job_id().unwrap();
        let j2 = generate_job_id().unwrap();
        assert!(j1.starts_with("job_"));
        assert_eq!(j1.len(), 28);
        assert_ne!(j1, j2);

        let running = parse_job_row(
            "job_1\t42\t1\t\t0\t2026-12-13T10:00:00Z\t12\t0\t{\"cmd\":[\"sleep\",\"5\"],\"cwd\":\"/workspace\"}",
            "sbx_1",
        )
        .unwrap();
        assert_eq!(running["status"], json!("running"));
        assert_eq!(running["exit_code"], Value::Null);
        assert_eq!(running["pid"], json!(42));

        let succeeded = parse_job_row("job_2\t43\t0\t0\t0\t\t5\t0\t{}", "sbx_1").unwrap();
        assert_eq!(succeeded["status"], json!("succeeded"));
        assert_eq!(succeeded["exit_code"], json!(0));
        assert_eq!(succeeded["started_at"], Value::Null);

        let failed = parse_job_row(
            "job_3\t44\t0\t2\t0\t2026-12-13T10:00:00Z\t0\t9\tnot-json",
            "sbx_1",
        )
        .unwrap();
        assert_eq!(failed["status"], json!("failed"));
        assert_eq!(failed["exit_code"], json!(2));

        let killed_flag = parse_job_row(
            "job_4\t45\t0\t143\t1\t2026-12-13T10:00:00Z\t0\t0\t{}",
            "sbx_1",
        )
        .unwrap();
        assert_eq!(killed_flag["status"], json!("killed"));

        let dead_no_ec =
            parse_job_row("job_5\t46\t0\t\t0\t2026-12-13T10:00:00Z\t0\t0\t{}", "sbx_1").unwrap();
        assert_eq!(dead_no_ec["status"], json!("lost"));

        assert!(parse_job_row("too\tfew", "sbx_1").is_err());
        assert!(parse_job_row("job_6\t1\t0\tbad_ec\t0\t\t0\t0\t{}", "sbx_1").is_err());

        // A garbled pid or size is `internal`, as a garbled exit code is, never 0 (#268); an
        // empty one is a record not written yet, read as 0.
        for (row, field) in [
            ("job_7\tx1\t0\t0\t0\t\t0\t0\t{}", "pid"),
            ("job_7\t1\t0\t0\t0\t\t-5\t0\t{}", "stdout_bytes"),
            ("job_7\t1\t0\t0\t0\t\t0\t9 9\t{}", "stderr_bytes"),
        ] {
            let err = parse_job_row(row, "sbx_1").unwrap_err();
            assert_eq!(err.code(), hippius::Code::Internal, "{row}");
            assert_eq!(
                err.message(),
                format!("invalid `{field}` in sandbox job record")
            );
        }
        let unwritten = parse_job_row("job_8\t\t0\t\t0\t\t\t\t{}", "sbx_1").unwrap();
        assert_eq!(unwritten["pid"], json!(0));
        assert_eq!(unwritten["stdout_bytes"], json!(0));
        assert_eq!(unwritten["stderr_bytes"], json!(0));
    }

    #[test]
    fn the_kill_document_reports_the_real_status_and_refuses_a_group_that_outlives_sigkill() {
        let sbx = SandboxId::parse("sbx_1").unwrap();
        let job = SandboxJobId::parse("job_12345").unwrap();
        let stopped = kill_document("42\t0\t\t1", &sbx, &job).unwrap();
        assert_eq!(stopped["status"], json!("killed"));
        assert_eq!(stopped["already_exited"], json!(false));
        assert_eq!(stopped["pid"], json!(42));
        // An older guest script printed two columns.
        assert_eq!(
            kill_document("42\t0", &sbx, &job).unwrap()["status"],
            json!("killed")
        );
        let succeeded = kill_document("42\t1\t0\t0", &sbx, &job).unwrap();
        assert_eq!(succeeded["status"], json!("succeeded"));
        assert_eq!(succeeded["already_exited"], json!(true));
        let failed = kill_document("42\t1\t3\t0", &sbx, &job).unwrap();
        assert_eq!(failed["status"], json!("failed"));
        let killed_before = kill_document("42\t1\t\t1", &sbx, &job).unwrap();
        assert_eq!(killed_before["status"], json!("killed"));
        assert_eq!(killed_before["already_exited"], json!(true));
        // Gone before the kill, with no exit code and no marker.
        let lost = kill_document("42\t1\t\t0", &sbx, &job).unwrap();
        assert_eq!(lost["status"], json!("lost"));
        assert_eq!(lost["already_exited"], json!(true));

        let outlived = kill_document("42\t2\t\t1", &sbx, &job).unwrap_err();
        assert_eq!(outlived.code(), hippius::Code::Unavailable);
        assert!(matches!(outlived.side_effects(), SideEffects::Partial));
        assert!(
            outlived
                .message()
                .contains("still runs after SIGTERM and SIGKILL")
        );
        assert!(
            outlived
                .hint()
                .unwrap()
                .contains("hippius sandbox jobs get sbx_1 job_12345")
        );

        // A line the script cannot print is never read as a kill (#268): the signals may have
        // gone out, so it is `internal` with partial side effects.
        for garbled in ["", "42", "x\t0", "42\t7\t\t1", "42\t0\tnine\t1"] {
            let err = kill_document(garbled, &sbx, &job).unwrap_err();
            assert_eq!(err.code(), hippius::Code::Internal, "{garbled:?}");
            assert!(matches!(err.side_effects(), SideEffects::Partial));
            assert_eq!(
                err.message(),
                "cannot read what `jobs kill` did to the job `job_12345` in the sandbox `sbx_1`"
            );
            assert_eq!(
                err.hint(),
                Some("run `hippius sandbox jobs get sbx_1 job_12345` to see whether it stopped")
            );
        }

        // A job whose kill outlived SIGKILL still shows `running`, not `killed`.
        assert_eq!(job_status(None, true, true), "running");
    }

    /// Kills, on drop, the process groups a test launched, so a failed assertion leaves no
    /// `sleep` behind.
    #[cfg(target_os = "linux")]
    struct KillGroups(Vec<String>);

    #[cfg(target_os = "linux")]
    impl Drop for KillGroups {
        fn drop(&mut self) {
            for pgid in &self.0 {
                let group = format!("-{pgid}");
                drop(
                    std::process::Command::new("kill")
                        .args(["-KILL", "--", group.as_str()])
                        .stderr(std::process::Stdio::null())
                        .status(),
                );
            }
        }
    }

    /// Runs `script` under `shell` with the job root moved to `root`, feeding `stdin` when given,
    /// and returns its exit code and stdout.
    #[cfg(target_os = "linux")]
    fn run_script(
        shell: &[&str],
        (script, root): (&str, &std::path::Path),
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> (Option<i32>, String) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let script = script.replace("/tmp/.hippius-jobs", root.to_str().unwrap());
        assert!(script.contains(root.to_str().unwrap()));
        let mut child = Command::new(shell[0])
            .args(&shell[1..])
            .args(["-c", script.as_str(), "_"])
            .args(args)
            .stdin(stdin.map_or_else(Stdio::null, |_| Stdio::piped()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if let Some(bytes) = stdin {
            // A script that refuses the jobs directory exits without reading its stdin.
            drop(child.stdin.take().unwrap().write_all(bytes));
        }
        let out = child.wait_with_output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    }

    /// The pids of the processes of the process group `pgid`, zombies left out.
    #[cfg(target_os = "linux")]
    fn group_members(pgid: &str) -> Vec<String> {
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path().join("stat")).ok())
            .filter_map(|stat| {
                let (pid, rest) = stat.split_once(" (")?;
                let fields: Vec<&str> = rest.rsplit_once(") ")?.1.split(' ').collect();
                (fields.get(2) == Some(&pgid) && fields.first() != Some(&"Z"))
                    .then(|| pid.to_owned())
            })
            .collect()
    }

    /// Whether a process of the process group `pgid`, other than a zombie, is running.
    #[cfg(target_os = "linux")]
    fn group_alive(pgid: &str) -> bool {
        !group_members(pgid).is_empty()
    }

    #[test]
    fn a_refused_jobs_directory_is_a_validation_error_that_names_it() {
        let sbx = SandboxId::parse("sbx_1").unwrap();
        let result = |exit_code| AgentExecResult {
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            truncated: false,
            duration_ms: Some(1),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        for passed in [0, JOB_NOT_FOUND_EXIT] {
            assert!(refuse_jobs_root(&sbx, result(passed)).is_ok());
        }
        let refused = refuse_jobs_root(&sbx, result(JOBS_ROOT_REFUSED_EXIT)).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Validation);
        assert!(refused.message().contains("`/tmp/.hippius-jobs`"));
        assert!(refused.hint().unwrap().contains("sbx_1 -- ls -ldn"));
    }

    /// Every script uses the jobs directory only when it is the one the launcher makes, and the
    /// list holds only names that are job ids.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_guest_job_scripts_keep_to_a_private_jobs_directory_and_to_job_ids() {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let scripts: [(&str, &[&str]); 5] = [
            (JOBS_LIST_SH, &[]),
            (JOB_GET_SH, &["job_a"]),
            (JOB_LOGS_SH, &["job_a", "stdout.log", ""]),
            (JOB_KILL_SH, &["job_a"]),
            (DETACH_LAUNCH_SH, &["job_new", "true"]),
        ];
        for (n, shell) in crate::commands::sandbox::posix_shells()
            .into_iter()
            .enumerate()
        {
            let dir =
                std::env::temp_dir().join(format!("hippius-jobs-root-{}-{n}", std::process::id()));
            drop(std::fs::remove_dir_all(&dir));
            let root = dir.join("root");
            std::fs::create_dir_all(root.join("job_a")).unwrap();
            let codes = |root: &std::path::Path| {
                scripts.map(|(script, args)| {
                    run_script(shell, (script, root), args, Some(b"{}".as_slice())).0
                })
            };

            // As another hippius left it: mode 0700, one job in it.
            mode(&root, 0o700);
            assert_eq!(codes(&root), [Some(0); 5], "{shell:?}");
            // A job id is recorded once.
            let (again, _) = run_script(
                shell,
                (DETACH_LAUNCH_SH, &root),
                &["job_new", "true"],
                Some(b"{}".as_slice()),
            );
            assert_ne!(again, Some(0), "{shell:?}");

            for name in [
                "job_",
                "job_a b",
                "job_a\tb",
                "job_a\nb",
                "job_\u{e9}",
                "other",
            ] {
                std::fs::create_dir(root.join(name)).unwrap();
            }
            std::fs::create_dir(root.join(format!("job_{}", "a".repeat(60)))).unwrap();
            std::fs::create_dir(root.join(format!("job_{}", "a".repeat(61)))).unwrap();
            let (_, listed) = run_script(shell, (JOBS_LIST_SH, &root), &[], None);
            let names: Vec<&str> = listed
                .lines()
                .map(|line| line.split('\t').next().unwrap())
                .collect();
            let longest = format!("job_{}", "a".repeat(60));
            assert_eq!(names, ["job_a", longest.as_str(), "job_new"], "{shell:?}");

            let refused = [Some(i32::try_from(JOBS_ROOT_REFUSED_EXIT).unwrap()); 5];
            let link = dir.join("link");
            std::os::unix::fs::symlink(&root, &link).unwrap();
            assert_eq!(codes(&link), refused, "{shell:?}");
            for open in [0o750, 0o701, 0o1777] {
                mode(&root, open);
                assert_eq!(codes(&root), refused, "{shell:?} {open:o}");
            }
            mode(&root, 0o700);
            let another_user = JOB_GET_SH.replace("$(id -u)", "not-the-owner");
            let (code, _) = run_script(shell, (&another_user, &root), &["job_a"], None);
            assert_eq!(code, refused[0], "{shell:?}");

            // No jobs directory yet: an empty list, and no job.
            let none = run_script(shell, (JOBS_LIST_SH, &dir.join("none")), &[], None);
            assert_eq!(none, (Some(0), String::new()), "{shell:?}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Issue #164 and #163: the embedded scripts run under dash and busybox `sh`, and `jobs kill`
    /// stops the whole process group, a child that ignores SIGTERM included. Linux only: macOS
    /// has no `setsid`, so a job there gets no process group of its own.
    #[cfg(target_os = "linux")]
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one job root walks every script through launch, list, get, logs, and kill"
    )]
    fn the_guest_job_scripts_launch_list_read_and_kill_under_a_posix_shell() {
        let sbx = SandboxId::parse("sbx_1").unwrap();
        for (n, shell) in crate::commands::sandbox::posix_shells()
            .into_iter()
            .enumerate()
        {
            let root =
                std::env::temp_dir().join(format!("hippius-jobs-{}-{n}", std::process::id()));
            drop(std::fs::remove_dir_all(&root));
            let launch = |job: &str, argv: &[&str]| {
                let args: Vec<&str> = [job].into_iter().chain(argv.iter().copied()).collect();
                let (code, pid) = run_script(
                    shell,
                    (DETACH_LAUNCH_SH, &root),
                    &args,
                    Some(b"{\"cmd\":[]}".as_slice()),
                );
                assert_eq!(code, Some(0), "{shell:?}");
                pid.trim().to_owned()
            };
            let ignores_term = launch("job_a", &["sh", "-c", "trap '' TERM; exec sleep 300"]);
            let sleeps = launch("job_b", &["sleep", "300"]);
            let _guard = KillGroups(vec![ignores_term.clone(), sleeps.clone()]);
            launch("job_c", &["sh", "-c", "echo out; echo err >&2; exit 3"]);
            let done = root.join("job_c/exit_code");
            assert!((0..400).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(25));
                done.exists()
            }));

            // Each job is one row, whatever its record holds.
            let started = "now\tthen\njob d\t7\t0\t\t0\t\t0\t0\t{}\n";
            std::fs::write(root.join("job_c/started_at"), started).unwrap();
            let (code, listed) = run_script(shell, (JOBS_LIST_SH, &root), &[], None);
            assert_eq!(code, Some(0));
            let statuses: Vec<(String, String)> = listed
                .lines()
                .map(|line| {
                    let row = parse_job_row(line, "sbx_1").unwrap();
                    (row["job_id"].to_string(), row["status"].to_string())
                })
                .collect();
            let expected = [
                ("job_a", "running"),
                ("job_b", "running"),
                ("job_c", "failed"),
            ]
            .map(|(job, status)| (format!("\"{job}\""), format!("\"{status}\"")));
            assert_eq!(statuses, expected, "{shell:?}");

            let (code, got) = run_script(shell, (JOB_GET_SH, &root), &["job_a"], None);
            assert_eq!(code, Some(0));
            assert_eq!(
                parse_job_row(got.trim(), "sbx_1").unwrap()["pid"].to_string(),
                ignores_term
            );
            for script in [JOB_GET_SH, JOB_KILL_SH] {
                let (code, _) = run_script(shell, (script, &root), &["job_missing"], None);
                assert_eq!(code, Some(JOB_NOT_FOUND_EXIT.try_into().unwrap()));
            }
            let logs = |args: &[&str]| run_script(shell, (JOB_LOGS_SH, &root), args, None);
            assert_eq!(
                logs(&["job_c", "stdout.log", ""]),
                (Some(0), "out\n".to_owned())
            );
            assert_eq!(
                logs(&["job_c", "stderr.log", "1"]),
                (Some(0), "err\n".to_owned())
            );
            assert_eq!(logs(&["job_missing", "stdout.log", ""]).0, Some(44));

            let kill = |job: &str| {
                let job_id = SandboxJobId::parse(job).unwrap();
                let (code, line) = run_script(shell, (JOB_KILL_SH, &root), &[job], None);
                assert_eq!(code, Some(0), "{shell:?}");
                kill_document(line.trim(), &sbx, &job_id).unwrap()
            };
            for (job, pgid) in [("job_a", &ignores_term), ("job_b", &sleeps)] {
                let stopped = kill(job);
                assert_eq!(stopped["status"], json!("killed"), "{shell:?} {job}");
                assert_eq!(stopped["already_exited"], json!(false));
                assert!(
                    !group_alive(pgid),
                    "{shell:?} {job}: the process group survived"
                );
            }
            // A job whose runner died while its own process runs still shows `running`, and
            // `jobs kill` still reaches it through the group.
            let orphaned = launch("job_d", &["sleep", "300"]);
            let _orphan_guard = KillGroups(vec![orphaned.clone()]);
            // The runner forks the job's own process after `launch` returns; killing the runner
            // before then leaves no process to orphan (and the job rightly reads `lost`).
            assert!(
                (0..400).any(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    group_members(&orphaned).iter().any(|pid| *pid != orphaned)
                }),
                "{shell:?} job_d: the runner never started its command"
            );
            let runner_killed = std::process::Command::new("kill")
                .args(["-KILL", orphaned.as_str()])
                .status()
                .unwrap();
            assert!(runner_killed.success());
            let (_, got_d) = run_script(shell, (JOB_GET_SH, &root), &["job_d"], None);
            assert_eq!(
                parse_job_row(got_d.trim(), "sbx_1").unwrap()["status"],
                json!("running")
            );
            assert_eq!(kill("job_d")["status"], json!("killed"));
            assert!(
                !group_alive(&orphaned),
                "{shell:?} job_d: the process group survived"
            );

            let again = kill("job_a");
            assert_eq!(again["already_exited"], json!(true));
            assert_eq!(again["status"], json!("killed"));
            let finished = kill("job_c");
            assert_eq!(finished["already_exited"], json!(true));
            assert_eq!(finished["status"], json!("failed"));
            drop(std::fs::remove_dir_all(&root));
        }
    }
}
