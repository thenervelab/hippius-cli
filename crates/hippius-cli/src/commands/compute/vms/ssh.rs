//! `hippius compute vms ssh` and `hippius compute vms ssh-proxy`: zero-install encrypted OpenSSH
//! access to running VMs over the private overlay network via single-use WebSocket SSH tickets.

use std::fs::{File, Permissions};
use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use hippius::app_verify::amd::ct_eq;
use hippius::routes::compute::{self, VmSshTicket};
use hippius::sandbox::{WsByteStream, validate_ws_url_for_api};
use hippius::{
    Client, Error, Failure, Result, SideEffects, new_idempotency_key, open_regular,
    openssh_sha256_fingerprint, phrase, rewrite_private_file,
};
use rustix::fs::{Mode, OFlags};

use crate::cli::{VmId, VmSsh, ssh_login_user};
use crate::commands::compute::VMS_LIST_COMMAND;
use crate::commands::compute::ssh_keys::{is_public_key, read_public_key};
use crate::commands::files::{self, private_dir};
use crate::commands::{Input, Printed};
use crate::context::{self, Context};

const DEFAULT_SSH_USER: &str = "ubuntu";

/// Parameters for invoking OpenSSH against a VM over `ssh-proxy`.
pub(in crate::commands) struct VmSshSessionSpec<'a> {
    pub(in crate::commands) vm_id: &'a VmId,
    pub(in crate::commands) user: Option<&'a str>,
    pub(in crate::commands) identity_file: Option<&'a Path>,
    pub(in crate::commands) port_forwards: &'a [String],
    pub(in crate::commands) remote_cmd: &'a [String],
    pub(in crate::commands) ssh_bin_override: Option<&'a Path>,
}

#[derive(Debug, PartialEq, Eq)]
enum HostKeyPlan {
    Tofu,
    PinnedYes,
    ProbeSha256BeforeAuth(String),
}

struct TempKnownHostsCleanup(PathBuf);

impl Drop for TempKnownHostsCleanup {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

pub(super) fn ssh_proxy_cmd(ctx: &Context<'_>, client: &Client, vm_id: &VmId) -> Result<Printed> {
    let tkt_req = compute::create_vm_ssh_ticket(vm_id).listed_by(VMS_LIST_COMMAND);
    if ctx.dry_run() {
        return ctx.dry_run_of(client, &[&tkt_req]).map(Printed::from);
    }
    let tkt = fetch_verified_ssh_ticket(ctx, client, vm_id, &tkt_req)?;
    let deadline = Instant::now() + ctx.request_timeout();
    let ws_res = WsByteStream::connect_terminal_for_api(
        &tkt.ws_url,
        &tkt.ticket,
        client.origin_str(),
        deadline,
    );
    let mut ws = ws_res?;
    ws.pump_stdio(Box::new(std::io::stdin()), &mut std::io::stdout())?;
    Ok(Printed::Raw(Vec::new()))
}

pub(super) fn ssh_cmd(ctx: &Context<'_>, client: &Client, args: &VmSsh) -> Result<Printed> {
    let checked_identity = match args.identity_file.as_deref() {
        Some(p) => Some(validate_private_identity_file(p, "--identity-file")?),
        None => None,
    };
    if ctx.dry_run() {
        let [own, probe, session] = session_ticket_requests(&args.vm.vm_id);
        return ctx
            .dry_run_of(client, &[&own, &probe, &session])
            .map(Printed::from);
    }
    let spec = VmSshSessionSpec {
        vm_id: &args.vm.vm_id,
        user: args.user.as_deref(),
        identity_file: checked_identity.as_deref(),
        port_forwards: &args.port_forwards,
        remote_cmd: &args.remote_cmd,
        ssh_bin_override: None,
    };
    run_vm_ssh_session(ctx, client, &spec, None)?;
    Ok(Printed::Raw(Vec::new()))
}

/// The `ssh-ticket` mints of one SSH session, in the order a run sends them. Each ticket is
/// single-use, so each connection mints its own: this process's, which reads the login user
/// and host key and opens no connection; the host-key probe's, which its `ssh-proxy` sends
/// only when the API names a `SHA256:` fingerprint that `known_hosts` does not pin yet; and
/// the session's, which its `ssh-proxy` sends.
fn session_ticket_requests(vm_id: &VmId) -> [hippius::Request; 3] {
    let mint = |about: String| {
        compute::create_vm_ssh_ticket(vm_id)
            .listed_by(VMS_LIST_COMMAND)
            .about(about)
    };
    [
        mint(format!(
            "mint an SSH ticket to read the login user and host key of the VM `{vm_id}`"
        )),
        mint(format!(
            "mint the host-key probe's SSH ticket for the VM `{vm_id}`, when `known_hosts` \
             does not pin its key yet"
        )),
        mint(format!(
            "mint the SSH session's ticket for the VM `{vm_id}`"
        )),
    ]
}

pub(in crate::commands) fn run_vm_ssh_session(
    ctx: &Context<'_>,
    client: &Client,
    spec: &VmSshSessionSpec<'_>,
    stdin_file: Option<File>,
) -> Result<()> {
    let [tkt_req, ..] = session_ticket_requests(spec.vm_id);
    let tkt = fetch_verified_ssh_ticket(ctx, client, spec.vm_id, &tkt_req)?;
    let user = resolve_ssh_user(spec.user, tkt.default_user.as_deref())?;
    let (vm_ssh_dir, known_hosts) = ensure_vm_ssh_dir_and_known_hosts(home_dir())?;
    let identity = resolve_session_identity(spec.identity_file, &vm_ssh_dir)?;
    let plan_res = prepare_host_key_checking(
        &known_hosts,
        spec.vm_id.as_str(),
        tkt.host_key_fingerprint.as_deref(),
    );
    let host_plan = plan_res?;
    let exe_buf = std::env::current_exe().ok();
    let exe = resolve_exe_fallback(exe_buf.as_deref());
    let proxy_cmd = build_proxy_command(exe, ctx, spec.vm_id)?;
    let ssh_bin = match spec.ssh_bin_override {
        Some(p) => p.to_path_buf(),
        None => ssh_program(),
    };

    if let HostKeyPlan::ProbeSha256BeforeAuth(expected_sha) = &host_plan {
        let probe_res = probe_and_pin_sha256_host_key(
            &ssh_bin,
            (&proxy_cmd, &user, spec.vm_id.as_str()),
            (&vm_ssh_dir, &known_hosts),
            expected_sha,
        );
        probe_res?;
    }

    let known_hosts_opt = format_known_hosts_option(&known_hosts)?;
    let strict_mode = match host_plan {
        HostKeyPlan::PinnedYes | HostKeyPlan::ProbeSha256BeforeAuth(_) => "yes",
        HostKeyPlan::Tofu => "accept-new",
    };

    let mut cmd = Command::new(&ssh_bin);
    cmd.arg("-o")
        .arg(format!("ProxyCommand={proxy_cmd}"))
        .arg("-o")
        .arg(known_hosts_opt)
        .arg("-o")
        .arg("HashKnownHosts=no")
        .arg("-o")
        .arg(format!("StrictHostKeyChecking={strict_mode}"))
        .arg("-l")
        .arg(&user);
    if let Some(id_file) = identity.as_deref() {
        cmd.arg("-i").arg(id_file);
    }
    for fwd in spec.port_forwards {
        cmd.arg("-L").arg(fwd);
    }
    cmd.arg("--").arg(spec.vm_id.as_str());
    for word in spec.remote_cmd {
        cmd.arg(word);
    }
    if let Some(file) = stdin_file {
        cmd.stdin(Stdio::from(file));
    }

    let status = spawn_status(&mut cmd, &ssh_bin, "OpenSSH client (`ssh`)")?;
    match session_failure(spec.vm_id, status) {
        None => Ok(()),
        Some(failure) => Err(failure),
    }
}

/// The status `ssh` exits with when it fails itself: it could not connect or authenticate, or
/// the connection dropped. Any other status is the remote command's (ssh(1), EXIT STATUS: "ssh
/// exits with the exit status of the remote command or with 255 if an error occurred").
const SSH_OWN_FAILURE: i32 = 255;

/// The failure an `ssh` session that ended with `status` reports, or `None` for a success.
/// OpenSSH's own failure, or an `ssh` ended by a signal, is `unavailable`; any other status is
/// the remote command's, `validation` as a sandbox command's is. Both are `partial`: the
/// remote command may have run, and a dropped connection also exits 255.
fn session_failure(vm_id: &VmId, status: std::process::ExitStatus) -> Option<Error> {
    if status.success() {
        return None;
    }
    let details = serde_json::json!({
        "vm_id": vm_id.as_str(),
        "exit_status": status.code(),
        "signal": status.signal(),
    });
    let failure = match (status.code(), status.signal()) {
        (Some(code), _) if code != SSH_OWN_FAILURE => Error::new(
            Failure::Validation,
            format!("the remote command or shell on the VM `{vm_id}` exited with status `{code}`"),
        ),
        (_, Some(signal)) => Error::new(
            Failure::Unavailable,
            format!("the SSH client for the VM `{vm_id}` was ended by signal `{signal}`"),
        ),
        _ => Error::new(
            Failure::Unavailable,
            format!(
                "the SSH session to the VM `{vm_id}` failed: `ssh` exited with status \
                 `{SSH_OWN_FAILURE}`"
            ),
        )
        .with_hint(format!(
            "check that the SSH key is authorized on `{vm_id}` and the VM has finished booting"
        )),
    };
    Some(
        failure
            .with_details(details)
            .with_side_effects(SideEffects::Partial),
    )
}

/// Runs a zero-auth OpenSSH key-exchange probe (`PubkeyAuthentication=no`,
/// `PasswordAuthentication=no`, `KbdInteractiveAuthentication=no`, `GSSAPIAuthentication=no`,
/// `HashKnownHosts=no`, `-N`) into an isolated mode-`0600` temporary `known_hosts` file, verifies
/// that the server presented at least one host key matching `expected_sha` in constant time, and
/// pins `<vm_id> <kind> <blob>` into `known_hosts` before any user authentication or stdin data is
/// ever sent.
fn probe_and_pin_sha256_host_key(
    ssh_bin: &Path,
    (proxy_cmd, user, vm_id): (&str, &str, &str),
    (vm_ssh_dir, known_hosts): (&Path, &Path),
    expected_sha: &str,
) -> Result<()> {
    let probe_token = new_idempotency_key()?;
    let probe_kh = vm_ssh_dir.join(format!(".probe_known_hosts.{probe_token}"));
    let _probe_file = create_probe_known_hosts(&probe_kh)?;
    let _cleanup = TempKnownHostsCleanup(probe_kh.clone());
    let probe_kh_opt = format_known_hosts_option(&probe_kh)?;

    let mut probe = Command::new(ssh_bin);
    probe
        .arg("-o")
        .arg(format!("ProxyCommand={proxy_cmd}"))
        .arg("-o")
        .arg(probe_kh_opt)
        .arg("-o")
        .arg("HashKnownHosts=no")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("PubkeyAuthentication=no")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=no")
        .arg("-o")
        .arg("GSSAPIAuthentication=no")
        .arg("-o")
        .arg("HostbasedAuthentication=no")
        .arg("-l")
        .arg(user)
        .arg("-N")
        .arg("--")
        .arg(vm_id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _probe_status = spawn_status(&mut probe, ssh_bin, "OpenSSH client (`ssh`)")?;
    let probed = read_known_host_entries_for_vm(&probe_kh, vm_id)?;
    let (kind, blob) = verify_sha256_entries(&probed, expected_sha, vm_id, &probe_kh)?;
    write_filtered_known_hosts(known_hosts, vm_id, Some(&format!("{vm_id} {kind} {blob}")))
}

fn resolve_exe_fallback(exe: Option<&Path>) -> &Path {
    match exe {
        Some(p) => p,
        None => Path::new("hippius"),
    }
}

fn spawn_status(cmd: &mut Command, bin: &Path, label: &str) -> Result<std::process::ExitStatus> {
    match cmd.status() {
        Ok(s) => Ok(s),
        Err(err) => Err(Error::new(
            Failure::Unavailable,
            format!(
                "cannot start {label} {}: {}",
                phrase::quote(bin.to_string_lossy()),
                phrase::io_reason(&err)
            ),
        )
        .with_hint(format!("install {label} and ensure it is on `PATH`"))),
    }
}

fn fs_ok<T>(res: std::io::Result<T>, action: &str, path: &Path) -> Result<T> {
    match res {
        Ok(v) => Ok(v),
        Err(err) => Err(Error::internal(format!(
            "cannot {action} {}: {}",
            phrase::quote(path.display()),
            phrase::io_reason(&err)
        ))),
    }
}

fn rustix_ok<T>(res: rustix::io::Result<T>, action: &str, path: &Path) -> Result<T> {
    match res {
        Ok(v) => Ok(v),
        Err(e) => fs_ok(Err(e.into()), action, path),
    }
}

fn fetch_verified_ssh_ticket(
    ctx: &Context<'_>,
    client: &Client,
    vm_id: &VmId,
    tkt_req: &hippius::Request,
) -> Result<VmSshTicket> {
    let resp = ctx.send(client, tkt_req)?;
    let doc = resp.document()?;
    let Ok(tkt) = serde_json::from_value::<VmSshTicket>(doc) else {
        return Err(resp
            .refused("an `ssh-ticket` body missing `ticket`, `ws_url`, `vm_id`, or `expires_in`"));
    };
    if tkt.vm_id != vm_id.as_str() {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the API returned an `ssh-ticket` for `{}` instead of requested VM `{vm_id}`",
                tkt.vm_id
            ),
        ));
    }
    validate_ws_url_for_api(&tkt.ws_url, &tkt.ticket, client.origin_str())?;
    Ok(tkt)
}

fn home_dir() -> Option<PathBuf> {
    context::env_os("HOME").map(PathBuf::from)
}

/// The OpenSSH client to run: `ssh` on `PATH`. A debug build runs the program
/// `HIPPIUS_TEST_SSH_BIN` names instead, so the test suite runs a fake; a release build has no
/// such variable, as with the poll interval (`commands::poll`).
fn ssh_program() -> PathBuf {
    #[cfg(debug_assertions)]
    let program = context::env_os("HIPPIUS_TEST_SSH_BIN");
    #[cfg(not(debug_assertions))]
    let program: Option<std::ffi::OsString> = None;
    let on_path = PathBuf::from("ssh");
    program.map_or(on_path, PathBuf::from)
}

/// The key generator to run: `ssh-keygen` on `PATH`, or in a debug build the program
/// `HIPPIUS_TEST_SSH_KEYGEN_BIN` names, as [`ssh_program`] does.
fn ssh_keygen_program() -> PathBuf {
    #[cfg(debug_assertions)]
    let program = context::env_os("HIPPIUS_TEST_SSH_KEYGEN_BIN");
    #[cfg(not(debug_assertions))]
    let program: Option<std::ffi::OsString> = None;
    let on_path = PathBuf::from("ssh-keygen");
    program.map_or(on_path, PathBuf::from)
}

fn resolve_ssh_user(flag_user: Option<&str>, ticket_user: Option<&str>) -> Result<String> {
    if let Some(u) = flag_user {
        return match ssh_login_user(u) {
            Ok(valid) => Ok(valid),
            Err(why) => Err(Error::usage(why, "pass a valid `--user <LOGIN>`")),
        };
    }
    let Some(u) = ticket_user.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_SSH_USER.to_owned());
    };
    // A login the API names that `ssh` cannot take is refused, not swapped for the default
    // user, which would log in as someone the caller did not choose.
    ssh_login_user(u).map_err(|why| {
        Error::new(
            Failure::Validation,
            format!(
                "the API names the login user {} for the VM, and {why}",
                phrase::quote(u)
            ),
        )
        .with_hint("pass `--user <LOGIN>` to choose the login user")
    })
}

pub(in crate::commands) fn validate_private_identity_file(
    path: &Path,
    flag: &'static str,
) -> Result<PathBuf> {
    if path == Path::new("-") {
        return Err(Error::usage(
            format!("`{flag}` requires a filesystem path and cannot read `-` (stdin)"),
            format!(
                "pass `{flag}` a mode-`0600` SSH private key file, such as `~/.ssh/id_ed25519`"
            ),
        ));
    }
    let input = Input {
        path,
        flag,
        what: "SSH private key",
    };
    let file = input.open_regular_file_for_vm_ssh_identity()?;
    let meta = fs_ok(file.metadata(), "stat", path)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::usage(
            format!(
                "{} has mode `{mode:04o}`, and OpenSSH refuses a private key open to group or \
                 other users",
                input.name()
            ),
            format!(
                "run `chmod 600 {}`",
                phrase::shell_word(&path.to_string_lossy())
            ),
        ));
    }
    Ok(prefix_leading_dash_path(path))
}

fn prefix_leading_dash_path(path: &Path) -> PathBuf {
    if path.to_string_lossy().starts_with('-') {
        Path::new(".").join(path)
    } else {
        path.to_path_buf()
    }
}

fn resolve_session_identity(explicit: Option<&Path>, vm_ssh_dir: &Path) -> Result<Option<PathBuf>> {
    if let Some(path) = explicit {
        return Ok(Some(path.to_path_buf()));
    }
    let default_id = vm_ssh_dir.join("id_ed25519");
    if default_id.exists() {
        let checked = validate_private_identity_file(&default_id, "--identity-file")?;
        return Ok(Some(checked));
    }
    Ok(None)
}

pub(in crate::commands) fn ensure_vm_ssh_dir_and_known_hosts(
    home: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf)> {
    let Some(home) = home.filter(|p| !p.as_os_str().is_empty()) else {
        return Err(Error::usage(
            "`HOME` is not set, so `~/.config/hippius/vm_ssh` cannot be located",
            "set `HOME` to the home directory",
        ));
    };
    let dot_config = home.join(".config");
    ensure_dir_step(&dot_config, false)?;
    let hippius_dir = dot_config.join("hippius");
    ensure_dir_step(&hippius_dir, true)?;
    let vm_ssh_dir = hippius_dir.join("vm_ssh");
    ensure_dir_step(&vm_ssh_dir, true)?;

    let known_hosts = vm_ssh_dir.join("known_hosts");
    ensure_private_known_hosts_file(&vm_ssh_dir, &known_hosts)?;
    Ok((vm_ssh_dir, known_hosts))
}

fn ensure_dir_step(dir: &Path, tighten_to_0700: bool) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::usage(
                    format!(
                        "{} must be a real directory, not a symlink or file",
                        phrase::quote(dir.display())
                    ),
                    "remove or replace the non-directory entry",
                ));
            }
        }
        Err(err) => {
            check_not_found_or_internal(&err, dir)?;
            // Created `0700` at once, so the directory is never open to others; the umask can
            // only clear bits. `~/.config` is the user's, so it gets the umask's mode.
            let mut builder = std::fs::DirBuilder::new();
            if tighten_to_0700 {
                builder.mode(0o700);
            }
            fs_ok(builder.create(dir), "create directory", dir)?;
            if tighten_to_0700 {
                // A directory this run created: a umask that cleared owner bits is undone.
                let perm_res = std::fs::set_permissions(dir, Permissions::from_mode(0o700));
                fs_ok(perm_res, "set mode `0700` on", dir)?;
            }
        }
    }
    if tighten_to_0700 {
        let meta = fs_ok(std::fs::symlink_metadata(dir), "stat", dir)?;
        if let Err(refused) = private_dir(&meta) {
            return Err(Error::usage(
                format!(
                    "the directory {} is unsafe for SSH keys ({refused:?})",
                    phrase::quote(dir.display())
                ),
                format!(
                    "run `chmod 700 {}`",
                    phrase::shell_word(&dir.to_string_lossy())
                ),
            ));
        }
    }
    Ok(())
}

fn check_not_found_or_internal(err: &std::io::Error, path: &Path) -> Result<()> {
    if err.kind() == std::io::ErrorKind::NotFound {
        Ok(())
    } else {
        fs_ok(
            Err(std::io::Error::new(err.kind(), err.to_string())),
            "inspect",
            path,
        )
    }
}

/// Creates `known_hosts` empty with mode `0600` when it is missing, or checks the one that is
/// there: a regular file of this user with no bits for the group or others. An existing
/// file's mode is never changed (tenet 8); one open to others is refused with the `chmod`
/// that fixes it.
fn ensure_private_known_hosts_file(vm_ssh_dir: &Path, known_hosts: &Path) -> Result<()> {
    let raw_dir = rustix::fs::open(
        vm_ssh_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let dir_fd = rustix_ok(raw_dir, "open", vm_ssh_dir)?;
    let create_new =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(&dir_fd, "known_hosts", create_new, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => {
            // A file this run created: the umask may have cleared owner bits at the open.
            let perm_res = File::from(fd).set_permissions(Permissions::from_mode(0o600));
            return fs_ok(perm_res, "set mode `0600` on", known_hosts);
        }
        Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return rustix_ok(Err(e), "create", known_hosts),
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat_known_hosts(&dir_fd, "known_hosts", flags, known_hosts)?;
    let meta = fs_ok(file.metadata(), "stat", known_hosts)?;
    check_file_uid(meta.uid(), rustix::process::geteuid().as_raw(), known_hosts)?;
    if !meta.is_file() {
        return Err(Error::usage(
            format!(
                "{} is not a regular file",
                phrase::quote(known_hosts.display())
            ),
            "remove the non-regular `known_hosts` entry",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::usage(
            format!(
                "{} has mode `{mode:04o}`, with bits for the group or others, and it holds the \
                 host keys pinned for your VMs",
                phrase::quote(known_hosts.display())
            ),
            format!(
                "run `chmod 600 {}`",
                phrase::shell_word(&known_hosts.to_string_lossy())
            ),
        ));
    }
    Ok(())
}

fn openat_known_hosts(
    dir_fd: &rustix::fd::OwnedFd,
    name: &str,
    flags: OFlags,
    known_hosts: &Path,
) -> Result<File> {
    match rustix::fs::openat(dir_fd, name, flags, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => Ok(File::from(fd)),
        Err(e) => {
            let io_err: std::io::Error = e.into();
            Err(Error::usage(
                format!(
                    "cannot open {} safely (symlinks are refused): {}",
                    phrase::quote(known_hosts.display()),
                    phrase::io_reason(&io_err)
                ),
                format!(
                    "ensure {} is a regular file owned by the current user with mode `0600`",
                    phrase::quote(known_hosts.display())
                ),
            ))
        }
    }
}

fn check_file_uid(uid: u32, euid: u32, path: &Path) -> Result<()> {
    if uid != euid && euid != 0 {
        return Err(Error::usage(
            format!("{} belongs to another user", phrase::quote(path.display())),
            "remove the foreign `known_hosts` file",
        ));
    }
    Ok(())
}

/// Resolves or auto-generates `~/.config/hippius/vm_ssh/id_ed25519` (`0600`) and `.pub` via
/// `ssh-keygen` ([`ssh_keygen_program`]), never deleting an existing
/// `id_ed25519` private key if `id_ed25519.pub` is missing.
pub(in crate::commands) fn ensure_or_generate_default_vm_ssh_keypair(
    vm_ssh_dir: &Path,
) -> Result<(PathBuf, String)> {
    let keygen_bin = ssh_keygen_program();
    ensure_or_generate_vm_ssh_keypair_with_bin(vm_ssh_dir, &keygen_bin)
}

/// The error of a public key that was derived from `priv_path` and could not be saved at
/// `pub_path`: `usage` when the file could not be created, since removing what is there fixes
/// it, and `internal` when it was created and could not be written.
fn unsaved_public_key(error: files::NewFileError, priv_path: &Path, pub_path: &Path) -> Error {
    let derived = |why: String| {
        format!(
            "the public key of the SSH private key {} was derived, and {why}",
            phrase::quote(priv_path.display())
        )
    };
    match error {
        files::NewFileError::Create(why) => Error::usage(
            derived(why),
            format!(
                "remove what is at {}, or pass `--ssh-identity-file <PATH>`",
                phrase::quote(pub_path.display())
            ),
        ),
        files::NewFileError::Write(why) => Error::internal(derived(why)),
    }
}

fn ensure_or_generate_vm_ssh_keypair_with_bin(
    vm_ssh_dir: &Path,
    keygen_bin: &Path,
) -> Result<(PathBuf, String)> {
    let priv_path = vm_ssh_dir.join("id_ed25519");
    let pub_path = vm_ssh_dir.join("id_ed25519.pub");
    if priv_path.exists() {
        let checked_priv = validate_private_identity_file(&priv_path, "--ssh-identity-file")?;
        if pub_path.exists() {
            let pub_line = read_public_key(&pub_path, "--ssh-identity-file")?;
            return Ok((checked_priv, pub_line));
        }
        let derived = derive_and_save_missing_pubkey(keygen_bin, &checked_priv, &pub_path)?;
        return Ok((checked_priv, derived));
    }
    drop(std::fs::remove_file(&pub_path));
    let mut cmd = Command::new(keygen_bin);
    cmd.args([
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "hippius-vm-ssh",
        "-f",
    ])
    .arg(&priv_path)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let status = spawn_status(&mut cmd, keygen_bin, "OpenSSH (`ssh-keygen`)")?;
    if !status.success() {
        return Err(Error::internal(format!(
            "{} failed while generating {}",
            phrase::quote(keygen_bin.to_string_lossy()),
            phrase::quote(priv_path.display())
        )));
    }
    let perm_res = std::fs::set_permissions(&priv_path, Permissions::from_mode(0o600));
    fs_ok(perm_res, "set mode `0600` on", &priv_path)?;
    let checked_priv = validate_private_identity_file(&priv_path, "--ssh-identity-file")?;
    let pub_line = read_public_key(&pub_path, "--ssh-identity-file")?;
    Ok((checked_priv, pub_line))
}

fn derive_and_save_missing_pubkey(
    keygen_bin: &Path,
    priv_path: &Path,
    pub_path: &Path,
) -> Result<String> {
    let out_opt = Command::new(keygen_bin)
        .args(["-y", "-f"])
        .arg(priv_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok();
    if let Some(out) = out_opt.filter(|o| o.status.success()) {
        let text = String::from_utf8_lossy(&out.stdout);
        let trimmed = text.trim();
        if trimmed.lines().count() == 1 && is_public_key(trimmed) {
            // Derived: a failure now is the write's, and says so.
            return match files::write_new(pub_path, format!("{trimmed}\n").as_bytes()) {
                Ok(()) => Ok(trimmed.to_owned()),
                Err(error) => Err(unsaved_public_key(error, priv_path, pub_path)),
            };
        }
    }
    Err(Error::new(
        Failure::Validation,
        format!(
            "existing SSH private key {} has no matching {} and its public key could not be \
             derived automatically",
            phrase::quote(priv_path.display()),
            phrase::quote(pub_path.display())
        ),
    )
    .with_hint(format!(
        "restore {} or pass `--ssh-identity-file <PATH>` / `--ssh-key-id <ID>`",
        phrase::quote(pub_path.display())
    )))
}

fn prepare_host_key_checking(
    known_hosts: &Path,
    vm_id: &str,
    expected_fp: Option<&str>,
) -> Result<HostKeyPlan> {
    let Some(trimmed) = expected_fp.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(HostKeyPlan::Tofu);
    };
    if is_public_key(trimmed) {
        let mut words = trimmed.split_ascii_whitespace();
        let kind = words.next().unwrap_or_default();
        let blob = words.next().unwrap_or_default();
        write_filtered_known_hosts(known_hosts, vm_id, Some(&format!("{vm_id} {kind} {blob}")))?;
        return Ok(HostKeyPlan::PinnedYes);
    }
    if let Some(b64_digest) = trimmed.strip_prefix("SHA256:")
        && b64_digest.len() == 43
        && b64_digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        let existing = read_known_host_entries_for_vm(known_hosts, vm_id)?;
        if existing.is_empty() {
            return Ok(HostKeyPlan::ProbeSha256BeforeAuth(trimmed.to_owned()));
        }
        verify_sha256_entries(&existing, trimmed, vm_id, known_hosts)?;
        return Ok(HostKeyPlan::PinnedYes);
    }
    Err(Error::new(
        Failure::Validation,
        format!("the API returned an unsupported `host_key_fingerprint` format `{trimmed}`"),
    ))
}

/// Checks that every entry's key has the fingerprint `expected_sha`, and returns the first:
/// an empty list is refused, so the caller never indexes one.
fn verify_sha256_entries<'e>(
    entries: &'e [(String, String)],
    expected_sha: &str,
    vm_id: &str,
    known_hosts: &Path,
) -> Result<&'e (String, String)> {
    let Some(first) = entries.first() else {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "could not verify SSH host key for `{vm_id}` against control-plane \
                 `host_key_fingerprint` `{expected_sha}`: no host key was recorded in {}",
                phrase::quote(known_hosts.display())
            ),
        ));
    };
    let all_match = entries.iter().all(|(kind, blob)| {
        is_public_key(&format!("{kind} {blob}"))
            && openssh_sha256_fingerprint(blob)
                .is_some_and(|fp| ct_eq(fp.as_bytes(), expected_sha.as_bytes()))
    });
    if all_match {
        return Ok(first);
    }
    Err(Error::new(
        Failure::Validation,
        format!(
            "SSH host key for `{vm_id}` in {} does not match control-plane \
             `host_key_fingerprint` `{expected_sha}`",
            phrase::quote(known_hosts.display())
        ),
    )
    .with_hint(format!(
        "inspect {} before reconnecting if the VM was recreated",
        phrase::quote(known_hosts.display())
    )))
}

fn read_known_host_entries_for_vm(
    known_hosts: &Path,
    vm_id: &str,
) -> Result<Vec<(String, String)>> {
    let Ok(mut file) = open_regular(known_hosts) else {
        return Err(Error::usage(
            format!(
                "{} is not a regular file",
                phrase::quote(known_hosts.display())
            ),
            "remove the non-regular `known_hosts` entry",
        ));
    };
    let mut bytes = Vec::new();
    fs_ok(file.read_to_end(&mut bytes), "read", known_hosts)?;
    let text = known_hosts_text(&bytes, known_hosts)?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let hosts = parts.next().unwrap_or_default();
        let kind = parts.next().unwrap_or_default();
        let Some(blob) = parts.next() else { continue };
        if hosts.split(',').any(|h| h == vm_id) {
            entries.push((kind.to_owned(), blob.to_owned()));
        }
    }
    Ok(entries)
}

/// Reads `known_hosts` bytes as text. A file that is not UTF-8 is `usage`, on the read that
/// checks a pinned fingerprint as on the rewrite, and is left as it is.
fn known_hosts_text<'b>(bytes: &'b [u8], known_hosts: &Path) -> Result<&'b str> {
    let quoted = phrase::quote(known_hosts.display());
    std::str::from_utf8(bytes).map_err(|_| {
        Error::usage(
            format!("{quoted} is not UTF-8 text, so hippius leaves it as it is"),
            format!("remove the lines that are not UTF-8 text from {quoted}"),
        )
    })
}

/// Replaces every line of `known_hosts` whose host field names `vm_id` with `append_line`, or
/// only removes them. The file is read and rewritten under its lock, through a temporary file,
/// a sync, and a rename, so a crash or a concurrent run never leaves it cut short. A file that
/// cannot be read, or is not UTF-8 text, is refused and left as it is: rewriting it from what
/// could be read would drop every other VM's pinned key.
fn write_filtered_known_hosts(
    known_hosts: &Path,
    vm_id: &str,
    append_line: Option<&str>,
) -> Result<()> {
    let what = "the VM SSH `known_hosts` file";
    let holds = "the host keys pinned for your VMs";
    rewrite_private_file(known_hosts, "HOME", what, holds, |existing| {
        let existing = known_hosts_text(existing, known_hosts)?;
        let mut out = String::with_capacity(existing.len());
        for line in existing.lines() {
            let host_field = line.split_ascii_whitespace().next().unwrap_or_default();
            if !host_field.split(',').any(|h| h == vm_id) {
                out.push_str(line);
                out.push('\n');
            }
        }
        if let Some(added) = append_line {
            out.push_str(added);
            out.push('\n');
        }
        Ok(out.into_bytes())
    })
}

/// Creates the probe's own `known_hosts` file, empty and mode `0600`, under a name no file has
/// yet, never through a symlink.
fn create_probe_known_hosts(probe_kh: &Path) -> Result<File> {
    let parent = parent_or_dot(probe_kh);
    let name = probe_kh.file_name().unwrap_or_default();
    let raw_dir = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let dir_fd = rustix_ok(raw_dir, "open", parent)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let raw_file = rustix::fs::openat(&dir_fd, name, flags, Mode::RUSR | Mode::WUSR);
    let file = File::from(rustix_ok(raw_file, "create", probe_kh)?);
    // A new file: the umask may have cleared owner bits at the open.
    let perm_res = file.set_permissions(Permissions::from_mode(0o600));
    fs_ok(perm_res, "set mode `0600` on", probe_kh)?;
    Ok(file)
}

fn parent_or_dot(path: &Path) -> &Path {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p,
        None => Path::new("."),
    }
}

fn format_known_hosts_option(known_hosts: &Path) -> Result<String> {
    let Some(s) = known_hosts.to_str() else {
        return Err(Error::usage(
            "the `known_hosts` path under `HOME` is not valid UTF-8",
            "set `HOME` to a UTF-8 directory path",
        ));
    };
    if s.contains(['"', '\0', '\r', '\n']) {
        return Err(Error::usage(
            "the `known_hosts` path under `HOME` holds a quote or newline that OpenSSH options \
             cannot take",
            "set `HOME` to a path without `\"` or newline characters",
        ));
    }
    let escaped = s.replace('%', "%%");
    if escaped.contains(' ') {
        Ok(format!("UserKnownHostsFile=\"{escaped}\""))
    } else {
        Ok(format!("UserKnownHostsFile={escaped}"))
    }
}

/// Builds a shell-quoted and OpenSSH `%`-escaped `ProxyCommand` invoking `<exe> compute vms
/// ssh-proxy <vm_id>` with non-secret global selector flags and zero tokens in argv.
pub(in crate::commands) fn build_proxy_command(
    exe: &Path,
    ctx: &Context<'_>,
    vm_id: &VmId,
) -> Result<String> {
    let Some(exe_str) = exe.to_str() else {
        return Err(Error::internal(
            "current `hippius` executable path is not valid UTF-8 for OpenSSH `ProxyCommand`",
        ));
    };
    let mut words = Vec::with_capacity(10);
    words.push(single_quote_proxy_word(
        exe_str,
        "`hippius` executable path",
    )?);
    let g = ctx.global();
    for (flag, val) in [
        ("--profile", g.profile.as_deref()),
        ("--api-url", g.api_url.as_deref()),
        ("--account", g.account.as_deref()),
        ("--project", g.project.as_deref()),
        ("--billing", g.billing.as_deref()),
    ] {
        if let Some(v) = val {
            words.push(single_quote_proxy_word(&format!("{flag}={v}"), flag)?);
        }
    }
    for word in ["compute", "vms", "ssh-proxy", vm_id.as_str()] {
        words.push(single_quote_proxy_word(word, "command argument")?);
    }
    Ok(words.join(" ").replace('%', "%%"))
}

fn single_quote_proxy_word(word: &str, what: &str) -> Result<String> {
    if word.contains(['\0', '\r', '\n']) {
        return Err(Error::usage(
            format!("{what} cannot hold NUL or newline characters in OpenSSH `ProxyCommand`"),
            "remove newline or NUL characters from the path or flag value",
        ));
    }
    let escaped = word.replace('\'', "'\\''");
    Ok(format!("'{escaped}'"))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use clap::Parser as _;

    use super::*;
    use crate::cli::Cli;

    #[test]
    fn proxy_command_and_low_level_helpers_cover_every_branch() {
        let cli = Cli::try_parse_from([
            "hippius",
            "--profile",
            "dev's",
            "--api-url",
            "https://api.example.com:8443/v1%20x",
            "--account",
            "acct_1",
            "--project",
            "proj_1",
            "--billing",
            "bill_1",
            "version",
        ])
        .unwrap();
        let term = crate::output::Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &term,
            crate::output::Mode::Json,
            &[],
            crate::spec::Asks::Never,
        );
        let vm_id = VmId::parse("vm-1a2b").unwrap();
        let cmd = build_proxy_command(Path::new("/opt/my bin/hippius%1"), &ctx, &vm_id).unwrap();
        assert_eq!(
            cmd,
            "'/opt/my bin/hippius%%1' '--profile=dev'\\''s' \
             '--api-url=https://api.example.com:8443/v1%%20x' '--account=acct_1' \
             '--project=proj_1' '--billing=bill_1' 'compute' 'vms' 'ssh-proxy' 'vm-1a2b'"
        );
        let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/\xff"));
        assert!(build_proxy_command(non_utf8, &ctx, &vm_id).is_err());
        assert!(format_known_hosts_option(non_utf8).is_err());
        assert!(single_quote_proxy_word("bad\nline", "flag").is_err());
        let newline_exe = build_proxy_command(Path::new("/tmp/bad\nline"), &ctx, &vm_id);
        assert_eq!(
            newline_exe.unwrap_err().to_string(),
            "`hippius` executable path cannot hold NUL or newline characters in OpenSSH `ProxyCommand`"
        );

        assert_eq!(resolve_exe_fallback(None), Path::new("hippius"));
        assert_eq!(
            resolve_exe_fallback(Some(Path::new("/bin/hippius"))),
            Path::new("/bin/hippius")
        );
        assert_eq!(parent_or_dot(Path::new("bare.txt")), Path::new("."));
        assert_eq!(parent_or_dot(Path::new("/tmp/bare.txt")), Path::new("/tmp"));
        assert_eq!(
            prefix_leading_dash_path(Path::new("-dashkey")),
            Path::new("./-dashkey")
        );
        assert_eq!(
            prefix_leading_dash_path(Path::new("normal")),
            Path::new("normal")
        );
        check_file_uid(1000, 1000, Path::new("/tmp/kh")).unwrap();
        check_file_uid(1000, 0, Path::new("/tmp/kh")).unwrap();
        assert!(check_file_uid(2000, 1000, Path::new("/tmp/kh")).is_err());
        check_not_found_or_internal(
            &std::io::Error::from(std::io::ErrorKind::NotFound),
            Path::new("/tmp/x"),
        )
        .unwrap();
        assert!(
            check_not_found_or_internal(
                &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                Path::new("/tmp/x")
            )
            .is_err()
        );
        assert_eq!(fs_ok(Ok(7_u8), "read", Path::new("/tmp/x")).unwrap(), 7);
        assert!(
            fs_ok::<()>(
                Err(std::io::Error::other("io")),
                "read",
                Path::new("/tmp/x")
            )
            .is_err()
        );
        assert_eq!(rustix_ok(Ok(9_u8), "open", Path::new("/tmp/x")).unwrap(), 9);
        assert!(
            rustix_ok::<()>(Err(rustix::io::Errno::NOENT), "open", Path::new("/tmp/x")).is_err()
        );
        let mut missing_cmd = Command::new("/nonexistent/hippius-missing-ssh-binary");
        assert!(spawn_status(&mut missing_cmd, Path::new("missing-ssh"), "OpenSSH").is_err());

        assert_eq!(
            format_known_hosts_option(Path::new("/tmp/a/known_hosts")).unwrap(),
            "UserKnownHostsFile=/tmp/a/known_hosts"
        );
        assert_eq!(
            format_known_hosts_option(Path::new("/tmp/my dir%1/known_hosts")).unwrap(),
            "UserKnownHostsFile=\"/tmp/my dir%%1/known_hosts\""
        );
        assert!(format_known_hosts_option(Path::new("/tmp/bad\"quote/known_hosts")).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises pre-auth KEX probe, known_hosts pinning, missing-.pub safety, and identity checks"
    )]
    fn host_key_pinning_kex_probe_and_missing_pub_preservation_cover_every_branch() {
        let dir = std::env::temp_dir().join(format!("hippius-vmssh-unit-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let (vm_ssh_dir, kh) = ensure_vm_ssh_dir_and_known_hosts(Some(dir.clone())).unwrap();
        let _ = ensure_vm_ssh_dir_and_known_hosts(Some(dir.clone())).unwrap();
        assert_eq!(
            std::fs::metadata(&vm_ssh_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&kh).unwrap().permissions().mode() & 0o600,
            0o600
        );
        assert!(ensure_vm_ssh_dir_and_known_hosts(None).is_err());

        let bad_home = dir.join("bad_home");
        std::fs::create_dir_all(&bad_home).unwrap();
        std::fs::write(bad_home.join(".config"), b"file").unwrap();
        assert!(ensure_vm_ssh_dir_and_known_hosts(Some(bad_home)).is_err());
        let missing_parent = dir.join("no_such_parent/child_dir");
        assert!(ensure_dir_step(&missing_parent, true).is_err());
        assert!(create_probe_known_hosts(&dir.join("no_such_parent/known_hosts")).is_err());

        std::fs::set_permissions(&vm_ssh_dir, Permissions::from_mode(0o777)).unwrap();
        assert!(ensure_dir_step(&vm_ssh_dir, true).is_err());
        std::fs::set_permissions(&vm_ssh_dir, Permissions::from_mode(0o700)).unwrap();

        let sym_home = dir.join("sym_home");
        let sym_vm_dir = sym_home.join(".config/hippius/vm_ssh");
        std::fs::create_dir_all(&sym_vm_dir).unwrap();
        std::fs::set_permissions(
            sym_home.join(".config/hippius"),
            Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&sym_vm_dir, Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&kh, sym_vm_dir.join("known_hosts")).unwrap();
        assert!(ensure_vm_ssh_dir_and_known_hosts(Some(sym_home)).is_err());

        let sym_kh = vm_ssh_dir.join("sym_kh");
        std::os::unix::fs::symlink(&kh, &sym_kh).unwrap();
        assert!(read_known_host_entries_for_vm(&sym_kh, "vm-1").is_err());
        assert!(create_probe_known_hosts(&sym_kh).is_err());

        assert_eq!(
            resolve_ssh_user(Some("debian"), Some("ubuntu")).unwrap(),
            "debian"
        );
        assert_eq!(resolve_ssh_user(None, Some("debian")).unwrap(), "debian");
        assert_eq!(resolve_ssh_user(None, None).unwrap(), "ubuntu");
        assert_eq!(resolve_ssh_user(None, Some("  ")).unwrap(), "ubuntu");
        assert!(resolve_ssh_user(Some("-bad"), None).is_err());

        assert_eq!(
            prepare_host_key_checking(&kh, "vm-1", None).unwrap(),
            HostKeyPlan::Tofu
        );
        assert_eq!(
            prepare_host_key_checking(&kh, "vm-1", Some("  ")).unwrap(),
            HostKeyPlan::Tofu
        );

        let expected_sha = "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0";
        assert_eq!(
            prepare_host_key_checking(&kh, "vm-1", Some(expected_sha)).unwrap(),
            HostKeyPlan::ProbeSha256BeforeAuth(expected_sha.to_owned())
        );
        // Empty entries MUST fail closed!
        assert!(verify_sha256_entries(&[], expected_sha, "vm-1", &kh).is_err());

        // Pre-auth KEX probe script test: empty probe fails closed, wrong key fails closed,
        // matching key pins `<vm_id> ssh-ed25519 YWJj` into `known_hosts`!
        let probe_script = dir.join("mock_probe_ssh.sh");
        std::fs::write(
            &probe_script,
            b"#!/bin/sh\n\
              kh=\"\"\n\
              for a in \"$@\"; do\n\
                case \"$a\" in\n\
                  UserKnownHostsFile=*) kh=\"${a#UserKnownHostsFile=}\"; kh=\"${kh#\\\"}\"; kh=\"${kh%\\\"}\" ;;\n\
                esac\n\
              done\n\
              if [ -n \"$MOCK_PROBE_LINE\" ] && [ -n \"$kh\" ]; then\n\
                printf '%s\\n' \"$MOCK_PROBE_LINE\" >> \"$kh\"\n\
              fi\n\
              exit 255\n",
        )
        .unwrap();
        std::fs::set_permissions(&probe_script, Permissions::from_mode(0o700)).unwrap();
        // Empty probe (writes nothing) -> fails closed, known_hosts stays empty.
        assert!(
            probe_and_pin_sha256_host_key(
                &probe_script,
                ("'hippius'", "ubuntu", "vm-1"),
                (&vm_ssh_dir, &kh),
                expected_sha,
            )
            .is_err()
        );
        assert_eq!(
            read_known_host_entries_for_vm(&kh, "vm-1").unwrap(),
            Vec::<(String, String)>::new()
        );

        // Write a mock probe that always writes the matching key.
        std::fs::write(
            &probe_script,
            b"#!/bin/sh\n\
              for a in \"$@\"; do\n\
                case \"$a\" in\n\
                  UserKnownHostsFile=*) kh=\"${a#UserKnownHostsFile=}\"; kh=\"${kh#\\\"}\"; kh=\"${kh%\\\"}\" ;;\n\
                esac\n\
              done\n\
              printf 'vm-1 ssh-ed25519 YWJj\\n' >> \"$kh\"\n\
              exit 255\n",
        )
        .unwrap();
        std::fs::set_permissions(&probe_script, Permissions::from_mode(0o700)).unwrap();
        let wrong_sha = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(
            probe_and_pin_sha256_host_key(
                &probe_script,
                ("'hippius'", "ubuntu", "vm-1"),
                (&vm_ssh_dir, &kh),
                wrong_sha,
            )
            .is_err()
        );
        probe_and_pin_sha256_host_key(
            &probe_script,
            ("'hippius'", "ubuntu", "vm-1"),
            (&vm_ssh_dir, &kh),
            expected_sha,
        )
        .unwrap();

        std::fs::write(
            &kh,
            "# comment\n\nshortline\nvm-other ssh-ed25519 YWJj\nvm-1 ssh-ed25519 YWJj\n",
        )
        .unwrap();
        assert_eq!(
            prepare_host_key_checking(&kh, "vm-1", Some(expected_sha)).unwrap(),
            HostKeyPlan::PinnedYes
        );
        assert!(prepare_host_key_checking(&kh, "vm-1", Some(wrong_sha)).is_err());
        assert_eq!(
            prepare_host_key_checking(&kh, "vm-1", Some("ssh-ed25519 YWJj host")).unwrap(),
            HostKeyPlan::PinnedYes
        );
        write_filtered_known_hosts(&kh, "vm-1", None).unwrap();
        assert_eq!(
            read_known_host_entries_for_vm(&kh, "vm-1").unwrap(),
            Vec::<(String, String)>::new()
        );

        assert!(prepare_host_key_checking(&kh, "vm-1", Some("SHA256:short")).is_err());
        assert!(prepare_host_key_checking(&kh, "vm-1", Some("MD5:11:22")).is_err());

        // Missing `.pub` NEVER deletes existing `id_ed25519`!
        let default_priv = vm_ssh_dir.join("id_ed25519");
        let default_pub = vm_ssh_dir.join("id_ed25519.pub");
        std::fs::write(&default_priv, b"precious-existing-private-key").unwrap();
        std::fs::set_permissions(&default_priv, Permissions::from_mode(0o600)).unwrap();
        let fail_keygen = dir.join("fail_keygen.sh");
        std::fs::write(&fail_keygen, b"#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fail_keygen, Permissions::from_mode(0o700)).unwrap();
        assert!(ensure_or_generate_vm_ssh_keypair_with_bin(&vm_ssh_dir, &fail_keygen).is_err());
        let bad_out_keygen = dir.join("bad_out_keygen.sh");
        std::fs::write(&bad_out_keygen, b"#!/bin/sh\nprintf 'not-a-pubkey\\n'\n").unwrap();
        std::fs::set_permissions(&bad_out_keygen, Permissions::from_mode(0o700)).unwrap();
        assert!(ensure_or_generate_vm_ssh_keypair_with_bin(&vm_ssh_dir, &bad_out_keygen).is_err());
        assert_eq!(
            std::fs::read(&default_priv).unwrap(),
            b"precious-existing-private-key"
        );
        let ok_derive_keygen = dir.join("derive_keygen.sh");
        std::fs::write(
            &ok_derive_keygen,
            b"#!/bin/sh\nprintf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g derived@hippius\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&ok_derive_keygen, Permissions::from_mode(0o700)).unwrap();
        let (kept_priv, derived_pub) =
            ensure_or_generate_vm_ssh_keypair_with_bin(&vm_ssh_dir, &ok_derive_keygen).unwrap();
        assert_eq!(kept_priv, default_priv);
        assert!(derived_pub.contains("derived@hippius"));
        assert!(default_pub.exists());
        assert_eq!(
            std::fs::read(&default_priv).unwrap(),
            b"precious-existing-private-key"
        );

        assert!(validate_private_identity_file(Path::new("-"), "--identity-file").is_err());
        let open_key = dir.join("open_key");
        std::fs::write(&open_key, b"priv").unwrap();
        std::fs::set_permissions(&open_key, Permissions::from_mode(0o644)).unwrap();
        assert!(validate_private_identity_file(&open_key, "--identity-file").is_err());
        std::fs::set_permissions(&open_key, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            validate_private_identity_file(&open_key, "--identity-file").unwrap(),
            open_key
        );
        assert!(
            resolve_session_identity(Some(&open_key), &vm_ssh_dir)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            resolve_session_identity(None, &vm_ssh_dir).unwrap(),
            Some(default_priv)
        );
        drop(std::fs::remove_file(vm_ssh_dir.join("id_ed25519")));
        assert_eq!(resolve_session_identity(None, &vm_ssh_dir).unwrap(), None);

        drop(std::fs::remove_dir_all(&dir));
    }

    /// A fresh `HOME` with `~/.config/hippius/vm_ssh/known_hosts` made by the real code.
    fn fresh_home(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let home =
            std::env::temp_dir().join(format!("hippius-vmssh-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&home));
        std::fs::create_dir_all(&home).unwrap();
        let (vm_ssh_dir, kh) = ensure_vm_ssh_dir_and_known_hosts(Some(home.clone())).unwrap();
        (home, vm_ssh_dir, kh)
    }

    #[test]
    fn known_hosts_rewrite_keeps_other_vms_and_refuses_what_it_cannot_read() {
        let (home, _, kh) = fresh_home("rewrite");
        std::fs::write(
            &kh,
            "vm-other ssh-ed25519 T1RIRVI=\nvm-1 ssh-ed25519 T0xE\n",
        )
        .unwrap();
        write_filtered_known_hosts(&kh, "vm-1", Some("vm-1 ssh-ed25519 TkVX")).unwrap();
        assert_eq!(
            std::fs::read_to_string(&kh).unwrap(),
            "vm-other ssh-ed25519 T1RIRVI=\nvm-1 ssh-ed25519 TkVX\n"
        );
        assert_eq!(
            std::fs::metadata(&kh).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // One byte that is not UTF-8 used to make the read fail silently, and the rewrite
        // kept only the new line, dropping every other VM's pinned key.
        let not_utf8 = b"vm-other ssh-ed25519 T1RIRVI=\n# caf\xe9\nvm-1 ssh-ed25519 T0xE\n";
        std::fs::write(&kh, not_utf8).unwrap();
        let refused =
            write_filtered_known_hosts(&kh, "vm-1", Some("vm-1 ssh-ed25519 TkVX")).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Usage, "{refused}");
        assert!(refused.message().contains("not UTF-8"), "{refused}");
        assert_eq!(std::fs::read(&kh).unwrap(), not_utf8);

        // A `SHA256:` fingerprint reads the file first, to look for a pinned key: the same
        // file is the same `usage` refusal there, with the hint, and is not touched.
        let sha = "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0";
        let refused = prepare_host_key_checking(&kh, "vm-1", Some(sha)).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Usage, "{refused}");
        let (msg, hint) = (refused.message(), refused.hint().unwrap_or_default());
        assert!(msg.contains("leaves it as it is"), "{refused}");
        assert!(hint.starts_with("remove the lines"), "{refused}");
        assert_eq!(std::fs::read(&kh).unwrap(), not_utf8);
        let leftovers: Vec<_> = std::fs::read_dir(kh.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".known_hosts.") && n != ".known_hosts.lock")
            .collect();
        assert_eq!(leftovers, Vec::<String>::new());
        drop(std::fs::remove_dir_all(&home));
    }

    #[test]
    fn an_existing_known_hosts_mode_is_refused_never_changed() {
        let (home, _, kh) = fresh_home("mode");
        std::fs::set_permissions(&kh, Permissions::from_mode(0o644)).unwrap();
        let refused = ensure_vm_ssh_dir_and_known_hosts(Some(home.clone())).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Usage, "{refused}");
        assert!(
            refused
                .hint()
                .is_some_and(|h| h.starts_with("run `chmod 600 ")),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::metadata(&kh).unwrap().permissions().mode() & 0o777,
            0o644
        );
        std::fs::set_permissions(&kh, Permissions::from_mode(0o400)).unwrap();
        ensure_vm_ssh_dir_and_known_hosts(Some(home.clone())).unwrap();
        assert_eq!(
            std::fs::metadata(&kh).unwrap().permissions().mode() & 0o777,
            0o400
        );
        drop(std::fs::remove_dir_all(&home));
    }

    #[test]
    fn ssh_own_failure_and_a_remote_command_failure_are_told_apart() {
        let vm = VmId::parse("vm-1a2b").unwrap();
        assert!(session_failure(&vm, std::process::ExitStatus::from_raw(0)).is_none());

        let remote = session_failure(&vm, std::process::ExitStatus::from_raw(3 << 8)).unwrap();
        assert_eq!(remote.code(), hippius::Code::Validation);
        assert!(matches!(remote.side_effects(), SideEffects::Partial));
        assert_eq!(
            remote.details().unwrap()["exit_status"],
            serde_json::json!(3)
        );
        assert!(remote.message().contains("remote command"), "{remote}");

        let own = session_failure(&vm, std::process::ExitStatus::from_raw(255 << 8)).unwrap();
        assert_eq!(own.code(), hippius::Code::Unavailable);
        assert!(matches!(own.side_effects(), SideEffects::Partial));
        assert_eq!(
            own.details().unwrap()["exit_status"],
            serde_json::json!(255)
        );
        assert!(own.hint().is_some_and(|h| h.contains("authorized")));

        let killed = session_failure(&vm, std::process::ExitStatus::from_raw(9)).unwrap();
        assert_eq!(killed.code(), hippius::Code::Unavailable);
        assert_eq!(killed.details().unwrap()["signal"], serde_json::json!(9));
        assert_eq!(
            killed.details().unwrap()["exit_status"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn a_login_user_the_api_names_that_ssh_cannot_take_is_refused() {
        let refused = resolve_ssh_user(None, Some("-oProxyCommand=x")).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Validation);
        assert!(refused.hint().is_some_and(|h| h.contains("--user")));
        assert_eq!(
            resolve_ssh_user(Some("admin"), Some("-oProxyCommand=x")).unwrap(),
            "admin"
        );
    }

    #[test]
    fn a_derived_public_key_that_cannot_be_saved_says_so() {
        let (home, vm_ssh_dir, _) = fresh_home("pubsave");
        let priv_path = vm_ssh_dir.join("id_ed25519");
        std::fs::write(&priv_path, b"key").unwrap();
        std::fs::set_permissions(&priv_path, Permissions::from_mode(0o600)).unwrap();
        // A dangling link: `exists()` is false, and the exclusive create refuses it.
        std::os::unix::fs::symlink(home.join("nowhere"), vm_ssh_dir.join("id_ed25519.pub"))
            .unwrap();
        let keygen = home.join("keygen.sh");
        std::fs::write(
            &keygen,
            b"#!/bin/sh\nprintf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g d\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&keygen, Permissions::from_mode(0o700)).unwrap();
        let refused = ensure_or_generate_vm_ssh_keypair_with_bin(&vm_ssh_dir, &keygen).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Usage, "{refused}");
        assert!(refused.message().contains("was derived"), "{refused}");
        assert!(
            !refused.message().contains("could not be derived"),
            "{refused}"
        );
        drop(std::fs::remove_dir_all(&home));
    }

    #[test]
    fn a_public_key_created_but_not_written_is_internal() {
        let unsaved = unsaved_public_key(
            files::NewFileError::Write("disk full".to_owned()),
            Path::new("/h/id"),
            Path::new("/h/id.pub"),
        );
        assert_eq!(unsaved.code(), hippius::Code::Internal);
        assert!(
            unsaved.message().ends_with("was derived, and disk full"),
            "{unsaved}"
        );
    }

    /// A `known_hosts` that is not a regular file is refused, and one that cannot be created
    /// fails with the system's reason.
    #[test]
    fn a_known_hosts_that_is_no_file_or_cannot_be_created_is_refused() {
        let (home, vm_ssh_dir, kh) = fresh_home("nofile");
        std::fs::remove_file(&kh).unwrap();
        std::fs::create_dir(&kh).unwrap();
        let refused = ensure_private_known_hosts_file(&vm_ssh_dir, &kh).unwrap_err();
        assert_eq!(refused.code(), hippius::Code::Usage, "{refused}");
        assert!(
            refused.message().ends_with("is not a regular file"),
            "{refused}"
        );
        std::fs::remove_dir(&kh).unwrap();
        // Root is not stopped by the mode, so its create succeeds. No branch on it: a branch
        // that CI never takes would be an uncovered line.
        let root = rustix::process::geteuid().is_root();
        std::fs::set_permissions(&vm_ssh_dir, Permissions::from_mode(0o500)).unwrap();
        let denied = ensure_private_known_hosts_file(&vm_ssh_dir, &kh);
        std::fs::set_permissions(&vm_ssh_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(denied.is_ok(), root, "{denied:?}");
        let denied = denied.err().map(|e| (e.code(), e.message().to_owned()));
        assert!(
            root || denied
                .as_ref()
                .is_some_and(|(code, message)| *code == hippius::Code::Internal
                    && message.starts_with("cannot create ")),
            "{denied:?}"
        );
        drop(std::fs::remove_dir_all(&home));
    }

    #[test]
    fn a_verified_probe_returns_the_key_it_pins() {
        let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
        let sha = openssh_sha256_fingerprint(blob).unwrap();
        let entries = vec![("ssh-ed25519".to_owned(), blob.to_owned())];
        let first = verify_sha256_entries(&entries, &sha, "vm-1", Path::new("/kh")).unwrap();
        assert_eq!(first, &entries[0]);
    }
}
