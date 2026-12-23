//! `hippius compute seal` and `hippius compute vms unlock`: customer-held disk-key custody ("You
//! Hold the Key"), local AMD SEV-SNP verification, offline LUKS2 keyslot derivation, anti-rollback
//! stamp management, and the 24/7 auto-unlock agent.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hippius::app_verify::TrustRoots;
use hippius::app_verify::amd::ct_eq;
use hippius::routes::EmptyBody;
use hippius::routes::compute::{self, BootPhase, Vm, VmStatus, VmUnlockTicketView};
use hippius::seal::{
    DEFAULT_PBKDF2_ITERATIONS, ExpectedBootArtifacts, GuardianEngineConfig, LocalGuardianEngine,
    SealStateFile, SealVaultFile, UnlockSessionOutcome, UnlockedSealVault, WsUnlockTarget,
    default_state_path, default_vault_path, generate_master_seed_and_mnemonic,
    master_seed_from_mnemonic, run_unlock_ws_session, validate_passphrase_for_seal,
};
use hippius::{Client, Code, Error, Failure, Request, Result, SideEffects, phrase, view_of};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::{
    Seal, SealAgent, SealBackupCheck, SealDeriveLuksKey, SealInit, SealRestore, VmId, VmTarget,
    VmUnlock,
};
use crate::commands::files::{NewFileError, write_new};
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
use crate::commands::{Input, Printed, failed_part, local_dry_run, object};
use crate::context::{self, Context, Question};
use crate::hidden::{self, Typed};
use crate::output;

const MAX_OVMF_OVERRIDE_BYTES: u64 = 16 * 1024 * 1024;
const AGENT_UNLOCK_TIMEOUT: Duration = Duration::from_secs(90);
const LAUNCH_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(super) fn run(ctx: &Context<'_>, command: &Seal) -> Result<Printed> {
    match command {
        Seal::Init(args) => init_cmd(ctx, args),
        Seal::Restore(args) => restore_cmd(ctx, args),
        Seal::BackupCheck(args) => backup_check_cmd(ctx, args),
        Seal::Status => status_cmd(ctx),
        Seal::DeriveLuksKey(args) => derive_luks_key_cmd(ctx, args),
        Seal::ApproveReinit(VmTarget { vm_id }) => approve_reinit_cmd(ctx, vm_id),
        Seal::Agent(args) => agent_cmd(ctx, args),
    }
}

fn home_dir() -> Option<PathBuf> {
    context::env_os("HOME").map(PathBuf::from)
}

fn vault_path() -> Result<PathBuf> {
    default_vault_path(home_dir())
}

fn state_path() -> Result<PathBuf> {
    default_state_path(home_dir())
}

fn cache_dir_from(state_file: &Path) -> Option<PathBuf> {
    state_file.parent().map(|dir| dir.join("seal_cache"))
}

pub(in crate::commands) fn load_ovmf_override(ovmf_file: Option<&Path>) -> Result<Option<Vec<u8>>> {
    match ovmf_file {
        Some(path) => Input {
            path,
            flag: "--ovmf-file",
            what: "OVMF firmware image",
        }
        .read_file(MAX_OVMF_OVERRIDE_BYTES)
        .map(Some),
        None => Ok(None),
    }
}

pub(in crate::commands) fn load_vault_pubkey_for_launch() -> Result<String> {
    let vpath = vault_path()?;
    let Some(stored) = SealVaultFile::read_optional(&vpath)? else {
        return Err(Error::usage(
            format!("no local seal vault exists at `{}`", vpath.display()),
            "run `hippius compute seal init` to create a customer-key seal vault before launching \
             with `--sealed`",
        ));
    };
    Ok(stored.header.guardian_pubkey)
}

pub(in crate::commands) fn unlock_local_vault(
    ctx: &Context<'_>,
    passphrase_stdin: bool,
) -> Result<UnlockedSealVault> {
    let vpath = vault_path()?;
    let Some(stored) = SealVaultFile::read_optional(&vpath)? else {
        return Err(Error::usage(
            format!("no local seal vault exists at `{}`", vpath.display()),
            "run `hippius compute seal init --mnemonic-out <path>` to create a new vault, or \
             `hippius compute seal restore` to recover from the 24-word phrase",
        ));
    };
    let pass = read_passphrase(ctx, passphrase_stdin, false)?;
    stored.decrypt(&pass, hippius::seal::MIN_PBKDF2_ITERATIONS)
}

fn read_passphrase(
    ctx: &Context<'_>,
    from_stdin: bool,
    confirm_twice: bool,
) -> Result<Zeroizing<String>> {
    if from_stdin {
        let raw = Zeroizing::new(
            Input {
                path: Path::new("-"),
                flag: "--passphrase-stdin",
                what: "seal vault passphrase",
            }
            .read(4096)?,
        );
        let Ok(text) = std::str::from_utf8(&raw) else {
            return Err(Error::usage(
                "the seal vault passphrase on stdin is not valid UTF-8",
                "pipe a UTF-8 passphrase line to `--passphrase-stdin`",
            ));
        };
        let trimmed = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        return Ok(Zeroizing::new(trimmed.to_owned()));
    }
    if !confirm_twice
        && let Some(pass) = parse_env_passphrase(context::env_os("HIPPIUS_SEAL_PASSPHRASE"))?
    {
        return Ok(pass);
    }
    let retry = "run at an interactive terminal, or pass `--passphrase-stdin`";
    if !ctx.can_prompt() {
        return Err(Error::usage(
            "cannot prompt for the seal vault passphrase without an interactive terminal",
            retry,
        ));
    }
    let p1 = prompt_hidden(
        "Seal vault passphrase: ",
        "the seal vault passphrase",
        retry,
    );
    let first = p1?;
    if confirm_twice {
        let p2 = prompt_hidden(
            "Confirm seal vault passphrase: ",
            "the seal vault passphrase",
            retry,
        );
        let second = p2?;
        if !ct_eq(first.as_bytes(), second.as_bytes()) {
            return Err(Error::usage(
                "the two seal vault passphrases did not match",
                "run the command again and type the same passphrase twice",
            ));
        }
    }
    Ok(first)
}

fn parse_env_passphrase(raw: Option<std::ffi::OsString>) -> Result<Option<Zeroizing<String>>> {
    let Some(env_val) = raw else {
        return Ok(None);
    };
    let Ok(text) = env_val.into_string() else {
        return Err(Error::usage(
            "`HIPPIUS_SEAL_PASSPHRASE` is not valid UTF-8",
            "set `HIPPIUS_SEAL_PASSPHRASE` to a UTF-8 passphrase, or pass `--passphrase-stdin`",
        ));
    };
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Zeroizing::new(text)))
    }
}

fn read_recovery_phrase(
    ctx: &Context<'_>,
    phrase_file: Option<&Path>,
) -> Result<Zeroizing<String>> {
    if let Some(path) = phrase_file {
        return Input {
            path,
            flag: "--phrase-file",
            what: "24-word recovery phrase",
        }
        .read_secret();
    }
    let retry = "run at an interactive terminal, or pass `--phrase-file <path>`";
    if !ctx.can_prompt() {
        return Err(Error::usage(
            "cannot prompt for the 24-word recovery phrase without an interactive terminal",
            retry,
        ));
    }
    prompt_hidden(
        "24-word BIP-39 recovery phrase: ",
        "the 24-word recovery phrase",
        retry,
    )
}

fn prompt_hidden(prompt: &str, what: &str, retry: &str) -> Result<Zeroizing<String>> {
    let typed = hidden::read_line(|| output::note(prompt));
    output::note("\n");
    parse_typed_secret(typed, what, retry)
}

fn parse_typed_secret(
    typed: std::io::Result<Typed>,
    what: &str,
    retry: &str,
) -> Result<Zeroizing<String>> {
    match typed {
        Ok(Typed::Line(bytes)) => {
            let s = std::str::from_utf8(&bytes).map_err(|_| {
                Error::usage(format!("{what} typed at the prompt is not UTF-8"), retry)
            })?;
            if s.is_empty() {
                return Err(Error::usage(
                    format!("no value was typed for {what}"),
                    retry,
                ));
            }
            Ok(Zeroizing::new(s.to_owned()))
        }
        Ok(Typed::Ended) => Err(Error::usage(
            format!("no value was typed for {what}"),
            retry,
        )),
        Ok(Typed::Interrupted) => Err(Error::usage(
            format!("the prompt for {what} was interrupted"),
            retry,
        )),
        Ok(Typed::TooLong) => Err(Error::usage(
            format!("{what} typed at the prompt is too long"),
            retry,
        )),
        Err(err) => Err(Error::internal(format!(
            "cannot read {what} from the terminal: {}",
            phrase::io_reason(&err)
        ))),
    }
}

fn ensure_vault_absent(vpath: &Path) -> Result<()> {
    if SealVaultFile::read_optional(vpath)?.is_some() {
        return Err(Error::new(
            Failure::Conflict,
            format!(
                "a seal vault already exists at `{}`, and `hippius` never overwrites an existing vault",
                vpath.display()
            ),
        )
        .with_hint(
            "run `hippius compute seal status` to inspect the active vault, or move the file aside \
             only after verifying the 24-word recovery phrase with `hippius compute seal backup-check`",
        ));
    }
    Ok(())
}

fn map_new_file_err(err: NewFileError, flag: &str) -> Error {
    match err {
        NewFileError::Create(msg) => Error::usage(
            msg,
            format!(
                "pass `{flag}` a new file path in a directory that exists and no other user can write"
            ),
        ),
        NewFileError::Write(msg) => Error::internal(msg),
    }
}

fn write_exclusive_secret_file(path: &Path, flag: &str, bytes: &[u8]) -> Result<()> {
    match write_new(path, bytes) {
        Ok(()) => Ok(()),
        Err(err) => Err(map_new_file_err(err, flag)),
    }
}

fn init_cmd(ctx: &Context<'_>, args: &SealInit) -> Result<Printed> {
    let vpath = vault_path()?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "seal_init",
            object([
                ("vault_path", json!(vpath.display().to_string())),
                (
                    "mnemonic_file",
                    json!(args.mnemonic_out.display().to_string()),
                ),
            ]),
        )));
    }
    ensure_vault_absent(&vpath)?;
    let passphrase = read_passphrase(ctx, args.passphrase_stdin, !args.passphrase_stdin)?;
    validate_passphrase_for_seal(&passphrase)?;
    let (seed, phrase_words) = generate_master_seed_and_mnemonic()?;
    // The phrase is the vault's only backup, and `ensure_vault_absent` refuses a second vault
    // once one exists. So the phrase file is written and synced first, and the vault is
    // created only once that worked: a failed phrase write leaves no vault behind, and the
    // command can run again.
    let out_path = args.mnemonic_out.as_path();
    let mut line = Zeroizing::new(Vec::with_capacity(phrase_words.len() + 1));
    line.extend_from_slice(phrase_words.as_bytes());
    line.push(b'\n');
    write_exclusive_secret_file(out_path, "--mnemonic-out", &line)?;
    let created =
        SealVaultFile::create_exclusive(&vpath, &seed, &passphrase, DEFAULT_PBKDF2_ITERATIONS)
            .map_err(|err| settle_phrase_file(err, out_path, &vpath))?;
    Ok(Printed::Document(json!({
        "vault_path": vpath.display().to_string(),
        "guardian_pubkey": created.header.guardian_pubkey,
        "mnemonic_file": out_path.display().to_string(),
    })))
}

/// What a failed `seal init` does with the phrase file it already wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhraseFile {
    /// No vault of this run exists, so the phrase backs up nothing and would later pass for a
    /// backup: remove it.
    Discard,
    /// The vault may exist: `PrivateFile::write` can fail after its rename, when the directory
    /// sync fails, leaving the new vault in place. The file may be its only backup: keep it.
    Keep,
}

/// The fate of the phrase file after the vault creation failed with `code`, given whether a
/// file now sits at the vault path. A conflict means another vault was there before this run
/// wrote one, so the phrase is not its backup.
fn phrase_file_fate(code: Code, vault_present: bool) -> PhraseFile {
    if code == Code::Conflict || !vault_present {
        PhraseFile::Discard
    } else {
        PhraseFile::Keep
    }
}

/// `err`, the failure to create the vault whose phrase was written to `out_path`, after
/// removing that file when [`phrase_file_fate`] says it belongs to no vault. A vault path that
/// cannot be inspected counts as present, so the phrase is kept whenever in doubt.
fn settle_phrase_file(err: Error, out_path: &Path, vpath: &Path) -> Error {
    let vault_present = !matches!(
        std::fs::symlink_metadata(vpath),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    );
    let quoted = phrase::quote(out_path.display());
    let outcome = match phrase_file_fate(err.code(), vault_present) {
        PhraseFile::Keep => {
            let message = format!(
                "{}; the seal vault at {} may have been created, so the recovery phrase file \
                 {quoted} was kept",
                err.message(),
                phrase::quote(vpath.display())
            );
            return err.with_message(message).with_hint(
                "run `hippius compute seal status`: if it shows a vault, keep the phrase file as \
                 its backup and check it with `hippius compute seal backup-check`; if not, \
                 delete the phrase file and run `hippius compute seal init` again",
            );
        }
        PhraseFile::Discard => match std::fs::remove_file(out_path) {
            Ok(()) => format!("the recovery phrase file {quoted} was removed"),
            Err(remove) => format!(
                "the recovery phrase file {quoted} belongs to no vault and could not be removed \
                 ({}); delete it",
                phrase::io_reason(&remove)
            ),
        },
    };
    let message = format!("{}; {outcome}", err.message());
    err.with_message(message)
}

fn restore_cmd(ctx: &Context<'_>, args: &SealRestore) -> Result<Printed> {
    let phrase_text = if args.phrase_file.is_some() || !ctx.dry_run() {
        Some(read_recovery_phrase(ctx, args.phrase_file.as_deref())?)
    } else {
        None
    };
    let vpath = vault_path()?;
    if ctx.dry_run() {
        if let Some(words) = phrase_text.as_deref() {
            drop(master_seed_from_mnemonic(words)?);
        }
        return Ok(Printed::Document(local_dry_run(
            "seal_restore",
            object([("vault_path", json!(vpath.display().to_string()))]),
        )));
    }
    let seed = master_seed_from_mnemonic(phrase_text.as_deref().map_or("", String::as_str))?;
    ensure_vault_absent(&vpath)?;
    let passphrase = read_passphrase(ctx, args.passphrase_stdin, !args.passphrase_stdin)?;
    validate_passphrase_for_seal(&passphrase)?;
    let created =
        SealVaultFile::create_exclusive(&vpath, &seed, &passphrase, DEFAULT_PBKDF2_ITERATIONS)?;
    Ok(Printed::Document(json!({
        "vault_path": vpath.display().to_string(),
        "guardian_pubkey": created.header.guardian_pubkey,
        "restored": true,
    })))
}

fn backup_check_cmd(ctx: &Context<'_>, args: &SealBackupCheck) -> Result<Printed> {
    let phrase_text = if args.phrase_file.is_some() || !ctx.dry_run() {
        Some(read_recovery_phrase(ctx, args.phrase_file.as_deref())?)
    } else {
        None
    };
    let vpath = vault_path()?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "seal_backup_check",
            object([("vault_path", json!(vpath.display().to_string()))]),
        )));
    }
    let Some(stored) = SealVaultFile::read_optional(&vpath)? else {
        return Err(Error::usage(
            format!("no local seal vault exists at `{}`", vpath.display()),
            "run `hippius compute seal init` or `hippius compute seal restore` first",
        ));
    };
    let seed = master_seed_from_mnemonic(phrase_text.as_deref().map_or("", String::as_str))?;
    let derived = UnlockedSealVault::from_master_seed(*seed).guardian_pubkey_hex();
    if !ct_eq(derived.as_bytes(), stored.header.guardian_pubkey.as_bytes()) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the 24-word recovery phrase derives guardian public key `{derived}`, which does \
                 not match the local seal vault `{}`",
                stored.header.guardian_pubkey
            ),
        )
        .with_hint(
            "verify each word of the 24-word recovery phrase recorded when this vault was \
             initialized",
        ));
    }
    Ok(Printed::Document(json!({
        "verified": true,
        "vault_path": vpath.display().to_string(),
        "guardian_pubkey": stored.header.guardian_pubkey,
    })))
}

fn status_cmd(ctx: &Context<'_>) -> Result<Printed> {
    let vpath = vault_path()?;
    let spath = state_path()?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "seal_status",
            object([
                ("vault_path", json!(vpath.display().to_string())),
                ("state_path", json!(spath.display().to_string())),
            ]),
        )));
    }
    let vault_opt = SealVaultFile::read_optional(&vpath)?;
    let state = SealStateFile::load_or_default(&spath)?;
    let vms: Vec<Value> = state
        .vms
        .iter()
        .map(|(vm_id, rec)| {
            json!({
                "vm_id": vm_id,
                "key_mode": rec.key_mode.as_wire(),
                "share_c_version": rec.share_c_version,
                "confirmed_stamp": rec.confirmed_stamp,
                "stamp_epoch": rec.stamp_epoch,
                "unconfirmed_releases": rec.unconfirmed_releases,
                "reinit_allowed": rec.reinit_allowed,
                "pending_stamp_target": rec.pending_stamp.as_ref().map(|p| p.target),
                "kernel_sha256": rec.kernel_sha256,
                "initrd_sha256": rec.initrd_sha256,
                "verity_root_hash": rec.verity_root_hash,
                "userdata_sha256": rec.userdata_sha256,
                "last_chip_id": rec.last_chip_id,
                "last_release_unix": rec.last_release_unix,
            })
        })
        .collect();
    Ok(Printed::Document(json!({
        "initialized": vault_opt.is_some(),
        "vault_path": vpath.display().to_string(),
        "state_path": spath.display().to_string(),
        "guardian_pubkey": vault_opt.as_ref().map(|v| &v.header.guardian_pubkey),
        "pbkdf2_iterations": vault_opt.as_ref().map(|v| v.header.pbkdf2_iterations),
        "vms": vms,
    })))
}

fn derive_luks_key_cmd(ctx: &Context<'_>, args: &SealDeriveLuksKey) -> Result<Printed> {
    let vm_id = args.vm.vm_id.as_str();
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "seal_derive_luks_key",
            object([
                ("vm_id", json!(vm_id)),
                ("share_version", json!(args.share_version)),
                ("out", json!(args.out.display().to_string())),
            ]),
        )));
    }
    let unlocked = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let kek = unlocked.derive_luks_keyslot_kek(vm_id, args.share_version)?;
    write_exclusive_secret_file(&args.out, "--out", &*kek)?;
    Ok(Printed::Document(json!({
        "vm_id": vm_id,
        "share_version": args.share_version,
        "key_bytes": 32,
        "out": args.out.display().to_string(),
        "guardian_pubkey": unlocked.guardian_pubkey_hex(),
    })))
}

fn approve_reinit_cmd(ctx: &Context<'_>, vm_id: &VmId) -> Result<Printed> {
    let spath = state_path()?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "seal_approve_reinit",
            object([
                ("vm_id", json!(vm_id.as_str())),
                ("state_path", json!(spath.display().to_string())),
            ]),
        )));
    }
    ctx.confirm(Question {
        action: &format!(
            "reset the anti-rollback volume stamp for the sealed VM `{vm_id}` and authorize one \
             blank-disk LUKS2 format"
        ),
        consequence: Some(
            "the next boot of this VM without an existing volume stamp will format a fresh empty \
             encrypted disk",
        ),
    })?;
    let updated = SealStateFile::transact(&spath, |st| {
        st.approve_reinit(vm_id.as_str())?;
        Ok(st.vms[vm_id.as_str()].clone())
    })?;
    Ok(Printed::Document(json!({
        "vm_id": vm_id.as_str(),
        "reinit_allowed": updated.reinit_allowed,
        "confirmed_stamp": updated.confirmed_stamp,
        "stamp_epoch": updated.stamp_epoch,
    })))
}

pub(super) fn unlock_vm_cmd(
    ctx: &Context<'_>,
    client: &Client,
    args: &VmUnlock,
) -> Result<Printed> {
    let ovmf_override = load_ovmf_override(args.ovmf_file.as_deref())?;
    let vm_id = &args.vm.vm_id;
    let read_req = super::of_vm(&compute::VM, "get", vm_id);
    let tkt_req = Request::to(&compute::VM_UNLOCK_TICKET, [vm_id])
        .json(&EmptyBody {})
        .changes_nothing()
        .listed_by(super::VMS_LIST_COMMAND)
        .about(format!(
            "mint a guardian unlock ticket for the VM `{vm_id}`"
        ));
    if ctx.dry_run() {
        return ctx
            .dry_run_of(client, &[&read_req, &tkt_req])
            .map(Printed::from);
    }
    let vault = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let spath = state_path()?;
    unlock_vm_after_vault_with_roots(
        ctx,
        client,
        (vm_id.as_str(), &read_req, &spath),
        (&vault, ovmf_override.as_deref()),
        (
            &TrustRoots::amd_builtin(),
            Duration::from_secs(args.timeout),
        ),
    )
}

fn unlock_vm_after_vault_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (vm_id, read_req, spath): (&str, &Request, &Path),
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    roots_and_timeout: (&TrustRoots, Duration),
) -> Result<Printed> {
    let vm_doc = ctx.send(client, read_req)?.document()?;
    verify_vm_matches_vault(vm_id, &view_of::<Vm>(&vm_doc), vault_and_ovmf.0)?;
    let outcome = unlock_single_vm_ws_with_roots(
        ctx,
        client,
        (vm_id, spath),
        vault_and_ovmf,
        roots_and_timeout,
    )?;
    Ok(finish_unlock_doc(&outcome))
}

fn finish_unlock_doc(outcome: &UnlockSessionOutcome) -> Printed {
    Printed::Document(
        serde_json::to_value(outcome).expect("UnlockSessionOutcome serializes to JSON"),
    )
}

fn verify_vm_matches_vault(vm_id: &str, vm: &Vm, vault: &UnlockedSealVault) -> Result<()> {
    match vm.key_mode.as_deref().unwrap_or("hippius") {
        "customer" | "split" => {}
        other => {
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "the VM `{vm_id}` uses `key_mode` `{other}` and does not take customer-held \
                     key unlock"
                ),
            )
            .with_hint(
                "only VMs launched with `hippius compute vms create --sealed` take `hippius compute vms \
                 unlock`",
            ));
        }
    }
    // A VM that names no guardian key is refused, as `seal agent` refuses it: the key is
    // released only to a VM the API says is bound to this vault.
    let Some(vm_pk) = vm.guardian_pubkey.as_deref().filter(|s| !s.is_empty()) else {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the API names no `guardian_pubkey` for the VM `{vm_id}`, so it cannot be checked \
                 against the local seal vault"
            ),
        )
        .with_hint(format!(
            "run `hippius compute vms get {vm_id}` and check that `guardian_pubkey` is set before \
             unlocking"
        )));
    };
    let local_pk = vault.guardian_pubkey_hex();
    if !ct_eq(vm_pk.as_bytes(), local_pk.as_bytes()) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "the VM `{vm_id}` is bound to guardian public key `{vm_pk}`, while the local \
                 seal vault holds `{local_pk}`"
            ),
        )
        .with_hint(
            "unlock this VM from the machine holding its 24-word recovery phrase, or restore \
             that phrase into a dedicated `$HOME`",
        ));
    }
    Ok(())
}

fn unlock_single_vm_ws_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (vm_id, spath): (&str, &Path),
    (vault, ovmf_override): (&UnlockedSealVault, Option<&[u8]>),
    (roots, timeout): (&TrustRoots, Duration),
) -> Result<UnlockSessionOutcome> {
    let mut cfg = GuardianEngineConfig::production(
        spath.to_path_buf(),
        cache_dir_from(spath),
        ovmf_override.map(<[u8]>::to_vec),
        ctx.request_timeout(),
    );
    cfg.roots = roots.clone();
    let mut engine = LocalGuardianEngine::new(vault, cfg);
    let tkt_req = Request::to(&compute::VM_UNLOCK_TICKET, [&vm_id])
        .json(&EmptyBody {})
        .changes_nothing()
        .listed_by(super::VMS_LIST_COMMAND)
        .about(format!(
            "mint a guardian unlock ticket for the VM `{vm_id}`"
        ));
    let tkt_doc = ctx.send(client, &tkt_req)?.document()?;
    let tkt: VmUnlockTicketView = match serde_json::from_value(tkt_doc) {
        Ok(v) => v,
        Err(e) => {
            return Err(Error::internal(format!(
                "the API returned an unreadable unlock-ticket response for `{vm_id}`: `{e}`"
            )));
        }
    };
    if let Some(tkt_pk) = tkt.guardian_pubkey.as_deref().filter(|s| !s.is_empty())
        && !ct_eq(tkt_pk.as_bytes(), vault.guardian_pubkey_hex().as_bytes())
    {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "unlock ticket `guardian_pubkey` `{tkt_pk}` does not match local seal vault `{}`",
                vault.guardian_pubkey_hex()
            ),
        ));
    }
    ctx.mark_written();
    engine.set_expected_userdata_sha256(tkt.userdata_sha256.clone());
    if let Some(art) = tkt.measurement_artifacts.as_ref() {
        engine.set_expected_boot_artifacts(ExpectedBootArtifacts {
            kernel_sha256: art.kernel_sha256.clone(),
            initrd_sha256: art.initrd_sha256.clone(),
            verity_root_hash: art.verity_root_hash.clone(),
        });
    }
    let art_sha384 = tkt
        .measurement_artifacts
        .as_ref()
        .and_then(|a| a.ovmf_static_acpi_sha384.as_deref());
    engine.apply_pinned_ovmf_url_hint(art_sha384, tkt.ovmf_url.as_deref());
    let deadline = Instant::now() + timeout;
    run_unlock_ws_session(
        WsUnlockTarget {
            ws_url: &tkt.ws_url,
            ticket: &tkt.ticket,
            api_origin_url: client.origin_str(),
            vm_id,
        },
        deadline,
        &mut engine,
    )
}

fn is_vm_awaiting_guardian(vm: &Vm) -> bool {
    if matches!(
        vm.boot_phase,
        Some(BootPhase::AwaitingGuardian | BootPhase::AwaitingGuardianDash)
    ) {
        return true;
    }
    match vm.guardian_wait.as_ref() {
        Some(w) => w.terminal != Some(true),
        None => false,
    }
}

pub(in crate::commands) fn auto_unlock_sealed_first_boot(
    ctx: &Context<'_>,
    client: &Client,
    launched: Value,
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    timeout: Duration,
) -> Result<(Value, Duration)> {
    let spath = launched_state_path(home_dir(), &launched)?;
    auto_unlock_sealed_first_boot_with_roots(
        ctx,
        client,
        (launched, &spath),
        vault_and_ovmf,
        (&TrustRoots::amd_builtin(), timeout),
    )
}

fn auto_unlock_sealed_first_boot_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (launched, spath): (Value, &Path),
    (vault, ovmf_override): (&UnlockedSealVault, Option<&[u8]>),
    (roots, timeout): (&TrustRoots, Duration),
) -> Result<(Value, Duration)> {
    let start = Instant::now();
    let Some(vm_id) = view_of::<Vm>(&launched)
        .vm_id
        .filter(|id| VmId::parse(id).is_ok())
    else {
        return Ok((launched, timeout));
    };
    let poll_req = super::of_vm(&compute::VM, "get", &vm_id);
    let schedule = Schedule {
        first: LAUNCH_POLL_INTERVAL,
        interval: LAUNCH_POLL_INTERVAL,
        deadline: start + timeout,
    };
    let first_boot = FirstBootWait {
        doc: launched,
        vm_id: &vm_id,
    };
    let (latest, phase) = poll_until(ctx, client, &poll_req, schedule, first_boot)?;
    if phase == FirstBoot::AwaitingGuardian {
        let rem = timeout
            .saturating_sub(start.elapsed())
            .max(Duration::from_secs(5));
        let unlocked =
            verify_vm_matches_vault(&vm_id, &view_of::<Vm>(&latest), vault).and_then(|()| {
                unlock_single_vm_ws_with_roots(
                    ctx,
                    client,
                    (&vm_id, spath),
                    (vault, ovmf_override),
                    (roots, rem),
                )
            });
        let outcome = match unlocked {
            Ok(outcome) => outcome,
            Err(err) => return Err(after_launch(err, latest)),
        };
        ctx.note(&format!(
            "verified AMD SEV-SNP measurement `{}` on `{}` and unlocked `{vm_id}`",
            outcome.measurement, outcome.product
        ));
    }
    let remaining = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_secs(1));
    Ok((latest, remaining))
}

/// The seal state path under `home`, for the first-boot unlock of the launched VM `launched`:
/// a failure keeps the VM on stdout ([`after_launch`]).
fn launched_state_path(home: Option<PathBuf>, launched: &Value) -> Result<PathBuf> {
    match default_state_path(home) {
        Ok(path) => Ok(path),
        Err(err) => Err(after_launch(err, launched.clone())),
    }
}

/// `err`, a failure after the launch went through, with the launched VM `doc` on stdout and
/// `side_effects` `partial` ([`Error::after_write`]). An exit-2 failure (`usage` or another
/// refusal) becomes `partial_failure`: its exit 2 would say that nothing was sent, and the VM
/// was launched and is billed.
fn after_launch(err: Error, doc: Value) -> Error {
    if err.code().exit_code() != 2 {
        return err.after_write(doc);
    }
    // Every exit-2 failure carries a hint (each of their constructors takes one), which still
    // names the fix.
    let hint = err.hint().unwrap_or(UNLOCK_LATER).to_owned();
    Error::partial_failure(
        format!(
            "the sealed VM was launched, but its first boot was not unlocked: {}",
            err.message()
        ),
        doc,
        Value::Array(vec![failed_part("step", "unlock", &err)]),
        SideEffects::Partial,
    )
    .with_hint(hint)
}

/// The next step after a sealed launch whose first boot was not unlocked.
const UNLOCK_LATER: &str = "run `hippius compute vms unlock <vm_id>` to unlock its first boot";

/// Where the first boot of a sealed launch stands, once [`FirstBootWait`] ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstBoot {
    /// The VM waits in its initramfs for the guardian to release its disk key.
    AwaitingGuardian,
    /// The VM is past the point of a key release (running, failed, or going away), or the
    /// deadline passed first: the launch wait that follows reports which.
    NotAwaiting,
}

/// The wait of a sealed launch until its first boot asks the guardian for its key: the last
/// document of the VM `vm_id` seen.
struct FirstBootWait<'a> {
    doc: Value,
    vm_id: &'a str,
}

impl Wait for FirstBootWait<'_> {
    type Output = (Value, FirstBoot);

    fn next(&mut self) -> Turn<Self::Output> {
        let vm: Vm = view_of(&self.doc);
        let ended = matches!(
            vm.status,
            Some(VmStatus::Running | VmStatus::Decommissioning | VmStatus::Decommissioned)
        ) || (vm.status == Some(VmStatus::Failed) && vm.boot_stalled != Some(true));
        let phase = if ended {
            FirstBoot::NotAwaiting
        } else if is_vm_awaiting_guardian(&vm) {
            FirstBoot::AwaitingGuardian
        } else {
            return Turn::Poll;
        };
        Turn::Stop(Ok((std::mem::take(&mut self.doc), phase)))
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        // A document of another VM, or of none, says nothing of this launch's boot.
        let answered = view_of::<Vm>(&answer).vm_id;
        if answered.as_deref() != Some(self.vm_id) {
            let what = if answered.is_some() {
                "the document of another VM"
            } else {
                "a document that names no VM"
            };
            return Err(Error::internal(format!(
                "the poll of the VM `{}` answered with {what}",
                self.vm_id
            ))
            .after_write(std::mem::take(&mut self.doc)));
        }
        self.doc = answer;
        Ok(())
    }

    fn timed_out(self) -> Result<Self::Output> {
        Ok((self.doc, FirstBoot::NotAwaiting))
    }

    fn failed(self, error: Error) -> Error {
        after_launch(error, self.doc)
    }
}

fn agent_cmd(ctx: &Context<'_>, args: &SealAgent) -> Result<Printed> {
    let ovmf_override = load_ovmf_override(args.ovmf_file.as_deref())?;
    let client = ctx.load_authed_client()?;
    let list_req = Request::to(&compute::VMS, []).about("list the VMs");
    if ctx.dry_run() {
        return ctx.dry_run_of(&client, &[&list_req]).map(Printed::from);
    }
    let vault = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let spath = state_path()?;
    let roots = TrustRoots::amd_builtin();
    run_agent_loop_with_roots(
        ctx,
        &client,
        (&list_req, &spath),
        (&vault, ovmf_override.as_deref()),
        (&roots, args.once, Duration::from_secs(args.interval)),
    )
}

fn run_agent_loop_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    list_and_spath: (&Request, &Path),
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    (roots, once, interval): (&TrustRoots, bool, Duration),
) -> Result<Printed> {
    loop {
        let sweep = run_agent_sweep_with_roots(ctx, client, list_and_spath, vault_and_ovmf, roots)?;
        if should_stop_agent_loop(once, interval) {
            return finish_agent_sweep(ctx, sweep);
        }
    }
}

/// The result of `seal agent --once`: the sweep document, or `partial_failure` with it on
/// stdout when an unlock failed, so the exit status tells a sweep that left a VM locked from
/// one that did not.
fn finish_agent_sweep(ctx: &Context<'_>, sweep: Value) -> Result<Printed> {
    let failed = sweep["errors"].as_array().map_or(0, Vec::len);
    if failed == 0 {
        return Ok(Printed::Document(sweep));
    }
    let tried = failed + sweep["unlocked"].as_array().map_or(0, Vec::len);
    let details = sweep["errors"].clone();
    Err(Error::partial_failure(
        format!(
            "{} of {} awaiting the guardian failed to unlock",
            phrase::count(failed as u64, "sealed VM"),
            tried
        ),
        sweep,
        details,
        ctx.side_effects(),
    )
    .with_hint(
        "run `hippius compute vms unlock <vm_id>` for each VM in `error.details` to see why it \
         failed",
    ))
}

/// How long the agent reads the VM list through retryable failures before it gives up
/// (arbitrary: room for the retries of
/// [`MAX_POLL_FAILURES`](crate::commands::poll::MAX_POLL_FAILURES) and a `Retry-After` of
/// the length a restarting API asks for).
const AGENT_LIST_PATIENCE: Duration = Duration::from_secs(60);

/// The VM list, read through up to
/// [`MAX_POLL_FAILURES`](crate::commands::poll::MAX_POLL_FAILURES) retryable failures in a
/// row, as every poll loop reads (tenet 4). The first read is sent at once.
fn read_vm_list(ctx: &Context<'_>, client: &Client, list_req: &Request) -> Result<Value> {
    let schedule = Schedule {
        first: Duration::ZERO,
        interval: LAUNCH_POLL_INTERVAL,
        deadline: Instant::now() + AGENT_LIST_PATIENCE,
    };
    poll_until(ctx, client, list_req, schedule, ListRead(None))
}

/// The wait of [`read_vm_list`]: over at the first answer.
struct ListRead(Option<Value>);

impl Wait for ListRead {
    type Output = Value;

    fn next(&mut self) -> Turn<Value> {
        match self.0.take() {
            Some(answer) => Turn::Stop(Ok(answer)),
            None => Turn::Poll,
        }
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        self.0 = Some(answer);
        Ok(())
    }

    fn timed_out(self) -> Result<Value> {
        Err(Error::new(
            Failure::Timeout,
            format!(
                "the VM list did not answer within {}",
                phrase::count(AGENT_LIST_PATIENCE.as_secs(), "second")
            ),
        ))
    }

    fn failed(self, error: Error) -> Error {
        error
    }
}

/// The VMs of a list answer: a bare array, or one under `items` or `results`. Any other shape
/// is `internal`, since reading it as no VMs would leave every waiting VM locked with exit 0.
fn vm_list_items(raw: &Value) -> Result<&[Value]> {
    raw.as_array()
        .or_else(|| raw.get("items").and_then(Value::as_array))
        .or_else(|| raw.get("results").and_then(Value::as_array))
        .map(Vec::as_slice)
        .ok_or_else(|| {
            Error::internal(
                "the API answered the VM list with a document that holds no list of VMs",
            )
        })
}

fn should_stop_agent_loop(once: bool, interval: Duration) -> bool {
    if once {
        return true;
    }
    std::thread::sleep(interval);
    false
}

fn run_agent_sweep_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (list_req, spath): (&Request, &Path),
    (vault, ovmf_override): (&UnlockedSealVault, Option<&[u8]>),
    roots: &TrustRoots,
) -> Result<Value> {
    let raw = read_vm_list(ctx, client, list_req)?;
    let items = vm_list_items(&raw)?;
    let local_pk = vault.guardian_pubkey_hex();
    let mut unlocked = Vec::new();
    let mut errors = Vec::new();
    for entry in items {
        let vm: Vm = view_of(entry);
        let Some(vm_id) = vm.vm_id.as_deref().filter(|id| VmId::parse(id).is_ok()) else {
            continue;
        };
        let is_ours = matches!(vm.key_mode.as_deref(), Some("customer" | "split"))
            && matches!(
                vm.guardian_pubkey.as_deref(),
                Some(pk) if ct_eq(pk.as_bytes(), local_pk.as_bytes())
            );
        if !is_ours || !is_vm_awaiting_guardian(&vm) {
            continue;
        }
        match unlock_single_vm_ws_with_roots(
            ctx,
            client,
            (vm_id, spath),
            (vault, ovmf_override),
            (roots, AGENT_UNLOCK_TIMEOUT),
        ) {
            Ok(outcome) => {
                ctx.note(&format!(
                    "auto-unlocked sealed VM `{vm_id}` ({}, stamp {:?})",
                    outcome.product, outcome.volume_stamp
                ));
                unlocked
                    .push(serde_json::to_value(outcome).expect("UnlockSessionOutcome serializes"));
            }
            Err(err) => {
                ctx.warning(&format!(
                    "failed to unlock sealed VM `{vm_id}`: `{}`",
                    err.message()
                ));
                errors.push(json!({
                    "vm_id": vm_id,
                    "code": err.code().as_str(),
                    "message": err.message(),
                }));
            }
        }
    }
    Ok(json!({
        "guardian_pubkey": local_pk,
        "checked_vms": items.len(),
        "unlocked": unlocked,
        "errors": errors,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::Parser as _;

    #[test]
    fn parse_typed_secret_covers_every_hidden_terminal_outcome() {
        use std::os::unix::ffi::OsStringExt as _;

        let ok = parse_typed_secret(
            Ok(Typed::Line(Zeroizing::new(
                b"correct horse battery".to_vec(),
            ))),
            "passphrase",
            "retry",
        )
        .unwrap();
        assert_eq!(&*ok, "correct horse battery");

        for bad in [
            Ok(Typed::Line(Zeroizing::new(Vec::new()))),
            Ok(Typed::Line(Zeroizing::new(vec![0xff, 0xfe]))),
            Ok(Typed::Ended),
            Ok(Typed::Interrupted),
            Ok(Typed::TooLong),
        ] {
            assert_eq!(
                parse_typed_secret(bad, "passphrase", "retry")
                    .unwrap_err()
                    .code(),
                hippius::Code::Usage
            );
        }
        let io_err = std::io::Error::other("tty broken");
        assert_eq!(
            parse_typed_secret(Err(io_err), "passphrase", "retry")
                .unwrap_err()
                .code(),
            hippius::Code::Internal
        );
        assert_eq!(
            map_new_file_err(NewFileError::Create("exists".to_owned()), "--out").code(),
            hippius::Code::Usage
        );
        assert_eq!(
            map_new_file_err(NewFileError::Write("disk full".to_owned()), "--out").code(),
            hippius::Code::Internal
        );
        assert!(should_stop_agent_loop(true, Duration::ZERO));
        assert!(!should_stop_agent_loop(false, Duration::ZERO));
        assert!(parse_env_passphrase(None).unwrap().is_none());
        assert!(
            parse_env_passphrase(Some(std::ffi::OsString::new()))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            &*parse_env_passphrase(Some(std::ffi::OsString::from("p123")))
                .unwrap()
                .unwrap(),
            "p123"
        );
        assert!(parse_env_passphrase(Some(std::ffi::OsString::from_vec(vec![0xff]))).is_err());
        let dummy_out = UnlockSessionOutcome {
            vm_id: "vm-1".to_owned(),
            unlocked: true,
            key_mode: hippius::seal::KeyMode::Customer,
            share_c_version: 1,
            volume_stamp: Some(1),
            product: "Genoa".to_owned(),
            chip_id: "01".repeat(8),
            measurement: "aa".repeat(48),
        };
        assert!(matches!(
            finish_unlock_doc(&dummy_out),
            Printed::Document(_)
        ));
    }

    /// A failure after a sealed launch keeps the VM on stdout, and is never `usage`: exit 2
    /// says nothing was sent.
    #[test]
    fn a_failure_after_the_launch_keeps_the_vm_and_is_never_usage() {
        let vm = json!({"vm_id": "vm-1"});
        let usage = after_launch(Error::usage("no HOME", "set HOME"), vm.clone());
        assert_eq!(usage.code(), Code::PartialFailure);
        assert!(matches!(usage.side_effects(), SideEffects::Partial));
        assert_eq!(usage.stdout(), Some(&vm));
        assert_eq!(usage.hint(), Some("set HOME"));
        assert_eq!(usage.details().unwrap()[0]["code"], "usage");
        assert!(usage.message().contains("no HOME"), "{usage:?}");

        let refused = after_launch(Error::new(Failure::Conflict, "busy"), vm.clone());
        assert_eq!(refused.code(), Code::Conflict);
        assert!(matches!(refused.side_effects(), SideEffects::Partial));
        assert_eq!(refused.stdout(), Some(&vm));
    }

    /// The phrase file is removed only when no vault of this run can exist: a conflict (the
    /// vault was another run's) or an empty vault path. Any other failure with a file at the
    /// vault path is the directory sync failing after the rename, so the file is kept.
    #[test]
    fn the_phrase_file_is_kept_whenever_the_vault_may_exist() {
        assert_eq!(phrase_file_fate(Code::Conflict, true), PhraseFile::Discard);
        assert_eq!(phrase_file_fate(Code::Conflict, false), PhraseFile::Discard);
        assert_eq!(phrase_file_fate(Code::Internal, false), PhraseFile::Discard);
        assert_eq!(phrase_file_fate(Code::Usage, false), PhraseFile::Discard);
        assert_eq!(phrase_file_fate(Code::Internal, true), PhraseFile::Keep);
        assert_eq!(phrase_file_fate(Code::Usage, true), PhraseFile::Keep);
    }

    /// Each way `seal init` can fail after it wrote the phrase file says what became of it.
    #[test]
    fn init_failures_say_what_became_of_the_phrase() {
        let dir = std::env::temp_dir().join(format!("hippius-seal-phrase-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let written = dir.join("phrase.txt");
        let vault = dir.join("seal_vault.json");

        std::fs::write(&written, b"words\n").unwrap();
        let removed = settle_phrase_file(Error::internal("disk full"), &written, &vault);
        assert_eq!(
            removed.message(),
            format!(
                "disk full; the recovery phrase file {} was removed",
                phrase::quote(written.display())
            )
        );
        assert!(!written.exists());
        let gone = settle_phrase_file(Error::internal("disk full"), &written, &vault);
        assert!(gone.message().contains("could not be removed"), "{gone:?}");

        std::fs::write(&written, b"words\n").unwrap();
        std::fs::write(&vault, b"{}").unwrap();
        let kept = settle_phrase_file(Error::internal("sync failed"), &written, &vault);
        assert_eq!(kept.code(), Code::Internal);
        assert!(
            kept.message().starts_with("sync failed; ")
                && kept.message().contains("may have been created")
                && kept.message().contains("was kept"),
            "{kept:?}"
        );
        assert!(kept.hint().unwrap().contains("seal status"), "{kept:?}");
        assert!(written.exists());

        let other = settle_phrase_file(Error::new(Failure::Conflict, "taken"), &written, &vault);
        assert!(other.message().contains("was removed"), "{other:?}");
        assert!(!written.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A poll answer for another VM ends the first-boot wait with the launched VM on stdout,
    /// and a list that never answers ends the agent's read as a timeout.
    #[test]
    fn waits_refuse_another_vm_and_time_out() {
        let mut wait = FirstBootWait {
            doc: json!({"vm_id": "vm-1"}),
            vm_id: "vm-1",
        };
        let other = wait.take(json!({"vm_id": "vm-2"})).unwrap_err();
        assert_eq!(other.code(), Code::Internal);
        assert!(other.message().ends_with("another VM"), "{other:?}");
        assert_eq!(other.stdout(), Some(&json!({"vm_id": "vm-1"})));
        let none = wait.take(json!({})).unwrap_err();
        assert!(none.message().ends_with("names no VM"), "{none:?}");
        assert_eq!(
            ListRead(None).timed_out().unwrap_err().code(),
            Code::Timeout
        );
    }

    #[test]
    fn a_launch_without_home_keeps_the_vm() {
        let vm = json!({"vm_id": "vm-1"});
        let err = launched_state_path(None, &vm).unwrap_err();
        assert_eq!(err.code(), Code::PartialFailure);
        assert_eq!(err.stdout(), Some(&vm));
        assert!(
            launched_state_path(Some(PathBuf::from("/home/u")), &vm)
                .unwrap()
                .ends_with("seal_state.json")
        );
    }

    #[test]
    fn the_vm_list_is_an_array_or_items_or_results_and_nothing_else() {
        let vm = json!({"vm_id": "vm-1"});
        for list in [
            json!([vm]),
            json!({"items": [vm]}),
            json!({"results": [vm]}),
        ] {
            assert_eq!(
                vm_list_items(&list).unwrap(),
                std::slice::from_ref(&vm),
                "{list}"
            );
        }
        for odd in [
            json!({"vms": [vm]}),
            json!({}),
            json!("text"),
            json!({"items": {}}),
        ] {
            assert_eq!(
                vm_list_items(&odd).unwrap_err().code(),
                Code::Internal,
                "{odd}"
            );
        }
    }

    #[test]
    fn a_sweep_with_a_failed_unlock_is_a_partial_failure() {
        let cli =
            crate::cli::Cli::try_parse_from(["hippius", "--output", "text", "version"]).unwrap();
        let term = crate::output::Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &term,
            crate::output::Mode::Text,
            &[],
            crate::spec::Asks::Never,
        );
        let clean = json!({"unlocked": [{"vm_id": "vm-1"}], "errors": []});
        assert!(matches!(
            finish_agent_sweep(&ctx, clean.clone()).unwrap(),
            Printed::Document(doc) if doc == clean
        ));
        let failed = json!({
            "unlocked": [{"vm_id": "vm-1"}],
            "errors": [{"vm_id": "vm-2", "code": "conflict", "message": "busy"}],
        });
        let err = finish_agent_sweep(&ctx, failed.clone()).unwrap_err();
        assert_eq!(err.code(), Code::PartialFailure);
        assert_eq!(err.stdout(), Some(&failed));
        assert_eq!(err.details(), Some(&failed["errors"]));
        assert!(err.message().starts_with("1 sealed VM of 2 "), "{err:?}");
    }

    #[test]
    fn ws_unlock_auto_unlock_and_agent_sweep_cover_all_branches() {
        use std::net::TcpListener;

        use hippius::seal::{GuardianEndpoint, encode_guardian_ep_token, sha384_bytes};

        use crate::commands::compute::app_engine::test_support::AttestedEnv;

        let att = AttestedEnv::new("seal-cmd-unit");
        let dir = std::env::temp_dir().join(format!("hippius-cmd-seal-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let spath = default_state_path(Some(dir.clone())).unwrap();
        std::fs::create_dir_all(spath.parent().unwrap()).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                spath.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        let existing_file = spath.parent().unwrap().join("exists.key");
        std::fs::write(&existing_file, b"x").unwrap();
        assert!(write_exclusive_secret_file(&existing_file, "--out", b"y").is_err());

        let vault = UnlockedSealVault::from_master_seed([0x63; 32]);
        let pk_hex = vault.guardian_pubkey_hex();
        let ep_tok =
            encode_guardian_ep_token(&GuardianEndpoint::parse("100.64.0.10:7443").unwrap());
        let root_hex = "a1".repeat(32);
        let cmd_for = |vm: &str| {
            format!(
                "ro quiet console=ttyS0,115200 panic=1 ds=nocloud dm-verity.root={root_hex} \
                 boot=hippius-golden systemd.import_credentials=no \
                 hippius.lifecycle_key_path=/run/hippius/lifecycle.key \
                 hippius.vm_id={vm} hippius.key_mode=customer hippius.guardian_pk={pk_hex} \
                 hippius.guardian_ep={ep_tok}"
            )
        };
        let ovmf_sha384 = sha384_bytes(&att.ovmf);

        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let ws_url = format!("ws://127.0.0.1:{port}/ws");
        let api_url = format!("http://127.0.0.1:{port}");
        run_seal_unit_scenarios(
            &att,
            (&vault, &spath, ovmf_sha384),
            (&srv, &ws_url, &api_url),
            &cmd_for,
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    fn run_seal_unit_scenarios(
        att: &crate::commands::compute::app_engine::test_support::AttestedEnv,
        (vault, spath, ovmf_sha384): (&UnlockedSealVault, &Path, [u8; 48]),
        (srv, ws_url, api_url): (&std::net::TcpListener, &str, &str),
        cmd_for: &dyn Fn(&str) -> String,
    ) {
        use hippius::seal::{LaunchRecipe, derive_x25519_keypair};

        let pk_hex = vault.guardian_pubkey_hex();
        let (_, g_pub) = derive_x25519_keypair(b"unit-ws-guest");
        let cmd1 = cmd_for("vm-1");
        let meas1 = LaunchRecipe {
            ovmf_sha384,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: cmd1.clone(),
            vcpus: 1,
            vcpu_type: "EpycGenoa".to_owned(),
            guest_features: 1,
        }
        .compute_launch_digest(&att.ovmf)
        .unwrap();
        let cfg_path = spath.parent().unwrap().join("cfg.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[profiles.default]\napi_url = \"{api_url}\"\ntoken = \
                 \"tok_unit_0123456789abcdef0123456789ab\"\ntoken_origin = \"{api_url}\"\n"
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cli =
            crate::cli::Cli::try_parse_from(["hippius", "--output", "text", "version"]).unwrap();
        let term = crate::output::Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &term,
            crate::output::Mode::Text,
            &[],
            crate::spec::Asks::Never,
        );
        let client = ctx
            .authed_client(&hippius::ConfigFile::load(cfg_path).unwrap())
            .unwrap();

        let (no_id, _) = auto_unlock_sealed_first_boot_with_roots(
            &ctx,
            &client,
            (json!({}), spath),
            (vault, Some(&att.ovmf)),
            (&att.roots, Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(no_id, json!({}));
        let (timed_out_val, _) = auto_unlock_sealed_first_boot_with_roots(
            &ctx,
            &client,
            (json!({"vm_id": "vm-1", "status": "provisioning"}), spath),
            (vault, Some(&att.ovmf)),
            (&att.roots, Duration::ZERO),
        )
        .unwrap();
        assert_eq!(timed_out_val["vm_id"], "vm-1");

        exercise_mock_http_and_ws_rounds(
            att,
            (&ctx, &client, vault, spath),
            (srv, ws_url, &pk_hex),
            (&cmd1, meas1, ovmf_sha384, g_pub),
        );
    }

    fn exercise_mock_http_and_ws_rounds(
        att: &crate::commands::compute::app_engine::test_support::AttestedEnv,
        (ctx, client, vault, spath): (&Context<'_>, &Client, &UnlockedSealVault, &Path),
        (srv, ws_url, pk_hex): (&std::net::TcpListener, &str, &str),
        (cmd1, meas1, ovmf_sha384, g_pub): (&str, [u8; 48], [u8; 48], [u8; 32]),
    ) {
        use hippius::seal::{GuardianBinding, derive_x25519_keypair};

        let (g_sk, _) = derive_x25519_keypair(b"unit-ws-guest");
        let bind1 = GuardianBinding::from_cmdline(cmd1).unwrap().unwrap();
        let unbound = verify_vm_matches_vault(
            "vm-1",
            &Vm {
                key_mode: Some("customer".to_owned()),
                ..Vm::default()
            },
            vault,
        )
        .unwrap_err();
        assert_eq!(unbound.code(), hippius::Code::Validation);
        assert!(
            unbound.message().contains("no `guardian_pubkey`"),
            "{unbound:?}"
        );
        verify_vm_matches_vault(
            "vm-1",
            &Vm {
                key_mode: Some("customer".to_owned()),
                guardian_pubkey: Some(vault.guardian_pubkey_hex()),
                ..Vm::default()
            },
            vault,
        )
        .unwrap();
        std::thread::scope(|scope| {
            let srv_h = scope.spawn(|| {
                serve_mock_http_and_ws_rounds(
                    srv,
                    att,
                    (ws_url, pk_hex),
                    (&bind1, cmd1, meas1, ovmf_sha384),
                    (&g_sk, g_pub),
                );
            });

            for _ in 0..2 {
                assert!(
                    unlock_single_vm_ws_with_roots(
                        ctx,
                        client,
                        ("vm-1", spath),
                        (vault, Some(&att.ovmf)),
                        (&att.roots, Duration::from_secs(3)),
                    )
                    .is_err()
                );
            }
            for init_doc in [
                json!({"vm_id":"vm-1","status":"provisioning"}),
                json!({"vm_id":"vm-1","status":"provisioning"}),
                json!({"vm_id":"vm-1","status":"provisioning","boot_phase":"awaiting_guardian",
                       "key_mode":"customer","guardian_pubkey":vault.guardian_pubkey_hex()}),
            ] {
                assert!(
                    auto_unlock_sealed_first_boot_with_roots(
                        ctx,
                        client,
                        (init_doc, spath),
                        (vault, Some(&att.ovmf)),
                        (&att.roots, Duration::from_millis(100)),
                    )
                    .is_err()
                );
            }
            let (unlocked_doc, _) = auto_unlock_sealed_first_boot_with_roots(
                ctx,
                client,
                (json!({"vm_id":"vm-1","status":"provisioning"}), spath),
                (vault, Some(&att.ovmf)),
                (&att.roots, Duration::from_secs(10)),
            )
            .unwrap();
            assert_eq!(unlocked_doc["vm_id"], "vm-1");

            let list_req = Request::to(&compute::VMS, []).about("list the VMs");
            let sweep = run_agent_sweep_with_roots(
                ctx,
                client,
                (&list_req, spath),
                (vault, Some(&att.ovmf)),
                &att.roots,
            )
            .unwrap();
            assert_eq!(sweep["unlocked"].as_array().unwrap().len(), 1);
            assert_eq!(sweep["errors"].as_array().unwrap().len(), 1);
            exercise_unlock_vm_and_agent_loops(ctx, client, (vault, spath, &att.ovmf), &att.roots);
            srv_h.join().unwrap();
        });
    }

    fn exercise_unlock_vm_and_agent_loops(
        ctx: &Context<'_>,
        client: &Client,
        (vault, spath, ovmf): (&UnlockedSealVault, &Path, &[u8]),
        roots: &TrustRoots,
    ) {
        let list_req = Request::to(&compute::VMS, []).about("list the VMs");
        let read_req = Request::to(&compute::VM, [&"vm-1"]).about("get vm-1");
        assert!(
            unlock_vm_after_vault_with_roots(
                ctx,
                client,
                ("vm-1", &read_req, spath),
                (vault, Some(ovmf)),
                (roots, Duration::from_secs(5)),
            )
            .is_ok()
        );
        for (once, ok) in [(false, false), (true, true)] {
            assert_eq!(
                run_agent_loop_with_roots(
                    ctx,
                    client,
                    (&list_req, spath),
                    (vault, Some(ovmf)),
                    (roots, once, Duration::from_millis(1)),
                )
                .is_ok(),
                ok
            );
        }
    }

    fn serve_mock_http_and_ws_rounds(
        srv: &std::net::TcpListener,
        att: &crate::commands::compute::app_engine::test_support::AttestedEnv,
        (ws_url, pk_hex): (&str, &str),
        guest_env: (&hippius::seal::GuardianBinding, &str, [u8; 48], [u8; 48]),
        guest_keys: (&[u8; 32], [u8; 32]),
    ) {
        let tkt_ok = json!({
            "ticket": "t",
            "ws_url": ws_url,
            "guardian_pubkey": pk_hex,
            "expires_in": 60,
            "measurement_artifacts": {
                "ovmf_static_acpi_sha384": "9c38f21434bc80e9c5c96043d023d4437a0bbfc2e324b857a280aa16f71e81ae4537f4a020c75b55f5a166043506b1e4",
                "kernel_sha256": "11".repeat(32),
                "initrd_sha256": "22".repeat(32),
                "verity_root_hash": "a1".repeat(32)
            }
        })
        .to_string();
        reply_http_json(srv, "200 OK", "{}");
        reply_http_json(
            srv,
            "200 OK",
            &json!({"ticket":"t","ws_url":ws_url,"guardian_pubkey":"bb".repeat(32),"expires_in":60}).to_string(),
        );
        reply_http_json(srv, "500 Internal Server Error", "{}");
        reply_http_json(srv, "200 OK", "not-json");
        reply_http_json(srv, "500 Internal Server Error", "{}");
        reply_http_json(
            srv,
            "200 OK",
            &json!({"vm_id":"vm-1","status":"provisioning","key_mode":"customer","guardian_pubkey":pk_hex,
                    "guardian_wait":{"boot":"awaiting-guardian","terminal":false}}).to_string(),
        );
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, None);
        reply_http_json(
            srv,
            "200 OK",
            &json!({"items":[
                {"status":"running"},
                {"vm_id":"vm-1","key_mode":"customer","guardian_pubkey":pk_hex,"boot_phase":"awaiting_guardian"},
                {"vm_id":"vm-err","key_mode":"customer","guardian_pubkey":pk_hex,"boot_phase":"awaiting_guardian"},
            ]}).to_string(),
        );
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, Some(1));
        reply_http_json(srv, "500 Internal Server Error", "{}");
        reply_http_json(
            srv,
            "200 OK",
            &json!({"vm_id":"vm-1","key_mode":"customer","guardian_pubkey":pk_hex}).to_string(),
        );
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, Some(1));
        reply_http_json(srv, "200 OK", &json!([]).to_string());
        reply_http_json(srv, "500 Internal Server Error", "{}");
        reply_http_json(srv, "200 OK", &json!({"results":[]}).to_string());
    }

    fn reply_http_json(srv: &std::net::TcpListener, status: &str, body: &str) {
        use std::io::{Read as _, Write as _};
        let (mut sock, _) = srv.accept().unwrap();
        let mut req = [0_u8; 2048];
        drop(sock.read(&mut req));
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(head.as_bytes()).unwrap();
    }

    fn accept_unit_ws(srv: &std::net::TcpListener) -> std::net::TcpStream {
        use hippius::sandbox::compute_ws_accept;
        use std::io::{Read as _, Write as _};
        let (mut sock, _) = srv.accept().unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let head = std::str::from_utf8(&buf).unwrap();
        let key = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim())
            })
            .unwrap();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            compute_ws_accept(key)
        );
        sock.write_all(resp.as_bytes()).unwrap();
        sock
    }

    fn ws_send_txt(s: &mut std::net::TcpStream, payload: &[u8]) {
        use std::io::Write as _;
        let mut f = vec![0x81_u8];
        if payload.len() <= 125 {
            f.push(u8::try_from(payload.len()).unwrap());
        } else {
            f.push(126);
            f.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        }
        f.extend_from_slice(payload);
        s.write_all(&f).unwrap();
    }

    fn ws_recv_json(s: &mut std::net::TcpStream) -> Value {
        use std::io::Read as _;
        let mut h = [0_u8; 2];
        s.read_exact(&mut h).unwrap();
        assert_eq!(h[1] & 0x7f, 126);
        let mut ext = [0_u8; 2];
        s.read_exact(&mut ext).unwrap();
        let len = usize::from(u16::from_be_bytes(ext));
        let mut mask = [0_u8; 4];
        s.read_exact(&mut mask).unwrap();
        let mut p = vec![0_u8; len];
        s.read_exact(&mut p).unwrap();
        for (i, b) in p.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        serde_json::from_slice(&p).unwrap()
    }

    fn drive_unit_ws_m2_guest(
        srv: &std::net::TcpListener,
        att: &crate::commands::compute::app_engine::test_support::AttestedEnv,
        (bind, cmd, meas, ovmf_sha384): (&hippius::seal::GuardianBinding, &str, [u8; 48], [u8; 48]),
        (g_sk, g_pub): (&[u8; 32], [u8; 32]),
        share_ver: Option<u32>,
    ) {
        use base64ct::{Base64, Encoding as _};
        use hippius::seal::{
            GUARDIAN_NONCE_PATH, GUARDIAN_RELEASE_PATH, GUARDIAN_STAMP_CONFIRM_PATH,
            GuardianNonceRequest, GuardianNonceResponse, GuardianReleaseRequest,
            GuardianStampConfirm, KeyMode, LaunchRecipe, guardian_report_data, open_guardian_reply,
        };

        let mut sock = accept_unit_ws(srv);
        ws_send_txt(&mut sock, br#"{"type":"ready","vm_id":"vm-1"}"#);
        let n_cbor = GuardianNonceRequest {
            v: 1,
            vm_id: "vm-1".to_owned(),
        }
        .to_cbor();
        ws_send_txt(
            &mut sock,
            &serde_json::to_vec(&json!({
                "type":"guardian_request","req_id":"1","path":GUARDIAN_NONCE_PATH,
                "body_b64":Base64::encode_string(&n_cbor)
            }))
            .unwrap(),
        );
        let r1 = ws_recv_json(&mut sock);
        let nonce = GuardianNonceResponse::from_cbor(
            &Base64::decode_vec(r1["body_b64"].as_str().unwrap()).unwrap(),
        )
        .unwrap()
        .nonce;
        let rd = guardian_report_data(&nonce, "vm-1", &g_pub, share_ver).unwrap();
        let rel = GuardianReleaseRequest {
            v: 1,
            vm_id: "vm-1".to_owned(),
            key_mode: KeyMode::Customer,
            nonce,
            snp_report: att.sign_report_with_measurement(meas, rd),
            guest_pub: g_pub,
            vcek_chain: att.vcek_der.clone(),
            launch_recipe: LaunchRecipe {
                ovmf_sha384,
                kernel_sha256: [0x11; 32],
                initrd_sha256: [0x22; 32],
                cmdline: cmd.to_owned(),
                vcpus: 1,
                vcpu_type: "EpycGenoa".to_owned(),
                guest_features: 1,
            },
            share_c_version: share_ver,
        };
        ws_send_txt(
            &mut sock,
            &serde_json::to_vec(&json!({
                "type":"guardian_request","req_id":"2","path":GUARDIAN_RELEASE_PATH,
                "body_b64":Base64::encode_string(&rel.to_cbor())
            }))
            .unwrap(),
        );
        let r2 = ws_recv_json(&mut sock);
        let rel_bytes = Base64::decode_vec(r2["body_b64"].as_str().unwrap()).unwrap();
        let (exp_e, tok) = open_guardian_reply(&rel_bytes, bind, &rel, g_sk)
            .unwrap()
            .m2_stamp()
            .unwrap();
        let sc = GuardianStampConfirm {
            v: 1,
            vm_id: "vm-1".to_owned(),
            target: exp_e + 1,
            token: tok,
        };
        ws_send_txt(
            &mut sock,
            &serde_json::to_vec(&json!({
                "type":"guardian_request","req_id":"3","path":GUARDIAN_STAMP_CONFIRM_PATH,
                "body_b64":Base64::encode_string(&sc.to_cbor())
            }))
            .unwrap(),
        );
        let _ = ws_recv_json(&mut sock);
    }
}
