//! `hippius compute seal` and `hippius compute vms unlock`: customer-held disk-key custody ("You
//! Hold the Key"), local AMD SEV-SNP verification, offline LUKS2 keyslot derivation, anti-rollback
//! stamp management, and the 24/7 auto-unlock agent.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hippius::app_verify::TrustRoots;
use hippius::app_verify::amd::ct_eq;
use hippius::routes::EmptyBody;
use hippius::routes::compute::{self, BootPhase, Vm, VmStatus, VmUnlockTicketView};
use hippius::routes::hermes;
use hippius::seal::{
    Argon2Params, ExpectedBootArtifacts, GuardianEngineConfig, LocalGuardianEngine,
    SEAL_VAULT_VERSION_PBKDF2, SealStateFile, SealVaultFile, UnlockSessionOutcome,
    UnlockedSealVault, WsUnlockTarget, default_state_path, default_vault_path,
    generate_master_seed_and_mnemonic, master_seed_from_mnemonic, run_unlock_ws_session,
    validate_passphrase_for_seal,
};
use hippius::{Client, Code, Error, Failure, Request, Result, phrase, view_of};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::{
    HermesUnlock, Seal, SealAgent, SealBackupCheck, SealDeriveLuksKey, SealInit, SealRestore, VmId,
    VmTarget, VmUnlock,
};
use crate::commands::files::{NewFileError, write_new};
use crate::commands::{Input, Printed, local_dry_run, object};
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
            "run `hippius compute seal init` to create a new vault, or `hippius compute seal restore` \
             to recover from the 24-word phrase",
        ));
    };
    let pass = read_passphrase(ctx, passphrase_stdin, false)?;
    // This rewrites a version-1 vault, so every `--dry-run` returns before it unlocks.
    debug_assert!(!ctx.dry_run());
    let (unlocked, upgraded) =
        stored.decrypt_and_upgrade(&vpath, &pass, hippius::seal::MIN_PBKDF2_ITERATIONS)?;
    if upgraded {
        ctx.run_warning(&format!(
            "the seal vault {} was re-encrypted with Argon2id; `hippius` `0.33.0` and older cannot \
             open it",
            phrase::quote(vpath.display())
        ));
    }
    Ok(unlocked)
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
                    json!(args.mnemonic_out.as_ref().map(|p| p.display().to_string())),
                ),
            ]),
        )));
    }
    ensure_vault_absent(&vpath)?;
    if args.mnemonic_out.is_none() && !ctx.stderr_is_terminal() {
        return Err(Error::usage(
            "cannot display the 24-word recovery phrase when stderr is not a terminal",
            "pass `--mnemonic-out <path>` to save the 24-word recovery phrase to a new mode-0600 \
             file",
        ));
    }
    let passphrase = read_passphrase(ctx, args.passphrase_stdin, !args.passphrase_stdin)?;
    validate_passphrase_for_seal(&passphrase)?;
    let (seed, phrase_words) = generate_master_seed_and_mnemonic()?;
    let created =
        SealVaultFile::create_exclusive(&vpath, &seed, &passphrase, Argon2Params::DEFAULT)?;
    if let Some(out_path) = args.mnemonic_out.as_deref() {
        let mut line = Zeroizing::new(Vec::with_capacity(phrase_words.len() + 1));
        line.extend_from_slice(phrase_words.as_bytes());
        line.push(b'\n');
        write_exclusive_secret_file(out_path, "--mnemonic-out", &line)?;
        Ok(Printed::Document(json!({
            "vault_path": vpath.display().to_string(),
            "guardian_pubkey": created.header.guardian_pubkey,
            "mnemonic_file": out_path.display().to_string(),
        })))
    } else {
        Context::device_notice(
            "write down this 24-word BIP-39 recovery phrase offline; Hippius holds zero copy of \
             customer disk keys",
        );
        Context::device_notice(&phrase_words);
        Ok(Printed::Document(json!({
            "vault_path": vpath.display().to_string(),
            "guardian_pubkey": created.header.guardian_pubkey,
        })))
    }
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
        SealVaultFile::create_exclusive(&vpath, &seed, &passphrase, Argon2Params::DEFAULT)?;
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
        "pbkdf2_iterations": vault_opt
            .as_ref()
            .filter(|v| v.header.version == SEAL_VAULT_VERSION_PBKDF2)
            .map(|v| v.header.pbkdf2_iterations),
        "kdf": vault_opt.as_ref().map(|v| &v.header.kdf),
        "vault_version": vault_opt.as_ref().map(|v| v.header.version),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands) enum UnlockDomain {
    ComputeVm,
    HermesInstance,
}

fn build_unlock_ticket_request(domain: UnlockDomain, vm_id: &str) -> Request {
    match domain {
        UnlockDomain::ComputeVm => Request::to(&compute::VM_UNLOCK_TICKET, [&vm_id])
            .json(&EmptyBody {})
            .changes_nothing()
            .listed_by(super::VMS_LIST_COMMAND)
            .about(format!(
                "mint a guardian unlock ticket for the VM `{vm_id}`"
            )),
        UnlockDomain::HermesInstance => Request::to(&hermes::INSTANCE_UNLOCK_TICKET, [&vm_id])
            .json(&EmptyBody {})
            .changes_nothing()
            .listed_by(crate::commands::hermes::HERMES_LIST_COMMAND)
            .about(format!(
                "mint a guardian unlock ticket for the Hermes instance `{vm_id}`"
            )),
    }
}

fn mint_unlock_ticket_doc(
    ctx: &Context<'_>,
    client: &Client,
    domain: UnlockDomain,
    vm_id: &str,
) -> Result<Value> {
    let primary = build_unlock_ticket_request(domain, vm_id);
    match ctx.send(client, &primary) {
        Ok(resp) => resp.document(),
        Err(err) if domain == UnlockDomain::HermesInstance && err.code() == Code::NotFound => {
            let fallback = build_unlock_ticket_request(UnlockDomain::ComputeVm, vm_id);
            ctx.send(client, &fallback)?.document()
        }
        Err(err) => Err(err),
    }
}

pub(super) fn unlock_vm_cmd(
    ctx: &Context<'_>,
    client: &Client,
    args: &VmUnlock,
) -> Result<Printed> {
    let ovmf_override = load_ovmf_override(args.ovmf_file.as_deref())?;
    let vm_id = &args.vm.vm_id;
    let read_req = super::of_vm(&compute::VM, "get", vm_id);
    let tkt_req = build_unlock_ticket_request(UnlockDomain::ComputeVm, vm_id.as_str());
    if ctx.dry_run() {
        return ctx
            .dry_run_of(client, &[&read_req, &tkt_req])
            .map(Printed::from);
    }
    let vault = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let spath = state_path()?;
    unlock_domain_after_vault_with_roots(
        ctx,
        client,
        (UnlockDomain::ComputeVm, vm_id.as_str(), &read_req, &spath),
        (&vault, ovmf_override.as_deref()),
        (
            &TrustRoots::amd_builtin(),
            Duration::from_secs(args.timeout),
        ),
    )
}

pub(in crate::commands) fn unlock_hermes_cmd(
    ctx: &Context<'_>,
    client: &Client,
    args: &HermesUnlock,
) -> Result<Printed> {
    let ovmf_override = load_ovmf_override(args.ovmf_file.as_deref())?;
    let vm_id = &args.vm.vm_id;
    let read_req = Request::to(&hermes::INSTANCE, [vm_id])
        .about(format!("get the Hermes instance `{vm_id}`"))
        .listed_by(crate::commands::hermes::HERMES_LIST_COMMAND);
    let tkt_req = build_unlock_ticket_request(UnlockDomain::HermesInstance, vm_id.as_str());
    if ctx.dry_run() {
        return ctx
            .dry_run_of(client, &[&read_req, &tkt_req])
            .map(Printed::from);
    }
    let vault = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let spath = state_path()?;
    unlock_domain_after_vault_with_roots(
        ctx,
        client,
        (
            UnlockDomain::HermesInstance,
            vm_id.as_str(),
            &read_req,
            &spath,
        ),
        (&vault, ovmf_override.as_deref()),
        (
            &TrustRoots::amd_builtin(),
            Duration::from_secs(args.timeout),
        ),
    )
}

fn unlock_domain_after_vault_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (domain, vm_id, read_req, spath): (UnlockDomain, &str, &Request, &Path),
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    roots_and_timeout: (&TrustRoots, Duration),
) -> Result<Printed> {
    let vm_doc = ctx.send(client, read_req)?.document()?;
    verify_domain_matches_vault(domain, vm_id, &view_of::<Vm>(&vm_doc), vault_and_ovmf.0)?;
    let outcome = unlock_single_domain_ws_with_roots(
        ctx,
        client,
        (domain, vm_id, spath),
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

fn verify_domain_matches_vault(
    domain: UnlockDomain,
    vm_id: &str,
    vm: &Vm,
    vault: &UnlockedSealVault,
) -> Result<()> {
    let (noun, hint) = match domain {
        UnlockDomain::ComputeVm => (
            "VM",
            "only VMs launched with `hippius compute vms create --sealed` take `hippius compute \
             vms unlock`",
        ),
        UnlockDomain::HermesInstance => (
            "Hermes instance",
            "only Hermes instances launched with `hippius hermes launch --sealed` take `hippius \
             hermes unlock`",
        ),
    };
    match vm.key_mode.as_deref().unwrap_or("hippius") {
        "customer" | "split" => {}
        other => {
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "the {noun} `{vm_id}` uses `key_mode` `{other}` and does not take \
                     customer-held key unlock"
                ),
            )
            .with_hint(hint));
        }
    }
    if let Some(vm_pk) = vm.guardian_pubkey.as_deref().filter(|s| !s.is_empty()) {
        let local_pk = vault.guardian_pubkey_hex();
        if !ct_eq(vm_pk.as_bytes(), local_pk.as_bytes()) {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "the {noun} `{vm_id}` is bound to guardian public key `{vm_pk}`, while the \
                     local seal vault holds `{local_pk}`"
                ),
            )
            .with_hint(format!(
                "unlock this {noun} from the machine holding its 24-word recovery phrase, or \
                 restore that phrase into a dedicated `$HOME`"
            )));
        }
    }
    Ok(())
}

fn unlock_single_domain_ws_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (domain, vm_id, spath): (UnlockDomain, &str, &Path),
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
    let tkt_doc = mint_unlock_ticket_doc(ctx, client, domain, vm_id)?;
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

fn hermes_effective_state(entry: &Value) -> Option<&str> {
    entry
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| entry.get("state").and_then(Value::as_str))
}

/// Returns `(should_try_unlock, explicit_awaiting)` for a sealed candidate: Hermes instances often
/// report `state: "provisioning"` without `boot_phase` or `guardian_wait`, so `seal agent` and
/// `hermes launch --sealed` probe the unlock ticket during `provisioning` / `starting` and treat a
/// `409` conflict (guest not yet waiting at the guardian relay) as still booting.
fn candidate_awaiting_guardian(domain: UnlockDomain, entry: &Value, vm: &Vm) -> (bool, bool) {
    if is_vm_awaiting_guardian(vm) {
        return (true, true);
    }
    let probe_hermes_boot = domain == UnlockDomain::HermesInstance
        && vm.boot_phase.is_none()
        && vm.guardian_wait.is_none()
        && matches!(
            hermes_effective_state(entry),
            Some("provisioning" | "starting")
        );
    (probe_hermes_boot, false)
}

fn is_domain_terminal_or_running(domain: UnlockDomain, entry: &Value, vm: &Vm) -> bool {
    match domain {
        UnlockDomain::ComputeVm => {
            matches!(
                vm.status,
                Some(VmStatus::Running | VmStatus::Decommissioning | VmStatus::Decommissioned)
            ) || (vm.status == Some(VmStatus::Failed) && vm.boot_stalled != Some(true))
        }
        UnlockDomain::HermesInstance => {
            let st = hermes_effective_state(entry);
            matches!(st, Some("running" | "decommissioning" | "decommissioned"))
                || (st == Some("failed") && vm.boot_stalled != Some(true))
        }
    }
}

pub(in crate::commands) fn auto_unlock_sealed_first_boot(
    ctx: &Context<'_>,
    client: &Client,
    launched: Value,
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    timeout: Duration,
) -> Result<(Value, Duration)> {
    let spath = state_path()?;
    auto_unlock_sealed_domain_first_boot_with_roots(
        ctx,
        client,
        (UnlockDomain::ComputeVm, launched, &spath),
        vault_and_ovmf,
        (&TrustRoots::amd_builtin(), timeout),
    )
}

pub(in crate::commands) fn auto_unlock_sealed_hermes_first_boot(
    ctx: &Context<'_>,
    client: &Client,
    launched: Value,
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    timeout: Duration,
) -> Result<(Value, Duration)> {
    let spath = state_path()?;
    auto_unlock_sealed_domain_first_boot_with_roots(
        ctx,
        client,
        (UnlockDomain::HermesInstance, launched, &spath),
        vault_and_ovmf,
        (&TrustRoots::amd_builtin(), timeout),
    )
}

fn auto_unlock_sealed_domain_first_boot_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (domain, launched, spath): (UnlockDomain, Value, &Path),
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
    let poll_req = match domain {
        UnlockDomain::ComputeVm => super::of_vm(&compute::VM, "get", &vm_id),
        UnlockDomain::HermesInstance => Request::to(&hermes::INSTANCE, [&vm_id])
            .about(format!("get the Hermes instance `{vm_id}`"))
            .listed_by(crate::commands::hermes::HERMES_LIST_COMMAND),
    };
    let mut latest = launched;
    loop {
        let vm: Vm = view_of(&latest);
        if is_domain_terminal_or_running(domain, &latest, &vm) {
            break;
        }
        let (should_try, explicit_awaiting) = candidate_awaiting_guardian(domain, &latest, &vm);
        if should_try {
            let rem = timeout
                .saturating_sub(start.elapsed())
                .max(Duration::from_secs(5));
            match unlock_single_domain_ws_with_roots(
                ctx,
                client,
                (domain, &vm_id, spath),
                (vault, ovmf_override),
                (roots, rem),
            ) {
                Ok(outcome) => {
                    ctx.note(&format!(
                        "verified AMD SEV-SNP measurement `{}` on `{}` and unlocked `{vm_id}`",
                        outcome.measurement, outcome.product
                    ));
                    break;
                }
                Err(e) if !explicit_awaiting && e.code() == Code::Conflict => {}
                Err(e) => return Err(e.after_write(latest)),
            }
        }
        if start.elapsed() >= timeout {
            break;
        }
        std::thread::sleep(LAUNCH_POLL_INTERVAL.min(timeout.saturating_sub(start.elapsed())));
        let resp = match ctx.send(client, &poll_req) {
            Ok(r) => r,
            Err(e) => return Err(e.after_write(latest)),
        };
        latest = match resp.document() {
            Ok(doc) => doc,
            Err(e) => return Err(e.after_write(latest)),
        };
    }
    let remaining = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_secs(1));
    Ok((latest, remaining))
}

fn agent_cmd(ctx: &Context<'_>, args: &SealAgent) -> Result<Printed> {
    let ovmf_override = load_ovmf_override(args.ovmf_file.as_deref())?;
    let client = ctx.load_authed_client()?;
    let list_req = Request::to(&compute::VMS, []).about("list the VMs");
    let hermes_req = Request::to(&hermes::INSTANCES, []).about("list Hermes instances");
    if ctx.dry_run() {
        return ctx
            .dry_run_of(&client, &[&list_req, &hermes_req])
            .map(Printed::from);
    }
    let vault = unlock_local_vault(ctx, args.passphrase_stdin)?;
    let spath = state_path()?;
    let roots = TrustRoots::amd_builtin();
    run_agent_loop_with_roots(
        ctx,
        &client,
        (&list_req, Some(&hermes_req), &spath),
        (&vault, ovmf_override.as_deref()),
        (&roots, args.once, Duration::from_secs(args.interval)),
    )
}

fn run_agent_loop_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    lists_and_spath: (&Request, Option<&Request>, &Path),
    vault_and_ovmf: (&UnlockedSealVault, Option<&[u8]>),
    (roots, once, interval): (&TrustRoots, bool, Duration),
) -> Result<Printed> {
    loop {
        let sweep =
            run_agent_sweep_with_roots(ctx, client, lists_and_spath, vault_and_ovmf, roots)?;
        if should_stop_agent_loop(once, interval) {
            return Ok(Printed::Document(sweep));
        }
    }
}

fn should_stop_agent_loop(once: bool, interval: Duration) -> bool {
    if once {
        return true;
    }
    std::thread::sleep(interval);
    false
}

fn extract_sweep_items(raw: &Value) -> Vec<Value> {
    raw.as_array()
        .or_else(|| raw.get("instances").and_then(Value::as_array))
        .or_else(|| raw.get("items").and_then(Value::as_array))
        .or_else(|| raw.get("results").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default()
}

fn merge_hermes_candidate(candidates: &mut Vec<(UnlockDomain, Value)>, hermes_item: Value) {
    let hermes_id = hermes_item.get("vm_id").and_then(Value::as_str);
    if let Some(id) = hermes_id
        && let Some((domain, existing)) = candidates
            .iter_mut()
            .find(|(_, entry)| entry.get("vm_id").and_then(Value::as_str) == Some(id))
    {
        *domain = UnlockDomain::HermesInstance;
        let dst = existing
            .as_object_mut()
            .expect("entry with vm_id is a JSON object");
        let src = hermes_item
            .as_object()
            .expect("hermes_item with vm_id is a JSON object");
        for (k, v) in src {
            if dst.get(k).is_none_or(Value::is_null) && !v.is_null() {
                dst.insert(k.clone(), v.clone());
            }
        }
        return;
    }
    candidates.push((UnlockDomain::HermesInstance, hermes_item));
}

fn fetch_sweep_candidates(
    ctx: &Context<'_>,
    client: &Client,
    list_req: &Request,
    hermes_req: Option<&Request>,
) -> Result<Vec<(UnlockDomain, Value)>> {
    let raw = ctx.send(client, list_req)?.json()?;
    let mut candidates: Vec<(UnlockDomain, Value)> = extract_sweep_items(&raw)
        .into_iter()
        .map(|item| (UnlockDomain::ComputeVm, item))
        .collect();
    if let Some(h_req) = hermes_req {
        match ctx.send(client, h_req) {
            Ok(resp) => {
                for item in extract_sweep_items(&resp.json()?) {
                    merge_hermes_candidate(&mut candidates, item);
                }
            }
            Err(err) if matches!(err.http_status(), Some(403 | 404 | 503)) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(candidates)
}

fn run_agent_sweep_with_roots(
    ctx: &Context<'_>,
    client: &Client,
    (list_req, hermes_req, spath): (&Request, Option<&Request>, &Path),
    (vault, ovmf_override): (&UnlockedSealVault, Option<&[u8]>),
    roots: &TrustRoots,
) -> Result<Value> {
    let candidates = fetch_sweep_candidates(ctx, client, list_req, hermes_req)?;
    let local_pk = vault.guardian_pubkey_hex();
    let mut unlocked = Vec::new();
    let mut errors = Vec::new();
    for (domain, entry) in &candidates {
        let vm: Vm = view_of(entry);
        let Some(vm_id) = vm.vm_id.as_deref().filter(|id| VmId::parse(id).is_ok()) else {
            continue;
        };
        let is_ours = matches!(vm.key_mode.as_deref(), Some("customer" | "split"))
            && matches!(
                vm.guardian_pubkey.as_deref(),
                Some(pk) if ct_eq(pk.as_bytes(), local_pk.as_bytes())
            );
        let (should_try, explicit_awaiting) = candidate_awaiting_guardian(*domain, entry, &vm);
        if !is_ours || !should_try {
            continue;
        }
        match unlock_single_domain_ws_with_roots(
            ctx,
            client,
            (*domain, vm_id, spath),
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
            Err(err) if !explicit_awaiting && err.code() == Code::Conflict => {}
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
        "checked_vms": candidates.len(),
        "unlocked": unlocked,
        "errors": errors,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        use clap::Parser as _;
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

        let (no_id, _) = auto_unlock_sealed_domain_first_boot_with_roots(
            &ctx,
            &client,
            (UnlockDomain::ComputeVm, json!({}), spath),
            (vault, Some(&att.ovmf)),
            (&att.roots, Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(no_id, json!({}));
        let (timed_out_val, _) = auto_unlock_sealed_domain_first_boot_with_roots(
            &ctx,
            &client,
            (
                UnlockDomain::ComputeVm,
                json!({"vm_id": "vm-1", "status": "provisioning"}),
                spath,
            ),
            (vault, Some(&att.ovmf)),
            (&att.roots, Duration::ZERO),
        )
        .unwrap();
        assert_eq!(timed_out_val["vm_id"], "vm-1");

        verify_hermes_candidate_helpers(vault);

        exercise_mock_http_and_ws_rounds(
            att,
            (&ctx, &client, vault, spath),
            (srv, ws_url, &pk_hex),
            (&cmd1, meas1, ovmf_sha384, g_pub),
        );
    }

    fn verify_hermes_candidate_helpers(vault: &UnlockedSealVault) {
        let mut merged = vec![(
            UnlockDomain::ComputeVm,
            json!({"vm_id": "vm-dup", "boot_phase": "awaiting_guardian", "state": null}),
        )];
        merge_hermes_candidate(
            &mut merged,
            json!({"vm_id": "vm-dup", "state": "provisioning", "key_mode": "customer"}),
        );
        merge_hermes_candidate(
            &mut merged,
            json!({"vm_id": "vm-hermes-only", "state": "provisioning", "key_mode": "customer"}),
        );
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].0, UnlockDomain::HermesInstance);
        assert_eq!(merged[0].1["state"], "provisioning");
        assert_eq!(
            candidate_awaiting_guardian(
                UnlockDomain::HermesInstance,
                &merged[1].1,
                &view_of(&merged[1].1)
            ),
            (true, false)
        );
        assert_eq!(
            candidate_awaiting_guardian(
                UnlockDomain::HermesInstance,
                &json!({"vm_id": "vm-run", "state": "running"}),
                &Vm::default()
            ),
            (false, false)
        );
        assert!(is_domain_terminal_or_running(
            UnlockDomain::HermesInstance,
            &json!({"state": "running"}),
            &Vm::default()
        ));
        assert!(is_domain_terminal_or_running(
            UnlockDomain::HermesInstance,
            &json!({"state": "failed"}),
            &Vm::default()
        ));
        assert!(!is_domain_terminal_or_running(
            UnlockDomain::HermesInstance,
            &json!({"state": "provisioning"}),
            &Vm::default()
        ));
        let non_sealed_hermes = verify_domain_matches_vault(
            UnlockDomain::HermesInstance,
            "vm-h-std",
            &Vm {
                key_mode: Some("hippius".to_owned()),
                ..Vm::default()
            },
            vault,
        )
        .unwrap_err();
        assert_eq!(non_sealed_hermes.code(), Code::Conflict);
        assert!(
            non_sealed_hermes
                .hint()
                .unwrap()
                .contains("hippius hermes unlock")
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
        verify_domain_matches_vault(
            UnlockDomain::ComputeVm,
            "vm-1",
            &Vm {
                key_mode: Some("customer".to_owned()),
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
                    unlock_single_domain_ws_with_roots(
                        ctx,
                        client,
                        (UnlockDomain::ComputeVm, "vm-1", spath),
                        (vault, Some(&att.ovmf)),
                        (&att.roots, Duration::from_secs(3)),
                    )
                    .is_err()
                );
            }
            for init_doc in [
                json!({"vm_id":"vm-1","status":"provisioning"}),
                json!({"vm_id":"vm-1","status":"provisioning"}),
                json!({"vm_id":"vm-1","status":"provisioning","boot_phase":"awaiting_guardian"}),
            ] {
                assert!(
                    auto_unlock_sealed_domain_first_boot_with_roots(
                        ctx,
                        client,
                        (UnlockDomain::ComputeVm, init_doc, spath),
                        (vault, Some(&att.ovmf)),
                        (&att.roots, Duration::from_millis(100)),
                    )
                    .is_err()
                );
            }
            let (unlocked_doc, _) = auto_unlock_sealed_domain_first_boot_with_roots(
                ctx,
                client,
                (
                    UnlockDomain::ComputeVm,
                    json!({"vm_id":"vm-1","status":"provisioning"}),
                    spath,
                ),
                (vault, Some(&att.ovmf)),
                (&att.roots, Duration::from_secs(10)),
            )
            .unwrap();
            assert_eq!(unlocked_doc["vm_id"], "vm-1");

            // Hermes auto-unlock: probes provisioning -> 409 conflict -> polls -> 404 fallback to compute unlock-ticket -> unlocks
            let (hermes_unlocked, _) = auto_unlock_sealed_domain_first_boot_with_roots(
                ctx,
                client,
                (
                    UnlockDomain::HermesInstance,
                    json!({"vm_id":"vm-1","state":"provisioning","key_mode":"customer"}),
                    spath,
                ),
                (vault, Some(&att.ovmf)),
                (&att.roots, Duration::from_secs(10)),
            )
            .unwrap();
            assert_eq!(hermes_unlocked["vm_id"], "vm-1");

            let list_req = Request::to(&compute::VMS, []).about("list the VMs");
            let hermes_req = Request::to(&hermes::INSTANCES, []).about("list Hermes instances");
            let sweep = run_agent_sweep_with_roots(
                ctx,
                client,
                (&list_req, Some(&hermes_req), spath),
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
        let hermes_req = Request::to(&hermes::INSTANCES, []).about("list Hermes instances");
        let read_req = Request::to(&compute::VM, [&"vm-1"]).about("get vm-1");
        assert!(
            unlock_domain_after_vault_with_roots(
                ctx,
                client,
                (UnlockDomain::ComputeVm, "vm-1", &read_req, spath),
                (vault, Some(ovmf)),
                (roots, Duration::from_secs(5)),
            )
            .is_ok()
        );
        // Hermes list 404 is gracefully skipped; Hermes list 500 propagates Err.
        assert!(
            run_agent_loop_with_roots(
                ctx,
                client,
                (&list_req, Some(&hermes_req), spath),
                (vault, Some(ovmf)),
                (roots, true, Duration::from_millis(1)),
            )
            .is_ok()
        );
        assert!(
            run_agent_loop_with_roots(
                ctx,
                client,
                (&list_req, Some(&hermes_req), spath),
                (vault, Some(ovmf)),
                (roots, true, Duration::from_millis(1)),
            )
            .is_err()
        );
        for (once, ok) in [(false, false), (true, true)] {
            assert_eq!(
                run_agent_loop_with_roots(
                    ctx,
                    client,
                    (&list_req, None, spath),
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
            &json!({"vm_id":"vm-1","status":"provisioning","guardian_wait":{"boot":"awaiting-guardian","terminal":false}}).to_string(),
        );
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, None);
        // Hermes auto-unlock round:
        // 1) probe POST /api/hermes/instances/vm-1/unlock-ticket/ -> 409 Conflict (not waiting yet)
        // 2) poll GET /api/hermes/instances/vm-1/ -> provisioning
        // 3) probe POST /api/hermes/instances/vm-1/unlock-ticket/ -> 404 Not Found -> falls back to POST /api/compute/vms/vm-1/unlock-ticket/ -> 200 OK + WS unlock
        reply_http_json(srv, "409 Conflict", r#"{"detail":"not awaiting guardian"}"#);
        reply_http_json(
            srv,
            "200 OK",
            &json!({"vm_id":"vm-1","state":"provisioning","key_mode":"customer"}).to_string(),
        );
        reply_http_json(srv, "404 Not Found", r#"{"detail":"Not found."}"#);
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, Some(1));
        // Combined compute + hermes sweep round:
        // compute list has vm-running + vm-err; hermes list has vm-1 (awaiting) + vm-probe-409 (provisioning -> 409 conflict skipped)
        reply_http_json(
            srv,
            "200 OK",
            &json!({"items":[
                {"status":"running"},
                {"vm_id":"vm-err","key_mode":"customer","guardian_pubkey":pk_hex,"boot_phase":"awaiting_guardian"},
            ]}).to_string(),
        );
        reply_http_json(
            srv,
            "200 OK",
            &json!({"instances":[
                {"vm_id":"vm-1","key_mode":"customer","guardian_pubkey":pk_hex,"boot_phase":"awaiting_guardian"},
                {"vm_id":"vm-probe-409","key_mode":"customer","guardian_pubkey":pk_hex,"state":"provisioning"},
            ]}).to_string(),
        );
        reply_http_json(srv, "500 Internal Server Error", "{}");
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, Some(1));
        reply_http_json(srv, "409 Conflict", r#"{"detail":"not awaiting guardian"}"#);
        // unlock_domain_after_vault_with_roots
        reply_http_json(
            srv,
            "200 OK",
            &json!({"vm_id":"vm-1","key_mode":"customer"}).to_string(),
        );
        reply_http_json(srv, "200 OK", &tkt_ok);
        drive_unit_ws_m2_guest(srv, att, guest_env, guest_keys, Some(1));
        // Hermes 404 gracefully skipped
        reply_http_json(srv, "200 OK", &json!([]).to_string());
        reply_http_json(srv, "404 Not Found", r#"{"detail":"Not found."}"#);
        // Hermes 500 propagates Err
        reply_http_json(srv, "200 OK", &json!([]).to_string());
        reply_http_json(srv, "500 Internal Server Error", "{}");
        // Compute-only loop rounds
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
