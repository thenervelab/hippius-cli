//! `hippius hermes`: confidential All-in-One Hermes agent instances (`/api/hermes/`), `SayGM`
//! model catalog, PAYG inference usage and micro-USD spend caps, encrypted S3 snapshots and
//! restore, and the local pinned TLS 1.3 loopback tunnel (`127.0.0.1:9119` -> `hermes-gate`).

mod tunnel;

use std::path::Path;
use std::time::{Duration, Instant};

use hippius::routes::{
    Change, EmptyBody,
    hermes::{
        self, HermesCreateBody, HermesInstanceView, HermesPowerBody, HermesRestoreBody,
        HermesUpdateBody, HermesUsageLimitsBody, HermesUsageLimitsView, HermesUsageView,
    },
};
use hippius::{Client, Error, Failure, Request, Result, SideEffects, phrase, view_of};
use serde_json::{Value, json};

use crate::cli::hermes::{DEFAULT_HERMES_MODEL, format_micros_as_usd};
use crate::cli::{
    Hermes, HermesBackup, HermesBackupDelete, HermesBackupList, HermesCaps, HermesLaunch,
    HermesRestore, HermesRotatePassword, HermesSetModel, HermesTarget, HermesUsage, HermesUsdCap,
    VmId, as_argument,
};
use crate::commands::compute::balance_hint;
use crate::commands::files::{save_secret, shown_once};
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
use crate::commands::{
    Decided, Printed, keyed_list, print_body, print_body_or, print_list_with, print_with,
    read_then_write, require_reveal_or_file, with_query,
};
use crate::context::{Context, Gate, Write, WritePlan};

/// Command that lists the account's Hermes instances, named in 404 and recovery hints.
pub(in crate::commands) const HERMES_LIST_COMMAND: &str = "hippius hermes list";

/// Default readiness wait timeout in seconds when `--wait` is passed without `--wait-timeout`.
const HERMES_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

/// Poll interval while waiting for a launched Hermes instance to reach `running`.
const HERMES_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn run(ctx: &Context<'_>, command: &Hermes) -> Result<Printed> {
    match command {
        Hermes::Tunnel(args) => tunnel::run(ctx, args),
        Hermes::Models => models(ctx, &ctx.load_authed_client()?),
        Hermes::List => list_instances(ctx, &ctx.load_authed_client()?),
        Hermes::Launch(args) => launch(ctx, &ctx.load_authed_client()?, args),
        Hermes::Unlock(args) => {
            crate::commands::compute::seal::unlock_hermes_cmd(ctx, &ctx.load_authed_client()?, args)
        }
        Hermes::Info(HermesTarget { vm_id }) => info(ctx, &ctx.load_authed_client()?, vm_id),
        Hermes::Start(HermesTarget { vm_id }) => {
            power(ctx, &ctx.load_authed_client()?, vm_id, "start", Gate::Open)
        }
        Hermes::Stop(HermesTarget { vm_id }) => power(
            ctx,
            &ctx.load_authed_client()?,
            vm_id,
            "stop",
            Gate::Confirm {
                consequence: Some(
                    "active tunnel sessions close and reserved storage stays billed until deleted",
                ),
            },
        ),
        Hermes::Reboot(HermesTarget { vm_id }) => power(
            ctx,
            &ctx.load_authed_client()?,
            vm_id,
            "reboot",
            Gate::Confirm {
                consequence: Some("in-flight Hermes tasks and active tunnel sessions restart"),
            },
        ),
        Hermes::Delete(HermesTarget { vm_id }) => {
            delete_instance(ctx, &ctx.load_authed_client()?, vm_id)
        }
        Hermes::Model(args) => set_model(ctx, &ctx.load_authed_client()?, args),
        Hermes::RotatePassword(args) => rotate_password(ctx, &ctx.load_authed_client()?, args),
        Hermes::Usage(args) => usage(ctx, &ctx.load_authed_client()?, args),
        Hermes::Caps(args) => caps(ctx, &ctx.load_authed_client()?, args),
        Hermes::Backup(sub) => backup(ctx, &ctx.load_authed_client()?, sub),
        Hermes::Restore(args) => restore(ctx, &ctx.load_authed_client()?, args),
    }
}

/// `GET /api/hermes/models/` -> list envelope over `models` (or top-level array), surfacing
/// `cache_write_usd_per_1m` when present (top-level or nested under `pricing`).
fn models(ctx: &Context<'_>, client: &Client) -> Result<Printed> {
    let request = Request::to(&hermes::MODELS, []).about("list Hermes SayGM inference models");
    print_list_with(ctx, client, &request, |response| {
        let mut doc = keyed_list(response.json()?, &request, "models")?;
        normalize_and_note_models(ctx, &mut doc);
        Ok(doc)
    })
}

fn price_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn model_price_field(item: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(found) = item.get(key).and_then(price_text) {
            return Some(found);
        }
    }
    let pricing = item.get("pricing")?.as_object()?;
    for &key in keys {
        if let Some(found) = pricing.get(key).and_then(price_text) {
            return Some(found);
        }
    }
    None
}

fn normalize_and_note_models(ctx: &Context<'_>, envelope: &mut Value) {
    let Some(items) = envelope.get_mut("items").and_then(Value::as_array_mut) else {
        return;
    };
    for entry in items {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let cache_write = model_price_field(
            obj,
            &[
                "cache_write_usd_per_1m",
                "cache_creation_usd_per_1m",
                "cache_write",
            ],
        );
        if let Some(cw) = &cache_write
            && obj.get("cache_write_usd_per_1m").is_none_or(Value::is_null)
        {
            obj.insert(
                "cache_write_usd_per_1m".to_owned(),
                Value::String(cw.clone()),
            );
        }
        if let Some(cw) = cache_write {
            let model_id = obj
                .get("id")
                .or_else(|| obj.get("model"))
                .and_then(Value::as_str)
                .unwrap_or("<model>");
            let fmt_p =
                |opt: Option<String>| opt.map_or_else(|| "`-`".to_owned(), |v| format!("`${v}`"));
            let input_p = fmt_p(model_price_field(obj, &["input_usd_per_1m", "input"]));
            let output_p = fmt_p(model_price_field(obj, &["output_usd_per_1m", "output"]));
            let cache_read = fmt_p(model_price_field(
                obj,
                &["cache_read_usd_per_1m", "cache_read"],
            ));
            ctx.note(&format!(
                "model {}: {input_p} in / {output_p} out / {cache_read} cache read / `${cw}` \
                 cache write per 1M tokens",
                phrase::quote(model_id)
            ));
        }
    }
}

/// `GET /api/hermes/instances/` -> list envelope over top-level array or `instances`.
fn list_instances(ctx: &Context<'_>, client: &Client) -> Result<Printed> {
    let request = Request::to(&hermes::INSTANCES, []).about("list Hermes instances");
    print_list_with(ctx, client, &request, |response| {
        let doc = keyed_list(response.json()?, &request, "instances")?;
        note_list_public_urls(ctx, &doc);
        Ok(doc)
    })
}

fn note_list_public_urls(ctx: &Context<'_>, envelope: &Value) {
    for item in envelope["items"].as_array().into_iter().flatten() {
        let view: HermesInstanceView = view_of(item);
        if let Some(url) = view.non_empty_public_url() {
            let vm_label = view.vm_id.as_deref().unwrap_or("<vm_id>");
            ctx.note(&format!(
                "instance {}: public URL {}",
                phrase::quote(vm_label),
                phrase::quote(url)
            ));
        }
    }
}

fn validate_daily_not_above_monthly(
    monthly_micros: Option<u64>,
    daily_micros: Option<u64>,
    daily_flag: &str,
    monthly_flag: &str,
) -> Result<()> {
    if let (Some(monthly), Some(daily)) = (monthly_micros, daily_micros)
        && daily > monthly
    {
        return Err(Error::usage(
            format!(
                "`{daily_flag}` (`${}`) cannot exceed `{monthly_flag}` (`${}`)",
                format_micros_as_usd(daily),
                format_micros_as_usd(monthly),
            ),
            format!("pass a `{daily_flag}` less than or equal to `{monthly_flag}`"),
        ));
    }
    Ok(())
}

fn hermes_launch_wait(ctx: &Context<'_>, args: &HermesLaunch) -> Option<Duration> {
    let auto_sealed_wait = args.sealed
        && !args.no_wait
        && args.guardian_endpoint.is_none()
        && args.guardian_pubkey.is_none()
        && (args.passphrase_stdin || ctx.can_prompt());
    let waits = args.wait || args.wait_timeout.is_some() || auto_sealed_wait;
    waits.then(|| {
        args.wait_timeout
            .map_or(HERMES_WAIT_TIMEOUT, Duration::from_secs)
    })
}

/// `POST /api/hermes/instances/` (atomically carrying `monthly_cap_micros` and
/// `routine_daily_cap_micros` when `--monthly-cap` or `--daily-cap` is passed), immediately
/// saving `--secret-file` (`0600`) upon `201` before any readiness wait or sealed first-boot unlock.
fn launch(ctx: &Context<'_>, client: &Client, args: &HermesLaunch) -> Result<Printed> {
    validate_daily_not_above_monthly(
        args.monthly_cap,
        args.daily_cap,
        "--daily-cap",
        "--monthly-cap",
    )?;
    let secret_file = args.secret.path.as_deref();
    require_reveal_or_file(ctx, args.secret.reveal, secret_file.is_some())?;
    let ovmf_override =
        crate::commands::compute::seal::load_ovmf_override(args.ovmf_file.as_deref())?;
    let guardian_pk = resolve_launch_guardian_pubkey(ctx, args)?;
    let wait_timeout = hermes_launch_wait(ctx, args);
    let create_req = build_launch_request(args, guardian_pk.as_deref());
    let consequence = format!(
        "the Hermes instance is billed per second until deleted, and {}",
        shown_once("its dashboard session token", secret_file)
    );

    let checked = match ctx.check_write(client, &WritePlan::new(&[], &create_req))? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let confirmed = ctx.confirm_write(checked, &create_req.action(), Some(&consequence))?;
    let _sent = crate::interrupt::report_on_signal(ctx.mode(), launch_interrupted(ctx));
    let response = ctx
        .send_confirmed(client, &create_req, &confirmed)
        .map_err(hermes_launch_error)?;

    let answer = response.document()?;
    let (printed_doc, saved) = finalize_password_document(ctx, answer, secret_file, true)?;
    if args.sealed && (wait_timeout.is_none() || args.guardian_endpoint.is_some()) {
        note_sealed_agent_reminder(ctx, &printed_doc);
    }
    let Some(timeout) = wait_timeout else {
        return Ok(Printed::Document(printed_doc));
    };
    let _waiting = crate::interrupt::report_on_signal(
        ctx.mode(),
        wait_interrupted(ctx, &printed_doc, secret_file, saved),
    );
    finish_launch_wait(
        ctx,
        client,
        args,
        printed_doc,
        (ovmf_override.as_deref(), timeout),
    )
}

fn safe_doc_vm_id(doc: &Value) -> Option<&str> {
    doc.get("vm_id")
        .and_then(Value::as_str)
        .and_then(|id| as_argument(id, VmId::parse))
}

fn hermes_cmd(ctx: &Context<'_>, words: &str) -> String {
    match ctx.next_command(words) {
        Some(cmd) => cmd,
        None => format!("hippius {words}"),
    }
}

fn note_sealed_agent_reminder(ctx: &Context<'_>, doc: &Value) {
    let safe_vm_id = safe_doc_vm_id(doc).unwrap_or("<vm_id>");
    let unlock_cmd = hermes_cmd(ctx, &format!("hermes unlock {safe_vm_id}"));
    let agent_cmd = hermes_cmd(ctx, "compute seal agent");
    ctx.note(&format!(
        "sealed (`key_mode: customer`) boots wait for customer disk-key release: run `{unlock_cmd}` \
         to unlock first boot, or keep `{agent_cmd}` running across boots and reboots"
    ));
}

fn hermes_launch_error(error: Error) -> Error {
    let s3_detail = if error.http_status() == Some(409)
        && let Some(details) = error.details()
        && let slug = details
            .get("error")
            .or_else(|| details.get("code"))
            .and_then(Value::as_str)
        && slug == Some("hermes-s3-required")
    {
        Some(
            details
                .get("detail")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|d| format!("{}; {}", error.message(), phrase::quote(d))),
        )
    } else {
        None
    };
    if let Some(msg_opt) = s3_detail {
        let reworded = match msg_opt {
            Some(msg) => error.with_message(msg),
            None => error,
        };
        return reworded.with_hint(
            "run `hippius s3 tokens create --kind master --secret-file s3.secret --yes` first to \
             enable Hermes encrypted backup storage, then run the launch again",
        );
    }
    balance_hint(error)
}

fn launch_interrupted(ctx: &Context<'_>) -> Error {
    let list_cmd = hermes_cmd(ctx, "hermes list");
    let rotate_cmd = hermes_cmd(
        ctx,
        "hermes rotate-password <vm_id> --secret-file <path> --yes",
    );
    let delete_cmd = hermes_cmd(ctx, "hermes delete <vm_id> --yes");
    Error::new(
        Failure::Unavailable,
        "the run was interrupted after the Hermes launch was sent and before its answer came, so \
         an instance may have been created and billed before its dashboard credential could be \
         saved",
    )
    .with_side_effects(SideEffects::Partial)
    .with_hint(format!(
        "run `{list_cmd}` to check whether an instance was created, then `{rotate_cmd}` to issue \
         a fresh credential or `{delete_cmd}` to delete it"
    ))
}

fn wait_interrupted(
    ctx: &Context<'_>,
    printed_doc: &Value,
    secret_file: Option<&Path>,
    saved: bool,
) -> Error {
    let safe_id = safe_doc_vm_id(printed_doc);
    let named = safe_id.map_or_else(
        || "a Hermes instance".to_owned(),
        |id| format!("the Hermes instance `{id}`"),
    );
    let id_or_placeholder = safe_id.unwrap_or("<vm_id>");
    let cred_note = match (saved, secret_file) {
        (true, Some(path)) => format!(
            "its credential was already saved to {}",
            phrase::quote(path.display())
        ),
        _ => "its launch document is on stdout".to_owned(),
    };
    let info_cmd = hermes_cmd(ctx, &format!("hermes info {id_or_placeholder}"));
    let delete_cmd = hermes_cmd(ctx, &format!("hermes delete {id_or_placeholder} --yes"));
    Error::new(
        Failure::PartialFailure,
        format!(
            "the wait for {named} was interrupted before `running`, and {cred_note}; the instance \
             keeps booting and is billed until deleted"
        ),
    )
    .with_hint(format!(
        "run `{info_cmd}` to check its status, or `{delete_cmd}` to delete it"
    ))
    .after_write(printed_doc.clone())
}

fn rotate_interrupted(ctx: &Context<'_>, vm_id: &VmId) -> Error {
    let vm_arg = as_argument(vm_id.as_str(), VmId::parse).unwrap_or("<vm_id>");
    let rotate_cmd = hermes_cmd(
        ctx,
        &format!("hermes rotate-password {vm_arg} --secret-file <path> --yes"),
    );
    Error::new(
        Failure::Unavailable,
        format!(
            "the run was interrupted after the password rotation for Hermes instance `{vm_id}` \
             was sent and before its answer came, so the previous credential may no longer work"
        ),
    )
    .with_side_effects(SideEffects::Partial)
    .with_hint(format!(
        "run `{rotate_cmd}` to issue and save a fresh credential"
    ))
}

/// Preserves `session_token_file`, `dashboard_password_file`, `session_token`, and
/// `dashboard_password` from the `201` launch document when a later poll answer overwrites fields.
fn merge_polled_into_launch_doc(mut base: Value, polled: Value) -> Value {
    let (Some(dst), Value::Object(src)) = (base.as_object_mut(), polled) else {
        return base;
    };
    for (k, v) in src {
        if matches!(
            k.as_str(),
            "session_token"
                | "dashboard_password"
                | "session_token_file"
                | "dashboard_password_file"
        ) {
            continue;
        }
        dst.insert(k, v);
    }
    base
}

fn finish_launch_wait(
    ctx: &Context<'_>,
    client: &Client,
    args: &HermesLaunch,
    printed_doc: Value,
    (ovmf_override, timeout): (Option<&[u8]>, Duration),
) -> Result<Printed> {
    let (current_doc, remaining) = if args.sealed && args.guardian_endpoint.is_none() {
        let vault =
            match crate::commands::compute::seal::unlock_local_vault(ctx, args.passphrase_stdin) {
                Ok(v) => v,
                Err(err) => {
                    let hint_id = safe_doc_vm_id(&printed_doc).unwrap_or("<vm_id>");
                    return Err(err
                        .with_hint(format!(
                            "the sealed Hermes instance was launched; run `hippius hermes unlock \
                             {hint_id}` or `hippius compute seal agent` to unlock its first boot"
                        ))
                        .after_write(printed_doc));
                }
            };
        match crate::commands::compute::seal::auto_unlock_sealed_hermes_first_boot(
            ctx,
            client,
            printed_doc.clone(),
            (&vault, ovmf_override),
            timeout,
        ) {
            Ok((after_unlock, rem)) => {
                (merge_polled_into_launch_doc(printed_doc, after_unlock), rem)
            }
            Err(err) => {
                let base_copy = printed_doc;
                return Err(err.with_stdout_edited(|out| {
                    let latest = std::mem::take(out);
                    *out = merge_polled_into_launch_doc(base_copy, latest);
                }));
            }
        }
    } else {
        (printed_doc, timeout)
    };
    wait_for_hermes_running(ctx, client, current_doc, remaining)
}

struct HermesLaunchWait {
    base_doc: Value,
    vm_id: String,
    hint: String,
    timeout: Duration,
}

impl HermesLaunchWait {
    fn status(&self) -> &str {
        self.base_doc
            .get("status")
            .and_then(Value::as_str)
            .or_else(|| self.base_doc.get("state").and_then(Value::as_str))
            .unwrap_or("provisioning")
    }
}

impl Wait for HermesLaunchWait {
    type Output = Printed;

    fn next(&mut self) -> Turn<Printed> {
        let st = self.status();
        let boot_stalled = self
            .base_doc
            .get("boot_stalled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        match st {
            "running" => Turn::Stop(Ok(Printed::Document(std::mem::take(&mut self.base_doc)))),
            "failed" if !boot_stalled => Turn::Stop(Err(Error::new(
                Failure::PartialFailure,
                format!(
                    "the Hermes instance `{}` reached `failed` instead of `running`",
                    self.vm_id
                ),
            )
            .with_hint(&self.hint)
            .after_write(std::mem::take(&mut self.base_doc)))),
            "decommissioning" | "decommissioned" => Turn::Stop(Err(Error::new(
                Failure::PartialFailure,
                format!(
                    "the Hermes instance `{}` reached `{st}` instead of `running`",
                    self.vm_id
                ),
            )
            .with_hint(&self.hint)
            .after_write(std::mem::take(&mut self.base_doc)))),
            _ => Turn::Poll,
        }
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        let base = std::mem::take(&mut self.base_doc);
        self.base_doc = merge_polled_into_launch_doc(base, answer);
        Ok(())
    }

    fn timed_out(mut self) -> Result<Printed> {
        let after = phrase::count(self.timeout.as_secs(), "second");
        Err(Error::new(
            Failure::Timeout,
            format!(
                "the Hermes instance `{}` was not `running` after {after}",
                self.vm_id
            ),
        )
        .with_hint(&self.hint)
        .after_write(std::mem::take(&mut self.base_doc)))
    }

    fn failed(mut self, error: Error) -> Error {
        error
            .with_hint(&self.hint)
            .after_write(std::mem::take(&mut self.base_doc))
    }
}

fn wait_for_hermes_running(
    ctx: &Context<'_>,
    client: &Client,
    launched_doc: Value,
    timeout: Duration,
) -> Result<Printed> {
    let Some(vm_id) = view_of::<HermesInstanceView>(&launched_doc)
        .vm_id
        .filter(|id| VmId::parse(id).is_ok())
    else {
        return Ok(Printed::Document(launched_doc));
    };
    let safe_id = as_argument(&vm_id, VmId::parse).unwrap_or("<vm_id>");
    let info_cmd = hermes_cmd(ctx, &format!("hermes info {safe_id}"));
    let hint = format!("run `{info_cmd}` to see where the instance stands");
    let already_running = launched_doc
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| launched_doc.get("state").and_then(Value::as_str))
        == Some("running");
    if !already_running {
        ctx.note(&format!(
            "waiting for Hermes instance `{vm_id}` to reach `running`"
        ));
    }
    let poll_req = Request::to(&hermes::INSTANCE, [&vm_id])
        .about(format!("poll the Hermes instance `{vm_id}`"))
        .listed_by(HERMES_LIST_COMMAND);
    let schedule = Schedule {
        first: HERMES_POLL_INTERVAL,
        interval: HERMES_POLL_INTERVAL,
        deadline: Instant::now() + timeout,
    };
    poll_until(
        ctx,
        client,
        &poll_req,
        schedule,
        HermesLaunchWait {
            base_doc: launched_doc,
            vm_id,
            hint,
            timeout,
        },
    )
}

fn resolve_launch_guardian_pubkey(
    ctx: &Context<'_>,
    args: &HermesLaunch,
) -> Result<Option<String>> {
    if !args.sealed {
        return Ok(None);
    }
    if let Some(explicit) = args.guardian_pubkey.as_ref() {
        return Ok(Some(explicit.clone()));
    }
    match crate::commands::compute::seal::load_vault_pubkey_for_launch() {
        Ok(pk) => Ok(Some(pk)),
        Err(_) if ctx.dry_run() => Ok(Some(
            "<the guardian_pubkey of the local seal vault>".to_owned(),
        )),
        Err(err) => Err(err),
    }
}

fn build_launch_request(args: &HermesLaunch, guardian_pk: Option<&str>) -> Request {
    let body = HermesCreateBody {
        name: args.name.as_deref(),
        flavor: &args.size,
        region: args.region.as_deref(),
        default_model: &args.model,
        key_mode: args.sealed.then_some("customer"),
        guardian_pubkey: guardian_pk,
        guardian_endpoint: args.guardian_endpoint.as_deref(),
        monthly_cap_micros: args.monthly_cap,
        routine_daily_cap_micros: args.daily_cap,
        backup_schedule_seconds: args.backup_every.seconds(),
        restore_from_snapshot_id: args.restore_from.as_deref(),
        dashboard_username: args.username.as_deref(),
    };
    let named = args
        .name
        .as_deref()
        .map_or_else(String::new, |n| format!(" {}", phrase::quote(n)));
    Request::to(&hermes::INSTANCE_CREATE, [])
        .json(&body)
        .about(format!(
            "launch a `{}` Hermes instance{named} on model `{}` (backups: `{}`)",
            args.size,
            args.model,
            args.backup_every.code(),
        ))
}

fn is_hermes_one_time_secret(key: &str) -> bool {
    matches!(key, "dashboard_password" | "session_token")
}

fn strip_empty_one_time_secrets(mut answer: Value) -> Value {
    if let Value::Object(ref mut fields) = answer {
        for key in ["dashboard_password", "session_token"] {
            if fields.get(key).and_then(Value::as_str) == Some("") {
                fields.shift_remove(key);
            }
        }
    }
    answer
}

/// Moves `session_token` / `dashboard_password` into `secret_file` when provided, and emits
/// helpful text-mode notes showing `vm_id`, `model`, `status`, optional `public_url`, one-time
/// credential notice, and the exact `hippius hermes tunnel <vm_id>` command to connect.
fn finalize_password_document(
    ctx: &Context<'_>,
    answer: Value,
    secret_file: Option<&Path>,
    is_launch: bool,
) -> Result<(Value, bool)> {
    let view: HermesInstanceView = view_of(&answer);
    let secret_entry = view.one_time_secret_entry();
    let (doc, saved) = match secret_file {
        Some(path) => {
            let cleaned = strip_empty_one_time_secrets(answer);
            save_secret(path, cleaned, &is_hermes_one_time_secret)?
        }
        None => (answer, false),
    };

    let safe_vm_id = view
        .vm_id
        .as_deref()
        .and_then(|id| as_argument(id, VmId::parse))
        .unwrap_or("<vm_id>");
    let model = view
        .default_model
        .as_deref()
        .or(view.model.as_deref())
        .unwrap_or(DEFAULT_HERMES_MODEL);
    let status = view
        .status
        .as_deref()
        .or(view.state.as_deref())
        .unwrap_or("provisioning");
    if is_launch {
        let mut created =
            format!("created Hermes instance `{safe_vm_id}` (status `{status}`, model `{model}`)");
        if let Some(url) = view.non_empty_public_url() {
            created.push_str(&format!(", public URL {}", phrase::quote(url)));
        }
        ctx.note(&created);
    }
    if let Some((label, _)) = secret_entry {
        if saved && let Some(path) = secret_file {
            ctx.note(&format!(
                "saved `{label}` to {} (mode `0600`; shown once by the API and reusable across \
                 sessions until rotated)",
                phrase::quote(path.display())
            ));
        } else {
            ctx.note(&format!(
                "save `{label}` from the output now; it is shown once by the API, is reusable \
                 across sessions, and can be rotated later with `hippius hermes rotate-password`"
            ));
        }
    }
    if is_launch && let Some(tunnel_cmd) = ctx.next_command(&format!("hermes tunnel {safe_vm_id}"))
    {
        ctx.note(&format!(
            "connect Hermes Desktop App or a local browser to `http://127.0.0.1:9119` by running \
             `{tunnel_cmd}`"
        ));
    }
    Ok((doc, saved))
}

/// `GET /api/hermes/instances/<vm_id>/`
fn info(ctx: &Context<'_>, client: &Client, vm_id: &VmId) -> Result<Printed> {
    let request = Request::to(&hermes::INSTANCE, [vm_id])
        .about(format!("get the Hermes instance `{vm_id}`"))
        .listed_by(HERMES_LIST_COMMAND);
    print_with(ctx, client, &request, Gate::Open, |response| {
        let doc = response.document()?;
        note_instance_summary(ctx, vm_id, &doc);
        Ok(doc)
    })
}

fn note_instance_summary(ctx: &Context<'_>, vm_id: &VmId, doc: &Value) {
    let view: HermesInstanceView = view_of(doc);
    let status = view
        .status
        .as_deref()
        .or(view.state.as_deref())
        .unwrap_or("unknown");
    let model = view
        .default_model
        .as_deref()
        .or(view.model.as_deref())
        .unwrap_or("unknown");
    let bucket = view
        .backup_bucket_name
        .as_deref()
        .or(view.backup_bucket.as_deref())
        .unwrap_or("none");
    let redactions = view
        .secret_stripping
        .as_ref()
        .and_then(|s| s.redactions_total)
        .or(view.redactions_total)
        .unwrap_or(0);
    let att_label = match view.attestation.as_ref() {
        Some(att) if att.verified == Some(true) => {
            let prod = att.product.as_deref().unwrap_or("SEV-SNP");
            format!("verified ({prod})")
        }
        Some(att) => att.status.as_deref().unwrap_or("pending").to_owned(),
        None => "pending".to_owned(),
    };
    let mut summary = format!(
        "instance `{vm_id}`: status `{status}`, SEV-SNP `{att_label}` (backend-reported), model \
         `{model}`, backup bucket `{bucket}`, secrets redacted `{redactions}`"
    );
    if let Some(url) = view.non_empty_public_url() {
        summary.push_str(&format!(", public URL {}", phrase::quote(url)));
    }
    ctx.note(&summary);
}

/// `POST /api/hermes/instances/<vm_id>/power/` `{"action": "start" | "stop" | "reboot"}`
fn power(
    ctx: &Context<'_>,
    client: &Client,
    vm_id: &VmId,
    action: &str,
    gate: Gate<'_>,
) -> Result<Printed> {
    let request = Request::to(&hermes::INSTANCE_POWER, [vm_id])
        .json(&HermesPowerBody { action })
        .about(format!("{action} the Hermes instance `{vm_id}`"))
        .listed_by(HERMES_LIST_COMMAND);
    print_body_or(
        ctx,
        client,
        &request,
        gate,
        json!({ "vm_id": vm_id.as_str(), "action": action }),
    )
}

/// `DELETE /api/hermes/instances/<vm_id>/`
fn delete_instance(ctx: &Context<'_>, client: &Client, vm_id: &VmId) -> Result<Printed> {
    let request = Request::to(&hermes::INSTANCE_DELETE, [vm_id])
        .about(format!("delete the Hermes instance `{vm_id}`"))
        .listed_by(HERMES_LIST_COMMAND);
    let gate = Gate::Confirm {
        consequence: Some(
            "the VM stops and its instance S3 sub-token is revoked, while encrypted S3 snapshots \
             remain available for `hippius hermes backup list` and `--restore-from`",
        ),
    };
    let printed = print_body_or(
        ctx,
        client,
        &request,
        gate,
        json!({ "vm_id": vm_id.as_str(), "deleted": true }),
    )?;
    if !ctx.dry_run() {
        ctx.note(
            "encrypted S3 snapshots remain available in `hippius hermes backup list` for \
             `hippius hermes launch --restore-from <snapshot_id>`",
        );
    }
    Ok(printed)
}

/// `PATCH /api/hermes/instances/<vm_id>/` `{"default_model": "<model_id>"}`
fn set_model(ctx: &Context<'_>, client: &Client, args: &HermesSetModel) -> Result<Printed> {
    let vm_id = &args.vm.vm_id;
    let body = HermesUpdateBody {
        default_model: Some(&args.model_id),
        rotate_dashboard_password: false,
    };
    let request = Request::to(&hermes::INSTANCE_UPDATE, [vm_id])
        .json(&body)
        .about(format!(
            "set the default SayGM model of Hermes instance `{vm_id}` to `{}`",
            args.model_id
        ))
        .listed_by(HERMES_LIST_COMMAND);
    print_body(ctx, client, &request, Gate::Open)
}

/// `PATCH /api/hermes/instances/<vm_id>/` `{"rotate_dashboard_password": true}`
fn rotate_password(
    ctx: &Context<'_>,
    client: &Client,
    args: &HermesRotatePassword,
) -> Result<Printed> {
    let secret_file = args.secret.path.as_deref();
    require_reveal_or_file(ctx, args.secret.reveal, secret_file.is_some())?;
    let vm_id = &args.vm.vm_id;
    let body = HermesUpdateBody {
        default_model: None,
        rotate_dashboard_password: true,
    };
    let request = Request::to(&hermes::INSTANCE_UPDATE, [vm_id])
        .json(&body)
        .about(format!(
            "rotate the dashboard session token of Hermes instance `{vm_id}`"
        ))
        .listed_by(HERMES_LIST_COMMAND);
    let consequence = format!(
        "the previous dashboard session token stops working, and {}",
        shown_once("the new dashboard session token", secret_file)
    );
    let checked = match ctx.check_write(client, &WritePlan::new(&[], &request))? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let confirmed = ctx.confirm_write(checked, &request.action(), Some(&consequence))?;
    let _sent = crate::interrupt::report_on_signal(ctx.mode(), rotate_interrupted(ctx, vm_id));
    let response = ctx.send_confirmed(client, &request, &confirmed)?;
    let (doc, _) = finalize_password_document(ctx, response.document()?, secret_file, false)?;
    Ok(Printed::Document(doc))
}

/// `GET /api/hermes/usage/[?vm_id=<id>&days=<window>]`
fn usage(ctx: &Context<'_>, client: &Client, args: &HermesUsage) -> Result<Printed> {
    let days_str = args.window.to_string();
    let request = with_query(
        Request::to(&hermes::USAGE, []).about("get Hermes SayGM inference usage"),
        &[
            ("vm_id", args.id.as_ref().map(VmId::as_str)),
            ("days", Some(days_str.as_str())),
        ],
    );
    print_with(ctx, client, &request, Gate::Open, |response| {
        let doc = response.document()?;
        note_usage_summary(ctx, &doc);
        Ok(doc)
    })
}

fn note_usage_summary(ctx: &Context<'_>, doc: &Value) {
    let view: HermesUsageView = view_of(doc);
    let today_usd = view
        .today_usd
        .unwrap_or_else(|| format_micros_as_usd(view.today_micros.unwrap_or(0)));
    let month_usd = view
        .month_usd
        .unwrap_or_else(|| format_micros_as_usd(view.month_micros.unwrap_or(0)));
    let in_tok = view
        .totals
        .as_ref()
        .and_then(|t| t.input_tokens)
        .or(view.input_tokens)
        .unwrap_or(0);
    let out_tok = view
        .totals
        .as_ref()
        .and_then(|t| t.output_tokens)
        .or(view.output_tokens)
        .unwrap_or(0);
    let monthly_cap =
        format_optional_cap_usd(view.limits.as_ref().and_then(|l| l.monthly_cap_micros));
    let daily_cap = format_optional_cap_usd(
        view.limits
            .as_ref()
            .and_then(|l| l.routine_daily_cap_micros.or(l.daily_cap_micros)),
    );
    let models_count = view.by_model.as_ref().map_or(0, Vec::len);
    ctx.note(&format!(
        "inference spend: today `${today_usd}` (daily cap `{daily_cap}`), month `${month_usd}` \
         (monthly cap `{monthly_cap}`), tokens `{in_tok}` in / `{out_tok}` out across \
         `{models_count}` models"
    ));
}

fn format_optional_cap_usd(cap_micros: Option<u64>) -> String {
    match cap_micros {
        Some(m) => format!("${}", format_micros_as_usd(m)),
        None => "default".to_owned(),
    }
}

const fn resolve_effective_cap(change: Option<HermesUsdCap>, current: Option<u64>) -> Option<u64> {
    match change {
        None => current,
        Some(HermesUsdCap::Clear) => None,
        Some(HermesUsdCap::Micros(m)) => Some(m),
    }
}

fn validate_effective_caps(args: &HermesCaps, current: &HermesUsageLimitsView) -> Result<()> {
    let cur_daily = current
        .routine_daily_cap_micros
        .or(current.daily_cap_micros);
    let eff_monthly = resolve_effective_cap(args.monthly, current.monthly_cap_micros);
    let eff_daily = resolve_effective_cap(args.daily, cur_daily);
    let (Some(monthly), Some(daily)) = (eff_monthly, eff_daily) else {
        return Ok(());
    };
    if daily <= monthly {
        return Ok(());
    }
    let hint = if args.monthly.is_some() {
        format!(
            "pass `--daily` at most `${}` (or `--daily none`) alongside `--monthly`",
            format_micros_as_usd(monthly)
        )
    } else {
        format!(
            "pass `--monthly` at least `${}` alongside `--daily`, or lower `--daily` to at most \
             `${}`",
            format_micros_as_usd(daily),
            format_micros_as_usd(monthly)
        )
    };
    Err(Error::new(
        Failure::Conflict,
        format!(
            "the effective daily spend cap (`${}`) cannot exceed the monthly spend cap (`${}`)",
            format_micros_as_usd(daily),
            format_micros_as_usd(monthly)
        ),
    )
    .with_hint(hint))
}

/// `GET /api/hermes/usage/limits/` (when no flags) or `PUT /api/hermes/usage/limits/` (reading
/// current limits first to ask confirmation whenever a cap may rise and rejecting daily > monthly).
fn caps(ctx: &Context<'_>, client: &Client, args: &HermesCaps) -> Result<Printed> {
    let read_req = Request::to(&hermes::USAGE_LIMITS, []).about("get Hermes inference spend caps");
    if args.monthly.is_none() && args.daily.is_none() {
        return print_body(ctx, client, &read_req, Gate::Open);
    }
    let arg_monthly = match args.monthly {
        Some(HermesUsdCap::Micros(m)) => Some(m),
        _ => None,
    };
    let arg_daily = match args.daily {
        Some(HermesUsdCap::Micros(d)) => Some(d),
        _ => None,
    };
    validate_daily_not_above_monthly(arg_monthly, arg_daily, "--daily", "--monthly")?;
    let body = HermesUsageLimitsBody {
        monthly_cap_micros: cap_to_change(args.monthly),
        routine_daily_cap_micros: cap_to_change(args.daily),
    };
    let write_req = Request::to(&hermes::USAGE_LIMITS_UPDATE, [])
        .json(&body)
        .about(describe_caps_action(args));
    let plan = WritePlan::new(&[&read_req], &write_req);
    read_then_write(
        ctx,
        client,
        &plan,
        || {
            let current_doc = ctx.send(client, &read_req)?.json()?;
            let current: HermesUsageLimitsView = view_of(&current_doc);
            validate_effective_caps(args, &current)?;
            if caps_may_increase(args, &current) {
                Ok(Decided::asked(
                    write_req.clone(),
                    Some(
                        "the account's Hermes instances may spend more of the balance on SayGM inference",
                    ),
                ))
            } else {
                Ok(Decided::unasked(write_req.clone()))
            }
        },
        |res| res?.document(),
    )
}

const fn cap_to_change(cap: Option<HermesUsdCap>) -> Change<u64> {
    match cap {
        None => Change::Keep,
        Some(HermesUsdCap::Clear) => Change::Clear,
        Some(HermesUsdCap::Micros(m)) => Change::Set(m),
    }
}

fn describe_caps_action(args: &HermesCaps) -> String {
    let mut parts = Vec::new();
    if let Some(m) = args.monthly {
        parts.push(format!("monthly cap to `{m}`"));
    }
    if let Some(d) = args.daily {
        parts.push(format!("daily cap to `{d}`"));
    }
    format!("set Hermes SayGM {}", parts.join(" and "))
}

const fn single_cap_may_increase(new_cap: Option<HermesUsdCap>, current: Option<u64>) -> bool {
    match (new_cap, current) {
        (None, _) | (Some(HermesUsdCap::Clear), None) => false,
        (Some(HermesUsdCap::Clear), Some(_)) | (Some(HermesUsdCap::Micros(_)), None) => true,
        (Some(HermesUsdCap::Micros(next)), Some(prev)) => next > prev,
    }
}

fn caps_may_increase(args: &HermesCaps, current: &HermesUsageLimitsView) -> bool {
    let cur_daily = current
        .routine_daily_cap_micros
        .or(current.daily_cap_micros);
    single_cap_may_increase(args.monthly, current.monthly_cap_micros)
        || single_cap_may_increase(args.daily, cur_daily)
}

/// `hippius hermes backup list [<vm_id>]` and `hippius hermes backup create <vm_id>`
fn backup(ctx: &Context<'_>, client: &Client, sub: &HermesBackup) -> Result<Printed> {
    match sub {
        HermesBackup::List(HermesBackupList { vm_id: Some(vm_id) }) => {
            let request = Request::to(&hermes::INSTANCE_BACKUPS, [vm_id])
                .about(format!(
                    "list encrypted S3 snapshots of Hermes instance `{vm_id}`"
                ))
                .listed_by(HERMES_LIST_COMMAND);
            print_list_with(ctx, client, &request, |response| {
                keyed_list(response.json()?, &request, "snapshots")
            })
        }
        HermesBackup::List(HermesBackupList { vm_id: None }) => {
            let request = Request::to(&hermes::BACKUPS, [])
                .about("list encrypted S3 snapshots across all Hermes instances");
            print_list_with(ctx, client, &request, |response| {
                keyed_list(response.json()?, &request, "snapshots")
            })
        }
        HermesBackup::Create(HermesTarget { vm_id }) => {
            let request = Request::to(&hermes::INSTANCE_BACKUP_CREATE, [vm_id])
                .json(&EmptyBody {})
                .about(format!(
                    "create an encrypted S3 snapshot of Hermes instance `{vm_id}`"
                ))
                .listed_by(HERMES_LIST_COMMAND);
            print_body(
                ctx,
                client,
                &request,
                Gate::Confirm {
                    consequence: Some(
                        "snapshot objects stored in S3 count toward S3 storage usage",
                    ),
                },
            )
        }
        HermesBackup::Delete(HermesBackupDelete { snapshot_id }) => {
            let request = Request::to(&hermes::BACKUP_DELETE, [snapshot_id])
                .about(format!(
                    "delete the encrypted Hermes S3 snapshot `{snapshot_id}`"
                ))
                .listed_by("hippius hermes backup list");
            print_body_or(
                ctx,
                client,
                &request,
                Gate::Confirm {
                    consequence: Some(
                        "the encrypted S3 snapshot and its stored backup objects are permanently \
                         deleted and can no longer be restored",
                    ),
                },
                json!({ "snapshot_id": snapshot_id, "deleted": true }),
            )
        }
    }
}

/// `POST /api/hermes/instances/<vm_id>/restore/` `{"snapshot_id": "..."}`
fn restore(ctx: &Context<'_>, client: &Client, args: &HermesRestore) -> Result<Printed> {
    let vm_id = &args.vm.vm_id;
    let request = Request::to(&hermes::INSTANCE_RESTORE, [vm_id])
        .json(&HermesRestoreBody {
            snapshot_id: &args.snapshot_id,
        })
        .about(format!(
            "restore Hermes instance `{vm_id}` from snapshot `{}`",
            args.snapshot_id
        ))
        .listed_by(HERMES_LIST_COMMAND);
    print_body(
        ctx,
        client,
        &request,
        Gate::Confirm {
            consequence: Some(
                "current workspace state inside the Hermes instance is overwritten by the snapshot",
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    use hippius::Code;

    use super::*;

    #[test]
    fn caps_increase_detection_only_prompts_when_raising_or_clearing_active_cap() {
        let current = HermesUsageLimitsView {
            monthly_cap_micros: Some(50_000_000),
            routine_daily_cap_micros: Some(15_000_000),
            daily_cap_micros: None,
        };
        // Lowering or keeping equal does not prompt
        assert!(!caps_may_increase(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Micros(40_000_000)),
                daily: Some(HermesUsdCap::Micros(15_000_000)),
            },
            &current
        ));
        // Raising either cap prompts
        assert!(caps_may_increase(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Micros(60_000_000)),
                daily: None,
            },
            &current
        ));
        assert!(caps_may_increase(
            &HermesCaps {
                monthly: None,
                daily: Some(HermesUsdCap::Micros(20_000_000)),
            },
            &current
        ));
        // Clearing an active cap prompts; clearing an already-null cap does not
        assert!(caps_may_increase(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Clear),
                daily: None,
            },
            &current
        ));
        let unset = HermesUsageLimitsView::default();
        assert!(matches!(cap_to_change(None), Change::Keep));
        assert!(!caps_may_increase(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Clear),
                daily: None,
            },
            &unset
        ));
        assert!(caps_may_increase(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Micros(10_000_000)),
                daily: None,
            },
            &unset
        ));
        assert_eq!(
            strip_empty_one_time_secrets(json!({
                "session_token": "",
                "dashboard_password": "legacy-secret",
            })),
            json!({ "dashboard_password": "legacy-secret" })
        );
        assert_eq!(strip_empty_one_time_secrets(Value::Null), Value::Null);
    }

    #[test]
    fn cap_consistency_and_s3_hint_helpers_cover_all_branches() {
        // Daily > monthly local validation
        assert!(
            validate_daily_not_above_monthly(
                Some(10_000_000),
                Some(10_000_000),
                "--daily",
                "--monthly"
            )
            .is_ok()
        );
        let gt_err = validate_daily_not_above_monthly(
            Some(1_000_000),
            Some(5_000_000),
            "--daily",
            "--monthly",
        )
        .unwrap_err();
        assert_eq!(gt_err.code(), Code::Usage);
        assert!(gt_err.message().contains("cannot exceed"));

        // Effective caps validation against fetched current limits
        let cur = HermesUsageLimitsView {
            monthly_cap_micros: Some(10_000_000),
            routine_daily_cap_micros: Some(4_000_000),
            daily_cap_micros: None,
        };
        assert!(
            validate_effective_caps(
                &HermesCaps {
                    monthly: None,
                    daily: Some(HermesUsdCap::Micros(8_000_000)),
                },
                &cur,
            )
            .is_ok()
        );
        let daily_over_cur = validate_effective_caps(
            &HermesCaps {
                monthly: None,
                daily: Some(HermesUsdCap::Micros(20_000_000)),
            },
            &cur,
        )
        .unwrap_err();
        assert_eq!(daily_over_cur.code(), Code::Conflict);
        assert!(daily_over_cur.hint().unwrap().contains("--monthly"));

        let monthly_under_cur = validate_effective_caps(
            &HermesCaps {
                monthly: Some(HermesUsdCap::Micros(2_000_000)),
                daily: None,
            },
            &cur,
        )
        .unwrap_err();
        assert_eq!(monthly_under_cur.code(), Code::Conflict);
        assert!(monthly_under_cur.hint().unwrap().contains("--daily"));

        assert!(
            validate_effective_caps(
                &HermesCaps {
                    monthly: Some(HermesUsdCap::Clear),
                    daily: Some(HermesUsdCap::Micros(20_000_000)),
                },
                &cur,
            )
            .is_ok()
        );

        // hermes-s3-required 409 error enrichment + fallback to balance_hint
        let s3_err = hermes_launch_error(
            Error::read_failed(Some(409), "cannot launch").with_details(json!({
                "error": "hermes-s3-required",
                "detail": "Enable Object Storage first."
            })),
        );
        assert!(
            s3_err
                .hint()
                .unwrap()
                .contains("hippius s3 tokens create --kind master")
        );
        assert!(s3_err.message().contains("Enable Object Storage first."));

        let s3_no_detail = hermes_launch_error(
            Error::read_failed(Some(409), "cannot launch")
                .with_details(json!({"code": "hermes-s3-required"})),
        );
        assert!(
            s3_no_detail
                .hint()
                .unwrap()
                .contains("hippius s3 tokens create --kind master")
        );
        let pay_err = hermes_launch_error(Error::new(Failure::PaymentRequired, "low"));
        assert!(pay_err.hint().unwrap().contains("hippius billing summary"));
    }

    #[test]
    fn models_cache_write_interrupt_and_wait_helpers_cover_all_branches() {
        use clap::Parser as _;

        // Model cache_write_usd_per_1m normalization + text notes + interrupt builders + wait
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
        let mut non_items = json!({});
        normalize_and_note_models(&ctx, &mut non_items);
        let mut env = json!({
            "items": [
                "not-an-object",
                {
                    "id": "claude-sonnet-5-5",
                    "input_usd_per_1m": "2.10",
                    "output_usd_per_1m": 10.5,
                    "cache_read_usd_per_1m": null,
                    "pricing": { "cache_creation_usd_per_1m": "2.625" }
                },
                {
                    "model": "claude-haiku-5-5",
                    "cache_write_usd_per_1m": "1.00",
                    "cache_read_usd_per_1m": "0.08"
                }
            ]
        });
        normalize_and_note_models(&ctx, &mut env);
        assert_eq!(env["items"][1]["cache_write_usd_per_1m"], "2.625");

        let cli_space_prof = crate::cli::Cli::try_parse_from([
            "hippius",
            "--profile",
            "café",
            "--output",
            "text",
            "version",
        ])
        .unwrap();
        let ctx_space_prof = Context::new(
            &cli_space_prof.global,
            &term,
            crate::output::Mode::Text,
            &[],
            crate::spec::Asks::Never,
        );
        assert_eq!(
            hermes_cmd(&ctx_space_prof, "hermes list"),
            "hippius hermes list"
        );

        let li = launch_interrupted(&ctx);
        assert_eq!(li.code(), Code::Unavailable);
        assert!(li.hint().unwrap().contains("rotate-password"));

        let wi_saved = wait_interrupted(
            &ctx,
            &json!({"vm_id": "vm-1", "session_token_file": "/tmp/s"}),
            Some(Path::new("/tmp/s")),
            true,
        );
        assert_eq!(wi_saved.code(), Code::PartialFailure);
        assert!(wi_saved.message().contains("/tmp/s"));
        let wi_no_id = wait_interrupted(&ctx, &json!({}), None, false);
        assert!(wi_no_id.message().contains("stdout"));

        let ri = rotate_interrupted(&ctx, &VmId::parse("vm-1").unwrap());
        assert_eq!(ri.code(), Code::Unavailable);
    }

    #[test]
    fn merge_polled_and_hermes_launch_wait_cover_all_transitions() {
        let merged = merge_polled_into_launch_doc(
            json!({"vm_id": "vm-1", "state": "provisioning", "session_token_file": "/tmp/s"}),
            json!({"vm_id": "vm-1", "state": "running", "session_token": null, "public_url": "https://x"}),
        );
        assert_eq!(merged["state"], "running");
        assert_eq!(merged["session_token_file"], "/tmp/s");
        assert!(merged.get("session_token").is_none());
        assert_eq!(
            merge_polled_into_launch_doc(json!({"vm_id": "vm-1"}), Value::Null),
            json!({"vm_id": "vm-1"})
        );

        // HermesLaunchWait state transitions
        let mut w_fail = HermesLaunchWait {
            base_doc: json!({"vm_id": "vm-1", "state": "failed"}),
            vm_id: "vm-1".into(),
            hint: "h".into(),
            timeout: Duration::from_secs(5),
        };
        assert!(matches!(w_fail.next(), Turn::Stop(Err(_))));
        let mut w_decom = HermesLaunchWait {
            base_doc: json!({"vm_id": "vm-1", "state": "decommissioned"}),
            vm_id: "vm-1".into(),
            hint: "h".into(),
            timeout: Duration::from_secs(5),
        };
        assert!(matches!(w_decom.next(), Turn::Stop(Err(_))));
        let w_to = HermesLaunchWait {
            base_doc: json!({"vm_id": "vm-1", "state": "provisioning"}),
            vm_id: "vm-1".into(),
            hint: "h".into(),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(w_to.timed_out().unwrap_err().code(), Code::Timeout);
        let w_err = HermesLaunchWait {
            base_doc: json!({"vm_id": "vm-1"}),
            vm_id: "vm-1".into(),
            hint: "h".into(),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(
            w_err.failed(Error::new(Failure::Unavailable, "net")).code(),
            Code::Unavailable
        );
    }
}
