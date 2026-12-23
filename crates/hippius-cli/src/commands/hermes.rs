//! `hippius hermes`: confidential All-in-One Hermes agent instances (`/api/hermes/`), `SayGM`
//! model catalog, PAYG inference usage and micro-USD spend caps, encrypted S3 snapshots and
//! restore, and the local pinned TLS 1.3 loopback tunnel (`127.0.0.1:9119` -> `hermes-gate`).

mod tunnel;

use std::path::Path;

use hippius::routes::{
    Change, EmptyBody,
    hermes::{
        self, HermesCreateBody, HermesInstanceView, HermesPowerBody, HermesRestoreBody,
        HermesUpdateBody, HermesUsageLimitsBody, HermesUsageLimitsView, HermesUsageView,
    },
};
use hippius::{Client, Error, Failure, Request, Result, phrase, view_of};
use serde_json::{Value, json};

use crate::cli::hermes::format_micros_as_usd;
use crate::cli::{
    Hermes, HermesBackup, HermesBackupList, HermesCaps, HermesLaunch, HermesRestore,
    HermesRotatePassword, HermesSetModel, HermesTarget, HermesUsage, HermesUsdCap, VmId,
    as_argument,
};
use crate::commands::compute::balance_hint;
use crate::commands::files::{save_secret, shown_once};
use crate::commands::{
    Decided, Printed, keyed_list, print_body, print_body_or, print_list_with, print_with,
    read_then_write, require_reveal_or_file, with_query,
};
use crate::context::{ConfirmedStep, Context, Gate, WritePlan};

/// Command that lists the account's Hermes instances, named in 404 hints.
pub(super) const HERMES_LIST_COMMAND: &str = "hippius hermes list";

pub(crate) fn run(ctx: &Context<'_>, command: &Hermes) -> Result<Printed> {
    match command {
        Hermes::Tunnel(args) => tunnel::run(ctx, args),
        Hermes::Models => models(ctx, &ctx.load_authed_client()?),
        Hermes::List => list_instances(ctx, &ctx.load_authed_client()?),
        Hermes::Launch(args) => launch(ctx, &ctx.load_authed_client()?, args),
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

/// `GET /api/hermes/models/` -> list envelope over `models` (or top-level array).
fn models(ctx: &Context<'_>, client: &Client) -> Result<Printed> {
    let request = Request::to(&hermes::MODELS, []).about("list Hermes SayGM inference models");
    print_list_with(ctx, client, &request, |response| {
        keyed_list(response.json()?, &request, "models")
    })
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

/// `POST /api/hermes/instances/` (atomically carrying `monthly_cap_micros` and
/// `routine_daily_cap_micros` when `--monthly-cap` or `--daily-cap` is passed).
fn launch(ctx: &Context<'_>, client: &Client, args: &HermesLaunch) -> Result<Printed> {
    if let (Some(monthly), Some(daily)) = (args.monthly_cap, args.daily_cap)
        && let Some(why) = daily_above_monthly(daily, monthly)
    {
        return Err(Error::usage(
            why,
            "pass a `--daily-cap` at or below `--monthly-cap`",
        ));
    }
    let secret_file = args.secret.path.as_deref();
    require_reveal_or_file(ctx, args.secret.reveal, secret_file.is_some())?;
    let _ovmf = crate::commands::compute::seal::load_ovmf_override(args.ovmf_file.as_deref())?;
    let guardian_pk = resolve_launch_guardian_pubkey(ctx, args)?;
    let create_req = build_launch_request(args, guardian_pk.as_deref());
    let consequence = format!(
        "the Hermes instance is billed per second until deleted, and {}",
        shown_once("its one-time dashboard password", secret_file)
    );

    let response = match ctx
        .call_confirmed(client, &create_req, Some(&consequence))
        .map_err(balance_hint)?
    {
        ConfirmedStep::DryRun(doc) => return Ok(doc.into()),
        ConfirmedStep::Sent(res, _confirmed) => res,
    };

    let answer = response.document()?;
    let (printed_doc, _saved) = finalize_password_document(ctx, answer, secret_file, true)?;
    Ok(Printed::Document(printed_doc))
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
        .unwrap_or("claude-opus-5-5");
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
                "saved the one-time `{label}` to {} (mode `0600`)",
                phrase::quote(path.display())
            ));
        } else {
            ctx.note(&format!(
                "save `{label}` from the output now; it is shown once and can be rotated \
                 later with `hippius hermes rotate-password`"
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
            "rotate the dashboard password of Hermes instance `{vm_id}`"
        ))
        .listed_by(HERMES_LIST_COMMAND);
    let consequence = format!(
        "the previous dashboard password stops working, and {}",
        shown_once("the new one-time dashboard password", secret_file)
    );
    print_with(
        ctx,
        client,
        &request,
        Gate::Confirm {
            consequence: Some(&consequence),
        },
        |response| {
            let (doc, _) =
                finalize_password_document(ctx, response.document()?, secret_file, false)?;
            Ok(doc)
        },
    )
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

/// `GET /api/hermes/usage/limits/` (when no flags) or `PUT /api/hermes/usage/limits/` (reading
/// current limits first to ask confirmation whenever a cap may rise).
fn caps(ctx: &Context<'_>, client: &Client, args: &HermesCaps) -> Result<Printed> {
    let read_req = Request::to(&hermes::USAGE_LIMITS, []).about("get Hermes inference spend caps");
    if args.monthly.is_none() && args.daily.is_none() {
        return print_body(ctx, client, &read_req, Gate::Open);
    }
    if let (Some(HermesUsdCap::Micros(monthly)), Some(HermesUsdCap::Micros(daily))) =
        (args.monthly, args.daily)
        && let Some(why) = daily_above_monthly(daily, monthly)
    {
        return Err(Error::usage(
            why,
            "pass a `--daily` at or below `--monthly`",
        ));
    }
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
            match caps_conflict(args, &current) {
                Some(CapsConflict::DailyAboveMonthly(why)) => {
                    return Err(Error::new(
                        Failure::Validation,
                        format!("cannot {}: {why}", describe_caps_action(args)),
                    )
                    .with_hint("pass a `--daily` at or below the monthly cap, or raise `--monthly` with it"));
                }
                Some(CapsConflict::CutLeavesDailyAbove(why)) => ctx.run_warning(&format!(
                    "{why}: the monthly cap stops spend first; pass a `--daily` at or below it \
                     to lower the daily cap too"
                )),
                None => {}
            }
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

/// Why a daily cap of `daily` micro-USD cannot go with a monthly cap of `monthly`, or `None`
/// when it can: a daily cap above the monthly cap could never be reached.
fn daily_above_monthly(daily: u64, monthly: u64) -> Option<String> {
    (daily > monthly).then(|| {
        format!(
            "the daily cap `${}` is above the monthly cap `${}`, so it could never be reached",
            format_micros_as_usd(daily),
            format_micros_as_usd(monthly)
        )
    })
}

/// A daily cap that would be above the monthly cap once `hippius hermes caps` writes, against
/// the caps stored (the flags alone are checked before anything is read).
#[derive(Debug, PartialEq, Eq)]
enum CapsConflict {
    /// `--daily` raises the daily cap above the monthly cap: refused, `validation`.
    DailyAboveMonthly(String),
    /// A cut (`--monthly` below the stored daily cap, or `--daily` lowered but still above
    /// the monthly cap) leaves the daily cap above the monthly cap: a cut goes through
    /// unasked (tenet 5), with a warning.
    CutLeavesDailyAbove(String),
}

/// The [`CapsConflict`] `args` would leave over the stored caps `current`, or `None`. A cap
/// reset to the account default, or one never set, is not compared, as its amount is unknown.
fn caps_conflict(args: &HermesCaps, current: &HermesUsageLimitsView) -> Option<CapsConflict> {
    let (monthly, daily) = caps_after_write(args, current)?;
    let why = daily_above_monthly(daily, monthly)?;
    let cur_daily = current
        .routine_daily_cap_micros
        .or(current.daily_cap_micros);
    Some(
        if matches!(args.daily, Some(HermesUsdCap::Micros(_)))
            && single_cap_may_increase(args.daily, cur_daily)
        {
            CapsConflict::DailyAboveMonthly(why)
        } else {
            CapsConflict::CutLeavesDailyAbove(why)
        },
    )
}

/// The monthly and daily caps in micro-USD that `args` leaves in place over `current`, or
/// `None` when either would be unset or reset to the account default, which is not known here.
fn caps_after_write(args: &HermesCaps, current: &HermesUsageLimitsView) -> Option<(u64, u64)> {
    let after = |new_cap: Option<HermesUsdCap>, current: Option<u64>| match new_cap {
        None => current,
        Some(HermesUsdCap::Clear) => None,
        Some(HermesUsdCap::Micros(m)) => Some(m),
    };
    let cur_daily = current
        .routine_daily_cap_micros
        .or(current.daily_cap_micros);
    Some((
        after(args.monthly, current.monthly_cap_micros)?,
        after(args.daily, cur_daily)?,
    ))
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
    fn a_daily_cap_above_the_monthly_cap_is_refused_against_the_flags_and_the_stored_caps() {
        assert_eq!(daily_above_monthly(15_000_000, 50_000_000), None);
        assert_eq!(daily_above_monthly(50_000_000, 50_000_000), None);
        assert_eq!(
            daily_above_monthly(5_000_000, 1_000_000).as_deref(),
            Some(
                "the daily cap `$5.00` is above the monthly cap `$1.00`, so it could never be \
                 reached"
            )
        );

        let caps = |monthly, daily| HermesCaps { monthly, daily };
        let stored = HermesUsageLimitsView {
            monthly_cap_micros: Some(50_000_000),
            routine_daily_cap_micros: Some(15_000_000),
            daily_cap_micros: None,
        };
        let micros = |m| Some(HermesUsdCap::Micros(m));
        // A flag replaces the stored cap it names and keeps the other.
        assert_eq!(
            caps_after_write(&caps(None, micros(60_000_000)), &stored),
            Some((50_000_000, 60_000_000))
        );
        assert_eq!(
            caps_after_write(&caps(micros(10_000_000), None), &stored),
            Some((10_000_000, 15_000_000))
        );
        // The older `daily_cap_micros` spelling counts as the stored daily cap.
        let legacy = HermesUsageLimitsView {
            routine_daily_cap_micros: None,
            daily_cap_micros: Some(15_000_000),
            ..stored
        };
        assert_eq!(
            caps_after_write(&caps(micros(10_000_000), None), &legacy),
            Some((10_000_000, 15_000_000))
        );
        // Raising the daily cap above the stored monthly cap is refused...
        assert_eq!(
            caps_conflict(&caps(None, micros(60_000_000)), &stored),
            Some(CapsConflict::DailyAboveMonthly(
                "the daily cap `$60.00` is above the monthly cap `$50.00`, so it could never be \
                 reached"
                    .to_owned()
            ))
        );
        // ...but a monthly cut below the stored daily cap, `0` (block all) included, goes
        // through with a warning, and so does a daily cap at or below the monthly cap.
        for cut in [10_000_000, 0] {
            assert!(
                matches!(
                    caps_conflict(&caps(micros(cut), None), &stored),
                    Some(CapsConflict::CutLeavesDailyAbove(_))
                ),
                "{cut}"
            );
        }
        assert_eq!(
            caps_conflict(&caps(None, micros(50_000_000)), &stored),
            None
        );
        assert_eq!(
            caps_conflict(&caps(micros(20_000_000), micros(10_000_000)), &stored),
            None
        );
        // After such a cut ($10 monthly, $15 daily), a lower daily cap still above the
        // monthly cap is a cut too, and warned; a higher one is refused.
        let after_cut = HermesUsageLimitsView {
            monthly_cap_micros: Some(10_000_000),
            ..stored
        };
        assert!(matches!(
            caps_conflict(&caps(None, micros(12_000_000)), &after_cut),
            Some(CapsConflict::CutLeavesDailyAbove(_))
        ));
        assert!(matches!(
            caps_conflict(&caps(None, micros(16_000_000)), &after_cut),
            Some(CapsConflict::DailyAboveMonthly(_))
        ));
        // A cap reset to the account default, or one never set, is not compared.
        assert_eq!(
            caps_after_write(
                &caps(Some(HermesUsdCap::Clear), micros(60_000_000)),
                &stored
            ),
            None
        );
        assert_eq!(
            caps_after_write(
                &caps(None, micros(60_000_000)),
                &HermesUsageLimitsView::default()
            ),
            None
        );
    }
}
