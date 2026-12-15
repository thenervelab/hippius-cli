//! `hippius dns`: Hippius Authoritative DNS (`hippiusdns.com`) zones, NS delegation verification,
//! public record scanning, RFC 1035 BIND zonefile import and export, offline control-plane
//! ECDSAP256SHA256 DNSSEC, query analytics, connectable Hippius targets, and resource records.

use hippius::routes::EmptyBody;
use hippius::routes::dns::{
    self, HippiusTargetBody, RecordCreateBody, RecordUpdateBody, ZoneCreateBody, ZoneDnssecBody,
    ZoneExportView, ZoneImportBody, ZoneScanBody, ZoneUpdateBody, ZoneView,
};
use hippius::{Error, Request, Result, phrase, view_of};
use serde_json::{Value, json};

use crate::cli::{
    Dns, DnsRecordCreate, DnsRecordId, DnsRecordList, DnsRecordType, DnsRecordUpdate, DnsRecords,
    DnsTargetMode, DnsTier, DnsZoneAnalytics, DnsZoneCreate, DnsZoneDnssec, DnsZoneDnssecUpdate,
    DnsZoneExport, DnsZoneId, DnsZoneImport, DnsZoneScan, DnsZoneTarget, DnsZoneUpdate, DnsZones,
};
use crate::commands::files::write_output_file;
use crate::commands::{
    Input, Printed, keyed_list, print_body, print_body_or, print_keyed_list, print_list_with,
    print_with, sent_fields, with_query,
};
use crate::context::{Context, Gate};

/// Largest RFC 1035 BIND zonefile read by `hippius dns zones import --file` (2 MiB).
const MAX_ZONEFILE_BYTES: u64 = 2 * 1024 * 1024;

const ZONES_LIST_COMMAND: &str = "hippius dns zones list";

pub(crate) fn run(ctx: &Context<'_>, command: &Dns) -> Result<Printed> {
    match command {
        // A public catalog: no token goes with it, so one for another origin does not stop it.
        Dns::Prices => print_body(
            ctx,
            &ctx.load_public_client()?,
            &Request::to(&dns::PRICES, []).about("get the Authoritative DNS prices"),
            Gate::Open,
        ),
        Dns::Targets => print_body(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&dns::TARGETS, []).about("list the connectable DNS targets"),
            Gate::Open,
        ),
        Dns::Zones(zones) => run_zones(ctx, zones),
        Dns::Records(records) => run_records(ctx, records),
    }
}

fn run_zones(ctx: &Context<'_>, command: &DnsZones) -> Result<Printed> {
    match command {
        DnsZones::List => print_keyed_list(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&dns::ZONES, []).about("list the DNS zones"),
            "zones",
        ),
        DnsZones::Get(DnsZoneTarget { zone_id }) => zone_get(ctx, zone_id),
        DnsZones::Create(args) => zone_create(ctx, args),
        DnsZones::Update(args) => zone_update(ctx, args),
        DnsZones::Delete(DnsZoneTarget { zone_id }) => zone_delete(ctx, zone_id),
        DnsZones::Verify(DnsZoneTarget { zone_id }) => zone_verify(ctx, zone_id),
        DnsZones::Scan(args) => zone_scan(ctx, args),
        DnsZones::Import(args) => zone_import(ctx, args),
        DnsZones::Export(args) => zone_export(ctx, args),
        DnsZones::Dnssec(DnsZoneDnssec::Get(DnsZoneTarget { zone_id })) => dnssec_get(ctx, zone_id),
        DnsZones::Dnssec(DnsZoneDnssec::Update(args)) => dnssec_update(ctx, args),
        DnsZones::Analytics(args) => zone_analytics(ctx, args),
    }
}

fn zone_get(ctx: &Context<'_>, zone_id: &DnsZoneId) -> Result<Printed> {
    let request = Request::to(&dns::ZONE, [zone_id])
        .about(format!("get the DNS zone `{zone_id}`"))
        .listed_by(ZONES_LIST_COMMAND);
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        Gate::Open,
        |response| {
            let doc = response.document()?;
            warn_parent_ds(ctx, &doc);
            Ok(doc)
        },
    )
}

fn zone_create(ctx: &Context<'_>, args: &DnsZoneCreate) -> Result<Printed> {
    let body = ZoneCreateBody {
        domain: &args.domain,
        auto_scan: !args.no_scan,
        tier: args.tier.code(),
    };
    let consequence = match args.tier {
        DnsTier::Pro => "it is billed hourly from the balance unless waived by an active paid WAF",
        DnsTier::Free => "it claims one of the account's free DNS zone slots",
    };
    let request = Request::to(&dns::ZONE_CREATE, [])
        .json(&body)
        .about(format!(
            "create the `{}` DNS zone `{}`",
            args.tier.code(),
            args.domain
        ));
    let gate = Gate::Confirm {
        consequence: Some(consequence),
    };
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        gate,
        |response| {
            let doc = response.document()?;
            warn_parent_ds(ctx, &doc);
            note_assigned_nameservers(ctx, &doc);
            Ok(doc)
        },
    )
}

fn zone_update(ctx: &Context<'_>, args: &DnsZoneUpdate) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let tier = args.tier.code();
    let consequence = match args.tier {
        DnsTier::Pro => {
            "switching to `pro` starts hourly billing unless waived by an active paid WAF"
        }
        DnsTier::Free => "switching to `free` applies free-tier record and TTL limits",
    };
    let request = Request::to(&dns::ZONE_UPDATE, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&ZoneUpdateBody { tier })
        .about(format!("set the DNS zone `{zone_id}` tier to `{tier}`"));
    print_body(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        Gate::Confirm {
            consequence: Some(consequence),
        },
    )
}

fn zone_delete(ctx: &Context<'_>, zone_id: &DnsZoneId) -> Result<Printed> {
    let request = Request::to(&dns::ZONE_DELETE, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .about(format!("delete the DNS zone `{zone_id}`"));
    let gate = Gate::Confirm {
        consequence: Some("its records stop being served by authoritative DNS POPs"),
    };
    let done = json!({ "zone_id": zone_id, "deleted": true });
    print_body_or(ctx, &ctx.load_authed_client()?, &request, gate, done)
}

fn zone_verify(ctx: &Context<'_>, zone_id: &DnsZoneId) -> Result<Printed> {
    let request = Request::to(&dns::ZONE_VERIFY, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&EmptyBody {})
        .about(format!("verify NS delegation for the DNS zone `{zone_id}`"));
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        Gate::Open,
        |response| {
            let doc = response.document()?;
            warn_parent_ds(ctx, &doc);
            let view: ZoneView = view_of(&doc);
            if view.state.as_deref() == Some("active") {
                ctx.note("delegation verified; the DNS zone is now `active`");
            } else {
                note_assigned_nameservers(ctx, &doc);
            }
            Ok(doc)
        },
    )
}

fn zone_scan(ctx: &Context<'_>, args: &DnsZoneScan) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let mode = if args.apply { "apply" } else { "preview" };
    let mut request = Request::to(&dns::ZONE_SCAN, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&ZoneScanBody { mode });
    let gate = if args.apply {
        request = request.about(format!(
            "scan public DNS records and create them in the DNS zone `{zone_id}`"
        ));
        Gate::Confirm {
            consequence: Some("discovered records are added to the zone"),
        }
    } else {
        request = request
            .about(format!(
                "preview public DNS records for the DNS zone `{zone_id}`"
            ))
            .changes_nothing();
        Gate::Open
    };
    print_body(ctx, &ctx.load_authed_client()?, &request, gate)
}

fn zone_import(ctx: &Context<'_>, args: &DnsZoneImport) -> Result<Printed> {
    if args.replace_existing && !args.apply {
        return Err(Error::usage(
            "`--replace-existing` requires `--apply`, since a preview writes nothing",
            "add `--apply --yes` to replace existing records, or omit `--replace-existing`",
        ));
    }
    let input = Input {
        path: &args.file,
        flag: "--file",
        what: "BIND zonefile",
    };
    let zonefile = input.read_text(MAX_ZONEFILE_BYTES)?;
    let zone_id = &args.zone.zone_id;
    let mode = if args.apply { "apply" } else { "preview" };
    let body = ZoneImportBody {
        zonefile: &zonefile,
        mode,
        replace: args.replace_existing,
    };
    let mut request = Request::to(&dns::ZONE_IMPORT, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&body);
    let gate = if args.apply {
        let action = if args.replace_existing {
            format!(
                "import {} and replace existing records in the DNS zone `{zone_id}`",
                input.name()
            )
        } else {
            format!("import {} into the DNS zone `{zone_id}`", input.name())
        };
        let consequence = if args.replace_existing {
            "existing records in the zone are replaced by the imported zonefile"
        } else {
            "parsed records from the zonefile are created in the zone"
        };
        request = request.about(action);
        Gate::Confirm {
            consequence: Some(consequence),
        }
    } else {
        request = request
            .about(format!(
                "preview importing {} into the DNS zone `{zone_id}`",
                input.name()
            ))
            .changes_nothing();
        Gate::Open
    };
    print_body(ctx, &ctx.load_authed_client()?, &request, gate)
}

fn zone_export(ctx: &Context<'_>, args: &DnsZoneExport) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let request = Request::to(&dns::ZONE_EXPORT, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .about(format!(
            "export the BIND zonefile of the DNS zone `{zone_id}`"
        ));
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        Gate::Open,
        |response| {
            let doc = response.document()?;
            let view: ZoneExportView = view_of(&doc);
            let Some(zonefile) = view.zonefile.as_deref() else {
                return Err(response.refused("the API answered without a `zonefile` string"));
            };
            if let Some(path) = args.output_file.as_deref() {
                write_output_file(path, zonefile.as_bytes())?;
                ctx.note(&format!(
                    "wrote `zonefile` to {}",
                    phrase::quote(path.display())
                ));
            }
            Ok(doc)
        },
    )
}

fn dnssec_get(ctx: &Context<'_>, zone_id: &DnsZoneId) -> Result<Printed> {
    let request = Request::to(&dns::ZONE, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .about(format!("get DNSSEC status for the DNS zone `{zone_id}`"));
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        Gate::Open,
        |response| {
            let doc = response.document()?;
            note_ds_record(ctx, &doc, None);
            Ok(doc)
        },
    )
}

fn dnssec_update(ctx: &Context<'_>, args: &DnsZoneDnssecUpdate) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let enabled = args.enable;
    let (action, consequence) = if enabled {
        (
            format!("enable DNSSEC signing on the DNS zone `{zone_id}`"),
            "publish the returned `DS` record at the domain's registrar only after enabling",
        )
    } else {
        (
            format!("disable DNSSEC signing on the DNS zone `{zone_id}`"),
            "if a `DS` record is still published at the parent registrar, DNSSEC validation will fail",
        )
    };
    let request = Request::to(&dns::ZONE_DNSSEC, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&ZoneDnssecBody { enabled })
        .about(action);
    let gate = Gate::Confirm {
        consequence: Some(consequence),
    };
    print_with(
        ctx,
        &ctx.load_authed_client()?,
        &request,
        gate,
        |response| {
            let doc = response.document()?;
            note_ds_record(ctx, &doc, Some(enabled));
            Ok(doc)
        },
    )
}

fn zone_analytics(ctx: &Context<'_>, args: &DnsZoneAnalytics) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let request = Request::to(&dns::ZONE_ANALYTICS, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .query("window", args.window.code())
        .about(format!(
            "get `{}` query analytics for the DNS zone `{zone_id}`",
            args.window.code()
        ));
    print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
}

fn run_records(ctx: &Context<'_>, command: &DnsRecords) -> Result<Printed> {
    match command {
        DnsRecords::List(args) => record_list(ctx, args),
        DnsRecords::Get { zone, record_id } => record_get(ctx, &zone.zone_id, record_id),
        DnsRecords::Create(args) => record_create(ctx, args),
        DnsRecords::Update(args) => record_update(ctx, args),
        DnsRecords::Delete { zone, record_id } => record_delete(ctx, &zone.zone_id, record_id),
    }
}

fn record_list(ctx: &Context<'_>, args: &DnsRecordList) -> Result<Printed> {
    let zone_id = &args.zone.zone_id;
    let base = Request::to(&dns::RECORDS, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .about(format!("list the DNS records of the zone `{zone_id}`"));
    let request = with_query(
        base,
        &[
            ("type", args.record_type.map(DnsRecordType::code)),
            ("q", args.query.as_deref()),
        ],
    );
    print_list_with(ctx, &ctx.load_authed_client()?, &request, |response| {
        records_envelope(response.json()?, &request)
    })
}

fn records_envelope(answer: Value, request: &Request) -> Result<Value> {
    if let Value::Object(fields) = &answer
        && !fields.contains_key("records")
        && fields.contains_key("results")
    {
        return hippius::page(answer)?.complete_envelope(request.target());
    }
    keyed_list(answer, request, "records")
}

fn record_get(ctx: &Context<'_>, zone_id: &DnsZoneId, record_id: &DnsRecordId) -> Result<Printed> {
    let request = Request::to(&dns::RECORD, [zone_id, record_id])
        .listed_by(format!("hippius dns records list {zone_id}"))
        .about(format!(
            "get the DNS record `{record_id}` of the zone `{zone_id}`"
        ));
    print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
}

fn record_create(ctx: &Context<'_>, args: &DnsRecordCreate) -> Result<Printed> {
    let target = build_hippius_target(args)?;
    if target.is_none() {
        if args.record_type.is_none() {
            return Err(Error::usage(
                "`--record-type` is required unless `--target-s3-bucket`, `--target-vm`, or \
                 `--target-app` is given",
                "pass `--record-type <TYPE>`, or link a Hippius target flag",
            ));
        }
        if args.content.is_none() {
            return Err(Error::usage(
                "`--content` is required unless `--target-s3-bucket`, `--target-vm`, or \
                 `--target-app` is given",
                "pass `--content <CONTENT>`, or link a Hippius target flag",
            ));
        }
    }
    let proxied =
        (args.proxied || args.target_mode == Some(DnsTargetMode::Proxied)).then_some(true);
    let record_type = args.record_type.map(DnsRecordType::code);
    let body = RecordCreateBody {
        record_type,
        name: &args.name,
        content: args.content.as_deref(),
        ttl: args.ttl,
        priority: args.priority,
        proxied,
        comment: args.comment.as_deref(),
        hippius_target: target,
    };
    let zone_id = &args.zone.zone_id;
    let kind_label = record_type.unwrap_or("targeted");
    let request = Request::to(&dns::RECORD_CREATE, [zone_id])
        .listed_by(ZONES_LIST_COMMAND)
        .json(&body)
        .about(format!(
            "create the `{kind_label}` DNS record `{}` in the zone `{zone_id}`",
            args.name
        ));
    print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
}

fn build_hippius_target(args: &DnsRecordCreate) -> Result<Option<HippiusTargetBody<'_>>> {
    if args.proxied
        && matches!(
            args.target_mode,
            Some(DnsTargetMode::DnsOnly | DnsTargetMode::DirectRatls)
        )
    {
        return Err(Error::usage(
            "`--proxied` conflicts with `--target-mode dns_only` and `--target-mode direct_ratls`",
            "omit `--proxied`, or pass `--target-mode proxied`",
        ));
    }
    if let Some(bucket) = &args.target_s3_bucket {
        return Ok(Some(HippiusTargetBody {
            kind: "s3_bucket",
            bucket_name: Some(bucket.as_str()),
            vm_id: None,
            mode: None,
        }));
    }
    if let Some(vm_id) = &args.target_vm {
        if args.target_mode == Some(DnsTargetMode::DirectRatls) {
            return Err(Error::usage(
                "`--target-vm` takes `--target-mode dns_only` or `proxied`, not `direct_ratls`",
                "pass `--target-mode dns_only` or `--target-mode proxied`, or use `--target-app`",
            ));
        }
        let mode = match args.target_mode {
            Some(explicit) => explicit.code(),
            None if args.proxied => "proxied",
            None => "dns_only",
        };
        return Ok(Some(HippiusTargetBody {
            kind: "compute_vm",
            bucket_name: None,
            vm_id: Some(vm_id.as_str()),
            mode: Some(mode),
        }));
    }
    if let Some(vm_id) = &args.target_app {
        if args.target_mode == Some(DnsTargetMode::DnsOnly) {
            return Err(Error::usage(
                "`--target-app` takes `--target-mode direct_ratls` or `proxied`, not `dns_only`",
                "pass `--target-mode direct_ratls` or `--target-mode proxied`, or use `--target-vm`",
            ));
        }
        let mode = match args.target_mode {
            Some(explicit) => explicit.code(),
            None if args.proxied => "proxied",
            None => "direct_ratls",
        };
        return Ok(Some(HippiusTargetBody {
            kind: "app_engine",
            bucket_name: None,
            vm_id: Some(vm_id.as_str()),
            mode: Some(mode),
        }));
    }
    if args.target_mode.is_some() {
        return Err(Error::usage(
            "`--target-mode` requires `--target-vm` or `--target-app`",
            "pass `--target-vm <VM_ID>` or `--target-app <VM_ID>` alongside `--target-mode`",
        ));
    }
    Ok(None)
}

fn record_update(ctx: &Context<'_>, args: &DnsRecordUpdate) -> Result<Printed> {
    let proxied = if args.proxied {
        Some(true)
    } else if args.no_proxied {
        Some(false)
    } else {
        None
    };
    let body = RecordUpdateBody {
        name: args.name.as_deref(),
        content: args.content.as_deref(),
        ttl: args.ttl,
        priority: args.priority,
        proxied,
        comment: args.comment.as_deref(),
    };
    if sent_fields(&body).is_empty() {
        return Err(Error::usage(
            "`hippius dns records update` was given nothing to change",
            "pass at least one field to update, such as `--content`, `--ttl`, `--proxied`, or \
             `--no-proxied`",
        ));
    }
    let zone_id = &args.zone.zone_id;
    let record_id = &args.record_id;
    let request = Request::to(&dns::RECORD_UPDATE, [zone_id, record_id])
        .listed_by(format!("hippius dns records list {zone_id}"))
        .json(&body)
        .about(format!(
            "update the DNS record `{record_id}` in the zone `{zone_id}`"
        ));
    print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
}

fn record_delete(
    ctx: &Context<'_>,
    zone_id: &DnsZoneId,
    record_id: &DnsRecordId,
) -> Result<Printed> {
    let request = Request::to(&dns::RECORD_DELETE, [zone_id, record_id])
        .listed_by(format!("hippius dns records list {zone_id}"))
        .about(format!(
            "delete the DNS record `{record_id}` from the zone `{zone_id}`"
        ));
    let gate = Gate::Confirm {
        consequence: Some("the record stops being served immediately"),
    };
    let done = json!({
        "zone_id": zone_id,
        "record_id": record_id,
        "deleted": true,
    });
    print_body_or(ctx, &ctx.load_authed_client()?, &request, gate, done)
}

fn warn_parent_ds(ctx: &Context<'_>, doc: &Value) {
    let view: ZoneView = view_of(doc);
    if let Some(warning) = view
        .delegation
        .and_then(|d| d.parent_ds_warning)
        .filter(|w| !w.trim().is_empty())
    {
        ctx.warning(&format!(
            "the parent zone publishes a `DS` record: the API says {}",
            phrase::quote(warning)
        ));
    }
}

fn note_assigned_nameservers(ctx: &Context<'_>, doc: &Value) {
    let view: ZoneView = view_of(doc);
    let Some(ns) = view.nameservers.filter(|items| !items.is_empty()) else {
        return;
    };
    let quoted: Vec<String> = ns.iter().map(phrase::quote).collect();
    let joined = phrase::join(&quoted, "and");
    let mut verify_suffix = String::new();
    if let Some(id) = view.zone_id.as_deref()
        && crate::cli::as_argument(id, DnsZoneId::parse).is_some()
        && let Some(cmd) = ctx.next_command(&format!("dns zones verify {id}"))
    {
        verify_suffix = format!("; then run `{cmd}`");
    }
    ctx.note(&format!(
        "point the domain's NS records at {joined}{verify_suffix}"
    ));
}

fn note_ds_record(ctx: &Context<'_>, doc: &Value, toggled: Option<bool>) {
    let view: ZoneView = view_of(doc);
    let dnssec = view.dnssec.unwrap_or_default();
    if dnssec.enabled == Some(true)
        && let Some(ds) = dnssec.ds_record.as_deref().filter(|s| !s.trim().is_empty())
    {
        ctx.note(&format!(
            "publish this `DS` record at the domain's registrar: {}",
            phrase::quote(ds)
        ));
    } else if toggled == Some(false) {
        ctx.note(
            "signing is disabled; remove any `DS` record at the domain's registrar so resolvers \
             do not fail validation",
        );
    }
}
