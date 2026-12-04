//! `hipc compute app-engine apps logs`: verifies RA-TLS `:9443` before signing
//! `HIPPIUS_APP_OWNER_REQ_V1` on the bound [`hippius::app_verify::KeptSession`].

use std::time::Instant;

use hippius::app_verify::{
    CertExtension, Channel, ExpectedCompose, LogsQuery, NonceSource, OwnerKey, RaTlsChannel,
    SpkiSource, VerifyInput, builtin_kernel_table, draw_nonce, fetch_ratls_evidence, grammar,
    quote, verify,
};
use hippius::routes::compute;
use hippius::{Error, Failure, Result, phrase, sha256_hex, view_of};
use serde_json::json;

use super::relay::{
    RelayConfig, RelayWarm, app_request, head_request, index_request, owner_http_error,
};
use super::verdict::require_channel_bound_app;
use super::verify::transport_err;
use super::{APPS_LIST_COMMAND, Compose, read_compose, unavailable_hint};
use crate::cli::AppLogs;
use crate::commands::Printed;
use crate::context::Context;
use crate::output::Mode;

const OWNER_KEY_FLAG: &str = "--owner-key-file";

struct PreparedLogs {
    compose: Compose,
    owner_key: OwnerKey,
    query: LogsQuery,
}

pub(super) fn logs(ctx: &Context<'_>, args: &AppLogs) -> Result<Printed> {
    logs_with(ctx, args, &RelayConfig::production()?)
}

fn prepare_logs_inputs(ctx: &Context<'_>, args: &AppLogs) -> Result<PreparedLogs> {
    let compose = read_compose(&args.compose.path)?;
    compose.warn_of_invisible_bytes(ctx);
    let owner_key = OwnerKey::load(&args.owner_key_file, OWNER_KEY_FLAG)?;
    let query = LogsQuery {
        service: args.service.clone(),
        since: args.since,
        tail: args.tail,
    };
    query.target().map_err(|why| {
        Error::usage(
            format!("invalid log query: {}", phrase::quote(&why)),
            "pass `--service` a valid compose service name and `--tail` in `1..=10000`",
        )
    })?;
    let parsed_compose = grammar::parse(compose.text.as_bytes()).map_err(|why| {
        Error::usage(
            format!(
                "{} fails App Engine grammar v1: {}",
                compose.name,
                phrase::quote(&why)
            ),
            "pass `--compose-file` the exact App Engine compose file the VM runs",
        )
    })?;
    if !parsed_compose.services.contains_key(&args.service) {
        return Err(Error::usage(
            format!(
                "{} declares no service {}",
                compose.name,
                phrase::quote(&args.service)
            ),
            "pass `--service` one of the service names under `services` in `--compose-file`",
        ));
    }
    if parsed_compose.x_hippius.logs_mode() != "owner" {
        return Err(Error::usage(
            format!(
                "{} sets `x-hippius.logs` to {}, not `owner`",
                compose.name,
                phrase::quote(parsed_compose.x_hippius.logs_mode())
            ),
            "set `x-hippius.logs: owner` and list your public key in `x-hippius.owner_keys` to fetch owner logs",
        ));
    }
    if !parsed_compose
        .x_hippius
        .owner_key_bytes()
        .contains(&owner_key.public_key_bytes())
    {
        return Err(Error::usage(
            format!(
                "the public key `{}` of `{OWNER_KEY_FLAG}` is not listed in `x-hippius.owner_keys` of {}",
                owner_key.public_key_id(),
                compose.name
            ),
            format!(
                "pass `{OWNER_KEY_FLAG}` a private key whose `ed25519:...` public key is in `x-hippius.owner_keys`"
            ),
        ));
    }
    Ok(PreparedLogs {
        compose,
        owner_key,
        query,
    })
}

pub(super) fn logs_with(ctx: &Context<'_>, args: &AppLogs, cfg: &RelayConfig) -> Result<Printed> {
    let PreparedLogs {
        compose,
        owner_key,
        query,
    } = prepare_logs_inputs(ctx, args)?;

    let client = ctx.load_authed_client()?;
    let vm_id = args.target.vm_id.as_str();
    let (app_req, idx_req, hd_req) = (app_request(vm_id), index_request(), head_request());
    if ctx.dry_run() {
        return ctx
            .dry_run_of(&client, &[&app_req, &idx_req, &hd_req])
            .map(Printed::from);
    }

    let app_doc = ctx
        .send(&client, &app_req)
        .and_then(|r| r.document())
        .map_err(unavailable_hint)?;
    let app: compute::App = view_of(&app_doc);
    let Some(ip) = app.public_ip.as_deref().filter(|s| !s.is_empty()) else {
        return Err(Error::new(
            Failure::Conflict,
            format!("the app `{vm_id}` has no `public_ip` yet"),
        )
        .with_hint(format!(
            "run `{APPS_LIST_COMMAND}` once the VM finishes booting"
        )));
    };

    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    warm.warm_latest(ctx, &client)?;

    let nonce = draw_nonce().map_err(Error::internal)?;
    let deadline = Instant::now() + ctx.request_timeout();
    let (fetch, kept) = fetch_ratls_evidence(
        ip,
        cfg.evidence_port,
        cfg.evidence_port,
        &nonce,
        quote::MAX_EVIDENCE_BYTES,
        true,
        deadline,
    )
    .map_err(|e| transport_err(&format!("connect RA-TLS `:9443` on `{vm_id}`"), &e))?;
    let mut session = kept.ok_or_else(|| Error::internal("RA-TLS session was not kept open"))?;
    let warmed = warm.warm_for_evidence(ctx, &client, cfg, &fetch.evidence)?;
    let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
    let cert_extension = match &fetch.cert_extension {
        Some(ext) => CertExtension::Value(ext),
        None => CertExtension::Absent,
    };
    let verdict = verify(&VerifyInput {
        evidence_json: &fetch.evidence,
        nonce,
        nonce_source: NonceSource::Fresh,
        channel: Channel::RaTls(RaTlsChannel {
            spki_sha256: fetch.spki_sha256,
            spki_source: SpkiSource::Handshake,
            cert_extension,
            app_port_spki_sha256: None,
            evidence_alpn: Some(fetch.evidence_alpn),
        }),
        expected_compose: ExpectedCompose::Bytes(compose.text.as_bytes()),
        manifests: &warmed.manifests,
        ovmf_images: &warmed.ovmf_images,
        fetched_vceks: &warmed.fetched_vceks,
        roots: &cfg.roots,
        kernel_table: &kernel_table,
        kernel_table_sha256: &kernel_sha,
        allow_unknown_kernel: false,
    });
    if let Err(err) = require_channel_bound_app(&verdict, vm_id, &compose.sha256) {
        drop(session);
        return Err(err);
    }

    session.set_deadline(Instant::now() + ctx.request_timeout());
    let spki_hex = sha256_hex(&fetch.spki_der);
    let scrubbed = session.fetch_logs(vm_id, &owner_key, &query).map_err(|e| {
        owner_http_error(&format!("fetch logs of `{}` on `{vm_id}`", args.service), e)
    })?;
    drop(session);

    let text = String::from_utf8_lossy(&scrubbed).into_owned();
    match ctx.mode() {
        Mode::Json => Ok(Printed::Document(json!({
            "vm_id": vm_id,
            "service": args.service,
            "compose_sha256": compose.sha256,
            "spki_sha256": spki_hex,
            "logs": text,
        }))),
        Mode::Text => {
            if text.is_empty() {
                ctx.note("no logs");
                return Ok(Printed::Raw(Vec::new()));
            }
            let mut out = text;
            if !out.ends_with('\n') {
                out.push('\n');
            }
            Ok(Printed::Raw(out.into_bytes()))
        }
    }
}
