//! The `--dry-run` documents of the relay commands (`apps verify`, `apps logs`, `apps
//! push-secrets`): every request a real run sends, in the order it first sends it, the reads
//! of the signed release index and its artefacts and the requests to the VM included.
//!
//! A value only a read gives is a `<...>` placeholder: the manifest's SHA-256, the VM's public
//! IP, a fresh nonce. A request to the VM goes to no API, so its account, project and billing
//! headers are `null`. A request a real run repeats (a poll) is listed once, where it is first
//! sent, and `push-secrets` lists the evidence challenge again after `POST /secrets`, as it
//! then waits for `running`; one a real run may skip (a manifest already cached, a VCEK the
//! evidence carries) is listed where it would be sent. A URL is shown as
//! [`Context::describe`] shows one. The secrets `POST` body is a placeholder: no value is ever shown.

use hippius::app_verify::{
    DEFAULT_HTTP_PORT, EVIDENCE_PATH, OWNER_NONCE_PATH, OWNER_SECRETS_NONCE_PATH,
    OWNER_SECRETS_PATH,
};
use hippius::routes::compute;
use hippius::{Client, Request, Result};
use serde_json::Value;

use super::relay::{RelayConfig, app_request, head_request, index_request};
use crate::commands::object;
use crate::context::{Context, DryRun};

/// The stand-in the URLs are built with before the placeholder replaces it: a word no SHA-256,
/// path or id is, which the HTTP library takes as it is.
const STAND_IN: &str = "read-gives-this";

/// Where a real run reads the evidence: over RA-TLS on the evidence port, or, for `apps
/// verify` of an app with neither a TLS port nor owner secrets, over HTTP.
pub(super) enum EvidenceAt {
    Tls,
    /// The app's settings, which the dry run does not read, decide.
    TlsOrHttp,
}

/// The requests to the VM after the evidence, on the same RA-TLS session.
pub(super) enum OwnerCalls<'a> {
    None,
    /// `GET /logs/nonce`, then the signed `GET` of this target.
    Logs(&'a str),
    /// `GET /secrets/nonce`, the signed `POST /secrets`, then, unless `--no-wait`, the
    /// evidence again until the app is `running`.
    PushSecrets {
        waits: bool,
    },
}

/// What a relay command's real run sends, in the order of [`relay_dry_run`].
pub(super) struct RelayPlan<'a> {
    pub(super) vm_id: &'a str,
    /// `push-secrets` reads the index before the app; the others read the app first.
    pub(super) index_first: bool,
    /// No `--min-guest-release`: every indexed manifest is read for the default floor.
    pub(super) reads_floor: bool,
    /// The newest manifest and its OVMF image are read before the VM (`logs`, `push-secrets`).
    pub(super) warms_latest: bool,
    pub(super) evidence_at: EvidenceAt,
    pub(super) owner: OwnerCalls<'a>,
}

/// The `--dry-run` document of `plan`: see the module documentation.
pub(super) fn relay_dry_run(
    ctx: &Context<'_>,
    client: &Client,
    cfg: &RelayConfig,
    plan: &RelayPlan<'_>,
) -> Result<DryRun> {
    let api = |request: &Request, placeholder: &str| -> Result<Value> {
        let mut doc = ctx.describe(client, request)?;
        if let Some(Value::String(url)) = doc.get_mut("url") {
            *url = url.replace(STAND_IN, placeholder);
        }
        Ok(doc)
    };
    let manifest = |placeholder: &str| {
        let name = format!("{STAND_IN}.json");
        api(
            &Request::to(&compute::APP_ENGINE_MANIFEST, [&name]),
            placeholder,
        )
    };
    let ovmf = || {
        api(
            &Request::to(&compute::APP_ENGINE_MANIFEST_ARTEFACT, [&STAND_IN]),
            "<the manifest's OVMF SHA-256>",
        )
    };
    let ip = "<the app's public IP>";
    let evidence_target = format!("{EVIDENCE_PATH}?nonce=<a fresh 64-hex nonce>");
    let tls = |target: &str| format!("tls://{ip}:{}{target}", cfg.evidence_port);
    let evidence = match plan.evidence_at {
        EvidenceAt::Tls => outside(ctx, "GET", &tls(&evidence_target), Value::Null),
        EvidenceAt::TlsOrHttp => outside(
            ctx,
            "GET",
            &format!(
                "<tls://{ip}:{}, or http://{ip}:{} for an app with no TLS port and no owner secrets>{evidence_target}",
                cfg.evidence_port, DEFAULT_HTTP_PORT
            ),
            Value::Null,
        ),
    };

    let mut requests = Vec::new();
    let app = ctx.describe(client, &app_request(plan.vm_id))?;
    if !plan.index_first {
        requests.push(app.clone());
    }
    requests.push(ctx.describe(client, &index_request())?);
    requests.push(ctx.describe(client, &head_request())?);
    if plan.reads_floor {
        requests.push(manifest("<each indexed manifest's SHA-256>")?);
    }
    if plan.warms_latest {
        if !plan.reads_floor {
            requests.push(manifest("<the newest indexed manifest's SHA-256>")?);
        }
        requests.push(ovmf()?);
    }
    if plan.index_first {
        requests.push(app);
    }
    requests.push(evidence);
    if matches!(plan.owner, OwnerCalls::PushSecrets { .. }) {
        // While the VM is not yet answering, each failed evidence poll reads the runtime.
        let runtime = Request::to(&compute::APP_ENGINE_RUNTIME, [&plan.vm_id]);
        requests.push(ctx.describe(client, &runtime)?);
    }
    if !plan.reads_floor {
        requests.push(manifest("<the evidence's manifest SHA-256>")?);
    }
    if !plan.warms_latest {
        requests.push(ovmf()?);
    }
    requests.push(api(
        &Request::to(&compute::APP_ENGINE_KDS, [&STAND_IN]),
        "<the chip's VCEK path, when the evidence carries no VCEK>",
    )?);
    match plan.owner {
        OwnerCalls::None => {}
        OwnerCalls::Logs(target) => {
            requests.push(outside(ctx, "GET", &tls(OWNER_NONCE_PATH), Value::Null));
            requests.push(outside(ctx, "GET", &tls(target), Value::Null));
        }
        OwnerCalls::PushSecrets { waits } => {
            requests.push(outside(
                ctx,
                "GET",
                &tls(OWNER_SECRETS_NONCE_PATH),
                Value::Null,
            ));
            requests.push(outside(
                ctx,
                "POST",
                &tls(OWNER_SECRETS_PATH),
                "<the secrets of `--secrets-file`, signed with the owner key; never shown>".into(),
            ));
            if waits {
                requests.push(outside(ctx, "GET", &tls(&evidence_target), Value::Null));
            }
        }
    }
    Ok(Context::dry_run_described(requests))
}

/// A request to the VM or a public trust-material URL, with the fields [`Context::describe`]
/// gives an API request, its URL shown as that shows one ([`Context::shown_url`]): it goes
/// to no API, so it carries no account, project or billing header.
pub(super) fn outside(ctx: &Context<'_>, method: &str, url: &str, body: Value) -> Value {
    Value::Object(object([
        ("method", method.into()),
        ("url", ctx.shown_url(url).into()),
        ("account_header", Value::Null),
        ("project_header", Value::Null),
        ("billing_header", Value::Null),
        ("body", body),
    ]))
}
