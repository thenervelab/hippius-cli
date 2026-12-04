//! `hipc compute app-engine verify`, `verify-quote`, and `apps verify`.

use std::time::Instant;

use hippius::app_verify::{
    CertExtension, Channel, Evidence, ExpectedCompose, Level, NonceSource, RaTlsChannel,
    SpkiSource, TrustRoots, Verdict, VerifyInput, WorkloadQuote, WorkloadQuoteVerifyInput,
    builtin_kernel_table, draw_nonce, fetch_http_evidence, fetch_ratls_evidence, grammar,
    parse_http_url, parse_tls_url, quote, verify, verify_workload_quote, verity_root_from_cmdline,
};
use hippius::routes::compute;
use hippius::{Error, Failure, Result, phrase, view_of};
use serde_json::json;

use super::relay::{RelayConfig, RelayWarm, app_request, head_request, index_request};
use super::trust::{PreparedTrust, TrustHint};
use super::trust_io::ReportCerts;
use super::verdict::render_verdict;
use super::{APPS_LIST_COMMAND, read_compose, unavailable_hint};
use crate::cli::{AppLiveVerify, AppVerify, AppVerifyQuote};
use crate::commands::{Input, Printed, local_dry_run, object};
use crate::context::Context;

#[derive(Debug)]
enum TargetEndpoint {
    Tls { host: String, port: u16 },
    Http { host: String, port: u16 },
}

fn parse_verify_url(url: &str) -> Result<TargetEndpoint> {
    let hint = "pass `--url` `tls://<host>:<port>` or `http://<host>:9080`";
    if url.starts_with("tls://") {
        let (host, port) = parse_tls_url(url)
            .map_err(|why| Error::usage(format!("invalid `--url`: {why}"), hint))?;
        Ok(TargetEndpoint::Tls { host, port })
    } else if url.starts_with("http://") {
        let (host, port) = parse_http_url(url)
            .map_err(|why| Error::usage(format!("invalid `--url`: {why}"), hint))?;
        Ok(TargetEndpoint::Http { host, port })
    } else {
        Err(Error::usage(
            "invalid `--url`: scheme must be `tls://` or `http://`",
            hint,
        ))
    }
}

pub(super) fn transport_err(action: &str, why: &str) -> Error {
    let kind = if why.contains("RA-TLS:")
        || why.contains("server certificate")
        || why.contains("not TLS 1.3")
        || why.contains("not a full TLS 1.3 handshake")
    {
        Failure::Validation
    } else if why.contains("deadline") || why.contains("TimedOut") || why.contains("timed out") {
        Failure::Timeout
    } else {
        Failure::Unavailable
    };
    Error::new(kind, format!("cannot {action}: {}", phrase::quote(why)))
}

pub(super) fn verify_cmd(ctx: &Context<'_>, args: &AppVerify) -> Result<Printed> {
    let compose = args.compose_file.as_deref().map(read_compose).transpose()?;
    if let Some(c) = &compose {
        c.warn_of_invisible_bytes(ctx);
    }
    let live_endpoint = args.url.as_deref().map(parse_verify_url).transpose()?;
    let offline = match (&live_endpoint, &args.evidence_file, args.nonce) {
        (Some(_), None, None) => None,
        (None, Some(path), Some(nonce)) => {
            let bytes = Input {
                path,
                flag: "--evidence-file",
                what: "evidence",
            }
            .read_file(quote::MAX_EVIDENCE_BYTES as u64)?;
            Some((bytes, nonce))
        }
        (None, Some(_), None) => {
            return Err(Error::usage(
                "`--evidence-file` requires `--nonce <64 hex>`",
                "pass `--nonce` the 64-character hex challenge nonce the evidence was fetched with",
            ));
        }
        _ => {
            return Err(Error::usage(
                "`hipc compute app-engine verify` requires `--url` or `--evidence-file` with `--nonce`",
                "pass `--url tls://<ip>:<port>` for live verification, or `--evidence-file <path> --nonce <64 hex>`",
            ));
        }
    };
    let prepared = PreparedTrust::prepare(&args.trust, live_endpoint.is_some())?;
    if ctx.dry_run() {
        let mode = if live_endpoint.is_some() {
            "live"
        } else {
            "offline"
        };
        return Ok(Printed::Document(local_dry_run(
            "verify_app",
            object([("mode", mode.into())]),
        )));
    }
    let timeout = ctx.request_timeout();
    let expected = compose.as_ref().map_or(ExpectedCompose::FromEvidence, |c| {
        ExpectedCompose::Bytes(c.text.as_bytes())
    });
    let allow_unknown_kernel = args.trust.allow_unknown_kernel;
    let verdict = if let Some(endpoint) = live_endpoint {
        verify_live(
            endpoint,
            args.evidence_port,
            prepared,
            expected,
            (timeout, allow_unknown_kernel),
        )?
    } else {
        let (raw, nonce) = offline.expect("checked offline or live above");
        verify_offline(
            &raw,
            nonce,
            prepared,
            expected,
            (timeout, allow_unknown_kernel),
        )?
    };
    render_verdict(ctx, &verdict)
}

fn verify_live(
    endpoint: TargetEndpoint,
    evidence_port: u16,
    prepared: PreparedTrust<'_>,
    expected: ExpectedCompose<'_>,
    (timeout, allow_unknown_kernel): (std::time::Duration, bool),
) -> Result<Verdict> {
    let deadline = Instant::now() + timeout;
    let roots = TrustRoots::amd_builtin();
    let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
    let nonce = draw_nonce().map_err(Error::internal)?;
    Ok(match endpoint {
        TargetEndpoint::Tls { host, port } => {
            let (fetch, _) = fetch_ratls_evidence(
                &host,
                port,
                evidence_port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                deadline,
            )
            .map_err(|e| transport_err("fetch RA-TLS evidence", &e))?;
            let parsed = Evidence::parse(&fetch.evidence).ok();
            let loaded = load_prepared(prepared, timeout, parsed.as_ref(), &roots)?;
            let cert_extension = match &fetch.cert_extension {
                Some(ext) => CertExtension::Value(ext),
                None => CertExtension::Absent,
            };
            verify(&VerifyInput {
                evidence_json: &fetch.evidence,
                nonce,
                nonce_source: NonceSource::Fresh,
                channel: Channel::RaTls(RaTlsChannel {
                    spki_sha256: fetch.spki_sha256,
                    spki_source: SpkiSource::Handshake,
                    cert_extension,
                    app_port_spki_sha256: fetch.app_port_spki_sha256,
                    evidence_alpn: Some(fetch.evidence_alpn),
                }),
                expected_compose: expected,
                manifests: &loaded.manifests,
                ovmf_images: &loaded.ovmf_images,
                fetched_vceks: &loaded.fetched_vceks,
                roots: &roots,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel,
            })
        }
        TargetEndpoint::Http { host, port } => {
            let raw = fetch_http_evidence(&host, port, &nonce, quote::MAX_EVIDENCE_BYTES, deadline)
                .map_err(|e| transport_err("fetch HTTP evidence", &e))?;
            let parsed = Evidence::parse(&raw).ok();
            let loaded = load_prepared(prepared, timeout, parsed.as_ref(), &roots)?;
            verify(&VerifyInput {
                evidence_json: &raw,
                nonce,
                nonce_source: NonceSource::Fresh,
                channel: Channel::Http,
                expected_compose: expected,
                manifests: &loaded.manifests,
                ovmf_images: &loaded.ovmf_images,
                fetched_vceks: &loaded.fetched_vceks,
                roots: &roots,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel,
            })
        }
    })
}

fn verify_offline(
    raw: &[u8],
    nonce: [u8; 32],
    prepared: PreparedTrust<'_>,
    expected: ExpectedCompose<'_>,
    (timeout, allow_unknown_kernel): (std::time::Duration, bool),
) -> Result<Verdict> {
    let roots = TrustRoots::amd_builtin();
    let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
    let parsed = Evidence::parse(raw).ok();
    let channel = match parsed.as_ref().and_then(|(_, eb)| eb.spki_sha256) {
        Some(spki) => Channel::RaTls(RaTlsChannel {
            spki_sha256: spki,
            spki_source: SpkiSource::Caller,
            cert_extension: CertExtension::NotProvided,
            app_port_spki_sha256: None,
            evidence_alpn: None,
        }),
        None => Channel::Http,
    };
    let loaded = load_prepared(prepared, timeout, parsed.as_ref(), &roots)?;
    Ok(verify(&VerifyInput {
        evidence_json: raw,
        nonce,
        nonce_source: NonceSource::Caller,
        channel,
        expected_compose: expected,
        manifests: &loaded.manifests,
        ovmf_images: &loaded.ovmf_images,
        fetched_vceks: &loaded.fetched_vceks,
        roots: &roots,
        kernel_table: &kernel_table,
        kernel_table_sha256: &kernel_sha,
        allow_unknown_kernel,
    }))
}

fn load_prepared(
    prepared: PreparedTrust<'_>,
    timeout: std::time::Duration,
    parsed: Option<&(Evidence, hippius::app_verify::EvidenceBytes)>,
    roots: &TrustRoots,
) -> Result<super::trust::LoadedTrust> {
    let hint = TrustHint {
        manifest_sha: parsed.map(|(ev, _)| ev.manifest_sha256.as_str()),
        verity_root: parsed.and_then(|(ev, _)| verity_root_from_cmdline(&ev.measured_cmdline)),
        certs: parsed.map(|(_, eb)| ReportCerts {
            report: &eb.report,
            vcek: &eb.vcek_der,
            ask: &eb.ask_der,
            ark: &eb.ark_der,
        }),
    };
    prepared.load(timeout, &hint, roots)
}

pub(super) fn verify_quote_cmd(ctx: &Context<'_>, args: &AppVerifyQuote) -> Result<Printed> {
    let compose = read_compose(&args.compose.path)?;
    compose.warn_of_invisible_bytes(ctx);
    let raw_quote = Input {
        path: &args.quote_file,
        flag: "--quote-file",
        what: "workload quote",
    }
    .read(quote::MAX_WORKLOAD_QUOTE_BYTES as u64)?;
    let prepared = PreparedTrust::prepare(&args.trust, false)?;
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "verify_workload_quote",
            object([("compose_sha256", compose.sha256.into())]),
        )));
    }
    let roots = TrustRoots::amd_builtin();
    let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
    let parsed = WorkloadQuote::parse(&raw_quote).ok();
    let hint = TrustHint {
        manifest_sha: parsed.as_ref().map(|(wq, _)| wq.manifest_sha256.as_str()),
        verity_root: parsed
            .as_ref()
            .and_then(|(wq, _)| verity_root_from_cmdline(&wq.measured_cmdline)),
        certs: parsed.as_ref().map(|(_, wqb)| ReportCerts {
            report: &wqb.report,
            vcek: &wqb.vcek_der,
            ask: &wqb.ask_der,
            ark: &wqb.ark_der,
        }),
    };
    let loaded = prepared.load(ctx.request_timeout(), &hint, &roots)?;
    let verdict = verify_workload_quote(&WorkloadQuoteVerifyInput {
        quote_json: &raw_quote,
        expected_service: args.service.as_deref(),
        expected_user_data: args.user_data.as_deref(),
        expected_compose: ExpectedCompose::Bytes(compose.text.as_bytes()),
        manifests: &loaded.manifests,
        ovmf_images: &loaded.ovmf_images,
        fetched_vceks: &loaded.fetched_vceks,
        roots: &roots,
        kernel_table: &kernel_table,
        kernel_table_sha256: &kernel_sha,
        allow_unknown_kernel: args.trust.allow_unknown_kernel,
    });
    render_verdict(ctx, &verdict)
}

pub(super) fn apps_verify_cmd(ctx: &Context<'_>, args: &AppLiveVerify) -> Result<Printed> {
    apps_verify_with(ctx, args, &RelayConfig::production()?, None)
}

pub(super) fn apps_verify_with(
    ctx: &Context<'_>,
    args: &AppLiveVerify,
    cfg: &RelayConfig,
    http_port_override: Option<u16>,
) -> Result<Printed> {
    let local_compose = args.compose_file.as_deref().map(read_compose).transpose()?;
    if let Some(c) = &local_compose {
        c.warn_of_invisible_bytes(ctx);
    }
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
        .with_hint(format!("run `{APPS_LIST_COMMAND}` or `hipc compute app-engine apps get {vm_id}` once the VM boots")));
    };
    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    let parsed_local = local_compose
        .as_ref()
        .and_then(|c| grammar::parse(c.text.as_bytes()).ok());
    let tls_port = parsed_local
        .as_ref()
        .and_then(|g| g.x_hippius.tls.as_ref().map(|t| t.port))
        .or_else(|| app.tls.as_ref().and_then(|t| t.port));
    let is_owner = parsed_local
        .as_ref()
        .is_some_and(|g| g.x_hippius.effective_secrets_source() == grammar::SecretsSource::Owner)
        || app.secrets_source.as_deref() == Some("owner");
    let expected = match (&local_compose, app.compose.as_deref()) {
        (Some(c), _) => ExpectedCompose::Bytes(c.text.as_bytes()),
        (None, Some(stored)) => ExpectedCompose::Bytes(stored.as_bytes()),
        (None, None) => ExpectedCompose::FromEvidence,
    };
    let endpoint = if tls_port.is_some() || is_owner {
        TargetEndpoint::Tls {
            host: ip.to_owned(),
            port: tls_port.unwrap_or(cfg.evidence_port),
        }
    } else {
        TargetEndpoint::Http {
            host: ip.to_owned(),
            port: http_port_override.unwrap_or(hippius::app_verify::DEFAULT_HTTP_PORT),
        }
    };
    let verdict =
        fetch_and_verify_relayed(ctx, &client, cfg, &mut warm, (vm_id, endpoint, expected))?;
    if verdict.level != Level::None && verdict.facts.vm_id.as_deref() != Some(vm_id) {
        let doc = serde_json::to_value(&verdict).unwrap_or_else(|_| json!({}));
        let seen = verdict.facts.vm_id.as_deref().unwrap_or("unknown");
        return Err(Error::new(
            Failure::Validation,
            format!(
                "attestation at `{ip}` belongs to VM {}, not `{vm_id}`",
                phrase::quote(seen)
            ),
        )
        .with_details(doc));
    }
    render_verdict(ctx, &verdict)
}

fn fetch_and_verify_relayed(
    ctx: &Context<'_>,
    client: &hippius::Client,
    cfg: &RelayConfig,
    warm: &mut RelayWarm,
    (vm_id, endpoint, expected): (&str, TargetEndpoint, ExpectedCompose<'_>),
) -> Result<Verdict> {
    let nonce = draw_nonce().map_err(Error::internal)?;
    let deadline = Instant::now() + ctx.request_timeout();
    let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
    Ok(match endpoint {
        TargetEndpoint::Tls { host, port } => {
            let (fetch, _) = fetch_ratls_evidence(
                &host,
                port,
                cfg.evidence_port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                deadline,
            )
            .map_err(|e| transport_err(&format!("verify app `{vm_id}` over RA-TLS"), &e))?;
            let warmed = warm.warm_for_evidence(ctx, client, cfg, &fetch.evidence)?;
            let cert_extension = match &fetch.cert_extension {
                Some(ext) => CertExtension::Value(ext),
                None => CertExtension::Absent,
            };
            verify(&VerifyInput {
                evidence_json: &fetch.evidence,
                nonce,
                nonce_source: NonceSource::Fresh,
                channel: Channel::RaTls(RaTlsChannel {
                    spki_sha256: fetch.spki_sha256,
                    spki_source: SpkiSource::Handshake,
                    cert_extension,
                    app_port_spki_sha256: fetch.app_port_spki_sha256,
                    evidence_alpn: Some(fetch.evidence_alpn),
                }),
                expected_compose: expected,
                manifests: &warmed.manifests,
                ovmf_images: &warmed.ovmf_images,
                fetched_vceks: &warmed.fetched_vceks,
                roots: &cfg.roots,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel: false,
            })
        }
        TargetEndpoint::Http { host, port } => {
            let raw = fetch_http_evidence(&host, port, &nonce, quote::MAX_EVIDENCE_BYTES, deadline)
                .map_err(|e| transport_err(&format!("verify app `{vm_id}` over HTTP"), &e))?;
            let warmed = warm.warm_for_evidence(ctx, client, cfg, &raw)?;
            verify(&VerifyInput {
                evidence_json: &raw,
                nonce,
                nonce_source: NonceSource::Fresh,
                channel: Channel::Http,
                expected_compose: expected,
                manifests: &warmed.manifests,
                ovmf_images: &warmed.ovmf_images,
                fetched_vceks: &warmed.fetched_vceks,
                roots: &cfg.roots,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel: false,
            })
        }
    })
}
