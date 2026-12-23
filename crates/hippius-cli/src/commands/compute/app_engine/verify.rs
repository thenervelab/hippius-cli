//! `hippius compute app-engine verify`, `verify-quote`, and `apps verify`.

use std::time::Instant;

use hippius::app_verify::{
    CertExtension, ChainTime, Channel, EVIDENCE_PATH, Evidence, ExpectedCompose, FetchError,
    FetchErrorKind, Level, NonceSource, RaTlsChannel, SpkiSource, TrustRoots, Verdict, VerifyInput,
    WorkloadQuote, WorkloadQuoteVerifyInput, builtin_kernel_table, draw_nonce, fetch_http_evidence,
    fetch_ratls_evidence, grammar, parse_http_url, parse_tls_url, quote, verify,
    verify_workload_quote, verity_root_from_cmdline,
};
use hippius::routes::compute;
use hippius::{Error, Failure, Result, phrase, view_of};
use serde_json::Value;

use super::dry_run::{EvidenceAt, OwnerCalls, RelayPlan, outside, relay_dry_run};
use super::relay::{RelayConfig, RelayWarm, app_request, public_ip};
use super::trust::{PreparedTrust, TrustHint};
use super::trust_io::ReportCerts;
use super::verdict::{render_verdict, require_min_guest_release, warn_if_floor_is_behind};
use super::{APPS_LIST_COMMAND, read_compose, unavailable_hint};
use crate::cli::{AppLiveVerify, AppVerify, AppVerifyQuote};
use crate::commands::{Input, Printed, object};
use crate::context::Context;

#[derive(Debug)]
enum TargetEndpoint {
    Tls { host: String, port: u16 },
    Http { host: String, port: u16 },
}

impl TargetEndpoint {
    /// The evidence `GET` a live run sends, for its dry run: over RA-TLS it goes to
    /// `evidence_port`, after a handshake on the `--url` port when that is another.
    fn evidence_url(&self, evidence_port: u16) -> String {
        let (scheme, host, port) = match self {
            Self::Tls { host, .. } => ("tls", host, evidence_port),
            Self::Http { host, port } => ("http", host, *port),
        };
        format!("{scheme}://{host}:{port}{EVIDENCE_PATH}?nonce=<a fresh 64-hex nonce>")
    }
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

/// The error of a failed exchange with an app VM or a public trust-material host, from the kind
/// of the failure, never from its message (which holds host names and the peer's text). It
/// says nothing about what was written; a caller whose request may have changed something
/// marks that on the error it returns.
pub(super) fn transport_err(action: &str, err: &FetchError) -> Error {
    fetch_failure(
        err.kind(),
        format!("cannot {action}: {}", phrase::quote(err.message())),
    )
}

/// The code tenet 4's table gives a failed read from an app VM of `kind`. A status the VM
/// answered with takes the code of a server other than the API ([`Error::read_failed`]: a
/// 401 or 403 is `validation`, a 425 `unavailable`, a 500 or 501 `internal`); a VM that
/// could not be reached is `unavailable` and retryable; a deadline is `timeout`; a
/// certificate or handshake the RA-TLS client refuses is `validation`; an answer over its
/// cap, or not the HTTP or JSON the protocol expects, is `internal`.
fn fetch_failure(kind: FetchErrorKind, message: String) -> Error {
    match kind {
        FetchErrorKind::Status(status) => Error::read_failed(Some(status), message),
        FetchErrorKind::Connect => Error::read_failed(None, message),
        FetchErrorKind::Timeout => Error::new(Failure::Timeout, message),
        FetchErrorKind::Tls => Error::new(Failure::Validation, message),
        FetchErrorKind::TooLarge | FetchErrorKind::Protocol => Error::internal(message),
    }
}

pub(super) fn verify_cmd(ctx: &Context<'_>, args: &AppVerify) -> Result<Printed> {
    if args.compose_file.is_none() && args.compose_sha256.is_none() && !args.compose_from_evidence {
        return Err(Error::usage(
            "`hippius compute app-engine verify` requires `--compose-file`, `--compose-sha256`, or `--compose-from-evidence`",
            "pass `--compose-file <path>` (or `--compose-sha256 <64 hex>`), or `--compose-from-evidence` to inspect whatever compose the VM publishes",
        ));
    }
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
                "`hippius compute app-engine verify` requires `--url` or `--evidence-file` with `--nonce`",
                "pass `--url tls://<ip>:<port>` for live verification, or `--evidence-file <path> --nonce <64 hex>`",
            ));
        }
    };
    let prepared = PreparedTrust::prepare(&args.trust, live_endpoint.is_some())?;
    if ctx.dry_run() {
        let mut requests = Vec::new();
        let mode = match &live_endpoint {
            Some(endpoint) => {
                requests.push(outside(
                    ctx,
                    "GET",
                    &endpoint.evidence_url(args.evidence_port),
                    Value::Null,
                ));
                "live"
            }
            None => "offline",
        };
        requests.extend(prepared.dry_run_reads(ctx));
        let fields = object([("mode", mode.into())]);
        return Ok(Context::dry_run_described(requests)
            .with_fields(fields)
            .into());
    }
    let timeout = ctx.request_timeout();
    let expected = match (&compose, args.compose_sha256) {
        (Some(c), _) => ExpectedCompose::Bytes(c.text.as_bytes()),
        (None, Some(sha)) => ExpectedCompose::Sha256(sha),
        (None, None) => ExpectedCompose::FromEvidence,
    };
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
    let chain_time = ChainTime::live_now().map_err(Error::internal)?;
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
            let loaded = load_prepared(prepared, timeout, parsed.as_ref(), (&roots, chain_time))?;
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
                chain_time,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel,
            })
        }
        TargetEndpoint::Http { host, port } => {
            let raw = fetch_http_evidence(&host, port, &nonce, quote::MAX_EVIDENCE_BYTES, deadline)
                .map_err(|e| transport_err("fetch HTTP evidence", &e))?;
            let parsed = Evidence::parse(&raw).ok();
            let loaded = load_prepared(prepared, timeout, parsed.as_ref(), (&roots, chain_time))?;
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
                chain_time,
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
    let chain_time = ChainTime::Recorded;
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
    let loaded = load_prepared(prepared, timeout, parsed.as_ref(), (&roots, chain_time))?;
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
        chain_time,
        kernel_table: &kernel_table,
        kernel_table_sha256: &kernel_sha,
        allow_unknown_kernel,
    }))
}

fn load_prepared(
    prepared: PreparedTrust<'_>,
    timeout: std::time::Duration,
    parsed: Option<&(Evidence, hippius::app_verify::EvidenceBytes)>,
    (roots, chain_time): (&TrustRoots, ChainTime),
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
    prepared.load(timeout, &hint, (roots, chain_time))
}

pub(super) fn verify_quote_cmd(ctx: &Context<'_>, args: &AppVerifyQuote) -> Result<Printed> {
    if args.service.is_none() && !args.any_service {
        return Err(Error::usage(
            "`hippius compute app-engine verify-quote` requires `--service <name>` or `--any-service`",
            "pass `--service <name>` for the compose service expected to emit the quote, or `--any-service` to accept any service",
        ));
    }
    if args.user_data.is_none() && !args.any_user_data {
        return Err(Error::usage(
            "`hippius compute app-engine verify-quote` requires `--user-data <hex>` or `--any-user-data`",
            "pass `--user-data <hex>` for the expected bound bytes, or `--any-user-data` to accept any bound data",
        ));
    }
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
        let fields = object([("compose_sha256", compose.sha256.into())]);
        return Ok(Context::dry_run_described(prepared.dry_run_reads(ctx))
            .with_fields(fields)
            .into());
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
    let loaded = prepared.load(ctx.request_timeout(), &hint, (&roots, ChainTime::Recorded))?;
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
    if args.compose_file.is_none() && args.compose_sha256.is_none() && !args.trust_api_compose {
        return Err(Error::usage(
            "`hippius compute app-engine apps verify` requires `--compose-file`, `--compose-sha256`, or `--trust-api-compose`",
            "pass `--compose-file <path>` to verify against a local compose file, or `--trust-api-compose` to use the compose and TLS settings returned by the API",
        ));
    }
    let local_compose = args.compose_file.as_deref().map(read_compose).transpose()?;
    if let Some(c) = &local_compose {
        c.warn_of_invisible_bytes(ctx);
    }
    let client = cfg.load_client(ctx)?;
    let vm_id = args.target.vm_id.as_str();
    let app_req = app_request(vm_id);
    let parsed_local = local_compose
        .as_ref()
        .and_then(|c| grammar::parse(c.text.as_bytes()).ok());
    if ctx.dry_run() {
        return apps_verify_dry_run(ctx, &client, cfg, args, parsed_local.as_ref());
    }
    let app_doc = ctx
        .send(&client, &app_req)
        .and_then(|r| r.document())
        .map_err(unavailable_hint)?;
    let app: compute::App = view_of(&app_doc);
    let Some(ip) = public_ip(&app)? else {
        return Err(Error::new(
            Failure::Conflict,
            format!("the app `{vm_id}` has no `public_ip` yet"),
        )
        .with_hint(format!("run `{APPS_LIST_COMMAND}` or `hippius compute app-engine apps get {vm_id}` once the VM boots")));
    };
    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    let min_guest_release = warm.resolve_min_guest_release(ctx, &client, args.min_guest_release)?;
    let tls_port = parsed_local
        .as_ref()
        .and_then(|g| g.x_hippius.tls.as_ref().map(|t| t.port))
        .or_else(|| app.tls.as_ref().and_then(|t| t.port));
    let is_owner = parsed_local
        .as_ref()
        .is_some_and(|g| g.x_hippius.effective_secrets_source() == grammar::SecretsSource::Owner)
        || app.secrets_source.as_deref() == Some("owner");
    let expected = match (&local_compose, args.compose_sha256, app.compose.as_deref()) {
        (Some(c), _, _) => ExpectedCompose::Bytes(c.text.as_bytes()),
        // The API's compose is used only when it has the digest given, so the services can
        // be compared and the run can reach `running`; any other compose leaves the digest.
        (None, Some(sha), Some(stored)) if hippius::sha256_bytes(stored.as_bytes()) == sha => {
            ExpectedCompose::ApiBytes(stored.as_bytes())
        }
        (None, Some(sha), _) => ExpectedCompose::Sha256(sha),
        (None, None, Some(stored)) => ExpectedCompose::ApiBytes(stored.as_bytes()),
        (None, None, None) => {
            return Err(Error::internal(
                "the app document carries no `compose` field for `--trust-api-compose`",
            ));
        }
    };
    let endpoint = if tls_port.is_some() || is_owner {
        TargetEndpoint::Tls {
            host: ip.to_string(),
            port: tls_port.unwrap_or(cfg.evidence_port),
        }
    } else {
        TargetEndpoint::Http {
            host: ip.to_string(),
            port: http_port_override.unwrap_or(hippius::app_verify::DEFAULT_HTTP_PORT),
        }
    };
    let verdict =
        fetch_and_verify_relayed(ctx, &client, cfg, &mut warm, (vm_id, endpoint, expected))?;
    if verdict.level != Level::None && verdict.facts.vm_id.as_deref() != Some(vm_id) {
        let doc = serde_json::to_value(&verdict).expect("Verdict serializes to a JSON Value");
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
    if verdict.level != Level::None {
        require_min_guest_release(&verdict, vm_id, &min_guest_release, "attestation rejected")?;
        warn_if_floor_is_behind(ctx, &verdict, &min_guest_release);
    }
    render_verdict(ctx, &verdict)
}

/// The `--dry-run` document of `apps verify`. The local compose decides RA-TLS when it
/// names a TLS port or owner secrets; otherwise the app's settings, which a dry run does not
/// read, decide.
fn apps_verify_dry_run(
    ctx: &Context<'_>,
    client: &hippius::Client,
    cfg: &RelayConfig,
    args: &AppLiveVerify,
    parsed_local: Option<&grammar::Compose>,
) -> Result<Printed> {
    let tls = parsed_local.is_some_and(|g| {
        g.x_hippius.tls.is_some()
            || g.x_hippius.effective_secrets_source() == grammar::SecretsSource::Owner
    });
    let plan = RelayPlan {
        vm_id: args.target.vm_id.as_str(),
        index_first: false,
        warms_latest: false,
        evidence_at: if tls {
            EvidenceAt::Tls
        } else {
            EvidenceAt::TlsOrHttp
        },
        owner: OwnerCalls::None,
    };
    relay_dry_run(ctx, client, cfg, &plan).map(Printed::from)
}

fn fetch_and_verify_relayed(
    ctx: &Context<'_>,
    client: &hippius::Client,
    cfg: &RelayConfig,
    warm: &mut RelayWarm,
    (vm_id, endpoint, expected): (&str, TargetEndpoint, ExpectedCompose<'_>),
) -> Result<Verdict> {
    let nonce = draw_nonce().map_err(Error::internal)?;
    let chain_time = ChainTime::live_now().map_err(Error::internal)?;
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
                chain_time,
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
                chain_time,
                kernel_table: &kernel_table,
                kernel_table_sha256: &kernel_sha,
                allow_unknown_kernel: false,
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hippius::Code;
    use serde_json::json;

    use super::super::test_support::{
        ApiMock, AttestedEnv, TlsMock, extract_nonce, parse_cli, with_ctx,
    };
    use super::*;
    use crate::cli::{AppTarget, ComposeFile, TrustFlags, VmId};
    use crate::output::Mode;
    use crate::spec::Asks;

    fn trust_flags(fx: &AttestedEnv) -> TrustFlags {
        TrustFlags {
            manifest_files: vec![fx.manifest_path.clone()],
            pin_file: None,
            manifests: None,
            ovmf_files: vec![fx.ovmf_path.clone()],
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: false,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: None,
            allow_unknown_kernel: false,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture covers transport errors, dry runs, and the offline and live paths"
    )]
    fn verify_cmd_and_verify_quote_cover_transport_offline_live_tls_and_dry_run() {
        // Each kind of failed read takes its code from the kind, whatever its message says
        // (issue 147: a plain I/O failure on a kept session is not a failed attestation).
        let failed = |kind| {
            let err = fetch_failure(kind, "a host named certificate.timed-out".to_owned());
            (err.code(), err.http_status(), err.is_retryable())
        };
        assert_eq!(
            failed(FetchErrorKind::Connect),
            (Code::Unavailable, None, true)
        );
        assert_eq!(
            failed(FetchErrorKind::Timeout),
            (Code::Timeout, None, false)
        );
        assert_eq!(failed(FetchErrorKind::Tls), (Code::Validation, None, false));
        assert_eq!(
            failed(FetchErrorKind::TooLarge),
            (Code::Internal, None, false)
        );
        assert_eq!(
            failed(FetchErrorKind::Protocol),
            (Code::Internal, None, false)
        );
        for (status, code, retryable) in [
            (401, Code::Validation, false),
            (403, Code::Validation, false),
            (425, Code::Unavailable, true),
            (429, Code::RateLimited, true),
            (500, Code::Internal, false),
            (503, Code::Unavailable, true),
        ] {
            let got = failed(FetchErrorKind::Status(status));
            assert_eq!(got, (code, Some(status), retryable), "status {status}");
        }
        assert!(parse_verify_url("tls://bad").is_err());
        assert!(parse_verify_url("http://:0").is_err());

        let fx = AttestedEnv::new("verify-cmd");
        let cli = parse_cli(&["hippius", "version"]);
        let dry_cli = parse_cli(&["hippius", "--dry-run", "version"]);

        let mut base_args = AppVerify {
            url: None,
            evidence_file: None,
            nonce: None,
            compose_file: None,
            compose_sha256: None,
            compose_from_evidence: false,
            evidence_port: 9443,
            trust: trust_flags(&fx),
        };
        with_ctx(&cli.global, Mode::Json, Asks::Never, |ctx| {
            // V7: missing compose expectation is usage error before endpoint check.
            assert_eq!(verify_cmd(ctx, &base_args).unwrap_err().code(), Code::Usage);
            base_args.compose_from_evidence = true;
            assert_eq!(verify_cmd(ctx, &base_args).unwrap_err().code(), Code::Usage);
            base_args.evidence_file = Some(fx.compose_path.clone());
            assert_eq!(verify_cmd(ctx, &base_args).unwrap_err().code(), Code::Usage);
        });

        let ev_path = fx.dir.write(
            "ratls-ev.json",
            &fx.ratls_evidence(&[5; 32], "running", true),
        );
        let quote_path = fx.dir.write("wq.json", &fx.workload_quote(b"hi"));
        with_ctx(&dry_cli.global, Mode::Json, Asks::Never, |ctx| {
            let mut live_dry = AppVerify {
                url: Some("tls://127.0.0.1:9443".to_owned()),
                evidence_file: None,
                nonce: None,
                compose_file: None,
                compose_sha256: Some([0x11; 32]),
                compose_from_evidence: false,
                evidence_port: 9443,
                trust: trust_flags(&fx),
            };
            // Issue 144: the dry run is the standard document of the requests: the evidence
            // read and the public trust reads, and the `mode`.
            let urls = |doc: &Value| -> Vec<String> {
                let requests = doc["requests"].as_array().unwrap();
                requests.iter().map(|r| r["url"].to_string()).collect()
            };
            let kds = "\"https://kdsintf.amd.com/vcek/v1/<the chip's product, id and TCB, when the evidence carries no VCEK>\"";
            let tls_doc = verify_cmd(ctx, &live_dry).unwrap();
            let tls_want = [
                "\"tls://127.0.0.1:9443/.well-known/hippius/app-evidence?nonce=<a fresh 64-hex nonce>\"",
                kds,
            ];
            assert!(
                matches!(&tls_doc, Printed::Document(d) if urls(d) == tls_want && d["mode"] == "live" && d.get("action").is_none())
            );
            let mut http_dry = AppVerify {
                url: Some("http://127.0.0.1:9080".to_owned()),
                evidence_file: None,
                nonce: None,
                compose_file: None,
                compose_sha256: Some([0x11; 32]),
                compose_from_evidence: false,
                evidence_port: 9443,
                trust: trust_flags(&fx),
            };
            http_dry.trust.manifest_files = Vec::new();
            http_dry.trust.ovmf_files = Vec::new();
            http_dry.trust.trust_index = Some("https://rel.example/m/index.json".to_owned());
            http_dry.trust.release_keys = vec![fx.release_pub_hex.clone()];
            let http_doc = verify_cmd(ctx, &http_dry).unwrap();
            let http_want = [
                "\"http://127.0.0.1:9080/.well-known/hippius/app-evidence?nonce=<a fresh 64-hex nonce>\"",
                "\"https://rel.example/m/index.json\"",
                "\"https://rel.example/m/index-head.json\"",
                "\"https://rel.example/m/<each trusted manifest's SHA-256>.json\"",
                "\"<the OVMF `url` of the matching manifest>\"",
                kds,
            ];
            assert!(matches!(&http_doc, Printed::Document(d) if urls(d) == http_want));
            live_dry.url = None;
            live_dry.evidence_file = Some(ev_path.clone());
            live_dry.nonce = Some([5; 32]);
            assert!(verify_cmd(ctx, &live_dry).is_ok());
            let mut q_args = AppVerifyQuote {
                quote_file: quote_path.clone(),
                compose: ComposeFile {
                    path: fx.compose_path.clone(),
                },
                service: None,
                any_service: false,
                user_data: None,
                any_user_data: false,
                trust: trust_flags(&fx),
            };
            // V4: missing --service/--any-service or --user-data/--any-user-data is usage error.
            assert_eq!(
                verify_quote_cmd(ctx, &q_args).unwrap_err().code(),
                Code::Usage
            );
            q_args.service = Some("web".to_owned());
            assert_eq!(
                verify_quote_cmd(ctx, &q_args).unwrap_err().code(),
                Code::Usage
            );
            q_args.any_user_data = true;
            assert!(verify_quote_cmd(ctx, &q_args).is_ok());
        });

        check_offline_and_live_tls(&fx, &cli.global, &ev_path);
    }

    fn check_offline_and_live_tls(
        fx: &AttestedEnv,
        global: &crate::cli::Global,
        ev_path: &std::path::Path,
    ) {
        let wrong_pin = "aa".repeat(32);
        let pins = fx
            .dir
            .write("bad-pin.txt", format!("{wrong_pin}\n").as_bytes());
        fx.dir.write(&format!("bad-dir/{wrong_pin}.json"), b"{}");
        let bad_offline = AppVerify {
            url: None,
            evidence_file: Some(ev_path.to_path_buf()),
            nonce: Some([5; 32]),
            compose_file: None,
            compose_sha256: None,
            compose_from_evidence: true,
            evidence_port: 9443,
            trust: TrustFlags {
                manifest_files: Vec::new(),
                pin_file: Some(pins),
                manifests: Some(fx.dir.path().join("bad-dir").to_string_lossy().into_owned()),
                ovmf_files: Vec::new(),
                trust_index: None,
                release_keys: Vec::new(),
                index_head: None,
                index_max_age: None,
                no_index_max_age: false,
                index_min_seq: None,
                index_tofu: false,
                cache_dir: None,
                allow_unknown_kernel: false,
            },
        };
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            assert!(verify_cmd(ctx, &bad_offline).is_err());
            let ok_offline = AppVerify {
                url: None,
                evidence_file: Some(ev_path.to_path_buf()),
                nonce: Some([5; 32]),
                compose_file: None,
                compose_sha256: Some([0x22; 32]),
                compose_from_evidence: false,
                evidence_port: 9443,
                trust: trust_flags(fx),
            };
            assert_eq!(
                verify_cmd(ctx, &ok_offline).unwrap_err().code(),
                Code::Validation
            );
        });

        let ev_template = fx.ratls_evidence(&[6; 32], "running", true);
        let tls1 = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, _, _| Some((200, ev_template.clone()))),
        );
        let ev_template2 = fx.ratls_evidence(&[7; 32], "running", true);
        let tls2 = TlsMock::start(
            &fx.bare_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, _, _| Some((200, ev_template2.clone()))),
        );
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            for dead_url in ["tls://127.0.0.1:9", "http://127.0.0.1:9"] {
                let dead = AppVerify {
                    url: Some(dead_url.to_owned()),
                    evidence_file: None,
                    nonce: None,
                    compose_file: None,
                    compose_sha256: None,
                    compose_from_evidence: true,
                    evidence_port: 9,
                    trust: trust_flags(fx),
                };
                assert!(verify_cmd(ctx, &dead).is_err());
            }
            for port in [tls1.port(), tls2.port()] {
                let live = AppVerify {
                    url: Some(format!("tls://127.0.0.1:{port}")),
                    evidence_file: None,
                    nonce: None,
                    compose_file: None,
                    compose_sha256: None,
                    compose_from_evidence: true,
                    evidence_port: port,
                    trust: trust_flags(fx),
                };
                assert_eq!(verify_cmd(ctx, &live).unwrap_err().code(), Code::Validation);
            }
        });
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one relay fixture serves the HTTP, RA-TLS, and API-compose cases"
    )]
    fn apps_verify_with_verifies_relayed_http_and_ratls_and_detects_vm_mismatch() {
        let fx = Arc::new(AttestedEnv::new("apps-verify"));
        let cli = parse_cli(&["hippius", "--request-timeout", "120", "version"]);
        let dry_cli = parse_cli(&["hippius", "--dry-run", "version"]);

        let fx_http = Arc::clone(&fx);
        let ev_http = ApiMock::start(Arc::new(move |_, target| {
            let nonce = extract_nonce(target);
            (
                200,
                "application/json",
                fx_http.http_evidence(&nonce, "running", true),
            )
        }));
        let http_port = ev_http.port();
        let fx_quiet = Arc::clone(&fx);
        let ev_quiet = ApiMock::start(Arc::new(move |_, target| {
            let nonce = extract_nonce(target);
            let mut ev: serde_json::Value =
                serde_json::from_slice(&fx_quiet.http_evidence(&nonce, "running", true)).unwrap();
            ev.as_object_mut().unwrap().shift_remove("compose_b64");
            (200, "application/json", serde_json::to_vec(&ev).unwrap())
        }));

        let fx_tls1 = Arc::clone(&fx);
        let tls1 = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, target, _| {
                let nonce = extract_nonce(target);
                Some((200, fx_tls1.ratls_evidence(&nonce, "running", true)))
            }),
        );
        let fx_tls2 = Arc::clone(&fx);
        let tls2 = TlsMock::start(
            &fx.bare_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, target, _| {
                let nonce = extract_nonce(target);
                Some((200, fx_tls2.ratls_evidence(&nonce, "running", true)))
            }),
        );

        let mode_slot = Arc::new(AtomicUsize::new(0));
        let mode_bg = Arc::clone(&mode_slot);
        let compose_yaml = fx.compose_yaml.clone();
        let tls1_port = tls1.port();
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(move || {
                let doc = match mode_bg.load(Ordering::Relaxed) {
                    0 => {
                        json!({"vm_id": "vm-1a2b", "public_ip": "127.0.0.1", "compose": compose_yaml})
                    }
                    1 => json!({"vm_id": "vm-1a2b", "public_ip": "127.0.0.1"}),
                    _ => {
                        json!({"vm_id": "vm-1a2b", "public_ip": "127.0.0.1", "compose": compose_yaml, "tls": {"port": tls1_port}})
                    }
                };
                serde_json::to_vec(&doc).unwrap()
            }),
        );

        let live_args = |id: &str,
                         compose_file: Option<std::path::PathBuf>,
                         compose_sha256: Option<[u8; 32]>,
                         trust_api_compose: bool,
                         min_guest_release: Option<u64>| AppLiveVerify {
            target: AppTarget {
                vm_id: VmId::parse(id).unwrap(),
            },
            compose_file,
            compose_sha256,
            trust_api_compose,
            min_guest_release,
        };
        let cfg_http = fx.relay_cfg(&api.url(), tls1_port);
        let args_missing = live_args("vm-1a2b", None, None, false, None);
        let args_bare = live_args("vm-1a2b", None, None, true, None);
        let args_sha = live_args("vm-1a2b", None, Some([0x11; 32]), false, None);
        with_ctx(&dry_cli.global, Mode::Json, Asks::Never, |ctx| {
            assert_eq!(
                apps_verify_with(ctx, &args_missing, &cfg_http, None)
                    .unwrap_err()
                    .code(),
                Code::Usage
            );
            assert!(apps_verify_with(ctx, &args_bare, &cfg_http, None).is_ok());
            // Issue 144: an owner compose decides RA-TLS. The indexed manifests are read before
            // the evidence, with `--min-guest-release` too.
            let owner_pinned = live_args(
                "vm-1a2b",
                Some(fx.compose_path.clone()),
                None,
                false,
                Some(1),
            );
            let doc = apps_verify_with(ctx, &owner_pinned, &cfg_http, None).unwrap();
            let manifests_then_evidence = |d: &Value| {
                d["requests"][3]["url"]
                    .as_str()
                    .unwrap()
                    .contains("<each indexed manifest's SHA-256>")
                    && d["requests"][4]["url"]
                        .as_str()
                        .unwrap()
                        .starts_with("tls://")
            };
            assert!(matches!(&doc, Printed::Document(d) if manifests_then_evidence(d)));
        });
        assert_relayed_http_and_tls_cases(
            (&cli.global, &fx, &api, &cfg_http, &mode_slot),
            (&args_bare, &args_sha, http_port, tls2.port()),
        );
        assert_digest_uses_the_api_compose(
            &cli.global,
            &fx,
            &cfg_http,
            &mode_slot,
            ev_quiet.port(),
        );
    }

    /// Whether `printed` is a JSON verdict on a compose from `source`.
    fn compose_is_from(printed: &Printed, source: &str) -> bool {
        matches!(printed, Printed::Document(doc) if doc["facts"]["compose"]["source"] == source)
    }

    /// Issue 143: with a VM that does not publish its compose, the right digest uses the
    /// API's compose and reaches `running`; with no compose from the API, it stops at
    /// `launched`, and the reason names `--compose-file`.
    fn assert_digest_uses_the_api_compose(
        global: &crate::cli::Global,
        fx: &AttestedEnv,
        cfg_http: &RelayConfig,
        mode_slot: &AtomicUsize,
        quiet_port: u16,
    ) {
        let args = AppLiveVerify {
            target: AppTarget {
                vm_id: VmId::parse("vm-1a2b").unwrap(),
            },
            compose_file: None,
            compose_sha256: Some(fx.compose_sha_bytes),
            trust_api_compose: false,
            min_guest_release: None,
        };
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            mode_slot.store(0, Ordering::Relaxed);
            let doc = apps_verify_with(ctx, &args, cfg_http, Some(quiet_port)).unwrap();
            assert!(compose_is_from(&doc, "api"));
            mode_slot.store(1, Ordering::Relaxed);
            let launched = apps_verify_with(ctx, &args, cfg_http, Some(quiet_port)).unwrap_err();
            mode_slot.store(0, Ordering::Relaxed);
            assert_eq!(launched.code(), Code::Validation);
            assert!(launched.message().contains("not `running`"), "{launched}");
            assert!(
                launched.message().contains("(pass --compose-file)"),
                "{launched}"
            );
        });
    }

    fn assert_relayed_http_and_tls_cases(
        (global, fx, api, cfg_http, mode_slot): (
            &crate::cli::Global,
            &AttestedEnv,
            &ApiMock,
            &RelayConfig,
            &AtomicUsize,
        ),
        (args_bare, args_sha, http_port, tls2_port): (&AppLiveVerify, &AppLiveVerify, u16, u16),
    ) {
        let live_args = |id: &str,
                         compose_file: Option<std::path::PathBuf>,
                         compose_sha256: Option<[u8; 32]>,
                         trust_api_compose: bool,
                         min_guest_release: Option<u64>| AppLiveVerify {
            target: AppTarget {
                vm_id: VmId::parse(id).unwrap(),
            },
            compose_file,
            compose_sha256,
            trust_api_compose,
            min_guest_release,
        };
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            assert!(apps_verify_with(ctx, args_bare, cfg_http, Some(9)).is_err());
            let trusted = apps_verify_with(ctx, args_bare, cfg_http, Some(http_port)).unwrap();
            assert!(compose_is_from(&trusted, "api"));
            let key_id = cfg_http.release_keys[0].id();
            assert!(matches!(
                &trusted,
                Printed::Document(doc) if doc["facts"]["index_head"] == json!({
                    "seq": 1,
                    "issued_at": doc["facts"]["index_head"]["issued_at"],
                    "key_id": key_id,
                    "max_age_s": 604_800,
                    "first_use": false,
                })
            ));
            assert!(apps_verify_with(ctx, args_sha, cfg_http, Some(http_port)).is_err());
            mode_slot.store(1, Ordering::Relaxed);
            assert_eq!(
                apps_verify_with(ctx, args_bare, cfg_http, Some(http_port))
                    .unwrap_err()
                    .code(),
                Code::Internal
            );
            mode_slot.store(0, Ordering::Relaxed);

            let wrong_vm = live_args("vm-9999", None, None, true, None);
            let mm = apps_verify_with(ctx, &wrong_vm, cfg_http, Some(http_port)).unwrap_err();
            assert_eq!(mm.code(), Code::Validation);

            let args_owner = live_args("vm-1a2b", Some(fx.compose_path.clone()), None, false, None);
            let cfg_dead = fx.relay_cfg(&api.url(), 9);
            assert!(apps_verify_with(ctx, &args_owner, &cfg_dead, None).is_err());
            let own = apps_verify_with(ctx, &args_owner, cfg_http, None).unwrap();
            assert!(compose_is_from(&own, "local"));
            assert_eq!(ctx.take_warnings(), Vec::<String>::new());
            let accepts_older = live_args(
                "vm-1a2b",
                Some(fx.compose_path.clone()),
                None,
                false,
                Some(0),
            );
            apps_verify_with(ctx, &accepts_older, cfg_http, None).unwrap();
            let warnings = ctx.take_warnings();
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(
                warnings[0].starts_with("`--min-guest-release 0` is below `1`"),
                "{warnings:?}"
            );
            let cfg_bare = fx.relay_cfg(&api.url(), tls2_port);
            assert_eq!(
                apps_verify_with(ctx, &args_owner, &cfg_bare, None)
                    .unwrap_err()
                    .code(),
                Code::Validation
            );

            mode_slot.store(2, Ordering::Relaxed);
            assert!(apps_verify_with(ctx, args_bare, cfg_http, None).is_ok());
            let too_high = live_args("vm-1a2b", None, None, true, Some(99));
            assert_eq!(
                apps_verify_with(ctx, &too_high, cfg_http, None)
                    .unwrap_err()
                    .code(),
                Code::Validation
            );
        });
    }
}
