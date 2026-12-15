//! `hippius compute app-engine apps logs`: verifies RA-TLS `:9443` before signing
//! `HIPPIUS_APP_OWNER_REQ_V1` on the bound [`hippius::app_verify::KeptSession`].

use std::time::Instant;

use hippius::app_verify::{
    CertExtension, ChainTime, Channel, ExpectedCompose, LogsQuery, NonceSource, OwnerKey,
    RaTlsChannel, SpkiSource, VerifyInput, builtin_kernel_table, draw_nonce, fetch_ratls_evidence,
    grammar, quote, verify,
};
use hippius::routes::compute;
use hippius::{Error, Failure, Result, phrase, sha256_hex, view_of};
use serde_json::json;

use super::dry_run::{EvidenceAt, OwnerCalls, RelayPlan, relay_dry_run};
use super::relay::{RelayConfig, RelayWarm, app_request, owner_http_error, public_ip};
use super::verdict::{require_channel_bound_app, warn_if_floor_is_behind};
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
    /// The `GET` target of the query, for the dry run.
    target: String,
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
    let target = query.target().map_err(|why| {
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
        target,
    })
}

pub(super) fn logs_with(ctx: &Context<'_>, args: &AppLogs, cfg: &RelayConfig) -> Result<Printed> {
    let PreparedLogs {
        compose,
        owner_key,
        query,
        target,
    } = prepare_logs_inputs(ctx, args)?;

    let client = cfg.load_client(ctx)?;
    let vm_id = args.target.vm_id.as_str();
    let app_req = app_request(vm_id);
    if ctx.dry_run() {
        let plan = RelayPlan {
            vm_id,
            index_first: false,
            warms_latest: true,
            evidence_at: EvidenceAt::Tls,
            owner: OwnerCalls::Logs(&target),
        };
        return relay_dry_run(ctx, &client, cfg, &plan).map(Printed::from);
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
        .with_hint(format!(
            "run `{APPS_LIST_COMMAND}` once the VM finishes booting"
        )));
    };

    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    let min_guest_release = warm.resolve_min_guest_release(ctx, &client, args.min_guest_release)?;
    warm.warm_latest(ctx, &client)?;

    let nonce = draw_nonce().map_err(Error::internal)?;
    let chain_time = ChainTime::live_now().map_err(Error::internal)?;
    let deadline = Instant::now() + ctx.request_timeout();
    let (fetch, kept) = fetch_ratls_evidence(
        &ip.to_string(),
        cfg.evidence_port,
        cfg.evidence_port,
        &nonce,
        quote::MAX_EVIDENCE_BYTES,
        true,
        deadline,
    )
    .map_err(|e| transport_err(&format!("connect RA-TLS `:9443` on `{vm_id}`"), &e))?;
    let mut session = kept.expect("fetch_ratls_evidence keeps the session when keep is true");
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
        chain_time,
        kernel_table: &kernel_table,
        kernel_table_sha256: &kernel_sha,
        allow_unknown_kernel: false,
    });
    if let Err(err) =
        require_channel_bound_app(&verdict, vm_id, &compose.sha256, &min_guest_release)
    {
        drop(session);
        return Err(err);
    }
    warn_if_floor_is_behind(ctx, &verdict, &min_guest_release);

    session.set_deadline(Instant::now() + ctx.request_timeout());
    let spki_hex = sha256_hex(&fetch.spki_der);
    let scrubbed = session.fetch_logs(vm_id, &owner_key, &query).map_err(|e| {
        owner_http_error(&format!("fetch logs of `{}` on `{vm_id}`", args.service), e)
    })?;
    drop(session);
    Ok(format_logs_output(
        ctx,
        (vm_id, &args.service, &compose.sha256, &spki_hex),
        &scrubbed,
    ))
}

fn format_logs_output(
    ctx: &Context<'_>,
    (vm_id, service, compose_sha256, spki_hex): (&str, &str, &str, &str),
    scrubbed: &[u8],
) -> Printed {
    let text = String::from_utf8_lossy(scrubbed).into_owned();
    match ctx.mode() {
        Mode::Json => Printed::Document(json!({
            "vm_id": vm_id,
            "service": service,
            "compose_sha256": compose_sha256,
            "spki_sha256": spki_hex,
            "logs": text,
        })),
        Mode::Text => {
            if text.is_empty() {
                ctx.note("no logs");
                return Printed::Raw(Vec::new());
            }
            let mut out = text;
            if !out.ends_with('\n') {
                out.push('\n');
            }
            Printed::Raw(out.into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hippius::Code;

    use super::super::test_support::{
        AttestedEnv, EXPIRED_VCEK_B64, TlsMock, b64_decode, extract_nonce, hex_of, parse_cli,
        start_relay_api, with_ctx,
    };
    use super::super::verify::apps_verify_with;
    use super::*;
    use crate::cli::{AppLiveVerify, AppTarget, ComposeFile, VmId};
    use crate::spec::Asks;

    fn mk_logs(fx: &AttestedEnv, vm: &str, since: Option<u64>, tail: Option<u32>) -> AppLogs {
        AppLogs {
            target: AppTarget {
                vm_id: VmId::parse(vm).unwrap(),
            },
            compose: ComposeFile {
                path: fx.compose_path.clone(),
            },
            owner_key_file: fx.owner_key_path.clone(),
            service: "web".to_owned(),
            since,
            tail,
            min_guest_release: None,
        }
    }

    #[test]
    fn logs_with_validates_inputs_verifies_ratls_and_formats_json_and_text_outputs() {
        let fx = Arc::new(AttestedEnv::new("logs"));
        let cli = parse_cli(&["hippius", "version"]);
        let dry_cli = parse_cli(&["hippius", "--dry-run", "version"]);
        check_logs_input_refusals(&fx, &cli.global);

        let reply_case = Arc::new(AtomicUsize::new(0));
        let case_bg = Arc::clone(&reply_case);
        let fx_tls = Arc::clone(&fx);
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, target, _| {
                if target.contains("app-evidence") {
                    let nonce = extract_nonce(target);
                    return Some((200, fx_tls.ratls_evidence(&nonce, "running", true)));
                }
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "22".repeat(32)})).unwrap(),
                    ));
                }
                match case_bg.load(Ordering::Relaxed) {
                    0 => Some((403, br#"{"error":"forbidden"}"#.to_vec())),
                    1 => Some((200, b"".to_vec())),
                    2 => Some((200, b"line-no-nl".to_vec())),
                    _ => Some((200, b"line-nl\n".to_vec())),
                }
            }),
        );
        let fx_bare = Arc::clone(&fx);
        let tls_bare = TlsMock::start(
            &fx.bare_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, target, _| {
                let nonce = extract_nonce(target);
                Some((200, fx_bare.ratls_evidence(&nonce, "running", true)))
            }),
        );
        let api = start_relay_api(
            &fx,
            Arc::new(|| br#"{"vm_id":"vm-1a2b","public_ip":"127.0.0.1"}"#.to_vec()),
        );
        let cfg = fx.relay_cfg(&api.url(), tls.port());
        let args = mk_logs(&fx, "vm-1a2b", Some(10), Some(50));
        let pinned = AppLogs {
            min_guest_release: Some(1),
            ..mk_logs(&fx, "vm-1a2b", Some(10), Some(50))
        };
        with_ctx(&dry_cli.global, Mode::Json, Asks::Never, |ctx| {
            assert!(logs_with(ctx, &args, &cfg).is_ok());
            // With `--min-guest-release` every indexed manifest is read too, for the warning.
            let every = "<each indexed manifest's SHA-256>";
            let doc = logs_with(ctx, &pinned, &cfg).unwrap();
            assert!(
                matches!(&doc, Printed::Document(d) if d["requests"][3]["url"].as_str().unwrap().contains(every))
            );
        });
        with_ctx(&cli.global, Mode::Json, Asks::Never, |ctx| {
            assert!(logs_with(ctx, &args, &fx.relay_cfg(&api.url(), 9)).is_err());
            let cfg_bare = fx.relay_cfg(&api.url(), tls_bare.port());
            assert_eq!(
                logs_with(ctx, &args, &cfg_bare).unwrap_err().code(),
                Code::Validation
            );
            let wrong_vm = mk_logs(&fx, "vm-9999", None, None);
            assert_eq!(
                logs_with(ctx, &wrong_vm, &cfg).unwrap_err().code(),
                Code::Validation
            );
            assert_eq!(
                logs_with(ctx, &args, &cfg).unwrap_err().code(),
                Code::Permission
            );
            reply_case.store(3, Ordering::Relaxed);
            assert!(matches!(
                logs_with(ctx, &args, &cfg).unwrap(),
                Printed::Document(doc) if doc["logs"] == "line-nl\n"
            ));
        });
        with_ctx(&cli.global, Mode::Text, Asks::Never, |ctx| {
            for (c, expected) in [
                (1_usize, b"".as_slice()),
                (2, b"line-no-nl\n"),
                (3, b"line-nl\n"),
            ] {
                reply_case.store(c, Ordering::Relaxed);
                assert!(
                    matches!(logs_with(ctx, &args, &cfg).unwrap(), Printed::Raw(b) if b == expected)
                );
            }
        });
    }

    /// The commands that reach a live VM check the certificates against this machine's clock.
    #[test]
    fn a_live_vm_with_an_expired_certificate_is_refused_with_the_date_as_the_reason() {
        let mut fx = AttestedEnv::new("live-dates");
        fx.vcek_der = b64_decode(EXPIRED_VCEK_B64);
        let fx = Arc::new(fx);
        let fx_tls = Arc::clone(&fx);
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, _, target, _| {
                let nonce = extract_nonce(target);
                Some((200, fx_tls.ratls_evidence(&nonce, "running", true)))
            }),
        );
        let api = start_relay_api(
            &fx,
            Arc::new(|| br#"{"vm_id":"vm-1a2b","public_ip":"127.0.0.1"}"#.to_vec()),
        );
        let cfg = fx.relay_cfg(&api.url(), tls.port());
        let live = AppLiveVerify {
            target: AppTarget {
                vm_id: VmId::parse("vm-1a2b").unwrap(),
            },
            compose_file: Some(fx.compose_path.clone()),
            compose_sha256: None,
            trust_api_compose: false,
            min_guest_release: None,
        };
        let cli = parse_cli(&["hippius", "version"]);
        with_ctx(&cli.global, Mode::Json, Asks::Never, |ctx| {
            for refused in [
                logs_with(ctx, &mk_logs(&fx, "vm-1a2b", None, None), &cfg).unwrap_err(),
                apps_verify_with(ctx, &live, &cfg, None).unwrap_err(),
            ] {
                assert_eq!(refused.code(), Code::Validation);
                let message = refused.message();
                assert!(message.contains("VCEK certificate"), "{message}");
                assert!(message.contains("clock"), "{message}");
            }
        });
    }

    fn check_logs_input_refusals(fx: &AttestedEnv, global: &crate::cli::Global) {
        let cfg = fx.relay_cfg("http://127.0.0.1:9", 9443);
        let bad_yaml = fx.dir.write("bad.yaml", b"not: [valid\n");
        let no_logs = fx.dir.write(
            "nologs.yaml",
            format!(
                "x-hippius:\n  version: 1\nservices:\n  web:\n    image: \"nginx@sha256:{}\"\n",
                "11".repeat(32)
            )
            .as_bytes(),
        );
        let other_key = fx
            .dir
            .write_private("other.key", format!("{}\n", hex_of(&[0x55; 32])).as_bytes());
        let mk = |compose_path: &std::path::Path,
                  key: &std::path::Path,
                  svc: &str,
                  tail: Option<u32>| AppLogs {
            target: AppTarget {
                vm_id: VmId::parse("vm-1a2b").unwrap(),
            },
            compose: ComposeFile {
                path: compose_path.to_path_buf(),
            },
            owner_key_file: key.to_path_buf(),
            service: svc.to_owned(),
            since: None,
            tail,
            min_guest_release: None,
        };
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            for bad in [
                mk(&fx.compose_path, &fx.owner_key_path, "web", Some(0)),
                mk(&bad_yaml, &fx.owner_key_path, "web", None),
                mk(&fx.compose_path, &fx.owner_key_path, "worker", None),
                mk(&no_logs, &fx.owner_key_path, "web", None),
                mk(&fx.compose_path, &other_key, "web", None),
            ] {
                assert_eq!(logs_with(ctx, &bad, &cfg).unwrap_err().code(), Code::Usage);
            }
        });
    }
}
