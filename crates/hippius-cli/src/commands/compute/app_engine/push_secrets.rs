//! `hipc compute app-engine apps push-secrets`: validates compose (`secrets_source == "owner"`)
//! and `--secrets-file` locally, confirms, warms manifest/OVMF/VCEK, waits for
//! `awaiting-secrets` with [`hippius::app_verify::IpGate`], verifies a fresh [`hippius::app_verify::KeptSession`]
//! on `tls://<public_ip>:9443` before signing `HIPPIUS_APP_OWNER_BODY_REQ_V1` and sending
//! `POST /secrets`, and then waits for `running` unless `--no-wait`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use hippius::app_verify::{
    CertExtension, Channel, Evidence, ExpectedCompose, IpGate, Level, NonceSource, OwnerHttpError,
    OwnerKey, RaTlsChannel, SpkiSource, VerifyInput, builtin_kernel_table, draw_nonce,
    fetch_ratls_evidence_gated, grammar, load_secrets_payload, quote, verify,
};
use hippius::routes::compute::{self, Vm, VmStatus};
use hippius::{Client, Error, Failure, Result, SideEffects, phrase, sha256_hex, view_of};
use serde_json::{Value, json};

use super::relay::{
    RelayConfig, RelayWarm, app_request, head_request, index_request, owner_http_error,
};
use super::verdict::require_channel_bound_app;
use super::verify::transport_err;
use super::{APPS_LIST_COMMAND, Compose, read_compose, unavailable_hint};
use crate::cli::AppPushSecrets;
use crate::commands::Printed;
use crate::commands::compute::launch::POLL_INTERVAL;
use crate::context::{Context, Write, WritePlan};

const OWNER_KEY_FLAG: &str = "--owner-key-file";
const SECRETS_FLAG: &str = "--secrets-file";
const PUSH_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

struct PreparedPush {
    compose: Compose,
    owner_key: OwnerKey,
    secret_count: usize,
    payload: zeroize::Zeroizing<Vec<u8>>,
    consequence: &'static str,
}

struct RelayRun<'a> {
    ctx: &'a Context<'a>,
    client: &'a Client,
    cfg: &'a RelayConfig,
    warm: RelayWarm,
    gate: IpGate,
}

pub(super) fn push_secrets(ctx: &Context<'_>, args: &AppPushSecrets) -> Result<Printed> {
    push_secrets_with(ctx, args, &RelayConfig::production()?, PUSH_WAIT_TIMEOUT)
}

fn prepare_push_inputs(ctx: &Context<'_>, args: &AppPushSecrets) -> Result<PreparedPush> {
    let compose = read_compose(&args.compose.path)?;
    compose.warn_of_invisible_bytes(ctx);
    let owner_key = OwnerKey::load(&args.owner_key_file, OWNER_KEY_FLAG)?;
    let parsed_compose = grammar::parse(compose.text.as_bytes()).map_err(|why| {
        Error::usage(
            format!("{} fails App Engine grammar v1: {}", compose.name, phrase::quote(&why)),
            "pass `--compose-file` a valid App Engine compose file with `x-hippius.secrets_source: owner`",
        )
    })?;
    if parsed_compose.x_hippius.effective_secrets_source() != grammar::SecretsSource::Owner {
        return Err(Error::usage(
            format!(
                "{} sets `x-hippius.secrets_source` to `bundle`, not `owner`",
                compose.name
            ),
            "use `hipc compute app-engine apps create --secrets-file` or `apps update --secrets-file` for `bundle` apps",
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
    let declared: BTreeSet<String> = parsed_compose
        .x_hippius
        .secret_names()
        .iter()
        .cloned()
        .collect();
    let payload = load_secrets_payload(
        &args.secrets_file,
        SECRETS_FLAG,
        &declared,
        parsed_compose.x_hippius.uses_derive_key(),
    )?;
    let consequence = match parsed_compose.x_hippius.effective_secrets_persistence() {
        grammar::SecretsPersistence::Sealed => {
            "the secrets are sent only after SEV-SNP RA-TLS attestation binds `:9443` to this VM \
             and compose, sealed to disk under the VM's VCEK-derived key, and the compose starts"
        }
        grammar::SecretsPersistence::Memory => {
            "the secrets are sent only after SEV-SNP RA-TLS attestation binds `:9443` to this VM \
             and compose, held in guest RAM only until reboot, and the compose starts"
        }
    };
    Ok(PreparedPush {
        compose,
        owner_key,
        secret_count: declared.len(),
        payload,
        consequence,
    })
}

pub(super) fn push_secrets_with(
    ctx: &Context<'_>,
    args: &AppPushSecrets,
    cfg: &RelayConfig,
    wait_timeout: Duration,
) -> Result<Printed> {
    let PreparedPush {
        compose,
        owner_key,
        secret_count,
        payload,
        consequence,
    } = prepare_push_inputs(ctx, args)?;

    let vm_id = args.target.vm_id.as_str();
    let count_u64 = u64::try_from(secret_count).unwrap_or(u64::MAX);
    let action = format!(
        "push {} over verified RA-TLS to the app `{vm_id}`",
        phrase::count(count_u64, "secret")
    );

    let client = ctx.load_authed_client()?;
    let (app_req, idx_req) = (app_request(vm_id), index_request());
    let hd_write_draft = head_request().provisions();
    let checked = match ctx.check_write(
        &client,
        &WritePlan::new(&[&app_req, &idx_req], &hd_write_draft),
    )? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let _confirmed = ctx.confirm_write(checked, &action, Some(consequence))?;

    let overall_deadline = Instant::now() + wait_timeout;
    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    warm.warm_latest(ctx, &client)?;
    let ip = wait_for_public_ip(ctx, &client, vm_id, overall_deadline)?;

    let mut run = RelayRun {
        ctx,
        client: &client,
        cfg,
        warm,
        gate: IpGate::with_timings(cfg.poll_gap, cfg.pre_keep_pause),
    };
    run.wait_for_awaiting_secrets(vm_id, &ip, overall_deadline)?;
    let session_spki = run.verify_and_post_secrets(
        vm_id,
        &ip,
        &compose,
        (&owner_key, &payload, overall_deadline),
    )?;
    drop(payload);

    let pushed_doc = json!({
        "vm_id": vm_id,
        "compose_sha256": compose.sha256,
        "spki_sha256": session_spki,
        "secrets_pushed": secret_count,
        "status": if args.no_wait { "secrets-pushed" } else { "running" },
    });
    if args.no_wait {
        return Ok(Printed::Document(pushed_doc));
    }
    run.wait_for_running(vm_id, &ip, &compose, (pushed_doc, overall_deadline))
}

fn wait_for_public_ip(
    ctx: &Context<'_>,
    client: &Client,
    vm_id: &str,
    deadline: Instant,
) -> Result<String> {
    let req = app_request(vm_id);
    loop {
        let doc = ctx
            .send(client, &req)
            .and_then(|r| r.document())
            .map_err(unavailable_hint)?;
        let vm: Vm = view_of(&doc);
        if matches!(
            vm.status,
            Some(VmStatus::Decommissioning | VmStatus::Decommissioned)
        ) || (vm.status == Some(VmStatus::Failed) && vm.boot_stalled != Some(true))
        {
            return Err(Error::new(
                Failure::Conflict,
                format!("the app `{vm_id}` failed before reaching `awaiting-secrets`"),
            )
            .with_hint(format!(
                "run `{APPS_LIST_COMMAND}` or `hipc compute app-engine apps get {vm_id}`"
            )));
        }
        let app: compute::App = view_of(&doc);
        if let Some(ip) = app.public_ip.filter(|s| !s.is_empty()) {
            return Ok(ip);
        }
        let now = Instant::now();
        if now + POLL_INTERVAL >= deadline {
            return Err(Error::new(
                Failure::Timeout,
                format!("the app `{vm_id}` had no `public_ip` before the timeout expired"),
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

impl RelayRun<'_> {
    fn wait_for_awaiting_secrets(
        &mut self,
        vm_id: &str,
        ip: &str,
        deadline: Instant,
    ) -> Result<()> {
        loop {
            let nonce = draw_nonce().map_err(Error::internal)?;
            let step_deadline = (Instant::now() + self.ctx.request_timeout()).min(deadline);
            match fetch_ratls_evidence_gated(
                &mut self.gate,
                ip,
                self.cfg.evidence_port,
                self.cfg.evidence_port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                step_deadline,
            ) {
                Ok((fetch, _)) => {
                    let _ = self.warm.warm_for_evidence(
                        self.ctx,
                        self.client,
                        self.cfg,
                        &fetch.evidence,
                    )?;
                    if let Ok((_, eb)) = Evidence::parse(&fetch.evidence) {
                        match eb.observation.state.as_str() {
                            "running" => {
                                return Err(Error::new(
                                    Failure::Conflict,
                                    format!("the app `{vm_id}` is already `running`"),
                                ));
                            }
                            "starting" => {}
                            _ => return Ok(()),
                        }
                    } else {
                        return Ok(());
                    }
                }
                Err(why) => {
                    if Instant::now() >= deadline || why.contains("overall deadline") {
                        return Err(Error::new(
                            Failure::Timeout,
                            format!(
                                "timed out waiting for `{vm_id}` at `{ip}:{}` to reach `awaiting-secrets`: {}",
                                self.cfg.evidence_port,
                                phrase::quote(&why)
                            ),
                        ));
                    }
                    let runtime_req = hippius::Request::to(&compute::APP_ENGINE_RUNTIME, [&vm_id])
                        .about(format!("get the runtime of the app `{vm_id}`"));
                    drop(self.ctx.send(self.client, &runtime_req));
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    Failure::Timeout,
                    format!("timed out waiting for `{vm_id}` to reach `awaiting-secrets`"),
                ));
            }
        }
    }

    fn verify_and_post_secrets(
        &mut self,
        vm_id: &str,
        ip: &str,
        compose: &Compose,
        (owner_key, payload, deadline): (&OwnerKey, &[u8], Instant),
    ) -> Result<String> {
        let nonce = draw_nonce().map_err(Error::internal)?;
        let step_deadline = (Instant::now() + self.ctx.request_timeout()).min(deadline);
        let (fetch, kept) = fetch_ratls_evidence_gated(
            &mut self.gate,
            ip,
            self.cfg.evidence_port,
            self.cfg.evidence_port,
            &nonce,
            quote::MAX_EVIDENCE_BYTES,
            true,
            step_deadline,
        )
        .map_err(|e| transport_err(&format!("open RA-TLS `:9443` session to `{vm_id}`"), &e))?;
        let mut session =
            kept.ok_or_else(|| Error::internal("RA-TLS session was not kept open"))?;
        let warmed =
            self.warm
                .warm_for_evidence(self.ctx, self.client, self.cfg, &fetch.evidence)?;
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
            roots: &self.cfg.roots,
            kernel_table: &kernel_table,
            kernel_table_sha256: &kernel_sha,
            allow_unknown_kernel: false,
        });
        if let Err(err) = require_channel_bound_app(&verdict, vm_id, &compose.sha256) {
            drop(session);
            return Err(err);
        }
        let state = verdict
            .facts
            .observation
            .as_ref()
            .map_or("unknown", |o| o.state.as_str());
        if state != "awaiting-secrets" {
            drop(session);
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "refusing to push secrets: attested runner state on `{vm_id}` is {}, not `awaiting-secrets`",
                    phrase::quote(state)
                ),
            ));
        }

        session.set_deadline((Instant::now() + self.ctx.request_timeout()).min(deadline));
        let spki_hex = sha256_hex(&fetch.spki_der);
        let pushed = session.push_secrets(vm_id, owner_key, payload);
        drop(session);
        self.gate.mark_touched();
        match pushed {
            Ok(()) => {
                self.ctx.mark_written();
                Ok(spki_hex)
            }
            Err(err) => {
                let partial = !matches!(
                    err,
                    OwnerHttpError::Refused {
                        status: 400..=499,
                        ..
                    }
                );
                let mut mapped = owner_http_error(&format!("push secrets to `{vm_id}`"), err);
                if partial {
                    self.ctx.mark_written();
                    mapped = mapped.with_side_effects(SideEffects::Partial);
                }
                Err(mapped)
            }
        }
    }
}

impl RelayRun<'_> {
    fn wait_for_running(
        &mut self,
        vm_id: &str,
        ip: &str,
        compose: &Compose,
        (mut pushed_doc, deadline): (Value, Instant),
    ) -> Result<Printed> {
        let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
        loop {
            let nonce = draw_nonce().map_err(Error::internal)?;
            let step_deadline = (Instant::now() + self.ctx.request_timeout()).min(deadline);
            let fetched = fetch_ratls_evidence_gated(
                &mut self.gate,
                ip,
                self.cfg.evidence_port,
                self.cfg.evidence_port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                step_deadline,
            );
            match fetched {
                Ok((fetch, _)) => {
                    let warmed = self.warm.warm_for_evidence(
                        self.ctx,
                        self.client,
                        self.cfg,
                        &fetch.evidence,
                    )?;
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
                        roots: &self.cfg.roots,
                        kernel_table: &kernel_table,
                        kernel_table_sha256: &kernel_sha,
                        allow_unknown_kernel: false,
                    });
                    require_channel_bound_app(&verdict, vm_id, &compose.sha256)
                        .map_err(|e| e.with_side_effects(SideEffects::Partial))?;
                    if verdict.level == Level::Running {
                        if let Value::Object(map) = &mut pushed_doc
                            && let Ok(v) = serde_json::to_value(&verdict)
                        {
                            map.insert("verdict".to_owned(), v);
                        }
                        return Ok(Printed::Document(pushed_doc));
                    }
                }
                Err(why) if Instant::now() >= deadline || why.contains("overall deadline") => {
                    if let Value::Object(map) = &mut pushed_doc {
                        map.insert("status".to_owned(), "secrets-pushed".into());
                    }
                    return Err(Error::new(
                        Failure::Timeout,
                        format!(
                            "secrets were pushed to `{vm_id}`, and it did not reach `running` before the timeout: {}",
                            phrase::quote(&why)
                        ),
                    )
                    .after_write(pushed_doc));
                }
                Err(_) => {}
            }
            if Instant::now() >= deadline {
                if let Value::Object(map) = &mut pushed_doc {
                    map.insert("status".to_owned(), "secrets-pushed".into());
                }
                return Err(Error::new(
                    Failure::Timeout,
                    format!("secrets were pushed to `{vm_id}`, and it did not reach `running` before the timeout"),
                )
                .after_write(pushed_doc));
            }
        }
    }
}
