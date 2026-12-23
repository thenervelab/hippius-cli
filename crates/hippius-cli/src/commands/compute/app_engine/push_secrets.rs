//! `hippius compute app-engine apps push-secrets`: validates compose (`secrets_source == "owner"`)
//! and `--secrets-file` locally, confirms, warms manifest/OVMF/VCEK, waits for
//! `awaiting-secrets` with [`hippius::app_verify::IpGate`], verifies a fresh [`hippius::app_verify::KeptSession`]
//! on `tls://<public_ip>:9443` before signing `HIPPIUS_APP_OWNER_BODY_REQ_V1` and sending
//! `POST /secrets`, and then waits for `running` unless `--no-wait`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use hippius::app_verify::{
    Evidence, FetchError, FetchErrorKind, IpGate, Level, OwnerHttpError, OwnerKey, Verdict,
    draw_nonce, fetch_ratls_evidence_gated, grammar, load_secrets_payload, quote,
};
use hippius::routes::compute::{Vm, VmStatus};
use hippius::{Client, Error, Failure, Result, SideEffects, phrase, sha256_hex, view_of};
use serde_json::{Value, json};

use super::dry_run::{EvidenceAt, OwnerCalls, RelayPlan, relay_dry_run};
use super::relay::{
    BoundRelay, RelayConfig, RelayWarm, app_request, head_request, index_request, owner_http_error,
    public_ip,
};
use super::verdict::warn_if_floor_is_behind;
use super::verify::transport_err;
use super::{APPS_LIST_COMMAND, Compose, read_compose, unavailable_hint};
use crate::cli::AppPushSecrets;
use crate::commands::Printed;
use crate::commands::compute::launch::POLL_INTERVAL;
use crate::commands::poll::{Schedule, Turn, Wait, poll_until};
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

/// The push once the app has its address: the relay, the gate that paces the reads of the
/// app's address, and the app.
struct RelayRun<'a> {
    relay: BoundRelay<'a>,
    gate: IpGate,
    vm_id: &'a str,
    ip: String,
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
            "use `hippius compute app-engine apps create --secrets-file` or `apps update --secrets-file` for `bundle` apps",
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
    let action = format!(
        "push {} over verified RA-TLS to the app `{vm_id}`",
        phrase::count(secret_count as u64, "secret")
    );

    let client = cfg.load_client(ctx)?;
    let (app_req, idx_req) = (app_request(vm_id), index_request());
    let hd_write_draft = head_request().provisions();
    let checked = match ctx.check_write(
        &client,
        &WritePlan::new(&[&app_req, &idx_req], &hd_write_draft),
    )? {
        // The checks above are the real run's; the document lists every request it sends.
        Write::DryRun(_) => {
            let plan = RelayPlan {
                vm_id,
                index_first: true,
                warms_latest: true,
                evidence_at: EvidenceAt::Tls,
                owner: OwnerCalls::PushSecrets {
                    waits: !args.no_wait,
                },
            };
            return relay_dry_run(ctx, &client, cfg, &plan).map(Printed::from);
        }
        Write::Checked(checked) => checked,
    };
    let _confirmed = ctx.confirm_write(checked, &action, Some(consequence))?;

    let overall_deadline = Instant::now() + wait_timeout;
    let mut warm = RelayWarm::fetch_index(ctx, &client, cfg)?;
    let floor = warm.resolve_min_guest_release(ctx, &client, args.min_guest_release)?;
    warm.warm_latest(ctx, &client)?;
    let ip = wait_for_public_ip(ctx, &client, vm_id, overall_deadline)?;

    let mut run = RelayRun {
        relay: BoundRelay {
            ctx,
            client: &client,
            cfg,
            warm,
            floor,
        },
        gate: IpGate::with_timings(cfg.poll_gap, cfg.pre_keep_pause),
        vm_id,
        ip,
    };
    run.wait_for_awaiting_secrets(overall_deadline)?;
    let session_spki =
        run.verify_and_post_secrets(&compose, &owner_key, &payload, overall_deadline)?;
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
    run.wait_for_running(&compose, pushed_doc, overall_deadline)
}

/// Reads the app until its document gives a `public_ip`, through up to
/// [`MAX_POLL_FAILURES`](crate::commands::poll::MAX_POLL_FAILURES) retryable failures in a row
/// (tenet 4). An app that failed or is being removed ends the wait as `conflict`.
fn wait_for_public_ip(
    ctx: &Context<'_>,
    client: &Client,
    vm_id: &str,
    deadline: Instant,
) -> Result<String> {
    let schedule = Schedule {
        first: Duration::ZERO,
        interval: POLL_INTERVAL,
        deadline,
    };
    let wait = PublicIpWait { vm_id, ip: None };
    poll_until(ctx, client, &app_request(vm_id), schedule, wait)
}

/// The wait for the app's `public_ip`: the address, once a read gave it.
struct PublicIpWait<'a> {
    vm_id: &'a str,
    ip: Option<String>,
}

impl Wait for PublicIpWait<'_> {
    type Output = String;

    fn next(&mut self) -> Turn<String> {
        self.ip.take().map_or(Turn::Poll, |ip| Turn::Stop(Ok(ip)))
    }

    fn take(&mut self, answer: Value) -> Result<()> {
        let vm: Vm = view_of(&answer);
        if matches!(
            vm.status,
            Some(VmStatus::Decommissioning | VmStatus::Decommissioned)
        ) || (vm.status == Some(VmStatus::Failed) && vm.boot_stalled != Some(true))
        {
            let vm_id = self.vm_id;
            return Err(Error::new(
                Failure::Conflict,
                format!("the app `{vm_id}` failed before reaching `awaiting-secrets`"),
            )
            .with_hint(format!(
                "run `{APPS_LIST_COMMAND}` or `hippius compute app-engine apps get {vm_id}`"
            )));
        }
        self.ip = public_ip(&view_of(&answer))?.map(|ip| ip.to_string());
        Ok(())
    }

    fn timed_out(self) -> Result<String> {
        Err(Error::new(
            Failure::Timeout,
            format!(
                "the app `{}` had no `public_ip` before the timeout expired",
                self.vm_id
            ),
        ))
    }

    fn failed(self, error: Error) -> Error {
        unavailable_hint(error)
    }
}

/// Whether a failed evidence read ends a wait whose deadline is `deadline`: the deadline has
/// passed, or the read timed out with all the time the wait had left.
fn wait_is_over(why: &FetchError, step_deadline: Instant, deadline: Instant) -> bool {
    Instant::now() >= deadline
        || (why.kind() == FetchErrorKind::Timeout && step_deadline >= deadline)
}

impl RelayRun<'_> {
    /// The deadline of one read: the request timeout, within the wait's `deadline`.
    fn step_deadline(&self, deadline: Instant) -> Instant {
        (Instant::now() + self.relay.ctx.request_timeout()).min(deadline)
    }

    fn wait_for_awaiting_secrets(&mut self, deadline: Instant) -> Result<()> {
        let (vm_id, ip, port) = (self.vm_id, &self.ip, self.relay.cfg.evidence_port);
        loop {
            let nonce = draw_nonce().map_err(Error::internal)?;
            let step_deadline = self.step_deadline(deadline);
            match fetch_ratls_evidence_gated(
                &mut self.gate,
                ip,
                port,
                port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                step_deadline,
            ) {
                Ok((fetch, _)) => {
                    let relay = &mut self.relay;
                    let _ = relay.warm.warm_for_evidence(
                        relay.ctx,
                        relay.client,
                        relay.cfg,
                        &fetch.evidence,
                    )?;
                    let Ok((_, eb)) = Evidence::parse(&fetch.evidence) else {
                        return Ok(());
                    };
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
                }
                Err(why) if wait_is_over(&why, step_deadline, deadline) => {
                    return Err(Error::new(
                        Failure::Timeout,
                        format!(
                            "timed out waiting for `{vm_id}` at `{ip}:{port}` to reach `awaiting-secrets`: {}",
                            phrase::quote(why.message())
                        ),
                    ));
                }
                // The app is not answering yet; the gate paces the next read.
                Err(_) => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    Failure::Timeout,
                    format!("timed out waiting for `{vm_id}` to reach `awaiting-secrets`"),
                ));
            }
        }
    }

    /// Verifies a fresh RA-TLS session to the app, and sends the secrets on it once its
    /// evidence binds it to the app in `awaiting-secrets`. Returns the session's SPKI hash.
    fn verify_and_post_secrets(
        &mut self,
        compose: &Compose,
        owner_key: &OwnerKey,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<String> {
        let vm_id = self.vm_id;
        let nonce = draw_nonce().map_err(Error::internal)?;
        let step_deadline = self.step_deadline(deadline);
        let port = self.relay.cfg.evidence_port;
        let (fetch, kept) = fetch_ratls_evidence_gated(
            &mut self.gate,
            &self.ip,
            port,
            port,
            &nonce,
            quote::MAX_EVIDENCE_BYTES,
            true,
            step_deadline,
        )
        .map_err(|e| transport_err(&format!("open RA-TLS `:9443` session to `{vm_id}`"), &e))?;
        let mut session =
            kept.expect("fetch_ratls_evidence_gated keeps the session when keep is true");
        let verdict = self.relay.verify_bound(vm_id, compose, &fetch, nonce)?;
        warn_if_floor_is_behind(self.relay.ctx, &verdict, &self.relay.floor);
        let state = verdict
            .facts
            .observation
            .as_ref()
            .map_or("unknown", |o| o.state.as_str());
        if state != "awaiting-secrets" {
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "refusing to push secrets: attested runner state on `{vm_id}` is {}, not `awaiting-secrets`",
                    phrase::quote(state)
                ),
            ));
        }

        session.set_deadline(self.step_deadline(deadline));
        let spki_hex = sha256_hex(&fetch.spki_der);
        let pushed = session.push_secrets(vm_id, owner_key, payload);
        drop(session);
        self.gate.mark_touched();
        match pushed {
            Ok(()) => {
                self.relay.ctx.mark_written();
                Ok(spki_hex)
            }
            Err(err) => {
                // A runner's 4xx refused the secrets; any other failure may have come after
                // they arrived, so a retry could provision them twice.
                let refused = matches!(
                    err,
                    OwnerHttpError::Refused {
                        status: 400..=499,
                        ..
                    }
                );
                let mapped = owner_http_error(&format!("push secrets to `{vm_id}`"), err);
                if refused {
                    return Err(mapped);
                }
                self.relay.ctx.mark_written();
                Err(mapped
                    .with_side_effects(SideEffects::Partial)
                    .not_retryable())
            }
        }
    }

    /// Waits for the app to reach `running` after the push. Every failure, the timeout
    /// included, prints `pushed_doc` with `status` `secrets-pushed` and `side_effects`
    /// `partial` (tenet 3): the secrets were delivered.
    fn wait_for_running(
        &mut self,
        compose: &Compose,
        mut pushed_doc: Value,
        deadline: Instant,
    ) -> Result<Printed> {
        match self.poll_until_running(compose, deadline) {
            Ok(verdict) => {
                if let Value::Object(map) = &mut pushed_doc
                    && let Ok(v) = serde_json::to_value(&verdict)
                {
                    map.insert("verdict".to_owned(), v);
                }
                Ok(Printed::Document(pushed_doc))
            }
            Err(err) => {
                if let Value::Object(map) = &mut pushed_doc {
                    map.insert("status".to_owned(), "secrets-pushed".into());
                }
                Err(err.after_write(pushed_doc))
            }
        }
    }

    fn poll_until_running(&mut self, compose: &Compose, deadline: Instant) -> Result<Verdict> {
        let (vm_id, port) = (self.vm_id, self.relay.cfg.evidence_port);
        loop {
            let nonce = draw_nonce().map_err(Error::internal)?;
            let step_deadline = self.step_deadline(deadline);
            let fetched = fetch_ratls_evidence_gated(
                &mut self.gate,
                &self.ip,
                port,
                port,
                &nonce,
                quote::MAX_EVIDENCE_BYTES,
                false,
                step_deadline,
            );
            match fetched {
                Ok((fetch, _)) => {
                    let verdict = self.relay.verify_bound(vm_id, compose, &fetch, nonce)?;
                    if verdict.level == Level::Running {
                        return Ok(verdict);
                    }
                }
                Err(why) if wait_is_over(&why, step_deadline, deadline) => {
                    return Err(Error::new(
                        Failure::Timeout,
                        format!(
                            "secrets were pushed to `{vm_id}`, and it did not reach `running` before the timeout: {}",
                            phrase::quote(why.message())
                        ),
                    ));
                }
                Err(_) => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::new(
                    Failure::Timeout,
                    format!(
                        "secrets were pushed to `{vm_id}`, and it did not reach `running` before the timeout"
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hippius::Code;

    use super::super::test_support::{
        AttestedEnv, TlsMock, extract_nonce, hex_of, parse_cli, with_ctx,
    };
    use super::*;
    use crate::cli::{AppTarget, ComposeFile, VmId};
    use crate::output::Mode;
    use crate::spec::Asks;

    // A stalled answer never comes in the life of a test: the reads that meet it end at
    // `--request-timeout 1`, and every other read of these local mocks takes milliseconds.
    // The waits are long, so no assertion depends on how long a step takes.
    const STALL_FOREVER: Duration = Duration::from_secs(600);
    const LONG_WAIT: Duration = Duration::from_secs(60);
    // The warm-failure scenarios below race a stalled KDS read against the wait itself.
    const STALL: Duration = Duration::from_millis(3000);

    fn make_args(
        fx: &AttestedEnv,
        vm: &str,
        compose: &std::path::Path,
        no_wait: bool,
    ) -> AppPushSecrets {
        AppPushSecrets {
            target: AppTarget {
                vm_id: VmId::parse(vm).unwrap(),
            },
            compose: ComposeFile {
                path: compose.to_path_buf(),
            },
            owner_key_file: fx.owner_key_path.clone(),
            secrets_file: fx.secrets_path.clone(),
            no_wait,
            min_guest_release: None,
        }
    }

    #[test]
    fn push_secrets_validates_inputs_dry_run_and_public_ip_polling() {
        let fx = Arc::new(AttestedEnv::new("push-1"));
        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);
        let dry_cli = parse_cli(&["hippius", "--dry-run", "version"]);

        let bad_yaml = fx.dir.write("bad.yaml", b"not: [valid\n");
        let other_key = fx
            .dir
            .write_private("other.key", format!("{}\n", hex_of(&[0x33; 32])).as_bytes());
        let mem_compose = fx.compose_yaml.replace(
            "secrets_source: \"owner\"\n",
            "secrets_source: \"owner\"\n  secrets_persistence: \"memory\"\n",
        );
        let mem_path = fx.dir.write("mem.yaml", mem_compose.as_bytes());

        let app_step = Arc::new(AtomicUsize::new(0));
        let step_bg = Arc::clone(&app_step);
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(move || {
                let s = step_bg.fetch_add(1, Ordering::Relaxed);
                let doc = match s {
                    0 => json!({"vm_id": "vm-1a2b", "status": "failed", "boot_stalled": false}),
                    1 | 2 => {
                        json!({"vm_id": "vm-1a2b", "status": "provisioning", "public_ip": null})
                    }
                    _ => json!({"vm_id": "vm-1a2b", "status": "running", "public_ip": "127.0.0.1"}),
                };
                serde_json::to_vec(&doc).unwrap()
            }),
        );
        let cfg_dead = fx.relay_cfg(&api.url(), 9);
        let base_args = make_args(&fx, "vm-1a2b", &fx.compose_path, true);
        with_ctx(&dry_cli.global, Mode::Json, Asks::Always, |ctx| {
            assert!(push_secrets_with(ctx, &base_args, &cfg_dead, Duration::from_secs(1)).is_ok());
            let mem_args = make_args(&fx, "vm-1a2b", &mem_path, true);
            assert!(push_secrets_with(ctx, &mem_args, &cfg_dead, Duration::from_secs(1)).is_ok());
        });
        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            let bad1 = make_args(&fx, "vm-1a2b", &bad_yaml, true);
            assert_eq!(
                push_secrets_with(ctx, &bad1, &cfg_dead, Duration::from_secs(1))
                    .unwrap_err()
                    .code(),
                Code::Usage
            );
            let mut bad2 = make_args(&fx, "vm-1a2b", &fx.compose_path, true);
            bad2.owner_key_file = other_key;
            assert_eq!(
                push_secrets_with(ctx, &bad2, &cfg_dead, Duration::from_secs(1))
                    .unwrap_err()
                    .code(),
                Code::Usage
            );
            let mut bad3 = make_args(&fx, "vm-1a2b", &fx.compose_path, true);
            bad3.secrets_file = fx.dir.write_private("empty-sec.json", b"{}");
            assert_eq!(
                push_secrets_with(ctx, &bad3, &cfg_dead, Duration::from_secs(1))
                    .unwrap_err()
                    .code(),
                Code::Usage
            );

            // s=0: failed VM -> Conflict.
            assert_eq!(
                push_secrets_with(ctx, &base_args, &cfg_dead, Duration::from_secs(1))
                    .unwrap_err()
                    .code(),
                Code::Conflict
            );
            // s=1 and s=2: public_ip null, read once more at the deadline -> Timeout.
            assert_eq!(
                push_secrets_with(ctx, &base_args, &cfg_dead, Duration::from_millis(50))
                    .unwrap_err()
                    .code(),
                Code::Timeout
            );
            // s=3 gets public_ip, then times out connecting to port 9.
            assert_eq!(
                push_secrets_with(ctx, &base_args, &cfg_dead, Duration::from_millis(2150))
                    .unwrap_err()
                    .code(),
                Code::Timeout
            );
        });
        let bill_cli = parse_cli(&[
            "hippius",
            "--billing",
            "bill_0123456789abcdef0123",
            "--yes",
            "version",
        ]);
        with_ctx(&bill_cli.global, Mode::Json, Asks::Always, |ctx| {
            assert_eq!(
                push_secrets_with(ctx, &base_args, &cfg_dead, Duration::from_secs(1))
                    .unwrap_err()
                    .code(),
                Code::BillingScopeUnsupported
            );
        });
    }

    #[test]
    fn push_secrets_covers_awaiting_secrets_and_post_refusal_branches() {
        let fx = Arc::new(AttestedEnv::new("push-2"));
        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(|| {
                br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec()
            }),
        );

        let scenario = Arc::new(AtomicUsize::new(0));
        let step = Arc::new(AtomicUsize::new(0));
        let sc_bg = Arc::clone(&scenario);
        let st_bg = Arc::clone(&step);
        let fx_tls = Arc::clone(&fx);
        let tls_ext = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, method, target, _| {
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "33".repeat(32)})).unwrap(),
                    ));
                }
                if method == "POST" {
                    return match sc_bg.load(Ordering::Relaxed) {
                        5 => Some((409, br#"{"error":"already"}"#.to_vec())),
                        6 => Some((503, br#"{"error":"busy"}"#.to_vec())),
                        // A success answer over the 1 KiB a nonce answer may take.
                        _ => {
                            let long = json!({"ok": true, "note": "x".repeat(2048)});
                            Some((200, serde_json::to_vec(&long).unwrap()))
                        }
                    };
                }
                let nonce = extract_nonce(target);
                let s = st_bg.fetch_add(1, Ordering::Relaxed);
                match (sc_bg.load(Ordering::Relaxed), s) {
                    (0, _) => Some((200, fx_tls.ratls_evidence(&nonce, "running", true))),
                    (2, 1) | (3, 0) => Some((200, b"not-json".to_vec())),
                    (2, _) => None,
                    (1 | 3, _) => Some((200, fx_tls.ratls_evidence(&nonce, "starting", true))),
                    _ => Some((200, fx_tls.ratls_evidence(&nonce, "awaiting-secrets", true))),
                }
            }),
        );
        let cfg = fx.relay_cfg(&api.url(), tls_ext.port());
        let args = make_args(&fx, "vm-1a2b", &fx.compose_path, true);
        let dur = Duration::from_secs(3);

        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            assert_eq!(
                push_secrets_with(ctx, &args, &cfg, dur).unwrap_err().code(),
                Code::Conflict
            );

            scenario.store(1, Ordering::Relaxed);
            step.store(0, Ordering::Relaxed);
            assert_eq!(
                push_secrets_with(ctx, &args, &cfg, Duration::from_millis(70))
                    .unwrap_err()
                    .code(),
                Code::Timeout
            );

            scenario.store(2, Ordering::Relaxed);
            step.store(0, Ordering::Relaxed);
            assert!(push_secrets_with(ctx, &args, &cfg, dur).is_err());

            scenario.store(3, Ordering::Relaxed);
            step.store(0, Ordering::Relaxed);
            assert_eq!(
                push_secrets_with(ctx, &args, &cfg, dur).unwrap_err().code(),
                Code::Conflict
            );

            scenario.store(4, Ordering::Relaxed);
            step.store(0, Ordering::Relaxed);
            let wrong_vm = make_args(&fx, "vm-9999", &fx.compose_path, true);
            assert_eq!(
                push_secrets_with(ctx, &wrong_vm, &cfg, dur)
                    .unwrap_err()
                    .code(),
                Code::Validation
            );

            scenario.store(5, Ordering::Relaxed);
            let e409 = push_secrets_with(ctx, &args, &cfg, dur).unwrap_err();
            assert_eq!(e409.code(), Code::Conflict);
            assert!(matches!(e409.side_effects(), SideEffects::None));

            scenario.store(6, Ordering::Relaxed);
            let e503 = push_secrets_with(ctx, &args, &cfg, dur).unwrap_err();
            assert_eq!(e503.code(), Code::Unavailable);
            assert!(matches!(e503.side_effects(), SideEffects::Partial));
            // The secrets may have arrived: a retry could provision them twice.
            assert!(!e503.is_retryable());

            scenario.store(7, Ordering::Relaxed);
            assert!(matches!(
                push_secrets_with(ctx, &args, &cfg, dur).unwrap(),
                Printed::Document(doc) if doc["status"] == "secrets-pushed"
            ));
        });
    }

    #[test]
    fn push_secrets_covers_wait_for_running_success_and_timeout_branches() {
        let fx = Arc::new(AttestedEnv::new("push-3"));
        let yes_cli = parse_cli(&["hippius", "--yes", "--request-timeout", "1", "version"]);
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(|| {
                br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec()
            }),
        );

        let dyn_cert = fx.dir.path().join("dyn.crt");
        std::fs::copy(&fx.ratls_cert_pem, &dyn_cert).unwrap();
        let dyn_bg = dyn_cert.clone();
        let bare_bg = fx.bare_cert_pem.clone();
        let scenario = Arc::new(AtomicUsize::new(0));
        let step = Arc::new(AtomicUsize::new(0));
        let sc_bg = Arc::clone(&scenario);
        let st_bg = Arc::clone(&step);
        let fx_h = Arc::clone(&fx);
        let tls = TlsMock::start(
            &dyn_cert,
            &fx.ratls_key_pem,
            Arc::new(move |_, method: &str, target: &str, _: &[u8]| {
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "44".repeat(32)})).unwrap(),
                    ));
                }
                if method == "POST" {
                    if sc_bg.load(Ordering::Relaxed) == 1 {
                        std::fs::copy(&bare_bg, &dyn_bg).unwrap();
                    }
                    return Some((200, br#"{"ok":true}"#.to_vec()));
                }
                let nonce = extract_nonce(target);
                let s = st_bg.fetch_add(1, Ordering::Relaxed);
                match (sc_bg.load(Ordering::Relaxed), s) {
                    (0, 0) => Some((200, fx_h.ratls_evidence(&nonce, "starting", true))),
                    (0, 1 | 2 | 4) | (_, 0 | 1) => {
                        Some((200, fx_h.ratls_evidence(&nonce, "awaiting-secrets", true)))
                    }
                    (0, 3) => None,
                    (0 | 1, _) => Some((200, fx_h.ratls_evidence(&nonce, "running", true))),
                    (2, _) => {
                        std::thread::sleep(STALL_FOREVER);
                        None
                    }
                    _ => {
                        std::thread::sleep(STALL_FOREVER);
                        Some((200, fx_h.ratls_evidence(&nonce, "awaiting-secrets", true)))
                    }
                }
            }),
        );
        let cfg = fx.relay_cfg(&api.url(), tls.port());
        let args = make_args(&fx, "vm-1a2b", &fx.compose_path, false);

        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            assert!(matches!(
                push_secrets_with(ctx, &args, &cfg, Duration::from_secs(4)).unwrap(),
                Printed::Document(doc) if doc["status"] == "running" && doc["verdict"]["level"] == "running"
            ));
            // Scenario 1 swaps to bare cert on POST, covering CertExtension::Absent in wait_for_running.
            scenario.store(1, Ordering::Relaxed);
            step.store(0, Ordering::Relaxed);
            let e_bad = push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3)).unwrap_err();
            assert_eq!(e_bad.code(), Code::Validation);
            assert!(matches!(e_bad.side_effects(), SideEffects::Partial));
            // The pushed secrets are kept on stdout, whatever failed after the push.
            let kept = e_bad
                .stdout()
                .expect("a failure after the push prints its record");
            assert_eq!(kept["status"], "secrets-pushed");
            assert_eq!(kept["secrets_pushed"], 1);
            // With bare cert still active, verify_and_post_secrets covers CertExtension::Absent too.
            step.store(0, Ordering::Relaxed);
            assert_eq!(
                push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3))
                    .unwrap_err()
                    .code(),
                Code::Validation
            );

            std::fs::copy(&fx.ratls_cert_pem, &dyn_cert).unwrap();
            // Each stalled read ends at the request timeout, and the wait goes on to its
            // own deadline: a short one, so the test does not wait out a long one.
            for sc in [2_usize, 3] {
                scenario.store(sc, Ordering::Relaxed);
                step.store(0, Ordering::Relaxed);
                let e_to = push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3)).unwrap_err();
                assert_eq!(e_to.code(), Code::Timeout, "{sc}: {}", e_to.message());
                assert!(matches!(e_to.side_effects(), SideEffects::Partial));
                assert!(
                    e_to.stdout()
                        .is_some_and(|doc| doc["status"] == "secrets-pushed")
                );
            }
        });
    }

    // Tenet 4: the wait for the address reads through up to three retryable failures in a
    // row, as the launch wait does, instead of ending on the first 503.
    #[test]
    fn the_wait_for_the_address_reads_through_a_passing_outage() {
        use super::super::test_support::ApiMock;

        let reads = Arc::new(AtomicUsize::new(0));
        let reads_bg = Arc::clone(&reads);
        let api = ApiMock::start(Arc::new(move |_, _| {
            match reads_bg.fetch_add(1, Ordering::Relaxed) {
                0 | 1 => (503, "application/json", br#"{"detail":"busy"}"#.to_vec()),
                _ => (
                    200,
                    "application/json",
                    br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec(),
                ),
            }
        }));
        let fx = AttestedEnv::new("push-ip-outage");
        let cfg = fx.relay_cfg(&api.url(), 9);
        let cli = parse_cli(&["hippius", "--yes", "version"]);
        with_ctx(&cli.global, Mode::Json, Asks::Always, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            let deadline = Instant::now() + LONG_WAIT;
            let ip = wait_for_public_ip(ctx, &client, "vm-1a2b", deadline).unwrap();
            assert_eq!(ip, "127.0.0.1");
        });
        assert_eq!(reads.load(Ordering::Relaxed), 3);

        // A failure that is not retryable ends the wait at once.
        let gone = ApiMock::start(Arc::new(|_, _| {
            (
                404,
                "application/json",
                br#"{"detail":"Not found."}"#.to_vec(),
            )
        }));
        let cfg = fx.relay_cfg(&gone.url(), 9);
        with_ctx(&cli.global, Mode::Json, Asks::Always, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            let deadline = Instant::now() + LONG_WAIT;
            let error = wait_for_public_ip(ctx, &client, "vm-1a2b", deadline).unwrap_err();
            assert_eq!(error.code(), Code::NotFound, "{}", error.message());
        });
    }

    // A wait whose deadline has passed when the evidence fetch fails is a timeout that names
    // the address it waited on, whatever the fetch's own error: the loop does not depend on
    // how long a refused connection takes on the runner.
    #[test]
    fn a_failed_fetch_after_the_deadline_is_a_timeout() {
        let fx = Arc::new(AttestedEnv::new("push-deadline"));
        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(|| {
                br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec()
            }),
        );
        let cfg = fx.relay_cfg(&api.url(), 9);
        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            let warm = RelayWarm::fetch_index(ctx, &client, &cfg).unwrap();
            // The app's answer gives the address, as in a real push.
            let later = Instant::now() + Duration::from_secs(5);
            let ip = wait_for_public_ip(ctx, &client, "vm-1a2b", later).unwrap();
            let mut run = RelayRun {
                relay: BoundRelay {
                    ctx,
                    client: &client,
                    cfg: &cfg,
                    warm,
                    floor: super::super::relay::GuestFloor {
                        given: Some(0),
                        newest: std::collections::BTreeMap::new(),
                        partial: false,
                    },
                },
                gate: IpGate::with_timings(cfg.poll_gap, cfg.pre_keep_pause),
                vm_id: "vm-1a2b",
                ip,
            };
            let error = run.wait_for_awaiting_secrets(Instant::now()).unwrap_err();
            let message = error.message();
            assert_eq!(error.code(), Code::Timeout, "{message}");
            let expected = "timed out waiting for `vm-1a2b` at `127.0.0.1:9`";
            assert!(message.starts_with(expected), "{message}");
        });
    }

    // A VM that stops answering is a timeout, not a failed attestation or an unreachable host.
    #[test]
    fn push_secrets_reports_a_stalled_vm_as_a_timeout() {
        let fx = Arc::new(AttestedEnv::new("push-stall"));
        let yes_cli = parse_cli(&["hippius", "--yes", "--request-timeout", "1", "version"]);
        let api = super::super::test_support::start_relay_api(
            &fx,
            Arc::new(|| {
                br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec()
            }),
        );
        let scenario = Arc::new(AtomicUsize::new(0));
        let step = Arc::new(AtomicUsize::new(0));
        let sc_bg = Arc::clone(&scenario);
        let st_bg = Arc::clone(&step);
        let fx_tls = Arc::clone(&fx);
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, method, target, _| {
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "77".repeat(32)})).unwrap(),
                    ));
                }
                let sc = sc_bg.load(Ordering::Relaxed);
                if method == "POST" {
                    std::thread::sleep(STALL_FOREVER);
                    return None;
                }
                let nonce = extract_nonce(target);
                if sc == 0 && st_bg.fetch_add(1, Ordering::Relaxed) == 1 {
                    std::thread::sleep(STALL_FOREVER);
                    return None;
                }
                Some((200, fx_tls.ratls_evidence(&nonce, "awaiting-secrets", true)))
            }),
        );
        let cfg = fx.relay_cfg(&api.url(), tls.port());
        let args = make_args(&fx, "vm-1a2b", &fx.compose_path, true);

        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            // The session that would carry the secrets stalls: nothing was sent.
            let e_open = push_secrets_with(ctx, &args, &cfg, LONG_WAIT).unwrap_err();
            assert_eq!(e_open.code(), Code::Timeout, "{}", e_open.message());
            assert!(matches!(e_open.side_effects(), SideEffects::None));
            // The POST of the secrets stalls: they may have arrived.
            scenario.store(1, Ordering::Relaxed);
            let e_post = push_secrets_with(ctx, &args, &cfg, LONG_WAIT).unwrap_err();
            assert_eq!(e_post.code(), Code::Timeout, "{}", e_post.message());
            assert!(matches!(e_post.side_effects(), SideEffects::Partial));
            assert!(!e_post.is_retryable());
        });
    }

    /// Issue 144: the dry run lists the requests a real run sends, in the order it first sends
    /// each, the reads of the trust material and the requests to the VM included.
    #[test]
    fn push_secrets_dry_run_lists_what_a_real_run_sends() {
        use std::sync::Mutex;

        use super::super::test_support::ApiMock;

        let fx = Arc::new(AttestedEnv::new("push-plan"));
        let sent: Arc<Mutex<Vec<String>>> = Arc::default();
        let (fx_api, sent_api) = (Arc::clone(&fx), Arc::clone(&sent));
        let api = ApiMock::start(Arc::new(move |method, target| {
            sent_api.lock().unwrap().push(format!("{method} {target}"));
            match target {
                t if t.ends_with("/index.json") => {
                    (200, "application/json", fx_api.index_bytes.clone())
                }
                t if t.ends_with("/index-head.json") => {
                    (200, "application/json", fx_api.head_bytes.clone())
                }
                t if t.ends_with(&format!("/{}.json", fx_api.manifest_sha)) => {
                    (200, "application/json", fx_api.manifest_bytes.clone())
                }
                t if t.ends_with(&format!("/artefacts/{}", fx_api.ovmf_sha)) => {
                    (200, "application/octet-stream", fx_api.ovmf.clone())
                }
                t if t.contains("/kds/") => {
                    (200, "application/octet-stream", fx_api.vcek_der.clone())
                }
                _ => (
                    200,
                    "application/json",
                    br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec(),
                ),
            }
        }));
        let (fx_tls, sent_tls) = (Arc::clone(&fx), Arc::clone(&sent));
        let pushed = Arc::new(AtomicUsize::new(0));
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, method, target, _| {
                sent_tls.lock().unwrap().push(format!("{method} {target}"));
                if target.ends_with("/nonce") {
                    let nonce = json!({"nonce": "55".repeat(32)});
                    return Some((200, serde_json::to_vec(&nonce).unwrap()));
                }
                if method == "POST" {
                    pushed.store(1, Ordering::Relaxed);
                    return Some((200, br#"{"ok":true}"#.to_vec()));
                }
                let state = ["awaiting-secrets", "running"][pushed.load(Ordering::Relaxed)];
                let ev = fx_tls.ratls_evidence(&extract_nonce(target), state, false);
                Some((200, ev))
            }),
        );
        let cfg = fx.relay_cfg(&api.url(), tls.port());
        let args = make_args(&fx, "vm-1a2b", &fx.compose_path, false);

        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);
        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            push_secrets_with(ctx, &args, &cfg, Duration::from_secs(20)).unwrap();
        });
        let dry_cli = parse_cli(&["hippius", "--dry-run", "version"]);
        let printed = with_ctx(&dry_cli.global, Mode::Json, Asks::Always, |ctx| {
            push_secrets_with(ctx, &args, &cfg, Duration::from_secs(20)).unwrap()
        });

        // Each request named by what it reads, the first time it is sent.
        let kind = |line: &str| {
            [
                ("/index.json", "index"),
                ("/index-head.json", "head"),
                ("/artefacts/", "ovmf"),
                ("/manifests/", "manifest"),
                ("/kds/", "kds"),
                ("app-evidence", "evidence"),
                ("/secrets/nonce", "secrets nonce"),
                ("POST /secrets", "secrets"),
                ("/apps/vm-1a2b/", "app"),
            ]
            .into_iter()
            .find(|(part, _)| line.contains(part))
            .map_or("other", |(_, name)| name)
        };
        let firsts = |lines: Vec<String>| {
            let mut kinds: Vec<&str> = Vec::new();
            for k in lines.iter().map(|l| kind(l)) {
                if !kinds.contains(&k) {
                    kinds.push(k);
                }
            }
            kinds
        };
        let real = firsts(sent.lock().unwrap().clone());
        let dry = |doc: &Value| {
            let lines = doc["requests"].as_array().unwrap().iter().map(|r| {
                // The path, as the mocks record it: what follows the scheme, host and port.
                let url = r["url"].as_str().unwrap();
                let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
                let path = rest.find('/').map_or(rest, |at| &rest[at..]);
                format!("{} {path}", r["method"].as_str().unwrap())
            });
            firsts(lines.collect())
        };
        assert!(matches!(&printed, Printed::Document(doc) if dry(doc) == real));
        assert_eq!(real.last(), Some(&"secrets"));
    }

    #[test]
    fn push_secrets_covers_warm_failures_and_post_fetch_deadlines() {
        use super::super::test_support::{ApiMock, sign_index_docs};

        let fx = Arc::new(AttestedEnv::new("push-4"));
        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);
        let mut extra_val: Value = serde_json::from_slice(&fx.manifest_bytes).unwrap();
        extra_val["guest_release"] = 1.into();
        extra_val["initrd"]["sha256"] = "ee".repeat(32).into();
        let extra_bytes = serde_json::to_vec(&extra_val).unwrap();
        let extra_sha = sha256_hex(&extra_bytes);
        let (idx_b, hd_b, rel_key, _) = sign_index_docs(
            &fx.dir,
            &[extra_sha.as_str(), fx.manifest_sha.as_str()],
            &[],
        );

        let fx_api = Arc::clone(&fx);
        let extra_sha_api = extra_sha.clone();
        let scenario = Arc::new(AtomicUsize::new(0));
        let api = ApiMock::start(Arc::new(move |_, target| match target {
            t if t.ends_with("/index.json") => (200, "application/json", idx_b.clone()),
            t if t.ends_with("/index-head.json") => (200, "application/json", hd_b.clone()),
            t if t.ends_with(&format!("/{}.json", fx_api.manifest_sha)) => {
                (200, "application/json", fx_api.manifest_bytes.clone())
            }
            t if t.ends_with(&format!("/{extra_sha_api}.json")) => {
                (200, "application/json", b"{}".to_vec())
            }
            t if t.ends_with(&format!("/artefacts/{}", fx_api.ovmf_sha)) => {
                (200, "application/octet-stream", fx_api.ovmf.clone())
            }
            t if t.contains("/app-engine/kds/") => {
                std::thread::sleep(STALL);
                (200, "application/octet-stream", fx_api.vcek_der.clone())
            }
            _ => (
                200,
                "application/json",
                br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec(),
            ),
        }));

        let step = Arc::new(AtomicUsize::new(0));
        let sc_bg = Arc::clone(&scenario);
        let st_bg = Arc::clone(&step);
        let fx_t = Arc::clone(&fx);
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, method, target, _| {
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "55".repeat(32)})).unwrap(),
                    ));
                }
                if method == "POST" {
                    return Some((200, br#"{"ok":true}"#.to_vec()));
                }
                let nonce = extract_nonce(target);
                let s = st_bg.fetch_add(1, Ordering::Relaxed);
                let sc = sc_bg.load(Ordering::Relaxed);
                let state = if sc == 2 && s == 0 {
                    "starting"
                } else {
                    "awaiting-secrets"
                };
                let inline_vcek = !matches!((sc, s), (2, 0) | (3, 2));
                let mut ev: Value =
                    serde_json::from_slice(&fx_t.ratls_evidence(&nonce, state, inline_vcek))
                        .unwrap();
                if matches!((sc, s), (0, 0) | (1, 2)) {
                    ev["manifest_sha256"] = extra_sha.clone().into();
                }
                Some((200, serde_json::to_vec(&ev).unwrap()))
            }),
        );
        let mut cfg = fx.relay_cfg(&api.url(), tls.port());
        cfg.release_keys = vec![rel_key];
        let mut args = make_args(&fx, "vm-1a2b", &fx.compose_path, false);
        args.min_guest_release = Some(1);

        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            // `pushed`: the failure comes after the secrets were sent, so it keeps their record.
            for (sc, ms, code, pushed) in [
                (0_usize, 3000_u64, Code::Validation, false),
                (1, 3000, Code::Validation, true),
                (2, 2500, Code::Timeout, false),
                (3, 2500, Code::Timeout, true),
            ] {
                scenario.store(sc, Ordering::Relaxed);
                step.store(0, Ordering::Relaxed);
                let err =
                    push_secrets_with(ctx, &args, &cfg, Duration::from_millis(ms)).unwrap_err();
                assert_eq!(err.code(), code, "{sc}: {}", err.message());
                let partial = matches!(err.side_effects(), SideEffects::Partial);
                assert_eq!(partial, pushed, "{sc}: {}", err.message());
                let kept = err.stdout().map(|doc| doc["status"].clone());
                assert_eq!(kept, pushed.then(|| "secrets-pushed".into()), "{sc}");
            }
        });
    }

    #[test]
    fn push_secrets_enforces_newest_indexed_guest_release_and_persisted_head_seq_floor() {
        use super::super::test_support::{ApiMock, sign_index_docs_at_seq};

        let fx = Arc::new(AttestedEnv::new("push-floor"));
        let yes_cli = parse_cli(&["hippius", "--yes", "version"]);

        // Index holds fx.manifest (guest_release = 1) and a newer manifest (guest_release = 4).
        let mut newer_val: Value = serde_json::from_slice(&fx.manifest_bytes).unwrap();
        newer_val["guest_release"] = 4.into();
        newer_val["initrd"]["sha256"] = "99".repeat(32).into();
        let newer_bytes = serde_json::to_vec(&newer_val).unwrap();
        let newer_sha = sha256_hex(&newer_bytes);

        let (idx_seq5, hd_seq5, rel_key, _) = sign_index_docs_at_seq(
            &fx.dir,
            0x19,
            5,
            &[fx.manifest_sha.as_str(), newer_sha.as_str()],
            &[],
        );
        let (idx_seq4, hd_seq4, _, _) =
            sign_index_docs_at_seq(&fx.dir, 0x19, 4, &[fx.manifest_sha.as_str()], &[]);

        let head_mode = Arc::new(AtomicUsize::new(0));
        let hm_bg = Arc::clone(&head_mode);
        let fx_api = Arc::clone(&fx);
        let newer_sha_api = newer_sha;
        let newer_bytes_api = newer_bytes;
        let api = ApiMock::start(Arc::new(move |_, target| {
            let m = hm_bg.load(Ordering::Relaxed);
            match (m, target) {
                (0, t) if t.ends_with("/index.json") => (200, "application/json", idx_seq5.clone()),
                (0, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", hd_seq5.clone())
                }
                (_, t) if t.ends_with("/index.json") => (200, "application/json", idx_seq4.clone()),
                (_, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", hd_seq4.clone())
                }
                (_, t) if t.ends_with(&format!("/{}.json", fx_api.manifest_sha)) => {
                    (200, "application/json", fx_api.manifest_bytes.clone())
                }
                (_, t) if t.ends_with(&format!("/{newer_sha_api}.json")) => {
                    (200, "application/json", newer_bytes_api.clone())
                }
                (_, t) if t.ends_with(&format!("/artefacts/{}", fx_api.ovmf_sha)) => {
                    (200, "application/octet-stream", fx_api.ovmf.clone())
                }
                _ => (
                    200,
                    "application/json",
                    br#"{"vm_id":"vm-1a2b","status":"running","public_ip":"127.0.0.1"}"#.to_vec(),
                ),
            }
        }));

        let posted = Arc::new(AtomicUsize::new(0));
        let posted_bg = Arc::clone(&posted);
        let fx_t = Arc::clone(&fx);
        let tls = TlsMock::start(
            &fx.ratls_cert_pem,
            &fx.ratls_key_pem,
            Arc::new(move |_, method, target, _| {
                if target.ends_with("/nonce") {
                    return Some((
                        200,
                        serde_json::to_vec(&json!({"nonce": "66".repeat(32)})).unwrap(),
                    ));
                }
                if method == "POST" {
                    posted_bg.fetch_add(1, Ordering::Relaxed);
                    return Some((200, br#"{"ok":true}"#.to_vec()));
                }
                let nonce = extract_nonce(target);
                Some((200, fx_t.ratls_evidence(&nonce, "awaiting-secrets", true)))
            }),
        );

        let mut cfg = fx.relay_cfg(&api.url(), tls.port());
        cfg.release_keys = vec![rel_key];
        let mut args = make_args(&fx, "vm-1a2b", &fx.compose_path, true);

        with_ctx(&yes_cli.global, Mode::Json, Asks::Always, |ctx| {
            // 1. Default floor (= newest indexed release 4) rejects VM running release 1 BEFORE POST /secrets.
            let err = push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3)).unwrap_err();
            assert_eq!(err.code(), Code::Validation);
            assert!(err.message().contains("below required minimum `4`"));
            assert_eq!(posted.load(Ordering::Relaxed), 0);

            // 2. Explicit --min-guest-release 1 succeeds on seq=5.
            args.min_guest_release = Some(1);
            assert!(push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3)).is_ok());
            assert_eq!(posted.load(Ordering::Relaxed), 1);

            // 3. Replaying seq=4 head (dropping release 4 from index) is refused before any RA-TLS contact.
            args.min_guest_release = None;
            head_mode.store(1, Ordering::Relaxed);
            let rb = push_secrets_with(ctx, &args, &cfg, Duration::from_secs(3)).unwrap_err();
            assert_eq!(rb.code(), Code::Validation);
            assert!(rb.message().contains("seq 4 is below 5"));
            assert_eq!(posted.load(Ordering::Relaxed), 1);
        });
    }
}
