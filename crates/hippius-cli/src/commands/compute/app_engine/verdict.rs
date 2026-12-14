//! Verdict rendering (`hippius.app-verdict.v1` JSON or clean text summary) and strict RA-TLS
//! channel-binding gate enforced before signing any owner request.

use hippius::app_verify::{Level, Verdict};
use hippius::{Error, Failure, Result, phrase};
use serde_json::Value;

use super::relay::GuestFloor;
use crate::commands::Printed;
use crate::context::Context;
use crate::output::Mode;

/// Renders `verdict` as JSON (`Mode::Json`) or a human summary (`Mode::Text`), exiting `0` when
/// `verdict.level == Level::Running` and `1` (`validation`) with `verdict` in `details` otherwise.
pub(super) fn render_verdict(ctx: &Context<'_>, verdict: &Verdict) -> Result<Printed> {
    let doc: Value = serde_json::to_value(verdict).expect("Verdict serializes to a JSON Value");
    if verdict.level == Level::Running {
        return match ctx.mode() {
            Mode::Json => Ok(Printed::Document(doc)),
            Mode::Text => Ok(Printed::Raw(format_verdict_text(verdict).into_bytes())),
        };
    }
    let step = verdict
        .failed_step
        .and_then(|s| serde_json::to_value(s).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let why = verdict.reason.as_deref().unwrap_or("verification failed");
    let message = match verdict.level {
        Level::Launched => format!(
            "attestation reached `launched`, not `running`, at step `{step}`: {}",
            phrase::quote(why)
        ),
        Level::None | Level::Running => format!(
            "attestation failed at step `{step}`: {}",
            phrase::quote(why)
        ),
    };
    Err(Error::new(Failure::Validation, message).with_details(doc))
}

fn format_verdict_text(verdict: &Verdict) -> String {
    let mut out = String::new();
    let line = |out: &mut String, k: &str, v: &str| {
        out.push_str(&format!("{k:<18}  {v}\n"));
    };
    line(&mut out, "format", verdict.format);
    line(&mut out, "level", "running");
    if let Some(vm_id) = &verdict.facts.vm_id {
        line(&mut out, "vm_id", vm_id);
    }
    if let Some(sha) = &verdict.facts.compose_sha256 {
        line(&mut out, "compose_sha256", sha);
    }
    if let Some(product) = verdict.facts.product {
        line(&mut out, "product", product.label());
    }
    if let Some(manifest_sha) = &verdict.facts.manifest_sha256 {
        line(&mut out, "manifest_sha256", manifest_sha);
    }
    if let Some(rel) = verdict.facts.guest_release {
        line(&mut out, "guest_release", &rel.to_string());
    }
    if let Some(cb) = verdict.facts.channel_bound {
        line(&mut out, "channel_bound", if cb { "true" } else { "false" });
    }
    if let Some(svc) = &verdict.facts.quote_service {
        line(&mut out, "quote_service", svc);
    }
    if let Some(obs) = &verdict.facts.observation {
        let names: Vec<String> = obs
            .services
            .iter()
            .map(|s| format!("{}:{}", s.name, s.status))
            .collect();
        line(&mut out, "services", &names.join(", "));
    }
    let residuals: Vec<String> = verdict
        .residuals
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    if !residuals.is_empty() {
        line(&mut out, "residuals", &residuals.join(", "));
    }
    out
}

/// Enforces that `verdict` reports an attested `guest_release` at or above `floor`'s release
/// for the attested image.
pub(super) fn require_min_guest_release(
    verdict: &Verdict,
    vm_id: &str,
    floor: &GuestFloor,
    action_prefix: &str,
) -> Result<()> {
    let min_guest_release = floor.for_image(verdict.facts.image.as_deref());
    let got_opt = verdict.facts.guest_release;
    if got_opt.is_some_and(|got| got >= min_guest_release) {
        return Ok(());
    }
    let doc = serde_json::to_value(verdict).expect("Verdict serializes to a JSON Value");
    let got_label = match got_opt {
        Some(g) => g.to_string(),
        None => "unknown".to_owned(),
    };
    let hint_rel = got_opt.unwrap_or(0);
    Err(Error::new(
        Failure::Validation,
        format!(
            "{action_prefix}: attested `guest_release` on `{vm_id}` is `{got_label}`, below required minimum `{min_guest_release}`"
        ),
    )
    .with_hint(format!(
        "upgrade the VM with `hipc compute app-engine guest-components update {vm_id}`, or pass `--min-guest-release {hint_rel}` if intentional"
    ))
    .with_details(doc))
}

/// Hard cryptographic gate before signing `HIPPIUS_APP_OWNER_REQ_V1` or
/// `HIPPIUS_APP_OWNER_BODY_REQ_V1`: requires SEV-SNP launch attestation (`Launched` or `Running`),
/// live RA-TLS handshake channel binding (`channel_bound == Some(true)`), exact `vm_id`, exact
/// local `compose_sha256`, and a `guest_release` at or above `floor` for the attested image.
pub(super) fn require_channel_bound_app(
    verdict: &Verdict,
    expected_vm_id: &str,
    expected_compose_sha256: &str,
    floor: &GuestFloor,
) -> Result<()> {
    let details = || serde_json::to_value(verdict).expect("Verdict serializes to a JSON Value");
    if !matches!(verdict.level, Level::Launched | Level::Running) {
        let step = verdict
            .failed_step
            .and_then(|s| serde_json::to_value(s).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        let why = verdict.reason.as_deref().unwrap_or("attestation failed");
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: RA-TLS attestation failed at step `{step}`: {}",
                phrase::quote(why)
            ),
        )
        .with_details(details()));
    }
    if verdict.facts.channel_bound != Some(true) {
        return Err(Error::new(
            Failure::Validation,
            "refusing to sign owner request: RA-TLS session is not `channel_bound`",
        )
        .with_details(details()));
    }
    if verdict.facts.vm_id.as_deref() != Some(expected_vm_id) {
        let got = verdict.facts.vm_id.as_deref().unwrap_or("unknown");
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: attested `vm_id` is {}, expected `{expected_vm_id}`",
                phrase::quote(got)
            ),
        )
        .with_details(details()));
    }
    if !verdict
        .facts
        .compose_sha256
        .as_deref()
        .is_some_and(|got| got.eq_ignore_ascii_case(expected_compose_sha256))
    {
        let got = verdict.facts.compose_sha256.as_deref().unwrap_or("unknown");
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: attested `compose_sha256` is {}, expected `{expected_compose_sha256}`",
                phrase::quote(got)
            ),
        )
        .with_details(details()));
    }
    require_min_guest_release(
        verdict,
        expected_vm_id,
        floor,
        "refusing to sign owner request",
    )?;
    let Some(obs) = verdict.facts.observation.as_ref() else {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: attested evidence on `{expected_vm_id}` carries no runner observation"
            ),
        )
        .with_details(details()));
    };
    if obs.foreign != 0 {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: attested observation on `{expected_vm_id}` reports `{}` foreign container(s) outside the compose project",
                obs.foreign
            ),
        )
        .with_details(details()));
    }
    let expected_transform = hippius::app_verify::grammar::TRANSFORM_V;
    if verdict.facts.runner_version.as_deref() != Some(obs.runner.as_str())
        || obs.transform_v != expected_transform
    {
        let want_runner = verdict.facts.runner_version.as_deref().unwrap_or("unknown");
        return Err(Error::new(
            Failure::Validation,
            format!(
                "refusing to sign owner request: attested observation runner `{}` (transform `v{}`) does not match trusted manifest runner `{want_runner}` (transform `v{expected_transform}`)",
                obs.runner, obs.transform_v
            ),
        )
        .with_details(details()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use hippius::Code;
    use hippius::app_verify::{
        Facts, ObservationFacts, ObservedServiceFacts, Product, Residual, Step,
    };

    use super::*;

    fn sample_running_verdict() -> Verdict {
        Verdict {
            format: "hippius.app-verdict.v1",
            level: Level::Running,
            failed_step: None,
            reason: None,
            residuals: vec![Residual::HostAcpi, Residual::NetworkOperatorControlled],
            notes: Vec::new(),
            facts: Facts {
                vm_id: Some("vm-1a2b".to_owned()),
                compose_sha256: Some("aa".repeat(32)),
                product: Some(Product::Genoa),
                manifest_sha256: Some("bb".repeat(32)),
                guest_release: Some(3),
                runner_version: Some("hippius-app-runner/0.1.0".to_owned()),
                channel_bound: Some(true),
                quote_service: Some("web".to_owned()),
                observation: Some(ObservationFacts {
                    state: "running".to_owned(),
                    runner: "hippius-app-runner/0.1.0".to_owned(),
                    transform_v: 1,
                    services: vec![ObservedServiceFacts {
                        name: "web".to_owned(),
                        image_digest: format!("sha256:{}", "cc".repeat(32)),
                        status: "running".to_owned(),
                    }],
                    foreign: 0,
                }),
                ..Facts::default()
            },
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one verdict fixture walks every refusal of the channel-bound gate"
    )]
    fn renders_running_and_failed_verdicts_and_enforces_channel_bound_gate() {
        let cli = crate::cli::Cli::try_parse_from(["hipc", "version"]).unwrap();
        let terminal = crate::output::Terminal::detect();
        let json_ctx = Context::new(
            &cli.global,
            &terminal,
            Mode::Json,
            &[],
            crate::spec::Asks::Never,
        );
        let text_ctx = Context::new(
            &cli.global,
            &terminal,
            Mode::Text,
            &[],
            crate::spec::Asks::Never,
        );

        let running = sample_running_verdict();
        assert!(matches!(
            render_verdict(&json_ctx, &running).unwrap(),
            Printed::Document(doc) if doc["level"] == "running"
        ));
        assert!(matches!(
            render_verdict(&text_ctx, &running).unwrap(),
            Printed::Raw(bytes) if {
                let text = std::str::from_utf8(&bytes).unwrap();
                text.contains("level               running\n")
                    && text.contains("product             Genoa\n")
                    && text.contains("channel_bound       true\n")
                    && text.contains("services            web:running\n")
                    && text.contains("residuals           host-acpi")
            }
        ));

        let minimal = Verdict {
            format: "hippius.app-verdict.v1",
            level: Level::Running,
            failed_step: None,
            reason: None,
            residuals: Vec::new(),
            notes: Vec::new(),
            facts: Facts::default(),
        };
        let min_text = format_verdict_text(&minimal);
        assert!(min_text.contains("level               running\n"));
        assert!(!min_text.contains("channel_bound"));
        assert!(!min_text.contains("services"));

        let mut cb_false = minimal;
        cb_false.facts.channel_bound = Some(false);
        assert!(format_verdict_text(&cb_false).contains("channel_bound       false\n"));

        let sha = "AA".repeat(32);
        require_channel_bound_app(&running, "vm-1a2b", &sha, &GuestFloor::Given(3)).unwrap();
        assert!(
            require_channel_bound_app(&running, "vm-1a2b", &sha, &GuestFloor::Given(4)).is_err()
        );
        assert!(
            require_channel_bound_app(&running, "other-vm", &sha, &GuestFloor::Given(3)).is_err()
        );
        assert!(
            require_channel_bound_app(&running, "vm-1a2b", &"dd".repeat(32), &GuestFloor::Given(3))
                .is_err()
        );

        let mut unbound = running.clone();
        unbound.facts.channel_bound = Some(false);
        assert!(
            require_channel_bound_app(&unbound, "vm-1a2b", &sha, &GuestFloor::Given(3)).is_err()
        );

        let mut foreign_obs = running.clone();
        foreign_obs.facts.observation.as_mut().unwrap().foreign = 1;
        assert!(
            require_channel_bound_app(&foreign_obs, "vm-1a2b", &sha, &GuestFloor::Given(3))
                .is_err()
        );

        let mut wrong_runner = running.clone();
        wrong_runner.facts.observation.as_mut().unwrap().runner =
            "hippius-app-runner/0.0.1".to_owned();
        assert!(
            require_channel_bound_app(&wrong_runner, "vm-1a2b", &sha, &GuestFloor::Given(3))
                .is_err()
        );

        let mut wrong_transform = running.clone();
        wrong_transform
            .facts
            .observation
            .as_mut()
            .unwrap()
            .transform_v = 99;
        assert!(
            require_channel_bound_app(&wrong_transform, "vm-1a2b", &sha, &GuestFloor::Given(3))
                .is_err()
        );

        let mut no_obs = running.clone();
        no_obs.facts.observation = None;
        assert!(
            require_channel_bound_app(&no_obs, "vm-1a2b", &sha, &GuestFloor::Given(3)).is_err()
        );

        let mut launched = running.clone();
        launched.level = Level::Launched;
        launched.facts.guest_release = None;
        assert!(
            require_channel_bound_app(&launched, "vm-1a2b", &sha, &GuestFloor::Given(1)).is_err()
        );
        launched.failed_step = Some(Step::Running);
        launched.reason = Some("runner is awaiting-secrets".to_owned());
        let err = render_verdict(&json_ctx, &launched).unwrap_err();
        assert_eq!(err.code(), Code::Validation);
        assert!(err.message().contains("reached `launched`"));

        let mut failed = running;
        failed.level = Level::None;
        failed.failed_step = None;
        failed.reason = None;
        assert!(render_verdict(&json_ctx, &failed).is_err());
        assert!(
            require_channel_bound_app(&failed, "vm-1a2b", &sha, &GuestFloor::Given(0)).is_err()
        );
        failed.failed_step = Some(Step::Chain);
        failed.reason = Some("invalid VCEK signature".to_owned());
        assert!(render_verdict(&json_ctx, &failed).is_err());
        assert!(
            require_channel_bound_app(&failed, "vm-1a2b", &sha, &GuestFloor::Given(0)).is_err()
        );
    }
}
