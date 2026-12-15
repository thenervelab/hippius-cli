//! Programmatic `x402` USDC top-up (`hippius billing top-up --method x402`): two-step HTTP 402
//! EIP-3009 challenge discovery and signed `PAYMENT-SIGNATURE` / `X-PAYMENT` settlement against
//! `POST /api/billing/x402/topup/?amount=<USD>`.

use std::path::Path;

use base64ct::{Base64, Encoding as _};
use hippius::routes::{self, billing};
use hippius::{Error, PaymentHeader, Request, Result, X402Outcome};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::TopUp;
use crate::commands::{self, Input, Printed, object};
use crate::context::{Asked, Context, WritePlan};
use crate::units::Usd;

const LEAST: Usd = Usd::from_cents(100);
const MOST: Usd = Usd::from_cents(10_000 * 100);
const SIG_FLAG: &str = "--payment-signature-file";

/// Runs `hippius billing top-up --method x402`.
pub(super) fn top_up(ctx: &Context<'_>, top_up: &TopUp) -> Result<Printed> {
    let amount = validate_x402_args(top_up)?;
    let signature = top_up
        .payment_signature_file
        .as_deref()
        .map(read_payment_signature)
        .transpose()?;

    let client = ctx.load_authed_client()?;
    let amount_text = amount.to_string();
    let header_kind = if top_up.x402_v1 {
        PaymentHeader::V1
    } else {
        PaymentHeader::V2
    };
    let mut request = Request::to(&billing::X402_TOPUP, [])
        .query("amount", &amount_text)
        .json(&routes::EmptyBody {});
    let consequence = if let Some(sig) = signature {
        request = request
            .payment_signature(header_kind, sig)
            .about(format!("settle an x402 USDC top-up of `{amount}` USD"));
        Some("submits the signed EIP-3009 USDC authorization for on-chain settlement")
    } else {
        request = request.about(format!(
            "request an x402 USDC payment challenge of `{amount}` USD"
        ));
        Some("nothing is paid until a signed EIP-3009 authorization is submitted")
    };

    let confirmed =
        match ctx.check_and_confirm(&client, &WritePlan::new(&[], &request), consequence)? {
            Asked::DryRun(doc) => return Ok(Printed::from(doc)),
            Asked::Confirmed(confirmed) => confirmed,
        };

    match ctx.send_confirmed_x402(&client, &request, &confirmed)? {
        X402Outcome::Challenge {
            body,
            payment_required,
        } => render_challenge(
            ctx,
            amount,
            top_up.x402_v1,
            &body,
            payment_required.as_deref(),
        ),
        X402Outcome::Settled(response) => {
            let mut doc = response.document()?;
            commands::drop_next_step(&mut doc);
            ctx.note(&format!("submitted the x402 USDC top-up of `{amount}` USD"));
            Ok(Printed::Document(doc))
        }
    }
}

fn validate_x402_args(top_up: &TopUp) -> Result<Usd> {
    let amount = match (top_up.amount, top_up.alpha) {
        (_, Some(_)) => {
            return Err(Error::usage(
                "`--alpha` is hAlpha, for a `halpha` top-up; an `x402` top-up takes `--amount` \
                 in US dollars",
                "pass the US dollars as `--amount <USD>` in place of `--alpha`",
            ));
        }
        (None, None) => {
            return Err(Error::usage(
                "an `x402` top-up needs `--amount`, in US dollars",
                "pass `--amount <USD>`, such as `--amount 1`",
            ));
        }
        (Some(amount), None) => amount,
    };
    for (given, flag) in [
        (top_up.idempotency_key.is_some(), "--idempotency-key"),
        (top_up.min_credits.is_some(), "--min-credits"),
        (top_up.wait_timeout.is_some(), "--wait-timeout"),
    ] {
        if given {
            return Err(Error::usage(
                format!("`{flag}` is for a `halpha` top-up, and an `x402` top-up sends none"),
                format!("leave out `{flag}`"),
            ));
        }
    }
    if !(LEAST..=MOST).contains(&amount) {
        return Err(Error::usage(
            format!(
                "`--amount {amount}` is outside what an x402 top-up takes: `{LEAST}` to \
                 `{MOST}` USD"
            ),
            format!("pass `--amount` from `{LEAST}` to `{MOST}`"),
        ));
    }
    Ok(amount)
}

fn read_payment_signature(path: &Path) -> Result<Zeroizing<String>> {
    let input = Input {
        path,
        flag: SIG_FLAG,
        what: "x402 payment signature",
    };
    let what = "the x402 payment signature file";
    let raw = input.read_private_secret(what, "an x402 payment signature")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::usage(
            "the x402 payment signature is empty or is not a single-line visible-ASCII token",
            "pass `--payment-signature-file` a single-line base64-encoded x402 payment payload",
        ));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn decode_payment_required_header(raw: Option<&str>) -> Option<Value> {
    let text = raw?.trim();
    let bytes = Base64::decode_vec(text).ok()?;
    let mut parsed: Value = serde_json::from_slice(&bytes).ok()?;
    commands::drop_next_step(&mut parsed);
    Some(parsed)
}

fn render_challenge(
    ctx: &Context<'_>,
    amount: Usd,
    prefer_v1: bool,
    body: &[u8],
    payment_required_header: Option<&str>,
) -> Result<Printed> {
    let mut v1_body: Value = serde_json::from_slice(body)
        .map_err(|_| commands::unreadable("read the x402 payment challenge"))?;
    commands::drop_next_step(&mut v1_body);

    let v2_decoded = decode_payment_required_header(payment_required_header);
    let (selected_version, challenge) = match (prefer_v1, v2_decoded.as_ref()) {
        (false, Some(v2)) => (2_u64, v2.clone()),
        _ => (1_u64, v1_body.clone()),
    };

    let v1_flag = if prefer_v1 { " --x402-v1" } else { "" };
    let next = ctx.next_command(&format!(
        "billing top-up --method x402 --amount {amount}{v1_flag} --payment-signature-file <path> \
         --yes"
    ));

    let mut fields = object([
        ("status", "payment_required".into()),
        ("amount", amount.to_string().into()),
        ("x402_version", selected_version.into()),
        (
            "payment_required_header",
            json!(payment_required_header.map(str::trim)),
        ),
        ("challenge", challenge),
        ("challenge_v1", v1_body),
    ]);
    if let Some(command) = next {
        ctx.note(&format!(
            "sign the EIP-3009 USDC authorization in `challenge`, save the base64 payload to a \
             mode 0600 file, and run `{command}`"
        ));
        fields.insert("next_step".to_owned(), command.into());
    } else {
        ctx.note(
            "sign the EIP-3009 USDC authorization in `challenge` and resubmit with \
             `--payment-signature-file`",
        );
    }
    Ok(Printed::Document(Value::Object(fields)))
}
