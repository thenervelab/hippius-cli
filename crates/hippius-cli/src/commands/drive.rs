//! `hippius drive`: the Drive catalog and the Drive plan.
//!
//! Drive is not part of a shared account, so every subscription route refuses a
//! membership before anything is sent. The catalog is public: with a membership it is sent
//! without the account header. Drive file bytes move through the drive extension, which
//! `run` starts before this module is reached (`crate::extensions`).

use hippius::routes::drive;
use hippius::{Request, Result};
use serde_json::Value;

use crate::cli::{Drive, DriveChange, DriveSubscribe, DriveSubscription};
use crate::commands::{Printed, list, plan_setting, print_envelope, print_with, subscribed};
use crate::context::{self, Context, Gate};

pub(crate) fn run(ctx: &Context<'_>, command: &Drive) -> Result<Printed> {
    match command {
        Drive::Plans => {
            // The catalog needs no token, and sends one only when it is configured.
            let config = context::config()?;
            print_envelope(
                ctx,
                &ctx.client(&config)?,
                &Request::to(&drive::PLANS, []).about("list the Drive plans"),
            )
        }
        Drive::Subscription(command) => {
            let client = ctx.authed_client(&context::config()?)?;
            subscription(ctx, &client, command)
        }
        // The drive extension's groups: `run` starts the extension, or refuses, before a context
        // exists, so this is the refusal of a missing extension, and nothing is read.
        Drive::Files(_) => Err(mounted("files")),
        Drive::Key(_) => Err(mounted("key")),
    }
}

/// The refusal of the drive extension's `group` ([`crate::extensions::refusal`]).
fn mounted(group: &str) -> hippius::Error {
    crate::extensions::refusal(&["drive", group]).expect("the drive extension serves the group")
}

fn subscription(
    ctx: &Context<'_>,
    client: &hippius::Client,
    command: &DriveSubscription,
) -> Result<Printed> {
    let (request, gate) = match command {
        DriveSubscription::Get => (
            Request::to(&drive::SUBSCRIPTION, []).about("get the Drive plan"),
            Gate::Open,
        ),
        DriveSubscription::Subscribe(args) => (
            subscribe_request(args),
            Gate::Confirm {
                consequence: Some(args.pay_from.how()),
            },
        ),
        DriveSubscription::Change(args) => change_request(args)?,
        DriveSubscription::Cancel => (
            Request::to(&drive::SUBSCRIPTION_CANCEL, []).about("cancel the Drive plan"),
            Gate::Confirm {
                consequence: Some(CANCELLED),
            },
        ),
        DriveSubscription::Checkout { intent_id } => (
            Request::to(&drive::CHECKOUT, [intent_id])
                .about(format!("get the card checkout `{intent_id}`")),
            Gate::Open,
        ),
        DriveSubscription::History(args) => {
            let request = Request::to(&drive::HISTORY, []).about("list the Drive plan history");
            return list::run(ctx, client, &request, args);
        }
    };
    print_with(ctx, client, &request, gate, |response| match command {
        DriveSubscription::Subscribe(_) => subscribed(ctx, &response, "drive"),
        DriveSubscription::Get => response.document().map(|mut plan| {
            add_next_charge_date(&mut plan);
            plan
        }),
        // `History` returned above, through `list::run`.
        DriveSubscription::History(_)
        | DriveSubscription::Change(_)
        | DriveSubscription::Cancel
        | DriveSubscription::Checkout { .. } => response.document(),
    })
}

/// `POST /api/drive/subscription/ {"plan", "payment", "period"?}`.
fn subscribe_request(args: &DriveSubscribe) -> Request {
    let body = drive::SubscribeBody {
        plan: args.plan.code(),
        payment: args.pay_from.code(),
        period: args.period.map(crate::cli::Period::code),
    };
    Request::to(&drive::SUBSCRIBE, [])
        .json(&body)
        .about(format!("buy the Drive plan `{}`", args.plan.code()))
}

/// `PATCH /api/drive/subscription/` with `{"plan", "period"?}`, or with the one setting
/// [`plan_setting`] sends. The PATCH has no `payment` field: plan changes are paid from the
/// balance.
fn change_request(args: &DriveChange) -> Result<(Request, Gate<'static>)> {
    let Some(plan) = args.plan else {
        return plan_setting(&drive::SUBSCRIPTION_CHANGE, "Drive", &args.setting);
    };
    let body = drive::PlanChangeBody {
        plan: plan.code(),
        period: args.period.map(crate::cli::Period::code),
    };
    let request = Request::to(&drive::SUBSCRIPTION_CHANGE, [])
        .json(&body)
        .about(format!("switch the Drive plan to `{}`", plan.code()));
    let gate = Gate::Confirm {
        consequence: Some("it is paid from the balance"),
    };
    Ok((request, gate))
}

/// What a Drive plan cancel leaves, for its question and `hippius api`'s.
pub(crate) const CANCELLED: &str = "the plan stays until the end of the period paid for, with \
                                    no refund, and then a Google, GitHub, or Apple account goes \
                                    back to Free Drive, and a wallet-only account is left with \
                                    no Drive plan";

/// Adds `next_charge_date`, the UTC date as `YYYY-MM-DD`, beside every integer
/// `next_charge_unix_day` in `value`, at any depth: the server counts days since 1970-01-01,
/// which a reader cannot read at a glance. The raw field stays as sent, and a
/// `next_charge_date` the server sends is kept. A day outside 1970-01-01 to 9999-12-31 gets no
/// date: it is no charge day, and the arithmetic stays far from overflow.
fn add_next_charge_date(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            let day = fields
                .get("next_charge_unix_day")
                .and_then(Value::as_i64)
                .filter(|day| (0..=LAST_DAY).contains(day));
            if let Some(day) = day
                && !fields.contains_key("next_charge_date")
            {
                fields.insert(
                    "next_charge_date".to_owned(),
                    hippius::date_of_unix_day(day).into(),
                );
            }
            fields.values_mut().for_each(add_next_charge_date);
        }
        Value::Array(items) => items.iter_mut().for_each(add_next_charge_date),
        _ => {}
    }
}

/// 9999-12-31, the last day [`add_next_charge_date`] dates.
const LAST_DAY: i64 = 2_932_896;

#[cfg(test)]
mod tests {
    use clap::{FromArgMatches as _, Parser as _, Subcommand as _};
    use serde_json::json;

    use crate::cli::{Cli, Drive};
    use crate::context::Context;
    use crate::output::{Mode, Terminal};

    /// `run` refuses an extension's group before this module sees it; should one reach it, it
    /// is the same refusal, before the config is read.
    #[test]
    fn an_extension_group_is_refused_here_too() {
        let cli = Cli::try_parse_from(["hippius", "version"]).unwrap();
        let terminal = Terminal::detect();
        let ctx = Context::new(
            &cli.global,
            &terminal,
            Mode::Json,
            &[],
            crate::spec::Asks::Never,
        );
        for (words, group) in [
            (&["drive", "files", "list"][..], "files"),
            (&["drive", "key", "status"], "key"),
        ] {
            let parser = Drive::augment_subcommands(clap::Command::new("drive"));
            let drive = Drive::from_arg_matches(&parser.get_matches_from(words)).unwrap();
            let error = super::run(&ctx, &drive).expect_err("refused");
            assert_eq!(error.code(), hippius::Code::ExtensionMissing);
            assert_eq!(
                error.message(),
                format!(
                    "`hippius drive {group}` needs the drive extension, which is not installed"
                )
            );
        }
    }

    /// The date goes beside every integer day count, at any depth, and nothing else changes.
    #[test]
    fn the_date_goes_beside_each_day_count() {
        let mut plan = json!({
            "active": true,
            "next_charge_unix_day": 20_784,
            "items": [
                {"next_charge_unix_day": 0},
                {"next_charge_unix_day": "x"},
                {"next_charge_unix_day": -1},
                {"next_charge_unix_day": i64::MAX},
            ],
            "kept": {"next_charge_unix_day": 1, "next_charge_date": "theirs"},
        });
        super::add_next_charge_date(&mut plan);
        assert_eq!(
            plan,
            json!({
                "active": true,
                "next_charge_unix_day": 20_784,
                "next_charge_date": "2026-11-27",
                "items": [
                    {"next_charge_unix_day": 0, "next_charge_date": "1970-01-01"},
                    {"next_charge_unix_day": "x"},
                    {"next_charge_unix_day": -1},
                    {"next_charge_unix_day": i64::MAX},
                ],
                "kept": {"next_charge_unix_day": 1, "next_charge_date": "theirs"},
            })
        );
    }
}
