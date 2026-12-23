//! `hippius hub`: Hub plans, the Hub subscription, the registry namespace and its robot login,
//! the registry usage, its repositories and artifacts, its CI keys (in `hub/keys.rs`), and its
//! audit events and the model index (in `hub/models.rs`) (`TENETS.md` tenet 11).
//!
//! Hub is hidden in another account, so `/api/registry/` refuses a membership before
//! anything is sent; only the public catalog goes out, without the header. Blob uploads
//! stay in `hippius-hub`, and `hippius` never shells out to it.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use hippius::routes::{API_BASE, Paging, Route, hub};
use hippius::{
    CHECK_FIRST_HINT, Client, Code, ConfigFile, Error, Failure, HubMarker, Now, Request, Response,
    Result, SideEffects, Source, phrase, view_of,
};
use serde_json::{Map, Value, json};

use crate::cli::{
    Hub, HubArtifacts, HubNamespace, HubRepositories, HubRobot, HubSubscribe, HubSubscription,
    Namespace, OneTimeSecret, PayFrom, Visibility,
};
use crate::commands::files::{save_secret, shown_once};
use crate::commands::list;
use crate::commands::{
    Printed, SECRET_FILE, failed_part, print_body, print_body_or, print_envelope, print_with,
    require_public, require_reveal_or_file, run_hint, set_up_first,
};
use crate::context::{self, Context, Gate, Write, WritePlan};

pub(crate) mod keys;
mod models;

/// How long the double-subscribe marker holds, in seconds. A chain sync is on the order
/// of a few minutes; ten covers it with room to spare.
pub(crate) const MARKER_SECONDS: u64 = 10 * 60;

/// The Hub registry's host, which `docker login` takes (docs.hippius.com). The API does not name
/// it.
const REGISTRY_HOST: &str = "registry.hippius.com";

pub(crate) fn run(ctx: &Context<'_>, command: &Hub) -> Result<Printed> {
    match command {
        // The catalog needs no token, and sends one only when it is configured.
        Hub::Plans => print_envelope(
            ctx,
            &ctx.client(&context::config()?)?,
            &Request::to(&hub::PLANS, []).about("list the Hub plans"),
        ),
        Hub::Subscription(HubSubscription::Get) => print_envelope(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&hub::SUBSCRIPTIONS, []).about("list the Hub subscriptions"),
        ),
        Hub::Subscription(HubSubscription::Subscribe(args)) => subscribe(ctx, args),
        Hub::Subscription(HubSubscription::Cancel { subscription_id }) => {
            cancel(ctx, &ctx.load_authed_client()?, *subscription_id)
        }
        Hub::Namespace(command) => namespace(ctx, command),
        Hub::Usage { repositories } => usage(ctx, *repositories),
        Hub::Keys(command) => keys::run(ctx, command),
        Hub::Repositories(command) => {
            repositories(ctx, command).map_err(|error| with_provision_hint(ctx, error))
        }
        Hub::Artifacts(command) => {
            artifacts(ctx, command).map_err(|error| with_provision_hint(ctx, error))
        }
        Hub::Events(command) => {
            models::events(ctx, command).map_err(|error| with_provision_hint(ctx, error))
        }
        Hub::Models(command) => models::run(ctx, command),
    }
}

/// `hippius hub repositories`. The list is paged by an opaque cursor, answered
/// `{repositories, next_cursor}` (seen live 2026-12-15; [`Paging::NextCursor`]), so `list`
/// takes `--page-token` and `--all`. The API has no GET of one repository, so `get` reads
/// the list page by page and picks the row by `name`.
fn repositories(ctx: &Context<'_>, command: &HubRepositories) -> Result<Printed> {
    let list = Request::to(&hub::REPOSITORIES, []).about("list the Hub repositories");
    match command {
        HubRepositories::List(args) => list::run(ctx, &ctx.load_authed_client()?, &list, args),
        HubRepositories::Get { repository } => {
            repository_named(ctx, &ctx.load_authed_client()?, &list, repository)
        }
        HubRepositories::Delete { repository } => {
            let client = ctx.load_authed_client()?;
            let request = Request::to(&hub::REPOSITORY_DELETE, [repository])
                .listed_by("hippius hub repositories list")
                .about(format!(
                    "delete the Hub repository `{repository}` with every artifact and tag in it"
                ));
            let done = json!({ "name": repository, "deleted": true });
            print_body_or(ctx, &client, &request, PERMANENT, done)
        }
    }
}

/// The confirmation of a Hub delete: the prompt adds that it cannot be undone. What is lost
/// is in each request's action, so the refusal without `--yes` names it too. That warning
/// and `--yes` are the whole confirmation: a second flag beside `--yes` would be one more
/// an agent learns to pass by habit (tenet 5).
pub(crate) const PERMANENT: Gate<'static> = Gate::Confirm {
    consequence: Some("this cannot be undone"),
};

/// The row of the repository list whose `name` is `wanted`, read page by page from `list`
/// until it is found or the list ends.
///
/// # Errors
///
/// `not_found` when no row on any page has that name, and the page loop's refusals.
fn repository_named(
    ctx: &Context<'_>,
    client: &Client,
    list: &Request,
    wanted: &str,
) -> Result<Printed> {
    if ctx.dry_run() {
        return ctx.dry_run_of(client, &[list]).map(Printed::from);
    }
    let paging = list
        .paging()
        .expect("the repository list is paged on its row");
    let found = list::walk(ctx, client, list.clone(), "", |answer| {
        let page = list::read_page(paging, answer)?;
        let next = page.next_page_token()?;
        if let Some(row) = page
            .items
            .into_iter()
            .find(|row| view_of::<hub::Repository>(row).name.as_deref() == Some(wanted))
        {
            return Ok(list::Turn::Done(Some(row)));
        }
        let Some(token) = next else {
            return Ok(list::Turn::Done(None));
        };
        let request = list::at_page(list.clone(), paging, Some(&token));
        Ok(list::Turn::Next { token, request })
    })?;
    found.map(Printed::Document).ok_or_else(|| {
        Error::new(
            Failure::NotFound,
            format!("the Hub registry has no repository `{wanted}`"),
        )
        .with_hint("run `hippius hub repositories list --all` to see each repository's name")
    })
}

/// `hippius hub artifacts`, under `/registry/repositories/<repository>/artifacts/`. Swagger
/// lists no page parameter for the list, so it is read whole, as the repositories are.
fn artifacts(ctx: &Context<'_>, command: &HubArtifacts) -> Result<Printed> {
    match command {
        HubArtifacts::List { repository } => {
            let client = ctx.load_authed_client()?;
            let action = format!("list the artifacts of the Hub repository `{repository}`");
            let request = Request::to(&hub::ARTIFACTS, [repository])
                .listed_by("hippius hub repositories list")
                .about(action);
            print_envelope(ctx, &client, &request)
        }
        HubArtifacts::Get {
            repository,
            reference,
        } => {
            let client = ctx.load_authed_client()?;
            let request = artifact(&hub::ARTIFACT, repository, reference).about(format!(
                "get the artifact `{reference}` of the Hub repository `{repository}`"
            ));
            print_body(ctx, &client, &request, Gate::Open)
        }
        HubArtifacts::Delete {
            repository,
            reference,
        } => {
            let client = ctx.load_authed_client()?;
            // Deleting by a tag deletes the artifact it points at, so its other tags go too.
            let request = artifact(&hub::ARTIFACT_DELETE, repository, reference).about(format!(
                "delete the artifact `{reference}` from the Hub repository `{repository}`, \
                 with every tag on it"
            ));
            let done = json!({ "repository": repository, "reference": reference, "deleted": true });
            print_body_or(ctx, &client, &request, PERMANENT, done)
        }
    }
}

/// A request to `route`, a read or a delete of one artifact. Both names were checked when
/// argv was parsed, so neither can change the route, and the hint of a 404 can repeat them as
/// words.
fn artifact(route: &Route<2>, repository: &str, reference: &str) -> Request {
    Request::to(route, [&repository, &reference])
        .listed_by(format!("hippius hub artifacts list {repository}"))
}

/// `GET /api/registry/usage/`, an object printed as sent, or with `--repositories` the
/// per-repository list `GET /api/registry/usage/repositories/`, every page of it, as one
/// envelope whose `next_page_token` is null.
fn usage(ctx: &Context<'_>, repositories: bool) -> Result<Printed> {
    let client = ctx.load_authed_client()?;
    let printed = if repositories {
        usage_by_repository(ctx, &client)
    } else {
        let request = Request::to(&hub::USAGE, []).about("get the Hub usage");
        print_body(ctx, &client, &request, Gate::Open)
    };
    printed.map_err(|error| with_provision_hint(ctx, error))
}

/// The usage by repository, read page by page. The server answers `{page, page_size,
/// repositories}` with neither a `next` link nor a total (seen live 2026-11-11, 100 a page
/// by default), so a page that is full is followed by the next one ([`Paging::UntilShort`]).
/// The command takes no page flags, so its route is not marked paged; the first request
/// carries no parameters, and the server picks the page size.
fn usage_by_repository(ctx: &Context<'_>, client: &Client) -> Result<Printed> {
    let first =
        Request::to(&hub::USAGE_BY_REPOSITORY, []).about("list the Hub usage by repository");
    if ctx.dry_run() {
        return ctx.dry_run_of(client, &[&first]).map(Printed::from);
    }
    let paging = Paging::UntilShort {
        items: "repositories",
    };
    let mut items = Vec::new();
    let mut asked = None;
    list::walk(ctx, client, first.clone(), "1", |answer| {
        let page = list::read_page(paging, answer)?;
        // A server that ignores `page` and answers page 1 again would repeat the list on
        // every page; a later page that names another `page` than the one asked is refused.
        let start_over = asked.as_ref().map(|_| list::CHANGED_WHILE_READ);
        list::answered_as_asked(&page, asked.as_deref().unwrap_or("1"), start_over)?;
        let next = page.next_page_token()?;
        items.extend(page.items);
        let Some(number) = next else {
            return Ok(list::Turn::Done(()));
        };
        let request = list::at_page(first.clone(), paging, Some(&number));
        asked = Some(number.clone());
        Ok(list::Turn::Next {
            token: number,
            request,
        })
    })?;
    Ok(Printed::List(hippius::envelope(items)))
}

/// Subscribes to a Hub plan without charging twice (tenet 11).
///
/// Order: argv checks, then `--dry-run` and the POST's refusals (a membership sends
/// nothing: the catalog read alone is personal and would go out), then the token, then the
/// confirmation, then the reads (the catalog to resolve the plan and to price the active
/// subscriptions, then the subscriptions), then the guard, then the writes. Under
/// `--dry-run` nothing is read either: a plan given by name shows as a placeholder
/// `plan_id`, and `requests` lists the reads, the cancel `--replace` may send, and the POST.
fn subscribe(ctx: &Context<'_>, args: &HubSubscribe) -> Result<Printed> {
    let (settings, client) = ctx.authed(&context::config()?)?;
    // A real run resolves a name after the question, from the catalog it reads then.
    let plan_id = match args.plan.parse::<u64>() {
        Ok(id) => Value::from(id),
        Err(_) => Value::from(format!("<looked up from {}>", args.plan)),
    };
    let draft = Request::to(&hub::SUBSCRIBE, []).json(&hub::SubscribeBody { plan_id: &plan_id });
    let plans = Request::to(&hub::PLANS, []).about("list the Hub plans");
    let subscriptions = Request::to(&hub::SUBSCRIPTIONS, []).about("list the Hub subscriptions");
    let cancel = any_cancel();
    let before: &[&Request] = if args.replace {
        &[&plans, &subscriptions, &cancel]
    } else {
        &[&plans, &subscriptions]
    };
    // Not `read_then_write`: the reads come after the question, and one question covers the
    // cancels and the subscribe.
    let checked = match ctx.check_write(&client, &WritePlan::new(before, &draft))? {
        Write::DryRun(doc) if args.replace => {
            return Ok(doc.may_cancel_first(ctx.describe(&client, &cancel)?).into());
        }
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let action = if args.replace {
        format!(
            "cancel every active paid Hub plan, then subscribe to the Hub plan `{}`",
            args.plan
        )
    } else {
        format!("subscribe to the Hub plan `{}`", args.plan)
    };
    let confirmed = ctx.confirm_write(checked, &action, Some(PayFrom::Credits.how()))?;
    let plans = read_list(ctx, &client, &plans)?;
    let plan_id = resolve_plan(&plans, &args.plan)?;
    let answer = ctx.send(&client, &subscriptions)?;
    let action = "check the Hub subscribe marker";
    let now = Now::of(answer.date(), SystemTime::now(), action)?;
    let subscriptions = rows_of(&answer, &subscriptions)?;
    let paid = active_paid(&plans, &subscriptions)?;
    if !paid.is_empty() && !args.replace {
        return Err(Error::replace_required(
            format!(
                "a paid Hub plan is active ({}), and subscribing again charges twice",
                subscriptions_named(&paid)
            ),
            ctx.args(),
        ));
    }
    let mark = Mark::set(ctx, &client, &settings.profile, &paid, now)?;
    let mut cancelled = Vec::new();
    for id in &paid {
        let request = Request::to(&hub::SUBSCRIPTION_CANCEL, [id])
            .about(format!("cancel the Hub subscription `{id}`"));
        if let Err(error) = ctx.send_confirmed(&client, &request, &confirmed) {
            return Err(mark.fail(&cancelled, error, "cancel"));
        }
        cancelled.push(*id);
    }
    let request = Request::to(&hub::SUBSCRIBE, [])
        .json(&hub::SubscribeBody {
            plan_id: &plan_id.into(),
        })
        .about(format!("subscribe to the Hub plan `{}`", args.plan));
    // A body that is not JSON, or none, goes through `after_cancels` too, so the cancels
    // are named.
    match ctx
        .send_confirmed(&client, &request, &confirmed)
        .and_then(|response| response.document())
    {
        Ok(body) => {
            ctx.note(
                "the subscribe was submitted: the plan shows as active in `hippius hub subscription \
                 get` after a few minutes",
            );
            Ok(Printed::Document(body))
        }
        Err(error) => Err(mark.fail(&cancelled, error, "subscribe")),
    }
}

/// The time a marker set `now` records: the later reading, the later of the local clock and
/// the subscriptions read's `Date` ([`age`] says why).
fn marker_at(now: Now) -> u64 {
    now.latest
}

/// Where a marker stands against the window at a time `now` read from two clocks ([`age`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Age {
    /// At least [`MARKER_SECONDS`] old by the earlier reading, so by both: it no longer blocks.
    Expired,
    /// Less than [`MARKER_SECONDS`] old by the later reading, and dated at most that far after
    /// it: it blocks, and waiting a few minutes is the way out.
    Recent,
    /// Dated more than [`MARKER_SECONDS`] after both readings, as a clock that stepped back
    /// leaves it: it blocks, and waiting it out could take hours.
    Ahead,
    /// At least [`MARKER_SECONDS`] old by the later reading but not by the earlier: the local
    /// clock and the `Date` disagree by more than the rest of the window, or one has stopped.
    /// It blocks, and waiting may never end.
    Disputed,
}

/// Where a marker dated `at` stands `now`.
///
/// A marker is dated by the later reading of the time it was set ([`marker_at`]) and expires
/// only once the earlier reading of `now` is [`MARKER_SECONDS`] past that. So its age is never
/// more than the local clock says, as a marker 0.16 dated by the local clock alone was aged,
/// nor, when both runs read a `Date`, more than the `Date`s say: a clock that steps forward
/// between two such runs (an NTP correction), a local clock that runs fast, or a `Date` ahead
/// of time cannot end the window early. A run whose answer has no `Date`, or one that is not
/// an IMF-fixdate, has only the local clock, as in 0.16. The cost is the other side: while the
/// two clocks disagree, the window is longer by the difference.
///
/// A marker that still blocks is never left to be waited out for ever. Once the later reading
/// puts it past the window while the earlier does not ([`Age::Disputed`], a `Date` that stopped
/// or a clock far off), or it is dated more than the window after both readings
/// ([`Age::Ahead`]), the refusal names the field to remove once the list shows the subscribe.
/// Both take the later reading, so a `Date` that was fast when the marker was set reads as
/// [`Age::Recent`], a wait, for the window's length by that `Date`, not as an invitation to
/// remove a subscribe a minute old.
fn age(at: u64, now: Now) -> Age {
    if now
        .earliest
        .checked_sub(at)
        .is_some_and(|age| age >= MARKER_SECONDS)
    {
        Age::Expired
    } else if at.saturating_sub(now.latest) > MARKER_SECONDS {
        Age::Ahead
    } else if now.latest.saturating_sub(at) >= MARKER_SECONDS {
        Age::Disputed
    } else {
        Age::Recent
    }
}

/// The double-subscribe marker one run set. A new subscription shows in the list
/// only after its block is confirmed, so a subscribe sent in the last minutes is invisible
/// to the paid-plan guard. The marker covers that window: it is checked and set in one
/// locked edit, so two subscribes at once cannot both pass, and it is keyed by API origin
/// and token, so another origin or token on the same profile name is not blocked. Its time
/// is read from two clocks, as [`age`] says.
struct Mark {
    path: PathBuf,
    profile: String,
    marker: HubMarker,
    /// The marker this one replaced, put back by [`Mark::fail`]: a `--replace` that
    /// passed inside another run's window and then changed nothing on the server must not
    /// lift the protection that run's purchase still needs. Of three overlapping runs, the
    /// last to fail can put back the middle one's marker rather than the first's; for the
    /// same key that one is newer and, because a marker set inside a window carries that
    /// window's cancels too, blocks at least as much, the safe side.
    previous: Option<HubMarker>,
}

impl Mark {
    /// Refuses with `replace_required` when a subscribe was sent as this origin and token,
    /// from any profile of the config file, in the last [`MARKER_SECONDS`], and otherwise
    /// records this one in `profile`. A run with another `HIPPIUS_CONFIG` reads another
    /// file, and does not see those markers. `paid` is
    /// the active paid subscriptions the run cancels first; it is always empty without
    /// `--replace`, because the paid-plan guard refuses a listed paid plan without the flag.
    ///
    /// Inside the window only a listed paid plan that the marker's run did not cancel lets
    /// the run through, which `--replace` then cancels. Such a plan is the one
    /// bought in the window, now synced into the list, or one older than it. Otherwise
    /// `--replace` has nothing new to cancel: the plan bought in the window is not in the
    /// list yet, and a row that run cancelled can still show as active (the list is as
    /// last synced), so a POST would charge twice.
    ///
    /// A marker set inside another one's window keeps that window's cancels, those of every
    /// profile's marker in the window, as well as its own, so a later run that reads an older
    /// copy of the list, one that still shows a row the earlier run cancelled, is refused too.
    /// What this cannot catch is a list that goes back in time and shows a row cancelled
    /// before the window as active: an id outside `cancels` is then taken for the plan bought
    /// in the window. The POST answer names no subscription id, so hippius cannot tell the two
    /// apart; it takes the list to move forward.
    ///
    /// `now` is the time of the subscriptions read, which dates this run's marker and ages the
    /// others ([`age`]).
    fn set(
        ctx: &Context<'_>,
        client: &Client,
        profile: &str,
        paid: &[u64],
        now: Now,
    ) -> Result<Self> {
        let path = context::config_path()?;
        let key = client.identity();
        let (previous, marker) = ConfigFile::edit(path.clone(), |config| {
            let previous = config.hub_marker(profile).cloned();
            // Every profile's marker for this origin and token counts, not only this one's:
            // two profiles can hold the same token, and a second subscribe from the other
            // would charge twice. A marker from the future (the clock stepped back) still
            // blocks, however far: a refused repeat is the safe side.
            let in_window: Vec<(String, HubMarker)> = config
                .hub_markers()
                .filter(|(_, old)| old.key() == key && age(old.at(), now) != Age::Expired)
                .map(|(name, old)| (name.to_owned(), old.clone()))
                .collect();
            let mut cancels: Vec<u64> = Vec::new();
            for id in in_window.iter().flat_map(|(_, old)| old.cancels()) {
                if !cancels.contains(id) {
                    cancels.push(*id);
                }
            }
            let known = cancels.len();
            for id in paid {
                if !cancels.contains(id) {
                    cancels.push(*id);
                }
            }
            // Inside the window, a run with nothing new to cancel would buy on top of the
            // plan the list does not show yet.
            if !in_window.is_empty() && cancels.len() == known {
                let sent_from = |name: &str| {
                    if name == profile {
                        "this profile".to_owned()
                    } else {
                        format!(
                            "the profile {}, which holds the same token,",
                            phrase::quote(name)
                        )
                    }
                };
                // A marker the clocks may never age out is not waited out: it still blocks,
                // the safe side, and the hint names the field to remove once the list shows
                // the last subscribe.
                let window = phrase::count(MARKER_SECONDS / 60, "minute");
                let stuck = in_window.iter().find_map(|(owner, old)| {
                    let message = match age(old.at(), now) {
                        Age::Expired | Age::Recent => return None,
                        Age::Ahead => format!(
                            "the Hub subscribe marker of {} is dated after the clock, so it \
                             blocks a subscribe until {window} after that date; subscribing \
                             again could charge twice",
                            sent_from(owner)
                        ),
                        Age::Disputed => format!(
                            "the system clock and the API's `Date` disagree on the age of the \
                             Hub subscribe marker of {}: one puts it {window} or more in the \
                             past and the other does not, so it blocks a subscribe until both \
                             do; subscribing again could charge twice",
                            sent_from(owner)
                        ),
                    };
                    Some((owner, message))
                });
                if let Some((owner, message)) = stuck {
                    let marker = Source::Profile {
                        field: "hub_subscribe",
                        profile: owner.clone(),
                        path: path.clone(),
                    };
                    return Err(
                        Error::replace_required(message, ctx.args()).with_hint(format!(
                            "remove {marker}, once `hippius hub subscription get` lists the last \
                         subscribe"
                        )),
                    );
                }
                // This profile is named when it sent one, else the first that did.
                let owner = in_window
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .find(|name| *name == profile)
                    .or_else(|| in_window.first().map(|(name, _)| name.as_str()))
                    .unwrap_or(profile);
                // No flag gets past this: `--replace` cannot cancel what the list does not
                // show yet, so the hint waits instead of naming the flag (tenet 11).
                return Err(Error::replace_required(
                    format!(
                        "a Hub subscribe was sent from {} in the last {}, and it may not show in \
                         the list yet, so `--replace` cannot cancel it; subscribing again could \
                         charge twice",
                        sent_from(owner),
                        phrase::count(MARKER_SECONDS / 60, "minute")
                    ),
                    ctx.args(),
                )
                .with_hint("wait a few minutes, then run `hippius hub subscription get`"));
            }
            let marker = HubMarker::new(marker_at(now), key, cancels);
            config.set_hub_marker(profile, Some(marker.clone()));
            Ok((previous, marker))
        })?;
        Ok(Self {
            path,
            profile: profile.to_owned(),
            marker,
            previous,
        })
    }

    /// The error to report once `step` fails, after the cancels in `cancelled` went
    /// through. Puts back the marker this one replaced only when nothing changed on the
    /// server: no cancel went through and the failed request had no side effects.
    /// Otherwise this run's marker stays, because it lists every row the run set out to
    /// cancel: a row that was or may have been cancelled can still show as active until
    /// the list syncs, and a marker that does not list it would let a later `--replace`
    /// pass on it and charge twice.
    fn fail(&self, cancelled: &[u64], error: Error, step: &str) -> Error {
        if cancelled.is_empty() && matches!(error.side_effects(), SideEffects::None) {
            self.put_back();
        }
        after_cancels(cancelled, error, step)
    }

    /// Puts back the marker this one replaced, if the file still holds this run's; does
    /// nothing when another run has replaced it since. Best effort: a marker left behind
    /// only refuses a repeat for a few minutes, the safe side, so a failure to write it
    /// does not hide the error being reported.
    fn put_back(&self) {
        drop(ConfigFile::edit(self.path.clone(), |config| {
            if config.hub_marker(&self.profile) == Some(&self.marker) {
                config.set_hub_marker(&self.profile, self.previous.clone());
            }
            Ok(())
        }));
    }
}

/// The cancel a dry run of `--replace` lists between the reads and the POST: a real run sends it
/// once for every active paid subscription, which it knows only after the reads. Its
/// `{subscription_id}` is the one placeholder not written `<...>`: it shipped before the style was
/// set, and changing a field's value is a break (tenet 15). The template goes as it is:
/// `Request::to` would percent-encode a stand-in, and the client refuses a path with an encoding.
fn any_cancel() -> Request {
    let route = hub::SUBSCRIPTION_CANCEL;
    Request::new(
        route.method(),
        route
            .endpoint()
            .template()
            .strip_prefix(API_BASE)
            .expect("a route's template starts with the API base"),
    )
}

/// The error once a step fails. Before any cancel went through it is that step's own
/// error. After one did, it is a partial failure whose stdout names the cancelled
/// subscriptions. It does not say whether the subscribe went through: after a timeout or a
/// 5xx it may have, and only `hippius hub subscription get` can tell, once the chain syncs.
fn after_cancels(cancelled: &[u64], error: Error, step: &str) -> Error {
    if cancelled.is_empty() {
        return error;
    }
    let partial = Error::partial_failure(
        format!(
            "cancelled {}, then the {step} failed",
            subscriptions_named(cancelled)
        ),
        json!({ "cancelled": cancelled }),
        Value::Array(vec![failed_part("step", step, &error)]),
        SideEffects::Partial,
    );
    // A cancel went through, so this run's marker stays (`Mark::fail`), and a rerun inside
    // its window is refused even though the failed step changed nothing: the hint waits the
    // window out. A step that may have been done keeps its own hint, which says to check.
    let window = phrase::count(MARKER_SECONDS / 60, "minute");
    let hint = match (error.side_effects(), error.code()) {
        (SideEffects::Partial, _) => error.hint().unwrap_or(CHECK_FIRST_HINT).to_owned(),
        (SideEffects::None, Code::PaymentRequired) => {
            format!("top up the balance in the console, wait {window}, then run the command again")
        }
        (SideEffects::None, _) => format!("wait {window}, then run the command again"),
    };
    partial.with_hint(hint)
}

/// `the subscription `7``, or `the subscriptions `7` and `8``.
fn subscriptions_named(ids: &[u64]) -> String {
    let ids: Vec<String> = ids.iter().map(phrase::quote).collect();
    format!(
        "the {} {}",
        phrase::plural(ids.len() as u64, "subscription"),
        phrase::join(&ids, "and")
    )
}

/// Sends `request`, a GET whose answer is a list, after the command's dry-run check and
/// confirmation.
fn read_list(ctx: &Context<'_>, client: &Client, request: &Request) -> Result<Vec<Value>> {
    rows_of(&ctx.send(client, request)?, request)
}

/// The rows of `answer`, the whole list `request` read.
fn rows_of(answer: &Response, request: &Request) -> Result<Vec<Value>> {
    hippius::page(answer.json()?)?.into_complete(request.target())
}

/// The plan id for a numeric id or a name in any case, from the catalog.
fn resolve_plan(plans: &[Value], wanted: &str) -> Result<u64> {
    let plans: Vec<hub::Plan> = plans.iter().map(view_of).collect();
    let found = match wanted.parse::<u64>() {
        Ok(id) => plans.iter().find(|p| p.id == Some(id)),
        Err(_) => plans.iter().find(|p| {
            p.name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
        }),
    };
    found.and_then(|plan| plan.id).ok_or_else(|| {
        let names: Vec<String> = plans
            .iter()
            .filter_map(|p| p.name.as_deref())
            .map(phrase::quote)
            .collect();
        Error::usage(
            format!(
                "no Hub plan has the name or id `{wanted}`: the plans are {}",
                phrase::join(&names, "and")
            ),
            "run `hippius hub plans` to see each plan's name and id",
        )
    })
}

/// The ids of active subscriptions to a paid plan. A plan the catalog does not price counts
/// as paid, the safe side: refusing a subscribe costs a retry, charging twice costs money.
///
/// # Errors
///
/// `internal` when a row's `active` is not a boolean, or an active paid row's
/// `subscription_id` is not a number. Skipping such a row would let the subscribe charge
/// twice; it cannot be cancelled by id either.
fn active_paid(plans: &[Value], subscriptions: &[Value]) -> Result<Vec<u64>> {
    let plans: Vec<hub::Plan> = plans.iter().map(view_of).collect();
    let free = |plan_id: u64| {
        plans.iter().any(|p| {
            p.id == Some(plan_id)
                && p.price_credits
                    .as_ref()
                    .and_then(serde_json::Number::as_f64)
                    == Some(0.0)
        })
    };
    let unreadable = || {
        Error::internal(
            "a Hub subscription has no readable `active` or `subscription_id`, so the check \
             for an active paid plan cannot run",
        )
        .with_hint(
            "run `hippius hub subscription get` to see the subscriptions as the API sent them",
        )
    };
    let mut paid = Vec::new();
    for row in subscriptions.iter().map(view_of::<hub::PlanSubscription>) {
        let active = row.active.ok_or_else(unreadable)?;
        if !active || row.plan_id.is_some_and(free) {
            continue;
        }
        paid.push(row.subscription_id.ok_or_else(unreadable)?);
    }
    Ok(paid)
}

fn cancel(ctx: &Context<'_>, client: &Client, subscription_id: u64) -> Result<Printed> {
    let request = Request::to(&hub::SUBSCRIPTION_CANCEL, [&subscription_id])
        .listed_by("hippius hub subscription get")
        .about(format!("cancel the Hub subscription `{subscription_id}`"));
    let done = json!({ "subscription_id": subscription_id, "status": "cancel_submitted" });
    let gate = Gate::Confirm {
        consequence: Some(CANCELLED),
    };
    print_body_or(ctx, client, &request, gate, done)
}

fn namespace(ctx: &Context<'_>, command: &HubNamespace) -> Result<Printed> {
    match command {
        HubNamespace::Availability { namespace } => {
            let request = Request::to(&hub::NAMESPACE_CHECK, [])
                .query("name", namespace.as_str())
                .about(format!("check the Hub namespace `{namespace}`"));
            print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
        }
        // Neither prints the docker robot secret: only the call that issues it does.
        HubNamespace::Status => print_with(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&hub::NAMESPACE_STATUS, []).about("get the Hub namespace status"),
            Gate::Open,
            |r| namespace_read(r.document()?, "the Hub namespace status"),
        ),
        HubNamespace::Get => print_with(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&hub::NAMESPACE, []).about("get the Hub namespace"),
            Gate::Open,
            |r| namespace_read(r.document()?, "the Hub namespace"),
        )
        .map_err(|error| with_provision_hint(ctx, error)),
        // `hippius` prints a `docker login` command it builds and never runs it: logging in
        // to the registry is the person's or the agent's step, with docker's own store.
        HubNamespace::Robot(HubRobot::Get) => print_with(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&hub::ROBOT, []).about("get the Hub robot login"),
            Gate::Open,
            |r| robot_login(ctx, r.document()?),
        )
        .map_err(|error| with_robot_hint(ctx, error)),
        HubNamespace::Robot(HubRobot::Rotate {
            secret: OneTimeSecret { reveal, path },
        }) => {
            rotate_robot(ctx, *reveal, path.as_deref()).map_err(|error| with_robot_hint(ctx, error))
        }
        HubNamespace::Create {
            namespace,
            secret: OneTimeSecret { reveal, path },
        } => provision(ctx, namespace, *reveal, path.as_deref()),
        HubNamespace::Update { visibility, public } => update_namespace(ctx, *visibility, *public)
            .map_err(|error| with_provision_hint(ctx, error)),
    }
}

/// `PATCH /api/registry/me/publicity/ {"public": <bool>}` (swagger
/// `registry_me_publicity_partial_update`), the answer printed as sent. Making the namespace
/// public lets anyone pull from it, so it needs `--public` beside `--yes` (tenet 5), checked
/// before the config file is read; making it private needs `--yes` alone. Either way the
/// storage allowance changes on the server (the `hippius-hub` client: "quota changes
/// server-side"), which the question says.
fn update_namespace(ctx: &Context<'_>, visibility: Visibility, public: bool) -> Result<Printed> {
    let opens = visibility == Visibility::Public;
    if opens {
        require_public(
            ctx,
            public,
            "making the Hub namespace public lets anyone pull its images and models without \
             logging in",
        )?;
    }
    let (word, who) = if opens {
        (
            "public",
            "anyone can pull its images and models without logging in",
        )
    } else {
        ("private", "only logins with access can pull from it")
    };
    let request = Request::to(&hub::PUBLICITY_UPDATE, [])
        .json(&hub::PublicityUpdateBody { public: opens })
        .about(format!("make the Hub namespace {word}"));
    let consequence = format!("{who}, and its storage allowance changes");
    let gate = Gate::Confirm {
        consequence: Some(&consequence),
    };
    print_body(ctx, &ctx.load_authed_client()?, &request, gate)
}

/// `POST /api/registry/robot/rotate/` (swagger `registry_robot_rotate_create`), no body. The
/// answer holds the new robot secret once (the `hippius-hub` client reads `robot_login` and
/// `robot_secret`), so `--reveal` is required before anything is sent (tenet 9), and the
/// secret goes on stdout only.
///
/// The `docker login` handling is the robot read's: the server's command fields are dropped,
/// whatever they hold, `docker_login_command` is built by `hippius` and reads the secret from
/// stdin, and an answer with any other `docker login` command is refused whole, because a
/// command can pass the secret in a way no check can list and could reach a shell history.
/// The secret keys stay, since printing the new secret is what the command is for, unless
/// `--secret-file` names the file it goes to instead.
fn rotate_robot(ctx: &Context<'_>, reveal: bool, secret_file: Option<&Path>) -> Result<Printed> {
    require_reveal_or_file(ctx, reveal, SECRET_FILE, secret_file.is_some())?;
    let request = Request::to(&hub::ROBOT_ROTATE, [])
        .listed_by("hippius hub namespace robot get")
        .about("rotate the Hub robot secret");
    let consequence = format!(
        "every docker login that uses the old secret stops working, and {}",
        shown_once("the new secret", secret_file)
    );
    let gate = Gate::Confirm {
        consequence: Some(&consequence),
    };
    let client = ctx.load_authed_client()?;
    print_with(ctx, &client, &request, gate, |response| {
        issued_robot(
            ctx,
            response.document()?,
            Issued {
                what: "the Hub robot rotate answer",
                done: "the old secret no longer works",
                again: Some(ROTATE_ROBOT),
                secret_file,
            },
        )
    })
}

/// What [`issued_robot`] needs to know about the answer it prints.
#[derive(Clone, Copy)]
pub(crate) struct Issued<'a> {
    /// The answer, named in a refusal.
    pub(crate) what: &'a str,
    /// What has happened on the server already.
    pub(crate) done: &'a str,
    /// The words after `hippius` of the command that issues a new secret, when there is one.
    pub(crate) again: Option<&'a str>,
    /// The file `--secret-file` names, which the secret goes to instead of stdout.
    pub(crate) secret_file: Option<&'a Path>,
}

/// An answer that issues a robot or key secret as `hippius` prints it: the namespace create,
/// the robot rotate ([`rotate_robot`]), and the key create and rotate. The secret keys
/// stay, since printing the new secret is what the command is for, but the server's
/// `docker login` command fields are dropped, whatever they hold, and `docker_login_command`
/// is built by `hippius` and reads the secret from stdin. The robot's name is `robot_login`
/// (the `hippius-hub` client), `robot_name` (the provision answer), or `username` or
/// `login`, as the robot read and the key list name it; with none, `docker_login_command`
/// is null.
///
/// With `--secret-file`, the secret goes to that file and not to stdout ([`save_secret`]
/// with [`is_robot_secret`]), before either refusal below, so a refused answer loses no
/// secret: the refusal names the file. A text-mode note names it on success.
///
/// # Errors
///
/// `internal`, with nothing printed and `side_effects` `partial`, when the answer holds a
/// `docker login` command outside the keys that are dropped (when its `--secret-file` cannot
/// be written, only the secret is printed, so it is not lost), since a command can pass the
/// secret in a way no check can list and could reach a shell history; or a login
/// [`docker_login_command`] refuses. The write is done already, so the hint says to issue a
/// new secret rather than to retry blindly.
fn issued_robot(ctx: &Context<'_>, body: Value, issued: Issued<'_>) -> Result<Value> {
    let Issued {
        what,
        done,
        again,
        secret_file,
    } = issued;
    let again = again
        .and_then(|words| ctx.next_command(words))
        .map(|command| format!("run `{command}` to issue a new secret, and if it is refused too, "))
        .unwrap_or_default();
    let refused = |message: String| {
        Error::internal(message)
            .with_side_effects(SideEffects::Partial)
            .with_hint(format!(
                "{again}report the refused answer at `{}`",
                hippius::ISSUES_URL
            ))
    };
    let body = without_keys(body, &|key| {
        LOGIN_COMMAND_KEYS.contains(&key.to_ascii_lowercase().as_str())
    });
    // Checked before the secret goes to its file: a file that cannot be written puts the
    // whole answer on stdout so the secret is not lost, and an answer that holds a `docker
    // login` command must not reach stdout at all.
    let login_command = holds_a_login_command(&body);
    // What such an answer may still print when its file fails: the secret alone, under its
    // own key, as `--reveal` without a file would print it, so the secret is not lost.
    let secrets_only: Map<String, Value> = body
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| is_issued_secret(key, value))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    // The secret goes to its file before any refusal below, which prints nothing: with
    // `--secret-file` the refused answer then loses no secret.
    let (mut body, saved) = match secret_file {
        Some(path) => {
            let (body, written) = save_secret(path, body, &is_robot_secret).map_err(|error| {
                if login_command {
                    refused(format!(
                        "{what} holds a `docker login` command, which may pass the secret where \
                         it could be copied into a shell history, and the secret could not be \
                         written to {}, so `hippius` printed only the secret on stdout; {done}",
                        phrase::quote(path.display())
                    ))
                    .after_write(Value::Object(secrets_only))
                } else {
                    error
                }
            })?;
            (body, written.then_some(path))
        }
        None => (body, None),
    };
    let kept = saved
        .map(|path| format!("; the secret is in {}", phrase::quote(path.display())))
        .unwrap_or_default();
    if login_command {
        return Err(refused(format!(
            "{what} holds a `docker login` command, which may pass the secret where it could be \
             copied into a shell history, so `hippius` printed none of it; {done}{kept}"
        )));
    }
    let login = ["robot_login", "robot_name", "username", "login"]
        .iter()
        .find_map(|key| body.get(key)?.as_str())
        .map(docker_login_command)
        .transpose()
        .map_err(|error| refused(format!("{}; {done}{kept}", error.message())))?;
    if let Value::Object(fields) = &mut body {
        fields.insert("docker_login_command".to_owned(), login.into());
    }
    if let Some(path) = saved {
        ctx.note(&format!(
            "the secret is in {}, and not printed: give that file on stdin to the \
             document's `docker_login_command`, and delete it once the secret is stored where it \
             is used",
            phrase::quote(path.display())
        ));
    }
    Ok(body)
}

/// The keys the console reads a robot secret from, because Harbor and the Hippius backend
/// have named it differently over time.
const ROBOT_SECRET_KEYS: [&str; 4] = ["secret", "password", "robot_secret", "token"];

/// The keys a server `docker login` command may sit under: the robot read's `docker_login`,
/// the `hippius-hub` client's `docker_login_cmd`, and two generic names. Each is dropped whatever
/// its value holds, even an encoding no check can read, such as base64.
const LOGIN_COMMAND_KEYS: [&str; 4] = ["docker_login", "docker_login_cmd", "login_cmd", "command"];

/// `value` as the robot read and the key list and delete of `hub keys` print it, since a key
/// is a robot too, or `None` when it must not be printed at all.
///
/// Dropped at any depth: a key that is one of the [`ROBOT_SECRET_KEYS`] in any case, or
/// holds `password` in any case (`DOCKER_PASSWORD`), and a key in [`LOGIN_COMMAND_KEYS`].
/// What is left must not hold a `docker login` command anywhere ([`holds_a_login_command`]):
/// a command can pass the secret in more ways than a check can list (`-p`, `--password=`,
/// `echo ... |`, a `DOCKER_PASSWORD=` prefix, an argv array, or a form not yet seen), and a
/// secret cannot be cut out of one reliably, so such an answer is refused whole and nothing
/// is printed: this fails closed.
fn without_robot_secrets(value: Value) -> Option<Value> {
    let value = without_secret_keys(value);
    (!holds_a_login_command(&value)).then_some(value)
}

/// A namespace read (`namespace get` or `status`), `what`, as the robot read prints it
/// ([`without_robot_secrets`]): the provision answer issues the robot secret, and only that
/// call prints it (tenet 9, which outranks keeping a field a document printed before).
///
/// # Errors
///
/// `internal`, with nothing printed, when the answer holds a `docker login` command outside
/// the keys that are dropped.
fn namespace_read(body: Value, what: &str) -> Result<Value> {
    without_robot_secrets(body).ok_or_else(|| {
        Error::internal(format!(
            "{what} holds a `docker login` command, which may pass the robot secret, and `hippius` \
             prints a robot secret only when it is issued"
        ))
        .with_hint(format!(
            "run `hippius hub namespace robot get` for the robot's name, and report the answer at \
             `{}`",
            hippius::ISSUES_URL
        ))
    })
}

fn without_secret_keys(value: Value) -> Value {
    without_keys(value, &is_robot_secret)
}

/// Whether `key` and `value`, a field of an answer that issues a robot or key secret, are
/// that secret: one of the [`ROBOT_SECRET_KEYS`] in any case, holding a string.
fn is_issued_secret(key: &str, value: &Value) -> bool {
    ROBOT_SECRET_KEYS.contains(&key.to_ascii_lowercase().as_str()) && value.is_string()
}

/// The key under which `body`, an issuing answer as printed, holds the secret, whichever of
/// its names that is.
fn issued_secret_key(body: &Value) -> Option<&str> {
    body.as_object()?
        .iter()
        .find(|(key, value)| is_issued_secret(key, value))
        .map(|(key, _)| key.as_str())
}

/// Whether `body`, an issuing answer as printed, names the file `--secret-file` moved the
/// secret to: [`save_secret`] leaves `<key>_file` for each key it moved.
fn holds_a_saved_secret(body: &Value) -> bool {
    body.as_object().is_some_and(|fields| {
        fields.iter().any(|(key, value)| {
            key.strip_suffix("_file").is_some_and(is_robot_secret) && value.is_string()
        })
    })
}

/// Whether `key` may hold a robot or key secret, or a `docker login` command: one of the
/// [`ROBOT_SECRET_KEYS`] or [`LOGIN_COMMAND_KEYS`], or a key with `password` in it, in any case.
fn is_robot_secret(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ROBOT_SECRET_KEYS.contains(&key.as_str())
        || LOGIN_COMMAND_KEYS.contains(&key.as_str())
        || key.contains("password")
}

/// `value` without every key, at any depth, that `withheld` holds.
fn without_keys(value: Value, withheld: &dyn Fn(&str) -> bool) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(key, _)| !withheld(key))
                .map(|(key, value)| (key, without_keys(value, withheld)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| without_keys(item, withheld))
                .collect(),
        ),
        other => other,
    }
}

/// Whether any string or object key in `value`, or the strings of any array joined by
/// spaces (an argv array), holds `docker login` ([`holds_docker_login`]), at any depth.
fn holds_a_login_command(value: &Value) -> bool {
    match value {
        Value::String(text) => holds_docker_login(text),
        Value::Array(items) => {
            let words: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            holds_docker_login(&words.join(" ")) || items.iter().any(holds_a_login_command)
        }
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| holds_docker_login(key) || holds_a_login_command(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// The robot read's answer as `hippius` prints it ([`without_robot_secrets`]), with the
/// `docker_login_command` `hippius` builds. Swagger (`registry_me_robot_list`) says the answer
/// has no secret; this keeps one out of stdout if it ever carries one, because only the
/// call that issues the secret may print it (tenet 9).
///
/// The robot's name is `username`, as the console reads it, or `login`, as the
/// `hippius-hub` client's tests of this route answer it; with neither,
/// `docker_login_command` is null.
///
/// # Errors
///
/// `internal`, with nothing printed, when the answer holds a `docker login` command outside
/// the keys that are dropped.
fn robot_login(ctx: &Context<'_>, body: Value) -> Result<Value> {
    let Some(mut body) = without_robot_secrets(body) else {
        let rotate = ctx
            .next_command(ROTATE_ROBOT)
            .map(|rotate| format!("; `{rotate}` issues a new one"))
            .unwrap_or_default();
        return Err(Error::internal(
            "the Hub robot login answer holds a `docker login` command, which may pass the \
             secret, and `hippius` does not print a robot secret",
        )
        .with_hint(format!(
            "log in with `docker login --password-stdin`, which reads the secret from \
             stdin{rotate}"
        )));
    };
    let login = ["username", "login"]
        .iter()
        .find_map(|key| body.get(key)?.as_str())
        .map(docker_login_command)
        .transpose()?;
    if let Value::Object(fields) = &mut body {
        fields.insert("docker_login_command".to_owned(), login.into());
    }
    Ok(body)
}

/// Whether `text` holds the words `docker login`, in any case and with any whitespace
/// between them, as a shell would run them. The zero-width spaces and joiners (U+200B,
/// U+200C, U+200D) and the byte order mark (U+FEFF) count as spaces: Rust does not call them
/// whitespace, and a terminal shows nothing for them, so `docker\u{200B}login` reads as the
/// command. Quotes, backquotes, and backslashes are dropped first, as a shell drops them
/// from a word (`"docker" "login"`, `docke\r login`, a line ended by a backslash), and a word
/// that ends in `docker` followed later by the word `login` counts too, which a flag between
/// them (`docker -D login`) or a substitution (`$(printf docker) login`) would not hide.
/// This fails closed: a sentence that names both words is refused as well.
fn holds_docker_login(text: &str) -> bool {
    let spaced = text
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '`' | '\\'))
        .map(|c| match c {
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' => ' ',
            c => c,
        })
        .collect::<String>()
        .to_ascii_lowercase();
    let words: Vec<&str> = spaced.split_whitespace().collect();
    let bare = |word: &str| {
        word.trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_owned()
    };
    words.join(" ").contains("docker login")
        || words
            .iter()
            .position(|word| bare(word).ends_with("docker"))
            .is_some_and(|at| words.iter().skip(at + 1).any(|word| bare(word) == "login"))
}

/// The `docker login` command for the robot or key `login`, built by `hippius` from the registry
/// host it knows: it reads the secret from stdin, so it never holds one. The login is
/// single-quoted when a shell would change it, as Harbor's `robot$...` would be.
///
/// # Errors
///
/// `internal` when the login starts with `-`: quoting does not stop `docker` reading it
/// as a flag, so the command would not log in as the robot it names.
fn docker_login_command(login: &str) -> Result<String> {
    if login.starts_with('-') {
        // The login is not quoted: a value that reads as a flag may be one, such as
        // `--password=...`.
        return Err(Error::internal(
            "the API answered a login that starts with `-`, which `docker login -u` would read \
             as a flag, so `hippius` printed none of the answer",
        ));
    }
    Ok(format!(
        "docker login {REGISTRY_HOST} -u {} --password-stdin",
        phrase::shell_word(login)
    ))
}

/// `error` with a hint when it is the API's answer to an account that has no Hub namespace yet
/// ([`set_up_first`]: `You must call /api/registry/provision/ first.`). The hint carries this run's
/// profile and origin, so the namespace it creates is on the server this run read.
fn with_provision_hint(ctx: &Context<'_>, error: Error) -> Error {
    if set_up_first(&error, hub::NAMESPACE_CREATE.endpoint().template()) {
        let hint = run_hint(
            ctx,
            "hub namespace create <namespace> --reveal --yes",
            "to create the account's Hub namespace",
        );
        error.with_hint(hint)
    } else {
        error
    }
}

/// The words after `hippius` of the command that issues a new docker robot secret.
const ROTATE_ROBOT: &str = "hub namespace robot rotate --reveal --yes";

/// The words after `hippius` of the command that issues a registry login now that the API has
/// retired the robot: a Hub access key, which the API's own refusal names in its place.
const CREATE_KEY: &str = "hub keys create --name <name> --role push --secret-file <path> --yes";

/// The code of the API's `410` to the robot read and rotate: it retired Harbor's robot logins,
/// and a Hub access key replaces them (`details.keys_endpoint` names `/api/registry/keys/`).
const ROBOT_RETIRED: &str = "harbor_robots_retired";

/// The hint of a robot command's failure: the namespace's set-up hint
/// ([`with_provision_hint`]), or, when the API says it retired the robot logins, the command
/// that issues a Hub access key, in place of the generic hint to upgrade `hippius` that a `410`
/// gets, which no release of `hippius` could follow. The error stays `validation`, exit 1.
fn with_robot_hint(ctx: &Context<'_>, error: Error) -> Error {
    let refusal = error
        .details()
        .map(view_of::<hippius::routes::compute::Refusal>)
        .unwrap_or_default();
    if error.http_status() == Some(410) && refusal.is(ROBOT_RETIRED) {
        let hint = run_hint(
            ctx,
            CREATE_KEY,
            "to issue a Hub access key: the API retired the robot login, and a key logs in to \
             the registry in its place",
        );
        error.with_hint(hint)
    } else {
        with_provision_hint(ctx, error)
    }
}

/// `POST /api/registry/provision/ {"namespace"}`. Succeeds directly with `--yes` without
/// requiring `--reveal` or `--secret-file` (redacting any legacy Harbor robot secret from stdout),
/// while keeping `--secret-file` and `--reveal` backward-compatible when explicitly passed.
fn provision(
    ctx: &Context<'_>,
    name: &Namespace,
    reveal: bool,
    secret_file: Option<&Path>,
) -> Result<Printed> {
    let request = Request::to(&hub::NAMESPACE_CREATE, [])
        .json(&hub::NamespaceCreateBody {
            namespace: name.as_str(),
        })
        .about(format!("create the Hub namespace `{name}`"));
    let consequence = secret_file.map(|_| shown_once("its robot secret", secret_file));
    let gate = Gate::Confirm {
        consequence: consequence.as_deref(),
    };
    let client = ctx.load_authed_client()?;
    print_with(ctx, &client, &request, gate, |response| {
        if !reveal && secret_file.is_none() {
            let doc = response.document()?;
            let Some(clean) = without_robot_secrets(doc) else {
                return Err(Error::internal(
                    "the Hub namespace create answer holds a `docker login` command, which may \
                     pass the secret where it could be copied into a shell history, so `hippius` \
                     printed none of it; the create was sent",
                )
                .with_side_effects(SideEffects::Partial));
            };
            if let Some(create) = ctx.next_command(CREATE_KEY) {
                ctx.note(&format!(
                    "created the Hub namespace `{name}`; run `{create}` to issue a scoped Hub CI \
                     key"
                ));
            }
            return Ok(clean);
        }
        let body = issued_robot(
            ctx,
            response.document()?,
            Issued {
                what: "the Hub namespace create answer",
                done: "the create was sent",
                again: Some(CREATE_KEY),
                secret_file,
            },
        )?;
        let secret = issued_secret_key(&body);
        if holds_a_saved_secret(&body) {
            // `issued_robot` named the file in its note.
        } else if secret.is_none() {
            let why = "no `robot_secret` was issued, because the namespace already \
                       exists or is pending";
            match ctx.next_command(CREATE_KEY) {
                Some(create) => ctx.note(&format!("{why}; `{create}` issues a Hub access key")),
                None => ctx.note(why),
            }
        } else if let (Some(secret), Some(_)) =
            (secret, body.get("robot_name").and_then(Value::as_str))
        {
            // The robot name is not repeated: Harbor names a robot `robot$...`, and a shell
            // expands the `$`, so the person copies it from the output. `hippius` never runs the
            // login itself.
            ctx.note(&format!(
                "log in to the registry with `docker login {REGISTRY_HOST} --username \
                 <robot_name> --password-stdin`, giving it `{secret}` on stdin"
            ));
        }
        Ok(body)
    })
    .map_err(|error| match error.code() {
        Code::PaymentRequired if !has_activation_or_exposure_code(&error) => error.with_hint(
            "activate the account with a `$1` deposit via x402 USDC, Gamma, TAO, or hAlpha (`$5` \
             minimum by card): run `hippius billing top-up --method x402 --amount 1 --yes` or \
             `hippius billing free-tier`, then run the command again",
        ),
        _ => error,
    })
}

fn has_activation_or_exposure_code(error: &Error) -> bool {
    let code = error
        .details()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("code").or_else(|| obj.get("error")))
        .and_then(Value::as_str);
    matches!(
        code,
        Some("active_account_required" | "public_exposure_locked")
    )
}

/// What a Hub subscription cancel leaves, for its question and `hippius api`'s. The grace period
/// and the deletion after it are the ones the Hub billing docs state.
pub(crate) const CANCELLED: &str = "the namespace stays available for a 30-day grace period, \
                                    and subscribing again within it keeps everything; when it \
                                    ends, the namespace and everything in it are deleted for good";

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    /// 2026-11-03 10:00:00 UTC. Each reading is given in seconds from it.
    const T: u64 = 1_793_700_000;

    /// The time now as a run reads it: the API's `Date`, `date` seconds from [`T`], when the
    /// answer has one, and the local clock `local` seconds from [`T`]. The two are independent,
    /// so either can be ahead, behind, or stopped.
    fn read(date: Option<i64>, local: i64) -> Now {
        let date = date.map(|offset| {
            let clock = (10 * 3_600_i64 + offset).unsigned_abs();
            assert!(
                (-36_000..50_400).contains(&offset),
                "the dates stay on one day"
            );
            format!(
                "Tue, 03 Nov 2026 {:02}:{:02}:{:02} GMT",
                clock / 3_600,
                clock / 60 % 60,
                clock % 60
            )
        });
        let local = T.checked_add_signed(local).expect("a time after 1970");
        Now::of(
            date.as_deref(),
            UNIX_EPOCH + Duration::from_secs(local),
            "test",
        )
        .expect("the local clock is after 1970")
    }

    /// Where the marker a run set at `first` stands at `second`, dated as [`Mark::set`] dates it.
    fn age_at(first: Now, second: Now) -> Age {
        age(marker_at(first), second)
    }

    const WINDOW: i64 = 600;

    #[test]
    fn the_window_is_ten_minutes() {
        assert_eq!(MARKER_SECONDS, WINDOW.unsigned_abs());
    }

    #[test]
    fn without_a_date_the_window_is_the_local_clocks() {
        let first = read(None, 0);
        assert_eq!(marker_at(first), T);
        assert_eq!(age_at(first, read(None, 0)), Age::Recent);
        assert_eq!(age_at(first, read(None, WINDOW - 1)), Age::Recent);
        assert_eq!(age_at(first, read(None, WINDOW)), Age::Expired);
        // The clock stepped back: a few minutes is a wait, further is the field to remove.
        assert_eq!(age_at(first, read(None, -1)), Age::Recent);
        assert_eq!(age_at(first, read(None, -WINDOW)), Age::Recent);
        assert_eq!(age_at(first, read(None, -WINDOW - 1)), Age::Ahead);
        assert_eq!(age_at(first, read(None, -86_400)), Age::Ahead);
    }

    /// Issue 27: a local clock 20 minutes slow on the first run and set right before the
    /// second (an NTP correction) aged the marker out a minute later by the local clock alone.
    /// The first run's `Date` dates the marker, so the window is the API's 10 minutes.
    #[test]
    fn a_forward_step_of_the_local_clock_does_not_end_the_window() {
        let first = read(Some(0), -1_200);
        assert_eq!(marker_at(first), T);
        assert_eq!(age_at(first, read(Some(60), 60)), Age::Recent);
        assert_eq!(
            age_at(first, read(Some(WINDOW - 1), WINDOW - 1)),
            Age::Recent
        );
        assert_eq!(age_at(first, read(Some(WINDOW), WINDOW)), Age::Expired);
        // Stepped forward by an hour between two runs that both read a `Date`: it still blocks,
        // and as the local clock has the window, the refusal names the field to remove.
        assert_eq!(
            age_at(read(Some(0), 0), read(Some(60), 3_660)),
            Age::Disputed
        );
        // Without a `Date` on the second run there is only the local clock, as in 0.16.
        assert_eq!(age_at(read(Some(0), 0), read(None, 3_660)), Age::Expired);
    }

    /// A `Date` 20 minutes fast when the marker is set dates it 20 minutes ahead. While the
    /// `Date` is read, the next run is told to wait, not to remove a subscribe a minute old; once
    /// the `Date` puts it 10 minutes old and the local clock does not, the clocks disagree.
    #[test]
    fn a_fast_date_on_the_first_run_is_a_wait_until_the_window_has_passed_by_it() {
        let first = read(Some(1_200), 0);
        assert_eq!(marker_at(first), T + 1_200);
        assert_eq!(age_at(first, read(Some(1_260), 60)), Age::Recent);
        assert_eq!(
            age_at(first, read(Some(1_200 + WINDOW - 1), WINDOW - 1)),
            Age::Recent
        );
        assert_eq!(
            age_at(first, read(Some(1_200 + WINDOW), WINDOW)),
            Age::Disputed
        );
        // It expires only once the local clock, the slower one, has the window too.
        assert_eq!(age_at(first, read(Some(2_399), 1_799)), Age::Disputed);
        assert_eq!(age_at(first, read(Some(2_400), 1_800)), Age::Expired);
        // A run that reads no `Date` has only the local clock, 20 minutes behind the marker.
        assert_eq!(age_at(first, read(None, 60)), Age::Ahead);
    }

    /// A `Date` 20 minutes slow leaves the local clock's time on the marker, and the window by
    /// the local clock is a wait; past it, the `Date` still puts the marker in the future.
    #[test]
    fn a_slow_date_is_a_wait_by_the_local_clock_then_disputed() {
        let first = read(Some(-1_200), 0);
        assert_eq!(marker_at(first), T);
        assert_eq!(age_at(first, read(Some(-1_140), 60)), Age::Recent);
        assert_eq!(
            age_at(first, read(Some(-WINDOW - 1), WINDOW - 1)),
            Age::Recent
        );
        assert_eq!(age_at(first, read(Some(-WINDOW), WINDOW)), Age::Disputed);
        assert_eq!(age_at(first, read(Some(WINDOW), 1_800)), Age::Expired);
    }

    /// A local clock an hour slow: the marker is dated by the `Date`. Read with the `Date`, it is
    /// a wait and then disputed; read without one, it is an hour ahead of the clock.
    #[test]
    fn a_slow_local_clock_is_ahead_without_a_date() {
        let first = read(Some(0), -3_600);
        assert_eq!(marker_at(first), T);
        assert_eq!(age_at(first, read(Some(60), -3_540)), Age::Recent);
        assert_eq!(age_at(first, read(Some(WINDOW), -3_000)), Age::Disputed);
        assert_eq!(age_at(first, read(None, -3_540)), Age::Ahead);
    }

    /// A `Date` that has stopped, before the marker's time, at it, or after it inside the
    /// window, never ages the marker out, and once the local clock has the window the refusal
    /// stops saying to wait: 0.16 would have let the subscribe through there.
    #[test]
    fn a_stopped_date_is_never_waited_out() {
        for stopped in [-WINDOW + 1, -300, 0] {
            let first = read(Some(stopped), 0);
            assert_eq!(marker_at(first), T, "{stopped}");
            assert_eq!(age_at(first, read(Some(stopped), WINDOW - 1)), Age::Recent);
            for local in [WINDOW, 3_600, 86_400] {
                let second = read(Some(stopped), local);
                assert_eq!(age_at(first, second), Age::Disputed, "{stopped} {local}");
            }
        }
        // Stopped after a marker the local clock dated alone, inside its window.
        let first = read(None, 0);
        for local in [WINDOW, 86_400] {
            assert_eq!(
                age_at(first, read(Some(300), local)),
                Age::Disputed,
                "{local}"
            );
        }
    }

    /// For every reading of either run, a marker expires no sooner than by the local clock alone
    /// (0.16's rule) or, when both runs read a `Date`, by the `Date` alone; and a marker the later
    /// clock puts at least the window in the past, or that is more than the window ahead of
    /// both, is never a wait.
    #[test]
    fn the_window_is_never_shorter_than_by_either_clock_nor_a_wait_for_ever() {
        let offsets = [
            -3_600, -1_200, -601, -600, -599, -1, 0, 1, 599, 600, 601, 1_200, 3_600,
        ];
        let dates = offsets.map(Some).into_iter().chain([None]);
        for first_date in dates.clone() {
            for first_local in offsets {
                let first = read(first_date, first_local);
                let at = marker_at(first);
                for second_date in dates.clone() {
                    for second_local in offsets {
                        let second = read(second_date, second_local);
                        let age = age_at(first, second);
                        let case = format!(
                            "{first_date:?} {first_local} -> \
                             {second_date:?} {second_local}: {age:?}"
                        );
                        let by_local = second_local - first_local;
                        let by_date = first_date.zip(second_date).map(|(a, b)| b - a);
                        if age == Age::Expired {
                            assert!(by_local >= WINDOW, "{case}");
                            assert!(by_date.is_none_or(|by_date| by_date >= WINDOW), "{case}");
                        }
                        let later = second.latest.cast_signed() - at.cast_signed();
                        if !(-WINDOW..WINDOW).contains(&later) {
                            assert_ne!(age, Age::Recent, "{case}");
                        }
                        if age == Age::Ahead {
                            assert!(later < -WINDOW, "{case}");
                        }
                    }
                }
            }
        }
    }
}
