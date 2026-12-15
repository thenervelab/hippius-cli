//! `hippius auth logout`: revoke the stored tokens of a profile that it may revoke, its extension
//! slots' first, each with itself, and remove them, and the profile's account, project, and
//! billing selections, from the config file in one change.
//!
//! By default only a token this config's browser sign-in stored is revoked: its profile holds
//! the `token_id` the sign-in returned. A token stored from `--token-file` or `--paste` may be
//! shared with CI or another machine, so it is removed locally only, with a warning, unless
//! `--revoke` asks for it.

use std::path::Path;

use hippius::{
    Client, ConfigFile, Error, Failure, Given, Request, Result, SideEffects, Source, Token, phrase,
    routes,
};
use serde_json::{Map, Value};

use super::{
    ServerRevoke, after_server_revoke_error, revoke_failure_hint, revoke_on_server,
    warn_if_env_token_remains,
};
use crate::cli::LogoutArgs;
use crate::commands::{Printed, local_dry_run, object};
use crate::context::{self, Confirmed, Context, Question};

/// Where the console lists the tokens of an account, to revoke one `hippius` did not.
pub(super) const CONSOLE_TOKENS: &str = "https://console.hippius.com/dashboard/settings";

/// Which stored tokens a logout revokes on the server before it removes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Revoking {
    /// `--local-only`: none.
    Nothing,
    /// The default: the profile's own token when this config's browser sign-in stored it, which
    /// its `token_id` says.
    SignedIn,
    /// `--revoke`: every stored token, wherever it came from; a legacy slot token, which
    /// cannot revoke itself, is still removed locally only.
    Every,
}

impl Revoking {
    pub(super) const fn of(args: &LogoutArgs) -> Self {
        if args.local_only {
            Self::Nothing
        } else if args.revoke {
            Self::Every
        } else {
            Self::SignedIn
        }
    }
}

/// Where a token is stored, as a message names it: `` the profile `work` `` or `` the `drive`
/// extension slot of the profile `work` ``.
pub(super) fn place(profile: &str, extension: Option<&str>) -> String {
    match extension {
        None => format!("the profile `{profile}`"),
        Some(extension) => {
            format!("the `{extension}` extension slot of the profile `{profile}`")
        }
    }
}

/// What a logout does with one stored token.
enum Step {
    /// Revoke it with `POST /api/auth/tokens/revoke-self/`, sent with the token itself to the
    /// origin it is stored for, then remove it.
    Revoke {
        client: Box<Client>,
        request: Box<Request>,
    },
    /// No token is stored there, or it was removed meanwhile: nothing to send or warn about.
    Remove,
    /// Remove a stored token without telling the server, and warn that it stays valid:
    /// `--local-only`, or a token the logout does not revoke by default.
    Kept,
    /// A slot's legacy console token, which cannot revoke itself: remove it, and warn.
    Legacy,
    /// A slot that holds the profile's own token, which the profile's revoke covers.
    SameAsProfile,
}

/// One place a logout empties: the profile's own token, or an extension slot.
struct Held {
    /// The extension whose slot this is, or `None` for the profile's own token.
    extension: Option<String>,
    step: Step,
    /// What the server said to the revoke, once sent; for a slot that holds the profile's
    /// token, what it said to the profile's.
    outcome: Option<ServerRevoke>,
}

impl Held {
    fn extension(&self) -> Option<&str> {
        self.extension.as_deref()
    }

    /// What the question says the logout does here.
    fn action(&self, profile: &str) -> String {
        let place = place(profile, self.extension());
        match (&self.step, self.extension()) {
            (Step::Revoke { client, .. }, None) => format!(
                "revoke the stored token on `{}` and remove it from {place}",
                client.origin_str()
            ),
            (Step::Revoke { client, .. }, Some(_)) => format!(
                "revoke the token in {place} on `{}` and remove it",
                client.origin_str()
            ),
            (Step::Remove | Step::Kept | Step::Legacy | Step::SameAsProfile, _) => {
                format!("remove the stored token from {place}")
            }
        }
    }

    fn revoked(&self) -> bool {
        self.outcome == Some(ServerRevoke::Revoked)
    }

    /// Whether the token was a legacy one that is removed locally only, which the logout warns
    /// about. A slot holding the profile's token is the profile's warning.
    fn legacy(&self) -> bool {
        match self.step {
            Step::Legacy => true,
            Step::SameAsProfile | Step::Kept | Step::Remove => false,
            Step::Revoke { .. } => self.outcome == Some(ServerRevoke::LegacyUnrevoked),
        }
    }

    /// Whether the logout removes a stored token here without telling the server.
    const fn kept(&self) -> bool {
        matches!(self.step, Step::Kept)
    }
}

/// `hippius auth logout [--extension <name>] [--local-only | --revoke]`: without `--extension`,
/// the profile's extension slots, then its own token and its selections; with it, that slot
/// alone.
pub(super) fn run(
    ctx: &Context<'_>,
    revoking: Revoking,
    extension: Option<&str>,
) -> Result<Printed> {
    let extension = extension
        .map(crate::extensions::named)
        .transpose()?
        .map(|named| named.name);
    let path = context::config_path()?;
    let overrides = ctx.overrides()?;
    let config = ConfigFile::load(path.clone())?;
    let profile = config.profile_name(&overrides)?;
    let mut held = plan(ctx, &config, &profile, extension, revoking)?;
    if ctx.dry_run() {
        return dry_run(ctx, &profile, extension, &held);
    }
    let confirmed = confirm(ctx, &profile, &held)?;

    // Another `hippius` may have removed or replaced a token while the question waited: one
    // replaced is not touched, and one removed is not revoked.
    let fresh = ConfigFile::load(path.clone())?;
    for one in &mut held {
        if !stored(&fresh, &profile, one.extension()) {
            one.step = Step::Remove;
        } else if !same(&fresh, &config, &profile, one.extension()) {
            return Err(changed_while_asked(ctx, &place(&profile, one.extension())));
        }
    }
    // A slot holding the profile's token counts on the profile's revoke: with the profile's
    // token removed meanwhile, that revoke is not sent, so the slot's token is left in place.
    let own_removed = held
        .iter()
        .any(|one| one.extension.is_none() && matches!(one.step, Step::Remove));
    if own_removed
        && let Some(one) = held
            .iter()
            .find(|one| matches!(one.step, Step::SameAsProfile))
    {
        return Err(
            changed_while_asked(ctx, &place(&profile, None)).with_message(format!(
                "the stored token of {} changed while the question waited, so the token of {} it \
             also held was left in place",
                place(&profile, None),
                place(&profile, one.extension())
            )),
        );
    }
    // A revoke cannot be taken back, so a file the removal could not write is refused first.
    if held
        .iter()
        .any(|one| matches!(one.step, Step::Revoke { .. }))
    {
        ConfigFile::check_writable(&path)?;
    }
    let retry = revoke_failure_hint(overrides.profile.as_ref(), extension, revoking);
    send(ctx, &mut held, &confirmed, &retry)?;
    clear(ctx, (&path, &config), &profile, &held)?;
    for one in held.iter().filter(|one| one.legacy()) {
        ctx.run_warning(&legacy_warning(&profile, one.extension()));
    }
    for one in held.iter().filter(|one| one.kept()) {
        ctx.run_warning(&kept_warning(&profile, one.extension(), revoking));
    }
    if extension.is_none() {
        warn_if_env_token_remains(ctx, &overrides);
    }
    Ok(Printed::Document(Value::Object(document(
        &profile, extension, &held,
    ))))
}

/// What the logout does with each stored token, slots first, without sending anything. A
/// stored token that cannot be read is refused, unless `--local-only` only removes it.
fn plan(
    ctx: &Context<'_>,
    config: &ConfigFile,
    profile: &str,
    extension: Option<&'static str>,
    revoking: Revoking,
) -> Result<Vec<Held>> {
    let local_only = revoking == Revoking::Nothing;
    let own = match extension {
        _ if local_only => None,
        None => config.stored_credential(profile)?,
        // The profile's token is only compared with the slot's here: one that cannot be read
        // is not the slot's, and is left to a logout of the profile.
        Some(_) => config.stored_credential(profile).ok().flatten(),
    };
    let slots = extension.map_or_else(
        || config.extension_slots(profile),
        |extension| vec![extension.to_owned()],
    );
    let mut held = Vec::new();
    for slot in slots {
        let in_slot = if local_only {
            None
        } else {
            config
                .extension_token(profile, &slot)
                .map_err(|error| unknown_slot_hint(error, config, profile, &slot))?
        };
        let step = match in_slot {
            None if local_only && stored(config, profile, Some(&slot)) => Step::Kept,
            None => Step::Remove,
            // Revoking the slot's copy would end the profile's token too; without `--revoke`
            // nothing is revoked, so the copy alone is removed.
            Some(token) if own.as_ref().is_some_and(|(own, _)| own == token.token()) => {
                match extension {
                    Some(extension) if revoking == Revoking::Every => {
                        return Err(shared_with_profile(config, profile, extension));
                    }
                    Some(_) => Step::Kept,
                    None => Step::SameAsProfile,
                }
            }
            Some(token) if !token.token().is_personal() => Step::Legacy,
            // A slot's token comes from `--token-file` or `--paste`, never the browser sign-in.
            Some(_) if revoking == Revoking::SignedIn => Step::Kept,
            Some(token) => {
                let origin = Given {
                    value: token.origin().to_owned(),
                    source: Source::ExtensionSlot {
                        field: "token_origin",
                        extension: slot.clone(),
                        profile: profile.to_owned(),
                        path: config.path().to_owned(),
                    },
                };
                revoke(ctx, token.token().clone(), &origin, profile, Some(&slot))?
            }
        };
        held.push(Held {
            extension: Some(slot),
            step,
            outcome: None,
        });
    }
    if extension.is_none() {
        let step = match own {
            Some((token, origin)) if revoking == Revoking::Every || signed_in(config, profile) => {
                revoke(ctx, token, &origin, profile, None)?
            }
            _ if config.has_non_empty_token(profile) => Step::Kept,
            _ => Step::Remove,
        };
        held.push(Held {
            extension: None,
            step,
            outcome: None,
        });
    }
    Ok(held)
}

/// Whether this config's browser sign-in stored the profile's own token: only it stores the
/// token's `token_id`, which a token from `--token-file` or `--paste` clears.
fn signed_in(config: &ConfigFile, profile: &str) -> bool {
    config.stored_tokens().iter().any(|stored| {
        stored.profile == profile
            && stored.extension.is_none()
            && stored.metadata.token_id.is_some()
    })
}

/// The refusal of `--extension --revoke` for a slot that holds the profile's own token:
/// revoking it would leave the profile with a dead token.
fn shared_with_profile(config: &ConfigFile, profile: &str, extension: &str) -> Error {
    Error::usage(
        format!(
            "{} holds the same token as the profile `{profile}`, so revoking it would also end \
             the profile's",
            place(profile, Some(extension))
        ),
        format!(
            "run `{}` to revoke and remove both, or `{}` to remove the slot's copy only",
            config.command_in(profile, "auth logout --revoke --yes"),
            config.command_in(
                profile,
                &format!("auth logout --extension {extension} --local-only --yes")
            )
        ),
    )
}

/// A broken slot's refusal, with a hint `hippius` accepts: the library's names `--extension`
/// with the slot's name, which `hippius` refuses for a name not on its list.
fn unknown_slot_hint(error: Error, config: &ConfigFile, profile: &str, slot: &str) -> Error {
    if crate::extensions::named(slot).is_ok() {
        return error;
    }
    error.with_hint(format!(
        "run `{}` to remove the profile's tokens and its broken slot locally",
        config.command_in(profile, "auth logout --local-only --yes")
    ))
}

/// The revoke of `token`, sent with itself to `origin`.
fn revoke(
    ctx: &Context<'_>,
    token: Token,
    origin: &Given,
    profile: &str,
    extension: Option<&str>,
) -> Result<Step> {
    let client = Client::for_stored_token(token, origin, ctx.request_timeout())?;
    let request = Request::to(&routes::auth::TOKEN_REVOKE_SELF, [])
        .json(&routes::EmptyBody {})
        .about(format!(
            "revoke the stored token of {}",
            place(profile, extension)
        ));
    Ok(Step::Revoke {
        client: Box::new(client),
        request: Box::new(request),
    })
}

/// The revokes of `held`, each with its client, in the order they are sent.
fn sends(held: &[Held]) -> Vec<(&Client, &Request)> {
    held.iter()
        .filter_map(|one| match &one.step {
            Step::Revoke { client, request } => Some((&**client, &**request)),
            _ => None,
        })
        .collect()
}

/// The document of `--dry-run`: each revoke a real run sends, or, when it sends none, the
/// local removal; without `--extension`, the slots it empties, by extension name.
fn dry_run(
    ctx: &Context<'_>,
    profile: &str,
    extension: Option<&str>,
    held: &[Held],
) -> Result<Printed> {
    let slots: Vec<Value> = held
        .iter()
        .filter_map(|one| one.extension.clone().map(Value::from))
        .collect();
    let sends = sends(held);
    if sends.is_empty() {
        let mut fields = head(profile, extension);
        fields.extend(object([
            ("token_stored", false.into()),
            ("server_revoked", false.into()),
        ]));
        if extension.is_none() {
            fields.insert("extensions".to_owned(), slots.into());
        }
        return Ok(Printed::Document(local_dry_run("remove_token", fields)));
    }
    let mut doc = ctx.dry_run_each(&sends)?;
    if extension.is_none() {
        doc = doc.with_fields(object([("extensions", slots.into())]));
    }
    Ok(doc.into())
}

/// The one question of the logout, after the checks of each revoke, naming what it does with
/// each stored token, in order.
fn confirm(ctx: &Context<'_>, profile: &str, held: &[Held]) -> Result<Confirmed> {
    let actions: Vec<String> = held.iter().map(|one| one.action(profile)).collect();
    let consequence = match held.iter().filter(|one| one.kept()).count() {
        0 => None,
        1 => {
            Some("the token stays active on the server until it is revoked in the console settings")
        }
        _ => Some(
            "the tokens stay active on the server until they are revoked in the console settings",
        ),
    };
    ctx.confirm_writes(
        &sends(held),
        Question {
            action: &actions.join(", then "),
            consequence,
        },
    )
}

/// Sends each revoke, slots first. The first that fails stops the logout before anything is
/// removed; after an earlier revoke went through, the failure is `partial`.
fn send(ctx: &Context<'_>, held: &mut [Held], confirmed: &Confirmed, retry: &str) -> Result<()> {
    let mut revoked = false;
    for one in held.iter_mut() {
        let Step::Revoke { client, request } = &one.step else {
            continue;
        };
        match revoke_on_server(ctx, client, request, confirmed, retry) {
            Ok(outcome) => {
                revoked |= outcome == ServerRevoke::Revoked;
                one.outcome = Some(outcome);
            }
            Err(error) if revoked => {
                let message = format!(
                    "{}; the tokens revoked before it are still stored, and nothing was removed",
                    error.message()
                );
                return Err(error
                    .with_message(message)
                    .with_side_effects(SideEffects::Partial));
            }
            Err(error) => return Err(error),
        }
    }
    let own = held
        .iter()
        .find(|one| one.extension.is_none())
        .and_then(|one| one.outcome);
    for one in held
        .iter_mut()
        .filter(|one| matches!(one.step, Step::SameAsProfile))
    {
        one.outcome = own;
    }
    Ok(())
}

/// Removes every token of `held` in one change of the file, refusing to touch one stored
/// since `initial` was read, so either all go or none does.
fn clear(
    ctx: &Context<'_>,
    (path, initial): (&Path, &ConfigFile),
    profile: &str,
    held: &[Held],
) -> Result<()> {
    let revoked: Vec<&Held> = held.iter().filter(|one| one.revoked()).collect();
    let conflict = |one: &Held| conflict(ctx, profile, one, !revoked.is_empty());
    // The profile's selections go with its own token: kept, the next token stored there would
    // act in the account the last one picked.
    let selection = held.iter().any(|one| one.extension.is_none());
    let result = if held
        .iter()
        .any(|one| stored(initial, profile, one.extension()))
        || (selection && initial.has_selection(profile))
    {
        ConfigFile::edit(path.to_owned(), |now| {
            for one in held {
                if !stored(now, profile, one.extension()) {
                    // Another logout removed it meanwhile: the goal is met.
                    continue;
                }
                if !same(now, initial, profile, one.extension()) {
                    return Err(conflict(one));
                }
                match one.extension() {
                    None => now.clear_token(profile),
                    Some(extension) => now.clear_extension_token(profile, extension),
                }
            }
            if selection {
                now.clear_selection(profile);
            }
            Ok(())
        })
    } else {
        // Nothing was stored, and the check after the question found nothing stored since:
        // there is nothing to remove, and the file is not created.
        Ok(())
    };
    let Err(error) = result else {
        return Ok(());
    };
    let prefix = match revoked.as_slice() {
        [] => return Err(error),
        [one] => format!(
            "the token of {} was revoked on the server, and removing it locally failed",
            place(profile, one.extension())
        ),
        _ => format!(
            "the tokens of the profile `{profile}` and its extension slots were revoked on the \
             server, and removing them locally failed"
        ),
    };
    Err(after_server_revoke_error(error, &prefix))
}

/// The refusal of a token in `one`'s place stored since the logout read the file. With
/// nothing revoked it is `usage`, as a changed answer to the question is; after a revoke it is
/// a `partial` conflict.
fn conflict(ctx: &Context<'_>, profile: &str, one: &Held, after_revoke: bool) -> Error {
    let place = place(profile, one.extension());
    if !after_revoke {
        return changed_while_asked(ctx, &place);
    }
    let message = if one.revoked() {
        format!(
            "the previous token of {place} was revoked on the server, and a new token stored \
             meanwhile was left in place"
        )
    } else {
        format!(
            "the stored token of {place} changed while the logout ran, so nothing was removed, \
             and the tokens it revoked on the server are still stored"
        )
    };
    Error::new(Failure::Conflict, message)
        .with_side_effects(SideEffects::Partial)
        .with_hint(format!(
            "run `{}` if the newly stored token should also be revoked",
            phrase::command(ctx.args())
        ))
}

/// The refusal of a token in `place` that changed between the question and the logout.
fn changed_while_asked(ctx: &Context<'_>, place: &str) -> Error {
    Error::usage(
        format!(
            "the stored token of {place} changed while the question waited, so it was left in \
             place"
        ),
        format!(
            "run `{}` to remove the token stored since",
            phrase::command(ctx.args())
        ),
    )
}

/// Whether `config` stores a token in the profile, or in its slot of `extension`.
fn stored(config: &ConfigFile, profile: &str, extension: Option<&str>) -> bool {
    match extension {
        None => config.has_token(profile),
        Some(extension) => config
            .extension_slots(profile)
            .iter()
            .any(|slot| slot == extension),
    }
}

/// Whether `now` stores the same token as `earlier` in the profile, or in its slot of
/// `extension`.
fn same(now: &ConfigFile, earlier: &ConfigFile, profile: &str, extension: Option<&str>) -> bool {
    match extension {
        None => now.same_token(profile, earlier),
        Some(extension) => now.same_extension_token(profile, extension, earlier),
    }
}

/// The warning after a legacy token was removed locally only.
fn legacy_warning(profile: &str, extension: Option<&str>) -> String {
    let which = match extension {
        None => "the stored token".to_owned(),
        Some(_) => format!("the token of {}", place(profile, extension)),
    };
    format!(
        "{which} was a legacy account-wide token and was removed locally only; rotate it at \
         `{CONSOLE_TOKENS}` if it should be invalidated"
    )
}

/// The warning after a token was removed without telling the server: it still works for
/// whoever holds a copy (hippius-cli#181, hippius-cli#153).
fn kept_warning(profile: &str, extension: Option<&str>, revoking: Revoking) -> String {
    let which = match extension {
        None => "the stored token".to_owned(),
        Some(_) => format!("the token of {}", place(profile, extension)),
    };
    let why = match revoking {
        Revoking::SignedIn => {
            "has no `token_id`, so `hippius auth login --web` did not store it; it may be in use \
             elsewhere and was removed locally only"
        }
        Revoking::Nothing | Revoking::Every => "was removed locally only",
    };
    format!(
        "{which} {why}; it stays valid on the server until it is revoked or rotated at \
         `{CONSOLE_TOKENS}`"
    )
}

/// `profile`, then `extension` when the logout names one.
fn head(profile: &str, extension: Option<&str>) -> Map<String, Value> {
    let mut fields = object([("profile", profile.into())]);
    if let Some(extension) = extension {
        fields.insert("extension".to_owned(), extension.into());
    }
    fields
}

/// What the logout prints: the place it emptied and whether the server revoked its token;
/// without `--extension`, the profile's, then `extensions`, one entry per slot.
fn document(profile: &str, extension: Option<&str>, held: &[Held]) -> Map<String, Value> {
    let entry = |one: &Held| {
        object([
            ("token_stored", false.into()),
            ("server_revoked", one.revoked().into()),
        ])
    };
    // `plan` puts the profile's own token last, or, with `--extension`, the slot alone.
    let (last, slots) = held
        .split_last()
        .expect("a logout empties at least one place");
    let mut doc = head(profile, extension);
    doc.extend(entry(last));
    if extension.is_none() {
        let slots: Vec<Value> = slots
            .iter()
            .map(|one| {
                let mut fields = object([("extension", one.extension().into())]);
                fields.extend(entry(one));
                Value::Object(fields)
            })
            .collect();
        doc.insert("extensions".to_owned(), slots.into());
    }
    doc
}
