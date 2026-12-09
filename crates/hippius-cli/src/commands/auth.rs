//! `hipc auth`: store, check, and remove the console API token.

mod device;

use std::path::{Path, PathBuf};

use hippius::routes;
use hippius::{
    Client, Code, ConfigFile, Error, Failure, Given, Overrides, Request, Result, SideEffects,
    Source, Token, TokenMetadata, phrase, view_of,
};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::cli::{Auth, LoginArgs};
use crate::commands::{Input, Printed, account, local_dry_run, object};
use crate::context::{self, Confirmed, Context, Question, Write, WritePlan};
use crate::hidden::{self, Typed};
use crate::output;

/// Warning emitted when `HIPPIUS_TOKEN` overrides a newly stored profile token.
const ENV_TOKEN_WINS_WARNING: &str = "`HIPPIUS_TOKEN` is set, so later commands send it, not the \
    token just stored; unset it to act as the stored token's owner";

/// `hipc auth`: `login` (`--web`, `--token-file <path>`, or terminal prompt), `status`, and
/// `logout` (`--local-only` or server-side self-revocation).
pub(crate) fn run(ctx: &Context<'_>, command: &Auth) -> Result<Printed> {
    match command {
        Auth::Login(args) if signs_in_through_browser(ctx, args) => device::login_web(ctx, args),
        Auth::Login(args) => login(ctx, args.token_file.as_deref()),
        Auth::Status => status(ctx),
        Auth::Logout(args) => logout(ctx, args.local_only),
    }
}

/// Whether this login is the browser sign-in: a flag asks for it, or, with neither
/// `--token-file` nor `--paste`, a person at a terminal can read the code and approve it. A
/// bare login nobody can answer keeps the refusal that names `--token-file`.
fn signs_in_through_browser(ctx: &Context<'_>, args: &LoginArgs) -> bool {
    args.asks_for_browser() || (args.token_file.is_none() && !args.paste && ctx.can_prompt())
}

fn login(ctx: &Context<'_>, token_file: Option<&Path>) -> Result<Printed> {
    let login = Login::new(ctx)?;
    // A token bound to any origin but the default one is sent there from now on. Asked
    // before the hidden prompt, the question says the token comes next: this answer is
    // shown as it is typed, so a token pasted here would be on the screen.
    let confirm_origin = |asked_next: bool| {
        let consequence = if asked_next {
            "the token is then sent there and nowhere else; answer here, and paste the token at \
             the hidden prompt that follows"
        } else {
            "the token is then sent there and nowhere else"
        };
        ctx.confirm_origin(&login.target, "store the token for", consequence)
    };
    let token = match token_file {
        Some(path) => {
            let input = Input {
                path,
                flag: "--token-file",
                what: "token",
            };
            Token::new(&Zeroizing::new(input.read_secret()?), &input.source())?
        }
        // A dry run sends nothing and needs no token (tenet 5), so nobody is asked for one: it
        // says whether a stored token would be replaced by whether one is stored at all.
        None if ctx.dry_run() => {
            let placeholder = placeholder_token();
            let replaces = login.config.has_token(&login.profile);
            return Ok(Printed::Document(local_dry_run(
                "store_token",
                login.dry_run(&placeholder, replaces)?,
            )));
        }
        // The origin is asked about before the prompt, so a person sees where the token goes
        // before pasting it, and one who declines has pasted nothing.
        None => asked_token(ctx, || confirm_origin(true))?,
    };
    // A different token stored in the profile is replaced, and every later command then acts
    // as whoever owns the new one: a token piped in from a hostile source would move the
    // user's work into another account, so the replacement is confirmed.
    let replaces = login.config.stores_other_token(&login.profile, &token);
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "store_token",
            login.dry_run(&token, replaces)?,
        )));
    }
    if token_file.is_some() {
        confirm_origin(false)?;
    }
    if replaces {
        login.confirm_replace(ctx, "a different one")?;
    }
    let doc = login.store(ctx, &token)?;
    // `HIPPIUS_TOKEN` wins over the stored token, so later commands do not act as the token
    // just stored while it is set. `hipc auth status` checks the variable then, not the token
    // just stored, so no command checks it, and there is no note.
    if login.overrides.token.is_some() {
        ctx.warning(ENV_TOKEN_WINS_WARNING);
    } else if let Some(command) = ctx.next_command("auth status") {
        ctx.note(&format!(
            "the token is stored, not checked; run `{command}` to check it"
        ));
    }
    Ok(Printed::Document(doc))
}

/// The token a dry run stores in its copy of the config file when it has none to store, to
/// give the origin as the real run would store it.
fn placeholder_token() -> Token {
    Token::new("dry-run", &Source::Default).expect("the placeholder is one word of visible ASCII")
}

/// Where a login stores its token: the config file as it was read, its profile, the
/// overrides, and the origin, read once before the dry run and the questions, so both see what
/// the store does.
struct Login {
    path: PathBuf,
    config: ConfigFile,
    profile: String,
    overrides: Overrides,
    target: Given,
}

impl Login {
    fn new(ctx: &Context<'_>) -> Result<Self> {
        let path = context::config_path()?;
        let overrides = ctx.overrides()?;
        let config = ConfigFile::load(path.clone())?;
        let target = config.api_url(&overrides)?;
        // Parsed before `--dry-run`, so a dry run refuses the origin the real run refuses, with
        // a message that names where the origin came from.
        hippius::is_default_origin(&target)?;
        let profile = config.profile_name(&overrides)?;
        Ok(Self {
            path,
            config,
            profile,
            overrides,
            target,
        })
    }

    /// The fields of a dry run that would store `token`. This copy of the file is never
    /// written: storing the token in it only gives the origin as the real run stores it,
    /// normalized.
    fn dry_run(&self, token: &Token, replaces: bool) -> Result<Map<String, Value>> {
        let mut config = ConfigFile::load(self.path.clone())?;
        let origin = config.set_token(&self.profile, token, &self.target.value)?;
        Ok(object([
            ("profile", self.profile.as_str().into()),
            ("token_stored", true.into()),
            ("replaces_token", replaces.into()),
            ("token_origin", origin.into()),
            ("config_path", config.path().display().to_string().into()),
        ]))
    }

    /// Asks before the token stored in the profile is replaced by `new`, which names the token
    /// that replaces it.
    fn confirm_replace(&self, ctx: &Context<'_>, new: &str) -> Result<()> {
        ctx.confirm(Question {
            action: &format!(
                "replace the token stored in the profile `{}` with {new}",
                self.profile
            ),
            consequence: Some(
                "every later command with this profile acts as the new token's owner",
            ),
        })
    }

    /// Stores `token` without device metadata, clearing any earlier `--web` metadata.
    fn store(&self, ctx: &Context<'_>, token: &Token) -> Result<Value> {
        self.store_with_metadata(ctx, token, &TokenMetadata::default())
    }

    /// Stores `token` and `metadata` for the origin read before the questions, and returns the
    /// base document a login prints.
    fn store_with_metadata(
        &self,
        ctx: &Context<'_>,
        token: &Token,
        metadata: &TokenMetadata,
    ) -> Result<Value> {
        let profile = &self.profile;
        let origin = ConfigFile::edit(self.path.clone(), |now| {
            // The question was about the token stored when it was asked. One stored meanwhile
            // by another `hipc` was not confirmed, so it stays, and the run refuses.
            if !now.same_token(profile, &self.config) && now.stores_other_token(profile, token) {
                return Err(Error::usage(
                    format!(
                        "the stored token of the profile `{profile}` changed while the question \
                         waited, so it was left in place"
                    ),
                    format!(
                        "run `{}` to replace the token stored since",
                        phrase::command(ctx.args())
                    ),
                ));
            }
            // The token is stored for the origin this invocation targets, and is sent only
            // there. The old token is not read beyond that comparison, so a profile holding a
            // broken one can be repaired. Bound to `target`, the origin read before the
            // question, not a second read: a profile that changed meanwhile cannot bind the
            // token to an origin nobody confirmed.
            now.set_token_with_metadata(profile, token, &self.target.value, metadata)
        })?;
        Ok(json!({
            "profile": profile,
            "token_stored": true,
            "token_origin": origin,
            "config_path": self.path.display().to_string(),
        }))
    }
}

/// The prompt for the token, an unlabeled line on stderr as the confirmation prompt is
/// (tenet 15).
const TOKEN_PROMPT: &str =
    "paste the token from `https://console.hippius.com/dashboard/settings` (it is not shown): ";

/// The token a person pastes at the terminal, read without echo, for a login without
/// `--token-file`, once `ask_first`, the origin question, passes. Asked only when a person can
/// answer (tenet 5); otherwise the run is refused before any question, as it was before the
/// prompt existed, and the hint names `--token-file`.
fn asked_token(ctx: &Context<'_>, ask_first: impl FnOnce() -> Result<()>) -> Result<Token> {
    if !ctx.can_prompt() {
        return Err(Error::usage(
            "`--token-file` is required when nobody at a terminal can be asked for the token",
            "pass `--token-file <path>`, or `--token-file -` to read the token from stdin",
        ));
    }
    ask_first()?;
    let typed = hidden::read_line(|| output::note(TOKEN_PROMPT));
    // Enter was not echoed, so the next line starts here.
    output::note("\n");
    let retry = format!(
        "run `{}` and paste the token at the prompt, or pass `--token-file <path>`",
        phrase::command(ctx.args())
    );
    token_from(typed, &retry)
}

/// The token in what [`hidden::read_line`] read; `retry` is the hint of a refusal.
fn token_from(typed: std::io::Result<Typed>, retry: &str) -> Result<Token> {
    match typed {
        Ok(Typed::Line(line)) => {
            let text = std::str::from_utf8(&line).map_err(|_| {
                Error::usage("the token typed at the prompt is not UTF-8 text", retry)
            })?;
            if text.trim().is_empty() {
                return Err(Error::usage("no token was typed at the prompt", retry));
            }
            Token::new(text, &Source::Argument).map_err(|error| error.with_hint(retry))
        }
        Ok(Typed::Ended) => Err(Error::usage("no token was typed at the prompt", retry)),
        Ok(Typed::Interrupted) => Err(Error::usage("the token prompt was interrupted", retry)),
        Ok(Typed::TooLong) => Err(Error::usage(
            "the line typed at the prompt is too long to be a token",
            retry,
        )),
        Err(error) => Err(Error::internal(format!(
            "cannot read the token at the terminal: {}",
            phrase::io_reason(&error)
        ))),
    }
}

/// `hipc auth status`: proves the token with `GET /api/accounts/`, then names the signed-in
/// user from `GET /api/users/me/`, a personal route that gets no account header.
///
/// The token check decides the exit code. A failed user read does not undo it: the
/// command still exits 0, with `user` null and `user_error` saying what failed, and text
/// mode warns on stderr.
fn status(ctx: &Context<'_>) -> Result<Printed> {
    let config = context::config()?;
    let overrides = ctx.overrides()?;
    let (settings, client) = ctx.authed(&config)?;
    let check = Request::to(&routes::account::ACCOUNTS, []).about("check the token");
    let me = Request::to(&routes::account::USER, []).about("read the signed-in user");
    if ctx.dry_run() {
        return ctx.dry_run_of(&client, &[&check, &me]).map(Printed::from);
    }
    let _token_works = ctx.send(&client, &check)?;
    let mut doc = json!({
        "profile": settings.profile,
        "account": settings.account.as_str(),
        "token_preview": settings.token().and_then(Token::preview),
        "token_source": TokenSource::of(&overrides).as_str(),
        "token_id": settings.token_metadata.token_id,
        "token_label": settings.token_metadata.label,
        "scopes": settings.token_metadata.scopes,
        "api_url": settings.api_url,
    });
    if let Value::Object(fields) = &mut doc {
        fields.extend(account::selected_scope(&overrides, &settings));
    }
    match ctx
        .send(&client, &me)
        .and_then(|response| user(&response.document()?))
    {
        Ok(user) => doc["user"] = user,
        Err(error) => {
            ctx.warning(&format!(
                "the token works, but the signed-in user is unknown: {}",
                error.message()
            ));
            doc["user"] = Value::Null;
            doc["user_error"] =
                json!({ "code": error.code().as_str(), "message": error.message() });
        }
    }
    Ok(Printed::Document(doc))
}

/// Where the token a run sends comes from: `HIPPIUS_TOKEN`, which wins, or the profile in
/// the config file.
#[derive(Debug, Clone, Copy)]
enum TokenSource {
    Environment,
    Config,
}

impl TokenSource {
    fn of(overrides: &Overrides) -> Self {
        if overrides.token.is_some() {
            Self::Environment
        } else {
            Self::Config
        }
    }

    /// The source as `hipc auth status` prints it, in `token_source`.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Environment => "environment",
            Self::Config => "config",
        }
    }
}

/// The user in an answer of `GET /api/users/me/`, as the server sent it. Swagger
/// (`users_me`) documents a page of `User` rows, while its description says the route
/// returns the caller's own record, so both are read: a `User` object, or a page that
/// holds exactly one. A `User` is known by its `username`, the one field swagger requires.
fn user(answer: &Value) -> Result<Value> {
    let is_user = |value: &Value| value.get("username").is_some_and(Value::is_string);
    if is_user(answer) {
        return Ok(answer.clone());
    }
    match answer
        .get("results")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    {
        Some([only]) if is_user(only) => Ok(only.clone()),
        _ => Err(crate::commands::unreadable("read the signed-in user")),
    }
}

/// `hipc auth logout`: revokes the profile's stored token on its bound `token_origin` (never
/// `HIPPIUS_TOKEN`), unless `--local-only` is passed, and removes it from `config.toml`.
fn logout(ctx: &Context<'_>, local_only: bool) -> Result<Printed> {
    let path = context::config_path()?;
    let overrides = ctx.overrides()?;
    let config = ConfigFile::load(path.clone())?;
    let profile = config.profile_name(&overrides)?;
    let stored = if local_only {
        None
    } else {
        config.stored_credential(&profile)?
    };
    let Some((token, bound_origin)) = stored else {
        return logout_local_only(ctx, &path, &config, (&profile, local_only), &overrides);
    };

    let client = Client::for_stored_token(token, &bound_origin, ctx.request_timeout())?;
    let request = Request::to(&routes::auth::TOKEN_REVOKE_SELF, [])
        .json(&routes::EmptyBody {})
        .about(format!(
            "revoke the stored token of the profile `{profile}`"
        ));
    let checked = match ctx.check_write(&client, &WritePlan::new(&[], &request))? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let action = format!(
        "revoke the stored token on `{}` and remove it from the profile `{profile}`",
        client.origin_str()
    );
    let confirmed = ctx.confirm_write(checked, &action, None)?;

    // Check whether another `hipc` removed or replaced the token while the prompt waited,
    // before revoking anything on the server.
    let fresh = ConfigFile::load(path.clone())?;
    if !fresh.has_token(&profile) {
        warn_if_env_token_remains(ctx, &overrides);
        return Ok(Printed::Document(json!({
            "profile": profile,
            "token_stored": false,
            "server_revoked": false,
        })));
    }
    if !fresh.same_token(&profile, &config) {
        return Err(token_changed_during_logout(ctx, &profile));
    }

    let outcome = revoke_on_server(
        ctx,
        &client,
        &request,
        &confirmed,
        overrides.profile.as_ref(),
    )?;
    let stage = match outcome {
        ServerRevoke::Revoked => LogoutStage::AfterServerRevoke,
        ServerRevoke::AlreadyInvalid | ServerRevoke::LegacyUnrevoked => LogoutStage::LocalOnly,
    };
    clear_stored_token_cas(&path, &config, &profile, ctx, stage)?;
    if outcome == ServerRevoke::LegacyUnrevoked {
        ctx.run_warning(
            "the stored token was a legacy account-wide token and was removed locally only; \
             rotate it at `https://console.hippius.com/dashboard/settings` if it should be \
             invalidated",
        );
    }
    warn_if_env_token_remains(ctx, &overrides);
    Ok(Printed::Document(json!({
        "profile": profile,
        "token_stored": false,
        "server_revoked": outcome == ServerRevoke::Revoked,
    })))
}

fn logout_local_only(
    ctx: &Context<'_>,
    path: &Path,
    config: &ConfigFile,
    (profile, local_only): (&str, bool),
    overrides: &Overrides,
) -> Result<Printed> {
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "remove_token",
            object([
                ("profile", profile.into()),
                ("token_stored", false.into()),
                ("server_revoked", false.into()),
            ]),
        )));
    }
    let consequence = local_only.then_some(
        "the token stays active on the server until it is revoked in the console settings",
    );
    ctx.confirm(Question {
        action: &format!("remove the stored token from the profile `{profile}`"),
        consequence,
    })?;
    clear_stored_token_cas(path, config, profile, ctx, LogoutStage::LocalOnly)?;
    warn_if_env_token_remains(ctx, overrides);
    Ok(Printed::Document(json!({
        "profile": profile,
        "token_stored": false,
        "server_revoked": false,
    })))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerRevoke {
    /// `2xx`: the server revoked the stored token (`server_revoked: true`).
    Revoked,
    /// `401`: the token was already invalid on the server (`server_revoked: false`).
    AlreadyInvalid,
    /// `409 legacy_token_not_self_revocable`: the legacy token was not revoked on the server
    /// (`server_revoked: false`); warn only after local removal succeeds.
    LegacyUnrevoked,
}

fn revoke_on_server(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    confirmed: &Confirmed,
    profile_override: Option<&Given>,
) -> Result<ServerRevoke> {
    match ctx.send_confirmed(client, request, confirmed) {
        Ok(response) if device::says_revoked(&response) => Ok(ServerRevoke::Revoked),
        // A success that does not say the token is revoked proves nothing, so the stored token
        // stays, as after a failed call.
        Ok(response) => Err(response
            .refused("the API did not confirm that the token is revoked")
            .with_hint(revoke_failure_hint(profile_override))),
        Err(error) if error.http_status() == Some(401) => Ok(ServerRevoke::AlreadyInvalid),
        Err(error) if is_legacy_not_self_revocable(&error) => Ok(ServerRevoke::LegacyUnrevoked),
        Err(error) => Err(error.with_hint(revoke_failure_hint(profile_override))),
    }
}

fn is_legacy_not_self_revocable(error: &Error) -> bool {
    if error.http_status() != Some(409) {
        return false;
    }
    let Some(details) = error.details() else {
        return false;
    };
    let parsed: routes::auth::RevokeSelfError = view_of(details);
    parsed.error.as_deref() == Some("legacy_token_not_self_revocable")
        || parsed.code.as_deref() == Some("legacy_token_not_self_revocable")
}

fn logout_command(profile_override: Option<&Given>, words: &str) -> String {
    match profile_override {
        Some(given) => {
            let word = phrase::shell_word(&given.value);
            let joiner = if given.value.starts_with('-') {
                '='
            } else {
                ' '
            };
            format!("hipc --profile{joiner}{word} {words}")
        }
        None => format!("hipc {words}"),
    }
}

fn revoke_failure_hint(profile_override: Option<&Given>) -> String {
    let retry_cmd = logout_command(profile_override, "auth logout --yes");
    let local_cmd = logout_command(profile_override, "auth logout --local-only --yes");
    format!(
        "run `{retry_cmd}` to try revoking again, or `{local_cmd}` to remove the local token \
         anyway and revoke it at `https://console.hippius.com/dashboard/settings`"
    )
}

fn token_changed_during_logout(ctx: &Context<'_>, profile: &str) -> Error {
    Error::usage(
        format!(
            "the stored token of the profile `{profile}` changed while the question waited, so it \
             was left in place"
        ),
        format!(
            "run `{}` to remove the token stored since",
            phrase::command(ctx.args())
        ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogoutStage {
    /// No server mutation happened (`--local-only`, no stored token, or `401` / legacy `409` on
    /// `revoke-self`): a concurrent change leaves `side_effects: none` and exits 2 (`usage`).
    LocalOnly,
    /// `POST /api/auth/tokens/revoke-self/` succeeded (`2xx`): any local failure afterwards must
    /// exit 1 with `side_effects: partial`.
    AfterServerRevoke,
}

fn cas_conflict_error(ctx: &Context<'_>, profile: &str, stage: LogoutStage) -> Error {
    match stage {
        LogoutStage::LocalOnly => token_changed_during_logout(ctx, profile),
        LogoutStage::AfterServerRevoke => Error::new(
            Failure::Conflict,
            format!(
                "the previous token of the profile `{profile}` was revoked on the server, and a \
                 new token stored meanwhile was left in place"
            ),
        )
        .with_side_effects(SideEffects::Partial)
        .with_hint(format!(
            "run `{}` if the newly stored token should also be revoked",
            phrase::command(ctx.args())
        )),
    }
}

/// Ensures any non-CAS local config error (`usage` from permission/TOML changes or `internal`
/// from filesystem I/O) occurring after `server_revoked == true` exits 1 with
/// `side_effects: partial` rather than exiting 2 (`usage`) or reporting `side_effects: none`.
fn after_server_revoke_error(err: Error, profile: &str) -> Error {
    let prefix = format!(
        "the token of the profile `{profile}` was revoked on the server, and removing it locally \
         failed"
    );
    match err.code() {
        Code::Conflict => err.with_side_effects(SideEffects::Partial),
        Code::Internal => {
            let msg = format!("{prefix}: {}", err.message());
            err.with_message(msg)
                .with_side_effects(SideEffects::Partial)
        }
        _ => {
            let base = Error::internal(format!("{prefix}: {}", err.message()))
                .with_side_effects(SideEffects::Partial);
            match err.hint() {
                Some(hint) => base.with_hint(hint),
                None => base,
            }
        }
    }
}

/// Clears `profile`'s stored token and metadata under the config lock, refusing to touch a
/// different token stored since `initial` was loaded.
fn clear_stored_token_cas(
    path: &Path,
    initial: &ConfigFile,
    profile: &str,
    ctx: &Context<'_>,
    stage: LogoutStage,
) -> Result<()> {
    let result = if initial.has_token(profile) {
        ConfigFile::edit(path.to_owned(), |now| {
            // Another logout removed it meanwhile: the goal is met.
            if !now.has_token(profile) {
                return Ok(());
            }
            if !now.same_token(profile, initial) {
                return Err(cas_conflict_error(ctx, profile, stage));
            }
            now.clear_token(profile);
            Ok(())
        })
    } else if ConfigFile::load(path.to_owned())?.has_token(profile) {
        Err(cas_conflict_error(ctx, profile, stage))
    } else {
        Ok(())
    };
    match (result, stage) {
        (Ok(()), _) => Ok(()),
        (Err(err), LogoutStage::LocalOnly) => Err(err),
        (Err(err), LogoutStage::AfterServerRevoke) => Err(after_server_revoke_error(err, profile)),
    }
}

fn warn_if_env_token_remains(ctx: &Context<'_>, overrides: &Overrides) {
    if overrides.token.is_some() {
        ctx.run_warning(
            "`HIPPIUS_TOKEN` is set in the environment and was not revoked; unset it to sign out \
             of this shell",
        );
    }
}

#[cfg(test)]
mod tests {
    use hippius::{Code, Failure};
    use zeroize::Zeroizing;

    use super::*;

    /// What the prompt cannot turn into a token is `usage` with the retry hint, and a terminal
    /// that cannot be read is `internal`.
    #[test]
    fn a_typed_line_that_is_not_a_token_is_refused() {
        let line = |bytes: &[u8]| Ok(Typed::Line(Zeroizing::new(bytes.to_vec())));
        let refused = token_from(line(&[0xff, b'a']), "retry").unwrap_err();
        assert_eq!(refused.code(), Code::Usage);
        assert_eq!(
            refused.message(),
            "the token typed at the prompt is not UTF-8 text"
        );
        assert_eq!(refused.hint(), Some("retry"));
        let failed = token_from(Err(std::io::Error::other("gone")), "retry").unwrap_err();
        assert_eq!(failed.code(), Code::Internal);
        assert!(
            failed
                .message()
                .starts_with("cannot read the token at the terminal: ")
        );
        assert!(token_from(line(b" t0ken "), "retry").is_ok());
    }

    #[test]
    fn legacy_token_409_and_revoke_hints_are_classified() {
        let non_409 = Error::new(Failure::Auth, "401");
        assert!(!is_legacy_not_self_revocable(&non_409));

        let no_details = Error::new(Failure::Conflict, "409");
        // Without an HTTP 409 status it returns false; construct via details checks too.
        assert!(!is_legacy_not_self_revocable(&no_details));

        let hint_default = revoke_failure_hint(None);
        assert!(hint_default.contains("`hipc auth logout --yes`"));
        assert!(hint_default.contains("`hipc auth logout --local-only --yes`"));

        let work = Given {
            value: "work".to_owned(),
            source: Source::Flag("--profile"),
        };
        assert!(
            revoke_failure_hint(Some(&work)).contains("`hipc --profile work auth logout --yes`")
        );
        let dash = Given {
            value: "-work".to_owned(),
            source: Source::Flag("--profile"),
        };
        assert!(
            revoke_failure_hint(Some(&dash)).contains("`hipc --profile=-work auth logout --yes`")
        );
    }

    #[test]
    fn after_server_revoke_error_rewraps_exit_2_and_sets_partial_side_effects() {
        let conflict = after_server_revoke_error(
            Error::new(Failure::Conflict, "cas race").with_hint("rerun"),
            "default",
        );
        assert_eq!(conflict.code(), Code::Conflict);
        assert!(matches!(conflict.side_effects(), SideEffects::Partial));

        let internal = after_server_revoke_error(Error::internal("disk full"), "default");
        assert_eq!(internal.code(), Code::Internal);
        assert!(matches!(internal.side_effects(), SideEffects::Partial));
        assert!(internal.message().contains("disk full"));
        assert_eq!(internal.hint(), Some(hippius::CHECK_FIRST_HINT));

        let usage = after_server_revoke_error(
            Error::usage("bad mode", "run `chmod 600 ~/.hippius/config.toml`"),
            "default",
        );
        assert_eq!(usage.code(), Code::Internal);
        assert_eq!(usage.code().exit_code(), 1);
        assert!(matches!(usage.side_effects(), SideEffects::Partial));
        assert_eq!(usage.hint(), Some("run `chmod 600 ~/.hippius/config.toml`"));

        let no_hint = after_server_revoke_error(Error::new(Failure::Unavailable, "io"), "default");
        assert_eq!(no_hint.code(), Code::Internal);
        assert!(matches!(no_hint.side_effects(), SideEffects::Partial));
        assert_eq!(no_hint.hint(), Some(hippius::CHECK_FIRST_HINT));
    }
}
