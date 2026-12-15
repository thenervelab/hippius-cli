//! `hippius auth`: store, check, and remove the console API token.

mod device;
mod logout;
mod wallet;

use std::path::{Path, PathBuf};

use hippius::routes;
use hippius::{
    Client, Code, ConfigFile, Error, Failure, Given, Overrides, Request, Result, Settings,
    SideEffects, Source, Token, TokenMetadata, phrase, view_of,
};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::cli::{Auth, AuthTokens, LoginArgs};
use crate::commands::{Input, Printed, account, local_dry_run, object};
use crate::context::{self, Confirmed, Context, Question};
use crate::hidden::{self, Typed};
use crate::output;

/// Warning emitted when `HIPPIUS_TOKEN` overrides a newly stored profile token.
const ENV_TOKEN_WINS_WARNING: &str = "`HIPPIUS_TOKEN` is set, so later commands send it, not the \
    token just stored; unset it to act as the stored token's owner";

/// `hippius auth`: `login` (`--web`, `--token-file <path>`, or terminal prompt, into the profile
/// or an extension's slot), `status`, `logout` (`--local-only` or server-side
/// self-revocation), and `tokens list`.
pub(crate) fn run(ctx: &Context<'_>, command: &Auth) -> Result<Printed> {
    match command {
        Auth::Login(LoginArgs {
            extension: Some(name),
            token_file,
            paste,
            ..
        }) => login_extension(ctx, name, token_file.as_deref(), *paste),
        Auth::Login(args) if signs_in_through_browser(ctx, args) => device::login_web(ctx, args),
        Auth::Login(args) => login(ctx, args.token_file.as_deref(), None),
        Auth::Status => status(ctx),
        Auth::Logout(args) => {
            logout::run(ctx, logout::Revoking::of(args), args.extension.as_deref())
        }
        Auth::Tokens(AuthTokens::List) => tokens_list(ctx),
        Auth::Wallet(args) => wallet::login_wallet(ctx, args),
    }
}

/// `hippius auth login --extension <name>`: a token the user holds, from `--token-file` or
/// `--paste`, into the extension's slot of the profile. The browser sign-in has no scope an
/// extension's service takes yet, so it is not offered.
fn login_extension(
    ctx: &Context<'_>,
    name: &str,
    token_file: Option<&Path>,
    paste: bool,
) -> Result<Printed> {
    let extension = crate::extensions::named(name)?.name;
    if token_file.is_none() && !paste {
        return Err(Error::usage(
            "`--extension` stores a token the user holds, so it needs `--token-file` or `--paste`",
            format!(
                "run `hippius auth login --extension {extension} --paste` at a terminal, or pass \
                 `--token-file <path>`"
            ),
        ));
    }
    login(ctx, token_file, Some(extension))
}

/// Whether this login is the browser sign-in: a flag asks for it, or, with neither
/// `--token-file` nor `--paste`, a person at a terminal can read the code and approve it. A
/// bare login nobody can answer keeps the refusal that names `--token-file`.
fn signs_in_through_browser(ctx: &Context<'_>, args: &LoginArgs) -> bool {
    args.asks_for_browser() || (args.token_file.is_none() && !args.paste && ctx.can_prompt())
}

/// Stores a token from `token_file`, or the hidden prompt, in the profile, or with `extension`
/// in that extension's slot of it.
fn login(
    ctx: &Context<'_>,
    token_file: Option<&Path>,
    extension: Option<&'static str>,
) -> Result<Printed> {
    let login = Login::new(ctx, extension)?;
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
            let token = Token::new(&Zeroizing::new(input.read_secret()?), &input.source())?;
            if let Some(mode) = input.mode_open_to_others() {
                ctx.run_warning(&format!(
                    "the file `--token-file` names has mode {mode:04o}, so other users of this \
                     machine may read the token in it; run `chmod 600` on it, or remove it"
                ));
            }
            token
        }
        // A dry run sends nothing and needs no token (tenet 5), so nobody is asked for one: it
        // says whether a stored token would be replaced by whether one is stored at all.
        None if ctx.dry_run() => {
            let placeholder = placeholder_token();
            let replaces = login.stores_a_token();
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
    let replaces = login.stores_other(&login.config, &token);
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
    let doc =
        login.store_with_metadata(ctx, &token, &TokenMetadata::default(), Waited::Question)?;
    // The slot's token goes only to the extension, which `HIPPIUS_TOKEN` does not reach, and
    // no `hippius` command checks it.
    if let Some(extension) = login.extension {
        // `hippius` hands a slot's token only to an extension run against the default origin.
        if !hippius::is_default_origin(&login.target)? {
            ctx.run_warning(&format!(
                "the token is bound to `{}`, and `hippius` hands the `{extension}` extension only a \
                 token bound to `https://api.hippius.com`, so it is not used until it is stored \
                 again from a run that targets that origin",
                login.target.value
            ));
        }
        return Ok(Printed::Document(doc));
    }
    // `HIPPIUS_TOKEN` wins over the stored token, so later commands do not act as the token
    // just stored while it is set. `hippius auth status` checks the variable then, not the token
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

/// Where a login stores its token: the config file as it was read, its profile, the extension
/// slot when there is one, the overrides, and the origin, read once before the dry run and the
/// questions, so both see what the store does.
struct Login {
    path: PathBuf,
    config: ConfigFile,
    profile: String,
    /// The extension whose slot the token goes into, or `None` for the profile's own token.
    extension: Option<&'static str>,
    overrides: Overrides,
    target: Given,
}

impl Login {
    fn new(ctx: &Context<'_>, extension: Option<&'static str>) -> Result<Self> {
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
            extension,
            overrides,
            target,
        })
    }

    /// Whether the profile, or the slot, stores a token at all.
    fn stores_a_token(&self) -> bool {
        match self.extension {
            None => self.config.has_token(&self.profile),
            Some(extension) => self
                .config
                .extension_slots(&self.profile)
                .iter()
                .any(|slot| slot == extension),
        }
    }

    /// Whether `config` stores another token than `token` where this login stores it.
    fn stores_other(&self, config: &ConfigFile, token: &Token) -> bool {
        match self.extension {
            None => config.stores_other_token(&self.profile, token),
            Some(extension) => config.stores_other_extension_token(&self.profile, extension, token),
        }
    }

    /// Whether `now` stores the same token as when the login read the file, where this login
    /// stores it.
    fn unchanged(&self, now: &ConfigFile) -> bool {
        match self.extension {
            None => now.same_token(&self.profile, &self.config),
            Some(extension) => now.same_extension_token(&self.profile, extension, &self.config),
        }
    }

    /// Stores `token` and `metadata` in `config` where this login stores it, for the target
    /// origin, and returns the origin as stored. A slot's token carries no metadata.
    fn set(
        &self,
        config: &mut ConfigFile,
        token: &Token,
        metadata: &TokenMetadata,
    ) -> Result<String> {
        match self.extension {
            None => {
                config.set_token_with_metadata(&self.profile, token, &self.target.value, metadata)
            }
            Some(extension) => {
                config.set_extension_token(&self.profile, extension, token, &self.target.value)
            }
        }
    }

    /// Where the token goes, as a question names it: `` the profile `work` `` or `` the
    /// `drive` extension slot of the profile `work` ``.
    fn place(&self) -> String {
        logout::place(&self.profile, self.extension)
    }

    /// The fields of a dry run that would store `token`. This copy of the file is never
    /// written: storing the token in it only gives the origin as the real run stores it,
    /// normalized.
    fn dry_run(&self, token: &Token, replaces: bool) -> Result<Map<String, Value>> {
        let mut config = ConfigFile::load(self.path.clone())?;
        let origin = self.set(&mut config, token, &TokenMetadata::default())?;
        let mut fields = self.head();
        fields.extend(object([
            ("token_stored", true.into()),
            ("replaces_token", replaces.into()),
            ("token_origin", origin.into()),
            ("config_path", config.path().display().to_string().into()),
        ]));
        Ok(fields)
    }

    /// The first fields of a login's document: `profile`, then `extension` for a slot.
    fn head(&self) -> Map<String, Value> {
        let mut fields = object([("profile", self.profile.as_str().into())]);
        if let Some(extension) = self.extension {
            fields.insert("extension".to_owned(), extension.into());
        }
        fields
    }

    /// Asks before the token stored in the profile, or the slot, is replaced by `new`, which
    /// names the token that replaces it.
    fn confirm_replace(&self, ctx: &Context<'_>, new: &str) -> Result<()> {
        let consequence = match self.extension {
            None => "every later command with this profile acts as the new token's owner",
            Some(_) => "the extension then acts as the new token's owner",
        };
        ctx.confirm(Question {
            action: &format!("replace the token stored in {} with {new}", self.place()),
            consequence: Some(consequence),
        })
    }

    /// Stores `token` and `metadata` for the origin read before the questions, and returns the
    /// base document a login prints. Without device metadata, any earlier `--web` metadata is
    /// cleared. `waited` is what ran between the read and the store.
    fn store_with_metadata(
        &self,
        ctx: &Context<'_>,
        token: &Token,
        metadata: &TokenMetadata,
        waited: Waited,
    ) -> Result<Value> {
        let origin = ConfigFile::edit(self.path.clone(), |now| {
            // The question was about the token stored when it was asked. One stored meanwhile
            // by another `hippius` was not confirmed, so it stays, and the run refuses.
            if !self.unchanged(now) && self.stores_other(now, token) {
                return Err(waited.changed_meanwhile(&self.place(), ctx));
            }
            // The token is stored for the origin this invocation targets, and is sent only
            // there. The old token is not read beyond that comparison, so a profile holding a
            // broken one can be repaired. Bound to `target`, the origin read before the
            // question, not a second read: a profile that changed meanwhile cannot bind the
            // token to an origin nobody confirmed.
            self.set(now, token, metadata)
        })?;
        let mut doc = self.head();
        doc.extend(object([
            ("token_stored", true.into()),
            ("token_origin", origin.into()),
            ("config_path", self.path.display().to_string().into()),
        ]));
        Ok(Value::Object(doc))
    }
}

/// What a login waited for between reading the config file and storing the token.
#[derive(Debug, Clone, Copy)]
enum Waited {
    /// The questions, if any: the token came from a file or the prompt, and nothing was sent.
    Question,
    /// The browser sign-in, which had the server mint the token.
    SignIn,
}

impl Waited {
    /// The refusal of a token another `hippius` stored in `place` while this login waited: `usage`
    /// when nothing was sent, as a changed answer to the question is; `conflict` once the
    /// sign-in minted a token, which the caller then revokes.
    fn changed_meanwhile(self, place: &str, ctx: &Context<'_>) -> Error {
        let hint = format!(
            "run `{}` to replace the token stored since",
            phrase::command(ctx.args())
        );
        let message = |what: &str| {
            format!(
                "the stored token of {place} changed while {what} waited, so it was left in place"
            )
        };
        match self {
            Self::Question => Error::usage(message("the question"), hint),
            Self::SignIn => Error::new(Failure::Conflict, message("the sign-in")).with_hint(hint),
        }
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

/// `hippius auth status`: proves the token with `GET /api/accounts/`, then names the signed-in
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
    let _token_works = ctx
        .send(&client, &check)
        .map_err(|error| noting_handed_tokens(error, &config, &settings))?;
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
        fields.insert(
            "extensions".to_owned(),
            extension_slots(&config, &settings.profile),
        );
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

/// `error`, the refusal of `hippius auth status`, saying which extension commands still run when
/// the run has no token of its own but an extension's slot holds one it would be handed: the
/// exit stays `auth`, since `hippius`'s own commands have no token, while `details` lists the
/// slots and the hint says those commands need no login, so an agent does not send the user
/// to sign in for them (tenet 4).
fn noting_handed_tokens(error: Error, config: &ConfigFile, settings: &Settings) -> Error {
    let handed = crate::extensions::handed_a_token(config, settings);
    if error.code() != Code::Auth || settings.token().is_some() || handed.is_empty() {
        return error;
    }
    let commands: Vec<String> = handed
        .iter()
        .flat_map(|extension| {
            let parent = extension.parent.join(" ");
            extension
                .groups
                .iter()
                .map(move |(group, _)| format!("hippius {parent} {group}"))
        })
        .collect();
    let slots: Vec<&str> = handed.iter().map(|extension| extension.name).collect();
    let rest = error.hint().unwrap_or_default().to_owned();
    let hint = format!(
        "the profile's {} extension slot holds a token, so {} commands run without a login; \
         for the other commands, {rest}",
        phrase::join(&slots, "and"),
        phrase::ticked(&commands, "and"),
    );
    error
        .with_details(json!({ "extensions": extension_slots(config, &settings.profile) }))
        .with_hint(hint)
}

/// Whether the profile stores a token for each extension on the list, as `hippius auth status`
/// prints it: `[{"extension": "drive", "token_stored": true}]`. Never the token.
fn extension_slots(config: &ConfigFile, profile: &str) -> Value {
    let stored = config.extension_slots(profile);
    crate::extensions::EXTENSIONS
        .iter()
        .map(|extension| {
            json!({
                "extension": extension.name,
                "token_stored": stored.iter().any(|slot| slot == extension.name),
            })
        })
        .collect()
}

/// `hippius auth tokens list`: every token the config file stores, each profile's own and each
/// extension slot's, read from the file alone, never with its value.
/// A dry run reads nothing and sends nothing, as for every local command.
fn tokens_list(ctx: &Context<'_>) -> Result<Printed> {
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run("list_tokens", Map::new())));
    }
    let config = context::config()?;
    let items: Vec<Value> = config
        .stored_tokens()
        .into_iter()
        .map(|stored| {
            json!({
                "profile": stored.profile,
                "slot": stored.extension,
                "origin": stored.origin,
                "id": stored.metadata.token_id,
                "label": stored.metadata.label,
                "scopes": stored.metadata.scopes,
                "kind": if stored.personal { "pat" } else { "legacy" },
            })
        })
        .collect();
    Ok(Printed::List(
        json!({ "items": items, "next_page_token": null }),
    ))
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

    /// The source as `hippius auth status` prints it, in `token_source`.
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

/// Sends a confirmed `revoke-self` and reads the answer; `retry` is the hint of a failure.
fn revoke_on_server(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    confirmed: &Confirmed,
    retry: &str,
) -> Result<ServerRevoke> {
    match ctx.send_confirmed(client, request, confirmed) {
        Ok(response) if device::says_revoked(&response) => Ok(ServerRevoke::Revoked),
        // A success that does not say the token is revoked proves nothing, so the stored token
        // stays, as after a failed call.
        Ok(response) => Err(response
            .refused("the API did not confirm that the token is revoked")
            .with_hint(retry)),
        Err(error) if error.http_status() == Some(401) => Ok(ServerRevoke::AlreadyInvalid),
        Err(error) if is_legacy_not_self_revocable(&error) => Ok(ServerRevoke::LegacyUnrevoked),
        Err(error) => Err(error.with_hint(retry)),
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
    phrase::hippius_command(profile_override.map(|given| given.value.as_str()), words)
}

/// The hint of a failed revoke: the logout to run again, with `--revoke` when it was given, or
/// the local one, with `--extension` when the logout named one.
fn revoke_failure_hint(
    profile_override: Option<&Given>,
    extension: Option<&str>,
    revoking: logout::Revoking,
) -> String {
    let scope = extension.map_or_else(String::new, |name| format!(" --extension {name}"));
    let revoke = if revoking == logout::Revoking::Every {
        " --revoke"
    } else {
        ""
    };
    let retry_cmd = logout_command(
        profile_override,
        &format!("auth logout{scope}{revoke} --yes"),
    );
    let local_cmd = logout_command(
        profile_override,
        &format!("auth logout{scope} --local-only --yes"),
    );
    format!(
        "run `{retry_cmd}` to try revoking again, or `{local_cmd}` to remove the local token \
         anyway and revoke it at `https://console.hippius.com/dashboard/settings`"
    )
}

/// Ensures any non-CAS local config error (`usage` from permission/TOML changes or `internal`
/// from filesystem I/O) occurring after `server_revoked == true` exits 1 with
/// `side_effects: partial` rather than exiting 2 (`usage`) or reporting `side_effects: none`.
/// `prefix` says what was revoked and that its local removal failed.
fn after_server_revoke_error(err: Error, prefix: &str) -> Error {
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

        let signed_in = logout::Revoking::SignedIn;
        let hint_default = revoke_failure_hint(None, None, signed_in);
        assert!(hint_default.contains("`hippius auth logout --yes`"));
        assert!(hint_default.contains("`hippius auth logout --local-only --yes`"));

        let work = Given {
            value: "work".to_owned(),
            source: Source::Flag("--profile"),
        };
        assert!(
            revoke_failure_hint(Some(&work), None, signed_in)
                .contains("`hippius --profile work auth logout --yes`")
        );
        assert!(
            revoke_failure_hint(Some(&work), Some("drive"), logout::Revoking::Every).contains(
                "`hippius --profile work auth logout --extension drive --revoke --yes` to try \
                 revoking again, or `hippius --profile work auth logout --extension drive \
                 --local-only --yes`"
            )
        );
        let dash = Given {
            value: "-work".to_owned(),
            source: Source::Flag("--profile"),
        };
        assert!(
            revoke_failure_hint(Some(&dash), None, signed_in)
                .contains("`hippius --profile=-work auth logout --yes`")
        );
    }

    #[test]
    fn after_server_revoke_error_rewraps_exit_2_and_sets_partial_side_effects() {
        let conflict = after_server_revoke_error(
            Error::new(Failure::Conflict, "cas race").with_hint("rerun"),
            "revoked, and removing it failed",
        );
        assert_eq!(conflict.code(), Code::Conflict);
        assert!(matches!(conflict.side_effects(), SideEffects::Partial));

        let internal = after_server_revoke_error(
            Error::internal("disk full"),
            "revoked, and removing it failed",
        );
        assert_eq!(internal.code(), Code::Internal);
        assert!(matches!(internal.side_effects(), SideEffects::Partial));
        assert!(internal.message().contains("disk full"));
        assert_eq!(internal.hint(), Some(hippius::CHECK_FIRST_HINT));

        let usage = after_server_revoke_error(
            Error::usage("bad mode", "run `chmod 600 ~/.hippius/config.toml`"),
            "revoked, and removing it failed",
        );
        assert_eq!(usage.code(), Code::Internal);
        assert_eq!(usage.code().exit_code(), 1);
        assert!(matches!(usage.side_effects(), SideEffects::Partial));
        assert_eq!(usage.hint(), Some("run `chmod 600 ~/.hippius/config.toml`"));

        let no_hint = after_server_revoke_error(
            Error::new(Failure::Unavailable, "io"),
            "revoked, and removing it failed",
        );
        assert_eq!(no_hint.code(), Code::Internal);
        assert!(matches!(no_hint.side_effects(), SideEffects::Partial));
        assert_eq!(no_hint.hint(), Some(hippius::CHECK_FIRST_HINT));
    }
}
