//! The extension slots of a profile: `hippius auth login --extension drive`, `hippius auth logout`
//! with and without `--extension`, `hippius auth tokens list`, and what `hippius auth status` says.

use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::auth;
use serde_json::json;

use crate::common::{
    Hippius, Home, Recorded, Reply, Server, no_server, route_each_of, status_routes,
};

/// A scoped personal access token in the drive slot, which can revoke itself.
const SLOT_PAT: &str = "hipc_pat_drive0123456789abcdefghijklmnopqrstu";
/// A legacy console token in the drive slot, which cannot.
const SLOT_LEGACY: &str = "legacydrive0123456789abcdefghijklmnopqrstu";
/// The profile's own token.
const PROFILE_PAT: &str = "hipc_pat_profile0123456789abcdefghijklmnopq";
/// What the self-revocation answers once the token is revoked.
const REVOKED: &str = r#"{"revoked":true,"token_id":"tok_1"}"#;

/// Fails when a run's output holds one of the slot tokens.
fn assert_no_slot_token(text: &str) {
    for token in [SLOT_PAT, SLOT_LEGACY, PROFILE_PAT] {
        assert!(!text.contains(token), "a token leaked: {text}");
    }
}

/// `[profiles.default]` holding `profile` (if any) for `origin`, and a drive slot holding
/// `slot` (if any) for `origin`.
fn config(origin: &str, profile: Option<&str>, slot: Option<&str>) -> String {
    let mut text = "[profiles.default]\n".to_owned();
    if let Some(token) = profile {
        text.push_str(&format!(
            "token = \"{token}\"\ntoken_origin = \"{origin}\"\n"
        ));
    }
    if let Some(token) = slot {
        text.push_str(&format!(
            "\n[profiles.default.extensions.drive]\ntoken = \"{token}\"\n\
             token_origin = \"{origin}\"\n"
        ));
    }
    text
}

fn bearer(request: &Recorded) -> Option<String> {
    request.header("authorization").map(str::to_owned)
}

fn revoke_server(replies: Vec<Reply>) -> Server {
    Server::start(vec![route_each_of(&auth::TOKEN_REVOKE_SELF, [], replies)])
}

/// `--extension drive` stores the token in the slot only, bound to the profile's origin; the
/// profile's token stays, a different slot token is replaced only with `--yes`, and nothing
/// prints the token.
#[test]
fn login_with_extension_stores_into_the_slot_only() {
    let home = Home::new();
    home.write_config(&config("https://api.hippius.com", Some(PROFILE_PAT), None));
    let file = home.file("drive-token", format!("{SLOT_PAT}\n").as_bytes());
    let path = file.to_str().unwrap();
    let login = |extra: &[&str]| {
        let mut args = vec![
            "auth",
            "login",
            "--extension",
            "drive",
            "--token-file",
            path,
        ];
        args.extend(extra);
        Hippius::without_api_url(&home).run(&args)
    };
    // A dry run writes nothing, and says what it would store.
    let dry = login(&["--dry-run"]).ok();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["extension"], "drive");
    assert_eq!(dry["replaces_token"], false);
    assert_eq!(dry["token_origin"], "https://api.hippius.com");
    assert!(!home.config_text().contains("extensions"));

    let run = login(&[]);
    assert_no_slot_token(run.stdout());
    assert_no_slot_token(run.stderr());
    let doc = run.ok();
    assert_eq!(
        doc,
        json!({
            "profile": "default",
            "extension": "drive",
            "token_stored": true,
            "token_origin": "https://api.hippius.com",
            "config_path": home.config().display().to_string(),
        })
    );
    let text = home.config_text();
    assert!(
        text.contains("[profiles.default.extensions.drive]"),
        "{text}"
    );
    assert!(text.contains(&format!("token = \"{SLOT_PAT}\"")), "{text}");
    assert!(
        text.contains(&format!("token = \"{PROFILE_PAT}\"")),
        "{text}"
    );

    // The same token again asks nothing; a different one needs `--yes`.
    login(&[]).ok();
    let other = home.file("other", SLOT_LEGACY.as_bytes());
    let replace = |extra: &[&str]| {
        let mut args = vec![
            "auth",
            "login",
            "--extension",
            "drive",
            "--token-file",
            other.to_str().unwrap(),
        ];
        args.extend(extra);
        Hippius::without_api_url(&home).run(&args)
    };
    assert_eq!(replace(&["--dry-run"]).ok()["replaces_token"], true);
    let refused = replace(&[]).fails(2, "confirmation_required");
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("replace the token stored in the `drive` extension slot of the profile"),
        "{refused}"
    );
    assert!(home.config_text().contains(SLOT_PAT));
    replace(&["--yes"]).ok();
    assert!(home.config_text().contains(SLOT_LEGACY));
    assert!(home.config_text().contains(PROFILE_PAT));

    // `--paste` under `--dry-run` asks for nothing, and reports a stored token.
    let paste = Hippius::without_api_url(&home)
        .run(&[
            "auth",
            "login",
            "--extension",
            "drive",
            "--paste",
            "--dry-run",
        ])
        .ok();
    assert_eq!(paste["replaces_token"], true);
}

/// The slot is bound to the origin the profile targets, which is confirmed when it is not the
/// default one.
#[test]
fn login_with_extension_binds_the_slot_to_the_profiles_origin() {
    let home = Home::new();
    let file = home.file("drive-token", SLOT_PAT.as_bytes());
    let args = [
        "auth",
        "login",
        "--extension",
        "drive",
        "--token-file",
        file.to_str().unwrap(),
    ];
    Hippius::new(&home)
        .run(&args)
        .fails(2, "confirmation_required");
    let doc = Hippius::new(&home)
        .run(&[&args[..], &["--yes"]].concat())
        .ok();
    // The extension is handed only a token bound to the default origin, so this one warns.
    assert_eq!(
        doc["warnings"],
        json!([format!(
            "the token is bound to `{}`, and `hippius` hands the `drive` extension only a token \
             bound to `https://api.hippius.com`, so it is not used until it is stored again from \
             a run that targets that origin",
            no_server()
        )])
    );
    assert_eq!(doc["token_origin"], no_server());
    assert!(!home.config_text().contains("[profiles.default]\ntoken"));
}

/// `--extension` takes a listed extension and a token the user holds: no browser sign-in, no
/// scopes or label, and a name off the list is not repeated.
#[test]
fn login_with_extension_refuses_the_browser_and_unknown_names() {
    let home = Home::new();
    for extra in [
        ["--web"].as_slice(),
        &["--no-browser"],
        &["--scopes", "compute"],
        &["--label", "box"],
    ] {
        let args = [&["auth", "login", "--extension", "drive"][..], extra].concat();
        Hippius::without_api_url(&home).run(&args).fails(2, "usage");
    }
    let bare = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--extension", "drive"])
        .fails(2, "usage");
    assert_eq!(
        bare["hint"],
        "run `hippius auth login --extension drive --paste` at a terminal, or pass \
         `--token-file <path>`"
    );
    let unknown = Hippius::without_api_url(&home)
        .run(&[
            "auth",
            "login",
            "--extension",
            "photos-secret-name",
            "--paste",
        ])
        .fails(2, "usage");
    assert!(!unknown["message"].as_str().unwrap().contains("photos"));
    assert_eq!(unknown["hint"], "pass `--extension drive`");
    // `--paste` where nobody can be asked names `--token-file`.
    Hippius::without_api_url(&home)
        .run(&["auth", "login", "--extension", "drive", "--paste"])
        .fails(2, "usage");
    Hippius::without_api_url(&home)
        .run(&["auth", "logout", "--extension", "photos", "--yes"])
        .fails(2, "usage");
    assert!(!home.config().exists());
}

/// `logout --extension drive` revokes the slot's personal access token with itself, at the
/// slot's origin, and removes the slot; the profile's token is not touched.
#[test]
fn logout_with_extension_revokes_and_removes_the_slot_alone() {
    let server = revoke_server(vec![Reply::json(200, REVOKED)]);
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(SLOT_PAT)));
    let dry = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--revoke",
            "--dry-run",
        ])
        .ok();
    assert_eq!(dry["requests"].as_array().unwrap().len(), 1, "{dry}");
    assert!(dry.get("extensions").is_none());
    assert!(server.requests().is_empty());
    let run = Hippius::new(&home).run(&[
        "auth",
        "logout",
        "--extension",
        "drive",
        "--revoke",
        "--yes",
    ]);
    assert_no_slot_token(run.stdout());
    assert_no_slot_token(run.stderr());
    assert_eq!(
        run.ok(),
        json!({
            "profile": "default",
            "extension": "drive",
            "token_stored": false,
            "server_revoked": true,
        })
    );
    let request = server.only_request();
    assert_eq!(bearer(&request), Some(format!("Token {SLOT_PAT}")));
    let text = home.config_text();
    assert!(!text.contains(SLOT_PAT), "{text}");
    assert!(!text.contains("extensions"), "{text}");
    assert!(text.contains(PROFILE_PAT), "{text}");
    // Nothing left in the slot: removed locally, nothing sent.
    let again = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--revoke",
            "--yes",
        ])
        .ok();
    assert_eq!(again["server_revoked"], false);
    assert_eq!(server.requests().len(), 1);
}

/// A legacy token in the slot cannot revoke itself, so nothing is sent: it is removed locally
/// with the warning the profile's logout gives; `--local-only` sends nothing either.
#[test]
fn logout_with_extension_removes_a_legacy_slot_token_locally() {
    let server = Server::start(vec![]);
    let home = Home::new();
    home.write_config(&config(server.url(), None, Some(SLOT_LEGACY)));
    let dry = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--revoke",
            "--dry-run",
        ])
        .ok();
    assert_eq!(
        dry,
        json!({
            "dry_run": true,
            "action": "remove_token",
            "profile": "default",
            "extension": "drive",
            "token_stored": false,
            "server_revoked": false,
        })
    );
    let run = Hippius::new(&home).run(&[
        "--output",
        "text",
        "auth",
        "logout",
        "--extension",
        "drive",
        "--yes",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(
        run.stderr().contains(
            "warning: the token of the `drive` extension slot of the profile `default` was a \
             legacy account-wide token and was removed locally only"
        ),
        "{}",
        run.stderr()
    );
    assert!(!home.config_text().contains(SLOT_LEGACY));
    assert!(server.requests().is_empty());

    home.write_config(&config(server.url(), None, Some(SLOT_PAT)));
    let local = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--local-only",
            "--yes",
        ])
        .ok();
    assert_eq!(local["server_revoked"], false);
    assert!(!home.config_text().contains(SLOT_PAT));
    assert!(server.requests().is_empty());
}

/// A slot's token is made in the console and may be in use elsewhere, so a plain logout
/// removes it locally only, sending nothing; that and `--local-only` say, in text and in JSON,
/// that it stays valid until it is revoked in the console (hippius-cli#181, hippius-cli#153).
#[test]
fn issue_181_a_slot_token_removed_locally_is_said_to_stay_valid() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let stays = "stays valid on the server until it is revoked or rotated at \
        `https://console.hippius.com/dashboard/settings`";
    let slot = "the token of the `drive` extension slot of the profile `default`";
    let text = |args: &[&str]| {
        let run =
            Hippius::new(&home).run(&[&["--output", "text", "auth", "logout"][..], args].concat());
        assert_eq!(run.code(), Some(0), "{}", run.stderr());
        run.stderr().to_owned()
    };
    home.write_config(&config(server.url(), None, Some(SLOT_PAT)));
    assert_eq!(
        text(&["--extension", "drive", "--yes"]),
        format!(
            "warning: {slot} has no `token_id`, so `hippius auth login --web` did not store it; it \
             may be in use elsewhere and was removed locally only; it {stays}\n"
        )
    );
    assert!(!home.config_text().contains(SLOT_PAT));
    let local_only = format!("{slot} was removed locally only; it {stays}");
    home.write_config(&config(server.url(), None, Some(SLOT_LEGACY)));
    assert_eq!(
        text(&["--extension", "drive", "--local-only", "--yes"]),
        format!("warning: {local_only}\n")
    );
    home.write_config(&config(server.url(), None, Some(SLOT_LEGACY)));
    let doc = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--local-only",
            "--yes",
        ])
        .ok();
    assert_eq!(doc["warnings"], json!([local_only]));
    assert!(!home.config_text().contains(SLOT_LEGACY));
    // Nothing stored: nothing to warn about.
    assert_eq!(text(&["--extension", "drive", "--local-only", "--yes"]), "");
    assert!(server.requests().is_empty());
}

/// A revoke that fails keeps the slot, and the hint repeats `--extension`; a slot that cannot
/// be read is refused with the local logout that removes it.
#[test]
fn logout_with_extension_fails_closed_and_names_the_slot() {
    let server = revoke_server(vec![Reply::json(500, r#"{"detail":"down"}"#)]);
    let home = Home::new();
    home.write_config(&config(server.url(), None, Some(SLOT_PAT)));
    let error = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--revoke",
            "--yes",
        ])
        .fails(1, "internal");
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .contains("`hippius auth logout --extension drive --local-only --yes`"),
        "{error}"
    );
    assert!(home.config_text().contains(SLOT_PAT));

    home.write_config(&format!(
        "[profiles.default.extensions.drive]\ntoken = \"{SLOT_PAT}\"\n\
         token_origin = \"not an origin\"\n"
    ));
    let broken = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        broken["hint"],
        "run `hippius auth logout --extension drive --local-only --yes` to remove the broken \
         token locally"
    );
    Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--yes"])
        .ok();
    assert!(!home.config_text().contains(SLOT_PAT));
}

/// A plain logout revokes the slot first, then the profile's token, each with itself, removes
/// both, and reports each slot in `extensions`.
#[test]
fn logout_revokes_the_slots_first_then_the_profile() {
    let server = revoke_server(vec![Reply::json(200, REVOKED), Reply::json(200, REVOKED)]);
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(SLOT_PAT)));
    let dry = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--dry-run"])
        .ok();
    assert_eq!(dry["requests"].as_array().unwrap().len(), 2, "{dry}");
    assert_eq!(dry["extensions"], json!(["drive"]));
    assert!(server.requests().is_empty());

    let run = Hippius::new(&home).run(&["auth", "logout", "--revoke", "--yes"]);
    assert_no_slot_token(run.stdout());
    assert_no_slot_token(run.stderr());
    assert_eq!(
        run.ok(),
        json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": true,
            "extensions": [
                {"extension": "drive", "token_stored": false, "server_revoked": true},
            ],
        })
    );
    let sent: Vec<Option<String>> = server.requests().iter().map(bearer).collect();
    assert_eq!(
        sent,
        [
            Some(format!("Token {SLOT_PAT}")),
            Some(format!("Token {PROFILE_PAT}"))
        ]
    );
    assert!(!home.config_text().contains("token"));
}

/// A slot that holds the profile's own token is revoked once, with the profile's, and the
/// slot reports the same outcome; with no token anywhere, a logout still lists no slot.
#[test]
fn logout_revokes_a_token_held_twice_once() {
    let server = revoke_server(vec![Reply::json(200, REVOKED)]);
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(PROFILE_PAT)));
    let dry = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--dry-run"])
        .ok();
    assert_eq!(dry["requests"].as_array().unwrap().len(), 1, "{dry}");
    let doc = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .ok();
    assert_eq!(doc["server_revoked"], true);
    assert_eq!(doc["extensions"][0]["server_revoked"], true);
    assert_eq!(server.requests().len(), 1);
    assert!(!home.config_text().contains(PROFILE_PAT));

    let empty = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--dry-run"])
        .ok();
    assert_eq!(empty["extensions"], json!([]));
    assert_eq!(empty["action"], "remove_token");
}

/// `--extension` refuses a slot that holds the profile's own token, since revoking it would
/// end the profile's too; `--local-only` removes the slot's copy alone.
#[test]
fn logout_with_extension_refuses_a_slot_holding_the_profiles_token() {
    let server = Server::start(vec![]);
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(PROFILE_PAT)));
    for extra in [&[][..], &["--dry-run"]] {
        let args = [
            &[
                "auth",
                "logout",
                "--extension",
                "drive",
                "--revoke",
                "--yes",
            ][..],
            extra,
        ]
        .concat();
        let run = Hippius::new(&home).run(&args);
        assert_no_slot_token(run.stdout());
        assert_no_slot_token(run.stderr());
        let error = run.fails(2, "usage");
        assert_eq!(
            error["message"],
            "the `drive` extension slot of the profile `default` holds the same token as the \
             profile `default`, so revoking it would also end the profile's"
        );
        assert_eq!(
            error["hint"],
            "run `hippius auth logout --revoke --yes` to revoke and remove both, or `hippius auth \
             logout --extension drive --local-only --yes` to remove the slot's copy only"
        );
    }
    assert!(server.requests().is_empty());
    let text = home.config_text();
    assert_eq!(text.matches(PROFILE_PAT).count(), 2, "{text}");

    Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--local-only",
            "--yes",
        ])
        .ok();
    let text = home.config_text();
    assert_eq!(text.matches(PROFILE_PAT).count(), 1, "{text}");
    assert!(!text.contains("extensions"), "{text}");
    assert!(server.requests().is_empty());
}

/// A broken token of a profile other than `default`, the profile's own or a slot's, is
/// refused with a logout that names that profile, from `--profile` or `HIPPIUS_PROFILE`, so
/// following the hint leaves the `default` profile's token in place (hippius-cli#171).
#[test]
fn a_broken_token_hint_names_the_selected_profile() {
    let home = Home::new();
    let healthy = format!("[profiles.default]\ntoken = \"{PROFILE_PAT}\"\n");
    for (other, hint) in [
        (
            "[profiles.other.extensions.drive]\ntoken = \"two words\"\n",
            "run `hippius --profile other auth logout --extension drive --local-only --yes` to \
             remove the broken token locally",
        ),
        (
            "[profiles.other]\ntoken = \"two words\"\n",
            "run `hippius --profile other auth logout --local-only --yes` to remove the broken \
             token locally",
        ),
    ] {
        home.write_config(&format!("{healthy}{other}"));
        let by_flag = Hippius::new(&home)
            .run(&["--profile", "other", "auth", "logout", "--yes"])
            .fails(2, "usage");
        assert_eq!(by_flag["hint"], hint);
        let by_variable = Hippius::new(&home)
            .env("HIPPIUS_PROFILE", "other")
            .run(&["auth", "logout", "--yes"])
            .fails(2, "usage");
        assert_eq!(by_variable["hint"], hint);
    }
    // Following the hint as written, without the variable, removes the broken slot only.
    home.write_config(&format!(
        "{healthy}[profiles.other.extensions.drive]\ntoken = \"two words\"\n"
    ));
    Hippius::new(&home)
        .run(&[
            "--profile",
            "other",
            "auth",
            "logout",
            "--extension",
            "drive",
            "--local-only",
            "--yes",
        ])
        .ok();
    let text = home.config_text();
    assert!(text.contains(PROFILE_PAT), "{text}");
    assert!(!text.contains("two words"), "{text}");
}

/// Without `--revoke`, `--extension` on a slot that holds the profile's own token removes the
/// slot's copy alone, sends nothing, and says it stays valid; the profile keeps its token.
#[test]
fn logout_with_extension_removes_only_the_copy_of_the_profiles_token() {
    let server = Server::start(vec![]);
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(PROFILE_PAT)));
    let doc = Hippius::new(&home)
        .run(&["auth", "logout", "--extension", "drive", "--yes"])
        .ok();
    assert_eq!(doc["server_revoked"], false);
    assert_eq!(doc["warnings"].as_array().unwrap().len(), 1, "{doc}");
    let text = home.config_text();
    assert_eq!(text.matches(PROFILE_PAT).count(), 1, "{text}");
    assert!(!text.contains("extensions"), "{text}");
    assert!(server.requests().is_empty());
}

/// A broken slot of an extension `hippius` does not list is refused with a hint `hippius` accepts,
/// not `--extension` with its name.
#[test]
fn a_broken_slot_of_an_unlisted_extension_names_a_logout_hippius_takes() {
    let home = Home::new();
    home.write_config(
        "[profiles.default]\n\n[profiles.default.extensions.photos]\ntoken = \"two words\"\n",
    );
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["hint"],
        "run `hippius auth logout --local-only --yes` to remove the profile's tokens and its broken \
         slot locally"
    );
    Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--yes"])
        .ok();
    assert!(!home.config_text().contains("two words"));
}

/// A slot's failed revoke stops the logout before the profile's is sent, with nothing
/// removed; a profile revoke that fails after a slot's went through is `partial`, and still
/// removes nothing.
#[test]
fn a_failed_revoke_stops_the_logout_with_nothing_removed() {
    let server = revoke_server(vec![Reply::json(503, r#"{"detail":"down"}"#)]);
    let home = Home::new();
    let both = config(server.url(), Some(PROFILE_PAT), Some(SLOT_PAT));
    home.write_config(&both);
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(1, "unavailable");
    assert_eq!(error["side_effects"], "partial", "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("`drive` extension slot"),
        "{error}"
    );
    assert_eq!(server.requests().len(), 1);
    assert_eq!(home.config_text(), both);

    let server = revoke_server(vec![
        Reply::json(200, REVOKED),
        Reply::json(500, r#"{"detail":"db down"}"#),
    ]);
    let both = config(server.url(), Some(PROFILE_PAT), Some(SLOT_PAT));
    home.write_config(&both);
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(1, "internal");
    assert_eq!(error["side_effects"], "partial");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .ends_with("the tokens revoked before it are still stored, and nothing was removed"),
        "{error}"
    );
    assert_eq!(server.requests().len(), 2);
    assert_eq!(home.config_text(), both);
}

/// `--local-only` removes the profile's token and every slot's without sending anything, and
/// asks about all of them.
#[test]
fn logout_local_only_removes_the_slots_too() {
    let home = Home::new();
    home.write_config(&config(no_server(), Some(PROFILE_PAT), Some(SLOT_LEGACY)));
    let refused = Hippius::new(&home)
        .run(&["auth", "logout", "--local-only"])
        .fails(2, "confirmation_required");
    assert_eq!(
        refused["message"],
        "this would remove the stored token from the `drive` extension slot of the profile \
         `default`, then remove the stored token from the profile `default`, and `--yes` was \
         not passed"
    );
    let doc = Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--yes"])
        .ok();
    assert_eq!(
        doc,
        json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": false,
            "extensions": [
                {"extension": "drive", "token_stored": false, "server_revoked": false},
            ],
            "warnings": [
                "the token of the `drive` extension slot of the profile `default` was removed \
                 locally only; it stays valid on the server until it is revoked or rotated at \
                 `https://console.hippius.com/dashboard/settings`",
                "the stored token was removed locally only; it stays valid on the server until \
                 it is revoked or rotated at `https://console.hippius.com/dashboard/settings`",
            ],
        })
    );
    assert!(!home.config_text().contains("token"));
}

/// A token stored in a place the logout did not revoke, while it revoked another, is left in
/// place and nothing is removed; a local failure after revokes says which were revoked.
#[test]
fn a_change_or_a_local_failure_after_a_slot_revoke_is_partial() {
    let home = Home::new();
    let path = home.config();
    // The profile's token changes while the slot's revoke is in flight; the profile's old
    // token is a legacy one that cannot revoke itself.
    let server = revoke_server(vec![
        Reply::json(200, REVOKED).before(move || {
            std::fs::write(
                &path,
                "[profiles.default]\ntoken = \"swapped-during-the-slot-revoke\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }),
        Reply::json(409, r#"{"error":"legacy_token_not_self_revocable"}"#),
    ]);
    home.write_config(&config(server.url(), Some(SLOT_LEGACY), Some(SLOT_PAT)));
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(1, "conflict");
    assert_eq!(error["side_effects"], "partial");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("the stored token of the profile `default` changed while the logout ran"),
        "{error}"
    );
    assert!(
        home.config_text()
            .contains("swapped-during-the-slot-revoke")
    );

    // The file becomes unreadable while the profile's revoke is in flight, after both
    // revokes went through.
    let path = home.config();
    let server = revoke_server(vec![
        Reply::json(200, REVOKED),
        Reply::json(200, REVOKED).before(move || {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }),
    ]);
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(SLOT_PAT)));
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .fails(1, "internal");
    assert_eq!(error["side_effects"], "partial");
    assert!(
        error["message"].as_str().unwrap().starts_with(
            "the tokens of the profile `default` and its extension slots were revoked on the \
             server, and removing them locally failed"
        ),
        "{error}"
    );

    // The same with the slot alone.
    let path = home.config();
    let server = revoke_server(vec![Reply::json(200, REVOKED).before(move || {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    })]);
    home.write_config(&config(server.url(), None, Some(SLOT_PAT)));
    let error = Hippius::new(&home)
        .run(&[
            "auth",
            "logout",
            "--extension",
            "drive",
            "--revoke",
            "--yes",
        ])
        .fails(1, "internal");
    assert!(
        error["message"].as_str().unwrap().starts_with(
            "the token of the `drive` extension slot of the profile `default` was revoked on \
             the server, and removing it locally failed"
        ),
        "{error}"
    );
}

/// `hippius auth tokens list` reads the file alone and lists each stored token, the profile's own
/// and each slot's, with its kind, never its value.
#[test]
fn tokens_list_shows_every_stored_token_without_its_value() {
    let home = Home::new();
    let dry = Hippius::new(&home)
        .run(&["auth", "tokens", "list", "--dry-run"])
        .ok();
    assert_eq!(dry, json!({"dry_run": true, "action": "list_tokens"}));
    let empty = Hippius::new(&home).run(&["auth", "tokens", "list"]).ok();
    assert_eq!(empty, json!({"items": [], "next_page_token": null}));
    let work = no_server();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{PROFILE_PAT}\"\ntoken_id = \"tok_p\"\n\
         token_label = \"box\"\ntoken_scopes = [\"read\"]\n\n\
         [profiles.default.extensions.drive]\ntoken = \"{SLOT_LEGACY}\"\n\
         token_origin = \"https://api.hippius.com\"\n\n\
         [profiles.work]\napi_url = \"{work}\"\n\n\
         [profiles.work.extensions.drive]\ntoken = \"{SLOT_PAT}\"\n"
    ));
    let run = Hippius::new(&home).run(&["auth", "tokens", "list"]);
    assert_no_slot_token(run.stdout());
    assert_eq!(
        run.ok(),
        json!({
            "items": [
                {
                    "profile": "default", "slot": null, "origin": "https://api.hippius.com",
                    "id": "tok_p", "label": "box", "scopes": ["read"], "kind": "pat",
                },
                {
                    "profile": "default", "slot": "drive", "origin": "https://api.hippius.com",
                    "id": null, "label": null, "scopes": null, "kind": "legacy",
                },
                {
                    "profile": "work", "slot": "drive", "origin": work,
                    "id": null, "label": null, "scopes": null, "kind": "pat",
                },
            ],
            "next_page_token": null,
        })
    );
    let text = Hippius::new(&home).run(&["--output", "text", "auth", "tokens", "list"]);
    assert_eq!(text.code(), Some(0), "{}", text.stderr());
    assert_no_slot_token(text.stdout());
}

/// `hippius auth status` says whether the profile's drive slot holds a token, never which.
#[test]
fn status_says_whether_the_drive_slot_is_set() {
    let server = Server::start(status_routes());
    let home = Home::new();
    home.write_config(&config(server.url(), Some(PROFILE_PAT), None));
    let doc = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(
        doc["extensions"],
        json!([{"extension": "drive", "token_stored": false}])
    );
    home.write_config(&config(server.url(), Some(PROFILE_PAT), Some(SLOT_LEGACY)));
    let run = Hippius::tokenless(&home, &server).run(&["auth", "status"]);
    assert_no_slot_token(run.stdout());
    let doc = run.ok();
    assert_eq!(
        doc["extensions"],
        json!([{"extension": "drive", "token_stored": true}])
    );
}

/// With no token of its own but a drive slot token the extension would be handed, `hippius auth
/// status` still exits 1 `auth`, sending nothing, and says the drive commands run without a
/// login; a slot token the extension would not be handed (another origin) adds nothing.
#[test]
fn status_without_a_profile_token_names_the_drive_slot() {
    let home = Home::new();
    home.write_config(&config("https://api.hippius.com", None, Some(SLOT_PAT)));
    let run = Hippius::without_api_url(&home).run(&["auth", "status"]);
    assert_no_slot_token(run.stderr());
    let error = run.fails(1, "auth");
    assert_eq!(
        error["details"],
        json!({"extensions": [{"extension": "drive", "token_stored": true}]})
    );
    assert_eq!(
        error["hint"],
        "the profile's drive extension slot holds a token, so `hippius drive files` and `hippius \
         drive key` commands run without a login; for the other commands, ask the user to run \
         `hippius auth login` in their own terminal, which signs in through their browser"
    );
    // A run the extension would refuse anyway gets no note: a project selected, or a profile
    // name the extension cannot take.
    let error = Hippius::without_api_url(&home)
        .env("HIPPIUS_PROJECT", "proj_0123456789abcdef0123")
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert_eq!(error["details"], serde_json::Value::Null);
    home.write_config(
        &config("https://api.hippius.com", None, Some(SLOT_PAT)).replace("default", "_work"),
    );
    let error = Hippius::without_api_url(&home)
        .run(&["auth", "status", "--profile", "_work"])
        .fails(1, "auth");
    assert_eq!(error["details"], serde_json::Value::Null);
    home.write_config(&config(no_server(), None, Some(SLOT_PAT)));
    let error = Hippius::new(&home)
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert_eq!(error["details"], serde_json::Value::Null);
    assert_eq!(
        error["hint"],
        "ask the user to run `hippius auth login` in their own terminal, which signs in through \
         their browser"
    );
}

/// A slot's token on the command line is refused before anything runs, like the profile's.
#[test]
fn a_slot_token_on_the_command_line_is_refused() {
    let home = Home::new();
    home.write_config(&config(no_server(), None, Some(SLOT_LEGACY)));
    let run = Hippius::new(&home).run(&["account", "get", "--name", SLOT_LEGACY]);
    assert_no_slot_token(run.stderr());
    let error = run.fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("the command line holds an API token"),
        "{error}"
    );
}
