//! `hippius auth login`, `status`, and `logout`.

use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::account;
use serde_json::Value;

use crate::common::{
    ACCOUNTS, Hippius, Home, ME, MEMBER, Recorded, Reply, Server, TOKEN, draft, no_server, route,
    route_each, route_of, status_routes,
};

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path)
        .expect("the file exists")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn login_stores_the_token_in_a_private_dot_hippius() {
    let home = Home::new();
    let token_file = home.file("token", format!("{TOKEN}\n").as_bytes());
    let doc = Hippius::without_api_url(&home)
        .run(&[
            "auth",
            "login",
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(doc["profile"], "default");
    assert_eq!(doc["token_stored"], true);
    assert_eq!(doc["config_path"], home.config().display().to_string());
    assert_eq!(mode(&home.config()), 0o600);
    assert_eq!(mode(home.config().parent().unwrap()), 0o700);
    let text = home.config_text();
    assert!(text.contains(&format!("token = \"{TOKEN}\"")), "{text}");
}

/// A token file the group or others may read is stored all the same, with a warning in the
/// document; a private one, or stdin, gives none.
#[test]
fn login_warns_of_a_token_file_others_can_read() {
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    let login = || {
        Hippius::without_api_url(&home)
            .run(&["auth", "login", "--token-file", file.to_str().unwrap()])
            .ok()
    };
    assert_eq!(login().get("warnings"), None);
    for bits in [0o644, 0o440] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(bits)).unwrap();
        let doc = login();
        assert_eq!(doc["token_stored"], true);
        assert_eq!(
            doc["warnings"],
            serde_json::json!([format!(
                "the file `--token-file` names has mode {bits:04o}, so other users of this \
                 machine may read the token in it; run `chmod 600` on it, or remove it"
            )])
        );
    }
}

#[test]
fn login_reads_stdin_for_a_dash_and_trims_whitespace() {
    let home = Home::new();
    Hippius::without_api_url(&home)
        .stdin(format!("  {TOKEN}\r\n").as_bytes())
        .run(&["auth", "login", "--token-file", "-"])
        .ok();
    assert!(home.config_text().contains(&format!("\"{TOKEN}\"")));
}

#[test]
fn login_into_a_named_profile() {
    let home = Home::new();
    let token_file = home.file("token", TOKEN.as_bytes());
    let path = token_file.to_str().unwrap();
    let doc = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--token-file", path, "--profile", "work"])
        .ok();
    assert_eq!(doc["profile"], "work");
    let doc = Hippius::without_api_url(&home)
        .env("HIPPIUS_PROFILE", "env-profile")
        .run(&["auth", "login", "--token-file", path])
        .ok();
    assert_eq!(doc["profile"], "env-profile");
    let text = home.config_text();
    assert!(text.contains("[profiles.work]") && text.contains("[profiles.env-profile]"));
}

#[test]
fn login_refuses_bad_token_sources_and_writes_nothing() {
    let home = Home::new();
    let empty = home.file("empty", b" \n\t");
    let binary = home.file("binary", &[0xff, 0xfe, b'a']);
    let huge = home.file("huge", &vec![b'a'; 64 * 1024 + 1]);
    let missing = home.path().join("missing");
    let named = |path: &std::path::Path| format!("`{}`", path.display());
    for (path, message) in [
        (
            &empty,
            format!("the token from {} holds only whitespace", named(&empty)),
        ),
        (
            &binary,
            format!("the token from {} is not UTF-8 text", named(&binary)),
        ),
        (
            &huge,
            format!(
                "{} is larger than 65536 bytes, the most hippius reads for the token",
                named(&huge)
            ),
        ),
        (
            &missing,
            "cannot read the token from the file `--token-file` names: it does not exist; the \
             path is not repeated here, in case it is the token itself"
                .to_owned(),
        ),
    ] {
        let error = Hippius::new(&home)
            .run(&["auth", "login", "--token-file", path.to_str().unwrap()])
            .fails(2, "usage");
        assert_eq!(error["message"], message, "{}", path.display());
    }
    assert!(!home.config().exists());
}

/// A token file that cannot be opened is named, with the reason in hippius's words rather than
/// the system's sentence.
#[test]
fn login_says_why_the_token_file_cannot_be_read() {
    let home = Home::new();
    let missing = home.path().join("missing");
    let path = missing.to_str().unwrap();
    let error = Hippius::new(&home)
        .run(&["auth", "login", "--token-file", path])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "cannot read the token from the file `--token-file` names: it does not exist; the path \
         is not repeated here, in case it is the token itself"
    );
    // A directory is not a regular file, which every file flag reads.
    let path = home.path().to_str().unwrap();
    let error = Hippius::new(&home)
        .run(&["auth", "login", "--token-file", path])
        .fails(2, "usage");
    assert_eq!(error["message"], format!("`{path}` is not a regular file"));
    // Stdin is read whatever it is; a read that fails is named with its reason.
    let error = Hippius::new(&home)
        .stdin_from(std::fs::File::open(home.path()).unwrap())
        .run(&["--json", "auth", "login", "--token-file", "-"])
        .fails(2, "usage");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("cannot read the token from stdin: it is a directory"),
        "{message}"
    );
}

#[test]
fn login_without_a_token_file_is_usage_even_when_hippius_token_is_set() {
    let home = Home::new();
    let run = Hippius::new(&home)
        .env("HIPPIUS_TOKEN", TOKEN)
        .run(&["auth", "login"]);
    let error = run.fails(2, "usage");
    // Off a terminal nobody is asked for the token: the hint names the flag that gives it.
    assert_eq!(
        error["message"],
        "`--token-file` is required when nobody at a terminal can be asked for the token"
    );
    assert_eq!(
        error["hint"],
        "pass `--token-file <path>`, or `--token-file -` to read the token from stdin"
    );
    assert!(!home.config().exists());
}

/// With `HIPPIUS_TOKEN` set, a login warns that later commands keep sending it, not the token
/// just stored, and names no `hippius auth status` to check it, since that would check the
/// variable.
#[test]
fn a_login_under_hippius_token_warns_that_the_variable_still_wins() {
    let home = Home::new();
    let token_file = home.file("token", b"tok_stored_by_the_login_0123456789abcdef\n");
    let run = Hippius::without_api_url(&home)
        .env("HIPPIUS_TOKEN", TOKEN)
        .run(&[
            "--output",
            "text",
            "auth",
            "login",
            "--token-file",
            token_file.to_str().unwrap(),
        ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        "warning: `HIPPIUS_TOKEN` is set, so later commands send it, not the token just stored; \
         unset it to act as the stored token's owner\n"
    );
    assert!(
        home.config_text()
            .contains("tok_stored_by_the_login_0123456789abcdef")
    );
    // Without the variable there is no warning, and text mode names the check instead.
    let run = Hippius::without_api_url(&home).run(&[
        "--output",
        "text",
        "auth",
        "login",
        "--token-file",
        token_file.to_str().unwrap(),
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(!run.stderr().contains("HIPPIUS_TOKEN"), "{}", run.stderr());
    assert!(
        run.stderr()
            .contains("run `hippius auth status` to check it"),
        "{}",
        run.stderr()
    );
}

/// The access-key login is gone: each of its flags is a plain usage error from the argument
/// parser, which names the flag and sends and stores nothing.
#[test]
fn the_removed_access_key_flags_are_usage_errors() {
    let home = Home::new();
    let server = Server::start(vec![]);
    let key_file = home.file("key.txt", b"x\n");
    let key_file = key_file.to_str().unwrap();
    for (args, flag) in [
        (vec!["auth", "login", "--access-key"], "--access-key"),
        (
            vec!["auth", "login", "--access-key-file", key_file],
            "--access-key-file",
        ),
        (vec!["auth", "login", "--new-account"], "--new-account"),
    ] {
        let error = Hippius::new(&home)
            .env("HIPPIUS_API_URL", server.url())
            .run(&args)
            .fails(2, "usage");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(&format!("`{flag}`")), "{message}");
    }
    assert!(server.requests().is_empty());
    assert!(!home.config().exists());
}

/// A seed phrase typed on the command line by mistake, as stray words after the removed
/// `--access-key` or as the value of a flag, is refused without being repeated in any output,
/// and nothing is sent.
#[test]
fn a_seed_phrase_on_the_command_line_is_refused_without_being_repeated() {
    let home = Home::new();
    let server = Server::start(vec![]);
    let phrase = crate::common::SEED_PHRASES[0];
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let mut stray = vec!["auth", "login", "--access-key"];
    stray.extend_from_slice(&words);
    let mut as_one = vec!["--output", "text", "auth", "login", "--access-key"];
    as_one.push(phrase);
    let upper = phrase.to_uppercase();
    // Joined to its flag with `=`, or numbered as a paste from a list would be.
    let joined = format!("--name={phrase}");
    let numbered = words
        .iter()
        .enumerate()
        .map(|(at, word)| format!("{}. {word}", at + 1))
        .collect::<Vec<String>>()
        .join(" ");
    for args in [
        vec!["cdn", "zones", "create", &joined, "--yes"],
        vec!["cdn", "zones", "create", "--name", &numbered, "--yes"],
        stray,
        as_one,
        vec!["auth", "login", "--access-key-file", phrase, "--yes"],
        vec!["auth", "login", "--token-file", &upper, "--yes"],
        vec![
            "billing",
            "gamma",
            "hotkeys",
            "create",
            "--hotkey-file",
            phrase,
            "--yes",
        ],
        // A value clap takes, which a later check would refuse by quoting it.
        vec![
            "s3",
            "configure",
            "--access-key-id",
            "hip_A",
            "--secret-key-file",
            "-",
            "--aws-profile",
            phrase,
            "--dry-run",
        ],
    ] {
        let run = Hippius::new(&home)
            .env("HIPPIUS_API_URL", server.url())
            .run(&args);
        assert_eq!(run.code(), Some(2), "{args:?}");
        let out = format!("{}{}", run.stdout(), run.stderr());
        // Every run refuses argv that holds the words, before anything reads a flag.
        assert!(
            out.contains("the command line holds what looks like a seed phrase"),
            "{args:?}: {out}"
        );
        let shown: Vec<String> = out
            .split(|c: char| !c.is_ascii_alphabetic())
            .map(str::to_lowercase)
            .collect();
        for word in &words {
            assert!(!shown.iter().any(|w| w == word), "{word} in {out}");
        }
    }
    assert!(server.requests().is_empty());
}

#[test]
fn login_dry_run_writes_nothing() {
    let home = Home::new();
    let token_file = home.file("token", TOKEN.as_bytes());
    let doc = Hippius::without_api_url(&home)
        .run(&[
            "auth",
            "login",
            "--token-file",
            token_file.to_str().unwrap(),
            "--dry-run",
        ])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["token_origin"], "https://api.hippius.com");
    // The profile is named once, as the real run names it, with no `target` beside it.
    let fields: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        [
            "dry_run",
            "action",
            "profile",
            "token_stored",
            "replaces_token",
            "token_origin",
            "config_path"
        ]
    );
    assert_eq!(doc["replaces_token"], false);
    assert!(!home.config().exists());
}

/// A login over a different stored token moves every later command to the new token's
/// owner, so it needs `--yes`; the same token again, or a first login, does not.
#[test]
fn login_over_a_different_stored_token_needs_yes() {
    let home = Home::new();
    home.write_config(
        "[profiles.default]\ntoken = \"tok_old_0123456789\"\ntoken_origin = \"https://api.hippius.com\"\n",
    );
    let file = home.file("token", TOKEN.as_bytes());
    let path = file.to_str().unwrap();
    let login = |extra: &[&str]| {
        let mut args = vec!["auth", "login", "--token-file", path];
        args.extend(extra);
        Hippius::without_api_url(&home).run(&args)
    };
    let dry = login(&["--dry-run"]).ok();
    assert_eq!(dry["replaces_token"], true);
    let refused = login(&[]).fails(2, "confirmation_required");
    assert_eq!(
        refused["message"],
        "this would replace the token stored in the profile `default` with a different one, \
         and `--yes` was not passed"
    );
    assert!(home.config_text().contains("tok_old_0123456789"));
    assert!(!home.config_text().contains(TOKEN));
    login(&["--yes"]).ok();
    assert!(home.config_text().contains(TOKEN));
    assert!(!home.config_text().contains("tok_old_0123456789"));
    // The same token again replaces nothing.
    assert_eq!(login(&["--dry-run"]).ok()["replaces_token"], false);
    login(&[]).ok();
    // Another profile is not the one replaced.
    login(&["--profile", "work"]).ok();
    // An empty stored token, which a hand-edited file can hold, is no token to replace.
    home.write_config("[profiles.default]\ntoken = \"\"\n");
    assert_eq!(login(&["--dry-run"]).ok()["replaces_token"], false);
    login(&[]).ok();
}

/// A dry run names the origin as the real run stores it, and refuses an origin the real
/// run refuses, before anything is written.
#[test]
fn login_dry_run_parses_the_origin_as_the_real_run_does() {
    let home = Home::new();
    let token_file = home.file("token", TOKEN.as_bytes());
    let path = token_file.to_str().unwrap();
    let login = |api_url: &str, dry_run: bool| {
        let mut args = vec!["--json", "--yes", "auth", "login", "--token-file", path];
        if dry_run {
            args.push("--dry-run");
        }
        Hippius::new(&home)
            .env("HIPPIUS_API_URL", api_url)
            .run(&args)
    };
    let refused = login("ftp://x", true).fails(2, "usage");
    assert_eq!(login("ftp://x", false).fails(2, "usage"), refused);
    assert!(!home.config().exists());
    let doc = login("http://127.0.0.1:8/", true).ok();
    assert_eq!(doc["token_origin"], "http://127.0.0.1:8");
    assert!(!home.config().exists());
    let doc = login("http://127.0.0.1:8/", false).ok();
    assert_eq!(doc["token_origin"], "http://127.0.0.1:8");
}

#[test]
fn login_honors_hippius_config() {
    let home = Home::new();
    let token_file = home.file("token", TOKEN.as_bytes());
    let elsewhere = home.path().join("custom").join("hippius.toml");
    let doc = Hippius::without_api_url(&home)
        .env("HIPPIUS_CONFIG", elsewhere.to_str().unwrap())
        .run(&[
            "auth",
            "login",
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(doc["config_path"], elsewhere.display().to_string());
    assert_eq!(mode(&elsewhere), 0o600);
    assert!(!home.config().exists());
}

#[test]
fn status_proves_the_token_without_the_account_header() {
    let server = Server::start(status_routes());
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["auth", "status"])
        .ok();
    // The document is the status itself, with no `ok` field: exit 0 says it worked.
    assert_eq!(doc.get("ok"), None);
    assert_eq!(doc["profile"], "default");
    assert_eq!(doc["account"], MEMBER);
    assert_eq!(doc["token_preview"], &TOKEN[TOKEN.len() - 4..]);
    assert_eq!(doc["token_source"], "environment");
    assert_eq!(doc["api_url"], server.url());
    // The user is named as the server sent it, and the read fails nothing.
    assert_eq!(doc["user"], serde_json::from_str::<Value>(ME).unwrap());
    assert!(doc.get("user_error").is_none());
    // The token check, then the user read: both personal, so neither carries the header.
    let requests = server.requests();
    let paths: Vec<&str> = requests.iter().map(Recorded::path).collect();
    assert_eq!(paths, ["/api/accounts/", "/api/users/me/"]);
    for request in &requests {
        assert_eq!(
            request.header("authorization"),
            Some(&*format!("Token {TOKEN}"))
        );
        assert_eq!(request.header("x-hippius-account"), None);
        assert_eq!(
            request.header("user-agent"),
            Some(&*format!("hipc/{}", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(request.header("accept"), Some("application/json"));
    }
}

/// Swagger documents `GET /api/users/me/` as a page of `User` rows: a page that holds
/// exactly one user names it.
#[test]
fn status_reads_the_user_from_a_page_of_one() {
    let page = format!(r#"{{"count":1,"next":null,"previous":null,"results":[{ME}]}}"#);
    let server = Server::start(vec![
        route_of(&account::ACCOUNTS, [], Reply::json(200, ACCOUNTS)),
        route_of(&account::USER, [], Reply::json(200, &page)),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(doc["user"]["username"], "ana");
    assert_eq!(doc["user"]["email"], "ana@example.com");
}

/// A failed user read keeps the token check: exit 0, no `ok` field, `user` null, and
/// `user_error` with the failure's code and message; text mode warns on stderr. An
/// answer `hippius` does not read is such a failure, never a user.
#[test]
fn status_keeps_the_token_check_when_the_user_read_fails() {
    let unreadable = "cannot read the signed-in user: the API answered with a shape `hippius` \
                      does not read";
    for (reply, code, message) in [
        (
            Reply::json(500, r#"{"detail":"boom"}"#),
            "internal",
            "cannot read the signed-in user: the API says `boom`",
        ),
        (
            Reply::json(403, r#"{"detail":"nope"}"#),
            "permission",
            "cannot read the signed-in user: the API says `nope`",
        ),
        (Reply::json(200, r#"{"id":7}"#), "internal", unreadable),
        (
            Reply::json(200, r#"{"username":7}"#),
            "internal",
            unreadable,
        ),
        (
            Reply::json(200, r#"{"results":[]}"#),
            "internal",
            unreadable,
        ),
        (
            Reply::json(200, &format!(r#"{{"results":[{ME},{ME}]}}"#)),
            "internal",
            unreadable,
        ),
        (Reply::json(200, "[]"), "internal", unreadable),
    ] {
        let server = Server::start(vec![
            route_of(&account::ACCOUNTS, [], Reply::json(200, ACCOUNTS)),
            route_of(&account::USER, [], reply),
        ]);
        let doc = Hippius::against(&Home::new(), &server)
            .run(&["auth", "status"])
            .ok();
        assert_eq!(doc.get("ok"), None);
        assert_eq!(doc["user"], Value::Null);
        assert_eq!(doc["user_error"]["code"], code, "{doc}");
        assert_eq!(doc["user_error"]["message"], message, "{doc}");
        let run =
            Hippius::against(&Home::new(), &server).run(&["--output", "text", "auth", "status"]);
        assert_eq!(run.code(), Some(0));
        assert!(
            run.stderr().contains(&format!(
                "warning: the token works, but the signed-in user is unknown: {message}"
            )),
            "{}",
            run.stderr()
        );
    }
}

#[test]
fn status_with_a_stored_token() {
    let server = Server::start(status_routes());
    let home = Home::new();
    let token_file = home.file("token", b"stored-token-abcd");
    Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "login",
            "--yes",
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .ok();
    let doc = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(doc["token_preview"], "abcd");
    assert_eq!(doc["token_source"], "config");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(
            request.header("authorization"),
            Some("Token stored-token-abcd")
        );
    }
}

#[test]
fn status_with_a_rejected_token_is_auth() {
    let server = Server::start(vec![route_of(
        &account::ACCOUNTS,
        [],
        Reply::json(401, r#"{"detail":"Invalid token."}"#),
    )]);
    let home = Home::new();
    let error = Hippius::against(&home, &server)
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert_eq!(
        error["message"],
        "cannot check the token: the API says `Invalid token.`"
    );
    assert_eq!(error["http_status"], 401);
    // `HIPPIUS_TOKEN` wins over a stored token, so a login cannot fix it.
    assert_eq!(
        error["hint"],
        "unset `HIPPIUS_TOKEN`, or set it to a valid console token"
    );
    // A stored token is fixed by storing a valid one.
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"stored-token-abcd\"\ntoken_origin = \"{}\"\n",
        server.url()
    ));
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert_eq!(
        error["hint"],
        "run `hippius auth login --token-file <path>` to store a valid token"
    );
}

#[test]
fn status_without_any_token_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .contains("hippius auth login")
    );
    assert!(server.requests().is_empty());
}

#[test]
fn status_dry_run_describes_the_request() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .run(&["auth", "status", "--dry-run"])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["requests"][0]["method"], "GET");
    assert_eq!(
        doc["requests"][0]["url"],
        format!("{}/api/accounts/", server.url())
    );
    // A real run reads the user too, so the dry run lists both reads.
    let urls: Vec<&str> = doc["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["url"].as_str().unwrap())
        .collect();
    let base = server.url();
    assert_eq!(
        urls,
        [
            format!("{base}/api/accounts/"),
            format!("{base}/api/users/me/")
        ]
    );
    assert!(server.requests().is_empty());
}

/// The warning of a logout that removed the profile's token without telling the server.
const KEPT_LOCAL_ONLY: &str = "the stored token was removed locally only; it stays valid on the \
    server until it is revoked or rotated at `https://console.hippius.com/dashboard/settings`";

fn logged_in(home: &Home) {
    let token_file = home.file("token", TOKEN.as_bytes());
    Hippius::without_api_url(home)
        .run(&[
            "auth",
            "login",
            "--token-file",
            token_file.to_str().expect("a UTF-8 temp path"),
        ])
        .ok();
}

#[test]
fn logout_on_a_pipe_needs_yes_and_keeps_the_token() {
    let home = Home::new();
    logged_in(&home);
    let error = Hippius::new(&home)
        .run(&["auth", "logout"])
        .fails(2, "confirmation_required");
    assert_eq!(error["hint"], "pass `--yes` to confirm");
    assert!(home.config_text().contains(TOKEN));
    let error = Hippius::new(&home)
        .run(&["auth", "logout", "--no-input"])
        .fails(2, "confirmation_required");
    assert_eq!(error["side_effects"], "none");
}

#[test]
fn logout_with_yes_removes_the_token_and_repeats_cleanly() {
    let server = Server::start(vec![route_of(
        &hippius::routes::auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, r#"{"revoked":true,"token_id":"tok_1"}"#),
    )]);
    let home = Home::new();
    let token_file = home.file("token", TOKEN.as_bytes());
    Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "login",
            "--yes",
            "--token-file",
            token_file.to_str().expect("a UTF-8 temp path"),
        ])
        .ok();
    let doc = Hippius::tokenless(&home, &server)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .ok();
    assert_eq!(
        doc,
        serde_json::json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": true,
            "extensions": [],
        })
    );
    assert!(!home.config_text().contains(TOKEN));
    assert_eq!(server.requests().len(), 1);
    assert_eq!(
        Hippius::tokenless(&home, &server)
            .run(&["auth", "logout", "--yes"])
            .ok(),
        serde_json::json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": false,
            "extensions": [],
        })
    );
    assert_eq!(server.requests().len(), 1);
    assert_eq!(
        Hippius::new(&Home::new())
            .run(&["auth", "logout", "--yes"])
            .ok(),
        serde_json::json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": false,
            "extensions": [],
        })
    );
}

/// A logout from a config file with another hard link warns that the other link still holds
/// the token: the rewrite replaced this name only. Text mode warns on stderr; JSON mode keeps
/// stderr empty and adds the same text to a `warnings` array in the document. The exit code
/// does not change. A file with one link gets no warning.
#[test]
fn logout_from_a_hard_linked_config_warns_that_the_other_link_keeps_the_token() {
    let home = Home::new();
    logged_in(&home);
    let other = home.path().join("dotfiles-config.toml");
    std::fs::hard_link(home.config(), &other).unwrap();
    let run = Hippius::new(&home).run(&[
        "--output",
        "text",
        "auth",
        "logout",
        "--local-only",
        "--yes",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!(
            "warning: {KEPT_LOCAL_ONLY}\nwarning: the config file `{}` had another hard link, \
             which still holds its old contents, tokens included; only this name was changed\n",
            home.config().display()
        )
    );
    assert!(!home.config_text().contains(TOKEN));
    assert!(std::fs::read_to_string(&other).unwrap().contains(TOKEN));
    // The link is split now, so a second write has nothing to warn about.
    logged_in(&home);
    let run = Hippius::new(&home).run(&[
        "--output",
        "text",
        "auth",
        "logout",
        "--local-only",
        "--yes",
    ]);
    assert_eq!(run.stderr(), format!("warning: {KEPT_LOCAL_ONLY}\n"));
    // JSON mode keeps stderr empty on success (tenet 3), and says it in the document.
    logged_in(&home);
    std::fs::remove_file(&other).unwrap();
    std::fs::hard_link(home.config(), &other).unwrap();
    let run = Hippius::new(&home).run(&["--json", "auth", "logout", "--local-only", "--yes"]);
    assert_eq!(run.code(), Some(0));
    assert_eq!(run.stderr(), "");
    assert_eq!(
        run.json(),
        serde_json::json!({
            "profile": "default",
            "token_stored": false,
            "server_revoked": false,
            "extensions": [],
            "warnings": [
                KEPT_LOCAL_ONLY.to_owned(),
                format!(
                    "the config file `{}` had another hard link, which still holds its old \
                     contents, tokens included; only this name was changed",
                    home.config().display()
                ),
            ],
        })
    );
    // With no other link, only the logout's own warning.
    logged_in(&home);
    let doc = Hippius::new(&home)
        .run(&["--json", "auth", "logout", "--local-only", "--yes"])
        .ok();
    assert_eq!(
        doc["warnings"],
        serde_json::json!([KEPT_LOCAL_ONLY]),
        "{doc}"
    );
}

/// A token stored from a file may be shared with CI or another machine, so a plain logout
/// removes it locally only and says it stays valid, sending nothing; `--revoke` revokes it
/// (hippius-cli#153).
#[test]
fn issue_153_logout_revokes_only_a_token_the_browser_sign_in_stored() {
    let server = Server::start(vec![route_of(
        &hippius::routes::auth::TOKEN_REVOKE_SELF,
        [],
        Reply::json(200, r#"{"revoked":true,"token_id":"tok_1"}"#),
    )]);
    let home = Home::new();
    let stored = format!(
        "[profiles.default]\ntoken = \"{TOKEN}\"\ntoken_origin = \"{}\"\n",
        server.url()
    );
    home.write_config(&stored);
    let refused = Hippius::tokenless(&home, &server)
        .run(&["auth", "logout"])
        .fails(2, "confirmation_required");
    assert_eq!(
        refused["message"],
        "this would remove the stored token from the profile `default`, and `--yes` was not \
         passed"
    );
    let run =
        Hippius::tokenless(&home, &server).run(&["--output", "text", "auth", "logout", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        "warning: the stored token has no `token_id`, so `hippius auth login --web` did not store \
         it; it may be in use elsewhere and was removed locally only; it stays valid on the \
         server until it is revoked or rotated at `https://console.hippius.com/dashboard/settings`\n"
    );
    assert!(server.requests().is_empty());
    assert!(!home.config_text().contains(TOKEN));

    home.write_config(&stored);
    let doc = Hippius::tokenless(&home, &server)
        .run(&["auth", "logout", "--revoke", "--yes"])
        .ok();
    assert_eq!(doc["server_revoked"], true);
    assert_eq!(server.requests().len(), 1);
    assert!(!home.config_text().contains(TOKEN));
}

/// A logout of the profile's token removes its account, project, and billing account
/// selections too, so the next token stored there acts in its own account; a profile with a
/// selection and no token is cleared as well, and `--extension` leaves them
/// (hippius-cli#179).
#[test]
fn issue_179_logout_clears_the_stored_account_selection() {
    let selected = format!(
        "account = \"{MEMBER}\"\nproject = \"proj_0a1b2c3d4e5f60718293\"\n\
         billing = \"bill_9f8e7d6c5b4a39281706\"\n"
    );
    let cleared = |home: &Home| {
        let text = home.config_text();
        for gone in [MEMBER, "proj_", "bill_", TOKEN] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
    };
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\ntoken = \"{TOKEN}\"\ntoken_origin = \"{}\"\n{selected}",
        no_server()
    ));
    Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--yes"])
        .ok();
    cleared(&home);

    home.write_config(&format!("[profiles.default]\n{selected}"));
    Hippius::new(&home).run(&["auth", "logout", "--yes"]).ok();
    cleared(&home);

    let slot = format!(
        "\n[profiles.default.extensions.drive]\ntoken = \"{TOKEN}\"\n\
         token_origin = \"https://api.hippius.com\"\n"
    );
    home.write_config(&format!("[profiles.default]\n{selected}{slot}"));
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
    assert!(text.contains(MEMBER) && !text.contains(TOKEN), "{text}");
}

#[test]
fn logout_dry_run_keeps_the_token() {
    let home = Home::new();
    logged_in(&home);
    let local_doc = Hippius::new(&home)
        .run(&["auth", "logout", "--local-only", "--dry-run"])
        .ok();
    assert_eq!(
        local_doc.to_string(),
        concat!(
            r#"{"dry_run":true,"action":"remove_token","#,
            r#""profile":"default","token_stored":false,"server_revoked":false,"extensions":[]}"#
        )
    );
    // A token from `--token-file` is not revoked unless `--revoke` asks for it.
    let default_doc = Hippius::new(&home)
        .run(&["auth", "logout", "--dry-run"])
        .ok();
    assert_eq!(default_doc, local_doc);
    let server_doc = Hippius::new(&home)
        .run(&["auth", "logout", "--revoke", "--dry-run"])
        .ok();
    assert_eq!(server_doc["dry_run"], true);
    assert_eq!(server_doc["confirmation"], true);
    assert_eq!(server_doc["requests"][0]["method"], "POST");
    assert_eq!(
        server_doc["requests"][0]["url"],
        "https://api.hippius.com/api/auth/tokens/revoke-self/"
    );
    assert_eq!(server_doc["requests"][0]["body"], serde_json::json!({}));
    assert!(home.config_text().contains(TOKEN));
}

#[test]
fn a_short_token_has_no_preview() {
    let server = Server::start(status_routes());
    let doc = Hippius::tokenless(&Home::new(), &server)
        .with_env_token(server.url(), "short")
        .run(&["auth", "status"])
        .ok();
    assert_eq!(doc["token_preview"], serde_json::Value::Null);
}

#[test]
fn a_stored_token_is_sent_only_to_the_origin_it_was_stored_for() {
    let api = Server::start(status_routes());
    let other = Server::start(status_routes());
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    let doc = Hippius::new(&home)
        .env("HIPPIUS_API_URL", &api.url().to_uppercase())
        .run(&[
            "auth",
            "login",
            "--yes",
            "--token-file",
            file.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(
        doc["token_origin"],
        api.url(),
        "printed as stored, normalized"
    );
    Hippius::tokenless(&home, &api)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(
        api.requests()[0].header("authorization"),
        Some(&*format!("Token {TOKEN}"))
    );
    // Another origin, by flag or by variable: the stored token is withheld, nothing is sent.
    for (hippius, args) in [
        (Hippius::tokenless(&home, &other), vec!["auth", "status"]),
        (
            Hippius::tokenless(&home, &api),
            vec!["--api-url", other.url(), "auth", "status"],
        ),
        // Neither is set, so the run targets the default origin: the hint cannot be to
        // remove them. The check refuses before anything is sent.
        (Hippius::without_api_url(&home), vec!["auth", "status"]),
    ] {
        let error = hippius.run(&args).fails(1, "auth");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("stored token is for")
        );
        // Whichever origin the run targets and wherever it came from, the flag wins.
        assert_eq!(
            error["hint"],
            format!(
                "pass `--api-url {}` to send the stored token to the origin it was stored for",
                api.url()
            )
        );
    }
    assert!(
        other.requests().is_empty(),
        "the token never reached the other origin"
    );
    // HIPPIUS_TOKEN goes to another origin only when HIPPIUS_TOKEN_ORIGIN names it.
    Hippius::tokenless(&home, &other)
        .with_env_token(other.url(), "tok_for_the_other_host_0123456789")
        .run(&["auth", "status"])
        .ok();
    assert_eq!(other.requests().len(), 2);
}

/// A command whose routes need no token, such as `hippius api`, refuses a withheld
/// `HIPPIUS_TOKEN` too, before anything is sent: the run asked for a token, and a request
/// without it would answer for no one. A dry run still works.
#[test]
fn a_withheld_token_variable_refuses_every_command_before_sending() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let body = home.file("body.json", b"{}");
    let hippius = || {
        Hippius::tokenless(&home, &server)
            .env("HIPPIUS_TOKEN", TOKEN)
            .env_remove("HIPPIUS_TOKEN_ORIGIN")
    };
    for args in [
        &["api", "GET", "/accounts/"][..],
        &[
            "api",
            "POST",
            "/ssh-keys/",
            "--body-file",
            body.to_str().unwrap(),
            "--yes",
        ],
        &["drive", "plans"],
    ] {
        let error = hippius().run(args).fails(1, "auth");
        let hint = error["hint"].as_str().unwrap();
        assert!(hint.contains("HIPPIUS_TOKEN_ORIGIN"), "{args:?}: {hint}");
    }
    hippius()
        .run(&["api", "GET", "/accounts/", "--dry-run"])
        .ok();
    assert!(server.requests().is_empty());
}

/// `HIPPIUS_TOKEN` is bound to the default origin, or to the one `HIPPIUS_TOKEN_ORIGIN`
/// names: `--api-url` or `HIPPIUS_API_URL` alone cannot send it elsewhere, nor can a
/// `HIPPIUS_TOKEN_ORIGIN` that names another origin, and the stored token does not stand in.
/// A spelling of the same origin (case, a trailing `/`) is that origin; the default port,
/// which the test server's port rules out here, is `client::tests`' case.
#[test]
fn the_token_variable_is_sent_only_to_the_origin_it_is_bound_to() {
    let other = Server::start(status_routes());
    let elsewhere = Server::start(vec![]);
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    // A stored token for this origin, which a withheld variable must not fall back to.
    Hippius::tokenless(&home, &other)
        .run(&[
            "auth",
            "login",
            "--yes",
            "--token-file",
            file.to_str().unwrap(),
        ])
        .ok();
    let variable = "tok_for_the_other_host_0123456789";
    let port = other.url().rsplit(':').next().unwrap().to_owned();
    for (bound, by_flag) in [
        (None, false),
        (None, true),
        (Some(elsewhere.url().to_owned()), false),
        (Some(format!("https://127.0.0.1:{port}")), false),
        (Some("https://api.hippius.com".to_owned()), true),
    ] {
        // The harness binds the variable to its dead origin; `None` is no binding at all.
        let mut hippius = Hippius::new(&home)
            .env("HIPPIUS_TOKEN", variable)
            .env_remove("HIPPIUS_TOKEN_ORIGIN");
        if let Some(bound) = &bound {
            hippius = hippius.env("HIPPIUS_TOKEN_ORIGIN", bound);
        }
        let args: Vec<&str> = if by_flag {
            vec!["--api-url", other.url(), "auth", "status"]
        } else {
            hippius = hippius.env("HIPPIUS_API_URL", other.url());
            vec!["auth", "status"]
        };
        let error = hippius.run(&args).fails(1, "auth");
        let expected_bound = bound.as_deref().unwrap_or("https://api.hippius.com");
        assert_eq!(
            error["message"],
            format!(
                "`HIPPIUS_TOKEN` is for `{expected_bound}`, and this command targets `{}`, so \
                 the token was not sent",
                other.url()
            ),
            "{bound:?}"
        );
        assert_eq!(
            error["hint"],
            "set `HIPPIUS_TOKEN_ORIGIN` to the origin `HIPPIUS_TOKEN` is meant for; it is sent \
             to no other"
        );
    }
    assert!(other.requests().is_empty(), "nothing was sent");
    assert!(elsewhere.requests().is_empty());
    // A value that is no origin is refused, naming the variable.
    let error = Hippius::tokenless(&home, &other)
        .with_env_token(other.url(), variable)
        .env("HIPPIUS_TOKEN_ORIGIN", "127.0.0.1")
        .run(&["auth", "status"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("`HIPPIUS_TOKEN_ORIGIN`"),
        "{error}"
    );
    // The same origin in another spelling is that origin.
    for spelling in [
        other.url().replace("http://", "HTTP://"),
        format!("{}/", other.url()),
    ] {
        Hippius::tokenless(&home, &other)
            .with_env_token(&spelling, variable)
            .run(&["auth", "status"])
            .ok();
    }
    for request in other.requests() {
        assert_eq!(
            request.header("authorization"),
            Some(&*format!("Token {variable}"))
        );
    }
    assert_eq!(other.requests().len(), 4);
}

#[test]
fn a_profile_stored_before_token_origins_holds_a_token_for_the_default_api() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let config = home.config();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        config.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(
        &config,
        format!("[profiles.default]\ntoken = \"{TOKEN}\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "status"])
        .fails(1, "auth");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("https://api.hippius.com"),
        "{error}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn the_token_is_checked_after_argv_reveal_and_dry_run_and_before_the_question() {
    let server = Server::start(vec![]);
    let no_token = |args: &[&str]| Hippius::tokenless(&Home::new(), &server).run(args);
    // A dry run needs no token: the document has no header values.
    let doc = no_token(&["s3", "tokens", "create", "--kind", "master", "--dry-run"]).ok();
    assert_eq!(draft(&doc)["method"], "POST");
    no_token(&[
        "hub",
        "subscription",
        "subscribe",
        "--plan",
        "3",
        "--pay-from",
        "card",
    ])
    .fails(2, "usage");
    no_token(&["s3", "tokens", "create", "--kind", "master"]).fails(2, "reveal_required");
    // Then the token, before the confirmation: neither --yes nor its absence matters.
    for args in [
        &["s3", "tokens", "create", "--kind", "master", "--reveal"][..],
        &["compute", "vms", "delete", "vm-1"],
        &["hub", "subscription", "subscribe", "--plan", "3"],
        &["hub", "subscription", "subscribe", "--plan", "3", "--yes"],
        &["compute", "vms", "list"],
    ] {
        no_token(args).fails(1, "auth");
    }
    // A membership the route cannot use is refused first, for a read and a write alike,
    // as under --dry-run.
    for args in [
        &["drive", "subscription", "get"][..],
        &["drive", "subscription", "cancel"],
        &["drive", "subscription", "cancel", "--dry-run"],
    ] {
        Hippius::tokenless(&Home::new(), &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(args)
            .fails(2, "account_scope_unsupported");
    }
    assert!(server.requests().is_empty());
}

/// The 32-byte public key of the SS58 address `ss58`: base58 of the prefix byte 42, the key,
/// and a two-byte checksum.
fn ss58_public_key(ss58: &str) -> [u8; 32] {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new();
    for c in ss58.bytes() {
        let mut carry = ALPHABET
            .iter()
            .position(|&a| a == c)
            .expect("an SS58 address is base58");
        for byte in bytes.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = u8::try_from(carry & 0xff).expect("masked to a byte");
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, u8::try_from(carry & 0xff).expect("masked to a byte"));
            carry >>= 8;
        }
    }
    assert_eq!(
        bytes.len(),
        35,
        "prefix 42, a 32-byte key, a 2-byte checksum"
    );
    assert_eq!(bytes[0], 42);
    bytes[1..33].try_into().expect("32 bytes")
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").expect("a signature starts with 0x");
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hex digits"))
        .collect()
}

/// Asserts that `signature` is the raw-bytes sr25519 signature of `message` by the key of the
/// SS58 address `ss58`, in the `substrate` signing context the API verifies.
pub(crate) fn assert_sr25519_signed(ss58: &str, message: &str, signature: &str) {
    let public = schnorrkel::PublicKey::from_bytes(&ss58_public_key(ss58))
        .expect("an SS58 address holds a public key");
    let signature = schnorrkel::Signature::from_bytes(&unhex(signature))
        .expect("`hippius` sends a 64-byte sr25519 signature");
    assert!(
        public
            .verify_simple(b"substrate", message.as_bytes(), &signature)
            .is_ok(),
        "the sr25519 signature is not one of {message:?} by {ss58}"
    );
}

/// Asserts that `signature` (`r || s || v`) is the EIP-191 signature of `message` by the
/// Ethereum address `address`, recovered with libsecp256k1.
fn assert_eip191_signed(address: &str, message: &str, signature: &str) {
    use sha3::Digest as _;

    let bytes = unhex(signature);
    assert_eq!(bytes.len(), 65, "r, s and v");
    let recid =
        secp256k1::ecdsa::RecoveryId::try_from(i32::from(bytes[64]) - 27).expect("`v` is 27 or 28");
    let signature = secp256k1::ecdsa::RecoverableSignature::from_compact(&bytes[..64], recid)
        .expect("`r` and `s` are scalars");
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{message}", message.len());
    let digest: [u8; 32] = sha3::Keccak256::digest(prefixed.as_bytes()).into();
    let public = secp256k1::Secp256k1::new()
        .recover_ecdsa(secp256k1::Message::from_digest(digest), &signature)
        .expect("a valid signature recovers a key")
        .serialize_uncompressed();
    let hashed: [u8; 32] = sha3::Keccak256::digest(&public[1..]).into();
    let recovered = hashed[12..]
        .iter()
        .fold(String::new(), |hex, b| hex + &format!("{b:02x}"));
    assert_eq!(format!("0x{recovered}"), address.to_ascii_lowercase());
}

#[test]
fn wallet_login_generates_0600_phrase_signs_sr25519_challenge_and_never_leaks_secrets() {
    use std::os::unix::fs::PermissionsExt as _;

    use serde_json::json;

    let nonce = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b";
    let issued_tok = "hipc_wallet_tok_secret_998877665544";
    let msg = format!("Please sign this message to verify your ownership: {nonce}");
    let ch_body = json!({"challenge": nonce, "message": msg, "expires_in": 300}).to_string();
    let vf_body =
        json!({"token": issued_tok, "user_id": 7279, "username": "user_wallet", "is_new": true})
            .to_string();
    let server = Server::start(vec![
        route("POST", "/api/auth/mnemonic/", Reply::json(200, &ch_body)),
        route("POST", "/api/auth/verify/", Reply::json(200, &vf_body)),
    ]);
    let home = Home::new();
    let wallet_path = home.path().join(".config/hippius/wallet.key");
    let token_out = home.path().join("issued.token");
    let (wallet_str, token_str) = (wallet_path.to_str().unwrap(), token_out.to_str().unwrap());

    let dry = Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "wallet",
            "--generate",
            "--phrase-file",
            wallet_str,
            "--token-file",
            token_str,
            "--dry-run",
        ])
        .ok();
    assert_eq!(dry["generated"], true);
    assert_eq!(dry["token_file"], token_str);
    assert!(!wallet_path.exists() && !token_out.exists());

    let run = Hippius::tokenless(&home, &server).run(&[
        "--output",
        "text",
        "auth",
        "wallet",
        "--generate",
        "--phrase-file",
        wallet_str,
        "--token-file",
        token_str,
        "--yes",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stderr().contains("billing free-tier"));
    let saved_phrase = std::fs::read_to_string(&wallet_path).unwrap();
    assert_eq!(saved_phrase.split_whitespace().count(), 12);
    for p in [&wallet_path, &token_out] {
        assert_eq!(
            std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(std::fs::read_to_string(&token_out).unwrap(), issued_tok);
    let combined = format!("{}\n{}", run.stdout(), run.stderr());
    assert!(!combined.contains(issued_tok) && !combined.contains(saved_phrase.trim()));

    let reqs = server.requests();
    let derived =
        hippius::WalletKey::from_phrase(&saved_phrase, &hippius::Source::Default).unwrap();
    assert_eq!(reqs[0].json()["address"], derived.evm_address());
    assert_eq!(reqs[0].json()["substrate_address"], derived.ss58_address());
    assert_eq!(reqs[1].json()["address"], derived.evm_address());
    assert_eq!(reqs[1].json()["challenge"], nonce);
    let sent = reqs[1].json();
    assert_eip191_signed(
        derived.evm_address(),
        &msg,
        sent["signature"].as_str().unwrap(),
    );
    assert_sr25519_signed(
        derived.ss58_address(),
        &msg,
        sent["substrate_signature"].as_str().unwrap(),
    );

    Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "wallet",
            "--generate",
            "--phrase-file",
            "-",
            "--yes",
        ])
        .fails(2, "usage");
    Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "wallet",
            "--generate",
            "--force",
            "--phrase-file",
            wallet_str,
        ])
        .fails(2, "usage");
}

/// A challenge of another site is not signed: an API at another origin, here this machine,
/// cannot relay the console's sign-in and get it signed.
#[test]
fn wallet_login_refuses_a_challenge_of_another_site() {
    use serde_json::json;

    let phrase_text = crate::common::SEED_PHRASES[0];
    let key = hippius::WalletKey::from_phrase(phrase_text, &hippius::Source::Default).unwrap();
    let nonce = "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e";
    let message = format!(
        "console.hippius.com wants you to sign in with your Ethereum account:\n{}\n\n\
         Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.\n\n\
         URI: https://console.hippius.com\nVersion: 1\nChain ID: 1\nNonce: {nonce}\n\
         Issued At: 2026-12-15T12:00:00Z",
        key.evm_address()
    );
    let challenge = json!({"challenge": nonce, "message": message}).to_string();
    let server = Server::start(vec![route(
        "POST",
        "/api/auth/mnemonic/",
        Reply::json(200, &challenge),
    )]);
    let home = Home::new();
    let phrase_file = home.file("wallet.key", format!("{phrase_text}\n").as_bytes());
    let err = Hippius::tokenless(&home, &server)
        .run(&[
            "auth",
            "wallet",
            "--phrase-file",
            phrase_file.to_str().unwrap(),
            "--yes",
        ])
        .fails(1, "internal");
    let text = err["message"].as_str().unwrap();
    assert!(
        text.contains("is for a site that is not this API's"),
        "{err}"
    );
    assert!(text.contains("signed nothing"), "{err}");
    assert!(
        err["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("hippius auth login --web")),
        "{err}"
    );
    assert_eq!(err["side_effects"], "none");
    assert_eq!(server.only_request().path(), "/api/auth/mnemonic/");
}

#[test]
fn wallet_login_overwrite_confirmation_token_redaction_and_side_effects() {
    use serde_json::json;

    // 1. Default origin + fresh profile + existing non-empty `--phrase-file` requires `--yes`
    // (confirm_phrase_overwrite) without sending any network request or touching the file.
    let fresh_home = Home::new();
    let seed0 = crate::common::SEED_PHRASES[0];
    let existing = fresh_home.file("keep.key", format!("{seed0}\n").as_bytes());
    let existing_str = existing.to_str().unwrap();
    let gen_args = [
        "auth",
        "wallet",
        "--generate",
        "--phrase-file",
        existing_str,
    ];
    let confirm_err = Hippius::without_api_url(&fresh_home)
        .run(&gen_args)
        .fails(2, "confirmation_required");
    assert!(
        confirm_err["message"]
            .as_str()
            .unwrap()
            .contains("overwrite the existing wallet phrase")
    );
    assert_eq!(confirm_err["side_effects"], "none");
    assert_eq!(std::fs::read_to_string(&existing).unwrap().trim(), seed0);

    // 2. With `--yes`, `--generate` overwrites `--phrase-file` and immediately marks written.
    let fail_srv = Server::start(vec![route(
        "POST",
        "/api/auth/mnemonic/",
        Reply::json(503, r#"{"detail":"temporarily unavailable"}"#),
    )]);
    let gen_yes = [
        "auth",
        "wallet",
        "--generate",
        "--phrase-file",
        existing_str,
        "--yes",
    ];
    let partial_err = Hippius::tokenless(&fresh_home, &fail_srv)
        .run(&gen_yes)
        .fails(1, "unavailable");
    assert_eq!(partial_err["side_effects"], "partial");
    assert_eq!(partial_err["retryable"], false);
    let overwritten = std::fs::read_to_string(&existing).unwrap();
    assert_ne!(overwritten.trim(), seed0);
    assert_eq!(overwritten.split_whitespace().count(), 12);

    // 3. Verify response refusals & errors never leak `"token"` in stderr or `error.details`.
    let nonce = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let msg = format!("Please sign this message to verify your ownership: {nonce}");
    let ch = Reply::json(
        200,
        &json!({"challenge": nonce, "message": msg}).to_string(),
    );
    let leak_srv = Server::start(vec![
        route_each(
            "POST",
            "/api/auth/mnemonic/",
            vec![ch.clone(), ch.clone(), ch.clone(), ch],
        ),
        route_each(
            "POST",
            "/api/auth/verify/",
            vec![
                Reply::json(
                    200,
                    r#"{"token":"secret-tok-123","substrate_address":"5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8"}"#,
                ),
                Reply::json(200, r#"{"token":"secret tok 456"}"#),
                Reply::json(200, r#"{"token":""}"#),
                Reply::json(
                    401,
                    r#"{"detail":"secret-err-tok-789","token":"secret-err-tok-789","items":[{"token":"nested-tok-321"}]}"#,
                ),
            ],
        ),
    ]);
    for expected_code in ["internal", "internal", "internal", "auth"] {
        let run = Hippius::tokenless(&fresh_home, &leak_srv).run(&[
            "auth",
            "wallet",
            "--phrase-file",
            existing_str,
            "--yes",
        ]);
        let err = run.fails(1, expected_code);
        for leaked in [
            "secret-tok-123",
            "secret tok 456",
            "secret-err-tok-789",
            "nested-tok-321",
        ] {
            assert!(!run.stderr().contains(leaked), "{}", run.stderr());
            assert!(!err.to_string().contains(leaked), "{err}");
        }
        assert!(err["details"].get("token").is_none(), "{err}");
        if expected_code == "internal" {
            assert_eq!(err["side_effects"], "partial");
        } else {
            assert_eq!(err["side_effects"], "none");
        }
    }
}

/// Runs `hippius auth wallet` against the four faulty answers `server` queues next (no
/// challenge, another Substrate address, no token, a malformed token), and checks that each is
/// refused with its own message and side effects and leaves the stored token as it was.
fn assert_wallet_refusals_store_nothing(home: &Home, server: &Server, phrase_str: &str) {
    let stored = home.config_text();
    assert!(stored.contains("tok_wallet_second_887766"), "{stored}");
    for (why, side_effects) in [
        ("cannot request a wallet sign-in challenge", "none"),
        ("the API verified a different Substrate address", "partial"),
        ("cannot verify the wallet sign-in signature", "partial"),
        ("the API returned a malformed token", "partial"),
    ] {
        let err = Hippius::tokenless(home, server)
            .run(&["auth", "wallet", "--phrase-file", phrase_str, "--yes"])
            .fails(1, "internal");
        assert!(
            err["message"]
                .as_str()
                .expect("an error has a message")
                .contains(why),
            "{err}"
        );
        assert_eq!(err["side_effects"], side_effects, "{err}");
        // A refused answer stores nothing: the profile keeps the token it had.
        assert_eq!(home.config_text(), stored, "{why}");
    }
}

#[test]
fn wallet_login_covers_existing_file_stdin_env_warning_and_server_error_branches() {
    use serde_json::json;

    let nonce = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let phrase_text = crate::common::SEED_PHRASES[0];
    let key = hippius::WalletKey::from_phrase(phrase_text, &hippius::Source::Default).unwrap();
    let evm = key.evm_address().to_owned();
    let ss58 = key.ss58_address().to_owned();
    let ch_reply = || {
        let msg = format!("Please sign this message to verify your ownership: {nonce}");
        Reply::json(
            200,
            &json!({"challenge": nonce, "message": msg}).to_string(),
        )
    };
    let ok_verify = json!({
        "token": "tok_wallet_second_887766",
        "user_id": 88,
        "username": "user_stdin",
        "substrate_address": ss58,
        "is_new": false,
    })
    .to_string();
    let wrong_ss58 = json!({
        "token": "tok_ok",
        "substrate_address": "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8",
    })
    .to_string();

    let server = Server::start(vec![
        route_each(
            "POST",
            "/api/auth/mnemonic/",
            vec![
                ch_reply(),
                Reply::json(200, "{}"),
                ch_reply(),
                ch_reply(),
                ch_reply(),
                ch_reply(),
            ],
        ),
        route_each(
            "POST",
            "/api/auth/verify/",
            vec![
                Reply::json(200, &ok_verify),
                Reply::json(200, &wrong_ss58),
                Reply::json(200, "{}"),
                Reply::json(200, r#"{"token":"bad token"}"#),
                Reply::json(200, r#"{"token":"tok_race_ok"}"#),
            ],
        ),
    ]);

    let home = Home::new();
    let phrase_file = home.file("existing.key", format!("{phrase_text}\n").as_bytes());
    let phrase_str = phrase_file.to_str().unwrap();

    let dry_stdin = Hippius::against(&home, &server)
        .stdin(phrase_text.as_bytes())
        .run(&["auth", "wallet", "--phrase-file", "-", "--dry-run"])
        .ok();
    assert_eq!(dry_stdin["phrase_file"], serde_json::Value::Null);
    Hippius::tokenless(&home, &server)
        .run(&["auth", "wallet", "--phrase-file", phrase_str])
        .fails(2, "confirmation_required");

    let doc = Hippius::against(&home, &server)
        .with_env_token(server.url(), "env_override_tok_123")
        .stdin(phrase_text.as_bytes())
        .run(&["auth", "wallet", "--phrase-file", "-", "--yes"])
        .ok();
    assert_eq!(doc["evm_address"], evm);
    assert_eq!(doc["ss58_address"], ss58);
    assert_eq!(doc["stored"], true);

    assert_wallet_refusals_store_nothing(&home, &server, phrase_str);

    // Root writes into a directory whose mode forbids it, so the case needs another user.
    if !rustix::process::geteuid().is_root() {
        use std::os::unix::fs::PermissionsExt as _;
        let ro_dir = home.path().join("ro_tok_dir");
        std::fs::create_dir(&ro_dir).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let ro_tok = ro_dir.join("out.tok");
        let err = Hippius::tokenless(&home, &server)
            .run(&[
                "auth",
                "wallet",
                "--phrase-file",
                phrase_str,
                "--token-file",
                ro_tok.to_str().unwrap(),
                "--yes",
            ])
            .fails(1, "internal");
        assert_eq!(err["side_effects"], "partial");
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn a_token_stored_for_another_origin_still_allows_a_dry_run() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    Hippius::without_api_url(&home)
        .run(&[
            "auth",
            "login",
            "--token-file",
            file.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    let hippius = || Hippius::tokenless(&home, &server);
    hippius()
        .run(&["compute", "vms", "delete", "vm-1", "--dry-run"])
        .ok();
    let error = hippius()
        .run(&["compute", "vms", "delete", "vm-1"])
        .fails(1, "auth");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("https://api.hippius.com"),
        "{error}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn login_refuses_a_token_with_a_line_break_inside_and_writes_nothing() {
    let home = Home::new();
    let file = home.file("token", b"tok_aaaaaaaaaaaa\ntok_bbbbbbbbbbbb\n");
    Hippius::new(&home)
        .run(&["auth", "login", "--token-file", file.to_str().unwrap()])
        .fails(2, "usage");
    assert!(!home.config().exists());
    Hippius::new(&home)
        .env("HIPPIUS_TOKEN", "tok_a\ntok_b")
        .run(&["auth", "status"])
        .fails(2, "usage");
}

#[test]
fn login_repairs_a_profile_whose_stored_token_is_broken() {
    let home = Home::new();
    home.write_config(
        "[profiles.default]\ntoken = \"tok_a\\ntok_b\"\ntoken_origin = \"not a url\"\n",
    );
    let file = home.file("token", TOKEN.as_bytes());
    let args = ["auth", "login", "--token-file", file.to_str().unwrap()];
    // The broken token is still another token, so the replacement is confirmed.
    Hippius::without_api_url(&home)
        .run(&args)
        .fails(2, "confirmation_required");
    let doc = Hippius::without_api_url(&home)
        .run(&[&args[..], &["--yes"]].concat())
        .ok();
    assert_eq!(doc["token_origin"], "https://api.hippius.com");
    assert!(home.config_text().contains(TOKEN));
}

#[test]
fn a_legacy_profile_with_its_own_api_url_keeps_its_token_there() {
    let server = Server::start(status_routes());
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\napi_url = \"{}\"\ntoken = \"{TOKEN}\"\n",
        server.url()
    ));
    Hippius::without_api_url(&home)
        .run(&["auth", "status"])
        .ok();
    assert_eq!(
        server.requests()[0].header("authorization"),
        Some(&*format!("Token {TOKEN}"))
    );
}

#[test]
fn public_routes_and_hippius_api_go_to_another_origin_without_the_stored_token() {
    let home_api = Server::start(vec![]);
    let other = Server::start(vec![
        route("GET", "/api/x/", Reply::json(200, "{}")),
        route("GET", "/api/drive/plans/", Reply::json(200, "[]")),
    ]);
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    Hippius::tokenless(&home, &home_api)
        .run(&[
            "auth",
            "login",
            "--yes",
            "--token-file",
            file.to_str().unwrap(),
        ])
        .ok();
    for args in [
        vec!["--api-url", other.url(), "api", "--reveal", "GET", "/x/"],
        vec!["--api-url", other.url(), "drive", "plans"],
    ] {
        let run = Hippius::new(&home).run(&args);
        assert_eq!(run.code(), Some(0), "{args:?}: {}", run.stderr());
    }
    assert_eq!(other.requests().len(), 2);
    for request in other.requests() {
        assert_eq!(request.header("authorization"), None, "{}", request.target);
    }
}

#[test]
fn login_for_an_origin_other_than_the_default_needs_yes_and_names_its_source() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = home.file("token", TOKEN.as_bytes());
    let error = Hippius::tokenless(&home, &server)
        .run(&["auth", "login", "--token-file", file.to_str().unwrap()])
        .fails(2, "confirmation_required");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("named by `HIPPIUS_API_URL`"),
        "{error}"
    );
    let error = Hippius::new(&home)
        .run(&[
            "--api-url",
            server.url(),
            "auth",
            "login",
            "--token-file",
            file.to_str().unwrap(),
        ])
        .fails(2, "confirmation_required");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("named by `--api-url`"),
        "{error}"
    );
    assert!(!home.config().exists(), "nothing was stored");
    // The default origin needs no confirmation.
    Hippius::without_api_url(&home)
        .run(&["auth", "login", "--token-file", file.to_str().unwrap()])
        .ok();
}

#[test]
fn login_names_a_profile_api_url_as_the_source() {
    let home = Home::new();
    home.write_config(&format!(
        "[profiles.default]\napi_url = \"{}\"\n",
        no_server()
    ));
    let file = home.file("token", TOKEN.as_bytes());
    let error = Hippius::without_api_url(&home)
        .run(&["auth", "login", "--token-file", file.to_str().unwrap()])
        .fails(2, "confirmation_required");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("the `api_url` of the profile `default`"),
        "{error}"
    );
}

/// A word of token length that a command refuses as an unknown argument, value, or command
/// is not repeated by any command, not only by `hippius auth`, and the hint names the
/// command's help.
#[test]
fn a_token_shaped_word_is_never_repeated_by_any_usage_error() {
    let pasted = "tok_pasted_in_the_wrong_place_0123456789";
    for args in [
        &["completions", pasted][..],
        &["compute", "vms", "list", pasted],
        &["compute", "vms", "lisst-pasted-somewhere-wrong"],
    ] {
        let run = Hippius::new(&Home::new()).run(args);
        let error = run.fails(2, "usage");
        assert!(
            !run.stderr().contains("pasted"),
            "{args:?}: {}",
            run.stderr()
        );
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("so the word given is not repeated here"),
            "{args:?}: {error}"
        );
        assert!(
            error["hint"].as_str().unwrap().ends_with(" --help`"),
            "{args:?}: {error}"
        );
    }
    // A value its check refuses keeps the check's reason, without the value.
    let line = format!("{pasted}\n");
    for (args, message) in [
        (
            &["support", "tickets", "get", pasted][..],
            "invalid value for `<TICKET_ID>`: ",
        ),
        (
            &["cdn", "zones", "create", "--name", &line],
            "invalid value for `--name <NAME>`: ",
        ),
    ] {
        let run = Hippius::new(&Home::new()).run(args);
        let error = run.fails(2, "usage");
        assert!(
            !run.stderr().contains("pasted"),
            "{args:?}: {}",
            run.stderr()
        );
        assert!(
            error["message"].as_str().unwrap().starts_with(message),
            "{args:?}: {error}"
        );
    }
    // A short word is still quoted, so a typo is easy to see.
    let error = Hippius::new(&Home::new())
        .run(&["completions", "lots"])
        .fails(2, "usage");
    assert!(
        error["message"].as_str().unwrap().contains("`lots`"),
        "{error}"
    );
}

/// A token passed where a path or no argument belongs is refused without being repeated: a
/// stray word after `auth login`, a known token anywhere on a command line, parsed or not, and
/// a secret-file flag whose path names no file.
#[test]
fn a_token_in_the_wrong_place_is_never_repeated() {
    let home = Home::new();
    let pasted = "tok_pasted_in_the_wrong_place_0123456789";
    let stored = "tok_stored_0123456789abcdef";
    home.write_config(&format!("[profiles.default]\ntoken = \"{stored}\"\n"));
    let cases: [(Vec<&str>, &str); 10] = [
        (
            vec!["auth", pasted],
            "`hippius auth` takes no such argument or value, so the word given is not repeated here",
        ),
        (
            vec!["auth", "status", pasted],
            "`hippius auth status` takes no such argument or value, so the word given is not repeated here",
        ),
        (
            vec!["auth", "login", pasted],
            "`hippius auth login` takes no such argument or value, so the word given is not repeated here",
        ),
        (
            vec!["--output", "text", "auth", "login", "--yes", pasted],
            "`hippius auth login` takes no such argument or value, so the word given is not repeated here",
        ),
        (
            vec!["version", stored],
            "the command line holds an API token, so it is not repeated here",
        ),
        (
            vec!["compute", "vms", "get", "--bogus", stored],
            "the command line holds an API token, so it is not repeated here",
        ),
        // Values clap takes, which a later check or message would quote.
        (
            vec![
                "s3",
                "configure",
                "--access-key-id",
                stored,
                "--secret-key-file",
                "-",
                "--dry-run",
            ],
            "the command line holds an API token, so it is not repeated here",
        ),
        (
            vec!["--profile", stored, "auth", "status"],
            "the command line holds an API token, so it is not repeated here",
        ),
        (
            vec!["auth", "login", "--token-file", pasted, "--yes"],
            "cannot read the token from the file `--token-file` names: it does not exist; the \
             path is not repeated here",
        ),
        (
            vec![
                "s3",
                "configure",
                "--access-key-id",
                "hip_A",
                "--secret-key-file",
                pasted,
                "--yes",
            ],
            "cannot read the secret key from the file `--secret-key-file` names",
        ),
    ];
    for (args, says) in cases {
        let run = Hippius::new(&home).run(&args);
        assert_eq!(run.code(), Some(2), "{args:?}: {}", run.stderr());
        let out = format!("{}{}", run.stdout(), run.stderr());
        assert!(out.contains(says), "{args:?}: {out}");
        // Each token, and the start of each, which a cut-off quote would still show.
        for leaked in [pasted, stored, "tok_pasted", "tok_stored", "0123456789"] {
            assert!(!out.contains(leaked), "{args:?}: {leaked} in {out}");
        }
    }
    // A flag clap does not know is still quoted, as is a word after another command.
    let run = Hippius::new(&home).run(&["auth", "login", "--tokn-file", "x"]);
    assert!(run.stderr().contains("`--tokn-file`"), "{}", run.stderr());
    let run = Hippius::new(&home).run(&["version", "extra"]);
    assert!(run.stderr().contains("`extra`"), "{}", run.stderr());
}
