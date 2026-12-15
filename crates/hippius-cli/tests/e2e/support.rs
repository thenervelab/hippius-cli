//! `hippius support tickets`: list and get, create with `--yes`, reply without it, list a
//! ticket's messages, and close one with `--yes`. The message comes from `--body-file`, and a
//! blank one is refused before anything is sent. The ticket routes act as the signed-in user,
//! so no selector header is sent.

use hippius::routes::support;
use serde_json::{Value, json};

use crate::common::{
    BILLING, Hippius, Home, MEMBER, PROJECT, Reply, Route, Server, TOKEN, draft, route, route_of,
};

/// One ticket, in the shape of swagger's `TicketDetail`.
const TICKET: &str = concat!(
    r#"{"id":7,"subject":"VM will not boot","status":"open","priority":"normal","#,
    r#""category":"","resource_type":"","resource_id":"","created_by":3,"#,
    r#""creator_info":"me@example.com","assigned_to":null,"#,
    r#""created_at":"2026-10-29T10:00:00Z","updated_at":"2026-10-29T10:00:00Z","#,
    r#""closed_at":null,"messages":[]}"#
);

/// One message, in the shape of swagger's `TicketMessage`.
const MESSAGE: &str = concat!(
    r#"{"id":3,"author":3,"author_is_staff":false,"author_is_requester":true,"#,
    r#""author_display":"me","message_type":"public","body":"still down","#,
    r#""created_at":"2026-10-29T11:00:00Z","attachments":[],"seq":2,"#,
    r#""author_kind":"customer","client_msg_id":""}"#
);

/// The first DRF page of the ticket list, with a link to the second.
const PAGE_ONE: &str = concat!(
    r#"{"count":2,"next":"{base}/api/support/tickets/?page=2&page_size=1","#,
    r#""previous":null,"results":[{"id":7,"subject":"VM will not boot"}]}"#
);

/// The last page.
const PAGE_TWO: &str =
    r#"{"count":2,"next":null,"previous":null,"results":[{"id":6,"subject":"Refund"}]}"#;

/// The message every write sends, with the line break the file ends in.
const TEXT: &str = "the VM `vm_1` stays in `starting`\n";

/// The limit on a message file, in bytes: 1 MiB, arbitrary.
const LIMIT: usize = 1024 * 1024;

fn ticket_route(reply: Reply) -> Route {
    route_of(&support::TICKET_CREATE, [], reply)
}

fn message_route(reply: Reply) -> Route {
    route_of(&support::MESSAGE_CREATE, [&7], reply)
}

/// The path of a private file in `home` that holds `text`.
fn body_file(home: &Home, text: &str) -> String {
    let path = home.file("message.txt", text.as_bytes());
    path.to_str().expect("a temporary path is UTF-8").to_owned()
}

#[test]
fn list_prints_one_page_with_its_token_and_sends_the_status_only_when_given() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/support/tickets/?status=open&page_size=1",
            Reply::json(200, PAGE_ONE),
        ),
        route(
            "GET",
            "/api/support/tickets/?page_size=100",
            Reply::json(200, PAGE_TWO),
        ),
    ]);
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .run(&[
            "support", "tickets", "list", "--status", "open", "--limit", "1",
        ])
        .ok();
    assert_eq!(
        doc,
        json!({
            "count": 2,
            "items": [{"id": 7, "subject": "VM will not boot"}],
            "next_page_token": "2",
        })
    );
    let doc = Hippius::against(&home, &server)
        .run(&["support", "tickets", "list"])
        .ok();
    assert_eq!(doc["items"][0]["id"], 6);
    assert_eq!(doc["next_page_token"], Value::Null);
}

#[test]
fn list_all_follows_every_page_and_a_bare_array_is_one_page() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/support/tickets/?page_size=1",
            Reply::json(200, PAGE_ONE),
        ),
        route(
            "GET",
            "/api/support/tickets/?page_size=1&page=2",
            Reply::json(200, PAGE_TWO),
        ),
    ]);
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .run(&["support", "tickets", "list", "--limit", "1", "--all"])
        .ok();
    assert_eq!(
        doc,
        json!([{"id": 7, "subject": "VM will not boot"}, {"id": 6, "subject": "Refund"}])
    );

    // Swagger documents the answer as a bare array.
    let bare = Server::start(vec![route_of(
        &support::TICKETS,
        [],
        Reply::json(200, r#"[{"id":7}]"#),
    )]);
    let doc = Hippius::against(&home, &bare)
        .run(&["support", "tickets", "list"])
        .ok();
    assert_eq!(doc, json!({"items": [{"id": 7}], "next_page_token": null}));
}

/// Each value of `--status` and `--priority` is sent as swagger spells it.
#[test]
fn every_status_and_priority_is_sent_as_swagger_spells_it() {
    let home = Home::new();
    let file = body_file(&home, TEXT);
    for status in ["open", "pending", "resolved", "closed"] {
        let doc = Hippius::new(&home)
            .run(&[
                "--dry-run",
                "support",
                "tickets",
                "list",
                "--status",
                status,
            ])
            .ok();
        let url = draft(&doc)["url"].as_str().unwrap();
        assert!(
            url.ends_with(&format!(
                "/api/support/tickets/?status={status}&page_size=100"
            )),
            "{url}"
        );
    }
    for priority in ["low", "normal", "high", "urgent"] {
        let doc = Hippius::new(&home)
            .run(&[
                "--dry-run",
                "support",
                "tickets",
                "create",
                "--subject",
                "Refund",
                "--priority",
                priority,
                "--body-file",
                &file,
            ])
            .ok();
        assert_eq!(draft(&doc)["body"]["priority"], priority);
    }
}

#[test]
fn list_refuses_a_status_and_a_page_token_the_api_does_not_have() {
    let home = Home::new();
    for args in [
        ["support", "tickets", "list", "--status", "waiting"],
        ["support", "tickets", "list", "--page-token", "x"],
    ] {
        Hippius::new(&home).run(&args).fails(2, "usage");
    }
}

/// The URL a dry run of `hippius support tickets list` with `flags` would read.
fn list_url(home: &Home, flags: &[&str]) -> String {
    let args = [&["--dry-run", "support", "tickets", "list"], flags].concat();
    let doc = Hippius::new(home).run(&args).ok();
    let url = draft(&doc)["url"]
        .as_str()
        .expect("a dry run shows the URL");
    let (_, query) = url
        .split_once("/api/support/tickets/")
        .expect("the list route");
    query.to_owned()
}

/// Each filter goes in the query only when its flag is given, under the name and with the
/// values swagger's `support_tickets_list` spells, percent-encoded, before the page size.
#[test]
fn list_sends_each_filter_only_when_given_as_swagger_spells_it() {
    let home = Home::new();
    assert_eq!(list_url(&home, &[]), "?page_size=100");
    let cases: &[(&[&str], &str)] = &[
        (&["--search", "invoice"], "search=invoice"),
        (
            &["--search", "a b&c#d=e+f/g?h%i é"],
            "search=a%20b%26c%23d%3De%2Bf%2Fg%3Fh%25i%20%C3%A9",
        ),
        (&["--search", " padded "], "search=%20padded%20"),
        (&["--category", "general"], "category=general"),
        (
            &["--category", "my words&more"],
            "category=my%20words%26more",
        ),
        (&["--needs-reply"], "needs_reply=true"),
    ];
    for (flags, query) in cases {
        assert_eq!(
            list_url(&home, flags),
            format!("?{query}&page_size=100"),
            "{flags:?}"
        );
    }
    for priority in ["low", "normal", "high", "urgent"] {
        assert_eq!(
            list_url(&home, &["--priority", priority]),
            format!("?priority={priority}&page_size=100")
        );
    }
    for field in ["needs_reply", "priority", "status"] {
        for sort in [field.to_owned(), format!("-{field}")] {
            let expected = format!("?ordering={sort}&page_size=100");
            assert_eq!(list_url(&home, &["--sort", &sort]), expected);
            assert_eq!(list_url(&home, &[&format!("--sort={sort}")]), expected);
        }
    }
}

/// Every filter at once, with `--status`, is kept on each page `--all` reads and on the page
/// `--page-token` names.
#[test]
fn list_keeps_every_filter_on_each_page() {
    let filters = "status=open&search=vm%20down&priority=urgent&category=general\
                   &needs_reply=true&ordering=-priority";
    let server = Server::start(vec![
        route(
            "GET",
            &format!("/api/support/tickets/?{filters}&page_size=1"),
            Reply::json(200, PAGE_ONE),
        ),
        route(
            "GET",
            &format!("/api/support/tickets/?{filters}&page_size=1&page=2"),
            Reply::json(200, PAGE_TWO),
        ),
    ]);
    let home = Home::new();
    let flags = [
        "support",
        "tickets",
        "list",
        "--status",
        "open",
        "--search",
        "vm down",
        "--priority",
        "urgent",
        "--category",
        "general",
        "--needs-reply",
        "--sort",
        "-priority",
        "--limit",
        "1",
    ];
    let doc = Hippius::against(&home, &server)
        .run(&[&flags[..], &["--all"]].concat())
        .ok();
    assert_eq!(
        doc,
        json!([{"id": 7, "subject": "VM will not boot"}, {"id": 6, "subject": "Refund"}])
    );
    let doc = Hippius::against(&home, &server)
        .run(&[&flags[..], &["--page-token", "2"]].concat())
        .ok();
    assert_eq!(doc["items"], json!([{"id": 6, "subject": "Refund"}]));
    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    let page_two = format!("/api/support/tickets/?{filters}&page_size=1&page=2");
    assert_eq!(
        targets,
        [
            format!("/api/support/tickets/?{filters}&page_size=1"),
            page_two.clone(),
            page_two,
        ]
    );
}

/// A priority or an order the spec does not list, a blank search, a category outside one
/// line of 1 to 50 characters, or a value given to `--needs-reply` is usage, and nothing is
/// sent: the API ignores an ordering it does not know, and would list every ticket.
#[test]
fn list_refuses_a_filter_the_api_does_not_have_and_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let long = "a".repeat(51);
    let refused: &[(&[&str], &str)] = &[
        (
            &["--priority", "Low"],
            "invalid value `Low` for `--priority",
        ),
        (&["--priority", "critical"], "invalid value `critical`"),
        (&["--sort", "created_at"], "invalid value `created_at`"),
        (&["--sort", "-updated_at"], "invalid value `-updated_at`"),
        (&["--sort", "+priority"], "invalid value `+priority`"),
        (
            &["--sort", "priority,status"],
            "invalid value `priority,status`",
        ),
        (&["--sort", "-"], "invalid value `-`"),
        (&["--sort", "--priority"], "invalid value `--priority`"),
        (&["--sort", "needs-reply"], "invalid value `needs-reply`"),
        (&["--search", ""], "a search text is not blank"),
        (&["--search", " \t "], "a search text is not blank"),
        (
            &["--search", "two\nlines"],
            "a search text holds no control character",
        ),
        (
            &["--search", "a\u{202e}b"],
            "a search text holds no invisible character",
        ),
        (
            &["--category", ""],
            "a category is one line of 1 to 50 characters",
        ),
        (
            &["--category", &long],
            "a category is one line of 1 to 50 characters",
        ),
        (
            &["--category", "a\nb"],
            "a category holds no control character",
        ),
        (
            &["--needs-reply=false"],
            "unexpected value `false` for `--needs-reply`",
        ),
    ];
    for (flags, says) in refused {
        let args = [&["support", "tickets", "list"], *flags].concat();
        let error = Hippius::against(&home, &server)
            .run(&args)
            .fails(2, "usage");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(says), "{flags:?}: {message}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn get_prints_the_ticket_and_a_missing_one_names_the_list() {
    let server = Server::start(vec![
        route_of(&support::TICKET, [&7], Reply::json(200, TICKET)),
        route_of(&support::TICKET, [&8], Reply::not_found()),
    ]);
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .run(&["support", "tickets", "get", "7"])
        .ok();
    assert_eq!(doc, serde_json::from_str::<Value>(TICKET).unwrap());
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "get", "8"])
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius support tickets list` to see what exists"
    );
    let error = Hippius::new(&home)
        .run(&["support", "tickets", "get", "../7"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("a ticket id is a whole number"),
        "{error}"
    );
}

#[test]
fn create_with_yes_sends_the_subject_the_message_as_written_and_the_priority_given() {
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let doc = Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "VM will not boot",
            "--priority",
            "high",
            "--body-file",
            &file,
            "--yes",
        ])
        .ok();
    assert_eq!(doc["id"], 7);
    assert_eq!(
        server.only_request().json(),
        json!({"subject": "VM will not boot", "description": TEXT, "priority": "high"})
    );
}

#[test]
fn create_reads_the_message_from_stdin_and_sends_no_priority_unless_given() {
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    Hippius::against(&Home::new(), &server)
        .stdin(TEXT.as_bytes())
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "Refund",
            "--body-file",
            "-",
            "--yes",
        ])
        .ok();
    assert_eq!(
        server.only_request().json(),
        json!({"subject": "Refund", "description": TEXT})
    );
}

/// Without `--yes` on a pipe the create is refused, and nothing is sent. The token is
/// checked before the question, so a missing one is `auth` even then (tenet 5).
#[test]
fn create_without_yes_is_refused_and_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let args = [
        "support",
        "tickets",
        "create",
        "--subject",
        "Refund",
        "--body-file",
        &file,
    ];
    let error = Hippius::against(&home, &server)
        .run(&args)
        .fails(2, "confirmation_required");
    assert_eq!(error["hint"], "pass `--yes` to confirm");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("open the support ticket `Refund`"),
        "{error}"
    );
    Hippius::tokenless(&home, &server)
        .run(&args)
        .fails(1, "auth");
    assert!(server.requests().is_empty());
}

/// A dry run needs no `--yes` and no token, and shows the body that would be sent.
#[test]
fn create_and_reply_dry_runs_show_the_body_and_send_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let hippius = || Hippius::tokenless(&home, &server);
    let doc = hippius()
        .run(&[
            "--dry-run",
            "support",
            "tickets",
            "create",
            "--subject",
            "Refund",
            "--body-file",
            &file,
        ])
        .ok();
    assert_eq!(draft(&doc)["method"], "POST");
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/support/tickets/", server.url())
    );
    assert_eq!(
        draft(&doc)["body"],
        json!({"subject": "Refund", "description": TEXT})
    );
    // Every dry run lists its requests: here the one POST.
    let requests = doc["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["url"], draft(&doc)["url"]);
    assert_eq!(requests[0]["body"], draft(&doc)["body"]);
    let doc = hippius()
        .run(&[
            "--dry-run",
            "support",
            "tickets",
            "reply",
            "7",
            "--body-file",
            &file,
        ])
        .ok();
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/support/tickets/7/messages/", server.url())
    );
    let id = draft(&doc)["body"]["client_msg_id"].as_str().unwrap();
    assert_uuid(id);
    assert_eq!(
        draft(&doc)["body"],
        json!({ "body": TEXT, "client_msg_id": id })
    );
    assert_eq!(doc["requests"].as_array().unwrap().len(), 1);
    assert_eq!(doc["requests"][0]["body"], draft(&doc)["body"]);
    assert!(server.requests().is_empty());
}

/// A create or a reply the server answers 502 or 503 may have posted the ticket or the
/// message, so each is `partial` and not retryable (tenet 4): a retry could post it twice.
#[test]
fn a_create_or_reply_answered_502_or_503_is_partial() {
    for status in [502, 503] {
        let reply = || Reply::json(status, r#"{"error":"x"}"#).header("Retry-After", "4");
        let server = Server::start(vec![ticket_route(reply()), message_route(reply())]);
        let home = Home::new();
        let file = body_file(&home, TEXT);
        for args in [
            &[
                "support",
                "tickets",
                "create",
                "--subject",
                "Help",
                "--body-file",
                &file,
                "--yes",
            ][..],
            &["support", "tickets", "reply", "7", "--body-file", &file],
        ] {
            let error = Hippius::against(&home, &server)
                .run(args)
                .fails(1, "unavailable");
            assert_eq!(error["side_effects"], "partial", "{args:?}");
            assert_eq!(error["retryable"], false, "{args:?}");
            assert_eq!(error["http_status"], status, "{args:?}");
        }
        assert_eq!(server.requests().len(), 2);
    }
}

/// A reply sends the body and a `client_msg_id`, a new version-4 UUID each run.
#[test]
fn reply_needs_no_yes_and_sends_the_body_with_a_new_client_msg_id_each_run() {
    let server = Server::start(vec![message_route(Reply::json(201, MESSAGE))]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let args = ["support", "tickets", "reply", "7", "--body-file", &file];
    let doc = Hippius::against(&home, &server).run(&args).ok();
    assert_eq!(doc, serde_json::from_str::<Value>(MESSAGE).unwrap());
    Hippius::against(&home, &server).run(&args).ok();
    let sent: Vec<Value> = server
        .requests()
        .iter()
        .map(crate::common::Recorded::json)
        .collect();
    let ids: Vec<&str> = sent
        .iter()
        .map(|body| body["client_msg_id"].as_str().unwrap())
        .collect();
    for (body, id) in sent.iter().zip(&ids) {
        assert_uuid(id);
        assert_eq!(body, &json!({ "body": TEXT, "client_msg_id": id }));
    }
    assert_ne!(ids[0], ids[1]);
}

/// `id` is a lowercase version-4 UUID, as `hippius` makes one.
fn assert_uuid(id: &str) {
    let groups: Vec<&str> = id.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    assert_eq!(lengths, [8, 4, 4, 4, 12], "{id}");
    assert!(
        id.bytes()
            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{id}"
    );
    assert!(groups[2].starts_with('4'), "{id}");
}

/// A person reads a ticket, so a subject or a message that holds an API token is refused
/// before anything is sent, a dry run and `--yes` included: `HIPPIUS_TOKEN`, or the token of
/// any profile in the config file, as it is, quoted, percent-encoded, or behind `\u` escapes. The refusal never
/// quotes the text.
#[test]
fn a_ticket_text_that_holds_a_token_is_usage_and_sends_nothing() {
    let server = Server::start(vec![
        ticket_route(Reply::json(201, TICKET)),
        message_route(Reply::json(201, MESSAGE)),
    ]);
    let home = Home::new();
    let stored = "tok/stored+0123`456789=";
    // A hand-edited token with spaces around it goes out trimmed, so it is found trimmed.
    home.write_config(&format!(
        "[profiles.other]\ntoken = \"{stored}\"\ntoken_origin = \"https://api.hippius.com\"\n\
         [profiles.padded]\ntoken = \"  tok_padded_0123456789  \"\n"
    ));
    let texts = [
        format!("my token is {TOKEN}, please check"),
        format!("config: token = {stored}"),
        "tok%2Fstored%2B0123%60456789%3D".to_owned(),
        "tok%2fstored%2b0123%60456789%3d".to_owned(),
        r"tok/stored+0123\u{60}456789=".to_owned(),
        "see tok_padded_0123456789".to_owned(),
        // Escapes of characters no encoder has to escape, as some logs write them.
        "GET /?t=tok%5Fpadded%5f0123456789".to_owned(),
        r"tok\u005fpadded\u005F0123456789".to_owned(),
        "tok%5Fpadded%5F01234\n56789".to_owned(),
        "tok%5\nFpadded%5F0123456789".to_owned(),
    ];
    for text in &texts {
        let file = body_file(&home, text);
        for args in [
            vec!["support", "tickets", "reply", "7", "--body-file", &file],
            vec![
                "support",
                "tickets",
                "reply",
                "7",
                "--body-file",
                &file,
                "--dry-run",
            ],
            vec![
                "support",
                "tickets",
                "create",
                "--subject",
                "Help",
                "--body-file",
                &file,
                "--yes",
            ],
        ] {
            let run = Hippius::against(&home, &server).run(&args);
            let error = run.fails(2, "usage");
            assert_eq!(
                error["message"],
                "the ticket text holds an API token, which a person on the Hippius support team \
                 would read"
            );
            assert!(!error.to_string().contains("456789"), "{error}");
            assert!(!error.to_string().contains("padded"), "{error}");
        }
    }
    // A token whole in the subject is refused too, by the scan of the command line, which
    // answers before the ticket text is read.
    let file = body_file(&home, TEXT);
    let subject = format!("token {TOKEN}");
    let error = Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            &subject,
            "--body-file",
            &file,
            "--yes",
        ])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "the command line holds an API token, so it is not repeated here; treat the token as \
         exposed to anyone who can read this machine's process list or shell history"
    );
    assert!(server.requests().is_empty());
    // An empty stored token matches no text.
    home.write_config("[profiles.other]\ntoken = \"\"\n");
    Hippius::against(&home, &server)
        .run(&["support", "tickets", "reply", "7", "--body-file", &file])
        .ok();
}

/// A text whose token whitespace splits, as a wrapped line or a pasted log column would,
/// is refused as the token is, and so is one split between the subject and the message; so is
/// one that holds an access key, with spaces, line breaks, numbering, commas, or a soft hyphen
/// between or inside its words. Prose of listed words is sent: fewer than 12 in a row, or 12
/// whose checksum fails. Neither refusal quotes the text.
#[test]
fn a_ticket_text_with_a_split_token_or_an_access_key_is_refused() {
    let server = Server::start(vec![message_route(Reply::json(201, MESSAGE))]);
    let home = Home::new();
    let stored = "tok_stored_0123456789abcdef";
    home.write_config(&format!(
        "[profiles.other]\ntoken = \"{stored}\"\ntoken_origin = \"https://api.hippius.com\"\n"
    ));
    let reply = |text: &str| {
        let file = body_file(&home, text);
        Hippius::against(&home, &server).run(&[
            "support",
            "tickets",
            "reply",
            "7",
            "--body-file",
            &file,
        ])
    };
    for text in [
        "token: tok_stored_01234\n56789abcdef\n",
        "token: tok_stored_ 0123456789abcdef",
        "tok_stored_0123456789\r\n\tabcdef",
    ] {
        let error = reply(text).fails(2, "usage");
        assert_eq!(
            error["message"],
            "the ticket text holds an API token, which a person on the Hippius support team \
             would read",
            "{text:?}"
        );
        assert!(!error.to_string().contains("6789"), "{error}");
    }
    let words: Vec<&str> = crate::common::SEED_PHRASES[0].split_whitespace().collect();
    let mut numbered = String::new();
    for (i, word) in words.iter().enumerate() {
        numbered.push_str(&format!("{}. {word}\n", i + 1));
    }
    for text in [
        format!("my key is {}", crate::common::SEED_PHRASES[0]),
        words.join("%2C"),
        words.join(r"\n"),
        numbered,
        words.join(", "),
        words.join("\n").to_uppercase(),
        words.join(" ").replacen("drive", "dri\u{ad}ve", 1),
    ] {
        let error = reply(&text).fails(2, "usage");
        assert_eq!(
            error["message"],
            "the ticket text holds what looks like an access key, which a person on the Hippius \
             support team would read",
            "{text:?}"
        );
        assert_eq!(
            error["hint"],
            "remove the 12 words from the ticket text; the support team never needs it"
        );
        assert!(!error.to_string().contains("curtain"), "{error}");
    }
    // Half the token in the subject, half in the message.
    let file = body_file(&home, "56789abcdef");
    let error = Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "tok_stored_01234",
            "--body-file",
            &file,
            "--yes",
        ])
        .fails(2, "usage");
    assert!(!error.to_string().contains("6789"), "{error}");
    assert!(server.requests().is_empty());
    // Eleven listed words in a row, then one that is not listed, then more: no run of 12.
    let eleven = "abandon ability able about above absent absorb abstract absurd abuse access";
    reply(&format!("{eleven} zzz {eleven}")).ok();
    // An everyday message, many of whose words are on the list, is sent, and so are twelve
    // listed words in a row whose checksum fails.
    reply("please help can you check this token error when you have that file").ok();
    reply(
        "Hello, my bucket upload failed again today after the network change; please check \
         the access log, the account balance, and the invoice for this month. Thank you!",
    )
    .ok();
    assert_eq!(server.requests().len(), 3);
}

/// An access key whole in the subject is the command line's to refuse (the argv scan answers
/// first, as for a token); one split between the subject and the message is the ticket
/// text's. Neither refusal quotes the words, and nothing is sent.
#[test]
fn an_access_key_in_the_subject_is_refused() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let key = crate::common::SEED_PHRASES[0];
    let (first, last) = key.split_at(key.match_indices(' ').nth(5).map_or(0, |(at, _)| at));
    for (subject, message, says) in [
        (
            key,
            TEXT,
            "the command line holds what looks like a seed phrase, so it is not repeated here; \
             treat the words as exposed to anyone who can read this machine's process list or \
             shell history",
        ),
        (
            first,
            last,
            "the ticket text holds what looks like an access key, which a person on the Hippius \
             support team would read",
        ),
    ] {
        let file = body_file(&home, message);
        let error = Hippius::against(&home, &server)
            .run(&[
                "support",
                "tickets",
                "create",
                "--subject",
                subject,
                "--body-file",
                &file,
                "--yes",
            ])
            .fails(2, "usage");
        assert_eq!(error["message"], says, "{subject:?} {message:?}");
        assert!(!error.to_string().contains("curtain"), "{error}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_reply_to_a_missing_ticket_names_the_list() {
    let server = Server::start(vec![route_of(
        &support::MESSAGE_CREATE,
        [&8],
        Reply::not_found(),
    )]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "reply", "8", "--body-file", &file])
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius support tickets list` to see what exists"
    );
    assert_eq!(error["side_effects"], "none");
}

/// A blank message is refused before the token check and the question, for both writes:
/// an empty file, one of spaces and line breaks, and an empty stdin.
#[test]
fn a_blank_message_is_usage_and_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    for text in ["", " \n\t\n"] {
        let file = body_file(&home, text);
        for command in [
            vec!["support", "tickets", "create", "--subject", "Refund"],
            vec!["support", "tickets", "reply", "7"],
        ] {
            let args = [command, vec!["--body-file", &file, "--yes"]].concat();
            let error = Hippius::tokenless(&home, &server)
                .run(&args)
                .fails(2, "usage");
            assert_eq!(
                error["message"],
                format!("the message from `{file}` is blank")
            );
            assert_eq!(
                error["hint"],
                "write the message into the file `--body-file` names"
            );
        }
    }
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "reply", "7", "--body-file", "-"])
        .fails(2, "usage");
    assert_eq!(error["message"], "the message from stdin is blank");
    assert!(server.requests().is_empty());
}

#[test]
fn a_message_that_cannot_be_read_is_usage_and_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let missing = home.path().join("missing.txt");
    let binary = home.file("binary.txt", &[0xff, 0xfe, b'\n']);
    let large = home.file("large.txt", &vec![b'a'; LIMIT + 1]);
    for (path, words) in [
        (missing, "cannot read the message from"),
        (binary, "is not UTF-8 text"),
        (large, "is larger than 1048576 bytes"),
    ] {
        let error = Hippius::against(&home, &server)
            .run(&[
                "support",
                "tickets",
                "reply",
                "7",
                "--body-file",
                path.to_str().unwrap(),
            ])
            .fails(2, "usage");
        assert!(
            error["message"].as_str().unwrap().contains(words),
            "{error}"
        );
    }
    assert!(server.requests().is_empty());

    // Exactly at the limit is read and sent.
    let full = Server::start(vec![message_route(Reply::json(201, MESSAGE))]);
    let at_limit = home.file("full.txt", &vec![b'a'; LIMIT]);
    Hippius::against(&home, &full)
        .run(&[
            "support",
            "tickets",
            "reply",
            "7",
            "--body-file",
            at_limit.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(
        full.only_request().json()["body"].as_str().unwrap().len(),
        LIMIT
    );
}

/// Swagger's subject is 1 to 255 characters, counted as characters, not bytes.
#[test]
fn a_subject_outside_one_line_of_255_characters_is_usage() {
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let long = "a".repeat(256);
    for subject in ["", "   ", long.as_str(), "two\nlines"] {
        let error = Hippius::new(&home)
            .run(&[
                "support",
                "tickets",
                "create",
                "--subject",
                subject,
                "--body-file",
                &file,
                "--yes",
            ])
            .fails(2, "usage");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains(if subject.contains('\n') {
                    "a subject holds no control character or line break"
                } else {
                    "a subject is one line of 1 to 255 characters"
                }),
            "{error}"
        );
    }
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    let widest = "é".repeat(255);
    Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            &widest,
            "--body-file",
            &file,
            "--yes",
        ])
        .ok();
    assert_eq!(server.only_request().json()["subject"], widest);
}

/// The staff update of a ticket (`PUT` of one ticket) is not among the routes that act as the
/// signed-in user, so `hippius api` refuses it with a membership and sends nothing, with or
/// without the trailing `/`. The customer's close (`PATCH`) is, as the console sends it, so
/// it goes out without the account header.
#[test]
fn a_membership_refuses_the_staff_ticket_update_through_hippius_api_but_sends_the_close() {
    let server = Server::start(vec![route_of(
        &support::TICKET_UPDATE,
        [&7],
        Reply::json(200, CLOSED),
    )]);
    let home = Home::new();
    let input = home.file("update.json", br#"{"status":"closed"}"#);
    let input = input.to_str().unwrap();
    for path in ["/api/support/tickets/7/", "/support/tickets/7"] {
        let error = Hippius::against(&home, &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&["api", "PUT", path, "--body-file", input, "--yes"])
            .fails(2, "account_scope_unsupported");
        assert_eq!(
            error["hint"],
            "pass `--account self` to act in the token's own account"
        );
    }
    assert!(server.requests().is_empty());
    Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&[
            "api",
            "PATCH",
            "/support/tickets/7/",
            "--body-file",
            input,
            "--yes",
        ])
        .ok();
    let request = server.only_request();
    assert_eq!(request.header("x-hippius-account"), None);
    assert_eq!(request.json(), json!({"status": "closed"}));
}

/// The `PATCH` of one ticket takes the staff fields too (swagger's `TicketUpdate`), and the
/// server is the guard on which of them a customer may change, so `hippius api` sends the body
/// the caller wrote, or none, with or without a membership, and never the account header.
#[test]
fn hippius_api_sends_a_ticket_patch_with_the_body_given() {
    let server = Server::start(vec![route_of(
        &support::TICKET_UPDATE,
        [&7],
        Reply::json(200, CLOSED),
    )]);
    let home = Home::new();
    let bodies = [
        r#"{"status":"open"}"#,
        r#"{"status":"closed","priority":"urgent"}"#,
        r#"{"priority":"urgent","assigned_to":3}"#,
    ];
    let mut sent = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let input = home.file(&format!("body{i}.json"), body.as_bytes());
        for member in [true, false] {
            let hippius = Hippius::against(&home, &server);
            let hippius = if member {
                hippius.env("HIPPIUS_ACCOUNT", MEMBER)
            } else {
                hippius
            };
            hippius
                .run(&[
                    "api",
                    "PATCH",
                    "/support/tickets/7/",
                    "--body-file",
                    input.to_str().unwrap(),
                    "--yes",
                ])
                .ok();
            sent.push(serde_json::from_str::<Value>(body).unwrap());
        }
    }
    Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "PATCH", "/support/tickets/7/", "--yes"])
        .ok();
    let requests = server.requests();
    assert_eq!(requests.len(), sent.len() + 1);
    for (request, body) in requests.iter().zip(&sent) {
        assert_eq!(request.header("x-hippius-account"), None);
        assert_eq!(&request.json(), body);
    }
    let last = requests.last().unwrap();
    assert_eq!(last.header("x-hippius-account"), None);
    assert_eq!(last.body, b"");
}

/// The ticket routes act as the signed-in user (the console's header rules), so with a
/// membership, a project, or a billing account selected every command is sent, and none
/// carries a selector header.
#[test]
fn a_selection_sends_every_ticket_command_without_a_selector_header() {
    let server = Server::start(vec![
        route_of(&support::TICKETS, [], Reply::json(200, "[]")),
        route_of(&support::TICKET, [&7], Reply::json(200, TICKET)),
        ticket_route(Reply::json(201, TICKET)),
        message_route(Reply::json(201, MESSAGE)),
        route(
            "GET",
            "/api/support/tickets/7/messages/?page_size=100",
            Reply::json(200, "[]"),
        ),
        route_of(&support::TICKET_UPDATE, [&7], Reply::json(200, CLOSED)),
    ]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let commands: [&[&str]; 6] = [
        &["support", "tickets", "list"],
        &["support", "tickets", "get", "7"],
        &[
            "support",
            "tickets",
            "create",
            "--subject",
            "Refund",
            "--body-file",
            &file,
            "--yes",
        ],
        &["support", "tickets", "reply", "7", "--body-file", &file],
        &["support", "tickets", "messages", "list", "7"],
        &[
            "support", "tickets", "update", "7", "--status", "closed", "--yes",
        ],
    ];
    let selections = [
        ("--account", MEMBER),
        ("--project", PROJECT),
        ("--billing", BILLING),
    ];
    for (flag, value) in selections {
        for args in commands {
            Hippius::against(&home, &server)
                .run(&[&[flag, value], args].concat())
                .ok();
        }
    }
    let requests = server.requests();
    // The close reads the ticket first, so it sends two requests.
    assert_eq!(requests.len(), (commands.len() + 1) * selections.len());
    for request in requests {
        for name in [
            "x-hippius-account",
            "x-hippius-project",
            "x-hippius-billing",
        ] {
            assert_eq!(request.header(name), None, "{name} of {}", request.target);
        }
    }
}

/// A DRF page of a ticket's messages, with a link to the second.
const MESSAGES_ONE: &str = concat!(
    r#"{"count":2,"next":"{base}/api/support/tickets/7/messages/?page=2&page_size=1","#,
    r#""previous":null,"results":[{"id":3,"body":"still down"}]}"#
);

/// The last page of a ticket's messages.
const MESSAGES_TWO: &str =
    r#"{"count":2,"next":null,"previous":null,"results":[{"id":4,"body":"fixed"}]}"#;

#[test]
fn messages_list_prints_one_page_with_its_token_and_all_follows_every_page() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/support/tickets/7/messages/?page_size=1",
            Reply::json(200, MESSAGES_ONE),
        ),
        route(
            "GET",
            "/api/support/tickets/7/messages/?page_size=1&page=2",
            Reply::json(200, MESSAGES_TWO),
        ),
    ]);
    let home = Home::new();
    let doc = Hippius::against(&home, &server)
        .run(&[
            "support", "tickets", "messages", "list", "7", "--limit", "1",
        ])
        .ok();
    assert_eq!(
        doc,
        json!({"count": 2, "items": [{"id": 3, "body": "still down"}], "next_page_token": "2"})
    );
    let doc = Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "messages",
            "list",
            "7",
            "--limit",
            "1",
            "--page-token",
            "2",
        ])
        .ok();
    assert_eq!(doc["items"], json!([{"id": 4, "body": "fixed"}]));
    assert_eq!(doc["next_page_token"], Value::Null);
    let doc = Hippius::against(&home, &server)
        .run(&[
            "support", "tickets", "messages", "list", "7", "--limit", "1", "--all",
        ])
        .ok();
    assert_eq!(
        doc,
        json!([{"id": 3, "body": "still down"}, {"id": 4, "body": "fixed"}])
    );
}

/// Swagger documents the answer as a bare array of `TicketMessage`, read as one page.
#[test]
fn messages_list_reads_a_bare_array_as_one_page() {
    let server = Server::start(vec![route(
        "GET",
        "/api/support/tickets/7/messages/?page_size=100",
        Reply::json(200, &format!("[{MESSAGE}]")),
    )]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["support", "tickets", "messages", "list", "7"])
        .ok();
    assert_eq!(
        doc,
        json!({"items": [serde_json::from_str::<Value>(MESSAGE).unwrap()], "next_page_token": null})
    );
}

#[test]
fn messages_list_of_a_missing_ticket_names_the_list_and_a_bad_id_is_usage() {
    let server = Server::start(vec![route(
        "GET",
        "/api/support/tickets/8/messages/?page_size=100",
        Reply::not_found(),
    )]);
    let home = Home::new();
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "messages", "list", "8"])
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius support tickets list` to see what exists"
    );
    for id in ["../7", "-1", "x"] {
        let error = Hippius::new(&home)
            .run(&["support", "tickets", "messages", "list", "--", id])
            .fails(2, "usage");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("a ticket id is a whole number"),
            "{error}"
        );
    }
    for args in [
        &["support", "tickets", "messages", "list"][..],
        &[
            "support",
            "tickets",
            "messages",
            "list",
            "7",
            "--page-token",
            "x",
        ],
        &[
            "support", "tickets", "messages", "list", "7", "--limit", "0",
        ],
    ] {
        Hippius::new(&home).run(args).fails(2, "usage");
    }
}

/// A message is someone's own text: text mode escapes a control character in it rather
/// than let it reach the terminal.
#[test]
fn messages_list_in_text_escapes_the_control_characters_of_a_body() {
    let server = Server::start(vec![route(
        "GET",
        "/api/support/tickets/7/messages/?page_size=100",
        Reply::json(200, r#"[{"id":3,"body":"see \u001b]0;owned\u0007 here"}]"#),
    )]);
    let run = Hippius::against(&Home::new(), &server).run(&[
        "--output", "text", "support", "tickets", "messages", "list", "7",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(!run.stdout().contains('\u{1b}'), "{}", run.stdout());
    assert!(!run.stdout().contains('\u{7}'), "{}", run.stdout());
    assert!(run.stdout().contains("see "), "{}", run.stdout());
}

/// The ticket as swagger's `TicketDetail` answers a close.
const CLOSED: &str = r#"{"id":7,"subject":"VM will not boot","status":"closed"}"#;

/// The method and target of every request `server` received, in order.
fn sent(server: &Server) -> Vec<(String, String)> {
    server
        .requests()
        .into_iter()
        .map(|request| (request.method, request.target))
        .collect()
}

/// The read, then the close, as a close of an open ticket sends them.
fn close_routes(ticket: &str) -> Vec<Route> {
    vec![
        route_of(&support::TICKET, [&7], Reply::json(200, ticket)),
        route_of(&support::TICKET_UPDATE, [&7], Reply::json(200, CLOSED)),
    ]
}

fn read_then_patch() -> Vec<(String, String)> {
    vec![
        ("GET".to_owned(), "/api/support/tickets/7/".to_owned()),
        ("PATCH".to_owned(), "/api/support/tickets/7/".to_owned()),
    ]
}

#[test]
fn update_with_yes_reads_the_ticket_then_closes_it_sending_only_the_status() {
    let server = Server::start(close_routes(TICKET));
    let doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "support", "tickets", "update", "7", "--status", "closed", "--yes",
        ])
        .ok();
    assert_eq!(doc, serde_json::from_str::<Value>(CLOSED).unwrap());
    assert_eq!(sent(&server), read_then_patch());
    assert_eq!(server.requests()[1].json(), json!({"status": "closed"}));
}

/// Only `closed` stops a close: a ticket the support team marked `resolved`, or one
/// `pending` a reply, is still sent the `PATCH`, as the console closes either.
#[test]
fn a_resolved_or_pending_ticket_is_still_closed() {
    for status in ["resolved", "pending"] {
        let ticket = TICKET.replace(r#""status":"open""#, &format!(r#""status":"{status}""#));
        assert_ne!(ticket, TICKET);
        let server = Server::start(close_routes(&ticket));
        let doc = Hippius::against(&Home::new(), &server)
            .run(&[
                "support", "tickets", "update", "7", "--status", "closed", "--yes",
            ])
            .ok();
        assert_eq!(doc["status"], "closed", "{status}");
        assert_eq!(sent(&server), read_then_patch(), "{status}");
        assert_eq!(server.requests()[1].json(), json!({"status": "closed"}));
    }
}

/// A close ends the support team's work on the ticket, so it is confirmed. The question
/// names the ticket's subject, read first: without `--yes` that read is all that is sent. A
/// dry run sends nothing and lists the read, then the `PATCH`, without a token.
#[test]
fn update_without_yes_names_the_subject_and_a_dry_run_lists_the_read_then_the_patch() {
    let server = Server::start(close_routes(TICKET));
    let home = Home::new();
    let args = ["support", "tickets", "update", "7", "--status", "closed"];
    let error = Hippius::against(&home, &server)
        .run(&args)
        .fails(2, "confirmation_required");
    assert_eq!(error["hint"], "pass `--yes` to confirm");
    assert_eq!(
        error["message"],
        "this would close the ticket `7`, `VM will not boot`, and `--yes` was not passed"
    );
    assert_eq!(sent(&server), read_then_patch()[..1]);
    let dry = Server::start(vec![]);
    let doc = Hippius::tokenless(&home, &dry)
        .run(&[&["--dry-run"], &args[..]].concat())
        .ok();
    assert_eq!(draft(&doc)["method"], "PATCH");
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/support/tickets/7/", dry.url())
    );
    assert_eq!(draft(&doc)["body"], json!({"status": "closed"}));
    let listed: Vec<(&str, &str)> = doc["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|request| {
            (
                request["method"].as_str().unwrap(),
                request["url"].as_str().unwrap(),
            )
        })
        .collect();
    let url = format!("{}/api/support/tickets/7/", dry.url());
    assert_eq!(listed, [("GET", url.as_str()), ("PATCH", url.as_str())]);
    assert!(dry.requests().is_empty());
}

/// A subject is quoted as every string from the server is, and a ticket without one is
/// still closed, named by its id alone.
#[test]
fn the_question_quotes_the_subject_and_names_the_id_alone_without_one() {
    let odd = TICKET.replace("VM will not boot", "a `tick`\\u001b");
    let none = TICKET.replace(r#""subject":"VM will not boot","#, "");
    let cases = [
        (
            odd,
            "this would close the ticket `7`, `a \\u{60}tick\\u{60}\\u{1b}`, and `--yes` was not \
             passed",
        ),
        (
            none,
            "this would close the ticket `7`, and `--yes` was not passed",
        ),
    ];
    for (ticket, message) in cases {
        let server = Server::start(close_routes(&ticket));
        let error = Hippius::against(&Home::new(), &server)
            .run(&["support", "tickets", "update", "7", "--status", "closed"])
            .fails(2, "confirmation_required");
        assert_eq!(error["message"], message);
        assert_eq!(sent(&server), read_then_patch()[..1]);
    }
}

/// A ticket the read shows closed already is a state no flag changes: `conflict`, exit 1,
/// and the `PATCH` is not sent, with `--yes` or without.
#[test]
fn a_close_of_a_closed_ticket_is_a_conflict_and_sends_no_patch() {
    for yes in [true, false] {
        let server = Server::start(close_routes(CLOSED));
        let mut args = vec!["support", "tickets", "update", "7", "--status", "closed"];
        if yes {
            args.push("--yes");
        }
        let error = Hippius::against(&Home::new(), &server)
            .run(&args)
            .fails(1, "conflict");
        assert_eq!(error["message"], "the ticket `7` is already closed");
        assert_eq!(error["side_effects"], "none");
        assert_eq!(sent(&server), read_then_patch()[..1]);
    }
}

/// `closed` is the one status a customer sets: any other, or none, is usage before the
/// token check, and so is a bad id.
#[test]
fn update_takes_only_the_closed_status_and_a_whole_number_id() {
    let home = Home::new();
    for status in ["open", "pending", "resolved", "Closed", ""] {
        Hippius::new(&home)
            .run(&[
                "support", "tickets", "update", "7", "--status", status, "--yes",
            ])
            .fails(2, "usage");
    }
    Hippius::new(&home)
        .run(&["support", "tickets", "update", "7", "--yes"])
        .fails(2, "usage");
    let error = Hippius::new(&home)
        .run(&[
            "support", "tickets", "update", "7/", "--status", "closed", "--yes",
        ])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("a ticket id is a whole number"),
        "{error}"
    );
}

#[test]
fn a_close_of_a_missing_ticket_names_the_list_and_changed_nothing() {
    let server = Server::start(vec![
        route_of(&support::TICKET, [&8], Reply::not_found()),
        route_of(&support::TICKET_UPDATE, [&8], Reply::json(200, CLOSED)),
    ]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&[
            "support", "tickets", "update", "8", "--status", "closed", "--yes",
        ])
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius support tickets list` to see what exists"
    );
    assert_eq!(error["side_effects"], "none");
    // The read found nothing, so the `PATCH` is never sent.
    assert_eq!(server.requests().len(), 1);
    assert_eq!(server.requests()[0].method, "GET");
}

/// The flags of a create that set `category`, `resource_type`, and `resource_id`.
const FIELD_FLAGS: [(&str, &str, usize); 3] = [
    ("--category", "category", 50),
    ("--resource-type", "resource_type", 50),
    ("--resource-id", "resource_id", 255),
];

/// A create of the subject `Down` with the message in `file`, then `extra`.
fn create_args<'a>(file: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let base = [
        "support",
        "tickets",
        "create",
        "--subject",
        "Down",
        "--body-file",
        file,
    ];
    [&base[..], extra].concat()
}

/// `--category`, `--resource-type`, and `--resource-id` are sent as given, each only when
/// given, and a dry run shows them in the body.
#[test]
fn create_sends_the_category_and_the_resource_only_when_given() {
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let create = |extra: &[&'static str]| create_args(&file, extra);
    let all = [
        "--category",
        "general",
        "--resource-type",
        "vm",
        "--resource-id",
        "vm 1",
    ];
    Hippius::against(&home, &server)
        .run(&create(&[&all[..], &["--yes"]].concat()))
        .ok();
    let expected = json!({
        "subject": "Down",
        "description": TEXT,
        "category": "general",
        "resource_type": "vm",
        "resource_id": "vm 1",
    });
    assert_eq!(server.only_request().json(), expected);
    let doc = Hippius::tokenless(&home, &server)
        .run(&[&["--dry-run"], &create(&all)[..]].concat())
        .ok();
    assert_eq!(draft(&doc)["body"], expected);
    for (flag, field, _) in FIELD_FLAGS {
        let doc = Hippius::new(&home)
            .run(&[&["--dry-run"], &create(&[flag, "x"])[..]].concat())
            .ok();
        assert_eq!(
            draft(&doc)["body"],
            json!({"subject": "Down", "description": TEXT, field: "x"}),
            "{flag}"
        );
    }
    assert_eq!(server.requests().len(), 1);
}

/// Swagger lists no values for `category` or `resource_type`, only a length, so each new flag
/// takes any one line of 1 to its maximum characters, counted as characters, and refuses an
/// empty, blank, longer, or multi-line value before anything is sent.
#[test]
fn the_category_and_resource_flags_take_one_line_up_to_swaggers_length() {
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    for (flag, field, max) in FIELD_FLAGS {
        let what = flag.trim_start_matches("--").replace('-', " ");
        let long = "a".repeat(max + 1);
        for value in ["", "  ", long.as_str(), "two\nlines"] {
            let error = Hippius::against(&home, &server)
                .run(&[
                    "support",
                    "tickets",
                    "create",
                    "--subject",
                    "Down",
                    flag,
                    value,
                    "--body-file",
                    &file,
                    "--yes",
                ])
                .fails(2, "usage");
            let says = if value.contains('\n') {
                format!("a {what} holds no control character or line break")
            } else {
                format!("a {what} is one line of 1 to {max} characters")
            };
            assert!(
                error["message"].as_str().unwrap().contains(&says),
                "{flag} {value:?}: {error}"
            );
        }
        let widest = "é".repeat(max);
        Hippius::against(&home, &server)
            .run(&[
                "support",
                "tickets",
                "create",
                "--subject",
                "Down",
                flag,
                &widest,
                "--body-file",
                &file,
                "--yes",
            ])
            .ok();
        assert_eq!(server.requests().last().unwrap().json()[field], widest);
    }
    assert_eq!(server.requests().len(), FIELD_FLAGS.len());
}

/// A person reads the category and the resource too, so a token split by whitespace in any of
/// them is refused as in the message, and so is an access key split between one of them and
/// the message; a dry run included. Neither refusal quotes the text, and nothing is sent.
#[test]
fn a_category_or_resource_that_holds_a_token_or_an_access_key_is_refused() {
    let server = Server::start(vec![]);
    let home = Home::new();
    home.write_config(
        "[profiles.other]\ntoken = \"tok_stored_0123456789abcdef\"\n\
         token_origin = \"https://api.hippius.com\"\n",
    );
    let key = crate::common::SEED_PHRASES[0];
    let (first, last) = key.split_at(key.match_indices(' ').nth(5).map_or(0, |(at, _)| at));
    let token_file = body_file(&home, TEXT);
    let key_file = home.file("rest.txt", last.as_bytes());
    let key_file = key_file.to_str().unwrap();
    for (flag, _, _) in FIELD_FLAGS {
        for (value, file, what) in [
            (
                "tok_stored_ 0123456789abcdef",
                token_file.as_str(),
                "an API token",
            ),
            (first, key_file, "what looks like an access key"),
        ] {
            for dry in [&["--dry-run"][..], &[]] {
                let args = [
                    dry,
                    &[
                        "support",
                        "tickets",
                        "create",
                        "--subject",
                        "Down",
                        flag,
                        value,
                        "--body-file",
                        file,
                        "--yes",
                    ],
                ]
                .concat();
                let error = Hippius::against(&home, &server)
                    .run(&args)
                    .fails(2, "usage");
                assert_eq!(
                    error["message"],
                    format!(
                        "the ticket text holds {what}, which a person on the Hippius support \
                         team would read"
                    ),
                    "{flag} {value:?}"
                );
                assert!(!error.to_string().contains("6789"), "{error}");
                assert!(!error.to_string().contains("curtain"), "{error}");
            }
        }
    }
    let error = Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "Down",
            "--resource-id",
            "tok_stored_ 0123456789abcdef",
            "--body-file",
            &token_file,
            "--yes",
        ])
        .fails(2, "usage");
    assert_eq!(
        error["hint"],
        "remove the token from the ticket text; the support team never needs it"
    );
    assert!(server.requests().is_empty());
}

/// `--client-msg-id` sends the id given, as typed, in the dry run and in the request.
#[test]
fn a_reply_with_client_msg_id_sends_that_id() {
    let server = Server::start(vec![message_route(Reply::json(201, MESSAGE))]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let id = "3F2C9A1E-7b4d-4e8a-9c01-5d6e7f8a9b0c";
    let args = [
        "support",
        "tickets",
        "reply",
        "7",
        "--body-file",
        &file,
        "--client-msg-id",
        id,
    ];
    let doc = Hippius::tokenless(&home, &server)
        .run(&[&["--dry-run"], &args[..]].concat())
        .ok();
    assert_eq!(draft(&doc)["body"]["client_msg_id"], id);
    Hippius::against(&home, &server).run(&args).ok();
    assert_eq!(
        server.only_request().json(),
        json!({ "body": TEXT, "client_msg_id": id })
    );
}

/// `--client-msg-id` is a UUID, as a reply makes one: anything else is usage before the
/// message is read or anything is sent.
#[test]
fn a_client_msg_id_that_is_not_a_uuid_is_usage() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    for id in [
        "",
        "retry-1",
        "3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0",
        "3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0c-",
        "3f2c9a1e7b4d4e8a9c015d6e7f8a9b0c",
        "3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0g",
    ] {
        let error = Hippius::against(&home, &server)
            .run(&[
                "support",
                "tickets",
                "reply",
                "7",
                "--body-file",
                &file,
                "--client-msg-id",
                id,
            ])
            .fails(2, "usage");
        assert!(
            error["message"].as_str().unwrap().contains(
                "a client_msg_id is a UUID such as `3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0c`, as a \
                 reply prints it"
            ),
            "{id:?}: {error}"
        );
    }
    assert!(server.requests().is_empty());
}

/// A reply that may have been posted names the messages list, to see whether it was, and the
/// run's command line with the `client_msg_id` it sent, so a second run sends the same id. A
/// second run that fails again names itself unchanged. It stays `partial` and not retryable:
/// swagger documents no deduplication by the id.
#[test]
fn a_reply_that_may_have_been_posted_names_its_client_msg_id_for_a_retry() {
    let failed = || message_route(Reply::json(502, r#"{"error":"x"}"#));
    let server = Server::start(vec![failed()]);
    let home = Home::new();
    let file = body_file(&home, TEXT);
    let args = vec!["support", "tickets", "reply", "7", "--body-file", &file];
    let error = Hippius::against(&home, &server)
        .run(&args)
        .fails(1, "unavailable");
    assert_eq!(error["side_effects"], "partial");
    assert_eq!(error["retryable"], false);
    let id = server.only_request().json()["client_msg_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_uuid(&id);
    let retry = [&args[..], &["--client-msg-id", &id]].concat();
    let hint = |args: &[&str]| {
        format!(
            "run `hippius support tickets messages list 7` to see whether the reply was posted; to \
             send it again with the same client_msg_id, run `hippius {}`",
            args.join(" ")
        )
    };
    assert_eq!(error["hint"], hint(&retry));

    let again = Hippius::against(&home, &server)
        .run(&retry)
        .fails(1, "unavailable");
    assert_eq!(again["hint"], hint(&retry));
    let posted = Server::start(vec![message_route(Reply::json(201, MESSAGE))]);
    Hippius::against(&home, &posted).run(&retry).ok();
    for request in [&server.requests()[1], &posted.only_request()] {
        assert_eq!(request.json(), json!({ "body": TEXT, "client_msg_id": id }));
    }

    // A refusal the server answers before posting anything keeps its own hint.
    let missing = Server::start(vec![route_of(
        &support::MESSAGE_CREATE,
        [&7],
        Reply::not_found(),
    )]);
    let error = Hippius::against(&home, &missing)
        .run(&args)
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius support tickets list` to see what exists"
    );
}

/// A key or a token split between the message and a flag is found whichever comes first, and
/// so is one split across three texts, or between two flags: the texts are scanned in every
/// order. The argv scan does not see these, since no flag holds the whole secret. A dry run is
/// refused too, and nothing is sent.
#[test]
fn a_secret_split_between_texts_in_any_order_is_refused() {
    let server = Server::start(vec![]);
    let home = Home::new();
    home.write_config(
        "[profiles.other]\ntoken = \"tok_stored_0123456789abcdef\"\n\
         token_origin = \"https://api.hippius.com\"\n",
    );
    let words: Vec<&str> = crate::common::SEED_PHRASES[0].split_whitespace().collect();
    let (first, last) = (words[..6].join(" "), words[6..].join(" "));
    let (one, two, three) = (
        words[..4].join(" "),
        words[4..8].join(" "),
        words[8..].join(" "),
    );
    let long = "x ".repeat(2 * 4096);
    let key = "what looks like an access key";
    let token = "an API token";
    let cases: [(String, &[&str], &str); 8] = [
        (format!("hello\n{first}"), &["--category", &last], key),
        (format!("hello\n{first}"), &["--subject", &last], key),
        (
            format!("{last}\nthanks"),
            &["--subject", &first, "--resource-type", "vm"],
            key,
        ),
        (three, &["--resource-id", &one, "--subject", &two], key),
        (format!("{long}{first}"), &["--category", &last], key),
        (format!("{last} {long}"), &["--subject", &first], key),
        (
            "see tok_stored_01234".to_owned(),
            &["--category", "56789abcdef"],
            token,
        ),
        (
            TEXT.to_owned(),
            &[
                "--subject",
                "56789abcdef",
                "--resource-id",
                "tok_stored_01234",
            ],
            token,
        ),
    ];
    for (message, flags, what) in &cases {
        let file = body_file(&home, message);
        // The path goes first: words of a temporary directory (`home`) are on the word list,
        // and next to half a key they would make the argv scan answer instead.
        let mut args = vec!["support", "tickets", "create", "--body-file", &file];
        if !flags.contains(&"--subject") {
            args.extend(["--subject", "Help"]);
        }
        args.extend(flags.iter().copied());
        for dry in [true, false] {
            let args = if dry {
                [&["--dry-run"], &args[..]].concat()
            } else {
                [&args[..], &["--yes"]].concat()
            };
            let error = Hippius::against(&home, &server)
                .run(&args)
                .fails(2, "usage");
            assert_eq!(
                error["message"],
                format!(
                    "the ticket text holds {what}, which a person on the Hippius support team \
                     would read"
                ),
                "{flags:?}"
            );
            assert!(!error.to_string().contains("curtain"), "{error}");
            assert!(!error.to_string().contains("6789"), "{error}");
        }
    }
    assert!(server.requests().is_empty());
}

/// A long message is joined to the other texts by its edges alone, and the cut between them
/// joins nothing: half a key that ends its first 4096 characters and half that opens its last
/// 4096 are not one key, so the ticket is sent; the same key whole is refused.
#[test]
fn the_cut_in_a_long_message_joins_no_secret() {
    let server = Server::start(vec![ticket_route(Reply::json(201, TICKET))]);
    let home = Home::new();
    // A key whose checksum holds (the BIP-39 test vector), which the harness lets a request
    // carry, unlike its own phrases.
    let (first, last) = ("abandon ".repeat(6), "abandon ".repeat(5) + "about");
    let first = first.trim_end();
    let head = format!("{} {first}", "a".repeat(4096 - first.len() - 1));
    let tail = format!("{last} {}", "c".repeat(4096 - last.len() - 1));
    let message = format!("{head} {} {tail}", "b".repeat(1000));
    let file = body_file(&home, &message);
    Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "Help",
            "--category",
            "general",
            "--body-file",
            &file,
            "--yes",
        ])
        .ok();
    assert_eq!(server.only_request().json()["description"], message);
    let file = body_file(&home, &format!("{first} {last}"));
    Hippius::against(&home, &server)
        .run(&[
            "support",
            "tickets",
            "create",
            "--subject",
            "Help",
            "--body-file",
            &file,
            "--yes",
        ])
        .fails(2, "usage");
    assert_eq!(server.requests().len(), 1);
}

/// The hint of a reply that may have been posted is the run's own command line, quoted for a
/// shell, with global flags kept and `--client-msg-id` put before a `--`; a run that read the
/// message from stdin says it reads it again. A timeout gets it as a 5xx does. A 2xx whose body
/// cannot be read posted the reply, so its hint only names the list.
#[test]
fn the_retry_hint_quotes_the_command_and_is_given_only_when_the_reply_may_not_be_posted() {
    let home = Home::new();
    let dir = home.path().join("my dir");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("message.txt");
    std::fs::write(&file, TEXT).unwrap();
    let file = file.to_str().unwrap();
    let list = "run `hippius support tickets messages list 7` to see whether the reply was posted";
    let failing = |reply: Reply| Server::start(vec![message_route(reply)]);
    let sent_id = |server: &Server| {
        server.only_request().json()["client_msg_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let server = failing(Reply::json(502, r#"{"error":"x"}"#));
    let error = Hippius::against(&home, &server)
        .run(&[
            "--output",
            "json",
            "support",
            "tickets",
            "reply",
            "--body-file",
            file,
            "--",
            "7",
        ])
        .fails(1, "unavailable");
    let id = sent_id(&server);
    assert_eq!(
        error["hint"],
        format!(
            "{list}; to send it again with the same client_msg_id, run `hippius --output json \
             support tickets reply --body-file '{file}' --client-msg-id {id} -- 7`"
        )
    );

    // A 500 may not have posted the reply either, so it gets the command to send it again.
    let server = failing(Reply::json(500, r#"{"error":"x"}"#));
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "reply", "7", "--body-file", file])
        .fails(1, "internal");
    assert_eq!(error["side_effects"], "partial");
    let id = sent_id(&server);
    assert_eq!(
        error["hint"],
        format!(
            "{list}; to send it again with the same client_msg_id, run `hippius support tickets \
             reply 7 --body-file '{file}' --client-msg-id {id}`"
        )
    );

    let server = failing(Reply::never());
    let error = Hippius::against(&home, &server)
        .stdin(TEXT.as_bytes())
        .run(&[
            "support",
            "tickets",
            "reply",
            "7",
            "--body-file",
            "-",
            "--request-timeout",
            "1",
        ])
        .fails(1, "timeout");
    assert_eq!(error["side_effects"], "partial");
    assert_eq!(error["retryable"], false);
    let id = sent_id(&server);
    assert_eq!(
        error["hint"],
        format!(
            "{list}; to send it again with the same client_msg_id, run `hippius support tickets \
             reply 7 --body-file - --request-timeout 1 --client-msg-id {id}`, with the message \
             on stdin again"
        )
    );

    let server = failing(Reply::json(201, "not json"));
    let error = Hippius::against(&home, &server)
        .run(&["support", "tickets", "reply", "7", "--body-file", file])
        .fails(1, "internal");
    assert_eq!(error["side_effects"], "partial");
    assert_eq!(error["hint"], list);
}
