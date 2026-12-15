//! `hippius account members`, `hippius account invites`, and `hippius account audit-trail` as the
//! team's admin sees them: the members, the invites the selected account sends, and the audit
//! trail. The invitee's side, `invites preview` and `accept`, is `invites.rs`.

use hippius::routes::account;
use serde_json::{Value, json};

use crate::common::{
    BILLING, Hippius, Home, MEMBER, PROJECT, Recorded, Reply, Route, Run, Server, draft, route,
    route_of,
};

const MEMBERS: &str = concat!(
    r#"{"owner":{"id":"u1","email":"owner@example.com","username":"owner"},"#,
    r#""members":[{"id":7,"email":"ana@example.com","#,
    r#""grants":[{"scope":"vms","level":"viewer"}],"#,
    r#""can_manage_team":false,"can_billing":false}]}"#
);

const ONE_MEMBER: &str = concat!(
    r#"{"id":7,"email":"ana@example.com","#,
    r#""grants":[{"scope":"vms","level":"operator"}],"#,
    r#""can_manage_team":true,"can_billing":false}"#
);

const INVITES: &str = concat!(
    r#"{"invites":[{"id":3,"email":"bo@example.com","grants":[],"#,
    r#""can_manage_team":false,"can_billing":false,"expires_at":"2026-11-03T00:00:00Z"}]}"#
);

const ONE_INVITE: &str = concat!(
    r#"{"id":3,"email":"bo@example.com","grants":[{"scope":"s3","level":"admin"}],"#,
    r#""can_manage_team":false,"can_billing":true,"email_sent":true}"#
);

/// Every team route, answering as the console documents it.
fn team_routes() -> Vec<Route> {
    vec![
        route_of(&account::MEMBERS, [], Reply::json(200, MEMBERS)),
        route_of(&account::MEMBER_UPDATE, [&7], Reply::json(200, ONE_MEMBER)),
        route_of(&account::MEMBER_DELETE, [&7], Reply::json(204, "")),
        route_of(&account::INVITES, [], Reply::json(200, INVITES)),
        route_of(&account::INVITE_CREATE, [], Reply::json(201, ONE_INVITE)),
        route_of(&account::INVITE_REVOKE, [&3], Reply::json(204, "")),
    ]
}

fn hippius(server: &Server, args: &[&str]) -> Run {
    let mut argv = vec!["account"];
    argv.extend(args);
    Hippius::against(&Home::new(), server).run(&argv)
}

/// Runs `hippius account` in text mode, as a person at a terminal would see it.
fn text(server: &Server, args: &[&str]) -> Run {
    let mut argv = vec!["--output", "text", "account"];
    argv.extend(args);
    Hippius::against(&Home::new(), server).run(&argv)
}

/// One invocation of every team command, without `--yes`: each caller adds what it needs.
const EVERY_COMMAND: [&[&str]; 6] = [
    &["members", "list"],
    &[
        "members",
        "update",
        "7",
        "--grant",
        "vms=operator",
        "--remove-others",
    ],
    &["members", "delete", "7"],
    &["invites", "list"],
    &["invites", "create", "--email", "bo@example.com"],
    &["invites", "revoke", "3"],
];

#[test]
fn members_list_keeps_the_owner_beside_the_items() {
    let server = Server::start(team_routes());
    let doc = hippius(&server, &["members", "list"]).ok();
    assert_eq!(doc["items"][0]["id"], 7);
    assert_eq!(doc["owner"]["username"], "owner");
    assert_eq!(doc["next_page_token"], Value::Null);
    assert!(doc.get("members").is_none(), "{doc}");
    let shown = text(&server, &["members", "list"]);
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(
        shown.stdout().contains("ana@example.com"),
        "{}",
        shown.stdout()
    );
    assert!(server.requests().iter().all(|r| r.method == "GET"));
}

#[test]
fn invites_list_is_an_envelope() {
    let server = Server::start(team_routes());
    let doc = hippius(&server, &["invites", "list"]).ok();
    assert_eq!(doc["items"][0]["id"], 3);
    assert_eq!(doc["next_page_token"], Value::Null);
    let shown = text(&server, &["invites", "list"]);
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(
        shown.stdout().contains("bo@example.com"),
        "{}",
        shown.stdout()
    );
}

#[test]
fn a_list_answer_without_its_key_is_internal() {
    let server = Server::start(vec![
        route_of(&account::MEMBERS, [], Reply::json(200, r#"{"owner":{}}"#)),
        route_of(&account::INVITES, [], Reply::json(200, r#"{"items":[]}"#)),
    ]);
    hippius(&server, &["members", "list"]).fails(1, "internal");
    hippius(&server, &["invites", "list"]).fails(1, "internal");
}

#[test]
fn update_with_remove_others_sends_exactly_the_grants_given_and_reads_nothing_first() {
    let server = Server::start(team_routes());
    let doc = hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--grant",
            "vms=operator",
            "--grant",
            "s3=viewer",
            "--remove-others",
            "--yes",
        ],
    )
    .ok();
    assert_eq!(doc, serde_json::from_str::<Value>(ONE_MEMBER).unwrap());
    let request = server.only_request();
    assert_eq!(request.method, "PATCH");
    assert_eq!(request.target, "/api/accounts/members/7/");
    assert_eq!(
        std::str::from_utf8(&request.body).unwrap(),
        concat!(
            r#"{"grants":[{"scope":"vms","level":"operator"},"#,
            r#"{"scope":"s3","level":"viewer"}]}"#
        )
    );
}

#[test]
fn update_in_text_mode_prints_the_member() {
    let server = Server::start(team_routes());
    let shown = text(
        &server,
        &[
            "members",
            "update",
            "7",
            "--billing-permission",
            "true",
            "--yes",
        ],
    );
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(
        shown.stdout().contains("ana@example.com"),
        "{}",
        shown.stdout()
    );
}

#[test]
fn every_scope_group_and_level_is_sent_by_its_name() {
    let server = Server::start(team_routes());
    let grants = [
        "vms=viewer",
        "databases=operator",
        "kubernetes=admin",
        "runners=viewer",
        "s3=operator",
        "cdn=admin",
        "network=viewer",
        "compute:*=operator",
        "storage:*=admin",
    ];
    let mut argv = vec!["members", "update", "7", "--yes", "--remove-others"];
    for grant in grants {
        argv.extend(["--grant", grant]);
    }
    hippius(&server, &argv).ok();
    let sent: Vec<String> = server.only_request().json()["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            format!(
                "{}={}",
                g["scope"].as_str().unwrap(),
                g["level"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(sent, grants);
}

#[test]
fn a_permission_alone_sends_no_grants_key() {
    let server = Server::start(team_routes());
    hippius(
        &server,
        &["members", "update", "7", "--manage-team", "true", "--yes"],
    )
    .ok();
    hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--billing-permission",
            "false",
            "--yes",
        ],
    )
    .ok();
    let both = [
        "members",
        "update",
        "7",
        "--manage-team",
        "false",
        "--billing-permission",
        "true",
        "--yes",
    ];
    hippius(&server, &both).ok();
    let bodies: Vec<Value> = server.requests().iter().map(Recorded::json).collect();
    assert_eq!(
        bodies,
        [
            json!({"can_manage_team": true}),
            json!({"can_billing": false}),
            json!({"can_manage_team": false, "can_billing": true}),
        ]
    );
}

/// `cli::account::tests` holds every refused value; this pins the `usage` it becomes.
#[test]
fn a_permission_takes_only_true_or_false() {
    let server = Server::start(team_routes());
    let argv = [
        "members",
        "update",
        "7",
        "--billing-permission",
        "yes",
        "--yes",
    ];
    let error = hippius(&server, &argv).fails(2, "usage");
    assert_eq!(
        error["message"],
        "invalid value `yes` for `--billing-permission <BOOL>` \
         [possible values: `true`, `false`]"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn grant_none_sends_an_empty_list() {
    let server = Server::start(team_routes());
    hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--grant",
            "none",
            "--yes",
            "--remove-others",
        ],
    )
    .ok();
    assert_eq!(server.only_request().json(), json!({"grants": []}));
}

#[test]
fn grant_none_beside_another_grant_is_refused_without_a_request() {
    let server = Server::start(team_routes());
    for grants in [
        &["--grant", "none", "--grant", "vms=admin"][..],
        &["--grant", "vms=admin", "--grant", "none"],
        &["--grant", "none", "--grant", "none"],
    ] {
        for command in [
            &["members", "update", "7"][..],
            &["invites", "create", "--email", "a@b.co"],
        ] {
            let mut argv = command.to_vec();
            argv.extend(grants);
            argv.push("--yes");
            let error = hippius(&server, &argv).fails(2, "usage");
            assert_eq!(
                error["message"],
                "`--grant none` cannot be combined with another `--grant`"
            );
            assert_eq!(
                error["hint"],
                "pass `--grant none` alone to remove every grant"
            );
        }
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_scope_given_twice_is_refused_without_a_request() {
    let server = Server::start(team_routes());
    let argv = [
        "members",
        "update",
        "7",
        "--grant",
        "vms=admin",
        "--grant",
        "vms=viewer",
        "--yes",
    ];
    let error = hippius(&server, &argv).fails(2, "usage");
    assert_eq!(
        error["message"],
        "`--grant` names the scope `vms` more than once"
    );
    assert_eq!(error["hint"], "pass each scope once");
    assert!(server.requests().is_empty());
}

#[test]
fn an_update_with_nothing_to_change_is_usage_without_a_request() {
    let server = Server::start(team_routes());
    let error = hippius(&server, &["members", "update", "7", "--yes"]).fails(2, "usage");
    assert_eq!(
        error["message"],
        "`hippius account members update` was given nothing to change"
    );
    assert_eq!(
        error["hint"],
        "pass `--grant`, `--manage-team`, or `--billing-permission`"
    );
    assert!(server.requests().is_empty());
}

/// `cli::account::tests` holds every refused grant, id, and address, in both commands that take
/// each; these pin the `usage` a refusal becomes and that nothing is sent.
#[test]
fn a_bad_grant_is_usage_without_a_request_and_lists_the_valid_values() {
    let server = Server::start(team_routes());
    for command in [
        &["members", "update", "7"][..],
        &["invites", "create", "--email", "a@b.co"],
    ] {
        let argv = [command, &["--grant", "drive=admin", "--yes"]].concat();
        let error = hippius(&server, &argv).fails(2, "usage");
        assert_eq!(
            error["message"],
            "invalid value `drive=admin` for `--grant <SCOPE=LEVEL>`: `drive` is not a grant \
             scope: use `vms`, `databases`, `kubernetes`, `runners`, `s3`, `cdn`, `dns`, \
             `network`, `compute:*`, `storage:*`, or `billing`",
            "{argv:?}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_bad_id_is_usage_without_a_request() {
    let server = Server::start(team_routes());
    for (command, says) in [
        (
            &["members", "update", "7/", "--billing-permission", "true"][..],
            "a member id is a whole number, from `hippius account members list`",
        ),
        (
            &["members", "delete", "7/"],
            "a member id is a whole number, from `hippius account members list`",
        ),
        (
            &["invites", "revoke", "7/"],
            "an invite id is a whole number, from `hippius account invites list`",
        ),
    ] {
        let argv = [command, &["--yes"]].concat();
        let error = hippius(&server, &argv).fails(2, "usage");
        let message = error["message"].as_str().expect("the message is a string");
        assert!(message.ends_with(says), "{argv:?}: {message}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_bad_email_is_usage_without_a_request() {
    let server = Server::start(team_routes());
    let long = format!("{}@example.com", "a".repeat(243));
    let error =
        hippius(&server, &["invites", "create", "--email", &long, "--yes"]).fails(2, "usage");
    let message = error["message"].as_str().expect("the message is a string");
    assert!(
        message.ends_with("an email address is `name@domain`, such as `ana@example.com`"),
        "{message}"
    );
    assert!(server.requests().is_empty());
    let longest = format!("{}@example.com", "a".repeat(242));
    hippius(
        &server,
        &["invites", "create", "--email", &longest, "--yes"],
    )
    .ok();
    assert_eq!(server.only_request().json()["email"], longest);
}

#[test]
fn every_write_needs_yes_and_sends_nothing_without_it() {
    let server = Server::start(team_routes());
    let cases: [(&[&str], &str); 6] = [
        (
            &[
                "members",
                "update",
                "7",
                "--grant",
                "vms=operator",
                "--grant",
                "s3=viewer",
                "--remove-others",
            ],
            "update the member `7`: replace every grant with `vms=operator` and `s3=viewer`",
        ),
        (
            &[
                "members",
                "update",
                "7",
                "--grant",
                "none",
                "--manage-team",
                "true",
                "--remove-others",
            ],
            "update the member `7`: remove every grant and set `can_manage_team` to `true`",
        ),
        (
            &["members", "delete", "7"],
            "remove the member `7` from the team",
        ),
        (
            &["invites", "create", "--email", "bo@example.com"],
            "email an invite to `bo@example.com` that grants nothing",
        ),
        (
            &[
                "invites",
                "create",
                "--email",
                "bo@example.com",
                "--grant",
                "s3=admin",
                "--billing-permission",
                "true",
                "--manage-team",
                "true",
            ],
            concat!(
                "email an invite to `bo@example.com` that grants `s3=admin`, ",
                "`can_manage_team`, and `can_billing`"
            ),
        ),
        (&["invites", "revoke", "3"], "revoke the invite `3`"),
    ];
    for (args, what) in cases {
        let error = hippius(&server, args).fails(2, "confirmation_required");
        assert_eq!(
            error["message"],
            format!("this would {what}, and `--yes` was not passed"),
            "{args:?}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_membership_names_the_account_in_the_confirmation() {
    let server = Server::start(team_routes());
    let error = Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["account", "members", "delete", "7"])
        .fails(2, "confirmation_required");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains(MEMBER), "{message}");
    assert!(server.requests().is_empty());
}

#[test]
fn dry_run_shows_each_request_and_sends_nothing() {
    let server = Server::start(vec![]);
    let dry = |args: &[&str]| {
        let mut argv = vec!["account"];
        argv.extend(args);
        argv.push("--dry-run");
        Hippius::against(&Home::new(), &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&argv)
            .dry_ok()
    };
    let described = |method: &str, path: &str, body: Value| {
        json!({
            "method": method,
            "url": format!("{}/api/accounts/{path}", server.url()),
            "account_header": MEMBER,
            "project_header": null,
            "billing_header": null,
            "body": body,
        })
    };
    // A command that sends one request lists it alone in `requests`.
    let request = |method: &str, path: &str, body: Value| {
        crate::common::one_request_dry_run(described(method, path, body))
    };
    assert_eq!(
        dry(&[
            "members",
            "update",
            "7",
            "--grant",
            "cdn=admin",
            "--billing-permission",
            "true"
        ]),
        {
            // A grant update reads the member's grants first, to refuse one it would remove.
            let patch = described(
                "PATCH",
                "members/7/",
                json!({"grants": [{"scope": "cdn", "level": "admin"}], "can_billing": true}),
            );
            let read = described("GET", "members/", Value::Null);
            json!({ "dry_run": true, "reads_first": read, "requests": [read, patch] })
        }
    );
    assert_eq!(
        dry(&["invites", "create", "--email", "bo@example.com"]),
        request(
            "POST",
            "invites/",
            json!({
                "email": "bo@example.com",
                "grants": [],
                "can_manage_team": false,
                "can_billing": false,
            })
        )
    );
    assert_eq!(
        dry(&[
            "invites",
            "create",
            "--email",
            "bo@example.com",
            "--grant",
            "storage:*=viewer",
            "--manage-team",
            "true",
            "--billing-permission",
            "false",
        ]),
        request(
            "POST",
            "invites/",
            json!({
                "email": "bo@example.com",
                "grants": [{"scope": "storage:*", "level": "viewer"}],
                "can_manage_team": true,
                "can_billing": false,
            })
        )
    );
    assert_eq!(
        dry(&["members", "delete", "7"]),
        request("DELETE", "members/7/", Value::Null)
    );
    assert_eq!(
        dry(&["invites", "revoke", "3"]),
        request("DELETE", "invites/3/", Value::Null)
    );
    assert!(server.requests().is_empty());
}

#[test]
fn these_team_commands_dry_run_without_a_token_or_a_request() {
    let server = Server::start(vec![]);
    for args in EVERY_COMMAND {
        let mut argv = vec!["account"];
        argv.extend(args);
        argv.push("--dry-run");
        let doc = Hippius::tokenless(&Home::new(), &server).run(&argv).ok();
        assert_eq!(doc["dry_run"], true, "{args:?}");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_membership_sends_the_account_header_on_every_team_route() {
    let server = Server::start(team_routes());
    for args in EVERY_COMMAND {
        let mut argv = vec!["account"];
        argv.extend(args);
        argv.push("--yes");
        Hippius::against(&Home::new(), &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&argv)
            .ok();
    }
    let requests = server.requests();
    assert_eq!(requests.len(), EVERY_COMMAND.len());
    for request in requests {
        assert_eq!(
            request.header("x-hippius-account"),
            Some(MEMBER),
            "{} {}",
            request.method,
            request.target
        );
    }
}

#[test]
fn the_own_account_sends_no_account_header() {
    let server = Server::start(team_routes());
    for args in EVERY_COMMAND {
        let mut argv = vec!["account"];
        argv.extend(args);
        argv.extend(["--yes", "--account", "self"]);
        Hippius::against(&Home::new(), &server).run(&argv).ok();
    }
    let requests = server.requests();
    assert_eq!(requests.len(), EVERY_COMMAND.len());
    assert!(
        requests
            .iter()
            .all(|r| r.header("x-hippius-account").is_none())
    );
}

#[test]
fn a_204_prints_the_document_the_plan_names() {
    let server = Server::start(team_routes());
    assert_eq!(
        hippius(&server, &["members", "delete", "7", "--yes"]).ok(),
        json!({"id": 7, "deleted": true})
    );
    assert_eq!(
        hippius(&server, &["invites", "revoke", "3", "--yes"]).ok(),
        json!({"id": 3, "revoked": true})
    );
    let shown = text(&server, &["invites", "revoke", "3", "--yes"]);
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(shown.stdout().contains("revoked"), "{}", shown.stdout());
    let methods: Vec<String> = server.requests().iter().map(|r| r.method.clone()).collect();
    assert_eq!(methods, ["DELETE", "DELETE", "DELETE"]);
}

#[test]
fn a_delete_that_answers_a_body_prints_it() {
    let server = Server::start(vec![route_of(
        &account::MEMBER_DELETE,
        [&7],
        Reply::json(200, r#"{"detail":"removed"}"#),
    )]);
    assert_eq!(
        hippius(&server, &["members", "delete", "7", "--yes"]).ok(),
        json!({"detail": "removed"})
    );
}

#[test]
fn invites_create_prints_the_invite() {
    let server = Server::start(team_routes());
    let argv = [
        "invites",
        "create",
        "--email",
        "bo@example.com",
        "--grant",
        "s3=admin",
        "--billing-permission",
        "true",
        "--yes",
    ];
    let doc = hippius(&server, &argv).ok();
    assert_eq!(doc["email_sent"], true);
    assert_eq!(
        server.only_request().json(),
        json!({
            "email": "bo@example.com",
            "grants": [{"scope": "s3", "level": "admin"}],
            "can_manage_team": false,
            "can_billing": true,
        })
    );
    let shown = text(&server, &argv);
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(shown.stdout().contains("email_sent"), "{}", shown.stdout());
}

#[test]
fn a_team_refusal_passes_through_by_its_code() {
    let refusal = |code: &str| {
        Reply::json(
            403,
            &format!(r#"{{"code":"{code}","error":"not allowed"}}"#),
        )
    };
    let server = Server::start(vec![
        route_of(
            &account::MEMBER_UPDATE,
            [&7],
            refusal("team_management_required"),
        ),
        route_of(&account::MEMBER_DELETE, [&7], refusal("owner_only")),
    ]);
    let error = hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--grant",
            "none",
            "--yes",
            "--remove-others",
        ],
    )
    .fails(1, "team_management_required");
    assert_eq!(error["http_status"], 403);
    assert_eq!(error["side_effects"], "none");
    hippius(&server, &["members", "delete", "7", "--yes"]).fails(1, "owner_only");
}

#[test]
fn an_invite_refusal_keeps_the_server_body_in_details() {
    for (status, code) in [(400, "validation"), (409, "conflict")] {
        let body = r#"{"error":"the team is full","detail":{"limit":50}}"#;
        let server = Server::start(vec![route_of(
            &account::INVITE_CREATE,
            [],
            Reply::json(status, body),
        )]);
        let error = hippius(
            &server,
            &["invites", "create", "--email", "bo@example.com", "--yes"],
        )
        .fails(1, code);
        assert_eq!(
            error["details"],
            serde_json::from_str::<Value>(body).unwrap()
        );
        assert_eq!(error["side_effects"], "none");
    }
}

#[test]
fn team_commands_need_a_token() {
    let server = Server::start(vec![]);
    for args in EVERY_COMMAND {
        let mut argv = vec!["account"];
        argv.extend(args);
        argv.push("--yes");
        Hippius::tokenless(&Home::new(), &server)
            .run(&argv)
            .fails(1, "auth");
    }
    assert!(server.requests().is_empty());
}
/// The whole-list guard: the member has `vms=viewer`, so `--grant`s that leave it out, or give
/// `vms` another level, are refused without `--remove-others` after the read, and the
/// PATCH is never sent.
#[test]
fn update_that_drops_a_grant_is_refused_without_remove_others() {
    for grants in [
        &["--grant", "s3=admin"][..],
        &["--grant", "vms=admin"],
        &["--grant", "none"],
    ] {
        let server = Server::start(team_routes());
        let mut argv = vec!["members", "update", "7"];
        argv.extend(grants);
        argv.push("--yes");
        let error = hippius(&server, &argv).fails(2, "remove_others_required");
        assert_eq!(
            error["message"],
            "this would remove 1 grant that the member `7` has now, and `--remove-others` was \
             not passed"
        );
        assert_eq!(
            error["hint"],
            format!(
                "run `hippius account {} --remove-others` to remove `vms=viewer`",
                argv.join(" ")
            )
        );
        assert_eq!(server.targets(), ["GET /api/accounts/members/"]);
        argv.push("--remove-others");
        hippius(&server, &argv).ok();
        assert_eq!(server.requests().len(), 2, "{grants:?}");
        assert_eq!(server.requests()[1].method, "PATCH");
    }
}

/// Grants that keep `vms=viewer` read the member, then send the PATCH; both carry the
/// membership header.
#[test]
fn update_that_keeps_every_grant_reads_then_patches() {
    let server = Server::start(team_routes());
    let argv = [
        "account",
        "members",
        "update",
        "7",
        "--grant",
        "s3=admin",
        "--grant",
        "vms=viewer",
        "--yes",
    ];
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&argv)
        .ok();
    assert_eq!(
        server.targets(),
        [
            "GET /api/accounts/members/",
            "PATCH /api/accounts/members/7/"
        ]
    );
    for request in server.requests() {
        assert_eq!(request.header("x-hippius-account"), Some(MEMBER));
    }
}

/// A member the list does not hold is `not_found` with no PATCH: the guard fails closed, so
/// a list that keys its members another way than the route cannot turn it off.
#[test]
fn update_of_a_member_not_in_the_list_is_not_found_without_a_patch() {
    let mut routes = team_routes();
    routes.push(route_of(
        &account::MEMBER_UPDATE,
        [&8],
        Reply::json(200, ONE_MEMBER),
    ));
    let server = Server::start(routes);
    let error = hippius(
        &server,
        &["members", "update", "8", "--grant", "vms=viewer", "--yes"],
    )
    .fails(1, "not_found");
    assert_eq!(error["message"], "no member with id `8`");
    assert_eq!(
        error["hint"],
        "run `hippius account members list` to see what exists"
    );
    assert_eq!(server.targets(), ["GET /api/accounts/members/"]);
}

/// A members answer without the shape the guard reads ends the update before the PATCH.
#[test]
fn update_whose_read_has_another_shape_is_internal_without_a_patch() {
    for answer in [
        r#"{"owner":{}}"#,
        r#"{"members":{}}"#,
        r#"{"members":[{"id":7}]}"#,
        r#"{"members":[{"id":7,"grants":{}}]}"#,
        r#"{"members":[{"id":7,"grants":[{"scope":"vms"}]}]}"#,
        r#"{"members":[{"id":7,"grants":[{"level":"viewer"}]}]}"#,
        r#"{"members":[{"id":7,"grants":[{"scope":"vms","level":1}]}]}"#,
        // A grant on a project the guard cannot read would pass as account-wide, and a new
        // list could then widen it without `--remove-others`.
        r#"{"members":[{"id":7,"grants":[{"scope":"vms","level":"viewer","project":12}]}]}"#,
        r#"{"members":[{"id":7,"grants":[{"scope":"vms","level":"viewer","billing":true}]}]}"#,
        r#"{"members":[{"id":7,"grants":[{"scope":"vms","level":"viewer","project_id":"p"}]}]}"#,
        r#"{"members":[{"id":7,"grants":["vms=viewer"]}]}"#,
        r#"{"members":[{"id":7,"grants":[{"scope":"vms","level":"viewer","project":"p","billing":"b"}]}]}"#,
    ] {
        let server = Server::start(vec![
            route_of(&account::MEMBERS, [], Reply::json(200, answer)),
            route_of(&account::MEMBER_UPDATE, [&7], Reply::json(200, ONE_MEMBER)),
        ]);
        let error = hippius(
            &server,
            &["members", "update", "7", "--grant", "vms=viewer", "--yes"],
        )
        .fails(1, "internal");
        assert_eq!(
            error["message"],
            "cannot list the team members: the API answered with a shape `hippius` does not read",
            "{answer}"
        );
        assert_eq!(server.targets(), ["GET /api/accounts/members/"], "{answer}");
    }
}

#[test]
fn remove_others_needs_a_grant_and_its_dry_run_reads_nothing() {
    let server = Server::start(team_routes());
    hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--billing-permission",
            "true",
            "--remove-others",
        ],
    )
    .fails(2, "usage");
    let doc = hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--grant",
            "none",
            "--remove-others",
            "--dry-run",
        ],
    )
    .ok();
    assert_eq!(draft(&doc)["method"], "PATCH");
    assert!(doc.get("reads_first").is_none(), "{doc}");
    // One request goes out, so `requests` is that request alone.
    assert_eq!(doc["requests"].as_array().map(Vec::len), Some(1), "{doc}");
    assert_eq!(doc["requests"][0]["method"], "PATCH", "{doc}");
    // A permission alone sends no grants, so its dry run names no read either.
    let doc = hippius(
        &server,
        &[
            "members",
            "update",
            "7",
            "--billing-permission",
            "true",
            "--dry-run",
        ],
    )
    .ok();
    assert!(doc.get("reads_first").is_none(), "{doc}");
    assert_eq!(doc["requests"].as_array().map(Vec::len), Some(1), "{doc}");
    assert!(server.requests().is_empty());
}

/// A grant names one project or billing account with `@ID`, and goes out with the key the
/// console sends; one scope may be given once per project.
#[test]
fn a_grant_on_one_project_or_billing_account_sends_its_id() {
    let server = Server::start(team_routes());
    let other = "proj_ffffffffffffffffffff";
    let grants = [
        format!("vms=operator@{PROJECT}"),
        format!("vms=viewer@{other}"),
        "vms=viewer".to_owned(),
        format!("billing=admin@{BILLING}"),
        "billing=viewer".to_owned(),
    ];
    let mut argv = vec!["invites", "create", "--email", "a@b.co", "--yes"];
    for grant in &grants {
        argv.extend(["--grant", grant]);
    }
    hippius(&server, &argv).ok();
    assert_eq!(
        server.only_request().json()["grants"],
        json!([
            {"scope": "vms", "level": "operator", "project": PROJECT},
            {"scope": "vms", "level": "viewer", "project": other},
            {"scope": "vms", "level": "viewer"},
            {"scope": "billing", "level": "admin", "billing": BILLING},
            {"scope": "billing", "level": "viewer"},
        ])
    );
    let twice = format!("vms=admin@{PROJECT}");
    let error = hippius(
        &server,
        &[
            "members", "update", "7", "--grant", &twice, "--grant", &twice, "--yes",
        ],
    )
    .fails(2, "usage");
    assert_eq!(
        error["message"],
        format!("`--grant` names the scope `vms` on `{PROJECT}` more than once")
    );
    assert_eq!(server.requests().len(), 1);
}

/// The guard compares a grant with the project it names: replacing a grant limited to a
/// project with the same level account-wide removes the limited one, so it is refused
/// without `--remove-others`, and the confirmation names each grant with its id. A null
/// `billing` beside the project is read as no billing account.
#[test]
fn the_guard_tells_a_grant_on_a_project_from_one_on_the_account() {
    let members = format!(
        concat!(
            r#"{{"owner":{{"id":"u1"}},"members":[{{"id":7,"grants":["#,
            r#"{{"scope":"vms","level":"operator","project":"{}","billing":null}}]}}]}}"#
        ),
        PROJECT
    );
    let server = Server::start(vec![
        route_of(&account::MEMBERS, [], Reply::json(200, &members)),
        route_of(&account::MEMBER_UPDATE, [&7], Reply::json(200, ONE_MEMBER)),
    ]);
    let error = hippius(
        &server,
        &["members", "update", "7", "--grant", "vms=operator", "--yes"],
    )
    .fails(2, "remove_others_required");
    assert!(
        error["hint"]
            .as_str()
            .unwrap()
            .ends_with(&format!("to remove `vms=operator@{PROJECT}`")),
        "{error}"
    );
    assert_eq!(server.targets(), ["GET /api/accounts/members/"]);
    let kept = format!("vms=operator@{PROJECT}");
    let doc = hippius(
        &server,
        &["members", "update", "7", "--grant", &kept, "--dry-run"],
    )
    .ok();
    assert_eq!(
        draft(&doc)["body"]["grants"],
        json!([{"scope": "vms", "level": "operator", "project": PROJECT}])
    );
    hippius(
        &server,
        &["members", "update", "7", "--grant", &kept, "--yes"],
    )
    .ok();
    assert_eq!(server.requests().len(), 3);
}

/// One audit event, as the console's types name its fields.
const AUDIT_EVENT: &str = concat!(
    r#"{"id":1000,"actor":"ana@example.com","actor_id":"acct_9f8e7d6c5b4a39281706","#,
    r#""action":"compute-vm-stop:POST","target_type":"vm_id","target_id":"vm-1","#,
    r#""detail":{},"ip":"203.0.113.7","created_at":"2026-10-06T10:05:00Z"}"#
);

/// The audit route answering `body` to the page `query` asks for (`""` or `?before=<n>`).
fn audit(query: &str, body: &str) -> Route {
    route(
        "GET",
        &format!("/api/accounts/audit/{query}"),
        Reply::json(200, body),
    )
}

#[test]
fn audit_trail_reads_one_page_by_the_before_cursor() {
    let first = format!(r#"{{"results":[{AUDIT_EVENT}],"next_before":1000}}"#);
    let server = Server::start(vec![
        audit(
            "?before=1000",
            r#"{"results":[{"id":999}],"next_before":null}"#,
        ),
        audit("", &first),
    ]);
    let doc = hippius(&server, &["audit-trail"]).ok();
    assert_eq!(
        doc,
        json!({
            "items": [serde_json::from_str::<Value>(AUDIT_EVENT).unwrap()],
            "next_page_token": "1000",
        })
    );
    let next = hippius(&server, &["audit-trail", "--page-token", "1000"]).ok();
    assert_eq!(
        next,
        json!({"items": [{"id": 999}], "next_page_token": null})
    );
    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        ["/api/accounts/audit/", "/api/accounts/audit/?before=1000"]
    );
    let shown = text(&server, &["audit-trail"]);
    assert_eq!(shown.code(), Some(0), "{}", shown.stderr());
    assert!(
        shown.stdout().contains("compute-vm-stop:POST"),
        "{}",
        shown.stdout()
    );
}

#[test]
fn audit_trail_all_follows_the_cursor_until_it_is_null() {
    let server = Server::start(vec![
        audit("?before=3", r#"{"results":[{"id":2}],"next_before":2}"#),
        audit("?before=2", r#"{"results":[{"id":1}],"next_before":null}"#),
        audit("", r#"{"results":[{"id":3}],"next_before":3}"#),
    ]);
    let all = hippius(&server, &["audit-trail", "--all"]).ok();
    assert_eq!(all, json!([{"id": 3}, {"id": 2}, {"id": 1}]));
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn audit_trail_refuses_a_limit_a_bad_token_and_an_answer_that_is_not_a_cursor_page() {
    let server = Server::start(vec![]);
    for args in [
        &["audit-trail", "--limit", "5"][..],
        &["audit-trail", "--page-token", "abc"],
        &["audit-trail", "--page-token", "-1"],
        &["audit-trail", "--page-token", "3", "--all"],
    ] {
        hippius(&server, args).fails(2, "usage");
    }
    assert!(server.requests().is_empty());
    for body in [
        r#"{"results":[],"next_before":"812"}"#,
        r#"{"results":[]}"#,
        r#"{"count":0,"next":null,"previous":null,"results":[]}"#,
        "[]",
    ] {
        let odd = Server::start(vec![audit("", body)]);
        hippius(&odd, &["audit-trail"]).fails(1, "internal");
    }
}

/// The trail is the selected account's: a member sends the account, and only the owner or a
/// member with Manage the team may read it, which the server says by its code.
#[test]
fn audit_trail_acts_in_the_selected_account_and_passes_a_refusal_through() {
    let empty = r#"{"results":[],"next_before":null}"#;
    let server = Server::start(vec![audit("", empty)]);
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["account", "audit-trail"])
        .ok();
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
    for (code, status) in [("team_management_required", 403), ("not_a_member", 403)] {
        let refused = Server::start(vec![route(
            "GET",
            "/api/accounts/audit/",
            Reply::json(status, &format!(r#"{{"code":"{code}","error":"no"}}"#)),
        )]);
        let error = hippius(&refused, &["audit-trail"]).fails(1, code);
        assert_eq!(error["http_status"], status);
        assert_eq!(error["side_effects"], "none");
    }
    for (variable, value, code) in [
        ("HIPPIUS_PROJECT", PROJECT, "project_scope_unsupported"),
        ("HIPPIUS_BILLING", BILLING, "billing_scope_unsupported"),
    ] {
        Hippius::against(&Home::new(), &server)
            .env(variable, value)
            .run(&["account", "audit-trail"])
            .fails(2, code);
    }
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn audit_trail_needs_a_token_and_dry_runs_its_get() {
    let server = Server::start(vec![]);
    Hippius::tokenless(&Home::new(), &server)
        .run(&["account", "audit-trail"])
        .fails(1, "auth");
    for (args, path) in [
        (&["account", "audit-trail"][..], "/api/accounts/audit/"),
        (
            &["account", "audit-trail", "--page-token", "1000"],
            "/api/accounts/audit/?before=1000",
        ),
    ] {
        let argv = [&["--dry-run"][..], args].concat();
        let doc = Hippius::tokenless(&Home::new(), &server).run(&argv).ok();
        assert_eq!(doc["requests"].as_array().unwrap().len(), 1, "{args:?}");
        assert_eq!(draft(&doc)["method"], "GET");
        assert_eq!(draft(&doc)["url"], format!("{}{path}", server.url()));
    }
    assert!(server.requests().is_empty());
}
