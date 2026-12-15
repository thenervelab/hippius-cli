//! `hippius s3 plans`, `subscription`, `buckets`, `tokens`, and `configure`.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use hippius::routes::s3;
use serde_json::json;

use crate::common::{
    BILLING, Hippius, Home, MEMBER, PROJECT, Reply, Server, command, draft, permission_bits_apply,
    route, route_of,
};

/// A secret the server returns once. Tests assert where it may and may not appear.
const SECRET: &str = "s3cr3t-QZ7-only-once";
const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

fn created() -> String {
    format!(
        concat!(
            r#"{{"accessKeyId":"hip_NEW1","secret":"{SECRET}","id":"{ID}","name":"ci","#,
            r#""status":"active","createdAt":"t","expiresAt":null}}"#
        ),
        SECRET = SECRET,
        ID = ID
    )
}

#[test]
fn plans_are_the_catalog_object_and_need_no_token() {
    let body = r#"{"plans":[{"code":"pro"}],"pay_as_you_go":{"price_per_tb_month":6}}"#;
    let server = Server::start(vec![route_of(&s3::PLANS, [], Reply::json(200, body))]);
    let doc = Hippius::tokenless(&Home::new(), &server)
        .run(&["s3", "plans"])
        .ok();
    assert_eq!(doc["pay_as_you_go"]["price_per_tb_month"], 6);
    assert_eq!(doc.get("items"), None, "an object answer is not wrapped");
    assert_eq!(server.only_request().header("authorization"), None);
}

#[test]
fn subscription_routes_send_the_account_header_for_a_membership() {
    let server = Server::start(vec![
        route_of(
            &s3::SUBSCRIPTION,
            [],
            Reply::json(200, r#"{"active":false,"mode":"pay_as_you_go"}"#),
        ),
        route_of(
            &s3::SUBSCRIBE,
            [],
            Reply::json(
                403,
                r#"{"code":"owner_only","error":"Only the owner can do this."}"#,
            ),
        ),
    ]);
    let home = Home::new();
    Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "subscription", "get"])
        .ok();
    let error = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "subscription", "subscribe", "--plan", "pro", "--yes"])
        .fails(1, "owner_only");
    assert_eq!(
        error["message"],
        "cannot buy the S3 plan `pro`: the API says `Only the owner can do this.`"
    );
    for request in server.requests() {
        assert_eq!(request.header("x-hippius-account"), Some(MEMBER));
    }
}

#[test]
fn subscribe_sends_plan_and_rail_and_change_sends_plan_only() {
    let server = Server::start(vec![
        route_of(&s3::SUBSCRIBE, [], Reply::json(201, r#"{"active":true}"#)),
        route_of(
            &s3::SUBSCRIPTION_CHANGE,
            [],
            Reply::json(200, r#"{"plan":"business"}"#),
        ),
    ]);
    let home = Home::new();
    Hippius::against(&home, &server)
        .run(&[
            "s3",
            "subscription",
            "subscribe",
            "--plan",
            "enterprise",
            "--yes",
        ])
        .ok();
    Hippius::against(&home, &server)
        .run(&[
            "s3",
            "subscription",
            "change",
            "--plan",
            "business",
            "--yes",
        ])
        .ok();
    let requests = server.requests();
    let sent: Vec<(&str, &str)> = requests
        .iter()
        .map(|r| (r.method.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        sent,
        [
            ("POST", "/api/s3/subscription/"),
            ("PATCH", "/api/s3/subscription/"),
        ]
    );
    assert_eq!(
        requests[0].json(),
        json!({"plan": "enterprise", "rail": "credits"})
    );
    assert_eq!(requests[1].json(), json!({"plan": "business"}));
}

/// The plans are the server's (owner decisions D5 and D22): a code of the plan shape is sent
/// as given, with no read of the catalog first, and the server judges it. A dry run lists the
/// write alone. A code that is not of the shape is refused before anything is sent.
#[test]
fn a_plan_code_is_sent_as_given_and_the_server_judges_it() {
    let server = Server::start(vec![
        route_of(&s3::SUBSCRIBE, [], Reply::json(201, r#"{"active":true}"#)),
        route_of(
            &s3::SUBSCRIPTION_CHANGE,
            [],
            Reply::json(400, r#"{"error":"Unknown plan."}"#),
        ),
    ]);
    let home = Home::new();
    let subscribe = |plan: &str| {
        Hippius::against(&home, &server).run(&[
            "s3",
            "subscription",
            "subscribe",
            "--plan",
            plan,
            "--yes",
        ])
    };
    subscribe("team").ok();
    assert_eq!(server.only_request().json()["plan"], "team");
    let error = Hippius::against(&home, &server)
        .run(&["s3", "subscription", "change", "--plan", "gold", "--yes"])
        .fails(1, "validation");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .ends_with("the API says `Unknown plan.`"),
        "{error}"
    );
    let methods: Vec<String> = server.requests().iter().map(|r| r.method.clone()).collect();
    assert_eq!(methods, ["POST", "PATCH"]);

    let doc = Hippius::against(&home, &server)
        .run(&[
            "s3",
            "subscription",
            "subscribe",
            "--plan",
            "gold",
            "--dry-run",
        ])
        .ok();
    let sent: Vec<&str> = doc["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["method"].as_str().unwrap())
        .collect();
    assert_eq!(sent, ["POST"]);
    assert_eq!(server.requests().len(), 2);
    let error = subscribe("Pro").fails(2, "usage");
    assert!(
        error["message"].as_str().unwrap().contains(
            "an S3 plan is a code of lowercase letters, digits, `.`, and `-`, such as `pro`, \
             `business`, or `enterprise`"
        ),
        "{error}"
    );
}

/// Swagger `s3_subscription_partial_update`: a PATCH is a plan change, a funding switch,
/// or an overage cap, one at a time, each confirmed.
#[test]
fn a_card_checkout_and_a_cancel_note_only_in_text_mode() {
    let server = Server::start(vec![
        route_of(
            &s3::SUBSCRIBE,
            [],
            Reply::json(
                202,
                r#"{"checkout_url":"https://checkout.example/s3","intent_id":"i-2"}"#,
            ),
        ),
        route_of(
            &s3::SUBSCRIPTION_CANCEL,
            [],
            Reply::json(202, r#"{"status":"cancel_submitted"}"#),
        ),
    ]);
    let home = Home::new();
    let card = [
        "s3",
        "subscription",
        "subscribe",
        "--plan",
        "pro",
        "--pay-from",
        "card",
        "--yes",
    ];
    let json_run = Hippius::against(&home, &server).run(&card);
    assert_eq!(json_run.stderr(), "");
    // The one field hippius adds: the command that goes on with the flow.
    assert_eq!(
        json_run.json(),
        json!({
            "checkout_url": "https://checkout.example/s3",
            "intent_id": "i-2",
            "next_step": format!("hippius --api-url {} s3 subscription checkout i-2", server.url())
        })
    );
    assert_eq!(server.requests()[0].json()["rail"], "card");
    let mut text = vec!["--output", "text"];
    text.extend(card);
    let text_run = Hippius::against(&home, &server).run(&text);
    assert!(
        text_run.stderr().contains("`checkout_url` in the output")
            && text_run.stderr().contains(&format!(
                "`hippius --api-url {} s3 subscription checkout i-2`",
                server.url()
            )),
        "{}",
        text_run.stderr()
    );
    let cancel = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "s3",
        "subscription",
        "cancel",
        "--yes",
    ]);
    assert_eq!(cancel.code(), Some(0));
    assert!(
        cancel.stderr().contains(
            "note: once the cancel is confirmed, the plan stays until the end of the month paid \
             for, with no refund, and then the account is on pay as you go"
        ),
        "{}",
        cancel.stderr()
    );
    let quiet = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "--quiet",
        "s3",
        "subscription",
        "cancel",
        "--yes",
    ]);
    assert_eq!(quiet.stderr(), "");
}

#[test]
fn a_bodyless_checkout_says_nothing_was_bought() {
    let server = Server::start(vec![route_of(&s3::SUBSCRIBE, [], Reply::json(202, "{}"))]);
    let run = Hippius::against(&Home::new(), &server).run(&[
        "--output",
        "text",
        "s3",
        "subscription",
        "subscribe",
        "--plan",
        "pro",
        "--pay-from",
        "card",
        "--yes",
    ]);
    assert!(
        run.stderr()
            .starts_with("note: nothing has been bought yet")
    );
}

#[test]
fn subscription_writes_need_yes_and_send_nothing_without_it() {
    let server = Server::start(vec![]);
    for args in [
        &["s3", "subscription", "subscribe", "--plan", "pro"][..],
        &["s3", "subscription", "change", "--plan", "pro"],
        &["s3", "subscription", "cancel"],
    ] {
        Hippius::against(&Home::new(), &server)
            .run(args)
            .fails(2, "confirmation_required");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn cancel_maps_the_chain_errors() {
    for (status, code) in [
        (404, "not_found"),
        (422, "validation"),
        (425, "unavailable"),
        (503, "unavailable"),
    ] {
        let server = Server::start(vec![route_of(
            &s3::SUBSCRIPTION_CANCEL,
            [],
            Reply::json(status, "{}"),
        )]);
        Hippius::against(&Home::new(), &server)
            .run(&["s3", "subscription", "cancel", "--yes"])
            .fails(1, code);
    }
}

#[test]
fn buckets_list_create_and_delete() {
    let server = Server::start(vec![
        route_of(&s3::BUCKETS, [], Reply::json(200, r#"[{"name":"photos"}]"#)),
        route_of(
            &s3::BUCKET_CREATE,
            [],
            Reply::json(201, r#"{"name":"logs","region":"auto"}"#),
        ),
        route_of(&s3::BUCKET_DELETE, [&"logs"], Reply::json(204, "")),
    ]);
    let home = Home::new();
    let list = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "list"])
        .ok();
    assert_eq!(
        list,
        json!({"items": [{"name": "photos"}], "next_page_token": null})
    );
    Hippius::against(&home, &server)
        .run(&["s3", "buckets", "create", "logs", "--yes"])
        .ok();
    Hippius::against(&home, &server)
        .run(&["s3", "buckets", "create", "logs", "--region", "eu", "--yes"])
        .ok();
    let deleted = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "delete", "logs", "--yes"])
        .ok();
    assert_eq!(deleted, json!({"name": "logs", "deleted": true}));
    let requests = server.requests();
    assert_eq!(requests[1].json(), json!({"name": "logs"}));
    assert_eq!(requests[2].json(), json!({"name": "logs", "region": "eu"}));
    assert_eq!(requests[3].method, "DELETE");
}

/// Swagger's `{bucket, policy}`, with an S3 bucket policy that lets anyone read.
const ACL: &str = concat!(
    r#"{"bucket":"photos","policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","#,
    r#""Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::photos/*"]}]}}"#
);

#[test]
fn bucket_acl_prints_the_policy_as_sent_and_names_its_url_under_debug() {
    let server = Server::start(vec![route_of(
        &s3::BUCKET_ACL,
        [&"photos"],
        Reply::json(200, ACL),
    )]);
    let home = Home::new();
    let acl = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "acl", "get", "photos"])
        .ok();
    assert_eq!(
        acl,
        serde_json::from_str::<serde_json::Value>(ACL).expect("a JSON fixture")
    );
    let run =
        Hippius::against(&home, &server).run(&["s3", "buckets", "acl", "get", "photos", "--debug"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!(
            "debug: GET {}/api/objectstore/buckets/photos/acl/\ndebug: -> 200\n",
            server.url()
        )
    );
    let dry = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "acl", "get", "photos", "--dry-run"])
        .ok();
    assert_eq!(draft(&dry)["method"], "GET");
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn bucket_acl_refuses_a_bad_name_and_maps_its_errors() {
    let server = Server::start(vec![
        route_of(&s3::BUCKET_ACL, [&"gone"], Reply::not_found()),
        route_of(
            &s3::BUCKET_ACL,
            [&"odd"],
            Reply::json(400, r#"{"error":"NoSuchBucketPolicy"}"#),
        ),
    ]);
    let home = Home::new();
    for name in ["Logs", "a", "../x", "a..b", "a/b", "a?b"] {
        Hippius::against(&home, &server)
            .run(&["s3", "buckets", "acl", "get", name])
            .fails(2, "usage");
    }
    // The message names every rule, the `..` one included.
    let error = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "acl", "get", "a..b"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "invalid value `a..b` for `<BUCKET_NAME>`: a bucket name is 3 to 63 lowercase \
         letters, digits, `.`, and `-`, starts and ends with a letter or a digit, and has no \
         `..`, such as `my-bucket.2`"
    );
    assert!(server.requests().is_empty());
    let error = Hippius::against(&home, &server)
        .run(&["s3", "buckets", "acl", "get", "gone"])
        .fails(1, "not_found");
    assert_eq!(
        error["hint"],
        "run `hippius s3 buckets list` to see what exists"
    );
    Hippius::against(&home, &server)
        .run(&["s3", "buckets", "acl", "get", "odd"])
        .fails(1, "validation");
}

#[test]
fn bucket_acl_with_a_membership_sends_the_account_header() {
    let server = Server::start(vec![route_of(
        &s3::BUCKET_ACL,
        [&"photos"],
        Reply::json(200, ACL),
    )]);
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "buckets", "acl", "get", "photos"])
        .ok();
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
}

/// Swagger `objectstore_acl_list`: per bucket, the sub-token grants that apply, as a bare
/// array, printed as the list envelope.
#[test]
fn bucket_acl_list_is_an_envelope_of_the_account_view() {
    let view = concat!(
        r#"[{"bucket":"photos","grants":[{"token_access_key_id":"hip_A1B2","#,
        r#""actions":["read"],"prefixes":["public/"]}]}]"#
    );
    let server = Server::start(vec![route_of(&s3::ACLS, [], Reply::json(200, view))]);
    let doc = Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "buckets", "acl", "list"])
        .ok();
    let items: serde_json::Value = serde_json::from_str(view).expect("a JSON fixture");
    assert_eq!(doc, json!({"items": items, "next_page_token": null}));
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
}

/// A bucket policy S3 reads: anyone may get the objects under `public/`.
const POLICY: &str = concat!(
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","#,
    r#""Action":["s3:GetObject"],"Resource":["arn:aws:s3:::photos/public/*"]}]}"#
);

/// `acl update` replaces the bucket policy, which can publish the bucket, so it needs
/// `--public`, then `--remove-others`, then `--yes`, as `hippius api` does on the same route. A dry
/// run needs none of them.
#[test]
fn bucket_acl_update_needs_public_then_remove_others_then_yes() {
    let server = Server::start(vec![route_of(
        &s3::BUCKET_ACL_SET,
        [&"photos"],
        Reply::json(200, r#"{"bucket":"photos","updated":true}"#),
    )]);
    let home = Home::new();
    let policy = home.file("policy.json", POLICY.as_bytes());
    let policy = policy.to_str().unwrap();
    let hippius = |extra: &[&str]| {
        let update = [
            "s3",
            "buckets",
            "acl",
            "update",
            "photos",
            "--policy-file",
            policy,
        ];
        Hippius::against(&home, &server).run(&[&update[..], extra].concat())
    };
    let sent = json!({
        "policy": serde_json::from_str::<serde_json::Value>(POLICY).expect("a JSON fixture")
    });

    let error = hippius(&["--yes"]).fails(2, "public_required");
    assert_eq!(
        error["message"],
        "the policy may make the bucket `photos` readable by anyone, and `--public` was not \
         passed"
    );
    hippius(&["--yes", "--remove-others"]).fails(2, "public_required");
    let error = hippius(&["--yes", "--public"]).fails(2, "remove_others_required");
    assert_eq!(
        error["message"],
        "the policy replaces the whole policy of the bucket `photos`, removing every statement \
         it leaves out, and `--remove-others` was not passed"
    );
    let hint = error["hint"].as_str().unwrap();
    assert!(
        hint.ends_with("--yes --public --remove-others` to replace it whole"),
        "{hint}"
    );
    let error = hippius(&["--public", "--remove-others"]).fails(2, "confirmation_required");
    assert_eq!(
        error["message"],
        format!(
            "this would replace the whole policy of the bucket `photos` with the one in \
             `{policy}`, which can make it readable by anyone, and `--yes` was not passed"
        )
    );
    let dry = hippius(&["--dry-run"]).ok();
    assert_eq!(draft(&dry)["method"], "PUT");
    assert_eq!(draft(&dry)["body"], sent);
    // The write is the one request: the current policy is not read first.
    assert_eq!(dry["requests"].as_array().map(Vec::len), Some(1));
    assert!(server.requests().is_empty());

    let doc = hippius(&["--public", "--remove-others", "--yes"]).ok();
    assert_eq!(doc, json!({"bucket": "photos", "updated": true}));
    assert_eq!(server.only_request().json(), sent);
}

/// Swagger documents the answer as "Updated" with no body, so an empty answer prints what
/// was done.
#[test]
fn bucket_acl_update_answered_with_no_body_prints_what_it_did() {
    let server = Server::start(vec![route_of(
        &s3::BUCKET_ACL_SET,
        [&"photos"],
        Reply::bytes(200, "application/json", b""),
    )]);
    let home = Home::new();
    let policy = home.file("policy.json", POLICY.as_bytes());
    let doc = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&[
            "s3",
            "buckets",
            "acl",
            "update",
            "photos",
            "--policy-file",
            policy.to_str().unwrap(),
            "--public",
            "--remove-others",
            "--yes",
        ])
        .ok();
    assert_eq!(doc, json!({"bucket": "photos", "updated": true}));
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
}

/// What the API answers when S3 refuses the policy because the bucket blocks public
/// policies: the answer a new bucket gets, as the live API sent it.
const PUBLIC_POLICY_BLOCKED: &str = concat!(
    r#"{"detail":"An error occurred (AccessDenied) when calling the PutBucketPolicy "#,
    r#"operation: Access Denied"}"#
);

/// The hint for that refusal on the bucket `photos`.
const UNBLOCK_HINT: &str = concat!(
    "run `aws --profile <master-profile> s3api get-public-access-block --bucket photos ",
    "--endpoint-url https://s3.hippius.com`, and when `BlockPublicPolicy` is true, ",
    "`aws --profile <master-profile> s3api put-public-access-block --bucket photos ",
    "--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,",
    "BlockPublicPolicy=false,RestrictPublicBuckets=false --endpoint-url https://s3.hippius.com`, ",
    "then this command again; `<master-profile>` is an AWS profile with the account's S3 master ",
    "token, written by `hippius s3 configure --aws-profile <master-profile>`, as a sub token is ",
    "refused (`https://docs.hippius.com/storage/s3/advanced#make-a-bucket-or-object-public`)"
);

/// Runs `acl update photos` with every flag it needs against `reply`, and returns the error,
/// which exits 1 as every API refusal does.
fn acl_update_failing_with(reply: Reply, code: &str) -> serde_json::Value {
    let server = Server::start(vec![route_of(&s3::BUCKET_ACL_SET, [&"photos"], reply)]);
    let home = Home::new();
    let policy = home.file("policy.json", POLICY.as_bytes());
    Hippius::against(&home, &server)
        .run(&[
            "s3",
            "buckets",
            "acl",
            "update",
            "photos",
            "--policy-file",
            policy.to_str().expect("the test home path is UTF-8"),
            "--public",
            "--remove-others",
            "--yes",
        ])
        .fails(1, code)
}

/// A new bucket blocks public policies, as on AWS, so S3 refuses the policy and the API
/// passes the refusal on as a 400. The error stays the server's, and the hint names the S3
/// client calls that check the settings and turn the two flags off, for this bucket.
#[test]
fn bucket_acl_update_refused_by_block_public_access_hints_the_s3_calls() {
    let error = acl_update_failing_with(Reply::json(400, PUBLIC_POLICY_BLOCKED), "validation");
    assert_eq!(error["http_status"], 400);
    assert_eq!(error["side_effects"], "none");
    assert_eq!(error["retryable"], false);
    assert_eq!(
        error["details"],
        serde_json::from_str::<serde_json::Value>(PUBLIC_POLICY_BLOCKED).unwrap()
    );
    let message = error["message"].as_str().unwrap();
    assert!(
        message.ends_with(
            "the API says `An error occurred (AccessDenied) when calling the PutBucketPolicy \
             operation: Access Denied`"
        ),
        "{message}"
    );
    assert_eq!(error["hint"], UNBLOCK_HINT);
}

/// S3's own status for the refusal is 403: if the API passes it on, the hint stays.
#[test]
fn bucket_acl_update_refused_by_block_public_access_as_a_403_keeps_the_hint() {
    let error = acl_update_failing_with(Reply::json(403, PUBLIC_POLICY_BLOCKED), "permission");
    assert_eq!(error["http_status"], 403);
    assert_eq!(error["hint"], UNBLOCK_HINT);
}

/// Only that refusal gets the hint: another 400 or 403, an `AccessDenied` on another call,
/// another refusal of the same call, a 400 without a `detail`, and the same words under
/// another status keep the error as the server gave it.
#[test]
fn bucket_acl_update_other_refusals_get_no_block_public_access_hint() {
    let cases = [
        (
            r#"{"detail":"Policy has invalid resource"}"#,
            400,
            "validation",
        ),
        (
            r#"{"detail":"An error occurred (AccessDenied) when calling the GetBucketPolicy operation: Access Denied"}"#,
            400,
            "validation",
        ),
        (
            r#"{"detail":"An error occurred (MalformedPolicy) when calling the PutBucketPolicy operation: bad"}"#,
            400,
            "validation",
        ),
        (r#"{"policy":["required"]}"#, 400, "validation"),
        (
            r#"{"detail":"You do not have permission to perform this action."}"#,
            403,
            "permission",
        ),
        (PUBLIC_POLICY_BLOCKED, 422, "validation"),
        (PUBLIC_POLICY_BLOCKED, 409, "conflict"),
    ];
    for (body, status, code) in cases {
        let error = acl_update_failing_with(Reply::json(status, body), code);
        assert_eq!(error["hint"], serde_json::Value::Null, "{body}: {error}");
    }
}

#[test]
fn bucket_acl_update_refuses_a_bad_name_or_a_policy_that_is_not_an_object() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let good = home.file("policy.json", POLICY.as_bytes());
    let good = good.to_str().unwrap();
    let update = |name: &str, file: &str| {
        Hippius::against(&home, &server).run(&[
            "s3",
            "buckets",
            "acl",
            "update",
            name,
            "--policy-file",
            file,
            "--public",
            "--remove-others",
            "--yes",
        ])
    };
    update("Bad_Name", good).fails(2, "usage");
    let huge = vec![b' '; 1024 * 1024 + 1];
    for (file, contents) in [
        ("null.json", &b"null"[..]),
        ("list.json", b"[]"),
        ("bad.json", b"{Statement"),
        ("huge.json", &huge),
        ("gone.json", b""),
    ] {
        let path = if file == "gone.json" {
            home.path().join(file)
        } else {
            home.file(file, contents)
        };
        let error = update("photos", path.to_str().unwrap()).fails(2, "usage");
        let hint = error["hint"].as_str().unwrap();
        assert!(hint.contains("`--policy-file`"), "{file}: {hint}");
    }
    let null = home.path().join("null.json");
    let error = update("photos", null.to_str().unwrap()).fails(2, "usage");
    assert_eq!(
        error["message"],
        format!(
            "the bucket policy from `{}` is not a JSON object",
            null.display()
        )
    );
    assert!(server.requests().is_empty());
}

#[test]
fn bucket_writes_need_yes_and_valid_names() {
    let server = Server::start(vec![]);
    let home = Home::new();
    Hippius::against(&home, &server)
        .run(&["s3", "buckets", "create", "logs"])
        .fails(2, "confirmation_required");
    Hippius::against(&home, &server)
        .run(&["s3", "buckets", "delete", "logs"])
        .fails(2, "confirmation_required");
    for name in ["Logs", "a", "../x", "a..b", "a/b"] {
        Hippius::against(&home, &server)
            .run(&["s3", "buckets", "delete", name, "--yes"])
            .fails(2, "usage");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn bucket_delete_errors_map_to_their_codes() {
    let server = Server::start(vec![
        route_of(
            &s3::BUCKET_DELETE,
            [&"busy"],
            Reply::json(409, r#"{"code":"bucket_served_by_cdn","zones":["z"]}"#),
        ),
        route_of(
            &s3::BUCKET_DELETE,
            [&"full"],
            Reply::json(400, r#"{"error":"not empty"}"#),
        ),
        route_of(&s3::BUCKET_DELETE, [&"gone"], Reply::not_found()),
    ]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "buckets", "delete", "busy", "--yes"])
        .fails(1, "conflict");
    assert_eq!(error["details"]["zones"], json!(["z"]));
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "buckets", "delete", "full", "--yes"])
        .fails(1, "validation");
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "buckets", "delete", "gone", "--yes"])
        .fails(1, "not_found");
}

#[test]
fn tokens_list_both_kinds_with_a_preview_and_no_secret() {
    let server = Server::start(vec![
        route_of(
            &s3::MASTER_TOKENS,
            [],
            Reply::json(
                200,
                // A server that leaks a secret into a listing: hippius must not print it.
                &format!(
                    concat!(
                        r#"[{{"id":"m","access_key_id":"hip_M","last4":"wxyz","#,
                        r#""status":"active","secret":"{SECRET}"}}]"#
                    ),
                    SECRET = SECRET
                ),
            ),
        ),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(
                200,
                // A nested secret is removed too.
                &format!(
                    concat!(
                        r#"[{{"id":"s","access_key_id":"hip_S","last4":"abcd","#,
                        r#""scope_type":"global","grant":{{"secret":"{SECRET}"}}}}]"#
                    ),
                    SECRET = SECRET
                ),
            ),
        ),
    ]);
    let run = Hippius::against(&Home::new(), &server).run(&["s3", "tokens", "list"]);
    assert!(!run.stdout().contains(SECRET));
    let doc = run.ok();
    assert_eq!(
        doc["items"][0],
        json!({
            "kind": "master",
            "id": "m",
            "access_key_id": "hip_M",
            "secret_preview": "wxyz",
            "status": "active",
            "secret": null
        })
    );
    assert_eq!(doc["items"][1]["kind"], "sub");
    assert_eq!(doc["items"][1]["secret_preview"], "abcd");
    assert_eq!(doc["items"][1]["secret"], serde_json::Value::Null);
    assert_eq!(doc["items"][1]["grant"], json!({}));
    for request in server.requests() {
        assert!(
            !request.target.contains('?'),
            "no pagination parameters: {}",
            request.target
        );
    }
}

#[test]
fn tokens_list_dry_run_describes_both_collections() {
    let server = Server::start(vec![]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list", "--dry-run"])
        .ok();
    let urls: Vec<&str> = doc["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["url"].as_str().unwrap())
        .collect();
    assert_eq!(
        urls,
        [
            format!("{}/api/objectstore/master-tokens/", server.url()),
            format!("{}/api/objectstore/sub-tokens/", server.url()),
        ]
    );
    assert!(server.requests().is_empty());
}

#[test]
fn create_without_reveal_sends_nothing_even_with_yes() {
    let server = Server::start(vec![]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "create", "--kind", "master", "--yes"])
        .fails(2, "reveal_required");
    assert!(error["hint"].as_str().unwrap().contains("--reveal"));
    assert!(server.requests().is_empty());
}

#[test]
fn reveal_is_checked_before_the_confirmation() {
    let server = Server::start(vec![]);
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "create", "--kind", "master"])
        .fails(2, "reveal_required");
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "create", "--kind", "master", "--reveal"])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
}

#[test]
fn create_with_reveal_prints_the_secret_on_stdout_only_in_snake_case() {
    let server = Server::start(vec![route_of(
        &s3::MASTER_TOKEN_CREATE,
        [],
        Reply::json(201, &created()),
    )]);
    let run = Hippius::against(&Home::new(), &server).run(&[
        "s3", "tokens", "create", "--kind", "master", "--name", "ci", "--reveal", "--yes",
    ]);
    let doc = run.ok();
    assert_eq!(doc["kind"], "master");
    assert_eq!(doc["access_key_id"], "hip_NEW1");
    assert_eq!(doc["secret"], SECRET);
    assert_eq!(doc["created_at"], "t");
    assert!(doc.get("accessKeyId").is_none() && doc.get("createdAt").is_none());
    assert!(!run.stderr().contains(SECRET));
    assert_eq!(server.only_request().json(), json!({"name": "ci"}));
}

/// A master token is account-wide, so its route takes no project: `--project` on its
/// create is refused before anything is sent, a dry run included (tenet 12's own example).
#[test]
fn a_master_token_create_with_a_project_is_refused_without_a_request() {
    let server = Server::start(vec![]);
    for extra in [&["--reveal", "--yes"][..], &["--dry-run"]] {
        let argv = [
            &[
                "--project",
                PROJECT,
                "s3",
                "tokens",
                "create",
                "--kind",
                "master",
            ][..],
            extra,
        ]
        .concat();
        Hippius::against(&Home::new(), &server)
            .run(&argv)
            .fails(2, "project_scope_unsupported");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn create_dry_run_needs_neither_reveal_nor_yes() {
    let server = Server::start(vec![]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3",
            "tokens",
            "create",
            "--kind",
            "sub",
            "--bucket",
            "a",
            "--dry-run",
        ])
        .ok();
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/objectstore/sub-tokens/", server.url())
    );
    assert_eq!(draft(&doc)["body"], json!({"bucket_names": ["a"]}));
    assert!(server.requests().is_empty());
}

#[test]
fn a_sub_key_sends_every_flag_given_and_nothing_else() {
    let server = Server::start(vec![route_of(
        &s3::SUB_TOKEN_CREATE,
        [],
        Reply::json(201, &created()),
    )]);
    Hippius::against(&Home::new(), &server)
        .run(&[
            "s3",
            "tokens",
            "create",
            "--kind",
            "sub",
            "--scope-type",
            "multi-bucket",
            "--bucket",
            "a",
            "--bucket",
            "b",
            "--action",
            "s3:GetObject",
            "--prefix",
            "logs/",
            "--ip",
            "10.0.0.0/8",
            "--not-before",
            "2026-11-01T00:00:00Z",
            "--expires-at",
            "2027-01-01T00:00:00Z",
            "--reveal",
            "--yes",
        ])
        .ok();
    assert_eq!(
        server.only_request().json(),
        json!({
            "expires_at": "2027-01-01T00:00:00Z",
            "scope_type": "multi_bucket",
            "bucket_names": ["a", "b"],
            "actions": ["s3:GetObject"],
            "allowed_prefixes": ["logs/"],
            "ip_allowlist": ["10.0.0.0/8"],
            "not_before": "2026-11-01T00:00:00Z"
        })
    );
}

#[test]
fn a_sub_key_flag_on_a_master_key_is_usage() {
    let server = Server::start(vec![]);
    for flags in [
        &["--bucket", "a"][..],
        &["--scope-type", "global"],
        &["--action", "x"],
        &["--prefix", "p"],
        &["--ip", "1.2.3.4"],
        &["--not-before", "2026-11-01T00:00:00Z"],
    ] {
        let mut args = vec![
            "s3", "tokens", "create", "--kind", "master", "--reveal", "--yes",
        ];
        args.extend_from_slice(flags);
        let error = Hippius::against(&Home::new(), &server)
            .run(&args)
            .fails(2, "usage");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .ends_with("are for sub tokens, and `--kind` is `master`"),
            "{error}"
        );
    }
    assert!(server.requests().is_empty());
}

/// Issue 175: a token's times are RFC 3339 with a zone, on dates that exist, the start not
/// after the expiry, and each `--ip` is an address or a CIDR network, refused with `usage`
/// before `--reveal` is checked or anything is sent, a dry run included.
#[test]
fn issue_175_token_times_and_addresses_are_checked_before_anything_is_sent() {
    let server = Server::start(vec![]);
    let time = "a time is RFC 3339 with `Z` or an offset, such as `2026-10-27T09:30:00Z`";
    let cidr = "an IP address or a CIDR network, such as `203.0.113.7` or `203.0.113.0/24`";
    for (flags, message) in [
        (
            &["--kind", "master", "--expires-at", "tomorrow"][..],
            format!("invalid value `tomorrow` for `--expires-at <DATETIME>`: {time}"),
        ),
        (
            &["--kind", "master", "--expires-at", "2027-01-01T00:00:00"],
            format!("invalid value `2027-01-01T00:00:00` for `--expires-at <DATETIME>`: {time}"),
        ),
        (
            &["--kind", "sub", "--not-before", "2026-02-30"],
            format!("invalid value `2026-02-30` for `--not-before <DATETIME>`: {time}"),
        ),
        (
            &["--kind", "sub", "--ip", "999.1.1.1"],
            format!("invalid value `999.1.1.1` for `--ip <CIDR>`: {cidr}"),
        ),
        (
            &["--kind", "sub", "--ip", "10.0.0.0/33"],
            format!("invalid value `10.0.0.0/33` for `--ip <CIDR>`: {cidr}"),
        ),
        (
            &[
                "--kind",
                "sub",
                "--not-before",
                "2027-01-02T00:00:00Z",
                "--expires-at",
                "2027-01-01T00:00:00Z",
            ],
            "`--not-before` is after `--expires-at`".to_owned(),
        ),
    ] {
        for last in [None, Some("--dry-run")] {
            let mut args = vec!["s3", "tokens", "create"];
            args.extend_from_slice(flags);
            args.extend(last);
            let error = Hippius::against(&Home::new(), &server)
                .run(&args)
                .fails(2, "usage");
            assert_eq!(error["message"], message, "{args:?}");
        }
    }
    let doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3",
            "tokens",
            "create",
            "--kind",
            "master",
            "--expires-at",
            "2027-01-01t00:00:00+02:00",
            "--reveal",
            "--dry-run",
        ])
        .ok();
    assert_eq!(
        doc["requests"][0]["body"]["expires_at"],
        "2027-01-01T00:00:00+02:00"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_rejected_sub_key_is_validation() {
    let server = Server::start(vec![route_of(
        &s3::SUB_TOKEN_CREATE,
        [],
        Reply::json(400, r#"{"bucket_names":["This field is required."]}"#),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3", "tokens", "create", "--kind", "sub", "--reveal", "--yes",
        ])
        .fails(1, "validation");
    assert_eq!(
        error["details"]["bucket_names"][0],
        "This field is required."
    );
}

#[test]
fn revoke_posts_to_the_kinds_collection_with_an_empty_body() {
    let path = format!("/api/objectstore/sub-tokens/{ID}/revoke/");
    let server = Server::start(vec![route(
        "POST",
        &path,
        Reply::json(
            200,
            r#"{"status":"revoked","secret":"s3cr3t","old":{"secret":"s3cr3t"}}"#,
        ),
    )]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "revoke", "--kind", "sub", ID, "--yes"])
        .ok();
    assert_eq!(doc, json!({"id": ID, "status": "revoked", "old": {}}));
    let request = server.only_request();
    assert_eq!(request.target, path);
    assert_eq!(request.header("content-length"), Some("0"));
}

#[test]
fn revoke_with_an_empty_answer_still_names_the_id() {
    let path = format!("/api/objectstore/master-tokens/{ID}/revoke/");
    let server = Server::start(vec![route("POST", &path, Reply::json(200, ""))]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "revoke", "--kind", "master", ID, "--yes"])
        .ok();
    assert_eq!(doc, json!({"id": ID}));
}

#[test]
fn token_ids_must_be_uuids_and_revoke_needs_yes() {
    let server = Server::start(vec![]);
    for id in [
        "abc",
        "../../accounts",
        "0f8fad5b-d9cb-469f-a165-70867728950",
    ] {
        Hippius::against(&Home::new(), &server)
            .run(&["s3", "tokens", "revoke", "--kind", "sub", id, "--yes"])
            .fails(2, "usage");
        Hippius::against(&Home::new(), &server)
            .run(&[
                "s3", "tokens", "rotate", "--kind", "sub", id, "--reveal", "--yes",
            ])
            .fails(2, "usage");
    }
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "revoke", "--kind", "sub", ID])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
}

/// The refusal of each token write names a token, the noun of `hippius s3 tokens` (tenet 15),
/// and a bad id is not a token id.
#[test]
fn token_writes_name_a_token() {
    let server = Server::start(vec![]);
    for (args, message) in [
        (
            &["s3", "tokens", "create", "--kind", "master", "--reveal"][..],
            "this would create an S3 `master` token, and `--yes` was not passed",
        ),
        (
            &["s3", "tokens", "revoke", "--kind", "sub", ID],
            &*format!("this would revoke the S3 `sub` token `{ID}`, and `--yes` was not passed"),
        ),
        (
            &["s3", "tokens", "rotate", "--kind", "sub", ID, "--reveal"],
            &*format!("this would rotate the S3 `sub` token `{ID}`, and `--yes` was not passed"),
        ),
    ] {
        let error = Hippius::against(&Home::new(), &server)
            .run(args)
            .fails(2, "confirmation_required");
        assert_eq!(error["message"], message);
    }
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "revoke", "--kind", "sub", "abc", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "invalid value `abc` for `<TOKEN_ID>`: a token id is a UUID, from `hippius s3 tokens list`"
    );
    let error = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3", "tokens", "create", "--kind", "master", "--ip", "1.2.3.4",
        ])
        .fails(2, "usage");
    assert_eq!(
        error["hint"],
        "pass `--kind sub` to create a token with those limits"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn rotate_needs_reveal_and_prints_the_new_token() {
    let path = format!("/api/objectstore/master-tokens/{ID}/rotate/");
    let server = Server::start(vec![route("POST", &path, Reply::json(201, &created()))]);
    Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "rotate", "--kind", "master", ID, "--yes"])
        .fails(2, "reveal_required");
    assert!(server.requests().is_empty());
    let run = Hippius::against(&Home::new(), &server).run(&[
        "s3", "tokens", "rotate", "--kind", "master", ID, "--reveal", "--yes",
    ]);
    let doc = run.ok();
    assert_eq!(doc["secret"], SECRET);
    assert_eq!(doc["access_key_id"], "hip_NEW1");
    let revoked = Server::start(vec![route(
        "POST",
        &format!("/api/objectstore/sub-tokens/{ID}/rotate/"),
        Reply::json(409, r#"{"error":"The token is revoked"}"#),
    )]);
    Hippius::against(&Home::new(), &revoked)
        .run(&[
            "s3", "tokens", "rotate", "--kind", "sub", ID, "--reveal", "--yes",
        ])
        .fails(1, "conflict");
}

#[test]
fn s3_account_routes_need_a_token() {
    let server = Server::start(vec![]);
    for args in [
        &["s3", "buckets", "list"][..],
        &["s3", "buckets", "usage"],
        &["s3", "tokens", "list"],
        &["s3", "subscription", "get"],
    ] {
        Hippius::tokenless(&Home::new(), &server)
            .run(args)
            .fails(1, "auth");
    }
    assert!(server.requests().is_empty());
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path)
        .expect("the file exists")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn configure_writes_a_profile_for_s3_hippius_com_and_keeps_other_profiles() {
    let home = Home::new();
    let aws = home.path().join(".aws");
    std::fs::create_dir_all(&aws).expect("mkdir .aws");
    // Explicit, so that a host umask of 0002 does not leave the directory open to the group.
    std::fs::set_permissions(&aws, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    home.file(
        ".aws/credentials",
        b"[work]\naws_access_key_id = AKIAWORK\n",
    );
    let secret = home.file("secret", format!("{SECRET}\n").as_bytes());
    let run = Hippius::new(&home).run(&[
        "s3",
        "configure",
        "--access-key-id",
        "hip_KEY1",
        "--secret-key-file",
        secret.to_str().unwrap(),
    ]);
    let doc = run.ok();
    assert_eq!(doc["aws_profile"], "hippius");
    assert_eq!(doc["secret_written"], true);
    assert!(!run.stdout().contains(SECRET));
    let config = std::fs::read_to_string(aws.join("config")).unwrap();
    assert!(config.contains(
        "[profile hippius]\nendpoint_url = https://s3.hippius.com\nregion = decentralized\n"
    ));
    assert!(config.contains("addressing_style = path"));
    let credentials = std::fs::read_to_string(aws.join("credentials")).unwrap();
    assert!(credentials.starts_with("[work]\naws_access_key_id = AKIAWORK\n"));
    assert!(credentials.contains(&format!(
        "[hippius]\naws_access_key_id = hip_KEY1\naws_secret_access_key = {SECRET}\n"
    )));
    assert_eq!(mode(&aws.join("credentials")), 0o600);
}

/// `hippius s3 configure`, run by `/bin/sh` after `setup`, with the secret key in `secret`.
fn configure_under_sh(home: &Home, setup: &str, secret: &std::path::Path) -> std::process::Output {
    let hippius = command(home);
    let mut shell = std::process::Command::new("/bin/sh");
    for (name, value) in hippius.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }
    shell
        .args(["-c", &format!("{setup}; exec \"$0\" \"$@\"")])
        .arg(hippius.get_program())
        .args([
            "--json",
            "s3",
            "configure",
            "--yes",
            "--access-key-id",
            "hip_KEY1",
        ])
        .arg("--secret-key-file")
        .arg(secret)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::common::finished(&mut shell)
}

/// A umask that clears the owner's write bit does not leave the new `.aws` directory or files
/// read-only: they are `0700` and `0600`, and a second run can replace the profile.
#[test]
fn configure_under_a_strict_umask_makes_files_it_can_write_again() {
    let home = Home::new();
    let secret = home.file("secret", SECRET.as_bytes());
    let aws = home.path().join(".aws");
    let run = configure_under_sh(&home, "umask 0277", &secret);
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    assert_eq!(mode(&aws), 0o700);
    assert_eq!(mode(&aws.join("config")), 0o600);
    assert_eq!(mode(&aws.join("credentials")), 0o600);
    let other = home.file("other", b"other-secret");
    let run = configure_under_sh(&home, "umask 0277", &other);
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let credentials = std::fs::read_to_string(aws.join("credentials")).unwrap();
    assert!(credentials.contains("aws_secret_access_key = other-secret\n"));
}

/// A run that waits for another one's lock of an AWS file says so in text mode, then does its
/// work once the lock is free; in JSON mode it waits without a word (tenet 3).
#[test]
fn configure_says_when_it_waits_for_another_runs_lock() {
    use std::io::BufRead as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    for output in ["text", "json"] {
        let home = Home::new();
        let aws = home.path().join(".aws");
        std::fs::create_dir_all(&aws).expect("mkdir .aws");
        std::fs::set_permissions(&aws, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(aws.join(".credentials.lock"))
            .expect("open the lock file");
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).expect("flock");
        let secret = home.file("secret", SECRET.as_bytes());
        let mut child = command(&home)
            .args([
                "--output",
                output,
                "s3",
                "configure",
                "--access-key-id",
                "hip_KEY1",
            ])
            .arg("--secret-key-file")
            .arg(&secret)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hippius");
        let stderr = child.stderr.take().expect("a piped stderr");
        let (told, first_line) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut stderr = std::io::BufReader::new(stderr);
            let mut line = String::new();
            stderr.read_line(&mut line).expect("read stderr");
            drop(told.send(line.clone()));
            let mut rest = String::new();
            std::io::Read::read_to_string(&mut stderr, &mut rest).expect("read stderr");
            line + &rest
        });
        let wait = std::time::Duration::from_millis(if output == "text" { 30_000 } else { 500 });
        let line = first_line.recv_timeout(wait);
        assert!(
            !aws.join("credentials").exists(),
            "{output}: written while it waits"
        );
        drop(lock);
        let run = crate::common::finish(child, None, &["s3", "configure"]);
        let stderr = reader.join().expect("the stderr reader");
        assert_eq!(run.status.code(), Some(0), "{output}: {stderr}");
        let credentials = std::fs::read_to_string(aws.join("credentials")).unwrap();
        assert!(credentials.contains("[hippius]"), "{output}");
        if output == "text" {
            assert_eq!(
                line.expect("a note before the wait"),
                format!(
                    "note: waiting for another run of hippius to finish with the AWS credentials \
                     file `{}`\n",
                    aws.join("credentials").display()
                )
            );
        } else {
            assert!(line.is_err(), "{line:?}");
            assert_eq!(stderr, "");
        }
    }
}

#[test]
fn configure_over_an_existing_profile_needs_yes_and_then_replaces_the_secret() {
    let home = Home::new();
    let first = home.file("first", b"first-secret");
    let second = home.file("second", b"second-secret");
    let run = |secret: &std::path::Path, yes: bool| {
        let mut args = vec![
            "s3",
            "configure",
            "--access-key-id",
            "hip_KEY1",
            "--secret-key-file",
            secret.to_str().expect("a UTF-8 path"),
        ];
        if yes {
            args.push("--yes");
        }
        Hippius::new(&home).run(&args)
    };
    run(&first, false).ok();
    run(&second, false).fails(2, "confirmation_required");
    // The lock file the first run created stays beside the two files, and the refusal adds
    // nothing else.
    let mut names: Vec<String> = std::fs::read_dir(home.path().join(".aws"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [".config.lock", ".credentials.lock", "config", "credentials"]
    );
    let credentials = home.path().join(".aws").join("credentials");
    assert!(
        std::fs::read_to_string(&credentials)
            .unwrap()
            .contains("first-secret")
    );
    run(&second, true).ok();
    let text = std::fs::read_to_string(&credentials).unwrap();
    assert!(
        text.contains("second-secret") && !text.contains("first-secret"),
        "{text}"
    );
    assert_eq!(text.matches("[hippius]").count(), 1);
}

/// The AWS CLI expands `$VAR` and then a leading `~` in both variables (botocore 1.35.0,
/// `configloader.py` `raw_config_parse`), and `hippius` does not, so such a path is refused
/// rather than written under the working directory as `./~/...`. Nothing is
/// written, in the working directory or at the expanded path.
#[test]
fn configure_refuses_an_aws_path_the_aws_cli_would_expand() {
    let literal = |home: &Home| home.path().join("lit").display().to_string();
    for (variable, value) in [
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_CONFIG_FILE", "~"),
        ("AWS_CONFIG_FILE", "~root/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "$HOME/.aws/credentials"),
        ("AWS_SHARED_CREDENTIALS_FILE", "${HOME}/.aws/credentials"),
        ("AWS_SHARED_CREDENTIALS_FILE", "/tmp/$USER/credentials"),
        // Set but empty: botocore reads `""` as the path, not as unset, so the default
        // `~/.aws/` that hippius would write is not where the AWS CLI looks.
        ("AWS_CONFIG_FILE", ""),
        ("AWS_SHARED_CREDENTIALS_FILE", ""),
    ] {
        let home = Home::new();
        let other = if variable == "AWS_CONFIG_FILE" {
            "AWS_SHARED_CREDENTIALS_FILE"
        } else {
            "AWS_CONFIG_FILE"
        };
        let error = Hippius::new(&home)
            .current_dir(home.path())
            .env(variable, value)
            .env(other, &literal(&home))
            .stdin(SECRET.as_bytes())
            .run(&[
                "s3",
                "configure",
                "--access-key-id",
                "hip_K",
                "--secret-key-file",
                "-",
                "--yes",
            ])
            .fails(2, "usage");
        let (message, hint) = if value.is_empty() {
            (
                format!(
                    "`{variable}` is set but empty, which the AWS CLI reads as a path to no \
                     file, so `hippius` would write a file the AWS CLI does not read"
                ),
                format!("unset `{variable}`, or set it to the file's path"),
            )
        } else {
            (
                format!(
                    "`{variable}` is `{value}`, which the AWS CLI expands and `hippius` does not, \
                     so `hippius` would write a file the AWS CLI does not read"
                ),
                format!("set `{variable}` to the path with `~` and every `$` variable written out"),
            )
        };
        assert_eq!(error["message"], message, "{variable}={value}");
        assert_eq!(error["hint"], hint, "{variable}={value}");
        let left: Vec<_> = std::fs::read_dir(home.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(
            left.iter()
                .all(|name| name != "~" && name != "$HOME" && name != ".aws"),
            "{value}: {left:?}"
        );
        assert!(!home.path().join("lit").exists(), "{value}");
    }
    // A `~` that does not start the path is a plain character to the AWS CLI too.
    let home = Home::new();
    let config = home.path().join("a~b");
    Hippius::new(&home)
        .env("AWS_CONFIG_FILE", config.to_str().unwrap())
        .env("AWS_SHARED_CREDENTIALS_FILE", &literal(&home))
        .stdin(SECRET.as_bytes())
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            "-",
            "--yes",
        ])
        .ok();
    assert!(config.exists());
}

#[test]
fn configure_reads_the_secret_from_stdin_and_honors_the_aws_variables() {
    let home = Home::new();
    let config = home.path().join("alt-config");
    let credentials = home.path().join("alt-credentials");
    let doc = Hippius::new(&home)
        .env("AWS_CONFIG_FILE", config.to_str().unwrap())
        .env("AWS_SHARED_CREDENTIALS_FILE", credentials.to_str().unwrap())
        .stdin(b"from-stdin\n")
        .run(&[
            "s3",
            "configure",
            "--aws-profile",
            "default",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            "-",
        ])
        .ok();
    assert_eq!(doc["config_path"], config.display().to_string());
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .starts_with("[default]\n")
    );
    assert!(
        std::fs::read_to_string(&credentials)
            .unwrap()
            .contains("aws_secret_access_key = from-stdin\n")
    );
}

#[test]
fn configure_refuses_bad_input_and_writes_nothing() {
    let home = Home::new();
    let secret = home.file("secret", b"ok");
    let spaced = home.file("spaced", b"a b");
    let path = secret.to_str().unwrap();
    for args in [
        &[
            "s3",
            "configure",
            "--access-key-id",
            "AKIA1",
            "--secret-key-file",
            path,
        ][..],
        &[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--aws-profile",
            "a]b",
            "--secret-key-file",
            path,
        ],
        &[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            spaced.to_str().unwrap(),
        ],
        &[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            "/nope/secret",
        ],
        &["s3", "configure", "--access-key-id", "hip_K"],
    ] {
        Hippius::new(&home).run(args).fails(2, "usage");
    }
    assert!(!home.path().join(".aws").exists());
}

/// The document `s3 tokens create --reveal` prints, saved to a file, goes straight into `s3
/// configure`, so the secret never passes through argv or a shell variable.
#[test]
fn configure_takes_the_key_pair_from_a_token_document() {
    let created =
        format!(r#"{{"kind":"master","access_key_id":"hip_DOC","secret":"{SECRET}","id":"i"}}"#);
    let home = Home::new();
    let file = home.file("created.json", created.as_bytes());
    let args = [
        "s3",
        "configure",
        "--from-token-file",
        file.to_str().unwrap(),
    ];
    let run = Hippius::new(&home).run(&args);
    assert_eq!(run.ok()["secret_written"], true);
    assert!(!run.stdout().contains(SECRET) && !run.stderr().contains(SECRET));
    let credentials = home.path().join(".aws").join("credentials");
    assert!(
        std::fs::read_to_string(&credentials)
            .unwrap()
            .contains(&format!(
                "[hippius]\naws_access_key_id = hip_DOC\naws_secret_access_key = {SECRET}\n"
            ))
    );
    // The profile exists now, so it needs `--yes`; the file still holds the secret.
    Hippius::new(&home)
        .run(&args)
        .fails(2, "confirmation_required");
    Hippius::new(&home)
        .run(&[&args[..], &["--yes"]].concat())
        .ok();
}

/// `--from-token-file` takes a file, never stdin: a one-time secret piped from a create would
/// be lost whenever `s3 configure` then writes nothing, as in a dry run, over a profile that
/// exists without `--yes`, or with a key it refuses. Each is refused before stdin is read.
#[test]
fn configure_refuses_a_token_document_on_stdin() {
    let piped = format!(r#"{{"access_key_id":"hip_P","secret":"{SECRET}"}}"#);
    let home = Home::new();
    let secret = home.file("secret", b"ok");
    // An existing profile, which would need `--yes`.
    Hippius::new(&home)
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            secret.to_str().unwrap(),
        ])
        .ok();
    let bad_key = format!(r#"{{"access_key_id":"AKIA1","secret":"{SECRET}"}}"#);
    for (stdin, extra) in [
        (&piped, &["--dry-run"][..]),
        (&piped, &[][..]),
        (&bad_key, &["--yes"][..]),
    ] {
        let mut args = vec!["s3", "configure", "--from-token-file", "-"];
        args.extend(extra);
        let run = Hippius::new(&home).stdin(stdin.as_bytes()).run(&args);
        let error = run.fails(2, "usage");
        assert!(
            error["message"]
                .as_str()
                .expect("a message")
                .contains("reads a file, not stdin"),
            "{error}"
        );
        assert!(!run.stderr().contains(SECRET), "{}", run.stderr());
    }
}

/// A document without a usable key pair is `usage`, names what is missing, never quotes the
/// file, and writes nothing; the flag stands alone, apart from the two it replaces.
#[test]
fn configure_refuses_a_token_document_without_a_key_pair() {
    let home = Home::new();
    let listed = r#"{"kind":"master","access_key_id":"hip_L","secret":null}"#;
    let cases = [
        (listed, "has no `secret`"),
        (
            r#"{"secret":"s3cr3t-QZ7-only-once"}"#,
            "has no `access_key_id`",
        ),
        (
            r#"{"access_key_id":7,"secret":"x"}"#,
            "has no `access_key_id`",
        ),
        (
            r#"[{"secret":"s3cr3t-QZ7-only-once"}]"#,
            "is not a JSON object",
        ),
        ("s3cr3t-QZ7-only-once", "is not a JSON object"),
        // What text mode prints for a create is not JSON either.
        (
            "kind           master\naccess_key_id  hip_A\nsecret         s3cr3t-QZ7-only-once\n",
            "is not a JSON object",
        ),
    ];
    for (document, problem) in cases {
        let file = home.file("doc.json", document.as_bytes());
        let run = Hippius::new(&home).run(&[
            "s3",
            "configure",
            "--from-token-file",
            file.to_str().unwrap(),
        ]);
        let error = run.fails(2, "usage");
        let message = error["message"].as_str().expect("a message");
        assert!(message.contains(problem), "{message}");
        assert!(!run.stderr().contains(SECRET), "{}", run.stderr());
        let hint = error["hint"].as_str().expect("a hint");
        if document == listed {
            // Only a create or a rotate shows the secret.
            assert!(hint.contains("--reveal"), "{error}");
        } else {
            // The hint names the JSON output, which is what the flag reads.
            assert!(hint.contains("hippius --json s3 tokens"), "{error}");
        }
    }
    let secret = home.file("secret", b"ok");
    let doc = home.file("doc.json", b"{}");
    let doc = doc.to_str().unwrap();
    for args in [
        &["s3", "configure"][..],
        &[
            "s3",
            "configure",
            "--from-token-file",
            doc,
            "--access-key-id",
            "hip_K",
        ],
        &[
            "s3",
            "configure",
            "--from-token-file",
            doc,
            "--secret-key-file",
            secret.to_str().unwrap(),
        ],
    ] {
        Hippius::new(&home).run(args).fails(2, "usage");
    }
    assert!(!home.path().join(".aws").exists());
}

#[test]
fn configure_dry_run_writes_nothing() {
    let home = Home::new();
    let secret = home.file("secret", b"ok");
    let doc = Hippius::new(&home)
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            secret.to_str().unwrap(),
            "--dry-run",
        ])
        .ok();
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
            "aws_profile",
            "config_path",
            "credentials_path",
            "secret_written"
        ]
    );
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["action"], "write_aws_profile");
    assert_eq!(doc["aws_profile"], "hippius");
    assert_eq!(doc["secret_written"], false);
    assert!(!home.path().join(".aws").exists());
}

/// The note a successful `s3 configure` prints before any warning.
const CONFIGURE_NOTE: &str =
    "note: run `aws --profile hippius s3 ls` to list the buckets with it\n";

/// The warning for an AWS file a rename split, without the `warning:` label.
/// `included` is the noun in ", {noun} included", or none for the config file, which
/// holds the endpoint and no key.
fn split_link_text(what: &str, included: Option<&str>, path: &std::path::Path) -> String {
    let clause = included.map_or(String::new(), |noun| format!(", {noun} included"));
    format!(
        "{what} `{}` had another hard link, which still holds its old contents{clause}; \
         only this name was changed",
        path.display()
    )
}

fn warning_line(what: &str, included: Option<&str>, path: &std::path::Path) -> String {
    format!("warning: {}\n", split_link_text(what, included, path))
}

/// AWS files that already exist, each with one link, plus a private secret file.
fn aws_files(
    secret_body: &[u8],
) -> (
    Home,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let home = Home::new();
    let aws = home.path().join(".aws");
    std::fs::create_dir_all(&aws).expect("create .aws");
    std::fs::set_permissions(&aws, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let credentials = home.file(".aws/credentials", b"[work]\naws_access_key_id = AKIAOLD\n");
    let config = home.file(".aws/config", b"[profile work]\nregion = kept\n");
    let secret = home.file("secret", secret_body);
    (home, credentials, config, secret)
}

fn text_configure(secret: &str) -> [&str; 9] {
    [
        "--output",
        "text",
        "s3",
        "configure",
        "--yes",
        "--access-key-id",
        "hip_KEY1",
        "--secret-key-file",
        secret,
    ]
}

/// A file with one link does not warn, in text or in JSON.
#[test]
fn configure_of_an_aws_file_with_one_link_does_not_warn() {
    let (home, _credentials, _config, secret) = aws_files(b"new-secret\n");
    let secret = secret.to_str().unwrap();
    let run = Hippius::new(&home).run(&text_configure(secret));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr(), CONFIGURE_NOTE, "one link");
    let doc = Hippius::new(&home).run(&[
        "--json",
        "s3",
        "configure",
        "--yes",
        "--access-key-id",
        "hip_KEY1",
        "--secret-key-file",
        secret,
    ]);
    assert!(doc.ok().get("warnings").is_none(), "one link, JSON");
}

/// The credentials file's other name keeps the old keys. The next rewrite has one link.
#[test]
fn configure_warns_when_the_credentials_file_has_another_hard_link() {
    let (home, credentials, _config, secret) = aws_files(b"other-secret\n");
    let copy = home.path().join("credentials-copy");
    std::fs::hard_link(&credentials, &copy).unwrap();
    let old = std::fs::read(&copy).unwrap();
    let secret = secret.to_str().unwrap();
    let run = Hippius::new(&home).run(&text_configure(secret));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!(
            "{CONFIGURE_NOTE}{}",
            warning_line("the AWS credentials file", Some("S3 keys"), &credentials)
        )
    );
    assert_eq!(std::fs::read(&copy).unwrap(), old);
    let written = std::fs::read_to_string(&credentials).unwrap();
    let kept = std::fs::read_to_string(&copy).unwrap();
    assert!(written.contains("other-secret"), "{written}");
    assert!(!kept.contains("other-secret"), "{kept}");
    let run = Hippius::new(&home).run(&text_configure(secret));
    assert_eq!(
        run.stderr(),
        CONFIGURE_NOTE,
        "the rename split the credentials link"
    );
}

/// The config file's other name keeps the old endpoint settings.
#[test]
fn configure_warns_when_the_config_file_has_another_hard_link() {
    let (home, _credentials, config, secret) = aws_files(b"other-secret\n");
    let copy = home.path().join("config-copy");
    std::fs::hard_link(&config, &copy).unwrap();
    let old = std::fs::read(&copy).unwrap();
    let run = Hippius::new(&home).run(&text_configure(secret.to_str().unwrap()));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!(
            "{CONFIGURE_NOTE}{}",
            warning_line("the AWS config file", None, &config)
        )
    );
    assert_eq!(std::fs::read(&copy).unwrap(), old);
}

/// The config file is written first. A credentials directory the owner cannot write then
/// fails the credentials write, and JSON still lists the config file's split-link warning
/// beside `error`: the rename already left the old endpoint at the other name.
#[test]
fn a_failed_credentials_write_lists_the_config_link_warning_beside_the_error() {
    if !permission_bits_apply() {
        return;
    }
    let home = Home::new();
    let config_dir = home.path().join("config-dir");
    let cred_dir = home.path().join("cred-dir");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::create_dir(&cred_dir).unwrap();
    for dir in [&config_dir, &cred_dir] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let config = home.file("config-dir/config", b"[profile work]\nregion = kept\n");
    let credentials = home.file(
        "cred-dir/credentials",
        b"[work]\naws_access_key_id = AKIAOLD\n",
    );
    let copy = home.path().join("config-copy");
    std::fs::hard_link(&config, &copy).unwrap();
    let old_config = std::fs::read(&copy).unwrap();
    let old_credentials = std::fs::read(&credentials).unwrap();
    // The lock file exists already, so the lock is taken in a directory the owner cannot
    // write. The credentials file exists too, so the failure is its rewrite, not its create.
    // The same `0500` directory is what the library tests use.
    std::fs::write(cred_dir.join(".credentials.lock"), b"").unwrap();
    std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let secret = home.file("secret", b"other-secret\n");
    let run = Hippius::new(&home)
        .env("AWS_CONFIG_FILE", config.to_str().unwrap())
        .env("AWS_SHARED_CREDENTIALS_FILE", credentials.to_str().unwrap())
        .run(&[
            "--json",
            "s3",
            "configure",
            "--yes",
            "--access-key-id",
            "hip_KEY1",
            "--secret-key-file",
            secret.to_str().unwrap(),
        ]);
    std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = run.fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains(&credentials.display().to_string()),
        "{error}"
    );
    let object: serde_json::Value = serde_json::from_str(run.stderr()).unwrap();
    assert_eq!(
        object["warnings"],
        json!([split_link_text("the AWS config file", None, &config)])
    );
    assert_eq!(std::fs::read(&copy).unwrap(), old_config);
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .contains("endpoint_url")
    );
    assert_eq!(std::fs::read(&credentials).unwrap(), old_credentials);
}

/// Both files warn, the config file first, because it is written first. JSON lists the same
/// text and prints nothing on stderr.
#[test]
fn configure_warns_for_both_hard_linked_aws_files() {
    let (home, credentials, config, secret) = aws_files(b"other-secret\n");
    std::fs::hard_link(&config, home.path().join("config-copy")).unwrap();
    std::fs::hard_link(&credentials, home.path().join("credentials-copy")).unwrap();
    let secret = secret.to_str().unwrap();
    let run = Hippius::new(&home).run(&text_configure(secret));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!(
            "{CONFIGURE_NOTE}{}{}",
            warning_line("the AWS config file", None, &config),
            warning_line("the AWS credentials file", Some("S3 keys"), &credentials)
        )
    );

    std::fs::hard_link(&config, home.path().join("config-json")).unwrap();
    std::fs::hard_link(&credentials, home.path().join("credentials-json")).unwrap();
    let run = Hippius::new(&home).run(&[
        "--json",
        "s3",
        "configure",
        "--yes",
        "--access-key-id",
        "hip_KEY1",
        "--secret-key-file",
        secret,
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr(), "");
    assert_eq!(
        run.json()["warnings"],
        json!([
            split_link_text("the AWS config file", None, &config),
            split_link_text("the AWS credentials file", Some("S3 keys"), &credentials),
        ])
    );
    assert!(!run.stdout().contains("other-secret"));
}

/// A dry run writes nothing, so it does not warn, as a dry run that rewrites no config file
/// does not. The other name still names the same file.
#[test]
fn configure_dry_run_does_not_warn_about_a_hard_link() {
    let (home, credentials, config, secret) = aws_files(b"new-secret\n");
    std::fs::hard_link(&credentials, home.path().join("credentials-copy")).unwrap();
    std::fs::hard_link(&config, home.path().join("config-copy")).unwrap();
    let before_credentials = std::fs::read(&credentials).unwrap();
    let before_config = std::fs::read(&config).unwrap();
    let dry = [
        "s3",
        "configure",
        "--access-key-id",
        "hip_KEY1",
        "--secret-key-file",
        secret.to_str().unwrap(),
        "--dry-run",
    ];
    let doc = Hippius::new(&home).run(&dry).ok();
    assert!(doc.get("warnings").is_none(), "{doc}");
    assert_eq!(doc["secret_written"], false);
    let text_dry: Vec<&str> = ["--output", "text"].into_iter().chain(dry).collect();
    let run = Hippius::new(&home).run(&text_dry);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr(), "");
    assert!(!run.stdout().contains("hard link"));
    assert_eq!(std::fs::read(&credentials).unwrap(), before_credentials);
    assert_eq!(std::fs::read(&config).unwrap(), before_config);
    assert_eq!(std::fs::metadata(&credentials).unwrap().nlink(), 2);
    assert_eq!(std::fs::metadata(&config).unwrap().nlink(), 2);
}

/// A dry run refuses each AWS file a real run refuses, with the same error, before it
/// writes or asks anything (tenet 5).
#[test]
fn configure_dry_run_refuses_what_the_real_run_refuses() {
    use std::os::unix::fs::PermissionsExt as _;

    type Setup = fn(&Home, &std::path::Path) -> Vec<(&'static str, String)>;

    let private = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    let aws = |home: &Home| {
        let dir = home.path().join(".aws");
        std::fs::create_dir(&dir).expect("mkdir .aws");
        private(&dir, 0o700);
        dir
    };
    let cases: [(&str, Setup); 6] = [
        ("is a symlink", |home, dir| {
            let real = home.file("real-credentials", b"");
            std::os::unix::fs::symlink(real, dir.join("credentials")).expect("symlink");
            Vec::new()
        }),
        ("has permission bits for the group or others", |_, dir| {
            std::fs::write(dir.join("credentials"), b"").expect("write");
            std::fs::set_permissions(
                dir.join("credentials"),
                std::fs::Permissions::from_mode(0o644),
            )
            .expect("chmod 644");
            Vec::new()
        }),
        ("is not UTF-8 text", |_, dir| {
            std::fs::write(dir.join("config"), b"\xff").expect("write");
            std::fs::set_permissions(dir.join("config"), std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
            Vec::new()
        }),
        ("can be written by other users", |_, dir| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777))
                .expect("chmod 777");
            Vec::new()
        }),
        ("both name", |_, dir| {
            let one = dir.join("one");
            std::fs::write(&one, b"").expect("write");
            std::fs::set_permissions(&one, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
            let one = one.to_str().unwrap().to_owned();
            vec![
                ("AWS_CONFIG_FILE", one.clone()),
                ("AWS_SHARED_CREDENTIALS_FILE", one),
            ]
        }),
        // Two missing names that differ only in case: one file on a case-insensitive volume
        // once created, so the dry run refuses them as the real run does.
        ("both name", |_, dir| {
            vec![
                (
                    "AWS_CONFIG_FILE",
                    dir.join("aws").to_str().unwrap().to_owned(),
                ),
                (
                    "AWS_SHARED_CREDENTIALS_FILE",
                    dir.join("AWS").to_str().unwrap().to_owned(),
                ),
            ]
        }),
    ];
    for (refusal, setup) in cases {
        let home = Home::new();
        let secret = home.file("secret", b"ok");
        let dir = aws(&home);
        let variables = setup(&home, &dir);
        let run = |extra: &[&str]| {
            let mut hippius = Hippius::new(&home);
            for (name, value) in &variables {
                hippius = hippius.env(name, value);
            }
            let mut args = vec![
                "s3",
                "configure",
                "--access-key-id",
                "hip_K",
                "--secret-key-file",
                secret.to_str().unwrap(),
            ];
            args.extend(extra);
            hippius.run(&args).fails(2, "usage")
        };
        let dry = run(&["--dry-run"]);
        assert!(
            dry["message"].as_str().unwrap().contains(refusal),
            "{refusal}: {dry}"
        );
        // The dry run locks nothing; the real run takes the lock before it reads the files.
        assert!(!dir.join(".credentials.lock").exists(), "{refusal}");
        assert_eq!(dry, run(&["--yes"]), "{refusal}");
    }
}

#[test]
fn these_s3_commands_have_a_dry_run_that_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let cases: [(&[&str], &str, &str); 9] = [
        (
            &["s3", "subscription", "get"],
            "GET",
            "/api/s3/subscription/",
        ),
        (
            &["s3", "subscription", "subscribe", "--plan", "pro"],
            "POST",
            "/api/s3/subscription/",
        ),
        (
            &["s3", "subscription", "cancel"],
            "DELETE",
            "/api/s3/subscription/",
        ),
        (
            &["s3", "buckets", "list"],
            "GET",
            "/api/objectstore/buckets/",
        ),
        (
            &["s3", "buckets", "usage"],
            "GET",
            "/api/objectstore/buckets/usage/?limit=100",
        ),
        (
            &["s3", "buckets", "delete", "logs"],
            "DELETE",
            "/api/objectstore/buckets/logs/",
        ),
        (&["s3", "plans"], "GET", "/api/s3/plans/"),
        (
            &["s3", "tokens", "revoke", "--kind", "master", ID],
            "POST",
            "/api/objectstore/master-tokens/0f8fad5b-d9cb-469f-a165-70867728950e/revoke/",
        ),
        (
            &["s3", "tokens", "rotate", "--kind", "sub", ID],
            "POST",
            "/api/objectstore/sub-tokens/0f8fad5b-d9cb-469f-a165-70867728950e/rotate/",
        ),
    ];
    for (args, method, path) in cases {
        let mut full = args.to_vec();
        full.push("--dry-run");
        let doc = Hippius::against(&home, &server).run(&full).ok();
        assert_eq!(draft(&doc)["method"], method, "{args:?}");
        assert_eq!(
            draft(&doc)["url"],
            format!("{}{path}", server.url()),
            "{args:?}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn every_scope_type_has_its_wire_name() {
    let server = Server::start(vec![]);
    for (flag, wire) in [
        ("single-bucket", "single_bucket"),
        ("multi-bucket", "multi_bucket"),
        ("global", "global"),
    ] {
        let doc = Hippius::against(&Home::new(), &server)
            .run(&[
                "s3",
                "tokens",
                "create",
                "--kind",
                "sub",
                "--scope-type",
                flag,
                "--dry-run",
            ])
            .ok();
        assert_eq!(draft(&doc)["body"]["scope_type"], wire);
    }
}

#[test]
fn configure_without_home_or_with_a_file_for_a_directory_is_refused() {
    let home = Home::new();
    let secret = home.file("secret", b"ok");
    let path = secret.to_str().unwrap();
    Hippius::new(&home)
        .env_remove("HOME")
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            path,
        ])
        .fails(2, "usage");
    let not_a_dir = home.file("plain", b"");
    let inside = not_a_dir.join("config");
    let error = Hippius::new(&home)
        .env("AWS_CONFIG_FILE", inside.to_str().unwrap())
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            path,
        ])
        .fails(2, "usage");
    assert_eq!(
        error["hint"],
        "set `AWS_CONFIG_FILE` to a file in a directory"
    );
    assert!(!home.path().join(".aws").join("credentials").exists());
}

#[test]
fn configure_refuses_a_symlinked_aws_directory_and_writes_nothing() {
    let home = Home::new();
    let secret = home.file("secret", b"ok");
    let real = home.path().join("dotfiles");
    std::fs::create_dir(&real).expect("mkdir dotfiles");
    std::os::unix::fs::symlink(&real, home.path().join(".aws")).expect("symlink .aws");
    let error = Hippius::new(&home)
        .run(&[
            "s3",
            "configure",
            "--access-key-id",
            "hip_K",
            "--secret-key-file",
            secret.to_str().unwrap(),
        ])
        .fails(2, "usage");
    assert_eq!(
        error["hint"],
        "set `AWS_CONFIG_FILE` to a file in the directory the symlink points to"
    );
    assert_eq!(std::fs::read_dir(&real).expect("list").count(), 0);
}

#[test]
fn buckets_list_takes_the_live_object_shape_and_keeps_its_totals() {
    // The shape api.hippius.com answers, which its swagger documents as a bare array.
    let body = concat!(
        r#"{"buckets":[{"name":"a"},{"name":"b"}],"count":2,"total_objects":9,"#,
        r#""total_size_bytes":99000000000000000000,"main_account_id":"m"}"#
    );
    let server = Server::start(vec![route_of(&s3::BUCKETS, [], Reply::json(200, body))]);
    let run = Hippius::against(&Home::new(), &server).run(&["s3", "buckets", "list"]);
    let doc = run.ok();
    assert_eq!(doc["items"], json!([{"name": "a"}, {"name": "b"}]));
    assert_eq!(doc["next_page_token"], serde_json::Value::Null);
    assert_eq!(doc["count"], 2);
    assert_eq!(doc["main_account_id"], "m");
    assert!(run.stdout().contains("99000000000000000000"));
    let odd = Server::start(vec![route_of(
        &s3::BUCKETS,
        [],
        Reply::json(200, r#"{"count":0}"#),
    )]);
    Hippius::against(&Home::new(), &odd)
        .run(&["s3", "buckets", "list"])
        .fails(1, "internal");
}

#[test]
fn buckets_list_with_a_membership_sends_the_account_header() {
    let server = Server::start(vec![route_of(&s3::BUCKETS, [], Reply::json(200, "[]"))]);
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "buckets", "list"])
        .ok();
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
}

#[test]
fn subscribe_404_and_409_map_to_their_codes() {
    for (status, code) in [(404, "not_found"), (409, "conflict")] {
        let server = Server::start(vec![route_of(
            &s3::SUBSCRIBE,
            [],
            Reply::json(status, r#"{"error":"no"}"#),
        )]);
        let error = Hippius::against(&Home::new(), &server)
            .run(&["s3", "subscription", "subscribe", "--plan", "pro", "--yes"])
            .fails(1, code);
        assert_eq!(error["side_effects"], "none");
    }
}

#[test]
fn tokens_list_follows_every_page_of_the_sub_keys() {
    let server = Server::start(vec![
        route_of(&s3::MASTER_TOKENS, [], Reply::json(200, "[]")),
        // The query-exact route comes first: the plain one ignores the query.
        route(
            "GET",
            "/api/objectstore/sub-tokens/?page=2",
            Reply::json(
                200,
                r#"{"count":2,"next":null,"previous":null,"results":[{"id":"b"}]}"#,
            ),
        ),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"{"count":2,"next":"{base}/api/objectstore/sub-tokens/?page=2","#,
                    r#""previous":null,"results":[{"id":"a"}]}"#
                ),
            ),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list"])
        .ok();
    let ids: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a", "b"]);
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn tokens_list_refuses_a_next_link_that_loops() {
    let server = Server::start(vec![
        route_of(&s3::MASTER_TOKENS, [], Reply::json(200, "[]")),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"{"count":2,"next":"{base}/api/objectstore/sub-tokens/?page=1","#,
                    r#""previous":null,"results":[]}"#
                ),
            ),
        ),
    ]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list"])
        .fails(1, "internal");
    assert!(
        error["message"].as_str().unwrap().contains("leads back to"),
        "{error}"
    );
}

/// A server that ignores `page` answers page 1 to every request; when it names the page it
/// sent, a rising `next` cannot repeat the list page after page.
#[test]
fn tokens_list_refuses_a_page_that_is_not_the_one_asked() {
    let server = Server::start(vec![
        route_of(&s3::MASTER_TOKENS, [], Reply::json(200, "[]")),
        route(
            "GET",
            "/api/objectstore/sub-tokens/?page=2",
            Reply::json(
                200,
                concat!(
                    r#"{"page":1,"next":"{base}/api/objectstore/sub-tokens/?page=3","#,
                    r#""results":[{"id":"a"}]}"#
                ),
            ),
        ),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"{"page":1,"next":"{base}/api/objectstore/sub-tokens/?page=2","#,
                    r#""results":[{"id":"a"}]}"#
                ),
            ),
        ),
    ]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list"])
        .fails(1, "internal");
    assert_eq!(
        error["message"],
        "the API answered page `1` to a request for page `2`, so the list cannot be read in order"
    );
    assert_eq!(
        error["hint"],
        "run the command again, as the list may have changed while it was read"
    );
    assert_eq!(server.requests().len(), 3);
}

/// `--status` goes to the sub-token route as one `status`, and the master tokens, whose route
/// takes no filter, are kept by their own `status`: one without a status, or with another,
/// is left out. The sub tokens are the server's answer, unfiltered by hippius.
#[test]
fn tokens_list_status_filters_both_kinds() {
    let server = Server::start(vec![
        route_of(
            &s3::MASTER_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"[{"id":"m1","status":"active"},{"id":"m2","status":"revoked"},"#,
                    r#"{"id":"m3"},{"id":"m4","status":"expired"}]"#
                ),
            ),
        ),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(200, r#"[{"id":"s1","status":"active"}]"#),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list", "--status", "active"])
        .ok();
    let ids: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["m1", "s1"]);
    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        [
            "/api/objectstore/master-tokens/",
            "/api/objectstore/sub-tokens/?status=active"
        ]
    );

    let server = Server::start(vec![
        route_of(
            &s3::MASTER_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"[{"id":"m1","status":"active"},{"id":"m2","status":"revoked"},"#,
                    r#"{"id":"m3","status":"suspended"},{"id":"m4","status":"expired"}]"#
                ),
            ),
        ),
        route_of(&s3::SUB_TOKENS, [], Reply::json(200, "[]")),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3",
            "tokens",
            "list",
            "--status",
            "expired",
            "--status",
            "suspended",
            "--status",
            "expired",
        ])
        .ok();
    let ids: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["m3", "m4"]);
    assert_eq!(
        server.requests()[1].target,
        "/api/objectstore/sub-tokens/?status=suspended%2Cexpired"
    );
}

/// Every page of the sub tokens is asked for with the filter, not only the first.
#[test]
fn tokens_list_status_is_sent_on_every_page() {
    let server = Server::start(vec![
        route_of(&s3::MASTER_TOKENS, [], Reply::json(200, "[]")),
        // The query-exact route comes first: the plain one ignores the query, and answers
        // page 1 again, which a request without the filter would get.
        route(
            "GET",
            "/api/objectstore/sub-tokens/?status=active%2Crevoked&page=2",
            Reply::json(
                200,
                r#"{"count":2,"next":null,"previous":null,"results":[{"id":"b"}]}"#,
            ),
        ),
        route_of(
            &s3::SUB_TOKENS,
            [],
            Reply::json(
                200,
                concat!(
                    r#"{"count":2,"next":"{base}/api/objectstore/sub-tokens/"#,
                    r#"?page=2&status=active%2Crevoked","previous":null,"results":[{"id":"a"}]}"#
                ),
            ),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["s3", "tokens", "list", "--status", "revoked,active"])
        .ok();
    let ids: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a", "b"]);
    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        [
            "/api/objectstore/master-tokens/",
            "/api/objectstore/sub-tokens/?status=active%2Crevoked",
            "/api/objectstore/sub-tokens/?status=active%2Crevoked&page=2",
        ]
    );
}

/// A status the server does not list, alone or in a comma list, or an empty one, is usage
/// before any request.
#[test]
fn tokens_list_refuses_a_status_it_does_not_know() {
    let server = Server::start(vec![]);
    let possible = "[possible values: `active`, `suspended`, `revoked`, `expired`]";
    for (status, message) in [
        ("gone", "invalid value `gone`"),
        ("Active", "invalid value `Active`"),
        ("active,gone", "invalid value `gone`"),
        ("", "a value is required"),
        ("active,", "a value is required"),
    ] {
        let error = Hippius::against(&Home::new(), &server)
            .run(&["s3", "tokens", "list", "--status", status])
            .fails(2, "usage");
        let shown = error["message"].as_str().unwrap();
        assert!(shown.starts_with(message), "{status}: {shown}");
        assert!(shown.contains("`--status <STATUS>`"), "{status}: {shown}");
        assert!(shown.ends_with(possible), "{status}: {shown}");
        assert_eq!(error["side_effects"], "none");
    }
    assert!(server.requests().is_empty());
}

/// The repeated flag, a comma list, and the two mixed with duplicates send the same query.
#[test]
fn tokens_list_dry_run_shows_the_status_on_the_sub_token_request() {
    let server = Server::start(vec![]);
    for flags in [
        &["--status", "expired", "--status", "active"][..],
        &["--status", "expired,active"],
        &["--status", "active,expired,active", "--status", "expired"],
    ] {
        let args = [&["s3", "tokens", "list"][..], flags, &["--dry-run"]].concat();
        let doc = Hippius::against(&Home::new(), &server).run(&args).ok();
        let urls: Vec<&str> = doc["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["url"].as_str().unwrap())
            .collect();
        assert_eq!(
            urls,
            [
                format!("{}/api/objectstore/master-tokens/", server.url()),
                format!(
                    "{}/api/objectstore/sub-tokens/?status=active%2Cexpired",
                    server.url()
                ),
            ],
            "{flags:?}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn an_s3_subscribe_503_with_retry_after_did_nothing() {
    let server = Server::start(vec![route_of(
        &s3::SUBSCRIBE,
        [],
        Reply::json(503, r#"{"error":"Chain unreachable"}"#).header("Retry-After", "2"),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["s3", "subscription", "subscribe", "--plan", "pro", "--yes"])
        .fails(1, "unavailable");
    assert_eq!(error["side_effects"], "none");
    assert_eq!(error["retryable"], true);
}

/// A subscribe answered 502, a 503 without a numeric `Retry-After`, or no answer at all may have
/// bought the plan, so each is `partial` and not retryable.
#[test]
fn an_s3_subscribe_502_503_or_timeout_may_have_bought_the_plan() {
    let subscribe = [
        "s3",
        "subscription",
        "subscribe",
        "--plan",
        "pro",
        "--yes",
        "--request-timeout",
        "1",
    ];
    for (reply, code) in [
        (Reply::json(502, r#"{"error":"x"}"#), "unavailable"),
        (Reply::json(503, r#"{"error":"x"}"#), "unavailable"),
        (
            Reply::json(503, r#"{"error":"x"}"#).header("Retry-After", "soon"),
            "unavailable",
        ),
        (Reply::never(), "timeout"),
    ] {
        let server = Server::start(vec![route_of(&s3::SUBSCRIBE, [], reply)]);
        let error = Hippius::against(&Home::new(), &server)
            .run(&subscribe)
            .fails(1, code);
        assert_eq!(error["side_effects"], "partial", "{error}");
        assert_eq!(error["retryable"], false, "{error}");
        assert_eq!(server.requests().len(), 1);
    }
}

#[test]
fn checkout_shows_a_card_checkout_and_sends_the_membership_header() {
    let server = Server::start(vec![route_of(
        &s3::CHECKOUT,
        [&"pi_1"],
        Reply::json(200, r#"{"intent_id":"pi_1","status":"fulfilling"}"#),
    )]);
    let doc = Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["s3", "subscription", "checkout", "pi_1"])
        .ok();
    assert_eq!(doc["status"], "fulfilling");
    assert_eq!(
        server.only_request().header("x-hippius-account"),
        Some(MEMBER)
    );
    let dry = Hippius::against(&Home::new(), &server)
        .run(&["s3", "subscription", "checkout", "pi_1", "--dry-run"])
        .ok();
    assert_eq!(draft(&dry)["method"], "GET");
    assert_eq!(server.requests().len(), 1);
}

fn sample_usage_rows() -> (serde_json::Value, serde_json::Value) {
    let row_one = json!({
        "day": "2026-12-14",
        "bucket_id": ID,
        "gateway_bucket_id": "gw-1",
        "bucket_name": "customer-a-backups",
        "project_id": PROJECT,
        "bucket_deleted": false,
        "final": true,
        "byte_seconds": "92771293593600",
        "mpu_byte_seconds": "0",
        "total_byte_seconds": "92771293593600",
        "gib_hours": "24.000000",
        "avg_bytes": 1_073_741_824_u64,
        "peak_bytes": 1_073_741_824_u64,
        "end_bytes": 1_073_741_824_u64,
        "end_object_count": 42,
        "plan_code": "pro",
        "rate_credits_per_tib_month": "6.000000",
        "cost_at_rate_credits": "0.000192",
        "billed_usage_allocation_credits": "0.000000",
    });
    let row_two = json!({
        "day": "2026-12-15",
        "bucket_id": ID,
        "gateway_bucket_id": null,
        "bucket_name": "customer-a-backups",
        "project_id": PROJECT,
        "bucket_deleted": true,
        "final": false,
        "byte_seconds": "46385646796800",
        "mpu_byte_seconds": "0",
        "total_byte_seconds": "46385646796800",
        "gib_hours": "12.000000",
        "avg_bytes": 1_073_741_824_u64,
        "peak_bytes": 1_073_741_824_u64,
        "end_bytes": null,
        "end_object_count": null,
        "plan_code": "pro",
        "rate_credits_per_tib_month": "6.000000",
        "cost_at_rate_credits": "0.000096",
        "billed_usage_allocation_credits": null,
    });
    (row_one, row_two)
}

#[test]
fn buckets_usage_reads_pages_and_follows_all_with_account_and_project_headers() {
    let (row_one, row_two) = sample_usage_rows();
    let page_one = json!({
        "from": "2026-12-14",
        "to": "2026-12-15",
        "currency": "credits",
        "items": [row_one],
        "next_page_token": "-cur_page_2",
    })
    .to_string();
    let page_two = json!({
        "from": "2026-12-14",
        "to": "2026-12-15",
        "currency": "credits",
        "items": [row_two],
        "next_page_token": null,
    })
    .to_string();

    let server = Server::start(vec![
        route(
            "GET",
            "/api/objectstore/buckets/usage/?from=2026-12-14&to=2026-12-15&bucket=customer-a-backups&limit=1&page_token=-cur_page_2",
            Reply::json(200, &page_two),
        ),
        route_of(&s3::BUCKET_USAGE_DAILY, [], Reply::json(200, &page_one)),
    ]);
    let home = Home::new();

    let one = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .env("HIPPIUS_PROJECT", PROJECT)
        .run(&[
            "s3",
            "buckets",
            "usage",
            "--from",
            "2026-12-14",
            "--to",
            "2026-12-15",
            "--bucket",
            "customer-a-backups",
            "--limit",
            "1",
        ])
        .ok();
    assert_eq!(one["from"], "2026-12-14");
    assert_eq!(one["to"], "2026-12-15");
    assert_eq!(one["currency"], "credits");
    assert_eq!(one["next_page_token"], "-cur_page_2");
    assert_eq!(one["items"], json!([row_one]));
    let first_req = &server.requests()[0];
    assert_eq!(first_req.header("x-hippius-account"), Some(MEMBER));
    assert_eq!(first_req.header("x-hippius-project"), Some(PROJECT));
    assert_eq!(
        first_req.target,
        "/api/objectstore/buckets/usage/?from=2026-12-14&to=2026-12-15&bucket=customer-a-backups&limit=1"
    );

    let all = Hippius::against(&home, &server)
        .run(&[
            "s3",
            "buckets",
            "usage",
            "--from",
            "2026-12-14",
            "--to",
            "2026-12-15",
            "--bucket",
            "customer-a-backups",
            "--limit",
            "1",
            "--all",
        ])
        .ok();
    assert_eq!(all, json!([row_one, row_two]));
}

#[test]
fn buckets_usage_dry_run_and_text_table_render_without_dropping_fields() {
    let (_, row_two) = sample_usage_rows();
    let page = json!({
        "from": "2026-12-14",
        "to": "2026-12-15",
        "currency": "credits",
        "items": [row_two],
        "next_page_token": null,
    })
    .to_string();
    let server = Server::start(vec![route(
        "GET",
        &format!("/api/objectstore/buckets/usage/?bucket_id={ID}&limit=100"),
        Reply::json(200, &page),
    )]);
    let home = Home::new();

    let dry = Hippius::tokenless(&home, &server)
        .run(&[
            "--account",
            MEMBER,
            "--project",
            PROJECT,
            "s3",
            "buckets",
            "usage",
            "--from",
            "2026-12-14",
            "--to",
            "2026-12-15",
            "--bucket",
            "customer-a-backups",
            "--limit",
            "25",
            "--dry-run",
        ])
        .ok();
    assert_eq!(draft(&dry)["method"], "GET");
    assert_eq!(
        draft(&dry)["url"],
        format!(
            "{}/api/objectstore/buckets/usage/?from=2026-12-14&to=2026-12-15&bucket=customer-a-backups&limit=25",
            server.url()
        )
    );
    assert_eq!(draft(&dry)["account_header"], MEMBER);
    assert_eq!(draft(&dry)["project_header"], PROJECT);
    assert_eq!(draft(&dry)["billing_header"], serde_json::Value::Null);
    assert!(server.requests().is_empty());

    let text_run = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "s3",
        "buckets",
        "usage",
        "--bucket-id",
        ID,
    ]);
    assert_eq!(text_run.code(), Some(0), "{}", text_run.stderr());
    let text = text_run.stdout();
    for expected in [
        "day",
        "bucket_name",
        "gib_hours",
        "avg_bytes",
        "cost_at_rate_credits",
        "2026-12-15",
        "customer-a-backups",
        "12.000000",
        "from: 2026-12-14",
        "to: 2026-12-15",
        "currency: credits",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
}

#[test]
fn buckets_usage_refuses_bad_dates_reversed_or_long_ranges_billing_and_malformed_pages() {
    let server = Server::start(vec![]);
    let home = Home::new();

    // Billing selector is refused on both real runs and dry runs without sending a request.
    for extra in [&[][..], &["--dry-run"][..]] {
        let mut args = vec!["--billing", BILLING, "s3", "buckets", "usage"];
        args.extend_from_slice(extra);
        Hippius::against(&home, &server)
            .run(&args)
            .fails(2, "billing_scope_unsupported");
    }

    // Invalid dates, reversed window, >366-day window, conflicting bucket selectors, bad UUID/limit/token.
    for bad in [
        &["s3", "buckets", "usage", "--from", "2026-02-30"][..],
        &["s3", "buckets", "usage", "--to", "not-a-day"],
        &[
            "s3",
            "buckets",
            "usage",
            "--from",
            "2026-12-15",
            "--to",
            "2026-12-01",
        ],
        &[
            "s3",
            "buckets",
            "usage",
            "--from",
            "2026-12-15",
            "--to",
            "2026-12-01",
            "--dry-run",
        ],
        &[
            "s3",
            "buckets",
            "usage",
            "--from",
            "2024-01-01",
            "--to",
            "2025-01-01",
        ],
        &[
            "s3",
            "buckets",
            "usage",
            "--bucket",
            "photos",
            "--bucket-id",
            ID,
        ],
        &["s3", "buckets", "usage", "--bucket", "Bad_Name"],
        &["s3", "buckets", "usage", "--bucket-id", "not-a-uuid"],
        &["s3", "buckets", "usage", "--limit", "0"],
        &["s3", "buckets", "usage", "--limit", "1001"],
        &["s3", "buckets", "usage", "--page-token", ""],
        &["s3", "buckets", "usage", "--page-token", "a b"],
        &["s3", "buckets", "usage", "--page-token", "tok2", "--all"],
    ] {
        Hippius::against(&home, &server).run(bad).fails(2, "usage");
    }
    assert!(server.requests().is_empty());

    // Malformed server responses exit 1 `internal` rather than silently truncating.
    for body in [
        "[]",
        r#"{"items":[]}"#,
        r#"{"items":[],"next_page_token":42}"#,
        r#"{"items":[],"next_page_token":""}"#,
    ] {
        let bad_srv = Server::start(vec![route_of(
            &s3::BUCKET_USAGE_DAILY,
            [],
            Reply::json(200, body),
        )]);
        Hippius::against(&home, &bad_srv)
            .run(&["s3", "buckets", "usage"])
            .fails(1, "internal");
    }
}
