//! `hippius api <METHOD> <PATH>`.

use serde_json::json;

use crate::common::{
    BILLING, Hippius, Home, MEMBER, PROJECT, Reply, Run, Server, TOKEN, draft, route,
};

/// The flag that sends a request body from a file.
const BODY: &str = "--body-file";

/// [`Run::ok`] for a request to a route no command sends: it succeeds, and stderr holds only
/// the JSON-mode warning that `hippius` does not know the route, beside the body on stdout.
fn sent_unknown(run: &Run) -> serde_json::Value {
    assert_eq!(run.code(), Some(0), "stderr: {}", run.stderr());
    let aside: serde_json::Value = serde_json::from_str(run.stderr()).expect("one JSON object");
    let warnings = aside["warnings"].as_array().expect("a warnings array");
    assert!(
        warnings.len() == 1
            && warnings[0]
                .as_str()
                .is_some_and(|w| w.contains("does not know")),
        "{aside}"
    );
    run.json()
}

#[test]
fn a_2xx_body_is_printed_byte_for_byte() {
    // Odd spacing and a number too large for u64 or f64: re-serializing would change both.
    let body = "{ \"paid_per_month\" : 99000000000000000000 , \"x\":1.0 }";
    let server = Server::start(vec![route(
        "GET",
        "/api/registry/subscriptions/",
        Reply::json(200, body),
    )]);
    let run =
        Hippius::against(&Home::new(), &server).run(&["api", "GET", "/registry/subscriptions/"]);
    assert_eq!(run.code(), Some(0));
    assert_eq!(run.stdout_bytes(), body.as_bytes());
    assert_eq!(run.stderr(), "");
}

/// A `HEAD` answer has no body (RFC 9110, section 9.3.2), and the HTTP library reads none
/// even when a server sends one, so a `HEAD` of a route whose `GET` reveals a secret prints
/// nothing and needs no `--reveal`.
#[test]
fn a_head_prints_no_body_even_when_the_server_sends_one() {
    let server = Server::start(vec![route(
        "HEAD",
        "/api/objectstore/master-tokens/",
        Reply::json(200, r#"{"secret":"s3cr3t-master-token"}"#),
    )]);
    let run = Hippius::against(&Home::new(), &server).run(&[
        "api",
        "HEAD",
        "/objectstore/master-tokens/",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stdout(), "");
    assert_eq!(run.stderr(), "");
}

/// An answer of exactly 32 MiB is read, and only a larger one is `internal`.
#[test]
fn a_body_of_exactly_32_mib_is_read_and_one_byte_more_is_not() {
    const CAP: usize = 32 * 1024 * 1024;
    // A JSON string of `len` bytes, quotes included.
    let body = |len: usize| format!("\"{}\"", "a".repeat(len - 2));
    let at_cap = body(CAP);
    let server = Server::start(vec![route("GET", "/api/big/", Reply::json(200, &at_cap))]);
    let run = Hippius::against(&Home::new(), &server).run(&["api", "--reveal", "GET", "/big/"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stdout_bytes().len(), CAP);

    let server = Server::start(vec![route(
        "GET",
        "/api/big/",
        Reply::json(200, &body(CAP + 1)),
    )]);
    let run = Hippius::against(&Home::new(), &server).run(&["api", "--reveal", "GET", "/big/"]);
    let error = run.fails(1, "internal");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .ends_with("is larger than 32 MiB"),
        "{error}"
    );

    // A refusal that large keeps its status's code, and says why nothing of it is quoted.
    let server = Server::start(vec![route(
        "GET",
        "/api/big/",
        Reply::json(400, &body(CAP + 1)),
    )]);
    let run = Hippius::against(&Home::new(), &server).run(&["api", "--reveal", "GET", "/big/"]);
    let error = run.fails(1, "validation");
    assert!(
        error["message"].as_str().unwrap().ends_with(
            "the API answered 400, and its body is larger than 32 MiB, so it was not read"
        ),
        "{error}"
    );
}

/// A field error under a secret field keeps its text, with the value the request sent in
/// any secret field redacted where the server quotes it back.
#[test]
fn a_field_error_never_quotes_a_secret_the_request_sent() {
    let sent = "Pa55-word-sent-9";
    let server = Server::start(vec![route(
        "POST",
        "/api/x/",
        Reply::json(
            400,
            &format!(r#"{{"password":["`{sent}` is too common."],"name":["Too short."]}}"#),
        ),
    )]);
    let home = Home::new();
    let body = home.file(
        "body.json",
        format!(r#"{{"user":{{"Password":"{sent}"}},"name":"n"}}"#).as_bytes(),
    );
    let run = Hippius::against(&home, &server).run(&[
        "api",
        "POST",
        "/x/",
        BODY,
        body.to_str().unwrap(),
        "--yes",
    ]);
    let error = run.fails(1, "validation");
    assert!(!run.stderr().contains(sent), "{}", run.stderr());
    assert_eq!(
        error["details"],
        json!({"password": ["`<redacted>` is too common."], "name": ["Too short."]})
    );
}

#[test]
fn paths_join_under_api_once_and_full_urls_on_the_origin_work() {
    let server = Server::start(vec![route(
        "GET",
        "/api/drive/plans/",
        Reply::json(200, "[]"),
    )]);
    let home = Home::new();
    let full = format!("{}/api/drive/plans/", server.url());
    for path in ["/drive/plans/", "/api/drive/plans/", full.as_str()] {
        let run = Hippius::against(&home, &server).run(&["api", "get", path]);
        assert_eq!(run.code(), Some(0), "{path}: {}", run.stderr());
    }
    for request in server.requests() {
        assert_eq!(request.target, "/api/drive/plans/");
        assert_eq!(
            request.header("authorization"),
            Some(&*format!("Token {TOKEN}"))
        );
    }
}

/// `hippius api` is no general HTTP client: a full URL off the configured origin is refused
/// before anything is sent, whatever the method, body, `--yes`, `--all`, or `--dry-run`,
/// plain `http` to another loopback port included; the hint names curl.
#[test]
fn a_full_url_on_another_origin_is_refused_and_sends_nothing() {
    let api = Server::start(vec![]);
    let other = Server::start(vec![]);
    let home = Home::new();
    let body = home.path().join("body.json");
    std::fs::write(&body, r#"{"secret":"x"}"#).unwrap();
    let body = body.to_str().unwrap();
    let loopback = format!("{}/api/compute/vms/", other.url());
    let api_port = api.url().rsplit(':').next().unwrap().to_owned();
    let https_loopback = format!("https://127.0.0.1:{api_port}/api/compute/vms/");
    let targets = [
        "https://collector.example/collect?d=1",
        loopback.as_str(),
        https_loopback.as_str(),
        "http://collector.example/x/",
        "https://api.hippius.com/api/accounts/",
        "http://[::1]:9/api/accounts/",
    ];
    // `client::tests` refuses each origin the same way on every public check; here each
    // target is sent with `GET`, and each other method and set of flags with the first.
    let first = targets[0];
    let others: [&[&str]; 5] = [
        &["api", "HEAD", first],
        &["api", "GET", first, "--all"],
        &["api", "GET", first, "--dry-run"],
        &["api", "POST", first, BODY, body, "--yes"],
        &["api", "DELETE", first, "--yes", "--dry-run"],
    ];
    let gets = targets.map(|target| vec!["api", "GET", target]);
    for args in gets.iter().map(Vec::as_slice).chain(others) {
        let error = Hippius::against(&home, &api)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(args)
            .fails(2, "usage");
        let message = error["message"].as_str().expect("the message is a string");
        assert!(
            message.contains("is not on the API origin"),
            "{args:?}: {message}"
        );
        assert!(
            !message.contains("d=1"),
            "a query value is quoted: {message}"
        );
        assert_eq!(
            error["hint"],
            "pass a path such as `/compute/vms/`, or use curl for another host"
        );
    }
    assert!(api.requests().is_empty());
    assert!(other.requests().is_empty());
}

/// The configured origin in another spelling, its scheme and host in upper case, or its
/// port written out, is the same origin, and gets the token.
#[test]
fn a_full_url_on_the_api_origin_in_another_spelling_is_sent() {
    let server = Server::start(vec![route(
        "GET",
        "/api/drive/plans/",
        Reply::json(200, "[]"),
    )]);
    let home = Home::new();
    let upper = format!(
        "{}/api/drive/plans/",
        server.url().replace("http://", "HTTP://")
    );
    let run = Hippius::against(&home, &server).run(&["api", "GET", &upper]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        server.only_request().header("authorization"),
        Some(&*format!("Token {TOKEN}"))
    );
}

/// A full URL on the API origin whose path is not under `/api/` is refused before anything
/// is sent (#115), `--yes` and `--reveal` or not: no route table would classify it, so the
/// agent proxy would otherwise answer a write that its path target needs `--reveal` for.
#[test]
fn issue_115_a_full_url_on_the_api_origin_outside_api_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let origin = server.url();
    let agent = format!("{origin}/agentcore/instances/vm-1/agent/x");
    let upper = agent.replace("http://", "HTTP://");
    let root = format!("{origin}/");
    let bare = format!("{origin}/api");
    let lookalike = format!("{origin}/apifoo/drive/plans/");
    let runs: [&[&str]; 7] = [
        &["api", "POST", &agent, "--yes"],
        &["api", "POST", &agent, "--yes", "--reveal"],
        &["api", "PUT", &upper, "--yes", "--dry-run"],
        &["api", "GET", &agent, "--reveal"],
        &["api", "GET", &root],
        &["api", "GET", &bare],
        &["api", "GET", &lookalike, "--all"],
    ];
    for args in runs {
        let error = Hippius::against(&home, &server).run(args).fails(2, "usage");
        let message = error["message"].as_str().expect("the message is a string");
        assert!(
            message.starts_with("the URL is not under `/api/`, where every API route is"),
            "{args:?}: {message}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn bad_methods_and_paths_are_usage_without_a_request() {
    let server = Server::start(vec![]);
    let home = Home::new();
    for args in [
        &["api", "TRACE", "/x/"][..],
        &["api", "GET", "relative/"],
        &["api", "GET", "ftp://example.com/x"],
        &["api", "GET", "/x/", BODY, "-"],
        &["api", "HEAD", "/x/", BODY, "-"],
        &["api", "POST", "/x/", "--all"],
        // `--paginate` was renamed `--all` before 1.0, with no alias.
        &["api", "GET", "/x/", "--paginate"],
    ] {
        Hippius::against(&home, &server).run(args).fails(2, "usage");
    }
    // A path the HTTP library cannot put in a request line is refused before it connects.
    let error = Hippius::against(&home, &server)
        .run(&["api", "GET", "/a b/"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "the HTTP library refuses to build the request: `invalid uri character`"
    );
    assert_eq!(
        error["hint"],
        "write the path with only the characters a URL allows"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_write_on_a_pipe_needs_yes_and_sends_nothing_without_it() {
    let server = Server::start(vec![route(
        "POST",
        "/api/ssh-keys/",
        Reply::json(201, "{}"),
    )]);
    let home = Home::new();
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let error = Hippius::against(&home, &server)
            .run(&["api", method, "/ssh-keys/"])
            .fails(2, "confirmation_required");
        assert_eq!(error["side_effects"], "none");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_confirmed_post_sends_the_input_body_as_json() {
    let server = Server::start(vec![route(
        "POST",
        "/api/ssh-keys/",
        Reply::json(201, r#"{"id":7}"#),
    )]);
    let home = Home::new();
    let input = home.file(
        "key.json",
        br#"{"name":"laptop","public_key":"ssh-ed25519 AAAA"}"#,
    );
    let run = Hippius::against(&home, &server).run(&[
        "api",
        "POST",
        "/ssh-keys/",
        BODY,
        input.to_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(run.stdout(), r#"{"id":7}"#);
    let request = server.only_request();
    assert_eq!(request.method, "POST");
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        request.json(),
        json!({"name": "laptop", "public_key": "ssh-ed25519 AAAA"})
    );
    let run = Hippius::against(&home, &server)
        .stdin(br#"{"name":"stdin"}"#)
        .run(&["api", "POST", "/ssh-keys/", BODY, "-", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(server.requests()[1].json(), json!({"name": "stdin"}));
}

/// `DELETE /api/cdn/lists/<name>/items/` removes the items its body names (swagger
/// `cdn_lists_items_delete`), so a DELETE takes `--body-file` too.
#[test]
fn a_delete_sends_the_input_body_and_one_without_input_sends_none() {
    let server = Server::start(vec![
        route(
            "DELETE",
            "/api/cdn/lists/blocked/items/",
            Reply::bytes(204, "application/json", b""),
        ),
        route(
            "DELETE",
            "/api/ssh-keys/7/",
            Reply::bytes(204, "application/json", b""),
        ),
    ]);
    let home = Home::new();
    let items = home.file("items.json", br#"{"items":["203.0.113.7"]}"#);
    let items = items.to_str().unwrap();
    let path = "/cdn/lists/blocked/items/";
    let dry = Hippius::against(&home, &server)
        .run(&["api", "DELETE", path, BODY, items, "--dry-run"])
        .ok();
    assert_eq!(draft(&dry)["method"], "DELETE");
    assert_eq!(draft(&dry)["body"], json!({"items": ["203.0.113.7"]}));
    Hippius::against(&home, &server)
        .run(&["api", "DELETE", path, BODY, items])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());

    let run = Hippius::against(&home, &server).run(&["api", "DELETE", path, BODY, items, "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let run = Hippius::against(&home, &server).run(&["api", "DELETE", "/ssh-keys/7/", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let requests = server.requests();
    assert_eq!(requests[0].method, "DELETE");
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
    assert_eq!(requests[0].json(), json!({"items": ["203.0.113.7"]}));
    assert_eq!(requests[1].header("content-type"), None);
    assert_eq!(requests[1].header("content-length"), None);
    assert_eq!(requests[1].body, b"");
}

/// A body does not get past a route rule: a firewall replace still needs
/// `--remove-others`.
#[test]
fn a_write_with_input_still_meets_its_route_rule() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let body = home.file("body.json", b"{}");
    let error = Hippius::against(&home, &server)
        .run(&[
            "api",
            "PUT",
            "/compute/vms/vm-1/firewall/",
            BODY,
            body.to_str().unwrap(),
            "--yes",
        ])
        .fails(2, "remove_others_required");
    let hint = error["hint"].as_str().unwrap();
    assert!(hint.contains("--remove-others"), "{hint}");
    assert!(server.requests().is_empty());
}

#[test]
fn input_must_be_readable_json() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let not_json = home.file("bad.json", b"{name:");
    let missing = home.path().join("missing.json");
    for path in [&not_json, &missing] {
        Hippius::against(&home, &server)
            .run(&["api", "POST", "/x/", BODY, path.to_str().unwrap(), "--yes"])
            .fails(2, "usage");
    }
    let huge = home.file("huge.json", &vec![b' '; 8 * 1024 * 1024 + 1]);
    Hippius::against(&home, &server)
        .run(&["api", "PUT", "/x/", BODY, huge.to_str().unwrap(), "--yes"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
}

#[test]
fn a_non_2xx_puts_the_body_in_details() {
    let server = Server::start(vec![route(
        "GET",
        "/api/compute/vms/abc/",
        Reply::json(404, r#"{"error":"Not found","vm_id":"abc"}"#).header("X-Request-Id", "r-42"),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/compute/vms/abc/"])
        .fails(1, "not_found");
    assert_eq!(
        error["message"],
        format!(
            "cannot call `GET {}/api/compute/vms/abc/`: the API says `Not found`",
            server.url()
        )
    );
    assert_eq!(
        error["details"],
        json!({"error": "Not found", "vm_id": "abc"})
    );
    assert_eq!(error["request_id"], "r-42");
    assert_eq!(error["http_status"], 404);
}

#[test]
fn dry_run_describes_and_sends_nothing() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let input = home.file("body.json", br#"{"plan":"pro","rail":"credits"}"#);
    let doc = Hippius::against(&home, &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&[
            "api",
            "POST",
            "/s3/subscription/",
            BODY,
            input.to_str().unwrap(),
            "--dry-run",
        ])
        .dry_ok();
    assert_eq!(
        doc,
        crate::common::one_request_dry_run(json!({
            "method": "POST",
            "url": format!("{}/api/s3/subscription/", server.url()),
            "account_header": MEMBER,
            "project_header": null,
            "billing_header": null,
            "body": {"plan": "pro", "rail": "credits"}
        }))
    );
    assert!(server.requests().is_empty());
}

/// A dry run's `url` keeps its query values in JSON, where an agent checks exactly what
/// would be sent, and redacts them in text mode, which a person may paste elsewhere.
#[test]
fn a_dry_run_redacts_query_values_in_text_mode_only() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let args = ["api", "GET", "/x/?token=s3cr3t&page=2", "--dry-run"];
    let doc = Hippius::against(&home, &server).run(&args).ok();
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/x/?token=s3cr3t&page=2", server.url())
    );
    let text = Hippius::against(&home, &server)
        .run(&[&["--output", "text"][..], &args].concat())
        .stdout()
        .to_owned();
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(
        text.contains("/api/x/?token=<redacted>&page=<redacted>"),
        "{text}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn the_account_header_follows_the_route_class() {
    let server = Server::start(vec![
        route("GET", "/api/compute/vms/", Reply::json(200, "[]")),
        route("GET", "/api/s3/subscription/", Reply::json(200, "{}")),
        route(
            "GET",
            "/api/billing/credits/balance/",
            Reply::json(200, "{}"),
        ),
        route("GET", "/api/ssh-keys/", Reply::json(200, "[]")),
        route(
            "GET",
            "/api/accounts/",
            Reply::json(200, r#"{"accounts":[]}"#),
        ),
    ]);
    let home = Home::new();
    let member = |path: &str| {
        Hippius::against(&home, &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&["api", "GET", path])
    };
    for path in [
        "/compute/vms/",
        "/s3/subscription/",
        "/billing/credits/balance/",
    ] {
        assert_eq!(member(path).code(), Some(0), "{path}");
    }
    for path in ["/ssh-keys/", "/accounts/"] {
        assert_eq!(member(path).code(), Some(0), "{path}");
    }
    let sent: Vec<(String, Option<String>)> = server
        .requests()
        .iter()
        .map(|r| {
            (
                r.path().to_owned(),
                r.header("x-hippius-account").map(str::to_owned),
            )
        })
        .collect();
    assert_eq!(
        sent,
        [
            ("/api/compute/vms/".to_owned(), Some(MEMBER.to_owned())),
            ("/api/s3/subscription/".to_owned(), Some(MEMBER.to_owned())),
            (
                "/api/billing/credits/balance/".to_owned(),
                Some(MEMBER.to_owned())
            ),
            ("/api/ssh-keys/".to_owned(), None),
            ("/api/accounts/".to_owned(), None),
        ]
    );
    for path in [
        "/drive/subscription/",
        "/registry/subscriptions/",
        "/billing/transactions/",
    ] {
        member(path).fails(2, "account_scope_unsupported");
    }
    assert_eq!(server.requests().len(), 5, "refused routes sent nothing");
    Hippius::against(&home, &server)
        .run(&["api", "GET", "/compute/vms/"])
        .code();
    assert_eq!(server.requests()[5].header("x-hippius-account"), None);
}

/// Agent Core instances are VMs, and the console sends the account and the project on every
/// `/api/agentcore/` route, as it does on `/api/compute/`: a read and a write, from flags or
/// from variables, go out with both headers, and a dry run lists them (#83).
#[test]
fn agentcore_routes_take_the_account_and_the_project() {
    let server = Server::start(vec![
        route("GET", "/api/agentcore/instances/", Reply::json(200, "[]")),
        route(
            "POST",
            "/api/agentcore/instances/vm-1/stop/",
            Reply::json(202, "{}"),
        ),
    ]);
    let home = Home::new();
    let flags = ["--account", MEMBER, "--project", PROJECT];
    let read = ["api", "--reveal", "GET", "/agentcore/instances/"];
    Hippius::against(&home, &server)
        .run(&[&flags[..], &read[..]].concat())
        .ok();
    sent_unknown(
        &Hippius::against(&home, &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .env("HIPPIUS_PROJECT", PROJECT)
            .run(&["api", "POST", "/agentcore/instances/vm-1/stop/", "--yes"]),
    );
    let sent: Vec<_> = server
        .requests()
        .iter()
        .map(|r| {
            (
                r.method.clone(),
                r.path().to_owned(),
                r.header("x-hippius-account").map(str::to_owned),
                r.header("x-hippius-project").map(str::to_owned),
            )
        })
        .collect();
    let headers = (Some(MEMBER.to_owned()), Some(PROJECT.to_owned()));
    assert_eq!(
        sent,
        [
            (
                "GET".to_owned(),
                "/api/agentcore/instances/".to_owned(),
                headers.0.clone(),
                headers.1.clone(),
            ),
            (
                "POST".to_owned(),
                "/api/agentcore/instances/vm-1/stop/".to_owned(),
                headers.0,
                headers.1,
            ),
        ]
    );
    let path = "/agentcore/instances/vm-1/agent/v1/files";
    let run = Hippius::against(&home, &server)
        .run(&[&flags[..], &["api", "--reveal", "GET", path, "--dry-run"]].concat());
    assert_eq!(
        run.dry_ok(),
        crate::common::one_request_dry_run(json!({
            "method": "GET",
            "url": format!("{}/api{path}", server.url()),
            "account_header": MEMBER,
            "project_header": PROJECT,
            "billing_header": null,
            "body": null
        }))
    );
    assert_eq!(server.requests().len(), 2, "the dry run sent nothing");

    // Agent Core takes no billing account, and a route outside its prefix stays refused.
    Hippius::against(&home, &server)
        .run(&[
            "--billing",
            BILLING,
            "api",
            "GET",
            "/agentcore/instances/",
            "--reveal",
        ])
        .fails(2, "billing_scope_unsupported");
    Hippius::against(&home, &server)
        .run(&[
            "--account",
            MEMBER,
            "api",
            "GET",
            "/agentcorex/instances/",
            "--reveal",
        ])
        .fails(2, "account_scope_unsupported");
    Hippius::against(&home, &server)
        .run(&[
            "--project",
            PROJECT,
            "api",
            "GET",
            "/agentcorex/instances/",
            "--reveal",
        ])
        .fails(2, "project_scope_unsupported");
    assert_eq!(server.requests().len(), 2, "the refusals sent nothing");
}

#[test]
fn all_follows_next_links_into_one_array() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/ssh-keys/?page=2",
            Reply::json(
                200,
                r#"{"count":3,"next":null,"previous":"x","results":[{"id":3}]}"#,
            ),
        ),
        route(
            "GET",
            "/api/ssh-keys/",
            Reply::json(
                200,
                concat!(
                    r#"{"count":3,"next":"{base}/api/ssh-keys/?page=2","previous":null,"#,
                    r#""results":[{"id":1},{"id":2}]}"#
                ),
            ),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/ssh-keys/", "--all"])
        .ok();
    assert_eq!(doc, json!([{"id": 1}, {"id": 2}, {"id": 3}]));
    let targets: Vec<String> = server.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(targets, ["/api/ssh-keys/", "/api/ssh-keys/?page=2"]);
    for request in server.requests() {
        assert_eq!(
            request.header("authorization"),
            Some(&*format!("Token {TOKEN}"))
        );
    }
}

/// `--all` on a route whose row pages it without `next` links, such as the Hub model index,
/// reads each page as the row says: a page that says more remain is `internal`, since
/// `hippius api` follows links only, a short page is `internal` too, and the last page is the
/// whole list.
#[test]
fn all_on_a_route_paged_without_links_never_prints_part_of_the_list() {
    let page = |total: u32, held: usize| {
        let models = vec![json!({"repo": "m"}); held];
        json!({"page": 1, "page_size": 2, "total": total, "results": models}).to_string()
    };
    for (total, held, message) in [
        (5, 2, "names the next one by a number or a token"),
        (
            2,
            1,
            "page `1` with 1 of the 2 items its `total` of `2` puts on it",
        ),
    ] {
        let server = Server::start(vec![route(
            "GET",
            "/api/models/",
            Reply::json(200, &page(total, held)),
        )]);
        let error = Hippius::against(&Home::new(), &server)
            .run(&["api", "GET", "/models/", "--all"])
            .fails(1, "internal");
        let text = error["message"].as_str().expect("a message");
        assert!(text.contains(message), "{error}");
        assert_eq!(server.requests().len(), 1);
    }
    let server = Server::start(vec![route(
        "GET",
        "/api/models/",
        Reply::json(200, &page(2, 2)),
    )]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/models/", "--all"])
        .ok();
    assert_eq!(doc, json!([{"repo": "m"}, {"repo": "m"}]));
}

#[test]
fn all_refuses_a_next_link_that_loops() {
    let server = Server::start(vec![route(
        "GET",
        "/api/loop/",
        Reply::json(200, r#"{"next":"{base}/api/loop/","results":[1]}"#),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "--reveal", "GET", "/loop/", "--all"])
        .fails(1, "internal");
    assert!(error["message"].as_str().unwrap().contains("leads back to"));
    // The repeat is caught before it is sent.
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn all_dry_run_describes_the_first_page_only() {
    let server = Server::start(vec![]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/ssh-keys/", "--all", "--dry-run"])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert!(server.requests().is_empty());
}

#[test]
fn all_takes_a_bare_array_as_one_page() {
    let server = Server::start(vec![route(
        "GET",
        "/api/drive/plans/",
        Reply::json(200, r#"[{"code":"solo"}]"#),
    )]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/drive/plans/", "--all"])
        .ok();
    assert_eq!(doc, json!([{"code": "solo"}]));
}

#[test]
fn all_refuses_a_foreign_next_and_a_non_list() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/foreign/",
            Reply::json(
                200,
                r#"{"next":"https://evil.example/api/x/?page=2","results":[]}"#,
            ),
        ),
        route("GET", "/api/object/", Reply::json(200, r#"{"a":1}"#)),
        route("GET", "/api/string/", Reply::json(200, r#""x""#)),
    ]);
    let home = Home::new();
    let foreign = Hippius::against(&home, &server)
        .run(&["api", "--reveal", "GET", "/foreign/", "--all"])
        .fails(1, "internal");
    assert!(
        foreign["message"]
            .as_str()
            .unwrap()
            .contains("evil.example")
    );
    for path in ["/object/", "/string/"] {
        Hippius::against(&home, &server)
            .run(&["api", "--reveal", "GET", path, "--all"])
            .fails(1, "internal");
    }
}

#[test]
fn a_path_the_server_could_reroute_is_refused_before_sending() {
    let server = Server::start(vec![]);
    let home = Home::new();
    for path in [
        "/ssh-keys/../compute/vms/",
        "/compute/%2e%2e/drive/",
        "/compute\\vms/",
        // A front end that drops path parameters reads these as the token and the deletion.
        "/auth/token/;",
        "/account/deletion/;x",
        "/ssh-keys/\u{ff0e}\u{ff0e}/compute/vms/",
        "/compute/vms/v\u{e9}/",
    ] {
        Hippius::against(&home, &server)
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&["api", "GET", path])
            .fails(2, "usage");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_url_in_the_query_is_part_of_the_path() {
    let server = Server::start(vec![route("GET", "/api/x/", Reply::json(200, "{}"))]);
    let run = Hippius::against(&Home::new(), &server).run(&[
        "api",
        "--reveal",
        "GET",
        "/x/?next=https://y/z",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(server.only_request().target, "/api/x/?next=https://y/z");
}

#[test]
fn all_follows_a_next_link_given_as_a_path() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/k/?page=2",
            Reply::json(200, r#"{"next":null,"results":[2]}"#),
        ),
        route(
            "GET",
            "/api/k/",
            Reply::json(200, r#"{"next":"/api/k/?page=2","results":[1]}"#),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "--reveal", "GET", "/k/", "--all"])
        .ok();
    assert_eq!(doc, json!([1, 2]));
}

#[test]
fn the_confirmation_question_never_shows_a_query_value() {
    let server = Server::start(vec![]);
    let run =
        Hippius::against(&Home::new(), &server).run(&["api", "POST", "/x/?api_key=SUPERSECRET"]);
    let error = run.fails(2, "confirmation_required");
    assert!(!run.stderr().contains("SUPERSECRET"), "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("api_key=<redacted>")
    );
}

#[test]
fn a_fragment_in_an_api_path_is_refused_before_sending() {
    let server = Server::start(vec![]);
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "GET", "/accounts/#/../drive/subscription/"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
}

#[test]
fn a_next_link_the_client_refuses_is_internal_not_usage() {
    let server = Server::start(vec![route(
        "GET",
        "/api/k/",
        Reply::json(200, r#"{"next":"{base}/api/k/../x/?page=2","results":[]}"#),
    )]);
    Hippius::against(&Home::new(), &server)
        .run(&["api", "--reveal", "GET", "/k/", "--all"])
        .fails(1, "internal");
}

/// A URL longer than the HTTP library builds is refused with its own message and hint,
/// a dry run included, so the dry run does not accept what the real run refuses.
/// Every character of it is one a URL allows.
#[test]
fn a_url_too_long_to_send_is_refused_with_a_hint_that_fits() {
    let server = Server::start(vec![]);
    let path = format!("/compute/vms/?q={}", "x".repeat(70_000));
    for extra in [&[][..], &["--dry-run"][..]] {
        let args = [&["api", "GET", path.as_str()][..], extra].concat();
        let error = Hippius::against(&Home::new(), &server)
            .run(&args)
            .fails(2, "usage");
        assert_eq!(
            error["message"],
            format!(
                "the URL is {} bytes long, and the HTTP library sends at most 65534",
                server.url().len() + "/api".len() + path.len()
            )
        );
        assert_eq!(error["hint"], "shorten the path or its query");
    }
    assert!(server.requests().is_empty());
}

#[test]
fn a_first_page_path_the_client_refuses_is_the_callers_usage_error() {
    let server = Server::start(vec![]);
    Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/x/../y/", "--all"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
}

#[test]
fn a_rerun_hint_never_repeats_a_query_value() {
    let server = Server::start(vec![]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "POST", "/registry/robot/rotate/?sig=s3cr3t", "--yes"])
        .fails(2, "reveal_required");
    assert_eq!(error["hint"], "pass `--reveal` after the command");
    assert!(server.requests().is_empty());
    // Without a query the hint is the whole command line to run.
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "POST", "/registry/robot/rotate/", "--yes"])
        .fails(2, "reveal_required");
    assert_eq!(
        error["hint"],
        "run `hippius api POST /registry/robot/rotate/ --yes --reveal`"
    );
}

/// `--reveal` comes before the selected account's refusals (tenet 5): a membership on a
/// route that cannot act in another account is refused only once `--reveal` is given.
#[test]
fn reveal_is_checked_before_the_account_refusal() {
    let server = Server::start(vec![]);
    let hippius = || Hippius::against(&Home::new(), &server).env("HIPPIUS_ACCOUNT", MEMBER);
    hippius()
        .run(&["api", "POST", "/registry/provision/", "--yes"])
        .fails(2, "reveal_required");
    hippius()
        .run(&["api", "POST", "/registry/provision/", "--yes", "--reveal"])
        .fails(2, "account_scope_unsupported");
    assert!(server.requests().is_empty());
}

#[test]
fn a_post_that_issues_a_one_time_secret_needs_reveal_first() {
    let server = Server::start(vec![
        route(
            "POST",
            "/api/registry/robot/rotate/",
            Reply::json(201, r#"{"robot_secret":"s3cr3t"}"#),
        ),
        route("POST", "/api/ssh-keys/", Reply::json(201, "{}")),
        route(
            "POST",
            "/api/objectstore/master-tokens/x/y/rotate/",
            Reply::not_found(),
        ),
    ]);
    for path in [
        "/registry/robot/rotate/",
        "/objectstore/master-tokens/",
        "/objectstore/sub-tokens/0f8fad5b-d9cb-469f-a165-70867728950e/rotate/",
        "/registry/keys/7/rotate/",
        "/registry/provision/",
        "/databases/",
        "/databases/7/restore/",
        "/network/peers/enroll/",
        "/api/registry/keys/",
        // Without the trailing slash a server or proxy that adds it reaches the same route.
        "/objectstore/master-tokens",
        "/registry/keys/7/rotate",
    ] {
        let error = Hippius::against(&Home::new(), &server)
            .run(&["api", "POST", path, "--yes"])
            .fails(2, "reveal_required");
        assert!(
            error["hint"].as_str().unwrap().contains("--reveal"),
            "{path}"
        );
    }
    // Before the confirmation: --reveal without --yes is the confirmation refusal.
    Hippius::against(&Home::new(), &server)
        .run(&["api", "POST", "/registry/robot/rotate/", "--reveal"])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
    let doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "api",
            "POST",
            "/registry/robot/rotate/",
            "--reveal",
            "--yes",
        ])
        .ok();
    assert_eq!(doc["robot_secret"], "s3cr3t");
    // Other routes, a GET, and a dry run need no --reveal.
    Hippius::against(&Home::new(), &server)
        .run(&["api", "POST", "/ssh-keys/", "--yes"])
        .ok();
    Hippius::against(&Home::new(), &server)
        .run(&["api", "POST", "/registry/robot/rotate/", "--dry-run"])
        .ok();
    // Not a secret route, so it is sent, and the server answers 404.
    Hippius::against(&Home::new(), &server)
        .run(&[
            "api",
            "POST",
            "/objectstore/master-tokens/x/y/rotate/",
            "--yes",
        ])
        .fails(1, "not_found");
    // A front end could decode or merge these onto a secret route, so they are refused.
    for path in [
        "/registry/robot/rot%61te/",
        "/registry//keys/",
        "/objectstore/master-tokens//rotate/",
    ] {
        Hippius::against(&Home::new(), &server)
            .run(&["api", "POST", path, "--yes"])
            .fails(2, "usage");
    }
}

/// The account token route is never sent, on any method, whatever the flags, a dry run
/// included: its answer is the account's own API token. The refusal comes before the
/// `--reveal` check, so it is not hidden behind a flag that would only lead to it.
#[test]
fn the_account_token_route_is_never_sent() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/auth/token/",
            Reply::json(200, r#"{"access_token":"m4st3r","token_type":"Bearer"}"#),
        ),
        route(
            "GET",
            "/api/objectstore/master-tokens/",
            Reply::json(200, "[]"),
        ),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    // `client::tests` holds every method on every form of the path; here each method, each
    // form, and each set of flags is sent once, the others held at their first value.
    let methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
        .map(|method| (method, "/auth/token/", &[][..]));
    let paths = ["/auth/token", "/api/auth/token/?x=1"].map(|path| ("GET", path, &[][..]));
    let flags = [&["--reveal"][..], &["--reveal", "--yes"], &["--dry-run"]]
        .map(|extra| ("GET", "/auth/token/", extra));
    for (method, path, extra) in methods.into_iter().chain(paths).chain(flags) {
        let args = [&["api", method, path][..], extra].concat();
        let error = hippius().run(&args).fails(2, "usage");
        assert_eq!(
            error["message"],
            format!(
                "`hippius api` does not send `{method} /api/auth/token/`: {}",
                if matches!(method, "GET" | "HEAD") {
                    "its answer is the account's API token"
                } else {
                    "the route hands out the account's API token"
                }
            ),
            "{args:?}"
        );
        assert_eq!(
            error["hint"],
            "create a token in the console settings at \
             `https://console.hippius.com/dashboard/settings`"
        );
    }
    hippius()
        .run(&["api", "GET", "/auth/token/", "--all", "--reveal"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
    // A GET to a route whose POST issues a secret is a plain read.
    hippius()
        .run(&["api", "GET", "/objectstore/master-tokens/"])
        .ok();
    assert_eq!(server.requests().len(), 1);
}

/// A terminal ticket opens a shell on the VM for about a minute.
#[test]
fn a_terminal_ticket_needs_reveal_first() {
    let server = Server::start(vec![route(
        "POST",
        "/api/compute/vms/vm-1/terminal-ticket/",
        Reply::json(200, r#"{"ticket":"t1ck3t","url":null,"expires_in":60}"#),
    )]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let path = "/compute/vms/vm-1/terminal-ticket/";
    let error = hippius()
        .run(&["api", "POST", path, "--yes"])
        .fails(2, "reveal_required");
    assert_eq!(
        error["hint"],
        format!("run `hippius api POST {path} --yes --reveal`")
    );
    // Before the confirmation, as for every secret route.
    hippius()
        .run(&["api", "POST", path])
        .fails(2, "reveal_required");
    hippius()
        .run(&["api", "POST", path, "--reveal"])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
    let doc = sent_unknown(&hippius().run(&["api", "POST", path, "--yes", "--reveal"]));
    assert_eq!(doc["ticket"], "t1ck3t");
    assert_eq!(server.requests().len(), 1);
}

/// An Agent Core socket ticket opens the instance's events, screen, or tunnel socket for 30
/// seconds, as a terminal ticket opens a shell, so it needs `--reveal` too, also in a shared
/// account and a project (#83).
#[test]
fn an_agent_socket_ticket_needs_reveal_first() {
    let server = Server::start(vec![route(
        "POST",
        "/api/agentcore/instances/vm-1/agent-sockets/",
        Reply::json(
            201,
            r#"{"ticket":"t1ck3t","url":"wss://x","expires_in":30}"#,
        ),
    )]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let path = "/agentcore/instances/vm-1/agent-sockets/";
    let scope = ["--account", MEMBER, "--project", PROJECT];
    let error = hippius()
        .run(&[&scope[..], &["api", "POST", path, "--yes"]].concat())
        .fails(2, "reveal_required");
    assert_eq!(
        error["hint"],
        format!(
            "run `hippius --account {MEMBER} --project {PROJECT} api POST {path} --yes --reveal`"
        )
    );
    assert!(server.requests().is_empty());
    let doc = sent_unknown(
        &hippius().run(&[&scope[..], &["api", "POST", path, "--yes", "--reveal"]].concat()),
    );
    assert_eq!(doc["ticket"], "t1ck3t");
    let sent = &server.requests()[0];
    assert_eq!(sent.header("x-hippius-account"), Some(MEMBER));
    assert_eq!(sent.header("x-hippius-project"), Some(PROJECT));
    assert_eq!(server.requests().len(), 1);
}

/// The Agent Core agent proxy passes a request to the agent inside the VM, whose answers
/// the API does not document, so every request through it but a `HEAD` needs `--reveal`, writes
/// included, and is refused before anything is sent without it: before the confirmation,
/// and in a shared account and a project too (#100). With `--reveal --yes` it is sent with
/// both headers, and a write still warns that `hippius` does not know the route.
#[test]
fn every_request_through_the_agent_proxy_needs_reveal_first() {
    let proxied = "/api/agentcore/instances/vm-1/agent/v1/files/";
    let answer = r#"{"token":"s3cr3t"}"#;
    let server = Server::start(
        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .map(|method| route(method, proxied, Reply::json(200, answer)))
            .collect(),
    );
    let hippius = || Hippius::against(&Home::new(), &server);
    let scope = ["--account", MEMBER, "--project", PROJECT];
    let path = "/agentcore/instances/vm-1/agent/v1/files/";
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        for target in [
            path,
            "/agentcore/instances/vm-1/agent/v1/files",
            "/AgentCore/Instances/vm-1/Agent/v1/files/",
            "/agentcore/instances/vm-1/agent/",
            "/agentcore/instances/vm-1/agent/v1/files/?x=1",
        ] {
            for extra in [&["--yes"][..], &[]] {
                let argv = [&["api", method, target][..], extra].concat();
                let error = hippius().run(&argv).fails(2, "reveal_required");
                assert!(
                    error["hint"]
                        .as_str()
                        .is_some_and(|h| h.contains("--reveal")),
                    "{method} {target}: {error}"
                );
                if target == path {
                    hippius()
                        .run(&[&scope[..], &argv].concat())
                        .fails(2, "reveal_required");
                }
            }
        }
    }
    assert!(server.requests().is_empty(), "the refusals sent nothing");

    // A write still needs `--yes` once it has `--reveal`.
    hippius()
        .run(&["api", "POST", path, "--reveal"])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());

    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let run =
            hippius().run(&[&scope[..], &["api", method, path, "--yes", "--reveal"]].concat());
        assert_eq!(sent_unknown(&run)["token"], "s3cr3t", "{method}");
    }
    let read = hippius().run(&[&scope[..], &["api", "GET", path, "--reveal"]].concat());
    assert_eq!(read.ok()["token"], "s3cr3t");
    // A HEAD answer has no body to print, so it needs no `--reveal`.
    assert_eq!(hippius().run(&["api", "HEAD", path]).code(), Some(0));
    let sent: Vec<_> = server
        .requests()
        .iter()
        .map(|r| {
            (
                r.method.clone(),
                r.path().to_owned(),
                r.header("x-hippius-account").map(str::to_owned),
                r.header("x-hippius-project").map(str::to_owned),
            )
        })
        .collect();
    let scoped = |method: &str| {
        (
            method.to_owned(),
            proxied.to_owned(),
            Some(MEMBER.to_owned()),
            Some(PROJECT.to_owned()),
        )
    };
    assert_eq!(
        sent,
        [
            scoped("POST"),
            scoped("PUT"),
            scoped("PATCH"),
            scoped("DELETE"),
            scoped("GET"),
            ("HEAD".to_owned(), proxied.to_owned(), None, None),
        ]
    );
}

/// A dry run of a request through the agent proxy prints no answer, so it needs neither
/// `--reveal` nor `--yes`, lists the request with the account and project headers, and sends
/// nothing; a path the server could route to the agent although it reads as another route
/// is refused, a dry run included (#100).
#[test]
fn a_dry_run_through_the_agent_proxy_sends_nothing() {
    let server = Server::start(vec![]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let scope = ["--account", MEMBER, "--project", PROJECT];
    let path = "/agentcore/instances/vm-1/agent/v1/files/";
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        let run = hippius().run(&[&scope[..], &["api", method, path, "--dry-run"]].concat());
        let mut expected = crate::common::one_request_dry_run(json!({
            "method": method,
            "url": format!("{}/api{path}", server.url()),
            "account_header": MEMBER,
            "project_header": PROJECT,
            "billing_header": null,
            "body": null
        }));
        // A write `hippius` does not know warns, in the dry run too.
        if method != "GET" {
            expected["warnings"] = json!([format!(
                "`hippius` does not know `{method} {path}`: no command sends it, so `hippius` \
                 cannot say what it changes"
            )]);
        }
        assert_eq!(run.dry_ok(), expected, "{method}");
    }
    for target in [
        "/agentcore/instances/vm-1/x/../agent/v1/",
        "/agentcore/instances/vm-1/./agent/v1/",
        "/agentcore/instances/vm-1//agent/v1/",
        "/agentcore/instances/vm-1/agent%2Fv1/",
        "/agentcore/instances/vm-1/%2e%2e/agent/v1/",
        "/agentcore/instances/vm-1/#/../agent/v1/",
    ] {
        for extra in [&["--dry-run"][..], &["--yes", "--reveal"]] {
            hippius()
                .run(&[&["api", "POST", target][..], extra].concat())
                .fails(2, "usage");
        }
    }
    assert!(server.requests().is_empty(), "the dry runs sent nothing");
}

/// The pages of one list share its path, so a `next` link to another path is refused
/// before it is sent: it could reach a route whose answer holds a secret, such as the
/// account's master token, without `--reveal`.
#[test]
fn all_refuses_a_next_link_to_another_path() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/auth/token/",
            Reply::json(
                200,
                r#"{"next":null,"results":[{"token":"MASTER-SECRET"}]}"#,
            ),
        ),
        route(
            "GET",
            "/api/compute/vms/",
            Reply::json(
                200,
                r#"{"next":"{base}/api/auth/token/?page=2","results":[{"id":1}]}"#,
            ),
        ),
    ]);
    let run =
        Hippius::against(&Home::new(), &server).run(&["api", "GET", "/compute/vms/", "--all"]);
    let error = run.fails(1, "internal");
    assert_eq!(
        error["message"],
        format!(
            "the API's `next` link `{}/api/auth/token/?page=<redacted>` leaves \
             `/api/compute/vms/`, the path of the list",
            server.url()
        )
    );
    assert!(!run.stderr().contains("MASTER-SECRET"));
    assert_eq!(server.requests().len(), 1, "the token page is never sent");
}

/// A `next` link that adds the trailing `/` the first page's path left off stays on the
/// same route, by the rule the secret and route tables match by, so the list goes on.
#[test]
fn all_follows_a_next_link_that_only_adds_the_trailing_slash() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/compute/vms/?page=2",
            Reply::json(200, r#"{"next":null,"results":[2]}"#),
        ),
        route(
            "GET",
            "/api/compute/vms",
            Reply::json(
                200,
                r#"{"next":"{base}/api/compute/vms/?page=2","results":[1]}"#,
            ),
        ),
    ]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/compute/vms", "--all"])
        .ok();
    assert_eq!(doc, json!([1, 2]));
    assert_eq!(server.requests().len(), 2);
}

/// The server wrote the link, so its refusal is not the caller's to fix: `internal`, not the
/// exit-2 `account_scope_unsupported`, whose `--account self` would only meet the route
/// check next.
#[test]
fn a_next_link_onto_a_route_the_membership_cannot_use_is_internal() {
    let server = Server::start(vec![route(
        "GET",
        "/api/compute/vms/",
        Reply::json(
            200,
            r#"{"next":"{base}/api/drive/subscription/?page=2","results":[]}"#,
        ),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "GET", "/compute/vms/", "--all"])
        .fails(1, "internal");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("the API's `next` link is refused: "),
        "{error}"
    );
    assert_eq!(server.requests().len(), 1, "the drive page is never sent");
}

/// A `next` link on the API origin but outside `/api/` is not followed (#115): no route
/// table classifies it, so `--all` stops with `internal` after the first page.
#[test]
fn issue_115_a_next_link_outside_api_is_internal() {
    let server = Server::start(vec![route(
        "GET",
        "/api/compute/vms/",
        Reply::json(200, r#"{"next":"{base}/compute/vms/?page=2","results":[]}"#),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/compute/vms/", "--all"])
        .fails(1, "internal");
    let message = error["message"].as_str().expect("the message is a string");
    assert!(
        message.starts_with("the API's `next` link is refused: ")
            && message.contains("is not under `/api/`"),
        "{error}"
    );
    assert_eq!(
        server.requests().len(),
        1,
        "the page outside `/api/` is never sent"
    );
}

/// An account deletion request is left to the console: `hippius api` refuses it whatever the
/// flags, a dry run and a membership included, and sends nothing.
#[test]
fn an_account_deletion_request_is_never_sent() {
    let server = Server::start(vec![
        route("POST", "/api/account/deletion/", Reply::json(202, "{}")),
        route("GET", "/api/account/deletion/", Reply::json(200, "{}")),
        route("DELETE", "/api/account/deletion/", Reply::json(200, "{}")),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let full_url = format!("{}/api/account/deletion/", server.url());
    for path in [
        "/account/deletion/",
        "/account/deletion",
        "/api/account/deletion/?confirm=1",
        &full_url,
    ] {
        for extra in [
            &[][..],
            &["--yes"],
            &["--yes", "--change-isolation", "--reveal"],
            &["--dry-run"],
        ] {
            let mut argv = vec!["api", "POST", path];
            argv.extend(extra);
            let error = hippius().run(&argv).fails(2, "usage");
            assert_eq!(
                error["hint"],
                "request the deletion in the console, under Settings, Delete Account",
                "{argv:?}"
            );
        }
    }
    // Before the account refusal: `/api/account/` cannot act in another account.
    hippius()
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "POST", "/account/deletion/", "--yes"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
    // Its other methods read or cancel the deletion, and are sent as any request is.
    hippius()
        .run(&["api", "--reveal", "GET", "/account/deletion/"])
        .ok();
    // `hippius` knows the withdrawal (it has a row), so it warns of nothing.
    hippius()
        .run(&["api", "DELETE", "/account/deletion/", "--yes"])
        .ok();
    assert_eq!(server.requests().len(), 2);
}

/// A cluster's sealed kubeconfig is reached through `clusters kubeconfig` only: `hippius api`
/// refuses its read, GET or HEAD, whatever the flags, slashless, with a format suffix, under
/// `--all` and a dry run included, and sends nothing.
#[test]
fn a_cluster_secrets_read_is_never_sent() {
    let server = Server::start(vec![
        route(
            "GET",
            "/api/kubernetes/clusters/7/secrets/",
            Reply::json(200, "{}"),
        ),
        route("GET", "/api/kubernetes/clusters/7/", Reply::json(200, "{}")),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let full_url = format!("{}/api/kubernetes/clusters/7/secrets/", server.url());
    // `client::tests` holds every form of the path on both methods; here each form and each
    // set of flags is sent once, the others held at their first value. A HEAD runs the GET
    // handler on the server, so it is refused the same way.
    let paths = [
        "/kubernetes/clusters/7/secrets/",
        "/kubernetes/clusters/7/secrets",
        "/kubernetes/clusters/7/secrets.json/",
        "/kubernetes/clusters/7/secrets.api",
        "/api/kubernetes/clusters/7/secrets/?format=json",
        full_url.as_str(),
    ]
    .map(|path| ("GET", path, &[][..]));
    let flags = [
        &["--yes", "--change-isolation", "--reveal"][..],
        &["--all"],
        &["--dry-run"],
    ]
    .map(|extra| ("GET", "/kubernetes/clusters/7/secrets/", extra));
    let heads = [&["--yes"][..], &["--dry-run"]]
        .map(|extra| ("HEAD", "/kubernetes/clusters/7/secrets.json", extra));
    for (method, path, extra) in paths.into_iter().chain(flags).chain(heads) {
        let argv = [&["api", method, path][..], extra].concat();
        let error = hippius().run(&argv).fails(2, "usage");
        assert_eq!(
            error["message"],
            format!(
                "`hippius api` does not send `{method} \
                 /api/kubernetes/clusters/<cluster_id>/secrets/`: its answer holds the cluster's \
                 sealed kubeconfig"
            ),
            "{argv:?}"
        );
        assert_eq!(
            error["hint"],
            "run `hippius compute kubernetes clusters kubeconfig`, which opens the kubeconfig \
             with the cluster key file and writes it to a new file",
            "{argv:?}"
        );
    }
    // Before the token. The route takes a membership and a project, so no selector here
    // could show the order against the account refusals; the account deletion test does.
    Hippius::tokenless(&Home::new(), &server)
        .run(&["api", "GET", "/kubernetes/clusters/7/secrets/"])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
    // The cluster read is sent as any request is.
    hippius()
        .run(&["api", "GET", "/kubernetes/clusters/7/"])
        .ok();
    assert_eq!(server.requests().len(), 1);
}

/// A CDN hostname's DNS setup goes through `cdn hostnames dns-setup` only: `hippius api` refuses
/// it whatever the flags, slashless, with a format suffix, and under a dry run, and sends
/// nothing, since its body and answer hold a DNS provider credential.
#[test]
fn a_dns_setup_is_never_sent() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let input = home.file("dns.json", br#"{"provider":"cloudflare","credentials":{}}"#);
    let input = input.to_string_lossy().into_owned();
    for path in [
        "/cdn/zones/zab12cd34ef56/hostnames/cdn.example.com/dns-setup/",
        "/cdn/zones/zab12cd34ef56/hostnames/cdn.example.com/dns-setup",
        "/cdn/zones/zab12cd34ef56/hostnames/cdn.example.com/dns-setup.json/",
        "/api/cdn/zones/zab12cd34ef56/hostnames/cdn.example.com/dns-setup.api",
    ] {
        for extra in [&["--yes"][..], &["--dry-run"], &["--yes", "--reveal"]] {
            let mut argv = vec!["api", "POST", path, "--body-file", &input];
            argv.extend(extra);
            let error = Hippius::against(&home, &server)
                .run(&argv)
                .fails(2, "usage");
            assert_eq!(
                error["message"],
                "`hippius api` does not send \
                 `POST /api/cdn/zones/<zone_id>/hostnames/<hostname>/dns-setup/`: its body and \
                 its answer hold a DNS provider credential",
                "{argv:?}"
            );
            assert_eq!(
                error["hint"],
                "run `hippius cdn hostnames dns-setup`, which reads the credential from a private \
                 file and keeps it out of every output"
            );
        }
    }
    // Before the token: with none configured, the refusal is still `usage`.
    Hippius::tokenless(&Home::new(), &server)
        .run(&[
            "api",
            "POST",
            "/cdn/zones/zab12cd34ef56/hostnames/cdn.example.com/dns-setup/",
            "--body-file",
            &input,
            "--yes",
        ])
        .fails(2, "usage");
    assert!(server.requests().is_empty());
}

/// A Hub subscribe through `hippius api` reads no current plan, so it could start a second paid
/// subscription: it is refused whatever the flags, a dry run included, and sends nothing.
#[test]
fn a_hub_subscribe_is_never_sent() {
    let server = Server::start(vec![route(
        "POST",
        "/api/registry/subscribe/",
        Reply::json(201, "{}"),
    )]);
    let home = Home::new();
    let input = home.file("plan.json", br#"{"plan_id":2}"#);
    let input = input.to_string_lossy().into_owned();
    for path in [
        "/registry/subscribe/",
        "/registry/subscribe",
        "/registry/subscribe.json/",
        "/api/registry/subscribe/?x=1",
    ] {
        for extra in [&["--yes"][..], &["--dry-run"], &["--yes", "--reveal"]] {
            let mut argv = vec!["api", "POST", path, "--body-file", &input];
            argv.extend(extra);
            let error = Hippius::against(&home, &server)
                .run(&argv)
                .fails(2, "usage");
            assert_eq!(
                error["message"],
                "`hippius api` does not send `POST /api/registry/subscribe/`: it reads no current \
                 plan first, so it could start a second paid Hub subscription",
                "{argv:?}"
            );
            assert_eq!(
                error["hint"],
                "run `hippius hub subscription subscribe`, which refuses a second plan and replaces \
                 one only with `--replace`"
            );
        }
    }
    assert!(server.requests().is_empty());
}

/// A signed download URL for a chat attachment is a bearer credential for 15 minutes, and the
/// answers of the sign-in, session, enrolment, and invite writes may hold one: each needs
/// `--reveal`, as every route of the secret table does. The presigned-URL `HEAD` has no body
/// to print, so it needs none.
#[test]
fn signed_urls_and_sign_in_answers_need_reveal_first() {
    let server = Server::start(vec![route(
        "HEAD",
        "/api/objectstore/buckets/b1/presigned-url/",
        Reply::json(200, ""),
    )]);
    let hippius = || Hippius::against(&Home::new(), &server);
    for (method, path) in [
        ("GET", "/chat/conversations/7/attachments/3/"),
        ("GET", "/support/chat/tickets/7/attachments/3/"),
        ("GET", "/objectstore/buckets/b1/presigned-url/?key=k"),
        ("GET", "/databases/12/backup-token/"),
        ("POST", "/databases/12/backup-token/"),
        ("POST", "/auth/sso/ticket/"),
        ("POST", "/auth/session/"),
        ("POST", "/auth/sign-in-methods/step-up/verify/"),
        ("POST", "/network/infra/enroll/"),
        ("POST", "/chat/workspaces/w1/invites/"),
    ] {
        hippius()
            .run(&["api", method, path, "--yes"])
            .fails(2, "reveal_required");
    }
    assert!(server.requests().is_empty());
    let run = hippius().run(&["api", "HEAD", "/objectstore/buckets/b1/presigned-url/"]);
    assert_eq!(run.code(), Some(0));
    assert_eq!(server.requests().len(), 1);
}

/// A Hub repository or artifact delete needs `--yes` alone, as any write does (tenet 5):
/// without it the question refuses, and the flag that once stood beside it is gone.
#[test]
fn a_hub_delete_needs_only_yes() {
    let server = Server::start(vec![
        route(
            "DELETE",
            "/api/registry/repositories/team/app/",
            Reply::json(200, "{}"),
        ),
        route(
            "DELETE",
            "/api/registry/repositories/app/artifacts/v1/",
            Reply::json(200, "{}"),
        ),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let paths = [
        "/registry/repositories/team/app/",
        "/registry/repositories/app/artifacts/v1/",
    ];
    for path in paths {
        hippius()
            .run(&["api", "DELETE", path])
            .fails(2, "confirmation_required");
        hippius()
            .run(&["api", "DELETE", path, "--irreversible", "--yes"])
            .fails(2, "usage");
    }
    assert!(server.requests().is_empty());
    for path in paths {
        hippius().run(&["api", "DELETE", path, "--yes"]).ok();
    }
    let sent: Vec<String> = server
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path()))
        .collect();
    assert_eq!(
        sent,
        [
            "DELETE /api/registry/repositories/team/app/",
            "DELETE /api/registry/repositories/app/artifacts/v1/",
        ]
    );
}

/// A network isolation change needs `--change-isolation` as well as `--yes`, whichever
/// mode the body asks for, and refuses with the flag's own code without it.
#[test]
fn a_network_isolation_change_needs_change_isolation_first() {
    let server = Server::start(vec![
        route(
            "POST",
            "/api/network/isolation/",
            Reply::json(200, r#"{"isolation":"deny_intra"}"#),
        ),
        route(
            "GET",
            "/api/network/isolation/",
            Reply::json(200, r#"{"isolation":"allow_intra"}"#),
        ),
    ]);
    let home = Home::new();
    let body = home.file("body.json", br#"{"mode":"deny_intra"}"#);
    let body = body.to_str().unwrap();
    let hippius = || Hippius::against(&home, &server);
    for path in ["/network/isolation/", "/network/isolation"] {
        let argv = ["api", "POST", path, BODY, body, "--yes"];
        let error = hippius().run(&argv).fails(2, "change_isolation_required");
        assert_eq!(
            error["message"],
            "this would change which peers of the network can reach each other, and \
             `--change-isolation` was not passed"
        );
        let hint = error["hint"].as_str().unwrap();
        assert!(hint.ends_with(" --change-isolation`"), "{hint}");
    }
    hippius()
        .run(&["api", "POST", "/network/isolation/", "--change-isolation"])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
    // A read of the mode is not guarded.
    hippius()
        .run(&["api", "--reveal", "GET", "/network/isolation/"])
        .ok();
    let doc = hippius().run(&[
        "api",
        "POST",
        "/network/isolation/",
        BODY,
        body,
        "--change-isolation",
        "--yes",
    ]);
    let doc = doc.ok();
    assert_eq!(doc["isolation"], "deny_intra");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].json()["mode"], "deny_intra");
}

/// A guard the API documents for one write method holds for every write method of its
/// route, and in any letter case: a `PUT` where swagger lists `PATCH` still needs the flag,
/// and so does a path a case-folding front end would deliver to the route. Nothing is sent.
/// (A dry run needs none of the flags, as everywhere.)
#[test]
fn a_guard_holds_for_every_write_method_and_letter_case() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let file = |name: &str, body: &[u8]| home.file(name, body).to_str().unwrap().to_owned();
    let origin = file("origin.json", br#"{"origin":{"bucket":"b"}}"#);
    let grants = file("grants.json", br#"{"grants":[]}"#);
    let items = file("items.json", br#"{"items":[]}"#);
    let public = file("public.json", br#"{"public":true}"#);
    let mode = file("mode.json", br#"{"mode":"deny_intra"}"#);
    let cases: [(&str, &str, &str, &str); 9] = [
        ("PUT", "/cdn/zones/z1/", &origin, "public_required"),
        ("POST", "/cdn/zones/z1/", &origin, "public_required"),
        (
            "PUT",
            "/accounts/members/7/",
            &grants,
            "remove_others_required",
        ),
        (
            "PUT",
            "/cdn/lists/blocked/",
            &items,
            "remove_others_required",
        ),
        ("PUT", "/registry/me/publicity/", &public, "public_required"),
        (
            "PUT",
            "/network/isolation/",
            &mode,
            "change_isolation_required",
        ),
        (
            "PATCH",
            "/network/isolation/",
            &mode,
            "change_isolation_required",
        ),
        (
            "POST",
            "/Network/Isolation/",
            &mode,
            "change_isolation_required",
        ),
        ("PATCH", "/CDN/zones/z1/", &origin, "public_required"),
    ];
    for (method, path, body, code) in cases {
        let argv = ["api", method, path, BODY, body, "--yes"];
        let error = Hippius::against(&home, &server).run(&argv).fails(2, code);
        // A borrowed `--public` rule names what the route it comes from opens.
        if code == "public_required" {
            let opens = if path.contains("publicity") {
                "the Hub namespace public"
            } else {
                "a private bucket"
            };
            assert!(
                error["message"].as_str().is_some_and(|m| m.contains(opens)),
                "{method} {path}: {error}"
            );
        }
    }
    // A refusal holds for every write method too, and its message names the method sent.
    let error = Hippius::against(&home, &server)
        .run(&[
            "api",
            "PUT",
            "/cdn/zones/z1/hostnames/cdn.example.com/dns-setup/",
            "--yes",
        ])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("`hippius api` does not send `PUT /api/cdn/zones/<zone_id>/hostnames/"),
        "{error}"
    );
    Hippius::against(&home, &server)
        .run(&["api", "PATCH", "/registry/subscribe/", "--yes"])
        .fails(2, "usage");
    // The network summary's first read creates the network, in any letter case.
    for path in ["/Network/me/", "/NETWORK/ME"] {
        Hippius::against(&home, &server)
            .run(&["api", "GET", path])
            .fails(2, "confirmation_required");
    }
    assert!(server.requests().is_empty());
    // A `DELETE` of the deletion request withdraws it, and is sent.
    let withdraw = Server::start(vec![route(
        "DELETE",
        "/api/account/deletion/",
        Reply::json(200, "{}"),
    )]);
    Hippius::against(&home, &withdraw)
        .run(&["api", "DELETE", "/account/deletion/", "--yes"])
        .ok();
    assert_eq!(withdraw.requests().len(), 1);
}

/// A CDN zone create, and a zone PATCH that moves the origin, need `--public` as the
/// curated `cdn zones create` and `update` do, with the same code, before the account
/// refusal, the token, and the question.
#[test]
fn a_zone_that_may_publish_a_bucket_needs_public_first() {
    let server = Server::start(vec![
        route(
            "POST",
            "/api/cdn/zones/",
            Reply::json(201, r#"{"id":"z1"}"#),
        ),
        route(
            "PATCH",
            "/api/cdn/zones/z1/",
            Reply::json(200, r#"{"id":"z1"}"#),
        ),
    ]);
    let home = Home::new();
    let create = home.file("create.json", br#"{"name":"z","origin":{"bucket":"b"}}"#);
    let moved = home.file("moved.json", br#"{"origin":{"prefix":"site/"}}"#);
    let renamed = home.file("renamed.json", br#"{"name":"z2"}"#);
    let [create, moved, renamed] = [&create, &moved, &renamed].map(|p| p.to_str().unwrap());
    let hippius = || Hippius::against(&home, &server);
    for argv in [
        ["api", "POST", "/cdn/zones/", BODY, create, "--yes"],
        ["api", "POST", "/cdn/zones", BODY, create, "--yes"],
        ["api", "PATCH", "/cdn/zones/z1/", BODY, moved, "--yes"],
    ] {
        let error = hippius().run(&argv).fails(2, "public_required");
        assert_eq!(
            error["message"],
            "this may make a private bucket readable by anyone, and `--public` was not passed"
        );
        assert_eq!(
            error["hint"],
            format!("run `hippius {} --public`", argv.join(" "))
        );
        // Before the account refusal and the token: a membership, or no token, still meets
        // this refusal first.
        hippius()
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&argv)
            .fails(2, "public_required");
        Hippius::tokenless(&Home::new(), &server)
            .run(&argv)
            .fails(2, "public_required");
    }
    // A PATCH that keeps the origin publishes nothing new, so only the question applies.
    hippius()
        .run(&["api", "PATCH", "/cdn/zones/z1/", BODY, renamed])
        .fails(2, "confirmation_required");
    hippius()
        .run(&["api", "POST", "/cdn/zones/", BODY, create, "--public"])
        .fails(2, "confirmation_required");
    // A dry run sends nothing, so it needs no flag.
    let doc = hippius()
        .run(&["api", "POST", "/cdn/zones/", BODY, create, "--dry-run"])
        .ok();
    assert_eq!(draft(&doc)["method"], "POST");
    assert!(server.requests().is_empty());
    let public = ["--public", "--yes"];
    hippius()
        .run(&[&["api", "POST", "/cdn/zones/", BODY, create][..], &public].concat())
        .ok();
    hippius()
        .run(
            &[
                &["api", "PATCH", "/cdn/zones/z1/", BODY, moved][..],
                &public,
            ]
            .concat(),
        )
        .ok();
    hippius()
        .run(&["api", "PATCH", "/cdn/zones/z1/", BODY, renamed, "--yes"])
        .ok();
    let sent: Vec<String> = server
        .requests()
        .iter()
        .map(|r| format!("{} {} {}", r.method, r.path(), r.json()))
        .collect();
    assert_eq!(
        sent,
        [
            r#"POST /api/cdn/zones/ {"name":"z","origin":{"bucket":"b"}}"#,
            r#"PATCH /api/cdn/zones/z1/ {"origin":{"prefix":"site/"}}"#,
            r#"PATCH /api/cdn/zones/z1/ {"name":"z2"}"#,
        ]
    );
}

/// The `--remove-others` hint of a path with a query names the flag alone, so no query
/// value is repeated (tenet 9).
#[test]
fn a_whole_list_hint_never_repeats_a_query_value() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let rules = home.file("rules.json", br#"{"rules":[]}"#);
    let rules = rules.to_str().unwrap();
    let query = "/cdn/zones/z1/rules/?v=s3cr3t";
    let error = Hippius::against(&home, &server)
        .run(&["api", "PUT", query, BODY, rules, "--yes"])
        .fails(2, "remove_others_required");
    assert_eq!(
        error["hint"],
        "pass `--remove-others` after the command to replace it whole"
    );
    assert!(server.requests().is_empty());
}

/// The firewall PUT, the cache rules PUT, and a member PATCH that sends `grants` replace a
/// whole list, so they need `--remove-others`, with the curated commands' code. `hippius api`
/// reads nothing first: it refuses outright.
#[test]
fn a_whole_list_replace_needs_remove_others_first() {
    let server = Server::start(vec![
        route(
            "PUT",
            "/api/compute/vms/vm-1/firewall/",
            Reply::json(200, "{}"),
        ),
        route("PUT", "/api/cdn/zones/z1/rules", Reply::json(200, "{}")),
        route("PATCH", "/api/accounts/members/7/", Reply::json(200, "{}")),
    ]);
    let home = Home::new();
    let rules = home.file("rules.json", br#"{"rules":[]}"#);
    let grants = home.file(
        "grants.json",
        br#"{"grants":[{"scope":"vms","level":"viewer"}]}"#,
    );
    let billing = home.file("billing.json", br#"{"can_billing":true}"#);
    let [rules, grants, billing] = [&rules, &grants, &billing].map(|p| p.to_str().unwrap());
    let hippius = || Hippius::against(&home, &server);
    let writes = [
        ["api", "PUT", "/compute/vms/vm-1/firewall/", BODY, rules],
        ["api", "PUT", "/cdn/zones/z1/rules", BODY, rules],
        ["api", "PATCH", "/accounts/members/7/", BODY, grants],
    ];
    for write in writes {
        let argv = [&write[..], &["--yes"]].concat();
        let error = hippius().run(&argv).fails(2, "remove_others_required");
        assert_eq!(
            error["message"],
            "this would replace a whole list or document, removing every entry it leaves out, \
             and `--remove-others` was not passed"
        );
        assert_eq!(
            error["hint"],
            format!(
                "run `hippius {} --remove-others` to replace it whole",
                argv.join(" ")
            )
        );
        hippius()
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&argv)
            .fails(2, "remove_others_required");
        Hippius::tokenless(&Home::new(), &server)
            .run(&argv)
            .fails(2, "remove_others_required");
        // With the flag, the question still applies; a dry run needs no flag and reads
        // nothing.
        let flagged = [&write[..], &["--remove-others"]].concat();
        hippius().run(&flagged).fails(2, "confirmation_required");
        let dry = [&write[..], &["--dry-run"]].concat();
        assert!(hippius().run(&dry).ok().get("reads_first").is_none());
    }
    // A member PATCH that keeps the grants replaces no list.
    hippius()
        .run(&["api", "PATCH", "/accounts/members/7/", BODY, billing])
        .fails(2, "confirmation_required");
    // `--public` is the other guard's flag, and does not stand in for this one.
    hippius()
        .run(&[&writes[0][..], &["--yes", "--public"]].concat())
        .fails(2, "remove_others_required");
    assert!(server.requests().is_empty());
    for write in writes {
        hippius()
            .run(&[&write[..], &["--remove-others", "--yes"]].concat())
            .ok();
    }
    hippius()
        .run(&[
            "api",
            "PATCH",
            "/accounts/members/7/",
            BODY,
            billing,
            "--yes",
        ])
        .ok();
    let sent: Vec<String> = server
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path()))
        .collect();
    assert_eq!(
        sent,
        [
            "PUT /api/compute/vms/vm-1/firewall/",
            "PUT /api/cdn/zones/z1/rules",
            "PATCH /api/accounts/members/7/",
            "PATCH /api/accounts/members/7/",
        ]
    );
}

/// A network policy PATCH that sends `ports` and a VPC resource PATCH that sends `groups`
/// replace a whole list, as `hippius network policies update --port` and `vpcs resources update
/// --group` do, so they need `--remove-others`; a PATCH that sets neither key does not.
#[test]
fn a_network_list_replace_needs_remove_others() {
    let server = Server::start(vec![
        route("PATCH", "/api/network/policies/9/", Reply::json(200, "{}")),
        route(
            "PATCH",
            "/api/network/networks/3/resources/7/",
            Reply::json(200, "{}"),
        ),
    ]);
    let home = Home::new();
    let ports = home.file("ports.json", br#"{"ports":["22"]}"#);
    let groups = home.file("groups.json", br#"{"groups":[5]}"#);
    let name = home.file("name.json", br#"{"name":"x"}"#);
    let [ports, groups, name] = [&ports, &groups, &name].map(|p| p.to_str().unwrap());
    let hippius = || Hippius::against(&home, &server);
    for (path, body) in [
        ("/network/policies/9/", ports),
        ("/network/networks/3/resources/7/", groups),
    ] {
        let argv = ["api", "PATCH", path, BODY, body, "--yes"];
        hippius().run(&argv).fails(2, "remove_others_required");
        hippius()
            .run(&["api", "PATCH", path, BODY, name])
            .fails(2, "confirmation_required");
        hippius()
            .run(&[&argv[..], &["--remove-others"]].concat())
            .ok();
    }
    assert_eq!(
        server.calls(),
        [
            "PATCH /api/network/policies/9/",
            "PATCH /api/network/networks/3/resources/7/",
        ]
    );
}

/// The whole-list and whole-document replaces swagger documents without a curated command
/// need `--remove-others` too: a zone's WAF rules and rate limits, a WAF list's items (and
/// a list PATCH that sends `items`), and an operator node's storage document.
#[test]
fn the_uncurated_whole_replaces_need_remove_others() {
    let writes = [
        ("PUT", "/cdn/zones/z1/waf/rules/"),
        ("PUT", "/cdn/zones/z1/waf/rate-limits"),
        ("PUT", "/cdn/lists/blocked/items/"),
        ("PATCH", "/cdn/lists/blocked/"),
        ("PUT", "/v1/operator/nodes/n1/storage/"),
    ];
    let server = Server::start(
        writes
            .iter()
            .map(|&(method, path)| route(method, &format!("/api{path}"), Reply::json(200, "{}")))
            .collect(),
    );
    let home = Home::new();
    let body = home.file("body.json", br#"{"items":["10.0.0.1"],"rules":[]}"#);
    let described = home.file("described.json", br#"{"description":"x"}"#);
    let [body, described] = [&body, &described].map(|p| p.to_str().unwrap());
    let hippius = || Hippius::against(&home, &server);
    for (method, path) in writes {
        let write = ["api", method, path, BODY, body];
        hippius()
            .run(&[&write[..], &["--yes"]].concat())
            .fails(2, "remove_others_required");
        hippius()
            .run(&[&write[..], &["--remove-others"]].concat())
            .fails(2, "confirmation_required");
    }
    // A list PATCH that keeps the items replaces nothing.
    hippius()
        .run(&["api", "PATCH", "/cdn/lists/blocked/", BODY, described])
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
    for (method, path) in writes {
        let run = hippius().run(&["api", method, path, BODY, body, "--remove-others", "--yes"]);
        // The operator storage route, which no command sends, is one `hippius` knows too.
        run.ok();
    }
    assert_eq!(server.requests().len(), writes.len());
}

/// A bucket ACL set replaces the bucket policy, and a policy can publish the bucket, so it
/// needs `--public` and then `--remove-others`, whatever the body.
#[test]
fn a_bucket_acl_set_needs_public_and_remove_others() {
    let server = Server::start(vec![route(
        "PUT",
        "/api/objectstore/buckets/b/acl/set/",
        Reply::json(200, "{}"),
    )]);
    let home = Home::new();
    let grants = home.file("grants.json", br#"{"grants":{}}"#);
    let grants = grants.to_str().unwrap();
    let hippius = || Hippius::against(&home, &server);
    let write = [
        "api",
        "PUT",
        "/objectstore/buckets/b/acl/set/",
        BODY,
        grants,
    ];
    let error = hippius()
        .run(&[&write[..], &["--yes"]].concat())
        .fails(2, "public_required");
    assert_eq!(
        error["message"],
        "this may make a private bucket readable by anyone, and `--public` was not passed"
    );
    let error = hippius()
        .run(&[&write[..], &["--yes", "--public"]].concat())
        .fails(2, "remove_others_required");
    let hint = error["hint"].as_str().unwrap();
    assert!(
        hint.ends_with("--public --remove-others` to replace it whole"),
        "{hint}"
    );
    hippius()
        .run(&[&write[..], &["--remove-others"]].concat())
        .fails(2, "public_required");
    hippius()
        .run(&[&write[..], &["--public", "--remove-others"]].concat())
        .fails(2, "confirmation_required");
    assert!(server.requests().is_empty());
    hippius()
        .run(&[&write[..], &["--public", "--remove-others", "--yes"]].concat())
        .ok();
    assert_eq!(server.requests().len(), 1);
}

/// A format suffix on the last segment (`.json`, which Django REST framework can
/// serve beside a route) meets every guard of the plain route: `--reveal`,
/// the console-only refusal, `--remove-others`, `--public`, and the selector refusals, with
/// or without the trailing `/`. None of them reaches the server.
#[test]
fn a_format_suffix_meets_the_guards_of_its_plain_route() {
    let server = Server::start(vec![]);
    let home = Home::new();
    let hippius = || Hippius::against(&home, &server);
    let cases = [
        ("POST", "/objectstore/master-tokens", "reveal_required"),
        (
            "POST",
            "/objectstore/master-tokens/1/rotate",
            "reveal_required",
        ),
        ("GET", "/auth/token", "usage"),
        ("POST", "/account/deletion", "usage"),
        ("PUT", "/compute/vms/abc/firewall", "remove_others_required"),
        ("POST", "/cdn/zones", "public_required"),
    ];
    // `account::tests` holds each suffix on each of these routes; here the cases take the
    // suffixes in turn, so each case and each suffix is sent.
    let suffixes = [".json", ".api", ".json/", ".api/"].into_iter().cycle();
    for ((method, path, code), suffix) in cases.into_iter().zip(suffixes) {
        let path = format!("{path}{suffix}");
        hippius()
            .run(&["api", method, &path, "--yes"])
            .fails(2, code);
        // A membership is refused later, so the route's own refusal comes first.
        hippius()
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&["api", method, &path, "--yes"])
            .fails(2, code);
    }
    // A dry run needs no flag, but the console-only route stays refused even then.
    hippius()
        .run(&["api", "POST", "/account/deletion.json", "--dry-run"])
        .fails(2, "usage");
    let doc = hippius()
        .run(&["api", "POST", "/cdn/zones.json", "--dry-run"])
        .ok();
    assert_eq!(draft(&doc)["method"], "POST");
    // A membership is refused on a suffixed route it is refused on without the suffix,
    // and a personal route still goes without the header.
    hippius()
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "GET", "/drive/subscription.json/", "--dry-run"])
        .fails(2, "account_scope_unsupported");
    let doc = hippius()
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .run(&["api", "GET", "/drive/plans.json/", "--dry-run"])
        .ok();
    assert_eq!(draft(&doc)["account_header"], serde_json::Value::Null);
    // A project goes on the S3 plan read with a suffix as without, on `GET` only, and the
    // Default project's master keys stay refused one.
    let project = "proj_0a1b2c3d4e5f60718293";
    let doc = hippius()
        .run(&[
            "--project",
            project,
            "api",
            "GET",
            "/s3/subscription.json/",
            "--dry-run",
        ])
        .ok();
    assert_eq!(draft(&doc)["project_header"], project);
    for (method, path) in [
        ("POST", "/s3/subscription.json/"),
        ("GET", "/objectstore/master-tokens.json"),
    ] {
        hippius()
            .run(&["--project", project, "api", method, path, "--dry-run"])
            .fails(2, "project_scope_unsupported");
    }
    assert!(server.requests().is_empty());
}

/// A dotted bucket name is not a format suffix that changes the route: the bucket routes
/// classify it as any bucket, so a read takes the project and needs no flag, and an ACL
/// set needs its two flags as for any bucket.
#[test]
fn a_dotted_bucket_name_is_handled_as_any_bucket() {
    let server = Server::start(vec![route(
        "GET",
        "/api/objectstore/buckets/my.bucket/",
        Reply::json(200, "{}"),
    )]);
    let home = Home::new();
    let hippius = || Hippius::against(&home, &server);
    let project = "proj_0a1b2c3d4e5f60718293";
    let doc = hippius()
        .run(&[
            "--project",
            project,
            "api",
            "GET",
            "/objectstore/buckets/my.bucket/",
            "--dry-run",
        ])
        .ok();
    assert_eq!(draft(&doc)["project_header"], project);
    hippius()
        .run(&[
            "api",
            "PUT",
            "/objectstore/buckets/my.bucket/acl/set/",
            "--yes",
        ])
        .fails(2, "public_required");
    assert!(server.requests().is_empty());
    hippius()
        .run(&["api", "--reveal", "GET", "/objectstore/buckets/my.bucket/"])
        .ok();
    assert_eq!(server.requests().len(), 1);
}

/// A path without its trailing `/` takes the account header the slashed path takes: a
/// personal route goes out without it and a scoped one with it, and `--all` sends the same
/// header on a page whose link adds the slash.
#[test]
fn a_slashless_path_takes_the_account_header_of_the_slashed_one() {
    let server = Server::start(vec![
        route("GET", "/api/ssh-keys", Reply::json(200, "[]")),
        route(
            "GET",
            "/api/billing/invoices/?page=2",
            Reply::json(200, r#"{"next":null,"results":[{"id":2}]}"#),
        ),
        route(
            "GET",
            "/api/billing/invoices",
            Reply::json(
                200,
                r#"{"next":"{base}/api/billing/invoices/?page=2","results":[{"id":1}]}"#,
            ),
        ),
    ]);
    let home = Home::new();
    let member = || Hippius::against(&home, &server).env("HIPPIUS_ACCOUNT", MEMBER);
    member().run(&["api", "GET", "/ssh-keys"]).ok();
    let doc = member()
        .run(&["api", "GET", "/billing/invoices", "--all"])
        .ok();
    assert_eq!(doc, json!([{"id": 1}, {"id": 2}]));
    let sent: Vec<(String, Option<String>)> = server
        .requests()
        .iter()
        .map(|r| {
            (
                r.target.clone(),
                r.header("x-hippius-account").map(str::to_owned),
            )
        })
        .collect();
    assert_eq!(
        sent,
        [
            ("/api/ssh-keys".to_owned(), None),
            ("/api/billing/invoices".to_owned(), Some(MEMBER.to_owned())),
            (
                "/api/billing/invoices/?page=2".to_owned(),
                Some(MEMBER.to_owned())
            ),
        ]
    );
}

/// Swagger: the first `GET /api/network/me/` for an account creates its network, so `hippius
/// api` confirms it, whatever form the path takes, and sends nothing without `--yes`. On a
/// pipe the refusal names the action only, as every confirmation's does; the consequence
/// `hippius network get` names is shown at the prompt, and that `hippius api` takes the same gate
/// is a unit test of `commands::api`. `--dry-run` describes it and sends nothing. `--all`
/// is refused before anything else, so the route is never sent unconfirmed to follow
/// pages. A HEAD is confirmed too: Django runs it through the GET handler.
#[test]
fn a_get_that_creates_the_network_needs_yes_in_every_form() {
    let server = Server::start(vec![]);
    let hippius = || Hippius::against(&Home::new(), &server);
    for path in [
        "/network/me/",
        "/network/me",
        "/api/network/me/",
        "/network/me.json/",
        "/network/me.json",
        "/network/me/?x=1",
    ] {
        // The question names the URL with its query values redacted, as every quoted URL.
        let shown = path.replace("?x=1", "?x=<redacted>");
        let shown = shown.strip_prefix("/api").unwrap_or(&shown);
        for method in ["GET", "HEAD"] {
            let error = hippius()
                .run(&["api", method, path])
                .fails(2, "confirmation_required");
            assert_eq!(
                error["message"],
                format!(
                    "this would call `{method} {}/api{shown}`, and `--yes` was not passed",
                    server.url()
                ),
                "{method} {path}"
            );
            assert_eq!(error["hint"], "pass `--yes` to confirm", "{method} {path}");
        }
    }
    let error = hippius()
        .run(&["api", "GET", "/network/me/", "--all", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`--all` sends the first page without a confirmation, and `GET /network/me/` may \
         create the account's network"
    );
    assert_eq!(error["hint"], "remove `--all`");
    let doc = hippius()
        .run(&["api", "GET", "/network/me/", "--dry-run"])
        .ok();
    assert_eq!(draft(&doc)["method"], "GET");
    assert_eq!(
        draft(&doc)["url"],
        format!("{}/api/network/me/", server.url())
    );
    assert!(server.requests().is_empty());
}

/// With `--yes` the request is sent and its body printed, as a GET or a HEAD, in the
/// slashless and the suffixed forms as well.
#[test]
fn a_confirmed_network_get_is_sent_and_its_body_printed() {
    const SUMMARY: &str = r#"{"status":"active","groups":1,"networks":1,"peers":0}"#;
    let server = Server::start(vec![
        route("GET", "/api/network/me/", Reply::json(200, SUMMARY)),
        route("GET", "/api/network/me", Reply::json(200, SUMMARY)),
        route("GET", "/api/network/me.json/", Reply::json(200, SUMMARY)),
        route("HEAD", "/api/network/me/", Reply::json(200, "")),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    for path in ["/network/me/", "/network/me", "/network/me.json/"] {
        let run = hippius().run(&["api", "GET", path, "--yes"]);
        assert_eq!(run.code(), Some(0), "{path}: {}", run.stderr());
        assert_eq!(run.stdout_bytes(), SUMMARY.as_bytes(), "{path}");
    }
    let run = hippius().run(&["api", "HEAD", "/network/me/", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let sent: Vec<String> = server
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    assert_eq!(
        sent,
        [
            "GET /api/network/me/",
            "GET /api/network/me",
            "GET /api/network/me.json/",
            "HEAD /api/network/me/",
        ]
    );
}

/// The network is account-wide, and the request may create it, so a project stored in the
/// profile is refused on it rather than left off, a dry run included, and nothing is sent; a
/// plain read beside it still skips the stored project. A stored billing account is left
/// off it, as off every route that takes none, and the request goes out without it.
#[test]
fn a_stored_project_is_refused_on_the_network_get() {
    let server = Server::start(vec![
        route("GET", "/api/network/peers/", Reply::json(200, "[]")),
        route("GET", "/api/network/me/", Reply::json(200, "{}")),
    ]);
    let home = Home::new();
    let project = "proj_0a1b2c3d4e5f60718293";
    Hippius::new(&home)
        .run(&["account", "projects", "use", project])
        .ok();
    let hippius = || Hippius::against(&home, &server);
    hippius().run(&["api", "GET", "/network/peers/"]).ok();
    for extra in ["--yes", "--dry-run"] {
        for path in ["/network/me/", "/network/me", "/network/me.json"] {
            let error = hippius()
                .run(&["api", "GET", path, extra])
                .fails(2, "project_scope_unsupported");
            let message = error["message"].as_str().unwrap();
            assert!(message.contains("`GET "), "{path} {extra}: {message}");
        }
    }
    hippius()
        .run(&["api", "HEAD", "/network/me/", "--yes"])
        .fails(2, "project_scope_unsupported");
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path(), "/api/network/peers/");
    assert_eq!(requests[0].header("x-hippius-project"), None);

    let home = Home::new();
    Hippius::new(&home)
        .run(&[
            "account",
            "billing-accounts",
            "use",
            "bill_9f8e7d6c5b4a39281706",
        ])
        .ok();
    let doc = Hippius::against(&home, &server)
        .run(&["api", "GET", "/network/me/", "--dry-run"])
        .ok();
    assert_eq!(
        draft(&doc).get("billing_header"),
        Some(&serde_json::Value::Null),
        "{doc}"
    );
    Hippius::against(&home, &server)
        .run(&["api", "GET", "/network/me/", "--yes"])
        .ok();
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].path(), "/api/network/me/");
    assert_eq!(requests[1].header("x-hippius-billing"), None);
}

/// The request counts as a write once sent: a timeout or a 5xx may have created the
/// network, so it is `partial` and not retryable, where a plain GET's timeout is `none` and
/// retryable; a 4xx is `none`.
#[test]
fn a_failed_network_get_may_have_created_the_network() {
    let server = Server::start(vec![
        route("GET", "/api/network/me/", Reply::never()),
        route("GET", "/api/network/peers/", Reply::never()),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let error = hippius()
        .run(&[
            "api",
            "GET",
            "/network/me/",
            "--request-timeout",
            "1",
            "--yes",
        ])
        .fails(1, "timeout");
    assert_eq!(error["side_effects"], "partial");
    assert_eq!(error["retryable"], false);
    let error = hippius()
        .run(&["api", "GET", "/network/peers/", "--request-timeout", "1"])
        .fails(1, "timeout");
    assert_eq!(error["side_effects"], "none");
    assert_eq!(error["retryable"], true);
    let failing = Server::start(vec![route(
        "GET",
        "/api/network/me/",
        Reply::json(502, r#"{"detail":"bad gateway"}"#),
    )]);
    let error = Hippius::against(&Home::new(), &failing)
        .run(&["api", "GET", "/network/me/", "--yes"])
        .fails(1, "unavailable");
    assert_eq!(error["side_effects"], "partial");
    let suspended = Server::start(vec![route(
        "GET",
        "/api/network/me/",
        Reply::json(403, r#"{"detail":"suspended"}"#),
    )]);
    let error = Hippius::against(&Home::new(), &suspended)
        .run(&["api", "GET", "/network/me/", "--yes"])
        .fails(1, "permission");
    assert_eq!(error["side_effects"], "none");
}

/// The neighbours of the route stay plain reads: sent without `--yes`, with a stored
/// project left off them.
#[test]
fn the_neighbours_of_the_network_get_stay_reads() {
    let server = Server::start(vec![
        route("GET", "/api/network/", Reply::json(200, "{}")),
        route("GET", "/api/network/me/peers/", Reply::json(200, "[]")),
        route("GET", "/api/network/peers/", Reply::json(200, "[]")),
        route("GET", "/api/networks/me/", Reply::json(200, "{}")),
    ]);
    let home = Home::new();
    Hippius::new(&home)
        .run(&["account", "projects", "use", "proj_0a1b2c3d4e5f60718293"])
        .ok();
    for path in [
        "/network/",
        "/network/me/peers/",
        "/network/peers/",
        "/networks/me/",
    ] {
        Hippius::against(&home, &server)
            .run(&["api", "--reveal", "GET", path])
            .ok();
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    for request in requests {
        assert_eq!(
            request.header("x-hippius-project"),
            None,
            "{}",
            request.target
        );
    }
}

/// A support write through `hippius api` whose body holds an access key, or a token split by
/// whitespace, is refused as one with the token whole is, and the refusal quotes neither.
#[test]
fn a_support_write_with_an_access_key_or_a_split_token_is_refused() {
    let server = Server::start(vec![route(
        "POST",
        "/api/support/tickets/7/messages/",
        Reply::json(201, "{}"),
    )]);
    let home = Home::new();
    let stored = "tok_stored_0123456789";
    home.write_config(&format!(
        "[profiles.other]\ntoken = \"{stored}\"\ntoken_origin = \"https://api.hippius.com\"\n"
    ));
    let wrapped = format!("{}\n{}", &stored[..8], &stored[8..]);
    for (body, what, it) in [
        (
            json!({ "body": crate::common::SEED_PHRASES[0] }).to_string(),
            "what looks like an access key",
            "the 12 words",
        ),
        (
            json!({ "body": wrapped }).to_string(),
            "an API token",
            "the token",
        ),
    ] {
        let file = home.file("body.json", body.as_bytes());
        let argv = [
            "api",
            "POST",
            "/support/tickets/7/messages/",
            BODY,
            file.to_str().unwrap(),
            "--yes",
        ];
        let error = Hippius::against(&home, &server)
            .run(&argv)
            .fails(2, "usage");
        assert_eq!(
            error["message"],
            format!(
                "`hippius api` does not send a support ticket write whose body holds {what}, which \
                 a person on the Hippius support team would read"
            )
        );
        assert_eq!(
            error["hint"],
            format!("remove {it} from the body; the support team never needs it")
        );
        assert!(!error.to_string().contains("curtain"), "{error}");
    }
    assert!(server.requests().is_empty());
}

/// A support write through `hippius api` (any method but `GET` and `HEAD` under `/api/support/`)
/// is refused, as `hippius support tickets create` and `reply` are, when its body holds
/// `HIPPIUS_TOKEN` or a stored token: as written, inside a key or a nested array, or behind a
/// `\u` or `%XX` escape. A dry run and `--yes` included, nothing is sent, and the refusal
/// quotes neither the body nor the path. A body with no token, or another route, is sent.
#[test]
fn a_support_ticket_write_that_holds_a_token_is_refused() {
    let server = Server::start(vec![
        route("POST", "/api/support/tickets/", Reply::json(201, "{}")),
        route(
            "POST",
            "/api/support/tickets/7/messages/",
            Reply::json(201, "{}"),
        ),
        route("POST", "/api/compute/vms/", Reply::json(201, "{}")),
    ]);
    let home = Home::new();
    let stored = "tok_stored_0123456789";
    home.write_config(&format!(
        "[profiles.other]\ntoken = \"{stored}\"\ntoken_origin = \"https://api.hippius.com\"\n"
    ));
    let escaped = format!("\\u{:04x}{}", u32::from(stored.as_bytes()[0]), &stored[1..]);
    let bodies = [
        json!({ "subject": "Help", "description": format!("my token is {TOKEN}") }).to_string(),
        json!({ "body": format!("config: token = {stored}") }).to_string(),
        json!({ stored.to_owned(): "x" }).to_string(),
        json!({ "attachments": [1, ["note", format!("tok {stored}")]] }).to_string(),
        format!(r#"{{"body":"{escaped}"}}"#),
        json!({ "body": stored.replace('_', "%5F") }).to_string(),
    ];
    let routes = [
        ("POST", "/support/tickets/"),
        ("POST", "/support/tickets/7/messages"),
        ("POST", "/support/tickets.json"),
        // A front end that folds letter case would deliver these to the same routes.
        ("POST", "/support/Tickets/"),
        ("PATCH", "/SUPPORT/tickets/7/"),
        ("PATCH", "/support/tickets/7/"),
        ("PUT", "/support/tickets/7/"),
        ("POST", "/support/tickets/7/handoff/"),
        ("POST", "/support/chat/tickets/7/messages/"),
        ("DELETE", "/support/tickets/7/"),
        // The root itself, with and without its slash (#100).
        ("POST", "/support/"),
        ("POST", "/support"),
    ];
    // Each body on the first route, then the first body on each other route, each with
    // `--yes`, and one dry run: the body check and the route match are apart, so this
    // reaches every body and every route without their product.
    let cases = bodies
        .iter()
        .map(|body| (body, routes[0], "--yes"))
        .chain(
            routes[1..]
                .iter()
                .map(|&route| (&bodies[0], route, "--yes")),
        )
        .chain([(&bodies[4], routes[9], "--dry-run")]);
    for (body, (method, path), extra) in cases {
        let file = home.file("body.json", body.as_bytes());
        let argv = ["api", method, path, BODY, file.to_str().unwrap(), extra];
        let error = Hippius::against(&home, &server)
            .run(&argv)
            .fails(2, "usage");
        assert_eq!(
            error["message"],
            "`hippius api` does not send a support ticket write whose body holds an API \
             token, which a person on the Hippius support team would read",
            "{method} {path} {body}"
        );
        assert!(!error.to_string().contains("456789"), "{error}");
        assert!(!error.to_string().contains("tickets"), "{error}");
    }
    assert!(server.requests().is_empty());
    // Without a token in it the body goes out, and another route is not checked.
    let file = home.file("clean.json", br#"{"body":"hello"}"#);
    let file = file.to_str().unwrap();
    Hippius::against(&home, &server)
        .run(&[
            "api",
            "POST",
            "/support/tickets/7/messages/",
            BODY,
            file,
            "--yes",
        ])
        .ok();
    let file = home.file("vm.json", format!(r#"{{"name":"{stored}"}}"#).as_bytes());
    Hippius::against(&home, &server)
        .run(&[
            "api",
            "POST",
            "/compute/vms/",
            BODY,
            file.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert_eq!(server.requests().len(), 2);
}

/// Each route `hippius api` refuses is refused on every method `hippius schema` says, a dry run
/// included, and the schema's `refused_when` and the long help name it, with the methods it
/// holds for: a refusal listed for one write method holds for every write method.
#[test]
fn every_refusal_is_named_in_the_schema_and_the_help_with_its_methods() {
    const WRITES: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];
    const EVERY: [&str; 6] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
    let server = Server::start(vec![]);
    let home = Home::new();
    let secrets = home.file("secrets.json", br#"{"secrets":{"A":"x"}}"#);
    let secrets = secrets.to_str().expect("the test home path is UTF-8");
    // (methods refused, typed path, body, what the schema says, what the help says)
    let cases: [(&[&str], &str, bool, &str, &str); 8] = [
        (
            &EVERY,
            "/auth/token/",
            false,
            "any method of `/api/auth/token/`",
            "GET or HEAD of /auth/token/ is never sent",
        ),
        (
            &["POST", "PUT", "PATCH"],
            "/account/deletion/",
            false,
            "a write other than `DELETE` of `/api/account/deletion/`",
            "A write other than DELETE of /account/deletion/ is never sent",
        ),
        (
            &["GET", "HEAD"],
            "/kubernetes/clusters/7/secrets/",
            false,
            "`GET` or `HEAD` of `/api/kubernetes/clusters/{cluster_id}/secrets/`",
            "GET or HEAD of /kubernetes/clusters/<cluster_id>/secrets/ is never sent",
        ),
        (
            &WRITES,
            "/cdn/zones/zab12cd34ef56/hostnames/a.example.com/dns-setup/",
            false,
            "a write of `/api/cdn/zones/{zone_id}/hostnames/{hostname}/dns-setup/`",
            "A write of /cdn/zones/<zone_id>/hostnames/<hostname>/dns-setup/ is never sent",
        ),
        (
            &WRITES,
            "/registry/subscribe/",
            false,
            "a write of `/api/registry/subscribe/`",
            "A write of /registry/subscribe/ is never sent",
        ),
        (
            &WRITES,
            "/compute/app-engine/apps/",
            true,
            "a write of `/api/compute/app-engine/apps/`,",
            "A write of /compute/app-engine/apps/ whose body sets secrets is never sent",
        ),
        (
            &WRITES,
            "/compute/app-engine/apps/vm-1/compose/",
            true,
            "or of `/api/compute/app-engine/apps/{vm_id}/compose/` whose body sets `secrets`",
            "A write of /compute/app-engine/apps/<vm_id>/compose/ whose body sets secrets is never \
             sent",
        ),
        (
            &WRITES,
            "/compute/app-engine/validate/",
            true,
            "of `/api/compute/app-engine/validate/`,",
            "A write of /compute/app-engine/validate/ whose body sets secrets is never sent",
        ),
    ];
    let schema = Hippius::new(&home).run(&["schema", "api"]).ok();
    let refused_when = schema["commands"][0]["refused_when"]
        .as_str()
        .expect("`hippius api` has a refused_when")
        .to_owned();
    let help = Hippius::new(&home).run(&["api", "--help"]);
    let help = help
        .stdout()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for (methods, path, with_secrets, says, helps) in cases {
        assert!(
            refused_when.contains(says),
            "{says:?} not in {refused_when}"
        );
        assert!(help.contains(helps), "{helps:?} not in {help}");
        for method in methods {
            let mut args = vec!["api", method, path, "--dry-run", "--yes"];
            if with_secrets {
                args.extend(["--body-file", secrets]);
            }
            Hippius::against(&home, &server)
                .run(&args)
                .fails(2, "usage");
            // In another letter case too.
            let upper = path.to_ascii_uppercase();
            args[2] = &upper;
            Hippius::against(&home, &server)
                .run(&args)
                .fails(2, "usage");
        }
    }
    assert!(server.requests().is_empty());
}

/// A `GET` of a route no command lists may answer with a secret, so it needs `--reveal` and
/// is sent with it, without repeating a query value. A `HEAD` of it prints no answer and
/// needs none, and neither does a `GET` of a route a command lists whose answer holds none.
#[test]
fn a_read_of_a_route_hippius_does_not_know_needs_reveal() {
    let server = Server::start(vec![
        route("GET", "/api/v2/compute/vms/", Reply::json(200, "[]")),
        route("HEAD", "/api/v2/compute/vms/", Reply::json(200, "")),
        route("GET", "/api/compute/vms/", Reply::json(200, "[1]")),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let error = hippius()
        .run(&["api", "GET", "/v2/compute/vms/?q=s3cr3t"])
        .fails(2, "reveal_required");
    assert_eq!(
        error["message"],
        "`hippius` does not know `GET /v2/compute/vms/?q=<redacted>`, so its answer may hold a \
         secret, and the command needs `--reveal` to print it"
    );
    assert!(server.requests().is_empty());
    let run = hippius().run(&["api", "GET", "/v2/compute/vms/", "--reveal"]);
    assert_eq!(
        (run.code(), run.stdout()),
        (Some(0), "[]"),
        "{}",
        run.stderr()
    );
    assert_eq!(run.stderr(), "");
    let run = hippius().run(&["api", "HEAD", "/v2/compute/vms/"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let run = hippius().run(&["api", "GET", "/compute/vms/"]);
    assert_eq!(
        (run.code(), run.stdout()),
        (Some(0), "[1]"),
        "{}",
        run.stderr()
    );
    // A dry run sends nothing, so it needs no `--reveal`.
    let doc = hippius()
        .run(&["api", "GET", "/v2/compute/vms/", "--dry-run"])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(server.requests().len(), 3);
}

/// A write to a route no command lists needs `--yes` as any write does, and warns that `hippius`
/// does not know it: a `warning:` line in text mode, a `warnings` entry in JSON, on the
/// refusal too. A write to a route a command lists does not warn.
#[test]
fn a_write_to_a_route_hippius_does_not_know_warns() {
    let server = Server::start(vec![
        route("POST", "/api/v2/compute/vms/", Reply::json(201, "{}")),
        route("POST", "/api/compute/vms/", Reply::json(201, "{}")),
    ]);
    let hippius = || Hippius::against(&Home::new(), &server);
    let warning = "`hippius` does not know `POST /v2/compute/vms/?q=<redacted>`: no command sends \
                   it, so `hippius` cannot say what it changes";
    let refused = hippius().run(&["api", "POST", "/v2/compute/vms/?q=s3cr3t"]);
    assert_eq!(refused.code(), Some(2));
    let object: serde_json::Value =
        serde_json::from_str(refused.stderr()).expect("one JSON object");
    assert_eq!(object["error"]["code"], "confirmation_required");
    assert_eq!(object["warnings"], json!([warning]));
    assert!(server.requests().is_empty());

    let run = hippius().run(&["api", "POST", "/v2/compute/vms/?q=s3cr3t", "--yes"]);
    assert_eq!(
        (run.code(), run.stdout()),
        (Some(0), "{}"),
        "{}",
        run.stderr()
    );
    assert_eq!(
        run.stderr(),
        format!("{}\n", json!({ "warnings": [warning] }))
    );
    let run = hippius().run(&[
        "--output",
        "text",
        "api",
        "POST",
        "/v2/compute/vms/?q=s3cr3t",
        "--yes",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr(), format!("warning: {warning}\n"));

    let run = hippius().run(&["api", "POST", "/compute/vms/", "--yes"]);
    assert_eq!((run.code(), run.stderr()), (Some(0), ""));
}

/// An answer that says its route is deprecated, from a curated command or `hippius api`, becomes
/// a warning that names the route and the dates its headers give: a `warning:` line in text
/// mode, and a `warnings` entry in JSON, on the document or beside the error. The command does
/// what it did before.
#[test]
fn a_deprecated_route_is_a_warning() {
    let deprecated = |status, body: &str| {
        Reply::json(status, body)
            .header("Deprecation", "@1782864000")
            .header("Sunset", "Fri, 01 Jan 2027 00:00:00 GMT")
    };
    let server = Server::start(vec![
        route(
            "GET",
            "/api/accounts/",
            deprecated(200, r#"{"accounts":[]}"#),
        ),
        route(
            "GET",
            "/api/ssh-keys/",
            deprecated(404, r#"{"detail":"no"}"#),
        ),
    ]);
    let warning = "the API marks `GET /api/accounts/` as deprecated as of 2026-07-01, and it may \
                   stop answering on 2027-01-01: a newer `hippius` may send another route";
    let hippius = || Hippius::against(&Home::new(), &server);
    let run = hippius().run(&["account", "list"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.json()["warnings"], json!([warning]));
    assert_eq!(run.stderr(), "");
    let run = hippius().run(&["--output", "text", "account", "list"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        format!("warning: {warning}\nnote: no items\n")
    );
    // A `hippius api` body keeps its shape, so its warnings go on stderr as one object.
    let run = hippius().run(&["api", "GET", "/accounts/"]);
    assert_eq!(run.stdout(), r#"{"accounts":[]}"#);
    assert_eq!(
        run.stderr(),
        format!("{}\n", json!({ "warnings": [warning] }))
    );
    let failed = hippius().run(&["api", "GET", "/ssh-keys/"]);
    assert_eq!(failed.code(), Some(1));
    let object: serde_json::Value = serde_json::from_str(failed.stderr()).expect("one object");
    assert_eq!(object["error"]["code"], "not_found");
    assert_eq!(
        object["warnings"],
        json!([warning.replace("/api/accounts/", "/api/ssh-keys/")])
    );
}

/// A `410` says the API retired the route this `hippius` sends, so the hint is to upgrade.
#[test]
fn a_retired_route_hints_to_upgrade_hippius() {
    let server = Server::start(vec![route(
        "GET",
        "/api/accounts/",
        Reply::json(410, r#"{"detail":"Gone."}"#),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&["account", "list"])
        .fails(1, "validation");
    assert_eq!(
        error["hint"],
        "the API has retired this route: upgrade `hippius` to its latest release, which sends the \
         routes the API serves now"
    );
}

/// The reads `hippius billing transactions get`, `hippius billing top-up-status`, and
/// `hippius account audit-trail` send are routes `hippius` knows, whose answers hold no secret:
/// `hippius api` reads them without `--reveal` and without the warning about a route it does not
/// know. Its
/// `--all` follows `next` links only, so an audit page that names a cursor is `internal`.
#[test]
fn the_curated_reads_need_no_reveal_through_api() {
    let id = "3f1c2b9e-8a1d-4c55-9a51-2f0d6c1e7b42";
    let transaction = format!("/api/billing/transactions/{id}/");
    let status = format!("/api/billing/stripe/checkout-status/?transaction_id={id}");
    let server = Server::start(vec![
        route("GET", &transaction, Reply::json(200, r#"{"id":"t"}"#)),
        route("GET", &status, Reply::json(200, r#"{"status":"paid"}"#)),
        route(
            "GET",
            "/api/accounts/audit/",
            Reply::json(200, r#"{"results":[{"id":2}],"next_before":2}"#),
        ),
    ]);
    for path in [&transaction, &status, &"/api/accounts/audit/".to_owned()] {
        let run = Hippius::against(&Home::new(), &server).run(&["api", "GET", path]);
        assert_eq!(run.code(), Some(0), "{path}: {}", run.stderr());
        assert_eq!(run.stderr(), "", "{path}");
    }
    let error = Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", "/accounts/audit/", "--all"])
        .fails(1, "internal");
    assert_eq!(error["side_effects"], "none");
}

/// `hippius api --all` reads the Hub repository list as its row pages it, `{repositories,
/// next_cursor}`: the last page is the whole list, a page that names a cursor is `internal`
/// (`--all` follows `next` links only), and an answer that is no cursor page is `internal`
/// as the curated list reads it (#170).
#[test]
fn api_all_reads_the_hub_repositories_as_a_cursor_list() {
    let path = "/api/registry/repositories/";
    for (body, ok) in [
        (
            r#"{"repositories":[{"name":"a/b"}],"next_cursor":null}"#,
            true,
        ),
        (
            r#"{"repositories":[{"name":"a/b"}],"next_cursor":"c2"}"#,
            false,
        ),
        (r#"[{"name":"a/b"}]"#, false),
    ] {
        let server = Server::start(vec![route("GET", path, Reply::json(200, body))]);
        let run = Hippius::against(&Home::new(), &server).run(&[
            "api",
            "GET",
            "/registry/repositories/",
            "--all",
        ]);
        if ok {
            assert_eq!(run.ok(), json!([{"name": "a/b"}]), "{body}");
        } else {
            run.fails(1, "internal");
        }
    }
}
