//! `hippius s3 buckets objects presign`: a presigned download URL is a bearer credential for the
//! object, so it needs `--reveal`, goes only to stdout, and `--debug` never shows the query
//! values.

use hippius::routes::s3;

use crate::common::{BILLING, Hippius, Home, MEMBER, PROJECT, Reply, Server, draft, route_of};

const PATH: &str = "/api/objectstore/buckets/photos/presigned-url/";

/// The signature in the answer's URL: no stderr line may hold it.
const SIGNATURE: &str = "sig0123456789presignedsecret";

fn answer() -> String {
    format!(
        concat!(
            r#"{{"url":"https://s3.hippius.com/photos/2026/cat.jpg?"#,
            r#"X-Amz-Expires=600&X-Amz-Signature={}"}}"#
        ),
        SIGNATURE
    )
}

fn server() -> Server {
    Server::start(vec![route_of(
        &s3::PRESIGNED_URL,
        [&"photos"],
        Reply::json(200, &answer()),
    )])
}

/// With `--reveal` the request carries the key and the expiry as query values, and the
/// answer is printed as sent, on stdout only.
#[test]
fn reveal_prints_the_url_on_stdout_and_nothing_on_stderr() {
    let server = server();
    let home = Home::new();
    let run = Hippius::against(&home, &server).run(&[
        "s3",
        "buckets",
        "objects",
        "presign",
        "photos",
        "2026/cat.jpg",
        "--expires-in",
        "600",
        "--reveal",
    ]);
    let doc = run.ok();
    assert!(doc["url"].as_str().unwrap().contains(SIGNATURE), "{doc}");
    assert_eq!(run.stderr(), "");
    let request = server.only_request();
    assert_eq!(request.path(), PATH);
    assert_eq!(
        request.target,
        format!("{PATH}?key=2026%2Fcat.jpg&expires_in=600")
    );

    // Text mode prints it on stdout too, and adds no note that could repeat it.
    let run = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "s3",
        "buckets",
        "objects",
        "presign",
        "photos",
        "2026/cat.jpg",
        "--reveal",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stdout().contains(SIGNATURE), "{}", run.stdout());
    assert_eq!(run.stderr(), "");
    // Without `--expires-in` the server's default applies, and nothing is sent for it.
    assert_eq!(
        server.requests()[1].target,
        format!("{PATH}?key=2026%2Fcat.jpg")
    );
}

/// `--debug` names the query parameters and never their values, and the URL in the answer
/// reaches no debug line.
#[test]
fn debug_shows_query_names_and_no_values() {
    let server = server();
    let run = Hippius::against(&Home::new(), &server).run(&[
        "--debug",
        "s3",
        "buckets",
        "objects",
        "presign",
        "photos",
        "secret-key.txt",
        "--expires-in",
        "60",
        "--reveal",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stdout().contains(SIGNATURE), "{}", run.stdout());
    let stderr = run.stderr();
    assert!(
        stderr.contains("presigned-url/?key=<redacted>&expires_in=<redacted>"),
        "{stderr}"
    );
    assert!(!stderr.contains("secret-key"), "{stderr}");
    assert!(!stderr.contains(SIGNATURE), "{stderr}");
    assert!(!stderr.contains("s3.hippius.com"), "{stderr}");
}

/// Without `--reveal` it exits 2 `reveal_required` and sends nothing, `--yes` or not.
#[test]
fn without_reveal_nothing_is_sent() {
    let server = server();
    for extra in [&[][..], &["--yes"]] {
        let mut args = vec!["s3", "buckets", "objects", "presign", "photos", "a.txt"];
        args.extend(extra);
        let error = Hippius::against(&Home::new(), &server)
            .run(&args)
            .fails(2, "reveal_required");
        assert!(
            error["hint"].as_str().unwrap().contains("--reveal"),
            "{error}"
        );
    }
    assert!(server.requests().is_empty());
}

/// A dry run needs no `--reveal` and no token, and sends nothing.
#[test]
fn a_dry_run_needs_no_reveal_and_sends_nothing() {
    let server = server();
    let doc = Hippius::tokenless(&Home::new(), &server)
        .run(&[
            "--dry-run",
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "a.txt",
        ])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(draft(&doc)["method"], "GET");
    assert_eq!(
        draft(&doc)["url"],
        format!("{}{PATH}?key=a.txt", server.url())
    );
    assert!(server.requests().is_empty());
}

/// A bad bucket name, an empty key, or an expiry of zero is `usage` before `--reveal` is
/// checked, and nothing is sent.
#[test]
fn a_bad_argument_is_usage_before_reveal() {
    let server = server();
    for args in [
        &["s3", "buckets", "objects", "presign", "Bad_Name", "a.txt"][..],
        &["s3", "buckets", "objects", "presign", "photos", ""],
        &[
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "a.txt",
            "--expires-in",
            "0",
        ],
        &[
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "a.txt",
            "--expires-in",
            "soon",
        ],
    ] {
        Hippius::against(&Home::new(), &server)
            .run(args)
            .fails(2, "usage");
    }
    let error = Hippius::against(&Home::new(), &server)
        .run(&[
            "s3", "buckets", "objects", "presign", "photos", "", "--reveal",
        ])
        .fails(2, "usage");
    assert_eq!(error["message"], "the object key is empty");
    assert_eq!(
        error["hint"],
        "pass the object's key, such as `2026/cat.jpg`"
    );
    assert!(server.requests().is_empty());
}

/// An S3 presigned URL works for 7 days at most, so `--expires-in` stops at 604800 seconds:
/// one second more is `usage` with nothing sent, and the bound itself is sent as given.
#[test]
fn expires_in_is_at_most_seven_days() {
    let presign = |seconds: &'static str| {
        [
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "2026/cat.jpg",
            "--expires-in",
            seconds,
            "--reveal",
        ]
    };
    let server = server();
    let error = Hippius::against(&Home::new(), &server)
        .run(&presign("604801"))
        .fails(2, "usage");
    assert!(
        error["message"].as_str().unwrap().contains("604801"),
        "{error}"
    );
    assert!(server.requests().is_empty());
    Hippius::against(&Home::new(), &server)
        .run(&presign("604800"))
        .ok();
    assert_eq!(
        server.only_request().target,
        format!("{PATH}?key=2026%2Fcat.jpg&expires_in=604800")
    );
}

/// `hippius api` holds the route to the same rule: `--reveal` or nothing is sent.
#[test]
fn hippius_api_needs_reveal_on_the_route() {
    let server = server();
    let target = "/objectstore/buckets/photos/presigned-url/?key=a.txt";
    Hippius::against(&Home::new(), &server)
        .run(&["api", "GET", target])
        .fails(2, "reveal_required");
    Hippius::against(&Home::new(), &server)
        .run(&[
            "api",
            "GET",
            "/objectstore/buckets/photos/presigned-url?key=a.txt",
        ])
        .fails(2, "reveal_required");
    assert!(server.requests().is_empty());
    let run = Hippius::against(&Home::new(), &server).run(&["api", "GET", target, "--reveal"]);
    assert!(run.ok()["url"].as_str().unwrap().contains(SIGNATURE));
    assert_eq!(server.requests().len(), 1);
}

/// Presign is a bucket route, so a membership and a project go on the request as headers
/// (tenet 12), and a billing account, which the route does not take, is refused before
/// anything is sent.
#[test]
fn a_membership_and_a_project_go_on_the_request_and_a_billing_account_is_refused() {
    let server = server();
    let argv = [
        "s3",
        "buckets",
        "objects",
        "presign",
        "photos",
        "2026/cat.jpg",
        "--reveal",
    ];
    Hippius::against(&Home::new(), &server)
        .env("HIPPIUS_ACCOUNT", MEMBER)
        .env("HIPPIUS_PROJECT", PROJECT)
        .run(&argv)
        .ok();
    let request = server.only_request();
    assert_eq!(request.header("x-hippius-account"), Some(MEMBER));
    assert_eq!(request.header("x-hippius-project"), Some(PROJECT));
    Hippius::against(&Home::new(), &server)
        .run(&[&["--billing", BILLING][..], &argv].concat())
        .fails(2, "billing_scope_unsupported");
    assert_eq!(server.requests().len(), 1);
}

/// `--upload` sends `action=put` after the key and before the expiry; without `--upload` the
/// query holds no `action`, so the server's default, a download, applies. The upload URL is
/// printed as the download URL is, on stdout only.
#[test]
fn upload_sends_action_put_with_and_without_an_expiry() {
    let server = server();
    let home = Home::new();
    let presign = |extra: &[&'static str]| {
        let mut args = vec![
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "2026/cat.jpg",
        ];
        args.extend(extra);
        args.push("--reveal");
        Hippius::against(&home, &server).run(&args)
    };
    let run = presign(&["--upload", "--expires-in", "600"]);
    assert!(run.ok()["url"].as_str().unwrap().contains(SIGNATURE));
    assert_eq!(run.stderr(), "");
    let run = presign(&["--upload"]);
    assert!(run.ok()["url"].as_str().unwrap().contains(SIGNATURE));
    assert_eq!(run.stderr(), "");
    presign(&["--expires-in", "600"]).ok();
    presign(&[]).ok();
    let targets: Vec<String> = server.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        [
            format!("{PATH}?key=2026%2Fcat.jpg&action=put&expires_in=600"),
            format!("{PATH}?key=2026%2Fcat.jpg&action=put"),
            format!("{PATH}?key=2026%2Fcat.jpg&expires_in=600"),
            format!("{PATH}?key=2026%2Fcat.jpg"),
        ]
    );
}

/// An upload URL is a secret as the download URL is: without `--reveal` it exits 2
/// `reveal_required` and sends nothing, `--yes` or not, and no file flag stands in for
/// `--reveal`, so the URL never lands in a file.
#[test]
fn upload_without_reveal_nothing_is_sent() {
    let server = server();
    let argv = [
        "s3", "buckets", "objects", "presign", "photos", "a.txt", "--upload",
    ];
    for extra in [&[][..], &["--yes"]] {
        let error = Hippius::against(&Home::new(), &server)
            .run(&[&argv[..], extra].concat())
            .fails(2, "reveal_required");
        let hint = error["hint"].as_str().unwrap();
        assert!(
            hint.contains(" --upload") && hint.ends_with(" --reveal`"),
            "{error}"
        );
    }
    Hippius::against(&Home::new(), &server)
        .run(&[&argv[..], &["--secret-file", "url.secret"]].concat())
        .fails(2, "usage");
    assert!(server.requests().is_empty());
}

/// `--debug` names `action` beside the other query parameters and shows no value.
#[test]
fn upload_debug_shows_query_names_and_no_values() {
    let server = server();
    let run = Hippius::against(&Home::new(), &server).run(&[
        "--debug",
        "s3",
        "buckets",
        "objects",
        "presign",
        "photos",
        "secret-key.txt",
        "--upload",
        "--expires-in",
        "60",
        "--reveal",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stdout().contains(SIGNATURE), "{}", run.stdout());
    let stderr = run.stderr();
    assert!(
        stderr.contains("presigned-url/?key=<redacted>&action=<redacted>&expires_in=<redacted>"),
        "{stderr}"
    );
    assert!(!stderr.contains("action=put"), "{stderr}");
    assert!(!stderr.contains("secret-key"), "{stderr}");
    assert!(!stderr.contains(SIGNATURE), "{stderr}");
}

/// An upload's dry run needs no `--reveal`, no `--yes`, and no token, shows `action=put` in
/// the exact URL, and sends nothing.
#[test]
fn an_upload_dry_run_shows_action_put_and_sends_nothing() {
    let server = server();
    let doc = Hippius::tokenless(&Home::new(), &server)
        .run(&[
            "--dry-run",
            "s3",
            "buckets",
            "objects",
            "presign",
            "photos",
            "a.txt",
            "--upload",
            "--expires-in",
            "60",
        ])
        .ok();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["confirmation"], false);
    assert_eq!(draft(&doc)["method"], "GET");
    assert_eq!(
        draft(&doc)["url"],
        format!("{}{PATH}?key=a.txt&action=put&expires_in=60", server.url())
    );
    assert!(server.requests().is_empty());
}

/// A failed upload presign names what it was doing: an upload, not a download.
#[test]
fn a_failed_upload_names_the_upload() {
    let server = Server::start(vec![route_of(
        &s3::PRESIGNED_URL,
        [&"photos"],
        Reply::json(400, r#"{"detail":"bad key"}"#),
    )]);
    let presign = |extra: &[&'static str]| {
        let mut args = vec!["s3", "buckets", "objects", "presign", "photos", "a.txt"];
        args.extend(extra);
        args.push("--reveal");
        Hippius::against(&Home::new(), &server)
            .run(&args)
            .fails(1, "validation")
    };
    let upload = presign(&["--upload"]);
    let download = presign(&[]);
    assert_eq!(
        upload["message"],
        "cannot presign an upload to the bucket `photos`: the API says `bad key`"
    );
    assert_eq!(
        download["message"],
        "cannot presign a download from the bucket `photos`: the API says `bad key`"
    );
}
