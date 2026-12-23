//! `hippius billing top-up`: a card or Bitcoin checkout of the balance.

use hippius::routes::billing;
use serde_json::json;

use crate::common::{
    Hippius, Home, MEMBER, Reply, Server, draft, no_server, route, route_each, route_of,
};

const CARD: &str = "/api/billing/stripe/create-checkout-session/";
const BITCOIN: &str = "/api/billing/btcpay/create-invoice/";

/// The command line of a top-up, then `extra`.
fn top_up(amount: &str, method: &str, extra: &[&str]) -> Vec<String> {
    let words = ["billing", "top-up", "--amount", amount, "--method", method];
    words.iter().chain(extra).map(|w| (*w).to_owned()).collect()
}

fn args(words: &[String]) -> Vec<&str> {
    words.iter().map(String::as_str).collect()
}

#[test]
fn a_card_top_up_prints_the_server_body_with_the_checkout_url() {
    let body = r#"{"checkout_url":"https://checkout.stripe.com/c/pay/cs_live_1?k=v#frag"}"#;
    let server = Server::start(vec![route_of(
        &billing::CARD_CHECKOUT,
        [],
        Reply::json(200, body),
    )]);
    let words = top_up("50", "card", &["--yes"]);
    let run = Hippius::against(&Home::new(), &server).run(&args(&words));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stdout(),
        format!("{body}\n"),
        "the server's bytes, unchanged"
    );
    assert_eq!(run.stderr(), "", "JSON mode has no note");
    let sent = server.only_request();
    // The console sends the amount as a decimal string to the cent.
    assert_eq!(sent.json(), json!({"amount": "50.00"}));
    assert_eq!(sent.header("x-hippius-account"), None);
}

#[test]
fn a_bitcoin_top_up_posts_to_btcpay() {
    let body = concat!(
        r#"{"checkout_url":"https://pay.example/i/inv_1","#,
        r#""transaction_id":"t","invoice_id":"inv_1"}"#
    );
    let server = Server::start(vec![route_of(
        &billing::BITCOIN_INVOICE,
        [],
        Reply::json(201, body),
    )]);
    let words = top_up("20.5", "bitcoin", &["--yes"]);
    let doc = Hippius::against(&Home::new(), &server)
        .run(&args(&words))
        .ok();
    assert_eq!(doc["invoice_id"], "inv_1");
    assert_eq!(server.only_request().json(), json!({"amount": "20.50"}));
}

#[test]
fn without_yes_on_a_pipe_nothing_is_sent() {
    let server = Server::start(vec![]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&args(&top_up("50", "card", &[])))
        .fails(2, "confirmation_required");
    assert_eq!(
        error["message"],
        "this would start a card top-up of `50.00` USD, and `--yes` was not passed"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_dry_run_shows_the_post_and_needs_no_token_or_yes() {
    let words = top_up("10000", "card", &["--dry-run"]);
    let post = json!({
        "method": "POST",
        "url": format!("{}{CARD}", no_server()),
        "account_header": null,
        "project_header": null,
        "billing_header": null,
        "body": {"amount": "10000.00"}
    });
    let mut doc = json!({ "dry_run": true });
    doc["requests"] = json!([post]);
    assert_eq!(Hippius::new(&Home::new()).run(&args(&words)).dry_ok(), doc);
    let words = top_up("100000.00", "bitcoin", &["--dry-run"]);
    let doc = Hippius::new(&Home::new()).run(&args(&words)).dry_ok();
    assert_eq!(draft(&doc)["url"], format!("{}{BITCOIN}", no_server()));
    assert_eq!(draft(&doc)["body"], json!({"amount": "100000.00"}));
    assert_eq!(doc["requests"].as_array().map(Vec::len), Some(1), "{doc}");
}

#[test]
fn each_method_takes_its_whole_range_and_nothing_past_it() {
    for (amount, method) in [
        ("5", "card"),
        ("10000", "card"),
        ("1", "x402"),
        ("10000", "x402"),
        ("20", "bitcoin"),
        ("100000", "bitcoin"),
        ("0099.9", "card"),
    ] {
        let words = top_up(amount, method, &["--dry-run"]);
        Hippius::new(&Home::new()).run(&args(&words)).ok();
    }
    for (amount, method, article, range) in [
        ("4.99", "card", "a", "`5.00` to `10000.00`"),
        ("10000.01", "card", "a", "`5.00` to `10000.00`"),
        ("0.99", "x402", "an", "`1.00` to `10000.00`"),
        ("10000.01", "x402", "an", "`1.00` to `10000.00`"),
        ("19.99", "bitcoin", "a", "`20.00` to `100000.00`"),
        ("100000.01", "bitcoin", "a", "`20.00` to `100000.00`"),
        ("0", "card", "a", "`5.00` to `10000.00`"),
    ] {
        // The range is checked before the dry run and before the membership refusal.
        let words = top_up(amount, method, &["--dry-run"]);
        let error = Hippius::new(&Home::new())
            .env("HIPPIUS_ACCOUNT", MEMBER)
            .run(&args(&words))
            .fails(2, "usage");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(range), "{message}");
        assert!(
            message.contains(&format!("{article} {method} top-up")),
            "{message}"
        );
        assert_eq!(error["hint"], format!("pass `--amount` from {range}"));
    }
}

/// The amount is argv, so it is checked before the config file is read (tenet 5): a config
/// that does not parse does not hide it, and a read of `hippius billing` still reports the
/// config.
#[test]
fn the_amount_is_checked_before_the_config_file() {
    let home = Home::new();
    home.write_config("this is not TOML [[");
    let words = top_up("4", "card", &["--yes"]);
    let error = Hippius::new(&home).run(&args(&words)).fails(2, "usage");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("`--amount 4.00` is outside"), "{message}");
    let run = Hippius::new(&home).run(&["billing", "balance"]);
    assert_ne!(run.code(), Some(0));
    assert!(run.stderr().contains("config.toml"), "{}", run.stderr());
}

#[test]
fn an_amount_that_is_not_dollars_to_the_cent_is_usage() {
    for amount in [
        "",
        "abc",
        "1.234",
        "-5",
        "+5",
        "1e3",
        "10.",
        ".5",
        "1,000",
        " 50",
        "50 ",
        "0x10",
        "99999999999999999999",
    ] {
        let words = top_up(amount, "card", &["--dry-run"]);
        let run = Hippius::new(&Home::new()).run(&args(&words));
        assert_eq!(run.code(), Some(2), "{amount:?}: {}", run.stderr());
        assert_eq!(run.stdout(), "");
        assert!(
            run.stderr().contains("\"usage\""),
            "{amount:?}: {}",
            run.stderr()
        );
    }
    let run = Hippius::new(&Home::new()).run(&args(&top_up("50", "usdc", &["--dry-run"])));
    assert_eq!(run.code(), Some(2), "{}", run.stderr());
}

#[test]
fn a_membership_is_refused_before_anything_is_sent_a_dry_run_included() {
    let server = Server::start(vec![]);
    for extra in ["--yes", "--dry-run"] {
        for method in ["card", "bitcoin"] {
            let words = top_up("50", method, &[extra]);
            let error = Hippius::against(&Home::new(), &server)
                .env("HIPPIUS_ACCOUNT", MEMBER)
                .run(&args(&words))
                .fails(2, "account_scope_unsupported");
            assert_eq!(
                error["message"],
                format!(
                    "a top-up in another account needs a billing account from `--billing`, \
                     `HIPPIUS_BILLING`, or `hippius account billing-accounts use`, and the selected \
                     account is `{MEMBER}` from `HIPPIUS_ACCOUNT`"
                )
            );
            assert_eq!(
                error["hint"],
                "pass `--account self` to act in the token's own account"
            );
        }
    }
    assert!(server.requests().is_empty());
}

#[test]
fn text_mode_notes_the_checkout_url_without_its_query_values() {
    let body = r#"{"checkout_url":"https://checkout.stripe.com/c/pay/cs_1?secret=s3cr3t#fid"}"#;
    let server = Server::start(vec![route_of(
        &billing::CARD_CHECKOUT,
        [],
        Reply::json(200, body),
    )]);
    let words = [
        vec!["--output".to_owned(), "text".to_owned()],
        top_up("50", "card", &["--yes"]),
    ]
    .concat();
    let run = Hippius::against(&Home::new(), &server).run(&args(&words));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        "note: nothing has been paid yet: the balance grows by `50.00` USD once the checkout at \
         `https://checkout.stripe.com/c/pay/cs_1?secret=<redacted>` is paid\n"
    );
    let quiet = [words, vec!["--quiet".to_owned()]].concat();
    let run = Hippius::against(&Home::new(), &server).run(&args(&quiet));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr(), "");
}

#[test]
fn an_answer_without_a_checkout_url_notes_that_nothing_is_paid() {
    let server = Server::start(vec![route_of(
        &billing::BITCOIN_INVOICE,
        [],
        Reply::json(201, r#"{"x":1}"#),
    )]);
    let words = [
        vec!["--output".to_owned(), "text".to_owned()],
        top_up("25", "bitcoin", &["--yes"]),
    ]
    .concat();
    let run = Hippius::against(&Home::new(), &server).run(&args(&words));
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(
        run.stderr(),
        "note: nothing has been paid yet: the balance grows by `25.00` USD once the checkout is \
         paid\n"
    );
}

#[test]
fn a_refused_top_up_changed_nothing() {
    let server = Server::start(vec![route_of(
        &billing::CARD_CHECKOUT,
        [],
        Reply::json(400, r#"{"error":"Minimum amount is $10"}"#),
    )]);
    let error = Hippius::against(&Home::new(), &server)
        .run(&args(&top_up("50", "card", &["--yes"])))
        .fails(1, "validation");
    assert_eq!(error["side_effects"], "none");
    assert_eq!(
        error["message"],
        "cannot start a card top-up of `50.00` USD: the API says `Minimum amount is $10`"
    );
}

/// A top-up answered 502 or 503, or not at all, may have started the checkout or the
/// invoice, so each is `partial` and not retryable, whatever `Retry-After` says. Both rails
/// send through one `start_top_up`, so the timeout, which costs a second of waiting, runs on
/// the card rail only.
#[test]
fn a_top_up_answered_502_503_or_not_at_all_is_partial() {
    for (method, path) in [("card", CARD), ("bitcoin", BITCOIN)] {
        let never = (method == "card").then(|| (Reply::never(), "timeout"));
        for (reply, code) in [
            (Reply::json(502, r#"{"error":"x"}"#), "unavailable"),
            (
                Reply::json(503, r#"{"error":"x"}"#).header("Retry-After", "4"),
                "unavailable",
            ),
        ]
        .into_iter()
        .chain(never)
        {
            let server = Server::start(vec![route("POST", path, reply)]);
            let words = top_up("50", method, &["--yes", "--request-timeout", "1"]);
            let error = Hippius::against(&Home::new(), &server)
                .run(&args(&words))
                .fails(1, code);
            assert_eq!(error["side_effects"], "partial", "{method}: {error}");
            assert_eq!(error["retryable"], false, "{method}: {error}");
            assert_eq!(server.requests().len(), 1);
        }
    }
}

#[test]
fn the_schema_calls_a_top_up_a_confirmed_spend() {
    let schema = Hippius::new(&Home::new()).run(&["schema"]).ok();
    let row = schema["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["path"] == json!(["billing", "top-up"]))
        .expect("a schema row for billing top-up")
        .clone();
    assert_eq!(row["effect"], "non_idempotent", "{row}");
    assert_eq!(row["confirmation"], true, "{row}");
}

#[test]
fn x402_challenge_covers_v2_v1_debug_notes_and_unreadable_body() {
    use base64ct::{Base64, Encoding as _};

    let v2_obj = json!({
        "x402Version": 2,
        "error": "PAYMENT-SIGNATURE header is required",
        "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": "1000000", "payTo": "0x1234"}],
        "next_step": "evil"
    });
    let v2_b64 = Base64::encode_string(v2_obj.to_string().as_bytes());
    let v1_body = json!({
        "x402Version": 1,
        "error": "PAYMENT-SIGNATURE header is required",
        "accepts": [{"scheme": "exact", "network": "base", "maxAmountRequired": "1000000"}],
        "next_step": "evil"
    })
    .to_string();

    let path = "/api/billing/x402/topup/?amount=1.00";
    let server = Server::start(vec![route_each(
        "POST",
        path,
        vec![
            Reply::json(402, &v1_body).header("PAYMENT-REQUIRED", &v2_b64),
            Reply::json(402, &v1_body).header("PAYMENT-REQUIRED", &v2_b64),
            Reply::json(402, &v1_body),
            Reply::bytes(402, "text/plain", b"not-json"),
        ],
    )]);
    let home = Home::new();
    let run = Hippius::against(&home, &server).run(&[
        "--debug", "billing", "top-up", "--amount", "1", "--method", "x402", "--yes",
    ]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert!(run.stderr().contains("debug: -> 402"), "{}", run.stderr());
    let doc: serde_json::Value = serde_json::from_str(run.stdout()).unwrap();
    assert_eq!(doc["status"], "payment_required");
    assert_eq!(doc["x402_version"], 2);
    assert_eq!(doc["challenge"]["x402Version"], 2);
    assert!(doc["challenge"].get("next_step").is_none());
    assert!(doc["challenge_v1"].get("next_step").is_none());
    assert!(
        doc["next_step"]
            .as_str()
            .unwrap()
            .contains("--payment-signature-file <path> --yes")
    );

    let run_v1 = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "billing",
        "top-up",
        "--amount",
        "1",
        "--method",
        "x402",
        "--x402-v1",
        "--yes",
    ]);
    assert_eq!(run_v1.code(), Some(0), "{}", run_v1.stderr());
    assert!(run_v1.stderr().contains("--x402-v1"), "{}", run_v1.stderr());

    let cafe = Home::new();
    cafe.write_config(&format!(
        "[profiles.\"café\"]\ntoken = \"{}\"\ntoken_origin = \"{}\"\n",
        crate::common::TOKEN,
        server.url()
    ));
    let run_cafe = Hippius::tokenless(&cafe, &server)
        .env("HIPPIUS_PROFILE", "café")
        .run(&[
            "--output", "text", "billing", "top-up", "--amount", "1", "--method", "x402", "--yes",
        ]);
    assert_eq!(run_cafe.code(), Some(0), "{}", run_cafe.stderr());
    assert!(run_cafe.stderr().contains("--payment-signature-file"));

    Hippius::against(&home, &server)
        .run(&[
            "billing", "top-up", "--amount", "1", "--method", "x402", "--yes",
        ])
        .fails(1, "internal");
}

#[test]
fn x402_signed_settlement_and_flag_validation_cover_v2_v1_and_errors() {
    let home = Home::new();
    let sig_file = home.file("sig.b64", b"eyJ4NDAyVmVyc2lvbiI6Mn0=\n");
    let sig_str = sig_file.to_str().unwrap();
    let path = "/api/billing/x402/topup/?amount=1.00";
    // One server per answer, so each run is checked against the answer it got, not the next
    // one in a shared queue.
    let settle = |reply: Reply| Server::start(vec![route("POST", path, reply)]);
    let settle_srv = settle(
        Reply::json(
            200,
            r#"{"transaction_id":"tx-1","credits":"1.00","status":"payment_confirmed","transaction":"0xabc","next_step":"evil"}"#,
        )
        .header("Deprecation", "true"),
    );

    let dry = Hippius::against(&home, &settle_srv)
        .run(&[
            "billing",
            "top-up",
            "--amount",
            "1",
            "--method",
            "x402",
            "--payment-signature-file",
            sig_str,
            "--dry-run",
        ])
        .ok();
    assert_eq!(dry["requests"][0]["payment_header"], "PAYMENT-SIGNATURE");
    assert!(!dry.to_string().contains("eyJ4NDAyVmVyc2lvbiI6Mn0="));

    let settled_run = Hippius::against(&home, &settle_srv).run(&[
        "--debug",
        "billing",
        "top-up",
        "--amount",
        "1",
        "--method",
        "x402",
        "--payment-signature-file",
        sig_str,
        "--yes",
    ]);
    assert_eq!(settled_run.code(), Some(0), "{}", settled_run.stderr());
    assert!(
        settled_run.stderr().contains("debug: -> 200"),
        "{}",
        settled_run.stderr()
    );
    let settled = settled_run.json();
    assert_eq!(settled["transaction_id"], "tx-1");
    assert!(settled.get("next_step").is_none());
    assert_eq!(
        settle_srv.requests()[0].header("payment-signature"),
        Some("eyJ4NDAyVmVyc2lvbiI6Mn0=")
    );

    assert!(
        settle_srv.requests()[0].header("x-payment").is_none(),
        "v2 sends only PAYMENT-SIGNATURE"
    );

    let signed_args = [
        "billing",
        "top-up",
        "--amount",
        "1",
        "--method",
        "x402",
        "--payment-signature-file",
        sig_str,
        "--yes",
    ];
    let rejected_srv = settle(Reply::json(402, r#"{"error":"invalid_transaction_state"}"#));
    let rejected = Hippius::against(&home, &rejected_srv)
        .run(&signed_args)
        .fails(1, "payment_required");
    assert_eq!(rejected["side_effects"], "none");

    // A 503 after the signed payment was sent: the payment may have settled.
    let busy_srv = settle(Reply::json(503, r#"{"error":"chain busy"}"#));
    let busy = Hippius::against(&home, &busy_srv)
        .run(&signed_args)
        .fails(1, "unavailable");
    assert_eq!(busy["side_effects"], "partial", "{busy}");
}

/// A 202 is a settlement still under way: the document says `processing` and claims no
/// credits, in JSON and in text, where the note says the top-up was submitted, not paid; and
/// v1 sends only `X-PAYMENT`.
#[test]
fn x402_a_202_is_reported_as_processing_and_v1_sends_only_x_payment() {
    let home = Home::new();
    let sig_file = home.file("sig.b64", b"eyJ4NDAyVmVyc2lvbiI6Mn0=\n");
    let sig_str = sig_file.to_str().unwrap();
    let path = "/api/billing/x402/topup/?amount=1.00";
    let settle = |reply: Reply| Server::start(vec![route("POST", path, reply)]);
    let processing_srv = settle(Reply::json(
        202,
        r#"{"transaction_id":"tx-2","status":"processing"}"#,
    ));
    let processing = Hippius::against(&home, &processing_srv).run(&[
        "billing",
        "top-up",
        "--amount",
        "1",
        "--method",
        "x402",
        "--x402-v1",
        "--payment-signature-file",
        sig_str,
        "--yes",
    ]);
    assert_eq!(
        processing.ok(),
        json!({"transaction_id": "tx-2", "status": "processing"})
    );
    let v1 = &processing_srv.requests()[0];
    assert_eq!(v1.header("x-payment"), Some("eyJ4NDAyVmVyc2lvbiI6Mn0="));
    assert!(
        v1.header("payment-signature").is_none(),
        "v1 sends only X-PAYMENT"
    );
    let processing_text_srv = settle(Reply::json(
        202,
        r#"{"transaction_id":"tx-2","status":"processing"}"#,
    ));
    let processing_text = Hippius::against(&home, &processing_text_srv).run(&[
        "--output",
        "text",
        "billing",
        "top-up",
        "--amount",
        "1",
        "--method",
        "x402",
        "--payment-signature-file",
        sig_str,
        "--yes",
    ]);
    assert_eq!(
        processing_text.code(),
        Some(0),
        "{}",
        processing_text.stderr()
    );
    assert_eq!(
        processing_text.stderr(),
        "note: submitted the x402 USDC top-up of `1.00` USD\n"
    );
    assert_eq!(
        processing_text.stdout(),
        "transaction_id  tx-2\nstatus          processing\n"
    );
}

#[test]
fn x402_rejects_missing_or_conflicting_flags() {
    let home = Home::new();
    let closed_srv = Hippius::new(&home)
        .env("HIPPIUS_TOKEN", crate::common::TOKEN)
        .env("HIPPIUS_TOKEN_ORIGIN", no_server())
        .run(&[
            "--debug",
            "--api-url",
            no_server(),
            "billing",
            "top-up",
            "--amount",
            "1",
            "--method",
            "x402",
            "--yes",
        ]);
    assert_eq!(closed_srv.code(), Some(1));
    assert!(
        closed_srv
            .stderr()
            .contains("debug: -> no answer (unavailable)"),
        "{}",
        closed_srv.stderr()
    );
    let settle_srv = Server::start(vec![]);
    let blank_sig = home.file("blank.b64", b"   \n");
    let blank_str = blank_sig.to_str().unwrap();
    for bad in [
        &["billing", "top-up", "--method", "x402", "--yes"][..],
        &[
            "billing", "top-up", "--method", "x402", "--alpha", "1", "--yes",
        ],
        &[
            "billing",
            "top-up",
            "--method",
            "x402",
            "--amount",
            "1",
            "--wait-timeout",
            "10",
            "--yes",
        ],
        &[
            "billing",
            "top-up",
            "--method",
            "card",
            "--amount",
            "5",
            "--x402-v1",
            "--yes",
        ],
        &[
            "billing",
            "top-up",
            "--method",
            "halpha",
            "--alpha",
            "1",
            "--x402-v1",
            "--yes",
        ],
        &[
            "billing",
            "top-up",
            "--method",
            "x402",
            "--amount",
            "1",
            "--payment-signature-file",
            blank_str,
            "--yes",
        ],
        &[
            "billing",
            "top-up",
            "--method",
            "x402",
            "--amount",
            "1",
            "--payment-signature-file",
            "/nonexistent/hipc-x402-missing.sig",
            "--yes",
        ],
    ] {
        Hippius::against(&home, &settle_srv)
            .run(bad)
            .fails(2, "usage");
    }
}
