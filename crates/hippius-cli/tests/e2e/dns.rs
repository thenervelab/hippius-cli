//! End-to-end tests for `hippius dns`: public tier prices, connectable targets, zone lifecycle,
//! delegation verification, public DNS scanning, RFC 1035 BIND zonefile import and export,
//! control-plane DNSSEC, query analytics, resource records, selector headers, and `dns` grants.

use std::os::unix::fs::PermissionsExt as _;

use hippius::routes::dns;
use serde_json::json;

use crate::common::{
    BILLING, Hippius, Home, MEMBER, PROJECT, Reply, Run, Server, route, route_each_of, route_of,
};

const ZONE_ID: &str = "dz_a1b2c3d4e5f6a7b8";
const RECORD_ID: &str = "dr_1a2b3c4d5e6f7a8b";
const REC_BODY: &str = r#"{"record_id":"dr_1a2b3c4d5e6f7a8b","type":"A","name":"@","fqdn":"example.com","content":"203.0.113.10","ttl":300,"priority":null,"proxied":false,"comment":""}"#;

fn zone_json(state: &str, warning: Option<&str>, dnssec_enabled: bool) -> String {
    let ds = dnssec_enabled.then_some("example.com. 3600 IN DS 12345 13 2 DEADBEEFCAFE");
    json!({
        "zone_id": ZONE_ID,
        "domain": "example.com",
        "state": state,
        "state_reason": "",
        "tier": "free",
        "effective_tier": "free",
        "pro_waived_by_waf": false,
        "nameservers": ["aria.ns.hippiusdns.com", "theo.ns.hippiusdns.com"],
        "delegation": {
            "verified_at": (state == "active").then_some("2026-12-13T01:25:00Z"),
            "last_checked_at": "2026-12-13T01:25:00Z",
            "observed_nameservers": [],
            "parent_has_ds": warning.is_some(),
            "parent_ds_warning": warning,
        },
        "dnssec": {
            "enabled": dnssec_enabled,
            "algorithm": 13,
            "key_tag": dnssec_enabled.then_some(12345),
            "digest_type": 2,
            "digest": dnssec_enabled.then_some("DEADBEEFCAFE"),
            "ds_record": ds,
            "public_key_b64": dnssec_enabled.then_some("PUBKEY=="),
        },
        "limits": {"max_records": 200, "min_ttl": 60},
        "record_count": 1,
        "proxied_count": 0,
        "cdn_zone_id": null,
        "created_at": "2026-12-13T01:20:00Z",
        "updated_at": "2026-12-13T01:25:00Z",
    })
    .to_string()
}

fn hippius(server: &Server, args: &[&str]) -> Run {
    let mut argv = vec!["dns"];
    argv.extend(args);
    Hippius::against(&Home::new(), server).run(&argv)
}

fn hippius_words(server: &Server, cmdline: &str) -> Run {
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    hippius(server, &words)
}

fn text(server: &Server, args: &[&str]) -> Run {
    let mut argv = vec!["--output", "text", "dns"];
    argv.extend(args);
    Hippius::against(&Home::new(), server).run(&argv)
}

#[test]
fn prices_and_targets_send_expected_headers() {
    let prices_body = r#"{"ns_domain":"hippiusdns.com","tiers":{"free":{"monthly_usd":"0.00"},"pro":{"monthly_usd":"5.00"}}}"#;
    let targets_body = r#"{"s3_buckets":[{"name":"assets"}],"vms":[{"vm_id":"vm-1","name":"web","public_ip":"203.0.113.10"}],"app_engine_apps":[]}"#;
    let server = Server::start(vec![
        route_of(&dns::PRICES, [], Reply::json(200, prices_body)),
        route_of(&dns::TARGETS, [], Reply::json(200, targets_body)),
    ]);

    let run = Hippius::tokenless(&Home::new(), &server).run(&[
        "--account",
        MEMBER,
        "--project",
        PROJECT,
        "dns",
        "prices",
    ]);
    assert_eq!(run.ok()["ns_domain"], "hippiusdns.com");

    let targets = Hippius::against(&Home::new(), &server)
        .run(&["--account", MEMBER, "--project", PROJECT, "dns", "targets"])
        .ok();
    assert_eq!(targets["s3_buckets"][0]["name"], "assets");

    let reqs = server.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].header("authorization"), None);
    assert_eq!(reqs[0].header("x-hippius-account"), None);
    assert_eq!(reqs[0].header("x-hippius-project"), None);
    assert_eq!(reqs[1].header("x-hippius-account"), Some(MEMBER));
    assert_eq!(reqs[1].header("x-hippius-project"), Some(PROJECT));

    Hippius::against(&Home::new(), &server)
        .run(&["--billing", BILLING, "dns", "zones", "list"])
        .fails(2, "billing_scope_unsupported");

    let invite_dry = Hippius::new(&Home::new())
        .run(&[
            "--dry-run",
            "account",
            "invites",
            "create",
            "--email",
            "ops@example.com",
            "--grant",
            &format!("dns=operator@{PROJECT}"),
        ])
        .ok();
    assert_eq!(
        invite_dry["requests"][0]["body"]["grants"][0],
        json!({"scope": "dns", "level": "operator", "project": PROJECT})
    );
}

/// The prices need no token, so none goes with them: not one configured for this origin, and
/// `HIPPIUS_TOKEN` for another origin is no `auth` refusal (#172).
#[test]
fn prices_send_no_token_and_ignore_one_for_another_origin() {
    let prices_body = r#"{"ns_domain":"hippiusdns.com","tiers":{}}"#;
    let server = Server::start(vec![route_of(
        &dns::PRICES,
        [],
        Reply::json(200, prices_body),
    )]);
    Hippius::against(&Home::new(), &server)
        .run(&["dns", "prices"])
        .ok();
    let doc = Hippius::tokenless(&Home::new(), &server)
        .with_env_token("https://api.hippius.com", "fake-token-0000000000000000")
        .run(&["dns", "prices"])
        .ok();
    assert_eq!(doc["ns_domain"], "hippiusdns.com");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request.header("authorization").is_none())
    );
}

#[test]
fn zone_create_list_get_notes_and_warnings() {
    let list_body = format!(
        r#"{{"zones":[{}],"quota":{{"zones_used":1,"free_zones_limit":50}}}}"#,
        zone_json("pending_ns", None, false)
    );
    let created_warn = zone_json(
        "pending_ns",
        Some("Parent TLD has an active DS record; remove it at your registrar before switching NS"),
        false,
    );
    let created_no_ns = r#"{"zone_id":"dz_empty","domain":"bare.com","state":"pending_ns"}"#;

    let server = Server::start(vec![
        route_of(&dns::ZONES, [], Reply::json(200, &list_body)),
        route_each_of(
            &dns::ZONE_CREATE,
            [],
            vec![
                Reply::json(201, &created_warn),
                Reply::json(201, created_no_ns),
            ],
        ),
        route_of(&dns::ZONE, [&ZONE_ID], Reply::json(200, &created_warn)),
    ]);

    let listed = hippius(&server, &["zones", "list"]).ok();
    assert_eq!(listed["items"][0]["zone_id"], ZONE_ID);
    assert_eq!(listed["quota"]["free_zones_limit"], 50);

    hippius(&server, &["zones", "create", "example.com"]).fails(2, "confirmation_required");

    let create_run = text(&server, &["zones", "create", "Example.COM.", "--yes"]);
    assert_eq!(create_run.code(), Some(0), "{}", create_run.stderr());
    assert!(
        create_run
            .stderr()
            .contains("Parent TLD has an active DS record")
    );
    assert!(
        create_run
            .stderr()
            .contains("`aria.ns.hippiusdns.com` and `theo.ns.hippiusdns.com`")
    );
    assert!(
        create_run
            .stderr()
            .contains(&format!("dns zones verify {ZONE_ID}`"))
    );

    let pro_create = text(
        &server,
        &[
            "zones",
            "create",
            "bare.com",
            "--tier",
            "pro",
            "--no-scan",
            "--yes",
        ],
    );
    assert_eq!(pro_create.code(), Some(0));

    let get_run = text(&server, &["zones", "get", ZONE_ID]);
    assert_eq!(get_run.code(), Some(0));
    assert!(get_run.stderr().contains("Parent TLD"));

    let reqs = server.requests();
    assert_eq!(
        reqs[1].json(),
        json!({"domain": "example.com", "auto_scan": true, "tier": "free"})
    );
    assert_eq!(
        reqs[2].json(),
        json!({"domain": "bare.com", "auto_scan": false, "tier": "pro"})
    );
}

#[test]
fn zone_update_verify_and_delete() {
    let server = Server::start(vec![
        route_each_of(
            &dns::ZONE_UPDATE,
            [&ZONE_ID],
            vec![
                Reply::json(200, &zone_json("active", None, false)),
                Reply::json(200, &zone_json("active", None, false)),
            ],
        ),
        route_each_of(
            &dns::ZONE_VERIFY,
            [&ZONE_ID],
            vec![
                Reply::json(200, &zone_json("pending_ns", None, false)),
                Reply::json(200, &zone_json("active", None, false)),
            ],
        ),
        route_of(&dns::ZONE_DELETE, [&ZONE_ID], Reply::json(204, "")),
    ]);

    hippius_words(&server, &format!("zones update {ZONE_ID} --tier pro"))
        .fails(2, "confirmation_required");
    hippius_words(&server, &format!("zones delete {ZONE_ID}")).fails(2, "confirmation_required");

    assert_eq!(
        hippius_words(&server, &format!("zones update {ZONE_ID} --tier pro --yes")).ok()["zone_id"],
        ZONE_ID
    );
    assert_eq!(
        hippius_words(
            &server,
            &format!("zones update {ZONE_ID} --tier free --yes")
        )
        .ok()["zone_id"],
        ZONE_ID
    );

    let pending_verify = text(&server, &["zones", "verify", ZONE_ID]);
    assert_eq!(pending_verify.code(), Some(0));
    assert!(pending_verify.stderr().contains("aria.ns.hippiusdns.com"));

    let active_verify = text(&server, &["zones", "verify", ZONE_ID]);
    assert_eq!(active_verify.code(), Some(0));
    assert!(
        active_verify
            .stderr()
            .contains("note: delegation verified; the DNS zone is now `active`")
    );

    let deleted = hippius_words(&server, &format!("zones delete {ZONE_ID} --yes")).ok();
    assert_eq!(deleted, json!({"zone_id": ZONE_ID, "deleted": true}));

    let reqs = server.requests();
    assert_eq!(reqs[0].json(), json!({"tier": "pro"}));
    assert_eq!(reqs[1].json(), json!({"tier": "free"}));
}

#[test]
fn zone_scan_and_import() {
    let scan_preview =
        r#"{"discovered":[{"type":"A","name":"@","content":"203.0.113.10"}],"created_count":0}"#;
    let scan_apply =
        r#"{"discovered":[{"type":"A","name":"@","content":"203.0.113.10"}],"created_count":1}"#;
    let import_preview = r#"{"records":[],"created_count":0,"skipped_count":0}"#;
    let import_apply = r#"{"records":[],"created_count":1,"skipped_count":0}"#;

    let server = Server::start(vec![
        route_each_of(
            &dns::ZONE_SCAN,
            [&ZONE_ID],
            vec![Reply::json(200, scan_preview), Reply::json(200, scan_apply)],
        ),
        route_each_of(
            &dns::ZONE_IMPORT,
            [&ZONE_ID],
            vec![
                Reply::json(200, import_preview),
                Reply::json(200, import_apply),
                Reply::json(200, import_apply),
            ],
        ),
    ]);

    assert_eq!(
        hippius_words(&server, &format!("zones scan {ZONE_ID}")).ok()["created_count"],
        0
    );
    hippius_words(&server, &format!("zones scan {ZONE_ID} --apply"))
        .fails(2, "confirmation_required");
    assert_eq!(
        hippius_words(&server, &format!("zones scan {ZONE_ID} --apply --yes")).ok()["created_count"],
        1
    );

    let home = Home::new();
    let zf = home.file("bind.zone", b"@ 300 IN A 203.0.113.10\n");
    let zf_str = zf.to_str().unwrap();

    Hippius::against(&home, &server)
        .run(&[
            "dns",
            "zones",
            "import",
            ZONE_ID,
            "--file",
            zf_str,
            "--replace",
        ])
        .fails(2, "usage");
    Hippius::against(&home, &server)
        .run(&["dns", "zones", "import", ZONE_ID, "--file", zf_str])
        .ok();
    Hippius::against(&home, &server)
        .run(&[
            "dns", "zones", "import", ZONE_ID, "--file", zf_str, "--apply",
        ])
        .fails(2, "confirmation_required");
    Hippius::against(&home, &server)
        .run(&[
            "dns", "zones", "import", ZONE_ID, "--file", zf_str, "--apply", "--yes",
        ])
        .ok();
    Hippius::against(&home, &server)
        .run(&[
            "dns",
            "zones",
            "import",
            ZONE_ID,
            "--file",
            zf_str,
            "--apply",
            "--replace",
            "--yes",
        ])
        .ok();

    let reqs = server.requests();
    assert_eq!(reqs[0].json(), json!({"mode": "preview"}));
    assert_eq!(reqs[1].json(), json!({"mode": "apply"}));
    assert_eq!(reqs[2].json()["replace"], false);
    assert_eq!(reqs[3].json()["mode"], "apply");
    assert_eq!(reqs[4].json()["replace"], true);
}

#[test]
fn zone_export_dnssec_and_analytics() {
    let export_ok =
        r#"{"domain":"example.com","zonefile":"$ORIGIN example.com.\n@ 300 IN A 203.0.113.10\n"}"#;
    let export_bad = r#"{"domain":"example.com"}"#;
    let analytics_body = r#"{"window":"7d","totals":{"queries":420,"nxdomain":3,"proxied_queries":300},"by_region":[],"by_qtype":[],"series":[]}"#;

    let server = Server::start(vec![
        route_each_of(
            &dns::ZONE_EXPORT,
            [&ZONE_ID],
            vec![
                Reply::json(200, export_ok),
                Reply::json(200, export_ok),
                Reply::json(200, export_bad),
            ],
        ),
        route_of(
            &dns::ZONE,
            [&ZONE_ID],
            Reply::json(200, &zone_json("active", None, true)),
        ),
        route_each_of(
            &dns::ZONE_DNSSEC,
            [&ZONE_ID],
            vec![
                Reply::json(200, &zone_json("active", None, true)),
                Reply::json(200, &zone_json("active", None, false)),
            ],
        ),
        route(
            "GET",
            &format!("/api/dns/zones/{ZONE_ID}/analytics/?window=7d"),
            Reply::json(200, analytics_body),
        ),
    ]);

    assert_eq!(
        hippius_words(&server, &format!("zones export {ZONE_ID}")).ok()["domain"],
        "example.com"
    );
    let home = Home::new();
    let out_path = home.path().join("out.zone");
    let exp_text = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "dns",
        "zones",
        "export",
        ZONE_ID,
        "--output-file",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(exp_text.code(), Some(0), "{}", exp_text.stderr());
    assert!(exp_text.stderr().contains("note: wrote `zonefile` to"));
    assert_eq!(
        std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    hippius_words(&server, &format!("zones export {ZONE_ID}")).fails(1, "internal");

    let dnssec_get_run = text(&server, &["zones", "dnssec", "get", ZONE_ID]);
    assert!(
        dnssec_get_run
            .stderr()
            .contains("example.com. 3600 IN DS 12345 13 2 DEADBEEFCAFE")
    );
    hippius_words(&server, &format!("zones dnssec update {ZONE_ID} --enable"))
        .fails(2, "confirmation_required");
    let enabled_run = text(
        &server,
        &["zones", "dnssec", "update", ZONE_ID, "--enable", "--yes"],
    );
    assert!(
        enabled_run
            .stderr()
            .contains("note: publish this `DS` record at the domain's registrar:")
    );
    let disabled_run = text(
        &server,
        &["zones", "dnssec", "update", ZONE_ID, "--disable", "--yes"],
    );
    assert!(
        disabled_run
            .stderr()
            .contains("note: signing is disabled; remove any `DS` record")
    );

    assert_eq!(
        hippius_words(&server, &format!("zones analytics {ZONE_ID} --window 7d")).ok()["totals"]["queries"],
        420
    );
}

#[test]
fn records_list_get_update_and_delete() {
    let records_keyed = format!(r#"{{"records":[{REC_BODY}]}}"#);
    let records_results = format!(r#"{{"results":[{REC_BODY}]}}"#);
    let server = Server::start(vec![
        route(
            "GET",
            &format!("/api/dns/zones/{ZONE_ID}/records/?type=TXT&q=_acme"),
            Reply::json(200, &records_keyed),
        ),
        route_of(
            &dns::RECORDS,
            [&ZONE_ID],
            Reply::json(200, &records_results),
        ),
        route_of(
            &dns::RECORD,
            [&ZONE_ID, &RECORD_ID],
            Reply::json(200, REC_BODY),
        ),
        route_each_of(
            &dns::RECORD_UPDATE,
            [&ZONE_ID, &RECORD_ID],
            vec![Reply::json(200, REC_BODY), Reply::json(200, REC_BODY)],
        ),
        route_of(
            &dns::RECORD_DELETE,
            [&ZONE_ID, &RECORD_ID],
            Reply::json(204, ""),
        ),
    ]);

    assert_eq!(
        hippius_words(
            &server,
            &format!("records list {ZONE_ID} --record-type txt --query _acme")
        )
        .ok()["items"][0]["record_id"],
        RECORD_ID
    );
    assert_eq!(
        hippius_words(&server, &format!("records list {ZONE_ID}")).ok()["items"][0]["record_id"],
        RECORD_ID
    );
    assert_eq!(
        hippius_words(&server, &format!("records get {ZONE_ID} {RECORD_ID}")).ok()["record_id"],
        RECORD_ID
    );

    for bad_cmd in [
        format!("records create {ZONE_ID} --name @ --content 203.0.113.10"),
        format!("records create {ZONE_ID} --record-type A --name @"),
        format!(
            "records create {ZONE_ID} --record-type A --name @ --content 203.0.113.10 --target-mode proxied"
        ),
        format!("records create {ZONE_ID} --name vm --target-vm vm-1 --target-mode direct_ratls"),
        format!("records create {ZONE_ID} --name app --target-app app-1 --target-mode dns_only"),
        format!("records update {ZONE_ID} {RECORD_ID}"),
    ] {
        hippius_words(&server, &bad_cmd).fails(2, "usage");
    }

    hippius_words(
        &server,
        &format!("records update {ZONE_ID} {RECORD_ID} --content 203.0.113.99 --ttl 120 --proxied"),
    )
    .ok();
    hippius(
        &server,
        &[
            "records",
            "update",
            ZONE_ID,
            RECORD_ID,
            "--name",
            "www",
            "--no-proxied",
            "--comment",
            "",
        ],
    )
    .ok();

    hippius_words(&server, &format!("records delete {ZONE_ID} {RECORD_ID}"))
        .fails(2, "confirmation_required");
    assert_eq!(
        hippius_words(
            &server,
            &format!("records delete {ZONE_ID} {RECORD_ID} --yes")
        )
        .ok(),
        json!({"zone_id": ZONE_ID, "record_id": RECORD_ID, "deleted": true})
    );

    let reqs = server.requests();
    assert_eq!(
        reqs[3].json(),
        json!({"content": "203.0.113.99", "ttl": 120, "proxied": true})
    );
    assert_eq!(
        reqs[4].json(),
        json!({"name": "www", "proxied": false, "comment": ""})
    );
}

#[test]
fn records_create_standard_and_hippius_targets() {
    let replies = (0..8).map(|_| Reply::json(201, REC_BODY)).collect();
    let server = Server::start(vec![route_each_of(
        &dns::RECORD_CREATE,
        [&ZONE_ID],
        replies,
    )]);

    hippius(
        &server,
        &[
            "records",
            "create",
            ZONE_ID,
            "--record-type",
            "MX",
            "--name",
            "@",
            "--content",
            "mail.example.com",
            "--ttl",
            "300",
            "--priority",
            "10",
            "--comment",
            "primary mx",
        ],
    )
    .ok();

    for cmd in [
        format!("records create {ZONE_ID} --name cdn --target-s3-bucket my-bucket"),
        format!("records create {ZONE_ID} --record-type A --name vm1 --target-vm vm-1"),
        format!("records create {ZONE_ID} --record-type A --name vm2 --target-vm vm-2 --proxied"),
        format!(
            "records create {ZONE_ID} --record-type A --name vm3 --target-vm vm-3 --target-mode dns_only"
        ),
        format!("records create {ZONE_ID} --record-type A --name app1 --target-app app-1"),
        format!(
            "records create {ZONE_ID} --record-type A --name app2 --target-app app-2 --proxied"
        ),
        format!(
            "records create {ZONE_ID} --record-type A --name app3 --target-app app-3 --target-mode direct_ratls"
        ),
    ] {
        hippius_words(&server, &cmd).ok();
    }

    let reqs = server.requests();
    assert_eq!(
        reqs[0].json(),
        json!({
            "type": "MX",
            "name": "@",
            "content": "mail.example.com",
            "ttl": 300,
            "priority": 10,
            "comment": "primary mx",
        })
    );
    let targets: Vec<_> = reqs[1..]
        .iter()
        .map(|r| r.json()["hippius_target"].clone())
        .collect();
    assert_eq!(
        targets,
        [
            json!({"kind": "s3_bucket", "bucket_name": "my-bucket"}),
            json!({"kind": "compute_vm", "vm_id": "vm-1", "mode": "dns_only"}),
            json!({"kind": "compute_vm", "vm_id": "vm-2", "mode": "proxied"}),
            json!({"kind": "compute_vm", "vm_id": "vm-3", "mode": "dns_only"}),
            json!({"kind": "app_engine", "vm_id": "app-1", "mode": "direct_ratls"}),
            json!({"kind": "app_engine", "vm_id": "app-2", "mode": "proxied"}),
            json!({"kind": "app_engine", "vm_id": "app-3", "mode": "direct_ratls"}),
        ]
    );
}

#[test]
fn records_create_rejects_trailing_dot_and_contradictory_proxy_mode() {
    let server = Server::start(vec![]);
    for bad_cmd in [
        format!("records create {ZONE_ID} --record-type A --name www. --content 203.0.113.10"),
        format!(
            "records create {ZONE_ID} --record-type A --name www.example.com. --content 203.0.113.10"
        ),
        format!(
            "records create {ZONE_ID} --name vm --target-vm vm-1 --proxied --target-mode dns_only"
        ),
        format!(
            "records create {ZONE_ID} --name app --target-app app-1 --proxied --target-mode direct_ratls"
        ),
    ] {
        hippius_words(&server, &bad_cmd).fails(2, "usage");
    }
    assert!(server.requests().is_empty());
}
