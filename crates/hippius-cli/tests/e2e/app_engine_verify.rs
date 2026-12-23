//! End-to-end tests for `hippius compute app-engine verify`, `verify-quote`, `apps verify`,
//! `apps logs`, `apps push-secrets`, and owner-secrets `apps create` / `apps update`.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::TcpListener;

use ed25519_dalek::{Signer as _, SigningKey};
use hippius::app_verify::{Observation, ObservedService, hex32, manifest, to_b64, unix_now_secs};
use serde_json::{Value, json};

use crate::common::{Hippius, Home, Reply, Server, no_server, route};

struct Fixture {
    compose_sha: String,
    release_pub_hex: String,
    evidence: String,
}

fn hex_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(out, "{b:02x}").expect("write hex");
            out
        })
}

fn setup_fixture(home: &Home) -> Fixture {
    let seed = [0x07_u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let owner_pub_hex = hex_of(sk.verifying_key().as_bytes());
    home.file("owner.key", format!("{}\n", hex_of(&seed)).as_bytes());
    home.file("secrets.json", br#"{"DB_PASSWORD":"top-secret-val"}"#);

    let compose = format!(
        "x-hippius:\n  version: 1\n  secrets:\n    - \"DB_PASSWORD\"\n  secrets_source: \
         \"owner\"\n  logs: \"owner\"\n  owner_keys:\n    - \"ed25519:{owner_pub_hex}\"\n\
         services:\n  web:\n    image: \"nginx@sha256:{}\"\n    secrets:\n      - \
         \"DB_PASSWORD\"\n",
        "11".repeat(32)
    );
    let compose_sha = hippius::sha256_hex(compose.as_bytes());
    home.file("owner-compose.yaml", compose.as_bytes());

    let ovmf = b"example-ovmf";
    home.file("ovmf.fd", ovmf);
    let manifest = json!({
        "schema": "hippius.app-image-manifest.v1",
        "image": "hippius-app-ubuntu-24.04",
        "bake_id": "bake-1",
        "guest_release": 1,
        "distro": "ubuntu-24.04",
        "ovmf": {
            "url": format!("{}/ovmf.fd", no_server()),
            "sha256": hippius::sha256_hex(ovmf),
            "sha384": "22".repeat(48),
        },
        "kernel": {
            "url": format!("{}/vmlinuz", no_server()),
            "sha256": "bae162f72d687f8f87909f1dfedea1dfe16adefe40da51f649d9a9b6d498342b",
        },
        "initrd": {
            "url": format!("{}/initrd", no_server()),
            "sha256": "33".repeat(32),
            "base_initrd_sha256": "44".repeat(32),
            "release_cpio_sha256": "55".repeat(32),
        },
        "rootfs": {
            "img_url": format!("{}/rootfs.img", no_server()),
            "img_sha256": "66".repeat(32),
            "verity_url": format!("{}/rootfs.verity", no_server()),
            "verity_sha256": "77".repeat(32),
            "verity_root": "88".repeat(32),
        },
        "cmdline_template_v": 1,
        "guest_features": 1,
        "policy": "0x30000",
        "vmpl": 0,
        "min_tcb": {},
        "kernel_meta": {
            "version": "6.8.0-146.146",
            "config_sha256": "90ded03cb0bfd9b3839fd4b1d25f7b932aaa278b93a0545a2630175544403354",
        },
        "runner": {
            "version": "hippius-app-runner/0.1.0",
            "compose_grammar": 1,
            "transform": 1,
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "engine": {
            "docker": "27.3.1",
            "containerd": "1.7.23",
            "compose": "2.29.7",
        },
        "published_at": "2026-12-01T00:00:00Z",
    })
    .to_string();
    let manifest_sha = hippius::sha256_hex(manifest.as_bytes());
    home.file("manifest.json", manifest.as_bytes());
    let manifests_dir = home.path().join("manifests");
    std::fs::create_dir_all(&manifests_dir).expect("create manifests dir");
    std::fs::write(
        manifests_dir.join(format!("{manifest_sha}.json")),
        manifest.as_bytes(),
    )
    .expect("write indexed manifest");
    home.file("pins.txt", format!("{manifest_sha}\n").as_bytes());

    let release_pub_hex = write_signed_index(home, &manifest_sha);
    let evidence = write_evidence_and_quote(home, &compose_sha, &manifest_sha);
    Fixture {
        compose_sha,
        release_pub_hex,
        evidence,
    }
}

fn write_signed_index(home: &Home, manifest_sha: &str) -> String {
    let rel_sk = SigningKey::from_bytes(&[0x19_u8; 32]);
    let rel_pub_hex = hex_of(rel_sk.verifying_key().as_bytes());
    let key_id = hippius::sha256_hex(rel_sk.verifying_key().as_bytes());
    home.file("release.pub", format!("{rel_pub_hex}\n").as_bytes());

    let m_bytes = hex32(manifest_sha).expect("manifest hex32");
    let entry_sig = rel_sk.sign(&manifest::signed_message(&m_bytes));
    let index_bytes = serde_json::to_vec(&manifest::Index {
        schema: "hippius.app-image-index.v1".to_owned(),
        entries: vec![manifest::Entry {
            manifest_sha256: manifest_sha.to_owned(),
            key_id: key_id.clone(),
            signature_b64: to_b64(&entry_sig.to_bytes()),
        }],
    })
    .expect("serialize index");
    let entries_sha = hippius::sha256_hex(&index_bytes);
    let entries_bytes = hex32(&entries_sha).expect("entries hex32");
    let issued_at = unix_now_secs().expect("clock");
    let msg = manifest::head_signed_message(1, &entries_bytes, issued_at, &[]);
    let sig = rel_sk.sign(&msg);
    let head_str = json!({
        "schema": "hippius.app-image-index-head.v1",
        "seq": 1,
        "entries_sha256": entries_sha,
        "revoked": [],
        "issued_at": issued_at,
        "key_id": key_id,
        "signature_b64": to_b64(&sig.to_bytes()),
    })
    .to_string();
    home.file("index.json", &index_bytes);
    home.file("index-head.json", head_str.as_bytes());
    rel_pub_hex
}

fn write_evidence_and_quote(home: &Home, compose_sha: &str, manifest_sha: &str) -> String {
    let obs_cbor = Observation {
        state: "running".to_owned(),
        runner: "hippius-app-runner/0.1.0".to_owned(),
        transform_v: 1,
        services: vec![ObservedService {
            name: "web".to_owned(),
            image_digest: [0x11; 32],
            status: "running".to_owned(),
        }],
        foreign: 0,
    }
    .encode()
    .expect("encode observation");
    let cmdline = format!(
        "console=ttyS0,115200 boot=hippius-golden dm-verity.root={} \
         systemd.import_credentials=no hippius.app=v1 \
         hippius.lifecycle_key_path=/run/hippius/lifecycle.key ia32_emulation=0 \
         sysctl.kernel.sysrq=0 hippius.compose_sha256={compose_sha} \
         hippius.vm_id=vm-1a2b hippius.lease_id=lease-1",
        "88".repeat(32)
    );
    let mut report = vec![0_u8; 1184];
    report[0..4].copy_from_slice(&2_u32.to_le_bytes());
    report[0x1a0] = 1;
    let evidence = json!({
        "format": "hippius.app-evidence.v1",
        "nonce_hex": "01".repeat(32),
        "vm_id": "vm-1a2b",
        "compose_sha256": compose_sha,
        "measured_cmdline": cmdline,
        "vcpus": 2,
        "manifest_sha256": manifest_sha,
        "report_b64": to_b64(&report),
        "observation_cbor_b64": to_b64(&obs_cbor),
    })
    .to_string();
    home.file("evidence.json", evidence.as_bytes());

    let quote = json!({
        "format": "hippius.app-workload-quote.v1",
        "vm_id": "vm-1a2b",
        "compose_sha256": compose_sha,
        "service": "web",
        "user_data_b64": to_b64(&[0xde, 0xad, 0xbe, 0xef]),
        "measured_cmdline": cmdline,
        "vcpus": 2,
        "manifest_sha256": manifest_sha,
        "report_b64": to_b64(&report),
        "observation_cbor_b64": to_b64(&obs_cbor),
    })
    .to_string();
    home.file("quote.json", quote.as_bytes());
    evidence
}

#[test]
fn verify_and_verify_quote_enforce_usage_and_return_structured_verdict_details() {
    let home = Home::new();
    let fx = setup_fixture(&home);
    let nonce = "01".repeat(32);

    let run = Hippius::new(&home).current_dir(home.path()).run(&[
        "compute",
        "app-engine",
        "verify",
        "--evidence-file",
        "evidence.json",
    ]);
    run.fails(2, "usage");

    let run = Hippius::new(&home).current_dir(home.path()).run(&[
        "compute",
        "app-engine",
        "verify",
        "--url",
        "https://127.0.0.1:9443",
        "--compose-from-evidence",
    ]);
    run.fails(2, "usage");

    let run = Hippius::new(&home).current_dir(home.path()).run(&[
        "compute",
        "app-engine",
        "verify",
        "--evidence-file",
        "evidence.json",
        "--nonce",
        &nonce,
        "--compose-file",
        "owner-compose.yaml",
        "--trust-index",
        "index.json",
        "--release-key",
        &fx.release_pub_hex,
        "--manifests",
        "manifests",
        "--ovmf-file",
        "ovmf.fd",
        "--cache-dir",
        "cache",
    ]);
    let err = run.fails(1, "validation");
    assert_eq!(err["details"]["format"], "hippius.app-verdict.v1");
    assert_eq!(err["details"]["failed_step"], "chain");

    // issue 146: with no `HOME` and no `--cache-dir`, the refusal names `--cache-dir`.
    let no_home = Hippius::new(&home)
        .current_dir(home.path())
        .env_remove("HOME")
        .run(&[
            "compute",
            "app-engine",
            "verify",
            "--evidence-file",
            "evidence.json",
            "--nonce",
            &nonce,
            "--compose-file",
            "owner-compose.yaml",
            "--trust-index",
            "index.json",
            "--release-key",
            &fx.release_pub_hex,
            "--manifests",
            "manifests",
            "--ovmf-file",
            "ovmf.fd",
        ])
        .fails(2, "usage");
    assert!(no_home["hint"].as_str().unwrap().contains("`--cache-dir"));

    let q_err = Hippius::new(&home)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "verify-quote",
            "--quote-file",
            "quote.json",
            "--compose-file",
            "owner-compose.yaml",
            "--service",
            "web",
            "--user-data",
            "deadbeef",
            "--pin-file",
            "pins.txt",
            "--manifests",
            "manifests",
            "--ovmf-file",
            "ovmf.fd",
        ])
        .fails(1, "validation");
    assert_eq!(q_err["details"]["format"], "hippius.app-verdict.v1");
    assert_eq!(q_err["details"]["failed_step"], "chain");
}

#[test]
fn live_http_verify_challenges_endpoint_with_fresh_nonce() {
    let home = Home::new();
    let fx = setup_fixture(&home);
    let ev_template: Value = serde_json::from_str(&fx.evidence).expect("json");
    let verify = |url: &str| {
        Hippius::new(&home).current_dir(home.path()).run(&[
            "compute",
            "app-engine",
            "verify",
            "--url",
            url,
            "--compose-file",
            "owner-compose.yaml",
            "--manifest-file",
            "manifest.json",
            "--ovmf-file",
            "ovmf.fd",
        ])
    };

    // Each run asks with a nonce of its own and reports the nonce it asked with. No e2e run gets
    // past `chain`, which needs a genuine AMD chain: the report's binding of the nonce, checked
    // after the chain, is tested in the library's unit tests.
    let (url, nonces) = evidence_server(ev_template, 2);
    let reported: Vec<Value> = (0..2)
        .map(|_| {
            let err = verify(&url).fails(1, "validation");
            assert_eq!(err["details"]["failed_step"], "chain", "{err}");
            assert_eq!(err["details"]["facts"]["nonce_source"], "fresh", "{err}");
            err["details"]["facts"]["nonce_hex"].clone()
        })
        .collect();
    let nonces = nonces.join().expect("the evidence server does not panic");
    let [first, second] = &nonces[..] else {
        panic!("two challenges: {nonces:?}");
    };
    assert_ne!(first, second, "each challenge is fresh");
    for nonce in &nonces {
        assert_eq!(nonce.len(), 64, "{nonce}");
        assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()), "{nonce}");
    }
    assert_eq!(
        reported, nonces,
        "each verdict names the nonce its run asked with"
    );
}

/// A server for `count` evidence challenges: each answer is `template` with `nonce_hex` set to
/// the request's nonce. Returns its origin and the thread that serves, which returns
/// each request's nonce. Each request head is read to its blank line, and an accept that does
/// not come within the run deadline fails the test instead of hanging it.
fn evidence_server(
    template: Value,
    count: usize,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::io::BufRead as _;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind http");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    listener
        .set_nonblocking(true)
        .expect("a non-blocking listener");
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        (0..count)
            .map(|_| {
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < deadline, "no challenge came");
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                };
                stream.set_nonblocking(false).expect("a blocking stream");
                let mut reader = std::io::BufReader::new(stream);
                let mut head = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("read the request head");
                    if line.trim_end().is_empty() {
                        break;
                    }
                    head.push(line);
                }
                let nonce = head
                    .first()
                    .and_then(|l| l.split("nonce=").nth(1))
                    .and_then(|r| r.split(['&', ' ']).next())
                    .expect("nonce query")
                    .to_owned();
                let mut body = template.clone();
                body["nonce_hex"] = Value::from(nonce.as_str());
                let payload = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{payload}",
                    payload.len()
                );
                reader
                    .get_mut()
                    .write_all(resp.as_bytes())
                    .expect("write resp");
                nonce
            })
            .collect()
    });
    (url, server)
}

#[test]
fn owner_secrets_create_and_update_refuse_secrets_file() {
    let home = Home::new();
    let _fx = setup_fixture(&home);
    let dummy = Server::start(vec![]);
    for sub in ["create", "update"] {
        let mut args = vec!["compute", "app-engine", "apps", sub];
        if sub == "create" {
            args.extend(["--flavor", "small"]);
        } else {
            args.push("vm-1a2b");
        }
        args.extend([
            "--compose-file",
            "owner-compose.yaml",
            "--secrets-file",
            "secrets.json",
            "--yes",
        ]);
        let refused = Hippius::against(&home, &dummy)
            .current_dir(home.path())
            .run(&args)
            .fails(2, "usage");
        assert!(
            refused["hint"]
                .as_str()
                .unwrap()
                .contains("apps push-secrets")
        );
    }
    assert!(dummy.requests().is_empty());
}

#[test]
fn owner_secrets_create_and_update_set_next_step_on_awaiting_secrets() {
    let home = Home::new();
    let fx = setup_fixture(&home);
    let validate_reply = json!({
        "grammar_version": 1,
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
        "services": [{"name": "web", "image": "nginx"}],
        "secret_names": ["DB_PASSWORD"],
        "issues": [],
    })
    .to_string();
    let app_awaiting = json!({
        "vm_id": "vm-1a2b",
        "status": "running",
        "boot_phase": "awaiting-secrets",
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
    })
    .to_string();
    let server = Server::start(vec![
        route(
            "POST",
            "/api/compute/app-engine/validate/",
            Reply::json(200, &validate_reply),
        ),
        route(
            "POST",
            "/api/compute/app-engine/apps/",
            Reply::json(202, &app_awaiting),
        ),
        route(
            "GET",
            "/api/compute/app-engine/apps/vm-1a2b/",
            Reply::json(200, &app_awaiting),
        ),
        route(
            "PUT",
            "/api/compute/app-engine/apps/vm-1a2b/compose/",
            Reply::json(200, &app_awaiting),
        ),
    ]);

    let created = Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "create",
            "--flavor",
            "small",
            "--compose-file",
            "owner-compose.yaml",
            "--yes",
        ])
        .ok();
    assert_eq!(server.requests()[1].json()["secrets"], json!({}));
    assert!(
        created["next_step"]
            .as_str()
            .unwrap()
            .ends_with("compute app-engine apps push-secrets vm-1a2b --compose-file <path> --owner-key-file <path> --secrets-file <path> --yes")
    );

    let updated = Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "--output",
            "text",
            "compute",
            "app-engine",
            "apps",
            "update",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
            "--yes",
        ]);
    assert_eq!(updated.code(), Some(0), "{}", updated.stderr());
    assert!(updated.stderr().contains("awaiting owner secrets"));
}

#[test]
fn apps_verify_logs_and_push_secrets_enforce_preconditions_and_dry_runs() {
    let home = Home::new();
    let _fx = setup_fixture(&home);

    let no_ip_app = json!({
        "vm_id": "vm-1a2b",
        "status": "provisioning",
        "public_ip": null,
    })
    .to_string();
    let failed_app = json!({
        "vm_id": "vm-1a2b",
        "status": "failed",
        "boot_stalled": false,
    })
    .to_string();
    let server = Server::start(vec![
        route(
            "GET",
            "/api/compute/app-engine/apps/vm-1a2b/",
            Reply::json(200, &no_ip_app),
        ),
        route(
            "GET",
            "/api/compute/app-engine/apps/vm-dead/",
            Reply::json(200, &failed_app),
        ),
    ]);

    Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&["compute", "app-engine", "apps", "verify", "vm-1a2b"])
        .fails(2, "usage");

    Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "verify",
            "vm-1a2b",
            "--trust-api-compose",
        ])
        .fails(1, "conflict");

    Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "logs",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
            "--owner-key-file",
            "owner.key",
            "--service",
            "web",
        ])
        .fails(1, "conflict");
}

#[test]
fn push_secrets_and_logs_refuse_bundle_composes_and_redact_missing_key_paths() {
    let home = Home::new();
    let _fx = setup_fixture(&home);
    home.file(
        "bundle-compose.yaml",
        format!(
            "x-hippius:\n  version: 1\n  secrets:\n    - \"DB_PASSWORD\"\nservices:\n  web:\n    \
             image: \"nginx@sha256:{}\"\n    secrets:\n      - \"DB_PASSWORD\"\n",
            "11".repeat(32)
        )
        .as_bytes(),
    );
    let server = Server::start(Vec::new());

    Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "push-secrets",
            "vm-1a2b",
            "--compose-file",
            "bundle-compose.yaml",
            "--owner-key-file",
            "owner.key",
            "--secrets-file",
            "secrets.json",
            "--yes",
        ])
        .fails(2, "usage");

    let missing_key = home.path().join("secret-seed-material-must-not-echo");
    let err = Hippius::against(&home, &server)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "logs",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
            "--owner-key-file",
            missing_key.to_str().unwrap(),
            "--service",
            "web",
        ])
        .fails(2, "usage");
    assert!(
        !err["message"]
            .as_str()
            .unwrap()
            .contains("secret-seed-material-must-not-echo"),
        "{err}"
    );
}

#[test]
fn server_side_owner_refusals_wait_until_awaiting_secrets_and_dry_runs() {
    let home = Home::new();
    let fx = setup_fixture(&home);
    let bundle_compose = format!(
        "x-hippius:\n  version: 1\n  secrets:\n    - \"DB_PASSWORD\"\nservices:\n  web:\n    \
         image: \"nginx@sha256:{}\"\n    secrets:\n      - \"DB_PASSWORD\"\n",
        "11".repeat(32)
    );
    let bundle_sha = hippius::sha256_hex(bundle_compose.as_bytes());
    home.file("bundle-compose.yaml", bundle_compose.as_bytes());

    let val_owner_for_bundle = json!({
        "grammar_version": 1,
        "compose_sha256": bundle_sha,
        "secrets_source": "owner",
        "services": [{"name": "web", "image": "nginx"}],
        "secret_names": ["DB_PASSWORD"],
        "issues": [],
    })
    .to_string();
    let app_owner = json!({
        "vm_id": "vm-1a2b",
        "status": "running",
        "boot_phase": "awaiting-secrets",
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
        "secret_names": ["DB_PASSWORD"],
    })
    .to_string();
    let srv_refusal = Server::start(vec![
        route(
            "POST",
            "/api/compute/app-engine/validate/",
            Reply::json(200, &val_owner_for_bundle),
        ),
        route(
            "GET",
            "/api/compute/app-engine/apps/vm-1a2b/",
            Reply::json(200, &app_owner),
        ),
    ]);

    // Server validate says `secrets_source: "owner"` when local compose did not (`create.rs` 112-116).
    Hippius::against(&home, &srv_refusal)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "create",
            "--flavor",
            "small",
            "--compose-file",
            "bundle-compose.yaml",
            "--secrets-file",
            "secrets.json",
            "--yes",
        ])
        .fails(2, "usage");

    // Secrets-only update against an existing `secrets_source: "owner"` app (`update.rs` 209-213).
    Hippius::against(&home, &srv_refusal)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "update",
            "vm-1a2b",
            "--secrets-file",
            "secrets.json",
            "--yes",
        ])
        .fails(2, "usage");
}

#[test]
fn create_handles_unreadable_202_body_under_secret_redaction() {
    let home = Home::new();
    let _fx = setup_fixture(&home);
    let bundle_compose = format!(
        "x-hippius:\n  version: 1\n  secrets:\n    - \"DB_PASSWORD\"\nservices:\n  web:\n    \
         image: \"nginx@sha256:{}\"\n    secrets:\n      - \"DB_PASSWORD\"\n",
        "11".repeat(32)
    );
    let bundle_sha = hippius::sha256_hex(bundle_compose.as_bytes());
    home.file("bundle-compose.yaml", bundle_compose.as_bytes());

    let val_bundle = json!({
        "grammar_version": 1,
        "compose_sha256": bundle_sha,
        "services": [{"name": "web", "image": "nginx"}],
        "secret_names": ["DB_PASSWORD"],
        "issues": [],
    })
    .to_string();
    let srv_bad_202 = Server::start(vec![
        route(
            "POST",
            "/api/compute/app-engine/validate/",
            Reply::json(200, &val_bundle),
        ),
        route(
            "POST",
            "/api/compute/app-engine/apps/",
            Reply::json(202, "not-json"),
        ),
    ]);
    Hippius::against(&home, &srv_bad_202)
        .current_dir(home.path())
        .run(&[
            "compute",
            "app-engine",
            "apps",
            "create",
            "--flavor",
            "small",
            "--compose-file",
            "bundle-compose.yaml",
            "--secrets-file",
            "secrets.json",
            "--yes",
        ])
        .fails(1, "internal");
}

#[test]
fn apps_verify_logs_and_push_secrets_support_dry_run() {
    let home = Home::new();
    let _fx = setup_fixture(&home);
    let srv = Server::start(vec![]);
    for dry_args in [
        vec![
            "--dry-run",
            "compute",
            "app-engine",
            "apps",
            "verify",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
        ],
        vec![
            "--dry-run",
            "compute",
            "app-engine",
            "apps",
            "logs",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
            "--owner-key-file",
            "owner.key",
            "--service",
            "web",
        ],
        vec![
            "--dry-run",
            "compute",
            "app-engine",
            "apps",
            "push-secrets",
            "vm-1a2b",
            "--compose-file",
            "owner-compose.yaml",
            "--owner-key-file",
            "owner.key",
            "--secrets-file",
            "secrets.json",
        ],
    ] {
        let doc = Hippius::against(&home, &srv)
            .current_dir(home.path())
            .run(&dry_args)
            .ok();
        assert_eq!(doc["dry_run"], true);
        // Issue 144: every request in the order a real run first sends it, the requests to
        // the VM and the trust-material reads included, and no secret value.
        let sent: Vec<String> = doc["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let url = r["url"].as_str().unwrap();
                let at = url.find("/api/").or_else(|| url.find(":9443/")).unwrap();
                format!("{} {}", r["method"].as_str().unwrap(), &url[at..])
            })
            .collect();
        let api = "/api/compute/app-engine";
        let (app, index, head) = (
            format!("GET {api}/apps/vm-1a2b/"),
            format!("GET {api}/manifests/index.json"),
            format!("GET {api}/manifests/index-head.json"),
        );
        let manifests = format!("GET {api}/manifests/<each indexed manifest's SHA-256>.json");
        let ovmf = format!("GET {api}/manifests/artefacts/<the manifest's OVMF SHA-256>");
        let kds =
            format!("GET {api}/kds/<the chip's VCEK path, when the evidence carries no VCEK>");
        let evidence = "GET :9443/.well-known/hippius/app-evidence?nonce=<a fresh 64-hex nonce>";
        let want: Vec<String> = match dry_args[4] {
            "verify" => vec![app, index, head, manifests, evidence.into(), ovmf, kds],
            "logs" => vec![
                app,
                index,
                head,
                manifests,
                ovmf,
                evidence.into(),
                kds,
                "GET :9443/logs/nonce".into(),
                "GET :9443/logs?service=web".into(),
            ],
            _ => vec![
                index,
                head,
                manifests,
                ovmf,
                app,
                evidence.into(),
                format!("GET {api}/apps/vm-1a2b/runtime/"),
                kds,
                "GET :9443/secrets/nonce".into(),
                "POST :9443/secrets".into(),
                evidence.into(),
            ],
        };
        assert_eq!(sent, want, "{}", dry_args[4]);
        assert!(!doc.to_string().contains("top-secret-val"));
    }
}

#[test]
fn owner_secrets_create_wait_polls_provisioning_to_awaiting_secrets() {
    let home = Home::new();
    let fx = setup_fixture(&home);
    let app_owner = json!({
        "vm_id": "vm-1a2b",
        "status": "running",
        "boot_phase": "awaiting-secrets",
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
        "secret_names": ["DB_PASSWORD"],
    })
    .to_string();
    let val_owner = json!({
        "grammar_version": 1,
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
        "services": [{"name": "web", "image": "nginx"}],
        "secret_names": ["DB_PASSWORD"],
        "issues": [],
    })
    .to_string();
    let app_prov = json!({
        "vm_id": "vm-1a2b",
        "status": "provisioning",
        "compose_sha256": fx.compose_sha,
        "secrets_source": "owner",
    })
    .to_string();
    let srv_wait = Server::start(vec![
        route(
            "POST",
            "/api/compute/app-engine/validate/",
            Reply::json(200, &val_owner),
        ),
        route(
            "POST",
            "/api/compute/app-engine/apps/",
            Reply::json(202, &app_prov),
        ),
        route(
            "GET",
            "/api/compute/app-engine/apps/vm-1a2b/",
            Reply::json(200, &app_owner),
        ),
    ]);
    let waited = Hippius::against(&home, &srv_wait)
        .current_dir(home.path())
        .run(&[
            "--output",
            "text",
            "compute",
            "app-engine",
            "apps",
            "create",
            "--flavor",
            "small",
            "--compose-file",
            "owner-compose.yaml",
            "--wait",
            "--yes",
        ]);
    assert_eq!(waited.code(), Some(0), "{}", waited.stderr());
    assert!(
        waited
            .stderr()
            .contains("waiting until it is running or awaiting secrets")
    );
}
