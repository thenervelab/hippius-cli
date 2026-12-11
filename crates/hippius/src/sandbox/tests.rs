use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DistinguishedName, ServerConfig, ServerConnection};
use serde_json::json;

use super::*;
use crate::app_verify::amd::tests::SyntheticAmd;
use crate::view::view_of;

/// Test `ClientCertVerifier` that accepts any self-signed Ed25519 leaf and records its 32-byte
/// public key so tests assert the client presented the exact expected owner key.
#[derive(Debug)]
struct CaptureClientEd25519Verifier {
    algs: WebPkiSupportedAlgorithms,
    seen_pk: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ClientCertVerifier for CaptureClientEd25519Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let parsed = parse_x509(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("client cert: {e}")))?;
        *self.seen_pk.lock().unwrap() = Some(parsed.public_key_bits.to_vec());
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let parsed = parse_x509(cert.as_ref())
            .map_err(|e| rustls::Error::General(format!("client spki: {e}")))?;
        let spki = SubjectPublicKeyInfoDer::from(parsed.spki_raw);
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn temp_home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hippius-sandbox-test-{label}-{}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn owner_key_auto_generates_0600_reloads_and_builds_valid_x509_client_cert() {
    let home = temp_home("keygen");
    // Dry-run does not write the file.
    let dry_key =
        SandboxOwnerKey::load_or_create_for_launch(None, Some(home.clone()), false).unwrap();
    let expected_path = default_owner_key_path(Some(home.clone())).unwrap();
    assert!(!expected_path.exists());
    assert_eq!(dry_key.public_key_hex().len(), 64);

    // Real launch persists with 0600 and subsequent loads return the same key.
    let created =
        SandboxOwnerKey::load_or_create_for_launch(None, Some(home.clone()), true).unwrap();
    assert!(expected_path.exists());
    let mode = std::fs::metadata(&expected_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let reloaded = SandboxOwnerKey::load_existing(None, Some(home.clone())).unwrap();
    assert_eq!(created.public_key_hex(), reloaded.public_key_hex());
    assert!(format!("{created:?}").contains(&created.public_key_hex()));

    // Self-signed X.509v3 client certificate passes inspect_leaf and webpki.
    let cert_der = created.self_signed_client_cert_der();
    let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let leaf = inspect_leaf(cert_der.as_ref(), &algs).unwrap();
    assert_eq!(leaf.spki_sha256.len(), 32);

    drop(std::fs::remove_dir_all(&home));
}

#[test]
fn local_attestation_verifies_full_amd_chain_and_rejects_tampering() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let agent_cert = agent.self_signed_client_cert_der();
    let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let agent_leaf = inspect_leaf(agent_cert.as_ref(), &algs).unwrap();

    let amd = SyntheticAmd::new(Product::Genoa);
    let vm_id = "vm-sbx-42";
    let kem_pk = [0x44_u8; 32];
    let server_nonce = [0x55_u8; 32];
    let measurement = [0xab_u8; 48];
    let rd = compute_sandbox_report_data(
        vm_id,
        &agent.public_key_bytes(),
        &agent_leaf.spki_sha256,
        &kem_pk,
        &server_nonce,
    )
    .unwrap();
    let report = amd.sign_report(measurement, rd, 0x30000, 0);
    let cmdline = format!(
        "console=ttyS0 hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} \
         hippius.sandbox_nonce={}",
        owner.public_key_hex(),
        hex(&server_nonce)
    );

    let valid_doc = json!({
        "sandbox_id": "sbx_test1",
        "vm_id": vm_id,
        "status": "ready",
        "owner_ed25519_pk": owner.public_key_hex(),
        "wt0_ip": "100.64.0.10",
        "agent_endpoint": "https://100.64.0.10:8443",
        "attestation": {
            "verified": true,
            "product": "Genoa",
            "measurement": hex(&measurement),
            "agent_ed25519_pk": agent.public_key_hex(),
            "ratls_spki_sha256": hex(&agent_leaf.spki_sha256),
            "ratls_cert_b64": Base64::encode_string(agent_cert.as_ref()),
            "secrets_kem_pk_b64": Base64::encode_string(&kem_pk),
            "snp_report_b64": Base64::encode_string(&report),
            "vcek_cert_b64": Base64::encode_string(&amd.vcek_der),
            "measured_cmdline": cmdline,
        }
    });
    let view: SandboxView = view_of(&valid_doc);
    let verified = verify_sandbox_attestation(&view, &owner.public_key_hex(), &amd.roots).unwrap();
    assert_eq!(verified.wt0_ip(), Ipv4Addr::new(100, 64, 0, 10));
    assert_eq!(
        verified.socket_addr(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)), 8443)
    );
    assert_eq!(verified.ratls_spki_sha256(), &agent_leaf.spki_sha256);
    assert_eq!(verified.product(), Product::Genoa);

    // Wrong owner key is rejected.
    let other_owner = SandboxOwnerKey::generate().unwrap();
    assert!(verify_sandbox_attestation(&view, &other_owner.public_key_hex(), &amd.roots).is_err());

    // Tampered ratls_spki_sha256 is rejected (REPORT_DATA & cert mismatch).
    let mut bad_spki = valid_doc.clone();
    bad_spki["attestation"]["ratls_spki_sha256"] = json!("ff".repeat(32));
    assert!(
        verify_sandbox_attestation(&view_of(&bad_spki), &owner.public_key_hex(), &amd.roots)
            .is_err()
    );

    // Debug policy bit set in SNP report is rejected.
    let debug_report = amd.sign_report(measurement, rd, 0x30000 | POLICY_DEBUG_BIT, 0);
    let mut bad_debug = valid_doc.clone();
    bad_debug["attestation"]["snp_report_b64"] = json!(Base64::encode_string(&debug_report));
    assert!(
        verify_sandbox_attestation(&view_of(&bad_debug), &owner.public_key_hex(), &amd.roots)
            .is_err()
    );

    // Missing measurement is rejected, and policy pinning works.
    let mut no_meas = valid_doc;
    no_meas["attestation"]["measurement"] = json!("");
    assert!(
        verify_sandbox_attestation(&view_of(&no_meas), &owner.public_key_hex(), &amd.roots)
            .is_err()
    );
    let pinned_ok = SandboxAttestationPolicy {
        expected_measurement_hex: Some(hex(&measurement)),
        allowed_verity_roots: Vec::new(),
    };
    let pinned_bad = SandboxAttestationPolicy {
        expected_measurement_hex: Some("00".repeat(48)),
        allowed_verity_roots: Vec::new(),
    };
    let pk_hex = owner.public_key_hex();
    assert!(verify_sandbox_attestation_with_policy(&view, &pk_hex, &amd.roots, &pinned_ok).is_ok());
    assert!(
        verify_sandbox_attestation_with_policy(&view, &pk_hex, &amd.roots, &pinned_bad).is_err()
    );
    assert!(verify_sandbox_attestation(&view, &pk_hex, &TrustRoots::amd_builtin()).is_err());
}

#[test]
fn ssrf_guard_rejects_non_cgnat_ips_ipv6_hostnames_and_non_8443_ports() {
    assert!(is_netbird_cgnat_v4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(is_netbird_cgnat_v4(Ipv4Addr::new(100, 127, 255, 254)));
    for bad in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(100, 63, 255, 255),
        Ipv4Addr::new(100, 128, 0, 1),
    ] {
        assert!(!is_netbird_cgnat_v4(bad), "{bad}");
    }

    for (wt0, endpoint) in [
        ("127.0.0.1", "https://127.0.0.1:8443"),
        ("10.0.0.1", "https://10.0.0.1:8443"),
        ("169.254.169.254", "https://169.254.169.254:8443"),
        ("8.8.8.8", "https://8.8.8.8:8443"),
        ("::1", "https://[::1]:8443"),
        ("fd00::1", "https://[fd00::1]:8443"),
        ("evil.example.com", "https://evil.example.com:8443"),
        ("100.64.0.10", "https://100.64.0.10:9443"),
        ("100.64.0.10", "https://100.64.0.10:443"),
        ("100.64.0.10", "http://100.64.0.10:8443"),
        ("100.64.0.10", "https://100.64.0.11:8443"),
    ] {
        let view: SandboxView = view_of(&json!({
            "wt0_ip": wt0,
            "agent_endpoint": endpoint,
        }));
        assert!(
            resolve_agent_wt0_ip(&view).is_err(),
            "expected refusal for wt0={wt0}, endpoint={endpoint}"
        );
    }

    let ok_view: SandboxView = view_of(&json!({
        "wt0_ip": "100.64.12.34",
        "agent_endpoint": "https://100.64.12.34:8443",
    }));
    assert_eq!(
        resolve_agent_wt0_ip(&ok_view).unwrap(),
        Ipv4Addr::new(100, 64, 12, 34)
    );
}

#[test]
fn cmdline_parser_enforces_exact_uniqueness_no_vm_id_fallback_and_verity_pinning() {
    let owner_pk = "aa".repeat(32);
    let nonce = "bb".repeat(32);
    let verity = "cc".repeat(32);

    let good = format!(
        "console=ttyS0 hippius.vm_id=vm-1 hippius.sandbox_owner_pk={owner_pk} \
         hippius.sandbox_nonce={nonce} dm-verity.root={verity}"
    );
    let parsed = verify_measured_cmdline(&good, &owner_pk, std::slice::from_ref(&verity)).unwrap();
    assert_eq!(parsed.vm_id, "vm-1");
    assert_eq!(resolve_vm_id(Some("vm-1"), parsed.vm_id).unwrap(), "vm-1");

    // Missing view.vm_id or mismatched view.vm_id is rejected (no fallback).
    assert!(resolve_vm_id(None, parsed.vm_id).is_err());
    assert!(resolve_vm_id(Some("vm-other"), parsed.vm_id).is_err());

    // Wrong verity root fails when pinning is enabled.
    assert!(verify_measured_cmdline(&good, &owner_pk, &["dd".repeat(32)]).is_err());

    // Missing or duplicate owner_pk / nonce / vm_id all fail.
    for bad in [
        // missing vm_id
        format!("hippius.sandbox_owner_pk={owner_pk} hippius.sandbox_nonce={nonce}"),
        // duplicate owner_pk
        format!(
            "hippius.vm_id=vm-1 hippius.sandbox_owner_pk={owner_pk} \
             hippius.sandbox_owner_pk={owner_pk} hippius.sandbox_nonce={nonce}"
        ),
        // duplicate nonce
        format!(
            "hippius.vm_id=vm-1 hippius.sandbox_owner_pk={owner_pk} \
             hippius.sandbox_nonce={nonce} hippius.sandbox_nonce={nonce}"
        ),
        // duplicate vm_id
        format!(
            "hippius.vm_id=vm-1 hippius.vm_id=vm-1 hippius.sandbox_owner_pk={owner_pk} \
             hippius.sandbox_nonce={nonce}"
        ),
    ] {
        assert!(
            verify_measured_cmdline(&bad, &owner_pk, &[]).is_err(),
            "{bad}"
        );
    }
}

fn spawn_mock_mtls_agent(
    server_cfg: Arc<ServerConfig>,
    requests: usize,
) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for _ in 0..requests {
            let (sock, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, sock);
            let mut req_buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            let mut expected_total = None;
            loop {
                let n = tls.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = std::str::from_utf8(&req_buf[..pos]).unwrap();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|want| req_buf.len() >= want) {
                    break;
                }
            }
            let first_line = std::str::from_utf8(&req_buf)
                .unwrap()
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            let resp = if first_line.starts_with("POST /v1/exec HTTP/1.1") {
                let l1 = format!(
                    "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                    Base64::encode_string(b"hello ")
                );
                let l2 = format!(
                    "{{\"type\":\"stderr\",\"data_b64\":\"{}\"}}\n",
                    Base64::encode_string(b"warn\n")
                );
                let l3 =
                    "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":12}\n";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{l1}\r\n{:x}\r\n{l2}\r\n{:x}\r\n{l3}\r\n0\r\n\r\n",
                    l1.len(),
                    l2.len(),
                    l3.len()
                )
            } else if first_line.starts_with("POST /v1/files/read HTTP/1.1") {
                let body = format!(
                    "{{\"content_b64\":\"{}\",\"size\":5}}",
                    Base64::encode_string(b"bytes")
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                let body = r#"{"ok":true,"entries":[]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            tls.write_all(resp.as_bytes()).unwrap();
            tls.flush().unwrap();
        }
    });
    (port, handle)
}

#[test]
fn mtls_direct_agent_client_handles_exec_files_and_secrets_and_rejects_wrong_spki() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let agent_cert = agent.self_signed_client_cert_der();
    let agent_key = agent.pkcs8_private_key_der();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let agent_leaf = inspect_leaf(agent_cert.as_ref(), &algs).unwrap();

    let seen_pk = Arc::new(Mutex::new(None::<Vec<u8>>));
    let client_verifier = Arc::new(CaptureClientEd25519Verifier {
        algs,
        seen_pk: Arc::clone(&seen_pk),
    });
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![agent_cert], agent_key)
            .unwrap(),
    );

    let (port, handle) = spawn_mock_mtls_agent(Arc::clone(&server_cfg), 7);
    let endpoint = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 0, 10),
        test_override: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        ratls_spki_sha256: agent_leaf.spki_sha256,
        product: Product::Genoa,
    };
    let client = SandboxAgentClient::new(endpoint, &owner, Duration::from_secs(5)).unwrap();

    // 1. POST /v1/exec (chunked NDJSON)
    let env = BTreeMap::new();
    let mut streamed_out = Vec::new();
    let mut streamed_err = Vec::new();
    let exec_res = client
        .exec(
            &AgentExecRequest {
                exec_id: Some("exc_1"),
                cmd: "echo",
                args: &["hello".to_owned()],
                cwd: Some("/workspace"),
                env: &env,
                stdin_b64: None,
                timeout_s: Some(10),
            },
            &mut |b| streamed_out.extend_from_slice(b),
            &mut |b| streamed_err.extend_from_slice(b),
        )
        .unwrap();
    assert_eq!(exec_res.exit_code, Some(0));
    assert_eq!(exec_res.duration_ms, Some(12));
    assert_eq!(exec_res.stdout, b"hello ");
    assert_eq!(exec_res.stderr, b"warn\n");
    assert_eq!(streamed_out, b"hello ");
    assert_eq!(streamed_err, b"warn\n");
    assert_eq!(
        seen_pk.lock().unwrap().as_deref(),
        Some(owner.public_key_bytes().as_slice())
    );

    // 2..7: cancel, write, read, list, delete, secrets
    assert_eq!(client.exec_cancel("exc_1").unwrap()["ok"], json!(true));
    let wr = client
        .file_write(&AgentFileWriteRequest {
            path: "/workspace/a.txt",
            content_b64: &Base64::encode_string(b"bytes"),
            mode: Some("0644"),
            append: false,
        })
        .unwrap();
    assert_eq!(wr["ok"], json!(true));
    assert_eq!(
        client.file_read("/workspace/a.txt", None).unwrap(),
        b"bytes"
    );
    assert_eq!(
        client.file_list("/workspace").unwrap()["entries"],
        json!([])
    );
    assert_eq!(
        client.file_delete("/workspace/a.txt").unwrap()["ok"],
        json!(true)
    );
    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_owned(), "shh".to_owned());
    assert_eq!(client.push_secrets(&secrets).unwrap()["ok"], json!(true));
    handle.join().unwrap();
}

#[test]
fn mtls_direct_agent_client_rejects_wrong_spki_pin() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let agent_cert = agent.self_signed_client_cert_der();
    let agent_key = agent.pkcs8_private_key_der();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let client_verifier = Arc::new(CaptureClientEd25519Verifier {
        algs,
        seen_pk: Arc::new(Mutex::new(None)),
    });
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![agent_cert], agent_key)
            .unwrap(),
    );

    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let bad_handle = std::thread::spawn(move || {
        if let Ok((sock, _)) = bad_listener.accept() {
            let conn = ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, sock);
            let mut b = [0_u8; 64];
            drop(tls.read(&mut b));
        }
    });
    let wrong_pin = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 0, 10),
        test_override: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bad_port)),
        ratls_spki_sha256: [0x99_u8; 32],
        product: Product::Genoa,
    };
    let bad_client = SandboxAgentClient::new(wrong_pin, &owner, Duration::from_secs(5)).unwrap();
    let err = bad_client.file_list("/workspace").unwrap_err();
    assert_eq!(err.code(), crate::Code::Validation);
    assert!(
        err.message().contains("ratls_spki_sha256"),
        "{}",
        err.message()
    );
    bad_handle.join().unwrap();
}
