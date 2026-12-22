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
    // A dry run neither generates nor writes a key: with no file, there is no key to name.
    let expected_path = default_owner_key_path(Some(home.clone())).unwrap();
    assert!(
        SandboxOwnerKey::load_if_present(None, Some(home.clone()))
            .unwrap()
            .is_none()
    );
    assert!(!expected_path.exists());
    assert!(!expected_path.parent().unwrap().exists());

    // A missing default key file names `--owner-key-file` and never `--yes`.
    let missing = SandboxOwnerKey::load_existing(None, Some(home.clone())).unwrap_err();
    assert_eq!(missing.code(), crate::Code::Usage);
    let hint = missing.hint().unwrap();
    assert!(hint.contains("--owner-key-file <path>"));
    assert!(!hint.contains("--yes"));

    // Real launch persists with 0600 and subsequent loads return the same key.
    let created = SandboxOwnerKey::load_or_create_for_launch(None, Some(home.clone())).unwrap();
    let present = SandboxOwnerKey::load_if_present(None, Some(home.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(present.public_key_hex(), created.public_key_hex());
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
    let algs = crate::tls::provider().signature_verification_algorithms;
    let leaf = inspect_leaf(cert_der.as_ref(), &algs).unwrap();
    assert_eq!(leaf.spki_sha256.len(), 32);

    drop(std::fs::remove_dir_all(&home));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single synthetic AMD SEV-SNP chain exercising full attestation and tamper cases"
)]
fn local_attestation_verifies_full_amd_chain_and_rejects_tampering() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let agent_cert = agent.self_signed_client_cert_der();
    let algs = crate::tls::provider().signature_verification_algorithms;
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

    // When attestation.attest_nonce is present, REPORT_DATA binds attest_nonce (distinct from
    // hippius.sandbox_nonce in measured_cmdline), while malformed attest_nonce is rejected.
    let attest_nonce = [0x66_u8; 32];
    let rd_with_attest_nonce = compute_sandbox_report_data(
        vm_id,
        &agent.public_key_bytes(),
        &agent_leaf.spki_sha256,
        &kem_pk,
        &attest_nonce,
    )
    .unwrap();
    let report_with_attest_nonce = amd.sign_report(measurement, rd_with_attest_nonce, 0x30000, 0);
    let mut with_attest_nonce = valid_doc.clone();
    with_attest_nonce["attestation"]["attest_nonce"] = json!(hex(&attest_nonce));
    with_attest_nonce["attestation"]["snp_report_b64"] =
        json!(Base64::encode_string(&report_with_attest_nonce));
    assert!(
        verify_sandbox_attestation(
            &view_of(&with_attest_nonce),
            &owner.public_key_hex(),
            &amd.roots,
        )
        .is_ok()
    );
    let mut bad_attest_nonce = with_attest_nonce;
    bad_attest_nonce["attestation"]["attest_nonce"] = json!("not-hex");
    assert!(
        verify_sandbox_attestation(
            &view_of(&bad_attest_nonce),
            &owner.public_key_hex(),
            &amd.roots,
        )
        .is_err()
    );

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
    let provider = Arc::new(crate::tls::provider());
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
    let client = SandboxAgentClient::new(endpoint, &owner, Duration::from_secs(5));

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
                max_output_bytes: None,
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
    let provider = Arc::new(crate::tls::provider());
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
    let bad_client = SandboxAgentClient::new(wrong_pin, &owner, Duration::from_secs(5));
    let err = bad_client.file_list("/workspace").unwrap_err();
    assert_eq!(err.code(), crate::Code::Validation);
    assert!(
        err.message().contains("ratls_spki_sha256"),
        "{}",
        err.message()
    );
    bad_handle.join().unwrap();
}

#[test]
fn owner_key_and_endpoint_and_policy_error_paths_are_covered() {
    assert_eq!(
        default_owner_key_path(None).unwrap_err().code(),
        crate::Code::Usage
    );
    assert_eq!(
        default_owner_key_path(Some(PathBuf::new()))
            .unwrap_err()
            .code(),
        crate::Code::Usage
    );

    assert_eq!(
        SandboxOwnerKey::parse_bytes(b"not-a-valid-ed25519-key\n", "--owner-key-file")
            .unwrap_err()
            .code(),
        crate::Code::Usage
    );
    let home = temp_home("badkey");
    let key_path = default_owner_key_path(Some(home.clone())).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    std::fs::write(&key_path, b"not-a-valid-ed25519-key\n").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        SandboxOwnerKey::load_existing(None, Some(home.clone()))
            .unwrap_err()
            .code(),
        crate::Code::Usage
    );
    drop(std::fs::remove_dir_all(&home));

    let ep = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 1, 2),
        test_override: None,
        ratls_spki_sha256: [0x11_u8; 32],
        product: Product::Genoa,
    };
    assert_eq!(
        ep.connect_addr().unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)), 8443)
    );
    assert_eq!(ep.host_header(), "100.64.1.2");
    let ep_override = ep.with_test_override(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999));
    assert_eq!(ep_override.host_header(), "127.0.0.1");

    let bad_ep = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::LOCALHOST,
        test_override: None,
        ratls_spki_sha256: [0x11_u8; 32],
        product: Product::Genoa,
    };
    assert_eq!(
        bad_ep.connect_addr().unwrap_err().code(),
        crate::Code::Validation
    );

    let two_roots = format!(" {}, {} ", "aa".repeat(32), "bb".repeat(32));
    let ok_pol =
        SandboxAttestationPolicy::parse_allowed_verity_roots(OsStr::new(&two_roots)).unwrap();
    assert_eq!(ok_pol.allowed_verity_roots.len(), 2);
}

#[test]
fn a_set_verity_roots_variable_that_names_no_readable_root_is_usage() {
    let not_utf8 = std::os::unix::ffi::OsStrExt::from_bytes(b"\xff".as_slice());
    let one_bad = format!("{},nope", "aa".repeat(32));
    for raw in [
        OsStr::new(""),
        OsStr::new(" , "),
        OsStr::new("not-hex"),
        OsStr::new(&one_bad),
        not_utf8,
    ] {
        let error = SandboxAttestationPolicy::parse_allowed_verity_roots(raw).unwrap_err();
        assert_eq!(error.code(), crate::Code::Usage, "{raw:?}");
        assert!(error.message().contains(VERITY_ROOTS_VARIABLE));
    }
}

/// A body with neither `Content-Length` nor chunked framing ends with the connection. One that
/// ends with no TLS `close_notify` is taken only when its own content shows that it is whole.
#[test]
fn an_unframed_agent_body_needs_a_clean_close_or_a_content_that_ends_by_itself() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let (server_cfg, spki) = mock_tls_server_cfg(&agent);
    let head = |status: &str, kind: &str| {
        format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nConnection: close\r\n\r\n")
    };
    let raw = head("200 OK", "application/octet-stream");
    let json_head = head("200 OK", "application/json");
    let cut = |text: String| vec![text.into_bytes(), b"__NO_CLOSE_NOTIFY__".to_vec()];
    let replies = vec![
        // file_read: raw bytes after a clean close, and without one, JSON text included.
        vec![format!("{raw}whole").into_bytes()],
        cut(format!("{raw}who")),
        cut(format!("{raw}{{\"a\":1}}")),
        // file_list: a whole JSON object, half of one, and nothing at all.
        cut(format!("{json_head}{{\"ok\":true}}")),
        cut(format!("{json_head}{{\"ok\":")),
        cut(json_head),
        // A 204 has no body, and an error is told by its status.
        cut("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_owned()),
        cut(format!("{}gone", head("404 Not Found", "text/plain"))),
        // exec: the `done` event ends the output.
        cut(format!(
            "{}{{\"type\":\"done\",\"exit_code\":0}}\n",
            head("200 OK", "application/x-ndjson")
        )),
    ];
    let (port, handle) = spawn_scripted_mtls_server(server_cfg, replies);
    let ep = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 0, 10),
        test_override: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        ratls_spki_sha256: spki,
        product: Product::Genoa,
    };
    let client = SandboxAgentClient::new(ep, &owner, Duration::from_secs(5));

    assert_eq!(client.file_read("/workspace/a", None).unwrap(), b"whole");
    for _ in 0..2 {
        let error = client.file_read("/workspace/a", None).unwrap_err();
        assert_eq!(error.code(), crate::Code::Unavailable);
        assert!(error.message().contains("ended without a close"));
    }
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));
    for _ in 0..2 {
        assert_eq!(
            client.file_list("/workspace").unwrap_err().code(),
            crate::Code::Unavailable
        );
    }
    assert_eq!(
        client.file_delete("/workspace/a").unwrap()["ok"],
        json!(true)
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::NotFound
    );
    let env = BTreeMap::new();
    let request = AgentExecRequest {
        exec_id: None,
        cmd: "true",
        args: &[],
        cwd: None,
        env: &env,
        stdin_b64: None,
        timeout_s: None,
        max_output_bytes: None,
    };
    let done = client.exec(&request, &mut |_| {}, &mut |_| {}).unwrap();
    assert_eq!(done.exit_code, Some(0));
    handle.join().unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single table-driven negative test sharing one synthetic AMD SEV-SNP chain"
)]
fn attestation_and_cmdline_and_verifier_edge_cases_are_rejected() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let agent_cert = agent.self_signed_client_cert_der();
    let algs = crate::tls::provider().signature_verification_algorithms;
    let agent_leaf = inspect_leaf(agent_cert.as_ref(), &algs).unwrap();

    let amd = SyntheticAmd::new(Product::Genoa);
    let vm_id = "vm-edge-1";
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
        "hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
        owner.public_key_hex(),
        hex(&server_nonce)
    );
    let base_doc = json!({
        "sandbox_id": "sbx_edge",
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
            "secrets_kem_pk_b64": Base64::encode_string(&kem_pk),
            "snp_report_b64": Base64::encode_string(&report),
            "vcek_cert_b64": Base64::encode_string(&amd.vcek_der),
            "measured_cmdline": cmdline,
        }
    });
    let pk = owner.public_key_hex();

    // Non-ready status (and None status).
    for status in [json!("booting"), Value::Null] {
        let mut d = base_doc.clone();
        d["status"] = status;
        assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());
    }

    // resolve_agent_wt0_ip fallback/error branches.
    assert_eq!(
        resolve_agent_wt0_ip(&view_of(
            &json!({"agent_endpoint": "https://100.64.0.9:8443"})
        ))
        .unwrap(),
        Ipv4Addr::new(100, 64, 0, 9)
    );
    assert_eq!(
        resolve_agent_wt0_ip(&view_of(&json!({"wt0_ip": "100.64.0.9"}))).unwrap(),
        Ipv4Addr::new(100, 64, 0, 9)
    );
    assert!(
        resolve_agent_wt0_ip(&view_of(
            &json!({"agent_endpoint": "http://100.64.0.9:8443"})
        ))
        .is_err()
    );
    assert!(resolve_agent_wt0_ip(&view_of(&json!({}))).is_err());

    // att.verified != true
    let mut d = base_doc.clone();
    d["attestation"]["verified"] = json!(false);
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // invalid ratls_spki_sha256 hex
    let mut d = base_doc.clone();
    d["attestation"]["ratls_spki_sha256"] = json!("not-hex");
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // decode_hex48_lower failure
    assert!(decode_hex48_lower("short").is_none());
    assert!(decode_hex48_lower(&"ZZ".repeat(48)).is_none());

    // vmpl != 0
    let vmpl1 = amd.sign_report(measurement, rd, 0x30000, 1);
    let mut d = base_doc.clone();
    d["attestation"]["snp_report_b64"] = json!(Base64::encode_string(&vmpl1));
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // migrate_ma policy bit set
    let mig = amd.sign_report(measurement, rd, 0x30000 | POLICY_MIGRATE_MA_BIT, 0);
    let mut d = base_doc.clone();
    d["attestation"]["snp_report_b64"] = json!(Base64::encode_string(&mig));
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // measurement mismatch between report and attestation.measurement
    let mut d = base_doc.clone();
    d["attestation"]["measurement"] = json!("00".repeat(48));
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // REPORT_DATA mismatch (ratls_cert_b64 is absent in base_doc, so we reach REPORT_DATA check)
    let mut d = base_doc.clone();
    d["attestation"]["ratls_spki_sha256"] = json!("ff".repeat(32));
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // product mismatch
    let mut d = base_doc.clone();
    d["attestation"]["product"] = json!("Milan");
    assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());

    // Missing / malformed attestation fields (covers every ok_or_else / map_err closure)
    assert!(
        compute_sandbox_report_data(
            "",
            &agent.public_key_bytes(),
            &agent_leaf.spki_sha256,
            &kem_pk,
            &server_nonce
        )
        .is_err()
    );
    for mutate in [
        Box::new(|d: &mut Value| {
            d["attestation"] = Value::Null;
        }) as Box<dyn Fn(&mut Value)>,
        Box::new(|d: &mut Value| {
            d["attestation"]["ratls_spki_sha256"] = Value::Null;
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["agent_ed25519_pk"] = Value::Null;
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["agent_ed25519_pk"] = json!("not-hex");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["ratls_cert_b64"] = json!("!!!");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["ratls_cert_b64"] = json!(Base64::encode_string(b"not-der"));
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["measured_cmdline"] = json!("");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["secrets_kem_pk_b64"] = json!("");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["secrets_kem_pk_b64"] = json!("!!!");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["secrets_kem_pk_b64"] = json!(Base64::encode_string(b"short"));
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["snp_report_b64"] = json!("");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["snp_report_b64"] = json!("!!!");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["snp_report_b64"] = json!(Base64::encode_string(b"short"));
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["vcek_cert_b64"] = json!("");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["vcek_cert_b64"] = json!("!!!");
        }),
        Box::new(|d: &mut Value| {
            d["attestation"]["measurement"] = json!("bad");
        }),
    ] {
        let mut d = base_doc.clone();
        mutate(&mut d);
        assert!(verify_sandbox_attestation(&view_of(&d), &pk, &amd.roots).is_err());
    }
    let bad_policy = SandboxAttestationPolicy {
        expected_measurement_hex: Some("bad".to_owned()),
        allowed_verity_roots: Vec::new(),
    };
    assert!(
        verify_sandbox_attestation_with_policy(&view_of(&base_doc), &pk, &amd.roots, &bad_policy)
            .is_err()
    );

    // Cmdline edge cases
    let owner_hex = "aa".repeat(32);
    let nonce_hex = "bb".repeat(32);
    let verity_hex = "cc".repeat(32);
    for bad_cmd in [
        format!(
            "hippius.vm_id=v1 hippius.sandbox_owner_pk={} hippius.sandbox_nonce={nonce_hex}",
            "11".repeat(32)
        ),
        format!("hippius.vm_id=v1 hippius.sandbox_owner_pk={owner_hex} hippius.sandbox_nonce=bad"),
        format!(
            "hippius.vm_id= hippius.sandbox_owner_pk={owner_hex} hippius.sandbox_nonce={nonce_hex}"
        ),
        format!(
            "hippius.vm_id=v1 hippius.sandbox_owner_pk={owner_hex} hippius.sandbox_nonce={nonce_hex} dm-verity.root=bad"
        ),
        format!(
            "hippius.vm_id=v1 hippius.sandbox_owner_pk={owner_hex} hippius.sandbox_nonce={nonce_hex} dm-verity.root={verity_hex} dm-verity.root={verity_hex}"
        ),
        format!("hippius.vm_id=v1 hippius.sandbox_nonce={nonce_hex}"),
        format!("hippius.vm_id=v1 hippius.sandbox_owner_pk={owner_hex}"),
    ] {
        assert!(
            verify_measured_cmdline(&bad_cmd, &owner_hex, &[]).is_err(),
            "{bad_cmd}"
        );
    }
    // Missing dm-verity.root when allowed_verity_roots is non-empty
    let no_verity = format!(
        "hippius.vm_id=v1 hippius.sandbox_owner_pk={owner_hex} hippius.sandbox_nonce={nonce_hex}"
    );
    assert!(verify_measured_cmdline(&no_verity, &owner_hex, &[verity_hex]).is_err());

    // PinnedRaTlsVerifier direct error checks + in-memory TLS 1.2 rejection
    let verifier = PinnedRaTlsVerifier {
        algs,
        expected_spki_sha256: agent_leaf.spki_sha256,
    };
    let sni = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    assert!(
        verifier
            .verify_server_cert(
                &agent_cert,
                std::slice::from_ref(&agent_cert),
                &sni,
                &[],
                UnixTime::now()
            )
            .is_err()
    );
    assert!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(b"not-a-cert".to_vec()),
                &[],
                &sni,
                &[],
                UnixTime::now()
            )
            .is_err()
    );
    assert!(parse_leaf_spki(b"not-a-cert").is_err());
    let zero_tcb = crate::app_verify::amd::TcbJson {
        fmc: None,
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 0,
    };
    let low_tcbs = ReportTcbs {
        reported: zero_tcb,
        launch: zero_tcb,
        current: zero_tcb,
        committed: zero_tcb,
        signing_key: zero_tcb,
    };
    assert!(check_sandbox_tcb(&low_tcbs, Product::Genoa).is_err());
    let prov12 = Arc::new(crate::tls::provider());
    let scfg12 = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&prov12))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![agent_cert], agent.pkcs8_private_key_der())
            .unwrap(),
    );
    let ccfg12 = Arc::new(
        ClientConfig::builder_with_provider(prov12)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    );
    let mut cli12 = ClientConnection::new(ccfg12, sni).unwrap();
    let mut srv12 = ServerConnection::new(scfg12).unwrap();
    let mut wire = Vec::new();
    cli12.write_tls(&mut wire).unwrap();
    srv12.read_tls(&mut wire.as_slice()).unwrap();
    srv12.process_new_packets().unwrap();
    wire.clear();
    while srv12.wants_write() {
        srv12.write_tls(&mut wire).unwrap();
    }
    cli12.read_tls(&mut wire.as_slice()).unwrap();
    assert!(cli12.process_new_packets().is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single table-driven negative test sharing one synthetic AMD SEV-SNP chain"
)]
fn client_helpers_ndjson_and_http_error_mapping_cover_every_branch() {
    // Handshake, host header, remaining, io error mappers
    assert!(check_tls_handshake(Some(ProtocolVersion::TLSv1_3), Some(HandshakeKind::Full)).is_ok());
    assert!(
        check_tls_handshake(Some(ProtocolVersion::TLSv1_2), Some(HandshakeKind::Full)).is_err()
    );
    assert!(
        check_tls_handshake(Some(ProtocolVersion::TLSv1_3), Some(HandshakeKind::Resumed)).is_err()
    );

    assert_eq!(format_host_header("100.64.0.1"), "100.64.0.1");
    assert_eq!(format_host_header("::1"), "[::1]");

    let past = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    assert_eq!(remaining(past).unwrap_err().code(), crate::Code::Timeout);

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
    assert_eq!(
        map_tls_io_err(&io::Error::new(io::ErrorKind::TimedOut, "t"), addr).code(),
        crate::Code::Timeout
    );
    assert_eq!(
        map_tls_io_err(&io::Error::other("reset"), addr).code(),
        crate::Code::Unavailable
    );
    assert_eq!(
        map_stream_io_err(io::Error::new(io::ErrorKind::WouldBlock, "wb")).code(),
        crate::Code::Timeout
    );
    assert_eq!(
        map_stream_io_err(io::Error::other("broken pipe")).code(),
        crate::Code::Unavailable
    );
    assert_eq!(
        os_random_err(getrandom::Error::UNSUPPORTED).code(),
        crate::Code::Internal
    );
    assert_eq!(
        socket_timeout_err(io::Error::other("bad timeout")).code(),
        crate::Code::Unavailable
    );

    // agent_http_error status mapping and body variants
    for (status, expected_code) in [
        (401, crate::Code::Auth),
        (403, crate::Code::Permission),
        (404, crate::Code::NotFound),
        (408, crate::Code::Timeout),
        (504, crate::Code::Unavailable),
        (409, crate::Code::Conflict),
        (412, crate::Code::Conflict),
        (302, crate::Code::Internal),
        (101, crate::Code::Internal),
        (400, crate::Code::Validation),
        (413, crate::Code::Validation),
        (422, crate::Code::Validation),
        (429, crate::Code::RateLimited),
        (425, crate::Code::Unavailable),
        (502, crate::Code::Unavailable),
        (503, crate::Code::Unavailable),
        (500, crate::Code::Internal),
        (501, crate::Code::Internal),
        (418, crate::Code::Validation),
    ] {
        let err = agent_http_error(status, br#"{"error":"boom"}"#);
        assert_eq!(err.code(), expected_code);
        assert_eq!(err.http_status(), Some(status));
        assert!(err.message().contains("boom"));
        assert!(err.details().is_some());
    }
    let detail_err = agent_http_error(404, br#"{"detail":"missing"}"#);
    assert!(detail_err.message().contains("missing"));
    // The guest's text is read from `detail` too.
    let detail_mistake = agent_http_error(500, br#"{"detail":"stat: No such file or directory"}"#);
    assert_eq!(detail_mistake.code(), crate::Code::NotFound);
    let plain_err = agent_http_error(502, b"bad gateway");
    assert!(plain_err.details().is_none());

    // The agent's `500 io_error` for a mistake in the request is classified by its text, and a
    // retry is never suggested.
    for (detail, expected_code, hint_has) in [
        (
            "stat failed: No such file or directory",
            crate::Code::NotFound,
            "hippius sandbox ls",
        ),
        (
            "unlink failed: Directory not empty",
            crate::Code::Validation,
            "rm -r",
        ),
        ("path is a directory", crate::Code::Validation, "tar -czf"),
        (
            "open failed: Is a directory",
            crate::Code::Validation,
            "tar -czf",
        ),
        (
            "open failed: Not a directory",
            crate::Code::Validation,
            "hippius sandbox ls",
        ),
    ] {
        let body = json!({"ok": false, "code": "io_error", "error": detail}).to_string();
        let err = agent_http_error(500, body.as_bytes());
        assert_eq!(err.code(), expected_code, "{detail}");
        assert!(err.hint().unwrap().contains(hint_has), "{detail}");
        assert!(!err.is_retryable());
        assert!(err.message().contains(detail));
    }
    // The same text with another status keeps the status's code.
    let not_found_400 = agent_http_error(400, br#"{"error":"No such file or directory"}"#);
    assert_eq!(not_found_400.code(), crate::Code::Validation);
    assert!(not_found_400.hint().is_none());

    // process_ndjson_line branches
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let mut done = None;
    let mut out_sink = |_b: &[u8]| {};
    let mut err_sink = |_b: &[u8]| {};
    let mut sinks = NdjsonSinks {
        on_stdout: &mut out_sink,
        on_stderr: &mut err_sink,
        max_total_bytes: 4,
    };
    assert!(process_ndjson_line(b"   \r", (&mut out, &mut err_buf), &mut done, &mut sinks).is_ok());
    assert!(process_ndjson_line(b"{bad", (&mut out, &mut err_buf), &mut done, &mut sinks).is_err());
    // Exceeding max_total_bytes on stdout or stderr fails closed before allocating unbounded RAM
    assert!(
        process_ndjson_line(
            br#"{"type":"stdout","data_b64":"aGVsbG8="}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_err()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"stderr","data_b64":"aGVsbG8="}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_err()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"stdout","data_b64":"!!!"}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_err()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"stdout"}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_ok()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"stderr","data_b64":"!!!"}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_err()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"stderr"}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_ok()
    );
    assert!(
        process_ndjson_line(
            br#"{"type":"heartbeat"}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_ok()
    );

    // The agent sends `signal` as a number (`--timeout` kills with 15) or as a name; both are
    // kept as text, and null is no signal.
    for (line, expected) in [
        (
            br#"{"type":"done","exit_code":null,"signal":15,"timed_out":true}"#.as_slice(),
            Some("15"),
        ),
        (
            br#"{"type":"done","signal":"SIGKILL"}"#.as_slice(),
            Some("SIGKILL"),
        ),
        (br#"{"type":"done","signal":null}"#.as_slice(), None),
    ] {
        let mut done = None;
        process_ndjson_line(line, (&mut out, &mut err_buf), &mut done, &mut sinks).unwrap();
        assert_eq!(done.unwrap().signal.as_deref(), expected);
    }
    assert!(
        process_ndjson_line(
            br#"{"type":"done","signal":[15]}"#,
            (&mut out, &mut err_buf),
            &mut done,
            &mut sinks
        )
        .is_err()
    );
}

fn mock_tls_server_cfg(agent: &SandboxOwnerKey) -> (Arc<ServerConfig>, [u8; 32]) {
    let agent_cert = agent.self_signed_client_cert_der();
    let agent_key = agent.pkcs8_private_key_der();
    let provider = Arc::new(crate::tls::provider());
    let algs = provider.signature_verification_algorithms;
    let agent_leaf = inspect_leaf(agent_cert.as_ref(), &algs).unwrap();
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
    (server_cfg, agent_leaf.spki_sha256)
}

fn spawn_scripted_mtls_server(
    server_cfg: Arc<ServerConfig>,
    replies: Vec<Vec<Vec<u8>>>,
) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for chunks in replies {
            let (sock, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, sock);
            // Read request headers and body so TLS handshake + client write completes cleanly.
            let mut req_buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            let mut expected_total: Option<usize> = None;
            while expected_total.is_none_or(|want| req_buf.len() < want) {
                match tls.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&tmp[..n]);
                        if expected_total.is_none()
                            && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = std::str::from_utf8(&req_buf[..pos]).unwrap_or_default();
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
                    }
                }
            }
            let mut skip_close_notify = false;
            for chunk in chunks {
                if chunk.is_empty() {
                    // Empty chunk sentinel: stall briefly so client read times out.
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                if chunk == b"__NO_CLOSE_NOTIFY__" {
                    skip_close_notify = true;
                    continue;
                }
                drop(tls.write_all(&chunk));
                drop(tls.flush());
                std::thread::sleep(Duration::from_millis(15));
            }
            if !skip_close_notify {
                tls.conn.send_close_notify();
                drop(tls.flush());
            }
            drop(tls.sock.shutdown(std::net::Shutdown::Write));
            drop(tls.sock.set_read_timeout(Some(Duration::from_millis(500))));
            let mut drain = [0_u8; 256];
            while matches!(tls.sock.read(&mut drain), Ok(n) if n > 0) {}
        }
    });
    (port, handle)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single table-driven negative test sharing one synthetic AMD SEV-SNP chain"
)]
fn mtls_client_http_framing_and_error_paths_are_covered() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let (server_cfg, spki) = mock_tls_server_cfg(&agent);

    // Connect refused on closed port + Debug + endpoint() + exec_cancel invalid id.
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let closed_ep = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 0, 10),
        test_override: Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            closed_port,
        )),
        ratls_spki_sha256: spki,
        product: Product::Genoa,
    };
    let closed_client = SandboxAgentClient::new(closed_ep.clone(), &owner, Duration::from_secs(2));
    assert!(format!("{closed_client:?}").contains("SandboxAgentClient"));
    assert_eq!(closed_client.endpoint(), &closed_ep);
    assert_eq!(
        closed_client.exec_cancel("bad/id").unwrap_err().code(),
        crate::Code::Usage
    );
    assert_eq!(
        closed_client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Unavailable
    );

    // Scripted replies exercising every HTTP, file_read, post_json, NDJSON, and HttpBodyReader branch.
    let big_headers = format!("HTTP/1.1 200 OK\r\nX-Pad: {}", "a".repeat(22 * 1024));
    let big_chunk_body = format!("{{\"ok\":true,\"pad\":\"{}\"}}", "a".repeat(9000));
    let big_chunk_payload = format!(
        "{:x}\r\n{big_chunk_body}\r\n0\r\n\r\n",
        big_chunk_body.len()
    );
    let oversized_chunk_line = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        "1".repeat(1100)
    );
    let replies: Vec<Vec<Vec<u8>>> = vec![
        // 0: file_read non-2xx
        vec![b"HTTP/1.1 404 Not Found\r\nContent-Length: 19\r\n\r\n{\"error\":\"missing\"}".to_vec()],
        // 1: file_read application/octet-stream
        vec![b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nraw!".to_vec()],
        // 2: file_read invalid JSON
        vec![b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n{{{".to_vec()],
        // 3: file_read missing content_b64
        vec![b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec()],
        // 4: file_read invalid base64
        vec![b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\n\r\n{\"content_b64\":\"!!!\"}".to_vec()],
        // 5: post_json non-2xx
        vec![b"HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\n{\"error\":\"denied\"}".to_vec()],
        // 6: post_json empty body
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()],
        // 7: read_http_head > 16 KiB
        vec![big_headers.into_bytes()],
        // 8: read_http_head EOF before \r\n\r\n
        vec![b"HTTP/1.1 200 OK\r\n".to_vec()],
        // 9: read_http_head malformed status line
        vec![b"GARBAGE\r\n\r\n".to_vec()],
        // 10: read_http_head malformed header
        vec![b"HTTP/1.1 200 OK\r\nBadHeaderNoColon\r\n\r\n".to_vec()],
        // 11: read_ndjson_exec non-2xx
        vec![b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 16\r\n\r\n{\"error\":\"fail\"}".to_vec()],
        // 12: read_ndjson_exec tail without trailing newline
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 29\r\n\r\n{\"type\":\"done\",\"exit_code\":0}".to_vec()],
        // 13: read_ndjson_exec missing done event
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\n\n".to_vec()],
        // 14: fixed Content-Length split across writes (triggers fill_raw)
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n".to_vec(),
            b"{\"ok\":true}".to_vec(),
        ],
        // 15: truncated fixed Content-Length
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"ok\":".to_vec()],
        // 16: close-delimited response with leftover + second write
        vec![
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ok\":".to_vec(),
            b"true}".to_vec(),
        ],
        // 17: chunked headers split from > 8 KiB body (covers both size-line and mid-chunk fill_raw > 0)
        vec![
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            big_chunk_payload.into_bytes(),
        ],
        // 18: truncated chunk body
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc".to_vec()],
        // 19: truncated CRLF after chunk
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na".to_vec()],
        // 20: bad CRLF after chunk
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naXX0\r\n\r\n".to_vec()],
        // 21: oversized chunk size line
        vec![oversized_chunk_line.into_bytes()],
        // 22: chunked EOF before terminator
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()],
        // 23: read_http_response exceeding limit (direct call)
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789".to_vec()],
        // 24: read_ndjson_exec_with_limit oversized line (direct call)
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n0123456789012345678901234567890123456789".to_vec()],
        // 25: HttpBodyReader read_chunk after EOF (direct call)
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec()],
        // 26: stalled body read triggers fill_raw Err(TimedOut)
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n".to_vec(),
            Vec::new(),
        ],
        // 27: post_json invalid JSON
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{{{".to_vec()],
        // 28: read_http_head non-UTF-8 headers
        vec![b"HTTP/1.1 200 OK\r\nX-Bad: \xff\r\n\r\n".to_vec()],
        // 29: read_http_head invalid Content-Length
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".to_vec()],
        // 30: read_chunked non-UTF-8 chunk size line
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\xff\r\n".to_vec()],
        // 31: read_chunked invalid hex chunk size
        vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n".to_vec()],
        // 32: close-delimited response closed without TLS close_notify whose JSON object is whole
        vec![
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec(),
            b"__NO_CLOSE_NOTIFY__".to_vec(),
        ],
    ];

    let (port, handle) = spawn_scripted_mtls_server(server_cfg, replies);
    let ep = VerifiedSandboxEndpoint {
        wt0_ip: Ipv4Addr::new(100, 64, 0, 10),
        test_override: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        ratls_spki_sha256: spki,
        product: Product::Genoa,
    };
    let client = SandboxAgentClient::new(ep, &owner, Duration::from_secs(5));

    // 0..4: file_read
    assert_eq!(
        client.file_read("/workspace/a", None).unwrap_err().code(),
        crate::Code::NotFound
    );
    assert_eq!(client.file_read("/workspace/a", None).unwrap(), b"raw!");
    assert_eq!(
        client.file_read("/workspace/a", None).unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_read("/workspace/a", None).unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_read("/workspace/a", None).unwrap_err().code(),
        crate::Code::Internal
    );

    // 5..10: post_json + read_http_head errors
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Permission
    );
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Unavailable
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );

    // 11..13: exec NDJSON paths
    let empty_env = BTreeMap::new();
    let exec_req = AgentExecRequest {
        exec_id: None,
        cmd: "true",
        args: &[],
        cwd: None,
        env: &empty_env,
        stdin_b64: None,
        timeout_s: Some(5),
        max_output_bytes: Some(16 * 1024 * 1024),
    };
    assert_eq!(
        client
            .exec(&exec_req, &mut |_| {}, &mut |_| {})
            .unwrap_err()
            .code(),
        crate::Code::Internal
    );
    let tail_res = client.exec(&exec_req, &mut |_| {}, &mut |_| {}).unwrap();
    assert_eq!(tail_res.exit_code, Some(0));
    assert_eq!(
        client
            .exec(&exec_req, &mut |_| {}, &mut |_| {})
            .unwrap_err()
            .code(),
        crate::Code::Unavailable
    );

    // 14..22: HttpBodyReader framing & error paths
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Unavailable
    );
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Unavailable
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Internal
    );
    assert_eq!(
        client.file_list("/workspace").unwrap_err().code(),
        crate::Code::Unavailable
    );

    // 23: read_http_response exceeding limit
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut s23 = client.connect_mtls(deadline).unwrap();
    write_http_post(
        &mut s23,
        ("127.0.0.1", "/v1/files/list", "application/json"),
        b"{}",
        deadline,
    )
    .unwrap();
    assert_eq!(
        read_http_response(&mut s23, deadline, 8)
            .err()
            .unwrap()
            .code(),
        crate::Code::Internal
    );

    // 24: read_ndjson_exec_with_limit oversized line
    let mut s24 = client.connect_mtls(deadline).unwrap();
    write_http_post(
        &mut s24,
        ("127.0.0.1", "/v1/exec", "application/x-ndjson"),
        b"{}",
        deadline,
    )
    .unwrap();
    assert_eq!(
        read_ndjson_exec_with_limit(&mut s24, deadline, (16, 1024), &mut |_| {}, &mut |_| {})
            .unwrap_err()
            .code(),
        crate::Code::Internal
    );

    // 25: HttpBodyReader read_chunk after EOF
    let mut s25 = client.connect_mtls(deadline).unwrap();
    write_http_post(
        &mut s25,
        ("127.0.0.1", "/v1/files/list", "application/json"),
        b"{}",
        deadline,
    )
    .unwrap();
    let head25 = read_http_head(&mut s25, deadline).unwrap();
    let mut reader = HttpBodyReader::new(
        &mut s25,
        deadline,
        head25.chunked,
        head25.content_length,
        head25.leftover,
    );
    let mut tmp = [0_u8; 16];
    assert_eq!(reader.read_chunk(&mut tmp).unwrap(), 2);
    assert_eq!(reader.read_chunk(&mut tmp).unwrap(), 0);
    assert_eq!(reader.read_chunk(&mut tmp).unwrap(), 0);

    // 26: stalled body read triggers fill_raw Err(TimedOut) deterministically after headers arrive
    let mut s26 = client.connect_mtls(deadline).unwrap();
    write_http_post(
        &mut s26,
        ("127.0.0.1", "/v1/files/list", "application/json"),
        b"{}",
        deadline,
    )
    .unwrap();
    let head26 = read_http_head(&mut s26, deadline).unwrap();
    let mut reader26 = HttpBodyReader::new(
        &mut s26,
        Instant::now() + Duration::from_millis(25),
        head26.chunked,
        head26.content_length,
        head26.leftover,
    );
    assert_eq!(
        reader26.read_chunk(&mut tmp).unwrap_err().code(),
        crate::Code::Timeout
    );

    // 27..31: post_json invalid JSON, non-UTF8/bad headers, non-UTF8/bad chunk size
    for _ in 27..=31 {
        assert_eq!(
            client.file_list("/workspace").unwrap_err().code(),
            crate::Code::Internal
        );
    }

    // 32: close-delimited TCP EOF without TLS close_notify after a whole JSON object
    assert_eq!(client.file_list("/workspace").unwrap()["ok"], json!(true));

    handle.join().unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end SEV-SNP attestation + WS L4 tunnel + RA-TLS mTLS + SPKI pin rejection test"
)]
fn tunneled_mtls_agent_client_verifies_snp_without_wt0_ip_and_streams_over_ws_l4() {
    let owner = SandboxOwnerKey::generate().unwrap();
    let agent = SandboxOwnerKey::generate().unwrap();
    let (agent_addr, agent_spki, agent_handle) = super::test_support::spawn_mock_agent(
        &agent,
        3,
        |first_line, _body| {
            if first_line.starts_with("POST /v1/exec HTTP/1.1") {
                let l1 = format!(
                    "{{\"type\":\"stdout\",\"data_b64\":\"{}\"}}\n",
                    Base64::encode_string(b"tunneled-ok\n")
                );
                let l2 =
                    "{\"type\":\"done\",\"exit_code\":0,\"timed_out\":false,\"duration_ms\":4}\n";
                let payload = format!("{l1}{l2}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
            } else {
                let body = r#"{"ok":true,"entries":[{"name":"ws.txt","size":2}]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            }
        },
    );
    let (ws_port, ws_handle) =
        super::test_support::spawn_mock_ws_tunnel_bridge(agent_addr, "tkt_unit_", 3);

    let amd = SyntheticAmd::new(Product::Genoa);
    let vm_id = "vm-sbx-tunnel-1";
    let kem_pk = [0x44_u8; 32];
    let server_nonce = [0x55_u8; 32];
    let measurement = [0xab_u8; 48];
    let rd = compute_sandbox_report_data(
        vm_id,
        &agent.public_key_bytes(),
        &agent_spki,
        &kem_pk,
        &server_nonce,
    )
    .unwrap();
    let report = amd.sign_report(measurement, rd, 0x30000, 0);
    let cmdline = format!(
        "console=ttyS0 hippius.vm_id={vm_id} hippius.sandbox_owner_pk={} hippius.sandbox_nonce={}",
        owner.public_key_hex(),
        hex(&server_nonce)
    );

    // No `wt0_ip` or `agent_endpoint` on the document: direct mode rejects, tunnel mode succeeds!
    let tunnel_only_doc = json!({
        "sandbox_id": "sbx_tunnel_1",
        "vm_id": vm_id,
        "status": "ready",
        "owner_ed25519_pk": owner.public_key_hex(),
        "attestation": {
            "verified": true,
            "product": "Genoa",
            "measurement": hex(&measurement),
            "agent_ed25519_pk": agent.public_key_hex(),
            "ratls_spki_sha256": hex(&agent_spki),
            "secrets_kem_pk_b64": Base64::encode_string(&kem_pk),
            "snp_report_b64": Base64::encode_string(&report),
            "vcek_cert_b64": Base64::encode_string(&amd.vcek_der),
            "measured_cmdline": cmdline,
        }
    });
    let view: SandboxView = view_of(&tunnel_only_doc);
    assert!(verify_sandbox_attestation(&view, &owner.public_key_hex(), &amd.roots).is_err());
    let endpoint =
        verify_sandbox_tunnel_attestation(&view, &owner.public_key_hex(), &amd.roots).unwrap();
    assert!(endpoint.wt0_ip().is_unspecified());
    assert_eq!(endpoint.host_header(), "127.0.0.1");
    assert!(endpoint.connect_addr().is_err());

    // Malformed `wt0_ip` when present is still rejected in tunnel mode.
    let mut bad_wt0 = tunnel_only_doc;
    bad_wt0["wt0_ip"] = json!("127.0.0.1");
    assert!(
        verify_sandbox_tunnel_attestation(&view_of(&bad_wt0), &owner.public_key_hex(), &amd.roots)
            .is_err()
    );

    let ticket_seq = std::sync::atomic::AtomicUsize::new(0);
    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws/sandboxes/sbx_tunnel_1/tunnel");
    let client = SandboxAgentClient::new_tunnel(
        endpoint.clone(),
        &owner,
        Duration::from_secs(5),
        Box::new(|deadline| {
            let n = ticket_seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            WsByteStream::connect(&ws_url, &format!("tkt_unit_{n}"), deadline)
        }),
    );

    let env = BTreeMap::new();
    let exec_res = client
        .exec(
            &AgentExecRequest {
                exec_id: None,
                cmd: "echo",
                args: &[],
                cwd: None,
                env: &env,
                stdin_b64: None,
                timeout_s: Some(10),
                max_output_bytes: None,
            },
            &mut |_| {},
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(exec_res.stdout, b"tunneled-ok\n");
    assert_eq!(
        client.file_list("/workspace").unwrap()["entries"][0]["name"],
        json!("ws.txt")
    );

    // Wrong SPKI pin is rejected over the WS L4 tunnel identically to direct TCP!
    let wrong_ep = VerifiedSandboxEndpoint {
        ratls_spki_sha256: [0xee_u8; 32],
        ..endpoint
    };
    let bad_client = SandboxAgentClient::new_tunnel(
        wrong_ep,
        &owner,
        Duration::from_secs(5),
        Box::new(|deadline| WsByteStream::connect(&ws_url, "tkt_unit_bad", deadline)),
    );
    let pin_err = bad_client.file_list("/workspace").unwrap_err();
    assert_eq!(pin_err.code(), crate::Code::Validation);
    assert!(pin_err.message().contains("ratls_spki_sha256"));

    ws_handle.join().unwrap();
    agent_handle.join().unwrap();
}

#[test]
fn mtls_config_negotiates_the_hybrid_post_quantum_group() {
    use crate::tls::tests::{PqOnlyServer, client_handshake_group, loopback_name};

    let owner = SandboxOwnerKey::generate().unwrap();
    let server = PqOnlyServer::spawn(1);
    // The pin matches no certificate: the verifier refuses the server after the key exchange.
    let config = build_mtls_config([0; 32], &owner);
    assert_eq!(
        client_handshake_group(config, loopback_name(), &server),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server.next_group(),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    server.join();
}
