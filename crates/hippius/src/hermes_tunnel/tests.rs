use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::app_verify::der::encode_tlv;
use crate::app_verify::ratls::spki_sha256;
use crate::error::Code;
use crate::sandbox::compute_ws_accept;

fn write_unmasked_ws_frame(sock: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let len = payload.len();
    let mut frame = Vec::with_capacity(4 + len);
    frame.push(0x80 | opcode);
    if len <= 125 {
        frame.push(u8::try_from(len).expect("len <= 125"));
    } else {
        let len16 = u16::try_from(len).expect("len <= 64 KiB");
        frame.push(126);
        frame.extend_from_slice(&len16.to_be_bytes());
    }
    frame.extend_from_slice(payload);
    drop(sock.write_all(&frame));
}

fn read_masked_ws_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0_u8; 2];
    sock.read_exact(&mut hdr).ok()?;
    let opcode = hdr[0] & 0x0f;
    let len7 = (hdr[1] & 0x7f) as usize;
    let len = if len7 <= 125 {
        len7
    } else {
        let mut ext = [0_u8; 2];
        sock.read_exact(&mut ext).ok()?;
        u16::from_be_bytes(ext) as usize
    };
    let mut mask = [0_u8; 4];
    sock.read_exact(&mut mask).ok()?;
    let mut payload = vec![0_u8; len];
    sock.read_exact(&mut payload).ok()?;
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
    Some((opcode, payload))
}

fn ws_upgrade_handshake(ws_sock: &mut TcpStream) -> String {
    let mut req_buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let pos = loop {
        if let Some(p) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = ws_sock.read(&mut tmp).expect("read ws upgrade");
        assert!(n > 0, "eof before ws upgrade");
        req_buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&req_buf[..pos]).expect("utf8 ws upgrade");
    let first_line = head.lines().next().unwrap_or_default().to_owned();
    let key = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, v)| v.trim().to_owned())
        })
        .expect("Sec-WebSocket-Key");
    let accept = compute_ws_accept(&key);
    let upgrade = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    ws_sock
        .write_all(upgrade.as_bytes())
        .expect("write ws upgrade");
    first_line
}

#[derive(Clone, Copy)]
struct TestCertSpec<'a> {
    cn: &'a str,
    san_dns: Option<&'a str>,
    not_before_utc: &'a [u8],
    not_after_utc: &'a [u8],
    eku_oid: Option<&'a [u8]>,
}

impl<'a> TestCertSpec<'a> {
    fn valid_for_vm(vm_id: &'a str, san_dns: &'a str) -> Self {
        Self {
            cn: vm_id,
            san_dns: Some(san_dns),
            not_before_utc: b"250101000000Z",
            not_after_utc: b"360101000000Z",
            eku_oid: Some(OID_KP_SERVER_AUTH),
        }
    }
}

struct GeneratedGateTls {
    server_cfg: Arc<ServerConfig>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    spki_sha256: [u8; 32],
    pkcs8_der: Vec<u8>,
}

fn build_cert_extensions(spec: TestCertSpec<'_>) -> Vec<u8> {
    let mut exts = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x13]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x30, &[])),
        ]
        .concat(),
    );
    if let Some(san) = spec.san_dns {
        exts.extend_from_slice(&encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, OID_SUBJECT_ALT_NAME),
                encode_tlv(0x04, &encode_tlv(0x30, &encode_tlv(0x82, san.as_bytes()))),
            ]
            .concat(),
        ));
    }
    if let Some(eku) = spec.eku_oid {
        let eku_seq = encode_tlv(0x30, &encode_tlv(0x06, eku));
        exts.extend_from_slice(&encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, OID_EXT_KEY_USAGE),
                encode_tlv(0x04, &eku_seq),
            ]
            .concat(),
        ));
    }
    encode_tlv(0xa3, &encode_tlv(0x30, &exts))
}

fn build_p256_gate_tls(spec: TestCertSpec<'_>) -> GeneratedGateTls {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();

    let spki_alg = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            encode_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let mut pub_bits = vec![0x00];
    pub_bits.extend_from_slice(kp.public_key().as_ref());
    let spki_der = encode_tlv(0x30, &[spki_alg, encode_tlv(0x03, &pub_bits)].concat());
    let sig_alg = encode_tlv(
        0x30,
        &encode_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let cn_atav = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, OID_COMMON_NAME),
            encode_tlv(0x0c, spec.cn.as_bytes()),
        ]
        .concat(),
    );
    let name = encode_tlv(0x30, &encode_tlv(0x31, &cn_atav));
    let validity = encode_tlv(
        0x30,
        &[
            encode_tlv(0x17, spec.not_before_utc),
            encode_tlv(0x17, spec.not_after_utc),
        ]
        .concat(),
    );
    let tbs = encode_tlv(
        0x30,
        &[
            encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])),
            encode_tlv(0x02, &[0x05]),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki_der.clone(),
            build_cert_extensions(spec),
        ]
        .concat(),
    );
    let sig = kp.sign(&rng, &tbs).unwrap();
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig.as_ref());
    let cert_bytes = encode_tlv(0x30, &[tbs, sig_alg, encode_tlv(0x03, &sig_bits)].concat());
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(&cert_bytes)
    );
    let cert_der = CertificateDer::from(cert_bytes);
    let pkcs8_der = pkcs8.as_ref().to_vec();
    let provider = Arc::new(crate::tls::provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.clone())),
            )
            .unwrap(),
    );
    GeneratedGateTls {
        server_cfg,
        cert_der,
        cert_pem,
        spki_sha256: spki_sha256(&spki_der),
        pkcs8_der,
    }
}

#[test]
fn trust_resolution_always_holds_the_pin_and_validates_pem_and_spki_hex() {
    // A blank certificate leaves the pin alone; a certificate is kept with the pin.
    assert_eq!(
        resolve_hermes_gate_trust(Some("   "), [1; 32]),
        HermesGateTrust::SpkiPin([1; 32])
    );
    assert_eq!(
        resolve_hermes_gate_trust(Some(" pem "), [1; 32]),
        HermesGateTrust::CertPem {
            cert_pem: "pem".to_owned(),
            spki_sha256: [1; 32]
        }
    );

    let valid_hex = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
    let parsed = parse_spki_pin_hex(valid_hex, "--pin-spki-sha256").unwrap();
    assert_eq!(parsed[0], 0x01);
    assert_eq!(parsed[31], 0xef);
    assert!(parse_spki_pin_hex("not-hex", "--pin-spki-sha256").is_err());

    assert!(hermes_gate_server_name("vm-1a2b").is_ok());
    assert!(hermes_gate_server_name("").is_err());
    assert!(hermes_gate_server_name("bad.dot").is_err());
    assert!(hermes_gate_server_name("bad/slash").is_err());

    for bad_pem in [
        "not pem",
        "-----BEGIN CERTIFICATE-----\nAAAA",
        "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n\u{00e9}\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n***\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nextra",
    ] {
        assert!(decode_single_cert_pem(bad_pem).is_err(), "{bad_pem}");
    }
    let bad_der_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    let bad_der_trust = resolve_hermes_gate_trust(Some(bad_der_pem), [0; 32]);
    assert!(build_hermes_tls_client("vm-1a2b", &bad_der_trust).is_err());

    // Malformed DER, subject RDN (non-SET), and ATAV (non-SEQUENCE) fail closed
    assert!(subject_has_cn(b"bad", "vm-1").is_err());
    assert!(subject_has_cn(&encode_tlv(0x30, &encode_tlv(0x04, b"x")), "vm-1").is_err());
    assert!(
        subject_has_cn(
            &encode_tlv(0x30, &encode_tlv(0x31, &encode_tlv(0x04, b"x"))),
            "vm-1"
        )
        .is_err()
    );
}

#[test]
fn gate_pin_file_pins_once_refuses_another_key_and_a_corrupt_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let (pem, spki) = crate::sandbox::test_support::test_hermes_gate_cert("vm-1a2b");
    assert_eq!(hermes_gate_cert_spki_sha256(&pem).unwrap(), spki);
    assert_eq!(
        hermes_gate_cert_spki_sha256("not pem").unwrap_err().code(),
        Code::Validation
    );
    let bad_der_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    assert_eq!(
        hermes_gate_cert_spki_sha256(bad_der_pem)
            .unwrap_err()
            .code(),
        Code::Validation
    );

    let home = std::env::temp_dir().join(format!("hippius-gate-pins-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&home));
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = home.join("config.toml");
    for bad in ["", "../x", "a/b", "a.b"] {
        let err = hermes_gate_pin_path(&config, bad).unwrap_err();
        assert_eq!(err.code(), Code::Validation, "{bad}");
    }
    let path = hermes_gate_pin_path(&config, "vm-1a2b").unwrap();
    assert_eq!(path, home.join("hermes-gate-pins").join("vm-1a2b"));

    assert_eq!(load_hermes_gate_pin(&path).unwrap(), None);
    store_hermes_gate_pin(&path, spki).unwrap();
    assert_eq!(load_hermes_gate_pin(&path).unwrap(), Some(spki));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    store_hermes_gate_pin(&path, spki).unwrap();

    let other = [7_u8; 32];
    let changed = store_hermes_gate_pin(&path, other).unwrap_err();
    assert_eq!(changed.code(), Code::Validation);
    assert!(changed.message().contains(&hex(&spki)), "{changed:?}");
    assert_eq!(load_hermes_gate_pin(&path).unwrap(), Some(spki));

    std::fs::write(&path, "not a pin\n").unwrap();
    assert_eq!(load_hermes_gate_pin(&path).unwrap_err().code(), Code::Usage);
    assert_eq!(
        store_hermes_gate_pin(&path, spki).unwrap_err().code(),
        Code::Usage
    );
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn cert_pem_and_spki_pin_verifiers_enforce_san_cn_validity_eku_spki_and_tls13() {
    let vm_id = "vm-1";
    let san = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    let good = build_p256_gate_tls(TestCertSpec::valid_for_vm(vm_id, &san));

    // RootCertStore path (`CertPem`) succeeds when cert_pem and optional spki pin match
    let trust_pem = resolve_hermes_gate_trust(Some(&good.cert_pem), good.spki_sha256);
    assert!(build_hermes_tls_client(vm_id, &trust_pem).is_ok());

    // Mismatched SPKI pin against `gate_tls_cert_pem` fails closed
    let bad_pin_trust = resolve_hermes_gate_trust(Some(&good.cert_pem), [0xbb; 32]);
    assert!(build_hermes_tls_client(vm_id, &bad_pin_trust).is_err());

    // Wrong vm_id against `gate_tls_cert_pem` fails closed
    assert!(build_hermes_tls_client("vm-other", &trust_pem).is_err());

    // Expired certificate fails closed on both CertPem and SpkiPin
    let expired = build_p256_gate_tls(TestCertSpec {
        not_before_utc: b"200101000000Z",
        not_after_utc: b"210101000000Z",
        ..TestCertSpec::valid_for_vm(vm_id, &san)
    });
    let exp_trust = resolve_hermes_gate_trust(Some(&expired.cert_pem), expired.spki_sha256);
    assert!(build_hermes_tls_client(vm_id, &exp_trust).is_err());

    // Wrong EKU (clientAuth OID `1.3.6.1.5.5.7.3.2` instead of serverAuth) fails closed
    let client_only = build_p256_gate_tls(TestCertSpec {
        eku_oid: Some(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
        ..TestCertSpec::valid_for_vm(vm_id, &san)
    });
    let eku_trust = resolve_hermes_gate_trust(Some(&client_only.cert_pem), client_only.spki_sha256);
    assert!(build_hermes_tls_client(vm_id, &eku_trust).is_err());

    // Missing SAN fails closed
    let no_san = build_p256_gate_tls(TestCertSpec {
        san_dns: None,
        ..TestCertSpec::valid_for_vm(vm_id, &san)
    });
    let no_san_trust = resolve_hermes_gate_trust(Some(&no_san.cert_pem), no_san.spki_sha256);
    assert!(build_hermes_tls_client(vm_id, &no_san_trust).is_err());

    // Pinned-SPKI verifier (`HermesPinnedSpkiVerifier`) direct unit checks:
    let provider = crate::tls::provider();
    let algs = provider.signature_verification_algorithms;
    let sni = hermes_gate_server_name(vm_id).unwrap();
    let spki_ok = HermesPinnedSpkiVerifier::new(algs, good.spki_sha256, vm_id);
    assert!(
        spki_ok
            .verify_server_cert(&good.cert_der, &[], &sni, &[], UnixTime::now())
            .is_ok()
    );
    // Rejects intermediate chain, wrong SPKI, expired leaf, or wrong VM id
    assert!(
        spki_ok
            .verify_server_cert(
                &good.cert_der,
                std::slice::from_ref(&good.cert_der),
                &sni,
                &[],
                UnixTime::now()
            )
            .is_err()
    );
    let spki_wrong = HermesPinnedSpkiVerifier::new(algs, [0xaa; 32], vm_id);
    assert!(
        spki_wrong
            .verify_server_cert(&good.cert_der, &[], &sni, &[], UnixTime::now())
            .is_err()
    );
    let spki_other_vm = HermesPinnedSpkiVerifier::new(algs, good.spki_sha256, "vm-other");
    assert!(
        spki_other_vm
            .verify_server_cert(&good.cert_der, &[], &sni, &[], UnixTime::now())
            .is_err()
    );

    // In-memory TLS 1.2 handshake invokes verify_tls12_signature and fails closed
    let prov12 = Arc::new(crate::tls::provider());
    let scfg12 = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&prov12))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![good.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(good.pkcs8_der)),
            )
            .unwrap(),
    );
    let ccfg12 = Arc::new(
        ClientConfig::builder_with_provider(prov12)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(HermesPinnedSpkiVerifier::new(
                algs,
                good.spki_sha256,
                vm_id,
            )))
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
    let tls12_err = cli12.process_new_packets().unwrap_err();
    assert!(tls12_err.to_string().contains("TLS 1.2 is refused"));
}

fn spawn_mock_hermes_gate_server(
    gate_tls_cfg: Arc<ServerConfig>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let gate_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gate_addr = gate_listener.local_addr().unwrap();
    let gate_thread = std::thread::spawn(move || {
        let (sock, _) = gate_listener.accept().unwrap();
        let conn = ServerConnection::new(gate_tls_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut req_buf = Vec::new();
        let mut tmp = [0_u8; 4096];
        let mut expected_total = None;
        while expected_total.is_none_or(|want| req_buf.len() < want) {
            let n = tls.read(&mut tmp).unwrap();
            assert!(n > 0);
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
        }
        assert!(req_buf.starts_with(b"POST /v1/dashboard HTTP/1.1\r\n"));
        // Pause so the tunnel client emits `{"type":"ping"}` while waiting for response.
        std::thread::sleep(Duration::from_millis(90));
        let large_body = vec![b'H'; 300 * 1024];
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large_body.len()
        );
        tls.write_all(head.as_bytes()).unwrap();
        tls.write_all(&large_body).unwrap();
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        drop(tls.sock.shutdown(Shutdown::Write));
    });
    (gate_addr, gate_thread)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises end-to-end RootCertStore TLS 1.3 pinning, bounded 24-chunk uplink drain, ping keepalive, and zero-ack enforcement together"
)]
fn splice_pins_root_cert_pem_bounds_uplink_drain_emits_ping_and_never_emits_ack_text() {
    let vm_id = "vm-1";
    let san = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    let gate = build_p256_gate_tls(TestCertSpec::valid_for_vm(vm_id, &san));
    let (gate_addr, gate_thread) = spawn_mock_hermes_gate_server(gate.server_cfg);

    let ws_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let ping_count = Arc::new(AtomicUsize::new(0));
    let saw_plaintext = Arc::new(AtomicBool::new(false));
    let ping_count_bg = Arc::clone(&ping_count);
    let saw_plaintext_up = Arc::clone(&saw_plaintext);
    let saw_plaintext_down = Arc::clone(&saw_plaintext);

    let ws_thread = std::thread::spawn(move || {
        let (mut ws_sock, _) = ws_listener.accept().unwrap();
        let first_line = ws_upgrade_handshake(&mut ws_sock);
        assert!(first_line.contains("ticket=tkt_hermes_e2e_1"));
        write_unmasked_ws_frame(&mut ws_sock, OPCODE_TEXT, br#"{"type":"ready"}"#);
        write_unmasked_ws_frame(&mut ws_sock, OPCODE_PING, b"hb");

        let gate_tcp = TcpStream::connect(gate_addr).unwrap();
        let mut gate_write = gate_tcp.try_clone().unwrap();
        let mut ws_write = ws_sock.try_clone().unwrap();

        let up = std::thread::spawn(move || {
            while let Some((opcode, payload)) = read_masked_ws_frame(&mut ws_sock) {
                match opcode {
                    OPCODE_BINARY => {
                        if payload.windows(18).any(|w| w == b"POST /v1/dashboard") {
                            saw_plaintext_up.store(true, Ordering::SeqCst);
                        }
                        if gate_write.write_all(&payload).is_ok() {
                            drop(gate_write.flush());
                        }
                    }
                    OPCODE_TEXT => {
                        assert_eq!(
                            payload, b"{\"type\":\"ping\"}",
                            "unexpected client text frame on agentcore tunnel"
                        );
                        ping_count_bg.fetch_add(1, Ordering::SeqCst);
                    }
                    OPCODE_CLOSE => break,
                    OPCODE_PONG => {}
                    other => panic!("unexpected ws opcode {other}"),
                }
            }
            drop(gate_write.shutdown(Shutdown::Write));
        });

        let mut down_buf = [0_u8; 16 * 1024];
        let mut gate_read = gate_tcp;
        while let Ok(n) = gate_read.read(&mut down_buf) {
            if n == 0 {
                break;
            }
            if down_buf[..n].windows(12).any(|w| w == b"HTTP/1.1 200") {
                saw_plaintext_down.store(true, Ordering::SeqCst);
            }
            write_unmasked_ws_frame(&mut ws_write, OPCODE_BINARY, &down_buf[..n]);
        }
        write_unmasked_ws_frame(&mut ws_write, OPCODE_TEXT, br#"{"type":"closed"}"#);
        drop(ws_write.shutdown(Shutdown::Both));
        up.join().unwrap();
    });

    // Send > 384 KiB (24 x 16 KiB chunks > MAX_UPLINK_CHUNKS_PER_PASS = 16) to exercise bounded
    // uplink draining across multiple pump iterations while also receiving > 300 KiB downlink.
    let upload_body = vec![b'U'; 384 * 1024];
    let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let browser_thread = std::thread::spawn(move || {
        let mut browser = TcpStream::connect(local_addr).unwrap();
        let head = format!(
            "POST /v1/dashboard HTTP/1.1\r\nHost: 127.0.0.1:9119\r\nContent-Length: {}\r\n\r\n",
            upload_body.len()
        );
        browser.write_all(head.as_bytes()).unwrap();
        browser.write_all(&upload_body).unwrap();
        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).unwrap();
        resp
    });

    let (accepted_local, _) = local_listener.accept().unwrap();
    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws/hermes/instances/{vm_id}/tunnel/");
    let api_origin = format!("http://127.0.0.1:{ws_port}");
    let mut ws = WsByteStream::connect_hermes_with_heartbeat(
        &ws_url,
        "tkt_hermes_e2e_1",
        &api_origin,
        Instant::now() + Duration::from_secs(10),
        Duration::from_millis(30),
    )
    .unwrap();
    let trust = resolve_hermes_gate_trust(Some(&gate.cert_pem), gate.spki_sha256);
    let tls_client = build_hermes_tls_client(vm_id, &trust).unwrap();
    let stats = splice_hermes_tls_stream(accepted_local, &mut ws, &tls_client).unwrap();
    assert!(stats.bytes_up >= 384 * 1024);
    assert!(stats.bytes_down >= 300 * 1024);

    let resp = browser_thread.join().unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(resp.ends_with(&vec![b'H'; 1024]));
    assert!(!saw_plaintext.load(Ordering::SeqCst));
    assert!(
        ping_count.load(Ordering::SeqCst) >= 1,
        "expected at least one {{\"type\":\"ping\"}} keepalive frame"
    );

    gate_thread.join().unwrap();
    ws_thread.join().unwrap();
}

#[test]
fn splice_with_spki_only_pin_succeeds_and_propagates_tunnel_control_errors() {
    let vm_id = "vm-1";
    let san = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    let gate = build_p256_gate_tls(TestCertSpec::valid_for_vm(vm_id, &san));
    let gate_tls_cfg = gate.server_cfg;

    let ws_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();
    let gate_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gate_addr = gate_listener.local_addr().unwrap();

    let gate_t = std::thread::spawn(move || {
        let (sock, _) = gate_listener.accept().unwrap();
        let mut conn = ServerConnection::new(gate_tls_cfg).unwrap();
        let mut sock = sock;
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    });

    let ws_t = std::thread::spawn(move || {
        let (mut ws_sock, _) = ws_listener.accept().unwrap();
        let _line = ws_upgrade_handshake(&mut ws_sock);
        write_unmasked_ws_frame(&mut ws_sock, OPCODE_TEXT, br#"{"type":"ready"}"#);

        let gate_tcp = TcpStream::connect(gate_addr).unwrap();
        let mut gate_write = gate_tcp.try_clone().unwrap();
        let mut ws_write = ws_sock.try_clone().unwrap();

        let down = std::thread::spawn(move || {
            let mut buf = [0_u8; 8192];
            let mut gate_read = gate_tcp;
            gate_read
                .set_read_timeout(Some(Duration::from_millis(40)))
                .unwrap();
            while let Ok(n) = gate_read.read(&mut buf) {
                if n == 0 {
                    break;
                }
                write_unmasked_ws_frame(&mut ws_write, OPCODE_BINARY, &buf[..n]);
            }
            write_unmasked_ws_frame(&mut ws_write, OPCODE_PONG, b"");
            write_unmasked_ws_frame(&mut ws_write, OPCODE_TEXT, br#"{"type":"noop"}"#);
            write_unmasked_ws_frame(
                &mut ws_write,
                OPCODE_TEXT,
                br#"{"type":"error","code":"revoked"}"#,
            );
        });

        ws_sock
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        while let Some((op, data)) = read_masked_ws_frame(&mut ws_sock) {
            if op == OPCODE_BINARY {
                drop(gate_write.write_all(&data));
            }
        }
        down.join().unwrap();
    });

    let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let _client_sock = TcpStream::connect(local_addr).unwrap();
    let (accepted_local, _) = local_listener.accept().unwrap();

    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws/hermes/instances/{vm_id}/tunnel/");
    let api_origin = format!("http://127.0.0.1:{ws_port}");
    let mut ws = WsByteStream::connect_hermes_for_api(
        &ws_url,
        "tkt_hermes_err_1",
        &api_origin,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let spki_trust = resolve_hermes_gate_trust(None, gate.spki_sha256);
    let tls_client = build_hermes_tls_client(vm_id, &spki_trust).unwrap();
    let err = splice_hermes_tls_stream_with_timings(
        accepted_local,
        &mut ws,
        &tls_client,
        HermesSpliceTimings {
            poll_slice: Duration::from_millis(5),
            io_timeout: Duration::from_secs(2),
            eof_drain: Duration::from_millis(30),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Auth);

    gate_t.join().unwrap();
    ws_t.join().unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers WS connect failure, TLS handshake mismatch, post-handshake WS PING/CLOSE/EOF/bad-JSON/bad-opcode/corrupt-ciphertext, local EOF drain, and local read/write failures"
)]
fn splice_covers_ws_and_tls_error_paths_eof_drain_and_local_socket_closures() {
    // 1. `connect_hermes_for_api` against an unbound loopback port exercises the `?` error return
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = probe.local_addr().unwrap().port();
    drop(probe);
    assert!(
        WsByteStream::connect_hermes_for_api(
            &format!("ws://127.0.0.1:{dead_port}/ws/hermes/instances/vm-1/tunnel/"),
            "tkt_dead",
            &format!("http://127.0.0.1:{dead_port}"),
            Instant::now() + Duration::from_secs(2),
        )
        .is_err()
    );

    // 2. `read_local_socket_loop` covers Interrupted retry followed by Err
    {
        struct InterruptThenErr(bool);
        impl Read for InterruptThenErr {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                if self.0 {
                    Err(io::Error::other("reset"))
                } else {
                    self.0 = true;
                    Err(io::Error::from(io::ErrorKind::Interrupted))
                }
            }
        }
        let (mock_tx, mock_rx) = sync_channel(2);
        read_local_socket_loop(&mut InterruptThenErr(false), &mock_tx);
        assert!(matches!(mock_rx.try_recv(), Ok(LocalChunk::Err)));
    }
    assert!(matches!(
        classify_local_read(Ok(0), b""),
        Some(LocalChunk::Eof)
    ));
    assert!(matches!(
        &classify_local_read(Ok(2), b"ok!"),
        Some(LocalChunk::Data(v)) if v == b"ok"
    ));

    let vm_id = "vm-1";
    let san = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    let gate = build_p256_gate_tls(TestCertSpec::valid_for_vm(vm_id, &san));
    let other_gate = build_p256_gate_tls(TestCertSpec::valid_for_vm(vm_id, &san));
    let trust = resolve_hermes_gate_trust(Some(&gate.cert_pem), gate.spki_sha256);
    let tls_client = build_hermes_tls_client(vm_id, &trust).unwrap();
    let fast_timings = HermesSpliceTimings {
        poll_slice: Duration::from_millis(5),
        io_timeout: Duration::from_secs(2),
        eof_drain: Duration::from_millis(25),
    };

    // Helper using an in-memory `ServerConnection` over one WS TCP socket (zero inner TCP buffers).
    let run_scenario = |srv_cfg: Arc<ServerConfig>,
                        expect_hs_ok: bool,
                        client_fn: fn(TcpStream),
                        ws_after_hs: fn(&mut TcpStream, &mut ServerConnection)|
     -> Result<HermesSpliceStats> {
        let ws_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_p = ws_l.local_addr().unwrap().port();

        let ws_h = std::thread::spawn(move || {
            let (mut ws_s, _) = ws_l.accept().unwrap();
            drop(ws_upgrade_handshake(&mut ws_s));
            write_unmasked_ws_frame(&mut ws_s, OPCODE_TEXT, br#"{"type":"ready"}"#);
            ws_s.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();

            let mut srv = ServerConnection::new(srv_cfg).unwrap();
            // Flight 1: ClientHello -> ServerHello..Finished
            if let Some((OPCODE_BINARY, ch)) = read_masked_ws_frame(&mut ws_s) {
                srv.read_tls(&mut ch.as_slice()).unwrap();
                if srv.process_new_packets().is_ok() {
                    let mut sh = Vec::new();
                    while srv.wants_write() {
                        srv.write_tls(&mut sh).unwrap();
                    }
                    write_unmasked_ws_frame(&mut ws_s, OPCODE_BINARY, &sh);
                }
            }
            if expect_hs_ok {
                // Flight 2: ClientFinished
                if let Some((OPCODE_BINARY, cf)) = read_masked_ws_frame(&mut ws_s) {
                    srv.read_tls(&mut cf.as_slice()).unwrap();
                    drop(srv.process_new_packets());
                }
                ws_s.set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                ws_after_hs(&mut ws_s, &mut srv);
            } else {
                // Drain alert if sent, then close
                drop(read_masked_ws_frame(&mut ws_s));
                drop(ws_s.shutdown(Shutdown::Both));
            }
        });

        let loc_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let loc_a = loc_l.local_addr().unwrap();
        let c_sock = TcpStream::connect(loc_a).unwrap();
        let (acc_sock, _) = loc_l.accept().unwrap();
        let c_h = std::thread::spawn(move || client_fn(c_sock));

        let mut ws = WsByteStream::connect_hermes_with_heartbeat(
            &format!("ws://127.0.0.1:{ws_p}/ws/hermes/instances/{vm_id}/tunnel/"),
            "tkt_scen",
            &format!("http://127.0.0.1:{ws_p}"),
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(20),
        )
        .unwrap();
        let res =
            splice_hermes_tls_stream_with_timings(acc_sock, &mut ws, &tls_client, fast_timings);
        c_h.join().unwrap();
        ws_h.join().unwrap();
        res
    };

    // 3. Mismatched server certificate fails `complete_tls13_handshake`
    let hs_err = run_scenario(other_gate.server_cfg, false, |_c| {}, |_ws, _srv| {}).unwrap_err();
    assert_eq!(hs_err.code(), Code::Validation);

    // 4. Post-handshake OPCODE_PING -> PONG + local half-close (`LocalChunk::Eof`) + server frame
    // refreshing `local_eof_at` + idle `eof_drain` completion
    let eof_stats = run_scenario(
        Arc::clone(&gate.server_cfg),
        true,
        |mut c| {
            c.write_all(b"hi").unwrap();
            drop(c.shutdown(Shutdown::Write));
            std::thread::sleep(Duration::from_millis(80));
        },
        |ws_s, _srv| {
            std::thread::sleep(Duration::from_millis(15));
            write_unmasked_ws_frame(ws_s, OPCODE_PING, b"p");
            drop(read_masked_ws_frame(ws_s));
            std::thread::sleep(Duration::from_millis(70));
        },
    )
    .unwrap();
    assert_eq!(eof_stats.bytes_up, 2);

    // 5. Server sends OPCODE_CLOSE while local client keeps writing (also exercises `tx.send` break)
    let _close_stats = run_scenario(
        Arc::clone(&gate.server_cfg),
        true,
        |mut c| {
            std::thread::sleep(Duration::from_millis(25));
            for _ in 0..40 {
                if c.write_all(&[b'x'; 16 * 1024]).is_err() {
                    break;
                }
            }
        },
        |ws_s, _srv| {
            write_unmasked_ws_frame(ws_s, OPCODE_CLOSE, &[]);
        },
    )
    .unwrap();

    // 6. Server closes raw TCP socket cleanly (`PollFrame::Eof`), and local TCP RST (`ECONNRESET` -> `LocalChunk::Err` -> `drain_local_uplink` true return)
    let _eof_ws_stats = run_scenario(
        Arc::clone(&gate.server_cfg),
        true,
        |_c| std::thread::sleep(Duration::from_millis(30)),
        |ws_s, _srv| drop(ws_s.shutdown(Shutdown::Both)),
    )
    .unwrap();

    // Closing `c_rst` while unread bytes sit in its recv queue triggers TCP RST (`ECONNRESET`),
    // covering `LocalChunk::Err` inside `pump_bidirectional` (`if drain_local_uplink(...)? { return Ok(stats); }`)
    // AND covering `local_writer.write_all` failure on downlink when `c2` resets with unread bytes!
    let ws_rst_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_rst_p = ws_rst_l.local_addr().unwrap().port();
    let cfg_rst = Arc::clone(&gate.server_cfg);
    let ws_rst_h = std::thread::spawn(move || {
        let (mut ws_s, _) = ws_rst_l.accept().unwrap();
        // Bounds every read below, so a client that never sends CLOSE fails the test, not hangs.
        ws_s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        drop(ws_upgrade_handshake(&mut ws_s));
        write_unmasked_ws_frame(&mut ws_s, OPCODE_TEXT, br#"{"type":"ready"}"#);
        let mut srv = ServerConnection::new(cfg_rst).unwrap();
        if let Some((OPCODE_BINARY, ch)) = read_masked_ws_frame(&mut ws_s) {
            srv.read_tls(&mut ch.as_slice()).unwrap();
            srv.process_new_packets().unwrap();
            let mut sh = Vec::new();
            while srv.wants_write() {
                srv.write_tls(&mut sh).unwrap();
            }
            write_unmasked_ws_frame(&mut ws_s, OPCODE_BINARY, &sh);
        }
        if let Some((OPCODE_BINARY, cf)) = read_masked_ws_frame(&mut ws_s) {
            srv.read_tls(&mut cf.as_slice()).unwrap();
            drop(srv.process_new_packets());
        }
        // Read every client frame until the CLOSE the client sends once its local socket resets
        // (or EOF, bounded by the timeout), instead of sleeping. Dropping this socket with a
        // client frame unread sends a TCP RST, and the client's next WebSocket read then fails
        // with `ECONNRESET` before it reaches the local reset (the race behind issue #219 in the
        // `ws_tunnel` tests). TLS frames are fed to the server, so a `close_notify` (sent when
        // the local socket ends with EOF, not with an error) would show.
        let mut saw_close = false;
        while let Some((opcode, payload)) = read_masked_ws_frame(&mut ws_s) {
            match opcode {
                OPCODE_BINARY => {
                    srv.read_tls(&mut payload.as_slice()).unwrap();
                    drop(srv.process_new_packets());
                }
                OPCODE_CLOSE => {
                    saw_close = true;
                    break;
                }
                _ => {}
            }
        }
        let close_notified = matches!(srv.reader().read(&mut [0_u8; 1]), Ok(0));
        (saw_close, close_notified)
    });
    let loc_rst_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c_rst = TcpStream::connect(loc_rst_l.local_addr().unwrap()).unwrap();
    let (mut acc_rst, _) = loc_rst_l.accept().unwrap();
    acc_rst.write_all(b"unread-triggers-rst").unwrap();
    let rst_drop_h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        drop(c_rst);
    });
    let mut ws_rst = WsByteStream::connect_hermes_for_api(
        &format!("ws://127.0.0.1:{ws_rst_p}/ws/hermes/instances/{vm_id}/tunnel/"),
        "tkt_rst",
        &format!("http://127.0.0.1:{ws_rst_p}"),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let _rst_stats =
        splice_hermes_tls_stream_with_timings(acc_rst, &mut ws_rst, &tls_client, fast_timings)
            .unwrap();
    rst_drop_h.join().unwrap();
    let (saw_close, close_notified) = ws_rst_h.join().unwrap();
    assert!(
        saw_close,
        "the local reset must end the splice with a WebSocket CLOSE"
    );
    assert!(
        !close_notified,
        "a local reset is an error, not EOF: no TLS close_notify"
    );

    // 7. Malformed JSON control text frame, unsupported opcode `0x03`, invalid masked server WS
    // frame (`try_poll_server_frame` Err), and corrupted post-handshake TLS 1.3 ciphertext
    assert_eq!(
        run_scenario(
            Arc::clone(&gate.server_cfg),
            true,
            |_c| std::thread::sleep(Duration::from_millis(30)),
            |ws_s, _srv| write_unmasked_ws_frame(ws_s, OPCODE_TEXT, b"{not-json"),
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    assert_eq!(
        run_scenario(
            Arc::clone(&gate.server_cfg),
            true,
            |_c| std::thread::sleep(Duration::from_millis(30)),
            |ws_s, _srv| write_unmasked_ws_frame(ws_s, 0x03, b"x"),
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    assert_eq!(
        run_scenario(
            Arc::clone(&gate.server_cfg),
            true,
            |_c| std::thread::sleep(Duration::from_millis(30)),
            |ws_s, _srv| drop(ws_s.write_all(&[0x82, 0x81, 0, 0, 0, 0, 0x41])),
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    assert_eq!(
        run_scenario(
            Arc::clone(&gate.server_cfg),
            true,
            |_c| std::thread::sleep(Duration::from_millis(30)),
            |ws_s, _srv| write_unmasked_ws_frame(
                ws_s,
                OPCODE_BINARY,
                &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]
            ),
        )
        .unwrap_err()
        .code(),
        Code::Validation
    );

    // 8. Direct `handle_binary_tls_frame` broken `local_writer` check + `drain_local_uplink`
    // `LocalChunk::Err` + `pump_bidirectional` propagating `drain_local_uplink` WS write `Err`!
    let ws_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_p2 = ws_l2.local_addr().unwrap().port();
    let cfg2 = Arc::clone(&gate.server_cfg);
    let bg2 = std::thread::spawn(move || {
        let (mut ws_s, _) = ws_l2.accept().unwrap();
        drop(ws_upgrade_handshake(&mut ws_s));
        write_unmasked_ws_frame(&mut ws_s, OPCODE_TEXT, br#"{"type":"ready"}"#);
        let mut srv = ServerConnection::new(cfg2).unwrap();
        let mut enc = Vec::new();
        while srv.is_handshaking() {
            let Some((OPCODE_BINARY, frame)) = read_masked_ws_frame(&mut ws_s) else {
                break;
            };
            srv.read_tls(&mut frame.as_slice()).unwrap();
            srv.process_new_packets().unwrap();
            if srv.is_handshaking() {
                let mut sh = Vec::new();
                while srv.wants_write() {
                    srv.write_tls(&mut sh).unwrap();
                }
                if !sh.is_empty() {
                    write_unmasked_ws_frame(&mut ws_s, OPCODE_BINARY, &sh);
                }
            }
        }
        while srv.wants_write() {
            srv.write_tls(&mut enc).unwrap();
        }
        srv.writer().write_all(b"downlink-after-shut-wr").unwrap();
        while srv.wants_write() {
            srv.write_tls(&mut enc).unwrap();
        }
        let mut one = [0_u8; 1];
        drop(ws_s.peek(&mut one));
        drop(ws_s);
        enc
    });
    let loc_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let loc_a2 = loc_l2.local_addr().unwrap();
    let _c2 = TcpStream::connect(loc_a2).unwrap();
    let (mut acc2, _) = loc_l2.accept().unwrap();
    acc2.shutdown(Shutdown::Write).unwrap();
    let mut ws2 = WsByteStream::connect_hermes_for_api(
        &format!("ws://127.0.0.1:{ws_p2}/ws/hermes/instances/{vm_id}/tunnel/"),
        "tkt_epipe",
        &format!("http://127.0.0.1:{ws_p2}"),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let mut tls_conn2 = ClientConnection::new(
        Arc::clone(&tls_client.config),
        tls_client.server_name.clone(),
    )
    .unwrap();
    complete_tls13_handshake(&mut tls_conn2, &mut ws2, Duration::from_secs(2)).unwrap();
    let (err_tx, err_rx) = sync_channel(2);
    err_tx.send(LocalChunk::Err).unwrap();
    let mut dummy_stats = HermesSpliceStats::default();
    let mut dummy_eof = None;
    // Sends `OPCODE_CLOSE` into `ws2`, waking `bg2`'s `peek()` and triggering TCP RST on `ws2`!
    assert!(
        drain_local_uplink(
            &err_rx,
            &mut tls_conn2,
            &mut ws2,
            (&mut dummy_stats, &mut dummy_eof),
            Duration::from_secs(1),
        )
        .unwrap()
    );
    let enc_downlink = bg2.join().unwrap();
    std::thread::sleep(Duration::from_millis(5));

    // Decrypting `enc_downlink` writes to `acc2` (whose write half is shut down), deterministically
    // hitting `local_writer.write_all(...).is_err() => return Ok(true)`!
    assert!(
        handle_binary_tls_frame(
            &enc_downlink,
            &mut acc2,
            &mut tls_conn2,
            &mut ws2,
            (&mut dummy_stats, Duration::from_secs(1)),
        )
        .unwrap()
    );

    // And calling `pump_bidirectional` with queued `LocalChunk::Data` while `ws2` has already
    // received TCP RST deterministically hits `if drain_local_uplink(...)?` returning `Err`!
    let (up_tx, up_rx) = sync_channel(2);
    up_tx.send(LocalChunk::Data(b"boom".to_vec())).unwrap();
    assert_eq!(
        pump_bidirectional(&mut acc2, &up_rx, &mut tls_conn2, &mut ws2, fast_timings)
            .unwrap_err()
            .code(),
        Code::Unavailable
    );

    assert_eq!(
        map_hermes_ws_io_err(io::Error::other("ws")).code(),
        Code::Unavailable
    );
}
