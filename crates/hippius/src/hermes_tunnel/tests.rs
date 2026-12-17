use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::error::Code;
use crate::sandbox::{SandboxOwnerKey, compute_ws_accept};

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

fn build_hermes_gate_tls_server() -> (Arc<ServerConfig>, [u8; 32], CertificateDer<'static>) {
    let key = SandboxOwnerKey::generate().expect("generate key");
    let cert_der = key.self_signed_client_cert_der();
    let key_der = key.pkcs8_private_key_der();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let leaf = inspect_leaf(cert_der.as_ref(), &algs).expect("inspect leaf");
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server cert"),
    );
    (server_cfg, leaf.spki_sha256, cert_der)
}

#[test]
fn parse_spki_pin_hex_validates_length_and_hex_digits() {
    let valid = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
    let parsed = parse_spki_pin_hex(valid, "--pin-spki-sha256").unwrap();
    assert_eq!(parsed[0], 0x01);
    assert_eq!(parsed[31], 0xef);

    let bad = parse_spki_pin_hex("not-hex", "--pin-spki-sha256").unwrap_err();
    assert_eq!(bad.code(), Code::Usage);
    assert!(bad.message().contains("--pin-spki-sha256"));
}

#[test]
fn verifier_rejects_tls12_wrong_spki_pin_and_malformed_non_self_signed_leaves() {
    let (_srv_cfg, spki_sha, cert_der) = build_hermes_gate_tls_server();
    let provider = rustls::crypto::ring::default_provider();
    let algs = provider.signature_verification_algorithms;
    let wrong_pin = [0xaa_u8; 32];
    let verifier = HermesGateTlsVerifier::new(algs, Some(wrong_pin));
    let sni = ServerName::try_from(HERMES_TLS_SERVER_NAME).unwrap();

    // SPKI mismatch on self-signed leaf
    let err = verifier
        .verify_server_cert(&cert_der, &[], &sni, &[], UnixTime::now())
        .unwrap_err();
    assert!(err.to_string().contains("does not match pinned digest"));

    // TLS 1.2 handshake is strictly refused by HermesGateTlsVerifier::verify_tls12_signature
    let tls12_key = SandboxOwnerKey::generate().expect("generate key");
    let tls12_cert = tls12_key.self_signed_client_cert_der();
    let tls12_pk = tls12_key.pkcs8_private_key_der();
    let prov12 = Arc::new(rustls::crypto::ring::default_provider());
    let scfg12 = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&prov12))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![tls12_cert], tls12_pk)
            .unwrap(),
    );
    let ccfg12 = Arc::new(
        ClientConfig::builder_with_provider(prov12)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(HermesGateTlsVerifier::new(algs, None)))
            .with_no_client_auth(),
    );
    let mut cli12 = ClientConnection::new(ccfg12, sni.clone()).unwrap();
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

    // With intermediates present, exercises validate_non_self_signed_leaf (and matching pin)
    let verifier_ok = HermesGateTlsVerifier::new(algs, Some(spki_sha));
    assert!(
        verifier_ok
            .verify_server_cert(
                &cert_der,
                std::slice::from_ref(&cert_der),
                &sni,
                &[],
                UnixTime::now(),
            )
            .is_ok()
    );

    // Malformed DER under non-empty intermediates
    let bad_der = CertificateDer::from(vec![0x30, 0x01, 0x00]);
    assert!(
        verifier_ok
            .verify_server_cert(
                &bad_der,
                std::slice::from_ref(&cert_der),
                &sni,
                &[],
                UnixTime::now()
            )
            .is_err()
    );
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
        let mut tmp = [0_u8; 2048];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut tmp).unwrap();
            assert!(n > 0);
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let req_str = String::from_utf8_lossy(&req_buf);
        assert!(req_str.starts_with("GET /v1/dashboard HTTP/1.1\r\n"));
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
fn splice_encrypts_end_to_end_tls13_emits_ping_keepalive_and_never_emits_ack_text() {
    let (gate_tls_cfg, gate_spki_sha, _) = build_hermes_gate_tls_server();
    let (gate_addr, gate_thread) = spawn_mock_hermes_gate_server(gate_tls_cfg);

    // Strict `agentcore/tunnel.py` mock WebSocket bridge:
    // - Verifies `?ticket=`
    // - Sends `{"type":"ready"}` and an RFC 6455 `PING`
    // - Asserts NO binary frame contains plaintext HTTP (`GET /v1/dashboard` or `200 OK`)
    // - Asserts EVERY text frame from client is strictly `{"type":"ping"}` (zero `ack` frames!)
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
                        if payload.windows(16).any(|w| w == b"GET /v1/dashboar") {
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

    // Local browser / Hermes Desktop App loopback listener pair
    let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let browser_thread = std::thread::spawn(move || {
        let mut browser = TcpStream::connect(local_addr).unwrap();
        browser
            .write_all(b"GET /v1/dashboard HTTP/1.1\r\nHost: 127.0.0.1:9119\r\n\r\n")
            .unwrap();
        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).unwrap();
        resp
    });

    let (accepted_local, _) = local_listener.accept().unwrap();
    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws/hermes/instances/vm-1/tunnel/");
    let api_origin = format!("http://127.0.0.1:{ws_port}");
    let mut ws = WsByteStream::connect_hermes_with_heartbeat(
        &ws_url,
        "tkt_hermes_e2e_1",
        &api_origin,
        Instant::now() + Duration::from_secs(10),
        Duration::from_millis(30),
    )
    .unwrap();
    let tls_cfg = hermes_tls_client_config(Some(gate_spki_sha));
    let stats = splice_hermes_tls_stream(accepted_local, &mut ws, tls_cfg).unwrap();
    assert!(stats.bytes_up > 20);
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
fn splice_propagates_tunnel_control_errors_and_close_frames() {
    let (gate_tls_cfg, gate_spki_sha, _) = build_hermes_gate_tls_server();

    // Case 1: Server sends `{"type":"error","code":"revoked"}` mid-session after TLS 1.3 handshake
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

        // Relay handshake frames then inject `{"type":"error","code":"revoked"}`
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

    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws/hermes/instances/vm-1/tunnel/");
    let api_origin = format!("http://127.0.0.1:{ws_port}");
    let mut ws = WsByteStream::connect_hermes_for_api(
        &ws_url,
        "tkt_hermes_err_1",
        &api_origin,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let err = splice_hermes_tls_stream_with_timings(
        accepted_local,
        &mut ws,
        hermes_tls_client_config(Some(gate_spki_sha)),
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
