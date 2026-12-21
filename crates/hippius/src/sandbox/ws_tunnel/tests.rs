use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::Code;
use crate::app_verify::der::encode_tlv;

type ServerAction = Box<dyn FnOnce(TcpStream) + Send>;

fn build_ed25519_pkcs8(seed: &[u8; 32]) -> PrivateKeyDer<'static> {
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(seed);
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
}

fn x509_cn_name(cn: &[u8]) -> Vec<u8> {
    let cn_oid = encode_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = encode_tlv(0x0c, cn);
    let atv = encode_tlv(0x30, &[cn_oid, cn_val].concat());
    encode_tlv(0x30, &encode_tlv(0x31, &atv))
}

/// Builds a synthetic RFC 5280 Ed25519 CA certificate and a `localhost` server leaf certificate
/// signed by that CA for deterministic `wss://localhost` outer-TLS tests.
#[expect(
    clippy::too_many_lines,
    reason = "builds a minimal self-contained DER CA + localhost leaf chain without extra crates"
)]
fn synthetic_localhost_tls() -> (Vec<u8>, Arc<ServerConfig>) {
    let ca_sk = SigningKey::from_bytes(&[0x41_u8; 32]);
    let leaf_seed = [0x42_u8; 32];
    let leaf_sk = SigningKey::from_bytes(&leaf_seed);

    let alg_id = encode_tlv(0x30, &encode_tlv(0x06, &[0x2b, 0x65, 0x70]));
    let version = encode_tlv(0xa0, &[0x02, 0x01, 0x02]);
    let validity = encode_tlv(
        0x30,
        &[
            encode_tlv(0x17, b"200101000000Z"),
            encode_tlv(0x18, b"20991231235959Z"),
        ]
        .concat(),
    );

    let ca_name = x509_cn_name(b"hippius-test-ws-ca");
    let mut ca_spki_bits = vec![0x00];
    ca_spki_bits.extend_from_slice(&ca_sk.verifying_key().to_bytes());
    let ca_spki = encode_tlv(
        0x30,
        &[alg_id.as_slice(), &encode_tlv(0x03, &ca_spki_bits)].concat(),
    );
    let ca_bc = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x13]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x30, &[0x01, 0x01, 0xff])),
        ]
        .concat(),
    );
    let ca_ku = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x0f]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x03, &[0x02, 0x04])),
        ]
        .concat(),
    );
    let ca_tbs = encode_tlv(
        0x30,
        &[
            version.clone(),
            encode_tlv(0x02, &[0x01]),
            alg_id.clone(),
            ca_name.clone(),
            validity.clone(),
            ca_name.clone(),
            ca_spki,
            encode_tlv(0xa3, &encode_tlv(0x30, &[ca_bc, ca_ku].concat())),
        ]
        .concat(),
    );
    let mut ca_sig_bits = vec![0x00];
    ca_sig_bits.extend_from_slice(&ca_sk.sign(&ca_tbs).to_bytes());
    let ca_der = encode_tlv(
        0x30,
        &[ca_tbs, alg_id.clone(), encode_tlv(0x03, &ca_sig_bits)].concat(),
    );

    let leaf_name = x509_cn_name(b"localhost");
    let mut leaf_spki_bits = vec![0x00];
    leaf_spki_bits.extend_from_slice(&leaf_sk.verifying_key().to_bytes());
    let leaf_spki = encode_tlv(
        0x30,
        &[alg_id.as_slice(), &encode_tlv(0x03, &leaf_spki_bits)].concat(),
    );
    let leaf_bc = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x13]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x30, &[])),
        ]
        .concat(),
    );
    let leaf_ku = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x0f]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x03, &[0x07, 0x80])),
        ]
        .concat(),
    );
    let eku_server = encode_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let leaf_eku = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x25]),
            encode_tlv(0x04, &encode_tlv(0x30, &eku_server)),
        ]
        .concat(),
    );
    let san_dns = encode_tlv(0x82, b"localhost");
    let leaf_san = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x11]),
            encode_tlv(0x04, &encode_tlv(0x30, &san_dns)),
        ]
        .concat(),
    );
    let leaf_tbs = encode_tlv(
        0x30,
        &[
            version,
            encode_tlv(0x02, &[0x02]),
            alg_id.clone(),
            ca_name,
            validity,
            leaf_name,
            leaf_spki,
            encode_tlv(
                0xa3,
                &encode_tlv(0x30, &[leaf_bc, leaf_ku, leaf_eku, leaf_san].concat()),
            ),
        ]
        .concat(),
    );
    let mut leaf_sig_bits = vec![0x00];
    leaf_sig_bits.extend_from_slice(&ca_sk.sign(&leaf_tbs).to_bytes());
    let leaf_der = encode_tlv(
        0x30,
        &[leaf_tbs, alg_id, encode_tlv(0x03, &leaf_sig_bits)].concat(),
    );

    let provider = Arc::new(crate::tls::ring_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der)],
                build_ed25519_pkcs8(&leaf_seed),
            )
            .unwrap(),
    );
    (ca_der, server_cfg)
}

fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(10 + len);
    out.push(0x80 | opcode);
    if len <= 125 {
        out.push(u8::try_from(len).unwrap());
    } else if let Ok(len16) = u16::try_from(len) {
        out.push(126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn read_client_upgrade_and_extract_key(io: &mut dyn Read) -> (String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = io.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF reading WS upgrade");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..end]).unwrap();
    let first_line = head.lines().next().unwrap().to_owned();
    let key = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, v)| v.trim().to_owned())
        })
        .unwrap();
    (first_line, key)
}

fn read_masked_client_frame(io: &mut dyn Read) -> (u8, Vec<u8>) {
    let mut hdr2 = [0_u8; 2];
    io.read_exact(&mut hdr2).unwrap();
    assert_ne!(hdr2[0] & 0x80, 0, "expected FIN=1 from client");
    assert_ne!(hdr2[1] & 0x80, 0, "expected MASK=1 from client");
    let opcode = hdr2[0] & 0x0f;
    let len7 = (hdr2[1] & 0x7f) as usize;
    let len = if len7 <= 125 {
        len7
    } else if len7 == 126 {
        let mut ext = [0_u8; 2];
        io.read_exact(&mut ext).unwrap();
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0_u8; 8];
        io.read_exact(&mut ext).unwrap();
        usize::try_from(u64::from_be_bytes(ext)).unwrap()
    };
    let mut mask = [0_u8; 4];
    io.read_exact(&mut mask).unwrap();
    let mut payload = vec![0_u8; len];
    io.read_exact(&mut payload).unwrap();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    (opcode, payload)
}

#[test]
fn parse_ws_url_enforces_wss_and_loopback_only_ws_and_encodes_ticket() {
    let ok_wss = parse_ws_url(
        "wss://api.hippius.com/ws/sandboxes/sbx_1/tunnel",
        "tkt_a+b/c=1",
    )
    .unwrap();
    assert!(ok_wss.use_tls);
    assert_eq!(ok_wss.port, 443);
    assert_eq!(ok_wss.host_header, "api.hippius.com");
    assert_eq!(
        ok_wss.request_target.as_str(),
        "/ws/sandboxes/sbx_1/tunnel?ticket=tkt_a%2Bb%2Fc%3D1"
    );

    let ok_query = parse_ws_url("ws://127.0.0.1:9001?v=1", "t1").unwrap();
    assert!(!ok_query.use_tls);
    assert_eq!(ok_query.host_header, "127.0.0.1:9001");
    assert_eq!(ok_query.request_target.as_str(), "/?v=1&ticket=t1");

    let ok_v6 = parse_ws_url("ws://[::1]/ws", "t2").unwrap();
    assert_eq!(ok_v6.port, 80);
    assert_eq!(ok_v6.host_header, "[::1]");
    assert_eq!(ok_v6.request_target.as_str(), "/ws?ticket=t2");

    let ok_localhost = parse_ws_url("ws://LOCALHOST:8080", "t3").unwrap();
    assert_eq!(ok_localhost.request_target.as_str(), "/?ticket=t3");

    for (bad_url, bad_ticket) in [
        ("wss://api.hippius.com/ws", ""),
        ("wss://api.hippius.com/ws", "bad\nticket"),
        ("", "tkt"),
        ("wss://api.hippius.com/ws#frag", "tkt"),
        ("wss://api.hippius.com/ws space", "tkt"),
        ("not-a-url", "tkt"),
        ("https://api.hippius.com/ws", "tkt"),
        ("wss:///no-host", "tkt"),
        ("wss://user@api.hippius.com/ws", "tkt"),
        ("ws://api.hippius.com/ws", "tkt"),
        ("ws://100.64.0.10:8443/ws", "tkt"),
        ("ws://[::1/ws", "tkt"),
        ("ws://[not-ip]/ws", "tkt"),
        ("ws://[::1]bad/ws", "tkt"),
        ("ws://127.0.0.1:0/ws", "tkt"),
        ("ws://127.0.0.1:99999/ws", "tkt"),
        ("ws://:8080/ws", "tkt"),
        ("ws://a:b:c/ws", "tkt"),
    ] {
        assert_eq!(
            parse_ws_url(bad_url, bad_ticket).err().unwrap().code(),
            Code::Validation,
            "url={bad_url}, ticket={bad_ticket}"
        );
    }

    assert_eq!(
        validate_resolved_addrs(&[], true, "api.hippius.com")
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    assert_eq!(
        validate_resolved_addrs(
            &[
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80),
            ],
            false,
            "localhost",
        )
        .unwrap_err()
        .code(),
        Code::Validation
    );
}

#[test]
fn parse_ws_url_for_api_rejects_https_downgrades_and_cross_origin_ssrf() {
    assert!(
        parse_ws_url_for_api(
            "wss://api.hippius.com/ws/sandboxes/sbx_1/tunnel",
            "tkt",
            Some("https://API.HIPPIUS.COM"),
        )
        .is_ok()
    );
    assert!(
        parse_ws_url_for_api(
            "ws://127.0.0.1:9001/ws/tunnel",
            "tkt",
            Some("http://127.0.0.1:8000"),
        )
        .is_ok()
    );
    for (ws_candidate, api_origin) in [
        (
            "ws://127.0.0.1:9222/devtools/browser",
            "https://api.hippius.com",
        ),
        ("ws://localhost:8080/ws", "https://api.hippius.com"),
        ("wss://evil.example.com/ws", "https://api.hippius.com"),
        ("wss://evil.example.com/ws", "http://evil.example.com"),
        ("ws://127.0.0.1:9001/ws", "http://evil.example.com"),
        ("wss://api.hippius.com/ws", "not-an-origin"),
        ("wss://api.hippius.com/ws", "ftp://127.0.0.1"),
    ] {
        assert_eq!(
            parse_ws_url_for_api(ws_candidate, "tkt", Some(api_origin))
                .err()
                .unwrap()
                .code(),
            Code::Validation,
            "ws={ws_candidate}, api={api_origin}"
        );
    }
    assert_eq!(
        WsByteStream::connect_for_api(
            "ws://127.0.0.1:9222/ws",
            "tkt",
            "https://api.hippius.com",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err()
        .code(),
        Code::Validation
    );
    verify_unlock_sibling_ws_host_policy();
}

fn verify_unlock_sibling_ws_host_policy() {
    // Sandbox tunnel `connect_for_api` rejects `unlock.<parent>` sibling host, while guardian
    // unlock `connect_unlock_for_api` / `parse_ws_url_for_api_inner(..., true)` accepts ONLY
    // `wss://unlock.<multi-label-parent>` when API origin is `https://api.<multi-label-parent>`.
    assert_eq!(
        WsByteStream::connect_for_api(
            "wss://unlock.hippius.com/ws/compute/vms/vm-1/unlock/",
            "tkt",
            "https://api.hippius.com",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err()
        .code(),
        Code::Validation
    );
    for (ok_ws, ok_api) in [
        (
            "wss://unlock.hippius.com/ws/compute/vms/vm-1/unlock/",
            "https://api.hippius.com",
        ),
        (
            "wss://UNLOCK.staging.hippius.com/ws/compute/vms/vm-1/unlock/",
            "https://API.Staging.Hippius.com",
        ),
        (
            "wss://api.hippius.com/ws/compute/vms/vm-1/unlock/",
            "https://api.hippius.com",
        ),
    ] {
        assert!(
            parse_ws_url_for_api_inner(ok_ws, "tkt", Some(ok_api), true).is_ok(),
            "ws={ok_ws}, api={ok_api}"
        );
    }
    for (bad_ws, bad_api) in [
        (
            "wss://unlock.com/ws/compute/vms/vm-1/unlock/",
            "https://api.com",
        ),
        (
            "ws://unlock.hippius.com/ws/compute/vms/vm-1/unlock/",
            "https://api.hippius.com",
        ),
        (
            "ws://127.0.0.1:9222/ws/compute/vms/vm-1/unlock/",
            "https://api.hippius.com",
        ),
        (
            "wss://evil.com/ws/compute/vms/vm-1/unlock/",
            "https://api.hippius.com",
        ),
        (
            "wss://unlock.hippius.com/ws/compute/vms/vm-1/unlock/",
            "https://console.hippius.com",
        ),
    ] {
        assert_eq!(
            parse_ws_url_for_api_inner(bad_ws, "tkt", Some(bad_api), true)
                .err()
                .unwrap()
                .code(),
            Code::Validation,
            "ws={bad_ws}, api={bad_api}"
        );
    }
    assert_eq!(
        WsByteStream::connect_unlock_for_api(
            "wss://evil.com/ws/compute/vms/vm-1/unlock/",
            "tkt",
            "https://api.hippius.com",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err()
        .code(),
        Code::Validation
    );
}

#[test]
fn ws_byte_stream_streams_binary_acks_256k_handles_control_frames_and_heartbeats() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let (first_line, key) = read_client_upgrade_and_extract_key(&mut sock);
        assert_eq!(first_line, "GET /ws/sbx?ticket=tkt_live HTTP/1.1");
        let accept = compute_ws_accept(&key);
        let mut upgrade_and_initial = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .into_bytes();
        // Coalesce a pre-ready PING, pre-ready PONG, and the `ready` frame directly into the
        // TCP segment with the 101 headers to verify leftover buffer preservation.
        upgrade_and_initial.extend_from_slice(&encode_server_frame(OPCODE_PING, b"pre"));
        upgrade_and_initial.extend_from_slice(&encode_server_frame(OPCODE_PONG, b""));
        upgrade_and_initial.extend_from_slice(&encode_server_frame(
            OPCODE_TEXT,
            br#"{"type":"ready","window":2097152}"#,
        ));
        sock.write_all(&upgrade_and_initial).unwrap();

        // Expect client PONG for pre-ready PING
        let (op_pong, pong_body) = read_masked_client_frame(&mut sock);
        assert_eq!(op_pong, OPCODE_PONG);
        assert_eq!(pong_body, b"pre");

        // Read 3 client write frames: small (<=125), medium (126..65535), and 70_000 bytes
        // split by `Write::write` into 65_536 (64-bit length code 127) + 4_464 bytes.
        let (op1, p1) = read_masked_client_frame(&mut sock);
        assert_eq!((op1, p1.as_slice()), (OPCODE_BINARY, b"tiny".as_slice()));
        let (op2, p2) = read_masked_client_frame(&mut sock);
        assert_eq!((op2, p2.len()), (OPCODE_BINARY, 500));
        let (op3, p3) = read_masked_client_frame(&mut sock);
        assert_eq!((op3, p3.len()), (OPCODE_BINARY, MAX_WS_WRITE_CHUNK_BYTES));
        let (op4, p4) = read_masked_client_frame(&mut sock);
        assert_eq!(
            (op4, p4.len()),
            (OPCODE_BINARY, 70_000 - MAX_WS_WRITE_CHUNK_BYTES)
        );

        // Send: empty binary frame (ignored), in-stream PING, in-stream PONG, benign TEXT pong,
        // and 4 x 65_536 = 262_144 bytes of binary data to trigger `{"type":"ack","bytes":262144}`!
        sock.write_all(&encode_server_frame(OPCODE_BINARY, b""))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_PING, b"in"))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_PONG, b""))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"pong"}"#))
            .unwrap();
        let block = vec![0x5a_u8; 65_536];
        for _ in 0..4 {
            sock.write_all(&encode_server_frame(OPCODE_BINARY, &block))
                .unwrap();
        }

        let (in_pong_op, in_pong_body) = read_masked_client_frame(&mut sock);
        assert_eq!(
            (in_pong_op, in_pong_body.as_slice()),
            (OPCODE_PONG, b"in".as_slice())
        );
        let (ack_op, ack_body) = read_masked_client_frame(&mut sock);
        assert_eq!(ack_op, OPCODE_TEXT);
        assert_eq!(
            std::str::from_utf8(&ack_body).unwrap(),
            r#"{"type":"ack","bytes":262144}"#
        );

        // Pause longer than the test's 25ms heartbeat interval so client emits `{"type":"ping"}`,
        // then send `{"type":"closed"}`.
        let (hb_op, hb_body) = read_masked_client_frame(&mut sock);
        assert_eq!(hb_op, OPCODE_TEXT);
        assert_eq!(std::str::from_utf8(&hb_body).unwrap(), r#"{"type":"ping"}"#);
        sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"closed"}"#))
            .unwrap();
    });

    let cfg = ureq::config::Config::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ws = WsByteStream::connect_with_config(
        (&format!("ws://127.0.0.1:{port}/ws/sbx"), "tkt_live", None),
        deadline,
        &cfg,
        Duration::from_millis(25),
    )
    .unwrap();
    assert!(format!("{ws:?}").contains("WsByteStream"));
    ws.set_deadline(Instant::now() + Duration::from_secs(5))
        .unwrap();

    assert_eq!(ws.write(&[]).unwrap(), 0);
    ws.write_all(b"tiny").unwrap();
    ws.write_all(&vec![0x11_u8; 500]).unwrap();
    ws.write_all(&vec![0x22_u8; 70_000]).unwrap();
    ws.flush().unwrap();

    assert_eq!(ws.read(&mut []).unwrap(), 0);
    // Read first in a small 17-byte buffer to exercise `pending_binary` slicing, then drain all.
    let mut small = [0_u8; 17];
    assert_eq!(ws.read(&mut small).unwrap(), 17);
    assert!(small.iter().all(|&b| b == 0x5a));
    let mut rest = Vec::new();
    ws.read_to_end(&mut rest).unwrap();
    assert_eq!(17 + rest.len(), 262_144);
    // Subsequent read after `remote_eof` immediately returns 0.
    assert_eq!(ws.read(&mut small).unwrap(), 0);

    handle.join().unwrap();
}

/// Accepts one WebSocket upgrade on `io`, sends `ready`, and answers one frame with `reply`.
fn serve_one_tunnel(io: &mut (impl Read + Write), reply: &[u8]) {
    let (_line, key) = read_client_upgrade_and_extract_key(io);
    let accept = compute_ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    io.write_all(resp.as_bytes()).unwrap();
    io.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
        .unwrap();
    let _frame = read_masked_client_frame(io);
    io.write_all(&encode_server_frame(OPCODE_BINARY, reply))
        .unwrap();
    io.write_all(&encode_server_frame(OPCODE_CLOSE, b""))
        .unwrap();
    io.flush().unwrap();
}

/// Reads a `CONNECT` head, up to its blank line and not a byte more.
fn read_connect(io: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        io.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

fn config_trusting(ca_der: &[u8], proxy: Option<ureq::Proxy>) -> ureq::config::Config {
    ureq::config::Config::builder()
        .proxy(proxy)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![
                    ureq::tls::Certificate::from_der(ca_der).to_owned(),
                ])))
                .build(),
        )
        .build()
}

fn connect_wss(url: &str, config: &ureq::config::Config) -> Result<WsByteStream> {
    WsByteStream::connect_with_config(
        (url, "tkt_proxy", Some("https://localhost")),
        Instant::now() + Duration::from_secs(5),
        config,
        Duration::from_secs(25),
    )
}

fn exchange(mut ws: WsByteStream) -> Vec<u8> {
    ws.write_all(b"ping").unwrap();
    let mut out = Vec::new();
    ws.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn a_wss_tunnel_goes_through_the_proxy_with_its_credentials_and_tls() {
    let (ca_der, server_cfg) = synthetic_localhost_tls();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // The proxy serves the tunnel itself, so the test needs no second hop. Nothing listens on the
    // port in the URL, so only a client that leaves the host to the proxy gets this far.
    let proxy = std::thread::spawn(move || {
        let (mut plain, _) = listener.accept().unwrap();
        let head = read_connect(&mut plain);
        plain
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let inner = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        serve_one_tunnel(&mut StreamOwned::new(inner, plain), b"over-http-proxy");

        let (sock, _) = listener.accept().unwrap();
        let outer = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        let mut tls = StreamOwned::new(outer, sock);
        read_connect(&mut tls);
        tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let inner = ServerConnection::new(server_cfg).unwrap();
        serve_one_tunnel(&mut StreamOwned::new(inner, tls), b"over-https-proxy");
        head
    });
    let url = "wss://localhost:9443/ws/tunnel";

    let http = ureq::Proxy::new(&format!("http://user:pass@127.0.0.1:{port}")).unwrap();
    let ws = connect_wss(url, &config_trusting(&ca_der, Some(http))).unwrap();
    assert_eq!(exchange(ws), b"over-http-proxy");
    let https = ureq::Proxy::new(&format!("https://localhost:{port}")).unwrap();
    let ws = connect_wss(url, &config_trusting(&ca_der, Some(https))).unwrap();
    assert_eq!(exchange(ws), b"over-https-proxy");

    let head = proxy.join().unwrap();
    assert!(
        head.starts_with("CONNECT localhost:9443 HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains("Basic dXNlcjpwYXNz\r\n"), "{head}");
}

#[test]
fn a_wss_tunnel_skips_the_proxy_for_a_no_proxy_host_and_reports_a_proxy_that_fails() {
    let (ca_der, server_cfg) = synthetic_localhost_tls();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server_cfg).unwrap();
        serve_one_tunnel(&mut StreamOwned::new(conn, sock), b"direct");
        // The proxy that refuses, then the one that never answers.
        let (mut refusing, _) = listener.accept().unwrap();
        read_connect(&mut refusing);
        refusing
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .unwrap();
        let (silent, _) = listener.accept().unwrap();
        silent
    });

    let exempt = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
        .host("127.0.0.1")
        .port(closed_port)
        .no_proxy("localhost")
        .build()
        .unwrap();
    let url = format!("wss://localhost:{port}/ws/tunnel");
    let ws = connect_wss(&url, &config_trusting(&ca_der, Some(exempt))).unwrap();
    assert_eq!(exchange(ws), b"direct");

    let through = |port: u16| {
        let proxy = ureq::Proxy::new(&format!("http://user:pa55@127.0.0.1:{port}")).unwrap();
        config_trusting(&ca_der, Some(proxy))
    };
    let refused = connect_wss(&url, &through(port)).unwrap_err();
    assert_eq!(refused.code(), Code::Unavailable);
    assert!(refused.message().contains("403"), "{}", refused.message());
    assert!(refused.hint().unwrap().contains("NO_PROXY"));
    let stalled = WsByteStream::connect_with_config(
        (&url, "tkt_proxy", None),
        Instant::now() + Duration::from_millis(200),
        &through(port),
        Duration::from_secs(25),
    )
    .unwrap_err();
    assert_eq!(stalled.code(), Code::Timeout);
    let unreachable = connect_wss(&url, &through(closed_port)).unwrap_err();
    assert_eq!(unreachable.code(), Code::Unavailable);
    assert!(unreachable.message().contains("the proxy `127.0.0.1`"));
    for error in [&refused, &stalled, &unreachable] {
        assert!(!error.message().contains("pa55"), "{}", error.message());
    }
    drop(server.join().unwrap());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises trusted wss:// streaming, untrusted WebPKI rejection, and corrupt TLS I/O"
)]
fn wss_outer_tls_connects_and_streams_with_trusted_root_and_rejects_untrusted_root() {
    let (ca_der, server_cfg) = synthetic_localhost_tls();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv_cfg_ok = Arc::clone(&server_cfg);
    let ok_handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(srv_cfg_ok).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let (_line, key) = read_client_upgrade_and_extract_key(&mut tls);
        let accept = compute_ws_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tls.write_all(resp.as_bytes()).unwrap();
        tls.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
            .unwrap();
        let (op, body) = read_masked_client_frame(&mut tls);
        assert_eq!(
            (op, body.as_slice()),
            (OPCODE_BINARY, b"over-wss".as_slice())
        );
        tls.write_all(&encode_server_frame(OPCODE_BINARY, b"wss-reply"))
            .unwrap();
        tls.write_all(&encode_server_frame(OPCODE_CLOSE, b""))
            .unwrap();
        tls.flush().unwrap();
    });

    let trusted_cfg = ureq::config::Config::builder()
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![
                    ureq::tls::Certificate::from_der(&ca_der).to_owned(),
                ])))
                .build(),
        )
        .build();
    let mut ws = WsByteStream::connect_with_config(
        (
            &format!("wss://localhost:{port}/ws/tunnel"),
            "tkt_wss",
            Some("https://localhost"),
        ),
        Instant::now() + Duration::from_secs(5),
        &trusted_cfg,
        Duration::from_secs(25),
    )
    .unwrap();
    ws.write_all(b"over-wss").unwrap();
    ws.flush().unwrap();
    let mut out = Vec::new();
    ws.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"wss-reply");
    ok_handle.join().unwrap();

    // Production `WsByteStream::connect` uses WebPKI roots, so our synthetic CA is rejected!
    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let srv_cfg_bad = Arc::clone(&server_cfg);
    let bad_handle = std::thread::spawn(move || {
        if let Ok((sock, _)) = bad_listener.accept() {
            let conn = ServerConnection::new(srv_cfg_bad).unwrap();
            let mut tls = StreamOwned::new(conn, sock);
            let mut b = [0_u8; 64];
            drop(tls.read(&mut b));
        }
    });
    let untrusted_err = WsByteStream::connect(
        &format!("wss://localhost:{bad_port}/ws/tunnel"),
        "tkt_untrusted",
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(untrusted_err.code(), Code::Unavailable);
    bad_handle.join().unwrap();

    // Corrupt raw TLS record mid-stream surfaces non-timeout I/O error from `fill_raw_bytes`.
    let corrupt_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let corrupt_port = corrupt_listener.local_addr().unwrap().port();
    let corrupt_handle = std::thread::spawn(move || {
        let (sock, _) = corrupt_listener.accept().unwrap();
        let conn = ServerConnection::new(server_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let (_line, key) = read_client_upgrade_and_extract_key(&mut tls);
        let accept = compute_ws_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tls.write_all(resp.as_bytes()).unwrap();
        tls.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
            .unwrap();
        tls.flush().unwrap();
        let _go = read_masked_client_frame(&mut tls);
        // Write raw invalid TLS record header directly to TCP socket!
        tls.sock.write_all(b"\x17\x03\x03\x00\x05corrupt").unwrap();
    });
    let mut corrupt_ws = WsByteStream::connect_with_config(
        (
            &format!("wss://localhost:{corrupt_port}/ws/tunnel"),
            "tkt_corrupt",
            None,
        ),
        Instant::now() + Duration::from_secs(5),
        &trusted_cfg,
        Duration::from_secs(25),
    )
    .unwrap();
    corrupt_ws.write_all(b"go").unwrap();
    let mut buf = [0_u8; 16];
    assert!(corrupt_ws.read(&mut buf).is_err());
    corrupt_handle.join().unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "table-driven negative test covering every HTTP upgrade failure, server error code, \
              and malformed RFC 6455 frame rejection"
)]
fn ws_upgrade_readiness_and_frame_validation_reject_every_malformed_or_error_case() {
    for (code, expected_code) in [
        ("unreachable", Code::Unavailable),
        ("not-ready", Code::Validation),
        ("too-many", Code::RateLimited),
        ("revoked", Code::Auth),
        ("idle", Code::Timeout),
        ("session-limit", Code::Timeout),
        ("overflow", Code::Unavailable),
        ("mystery", Code::Unavailable),
    ] {
        let err = map_tunnel_error_code(code);
        assert_eq!(err.code(), expected_code, "{code}");
        assert!(err.hint().is_some(), "{code}");
    }

    for (status, expected) in [
        (401, Code::Auth),
        (403, Code::Permission),
        (404, Code::NotFound),
        (429, Code::RateLimited),
        (410, Code::Validation),
        (502, Code::Unavailable),
    ] {
        assert_eq!(map_upgrade_status_error(status).code(), expected);
    }

    // Upgrade header parser unit checks
    let good_accept = compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
    assert_eq!(good_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert!(!ct_eq_bytes(b"short", b"longer"));
    for bad_head in [
        &b"\xff\xfe"[..],
        b"GARBAGE",
        b"HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade",
        b"HTTP/1.1 101 Switching Protocols\r\nBadHeaderWithoutColon",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong",
    ] {
        assert!(verify_upgrade_headers(bad_head, &good_accept).is_err());
    }

    // Server closing / oversized headers / bad frames before and after `ready`
    let scenarios: Vec<(ServerAction, bool)> = vec![
        // 1. Reads upgrade request, then closes cleanly (`Ok(0)`) before sending upgrade headers
        (
            Box::new(|mut sock| {
                drop(read_client_upgrade_and_extract_key(&mut sock));
            }),
            false,
        ),
        // 2. Sends > 8192 bytes without \r\n\r\n
        (
            Box::new(|mut sock| {
                drop(sock.write_all(&vec![b'A'; MAX_WS_UPGRADE_HEADER_BYTES + 128]));
            }),
            false,
        ),
        // 3. Valid 101, then closes before `ready`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
            }),
            false,
        ),
        // 4. Valid 101, then malformed JSON TEXT before `ready`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, b"not-json"))
                    .unwrap();
            }),
            false,
        ),
        // 5. Valid 101, then `{"type":"error","code":"too-many"}`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(
                    OPCODE_TEXT,
                    br#"{"type":"error","code":"too-many"}"#,
                ))
                .unwrap();
            }),
            false,
        ),
        // 6. Valid 101, then unexpected `{"type":"weird"}`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"weird"}"#))
                    .unwrap();
            }),
            false,
        ),
        // 7. Valid 101, then CLOSE before `ready`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_CLOSE, b""))
                    .unwrap();
            }),
            false,
        ),
        // 8. Valid 101, then BINARY before `ready`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_BINARY, b"early"))
                    .unwrap();
            }),
            false,
        ),
        // 9. Ready, then mid-stream `{"type":"error","code":"idle"}`
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&encode_server_frame(
                    OPCODE_TEXT,
                    br#"{"type":"error","code":"idle"}"#,
                ))
                .unwrap();
            }),
            true,
        ),
        // 10. Ready, then malformed JSON control frame
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, b"{bad"))
                    .unwrap();
            }),
            true,
        ),
        // 11. Ready, then RSV bit set (0x92)
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&[0x92, 0x01, 0x00]).unwrap();
            }),
            true,
        ),
        // 12. Ready, then MASK=1 from server
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&[0x82, 0x81, 0, 0, 0, 0, 0]).unwrap();
            }),
            true,
        ),
        // 13. Ready, then 64-bit length > 131_072
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                let mut hdr = vec![0x82, 127];
                hdr.extend_from_slice(&(200_000_u64).to_be_bytes());
                sock.write_all(&hdr).unwrap();
            }),
            true,
        ),
        // 14. Ready, then valid 64-bit length == 70_000 (<= 131_072) truncated mid-frame
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&encode_server_frame(OPCODE_BINARY, &vec![0x33; 70_000])[..50])
                    .unwrap();
            }),
            true,
        ),
        // 15. Ready, then PING control frame > 125 bytes
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&encode_server_frame(OPCODE_PING, &[0_u8; 126]))
                    .unwrap();
            }),
            true,
        ),
        // 16. Ready, then unsupported opcode 0x03
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
                sock.write_all(&[0x83, 0x01, 0xaa]).unwrap();
            }),
            true,
        ),
        // 17. Ready, then clean TCP close without CLOSE frame -> read returns Ok(0)
        (
            Box::new(|mut sock| {
                let (_, key) = read_client_upgrade_and_extract_key(&mut sock);
                let acc = compute_ws_accept(&key);
                let h = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
                );
                sock.write_all(h.as_bytes()).unwrap();
                sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
                    .unwrap();
            }),
            true,
        ),
    ];

    let cfg = ureq::config::Config::default();
    for (idx, (action, connects)) in scenarios.into_iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            action(sock);
        });
        let res = WsByteStream::connect_with_config(
            (&format!("ws://127.0.0.1:{port}/ws"), "tkt_err", None),
            Instant::now() + Duration::from_secs(3),
            &cfg,
            Duration::from_secs(25),
        );
        if connects {
            let mut ws = res.unwrap();
            let mut buf = [0_u8; 64];
            if idx == 16 {
                assert_eq!(ws.read(&mut buf).unwrap(), 0);
            } else {
                assert!(ws.read(&mut buf).is_err(), "scenario {idx}");
            }
        } else {
            assert!(res.is_err(), "scenario {idx}");
        }
        handle.join().unwrap();
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises deadline timeouts, transport adapter edge cases, and helper error branches"
)]
fn timeout_and_transport_helper_error_branches_are_covered() {
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();
    assert_eq!(
        remaining_deadline(expired).unwrap_err().code(),
        Code::Timeout
    );
    assert_eq!(
        ws_random_err(getrandom::Error::UNSUPPORTED).code(),
        Code::Internal
    );
    assert_eq!(
        ws_random_io_err(getrandom::Error::UNSUPPORTED).kind(),
        io::ErrorKind::Other
    );
    assert_eq!(
        map_upgrade_io_err(io::Error::new(io::ErrorKind::TimedOut, "t")).code(),
        Code::Timeout
    );
    assert_eq!(
        map_upgrade_io_err(io::Error::other("x")).code(),
        Code::Unavailable
    );
    assert_eq!(
        map_outer_tls_err(ureq::Error::ConnectionFailed).code(),
        Code::Unavailable
    );

    // Unresolvable host and closed loopback port
    assert_eq!(
        WsByteStream::connect(
            "wss://invalid.invalid.:443/ws",
            "tkt",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    assert_eq!(
        WsByteStream::connect(
            &format!("ws://127.0.0.1:{closed_port}/ws"),
            "tkt",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );

    // Deadlines expiring mid-read, mid-write, on set_deadline, and wrap_ureq_rustls edge cases
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        // Accept 1: plain http URI -> RustlsConnector skips TLS (`Either::A`)
        let (_s1, _) = listener.accept().unwrap();
        // Accept 2: stalled server after `ready` -> read times out past overall deadline
        let (mut s2, _) = listener.accept().unwrap();
        let (_, key) = read_client_upgrade_and_extract_key(&mut s2);
        let acc = compute_ws_accept(&key);
        let h = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
        );
        s2.write_all(h.as_bytes()).unwrap();
        s2.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
            .unwrap();
        std::thread::sleep(Duration::from_millis(120));
    });

    let cfg = ureq::config::Config::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let s1 = TcpStream::connect(addr).unwrap();
    let mut raw_t = RawTcpTransport::new(s1);
    assert!(raw_t.is_open());
    assert_eq!(tls_uri("not a uri").unwrap_err().code(), Code::Validation);
    let plain_uri = tls_uri("http://127.0.0.1/").unwrap();
    let plain_err = wrap_ureq_rustls(raw_t.boxed(), &plain_uri, &cfg)
        .err()
        .unwrap();
    assert_eq!(plain_err.code(), Code::Unavailable);

    let uri = tls_uri("https://localhost/").unwrap();
    let resolver = DefaultResolver::default();
    let addrs = ResolvedSocketAddrs::from_fn(|_| addr);
    let details = ConnectionDetails {
        uri: &uri,
        addrs,
        config: &cfg,
        request_level: false,
        resolver: &resolver,
        now: UreqInstant::now(),
        timeout: NextTimeout::default(),
        current_time: Arc::new(UreqInstant::now),
        run_connector: Arc::new(unused_run_connector),
        register_shutdown: Arc::new(noop_register_shutdown),
    };
    assert!(unused_run_connector(&details).is_err());
    let dummy_weak: Weak<TcpStream> = Weak::new();
    assert!(noop_register_shutdown(dummy_weak as Weak<dyn ShutdownHandle>).is_ok());

    let mut ws = WsByteStream::connect_with_config(
        (&format!("ws://127.0.0.1:{port}/ws"), "tkt_to", None),
        Instant::now() + Duration::from_secs(2),
        &cfg,
        Duration::from_millis(30),
    )
    .unwrap();
    ws.set_deadline(Instant::now() + Duration::from_millis(45))
        .unwrap();
    let mut buf = [0_u8; 16];
    assert_eq!(
        ws.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(ws.set_deadline(expired).unwrap_err().code(), Code::Timeout);
    assert_eq!(
        ws.write(b"late").unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    // Also exercise immediate `left.is_zero()` inside `fill_raw_bytes` when deadline already passed
    assert_eq!(
        ws.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );

    handle.join().unwrap();
}

#[test]
fn multi_addr_dial_falls_back_from_closed_to_listening_address() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let accept_handle = std::thread::spawn(move || {
        let (_sock, _) = live_listener.accept().unwrap();
    });
    let sock = connect_first_reachable(
        &[dead_addr, live_addr],
        Instant::now() + Duration::from_secs(2),
        "localhost",
    )
    .unwrap();
    assert_eq!(sock.peer_addr().unwrap(), live_addr);
    drop(sock);
    accept_handle.join().unwrap();
    assert_eq!(
        connect_first_reachable(
            &[dead_addr],
            Instant::now() + Duration::from_secs(1),
            "localhost"
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
}

#[test]
fn periodic_server_opcode_pings_do_not_starve_client_text_heartbeats() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let (_line, key) = read_client_upgrade_and_extract_key(&mut sock);
        let acc = compute_ws_accept(&key);
        let h = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n"
        );
        sock.write_all(h.as_bytes()).unwrap();
        sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
            .unwrap();

        // First: caller sleeps >= heartbeat_interval before calling `ws.read`, exercising
        // `at_frame_boundary && rem_hb.is_zero()` pre-read ping in `fill_raw_bytes`!
        let (pre_op, pre_body) = read_masked_client_frame(&mut sock);
        assert_eq!(
            (pre_op, pre_body.as_slice()),
            (OPCODE_TEXT, br#"{"type":"ping"}"#.as_slice())
        );

        // Next: server sends OPCODE_PING every 15ms (faster than 80ms heartbeat_interval) so a
        // naive read timeout would never fire; accept OPCODE_PONG and `{"type":"ping"}` in any
        // arrival order so OS thread scheduling jitter on loaded CI runners cannot race.
        let mut pong_count = 0_usize;
        let mut saw_text_ping = false;
        let loop_deadline = Instant::now() + Duration::from_secs(5);
        sock.set_read_timeout(Some(Duration::from_millis(15)))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_PING, b"k"))
            .unwrap();
        while !(pong_count >= 2 && saw_text_ping) {
            assert!(
                Instant::now() < loop_deadline,
                "timed out waiting for PONGs and TEXT ping"
            );
            let mut hdr = [0_u8; 2];
            if sock.read_exact(&mut hdr).is_ok() {
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let len = (hdr[1] & 0x7f) as usize;
                let mut mask = [0_u8; 4];
                sock.read_exact(&mut mask).unwrap();
                let mut payload = vec![0_u8; len];
                sock.read_exact(&mut payload).unwrap();
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                let opcode = hdr[0] & 0x0f;
                if opcode == OPCODE_PONG {
                    assert_eq!(payload, b"k");
                    pong_count += 1;
                } else {
                    assert_eq!(opcode, OPCODE_TEXT);
                    assert_eq!(payload, br#"{"type":"ping"}"#);
                    saw_text_ping = true;
                }
                sock.set_read_timeout(Some(Duration::from_millis(15)))
                    .unwrap();
            } else {
                sock.write_all(&encode_server_frame(OPCODE_PING, b"k"))
                    .unwrap();
            }
        }
        sock.write_all(&encode_server_frame(OPCODE_BINARY, b"done"))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_CLOSE, b""))
            .unwrap();
        // Close with FIN only: dropping `sock` while a PONG or heartbeat sent after the loop
        // sits unread makes the kernel send RST, and then the client's PONG write fails with
        // EPIPE or ECONNRESET depending on timing. Drain until the client hangs up.
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut sink = Vec::new();
        drop(sock.read_to_end(&mut sink));
    });

    let cfg = ureq::config::Config::default();
    let mut ws = WsByteStream::connect_with_config(
        (
            &format!("ws://127.0.0.1:{port}/ws"),
            "tkt_hb",
            Some("http://127.0.0.1:8000"),
        ),
        Instant::now() + Duration::from_secs(5),
        &cfg,
        Duration::from_millis(80),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(90));
    let mut out = Vec::new();
    ws.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"done");
    drop(ws);
    handle.join().unwrap();
}

#[test]
fn tolerate_disconnected_sockopt_drops_only_os_invalid_input() {
    // The `EINVAL` macOS returns from `setsockopt` on a reset socket.
    let einval = io::Error::from_raw_os_error(22);
    assert_eq!(einval.kind(), io::ErrorKind::InvalidInput);
    assert!(tolerate_disconnected_sockopt(Err(einval)).is_ok());
    assert!(tolerate_disconnected_sockopt(Ok(())).is_ok());
    // std refuses a zero timeout itself, with no OS code: a caller bug, kept visible.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let std_zero = sock.set_read_timeout(Some(Duration::ZERO));
    assert_eq!(std_zero.as_ref().unwrap_err().raw_os_error(), None);
    assert_eq!(
        tolerate_disconnected_sockopt(std_zero).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    assert_eq!(
        tolerate_disconnected_sockopt(Err(reset))
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionReset
    );
}

struct InterruptedOnceThenData {
    interrupted: bool,
    inner: std::io::Cursor<Vec<u8>>,
}

impl Read for InterruptedOnceThenData {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
        }
        self.inner.read(buf)
    }
}

struct FailStdin;

impl Read for FailStdin {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("stdin boom"))
    }
}

struct BrokenPipeStdout;

impl Write for BrokenPipeStdout {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "epipe"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct OtherErrStdout;

impl Write for OtherErrStdout {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("disk full"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BlockingStdin(std::sync::mpsc::Receiver<Vec<u8>>);

impl Read for BlockingStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.recv() {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Err(_) => Ok(0),
        }
    }
}

fn read_client_masked_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0_u8; 2];
    sock.read_exact(&mut hdr).ok()?;
    let opcode = hdr[0] & 0x0f;
    let len7 = (hdr[1] & 0x7f) as usize;
    let len = if len7 <= 125 {
        len7
    } else if len7 == 126 {
        let mut ext = [0_u8; 2];
        sock.read_exact(&mut ext).ok()?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0_u8; 8];
        sock.read_exact(&mut ext).ok()?;
        usize::try_from(u64::from_be_bytes(ext)).unwrap_or(0)
    };
    let mut mask = [0_u8; 4];
    sock.read_exact(&mut mask).ok()?;
    let mut payload = vec![0_u8; len];
    sock.read_exact(&mut payload).ok()?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    Some((opcode, payload))
}

fn upgrade_plain_ws(sock: &mut TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 2048];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..end]).unwrap();
    let key = head
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap()
        .trim();
    let accept = compute_ws_accept(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    sock.write_all(resp.as_bytes()).unwrap();
    sock.flush().unwrap();
}

#[test]
fn connect_terminal_and_pump_stdio_cover_bidirectional_raw_ssh_and_control_paths() {
    // 1. Bidirectional raw binary streaming without `{"type":"ready"}` + PING/PONG + empty binary + text ready.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        upgrade_plain_ws(&mut sock);
        // Send empty binary, ready text, server PING, and SSH banner right after 101 upgrade.
        sock.write_all(&encode_server_frame(OPCODE_BINARY, b""))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_TEXT, br#"{"type":"ready"}"#))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_PING, b"hb"))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_PONG, b""))
            .unwrap();
        sock.write_all(&encode_server_frame(
            OPCODE_BINARY,
            b"SSH-2.0-OpenSSH_9.6\r\n",
        ))
        .unwrap();
        let binary_from_client = |frames: &[(u8, Vec<u8>)]| -> Vec<u8> {
            frames
                .iter()
                .filter(|(op, _)| *op == OPCODE_BINARY)
                .flat_map(|(_, payload)| payload.clone())
                .collect()
        };
        let mut frames = Vec::new();
        while binary_from_client(&frames) != b"SSH-2.0-hippius-test\r\n" {
            frames.push(read_client_masked_frame(&mut sock).expect("the client sends its banner"));
        }
        sock.write_all(&encode_server_frame(OPCODE_BINARY, b"ECHO-OK"))
            .unwrap();
        sock.write_all(&encode_server_frame(OPCODE_CLOSE, &[0x03, 0xe8]))
            .unwrap();
        // Finish the close handshake before dropping `sock`. The client forwards stdin and
        // answers the PING above on its own schedule, so its PONG can still be in flight after
        // the banner arrives. A frame left unread at the close, or arriving after it, makes the
        // kernel answer with RST, and `pump_stdio` then fails with "Connection reset by peer"
        // (issue #219). The client sends nothing after its CLOSE, so the drop below is a FIN.
        while frames.last().map(|(op, _)| *op) != Some(OPCODE_CLOSE) {
            frames.push(read_client_masked_frame(&mut sock).expect("the client answers CLOSE"));
        }
        let ops: Vec<u8> = frames.iter().map(|(op, _)| *op).collect();
        assert!(
            ops.contains(&OPCODE_PONG),
            "no PONG for the server PING: {ops:?}"
        );
        assert!(
            ops.iter().all(|op| matches!(
                *op,
                OPCODE_BINARY | OPCODE_PING | OPCODE_PONG | OPCODE_CLOSE
            )),
            "{ops:?}"
        );
        assert_eq!(frames.last(), Some(&(OPCODE_CLOSE, vec![0x03, 0xe8])));
    });

    let mut ws = WsByteStream::connect_terminal_for_api(
        &format!("ws://127.0.0.1:{port}/ws/compute/vms/vm-1/terminal/"),
        "tkt_ssh_1",
        "http://127.0.0.1:8000",
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let stdin = Box::new(InterruptedOnceThenData {
        interrupted: false,
        inner: std::io::Cursor::new(b"SSH-2.0-hippius-test\r\n".to_vec()),
    });
    let mut stdout = Vec::new();
    ws.pump_stdio(stdin, &mut stdout).unwrap();
    assert_eq!(stdout, b"SSH-2.0-OpenSSH_9.6\r\nECHO-OK");
    handle.join().unwrap();

    validate_ws_url_for_api(
        "wss://api.hippius.com/ws/compute/vms/vm-1/terminal/",
        "tkt_1",
        "https://api.hippius.com",
    )
    .unwrap();
    assert!(
        validate_ws_url_for_api(
            "ws://api.hippius.com/ws/compute/vms/vm-1/terminal/",
            "tkt_1",
            "https://api.hippius.com",
        )
        .is_err()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers idle heartbeat, eof drain, broken pipe, stdout error, stdin error, and close/error codes"
)]
fn pump_stdio_covers_heartbeat_eof_drain_broken_pipe_and_all_close_and_error_frames() {
    let cfg = ureq::config::Config::default();

    // A. Idle client heartbeat PING + stdin EOF drain timeout.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p1 = l1.local_addr().unwrap().port();
    let (tx_in, rx_in) = std::sync::mpsc::channel::<Vec<u8>>();
    let h1 = std::thread::spawn(move || {
        let (mut sock, _) = l1.accept().unwrap();
        upgrade_plain_ws(&mut sock);
        let (op, _) = read_client_masked_frame(&mut sock).unwrap();
        assert_eq!(op, OPCODE_PING);
        drop(tx_in);
        loop {
            let (next_op, _) = read_client_masked_frame(&mut sock).unwrap();
            if next_op == OPCODE_CLOSE {
                break;
            }
            assert_eq!(next_op, OPCODE_PING);
        }
    });
    let mut ws1 = WsByteStream::connect_terminal_with_config(
        (
            &format!("ws://127.0.0.1:{p1}/ws"),
            "t1",
            Some("http://127.0.0.1:8000"),
        ),
        Instant::now() + Duration::from_secs(5),
        &cfg,
        Duration::from_millis(15),
    )
    .unwrap();
    let mut out1 = Vec::new();
    ws1.pump_stdio_with_timeouts(
        Box::new(BlockingStdin(rx_in)),
        &mut out1,
        (
            Duration::from_millis(5),
            Duration::from_secs(2),
            Duration::from_millis(25),
        ),
    )
    .unwrap();
    h1.join().unwrap();

    // B. BrokenPipe on stdout exits Ok(()), OtherErrStdout returns Internal error, FailStdin returns Internal error.
    for mode in 0..3_u8 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            upgrade_plain_ws(&mut sock);
            if mode < 2 {
                sock.write_all(&encode_server_frame(OPCODE_BINARY, b"bytes"))
                    .unwrap();
            }
            drop(read_client_masked_frame(&mut sock));
        });
        let mut ws = WsByteStream::connect_terminal_for_api(
            &format!("ws://127.0.0.1:{p}/ws"),
            "t2",
            "http://127.0.0.1:8000",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let (_hold_tx, hold_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let res = match mode {
            0 => ws.pump_stdio(Box::new(BlockingStdin(hold_rx)), &mut BrokenPipeStdout),
            1 => ws.pump_stdio(Box::new(BlockingStdin(hold_rx)), &mut OtherErrStdout),
            _ => ws.pump_stdio(Box::new(FailStdin), &mut Vec::new()),
        };
        if mode == 0 {
            assert!(res.is_ok());
        } else {
            assert_eq!(res.unwrap_err().code(), crate::Code::Internal);
        }
        drop(ws);
        h.join().unwrap();
    }

    // C. Server frames: raw TCP EOF, `{"type":"closed"}`, empty CLOSE, malformed JSON text,
    // `{"type":"error","message":...}`, `{"type":"error","code":"revoked"}`, unsupported opcode,
    // and 4xxx close codes (4001, 4003, 4004, 4408, 4409, 4502).
    let (dropped_tx, dropped_rx) = std::sync::mpsc::sync_channel::<StdinMsg>(1);
    drop(dropped_rx);
    forward_stdin_loop(&mut std::io::Cursor::new(b"chunk"), &dropped_tx);
    assert!(matches!(
        classify_poll_read_err(io::Error::new(io::ErrorKind::TimedOut, "t")),
        Ok(PollFrame::Idle)
    ));
    assert!(classify_poll_read_err(io::Error::new(io::ErrorKind::ConnectionReset, "r")).is_err());

    let server_frames: Vec<Option<(u8, Vec<u8>)>> = vec![
        None,
        Some((OPCODE_TEXT, br#"{"type":"closed"}"#.to_vec())),
        Some((OPCODE_CLOSE, Vec::new())),
        Some((OPCODE_TEXT, b"not-json".to_vec())),
        Some((
            OPCODE_TEXT,
            br#"{"type":"error","message":"vm is not ready"}"#.to_vec(),
        )),
        Some((
            OPCODE_TEXT,
            br#"{"type":"error","code":"revoked"}"#.to_vec(),
        )),
        Some((0x03, vec![1])),
        Some((OPCODE_CLOSE, 4001_u16.to_be_bytes().to_vec())),
        Some((OPCODE_CLOSE, 4003_u16.to_be_bytes().to_vec())),
        Some((OPCODE_CLOSE, 4004_u16.to_be_bytes().to_vec())),
        Some((OPCODE_CLOSE, 4408_u16.to_be_bytes().to_vec())),
        Some((OPCODE_CLOSE, 4409_u16.to_be_bytes().to_vec())),
        Some((OPCODE_CLOSE, 4502_u16.to_be_bytes().to_vec())),
    ];
    for (idx, frame_opt) in server_frames.into_iter().enumerate() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            upgrade_plain_ws(&mut sock);
            if let Some((op, payload)) = frame_opt {
                sock.write_all(&encode_server_frame(op, &payload)).unwrap();
            }
        });
        let mut ws = WsByteStream::connect_terminal_for_api(
            &format!("ws://127.0.0.1:{p}/ws"),
            "t3",
            "http://127.0.0.1:8000",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let (_hold_tx, hold_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let res = ws.pump_stdio(Box::new(BlockingStdin(hold_rx)), &mut Vec::new());
        if idx <= 2 {
            assert!(res.is_ok(), "idx {idx}");
        } else {
            assert!(res.is_err(), "idx {idx}");
        }
        drop(ws);
        h.join().unwrap();
    }
}

#[test]
fn only_a_wss_tunnel_reads_the_proxy_variables() {
    let proxy = || Ok(ureq::Proxy::new("http://127.0.0.1:3128").ok());
    let refused = || Err(Error::usage("not a proxy", "unset it"));
    let wss = tunnel_config("wss://api.hippius.com/tunnel", proxy).unwrap();
    assert!(wss.proxy().is_some());
    assert!(tunnel_config("wss://api.hippius.com/tunnel", refused).is_err());
    for plain in ["ws://127.0.0.1:8000/tunnel", "WS://localhost/tunnel"] {
        assert!(tunnel_config(plain, refused).unwrap().proxy().is_none());
    }
}
