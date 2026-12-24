//! Loopback TLS 1.3 mock sandbox agent and L4 WebSocket tunnel bridge for tests.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{SandboxOwnerKey, compute_ws_accept};
use crate::app_verify::der::encode_tlv;
use crate::app_verify::ratls::{inspect_leaf, spki_sha256};
use crate::hermes_tunnel::HERMES_GATE_DOMAIN_SUFFIX;

/// Spawns a loopback TLS 1.3 mock sandbox agent presenting `agent`'s self-signed Ed25519 leaf
/// certificate and serving `requests` sequential HTTP/1.1 requests via `handler(first_line, body)`.
///
/// Returns `(loopback_addr, ratls_spki_sha256, join_handle)`.
///
/// # Panics
///
/// Panics if binding loopback TCP or building the test TLS configuration fails.
pub fn spawn_mock_agent<F>(
    agent: &SandboxOwnerKey,
    requests: usize,
    handler: F,
) -> (SocketAddr, [u8; 32], JoinHandle<()>)
where
    F: Fn(&str, &[u8]) -> String + Send + 'static,
{
    let agent_cert = agent.self_signed_client_cert_der();
    let agent_key = agent.pkcs8_private_key_der();
    let provider = Arc::new(crate::tls::provider());
    let algs = provider.signature_verification_algorithms;
    let leaf = inspect_leaf(agent_cert.as_ref(), &algs).expect("valid synthetic leaf");
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 supported")
            .with_no_client_auth()
            .with_single_cert(vec![agent_cert], agent_key)
            .expect("valid synthetic server cert"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        listener.local_addr().expect("local addr").port(),
    );
    let handle = std::thread::spawn(move || {
        for _ in 0..requests {
            let (sock, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
            let mut tls = StreamOwned::new(conn, sock);
            let mut req_buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            let mut header_end = None;
            let mut expected_total = None;
            while expected_total.is_none_or(|want| req_buf.len() < want) {
                match tls.read(&mut tmp) {
                    Ok(n) if n > 0 => req_buf.extend_from_slice(&tmp[..n]),
                    _ => break,
                }
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = std::str::from_utf8(&req_buf[..pos]).expect("utf8 head");
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    header_end = Some(pos);
                    expected_total = Some(pos + 4 + cl);
                }
            }
            let Some(pos) = header_end else {
                continue;
            };
            let first_line = std::str::from_utf8(&req_buf[..pos])
                .expect("utf8 head")
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            let body = &req_buf[pos + 4..];
            let resp = handler(&first_line, body);
            drop(tls.write_all(resp.as_bytes()));
            tls.conn.send_close_notify();
            drop(tls.flush());
            drop(tls.sock.shutdown(std::net::Shutdown::Write));
            drop(tls.sock.set_read_timeout(Some(Duration::from_millis(500))));
            let mut drain = [0_u8; 256];
            while matches!(tls.sock.read(&mut drain), Ok(n) if n > 0) {}
        }
    });
    (addr, leaf.spki_sha256, handle)
}

/// Spawns a loopback TLS 1.3 mock `hermes-gate` presenting a realistic ECDSA P-256 self-signed
/// server certificate (`CN = <vm_id>`, SAN `<vm_id>.hermes.hippius.internal`, `serverAuth` EKU)
/// and serving `requests` sequential HTTP/1.1 requests via `handler(first_line, body)`.
///
/// Returns `(loopback_addr, gate_tls_cert_pem, gate_tls_spki_sha256, join_handle)`.
///
/// # Panics
///
/// Panics if binding loopback TCP or generating the test ECDSA P-256 certificate fails.
pub fn spawn_mock_hermes_gate<F>(
    vm_id: &str,
    requests: usize,
    handler: F,
) -> (SocketAddr, String, [u8; 32], JoinHandle<()>)
where
    F: Fn(&str, &[u8]) -> String + Send + 'static,
{
    let (cert_der, pkcs8_der, cert_pem, spki_sha) = generate_test_hermes_gate_cert(vm_id);
    let provider = Arc::new(crate::tls::provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 supported")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
            )
            .expect("valid synthetic hermes-gate server cert"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        listener.local_addr().expect("local addr").port(),
    );
    let handle = std::thread::spawn(move || {
        serve_mock_tls_http(&listener, &server_cfg, requests, &handler);
    });
    (addr, cert_pem, spki_sha, handle)
}

/// A fresh `hermes-gate` server certificate for `vm_id`, as [`spawn_mock_hermes_gate`] presents
/// one, with no server: `(gate_tls_cert_pem, gate_tls_spki_sha256)`. Each call draws a new key.
///
/// # Panics
///
/// Panics if generating the test ECDSA P-256 certificate fails.
pub fn test_hermes_gate_cert(vm_id: &str) -> (String, [u8; 32]) {
    let (_, _, cert_pem, spki_sha) = generate_test_hermes_gate_cert(vm_id);
    (cert_pem, spki_sha)
}

pub(crate) fn generate_test_hermes_gate_cert(vm_id: &str) -> (Vec<u8>, Vec<u8>, String, [u8; 32]) {
    let san_dns = format!("{vm_id}.{HERMES_GATE_DOMAIN_SUFFIX}");
    generate_test_cert(vm_id, &san_dns, TestCert::Authority)
}

/// Whether a test certificate says it is a certificate authority. webpki refuses one that
/// does as the certificate of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestCert {
    Authority,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "only this crate's own tests serve a leaf")
    )]
    Leaf,
}

/// A self-signed P-256 certificate for `san_dns`: its DER, its key's PKCS#8, its PEM, and
/// the SHA-256 of its `SubjectPublicKeyInfo`.
pub(crate) fn generate_test_cert(
    common_name: &str,
    san_dns: &str,
    kind: TestCert,
) -> (Vec<u8>, Vec<u8>, String, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate p256 key");
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse p256 key");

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
            encode_tlv(0x06, &[0x55, 0x04, 0x03]),
            encode_tlv(0x0c, common_name.as_bytes()),
        ]
        .concat(),
    );
    let name = encode_tlv(0x30, &encode_tlv(0x31, &cn_atav));
    let validity = encode_tlv(
        0x30,
        &[
            encode_tlv(0x17, b"250101000000Z"),
            encode_tlv(0x17, b"360101000000Z"),
        ]
        .concat(),
    );
    let bc_ext = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x13]),
            encode_tlv(0x01, &[0xff]),
            encode_tlv(0x04, &encode_tlv(0x30, &[])),
        ]
        .concat(),
    );
    let san_ext = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x11]),
            encode_tlv(
                0x04,
                &encode_tlv(0x30, &encode_tlv(0x82, san_dns.as_bytes())),
            ),
        ]
        .concat(),
    );
    let eku_srv = encode_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let eku_ext = encode_tlv(
        0x30,
        &[
            encode_tlv(0x06, &[0x55, 0x1d, 0x25]),
            encode_tlv(0x04, &encode_tlv(0x30, &eku_srv)),
        ]
        .concat(),
    );
    let exts = match kind {
        TestCert::Authority => vec![bc_ext, san_ext, eku_ext],
        TestCert::Leaf => vec![san_ext, eku_ext],
    };
    let exts = encode_tlv(0xa3, &encode_tlv(0x30, &exts.concat()));
    let tbs = encode_tlv(
        0x30,
        &[
            encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])),
            encode_tlv(0x02, &[0x07]),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki_der.clone(),
            exts,
        ]
        .concat(),
    );
    let sig = kp.sign(&rng, &tbs).expect("sign tbs");
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig.as_ref());
    let cert_der = encode_tlv(0x30, &[tbs, sig_alg, encode_tlv(0x03, &sig_bits)].concat());
    let b64 = Base64::encode_string(&cert_der);
    let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
    (
        cert_der,
        pkcs8.as_ref().to_vec(),
        cert_pem,
        spki_sha256(&spki_der),
    )
}

fn serve_mock_tls_http<F>(
    listener: &TcpListener,
    server_cfg: &Arc<ServerConfig>,
    requests: usize,
    handler: &F,
) where
    F: Fn(&str, &[u8]) -> String,
{
    for _ in 0..requests {
        let (sock, _) = listener.accept().expect("accept");
        let conn = ServerConnection::new(Arc::clone(server_cfg)).expect("server conn");
        let mut tls = StreamOwned::new(conn, sock);
        let mut req_buf = Vec::new();
        let mut tmp = [0_u8; 4096];
        let pos = loop {
            if let Some(p) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            let n = tls.read(&mut tmp).expect("read mock tls request");
            assert!(n > 0, "unexpected eof before http headers");
            req_buf.extend_from_slice(&tmp[..n]);
        };
        let head = std::str::from_utf8(&req_buf[..pos]).expect("utf8 head");
        let cl = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while req_buf.len() < pos + 4 + cl {
            let n = tls.read(&mut tmp).expect("read mock tls body");
            assert!(n > 0, "unexpected eof in http body");
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let first_line = std::str::from_utf8(&req_buf[..pos])
            .expect("utf8 head")
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        let body = &req_buf[pos + 4..];
        let resp = handler(&first_line, body);
        drop(tls.write_all(resp.as_bytes()));
        tls.conn.send_close_notify();
        drop(tls.flush());
        drop(tls.sock.shutdown(Shutdown::Write));
        drop(tls.sock.set_read_timeout(Some(Duration::from_millis(500))));
        let mut drain = [0_u8; 256];
        while matches!(tls.sock.read(&mut drain), Ok(n) if n > 0) {}
    }
}

fn write_unmasked_ws_frame(sock: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let len = payload.len();
    let mut frame = Vec::with_capacity(4 + len);
    frame.push(0x80 | opcode);
    if len <= 125 {
        frame.push(u8::try_from(len).expect("len <= 125"));
    } else {
        let len16 = u16::try_from(len).expect("mock bridge chunk <= 16 KiB");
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

/// Spawns a loopback RFC 6455 L4 WebSocket byte-tunnel bridge that verifies `?ticket=` on each of
/// `sessions` sequential connections, sends `{"type":"ready","window":2097152}`, and relays raw
/// L4 bytes bidirectionally to `agent_addr` without terminating inner RA-TLS.
///
/// # Panics
///
/// Panics if binding loopback TCP or reading the upgrade handshake fails in tests.
pub fn spawn_mock_ws_tunnel_bridge(
    agent_addr: SocketAddr,
    expected_ticket_prefix: &'static str,
    sessions: usize,
) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ws bridge");
    let port = listener.local_addr().expect("ws bridge addr").port();
    let handle = std::thread::spawn(move || {
        for _ in 0..sessions {
            let (mut ws_sock, _) = listener.accept().expect("accept ws");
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
            let first_line = head.lines().next().unwrap_or_default();
            assert!(
                first_line.contains(&format!("ticket={expected_ticket_prefix}")),
                "unexpected ws upgrade target: {first_line}"
            );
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
            drop(ws_sock.write_all(upgrade.as_bytes()));
            write_unmasked_ws_frame(&mut ws_sock, 0x01, br#"{"type":"ready","window":2097152}"#);

            let agent_tcp = TcpStream::connect(agent_addr).expect("connect mock agent");
            let mut agent_write = agent_tcp.try_clone().expect("clone agent tcp");
            let mut ws_write = ws_sock.try_clone().expect("clone ws tcp");

            let up = std::thread::spawn(move || {
                while let Some((opcode, payload)) = read_masked_ws_frame(&mut ws_sock) {
                    if opcode == 0x02 && agent_write.write_all(&payload).is_ok() {
                        drop(agent_write.flush());
                    }
                }
                drop(agent_write.shutdown(Shutdown::Write));
            });

            let mut down_buf = [0_u8; 16 * 1024];
            let mut agent_read = agent_tcp;
            while let Ok(n) = agent_read.read(&mut down_buf) {
                if n == 0 {
                    break;
                }
                write_unmasked_ws_frame(&mut ws_write, 0x02, &down_buf[..n]);
            }
            write_unmasked_ws_frame(&mut ws_write, 0x01, br#"{"type":"closed"}"#);
            drop(ws_write.shutdown(Shutdown::Both));
            up.join().expect("join ws uplink");
        }
    });
    (port, handle)
}
