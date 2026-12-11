//! Loopback TLS 1.3 mock sandbox agent for `hippius-cli` tests (`feature = "test-support"`).

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::SandboxOwnerKey;
use crate::app_verify::ratls::inspect_leaf;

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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
                let n = tls.read(&mut tmp).expect("read request");
                req_buf.extend_from_slice(&tmp[..n]);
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
            let pos = header_end.expect("header end");
            let first_line = std::str::from_utf8(&req_buf[..pos])
                .expect("utf8 head")
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            let body = &req_buf[pos + 4..];
            let resp = handler(&first_line, body);
            tls.write_all(resp.as_bytes()).expect("write response");
            tls.conn.send_close_notify();
            drop(tls.flush());
            drop(tls.sock.shutdown(std::net::Shutdown::Write));
            drop(
                tls.sock
                    .set_read_timeout(Some(std::time::Duration::from_millis(500))),
            );
            let mut drain = [0_u8; 256];
            while matches!(tls.sock.read(&mut drain), Ok(n) if n > 0) {}
        }
    });
    (addr, leaf.spki_sha256, handle)
}
