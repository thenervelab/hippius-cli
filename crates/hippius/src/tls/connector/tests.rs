//! The pure parts of the API connector. Its handshakes are tested through a `Client`
//! (`client/tests.rs`).

use std::net::TcpListener;
use std::sync::{Arc, Mutex, mpsc};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::TcpConnector;

use super::*;
use crate::sandbox::test_support::{TestCert, generate_test_cert};
use crate::tls::tests::LoopbackServer;

#[test]
fn only_a_classical_group_with_the_api_host_has_a_warning() {
    for group in [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ] {
        let warning = classical_fallback_warning("api.hippius.com", Some(group))
            .expect("a classical group is warned about");
        assert!(warning.contains(&format!("`{group:?}`")), "{warning}");
        for host in ["s3.hippius.com", "api.hippius.com.example", "127.0.0.1", ""] {
            assert_eq!(
                classical_fallback_warning(host, Some(group)),
                None,
                "{host}"
            );
        }
    }
    let hybrid = Some(NamedGroup::X25519MLKEM768);
    assert_eq!(classical_fallback_warning("api.hippius.com", hybrid), None);
    assert_eq!(classical_fallback_warning("api.hippius.com", None), None);
}

#[test]
fn a_bare_host_has_no_ipv6_brackets() {
    for (uri, host) in [
        ("https://api.hippius.com:443/x", "api.hippius.com"),
        ("https://[::1]:8443/", "::1"),
        ("/path", ""),
    ] {
        assert_eq!(bare_host(&Uri::from_static(uri)), host, "{uri}");
    }
}

#[test]
fn the_time_already_spent_comes_off_the_handshake_timeout() {
    let started = std::time::Instant::now();
    let at = |ms| Instant::Exact(started + std::time::Duration::from_millis(ms));
    let budget = |after| NextTimeout {
        after,
        ..NextTimeout::default()
    };
    for (now, left) in [(0, 100), (30, 70), (300, 0)] {
        let timeout = remaining(budget(Duration::from_millis(100)), at(0), at(now));
        assert_eq!(timeout.after, Duration::from_millis(left), "{now}");
    }
    let unbounded = remaining(budget(Duration::NotHappening), at(0), at(30));
    assert_eq!(unbounded.after, Duration::NotHappening);
}

/// The last link of a test chain: keeps the `Debug` of each transport it is handed, and
/// whether it says it is TLS.
#[derive(Debug)]
struct Describe(Arc<Mutex<Vec<(String, bool)>>>);

impl<In: Transport> Connector<In> for Describe {
    type Out = In;

    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<In>, ureq::Error> {
        let mut seen = self.0.lock().expect("no test panics with the lock");
        seen.extend(
            chained
                .iter()
                .map(|transport| (format!("{transport:?}"), transport.is_tls())),
        );
        Ok(chained)
    }
}

#[test]
fn the_connector_and_its_transport_have_a_debug_form() {
    crate::tls::install_default();
    let server =
        LoopbackServer::trusted(rustls::crypto::aws_lc_rs::kx_group::X25519, "localhost", 1);
    let mut roots = RootCertStore::empty();
    roots
        .add(server.cert_der.clone().into())
        .expect("the test certificate is a trust anchor");
    let tls = TlsConnector::new(client_config(roots), Handshakes::default());
    assert!(format!("{tls:?}").starts_with("TlsConnector {"), "{tls:?}");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connector = ().chain(TcpConnector::default()).chain(tls).chain(Describe(Arc::clone(&seen)));
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::with_parts(config, connector, DefaultResolver::default());
    let answer = agent
        .get(format!("https://localhost:{}/", server.addr.port()))
        .call()
        .expect("an answer");
    assert_eq!(answer.status(), 200);
    let seen = seen.lock().expect("no test panics with the lock").clone();
    assert!(
        matches!(seen.as_slice(), [(debug, true)] if debug.starts_with("B(TlsTransport {")),
        "{seen:?}"
    );
    drop(answer);
    drop(agent);
    server.join();
}

/// Sends a request over the transport it is handed, and keeps what `await_input` says of the
/// answer and of the close after it, then what `is_open` says of the closed connection.
#[derive(Debug)]
struct Drain {
    closed: Mutex<mpsc::Receiver<()>>,
    seen: Arc<Mutex<Vec<bool>>>,
}

impl<In: Transport> Connector<In> for Drain {
    type Out = In;

    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<In>, ureq::Error> {
        let Some(mut transport) = chained else {
            return Ok(None);
        };
        let timeout = NextTimeout {
            after: Duration::from_secs(10),
            ..NextTimeout::default()
        };
        let request = b"GET / HTTP/1.1\r\n\r\n";
        transport.buffers().output()[..request.len()].copy_from_slice(request);
        transport.transmit_output(request.len(), timeout)?;
        let answered = transport.await_input(timeout)?;
        let after_close = transport.await_input(timeout)?;
        self.closed
            .lock()
            .expect("no test panics with the lock")
            .recv()
            .expect("the server says when it has closed");
        self.seen
            .lock()
            .expect("no test panics with the lock")
            .extend([answered, after_close, transport.is_open()]);
        Ok(Some(transport))
    }
}

#[test]
fn the_transport_says_when_the_server_has_closed() {
    crate::tls::install_default();
    let (cert, key, _, _) = generate_test_cert("localhost", "localhost", TestCert::Leaf);
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .expect("the provider has the default versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .expect("the generated certificate matches its key"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let port = listener
        .local_addr()
        .expect("a bound listener has an address")
        .port();
    let (closed_sender, closed) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept the test connection");
        let mut conn = ServerConnection::new(server_config).expect("a server connection");
        let mut stream = rustls::Stream::new(&mut conn, &mut socket);
        let mut request = [0_u8; 4096];
        assert!(stream.read(&mut request).expect("a request") > 0);
        stream.write_all(b"answer").expect("the client reads");
        conn.send_close_notify();
        conn.complete_io(&mut socket).expect("the client reads");
        drop(socket);
        closed_sender
            .send(())
            .expect("the test waits for the close");
    });
    let mut roots = RootCertStore::empty();
    roots
        .add(cert.into())
        .expect("the test certificate is a trust anchor");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let drain = Drain {
        closed: Mutex::new(closed),
        seen: Arc::clone(&seen),
    };
    let connector = ()
        .chain(TcpConnector::default())
        .chain(TlsConnector::new(
            client_config(roots),
            Handshakes::default(),
        ))
        .chain(drain);
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::with_parts(config, connector, DefaultResolver::default());
    // The connection is spent by then, so the request itself has no answer.
    let answer = agent.get(format!("https://localhost:{port}/")).call();
    assert!(answer.is_err(), "{answer:?}");
    let seen = seen.lock().expect("no test panics with the lock").clone();
    assert_eq!(seen, [true, false, false]);
    server.join().expect("the server thread does not panic");
}
