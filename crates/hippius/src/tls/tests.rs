//! The loopback server these tests and the API connector's (`connector/tests.rs`) use, and
//! the tests of the provider.
//!
//! The provider offers X25519MLKEM768 first, and every TLS client of the crate (the five ureq
//! agents and the custom configs) negotiates it against a server that accepts nothing else.
//! Each ureq agent runs in a fresh process, which proves its entry point installs the default
//! provider; the custom configs name the provider themselves, so their install call is not
//! what these tests check.
//!
//! The hybrid-only server accepts TLS 1.2 and 1.3 and only that group, so a client that does not
//! offer it fails the handshake with `NoKxGroupsInCommon` and the server reports no group. Its
//! certificate is not one the ureq agents trust: their requests fail after the key exchange,
//! so those tests read the group from the server's side.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection};

use super::*;
use crate::sandbox::test_support::{TestCert, generate_test_cert, generate_test_hermes_gate_cert};
use crate::source::{Given, Source};

/// The common name of the server's certificate, which the hermes trust checks.
pub(crate) const PQ_SERVER_VM_ID: &str = "pq-only-gate";

/// How long one side of a test handshake waits on the other before it gives up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What the server answers a request with, when the client sends one.
pub(crate) const ANSWER: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

/// A loopback TLS 1.2 and 1.3 server with the key exchange groups it is given.
pub(crate) struct LoopbackServer {
    /// Where it listens.
    pub(crate) addr: SocketAddr,
    /// Its certificate, for a root store.
    pub(crate) cert_der: Vec<u8>,
    /// Its certificate as PEM, for the hermes trust.
    pub(crate) cert_pem: String,
    /// The SHA-256 of its certificate's `SubjectPublicKeyInfo`, for the hermes pin.
    pub(crate) spki_sha256: [u8; 32],
    /// One entry per accepted connection: the group its handshake agreed on, `None` when the
    /// handshake failed before one was chosen.
    groups: mpsc::Receiver<Option<NamedGroup>>,
    thread: JoinHandle<()>,
}

impl LoopbackServer {
    /// Starts a server whose only group is X25519MLKEM768, for `connections` connections,
    /// one after the other, with the certificate the hermes trust checks.
    pub(crate) fn pq_only(connections: usize) -> Self {
        Self::spawn(
            vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            generate_test_hermes_gate_cert(PQ_SERVER_VM_ID),
            connections,
        )
    }

    /// Starts a server whose only group is `group`, with a certificate for `host` that a
    /// root store holding it accepts.
    pub(crate) fn trusted(
        group: &'static dyn rustls::crypto::SupportedKxGroup,
        host: &str,
        connections: usize,
    ) -> Self {
        Self::spawn(
            vec![group],
            generate_test_cert(host, host, TestCert::Leaf),
            connections,
        )
    }

    fn spawn(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        (cert_der, pkcs8_der, cert_pem, spki_sha256): (Vec<u8>, Vec<u8>, String, [u8; 32]),
        connections: usize,
    ) -> Self {
        let mut provider = provider();
        provider.kx_groups = groups;
        let cert_der_copy = cert_der.clone();
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
                .expect("the aws-lc-rs provider supports TLS 1.2 and 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
                )
                .expect("the generated certificate matches its key"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = listener
            .local_addr()
            .expect("a bound listener has an address");
        let (sender, groups) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            for _ in 0..connections {
                let (mut socket, _) = listener.accept().expect("accept a test connection");
                socket
                    .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
                    .expect("set a read timeout");
                let mut conn =
                    ServerConnection::new(Arc::clone(&config)).expect("a server connection");
                // The client may refuse the certificate and close: the group is chosen by
                // then, which is all this reports.
                while conn.is_handshaking() && conn.complete_io(&mut socket).is_ok() {}
                let group = conn
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name);
                sender.send(group).expect("the test waits for every group");
                // A client whose handshake completed may send requests: each gets one answer
                // until it closes.
                let mut stream = rustls::Stream::new(&mut conn, &mut socket);
                let mut request = [0_u8; 4096];
                while stream.read(&mut request).is_ok_and(|read| read > 0)
                    && stream.write_all(ANSWER.as_bytes()).is_ok()
                {}
            }
        });
        Self {
            cert_der: cert_der_copy,
            addr,
            cert_pem,
            spki_sha256,
            groups,
            thread,
        }
    }

    /// The group the next connection agreed on.
    pub(crate) fn next_group(&self) -> Option<NamedGroup> {
        self.groups
            .recv_timeout(HANDSHAKE_TIMEOUT)
            .expect("the server reports every connection it accepts")
    }

    /// Waits for the server to finish its connections.
    pub(crate) fn join(self) {
        self.thread
            .join()
            .expect("the server thread does not panic");
    }
}

/// Runs a handshake with `config` against `server` and returns the group the client saw.
pub(crate) fn client_handshake_group(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    server: &LoopbackServer,
) -> Option<NamedGroup> {
    let mut socket = TcpStream::connect(server.addr).expect("connect to the test server");
    socket
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .expect("set a read timeout");
    let mut conn = ClientConnection::new(config, server_name).expect("a client connection");
    // A verifier that refuses the test certificate ends the handshake after the key exchange.
    while conn.is_handshaking() && conn.complete_io(&mut socket).is_ok() {}
    conn.negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
}

/// The server name the custom configs connect to the test server with.
pub(crate) fn loopback_name() -> ServerName<'static> {
    ServerName::try_from("127.0.0.1").expect("an IP address is a server name")
}

#[test]
fn provider_offers_the_hybrid_post_quantum_group_first() {
    let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "{groups:?}"
    );
}

#[test]
fn install_default_installs_aws_lc_rs_and_is_idempotent() {
    install_default();
    install_default();
    let installed = CryptoProvider::get_default().expect("install_default installed one");
    assert_eq!(
        installed.kx_groups.first().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}

/// Names the one ureq entry point [`one_ureq_entry_point`] runs, in a child process.
const ENTRY_POINT_VAR: &str = "HIPPIUS_TLS_TEST_ENTRY_POINT";

/// A test entry point: its name, and a call of it against an `https://` origin.
type EntryPoint = (&'static str, fn(&str));

/// Each public function that builds a ureq agent, by name, called against `origin`. Each one
/// fails: the server's certificate is not trusted.
const UREQ_ENTRY_POINTS: [EntryPoint; 5] = [
    ("api", |origin| {
        let given = Given {
            value: origin.to_owned(),
            source: Source::Flag("--api-url"),
        };
        let client = crate::Client::unauthenticated(&given, HANDSHAKE_TIMEOUT)
            .expect("a loopback https origin is valid");
        assert!(client.send(&crate::Request::get("/api/")).is_err());
    }),
    ("download", |origin| {
        let allowed = crate::download::Allowed::AlsoOrigin(origin.to_owned());
        let url = format!("{origin}/x");
        assert!(crate::download::fetch(&url, &allowed, 16, HANDSHAKE_TIMEOUT).is_err());
    }),
    ("fetch", |origin| {
        let url = format!("{origin}/x");
        assert!(crate::app_verify::fetch::fetch_public_url(&url, 16, HANDSHAKE_TIMEOUT).is_err());
    }),
    ("backup", |origin| {
        let root = std::env::temp_dir().join(format!("hippius-tls-{}", std::process::id()));
        let spec = crate::seal::backup_export::ExportArtifactSpec {
            seq: 1,
            kind: "manifest.json".to_owned(),
            filename: None,
            bytes: 2,
            sha256_hex: "0".repeat(64),
            url: format!("{origin}/manifest.json"),
            expires_at: None,
        };
        let export = crate::seal::backup_export::download_and_verify_artifact(
            &spec,
            &root.join("export"),
            origin,
            HANDSHAKE_TIMEOUT,
        );
        drop(fs::remove_dir_all(&root));
        assert!(export.is_err());
    }),
    ("tunnel", |origin| {
        let url = origin.replacen("https://", "wss://", 1);
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let tunnel = crate::sandbox::ws_tunnel::WsByteStream::connect(&url, "ticket", deadline);
        assert!(tunnel.is_err());
    }),
];

/// Runs each ureq entry point in a process of its own, where no test has installed a default
/// provider yet: an entry point that does not install it makes ureq panic there, and one that
/// does negotiates the hybrid group.
#[test]
fn every_ureq_agent_installs_the_provider_and_negotiates_the_hybrid_group() {
    let test_binary = std::env::current_exe().expect("the test binary has a path");
    for (name, _) in UREQ_ENTRY_POINTS {
        let mut command = std::process::Command::new(&test_binary);
        command
            .args(["--exact", "tls::tests::one_ureq_entry_point", "--nocapture"])
            .env(ENTRY_POINT_VAR, name);
        // A proxy from the environment would take the connection away from the server.
        for proxy in crate::client::PROXY_VARIABLES {
            command.env_remove(proxy);
        }
        let child = command.output().expect("run the test binary");
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{name}: {stdout}{stderr}"
        );
    }
}

/// One ureq entry point, named by [`ENTRY_POINT_VAR`]; it does nothing when the variable is
/// unset, as in the parent test run.
#[test]
fn one_ureq_entry_point() {
    let Ok(name) = std::env::var(ENTRY_POINT_VAR) else {
        return;
    };
    assert!(
        CryptoProvider::get_default().is_none(),
        "a fresh test process has no default provider"
    );
    let (_, call) = UREQ_ENTRY_POINTS
        .into_iter()
        .find(|(known, _)| *known == name)
        .expect("the parent names a known entry point");
    let server = LoopbackServer::pq_only(1);
    call(&format!("https://{}", server.addr));
    assert_eq!(
        server.next_group(),
        Some(NamedGroup::X25519MLKEM768),
        "{name}"
    );
    server.join();
}

#[test]
fn the_ra_tls_and_hermes_configs_negotiate_the_hybrid_group() {
    let server = LoopbackServer::pq_only(4);

    let app = crate::app_verify::ratls::app_client_config().expect("the app config builds");
    assert_eq!(
        client_handshake_group(app, loopback_name(), &server),
        Some(NamedGroup::X25519MLKEM768),
        "app RA-TLS"
    );
    assert_eq!(server.next_group(), Some(NamedGroup::X25519MLKEM768));

    let evidence =
        crate::app_verify::ratls::evidence_client_config().expect("the evidence config builds");
    assert_eq!(
        client_handshake_group(evidence, loopback_name(), &server),
        Some(NamedGroup::X25519MLKEM768),
        "evidence RA-TLS"
    );
    assert_eq!(server.next_group(), Some(NamedGroup::X25519MLKEM768));

    // The hermes trust pins the server's own certificate, so this handshake completes.
    let hermes = crate::hermes_tunnel::build_hermes_tls_client(
        PQ_SERVER_VM_ID,
        &crate::hermes_tunnel::HermesGateTrust::CertPem {
            cert_pem: server.cert_pem.clone(),
            spki_sha256: server.spki_sha256,
        },
    )
    .expect("the test certificate passes the hermes checks");
    assert_eq!(
        client_handshake_group(hermes.config, hermes.server_name, &server),
        Some(NamedGroup::X25519MLKEM768),
        "hermes"
    );
    assert_eq!(server.next_group(), Some(NamedGroup::X25519MLKEM768));

    // The pinned-SPKI arm, which checks the server with its own verifier.
    let pinned = crate::hermes_tunnel::build_hermes_tls_client(
        PQ_SERVER_VM_ID,
        &crate::hermes_tunnel::HermesGateTrust::SpkiPin(server.spki_sha256),
    )
    .expect("a pin builds a config");
    assert_eq!(
        client_handshake_group(pinned.config, pinned.server_name, &server),
        Some(NamedGroup::X25519MLKEM768),
        "hermes pinned SPKI"
    );
    assert_eq!(server.next_group(), Some(NamedGroup::X25519MLKEM768));

    server.join();
}
