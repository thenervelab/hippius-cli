//! The TLS link of the console API client's connector chain.
//!
//! It does what ureq 3.6's `RustlsConnector` does (`src/tls/rustls.rs`), and one thing more:
//! after the handshake it records which key exchange group the connection agreed on, which
//! ureq gives no way to read. [`Client`](crate::Client) turns that record into a warning when
//! `api.hippius.com` agreed on a classical group. The other TLS clients of the crate do not
//! warn: the RA-TLS, hermes and sandbox peers are still classical, so it would fire on every
//! run, and the other ureq agents are outside what this warning covers.
//!
//! [`client_config`] with [`web_roots`] must stay what ureq builds for an agent with no TLS
//! settings of its own, or the API client would verify certificates differently from the
//! crate's other ureq agents. Nothing fails when ureq changes its own, so compare the two on
//! every ureq upgrade.
//!
//! This uses `ureq::unversioned`, which ureq keeps out of its semver promise: a ureq upgrade
//! may need it updated, and the build says so.

use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, StreamOwned};
use ureq::http::Uri;
use ureq::unversioned::transport::time::{Duration, Instant};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport,
    TransportAdapter,
};

use crate::tls::provider;

/// The one host whose classical key exchange is warned about: it is known to accept the hybrid
/// group, so a classical result is unexpected.
const WARNED_HOST: &str = "api.hippius.com";

/// The bundled web roots, as ureq's `rustls-webpki-roots` feature trusts them.
pub(crate) fn web_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// The client config of the API connection: the crate's [`provider`], every TLS version rustls
/// has, `roots`, and no client certificate.
pub(crate) fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(rustls::ALL_VERSIONS)
            .expect("the aws-lc-rs provider supports every TLS version")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The warning for a connection to `host` that agreed on `group`; `None` for the hybrid group,
/// for a handshake that named no group, and for any host but `api.hippius.com`.
fn classical_fallback_warning(host: &str, group: Option<NamedGroup>) -> Option<String> {
    let group = group.filter(|group| *group != NamedGroup::X25519MLKEM768)?;
    (host == WARNED_HOST).then(|| {
        format!(
            "the connection to `{host}` agreed on the classical key exchange `{group:?}`, not \
             the post-quantum hybrid `X25519MLKEM768`: a recording of this session could be \
             decrypted by a future quantum computer"
        )
    })
}

/// A host, and the key exchange group a handshake with it agreed on.
type Handshake = (String, Option<NamedGroup>);

/// The handshakes of one client's connections since the last take: each host, and the group
/// agreed with it. Shared between the client and its connector.
#[derive(Debug, Clone, Default)]
pub(crate) struct Handshakes(Arc<Mutex<Vec<Handshake>>>);

impl Handshakes {
    fn record(&self, host: &str, group: Option<NamedGroup>) {
        // A push cannot leave the list half written, so a poisoned lock is still usable.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((host.to_owned(), group));
    }

    /// Takes the handshakes recorded since the last take, and returns the warning of each
    /// that has one, in the order they were made.
    pub(crate) fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
            .into_iter()
            .filter_map(|(host, group)| classical_fallback_warning(&host, group))
            .collect()
    }
}

/// Wraps each `https` connection in TLS and records the handshake in [`Handshakes`].
#[derive(Debug)]
pub(crate) struct TlsConnector {
    config: Arc<ClientConfig>,
    handshakes: Handshakes,
}

impl TlsConnector {
    pub(crate) fn new(config: Arc<ClientConfig>, handshakes: Handshakes) -> Self {
        Self { config, handshakes }
    }

    fn wrap<In: Transport>(
        &self,
        details: &ConnectionDetails<'_>,
        transport: In,
    ) -> Result<Either<In, TlsTransport>, ureq::Error> {
        // A plain `http` origin, or a connection that is TLS already, goes on as it is.
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Either::A(transport));
        }
        let host = bare_host(details.uri);
        let name = ServerName::try_from(host)
            .map_err(|_| ureq::Error::Tls("Rustls invalid dns name error"))?
            .to_owned();
        let mut conn = ClientConnection::new(Arc::clone(&self.config), name)?;
        let mut sock = TransportAdapter::new(transport.boxed(), Arc::clone(&details.current_time));
        sock.set_timeout(remaining(
            details.timeout,
            details.now,
            (details.current_time)(),
        ));
        conn.complete_io(&mut sock)?;
        self.handshakes.record(
            host,
            conn.negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
        );
        Ok(Either::B(TlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned { conn, sock },
        }))
    }
}

impl<In: Transport> Connector<In> for TlsConnector {
    type Out = Either<In, TlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        chained
            .map(|transport| self.wrap(details, transport))
            .transpose()
    }
}

/// The host of `uri` as a server name is written: `Uri::host` keeps the brackets of an IPv6
/// address. Empty for a `uri` without one, which no server name accepts.
fn bare_host(uri: &Uri) -> &str {
    uri.host()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
}

/// What is left at `now` of `timeout`, whose budget runs from `started`: DNS, TCP and a proxy
/// `CONNECT` have spent part of it before the handshake. ureq's own connector does this with a
/// method it does not export.
fn remaining(mut timeout: NextTimeout, started: Instant, now: Instant) -> NextTimeout {
    if let (Duration::Exact(limit), Instant::Exact(started), Instant::Exact(now)) =
        (timeout.after, started, now)
    {
        timeout.after =
            Duration::Exact(limit.saturating_sub(now.saturating_duration_since(started)));
    }
    timeout
}

/// A TLS connection over the transport it was chained onto.
pub(crate) struct TlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTransport")
            .field("chained", &self.stream.sock.inner())
            .finish_non_exhaustive()
    }
}

impl Transport for TlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.sock.set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.sock.set_timeout(timeout);
        let amount = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.sock.get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
