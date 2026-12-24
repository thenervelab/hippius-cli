//! The one place the crate names its rustls crypto provider.
//!
//! Every TLS client, verifier and test server here uses aws-lc-rs: the workspace builds rustls
//! with the `aws_lc_rs` feature only, and CI fails if rustls's `ring` feature comes back. The
//! aws-lc-rs provider offers the X25519MLKEM768 hybrid post-quantum key exchange first; a peer
//! that does not support it agrees on a classical group (X25519, P-256 or P-384) instead. The
//! console API client reports that for `api.hippius.com`, through its own TLS connector
//! (`connector`); no connection is refused for it.
//!
//! Two ways in:
//! - `provider` builds the provider for the console API client's config and the custom
//!   RA-TLS, hermes and sandbox ones, which name it explicitly.
//! - [`install_default`] makes it rustls's process default. The other ureq agents take no
//!   provider of their own: ureq (built with `rustls-no-provider`) uses the process default and panics
//!   when there is none. Every public function that builds a ureq agent or a TLS client config
//!   calls it first, and so does the `hippius` binary's `main`.

pub(crate) mod connector;

use rustls::crypto::CryptoProvider;

/// Returns rustls's aws-lc-rs `CryptoProvider`: its default cipher suites, key exchange groups
/// (X25519MLKEM768 first, then the classical ones in rustls's order), signature verification
/// algorithms, random source and key loader.
///
/// Builds a fresh value on each call; it does not install a process-wide default.
pub(crate) fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Installs the aws-lc-rs provider as rustls's process-default `CryptoProvider`, unless one is
/// already installed.
///
/// Idempotent and cheap after the first call: it reads the default and returns. A program that
/// installed its own provider first keeps it, and this crate's ureq agents then use that one,
/// except the console API client's, which names the crate's own.
/// Takes no lock of its own: rustls keeps the default in a `OnceLock`, so two threads racing
/// here install one provider between them.
pub fn install_default() {
    if CryptoProvider::get_default().is_none() {
        // An `Err` hands back this provider because another thread installed a default between
        // the check and here; that default stays, as the doc above says.
        drop(provider().install_default());
    }
}

#[cfg(test)]
pub(crate) mod tests;
