//! The one place the crate names its rustls crypto provider.
//!
//! Every TLS client, verifier and test server here uses *ring*: the workspace builds rustls
//! with the `ring` feature only, so aws-lc-rs and its C build stay out of the tree.

use rustls::crypto::CryptoProvider;

/// Returns rustls's *ring* `CryptoProvider`: its default cipher suites, key exchange groups
/// (X25519, P-256, P-384), signature verification algorithms, random source and key loader.
///
/// Builds a fresh value on each call; it does not install a process-wide default.
#[expect(
    deprecated,
    reason = "rustls 0.23.48 deprecates ring's default_provider for lacking post-quantum key \
              exchange, and 0.23.49 offers no other public way to build the ring provider \
              (its signature algorithms, random source and key loader are private); remove \
              once the provider choice (ring or aws-lc-rs) is settled"
)]
pub(crate) fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}
