//! `REPORT_DATA` preimages and SHA-512 bindings for App Engine evidence (`:9080`), RA-TLS
//! (`:9443` and X.509 boot extension), and workload guest-socket quotes (`/run/hippius/guest.sock`).

#![forbid(unsafe_code)]

use std::fmt;

use sha2::{Digest as _, Sha512};

use super::cbor::{Cbor, encode_canonical};
use super::grammar::is_object_name;

/// Byte length of an SEV-SNP `REPORT_DATA` field (`SHA-512` output).
pub const REPORT_DATA_LEN: usize = 64;

/// Domain tag of the plain-HTTP app-evidence `REPORT_DATA` binding.
pub const APP_EVIDENCE_REPORT_DOMAIN: &str = "HIPPIUS_APP_EVIDENCE_REPORT_V1";

/// Domain tag of the RA-TLS `REPORT_DATA` binding.
pub const APP_RA_TLS_REPORT_DOMAIN: &str = "HIPPIUS_APP_RA_TLS_REPORT_V1";

/// Domain tag of the workload guest-socket quote `REPORT_DATA` binding.
pub const APP_WORKLOAD_QUOTE_REPORT_DOMAIN: &str = "HIPPIUS_APP_WORKLOAD_QUOTE_V1";

/// Maximum byte length of workload-supplied `user_data` in [`app_workload_quote`].
pub const MAX_WORKLOAD_USER_DATA_LEN: usize = 64;

/// Validated VM identifier matching `[a-z0-9-]{1,64}` (the cmdline's `hippius.vm_id` grammar).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmId(String);

impl VmId {
    /// Parses `s` if and only if it matches `[a-z0-9-]{1,64}`.
    pub fn parse(s: &str) -> Option<Self> {
        let ok = !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        ok.then(|| Self(s.to_owned()))
    }

    /// Returns the validated VM identifier slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn sha512_cbor_map(entries: Vec<(Cbor, Cbor)>, ctx: &str) -> Result<[u8; REPORT_DATA_LEN], String> {
    let preimage = encode_canonical(&Cbor::Map(entries))
        .map_err(|e| format!("{ctx} preimage: {}", e.as_str()))?;
    let mut out = [0_u8; REPORT_DATA_LEN];
    out.copy_from_slice(&Sha512::digest(&preimage));
    Ok(out)
}

/// Computes the expected 64-byte `REPORT_DATA` for plain-HTTP app evidence
/// (`HIPPIUS_APP_EVIDENCE_REPORT_V1`).
///
/// # Errors
///
/// Returns an error if canonical CBOR encoding of the preimage fails.
pub fn app_evidence(
    nonce: &[u8; 32],
    vm_id: &VmId,
    compose_sha256: &[u8; 32],
    observation_cbor: &[u8],
) -> Result<[u8; REPORT_DATA_LEN], String> {
    sha512_cbor_map(
        vec![
            (
                Cbor::Text("compose_sha256".to_owned()),
                Cbor::Bytes(compose_sha256.to_vec()),
            ),
            (
                Cbor::Text("domain".to_owned()),
                Cbor::Text(APP_EVIDENCE_REPORT_DOMAIN.to_owned()),
            ),
            (Cbor::Text("nonce".to_owned()), Cbor::Bytes(nonce.to_vec())),
            (
                Cbor::Text("observation".to_owned()),
                Cbor::Bytes(observation_cbor.to_vec()),
            ),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(vm_id.as_str().to_owned()),
            ),
        ],
        "app_evidence",
    )
}

/// Computes the expected 64-byte `REPORT_DATA` for an RA-TLS report
/// (`HIPPIUS_APP_RA_TLS_REPORT_V1`), binding the leaf key's DER SPKI SHA-256 alongside `nonce`.
///
/// # Errors
///
/// Returns an error if canonical CBOR encoding of the preimage fails.
pub fn app_ra_tls(
    nonce: &[u8; 32],
    spki_sha256: &[u8; 32],
    vm_id: &VmId,
    compose_sha256: &[u8; 32],
    observation_cbor: &[u8],
) -> Result<[u8; REPORT_DATA_LEN], String> {
    sha512_cbor_map(
        vec![
            (
                Cbor::Text("compose_sha256".to_owned()),
                Cbor::Bytes(compose_sha256.to_vec()),
            ),
            (
                Cbor::Text("domain".to_owned()),
                Cbor::Text(APP_RA_TLS_REPORT_DOMAIN.to_owned()),
            ),
            (Cbor::Text("nonce".to_owned()), Cbor::Bytes(nonce.to_vec())),
            (
                Cbor::Text("observation".to_owned()),
                Cbor::Bytes(observation_cbor.to_vec()),
            ),
            (
                Cbor::Text("spki_sha256".to_owned()),
                Cbor::Bytes(spki_sha256.to_vec()),
            ),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(vm_id.as_str().to_owned()),
            ),
        ],
        "app_ra_tls",
    )
}

/// Computes the expected 64-byte `REPORT_DATA` for a workload guest-socket quote
/// (`HIPPIUS_APP_WORKLOAD_QUOTE_V1`).
///
/// # Errors
///
/// Returns an error if `service` is not a valid compose service name, `user_data` exceeds 64
/// bytes, or canonical CBOR encoding fails.
pub fn app_workload_quote(
    vm_id: &VmId,
    compose_sha256: &[u8; 32],
    service: &str,
    user_data: &[u8],
    observation_cbor: &[u8],
) -> Result<[u8; REPORT_DATA_LEN], String> {
    if !is_object_name(service) {
        return Err("app_workload_quote: invalid service name".to_owned());
    }
    if user_data.len() > MAX_WORKLOAD_USER_DATA_LEN {
        return Err(format!(
            "app_workload_quote: user_data {} bytes > {MAX_WORKLOAD_USER_DATA_LEN}",
            user_data.len()
        ));
    }
    sha512_cbor_map(
        vec![
            (
                Cbor::Text("compose_sha256".to_owned()),
                Cbor::Bytes(compose_sha256.to_vec()),
            ),
            (
                Cbor::Text("domain".to_owned()),
                Cbor::Text(APP_WORKLOAD_QUOTE_REPORT_DOMAIN.to_owned()),
            ),
            (
                Cbor::Text("observation".to_owned()),
                Cbor::Bytes(observation_cbor.to_vec()),
            ),
            (
                Cbor::Text("service".to_owned()),
                Cbor::Text(service.to_owned()),
            ),
            (
                Cbor::Text("user_data".to_owned()),
                Cbor::Bytes(user_data.to_vec()),
            ),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(vm_id.as_str().to_owned()),
            ),
        ],
        "app_workload_quote",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::hex;

    fn vm(s: &str) -> VmId {
        VmId::parse(s).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                let n = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                (n(p[0]) << 4) | n(p[1])
            })
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    #[test]
    fn vm_ids_are_validated() {
        assert_eq!(vm("hipc-app-1").to_string(), "hipc-app-1");
        for bad in ["", "VM-1", "vm_1", "vm-1\n", &"v".repeat(65)] {
            assert!(VmId::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn matches_known_answer_vectors_and_binds_every_field() {
        let compose = arr32("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
        let obs_start = unhex(
            "a5657374617465687374617274696e676672756e6e657265302e312e3067666f726569676e00687365727669636573806b7472616e73666f726d5f7601",
        );
        let rd_ev = app_evidence(&[0_u8; 32], &vm("hipc-app-1"), &compose, &obs_start).unwrap();
        assert_eq!(
            hex(&rd_ev),
            "9df2aa9dd175233193661f847bc202d921f849cfe2235b8c9e1ef294044e7857c7d053120684416cd05b4d8357b77f2c9555cc79ae5f6b89ca352b241048e166"
        );

        let spki = arr32("5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3");
        let rd_tls =
            app_ra_tls(&[0_u8; 32], &spki, &vm("hipc-app-1"), &compose, &obs_start).unwrap();
        assert_eq!(
            hex(&rd_tls),
            "0eb2a224152c0bce09ea5e5a176de3ab554e2e65d7af73367e8afd225adfd03eb8167f449efb9837572485d23991c9bfe7c465817a7e57fb173d8fec93d61119"
        );

        // Domain separation and per-field binding across all three layouts.
        let nonce = [0x11; 32];
        let base_ev = app_evidence(&nonce, &vm("vm-1"), &[0x22; 32], b"\xa0").unwrap();
        let base_tls = app_ra_tls(&nonce, &[0x33; 32], &vm("vm-1"), &[0x22; 32], b"\xa0").unwrap();
        let base_wq = app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &nonce, b"\xa0").unwrap();
        assert_ne!(&base_ev[..32], &nonce);
        assert_ne!(&base_tls[..32], &[0x33; 32]);
        assert_ne!(&base_wq[..32], &nonce);
        assert_ne!(base_ev, base_tls);
        assert_ne!(base_ev, base_wq);
        assert_ne!(base_tls, base_wq);

        assert_ne!(
            base_ev,
            app_evidence(&[0x99; 32], &vm("vm-1"), &[0x22; 32], b"\xa0").unwrap()
        );
        assert_ne!(
            base_tls,
            app_ra_tls(&nonce, &[0x99; 32], &vm("vm-1"), &[0x22; 32], b"\xa0").unwrap()
        );
        assert_ne!(
            base_wq,
            app_workload_quote(&vm("vm-2"), &[0x22; 32], "web", &nonce, b"\xa0").unwrap()
        );
        assert_ne!(
            base_wq,
            app_workload_quote(&vm("vm-1"), &[0x99; 32], "web", &nonce, b"\xa0").unwrap()
        );
        assert_ne!(
            base_wq,
            app_workload_quote(&vm("vm-1"), &[0x22; 32], "worker", &nonce, b"\xa0").unwrap()
        );
        assert_ne!(
            base_wq,
            app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &[0x99; 32], b"\xa0").unwrap()
        );
        assert_ne!(
            base_wq,
            app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &nonce, b"\xa1").unwrap()
        );

        // Bounds on workload quote inputs.
        assert!(app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &[], b"\xa0").is_ok());
        assert!(app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &[0x55; 64], b"\xa0").is_ok());
        assert!(app_workload_quote(&vm("vm-1"), &[0x22; 32], "web", &[0x55; 65], b"\xa0").is_err());
        assert!(app_workload_quote(&vm("vm-1"), &[0x22; 32], "_bad", &nonce, b"\xa0").is_err());
    }
}
