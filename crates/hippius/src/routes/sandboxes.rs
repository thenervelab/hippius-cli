//! Single-use confidential AMD SEV-SNP sandboxes: control-plane lifecycle routes (`list`,
//! `create`, `get`, `extend`, `delete`, and single-use L4 `tunnel-ticket` minting).
//!
//! Workload operations (`exec`, file transfer/listing/deletion, and `--env` secret delivery) never
//! send plaintext commands, files, or secrets through `api.hippius.com`; they verify the SEV-SNP
//! attestation report locally and establish end-to-end TLS 1.3 mTLS with the guest agent (over the
//! zero-install WebSocket L4 byte tunnel by default, or directly over the private network at
//! `https://<wt0_ip>:8443` with `--direct`).

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::routes::Route;
use crate::view::field;

routes! {
    /// Lists the account's confidential sandboxes.
    SANDBOXES: 0 = Route::get("/api/compute/sandboxes/").scoped().project();

    /// Launches a confidential sandbox.
    SANDBOX_CREATE: 0 = Route::post("/api/compute/sandboxes/").scoped().project();

    /// Reads one confidential sandbox, with its phases, private-network endpoint, attestation, and cost.
    SANDBOX: 1 = Route::get("/api/compute/sandboxes/{sandbox_id}/").scoped().project();

    /// Destroys a confidential sandbox at once and erases its disk key.
    SANDBOX_DELETE: 1 = Route::delete("/api/compute/sandboxes/{sandbox_id}/").scoped().project();

    /// Extends the TTL of an active sandbox.
    SANDBOX_EXTEND: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/extend/")
        .scoped()
        .project();

    /// Pauses a persistent sandbox, retaining its encrypted disk while halting CPU billing.
    SANDBOX_STOP: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/stop/")
        .scoped()
        .project();

    /// Resumes a paused persistent sandbox.
    SANDBOX_START: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/start/")
        .scoped()
        .project();

    /// Mints a short-lived single-use L4 WebSocket byte-tunnel ticket for a ready sandbox.
    SANDBOX_TUNNEL_TICKET: 1 = Route::post("/api/compute/sandboxes/{sandbox_id}/tunnel-ticket/")
        .scoped()
        .project()
        .reveals();
}

/// The body of [`SANDBOX_CREATE`]: sends the client's Ed25519 public key and only the launch
/// flags given, leaving defaults to the server (`ubuntu-24.04`, `small`, `900` seconds).
/// Environment variables are never sent to the control plane.
#[derive(Debug, Serialize)]
pub struct SandboxCreateBody<'a> {
    /// 64 lowercase hex digits of the client's Ed25519 public key bound into the guest kernel
    /// cmdline (`hippius.sandbox_owner_pk`).
    pub owner_ed25519_pk: &'a str,
    /// The base image template (`ubuntu-24.04`, `python-3.12`, `node-22`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<&'a str>,
    /// The VM size (`small`, `medium`, `large`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavor: Option<&'a str>,
    /// Optional two-letter ISO country code, such as `DE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<&'a str>,
    /// Lifetime in seconds (`60..=86400`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// When `true`, asks the control plane to mint a short-lived `NetBird` setup key for enrolling
    /// this client device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_netbird_setup_key: Option<bool>,
    /// When `true`, creates a persistent sandbox that can be paused (`stop`) and resumed (`start`);
    /// left out when `false` so ephemeral launches stay byte-identical.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub persistent: bool,
}

/// The body of [`SANDBOX_EXTEND`].
#[derive(Debug, Serialize)]
pub struct SandboxExtendBody {
    /// Seconds to add to the sandbox's lifetime (`>= 60`).
    pub ttl_seconds: u64,
}

vocabulary! {
    /// The `status` of a confidential sandbox, of the values a launch wait acts on.
    SandboxStatus {
        /// Ready to accept direct mTLS commands and file operations over `NetBird`.
        Ready = "ready",
        /// Agent heartbeat lost for more than 45 s; VM is kept alive and billed until its end.
        /// Reconnect resumes `ready`; `extend` returns 409; contact support for a manual credit
        /// request.
        Suspended = "suspended",
        /// Halted persistent sandbox with encrypted disk retained and CPU billing paused.
        Paused = "paused",
        /// Persistent sandbox resuming from `paused`.
        Starting = "starting",
        /// Provisioning or resuming before the guest agent connects.
        Provisioning = "provisioning",
        /// Reserved/unused in v1; delete transitions directly to stopped.
        Stopping = "stopping",
        /// Stopped and destroyed.
        Stopped = "stopped",
        /// Boot, attestation, or unrecoverable guest failure.
        Failed = "failed",
    }
}

/// Optional `NetBird` client enrollment block returned by [`SANDBOX_CREATE`] when the caller's
/// device is not yet enrolled or when `request_netbird_setup_key` was set.
///
/// `Debug` redacts `setup_key` and `command` so setup keys are never printed in debug output.
#[derive(Default, Deserialize)]
pub struct NetbirdSetupView {
    /// Whether the account already has an enrolled client device in `NetBird`.
    #[serde(default, deserialize_with = "field")]
    pub enrolled: Option<bool>,
    /// Short-lived `NetBird` setup key, when minted.
    #[serde(default, deserialize_with = "field")]
    pub setup_key: Option<String>,
    /// Lifetime of `setup_key` in seconds.
    #[serde(default, deserialize_with = "field")]
    pub expires_in: Option<u64>,
    /// `NetBird` management URL, when provided.
    #[serde(default, deserialize_with = "field")]
    pub management_url: Option<String>,
    /// Ready-to-run `netbird up --setup-key ...` enrollment command, when provided.
    #[serde(default, deserialize_with = "field")]
    pub command: Option<String>,
}

impl fmt::Debug for NetbirdSetupView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetbirdSetupView")
            .field("enrolled", &self.enrolled)
            .field("setup_key", &self.setup_key.as_ref().map(|_| "[REDACTED]"))
            .field("expires_in", &self.expires_in)
            .field("management_url", &self.management_url)
            .field("command", &self.command.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// SEV-SNP attestation block returned by [`SANDBOX`] for local verification and RA-TLS pinning.
#[derive(Debug, Default, Deserialize)]
pub struct SandboxAttestationView {
    /// Whether the control plane verified the SEV-SNP attestation.
    #[serde(default, deserialize_with = "field")]
    pub verified: Option<bool>,
    /// AMD EPYC product family (`Milan`, `Genoa`, `Turin`).
    #[serde(default, deserialize_with = "field")]
    pub product: Option<String>,
    /// 96 lowercase hex digits of the 48-byte SEV-SNP launch measurement.
    #[serde(default, deserialize_with = "field")]
    pub measurement: Option<String>,
    /// 64 lowercase hex digits of the guest agent's Ed25519 public key.
    #[serde(default, deserialize_with = "field")]
    pub agent_ed25519_pk: Option<String>,
    /// 64 lowercase hex digits of the SHA-256 of the guest RA-TLS leaf SPKI.
    #[serde(default, deserialize_with = "field")]
    pub ratls_spki_sha256: Option<String>,
    /// Base64-encoded DER of the guest's self-signed RA-TLS leaf certificate.
    #[serde(default, deserialize_with = "field")]
    pub ratls_cert_b64: Option<String>,
    /// Base64-encoded 32-byte X25519 KEM public key bound into `REPORT_DATA`.
    #[serde(default, deserialize_with = "field")]
    pub secrets_kem_pk_b64: Option<String>,
    /// Base64-encoded 1184-byte raw AMD SEV-SNP `AttestationReport`.
    #[serde(default, deserialize_with = "field")]
    pub snp_report_b64: Option<String>,
    /// Base64-encoded DER of the chip's AMD VCEK certificate.
    #[serde(default, deserialize_with = "field")]
    pub vcek_cert_b64: Option<String>,
    /// Measured guest kernel command line binding `hippius.sandbox_owner_pk` and
    /// `hippius.sandbox_nonce`.
    #[serde(default, deserialize_with = "field")]
    pub measured_cmdline: Option<String>,
    /// 64 lowercase hex digits of the 32-byte WS session `server_nonce` hashed into
    /// `REPORT_DATA`, when exposed separately from `hippius.sandbox_nonce`.
    #[serde(default, deserialize_with = "field")]
    pub attest_nonce: Option<String>,
}

/// A sandbox object returned by [`SANDBOX_CREATE`] or [`SANDBOX`], as far as launch waiting,
/// `NetBird` enrollment guidance, and local RA-TLS attestation verification decide on it.
#[derive(Debug, Default, Deserialize)]
pub struct SandboxView {
    /// The sandbox's public id (`sbx_...`).
    #[serde(default, deserialize_with = "field")]
    pub sandbox_id: Option<String>,
    /// Fallback id field (`id`), equal to `sandbox_id`.
    #[serde(default, deserialize_with = "field")]
    pub id: Option<String>,
    /// Underlying confidential VM identifier bound into `REPORT_DATA`.
    #[serde(default, deserialize_with = "field")]
    pub vm_id: Option<String>,
    /// Current lifecycle state.
    #[serde(default, deserialize_with = "field")]
    pub status: Option<SandboxStatus>,
    /// Terminal error description, when `status` is `failed`.
    #[serde(default, deserialize_with = "field")]
    pub error: Option<String>,
    /// 64 lowercase hex digits of the owner Ed25519 public key bound to this sandbox.
    #[serde(default, deserialize_with = "field")]
    pub owner_ed25519_pk: Option<String>,
    /// `NetBird` `wt0` IP address of the sandbox guest agent.
    #[serde(default, deserialize_with = "field")]
    pub wt0_ip: Option<String>,
    /// Direct RA-TLS mTLS endpoint URL (`https://<wt0_ip>:8443`).
    #[serde(default, deserialize_with = "field")]
    pub agent_endpoint: Option<String>,
    /// Optional `NetBird` client enrollment block returned at creation.
    #[serde(default, deserialize_with = "field")]
    pub netbird_setup: Option<NetbirdSetupView>,
    /// SEV-SNP attestation material returned on `GET /api/compute/sandboxes/<id>/`.
    #[serde(default, deserialize_with = "field")]
    pub attestation: Option<SandboxAttestationView>,
    /// Whether this sandbox is persistent (`stop` and `start` supported).
    #[serde(default, deserialize_with = "field")]
    pub persistent: Option<bool>,
    /// ISO-8601 timestamp when a persistent sandbox was paused, when present.
    #[serde(default, deserialize_with = "field")]
    pub paused_at: Option<String>,
}

impl SandboxView {
    /// The sandbox's identifier from `sandbox_id`, falling back to `id`.
    pub fn resolved_id(&self) -> Option<&str> {
        self.sandbox_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.id.as_deref().filter(|s| !s.is_empty()))
    }
}

/// Short-lived single-use L4 WebSocket tunnel ticket returned by [`SANDBOX_TUNNEL_TICKET`].
///
/// `Debug` redacts `ticket` and `Drop` clears its bytes in memory.
#[derive(Deserialize)]
pub struct SandboxTunnelTicketView {
    /// Single-use bearer ticket sent as `?ticket=<ticket>` on the WebSocket upgrade.
    pub ticket: String,
    /// WebSocket bridge URL (`wss://...`, or loopback `ws://127.0.0.1:...` in local tests).
    pub ws_url: String,
    /// Lifetime of `ticket` in seconds.
    pub expires_in: u64,
}

impl fmt::Debug for SandboxTunnelTicketView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxTunnelTicketView")
            .field("ticket", &"[REDACTED]")
            .field("ws_url", &self.ws_url)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl Drop for SandboxTunnelTicketView {
    fn drop(&mut self) {
        self.ticket.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::view::view_of;

    #[test]
    fn sandbox_bodies_serialize_only_given_fields_in_wire_order() {
        let pk = "aa".repeat(32);
        let bare = SandboxCreateBody {
            owner_ed25519_pk: &pk,
            template: None,
            flavor: None,
            region: None,
            ttl_seconds: None,
            request_netbird_setup_key: None,
            persistent: false,
        };
        assert_eq!(
            serde_json::to_string(&bare).unwrap(),
            format!(r#"{{"owner_ed25519_pk":"{pk}"}}"#)
        );

        let full = SandboxCreateBody {
            owner_ed25519_pk: &pk,
            template: Some("python-3.12"),
            flavor: Some("medium"),
            region: Some("DE"),
            ttl_seconds: Some(900),
            request_netbird_setup_key: Some(true),
            persistent: true,
        };
        assert_eq!(
            serde_json::to_string(&full).unwrap(),
            format!(
                r#"{{"owner_ed25519_pk":"{pk}","template":"python-3.12","flavor":"medium","region":"DE","ttl_seconds":900,"request_netbird_setup_key":true,"persistent":true}}"#
            )
        );

        let extend = SandboxExtendBody { ttl_seconds: 600 };
        assert_eq!(
            serde_json::to_string(&extend).unwrap(),
            r#"{"ttl_seconds":600}"#
        );
    }

    #[test]
    fn sandbox_views_read_statuses_ids_netbird_and_attestation() {
        for status in [
            "ready",
            "suspended",
            "paused",
            "starting",
            "provisioning",
            "stopping",
            "stopped",
            "failed",
            "pending",
            "booting",
            "attesting",
        ] {
            let parsed: SandboxView = view_of(&json!({
                "id": "sbx_fallback",
                "sandbox_id": "sbx_primary",
                "vm_id": "vm-sbx-1",
                "status": status,
                "owner_ed25519_pk": "aa".repeat(32),
                "wt0_ip": "100.64.0.10",
                "agent_endpoint": "https://100.64.0.10:8443",
                "error": "",
            }));
            assert_eq!(parsed.resolved_id(), Some("sbx_primary"));
            assert_eq!(parsed.wt0_ip.as_deref(), Some("100.64.0.10"));
            assert_eq!(
                parsed.agent_endpoint.as_deref(),
                Some("https://100.64.0.10:8443")
            );
            let st = parsed.status.unwrap();
            assert_eq!(st.as_str(), status);
            let is_other = matches!(status, "pending" | "booting" | "attesting");
            assert_eq!(matches!(st, SandboxStatus::Other(_)), is_other);
        }

        let with_setup: SandboxView = view_of(&json!({
            "id": "sbx_only",
            "netbird_setup": {
                "enrolled": false,
                "setup_key": "NB-SECRET-KEY",
                "expires_in": 600,
                "management_url": "https://netbird.hippius.com",
                "command": "netbird up --setup-key NB-SECRET-KEY",
            }
        }));
        assert_eq!(with_setup.resolved_id(), Some("sbx_only"));
        let nb = with_setup.netbird_setup.as_ref().unwrap();
        assert_eq!(nb.enrolled, Some(false));
        assert_eq!(nb.expires_in, Some(600));
        let dbg = format!("{nb:?}");
        assert!(!dbg.contains("NB-SECRET-KEY"), "{dbg}");

        let missing: SandboxView = view_of(&json!({}));
        assert_eq!(missing.resolved_id(), None);

        let ticket: SandboxTunnelTicketView = serde_json::from_value(json!({
            "ticket": "tkt_secret_value_123",
            "ws_url": "wss://api.hippius.com/ws/sandboxes/sbx_primary/tunnel",
            "expires_in": 60,
            "extra_ignored": true,
        }))
        .unwrap();
        assert_eq!(
            ticket.ws_url,
            "wss://api.hippius.com/ws/sandboxes/sbx_primary/tunnel"
        );
        assert_eq!(ticket.expires_in, 60);
        let ticket_dbg = format!("{ticket:?}");
        assert!(!ticket_dbg.contains("tkt_secret_value_123"), "{ticket_dbg}");
    }
}
