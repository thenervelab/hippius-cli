//! Hermes confidential agent instances (`/api/hermes/`): `SayGM` model catalog, instance
//! lifecycle, power control, inference usage and micro-USD spending caps, encrypted S3 snapshots
//! and restore, and single-use L4 `WebSocket` tunnel tickets.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::routes::{Change, Route};
use crate::view::{each, field, nested};

routes! {
    /// Lists available `SayGM` inference models, tiers, and per-million-token USD pricing.
    MODELS: 0 = Route::get("/api/hermes/models/").scoped().project();

    /// Lists the account's Hermes confidential agent instances.
    INSTANCES: 0 = Route::get("/api/hermes/instances/").scoped().project();

    /// Launches a Hermes confidential agent instance and returns its dashboard session token
    /// (shown once by the API, reusable across sessions until rotated).
    INSTANCE_CREATE: 0 = Route::post("/api/hermes/instances/")
        .scoped()
        .project()
        .reveals();

    /// Reads one Hermes instance, with its SEV-SNP attestation, model, backup bucket, and redaction counts.
    INSTANCE: 1 = Route::get("/api/hermes/instances/{vm_id}/").scoped().project();

    /// Updates a Hermes instance's default model or rotates its dashboard session token.
    INSTANCE_UPDATE: 1 = Route::patch("/api/hermes/instances/{vm_id}/")
        .scoped()
        .project()
        .reveals();

    /// Deletes a Hermes instance while retaining its encrypted S3 snapshots.
    INSTANCE_DELETE: 1 = Route::delete("/api/hermes/instances/{vm_id}/")
        .scoped()
        .project();

    /// Controls power (`start`, `stop`, `reboot`) on a Hermes instance.
    INSTANCE_POWER: 1 = Route::post("/api/hermes/instances/{vm_id}/power/")
        .scoped()
        .project();

    /// Reads Hermes `SayGM` inference usage, token counts, spend, caps, and per-model breakdown.
    USAGE: 0 = Route::get("/api/hermes/usage/").scoped().project();

    /// Reads Hermes monthly and daily `SayGM` inference spend caps in micro-USD (account-level).
    USAGE_LIMITS: 0 = Route::get("/api/hermes/usage/limits/").scoped();

    /// Updates Hermes monthly and daily `SayGM` inference spend caps in micro-USD (account-level).
    USAGE_LIMITS_UPDATE: 0 = Route::put("/api/hermes/usage/limits/").scoped();

    /// Lists encrypted S3 snapshots across all live and deleted Hermes instances.
    BACKUPS: 0 = Route::get("/api/hermes/backups/").scoped().project();

    /// Deletes an encrypted S3 snapshot and purges its stored S3 backup objects.
    BACKUP_DELETE: 1 = Route::delete("/api/hermes/backups/{snapshot_id}/")
        .scoped()
        .project();

    /// Lists encrypted S3 snapshots belonging to one Hermes instance.
    INSTANCE_BACKUPS: 1 = Route::get("/api/hermes/instances/{vm_id}/backups/")
        .scoped()
        .project();

    /// Creates an on-demand encrypted S3 snapshot of a Hermes instance.
    INSTANCE_BACKUP_CREATE: 1 = Route::post("/api/hermes/instances/{vm_id}/backups/")
        .scoped()
        .project();

    /// Restores a Hermes instance from an encrypted S3 snapshot.
    INSTANCE_RESTORE: 1 = Route::post("/api/hermes/instances/{vm_id}/restore/")
        .scoped()
        .project();

    /// Mints a short-lived single-use `WebSocket` byte-tunnel ticket to `hermes-gate`, which the
    /// backend reports runs inside the CVM.
    INSTANCE_SOCKETS: 1 = Route::post("/api/hermes/instances/{vm_id}/sockets/")
        .scoped()
        .project()
        .reveals();

    /// Mints a short-lived single-use guardian `WebSocket` unlock ticket for a sealed Hermes
    /// instance.
    INSTANCE_UNLOCK_TICKET: 1 = Route::post("/api/hermes/instances/{vm_id}/unlock-ticket/")
        .scoped()
        .project()
        .reveals();
}

/// Request body of [`INSTANCE_CREATE`].
#[derive(Debug, Serialize)]
pub struct HermesCreateBody<'a> {
    /// Optional human-readable instance label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    /// VM flavor code (`small`, `medium`, or `large`).
    pub flavor: &'a str,
    /// Optional region code, such as `FR` or `DE`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<&'a str>,
    /// Default `SayGM` model identifier, such as `claude-sonnet-5-5`.
    pub default_model: &'a str,
    /// Disk-key custody mode (`customer` when `--sealed` is set; omitted otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_mode: Option<&'a str>,
    /// 64 lowercase hex digits of the customer's Ed25519 guardian public key for `--sealed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardian_pubkey: Option<&'a str>,
    /// Optional `HOST:PORT` guardian endpoint for `--sealed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardian_endpoint: Option<&'a str>,
    /// Optional monthly `SayGM` spend cap in micro-USD (`1_000_000 = $1.00`), applied atomically at create.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_cap_micros: Option<u64>,
    /// Optional daily routine `SayGM` spend cap in micro-USD (`1_000_000 = $1.00`), applied atomically at create.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routine_daily_cap_micros: Option<u64>,
    /// Scheduled encrypted S3 snapshot cadence in seconds (`3600`, `21600`, `86400`, or `0` for off).
    pub backup_schedule_seconds: u32,
    /// Optional snapshot identifier to restore state from at launch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_from_snapshot_id: Option<&'a str>,
    /// Optional dashboard administrator login username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dashboard_username: Option<&'a str>,
}

/// Request body of [`INSTANCE_UPDATE`].
#[derive(Debug, Default, Serialize)]
pub struct HermesUpdateBody<'a> {
    /// New default `SayGM` model identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_model: Option<&'a str>,
    /// When `true`, rotates and returns a new one-time `dashboard_password`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotate_dashboard_password: bool,
}

/// Request body of [`INSTANCE_POWER`].
#[derive(Debug, Serialize)]
pub struct HermesPowerBody<'a> {
    /// Power transition (`start`, `stop`, or `reboot`).
    pub action: &'a str,
}

/// Request body of [`USAGE_LIMITS_UPDATE`].
#[derive(Debug, Default, Serialize)]
pub struct HermesUsageLimitsBody {
    /// Monthly spend cap in micro-USD (`1_000_000 = $1.00`), or `null` when cleared.
    #[serde(skip_serializing_if = "Change::is_keep")]
    pub monthly_cap_micros: Change<u64>,
    /// Daily routine spend cap in micro-USD (`1_000_000 = $1.00`), or `null` when cleared.
    #[serde(skip_serializing_if = "Change::is_keep")]
    pub routine_daily_cap_micros: Change<u64>,
}

/// Request body of [`INSTANCE_RESTORE`].
#[derive(Debug, Serialize)]
pub struct HermesRestoreBody<'a> {
    /// Encrypted S3 snapshot identifier to restore onto the instance.
    pub snapshot_id: &'a str,
}

/// Request body of [`INSTANCE_SOCKETS`].
#[derive(Debug, Serialize)]
pub struct HermesSocketTicketBody<'a> {
    /// Socket kind (`tunnel`).
    pub kind: &'a str,
}

/// Attestation fields read from a Hermes instance response.
#[derive(Debug, Default, Deserialize)]
pub struct HermesAttestationView {
    /// Whether the backend reports AMD SEV-SNP boot attestation as verified; the CLI receives no
    /// report and verifies nothing.
    #[serde(default, deserialize_with = "field")]
    pub verified: Option<bool>,
    /// Attestation verdict or status string.
    #[serde(default, deserialize_with = "field")]
    pub status: Option<String>,
    /// AMD EPYC processor family (`Milan`, `Genoa`, `Turin`).
    #[serde(default, deserialize_with = "field")]
    pub product: Option<String>,
    /// Hex-encoded SEV-SNP launch measurement.
    #[serde(default, deserialize_with = "field")]
    pub measurement: Option<String>,
    /// Optional 64-hex SHA-256 of the `SubjectPublicKeyInfo` the backend says is `hermes-gate`'s TLS
    /// key: an assertion, never a pin on its own.
    #[serde(default, deserialize_with = "field")]
    pub ratls_spki_sha256: Option<String>,
}

/// Secret-redaction counter summary read from a Hermes instance response.
#[derive(Debug, Default, Deserialize)]
pub struct HermesSecretStrippingView {
    /// Total count of secrets stripped before egress or persistence.
    #[serde(default, deserialize_with = "field")]
    pub redactions_total: Option<u64>,
}

/// View of a Hermes instance returned by [`INSTANCE_CREATE`], [`INSTANCE`], or [`INSTANCE_UPDATE`].
#[derive(Default, Deserialize)]
pub struct HermesInstanceView {
    /// Instance VM identifier.
    #[serde(default, deserialize_with = "field")]
    pub vm_id: Option<String>,
    /// Instance lifecycle status.
    #[serde(default, deserialize_with = "field")]
    pub status: Option<String>,
    /// Alternate state field when `status` is absent.
    #[serde(default, deserialize_with = "field")]
    pub state: Option<String>,
    /// Configured default `SayGM` model identifier.
    #[serde(default, deserialize_with = "field")]
    pub default_model: Option<String>,
    /// Alternate model field when `default_model` is absent.
    #[serde(default, deserialize_with = "field")]
    pub model: Option<String>,
    /// Optional public HTTPS URL (`https://hermes-<id>.<domain>`), when public access is active.
    #[serde(default, deserialize_with = "field")]
    pub public_url: Option<String>,
    /// Dashboard administrator password, shown once by the API on launch or password rotation and
    /// reusable across sessions until rotated.
    #[serde(default, deserialize_with = "field")]
    pub dashboard_password: Option<String>,
    /// Dashboard session token, shown once by the API on launch or password rotation and reusable
    /// across sessions until rotated.
    #[serde(default, deserialize_with = "field")]
    pub session_token: Option<String>,
    /// Encrypted S3 snapshot bucket name (`backup_bucket`).
    #[serde(default, deserialize_with = "field")]
    pub backup_bucket: Option<String>,
    /// Encrypted S3 snapshot bucket name (`backup_bucket_name`).
    #[serde(default, deserialize_with = "field")]
    pub backup_bucket_name: Option<String>,
    /// Top-level secret redaction count fallback.
    #[serde(default, deserialize_with = "field")]
    pub redactions_total: Option<u64>,
    /// Per-instance `hermes-gate` X.509 server certificate PEM (`SAN = <vm_id>.hermes.hippius.internal`).
    #[serde(default, deserialize_with = "field")]
    pub gate_tls_cert_pem: Option<String>,
    /// 64-hex SHA-256 digest of `hermes-gate`'s TLS leaf `SubjectPublicKeyInfo`.
    #[serde(default, deserialize_with = "field")]
    pub gate_tls_spki_sha256: Option<String>,
    /// Nested AMD SEV-SNP attestation block.
    #[serde(default, deserialize_with = "nested")]
    pub attestation: Option<HermesAttestationView>,
    /// Nested secret-stripping counter block.
    #[serde(default, deserialize_with = "nested")]
    pub secret_stripping: Option<HermesSecretStrippingView>,
}

impl HermesInstanceView {
    /// Returns the primary one-time credential field name and secret value (`session_token`,
    /// falling back to `dashboard_password`), ignoring empty strings.
    #[must_use]
    pub fn one_time_secret_entry(&self) -> Option<(&'static str, &str)> {
        if let Some(tok) = self.session_token.as_deref()
            && !tok.is_empty()
        {
            return Some(("session_token", tok));
        }
        if let Some(pw) = self.dashboard_password.as_deref()
            && !pw.is_empty()
        {
            return Some(("dashboard_password", pw));
        }
        None
    }

    /// Returns `public_url` when present and non-empty.
    #[must_use]
    pub fn non_empty_public_url(&self) -> Option<&str> {
        match self.public_url.as_deref() {
            Some(url) if !url.is_empty() => Some(url),
            _ => None,
        }
    }
}

impl fmt::Debug for HermesInstanceView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_pw = self.dashboard_password.is_some().then_some("[REDACTED]");
        let redacted_tok = self.session_token.is_some().then_some("[REDACTED]");
        f.debug_struct("HermesInstanceView")
            .field("vm_id", &self.vm_id)
            .field("status", &self.status)
            .field("default_model", &self.default_model)
            .field("public_url", &self.public_url)
            .field("dashboard_password", &redacted_pw)
            .field("session_token", &redacted_tok)
            .field("backup_bucket", &self.backup_bucket)
            .field("backup_bucket_name", &self.backup_bucket_name)
            .field("attestation", &self.attestation)
            .field("secret_stripping", &self.secret_stripping)
            .finish_non_exhaustive()
    }
}

/// View of a single-use tunnel socket ticket returned by [`INSTANCE_SOCKETS`].
#[derive(Default, Deserialize)]
pub struct HermesSocketTicketView {
    /// Single-use 256-bit tunnel ticket (`30s` TTL).
    #[serde(default, deserialize_with = "field")]
    pub ticket: Option<String>,
    /// `wss://` (or loopback `ws://`) tunnel endpoint URL (may carry `?ticket=...`).
    #[serde(default, deserialize_with = "field")]
    pub ws_url: Option<String>,
    /// Ticket validity window in seconds.
    #[serde(default, deserialize_with = "field")]
    pub expires_in: Option<u64>,
    /// Per-instance `hermes-gate` X.509 server certificate PEM (`SAN = <vm_id>.hermes.hippius.internal`).
    #[serde(default, deserialize_with = "field")]
    pub gate_tls_cert_pem: Option<String>,
    /// 64-hex SHA-256 digest of `hermes-gate`'s TLS leaf `SubjectPublicKeyInfo`.
    #[serde(default, deserialize_with = "field")]
    pub gate_tls_spki_sha256: Option<String>,
    /// Optional 64-hex SHA-256 digest pinning `hermes-gate`'s TLS 1.3 leaf `SubjectPublicKeyInfo`.
    #[serde(default, deserialize_with = "field")]
    pub tls_spki_sha256: Option<String>,
    /// Alternate `ratls_spki_sha256` field name for `hermes-gate` leaf SPKI pinning.
    #[serde(default, deserialize_with = "field")]
    pub ratls_spki_sha256: Option<String>,
}

fn redact_ws_url_query(url: &str) -> String {
    match url.split_once('?') {
        Some((before_query, _)) => format!("{before_query}?<redacted>"),
        None => url.to_owned(),
    }
}

impl fmt::Debug for HermesSocketTicketView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_ws = self.ws_url.as_deref().map(redact_ws_url_query);
        f.debug_struct("HermesSocketTicketView")
            .field("ticket", &self.ticket.as_ref().map(|_| "[REDACTED]"))
            .field("ws_url", &redacted_ws)
            .field("expires_in", &self.expires_in)
            .field(
                "gate_tls_cert_pem",
                &self.gate_tls_cert_pem.as_ref().map(|_| "[PEM]"),
            )
            .field("gate_tls_spki_sha256", &self.gate_tls_spki_sha256)
            .field("tls_spki_sha256", &self.tls_spki_sha256)
            .field("ratls_spki_sha256", &self.ratls_spki_sha256)
            .finish()
    }
}

/// Token and cost totals read from [`USAGE`].
#[derive(Debug, Default, Deserialize)]
pub struct HermesUsageTotalsView {
    /// Total inference request count.
    #[serde(default, deserialize_with = "field")]
    pub requests: Option<u64>,
    /// Total input tokens.
    #[serde(default, deserialize_with = "field")]
    pub input_tokens: Option<u64>,
    /// Total output tokens.
    #[serde(default, deserialize_with = "field")]
    pub output_tokens: Option<u64>,
    /// Total cache-read tokens.
    #[serde(default, deserialize_with = "field")]
    pub cache_read_tokens: Option<u64>,
    /// Total cost in micro-USD.
    #[serde(default, deserialize_with = "field")]
    pub cost_micros: Option<u64>,
}

/// Per-model usage breakdown entry read from [`USAGE`].
#[derive(Debug, Default, Deserialize)]
pub struct HermesUsageByModelView {
    /// Model identifier.
    #[serde(default, deserialize_with = "field")]
    pub model: Option<String>,
    /// Request count on this model.
    #[serde(default, deserialize_with = "field")]
    pub requests: Option<u64>,
    /// Input tokens on this model.
    #[serde(default, deserialize_with = "field")]
    pub input_tokens: Option<u64>,
    /// Output tokens on this model.
    #[serde(default, deserialize_with = "field")]
    pub output_tokens: Option<u64>,
    /// Cost in micro-USD on this model.
    #[serde(default, deserialize_with = "field")]
    pub cost_micros: Option<u64>,
    /// Formatted USD cost on this model.
    #[serde(default, deserialize_with = "field")]
    pub cost_usd: Option<String>,
}

/// Spend-cap limits read from [`USAGE`] or [`USAGE_LIMITS`].
#[derive(Debug, Default, Deserialize)]
#[expect(
    clippy::struct_field_names,
    reason = "field names match the wire JSON keys returned by /api/hermes/usage/limits/"
)]
pub struct HermesUsageLimitsView {
    /// Monthly spend cap in micro-USD (`None` when uncapped or operator default).
    #[serde(default, deserialize_with = "field")]
    pub monthly_cap_micros: Option<u64>,
    /// Daily routine spend cap in micro-USD (`None` when uncapped or operator default).
    #[serde(default, deserialize_with = "field")]
    pub routine_daily_cap_micros: Option<u64>,
    /// Alternate `daily_cap_micros` spelling when returned by an endpoint.
    #[serde(default, deserialize_with = "field")]
    pub daily_cap_micros: Option<u64>,
}

/// View of the usage summary returned by [`USAGE`].
#[derive(Debug, Default, Deserialize)]
pub struct HermesUsageView {
    /// Spend today in micro-USD.
    #[serde(default, deserialize_with = "field")]
    pub today_micros: Option<u64>,
    /// Spend this month in micro-USD.
    #[serde(default, deserialize_with = "field")]
    pub month_micros: Option<u64>,
    /// Formatted USD spend today.
    #[serde(default, deserialize_with = "field")]
    pub today_usd: Option<String>,
    /// Formatted USD spend this month.
    #[serde(default, deserialize_with = "field")]
    pub month_usd: Option<String>,
    /// Top-level input tokens when not nested under `totals`.
    #[serde(default, deserialize_with = "field")]
    pub input_tokens: Option<u64>,
    /// Top-level output tokens when not nested under `totals`.
    #[serde(default, deserialize_with = "field")]
    pub output_tokens: Option<u64>,
    /// Nested token and request totals.
    #[serde(default, deserialize_with = "nested")]
    pub totals: Option<HermesUsageTotalsView>,
    /// Nested spend caps.
    #[serde(default, deserialize_with = "nested")]
    pub limits: Option<HermesUsageLimitsView>,
    /// Per-model usage breakdown.
    #[serde(default, deserialize_with = "each")]
    pub by_model: Option<Vec<HermesUsageByModelView>>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::view::view_of;

    #[test]
    fn debug_redacts_dashboard_password_and_socket_ticket() {
        let inst: HermesInstanceView = view_of(&json!({
            "vm_id": "vm-h1",
            "status": "running",
            "default_model": "claude-opus-5-5",
            "public_url": "https://hermes-a1b2c3.edge.hippius.com",
            "dashboard_password": "super-secret-dashboard-pw",
            "session_token": "super-secret-session-tok",
            "backup_bucket": "hippius-hermes-vm-h1-backup",
            "attestation": { "verified": true, "status": "verified", "product": "Genoa" },
            "secret_stripping": { "redactions_total": 4 },
        }));
        let inst_dbg = format!("{inst:?}");
        assert!(inst_dbg.contains("vm-h1"));
        assert!(inst_dbg.contains("https://hermes-a1b2c3.edge.hippius.com"));
        assert!(inst_dbg.contains("[REDACTED]"));
        assert!(!inst_dbg.contains("super-secret-dashboard-pw"));
        assert!(!inst_dbg.contains("super-secret-session-tok"));
        assert_eq!(
            inst.one_time_secret_entry(),
            Some(("session_token", "super-secret-session-tok"))
        );
        assert_eq!(
            inst.non_empty_public_url(),
            Some("https://hermes-a1b2c3.edge.hippius.com")
        );

        let pw_only: HermesInstanceView = view_of(&json!({
            "vm_id": "vm-h2",
            "public_url": "",
            "session_token": "",
            "dashboard_password": "legacy-only-password",
        }));
        assert_eq!(
            pw_only.one_time_secret_entry(),
            Some(("dashboard_password", "legacy-only-password"))
        );
        assert_eq!(pw_only.non_empty_public_url(), None);

        let empty_inst = HermesInstanceView::default();
        let empty_dbg = format!("{empty_inst:?}");
        assert!(empty_dbg.contains("HermesInstanceView"));
        assert_eq!(empty_inst.one_time_secret_entry(), None);
        assert_eq!(empty_inst.non_empty_public_url(), None);

        let tkt: HermesSocketTicketView = view_of(&json!({
            "ticket": "single-use-secret-ticket-token",
            "ws_url": "wss://api.hippius.com/ws/hermes/instances/vm-h1/tunnel/?ticket=single-use-secret-ticket-token",
            "expires_in": 30,
        }));
        let tkt_dbg = format!("{tkt:?}");
        assert!(tkt_dbg.contains("[REDACTED]"));
        assert!(
            tkt_dbg.contains("wss://api.hippius.com/ws/hermes/instances/vm-h1/tunnel/?<redacted>")
        );
        assert!(!tkt_dbg.contains("single-use-secret-ticket-token"));

        let tkt_no_query: HermesSocketTicketView = view_of(&json!({
            "ticket": "other-secret-ticket",
            "ws_url": "wss://api.hippius.com/ws/hermes/instances/vm-h1/tunnel/",
            "expires_in": 30,
        }));
        let tkt_no_query_dbg = format!("{tkt_no_query:?}");
        assert!(
            tkt_no_query_dbg.contains("wss://api.hippius.com/ws/hermes/instances/vm-h1/tunnel/")
        );
        assert!(!tkt_no_query_dbg.contains("other-secret-ticket"));
    }
}
