//! Hippius Authoritative DNS (`hippiusdns.com`): prices, connectable targets, zones, delegation
//! verification, public DNS scanning, BIND zonefile import and export, control-plane DNSSEC,
//! query analytics, and resource records.

use serde::{Deserialize, Serialize};

use crate::routes::Route;
use crate::view::{field, nested};

routes! {
    /// The public DNS tier catalog and limits.
    PRICES: 0 = Route::get("/api/dns/prices/").personal();

    /// Connectable S3 buckets, Compute VMs, and App Engine apps in the selected account/project.
    TARGETS: 0 = Route::get("/api/dns/targets/").scoped().project();

    /// The account's DNS zones and zone quota.
    ZONES: 0 = Route::get("/api/dns/zones/").scoped().project();

    /// Claims a DNS zone and assigns a unique `*.ns.hippiusdns.com` nameserver pair.
    ZONE_CREATE: 0 = Route::post("/api/dns/zones/").scoped().project();

    /// One DNS zone.
    ZONE: 1 = Route::get("/api/dns/zones/{zone_id}/").scoped().project();

    /// Changes a DNS zone's billing tier (`free` or `pro`).
    ZONE_UPDATE: 1 = Route::patch("/api/dns/zones/{zone_id}/").scoped().project();

    /// Deletes a DNS zone.
    ZONE_DELETE: 1 = Route::delete("/api/dns/zones/{zone_id}/").scoped().project();

    /// Queries live NS and parent DS records to activate a `pending_ns` zone.
    ZONE_VERIFY: 1 = Route::post("/api/dns/zones/{zone_id}/verify/").scoped().project();

    /// Previews or imports common public DNS records discovered for a zone's domain.
    ZONE_SCAN: 1 = Route::post("/api/dns/zones/{zone_id}/scan/").scoped().project();

    /// Previews or applies records from an RFC 1035 BIND zonefile.
    ZONE_IMPORT: 1 = Route::post("/api/dns/zones/{zone_id}/import/").scoped().project();

    /// Exports a zone's records as an RFC 1035 BIND zonefile.
    ZONE_EXPORT: 1 = Route::get("/api/dns/zones/{zone_id}/export/").scoped().project();

    /// Enables or disables offline control-plane ECDSAP256SHA256 DNSSEC signing on a zone.
    ZONE_DNSSEC: 1 = Route::post("/api/dns/zones/{zone_id}/dnssec/").scoped().project();

    /// Query analytics for a DNS zone (`?window=24h|7d|30d`).
    ZONE_ANALYTICS: 1 = Route::get("/api/dns/zones/{zone_id}/analytics/").scoped().project();

    /// A DNS zone's resource records.
    RECORDS: 1 = Route::get("/api/dns/zones/{zone_id}/records/").scoped().project();

    /// Creates a DNS resource record in a zone.
    RECORD_CREATE: 1 = Route::post("/api/dns/zones/{zone_id}/records/").scoped().project();

    /// One DNS resource record in a zone.
    RECORD: 2 = Route::get("/api/dns/zones/{zone_id}/records/{record_id}/").scoped().project();

    /// Updates a DNS resource record in a zone.
    RECORD_UPDATE: 2 = Route::patch("/api/dns/zones/{zone_id}/records/{record_id}/")
        .scoped()
        .project();

    /// Deletes a DNS resource record from a zone.
    RECORD_DELETE: 2 = Route::delete("/api/dns/zones/{zone_id}/records/{record_id}/")
        .scoped()
        .project();
}

/// The body of [`ZONE_CREATE`].
#[derive(Debug, Serialize)]
pub struct ZoneCreateBody<'a> {
    /// The registrable domain name, such as `example.com`.
    pub domain: &'a str,
    /// Whether the server scans existing public records on creation.
    pub auto_scan: bool,
    /// The zone's tier: `free` or `pro`.
    pub tier: &'a str,
}

/// The body of [`ZONE_UPDATE`].
#[derive(Debug, Serialize)]
pub struct ZoneUpdateBody<'a> {
    /// The new tier: `free` or `pro`.
    pub tier: &'a str,
}

/// The body of [`ZONE_SCAN`].
#[derive(Debug, Serialize)]
pub struct ZoneScanBody<'a> {
    /// `preview` or `apply`.
    pub mode: &'a str,
}

/// The body of [`ZONE_IMPORT`].
#[derive(Debug, Serialize)]
pub struct ZoneImportBody<'a> {
    /// The RFC 1035 BIND zonefile text.
    pub zonefile: &'a str,
    /// `preview` or `apply`.
    pub mode: &'a str,
    /// Whether existing records in the zone are replaced when `mode` is `apply`.
    pub replace: bool,
}

/// The body of [`ZONE_DNSSEC`].
#[derive(Debug, Serialize)]
pub struct ZoneDnssecBody {
    /// Whether DNSSEC signing is enabled for the zone.
    pub enabled: bool,
}

/// Optional Hippius resource target attached to a DNS record (`hippius_target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HippiusTargetBody<'a> {
    /// Target kind: `s3_bucket`, `compute_vm`, or `app_engine`.
    pub kind: &'a str,
    /// Target S3 bucket name when `kind` is `s3_bucket`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_name: Option<&'a str>,
    /// Target VM or App Engine VM id when `kind` is `compute_vm` or `app_engine`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_id: Option<&'a str>,
    /// Routing mode: `dns_only` or `proxied` for `compute_vm`; `direct_ratls` or `proxied` for
    /// `app_engine`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'a str>,
}

/// The body of [`RECORD_CREATE`]: required name, then only the optional fields given (`type` and
/// `content` are auto-filled by the server when `hippius_target` is set).
#[derive(Debug, Serialize)]
pub struct RecordCreateBody<'a> {
    /// Record type (`A`, `AAAA`, `CNAME`, `ALIAS`, `MX`, `TXT`, `SRV`, `CAA`, `NS`, `TLSA`).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub record_type: Option<&'a str>,
    /// Record owner name relative to the zone (`@` for apex, or a label such as `www`).
    pub name: &'a str,
    /// Record value; optional when `hippius_target` resolves it on the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<&'a str>,
    /// Time to live in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Priority for `MX` (and optionally `SRV`) records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Whether HTTP/HTTPS traffic is proxied through the Hippius Anycast edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    /// Operator comment stored with the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<&'a str>,
    /// Linked Hippius S3 bucket, Compute VM, or App Engine app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hippius_target: Option<HippiusTargetBody<'a>>,
}

/// The body of [`RECORD_UPDATE`]: only the fields given.
#[derive(Debug, Default, Serialize)]
pub struct RecordUpdateBody<'a> {
    /// New owner name relative to the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    /// New record value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<&'a str>,
    /// New TTL in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// New priority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Whether HTTP/HTTPS traffic is proxied through the Hippius Anycast edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    /// New operator comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<&'a str>,
}

/// A DNS zone answer ([`ZONE`], [`ZONE_CREATE`], [`ZONE_VERIFY`], [`ZONE_DNSSEC`]), as far as
/// text-mode notes and warnings inspect it.
#[derive(Debug, Default, Deserialize)]
pub struct ZoneView {
    /// The zone's id (`dz_...`).
    #[serde(default, deserialize_with = "field")]
    pub zone_id: Option<String>,
    /// The zone's domain (`example.com`).
    #[serde(default, deserialize_with = "field")]
    pub domain: Option<String>,
    /// `pending_ns`, `active`, `suspended`, or `deleted`.
    #[serde(default, deserialize_with = "field")]
    pub state: Option<String>,
    /// Assigned authoritative nameservers (`*.ns.hippiusdns.com`).
    #[serde(default, deserialize_with = "field")]
    pub nameservers: Option<Vec<String>>,
    /// Delegation check details.
    #[serde(default, deserialize_with = "nested")]
    pub delegation: Option<ZoneDelegationView>,
    /// DNSSEC signing details.
    #[serde(default, deserialize_with = "nested")]
    pub dnssec: Option<ZoneDnssecView>,
}

/// The `delegation` object inside [`ZoneView`].
#[derive(Debug, Default, Deserialize)]
pub struct ZoneDelegationView {
    /// Whether the parent TLD currently publishes a `DS` record for the domain.
    #[serde(default, deserialize_with = "field")]
    pub parent_has_ds: Option<bool>,
    /// Warning returned when the parent zone has an existing `DS` record before activation.
    #[serde(default, deserialize_with = "field")]
    pub parent_ds_warning: Option<String>,
}

/// The `dnssec` object inside [`ZoneView`].
#[derive(Debug, Default, Deserialize)]
pub struct ZoneDnssecView {
    /// Whether DNSSEC signing is enabled.
    #[serde(default, deserialize_with = "field")]
    pub enabled: Option<bool>,
    /// Ready-to-publish `DS` record line for the parent registrar.
    #[serde(default, deserialize_with = "field")]
    pub ds_record: Option<String>,
}

/// The answer of [`ZONE_EXPORT`].
#[derive(Debug, Default, Deserialize)]
pub struct ZoneExportView {
    /// The zone's domain.
    #[serde(default, deserialize_with = "field")]
    pub domain: Option<String>,
    /// The exported RFC 1035 BIND zonefile text.
    #[serde(default, deserialize_with = "field")]
    pub zonefile: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::view::view_of;

    #[test]
    fn bodies_serialize_exact_contract_keys() {
        let create = ZoneCreateBody {
            domain: "example.com",
            auto_scan: true,
            tier: "free",
        };
        assert_eq!(
            serde_json::to_value(&create).unwrap(),
            json!({"domain": "example.com", "auto_scan": true, "tier": "free"})
        );

        let record = RecordCreateBody {
            record_type: Some("CNAME"),
            name: "app",
            content: None,
            ttl: Some(60),
            priority: None,
            proxied: Some(false),
            comment: None,
            hippius_target: Some(HippiusTargetBody {
                kind: "app_engine",
                bucket_name: None,
                vm_id: Some("vm_1"),
                mode: Some("direct_ratls"),
            }),
        };
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            json!({
                "type": "CNAME",
                "name": "app",
                "ttl": 60,
                "proxied": false,
                "hippius_target": {
                    "kind": "app_engine",
                    "vm_id": "vm_1",
                    "mode": "direct_ratls",
                }
            })
        );
    }

    #[test]
    fn views_extract_delegation_dnssec_and_export_fields() {
        let zone_doc = json!({
            "zone_id": "dz_a1b2c3d4e5f6a7b8",
            "domain": "example.com",
            "state": "pending_ns",
            "nameservers": ["aria.ns.hippiusdns.com", "theo.ns.hippiusdns.com"],
            "delegation": {
                "parent_has_ds": true,
                "parent_ds_warning": "Remove parent DS before switching NS"
            },
            "dnssec": {
                "enabled": true,
                "ds_record": "example.com. 3600 IN DS 12345 13 2 DEADBEEF"
            }
        });
        let view: ZoneView = view_of(&zone_doc);
        assert_eq!(view.zone_id.as_deref(), Some("dz_a1b2c3d4e5f6a7b8"));
        assert_eq!(view.domain.as_deref(), Some("example.com"));
        assert_eq!(view.state.as_deref(), Some("pending_ns"));
        assert_eq!(view.nameservers.as_ref().map(Vec::len), Some(2));
        assert_eq!(
            view.delegation
                .as_ref()
                .and_then(|d| d.parent_ds_warning.as_deref()),
            Some("Remove parent DS before switching NS")
        );
        assert_eq!(
            view.dnssec.as_ref().and_then(|d| d.ds_record.as_deref()),
            Some("example.com. 3600 IN DS 12345 13 2 DEADBEEF")
        );

        let export_doc = json!({"domain": "example.com", "zonefile": "$ORIGIN example.com.\n"});
        let export: ZoneExportView = view_of(&export_doc);
        assert_eq!(export.domain.as_deref(), Some("example.com"));
        assert_eq!(export.zonefile.as_deref(), Some("$ORIGIN example.com.\n"));
    }
}
