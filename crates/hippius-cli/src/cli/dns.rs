//! The grammar of `hippius dns`: Hippius Authoritative DNS (`hippiusdns.com`).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::cli::values::{Spaces, label};
use crate::cli::{BucketName, DnsRecordId, DnsZoneTarget, VmId, examples, new_file};

#[derive(Debug, Subcommand)]
pub(crate) enum Dns {
    /// The public Authoritative DNS tier catalog, nameserver domain, and limits
    ///
    /// GET /api/dns/prices/ needs no token and sends none, even one that is configured, so a
    /// token for another origin does not stop the read; it sends no account or project header
    /// either. Free zones
    /// allow up to 200 records with a 60-second minimum TTL; Pro zones are billed hourly from the
    /// credit balance (waived while a paid WAF is active on a linked CDN zone) and allow up to
    /// 5000 records, a 10-second minimum TTL, 30-day analytics, health-check failover, and GeoDNS
    /// steering.
    #[command(after_help = examples(&[
        "hippius dns prices",
    ]))]
    Prices,
    /// List connectable S3 buckets, Compute VMs, and App Engine apps in the selected project
    ///
    /// GET /api/dns/targets/ returns the resources that hippius dns records create can link
    /// directly with --target-s3-bucket, --target-vm, or --target-app.
    #[command(after_help = examples(&[
        "hippius dns targets",
    ]))]
    Targets,
    /// Authoritative DNS zones, NS delegation verification, BIND zonefiles, DNSSEC, and analytics
    #[command(subcommand, after_help = examples(&[
        "hippius dns zones list",
        "hippius dns zones create example.com --yes",
        "hippius dns zones verify dz_a1b2c3d4e5f6a7b8",
        "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --enable --yes",
    ]))]
    Zones(DnsZones),
    /// DNS resource records (A, AAAA, CNAME, ALIAS, MX, TXT, SRV, CAA, NS, TLSA) inside a zone
    #[command(subcommand, after_help = examples(&[
        "hippius dns records list dz_a1b2c3d4e5f6a7b8",
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --record-type A --name @ --content 203.0.113.10",
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --record-type TXT --name _acme-challenge --content token123 --ttl 60",
        "hippius dns records delete dz_a1b2c3d4e5f6a7b8 dr_1a2b3c4d5e6f7a8b --yes",
    ]))]
    Records(DnsRecords),
}

#[derive(Debug, Subcommand)]
pub(crate) enum DnsZones {
    /// List the DNS zones in the selected account and project, with zone quota usage
    ///
    /// GET /api/dns/zones/ returns the zones in items alongside quota (zones_used and
    /// free_zones_limit).
    #[command(after_help = examples(&[
        "hippius dns zones list",
    ]))]
    List,
    /// Read one DNS zone, its assigned nameservers, delegation state, and DNSSEC status
    ///
    /// GET /api/dns/zones/<zone_id>/ returns the zone document. A zone starts in pending_ns and
    /// is served by authoritative POPs only once delegation to its two assigned
    /// *.ns.hippiusdns.com nameservers is verified.
    #[command(after_help = examples(&[
        "hippius dns zones get dz_a1b2c3d4e5f6a7b8",
    ]))]
    Get(DnsZoneTarget),
    /// Claim a domain as an authoritative DNS zone; needs --yes
    ///
    /// POST /api/dns/zones/ assigns a unique pair of *.ns.hippiusdns.com nameservers and scans
    /// common existing public records unless --no-scan is passed. A Pro tier zone (--tier pro) is
    /// billed hourly from the balance unless waived by an active paid WAF on a linked CDN zone.
    /// Text mode notes the assigned nameservers and warns if the parent TLD currently publishes a
    /// DS record that must be removed before changing nameservers.
    #[command(after_help = examples(&[
        "hippius dns zones create example.com --yes",
        "hippius dns zones create example.com --tier pro --no-scan --yes",
    ]))]
    Create(DnsZoneCreate),
    /// Change a DNS zone's tier between free and pro; needs --yes
    ///
    /// PATCH /api/dns/zones/<zone_id>/ updates the zone tier. Switching to pro enables 10-second
    /// minimum TTLs, 5000 records, 30-day analytics, failover, and GeoDNS steering, billed hourly
    /// unless covered by an active paid WAF.
    #[command(after_help = examples(&[
        "hippius dns zones update dz_a1b2c3d4e5f6a7b8 --tier pro --yes",
        "hippius dns zones update dz_a1b2c3d4e5f6a7b8 --tier free --yes",
    ]))]
    Update(DnsZoneUpdate),
    /// Delete a DNS zone and stop serving its records; needs --yes
    ///
    /// DELETE /api/dns/zones/<zone_id>/ deletes the zone and stops any Pro tier hourly billing.
    /// Update the domain's registrar nameservers first if the domain still serves live traffic.
    #[command(after_help = examples(&[
        "hippius dns zones delete dz_a1b2c3d4e5f6a7b8 --yes",
    ]))]
    Delete(DnsZoneTarget),
    /// Check live NS delegation and parent DS records to activate a pending zone
    ///
    /// POST /api/dns/zones/<zone_id>/verify/ queries the live NS delegation and parent DS state
    /// for the zone's domain, transitioning pending_ns to active once the observed NS set matches
    /// the zone's assigned *.ns.hippiusdns.com pair.
    #[command(after_help = examples(&[
        "hippius dns zones verify dz_a1b2c3d4e5f6a7b8",
    ]))]
    Verify(DnsZoneTarget),
    /// Discover common public DNS records for a zone, or create them with --apply; needs --yes
    /// with --apply
    ///
    /// POST /api/dns/zones/<zone_id>/scan/ runs in preview mode by default and changes nothing on
    /// the server. Pass --apply (with --yes) to create the discovered records in the zone.
    #[command(after_help = examples(&[
        "hippius dns zones scan dz_a1b2c3d4e5f6a7b8",
        "hippius dns zones scan dz_a1b2c3d4e5f6a7b8 --apply --yes",
    ]))]
    Scan(DnsZoneScan),
    /// Preview or import records from an RFC 1035 BIND zonefile; needs --yes with --apply
    ///
    /// POST /api/dns/zones/<zone_id>/import/ parses the BIND zonefile read from --file (or - for
    /// stdin) in preview mode by default, changing nothing on the server. Pass --apply (with
    /// --yes) to write the records into the zone, and --replace-existing (also spelled --replace)
    /// to replace existing records instead of skipping duplicates.
    #[command(after_help = examples(&[
        "hippius dns zones import dz_a1b2c3d4e5f6a7b8 --file zone.txt",
        "hippius dns zones import dz_a1b2c3d4e5f6a7b8 --file zone.txt --apply --yes",
        "hippius dns zones import dz_a1b2c3d4e5f6a7b8 --file zone.txt --apply --replace-existing --yes",
    ]))]
    Import(DnsZoneImport),
    /// Export a zone's records as an RFC 1035 BIND zonefile, optionally saving it to a new file
    ///
    /// GET /api/dns/zones/<zone_id>/export/ returns domain and zonefile. When --output-file is
    /// given, the zonefile text is also written byte for byte to a new mode-0600 file at that
    /// path, refusing to overwrite an existing file or follow a symlink.
    #[command(after_help = examples(&[
        "hippius dns zones export dz_a1b2c3d4e5f6a7b8",
        "hippius dns zones export dz_a1b2c3d4e5f6a7b8 --output-file exported.zone",
    ]))]
    Export(DnsZoneExport),
    /// Offline control-plane ECDSAP256SHA256 DNSSEC signing and DS record for a zone
    #[command(subcommand, after_help = examples(&[
        "hippius dns zones dnssec get dz_a1b2c3d4e5f6a7b8",
        "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --enable --yes",
        "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --disable --yes",
    ]))]
    Dnssec(DnsZoneDnssec),
    /// Query volume, NXDOMAIN, proxied queries, regional breakdown, and QTYPE breakdown for a zone
    ///
    /// GET /api/dns/zones/<zone_id>/analytics/ returns query totals and breakdowns over --window
    /// (24h, 7d, or 30d; 30d requires a Pro or WAF-waived Pro zone).
    #[command(after_help = examples(&[
        "hippius dns zones analytics dz_a1b2c3d4e5f6a7b8",
        "hippius dns zones analytics dz_a1b2c3d4e5f6a7b8 --window 7d",
    ]))]
    Analytics(DnsZoneAnalytics),
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneCreate {
    /// The registrable domain to host, such as example.com
    #[arg(value_name = "DOMAIN", value_parser = dns_domain)]
    pub(crate) domain: String,
    /// The billing tier for the zone: free or pro
    #[arg(long, value_enum, default_value_t = DnsTier::Free)]
    pub(crate) tier: DnsTier,
    /// Skip scanning existing public DNS records on creation
    #[arg(long)]
    pub(crate) no_scan: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneUpdate {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// The new billing tier for the zone: free or pro
    #[arg(long, value_enum)]
    pub(crate) tier: DnsTier,
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneScan {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Create the discovered records in the zone instead of running a read-only preview
    #[arg(long)]
    pub(crate) apply: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneImport {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Path to the RFC 1035 BIND zonefile to read, or - for stdin
    ///
    /// Read only as a regular file, never through a symlink, at most 2 MiB; /dev/stdin and <(...)
    /// are refused, so pass - for stdin.
    #[arg(long, value_name = "PATH")]
    pub(crate) file: PathBuf,
    /// Write the parsed records into the zone instead of running a read-only preview
    #[arg(long)]
    pub(crate) apply: bool,
    /// Replace existing records in the zone when --apply is passed; also spelled --replace
    #[arg(long, alias = "replace")]
    pub(crate) replace_existing: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneExport {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Write the exported BIND zonefile text to a new mode-0600 file at this path
    #[arg(long, value_name = "PATH", value_parser = export_output_file)]
    pub(crate) output_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DnsZoneDnssec {
    /// Read a zone's DNSSEC state and its parent registrar DS record
    ///
    /// GET /api/dns/zones/<zone_id>/ returns the zone document, including dnssec (enabled,
    /// algorithm 13 ECDSAP256SHA256, key_tag, digest_type 2 SHA-256, digest, ds_record, and
    /// public_key_b64). Text mode notes the DS record when DNSSEC is enabled.
    #[command(after_help = examples(&[
        "hippius dns zones dnssec get dz_a1b2c3d4e5f6a7b8",
    ]))]
    Get(DnsZoneTarget),
    /// Enable or disable offline control-plane ECDSAP256SHA256 DNSSEC signing; needs --yes
    ///
    /// POST /api/dns/zones/<zone_id>/dnssec/ pre-signs the zone on the control plane (or turns
    /// signing off) and returns the updated zone with dnssec.ds_record. Text mode prints the DS
    /// record to publish at the domain's registrar when enabled, or reminds you to remove any
    /// parent DS record at the registrar when disabled.
    #[command(after_help = examples(&[
        "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --enable --yes",
        "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --disable --yes",
    ]))]
    Update(DnsZoneDnssecUpdate),
}

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("state")
        .required(true)
        .args(["enable", "disable"])
))]
pub(crate) struct DnsZoneDnssecUpdate {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Enable ECDSAP256SHA256 DNSSEC signing and compute the zone's DS record
    #[arg(long, conflicts_with = "disable")]
    pub(crate) enable: bool,
    /// Disable DNSSEC signing on the zone
    #[arg(long, conflicts_with = "enable")]
    pub(crate) disable: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DnsZoneAnalytics {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Analytics time window: 24h, 7d, or 30d
    #[arg(long, value_enum, default_value_t = DnsAnalyticsWindow::Hours24)]
    pub(crate) window: DnsAnalyticsWindow,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DnsRecords {
    /// List the DNS records in a zone, optionally filtered by record type or search query
    ///
    /// GET /api/dns/zones/<zone_id>/records/ returns the zone's resource records in the standard
    /// list envelope.
    #[command(after_help = examples(&[
        "hippius dns records list dz_a1b2c3d4e5f6a7b8",
        "hippius dns records list dz_a1b2c3d4e5f6a7b8 --record-type TXT --query _acme-challenge",
    ]))]
    List(DnsRecordList),
    /// Read one DNS record in a zone
    ///
    /// GET /api/dns/zones/<zone_id>/records/<record_id>/ returns the record document.
    #[command(after_help = examples(&[
        "hippius dns records get dz_a1b2c3d4e5f6a7b8 dr_1a2b3c4d5e6f7a8b",
    ]))]
    Get {
        #[command(flatten)]
        zone: DnsZoneTarget,
        /// The record_id from hippius dns records list
        #[arg(value_parser = DnsRecordId::parse)]
        record_id: DnsRecordId,
    },
    /// Create a DNS record in a zone, or link a Hippius S3 bucket, Compute VM, or App Engine app
    ///
    /// POST /api/dns/zones/<zone_id>/records/ creates a record of type A, AAAA, CNAME, ALIAS, MX,
    /// TXT, SRV, CAA, NS, or TLSA. Pass --record-type and --content for a standard record, or link
    /// a Hippius resource directly with --target-s3-bucket, --target-vm, or --target-app (which
    /// auto-fill type, content, and proxied when omitted, with optional --target-mode: dns_only or
    /// proxied for --target-vm; direct_ratls or proxied for --target-app). Non-global IP addresses
    /// are refused by the server on proxied origins and ALIAS answers.
    #[command(after_help = examples(&[
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --record-type A --name @ --content 203.0.113.10 --ttl 300",
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --record-type TXT --name _acme-challenge --content token123 --ttl 60",
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --name assets --target-s3-bucket my-bucket",
        "hippius dns records create dz_a1b2c3d4e5f6a7b8 --name app --target-app vm-1a2b --target-mode direct_ratls",
    ]))]
    Create(DnsRecordCreate),
    /// Update fields of an existing DNS record in a zone
    ///
    /// PATCH /api/dns/zones/<zone_id>/records/<record_id>/ sends only the fields given. Pass
    /// --proxied to turn Anycast HTTP/HTTPS proxying on, or --no-proxied to return to DNS-only
    /// answers. At least one field to change is required.
    #[command(after_help = examples(&[
        "hippius dns records update dz_a1b2c3d4e5f6a7b8 dr_1a2b3c4d5e6f7a8b --content 203.0.113.20 --ttl 60",
        "hippius dns records update dz_a1b2c3d4e5f6a7b8 dr_1a2b3c4d5e6f7a8b --no-proxied",
    ]))]
    Update(DnsRecordUpdate),
    /// Delete a DNS record from a zone; needs --yes
    ///
    /// DELETE /api/dns/zones/<zone_id>/records/<record_id>/ permanently removes the record from
    /// the zone and increments the zone's SOA serial.
    #[command(after_help = examples(&[
        "hippius dns records delete dz_a1b2c3d4e5f6a7b8 dr_1a2b3c4d5e6f7a8b --yes",
    ]))]
    Delete {
        #[command(flatten)]
        zone: DnsZoneTarget,
        /// The record_id from hippius dns records list
        #[arg(value_parser = DnsRecordId::parse)]
        record_id: DnsRecordId,
    },
}

#[derive(Debug, Args)]
pub(crate) struct DnsRecordList {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// Filter records by DNS record type
    #[arg(long, value_name = "TYPE", value_enum, ignore_case = true)]
    pub(crate) record_type: Option<DnsRecordType>,
    /// Filter records whose name, FQDN, content, or comment matches this text
    #[arg(long, value_name = "QUERY", value_parser = record_query)]
    pub(crate) query: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct DnsRecordCreate {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// DNS record type; optional when a Hippius target flag auto-fills it
    #[arg(long, value_name = "TYPE", value_enum, ignore_case = true)]
    pub(crate) record_type: Option<DnsRecordType>,
    /// Record owner name relative to the zone (@ for apex, or a subdomain such as www or
    /// _acme-challenge)
    #[arg(long, value_name = "NAME", value_parser = record_name)]
    pub(crate) name: String,
    /// Record value (such as 203.0.113.10, target.example.com, or a TXT string); optional when a
    /// Hippius target flag resolves it
    #[arg(long, value_name = "CONTENT", value_parser = record_content)]
    pub(crate) content: Option<String>,
    /// Time to live in seconds (minimum 60 on free zones, 10 on pro zones)
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u32).range(1..=604_800)
    )]
    pub(crate) ttl: Option<u32>,
    /// Priority for MX records (0 to 65535)
    #[arg(long, value_name = "PRIORITY")]
    pub(crate) priority: Option<u16>,
    /// Proxy HTTP/HTTPS traffic for this record through the Hippius Anycast edge
    #[arg(long)]
    pub(crate) proxied: bool,
    /// Operator comment stored with the record (up to 256 characters)
    #[arg(long, value_name = "TEXT", value_parser = record_comment)]
    pub(crate) comment: Option<String>,
    /// Link the record to a Hippius S3 bucket in the selected project
    #[arg(
        long,
        value_name = "BUCKET",
        value_parser = BucketName::parse,
        conflicts_with_all = ["target_vm", "target_app", "target_mode"]
    )]
    pub(crate) target_s3_bucket: Option<BucketName>,
    /// Link the record to a Hippius Compute VM (vm_id from hippius dns targets)
    #[arg(
        long,
        value_name = "VM_ID",
        value_parser = VmId::parse,
        conflicts_with_all = ["target_s3_bucket", "target_app"]
    )]
    pub(crate) target_vm: Option<VmId>,
    /// Link the record to a Hippius App Engine app (vm_id from hippius dns targets)
    #[arg(
        long,
        value_name = "VM_ID",
        value_parser = VmId::parse,
        conflicts_with_all = ["target_s3_bucket", "target_vm"]
    )]
    pub(crate) target_app: Option<VmId>,
    /// Routing mode for --target-vm (dns_only or proxied) or --target-app (direct_ratls or
    /// proxied)
    #[arg(long, value_name = "MODE", value_enum)]
    pub(crate) target_mode: Option<DnsTargetMode>,
}

#[derive(Debug, Args)]
pub(crate) struct DnsRecordUpdate {
    #[command(flatten)]
    pub(crate) zone: DnsZoneTarget,
    /// The record_id from hippius dns records list
    #[arg(value_parser = DnsRecordId::parse)]
    pub(crate) record_id: DnsRecordId,
    /// New owner name relative to the zone (@ for apex, or a subdomain such as www)
    #[arg(long, value_name = "NAME", value_parser = record_name)]
    pub(crate) name: Option<String>,
    /// New record value
    #[arg(long, value_name = "CONTENT", value_parser = record_content)]
    pub(crate) content: Option<String>,
    /// New time to live in seconds
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u32).range(1..=604_800)
    )]
    pub(crate) ttl: Option<u32>,
    /// New priority for MX records (0 to 65535)
    #[arg(long, value_name = "PRIORITY")]
    pub(crate) priority: Option<u16>,
    /// Enable Anycast HTTP/HTTPS proxying on the record
    #[arg(long, conflicts_with = "no_proxied")]
    pub(crate) proxied: bool,
    /// Disable Anycast HTTP/HTTPS proxying on the record (DNS-only mode)
    #[arg(long, conflicts_with = "proxied")]
    pub(crate) no_proxied: bool,
    /// New operator comment stored with the record (empty string clears it)
    #[arg(long, value_name = "TEXT", value_parser = record_comment)]
    pub(crate) comment: Option<String>,
}

/// The billing tier of an authoritative DNS zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DnsTier {
    Free,
    Pro,
}

impl DnsTier {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
        }
    }
}

/// The time window for `hippius dns zones analytics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DnsAnalyticsWindow {
    #[value(name = "24h")]
    Hours24,
    #[value(name = "7d")]
    Days7,
    #[value(name = "30d")]
    Days30,
}

impl DnsAnalyticsWindow {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
            Self::Days30 => "30d",
        }
    }
}

/// Supported authoritative DNS record types (`CONTRACT.md` §2.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DnsRecordType {
    #[value(name = "A")]
    A,
    #[value(name = "AAAA")]
    Aaaa,
    #[value(name = "CNAME")]
    Cname,
    #[value(name = "ALIAS")]
    Alias,
    #[value(name = "MX")]
    Mx,
    #[value(name = "TXT")]
    Txt,
    #[value(name = "SRV")]
    Srv,
    #[value(name = "CAA")]
    Caa,
    #[value(name = "NS")]
    Ns,
    #[value(name = "TLSA")]
    Tlsa,
}

impl DnsRecordType {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Alias => "ALIAS",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Ns => "NS",
            Self::Tlsa => "TLSA",
        }
    }
}

/// Routing mode for a record linked to a Compute VM or App Engine app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DnsTargetMode {
    #[value(name = "direct_ratls")]
    DirectRatls,
    #[value(name = "proxied")]
    Proxied,
    #[value(name = "dns_only")]
    DnsOnly,
}

impl DnsTargetMode {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::DirectRatls => "direct_ratls",
            Self::Proxied => "proxied",
            Self::DnsOnly => "dns_only",
        }
    }
}

fn export_output_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the BIND zonefile")
}

/// Validates and lowercases a registrable DNS zone domain (`example.com`, optional trailing `.`
/// stripped): at least two dot-separated labels of 1 to 63 ASCII letters, digits, or `-`, neither
/// starting nor ending with `-`, and at most 253 characters total.
fn dns_domain(value: &str) -> Result<String, String> {
    let trimmed = value.strip_suffix('.').unwrap_or(value);
    let normalized = trimmed.to_ascii_lowercase();
    let label_ok = |part: &str| {
        (1..=63).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    let mut parts = normalized.split('.');
    let first = parts.next();
    let second = parts.next();
    let valid = (1..=253).contains(&normalized.len())
        && first.is_some_and(label_ok)
        && second.is_some_and(label_ok)
        && parts.all(label_ok);
    if valid {
        Ok(normalized)
    } else {
        Err(
            "a DNS zone domain is at least two labels of 1 to 63 ASCII letters, digits, and `-`, \
             joined by `.`, at most 253 characters, such as `example.com`"
                .to_owned(),
        )
    }
}

/// Validates a relative DNS record owner name: `@` for the zone apex, `*` for a wildcard, or
/// dot-separated labels (`*` only as the leftmost label, or 1 to 63 characters of ASCII letters,
/// digits, `-`, and `_` for service/ACME/DMARC/DKIM/TLSA labels), at most 253 characters total.
/// Trailing dots are rejected so an absolute FQDN (`www.example.com.`) is never silently converted
/// into a relative label (`www.example.com.example.com`).
fn record_name(value: &str) -> Result<String, String> {
    if value == "@" || value == "*" {
        return Ok(value.to_owned());
    }
    let valid_label = |part: &str| {
        (1..=63).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    let parts: Vec<&str> = value.split('.').collect();
    let ok = (1..=253).contains(&value.len())
        && !parts.is_empty()
        && parts.iter().enumerate().all(|(idx, part)| {
            if idx == 0 && *part == "*" {
                parts.len() > 1
            } else {
                valid_label(part)
            }
        });
    if ok {
        Ok(value.to_owned())
    } else {
        Err(
            "a relative DNS record name is `@`, `*`, or labels of 1 to 63 ASCII letters, digits, \
             `-`, and `_` (with optional leading `*.`), joined by `.` with no trailing `.`, at \
             most 253 characters"
                .to_owned(),
        )
    }
}

fn record_content(value: &str) -> Result<String, String> {
    label(value, 1..=4096, Spaces::Kept, "a DNS record content")
}

fn record_comment(value: &str) -> Result<String, String> {
    label(value, 0..=256, Spaces::Kept, "a DNS record comment")
}

fn record_query(value: &str) -> Result<String, String> {
    label(value, 1..=253, Spaces::Trimmed, "a DNS record query")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_record_validators_accept_valid_names_and_reject_malformed() {
        assert_eq!(dns_domain("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            dns_domain("sub.example.co.uk").unwrap(),
            "sub.example.co.uk"
        );
        for bad_domain in [
            "",
            "localhost",
            ".example.com",
            "example..com",
            "-bad.com",
            "bad-.com",
            "bad_underscore.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.com", "a.b.".repeat(70)),
        ] {
            assert!(dns_domain(bad_domain).is_err(), "{bad_domain}");
        }

        for good_name in [
            "@",
            "*",
            "www",
            "_acme-challenge",
            "_acme-challenge.sub",
            "*.staging",
            "_443._tcp.app",
        ] {
            assert!(record_name(good_name).is_ok(), "{good_name}");
        }
        for bad_name in [
            "",
            ".",
            "www.",
            "www.example.com.",
            "a..b",
            "-lead",
            "trail-",
            "sub.*",
            "*.*.sub",
            "bad/slash",
            &"a".repeat(64),
            &"a.".repeat(130),
        ] {
            assert!(record_name(bad_name).is_err(), "{bad_name}");
        }

        assert_eq!(
            record_content("v=spf1 include:_spf.example.com ~all").unwrap(),
            "v=spf1 include:_spf.example.com ~all"
        );
        assert!(record_content("").is_err());
        assert_eq!(record_comment("").unwrap(), "");
        assert!(record_comment("a\nb").is_err());
        assert_eq!(record_query("  _acme  ").unwrap(), "_acme");
        assert!(record_query("   ").is_err());
    }
}
