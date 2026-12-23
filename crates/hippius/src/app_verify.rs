//! Pure-Rust App Engine attestation verifier, compose grammar v1, release manifest/index
//! verification, RA-TLS transport, and signed Ed25519 owner requests.

#![forbid(unsafe_code)]

pub mod amd;
pub(crate) mod cbor;
pub(crate) mod cmdline;
pub(crate) mod der;
pub mod digest;
pub mod fetch;
pub mod grammar;
pub mod manifest;
pub mod owner;
pub mod quote;
pub mod ratls;
pub mod report_data;
pub(crate) mod yaml;

pub use self::amd::{
    AmdRoot, ChainTime, MAX_VCEK_BYTES, ParsedReport, Product, Signer, TcbJson, TrustRoots,
    VcekCandidate, kds_vcek_candidates, parse_report, vcek_validates,
};
pub use self::digest::MAX_OVMF_BYTES;
pub use self::fetch::{
    DEFAULT_KDS_BASE_URL, FetchError, FetchErrorKind, HeadFloorError, PINNED_RELEASE_KEY_V1_HEX,
    check_and_advance_head_floor, check_cache_dir, draw_nonce, fetch_public_url,
    merge_location_head_floor, parse_pin_file, read_cached_blob, unix_now_secs,
    verity_root_from_cmdline, write_cached_blob,
};
pub use self::manifest::{
    FoundBy, HeadAnchorFields, HeadPolicy, Index, IndexHead, IndexHeadFacts, IndexHeadV1_1,
    KernelTable, KernelVerdict, Manifest, MinTcb, ReleaseKey, TrustMode, TrustedManifest,
    TrustedManifests, VerifiedHead, VerifiedIndex, apply_chain_revocations, assess_kernel,
    builtin_kernel_table, hex32, is_unset_hint, verify_index_with_head,
};
pub use self::owner::{
    LogsQuery, OWNER_NONCE_PATH, OWNER_SECRETS_NONCE_PATH, OWNER_SECRETS_PATH, OwnerKey,
    build_secrets_payload, is_valid_owner_public_key, load_secrets_payload,
    owner_body_request_message, owner_request_message, parse_owner_public_key, sanitize_logs,
    validate_master_seed_hex,
};
pub use self::quote::{
    CertExtension, Certs, Channel, ComposeFacts, ComposeServiceFacts, Evidence, EvidenceBytes,
    ExpectedCompose, Facts, KernelFacts, Level, NonceSource, Observation, ObservationFacts,
    ObservedService, ObservedServiceFacts, RaTlsChannel, Residual, SpkiSource, Step, TcbFacts,
    Verdict, VerifierFacts, VerifyInput, WorkloadQuote, WorkloadQuoteBytes,
    WorkloadQuoteVerifyInput, decode_b64, derive_key_info, to_b64, verdict_json, verify,
    verify_workload_quote,
};
pub use self::ratls::{
    DEFAULT_EVIDENCE_PORT, DEFAULT_HTTP_PORT, EVIDENCE_ALPN, EVIDENCE_PATH, IO_TIMED_OUT, IpGate,
    KeptSession, OwnerHttpError, RaTlsEvidenceFetch, RaTlsVerifier, VerifiedLeaf,
    app_client_config, connect_ra_tls, decode_cmw_extension, encode_cmw_extension,
    evidence_client_config, evidence_request_target, fetch_http_evidence, fetch_ratls_evidence,
    fetch_ratls_evidence_gated, http_get, inspect_leaf, parse_http_url, parse_tls_url, spki_sha256,
};
pub use self::report_data::VmId;
