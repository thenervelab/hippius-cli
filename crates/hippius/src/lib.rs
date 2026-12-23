//! Client library for the Hippius console API, used by the `hippius` command.
//!
//! The library owns what `TENETS.md` makes a contract: the error object and its codes, the
//! config file, the account-header rules, the route tables, the list shapes, and the HTTP
//! client. It never prints. The `hippius`
//! binary owns argv, the output mode, and every byte written to stdout or stderr.

/// Ends a test that makes a file or directory unreadable or unwritable on purpose when the
/// suite runs as root, whom permission bits do not stop, instead of failing there.
#[cfg(test)]
macro_rules! skip_if_root {
    () => {
        if rustix::process::geteuid().is_root() {
            return;
        }
    };
}

mod account;
mod app_secrets;
pub mod app_verify;
mod aws;
mod client;
mod config;
mod digest;
mod dns;
pub mod download;
mod encode;
mod env_file;
mod error;
pub mod hermes_tunnel;
mod ids;
mod json;
mod kubernetes;
mod method;
mod multipart;
pub mod phrase;
mod private_file;
mod private_object;
mod project;
mod redact;
mod regular;
pub mod routes;
pub mod sandbox;
pub mod seal;
mod secret;
mod selector;
mod source;
mod time;
pub mod tls;
mod url;
mod view;
mod wallet;

pub use crate::account::{api_guard, api_routes, same_route, secret_routes};
pub use crate::app_secrets::{AppSecrets, is_secret_name};
pub use crate::aws::{AccessKeyId, AwsFiles, AwsProfile, SecretKey, configure};
pub use crate::client::{
    Client, PaymentHeader, Request, Response, X402Outcome, follow, is_default_origin,
};
pub use crate::config::{
    ConfigFile, ExtensionToken, HubMarker, Overrides, Settings, StoredToken, Token, TokenMetadata,
    config_path, take_unknown_keys_warning,
};
pub use crate::digest::{openssh_sha256_fingerprint, sha256_bytes, sha256_hex, sha256_reader_hex};
pub use crate::dns::{DnsCredentials, DnsProvider};
pub use crate::env_file::{is_env_name, load_env_file};
pub use crate::error::{CHECK_FIRST_HINT, Code, Error, Failure, ISSUES_URL, Result, SideEffects};
pub use crate::ids::new_idempotency_key;
pub use crate::json::{Next, Page, cursor_page, envelope, envelope_beside, page, page_beside};
pub use crate::kubernetes::{ClusterKey, GeneratedClusterKey, MatchedKey, SignedOperation};
pub use crate::method::Method;
pub use crate::multipart::FileForm;
pub use crate::private_file::{
    on_lock_wait, read_private_file, rewrite_private_file, take_split_link_warnings,
};
pub use crate::redact::{
    has_full_prefixed_token, has_prefixed_token, holds_secret, insert_unique, redact_all,
    redact_name, redact_value, redact_value_all, redactions, without_field, without_fields,
};
pub use crate::regular::{OpenRegularError, open_regular, resolve_system_links};
pub use crate::routes::RouteFlag;
pub use crate::secret::SecretValue;
pub use crate::selector::{AccountId, BillingId, DEFAULT, ProjectId, Selection};
pub use crate::source::{Given, Source};
pub use crate::time::{Now, date_of_unix_day, format_rfc3339_utc, rfc3339_seconds, unix_day};
pub use crate::url::without_query_values;
pub use crate::view::{Slot, TextOrNumber, view_of};
pub use crate::wallet::{
    Hotkey, INVISIBLE_JOINS, WalletKey, WalletSignatures, check_phrase_file_for_generate,
    generate_phrase, holds_checked_phrase, holds_phrase, phrase_in_argv, read_hotkey_file,
    read_phrase_file, write_phrase_file,
};
