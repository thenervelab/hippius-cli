//! Device-code browser sign-in, Substrate wallet challenge-response sign-in, and
//! self-revocation of console API tokens.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::routes::Route;
use crate::view::{Slot, field};

routes! {
    /// Starts an OAuth 2.0 device-authorization browser sign-in flow.
    DEVICE_START: 0 = Route::post("/api/auth/device/start/").personal().reveals();

    /// Polls a pending device-authorization flow for approval and the issued token.
    DEVICE_POLL: 0 = Route::post("/api/auth/device/poll/").personal().reveals();

    /// Revokes the bearer token authenticating this request.
    TOKEN_REVOKE_SELF: 0 = Route::post("/api/auth/tokens/revoke-self/").personal();

    /// Requests a Substrate SR25519 challenge for headless wallet sign-in.
    WALLET_CHALLENGE: 0 = Route::post("/api/auth/mnemonic/").personal();

    /// Verifies the signed wallet challenge and issues or returns the account's API token.
    WALLET_VERIFY: 0 = Route::post("/api/auth/verify/").personal().reveals();
}

/// The scopes `hippius auth login --web` asks for when `--scopes` is not given: every product
/// scope but the opt-in `account` and `sandbox`. A hint that names a login builds its
/// `--scopes` from this list, so adding a default scope here changes every such hint.
pub const DEFAULT_SCOPES: [&str; 6] = ["billing", "compute", "dns", "read", "registry", "storage"];

/// The body of [`DEVICE_START`].
#[derive(Debug, Serialize)]
pub struct DeviceStartBody<'a> {
    /// The per-machine label shown in Console Settings.
    pub label: &'a str,
    /// The scopes requested for the new personal access token.
    pub scopes: &'a [String],
}

/// The body of [`DEVICE_POLL`]. `Debug` never shows `device_code`, a bearer grant secret.
#[derive(Serialize)]
pub struct DevicePollBody<'a> {
    /// The opaque device code from [`DEVICE_START`].
    pub device_code: &'a str,
}

impl fmt::Debug for DevicePollBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePollBody").finish_non_exhaustive()
    }
}

/// What [`DEVICE_START`] answers, as far as `hippius` decides on it. `Debug` never shows
/// `device_code`, and `device_code` clears its bytes when dropped.
#[derive(Default, Deserialize)]
pub struct DeviceStartAnswer {
    /// The opaque device code sent to [`DEVICE_POLL`].
    #[serde(default, deserialize_with = "secret_field")]
    pub device_code: Option<Zeroizing<String>>,
    /// The short code the user enters in the browser.
    #[serde(default, deserialize_with = "field")]
    pub user_code: Option<String>,
    /// The browser verification URL.
    #[serde(default, deserialize_with = "field")]
    pub verification_uri: Option<String>,
    /// Seconds until the device code expires.
    #[serde(default, deserialize_with = "field")]
    pub expires_in: Option<u64>,
    /// Minimum seconds between polls.
    #[serde(default, deserialize_with = "field")]
    pub interval: Option<u64>,
}

impl fmt::Debug for DeviceStartAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceStartAnswer")
            .field("has_device_code", &self.device_code.is_some())
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// What [`DEVICE_POLL`] answers on `200` once approved. `Debug` never shows `access_token`,
/// and `access_token` clears its bytes when dropped.
#[derive(Default, Deserialize)]
pub struct DevicePollAnswer {
    /// The issued personal access token (`hipc_pat_...`).
    #[serde(default, deserialize_with = "secret_field")]
    pub access_token: Option<Zeroizing<String>>,
    /// The scheme the token is sent with: `Token`, the one `hippius` sends.
    #[serde(default, deserialize_with = "field")]
    pub token_type: Option<String>,
    /// The non-secret token identifier (`tok_...`).
    #[serde(default, deserialize_with = "field")]
    pub token_id: Option<String>,
    /// The label stored on the server.
    #[serde(default, deserialize_with = "field")]
    pub label: Option<String>,
    /// The scopes granted to the token.
    #[serde(default, deserialize_with = "field")]
    pub scopes: Option<Vec<String>>,
    /// When the token was created (RFC 3339).
    #[serde(default, deserialize_with = "field")]
    pub created_at: Option<String>,
    /// When the token expires (RFC 3339), or `null` if it does not expire.
    #[serde(default)]
    pub expires_at: Slot<String>,
}

impl fmt::Debug for DevicePollAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePollAnswer")
            .field("has_access_token", &self.access_token.is_some())
            .field("token_type", &self.token_type)
            .field("token_id", &self.token_id)
            .field("label", &self.label)
            .field("scopes", &self.scopes)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// What a `400` answer of [`DEVICE_POLL`] says: the RFC 8628 `error` code and optional
/// updated `interval`.
#[derive(Debug, Default, Deserialize)]
pub struct DevicePollError {
    /// `authorization_pending`, `slow_down`, `access_denied`, `expired_token`, or
    /// `invalid_grant`.
    #[serde(default, deserialize_with = "field")]
    pub error: Option<String>,
    /// An updated poll interval in seconds, if the server sent one.
    #[serde(default, deserialize_with = "field")]
    pub interval: Option<u64>,
}

/// What a `409` answer of [`TOKEN_REVOKE_SELF`] says when a legacy account-wide token cannot
/// revoke itself.
#[derive(Debug, Default, Deserialize)]
pub struct RevokeSelfError {
    /// `legacy_token_not_self_revocable` when under `error`.
    #[serde(default, deserialize_with = "field")]
    pub error: Option<String>,
    /// `legacy_token_not_self_revocable` when under `code`.
    #[serde(default, deserialize_with = "field")]
    pub code: Option<String>,
}

/// The body of [`WALLET_CHALLENGE`].
#[derive(Debug, Serialize)]
pub struct WalletChallengeBody<'a> {
    /// The BIP-44 (`m/44'/60'/0'/0/0`) EIP-55 Ethereum address.
    pub address: &'a str,
    /// The Substrate SS58 address (prefix 42).
    pub substrate_address: &'a str,
}

/// What [`WALLET_CHALLENGE`] answers.
#[derive(Debug, Default, Deserialize)]
pub struct WalletChallengeAnswer {
    /// The one-time challenge nonce.
    #[serde(default, deserialize_with = "field")]
    pub challenge: Option<String>,
    /// The challenge message to sign over raw bytes.
    #[serde(default, deserialize_with = "field")]
    pub message: Option<String>,
    /// Seconds until the challenge expires.
    #[serde(default, deserialize_with = "field")]
    pub expires_in: Option<u64>,
}

/// The body of [`WALLET_VERIFY`]. `Debug` omits the signatures.
#[derive(Serialize)]
pub struct WalletVerifyBody<'a> {
    /// The BIP-44 (`m/44'/60'/0'/0/0`) EIP-55 Ethereum address.
    pub address: &'a str,
    /// The Substrate SS58 address (prefix 42).
    pub substrate_address: &'a str,
    /// The challenge nonce from [`WALLET_CHALLENGE`].
    pub challenge: &'a str,
    /// The EIP-191 recoverable `secp256k1` signature (`0x` + 130 hex digits).
    pub signature: &'a str,
    /// The raw-bytes `sr25519` signature (`0x` + 128 hex digits).
    pub substrate_signature: &'a str,
}

impl fmt::Debug for WalletVerifyBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletVerifyBody")
            .field("address", &self.address)
            .field("substrate_address", &self.substrate_address)
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

/// What [`WALLET_VERIFY`] answers on `200`. `Debug` never prints `token`, which clears its
/// memory on drop.
#[derive(Default, Deserialize)]
pub struct WalletVerifyAnswer {
    /// The issued API token.
    #[serde(default, deserialize_with = "secret_field")]
    pub token: Option<Zeroizing<String>>,
    /// The numeric account user id.
    #[serde(default, deserialize_with = "field")]
    pub user_id: Option<u64>,
    /// The account username (`user_5...`).
    #[serde(default, deserialize_with = "field")]
    pub username: Option<String>,
    /// The Substrate SS58 address confirmed by the server.
    #[serde(default, deserialize_with = "field")]
    pub substrate_address: Option<String>,
    /// Whether this verification created a brand-new account.
    #[serde(default, deserialize_with = "field")]
    pub is_new: Option<bool>,
}

impl fmt::Debug for WalletVerifyAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletVerifyAnswer")
            .field("has_token", &self.token.is_some())
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("substrate_address", &self.substrate_address)
            .field("is_new", &self.is_new)
            .finish()
    }
}

/// Reads an optional string field directly into [`Zeroizing`] so a secret in a view clears its
/// memory when dropped.
fn secret_field<'de, D>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    Ok(field::<D, String>(deserializer)?.map(Zeroizing::new))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::view_of;

    #[test]
    fn device_bodies_and_answers_keep_secrets_out_of_debug() {
        let scopes = vec!["compute".to_owned(), "storage".to_owned()];
        let start_body = DeviceStartBody {
            label: "macbook",
            scopes: &scopes,
        };
        assert_eq!(
            serde_json::to_value(&start_body).unwrap(),
            json!({"label": "macbook", "scopes": ["compute", "storage"]})
        );

        let poll_body = DevicePollBody {
            device_code: "hipc_dev_secret_code_123",
        };
        assert_eq!(
            serde_json::to_value(&poll_body).unwrap(),
            json!({"device_code": "hipc_dev_secret_code_123"})
        );
        assert!(!format!("{poll_body:?}").contains("hipc_dev_secret_code_123"));

        let start: DeviceStartAnswer = view_of(&json!({
            "device_code": "hipc_dev_secret_code_123",
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://console.hippius.com/auth/device",
            "expires_in": 600,
            "interval": 5,
        }));
        assert!(!format!("{start:?}").contains("hipc_dev_secret_code_123"));
        assert_eq!(start.user_code.as_deref(), Some("WDJB-MJHT"));

        let approved: DevicePollAnswer = view_of(&json!({
            "access_token": "hipc_pat_secret_token_456",
            "token_id": "tok_123",
            "label": "macbook",
            "scopes": ["compute"],
            "created_at": "2026-12-08T10:01:12Z",
            "expires_at": null,
        }));
        assert!(!format!("{approved:?}").contains("hipc_pat_secret_token_456"));
        assert_eq!(approved.token_id.as_deref(), Some("tok_123"));
        assert_eq!(approved.expires_at, Slot::Null);

        let err: DevicePollError = view_of(&json!({"error": "slow_down", "interval": 10}));
        assert_eq!(err.error.as_deref(), Some("slow_down"));
        assert_eq!(err.interval, Some(10));

        let legacy: RevokeSelfError = view_of(&json!({"error": "legacy_token_not_self_revocable"}));
        assert_eq!(
            legacy.error.as_deref(),
            Some("legacy_token_not_self_revocable")
        );

        let challenge_body = WalletChallengeBody {
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            substrate_address: "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8",
        };
        assert_eq!(
            serde_json::to_value(&challenge_body).unwrap(),
            json!({
                "address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                "substrate_address": "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8",
            })
        );
        let challenge_ans: WalletChallengeAnswer = view_of(&json!({
            "challenge": "nonce123",
            "message": "Please sign this message to verify your ownership: nonce123",
            "expires_in": 300,
        }));
        assert_eq!(challenge_ans.challenge.as_deref(), Some("nonce123"));
        assert_eq!(challenge_ans.expires_in, Some(300));

        let verify_body = WalletVerifyBody {
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            substrate_address: "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8",
            challenge: "nonce123",
            signature: "0xevm_sig_secret_888",
            substrate_signature: "0xsig_secret_999",
        };
        assert!(!format!("{verify_body:?}").contains("0xsig_secret_999"));
        assert!(!format!("{verify_body:?}").contains("0xevm_sig_secret_888"));
        assert_eq!(
            serde_json::to_value(&verify_body).unwrap()["challenge"],
            "nonce123"
        );

        let verify_ans: WalletVerifyAnswer = view_of(&json!({
            "token": "tok_secret_wallet_789",
            "user_id": 42,
            "username": "user_5gms",
            "substrate_address": "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8",
            "is_new": true,
        }));
        assert!(!format!("{verify_ans:?}").contains("tok_secret_wallet_789"));
        assert_eq!(verify_ans.user_id, Some(42));
        assert_eq!(verify_ans.is_new, Some(true));
    }
}
