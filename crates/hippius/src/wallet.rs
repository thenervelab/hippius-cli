//! A Substrate sr25519 key and BIP-44 (`m/44'/60'/0'/0/0`) Ethereum `secp256k1` key, read from a
//! BIP-39 phrase, for signing a Bittensor gamma hotkey link challenge or a headless Hippius
//! dual-signature wallet sign-in challenge; generation and private-file storage of a 12-word
//! wallet phrase; and the guards that spot a seed phrase on the command line or in a support
//! ticket.
//!
//! The Substrate key is derived as Substrate's `from_phrase` derives it with no password, the way
//! `btcli` makes a hotkey: the mini secret is PBKDF2-HMAC-SHA512 of the BIP-39 entropy (not
//! of the BIP-39 seed), salted with `mnemonic`, 2048 rounds, cut to 32 bytes (as
//! `substrate-bip39` computes it), and expanded in Ed25519 mode. The address is SS58 with the
//! generic prefix 42. For [`WalletKey`], the Ethereum key is derived along `m/44'/60'/0'/0/0`
//! from the standard BIP-39 seed so that Console, Desktop, Drive, and `hippius auth wallet` map the
//! same 12 words to the exact same `ethereum_address` and `substrate_address`.
//!
//! The phrase is never kept: [`Hotkey::from_phrase`] and [`WalletKey::from_phrase`] read
//! it into the key, and clear every buffer of their own that held the phrase, its entropy, or
//! the stretched secret. No message quotes the phrase, and no error of a library it passes
//! through is passed on.
//!
//! The Substrate key signs with the same sr25519 context a chain extrinsic is signed in, so
//! [`Hotkey::sign_gamma_link`] signs only a message that reads as the link challenge of its own
//! hotkey, and [`WalletKey::sign_wallet_login`] signs only a Hippius wallet sign-in challenge.

mod evm;

use std::fmt;
use std::path::Path;

use bip39::{Language, Mnemonic};
use blake2::{Blake2b512, Digest as _};
use schnorrkel::{ExpansionMode, Keypair, MiniSecretKey};
use sha2::Sha512;
use unicode_normalization::UnicodeNormalization as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::encode::hex;
use crate::error::{Error, Result};
use crate::private_file::{Guarded, NamedBy, PrivateFile, utf8_text};
use crate::source::Source;
use crate::url::Origin;

/// The signing context of a Substrate sr25519 signature (`sp_core::sr25519`), which the API
/// verifies a gamma link's signature against.
const SIGNING_CONTEXT: &[u8] = b"substrate";

/// The generic Substrate SS58 prefix, which the API names hotkeys in.
const SS58_PREFIX: u8 = 42;

/// The sr25519 key of a Bittensor hotkey and its SS58 address. `Debug` shows the address only.
pub struct Hotkey {
    sr25519: Keypair,
    ss58_address: String,
}

/// The longest challenge message signed, in bytes: far above any challenge text, and short
/// enough that the message cannot carry a document to sign.
const MAX_CHALLENGE_BYTES: usize = 1024;

impl fmt::Debug for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hotkey")
            .field("ss58_address", &self.ss58_address)
            .finish_non_exhaustive()
    }
}

impl Hotkey {
    /// The key of the hotkey phrase in `text`, read from `source`: English BIP-39 words, 12 to
    /// 24 of them, NFKD-normalized, separated by any whitespace. Its SS58 address is the
    /// hotkey.
    ///
    /// # Errors
    ///
    /// `usage` when `text` is not a BIP-39 phrase: the message names the source and, for an
    /// unknown word, its position, and never quotes a word.
    pub fn from_phrase(text: &str, source: &Source) -> Result<Self> {
        let mnemonic = parse(text, source, "hotkey")?;
        Ok(Self::from_mnemonic(&mnemonic))
    }

    fn from_mnemonic(mnemonic: &Mnemonic) -> Self {
        let (mut entropy, length) = mnemonic.to_entropy_array();
        let mut stretched = Zeroizing::new([0_u8; 64]);
        pbkdf2::pbkdf2_hmac::<Sha512>(&entropy[..length], b"mnemonic", 2048, &mut stretched[..]);
        entropy.zeroize();
        let sr25519 = MiniSecretKey::from_bytes(&stretched[..32])
            .expect("a mini secret is any 32 bytes")
            .expand_to_keypair(ExpansionMode::Ed25519);
        let ss58_address = ss58(&sr25519.public.to_bytes());
        Self {
            sr25519,
            ss58_address,
        }
    }

    /// The SS58 address with prefix 42: the hotkey.
    pub fn ss58_address(&self) -> &str {
        &self.ss58_address
    }

    /// Signs the `message` of a gamma hotkey-link challenge whose nonce is `nonce`, once the
    /// message reads as a link challenge of its own hotkey: `0x` and 128 hex digits.
    ///
    /// The message must name this key's hotkey: the API links the hotkey the challenge was
    /// issued for, and a message that names another is not one this key was asked to sign.
    /// The signature is over the message's raw bytes, which the API verifies; it is not a
    /// signature of the `<Bytes>` wrapping a browser extension adds.
    ///
    /// # Errors
    ///
    /// `internal` when the message does not read as a gamma link challenge for this hotkey;
    /// nothing is signed.
    pub fn sign_gamma_link(&self, message: &str, nonce: &str) -> Result<String> {
        check_gamma_link(message, nonce, &self.ss58_address).map_err(|why| {
            Error::internal(format!(
                "the gamma link challenge {why}, so `hippius` signed nothing: a message that is not \
                 a link challenge for this hotkey could be a payment or a sign-in elsewhere"
            ))
        })?;
        Ok(format!(
            "0x{}",
            hex(&self
                .sr25519
                .sign_simple(SIGNING_CONTEXT, message.as_bytes())
                .to_bytes())
        ))
    }
}

/// Dual-key Hippius wallet identity derived from one BIP-39 phrase: Substrate `sr25519` (SS58
/// prefix 42) and BIP-44 `m/44'/60'/0'/0/0` Ethereum `secp256k1` (EIP-55 checksummed `0x...`).
/// `Debug` prints only the two public addresses.
pub struct WalletKey {
    hotkey: Hotkey,
    evm: evm::EvmKey,
}

impl fmt::Debug for WalletKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKey")
            .field("evm_address", &self.evm.address())
            .field("ss58_address", &self.hotkey.ss58_address())
            .finish_non_exhaustive()
    }
}

/// The EIP-191 Ethereum signature and raw-bytes Substrate `sr25519` signature produced by
/// [`WalletKey::sign_wallet_login`]. `Debug` omits both signature values.
pub struct WalletSignatures {
    /// EIP-191 recoverable `secp256k1` signature (`0x` + 130 hex digits, `v = 27 + recid`,
    /// EIP-2 low-`s`).
    pub signature: Zeroizing<String>,
    /// Raw-bytes Substrate `sr25519` signature (`0x` + 128 hex digits, no `<Bytes>` wrapper).
    pub substrate_signature: Zeroizing<String>,
}

impl fmt::Debug for WalletSignatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletSignatures").finish_non_exhaustive()
    }
}

impl WalletKey {
    /// Derives both the Substrate `sr25519` keypair and the BIP-44 `m/44'/60'/0'/0/0` Ethereum
    /// keypair from the BIP-39 wallet phrase in `text`, read from `source`.
    ///
    /// # Errors
    ///
    /// `usage` when `text` is not a valid English BIP-39 phrase, naming `source` and never quoting
    /// any word of `text`.
    pub fn from_phrase(text: &str, source: &Source) -> Result<Self> {
        let mnemonic = parse(text, source, "wallet")?;
        let normalized = Zeroizing::new(mnemonic.to_string());
        let evm = evm::EvmKey::from_normalized_mnemonic(&normalized);
        let hotkey = Hotkey::from_mnemonic(&mnemonic);
        Ok(Self { hotkey, evm })
    }

    /// The EIP-55 checksummed `0x...` Ethereum address (`m/44'/60'/0'/0/0`).
    pub fn evm_address(&self) -> &str {
        self.evm.address()
    }

    /// The SS58 Substrate address (prefix 42).
    pub fn ss58_address(&self) -> &str {
        self.hotkey.ss58_address()
    }

    /// Signs `message`, which the API at `api_origin` sent, with both EIP-191 `personal_sign`
    /// (`secp256k1` recoverable ECDSA) and raw-bytes Substrate `sr25519` (never
    /// `<Bytes>`-wrapped), once it reads as a Hippius wallet sign-in challenge of this wallet
    /// key for that API: the domain-less legacy form only from `https://api.hippius.com` (or,
    /// in the `test-support` build the e2e suite runs, an API on this machine), and a Sign-In
    /// with Ethereum message only for the API's own host or the `console.` host beside an
    /// `api.` one.
    ///
    /// The challenge is bound to `api_origin` so that an API origin set by `--api-url` or
    /// `HIPPIUS_API_URL` cannot relay another site's challenge, or the Hippius API's own, and
    /// sign in there with the signatures.
    ///
    /// # Errors
    ///
    /// `internal` when `message` does not read as a Hippius wallet sign-in challenge for this
    /// wallet key carrying `challenge` from the API at `api_origin`; nothing is signed, and the
    /// hint names the sign-in routes that need no challenge.
    pub fn sign_wallet_login(
        &self,
        message: &str,
        challenge: &str,
        api_origin: &str,
    ) -> Result<WalletSignatures> {
        let wallet = (self.evm_address(), self.ss58_address());
        check_wallet_login(message, challenge, api_origin, wallet).map_err(|why| {
            Error::internal(format!(
                "the wallet sign-in challenge {why}, so `hippius` signed nothing: a message \
                 that is not a Hippius sign-in challenge of this API could be a sign-in \
                 relayed from another site, a hotkey link, or an extrinsic payload"
            ))
            .with_hint(
                "sign in to this API with `hippius auth login --web` or a token file instead",
            )
        })?;
        let signature = Zeroizing::new(self.evm.sign_eip191(message.as_bytes()));
        let substrate_signature = Zeroizing::new(format!(
            "0x{}",
            hex(&self
                .hotkey
                .sr25519
                .sign_simple(SIGNING_CONTEXT, message.as_bytes())
                .to_bytes())
        ));
        Ok(WalletSignatures {
            signature,
            substrate_signature,
        })
    }
}

/// Why `message` is not a challenge whose nonce is `challenge`, or `Ok`.
///
/// The rules hold what any challenge holds and a document to sign does not: the nonce the
/// answer names, inside the message; text of at most [`MAX_CHALLENGE_BYTES`] with no control
/// character or Unicode line or paragraph separator, so no line break, which a Sign-In with
/// Ethereum message needs, and no raw bytes, which an extrinsic payload is; and more than 32
/// bytes, since Substrate signs the 32-byte hash of a long payload, not the payload.
fn check_challenge(message: &str, challenge: &str) -> std::result::Result<(), &'static str> {
    if challenge.trim().is_empty() {
        return Err("has no `challenge`");
    }
    if message.len() <= 32 {
        return Err("message is 32 bytes or shorter");
    }
    if message.len() > MAX_CHALLENGE_BYTES {
        return Err("message is longer than 1024 bytes");
    }
    if message.chars().any(char::is_control) {
        return Err("message holds a control character");
    }
    // U+2028 and U+2029 are not control characters, but a verifier that splits on Unicode
    // line breaks reads them as one, as it would a line feed.
    if message.contains(['\u{2028}', '\u{2029}']) {
        return Err("message holds a line or paragraph separator");
    }
    if !message.contains(challenge) {
        return Err("message does not hold its `challenge`");
    }
    Ok(())
}

/// How every gamma hotkey-link challenge message starts: the API's template is
/// `Hippius: pay with the gamma of <hotkey> for <account> nonce <nonce>`.
const GAMMA_LINK_PREFIX: &str = "Hippius: pay with the gamma of ";

/// Why `message` is not a gamma link challenge for `hotkey` whose nonce is `nonce`, or `Ok`:
/// the rules of [`check_challenge`], and the API's template exactly, with `hotkey`, an account
/// id of letters, digits, `-`, and `_`, and `nonce` in their places and nothing after, so the
/// key signs only the link of its own hotkey and no other text.
pub(crate) fn check_gamma_link(
    message: &str,
    nonce: &str,
    hotkey: &str,
) -> std::result::Result<(), &'static str> {
    check_challenge(message, nonce)?;
    let account_id = |id: &str| {
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let matches = message
        .strip_prefix(GAMMA_LINK_PREFIX)
        .and_then(|rest| rest.strip_prefix(hotkey))
        .and_then(|rest| rest.strip_prefix(" for "))
        .and_then(|rest| rest.split_once(" nonce "))
        .is_some_and(|(account, rest)| account_id(account) && rest == nonce);
    if matches {
        Ok(())
    } else {
        Err("message is not the link of this hotkey")
    }
}

/// How every legacy Hippius wallet ownership challenge starts (`core.wallet_message`).
const WALLET_OWNERSHIP_PREFIX: &str = "Please sign this message to verify your ownership: ";

const ETH_PREAMBLE_SUFFIX: &str = " wants you to sign in with your Ethereum account:";
const SUBSTRATE_PREAMBLE_SUFFIX: &str = " wants you to sign in with your Substrate account:";

/// Why `message` is not a Hippius wallet sign-in challenge carrying `challenge` for
/// `(expected_evm, expected_ss58)` from the API at `api_origin`, or `Ok`:
/// - `challenge` must be 1 to 128 ASCII alphanumeric, `-`, or `_` bytes and appear in `message`;
/// - `message` must be 33 to [`MAX_CHALLENGE_BYTES`] bytes (never a 32-byte Substrate extrinsic
///   digest), hold no control character other than `\n`, hold no Unicode line/paragraph separator,
///   and never contain [`GAMMA_LINK_PREFIX`];
/// - `message` must either be the exact single-line legacy ownership challenge
///   (`Please sign this message to verify your ownership: <challenge>`) or parse line-by-line as a
///   strict EIP-4361 SIWE (or Substrate) Hippius sign-in message bound to `expected_evm` /
///   `expected_ss58`, `<domain>`, the exact Hippius statement, `URI`, `Version: 1`, `Chain ID` (for
///   Ethereum SIWE), `Nonce: <challenge>`, RFC 3339 `Issued At` / optional `Expiration Time`,
///   and optional `Resources: - urn:substrate:<expected_ss58>`, with zero unknown or trailing
///   lines;
/// - the challenge must belong to `api_origin` (see [`SignInOrigin`]): the legacy form names no
///   site, so it is signed only for the default API (and, in the `test-support` build, for an
///   API on this machine, see [`LEGACY_ON_THIS_MACHINE`]), and the SIWE `domain`, which the
///   `URI` repeats, must be a host of that API.
pub(crate) fn check_wallet_login(
    message: &str,
    challenge: &str,
    api_origin: &str,
    (expected_evm, expected_ss58): (&str, &str),
) -> std::result::Result<(), &'static str> {
    let Some(origin) = SignInOrigin::of(api_origin) else {
        return Err("came from an API origin that is not valid");
    };
    if challenge.is_empty()
        || challenge.len() > 128
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("has no valid `challenge`");
    }
    if message.len() <= 32 {
        return Err("message is 32 bytes or shorter");
    }
    if message.len() > MAX_CHALLENGE_BYTES {
        return Err("message is longer than 1024 bytes");
    }
    if message.chars().any(|c| c != '\n' && c.is_control()) {
        return Err("message holds a control character");
    }
    if message.contains(['\u{2028}', '\u{2029}']) {
        return Err("message holds a line or paragraph separator");
    }
    if !message.contains(challenge) {
        return Err("message does not hold its `challenge`");
    }
    if message.contains(GAMMA_LINK_PREFIX) {
        return Err("message is a gamma link challenge, not a wallet sign-in");
    }
    if message.strip_prefix(WALLET_OWNERSHIP_PREFIX) == Some(challenge) {
        return if origin.signs_legacy_form(LEGACY_ON_THIS_MACHINE) {
            Ok(())
        } else {
            Err("names no site, and `hippius` signs that form only for `https://api.hippius.com`")
        };
    }
    check_structured_sign_in(message, challenge, &origin, (expected_evm, expected_ss58))
}

/// Whether the domain-less legacy challenge is signed for an API on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyOnThisMachine {
    /// Refused, as for any API but the default one.
    Refused,
    /// Signed, as for the default API.
    Signed,
}

/// The legacy form names no site, so an API on this machine that relays the default API's
/// legacy challenge gets a sign-in there. Such an API need not be run by the phrase file's
/// owner: another user on a shared host, a container's published port, or an `ssh -L` or
/// `kubectl port-forward` to a remote API all listen on loopback, and none of them can read a
/// 0600 phrase file. So only the `test-support` build, which the e2e suite runs against its
/// loopback fake API and which no release enables, signs it there.
const LEGACY_ON_THIS_MACHINE: LegacyOnThisMachine = if cfg!(any(test, feature = "test-support")) {
    LegacyOnThisMachine::Signed
} else {
    LegacyOnThisMachine::Refused
};

/// The console host of the default API, where its sign-in page is.
const CONSOLE_HOST: &str = "console.hippius.com";

/// The API a wallet sign-in challenge came from, by what it may be a challenge of.
#[derive(Debug, PartialEq, Eq)]
enum SignInOrigin<'a> {
    /// `https://api.hippius.com`: a challenge of `api.hippius.com` or of the console,
    /// `console.hippius.com`, or one in the legacy form, which names no site.
    Default,
    /// `http://` or `https://` to `127.0.0.1` or `[::1]`: a challenge of `localhost` or
    /// `127.0.0.1` on any port, and one in the legacy form only as
    /// [`LEGACY_ON_THIS_MACHINE`] says.
    ThisMachine,
    /// Any other `https` origin: a challenge of its own host and port, or of the `console.`
    /// host beside an `api.` one, on the default port.
    Other { host: &'a str, port: u16 },
}

impl<'a> SignInOrigin<'a> {
    /// The kind of `api_origin`, a normalized origin such as [`crate::Client::origin_str`]
    /// gives; `None` for any other text.
    fn of(api_origin: &'a str) -> Option<Self> {
        let parsed = Origin::parse(api_origin).ok()?;
        if parsed.as_str() != api_origin {
            return None;
        }
        if parsed == Origin::parse(crate::config::DEFAULT_API_URL).ok()? {
            return Some(Self::Default);
        }
        let (scheme, authority) = api_origin.split_once("://")?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !authority.ends_with(']') => (host, port.parse().ok()?),
            _ => (authority, if scheme == "https" { 443 } else { 80 }),
        };
        if matches!(host, "127.0.0.1" | "[::1]") {
            return Some(Self::ThisMachine);
        }
        Some(Self::Other { host, port })
    }

    /// Whether a challenge in the legacy form, which names no site, is signed for this API.
    fn signs_legacy_form(&self, on_this_machine: LegacyOnThisMachine) -> bool {
        match self {
            Self::Default => true,
            Self::ThisMachine => on_this_machine == LegacyOnThisMachine::Signed,
            Self::Other { .. } => false,
        }
    }

    /// Whether a SIWE `domain` (`host` or `host:port`, already checked by
    /// [`is_valid_siwe_domain`]) is a site of this API.
    fn has_domain(&self, domain: &str) -> bool {
        let (host, port) = match domain.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok()),
            None => (domain, None),
        };
        let is = |name: &str| host.eq_ignore_ascii_case(name);
        let on_default_port = matches!(port, None | Some(443));
        match self {
            Self::Default => on_default_port && (is("api.hippius.com") || is(CONSOLE_HOST)),
            Self::ThisMachine => is("localhost") || is("127.0.0.1"),
            Self::Other {
                host: api_host,
                port: api_port,
            } => {
                let own = is(api_host) && port.unwrap_or(443) == *api_port;
                let console = api_host
                    .strip_prefix("api.")
                    .is_some_and(|rest| on_default_port && is(&format!("console.{rest}")));
                own || console
            }
        }
    }
}

fn check_structured_sign_in(
    message: &str,
    challenge: &str,
    origin: &SignInOrigin<'_>,
    (expected_evm, expected_ss58): (&str, &str),
) -> std::result::Result<(), &'static str> {
    const NOT_CHALLENGE: &str = "message is not a Hippius wallet sign-in challenge";
    let lines: Vec<&str> = message.split('\n').collect();
    if lines.len() < 9 {
        return Err(NOT_CHALLENGE);
    }
    let (domain, expected_addr, is_evm) =
        if let Some(d) = lines[0].strip_suffix(ETH_PREAMBLE_SUFFIX) {
            (d, expected_evm, true)
        } else if let Some(d) = lines[0].strip_suffix(SUBSTRATE_PREAMBLE_SUFFIX) {
            (d, expected_ss58, false)
        } else {
            return Err(NOT_CHALLENGE);
        };
    if !is_valid_siwe_domain(domain) {
        return Err(NOT_CHALLENGE);
    }
    if !origin.has_domain(domain) {
        return Err("is for a site that is not this API's");
    }
    if lines[1] != expected_addr {
        return Err("challenge address does not match the wallet key");
    }
    let expected_stmt =
        format!("Sign in to Hippius. Sign this only in a Hippius app or on {domain}.");
    if !lines[2].is_empty() || lines[3] != expected_stmt || !lines[4].is_empty() {
        return Err(NOT_CHALLENGE);
    }
    let mut idx = 5;
    let Some(uri) = lines.get(idx).and_then(|l| l.strip_prefix("URI: ")) else {
        return Err(NOT_CHALLENGE);
    };
    if !uri_matches_domain(uri, domain, origin) {
        return Err(NOT_CHALLENGE);
    }
    idx += 1;
    if lines.get(idx) != Some(&"Version: 1") {
        return Err(NOT_CHALLENGE);
    }
    idx += 1;
    if is_evm {
        let Some(chain_id) = lines.get(idx).and_then(|l| l.strip_prefix("Chain ID: ")) else {
            return Err(NOT_CHALLENGE);
        };
        if chain_id.is_empty()
            || chain_id.starts_with('0')
            || !chain_id.bytes().all(|b| b.is_ascii_digit())
            || chain_id.parse::<u64>().is_err()
        {
            return Err(NOT_CHALLENGE);
        }
        idx += 1;
    }
    if !(8..=128).contains(&challenge.len())
        || !challenge.bytes().all(|b| b.is_ascii_alphanumeric())
        || lines.get(idx).and_then(|l| l.strip_prefix("Nonce: ")) != Some(challenge)
    {
        return Err(NOT_CHALLENGE);
    }
    idx += 1;
    let Some(issued) = lines.get(idx).and_then(|l| l.strip_prefix("Issued At: ")) else {
        return Err(NOT_CHALLENGE);
    };
    if crate::time::rfc3339(issued).is_none() {
        return Err(NOT_CHALLENGE);
    }
    idx += 1;
    if let Some(exp) = lines
        .get(idx)
        .and_then(|l| l.strip_prefix("Expiration Time: "))
    {
        if crate::time::rfc3339(exp).is_none() {
            return Err(NOT_CHALLENGE);
        }
        idx += 1;
    }
    if lines.get(idx) == Some(&"Resources:") {
        idx += 1;
        let expected_res = format!("- urn:substrate:{expected_ss58}");
        if lines.get(idx).copied() != Some(expected_res.as_str()) {
            return Err("challenge resource does not match the wallet key");
        }
        idx += 1;
    }
    if idx != lines.len() {
        return Err(NOT_CHALLENGE);
    }
    Ok(())
}

fn is_valid_siwe_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    let (host, port_opt) = match domain.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (domain, None),
    };
    if let Some(port) = port_opt
        && (port.is_empty()
            || port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return false;
    }
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Whether the SIWE `URI` is on `domain`, over `https`, or over plain `http` on this machine.
fn uri_matches_domain(uri: &str, domain: &str, origin: &SignInOrigin<'_>) -> bool {
    let rest = uri.strip_prefix("https://").or_else(|| {
        uri.strip_prefix("http://")
            .filter(|_| *origin == SignInOrigin::ThisMachine)
    });
    let Some(rest) = rest else {
        return false;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((auth, tail)) => (auth, tail),
        None => (rest, ""),
    };
    authority == domain
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_'))
}

/// Generates a fresh 12-word English BIP-39 phrase from 128 bits of OS CSPRNG entropy.
/// The entropy buffer is zeroized before returning, and the returned [`Zeroizing`] string clears
/// its bytes on drop.
///
/// # Errors
///
/// `internal` when the operating system CSPRNG refuses to provide random bytes.
pub fn generate_phrase() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0_u8; 16]);
    crate::ids::refused_without_random(getrandom::getrandom(&mut *entropy), "a wallet phrase")?;
    Ok(phrase_from_entropy(&entropy))
}

fn phrase_from_entropy(entropy: &[u8; 16]) -> Zeroizing<String> {
    let mnemonic =
        Mnemonic::from_entropy(entropy).expect("16 bytes is valid 128-bit BIP-39 entropy");
    Zeroizing::new(mnemonic.to_string())
}

/// A file to write a newly generated wallet phrase to, checked before the phrase exists: not a
/// symlink, not another kind of file, private, and writable by its owner. It records whether the
/// file held a phrase then, so that [`PhraseFile::write`] overwrites only what the caller saw
/// and asked about, and refuses a phrase another process wrote since.
#[derive(Debug)]
pub struct PhraseFile {
    path: std::path::PathBuf,
    flag: &'static str,
    held_phrase: bool,
}

impl PhraseFile {
    /// Checks `path`, named by `flag`, without writing anything (so a `--dry-run` can call it).
    ///
    /// # Errors
    ///
    /// `usage` when `path` is a symlink, not a regular file, readable by others, or read-only.
    pub fn check(path: &Path, flag: &'static str) -> Result<Self> {
        let guarded = wallet_phrase_guarded(flag);
        let held_phrase = PrivateFile::load(path, guarded)?
            .is_some_and(|existing| !existing.iter().all(u8::is_ascii_whitespace));
        if let Some(file) = PrivateFile::existing(path, guarded)? {
            file.check_owner_can_write()?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            flag,
            held_phrase,
        })
    }

    /// Whether the file held a phrase when it was checked, which [`PhraseFile::write`]
    /// replaces for good: the caller asks before it writes.
    pub fn holds_phrase(&self) -> bool {
        self.held_phrase
    }

    /// Atomically writes `phrase` (plus a trailing newline) with mode `0600` (creating any
    /// missing parent directories with mode `0700`), under the file's lock, refusing symlinks and
    /// files others can read. Never quotes `phrase`.
    ///
    /// # Errors
    ///
    /// `usage` when the file or its directory fails the private-file checks; `conflict` when
    /// the file held no phrase when it was checked and holds one now; `internal` on an
    /// unexpected I/O failure.
    pub fn write(&self, phrase: &str) -> Result<()> {
        let guarded = wallet_phrase_guarded(self.flag);
        let file = PrivateFile::ensure(&self.path, guarded)?;
        let _lock = file.lock()?;
        if !self.held_phrase
            && let Some(existing) = PrivateFile::load(&self.path, guarded)?
            && !existing.iter().all(u8::is_ascii_whitespace)
        {
            return Err(concurrent_phrase_conflict(&self.path));
        }
        let mut bytes = Zeroizing::new(String::with_capacity(phrase.len() + 1));
        bytes.push_str(phrase);
        bytes.push('\n');
        file.write(bytes.as_bytes())
    }
}

const fn wallet_phrase_guarded(flag: &'static str) -> Guarded {
    Guarded {
        what: "the wallet phrase file",
        holds: "a wallet phrase",
        included: Some("the wallet phrase"),
        named_by: NamedBy::Flag(flag),
    }
}

fn concurrent_phrase_conflict(path: &Path) -> Error {
    Error::new(
        crate::error::Failure::Conflict,
        format!(
            "the wallet phrase file {} was populated while `hippius` was starting, so `hippius` \
             did not overwrite it",
            crate::phrase::quote_path(path)
        ),
    )
    .with_hint(
        "confirm with the user and re-run with `--yes` to overwrite it, or omit `--generate` to \
         sign in with that phrase",
    )
}

/// The hotkey phrase in the file `flag` names, held to the config file's checks: a regular
/// file of the current user, not a symlink, with no bits for the group or others, at most 1
/// MiB, in a directory no one else can write. It holds the BIP-39 words a Bittensor hotkey was
/// made from, such as `btcli` prints at its creation. The bytes are read into a buffer sized up
/// front and cleared when dropped. Messages name the hotkey, never the words.
///
/// # Errors
///
/// `usage` when a check refuses the file, it does not exist, or it is not UTF-8 text.
pub fn read_hotkey_file(path: &Path, flag: &'static str) -> Result<Zeroizing<String>> {
    read_seed_file(path, flag, "the hotkey file", "a hotkey phrase", "hotkey")
}

/// The wallet phrase in the file `flag` names, held to the same `0600` regular-file and
/// private-directory checks as [`read_hotkey_file`], never quoting a missing path or any words.
///
/// # Errors
///
/// `usage` when a check refuses the file, it does not exist, or it is not UTF-8 text.
pub fn read_phrase_file(path: &Path, flag: &'static str) -> Result<Zeroizing<String>> {
    read_seed_file(
        path,
        flag,
        "the wallet phrase file",
        "a wallet phrase",
        "wallet",
    )
}

fn read_seed_file(
    path: &Path,
    flag: &'static str,
    what: &'static str,
    holds: &'static str,
    noun: &'static str,
) -> Result<Zeroizing<String>> {
    let guarded = Guarded {
        what,
        holds,
        included: None,
        named_by: NamedBy::Flag(flag),
    };
    let Some(bytes) = PrivateFile::load(path, guarded)? else {
        // A path that is itself a phrase was passed in place of a file: it is not quoted, so
        // the words go no further than the argv they are already in.
        if path.to_str().is_some_and(holds_phrase) {
            return Err(phrase_in_argv());
        }
        // Nor is a path that names no file, which may be a secret passed in its place.
        return Err(Error::usage(
            format!(
                "{what} `{flag}` names does not exist; the path is not repeated here, in case \
                 it is the {noun} itself"
            ),
            format!("pass `{flag}` a file that holds only the {noun}'s words"),
        ));
    };
    // A path that is itself a phrase is named by its flag, as a missing one is.
    let named = if path.to_str().is_some_and(holds_phrase) {
        format!("`{flag}` names")
    } else {
        crate::phrase::quote_path(path)
    };
    utf8_text(bytes).ok_or_else(|| {
        Error::usage(
            format!("{what} {named} is not UTF-8 text"),
            format!("pass `{flag}` a file that holds only the {noun}'s words"),
        )
    })
}

/// The fewest words in a row on the English BIP-39 list that [`holds_phrase`] takes for a
/// seed phrase: the 12 of the shortest phrase.
const PHRASE_WORDS: usize = 12;

/// Whether `text` holds what looks like a seed phrase, such as a hotkey's words or an
/// account's access key: 12 or more words in a row, each on the English BIP-39 list, in any
/// letter case. `hippius` refuses a command line that does, on every run and before it parses,
/// without quoting it ([`phrase_in_argv`]), since an error that repeats it would copy the
/// words into a log or a transcript.
pub fn holds_phrase(text: &str) -> bool {
    let mut run = 0;
    for word in text.split_whitespace() {
        let listed = Language::English
            .find_word(&word.to_ascii_lowercase())
            .is_some();
        run = if listed { run + 1 } else { 0 };
        if run >= PHRASE_WORDS {
            return true;
        }
    }
    false
}

/// The characters that join the parts of a word without a visible mark: the soft hyphen, the
/// zero-width space, joiners, the word joiner, and the byte order mark. Dropped rather than
/// read as a space, so they cannot split a word of a seed phrase.
pub const INVISIBLE_JOINS: [char; 6] = [
    '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
];

/// The lengths of a BIP-39 phrase, in words.
const PHRASE_LENGTHS: [usize; 5] = [12, 15, 18, 21, 24];

/// Whether `text` holds a seed phrase, such as an account's access key, that a person must
/// not read, as in a support ticket:
/// 12, 15, 18, 21, or 24 words in a row on the English BIP-39 list whose checksum holds, after
/// NFKD normalization, in any letter case, with anything that is not a letter read as a space,
/// so a numbered or comma-separated list of the words is found.
///
/// The checksum tells a key from prose: everyday words (`please`, `help`, `account`, `error`)
/// are on the list, and twelve of them in a row are common in a message, but only about one
/// window of twelve in 16 has a valid checksum (its four checksum bits); every window of every
/// BIP-39 length is tried, so a longer run of listed words is found more often. A key with a
/// mistyped word fails it too, so this guards against a pasted key, not a damaged one. Every
/// copy of the text is cleared when dropped.
pub fn holds_checked_phrase(text: &str) -> bool {
    let mut words = Zeroizing::new(String::with_capacity(text.nfkd().map(char::len_utf8).sum()));
    words.extend(
        text.nfkd()
            .filter(|c| !INVISIBLE_JOINS.contains(c))
            .map(|c| {
                if c.is_alphabetic() {
                    c.to_ascii_lowercase()
                } else {
                    ' '
                }
            }),
    );
    let words: Vec<&str> = words.split_whitespace().collect();
    let listed = |word: &&&str| Language::English.find_word(word).is_some();
    let mut at = 0;
    while at < words.len() {
        let run = words[at..].iter().take_while(listed).count();
        let checked = PHRASE_LENGTHS.iter().any(|&length| {
            words[at..at + run].windows(length).any(|window| {
                let candidate = Zeroizing::new(window.join(" "));
                Mnemonic::parse_in_normalized(Language::English, &candidate).is_ok()
            })
        });
        if checked {
            return true;
        }
        at += run.max(1);
    }
    false
}

/// The refusal of a command line that holds a seed phrase ([`holds_phrase`]): `usage`, with
/// nothing of the command line in it. `hippius` takes no account access key, and the only input
/// that takes such words is the hotkey file of `hippius billing gamma hotkeys create`, so the
/// hint keeps the two apart: an access key put in the hotkey file would link the account's
/// own key as a hotkey.
pub fn phrase_in_argv() -> Error {
    Error::usage(
        "the command line holds what looks like a seed phrase, so it is not repeated here; \
         treat the words as exposed to anyone who can read this machine's process list or shell \
         history",
        "keep seed phrases off the command line: sign in with a console token at `hippius auth \
         login`, and pass a Bittensor hotkey's words only in the file `--hotkey-file` names",
    )
}

/// The phrase in `text` as a mnemonic, or a refusal that names `source` and `kind` (`"hotkey"`
/// or `"wallet"`) and never quotes the phrase.
fn parse(text: &str, source: &Source, kind: &'static str) -> Result<Mnemonic> {
    // ASCII is already NFKD; any other text is normalized into a buffer that is cleared when
    // dropped, which bip39's own normalization would leave behind. Its size is counted first,
    // so filling it never reallocates and frees a copy nothing clears.
    let normalized = Zeroizing::new(if text.is_ascii() {
        String::new()
    } else {
        let mut normalized = String::with_capacity(text.nfkd().map(char::len_utf8).sum());
        normalized.extend(text.nfkd());
        normalized
    });
    let words = if text.is_ascii() { text } else { &normalized };
    let from = source.suffix();
    let problem = match Mnemonic::parse_in_normalized(Language::English, words) {
        Ok(mnemonic) => return Ok(mnemonic),
        Err(_) if words.split_whitespace().next().is_none() => {
            format!("the {kind} phrase{from} is empty")
        }
        Err(bip39::Error::BadWordCount(count)) => format!(
            "the {kind} phrase{from} has {count} words, and a BIP-39 phrase has 12, 15, 18, \
             21, or 24"
        ),
        Err(bip39::Error::UnknownWord(index)) => format!(
            "word {} of the {kind} phrase{from} is not on the English BIP-39 word list",
            index + 1
        ),
        // The library's own words are not passed on, so none can carry the phrase.
        Err(_) => format!(
            "the {kind} phrase{from} fails its BIP-39 checksum: a word is wrong or out of \
             place"
        ),
    };
    let hint = match source {
        Source::File { flag, path } if path.as_os_str() == "-" => {
            format!("pipe only the {kind}'s words to `{flag} -`")
        }
        Source::File { flag, .. } => {
            format!("leave only the {kind}'s words in the file `{flag}` names")
        }
        Source::Argument
        | Source::Flag(_)
        | Source::Variable(_)
        | Source::Profile { .. }
        | Source::ExtensionSlot { .. }
        | Source::Default => format!("pass the file that holds the {kind}'s words"),
    };
    Err(Error::usage(problem, hint))
}

/// The SS58 address of a 32-byte public key with [`SS58_PREFIX`]: base58 of the prefix, the
/// key, and the first two bytes of the BLAKE2b-512 of `SS58PRE`, the prefix, and the key.
fn ss58(public: &[u8; 32]) -> String {
    let mut payload = vec![SS58_PREFIX];
    payload.extend_from_slice(public);
    let checksum = Blake2b512::new()
        .chain_update(b"SS58PRE")
        .chain_update(&payload)
        .finalize();
    payload.extend_from_slice(&checksum[..2]);
    base58(&payload)
}

/// `bytes` in base58 with the Bitcoin alphabet: one `1` for each leading zero byte, then the
/// rest as a big-endian number in base 58.
fn base58(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    // Base-58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &bytes[zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = u8::try_from(carry % 58).expect("a remainder of 58 fits a byte");
            carry /= 58;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 58).expect("a remainder of 58 fits a byte"));
            carry /= 58;
        }
    }
    let mut text = "1".repeat(zeros);
    text.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(ALPHABET[usize::from(d)])),
    );
    text
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::PathBuf;

    use super::*;

    /// Foundry's, Hardhat's, and Anvil's default phrase.
    const TEST_PHRASE: &str = "test test test test test test test test test test test junk";
    /// Substrate's development phrase, `DEV_PHRASE` in `sp-core`.
    const DEV_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

    fn file() -> Source {
        Source::File {
            flag: "--hotkey-file",
            path: PathBuf::from("hotkey.txt"),
        }
    }

    fn key(phrase: &str) -> Hotkey {
        Hotkey::from_phrase(phrase, &file()).unwrap()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A hotkey file path that holds a phrase is never quoted: a missing one is refused as a
    /// phrase on the command line, and one that exists is named by its flag.
    #[test]
    fn a_hotkey_path_that_holds_a_phrase_is_not_quoted() {
        let dir = std::env::temp_dir().join(format!("hippius-hotkey-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)
            .unwrap();
        let named = dir.join(format!("x {DEV_PHRASE}"));
        let missing = read_hotkey_file(&named, "--hotkey-file").unwrap_err();
        assert_eq!(missing.message(), phrase_in_argv().message());
        std::fs::write(&named, b"\xff\xfe").unwrap();
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = read_hotkey_file(&named, "--hotkey-file").unwrap_err();
        assert_eq!(
            error.message(),
            "the hotkey file `--hotkey-file` names is not UTF-8 text"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The SS58 address is the one Substrate tools and Hippius wallets derive from this
    /// phrase; a change here would read a different hotkey from every existing phrase.
    #[test]
    fn the_test_phrase_derives_the_known_address() {
        assert_eq!(
            key(TEST_PHRASE).ss58_address(),
            "5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8"
        );
    }

    /// `subkey inspect` of the bare development phrase (no `//Alice`, which is a hard
    /// derivation below it), as Substrate's documentation prints it: public key
    /// `0x46ebddef8cd9bb167dc30878d7113b7e168e6f0646beffd77d69d39bad76b47a`.
    #[test]
    fn the_substrate_dev_phrase_derives_the_subkey_address() {
        let key = key(DEV_PHRASE);
        assert_eq!(
            hex(&key.sr25519.public.to_bytes()),
            "46ebddef8cd9bb167dc30878d7113b7e168e6f0646beffd77d69d39bad76b47a"
        );
        assert_eq!(
            key.ss58_address(),
            "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV"
        );
    }

    #[test]
    fn whitespace_and_nfkd_forms_derive_the_same_key() {
        let plain = key(TEST_PHRASE);
        let spaced = key(&format!("  {}\n", TEST_PHRASE.replace(' ', " \t\n ")));
        assert_eq!(spaced.ss58_address(), plain.ss58_address());
        // An ideographic space (U+3000) is NFKD-normalized to a plain space, and so is a
        // no-break space.
        let wide = key(&TEST_PHRASE.replace(' ', "\u{3000}"));
        assert_eq!(wide.ss58_address(), plain.ss58_address());
        let nbsp = key(&DEV_PHRASE.replace(' ', "\u{a0}"));
        assert_eq!(nbsp.ss58_address(), key(DEV_PHRASE).ss58_address());
    }

    fn gamma_message(hotkey: &str) -> String {
        format!("Hippius: pay with the gamma of {hotkey} for 42 nonce 4f1c2b3a49")
    }

    #[test]
    fn the_gamma_link_signature_verifies_over_the_raw_message() {
        let key = key(TEST_PHRASE);
        let message = gamma_message(key.ss58_address());
        let signed = key.sign_gamma_link(&message, "4f1c2b3a49").unwrap();
        let hex_digits = signed.strip_prefix("0x").unwrap();
        assert_eq!(hex_digits.len(), 128);
        let signature = schnorrkel::Signature::from_bytes(&unhex(hex_digits)).unwrap();
        let public = &key.sr25519.public;
        assert!(
            public
                .verify_simple(SIGNING_CONTEXT, message.as_bytes(), &signature)
                .is_ok()
        );
        assert!(
            public
                .verify_simple(SIGNING_CONTEXT, b"another message", &signature)
                .is_err()
        );
        assert!(
            public
                .verify_simple(b"other", message.as_bytes(), &signature)
                .is_err()
        );
        // A raw-bytes signature is not one of the `<Bytes>`-wrapped message.
        let wrapped = format!("<Bytes>{message}</Bytes>");
        assert!(
            public
                .verify_simple(SIGNING_CONTEXT, wrapped.as_bytes(), &signature)
                .is_err()
        );
    }

    #[test]
    fn a_gamma_link_of_another_hotkey_or_another_text_is_not_signed() {
        let other = key(DEV_PHRASE);
        let key = key(TEST_PHRASE);
        for (message, nonce) in [
            // Another hotkey's link.
            (gamma_message(other.ss58_address()), "4f1c2b3a49"),
            // This hotkey's address as the start of a longer one.
            (
                format!(
                    "Hippius: pay with the gamma of {}x for 42 nonce 4f1c2b3a49",
                    key.ss58_address()
                ),
                "4f1c2b3a49",
            ),
            // Not a gamma link at all, though it names the hotkey and the nonce.
            (
                format!(
                    "Sign in to Hippius as {} with challenge 4f1c2b3a49",
                    key.ss58_address()
                ),
                "4f1c2b3a49",
            ),
            // The nonce the answer names is not in the message.
            (gamma_message(key.ss58_address()), "ffffffff"),
            // The template with more text after the nonce.
            (
                format!("{} and pay 100 TAO", gamma_message(key.ss58_address())),
                "4f1c2b3a49",
            ),
            // The nonce elsewhere than at the end, and an account id with a space.
            (
                format!(
                    "Hippius: pay with the gamma of {} for a b nonce 4f1c2b3a49",
                    key.ss58_address()
                ),
                "4f1c2b3a49",
            ),
        ] {
            let error = key.sign_gamma_link(&message, nonce).unwrap_err();
            assert_eq!(error.code(), crate::error::Code::Internal, "{message}");
            assert!(error.to_string().contains("signed nothing"), "{error}");
        }
    }

    #[test]
    fn a_bad_phrase_is_refused_without_quoting_it() {
        let cases = [
            ("", "the hotkey phrase from `hotkey.txt` is empty"),
            (" \n\t", "the hotkey phrase from `hotkey.txt` is empty"),
            (
                "test test test",
                "the hotkey phrase from `hotkey.txt` has 3 words, and a BIP-39 phrase has 12, \
                 15, 18, 21, or 24",
            ),
            (
                "test test test test zzsentinel test test test test test test junk",
                "word 5 of the hotkey phrase from `hotkey.txt` is not on the English BIP-39 \
                 word list",
            ),
            (
                "Test test test test test test test test test test test junk",
                "word 1 of the hotkey phrase from `hotkey.txt` is not on the English BIP-39 \
                 word list",
            ),
            (
                "test test test test test test test test test test test test",
                "the hotkey phrase from `hotkey.txt` fails its BIP-39 checksum: a word is wrong \
                 or out of place",
            ),
            (
                "tést test test test test test test test test test test junk",
                "word 1 of the hotkey phrase from `hotkey.txt` is not on the English BIP-39 \
                 word list",
            ),
        ];
        for (phrase, message) in cases {
            let error = Hotkey::from_phrase(phrase, &file()).unwrap_err();
            assert_eq!(error.code(), crate::error::Code::Usage);
            assert_eq!(error.message(), message, "{phrase:?}");
            assert_eq!(
                error.hint(),
                Some("leave only the hotkey's words in the file `--hotkey-file` names")
            );
            assert!(!error.message().contains("zzsentinel"));
        }
        let stdin = Source::File {
            flag: "--hotkey-file",
            path: PathBuf::from("-"),
        };
        let error = Hotkey::from_phrase("x", &stdin).unwrap_err();
        assert_eq!(
            error.hint(),
            Some("pipe only the hotkey's words to `--hotkey-file -`")
        );
        for source in [Source::Default, Source::Argument] {
            let error = Hotkey::from_phrase("x", &source).unwrap_err();
            assert_eq!(
                error.hint(),
                Some("pass the file that holds the hotkey's words"),
                "{source:?}"
            );
        }
    }

    #[test]
    fn debug_shows_the_address_only() {
        let debug = format!("{:?}", key(TEST_PHRASE));
        assert_eq!(
            debug,
            "Hotkey { ss58_address: \"5GmS1wtCfR4tK5SSgnZbVT4kYw5W8NmxmijcsxCQE6oLW6A8\", .. }"
        );
    }

    /// Twelve listed words in a row, in any letter case and among other text, are a seed
    /// phrase on the command line; eleven are not.
    #[test]
    fn twelve_listed_words_in_a_row_are_a_phrase() {
        let words: Vec<&str> = DEV_PHRASE.split_whitespace().collect();
        assert!(!holds_phrase(&words[..11].join(" ")));
        assert!(!holds_phrase(&format!(
            "{} x {}",
            words[..6].join(" "),
            words[6..].join(" ")
        )));
        assert!(holds_phrase(&format!("x {DEV_PHRASE} y")));
        assert!(holds_phrase(&DEV_PHRASE.to_uppercase()));
        assert!(!holds_phrase(""));
    }

    /// The refusal of a phrase on the command line repeats nothing of it and names the one
    /// input that takes such words.
    #[test]
    fn a_phrase_in_argv_is_refused_with_the_hotkey_file() {
        let error = phrase_in_argv();
        assert_eq!(error.code(), crate::error::Code::Usage);
        assert_eq!(
            error.message(),
            "the command line holds what looks like a seed phrase, so it is not repeated here; \
             treat the words as exposed to anyone who can read this machine's process list or \
             shell history"
        );
        assert_eq!(
            error.hint(),
            Some(
                "keep seed phrases off the command line: sign in with a console token at `hippius \
                 auth login`, and pass a Bittensor hotkey's words only in the file \
                 `--hotkey-file` names"
            )
        );
    }

    /// A key is found by its checksum, in any case, NFKD form, and separator, inside prose;
    /// twelve listed words whose checksum fails are not a key.
    #[test]
    fn a_checked_phrase_is_found_and_prose_is_not() {
        let phrase = TEST_PHRASE;
        let fullwidth: String = phrase
            .chars()
            // Fullwidth Latin letters, which NFKD folds back to ASCII.
            .map(|c| match c {
                'a'..='z' => char::from_u32(u32::from(c) - u32::from('a') + 0xff41).unwrap(),
                other => other,
            })
            .collect();
        for text in [
            phrase.to_owned(),
            format!("my key: {}. thanks", phrase.to_uppercase()),
            phrase.replace(' ', ", "),
            fullwidth,
        ] {
            assert!(holds_checked_phrase(&text), "{text}");
        }
        for text in [
            "please help can you check this token error when you have that file",
            "",
            "abandon",
        ] {
            assert!(!holds_checked_phrase(text), "{text}");
        }
    }

    /// PBKDF2-HMAC-SHA-512 of "password" and "salt", one iteration, 64 bytes, as published
    /// for RFC 6070's inputs with SHA-512.
    #[test]
    fn pbkdf2_hmac_sha512_matches_the_published_vector() {
        let mut out = [0_u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha512>(b"password", b"salt", 1, &mut out);
        assert_eq!(
            hex(&out),
            concat!(
                "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252",
                "c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce",
            )
        );
    }

    /// RFC 7693 Appendix A, BLAKE2b-512 of "abc", and an SS58 address whose checksum was
    /// computed independently: prefix 42 and the key bytes 0 to 31.
    #[test]
    fn blake2b512_and_the_ss58_checksum_match_known_vectors() {
        assert_eq!(
            hex(&Blake2b512::digest(b"abc")),
            concat!(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            )
        );
        let public: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(
            ss58(&public),
            "5C4iA2und8WV6mbvTBYupm2eZwtxk3wCYUM2SFHXSyQuapGp"
        );
    }

    #[test]
    fn only_a_challenge_passes_the_checks() {
        let key = key(TEST_PHRASE);
        let nonce = "8f2c41d09a7b";
        let ok = format!("Sign in to Hippius with challenge {nonce}");
        assert!(check_challenge(&ok, nonce).is_ok());
        let long = format!("{nonce} {}", "a".repeat(1024));
        let siwe = format!(
            "example.com wants you to sign in with your Ethereum account:\n{}\n\nNonce: {nonce}",
            key.ss58_address()
        );
        let cases = [
            (ok.as_str(), "", "has no `challenge`"),
            (ok.as_str(), "  ", "has no `challenge`"),
            (
                ok.as_str(),
                "another-nonce",
                "message does not hold its `challenge`",
            ),
            (
                "8f2c41d09a7b, 32 bytes in all!!",
                nonce,
                "message is 32 bytes or shorter",
            ),
            (long.as_str(), nonce, "message is longer than 1024 bytes"),
            (siwe.as_str(), nonce, "message holds a control character"),
            (
                "Sign in to Hippius 8f2c41d09a7b\u{1b}[2J",
                nonce,
                "message holds a control character",
            ),
            (
                "example.com wants you to sign in\u{2028}Nonce: 8f2c41d09a7b",
                nonce,
                "message holds a line or paragraph separator",
            ),
            (
                "example.com wants you to sign in\u{2029}Nonce: 8f2c41d09a7b",
                nonce,
                "message holds a line or paragraph separator",
            ),
        ];
        for (message, challenge, why) in cases {
            assert_eq!(check_challenge(message, challenge), Err(why), "{message:?}");
            let error = key.sign_gamma_link(message, challenge).unwrap_err();
            assert_eq!(error.code(), crate::error::Code::Internal);
            assert!(error.message().contains(why), "{}", error.message());
        }
        // Exactly 33 and exactly 1024 bytes pass.
        let short = format!("{nonce}{}", "x".repeat(33 - nonce.len()));
        assert!(check_challenge(&short, nonce).is_ok());
        let edge = format!("{nonce}{}", "x".repeat(1024 - nonce.len()));
        assert!(check_challenge(&edge, nonce).is_ok());
    }

    #[test]
    fn base58_keeps_leading_zeros() {
        assert_eq!(base58(&[]), "");
        assert_eq!(base58(&[0, 0, 1]), "112");
        assert_eq!(base58(b"hello world"), "StV1DL6CwTryKyV");
        assert_eq!(base58(&[0xff; 4]), "7YXq9G");
    }

    #[test]
    fn generate_phrase_and_private_wallet_files_roundtrip_and_refuse_overwrites() {
        let generated = generate_phrase().unwrap();
        assert_eq!(generated.split_whitespace().count(), 12);
        let second = generate_phrase().unwrap();
        assert_ne!(&*generated, &*second);
        assert_eq!(
            &*phrase_from_entropy(&[0_u8; 16]),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about"
        );

        let dir = std::env::temp_dir().join(format!("hipc-wallet-gen-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let wallet_path = dir.join("sub").join("wallet.key");
        // A missing parent directory passes the check, holding no phrase, and nothing is created.
        let fresh = PhraseFile::check(&wallet_path, "--phrase-file").unwrap();
        assert!(!fresh.holds_phrase());
        assert!(!dir.exists());

        fresh.write(&generated).unwrap();
        let meta = std::fs::symlink_metadata(&wallet_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let read_back = read_phrase_file(&wallet_path, "--phrase-file").unwrap();
        assert_eq!(read_back.trim(), &*generated);
        let source = Source::File {
            flag: "--phrase-file",
            path: wallet_path.clone(),
        };
        let k1 = WalletKey::from_phrase(&read_back, &source).unwrap();
        let k2 = Hotkey::from_phrase(&generated, &source).unwrap();
        assert_eq!(k1.ss58_address(), k2.ss58_address());
        assert!(k1.evm_address().starts_with("0x"));
        assert!(format!("{k1:?}").contains(k1.evm_address()));

        // A phrase written after the check, which saw none, is not overwritten.
        let err2 = fresh.write(&second).unwrap_err();
        assert_eq!(err2.code(), crate::error::Code::Conflict);
        assert_eq!(
            read_phrase_file(&wallet_path, "--phrase-file")
                .unwrap()
                .trim(),
            &*generated
        );

        // A phrase the check saw is replaced, and a whitespace-only file holds none.
        let existing = PhraseFile::check(&wallet_path, "--phrase-file").unwrap();
        assert!(existing.holds_phrase());
        existing.write(&second).unwrap();
        assert_eq!(
            read_phrase_file(&wallet_path, "--phrase-file")
                .unwrap()
                .trim(),
            &*second
        );

        let blank_path = dir.join("sub").join("blank.key");
        std::fs::write(&blank_path, b"  \n").unwrap();
        std::fs::set_permissions(&blank_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let blank = PhraseFile::check(&blank_path, "--phrase-file").unwrap();
        assert!(!blank.holds_phrase());
        blank.write(&generated).unwrap();

        let bad_err = WalletKey::from_phrase("bad", &source).unwrap_err();
        assert!(bad_err.message().contains("the wallet phrase"));
        let missing_err =
            read_phrase_file(&dir.join("sub").join("missing.key"), "--phrase-file").unwrap_err();
        assert!(missing_err.message().contains("does not exist"));
        let argv_phrase_err =
            read_phrase_file(Path::new(TEST_PHRASE), "--phrase-file").unwrap_err();
        assert_eq!(argv_phrase_err.code(), crate::error::Code::Usage);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The default API origin, as `Client::origin_str` gives it.
    const DEFAULT_ORIGIN: &str = "https://api.hippius.com";

    /// The API origin each accepted challenge of the next test comes from.
    fn origin_of(message: &str) -> &'static str {
        if message.starts_with("localhost:") {
            "http://127.0.0.1:8443"
        } else {
            DEFAULT_ORIGIN
        }
    }

    /// An Ethereum SIWE challenge of `domain`, whose `URI` is `uri`.
    fn siwe_of(evm: &str, nonce: &str, domain: &str, uri: &str) -> String {
        format!(
            "{domain} wants you to sign in with your Ethereum account:\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on {domain}.\n\n\
             URI: {uri}\nVersion: 1\nChain ID: 1\nNonce: {nonce}\n\
             Issued At: 2026-12-15T12:00:00.000Z"
        )
    }

    /// A challenge is signed only for the API it belongs to, so an origin set by `--api-url`
    /// or `HIPPIUS_API_URL` cannot relay one of another site, or the Hippius API's own
    /// domain-less legacy challenge, and get it signed.
    #[test]
    fn a_wallet_challenge_is_signed_only_for_its_own_api() {
        let wkey = WalletKey::from_phrase(TEST_PHRASE, &file()).unwrap();
        let evm = wkey.evm_address();
        let nonce = "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e";
        let legacy = format!("Please sign this message to verify your ownership: {nonce}");
        let siwe = |domain: &str, uri: &str| siwe_of(evm, nonce, domain, uri);
        let staging = "https://api.staging.example";
        let accepted = [
            (legacy.clone(), DEFAULT_ORIGIN),
            (legacy.clone(), "http://127.0.0.1:8080"),
            (legacy, "https://[::1]:8443"),
            (
                siwe("console.hippius.com", "https://console.hippius.com/login"),
                DEFAULT_ORIGIN,
            ),
            (
                siwe("api.hippius.com", "https://api.hippius.com"),
                DEFAULT_ORIGIN,
            ),
            (
                siwe("api.staging.example", "https://api.staging.example"),
                staging,
            ),
            (
                siwe("console.staging.example", "https://console.staging.example"),
                staging,
            ),
            (
                siwe("api.example.com:8443", "https://api.example.com:8443"),
                "https://api.example.com:8443",
            ),
            (
                siwe("localhost:3000", "http://localhost:3000"),
                "http://127.0.0.1:8080",
            ),
        ];
        for (message, origin) in &accepted {
            assert!(
                wkey.sign_wallet_login(message, nonce, origin).is_ok(),
                "{origin}: {message}"
            );
        }
    }

    /// The refusals of the test above: a legacy challenge off the default API and this
    /// machine, an origin that is not normalized, and a SIWE domain or `URI` of another site.
    #[test]
    fn a_wallet_challenge_of_another_api_is_not_signed() {
        let wkey = WalletKey::from_phrase(TEST_PHRASE, &file()).unwrap();
        let evm = wkey.evm_address();
        let nonce = "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e";
        let legacy = format!("Please sign this message to verify your ownership: {nonce}");
        let siwe = |domain: &str, uri: &str| siwe_of(evm, nonce, domain, uri);
        let staging = "https://api.staging.example";
        let not_this_api = "is for a site that is not this API's";
        let refused = [
            (legacy.clone(), staging, "names no site"),
            (
                legacy.clone(),
                "https://API.hippius.com",
                "API origin that is not valid",
            ),
            (legacy, "api.hippius.com", "API origin that is not valid"),
            (
                siwe("console.hippius.com", "https://console.hippius.com"),
                "https://evil.example",
                not_this_api,
            ),
            (
                siwe("api.hippius.com", "https://api.hippius.com"),
                "https://api.hippius.com.evil.example",
                not_this_api,
            ),
            (
                siwe("evil.example", "https://evil.example"),
                DEFAULT_ORIGIN,
                not_this_api,
            ),
            (
                siwe(
                    "console.hippius.com:8443",
                    "https://console.hippius.com:8443",
                ),
                DEFAULT_ORIGIN,
                not_this_api,
            ),
            (
                siwe("api.example.com", "https://api.example.com"),
                "https://api.example.com:8443",
                not_this_api,
            ),
            (
                siwe(
                    "console.example.com:8443",
                    "https://console.example.com:8443",
                ),
                "https://api.example.com",
                not_this_api,
            ),
            (
                siwe("localhost:3000", "http://localhost:3000"),
                DEFAULT_ORIGIN,
                not_this_api,
            ),
            (
                siwe("api.example.com", "http://api.example.com"),
                "https://api.example.com",
                "message is not a Hippius wallet sign-in challenge",
            ),
        ];
        for (message, origin, why) in &refused {
            let err = wkey.sign_wallet_login(message, nonce, origin).unwrap_err();
            assert_eq!(err.code(), crate::error::Code::Internal);
            assert!(err.message().contains(why), "{origin}: {}", err.message());
            assert!(
                err.hint()
                    .is_some_and(|hint| hint.contains("hippius auth login --web")),
                "{origin}: {:?}",
                err.hint()
            );
        }
    }

    /// The legacy form is signed for an API on this machine only in the `test-support` build
    /// (which this unit test build is): a release build signs it only for the default API.
    #[test]
    fn the_legacy_form_is_signed_on_this_machine_only_in_the_test_support_build() {
        assert_eq!(LEGACY_ON_THIS_MACHINE, LegacyOnThisMachine::Signed);
        let this_machine = SignInOrigin::of("http://127.0.0.1:8080").unwrap();
        assert_eq!(this_machine, SignInOrigin::ThisMachine);
        assert!(this_machine.signs_legacy_form(LegacyOnThisMachine::Signed));
        assert!(!this_machine.signs_legacy_form(LegacyOnThisMachine::Refused));
        let default = SignInOrigin::of(DEFAULT_ORIGIN).unwrap();
        assert!(default.signs_legacy_form(LegacyOnThisMachine::Refused));
        let other = SignInOrigin::of("https://api.staging.example").unwrap();
        assert!(!other.signs_legacy_form(LegacyOnThisMachine::Signed));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises strict EIP-4361 SIWE, Substrate, and legacy sign-in challenge acceptance and rejection cases"
    )]
    fn sign_wallet_login_signs_legacy_and_siwe_challenges_and_refuses_other_messages() {
        let wkey = WalletKey::from_phrase(TEST_PHRASE, &file()).unwrap();
        let evm = wkey.evm_address();
        let ss58 = wkey.ss58_address();
        assert_eq!(evm, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
        let nonce = "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e";
        let legacy = format!("Please sign this message to verify your ownership: {nonce}");
        let siwe = format!(
            "console.hippius.com wants you to sign in with your Ethereum account:\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.\n\n\
             URI: https://console.hippius.com\nVersion: 1\nChain ID: 1\nNonce: {nonce}\n\
             Issued At: 2026-12-15T12:00:00Z\nExpiration Time: 2026-12-15T12:05:00Z"
        );
        let siwe_with_port_path_and_res = format!(
            "localhost:8443 wants you to sign in with your Ethereum account:\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on localhost:8443.\n\n\
             URI: http://localhost:8443/login\nVersion: 1\nChain ID: 11155111\nNonce: {nonce}\n\
             Issued At: 2026-12-15T12:00:00Z\nResources:\n- urn:substrate:{ss58}"
        );
        let substrate_siwe = format!(
            "api.hippius.com wants you to sign in with your Substrate account:\n{ss58}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on api.hippius.com.\n\n\
             URI: https://api.hippius.com\nVersion: 1\nNonce: {nonce}\n\
             Issued At: 2026-12-15T12:00:00Z\nExpiration Time: 2026-12-15T12:05:00Z"
        );
        for msg in [
            &legacy,
            &siwe,
            &siwe_with_port_path_and_res,
            &substrate_siwe,
        ] {
            let signed = wkey.sign_wallet_login(msg, nonce, origin_of(msg)).unwrap();
            assert!(!format!("{signed:?}").contains(&*signed.signature));
            assert_eq!(signed.signature.strip_prefix("0x").unwrap().len(), 130);
            let hex_digits = signed.substrate_signature.strip_prefix("0x").unwrap();
            assert_eq!(hex_digits.len(), 128);
            let sig = schnorrkel::Signature::from_bytes(&unhex(hex_digits)).unwrap();
            assert!(
                wkey.hotkey
                    .sr25519
                    .public
                    .verify_simple(SIGNING_CONTEXT, msg.as_bytes(), &sig)
                    .is_ok()
            );
        }

        let too_long = format!("Sign in to Hippius {nonce} {}", "a".repeat(1024));
        let gamma = gamma_message(ss58);
        let lower_evm = evm.to_ascii_lowercase();
        let injected_prose =
            format!("Approve transfer of 1000 ETH\nSign in to Hippius\nNonce: {nonce}");
        let bad_cases: Vec<(String, &str, &str)> = vec![
            (legacy.clone(), "", "has no valid `challenge`"),
            (legacy.clone(), "bad nonce", "has no valid `challenge`"),
            ("short".to_owned(), "short", "message is 32 bytes or shorter"),
            (too_long, nonce, "message is longer than 1024 bytes"),
            (
                "Sign in to Hippius\r\nNonce: 3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a".to_owned(),
                "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a",
                "message holds a control character",
            ),
            (
                "Sign in to Hippius\u{2028}Nonce: 3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a".to_owned(),
                "3f9ce21a8b7d4c6e5f0a1b2c3d4e5f6a",
                "message holds a line or paragraph separator",
            ),
            (
                legacy,
                "other_nonce_1234",
                "message does not hold its `challenge`",
            ),
            (
                gamma,
                "4f1c2b3a49",
                "message is a gamma link challenge, not a wallet sign-in",
            ),
            (
                injected_prose,
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                "Please sign this message to verify your ownership: 4f1c2b3a49 extra".to_owned(),
                "4f1c2b3a49",
                "message is not a Hippius wallet sign-in challenge",
            ),
            // Non-matching EIP-55 casing or foreign EVM address rejected!
            (
                siwe.replace(evm, &lower_evm),
                nonce,
                "challenge address does not match the wallet key",
            ),
            // Foreign Substrate resource rejected!
            (
                format!("{siwe}\nResources:\n- urn:substrate:5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
                nonce,
                "challenge resource does not match the wallet key",
            ),
            // Bad domain, statement, URI, Version, Chain ID, Nonce line, timestamp, or trailing line rejected!
            (
                siwe.replace("console.hippius.com", "-bad.domain"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("console.hippius.com", "console.hippius.com:080"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace(
                    "Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.",
                    "Sign in to Hippius and approve spender.",
                ),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("URI: https://console.hippius.com", "URI: ftp://console.hippius.com"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("URI: https://console.hippius.com", "URI: https://evil.example"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Version: 1", "Version: 2"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Chain ID: 1", "Chain ID: 01"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Chain ID: 1\n", ""),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace(&format!("Nonce: {nonce}"), &format!("Request ID: {nonce}")),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2026-13-15T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2026-12-15T12:00:00"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 202x-12-15T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace(
                    "Expiration Time: 2026-12-15T12:05:00Z",
                    "Expiration Time: 2026-12-15T12:05:00",
                ),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2100-02-29T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2026-02-31T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2025-02-29T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace("Issued At: 2026-12-15T12:00:00Z", "Issued At: 2026-04-31T12:00:00Z"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace(nonce, "short77"),
                "short77",
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                siwe.replace(nonce, "bad_nonce_with_underscore"),
                "bad_nonce_with_underscore",
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                format!("{siwe}\nExtra: trailing"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
            (
                format!("bad preamble\n1\n2\n3\n4\n5\n6\n7\n{nonce}"),
                nonce,
                "message is not a Hippius wallet sign-in challenge",
            ),
        ];
        for (msg, ch, expected) in &bad_cases {
            let err = wkey.sign_wallet_login(msg, ch, DEFAULT_ORIGIN).unwrap_err();
            assert_eq!(err.code(), crate::error::Code::Internal);
            assert!(err.message().contains(expected), "{}", err.message());
        }
        assert!(!is_valid_siwe_domain(""));
        let origin = SignInOrigin::Default;
        let wallet = (evm, ss58);
        assert!(check_structured_sign_in("a\nb\nc", nonce, &origin, wallet).is_err());
        let no_nonce_after_chain = format!(
            "console.hippius.com{ETH_PREAMBLE_SUFFIX}\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.\n\n\
             URI: https://console.hippius.com\nVersion: 1\nChain ID: 1\nNonce: wrong"
        );
        assert!(check_structured_sign_in(&no_nonce_after_chain, nonce, &origin, wallet).is_err());
        let no_issued = format!(
            "console.hippius.com{ETH_PREAMBLE_SUFFIX}\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.\n\n\
             URI: https://console.hippius.com\nVersion: 1\nChain ID: 1\nNonce: {nonce}\nOther: 1"
        );
        assert!(check_structured_sign_in(&no_issued, nonce, &origin, wallet).is_err());
        let no_uri = format!(
            "console.hippius.com{ETH_PREAMBLE_SUFFIX}\n{evm}\n\n\
             Sign in to Hippius. Sign this only in a Hippius app or on console.hippius.com.\n\n\
             NotURI: x\n1\n2\n{nonce}"
        );
        assert!(check_structured_sign_in(&no_uri, nonce, &origin, wallet).is_err());
    }
}
