//! The grammar of `hippius auth`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::cli::{examples, new_file};

#[derive(Debug, Subcommand)]
pub(crate) enum Auth {
    /// Sign in through the browser, or store a console API token, in the profile; needs --yes at
    /// another API origin or to replace a stored token
    ///
    /// At a terminal, hippius auth login starts a device-code browser sign-in (POST
    /// /api/auth/device/start/ and POST /api/auth/device/poll/): it prints the verification URL
    /// and a short code on stderr in every output mode, opens the browser when running in a
    /// local desktop terminal (skipped with --no-browser, --no-input, CI, AI_AGENT, over SSH,
    /// without a non-empty DISPLAY or WAYLAND_DISPLAY on Linux, or when stderr is not a
    /// terminal), and stores the scoped personal access token once the request is approved in
    /// the console. The code is typed there, never carried in a link. Nothing typed at the
    /// terminal while it waits is read, and it is discarded before the command exits. A sign-in
    /// that replaces a stored token warns that it did not revoke the old one, which the console
    /// settings can. Pass --web to start the same sign-in where nobody can be asked, such as
    /// over a pipe; --no-browser, --scopes, and --label start it too.
    ///
    /// To store a token created in the console at
    /// https://console.hippius.com/dashboard/settings instead, pass --paste at a terminal and
    /// paste it at the prompt, which does not show it, or put it in a file, or pipe it in with
    /// --token-file -; an agent that holds or generates its own 12-word wallet key signs in
    /// headlessly with hippius auth wallet --phrase-file <path>. Without a flag, the command starts
    /// the browser sign-in only
    /// when stdin, stdout, and stderr are terminals, the output is text, and neither CI,
    /// AI_AGENT (unless it is off), nor --no-input is set; otherwise it is refused and asks for
    /// --token-file.
    ///
    /// An agent asks its user to run hippius auth login in their own terminal rather than handle
    /// the token itself. For CI, keep the token on the runner as HIPPIUS_TOKEN. The token is
    /// never read from argv, because argv is visible to other users through ps, and never from
    /// HIPPIUS_TOKEN, which is already in use for the invocation that sets it; while
    /// HIPPIUS_TOKEN is set, later commands send it, not the token stored, and the login warns
    /// so. Needs --yes when the API origin is not https://api.hippius.com, and when the profile
    /// stores a different token, since every later command then acts as the new token's owner;
    /// --dry-run sends nothing, opens no browser, and writes no file.
    ///
    /// With --extension drive, the token goes into the profile's slot for the drive extension
    /// instead, [profiles.<profile>.extensions.drive], bound to the API origin the run targets; the
    /// profile's own token is not touched. hippius hands only that token to the extension, never
    /// the profile's own. It takes --token-file or --paste, never the browser sign-in, and
    /// needs --yes to replace a different token stored in the slot.
    #[command(after_help = examples(&[
        "hippius auth login --web",
        "hippius auth login --no-browser --scopes compute,storage --label devbox",
        "hippius auth login --token-file token.txt",
        "hippius auth login --extension drive --token-file token.txt",
    ]))]
    Login(LoginArgs),
    /// Check the token against the API (GET /api/accounts/), and name the signed-in user
    ///
    /// The user comes from GET /api/users/me/. When that read fails the token check still
    /// stands: user is null, and user_error says what failed.
    #[command(after_help = examples(&[
        "hippius auth status",
    ]))]
    Status,
    /// Revoke the stored token the browser sign-in issued (it has a token_id) and remove the
    /// profile's tokens; needs --yes
    ///
    /// A token hippius auth login --web stored (its profile holds its token_id) is revoked with
    /// POST /api/auth/tokens/revoke-self/, authenticated strictly with the stored profile token
    /// against its bound token origin (never HIPPIUS_TOKEN from the environment), then removed
    /// with its metadata. A token stored with --token-file or --paste may be in use elsewhere,
    /// such as in CI, so it is removed locally only, with a warning that it stays valid until it
    /// is revoked in the console settings; pass --revoke to revoke it on the server too. If the
    /// token is already invalid on the server (401) or is a legacy account-wide token that
    /// cannot revoke itself (409), the local token is still removed. On a network error or a 5xx
    /// response, hippius fails closed without deleting the local token; pass --local-only to remove
    /// the local tokens without contacting the server, with the same warning.
    ///
    /// The logout of the profile's own token also removes its account, project, and billing
    /// account selections, so the next token stored there acts in its own account.
    ///
    /// The profile's extension slots go first. A slot holds a token made in the console, which
    /// is removed locally with a warning; with --revoke a scoped personal access token
    /// (hipc_pat_...) there is revoked with itself through the same route, and a legacy console
    /// token is removed locally, since it cannot revoke itself. A slot holding the profile's own
    /// token goes with the profile's. A slot's failed revoke stops the logout before anything is
    /// removed. The extensions array says, per slot, whether the server revoked its token. With
    /// --extension drive, only that slot is emptied; a copy of the profile's own token there is
    /// removed alone, and --revoke is refused for it, since that would end the profile's token.
    #[command(after_help = examples(&[
        "hippius auth logout --yes",
        "hippius auth logout --revoke --yes",
        "hippius auth logout --local-only --yes",
        "hippius auth logout --extension drive --yes",
    ]))]
    Logout(LogoutArgs),
    /// The tokens the config file stores, never their values
    #[command(subcommand, after_help = examples(&["hippius auth tokens list"]))]
    Tokens(AuthTokens),
    /// Sign in headlessly with a 12-word wallet phrase, or generate a new wallet key; needs --yes
    /// at another API origin, to replace a stored token, or to overwrite an existing --phrase-file
    ///
    /// Reads the BIP-39 wallet phrase from --phrase-file (- for stdin), derives both its BIP-44
    /// Ethereum key (m/44'/60'/0'/0/0) and its Substrate sr25519 key (matching Console and Drive),
    /// requests a challenge from POST /api/auth/mnemonic/, checks that the challenge message is a
    /// Hippius wallet sign-in challenge bound to this wallet, signs it with EIP-191 personal_sign
    /// and raw-bytes sr25519, submits both signatures to POST /api/auth/verify/, and stores the
    /// issued API token in the profile. The first verify for a new Substrate address opens a
    /// wallet-only account (is_new true).
    ///
    /// With --generate, hippius creates a fresh 12-word English BIP-39 phrase from OS CSPRNG and
    /// writes it atomically with mode 0600 to --phrase-file (creating missing parent directories
    /// with mode 0700, refusing symlinks and unprivate files, and asking for confirmation before
    /// overwriting an existing non-empty file). Neither the 12 words nor the raw API token are
    /// ever printed to stdout or stderr; pass --token-file to also write the issued token to a new
    /// mode 0600 file. Needs --yes when the API origin is not https://api.hippius.com, when the
    /// profile already stores a different token, or when --generate overwrites an existing
    /// non-empty --phrase-file; --dry-run sends nothing and writes no file.
    #[command(after_help = examples(&[
        "hippius auth wallet --phrase-file recovery-phrase.txt",
        "hippius auth wallet --generate --phrase-file new-wallet.key --yes",
    ]))]
    Wallet(WalletArgs),
}

/// `hippius auth tokens ...`.
#[derive(Debug, Subcommand)]
pub(crate) enum AuthTokens {
    /// List every token the config file stores, each profile's own and each extension slot's,
    /// never the value
    ///
    /// Reads only the config file and sends nothing. Each item has profile, slot (the
    /// extension, or null for the profile's own token), origin, id, label, scopes, and kind:
    /// pat for a scoped personal access token, legacy for an account-wide console token.
    #[command(after_help = examples(&[
        "hippius auth tokens list",
    ]))]
    List,
}

/// Flags of `hippius auth login`.
#[derive(Debug, Args)]
pub(crate) struct LoginArgs {
    /// The file holding the token, or - for stdin
    ///
    /// It is read only as a regular file, never through a symlink; /dev/stdin and <(...) are
    /// refused, so pass - for stdin. A file the group or others may read is used, with a
    /// warning.
    #[arg(long, value_name = "PATH")]
    pub(crate) token_file: Option<PathBuf>,
    /// Paste a console API token at a hidden terminal prompt instead of signing in through
    /// the browser
    #[arg(long, conflicts_with = "token_file")]
    pub(crate) paste: bool,
    /// Sign in through the browser with a device code and store a scoped personal access
    /// token, also where nobody at a terminal can be asked
    #[arg(long, conflicts_with_all = ["token_file", "paste"])]
    pub(crate) web: bool,
    /// Print the verification URL and code on stderr without opening a browser; starts the
    /// browser sign-in
    #[arg(long, conflicts_with_all = ["token_file", "paste"])]
    pub(crate) no_browser: bool,
    /// Scopes to request for the browser token, repeatable or comma-separated; starts the
    /// browser sign-in
    ///
    /// Defaults to billing, compute, dns, read, registry, and storage (account and sandbox are
    /// opt-in). Valid scopes are account, account:read, billing, billing:read, compute,
    /// compute:read, dns, dns:read, read, registry, registry:read, sandbox, sandbox:read, storage,
    /// and storage:read (s3 and s3:read alias storage and storage:read). Note that sandbox:read
    /// covers hippius sandbox list and hippius sandbox get (and the metadata fetch before direct
    /// mTLS exec/cp/ls/rm); creating, extending, or destroying sandboxes requires sandbox (never
    /// compute or read).
    #[arg(
        long,
        value_name = "SCOPE",
        value_delimiter = ',',
        conflicts_with_all = ["token_file", "paste"]
    )]
    pub(crate) scopes: Option<Vec<String>>,
    /// Machine label for the browser token (1 to 64 ASCII letters, digits, hyphens, underscores,
    /// or dots); starts the browser sign-in
    ///
    /// When omitted, derived from the local hostname sanitized to ASCII letters, digits, dots,
    /// underscores, and hyphens, or hippius if unavailable. Also spelled --name.
    #[arg(
        long,
        alias = "name",
        value_name = "LABEL",
        conflicts_with_all = ["token_file", "paste"]
    )]
    pub(crate) label: Option<String>,
    /// Store the token in this extension's slot of the profile, not the profile itself: drive;
    /// takes --token-file or --paste
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["web", "no_browser", "scopes", "label"]
    )]
    pub(crate) extension: Option<String>,
}

impl LoginArgs {
    /// Whether a flag asks for the browser sign-in whatever the terminal: `--web`, or a flag
    /// only that sign-in takes.
    pub(crate) const fn asks_for_browser(&self) -> bool {
        self.web || self.no_browser || self.scopes.is_some() || self.label.is_some()
    }
}

/// Flags of `hippius auth logout`.
#[derive(Debug, Args)]
pub(crate) struct LogoutArgs {
    /// Remove the stored token from the local profile without calling the server to revoke it
    #[arg(long)]
    pub(crate) local_only: bool,
    /// Also revoke on the server a stored token without a token_id, such as one from
    /// --token-file or --paste or an extension slot's, which may be in use elsewhere
    #[arg(long, conflicts_with = "local_only")]
    pub(crate) revoke: bool,
    /// Empty only this extension's slot of the profile: drive
    #[arg(long, value_name = "NAME")]
    pub(crate) extension: Option<String>,
}

/// Flags of `hippius auth wallet`.
#[derive(Debug, Args)]
pub(crate) struct WalletArgs {
    /// Private file holding the BIP-39 wallet phrase (- for stdin when reading, or destination path
    /// with --generate)
    #[arg(long, value_name = "PATH")]
    pub(crate) phrase_file: PathBuf,
    /// Generate a fresh 12-word BIP-39 phrase from OS CSPRNG and save it mode 0600 to --phrase-file
    /// before signing in, never printing the words
    #[arg(long)]
    pub(crate) generate: bool,
    /// Also write the issued API token to a new mode 0600 file at this path, never stdout
    #[arg(long, value_name = "PATH", value_parser = new_wallet_token_file)]
    pub(crate) token_file: Option<PathBuf>,
}

fn new_wallet_token_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the token")
}
