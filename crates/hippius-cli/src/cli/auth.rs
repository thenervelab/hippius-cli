//! The grammar of `hipc auth`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::cli::examples;

#[derive(Debug, Subcommand)]
pub(crate) enum Auth {
    /// Sign in through the browser or store a console API token in the profile; needs --yes at
    /// another API origin or to replace a stored token
    ///
    /// Pass --web to start a device-code browser sign-in (POST /api/auth/device/start/ and
    /// POST /api/auth/device/poll/), which prints the verification URL and short code on stderr
    /// in every output mode, opens the browser when running in a local desktop terminal (skipped
    /// with --no-browser, --no-input, CI, AI_AGENT, over SSH, without a non-empty DISPLAY or
    /// WAYLAND_DISPLAY on Linux, or when stderr is not a terminal), and stores the scoped
    /// personal access token once approved.
    ///
    /// Without --web, create a token in the console at
    /// https://console.hippius.com/dashboard/settings; an account that signs in with a 12-word
    /// access key gets its token from the access-key sign-in described at
    /// https://docs.hippius.com/use/wallet-login, and hipc never takes the 12 words. At a
    /// terminal, run hipc auth login and paste the token at the prompt, which does not show it.
    /// Otherwise put it in a file, or pipe it in with --token-file -; without --token-file or
    /// --web, the command asks only when stdin, stdout, and stderr are terminals, the output is
    /// text, and neither CI, AI_AGENT (unless it is off), nor --no-input is set.
    ///
    /// An agent asks its user to run hipc auth login --web or hipc auth login in their own
    /// terminal rather than handle the token itself. For CI, keep the token on the runner as
    /// HIPPIUS_TOKEN. The token is never read from argv, because argv is visible to other users
    /// through ps, and never from HIPPIUS_TOKEN, which is already in use for the invocation that
    /// sets it; while HIPPIUS_TOKEN is set, later commands send it, not the token stored, and the
    /// login warns so. Needs --yes when the API origin is not https://api.hippius.com, and when
    /// the profile stores a different token, since every later command then acts as the new
    /// token's owner; --dry-run sends nothing, opens no browser, and writes no file.
    #[command(after_help = examples(&[
        "hipc auth login --web",
        "hipc auth login --web --no-browser --scopes compute,storage --label devbox",
        "hipc auth login --token-file token.txt",
    ]))]
    Login(LoginArgs),
    /// Check the token against the API (GET /api/accounts/), and name the signed-in user
    ///
    /// The user comes from GET /api/users/me/. When that read fails the token check still
    /// stands: user is null, and user_error says what failed.
    #[command(after_help = examples(&[
        "hipc auth status",
    ]))]
    Status,
    /// Revoke the stored token on the server and remove it from the profile; needs --yes
    ///
    /// Sends POST /api/auth/tokens/revoke-self/ authenticated strictly with the stored profile
    /// token against its bound token origin (never HIPPIUS_TOKEN from the environment), then
    /// removes the token and its metadata from the profile. If the token is already invalid on
    /// the server (401) or is a legacy account-wide token that cannot revoke itself (409), the
    /// local token is still removed. On a network error or a 5xx response, hipc fails closed
    /// without deleting the local token; pass --local-only to remove the local token without
    /// contacting the server.
    #[command(after_help = examples(&[
        "hipc auth logout --yes",
        "hipc auth logout --local-only --yes",
    ]))]
    Logout(LogoutArgs),
}

/// Flags of `hipc auth login`.
#[derive(Debug, Args)]
pub(crate) struct LoginArgs {
    /// The file holding the token, or - for stdin; without it or --web, a terminal is asked
    ///
    /// It is read only as a regular file, never through a symlink; /dev/stdin and <(...) are
    /// refused, so pass - for stdin.
    #[arg(long, value_name = "PATH")]
    pub(crate) token_file: Option<PathBuf>,
    /// Sign in through the browser with a device code and store a scoped personal access token
    #[arg(long, conflicts_with = "token_file")]
    pub(crate) web: bool,
    /// Print the verification URL and code on stderr without opening a browser; requires --web
    #[arg(long, requires = "web")]
    pub(crate) no_browser: bool,
    /// Scopes to request for the browser token, repeatable or comma-separated; requires --web
    ///
    /// Defaults to billing, compute, read, registry, and storage (every scope except account).
    /// Valid scopes are account, account:read, billing, billing:read, compute, compute:read,
    /// read, registry, registry:read, storage, and storage:read (s3 and s3:read alias storage
    /// and storage:read).
    #[arg(long, value_name = "SCOPE", value_delimiter = ',', requires = "web")]
    pub(crate) scopes: Option<Vec<String>>,
    /// Machine label for the browser token (1 to 64 ASCII letters, digits, hyphens, underscores,
    /// or dots); requires --web
    ///
    /// When omitted, derived from the local hostname sanitized to ASCII letters, digits, dots,
    /// underscores, and hyphens, or hipc if unavailable.
    #[arg(long, value_name = "LABEL", requires = "web")]
    pub(crate) label: Option<String>,
}

/// Flags of `hipc auth logout`.
#[derive(Debug, Args)]
pub(crate) struct LogoutArgs {
    /// Remove the stored token from the local profile without calling the server to revoke it
    #[arg(long)]
    pub(crate) local_only: bool,
}
