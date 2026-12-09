//! The grammar of `hipc auth`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::cli::examples;

#[derive(Debug, Subcommand)]
pub(crate) enum Auth {
    /// Sign in through the browser, or store a console API token, in the profile; needs --yes at
    /// another API origin or to replace a stored token
    ///
    /// At a terminal, hipc auth login starts a device-code browser sign-in (POST
    /// /api/auth/device/start/ and POST /api/auth/device/poll/): it prints the verification URL
    /// and a short code on stderr in every output mode, opens the browser when running in a
    /// local desktop terminal (skipped with --no-browser, --no-input, CI, AI_AGENT, over SSH,
    /// without a non-empty DISPLAY or WAYLAND_DISPLAY on Linux, or when stderr is not a
    /// terminal), and stores the scoped personal access token once the request is approved in
    /// the console. The code is typed there, never carried in a link. Pass --web to start the
    /// same sign-in where nobody can be asked, such as over a pipe; --no-browser, --scopes, and
    /// --label start it too.
    ///
    /// To store a token created in the console at
    /// https://console.hippius.com/dashboard/settings instead, pass --paste at a terminal and
    /// paste it at the prompt, which does not show it, or put it in a file, or pipe it in with
    /// --token-file -; an account that signs in with a 12-word access key gets its token from
    /// the access-key sign-in described at https://docs.hippius.com/use/wallet-login, and hipc
    /// never takes the 12 words. Without a flag, the command starts the browser sign-in only
    /// when stdin, stdout, and stderr are terminals, the output is text, and neither CI,
    /// AI_AGENT (unless it is off), nor --no-input is set; otherwise it is refused and asks for
    /// --token-file.
    ///
    /// An agent asks its user to run hipc auth login in their own terminal rather than handle
    /// the token itself. For CI, keep the token on the runner as HIPPIUS_TOKEN. The token is
    /// never read from argv, because argv is visible to other users through ps, and never from
    /// HIPPIUS_TOKEN, which is already in use for the invocation that sets it; while
    /// HIPPIUS_TOKEN is set, later commands send it, not the token stored, and the login warns
    /// so. Needs --yes when the API origin is not https://api.hippius.com, and when the profile
    /// stores a different token, since every later command then acts as the new token's owner;
    /// --dry-run sends nothing, opens no browser, and writes no file.
    #[command(after_help = examples(&[
        "hipc auth login --web",
        "hipc auth login --no-browser --scopes compute,storage --label devbox",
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
    /// The file holding the token, or - for stdin
    ///
    /// It is read only as a regular file, never through a symlink; /dev/stdin and <(...) are
    /// refused, so pass - for stdin.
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
    /// Defaults to billing, compute, read, registry, and storage (account and sandbox are opt-in).
    /// Valid scopes are account, account:read, billing, billing:read, compute, compute:read, read,
    /// registry, registry:read, sandbox, sandbox:read, storage, and storage:read (s3 and s3:read
    /// alias storage and storage:read). Note that sandbox:read covers hipc sandbox list and hipc
    /// sandbox get only; creating, extending, or destroying sandboxes, executing commands, and
    /// reading, writing, or listing guest filesystem contents (hipc sandbox cp and hipc sandbox
    /// ls) require sandbox (never compute or read).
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
    /// underscores, and hyphens, or hipc if unavailable. Also spelled --name.
    #[arg(
        long,
        alias = "name",
        value_name = "LABEL",
        conflicts_with_all = ["token_file", "paste"]
    )]
    pub(crate) label: Option<String>,
}

impl LoginArgs {
    /// Whether a flag asks for the browser sign-in whatever the terminal: `--web`, or a flag
    /// only that sign-in takes.
    pub(crate) const fn asks_for_browser(&self) -> bool {
        self.web || self.no_browser || self.scopes.is_some() || self.label.is_some()
    }
}

/// Flags of `hipc auth logout`.
#[derive(Debug, Args)]
pub(crate) struct LogoutArgs {
    /// Remove the stored token from the local profile without calling the server to revoke it
    #[arg(long)]
    pub(crate) local_only: bool,
}
