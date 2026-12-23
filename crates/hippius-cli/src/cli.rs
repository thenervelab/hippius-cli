//! The command-line grammar (`TENETS.md` tenet 2).
//!
//! The doc comments on the commands and flags are their help text, which a person reads in a
//! terminal: plain text, not Markdown (tenet 15), so no backticks or link brackets.
#![expect(
    clippy::doc_markdown,
    reason = "the doc comments are help text printed as plain text, where Markdown would show"
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};

pub(crate) use crate::cli::values::number;
use crate::cli::values::{Charset, Dash, word};

mod account;
pub(crate) mod addresses;
pub(crate) mod api;
mod app_engine;
mod auth;
mod backups;
mod billing;
mod cdn;
mod compute;
mod databases;
mod dns;
mod drive;
mod exposures;
mod firewall;
pub(crate) mod hermes;
mod hub;
mod hub_keys;
mod hub_models;
mod ids;
mod kubernetes;
mod network;
mod projects;
mod runners;
mod s3;
pub(crate) mod sandbox;
mod seal;
mod support;
pub(crate) mod time;
pub(crate) mod values;
mod waf;

#[cfg(test)]
pub(crate) use crate::cli::app_engine::ComposeFile;
pub(crate) use crate::cli::app_engine::{
    AppCreate, AppEngine, AppEngineApps, AppLiveVerify, AppLogs, AppPushSecrets, AppUpdate,
    AppVerify, AppVerifyQuote, GuestComponents, GuestUpdate, MAX_COMPOSE_BYTES, NotBefore,
    TrustFlags,
};
pub(crate) use crate::cli::hub_keys::{HubKeys, KeyCreate};
pub(crate) use crate::cli::hub_models::{HubEvents, HubModels};
pub(crate) use crate::cli::ids::{
    AppTarget, BillingAccount, BucketName, ClusterTarget, DatabaseTarget, DnsRecordId, DnsZoneId,
    DnsZoneTarget, HermesTarget, Namespace, ProjectTarget, SandboxId, SandboxTarget, TokenId, VmId,
    VmTarget, ZoneId, ZoneTarget,
};
pub(crate) use crate::cli::kubernetes::{
    ClusterCreate, ClusterKubeconfig, ClusterReissueKubeconfig, Clusters, Kubernetes,
    KubernetesBackups, NodePoolCreate, NodePoolScale, NodePools, NodeReplace, Nodes,
    OperationTarget, Operations,
};
pub(crate) use crate::cli::network::{
    Groups, Isolation, IsolationMode, Network, Peers, Policies, PolicyAction, PolicyCreate,
    PolicyFields, PolicyUpdate, Protocol, ResourceFields, ResourceKind, ResourceUpdate,
    VpcResources, VpcRouters, Vpcs,
};
pub(crate) use crate::cli::projects::{
    Budget, BudgetUpdate, ProjectCreate, ProjectTransfer, ProjectTransfers, ProjectUpdate, Quota,
    QuotaLimit, QuotaUpdate,
};
pub(crate) use waf::{
    AofShield, BlockContentType, BlockStatus, CdnLists, CdnWaf, GroupBy, ListItems, ListKind,
    RuleAction, TierZones, WafAnalytics, WafEvents, WafMode, WafRateLimits, WafRules, WafTest,
    WafTier, WafUpdate, WafVersions,
};

pub(crate) use crate::cli::account::{
    Account, BillingAccounts, Costs, Grant, GrantArg, GrantTarget, InviteCreate, Invites,
    MarketingConsent, MemberUpdate, Members, Notifications, Projects, Referrals,
};
pub(crate) use crate::cli::api::Api;
pub(crate) use crate::cli::auth::{Auth, AuthTokens, LoginArgs, LogoutArgs, WalletArgs};
pub(crate) use crate::cli::backups::{
    BackupExport, BackupPolicy, BackupPolicyUpdate, BackupRestore, Backups, FailoverMode,
    backup_interval,
};
pub(crate) use crate::cli::billing::{
    AutoReload, AutoReloadUpdate, Billing, BillingProfile, CHAIN_MINIMUM, Gamma, GammaConversions,
    GammaHotkeys, Invoices, Pro, ProfileUpdate, ReloadCap, TopUp, TopUpMethod, TransactionList,
    Transactions, conversion_id,
};
pub(crate) use crate::cli::cdn::{
    Cdn, CdnCap, CdnEstimate, CdnHostnames, CdnPurge, CdnPurges, CdnRules, CdnStats, CdnZones,
    DnsSetup, StatsStep, ZoneCreate, ZoneSettings, ZoneUpdate,
};
pub(crate) use crate::cli::compute::{
    Compute, DedicatedDisk, DiskTier, GuestPoweroff, LaunchFlags, PowerPolicy, PublicIp, SshKeys,
    VmCreate, VmSsh, VmUnlock, Vms, flavor, ssh_login_user,
};
pub(crate) use crate::cli::databases::{
    CREDENTIALS_JSON, DatabaseCreate, DatabaseExposure, DatabaseRestore, Databases, ENV_FILE,
    TLS_FILES,
};
#[cfg(test)]
use crate::cli::dns::DnsAnalyticsWindow;
pub(crate) use crate::cli::dns::{
    Dns, DnsRecordCreate, DnsRecordList, DnsRecordType, DnsRecordUpdate, DnsRecords, DnsTargetMode,
    DnsTier, DnsZoneAnalytics, DnsZoneCreate, DnsZoneDnssec, DnsZoneDnssecUpdate, DnsZoneExport,
    DnsZoneImport, DnsZoneScan, DnsZoneUpdate, DnsZones,
};
pub(crate) use crate::cli::drive::{
    Drive, DriveChange, DriveSubscribe, DriveSubscription, PayFrom, Period,
};
pub(crate) use crate::cli::exposures::{ExposeMode, ExposeProtocol, ExposureCreate, Exposures};
pub(crate) use crate::cli::firewall::{Firewall, FirewallUpdate};
#[cfg(test)]
use crate::cli::hermes::HermesBackupEvery;
pub(crate) use crate::cli::hermes::{
    Hermes, HermesBackup, HermesBackupList, HermesCaps, HermesLaunch, HermesRestore,
    HermesRotatePassword, HermesSetModel, HermesTunnel, HermesUsage, HermesUsdCap,
};
pub(crate) use crate::cli::hub::{
    Hub, HubArtifacts, HubNamespace, HubRepositories, HubRobot, HubSubscribe, HubSubscription,
    Visibility,
};
pub(crate) use crate::cli::runners::{
    MonthlyCap, RunnerInstallations, RunnerLimit, RunnerSettings, RunnerSettingsUpdate,
    RunnerUsage, Runners,
};
pub(crate) use crate::cli::s3::{
    AclUpdate, BucketAcl, BucketObjects, BucketUsage, Buckets, Configure, Funding,
    MAX_CONTINUATION_TOKEN_BYTES, ObjectsList, PlanSetting, Presign, S3, S3Subscription, ScopeType,
    StorageCap, TokenCreate, TokenKind, TokenList, TokenRotate, TokenStatus, TokenTarget, Tokens,
    continuation_token,
};
pub(crate) use crate::cli::sandbox::{
    Sandbox, SandboxConvertToVm, SandboxCp, SandboxCreate, SandboxDelete, SandboxExec,
    SandboxExtend, SandboxForward, SandboxJobGet, SandboxJobId, SandboxJobLogs, SandboxJobs,
    SandboxJobsList, SandboxList, SandboxLs, SandboxRm, SandboxStart, SandboxStatusFilter,
    SandboxStop, SandboxVerifyReceipt,
};
pub(crate) use crate::cli::seal::{
    Seal, SealAgent, SealBackupCheck, SealDeriveLuksKey, SealInit, SealRestore,
};
pub(crate) use crate::cli::support::{
    MessageAttach, Support, TicketBody, TicketCreate, TicketList, TicketMessages, TicketPriority,
    TicketSort, TicketUpdateStatus, Tickets,
};

/// `hippius`: the Hippius console control plane.
#[derive(Debug, Parser)]
#[command(
    name = "hippius",
    version,
    about = "The Hippius console control plane, for agents and people",
    after_help = top_level_after_help(),
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) global: Global,
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Flags accepted anywhere after `hippius`.
///
/// They sit under their own heading in every `--help`, after the command's own options, so a
/// command's required flags are not lost among the ones every command takes.
#[derive(Debug, Args)]
#[command(next_help_heading = "Global options")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent command-line flag, which clap parses into a field"
)]
pub(crate) struct Global {
    /// The output format: auto is JSON when stdout is not a terminal, CI is set, or AI_AGENT
    /// is set and not off; --output text overrides the detection
    #[arg(long, global = true, value_enum, default_value_t = OutputArg::Auto)]
    pub(crate) output: OutputArg,
    /// Same as --output json
    ///
    /// Passing both is a usage error, as a repeated --output is.
    #[arg(long, global = true, conflicts_with = "output")]
    pub(crate) json: bool,
    /// The profile in the config file; overrides HIPPIUS_PROFILE
    #[arg(long, global = true, value_name = "NAME")]
    pub(crate) profile: Option<String>,
    /// The API origin, such as https://api.hippius.com; overrides HIPPIUS_API_URL
    ///
    /// HIPPIUS_TOKEN goes only to https://api.hippius.com, or to the origin
    /// HIPPIUS_TOKEN_ORIGIN names; another origin exits 1 auth before sending.
    #[arg(long, global = true, value_name = "URL")]
    pub(crate) api_url: Option<String>,
    /// The account to act in: self, or an id from hippius account list; overrides HIPPIUS_ACCOUNT
    #[arg(long, global = true, value_name = "ID")]
    pub(crate) account: Option<String>,
    /// The project to act in: default, or an id from hippius account projects list; overrides
    /// HIPPIUS_PROJECT
    ///
    /// Only compute, Agent Core, databases, Kubernetes, runners, S3 buckets and sub tokens, CDN,
    /// DNS, and the S3 plan reads take a project; a master S3 token does not. A personal route goes
    /// out without it, and any other request exits 2 until --project default is passed. A project
    /// stored with hippius account projects use is skipped on reads and refused on writes of the
    /// routes that do not take it, apart from the writes to a route that names a project or a
    /// billing account in its path, which skip it too.
    #[arg(long, global = true, value_name = "ID")]
    pub(crate) project: Option<String>,
    /// The billing account to act on: default, or an id from hippius account billing-accounts
    /// list; overrides HIPPIUS_BILLING
    ///
    /// Only the balance, invoices, billing profile, top-ups, auto-reload, the legacy Stripe
    /// row, and the compute and S3 billing reads take one; a personal route goes out without it,
    /// and any other request exits 2 until --billing default is passed. A billing account
    /// stored with hippius account billing-accounts use is skipped on every route that does not
    /// take it, reads and writes alike, so a write there that spends is paid by the Default
    /// billing account.
    #[arg(long, global = true, value_name = "ID")]
    pub(crate) billing: Option<String>,
    /// Confirm a command whose help says it needs --yes
    #[arg(long, global = true)]
    pub(crate) yes: bool,
    /// Never prompt
    ///
    /// A command that needs confirmation and lacks --yes exits 2.
    #[arg(long, global = true)]
    pub(crate) no_input: bool,
    /// Print the requests a real run would send, and send nothing
    ///
    /// It exits 0, or 2 when an argument is wrong, when a local file the command reads first is
    /// missing or open to the group or others, when the route is one hippius api never sends, or
    /// when the account, project, or billing account is refused: a route that does not take the
    /// one selected, or a membership with no billing account on a route that needs one.
    #[arg(long, global = true)]
    pub(crate) dry_run: bool,
    /// Print each request's method, URL (query values redacted), and status on stderr; never a
    /// header or a body
    #[arg(long, global = true)]
    pub(crate) debug: bool,
    /// Drop the text-mode notes and warnings on stderr (the note: and warning: lines), such as
    /// "nothing has been bought yet"; never drops an error: or hint: line
    #[arg(long, global = true)]
    pub(crate) quiet: bool,
    /// Seconds before a request is abandoned
    #[arg(
        long,
        global = true,
        value_name = "SECONDS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub(crate) request_timeout: u64,
}

/// The line every page of help but the root's ends with, in place of the global options:
/// the root's help lists them, and so does `hippius schema`. Repeated on every page, about 60
/// lines of the same flags filled most of a short command's help and an agent's context.
pub(crate) const GLOBAL_OPTIONS_POINTER: &str = "Global options: see hippius --help";

/// The command `hippius` parses argv with: [`Cli`], built, so every subcommand holds the global
/// options, with those options hidden from every page of help but the root's, and
/// [`GLOBAL_OPTIONS_POINTER`] at the end of each such page. Hidden flags still parse, so a
/// global option works at any depth as before. The completion script and `hippius schema` are
/// built from [`Cli`] itself, which shows every flag.
///
/// Every argument that takes a value also takes a negative number as one, so `--window -1`
/// reaches the flag's own check and is refused as an invalid value with its rule, rather than
/// read as an unknown flag `-1`. A word such as `-x` that is not a number is still a flag.
pub(crate) fn parse_command() -> clap::Command {
    use clap::CommandFactory as _;

    let mut root = Cli::command();
    root.build();
    let names: Vec<String> = root
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    root = root.mut_args(negative_numbers_as_values);
    for name in names {
        root = root.mut_subcommand(name, without_global_help);
    }
    root
}

/// `arg`, taking a negative number such as `-1` or `-0.5` as its value when it is a flag that
/// takes one ([`parse_command`]). A positional argument is left alone, so `hermes info -1` or
/// `sandbox exec <id> -1` without `--` still reads `-1` as a flag.
fn negative_numbers_as_values(arg: clap::Arg) -> clap::Arg {
    if arg.get_action().takes_values() && !arg.is_positional() {
        arg.allow_negative_numbers(true)
    } else {
        arg
    }
}

/// `command` and every subcommand under it with the global options hidden, the help
/// ending in [`GLOBAL_OPTIONS_POINTER`], and negative numbers taken as values
/// ([`parse_command`]).
fn without_global_help(command: clap::Command) -> clap::Command {
    // Every page has examples in its after-help (a unit test holds that), so the pointer
    // follows them after a blank line.
    let examples = command
        .get_after_help()
        .map(ToString::to_string)
        .unwrap_or_default();
    let after = format!("{}\n\n{GLOBAL_OPTIONS_POINTER}", examples.trim_end());
    // `mut_args` keeps each flag in its place. The command is built, and its key index points
    // at the flags by position, so `mut_arg`, which moves the flag to the end, would make
    // `--output` read another flag's value.
    let mut command = command.after_help(after).mut_args(|arg| {
        let arg = negative_numbers_as_values(arg);
        if arg.is_global_set() {
            arg.hide(true)
        } else {
            arg
        }
    });
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    for name in names {
        command = command.mut_subcommand(name, without_global_help);
    }
    command
}

/// The global options that take one value. `--json` counts as `--output`.
pub(crate) const GLOBAL_VALUE_OPTIONS: [&str; 7] = [
    "output",
    "profile",
    "api-url",
    "account",
    "project",
    "billing",
    "request-timeout",
];

/// The first global option given more than once, or `--json` with `--output`, anywhere up
/// to a `--` (tenet 3). clap refuses a repeat at one command level, but a global given at
/// two levels (`hippius --json version --output text`) is merged with the last one winning, so
/// this scan of raw argv catches what clap lets through. Like clap, it does not take a word
/// that starts with `-` as a value.
pub(crate) fn repeated_global(args: &[OsString]) -> Option<&'static str> {
    let mut seen = [0_u8; GLOBAL_VALUE_OPTIONS.len()];
    let mut words = args.iter().skip(1).map(|a| a.to_str()).peekable();
    while let Some(word) = words.next() {
        let Some(word) = word else { continue };
        if word == "--" {
            break;
        }
        let Some(flag) = word.strip_prefix("--") else {
            continue;
        };
        let (name, inline_value) = match flag.split_once('=') {
            Some((name, _)) => (name, true),
            None => (flag, false),
        };
        let name = if name == "json" { "output" } else { name };
        let Some(index) = GLOBAL_VALUE_OPTIONS.iter().position(|o| *o == name) else {
            continue;
        };
        seen[index] += 1;
        if seen[index] > 1 {
            return Some(GLOBAL_VALUE_OPTIONS[index]);
        }
        let takes_next = !inline_value && flag != "json";
        if takes_next
            && words
                .peek()
                .is_some_and(|next| next.is_none_or(|n| !n.starts_with('-')))
        {
            words.next();
        }
    }
    None
}

/// The values of `--output`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputArg {
    Auto,
    Text,
    Json,
}

/// Flags of `hippius mcp`.
#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct McpArgs {
    /// Expose and allow only read-only operations and --dry-run previews
    #[arg(long)]
    pub(crate) read_only: bool,
    /// Refuse a tool call's account, project, and billing arguments, and the commands that
    /// store a selection in the profile (account use, account projects use, account
    /// billing-accounts use); still open: auth logout clears the selection with the token,
    /// deleting the stored project falls back to Default, and a selection changed outside the
    /// server applies to its next call
    #[arg(long)]
    pub(crate) pin_scope: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Print the version; does not touch the network
    #[command(after_help = examples(&[
        "hippius version",
    ]))]
    Version,
    /// The state of each product for the signed-in user: Hub, Drive, S3, and compute
    ///
    /// GET /api/services/status/, the read behind the console's banners, printed as sent. It
    /// needs a token: the API serves it to the signed-in user, never another account. An
    /// account given by --account or HIPPIUS_ACCOUNT is refused; one stored by hippius account
    /// use is skipped, and the read reports the signed-in user's own products. A
    /// next_charge_unix_day counts days since 1970-01-01 UTC; hippius drive subscription get adds
    /// the date beside it.
    #[command(after_help = examples(&[
        "hippius status",
    ]))]
    Status,
    /// Print every command with its effect, or only the commands under a path, as JSON in
    /// every output mode; does not touch the network
    ///
    /// With a path, such as compute app-engine, commands lists only the commands under it, and a
    /// whole command path, such as s3 buckets create, lists that command alone. schema_version,
    /// global_flags, errors, and extensions are printed as without a path: the path filters
    /// commands and changes nothing else. extensions names each first-party extension, the
    /// groups it serves, and the command that installs it; a path into one of those groups,
    /// such as drive files, lists no commands, since they are the extension's. A name that is not a command at its place is a usage error, exit 2,
    /// that lists the commands there, and whose hint runs the nearest one. Each command's about
    /// is its short help, the line its -h opens with. Each command lists the routes it may
    /// send to in routes, each a method and a path template such as
    /// GET /api/compute/vms/{vm_id}/. api sends to the route it is given, so it lists only the
    /// guarded routes no other command sends to.
    #[command(after_help = examples(&[
        "hippius schema",
        "hippius schema compute app-engine",
        "hippius schema s3 buckets create",
    ]))]
    Schema {
        /// The command path to list, one word per argument; without it, every command
        #[arg(value_name = "PATH")]
        path: Vec<String>,
    },
    /// Print a shell completion script
    #[command(after_help = examples(&[
        "hippius completions zsh",
        "hippius completions bash",
    ]))]
    Completions {
        /// The shell to complete for
        shell: clap_complete::Shell,
    },
    /// Serve the Model Context Protocol over stdio
    ///
    /// Speaks JSON-RPC 2.0 Model Context Protocol frames on stdin and stdout, auto-detecting
    /// newline-delimited JSON-RPC or Content-Length headers on each request and replying with the
    /// same framing until stdin reaches EOF or stdout closes. Tool calls invoke child hippius
    /// commands in JSON mode with AI_AGENT=1 and --no-input, forwarding any --profile, --api-url,
    /// --account, --project, --billing, and --request-timeout selectors passed to hippius mcp, and
    /// expose curated tools alongside hippius_cli_search and hippius_cli_run over the full
    /// hippius schema command table.
    ///
    /// Never passes --reveal, requiring --secret-file or --credentials-dir for one-time secrets so
    /// secret values never appear in chat; refuses any command marked confirmed in hippius schema
    /// unless confirm is true or dry_run is true; refuses interactive or daemon commands (mcp,
    /// completions, sandbox forward, and compute vms ssh without a remote command); and with
    /// --read-only exposes and allows only read-only operations and --dry-run previews, blocking
    /// every mutating call even when confirm is true.
    #[command(after_help = examples(&[
        "hippius mcp",
        "hippius mcp --read-only",
    ]))]
    Mcp(McpArgs),
    /// Store, check, or remove the console API token
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(AUTH_EXAMPLES, "/use/console/settings"))]
    Auth(Auth),
    /// The accounts the token can act in and the one selected, its team, projects, project
    /// transfers, and billing accounts, and the signed-in user's email settings and referral links
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(ACCOUNT_EXAMPLES, "/use/console/team"))]
    Account(Account),
    /// The balance, compute burn rate and usage, every plan in one view, transactions, and
    /// invoices
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(BILLING_EXAMPLES, "/use/console/billing"))]
    Billing(Billing),
    /// Drive plans and the Drive subscription, and Drive files and the Drive keys through the
    /// drive extension
    ///
    /// hippius moves no Drive file itself. The files and key groups belong to the drive extension,
    /// hippius-drive, which encrypts and signs each file on this machine: hippius runs it with the
    /// same words once it is installed with hippius drive install, and until then they exit 2
    /// with code extension_missing and send nothing. hippius schema drive says whether it is
    /// installed. It also runs on its own with the same grammar, as hippius-drive files list.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(DRIVE_EXAMPLES, "/use/drive"))]
    Drive(Drive),
    /// S3 plans, buckets, and tokens, and an AWS CLI profile for s3.hippius.com
    ///
    /// Object bytes go through the AWS CLI, boto3, or rclone.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(S3_EXAMPLES, "/storage/s3/advanced"))]
    S3(S3),
    /// Hub plans, the Hub subscription, the registry namespace, its usage, its repositories and
    /// artifacts, and its CI keys (hippius hub keys)
    ///
    /// Model and image transfers use stock huggingface_hub (hf), docker, or oras with a scoped
    /// Hub CI key from hippius hub keys create --role push --secret-file <path>. Private Hub
    /// storage is included in the free starter allowance; making a namespace or repository public
    /// requires passing the public exposure gate (inspected via hippius billing free-tier).
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(HUB_EXAMPLES, "/use/console/hub"))]
    Hub(Hub),
    /// Virtual machines with their catalog, quota, public IPv4, firewall, exposures, and backups,
    /// App Engine apps, managed databases and Kubernetes, GitHub Actions runners, and SSH keys
    ///
    /// hippius does not open SSH; use ssh for that. A launch attaches a public IPv4 only with
    /// --public-ip; hippius compute public-ip create attaches one to a VM that exists. The balance
    /// is not a spending cap: an hour it cannot pay becomes debt the account owes, and VMs keep
    /// running. A project's monthly budget, hippius account projects budget update, is what limits
    /// a month: it mails alerts and, with --block-launches true, refuses new launches that add
    /// cost at its limit; it does not stop a VM that runs.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(COMPUTE_EXAMPLES, "/use/compute"))]
    Compute(Compute),
    /// CDN zones that serve an S3 bucket, with their spend cap, custom hostnames, cache purges
    /// and rules, traffic, and WAF, plus the WAF lists, the regions, the prices, and an estimate
    ///
    /// CDN is billed by usage from the balance, plus a monthly fee per custom hostname, and the
    /// WAF add-on by the hour while its mode is not off; hippius cdn prices is the price list.
    /// There is no CDN plan.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(CDN_EXAMPLES, "/use/cdn"))]
    Cdn(Cdn),
    /// Authoritative DNS zones on hippiusdns.com: nameserver delegation, records, BIND zonefiles,
    /// offline control-plane DNSSEC, query analytics, and Hippius resource targets
    ///
    /// Free zones allow up to 200 records with a 60-second minimum TTL; Pro zones are billed
    /// hourly from the balance (waived while a paid WAF is active on a linked CDN zone) and add
    /// 10-second minimum TTLs, 5000 records, 30-day analytics, failover, and GeoDNS steering.
    /// Zones start in pending_ns and serve on authoritative POPs only once delegation to their
    /// assigned *.ns.hippiusdns.com pair is verified.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(DNS_EXAMPLES, "/use/dns"))]
    Dns(Dns),
    /// Support tickets: open one, list them, read one, reply, read its messages, attach a file,
    /// and close it
    ///
    /// A ticket is read by a person on the Hippius support team. The handoff from the chat
    /// stays on hippius api.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(SUPPORT_EXAMPLES, "/use/console/support"))]
    Support(Support),
    /// The account's private network: its peers, groups, access policies, VPC networks,
    /// isolation, and topology
    ///
    /// An account's network is created by hippius network create, or by the first hippius network
    /// get; until then the other network commands answer that it is not set up. Enrolling a
    /// device and its enroll keys stay on hippius api.
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(
        NETWORK_EXAMPLES,
        "/use/compute/networking#your-private-network"
    ))]
    Network(Network),
    /// Single-use confidential AMD SEV-SNP agent sandboxes: launch, execute foreground or detached
    /// commands, manage background jobs, forward local ports, verify execution receipts, copy,
    /// list, and delete files, extend lifetime, and destroy
    ///
    /// Each sandbox is an isolated confidential VM booted for one client's Ed25519 key, billed
    /// per second from attested ready (60s minimum once ready) until its TTL expires or hippius
    /// sandbox delete destroys it and erases its disk key. A suspended sandbox remains billed
    /// until its end with no automatic refund or credit; contact support to review a manual credit
    /// request. Commands, files, and --env secrets go end-to-end encrypted to the guest agent via
    /// TLS 1.3 mTLS after local AMD SEV-SNP attestation verification (over the zero-install L4
    /// byte tunnel by default, or directly over the account's enrolled isolated private network at
    /// https://<wt0_ip>:8443 with --direct).
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(SANDBOX_EXAMPLES, "/use/compute/sandboxes"))]
    Sandbox(Sandbox),
    /// Confidential All-in-One Hermes agent instances: SayGM model catalog, launch, encrypted S3
    /// snapshots and restore, PAYG inference usage and USD caps, and the local pinned TLS 1.3
    /// tunnel (127.0.0.1:9119)
    ///
    /// The backend runs each Hermes instance, by its own account, inside an AMD SEV-SNP
    /// confidential VM with zero public IPv4 and no SSH daemon, with managed encrypted S3 backups
    /// and SayGM PAYG inference routing; hippius receives no attestation report to check that. Connect Hermes
    /// Desktop App or a local browser to http://127.0.0.1:9119 via hippius hermes tunnel <vm_id>
    /// without installing any VPN client.
    #[command(subcommand)]
    #[command(after_help = examples(HERMES_EXAMPLES))]
    Hermes(Hermes),
    // The help is built from the library's provisioning table ([`api_about`]), as the --reveal
    // help is from the secret table, so a doc comment here would go stale.
    #[command(
        about = api_about(),
        long_about = api_long_about(),
        after_help = examples_with_guide(API_EXAMPLES, "/use/api")
    )]
    Api(Api),
}

/// The examples of the top level and of each command group, the most common call first
/// (clig.dev "Lead with examples"). A test parses every one, so none goes stale.
const TOP_EXAMPLES: &[&str] = &[
    "hippius auth login --token-file token.txt",
    "hippius account list",
    "hippius compute vms list",
    "hippius --dry-run s3 buckets create photos",
    "hippius api GET /accounts/",
];
const AUTH_EXAMPLES: &[&str] = &[
    "hippius auth login --web",
    "hippius auth login --token-file token.txt",
    "hippius auth status",
    "hippius auth logout --yes",
];
const ACCOUNT_EXAMPLES: &[&str] = &[
    "hippius account list",
    "hippius account use acct_0123456789abcdef0123",
    "hippius account get",
    "hippius account members list",
];
const BILLING_EXAMPLES: &[&str] = &[
    "hippius billing balance",
    "hippius billing summary",
    "hippius billing subscriptions",
    "hippius billing usage --month 2026-09",
    "hippius billing invoices get 42 --output-file invoice-42.pdf",
    "hippius billing native-quote",
];
const DRIVE_EXAMPLES: &[&str] = &[
    "hippius drive plans",
    "hippius drive subscription get",
    "hippius drive subscription subscribe --plan solo --yes",
];
const S3_EXAMPLES: &[&str] = &[
    "hippius s3 buckets list",
    "hippius s3 buckets create photos --yes",
    "hippius s3 tokens create --kind master --reveal --yes",
    "hippius s3 configure --access-key-id hip_A1B2 --secret-key-file secret.txt",
];
const HUB_EXAMPLES: &[&str] = &[
    "hippius hub plans",
    "hippius hub subscription subscribe --plan Pro --yes",
    "hippius hub namespace create my-team --reveal --yes",
];
const COMPUTE_EXAMPLES: &[&str] = &[
    "hippius compute flavors",
    "hippius compute ssh-keys list",
    "hippius compute vms create --flavor small --ssh-key-id 1 --yes",
    "hippius compute vms list",
];
const CDN_EXAMPLES: &[&str] = &[
    "hippius cdn zones list",
    "hippius cdn zones create --name site --bucket photos --public --yes",
    "hippius cdn purges create zab12cd34ef56 --everything",
];
const DNS_EXAMPLES: &[&str] = &[
    "hippius dns zones list",
    "hippius dns zones create example.com --yes",
    "hippius dns zones verify dz_a1b2c3d4e5f6a7b8",
    "hippius dns records create dz_a1b2c3d4e5f6a7b8 --record-type A --name @ --content 203.0.113.10",
    "hippius dns zones dnssec update dz_a1b2c3d4e5f6a7b8 --enable --yes",
];
const SUPPORT_EXAMPLES: &[&str] = &[
    "hippius support tickets list --status open",
    "hippius support tickets create --subject Refund --body-file message.txt --yes",
    "hippius support tickets get 42",
    "hippius support tickets reply 42 --body-file message.txt",
    "hippius support tickets messages list 42",
    "hippius support tickets messages attach 42 3 --file screenshot.png --yes",
    "hippius support tickets update 42 --status closed --yes",
];
const NETWORK_EXAMPLES: &[&str] = &[
    "hippius network create --yes",
    "hippius network peers list",
    "hippius network topology",
    "hippius network groups update 5 --peer 12 --peer 13 --yes",
    "hippius network peers delete 12 --yes",
];
const SANDBOX_EXAMPLES: &[&str] = &[
    "hippius sandbox create --template python-3.12 --yes",
    "hippius sandbox list",
    "hippius sandbox exec sbx_0123456789abcdef01234567 -- python3 -V",
    "hippius sandbox cp message.txt sbx_0123456789abcdef01234567:/workspace/message.txt",
    "hippius sandbox ls sbx_0123456789abcdef01234567",
    "hippius sandbox rm sbx_0123456789abcdef01234567 /workspace/message.txt --yes",
    "hippius sandbox delete sbx_0123456789abcdef01234567 --yes",
];
const HERMES_EXAMPLES: &[&str] = &[
    "hippius hermes models",
    "hippius hermes launch --name research-agent --reveal --yes",
    "hippius hermes list",
    "hippius hermes info vm-1a2b",
    "hippius hermes tunnel vm-1a2b",
    "hippius hermes usage",
    "hippius hermes caps --monthly 100 --daily 25 --yes",
    "hippius hermes backup list",
];
const API_EXAMPLES: &[&str] = &[
    "hippius api GET /accounts/",
    "hippius api GET /billing/transactions/ --all",
    "hippius api POST /objectstore/buckets/ --body-file bucket.json --yes",
    "hippius api DELETE /cdn/lists/blocked/items/ --body-file items.json --yes",
];

/// An `Examples:` section of help, one command per line.
fn examples(lines: &[&str]) -> String {
    let mut text = "Examples:\n".to_owned();
    for line in lines {
        text.push_str(&format!("  {line}\n"));
    }
    text
}

/// The docs site. The top-level help links it, and each group's help links its guide there
/// ([`examples_with_guide`]).
pub(crate) const DOCS_URL: &str = "https://docs.hippius.com";

/// A group's `Examples:` section, then a line linking its guide, `path` under [`DOCS_URL`]
/// such as `/use/cdn`. An agent that reads the group's help follows a URL printed there, to
/// what the help does not cover. A group gets one when a guide page covers it. The line is
/// not indented, so the examples scans end before it.
fn examples_with_guide(lines: &[&str], path: &str) -> String {
    format!("{}\nGuide: {DOCS_URL}{path}\n", examples(lines))
}

/// The end of the top-level help: the examples, the exit codes (tenet 4), how an agent or
/// CI is detected and how it finds a command (tenets 3, 5, 7, and 15), where a flag goes, said once
/// here rather than on each flag that looks global, and where the docs and the issue
/// tracker are.
fn top_level_after_help() -> String {
    format!(
        "{}
Exit codes:
  0  the command did what it said, --dry-run included
  1  the API or the runtime failed
  2  the invocation must change: a flag, a variable, or a local file

Agents and CI: when CI or AI_AGENT is set, hippius treats the caller as a program. --output auto
prints JSON, and a command that needs confirmation exits 2 with code confirmation_required
instead of asking, having changed nothing (a command whose question names its target may
read first); pass --yes only for the write you meant. hippius network get is one such command:
the first call for an account may create its private network. A flag always wins over the
detection: --output text prints text. AI_AGENT that is empty, or 0, false, no, or off in any
case and around spaces, counts as unset.
stdout is also JSON when it is not a terminal, or with --json.
To find a command, run hippius <group> --help down the tree; hippius schema <path>, such as
hippius schema s3 buckets, prints each command's effect, confirmation, and guards as JSON,
and every error code. Guide: https://github.com/thenervelab/hippius-cli/blob/main/docs/agents.md

Flags: the global options go anywhere after hippius. Every other flag, --reveal, --public, and
--replace included, goes after the command it belongs to.

Docs: {DOCS_URL}
Issues: {}",
        examples(TOP_EXAMPLES),
        hippius::ISSUES_URL
    )
}

/// An artifact reference, a tag or a digest (swagger, `registry_repositories_artifacts_read`),
/// in the grammar of the OCI specs (`spec.md` "Pulling manifests" of
/// `opencontainers/distribution-spec` v1.1.0 at `0f98d91`, and `descriptor.md` "Digests" of
/// `opencontainers/image-spec` v1.1.0 at `e7f7c0c`). A tag is 1 to 128 of letters, digits,
/// `_`, `.`, and `-`, and does not start with `.` or `-`. A digest is `<algorithm>:<encoded>`,
/// with lowercase algorithm parts joined by `+`, `.`, `_`, or `-`, and an encoded part of
/// letters, digits, `=`, `_`, and `-`. Neither holds a `/`, so a reference is one path
/// segment.
fn reference(value: &str) -> Result<String, String> {
    let tag = |text: &str| {
        (1..=128).contains(&text.len())
            && !text.starts_with(['.', '-'])
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    let algorithm = |text: &str| {
        text.split(['+', '.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
    };
    let encoded = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"=_-".contains(&b))
    };
    let valid = match value.split_once(':') {
        Some((head, tail)) => algorithm(head) && encoded(tail),
        None => tag(value),
    };
    if valid {
        Ok(value.to_owned())
    } else {
        Err(
            "an artifact reference is a tag, such as `v1`, or a digest, such as `sha256:0a1b2c`, \
             as `hippius hub artifacts list` prints them"
                .to_owned(),
        )
    }
}

// The refusal of each numeric id: what it is, and which command prints it.
const SUBSCRIPTION_ID: &str =
    "a subscription id is a whole number, from `hippius hub subscription get`";
const RESIZE_ID: &str =
    "a resize id is a whole number, from the answer of `hippius compute vms resize`";
const SSH_KEY_ID: &str = "an SSH key id is a whole number, from `hippius compute ssh-keys list`";
const EXPOSURE_ID: &str = "an exposure id is a whole number, from `hippius compute exposures list`";
const INSTALLATION_ID: &str =
    "an installation id is a whole number, from `hippius compute runners installations list`";
const PURGE_ID: &str =
    "a purge id is a whole number, from the answer of `hippius cdn purges create`";
const INVOICE_ID: &str = "an invoice id is a whole number, from `hippius billing invoices list`";
const MEMBER_ID: &str = "a member id is a whole number, from `hippius account members list`";
const INVITE_ID: &str = "an invite id is a whole number, from `hippius account invites list`";
const TICKET_ID: &str = "a ticket id is a whole number, from `hippius support tickets list`";
const MESSAGE_ID: &str =
    "a message id is a whole number, from `hippius support tickets messages list`";
const REFERRAL_ID: &str =
    "a referral link id is a whole number, from `hippius account referrals list`";

/// A compute region: two ASCII letters (ISO 3166-1 alpha-2), as swagger documents every
/// compute `region` (the launch, feasibility, and public IP availability) and as runners
/// store it. Sent in uppercase, the ISO spelling and the one `hippius compute regions` lists:
/// the availability query takes either case, and the other routes are not known to. Every
/// command that takes a country code parses it here, so
/// each checks and spells it the same way. The CDN and S3 regions are other
/// vocabularies, named by their own lists.
pub(crate) fn region(value: &str) -> Result<String, String> {
    country_code(value).ok_or_else(|| "a region is a two-letter country code, such as `FR`".into())
}

/// `value` as an uppercase ISO 3166-1 alpha-2 code, or `None` when it is not two ASCII
/// letters.
fn country_code(value: &str) -> Option<String> {
    (value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| value.to_ascii_uppercase())
}

/// `--limit`, `--page-token`, and `--all` on a paginated list (tenet 6).
#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// Items per page, 1 to 500
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=500))]
    pub(crate) limit: u32,
    /// The page to fetch, from a previous answer's next_page_token
    #[arg(long, value_name = "TOKEN", conflicts_with = "all", value_parser = page_token)]
    pub(crate) page_token: Option<String>,
    /// Follow every page: one JSON array, or one table in text mode
    #[arg(long)]
    pub(crate) all: bool,
}

/// `--limit` of a plan history: swagger caps its `page_size` at 200 ("default 50, max
/// 200"), below the 500 of [`ListArgs`], so a larger page is refused, not cut short.
fn history_limit(limit: clap::Arg) -> clap::Arg {
    limit
        .value_parser(clap::value_parser!(u32).range(1..=200))
        .help("Items per page, 1 to 200")
}

/// `--page-token` and `--all` on a list the server pages by cursor (tenet 6). The server's
/// page size is fixed, so there is no `--limit`, and passing one is a usage error.
#[derive(Debug, Args)]
pub(crate) struct CursorArgs {
    /// The page to fetch, from a previous answer's next_page_token
    #[arg(long, value_name = "TOKEN", conflicts_with = "all", value_parser = cursor_token)]
    pub(crate) page_token: Option<String>,
    /// Follow every page: one JSON array, or one table in text mode
    #[arg(long)]
    pub(crate) all: bool,
}

/// `--page-token` and `--all` on a list the server pages by an opaque cursor it answers as
/// `next_cursor` (tenet 6). The server's page size is fixed, so there is no `--limit`, and
/// passing one is a usage error.
#[derive(Debug, Args)]
pub(crate) struct NextCursorArgs {
    /// The page to fetch, from a previous answer's next_page_token
    #[arg(long, value_name = "TOKEN", conflicts_with = "all", value_parser = opaque_cursor)]
    pub(crate) page_token: Option<String>,
    /// Follow every page: one JSON array, or one table in text mode
    #[arg(long)]
    pub(crate) all: bool,
}

/// The longest opaque cursor `--page-token` takes. The server's cursor is short; 4 KiB leaves
/// room for a longer one while keeping a wrong value out of the URL.
pub(crate) const MAX_CURSOR_BYTES: usize = 4 * 1024;

/// An opaque cursor is the server's, so only what can never be one is refused before sending:
/// an empty cursor, which would read as the first page, a space or a control character, and
/// one longer than [`MAX_CURSOR_BYTES`]. The answer's `next_cursor` is held to the same rule,
/// so every `next_page_token` printed is one this takes.
pub(crate) fn opaque_cursor(text: &str) -> Result<String, String> {
    let valid = !text.is_empty()
        && text.len() <= MAX_CURSOR_BYTES
        && !text.chars().any(|c| c.is_whitespace() || c.is_control());
    if valid {
        Ok(text.to_owned())
    } else {
        Err("use a `next_page_token` from an earlier answer: a cursor".to_owned())
    }
}

/// `value` when a printed `hippius` command can take it as written: `parse` accepts it, and clap
/// cannot read it as a flag. A hint or `next_step` built from server text names a value only
/// through this, because an agent runs those commands as written (tenet 15) and a `;`, a
/// `$(`, or a line break in the value would become part of the command.
pub(crate) fn as_argument<T>(value: &str, parse: fn(&str) -> Result<T, String>) -> Option<&str> {
    (parse(value).is_ok() && !value.starts_with('-')).then_some(value)
}

/// The printed command `hippius <words> <id> <flags>` for an `id` its argument rule accepts: an
/// id clap would read as a flag, such as one with a leading `-`, goes last, after `--`, so
/// the command still runs as written (tenet 15).
pub(crate) fn with_id(words: &str, id: &str, flags: &str) -> String {
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!(" {flags}")
    };
    if id.starts_with('-') {
        format!("hippius {words}{flags} -- {id}")
    } else {
        format!("hippius {words} {id}{flags}")
    }
}

/// A checkout `intent_id`: it goes into the URL path, so only the characters an id has are
/// accepted. The swagger types it as a string, not a UUID, and card checkouts are Stripe
/// payment intents (`pi_...`); 1 to 128 letters, digits, `-`, and `_` fits those and keeps
/// `/` and `?` out of the route.
pub(crate) fn intent_id(value: &str) -> Result<String, String> {
    word(
        value,
        1..=128,
        Charset::Slug,
        Dash::Taken,
        "an intent id is 1 to 128 letters, digits, `-`, and `_`",
    )
}

/// A page token is the decimal page number `next_page_token` gave. Checked at parse time,
/// so a bad token is a usage error before anything else runs.
fn page_token(text: &str) -> Result<String, String> {
    // As a number, so `01` is page 1, as the server's links name it (json.rs `page_number`).
    // Pages count from 1, so `0` is no token any answer gave.
    decimal(text).filter(|page| page != "0").ok_or_else(|| {
        "use a `next_page_token` from an earlier answer: a page number from 1".to_owned()
    })
}

/// A cursor token is the decimal cursor `next_page_token` gave. Checked at parse time, as
/// a page token is, so a token that is not a decimal cursor is a usage error and never
/// reaches the server, whose answer to an unreadable cursor is not documented.
fn cursor_token(text: &str) -> Result<String, String> {
    // As a number, so `0812` and `812` are one cursor to the loop check, as json.rs
    // `cursor_page` writes it.
    decimal(text)
        .ok_or_else(|| "use a `next_page_token` from an earlier answer: a cursor".to_owned())
}

/// `text` as a `u64` in plain digits, written back without leading zeros.
fn decimal(text: &str) -> Option<String> {
    crate::units::whole_number(text).map(|number| number.to_string())
}

/// The file `what` goes to, such as an invoice PDF or a kubeconfig: a path, not `-`, at which
/// nothing exists yet, not even a symlink, in a directory that exists and that no other user
/// can write (`commands::files::private_dir`). Checked at parse time,
/// so a usage error comes before anything is sent. The file is still created exclusively
/// (`create_new`), so one made after this check is not overwritten either, and a directory
/// that cannot be written is found only then.
pub(crate) fn new_file(text: &str, what: &str) -> Result<PathBuf, String> {
    if text == "-" {
        return Err(format!(
            "{what} is written only to a file, never to stdout: name a path"
        ));
    }
    // A path that ends in `/` or `/.` names a directory, and the system resolves it through a
    // symlink at its last name: `link/`, for a link to a file that does not exist, would pass
    // the checks below and be created at the link's target.
    if text.ends_with('/') || text.ends_with("/.") || Path::new(text).file_name().is_none() {
        return Err("that path names a directory, not a file: name the file to create".to_owned());
    }
    let path = PathBuf::from(text);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(
            "something is already at that path, and hippius never overwrites it: name a new \
             path, or move it away"
                .to_owned(),
        );
    }
    // A bare file name has the empty path as its parent, which is the current directory.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match std::fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {
            crate::commands::files::private_dir_refusal(parent, &metadata)?;
        }
        _ => {
            return Err(
                "the directory of that path does not exist: name a file in one that does"
                    .to_owned(),
            );
        }
    }
    Ok(path)
}

/// The file `--secret-file` writes a one-time secret to ([`new_file`]), on the commands that
/// issue one: S3 token and Hub key create and rotate, the Hub namespace create, and the Hub
/// robot rotate.
fn secret_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the secret")
}

/// `--reveal` and `--secret-file`, on every command that issues a one-time secret but a
/// database's, whose several secrets go to `--credentials-dir`: one of them is required before
/// anything is sent (tenet 9).
#[derive(Debug, Args)]
pub(crate) struct OneTimeSecret {
    /// Print the one-time secret on stdout; without it or --secret-file nothing is sent
    #[arg(long)]
    pub(crate) reveal: bool,
    /// Write the one-time secret to a new file of mode 0600 at this path instead of stdout; in
    /// place of --reveal
    ///
    /// Nothing may be at the path yet, not even a symbolic link, and its directory must exist
    /// and must not be writable by other users; it is checked before anything is sent. The file
    /// holds the secret alone, with no newline, and the document names the file in its place:
    /// secret becomes secret_file, and robot_secret becomes robot_secret_file. If the answer
    /// holds no secret, no file is written. If the file cannot be written after the secret was
    /// issued, the whole answer is printed on stdout instead, so the secret is not lost. Delete
    /// the file once the secret is stored where it is used.
    #[arg(long = "secret-file", value_name = "PATH", value_parser = secret_file)]
    pub(crate) path: Option<PathBuf>,
}

/// The long help of `hippius api --reveal`: the short help, then every route the library knows
/// to return a secret except [`UNLISTED_SECRET_ROUTES`], written as `hippius api` takes the
/// path, then the rule for a route `hippius` does not know. It is built from the routes and the
/// table, so a route added there is listed here without a second edit.
fn reveal_long_help() -> String {
    let mut text = "Print a secret; required for the requests that return one, or nothing is \
                    sent\n\nThe requests that return one, where each <name> is one path \
                    segment, <n> a number, and a final ... the rest of the path, if any:\n"
        .to_owned();
    for (method, route) in hippius::secret_routes() {
        if !UNLISTED_SECRET_ROUTES.contains(&(method, route)) {
            text.push_str(&format!("  {method} {}\n", typed_route(route)));
        }
    }
    text.push_str(
        "\nA GET of a route no command sends (one that no command of hippius schema lists in its \
         routes) needs --reveal too: hippius does not know what its answer holds. So does every \
         request but a HEAD through the Agent Core agent proxy, listed above: the API passes \
         it to the agent inside the VM, whose answers the API does not document.\n",
    );
    text
}

/// The short help of `hippius api`: the writes need `--yes`, and so does a `GET` or `HEAD` of
/// every route of the library's provisioning table, named from the table as
/// [`reveal_long_help`] names the secret table, so the help, `hippius schema`, and the guard
/// cannot drift: `GET or HEAD of /network/me/ or /network/topology/`. It is the line `hippius
/// --help` shows for the command, so it stays short; the auth and account rules go in the
/// long help.
fn api_about() -> String {
    // A `HEAD` reaches the `GET` row of its route, so it provisions as the `GET` does, and
    // only a read provisions.
    let routes: Vec<String> = hippius::routes::all()
        .filter(|row| row.provisions())
        .inspect(|row| debug_assert_eq!(row.method(), hippius::Method::Get, "{row:?}"))
        .map(|row| typed_route(row.template()))
        .collect();
    format!(
        "Call any console API endpoint; a write needs --yes, as does GET or HEAD of {}, which \
         may create the network",
        hippius::phrase::join(&routes, "or")
    )
}

/// The long help of `hippius api`: the short help, as clap takes it from a doc comment, then
/// what the short help has no room for. Each route it never sends is named from its row, with
/// the row's reason and the one path to its effect (`api::rules::refusals_explained`).
fn api_long_about() -> String {
    format!(
        "{}\n\nThe request carries the same auth, account, project, and billing rules as every \
         command. It goes only to the configured API origin: a full URL on any other origin, \
         plain http to a loopback port included, exits 2 usage; use curl for another host. A \
         full URL on the API origin must have a path under /api/, where every route is; any \
         other path exits 2 usage, as no route rule would cover it. A \
         refusal listed for one write method (POST, PUT, PATCH, or DELETE) holds for every \
         write method of the route that has no rule of its own, and every path counts in any \
         letter case, with or without the trailing slash or a format suffix, and under any API \
         version (/v2/...). {} A write \
         under /support/, such as a new ticket, a reply, or a chat handoff, whose body holds \
         HIPPIUS_TOKEN or a token a profile of the config file stores, as it is, quoted, \
         percent-encoded, or behind a JSON escape, also when whitespace or an invisible joining \
         character splits it, or an access key (12 to 24 BIP-39 words in a row whose checksum \
         holds), is never sent: a person on the support team may read it. Without a token, a \
         PATCH of one support ticket (PATCH /support/tickets/<ticket_id>/) is sent with the \
         body given: the server decides which fields a customer may change, and hippius support \
         tickets update sends only the close. A resume of a Kubernetes operation blocked on \
         data loss is sent: the server is the guard, and the refusal of hippius compute \
         kubernetes operations resume is a courtesy. hippius api sends no If-Match, so a PUT of a \
         zone's WAF rules or rate limits (/cdn/zones/<zone_id>/waf/rules/, \
         /cdn/zones/<zone_id>/waf/rate-limits/) is not conditional and writes over a version \
         another client published since it was read; hippius cdn waf rules update and hippius cdn \
         waf rate-limits update send the version they read and stop on a conflict. A route no \
         command sends (one no command of hippius schema lists in its routes) is one hippius does \
         not know: a GET of it needs --reveal, since its answer may hold a secret, and a write \
         needs --yes, as any write does, and warns. Every request but a HEAD through the Agent \
         Core agent proxy (/agentcore/instances/<vm_id>/agent/ and every path under it) needs \
         --reveal, and a write needs --yes as well. A 2xx answer larger than 32 MiB is not \
         printed: it exits 1 internal. On an error status a body that large is not read: the \
         status decides the error, and its message says the body was not read.",
        api_about(),
        api::rules::refusals_explained().join(" ")
    )
}

/// Secret-table routes the `--reveal` help leaves out: staff and operator routes that no `hippius`
/// command sends, and `GET /auth/token/`, which `hippius api` refuses outright. The guard still
/// applies to them.
const UNLISTED_SECRET_ROUTES: &[(hippius::Method, &str)] = &[
    (
        hippius::Method::Post,
        "/api/infrastructure/compute-miners/prepare/",
    ),
    (hippius::Method::Post, "/api/network/infra/enroll/"),
    (
        hippius::Method::Get,
        "/api/support/chat/tickets/{ticket_id}/attachments/{attachment_id}/",
    ),
    (
        hippius::Method::Post,
        "/api/chat/workspaces/{workspace_id}/invites/",
    ),
    (hippius::Method::Post, "/api/chat/visitors/"),
    (hippius::Method::Post, "/api/chat/transfer/"),
    (hippius::Method::Post, "/api/chat/transfer/redeem/"),
    (hippius::Method::Get, "/api/auth/token/"),
];

/// A route of the secret table as a person types it to `hippius api`: without the /api prefix,
/// with `<id>` for `{id}`, because clap's help renderer reads `{n}` as a line break, and
/// with `...` for a last `{..}/`, the rest of the path.
fn typed_route(route: &str) -> String {
    let route = route.strip_prefix("/api").unwrap_or(route);
    let route = route
        .strip_suffix("{..}/")
        .map_or_else(|| route.to_owned(), |head| format!("{head}..."));
    route.replace('{', "<").replace('}', ">")
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use clap::error::ErrorKind;

    use super::*;

    /// How `parser` refuses `hippius` with `argv`: the kind of refusal, and clap's message, which
    /// holds a validator's refusal as it is. One parser serves a whole table, since building it
    /// costs about 90 ms in a debug build.
    pub(super) fn refusal(parser: &mut clap::Command, argv: &[&str]) -> (ErrorKind, String) {
        let parsed =
            parser.try_get_matches_from_mut(std::iter::once("hippius").chain(argv.iter().copied()));
        assert!(parsed.is_err(), "{argv:?} parses");
        let error = parsed.expect_err("asserted above");
        (error.kind(), error.to_string())
    }

    /// Every value of every enum whose `code` the API receives goes on the wire as the word the
    /// command line takes for it, so a renamed variant cannot send a word the help does not
    /// show. A new enum with a `code` joins this list. `ScopeType` is the one whose wire word
    /// differs (`single-bucket` is sent as `single_bucket`), which
    /// `e2e::s3::every_scope_type_has_its_wire_name` checks.
    #[test]
    fn every_value_enum_is_sent_as_it_is_typed() {
        fn typed<T: ValueEnum>(value: &T) -> String {
            let possible = value.to_possible_value().expect("no value is skipped");
            possible.get_name().to_owned()
        }
        macro_rules! sent_as_typed {
            ($($enum:ty),+ $(,)?) => {$(
                for value in <$enum>::value_variants() {
                    assert_eq!(value.code().to_string(), typed(value), stringify!($enum));
                }
            )+};
        }
        sent_as_typed!(
            account::CostGroup,
            FailoverMode,
            StatsStep,
            GuestPoweroff,
            DiskTier,
            DnsAnalyticsWindow,
            DnsRecordType,
            DnsTargetMode,
            DnsTier,
            compute::UsageRange,
            drive::DrivePlan,
            drive::Period,
            PayFrom,
            ExposeMode,
            ExposeProtocol,
            Funding,
            HermesBackupEvery,
            SandboxStatusFilter,
            TokenKind,
            TokenStatus,
            TicketUpdateStatus,
            support::TicketStatus,
            support::TicketSort,
            TicketPriority,
            WafMode,
            WafTier,
            BlockStatus,
            BlockContentType,
            GroupBy,
            RuleAction,
            waf::ListKind,
        );
    }

    /// An id that reads as a flag goes last, after `--`, and the printed command parses with
    /// the id as the positional; any other id stays in place.
    #[test]
    fn a_printed_command_puts_a_dash_id_after_the_separator() {
        assert_eq!(
            with_id("compute firewall get", "vm-1", ""),
            "hippius compute firewall get vm-1"
        );
        assert_eq!(
            with_id("compute firewall update", "-vm1", "--rules-file <path>"),
            "hippius compute firewall update --rules-file <path> -- -vm1"
        );
        for command in [
            with_id("compute firewall get", "-vm1", ""),
            with_id("compute exposures list", "--help", ""),
        ] {
            let words: Vec<&str> = command.split(' ').collect();
            let parsed = Cli::try_parse_from(&words).expect("the command parses");
            assert!(
                format!("{parsed:?}").contains(words[words.len() - 1]),
                "{command}"
            );
        }
    }

    /// What is wrong with one help text, if anything: help is plain text (no Markdown
    /// backticks, no `<https://...>` link syntax), and a short help line is one sentence in
    /// sentence case, with no period inside or at the end.
    fn help_problem(text: &str, short: bool) -> Option<&'static str> {
        if text.trim().is_empty() {
            return Some("no help");
        }
        if text.contains('`') {
            return Some("Markdown backticks");
        }
        if text.contains("<http") {
            return Some("link syntax around a URL");
        }
        if short {
            if !text.starts_with(|c: char| c.is_ascii_uppercase()) {
                return Some("a short help that does not start with a capital");
            }
            if text.ends_with('.') {
                return Some("a final period");
            }
            // A period inside a name (`s3.hippius.com`, `index.html`) is not a sentence end;
            // one before a space or a capital (`One.Two`) is.
            let chars: Vec<char> = text.chars().collect();
            let ends_a_sentence = chars
                .windows(2)
                .any(|pair| pair[0] == '.' && (pair[1] == ' ' || pair[1].is_uppercase()));
            if ends_a_sentence {
                return Some("more than one sentence");
            }
        }
        None
    }

    /// Every help page, the top level, each group, and each command, has examples;
    /// every example parses, so none goes stale; and the examples of a page run the
    /// command or group it documents, past any leading flag that takes no value, such as
    /// `--dry-run`. The top-level help ends with the exit codes, where an agent starts and
    /// how it finds a command, and the issue tracker.
    #[test]
    fn every_page_has_examples_that_parse_and_the_top_level_help_says_where_to_go() {
        let mut problems = Vec::new();
        examples_of(&Cli::command(), &[], &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));

        let mut root = Cli::command();
        let help = root.render_long_help().to_string();
        for part in [
            "Examples:",
            "Exit codes:",
            "Agents and CI: when CI or AI_AGENT is set",
            "--json",
            "hippius schema",
            hippius::ISSUES_URL,
        ] {
            assert!(
                help.contains(part),
                "{part} missing from the top-level help"
            );
        }
        // The discovery loop an agent follows, whatever the line breaks: the help tree, the
        // schema of a path, and the guide.
        let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for part in [
            "run hippius <group> --help down the tree;",
            "hippius schema <path>, such as hippius schema s3 buckets, prints",
            "Guide: https://github.com/thenervelab/hippius-cli/blob/main/docs/agents.md",
        ] {
            assert!(
                words.contains(part),
                "{part} missing from the top-level help"
            );
        }
    }

    /// The problems of the examples of `command`, whose words after `hippius` are `path`, and of
    /// every command under it.
    fn examples_of(command: &clap::Command, path: &[String], problems: &mut Vec<String>) {
        let page = format!("hippius {}", path.join(" "));
        let after = command
            .get_after_help()
            .map(ToString::to_string)
            .unwrap_or_default();
        let examples: Vec<&str> = after
            .split_once("Examples:\n")
            .map(|(_, rest)| {
                rest.lines()
                    .map_while(|line| line.strip_prefix("  "))
                    .collect()
            })
            .unwrap_or_default();
        if examples.is_empty() {
            problems.push(format!("`{page}` has no examples"));
        }
        for example in examples {
            let words: Vec<&str> = example.split(' ').collect();
            if let Err(error) = Cli::try_parse_from(&words) {
                problems.push(format!("`{example}` does not parse: {error}"));
            }
            let runs: Vec<&str> = words
                .iter()
                .skip(1)
                .copied()
                .skip_while(|word| word.starts_with("--"))
                .collect();
            if !runs.starts_with(&path.iter().map(String::as_str).collect::<Vec<_>>()) {
                problems.push(format!("`{example}` on the page of `{page}` runs another"));
            }
        }
        for sub in command.get_subcommands() {
            let mut sub_path = path.to_vec();
            sub_path.push(sub.get_name().to_owned());
            examples_of(sub, &sub_path, problems);
        }
    }

    /// The help pages that link a guide on the docs site, and the page each links: every
    /// top-level group, `hippius api`, and each group below that a guide page covers.
    const GUIDES: [(&str, &str); 27] = [
        ("auth", "/use/console/settings"),
        ("account", "/use/console/team"),
        ("account projects", "/use/console/projects"),
        ("billing", "/use/console/billing"),
        ("drive", "/use/drive"),
        ("s3", "/storage/s3/advanced"),
        ("hub", "/use/console/hub"),
        ("compute", "/use/compute"),
        ("compute app-engine", "/use/compute/app-engine"),
        ("compute vms", "/use/virtual-machines"),
        ("compute seal", "/use/compute/sealed-customer-keys"),
        ("compute public-ip", "/use/compute/networking"),
        ("compute firewall", "/use/compute/networking"),
        ("compute exposures", "/use/compute/networking"),
        ("compute backups", "/use/compute/vm-backups"),
        ("compute runners", "/use/compute/runners"),
        ("compute databases", "/use/compute/databases"),
        ("compute kubernetes", "/use/compute/kubernetes"),
        ("cdn", "/use/cdn"),
        ("cdn waf", "/use/cdn/firewall"),
        ("cdn lists", "/use/cdn/firewall"),
        ("dns", "/use/dns"),
        ("support", "/use/console/support"),
        ("support tickets", "/use/console/support"),
        ("network", "/use/compute/networking#your-private-network"),
        ("sandbox", "/use/compute/sandboxes"),
        ("api", "/use/api"),
    ];

    /// The rendered help of each page in [`GUIDES`] links its guide on one line between its
    /// examples and the global options pointer, so an agent that reads `hippius cdn --help` finds
    /// the CDN guide; and no other page below the top level links one.
    #[test]
    fn the_group_help_pages_link_their_guides_after_the_examples() {
        assert_eq!(
            examples_with_guide(&["hippius cdn zones list"], "/use/cdn"),
            "Examples:\n  hippius cdn zones list\n\nGuide: https://docs.hippius.com/use/cdn\n"
        );

        let mut root = parse_command();
        for (path, guide) in GUIDES {
            let page = path
                .split(' ')
                .try_fold(&mut root, |command, name| command.find_subcommand_mut(name))
                .expect("every path in GUIDES is a command");
            let help = page.render_long_help().to_string();
            let line = format!("\n\nGuide: {DOCS_URL}{guide}\n\n{GLOBAL_OPTIONS_POINTER}");
            // Both closures run whenever the test passes, so none is left unrun for coverage.
            let examples = help.find("\nExamples:\n");
            assert!(
                help.find(&line)
                    .is_some_and(|at| examples.is_some_and(|examples| examples < at)),
                "hippius {path} --help lacks {line:?} after its examples:\n{help}"
            );
            assert_eq!(
                help.matches("\nGuide: ").count(),
                1,
                "hippius {path}:\n{help}"
            );
        }

        let mut linked = Vec::new();
        guides_below(&Cli::command(), "", &mut linked);
        let mut expected: Vec<&str> = GUIDES.iter().map(|(path, _)| *path).collect();
        expected.sort_unstable();
        linked.sort_unstable();
        assert_eq!(linked, expected, "the pages that link a guide");
    }

    /// The paths, below `command` at `path`, of the pages whose after-help has a guide line.
    fn guides_below(command: &clap::Command, path: &str, linked: &mut Vec<String>) {
        for sub in command.get_subcommands() {
            let sub_path = format!("{path} {}", sub.get_name()).trim_start().to_owned();
            let after = sub
                .get_after_help()
                .map(ToString::to_string)
                .unwrap_or_default();
            if after.contains("\nGuide: ") {
                linked.push(sub_path.clone());
            }
            guides_below(sub, &sub_path, linked);
        }
    }

    /// The examples check finds a page without examples, an example that does not parse,
    /// and one that runs another command than its page's.
    #[test]
    fn the_examples_check_refuses_what_an_example_must_not_be() {
        for (after, problem) in [
            ("", "`hippius auth status` has no examples"),
            (
                "Examples:\n  hippius auth status --nope\n",
                "`hippius auth status --nope` does not parse",
            ),
            (
                "Examples:\n  hippius auth login --token-file t\n",
                "runs another",
            ),
        ] {
            let mut problems = Vec::new();
            examples_of(
                &clap::Command::new("status").after_help(after),
                &["auth".to_owned(), "status".to_owned()],
                &mut problems,
            );
            assert_eq!(problems.len(), 1, "{problems:#?}");
            assert!(problems[0].contains(problem), "{problems:#?}");
        }
    }

    /// The `hippius api` help names every read of the library's provisioning table, as
    /// `hippius api` takes the path, on the line `hippius --help` shows for the command and at the
    /// top of `hippius api --help`, which goes on to the long text; the help stays plain text.
    #[test]
    fn the_api_help_names_every_provisioning_read() {
        let about = api_about();
        assert_eq!(help_problem(&about, true), None, "{about}");
        assert!(
            about.ends_with(
                ", as does GET or HEAD of /network/me/ or /network/topology/, which may create \
                 the network"
            ),
            "{about}"
        );
        // `hippius --help` wraps the line at the width of the other commands'; a longer one
        // would take a third line where every other command takes one or two.
        assert!(about.chars().count() <= 140, "{about}");
        for row in hippius::routes::all().filter(|row| row.provisions()) {
            let route = row.template();
            assert!(
                about.contains(&typed_route(route)),
                "{route} missing from: {about}"
            );
        }
        let mut root = Cli::command();
        let root_help = root.render_help().to_string();
        assert!(
            root_help.contains("GET or HEAD of /network/me/"),
            "{root_help}"
        );
        let api = root
            .find_subcommand_mut("api")
            .expect("hippius api is a command");
        let long = api.render_long_help().to_string();
        assert!(long.contains("GET or HEAD of /network/me/"), "{long}");
        // Each refused route is named from its row, with the row's reason and hint.
        assert!(
            long.contains(
                "A write other than DELETE of /account/deletion/ is never sent: an account \
                 deletion locks the account and revokes every token at once; request the \
                 deletion in the console, under Settings, Delete Account."
            ),
            "{long}"
        );
        assert!(
            long.contains(
                "GET or HEAD of /kubernetes/clusters/<cluster_id>/secrets/ is never sent: its \
                 answer holds the cluster's sealed kubeconfig; run hippius compute kubernetes \
                 clusters kubeconfig, which opens"
            ),
            "{long}"
        );
        assert!(
            long.contains(
                "A write of /compute/app-engine/apps/ whose body sets secrets is never sent: \
                 the body holds the app's secret values; run hippius compute app-engine apps \
                 create --secrets-file, which reads the values from a private file and keeps \
                 them out of every output; without secrets it is sent as usual."
            ),
            "{long}"
        );
        assert!(
            long.contains(
                "(PATCH /support/tickets/<ticket_id>/) is sent with the body given: the server \
                 decides which fields a customer may change"
            ),
            "{long}"
        );
        assert!(
            long.contains("blocked on data loss is sent: the server is the guard"),
            "{long}"
        );
        assert!(api_long_about().starts_with(&format!("{about}\n\n")));
    }

    /// The reveal help lists every customer route of the library's secret table, as `hippius api`
    /// takes the path (without /api), so a person with only the binary can see them. The staff
    /// routes in `UNLISTED_SECRET_ROUTES` stay guarded but are left out of the help.
    #[test]
    fn the_reveal_help_lists_every_customer_secret_route() {
        let mut root = Cli::command();
        let api = root
            .find_subcommand_mut("api")
            .expect("hippius api is a command");
        let help = api.render_long_help().to_string();
        assert!(!help.contains("PLAN.md"), "{help}");
        // The long help repeats the short help, which clap takes from the doc comment.
        let short = api
            .get_arguments()
            .find(|a| a.get_id() == "reveal")
            .and_then(clap::Arg::get_help)
            .expect("--reveal has a short help")
            .to_string();
        assert!(
            reveal_long_help().starts_with(&format!("{short}\n\n")),
            "{short}"
        );
        assert!(
            help.contains("  POST /databases/<database_id>/restore/\n"),
            "{help}"
        );
        assert!(
            help.contains("  GET /databases/<n>/backup-token/\n"),
            "{help}"
        );
        assert!(help.contains("A GET of a route no command sends"), "{help}");
        // The agent proxy, on every method but HEAD, with its subtree written as `...`.
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let line = format!("  {method} /agentcore/instances/<vm_id>/agent/...\n");
            assert!(help.contains(&line), "{line:?} missing from:\n{help}");
        }
        assert!(!help.contains("HEAD /agentcore/"), "{help}");
        assert!(!help.contains("{..}") && !help.contains("<..>"), "{help}");
        assert!(
            help.contains("through the Agent Core agent proxy"),
            "{help}"
        );
        for (method, route) in hippius::secret_routes() {
            assert!(route.starts_with("/api/"), "{route}");
            let line = format!("  {method} {}\n", typed_route(route));
            if UNLISTED_SECRET_ROUTES.contains(&(method, route)) {
                assert!(!help.contains(&line), "{line:?} listed in:\n{help}");
            } else {
                assert!(help.contains(&line), "{line:?} missing from:\n{help}");
            }
        }
        // An unlisted route that left the secret table would hide nothing and go stale.
        for unlisted in UNLISTED_SECRET_ROUTES {
            assert!(
                hippius::secret_routes().any(|route| route == *unlisted),
                "{unlisted:?}"
            );
        }
        // The --remove-others help names customer routes only; the guard still covers the
        // operator storage route.
        assert!(!help.contains("/operator/"), "{help}");
        let short_help = api.render_help().to_string();
        assert!(!short_help.contains("/operator/"), "{short_help}");
    }

    /// Every command and every flag has help, and none breaks the rules of `help_problem`:
    /// the tree is walked, so a new command or flag is checked too.
    #[test]
    fn every_help_text_is_plain_and_one_sentence_per_short_line() {
        let mut problems = Vec::new();
        walk(&Cli::command(), "hippius", &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// The checks themselves catch what the help style forbids, in an about, a long about, the help
    /// before and after, and a flag.
    #[test]
    fn the_help_checks_refuse_what_help_must_not_be() {
        let bad = clap::Command::new("x")
            .about("Two sentences. In one line.")
            .long_about("Uses `backticks` and <https://x.example>")
            .before_help("Before, with `backticks`")
            .after_help("Examples:\n  see <https://x.example>")
            .arg(clap::Arg::new("flag").long("flag").help("lowercase start"))
            .arg(
                clap::Arg::new("other")
                    .long("other")
                    .long_help("Ends here."),
            );
        let mut problems = Vec::new();
        walk(&bad, "x", &mut problems);
        assert_eq!(problems.len(), 6, "{problems:#?}");
        for (text, short, problem) in [
            ("", true, "no help"),
            ("A link <https://x>", false, "link syntax around a URL"),
            ("Ends.", true, "a final period"),
            ("Ends. Again", true, "more than one sentence"),
            ("One.Two", true, "more than one sentence"),
            ("For hosts such as s3.hippius.com and index.html", true, ""),
            ("Fine, in one sentence", true, ""),
        ] {
            assert_eq!(help_problem(text, short).unwrap_or(""), problem, "{text}");
        }
    }

    /// Every help text under `command`, checked by `help_problem`, with where it is.
    fn walk(command: &clap::Command, path: &str, problems: &mut Vec<String>) {
        let mut check = |what: &str, text: Option<String>, short: bool| {
            if let Some(problem) = help_problem(text.as_deref().unwrap_or(""), short) {
                problems.push(format!("{path} {what}: {problem}: {text:?}"));
            }
        };
        check("about", command.get_about().map(ToString::to_string), true);
        for (what, text) in [
            ("long about", command.get_long_about()),
            ("before help", command.get_before_help()),
            ("before long help", command.get_before_long_help()),
            ("after help", command.get_after_help()),
            ("after long help", command.get_after_long_help()),
        ] {
            if let Some(text) = text {
                check(what, Some(text.to_string()), false);
            }
        }
        for arg in command.get_arguments() {
            let name = format!("--{}", arg.get_id());
            check(&name, arg.get_help().map(ToString::to_string), true);
            if let Some(long) = arg.get_long_help() {
                check(&format!("{name} long"), Some(long.to_string()), false);
            }
        }
        for sub in command.get_subcommands() {
            walk(sub, &format!("{path} {}", sub.get_name()), problems);
        }
    }

    /// A read-then-write whose route takes no version says, in its help, that the read and
    /// the write are separate requests, so a caller knows a change made between them is not
    /// seen.
    #[test]
    fn an_unversioned_read_then_write_says_its_read_and_write_are_separate() {
        let mut root = Cli::command();
        root.build();
        let paths: [&[&str]; 3] = [
            &["compute", "runners", "settings", "update"],
            &["compute", "runners", "limit", "update"],
            &["billing", "auto-reload", "update"],
        ];
        for path in paths {
            let command = path.iter().fold(&mut root, |command, name| {
                command
                    .find_subcommand_mut(name)
                    .expect("the command exists")
            });
            let help = command.render_long_help().to_string();
            let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                help.contains(
                    "The read and the write are separate requests, since the route takes no \
                     version"
                ),
                "{path:?}: {help}"
            );
        }
    }

    /// No help text, at any depth, names the API schema file: the help says what the API
    /// documents, in its own words.
    #[test]
    fn no_help_text_says_swagger() {
        fn walk(command: &mut clap::Command, path: &str, found: &mut Vec<String>) {
            let help = command.render_long_help().to_string();
            if help.to_lowercase().contains("swagger") {
                found.push(format!("{path}: {help}"));
            }
            for sub in command.get_subcommands_mut() {
                let path = format!("{path} {}", sub.get_name());
                walk(sub, &path, found);
            }
        }
        let mut root = Cli::command();
        root.build();
        let mut found = Vec::new();
        walk(&mut root, "hippius", &mut found);
        assert!(found.is_empty(), "{}", found.join("\n"));
        // The walk finds the word in a nested command's flag help, in any case.
        let mut bad = clap::Command::new("x").subcommand(
            clap::Command::new("y").arg(clap::Arg::new("z").long("z").help("As Swagger lists")),
        );
        bad.build();
        walk(&mut bad, "x", &mut found);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("x y: "), "{found:?}");
    }

    /// Every `--name` a help text names is a flag of some `hippius` command, so a help sentence
    /// cannot name a flag that does not exist (`--grants` for `--grant`). A help may name a
    /// flag of another command (`vms create --ssh-key-id`), so the whole tree counts.
    /// The examples after the help are left out: they parse.
    #[test]
    fn the_help_names_only_flags_that_exist() {
        let root = Cli::command();
        // `--hippius-token` is a flag of hippius-hub, which the `hippius hub` help names.
        let mut known = vec![
            "help".to_owned(),
            "version".to_owned(),
            "hippius-token".to_owned(),
        ];
        longs(&root, &mut known);
        let mut problems = Vec::new();
        unknown_flags(&root, "hippius", &known, &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// The check of `the_help_names_only_flags_that_exist` finds a misspelled flag in an
    /// about, a flag's help, and a value's help, and accepts a known flag.
    #[test]
    fn the_flag_check_finds_a_flag_that_does_not_exist() {
        let bad = clap::Command::new("x")
            .about("Pass --grants or --yes")
            .arg(clap::Arg::new("grant").long("grant").help("See --nope-"))
            .arg(clap::Arg::new("kind").long("kind").value_parser([
                clap::builder::PossibleValue::new("a").help("Needs --nada"),
                clap::builder::PossibleValue::new("b"),
            ]))
            .subcommand(clap::Command::new("y").about("Uses --deep"));
        let mut problems = Vec::new();
        unknown_flags(
            &bad,
            "x",
            &["yes".to_owned(), "deep".to_owned()],
            &mut problems,
        );
        assert_eq!(problems, ["x: --grants", "x: --nope", "x: --nada"]);
        let mut known = Vec::new();
        longs(&bad, &mut known);
        assert_eq!(known, ["grant", "kind"]);
    }

    /// The long flags of `command` and of every command under it.
    fn longs(command: &clap::Command, out: &mut Vec<String>) {
        out.extend(
            command
                .get_arguments()
                .filter_map(|arg| arg.get_long().map(str::to_owned)),
        );
        for sub in command.get_subcommands() {
            longs(sub, out);
        }
    }

    /// Every `--name` in the help of `command` and the commands under it that is not in
    /// `known`, with where it is.
    fn unknown_flags(
        command: &clap::Command,
        path: &str,
        known: &[String],
        problems: &mut Vec<String>,
    ) {
        let values = command.get_arguments().flat_map(|arg| {
            arg.get_possible_values()
                .into_iter()
                .filter_map(|value| value.get_help().map(ToString::to_string))
        });
        let texts = [command.get_about(), command.get_long_about()]
            .into_iter()
            .flatten()
            .chain(
                command
                    .get_arguments()
                    .flat_map(|arg| [arg.get_help(), arg.get_long_help()])
                    .flatten(),
            )
            .map(ToString::to_string)
            .chain(values);
        for text in texts {
            for (start, _) in text.match_indices("--") {
                let name: String = text[start + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let name = name.trim_end_matches('-');
                if !name.is_empty() && !known.iter().any(|long| long == name) {
                    problems.push(format!("{path}: --{name}"));
                }
            }
        }
        for sub in command.get_subcommands() {
            unknown_flags(sub, &format!("{path} {}", sub.get_name()), known, problems);
        }
    }

    #[test]
    fn repeated_global_reads_argv_as_clap_does() {
        use std::os::unix::ffi::OsStringExt as _;
        let argv = |words: &[&str]| -> Vec<OsString> {
            std::iter::once("hippius")
                .chain(words.iter().copied())
                .map(OsString::from)
                .collect()
        };
        assert_eq!(
            repeated_global(&argv(&["--json", "x", "--json"])),
            Some("output")
        );
        assert_eq!(
            repeated_global(&argv(&["--account", "a", "x", "--account=b"])),
            Some("account")
        );
        // The value of an option is not read as a flag, unless it starts with `-`.
        assert_eq!(repeated_global(&argv(&["--profile", "account", "x"])), None);
        assert_eq!(
            repeated_global(&argv(&["--profile", "--profile"])),
            Some("profile")
        );
        assert_eq!(
            repeated_global(&argv(&["x", "--", "--json", "--json"])),
            None
        );
        assert_eq!(
            repeated_global(&argv(&["--yes", "x", "--yes"])),
            None,
            "flags may repeat"
        );
        assert_eq!(repeated_global(&argv(&["--profile"])), None);
        // A word that is not UTF-8, such as a `--token-file` path, matches nothing.
        let mut odd = argv(&["--profile", "a"]);
        odd.push(OsString::from_vec(b"--profile=\xff".to_vec()));
        odd.push(OsString::from_vec(vec![0xff]));
        assert_eq!(repeated_global(&odd), None);
        // ...but it is taken as the value of the option before it.
        let mut odd = argv(&["--profile"]);
        odd.push(OsString::from_vec(vec![0xff]));
        odd.push(OsString::from("--profile=b"));
        assert_eq!(repeated_global(&odd), Some("profile"));
    }

    #[test]
    fn parser_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn a_negative_number_is_an_invalid_value_not_an_unknown_flag() {
        let refused = |args: &[&str]| {
            parse_command()
                .try_get_matches_from(std::iter::once("hippius").chain(args.iter().copied()))
                .unwrap_err()
        };
        for (args, flag) in [
            (
                &["hermes", "usage", "--window", "-1"][..],
                "--window <DAYS>",
            ),
            (&["hermes", "caps", "--daily", "-5"], "--daily <USD>"),
            (
                &["hermes", "launch", "--monthly-cap", "-1.5", "--yes"],
                "--monthly-cap <USD>",
            ),
            (
                &["--request-timeout", "-1", "version"],
                "--request-timeout <SECONDS>",
            ),
            (
                &["version", "--request-timeout", "-1"],
                "--request-timeout <SECONDS>",
            ),
        ] {
            let error = refused(args);
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{args:?}"
            );
            assert!(error.to_string().contains(flag), "{args:?}: {error}");
        }
        // A word that is not a number is still read as a flag, never as a value.
        let error = refused(&["hermes", "usage", "--window", "-x"]);
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        // A flag that takes no value does not swallow one.
        let error = refused(&["hermes", "caps", "--yes", "-1"]);
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        // A positional argument does not take one either.
        for args in [
            &["hermes", "info", "-1"][..],
            &["api", "GET", "-1"],
            &["sandbox", "exec", "sbx_x", "-1"],
        ] {
            let error = refused(args);
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{args:?}"
            );
        }
    }

    #[test]
    fn global_flags_work_after_the_subcommand() {
        let cli = Cli::try_parse_from([
            "hippius",
            "auth",
            "status",
            "--json",
            "--profile",
            "work",
            "--yes",
            "--debug",
        ])
        .unwrap();
        assert!(cli.global.json && cli.global.yes && cli.global.debug);
        assert_eq!(cli.global.profile.as_deref(), Some("work"));
        assert_eq!(cli.global.request_timeout, 30);
        let cli = Cli::try_parse_from(["hippius", "schema", "--output", "text"]).unwrap();
        assert!(matches!(cli.global.output, OutputArg::Text));
    }

    #[test]
    fn request_timeout_is_bounded() {
        for bad in ["0", "3601", "-1", "ten"] {
            assert!(
                Cli::try_parse_from(["hippius", "--request-timeout", bad, "version"]).is_err(),
                "{bad}"
            );
        }
        let cli = Cli::try_parse_from(["hippius", "--request-timeout", "3600", "version"]).unwrap();
        assert_eq!(cli.global.request_timeout, 3600);
    }

    /// The ways into `hippius auth login`: the browser sign-in, `--paste`, and `--token-file`.
    #[test]
    fn a_login_takes_one_way_in() {
        // Without a flag, a terminal gets the browser sign-in, and a run nobody can answer is
        // refused (`auth::signs_in_through_browser`).
        let cli = Cli::try_parse_from(["hippius", "auth", "login"]).unwrap();
        assert!(matches!(
            &cli.command,
            Command::Auth(Auth::Login(bare))
                if bare.token_file.is_none() && !bare.paste && !bare.asks_for_browser()
        ));
        // `--token-file` and `--paste` each store a token the caller holds, so they take
        // neither each other nor a flag of the browser sign-in.
        for flags in [
            ["--web", "--token-file", "t.txt"].as_slice(),
            &["--web", "--paste"],
            &["--paste", "--token-file", "t.txt"],
            &["--paste", "--no-browser"],
            &["--paste", "--scopes", "compute"],
            &["--paste", "--label", "dev"],
            &["--token-file", "t.txt", "--no-browser"],
            &["--token-file", "t.txt", "--scopes", "compute"],
            &["--token-file", "t.txt", "--name", "dev"],
        ] {
            let invalid = [&["hippius", "auth", "login"][..], flags].concat();
            assert!(Cli::try_parse_from(&invalid).is_err(), "{invalid:?}");
        }
        // Each flag only the browser sign-in takes asks for it, with or without `--web`.
        for browser in [
            ["hippius", "auth", "login", "--web"].as_slice(),
            &["hippius", "auth", "login", "--no-browser"],
            &["hippius", "auth", "login", "--scopes", "compute"],
            &["hippius", "auth", "login", "--label", "dev"],
            &["hippius", "auth", "login", "--name", "dev"],
        ] {
            let cli = Cli::try_parse_from(browser).unwrap();
            assert!(
                matches!(&cli.command, Command::Auth(Auth::Login(args)) if args.asks_for_browser()),
                "{browser:?}"
            );
        }
        let paste = Cli::try_parse_from(["hippius", "auth", "login", "--paste"]).unwrap();
        assert!(matches!(
            paste.command,
            Command::Auth(Auth::Login(LoginArgs {
                token_file: None,
                paste: true,
                web: false,
                no_browser: false,
                scopes: None,
                label: None,
                extension: None,
            }))
        ));
        let web = Cli::try_parse_from([
            "hippius",
            "auth",
            "login",
            "--web",
            "--no-browser",
            "--scopes",
            "compute,s3",
            "--scopes",
            "billing",
            "--label",
            "devbox",
        ])
        .unwrap();
        assert!(matches!(
            web.command,
            Command::Auth(Auth::Login(LoginArgs {
                token_file: None,
                paste: false,
                web: true,
                no_browser: true,
                scopes: Some(_),
                label: Some(_),
                extension: None,
            }))
        ));
    }

    #[test]
    fn there_is_no_token_flag() {
        assert!(Cli::try_parse_from(["hippius", "auth", "login", "--token", "x"]).is_err());
        let logout = Cli::try_parse_from(["hippius", "auth", "logout", "--local-only"]).unwrap();
        assert!(matches!(
            logout.command,
            Command::Auth(Auth::Logout(LogoutArgs {
                local_only: true,
                revoke: false,
                extension: None
            }))
        ));
        // `--revoke` asks for the server's revocation, which `--local-only` rules out.
        assert!(
            Cli::try_parse_from(["hippius", "auth", "logout", "--local-only", "--revoke"]).is_err()
        );
        // Nor a flag that takes a seed phrase: the access-key login is gone, so each of its
        // flags is an unknown argument.
        for flag in [
            ["--mnemonic", "x"].as_slice(),
            &["--access-key"],
            &["--access-key=x"],
            &["--access-key-file", "k"],
            &["--new-account"],
        ] {
            let args = [&["hippius", "auth", "login"][..], flag].concat();
            let error = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{flag:?}"
            );
        }
    }

    #[test]
    fn dash_v_is_not_a_flag() {
        assert!(Cli::try_parse_from(["hippius", "-v", "version"]).is_err());
        let error = Cli::try_parse_from(["hippius", "-V"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    /// The name and id parsers: a command line with `{}` where the value goes (a positional
    /// value follows `--`, so a leading `-` reaches the parser), the longest value, the
    /// characters, whether a leading `-` is taken, and the refusal.
    const WORD_PARSERS: [(&[&str], usize, values::Charset, values::Dash, &str); 14] = [
        (
            &["compute", "vms", "get", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a VM id is 1 to 64 letters, digits, `-`, and `_`",
        ),
        (
            &["sandbox", "get", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a sandbox id is 1 to 64 letters, digits, `-`, and `_`, from `hippius sandbox list`",
        ),
        (
            &["dns", "zones", "get", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a DNS zone id is 1 to 64 letters, digits, `-`, and `_`, from `hippius dns zones list`",
        ),
        (
            &["dns", "records", "get", "dz_1", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a DNS record id is 1 to 64 letters, digits, `-`, and `_`, from `hippius dns records \
             list`",
        ),
        (
            &["compute", "backups", "restore", "vm-1", "--run-id={}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a backup point is 1 to 64 letters, digits, `-`, and `_`",
        ),
        (
            &["network", "peers", "get", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a peer id is 1 to 64 letters, digits, `-`, and `_`, from `hippius network peers list`",
        ),
        (
            &["network", "vpcs", "routers", "list", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a VPC network id is 1 to 64 letters, digits, `-`, and `_`, from \
             `hippius network vpcs list`",
        ),
        (
            &["compute", "kubernetes", "nodes", "delete", "7", "--", "{}"],
            64,
            values::Charset::Slug,
            values::Dash::Taken,
            "a node name is 1 to 64 letters, digits, `-`, and `_`, from \
             `hippius compute kubernetes node-pools list`",
        ),
        (
            &["s3", "subscription", "checkout", "--", "{}"],
            128,
            values::Charset::Slug,
            values::Dash::Taken,
            "an intent id is 1 to 128 letters, digits, `-`, and `_`",
        ),
        (
            &["drive", "subscription", "checkout", "--", "{}"],
            128,
            values::Charset::Slug,
            values::Dash::Taken,
            "an intent id is 1 to 128 letters, digits, `-`, and `_`",
        ),
        (
            &[
                "compute",
                "vms",
                "create",
                "--flavor",
                "small",
                "--ssh-key-id",
                "1",
                "--placement-group={}",
            ],
            64,
            values::Charset::LowerDash,
            values::Dash::Refused,
            "a placement group is 1 to 64 of `a-z`, `0-9`, and `-`, and does not start with `-`",
        ),
        (
            &[
                "compute",
                "kubernetes",
                "node-pools",
                "create",
                "7",
                "--flavor",
                "small",
                "--name={}",
            ],
            20,
            values::Charset::LowerDash,
            values::Dash::Refused,
            "a node pool name is 1 to 20 of `a-z`, `0-9`, and `-`, and does not start with `-`",
        ),
        (
            &["cdn", "lists", "get", "--", "{}"],
            32,
            values::Charset::LowerUnderscore,
            values::Dash::Refused,
            "a WAF list name is 1 to 32 lowercase letters, digits, and `_`, such as `blocked_ips`",
        ),
        (
            &["hub", "keys", "create", "--role", "read", "--name={}"],
            usize::MAX,
            values::Charset::OneWord,
            values::Dash::Refused,
            "a key name is one word, with no spaces or control characters, that does not start \
             with `-`",
        ),
    ];

    /// Every name and id parser holds the one rule of [`values::word`], with its own length,
    /// characters, and leading-`-` rule, and refuses with its own message, whichever command
    /// takes it: the empty value, the longest value and one past it, a leading `-` (taken for
    /// an id the server issues, refused for a name the caller picks), `..`, and a character of
    /// no set. `{}` in a row's line is where the value goes; a positional value follows `--`,
    /// so a leading `-` reaches the parser.
    #[test]
    fn every_name_and_id_parser_holds_its_rule_with_its_own_message() {
        use values::Charset::{LowerUnderscore, OneWord, Slug};
        use values::Dash::{Refused, Taken};
        for (line, max, charset, dash, refusal) in WORD_PARSERS {
            let parse = |value: &str| {
                let argv = ["hippius".to_owned()]
                    .into_iter()
                    .chain(line.iter().map(|word| word.replace("{}", value)));
                Cli::try_parse_from(argv)
            };
            let refused = |value: &str| {
                let error = parse(value).expect_err(value).to_string();
                assert!(error.contains(refusal), "{line:?} {value:?}: {error}");
            };
            // A value of the set: lowercase letters and digits are in every one.
            let longest = "a".repeat(max.min(300));
            for good in ["a", "a9", longest.as_str()] {
                assert!(parse(good).is_ok(), "{line:?} {good:?}");
            }
            if max < 300 {
                refused(&"a".repeat(max + 1));
            }
            refused("");
            match dash {
                Taken => assert!(parse("-a").is_ok(), "{line:?}"),
                Refused => refused("-a"),
            }
            if charset == OneWord {
                // One word may hold a dot and any letter, but no space.
                for good in ["..", "a.b", "é", "A_b"] {
                    assert!(parse(good).is_ok(), "{line:?} {good:?}");
                }
                for bad in ["a b", "a\tb", "a\u{85}b"] {
                    refused(bad);
                }
                continue;
            }
            for bad in ["..", "a.b", "a/b", "a?b", "a b", "a%2F", "é"] {
                refused(bad);
            }
            match charset {
                Slug => {
                    for good in ["A_z", "a-9", "-", "_x"] {
                        assert!(parse(good).is_ok(), "{line:?} {good:?}");
                    }
                }
                LowerUnderscore => {
                    assert!(parse("a_z").is_ok(), "{line:?}");
                    refused("A");
                    refused("a-z");
                }
                _ => {
                    assert!(parse("a-9").is_ok(), "{line:?}");
                    refused("A");
                    refused("a_z");
                }
            }
        }
    }
}
