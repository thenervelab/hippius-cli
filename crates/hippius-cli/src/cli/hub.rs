//! The grammar of `hippius hub`: plans, the subscription, the registry namespace, and its
//! repositories and artifacts.

use clap::{Args, Subcommand, ValueEnum};

use crate::cli::{
    HubEvents, HubKeys, HubModels, Namespace, NextCursorArgs, OneTimeSecret, SUBSCRIPTION_ID,
    examples, number, reference,
};

#[derive(Debug, Subcommand)]
pub(crate) enum Hub {
    /// The Hub plan catalog; needs no token
    #[command(after_help = examples(&[
        "hippius hub plans",
    ]))]
    Plans,
    /// Read, buy, or cancel Hub plans
    ///
    /// Hub has no plan change: cancel, then subscribe.
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub subscription get",
        "hippius hub subscription subscribe --plan Pro --yes",
    ]))]
    Subscription(HubSubscription),
    /// The registry namespace: whether a name is free (availability), create, inspect, and make
    /// public or private
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub namespace availability my-team",
        "hippius hub namespace create my-team --reveal --yes",
    ]))]
    Namespace(HubNamespace),
    /// The namespace's storage, repository, and artifact counts, with a 7-day history
    #[command(after_help = examples(&["hippius hub usage", "hippius hub usage --repositories"]))]
    Usage {
        /// List each repository with its artifact count and size instead
        #[arg(long)]
        repositories: bool,
    },
    /// The namespace's scoped CI keys: list, create, rotate, and delete
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub keys list",
        "hippius hub keys create --name ci --role push --reveal --yes",
    ]))]
    Keys(HubKeys),
    /// The namespace's repositories: list them, read one, and delete one
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub repositories list",
        "hippius hub repositories delete my-team/app --yes",
    ]))]
    Repositories(HubRepositories),
    /// List, inspect, and delete the artifacts in a repository: images and models, by tag or
    /// digest
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub artifacts list my-team/app",
        "hippius hub artifacts delete my-team/app v1 --yes",
    ]))]
    Artifacts(HubArtifacts),
    /// The namespace's audit events
    #[command(subcommand)]
    #[command(after_help = examples(&["hippius hub events list"]))]
    Events(HubEvents),
    /// The model index: the AI models and images pushed to public namespaces, and the
    /// account's own; needs no token
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub models list",
        "hippius hub models get my-team/llama --reference v1",
    ]))]
    Models(HubModels),
}

#[derive(Debug, Subcommand)]
pub(crate) enum HubRepositories {
    /// The namespace's repositories, with their artifact and pull counts
    ///
    /// GET /api/registry/repositories/, one page at the server's page size; --page-token
    /// asks for a later page by the cursor next_page_token gave, and --all follows every one.
    #[command(after_help = examples(&[
        "hippius hub repositories list",
        "hippius hub repositories list --all",
    ]))]
    List(NextCursorArgs),
    /// One repository, by its name in the list
    ///
    /// The API has no read of one repository, so hippius reads the list, page by page, until it
    /// finds the name.
    #[command(after_help = examples(&["hippius hub repositories get my-team/app"]))]
    Get {
        /// The repository with its namespace, such as my-team/app, from hippius hub repositories
        /// list
        #[arg(value_parser = repository)]
        repository: String,
    },
    /// Delete a repository with every artifact and tag in it; needs --yes
    ///
    /// It cannot be undone. The lists can show it for a short while after the delete.
    #[command(after_help = examples(&[
        "hippius hub repositories delete my-team/app --yes",
    ]))]
    Delete {
        /// The repository with its namespace, such as my-team/app, from hippius hub repositories
        /// list
        #[arg(value_parser = repository)]
        repository: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum HubArtifacts {
    /// The artifacts in a repository, with their digests, tags, sizes, and push times
    #[command(after_help = examples(&["hippius hub artifacts list my-team/app"]))]
    List {
        /// The repository with its namespace, such as my-team/app, from hippius hub repositories
        /// list
        #[arg(value_parser = repository)]
        repository: String,
    },
    /// One artifact, by a tag or its digest
    #[command(after_help = examples(&[
        "hippius hub artifacts get my-team/app v1",
        "hippius hub artifacts get my-team/app sha256:0a1b2c",
    ]))]
    Get {
        /// The repository with its namespace, such as my-team/app, from hippius hub repositories
        /// list
        #[arg(value_parser = repository)]
        repository: String,
        /// A tag, such as v1, or the digest, such as sha256:0a1b2c
        #[arg(value_parser = reference)]
        reference: String,
    },
    /// Delete an artifact with every tag on it; needs --yes
    ///
    /// A tag names the artifact it points at, so deleting by one tag removes the artifact and
    /// its other tags too. It cannot be undone. The lists can show it for a short while after
    /// the delete.
    #[command(after_help = examples(&[
        "hippius hub artifacts delete my-team/app v1 --yes",
    ]))]
    Delete {
        /// The repository with its namespace, such as my-team/app, from hippius hub repositories
        /// list
        #[arg(value_parser = repository)]
        repository: String,
        /// A tag, such as v1, or the digest, such as sha256:0a1b2c
        #[arg(value_parser = reference)]
        reference: String,
    },
}

/// The longest repository name, in bytes: Docker's reference grammar caps a repository name
/// at 255 characters (`RepositoryNameTotalLengthMax`, `reference.go` of
/// `github.com/distribution/reference` at `0965666`).
const MAX_REPOSITORY_BYTES: usize = 255;

/// A Hub repository name as `hippius hub repositories list` prints it: the namespace, `/`, and
/// the repository, which may hold more `/`-separated parts. It goes into the URL path with
/// each `/` kept as a separator, as the console sends it.
///
/// Each part is ASCII letters, digits, `.`, `_`, and `-`, and is not `.` or `..`, so no part
/// can change the route. That is wider than the OCI name grammar, which has no uppercase;
/// the server judges the rest. A part named `artifacts` is refused: such a name would put
/// `/artifacts/` in a path that already means the artifact routes, and swagger does not say
/// which route the server would pick.
fn repository(value: &str) -> Result<String, String> {
    let parts: Vec<&str> = value.split('/').collect();
    let part_ok = |part: &&str| {
        !part.is_empty()
            && *part != "."
            && *part != ".."
            && *part != "artifacts"
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if parts.len() >= 2 && value.len() <= MAX_REPOSITORY_BYTES && parts.iter().all(part_ok) {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "a repository is named with its namespace, such as `my-team/app`, as `hippius hub \
             repositories list` prints it: at most {MAX_REPOSITORY_BYTES} bytes, in parts of \
             letters, digits, `.`, `_`, and `-` split by `/`, none of them `.`, `..`, or \
             `artifacts`"
        ))
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum HubSubscription {
    /// The Hub subscriptions, as the last chain sync saw them
    #[command(after_help = examples(&[
        "hippius hub subscription get",
    ]))]
    Get,
    /// Subscribe to a Hub plan, paid from the balance; spends money: needs --yes, and --replace
    /// while a paid plan is active
    ///
    /// Hub lets one account hold the same plan twice, so subscribing while a paid plan is active
    /// charges again. That is refused unless --replace is given, which cancels the active paid
    /// plans first. A new subscription appears in get only once its block is confirmed, a few
    /// minutes later; a subscribe from this profile in the last 10 minutes is refused the same way,
    /// even with --replace unless get lists a paid plan that subscribe did not cancel, but one
    /// made elsewhere in that window cannot be seen. The subscription is submitted, not yet active.
    #[command(after_help = examples(&[
        "hippius hub subscription subscribe --plan Pro --yes",
        "hippius hub subscription subscribe --plan Team --replace --yes",
    ]))]
    Subscribe(HubSubscribe),
    /// Cancel a Hub subscription by its id; needs --yes
    ///
    /// The namespace stays available for a 30-day grace period, and subscribing again within it
    /// keeps everything. When it ends, the namespace and everything in it are deleted for good
    /// (docs.hippius.com/use/console/hub).
    #[command(after_help = examples(&[
        "hippius hub subscription cancel 11 --yes",
    ]))]
    Cancel {
        /// The subscription_id from hippius hub subscription get
        #[arg(value_parser = number(SUBSCRIPTION_ID))]
        subscription_id: u64,
    },
}

#[derive(Debug, Args)]
pub(crate) struct HubSubscribe {
    /// The plan: its numeric id, or its name from hippius hub plans in any case
    #[arg(long)]
    pub(crate) plan: String,
    /// Cancel every active paid Hub plan first, so the new one is not charged on top
    #[arg(long)]
    pub(crate) replace: bool,
    // No `--pay-from`: Hub plans are paid from the balance only, and a flag whose one other
    // value is always refused would teach a caller to try it.
}

#[derive(Debug, Subcommand)]
pub(crate) enum HubNamespace {
    /// Whether a namespace name is free
    #[command(after_help = examples(&[
        "hippius hub namespace availability my-team",
    ]))]
    Availability {
        /// The namespace: 1 to 63 lowercase letters, digits, and dashes
        #[arg(value_parser = Namespace::parse)]
        namespace: Namespace,
    },
    // A new namespace is public by default in the docs (https://docs.hippius.com/registry/push).
    /// Create the registry namespace; needs --yes
    ///
    /// Creates the namespace and omits any legacy robot secret from stdout by default; issue
    /// scoped Hub CI keys with hippius hub keys create --secret-file <path>. Pass --secret-file or
    /// --reveal only if a legacy one-time robot secret must be saved or printed.
    ///
    /// Wallet-only accounts without a payment first activate with a deposit via x402 USDC, Gamma,
    /// TAO, hAlpha, or card (hippius billing top-up); OAuth accounts include private Hub storage in
    /// the free allowance, while public Hub repositories and public visibility require passing the
    /// public exposure gate (public_exposure_locked; check hippius billing free-tier).
    ///
    /// A new namespace is public: anyone can pull from it. To keep it private, run hippius hub
    /// namespace update --visibility private --yes before the first push.
    #[command(after_help = examples(&[
        "hippius hub namespace create my-team --yes",
        "hippius hub namespace create my-team --secret-file robot.secret --yes",
    ]))]
    Create {
        /// The namespace: 1 to 63 lowercase letters, digits, and dashes
        #[arg(value_parser = Namespace::parse)]
        namespace: Namespace,
        #[command(flatten)]
        secret: OneTimeSecret,
    },
    /// The namespace's provisioning status
    #[command(after_help = examples(&[
        "hippius hub namespace status",
    ]))]
    Status,
    /// The active namespace; never shows a robot secret
    #[command(after_help = examples(&[
        "hippius hub namespace get",
    ]))]
    Get,
    /// Make the namespace public or private; needs --yes, and --public to make it public
    ///
    /// A public namespace lets anyone pull its images and models without logging in, and
    /// changes its storage allowance; a private one lets only logins with access pull.
    #[command(after_help = examples(&[
        "hippius hub namespace update --visibility public --public --yes",
        "hippius hub namespace update --visibility private --yes",
    ]))]
    Update {
        /// Who can pull: public is anyone, without logging in; private is logins with access
        #[arg(long)]
        visibility: Visibility,
        /// Allow the namespace to become public; required with --visibility public
        #[arg(long)]
        public: bool,
    },
    /// Read the docker robot login, or issue its new secret; retired by the API
    ///
    /// The API retired the robot logins: both commands now fail with validation and a hint
    /// to run hippius hub keys create, whose Hub access key logs in to the registry in their
    /// place.
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius hub namespace robot get",
        "hippius hub namespace robot rotate --reveal --yes",
    ]))]
    Robot(HubRobot),
}

/// Who can pull from the namespace (`PATCH /api/registry/me/publicity/ {public}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Visibility {
    /// Anyone, without logging in
    Public,
    /// Only logins with access to the namespace
    Private,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HubRobot {
    /// The docker robot login and the docker login command for it; never shows a robot secret
    ///
    /// hippius prints the command and never runs it. The secret is shown only when it is issued:
    /// hippius hub namespace robot rotate --reveal --yes issues a new one and revokes the old.
    /// The API retired the robot logins, so the read fails with validation, and its hint names
    /// hippius hub keys create, which issues a Hub access key in their place.
    #[command(after_help = examples(&["hippius hub namespace robot get"]))]
    Get,
    /// Replace the docker robot secret; needs --yes, and --reveal or --secret-file
    ///
    /// The new secret is shown once, so --reveal, which prints it on stdout, or --secret-file,
    /// which writes it only to a new private file, is required before anything is sent. Every
    /// docker login that uses the old secret stops working. hippius prints the docker login command
    /// and never runs it. The API retired the robot logins, so the rotate fails with
    /// validation, and its hint names hippius hub keys create, which issues a Hub access key in
    /// their place.
    #[command(after_help = examples(&[
        "hippius hub namespace robot rotate --reveal --yes",
        "hippius hub namespace robot rotate --secret-file robot-new.secret --yes",
    ]))]
    Rotate {
        #[command(flatten)]
        secret: OneTimeSecret,
    },
}
