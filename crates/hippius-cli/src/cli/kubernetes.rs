//! The grammar of `hippius compute kubernetes`.
//!
//! Creating a cluster generates an Ed25519 signing key pair and an X25519 box key pair locally
//! and writes the private key file to `--output-file`; opening a kubeconfig, re-issuing a
//! kubeconfig, scaling a pool up, and replacing a node read that key file through
//! `--cluster-key-file`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use hippius::routes::kubernetes::CP_SIZES;

use crate::cli::addresses::ip_or_cidr;
use crate::cli::values::{Charset, Dash, catalog, is_word, word};
use crate::cli::{ClusterTarget, examples, flavor, new_file, number, region};

const OPERATION_ID: &str =
    "an operation id is a whole number, from `hippius compute kubernetes operations list`";
const POOL_ID: &str =
    "a pool id is a whole number, from `hippius compute kubernetes node-pools list`";

#[derive(Debug, Subcommand)]
pub(crate) enum Kubernetes {
    /// The supported Kubernetes (RKE2) versions and the server's default version
    #[command(after_help = examples(&["hippius compute kubernetes versions"]))]
    Versions,
    /// The account's clusters: create, read, and delete them, follow their journal, and open or
    /// rotate their kubeconfig
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute kubernetes clusters list",
        "hippius compute kubernetes clusters get 7",
        "hippius compute kubernetes clusters create --name prod --region FR --api-source-cidr \
         203.0.113.7/32 --output-file hippius-cluster-new.key --yes",
    ]))]
    Clusters(Clusters),
    /// A cluster's etcd snapshots in the account's S3
    // One command until the backup writes are added (tenet 2's short-lived exception).
    #[command(subcommand)]
    #[command(after_help = examples(&["hippius compute kubernetes backups list 7 --reveal"]))]
    Backups(KubernetesBackups),
    /// A cluster's node pools: list them, create an empty one for workers, and scale one
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute kubernetes node-pools list 7",
        "hippius compute kubernetes node-pools create 7 --name workers --flavor medium",
        "hippius compute kubernetes node-pools scale 7 3 --count 2 --cluster-key-file \
         hippius-cluster-prod.key --yes",
    ]))]
    NodePools(NodePools),
    /// A cluster's node operations: list them, and cancel or resume one
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute kubernetes operations list 7",
        "hippius compute kubernetes operations cancel 7 12 --yes",
    ]))]
    Operations(Operations),
    /// Remove a worker node from a cluster, or replace it with a new one
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute kubernetes nodes delete 7 work-3a5bf1ed --yes",
        "hippius compute kubernetes nodes replace 7 work-3a5bf1ed --cluster-key-file \
         hippius-cluster-prod.key --yes",
    ]))]
    Nodes(Nodes),
}

#[derive(Debug, Subcommand)]
pub(crate) enum KubernetesBackups {
    /// A cluster's etcd snapshots in the account's S3, with their signed manifests, sealed
    /// keys, and download links; needs --reveal
    ///
    /// Each download link fetches its snapshot without a token for a few minutes, so the answer
    /// is printed only with --reveal, on stdout. Opening a snapshot takes the cluster key file,
    /// in the console.
    #[command(after_help = examples(&["hippius compute kubernetes backups list 7 --reveal"]))]
    List {
        #[command(flatten)]
        cluster: ClusterTarget,
        /// Print the download links and sealed keys; required: without it nothing is sent
        #[arg(long)]
        reveal: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum Clusters {
    /// Every cluster in the account, each with its status, endpoints, and master nodes
    #[command(after_help = examples(&["hippius compute kubernetes clusters list"]))]
    List,
    /// One cluster
    #[command(after_help = examples(&["hippius compute kubernetes clusters get 7"]))]
    Get(ClusterTarget),
    /// Create a three-master confidential Kubernetes cluster and write its new cluster key file;
    /// spends money: needs --yes
    ///
    /// Three confidential masters running RKE2 are provisioned in --region with one public IPv4
    /// each, billed to the balance, with TCP port 6443 opened only to --api-source-cidr. hippius
    /// generates an Ed25519 signing key pair and an X25519 box key pair on this machine, writes
    /// the private key file exclusively to --output-file with mode 0600, and sends only the two
    /// public keys to the server; an existing file is never overwritten. Without --k8s-version the
    /// field is omitted so the server picks its default version (see hippius compute kubernetes
    /// versions); without --cp-size the server picks s (medium); without --mode it picks compact.
    #[command(after_help = examples(&[
        "hippius compute kubernetes clusters create --name prod --region FR --api-source-cidr \
         203.0.113.7/32 --output-file hippius-cluster-new.key --yes",
        "hippius compute kubernetes clusters create --name big --region DE --mode standard \
         --cp-size xl --k8s-version v1.36.7+rke2r1 --api-source-cidr 203.0.113.0/24 \
         --output-file hippius-cluster-big.key --yes",
    ]))]
    Create(ClusterCreate),
    /// Delete a cluster: every VM in it stops and is decommissioned, with the workloads and the
    /// data on it; needs --yes
    ///
    /// This cannot be undone. Before the question, hippius reads the cluster, whose name the
    /// question gives; --dry-run reads nothing and lists the read in requests. The command returns
    /// once the teardown has started. The cluster is closed only after every VM is decommissioned;
    /// hippius compute kubernetes clusters get shows its status. If the cluster was created with
    /// backups on, the server keeps each of its backup buckets that holds etcd snapshots or Velero
    /// backups, billed until it is deleted: their names start with hippius-k8s-<cluster_id>- and
    /// end in
    /// -etcd or -velero; empty each with an S3 client and delete it with hippius s3 buckets delete.
    /// The question names them, and so does a note in text mode when the command is done.
    #[command(after_help = examples(&["hippius compute kubernetes clusters delete 7 --yes"]))]
    Delete(ClusterTarget),
    /// The cluster's journal: what each node reported, and when
    #[command(after_help = examples(&["hippius compute kubernetes clusters events 7"]))]
    Events(ClusterTarget),
    /// The cluster launches the platform refused in the last 7 days
    ///
    /// A refused launch leaves no cluster, only an entry here.
    #[command(after_help = examples(&["hippius compute kubernetes clusters refusals"]))]
    Refusals,
    /// Write a cluster's kubeconfig to a new file, opened with the cluster key file; needs
    /// --cluster-key-file
    ///
    /// hippius reads the cluster and its sealed secrets, checks that the key file is the one the
    /// cluster was created with, selects the newest kubeconfig drop (including one rotated by
    /// hippius compute kubernetes clusters reissue-kubeconfig), verifies that the cluster signed
    /// it, and only then opens it, all on this machine: neither the key nor the kubeconfig is sent
    /// anywhere. The kubeconfig goes only to the file --output-file names, created with mode 0600;
    /// an existing file is never overwritten. stdout is a JSON document that names the file. Only
    /// the account owner can read a cluster's secrets.
    #[command(after_help = examples(&[
        "hippius compute kubernetes clusters kubeconfig 7 --cluster-key-file \
         hippius-cluster-prod.key --output-file prod.kubeconfig",
    ]))]
    Kubeconfig(ClusterKubeconfig),
    /// Queue a signed kubeconfig re-issuance on the cluster's masters; needs --yes and
    /// --cluster-key-file
    ///
    /// hippius reads the cluster, checks that --cluster-key-file is the key the cluster was
    /// created with, signs a reissue_kubeconfig operation on this machine after confirmation, and
    /// posts it to the cluster. Once the queued operation reaches done in hippius compute
    /// kubernetes operations list, hippius compute kubernetes clusters kubeconfig opens the newly
    /// sealed kubeconfig drop.
    #[command(after_help = examples(&[
        "hippius compute kubernetes clusters reissue-kubeconfig 7 --cluster-key-file \
         hippius-cluster-prod.key --yes",
    ]))]
    ReissueKubeconfig(ClusterReissueKubeconfig),
}

/// The cluster modes known when this `hippius` was built.
const CLUSTER_MODES: &[&str] = &["compact", "standard"];

#[derive(Debug, Args)]
pub(crate) struct ClusterCreate {
    /// The cluster's name: 1 to 40 lowercase letters, digits, and -, starting and ending with a
    /// letter or digit
    #[arg(long, value_parser = cluster_name)]
    pub(crate) name: String,
    /// The region: a two-letter country code from hippius compute regions, such as FR
    #[arg(long, value_name = "CC", value_parser = region)]
    pub(crate) region: String,
    /// An IP address or CIDR network allowed to reach TCP port 6443 on the masters' public IPv4
    /// addresses; repeat for more, up to 20
    #[arg(
        long = "api-source-cidr",
        value_name = "CIDR",
        required = true,
        value_parser = ip_or_cidr
    )]
    pub(crate) api_source_cidrs: Vec<String>,
    /// The file to create for the new cluster key (mode 0600); it must not exist yet
    #[arg(long, value_name = "PATH", value_parser = new_cluster_key_file)]
    pub(crate) output_file: PathBuf,
    /// The cluster mode: compact (schedulable masters) or standard (tainted masters for dedicated
    /// worker pools)
    ///
    /// Without it the server picks compact. The server owns the list: these are its codes when
    /// this hippius was built, and any other code is sent as given for the server to judge.
    #[arg(long, value_parser = catalog("a cluster mode", CLUSTER_MODES))]
    pub(crate) mode: Option<String>,
    /// The control-plane master size: s (medium), m (large), l (xlarge), xl (2xlarge), or 2xl
    /// (4xlarge)
    ///
    /// Without it the server picks s (medium). The server owns the list: these are its codes when
    /// this hippius was built, and any other code is sent as given for the server to judge.
    #[arg(
        long = "cp-size",
        value_name = "SIZE",
        value_parser = catalog("a control-plane size", &CP_SIZES)
    )]
    pub(crate) cp_size: Option<String>,
    /// The Kubernetes (RKE2) version from hippius compute kubernetes versions, such as
    /// v1.36.7+rke2r1
    ///
    /// Without it the field is omitted so the server picks its default version.
    #[arg(long = "k8s-version", value_name = "VERSION", value_parser = k8s_version)]
    pub(crate) k8s_version: Option<String>,
    /// Enable or disable automatic encrypted etcd and Velero S3 backups
    ///
    /// Without it the server enables automatic backups by default.
    #[arg(long, value_name = "BOOL")]
    pub(crate) backups: Option<bool>,
}

/// A cluster `--name`: 1 to 40 of `a-z`, `0-9`, and `-`, starting and ending with a letter or
/// digit, matching the server's `^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`.
fn cluster_name(text: &str) -> Result<String, String> {
    if is_word(text, 1..=40, Charset::LowerDash, Dash::Refused) && !text.ends_with('-') {
        Ok(text.to_owned())
    } else {
        Err(
            "a cluster name is 1 to 40 of `a-z`, `0-9`, and `-`, starting and ending with a \
             letter or digit"
                .to_owned(),
        )
    }
}

/// A `--k8s-version`, such as `v1.36.7+rke2r1`: 1 to 64 ASCII letters, digits, `.`, `+`, and `-`,
/// not starting with `-`.
fn k8s_version(text: &str) -> Result<String, String> {
    let valid = (1..=64).contains(&text.len())
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    if valid {
        Ok(text.to_owned())
    } else {
        Err(
            "a Kubernetes version is 1 to 64 letters, digits, `.`, `+`, and `-`, not starting \
             with `-`, from `hippius compute kubernetes versions`"
                .to_owned(),
        )
    }
}

/// The file a newly generated cluster key goes to ([`new_file`]).
fn new_cluster_key_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the cluster key file")
}

#[derive(Debug, Args)]
pub(crate) struct ClusterReissueKubeconfig {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    #[command(flatten)]
    pub(crate) key: ClusterKeyFile,
}

/// `--cluster-key-file`, which the kubeconfig and a node replacement need and read the same
/// way, so its help is written once.
#[derive(Debug, Args)]
pub(crate) struct ClusterKeyFile {
    /// The key file the console saved when it created the cluster, hippius-cluster-<name>.key;
    /// it must be a regular file only its owner can read (chmod 600)
    ///
    /// It is read only as a regular file of the current user, never through a symlink, with
    /// no bits for the group or others; there is no stdin form.
    #[arg(
        id = "cluster_key_file",
        long = "cluster-key-file",
        value_name = "PATH"
    )]
    pub(crate) path: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ClusterKubeconfig {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    #[command(flatten)]
    pub(crate) key: ClusterKeyFile,
    /// The file to create for the kubeconfig; it must not exist yet
    #[arg(long, value_name = "PATH", value_parser = new_kubeconfig_file)]
    pub(crate) output_file: PathBuf,
}

/// The file a kubeconfig goes to ([`new_file`]).
fn new_kubeconfig_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the kubeconfig")
}

#[derive(Debug, Subcommand)]
pub(crate) enum NodePools {
    /// The cluster's node pools, the masters' control-plane pool included, each with its nodes
    #[command(after_help = examples(&["hippius compute kubernetes node-pools list 7"]))]
    List(ClusterTarget),
    /// Create an empty worker node pool
    ///
    /// The pool has no node, and costs nothing, until hippius compute kubernetes node-pools scale
    /// adds nodes to it.
    #[command(after_help = examples(&[
        "hippius compute kubernetes node-pools create 7 --name workers --flavor medium",
        "hippius compute kubernetes node-pools create 7 --name gpu --flavor large --label tier=gpu \
         --taint gpu=true:NoSchedule",
    ]))]
    Create(NodePoolCreate),
    /// Scale a worker node pool to --count nodes; needs --yes, and --cluster-key-file to add
    /// nodes, which spends money
    ///
    /// Before the question, hippius reads the cluster, its pools, and its operations, so the
    /// question names the pool and how many nodes it gains or loses; the count includes adds
    /// still queued and leaves out nodes being removed. --dry-run reads nothing and lists the
    /// reads in requests. A pool that is not a worker pool, such as the masters' control-plane
    /// pool, is refused as usage before the question, whether it would grow or shrink. Each
    /// node added is a new VM of the pool's flavor, billed to the
    /// balance, and each is signed on this machine with the cluster key file: the masters
    /// refuse a node the key did not sign. After the answer, hippius reads the pools and operations
    /// again, and refuses as conflict, sending nothing, when the pool is no longer the size the
    /// question named, or, when nodes are added, when its signing params changed; a change
    /// after that read and before the request is not seen. Scaling down signs nothing and
    /// needs no key file:
    /// adds still queued are cancelled first, then the newest nodes are drained and their VMs
    /// decommissioned, and a node with local data blocks until its loss is accepted in the
    /// console.
    #[command(after_help = examples(&[
        "hippius compute kubernetes node-pools scale 7 3 --count 2 --cluster-key-file \
         hippius-cluster-prod.key --yes",
        "hippius compute kubernetes node-pools scale 7 3 --count 0 --yes",
    ]))]
    Scale(NodePoolScale),
}

#[derive(Debug, Args)]
pub(crate) struct NodePoolScale {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    /// The node pool id from hippius compute kubernetes node-pools list
    #[arg(value_parser = number(POOL_ID))]
    pub(crate) pool_id: u64,
    /// The number of nodes the pool should have, 0 to 1000
    #[arg(long, value_name = "N", value_parser = pool_size)]
    pub(crate) count: u64,
    /// The key file the console saved when it created the cluster, hippius-cluster-<name>.key;
    /// needed to add nodes, and read before anything is sent when given
    ///
    /// It is read only as a regular file of the current user, never through a symlink, with
    /// no bits for the group or others; there is no stdin form.
    #[arg(long, value_name = "PATH")]
    pub(crate) cluster_key_file: Option<PathBuf>,
}

/// The most nodes `--count` asks for: arbitrary, far above the backend's 50 workers per pool
/// today, so the server judges the size, while a mistyped count cannot make hippius sign thousands
/// of operations before the server refuses them.
const MAX_POOL_SIZE: u64 = 1000;

/// A `--count`: a whole number from 0 to [`MAX_POOL_SIZE`].
fn pool_size(text: &str) -> Result<u64, String> {
    crate::units::whole_number(text)
        .filter(|count| *count <= MAX_POOL_SIZE)
        .ok_or_else(|| format!("a pool size is a whole number from 0 to {MAX_POOL_SIZE}"))
}

#[derive(Debug, Args)]
pub(crate) struct NodePoolCreate {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    /// The pool's name: lowercase letters, digits, and -, at most 20 characters, not starting
    /// with -
    #[arg(long, value_parser = pool_name)]
    pub(crate) name: String,
    /// The flavor of the pool's nodes, a code from hippius compute flavors
    #[arg(long, value_parser = flavor)]
    pub(crate) flavor: String,
    /// A Kubernetes label for the pool's nodes, as KEY=VALUE; repeat for more
    ///
    /// The value may be empty, as in KEY=.
    #[arg(long = "label", value_name = "KEY=VALUE", value_parser = label)]
    pub(crate) labels: Vec<Label>,
    /// A Kubernetes taint for the pool's nodes, as KEY[=VALUE]:EFFECT, such as
    /// gpu=true:NoSchedule; repeat for more
    #[arg(long = "taint", value_name = "TAINT", value_parser = taint)]
    pub(crate) taints: Vec<String>,
}

/// A node pool `--name`: 1 to 20 of `a-z`, `0-9`, and `-`, as its help says, not starting
/// with `-`, which a command line reads as a flag.
fn pool_name(text: &str) -> Result<String, String> {
    word(
        text,
        1..=20,
        Charset::LowerDash,
        Dash::Refused,
        "a node pool name is 1 to 20 of `a-z`, `0-9`, and `-`, and does not start with `-`",
    )
}

/// The effects a Kubernetes taint takes.
const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];

/// A `--taint`: `KEY[=VALUE]:EFFECT`, a key before any `=` and an effect after the `:` that
/// Kubernetes knows. Neither a key nor a value may hold `:` in Kubernetes, so `a:b:NoSchedule`
/// is refused here; the server judges the rest of the key and value against the Kubernetes
/// rules.
fn taint(text: &str) -> Result<String, String> {
    let valid = text.rsplit_once(':').is_some_and(|(pair, effect)| {
        let key = pair.split_once('=').map_or(pair, |(key, _)| key);
        !key.is_empty() && !pair.contains(':') && TAINT_EFFECTS.contains(&effect)
    });
    if valid {
        Ok(text.to_owned())
    } else {
        Err(
            "a taint is `KEY[=VALUE]:EFFECT`, with an effect of `NoSchedule`, \
             `PreferNoSchedule`, or `NoExecute`, such as `gpu=true:NoSchedule`"
                .to_owned(),
        )
    }
}

/// One `--label KEY=VALUE`.
#[derive(Debug, Clone)]
pub(crate) struct Label {
    pub(crate) key: String,
    pub(crate) value: String,
}

/// A `--label`: the key before the first `=`, which must not be empty, and the rest as the
/// value. The server judges the key and value against the Kubernetes rules.
fn label(text: &str) -> Result<Label, String> {
    match text.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok(Label {
            key: key.to_owned(),
            value: value.to_owned(),
        }),
        _ => Err("a label is `KEY=VALUE`, with a key before the `=`".to_owned()),
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Operations {
    /// The cluster's node operations, each with its kind, state, and step
    #[command(after_help = examples(&["hippius compute kubernetes operations list 7"]))]
    List(ClusterTarget),
    /// Cancel a queued, running, or blocked operation; needs --yes
    ///
    /// Before the question, hippius reads the cluster's operations, so the question names the
    /// operation's state and kind and what cancelling it leaves undone; --dry-run reads nothing
    /// and lists the read in requests. An operation that is done, failed, or cancelled has
    /// nothing left to cancel, so hippius refuses it as conflict (exit 1) and sends nothing after
    /// the read.
    #[command(after_help = examples(&["hippius compute kubernetes operations cancel 7 12 --yes"]))]
    Cancel(OperationTarget),
    /// Resume a blocked or queued operation; spends money when it launches a VM: needs --yes
    ///
    /// Before the question, hippius reads the cluster's operations, so the question names the
    /// operation's state and kind and what going on with it does, such as launching a VM billed
    /// to the balance; --dry-run reads nothing and lists the read in requests. A drain that
    /// stopped on a disruption budget or an unmanaged pod tries again. An operation in any
    /// state but blocked or queued, or with none, cannot be resumed, and one blocked because
    /// data on the node would be lost needs the signed acceptance only the console makes; hippius
    /// refuses both as conflict (exit 1) and sends nothing after the read.
    #[command(after_help = examples(&["hippius compute kubernetes operations resume 7 12 --yes"]))]
    Resume(OperationTarget),
}

#[derive(Debug, Args)]
pub(crate) struct OperationTarget {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    /// The operation id from hippius compute kubernetes operations list
    #[arg(value_parser = number(OPERATION_ID))]
    pub(crate) operation_id: u64,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Nodes {
    /// Remove a worker node from the cluster: its pods are drained to other nodes, then its VM
    /// is decommissioned; needs --yes
    ///
    /// The command returns the remove operation, which runs on the masters; hippius compute
    /// kubernetes operations list follows it. If data on the node would be lost, the operation
    /// blocks until that loss is accepted in the console.
    #[command(after_help = examples(&[
        "hippius compute kubernetes nodes delete 7 work-3a5bf1ed --yes",
    ]))]
    Delete {
        #[command(flatten)]
        cluster: ClusterTarget,
        /// The node's name from hippius compute kubernetes node-pools list
        #[arg(value_parser = node_name)]
        node_name: String,
    },
    /// Replace a worker node with a new one of its node pool; spends money: needs --yes and
    /// --cluster-key-file
    ///
    /// A new VM of the pool's flavor, billed to the balance, joins first; once it is ready,
    /// the old node is drained and its VM decommissioned, and both are billed while they
    /// overlap. The new node is signed on this machine with the cluster key file. Before the
    /// question, hippius reads the cluster, its pools, and its operations, so the question names
    /// the pool; --dry-run reads nothing and lists the reads in requests. A node that an
    /// operation in flight already removes or replaces is refused, before the question and
    /// again before signing; an operation that starts after that read is not seen. The command
    /// returns the add operation; hippius compute kubernetes operations list follows it.
    #[command(after_help = examples(&[
        "hippius compute kubernetes nodes replace 7 work-3a5bf1ed --cluster-key-file \
         hippius-cluster-prod.key --yes",
    ]))]
    Replace(NodeReplace),
}

#[derive(Debug, Args)]
pub(crate) struct NodeReplace {
    #[command(flatten)]
    pub(crate) cluster: ClusterTarget,
    /// The node's name from hippius compute kubernetes node-pools list
    #[arg(value_parser = node_name)]
    pub(crate) node_name: String,
    #[command(flatten)]
    pub(crate) key: ClusterKeyFile,
}

/// A node name: it goes into the URL path, so only the characters a name has are accepted.
/// The console names a worker `work-` and hex (`work-3a5bf1ed`); swagger types the name
/// as a string. The rule of a VM id, 1 to 64 letters, digits, `-`, and `_`, takes them, and
/// no `/`, `?`, or dot segment can change the route.
fn node_name(value: &str) -> Result<String, String> {
    word(
        value,
        1..=64,
        Charset::Slug,
        Dash::Taken,
        "a node name is 1 to 64 letters, digits, `-`, and `_`, from \
         `hippius compute kubernetes node-pools list`",
    )
}
