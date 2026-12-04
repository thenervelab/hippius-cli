//! App image manifest v1, pinned/indexed [`TrustedManifests`], signed release index v1 and
//! index heads (v1 and v1.1 with RFC 9162 Merkle roots), and the built-in distro kernel table.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64ct::{Base64, Encoding as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::encode::hex;

use super::amd::{Product, TcbJson};
use super::grammar::{GRAMMAR_V, TRANSFORM_V, is_hex64};

/// `schema` of an app image manifest v1.
pub const MANIFEST_SCHEMA_V1: &str = "hippius.app-image-manifest.v1";
/// Largest accepted manifest document (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// OVMF firmware image hashes and download URL in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ovmf {
    /// Public download URL.
    pub url: String,
    /// 64 lowercase hex SHA-256 of the firmware image.
    pub sha256: String,
    /// 96 lowercase hex SHA-384 of the firmware image.
    pub sha384: String,
}

/// Guest kernel image hash and download URL in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    /// Public download URL.
    pub url: String,
    /// 64 lowercase hex SHA-256 of `vmlinuz`.
    pub sha256: String,
}

/// Guest initrd hashes and download URL in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Initrd {
    /// Public download URL.
    pub url: String,
    /// 64 lowercase hex SHA-256 of the combined initrd.
    pub sha256: String,
    /// 64 lowercase hex SHA-256 of the base initrd.
    pub base_initrd_sha256: String,
    /// 64 lowercase hex SHA-256 of the release CPIO overlay.
    pub release_cpio_sha256: String,
}

/// Guest `dm-verity` rootfs hashes and URLs in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rootfs {
    /// Rootfs image URL.
    pub img_url: String,
    /// 64 lowercase hex SHA-256 of the rootfs image.
    pub img_sha256: String,
    /// Verity hash tree URL.
    pub verity_url: String,
    /// 64 lowercase hex SHA-256 of the verity hash tree.
    pub verity_sha256: String,
    /// 64 lowercase hex `dm-verity.root` root hash.
    pub verity_root: String,
}

/// Display-only kernel metadata recorded in a manifest (never used for floor decisions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelMeta {
    /// Kernel version string.
    pub version: String,
    /// Kernel config SHA-256.
    pub config_sha256: String,
}

/// Measured runner metadata in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runner {
    /// Runner version string (e.g. `"hippius-app-runner/0.1.0"`).
    pub version: String,
    /// Compose grammar version supported by the runner.
    pub compose_grammar: u64,
    /// Override transform version applied by the runner.
    pub transform: u64,
    /// Git commit SHA of the runner source.
    pub source_commit: String,
}

/// Container engine component versions in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    /// Docker daemon version.
    pub docker: String,
    /// containerd version.
    pub containerd: String,
    /// Docker Compose CLI plugin version.
    pub compose: String,
}

/// Optional per-product minimum TCB floors declared by a manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinTcb {
    /// Optional Milan minimum TCB.
    #[serde(rename = "Milan", default, skip_serializing_if = "Option::is_none")]
    pub milan: Option<TcbJson>,
    /// Optional Genoa minimum TCB.
    #[serde(rename = "Genoa", default, skip_serializing_if = "Option::is_none")]
    pub genoa: Option<TcbJson>,
    /// Optional Turin minimum TCB.
    #[serde(rename = "Turin", default, skip_serializing_if = "Option::is_none")]
    pub turin: Option<TcbJson>,
}

impl MinTcb {
    /// Returns the manifest's minimum TCB entry for `product`, if set.
    pub fn for_product(&self, product: Product) -> Option<&TcbJson> {
        match product {
            Product::Milan => self.milan.as_ref(),
            Product::Genoa => self.genoa.as_ref(),
            Product::Turin => self.turin.as_ref(),
        }
    }
}

/// App image manifest v1 (`hippius.app-image-manifest.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Schema identifier (`"hippius.app-image-manifest.v1"`).
    pub schema: String,
    /// Image family name.
    pub image: String,
    /// Bake identifier.
    pub bake_id: String,
    /// Monotonic guest release number.
    pub guest_release: u64,
    /// Distro identifier (e.g. `"ubuntu-24.04"`).
    pub distro: String,
    /// OVMF firmware metadata.
    pub ovmf: Ovmf,
    /// Kernel metadata.
    pub kernel: Kernel,
    /// Initrd metadata.
    pub initrd: Initrd,
    /// `dm-verity` rootfs metadata.
    pub rootfs: Rootfs,
    /// Measured cmdline template version.
    pub cmdline_template_v: u32,
    /// SEV-SNP `GUEST_FEATURES` value.
    pub guest_features: u64,
    /// Guest policy in `0x`-prefixed hex (e.g. `"0x30000"`).
    pub policy: String,
    /// Expected report `VMPL`.
    pub vmpl: u32,
    /// Per-product minimum TCB floors.
    pub min_tcb: MinTcb,
    /// Display-only kernel metadata.
    pub kernel_meta: KernelMeta,
    /// Runner version and grammar/transform versions.
    pub runner: Runner,
    /// Container engine versions.
    pub engine: Engine,
    /// Publication timestamp string.
    pub published_at: String,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decodes 64 lowercase ASCII hex digits into 32 bytes.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    if !is_hex64(s) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; 32];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

/// A parsed, validated manifest together with its exact-byte SHA-256 identity and parsed policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedManifest {
    /// Lowercase hex SHA-256 of the exact manifest JSON bytes.
    pub sha256: String,
    /// Parsed manifest structure.
    pub manifest: Manifest,
    /// Parsed guest policy (`0x`-hex).
    pub policy: u64,
}

impl TrustedManifest {
    /// Parses and validates manifest v1 JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` exceeds 64 KiB, fails JSON deserialization, has an unsupported
    /// schema or runner grammar/transform version, or carries malformed hashes, policy, or TCBs.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(format!(
                "manifest is {} bytes > {MAX_MANIFEST_BYTES}",
                bytes.len()
            ));
        }
        let sha256 = hex(&Sha256::digest(bytes));
        let manifest: Manifest =
            serde_json::from_slice(bytes).map_err(|e| format!("manifest {sha256}: {e}"))?;
        let bad = |what: &str| Err(format!("manifest {sha256}: {what}"));
        if manifest.schema != MANIFEST_SCHEMA_V1 {
            return bad("schema is not hippius.app-image-manifest.v1");
        }
        if manifest.runner.compose_grammar != GRAMMAR_V || manifest.runner.transform != TRANSFORM_V
        {
            return bad(&format!(
                "runner speaks compose grammar {} / transform {}; this verifier knows grammar {GRAMMAR_V} / transform {TRANSFORM_V}",
                manifest.runner.compose_grammar, manifest.runner.transform
            ));
        }
        for (what, v, len) in [
            ("ovmf.sha256", &manifest.ovmf.sha256, 64),
            ("ovmf.sha384", &manifest.ovmf.sha384, 96),
            ("kernel.sha256", &manifest.kernel.sha256, 64),
            ("initrd.sha256", &manifest.initrd.sha256, 64),
            ("rootfs.verity_root", &manifest.rootfs.verity_root, 64),
        ] {
            if !is_hex(v, len) {
                return bad(&format!("{what} is not {len} lowercase hex"));
            }
        }
        let policy = manifest
            .policy
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .ok_or_else(|| format!("manifest {sha256}: policy is not 0x-hex"))?;
        for (p, t) in [
            (Product::Milan, &manifest.min_tcb.milan),
            (Product::Genoa, &manifest.min_tcb.genoa),
            (Product::Turin, &manifest.min_tcb.turin),
        ] {
            if let Some(t) = t
                && t.fmc.is_some() != (p == Product::Turin)
            {
                return bad(&format!("min_tcb.{}: fmc is Turin-only", p.label()));
            }
        }
        Ok(Self {
            sha256,
            manifest,
            policy,
        })
    }
}

/// How the verifier's trusted manifest set was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustMode {
    /// Only manifests explicitly pinned by SHA-256.
    Pinned,
    /// Manifests listed in a verified signed release index (`--trust-index`).
    Index,
}

/// How the manifest matched to an evidence/quote report was located.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FoundBy {
    /// Matched the evidence's `manifest_sha256` hint.
    Hint,
    /// Located by launch measurement recomputation across candidates for `dm-verity.root`.
    Measurement,
}

/// Returns `true` when a `manifest_sha256` hint is unset (empty or all `'0'`).
pub fn is_unset_hint(hint: &str) -> bool {
    hint.bytes().all(|b| b == b'0')
}

/// Validated set of manifests trusted for verification.
#[derive(Clone, Debug)]
pub struct TrustedManifests {
    mode: TrustMode,
    by_sha: BTreeMap<String, TrustedManifest>,
    withdrawn: BTreeMap<String, Option<String>>,
    withdrawn_head_seq: u64,
    not_searched: usize,
}

impl TrustedManifests {
    /// Builds a pinned manifest set keeping exactly the manifests in `available` whose SHA-256 is
    /// listed in `pins`.
    ///
    /// # Errors
    ///
    /// Returns an error if `pins` is empty, any pin is missing from `available`, or any selected
    /// manifest fails [`TrustedManifest::parse`].
    pub fn pinned(pins: &[String], available: &[Vec<u8>]) -> Result<Self, String> {
        if pins.is_empty() {
            return Err(
                "no manifest pinned: pass --manifest <sha256|file> or --pin-file".to_owned(),
            );
        }
        Self::select(TrustMode::Pinned, pins, available)
    }

    /// Builds an index-trusted manifest set requiring every manifest in `index.manifests` to be
    /// present in `available`.
    ///
    /// # Errors
    ///
    /// Returns an error if any indexed manifest is missing or fails [`TrustedManifest::parse`].
    pub fn from_index(index: &VerifiedIndex, available: &[Vec<u8>]) -> Result<Self, String> {
        Self::select(TrustMode::Index, &index.manifests, available)
    }

    /// Builds an index-trusted manifest set from lazily fetched `available` manifests that appear
    /// in `index.manifests`.
    ///
    /// # Errors
    ///
    /// Returns an error if any indexed manifest in `available` fails [`TrustedManifest::parse`].
    pub fn from_index_available(
        index: &VerifiedIndex,
        available: &[Vec<u8>],
    ) -> Result<Self, String> {
        let given: Vec<String> = available
            .iter()
            .map(|b| hex(&Sha256::digest(b)))
            .filter(|sha| index.manifests.contains(sha))
            .collect();
        Self::select(TrustMode::Index, &given, available)
    }

    fn select(mode: TrustMode, pins: &[String], available: &[Vec<u8>]) -> Result<Self, String> {
        let what = match mode {
            TrustMode::Pinned => "pinned",
            TrustMode::Index => "indexed",
        };
        let mut by_sha = BTreeMap::new();
        for bytes in available {
            let sha = hex(&Sha256::digest(bytes));
            if pins.iter().any(|p| p.eq_ignore_ascii_case(&sha)) {
                let m = TrustedManifest::parse(bytes)?;
                by_sha.insert(m.sha256.clone(), m);
            }
        }
        for p in pins {
            if !by_sha.contains_key(&p.to_ascii_lowercase()) {
                return Err(format!(
                    "{what} manifest {p} not found among the manifests given"
                ));
            }
        }
        Ok(Self {
            mode,
            by_sha,
            withdrawn: BTreeMap::new(),
            withdrawn_head_seq: 0,
            not_searched: 0,
        })
    }

    /// Returns how this manifest set was established (`Pinned` or `Index`).
    pub const fn mode(&self) -> TrustMode {
        self.mode
    }

    /// Records the number of indexed manifests omitted by a bounded lazy search.
    #[must_use]
    pub fn with_not_searched(mut self, n: usize) -> Self {
        self.not_searched = n;
        self
    }

    /// Returns the number of indexed manifests omitted by a bounded lazy search.
    pub const fn not_searched(&self) -> usize {
        self.not_searched
    }

    /// Number of trusted manifests in the set.
    pub fn len(&self) -> usize {
        self.by_sha.len()
    }

    /// Returns `true` if no manifests are in the set.
    pub fn is_empty(&self) -> bool {
        self.by_sha.is_empty()
    }

    /// Looks up a trusted manifest by its lowercase hex SHA-256.
    pub fn get(&self, sha: &str) -> Option<&TrustedManifest> {
        self.by_sha.get(sha)
    }

    /// Returns candidate manifests matching `verity_root`, placing `hint` first when it matches.
    pub fn candidates(&self, verity_root: &str, hint: &str) -> Vec<&TrustedManifest> {
        let mut out: Vec<&TrustedManifest> = Vec::new();
        if let Some(m) = self.by_sha.get(hint)
            && m.manifest.rootfs.verity_root == verity_root
        {
            out.push(m);
        }
        out.extend(
            self.by_sha
                .values()
                .filter(|m| m.sha256 != hint && m.manifest.rootfs.verity_root == verity_root),
        );
        out
    }

    /// Records withdrawn manifests (`sha256 -> optional verity_root`) from head `head_seq`.
    #[must_use]
    pub fn with_withdrawn(
        mut self,
        head_seq: u64,
        withdrawn: BTreeMap<String, Option<String>>,
    ) -> Self {
        self.withdrawn_head_seq = head_seq;
        self.withdrawn = withdrawn;
        self
    }

    /// Returns a human-readable withdrawal reason if `hint` or `verity_root` matches a withdrawn
    /// manifest.
    pub fn withdrawn_reason(&self, hint: &str, verity_root: &str) -> Option<String> {
        let sha = if self.withdrawn.contains_key(hint) {
            Some(hint.to_owned())
        } else {
            self.withdrawn
                .iter()
                .find(|(_, root)| root.as_deref() == Some(verity_root))
                .map(|(sha, _)| sha.clone())
        }?;
        Some(format!(
            "manifest {sha} was withdrawn (head seq {}): the release it describes is no longer trusted",
            self.withdrawn_head_seq
        ))
    }

    /// Returns the SHA-256 of every trusted manifest in ascending order.
    pub fn shas(&self) -> Vec<String> {
        self.by_sha.keys().cloned().collect()
    }

    /// Returns the distinct OVMF descriptors referenced by [`Self::candidates`].
    pub fn ovmf_for(&self, verity_root: &str, hint: &str) -> Vec<Ovmf> {
        let mut out: Vec<Ovmf> = Vec::new();
        for m in self.candidates(verity_root, hint) {
            if !out.iter().any(|o| o.sha256 == m.manifest.ovmf.sha256) {
                out.push(m.manifest.ovmf.clone());
            }
        }
        out
    }
}

/// `schema` of a signed release index v1.
pub const INDEX_SCHEMA_V1: &str = "hippius.app-image-index.v1";
/// Domain prefix signed over a manifest's 32-byte SHA-256 in index v1.
pub const SIGNATURE_DOMAIN: &[u8] = b"HIPPIUS_APP_IMAGE_MANIFEST_SIG_V1\0";
/// Maximum byte length of `index.json` (4 MiB).
pub const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum age of `index-head.json` (7 days).
pub const DEFAULT_MAX_AGE_S: u64 = 7 * 24 * 3600;

const NOT_TORSION_FREE: &str = "release key is not torsion-free: it has a small-order component, \
                                so the same secret signs under eight keys with eight ids";

/// Builds `"HIPPIUS_APP_IMAGE_MANIFEST_SIG_V1\0" || manifest_sha256`.
pub fn signed_message(manifest_sha256: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 32);
    m.extend_from_slice(SIGNATURE_DOMAIN);
    m.extend_from_slice(manifest_sha256);
    m
}

/// Computes a release key's identifier: lowercase hex SHA-256 of its 32-byte Ed25519 public key.
pub fn key_id(public_key: &[u8; 32]) -> String {
    hex(&Sha256::digest(public_key))
}

/// One entry in `index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// 64 lowercase hex SHA-256 of the manifest JSON bytes.
    pub manifest_sha256: String,
    /// 64 lowercase hex SHA-256 of the signing release public key.
    pub key_id: String,
    /// Standard padded base64 of the 64-byte Ed25519 signature.
    pub signature_b64: String,
}

/// Signed release index document (`index.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    /// Schema identifier (`"hippius.app-image-index.v1"`).
    pub schema: String,
    /// Signed manifest entries in publication order.
    pub entries: Vec<Entry>,
}

/// Pinned torsion-free Ed25519 release public key.
#[derive(Clone, Debug)]
pub struct ReleaseKey {
    id: String,
    key: VerifyingKey,
}

impl ReleaseKey {
    /// Constructs a release key from 32 raw Ed25519 public key bytes, rejecting non-curve bytes,
    /// small-order points, and mixed-order points outside the prime-order subgroup.
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` is not a torsion-free Ed25519 public key.
    pub fn from_bytes(raw: &[u8; 32]) -> Result<Self, String> {
        let key = VerifyingKey::from_bytes(raw)
            .map_err(|_| "release key is not an Ed25519 public key".to_owned())?;
        if key.is_weak() {
            return Err("release key is a small-order point".to_owned());
        }
        if !key.to_edwards().is_torsion_free() {
            return Err(NOT_TORSION_FREE.to_owned());
        }
        Ok(Self {
            id: key_id(raw),
            key,
        })
    }

    /// Parses a release key from 64 hex characters (surrounding whitespace allowed).
    ///
    /// # Errors
    ///
    /// Returns an error if `s` is not 64 hex characters or fails [`Self::from_bytes`].
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let raw = hex32(&s.trim().to_ascii_lowercase())
            .ok_or_else(|| "a release key is 64 hex characters".to_owned())?;
        Self::from_bytes(&raw)
    }

    /// Returns the lowercase hex SHA-256 key identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Strictly verifies a 64-byte Ed25519 `sig` over `msg`.
    pub fn verifies(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        self.key
            .verify_strict(msg, &Signature::from_bytes(sig))
            .is_ok()
    }
}

fn decode_sig64(b64: &str) -> Option<[u8; 64]> {
    let mut buf = [0_u8; 64];
    let slice = Base64::decode(b64, &mut buf).ok()?;
    (slice.len() == 64).then_some(buf)
}

/// Verified entries extracted from `index.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIndex {
    /// Manifest SHA-256 values verified under a pinned release key, in index order.
    pub manifests: Vec<String>,
    /// Count of entries skipped because their `key_id` was not pinned.
    pub skipped_unpinned: usize,
}

/// Verifies `index.json` against `keys`, refusing the entire index on any malformed entry,
/// duplicate manifest, bad signature under a pinned key, or empty verified set.
pub(crate) fn verify_index(bytes: &[u8], keys: &[ReleaseKey]) -> Result<VerifiedIndex, String> {
    if keys.is_empty() {
        return Err(
            "--trust-index needs at least one pinned release key (--release-key)".to_owned(),
        );
    }
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(format!(
            "index is {} bytes > {MAX_INDEX_BYTES}",
            bytes.len()
        ));
    }
    let index: Index = serde_json::from_slice(bytes).map_err(|e| format!("index: {e}"))?;
    if index.schema != INDEX_SCHEMA_V1 {
        return Err(format!("index: schema is not {INDEX_SCHEMA_V1}"));
    }
    let mut seen = BTreeSet::new();
    let mut out = VerifiedIndex {
        manifests: Vec::new(),
        skipped_unpinned: 0,
    };
    for (i, e) in index.entries.iter().enumerate() {
        let bad = |what: &str| Err(format!("index entry {i}: {what}"));
        let Some(sha) = hex32(&e.manifest_sha256) else {
            return bad("manifest_sha256 is not 64 lowercase hex");
        };
        if hex32(&e.key_id).is_none() {
            return bad("key_id is not 64 lowercase hex");
        }
        if !seen.insert(e.manifest_sha256.clone()) {
            return bad("the manifest is listed twice");
        }
        let Some(sig) = decode_sig64(&e.signature_b64) else {
            return bad("signature_b64 is not a base64 Ed25519 signature");
        };
        let Some(key) = keys.iter().find(|k| k.id == e.key_id) else {
            out.skipped_unpinned += 1;
            continue;
        };
        if !key.verifies(&signed_message(&sha), &sig) {
            return bad(&format!(
                "the signature of manifest {} does not verify under pinned release key {} — index refused",
                e.manifest_sha256, e.key_id
            ));
        }
        out.manifests.push(e.manifest_sha256.clone());
    }
    if out.manifests.is_empty() {
        return Err(format!(
            "no index entry is signed by a pinned release key ({} entries under other keys)",
            out.skipped_unpinned
        ));
    }
    Ok(out)
}

/// RFC 9162 empty-tree hash (`SHA-256("")`).
pub fn empty_root() -> [u8; 32] {
    Sha256::digest([]).into()
}

/// RFC 9162 leaf hash (`SHA-256(0x00 || leaf)`).
pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    h.finalize().into()
}

/// RFC 9162 interior node hash (`SHA-256(0x01 || left || right)`).
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Computes the RFC 9162 section 2.1.1 Merkle Tree Hash of `leaves`.
pub fn merkle_root<L: AsRef<[u8]>>(leaves: &[L]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_root(),
        1 => leaf_hash(leaves[0].as_ref()),
        n => {
            let k = 1_usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

/// Verifies an RFC 9162 section 2.1.4.2 consistency proof between `(first, first_root)` and
/// `(second, second_root)`.
pub fn verify_consistency(
    first: u64,
    first_root: &[u8; 32],
    second: u64,
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first > second {
        return false;
    }
    if first == 0 {
        let empty = empty_root();
        return proof.is_empty() && *first_root == empty && (second > 0 || *second_root == empty);
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if proof.is_empty() {
        return false;
    }
    let nodes: Vec<&[u8; 32]> = if first.is_power_of_two() {
        std::iter::once(first_root).chain(proof.iter()).collect()
    } else {
        proof.iter().collect()
    };
    let mut fn_ = first - 1;
    let mut sn = second - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let mut fr = *nodes[0];
    let mut sr = *nodes[0];
    for c in &nodes[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && fr == *first_root && sr == *second_root
}

/// `schema` of an index head v1.
pub const HEAD_SCHEMA_V1: &str = "hippius.app-image-index-head.v1";
/// Domain prefix signed for an index head v1.
pub const HEAD_SIGNATURE_DOMAIN: &[u8] = b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1\0";
/// `schema` of an index head v1.1 (with Merkle root and entry count).
pub const HEAD_SCHEMA_V1_1: &str = "hippius.app-image-index-head.v1_1";
/// Domain prefix signed for an index head v1.1.
pub const HEAD_SIGNATURE_DOMAIN_V1_1: &[u8] = b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1_1\0";
/// Domain prefix of the on-chain head anchor digest.
pub const HEAD_DIGEST_DOMAIN: &[u8] = b"HIPPIUS_APP_INDEX_ANCHOR_V1\0";
/// Version byte of a v1 head.
pub const HEAD_VERSION_V1: u8 = 1;
/// Version byte of a v1.1 head.
pub const HEAD_VERSION_V1_1: u8 = 2;
/// Maximum byte length of `index-head.json` (1 MiB).
pub const MAX_HEAD_BYTES: usize = 1024 * 1024;
/// Allowed future clock skew on `issued_at` (5 minutes).
pub const HEAD_CLOCK_SKEW_S: u64 = 300;
/// Maximum revoked manifests allowed in an index head.
pub const MAX_REVOKED: usize = 4096;

/// Builds the signed message for an index head v1.
pub fn head_signed_message(
    seq: u64,
    entries_sha256: &[u8; 32],
    issued_at: u64,
    revoked: &[[u8; 32]],
) -> Vec<u8> {
    let rev_len = u32::try_from(revoked.len()).expect("revoked <= MAX_REVOKED");
    let mut m = Vec::with_capacity(HEAD_SIGNATURE_DOMAIN.len() + 52 + 32 * revoked.len());
    m.extend_from_slice(HEAD_SIGNATURE_DOMAIN);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(entries_sha256);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m.extend_from_slice(&rev_len.to_be_bytes());
    for r in revoked {
        m.extend_from_slice(r);
    }
    m
}

/// Builds the signed message for an index head v1.1.
#[expect(
    clippy::too_many_arguments,
    reason = "v1.1 signed head preimage takes the six protocol fields in wire order"
)]
pub fn head_signed_message_v1_1(
    seq: u64,
    entries_sha256: &[u8; 32],
    entries_len: u32,
    entries_root: &[u8; 32],
    issued_at: u64,
    revoked: &[[u8; 32]],
) -> Vec<u8> {
    let rev_len = u32::try_from(revoked.len()).expect("revoked <= MAX_REVOKED");
    let mut m = Vec::with_capacity(HEAD_SIGNATURE_DOMAIN_V1_1.len() + 88 + 32 * revoked.len());
    m.extend_from_slice(HEAD_SIGNATURE_DOMAIN_V1_1);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(entries_sha256);
    m.extend_from_slice(&entries_len.to_be_bytes());
    m.extend_from_slice(entries_root);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m.extend_from_slice(&rev_len.to_be_bytes());
    for r in revoked {
        m.extend_from_slice(r);
    }
    m
}

/// Computes `SHA-256("HIPPIUS_APP_INDEX_ANCHOR_V1\0" || key_id || head_msg_v1_1)`.
pub fn head_digest(key_id: &[u8; 32], head_msg_v1_1: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(HEAD_DIGEST_DOMAIN);
    h.update(key_id);
    h.update(head_msg_v1_1);
    h.finalize().into()
}

/// Extracts canonical Merkle leaf JSON slices from a canonical `index.json`.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`MAX_INDEX_BYTES`], fails `Index` parsing, or is not in
/// exact canonical compact JSON form.
pub fn index_leaves(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(format!(
            "index is {} bytes > {MAX_INDEX_BYTES}",
            bytes.len()
        ));
    }
    let index: Index = serde_json::from_slice(bytes).map_err(|e| format!("index: {e}"))?;
    if index.schema != INDEX_SCHEMA_V1 {
        return Err(format!("index: schema is not {INDEX_SCHEMA_V1}"));
    }
    let mut leaves = Vec::with_capacity(index.entries.len());
    for e in &index.entries {
        leaves.push(serde_json::to_vec(e).map_err(|e| format!("index entry: {e}"))?);
    }
    let mut rebuilt = Vec::with_capacity(bytes.len());
    rebuilt.extend_from_slice(b"{\"schema\":\"");
    rebuilt.extend_from_slice(INDEX_SCHEMA_V1.as_bytes());
    rebuilt.extend_from_slice(b"\",\"entries\":[");
    for (i, l) in leaves.iter().enumerate() {
        if i > 0 {
            rebuilt.push(b',');
        }
        rebuilt.extend_from_slice(l);
    }
    rebuilt.extend_from_slice(b"]}");
    if rebuilt != bytes {
        return Err(
            "index: not canonical, so its Merkle leaves would not match its bytes".to_owned(),
        );
    }
    Ok(leaves)
}

/// Signed index head v1 (`hippius.app-image-index-head.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexHead {
    /// Schema identifier.
    pub schema: String,
    /// Monotonic sequence number (`>= 1`).
    pub seq: u64,
    /// 64 lowercase hex SHA-256 of `index.json`.
    pub entries_sha256: String,
    /// Sorted unique 64 lowercase hex SHA-256s of revoked manifests.
    pub revoked: Vec<String>,
    /// Unix timestamp in seconds.
    pub issued_at: u64,
    /// Signing release key identifier.
    pub key_id: String,
    /// Base64 Ed25519 signature.
    pub signature_b64: String,
}

/// Signed index head v1.1 (`hippius.app-image-index-head.v1_1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexHeadV1_1 {
    /// Schema identifier.
    pub schema: String,
    /// Monotonic sequence number (`>= 1`).
    pub seq: u64,
    /// 64 lowercase hex SHA-256 of `index.json`.
    pub entries_sha256: String,
    /// Entry count in `index.json`.
    pub entries_len: u32,
    /// 64 lowercase hex RFC 9162 Merkle root of `index_leaves`.
    pub entries_root: String,
    /// Sorted unique 64 lowercase hex SHA-256s of revoked manifests.
    pub revoked: Vec<String>,
    /// Unix timestamp in seconds.
    pub issued_at: u64,
    /// Signing release key identifier.
    pub key_id: String,
    /// Base64 Ed25519 signature.
    pub signature_b64: String,
}

/// Anti-rollback and freshness policy enforced on `index-head.json`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeadPolicy {
    /// Reject any head with `seq < min_seq`.
    pub min_seq: u64,
    /// Optional verifier Unix clock in seconds.
    pub now: Option<u64>,
    /// Optional maximum allowed head age in seconds (requires `now`).
    pub max_age_s: Option<u64>,
    /// Reject any head with `head_version < min_head_version`.
    pub min_head_version: u8,
}

/// Verified chain-anchor fields extracted from a v1.1 index head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadAnchorFields {
    /// On-chain anchor digest (`head_digest`).
    pub head_digest: [u8; 32],
    /// Raw 32-byte key identifier (`SHA-256(pubkey)`).
    pub key_id: [u8; 32],
    /// Signed entry count.
    pub entries_len: u32,
    /// Signed RFC 9162 Merkle root.
    pub entries_root: [u8; 32],
}

/// Verified index head metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHead {
    /// Verified monotonic sequence number.
    pub seq: u64,
    /// Head Unix timestamp in seconds.
    pub issued_at: u64,
    /// Signing release key identifier.
    pub key_id: String,
    /// Revoked manifest SHA-256s removed from the trusted index.
    pub revoked: Vec<String>,
    /// Count of index entries dropped due to revocation.
    pub skipped_revoked: usize,
    /// [`HEAD_VERSION_V1`] or [`HEAD_VERSION_V1_1`].
    pub head_version: u8,
    /// Chain-anchor fields present on v1.1 heads.
    pub anchor: Option<HeadAnchorFields>,
}

struct CommonHead {
    seq: u64,
    entries: [u8; 32],
    revoked: Vec<[u8; 32]>,
    sig: [u8; 64],
}

fn common_head<'k>(
    seq: u64,
    entries_sha256: &str,
    revoked_hex: &[String],
    (key_id, signature_b64): (&str, &str),
    keys: &'k [ReleaseKey],
) -> Result<(CommonHead, &'k ReleaseKey), String> {
    if seq == 0 {
        return Err("index head: seq is 0".to_owned());
    }
    let Some(key) = keys.iter().find(|k| k.id == key_id) else {
        return Err(format!(
            "index head is signed by key {key_id}, which you did not pin (--release-key)"
        ));
    };
    let entries = hex32(entries_sha256)
        .ok_or_else(|| "index head: entries_sha256 is not 64 lowercase hex".to_owned())?;
    if revoked_hex.len() > MAX_REVOKED {
        return Err(format!(
            "index head: more than {MAX_REVOKED} revoked manifests"
        ));
    }
    let mut revoked: Vec<[u8; 32]> = Vec::with_capacity(revoked_hex.len());
    for r in revoked_hex {
        let raw = hex32(r)
            .ok_or_else(|| "index head: a revoked entry is not 64 lowercase hex".to_owned())?;
        if revoked.last().is_some_and(|last| *last >= raw) {
            return Err("index head: revoked is not sorted and unique".to_owned());
        }
        revoked.push(raw);
    }
    let sig = decode_sig64(signature_b64)
        .ok_or_else(|| "index head: signature_b64 is not an Ed25519 signature".to_owned())?;
    Ok((
        CommonHead {
            seq,
            entries,
            revoked,
            sig,
        },
        key,
    ))
}

type ParsedHead = (
    CommonHead,
    u8,
    Option<HeadAnchorFields>,
    u64,
    String,
    Vec<String>,
);

fn parse_signed_head(head: &[u8], keys: &[ReleaseKey]) -> Result<ParsedHead, String> {
    #[derive(Deserialize)]
    struct Schema {
        schema: String,
    }
    let schema: Schema = serde_json::from_slice(head).map_err(|e| format!("index head: {e}"))?;
    if schema.schema == HEAD_SCHEMA_V1 {
        let h: IndexHead = serde_json::from_slice(head).map_err(|e| format!("index head: {e}"))?;
        let (c, key) = common_head(
            h.seq,
            &h.entries_sha256,
            &h.revoked,
            (&h.key_id, &h.signature_b64),
            keys,
        )?;
        if !key.verifies(
            &head_signed_message(c.seq, &c.entries, h.issued_at, &c.revoked),
            &c.sig,
        ) {
            return Err(
                "index head: the signature does not verify under the pinned key".to_owned(),
            );
        }
        Ok((c, HEAD_VERSION_V1, None, h.issued_at, h.key_id, h.revoked))
    } else if schema.schema == HEAD_SCHEMA_V1_1 {
        let h: IndexHeadV1_1 =
            serde_json::from_slice(head).map_err(|e| format!("index head: {e}"))?;
        let (c, key) = common_head(
            h.seq,
            &h.entries_sha256,
            &h.revoked,
            (&h.key_id, &h.signature_b64),
            keys,
        )?;
        let entries_root = hex32(&h.entries_root)
            .ok_or_else(|| "index head: entries_root is not 64 lowercase hex".to_owned())?;
        let kid = hex32(&h.key_id)
            .ok_or_else(|| "index head: key_id is not 64 lowercase hex".to_owned())?;
        if h.entries_len == 0 && entries_root != empty_root() {
            return Err("index head: empty index root is not SHA-256(\"\")".to_owned());
        }
        let msg = head_signed_message_v1_1(
            c.seq,
            &c.entries,
            h.entries_len,
            &entries_root,
            h.issued_at,
            &c.revoked,
        );
        if !key.verifies(&msg, &c.sig) {
            return Err(
                "index head: the signature does not verify under the pinned key".to_owned(),
            );
        }
        let anchor = HeadAnchorFields {
            head_digest: head_digest(&kid, &msg),
            key_id: kid,
            entries_len: h.entries_len,
            entries_root,
        };
        Ok((
            c,
            HEAD_VERSION_V1_1,
            Some(anchor),
            h.issued_at,
            h.key_id,
            h.revoked,
        ))
    } else {
        Err(format!(
            "index head: schema is neither {HEAD_SCHEMA_V1} nor {HEAD_SCHEMA_V1_1}"
        ))
    }
}

/// Verifies `head` (v1 or v1.1) against `keys`, `index`, and `policy`, then verifies `index` and
/// drops revoked manifests.
///
/// # Errors
///
/// Returns an error if the head or index is oversized, unpinned, invalid, stale, rolled back,
/// mismatched with `index`, or revokes every pinned entry.
pub fn verify_index_with_head(
    index: &[u8],
    head: &[u8],
    keys: &[ReleaseKey],
    policy: HeadPolicy,
) -> Result<(VerifiedIndex, VerifiedHead), String> {
    if head.len() > MAX_HEAD_BYTES {
        return Err(format!(
            "index head is {} bytes > {MAX_HEAD_BYTES}",
            head.len()
        ));
    }
    let (common, version, anchor, issued_at, key_id, revoked_hex) = parse_signed_head(head, keys)?;
    let served: [u8; 32] = Sha256::digest(index).into();
    if served != common.entries {
        return Err(format!(
            "index head (seq {}) vouches for another index than the one served",
            common.seq
        ));
    }
    if let Some(a) = &anchor {
        let leaves = index_leaves(index)?;
        if leaves.len() != usize::try_from(a.entries_len).unwrap_or(usize::MAX) {
            return Err(format!(
                "index head (seq {}) says {} entries; the index has {}",
                common.seq,
                a.entries_len,
                leaves.len()
            ));
        }
        if merkle_root(&leaves) != a.entries_root {
            return Err(format!(
                "index head (seq {}): entries_root is not the RFC 9162 root of the index entries",
                common.seq
            ));
        }
    }
    if version < policy.min_head_version {
        return Err(format!(
            "index head version {version} is below version {} already seen: a downgrade",
            policy.min_head_version
        ));
    }
    if common.seq < policy.min_seq {
        return Err(format!(
            "index head seq {} is below {} already seen: a rolled-back index",
            common.seq, policy.min_seq
        ));
    }
    if policy.max_age_s.is_some() && policy.now.is_none() {
        return Err("a maximum head age was asked for but there is no clock".to_owned());
    }
    if let (Some(now), Some(max_age)) = (policy.now, policy.max_age_s) {
        if issued_at > now.saturating_add(HEAD_CLOCK_SKEW_S) {
            return Err("index head: issued in the future".to_owned());
        }
        if now.saturating_sub(issued_at) > max_age {
            return Err(format!(
                "index head is {} s old, over the {max_age} s allowed",
                now.saturating_sub(issued_at)
            ));
        }
    }
    let mut v = verify_index(index, keys)?;
    let before = v.manifests.len();
    v.manifests.retain(|m| !revoked_hex.contains(m));
    let skipped_revoked = before - v.manifests.len();
    if v.manifests.is_empty() {
        return Err("every manifest the index lists under a pinned key is revoked".to_owned());
    }
    Ok((
        v,
        VerifiedHead {
            seq: common.seq,
            issued_at,
            key_id,
            revoked: revoked_hex,
            skipped_revoked,
            head_version: version,
            anchor,
        },
    ))
}

/// Applies additional on-chain manifest withdrawals (`chain_revoked`) to a verified index and head.
///
/// # Errors
///
/// Returns an error if every remaining manifest under a pinned key is withdrawn.
pub fn apply_chain_revocations(
    index: &mut VerifiedIndex,
    head: &mut VerifiedHead,
    chain_revoked: &[String],
) -> Result<usize, String> {
    let before = index.manifests.len();
    index.manifests.retain(|m| !chain_revoked.contains(m));
    let dropped = before - index.manifests.len();
    for r in chain_revoked {
        if !head.revoked.contains(r) {
            head.revoked.push(r.clone());
        }
    }
    head.revoked.sort();
    head.skipped_revoked += dropped;
    if index.manifests.is_empty() {
        return Err(
            "every manifest the index lists under a pinned key is withdrawn on the chain"
                .to_owned(),
        );
    }
    Ok(dropped)
}

/// `format` of a distro kernel table v1.
pub const KERNEL_TABLE_FORMAT_V1: &str = "hippius.app-kernel-table.v1";
/// Built-in kernel floor table version.
pub const KERNEL_FLOOR_V: u32 = 1;
/// Whether the built-in kernel floor has been reconciled with distro security notices.
pub const KERNEL_FLOOR_RECONCILED: bool = false;

const BUILTIN_TABLE: &str = include_str!("kernels.json");

/// Archive provenance metadata for a distro kernel table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Distro name (e.g. `"ubuntu-24.04"`).
    pub distro: String,
    /// Archive base URL.
    pub archive: String,
    /// Apt suite names.
    pub suites: Vec<String>,
    /// PGP primary key fingerprints required on `InRelease`.
    pub signing_key_fingerprints: Vec<String>,
}

/// One signed distro kernel entry in [`KernelTable`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelEntry {
    /// 64 lowercase hex SHA-256 of `vmlinuz`.
    pub kernel_sha256: String,
    /// Distro identifier (`"ubuntu-24.04"`).
    pub distro: String,
    /// Binary package carrying `vmlinuz`.
    pub package: String,
    /// Binary package version.
    pub version: String,
    /// Kernel release (`uname -r`, e.g. `"6.8.0-147-generic"`).
    pub release: String,
    /// 64 lowercase hex SHA-256 of `/boot/config-<release>`.
    pub config_sha256: String,
    /// Package carrying `/boot/config-<release>`.
    pub config_package: String,
    /// Suite listing the package.
    pub suite: String,
    /// 64 lowercase hex SHA-256 of the `.deb` archive.
    pub deb_sha256: String,
}

/// Distro kernel table (`hippius.app-kernel-table.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelTable {
    /// Table format identifier.
    pub format: String,
    /// Generator tool identifier.
    pub generated_by: String,
    /// Archive provenance descriptors.
    pub sources: Vec<Source>,
    /// Signed kernel entries.
    pub kernels: Vec<KernelEntry>,
}

impl KernelTable {
    /// Parses and validates a kernel table JSON document.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` fails JSON deserialization, has an unsupported `format`,
    /// contains malformed hashes or releases, or lists a `kernel_sha256` twice.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let t: Self = serde_json::from_slice(bytes).map_err(|e| format!("kernel table: {e}"))?;
        if t.format != KERNEL_TABLE_FORMAT_V1 {
            return Err(format!(
                "kernel table format must be {KERNEL_TABLE_FORMAT_V1}"
            ));
        }
        let mut seen = BTreeSet::new();
        for k in &t.kernels {
            if !is_hex64(&k.kernel_sha256)
                || !is_hex64(&k.config_sha256)
                || !is_hex64(&k.deb_sha256)
            {
                return Err(format!("kernel table: {} has a malformed hash", k.package));
            }
            if parse_release(&k.release).is_none() {
                return Err(format!(
                    "kernel table: release {:?} is not N.N.N-N...",
                    k.release
                ));
            }
            if !seen.insert(k.kernel_sha256.as_str()) {
                return Err(format!("kernel table: {} listed twice", k.kernel_sha256));
            }
        }
        Ok(t)
    }

    /// Looks up a kernel entry by its 64 lowercase hex `kernel_sha256`.
    pub fn lookup(&self, kernel_sha256_hex: &str) -> Option<&KernelEntry> {
        self.kernels
            .iter()
            .find(|k| k.kernel_sha256 == kernel_sha256_hex)
    }

    /// Computes the lowercase hex SHA-256 of raw kernel table JSON bytes.
    pub fn sha256_hex(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }
}

/// Parses and returns the built-in embedded [`KernelTable`] together with its SHA-256 hex digest.
///
/// # Errors
///
/// Returns an error only if the embedded `kernels.json` fails validation.
pub fn builtin_kernel_table() -> Result<(KernelTable, String), String> {
    let t = KernelTable::parse(BUILTIN_TABLE.as_bytes())?;
    Ok((t, KernelTable::sha256_hex(BUILTIN_TABLE.as_bytes())))
}

/// Extracts `[major, minor, patch, abi]` from a release string such as `"6.8.0-147-generic"`.
pub fn parse_release(release: &str) -> Option<Vec<u64>> {
    let (upstream, rest) = release.split_once('-')?;
    let mut out: Vec<u64> = Vec::new();
    for p in upstream.split('.') {
        out.push(p.parse().ok()?);
    }
    if out.len() != 3 {
        return None;
    }
    let abi = rest.split(['-', '.', '+', '~']).next()?;
    out.push(abi.parse().ok()?);
    Some(out)
}

/// Returns the minimum kernel release prefix required for `distro`.
pub fn kernel_floor(distro: &str) -> Option<&'static str> {
    match distro {
        "ubuntu-24.04" => Some("6.8.0-39"),
        _ => None,
    }
}

/// Outcome of looking up and flooring a measured kernel SHA-256 against [`KernelTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelVerdict {
    /// Present in the table and at or above its distro's floor.
    Verified(KernelEntry),
    /// Absent from the table.
    Unknown,
    /// Present in the table (or unknown distro) below the security floor.
    BelowFloor(String),
}

impl fmt::Display for KernelVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified(e) => write!(f, "{} {}", e.distro, e.release),
            Self::Unknown => f.write_str("not in the verifier's kernel table"),
            Self::BelowFloor(why) => f.write_str(why),
        }
    }
}

/// Evaluates `kernel_sha256_hex` against `table` and [`kernel_floor`].
pub fn assess_kernel(table: &KernelTable, kernel_sha256_hex: &str) -> KernelVerdict {
    let Some(entry) = table.lookup(kernel_sha256_hex) else {
        return KernelVerdict::Unknown;
    };
    let Some(floor) = kernel_floor(&entry.distro) else {
        return KernelVerdict::BelowFloor(format!("no kernel floor for distro {:?}", entry.distro));
    };
    match (
        parse_release(&entry.release),
        parse_release(&format!("{floor}-x")),
    ) {
        (Some(have), Some(want)) if have >= want => KernelVerdict::Verified(entry.clone()),
        (Some(_), Some(_)) => KernelVerdict::BelowFloor(format!(
            "{} {} is below the floor {floor}",
            entry.distro, entry.release
        )),
        _ => KernelVerdict::BelowFloor(format!("release {:?} unreadable", entry.release)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    const ORDER_EIGHT_POINT: &str =
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a";

    pub(crate) fn sample_manifest_bytes(verity_root: &str, kernel_sha256: &str) -> Vec<u8> {
        let m = Manifest {
            schema: MANIFEST_SCHEMA_V1.to_owned(),
            image: "hippius-app-ubuntu-24.04".to_owned(),
            bake_id: "bake-1".to_owned(),
            guest_release: 7,
            distro: "ubuntu-24.04".to_owned(),
            ovmf: Ovmf {
                url: "https://images.example/ovmf.fd".to_owned(),
                sha256: "11".repeat(32),
                sha384: "22".repeat(48),
            },
            kernel: Kernel {
                url: "https://images.example/vmlinuz".to_owned(),
                sha256: kernel_sha256.to_owned(),
            },
            initrd: Initrd {
                url: "https://images.example/initrd".to_owned(),
                sha256: "33".repeat(32),
                base_initrd_sha256: "44".repeat(32),
                release_cpio_sha256: "55".repeat(32),
            },
            rootfs: Rootfs {
                img_url: "https://images.example/rootfs.img".to_owned(),
                img_sha256: "66".repeat(32),
                verity_url: "https://images.example/rootfs.verity".to_owned(),
                verity_sha256: "77".repeat(32),
                verity_root: verity_root.to_owned(),
            },
            cmdline_template_v: 1,
            guest_features: 1,
            policy: "0x30000".to_owned(),
            vmpl: 0,
            min_tcb: MinTcb {
                milan: Some(TcbJson {
                    fmc: None,
                    bootloader: 4,
                    tee: 0,
                    snp: 24,
                    microcode: 219,
                }),
                genoa: None,
                turin: Some(TcbJson {
                    fmc: Some(1),
                    bootloader: 0,
                    tee: 0,
                    snp: 3,
                    microcode: 71,
                }),
            },
            kernel_meta: KernelMeta {
                version: "6.8.0-147-generic".to_owned(),
                config_sha256: "88".repeat(32),
            },
            runner: Runner {
                version: "hippius-app-runner/0.1.0".to_owned(),
                compose_grammar: GRAMMAR_V,
                transform: TRANSFORM_V,
                source_commit: "99".repeat(20),
            },
            engine: Engine {
                docker: "27.0.0".to_owned(),
                containerd: "1.7.0".to_owned(),
                compose: "2.29.0".to_owned(),
            },
            published_at: "2026-11-01T00:00:00Z".to_owned(),
        };
        serde_json::to_vec(&m).unwrap()
    }

    #[test]
    fn manifest_release_key_torsion_index_heads_and_kernel_table() {
        let (kt, kt_sha) = builtin_kernel_table().unwrap();
        assert_eq!(kt_sha.len(), 64);
        let k0 = &kt.kernels[0].kernel_sha256;
        assert!(matches!(assess_kernel(&kt, k0), KernelVerdict::Verified(_)));
        assert_eq!(assess_kernel(&kt, &"f".repeat(64)), KernelVerdict::Unknown);

        let m_bytes = sample_manifest_bytes(&"aa".repeat(32), k0);
        let tm = TrustedManifest::parse(&m_bytes).unwrap();
        assert_eq!(tm.policy, 0x30000);
        let pinned = TrustedManifests::pinned(
            std::slice::from_ref(&tm.sha256),
            std::slice::from_ref(&m_bytes),
        )
        .unwrap();
        assert_eq!(pinned.mode(), TrustMode::Pinned);
        assert_eq!(pinned.candidates(&"aa".repeat(32), &tm.sha256).len(), 1);

        // Torsion-free check on ReleaseKey.
        let sk = SigningKey::from_bytes(&Sha256::digest(b"seed-1").into());
        let raw_pk = sk.verifying_key().to_bytes();
        let rk = ReleaseKey::from_bytes(&raw_pk).unwrap();
        let torsion = VerifyingKey::from_bytes(&hex32(ORDER_EIGHT_POINT).unwrap())
            .unwrap()
            .to_edwards();
        let sibling = (VerifyingKey::from_bytes(&raw_pk).unwrap().to_edwards() + torsion)
            .compress()
            .to_bytes();
        assert_eq!(
            ReleaseKey::from_bytes(&sibling).unwrap_err(),
            NOT_TORSION_FREE
        );

        // Signed index + v1.1 head + Merkle root + revocation.
        let m2_bytes = sample_manifest_bytes(&"bb".repeat(32), k0);
        let mk_entry = |doc: &[u8]| {
            let sha: [u8; 32] = Sha256::digest(doc).into();
            Entry {
                manifest_sha256: hex(&sha),
                key_id: rk.id().to_owned(),
                signature_b64: Base64::encode_string(&sk.sign(&signed_message(&sha)).to_bytes()),
            }
        };
        let idx = serde_json::to_vec(&Index {
            schema: INDEX_SCHEMA_V1.to_owned(),
            entries: vec![mk_entry(&m_bytes), mk_entry(&m2_bytes)],
        })
        .unwrap();
        let leaves = index_leaves(&idx).unwrap();
        let root = merkle_root(&leaves);
        assert!(verify_consistency(2, &root, 2, &root, &[]));
        let entries_sha: [u8; 32] = Sha256::digest(&idx).into();
        let rev_sha: [u8; 32] = Sha256::digest(&m_bytes).into();
        let h_msg = head_signed_message_v1_1(4, &entries_sha, 2, &root, 1000, &[rev_sha]);
        let head = serde_json::to_vec(&IndexHeadV1_1 {
            schema: HEAD_SCHEMA_V1_1.to_owned(),
            seq: 4,
            entries_sha256: hex(&entries_sha),
            entries_len: 2,
            entries_root: hex(&root),
            revoked: vec![hex(&rev_sha)],
            issued_at: 1000,
            key_id: rk.id().to_owned(),
            signature_b64: Base64::encode_string(&sk.sign(&h_msg).to_bytes()),
        })
        .unwrap();
        let (vi, vh) = verify_index_with_head(
            &idx,
            &head,
            std::slice::from_ref(&rk),
            HeadPolicy {
                min_seq: 3,
                now: Some(1050),
                max_age_s: Some(300),
                min_head_version: HEAD_VERSION_V1_1,
            },
        )
        .unwrap();
        assert_eq!(vi.manifests.len(), 1);
        assert_eq!((vh.seq, vh.skipped_revoked), (4, 1));
    }
}
