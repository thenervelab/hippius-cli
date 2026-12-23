//! The cluster key of a managed Kubernetes cluster (`hippius-cluster-<name>.key`), generated at
//! cluster creation ([`ClusterKey::generate`]) or read from the key file the console or CLI saved
//! when it created the cluster ([`ClusterKey::load`]).
//!
//! At create, two key pairs are generated locally and only their public halves are sent: an
//! Ed25519 signing pair and an X25519 box pair. The cluster's guest seals the kubeconfig to the
//! box key, as a libsodium sealed box, and signs each such drop with a signing key of its own,
//! `guest_sign_pubkey`. The masters accept a new node or a kubeconfig rotation only with an
//! Ed25519 signature by the client signing key. So this module generates new version-1 key files,
//! opens the newest signed kubeconfig drop, and signs `add_node` and `reissue_kubeconfig`
//! operations.
//!
//! # The console's key file format, version 1
//!
//! A JSON object with `kind` `"hippius-k8s-cluster-key"`, `version` `1`, and four standard
//! base64 keys of 32 bytes each: `sign_secret_key` (the Ed25519 seed), `sign_public_key`,
//! `box_secret_key` (the X25519 secret), and `box_public_key`. `cluster_name` and
//! `created_at` are informational. Each public key is derived again from its secret and must
//! match, so a hand-edited file fails here and not later as a box that will not open. The
//! file gets the checks of the config file (owner-only mode, no symlink, at most 1 MiB).
//!
//! # The bytes that are signed and opened
//!
//! - A drop is verified before it is opened. Its signature is Ed25519, by the guest key, over
//!   the ASCII `hippius-k8s-drop:v1:<cluster id>:<kind>:<hex SHA-256 of the base64 ciphertext
//!   text>`. Its ciphertext is `crypto_box_seal` to the box key: `epk(32) ||
//!   XSalsa20-Poly1305(m)`, with the nonce `BLAKE2b-24(epk || pk)`.
//! - An `add_node` signature is Ed25519, by the client signing key, over the canonical JSON of
//!   `{v: 1, dom: "hippius-k8s-op", cluster: "<id>", req: <lowercase v4 UUID>, kind:
//!   "add_node", params, iat, exp, kv: 1}`, where `params` is the pool's `signing_params` as
//!   the API returns them, plus `replaces: "<node>"` for a replacement. Canonical JSON is
//!   Python's `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)` in
//!   UTF-8, since the backend builds the same bytes that way. `exp` is `iat` plus 3000
//!   seconds, under the backend's one-hour cap. Only `{request_uuid, issued_at, expires_at,
//!   signature}` is sent.
//!
//! The tests hold this module to the console's known-answer vectors, which the console made
//! with the backend's own code (PyNaCl): if one stops passing, a real cluster refuses what
//! `hippius` signs.
//!
//! # Secrets
//!
//! The private keys never leave the process: nothing here returns, prints, logs, or sends
//! them, and no error or `Debug` output quotes the file. The file's bytes, the secret key
//! texts, and the decoded secret keys are cleared once the keys are built or the file is
//! refused. The Ed25519 key clears its seed when dropped (ed25519-dalek's `zeroize` feature);
//! the X25519 secret is kept in memory that is cleared on drop, and the `crypto_box` key made
//! of it for each use is not cleared ([`box_key`]). That is best effort: the JSON parser may
//! copy a string it unescapes, and the clearing does not reach such a copy, nor the copies a
//! move leaves on the stack.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::client::Response;
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::ids::{random_uuid, refused_without_random};
use crate::phrase::{named, quote, quote_path};
use crate::private_file::{Guarded, NamedBy, PrivateFile};
use crate::private_object::load_private_object;
use crate::routes::kubernetes::{ClusterKeys, Sealed};
use crate::secret::clear_owned;
use crate::time::{clock_hint, format_rfc3339_utc, http_date, rfc3339};
use crate::view::view_of;

/// The `kind` of the key file.
const KIND: &str = "hippius-k8s-cluster-key";

/// The one `version` of the key file this module reads.
const VERSION: u64 = 1;

/// The bytes of every key in the file.
const KEY_BYTES: usize = 32;

/// The names and versions of the signing protocol, version 1 (module docs). A version 2 is a
/// sibling constant, picked where the protocol is.
struct Protocol {
    /// The prefix of a drop's signed message.
    drop_domain: &'static str,
    /// The `dom` of a signed operation.
    operation_domain: &'static str,
    /// The `v` of a signed operation: the envelope's version.
    envelope_version: u64,
    /// The `kv` of a signed operation: the version of the key that signs it.
    key_version: u64,
}

/// Version 1 of the protocol, the one the console and the backend speak.
const V1: Protocol = Protocol {
    drop_domain: "hippius-k8s-drop:v1",
    operation_domain: "hippius-k8s-op",
    envelope_version: 1,
    key_version: 1,
};

/// How long a signed operation stays valid, in seconds: the lifetime the console gives its
/// own signatures, under the backend's one-hour cap with room for a slow queue.
const ENVELOPE_LIFETIME_SECS: u64 = 3000;

/// The key of a cluster, loaded from its key file. Its `Debug` shows the public keys only.
pub struct ClusterKey {
    sign: SigningKey,
    /// The X25519 secret, kept here rather than in a `crypto_box::SecretKey` ([`box_key`]).
    box_secret: Zeroizing<[u8; KEY_BYTES]>,
    /// The two public keys, which the cluster records.
    sign_public: [u8; KEY_BYTES],
    box_public: [u8; KEY_BYTES],
    /// The file it came from, and the flag that named it, for messages.
    path: PathBuf,
    flag: &'static str,
}

/// A newly generated version-1 cluster key file, holding the serialized private key JSON in
/// zeroized memory alongside the two public keys sent in `POST /api/kubernetes/clusters/`. Its
/// `Debug` shows the public keys only.
pub struct GeneratedClusterKey {
    sign_public_key: String,
    box_public_key: String,
    json: Zeroizing<String>,
}

impl GeneratedClusterKey {
    /// Builds a version-1 cluster key file document from two 32-byte seeds.
    fn from_seeds(
        cluster_name: &str,
        created_at: &str,
        sign_seed: &[u8; KEY_BYTES],
        box_seed: &[u8; KEY_BYTES],
    ) -> Self {
        let sign = SigningKey::from_bytes(sign_seed);
        let sign_public_key = Base64::encode_string(sign.verifying_key().as_bytes());
        let box_public_key = Base64::encode_string(box_key(box_seed).public_key().as_bytes());
        let sign_secret_key = Zeroizing::new(Base64::encode_string(sign_seed));
        let box_secret_key = Zeroizing::new(Base64::encode_string(box_seed));
        let doc = json!({
            "version": VERSION,
            "kind": KIND,
            "cluster_name": cluster_name,
            "created_at": created_at,
            "sign_secret_key": &*sign_secret_key,
            "sign_public_key": &sign_public_key,
            "box_secret_key": &*box_secret_key,
            "box_public_key": &box_public_key,
        });
        let mut json = Zeroizing::new(format!("{doc}\n"));
        clear_owned(doc);
        Self {
            sign_public_key,
            box_public_key,
            json: std::mem::take(&mut json),
        }
    }

    /// The Ed25519 signing public key, standard base64 of 32 bytes (`client_sign_pubkey`).
    pub fn sign_public_key(&self) -> &str {
        &self.sign_public_key
    }

    /// The X25519 box public key, standard base64 of 32 bytes (`client_box_pubkey`).
    pub fn box_public_key(&self) -> &str {
        &self.box_public_key
    }

    /// The UTF-8 bytes of the version-1 cluster key file to write with mode 0600.
    pub fn as_bytes(&self) -> &[u8] {
        self.json.as_bytes()
    }

    /// Exclusively creates `path` (mode 0600) in a verified private directory (the same owner-only
    /// directory policy [`ClusterKey::load`] requires), writes the key file, and syncs it before
    /// returning; the parent directory is synced too where the file system allows it (best
    /// effort). The file is written under a temporary name and hard-linked into place, which
    /// fails when something is at `path`, so a file another process creates there after
    /// [`ClusterKey::check_new`] is never replaced. A file system without hard links refuses it.
    ///
    /// # Errors
    ///
    /// `usage` when `path` already exists, its directory is missing, a symlink, owned by another
    /// user, or writable by group or others, or cannot be written; `internal` on an unexpected I/O
    /// or file sync failure.
    pub fn write_exclusive(&self, path: &Path, flag: &'static str) -> Result<()> {
        let file = open_new_key_dir(path, flag)?;
        if file.write_new(self.as_bytes())? {
            Ok(())
        } else {
            Err(existing_key_refusal(flag))
        }
    }
}

const fn cluster_key_guarded(flag: &'static str) -> Guarded {
    Guarded {
        what: "the cluster key file",
        holds: "the cluster's private keys",
        included: None,
        named_by: NamedBy::Flag(flag),
    }
}

fn existing_key_refusal(flag: &str) -> Error {
    Error::usage(
        format!(
            "something is already at `{flag}`, and hippius never overwrites a cluster key file"
        ),
        format!("pass `{flag}` a new path, or move the existing file away"),
    )
}

fn open_new_key_dir(path: &Path, flag: &'static str) -> Result<PrivateFile> {
    if path == Path::new("-") {
        return Err(Error::usage(
            "the cluster key file is written only to a file, never to stdout",
            format!("pass `{flag}` a new file path, such as `hippius-cluster-<name>.key`"),
        ));
    }
    let raw = path.to_string_lossy();
    if raw.ends_with('/') || raw.ends_with("/.") || path.file_name().is_none() {
        return Err(Error::usage(
            format!("`{flag}` names a directory, not a file"),
            format!("pass `{flag}` the file to create, such as `hippius-cluster-<name>.key`"),
        ));
    }
    PrivateFile::existing(path, cluster_key_guarded(flag))?.ok_or_else(|| {
        Error::usage(
            format!("the directory of `{flag}` does not exist"),
            format!(
                "create the directory with `chmod 700`, or pass `{flag}` a path in a private \
                 directory that exists"
            ),
        )
    })
}

impl fmt::Debug for GeneratedClusterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedClusterKey")
            .field("sign_public_key", &self.sign_public_key)
            .field("box_public_key", &self.box_public_key)
            .finish_non_exhaustive()
    }
}

fn unix_secs_or_zero(now: SystemTime) -> u64 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs(),
        Err(_) => 0,
    }
}

impl ClusterKey {
    /// Generates a fresh version-1 cluster key file (32-byte Ed25519 signing seed and 32-byte
    /// X25519 box secret from OS CSPRNG) for `cluster_name`.
    ///
    /// # Errors
    ///
    /// `internal` when the operating system gives no random bytes.
    pub fn generate(cluster_name: &str) -> Result<GeneratedClusterKey> {
        let mut random = Zeroizing::new([0_u8; KEY_BYTES * 2]);
        refused_without_random(getrandom::getrandom(&mut *random), "a cluster key")?;
        let mut sign_seed = Zeroizing::new([0_u8; KEY_BYTES]);
        let mut box_seed = Zeroizing::new([0_u8; KEY_BYTES]);
        sign_seed.copy_from_slice(&random[..KEY_BYTES]);
        box_seed.copy_from_slice(&random[KEY_BYTES..]);
        let created_at = format_rfc3339_utc(unix_secs_or_zero(SystemTime::now()));
        Ok(GeneratedClusterKey::from_seeds(
            cluster_name,
            &created_at,
            &sign_seed,
            &box_seed,
        ))
    }

    /// Checks that `path`, named by `flag`, can be created exclusively and later loaded by
    /// [`ClusterKey::load`], without writing anything yet: `path` must not be `-` or a directory,
    /// nothing may exist at `path` yet (symlinks included), and its parent directory must exist,
    /// pass the strict owner-only directory check (no symlinks, no sticky `/tmp`, and no group or
    /// other write bits), and be writable by the current user.
    ///
    /// # Errors
    ///
    /// `usage` when `path` or its directory violates any of those rules.
    pub fn check_new(path: &Path, flag: &'static str) -> Result<()> {
        let file = open_new_key_dir(path, flag)?;
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(existing_key_refusal(flag));
        }
        file.check_writable()
    }

    /// Reads the key file at `path`, named by `flag`, and checks it: the file as the config
    /// file is checked, then its format (module docs). Sends nothing.
    ///
    /// # Errors
    ///
    /// `usage` for a file that is missing, a symlink, not a regular file, another user's, open
    /// to the group or others, larger than 1 MiB, or not a version-1 key file whose public keys
    /// match its secret keys. No message quotes what the file holds.
    pub fn load(path: &Path, flag: &'static str) -> Result<Self> {
        let guarded = cluster_key_guarded(flag);
        let loaded = load_private_object(path, guarded, &key_file_hint(flag))?;
        let not_a_key_file = |problem: &str| {
            Error::usage(
                format!(
                    "the cluster key file {} {problem}, so it is not a key file the console \
                     saved",
                    quote_path(path)
                ),
                key_file_hint(flag),
            )
        };
        // A field given twice is refused, as the other private files refuse it: which copy
        // counts would depend on the parser.
        let mut fields = loaded.map_err(|problem| not_a_key_file(&problem.describe("a field")))?;
        // Taken out of the map first, so that each refusal below drops them cleared.
        let sign_secret = secret_text(&mut fields, "sign_secret_key");
        let box_secret = secret_text(&mut fields, "box_secret_key");
        if fields.get("kind").and_then(Value::as_str) != Some(KIND) {
            return Err(not_a_key_file(&format!("has no `kind` of `{KIND}`")));
        }
        if fields.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return Err(Error::usage(
                format!(
                    "the cluster key file {} is not of version `{VERSION}`, the one this hippius \
                     reads",
                    quote_path(path)
                ),
                "check that the file came from the console, or update hippius",
            ));
        }
        let key = |field: &str, text: Option<&str>| {
            text.and_then(decode_key).ok_or_else(|| {
                not_a_key_file(&format!(
                    "has no `{field}` of {KEY_BYTES} bytes in standard base64"
                ))
            })
        };
        let public = |field: &str| key(field, fields.get(field).and_then(Value::as_str));
        let sign_secret = key(
            "sign_secret_key",
            sign_secret.as_deref().map(String::as_str),
        )?;
        let box_secret = key("box_secret_key", box_secret.as_deref().map(String::as_str))?;
        let sign_public = public("sign_public_key")?;
        let box_public = public("box_public_key")?;
        let sign = SigningKey::from_bytes(&sign_secret);
        // Compared as public data: neither public key is a secret.
        if sign.verifying_key().as_bytes() != &*sign_public
            || box_key(&box_secret).public_key().as_bytes() != &*box_public
        {
            return Err(Error::usage(
                format!(
                    "the cluster key file {} is damaged: its public keys do not match its \
                     secret keys",
                    quote_path(path)
                ),
                key_file_hint(flag),
            ));
        }
        Ok(Self {
            sign,
            box_secret,
            sign_public: *sign_public,
            box_public: *box_public,
            path: path.to_owned(),
            flag,
        })
    }

    /// The key, checked against `cluster`, the cluster `id` as the API returned it: both
    /// public keys must be the ones it was created with, as the console checks. The box key
    /// opens the kubeconfig and the signing key consents to node operations, so a file that
    /// matches on one only is another cluster's. The keys are compared as the bytes they
    /// decode to (standard or URL-safe base64, padded or not, line breaks dropped), so a
    /// server that spells them another way than the console wrote them still matches.
    ///
    /// # Errors
    ///
    /// `usage` when the key file is another cluster's, and `internal` when `cluster` has no
    /// `client_sign_pubkey` or `client_box_pubkey`.
    pub fn matched(&self, id: u64, cluster: &Value) -> Result<MatchedKey<'_>> {
        let named = named(id, cluster);
        let keys: ClusterKeys = view_of(cluster);
        let public = |field: &str, text: Option<&str>| {
            text.map(decode_public).ok_or_else(|| {
                Error::internal(format!(
                    "cannot check the cluster key file against the Kubernetes cluster \
                     {named}: the API answered without its `{field}`"
                ))
            })
        };
        let sign = public("client_sign_pubkey", keys.client_sign_pubkey.as_deref())?;
        let sealed_to = public("client_box_pubkey", keys.client_box_pubkey.as_deref())?;
        if sign != Some(self.sign_public) || sealed_to != Some(self.box_public) {
            return Err(Error::usage(
                format!(
                    "the cluster key file {} is not the key of the Kubernetes cluster {named}: \
                     its public keys are not the ones the cluster was created with",
                    quote_path(&self.path)
                ),
                key_file_hint(self.flag),
            ));
        }
        Ok(MatchedKey {
            key: self,
            id,
            guest: keys.guest_sign_pubkey,
            named,
        })
    }
}

/// Shows the public keys only: never a secret key, nor the path, which is user data.
impl fmt::Debug for ClusterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterKey")
            .field("sign_public", &Base64::encode_string(&self.sign_public))
            .field("box_public", &Base64::encode_string(&self.box_public))
            .finish_non_exhaustive()
    }
}

/// A [`ClusterKey`] that [`ClusterKey::matched`] checked against one cluster: the only way to
/// open that cluster's kubeconfig or sign its node operations.
#[derive(Debug)]
pub struct MatchedKey<'a> {
    key: &'a ClusterKey,
    id: u64,
    /// The cluster as a message names it: `` `prod` (`7`) ``.
    named: String,
    /// The cluster's `guest_sign_pubkey`, which signs its drops; `None` until it publishes
    /// one.
    guest: Option<String>,
}

impl MatchedKey<'_> {
    /// Opens the cluster's kubeconfig from `secrets`, the answer of `GET
    /// /api/kubernetes/clusters/<id>/secrets/`: the newest `kubeconfig` drop (including a rotated
    /// drop from `reissue_kubeconfig` where `operation` is set), its signature verified against
    /// the cluster's guest key before anything is decrypted.
    ///
    /// # Errors
    ///
    /// `not_found` while the cluster has no guest key or no kubeconfig drop yet. `internal`
    /// when the two reads disagree on the guest key, when the signature does not verify, when
    /// the box does not open with this key, or when what it holds is not UTF-8 text: each is
    /// an answer `hippius` refuses to trust, and nothing is returned.
    pub fn open_kubeconfig(&self, secrets: &Value) -> Result<Zeroizing<String>> {
        let named = &self.named;
        let not_yet = |what: &str| {
            Error::new(
                Failure::NotFound,
                format!("the Kubernetes cluster {named} has not {what} yet"),
            )
            .with_hint(
                "wait for the cluster to finish forming, which seals the kubeconfig to the \
                 cluster key 5 to 10 minutes after its masters are up, then run this again",
            )
        };
        let Some(guest) = &self.guest else {
            return Err(not_yet("published the key that signs its kubeconfig"));
        };
        let secrets: Sealed = view_of(secrets);
        if secrets.guest_sign_pubkey.as_ref() != Some(guest) {
            return Err(Error::internal(format!(
                "the key that signs the secrets of the Kubernetes cluster {named} changed \
                 between two reads, so nothing was decrypted"
            )));
        }
        let Some((ciphertext, signature)) = newest_drop(&secrets, "kubeconfig") else {
            return Err(not_yet("handed over its kubeconfig"));
        };
        let refused = |why: &str| {
            Error::internal(format!(
                "the kubeconfig of the Kubernetes cluster {named} {why}, so it was refused"
            ))
        };
        if !verify_drop(guest, self.id, "kubeconfig", ciphertext, signature) {
            return Err(refused(
                "is not signed by the cluster's guest key, and it was not decrypted",
            ));
        }
        let sealed = Base64::decode_vec(ciphertext).map_err(|_| refused("is not base64"))?;
        let opened = box_key(&self.key.box_secret).unseal(&sealed).map_err(|_| {
            refused(&format!(
                "does not open with the cluster key file {}",
                quote_path(&self.key.path)
            ))
        })?;
        String::from_utf8(opened)
            .map(Zeroizing::new)
            .map_err(|error| {
                drop(Zeroizing::new(error.into_bytes()));
                refused("opened, but it is not UTF-8 text")
            })
    }

    /// One `add_node` operation for the cluster, signed now with a new request id. `params`
    /// are the pool's
    /// `signing_params` as the API returned them, with `replaces` added for a replacement.
    /// `issued_at` is the time of `answered`, the API's answer to the last read before this,
    /// by its `Date` header (or the local clock: `issued_at`).
    ///
    /// # Errors
    ///
    /// `internal` when `params` hold a number that is not an integer, which the backend's
    /// canonical JSON would print differently, when the system gives no random bytes, when
    /// `answered` has a `Date` more than five minutes from the local clock, or when it has no
    /// `Date` and the local clock is set before 1970.
    pub fn sign_add_node(
        &self,
        params: &Map<String, Value>,
        answered: &Response,
    ) -> Result<SignedOperation> {
        self.sign_operation("add_node", "a node operation", params, answered)
    }

    /// One `reissue_kubeconfig` operation for the cluster (`params: {}`), signed now with a new
    /// request id and dated by `answered` (or the local clock: `issued_at`).
    ///
    /// # Errors
    ///
    /// `internal` when the system gives no random bytes, when `answered` has a `Date` more than
    /// five minutes from the local clock, or when it has no `Date` and the local clock is set
    /// before 1970.
    pub fn sign_reissue_kubeconfig(&self, answered: &Response) -> Result<SignedOperation> {
        self.sign_operation(
            "reissue_kubeconfig",
            "a kubeconfig re-issuance",
            &Map::new(),
            answered,
        )
    }

    fn sign_operation(
        &self,
        kind: &str,
        what: &str,
        params: &Map<String, Value>,
        answered: &Response,
    ) -> Result<SignedOperation> {
        let request_id = random_uuid("a request id")?;
        let issued_at = issued_at(answered.date(), SystemTime::now(), what)?;
        self.operation_at(kind, params, &request_id, issued_at)
    }

    /// Signs one canonical cluster operation envelope of `kind` and `params`.
    fn operation_at(
        &self,
        kind: &str,
        params: &Map<String, Value>,
        request_uuid: &str,
        issued_at: u64,
    ) -> Result<SignedOperation> {
        let expires_at = issued_at + ENVELOPE_LIFETIME_SECS;
        let envelope = json!({
            "v": V1.envelope_version,
            "dom": V1.operation_domain,
            "cluster": self.id.to_string(),
            "req": request_uuid,
            "kind": kind,
            "params": params,
            "iat": issued_at,
            "exp": expires_at,
            "kv": V1.key_version,
        });
        let bytes = canonical(&envelope).ok_or_else(|| {
            Error::internal(format!(
                "cannot sign a node for the Kubernetes cluster {}: the pool's `signing_params` \
                 hold a number that is not an integer",
                self.named
            ))
        })?;
        let signature = self.key.sign.sign(bytes.as_bytes());
        Ok(SignedOperation {
            request_uuid: request_uuid.to_owned(),
            issued_at,
            expires_at,
            signature: Base64::encode_string(&signature.to_bytes()),
        })
    }
}

/// A signed node operation, as a node pool scale and a node replacement send it: the request
/// id, the window it is valid in, and the signature. Only these go out; the envelope that is
/// signed is built again by the backend.
#[derive(Debug, Serialize)]
pub struct SignedOperation {
    /// A fresh lowercase v4 UUID, the envelope's `req`.
    request_uuid: String,
    /// The envelope's `iat`, Unix seconds.
    issued_at: u64,
    /// The envelope's `exp`, Unix seconds.
    expires_at: u64,
    /// The Ed25519 signature of the envelope's canonical JSON, standard base64.
    signature: String,
}

/// The `crypto_box` key of `secret`, built for one use and dropped after it. `crypto_box` 0.9.1
/// clears only the scalar of a `SecretKey` when it is dropped, not its copy of the 32 bytes
/// (`impl Drop for SecretKey` in its `src/secret_key.rs`), and the field is private to that
/// crate. So [`ClusterKey`] keeps the bytes in memory it clears, and the copy this makes lives
/// only for the call that uses it: on the stack, where it stays until that memory is reused.
fn box_key(secret: &[u8; KEY_BYTES]) -> crypto_box::SecretKey {
    crypto_box::SecretKey::from_bytes(*secret)
}

/// How far the API's `Date` may be from the local clock, in seconds, and still date a
/// signature: five minutes, the allowance Kerberos and AWS Signature Version 4 give a
/// request's clock.
const CLOCK_SKEW_SECS: u64 = 300;

/// The `iat` of an operation signed now. The backend checks `iat` and `exp` against its own
/// clock, so the server's clock is used when the answer's `Date` holds a time `hippius` reads
/// ([`http_date`]): a local clock that runs fast or slow would otherwise sign a window the
/// backend refuses. Without one it is `now`, the local clock. A `Date` is precise to the
/// second, which is the precision of `iat`.
///
/// A `Date` more than [`CLOCK_SKEW_SECS`] from the local clock is refused rather than used
/// or replaced: a server that answers with a `Date` in the future would be handed a signature
/// it can keep and replay once that time comes, and one that answers with a `Date` in the
/// past is not the server the backend's own check expects. Which clock is wrong is not
/// known here, so neither signs.
fn issued_at(date: Option<&str>, now: SystemTime, what: &str) -> Result<u64> {
    let local = now.duration_since(UNIX_EPOCH).map(|since| since.as_secs());
    let server = date.and_then(|text| http_date(text).map(|seconds| (text, seconds)));
    match (server, local) {
        (Some((_, server)), Ok(local)) if server.abs_diff(local) <= CLOCK_SKEW_SECS => Ok(server),
        (Some((text, _)), _) => Err(Error::internal(format!(
            "cannot sign {what}: the API's `Date` {} and the local clock disagree \
             by more than {} minutes, so no signature is dated by either",
            quote(text),
            CLOCK_SKEW_SECS / 60
        ))
        .with_hint(clock_hint())),
        (None, Ok(local)) => Ok(local),
        (None, Err(_)) => Err(Error::internal(format!(
            "cannot sign {what}: the system clock is set before 1970, and the API's \
             answer had no `Date` to sign by"
        ))
        .with_hint(clock_hint())),
    }
}

/// The hint of every refused key file.
fn key_file_hint(flag: &str) -> String {
    format!(
        "pass `{flag}` the `hippius-cluster-<name>.key` file the console saved when it created \
         the cluster"
    )
}

/// Takes the string `field` out of `fields`, to be cleared when dropped, or `None` when it is
/// missing or not a string, which is cleared now.
fn secret_text(fields: &mut Map<String, Value>, field: &str) -> Option<Zeroizing<String>> {
    match fields.shift_remove(field)? {
        Value::String(text) => Some(Zeroizing::new(text)),
        other => {
            clear_owned(other);
            None
        }
    }
}

/// A public key the API returned, decoded: standard or URL-safe base64, padded or not, with
/// any line breaks or spaces dropped, so a server that spells the key another way than the
/// console wrote it is still read; `None` when no such reading is [`KEY_BYTES`] bytes.
fn decode_public(text: &str) -> Option<[u8; KEY_BYTES]> {
    let text: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut key = [0_u8; KEY_BYTES];
    let fits = |decoded: std::result::Result<&[u8], base64ct::Error>| {
        decoded.is_ok_and(|decoded| decoded.len() == KEY_BYTES)
    };
    let decoded = fits(Base64::decode(&text, &mut key))
        || fits(Base64Unpadded::decode(&text, &mut key))
        || fits(Base64Url::decode(&text, &mut key))
        || fits(Base64UrlUnpadded::decode(&text, &mut key));
    decoded.then_some(key)
}

/// `text` decoded from standard base64 into exactly [`KEY_BYTES`] bytes, or `None`.
fn decode_key(text: &str) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    match Base64::decode(text.as_bytes(), &mut *key) {
        Ok(decoded) if decoded.len() == KEY_BYTES => Some(key),
        _ => None,
    }
}

/// The ciphertext and signature of the newest drop of `kind` among the drops that have both,
/// including a rotated drop from `reissue_kubeconfig` (`operation` set). Newest is by
/// `created_at` read as a time, so `...:00Z` and `...:00.5Z` order as the times they are, not
/// as text; a drop whose `created_at` is not an RFC 3339 time counts as older than any that is,
/// and `max_by_key` breaks ties in favor of the last drop in the list (`.rfind` order).
fn newest_drop<'a>(secrets: &'a Sealed, kind: &str) -> Option<(&'a str, &'a str)> {
    secrets
        .drops
        .as_ref()?
        .iter()
        .filter(|drop| drop.kind.as_deref() == Some(kind))
        .filter_map(|drop| {
            let pair = (drop.ciphertext.as_deref()?, drop.signature.as_deref()?);
            Some((drop.created_at.as_deref().and_then(rfc3339), pair))
        })
        .max_by_key(|(created_at, _)| *created_at)
        .map(|(_, pair)| pair)
}

/// Whether `signature` is the guest key's Ed25519 signature over the drop message of
/// `ciphertext`, verified strictly (RFC 8032, and no small-order key or point).
fn verify_drop(guest: &str, cluster: u64, kind: &str, ciphertext: &str, signature: &str) -> bool {
    let mut public = [0_u8; KEY_BYTES];
    let mut signature_bytes = [0_u8; Signature::BYTE_SIZE];
    let decoded = Base64::decode(guest, &mut public).is_ok_and(|k| k.len() == KEY_BYTES)
        && Base64::decode(signature, &mut signature_bytes)
            .is_ok_and(|s| s.len() == Signature::BYTE_SIZE);
    if !decoded {
        return false;
    }
    let Ok(guest) = VerifyingKey::from_bytes(&public) else {
        return false;
    };
    let message = drop_message(cluster, kind, ciphertext);
    guest
        .verify_strict(message.as_bytes(), &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

/// The message the guest signs for a drop: the hash is of the base64 text, not of the bytes
/// it decodes to.
fn drop_message(cluster: u64, kind: &str, ciphertext: &str) -> String {
    let digest = Sha256::digest(ciphertext.as_bytes());
    let hex = hex(&digest);
    format!("{}:{cluster}:{kind}:{hex}", V1.drop_domain)
}

/// `value` as the backend's canonical JSON (module docs), or `None` for a number that is not
/// an integer: Python and Rust print a float differently, and nothing signed holds one. `-0`
/// is refused too, since Python reads it as `0`. Keys sort by their UTF-8 bytes, which is the
/// code-point order Python's `sort_keys` uses.
fn canonical(value: &Value) -> Option<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Some(out)
}

/// Appends `value` to `out` as [`canonical`] writes it, or `None` where it refuses.
fn write_canonical(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            let text = number.to_string();
            if text == "-0" || text.contains(['.', 'e', 'E']) {
                return None;
            }
            out.push_str(&text);
        }
        Value::String(text) => python_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(fields) => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                python_string(key, out);
                out.push(':');
                write_canonical(&fields[key], out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// Appends `text` as Python's `json.dumps(ensure_ascii=False)` writes a string: `"` and `\`
/// escaped, `\b \f \n \r \t` by name, every other control below U+0020 as `\u00xx` in
/// lowercase hex, and everything else, U+007F and non-ASCII included, as it is.
fn python_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests;
