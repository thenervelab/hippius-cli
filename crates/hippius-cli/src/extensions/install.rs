//! `hippius drive install`: downloads, verifies, and installs the drive extension's frozen
//! build, only when the user asks for it and confirms (`TENETS.md` tenets 1 and 5).
//!
//! The release comes from the extension's GitHub releases ([`RELEASES`]), over HTTPS only and
//! from GitHub's hosts only (`hippius::download`). Its `SHA256SUMS` lists the manifest and the
//! tarball; `cosign` 3 or later, when it is on `PATH`, checks that `SHA256SUMS` was signed by
//! the extension's release workflow for that very tag, as `scripts/install.sh` does for
//! `hippius`. The manifest must speak `hippius`'s contract and need no newer `hippius`. The
//! tarball is unpacked member by member, never through a path that leaves its directory, into
//! `<version>.partial`, renamed to `<version>`, and the link `current` is swapped to it in one
//! rename. The installed program then must answer `__hippius metadata`, or `current` goes back
//! to where it was.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use hippius::download::{self, Allowed};
use hippius::{Error, Result};
use serde_json::{Value, json};

use super::{Extension, lookup, probe};
use crate::commands::{Printed, local_dry_run, object};
use crate::context::{Context, Question};

/// The drive extension's source repository, which a machine with no frozen build builds from.
const SOURCE: &str = "https://github.com/thenervelab/hippius-drive-sdk";

/// Where the drive extension's releases are, as a release download URL starts.
pub(crate) const RELEASES: &str = "https://github.com/thenervelab/hippius-drive-sdk/releases";

/// The certificate identity of the workflow that signs a release's `SHA256SUMS`, before the
/// version: the release workflow at the tag `v<version>`.
const SIGNER: &str =
    "https://github.com/thenervelab/hippius-drive-sdk/.github/workflows/release.yml@refs/tags/v";

/// The OIDC issuer of that certificate: GitHub Actions.
const ISSUER: &str = "https://token.actions.githubusercontent.com";

/// The manifest every release lists in `SHA256SUMS`, which the install also keeps beside the
/// program, so a later run can check it without starting the program ([`check_installed`]).
pub(crate) const MANIFEST: &str = "hippius-drive-manifest.json";

/// The release's checksum list.
const SUMS: &str = "SHA256SUMS";

/// The Sigstore bundle of [`SUMS`].
const BUNDLE: &str = "SHA256SUMS.sigstore.json";

/// The most a manifest or `SHA256SUMS` may hold.
const MAX_SMALL: u64 = 64 * 1024;

/// The most the Sigstore bundle may hold.
const MAX_BUNDLE: u64 = 1024 * 1024;

/// The most a release tarball may hold, compressed.
const MAX_TARBALL: u64 = 256 * 1024 * 1024;

/// The most a release tarball may hold, unpacked.
const MAX_UNPACKED: u64 = 1024 * 1024 * 1024;

/// The most members a release tarball may hold.
const MAX_MEMBERS: usize = 50_000;

/// How long a small file of the release may take to download.
const SMALL_TIMEOUT: Duration = Duration::from_secs(60);

/// How long the tarball may take to download.
const TARBALL_TIMEOUT: Duration = Duration::from_mins(15);

/// The oldest glibc the Linux builds run on.
const MIN_GLIBC: (u64, u64) = (2, 35);

/// The variable a debug build reads for the release URL in place of [`RELEASES`], so the test
/// suite installs from a local server. Only debug builds have it: the release build fails
/// when its binary holds a `HIPPIUS_TEST_` name (`.github/actions/release-build`).
#[cfg(debug_assertions)]
const TEST_BASE_URL: &str = "HIPPIUS_TEST_EXT_BASE_URL";

/// `text` as `X.Y.Z`, each part digits only, as a release version and `min_host` are written.
pub(crate) fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.').map(|part| {
        (!part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u64>().ok())
            .flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// The release target of this machine, as the tarball names it, or why it has none.
pub(crate) fn target() -> std::result::Result<&'static str, String> {
    target_of(
        std::env::consts::OS,
        std::env::consts::ARCH,
        Path::new(glibc_loader(std::env::consts::ARCH)).exists(),
    )
}

/// The dynamic loader a glibc system has for `arch`: no glibc, no loader.
fn glibc_loader(arch: &str) -> &'static str {
    if arch == "aarch64" {
        "/lib/ld-linux-aarch64.so.1"
    } else {
        "/lib64/ld-linux-x86-64.so.2"
    }
}

/// The release target for `os` and `arch`, where a Linux system has the glibc loader when
/// `glibc` holds: Linux on x86-64 or ARM64 with glibc, and macOS on Apple silicon.
fn target_of(os: &str, arch: &str, glibc: bool) -> std::result::Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") if glibc => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") if glibc => Ok("aarch64-unknown-linux-gnu"),
        ("linux", _) if !glibc => Err(format!("Linux `{arch}` without glibc")),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", _) => Err(format!("macOS on `{arch}`, not Apple silicon")),
        _ => Err(format!("`{os}` `{arch}`")),
    }
}

/// The glibc version `confstr` gives, through `getconf`, when it can be read.
fn glibc_version() -> Option<(u64, u64)> {
    let getconf = ["/usr/bin/getconf", "/bin/getconf"]
        .into_iter()
        .find(|path| Path::new(path).exists())?;
    let timeout = Duration::from_secs(5);
    probe::capture(Path::new(getconf), &["GNU_LIBC_VERSION"], timeout, 256)
        .and_then(|bytes| glibc_of(&bytes))
}

/// The glibc version in `getconf GNU_LIBC_VERSION`'s output, such as `glibc 2.35`.
fn glibc_of(bytes: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let version = text.trim().strip_prefix("glibc ")?;
    let mut parts = version.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Refuses a Linux `target` whose glibc, `found` when it could be read, is older than the
/// release needs.
fn check_glibc(extension: &Extension, target: &str, found: Option<(u64, u64)>) -> Result<()> {
    match found.filter(|found| target.ends_with("-linux-gnu") && *found < MIN_GLIBC) {
        Some((major, minor)) => Err(unsupported(extension, &format!("glibc `{major}.{minor}`"))),
        None => Ok(()),
    }
}

/// The refusal of a machine the extension has no frozen build for (`usage`, exit 2): `what`
/// names it. The hint names the source to build from, and no package index: the extension's
/// Python package is not published.
fn unsupported(extension: &Extension, what: &str) -> Error {
    Error::usage(
        format!(
            "the {} extension has no frozen build for this machine ({what}): builds exist for \
             Linux on `x86_64` and `aarch64` with glibc `{}.{}` or later, and for macOS on Apple \
             silicon",
            extension.name, MIN_GLIBC.0, MIN_GLIBC.1
        ),
        format!(
            "tell the user that `{}` can be built from its source at {SOURCE}",
            extension.binary
        ),
    )
    .with_details(json!({"extension": extension.name, "platform_supported": false}))
}

/// `found`, this machine's target, or the refusal of a machine with none ([`unsupported`]).
fn supported(
    extension: &Extension,
    found: std::result::Result<&'static str, String>,
) -> Result<&'static str> {
    match found {
        Ok(target) => Ok(target),
        Err(what) => Err(unsupported(extension, &what)),
    }
}

/// Where the releases are, and the hosts a download may reach.
fn releases() -> (String, Allowed) {
    #[cfg(debug_assertions)]
    if let Some(base) = crate::context::env_os(TEST_BASE_URL).and_then(|v| v.into_string().ok()) {
        let base = base.trim_end_matches('/').to_owned();
        let origin = base.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
        return (base, Allowed::AlsoOrigin(origin));
    }
    (RELEASES.to_owned(), Allowed::GitHub)
}

/// The URL of `asset` in the release `version`, or in the latest release.
fn asset_url(base: &str, version: Option<&str>, asset: &str) -> String {
    match version {
        Some(version) => format!("{base}/download/v{version}/{asset}"),
        None => format!("{base}/latest/download/{asset}"),
    }
}

/// The tarball of `version` for `target`.
fn tarball_name(extension: &Extension, version: &str, target: &str) -> String {
    format!("{}-{version}-{target}.tar.gz", extension.binary)
}

/// Runs `hippius drive install [--version X.Y.Z]` for `extension`.
///
/// # Errors
///
/// `usage` for a version that is not `X.Y.Z`, a machine with no release, an unset `HOME`, or a
/// directory it cannot write; `confirmation_required` unconfirmed; `extension_incompatible`
/// for a release of another contract or one that needs a newer `hippius`; `internal` for a
/// release whose files do not match its `SHA256SUMS`, whose signature does not verify, whose
/// tarball holds what an install may not, or whose program does not answer once installed;
/// and the download's own errors.
pub(crate) fn run(
    ctx: &Context<'_>,
    extension: &Extension,
    version: Option<&str>,
) -> Result<Printed> {
    if let Some(version) = version.filter(|version| parse_version(version).is_none()) {
        return Err(Error::usage(
            format!("`--version {version}` is not a release version of the form `X.Y.Z`"),
            "pass `--version` such as `0.4.0`, or leave it out for the latest release",
        ));
    }
    let target = supported(extension, target())?;
    let dir = super::install_dir(extension).ok_or_else(|| {
        Error::usage(
            "`HOME` is not set, so the extension has no install directory",
            "set `HOME` to the user's home directory",
        )
    })?;
    check_glibc(extension, target, glibc_version())?;
    let (base, _) = releases();
    let installed = installed_version(&dir);
    if ctx.dry_run() {
        return Ok(Printed::Document(local_dry_run(
            "install_extension",
            object([
                ("extension", extension.name.into()),
                ("version", version.unwrap_or("latest").into()),
                ("target", target.into()),
                ("from", asset_url(&base, version, "").into()),
                ("path", dir.display().to_string().into()),
                ("installed", installed.into()),
                ("note", dry_run_note(version).into()),
            ]),
        )));
    }
    let release = version.map_or_else(
        || "the latest release".to_owned(),
        |version| format!("the release `{version}`"),
    );
    ctx.confirm(Question {
        action: &format!(
            "install {release} of the {} extension from `{}` into `{}`",
            extension.name,
            RELEASES.trim_end_matches("/releases"),
            dir.display()
        ),
        consequence: Some(
            "hippius then runs it for `hippius drive files` and `hippius drive key`, with the \
             profile's drive token",
        ),
    })?;
    download_and_install(ctx, extension, version, target, &dir)
}

/// What a dry run of `version`, or of the latest release, cannot know: it downloads nothing,
/// so it neither resolves the newest release nor checks that a pinned one exists.
fn dry_run_note(version: Option<&str>) -> String {
    match version {
        Some(version) => format!(
            "dry run: nothing was downloaded, so this does not check that {version} exists. The \
             install fails with a not_found error (exit 1) if it does not."
        ),
        None => "dry run: nothing was downloaded or written. The newest release is chosen when \
                 you install; use --version X.Y.Z to pin one."
            .to_owned(),
    }
}

/// The steps of [`run`] once confirmed: download and check the release, then install it.
fn download_and_install(
    ctx: &Context<'_>,
    extension: &Extension,
    version: Option<&str>,
    target: &str,
    dir: &Path,
) -> Result<Printed> {
    let cosign_found = cosign_ready()?;
    let (base, allowed) = releases();
    let fetch = |version: Option<&str>, asset: &str, max: u64, timeout: Duration| {
        download::fetch(&asset_url(&base, version, asset), &allowed, max, timeout)
    };
    let sums_bytes = fetch(version, SUMS, MAX_SMALL, SMALL_TIMEOUT)?;
    let sums = Sums::parse(&sums_bytes)?;
    let manifest_bytes = fetch(version, MANIFEST, MAX_SMALL, SMALL_TIMEOUT)?;
    sums.check(MANIFEST, &manifest_bytes)?;
    let manifest = Manifest::parse(extension, &manifest_bytes)?;
    if let Some(wanted) = version.filter(|wanted| *wanted != manifest.version) {
        return Err(Error::internal(format!(
            "the release `v{wanted}` holds the manifest of `{}`",
            manifest.version
        )));
    }
    if let Some(reason) = super::incompatibility(
        extension,
        &manifest.version,
        &manifest.contract,
        &manifest.min_host,
    ) {
        return Err(Error::extension_incompatible(
            extension.name,
            reason,
            extension.install,
        ));
    }
    // From here on the release is named by its tag: a release published since the first
    // download would otherwise mix two releases.
    let tagged = Some(manifest.version.as_str());
    let _lock = lock(dir)?;
    // Read under the lock, so a concurrent install cannot move `current` in between.
    let was = installed_version(dir);
    let signature = verify_signature(cosign_found, dir, &manifest.version, &sums_bytes, |asset| {
        fetch(tagged, asset, MAX_BUNDLE, SMALL_TIMEOUT)
    })?;
    if signature == Signature::Skipped {
        ctx.run_warning(
            "`cosign` is not installed, so the signature of the release's `SHA256SUMS` was not \
             checked, only its files against it over HTTPS; install `cosign` 3 or later, or set \
             `HIPPIUS_INSTALL_REQUIRE_COSIGN=1` to require it",
        );
    }
    let tarball = tarball_name(extension, &manifest.version, target);
    let expected = sums.digest(&tarball)?;
    let tarball_bytes = fetch(tagged, &tarball, MAX_TARBALL, TARBALL_TIMEOUT)?;
    if hippius::sha256_hex(&tarball_bytes) != expected {
        return Err(mismatch(&tarball));
    }
    let program = place(
        extension,
        dir,
        &Release {
            manifest: &manifest,
            manifest_bytes: &manifest_bytes,
            target,
            tarball: &tarball_bytes,
        },
    )?;
    let changed = was.as_deref() != Some(manifest.version.as_str());
    let mut doc = json!({
        "extension": extension.name,
        "version": manifest.version,
        "path": program.display().to_string(),
        "verified": {
            "sha256": true,
            "signature": signature.as_str(),
        },
        "was": was,
        "changed": changed,
    });
    if !changed {
        // `place` unpacks the release again and swaps it in for the same version's directory,
        // so the files are replaced, with the same release.
        doc["note"] = format!(
            "already at {}; re-verified, and its files replaced with the same release",
            manifest.version
        )
        .into();
    }
    Ok(Printed::Document(doc))
}

/// The version `current` names in `dir`, when it names one.
fn installed_version(dir: &Path) -> Option<String> {
    let link = fs::read_link(dir.join("current")).ok()?;
    let name = link.to_str()?;
    parse_version(name).map(|_| name.to_owned())
}

/// A release's `SHA256SUMS`: each file's hex SHA-256, by name.
#[derive(Debug)]
struct Sums(Vec<(String, String)>);

impl Sums {
    /// The lines `<64 hex> <name>` or `<64 hex> *<name>` of `bytes`.
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::internal("the release's `SHA256SUMS` is not text"))?;
        let mut lines = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let (digest, name) = line
                .split_once(char::is_whitespace)
                .map(|(digest, name)| (digest, name.trim_start().trim_start_matches('*')))
                .filter(|(digest, name)| {
                    digest.len() == 64
                        && digest.bytes().all(|b| b.is_ascii_hexdigit())
                        && !name.is_empty()
                })
                .ok_or_else(|| {
                    Error::internal("the release's `SHA256SUMS` has a line that is not a checksum")
                })?;
            if lines.iter().any(|(listed, _)| listed == name) {
                return Err(Error::internal(format!(
                    "the release's `SHA256SUMS` lists `{name}` twice"
                )));
            }
            lines.push((name.to_owned(), digest.to_ascii_lowercase()));
        }
        Ok(Self(lines))
    }

    /// The digest `SHA256SUMS` lists for `name`.
    fn digest(&self, name: &str) -> Result<&str> {
        self.0
            .iter()
            .find(|(listed, _)| listed == name)
            .map(|(_, digest)| digest.as_str())
            .ok_or_else(|| {
                Error::internal(format!("the release's `SHA256SUMS` does not list `{name}`"))
            })
    }

    /// Checks that `bytes`, the file `name`, has the digest `SHA256SUMS` lists for it.
    fn check(&self, name: &str, bytes: &[u8]) -> Result<()> {
        if hippius::sha256_hex(bytes) == self.digest(name)? {
            Ok(())
        } else {
            Err(mismatch(name))
        }
    }
}

/// The refusal of a downloaded file that does not match `SHA256SUMS`.
fn mismatch(name: &str) -> Error {
    Error::internal(format!(
        "`{name}` does not match the release's `SHA256SUMS`, so nothing was installed"
    ))
}

/// A release's manifest, `{"name", "version", "contract", "min_host"}`.
#[derive(Debug)]
struct Manifest {
    version: String,
    contract: Value,
    min_host: String,
}

impl Manifest {
    fn parse(extension: &Extension, bytes: &[u8]) -> Result<Self> {
        let refused = || {
            Error::internal(format!(
                "the release's `{MANIFEST}` is not the manifest of the {} extension: it needs \
                 `name` `{}`, a `version` and a `min_host` of the form `X.Y.Z`, and a `contract`",
                extension.name, extension.name
            ))
        };
        let doc: Value = serde_json::from_slice(bytes).map_err(|_| refused())?;
        let text = |field: &str| {
            doc[field]
                .as_str()
                .filter(|value| parse_version(value).is_some())
                .map(str::to_owned)
        };
        match (text("version"), text("min_host")) {
            (Some(version), Some(min_host))
                if doc["name"] == extension.name && doc["contract"].is_u64() =>
            {
                Ok(Self {
                    version,
                    contract: doc["contract"].clone(),
                    min_host,
                })
            }
            _ => Err(refused()),
        }
    }
}

/// Whether the release's signature was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signature {
    Verified,
    Skipped,
}

impl Signature {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Skipped => "skipped",
        }
    }
}

/// Whether the value of a require variable turns it on: anything but an empty value, `0`,
/// `false`, `no`, or `off`, in any letter case (as `scripts/install.sh` reads it).
fn turned_on(value: &str) -> bool {
    !matches!(
        value.to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

/// The major version `cosign version` prints on its `GitVersion:` line.
fn cosign_major(banner: &str) -> Option<u64> {
    banner.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("GitVersion:")?.trim();
        rest.trim_start_matches('v').split('.').next()?.parse().ok()
    })
}

/// Whether `cosign` 3 or later is on `PATH` to check the release's signature, before anything
/// is downloaded or written. Without `cosign` the check is skipped, unless
/// `HIPPIUS_INSTALL_REQUIRE_COSIGN` asks for it; an older `cosign` is refused.
fn cosign_ready() -> Result<bool> {
    let required = crate::context::env_os("HIPPIUS_INSTALL_REQUIRE_COSIGN")
        .and_then(|value| value.into_string().ok())
        .is_some_and(|value| turned_on(&value));
    let cosign = Path::new("cosign");
    let banner = super::scrubbed(cosign)
        .arg("version")
        .stdin(Stdio::null())
        .output();
    let Ok(banner) = banner else {
        if required {
            return Err(Error::usage(
                "`cosign` is not on `PATH`, and `HIPPIUS_INSTALL_REQUIRE_COSIGN` requires the \
                 release's signature to be checked; nothing was installed",
                "install `cosign` 3 or later, or unset `HIPPIUS_INSTALL_REQUIRE_COSIGN`",
            ));
        }
        return Ok(false);
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&banner.stdout),
        String::from_utf8_lossy(&banner.stderr)
    );
    if let Some(major) = cosign_major(&text).filter(|major| *major < 3) {
        return Err(Error::usage(
            format!(
                "`cosign` `{major}.x` cannot read the release's Sigstore bundle, which needs \
                 `cosign` 3 or later; nothing was installed"
            ),
            "upgrade `cosign` to 3 or later",
        ));
    }
    Ok(true)
}

/// Checks the Sigstore bundle of `sums` (fetched with `fetch`) with `cosign`, when
/// [`cosign_ready`] found it: the certificate must name the extension's release workflow at
/// the tag `v<version>`.
fn verify_signature(
    cosign_found: bool,
    dir: &Path,
    version: &str,
    sums: &[u8],
    fetch: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Signature> {
    if !cosign_found {
        return Ok(Signature::Skipped);
    }
    let cosign = Path::new("cosign");
    let bundle = fetch(BUNDLE)?;
    let work = private_dir(dir, &format!(".verify-{}", std::process::id()))?;
    let checked = (|| {
        write_new(&work.join(SUMS), sums, 0o600)?;
        write_new(&work.join(BUNDLE), &bundle, 0o600)?;
        let verified = super::scrubbed(cosign)
            .arg("verify-blob")
            .arg("--bundle")
            .arg(work.join(BUNDLE))
            .arg("--certificate-identity")
            .arg(format!("{SIGNER}{version}"))
            .arg("--certificate-oidc-issuer")
            .arg(ISSUER)
            .arg(work.join(SUMS))
            .stdin(Stdio::null())
            .output();
        if verified.as_ref().is_ok_and(|out| out.status.success()) {
            return Ok(Signature::Verified);
        }
        // What `cosign` said, or nothing when it could not be started.
        let said = verified
            .map(|out| String::from_utf8_lossy(&out.stderr).trim().to_owned())
            .unwrap_or_default();
        Err(Error::internal(format!(
            "the signature of the release's `SHA256SUMS` does not verify, so nothing was \
             installed: {said}"
        )))
    })();
    drop(fs::remove_dir_all(&work));
    checked
}

/// Creates `dir`, the install directory, and the directories above it under `HOME` that are
/// missing, each open to this user only; and checks that `dir` belongs to this user and makes
/// it open to no one else, as the lookup requires.
fn prepare(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    at(
        dir,
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
    )?;
    let metadata = at(dir, fs::symlink_metadata(dir))?;
    if !metadata.is_dir() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::usage(
            format!(
                "`{}` is not a directory of this user's, so hippius does not install into it",
                dir.display()
            ),
            format!("ask the user to remove `{}`", dir.display()),
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        let private = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        at(dir, private)?;
    }
    Ok(())
}

/// `result`, with an error of the file system at `path` as [`unwritable`]'s.
fn at<T>(path: &Path, result: std::io::Result<T>) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(unwritable(path, &error)),
    }
}

/// [`at`], as a member's [`Refusal::Write`].
fn written<T>(path: &Path, result: std::io::Result<T>) -> std::result::Result<T, Refusal> {
    at(path, result).map_err(Refusal::Write)
}

/// The refusal of a path the install cannot write.
fn unwritable(path: &Path, error: &std::io::Error) -> Error {
    Error::usage(
        format!("hippius cannot write `{}`: {error}", path.display()),
        "ask the user to make their home directory writable, or to set `HOME` to one that is",
    )
}

/// A new directory `name` in `dir`, open to this user only, replacing what was there.
fn private_dir(dir: &Path, name: &str) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    prepare(dir)?;
    let path = dir.join(name);
    remove_any(&path)?;
    at(&path, fs::DirBuilder::new().mode(0o700).create(&path))?;
    Ok(path)
}

/// Removes what is at `path`, a directory with its contents, a file, or a link, if anything.
fn remove_any(path: &Path) -> Result<()> {
    let directory = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
    let removed = if directory {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match removed {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(unwritable(path, &error)),
        _ => Ok(()),
    }
}

/// Writes `bytes` to the new file `path` with `mode`.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_from(path, &mut &bytes[..], mode)
}

/// Writes what `reader` holds to the new file `path` with `mode`, never through a link.
fn write_from(path: &Path, reader: &mut impl std::io::Read, mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .mode(mode)
        .open(path)
        .and_then(|mut file| std::io::copy(reader, &mut file));
    at(path, written).map(drop)
}

/// A downloaded release, checked against its `SHA256SUMS`.
#[derive(Debug)]
struct Release<'a> {
    manifest: &'a Manifest,
    manifest_bytes: &'a [u8],
    target: &'a str,
    tarball: &'a [u8],
}

/// Installs `release` into `dir` and points `current` at it; returns the program's path once
/// it answers as the extension. The caller holds `dir`'s lock ([`lock`]). Until the program
/// answers, the release it replaces, the same version installed before included, is kept
/// aside: any failure puts it and `current` back as they were.
fn place(extension: &Extension, dir: &Path, release: &Release<'_>) -> Result<PathBuf> {
    let Release {
        manifest,
        manifest_bytes,
        target,
        tarball,
    } = *release;
    let version = manifest.version.as_str();
    let current = dir.join("current");
    if fs::symlink_metadata(&current).is_ok_and(|metadata| !metadata.file_type().is_symlink()) {
        return Err(Error::usage(
            format!(
                "`{}` is not a link, so hippius does not replace it",
                current.display()
            ),
            format!("ask the user to remove `{}`", current.display()),
        ));
    }
    recover(dir);
    let pid = std::process::id();
    let partial = dir.join(format!(".{version}.partial-{pid}"));
    remove_any(&partial)?;
    let top = format!("{}-{version}-{target}", extension.binary);
    let unpacked = unpack(tarball, &top, extension.binary, &partial)
        .and_then(|()| write_new(&partial.join(MANIFEST), manifest_bytes, 0o644));
    if let Err(error) = unpacked {
        drop(remove_any(&partial));
        return Err(error);
    }
    let final_dir = dir.join(version);
    let replaced = dir.join(format!(".{version}.replaced-{pid}"));
    let kept = fs::symlink_metadata(&final_dir).is_ok();
    if kept {
        at(&final_dir, fs::rename(&final_dir, &replaced))?;
    }
    let previous = fs::read_link(&current).ok();
    let installed = at(&final_dir, fs::rename(&partial, &final_dir))
        .and_then(|()| point(dir, Path::new(version)))
        .and_then(|()| answers(extension, dir, version));
    match installed {
        Ok(program) => {
            drop(remove_any(&replaced));
            prune(dir, version, previous.as_deref());
            Ok(program)
        }
        Err(error) => {
            // Back to the release that ran before, or to none.
            drop(remove_any(&final_dir));
            drop(remove_any(&partial));
            let restored = !kept || fs::rename(&replaced, &final_dir).is_ok();
            match previous {
                Some(previous) if restored || previous != Path::new(version) => {
                    drop(point(dir, &previous));
                }
                _ => drop(remove_any(&current)),
            }
            Err(error)
        }
    }
}

/// Puts back a release an install killed while it was set aside left as `.<version>.replaced-<pid>`
/// with no `<version>` directory, so `current` finds it again; the caller holds the lock.
fn recover(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some((version, _)) = name.to_str().and_then(|name| {
            name.strip_prefix('.')
                .and_then(|name| name.split_once(".replaced-"))
        }) else {
            continue;
        };
        let restored = dir.join(version);
        if parse_version(version).is_some() && fs::symlink_metadata(&restored).is_err() {
            drop(fs::rename(entry.path(), restored));
        }
    }
}

/// The installed program of `version` in `dir`, once `current` points at it: it must be the
/// one the lookup finds, and answer `__hippius metadata` as the extension.
fn answers(extension: &Extension, dir: &Path, version: &str) -> Result<PathBuf> {
    let installed = dir.join(version).join(extension.binary);
    let found = lookup::find(extension)?;
    let program = at(&installed, fs::canonicalize(&installed))?;
    probe::describe(extension, &program, None).map_err(|problem| {
        if problem.kind == "incompatible" {
            Error::extension_incompatible(extension.name, problem.reason, extension.install)
        } else {
            Error::internal(format!(
                "the installed `{}` does not answer as the {} extension: {}",
                installed.display(),
                extension.name,
                problem.reason
            ))
        }
    })?;
    if found.as_deref() != Some(program.as_path()) {
        // A program beside `hippius` comes first, so the one installed here would not run.
        return Err(Error::usage(
            format!(
                "the {} extension `{version}` would be installed in `{}`, but hippius runs `{}` \
                 before it, so nothing was installed",
                extension.name,
                dir.display(),
                found.map_or_else(String::new, |found| found.display().to_string())
            ),
            "ask the user to remove that program, so hippius runs the installed one",
        ));
    }
    Ok(program)
}

/// Prepares `dir` ([`prepare`]) and takes its exclusive lock, held until the returned file is
/// dropped, so two installs do not unpack or prune at once: the second waits for the first.
fn lock(dir: &Path) -> Result<fs::File> {
    prepare(dir)?;
    let file = at(dir, fs::File::open(dir))?;
    let locked = rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive);
    at(dir, locked.map_err(std::io::Error::from))?;
    Ok(file)
}

/// Points the `current` link of `dir` at `version`, a name in `dir`, in one rename.
fn point(dir: &Path, version: &Path) -> Result<()> {
    let temporary = dir.join(format!(".current-{}", std::process::id()));
    remove_any(&temporary)?;
    at(&temporary, std::os::unix::fs::symlink(version, &temporary))?;
    let current = dir.join("current");
    // A link left behind by a failed rename goes with the next install's prune.
    at(&current, fs::rename(&temporary, &current))
}

/// Removes the releases in `dir` but `version` and `previous`, the one that ran before it, and
/// what a failed install left behind. A failure to remove one is left for the next install.
fn prune(dir: &Path, version: &str, previous: Option<&Path>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let leftover = name.starts_with('.')
            && [".partial", ".replaced-", ".current-", ".verify-"]
                .iter()
                .any(|mark| name.contains(mark));
        let old_release = parse_version(name).is_some()
            && name != version
            && previous.is_none_or(|previous| previous != Path::new(name));
        if leftover || old_release {
            drop(remove_any(&entry.path()));
        }
    }
}

/// Unpacks the gzip-compressed tarball `bytes` into the new directory `into`. Every member
/// must be under the one top directory `top`, which is dropped; the top directory may hold
/// only the program `binary`, `_internal/`, and `LICENSE`. A member is a regular file, a
/// directory, or a symbolic link whose target stays inside the top directory ([`link_stays_inside`]);
/// none is absolute, holds `..`, sits under a link (in any letter case, for a file system
/// that ignores it), or comes twice; nothing is written through a link; and all of them hold
/// at most [`MAX_UNPACKED`] bytes in at most [`MAX_MEMBERS`] members.
fn unpack(bytes: &[u8], top: &str, binary: &str, into: &Path) -> Result<()> {
    unpack_capped(bytes, top, binary, into, MAX_UNPACKED)
}

/// [`unpack`], with at most `cap` bytes in the members and at most `cap` plus 1 MiB of
/// decompressed tarball read at all: the headers, and the long names and PAX records `tar`
/// reads whole into memory before it yields their member, count too.
fn unpack_capped(bytes: &[u8], top: &str, binary: &str, into: &Path, cap: u64) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let refused = |why: String| tarball_refused(&why);
    let unreadable = |error: std::io::Error| refused(format!("cannot be read: {error}"));
    at(into, fs::DirBuilder::new().mode(0o755).create(into))?;
    let decompressed = Capped {
        inner: flate2::read::GzDecoder::new(bytes),
        left: cap + 1024 * 1024,
    };
    let mut archive = tar::Archive::new(decompressed);
    let entries = archive.entries().map_err(unreadable)?;
    let mut links: Vec<PathBuf> = Vec::new();
    let mut total: u64 = 0;
    let mut program = false;
    for (count, entry) in entries.enumerate() {
        if count >= MAX_MEMBERS {
            return Err(refused(format!("holds more than {MAX_MEMBERS} members")));
        }
        let mut entry = entry.map_err(unreadable)?;
        // The size as a PAX header gives it, when it does.
        total = total.saturating_add(entry.size());
        if total > cap {
            return Err(refused(format!(
                "unpacks to more than {} MiB",
                cap / (1024 * 1024)
            )));
        }
        let unpacked = Member {
            top,
            binary,
            into,
            links: &links,
        }
        .unpack(&mut entry)
        .map_err(|why| match why {
            Refusal::Archive(why) => refused(why),
            Refusal::Write(error) => error,
        })?;
        match unpacked {
            Unpacked::Link(link) => links.push(link),
            Unpacked::Program(executable) => program = executable,
            Unpacked::Other => {}
        }
    }
    if !program {
        return Err(refused(format!("has no executable `{top}/{binary}`")));
    }
    Ok(())
}

/// A reader that gives at most `left` bytes of `inner`, and then fails when `inner` has more.
#[derive(Debug)]
struct Capped<R> {
    inner: R,
    left: u64,
}

impl<R: std::io::Read> std::io::Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // One byte past the cap is read, to tell a tarball that ends there from one that does not.
        let most = usize::try_from(self.left.saturating_add(1)).unwrap_or(usize::MAX);
        let most = buf.len().min(most);
        let read = self.inner.read(&mut buf[..most])?;
        let read_u64 = read as u64;
        if read_u64 > self.left {
            return Err(std::io::Error::other(
                "it decompresses to more than the cap",
            ));
        }
        self.left -= read_u64;
        Ok(read)
    }
}

/// The refusal of a release tarball, for `why`.
fn tarball_refused(why: &str) -> Error {
    Error::internal(format!(
        "the release tarball {why}, so nothing was installed"
    ))
}

/// Why a member was not unpacked: what is wrong with the archive, or a write that failed.
#[derive(Debug)]
enum Refusal {
    Archive(String),
    Write(Error),
}

/// What a member was, once unpacked.
#[derive(Debug)]
enum Unpacked {
    /// A link, at this path below the top directory, in lower case ([`folded`]).
    Link(PathBuf),
    /// The program; whether it is executable.
    Program(bool),
    Other,
}

/// Where [`unpack`] puts members, and what it has unpacked so far.
#[derive(Debug)]
struct Member<'a> {
    top: &'a str,
    binary: &'a str,
    into: &'a Path,
    /// The links unpacked so far, in lower case.
    links: &'a [PathBuf],
}

impl Member<'_> {
    /// Unpacks `entry` as [`unpack`] says.
    fn unpack<R: std::io::Read>(
        &self,
        entry: &mut tar::Entry<'_, R>,
    ) -> std::result::Result<Unpacked, Refusal> {
        let refused = |why: String| Refusal::Archive(why);
        let Self {
            top,
            binary,
            into,
            links,
        } = *self;
        // A path that cannot be read is empty, and so outside the top directory.
        let raw = entry
            .path()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_default();
        let shown = raw.display().to_string();
        let relative = member_path(&raw, top)
            .ok_or_else(|| refused(format!("has the member `{shown}` outside `{top}/`")))?;
        let Some(first) = relative.components().next() else {
            // The top directory itself.
            return Ok(Unpacked::Other);
        };
        let first = first.as_os_str();
        if first != binary && first != "_internal" && first != "LICENSE" {
            return Err(refused(format!("has the unexpected member `{shown}`")));
        }
        let folded = folded(&relative);
        if links.iter().any(|link| folded.starts_with(link)) {
            return Err(refused(format!("has the member `{shown}` under a link")));
        }
        let path = into.join(&relative);
        let kind = entry.header().entry_type();
        let depth = relative.components().count();
        if kind.is_dir() {
            written(&path, real_dirs(into, relative.components()))?;
            return Ok(Unpacked::Other);
        }
        written(
            &path,
            real_dirs(into, relative.components().take(depth - 1)),
        )?;
        if fs::symlink_metadata(&path).is_ok() {
            return Err(refused(format!("has the member `{shown}` twice")));
        }
        if kind.is_symlink() {
            // A target that cannot be read is empty, which no link may have.
            let target = entry
                .link_name()
                .ok()
                .flatten()
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default();
            if !link_stays_inside(&relative, &target) {
                return Err(refused(format!(
                    "has the link `{shown}` to `{}`, outside the release",
                    target.display()
                )));
            }
            written(&path, std::os::unix::fs::symlink(&target, &path))?;
            return Ok(Unpacked::Link(folded));
        }
        if !kind.is_file() {
            return Err(refused(format!(
                "has the member `{shown}`, which is not a file, a directory, or a link inside it"
            )));
        }
        // Read, write, and execute for the owner as the tarball has them, and read and execute
        // for the others; never writable by them, set-user-ID, or set-group-ID.
        let mode = (entry.header().mode().unwrap_or(0o644) & 0o755) | 0o600;
        let size = entry.size();
        write_from(&path, &mut std::io::Read::by_ref(entry).take(size), mode)
            .map_err(Refusal::Write)?;
        Ok(if relative.as_os_str() == binary {
            Unpacked::Program(mode & 0o100 != 0)
        } else {
            Unpacked::Other
        })
    }
}

/// `path` in lower case, to compare members on a file system that ignores letter case.
fn folded(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

/// Creates the directories of `relative` under `into` one at a time, each a real directory:
/// a link or a file where one must go is an error, so nothing is written through a link.
fn real_dirs<'a>(
    into: &Path,
    relative: impl Iterator<Item = Component<'a>>,
) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut path = into.to_path_buf();
    for component in relative {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(std::io::Error::other(
                    "a member is in the way of a directory",
                ));
            }
            Err(_) => fs::DirBuilder::new().mode(0o755).create(&path)?,
        }
    }
    Ok(())
}

/// `path`, a member's path, below `top`, when it is there and has only plain names (a leading
/// `./` aside): no root, no `..`.
fn member_path(path: &Path, top: &str) -> Option<PathBuf> {
    let mut components = path
        .components()
        .skip_while(|component| *component == Component::CurDir);
    if components.next()? != Component::Normal(top.as_ref()) {
        return None;
    }
    let mut below = PathBuf::new();
    for component in components {
        match component {
            // `components` drops a `.` past the first component.
            Component::Normal(name) => below.push(name),
            _ => return None,
        }
    }
    Some(below)
}

/// Whether a link at `link`, a path below the top directory, to `target` resolves inside the
/// top directory: `target` is relative, its `..` all come first and never climb above it, and
/// names follow. So it only climbs through the real directories the link is in, never through
/// another link (`b -> .` then `a -> b/b/../..` would climb out), and goes down from there.
fn link_stays_inside(link: &Path, target: &Path) -> bool {
    if target.as_os_str().is_empty() {
        return false;
    }
    let mut depth = link.components().count().saturating_sub(1);
    let mut named = false;
    for component in target.components() {
        match component {
            Component::Normal(_) => named = true,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 && !named => depth -= 1,
            _ => return false,
        }
    }
    true
}

/// Refuses a program `hippius drive install` installed whose kept manifest ([`MANIFEST`],
/// beside it) speaks another contract or needs a newer `hippius`, before it runs. A program
/// with no manifest beside it, such as one put beside `hippius` by hand, is not checked here;
/// the extension checks `HIPPIUS_EXT_CONTRACT` and `HIPPIUS_EXT_VERSION` itself.
///
/// # Errors
///
/// `extension_incompatible`.
pub(crate) fn check_installed(extension: &Extension, program: &Path) -> Result<()> {
    let mut bytes = Vec::new();
    let read = fs::File::open(program.with_file_name(MANIFEST))
        .and_then(|file| file.take(MAX_SMALL).read_to_end(&mut bytes));
    let Some(manifest) = read
        .ok()
        .and_then(|_| Manifest::parse(extension, &bytes).ok())
    else {
        return Ok(());
    };
    match super::incompatibility(
        extension,
        &manifest.version,
        &manifest.contract,
        &manifest.min_host,
    ) {
        Some(reason) => Err(Error::extension_incompatible(
            extension.name,
            reason,
            extension.install,
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only `X.Y.Z` with digits is a version.
    #[test]
    fn a_version_is_three_numbers() {
        assert_eq!(parse_version("0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_version("10.20.30"), Some((10, 20, 30)));
        for bad in [
            "",
            "0.4",
            "0.4.0.1",
            "v0.4.0",
            "0.4.x",
            "0..4",
            "+1.0.0",
            "1.0.0-rc1",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    /// Linux with glibc on x86-64 and ARM64 and macOS on Apple silicon have a release; the
    /// rest are named in the refusal.
    #[test]
    fn the_target_follows_the_system() {
        assert_eq!(
            target_of("linux", "x86_64", true),
            Ok("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            target_of("linux", "aarch64", true),
            Ok("aarch64-unknown-linux-gnu")
        );
        assert_eq!(
            target_of("macos", "aarch64", false),
            Ok("aarch64-apple-darwin")
        );
        assert_eq!(
            target_of("linux", "x86_64", false),
            Err("Linux `x86_64` without glibc".to_owned())
        );
        assert_eq!(
            target_of("macos", "x86_64", false),
            Err("macOS on `x86_64`, not Apple silicon".to_owned())
        );
        assert_eq!(
            target_of("windows", "x86_64", false),
            Err("`windows` `x86_64`".to_owned())
        );
        assert_eq!(
            target_of("linux", "riscv64", true),
            Err("`linux` `riscv64`".to_owned())
        );
        assert_eq!(glibc_loader("aarch64"), "/lib/ld-linux-aarch64.so.1");
        assert_eq!(glibc_loader("x86_64"), "/lib64/ld-linux-x86-64.so.2");
        let drive = &super::super::EXTENSIONS[0];
        assert_eq!(supported(drive, Ok("x")).unwrap(), "x");
        let refused = supported(drive, Err("`windows`".to_owned())).unwrap_err();
        let why = refused.message();
        assert!(why.contains("(`windows`)"), "{why}");
        let error = unsupported(&super::super::EXTENSIONS[0], "windows x86_64");
        assert_eq!(error.code(), hippius::Code::Usage);
        assert_eq!(
            error.message(),
            "the drive extension has no frozen build for this machine (windows x86_64): builds \
             exist for Linux on `x86_64` and `aarch64` with glibc `2.35` or later, and for macOS \
             on Apple silicon"
        );
        assert_eq!(
            error.hint().unwrap(),
            "tell the user that `hippius-drive` can be built from its source at \
             https://github.com/thenervelab/hippius-drive-sdk"
        );
    }

    /// A member is below the top directory, with plain names only.
    #[test]
    fn a_member_is_below_the_top_directory() {
        let top = "hippius-drive-0.4.0-x";
        let below = |path: &str| member_path(Path::new(path), top);
        assert_eq!(
            below("hippius-drive-0.4.0-x/hippius-drive"),
            Some("hippius-drive".into())
        );
        assert_eq!(
            below("./hippius-drive-0.4.0-x/_internal/a"),
            Some("_internal/a".into())
        );
        assert_eq!(below("hippius-drive-0.4.0-x/"), Some(PathBuf::new()));
        for bad in [
            "/hippius-drive-0.4.0-x/a",
            "hippius-drive-0.4.0-x/../a",
            "hippius-drive-0.4.0-x/_internal/../../a",
            "other/a",
            "a",
        ] {
            assert_eq!(below(bad), None, "{bad}");
        }
    }

    /// A link's target stays inside the top directory, or the link is refused.
    #[test]
    fn a_link_must_stay_inside() {
        let inside =
            |link: &str, target: &str| link_stays_inside(Path::new(link), Path::new(target));
        assert!(inside(
            "_internal/Python",
            "Python.framework/Versions/3.13/Python"
        ));
        assert!(inside("_internal/a/b", "../c"));
        assert!(inside("_internal/a", "./b"));
        assert!(!inside("_internal/a", "b/b/../.."));
        assert!(!inside("_internal/a", ""));
        assert!(!inside("_internal/a/c", "../b/../.."));
        assert!(inside("_internal/a", "../hippius-drive"));
        assert!(!inside("_internal/a", "../../x"));
        assert!(!inside("_internal/a", "/etc/passwd"));
        assert!(!inside("LICENSE", "../x"));
    }

    /// `SHA256SUMS` lines read with or without the binary marker, and a file it does not list
    /// or that differs is refused.
    #[test]
    fn the_sums_list_each_file() {
        let digest = hippius::sha256_hex(b"x");
        let text = format!("{digest}  a.tar.gz\n{digest} *b.json\n\n");
        let sums = Sums::parse(text.as_bytes()).unwrap();
        assert!(sums.check("a.tar.gz", b"x").is_ok());
        assert!(sums.check("b.json", b"x").is_ok());
        assert_eq!(
            sums.check("a.tar.gz", b"y").unwrap_err().code(),
            hippius::Code::Internal
        );
        assert!(sums.digest("c").is_err());
        assert!(Sums::parse(b"nothex  a\n").is_err());
        assert!(Sums::parse(&[0xff]).is_err());
        let twice = format!("{digest}  a.tar.gz\n{digest} *a.tar.gz\n");
        let error = Sums::parse(twice.as_bytes()).unwrap_err();
        assert_eq!(
            error.message(),
            "the release's `SHA256SUMS` lists `a.tar.gz` twice"
        );
    }

    /// The require variable reads as `scripts/install.sh` reads it, and the cosign banner's
    /// major version is read from its `GitVersion` line.
    #[test]
    fn the_cosign_policy_reads_as_the_install_script() {
        for off in ["", "0", "false", "No", "OFF"] {
            assert!(!turned_on(off), "{off}");
        }
        for on in ["1", "true", "yes", "anything"] {
            assert!(turned_on(on), "{on}");
        }
        assert_eq!(cosign_major("GitVersion:    v3.1.4\nGitCommit: x"), Some(3));
        assert_eq!(cosign_major("  GitVersion: 2.4.0"), Some(2));
        assert_eq!(cosign_major("cosign"), None);
    }

    /// The manifest must name the extension and give a version, a `min_host`, and a contract.
    #[test]
    fn the_manifest_is_the_extensions() {
        let drive = &super::super::EXTENSIONS[0];
        let manifest = Manifest::parse(
            drive,
            br#"{"name":"drive","version":"0.4.0","contract":1,"min_host":"0.31.0"}"#,
        )
        .unwrap();
        assert_eq!(manifest.version, "0.4.0");
        assert_eq!(manifest.min_host, "0.31.0");
        for bad in [
            &b"not json"[..],
            br#"{"name":"other","version":"0.4.0","contract":1,"min_host":"0.31.0"}"#,
            br#"{"name":"drive","version":"0.4","contract":1,"min_host":"0.31.0"}"#,
            br#"{"name":"drive","version":"0.4.0","contract":"1","min_host":"0.31.0"}"#,
            br#"{"name":"drive","version":"0.4.0","contract":1}"#,
            b"not json",
        ] {
            assert!(Manifest::parse(drive, bad).is_err());
        }
    }

    /// `getconf GNU_LIBC_VERSION` reads as two numbers, and a Linux glibc older than the
    /// release needs is refused; macOS, an unread version, and a new enough one are not.
    #[test]
    fn an_old_glibc_is_refused() {
        assert_eq!(glibc_of(b"glibc 2.39\n"), Some((2, 39)));
        assert_eq!(glibc_of(b"musl 1.2"), None);
        assert_eq!(glibc_of(&[0xff]), None);
        let drive = &super::super::EXTENSIONS[0];
        let linux = "x86_64-unknown-linux-gnu";
        let error = check_glibc(drive, linux, Some((2, 31))).unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        let message = error.message();
        assert!(message.contains("(glibc `2.31`)"), "{message}");
        assert!(check_glibc(drive, linux, Some((2, 35))).is_ok());
        assert!(check_glibc(drive, linux, None).is_ok());
        assert!(check_glibc(drive, "aarch64-apple-darwin", Some((0, 0))).is_ok());
    }

    /// A new empty directory for a test, removed when it is dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("hippius-install-{name}-{}", std::process::id()));
            drop(fs::remove_dir_all(&path));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// A gzip-compressed tarball of `members`: a name, and the bytes of a file, `None` for a
    /// directory, or a link target after `->`.
    fn tarball(members: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, bytes) in members {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o755);
            match (bytes, name.split_once(" -> ")) {
                (None, Some((name, target))) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    builder.append_link(&mut header, name, target).unwrap();
                }
                (None, None) => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    builder.append_data(&mut header, name, &[][..]).unwrap();
                }
                (Some(bytes), _) => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(bytes.len() as u64);
                    builder.append_data(&mut header, name, *bytes).unwrap();
                }
            }
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    /// What `unpack` makes of `members` in a new directory.
    fn unpacked(members: &[(&str, Option<&[u8]>)]) -> Result<()> {
        let scratch = Scratch::new("unpack");
        unpack(
            &tarball(members),
            "t",
            "hippius-drive",
            &scratch.0.join("into"),
        )
    }

    /// A member that comes twice or sits under a link is refused, as is a file where a
    /// directory must go (a write that fails) and more members than the cap.
    #[test]
    fn an_unpack_refuses_what_an_install_may_not_hold() {
        let message = |result: Result<()>| result.unwrap_err().message().to_owned();
        let program: (&str, Option<&[u8]>) = ("t/hippius-drive", Some(b"#!/bin/sh\n"));
        assert!(unpacked(&[program]).is_ok());
        let license: (&str, Option<&[u8]>) = ("t/LICENSE", Some(b"MIT"));
        let error = message(unpacked(&[program, license, license]));
        assert!(error.contains("`t/LICENSE` twice"), "{error}");
        let error = message(unpacked(&[
            program,
            ("t/_internal/l -> .", None),
            ("t/_internal/l/x", Some(b"x")),
        ]));
        assert!(error.contains("`t/_internal/l/x` under a link"), "{error}");
        let folded = message(unpacked(&[
            program,
            ("t/_internal/a -> x", None),
            ("t/_internal/A/x", Some(b"x")),
        ]));
        assert!(
            folded.contains("`t/_internal/A/x` under a link"),
            "{folded}"
        );
        let chain = message(unpacked(&[
            program,
            ("t/_internal/b -> .", None),
            ("t/_internal/a -> b/b/b/b/../../../../..", None),
        ]));
        assert!(
            chain.contains("`t/_internal/a` to `b/b/b/b/../../../../..`, outside"),
            "{chain}"
        );
        let error = unpacked(&[
            program,
            ("t/_internal", Some(b"x")),
            ("t/_internal/x", Some(b"x")),
        ])
        .unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        let written = error.message();
        assert!(written.starts_with("hippius cannot write `"), "{written}");
        let scratch = Scratch::new("garbage");
        let garbage = unpack(b"not gzip", "t", "hippius-drive", &scratch.0.join("into"));
        assert!(message(garbage).contains("cannot be read"));
        let many: Vec<(&str, Option<&[u8]>)> = std::iter::once(program)
            .chain(std::iter::repeat_n(("t/_internal/", None), MAX_MEMBERS))
            .collect();
        let error = message(unpacked(&many));
        assert!(
            error.contains(&format!("more than {MAX_MEMBERS} members")),
            "{error}"
        );
    }

    /// The cap counts the size a PAX header gives, not the smaller one of the plain header.
    #[test]
    fn the_size_cap_reads_the_pax_size() {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let size = (MAX_UNPACKED + 1).to_string();
        builder
            .append_pax_extensions([("size", size.as_bytes())])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(0);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "t/_internal/big", &[][..])
            .unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();
        let scratch = Scratch::new("pax");
        let error = unpack(&bytes, "t", "hippius-drive", &scratch.0.join("into")).unwrap_err();
        let message = error.message();
        assert!(message.contains("unpacks to more than"), "{message}");
    }

    /// A long name or a PAX record bigger than the cap is refused once the cap is read: `tar`
    /// reads either whole into memory before it yields its member, so the decompressed bytes
    /// are capped as they are read, and nothing past the cap is held.
    #[test]
    fn an_extension_header_bigger_than_the_cap_is_refused() {
        let cap = 64 * 1024;
        let long = format!("t/_internal/{}", "a".repeat(2 * 1024 * 1024));
        let mut names = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(0);
        names.append_data(&mut header, &long, &[][..]).unwrap();
        let mut records = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        records
            .append_pax_extensions([("comment", long.as_bytes())])
            .unwrap();
        records
            .append_data(&mut header, "t/LICENSE", &[][..])
            .unwrap();
        for builder in [names, records] {
            let bytes = builder.into_inner().unwrap().finish().unwrap();
            assert!(bytes.len() < cap, "{}", bytes.len());
            let scratch = Scratch::new("bomb");
            let into = scratch.0.join("into");
            let error = unpack_capped(&bytes, "t", "hippius-drive", &into, cap as u64);
            let why = error.unwrap_err().message().to_owned();
            assert!(why.contains("decompresses to more than the cap"), "{why}");
        }
    }

    /// `remove_any` removes a directory, a file, or a link, and nothing is no error.
    #[test]
    fn remove_any_removes_what_is_there() {
        let scratch = Scratch::new("remove");
        let dir = scratch.0.join("d");
        fs::create_dir_all(dir.join("e")).unwrap();
        fs::write(scratch.0.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(&dir, scratch.0.join("l")).unwrap();
        for name in ["l", "d", "f", "none"] {
            remove_any(&scratch.0.join(name)).unwrap();
            assert!(
                fs::symlink_metadata(scratch.0.join(name)).is_err(),
                "{name}"
            );
        }
    }

    /// The manifest kept beside an installed program is checked before it runs: none, or one
    /// that fits, lets it run; one that needs a newer `hippius` does not.
    #[test]
    fn the_kept_manifest_is_checked_before_a_run() {
        let drive = &super::super::EXTENSIONS[0];
        let scratch = Scratch::new("kept");
        let program = scratch.0.join("hippius-drive");
        assert!(check_installed(drive, &program).is_ok());
        let manifest = scratch.0.join(MANIFEST);
        fs::write(
            &manifest,
            r#"{"name":"drive","version":"0.4.0","contract":1,"min_host":"0.1.0"}"#,
        )
        .unwrap();
        assert!(check_installed(drive, &program).is_ok());
        fs::write(
            &manifest,
            r#"{"name":"drive","version":"0.4.0","contract":1,"min_host":"999.0.0"}"#,
        )
        .unwrap();
        let error = check_installed(drive, &program).unwrap_err();
        assert_eq!(error.code(), hippius::Code::ExtensionIncompatible);
    }

    /// Without the test variable, releases come from GitHub, and only its hosts are allowed.
    #[test]
    fn the_releases_are_on_github() {
        let (base, allowed) = releases();
        assert_eq!(base, RELEASES);
        assert!(matches!(allowed, Allowed::GitHub));
    }
}
