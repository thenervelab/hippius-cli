//! `hippius drive install`: the drive extension's release, downloaded from a local server that
//! the debug build reads from `HIPPIUS_TEST_EXT_BASE_URL` in place of GitHub, checked against
//! its `SHA256SUMS`, and unpacked into `~/.hippius/extensions/drive` (tenets 1 and 5).
//!
//! Each release is built here: a real gzip-compressed GNU tar with a shell script for the
//! program, which answers `__hippius metadata` as the extension does. `cosign` is a script on
//! a `PATH` the test sets, or absent from it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::common::{Hippius, Home, Reply, Route, Server, route};

/// The release target of this machine, as the tarball names it.
fn target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("macos", _) => "aarch64-apple-darwin",
        _ => "x86_64-unknown-linux-gnu",
    }
}

/// The program in a release of `version`: it answers `__hippius metadata` as the extension
/// does, `__hippius schema` with one command, and anything else with an empty JSON object.
fn program(version: &str) -> String {
    program_of(version, 1)
}

/// [`program`], speaking `contract` in its metadata.
fn program_of(version: &str, contract: u64) -> String {
    format!(
        "#!/bin/sh\nif [ \"$1\" = __hippius ] && [ \"$2\" = metadata ]; then\n  printf '%s\\n' \
         '{{\"contract\":{contract},\"name\":\"drive\",\"version\":\"{version}\",\"min_host\":\"0.1.0\",\
         \"groups\":[\"files\",\"key\"],\"about\":\"x\"}}'\n  exit 0\nfi\n\
         if [ \"$1\" = __hippius ]; then\n  printf '%s\\n' \
         '{{\"commands\":[{{\"path\":[\"files\",\"list\"],\"effect\":\"read\"}}]}}'\n  \
         exit 0\nfi\nprintf '%s\\n' '{{}}'\n"
    )
}

/// A member of a test tarball.
enum Member<'a> {
    Dir(&'a str),
    File(&'a str, Vec<u8>, u32),
    Link(&'a str, &'a str),
    /// A file whose header claims `size` bytes and holds none.
    Claims(&'a str, u64),
    /// A hard link to another member.
    Hard(&'a str, &'a str),
}

/// A header named `name` byte for byte, which `tar::Builder` would refuse to write for a
/// `..` or an absolute path.
fn header(name: &str, kind: tar::EntryType, size: u64, mode: u32) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.as_gnu_mut().expect("a GNU header").name[..name.len()].copy_from_slice(name.as_bytes());
    header.set_entry_type(kind);
    header.set_size(size);
    header.set_mode(mode);
    header.set_mtime(0);
    header.set_cksum();
    header
}

/// A gzip-compressed GNU tar of `members`.
fn tarball(members: &[Member<'_>]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(gzip);
    for member in members {
        match member {
            Member::Dir(name) => {
                let header = header(name, tar::EntryType::Directory, 0, 0o755);
                builder
                    .append(&header, &[][..])
                    .expect("build the test tarball");
            }
            Member::File(name, bytes, mode) => {
                let header = header(name, tar::EntryType::Regular, bytes.len() as u64, *mode);
                builder
                    .append(&header, &bytes[..])
                    .expect("build the test tarball");
            }
            Member::Link(name, target) | Member::Hard(name, target) => {
                let kind = if matches!(member, Member::Link(..)) {
                    tar::EntryType::Symlink
                } else {
                    tar::EntryType::Link
                };
                let mut header = header(name, kind, 0, 0o777);
                header
                    .set_link_name(target)
                    .expect("build the test tarball");
                header.set_cksum();
                builder
                    .append(&header, &[][..])
                    .expect("build the test tarball");
            }
            Member::Claims(name, size) => {
                let header = header(name, tar::EntryType::Regular, *size, 0o644);
                builder
                    .append(&header, &[][..])
                    .expect("build the test tarball");
            }
        }
    }
    let mut gzip = builder.into_inner().expect("build the test tarball");
    gzip.flush().expect("build the test tarball");
    gzip.finish().expect("build the test tarball")
}

/// The top directory of the release `version`.
fn top(version: &str) -> String {
    format!("hippius-drive-{version}-{}", target())
}

/// The members of a good release of `version`, with a link inside it as a macOS build has.
fn good_members(version: &str, program: &str) -> Vec<(String, Option<Vec<u8>>, Option<String>)> {
    let top = top(version);
    vec![
        (format!("{top}/"), None, None),
        (
            format!("{top}/hippius-drive"),
            Some(program.as_bytes().to_vec()),
            None,
        ),
        (format!("{top}/_internal/"), None, None),
        (
            format!("{top}/_internal/base_library.zip"),
            Some(Vec::new()),
            None,
        ),
        (
            format!("{top}/_internal/Python"),
            None,
            Some("base_library.zip".to_owned()),
        ),
        (format!("{top}/LICENSE"), Some(b"MIT".to_vec()), None),
    ]
}

/// The tarball of a good release of `version`.
fn good_tarball(version: &str) -> Vec<u8> {
    tarball_of(version, &program(version))
}

/// The tarball of a release of `version` whose program is the script `program`.
fn tarball_of(version: &str, program: &str) -> Vec<u8> {
    let members = good_members(version, program);
    let members: Vec<Member<'_>> = members
        .iter()
        .map(|(name, bytes, link)| match (bytes, link) {
            (Some(bytes), _) => {
                let mode = if name.ends_with("/hippius-drive") {
                    0o755
                } else {
                    0o644
                };
                Member::File(name, bytes.clone(), mode)
            }
            (None, Some(target)) => Member::Link(name, target),
            (None, None) => Member::Dir(name),
        })
        .collect();
    tarball(&members)
}

/// The manifest of `version`, speaking `contract`.
fn manifest(version: &str, contract: u64) -> String {
    format!(r#"{{"name":"drive","version":"{version}","contract":{contract},"min_host":"0.1.0"}}"#)
}

fn sha256(bytes: &[u8]) -> String {
    hippius::sha256_hex(bytes)
}

/// A release on the test server: what `SHA256SUMS` lists, and what is served.
struct Release {
    version: String,
    manifest: Vec<u8>,
    tarball: Vec<u8>,
    /// `SHA256SUMS`, as served.
    sums: String,
}

impl Release {
    fn new(version: &str, manifest: &str, tarball: Vec<u8>) -> Self {
        let sums = format!(
            "{}  hippius-drive-manifest.json\n{}  hippius-drive-{version}-{}.tar.gz\n",
            sha256(manifest.as_bytes()),
            sha256(&tarball),
            target()
        );
        Self {
            version: version.to_owned(),
            manifest: manifest.as_bytes().to_vec(),
            tarball,
            sums,
        }
    }

    fn good(version: &str) -> Self {
        Self::new(version, &manifest(version, 1), good_tarball(version))
    }

    /// The routes that serve it as the latest release, `SHA256SUMS` through a redirect to its
    /// tag as GitHub does.
    fn routes(&self) -> Vec<Route> {
        let version = &self.version;
        let tagged = |asset: &str| format!("/download/v{version}/{asset}");
        let tarball = format!("hippius-drive-{version}-{}.tar.gz", target());
        vec![
            route(
                "GET",
                "/latest/download/SHA256SUMS",
                Reply::bytes(302, "text/plain", b"").header("Location", &tagged("SHA256SUMS")),
            ),
            route(
                "GET",
                &tagged("SHA256SUMS"),
                Reply::bytes(200, "text/plain", self.sums.as_bytes()),
            ),
            route(
                "GET",
                "/latest/download/hippius-drive-manifest.json",
                Reply::bytes(200, "application/json", &self.manifest),
            ),
            route(
                "GET",
                &tagged("hippius-drive-manifest.json"),
                Reply::bytes(200, "application/json", &self.manifest),
            ),
            route(
                "GET",
                &tagged("SHA256SUMS.sigstore.json"),
                Reply::bytes(200, "application/json", b"{}"),
            ),
            route(
                "GET",
                &tagged(&tarball),
                Reply::bytes(200, "application/gzip", &self.tarball),
            ),
        ]
    }

    fn serve(&self) -> Server {
        Server::start(self.routes())
    }
}

/// A directory for `PATH` holding a fake `cosign` 3 that records its arguments in `record` and
/// exits with `FAKE_COSIGN_EXIT`, or no `cosign` at all.
struct Tools {
    dir: PathBuf,
    record: PathBuf,
}

impl Tools {
    fn new(home: &Home, cosign: bool) -> Self {
        let dir = home.path().join("tools");
        fs::create_dir(&dir).expect("write the fake cosign");
        let record = home.path().join("cosign-args");
        if cosign {
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = version ]; then echo \"GitVersion:    ${{FAKE_COSIGN_VERSION:-v3.0.2}}\"; exit 0; fi\n\
                 printf '%s\\n' \"$@\" > '{}'\nexit \"${{FAKE_COSIGN_EXIT:-0}}\"\n",
                record.display()
            );
            let path = dir.join("cosign");
            fs::write(&path, script).expect("write the fake cosign");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .expect("write the fake cosign");
        }
        Self { dir, record }
    }

    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.dir.display())
    }
}

/// `hippius` installing from `server`, with `tools` on `PATH`.
fn installing(home: &Home, server: &Server, tools: &Tools) -> Hippius {
    Hippius::new(home)
        .env("HIPPIUS_TEST_EXT_BASE_URL", server.url())
        .env("PATH", &tools.path())
        .env_remove("HIPPIUS_INSTALL_REQUIRE_COSIGN")
        .env_remove("FAKE_COSIGN_EXIT")
        .env_remove("FAKE_COSIGN_VERSION")
}

fn drive_dir(home: &Home) -> PathBuf {
    home.path().join(".hippius/extensions/drive")
}

/// What `current` links to.
fn current(home: &Home) -> Option<PathBuf> {
    fs::read_link(drive_dir(home).join("current")).ok()
}

/// The names in the install directory, sorted.
fn names(home: &Home) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(drive_dir(home))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// A confirmed install verifies the release with `cosign`, unpacks it, points `current` at it,
/// keeps the manifest beside the program, and prints where it is; `hippius schema` then sees it
/// installed. The certificate `cosign` checks is the release workflow's at the very tag.
#[test]
fn a_confirmed_install_verifies_unpacks_and_links_the_release() {
    let home = Home::new();
    let release = Release::good("0.4.0");
    let server = release.serve();
    let tools = Tools::new(&home, true);
    let doc = installing(&home, &server, &tools)
        .run(&["drive", "install", "--yes"])
        .ok();
    let version_dir = drive_dir(&home).join("0.4.0");
    assert_eq!(
        doc,
        json!({
            "extension": "drive",
            "version": "0.4.0",
            "path": version_dir.join("hippius-drive").to_str().unwrap(),
            "verified": {"sha256": true, "signature": "verified"},
            "was": null,
            "changed": true,
        })
    );
    assert_eq!(current(&home), Some(PathBuf::from("0.4.0")));
    assert_eq!(names(&home), ["0.4.0", "current"]);
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&drive_dir(&home)), 0o700);
    assert_eq!(mode(&version_dir.join("hippius-drive")), 0o755);
    assert_eq!(mode(&version_dir.join("LICENSE")), 0o644);
    assert_eq!(
        fs::read_link(version_dir.join("_internal/Python")).unwrap(),
        PathBuf::from("base_library.zip")
    );
    assert_eq!(
        fs::read(version_dir.join("hippius-drive-manifest.json")).unwrap(),
        release.manifest
    );
    let args = fs::read_to_string(&tools.record).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(args[0], "verify-blob");
    assert!(
        args.contains(
            &"https://github.com/thenervelab/hippius-drive-sdk/.github/workflows/release.yml@refs/tags/v0.4.0"
        ),
        "{args:?}"
    );
    assert!(args.contains(&"https://token.actions.githubusercontent.com"));
    let schema = installing(&home, &server, &tools)
        .run(&["schema", "drive"])
        .ok();
    let entry = &schema["extensions"][0];
    assert_eq!(entry["installed"], true, "{entry}");
    assert_eq!(entry["version"], "0.4.0");
}

/// Without `cosign` the signature is skipped with a warning, the files still checked against
/// `SHA256SUMS`; `HIPPIUS_INSTALL_REQUIRE_COSIGN` makes it a refusal, and a signature `cosign`
/// rejects installs nothing.
#[test]
fn the_signature_follows_the_install_scripts_policy() {
    let home = Home::new();
    let release = Release::good("0.4.0");
    let server = release.serve();
    let without = Tools::new(&home, false);
    let run = installing(&home, &server, &without).run(&["drive", "install", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.json()["verified"]["signature"], "skipped");
    assert!(
        format!("{}{}", run.stdout(), run.stderr()).contains("`cosign` is not installed"),
        "{}",
        run.stderr()
    );
    let other = Home::new();
    let error = installing(&other, &server, &without)
        .env("HIPPIUS_INSTALL_REQUIRE_COSIGN", "1")
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("`cosign` is not on `PATH`"),
        "{error}"
    );
    assert_eq!(current(&other), None);
    // Refused before anything was downloaded or written.
    assert!(!other.path().join(".hippius").exists());
    let rejecting = Tools::new(&other, true);
    let error = installing(&other, &server, &rejecting)
        .env("FAKE_COSIGN_EXIT", "1")
        .run(&["drive", "install", "--yes"])
        .fails(1, "internal");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("the signature of the release's `SHA256SUMS` does not verify"),
        "{error}"
    );
    assert_eq!(current(&other), None);
    assert!(!drive_dir(&other).join("0.4.0").exists());
}

/// Unconfirmed where nobody can be asked, it is `confirmation_required` and sends nothing; a
/// dry run prints the plan and neither downloads nor writes.
#[test]
fn an_unconfirmed_or_dry_install_downloads_and_writes_nothing() {
    let home = Home::new();
    let server = Release::good("0.4.0").serve();
    let tools = Tools::new(&home, false);
    for variable in ["AI_AGENT", "CI"] {
        let error = installing(&home, &server, &tools)
            .env(variable, "1")
            .run(&["drive", "install"])
            .fails(2, "confirmation_required");
        assert_eq!(error["hint"], "pass `--yes` to confirm");
    }
    let doc = installing(&home, &server, &tools)
        .run(&["drive", "install", "--version", "0.4.0", "--dry-run"])
        .ok();
    assert_eq!(
        doc,
        json!({
            "dry_run": true,
            "action": "install_extension",
            "extension": "drive",
            "version": "0.4.0",
            "target": target(),
            "from": format!("{}/download/v0.4.0/", server.url()),
            "path": drive_dir(&home).to_str().unwrap(),
            "installed": null,
            "note": "dry run: nothing was downloaded, so this does not check that 0.4.0 exists. \
                     The install fails with a not_found error (exit 1) if it does not.",
        })
    );
    let latest = installing(&home, &server, &tools)
        .run(&["drive", "install", "--dry-run"])
        .ok();
    assert_eq!(latest["version"], "latest");
    assert_eq!(latest["from"], format!("{}/latest/download/", server.url()));
    assert_eq!(
        latest["note"],
        "dry run: nothing was downloaded or written. The newest release is chosen when you \
         install; use --version X.Y.Z to pin one."
    );
    assert!(server.requests().is_empty());
    assert!(!home.path().join(".hippius").exists());
    installing(&home, &server, &tools)
        .run(&["drive", "install", "--version", "0.4", "--yes"])
        .fails(2, "usage");
}

/// A manifest or tarball that does not match `SHA256SUMS`, a manifest of another contract, or
/// one that needs a newer `hippius`, installs nothing.
#[test]
fn a_release_that_does_not_check_out_installs_nothing() {
    let good = Release::good("0.4.0");
    let mut bad_tarball = Release::good("0.4.0");
    bad_tarball.tarball = good_tarball("0.4.1");
    let mut bad_manifest = Release::good("0.4.0");
    bad_manifest.manifest = manifest("0.4.0", 1).replace("0.1.0", "0.1.1").into_bytes();
    let contract = Release::new("0.4.0", &manifest("0.4.0", 2), good.tarball.clone());
    let newer = Release::new(
        "0.4.0",
        &manifest("0.4.0", 1).replace("0.1.0", "999.0.0"),
        good.tarball,
    );
    for (release, exit, code, message) in [
        (
            bad_tarball,
            1,
            "internal",
            format!(
                "`hippius-drive-0.4.0-{}.tar.gz` does not match the release's `SHA256SUMS`, so \
                 nothing was installed",
                target()
            ),
        ),
        (
            bad_manifest,
            1,
            "internal",
            "`hippius-drive-manifest.json` does not match the release's `SHA256SUMS`, so \
             nothing was installed"
                .to_owned(),
        ),
        (
            contract,
            2,
            "extension_incompatible",
            format!(
                "the drive extension `0.4.0` speaks contract 2, and hippius `{}` speaks contract \
                 1",
                env!("CARGO_PKG_VERSION")
            ),
        ),
        (
            newer,
            2,
            "extension_incompatible",
            format!(
                "the drive extension `0.4.0` needs hippius `999.0.0` or later, and this is \
                 hippius `{}`",
                env!("CARGO_PKG_VERSION")
            ),
        ),
    ] {
        let home = Home::new();
        let tools = Tools::new(&home, false);
        let server = release.serve();
        let error = installing(&home, &server, &tools)
            .run(&["drive", "install", "--yes"])
            .fails(exit, code);
        assert_eq!(error["message"], message);
        assert_eq!(current(&home), None, "{message}");
        assert!(!drive_dir(&home).join("0.4.0").exists(), "{message}");
    }
}

/// A tarball member outside the top directory, through `..`, a link out of it, a hard link,
/// an unexpected name, or more bytes than the cap, is refused, and nothing is left behind.
#[test]
fn an_unsafe_tarball_is_refused() {
    let top = top("0.4.0");
    let program = program("0.4.0").into_bytes();
    let with = |extra: Member<'_>| {
        tarball(&[
            Member::File(&format!("{top}/hippius-drive"), program.clone(), 0o755),
            extra,
        ])
    };
    let cases = [
        (
            with(Member::File(
                &format!("{top}/../evil"),
                b"x".to_vec(),
                0o644,
            )),
            format!("has the member `{top}/../evil` outside `{top}/`"),
        ),
        (
            with(Member::File("/tmp/evil", b"x".to_vec(), 0o644)),
            format!("has the member `/tmp/evil` outside `{top}/`"),
        ),
        (
            with(Member::Link(&format!("{top}/_internal/x"), "../../../etc")),
            format!("has the link `{top}/_internal/x` to `../../../etc`, outside the release"),
        ),
        (
            with(Member::Hard(&format!("{top}/_internal/x"), "/etc/passwd")),
            format!(
                "has the member `{top}/_internal/x`, which is not a file, a directory, or a link \
                 inside it"
            ),
        ),
        (
            with(Member::File(&format!("{top}/run.sh"), b"x".to_vec(), 0o755)),
            format!("has the unexpected member `{top}/run.sh`"),
        ),
        (
            with(Member::Claims(&format!("{top}/_internal/big"), 2 << 30)),
            "unpacks to more than 1024 MiB".to_owned(),
        ),
        (
            tarball(&[Member::File(
                &format!("{top}/hippius-drive"),
                program.clone(),
                0o644,
            )]),
            format!("has no executable `{top}/hippius-drive`"),
        ),
    ];
    for (tarball, why) in cases {
        let home = Home::new();
        let tools = Tools::new(&home, false);
        let server = Release::new("0.4.0", &manifest("0.4.0", 1), tarball).serve();
        let error = installing(&home, &server, &tools)
            .run(&["drive", "install", "--yes"])
            .fails(1, "internal");
        assert_eq!(
            error["message"],
            format!("the release tarball {why}, so nothing was installed")
        );
        assert_eq!(names(&home), [] as [String; 0], "{why}");
        assert!(!home.path().join("evil").exists());
    }
}

/// A redirect off the allowed hosts is refused before it is followed.
#[test]
fn a_redirect_off_the_release_hosts_is_refused() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let server = Server::start(vec![route(
        "GET",
        "/latest/download/SHA256SUMS",
        Reply::bytes(302, "text/plain", b"").header("Location", "https://evil.example/SHA256SUMS"),
    )]);
    let error = installing(&home, &server, &tools)
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`https://evil.example/SHA256SUMS` is not a GitHub release URL over HTTPS, the only \
         place hippius downloads an extension from"
    );
    assert_eq!(server.requests().len(), 1);
}

/// A home it cannot write is `usage`, naming the path, with nothing installed.
#[test]
fn a_read_only_home_is_refused() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let server = Release::good("0.4.0").serve();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let error = installing(&home, &server, &tools)
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("hippius cannot write `"),
        "{error}"
    );
    assert!(!home.path().join(".hippius").exists());
}

/// A pinned version with no release is `not_found`, as the dry run's note says, and installs
/// nothing.
#[test]
fn a_pinned_version_with_no_release_is_not_found() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let mut routes = Release::good("0.4.0").routes();
    routes.push(route(
        "GET",
        "/download/v9.9.9/SHA256SUMS",
        Reply::not_found(),
    ));
    let server = Server::start(routes);
    let error = installing(&home, &server, &tools)
        .run(&["drive", "install", "--version", "9.9.9", "--yes"])
        .fails(1, "not_found");
    assert_eq!(
        error["message"],
        format!(
            "`{}/download/v9.9.9/SHA256SUMS` is not there (404)",
            server.url()
        )
    );
    assert_eq!(current(&home), None);
}

/// Running it again upgrades: `current` moves to the new release, the one before it stays,
/// and older ones go; each upgrade names the version before it.
#[test]
fn a_rerun_upgrades_and_keeps_the_release_before() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    for (was, version) in [
        (None, "0.4.0"),
        (Some("0.4.0"), "0.5.0"),
        (Some("0.5.0"), "0.6.0"),
    ] {
        let server = Release::good(version).serve();
        let doc: Value = serde_json::from_str(
            installing(&home, &server, &tools)
                .run(&["drive", "install", "--yes"])
                .stdout(),
        )
        .unwrap();
        assert_eq!(doc["version"], version);
        assert_eq!(doc["was"], json!(was));
        assert_eq!(doc["changed"], true);
        assert!(doc.get("note").is_none(), "{doc}");
        assert_eq!(current(&home), Some(PathBuf::from(version)));
    }
    assert_eq!(names(&home), ["0.5.0", "0.6.0", "current"]);
    let server = Release::good("0.6.0").serve();
    let dry = installing(&home, &server, &tools)
        .run(&["drive", "install", "--dry-run"])
        .ok();
    assert_eq!(dry["installed"], "0.6.0");
    assert_eq!(dry["version"], "latest");
}

/// The install directory is made private when it is open to others, and a release installed
/// again replaces itself and says so; the installed extension then runs, its kept manifest
/// checked first.
#[test]
fn a_reinstall_replaces_the_release_and_it_runs() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let server = Release::good("0.4.0").serve();
    fs::create_dir_all(drive_dir(&home)).expect("lay out the install");
    fs::set_permissions(drive_dir(&home), fs::Permissions::from_mode(0o755))
        .expect("lay out the install");
    // What a killed install left behind goes with the next one's prune.
    fs::create_dir(drive_dir(&home).join(".0.3.0.partial-1")).expect("lay out the install");
    fs::create_dir(drive_dir(&home).join(".notes")).expect("lay out the install");
    let mut docs = Vec::new();
    let mut inodes = Vec::new();
    for _ in 0..2 {
        let run = installing(&home, &server, &tools).run(&[
            "drive",
            "install",
            "--version",
            "0.4.0",
            "--yes",
        ]);
        assert_eq!(run.code(), Some(0), "{}", run.stderr());
        docs.push(run.json());
        let program = drive_dir(&home).join("0.4.0/hippius-drive");
        inodes.push(fs::metadata(program).expect("installed").ino());
    }
    // The same version's files are replaced, not kept, as the second run's note says.
    assert_ne!(inodes[0], inodes[1]);
    assert_eq!(docs[0]["was"], Value::Null);
    assert_eq!(docs[0]["changed"], true);
    assert!(docs[0].get("note").is_none(), "{}", docs[0]);
    assert_eq!(docs[1]["was"], "0.4.0");
    assert_eq!(docs[1]["changed"], false);
    assert_eq!(
        docs[1]["note"],
        "already at 0.4.0; re-verified, and its files replaced with the same release"
    );
    let mode = fs::metadata(drive_dir(&home))
        .expect("installed")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert_eq!(names(&home), [".notes", "0.4.0", "current"]);
    let doc = installing(&home, &server, &tools)
        .run(&["drive", "files", "list"])
        .ok();
    assert_eq!(doc, json!({}));
}

/// A release whose manifest is of another version than the one asked for, an install
/// directory that is a link, and a `current` that is not a link install nothing; nor does a
/// `cosign` older than 3 or an unset `HOME`.
#[test]
fn an_install_refuses_a_place_or_a_release_it_cannot_trust() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let other = Release::new("0.4.0", &manifest("0.5.0", 1), good_tarball("0.5.0"));
    let error = installing(&home, &other.serve(), &tools)
        .run(&["drive", "install", "--version", "0.4.0", "--yes"])
        .fails(1, "internal");
    assert_eq!(
        error["message"],
        "the release `v0.4.0` holds the manifest of `0.5.0`"
    );
    let server = Release::good("0.4.0").serve();
    let elsewhere = home.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("lay out the install");
    fs::create_dir_all(home.path().join(".hippius/extensions")).expect("lay out the install");
    std::os::unix::fs::symlink(&elsewhere, drive_dir(&home)).expect("lay out the install");
    let error = installing(&home, &server, &tools)
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .expect("a message")
            .ends_with("is not a directory of this user's, so hippius does not install into it"),
        "{error}"
    );
    fs::remove_file(drive_dir(&home)).expect("lay out the install");
    fs::create_dir_all(drive_dir(&home).join("current")).expect("lay out the install");
    let error = installing(&home, &server, &tools)
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .expect("a message")
            .ends_with("is not a link, so hippius does not replace it"),
        "{error}"
    );
    let old = Home::new();
    let cosign = Tools::new(&old, true);
    let error = installing(&old, &server, &cosign)
        .env("FAKE_COSIGN_VERSION", "v2.4.1")
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`cosign` `2.x` cannot read the release's Sigstore bundle, which needs `cosign` 3 or \
         later; nothing was installed"
    );
    assert_eq!(current(&old), None);
    let error = installing(&old, &server, &cosign)
        .env_remove("HOME")
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert_eq!(
        error["message"],
        "`HOME` is not set, so the extension has no install directory"
    );
}

/// A release whose program does not answer, or answers with another contract, is taken out
/// again: `current` goes back to the release before it, or away when there was none.
#[test]
fn a_program_that_does_not_answer_is_rolled_back() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let broken = |version: &str| {
        Release::new(
            version,
            &manifest(version, 1),
            tarball_of(version, "#!/bin/sh\nexit 3\n"),
        )
    };
    let error = installing(&home, &broken("0.4.0").serve(), &tools)
        .run(&["drive", "install", "--yes"])
        .fails(1, "internal");
    assert!(
        error["message"]
            .as_str()
            .expect("a message")
            .contains("does not answer as the drive extension"),
        "{error}"
    );
    assert_eq!(current(&home), None);
    assert_eq!(names(&home), [] as [String; 0]);
    let run = installing(&home, &Release::good("0.4.0").serve(), &tools)
        .run(&["drive", "install", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    installing(&home, &broken("0.5.0").serve(), &tools)
        .run(&["drive", "install", "--yes"])
        .fails(1, "internal");
    assert_eq!(current(&home), Some(PathBuf::from("0.4.0")));
    let speaks_two = Release::new(
        "0.5.0",
        &manifest("0.5.0", 1),
        tarball_of("0.5.0", &program_of("0.5.0", 2)),
    );
    installing(&home, &speaks_two.serve(), &tools)
        .run(&["drive", "install", "--yes"])
        .fails(2, "extension_incompatible");
    assert_eq!(current(&home), Some(PathBuf::from("0.4.0")));
    assert_eq!(names(&home), ["0.4.0", "current"]);
}

/// A program beside `hippius` runs before the installed one, so the install says so.
#[test]
fn a_program_beside_hippius_is_named() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let bin = home.path().join("bin");
    fs::create_dir(&bin).expect("lay out the install");
    let hippius = bin.join("hippius");
    if fs::hard_link(env!("CARGO_BIN_EXE_hippius"), &hippius).is_err() {
        fs::copy(env!("CARGO_BIN_EXE_hippius"), &hippius).expect("lay out the install");
    }
    let beside = bin.join("hippius-drive");
    fs::write(&beside, program("0.3.0")).expect("lay out the install");
    fs::set_permissions(&beside, fs::Permissions::from_mode(0o755)).expect("lay out the install");
    let server = Release::good("0.4.0").serve();
    let error = Hippius::at(&hippius, &home)
        .env("HIPPIUS_TEST_EXT_BASE_URL", server.url())
        .env("PATH", &tools.path())
        .env_remove("HIPPIUS_INSTALL_REQUIRE_COSIGN")
        .run(&["drive", "install", "--yes"])
        .fails(2, "usage");
    assert!(
        error["message"]
            .as_str()
            .expect("a message")
            .contains("but hippius runs `"),
        "{error}"
    );
}

/// A release of the same version that fails once installed leaves the working copy and
/// `current` as they were; the warning about the skipped signature comes before the probe.
#[test]
fn a_failed_reinstall_keeps_the_working_copy() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let run = installing(&home, &Release::good("0.4.0").serve(), &tools)
        .run(&["drive", "install", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let broken = Release::new(
        "0.4.0",
        &manifest("0.4.0", 1),
        tarball_of("0.4.0", "#!/bin/sh\nexit 3\n"),
    );
    let run = installing(&home, &broken.serve(), &tools).run(&[
        "drive",
        "install",
        "--version",
        "0.4.0",
        "--yes",
    ]);
    assert_eq!(run.code(), Some(1), "{}", run.stderr());
    assert!(
        format!("{}{}", run.stdout(), run.stderr()).contains("`cosign` is not installed"),
        "{}",
        run.stderr()
    );
    assert_eq!(current(&home), Some(PathBuf::from("0.4.0")));
    assert_eq!(names(&home), ["0.4.0", "current"]);
    let doc = installing(&home, &broken.serve(), &tools)
        .run(&["drive", "files", "list"])
        .ok();
    assert_eq!(doc, json!({}));
}

/// Two installs at once take turns on the install directory's lock: both finish, and the
/// directory holds the one release. Both are held at the manifest, which they read before the
/// lock, until the other gets there too, so they overlap; each downloads its tarball with the
/// directory locked.
#[test]
fn two_installs_at_once_take_turns() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let home = Home::new();
    let tools = Tools::new(&home, false);
    let release = Release::good("0.4.0");
    let both_read_the_manifest = Arc::new(Barrier::new(2));
    let locked_downloads = Arc::new(AtomicUsize::new(0));
    let dir = drive_dir(&home);
    let routes: Vec<Route> = {
        let version = &release.version;
        let tarball = format!(
            "/download/v{version}/hippius-drive-{version}-{}.tar.gz",
            target()
        );
        let barrier = Arc::clone(&both_read_the_manifest);
        let locked = Arc::clone(&locked_downloads);
        let mut routes = vec![
            route(
                "GET",
                "/latest/download/hippius-drive-manifest.json",
                Reply::bytes(200, "application/json", &release.manifest).before(move || {
                    barrier.wait();
                }),
            ),
            route(
                "GET",
                &tarball,
                Reply::bytes(200, "application/gzip", &release.tarball).before(move || {
                    let file = fs::File::open(&dir).expect("open the install directory");
                    let free = rustix::fs::flock(
                        &file,
                        rustix::fs::FlockOperation::NonBlockingLockExclusive,
                    );
                    let held = free == Err(rustix::io::Errno::WOULDBLOCK);
                    assert!(held || free.is_ok(), "flock: {free:?}");
                    if held {
                        locked.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            ),
        ];
        // The first route that matches answers, so these two stand in for the release's own.
        routes.extend(release.routes());
        routes
    };
    let server = Server::start(routes);
    let codes: Vec<Option<i32>> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    installing(&home, &server, &tools)
                        .run(&["drive", "install", "--yes"])
                        .code()
                })
            })
            .collect();
        runs.into_iter()
            .map(|run| run.join().expect("an install"))
            .collect()
    });
    assert_eq!(codes, [Some(0), Some(0)]);
    assert_eq!(
        locked_downloads.load(Ordering::SeqCst),
        2,
        "each download held the lock"
    );
    assert_eq!(current(&home), Some(PathBuf::from("0.4.0")));
    assert_eq!(names(&home), ["0.4.0", "current"]);
}

/// A release an install set aside, then was killed before it put back, is put back by the
/// next install instead of pruned, so the release `current` names is there again.
#[test]
fn a_release_left_aside_by_a_killed_install_is_put_back() {
    let home = Home::new();
    let tools = Tools::new(&home, false);
    let run = installing(&home, &Release::good("0.4.0").serve(), &tools)
        .run(&["drive", "install", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    let drive = drive_dir(&home);
    fs::rename(drive.join("0.4.0"), drive.join(".0.4.0.replaced-99999"))
        .expect("lay out the install");
    let run = installing(&home, &Release::good("0.5.0").serve(), &tools)
        .run(&["drive", "install", "--yes"]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(names(&home), ["0.4.0", "0.5.0", "current"]);
}
