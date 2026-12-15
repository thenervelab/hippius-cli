//! The drive extension's Homebrew formula generator, `scripts/brew-formula-drive.sh`, against
//! a fixture SHA256SUMS and the formula it must print, and the manual workflow that runs it.

use std::process::{Command, Output};

use crate::support::TempDir;
use crate::workflow;

const GENERATOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/brew-formula-drive.sh"
);

/// A SHA256SUMS of an extension release, version 1.2.3, one distinct hash for each of the three
/// targets the release builds: macOS on Apple silicon, and glibc Linux on arm64 and `x86_64`. It
/// builds no Intel macOS target.
const SUMS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/scripts/SHA256SUMS-drive"
);

/// The formula the generator prints for version 1.2.3 and [`SUMS`]. Regenerate it with
/// `scripts/brew-formula-drive.sh 1.2.3 crates/hippius-cli/tests/scripts/SHA256SUMS-drive >
/// crates/hippius-cli/tests/scripts/hipc-drive.rb`, and read the diff before committing it.
const FORMULA: &str = include_str!("hipc-drive.rb");

fn generate(version: &str, sums: &str) -> Output {
    Command::new("/bin/bash")
        .arg(GENERATOR)
        .args([version, sums])
        .output()
        .expect("run the formula generator")
}

#[test]
fn the_drive_formula_matches_the_checked_in_one() {
    let out = generate("1.2.3", SUMS);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    assert_eq!(
        String::from_utf8(out.stdout).expect("the formula is UTF-8"),
        FORMULA,
        "the formula changed: regenerate tests/scripts/hipc-drive.rb as its doc comment says"
    );
}

/// The formula is `hipc-drive`, depends on this tap's `hippius`, installs the one-directory
/// build into libexec with the executable linked into bin, and each platform gets its own
/// target's tarball and hash (glibc on Linux). macOS needs Apple silicon, as the release
/// builds no Intel macOS target, and the formula names none.
#[test]
fn the_drive_formula_installs_the_onedir_build_per_platform() {
    assert!(
        FORMULA.contains("\nclass HipcDrive < Formula\n"),
        "{FORMULA}"
    );
    assert!(
        FORMULA.contains("\n  depends_on \"thenervelab/tap/hippius\"\n"),
        "{FORMULA}"
    );
    assert!(
        FORMULA.contains(
            "    libexec.install \"hipc-drive\", \"_internal\"\n    \
             bin.install_symlink libexec/\"hipc-drive\"\n"
        ),
        "{FORMULA}"
    );
    assert!(
        !FORMULA
            .lines()
            .any(|line| line.trim_start().starts_with("version ")),
        "{FORMULA}"
    );
    let desc = FORMULA
        .lines()
        .find_map(|line| line.strip_prefix("  desc \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("a desc line");
    assert!(desc.len() <= 80, "{desc}");
    assert!(!desc.to_lowercase().starts_with("hipc"), "{desc}");
    let url = |target: &str| {
        format!(
            "url \"https://github.com/thenervelab/hippius-drive-sdk/releases/download/v1.2.3/\
             hipc-drive-1.2.3-{target}.tar.gz\""
        )
    };
    let sha = |hash: char| format!("sha256 \"{}\"", hash.to_string().repeat(64));
    let mac = &FORMULA[FORMULA.find("  on_macos do\n").expect("the macOS block")..];
    let mac: Vec<&str> = mac.lines().skip(1).take(3).map(str::trim).collect();
    assert_eq!(
        mac,
        [
            "depends_on arch: :arm64".to_owned(),
            url("aarch64-apple-darwin"),
            sha('a')
        ]
    );
    assert!(!FORMULA.contains("x86_64-apple-darwin"), "{FORMULA}");
    let linux = &FORMULA[FORMULA.find("  on_linux do\n").expect("the Linux block")..];
    for (arch, target, hash) in [
        ("on_intel", "x86_64-unknown-linux-gnu", 'b'),
        ("on_arm", "aarch64-unknown-linux-gnu", 'c'),
    ] {
        let at = linux.find(&format!("    {arch} do\n")).expect("the arch");
        let lines: Vec<&str> = linux[at..].lines().skip(1).take(2).map(str::trim).collect();
        assert_eq!(lines, [url(target), sha(hash)]);
    }
}

/// The three targets the release builds are enough, and each is needed: an Intel macOS line
/// in SHA256SUMS changes nothing, and a missing one prints no formula (below).
#[test]
fn three_targets_make_the_drive_formula() {
    let dir = TempDir::new();
    let sums = std::fs::read_to_string(SUMS).expect("read the fixture");
    assert_eq!(sums.lines().count(), 3);
    let more = dir.path().join("more");
    let intel = format!(
        "{}  hipc-drive-1.2.3-x86_64-apple-darwin.tar.gz\n",
        "d".repeat(64)
    );
    std::fs::write(&more, sums + &intel).expect("write the sums");
    let out = generate("1.2.3", more.to_str().expect("a UTF-8 path"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), FORMULA);
}

#[test]
fn a_bad_version_or_drive_sums_file_prints_no_formula() {
    let dir = TempDir::new();
    let missing = dir.path().join("SHA256SUMS");
    let partial = dir.path().join("partial");
    let sums = std::fs::read_to_string(SUMS).expect("read the fixture");
    let lines: Vec<&str> = sums
        .lines()
        .filter(|line| !line.ends_with("aarch64-unknown-linux-gnu.tar.gz"))
        .collect();
    assert_eq!(lines.len(), 2);
    std::fs::write(&partial, lines.join("\n") + "\n").expect("write the partial sums");
    let missing = missing.to_str().expect("a UTF-8 path");
    let partial = partial.to_str().expect("a UTF-8 path");
    for (version, sums, message) in [
        ("v1.2.3", SUMS, "not a version: v1.2.3"),
        // Another version's sums name other tarballs.
        (
            "1.2.4",
            SUMS,
            "no single well-formed line for hipc-drive-1.2.4-",
        ),
        ("1.2.3", missing, "cannot read"),
        (
            "1.2.3",
            partial,
            "no single well-formed line for hipc-drive-1.2.3-aarch64-unknown-linux-gnu",
        ),
    ] {
        let out = generate(version, sums);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{version} {sums}: {stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(out.stdout.is_empty(), "{version} {sums}");
    }
}

/// The formula is written by a workflow started by hand, which checks the release's signature,
/// writes the formula, and uploads it as an artifact; nothing in it holds a tap token or
/// pushes, until the tap push is wired as the hippius release's is.
#[test]
fn the_drive_formula_workflow_is_manual_and_pushes_nothing() {
    let flow = workflow::load(".github/workflows/drive-formula.yml");
    let on = &flow["on"];
    assert!(!on["workflow_dispatch"]["inputs"]["version"].is_badvalue());
    assert!(on["push"].is_badvalue() && on["pull_request"].is_badvalue());
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/workflows/drive-formula.yml"
    ))
    .expect("read the workflow");
    for absent in ["HOMEBREW_TAP_TOKEN", "secrets.", "git push"] {
        assert!(!text.contains(absent), "the workflow names {absent}");
    }
    for present in [
        "scripts/brew-formula-drive.sh",
        "cosign verify-blob",
        "actions/upload-artifact@",
    ] {
        assert!(text.contains(present), "the workflow lacks {present}");
    }
}
