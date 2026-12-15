//! `hippius compute ssh-keys`: the stored SSH keys, and the public key file a launch installs.

use std::path::Path;

use base64ct::{Base64, Encoding as _};
use hippius::routes::compute;
use hippius::{Error, Request, Result, phrase};
use serde_json::json;

use crate::cli::SshKeys;
use crate::commands::{Input, Printed, list, print_body, print_body_or};
use crate::context::{Context, Gate};

pub(super) fn ssh_keys(ctx: &Context<'_>, command: &SshKeys) -> Result<Printed> {
    match command {
        SshKeys::List(args) => list::run(
            ctx,
            &ctx.load_authed_client()?,
            &Request::to(&compute::SSH_KEYS, []).about("list the SSH keys"),
            args,
        ),
        SshKeys::Get { key_id } => {
            let request = Request::to(&compute::SSH_KEY, [key_id])
                .about(format!("get the SSH key `{key_id}`"))
                .listed_by("hippius compute ssh-keys list");
            print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
        }
        SshKeys::Create {
            name,
            public_key_file,
        } => {
            let public_key = read_public_key(public_key_file, "--public-key-file")?;
            let request =
                Request::to(&compute::SSH_KEY_CREATE, []).json(&compute::SshKeyCreateBody {
                    name,
                    public_key: &public_key,
                });
            let request = request.about(format!("store the SSH key {}", phrase::quote(name)));
            let client = ctx.load_authed_client()?;
            print_body(ctx, &client, &request, Gate::Confirm { consequence: None })
        }
        SshKeys::Delete { key_id } => {
            let request = Request::to(&compute::SSH_KEY_DELETE, [key_id])
                .listed_by("hippius compute ssh-keys list")
                .about(format!("delete the SSH key `{key_id}`"));
            let gate = Gate::Confirm {
                consequence: Some(SSH_KEY_KEPT),
            };
            let done = json!({ "id": key_id, "deleted": true });
            print_body_or(ctx, &ctx.load_authed_client()?, &request, gate, done)
        }
    }
}

/// The public key in the file `flag` names (or stdin for `-`), for `ssh-keys create` and
/// `vms create`. A private key is refused before anything is sent: the obvious mistake is
/// passing `~/.ssh/id_ed25519` instead of `~/.ssh/id_ed25519.pub`, and that would hand the
/// private key to the server. Errors name the file and the flag, and never quote what the
/// file holds. Only a line in the OpenSSH public key format ([`is_public_key`]) is sent: any
/// other one-line file, such as a token, would otherwise reach the server, whose refusal
/// echoes it on stderr. A symlink is followed: dotfile managers link `~/.ssh/*.pub`. Its
/// target must be a regular file other than the config or an AWS file, and the format check
/// refuses whatever else a link may point to.
pub(in crate::commands) fn read_public_key(path: &Path, flag: &'static str) -> Result<String> {
    let input = Input {
        path,
        flag,
        what: "public key",
    };
    let text = input.read_text_following_links(MAX_PUBLIC_KEY_FILE_BYTES)?;
    let key = text.trim();
    if key.contains("PRIVATE KEY") {
        return Err(Error::usage(
            format!("{} holds a private key, which is never sent", input.name()),
            format!(
                "pass the public key file next to it to `{flag}`, such as `~/.ssh/id_ed25519.pub`"
            ),
        ));
    }
    if key.lines().count() != 1 || !is_public_key(key) {
        return Err(Error::usage(
            format!(
                "{} does not hold a public key: a public key is one line in the OpenSSH format, \
                 such as `ssh-ed25519 AAAA... user@host`",
                input.name()
            ),
            format!("pass the `.pub` file to `{flag}`, such as `~/.ssh/id_ed25519.pub`"),
        ));
    }
    if !is_whole_key(key) {
        return Err(Error::usage(
            format!(
                "{} holds a public key that is cut short or damaged: its base64 does not decode \
                 to a whole key of the type its first word names",
                input.name()
            ),
            format!(
                "pass the whole `.pub` file that `ssh-keygen` wrote to `{flag}`, or run \
                 `ssh-keygen -y -f <private key file>` to write it again"
            ),
        ));
    }
    Ok(key.to_owned())
}

/// The largest public key file read, in bytes: an OpenSSH RSA key of 16384 bits is under
/// 3 KiB.
const MAX_PUBLIC_KEY_FILE_BYTES: u64 = 64 * 1024;

/// The key types OpenSSH writes as the first word of a `.pub` file (`ssh-keygen -t`, and the
/// `-sk` types of a security key), each with the number of wire-format fields its key blob
/// holds after the type name: RFC 4253 section 6.6 (`ssh-rsa`: e, n; `ssh-dss`: p, q, g, y),
/// RFC 5656 section 3.1 (ECDSA: the curve, the point), RFC 8709 section 4 (Ed25519: the
/// point), and OpenSSH's PROTOCOL.u2f (`sk-` types: those of the plain type, then the
/// application).
const PUBLIC_KEY_TYPES: [(&str, usize); 8] = [
    ("ssh-ed25519", 1),
    ("ssh-rsa", 2),
    ("ssh-dss", 4),
    ("ecdsa-sha2-nistp256", 2),
    ("ecdsa-sha2-nistp384", 2),
    ("ecdsa-sha2-nistp521", 2),
    ("sk-ssh-ed25519@openssh.com", 2),
    ("sk-ecdsa-sha2-nistp256@openssh.com", 3),
];

/// The number of fields after the type name in a key blob of type `kind`, or `None` for a
/// type not in [`PUBLIC_KEY_TYPES`].
fn fields_after_type(kind: &str) -> Option<usize> {
    PUBLIC_KEY_TYPES
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|&(_, fields)| fields)
}

/// Whether `line` is an OpenSSH public key: a key type of [`PUBLIC_KEY_TYPES`], then the key
/// in base64, then an optional comment.
pub(in crate::commands) fn is_public_key(line: &str) -> bool {
    let mut words = line.split_ascii_whitespace();
    let (Some(kind), Some(blob)) = (words.next(), words.next()) else {
        return false;
    };
    fields_after_type(kind).is_some()
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Whether the base64 of `line`, a line [`is_public_key`] passed, decodes to a whole key of
/// the type its first word names, in the wire format of RFC 4253 section 6.6
/// (<https://www.rfc-editor.org/rfc/rfc4253#section-6.6>) and its successors: a run of
/// strings, each a 4-byte big-endian length and that many bytes, that ends where the blob does,
/// starts with the key type, and has as many fields after it as that type has, none empty. An
/// Ed25519 key's point is 32 bytes. A key cut short in a copy and paste, such as
/// `ssh-rsa AAAA`, fails here and is refused before it is stored or installed on a VM that
/// could then not be reached. The numbers inside are not checked: that a key is on its curve
/// or its modulus is sound is for `sshd` to judge.
fn is_whole_key(line: &str) -> bool {
    // A missing word reads as empty, which decodes to no field and fails the type check.
    let mut words = line.split_ascii_whitespace();
    let (kind, blob) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let Ok(blob) = Base64::decode_vec(blob) else {
        return false;
    };
    let Some(fields) = wire_strings(&blob) else {
        return false;
    };
    let point_fits = !kind.contains("ed25519") || fields.get(1).is_some_and(|p| p.len() == 32);
    fields.first() == Some(&kind.as_bytes())
        && fields_after_type(kind).is_some_and(|after| fields.len() == 1 + after)
        && fields.iter().all(|field| !field.is_empty())
        && point_fits
}

/// The strings of an SSH wire-format blob, each a 4-byte big-endian length and that many
/// bytes, or `None` when the last one runs past the end or bytes are left over.
fn wire_strings(mut blob: &[u8]) -> Option<Vec<&[u8]>> {
    let mut fields = Vec::new();
    while !blob.is_empty() {
        let (length, rest) = blob.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        if length > rest.len() {
            return None;
        }
        let (field, rest) = rest.split_at(length);
        fields.push(field);
        blob = rest;
    }
    Some(fields)
}

/// What an SSH key delete leaves, for its question and `hippius api`'s.
pub(crate) const SSH_KEY_KEPT: &str = "a VM that has it keeps it";

#[cfg(test)]
mod tests {
    use super::*;

    /// Public keys `ssh-keygen` wrote for these tests, from private keys that were then
    /// deleted, and wire blobs built by hand for the types it no longer makes.
    const WHOLE: [&str; 9] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG7XjWrsBnxUM8Bin4IQxFduK1PR35sXqBVitvPt3Dyd me@laptop",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJN4U1FPZDjmI7opZr9kbXwvaA/CMeyVaYH+odKVb24D9+GpvIKYdsG2FokWPjhrPsXJXfweDCimww6RF4HPd35kgNbPf9zJkoTd3v/BcVLqYV7ot9X7n0QvwKhBPwdqftw3uCzA3d3J06vOxm57MgNHGWWM2u2g/8/Q0SaJmW6w== me@laptop",
        "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBGECWvSk8iAIOaATD7L5u6JcZ8KCcb/rsBcbi/uKe+DVYX/DXTpINlq1h5WIbIMfQzuWHpBQVsAz2vAnVSugF07BdArUTlGVIdltva8q1vOVFvo3/M36VX5CwyBDeK3eoQ== me@laptop",
        "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFpR9+eKqDpkwAgJorEF2Jp86fUw64hMDdWk5p/61Epo1joiokNVO3yadZdGcodVsCRAUX5wpNvNJgsHcNHZfl/2QH0HTgvSEP5DMHDVmmCXMnBMwl66/EogcpPMlISnLsm5qbdIAf5Ce2+JKOSGvHmf2zvFDqvt9IqHZccxzI/X5d/Gw== me@laptop",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABHNzaDo=",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
        "ssh-dss AAAAB3NzaC1kc3MAAAABAQAAAAECAAAAAQMAAAABBA==",
        "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEc3NoOg==",
    ];

    /// Issue 176: a key cut short, or one whose blob names another type, passes the format
    /// check and fails the whole-key check.
    #[test]
    fn issue_176_a_truncated_key_is_not_whole() {
        for key in WHOLE {
            assert!(is_public_key(key) && is_whole_key(key), "{key}");
        }
        for cut in [
            "ssh-rsa AAAA",
            // The type alone.
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
            // One byte short of the 32-byte point: the last length runs past the end.
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            // A 31-byte point.
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAHwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            // An Ed25519 point under an `ssh-rsa` first word.
            "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
            // An RSA key missing its modulus.
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB",
            // Cut inside the base64, so it is not whole base64.
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJN4U1FPZDjmI7opZr9kbXwvaA/CMe",
            // Base64 without its padding.
            "ssh-rsa AAAAB3NzaC1yc2EAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            // A type with a whole blob of another: `ssh-rsa` with two fields, one empty.
            "ssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAQE=",
            // No blob, and nothing at all.
            "ssh-ed25519",
            "",
            // A whole key of a type OpenSSH does not write.
            "ssh-foo AAAAB3NzaC1yc2EAAAADAQABAAAAAgDF",
            // A DSA key missing y.
            "ssh-dss AAAAB3NzaC1kc3MAAAABAQAAAAECAAAAAQM=",
        ] {
            assert!(!is_whole_key(cut), "{cut}");
        }
    }

    #[test]
    fn wire_strings_end_where_the_blob_does() {
        assert_eq!(wire_strings(&[]), Some(vec![]));
        assert_eq!(
            wire_strings(&[0, 0, 0, 1, b'a', 0, 0, 0, 0]),
            Some(vec![&b"a"[..], &b""[..]])
        );
        for bad in [
            &[0, 0, 0][..],
            &[0, 0, 0, 2, b'a'],
            &[0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(wire_strings(bad), None, "{bad:?}");
        }
    }
}
