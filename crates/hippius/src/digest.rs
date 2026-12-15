//! The SHA-256 of bytes `hippius` sends, for a command that checks the server hashed the same
//! bytes: an App Engine compose is measured into its VM by that hash, so a compose the server
//! read differently would launch something other than the file the caller named.

use std::io::{self, Read};

use base64ct::{Base64, Base64Unpadded, Encoding as _};
use sha2::{Digest as _, Sha256};

/// Raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Computes OpenSSH's `SHA256:<unpadded_base64>` fingerprint for a standard base64 OpenSSH public
/// key blob (`AAAAC3Nza...`), returning `None` if `pubkey_blob_b64` is empty or invalid base64.
pub fn openssh_sha256_fingerprint(pubkey_blob_b64: &str) -> Option<String> {
    if pubkey_blob_b64.is_empty() {
        return None;
    }
    let raw = Base64::decode_vec(pubkey_blob_b64).ok()?;
    let digest = sha256_bytes(&raw);
    Some(format!("SHA256:{}", Base64Unpadded::encode_string(&digest)))
}

/// The SHA-256 of `bytes`, as 64 lowercase hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::encode::hex(&sha256_bytes(bytes))
}

/// Streams `reader` in 64 KiB chunks and returns its SHA-256 as 64 lowercase hex digits.
///
/// # Errors
///
/// Returns any [`io::Error`] raised by `reader`.
pub fn sha256_reader_hex(reader: &mut dyn Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out: [u8; 32] = hasher.finalize().into();
    Ok(crate::encode::hex(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailReader;

    impl Read for FailReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("boom"))
        }
    }

    #[test]
    fn sha256_is_lowercase_hex_of_the_exact_bytes() {
        // FIPS 180-2, appendix B.1, and the empty message.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_reader_hex(&mut io::Cursor::new(b"abc")).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(openssh_sha256_fingerprint(""), None);
        assert_eq!(openssh_sha256_fingerprint("%%%"), None);
        // Base64("abc") == "YWJj"; SHA256("abc") in unpadded Base64 is 43 chars starting with "ungWv48Bz+".
        let fp = openssh_sha256_fingerprint("YWJj").unwrap();
        assert_eq!(fp, "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0");
        assert!(sha256_reader_hex(&mut FailReader).is_err());
    }
}
