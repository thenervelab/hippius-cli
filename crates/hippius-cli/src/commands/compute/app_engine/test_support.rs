//! Shared synthetic SEV-SNP, signed release index, loopback HTTP, and TLS 1.3 RA-TLS test
//! fixtures for `commands::compute::app_engine` unit tests.

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use ed25519_dalek::{Signer as _, SigningKey};
use hippius::app_verify::{
    AmdRoot, Certs, ChainTime, Channel, ExpectedCompose, NonceSource, Observation, ObservedService,
    Product, ReleaseKey, TrustRoots, TrustedManifests, VerifyInput, VmId, builtin_kernel_table,
    encode_cmw_extension, hex32, manifest, report_data, spki_sha256, to_b64, unix_now_secs, verify,
};
use hippius::sha256_hex;
use serde_json::json;

use super::relay::RelayConfig;
use crate::cli::{Cli, Global};
use crate::context::Context;
use crate::output::{Mode, Terminal};
use crate::spec::Asks;

const ARK_B64: &str = "MIIDHDCCAdCgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZI\
hvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwEzERMA8GA1UEAwwIVEVTVC1BUkswHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM\
1OTU5WjATMREwDwYDVQQDDAhURVNULUFSSzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJGGulD9OXtUzGwnsZujU5\
SNJzjpYGhT0NolcGp04BVJfMEOwet2FnwM1wzhOAAYERB/rtd5Zep1vbCMCY+nIgYu4KlwEZ1dQF1P6faRyUzGMPGzWXhdyM9tl\
jsWZbAOSUxMBKBnAH8rnJlR4HydwTKK6/l7zYJS8zV4ecD38/bTE4GXaXV/T0xL1aqVmlf3wM+rrtyfoiEp82rnkklv71E/0jsP\
mkVMcR7l4cfh5iu977ALE2BIvSJG048NdZgpvENY/7pxs3cfrFONjDOM7tiJjT0BSU49iGAZzA8YEWUJWhzH1BmL5Lh5soPbqJt\
UjE4922XD2BNpQWptVEsnQFECAwEAAaMTMBEwDwYDVR0TAQH/BAUwAwEB/zBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAg\
UAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATADggEBAF0W66moaw1UshSWWBsmjXLl24L2bqKLZpn1gTOzpPUBM\
bSV90eLFgPBzgzcd5JwPe6Jc2AT2WMZDwFlBFRfiX5IU5KlEp1zsOXfgasF7FIsI9hhtiYHTnoaCJ5yAyf4219A9KULq2sIXhnh\
PxyAJBLpSb1a//MXUbP+9tAtLDlD4PqIxvl65Vt5IMOOJXErlRAZI2ivQc27mAU62idqb0GPHf/7CWOEovMdz1ejVFb8dWoHxCG\
YBUC0AsyPH+2Quc+yO2s0UFBAOo2p+L8WtmMdIfStF+5enmOiBzFWuYvmIbrN/80ahhYZ16LZYoSvTCLCmVQ5Xl0ILdwY5XUGWt\
8=";

const ASK_B64: &str = "MIIDHDCCAdCgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZI\
hvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwEzERMA8GA1UEAwwIVEVTVC1BUkswHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM\
1OTU5WjATMREwDwYDVQQDDAhURVNULUFTSzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ3oWteA7kr1O7abGYbdQN\
7D7jEbZaB0jtZ1z1HKXVSmBddU0LKRpq9ov8IEacRxg845Mmckrtx0EadrHPVU4W6FLCH+KWP5RMVpmqlDT0uVVJqRBLniNLirt\
M6cBlM27YrFMdXELeflKPHtG7u+O94XdhR+8iPNPLNgyNw5nmwCOhKsLyeRwapnogUV+9iOIBXM128871DASXkcSb44GxEAniOe\
YLqOM1wepvM38mmh+pMi51oBNqgT/0/Y7fnptdJFvGBj1wtRZn6/3Pm5KDXpcx7YZfbdxFmmHMf0fm6OrzMH9r0kJFDG+ZFjSXK\
SfZ3rWBRLXjPKt+Cs6Dh4dMUCAwEAAaMTMBEwDwYDVR0TAQH/BAUwAwEB/zBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAg\
UAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATADggEBAFl2+qwyJFa2xQVD4zlIaZ8NOH7ofHOQJl1oRa8258t0A\
uRUnovWQNLB2XM2xqmugvclsGmDJqSYpIlDf/exqgoHJaDyMxW9h86afnuBXCf5Lnk6ZwDAh6yRv8tZfjmQsfKJaTPXH8mwk41a\
75YBud6s6mgPaqiz8MQEqXLbmrm5tXm/L3Yeaz3dIH/6X55nM4k1F6OwbNuCeYalbNZB+bKO6/425tFD0ta4VXVzzoy81ckkfoo\
4VCH3iUtrfXmp0lZgzZzMyQbvjYxwV8wV0nC76g6tw53/RiFD+DTDTHKMGD6UzyOLkvPWX60p0D2BGR1nQjWbhWMXrFTsNXPdCA\
E=";

const VCEK_B64: &str = "MIIC/TCCAbGgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZ\
IhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwEzERMA8GA1UEAwwIVEVTVC1BU0swHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMj\
M1OTU5WjAUMRIwEAYDVQQDDAlURVNULVZDRUswdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQYBxmSIuDSnPsqbBEGGniUV1IC/37kR\
JuqEAVpZh/E3RhGnPNSA+c/55Fd7x1L1WPdZcRONKA3J6FNWhvxPC9OUgTrVfJs17gJjN5JwsWMPHWRPpbLdjbYPt3Z5pzG4W6j\
gaAwgZ0wEQYKKwYBBAGceAEDAQQDAgEKMBEGCisGAQQBnHgBAwIEAwIBADARBgorBgEEAZx4AQMDBAMCARcwEQYKKwYBBAGceAE\
DCAQDAgFUME8GCSsGAQQBnHgBBARCBEABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMj\
M0NTY3ODk6Ozw9Pj9AMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAICBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAICB\
QCiAwIBMAOCAQEACn9CLUMqYpO26wJxQIyF6rzkRVwcGpfyGvyqDutCjBmfopmMZLLR/4jvK9DetMNwSHCN5Nnr7M+2fe9Lp6e1\
spFlfpuIbPGYpxgJev2FbnA+no4D/aitArmFtoScZGMewF8Jfkh5eFBmxj6OGO8sRAHwEiMP1RyF4XUXwD1kC0UHpTeldgsl1SF\
QUBvB0Li6rXIHR5VaF32L1k4+tl/M61KO9QSymoo9vTgBZTXZ2Ar/7eI3Zl2ySfwQvCUDhxW+rGdclgbNYlEVjvH4loGUjxi6GW\
CSMyjX/yX0iS94HPqKp/jUuY3+/y8gpyIakR1b4mU25QA+w2gPEb2ZO8W4xw==";

/// [`VCEK_B64`] with a validity period that ended in 2021.
pub(super) const EXPIRED_VCEK_B64: &str = "MIIC/TCCAbGgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQC\
AgUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwEzERMA8GA1UEAwwIVEVTVC1BU0swHhcNMjAwMTAxMDAwMDAw\
WhcNMjEwMTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlURVNULVZDRUswdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQYBxmSIuDSnPsqbBEG\
GniUV1IC/37kRJuqEAVpZh/E3RhGnPNSA+c/55Fd7x1L1WPdZcRONKA3J6FNWhvxPC9OUgTrVfJs17gJjN5JwsWMPHWRPpbLdjbY\
Pt3Z5pzG4W6jgaAwgZ0wEQYKKwYBBAGceAEDAQQDAgEKMBEGCisGAQQBnHgBAwIEAwIBADARBgorBgEEAZx4AQMDBAMCARcwEQYK\
KwYBBAGceAEDCAQDAgFUME8GCSsGAQQBnHgBBARCBEABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSor\
LC0uLzAxMjM0NTY3ODk6Ozw9Pj9AMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAICBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZI\
AWUDBAICBQCiAwIBMAOCAQEAkfVHZDwxzewM+2Qx0r1YKtXTyKhHMeYsxMRo83mybwL0ikWJtaKOykyEb70OFXeU9ZUTKUjb7gBO\
O5yb37BDamoucPj5EPl3WK88usWof7DbVT1KVejF7pQep3Y+ins/WLBt2x4vvOaaxmqH0p6BdhnYFidT1zhd0KTJEftMg17i8c7N\
8R7BqbzBnvNgFxwZB1kKZa76i2m+G5qz6UfzGwRpQXqngJYbCwUJdM4i/8/UuoupSnfc8b5+swe30qVibr5/5okBd7mJnDY6w3dZ\
uFi56ORrBx2EakZts1BFy8+vttgLI+38RHsBiqeCTS4TNHMTPNKxUH/P4gponjzi5w==";

const VCEK_PKCS8_B64: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDyUHDIiK5CiWp0KJ1iJaq3y\
ZQNjbCxlTdb0cfjGyk0i0WUs/Igw0pF4NY8Ma5d0oyhZANiAAQYBxmSIuDSnPsqbBEGGniUV1IC/37kRJuqEAVpZh/E3RhGnPNS\
A+c/55Fd7x1L1WPdZcRONKA3J6FNWhvxPC9OUgTrVfJs17gJjN5JwsWMPHWRPpbLdjbYPt3Z5pzG4W4=";

const RATLS_PKCS8_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkOG/aMo/Iho3iFzl+BQm\
y3ESiCkOAM+9qJuazr87chihRANCAASQH1tHWgEIq1t9qRa1/Jhr4vIhlSoJDOLWk7nj7iX1QAO0hJK/kuW8nPj95fj2PrDNBZ3\
68Rl7xyeEWKS8Wodv";

const RATLS_SPKI_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEkB9bR1oBCKtbfakWtfyYa+LyIZUqCQzi1\
pO54+4l9UADtISSv5LlvJz4/eX49j6wzQWd+vEZe8cnhFikvFqHbw==";

const RATLS_CERT_B64: &str = "MIIBHTCBw6ADAgECAgEBMAoGCCqGSM49BAMCMBgxFjAUBgNVBAMMDWhpcHBpdXMtcmF0b\
HMwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAYMRYwFAYDVQQDDA1oaXBwaXVzLXJhdGxzMFkwEwYHKoZIzj0CAQYI\
KoZIzj0DAQcDQgAEkB9bR1oBCKtbfakWtfyYa+LyIZUqCQzi1pO54+4l9UADtISSv5LlvJz4/eX49j6wzQWd+vEZe8cnhFikvFq\
HbzAKBggqhkjOPQQDAgNJADBGAiEA0uyTI5E+cijLx1JYAGWWKelj8P+e7LcqDf3oj+urKMcCIQDcwPJaS0A27jLZB9Ys6zKPFY\
VUckOyMX3KRAMJ48dODQ==";

const OVMF_SHA384: &str = "9c9d75fecc5cb0f885c6d38083ba555007fa6d080ed9502b46d4bafd9b82a81e1c797c95f51f85059ef9081f057300aa";

static DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

pub(super) struct TestDir(PathBuf);

impl TestDir {
    pub(super) fn new(prefix: &str) -> Self {
        let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("hippius-{prefix}-{}-{n}", std::process::id()));
        drop(std::fs::remove_dir_all(&path));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    pub(super) fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        p
    }

    pub(super) fn write_private(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = self.write(rel, bytes);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

pub(super) fn hex_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
}

pub(super) fn b64_decode(s: &str) -> Vec<u8> {
    Base64::decode_vec(s).unwrap()
}

pub(super) fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let n = val.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else if n <= 0xff {
        out.extend_from_slice(&[0x81, u8::try_from(n).unwrap()]);
    } else {
        out.extend_from_slice(&[
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(val);
    out
}

pub(super) fn parse_cli(args: &[&str]) -> Cli {
    use clap::Parser as _;
    Cli::try_parse_from(args).unwrap()
}

pub(super) fn with_ctx<T>(
    global: &Global,
    mode: Mode,
    asks: Asks,
    f: impl FnOnce(&Context<'_>) -> T,
) -> T {
    let terminal = Terminal::detect();
    let ctx = Context::new(global, &terminal, mode, &[], asks);
    f(&ctx)
}

pub(super) fn synthetic_ovmf() -> Vec<u8> {
    const PAGE: usize = 4096;
    let mut img = vec![0_u8; PAGE];
    let meta_at = 0x100_usize;
    let sections: [(u32, u32, u32); 5] = [
        (0x0080_0000, 4096, 1),
        (0x0080_1000, 4096, 2),
        (0x0080_2000, 4096, 3),
        (0x0080_3000, 4096, 4),
        (0x0080_4000, 4096, 0x10),
    ];
    let meta_size = 16 + sections.len() * 12;
    img[meta_at..meta_at + 4].copy_from_slice(b"ASEV");
    img[meta_at + 4..meta_at + 8].copy_from_slice(&u32::try_from(meta_size).unwrap().to_le_bytes());
    img[meta_at + 8..meta_at + 12].copy_from_slice(&1_u32.to_le_bytes());
    img[meta_at + 12..meta_at + 16]
        .copy_from_slice(&u32::try_from(sections.len()).unwrap().to_le_bytes());
    for (idx, &(gpa, size, kind)) in sections.iter().enumerate() {
        let p = meta_at + 16 + idx * 12;
        img[p..p + 4].copy_from_slice(&gpa.to_le_bytes());
        img[p + 4..p + 8].copy_from_slice(&size.to_le_bytes());
        img[p + 8..p + 12].copy_from_slice(&kind.to_le_bytes());
    }
    let guids: [([u8; 16], u32); 3] = [
        (
            [
                0xde, 0x71, 0xf7, 0x00, 0x7e, 0x1a, 0xcb, 0x4f, 0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f,
                0xb4, 0x4e,
            ],
            0xffff_e000,
        ),
        (
            [
                0x1f, 0x37, 0x55, 0x72, 0x3b, 0x3a, 0x04, 0x4b, 0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8,
                0xd4, 0x54,
            ],
            0x0080_4100,
        ),
        (
            [
                0x66, 0x65, 0x88, 0xdc, 0x4a, 0x98, 0x98, 0x47, 0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf,
                0x67, 0xcc,
            ],
            u32::try_from(PAGE - meta_at).unwrap(),
        ),
    ];
    let mut entries = Vec::new();
    for (guid, val) in guids {
        entries.extend_from_slice(&val.to_le_bytes());
        entries.extend_from_slice(&22_u16.to_le_bytes());
        entries.extend_from_slice(&guid);
    }
    let footer_at = PAGE - 32 - 18;
    let table_start = footer_at - entries.len();
    img[table_start..footer_at].copy_from_slice(&entries);
    img[footer_at..footer_at + 2]
        .copy_from_slice(&u16::try_from(entries.len() + 18).unwrap().to_le_bytes());
    img[footer_at + 2..footer_at + 18].copy_from_slice(&[
        0xde, 0x82, 0xb5, 0x96, 0xb2, 0x1f, 0xf7, 0x45, 0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08,
        0x2d,
    ]);
    img
}

fn openssl_dgst(hash_flag: &str, key_pem: &Path, msg: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(["dgst", hash_flag, "-sign"])
        .arg(key_pem)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(msg).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    out.stdout
}

fn pem_block(label: &str, b64: &str) -> String {
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
}

fn write_p384_der_sig_le(der: &[u8], out: &mut [u8]) {
    assert_eq!(der[0], 0x30);
    let body = &der[2..2 + usize::from(der[1])];
    assert_eq!(body[0], 0x02);
    let r_len = usize::from(body[1]);
    let r_raw = &body[2..2 + r_len];
    let rest = &body[2 + r_len..];
    assert_eq!(rest[0], 0x02);
    let s_raw = &rest[2..2 + usize::from(rest[1])];
    for (raw_int, dst_off) in [(r_raw, 0_usize), (s_raw, 72_usize)] {
        let trimmed = raw_int.strip_prefix(&[0x00]).unwrap_or(raw_int);
        let mut be = [0_u8; 48];
        be[48 - trimmed.len()..].copy_from_slice(trimmed);
        for i in 0..48 {
            out[dst_off + i] = be[47 - i];
        }
    }
}

pub(crate) struct AttestedEnv {
    pub(super) dir: TestDir,
    pub(super) compose_path: PathBuf,
    pub(super) compose_yaml: String,
    pub(super) compose_sha: String,
    pub(super) compose_sha_bytes: [u8; 32],
    pub(super) owner_key_path: PathBuf,
    pub(super) secrets_path: PathBuf,
    pub(crate) ovmf: Vec<u8>,
    pub(super) ovmf_path: PathBuf,
    pub(super) ovmf_sha: String,
    pub(super) manifest_bytes: Vec<u8>,
    pub(super) manifest_path: PathBuf,
    pub(super) manifest_sha: String,
    pub(super) index_bytes: Vec<u8>,
    pub(super) head_bytes: Vec<u8>,
    pub(super) index_path: PathBuf,
    pub(super) release_key: ReleaseKey,
    pub(super) release_pub_hex: String,
    pub(crate) roots: TrustRoots,
    pub(super) ark_der: Vec<u8>,
    pub(super) ask_der: Vec<u8>,
    pub(crate) vcek_der: Vec<u8>,
    pub(super) spki_der: Vec<u8>,
    pub(super) spki_sha256: [u8; 32],
    pub(super) ratls_cert_pem: PathBuf,
    pub(super) bare_cert_pem: PathBuf,
    pub(super) ratls_key_pem: PathBuf,
    vcek_key_pem: PathBuf,
    pub(crate) measurement: [u8; 48],
}

fn build_manifest_and_index(
    dir: &TestDir,
    ovmf_sha: &str,
    ovmf_url: &str,
) -> (Vec<u8>, String, Vec<u8>, Vec<u8>, ReleaseKey, String) {
    let (kt, _) = builtin_kernel_table().unwrap();
    let k_sha = &kt.kernels[0].kernel_sha256;
    let m_bytes = serde_json::to_vec(&json!({
        "schema": "hippius.app-image-manifest.v1",
        "image": "hippius-app-ubuntu-24.04",
        "bake_id": "bake-1",
        "guest_release": 1,
        "distro": "ubuntu-24.04",
        "ovmf": { "url": ovmf_url, "sha256": ovmf_sha, "sha384": OVMF_SHA384 },
        "kernel": { "url": "http://127.0.0.1:9/vmlinuz", "sha256": k_sha },
        "initrd": {
            "url": "http://127.0.0.1:9/initrd",
            "sha256": "33".repeat(32),
            "base_initrd_sha256": "44".repeat(32),
            "release_cpio_sha256": "55".repeat(32),
        },
        "rootfs": {
            "img_url": "http://127.0.0.1:9/r.img",
            "img_sha256": "66".repeat(32),
            "verity_url": "http://127.0.0.1:9/r.verity",
            "verity_sha256": "77".repeat(32),
            "verity_root": "88".repeat(32),
        },
        "cmdline_template_v": 1,
        "guest_features": 1,
        "policy": "0x30000",
        "vmpl": 0,
        "min_tcb": {},
        "kernel_meta": { "version": "6.8.0-146.146", "config_sha256": "99".repeat(32) },
        "runner": {
            "version": "hippius-app-runner/0.1.0",
            "compose_grammar": 1,
            "transform": 1,
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "engine": { "docker": "27.3.1", "containerd": "1.7.23", "compose": "2.29.7" },
        "published_at": "2026-12-01T00:00:00Z",
    }))
    .unwrap();
    let m_sha = sha256_hex(&m_bytes);
    let (idx_bytes, head_bytes, rel_key, rel_hex) = sign_index_docs(dir, &[m_sha.as_str()], &[]);
    (m_bytes, m_sha, idx_bytes, head_bytes, rel_key, rel_hex)
}

pub(super) fn sign_index_docs(
    dir: &TestDir,
    manifest_shas: &[&str],
    revoked: &[String],
) -> (Vec<u8>, Vec<u8>, ReleaseKey, String) {
    sign_index_docs_at_seq(dir, 0x19, 1, manifest_shas, revoked)
}

pub(super) fn sign_index_docs_at_seq(
    dir: &TestDir,
    key_seed_byte: u8,
    seq: u64,
    manifest_shas: &[&str],
    revoked: &[String],
) -> (Vec<u8>, Vec<u8>, ReleaseKey, String) {
    let rel_sk = SigningKey::from_bytes(&[key_seed_byte; 32]);
    let rel_hex = hex_of(rel_sk.verifying_key().as_bytes());
    let key_id = sha256_hex(rel_sk.verifying_key().as_bytes());
    dir.write("release.pub", format!("{rel_hex}\n").as_bytes());
    let entries = manifest_shas
        .iter()
        .map(|sha| {
            let sig = rel_sk.sign(&manifest::signed_message(&hex32(sha).unwrap()));
            manifest::Entry {
                manifest_sha256: (*sha).to_owned(),
                key_id: key_id.clone(),
                signature_b64: to_b64(&sig.to_bytes()),
            }
        })
        .collect();
    let idx_bytes = serde_json::to_vec(&manifest::Index {
        schema: "hippius.app-image-index.v1".to_owned(),
        entries,
    })
    .unwrap();
    let entries_sha = sha256_hex(&idx_bytes);
    let issued_at = unix_now_secs().unwrap();
    let rev_bytes: Vec<[u8; 32]> = revoked.iter().map(|r| hex32(r).unwrap()).collect();
    let msg =
        manifest::head_signed_message(seq, &hex32(&entries_sha).unwrap(), issued_at, &rev_bytes);
    let sig = rel_sk.sign(&msg);
    let head_bytes = serde_json::to_vec(&json!({
        "schema": "hippius.app-image-index-head.v1",
        "seq": seq,
        "entries_sha256": entries_sha,
        "revoked": revoked,
        "issued_at": issued_at,
        "key_id": key_id,
        "signature_b64": to_b64(&sig.to_bytes()),
    }))
    .unwrap();
    let rel_key = ReleaseKey::from_hex(&rel_hex).unwrap();
    (idx_bytes, head_bytes, rel_key, rel_hex)
}

fn sign_raw_snp_report(vcek_key_pem: &Path, measurement: [u8; 48], rd: [u8; 64]) -> Vec<u8> {
    let mut raw = vec![0_u8; 0x4a0];
    raw[0x00..0x04].copy_from_slice(&3_u32.to_le_bytes());
    raw[0x08..0x10].copy_from_slice(&0x3_0000_u64.to_le_bytes());
    raw[0x34..0x38].copy_from_slice(&1_u32.to_le_bytes());
    let tcb = [10_u8, 0, 0, 0, 0, 0, 23, 84];
    for off in [0x38_usize, 0x180, 0x1e0, 0x1f0] {
        raw[off..off + 8].copy_from_slice(&tcb);
    }
    raw[0x188] = 0x19;
    raw[0x189] = 0x11;
    raw[0x50..0x90].copy_from_slice(&rd);
    raw[0x90..0xc0].copy_from_slice(&measurement);
    for i in 0..64 {
        raw[0x1a0 + i] = u8::try_from(i + 1).unwrap();
    }
    let der_sig = openssl_dgst("-sha384", vcek_key_pem, &raw[..0x2a0]);
    write_p384_der_sig_le(&der_sig, &mut raw[0x2a0..]);
    raw
}

impl AttestedEnv {
    pub(crate) fn new(prefix: &str) -> Self {
        let dir = TestDir::new(prefix);
        let seed = [0x07_u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let owner_pub = hex_of(sk.verifying_key().as_bytes());
        let owner_key_path =
            dir.write_private("owner.key", format!("{}\n", hex_of(&seed)).as_bytes());
        let secrets_path =
            dir.write_private("secrets.json", br#"{"DB_PASSWORD":"top-secret-val"}"#);
        let compose_yaml = format!(
            "x-hippius:\n  version: 1\n  secrets:\n    - \"DB_PASSWORD\"\n  secrets_source: \
             \"owner\"\n  logs: \"owner\"\n  owner_keys:\n    - \"ed25519:{owner_pub}\"\n  \
             guest_socket:\n    web:\n      quote: true\nservices:\n  web:\n    image: \
             \"nginx@sha256:{}\"\n    secrets:\n      - \"DB_PASSWORD\"\n",
            "11".repeat(32)
        );
        let compose_sha = sha256_hex(compose_yaml.as_bytes());
        let compose_sha_bytes = hex32(&compose_sha).unwrap();
        let compose_path = dir.write("compose.yaml", compose_yaml.as_bytes());

        let ovmf = synthetic_ovmf();
        let ovmf_sha = sha256_hex(&ovmf);
        let ovmf_path = dir.write("ovmf.fd", &ovmf);
        let (manifest_bytes, manifest_sha, index_bytes, head_bytes, release_key, release_pub_hex) =
            build_manifest_and_index(&dir, &ovmf_sha, "http://127.0.0.1:9/ovmf.fd");
        let manifest_path = dir.write("manifest.json", &manifest_bytes);
        dir.write(&format!("manifests/{manifest_sha}.json"), &manifest_bytes);
        let index_path = dir.write("index.json", &index_bytes);
        dir.write("index-head.json", &head_bytes);

        let (ark_der, ask_der, vcek_der) = (
            b64_decode(ARK_B64),
            b64_decode(ASK_B64),
            b64_decode(VCEK_B64),
        );
        let roots = TrustRoots::from_roots(vec![AmdRoot {
            product: Product::Genoa,
            ark_der: ark_der.clone(),
            ask_der: ask_der.clone(),
        }]);
        let vcek_key_pem = dir.write_private(
            "vcek.pem",
            pem_block("PRIVATE KEY", VCEK_PKCS8_B64).as_bytes(),
        );
        let ratls_key_pem = dir.write_private(
            "ratls.key",
            pem_block("PRIVATE KEY", RATLS_PKCS8_B64).as_bytes(),
        );
        let bare_cert_pem = dir.write(
            "ratls-bare.crt",
            pem_block("CERTIFICATE", RATLS_CERT_B64).as_bytes(),
        );
        let spki_der = b64_decode(RATLS_SPKI_B64);
        let spki_sha = spki_sha256(&spki_der);

        let mut env = Self {
            dir,
            compose_path,
            compose_yaml,
            compose_sha,
            compose_sha_bytes,
            owner_key_path,
            secrets_path,
            ovmf,
            ovmf_path,
            ovmf_sha,
            manifest_bytes,
            manifest_path,
            manifest_sha,
            index_bytes,
            head_bytes,
            index_path,
            release_key,
            release_pub_hex,
            roots,
            ark_der,
            ask_der,
            vcek_der,
            spki_der,
            spki_sha256: spki_sha,
            ratls_cert_pem: bare_cert_pem.clone(),
            bare_cert_pem,
            ratls_key_pem,
            vcek_key_pem,
            measurement: [0; 48],
        };
        env.measurement = env.discover_measurement();
        env.ratls_cert_pem = env.write_cert_with_boot_ext();
        env
    }

    fn discover_measurement(&self) -> [u8; 48] {
        let probe = self.http_evidence(&[1; 32], "running", true);
        let (kt, kt_sha) = builtin_kernel_table().unwrap();
        let manifests = TrustedManifests::pinned(
            std::slice::from_ref(&self.manifest_sha),
            std::slice::from_ref(&self.manifest_bytes),
        )
        .unwrap();
        let verdict = verify(&VerifyInput {
            evidence_json: &probe,
            nonce: [1; 32],
            nonce_source: NonceSource::Caller,
            channel: Channel::Http,
            expected_compose: ExpectedCompose::Bytes(self.compose_yaml.as_bytes()),
            manifests: &manifests,
            ovmf_images: std::slice::from_ref(&self.ovmf),
            fetched_vceks: &[],
            roots: &self.roots,
            chain_time: ChainTime::Recorded,
            kernel_table: &kt,
            kernel_table_sha256: &kt_sha,
            allow_unknown_kernel: false,
        });
        let reason = verdict.reason.unwrap();
        let hex96 = &reason.split("digest ").nth(1).unwrap()[..96];
        let mut out = [0_u8; 48];
        for (i, pair) in hex96.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        out
    }

    pub(super) fn cmdline(&self) -> String {
        format!(
            "console=ttyS0,115200 boot=hippius-golden dm-verity.root={} \
             systemd.import_credentials=no hippius.app=v1 \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key ia32_emulation=0 \
             sysctl.kernel.sysrq=0 hippius.compose_sha256={} \
             hippius.vm_id=vm-1a2b hippius.lease_id=lease-1",
            "88".repeat(32),
            self.compose_sha
        )
    }

    pub(super) fn obs_cbor(state: &str) -> Vec<u8> {
        let services = if state == "running" {
            vec![ObservedService {
                name: "web".to_owned(),
                image_digest: [0x11; 32],
                status: "running".to_owned(),
            }]
        } else {
            Vec::new()
        };
        Observation {
            state: state.to_owned(),
            runner: "hippius-app-runner/0.1.0".to_owned(),
            transform_v: 1,
            services,
            foreign: 0,
        }
        .encode()
        .unwrap()
    }

    pub(crate) fn sign_report(&self, rd: [u8; 64]) -> Vec<u8> {
        sign_raw_snp_report(&self.vcek_key_pem, self.measurement, rd)
    }

    pub(crate) fn sign_report_with_measurement(
        &self,
        measurement: [u8; 48],
        rd: [u8; 64],
    ) -> Vec<u8> {
        sign_raw_snp_report(&self.vcek_key_pem, measurement, rd)
    }

    fn certs_field(&self, inline_vcek: bool) -> Certs {
        Certs {
            vcek_der_b64: inline_vcek.then(|| to_b64(&self.vcek_der)),
            ask_der_b64: Some(to_b64(&self.ask_der)),
            ark_der_b64: Some(to_b64(&self.ark_der)),
        }
    }

    pub(super) fn http_evidence(
        &self,
        nonce: &[u8; 32],
        state: &str,
        inline_vcek: bool,
    ) -> Vec<u8> {
        let obs = Self::obs_cbor(state);
        let vm = VmId::parse("vm-1a2b").unwrap();
        let rd = report_data::app_evidence(nonce, &vm, &self.compose_sha_bytes, &obs).unwrap();
        let report = self.sign_report(rd);
        serde_json::to_vec(&json!({
            "format": "hippius.app-evidence.v1",
            "nonce_hex": hex_of(nonce),
            "vm_id": "vm-1a2b",
            "compose_sha256": self.compose_sha,
            "measured_cmdline": self.cmdline(),
            "vcpus": 2,
            "manifest_sha256": self.manifest_sha,
            "report_b64": to_b64(&report),
            "certs": self.certs_field(inline_vcek),
            "compose_b64": to_b64(self.compose_yaml.as_bytes()),
            "observation_cbor_b64": to_b64(&obs),
        }))
        .unwrap()
    }

    pub(super) fn ratls_evidence(
        &self,
        nonce: &[u8; 32],
        state: &str,
        inline_vcek: bool,
    ) -> Vec<u8> {
        let obs = Self::obs_cbor(state);
        let vm = VmId::parse("vm-1a2b").unwrap();
        let rd =
            report_data::app_ra_tls(nonce, &self.spki_sha256, &vm, &self.compose_sha_bytes, &obs)
                .unwrap();
        let report = self.sign_report(rd);
        serde_json::to_vec(&json!({
            "format": "hippius.app-evidence.v1",
            "nonce_hex": hex_of(nonce),
            "spki_sha256": hex_of(&self.spki_sha256),
            "vm_id": "vm-1a2b",
            "compose_sha256": self.compose_sha,
            "measured_cmdline": self.cmdline(),
            "vcpus": 2,
            "manifest_sha256": self.manifest_sha,
            "report_b64": to_b64(&report),
            "certs": self.certs_field(inline_vcek),
            "observation_cbor_b64": to_b64(&obs),
        }))
        .unwrap()
    }

    pub(super) fn write_cert_with_boot_ext(&self) -> PathBuf {
        let boot_ev = self.ratls_evidence(&[0_u8; 32], "starting", true);
        let extn_val = encode_cmw_extension(&boot_ev).unwrap();
        let oid = [0x67, 0x81, 0x05, 0x05, 0x04, 0x09];
        let ext_entry = tlv(0x30, &[tlv(0x06, &oid), tlv(0x04, &extn_val)].concat());
        let sig_alg = tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let cn_attr = tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"hippius-ratls")].concat(),
        );
        let name = tlv(0x30, &tlv(0x31, &cn_attr));
        let validity = tlv(
            0x30,
            &[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")].concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[0x02])),
                tlv(0x02, &[0x01]),
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                self.spki_der.clone(),
                tlv(0xa3, &tlv(0x30, &ext_entry)),
            ]
            .concat(),
        );
        let sig = openssl_dgst("-sha256", &self.ratls_key_pem, &tbs);
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&sig);
        let cert_der = tlv(0x30, &[tbs, sig_alg, tlv(0x03, &sig_bits)].concat());
        self.dir.write(
            "ratls-ext.crt",
            pem_block("CERTIFICATE", &to_b64(&cert_der)).as_bytes(),
        )
    }

    pub(super) fn relay_cfg(&self, api_url: &str, evidence_port: u16) -> RelayConfig {
        let cfg_text = format!(
            "[profiles.default]\napi_url = \"{api_url}\"\ntoken = \
             \"tok_unit_0123456789abcdef0123456789ab\"\ntoken_origin = \"{api_url}\"\n"
        );
        let cfg_path = self.dir.write_private("config.toml", cfg_text.as_bytes());
        RelayConfig {
            release_keys: vec![self.release_key.clone()],
            roots: self.roots.clone(),
            evidence_port,
            poll_gap: Duration::from_millis(5),
            pre_keep_pause: Duration::from_millis(5),
            config_path: Some(cfg_path),
        }
    }

    pub(super) fn workload_quote(&self, user_data: &[u8]) -> Vec<u8> {
        let obs = Self::obs_cbor("running");
        let vm = VmId::parse("vm-1a2b").unwrap();
        let rd =
            report_data::app_workload_quote(&vm, &self.compose_sha_bytes, "web", user_data, &obs)
                .unwrap();
        let report = self.sign_report(rd);
        serde_json::to_vec(&json!({
            "format": "hippius.app-workload-quote.v1",
            "vm_id": "vm-1a2b",
            "compose_sha256": self.compose_sha,
            "service": "web",
            "user_data_b64": to_b64(user_data),
            "measured_cmdline": self.cmdline(),
            "vcpus": 2,
            "manifest_sha256": self.manifest_sha,
            "report_b64": to_b64(&report),
            "certs": self.certs_field(true),
            "observation_cbor_b64": to_b64(&obs),
        }))
        .unwrap()
    }
}

pub(super) fn extract_nonce(target: &str) -> [u8; 32] {
    let hex_str = target.split("nonce=").nth(1).unwrap();
    hex32(&hex_str[..64]).unwrap()
}

fn read_http_req(sock: &mut TcpStream) -> Option<(String, String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = sock.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..hdr_end]).unwrap().to_owned();
    let mut parts = head.lines().next().unwrap().split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let target = parts.next().unwrap().to_owned();
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = buf[hdr_end + 4..].to_vec();
    while body.len() < cl {
        let n = sock.read(&mut tmp).unwrap();
        body.extend_from_slice(&tmp[..n]);
    }
    Some((method, target, head, body))
}

/// `connection` is the `Connection` header. A mock that closes the socket after one answer
/// must say `close`, or the client may reuse the connection before it sees it closed.
fn write_http_resp(
    sock: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    connection: &str,
) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",
        body.len()
    );
    drop(sock.write_all(head.as_bytes()));
    drop(sock.write_all(body));
    drop(sock.flush());
}

pub(super) type ApiHandler = dyn Fn(&str, &str) -> (u16, &'static str, Vec<u8>) + Send + Sync;

pub(super) struct ApiMock {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ApiMock {
    pub(super) fn start(handler: Arc<ApiHandler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let (method, target, head, _) = read_http_req(&mut sock).unwrap();
                let drf_406 = head.lines().any(|l| {
                    l.trim()
                        .eq_ignore_ascii_case("accept: application/octet-stream")
                });
                let (status, ctype, body) = if drf_406 {
                    (
                        406,
                        "application/json",
                        br#"{"detail":"Could not satisfy the request Accept header."}"#.to_vec(),
                    )
                } else {
                    handler(&method, &target)
                };
                write_http_resp(&mut sock, status, ctype, &body, "close");
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(super) fn port(&self) -> u16 {
        self.addr.port()
    }
}

pub(super) fn start_relay_api(
    fx: &Arc<AttestedEnv>,
    app_reply: Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
) -> ApiMock {
    let fx_api = Arc::clone(fx);
    ApiMock::start(Arc::new(move |_, target| match target {
        t if t.ends_with("/index.json") => (200, "application/json", fx_api.index_bytes.clone()),
        t if t.ends_with("/index-head.json") => {
            (200, "application/json", fx_api.head_bytes.clone())
        }
        t if t.ends_with(&format!("/{}.json", fx_api.manifest_sha)) => {
            (200, "application/json", fx_api.manifest_bytes.clone())
        }
        t if t.ends_with(&format!("/artefacts/{}", fx_api.ovmf_sha)) => {
            (200, "application/octet-stream", fx_api.ovmf.clone())
        }
        _ => (200, "application/json", app_reply()),
    }))
}

impl Drop for ApiMock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        drop(TcpStream::connect(self.addr));
        if let Some(j) = self.join.take() {
            j.join().unwrap();
        }
    }
}

const PY_TLS_PROXY: &str = r#"
import socket, ssl, sys, threading
cert, key, bport = sys.argv[1], sys.argv[2], int(sys.argv[3])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(32)
print(srv.getsockname()[1], flush=True)
def pipe(src, dst):
    try:
        while True:
            d = src.recv(16384)
            if not d:
                break
            dst.sendall(d)
    except Exception:
        pass
    finally:
        try: dst.shutdown(socket.SHUT_RDWR)
        except Exception: pass
        try: dst.close()
        except Exception: pass
while True:
    try:
        raw, _ = srv.accept()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["hippius-evidence/1"])
        ctx.load_cert_chain(cert, key)
        tls = ctx.wrap_socket(raw, server_side=True)
        up = socket.create_connection(("127.0.0.1", bport), timeout=5)
        threading.Thread(target=pipe, args=(tls, up), daemon=True).start()
        threading.Thread(target=pipe, args=(up, tls), daemon=True).start()
    except Exception:
        pass
"#;

pub(super) type TlsHandler =
    dyn Fn(usize, &str, &str, &[u8]) -> Option<(u16, Vec<u8>)> + Send + Sync;

pub(super) struct TlsMock {
    port: u16,
    backend_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    child: Child,
    join: Option<JoinHandle<()>>,
}

impl TlsMock {
    pub(super) fn start(cert_pem: &Path, key_pem: &Path, handler: Arc<TlsHandler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let mut conn_idx = 0_usize;
            while let Ok((mut sock, _)) = listener.accept() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let idx = conn_idx;
                conn_idx += 1;
                let h = Arc::clone(&handler);
                std::thread::spawn(move || {
                    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    while let Some((method, target, _, body)) = read_http_req(&mut sock) {
                        let Some((status, resp)) = h(idx, &method, &target, &body) else {
                            break;
                        };
                        write_http_resp(&mut sock, status, "application/json", &resp, "keep-alive");
                    }
                });
            }
        });
        let mut child = Command::new("python3")
            .args(["-I", "-u", "-c", PY_TLS_PROXY])
            .arg(cert_pem)
            .arg(key_pem)
            .arg(backend_addr.port().to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port = line.trim().parse::<u16>().unwrap();
        Self {
            port,
            backend_addr,
            stop,
            child,
            join: Some(join),
        }
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for TlsMock {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
        self.stop.store(true, Ordering::Relaxed);
        drop(TcpStream::connect(self.backend_addr));
        if let Some(j) = self.join.take() {
            j.join().unwrap();
        }
    }
}
