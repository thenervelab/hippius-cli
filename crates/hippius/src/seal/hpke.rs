//! RFC 9180 Base-mode (`mode = 0x00`) Hybrid Public Key Encryption (HPKE):
//! `DHKEM(X25519, HKDF-SHA256)` (`0x0020`) + `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305`
//! (`0x0003`).
//!
//! Bit-for-bit compatible with `hpke 0.12` / `kbs_core::crypto::hpke_seal_raw` in
//! `hippius-compute`, verified against the official RFC 9180 test vector for
//! `(mode=0x00, kem_id=0x0020, kdf_id=0x0001, aead_id=0x0003)`.
//!
//! X25519 is curve25519-dalek's: ring computes it only for a key it generates itself, short of
//! its deprecated test-only random source. HKDF, HMAC and ChaCha20-Poly1305 are ring's.

#![forbid(unsafe_code)]

use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk};
use ring::hmac::{self, HMAC_SHA256};
use zeroize::Zeroizing;

/// RFC 9180 KEM ID for `DHKEM(X25519, HKDF-SHA256)`.
pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;

/// RFC 9180 KDF ID for `HKDF-SHA256`.
pub const KDF_HKDF_SHA256: u16 = 0x0001;

/// RFC 9180 AEAD ID for `ChaCha20Poly1305`.
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

/// RFC 9180 Base mode identifier (`mode_base = 0x00`).
pub const MODE_BASE: u8 = 0x00;

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

/// `b"KEM" || u16be(0x0020)` per RFC 9180 section 4.1.
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];

/// `b"HPKE" || u16be(0x0020) || u16be(0x0001) || u16be(0x0003)` per RFC 9180 section 5.1.
const HPKE_SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03];

struct ExpandLen(usize);

impl KeyType for ExpandLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// RFC 9180 section 4 `LabeledExtract(salt, label, ikm)`.
fn labeled_extract(salt: &[u8], suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0_u8; 32];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let key = hmac::Key::new(HMAC_SHA256, effective_salt);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(HPKE_VERSION_LABEL);
    ctx.update(suite_id);
    ctx.update(label);
    ctx.update(ikm);
    let tag = ctx.sign();
    let mut prk = Zeroizing::new([0_u8; 32]);
    prk.copy_from_slice(tag.as_ref());
    prk
}

/// RFC 9180 section 4 `LabeledExpand(prk, label, info, L)`.
fn labeled_expand(
    prk_bytes: &[u8; 32],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) {
    let out_len = u16::try_from(out.len()).expect("HPKE LabeledExpand length fits u16");
    let len_be = out_len.to_be_bytes();
    let prk = Prk::new_less_safe(HKDF_SHA256, prk_bytes);
    let info_parts = [&len_be[..], HPKE_VERSION_LABEL, suite_id, label, info];
    let okm = prk
        .expand(&info_parts, ExpandLen(out.len()))
        .expect("HPKE LabeledExpand output length <= 255 * 32");
    okm.fill(out)
        .expect("HPKE LabeledExpand buffer matches ExpandLen");
}

/// Computes the 32-byte X25519 public key corresponding to `sk`.
pub fn x25519_public_from_secret(sk: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*sk).to_bytes()
}

/// Deterministically derives an X25519 keypair `(sk, pk)` from `ikm` per RFC 9180 section 7.1.3
/// `DeriveKeyPair(ikm)`.
pub fn derive_x25519_keypair(ikm: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let dkp_prk = labeled_extract(&[], &KEM_SUITE_ID, b"dkp_prk", ikm);
    let mut sk = Zeroizing::new([0_u8; 32]);
    labeled_expand(&dkp_prk, &KEM_SUITE_ID, b"sk", &[], &mut *sk);
    let pk = x25519_public_from_secret(&sk);
    (sk, pk)
}

/// RFC 7748 `X25519(sk, peer_pub)`, refusing an all-zero result as RFC 9180 section 7.1.4
/// requires: a low-order `peer_pub` gives it whatever the secret, so the shared secret would
/// carry no contribution from `sk`.
fn x25519_dh(sk: &[u8; 32], peer_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let dh = Zeroizing::new(MontgomeryPoint(*peer_pub).mul_clamped(*sk).to_bytes());
    // Whether the result is zero depends only on `peer_pub` (it is zero exactly when
    // `peer_pub` has low order, for every clamped `sk`), so branching on it reveals nothing of
    // `sk`.
    if dh.iter().fold(0_u8, |acc, byte| acc | byte) == 0 {
        return Err("HPKE X25519 key agreement rejected low-order public key".to_owned());
    }
    Ok(dh)
}

/// RFC 9180 section 4.1 `ExtractAndExpand(dh, kem_context)`.
fn dhkem_extract_and_expand(
    dh: &[u8; 32],
    enc: &[u8; 32],
    pk_rm: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut kem_context = [0_u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_rm);
    let eae_prk = labeled_extract(&[], &KEM_SUITE_ID, b"eae_prk", dh);
    let mut shared_secret = Zeroizing::new([0_u8; 32]);
    labeled_expand(
        &eae_prk,
        &KEM_SUITE_ID,
        b"shared_secret",
        &kem_context,
        &mut *shared_secret,
    );
    shared_secret
}

/// RFC 9180 section 5.1 Base-mode `KeySchedule` returning `(key_32, base_nonce_12)`.
fn key_schedule_base(shared_secret: &[u8; 32], info: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let psk_id_hash = labeled_extract(&[], &HPKE_SUITE_ID, b"psk_id_hash", &[]);
    let info_hash = labeled_extract(&[], &HPKE_SUITE_ID, b"info_hash", info);
    let mut ks_context = [0_u8; 65];
    ks_context[0] = MODE_BASE;
    ks_context[1..33].copy_from_slice(&*psk_id_hash);
    ks_context[33..65].copy_from_slice(&*info_hash);

    let secret = labeled_extract(shared_secret, &HPKE_SUITE_ID, b"secret", &[]);
    let mut key = Zeroizing::new([0_u8; 32]);
    let mut base_nonce = [0_u8; 12];
    labeled_expand(&secret, &HPKE_SUITE_ID, b"key", &ks_context, &mut *key);
    labeled_expand(
        &secret,
        &HPKE_SUITE_ID,
        b"base_nonce",
        &ks_context,
        &mut base_nonce,
    );
    (key, base_nonce)
}

fn seal_with_ephemeral(
    recipient_pub: &[u8; 32],
    ephemeral_sk: &[u8; 32],
    info: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; 32], Vec<u8>), String> {
    let enc = x25519_public_from_secret(ephemeral_sk);
    let dh = x25519_dh(ephemeral_sk, recipient_pub)?;
    let shared_secret = dhkem_extract_and_expand(&dh, &enc, recipient_pub);
    let (key, base_nonce) = key_schedule_base(&shared_secret, info);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key)
        .expect("32-byte ChaCha20-Poly1305 key is always valid");
    let aead = LessSafeKey::new(unbound);
    let mut ct = Vec::with_capacity(plaintext.len() + 16);
    ct.extend_from_slice(plaintext);
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(base_nonce),
        Aad::from(aad),
        &mut ct,
    )
    .expect("ChaCha20-Poly1305 single-shot seal cannot fail");
    Ok((enc, ct))
}

/// Seals `plaintext` to `recipient_pub` using RFC 9180 Base-mode `DHKEM(X25519, HKDF-SHA256)` +
/// `HKDF-SHA256` + `ChaCha20Poly1305`, returning `(enc_32, ciphertext_with_tag)`.
///
/// # Errors
///
/// Returns an error if OS randomness fails or `recipient_pub` is a low-order X25519 point yielding
/// an all-zero shared secret.
pub fn single_shot_seal(
    recipient_pub: &[u8; 32],
    info: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; 32], Vec<u8>), String> {
    let eph_sk = Zeroizing::new(crate::app_verify::fetch::draw_nonce()?);
    single_shot_seal_deterministic(recipient_pub, &eph_sk, info, plaintext, aad)
}

/// Deterministic variant of [`single_shot_seal`] using an explicit 32-byte ephemeral scalar
/// `ephemeral_sk` (for RFC 9180 known-answer vector verification).
///
/// # Errors
///
/// Returns an error if `recipient_pub` is a low-order X25519 point yielding an all-zero shared
/// secret.
pub fn single_shot_seal_deterministic(
    recipient_pub: &[u8; 32],
    ephemeral_sk: &[u8; 32],
    info: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; 32], Vec<u8>), String> {
    seal_with_ephemeral(recipient_pub, ephemeral_sk, info, plaintext, aad)
}

/// Opens an RFC 9180 Base-mode `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` + `ChaCha20Poly1305`
/// ciphertext `(enc, ciphertext)` under `recipient_sk`, `info`, and `aad`.
///
/// # Errors
///
/// Returns an error if `enc` is a low-order X25519 point or ChaCha20-Poly1305 authentication fails.
pub fn single_shot_open(
    recipient_sk: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let pk_rm = x25519_public_from_secret(recipient_sk);
    let dh = x25519_dh(recipient_sk, enc)?;
    let shared_secret = dhkem_extract_and_expand(&dh, enc, &pk_rm);
    let (key, base_nonce) = key_schedule_base(&shared_secret, info);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key)
        .expect("32-byte ChaCha20-Poly1305 key is always valid");
    let aead = LessSafeKey::new(unbound);
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let Ok(pt) = aead.open_in_place(
        Nonce::assume_unique_for_key(base_nonce),
        Aad::from(aad),
        &mut buf,
    ) else {
        return Err("HPKE AEAD authentication failed".to_owned());
    };
    let pt_len = pt.len();
    buf.truncate(pt_len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::hex;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    /// Official RFC 9180 Base-mode test vector for `kem_id=0x0020`, `kdf_id=0x0001`,
    /// `aead_id=0x0003` (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`).
    #[test]
    fn rfc9180_base_x25519_hkdf_sha256_chacha20poly1305_vector() {
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let ikm_e = unhex("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let expected_sk_em = "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600";
        let expected_pk_em = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";

        let ikm_r = unhex("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        let expected_sk_rm = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
        let expected_pk_rm = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";

        let expected_enc =
            unhex32("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        let aad0 = unhex("436f756e742d30");
        let pt0 = unhex("4265617574792069732074727574682c20747275746820626561757479");
        let expected_ct0 = unhex(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        );

        let (sk_e, pk_e) = derive_x25519_keypair(&ikm_e);
        assert_eq!(hex(&*sk_e), expected_sk_em);
        assert_eq!(hex(&pk_e), expected_pk_em);

        let (sk_r, pk_r) = derive_x25519_keypair(&ikm_r);
        assert_eq!(hex(&*sk_r), expected_sk_rm);
        assert_eq!(hex(&pk_r), expected_pk_rm);

        let (enc, ct) = single_shot_seal_deterministic(&pk_r, &sk_e, &info, &pt0, &aad0).unwrap();
        assert_eq!(enc, expected_enc);
        assert_eq!(ct, expected_ct0);

        let opened = single_shot_open(&sk_r, &enc, &info, &ct, &aad0).unwrap();
        assert_eq!(&*opened, &pt0);
    }

    /// RFC 9180 A.2.1's intermediate values for the vector above: the DHKEM shared secret, and
    /// the key and base nonce of the key schedule.
    #[test]
    fn rfc9180_base_x25519_intermediate_values() {
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let (sk_e, _) = derive_x25519_keypair(&unhex(
            "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
        ));
        let (_, pk_r) = derive_x25519_keypair(&unhex(
            "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
        ));
        let enc = x25519_public_from_secret(&sk_e);
        let dh = x25519_dh(&sk_e, &pk_r).unwrap();
        let shared_secret = dhkem_extract_and_expand(&dh, &enc, &pk_r);
        assert_eq!(
            hex(&*shared_secret),
            "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7"
        );
        let (key, base_nonce) = key_schedule_base(&shared_secret, &info);
        assert_eq!(
            hex(&*key),
            "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91"
        );
        assert_eq!(hex(&base_nonce), "5c4d98150661b848853b547f");
    }

    /// The X25519 points of small order (libsodium's blocklist), each also with the top bit
    /// set, which X25519 ignores: each gives an all-zero shared secret whatever the scalar, so
    /// sealing to one and opening one are both refused.
    #[test]
    fn every_low_order_point_is_refused() {
        let points = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        let (sk_r, pk_r) = derive_x25519_keypair(b"recipient-seed-material-for-test");
        let (_, ct) = single_shot_seal(&pk_r, b"info", b"pt", b"aad").unwrap();
        for point in points {
            let low = unhex32(point);
            let mut high = low;
            high[31] |= 0x80;
            for point in [low, high] {
                let sealed = single_shot_seal(&point, b"info", b"pt", b"aad").unwrap_err();
                assert!(sealed.contains("low-order"), "{}: {sealed}", hex(&point));
                let opened = single_shot_open(&sk_r, &point, b"info", &ct, b"aad").unwrap_err();
                assert!(opened.contains("low-order"), "{}: {opened}", hex(&point));
            }
        }
    }

    #[test]
    fn single_shot_roundtrip_and_failure_modes() {
        let (sk_r, pk_r) = derive_x25519_keypair(b"recipient-seed-material-for-test");
        let (enc, ct) =
            single_shot_seal(&pk_r, b"hippius-guardian-share-v1", &[0x5a; 32], b"aad-1").unwrap();
        assert_eq!(ct.len(), 48);
        let pt =
            single_shot_open(&sk_r, &enc, b"hippius-guardian-share-v1", &ct, b"aad-1").unwrap();
        assert_eq!(&*pt, &[0x5a; 32]);

        // Wrong info, wrong aad, tampered ciphertext, truncated ciphertext, and all-zero point fail.
        assert!(single_shot_open(&sk_r, &enc, b"wrong-info", &ct, b"aad-1").is_err());
        assert!(
            single_shot_open(&sk_r, &enc, b"hippius-guardian-share-v1", &ct, b"wrong-aad").is_err()
        );
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(
            single_shot_open(
                &sk_r,
                &enc,
                b"hippius-guardian-share-v1",
                &tampered,
                b"aad-1"
            )
            .is_err()
        );
        assert!(
            single_shot_open(
                &sk_r,
                &enc,
                b"hippius-guardian-share-v1",
                &ct[..10],
                b"aad-1"
            )
            .is_err()
        );

        let zero_point = [0_u8; 32];
        assert!(single_shot_seal(&zero_point, b"info", b"pt", b"aad").is_err());
        assert!(single_shot_open(&sk_r, &zero_point, b"info", &ct, b"aad").is_err());
        assert_eq!(KEM_X25519_HKDF_SHA256, 0x0020);
        assert_eq!(KDF_HKDF_SHA256, 0x0001);
        assert_eq!(AEAD_CHACHA20_POLY1305, 0x0003);
    }
}
