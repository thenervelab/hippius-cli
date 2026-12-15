//! Pure-Rust BIP-32/BIP-44 (`m/44'/60'/0'/0/0`), Keccak-256, EIP-55 address checksumming, and
//! RFC 6979 deterministic `secp256k1` recoverable ECDSA (`v = 27 + recid`, EIP-2 low-`s`) over
//! EIP-191 (`"\x19Ethereum Signed Message:\n" + len + message`) for headless wallet sign-in.

use std::cmp::Ordering;
use std::fmt;

use sha2::{Digest as _, Sha256, Sha512};
use zeroize::{Zeroize as _, Zeroizing};

use crate::encode::hex;

/// Four 64-bit limbs in little-endian limb order (`limbs[0]` is least significant).
type U256 = [u64; 4];

/// `secp256k1` field prime `2^256 - 2^32 - 977`.
const P: U256 = [
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `P - 2`, exponent for Fermat field inversion.
const P_MINUS_2: U256 = [
    0xffff_fffe_ffff_fc2d,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// `secp256k1` group order `n`.
const N: U256 = [
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
];

/// `n - 2`, exponent for Fermat scalar inversion.
const N_MINUS_2: U256 = [
    0xbfd2_5e8c_d036_413f,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
];

/// `n / 2`, ceiling for EIP-2 low-`s` canonical signatures.
const HALF_N: U256 = [
    0xdfe9_2f46_681b_20a0,
    0x5d57_6e73_57a4_501d,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

/// Generator `G.x`.
const GX: U256 = [
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
];

/// Generator `G.y`.
const GY: U256 = [
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];

/// BIP-44 Ethereum account 0 derivation path: `m/44'/60'/0'/0/0` (`44 = 0x2c`, `60 = 0x3c`).
const BIP44_ETH_PATH: [u32; 5] = [0x8000_002c, 0x8000_003c, 0x8000_0000, 0, 0];

/// Keccak-f[1600] round constants.
const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// An Ethereum `m/44'/60'/0'/0/0` `secp256k1` signing key and its EIP-55 checksummed address.
/// Clears its secret scalar when dropped, and `Debug` prints only the public address.
pub(crate) struct EvmKey {
    secret: Zeroizing<U256>,
    address: String,
}

impl fmt::Debug for EvmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvmKey")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl EvmKey {
    /// Derives the BIP-44 `m/44'/60'/0'/0/0` Ethereum key from a normalized English BIP-39
    /// mnemonic string (single ASCII space between words, no passphrase).
    pub(crate) fn from_normalized_mnemonic(normalized_words: &str) -> Self {
        let mut seed = Zeroizing::new([0_u8; 64]);
        pbkdf2::pbkdf2_hmac::<Sha512>(
            normalized_words.as_bytes(),
            b"mnemonic",
            2048,
            &mut seed[..],
        );
        let master = hmac_sha512(b"Bitcoin seed", &seed[..]);
        let mut secret = Zeroizing::new(reduce_mod_n(&from_be_slice(&master[..32])));
        let mut chain_code = Zeroizing::new([0_u8; 32]);
        chain_code.copy_from_slice(&master[32..]);

        for index in BIP44_ETH_PATH {
            let (next_secret, next_chain) = ckd_priv(&secret, &chain_code, index);
            *secret = next_secret;
            *chain_code = next_chain;
        }
        let (px, py) = affine_g_mul(&secret);
        let address = eip55_address(&px, &py);
        Self { secret, address }
    }

    /// The EIP-55 checksummed `0x...` Ethereum address.
    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    /// Signs `message` with EIP-191 (`"\x19Ethereum Signed Message:\n<len><message>"`), returning
    /// `0x` + 130 hex digits (`r || s || v`, `v` in `{27, 28}`, EIP-2 low-`s`).
    pub(crate) fn sign_eip191(&self, message: &[u8]) -> String {
        let digest = eip191_hash(message);
        let (sig_r, sig_s, recid) = sign_recoverable_digest(&self.secret, &digest, false);
        let r_bytes = to_be_bytes(&sig_r);
        let s_bytes = to_be_bytes(&sig_s);
        format!("0x{}{}{:02x}", hex(&r_bytes), hex(&s_bytes), 27 + recid)
    }
}

fn ckd_priv(secret: &U256, chain_code: &[u8; 32], index: u32) -> (U256, [u8; 32]) {
    let mut data = Zeroizing::new([0_u8; 37]);
    if (index & 0x8000_0000) != 0 {
        data[0] = 0x00;
        data[1..33].copy_from_slice(&to_be_bytes(secret));
    } else {
        let (px, py) = affine_g_mul(secret);
        data[0] = if (py[0] & 1) == 1 { 0x03 } else { 0x02 };
        data[1..33].copy_from_slice(&to_be_bytes(&px));
    }
    data[33..37].copy_from_slice(&index.to_be_bytes());
    let out = hmac_sha512(chain_code, &data[..]);
    let tweak = reduce_mod_n(&from_be_slice(&out[..32]));
    let child_secret = add_mod(&tweak, secret, &N);
    let mut child_chain = [0_u8; 32];
    child_chain.copy_from_slice(&out[32..]);
    (child_secret, child_chain)
}

pub(crate) fn eip191_hash(message: &[u8]) -> [u8; 32] {
    let header = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut payload = Vec::with_capacity(header.len() + message.len());
    payload.extend_from_slice(header.as_bytes());
    payload.extend_from_slice(message);
    keccak256(&payload)
}

fn eip55_address(px: &U256, py: &U256) -> String {
    let mut uncompressed = [0_u8; 64];
    uncompressed[..32].copy_from_slice(&to_be_bytes(px));
    uncompressed[32..].copy_from_slice(&to_be_bytes(py));
    let digest = keccak256(&uncompressed);
    let lower = hex(&digest[12..32]);
    let mask = hex(&keccak256(lower.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, mh) in lower.bytes().zip(mask.bytes()) {
        if ch.is_ascii_lowercase() && mh >= b'8' {
            out.push(char::from(ch.to_ascii_uppercase()));
        } else {
            out.push(char::from(ch));
        }
    }
    out
}

/// Original Keccak-256 (`0x01` domain suffix, 136-byte rate).
pub(crate) fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut st = [0_u64; 25];
    let (chunks, rem) = data.as_chunks::<136>();
    for chunk in chunks {
        absorb_keccak_block(&mut st, chunk);
    }
    let mut last = [0_u8; 136];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= 0x01;
    last[135] ^= 0x80;
    absorb_keccak_block(&mut st, &last);

    let mut out = [0_u8; 32];
    for (i, word) in st[..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn absorb_keccak_block(st: &mut [u64; 25], block: &[u8; 136]) {
    for (i, lane) in st[..17].iter_mut().enumerate() {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&block[i * 8..(i + 1) * 8]);
        *lane ^= u64::from_le_bytes(bytes);
    }
    keccak_f1600(st);
}

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut parity = [0_u64; 5];
        for col in 0..5 {
            parity[col] = st[col] ^ st[col + 5] ^ st[col + 10] ^ st[col + 15] ^ st[col + 20];
        }
        for col in 0..5 {
            let theta = parity[(col + 4) % 5] ^ parity[(col + 1) % 5].rotate_left(1);
            for row_idx in 0..5 {
                st[col + 5 * row_idx] ^= theta;
            }
        }
        let mut pos_x = 1_usize;
        let mut pos_y = 0_usize;
        let mut current = st[1];
        for step in 0..24_u32 {
            let next_x = pos_y;
            let next_y = (2 * pos_x + 3 * pos_y) % 5;
            let idx = next_x + 5 * next_y;
            let rot = ((step + 1) * (step + 2) / 2) % 64;
            let tmp = st[idx];
            st[idx] = current.rotate_left(rot);
            current = tmp;
            pos_x = next_x;
            pos_y = next_y;
        }
        for row_y in 0..5 {
            let base = 5 * row_y;
            let row = [
                st[base],
                st[base + 1],
                st[base + 2],
                st[base + 3],
                st[base + 4],
            ];
            for col_x in 0..5 {
                st[base + col_x] = row[col_x] ^ ((!row[(col_x + 1) % 5]) & row[(col_x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut k_block = Zeroizing::new([0_u8; 128]);
    k_block[..key.len()].copy_from_slice(key);
    let mut ipad = Zeroizing::new([0x36_u8; 128]);
    let mut opad = Zeroizing::new([0x5c_u8; 128]);
    for i in 0..128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner_hash = Zeroizing::new([0_u8; 64]);
    let inner = Sha512::new()
        .chain_update(&ipad[..])
        .chain_update(data)
        .finalize();
    inner_hash.copy_from_slice(&inner);
    let outer = Sha512::new()
        .chain_update(&opad[..])
        .chain_update(&inner_hash[..])
        .finalize();
    let mut out = Zeroizing::new([0_u8; 64]);
    out.copy_from_slice(&outer);
    out
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36_u8; 64]);
    let mut opad = Zeroizing::new([0x5c_u8; 64]);
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner_hasher = Sha256::new().chain_update(&ipad[..]);
    for part in parts {
        inner_hasher = inner_hasher.chain_update(part);
    }
    let mut inner_out = Zeroizing::new([0_u8; 32]);
    inner_out.copy_from_slice(&inner_hasher.finalize());
    let outer = Sha256::new()
        .chain_update(&opad[..])
        .chain_update(&inner_out[..])
        .finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&outer);
    out
}

/// RFC 6979 deterministic ECDSA over `secp256k1` with EIP-2 low-`s` normalization and recovery id.
fn sign_recoverable_digest(
    secret: &U256,
    digest: &[u8; 32],
    mut skip_first: bool,
) -> (U256, U256, u8) {
    let z_hash = reduce_mod_n(&from_be_slice(digest));
    let h1_bytes = to_be_bytes(&z_hash);
    let x_octets = Zeroizing::new(to_be_bytes(secret));
    let mut v_mac = Zeroizing::new([0x01_u8; 32]);
    let mut k_mac = Zeroizing::new([0x00_u8; 32]);

    *k_mac = hmac_sha256(&k_mac, &[&v_mac[..], &[0x00], &x_octets[..], &h1_bytes]);
    *v_mac = hmac_sha256(&k_mac, &[&v_mac[..]]);
    *k_mac = hmac_sha256(&k_mac, &[&v_mac[..], &[0x01], &x_octets[..], &h1_bytes]);
    *v_mac = hmac_sha256(&k_mac, &[&v_mac[..]]);

    loop {
        *v_mac = hmac_sha256(&k_mac, &[&v_mac[..]]);
        let mut nonce_k = from_be_slice(&v_mac[..]);
        let candidate = if skip_first {
            skip_first = false;
            None
        } else {
            try_ecdsa_sign(secret, &z_hash, &nonce_k)
        };
        nonce_k.zeroize();
        if let Some(sig) = candidate {
            return sig;
        }
        *k_mac = hmac_sha256(&k_mac, &[&v_mac[..], &[0x00]]);
        *v_mac = hmac_sha256(&k_mac, &[&v_mac[..]]);
    }
}

fn try_ecdsa_sign(secret: &U256, z_hash: &U256, nonce_k: &U256) -> Option<(U256, U256, u8)> {
    if is_zero(nonce_k) || cmp(nonce_k, &N) != Ordering::Less {
        return None;
    }
    let (rx, ry) = affine_g_mul(nonce_k);
    let x_overflow = u8::from(cmp(&rx, &N) != Ordering::Less);
    let sig_r = reduce_mod_n(&rx);
    let k_inv = pow_mod(nonce_k, &N_MINUS_2, &N);
    let rd = mul_mod(&sig_r, secret, &N);
    let sum = add_mod(z_hash, &rd, &N);
    let mut sig_s = mul_mod(&k_inv, &sum, &N);
    if is_zero(&sig_r) || is_zero(&sig_s) {
        return None;
    }
    let mut recid = (x_overflow << 1) | u8::try_from(ry[0] & 1).expect("0 or 1");
    if cmp(&sig_s, &HALF_N) == Ordering::Greater {
        sig_s = sub_raw(&N, &sig_s);
        recid ^= 1;
    }
    Some((sig_r, sig_s, recid))
}

#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
    infinity: bool,
}

impl Point {
    const INFINITY: Self = Self {
        x: ZERO,
        y: ZERO,
        z: ZERO,
        infinity: true,
    };

    const GENERATOR: Self = Self {
        x: GX,
        y: GY,
        z: ONE,
        infinity: false,
    };
}

fn affine_g_mul(scalar: &U256) -> (U256, U256) {
    to_affine(&point_mul(&Point::GENERATOR, scalar))
}

fn to_affine(pt: &Point) -> (U256, U256) {
    let z_inv = pow_mod(&pt.z, &P_MINUS_2, &P);
    let z2 = mul_mod(&z_inv, &z_inv, &P);
    let z3 = mul_mod(&z2, &z_inv, &P);
    (mul_mod(&pt.x, &z2, &P), mul_mod(&pt.y, &z3, &P))
}

fn point_mul(base: &Point, scalar: &U256) -> Point {
    let mut acc = Point::INFINITY;
    for i in (0..256).rev() {
        acc = point_double(&acc);
        if ((scalar[i / 64] >> (i % 64)) & 1) == 1 {
            acc = point_add(&acc, base);
        }
    }
    acc
}

fn point_double(pt: &Point) -> Point {
    if pt.infinity || is_zero(&pt.y) {
        return Point::INFINITY;
    }
    let xx = mul_mod(&pt.x, &pt.x, &P);
    let yy = mul_mod(&pt.y, &pt.y, &P);
    let yyyy = mul_mod(&yy, &yy, &P);
    let x_plus_yy = add_mod(&pt.x, &yy, &P);
    let sq = mul_mod(&x_plus_yy, &x_plus_yy, &P);
    let d_half = sub_mod(&sub_mod(&sq, &xx, &P), &yyyy, &P);
    let s_term = add_mod(&d_half, &d_half, &P);
    let m_slope = add_mod(&add_mod(&xx, &xx, &P), &xx, &P);
    let m_sq = mul_mod(&m_slope, &m_slope, &P);
    let two_s = add_mod(&s_term, &s_term, &P);
    let x3 = sub_mod(&m_sq, &two_s, &P);
    let two_yyyy = add_mod(&yyyy, &yyyy, &P);
    let four_yyyy = add_mod(&two_yyyy, &two_yyyy, &P);
    let eight_yyyy = add_mod(&four_yyyy, &four_yyyy, &P);
    let y3 = sub_mod(
        &mul_mod(&m_slope, &sub_mod(&s_term, &x3, &P), &P),
        &eight_yyyy,
        &P,
    );
    let yz = mul_mod(&pt.y, &pt.z, &P);
    let z3 = add_mod(&yz, &yz, &P);
    Point {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn point_add(lhs: &Point, rhs: &Point) -> Point {
    if lhs.infinity {
        return *rhs;
    }
    if rhs.infinity {
        return *lhs;
    }
    let z1z1 = mul_mod(&lhs.z, &lhs.z, &P);
    let z2z2 = mul_mod(&rhs.z, &rhs.z, &P);
    let u1 = mul_mod(&lhs.x, &z2z2, &P);
    let u2 = mul_mod(&rhs.x, &z1z1, &P);
    let s1 = mul_mod(&lhs.y, &mul_mod(&rhs.z, &z2z2, &P), &P);
    let s2 = mul_mod(&rhs.y, &mul_mod(&lhs.z, &z1z1, &P), &P);
    if u1 == u2 {
        return if s1 == s2 {
            point_double(lhs)
        } else {
            Point::INFINITY
        };
    }
    let h_diff = sub_mod(&u2, &u1, &P);
    let two_h = add_mod(&h_diff, &h_diff, &P);
    let i_term = mul_mod(&two_h, &two_h, &P);
    let j_term = mul_mod(&h_diff, &i_term, &P);
    let s_diff = sub_mod(&s2, &s1, &P);
    let r_slope = add_mod(&s_diff, &s_diff, &P);
    let v_term = mul_mod(&u1, &i_term, &P);
    let two_v = add_mod(&v_term, &v_term, &P);
    let x3 = sub_mod(
        &sub_mod(&mul_mod(&r_slope, &r_slope, &P), &j_term, &P),
        &two_v,
        &P,
    );
    let s1_j = mul_mod(&s1, &j_term, &P);
    let two_s1_j = add_mod(&s1_j, &s1_j, &P);
    let y3 = sub_mod(
        &mul_mod(&r_slope, &sub_mod(&v_term, &x3, &P), &P),
        &two_s1_j,
        &P,
    );
    let z_sum = add_mod(&lhs.z, &rhs.z, &P);
    let z_sq = sub_mod(&sub_mod(&mul_mod(&z_sum, &z_sum, &P), &z1z1, &P), &z2z2, &P);
    let z3 = mul_mod(&z_sq, &h_diff, &P);
    Point {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn from_be_slice(bytes: &[u8]) -> U256 {
    let mut out = ZERO;
    for (idx, slot) in out.iter_mut().enumerate() {
        let start = (3 - idx) * 8;
        let mut limb = [0_u8; 8];
        limb.copy_from_slice(&bytes[start..start + 8]);
        *slot = u64::from_be_bytes(limb);
    }
    out
}

fn to_be_bytes(val: &U256) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (idx, &limb) in val.iter().enumerate() {
        let start = (3 - idx) * 8;
        out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

const fn is_zero(val: &U256) -> bool {
    (val[0] | val[1] | val[2] | val[3]) == 0
}

fn cmp(lhs: &U256, rhs: &U256) -> Ordering {
    for i in (0..4).rev() {
        match lhs[i].cmp(&rhs[i]) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn reduce_mod_n(val: &U256) -> U256 {
    if cmp(val, &N) == Ordering::Less {
        *val
    } else {
        sub_raw(val, &N)
    }
}

fn add_mod(lhs: &U256, rhs: &U256, modulus: &U256) -> U256 {
    let mut out = ZERO;
    let mut carry = 0_u128;
    for i in 0..4 {
        let sum = u128::from(lhs[i]) + u128::from(rhs[i]) + carry;
        out[i] = u64::try_from(sum & 0xffff_ffff_ffff_ffff).expect("masked to 64 bits");
        carry = sum >> 64;
    }
    if carry != 0 || cmp(&out, modulus) != Ordering::Less {
        sub_raw(&out, modulus)
    } else {
        out
    }
}

fn sub_mod(lhs: &U256, rhs: &U256, modulus: &U256) -> U256 {
    if cmp(lhs, rhs) == Ordering::Less {
        sub_raw(&add_raw(lhs, modulus), rhs)
    } else {
        sub_raw(lhs, rhs)
    }
}

fn add_raw(lhs: &U256, rhs: &U256) -> U256 {
    let mut out = ZERO;
    let mut carry = 0_u128;
    for i in 0..4 {
        let sum = u128::from(lhs[i]) + u128::from(rhs[i]) + carry;
        out[i] = u64::try_from(sum & 0xffff_ffff_ffff_ffff).expect("masked to 64 bits");
        carry = sum >> 64;
    }
    out
}

fn sub_raw(lhs: &U256, rhs: &U256) -> U256 {
    let mut out = ZERO;
    let mut borrow = 0_u128;
    for i in 0..4 {
        let left = u128::from(lhs[i]);
        let right = u128::from(rhs[i]) + borrow;
        if left >= right {
            out[i] = u64::try_from(left - right).expect("fits u64");
            borrow = 0;
        } else {
            out[i] = u64::try_from((1_u128 << 64) + left - right).expect("fits u64");
            borrow = 1;
        }
    }
    out
}

fn mul_mod(lhs: &U256, rhs: &U256, modulus: &U256) -> U256 {
    let mut acc = ZERO;
    for i in (0..256).rev() {
        acc = add_mod(&acc, &acc, modulus);
        if ((rhs[i / 64] >> (i % 64)) & 1) == 1 {
            acc = add_mod(&acc, lhs, modulus);
        }
    }
    acc
}

fn pow_mod(base: &U256, exp: &U256, modulus: &U256) -> U256 {
    let mut acc = ONE;
    for i in (0..256).rev() {
        acc = mul_mod(&acc, &acc, modulus);
        if ((exp[i / 64] >> (i % 64)) & 1) == 1 {
            acc = mul_mod(&acc, base, modulus);
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recovers the EIP-55 Ethereum address from an EIP-191 `0x<r||s||v>` signature over `message`.
    /// On `secp256k1` (`p ≡ 3 (mod 4)`), square root is `y = (x^3 + 7)^((p + 1) / 4) mod p`, and
    /// `Q = r^{-1} * (s * R - z * G)`.
    fn ecrecover_eip191(message: &[u8], sig_hex: &str) -> String {
        let raw = sig_hex.strip_prefix("0x").unwrap();
        assert_eq!(raw.len(), 130);
        let bytes: Vec<u8> = (0..130)
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let sig_r = from_be_slice(&bytes[0..32]);
        let sig_s = from_be_slice(&bytes[32..64]);
        assert!(cmp(&sig_s, &HALF_N) != Ordering::Greater, "EIP-2 low-s");
        let sig_v = bytes[64];
        assert!(matches!(sig_v, 27 | 28));
        let recid = sig_v - 27;
        let rx = sig_r;
        let rx3 = mul_mod(&mul_mod(&rx, &rx, &P), &rx, &P);
        let rhs = add_mod(&rx3, &[7, 0, 0, 0], &P);
        // (P + 1) / 4 for P = 2^256 - 2^32 - 977:
        let sqrt_exp: U256 = [
            0xffff_ffff_bfff_ff0c,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ];
        let mut ry = pow_mod(&rhs, &sqrt_exp, &P);
        assert_eq!(mul_mod(&ry, &ry, &P), rhs);
        if u8::try_from(ry[0] & 1).unwrap() != (recid & 1) {
            ry = sub_raw(&P, &ry);
        }
        let r_pt = Point {
            x: rx,
            y: ry,
            z: ONE,
            infinity: false,
        };
        let z_hash = reduce_mod_n(&from_be_slice(&eip191_hash(message)));
        let neg_z = sub_raw(&N, &z_hash);
        let sr = point_mul(&r_pt, &sig_s);
        let neg_zg = point_mul(&Point::GENERATOR, &neg_z);
        let sum = point_add(&sr, &neg_zg);
        let r_inv = pow_mod(&sig_r, &N_MINUS_2, &N);
        let recovered = point_mul(&sum, &r_inv);
        let (qx, qy) = to_affine(&recovered);
        eip55_address(&qx, &qy)
    }

    #[test]
    fn keccak256_matches_known_vectors() {
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // Multi-block (>= 136 bytes) absorption and 135-byte boundary.
        let b135 = vec![b'a'; 135];
        let b200 = vec![b'b'; 200];
        assert_ne!(keccak256(&b135), keccak256(&b200));
    }

    #[test]
    fn bip44_derivation_and_eip191_ecrecover_match_canonical_vectors() {
        // Canonical BIP-39 / BIP-44 Ethereum vector (`m/44'/60'/0'/0/0`).
        let abandon = EvmKey::from_normalized_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
        );
        assert_eq!(
            abandon.address(),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
        assert!(!format!("{abandon:?}").contains("secret"));
        assert!(format!("{abandon:?}").contains("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"));

        // Foundry / Hardhat / Anvil default mnemonic Account #0 (`m/44'/60'/0'/0/0`).
        let anvil = EvmKey::from_normalized_mnemonic(
            "test test test test test test test test test test test junk",
        );
        assert_eq!(
            anvil.address(),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );

        // Verify EIP-191 personal_sign + full public-key ecrecover across multiple messages
        // (covering both `s <= n/2` and `s > n/2` low-s normalization branches).
        for (idx, key) in [0_u32, 1_u32].into_iter().zip([&abandon, &anvil]) {
            for nonce in 0..6_u32 {
                let msg = format!(
                    "Please sign this message to verify your ownership: {:064x}",
                    idx * 100 + nonce
                );
                let sig = key.sign_eip191(msg.as_bytes());
                assert_eq!(ecrecover_eip191(msg.as_bytes(), &sig), key.address());
            }
        }

        // Exercise RFC 6979 candidate rejection + reseed iteration and invalid nonce bounds.
        let reseed_msg = b"rfc6979-reseed-check";
        let reseed_digest = eip191_hash(reseed_msg);
        let (reseed_r, reseed_s, reseed_v) =
            sign_recoverable_digest(&abandon.secret, &reseed_digest, true);
        let reseed_sig = format!(
            "0x{}{}{:02x}",
            hex(&to_be_bytes(&reseed_r)),
            hex(&to_be_bytes(&reseed_s)),
            27 + reseed_v
        );
        assert_eq!(ecrecover_eip191(reseed_msg, &reseed_sig), abandon.address());
        assert!(try_ecdsa_sign(&abandon.secret, &ONE, &ZERO).is_none());
        assert!(try_ecdsa_sign(&abandon.secret, &ONE, &N).is_none());
        // With `secret = N - 1` and `z = 1`, `k = 1` has `r = GX`, so `z + r*d == 0` when `z = N - GX`:
        let neg_gx = sub_raw(&N, &GX);
        assert!(try_ecdsa_sign(&ONE, &neg_gx, &ONE).is_none());
    }

    #[test]
    fn point_addition_edge_cases_and_modular_branches_are_covered() {
        // Covers `P + (-P) == O`, `P + P == 2P`, `O + P == P`, `P + O == P`, `double(O) == O`,
        // `reduce_mod_n` for `>= N`, and `add_mod` with carry.
        let base_g = Point::GENERATOR;
        assert!(point_double(&Point::INFINITY).infinity);
        let neg_g = Point {
            x: base_g.x,
            y: sub_raw(&P, &base_g.y),
            z: ONE,
            infinity: false,
        };
        assert!(point_add(&base_g, &neg_g).infinity);
        let doubled = to_affine(&point_double(&base_g));
        let added_self = to_affine(&point_add(&base_g, &base_g));
        assert_eq!(doubled, added_self);
        assert_eq!(to_affine(&point_add(&Point::INFINITY, &base_g)), (GX, GY));
        assert_eq!(to_affine(&point_add(&base_g, &Point::INFINITY)), (GX, GY));
        assert_eq!(reduce_mod_n(&N), ZERO);
        let max_u256 = [u64::MAX; 4];
        let p_minus_1 = sub_raw(&P, &ONE);
        assert_eq!(add_mod(&p_minus_1, &ONE, &P), ZERO);
        assert_eq!(
            add_mod(&p_minus_1, &p_minus_1, &P),
            sub_raw(&P, &[2, 0, 0, 0])
        );
        assert_eq!(cmp(&max_u256, &N), Ordering::Greater);
    }
}
