//! Pure-Rust BIP-32/BIP-44 (`m/44'/60'/0'/0/0`), Keccak-256, EIP-55 address checksumming, and
//! constant-time RFC 6979 deterministic `secp256k1` recoverable ECDSA (`v = 27 + recid`, EIP-2
//! low-`s`) over EIP-191 (`"\x19Ethereum Signed Message:\n" + len + message`) for headless wallet
//! sign-in.

use std::fmt;
use std::hint::black_box;

use sha2::{Digest as _, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::encode::hex;

/// Four 64-bit limbs in little-endian limb order (`0[0]` is least significant), implementing
/// [`Zeroize`] so secret field and scalar intermediates clear cleanly from stack memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

impl Zeroize for U256 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// `secp256k1` field prime `P = 2^256 - 2^32 - 977`.
const P: U256 = U256([
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);

/// `2^256 - P = 2^32 + 977 = 0x1_0000_03d1`, for constant-time `F_p` reduction.
const SECP_P_C: u64 = 0x0000_0001_0000_03d1;

/// `P - 2`, exponent for constant-time Fermat field inversion.
const P_MINUS_2: U256 = U256([
    0xffff_fffe_ffff_fc2d,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);

/// `3 * b = 21` for `secp256k1` (`y^2 = x^3 + 7`), parameter of Renes-Costello-Batina Algorithm 7.
const B3: U256 = U256([21, 0, 0, 0]);

/// `secp256k1` group order `n`.
const N: U256 = U256([
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);

/// `n - 2`, exponent for constant-time Fermat scalar inversion.
const N_MINUS_2: U256 = U256([
    0xbfd2_5e8c_d036_413f,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);

/// `n / 2`, ceiling for EIP-2 low-`s` canonical signatures.
const HALF_N: U256 = U256([
    0xdfe9_2f46_681b_20a0,
    0x5d57_6e73_57a4_501d,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

/// Generator `G.x`.
const GX: U256 = U256([
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
]);

/// Generator `G.y`.
const GY: U256 = U256([
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
]);

const ZERO: U256 = U256([0, 0, 0, 0]);
const ONE: U256 = U256([1, 0, 0, 0]);

/// BIP-44 Ethereum account 0 derivation path: `m/44'/60'/0'/0/0` (`44 = 0x2c`, `60 = 0x3c`).
const BIP44_ETH_PATH: [u32; 5] = [0x8000_002c, 0x8000_003c, 0x8000_0000, 0, 0];

/// Keccak-f\[1600\] round constants.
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
    ///
    /// One departure from BIP-32: where BIP-32 calls a master or child key invalid (its
    /// left half `IL` is `n` or more, or the key it gives is zero) and moves to the next index,
    /// this derivation reduces `IL` modulo `n` and goes on. Per step, `IL >= n` has a chance
    /// of about `2^-127.6` (`(2^256 - n) / 2^256`) and a zero key about `2^-256`, so no
    /// phrase anyone holds is known to meet one, and a phrase that did would get an address
    /// other BIP-32 wallets do not derive.
    pub(crate) fn from_normalized_mnemonic(normalized_words: &str) -> Self {
        let mut seed = Zeroizing::new([0_u8; 64]);
        pbkdf2::pbkdf2_hmac::<Sha512>(
            normalized_words.as_bytes(),
            b"mnemonic",
            2048,
            &mut seed[..],
        );
        let master = hmac_sha512(b"Bitcoin seed", &seed[..]);
        let mut master_key = Zeroizing::new(from_be_slice(&master[..32]));
        let mut secret = Zeroizing::new(reduce_mod_n(&master_key));
        master_key.zeroize();
        let mut chain_code = Zeroizing::new([0_u8; 32]);
        chain_code.copy_from_slice(&master[32..]);

        for index in BIP44_ETH_PATH {
            let (next_secret, next_chain) = ckd_priv(&secret, &chain_code, index);
            *secret = *next_secret;
            *chain_code = *next_chain;
        }
        let (mut px, mut py) = affine_g_mul(&secret);
        let address = eip55_address(&px, &py);
        px.zeroize();
        py.zeroize();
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
        let (sig_r, sig_s, recid) = sign_recoverable_digest(&self.secret, &digest);
        let r_bytes = to_be_bytes(&sig_r);
        let s_bytes = to_be_bytes(&sig_s);
        format!("0x{}{}{:02x}", hex(&r_bytes), hex(&s_bytes), 27 + recid)
    }
}

fn ckd_priv(
    secret: &U256,
    chain_code: &[u8; 32],
    index: u32,
) -> (Zeroizing<U256>, Zeroizing<[u8; 32]>) {
    let mut data = Zeroizing::new([0_u8; 37]);
    if (index & 0x8000_0000) != 0 {
        data[0] = 0x00;
        let secret_bytes = Zeroizing::new(to_be_bytes(secret));
        data[1..33].copy_from_slice(&secret_bytes[..]);
    } else {
        let (mut px, mut py) = affine_g_mul(secret);
        let odd_bit = u8::try_from(py.0[0] & 1).expect("0 or 1");
        data[0] = 0x02 + odd_bit;
        let px_bytes = Zeroizing::new(to_be_bytes(&px));
        data[1..33].copy_from_slice(&px_bytes[..]);
        px.zeroize();
        py.zeroize();
    }
    data[33..37].copy_from_slice(&index.to_be_bytes());
    let out = hmac_sha512(chain_code, &data[..]);
    let mut raw_tweak = Zeroizing::new(from_be_slice(&out[..32]));
    let tweak = Zeroizing::new(reduce_mod_n(&raw_tweak));
    raw_tweak.zeroize();
    let child_secret = Zeroizing::new(add_mod(&tweak, secret, &N));
    let mut child_chain = Zeroizing::new([0_u8; 32]);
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
    let mut uncompressed = Zeroizing::new([0_u8; 64]);
    uncompressed[..32].copy_from_slice(&to_be_bytes(px));
    uncompressed[32..].copy_from_slice(&to_be_bytes(py));
    let digest = keccak256(&uncompressed[..]);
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
    let mut inner = Sha512::new()
        .chain_update(&ipad[..])
        .chain_update(data)
        .finalize();
    inner_hash.copy_from_slice(&inner);
    inner.as_mut_slice().zeroize();
    let mut outer = Sha512::new()
        .chain_update(&opad[..])
        .chain_update(&inner_hash[..])
        .finalize();
    let mut out = Zeroizing::new([0_u8; 64]);
    out.copy_from_slice(&outer);
    outer.as_mut_slice().zeroize();
    out
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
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
    let mut inner = inner_hasher.finalize();
    inner_out.copy_from_slice(&inner);
    inner.as_mut_slice().zeroize();
    let mut outer = Sha256::new()
        .chain_update(&opad[..])
        .chain_update(&inner_out[..])
        .finalize();
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&outer);
    outer.as_mut_slice().zeroize();
    out
}

/// RFC 6979 deterministic ECDSA over `secp256k1` with EIP-2 low-`s` normalization and recovery id:
/// the first nonce candidate of [`Rfc6979`] that gives a valid signature.
fn sign_recoverable_digest(secret: &U256, digest: &[u8; 32]) -> (U256, U256, u8) {
    let z_hash = reduce_mod_n(&from_be_slice(digest));
    let mut nonces = Rfc6979::new(secret, &z_hash);
    std::iter::repeat_with(|| nonces.next_candidate())
        .find_map(|nonce_k| try_ecdsa_sign(secret, &z_hash, &nonce_k))
        .expect("the candidates never run out, so the search ends only at a signature")
}

/// The HMAC-SHA256 DRBG of RFC 6979 section 3.2 for a 256-bit order, whose candidates are
/// `secp256k1` nonces: steps b to f run in [`Rfc6979::new`], and each call of
/// [`Rfc6979::next_candidate`] is step h, with the reseed of h.3 before every candidate after
/// the first. A candidate is not checked against the order here; the signer refuses one
/// outside `[1, n - 1]` and asks for the next, as step h.3 says.
struct Rfc6979 {
    v_mac: Zeroizing<[u8; 32]>,
    k_mac: Zeroizing<[u8; 32]>,
    started: bool,
}

impl Rfc6979 {
    /// The generator for the private key `secret` and the message hash `z_hash`, which is
    /// already reduced modulo `n` (`bits2octets` of RFC 6979 section 2.3.4).
    fn new(secret: &U256, z_hash: &U256) -> Self {
        let h1_bytes = to_be_bytes(z_hash);
        let x_octets = Zeroizing::new(to_be_bytes(secret));
        let mut v_mac = Zeroizing::new([0x01_u8; 32]);
        let mut k_mac = Zeroizing::new([0x00_u8; 32]);
        *k_mac = *hmac_sha256(&k_mac, &[&v_mac[..], &[0x00], &x_octets[..], &h1_bytes]);
        *v_mac = *hmac_sha256(&k_mac, &[&v_mac[..]]);
        *k_mac = *hmac_sha256(&k_mac, &[&v_mac[..], &[0x01], &x_octets[..], &h1_bytes]);
        *v_mac = *hmac_sha256(&k_mac, &[&v_mac[..]]);
        Self {
            v_mac,
            k_mac,
            started: false,
        }
    }

    /// The next nonce candidate.
    fn next_candidate(&mut self) -> Zeroizing<U256> {
        if self.started {
            *self.k_mac = *hmac_sha256(&self.k_mac, &[&self.v_mac[..], &[0x00]]);
            *self.v_mac = *hmac_sha256(&self.k_mac, &[&self.v_mac[..]]);
        }
        self.started = true;
        *self.v_mac = *hmac_sha256(&self.k_mac, &[&self.v_mac[..]]);
        Zeroizing::new(from_be_slice(&self.v_mac[..]))
    }
}

fn try_ecdsa_sign(secret: &U256, z_hash: &U256, nonce_k: &U256) -> Option<(U256, U256, u8)> {
    let invalid_nonce = ct_is_zero(nonce_k) | (ct_lt(nonce_k, &N) ^ 1);
    if invalid_nonce != 0 {
        return None;
    }
    let (mut rx, mut ry) = affine_g_mul(nonce_k);
    let x_overflow = u8::try_from(ct_lt(&rx, &N) ^ 1).expect("0 or 1");
    let y_parity = u8::try_from(ry.0[0] & 1).expect("0 or 1");
    let sig_r = reduce_mod_n(&rx);
    rx.zeroize();
    ry.zeroize();
    let k_inv = Zeroizing::new(pow_mod_n(nonce_k, &N_MINUS_2));
    let rd = Zeroizing::new(mul_mod_n(&sig_r, secret));
    let sum = Zeroizing::new(add_mod(z_hash, &rd, &N));
    let mut raw_s = mul_mod_n(&k_inv, &sum);
    if (ct_is_zero(&sig_r) | ct_is_zero(&raw_s)) != 0 {
        raw_s.zeroize();
        return None;
    }
    let high_s = ct_lt(&HALF_N, &raw_s);
    let mut neg_s = sub_with_borrow(&N, &raw_s).0;
    let sig_s = ct_select(&raw_s, &neg_s, high_s);
    raw_s.zeroize();
    neg_s.zeroize();
    let recid = ((x_overflow << 1) | y_parity) ^ u8::try_from(high_s).expect("0 or 1");
    Some((sig_r, sig_s, recid))
}

/// Homogeneous projective point `(X : Y : Z)` on `Y^2 * Z = X^3 + 7 * Z^3`; infinity is `(0 : 1 : 0)`.
#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl Point {
    const INFINITY: Self = Self {
        x: ZERO,
        y: ONE,
        z: ZERO,
    };

    const GENERATOR: Self = Self {
        x: GX,
        y: GY,
        z: ONE,
    };
}

fn affine_g_mul(scalar: &U256) -> (U256, U256) {
    let mut pt = point_mul(&Point::GENERATOR, scalar);
    let out = to_affine(&pt);
    pt.zeroize();
    out
}

fn to_affine(pt: &Point) -> (U256, U256) {
    let z_inv = Zeroizing::new(pow_fp(&pt.z, &P_MINUS_2));
    (mul_fp(&pt.x, &z_inv), mul_fp(&pt.y, &z_inv))
}

/// Constant-time 256-step double-and-always-add scalar multiplication using complete addition and
/// branchless bitwise point selection, zeroizing every intermediate point state per bit.
fn point_mul(base: &Point, scalar: &U256) -> Point {
    let mut acc = Point::INFINITY;
    for i in (0..256).rev() {
        let mut doubled = point_add(&acc, &acc);
        acc.zeroize();
        let mut added = point_add(&doubled, base);
        let bit = (scalar.0[i / 64] >> (i % 64)) & 1;
        acc = ct_select_point(&doubled, &added, bit);
        doubled.zeroize();
        added.zeroize();
    }
    acc
}

/// Complete prime-order `a = 0` homogeneous projective addition (Renes-Costello-Batina 2015,
/// Algorithm 7 specialized to `secp256k1` `b = 7`, `3b = 21`). Branchless and unified across
/// `P + Q`, `P + P`, `P + O`, `O + Q`, `O + O`, and `P + (-P)`, zeroizing temporaries before return.
fn point_add(lhs: &Point, rhs: &Point) -> Point {
    let mut t0 = mul_fp(&lhs.x, &rhs.x);
    let mut t1 = mul_fp(&lhs.y, &rhs.y);
    let mut t2 = mul_fp(&lhs.z, &rhs.z);
    let mut t3 = add_mod(&lhs.x, &lhs.y, &P);
    let mut t4 = add_mod(&rhs.x, &rhs.y, &P);
    t3 = mul_fp(&t3, &t4);
    t4 = add_mod(&t0, &t1, &P);
    t3 = sub_mod(&t3, &t4, &P);
    t4 = add_mod(&lhs.y, &lhs.z, &P);
    let mut x3 = add_mod(&rhs.y, &rhs.z, &P);
    t4 = mul_fp(&t4, &x3);
    x3 = add_mod(&t1, &t2, &P);
    t4 = sub_mod(&t4, &x3, &P);
    x3 = add_mod(&lhs.x, &lhs.z, &P);
    let mut y3 = add_mod(&rhs.x, &rhs.z, &P);
    x3 = mul_fp(&x3, &y3);
    y3 = add_mod(&t0, &t2, &P);
    y3 = sub_mod(&x3, &y3, &P);
    x3 = add_mod(&t0, &t0, &P);
    t0 = add_mod(&x3, &t0, &P);
    t2 = mul_fp(&B3, &t2);
    let mut z3 = add_mod(&t1, &t2, &P);
    t1 = sub_mod(&t1, &t2, &P);
    y3 = mul_fp(&B3, &y3);
    x3 = mul_fp(&t4, &y3);
    t2 = mul_fp(&t3, &t1);
    x3 = sub_mod(&t2, &x3, &P);
    y3 = mul_fp(&y3, &t0);
    t1 = mul_fp(&t1, &z3);
    y3 = add_mod(&t1, &y3, &P);
    t0 = mul_fp(&t0, &t3);
    z3 = mul_fp(&z3, &t4);
    z3 = add_mod(&z3, &t0, &P);
    t0.zeroize();
    t1.zeroize();
    t2.zeroize();
    t3.zeroize();
    t4.zeroize();
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Branchless all-zeros (`bit == 0`) or all-ones (`bit == 1`) mask with an optimization barrier.
fn ct_mask(bit: u64) -> u64 {
    black_box(0_u64.wrapping_sub(black_box(bit & 1)))
}

/// Branchless constant-time selection: returns `if_zero` when `bit == 0`, `if_one` when `bit == 1`.
fn ct_select(if_zero: &U256, if_one: &U256, bit: u64) -> U256 {
    let mask = ct_mask(bit);
    U256([
        if_zero.0[0] ^ (mask & (if_zero.0[0] ^ if_one.0[0])),
        if_zero.0[1] ^ (mask & (if_zero.0[1] ^ if_one.0[1])),
        if_zero.0[2] ^ (mask & (if_zero.0[2] ^ if_one.0[2])),
        if_zero.0[3] ^ (mask & (if_zero.0[3] ^ if_one.0[3])),
    ])
}

fn ct_select_point(if_zero: &Point, if_one: &Point, bit: u64) -> Point {
    Point {
        x: ct_select(&if_zero.x, &if_one.x, bit),
        y: ct_select(&if_zero.y, &if_one.y, bit),
        z: ct_select(&if_zero.z, &if_one.z, bit),
    }
}

/// Returns `1` iff `val == 0`, else `0` (branchless).
fn ct_is_zero(val: &U256) -> u64 {
    let any = black_box(val.0[0] | val.0[1] | val.0[2] | val.0[3]);
    ((any | any.wrapping_neg()) >> 63) ^ 1
}

/// Returns `1` iff `lhs < rhs`, else `0` (branchless).
fn ct_lt(lhs: &U256, rhs: &U256) -> u64 {
    let (mut diff, borrow) = sub_with_borrow(lhs, rhs);
    diff.zeroize();
    borrow
}

fn from_be_slice(bytes: &[u8]) -> U256 {
    let mut out = ZERO;
    for (idx, slot) in out.0.iter_mut().enumerate() {
        let start = (3 - idx) * 8;
        let mut limb = [0_u8; 8];
        limb.copy_from_slice(&bytes[start..start + 8]);
        *slot = u64::from_be_bytes(limb);
        limb.zeroize();
    }
    out
}

fn to_be_bytes(val: &U256) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (idx, &limb) in val.0.iter().enumerate() {
        let start = (3 - idx) * 8;
        out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn add_with_carry(lhs: &U256, rhs: &U256) -> (U256, u64) {
    let mut out = ZERO;
    let mut carry = 0_u64;
    for i in 0..4 {
        let (s1, c1) = lhs.0[i].overflowing_add(rhs.0[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out.0[i] = s2;
        carry = u64::from(c1) | u64::from(c2);
    }
    (out, carry)
}

fn sub_with_borrow(lhs: &U256, rhs: &U256) -> (U256, u64) {
    let mut out = ZERO;
    let mut borrow = 0_u64;
    for i in 0..4 {
        let (d1, b1) = lhs.0[i].overflowing_sub(rhs.0[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out.0[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    (out, borrow)
}

fn reduce_mod_n(val: &U256) -> U256 {
    let (mut reduced, borrow) = sub_with_borrow(val, &N);
    let out = ct_select(&reduced, val, borrow);
    reduced.zeroize();
    out
}

fn add_mod(lhs: &U256, rhs: &U256, modulus: &U256) -> U256 {
    let (mut sum, carry) = add_with_carry(lhs, rhs);
    let (mut reduced, borrow) = sub_with_borrow(&sum, modulus);
    let out = ct_select(&sum, &reduced, carry | (borrow ^ 1));
    sum.zeroize();
    reduced.zeroize();
    out
}

fn sub_mod(lhs: &U256, rhs: &U256, modulus: &U256) -> U256 {
    let (mut diff, borrow) = sub_with_borrow(lhs, rhs);
    let (mut wrapped, _) = add_with_carry(&diff, modulus);
    let out = ct_select(&diff, &wrapped, borrow);
    diff.zeroize();
    wrapped.zeroize();
    out
}

/// Constant-time `F_p` multiplication using 4x4 limb `u128` multiplication and two-pass
/// `2^256 ≡ 2^32 + 977 (mod P)` reduction (`mid + hi * C < 2 * P`, followed by one branchless
/// conditional subtraction of `P`), zeroizing stack limbs before return.
fn mul_fp(lhs: &U256, rhs: &U256) -> U256 {
    let mut prod = [0_u64; 8];
    for i in 0..4 {
        let mut carry = 0_u128;
        for j in 0..4 {
            let acc = u128::from(prod[i + j]) + u128::from(lhs.0[i]) * u128::from(rhs.0[j]) + carry;
            prod[i + j] = u64::try_from(acc & 0xffff_ffff_ffff_ffff).expect("masked");
            carry = acc >> 64;
        }
        prod[i + 4] = u64::try_from(carry).expect("fits u64");
    }
    let mut acc = 0_u128;
    let mut mid = ZERO;
    for i in 0..4 {
        acc += u128::from(prod[i]) + u128::from(prod[i + 4]) * u128::from(SECP_P_C);
        mid.0[i] = u64::try_from(acc & 0xffff_ffff_ffff_ffff).expect("masked");
        acc >>= 64;
    }
    prod.zeroize();
    let mut carry = acc * u128::from(SECP_P_C);
    let mut out = ZERO;
    for i in 0..4 {
        carry += u128::from(mid.0[i]);
        out.0[i] = u64::try_from(carry & 0xffff_ffff_ffff_ffff).expect("masked");
        carry >>= 64;
    }
    mid.zeroize();
    let top_carry = u64::try_from(carry).expect("0 or 1");
    let (mut reduced, borrow) = sub_with_borrow(&out, &P);
    let res = ct_select(&out, &reduced, top_carry | (borrow ^ 1));
    out.zeroize();
    reduced.zeroize();
    res
}

/// Constant-time 256-step branchless exponentiation modulo `P`.
fn pow_fp(base: &U256, exp: &U256) -> U256 {
    let mut acc = ONE;
    for i in (0..256).rev() {
        let mut sq = mul_fp(&acc, &acc);
        acc.zeroize();
        let mut prod = mul_fp(&sq, base);
        let bit = (exp.0[i / 64] >> (i % 64)) & 1;
        acc = ct_select(&sq, &prod, bit);
        sq.zeroize();
        prod.zeroize();
    }
    acc
}

/// Constant-time 256-step branchless multiplication modulo `N`.
fn mul_mod_n(lhs: &U256, rhs: &U256) -> U256 {
    let mut acc = ZERO;
    for i in (0..256).rev() {
        let mut doubled = add_mod(&acc, &acc, &N);
        acc.zeroize();
        let mut added = add_mod(&doubled, lhs, &N);
        let bit = (rhs.0[i / 64] >> (i % 64)) & 1;
        acc = ct_select(&doubled, &added, bit);
        doubled.zeroize();
        added.zeroize();
    }
    acc
}

/// Constant-time 256-step branchless exponentiation modulo `N`.
fn pow_mod_n(base: &U256, exp: &U256) -> U256 {
    let mut acc = ONE;
    for i in (0..256).rev() {
        let mut sq = mul_mod_n(&acc, &acc);
        acc.zeroize();
        let mut prod = mul_mod_n(&sq, base);
        let bit = (exp.0[i / 64] >> (i % 64)) & 1;
        acc = ct_select(&sq, &prod, bit);
        sq.zeroize();
        prod.zeroize();
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::Digest as _;

    /// The phrase Anvil and Hardhat derive their first test account from.
    const ANVIL_PHRASE: &str = "test test test test test test test test test test test junk";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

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
        assert_eq!(ct_lt(&HALF_N, &sig_s), 0, "EIP-2 low-s");
        let sig_v = bytes[64];
        assert!(matches!(sig_v, 27 | 28));
        let recid = sig_v - 27;
        let rx = sig_r;
        let rx3 = mul_fp(&mul_fp(&rx, &rx), &rx);
        let rhs = add_mod(&rx3, &U256([7, 0, 0, 0]), &P);
        // (P + 1) / 4 for P = 2^256 - 2^32 - 977:
        let sqrt_exp = U256([
            0xffff_ffff_bfff_ff0c,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ]);
        let mut ry = pow_fp(&rhs, &sqrt_exp);
        assert_eq!(mul_fp(&ry, &ry), rhs);
        if u8::try_from(ry.0[0] & 1).unwrap() != (recid & 1) {
            ry = sub_with_borrow(&P, &ry).0;
        }
        let r_pt = Point {
            x: rx,
            y: ry,
            z: ONE,
        };
        let z_hash = reduce_mod_n(&from_be_slice(&eip191_hash(message)));
        let neg_z = sub_with_borrow(&N, &z_hash).0;
        let sr = point_mul(&r_pt, &sig_s);
        let neg_zg = point_mul(&Point::GENERATOR, &neg_z);
        let sum = point_add(&sr, &neg_zg);
        let r_inv = pow_mod_n(&sig_r, &N_MINUS_2);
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
        let b135 = vec![b'a'; 135];
        let b200 = vec![b'b'; 200];
        assert_ne!(keccak256(&b135), keccak256(&b200));
    }

    #[test]
    fn bip44_derivation_and_eip191_ecrecover_match_canonical_vectors() {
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

        let anvil = EvmKey::from_normalized_mnemonic(ANVIL_PHRASE);
        assert_eq!(
            anvil.address(),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );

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

        assert!(try_ecdsa_sign(&abandon.secret, &ONE, &ZERO).is_none());
        assert!(try_ecdsa_sign(&abandon.secret, &ONE, &N).is_none());
        let neg_gx = sub_with_borrow(&N, &GX).0;
        assert!(try_ecdsa_sign(&ONE, &neg_gx, &ONE).is_none());
    }

    /// RFC 6979 appendix A.2.5 (P-256, SHA-256): its private key, and its `k` for the
    /// messages `sample` and `test`. The DRBG does not depend on the curve while the hash and the
    /// key are below both orders, as these are, so its first candidate is the RFC's `k`. The
    /// second is what the reseed of step h.3 gives, as Python's `hmac` module computes it.
    #[test]
    fn rfc6979_candidates_match_the_rfc_vectors_and_the_reseed() {
        let secret = from_be_slice(&unhex(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        ));
        let cases = [
            (
                &b"sample"[..],
                "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
                "8e83dc490bc5fc4d5992bd63cd87f254adffcb930f8a8011702a88870f638fdb",
            ),
            (
                &b"test"[..],
                "d16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0",
                "ed6fc87dcb558274e84d7d3799f12f8f279c07fa5301a7cd33f0ad9866cd8ca0",
            ),
        ];
        for (message, first, second) in cases {
            let digest: [u8; 32] = Sha256::digest(message).into();
            let mut nonces = Rfc6979::new(&secret, &reduce_mod_n(&from_be_slice(&digest)));
            assert_eq!(hex(&to_be_bytes(&nonces.next_candidate())), first);
            assert_eq!(hex(&to_be_bytes(&nonces.next_candidate())), second);
        }
    }

    /// When the first candidate gives no signature, the signer takes the second: a signature
    /// made with it still recovers the signer's address.
    #[test]
    fn a_refused_first_candidate_signs_with_the_second() {
        let key = EvmKey::from_normalized_mnemonic(ANVIL_PHRASE);
        let message = b"rfc6979-reseed-check";
        let z_hash = reduce_mod_n(&from_be_slice(&eip191_hash(message)));
        let mut nonces = Rfc6979::new(&key.secret, &z_hash);
        drop(nonces.next_candidate());
        let (sig_r, sig_s, recid) =
            try_ecdsa_sign(&key.secret, &z_hash, &nonces.next_candidate()).unwrap();
        let signature = format!(
            "0x{}{}{:02x}",
            hex(&to_be_bytes(&sig_r)),
            hex(&to_be_bytes(&sig_s)),
            27 + recid
        );
        assert_ne!(signature, key.sign_eip191(message));
        assert_eq!(ecrecover_eip191(message, &signature), key.address());
    }

    /// Keccak-256 against the `sha3` crate's, at every length around the 136-byte block.
    #[test]
    fn keccak256_matches_the_reference_at_every_block_edge() {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(3 * 136 + 2).collect();
        for len in 0..data.len() {
            let reference: [u8; 32] = sha3::Keccak256::digest(&data[..len]).into();
            assert_eq!(keccak256(&data[..len]), reference, "{len} bytes");
        }
    }

    /// For keys derived from generated phrases, the address, the EIP-191 hash and the whole
    /// signature match libsecp256k1 (Bitcoin Core's library, whose nonce is RFC 6979 too) and
    /// the `sha3` crate's Keccak-256, byte for byte, `v` and the low-`s` form included.
    #[test]
    fn signatures_and_addresses_match_libsecp256k1() {
        let secp = secp256k1::Secp256k1::new();
        for case in 0..24_u8 {
            let seed: [u8; 32] = Sha256::digest([case]).into();
            let entropy: [u8; 16] = seed[..16].try_into().unwrap();
            let phrase = bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string();
            let key = EvmKey::from_normalized_mnemonic(&phrase);
            let reference_key =
                secp256k1::SecretKey::from_byte_array(to_be_bytes(&key.secret)).unwrap();

            let public = secp256k1::PublicKey::from_secret_key(&secp, &reference_key)
                .serialize_uncompressed();
            let hashed: [u8; 32] = sha3::Keccak256::digest(&public[1..]).into();
            assert_eq!(
                key.address().to_ascii_lowercase(),
                format!("0x{}", hex(&hashed[12..]))
            );

            let message = format!(
                "Please sign this message to verify your ownership: {}",
                hex(&seed[..usize::from(case) + 8])
            );
            let prefixed = format!("\x19Ethereum Signed Message:\n{}{message}", message.len());
            let digest: [u8; 32] = sha3::Keccak256::digest(prefixed.as_bytes()).into();
            assert_eq!(eip191_hash(message.as_bytes()), digest);

            let (recid, compact) = secp
                .sign_ecdsa_recoverable(secp256k1::Message::from_digest(digest), &reference_key)
                .serialize_compact();
            let v = 27 + i32::from(recid);
            let expected = format!("0x{}{v:02x}", hex(&compact));
            assert_eq!(key.sign_eip191(message.as_bytes()), expected, "case {case}");
        }
    }

    #[test]
    fn complete_projective_addition_and_constant_time_field_ops_cover_edge_cases() {
        let base_g = Point::GENERATOR;
        let inf = Point::INFINITY;
        let inf_dbl = point_add(&inf, &inf);
        assert_eq!((inf_dbl.x, inf_dbl.y, inf_dbl.z), (ZERO, ONE, ZERO));
        let neg_g = Point {
            x: base_g.x,
            y: sub_with_borrow(&P, &base_g.y).0,
            z: ONE,
        };
        let sum_neg = point_add(&base_g, &neg_g);
        assert_eq!((sum_neg.x, sum_neg.z), (ZERO, ZERO));
        assert_eq!(ct_is_zero(&sum_neg.y), 0);
        assert_eq!(to_affine(&point_add(&inf, &base_g)), (GX, GY));
        assert_eq!(to_affine(&point_add(&base_g, &inf)), (GX, GY));
        let two = U256([2, 0, 0, 0]);
        assert_eq!(
            to_affine(&point_add(&base_g, &base_g)),
            to_affine(&point_mul(&base_g, &two))
        );
        assert_eq!(reduce_mod_n(&N), ZERO);
        let max_u256 = U256([u64::MAX; 4]);
        let p_minus_1 = sub_with_borrow(&P, &ONE).0;
        assert_eq!(add_mod(&p_minus_1, &ONE, &P), ZERO);
        assert_eq!(mul_fp(&p_minus_1, &p_minus_1), ONE);
        assert_eq!(
            add_mod(&p_minus_1, &p_minus_1, &P),
            sub_with_borrow(&P, &two).0
        );
        assert_eq!(ct_lt(&N, &max_u256), 1);
    }
}
