//! Strict safe-Rust ASN.1 DER reader, X.509 certificate parser, and ECDSA scalar helpers.

#![forbid(unsafe_code)]

/// `1.2.840.113549.1.1.1` (`rsaEncryption`).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `1.2.840.113549.1.1.8` (`id-mgf1`).
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
/// `1.2.840.113549.1.1.10` (`id-RSASSA-PSS`).
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// `2.16.840.1.101.3.4.2.2` (`id-sha384`).
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// `1.2.840.10045.2.1` (`id-ecPublicKey`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `1.3.132.0.34` (`secp384r1`).
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `2.5.29.15` (`id-ce-keyUsage`).
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `2.5.29.19` (`id-ce-basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// One decoded DER Tag-Length-Value element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
    pub(crate) raw: &'a [u8],
}

/// Reads one definite, minimal-length DER TLV from the front of `input`.
pub(crate) fn take_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), &'static str> {
    let [tag, l0, rest @ ..] = input else {
        return Err("truncated DER header");
    };
    let (tag, l0) = (*tag, *l0);
    let (len, hdr_len): (usize, usize) = match l0 {
        0x00..=0x7f => (usize::from(l0), 2),
        0x81 => {
            let &[b0, ..] = rest else {
                return Err("truncated 1-byte DER length");
            };
            if b0 < 0x80 {
                return Err("non-minimal 1-byte DER length");
            }
            (usize::from(b0), 3)
        }
        0x82 => {
            let &[b0, b1, ..] = rest else {
                return Err("truncated 2-byte DER length");
            };
            if b0 == 0 {
                return Err("non-minimal 2-byte DER length");
            }
            ((usize::from(b0) << 8) | usize::from(b1), 4)
        }
        0x83 => {
            let &[b0, b1, b2, ..] = rest else {
                return Err("truncated 3-byte DER length");
            };
            if b0 == 0 {
                return Err("non-minimal 3-byte DER length");
            }
            (
                (usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2),
                5,
            )
        }
        _ => return Err("indefinite or oversized DER length"),
    };
    let end = hdr_len
        .checked_add(len)
        .filter(|&end| end <= input.len())
        .ok_or("DER value extends past input")?;
    Ok((
        Tlv {
            tag,
            value: &input[hdr_len..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

/// Reads one DER TLV of `expected_tag` spanning all of `input` with no trailing bytes.
pub(crate) fn whole_tlv(input: &[u8], expected_tag: u8) -> Result<&[u8], &'static str> {
    let (tlv, rest) = take_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err("unexpected DER tag");
    }
    if !rest.is_empty() {
        return Err("trailing bytes after DER element");
    }
    Ok(tlv.value)
}

/// Encodes `content` in minimal definite DER with `tag`.
pub(crate) fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = Vec::with_capacity(5 + n);
    out.push(tag);
    if let Ok(short) = u8::try_from(n)
        && short < 0x80
    {
        out.push(short);
    } else {
        let be = n.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let sig = &be[first..];
        out.push(0x80 | u8::try_from(sig.len()).expect("usize has at most 8 bytes"));
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(content);
    out
}

/// One X.509v3 extension entry (`OID`, `critical`, `extnValue` OCTET STRING contents).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CertExt<'a> {
    pub(crate) oid: &'a [u8],
    pub(crate) critical: bool,
    pub(crate) value: &'a [u8],
}

/// Parsed DER X.509 certificate fields needed by AMD chain and RA-TLS leaf verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedCert<'a> {
    pub(crate) tbs_raw: &'a [u8],
    pub(crate) sig_alg_body: &'a [u8],
    pub(crate) signature: &'a [u8],
    pub(crate) issuer_raw: &'a [u8],
    pub(crate) subject_raw: &'a [u8],
    pub(crate) not_before_unix: i64,
    pub(crate) not_after_unix: i64,
    pub(crate) spki_raw: &'a [u8],
    pub(crate) key_alg_body: &'a [u8],
    pub(crate) public_key_bits: &'a [u8],
    pub(crate) is_ca: bool,
    pub(crate) has_unknown_critical_ext: bool,
    pub(crate) extensions: Vec<CertExt<'a>>,
}

impl<'a> ParsedCert<'a> {
    pub(crate) fn extension(&self, oid: &[u8]) -> Option<CertExt<'a>> {
        self.extensions.iter().copied().find(|e| e.oid == oid)
    }
}

fn take_tag<'a>(input: &'a [u8], want: u8, what: &str) -> Result<(Tlv<'a>, &'a [u8]), String> {
    let (tlv, rest) = take_tlv(input).map_err(|e| format!("{what}: {e}"))?;
    if tlv.tag != want {
        return Err(format!(
            "{what}: tag {:#04x}, expected {want:#04x}",
            tlv.tag
        ));
    }
    Ok((tlv, rest))
}

fn bit_string_zero_unused<'a>(tlv: Tlv<'a>, what: &str) -> Result<&'a [u8], String> {
    let [0x00, bits @ ..] = tlv.value else {
        return Err(format!("{what}: BIT STRING must start with 0 unused bits"));
    };
    Ok(bits)
}

/// Parses a DER X.509 certificate strictly: exact outer bounds, matching inner/outer
/// `AlgorithmIdentifier`, valid validity window, unique extension OIDs, and `BasicConstraints`.
pub(crate) fn parse_x509(der: &[u8]) -> Result<ParsedCert<'_>, String> {
    let cert_body = whole_tlv(der, 0x30).map_err(|e| format!("X.509 outer SEQUENCE: {e}"))?;
    let (tbs_tlv, after_tbs) = take_tag(cert_body, 0x30, "tbsCertificate")?;
    let (sig_alg_tlv, after_alg) = take_tag(after_tbs, 0x30, "signatureAlgorithm")?;
    let (sig_val_tlv, tail) = take_tag(after_alg, 0x03, "signatureValue")?;
    if !tail.is_empty() {
        return Err("trailing bytes in X.509 Certificate".to_owned());
    }
    let signature = bit_string_zero_unused(sig_val_tlv, "signatureValue")?;

    let mut tbs = tbs_tlv.value;
    let mut version = 0_u8;
    if tbs.first() == Some(&0xa0) {
        let (ver_ctx, rest) = take_tag(tbs, 0xa0, "version")?;
        let ver_int =
            whole_tlv(ver_ctx.value, 0x02).map_err(|e| format!("version INTEGER: {e}"))?;
        let &[v] = ver_int else {
            return Err("unsupported X.509 version".to_owned());
        };
        if v == 0 || v > 2 {
            return Err(format!("invalid X.509 explicit version {v}"));
        }
        version = v;
        tbs = rest;
    }
    let (serial, tbs) = take_tag(tbs, 0x02, "serialNumber")?;
    if serial.value.is_empty() {
        return Err("empty X.509 serialNumber".to_owned());
    }
    let (inner_sig_alg, tbs) = take_tag(tbs, 0x30, "tbsCertificate.signature")?;
    if inner_sig_alg.raw != sig_alg_tlv.raw {
        return Err("tbsCertificate.signature disagrees with outer signatureAlgorithm".to_owned());
    }
    let (issuer, tbs) = take_tag(tbs, 0x30, "issuer")?;
    let (validity, tbs) = take_tag(tbs, 0x30, "validity")?;
    let (not_before_unix, not_after_unix) = parse_validity(validity.value)?;
    let (subject, tbs) = take_tag(tbs, 0x30, "subject")?;
    let (spki, mut tbs) = take_tag(tbs, 0x30, "subjectPublicKeyInfo")?;
    let (key_alg, spki_rest) = take_tag(spki.value, 0x30, "spki.algorithm")?;
    let (spk_bits, spki_tail) = take_tag(spki_rest, 0x03, "spki.subjectPublicKey")?;
    if !spki_tail.is_empty() {
        return Err("trailing bytes in SubjectPublicKeyInfo".to_owned());
    }
    let public_key_bits = bit_string_zero_unused(spk_bits, "spki.subjectPublicKey")?;

    for uid_tag in [0x81_u8, 0x82] {
        if tbs.first() == Some(&uid_tag) {
            if version < 1 {
                return Err("uniqueIdentifier requires X.509 v2 or v3".to_owned());
            }
            let (_, rest) = take_tag(tbs, uid_tag, "uniqueIdentifier")?;
            tbs = rest;
        }
    }
    let (extensions, is_ca, has_unknown_critical_ext) = if tbs.is_empty() {
        (Vec::new(), false, false)
    } else {
        if version != 2 {
            return Err("extensions require X.509 v3".to_owned());
        }
        let ext_ctx = whole_tlv(tbs, 0xa3).map_err(|e| format!("X.509 extensions [3]: {e}"))?;
        parse_extensions(ext_ctx)?
    };

    Ok(ParsedCert {
        tbs_raw: tbs_tlv.raw,
        sig_alg_body: sig_alg_tlv.value,
        signature,
        issuer_raw: issuer.raw,
        subject_raw: subject.raw,
        not_before_unix,
        not_after_unix,
        spki_raw: spki.raw,
        key_alg_body: key_alg.value,
        public_key_bits,
        is_ca,
        has_unknown_critical_ext,
        extensions,
    })
}

fn parse_validity(body: &[u8]) -> Result<(i64, i64), String> {
    let (t1, rest) = take_tlv(body).map_err(|e| format!("validity.notBefore: {e}"))?;
    let (t2, tail) = take_tlv(rest).map_err(|e| format!("validity.notAfter: {e}"))?;
    if !tail.is_empty() {
        return Err("trailing bytes in validity".to_owned());
    }
    let nb = parse_asn1_time(t1)?;
    let na = parse_asn1_time(t2)?;
    if nb > na {
        return Err("certificate notBefore is after notAfter".to_owned());
    }
    Ok((nb, na))
}

fn two_digits(b: &[u8]) -> Option<u32> {
    (b.len() == 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit())
        .then(|| u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0'))
}

fn parse_asn1_time(tlv: Tlv<'_>) -> Result<i64, String> {
    let (year, rest) = match tlv.tag {
        0x17 => {
            if tlv.value.len() != 13 || tlv.value[12] != b'Z' {
                return Err("UTCTime must be YYMMDDHHMMSSZ".to_owned());
            }
            let yy = two_digits(&tlv.value[..2]).ok_or("bad UTCTime year")?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (
                i32::try_from(y).expect("1950..=2049 fits i32"),
                &tlv.value[2..12],
            )
        }
        0x18 => {
            if tlv.value.len() != 15 || tlv.value[14] != b'Z' {
                return Err("GeneralizedTime must be YYYYMMDDHHMMSSZ".to_owned());
            }
            let hi = two_digits(&tlv.value[..2]).ok_or("bad GeneralizedTime century")?;
            let lo = two_digits(&tlv.value[2..4]).ok_or("bad GeneralizedTime year")?;
            (
                i32::try_from(hi * 100 + lo).expect("0..=9999 fits i32"),
                &tlv.value[4..14],
            )
        }
        other => return Err(format!("unsupported ASN.1 Time tag {other:#04x}")),
    };
    let month = u8::try_from(two_digits(&rest[0..2]).ok_or("bad month")?).expect("0..=99 fits u8");
    let day = u8::try_from(two_digits(&rest[2..4]).ok_or("bad day")?).expect("0..=99 fits u8");
    let hour = two_digits(&rest[4..6]).ok_or("bad hour")?;
    let minute = two_digits(&rest[6..8]).ok_or("bad minute")?;
    let second = two_digits(&rest[8..10]).ok_or("bad second")?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err("invalid clock field in ASN.1 Time".to_owned());
    }
    let days = civil_unix_day(year, month, day).ok_or("invalid calendar date in ASN.1 Time")?;
    Ok(days * 86_400 + i64::from(hour * 3600 + minute * 60 + second))
}

fn civil_unix_day(year: i32, month: u8, day: u8) -> Option<i64> {
    if day < 1 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn parse_extensions(ext_ctx: &[u8]) -> Result<(Vec<CertExt<'_>>, bool, bool), String> {
    let mut seq = whole_tlv(ext_ctx, 0x30).map_err(|e| format!("Extensions SEQUENCE: {e}"))?;
    if seq.is_empty() {
        return Err("X.509 Extensions SEQUENCE cannot be empty".to_owned());
    }
    let mut out: Vec<CertExt<'_>> = Vec::new();
    let mut is_ca = false;
    let mut has_unknown_critical = false;
    while !seq.is_empty() {
        let (ext_tlv, next_seq) = take_tag(seq, 0x30, "Extension")?;
        seq = next_seq;
        let (oid_tlv, mut fields) = take_tag(ext_tlv.value, 0x06, "Extension.extnID")?;
        if oid_tlv.value.is_empty() {
            return Err("empty Extension OID".to_owned());
        }
        if out.iter().any(|e| e.oid == oid_tlv.value) {
            return Err("duplicate X.509 extension OID".to_owned());
        }
        let mut critical = false;
        if fields.first() == Some(&0x01) {
            let (crit_tlv, rest) = take_tag(fields, 0x01, "Extension.critical")?;
            match crit_tlv.value {
                [0xff] => critical = true,
                [0x00] => return Err("DER BOOLEAN FALSE must be omitted in Extension".to_owned()),
                _ => return Err("non-canonical DER BOOLEAN in Extension".to_owned()),
            }
            fields = rest;
        }
        let val = whole_tlv(fields, 0x04).map_err(|e| format!("Extension.extnValue: {e}"))?;
        if oid_tlv.value == OID_BASIC_CONSTRAINTS {
            is_ca = parse_basic_constraints(val)?;
        } else if critical && oid_tlv.value != OID_KEY_USAGE {
            has_unknown_critical = true;
        }
        out.push(CertExt {
            oid: oid_tlv.value,
            critical,
            value: val,
        });
    }
    Ok((out, is_ca, has_unknown_critical))
}

fn parse_basic_constraints(extn_val: &[u8]) -> Result<bool, String> {
    let mut seq = whole_tlv(extn_val, 0x30).map_err(|e| format!("BasicConstraints: {e}"))?;
    let mut ca = false;
    if seq.first() == Some(&0x01) {
        let (b, rest) = take_tag(seq, 0x01, "BasicConstraints.cA")?;
        match b.value {
            [0xff] => ca = true,
            [0x00] => return Err("BasicConstraints: DER BOOLEAN FALSE must be omitted".to_owned()),
            _ => return Err("BasicConstraints: invalid BOOLEAN".to_owned()),
        }
        seq = rest;
    }
    if !seq.is_empty() {
        let path_len =
            whole_tlv(seq, 0x02).map_err(|e| format!("BasicConstraints.pathLen: {e}"))?;
        if path_len.is_empty() || (path_len[0] & 0x80) != 0 {
            return Err("BasicConstraints: negative or empty pathLenConstraint".to_owned());
        }
    }
    Ok(ca)
}

fn check_sha384_alg_id(seq_body: &[u8]) -> Result<(), &'static str> {
    let (oid, rest) = take_tlv(seq_body)?;
    if oid.tag != 0x06 || oid.value != OID_SHA384 {
        return Err("expected SHA-384 OID");
    }
    if !rest.is_empty() && rest != [0x05, 0x00] {
        return Err("unexpected SHA-384 AlgorithmIdentifier parameters");
    }
    Ok(())
}

/// Checks that an `AlgorithmIdentifier` body is RSASSA-PSS with SHA-384, MGF1-SHA-384, and
/// 48-byte salt (`ring::signature::RSA_PSS_2048_8192_SHA384`).
pub(crate) fn check_rsa_pss_sha384_alg(alg_body: &[u8]) -> Result<(), &'static str> {
    let (oid, params_raw) = take_tlv(alg_body)?;
    if oid.tag != 0x06 || oid.value != OID_RSASSA_PSS {
        return Err("signature algorithm is not RSASSA-PSS");
    }
    let params = whole_tlv(params_raw, 0x30)?;
    let (h_ctx, rest) = take_tlv(params)?;
    if h_ctx.tag != 0xa0 {
        return Err("RSASSA-PSS missing hashAlgorithm [0]");
    }
    check_sha384_alg_id(whole_tlv(h_ctx.value, 0x30)?)?;

    let (mgf_ctx, rest) = take_tlv(rest)?;
    if mgf_ctx.tag != 0xa1 {
        return Err("RSASSA-PSS missing maskGenAlgorithm [1]");
    }
    let mgf_seq = whole_tlv(mgf_ctx.value, 0x30)?;
    let (mgf_oid, mgf_param) = take_tlv(mgf_seq)?;
    if mgf_oid.tag != 0x06 || mgf_oid.value != OID_MGF1 {
        return Err("RSASSA-PSS maskGenAlgorithm is not MGF1");
    }
    check_sha384_alg_id(whole_tlv(mgf_param, 0x30)?)?;

    let (salt_ctx, rest) = take_tlv(rest)?;
    if salt_ctx.tag != 0xa2 || whole_tlv(salt_ctx.value, 0x02)? != [0x30] {
        return Err("RSASSA-PSS saltLength must be 48");
    }
    if !rest.is_empty() {
        let tr = whole_tlv(rest, 0xa3)?;
        if whole_tlv(tr, 0x02)? != [0x01] {
            return Err("RSASSA-PSS trailerField must be 1");
        }
    }
    Ok(())
}

/// Checks that an SPKI `AlgorithmIdentifier` body is `rsaEncryption`.
pub(crate) fn check_rsa_spki_alg(alg_body: &[u8]) -> Result<(), &'static str> {
    let (oid, rest) = take_tlv(alg_body)?;
    if oid.tag != 0x06 || oid.value != OID_RSA_ENCRYPTION {
        return Err("SPKI algorithm is not rsaEncryption");
    }
    if !rest.is_empty() && rest != [0x05, 0x00] {
        return Err("unexpected rsaEncryption parameters");
    }
    Ok(())
}

/// Checks that an SPKI `AlgorithmIdentifier` body is `id-ecPublicKey` on `secp384r1`.
pub(crate) fn check_p384_spki_alg(alg_body: &[u8]) -> Result<(), &'static str> {
    let (oid, rest) = take_tlv(alg_body)?;
    if oid.tag != 0x06 || oid.value != OID_EC_PUBLIC_KEY {
        return Err("SPKI algorithm is not id-ecPublicKey");
    }
    if whole_tlv(rest, 0x06)? != OID_SECP384R1 {
        return Err("EC curve is not secp384r1 (P-384)");
    }
    Ok(())
}

#[cfg(test)]
fn der_uint_to_be48(int_bytes: &[u8]) -> Result<[u8; 48], &'static str> {
    if int_bytes.is_empty() || (int_bytes[0] & 0x80) != 0 {
        return Err("ECDSA scalar INTEGER is negative or empty");
    }
    if int_bytes.len() > 1 && int_bytes[0] == 0 && (int_bytes[1] & 0x80) == 0 {
        return Err("ECDSA scalar INTEGER has non-minimal leading zero");
    }
    let stripped = int_bytes.strip_prefix(&[0x00]).unwrap_or(int_bytes);
    if stripped.is_empty() || stripped.len() > 48 {
        return Err("ECDSA P-384 scalar out of 1..=48 byte range");
    }
    let mut out = [0_u8; 48];
    out[48 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

/// Converts an ASN.1 DER ECDSA-P384 signature `SEQUENCE { r INTEGER, s INTEGER }` to the
/// 96-byte fixed big-endian `(r || s)` representation `ring` verifies.
#[cfg(test)]
pub(crate) fn ecdsa_der_to_fixed_p384(der_sig: &[u8]) -> Result<[u8; 96], &'static str> {
    let seq = whole_tlv(der_sig, 0x30)?;
    let (r_tlv, rest) = take_tlv(seq)?;
    if r_tlv.tag != 0x02 {
        return Err("ECDSA signature r is not an INTEGER");
    }
    let s_bytes = whole_tlv(rest, 0x02)?;
    let r = der_uint_to_be48(r_tlv.value)?;
    let s = der_uint_to_be48(s_bytes)?;
    let mut out = [0_u8; 96];
    out[..48].copy_from_slice(&r);
    out[48..].copy_from_slice(&s);
    Ok(out)
}

/// Converts a SEV-SNP report's raw 144-byte `[r_le(72), s_le(72)]` signature into the 96-byte
/// fixed big-endian `(r || s)` representation `ring` verifies.
pub(crate) fn report_le_sig_to_fixed_p384(sig_144: &[u8]) -> Result<[u8; 96], &'static str> {
    if sig_144.len() != 144 {
        return Err("SEV-SNP ECDSA signature slice must be 144 bytes");
    }
    let (r_le, s_le) = (&sig_144[..72], &sig_144[72..144]);
    if r_le[48..].iter().any(|&b| b != 0) || s_le[48..].iter().any(|&b| b != 0) {
        return Err("SEV-SNP ECDSA signature has non-zero padding above 48 bytes");
    }
    let mut out = [0_u8; 96];
    for i in 0..48 {
        out[i] = r_le[47 - i];
        out[48 + i] = s_le[47 - i];
    }
    if out[..48].iter().all(|&b| b == 0) || out[48..].iter().all(|&b| b == 0) {
        return Err("SEV-SNP ECDSA signature has a zero r or s scalar");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_tlv_and_ecdsa_scalar_helpers_enforce_minimal_canonical_forms() {
        for len in [0_usize, 1, 0x7f, 0x80, 0xff, 0x100, 0x1_0000] {
            let payload = vec![0xaa; len];
            let encoded = encode_tlv(0x04, &payload);
            assert_eq!(whole_tlv(&encoded, 0x04).unwrap(), payload.as_slice());
        }
        assert!(whole_tlv(&encode_tlv(0x04, b"x"), 0x02).is_err());
        let mut trailing = encode_tlv(0x04, b"x");
        trailing.push(0);
        assert!(whole_tlv(&trailing, 0x04).is_err());

        for bad in [
            &[][..],
            &[0x04],
            &[0x04, 0x81],
            &[0x04, 0x81, 0x7f],
            &[0x04, 0x82, 0x00],
            &[0x04, 0x82, 0x00, 0x80],
            &[0x04, 0x83, 0x00, 0x01],
            &[0x04, 0x83, 0x00, 0x01, 0x00],
            &[0x04, 0x80],
            &[0x04, 0x84, 0x01, 0, 0, 0],
            &[0x04, 0x05, 0x01],
        ] {
            assert!(take_tlv(bad).is_err(), "{bad:02x?}");
        }

        // ASN.1 DER ECDSA -> fixed 96-byte BE (including high-bit 0x00 sign pad).
        let mut r_int = vec![0x00];
        r_int.extend_from_slice(&[0x81; 48]);
        let s_int = vec![0x05];
        let mut seq_body = encode_tlv(0x02, &r_int);
        seq_body.extend_from_slice(&encode_tlv(0x02, &s_int));
        let fixed = ecdsa_der_to_fixed_p384(&encode_tlv(0x30, &seq_body)).unwrap();
        assert_eq!(&fixed[..48], &[0x81; 48]);
        assert_eq!(fixed[95], 0x05);
        assert!(fixed[48..95].iter().all(|&b| b == 0));

        // Invalid DER ECDSA forms.
        assert!(ecdsa_der_to_fixed_p384(&encode_tlv(0x30, &encode_tlv(0x04, &[1]))).is_err());
        let neg = [encode_tlv(0x02, &[0x80]), encode_tlv(0x02, &[1])].concat();
        assert!(ecdsa_der_to_fixed_p384(&encode_tlv(0x30, &neg)).is_err());
        let non_min = [encode_tlv(0x02, &[0x00, 0x01]), encode_tlv(0x02, &[1])].concat();
        assert!(ecdsa_der_to_fixed_p384(&encode_tlv(0x30, &non_min)).is_err());
        let too_big = [encode_tlv(0x02, &[0x01; 49]), encode_tlv(0x02, &[1])].concat();
        assert!(ecdsa_der_to_fixed_p384(&encode_tlv(0x30, &too_big)).is_err());

        // Report LE 144-byte signature conversion.
        let mut raw_sig = [0_u8; 144];
        raw_sig[0] = 0x11;
        raw_sig[72] = 0x22;
        let rep_fixed = report_le_sig_to_fixed_p384(&raw_sig).unwrap();
        assert_eq!(rep_fixed[47], 0x11);
        assert_eq!(rep_fixed[95], 0x22);
        assert!(report_le_sig_to_fixed_p384(&[0; 10]).is_err());
        assert!(report_le_sig_to_fixed_p384(&[0; 144]).is_err());
        raw_sig[50] = 1;
        assert!(report_le_sig_to_fixed_p384(&raw_sig).is_err());
    }

    #[test]
    fn x509_parser_parses_builtin_amd_certs_and_rejects_malformed_inputs() {
        let milan_ark = include_bytes!("certs/milan_ark.der");
        let parsed = parse_x509(milan_ark).unwrap();
        assert!(parsed.is_ca);
        assert!(!parsed.has_unknown_critical_ext);
        assert_eq!(parsed.issuer_raw, parsed.subject_raw);
        assert!(parsed.not_before_unix < parsed.not_after_unix);
        check_rsa_pss_sha384_alg(parsed.sig_alg_body).unwrap();
        check_rsa_spki_alg(parsed.key_alg_body).unwrap();

        // GeneralizedTime (tag 0x18), v2 uniqueIdentifier, BasicConstraints pathLen, critical ext.
        let spki = [
            encode_tlv(
                0x30,
                &[
                    encode_tlv(0x06, OID_EC_PUBLIC_KEY),
                    encode_tlv(0x06, OID_SECP384R1),
                ]
                .concat(),
            ),
            encode_tlv(0x03, &[0x00, 0x04]),
        ]
        .concat();
        let bc_val = encode_tlv(
            0x30,
            &[encode_tlv(0x01, &[0xff]), encode_tlv(0x02, &[0x01])].concat(),
        );
        let bc_ext = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, OID_BASIC_CONSTRAINTS),
                encode_tlv(0x01, &[0xff]),
                encode_tlv(0x04, &bc_val),
            ]
            .concat(),
        );
        let crit_unknown = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, &[0x2a, 0x03]),
                encode_tlv(0x01, &[0xff]),
                encode_tlv(0x04, b""),
            ]
            .concat(),
        );
        let sig_alg = encode_tlv(0x30, &encode_tlv(0x06, OID_RSA_ENCRYPTION));
        let validity = encode_tlv(
            0x30,
            &[
                encode_tlv(0x17, b"990101000000Z"),
                encode_tlv(0x18, b"20991231235959Z"),
            ]
            .concat(),
        );
        let name = encode_tlv(0x30, &encode_tlv(0x31, &[]));
        let tbs = encode_tlv(
            0x30,
            &[
                encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])),
                encode_tlv(0x02, &[0x01]),
                sig_alg.clone(),
                name.clone(),
                validity.clone(),
                name.clone(),
                encode_tlv(0x30, &spki),
                encode_tlv(0x81, &[0x00]),
                encode_tlv(0xa3, &encode_tlv(0x30, &[bc_ext, crit_unknown].concat())),
            ]
            .concat(),
        );
        let synth = encode_tlv(
            0x30,
            &[tbs, sig_alg.clone(), encode_tlv(0x03, &[0x00, 0xaa])].concat(),
        );
        let p2 = parse_x509(&synth).unwrap();
        assert!(p2.is_ca);
        assert!(p2.has_unknown_critical_ext);
        assert!(p2.extension(&[0x2a, 0x03]).unwrap().critical);
        check_p384_spki_alg(p2.key_alg_body).unwrap();

        // v1 cert without extensions.
        let tbs_v1 = encode_tlv(
            0x30,
            &[
                encode_tlv(0x02, &[0x01]),
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                encode_tlv(0x30, &spki),
            ]
            .concat(),
        );
        let v1_cert = encode_tlv(0x30, &[tbs_v1, sig_alg, encode_tlv(0x03, &[0x00])].concat());
        assert!(!parse_x509(&v1_cert).unwrap().is_ca);
    }

    #[test]
    fn x509_and_asn1_time_reject_malformed_inputs() {
        assert!(parse_x509(b"bad").is_err());
        assert!(check_rsa_pss_sha384_alg(&encode_tlv(0x06, OID_RSA_ENCRYPTION)).is_err());
        assert!(check_rsa_spki_alg(&encode_tlv(0x06, OID_SECP384R1)).is_err());
        assert!(check_p384_spki_alg(&encode_tlv(0x06, OID_RSA_ENCRYPTION)).is_err());
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"bad",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x18,
                value: b"bad",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x13,
                value: b"250101000000Z",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"250101250000Z",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"250230000000Z",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"250001000000Z",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"250100000000Z",
                raw: b""
            })
            .is_err()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"240229000000Z",
                raw: b""
            })
            .is_ok()
        );
        assert!(
            parse_asn1_time(Tlv {
                tag: 0x17,
                value: b"250430000000Z",
                raw: b""
            })
            .is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table of malformed DER X.509 tbsCertificate and validity cases"
    )]
    fn x509_extensions_validity_and_alg_edge_cases() {
        let sig_alg = encode_tlv(0x30, &encode_tlv(0x06, OID_RSA_ENCRYPTION));
        let other_alg = encode_tlv(0x30, &encode_tlv(0x06, OID_SECP384R1));
        let name = encode_tlv(0x30, &encode_tlv(0x31, &[]));
        let t_early = encode_tlv(0x17, b"240229000000Z");
        let t_late = encode_tlv(0x17, b"250430000000Z");
        let validity = encode_tlv(0x30, &[t_early.clone(), t_late.clone()].concat());
        let spki_ok = encode_tlv(
            0x30,
            &[
                encode_tlv(0x30, &encode_tlv(0x06, OID_RSA_ENCRYPTION)),
                encode_tlv(0x03, &[0x00, 0x01]),
            ]
            .concat(),
        );
        let wrap_cert = |tbs_fields: Vec<u8>, outer_alg: &[u8], sig_val: Vec<u8>, extra: &[u8]| {
            let mut body = [encode_tlv(0x30, &tbs_fields), outer_alg.to_vec(), sig_val].concat();
            body.extend_from_slice(extra);
            encode_tlv(0x30, &body)
        };
        let base_tbs = |ver: Option<Vec<u8>>,
                        ser: Vec<u8>,
                        in_alg: &[u8],
                        val: Vec<u8>,
                        spki: Vec<u8>,
                        tail: Vec<u8>| {
            let mut out = Vec::new();
            if let Some(v) = ver {
                out.extend_from_slice(&v);
            }
            out.extend_from_slice(&ser);
            out.extend_from_slice(in_alg);
            out.extend_from_slice(&name);
            out.extend_from_slice(&val);
            out.extend_from_slice(&name);
            out.extend_from_slice(&spki);
            out.extend_from_slice(&tail);
            out
        };
        let v3 = || Some(encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])));
        let ser1 = || encode_tlv(0x02, &[0x01]);
        let sig_ok = || encode_tlv(0x03, &[0x00, 0xaa]);

        // Empty outer SEQUENCE, wrong tbs tag, trailing cert bytes, non-zero sig unused bits.
        assert!(parse_x509(&encode_tlv(0x30, &[])).is_err());
        assert!(parse_x509(&encode_tlv(0x30, &encode_tlv(0x02, &[1]))).is_err());
        let ok_tbs = base_tbs(
            v3(),
            ser1(),
            &sig_alg,
            validity.clone(),
            spki_ok.clone(),
            vec![],
        );
        assert!(parse_x509(&wrap_cert(ok_tbs.clone(), &sig_alg, sig_ok(), &[0x00])).is_err());
        assert!(
            parse_x509(&wrap_cert(
                ok_tbs,
                &sig_alg,
                encode_tlv(0x03, &[0x01, 0xaa]),
                &[]
            ))
            .is_err()
        );

        // Version errors, empty serial, mismatched inner/outer sig_alg, trailing SPKI bytes.
        for bad_tbs in [
            base_tbs(
                Some(encode_tlv(0xa0, &encode_tlv(0x04, &[1]))),
                ser1(),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                Some(encode_tlv(0xa0, &encode_tlv(0x02, &[1, 2]))),
                ser1(),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                Some(encode_tlv(0xa0, &encode_tlv(0x02, &[3]))),
                ser1(),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                encode_tlv(0x02, &[]),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                ser1(),
                &other_alg,
                validity.clone(),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                validity.clone(),
                encode_tlv(
                    0x30,
                    &[
                        encode_tlv(0x30, &encode_tlv(0x06, OID_RSA_ENCRYPTION)),
                        encode_tlv(0x03, &[0x00, 0x01]),
                        vec![0x00],
                    ]
                    .concat(),
                ),
                vec![],
            ),
            base_tbs(
                None,
                ser1(),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                encode_tlv(0x81, &[0]),
            ),
            base_tbs(
                Some(encode_tlv(0xa0, &encode_tlv(0x02, &[1]))),
                ser1(),
                &sig_alg,
                validity.clone(),
                spki_ok.clone(),
                encode_tlv(0xa3, &encode_tlv(0x30, &[])),
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                validity,
                spki_ok.clone(),
                encode_tlv(0xa4, &[]),
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                encode_tlv(0x30, &[]),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                encode_tlv(0x30, &t_early),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                encode_tlv(0x30, &[t_early.clone(), t_late.clone(), vec![0]].concat()),
                spki_ok.clone(),
                vec![],
            ),
            base_tbs(
                v3(),
                ser1(),
                &sig_alg,
                encode_tlv(0x30, &[t_late, t_early].concat()),
                spki_ok,
                vec![],
            ),
        ] {
            assert!(parse_x509(&wrap_cert(bad_tbs, &sig_alg, sig_ok(), &[])).is_err());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers every X.509 extension and AlgorithmIdentifier rejection arm"
    )]
    fn extension_and_alg_identifier_error_branches() {
        // parse_extensions + parse_basic_constraints branches.
        assert!(parse_extensions(&encode_tlv(0x04, &[])).is_err());
        assert!(parse_extensions(&encode_tlv(0x30, &[])).is_err());
        let mk_ext = |oid: &[u8], crit: Option<&[u8]>, val_tlv: Vec<u8>| {
            let mut b = encode_tlv(0x06, oid);
            if let Some(c) = crit {
                b.extend_from_slice(&encode_tlv(0x01, c));
            }
            b.extend_from_slice(&val_tlv);
            encode_tlv(0x30, &b)
        };
        assert!(
            parse_extensions(&encode_tlv(0x30, &mk_ext(&[], None, encode_tlv(0x04, &[])))).is_err()
        );
        let dup = [
            mk_ext(OID_KEY_USAGE, None, encode_tlv(0x04, &[])),
            mk_ext(OID_KEY_USAGE, None, encode_tlv(0x04, &[])),
        ]
        .concat();
        assert!(parse_extensions(&encode_tlv(0x30, &dup)).is_err());
        assert!(
            parse_extensions(&encode_tlv(
                0x30,
                &mk_ext(OID_KEY_USAGE, Some(&[0x00]), encode_tlv(0x04, &[]))
            ))
            .is_err()
        );
        assert!(
            parse_extensions(&encode_tlv(
                0x30,
                &mk_ext(OID_KEY_USAGE, Some(&[0x02]), encode_tlv(0x04, &[]))
            ))
            .is_err()
        );
        assert!(
            parse_extensions(&encode_tlv(
                0x30,
                &mk_ext(OID_KEY_USAGE, None, encode_tlv(0x02, &[1]))
            ))
            .is_err()
        );
        // Empty BasicConstraints SEQUENCE (cA omitted -> false).
        let (_, is_ca, _) = parse_extensions(&encode_tlv(
            0x30,
            &mk_ext(
                OID_BASIC_CONSTRAINTS,
                None,
                encode_tlv(0x04, &encode_tlv(0x30, &[])),
            ),
        ))
        .unwrap();
        assert!(!is_ca);
        assert!(parse_basic_constraints(&encode_tlv(0x04, &[])).is_err());
        assert!(parse_basic_constraints(&encode_tlv(0x30, &encode_tlv(0x01, &[0x00]))).is_err());
        assert!(parse_basic_constraints(&encode_tlv(0x30, &encode_tlv(0x01, &[0x02]))).is_err());
        assert!(parse_basic_constraints(&encode_tlv(0x30, &encode_tlv(0x04, &[]))).is_err());
        assert!(parse_basic_constraints(&encode_tlv(0x30, &encode_tlv(0x02, &[0x80]))).is_err());

        // RSASSA-PSS / SHA-384 / RSA / P-384 AlgorithmIdentifier branches.
        let sha384_seq = encode_tlv(0x30, &encode_tlv(0x06, OID_SHA384));
        let mgf_ok = encode_tlv(
            0xa1,
            &encode_tlv(
                0x30,
                &[encode_tlv(0x06, OID_MGF1), sha384_seq.clone()].concat(),
            ),
        );
        let h_ok = encode_tlv(0xa0, &sha384_seq);
        let salt_ok = encode_tlv(0xa2, &encode_tlv(0x02, &[0x30]));
        let pss_wrap = |params: Vec<u8>| {
            [encode_tlv(0x06, OID_RSASSA_PSS), encode_tlv(0x30, &params)].concat()
        };

        // Valid PSS without optional [3] trailerField, and invalid [3] != 1.
        check_rsa_pss_sha384_alg(&pss_wrap(
            [h_ok.clone(), mgf_ok.clone(), salt_ok.clone()].concat(),
        ))
        .unwrap();
        let bad_tr = encode_tlv(0xa3, &encode_tlv(0x02, &[0x02]));
        assert!(
            check_rsa_pss_sha384_alg(&pss_wrap(
                [h_ok.clone(), mgf_ok.clone(), salt_ok.clone(), bad_tr].concat()
            ))
            .is_err()
        );
        assert!(check_rsa_pss_sha384_alg(&pss_wrap(encode_tlv(0xa1, &[]))).is_err());
        let bad_h_oid = encode_tlv(
            0xa0,
            &encode_tlv(0x30, &encode_tlv(0x06, OID_RSA_ENCRYPTION)),
        );
        assert!(check_rsa_pss_sha384_alg(&pss_wrap(bad_h_oid)).is_err());
        let bad_h_param = encode_tlv(
            0xa0,
            &encode_tlv(
                0x30,
                &[encode_tlv(0x06, OID_SHA384), vec![0x05, 0x01]].concat(),
            ),
        );
        assert!(check_rsa_pss_sha384_alg(&pss_wrap(bad_h_param)).is_err());
        assert!(check_rsa_pss_sha384_alg(&pss_wrap([h_ok.clone(), salt_ok].concat())).is_err());
        let bad_mgf = encode_tlv(0xa1, &encode_tlv(0x30, &encode_tlv(0x06, OID_SHA384)));
        assert!(check_rsa_pss_sha384_alg(&pss_wrap([h_ok.clone(), bad_mgf].concat())).is_err());
        let bad_salt = encode_tlv(0xa2, &encode_tlv(0x02, &[0x20]));
        assert!(check_rsa_pss_sha384_alg(&pss_wrap([h_ok, mgf_ok, bad_salt].concat())).is_err());
        assert!(
            check_rsa_spki_alg(&[encode_tlv(0x06, OID_RSA_ENCRYPTION), vec![0x05, 0x01]].concat())
                .is_err()
        );
        assert!(
            check_p384_spki_alg(
                &[
                    encode_tlv(0x06, OID_EC_PUBLIC_KEY),
                    encode_tlv(0x06, OID_SHA384)
                ]
                .concat()
            )
            .is_err()
        );
    }
}
