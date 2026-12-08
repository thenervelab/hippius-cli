//! Deterministic CBOR (RFC 8949 section 4.2.1) for App Engine observations, RA-TLS CMW records,
//! `REPORT_DATA` preimages, and signed owner requests.

#![forbid(unsafe_code)]

/// Maximum nesting depth accepted when decoding untrusted CBOR.
const MAX_DEPTH: usize = 8;

/// A CBOR value of the subset App Engine formats use, plus negative integers and simple
/// booleans/null so forward-tolerant decoders can skip unknown additive fields cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cbor {
    Uint(u64),
    NegInt(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Simple(u8),
}

/// Why decoding canonical CBOR failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CborError {
    /// Truncated, unsupported major type, invalid UTF-8, trailing bytes, or too deep.
    Syntax(&'static str),
    /// Valid CBOR that violates RFC 8949 deterministic encoding (non-shortest integer/length,
    /// unsorted map keys, or duplicate map keys).
    NonCanonical(&'static str),
}

impl CborError {
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Syntax(why) | Self::NonCanonical(why) => why,
        }
    }
}

fn push_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let hi = major << 5;
    if let Ok(small) = u8::try_from(n)
        && small < 24
    {
        out.push(hi | small);
    } else if let Ok(b) = u8::try_from(n) {
        out.push(hi | 0x18);
        out.push(b);
    } else if let Ok(w) = u16::try_from(n) {
        out.push(hi | 0x19);
        out.extend_from_slice(&w.to_be_bytes());
    } else if let Ok(d) = u32::try_from(n) {
        out.push(hi | 0x1a);
        out.extend_from_slice(&d.to_be_bytes());
    } else {
        out.push(hi | 0x1b);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Deterministically encodes `value` under RFC 8949 section 4.2.1 (length-first then bytewise key
/// ordering, shortest integer/length headers, no duplicate map keys).
pub(crate) fn encode_canonical(value: &Cbor) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_into(value, &mut out)?;
    Ok(out)
}

fn encode_into(value: &Cbor, out: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        Cbor::Uint(n) => push_head(out, 0, *n),
        Cbor::NegInt(n) => push_head(out, 1, *n),
        Cbor::Bytes(bytes) => {
            push_head(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Cbor::Text(text) => {
            push_head(out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        Cbor::Array(items) => {
            push_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out)?;
            }
        }
        Cbor::Map(entries) => {
            let mut pairs = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let kb = encode_canonical(k)?;
                let vb = encode_canonical(v)?;
                pairs.push((kb, vb));
            }
            pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(CborError::NonCanonical("duplicate map key"));
            }
            push_head(out, 5, pairs.len() as u64);
            for (kb, vb) in pairs {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        Cbor::Simple(info) => out.push((7 << 5) | (*info & 0x1f)),
    }
    Ok(())
}

/// Decodes `bytes` as one canonical CBOR item with nothing trailing.
pub(crate) fn decode_canonical(bytes: &[u8]) -> Result<Cbor, CborError> {
    let mut cursor = Cursor { bytes, pos: 0 };
    let item = cursor.item(0)?;
    if cursor.pos != bytes.len() {
        return Err(CborError::Syntax("trailing bytes after CBOR value"));
    }
    let reencoded = encode_canonical(&item)?;
    if reencoded != bytes {
        return Err(CborError::NonCanonical("non-canonical CBOR encoding"));
    }
    Ok(item)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(CborError::Syntax("truncated CBOR input"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn arg(&mut self, info: u8) -> Result<u64, CborError> {
        match info {
            0..=23 => Ok(u64::from(info)),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(CborError::NonCanonical("non-shortest 1-byte argument"));
                }
                Ok(v)
            }
            25 => {
                let s = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([s[0], s[1]]));
                if v <= 0xff {
                    return Err(CborError::NonCanonical("non-shortest 2-byte argument"));
                }
                Ok(v)
            }
            26 => {
                let s = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
                if v <= 0xffff {
                    return Err(CborError::NonCanonical("non-shortest 4-byte argument"));
                }
                Ok(v)
            }
            27 => {
                let s = self.take(8)?;
                let v = u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                if v <= 0xffff_ffff {
                    return Err(CborError::NonCanonical("non-shortest 8-byte argument"));
                }
                Ok(v)
            }
            _ => Err(CborError::Syntax("indefinite or reserved CBOR argument")),
        }
    }

    fn len_arg(&mut self, info: u8) -> Result<usize, CborError> {
        let n = self.arg(info)?;
        usize::try_from(n).map_err(|_| CborError::Syntax("CBOR length overflows usize"))
    }

    fn item(&mut self, depth: usize) -> Result<Cbor, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::Syntax("CBOR nesting exceeds maximum depth"));
        }
        let head = self.take(1)?[0];
        let (major, info) = (head >> 5, head & 0x1f);
        match major {
            0 => Ok(Cbor::Uint(self.arg(info)?)),
            1 => Ok(Cbor::NegInt(self.arg(info)?)),
            2 => {
                let n = self.len_arg(info)?;
                Ok(Cbor::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.len_arg(info)?;
                let raw = self.take(n)?;
                let s = std::str::from_utf8(raw)
                    .map_err(|_| CborError::Syntax("CBOR text string is not UTF-8"))?;
                Ok(Cbor::Text(s.to_owned()))
            }
            4 => {
                let n = self.len_arg(info)?;
                if n > self.bytes.len() - self.pos {
                    return Err(CborError::Syntax("CBOR array length exceeds input"));
                }
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            5 => {
                let n = self.len_arg(info)?;
                if n > self.bytes.len() - self.pos {
                    return Err(CborError::Syntax("CBOR map length exceeds input"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.item(depth + 1)?;
                    let v = self.item(depth + 1)?;
                    entries.push((k, v));
                }
                Ok(Cbor::Map(entries))
            }
            7 if matches!(info, 20..=22) => Ok(Cbor::Simple(info)),
            _ => Err(CborError::Syntax("unsupported CBOR major type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cbor_roundtrips_every_length_class_and_sorts_map_keys() {
        for n in [
            0_u64,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX) + 1,
        ] {
            let encoded = encode_canonical(&Cbor::Uint(n)).unwrap();
            assert_eq!(decode_canonical(&encoded).unwrap(), Cbor::Uint(n));
            let neg_encoded = encode_canonical(&Cbor::NegInt(n)).unwrap();
            assert_eq!(decode_canonical(&neg_encoded).unwrap(), Cbor::NegInt(n));
        }
        for s in 20_u8..=22 {
            let encoded = encode_canonical(&Cbor::Simple(s)).unwrap();
            assert_eq!(decode_canonical(&encoded).unwrap(), Cbor::Simple(s));
        }
        // Length-first key sorting: "b" (len 1) comes before "aa" (len 2).
        let map = Cbor::Map(vec![
            (Cbor::Text("aa".to_owned()), Cbor::Uint(2)),
            (Cbor::Text("b".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("a".to_owned()), Cbor::Bytes(vec![0x11, 0x22])),
        ]);
        let encoded = encode_canonical(&map).unwrap();
        let decoded = decode_canonical(&encoded).unwrap();
        assert_eq!(
            decoded,
            Cbor::Map(vec![
                (Cbor::Text("a".to_owned()), Cbor::Bytes(vec![0x11, 0x22])),
                (Cbor::Text("b".to_owned()), Cbor::Uint(1)),
                (Cbor::Text("aa".to_owned()), Cbor::Uint(2)),
            ])
        );
        // Duplicate key refused on encode and decode.
        let dup = Cbor::Map(vec![
            (Cbor::Text("k".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("k".to_owned()), Cbor::Uint(2)),
        ]);
        assert_eq!(
            encode_canonical(&dup).unwrap_err().as_str(),
            "duplicate map key"
        );
    }

    #[test]
    fn decode_refuses_non_canonical_and_malformed_inputs() {
        for non_canon in [
            &[0x18, 0x17][..],                           // uint 23 in 2 bytes
            &[0x19, 0x00, 0xff],                         // uint 255 in 3 bytes
            &[0x1a, 0x00, 0x00, 0xff, 0xff],             // uint 65535 in 5 bytes
            &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 1],    // uint <= u32::MAX in 9 bytes
            &[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02], // unsorted map keys
            &[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02], // duplicate map keys
        ] {
            assert!(
                matches!(decode_canonical(non_canon), Err(CborError::NonCanonical(_))),
                "{non_canon:02x?}"
            );
        }
        let mut deep = vec![0x81; MAX_DEPTH + 2];
        deep.push(0x00);
        for syntax in [
            &[][..],
            &[0x18],                   // truncated
            &[0x9f, 0x01, 0xff],       // indefinite array
            &[0xc0, 0x00],             // tag (major 6)
            &[0xf7],                   // undefined (unsupported simple value)
            &[0x61, 0xff],             // invalid UTF-8 text
            &[0x01, 0x02],             // trailing byte
            &[0x85, 0x01],             // array length > remaining
            &[0xa5, 0x61, b'a', 0x01], // map length > remaining
            deep.as_slice(),           // depth > MAX_DEPTH
        ] {
            let err = decode_canonical(syntax).unwrap_err();
            assert_ne!(err.as_str(), "");
            assert!(matches!(err, CborError::Syntax(_)), "{syntax:02x?}");
        }
    }
}
