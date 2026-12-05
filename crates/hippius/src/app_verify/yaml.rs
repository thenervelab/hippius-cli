//! Restricted-YAML gate and strict JSON parser for App Engine compose, evidence, and quote
//! documents.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Maximum compose size in bytes (64 KiB).
pub(crate) const MAX_COMPOSE_BYTES: usize = 64 * 1024;

/// Maximum integer accepted in restricted YAML (`2^53 - 1`).
pub(crate) const MAX_INT: u64 = (1 << 53) - 1;

const MAX_ENTRIES: usize = 1024;
const MAX_JSON_NODES: usize = 4096;
const MAX_JSON_KEY_BYTES: usize = 256;

/// Why `parse_strict` rejected a JSON document.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StrictError {
    Syntax(String),
    Null(String),
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }

    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }

    fn visit_string<E>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }

    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Strict(Value::Array(out)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let Strict(v) = map.next_value()?;
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate key `{k}`")));
            }
            out.insert(k, v);
        }
        Ok(Strict(Value::Object(out)))
    }
}

/// Parses `bytes` as strict JSON: no duplicate keys, no `null`, bounded node count and key length.
pub(crate) fn parse_strict(bytes: &[u8]) -> Result<Value, StrictError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let Strict(root) =
        Strict::deserialize(&mut de).map_err(|e| StrictError::Syntax(e.to_string()))?;
    de.end().map_err(|e| StrictError::Syntax(e.to_string()))?;

    let mut stack: Vec<(&Value, String)> = vec![(&root, "$".to_owned())];
    let mut count = 0_usize;
    let mut first_null: Option<String> = None;
    while let Some((val, path)) = stack.pop() {
        count += 1;
        if count > MAX_JSON_NODES {
            return Err(StrictError::Syntax(format!(
                "more than {MAX_JSON_NODES} JSON values"
            )));
        }
        match val {
            Value::Null => {
                first_null.get_or_insert(path);
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate().rev() {
                    stack.push((item, format!("{path}[{idx}]")));
                }
            }
            Value::Object(fields) => {
                for (k, v) in fields.iter().rev() {
                    if k.len() > MAX_JSON_KEY_BYTES {
                        return Err(StrictError::Syntax(format!(
                            "a key of more than {MAX_JSON_KEY_BYTES} bytes"
                        )));
                    }
                    stack.push((v, format!("{path}.{k}")));
                }
            }
            _ => {}
        }
    }
    if let Some(at) = first_null {
        return Err(StrictError::Null(at));
    }
    Ok(root)
}

/// A node of the restricted-YAML tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    Map(Vec<(String, Self)>),
    List(Vec<Self>),
    Str(String),
    Int(u64),
    Bool(bool),
    Null,
}

impl Node {
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Map(_) => "map",
            Self::List(_) => "list",
            Self::Str(_) => "string",
            Self::Int(_) => "integer",
            Self::Bool(_) => "boolean",
            Self::Null => "null",
        }
    }
}

fn refuse<T>(rule: &str, detail: impl fmt::Display) -> Result<T, String> {
    Err(format!("{rule}: {detail}"))
}

fn is_unicode_control(c: char) -> bool {
    matches!(
        c,
        '\u{80}'..='\u{9F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{FEFF}'
            | '\u{FFFE}'
            | '\u{FFFF}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn raw_checks(bytes: &[u8]) -> Result<&str, String> {
    if bytes.len() > MAX_COMPOSE_BYTES {
        return refuse(
            "yaml-size",
            format!("{} bytes > {MAX_COMPOSE_BYTES}", bytes.len()),
        );
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return refuse("yaml-bom", "the file starts with a UTF-8 BOM");
    }
    let text = std::str::from_utf8(bytes).map_err(|e| format!("yaml-utf8: not UTF-8: {e}"))?;
    if bytes.contains(&b'\r') {
        return refuse("yaml-crlf", "carriage return (CR / CRLF line ending)");
    }
    if let Some(b) = bytes
        .iter()
        .find(|&&b| (b < 0x20 && b != b'\n') || b == 0x7f)
    {
        return refuse("yaml-control-char", format!("control character 0x{b:02x}"));
    }
    if let Some(c) = text.chars().find(|&c| is_unicode_control(c)) {
        return refuse(
            "yaml-unicode-control",
            format!("character U+{:04X}", c as u32),
        );
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) != Some(&b'$') {
                return refuse(
                    "yaml-interpolation",
                    "`$` outside `$$` (compose interpolation)",
                );
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(text)
}

#[derive(Clone, Debug)]
enum Scalar {
    Str(String),
    Int(u64),
    Bool(bool),
}

impl Scalar {
    fn into_node(self) -> Node {
        match self {
            Self::Str(s) => Node::Str(s),
            Self::Int(i) => Node::Int(i),
            Self::Bool(b) => Node::Bool(b),
        }
    }
}

#[derive(Clone, Debug)]
enum Kind {
    Entry(String, Option<Scalar>),
    Dash(Option<Scalar>),
    Bare(String),
}

#[derive(Clone, Debug)]
struct Line {
    no: usize,
    indent: usize,
    kind: Kind,
}

/// Parses `bytes` through the restricted-YAML gate.
pub(crate) fn parse_yaml(bytes: &[u8]) -> Result<Node, String> {
    let text = raw_checks(bytes)?;
    let lines = tokenize(text)?;
    if lines.is_empty() {
        return refuse("yaml-empty", "the document has no content");
    }
    let mut p = Parser { lines, pos: 0 };
    let first = &p.lines[0];
    if first.indent != 0 {
        return refuse(
            "yaml-indent",
            format!("line {}: the root map starts in column 0", first.no),
        );
    }
    match &first.kind {
        Kind::Dash(_) => return refuse("yaml-root-not-map", "the root is a sequence"),
        Kind::Bare(err) if err.starts_with("yaml-multiline-scalar:") => {
            return refuse("yaml-root-not-map", "the root is a scalar");
        }
        _ => {}
    }
    p.parse_map(0)
}

fn is_doc_marker(content: &str, marker: &str) -> bool {
    content
        .strip_prefix(marker)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

fn tokenize(text: &str) -> Result<Vec<Line>, String> {
    let mut out = Vec::new();
    for (idx, raw) in text.split('\n').enumerate() {
        let no = idx + 1;
        let indent = raw.bytes().take_while(|&b| b == b' ').count();
        let content = &raw[indent..];
        if content.trim_end_matches(' ').is_empty() || content.starts_with('#') {
            continue;
        }
        if indent == 0 {
            if content.starts_with('%') {
                return refuse("yaml-directive", format!("line {no}: directive"));
            }
            if is_doc_marker(content, "---") || is_doc_marker(content, "...") {
                return refuse("yaml-multi-document", format!("line {no}: document marker"));
            }
        }
        tokenize_content(no, indent, content, &mut out)?;
    }
    Ok(out)
}

fn tokenize_content(
    no: usize,
    indent: usize,
    content: &str,
    out: &mut Vec<Line>,
) -> Result<(), String> {
    if content == "-" || content.starts_with("- ") {
        let rest = content.get(2..).unwrap_or("");
        if rest.trim_end_matches(' ').is_empty() || rest.starts_with('#') {
            return refuse(
                "yaml-syntax",
                format!("line {no}: a sequence item has no inline value"),
            );
        }
        if rest.starts_with(' ') {
            return refuse(
                "yaml-indent",
                format!("line {no}: exactly one space after `-`"),
            );
        }
        if rest == "-" || rest.starts_with("- ") {
            return refuse(
                "yaml-syntax",
                format!("line {no}: nested sequence on one line"),
            );
        }
        if let Some((key, after)) = try_key(no, rest)? {
            out.push(Line {
                no,
                indent,
                kind: Kind::Dash(None),
            });
            let value = entry_value(no, after)?;
            out.push(Line {
                no,
                indent: indent + 2,
                kind: Kind::Entry(key, value),
            });
            return Ok(());
        }
        let (sc, tail) = scalar(no, rest)?;
        end_of_value(no, tail)?;
        out.push(Line {
            no,
            indent,
            kind: Kind::Dash(Some(sc)),
        });
        return Ok(());
    }
    if let Some((key, after)) = try_key(no, content)? {
        let value = entry_value(no, after)?;
        out.push(Line {
            no,
            indent,
            kind: Kind::Entry(key, value),
        });
        Ok(())
    } else {
        let err = match scalar(no, content).and_then(|(_, t)| end_of_value(no, t)) {
            Ok(()) => format!("yaml-multiline-scalar: line {no}: a scalar on its own line"),
            Err(r) => r,
        };
        out.push(Line {
            no,
            indent,
            kind: Kind::Bare(err),
        });
        Ok(())
    }
}

fn is_special_word(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "y" | "n" | "yes" | "no" | "on" | "off" | "true" | "false" | "null" | "~"
    )
}

fn classify_start(no: usize, s: &str) -> Result<(), String> {
    let rule = if s.starts_with("<<") {
        "yaml-merge-key"
    } else {
        match s.as_bytes().first() {
            Some(b'[' | b'{') => "yaml-flow-collection",
            Some(b'|' | b'>') => "yaml-block-scalar",
            Some(b'&') => "yaml-anchor",
            Some(b'*') => "yaml-alias",
            Some(b'!') => "yaml-tag",
            Some(b'?') => "yaml-complex-key",
            Some(b'\'') => "yaml-single-quoted",
            _ => return Ok(()),
        }
    };
    let word = s.split(' ').next().unwrap_or(s);
    refuse(rule, format!("line {no}: `{word}`"))
}

fn try_key(no: usize, s: &str) -> Result<Option<(String, &str)>, String> {
    classify_start(no, s)?;
    if s.starts_with('"') {
        let (key, rest) = quoted(no, s)?;
        return match rest.strip_prefix(':') {
            Some(after) if after.is_empty() || after.starts_with(' ') => {
                if key.is_empty() {
                    return refuse("yaml-key-form", format!("line {no}: empty key"));
                }
                Ok(Some((key, after)))
            }
            _ => Ok(None),
        };
    }
    let bytes = s.as_bytes();
    let end = bytes
        .iter()
        .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')))
        .unwrap_or(bytes.len());
    let Some(rest) = s[end..].strip_prefix(':') else {
        if s.contains(": ") || s.ends_with(':') {
            return refuse(
                "yaml-key-form",
                format!("line {no}: a key outside the plain-key form must be double-quoted"),
            );
        }
        return Ok(None);
    };
    if !(rest.is_empty() || rest.starts_with(' ')) {
        if s.contains(": ") || s.ends_with(':') {
            return refuse(
                "yaml-key-form",
                format!("line {no}: a key outside the plain-key form must be double-quoted"),
            );
        }
        return Ok(None);
    }
    let key = &s[..end];
    if key.is_empty() || !(key.as_bytes()[0].is_ascii_alphabetic() || key.as_bytes()[0] == b'_') {
        return refuse(
            "yaml-key-form",
            format!("line {no}: plain key `{key}` must start with a letter or `_`"),
        );
    }
    if is_special_word(key) {
        return refuse(
            "yaml-implicit-typing",
            format!("line {no}: plain key `{key}` is a YAML special word"),
        );
    }
    Ok(Some((key.to_owned(), rest)))
}

fn entry_value(no: usize, after: &str) -> Result<Option<Scalar>, String> {
    let v = after.trim_start_matches(' ');
    if v.is_empty() || v.starts_with('#') {
        return Ok(None);
    }
    let (s, tail) = scalar(no, v)?;
    end_of_value(no, tail)?;
    Ok(Some(s))
}

fn end_of_value(no: usize, tail: &str) -> Result<(), String> {
    let t = tail.trim_start_matches(' ');
    if t.is_empty() || (t.starts_with('#') && t.len() < tail.len()) {
        return Ok(());
    }
    refuse(
        "yaml-syntax",
        format!("line {no}: unexpected text after the value"),
    )
}

fn scalar(no: usize, s: &str) -> Result<(Scalar, &str), String> {
    classify_start(no, s)?;
    if s.starts_with('"') {
        let (v, rest) = quoted(no, s)?;
        return Ok((Scalar::Str(v), rest));
    }
    let end = s.find(" #").unwrap_or(s.len());
    let plain = s[..end].trim_end_matches(' ');
    let rest = &s[plain.len()..];
    match plain {
        "true" => return Ok((Scalar::Bool(true), rest)),
        "false" => return Ok((Scalar::Bool(false), rest)),
        _ => {}
    }
    let b = plain.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return refuse(
            "yaml-implicit-typing",
            format!("line {no}: unquoted scalar `{plain}`"),
        );
    }
    let v = plain
        .parse::<u64>()
        .ok()
        .filter(|&v| v <= MAX_INT)
        .ok_or_else(|| format!("yaml-int-range: line {no}: integer `{plain}` > {MAX_INT}"))?;
    Ok((Scalar::Int(v), rest))
}

fn quoted(no: usize, s: &str) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\\' => match chars.next() {
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, e)) => {
                    return refuse(
                        "yaml-escape",
                        format!("line {no}: escape `\\{e}` (only `\\\\` and `\\\"`)"),
                    );
                }
                None => break,
            },
            c => out.push(c),
        }
    }
    refuse(
        "yaml-multiline-scalar",
        format!("line {no}: a quoted string continues past the line"),
    )
}

struct Parser {
    lines: Vec<Line>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Line> {
        self.lines.get(self.pos)
    }

    fn parse_block(&mut self, parent_indent: usize) -> Result<Node, String> {
        let Some(next) = self.peek() else {
            return Ok(Node::Null);
        };
        if next.indent <= parent_indent {
            return Ok(Node::Null);
        }
        let indent = next.indent;
        match &next.kind {
            Kind::Entry(..) => self.parse_map(indent),
            Kind::Dash(_) => self.parse_list(indent),
            Kind::Bare(err) => Err(err.clone()),
        }
    }

    fn parse_map(&mut self, indent: usize) -> Result<Node, String> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(line) = self.peek() {
            if line.indent < indent {
                break;
            }
            let no = line.no;
            if line.indent > indent {
                return refuse("yaml-indent", format!("line {no}: unexpected indentation"));
            }
            if let Kind::Bare(err) = &line.kind {
                return Err(err.clone());
            }
            let Kind::Entry(key, value) = line.kind.clone() else {
                return refuse(
                    "yaml-indent",
                    format!("line {no}: a sequence must be indented under its key"),
                );
            };
            self.pos += 1;
            if !seen.insert(key.clone()) {
                return refuse("yaml-duplicate-key", format!("line {no}: key `{key}`"));
            }
            if entries.len() >= MAX_ENTRIES {
                return refuse(
                    "yaml-size",
                    format!("line {no}: a map of more than {MAX_ENTRIES} entries"),
                );
            }
            let node = match value {
                Some(sc) => {
                    if self.peek().is_some_and(|l| l.indent > indent) {
                        return refuse(
                            "yaml-multiline-scalar",
                            format!("line {no}: the value of `{key}` continues on the next line"),
                        );
                    }
                    sc.into_node()
                }
                None => self.parse_block(indent)?,
            };
            entries.push((key, node));
        }
        Ok(Node::Map(entries))
    }

    fn parse_list(&mut self, indent: usize) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(line) = self.peek() {
            if line.indent < indent {
                break;
            }
            let no = line.no;
            if line.indent > indent {
                return refuse("yaml-indent", format!("line {no}: unexpected indentation"));
            }
            if let Kind::Bare(err) = &line.kind {
                return Err(err.clone());
            }
            let Kind::Dash(value) = line.kind.clone() else {
                return refuse(
                    "yaml-indent",
                    format!("line {no}: a key at the column of a sequence"),
                );
            };
            self.pos += 1;
            if items.len() >= MAX_ENTRIES {
                return refuse(
                    "yaml-size",
                    format!("line {no}: a list of more than {MAX_ENTRIES} items"),
                );
            }
            match value {
                Some(sc) => {
                    if self.peek().is_some_and(|l| l.indent > indent) {
                        return refuse(
                            "yaml-multiline-scalar",
                            format!("line {no}: the item continues on the next line"),
                        );
                    }
                    items.push(sc.into_node());
                }
                None => items.push(self.parse_map(indent + 2)?),
            }
        }
        Ok(Node::List(items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "closed table of every restricted-YAML and strict-JSON rule"
    )]
    fn strict_json_and_restricted_yaml_enforce_every_rule() {
        assert_eq!(
            parse_strict(br#"{"a":[1,-2,1.5,true,"s"]}"#).unwrap()["a"][0],
            1
        );
        assert_eq!(
            StrictVisitor.visit_f64::<serde_json::Error>(1.5).unwrap().0,
            Value::from(1.5)
        );
        let type_err: serde_json::Error =
            serde::de::Error::invalid_type(serde::de::Unexpected::Char('x'), &StrictVisitor);
        assert!(type_err.to_string().contains("a JSON value"));
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"a":1} extra"#,
            format!("[{}0]", "0,".repeat(MAX_JSON_NODES)).as_bytes(),
            format!("{{\"{}\":0}}", "k".repeat(MAX_JSON_KEY_BYTES + 1)).as_bytes(),
        ] {
            assert!(matches!(parse_strict(bad), Err(StrictError::Syntax(_))));
        }
        assert_eq!(
            parse_strict(br#"{"a":[1,{"b":null}]}"#),
            Err(StrictError::Null("$.a[1].b".to_owned()))
        );

        let parsed = parse_yaml(
            b"a:\n  \"q\\\\\\\"k\": \"$$x\" # c\n  list:\n    - false\n    - k: 2\n      l: true\n  empty:\n",
        )
        .unwrap();
        assert_eq!(parsed.kind(), "map");
        assert_eq!(Node::List(vec![]).kind(), "list");
        assert_eq!(Node::Str(String::new()).kind(), "string");
        assert_eq!(Node::Int(0).kind(), "integer");
        assert_eq!(Node::Bool(true).kind(), "boolean");
        assert_eq!(Node::Null.kind(), "null");

        let mut big_map = String::new();
        for i in 0..=MAX_ENTRIES {
            big_map.push_str(&format!("k{i}: 1\n"));
        }
        let mut big_list = String::from("a:\n");
        for _ in 0..=MAX_ENTRIES {
            big_list.push_str("  - 1\n");
        }
        for bad in [
            vec![b' '; MAX_COMPOSE_BYTES + 1],
            b"\xef\xbb\xbfa: 1\n".to_vec(),
            b"\xffa: 1\n".to_vec(),
            b"a: 1\r\n".to_vec(),
            b"a:\t1\n".to_vec(),
            "a: \"\u{2028}\"\n".as_bytes().to_vec(),
            "a: \"\u{200B}\"\n".as_bytes().to_vec(),
            "a: \"\u{FFF9}\"\n".as_bytes().to_vec(),
            "a: \"\u{E0001}\"\n".as_bytes().to_vec(),
            "a: \"\u{202A}\"\n".as_bytes().to_vec(),
            "a: \"\u{2066}\"\n".as_bytes().to_vec(),
            b"a: \"$X\"\n".to_vec(),
            b"# comment\n".to_vec(),
            b"  a: 1\n".to_vec(),
            b"- 1\n".to_vec(),
            b"\"scalar\"\n".to_vec(),
            b"a: 1\n  b: 2\n".to_vec(),
            b"%YAML 1.2\na: 1\n".to_vec(),
            b"a: 1\n---\n".to_vec(),
            b"a:\n  -\n".to_vec(),
            b"a:\n  -  1\n".to_vec(),
            b"a:\n  - - 1\n".to_vec(),
            b"a:\n  \"s\"\n".to_vec(),
            b"a:\n  [1]\n".to_vec(),
            b"<<: \"x\"\n".to_vec(),
            b"a: |\n".to_vec(),
            b"a: &x \"1\"\n".to_vec(),
            b"a: *x\n".to_vec(),
            b"a: !t \"1\"\n".to_vec(),
            b"? a\n".to_vec(),
            b"a: 'x'\n".to_vec(),
            b"\"\": 1\n".to_vec(),
            b"\"a\" 1\n".to_vec(),
            b"a b: 1\n".to_vec(),
            b"a:b: 1\n".to_vec(),
            b"1a: 1\n".to_vec(),
            b"yes: 1\n".to_vec(),
            b"a: \"1\" x\n".to_vec(),
            b"a: unquoted\n".to_vec(),
            b"a: 9007199254740992\n".to_vec(),
            b"a: \"\\n\"\n".to_vec(),
            b"a: \"\\\n".to_vec(),
            b"a: \"unterminated\n".to_vec(),
            b"a:\n    b: 1\n  c: 2\n".to_vec(),
            b"a:\n- 1\n".to_vec(),
            b"a: 1\na: 2\n".to_vec(),
            b"a:\n  - 1\n    2\n".to_vec(),
            b"a:\n  - 1\n  b: 2\n".to_vec(),
            b"a:\n  - 1\n    b: 2\n".to_vec(),
            b"a:\n  - k: 1\n   bad: 2\n".to_vec(),
            b"a:\n  - 1\n  \"bare\"\n".to_vec(),
            b"a:\n  - foo:bar\n".to_vec(),
            b"a:\n  - [1]\n".to_vec(),
            b"a:\n  b:\n    - 1\n    [2]\n".to_vec(),
            big_map.into_bytes(),
            big_list.into_bytes(),
        ] {
            assert!(parse_yaml(&bad).is_err());
        }
    }
}
