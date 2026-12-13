//! A small JSON value, writer and reader. The writer makes the report. The reader is for files
//! found on the box (browser extension manifests): it takes what such files contain, numbers with
//! a fraction are kept as their text, and `//` comments are skipped as Chromium skips them.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    /// Keys keep the order they were added in, so output is the same from run to run.
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn s(v: impl Into<String>) -> Json {
        Json::Str(v.into())
    }

    pub fn opt(v: Option<impl Into<String>>) -> Json {
        v.map_or(Json::Null, |x| Json::Str(x.into()))
    }

    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// Indented JSON text, ending without a newline.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out
    }

    /// The value on one line with no spaces added, for line-per-record output. A string's own
    /// line breaks are escaped, so the result never holds one.
    pub fn compact(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Json::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_compact(out);
                }
                out.push(']');
            }
            Json::Obj(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    quote(k, out);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
            scalar => scalar.write(out, 0),
        }
    }

    /// The value as one cell of a text line: no quotes, lists joined with ", ".
    pub fn text(&self) -> String {
        match self {
            Json::Null => "-".into(),
            Json::Bool(b) => if *b { "yes" } else { "no" }.into(),
            Json::Int(n) => n.to_string(),
            Json::Str(s) => s.clone(),
            Json::Arr(a) => a.iter().map(Json::text).collect::<Vec<_>>().join(", "),
            Json::Obj(o) => o.iter().map(|(k, v)| format!("{k}={}", v.text())).collect::<Vec<_>>().join(", "),
        }
    }

    fn write(&self, out: &mut String, depth: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Str(s) => quote(s, out),
            Json::Arr(a) if a.is_empty() => out.push_str("[]"),
            Json::Obj(o) if o.is_empty() => out.push_str("{}"),
            Json::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    out.push_str(if i == 0 { "\n" } else { ",\n" });
                    indent(out, depth + 1);
                    v.write(out, depth + 1);
                }
                out.push('\n');
                indent(out, depth);
                out.push(']');
            }
            Json::Obj(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    out.push_str(if i == 0 { "\n" } else { ",\n" });
                    indent(out, depth + 1);
                    quote(k, out);
                    out.push_str(": ");
                    v.write(out, depth + 1);
                }
                out.push('\n');
                indent(out, depth);
                out.push('}');
            }
        }
    }
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

/// A JSON string. Everything a box can put in a name or a path must come out as valid JSON:
/// control characters are escaped, and so are the two line separators JavaScript trips over.
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            _ => &[],
        }
    }

    /// Reads one JSON document. Text after it is an error; nesting deeper than 64 is refused.
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut p = Reader { s: text.trim_start_matches('\u{feff}').as_bytes(), i: 0 };
        let v = p.value(0)?;
        p.space();
        if p.i != p.s.len() {
            return Err(format!("unexpected text at byte {}", p.i));
        }
        Ok(v)
    }
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        loop {
            while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            }
            if self.s[self.i..].starts_with(b"//") {
                while self.i < self.s.len() && self.s[self.i] != b'\n' {
                    self.i += 1;
                }
            } else {
                return;
            }
        }
    }

    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.i))
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 64 {
            return self.err("nested too deep");
        }
        self.space();
        match self.s.get(self.i) {
            None => self.err("unexpected end"),
            Some(b'{') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.space();
                    if self.s.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return Ok(Json::Obj(out));
                    }
                    if !out.is_empty() {
                        if self.s.get(self.i) != Some(&b',') {
                            return self.err("expected , or }");
                        }
                        self.i += 1;
                        self.space();
                        if self.s.get(self.i) == Some(&b'}') {
                            self.i += 1; // a trailing comma, which real files have
                            return Ok(Json::Obj(out));
                        }
                    }
                    let Json::Str(key) = self.string()? else { unreachable!() };
                    self.space();
                    if self.s.get(self.i) != Some(&b':') {
                        return self.err("expected :");
                    }
                    self.i += 1;
                    out.push((key, self.value(depth + 1)?));
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.space();
                    if self.s.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return Ok(Json::Arr(out));
                    }
                    if !out.is_empty() {
                        if self.s.get(self.i) != Some(&b',') {
                            return self.err("expected , or ]");
                        }
                        self.i += 1;
                        self.space();
                        if self.s.get(self.i) == Some(&b']') {
                            self.i += 1;
                            return Ok(Json::Arr(out));
                        }
                    }
                    out.push(self.value(depth + 1)?);
                }
            }
            Some(b'"') => self.string(),
            Some(b't') if self.s[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.s[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(Json::Bool(false))
            }
            Some(b'n') if self.s[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(Json::Null)
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let start = self.i;
                while self.i < self.s.len() && matches!(self.s[self.i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
                Ok(t.parse::<i64>().map(Json::Int).unwrap_or_else(|_| Json::Str(t.to_string())))
            }
            Some(_) => self.err("unexpected character"),
        }
    }

    fn string(&mut self) -> Result<Json, String> {
        if self.s.get(self.i) != Some(&b'"') {
            return self.err("expected a string");
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        let mut high: Option<u16> = None;
        loop {
            let Some(&c) = self.s.get(self.i) else { return self.err("unterminated string") };
            self.i += 1;
            match c {
                b'"' => return Ok(Json::Str(String::from_utf8_lossy(&out).into_owned())),
                b'\\' => {
                    let Some(&e) = self.s.get(self.i) else { return self.err("unterminated string") };
                    self.i += 1;
                    let ch = match e {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u16::from_str_radix(h, 16).ok());
                            let Some(u) = hex else { return self.err("bad \\u escape") };
                            self.i += 4;
                            match (high.take(), u) {
                                (Some(h), 0xDC00..=0xDFFF) => char::decode_utf16([h, u]).next().and_then(Result::ok).unwrap_or('\u{fffd}'),
                                (_, 0xD800..=0xDBFF) => {
                                    high = Some(u);
                                    continue;
                                }
                                _ => char::from_u32(u.into()).unwrap_or('\u{fffd}'),
                            }
                        }
                        other => other as char, // \" \\ \/
                    };
                    out.extend(ch.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        let j = Json::s("a\"b\\c\n\t\u{1}\u{2028}é");
        assert_eq!(j.pretty(), "\"a\\\"b\\\\c\\n\\t\\u0001\\u2028é\"");
    }

    #[test]
    fn shape() {
        let j = Json::obj(vec![("a", Json::Int(-1)), ("b", Json::Arr(vec![Json::Bool(true), Json::Null])), ("c", Json::Arr(vec![])), ("d", Json::Obj(vec![]))]);
        assert_eq!(j.pretty(), "{\n  \"a\": -1,\n  \"b\": [\n    true,\n    null\n  ],\n  \"c\": [],\n  \"d\": {}\n}");
    }

    #[test]
    fn text_cells() {
        assert_eq!(Json::Null.text(), "-");
        assert_eq!(Json::Arr(vec![Json::s("x"), Json::Int(2)]).text(), "x, 2");
        assert_eq!(Json::Bool(false).text(), "no");
    }
    #[test]
    fn reads_what_files_on_a_box_contain() {
        let v = Json::parse("\u{feff}{\n  // a comment, as Chromium allows\n  \"name\": \"__MSG_app__\", \"version\": \"1.2\", \"manifest_version\": 3,\n  \"permissions\": [\"tabs\", \"<all_urls>\",],\n  \"n\": -4, \"f\": 1.5e3, \"t\": true, \"z\": null,\n  \"s\": \"a\\\"b\\\\c\\n\\u00e9\\ud83d\\ude00\", \"o\": {\"k\": {}},\n}").unwrap();
        assert_eq!(v.get("name").and_then(Json::as_str), Some("__MSG_app__"));
        assert_eq!(v.get("manifest_version"), Some(&Json::Int(3)));
        assert_eq!(v.get("permissions").unwrap().as_arr().iter().filter_map(Json::as_str).collect::<Vec<_>>(), ["tabs", "<all_urls>"]);
        assert_eq!((v.get("n"), v.get("f"), v.get("t"), v.get("z")), (Some(&Json::Int(-4)), Some(&Json::s("1.5e3")), Some(&Json::Bool(true)), Some(&Json::Null)));
        assert_eq!(v.get("s").and_then(Json::as_str), Some("a\"b\\c\n\u{e9}\u{1f600}"));
        assert!(v.get("o").unwrap().get("k").is_some() && v.get("missing").is_none() && v.get("name").unwrap().as_arr().is_empty());
        // What is written can be read back.
        assert_eq!(Json::parse(&v.pretty()).unwrap(), v);
        for bad in ["", "{", "[1 2]", "{\"a\" 1}", "\"open", "{} x", "nul", &"[".repeat(100)] {
            assert!(Json::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn one_line_per_record() {
        // The value itself on one line, whatever a name on the box holds.
        let v = Json::obj(vec![("name", Json::s("a\"b\\c\nd\te\u{2028}f")), ("n", Json::Int(-3)), ("ok", Json::Bool(true)), ("none", Json::Null), ("list", Json::Arr(vec![Json::Int(1), Json::s("x"), Json::Arr(vec![]), Json::obj(vec![])]))]);
        let line = v.compact();
        assert_eq!(line, r#"{"name":"a\"b\\c\nd\te\u2028f","n":-3,"ok":true,"none":null,"list":[1,"x",[],{}]}"#);
        assert!(!line.contains('\n') && !line.contains('\r'));
        // And it reads back as the same value as the indented form.
        assert_eq!(Json::parse(&line).unwrap().pretty(), v.pretty());
    }
}
