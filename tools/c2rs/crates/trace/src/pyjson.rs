//! A JSON value with Python's dict order and Python's json.dumps text (indent, ensure_ascii), for outputs that have
//! to equal what a Python tool writes byte for byte.

use indexmap::IndexMap;

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<J>),
    Obj(IndexMap<String, J>),
}

impl J {
    pub fn obj() -> J {
        J::Obj(IndexMap::new())
    }
    /// obj.set(k, v): Python d[k] = v (an existing key keeps its place).
    pub fn set(&mut self, k: &str, v: J) {
        if let J::Obj(m) = self {
            m.insert(k.to_string(), v);
        }
    }
    pub fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(m) => m.get(k),
            _ => None,
        }
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut J> {
        match self {
            J::Obj(m) => m.get_mut(k),
            _ => None,
        }
    }
    pub fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
    pub fn remove(&mut self, k: &str) -> Option<J> {
        match self {
            J::Obj(m) => m.shift_remove(k),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            J::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn list_mut(&mut self) -> &mut Vec<J> {
        match self {
            J::List(l) => l,
            _ => panic!("not a list"),
        }
    }
    pub fn list(&self) -> &Vec<J> {
        match self {
            J::List(l) => l,
            _ => panic!("not a list"),
        }
    }
    /// Python truth value.
    pub fn truthy(&self) -> bool {
        match self {
            J::Null => false,
            J::Bool(b) => *b,
            J::Int(i) => *i != 0,
            J::Float(x) => *x != 0.0,
            J::Str(s) => !s.is_empty(),
            J::List(l) => !l.is_empty(),
            J::Obj(m) => !m.is_empty(),
        }
    }
    /// Python str() of a scalar ("%s").
    pub fn py_str(&self) -> String {
        match self {
            J::Null => "None".into(),
            J::Bool(b) => if *b { "True".into() } else { "False".into() },
            J::Int(i) => i.to_string(),
            J::Float(x) => format!("{:?}", x),
            J::Str(s) => s.clone(),
            _ => dumps(self, None),
        }
    }
}

/// An object from (key, value) pairs in order.
#[macro_export]
macro_rules! jobj {
    ($($k:expr => $v:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut m = indexmap::IndexMap::new();
        $( m.insert($k.to_string(), $v); )*
        $crate::pyjson::J::Obj(m)
    }};
}

fn esc(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn dump(v: &J, indent: Option<usize>, lvl: usize, out: &mut String) {
    dump_sep(v, indent, lvl, out, if indent.is_some() { "," } else { ", " }, ": ")
}

fn dump_sep(v: &J, indent: Option<usize>, lvl: usize, out: &mut String, isep: &str, ksep: &str) {
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Int(i) => out.push_str(&i.to_string()),
        J::Float(x) => out.push_str(&format!("{:?}", x)),
        J::Str(s) => esc(s, out),
        J::List(l) => {
            if l.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (k, x) in l.iter().enumerate() {
                if k > 0 {
                    out.push_str(isep);
                }
                if let Some(n) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(n * (lvl + 1)));
                }
                dump_sep(x, indent, lvl + 1, out, isep, ksep);
            }
            if let Some(n) = indent {
                out.push('\n');
                out.push_str(&" ".repeat(n * lvl));
            }
            out.push(']');
        }
        J::Obj(m) => {
            if m.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (k, (key, x)) in m.iter().enumerate() {
                if k > 0 {
                    out.push_str(isep);
                }
                if let Some(n) = indent {
                    out.push('\n');
                    out.push_str(&" ".repeat(n * (lvl + 1)));
                }
                esc(key, out);
                out.push_str(ksep);
                dump_sep(x, indent, lvl + 1, out, isep, ksep);
            }
            if let Some(n) = indent {
                out.push('\n');
                out.push_str(&" ".repeat(n * lvl));
            }
            out.push('}');
        }
    }
}

/// json.dumps(v, indent=indent) (ensure_ascii; indent None: ", " and ": " separators on one line).
pub fn dumps(v: &J, indent: Option<usize>) -> String {
    let mut s = String::new();
    dump(v, indent, 0, &mut s);
    s
}

/// json.loads: objects keep their key order (a repeated key: the last value, at the first one's place).
pub fn parse(text: &str) -> Result<J, String> {
    let b = text.as_bytes();
    let mut p = Parser { b, i: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != b.len() {
        return Err(format!("Extra data at {}", p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn err<T>(&self, m: &str) -> Result<T, String> {
        Err(format!("{} at byte {}", m, self.i))
    }
    fn value(&mut self) -> Result<J, String> {
        match self.b.get(self.i) {
            None => self.err("Expecting value"),
            Some(b'{') => {
                self.i += 1;
                let mut m = IndexMap::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(J::Obj(m));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return self.err("Expecting property name");
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return self.err("Expecting ':'");
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value()?;
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(J::Obj(m));
                        }
                        _ => return self.err("Expecting ',' delimiter"),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut l = vec![];
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(J::List(l));
                }
                loop {
                    self.ws();
                    l.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(J::List(l));
                        }
                        _ => return self.err("Expecting ',' delimiter"),
                    }
                }
            }
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(J::Bool(true))
            }
            Some(b'f') if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(J::Bool(false))
            }
            Some(b'n') if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(J::Null)
            }
            Some(b'N') if self.b[self.i..].starts_with(b"NaN") => {
                self.i += 3;
                Ok(J::Float(f64::NAN))
            }
            Some(b'I') if self.b[self.i..].starts_with(b"Infinity") => {
                self.i += 8;
                Ok(J::Float(f64::INFINITY))
            }
            Some(b'-') if self.b[self.i..].starts_with(b"-Infinity") => {
                self.i += 9;
                Ok(J::Float(f64::NEG_INFINITY))
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let s = self.i;
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                let mut float = false;
                if self.b.get(self.i) == Some(&b'.') {
                    float = true;
                    self.i += 1;
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                }
                if matches!(self.b.get(self.i), Some(b'e') | Some(b'E')) {
                    float = true;
                    self.i += 1;
                    if matches!(self.b.get(self.i), Some(b'+') | Some(b'-')) {
                        self.i += 1;
                    }
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                }
                let t = std::str::from_utf8(&self.b[s..self.i]).unwrap();
                if float {
                    t.parse::<f64>().map(J::Float).map_err(|e| e.to_string())
                } else {
                    match t.parse::<i64>() {
                        Ok(v) => Ok(J::Int(v)),
                        Err(_) => t.parse::<f64>().map(J::Float).map_err(|e| e.to_string()),
                    }
                }
            }
            _ => self.err("Expecting value"),
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let s = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[s..self.i]).map_err(|e| e.to_string())?);
            match self.b.get(self.i) {
                None => return self.err("Unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => {
                    self.i += 1;
                    let c = *self.b.get(self.i).ok_or("bad escape")?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = |p: &mut Self| -> Result<u32, String> {
                                let h = std::str::from_utf8(p.b.get(p.i..p.i + 4).ok_or("bad \\u")?).map_err(|e| e.to_string())?;
                                p.i += 4;
                                u32::from_str_radix(h, 16).map_err(|e| e.to_string())
                            };
                            let mut u = hex(self)?;
                            if (0xd800..0xdc00).contains(&u) && self.b[self.i..].starts_with(b"\\u") {
                                let save = self.i;
                                self.i += 2;
                                let lo = hex(self)?;
                                if (0xdc00..0xe000).contains(&lo) {
                                    u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                                } else {
                                    self.i = save;
                                }
                            }
                            out.push(char::from_u32(u).unwrap_or('\u{fffd}'));
                        }
                        _ => return self.err("Invalid \\escape"),
                    }
                }
            }
        }
    }
}

/// json.dumps(v, separators=(",", ":")) (agent Q: corpus.write's rows).
pub fn dumps_compact(v: &J) -> String {
    let mut s = String::new();
    dump_sep(v, None, 0, &mut s, ",", ":");
    s
}
