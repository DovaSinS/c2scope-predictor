//! The lifter's opts dict (Python: a plain dict, insertion-ordered), with Python's repr and json.dumps of it.

#[derive(Clone, Debug, PartialEq)]
pub enum OV {
    Int(i64),
    Str(String),
    /// callsig: {callee VA: ["r" / "x", ...]}
    Sig(Vec<(u64, Vec<char>)>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Opts(pub Vec<(String, OV)>);

/// The module defaults behind opts.get(k, DEFAULT) (lift2il64.RETVAR / PCOPY / OUTSIZE as retvar / pcopy / outsize,
/// Python truthiness): lbench64's `--set NAME=VALUE`. Empty unless set.
pub static DEFAULTS: std::sync::RwLock<Vec<(String, bool)>> = std::sync::RwLock::new(vec![]);

pub fn pystr(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{}\"", s)
    } else {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

impl Opts {
    pub fn new() -> Opts {
        Opts(vec![])
    }
    pub fn get(&self, k: &str) -> Option<&OV> {
        self.0.iter().find(|x| x.0 == k).map(|x| &x.1)
    }
    /// Python truthiness of opts.get(k)
    pub fn on(&self, k: &str) -> bool {
        match self.get(k) {
            Some(OV::Int(v)) => *v != 0,
            Some(OV::Str(s)) => !s.is_empty(),
            Some(OV::Sig(s)) => !s.is_empty(),
            None => DEFAULTS.read().unwrap().iter().any(|(n, v)| n == k && *v),
        }
    }
    pub fn get_str(&self, k: &str) -> Option<&str> {
        match self.get(k) {
            Some(OV::Str(s)) => Some(s),
            _ => None,
        }
    }
    pub fn callsig(&self, va: u64) -> Option<Vec<char>> {
        match self.get("callsig") {
            Some(OV::Sig(s)) => s.iter().find(|x| x.0 == va).map(|x| x.1.clone()),
            _ => None,
        }
    }
    /// dict(self, k=v)
    pub fn set(&mut self, k: &str, v: OV) {
        match self.0.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 = v,
            None => self.0.push((k.to_string(), v)),
        }
    }
    pub fn with(&self, k: &str, v: OV) -> Opts {
        let mut o = self.clone();
        o.set(k, v);
        o
    }
    pub fn with_s(&self, k: &str, v: &str) -> Opts {
        self.with(k, OV::Str(v.into()))
    }
    pub fn with_1(&self, k: &str) -> Opts {
        self.with(k, OV::Int(1))
    }
    /// dict(a, **b)
    pub fn merge(&self, b: &Opts) -> Opts {
        let mut o = self.clone();
        for (k, v) in &b.0 {
            o.set(k, v.clone());
        }
        o
    }
    pub fn without(&self, k: &str) -> Opts {
        Opts(self.0.iter().filter(|x| x.0 != k).cloned().collect())
    }
    pub fn repr(&self) -> String {
        let items: Vec<String> = self.0.iter().map(|(k, v)| format!("{}: {}", pystr(k), match v {
            OV::Int(i) => i.to_string(),
            OV::Str(s) => pystr(s),
            OV::Sig(s) => format!("{{{}}}", s.iter().map(|(a, ks)| format!("{}: [{}]", a,
                ks.iter().map(|c| format!("'{}'", c)).collect::<Vec<_>>().join(", "))).collect::<Vec<_>>().join(", ")),
        })).collect();
        format!("{{{}}}", items.join(", "))
    }
    pub fn json(&self) -> String {
        let items: Vec<String> = self.0.iter().map(|(k, v)| format!("{}: {}", jstr(k), match v {
            OV::Int(i) => i.to_string(),
            OV::Str(s) => jstr(s),
            OV::Sig(s) => format!("{{{}}}", s.iter().map(|(a, ks)| format!("\"{}\": [{}]", a,
                ks.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(", "))).collect::<Vec<_>>().join(", ")),
        })).collect();
        format!("{{{}}}", items.join(", "))
    }
}

/// json.dumps of a string (ensure_ascii)
pub fn jstr(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
