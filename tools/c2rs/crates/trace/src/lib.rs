//! trace: reading c2trace.dll's logs (docs/c2/tracer.md) as tools/c2trace.py and its models do.
//!
//! - `split` = c2trace._split (the value list after `|` of an event line: blank-separated, with `[..]` and `".."`
//!   kept whole), the tokenizer every model's parser runs on every event line (c2regs, c2ncol, c2sched, c2slots, ..);
//! - `Val` / `sval` = c2regs.sval (a hex word, or the string forms `"..."`, `?`, `IL`, `FP`, `GV`);
//! - `regs`: c2regs.parse + c2regs.export (the rasim snapshot), `c2scope trace regs LOG --export OUT`.
//!
//! The Python side calls `split` in-process through the extension module (crates/pyext: c2scope_py.split /
//! split_sval); tests/trace_rs_diff.py checks both against the Python code.

pub mod c2il;
pub mod c2inline;
pub mod ccache;
pub mod cmd;
pub mod driver;
pub mod incsnap;
pub mod ltcg;
pub mod unitcompose;
pub mod pyjson;
pub mod regs;
pub mod runner;

pub use cmd::run;

/// Python's str.isspace for one char (Rust's is_whitespace plus the ASCII separators 0x1c..0x1f).
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// c2trace._split: blank-separated tokens of an event line's value part; a token keeps `[..]` (nested) and `".."`
/// whole. The level may go negative (an unbalanced `]`): then blanks no longer separate, as in the Python loop.
pub fn split(s: &str) -> Vec<String> {
    let s = s.trim_matches(py_space);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lvl: i64 = 0;
    let mut q = false;
    for ch in s.chars().chain(std::iter::once(' ')) {
        if ch == '"' {
            q = !q;
        } else if ch == '[' && !q {
            lvl += 1;
        } else if ch == ']' && !q {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

/// One logged value as c2regs.sval reads it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Val {
    Int(i64),
    Str(String),
}

impl Val {
    pub fn int(&self) -> Option<i64> {
        match self {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn is_int(&self) -> bool {
        matches!(self, Val::Int(_))
    }
}

/// Python int(v, 16) for the forms a log holds (optional sign, optional 0x, hex digits, `_` between digits,
/// surrounding blanks); None where Python raises.
pub fn py_hex(v: &str) -> Option<i64> {
    let t = v.trim_matches(py_space);
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let t = if t.len() > 2 && (t.starts_with("0x") || t.starts_with("0X")) {
        let r = &t[2..];
        r.strip_prefix('_').unwrap_or(r)
    } else {
        t
    };
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let mut n: i64 = 0;
    for c in t.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(16)? as i64;
        n = n.checked_mul(16)?.checked_add(d)?;
    }
    Some(if neg { -n } else { n })
}

/// c2regs.sval: a string form stays a string, anything else is a hex number (None: Python's int() would raise).
pub fn sval(v: &str) -> Option<Val> {
    if v.starts_with('"') || matches!(v, "?" | "IL" | "FP" | "GV") {
        return Some(Val::Str(v.to_string()));
    }
    py_hex(v).map(Val::Int)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn splits() {
        assert_eq!(split(r#" 84 "eax x" [a [b c]] d "#), vec!["84", "\"eax x\"", "[a [b c]]", "d"]);
        assert_eq!(split("a ] b c"), vec!["a", "] b c"]);
        assert_eq!(split(""), Vec::<String>::new());
        assert_eq!(py_hex("0x_1f"), Some(31));
        assert_eq!(py_hex("1__2"), None);
    }
}

/// tempfile.mkdtemp(prefix=, dir=): a new directory `dir/prefix` + 8 characters.
pub fn mkdtemp(dir: &std::path::Path, prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789_".chars().collect();
    loop {
        let seed = format!("{:?}{}{}", std::time::SystemTime::now(), std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        let h = c2core::hash::sha1_hex(seed.as_bytes());
        let tail: String = h.as_bytes().chunks(2).take(8)
            .map(|c| chars[u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap() as usize % chars.len()]).collect();
        let p = dir.join(format!("{}{}", prefix, tail));
        if std::fs::create_dir(&p).is_ok() {
            return p.to_string_lossy().into_owned();
        }
    }
}
