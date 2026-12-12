//! Python's behaviour that lift2il.py's outputs depend on: exceptions (raised as panics carrying a PyErr, caught where
//! Python catches them), hex() / int(x, 0) text, negative list indices.

use std::cell::Cell;
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, Once, OnceLock};

/// A Python exception: its class name (`Unsupported`, `IndexError`, `KeyError`, `TypeError`, ..) and str(ex).
#[derive(Clone, Debug, PartialEq)]
pub struct PyErr {
    pub kind: &'static str,
    pub msg: String,
}

impl std::fmt::Display for PyErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}

/// `raise kind(msg)`.
pub fn raise(kind: &'static str, msg: impl Into<String>) -> ! {
    std::panic::panic_any(PyErr { kind, msg: msg.into() })
}

/// `raise Unsupported(msg)`.
pub fn unsup(msg: impl Into<String>) -> ! {
    raise("Unsupported", msg)
}

thread_local! {
    static QUIET: Cell<u32> = const { Cell::new(0) };
}

fn install_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if QUIET.with(|q| q.get()) == 0 {
                prev(info);
            }
        }));
    });
}

/// `try: f() except Exception`: a PyErr panic as itself, an index panic as IndexError, any other as TypeError (a
/// None where Python would have failed on it).
pub fn catch<R>(f: impl FnOnce() -> R) -> Result<R, PyErr> {
    install_hook();
    QUIET.with(|q| q.set(q.get() + 1));
    let r = catch_unwind(AssertUnwindSafe(f));
    QUIET.with(|q| q.set(q.get() - 1));
    r.map_err(|p| {
        if let Some(e) = p.downcast_ref::<PyErr>() {
            return e.clone();
        }
        if let Some(d) = p.downcast_ref::<c2core::Died>() {
            return PyErr { kind: "SystemExit", msg: d.0.clone() };
        }
        let s = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        if s.contains("index out of bounds") || s.contains("range end index") || s.contains("range start index") {
            PyErr { kind: "IndexError", msg: "list index out of range".into() }
        } else if s.contains("attempt to") && s.contains("overflow") {
            PyErr { kind: "OverflowError", msg: s }
        } else {
            PyErr { kind: "TypeError", msg: s }
        }
    })
}

/// Python hex(v).
pub fn hex(v: i64) -> String {
    if v < 0 { format!("-0x{:x}", -(v as i128)) } else { format!("0x{:x}", v) }
}

/// Python int(s, 0); None for a ValueError.
pub fn int0(s: &str) -> Option<i64> {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let t = t.replace('_', "");
    let l = t.to_ascii_lowercase();
    let v = if let Some(h) = l.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else if let Some(o) = l.strip_prefix("0o") {
        i64::from_str_radix(o, 8).ok()?
    } else if let Some(b) = l.strip_prefix("0b") {
        i64::from_str_radix(b, 2).ok()?
    } else {
        if l.is_empty() || !l.bytes().all(|c| c.is_ascii_digit()) || (l.len() > 1 && l.starts_with('0') && l.bytes().any(|c| c != b'0')) {
            return None;
        }
        l.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// Python int(s) (base 10); None for a ValueError.
pub fn int10(s: &str) -> Option<i64> {
    let t = s.trim();
    let u = t.strip_prefix('-').or_else(|| t.strip_prefix('+')).unwrap_or(t);
    if u.is_empty() || !u.bytes().all(|c| c.is_ascii_digit() || c == b'_') {
        return None;
    }
    t.replace('_', "").parse::<i64>().ok()
}

/// The position a Python index names (negative from the end); IndexError when out of range.
pub fn pos(len: usize, i: i64) -> usize {
    let j = if i < 0 { i + len as i64 } else { i };
    if j < 0 || j >= len as i64 {
        raise("IndexError", "list index out of range");
    }
    j as usize
}

/// list.pop() (IndexError on an empty list).
pub fn pop<T>(v: &mut Vec<T>) -> T {
    match v.pop() {
        Some(x) => x,
        None => raise("IndexError", "pop from empty list"),
    }
}

/// A `None` Python would fail on (arithmetic, comparison): TypeError.
pub fn nn<T>(x: Option<T>) -> T {
    match x {
        Some(v) => v,
        None => raise("TypeError", "unsupported operand type(s) for +: 'NoneType' and 'int'"),
    }
}

/// A register (or any short name) as a &'static str: capstone's names and the few lift2il.py builds.
pub fn intern(s: &str) -> &'static str {
    static T: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut t = T.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap();
    if let Some(x) = t.get(s) {
        return x;
    }
    let x: &'static str = Box::leak(s.to_string().into_boxed_str());
    t.insert(x);
    x
}

/// A regex compiled once.
#[macro_export]
macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

/// str.rsplit(":", 1)[0] and [-1].
pub fn head(t: &str) -> &str {
    t.rsplit_once(':').map(|x| x.0).unwrap_or(t)
}
pub fn tail(t: &str) -> &str {
    t.rsplit_once(':').map(|x| x.1).unwrap_or(t)
}
