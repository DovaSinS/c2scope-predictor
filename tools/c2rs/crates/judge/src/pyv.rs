//! A Python value for the ports whose data is "tuples of anything" (judge.py's expressions): None, int, str, tuple,
//! with Python's `==`, hash, `<` (a TypeError between unlike types), str() and repr(). Tuples are reference counted:
//! `is` is Rc::ptr_eq, as judge.py's `x is y` and its id()-keyed memo need.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

#[derive(Clone, Debug)]
pub enum V {
    N,
    I(i128),
    S(Rc<str>),
    T(Rc<Vec<V>>),
}

/// A Python exception raised through the port as a panic payload (caught where the Python catches it).
#[derive(Debug, Clone)]
pub enum PyExc {
    /// judge.Unknown
    Unknown(String),
    /// judge.Verdict((kind, reason))
    Verdict(String, String),
    /// RecursionError
    Recursion,
    /// any other exception: (type name, str(e))
    Crash(String, String),
}

pub fn raise(e: PyExc) -> ! {
    std::panic::panic_any(e)
}

pub fn crash(ty: &str, msg: &str) -> ! {
    raise(PyExc::Crash(ty.to_string(), msg.to_string()))
}

/// Run f, catching a PyExc panic (any other panic is resumed).
pub fn catch<T>(f: impl FnOnce() -> T) -> Result<T, PyExc> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => Ok(v),
        Err(p) => match p.downcast::<PyExc>() {
            Ok(e) => Err(*e),
            Err(p) => {
                // a Rust panic (a bug, or an index out of range the Python would raise as well)
                let msg = if let Some(s) = p.downcast_ref::<String>() { s.clone() } else if let Some(s) = p.downcast_ref::<&str>() { s.to_string() } else { "panic".into() };
                Err(PyExc::Crash("RustPanic".into(), msg))
            }
        },
    }
}

/// Silence the default panic message (exceptions are reported by the callers, as the Python prints them).
pub fn quiet_panics() {
    std::panic::set_hook(Box::new(|_| {}));
}

thread_local! {
    static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(1000) };
}

/// sys.setrecursionlimit
pub fn set_recursion_limit(n: usize) {
    LIMIT.with(|l| l.set(n));
}

/// A Python frame (approximately: the recursive functions count theirs); RecursionError past the limit.
pub struct Frame(usize);
impl Frame {
    pub fn enter(n: usize) -> Frame {
        let d = DEPTH.with(|d| {
            let v = d.get() + n;
            d.set(v);
            v
        });
        if d > LIMIT.with(|l| l.get()) {
            DEPTH.with(|x| x.set(x.get() - n));
            raise(PyExc::Recursion);
        }
        Frame(n)
    }
}
impl Drop for Frame {
    fn drop(&mut self) {
        DEPTH.with(|d| d.set(d.get() - self.0));
    }
}

pub fn s(x: &str) -> V {
    V::S(Rc::from(x))
}
pub fn i(x: i128) -> V {
    V::I(x)
}
pub fn tup(v: Vec<V>) -> V {
    V::T(Rc::new(v))
}
#[macro_export]
macro_rules! tp {
    ($($x:expr),* $(,)?) => { $crate::pyv::tup(vec![$($x),*]) };
}

impl V {
    pub fn t(&self) -> &[V] {
        match self {
            V::T(v) => v,
            _ => crash("TypeError", &format!("'{}' object is not subscriptable", self.type_name())),
        }
    }
    pub fn at(&self, k: usize) -> &V {
        let t = self.t();
        if k >= t.len() {
            crash("IndexError", "tuple index out of range");
        }
        &t[k]
    }
    pub fn is_t(&self) -> bool {
        matches!(self, V::T(_))
    }
    pub fn is_i(&self) -> bool {
        matches!(self, V::I(_))
    }
    pub fn is_none(&self) -> bool {
        matches!(self, V::N)
    }
    /// the first element as a str ("" when it is not a str, or self is not a non-empty tuple)
    pub fn tag(&self) -> &str {
        match self {
            V::T(v) if !v.is_empty() => v[0].sv(),
            _ => "",
        }
    }
    /// element k as a str ("" when not a str or missing)
    pub fn tk(&self, k: usize) -> &str {
        match self {
            V::T(v) if v.len() > k => v[k].sv(),
            _ => "",
        }
    }
    pub fn sv(&self) -> &str {
        match self {
            V::S(x) => x,
            _ => "",
        }
    }
    pub fn int(&self) -> i128 {
        match self {
            V::I(x) => *x,
            _ => crash("TypeError", &format!("an integer is required, not {}", self.type_name())),
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            V::N => "NoneType",
            V::I(_) => "int",
            V::S(_) => "str",
            V::T(_) => "tuple",
        }
    }
    pub fn is(&self, o: &V) -> bool {
        match (self, o) {
            (V::T(a), V::T(b)) => Rc::ptr_eq(a, b),
            _ => self == o,
        }
    }
    pub fn ptr(&self) -> usize {
        match self {
            V::T(a) => Rc::as_ptr(a) as *const u8 as usize,
            _ => 0,
        }
    }
    pub fn eqs(&self, x: &str) -> bool {
        matches!(self, V::S(a) if &**a == x)
    }
}

impl PartialEq for V {
    fn eq(&self, o: &V) -> bool {
        match (self, o) {
            (V::N, V::N) => true,
            (V::I(a), V::I(b)) => a == b,
            (V::S(a), V::S(b)) => a == b,
            (V::T(a), V::T(b)) => Rc::ptr_eq(a, b) || (a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)),
            _ => false,
        }
    }
}
impl Eq for V {}
impl Hash for V {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match self {
            V::N => 0u8.hash(h),
            V::I(x) => {
                1u8.hash(h);
                x.hash(h)
            }
            V::S(x) => {
                2u8.hash(h);
                x.hash(h)
            }
            V::T(v) => {
                3u8.hash(h);
                v.len().hash(h);
                for x in v.iter() {
                    x.hash(h)
                }
            }
        }
    }
}

/// Python `<` ordering (sorted()); a TypeError between unlike types.
pub fn py_cmp(a: &V, b: &V) -> Ordering {
    match (a, b) {
        (V::I(x), V::I(y)) => x.cmp(y),
        (V::S(x), V::S(y)) => x.cmp(y),
        (V::T(x), V::T(y)) => {
            for (p, q) in x.iter().zip(y.iter()) {
                if p != q {
                    return py_cmp(p, q);
                }
            }
            x.len().cmp(&y.len())
        }
        _ => crash("TypeError", &format!("'<' not supported between instances of '{}' and '{}'", a.type_name(), b.type_name())),
    }
}

pub fn py_str_repr(x: &str) -> String {
    let q = if x.contains('\'') && !x.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for ch in x.chars() {
        match ch {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

impl V {
    pub fn repr(&self) -> String {
        match self {
            V::N => "None".into(),
            V::I(x) => x.to_string(),
            V::S(x) => py_str_repr(x),
            V::T(v) => {
                let p: Vec<String> = v.iter().map(|x| x.repr()).collect();
                if p.len() == 1 {
                    format!("({},)", p[0])
                } else {
                    format!("({})", p.join(", "))
                }
            }
        }
    }
    pub fn pstr(&self) -> String {
        match self {
            V::S(x) => x.to_string(),
            _ => self.repr(),
        }
    }
}

/// Python hex()
pub fn hx(v: i128) -> String {
    if v < 0 {
        format!("-{:#x}", -v)
    } else {
        format!("{:#x}", v)
    }
}

/// "%#x" % v (a TypeError for a non-int)
pub fn px(v: &V) -> String {
    match v {
        V::I(x) => hx(*x),
        _ => crash("TypeError", &format!("%x format: an integer is required, not {}", v.type_name())),
    }
}

/// Python int(t) / int(t, 16) on a stripped token (a ValueError otherwise)
pub fn py_int(t: &str, base: u32) -> i128 {
    let u = t.trim();
    let (neg, d) = if let Some(r) = u.strip_prefix('-') { (true, r) } else { (false, u.strip_prefix('+').unwrap_or(u)) };
    let d2 = if base == 16 { d.strip_prefix("0x").or_else(|| d.strip_prefix("0X")).unwrap_or(d) } else { d };
    let d3: String = d2.chars().filter(|&c| c != '_').collect();
    match i128::from_str_radix(&d3, base) {
        Ok(v) if !d3.is_empty() && !d2.starts_with('_') && !d2.ends_with('_') => {
            if neg {
                -v
            } else {
                v
            }
        }
        _ => crash("ValueError", &format!("invalid literal for int() with base {}: {}", base, py_str_repr(t))),
    }
}
