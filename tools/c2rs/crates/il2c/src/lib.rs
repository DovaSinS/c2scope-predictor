//! il2c: C++ from c2's IL (tools/il2c.py), C++ from lifted x86 IL (tools/il2c_lift.py), the rewrite search on
//! il2c_lift's near misses (tools/l2c_search.py). docs/c2/il2c.md, docs/c2/lift2il.md.
//!
//! Python exceptions are panics carrying a lift2il::PyErr (`raise` / `unsup`), caught where Python catches them
//! (lift2il::py::catch); an uncaught one ends the command as Python's traceback would (exit 1, `Kind: msg` last).

pub mod argp;
pub mod eh;
pub mod il2c;
pub mod lift;
pub mod search;
pub mod unit;
pub mod w8_emit;
pub mod pyset;
pub mod w8;
pub mod lbench;
pub mod lbench64;
pub mod corpus;
pub mod c2port;

pub use il2c::run;
pub use lift::run as run_lift;

/// `c2scope l2c_search ..` = tools/l2c_search.py
pub fn run_search(argv: Vec<String>) -> i32 {
    lift::run_search(argv)
}

#[macro_export]
macro_rules! re {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}

/// Python str.strip() (Python's whitespace).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(trace::py_space)
}

/// Python `str.split(None, max)` (max None: no limit).
pub fn py_split(s: &str, max: Option<usize>) -> Vec<String> {
    let mut out = vec![];
    let mut it = s.char_indices().peekable();
    loop {
        while let Some(&(_, c)) = it.peek() {
            if trace::py_space(c) { it.next(); } else { break; }
        }
        let Some(&(st, _)) = it.peek() else { break };
        if max.is_some_and(|m| out.len() >= m) {
            out.push(s[st..].to_string());
            break;
        }
        let mut en = s.len();
        while let Some(&(i, c)) = it.peek() {
            if trace::py_space(c) { en = i; break; }
            it.next();
        }
        out.push(s[st..en].to_string());
    }
    out
}

/// Python's text for a str (repr), as KeyError and argparse print it.
pub fn py_repr(s: &str) -> String {
    trace::cmd::py_repr(s)
}

/// The first n characters (Python `s[:n]`).
pub fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// An uncaught Python exception at the top of a command: the traceback's last line, exit 1.
pub fn traceback(e: &lift2il::PyErr, module: &str) -> i32 {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let kind = match e.kind {
        "Unsupported" if !module.is_empty() => format!("{}.Unsupported", module),
        k => k.to_string(),
    };
    if e.kind == "SystemExit" {
        eprintln!("{}", e.msg);
        return 1;
    }
    eprintln!("Traceback (most recent call last):");
    if e.msg.is_empty() { eprintln!("{}", kind) } else { eprintln!("{}: {}", kind, e.msg) }
    1
}

/// Write a text file as Python's `open(p, "w").write(t)` does on Windows (newlines as CRLF).
pub fn write_text(p: &str, t: &str) -> std::io::Result<()> {
    let t = if cfg!(windows) { t.replace('\n', "\r\n") } else { t.to_string() };
    std::fs::write(p, t.as_bytes())
}

/// Python `open(p).read()` (the locale's cp1252, errors replaced, universal newlines).
pub fn read_text(p: &str) -> std::io::Result<String> {
    std::fs::read(p).map(|b| trace::driver::read_cp1252(&b))
}

/// Python's FileNotFoundError for open(p).
pub fn no_file(p: &str) -> ! {
    lift2il::py::raise("FileNotFoundError", format!("[Errno 2] No such file or directory: {}", py_repr(p)))
}

/// json.loads(s): a JSONDecodeError in Python's words (`msg: line L column C (char N)`).
pub fn json_loads(s: &str) -> trace::pyjson::J {
    trace::pyjson::parse(s).unwrap_or_else(|e| {
        let (m, at) = match e.rsplit_once(" at byte ").or_else(|| e.rsplit_once(" at ")) {
            Some((m, n)) => (m.to_string(), n.parse::<usize>().unwrap_or(0)),
            None => (e.clone(), 0),
        };
        let m = match m.as_str() {
            "Expecting property name" => "Expecting property name enclosed in double quotes".to_string(),
            "Expecting ':'" => "Expecting ':' delimiter".to_string(),
            _ => m,
        };
        let pre = &s[..at.min(s.len())];
        let line = pre.matches('\n').count() + 1;
        let col = pre.chars().count() - pre.rfind('\n').map_or(0, |p| s[..p + 1].chars().count()) + 1;
        lift2il::py::raise("json.decoder.JSONDecodeError", format!("{}: line {} column {} (char {})", m, line, col, pre.chars().count()))
    })
}
