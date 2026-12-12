//! `c2scope trace ...`
//!
//!   c2scope trace regs LOG [--func F] [--c2 BUILD] [--pieces] --export PATH
//!       the rasim snapshot(s) of a regs trace's log (c2trace.log of `c2trace.py regs --keep DIR`), as
//!       `c2trace.py regs --log LOG --export PATH --export-only` writes them: PATH with %s = one file per function
//!       (%s = its decorated name, made file-safe), else the first function matched. --pieces: the log was traced
//!       with --pieces (three more hooks). The x87 key (a second compile) is not added.
//!   c2scope trace incsnap TU DEST [-- CL..]   incsnap.Snapshot as JSON (tests/ccache_rs_diff.py)
//!   c2scope trace coff OBJ [--sizes]          coff.parse_coff as JSON, data as sha256 (tests/bincmd_rs_diff.py)

use crate::regs;
use regex::Regex;

fn usage(msg: &str) -> ! {
    eprintln!("c2scope trace: {}\n{}", msg, include_str!("cmd.rs").lines().take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!")).collect::<Vec<_>>().join("\n"));
    std::process::exit(2)
}

/// Python repr() of a str (the quote choice and escapes of the common cases).
pub fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

pub fn read_log(path: &str) -> String {
    let b = std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
    let s = String::from_utf8_lossy(&b).into_owned();
    // Python's text mode: universal newlines
    if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s }
}

pub fn run(argv: Vec<String>) -> i32 {
    if argv.is_empty() {
        usage("no command");
    }
    match argv[0].as_str() {
        "regs" => regs_cmd(&argv[1..]),
        "run" => crate::runner::run_cmd(&argv[1..]),
        "incsnap" => crate::incsnap::cmd(&argv[1..]),
        "coff" => coff_cmd(&argv[1..]),
        c => usage(&format!("unknown command {:?}", c)),
    }
}

fn regs_cmd(argv: &[String]) -> i32 {
    let (mut log, mut func, mut c2, mut export, mut pieces) = (None, None::<String>, None::<String>, None::<String>, false);
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let mut val = || {
            i += 1;
            argv.get(i).cloned().unwrap_or_else(|| usage(&format!("{} needs a value", a)))
        };
        match a {
            "--func" => func = Some(val()),
            "--c2" => c2 = Some(val()),
            "--export" => export = Some(val()),
            "--pieces" => pieces = true,
            _ if a.starts_with("--") => usage(&format!("unknown option {}", a)),
            _ => log = Some(a.to_string()),
        }
        i += 1;
    }
    let log = log.unwrap_or_else(|| usage("need LOG"));
    let export = export.unwrap_or_else(|| usage("need --export PATH"));
    let b = c2core::Build::select(c2.as_deref());
    let l = regs::Layout::of(&b, pieces);
    let text = read_log(&log);
    let funcs = regs::parse(&text, func.as_deref().unwrap_or(""), &l);
    if funcs.is_empty() {
        eprintln!("no function matching {} was register-allocated", func.as_deref().map(py_repr).unwrap_or_else(|| "None".into()));
        return 1;
    }
    let write = |path: &str, f: &regs::Func| {
        let j = regs::export(f, &l);
        std::fs::write(path, crate::pyjson::dumps(&j, Some(0))).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
        println!("# exported {} ({})", path, f.name);
    };
    if export.contains("%s") {
        let rx = Regex::new(r"[^\w@$]+").unwrap();
        for f in &funcs {
            let safe: String = rx.replace_all(&f.name, "_").chars().take(120).collect();
            write(&export.replacen("%s", &safe, 1).replace("%%", "%"), f);
        }
    } else {
        write(&export, &funcs[0]);
    }
    0
}

/// coff.parse_coff(OBJ, sizes) as JSON: [sections [{name, data: sha256, relocs, code}], syms [[name, sec, value(, size)]],
/// idx2name [[index, name]]] (the tuples as lists, in order)
fn coff_cmd(argv: &[String]) -> i32 {
    use crate::pyjson::{dumps, J};
    let path = argv.first().unwrap_or_else(|| usage("need OBJ"));
    let sizes = argv.iter().any(|a| a == "--sizes");
    let (secs, syms, idx) = c2core::pe::parse_coff(std::path::Path::new(path), sizes).unwrap_or_else(|e| c2core::die(&e));
    let i = |v: i64| J::Int(v);
    let secs = J::List(secs.iter().map(|s| {
        let mut o = J::obj();
        o.set("name", J::Str(s.name.clone()));
        o.set("data", J::Str(c2core::hash::sha256_hex(&s.data)));
        o.set("relocs", J::List(s.relocs.iter().map(|r| J::List(vec![i(r.0 as i64), i(r.1 as i64), i(r.2 as i64)])).collect()));
        o.set("code", J::Bool(s.code));
        o
    }).collect());
    let syms = J::List(syms.iter().map(|(n, s)| {
        let mut v = vec![J::Str(n.clone()), i(s.0 as i64), i(s.1 as i64)];
        if sizes {
            v.push(i(s.2 as i64));
        }
        J::List(v)
    }).collect());
    let mut ix: Vec<(&usize, &String)> = idx.iter().collect();
    ix.sort();
    let idx = J::List(ix.into_iter().map(|(k, v)| J::List(vec![i(*k as i64), J::Str(v.clone())])).collect());
    println!("{}", dumps(&J::List(vec![secs, syms, idx]), None));
    0
}
