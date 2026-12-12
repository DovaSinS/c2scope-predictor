//! tools/helpersweep.py: inline-helper rewrites (`&EXPR` -> `&hs_bind(EXPR)`) that fix a colouring-order problem
//! without changing code. The front (helpers, sites, the rewrite) and the x86 sweep (Color's Spillcosts gaps, rasim's
//! additive prediction, verification). The cl 17.00 x64 path (main_x64: rwsweep.sweep_x64 + ncolsim) is in
//! crates/judge (agent O: it needs realize, which depends on this crate), reached through the X64 hook c2scope's main
//! sets; without the hook it says so and exits 1 after the sites line.
//!
//!   c2scope helpersweep TU.cpp --func DECORATED --want 'A>B' [--pass K] [--asm-vs ORIG.s] [--jobs 8] [--max-combo 3]
//!                       [--verify 6] [--include-target] [--want-regs v=reg,..] [--c2 BUILD] [-- <cl args>]

use crate::tsweep::{self as tw, py_repr, Res};
use c2core::listing::{self, Instrs};
use c2core::tsweep as ts;
use c2core::Build;
use std::path::Path;
use trace::pyjson::J;

macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

const HELP: &str = r##"usage: Find inline-helper rewrites that fix a colouring-order problem without changing any code.

usage: helpersweep.py <tu.cpp> --func DECORATED --want 'A>B' [--pass K] [--asm-vs ORIG.s] [--jobs 8]
                      [--max-combo 3] [--verify 6] [--include-target] [-- <cl args>]

Rule behind it (docs/c2/frontend.md, probes p10/p11): in a function with a C++ EH frame, an inlined helper that
binds a reference to an address expression (`T& r = p->m; f(&r)`, or a reference parameter used as `&t`) leaves a
variable behind. That variable counts in P of its block, which moves every other value's priority there, and it
usually takes the register the address temporary had through a copy hint, so no rotation pick moves and the code
stays the same. Outside EH frames nothing happens.

On cl 17.00 x64 (arch x64) the sites are measured on NColor and combinations predicted with ncolsim instead of
added gaps (rwsweep.sweep_x64, docs/c2/ncolor.md 10); --want-regs v=reg ranks them.

Steps:
  1. find the helpers the target function uses (inline function and member bodies whose name occurs in the
     target's body, transitively);
  2. list every rewrite site in them: `&EXPR` where EXPR is a member access or a reference parameter, rewritten
     to `&hs_bind(EXPR)` (`template<class T> T& hs_bind(T& x) { T& r = x; return r; }` is prepended: no types
     needed);
  3. trace the baseline and every single rewrite (regs + scratch; cached): the gap of the constraint A>B at
     Spillcosts pass K (prio(B) - prio(A), as tsweep's prio), whether the code changed (tsweep.bdiff against the
     baseline listing: displacements and immediates count) and whether the scratch picks changed;
  4. predict combinations: P enters the priority formula linearly, so the gap of a set of rewrites in different
     places is the sum of their single gaps (rasim's model); rank the code-neutral sets that close the gap,
     fewest rewrites first;
  5. compile the best --verify sets and report the real gap, code change and (with --asm-vs) bdiff and regdiff.

positional arguments:
  tu

options:
  -h, --help            show this help message and exit
  --func FUNC           decorated name, e.g.
                        ?FUN_00c7e9a0@SceneOwner@@QAEXPAUArgument@@PBD@Z
  --want WANT           A>B: A must be coloured before B
  --pass K
  --asm-vs ASM_VS
  --jobs JOBS
  --max-combo MAX_COMBO
  --verify VERIFY
  --include-target      also rewrite sites in the target's own body
  --want-regs WANT_REGS
                        x64 (NColor): v=reg,..: the registers wanted
                        (combinations ranked by them)
"##;
const BIND: &str = "template<class HsT> __forceinline HsT& hs_bind(HsT& x) { HsT& r = x; return r; }\n";

/// (name, params, body start, body end, match start), byte offsets into the text
pub type Fn_ = (String, String, usize, usize, usize);

/// match_brace: just past the `{..}` block at t[i] (strings, comments roughly; an unterminated `/*` loops forever,
/// as the Python does)
fn match_brace(t: &[u8], i: usize) -> usize {
    let (mut depth, mut k) = (0i64, i as i64);
    let n = t.len() as i64;
    let find = |from: i64, pat: &[u8]| -> i64 {
        (from.max(0) as usize..t.len()).find(|&j| t[j..].starts_with(pat)).map(|j| j as i64).unwrap_or(-1)
    };
    while k < n {
        let c = t[k as usize];
        if c == b'"' || c == b'\'' {
            k += 1;
            while k < n && t[k as usize] != c {
                k += if t[k as usize] == b'\\' { 2 } else { 1 };
            }
        } else if t[k as usize..].starts_with(b"//") {
            k = find(k, b"\n");
            if k < 0 {
                return t.len();
            }
        } else if t[k as usize..].starts_with(b"/*") {
            k = find(k, b"*/") + 1;
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return k as usize + 1;
            }
        }
        k += 1;
    }
    t.len()
}

pub fn functions(text: &str) -> Vec<Fn_> {
    let bare = re!(r"(?s)//[^\n]*|/\*.*?\*/").replace_all(text, |c: &regex::Captures| {
        c[0].chars().map(|ch| if ch == '\n' { "\n".to_string() } else { " ".repeat(ch.len_utf8()) }).collect::<String>()
    });
    let def = re!(r"(?:(\w+)\s*::\s*)?(~?\w+|operator\s*(?:\(\)|\[\]|new\b|delete\b|[-+*/%^&|~!=<>,]+))\s*\(([^;{}()]*(?:\([^()]*\)[^;{}()]*)*)\)\s*(?:const\s*)?(?::[^{;]*)?\{");
    let mut out = vec![];
    for m in def.captures_iter(&bare) {
        let name: String = m[2].chars().filter(|c| !c.is_whitespace()).collect();
        if ["if", "while", "for", "switch", "catch", "return", "sizeof"].contains(&name.as_str()) {
            continue;
        }
        let b = m.get(0).unwrap().end() - 1;
        let e = match_brace(text.as_bytes(), b);
        out.push((name, m[3].to_string(), b, e, m.get(0).unwrap().start()));
    }
    out
}

const OPCODES: [(&str, &str); 40] = [("2", "new"), ("3", "delete"), ("4", "="), ("5", ">>"), ("6", "<<"), ("7", "!"), ("8", "=="),
    ("9", "!="), ("A", "[]"), ("C", "->"), ("D", "*"), ("E", "++"), ("F", "--"), ("G", "-"), ("H", "+"), ("I", "&"), ("J", "->*"),
    ("K", "/"), ("L", "%"), ("M", "<"), ("N", "<="), ("O", ">"), ("P", ">="), ("Q", ","), ("R", "()"), ("S", "~"), ("T", "^"),
    ("U", "|"), ("V", "&&"), ("W", "||"), ("X", "*="), ("Y", "+="), ("Z", "-="), ("_0", "/="), ("_1", "%="), ("_2", ">>="),
    ("_3", "<<="), ("_4", "&="), ("_5", "|="), ("_6", "^=")];

/// Python's text[a:b] with possibly negative / out-of-range a, b (byte offsets on char boundaries)
fn pyslice(t: &str, a: i64, b: i64) -> &str {
    let n = t.len() as i64;
    let fix = |x: i64| -> usize {
        let x = if x < 0 { (x + n).max(0) } else { x.min(n) } as usize;
        (0..=x).rev().find(|&k| t.is_char_boundary(k)).unwrap_or(0)
    };
    let (a, b) = (fix(a), fix(b));
    if a < b { &t[a..b] } else { "" }
}

fn body_of(text: &str, fd: &str, fns: &[Fn_]) -> Result<Fn_, String> {
    let (mut name, mut cls) = match re!(r"^\?(\w+)@(\w+)@").captures(fd) {
        Some(m) => (m[1].to_string(), Some(m[2].to_string())),
        None => (fd.trim_matches(|c| c == '?' || c == '_' || c == '@').to_string(), None),
    };
    if let Some(c) = re!(r"^\?\?([01])(\w+)@").captures(fd) {
        name = format!("{}{}", if &c[1] == "1" { "~" } else { "" }, &c[2]);
        cls = Some(c[2].to_string());
    }
    if let Some(t) = re!(r"^\?(\w+)@\?\$(\w+)@").captures(fd) {
        name = t[1].to_string();
        cls = Some(t[2].to_string());
    }
    if let Some(o) = re!(r"^\?\?(_[0-6]|[2-9A-Z])(?:\?\$)?(\w+)@").captures(fd) {
        if let Some((_, op)) = OPCODES.iter().find(|(k, _)| *k == &o[1]) {
            name = format!("operator{}", op);
            cls = Some(o[2].to_string());
        }
    }
    for f in fns {
        if f.0 == name {
            let hd = pyslice(text, (f.4 as i64 - 200).max(0), f.2 as i64);
            let pat = if name.starts_with("operator") {
                name.chars().map(|c| regex::escape(&c.to_string())).collect::<Vec<_>>().join(r"\s*")
            } else {
                regex::escape(&name)
            };
            let ok = match &cls {
                None => true,
                Some(c) => {
                    let r = regex::Regex::new(&format!(r"\b{}\s*::\s*{}\s*\(", c, pat)).unwrap();
                    r.is_match(pyslice(text, f.4 as i64 - c.len() as i64 - 4, f.2 as i64)) || hd.contains(c.as_str())
                }
            };
            if ok {
                return Ok(f.clone());
            }
        }
    }
    Err(format!("definition of {} not found in the TU", fd))
}

fn ref_params(params: &str) -> Vec<String> {
    params.split(',').filter_map(|p| re!(r"&\s*(\w+)\s*$").captures(tw::py_strip(p).as_str()).map(|m| m[1].to_string())).collect()
}

fn ident_at(b: &str, k: usize) -> Option<usize> {
    re!(r"^[A-Za-z_]\w*").find(&b[k..]).map(|m| k + m.end())
}

/// lvalue_end(body, k): (end or None, start)
fn lvalue_end(body: &str, mut k: usize) -> Result<(Option<usize>, usize), String> {
    let b = body.as_bytes();
    let n = b.len();
    while k < n && b[k] == b' ' {
        k += 1;
    }
    let start = k;
    let bracket = |k: &mut usize, o: u8, c: u8| {
        let mut depth = 0;
        while *k < n {
            if b[*k] == o {
                depth += 1;
            } else if b[*k] == c {
                depth -= 1;
                if depth == 0 {
                    *k += 1;
                    break;
                }
            }
            *k += 1;
        }
    };
    if k < n && b[k] == b'(' {
        bracket(&mut k, b'(', b')');
    } else {
        match ident_at(body, k) {
            Some(e) => k = e,
            None => return Ok((None, start)),
        }
    }
    while k < n {
        if body[k..].starts_with("->") {
            match ident_at(body, k + 2) {
                Some(e) => k = e,
                None => break,
            }
        } else if b[k] == b'.' && k + 1 < n && body[k + 1..].chars().next().map(|c| c.is_alphabetic() || c == '_').unwrap_or(false) {
            k = ident_at(body, k + 1).ok_or_else(|| "AttributeError: 'NoneType' object has no attribute 'end'".to_string())?;
        } else if b[k] == b'[' {
            bracket(&mut k, b'[', b']');
        } else {
            break;
        }
    }
    if k < n && b[k] == b'(' {
        return Ok((None, start));
    }
    Ok((Some(k), start))
}

/// sites_in: [(abs start of '&', abs end of the expression, the expression)]
pub fn sites_in(text: &str, f: &Fn_) -> Result<Vec<(usize, usize, String)>, String> {
    let body = &text[f.2..f.3];
    let refs = ref_params(&f.1);
    let mut out = vec![];
    for (k, _) in body.match_indices('&') {
        let before = body[..k].trim_end();
        let prev = before.chars().last();
        if body[k + 1..].starts_with('&') || prev == Some('&') || prev.map(|c| c.is_alphanumeric() || ")]_".contains(c)).unwrap_or(false) {
            continue;
        }
        let (end, st) = lvalue_end(body, k + 1)?;
        let Some(end) = end else { continue };
        let expr = tw::py_strip(if st < end { &body[st..end] } else { "" });
        if expr.is_empty() || expr.starts_with("hs_bind") {
            continue;
        }
        if expr.contains("->") || re!(r"\.\w").is_match(&expr) || refs.contains(&expr) {
            out.push((f.2 + k, f.2 + end, expr));
        }
    }
    Ok(out)
}

fn used_helpers(text: &str, target: &Fn_, fns: &[Fn_]) -> Vec<Fn_> {
    let mut seen = std::collections::HashSet::new();
    let (mut todo, mut out) = (vec![target.clone()], vec![]);
    while let Some(f) = todo.pop() {
        let ids: std::collections::BTreeSet<&str> = re!(r"[A-Za-z_]\w*").find_iter(&text[f.2..f.3]).map(|m| m.as_str()).collect();
        for id in ids {
            for c in fns.iter().filter(|c| c.0 == id) {
                // `cand is not target` in the Python never holds (body_of returns a tuple of another functions() call):
                // a helper that calls back into the target lists the target too
                if !seen.contains(&c.2) {
                    seen.insert(c.2);
                    out.push(c.clone());
                    todo.push(c.clone());
                }
            }
        }
    }
    out
}

/// main_x64's inputs, for the X64 hook (crates/judge: rwsweep::helpersweep_x64)
pub struct X64Job<'a> {
    pub tu: &'a str,
    pub func: &'a str,
    pub asm_vs: Option<&'a str>,
    pub want: (&'a str, &'a str),
    pub want_regs: Option<&'a str>,
    pub max_combo: i64,
    pub verify: i64,
    pub cl: &'a [String],
    pub text: &'a str,
    pub sites: &'a [(String, usize, usize, String)],
    pub build: &'a Build,
}

/// main_x64 (set by c2scope's main to judge::rwsweep::helpersweep_x64; a crate cycle keeps it out of this crate)
pub static X64: std::sync::OnceLock<fn(&X64Job) -> i32> = std::sync::OnceLock::new();

pub fn apply_sites(text: &str, sites: &[(usize, usize, String)]) -> String {
    let pre = if re!(r"(?:inline|__forceinline)[^;{]*\bhs_bind\s*\(").is_match(text) { "" } else { BIND };
    let mut s: Vec<&(usize, usize, String)> = sites.iter().collect();
    s.sort();
    let mut t = text.to_string();
    for (a, e, x) in s.into_iter().rev() {
        t = format!("{}&hs_bind({}){}", &t[..*a], x, &t[*e..]);
    }
    format!("{}{}", pre, t)
}

fn prio_at(snap: &J, name: &str, k: i64) -> Option<i64> {
    let nm = name.strip_prefix('_').unwrap_or(name);
    let passes = snap.get("passes")?.list();
    for kk in (1..=k).rev() {
        let Some(p) = passes.iter().find(|q| q.get("n").and_then(|x| x.as_i64()) == Some(kk)) else { continue };
        let J::Obj(grs) = p.get("grs")? else { continue };
        let vals: Vec<i64> = grs.values().filter(|g| g.get("name").and_then(|x| x.as_str()) == Some(nm))
            .map(|g| g.get("terms").map(|t| t.list().iter().map(|x| x.get("delta").and_then(|d| d.as_i64()).unwrap_or(0)).sum()).unwrap_or(0))
            .collect();
        if let Some(m) = vals.iter().max() {
            return Some(*m);
        }
    }
    None
}

fn defpos(snap: &J, name: &str) -> i64 {
    snap.get("pops").map(|p| p.list().iter().filter(|q| q.get("name").and_then(|x| x.as_str()) == Some(name))
        .filter_map(|q| q.get("defOrd").and_then(|d| d.as_i64())).max().unwrap_or(0)).unwrap_or(0)
}

struct Run {
    snap: J,
    picks: Vec<(Option<String>, bool)>,
    instrs: Instrs,
}

impl Run {
    fn new(c: &trace::driver::Ctx, b: &Build, src: &str, func: &str, cl: &[String], work: &Path, x64: bool) -> Res<Run> {
        let t = tw::trace_one(c, src, &trace::regs::hooks(b), cl, &work.join("r"), None)?;
        let l = trace::regs::Layout::of(b, false);
        let fns = trace::regs::parse(&t.text, func, &l);
        let Some(f) = fns.first() else {
            let o: Vec<char> = t.out.chars().collect();
            return Err(Err(format!("RuntimeError: not register-allocated (compile error?): {}", o[o.len().saturating_sub(400)..].iter().collect::<String>())));
        };
        let snap = trace::regs::export(f, &l);
        let t = tw::trace_one(c, src, &c2core::c2build::hook_list(b, "scratch", &tw::SCRATCH14), cl, &work.join("s"), None)?;
        let (picks, _) = tw::scratch_parse(&t.text, func).map_err(Err)?;
        let stem = Path::new(src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let asm = work.join("s").join(format!("{}.asm", stem));
        let instrs = listing::listing_instrs(&asm, func, x64).map_err(|e| Err(tw::lerr(e, &asm)))?;
        Ok(Run { snap, picks: picks.into_iter().map(|p| (p.reg, p.rot)).collect(), instrs })
    }

    fn gap(&self, a: &str, b: &str, k: i64) -> Option<i64> {
        let (pa, pb) = (prio_at(&self.snap, a, k)?, prio_at(&self.snap, b, k)?);
        let g = pb - pa;
        Some(if g == 0 && defpos(&self.snap, a) <= defpos(&self.snap, b) { 1 } else { g })
    }
}

fn opt_s(v: Option<i64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "None".into())
}

fn die_tb(msg: &str) -> ! {
    eprintln!("Traceback (most recent call last):\n{}", msg);
    std::process::exit(1)
}

/// a build's failure inside the sweep: a SystemExit ends the program with its message, an exception a traceback
fn unwrap_run<T>(r: Res<T>) -> T {
    match r {
        Ok(x) => x,
        Err(Ok(m)) => {
            eprintln!("{}", m);
            std::process::exit(1)
        }
        Err(Err(e)) => die_tb(&e),
    }
}

/// c2trace.func_decl: `Class::method` / `method@Class` -> `?method@Class@`
fn func_decl(pat: &str) -> String {
    let p = c2core::func_pat(pat);
    match re!(r"^(\w+)@(\w+)$").captures(&p) {
        Some(m) => format!("?{}@{}@", &m[1], &m[2]),
        None => p,
    }
}

pub fn run(mut argv: Vec<String>) -> i32 {
    use il2c::argp::{flag, opt, pos, Parser};
    c2core::take_c2(&mut argv);
    let b = Build::select(None);
    let _ = c2core::c2build::hooks(&b, "regs", true);      // c2regs' and c2scratch's import-time notes
    let _ = c2core::c2build::hooks(&b, "scratch", true);
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let ap = Parser {
        prog: "helpersweep.py",
        usage: HELP[..HELP.find("\n\npositional arguments").unwrap_or(HELP.len())].to_string() + "\n",
        help: HELP.to_string(),
        args: vec![
            pos("tu"),
            opt(&["--func"], "func").req(),
            opt(&["--want"], "want").req(),
            opt(&["--pass"], "k").int(Some(2)),
            opt(&["--asm-vs"], "asm_vs"),
            opt(&["--jobs"], "jobs").int(Some(8)),
            opt(&["--max-combo"], "max_combo").int(Some(3)),
            opt(&["--verify"], "verify").int(Some(6)),
            flag(&["--include-target"], "include_target"),
            opt(&["--want-regs"], "want_regs"),
        ],
    };
    let a = ap.parse(&argv);
    let want: Vec<&str> = a.get("want").unwrap_or("").split('>').collect();
    if want.len() != 2 {
        die_tb(&if want.len() < 2 { format!("ValueError: not enough values to unpack (expected 2, got {})", want.len()) } else {
            "ValueError: too many values to unpack (expected 2)".to_string()
        });
    }
    let (wa, wb) = (want[0].to_string(), want[1].to_string());
    let tu = a.get("tu").unwrap_or("").to_string();
    let text = match std::fs::read(&tu) {
        Ok(x) => tw::cp1252_decode(&x),
        Err(_) => die_tb(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", py_repr(&tu))),
    };
    let hdr_dir = std::path::absolute(&tu).ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_string())).unwrap_or_default();
    let text = re!(r#"#include "([^"/][^"]*)""#).replace_all(&text, |c: &regex::Captures| {
        let p = format!("{}\\{}", hdr_dir, &c[1]);
        if Path::new(&p).exists() { format!("#include \"{}\"", p) } else { c[0].to_string() }
    }).to_string();
    let func = func_decl(a.get("func").unwrap_or(""));
    let fns = functions(&text);
    let target = match body_of(&text, &func, &fns) {
        Ok(t) => t,
        Err(m) => {
            eprintln!("{}", m);
            return 1;
        }
    };
    let helpers = used_helpers(&text, &target, &fns);
    let mut sites: Vec<(String, usize, usize, String)> = vec![];
    let mut scan = helpers.clone();
    if a.flag("include_target") {
        scan.push(target.clone());
    }
    for f in &scan {
        for s in sites_in(&text, f).unwrap_or_else(|e| die_tb(&e)) {
            sites.push((f.0.clone(), s.0, s.1, s.2));
        }
    }
    sites.sort();
    sites.dedup();
    sites.sort_by_key(|x| x.1);
    println!("{} helpers used by the target, {} rewrite sites", helpers.len(), sites.len());
    if x64 && b.get("hooks").map(|h| h.get("ncol").is_some()).unwrap_or(false) {
        if let Some(f) = X64.get() {
            return f(&X64Job { tu: &tu, func: &func, asm_vs: a.get("asm_vs"), want: (&wa, &wb), want_regs: a.get("want_regs"),
                               max_combo: a.int("max_combo"), verify: a.int("verify"), cl: &cl, text: &text, sites: &sites, build: &b });
        }
        eprintln!("helpersweep: the cl 17.00 x64 path (main_x64: rwsweep.sweep_x64, ncolsim) is not ported to Rust: use tools/helpersweep.py");
        return 1;
    }
    let mut out = c2core::c2build::root().join("work").join("helpersweep").join(tw::out_name(&tu, Some(&func), &b)).to_string_lossy().to_string();
    if b.table.is_some() {
        out += &format!("@{}", b.name);
    }
    let _ = std::fs::remove_dir_all(&out);
    let _ = std::fs::create_dir_all(&out);
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if !i.payload().is::<c2core::Died>() {
            prev(i)
        }
    }));
    let c = trace::driver::Ctx::new();
    let k = a.int("k");
    let build = |tag: &str, chosen: &[&(String, usize, usize, String)]| -> Res<Run> {
        let d = Path::new(&out).join(tag);
        let _ = std::fs::create_dir_all(&d);
        let p = d.join(format!("{}.cpp", tag));
        let ss: Vec<(usize, usize, String)> = chosen.iter().map(|s| (s.1, s.2, s.3.clone())).collect();
        if let Err(e) = std::fs::write(&p, tw::cp1252_encode(&apply_sites(&text, &ss))) {
            return Err(Err(format!("OSError: {}", e)));
        }
        c2core::die_raises(true);
        let r = Run::new(&c, &b, &p.to_string_lossy(), &func, &cl, &d, x64);
        c2core::die_raises(false);
        r
    };
    let base = unwrap_run(build("base", &[]));
    let g0 = base.gap(&wa, &wb, k);
    println!("baseline: gap {} (prio {} {}, {} {} at pass {})", opt_s(g0), wa, opt_s(prio_at(&base.snap, &wa, k)), wb,
             opt_s(prio_at(&base.snap, &wb, k)), k);
    let njobs = a.int("jobs");
    if njobs <= 0 {
        die_tb("ValueError: max_workers must be greater than 0");
    }
    // the singles, a pool of --jobs; an exception is the row's error (its last 200 characters), a SystemExit ends all
    let next = std::sync::atomic::AtomicUsize::new(0);
    let singles: Vec<std::sync::Mutex<Option<Res<Run>>>> = sites.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..(njobs as usize).min(sites.len().max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= sites.len() {
                    break;
                }
                *singles[i].lock().unwrap() = Some(build(&format!("s{:03}", i), &[&sites[i]]));
            });
        }
    });
    let singles: Vec<Res<Run>> = singles.into_iter().map(|m| m.into_inner().unwrap().unwrap()).collect();
    if let Some(Err(Ok(m))) = singles.iter().find(|r| matches!(r, Err(Ok(_)))) {
        eprintln!("{}", m);      // a SystemExit in a single: list(ex.map(..)) re-raises it before any row
        return 1;
    }
    let mut rows: Vec<(usize, i64, i64, bool)> = vec![];
    for (i, r) in singles.into_iter().enumerate() {
        let (fname, _, _, expr) = &sites[i];
        let r = match r {
            Ok(r) => r,
            Err(Ok(_)) => unreachable!(),
            Err(Err(e)) => {
                let msg = e.split_once(": ").map(|x| x.1.to_string()).unwrap_or(e);
                let ch: Vec<char> = msg.chars().collect();
                println!("  s{:03} {:<22} {:<40}  failed: {}", i, tw::head(fname, 22), tw::head(expr, 40),
                         ch[ch.len().saturating_sub(200)..].iter().collect::<String>());
                continue;
            }
        };
        let dg = r.gap(&wa, &wb, k).unwrap_or(0) - g0.unwrap_or(0);
        let code = ts::bdiff(&r.instrs, &base.instrs, x64);
        let picks = r.picks != base.picks;
        rows.push((i, dg, code, picks));
        println!("  s{:03} {:<22} {:<40}  dgap {:>4}  code {}  picks {}", i, tw::head(fname, 22), tw::head(expr, 40), format!("{:+}", dg),
                 if code == 0 { "same".to_string() } else { format!("+{}", code) }, if picks { "moved" } else { "same" });
    }
    let neutral: Vec<&(usize, i64, i64, bool)> = rows.iter().filter(|r| r.2 == 0 && r.1 < 0).collect();
    println!("{} of {} singles are code-neutral and reduce the gap", neutral.len(), rows.len());
    let mut combos: Vec<(usize, i64, Vec<usize>, i64)> = vec![];
    for n in 1..=a.int("max_combo").max(0) as usize {
        let mut idx: Vec<usize> = (0..n).collect();
        if n > neutral.len() {
            break;
        }
        loop {
            let Some(g0) = g0 else { die_tb("TypeError: unsupported operand type(s) for +: 'NoneType' and 'int'") };
            let pred = g0 + idx.iter().map(|&j| neutral[j].1).sum::<i64>();
            if pred <= 0 {
                combos.push((n, -pred, idx.iter().map(|&j| neutral[j].0).collect(), pred));
            }
            // itertools.combinations order
            let Some(p) = (0..n).rev().find(|&p| idx[p] != p + neutral.len() - n) else { break };
            idx[p] += 1;
            for q in p + 1..n {
                idx[q] = idx[q - 1] + 1;
            }
        }
    }
    combos.sort();
    let verify = a.int("verify");
    let nv = if verify < 0 { (combos.len() as i64 + verify).max(0) } else { verify.min(combos.len() as i64) } as usize;
    println!("{} combinations predicted to close the gap; verifying {}", combos.len(), verify.min(combos.len() as i64));
    let orig = a.get("asm_vs").map(|p| listing::orig_instrs(Path::new(p), x64).unwrap_or_else(|e| die_tb(&tw::lerr(e, Path::new(p)))));
    let mut best: Option<((i64, i64), Vec<usize>)> = None;
    let tag = |ids: &[usize]| ids.iter().map(|i| format!("{:03}", i)).collect::<Vec<_>>().join("_");
    for (_, _, ids, pred) in &combos[..nv] {
        let ch: Vec<&(String, usize, usize, String)> = ids.iter().map(|&i| &sites[i]).collect();
        let r = unwrap_run(build(&format!("c_{}", tag(ids)), &ch));
        let Some(gap) = r.gap(&wa, &wb, k) else { die_tb("TypeError: %d format: a real number is required, not NoneType") };
        let code = ts::bdiff(&r.instrs, &base.instrs, x64);
        let rd = orig.as_ref().map(|o| (ts::rdiff(&r.instrs, o, x64), ts::bdiff(&r.instrs, o, x64)));
        println!("  {:<24} predicted gap {:+}  real {:+}  code vs base {}{}",
                 ids.iter().map(|i| format!("s{:03}", i)).collect::<Vec<_>>().join("+"), pred, gap, code,
                 match (rd, &orig) {
                     (Some(rd), Some(o)) => format!("  vs original: rdiff {} bdiff {} regdiff {}", rd.0, rd.1, ts::regdiff(&r.instrs, &o.raw, x64)),
                     _ => String::new(),
                 });
        if let Some(rd) = rd {
            if best.as_ref().map(|b| rd < b.0).unwrap_or(true) {
                best = Some((rd, ids.clone()));
            }
        }
    }
    if let Some((rd, ids)) = &best {
        println!("best: {} (rdiff {}, bdiff {}) -> {}", ids.iter().map(|i| format!("s{:03}", i)).collect::<Vec<_>>().join("+"), rd.0, rd.1,
                 Path::new(&out).join(format!("c_{}", tag(ids))).to_string_lossy());
    }
    let used: std::collections::BTreeSet<usize> = combos[..nv].iter().flat_map(|c| c.2.iter().copied()).collect();
    for i in used {
        let (fname, _, _, expr) = &sites[i];
        println!("  s{:03} in {}: &{} -> &hs_bind({})", i, fname, expr, expr);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front() {
        let t = "struct S { int m; };\ninline void h(S* p, int& r) { g(&p->m); g(&r); g(a & b); }\nvoid f(S* p) { int x; h(p, x); }\n";
        let fns = functions(t);
        let tg = body_of(t, "f", &fns).unwrap();
        let hs = used_helpers(t, &tg, &fns);
        assert_eq!(hs.len(), 1);
        let s = sites_in(t, &hs[0]).unwrap();
        assert_eq!(s.iter().map(|x| x.2.as_str()).collect::<Vec<_>>(), vec!["p->m", "r"]);
        assert!(apply_sites(t, &s).contains("g(&hs_bind(p->m)); g(&hs_bind(r));"));
    }
}
