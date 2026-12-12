//! tools/unitcompose.py: composed translation units (a candidate traced inside the unit a checker compiles).
//!
//!   c2scope unitcompose compose SPEC [CANDIDATE] [-o OUT]   write the composed unit (default: print it)
//!   c2scope unitcompose line OUT N..                         composed line N -> candidate (or header) line
//!   c2scope unitcompose extract OUT [VARIANT]                the candidate's part of OUT
//!
//! SPEC: a JSON file, `f3pack:DIR`, or a pack directory. Local adapters (tools/*_adapter.py, Python modules) are not
//! loaded: none exist in this checkout. `take_argv` is the `--unit / --f3pack / --unit-out` handling every tool does.

use crate::pyjson::{self, J};
use regex::Regex;
use std::path::Path;

pub const SRC_EXT: &[&str] = &[".c", ".cpp", ".cc", ".cxx", ".cp"];
const F3_HOIST: &[&str] = &[r"^[ \t]*#[ \t]*include[ \t]*<(?!windows\.h>)[^>]+>[ \t]*$",
                            r"^[ \t]*#[ \t]*pragma[ \t]+(?:intrinsic|function)[ \t]*\("];
const F3_DROP: &[&str] = &[r"^[ \t]*(?:#|%:)"];

/// A Python `re` pattern used with re.search. Rust's regex has no lookaround: one negative lookahead `(?!X)` is
/// checked by hand at the position where it stands in the first match (enough for anchored patterns such as
/// F3_HOIST's).
pub struct PyRe {
    rx: Regex,
    neg: Option<Regex>,
}

impl PyRe {
    pub fn new(p: &str) -> PyRe {
        if let Some(k) = p.find("(?!") {
            // the lookahead's closing parenthesis
            let mut depth = 0;
            let mut end = k;
            for (i, c) in p[k..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = k + i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let x = &p[k + 3..end];
            let rx = Regex::new(&format!("{}(?P<la__>){}", &p[..k], &p[end + 1..]))
                .unwrap_or_else(|e| c2core::die(&format!("bad regex {}: {}", p, e)));
            return PyRe { rx, neg: Some(Regex::new(&format!("^(?:{})", x)).unwrap()) };
        }
        PyRe { rx: Regex::new(p).unwrap_or_else(|e| c2core::die(&format!("bad regex {}: {}", p, e))), neg: None }
    }

    pub fn search(&self, s: &str) -> bool {
        match self.rx.captures(s) {
            None => false,
            Some(c) => match (&self.neg, c.name("la__")) {
                (Some(n), Some(m)) => !n.is_match(&s[m.start()..]),
                _ => true,
            },
        }
    }
}

fn abspath(p: &str) -> String {
    crate::ccache::abspath(p)
}

fn join(a: &str, b: &str) -> String {
    Path::new(a).join(b).to_string_lossy().into_owned()
}

fn jstrs(v: &[String]) -> J {
    J::List(v.iter().cloned().map(J::Str).collect())
}

/// The f3decomp pack adapter's spec.
pub fn f3pack_spec(d: &str) -> J {
    let d = abspath(d);
    let pk = std::fs::read_to_string(join(&d, "pack.json")).ok().and_then(|t| pyjson::parse(&t).ok())
        .unwrap_or_else(|| c2core::die(&format!("f3pack {}: no readable pack.json", d)));
    let heads: Vec<String> = pk.get("headers").map(|h| h.list().iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut parts = vec![];
    let mut p = J::obj();
    p.set("text", J::Str("#include <windows.h>".into()));
    parts.push(p);
    let mut p = J::obj();
    p.set("hoisted", J::Bool(true));
    parts.push(p);
    for h in &heads {
        let mut p = J::obj();
        p.set("include", J::Str(join(&d, h)));
        parts.push(p);
    }
    if let Some(src) = pk.get("source").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
        let sp = join(&d, src);
        if Path::new(&sp).is_file() {
            let own: Vec<String> = heads.iter().map(|h| format!(r#"^[ \t]*#[ \t]*include[ \t]*"{}""#, regex::escape(h))).collect();
            let text = read_text(&sp);
            let rx: Vec<PyRe> = own.iter().map(|o| PyRe::new(o)).collect();
            let rest: Vec<&str> = text.lines().filter(|ln| !rx.iter().any(|r| r.search(ln))).collect();
            if rest.iter().any(|l| !l.trim().is_empty()) {
                let mut p = J::obj();
                p.set("inline", J::Str(sp.clone()));
                p.set("drop", jstrs(&own));
                parts.push(p);
            }
            if text.contains("@fnv") {
                eprintln!("unitcompose: {} has annotated definitions (@fnv): inlined as they are", src);
            }
        }
    }
    let mut p = J::obj();
    p.set("text", J::Str("#pragma optimize(\"\", on)".into()));
    parts.push(p);
    let mut p = J::obj();
    p.set("candidate", J::Bool(true));
    p.set("drop", jstrs(&F3_DROP.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
    p.set("hoist", jstrs(&F3_HOIST.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
    parts.push(p);
    let mut spec = J::obj();
    spec.set("parts", J::List(parts));
    spec.set("flags", pk.get("flags").filter(|f| f.truthy()).cloned().unwrap_or(J::List(vec![])));
    spec.set("func", pk.get("symbol").filter(|f| f.truthy()).cloned().unwrap_or(J::Null));
    spec.set("origin", J::Str(format!("f3pack:{}", d)));
    spec
}

fn read_text(p: &str) -> String {
    let b = std::fs::read(p).unwrap_or_default();
    let s: String = b.iter().map(|&c| c as char).collect();
    s.replace("\r\n", "\n").replace('\r', "\n")
}

pub fn load_spec(s: &str) -> J {
    if let Some(d) = s.strip_prefix("f3pack:") {
        return f3pack_spec(d);
    }
    if Path::new(s).is_dir() && Path::new(s).join("pack.json").is_file() {
        return f3pack_spec(s);
    }
    let mut spec = std::fs::read_to_string(s).map_err(|e| e.to_string()).and_then(|t| pyjson::parse(&t))
        .unwrap_or_else(|e| c2core::die(&format!("unit spec {}: {}", s, e)));
    let base = Path::new(&abspath(s)).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    if let Some(parts) = spec.get_mut("parts") {
        for p in parts.list_mut() {
            for k in ["include", "inline"] {
                if let Some(v) = p.get(k).and_then(|v| v.as_str()).map(String::from) {
                    p.set(k, J::Str(join(&base, &v)));
                }
            }
            if let Some(v) = p.get("candidate").and_then(|v| v.as_str()).map(String::from) {
                p.set("candidate", J::Str(join(&base, &v)));
            }
        }
    }
    spec.set("origin", J::Str(abspath(s)));
    spec
}

/// open(path, newline="").read().replace("\r\n", "\n").split("\n") without the final empty element.
fn lines(path: &str) -> Vec<String> {
    let b = std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
    let s: String = b.iter().map(|&c| c as char).collect::<String>().replace("\r\n", "\n");
    let mut v: Vec<String> = s.split('\n').map(String::from).collect();
    if v.last().map(|x| x.is_empty()).unwrap_or(false) {
        v.pop();
    }
    v
}

fn strs(p: &J, key: &str) -> Vec<String> {
    p.get(key).filter(|v| v.truthy()).map(|v| v.list().iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

/// compose(spec, cand) -> (text, map)
pub fn compose(spec: &J, cand: Option<&str>) -> (String, J) {
    let empty = vec![];
    let parts = spec.get("parts").filter(|p| p.truthy()).map(|p| p.list()).unwrap_or(&empty);
    let cps: Vec<&J> = parts.iter().filter(|p| p.has("candidate")).collect();
    if cps.len() != 1 {
        c2core::die(&format!("unit spec: exactly one candidate part is needed ({})", cps.len()));
    }
    let cp = cps[0];
    let cand = cand.map(String::from).or_else(|| cp.get("candidate").and_then(|c| c.as_str()).map(String::from))
        .unwrap_or_else(|| c2core::die("unit spec: no candidate (give SRC, or a path in the candidate part)"));
    let cand = abspath(&cand);
    let drop: Vec<PyRe> = strs(cp, "drop").iter().map(|r| PyRe::new(r)).collect();
    let hoist: Vec<PyRe> = strs(cp, "hoist").iter().map(|r| PyRe::new(r)).collect();
    let incdirs = strs(cp, "incdirs");
    let inc_rx = Regex::new(r#"^([ \t]*#[ \t]*include[ \t]*)"([^"]+)"(.*)$"#).unwrap();
    let (mut body, mut hoisted, mut dropped) = (vec![], vec![], vec![]);
    for (n0, ln0) in lines(&cand).into_iter().enumerate() {
        let n = n0 as i64 + 1;
        let mut ln = ln0;
        if !incdirs.is_empty() {
            if let Some(m) = inc_rx.captures(&ln) {
                let name = m[2].to_string();
                let isabs = name.starts_with(['/', '\\']) || (name.len() >= 3 && &name[1..2] == ":" && name[2..3].starts_with(['/', '\\']));
                if !isabs {
                    if let Some(hit) = incdirs.iter().map(|x| join(x, &name)).find(|p| Path::new(p).is_file()) {
                        ln = format!("{}\"{}\"{}", &m[1], hit.replace('\\', "/"), &m[3]);
                    }
                }
            }
        }
        if hoist.iter().any(|r| r.search(&ln)) {
            hoisted.push((Some(n), ln));
        } else if drop.iter().any(|r| r.search(&ln)) {
            dropped.push((n, ln));
        } else {
            body.push((Some(n), ln));
        }
    }
    let mut out: Vec<String> = vec![];
    let mut pmap = vec![];
    let mut emit = |kind: &str, f: Option<&str>, rows: &[(Option<i64>, String)], out: &mut Vec<String>| {
        let mut p = J::obj();
        p.set("kind", J::Str(kind.into()));
        p.set("file", f.map(|s| J::Str(s.into())).unwrap_or(J::Null));
        p.set("first", J::Int(out.len() as i64 + 1));
        p.set("n", J::Int(rows.len() as i64));
        p.set("lines", J::List(rows.iter().filter_map(|(n, _)| n.map(J::Int)).collect()));
        pmap.push(p);
        out.extend(rows.iter().map(|(_, l)| l.clone()));
    };
    if !hoisted.is_empty() && !parts.iter().any(|p| p.get("hoisted").map(|h| h.truthy()).unwrap_or(false)) {
        emit("hoisted", Some(&cand), &hoisted, &mut out);
    }
    for p in parts {
        if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
            let rows: Vec<(Option<i64>, String)> = t.split('\n').map(|l| (None, l.to_string())).collect();
            emit("text", None, &rows, &mut out);
        } else if let Some(f) = p.get("include").and_then(|t| t.as_str()) {
            emit("include", Some(f), &[(None, format!("#include \"{}\"", abspath(f)))], &mut out);
        } else if let Some(f) = p.get("inline").and_then(|t| t.as_str()) {
            let dr: Vec<PyRe> = strs(p, "drop").iter().map(|r| PyRe::new(r)).collect();
            let rows: Vec<(Option<i64>, String)> = lines(f).into_iter().enumerate()
                .filter(|(_, l)| !dr.iter().any(|r| r.search(l))).map(|(i, l)| (Some(i as i64 + 1), l)).collect();
            emit("inline", Some(f), &rows, &mut out);
        } else if p.get("hoisted").map(|h| h.truthy()).unwrap_or(false) {
            emit("hoisted", Some(&cand), &hoisted, &mut out);
        } else if p.has("candidate") {
            emit("candidate", Some(&cand), &body, &mut out);
        } else {
            c2core::die(&format!("unit spec: unknown part {}", p.py_str()));
        }
    }
    let mut m = J::obj();
    m.set("candidate", J::Str(cand.clone()));
    m.set("origin", spec.get("origin").cloned().unwrap_or(J::Null));
    m.set("flags", spec.get("flags").filter(|f| f.truthy()).cloned().unwrap_or(J::List(vec![])));
    m.set("func", spec.get("func").cloned().unwrap_or(J::Null));
    m.set("parts", J::List(pmap));
    m.set("dropped", J::List(dropped.into_iter().map(|(n, l)| J::List(vec![J::Int(n), J::Str(l)])).collect()));
    (out.join("\n") + "\n", m)
}

pub fn default_out(spec: &J, cand: &str, argv: &[String]) -> String {
    let stem = spec.get("name").and_then(|n| n.as_str()).filter(|s| !s.is_empty()).map(String::from)
        .unwrap_or_else(|| Path::new(cand).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
    for (i, a) in argv.iter().enumerate() {
        if a == "--keep" && i + 1 < argv.len() {
            return join(&abspath(&argv[i + 1]), &format!("{}.unit.cpp", stem));
        }
        if let Some(v) = a.strip_prefix("--keep=") {
            return join(&abspath(v), &format!("{}.unit.cpp", stem));
        }
    }
    for (i, a) in argv.iter().enumerate() {
        if a == "--export" && i + 1 < argv.len() {
            let d = Path::new(&abspath(&argv[i + 1])).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            return join(&d, &format!("{}.unit.cpp", stem));
        }
    }
    let origin = spec.get("origin").map(|o| o.py_str()).unwrap_or_else(|| "None".into());
    let h = c2core::hash::sha1_hex(format!("{}\0{}", abspath(cand), origin).as_bytes());
    c2core::c2build::root().join("work").join("units").join(&h[..10]).join(format!("{}.unit.cpp", stem)).to_string_lossy().into_owned()
}

pub fn map_path(out: &str) -> String {
    let p = Path::new(out);
    match p.extension() {
        Some(_) => p.with_extension("json").to_string_lossy().into_owned(),
        None => format!("{}.json", out),
    }
}

pub fn write(spec: &J, cand: Option<&str>, out: &str) -> J {
    let (text, m) = compose(spec, cand);
    if let Some(d) = Path::new(&abspath(out)).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    for (path, data) in [(out.to_string(), text), (map_path(out), pyjson::dumps(&m, Some(1)) + "\n")] {
        let tmp = format!("{}.tmp{}", path, std::process::id());
        std::fs::write(&tmp, data.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>()).unwrap_or_else(|e| c2core::die(&format!("{}: {}", tmp, e)));
        std::fs::rename(&tmp, &path).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
    }
    m
}

pub fn load_map(out: &str) -> Option<J> {
    pyjson::parse(&std::fs::read_to_string(map_path(out)).ok()?).ok()
}

/// Composed line n -> (kind, file, line in that file or None).
pub fn where_(n: i64, m: &J) -> (String, Option<String>, Option<i64>) {
    for p in m.get("parts").map(|p| p.list().clone()).unwrap_or_default() {
        let k = n - p.get("first").and_then(|x| x.as_i64()).unwrap_or(0);
        if 0 <= k && k < p.get("n").and_then(|x| x.as_i64()).unwrap_or(0) {
            let ls = p.get("lines").map(|l| l.list().clone()).unwrap_or_default();
            return (p.get("kind").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    p.get("file").and_then(|x| x.as_str()).map(String::from),
                    if ls.is_empty() { None } else { ls.get(k as usize).and_then(|x| x.as_i64()) });
        }
    }
    ("tu".into(), None, None)
}

pub fn cand_line(n: i64, m: Option<&J>) -> Option<i64> {
    match m {
        None => Some(n),
        Some(m) => {
            let w = where_(n, m);
            if w.0 == "candidate" || w.0 == "hoisted" { w.2 } else { None }
        }
    }
}

pub fn unit_line(c: i64, m: Option<&J>) -> Option<i64> {
    let m = match m {
        None => return Some(c),
        Some(m) => m,
    };
    for p in m.get("parts").map(|p| p.list().clone()).unwrap_or_default() {
        let kind = p.get("kind").and_then(|x| x.as_str()).unwrap_or("");
        if kind == "candidate" || kind == "hoisted" {
            let ls: Vec<i64> = p.get("lines").map(|l| l.list().iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default();
            if let Some(i) = ls.iter().position(|&x| x == c) {
                return Some(p.get("first").and_then(|x| x.as_i64()).unwrap_or(0) + i as i64);
            }
        }
    }
    None
}

pub fn label(n: i64, m: Option<&J>) -> String {
    let m = match m {
        None => return n.to_string(),
        Some(m) => m,
    };
    let w = where_(n, m);
    if w.0 == "candidate" || w.0 == "hoisted" {
        return w.2.map(|x| x.to_string()).unwrap_or_else(|| "None".into());
    }
    if w.0 == "inline" {
        return format!("{}:{}", Path::new(&w.1.unwrap_or_default()).file_name().map(|s| s.to_string_lossy().into_owned())
                           .unwrap_or_default(), w.2.unwrap_or(0));
    }
    format!("tu:{}", n)
}

/// offsets(m): (first, delta) of the candidate part.
pub fn offsets(m: &J) -> Option<(i64, i64)> {
    for p in m.get("parts").map(|p| p.list().clone()).unwrap_or_default() {
        let ls = p.get("lines").map(|l| l.list().clone()).unwrap_or_default();
        if p.get("kind").and_then(|x| x.as_str()) == Some("candidate") && !ls.is_empty() {
            let f = p.get("first").and_then(|x| x.as_i64()).unwrap_or(0);
            return Some((f, f - ls[0].as_i64().unwrap_or(0)));
        }
    }
    None
}

/// take_argv: --unit / --f3pack / --unit-out (before any `--`) out of argv; compose; the unit's path where the
/// candidate was; the spec's flags after `--`; `--func SYMBOL`; C2TRACE_FUNC. The map, or None.
pub fn take_argv(a: &mut Vec<String>, quiet: bool) -> Option<J> {
    let mut end = a.iter().position(|x| x == "--").unwrap_or(a.len());
    let (mut spec_s, mut out) = (None::<String>, None::<String>);
    let mut k = 0;
    while k < end {
        let x = a[k].clone();
        let mut hit = None;
        for opt in ["--unit", "--f3pack", "--unit-out"] {
            if x == opt && k + 1 < end {
                hit = Some((opt, a[k + 1].clone()));
                a.drain(k..k + 2);
                end -= 2;
                break;
            }
            if let Some(v) = x.strip_prefix(&format!("{}=", opt)) {
                hit = Some((opt, v.to_string()));
                a.remove(k);
                end -= 1;
                break;
            }
        }
        match hit {
            None => k += 1,
            Some(("--unit-out", v)) => out = Some(v),
            Some((opt, v)) => {
                if spec_s.is_some() {
                    c2core::die("unitcompose: only one --unit / --f3pack");
                }
                spec_s = Some(if opt == "--f3pack" { format!("f3pack:{}", v) } else { v });
            }
        }
    }
    let spec_s = match spec_s {
        None => {
            if out.is_some() {
                c2core::die("unitcompose: --unit-out needs --unit or --f3pack");
            }
            return None;
        }
        Some(s) => s,
    };
    let spec = load_spec(&spec_s);
    let mut ci = None;
    for i in 0..end {
        let lo = a[i].to_lowercase();
        if !a[i].starts_with('-') && SRC_EXT.iter().any(|e| lo.ends_with(e)) && Path::new(&a[i]).is_file()
            && (i == 0 || a[i - 1] != "--with") {
            ci = Some(i);
            break;
        }
    }
    let cps: Vec<J> = spec.get("parts").map(|p| p.list().iter().filter(|x| x.has("candidate")).cloned().collect()).unwrap_or_default();
    let cand = match ci {
        Some(i) => a[i].clone(),
        None => match cps.first().and_then(|c| c.get("candidate")).and_then(|c| c.as_str()) {
            Some(c) => c.to_string(),
            None => c2core::die("unitcompose: no candidate: give the candidate source as the tool's SRC argument"),
        },
    };
    let ci = ci.unwrap_or_else(|| c2core::die(&format!("unitcompose: the spec names the candidate {}; give it as the tool's SRC \
                                                       argument too", cand)));
    let out = out.map(|o| abspath(&o)).unwrap_or_else(|| default_out(&spec, &cand, &a[..end]));
    let m = write(&spec, Some(&cand), &out);
    a[ci] = out.clone();
    let has_func = a[..end].iter().any(|x| x == "--func" || x.starts_with("--func="));
    let func = spec.get("func").and_then(|f| f.as_str()).filter(|s| !s.is_empty()).map(String::from);
    if let Some(f) = &func {
        if !has_func {
            a.insert(ci + 1, "--func".into());
            a.insert(ci + 2, f.clone());
            end += 2;
            if std::env::var_os("C2TRACE_FUNC").is_none() {
                std::env::set_var("C2TRACE_FUNC", f);
            }
        }
    }
    let flags = strs(&spec, "flags");
    if !flags.is_empty() {
        if end < a.len() {
            for (j, f) in flags.iter().enumerate() {
                a.insert(end + 1 + j, f.clone());
            }
        } else {
            a.push("--".into());
            a.extend(flags.iter().cloned());
        }
    }
    if !quiet {
        let o = offsets(&m);
        let nd = m.get("dropped").map(|d| d.list().len()).unwrap_or(0);
        eprintln!("unitcompose: {} -> {} (candidate line L is unit line L{:+}{}{}{})",
                  Path::new(&cand).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), out,
                  o.map(|x| x.1).unwrap_or(0), if nd > 0 { format!("; {} line(s) dropped", nd) } else { String::new() },
                  if flags.is_empty() { String::new() } else { format!("; flags {}", flags.join(" ")) },
                  func.map(|f| format!("; func {}", f)).unwrap_or_default());
    }
    Some(m)
}

pub fn extract(out: &str, variant: Option<&str>) -> String {
    let m = load_map(out).unwrap_or_else(|| c2core::die(&format!("{}: no line map ({})", out, map_path(out))));
    let parts = m.get("parts").map(|p| p.list().clone()).unwrap_or_default();
    let cp = parts.iter().find(|p| p.get("kind").and_then(|k| k.as_str()) == Some("candidate")).unwrap();
    let first = cp.get("first").and_then(|x| x.as_i64()).unwrap_or(1) as usize;
    let rd = |p: &str| std::fs::read(p).unwrap_or_default().iter().map(|&c| c as char).collect::<String>().replace("\r\n", "\n");
    let ls: Vec<String> = rd(variant.unwrap_or(out)).split('\n').map(String::from).collect();
    let pre: Vec<String> = rd(out).split('\n').take(first - 1).map(String::from).collect();
    if ls.len() < pre.len() || ls[..pre.len()] != pre[..] {
        c2core::die(&format!("{}: the lines before the candidate differ from {}", variant.unwrap_or("None"), out));
    }
    if parts.iter().any(|p| p.get("first").and_then(|x| x.as_i64()).unwrap_or(0) > first as i64) {
        c2core::die(&format!("{}: parts after the candidate: extract only handles a candidate at the end", out));
    }
    let mut v: Vec<String> = m.get("dropped").map(|d| d.list().iter().map(|x| x.list()[1].as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default();
    v.extend(ls[pre.len()..].iter().cloned());
    v.join("\n")
}

pub fn run(argv: Vec<String>) -> i32 {
    // sys.exit(__doc__): tools/unitcompose.py's docstring, taken from the file at build time
    let py = include_str!("../../../../unitcompose.py");
    let doc = py.split("\"\"\"").nth(1).unwrap_or("").replace("\r\n", "\n").replace("\\\\", "\\");
    if argv.is_empty() || !["compose", "line", "extract"].contains(&argv[0].as_str()) {
        c2core::die(&doc);
    }
    let mut rest: Vec<String> = argv[1..].to_vec();
    match argv[0].as_str() {
        "compose" => {
            let mut o = None;
            if let Some(k) = rest.iter().position(|x| x == "-o") {
                o = rest.get(k + 1).cloned();
                rest.drain(k..(k + 2).min(rest.len()));
            }
            if rest.is_empty() {
                c2core::die(&doc);
            }
            let spec = load_spec(&rest[0]);
            let cand = rest.get(1).map(String::as_str);
            match o {
                Some(o) => {
                    let m = write(&spec, cand, &o);
                    println!("{} (candidate line L = unit line L{:+})", abspath(&o), offsets(&m).map(|x| x.1).unwrap_or(0));
                }
                None => out_bytes(&compose(&spec, cand).0),
            }
        }
        "line" => {
            let m = load_map(&rest[0]).unwrap_or_else(|| c2core::die(&format!("{}: no line map", rest[0])));
            for n in &rest[1..] {
                let w = where_(n.parse().unwrap_or(0), &m);
                let txt = match (&w.1, w.2) {
                    (Some(f), Some(l)) if !f.is_empty() && l != 0 => format!("{} {} line {}", w.0, f, l),
                    _ => w.0.clone(),
                };
                println!("{}: {}", n, txt);
            }
        }
        _ => out_bytes(&extract(&rest[0], rest.get(1).map(String::as_str))),
    }
    0
}

/// Text whose chars are bytes (latin-1) to stdout as those bytes.
fn out_bytes(s: &str) {
    use std::io::Write;
    let _ = std::io::stdout().write_all(&s.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>());
}
