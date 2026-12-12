//! tools/incsnap.py: a snapshot of a unit's include closure, so a long run compiles every variant against the
//! headers as they were when it started (Snapshot::new, path, text, live, summary; new_dest).
//! `c2scope trace incsnap TU DEST [-- CL..]` prints the snapshot as JSON (tests/incsnap_rs_diff.py).

use regex::Regex;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf, MAIN_SEPARATOR as SEP};

fn root() -> String {
    c2core::c2build::root().to_string_lossy().into_owned()
}

/// os.path.normpath(os.path.abspath(p))
pub fn norm(p: &str) -> String {
    crate::ccache::abspath(p)
}

fn tooldirs() -> String {
    format!("{}{}", Path::new(&root()).join("work").join("toolchain").display(), SEP)
}

fn sysdirs() -> Vec<String> {
    vec![Path::new(&root()).join("src").join("include").to_string_lossy().into_owned()]
}

fn tool(p: &str) -> bool {
    let t = tooldirs();
    p.starts_with(&t) || format!("{}{}", p, SEP) == t
}

fn idir(a: &str) -> Option<String> {
    if (a.starts_with("/I") || a.starts_with("-I")) && a.len() > 2 {
        Some(norm(&a[2..]))
    } else {
        None
    }
}

fn isabs(p: &str) -> bool {
    let b = p.as_bytes();
    // ntpath.isabs: a root after an optional drive ("\x", "/x", "C:\x"), or a UNC path
    (!b.is_empty() && (b[0] == b'\\' || b[0] == b'/')) || (b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

fn dirname(p: &str) -> String {
    Path::new(p).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default()
}

fn join(a: &str, b: &str) -> String {
    Path::new(a).join(b).to_string_lossy().into_owned()
}

/// incsnap.closure: [absolute paths] of every file the unit can include outside the toolchain (the unit first).
pub fn closure(tu: &str, text: Option<String>, idirs: &[String]) -> Vec<String> {
    let inc = Regex::new(r#"(?m)^[ \t]*#[ \t]*(?:include|import)[ \t]*([<"])([^>"\r\n]+)[>"]"#).unwrap();
    let mut found = vec![];
    let mut seen = HashSet::new();
    let mut todo: Vec<(String, Vec<String>, Option<String>)> = vec![(norm(tu), vec![], text)];
    let mut dirs_all: Vec<String> = idirs.iter().filter(|d| !tool(d)).cloned().collect();
    dirs_all.extend(sysdirs());
    while let Some((f, chain, body)) = todo.pop() {
        if !seen.insert(f.clone()) {
            continue;
        }
        found.push(f.clone());
        let body = match body {
            Some(b) => b,
            None => match std::fs::read(&f) {
                Ok(b) => b.iter().map(|&c| c as char).collect(),
                Err(_) => continue,
            },
        };
        let mut here = chain.clone();
        here.push(dirname(&f));
        for c in inc.captures_iter(&body) {
            let (kind, name) = (&c[1], c[2].trim().replace('\\', "/"));
            let cands: Vec<String> = if isabs(&name) {
                vec![norm(&name)]
            } else {
                let mut ds: Vec<String> = if kind == "\"" { here.iter().rev().cloned().collect() } else { vec![] };
                ds.extend(dirs_all.iter().cloned());
                ds.iter().map(|d| norm(&join(d, &name))).collect()
            };
            for cnd in cands {
                if Path::new(&cnd).is_file() {
                    if !tool(&cnd) {
                        todo.push((cnd, here.clone(), None));
                    }
                    break;
                }
            }
        }
    }
    found
}

fn split_drive(p: &str) -> (String, String) {
    let b = p.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        (p[..2].to_string(), p[2..].to_string())
    } else {
        (String::new(), p.to_string())
    }
}

/// os.path.commonpath on Windows (case-insensitive compare, the first path's spelling); Err: different drives.
pub fn commonpath(ps: &[String]) -> Result<String, ()> {
    if ps.is_empty() {
        return Err(());
    }
    let parts: Vec<(String, Vec<String>)> = ps.iter().map(|p| {
        let (d, r) = split_drive(&p.replace('/', "\\"));
        (d, r.split('\\').filter(|x| !x.is_empty() && *x != ".").map(String::from).collect())
    }).collect();
    let d0 = parts[0].0.to_lowercase();
    if parts.iter().any(|(d, _)| d.to_lowercase() != d0) {
        return Err(());
    }
    let mut common = parts[0].1.clone();
    for (_, c) in &parts[1..] {
        let n = common.iter().zip(c.iter()).take_while(|(a, b)| a.to_lowercase() == b.to_lowercase()).count();
        common.truncate(n);
    }
    Ok(format!("{}\\{}", parts[0].0, common.join("\\")))
}

pub struct Snapshot {
    pub root: Option<String>,
    pub dest: String,
    pub map: BTreeMap<String, String>,
    pub map_order: Vec<String>,
    pub cl: Vec<String>,
    pub files: Vec<String>,
}

impl Snapshot {
    pub fn new(tu: &str, cl: &[String], dest: &str, text: Option<String>) -> Snapshot {
        let tu = norm(tu);
        let text = text.unwrap_or_else(|| std::fs::read(&tu).map(|b| b.iter().map(|&c| c as char).collect()).unwrap_or_default());
        let idirs: Vec<String> = cl.iter().filter_map(|a| idir(a)).collect();
        let fis: Vec<String> = cl.iter().filter(|a| a.starts_with("/FI") && a.len() > 3).map(|a| a[3..].to_string()).collect();
        let mut files = closure(&tu, Some(text), &idirs);
        for fi in &fis {
            let p = if isabs(fi) {
                Some(fi.clone())
            } else {
                idirs.iter().chain(sysdirs().iter()).map(|d| join(d, fi)).find(|q| Path::new(q).is_file())
            };
            if let Some(p) = p.filter(|p| Path::new(p).is_file() && !tool(p)) {
                for x in closure(&p, None, &idirs) {
                    if !files.contains(&x) {
                        files.push(x);
                    }
                }
            }
        }
        files.retain(|f| *f != tu);
        let used_sys: Vec<String> = sysdirs().into_iter().filter(|d| files.iter().any(|f| f.starts_with(&format!("{}{}", d, SEP)))).collect();
        let mut keep: Vec<String> = idirs.iter().filter(|d| !tool(d)).cloned().collect();
        keep.extend(used_sys.iter().cloned());
        let root = if !files.is_empty() || !keep.is_empty() {
            let mut all = vec![dirname(&tu)];
            all.extend(files.iter().map(|f| dirname(f)));
            all.extend(keep.iter().cloned());
            commonpath(&all).ok()
        } else {
            Some(dirname(&tu))
        };
        let mut s = Snapshot { root, dest: crate::ccache::abspath(dest), map: BTreeMap::new(), map_order: vec![], cl: vec![], files: vec![] };
        for f in &files {
            let to = s.path(f);
            if let Some(p) = Path::new(&to).parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if std::fs::copy(f, &to).is_ok() {
                if let Ok(m) = std::fs::metadata(f).and_then(|m| m.modified()) {
                    let _ = std::fs::OpenOptions::new().write(true).open(&to).and_then(|h| h.set_modified(m));
                }
            }
            s.map.insert(f.clone(), to);
            s.map_order.push(f.clone());
        }
        for d in &keep {
            let _ = std::fs::create_dir_all(s.path(d));
        }
        let mut out = vec![];
        for a in cl {
            let d = idir(a);
            if let Some(d) = d.filter(|d| !tool(d)) {
                out.push(format!("{}{}", &a[..2], s.path(&d)));
            } else if a.starts_with("/FI") && a.len() > 3 && isabs(&a[3..]) && s.map.contains_key(&norm(&a[3..])) {
                out.push(format!("/FI{}", s.map[&norm(&a[3..])]));
            } else {
                out.push(a.clone());
            }
        }
        for d in &used_sys {
            if !idirs.contains(d) {
                out.push(format!("/I{}", s.path(d)));
            }
        }
        s.cl = out;
        s.files = files;
        s
    }

    /// The snapshot's copy of a live path under the snapshot's root (the path itself outside it).
    pub fn path(&self, p: &str) -> String {
        let p = norm(p);
        match &self.root {
            None => {
                let (drive, rest) = split_drive(&p);
                let d = drive.trim_matches([':', '\\', '/']).replace('\\', "_");
                join(&join(&self.dest, if d.is_empty() { "_" } else { &d }), rest.trim_start_matches(['\\', '/']))
            }
            Some(root) => match commonpath(&[p.clone(), root.clone()]) {
                Ok(c) if c == *root => {
                    let rel = relpath(&p, root);
                    join(&self.dest, &rel)
                }
                _ => p,
            },
        }
    }

    fn sub(&self, t: &str, map: &BTreeMap<String, String>) -> String {
        let rx = Regex::new(r#"(?m)^([ \t]*#[ \t]*(?:include|import)[ \t]*")(/[^"\r\n]+|[A-Za-z]:[\\/][^"\r\n]+)(")"#).unwrap();
        rx.replace_all(t, |c: &regex::Captures| {
            match map.get(&normpath(&c[2])) {
                Some(to) => format!("{}{}{}", &c[1], to, &c[3]),
                None => c[0].to_string(),
            }
        }).into_owned()
    }

    /// A unit's text with each `#include "/abs/path"` of a snapshotted file pointed at its copy.
    pub fn text(&self, t: &str) -> String {
        self.sub(t, &self.map)
    }

    /// The inverse of text().
    pub fn live(&self, t: &str) -> String {
        let back: BTreeMap<String, String> = self.map.iter().map(|(k, v)| (normpath(v), k.clone())).collect();
        self.sub(t, &back)
    }

    pub fn summary(&self) -> String {
        format!("{} headers snapshotted under {}", self.files.len(), self.dest)
    }
}

/// os.path.normpath (no abspath)
pub fn normpath(p: &str) -> String {
    let p = p.replace('/', "\\");
    let (drive, rest) = split_drive(&p);
    let absolute = rest.starts_with('\\');
    let mut out: Vec<&str> = vec![];
    for c in rest.split('\\') {
        match c {
            "" | "." => {}
            ".." => {
                if out.last().map(|x| *x != "..").unwrap_or(false) {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            x => out.push(x),
        }
    }
    let s = format!("{}{}{}", drive, if absolute { "\\" } else { "" }, out.join("\\"));
    if s.is_empty() { ".".into() } else { s }
}

/// os.path.relpath(p, start) for two absolute paths on one drive.
pub fn relpath(p: &str, start: &str) -> String {
    let a: Vec<&str> = p.split('\\').filter(|x| !x.is_empty()).collect();
    let b: Vec<&str> = start.split('\\').filter(|x| !x.is_empty()).collect();
    let n = a.iter().zip(b.iter()).take_while(|(x, y)| x.to_lowercase() == y.to_lowercase()).count();
    let mut out: Vec<&str> = vec![".."; b.len() - n];
    out.extend(&a[n..]);
    if out.is_empty() { ".".into() } else { out.join("\\") }
}

/// incsnap.new_dest(prefix): a fresh folder under INCSNAP_DIR / work/incsnap; snapshots older than two days removed.
pub fn new_dest(prefix: &str) -> String {
    let d = std::env::var("INCSNAP_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from)
        .unwrap_or_else(|| Path::new(&root()).join("work").join("incsnap"));
    let _ = std::fs::create_dir_all(&d);
    if let Ok(rd) = std::fs::read_dir(&d) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata().and_then(|m| m.modified()) {
                if m.elapsed().map(|x| x.as_secs() > 2 * 86400).unwrap_or(false) {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    }
    crate::mkdtemp(&d, prefix)
}

/// `c2scope trace incsnap TU DEST [-- CL..]`
pub fn cmd(argv: &[String]) -> i32 {
    let k = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    if k < 2 {
        eprintln!("usage: c2scope trace incsnap TU DEST [-- CL..]");
        return 2;
    }
    let cl: Vec<String> = argv.get(k + 1..).map(|x| x.to_vec()).unwrap_or_default();
    let s = Snapshot::new(&argv[0], &cl, &argv[1], None);
    use crate::pyjson::{dumps, J};
    let mut o = J::obj();
    o.set("root", s.root.clone().map(J::Str).unwrap_or(J::Null));
    o.set("dest", J::Str(s.dest.clone()));
    o.set("cl", J::List(s.cl.iter().cloned().map(J::Str).collect()));
    o.set("files", J::List(s.files.iter().cloned().map(J::Str).collect()));
    let mut m = J::obj();
    for f in &s.map_order {
        m.set(f, J::Str(s.map[f].clone()));
    }
    o.set("map", m);
    println!("{}", dumps(&o, Some(1)));
    0
}
