//! tools/c2build.py's library part: toolchain paths, the build table's function index (index_rows, by_symbol,
//! lookup), hook lists (`hooks`, with the Unported note), the shortest `--c2` spelling, and the names check
//! (`tool_names`, `check_names`, `names_report`). The command line (setup / names / plain) is in crates/trace (setup
//! installs the tracer, which lives there).

use crate::{die, repo_root, Build, ALIASES, DEFAULT_BUILD};
use regex::Regex;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// c2build.WINDOWS
pub const WINDOWS: bool = cfg!(windows);

/// One function row (image.Image / c2build.index_rows): va, size, symbol, flags, the PDB name, other CSV columns.
#[derive(Clone, Debug, Default)]
pub struct Row {
    pub va: u64,
    pub size: u64,
    pub symbol: String,
    pub flags: String,
    pub pdb: Option<String>,
    pub extra: Vec<(String, String)>,
}

impl Row {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.extra.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str())
    }
}

/// c2build.tcpath: `base/parts..`, each part looked up case-insensitively when the exact spelling is missing.
pub fn tcpath(base: &Path, parts: &[&str]) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in parts {
        for q in part.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
            let mut n = p.join(q);
            if !n.exists() && p.is_dir() {
                let low = q.to_lowercase();
                let mut hit: Vec<String> = std::fs::read_dir(&p).map(|rd| rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|x| x.to_lowercase() == low).collect())
                    .unwrap_or_default();
                hit.sort();
                if let Some(h) = hit.first() {
                    n = p.join(h);
                }
            }
            p = n;
        }
    }
    p
}

pub fn root() -> PathBuf {
    repo_root().unwrap_or_else(|| die("c2scope: cannot find the repository (tools/c2builds); set C2_ROOT"))
}

/// c2build.toolchain(trace, build): work/toolchain/c2-<build>[-trace]. `C2TRACE_TC` (Rust only) names the traced
/// copy instead (a test toolchain, e.g. the -trace-rs copy with the Rust c2trace.dll).
pub fn toolchain(name: &str, trace: bool) -> PathBuf {
    if trace {
        if let Some(t) = std::env::var_os("C2TRACE_TC").filter(|v| !v.is_empty()) {
            return PathBuf::from(t);
        }
    }
    root().join("work").join("toolchain").join(format!("c2-{}{}", name, if trace { "-trace" } else { "" }))
}

pub fn orig_c2(name: &str) -> PathBuf {
    tcpath(&toolchain(name, false), &["VC", "Bin", "c2.dll"])
}

/// c2build.cli_name: the shortest numeric `--c2` spelling of the build.
pub fn cli_name(name: &str) -> String {
    let rx = Regex::new(r"^\d+\.[\d.]+$").unwrap();
    let mut al: Vec<&str> = ALIASES.iter().filter(|(k, v)| *v == name && rx.is_match(k)).map(|(k, _)| *k).collect();
    al.sort_by(|a, b| (a.len(), *a).cmp(&(b.len(), *b)));
    al.first().map(|s| s.to_string()).unwrap_or_else(|| name.to_string())
}

/// The build table's `key` object in the file's own key order (serde_json's Map is sorted).
pub fn ordered(build: &str, key: &str) -> Vec<(String, Value)> {
    struct Top<'a>(&'a str);
    impl<'de, 'a> Visitor<'de> for Top<'a> {
        type Value = Vec<(String, Value)>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(k) = a.next_key::<String>()? {
                if k == self.0 {
                    out = a.next_value::<Inner>()?.0;
                } else {
                    a.next_value::<IgnoredAny>()?;
                }
            }
            Ok(out)
        }
    }
    struct Inner(Vec<(String, Value)>);
    impl<'de> serde::Deserialize<'de> for Inner {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Inner;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("an object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Inner, A::Error> {
                    let mut v = Vec::new();
                    while let Some((k, x)) = a.next_entry::<String, Value>()? {
                        v.push((k, x));
                    }
                    Ok(Inner(v))
                }
            }
            d.deserialize_map(V)
        }
    }
    let p = root().join("tools").join("c2builds").join(format!("{}.json", build));
    let text = std::fs::read(&p).unwrap_or_else(|e| die(&format!("{}: {}", p.display(), e)));
    let mut de = serde_json::Deserializer::from_slice(&text);
    de.deserialize_map(Top(key)).unwrap_or_else(|e| die(&format!("{}: {}", p.display(), e)))
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).unwrap_or(0)
}

/// c2build.index_path
pub fn index_path(name: &str) -> PathBuf {
    root().join("work").join("index").join(name).join("c2.dll.csv")
}

/// Read a CSV with a header row (Python csv.DictReader for the simple files the tools write: quoted fields allowed).
pub fn read_csv(path: &Path) -> Vec<Vec<(String, String)>> {
    let text = match std::fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => return vec![],
    };
    let mut rows = csv_rows(&text).into_iter();
    let hdr = match rows.next() {
        Some(h) => h,
        None => return vec![],
    };
    rows.filter(|r| !r.is_empty()).map(|r| hdr.iter().cloned().zip(r.into_iter().chain(std::iter::repeat(String::new())))
        .collect()).collect()
}

/// csv.reader's dialect "excel": `,` separated, `"` quoting with `""` escapes, \r\n or \n line ends.
pub fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let (mut row, mut cur, mut q, mut any) = (Vec::new(), String::new(), false, false);
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        any = true;
        if q {
            if c == '"' {
                if it.peek() == Some(&'"') {
                    it.next();
                    cur.push('"');
                } else {
                    q = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            q = true;
        } else if c == ',' {
            row.push(std::mem::take(&mut cur));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && it.peek() == Some(&'\n') {
                it.next();
            }
            row.push(std::mem::take(&mut cur));
            out.push(std::mem::take(&mut row));
            any = false;
        } else {
            cur.push(c);
        }
    }
    if any {
        row.push(cur);
        out.push(row);
    }
    out.into_iter().map(|r| if r.len() == 1 && r[0].is_empty() { vec![] } else { r }).collect()
}

/// c2build.index_rows(build, full): the table's functions and probes, then (full) the optional full index.
pub fn index_rows(b: &Build, full: bool) -> Vec<Row> {
    let base = hex(b.get("image_base").and_then(|v| v.as_str()).unwrap_or("0"));
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for (sym, v) in ordered(&b.name, "functions") {
        let a = v.as_array().cloned().unwrap_or_default();
        let s = |i: usize| a.get(i).map(|x| match x {
            Value::String(s) => s.clone(),
            x => x.to_string(),
        }).unwrap_or_default();
        let mut r = Row { va: base + hex(&s(0)), size: s(1).parse().unwrap_or(0), symbol: sym.clone(), flags: "function".into(),
                          ..Default::default() };
        if a.len() > 3 && s(3).starts_with('?') && s(3) != sym {
            r.pdb = Some(s(3));
        }
        seen.insert(r.va);
        rows.push(r);
    }
    for (va, label) in ordered(&b.name, "probes") {
        let r = Row { va: hex(&va), size: 16, symbol: label.as_str().unwrap_or("").to_string(), flags: "probe".into(),
                      ..Default::default() };
        seen.insert(r.va);
        rows.push(r);
    }
    let idx = index_path(&b.name);
    if full && idx.exists() {
        for r in read_csv(&idx) {
            let row = csv_row(r);
            if !seen.contains(&row.va) {
                rows.push(row);
            }
        }
    }
    rows
}

/// A full-index CSV row as image.Image reads it (va hex, size int, other columns kept).
pub fn csv_row(r: Vec<(String, String)>) -> Row {
    let mut row = Row::default();
    for (k, v) in r {
        match k.as_str() {
            "va" => row.va = hex(&v),
            "size" => row.size = v.trim().parse().unwrap_or(0),
            "symbol" => row.symbol = v,
            "flags" => row.flags = v,
            _ => row.extra.push((k, v)),
        }
    }
    row
}

/// c2build.by_symbol: {symbol: row index} (first wins), each row's PDB name as a second key.
pub fn by_symbol(rows: &[Row]) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        out.entry(r.symbol.clone()).or_insert(i);
    }
    for (i, r) in rows.iter().enumerate() {
        if let Some(p) = &r.pdb {
            out.entry(p.clone()).or_insert(i);
        }
    }
    out
}

/// c2build.lookup: the exact symbol, or (a build with C++ names) the 14.00 spelling when one function has that base.
pub fn lookup(by_sym: &HashMap<String, usize>, rows: &[Row], key: &str) -> Option<usize> {
    if let Some(&i) = by_sym.get(key) {
        return Some(i);
    }
    if (key.starts_with('@') || key.starts_with('_')) && by_sym.keys().any(|k| k.starts_with('?')) {
        let base = key[1..].split('@').next().unwrap_or("");
        let pre = format!("?{}@@Y", base);
        let mut hit: BTreeMap<u64, usize> = BTreeMap::new();
        // Python: {v["va"]: v for k, v in by_sym.items() ...}; one VA -> that row (the last one by dict order)
        let mut keys: Vec<(&String, &usize)> = by_sym.iter().filter(|(k, _)| k.starts_with(&pre)).collect();
        keys.sort_by_key(|(_, &i)| i);
        for (_, &i) in keys {
            hit.insert(rows[i].va, i);
        }
        if hit.len() == 1 {
            return hit.values().next().copied();
        }
    }
    None
}

/// A hook list or spec of the build (c2build.hooks): `Ok(list)`, or Err for a string spec / missing key handled by
/// the caller. `Unported` (a partial build lacking the key): an empty list and a note once per key on stderr.
pub enum Hooks {
    List(Vec<String>),
    Spec(String),
    Unported,
}

pub fn hooks(b: &Build, key: &str, default_list: bool) -> Option<Hooks> {
    let t = b.table.as_ref()?;
    let h = t.get("hooks").and_then(|h| h.get(key));
    match h {
        Some(Value::String(s)) => Some(Hooks::Spec(s.clone())),
        Some(Value::Array(a)) => Some(Hooks::List(a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())),
        Some(_) => Some(Hooks::List(vec![])),
        None => {
            if t.get("partial").and_then(|v| v.as_bool()).unwrap_or(false) && default_list {
                use std::sync::Mutex;
                static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
                let mut s = SAID.lock().unwrap();
                if !s.iter().any(|x| x == key) {
                    s.push(key.to_string());
                    eprintln!("c2 {}: '{}' events are not ported to this build (docs/c2/port-1700.md); tools that read \
                               them have no data", b.name, key);
                }
                return Some(Hooks::Unported);
            }
            die(&format!("c2 {}: no '{}' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name, key))
        }
    }
}

/// hooks() as a list with the 14.00 default.
pub fn hook_list(b: &Build, key: &str, default: &[&str]) -> Vec<String> {
    match hooks(b, key, true) {
        None => default.iter().map(|s| s.to_string()).collect(),
        Some(Hooks::List(l)) => l,
        Some(Hooks::Spec(s)) => vec![s],
        Some(Hooks::Unported) => vec![],
    }
}

/// hooks() as a spec string with the 14.00 default.
pub fn hook_spec(b: &Build, key: &str, default: &str) -> String {
    match hooks(b, key, false) {
        None => default.to_string(),
        Some(Hooks::Spec(s)) => s,
        Some(Hooks::List(l)) => l.join(","),
        Some(Hooks::Unported) => String::new(),
    }
}

// ---------------------------------------------------------------- the names the shipped tools hook

/// c2build.base_name
pub fn base_name(sym: &str) -> String {
    if sym.starts_with(['@', '?', '_']) {
        sym[1..].split('@').next().unwrap_or("").to_string()
    } else {
        sym.split('@').next().unwrap_or("").to_string()
    }
}

/// NAME_RE's matches (`(?<![\w?@$])(@[A-Za-z_]\w*@\d+|\?[A-Za-z_]\w*@@YI[A-Za-z0-9_@$?]*)`), the lookbehind by hand.
pub fn name_re_matches(text: &str) -> Vec<String> {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"(@[A-Za-z_]\w*@\d+|\?[A-Za-z_]\w*@@YI[A-Za-z0-9_@$?]*)").unwrap());
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos <= text.len() {
        let m = match rx.find_at(text, pos) {
            Some(m) => m,
            None => break,
        };
        let s = m.start();
        let prev = text[..s].chars().next_back();
        let blocked = prev.map(|c| c.is_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$').unwrap_or(false);
        if blocked {
            pos = s + text[s..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        out.push(m.as_str().to_string());
        pos = m.end().max(s + 1);
        let _ = b;
    }
    out
}

/// BARE_LISTS: lists of bare base names the tools look up.
pub const BARE_LISTS: &[(&str, &[&str])] = &[("icount.py", &["PIPE", "FINE"]), ("c2force.py", &["FLOW_ENTRY"]),
                                            ("c2x87.py", &["FUNCS"]), ("realize.py", &["KEEP_PASSES"])];
pub const PREFIXES: &[&str] = &["dop2_"];

/// c2build._bare_names without Python's ast: the string constants of module-level `NAME = [..] | (..) | {..} |
/// "..".split()` assignments (dict: the values).
pub fn bare_names(path: &Path, names: &[&str]) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let ident = Regex::new(r"^[A-Za-z_]\w*$").unwrap();
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, ln) in lines.iter().enumerate() {
        for n in names {
            let pre = format!("{} = ", n);
            if !ln.starts_with(&pre) {
                continue;
            }
            // the expression: from here to its balanced end
            let mut expr = String::new();
            let mut depth = 0i32;
            let mut q: Option<char> = None;
            'outer: for l in &lines[i..] {
                let s = if expr.is_empty() { &l[pre.len()..] } else { l };
                for c in s.chars() {
                    expr.push(c);
                    match q {
                        Some(qc) => if c == qc { q = None },
                        None => match c {
                            '"' | '\'' => q = Some(c),
                            '#' => { expr.pop(); break; }
                            '(' | '[' | '{' => depth += 1,
                            ')' | ']' | '}' => depth -= 1,
                            _ => {}
                        },
                    }
                }
                expr.push('\n');
                if depth <= 0 {
                    break 'outer;
                }
            }
            let e = expr.trim();
            let strs = |s: &str| -> Vec<String> {
                Regex::new(r#""([^"\\]*)"|'([^'\\]*)'"#).unwrap().captures_iter(s)
                    .map(|c| c.get(1).or(c.get(2)).unwrap().as_str().to_string()).collect()
            };
            if e.starts_with('"') || e.starts_with('\'') {
                if e.contains(".split()") {
                    for s in strs(e.split(".split()").next().unwrap()) {
                        out.extend(s.split_whitespace().map(String::from));
                    }
                }
            } else if e.starts_with('{') {
                let vals = Regex::new(r#":\s*("([^"\\]*)"|'([^'\\]*)')"#).unwrap();
                for c in vals.captures_iter(e) {
                    out.push(c.get(2).or(c.get(3)).unwrap().as_str().to_string());
                }
            } else if e.starts_with('[') || e.starts_with('(') {
                out.extend(strs(e));
            }
        }
    }
    out.into_iter().filter(|x| ident.is_match(x)).collect()
}

fn walk(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let mut ents: Vec<_> = match std::fs::read_dir(dir) {
        Ok(r) => r.flatten().collect(),
        Err(_) => return,
    };
    ents.sort_by_key(|e| e.file_name());
    for e in ents {
        let p = e.path();
        let n = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !["remote", "c2rs", "__pycache__", "data"].contains(&n.as_str()) {
                walk(&p, ext, out);
            }
        } else if n.ends_with(ext) {
            out.push(p);
        }
    }
}

/// c2build.tool_names: {name: [files]}.
pub fn tool_names(b: &Build) -> BTreeMap<String, Vec<String>> {
    let root = root();
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut files = Vec::new();
    for (sub, ext) in [("tools", ".py"), ("tests", ".py"), ("docs/c2", ".md")] {
        walk(&root.join(sub), ext, &mut files);
    }
    for d in [root.clone(), root.join("release")] {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().ends_with(".md") {
                    files.push(e.path());
                }
            }
        }
    }
    for p in &files {
        let rel = p.strip_prefix(&root).unwrap_or(p).to_string_lossy().replace('\\', "/");
        let text = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
        for m in name_re_matches(&text) {
            out.entry(m).or_default().insert(rel.clone());
        }
    }
    for (f, names) in BARE_LISTS {
        let p = root.join("tools").join(f);
        if p.is_file() {
            for n in bare_names(&p, names) {
                out.entry(n).or_default().insert(format!("tools/{}", f));
            }
        }
    }
    if let Some(h) = b.get("hooks") {
        // json.dumps(t["hooks"]): the names in it are what matters, not the text
        for m in name_re_matches(&h.to_string()) {
            out.entry(m).or_default().insert("table hooks".into());
        }
    }
    out.into_iter().map(|(k, v)| (k, v.into_iter().collect())).collect()
}

/// c2build.resolves
pub fn resolves(by_sym: &HashMap<String, usize>, rows: &[Row], key: &str) -> bool {
    if key.starts_with(['@', '?', '_']) {
        return lookup(by_sym, rows, key).is_some();
    }
    let pat = Regex::new(&format!(r"^[@_?]{}@", regex::escape(key))).unwrap();
    by_sym.iter().filter(|(k, _)| pat.is_match(k)).map(|(_, &i)| rows[i].va).collect::<BTreeSet<_>>().len() == 1
}

/// c2build.check_names: (missing {base: [names]}, absent_stale).
pub fn check_names(b: &Build, full: bool) -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let root = root();
    let names = tool_names(b);
    let rows = index_rows(b, false);
    let tab = by_symbol(&rows);
    let have: BTreeSet<String> = tab.iter().filter(|(_, &i)| rows[i].flags == "function").map(|(k, _)| base_name(k)).collect();
    let mut known = BTreeSet::new();
    let i14 = root.join("work").join("index").join("c2.dll.csv");
    if i14.is_file() {
        for r in read_csv(&i14) {
            if let Some((_, s)) = r.iter().find(|(k, _)| k == "symbol") {
                if s.starts_with(['@', '?', '_']) {
                    known.insert(base_name(s));
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(root.join("tools").join("c2builds")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = n.strip_suffix(".json") {
                for (k, v) in ordered(stem, "functions") {
                    known.insert(base_name(&k));
                    if let Some(p) = v.as_array().and_then(|a| a.get(3)).and_then(|x| x.as_str()) {
                        if p.starts_with('?') {
                            known.insert(base_name(p));
                        }
                    }
                }
            }
        }
    }
    let absent: BTreeSet<String> = b.get("absent_functions").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let (irows, idx) = if full && index_path(&b.name).exists() {
        let r = index_rows(b, true);
        let s = by_symbol(&r);
        (r, Some(s))
    } else {
        (vec![], None)
    };
    let mut missing: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut stale = Vec::new();
    for k in names.keys() {
        let bn = base_name(k);
        if resolves(&tab, &rows, k) {
            continue;
        }
        if let Some(ix) = &idx {
            if resolves(ix, &irows, k) {
                if absent.contains(&bn) {
                    stale.push(k.clone());
                } else if k.starts_with(['@', '?', '_']) || !have.contains(&bn) {
                    missing.entry(bn).or_default().push(k.clone());
                }
                continue;
            }
        }
        if known.contains(&bn) && !have.contains(&bn) && !absent.contains(&bn) {
            missing.entry(bn).or_default().push(k.clone());
        }
    }
    if let Some(ix) = &idx {
        for (k, &i) in ix {
            let r = &irows[i];
            if r.flags == "function" && k.starts_with(['@', '?']) && PREFIXES.iter().any(|p| base_name(k).starts_with(p))
                && !have.contains(&base_name(k)) {
                missing.entry(base_name(k)).or_default().push(k.clone());
            }
        }
    }
    stale.extend(absent.intersection(&have).cloned());
    let stale: Vec<String> = stale.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    (missing, stale)
}

/// c2build.names_report
pub fn names_report(b: &Build, full: bool) -> Vec<String> {
    let (missing, stale) = check_names(b, full);
    let mut out = vec![];
    if !missing.is_empty() {
        out.push(format!("c2 {}: the build table tools/c2builds/{}.json lacks {} function(s) the tools hook: {}", b.name,
                         b.name, missing.len(), missing.keys().cloned().collect::<Vec<_>>().join(", ")));
    }
    if !stale.is_empty() {
        out.push(format!("c2 {}: listed in absent_functions but in the table or the index: {}", b.name, stale.join(", ")));
    }
    out
}

pub fn is_default(b: &Build) -> bool {
    b.name == DEFAULT_BUILD
}
