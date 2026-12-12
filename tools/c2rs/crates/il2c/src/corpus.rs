//! tools/corpus.py: benchmark corpora (JSONL: a header line, one line per function) built from the sister
//! decompilation checkouts, and their reports.
//!
//!   c2scope corpus spore [--out FILE] | mb [--out FILE] [--root DIR] | fnv|f3 --image EXE [--out FILE]
//!   c2scope corpus stats FILE | export FILE [--status S,S] [--out F] | maskcheck FILE [--n N] [-v]
//!
//! Image / Corpus / pack / unpack live in w8.rs (agent J); Image.mask is here. The resolver scripts
//! (spore_resolve.py, mb_resolve.py) stay Python scripts, run as corpus.py runs them.
//! Test seams (parity tests only): C2SCOPE_CORPUS_PROJ replaces PROJ (the sister checkouts' folder),
//! C2SCOPE_CORPUS_HERE replaces HERE (where the resolver scripts are); OUTDIR follows w8::root() (C2SCOPE_W8_ROOT).
//! Kept Python bugs: `--out NAME` without a folder fails in os.makedirs(''); build_mb never sets a row's c2 (a
//! `/vc71` row keeps the header's 13.10.3052); spore's manifests are read with the locale's codec without
//! errors="replace" (an undefined cp1252 byte is replaced here, a UnicodeDecodeError there).

use crate::unit::{jget, jstr, unpack};
use crate::w8::{self, pack, CImage, Corpus};
use crate::{py_repr, re};
use lift2il::py::{catch, raise};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use trace::pyjson::{dumps, dumps_compact, J};

// ------------------------------------------------------------------------------------------------------ paths

fn here() -> String {
    std::env::var("C2SCOPE_CORPUS_HERE").unwrap_or_else(|_| w8::s(&c2core::repo_root().unwrap_or_default().join("tools")))
}

/// PROJ: the folder beside the main checkout (a worktree's ROOT is <main>/.claude/worktrees/<name>).
fn proj() -> String {
    if let Ok(p) = std::env::var("C2SCOPE_CORPUS_PROJ") {
        return p;
    }
    let root = w8::s(&w8::root());
    let main = root.split("\\.claude\\worktrees\\").next().unwrap_or("").to_string();
    dirname(&main)
}

fn outdir() -> String {
    w8::s(&w8::corpus_outdir())
}

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

/// ntpath.splitdrive (drive letters only)
fn drive(p: &str) -> &str {
    let b = p.as_bytes();
    if b.len() >= 2 && b[1] == b':' { &p[..2] } else { "" }
}

/// ntpath.join(a, b)
pub fn pjoin(a: &str, b: &str) -> String {
    if !drive(b).is_empty() {
        return b.to_string();
    }
    if b.starts_with(is_sep) {
        return format!("{}{}", drive(a), b);
    }
    if a.is_empty() || a.ends_with(is_sep) || a.len() == 2 && !drive(a).is_empty() {
        return format!("{}{}", a, b);
    }
    format!("{}\\{}", a, b)
}

fn pjoins(a: &str, parts: &[&str]) -> String {
    parts.iter().fold(a.to_string(), |acc, p| pjoin(&acc, p))
}

/// ntpath.dirname
pub fn dirname(p: &str) -> String {
    let d = drive(p);
    let rest = &p[d.len()..];
    let i = rest.rfind(is_sep).map(|i| i + 1).unwrap_or(0);
    let head = &rest[..i];
    let trimmed = head.trim_end_matches(is_sep);
    format!("{}{}", d, if trimmed.is_empty() { head } else { trimmed })
}

/// ntpath.normpath
pub fn normpath(p: &str) -> String {
    let p = p.replace('/', "\\");
    let d = drive(&p).to_string();
    let rest = &p[d.len()..];
    let root = if rest.starts_with('\\') { "\\" } else { "" };
    let mut comps: Vec<&str> = vec![];
    for c in rest.split('\\') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c == ".." {
            if comps.last().is_some_and(|x| *x != "..") {
                comps.pop();
                continue;
            }
            if !root.is_empty() {
                continue;
            }
        }
        comps.push(c);
    }
    let out = format!("{}{}{}", d, root, comps.join("\\"));
    if out.is_empty() { ".".into() } else { out }
}

/// os.path.abspath
pub fn abspath(p: &str) -> String {
    let isabs = p.starts_with(is_sep) || p.get(1..3).is_some_and(|x| x == ":\\" || x == ":/");
    if isabs {
        if drive(p).is_empty() {
            let cwd = std::env::current_dir().map(|c| w8::s(&c)).unwrap_or_default();
            return normpath(&format!("{}{}", drive(&cwd), p));
        }
        return normpath(p);
    }
    let cwd = std::env::current_dir().map(|c| w8::s(&c)).unwrap_or_default();
    normpath(&pjoin(&cwd, p))
}

fn isabs(p: &str) -> bool {
    p.starts_with(is_sep) || p.get(1..3).is_some_and(|x| x == ":\\" || x == ":/")
}

fn isdir(p: &str) -> bool {
    Path::new(p).is_dir()
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

// ------------------------------------------------------------------------------------------------------ glob

/// os.scandir names (FindFirstFile order, as Python's); dirs only when `dironly`.
fn listdir(d: &str, dironly: bool) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(if d.is_empty() { "." } else { d }) else { return vec![] };
    rd.flatten().filter(|e| !dironly || e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()
}

/// glob._rlistdir (dirs only, hidden names and their subtrees skipped), pre-order.
fn rlistdir(d: &str, out: &mut Vec<String>, rel: &str) {
    for x in listdir(d, true) {
        if x.starts_with('.') {
            continue;
        }
        let r = if rel.is_empty() { x.clone() } else { pjoin(rel, &x) };
        out.push(r.clone());
        rlistdir(&pjoin(d, &x), out, &r);
    }
}

/// fnmatch of `*SUFFIX` / `PREFIX*` / literal patterns (os.path.normcase: case-insensitive on Windows).
fn fnmatch(name: &str, pat: &str) -> bool {
    let (n, p) = (name.to_lowercase(), pat.to_lowercase());
    match p.split_once('*') {
        Some((a, b)) => n.len() >= a.len() + b.len() && n.starts_with(a) && n.ends_with(b),
        None => n == p,
    }
}

/// glob.glob(DIR/**/BASE, recursive=True) or glob.glob(DIR/BASE) (`rec` false); BASE a literal or one-`*` pattern.
fn glob(dir: &str, rec: bool, base: &str) -> Vec<String> {
    let mut dirs = vec![];
    if rec {
        dirs.push(pjoin(dir, ""));
        let mut sub = vec![];
        rlistdir(dir, &mut sub, "");
        dirs.extend(sub.into_iter().map(|r| pjoin(dir, &r)));
    } else {
        dirs.push(dir.to_string());
    }
    let mut out = vec![];
    for d in dirs {
        if base.contains('*') {
            for n in listdir(&d, false) {
                if !n.starts_with('.') && fnmatch(&n, base) {
                    out.push(pjoin(&d, &n));
                }
            }
        } else {
            let p = pjoin(&d, base);
            if std::fs::symlink_metadata(&p).is_ok() {
                out.push(p);
            }
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------------ text

/// open(p) lines (the locale's cp1252, universal newlines); FileNotFoundError as open's.
fn lines(p: &str) -> Vec<String> {
    let t = crate::read_text(p).unwrap_or_else(|_| crate::no_file(p));
    let t = t.replace("\r\n", "\n").replace('\r', "\n");
    let mut v: Vec<String> = t.split_inclusive('\n').map(String::from).collect();
    if v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}

/// line.split("#", 1)[0].split()
fn words(l: &str) -> Vec<String> {
    crate::py_split(l.split('#').next().unwrap_or(""), None)
}

fn load_json(p: &str) -> J {
    crate::json_loads(&crate::read_text(p).unwrap_or_else(|_| crate::no_file(p)))
}

/// int(s, 16)
fn int16(s: &str) -> i64 {
    crate::unit::int16(s)
}

fn hex8(v: i64) -> String {
    format!("{:08x}", v)
}

fn jl(v: &[i64]) -> J {
    J::List(v.iter().map(|&x| J::Int(x)).collect())
}

fn jstrs(v: &[String]) -> J {
    J::List(v.iter().map(|x| J::Str(x.clone())).collect())
}

// ------------------------------------------------------------------------------------------------------ Image.mask

impl CImage {
    /// spore-decomp fingerprint.make's mask: .reloc fixups; 4-byte immediates/displacements holding an image
    /// address or read through fs:; rel32 calls/jumps that leave the function or target its own start.
    pub fn mask(&self, va: i64, size: i64) -> BTreeSet<i64> {
        let data = self.bytes_at(va, size as usize);
        let mut m = BTreeSet::new();
        for o in self.fixups(va, size) {
            m.extend(o..o + 4);
        }
        let md = c2core::capstone::Disassembler::new(false).unwrap_or_else(|e| raise("ImportError", e));
        for ins in md.disasm_detail(&data, va as u64, 0) {
            let b = &ins.bytes;
            let fs = ins.prefix.contains(&0x64);
            for (o, n) in [(ins.disp_offset, ins.disp_size), (ins.imm_offset, ins.imm_size)] {
                if o != 0 && n == 4 {
                    let o = o as usize;
                    let mut w = [0u8; 4];
                    for (k, x) in b.iter().skip(o).take(4).enumerate() {
                        w[k] = *x;
                    }
                    let v = u32::from_le_bytes(w) as i64;
                    if self.lo <= v && v < self.hi || (fs && o == ins.disp_offset as usize) {
                        let a = ins.address as i64 - va + o as i64;
                        m.extend(a..a + 4);
                    }
                }
            }
            if (matches!(b[0], 0xE8 | 0xE9) && ins.size == 5) || (b[0] == 0x0F && b.len() > 1 && (0x80..=0x8F).contains(&b[1]) && ins.size == 6) {
                let t = lift2il::py::int0(&ins.op_str).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 16: {}", py_repr(&ins.op_str))));
                if !(va < t && t < va + size) {
                    let o = ins.address as i64 - va + ins.size as i64 - 4;
                    m.extend(o..o + 4);
                }
            }
        }
        m
    }
}

// ------------------------------------------------------------------------------------------------------ write

fn write(path: &str, head: &J, rows: Vec<J>) {
    let d = dirname(path);
    if d.is_empty() {
        raise("FileNotFoundError", "[WinError 3] The system cannot find the path specified: ''");
    }
    let _ = std::fs::create_dir_all(&d);
    let (dc2, dfl) = (jget(head, "c2").clone(), jget(head, "flags").clone());
    let mut rows = rows;
    rows.sort_by(|a, b| jstr(jget(a, "va")).cmp(&jstr(jget(b, "va"))));
    let mut t = dumps(head, None) + "\n";
    for r in &rows {
        let mut r = r.clone();
        if r.get("c2") == Some(&dc2) {
            r.remove("c2");
        }
        if r.get("flags") == Some(&dfl) {
            r.remove("flags");
        }
        t += &dumps_compact(&r);
        t.push('\n');
    }
    crate::write_text(path, &t).unwrap_or_else(|e| raise("OSError", e.to_string()));
    println!("wrote {}: {} functions", path, rows.len());
}

/// The /I options of a manifest row, made absolute against the first base where the directory exists.
fn inc_flags(flags: &[String], bases: &[String]) -> Vec<String> {
    let mut out = vec![];
    for f in flags {
        let p2: String = f.chars().take(2).collect();
        if (p2 == "/I" || p2 == "-I") && f.chars().count() > 2 {
            let rel: String = f.chars().skip(2).collect();
            for b in bases {
                let c = if isabs(&rel) { rel.clone() } else { pjoin(b, &rel) };
                if isdir(&c) {
                    out.push(format!("/I{}", abspath(&c)));
                    break;
                }
            }
        }
    }
    out
}

/// (c2 build override or None, flags string): /vc71 selects cl 13.10; include paths are dropped.
fn norm_flags(flags: &[String]) -> (Option<String>, String) {
    let mut c2 = None;
    let mut keep = vec![];
    for f in flags {
        let p2: String = f.chars().take(2).collect();
        if f == "/vc71" {
            c2 = Some("13.10".to_string());
        } else if p2 == "/I" || p2 == "-I" {
            continue;
        } else {
            keep.push(f.clone());
        }
    }
    (c2, keep.join(" "))
}

fn flags_of(j: &J) -> Vec<String> {
    match j {
        J::List(l) => l.iter().map(jstr).collect(),
        J::Str(s) => s.chars().map(String::from).collect(),
        J::Null => vec![],
        _ => raise("TypeError", "'int' object is not iterable"),
    }
}

// ------------------------------------------------------------------------------------------------------ resolvers

/// corpus.spore_resolver / mb_resolver: SCRIPT CMD in DIR with that checkout's .venv python (else ours).
fn resolver(script: &str, cmd: &str, dir: &str, mb: bool) -> J {
    let vpy = pjoins(dir, &[".venv", "bin", "python"]);
    let py = if exists(&vpy) { vpy } else { w8::s(&c2core::repo_root().unwrap_or_default().join(".venv").join("Scripts").join("python.exe")) };
    let mut c = std::process::Command::new(&py);
    c.arg(pjoin(&here(), script)).arg(cmd).current_dir(dir).stdin(std::process::Stdio::null());
    if mb {
        c.env("MB_ROOT", dir);
    }
    let o = match c.output() {
        Ok(o) => o,
        Err(e) if e.raw_os_error() == Some(267) || !Path::new(dir).is_dir() => raise("NotADirectoryError", format!("[WinError 267] The directory name is invalid")),
        Err(e) => raise("FileNotFoundError", e.to_string()),
    };
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr).replace("\r\n", "\n");
        let t: Vec<char> = e.chars().collect();
        raise("SystemExit", format!("{} {} failed:\n{}", script, cmd, t[t.len().saturating_sub(2000)..].iter().collect::<String>()));
    }
    crate::json_loads(&String::from_utf8_lossy(&o.stdout).replace("\r\n", "\n"))
}

// ------------------------------------------------------------------------------------------------------ Spore

const SPORE_DFLT: [&str; 5] = ["/O2", "/MD", "/Gy", "/EHsc", "/TP"];

fn build_spore(out: Option<&str>) {
    let sp = pjoin(&proj(), "spore-decomp");
    let dflt: Vec<String> = SPORE_DFLT.iter().map(|s| s.to_string()).collect();
    let mut fps: indexmap::IndexMap<String, J> = indexmap::IndexMap::new();
    for l in lines(&pjoins(&sp, &["tools", "ci", "fingerprints.jsonl"])) {
        let j = crate::json_loads(&l);
        fps.insert(jstr(jget(&j, "va")), j);
    }
    let rank = |s: &str| match s { "matched" => 4, "equivalent" => 3, "nonmatching" => 2, "partial" => 1, _ => 0 };
    // va -> (status, (src, sym, flags))
    let mut status: HashMap<String, (String, Option<String>, Option<String>, Option<Vec<String>>)> = HashMap::new();
    let mut note = |va: String, st: &str, src: Option<String>, sym: Option<String>, flags: Option<Vec<String>>| {
        if rank(st) > status.get(&va).map(|x| rank(&x.0)).unwrap_or(0) {
            status.insert(va, (st.to_string(), src, sym, flags));
        }
    };
    let m_ = pjoin(&sp, "match");
    let g_ = pjoins(&sp, &["src", "game"]);
    let mut mans = glob(&m_, true, "manifest.txt");
    mans.extend(glob(&g_, true, "manifest.txt"));
    let cl = pjoin(&m_, "clones.txt");
    if exists(&cl) {
        mans.push(cl);
    }
    mans.extend(glob(&pjoin(&m_, "synth"), false, "*.manifest"));
    for m in &mans {
        for l in lines(m) {
            let p = words(&l);
            if p.len() >= 3 {
                let fl = if p.len() > 3 { p[3..].to_vec() } else { dflt.clone() };
                note(hex8(int16(&p[2])), "matched", Some(normpath(&pjoin(&m_, &p[0]))), Some(p[1].clone()), Some(fl));
            }
        }
    }
    let mut eqs = glob(&m_, true, "equivalent.txt");
    eqs.extend(glob(&g_, true, "equivalent.txt"));
    for m in &eqs {
        for l in lines(m) {
            let p = words(&l);
            if p.len() >= 3 {
                note(hex8(int16(&p[2])), "equivalent", None, None, None);
            }
        }
    }
    for (name, st) in [("nonmatching.txt", "nonmatching"), ("partial.txt", "partial")] {
        let mut fs = glob(&m_, true, name);
        fs.extend(glob(&g_, true, name));
        for m in &fs {
            for l in lines(m) {
                let p = words(&l);
                if !p.is_empty() && p[0].chars().all(|c| "0123456789abcdefABCDEFx".contains(c)) {
                    let t = p[0].strip_prefix("0x").or_else(|| p[0].strip_prefix("0X")).unwrap_or(&p[0]);
                    match i64::from_str_radix(t, 16) {
                        Ok(v) if !t.is_empty() => note(hex8(v), st, None, None, None),
                        _ => continue,
                    }
                }
            }
        }
    }
    // the open-source libraries are rebuilt from their sources, not decompiled: out of the benchmark
    let mut oss: Vec<(i64, i64)> = vec![];
    let mj = pjoins(&sp, &["tools", "site", "modules.json"]);
    if exists(&mj) {
        let d = load_json(&mj);
        let names = jget(&d, "modules").list().clone();
        let runs = jget(&d, "runs").list().clone();
        let mut nxts: Vec<J> = runs[1.min(runs.len())..].to_vec();
        nxts.push(J::List(vec![J::Str("ffffffff".into()), J::Int(-1)]));
        for (r, n) in runs.iter().zip(nxts.iter()) {
            let (s0, k) = (jstr(&r.list()[0]), r.list()[1].as_i64().unwrap_or(0));
            let nm = if k < 0 { names[(names.len() as i64 + k) as usize].clone() } else { names[k as usize].clone() };
            if jstr(&nm).to_lowercase().contains("open-source") {
                oss.push((int16(&s0), int16(&jstr(&n.list()[0]))));
            }
        }
    }
    let mk = resolver("spore_resolve.py", "markers", &sp, false);
    let mut markers: HashMap<i64, J> = HashMap::new();
    if let J::Obj(m) = &mk {
        for (k, v) in m {
            markers.insert(int16(k), v.clone());
        }
    }
    let inc_bases = [pjoins(&sp, &["work", "match"]), sp.clone()];
    let mut rows = vec![];
    for (va, fp) in &fps {
        let (st, src, sym, flags) = status.get(va).cloned().unwrap_or(("residual".into(), None, None, None));
        let v = int16(va);
        if oss.iter().any(|&(lo, hi)| lo <= v && v < hi) {
            continue;
        }
        let mut r = trace::jobj! { "va" => J::Str(va.clone()), "size" => jget(fp, "size").clone(), "status" => J::Str(st.clone()),
                                   "mask" => jget(fp, "mask").clone(), "fixups" => fp.get("fixups").cloned().unwrap_or(J::List(vec![])) };
        let fl0 = flags.clone().unwrap_or_else(|| dflt.clone());
        let (c2, fl) = norm_flags(&fl0);
        if let Some(c) = c2 {
            r.set("c2", J::Str(c));
        }
        r.set("flags", J::Str(fl));
        if let Some(src) = src {
            r.set("src", J::Str(src));
            r.set("sym", sym.map(J::Str).unwrap_or(J::Null));
            let inc = inc_flags(&flags.unwrap_or_default(), &inc_bases);
            if !inc.is_empty() {
                r.set("inc", jstrs(&inc));
            }
        } else if ["nonmatching", "partial", "equivalent"].contains(&st.as_str()) && markers.contains_key(&v) {
            let mv = markers[&v].list().clone();
            if mv.len() != 3 {
                raise("ValueError", format!("not enough values to unpack (expected 3, got {})", mv.len()));
            }
            let (f, ident) = (mv[0].clone(), mv[1].clone());
            let fl = if mv[2].truthy() { flags_of(&mv[2]) } else { dflt.clone() };
            let (c2, flt) = norm_flags(&fl);
            r.set("flags", J::Str(flt));
            if let Some(c) = c2 {
                r.set("c2", J::Str(c));
            }
            r.set("src", f);
            r.set("ident", ident);
            let inc = inc_flags(&fl, &inc_bases);
            if !inc.is_empty() {
                r.set("inc", jstrs(&inc));
            }
        }
        rows.push(r);
    }
    let head = trace::jobj! {
        "corpus" => J::Str("spore".into()), "resolver" => J::Str("spore".into()),
        "src_inc" => jstrs(&[format!("/I{}", pjoins(&sp, &["match", "include"]))]),
        "image" => J::Str(pjoins(&sp, &["work", "SporeApp.analysis.bin"])), "arch" => J::Str("x86".into()),
        "c2" => J::Str("15.00".into()), "flags" => J::Str(SPORE_DFLT.join(" ")), "oss_runs" => J::Int(oss.len() as i64)
    };
    write(&out.map(String::from).unwrap_or_else(|| pjoin(&outdir(), "spore.jsonl")), &head, rows);
}

// ------------------------------------------------------------------------------------------------------ F3 / FNV

fn build_units(cmd: &str, image: Option<&str>, out: Option<&str>) {
    let (repo, c2map, dflt_c2): (&str, &[(&str, &str)], &str) = if cmd == "f3" {
        ("f3_decomp", &[("vs2005", "14.00")], "14.00")
    } else {
        ("fnv_decomp", &[("sp1", "15.00"), ("rtm", "15.00-rtm"), ("vc8", "14.00")], "15.00")
    };
    let fd = pjoin(&proj(), repo);
    let units = jget(&load_json(&pjoins(&fd, &["build", "units.json"])), "units").clone();
    let Some(image) = image else { raise("ValueError", "Must supply either name or data") };
    let img = CImage::new(image);
    let mut rows = vec![];
    let mut seen = std::collections::HashSet::new();
    for u in units.list() {
        let (_c2, fl) = norm_flags(&flags_of(u.get("flags").unwrap_or(&J::List(vec![]))));
        let comp = u.get("compiler").cloned().unwrap_or(J::Null);
        let c2 = match &comp {
            J::Str(s) => c2map.iter().find(|x| x.0 == s).map(|x| J::Str(x.1.into())).unwrap_or(comp.clone()),
            _ => comp.clone(),
        };
        for f in jget(u, "functions").list() {
            let v = int16(&jstr(jget(f, "address")));
            if !seen.insert(v) {
                continue;
            }
            let size = jget(f, "size").as_i64().unwrap_or_else(|| raise("TypeError", "size"));
            rows.push(trace::jobj! {
                "va" => J::Str(hex8(v)), "size" => jget(f, "size").clone(), "status" => J::Str("matched".into()), "c2" => c2.clone(),
                "flags" => J::Str(fl.clone()), "src" => J::Str(pjoin(&fd, &jstr(jget(u, "source")))), "sym" => jget(f, "symbol").clone(),
                "mask" => pack(&img.mask(v, size)), "fixups" => jl(&img.fixups(v, size))
            });
        }
    }
    let head = trace::jobj! {
        "corpus" => J::Str(cmd.into()), "src_inc" => jstrs(&[format!("/I{}", pjoin(&fd, "include"))]), "image" => J::Str(abspath(image)),
        "arch" => J::Str("x86".into()), "c2" => J::Str(dflt_c2.into()), "flags" => J::Str("/MT /O2 /GS /EHsc /Gy".into())
    };
    write(&out.map(String::from).unwrap_or_else(|| pjoin(&outdir(), &format!("{}.jsonl", cmd))), &head, rows);
}

// ------------------------------------------------------------------------------------------------------ Mount & Blade

const MB_FLAGS: [&str; 4] = ["/O2", "/MT", "/Gy", "/TP"];

fn mb_sidecar_source(md: &str, sidecar: &str) -> String {
    let base = pjoins(md, &["match", "manifests"]);
    let rel = sidecar.strip_prefix(&format!("{}\\", base)).unwrap_or(sidecar).to_string();
    let stem = re!(r"\.(manifest|nonmatching|partial)\.txt$").replace(&rel, "").into_owned();
    pjoin(&pjoin(md, "src"), &format!("{}.cpp", stem))
}

type Known = (String, Option<String>, Option<String>, Vec<String>);

fn mb_status(md: &str) -> Vec<(i64, Known)> {
    let rank = |s: &str| match s { "matched" => 3, "nonmatching" => 2, "partial" => 1, _ => 0 };
    let mut status: indexmap::IndexMap<i64, Known> = indexmap::IndexMap::new();
    let rows = |p: &str| -> Vec<Vec<String>> { lines(p).iter().map(|l| words(l)).filter(|w| !w.is_empty()).collect() };
    let va_of = |s: &str| -> Option<i64> {
        if re!(r"^(0x)?[0-9a-fA-F]{6,8}$").is_match(s) { Some(int16(s)) } else { None }
    };
    let mut note = |status: &mut indexmap::IndexMap<i64, Known>, v: Option<i64>, st: &str, src: Option<String>, sym: Option<String>, fl: Vec<String>| {
        if let Some(v) = v {
            if rank(st) > status.get(&v).map(|x| rank(&x.0)).unwrap_or(0) {
                status.insert(v, (st.to_string(), src, sym, fl));
            }
        }
    };
    let mbf: Vec<String> = MB_FLAGS.iter().map(|s| s.to_string()).collect();
    let mdir = pjoins(md, &["match", "manifests"]);
    // src -> Counter(flags) in insertion order
    let mut src_flags: HashMap<String, Vec<(Vec<String>, usize)>> = HashMap::new();
    let mut mans = glob(&mdir, true, "*.manifest.txt");
    mans.sort();
    for m in &mans {
        for p in rows(m) {
            if p.len() >= 3 {
                let src = normpath(&pjoin(&pjoin(md, "match"), &p[0]));
                let fl = if p.len() > 3 { p[3..].to_vec() } else { mbf.clone() };
                let c = src_flags.entry(src.clone()).or_default();
                match c.iter_mut().find(|x| x.0 == fl) {
                    Some(x) => x.1 += 1,
                    None => c.push((fl.clone(), 1)),
                }
                note(&mut status, va_of(&p[2]), "matched", Some(src), Some(p[1].clone()), fl);
            }
        }
    }
    for (kind, st) in [("nonmatching", "nonmatching"), ("partial", "partial")] {
        let mut fs = glob(&mdir, true, &format!("*.{}.txt", kind));
        fs.sort();
        for m in &fs {
            let src = mb_sidecar_source(md, m);
            let fl = match src_flags.get(&src) {
                Some(c) if !c.is_empty() => {
                    let best = c.iter().map(|x| x.1).max().unwrap();
                    c.iter().find(|x| x.1 == best).unwrap().0.clone()
                }
                _ => mbf.clone(),
            };
            let s2 = if st == "nonmatching" && exists(&src) { Some(src.clone()) } else { None };
            for p in rows(m) {
                note(&mut status, va_of(&p[0]), st, s2.clone(), None, fl.clone());
            }
        }
    }
    let mut legacy = vec![pjoins(md, &["match", "manifest.txt"])];
    let mut sl = vec![];
    for d in listdir(&pjoins(md, &["match", "slices"]), false) {
        if d.starts_with('.') {
            continue;
        }
        let p = pjoins(md, &["match", "slices", &d, "manifest.txt"]);
        if std::fs::symlink_metadata(&p).is_ok() {
            sl.push(p);
        }
    }
    sl.sort();
    legacy.extend(sl);
    for m in &legacy {
        if !exists(m) {
            continue;
        }
        for p in rows(m) {
            let v = if p.len() >= 3 { va_of(&p[2]) } else { None };
            if let Some(v) = v {
                if !status.contains_key(&v) {
                    let fl = if p.len() > 3 { p[3..].to_vec() } else { mbf.clone() };
                    status.insert(v, ("matched".into(), Some(normpath(&pjoin(&pjoin(md, "match"), &p[0]))), Some(p[1].clone()), fl));
                }
            }
        }
    }
    status.into_iter().collect()
}

fn mb_include(md: &str) -> Vec<String> {
    let tc = pjoins(md, &["work", "toolchain"]);
    vec![pjoin(md, "src"), pjoins(md, &["match", "include"]), pjoins(&tc, &["vc71tk", "include"]), pjoin(&tc, "sal"),
         pjoins(&tc, &["vc9sp1", "WinSDK", "Include"]), pjoins(md, &["work", "ext", "dxsdk_jun10", "DXSDK", "Include"])]
}

/// csv.DictReader rows of a file (quoted fields, "" escapes; missing fields None).
pub fn csv_dicts(p: &str) -> Vec<Vec<(String, Option<String>)>> {
    let t = crate::read_text(p).unwrap_or_else(|_| crate::no_file(p));
    let mut recs = csv_parse(&t);
    if recs.is_empty() {
        return vec![];
    }
    let head = recs.remove(0);
    recs.into_iter().filter(|r| !r.is_empty()).map(|r| {
        let mut d: Vec<(String, Option<String>)> = vec![];
        for (k, h) in head.iter().enumerate() {
            let v = r.get(k).cloned();
            match d.iter_mut().find(|x| x.0 == *h) {
                Some(x) => x.1 = v,
                None => d.push((h.clone(), v)),
            }
        }
        d
    }).collect()
}

/// csv.reader records (excel dialect).
pub fn csv_parse(t: &str) -> Vec<Vec<String>> {
    let mut out = vec![];
    let mut rec: Vec<String> = vec![];
    let mut f = String::new();
    let (mut inq, mut quoted, mut any) = (false, false, false);
    let cs: Vec<char> = t.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if inq {
            if c == '"' {
                if cs.get(i + 1) == Some(&'"') {
                    f.push('"');
                    i += 1;
                } else {
                    inq = false;
                }
            } else {
                f.push(c);
            }
        } else if c == '"' && f.is_empty() && !quoted {
            inq = true;
            quoted = true;
            any = true;
        } else if c == ',' {
            rec.push(std::mem::take(&mut f));
            quoted = false;
            any = true;
        } else if c == '\n' || c == '\r' {
            if any || !f.is_empty() {
                rec.push(std::mem::take(&mut f));
            }
            if c == '\r' && cs.get(i + 1) == Some(&'\n') {
                i += 1;
            }
            out.push(std::mem::take(&mut rec));
            quoted = false;
            any = false;
        } else {
            f.push(c);
            any = true;
        }
        i += 1;
    }
    if any || !f.is_empty() {
        rec.push(f);
        out.push(rec);
    }
    out
}

fn dget<'a>(d: &'a [(String, Option<String>)], k: &str) -> Option<&'a Option<String>> {
    d.iter().find(|x| x.0 == k).map(|x| &x.1)
}

fn build_mb(root: Option<&str>, out: Option<&str>) {
    let md = abspath(&root.map(String::from).unwrap_or_else(|| pjoin(&proj(), "mountandblade-decomp")));
    let image = pjoins(&md, &["work", "mb.analysis.bin"]);
    let img = CImage::new(&image);
    let mut notf = std::collections::HashSet::new();
    for l in lines(&pjoins(&md, &["symbols", "not_functions.txt"])) {
        let p = words(&l);
        if !p.is_empty() {
            notf.insert(int16(&p[0]));
        }
    }
    let mut starts: BTreeSet<i64> = BTreeSet::new();
    for r in csv_dicts(&pjoins(&md, &["work", "index", "functions.csv"])) {
        let blk = match dget(&r, "block") { Some(v) => v.clone(), None => Some(".text".into()) };
        let addr = match dget(&r, "address") { Some(Some(a)) => a.clone(), _ => raise("KeyError", "'address'") };
        let a = int16(&addr);
        if blk.as_deref() == Some(".text") {
            starts.insert(a);
        }
    }
    let starts: Vec<i64> = starts.into_iter().filter(|v| !notf.contains(v)).collect();
    let known = mb_status(&md);
    let kmap: HashMap<i64, &Known> = known.iter().map(|(v, k)| (*v, k)).collect();
    let mut rows = vec![];
    let inc_bases = [pjoin(&md, "match"), md.clone()];
    for (i, &v) in starts.iter().enumerate() {
        let Some(&nxt) = starts.get(i + 1) else { continue };
        if nxt - v > 0x40000 {
            continue;
        }
        let mut d = img.bytes_at(v, (nxt - v) as usize);
        while d.last() == Some(&0xcc) {
            d.pop();
        }
        let n = d.len() as i64;
        if n == 0 {
            continue;
        }
        let mut r = trace::jobj! { "va" => J::Str(hex8(v)), "size" => J::Int(n),
            "status" => J::Str(kmap.get(&v).map(|k| k.0.clone()).unwrap_or_else(|| "residual".into())),
            "mask" => pack(&img.mask(v, n)), "fixups" => jl(&img.fixups(v, n)) };
        if let Some((_, Some(src), sym, flags)) = kmap.get(&v).map(|k| (*k).clone()) {
            r.set("flags", J::Str(norm_flags(&flags).1));
            r.set("src", J::Str(src));
            if let Some(sym) = sym {
                r.set("sym", J::Str(sym));
            }
            let inc = inc_flags(&flags, &inc_bases);
            if !inc.is_empty() {
                r.set("inc", jstrs(&inc));
            }
        }
        rows.push(r);
    }
    let have: std::collections::HashSet<i64> = rows.iter().map(|r| int16(&jstr(jget(r, "va")))).collect();
    let mut missed: Vec<i64> = known.iter().map(|x| x.0).filter(|v| !have.contains(v)).collect();
    missed.sort();
    if !missed.is_empty() {
        println!("{} sidecar rows are no function start of the index (first: {})", missed.len(),
                 missed.iter().take(5).map(|v| hex8(*v)).collect::<Vec<_>>().join(", "));
    }
    let head = trace::jobj! {
        "corpus" => J::Str("mb".into()), "resolver" => J::Str("mb".into()), "root" => J::Str(md.clone()),
        "src_inc" => jstrs(&mb_include(&md).iter().filter(|p| isdir(p)).map(|p| format!("/I{}", p)).collect::<Vec<_>>()),
        "image" => J::Str(image), "arch" => J::Str("x86".into()), "c2" => J::Str("13.10.3052".into()), "flags" => J::Str(MB_FLAGS.join(" "))
    };
    write(&out.map(String::from).unwrap_or_else(|| pjoin(&outdir(), "mb.jsonl")), &head, rows);
}

// ------------------------------------------------------------------------------------------------------ reports

fn corpus_of(file: Option<&str>) -> Corpus {
    let Some(f) = file else { raise("TypeError", "_path_exists: path should be string, bytes, os.PathLike or integer, not NoneType") };
    Corpus::new(f)
}

fn stats(file: Option<&str>) {
    let c = corpus_of(file);
    let mut by: Vec<((String, String), i64)> = vec![];
    let mut band: HashMap<(String, &str), i64> = HashMap::new();
    for r in &c.rows {
        let k = (jstr(jget(r, "status")), jstr(jget(r, "c2")));
        match by.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 += 1,
            None => by.push((k, 1)),
        }
        let n = jget(r, "size").as_i64().unwrap_or(0);
        let b = if n <= 64 { "<=64" } else if n <= 256 { "65-256" } else if n <= 1024 { "257-1K" } else { ">1K" };
        *band.entry((jstr(jget(r, "status")), b)).or_default() += 1;
    }
    println!("{}: {} functions, image {}", c.name, c.rows.len(), jstr(jget(&c.head, "image")));
    by.sort_by_key(|x| -x.1);
    for ((st, c2), n) in &by {
        println!("  {:<12} c2 {:<12} {:>6}", st, c2, n);
    }
    let sts: BTreeSet<String> = band.keys().map(|k| k.0.clone()).collect();
    for st in sts {
        let parts: Vec<String> = ["<=64", "65-256", "257-1K", ">1K"].iter().map(|b| format!("{}:{}", b, band.get(&(st.clone(), *b)).copied().unwrap_or(0))).collect();
        println!("{}", format!("  {:<12} ", st) + &parts.join("  "));
    }
}

fn export(file: Option<&str>, status: Option<&str>, out: Option<&str>) {
    let c = corpus_of(file);
    let want: BTreeSet<String> = status.filter(|s| !s.is_empty()).unwrap_or("residual").split(',').map(String::from).collect();
    let vas: Vec<J> = c.rows.iter().filter(|r| want.contains(&jstr(jget(r, "status")))).map(|r| jget(r, "va").clone()).collect();
    let out = out.map(String::from).unwrap_or_else(|| pjoin(&outdir(), &format!("{}.{}.json", c.name, want.iter().cloned().collect::<Vec<_>>().join("+"))));
    let n = vas.len();
    std::fs::write(&out, dumps(&J::List(vas), None)).unwrap_or_else(|_| crate::no_file(&out));
    println!("wrote {}: {} VAs", out, n);
}

fn maskcheck(file: Option<&str>, n: i64, verbose: bool) {
    let c = corpus_of(file);
    let img = c.image();
    let k = (n.max(0) as usize).min(c.rows.len());
    if n < 0 {
        raise("ValueError", "Sample larger than population or is negative");
    }
    let idx = c2core::bincmd::PyRandom::seed(1).sample(c.rows.len(), k);
    let mut same = 0;
    for &i in &idx {
        let r = &c.rows[i];
        let v = int16(&jstr(jget(r, "va")));
        let size = jget(r, "size").as_i64().unwrap_or(0);
        let g = img.mask(v, size);
        let f: BTreeSet<i64> = unpack(jget(r, "mask")).into_iter().collect();
        if g == f && jl(&img.fixups(v, size)) == *jget(r, "fixups") {
            same += 1;
        } else if verbose {
            let go: Vec<String> = g.difference(&f).take(8).map(|x| x.to_string()).collect();
            let fo: Vec<String> = f.difference(&g).take(8).map(|x| x.to_string()).collect();
            println!("{} size {}: generic-only [{}], corpus-only [{}]", jstr(jget(r, "va")), size, go.join(", "), fo.join(", "));
        }
    }
    println!("{} / {} masks identical", same, idx.len());
}

// ------------------------------------------------------------------------------------------------------ CLI

const USAGE: &str = "usage: corpus.py [-h] [--out OUT] [--image IMAGE] [--root ROOT] [--n N]
                 [--status STATUS] [-v]
                 {spore,mb,fnv,f3,stats,maskcheck,export} [file]
";

fn parser() -> crate::argp::Parser {
    use crate::argp::*;
    Parser {
        prog: "corpus.py",
        usage: USAGE.into(),
        help: format!("{}
positional arguments:
  {{spore,mb,fnv,f3,stats,maskcheck,export}}
  file

options:
  -h, --help            show this help message and exit
  --out OUT
  --image IMAGE
  --root ROOT           mb: the mountandblade-decomp checkout (default
                        ../mountandblade-decomp)
  --n N
  --status STATUS       export: statuses, comma-separated (default residual)
  -v, --verbose
", USAGE),
        args: vec![pos("cmd").choices(&["spore", "mb", "fnv", "f3", "stats", "maskcheck", "export"]), pos_opt("file"),
                   opt(&["--out"], "out"), opt(&["--image"], "image"), opt(&["--root"], "root"), opt(&["--n"], "n").int(Some(500)),
                   opt(&["--status"], "status"), flag(&["-v", "--verbose"], "verbose")],
    }
}

fn main_(argv: Vec<String>) -> i32 {
    let a = parser().parse(&argv);
    let (file, out) = (a.get("file"), a.get("out"));
    match a.get("cmd").unwrap_or("") {
        "spore" => build_spore(out),
        "mb" => build_mb(a.get("root"), out),
        c @ ("fnv" | "f3") => build_units(c, a.get("image"), out),
        "stats" => stats(file),
        "export" => export(file, a.get("status"), out),
        _ => maskcheck(file, a.int("n"), a.flag("verbose")),
    }
    0
}

/// `c2scope corpus ..` = tools/corpus.py
pub fn run(argv: Vec<String>) -> i32 {
    match catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "corpus"),
    }
}
