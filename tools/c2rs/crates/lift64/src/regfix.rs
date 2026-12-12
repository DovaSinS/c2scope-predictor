//! regfix64.py: a lifted function whose code is right but whose registers are not -> source edits that give the
//! original's registers (c2ncol and the slots trace run as this binary's own `c2ncol` / `slots trace` commands; realize
//! still as `uv run tools/realize.py`, cwd the repo).

use crate::bench::{self, check_sets, write_text, Res};
use crate::{exc_line, guard, index, open_image, repo_root, variants, Entry};
use metrics::x64check::Pe;
use regex::Regex;
use std::collections::BTreeMap;

const JOBS: usize = 6;
const CALLEE_SAVED: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
const LAPTOP: &str = "--laptop needs tools/laptop64.py (the Windows compile-machine client), which this checkout does \
                      not have; run without --laptop to compile here";

/// os.path.join on this platform
pub fn pjoin(a: &str, b: &str) -> String {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if a.is_empty() || a.ends_with('/') || a.ends_with('\\') { format!("{}{}", a, b) } else { format!("{}{}{}", a, sep, b) }
}

/// Python text-mode read (universal newlines)
pub fn read_text(p: &str) -> Result<String, String> {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n"))
        .map_err(|_| format!("FileNotFoundError: [Errno 2] No such file or directory: {}", crate::opts::pystr(p)))
}

/// the Python `None`-or-value print
fn pn<T: ToString>(v: Option<T>) -> String {
    v.map_or("None".into(), |x| x.to_string())
}

/// check1 over jobs (text, flags, workdir) on JOBS threads (ThreadPoolExecutor(JOBS).map), results in order
pub fn par_check(pe: &Pe, va: u64, size: u64, jobs: &[(String, Vec<String>, String)]) -> Vec<Result<Res, String>> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Vec<std::sync::Mutex<Option<Result<Res, String>>>> = jobs.iter().map(|_| Default::default()).collect();
    std::thread::scope(|s| {
        for _ in 0..JOBS.min(jobs.len()) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some((t, f, w)) = jobs.get(k) else { break };
                *out[k].lock().unwrap() = Some(check_sets(pe, va, size, t, w, &[f.clone()]));
            });
        }
    });
    out.into_iter().map(|m| m.into_inner().unwrap().unwrap()).collect()
}

/// `uv run ARGS` in the repo, (stdout, stderr) as Python's text=True gives them
pub fn uv(args: &[String]) -> (String, String) {
    in_repo(std::process::Command::new("uv").arg("run").args(args), "FileNotFoundError: uv")
}

/// this binary's own command ARGS in the repo (the ported c2ncol / slots trace), as uv() gives them
fn me(args: &[String]) -> (String, String) {
    match std::env::current_exe() {
        Ok(exe) => in_repo(std::process::Command::new(exe).args(args), "c2scope"),
        Err(e) => (String::new(), format!("c2scope: {}", e)),
    }
}

fn in_repo(cmd: &mut std::process::Command, what: &str) -> (String, String) {
    match cmd.current_dir(repo_root()).output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).replace("\r\n", "\n"), String::from_utf8_lossy(&o.stderr).replace("\r\n", "\n")),
        Err(e) => (String::new(), format!("{}: {}", what, e)),
    }
}

fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(n)..].iter().collect()
}

/// `c2scope c2ncol` (c2ncol.py's port) on our compile: each variable's register
fn c2ncol_args(src: &str, func: &str, flags: &[String]) -> Vec<String> {
    let mut a: Vec<String> = ["c2ncol", src, "--func", func, "--c2", "17.00", "--"].iter().map(|s| s.to_string()).collect();
    a.extend(flags.iter().cloned());
    a
}

/// `c2scope slots trace` (c2trace.py slots' port): the frame packer against the original, given as ORIG.s (the port
/// has no `--image`: c2slots.read_orig's walk from the VA, which also follows a tail jump into the next function)
fn slots_args(orig: &str, src: &str, func: &str, flags: &[String]) -> Vec<String> {
    let mut a: Vec<String> = ["slots", "trace", src, "--func", func, "--orig", orig].iter().map(|s| s.to_string()).collect();
    a.extend(["--search".into(), "--c2".into(), "17.00".into(), "--".into()]);
    a.extend(flags.iter().cloned());
    a
}

/// the original function [va, va + size) as orig.s: `VA mnemonic operands`, one instruction per line
fn orig_s(img: &crate::img::Image, va: u64, size: u64) -> String {
    img.insns(va, size as usize).iter().map(|i| format!("{:x} {} {}\n", i.address, i.mnemonic, i.op_str)).collect()
}

fn c2ncol(src: &str, func: &str, flags: &[String]) -> (Vec<(String, String)>, String) {
    let (o, e) = me(&c2ncol_args(src, func, flags));
    let rx = Regex::new(r"^\s*\d+\s+(\S+)\s+prio\s+-?\d+\s+\S+\s+->\s+(\w+)").unwrap();
    let tmp = Regex::new(r"^[ts]\d+$").unwrap();
    let mut out = vec![];
    for ln in o.lines() {
        if let Some(m) = rx.captures(ln) {
            let name = m[1].split('$').next().unwrap().to_string();
            if !tmp.is_match(&name) {
                out.push((name, m[2].to_string()));
            }
        }
    }
    (out, o + &e)
}

/// frameinfo64.report through `c2scope frameinfo64` (eh64), sized by a one-entry index
fn frame_lines(binary: &str, va: u64, size: u64) -> Vec<String> {
    let ix = std::env::temp_dir().join(format!("regfix64_{}_{:x}.json", std::process::id(), va));
    let _ = std::fs::write(&ix, format!("{{\"functions\": [{{\"address\": \"0x{:x}\", \"size\": {}}}]}}", va, size));
    let o = std::env::current_exe().ok().and_then(|exe| std::process::Command::new(exe)
        .args(["frameinfo64", &format!("{:x}", va), "--binary", binary, "--index", &ix.to_string_lossy()]).output().ok());
    let _ = std::fs::remove_file(&ix);
    let s = o.map(|o| String::from_utf8_lossy(&o.stdout).replace("\r\n", "\n")).unwrap_or_default();
    s.lines().skip(1).filter(|l| *l != "  no stack addresses passed to calls").map(|l| l.to_string()).collect()
}

fn frame_report(img: &crate::img::Image, binary: &str, va: u64, size: u64, src: &str, func: &str, flags: &[String]) {
    println!("stack slots passed to calls (from the binary):");
    let l = frame_lines(binary, va, size);
    println!("{}", if l.is_empty() { "  none".to_string() } else { l.join("\n") });
    let orig = std::env::temp_dir().join(format!("regfix64_{}_{:x}.s", std::process::id(), va));
    let _ = std::fs::write(&orig, orig_s(img, va, size));
    let (o, e) = me(&slots_args(&orig.to_string_lossy(), src, func, flags));
    let _ = std::fs::remove_file(&orig);
    match o.find("## ours against the original") {
        Some(i) => println!("{}", &o[i..]),
        None => println!("{}", tail(&(o.clone() + &e), 1500)),
    }
}

struct A {
    va: Option<String>,
    binary: Option<String>,
    index: Option<String>,
    size: Option<u64>,
    src: Option<String>,
    flags: Option<String>,
    max_compiles: i64,
    work: String,
    laptop: bool,
}

fn usage(m: &str) -> i32 {
    eprintln!("usage: regfix64.py [-h] [--binary BINARY] [--index INDEX] [--size SIZE] [--src SRC] [--flags FLAGS]\n                   [--max-compiles MAX_COMPILES] [--work WORK] [--laptop]\n                   va");
    eprintln!("regfix64.py: error: {}", m);
    2
}

fn parse(argv: &[String]) -> Result<A, i32> {
    let mut a = A { va: None, binary: None, index: None, size: None, src: None, flags: None, max_compiles: 40,
                    work: pjoin(&repo_root().join("work").to_string_lossy(), "regfix"), laptop: false };
    let mut pos = vec![];
    let mut k = 0;
    while k < argv.len() {
        let s = argv[k].clone();
        k += 1;
        if !s.starts_with("--") || s == "--" {
            pos.push(s);
            continue;
        }
        let (key, inline) = match s.split_once('=') {
            Some((x, y)) => (x.to_string(), Some(y.to_string())),
            None => (s.clone(), None),
        };
        if key == "--laptop" {
            a.laptop = true;
            continue;
        }
        let v = match inline {
            Some(v) => v,
            None if k < argv.len() => {
                k += 1;
                argv[k - 1].clone()
            }
            None => return Err(usage(&format!("argument {}: expected one argument", key))),
        };
        let int = |v: &str| v.parse::<i64>().map_err(|_| usage(&format!("argument {}: invalid int value: '{}'", key, v)));
        match key.as_str() {
            "--binary" => a.binary = Some(v),
            "--index" => a.index = Some(v),
            "--size" => a.size = Some(int(&v)? as u64),
            "--src" => a.src = Some(v),
            "--flags" => a.flags = Some(v),
            "--max-compiles" => a.max_compiles = int(&v)?,
            "--work" => a.work = v,
            _ => return Err(usage(&format!("unrecognized arguments: {}", key))),
        }
    }
    if pos.is_empty() {
        return Err(usage("the following arguments are required: va"));
    }
    if pos.len() > 1 {
        return Err(usage(&format!("unrecognized arguments: {}", pos[1..].join(" "))));
    }
    a.va = Some(pos[0].clone());
    Ok(a)
}

/// the traceback's last line for an exception raised inside lift2il64 (imported, so module-qualified)
pub fn imported_exc(e: &crate::lifter::LErr) -> String {
    if e.kind == "Unsupported" { format!("lift2il64.Unsupported: {}", e.msg) } else { exc_line(e) }
}

pub fn tb(line: &str) -> i32 {
    eprintln!("Traceback (most recent call last):");
    eprintln!("{}", line);
    1
}

/// `c2scope regfix64 VA [--binary EXE] [--index F] [--size N] [--src F] [--flags A,B] [--max-compiles N] [--work D] [--laptop]`
pub fn run(argv: Vec<String>) -> i32 {
    let a = match parse(&argv) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let vs = a.va.clone().unwrap();
    let Some(va) = u64::from_str_radix(vs.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).ok() else {
        return tb(&format!("ValueError: invalid literal for int() with base 16: '{}'", vs));
    };
    let binary = a.binary.clone().or_else(crate::binary_default);
    let img = match open_image(binary.as_deref()) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let binary = binary.unwrap();
    let ip = a.index.clone().or_else(|| std::env::var("LIFT64_INDEX").ok().filter(|s| !s.is_empty()));
    let idx = match index(&img, ip.as_deref()) {
        Ok(i) => i,
        Err(e) => return tb(&e),
    };
    let mut entry: Option<Entry> = idx.get(&va).cloned();
    if let Some(s) = a.size.filter(|&s| s != 0) {
        entry.get_or_insert_with(Default::default).size = s;
    }
    let Some(entry) = entry else {
        eprintln!("regfix64: no size for 0x{:x}: give --size", va);
        return 1;
    };
    let size = entry.size;
    let d = pjoin(&a.work, &format!("{:x}", va));
    let _ = std::fs::create_dir_all(&d);
    let func = format!("FUN_{:x}", va);
    let cfg = bench::Cfg { binary: binary.clone(), flags: None, extra: vec![], only_extra: false,
                           fp_fallback: std::env::var("LIFT64_FPFAST").ok().as_deref() == Some("1") };
    let pe = || Pe::load(&binary);
    let (mut text, flags, r) = if let Some(src) = &a.src {
        let text = match read_text(src) {
            Ok(t) => t,
            Err(e) => return tb(&e),
        };
        let flags: Vec<String> = match &a.flags {
            Some(f) if !f.is_empty() => f.split(',').map(|s| s.to_string()).collect(),
            _ => bench::flag_sets(&img, &cfg, va, Some(&entry)).into_iter().next().unwrap_or_default(),
        };
        if a.laptop {
            eprintln!("{}", LAPTOP);
            return 1;
        }
        let pe = match pe() {
            Ok(p) => p,
            Err(e) => return tb(&e),
        };
        let r = par_check(&pe, va, size, &[(text.clone(), flags.clone(), pjoin(&pjoin(&d, "start"), "c0"))]).remove(0);
        match r {
            Ok(r) => (text, flags, r),
            Err(e) => return tb(&e),
        }
    } else {
        // best_lift
        let vs = match guard(|| variants(&img, va, size)) {
            Ok(v) => v,
            Err(e) => return tb(&imported_exc(&e)),
        };
        let fls: Vec<Vec<String>> = bench::flag_sets(&img, &cfg, va, Some(&entry)).into_iter().take(2).collect();
        let lw = pjoin(&d, "lift");
        let mut combos = vec![];
        for (_, t) in vs.iter().take(4) {
            for f in &fls {
                combos.push((t.clone(), f.clone(), pjoin(&lw, &format!("v{}", combos.len()))));
            }
        }
        if a.laptop {
            eprintln!("{}", LAPTOP);
            return 1;
        }
        let pe = match pe() {
            Ok(p) => p,
            Err(e) => return tb(&e),
        };
        let mut rs = vec![];
        for x in par_check(&pe, va, size, &combos) {
            match x {
                Ok(x) => rs.push(x),
                Err(e) => return tb(&e),
            }
        }
        let mut best: Option<usize> = None;
        let mut hit = None;
        for (k, x) in rs.iter().enumerate() {
            if x.r.status == "match" {
                hit = Some(k);
                break;
            }
            if let Some(e) = x.metrics.as_ref().map(|m| m.edits) {
                if best.map_or(true, |b| e < rs[b].metrics.as_ref().unwrap().edits) {
                    best = Some(k);
                }
            }
        }
        let k = hit.or(best).unwrap_or(0);
        if rs.is_empty() {
            return tb("IndexError: list index out of range");
        }
        let r = rs.swap_remove(k);
        (combos[k].0.clone(), combos[k].1.clone(), r)
    };
    let m = r.metrics.as_ref();
    println!("start: {} edits {} shape {} mapcost {}  flags {}", r.r.status, pn(m.map(|m| m.edits)),
             pn(m.map(|m| m.edits_noreg)), pn(m.map(|m| m.mapcost)), flags.join(" "));
    if r.r.status == "match" {
        let _ = write_text(std::path::Path::new(&pjoin(&d, "match_0.cpp")), &text);
        println!("already matches");
        return 0;
    }
    let pairs: BTreeMap<String, String> = m.map(|m| m.regpairs.iter().cloned().collect()).unwrap_or_default();
    text = Regex::new(r"\bt(1\d{3})\b").unwrap().replace_all(&text, "v$1").into_owned();
    let src = pjoin(&d, "start.cpp");
    let _ = write_text(std::path::Path::new(&src), &text);
    let (got, log) = c2ncol(&src, &func, &flags);
    if got.is_empty() {
        println!("c2ncol gave no candidates:\n{}", tail(&log, 800));
        return 1;
    }
    // wanted(got, pairs)
    let gotd: BTreeMap<&str, &str> = got.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let mut want: BTreeMap<String, String> = BTreeMap::new();
    for (name, reg) in &got {
        if let Some(o) = pairs.get(reg) {
            if CALLEE_SAVED.contains(&reg.as_str()) && CALLEE_SAVED.contains(&o.as_str()) {
                want.insert(name.clone(), o.clone());
            }
        }
    }
    let moves: Vec<(&String, &String)> = want.iter().filter(|(k, v)| gotd[k.as_str()] != v.as_str()).collect();
    println!("ours -> original registers: {}", pairs.iter().filter(|(k, v)| k != v).map(|(k, v)| format!("{}->{}", k, v))
        .collect::<Vec<_>>().join(", "));
    let mv: Vec<String> = moves.iter().map(|(k, v)| format!("{} {}->{}", k, gotd[k.as_str()], v)).collect();
    println!("variables to move: {}", if mv.is_empty() { "none".to_string() } else { mv.join(", ") });
    if moves.is_empty() {
        frame_report(&img, &binary, va, size, &src, &func, &flags);
        return 1;
    }
    // realize.py's x64 path: this binary's `realize` (crates/realize, agent M)
    let keep = pjoin(&d, "rz");
    let spec = want.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(",");
    let mut ua: Vec<String> = ["realize", "--from-ncol", &src, "--func", &func, "--want-regs", &spec, "--max-compiles"]
        .iter().map(|s| s.to_string()).collect();
    ua.extend([a.max_compiles.to_string(), "--keep".into(), keep.clone(), "--c2".into(), "17.00".into(), "--".into()]);
    ua.extend(flags.iter().cloned());
    let (o, e) = me(&ua);
    let out = o + &e;
    println!("{}", tail(&out.lines().filter(|l| !l.contains("not ported")).collect::<Vec<_>>().join("\n"), 1500));
    // sorted(glob(keep/v*/v*.cpp)): os.sep joins, sorted as strings
    let mut vs: Vec<(String, String)> = vec![];
    for dd in std::fs::read_dir(&keep).into_iter().flatten().flatten() {
        let dn = dd.file_name().to_string_lossy().into_owned();
        if !dn.starts_with('v') || !dd.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(dd.path()).into_iter().flatten().flatten() {
            let fname = f.file_name().to_string_lossy().into_owned();
            if fname.starts_with('v') && fname.ends_with(".cpp") {
                vs.push((pjoin(&pjoin(&keep, &dn), &fname), fname));
            }
        }
    }
    vs.sort();
    if vs.is_empty() {
        return 1;
    }
    let mut texts = vec![];
    for (p, _) in &vs {
        match read_text(p) {
            Ok(t) => texts.push(t),
            Err(e) => return tb(&e),
        }
    }
    let pe = match pe() {
        Ok(p) => p,
        Err(e) => return tb(&e),
    };
    let vw = pjoin(&d, "verify");
    let jobs: Vec<(String, Vec<String>, String)> = texts.iter().enumerate()
        .map(|(n, t)| (t.clone(), flags.clone(), pjoin(&vw, &format!("c{}", n)))).collect();
    let mut n = 0;
    for (((_, base), t), x) in vs.iter().zip(&texts).zip(par_check(&pe, va, size, &jobs)) {
        let x = match x {
            Ok(x) => x,
            Err(e) => return tb(&e),
        };
        if x.r.status == "match" {
            n += 1;
            let dst = pjoin(&d, &format!("match_{}.cpp", n));
            let _ = write_text(std::path::Path::new(&dst), t);
            println!("MATCH {} -> {}", base, dst);
        } else {
            let m = x.metrics.as_ref();
            println!("{}: {} edits {} shape {}", base, x.r.status, pn(m.map(|m| m.edits)), pn(m.map(|m| m.edits_noreg)));
        }
    }
    if n > 0 { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// item 4d: c2ncol and the slots trace run as this binary's ported commands, not `uv run tools/*.py`
    #[test]
    fn ported_commands() {
        let f = vec!["/O2".to_string()];
        assert_eq!(c2ncol_args("s.cpp", "FUN_1", &f).join(" "), "c2ncol s.cpp --func FUN_1 --c2 17.00 -- /O2");
        assert_eq!(slots_args("o.s", "s.cpp", "FUN_1", &f).join(" "),
                   "slots trace s.cpp --func FUN_1 --orig o.s --search --c2 17.00 -- /O2");
        let Some(img) = crate::test_image() else { return };
        assert_eq!(orig_s(&img, 0x14175b320, 92).lines().last(), Some("14175b37b ret "));
    }
}
