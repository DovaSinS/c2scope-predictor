//! judge.py's command line: SRC / --listing, export, mutants, hints, run, one.

use crate::judge::*;
use crate::pyv::*;
use il2c::argp::{self, Parser};
use indexmap::IndexMap;
use regex::Regex;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use trace::pyjson::{dumps, parse, J};

const PY: &str = include_str!("../../../../judge.py");

fn doc() -> &'static str {
    let a = PY.find("\"\"\"").unwrap() + 3;
    let b = PY[a..].find("\"\"\"").unwrap() + a;
    &PY[a..b]
}

const ADDR_LO: i128 = 0x00400000;
const ADDR_HI: i128 = 0x04000000;

fn addr_range(va0: Option<i64>) -> (i128, i128) {
    match va0 {
        Some(v) if (v as i128) >= ADDR_HI => {
            let b = (v as i128) & 0xff000000;
            (b, b + 0x04000000)
        }
        _ => (ADDR_LO, ADDR_HI),
    }
}

fn read_listing(asm: &str, func: &str) -> c2core::listing::Instrs {
    match c2core::listing::listing_instrs(std::path::Path::new(asm), func, false) {
        Ok(x) => x,
        Err(e) if e.ends_with("PROC not in the listing") => crash("KeyError", &py_str_repr(&e)),
        Err(_) => crash("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", py_str_repr(asm))),
    }
}

fn read_orig(path: &str) -> c2core::listing::Instrs {
    match c2core::listing::orig_instrs(std::path::Path::new(path), false) {
        Ok(x) => {
            if let Some(k) = c2core::listing::listing_overrun(&x.raw) {
                let nx = &x.raw[k + 1].0;
                eprintln!("warning: {} runs past the function's end: a ret at instruction {} is followed by {} ({} of {} instructions are another function or padding; bdiff and alignment score against them). Regenerate the listing for this function's size.",
                          path, k, if nx != "push" { nx.as_str() } else { "a new prologue" }, x.raw.len() - k - 1, x.raw.len());
            }
            x
        }
        Err(_) => crash("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", py_str_repr(path))),
    }
}

/// judge_files(asm, func, orig_s, show_pairs, frame_objects)
pub fn judge_files(asm: &str, func: &str, orig_s: &str, show_pairs: bool, fobj: bool) -> J {
    let lst = read_listing(asm, func);
    let org = read_orig(orig_s);
    let ours = match catch(|| ours_instrs(&lst)) {
        Ok(x) => x,
        Err(PyExc::Unknown(m)) => {
            let mut r = J::obj();
            r.set("verdict", J::Str("UNKNOWN".into()));
            r.set("reason", J::Str(m));
            return r;
        }
        Err(e) => raise(e),
    };
    let (lo, hi) = addr_range(org.va0);
    let org_ins = orig_instrs(&org);
    let o = JudgeOpts { func: Some(func), image: Some((lo, hi.max(lo + 0x10000000))), show_pairs, budget: 2000000, known: IndexMap::new(),
                        frame: Some(frame_objects(asm, func)), frame_objects: fobj, listing: true };
    judge_pair(&ours, &org_ins, &o)
}

fn load_symbols(paths: &[String]) -> IndexMap<String, i128> {
    let re = Regex::new(r"^\s*(?:0x)?([0-9a-fA-F]{6,8})\s+([?@_A-Za-z$][^\s#]*)").unwrap();
    let mut out = IndexMap::new();
    for p in paths {
        let files: Vec<String> = if std::path::Path::new(p).is_dir() {
            let mut v = Vec::new();
            fn walk(d: &std::path::Path, base: &str, v: &mut Vec<String>) {
                if let Ok(rd) = std::fs::read_dir(d) {
                    for e in rd.flatten() {
                        let path = e.path();
                        let name = e.file_name().to_string_lossy().to_string();
                        let full = format!("{}\\{}", base, name);
                        if path.is_dir() {
                            walk(&path, &full, v);
                        } else if name.ends_with(".txt") {
                            v.push(full);
                        }
                    }
                }
            }
            walk(std::path::Path::new(p), p.trim_end_matches(['/', '\\']), &mut v);
            v.sort();
            v
        } else {
            vec![p.clone()]
        };
        for f in files {
            let text = std::fs::read(&f).map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_else(|_| crash("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", py_str_repr(&f))));
            for ln in crate::splitlines(&text) {
                if let Some(m) = re.captures(ln) {
                    out.entry(m[2].to_string()).or_insert(i128::from_str_radix(&m[1], 16).unwrap());
                }
            }
        }
    }
    out
}

fn ji(v: i128) -> J {
    J::Int(v as i64)
}

/// export_row(r, symbols)
fn export_row(r: &J, symbols: Option<&IndexMap<String, i128>>) -> J {
    let mut job = J::obj();
    job.set("id", r.get("id").cloned().unwrap_or(J::Null));
    job.set("func", r.get("func").cloned().unwrap_or(J::Null));
    let jobc = std::cell::RefCell::new(job);
    let res = catch(|| {
        let get = |k: &str| r.get(k).and_then(|x| x.as_str()).map(String::from).unwrap_or_else(|| crash("KeyError", &py_str_repr(k)));
        let (asm, func, origp) = (get("asm"), get("func"), get("orig"));
        let lst = read_listing(&asm, &func);
        let org = read_orig(&origp);
        let (lo, hi) = addr_range(org.va0);
        jobc.borrow_mut().set("image", J::List(vec![ji(lo), ji(hi.max(lo + 0x10000000))]));
        let ours = ours_instrs(&lst);
        let ol: Vec<J> = ours.iter().map(|i| J::List(vec![ji(i.addr), J::Str(i.mn.clone()), J::Str(i.ops.clone()),
            match &i.sym { Some((n, a, b)) => J::List(vec![J::Str(n.pstr()), J::Bool(*a), J::Bool(*b)]), None => J::Null }, J::Str(i.text.clone())])).collect();
        jobc.borrow_mut().set("ours", J::List(ol));
        let fr = frame_objects(&asm, &func);
        jobc.borrow_mut().set("frame", J::List(fr.iter().map(|(n, v, sz, e)| J::List(vec![J::Str(n.clone()), ji(*v), ji(*sz), J::Bool(*e)])).collect()));
        let oi = orig_instrs(&org);
        jobc.borrow_mut().set("orig", J::List(oi.iter().map(|i| J::List(vec![ji(i.addr), J::Str(i.mn.clone()), J::Str(i.ops.clone())])).collect()));
        if let Some(sy) = symbols {
            // ponytail: first-use order; judge.py iterates a set of names (hash-seed order)
            let mut known = J::obj();
            for i in &ours {
                if let Some((n, _, _)) = &i.sym {
                    if let Some(v) = sy.get(&n.pstr()) {
                        known.set(&n.pstr(), ji(*v));
                    }
                }
            }
            jobc.borrow_mut().set("known", known);
        }
    });
    let mut job = jobc.into_inner();
    match res {
        Ok(()) => {}
        Err(PyExc::Unknown(m)) => {
            job.set("verdict", J::Str("UNKNOWN".into()));
            job.set("reason", J::Str(m));
        }
        Err(PyExc::Crash(t, m)) => {
            job.set("verdict", J::Str("ERROR".into()));
            job.set("reason", J::Str(format!("{}: {}", t, m)));
        }
        Err(PyExc::Recursion) => {
            job.set("verdict", J::Str("ERROR".into()));
            job.set("reason", J::Str("RecursionError: maximum recursion depth exceeded".into()));
        }
        Err(e) => raise(e),
    }
    job
}

fn jstr(j: &J) -> String {
    match j {
        J::Str(x) => x.clone(),
        J::Int(v) => v.to_string(),
        other => dumps(other, None),
    }
}

/// judge_job(job, budget)
pub fn judge_job(job: &J, budget: i64, fobj: bool) -> J {
    let id = job.get("id").cloned().unwrap_or(J::Null);
    if job.has("verdict") {
        let mut r = J::obj();
        r.set("id", id);
        r.set("verdict", job.get("verdict").cloned().unwrap());
        r.set("reason", job.get("reason").cloned().unwrap_or_else(|| crash("KeyError", "'reason'")));
        return r;
    }
    let key = |k: &str| job.get(k).unwrap_or_else(|| crash("KeyError", &py_str_repr(k)));
    let ours: Vec<Ins> = key("ours").list().iter().map(|x| {
        let l = x.list();
        let sym = match l.get(3) {
            Some(J::List(v)) if !v.is_empty() => Some((
                match &v[0] { J::Str(n) => s(n), J::Int(k) => i(*k as i128), _ => V::N },
                v.get(1).map_or(false, |b| b.truthy()), v.get(2).map_or(false, |b| b.truthy()))),
            _ => None,
        };
        let text = if l.len() > 4 { jstr(&l[4]) } else { format!("{} {}", jstr(&l[1]), jstr(&l[2])) };
        Ins { addr: l[0].as_i64().unwrap_or(0) as i128, mn: jstr(&l[1]), ops: jstr(&l[2]), sym, text }
    }).collect();
    let orig: Vec<Ins> = key("orig").list().iter().map(|x| {
        let l = x.list();
        Ins { addr: l[0].as_i64().unwrap_or(0) as i128, mn: jstr(&l[1]), ops: jstr(&l[2]), sym: None, text: format!("{} {}", jstr(&l[1]), jstr(&l[2])) }
    }).collect();
    set_recursion_limit(20000);
    let im = key("image").list();
    let mut known = IndexMap::new();
    if let Some(J::Obj(k)) = job.get("known") {
        for (n, v) in k {
            known.insert(n.clone(), v.as_i64().unwrap_or(0) as i128);
        }
    }
    let frame: Option<Frame4> = match job.get("frame") {
        Some(J::List(v)) => Some(v.iter().map(|x| {
            let l = x.list();
            (jstr(&l[0]), l[1].as_i64().unwrap_or(0) as i128, l[2].as_i64().unwrap_or(0) as i128, l[3].truthy())
        }).collect()),
        _ => None,
    };
    let fo = fobj || job.get("frame_objects").map_or(false, |x| x.truthy());
    let func = match job.get("func") { Some(J::Str(x)) => Some(x.clone()), _ => None };
    let o = JudgeOpts { func: func.as_deref(), image: Some((im[0].as_i64().unwrap() as i128, im[1].as_i64().unwrap() as i128)), show_pairs: false,
                        budget, known, frame, frame_objects: fo, listing: true };
    let mut res = judge_pair(&ours, &orig, &o);
    res.set("id", id);
    res
}

fn split_ops_j(s_: &str) -> Vec<String> {
    split_ops(s_)
}

fn inv(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "je" => "jne", "jne" => "je", "jl" => "jge", "jge" => "jl", "jle" => "jg", "jg" => "jle", "jb" => "jae", "jae" => "jb",
        "jbe" => "ja", "ja" => "jbe", "js" => "jns", "jns" => "js", "jp" => "jnp", "jnp" => "jp",
        _ => return None,
    })
}

/// mutants(job, per_kind=3)
fn mutants(job: &J) -> Vec<J> {
    let per_kind = 3usize;
    let orig = job.get("orig").unwrap().list().clone();
    let image = job.get("image").unwrap().list();
    let (ilo, ihi) = (image[0].as_i64().unwrap() as i128, image[1].as_i64().unwrap() as i128);
    let mut by: std::collections::BTreeMap<&str, Vec<(usize, Option<J>)>> = Default::default();
    let imm_re = Regex::new(r"^(?:0x[0-9a-f]+|\d+)$").unwrap();
    let disp_re = Regex::new(r"\[([^\]]*?)([+-]\s*)(0x[0-9a-f]+|\d+)\]").unwrap();
    for (k, e) in orig.iter().enumerate() {
        let l = e.list();
        let (a, mn, ops) = (l[0].clone(), jstr(&l[1]), jstr(&l[2]));
        let o = split_ops_j(&ops);
        if let Some(x) = inv(&mn) {
            by.entry("jcc").or_default().push((k, Some(J::List(vec![a.clone(), J::Str(x.into()), J::Str(ops.clone())]))));
        }
        if !matches!(mn.as_str(), "call" | "ret" | "push" | "pop") && !mn.starts_with('j') && o.len() == 2 && o[0] != "esp" && imm_re.is_match(o[1].trim()) && {
            let v = num(&o[1]);
            !(ilo <= v && v < ihi)
        } {
            by.entry("imm").or_default().push((k, Some(J::List(vec![a.clone(), J::Str(mn.clone()), J::Str(format!("{}, {}", o[0], hx((num(&o[1]) + 1) & M32)))]))));
        }
        if let Some(m) = disp_re.captures(&ops) {
            if !m[1].contains("esp") && !m[1].contains("ebp") && mn != "lea" {
                let d = num(&m[3]) + 4;
                let g = m.get(3).unwrap();
                by.entry("disp").or_default().push((k, Some(J::List(vec![a.clone(), J::Str(mn.clone()), J::Str(format!("{}{}{}", &ops[..g.start()], hx(d), &ops[g.end()..]))]))));
            }
        }
        if matches!(mn.as_str(), "mov" | "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "shl" | "sar" | "shr" | "imul") && !ops.contains("esp") {
            by.entry("drop").or_default().push((k, None));
        }
        let nxt = if k + 1 < orig.len() { jstr(&orig[k + 1].list()[1]) } else { String::new() };
        if (mn == "sub" || mn == "cmp") && o.len() == 2 && o.iter().all(|x| fam(x.trim()).is_some()) && o[0] != o[1] && nxt != "je" && nxt != "jne" {
            by.entry("swap").or_default().push((k, Some(J::List(vec![a.clone(), J::Str(mn.clone()), J::Str(format!("{}, {}", o[1], o[0]))]))));
        }
    }
    let mut out = Vec::new();
    for (kind, cands) in by {
        let step = std::cmp::max(1, cands.len() / per_kind);
        for (n, (k, rep)) in cands.iter().step_by(step).take(per_kind).enumerate() {
            let mut m = job.clone();
            m.set("id", J::Str(format!("{}#{}{}", jstr(job.get("id").unwrap()), kind, n)));
            let mut no = orig.clone();
            match rep {
                None => {
                    no.remove(*k);
                }
                Some(r) => no[*k] = r.clone(),
            }
            m.set("orig", J::List(no));
            let ol = orig[*k].list();
            let mut mu = J::obj();
            mu.set("kind", J::Str(kind.into()));
            mu.set("at", ol[0].clone());
            mu.set("was", J::Str(format!("{} {}", jstr(&ol[1]), jstr(&ol[2]))));
            m.set("mutant", mu);
            out.push(m);
        }
    }
    out
}

fn read_text(p: &str) -> String {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|_| crash("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", py_str_repr(p))))
}

fn run_one_proc(line: &str, budget: i64, timeout: u64) -> J {
    let jid = parse(line).ok().and_then(|j| j.get("id").cloned()).unwrap_or(J::Null);
    let exe = std::env::current_exe().unwrap();
    let mut ch = std::process::Command::new(exe)
        .args(["judge", "one", "--budget", &budget.to_string()])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .spawn().unwrap();
    let mut sin = ch.stdin.take().unwrap();
    let data = line.to_string();
    let w = std::thread::spawn(move || {
        let _ = sin.write_all(data.as_bytes());
    });
    let mut so = ch.stdout.take().unwrap();
    let mut se = ch.stderr.take().unwrap();
    let ro = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let re_ = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let t0 = std::time::Instant::now();
    let status = loop {
        if let Some(st) = ch.try_wait().unwrap() {
            break Some(st);
        }
        if t0.elapsed().as_secs_f64() > timeout as f64 {
            let _ = ch.kill();
            let _ = ch.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let _ = w.join();
    let out = String::from_utf8_lossy(&ro.join().unwrap()).into_owned();
    let err = String::from_utf8_lossy(&re_.join().unwrap()).into_owned();
    let mut r = J::obj();
    match status {
        None => {
            r.set("id", jid);
            r.set("verdict", J::Str("UNKNOWN".into()));
            r.set("reason", J::Str(format!("timeout ({} s)", timeout)));
        }
        Some(st) if st.success() && !out.trim().is_empty() => return parse(&out).unwrap(),
        Some(_) => {
            r.set("id", jid);
            r.set("verdict", J::Str("ERROR".into()));
            let e = if err.is_empty() { "no output".to_string() } else { err.replace("\r\n", "\n") };
            let c: Vec<char> = e.chars().collect();
            r.set("reason", J::Str(c[c.len().saturating_sub(300)..].iter().collect()));
        }
    }
    r
}

fn run_jobs(path: &str, out: &str, jobs: i64, timeout: i64, budget: i64) {
    let text = read_text(path);
    let lines: Vec<String> = crate::splitlines(&text).into_iter().filter(|l| !l.trim().is_empty()).map(String::from).collect();
    std::fs::write(out, "").unwrap();
    let todo = Arc::new(Mutex::new(lines.into_iter().collect::<std::collections::VecDeque<_>>()));
    let res = Arc::new(Mutex::new(Vec::<String>::new()));
    let ts: Vec<_> = (0..jobs.max(0)).map(|_| {
        let (todo, res, out) = (todo.clone(), res.clone(), out.to_string());
        std::thread::spawn(move || loop {
            let Some(line) = todo.lock().unwrap().pop_front() else { return };
            let r = run_one_proc(&line, budget, timeout.max(0) as u64);
            let v = r.get("verdict").map(jstr).unwrap_or_default();
            let mut g = res.lock().unwrap();
            g.push(v);
            let mut f = std::fs::OpenOptions::new().append(true).open(&out).unwrap();
            writeln!(f, "{}", dumps(&r, None)).unwrap();
        })
    }).collect();
    for t in ts {
        t.join().unwrap();
    }
    let mut c: std::collections::BTreeMap<String, usize> = Default::default();
    for v in res.lock().unwrap().iter() {
        *c.entry(v.clone()).or_default() += 1;
    }
    println!("{}", c.iter().map(|(k, v)| format!("{} {}", k, v)).collect::<Vec<_>>().join(" "));
}

fn sub_parser(prog: &'static str, usage: &str, help: &str, args: Vec<argp::Arg>) -> Parser {
    Parser { prog, usage: usage.into(), help: help.into(), args }
}

fn py_traceback(e: &PyExc) -> String {
    match e {
        PyExc::Crash(t, m) => format!("Traceback (most recent call last):\n  (c2scope judge)\n{}: {}", t, m),
        PyExc::Unknown(m) => format!("Traceback (most recent call last):\n  (c2scope judge)\njudge.Unknown: {}", m),
        PyExc::Verdict(k, m) => format!("Traceback (most recent call last):\n  (c2scope judge)\njudge.Verdict: ('{}', {})", k, py_str_repr(m)),
        PyExc::Recursion => "Traceback (most recent call last):\n  (c2scope judge)\nRecursionError: maximum recursion depth exceeded".into(),
    }
}

/// `c2scope judge ARGS` = judge.py ARGS
pub fn run(argv: Vec<String>) -> i32 {
    quiet_panics();
    // deep expressions: the Python's recursion limit is emulated; the Rust stack must hold that depth
    let h = std::thread::Builder::new().stack_size(1 << 30).spawn(move || catch(|| main(argv))).unwrap();
    match h.join().unwrap() {
        Ok(rc) => rc,
        Err(e) => {
            let _ = std::io::stdout().flush();
            eprintln!("{}", py_traceback(&e));
            1
        }
    }
}

fn main(mut argv: Vec<String>) -> i32 {
    let a0 = argv.first().cloned().unwrap_or_default();
    if a0 == "mutants" {
        let p = sub_parser("judge.py mutants", "usage: judge.py mutants [-h] [--ids IDS] -o O jobs_file\n",
            "usage: judge.py mutants [-h] [--ids IDS] -o O jobs_file\n\npositional arguments:\n  jobs_file\n\noptions:\n  -h, --help  show this help message and exit\n  --ids IDS   file of job ids to mutate (default: all)\n  -o O\n",
            vec![argp::pos("jobs_file"), argp::opt(&["--ids"], "ids"), argp::opt(&["-o"], "o").req()]);
        let a = p.parse(&argv[1..]);
        let ids: Option<std::collections::HashSet<String>> = a.get("ids").map(|f| read_text(f).split_whitespace().map(String::from).collect());
        let mut n = 0;
        let mut out = String::new();
        let text = read_text(a.get("jobs_file").unwrap());
        for l in crate::splitlines(&text) {
            let j = parse(l).unwrap_or_else(|e| crash("json.decoder.JSONDecodeError", &e));
            if j.has("verdict") || ids.as_ref().map_or(false, |s_| !s_.contains(&jstr(j.get("id").unwrap()))) {
                continue;
            }
            for m in mutants(&j) {
                out.push_str(&dumps(&m, None));
                out.push('\n');
                n += 1;
            }
        }
        std::fs::write(a.get("o").unwrap(), out).unwrap();
        println!("{} mutants", n);
        return 0;
    }
    if a0 == "export" {
        let p = sub_parser("judge.py export", "usage: judge.py export [-h] -o O [--symbols SYMBOLS] rows\n",
            "usage: judge.py export [-h] -o O [--symbols SYMBOLS] rows\n\npositional arguments:\n  rows\n\noptions:\n  -h, --help         show this help message and exit\n  -o O\n  --symbols SYMBOLS  PROJECT=PATH: a project's symbol file or directory (`VA\n                     name` lines), for the rows of that project (id prefix\n                     `PROJECT_` or the row's `game`): anchors the pairing of\n                     our symbols with the original's addresses. A bare PATH\n                     applies to every row\n",
            vec![argp::pos("rows"), argp::opt(&["-o"], "o").req(), argp::opt(&["--symbols"], "symbols").append()]);
        let a = p.parse(&argv[1..]);
        let mut maps: IndexMap<String, Vec<String>> = IndexMap::new();
        for x in a.list("symbols") {
            let (proj, path) = if x.contains('=') && !std::path::Path::new(&x).exists() {
                let k = x.rfind('=').unwrap();
                (x[..k].to_string(), x[k + 1..].to_string())
            } else {
                (String::new(), x.clone())
            };
            maps.entry(proj).or_default().push(path);
        }
        let syms: IndexMap<String, IndexMap<String, i128>> = maps.iter().map(|(k, v)| (k.clone(), load_symbols(v))).collect();
        let text = read_text(a.get("rows").unwrap());
        let mut out = std::fs::File::create(a.get("o").unwrap()).unwrap();
        for l in crate::splitlines(&text) {
            if l.trim().is_empty() {
                continue;
            }
            let r = parse(l).unwrap_or_else(|e| crash("json.decoder.JSONDecodeError", &e));
            let proj = match r.get("game") {
                Some(g) if g.truthy() => jstr(g),
                _ => jstr(r.get("id").unwrap_or_else(|| crash("KeyError", "'id'"))).split('_').next().unwrap().to_string(),
            };
            let mut m = syms.get("").cloned().unwrap_or_default();
            for (k, v) in syms.get(&proj).cloned().unwrap_or_default() {
                m.insert(k, v);
            }
            let job = export_row(&r, if m.is_empty() { None } else { Some(&m) });
            writeln!(out, "{}", dumps(&job, None)).unwrap();
        }
        return 0;
    }
    if a0 == "run" {
        let p = sub_parser("judge.py run", "usage: judge.py run [-h] -o O [--jobs JOBS] [--timeout TIMEOUT]\n                    [--budget BUDGET]\n                    jobs_file\n",
            "usage: judge.py run [-h] -o O [--jobs JOBS] [--timeout TIMEOUT]\n                    [--budget BUDGET]\n                    jobs_file\n\npositional arguments:\n  jobs_file\n\noptions:\n  -h, --help         show this help message and exit\n  -o O\n  --jobs JOBS\n  --timeout TIMEOUT\n  --budget BUDGET\n",
            vec![argp::pos("jobs_file"), argp::opt(&["-o"], "o").req(), argp::opt(&["--jobs"], "jobs").int(Some(4)),
                 argp::opt(&["--timeout"], "timeout").int(Some(300)), argp::opt(&["--budget"], "budget").int(Some(2000000))]);
        let a = p.parse(&argv[1..]);
        run_jobs(a.get("jobs_file").unwrap(), a.get("o").unwrap(), a.int("jobs"), a.int("timeout"), a.int("budget"));
        return 0;
    }
    if a0 == "hints" {
        let p = sub_parser("judge.py hints", "usage: judge.py hints [-h] --out OUT [--project PROJECT] results\n",
            "usage: judge.py hints [-h] --out OUT [--project PROJECT] results\n\npositional arguments:\n  results            judge.py run output (each line carries `hints`)\n\noptions:\n  -h, --help         show this help message and exit\n  --out OUT          directory: one <va>.json per row\n  --project PROJECT  only rows of this project (id prefix PROJECT_)\n",
            vec![argp::pos("results"), argp::opt(&["--out"], "out").req(), argp::opt(&["--project"], "project")]);
        let a = p.parse(&argv[1..]);
        let outd = a.get("out").unwrap().to_string();
        std::fs::create_dir_all(&outd).unwrap();
        let mut n = 0;
        let text = read_text(a.get("results").unwrap());
        for l in crate::splitlines(&text) {
            let r = parse(l).unwrap_or_else(|e| crash("json.decoder.JSONDecodeError", &e));
            let id = jstr(r.get("id").unwrap());
            let (proj, hexva) = match id.find('_') {
                Some(k) => (id[..k].to_string(), id[k + 1..].to_string()),
                None => (id.clone(), String::new()),
            };
            let h = r.get("hints");
            if !h.map_or(false, |x| x.truthy()) || a.get("project").map_or(false, |p_| p_ != proj) {
                continue;
            }
            let mut o = J::obj();
            let v = hexva.trim_start_matches('0');
            o.set("va", J::Str(format!("0x{}", if v.is_empty() { "0" } else { v })));
            o.set("verdict", r.get("verdict").cloned().unwrap());
            if let Some(J::Obj(m)) = h {
                for (k, v) in m {
                    o.set(k, v.clone());
                }
            }
            let name = if hexva.is_empty() { id.clone() } else { hexva.clone() };
            std::fs::write(format!("{}/{}.json", outd, name), dumps(&o, Some(1))).unwrap();
            n += 1;
        }
        println!("{} hint files in {}", n, outd);
        return 0;
    }
    if a0 == "one" {
        let budget = if argv.len() > 2 && argv[1] == "--budget" { argp::py_int(&argv[2], false).unwrap_or_else(|| crash("ValueError", "invalid literal for int()")) } else { 2000000 };
        let mut t = String::new();
        std::io::stdin().read_to_string(&mut t).unwrap();
        let job = parse(&t).unwrap_or_else(|e| crash("json.decoder.JSONDecodeError", &e));
        println!("{}", dumps(&judge_job(&job, budget, false), None));
        return 0;
    }
    let mut cl: Vec<String> = Vec::new();
    if let Some(k) = argv.iter().position(|x| x == "--") {
        cl = argv[k + 1..].to_vec();
        argv.truncate(k);
    }
    let mut sel: Option<String> = None;
    if let Some(k) = argv.iter().position(|x| x == "--c2") {
        sel = Some(argv.get(k + 1).cloned().unwrap_or_default());
        let e = (k + 2).min(argv.len());
        argv.drain(k..e);
    }
    let b = c2core::Build::select(sel.as_deref());
    if b.get("arch").and_then(|x| x.as_str()) == Some("x64") {
        eprintln!("judge: x86-only equivalence for now; {} is x64 (no judge on x64 yet: docs/c2/port-1700.md)", b.name);
        return 1;
    }
    let usage = format!("usage: {}\n", doc().replace("\r\n", "\n").trim());
    let p = Parser { prog: "judge.py", usage: usage.clone(), help: format!("{}\npositional arguments:\n  src\n\noptions:\n  -h, --help        show this help message and exit\n  --func FUNC\n  --asm-vs ASM_VS\n  --listing LISTING\n  --show\n  --frame-objects   experimental pass 2: only escaped listing objects' bytes\n                    are memory (not sound: section 4)\n", usage),
        args: vec![argp::pos_opt("src"), argp::opt(&["--func"], "func").req(), argp::opt(&["--asm-vs"], "asm_vs").req(), argp::opt(&["--listing"], "listing"),
                   argp::flag(&["--show"], "show"), argp::flag(&["--frame-objects"], "frame_objects")] };
    let a = p.parse(&argv);
    let _ = cl;
    let Some(asm) = a.get("listing").map(String::from) else {
        // compile_listing: a traced x86 compile with /FAsc (c2regs' hooks); no traced x86 toolchain to test it here
        eprintln!("judge: not ported: x86 path (compiling SRC with the traced x86 c2); compile with /FAsc and pass --listing OURS.asm, or use tools/judge.py");
        return 1;
    };
    set_recursion_limit(1000);
    let res = judge_files(&asm, a.get("func").unwrap(), a.get("asm_vs").unwrap(), a.flag("show"), a.flag("frame_objects"));
    let g = |k: &str| res.get(k).map(jstr).unwrap_or_default();
    let un = res.get("unanchored").and_then(|x| x.as_i64()).unwrap_or(0);
    println!("{}: {}{}", g("verdict"), g("reason"), if un != 0 { format!("; {} symbol pairings assumed (no project map entry: --show)", un) } else { String::new() });
    if a.flag("show") {
        if let Some(J::Obj(m)) = res.get("symbols") {
            let mut v: Vec<(&String, &J)> = m.iter().collect();
            v.sort_by(|x, y| x.0.cmp(y.0));
            for (k, v) in v {
                println!("  {} = {}", k, jstr(v));
            }
        }
    }
    if g("verdict") == "EQUIVALENT" { 0 } else { 1 }
}
