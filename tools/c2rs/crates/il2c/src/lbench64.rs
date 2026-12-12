//! tools/lbench64.py: a fixed bench of functions for x64 lifter work (make / run / show / compare), on crates/lift64
//! (variants, flag_sets, check_sets: lift2il64.check with one flag set, x64check, x64metrics).
//!
//! Not ported: --laptop (tools/laptop64.py's remote compile machine): NotImplementedError. `make` without --from picks
//! from lift64's index, which (unlike lift2il64.py's) counts a .pdata function's chained parts in its size
//! (agent_f.log): give --index or --from for Python's picks.

use crate::argp::*;
use lift2il::py::raise;
use lift64::bench::{self, Mt};
use std::path::{Path, PathBuf};
use trace::pyjson::{dumps, J};

fn work() -> PathBuf {
    crate::w8::root().join("work").join("lbench64")
}

fn parser() -> Parser {
    let usage = "usage: lbench64.py [-h] [--binary BINARY] [--index INDEX] [--from SRC]
                   [--min MIN] [--max MAX] [--count COUNT] [--seed SEED]
                   [--tag TAG] [--jobs JOBS] [--set SET] [--vs VS] [--laptop]
                   {make,run,show,compare} name [other]
";
    Parser {
        prog: "lbench64.py",
        usage: usage.into(),
        help: format!("{}
positional arguments:
  {{make,run,show,compare}}
  name
  other

options:
  -h, --help            show this help message and exit
  --binary BINARY
  --index INDEX
  --from SRC            JSON list of [address, size] to pick from (make)
  --min MIN
  --max MAX
  --count COUNT
  --seed SEED
  --tag TAG
  --jobs JOBS
  --set SET             NAME=VALUE: a lift2il64 module default, e.g. RETVAR=1
  --vs VS               lifter variants tried per function
  --laptop              compile on the Windows compile machine
                        (tools/laptop64.py)
", usage),
        args: vec![pos("cmd").choices(&["make", "run", "show", "compare"]), pos("name"), pos_opt("other"), opt(&["--binary"], "binary"),
                   opt(&["--index"], "index"), opt(&["--from"], "src"), opt(&["--min"], "min").int(Some(200)), opt(&["--max"], "max").int(Some(1200)),
                   opt(&["--count"], "count").int(Some(300)), opt(&["--seed"], "seed").int(Some(7)), opt(&["--tag"], "tag").dflt("base"),
                   opt(&["--jobs"], "jobs").int(Some(6)), opt(&["--set"], "set"), opt(&["--vs"], "vs").int(Some(2)), flag(&["--laptop"], "laptop")],
    }
}

fn load(p: &Path) -> J {
    let ps = p.to_string_lossy().into_owned();
    crate::json_loads(&crate::read_text(&ps).unwrap_or_else(|_| crate::no_file(&ps)))
}

fn img_or_raise(binary: Option<&str>) -> lift64::img::Image {
    lift64::open_image(binary).unwrap_or_else(|e| raise("RuntimeError", e))
}

fn make(name: &str, lo: i64, hi: i64, count: i64, seed: i64, src: Option<&str>, binary: Option<&str>, index: Option<&str>) {
    let mut fs: Vec<J> = match src {
        Some(p) => load(Path::new(p)).list().iter().filter(|x| {
            let s_ = x.list().get(1).and_then(|v| v.as_i64()).unwrap_or(0);
            lo <= s_ && s_ <= hi
        }).cloned().collect(),
        None => {
            let img = img_or_raise(binary);
            let idx = lift64::index(&img, index).unwrap_or_else(|e| raise("RuntimeError", e));
            let mut v: Vec<(String, i64)> = idx.iter().filter(|(_, e)| lo <= e.size as i64 && e.size as i64 <= hi)
                .map(|(va, e)| (format!("0x{:x}", va), e.size as i64)).collect();
            v.sort();
            v.into_iter().map(|(a, s_)| J::List(vec![J::Str(a), J::Int(s_)])).collect()
        }
    };
    Mt::new(seed).shuffle(&mut fs);
    let _ = std::fs::create_dir_all(work());
    let n = (count.max(0) as usize).min(fs.len());
    let p = work().join(format!("{}.json", name)).to_string_lossy().into_owned();
    crate::write_text(&p, &dumps(&J::List(fs[..n].to_vec()), None)).unwrap_or_else(|_| crate::no_file(&p));
    println!("{} functions", n);
}

fn opt_int<T: Into<i64> + Copy>(v: Option<T>) -> J {
    v.map(|x| J::Int(x.into())).unwrap_or(J::Null)
}

/// _one: the first `vs` variants under the first two flag sets, the best result with metrics.
fn one(img: &lift64::img::Image, pe: &metrics::x64check::Pe, cfg: &bench::Cfg, va: u64, entry: &lift64::Entry, workdir: &str, vs: usize) -> J {
    let mut row = J::obj();
    row.set("size", J::Int(entry.size as i64));
    let variants = match lift64::guard(|| lift64::variants(img, va, entry.size)) {
        Ok(v) => v,
        Err(e) => {
            let kind = if e.kind == "EmitUnsupported" { "Unsupported".to_string() } else { e.kind.clone() };
            row.set("status", J::Str("lift".into()));
            row.set("why", J::Str(crate::head(&format!("{}: {}", kind, e.msg), 90)));
            return row;
        }
    };
    let mut best: Option<J> = None;
    let edits = |j: &J| j.get("edits").and_then(|x| x.as_i64()).unwrap_or(1 << 30);
    for (o, text) in variants.iter().take(vs) {
        for fl in bench::flag_sets(img, cfg, va, Some(entry)).into_iter().take(2) {
            let r = bench::check_sets(pe, va, entry.size, text, workdir, std::slice::from_ref(&fl)).unwrap_or_else(|e| raise("RuntimeError", e));
            let m = r.metrics.as_ref();
            let mut x = J::obj();
            x.set("status", J::Str(r.r.status.clone()));
            x.set("edits", opt_int(m.map(|m| m.edits as i64)));
            x.set("shape", opt_int(m.map(|m| m.edits_noreg as i64)));
            x.set("mapcost", opt_int(m.map(|m| m.mapcost as i64)));
            x.set("n", opt_int(m.map(|m| m.n_orig as i64)));
            x.set("ops", J::List(m.map(|m| m.ops.iter().take(20).map(|(k, n)| J::List(vec![J::Str(k.clone()), J::Int(*n as i64)])).collect()).unwrap_or_default()));
            x.set("flags", J::List(fl.iter().map(|f| J::Str(f.clone())).collect()));
            x.set("opts", trace::pyjson::parse(&o.json()).unwrap_or(J::obj()));
            let why = if r.r.status == "match" { String::new() } else { crate::head(r.r.errors.first().map(String::as_str).unwrap_or(""), 120) };
            x.set("why", J::Str(why));
            if r.r.status == "match" {
                return merge(row, &x);
            }
            if best.as_ref().is_none_or(|b| edits(&x) < edits(b)) {
                best = Some(x);
            }
        }
    }
    match best {
        Some(b) => merge(row, &b),
        None => raise("TypeError", "'NoneType' object is not a mapping"),
    }
}

fn merge(mut row: J, x: &J) -> J {
    if let J::Obj(m) = x {
        for (k, v) in m {
            row.set(k, v.clone());
        }
    }
    row
}

fn run(name: &str, tag: &str, jobs: i64, vs: i64, binary: Option<&str>, index: Option<&str>) {
    let fs = load(&work().join(format!("{}.json", name)));
    let img = img_or_raise(binary);
    let idx = lift64::index(&img, index).unwrap_or_else(|e| raise("RuntimeError", e));
    let workdir = work().join(format!("{}.{}", name, tag)).to_string_lossy().into_owned();
    let mut items: Vec<(u64, lift64::Entry)> = vec![];
    for f in fs.list() {
        let l = f.list();
        let a = l.first().map(crate::unit::jstr).unwrap_or_default();
        let va = crate::unit::int16(&a) as u64;
        let mut e = idx.get(&va).cloned().unwrap_or_default();
        e.size = l.get(1).and_then(|x| x.as_i64()).unwrap_or(0) as u64;
        items.push((va, e));
    }
    let cfg = bench::Cfg { binary: binary.unwrap_or("").to_string(), flags: None, extra: vec![], only_extra: false, fp_fallback: false };
    let t0 = std::time::Instant::now();
    let vs = vs.max(0) as usize;
    // one Image and Pe per worker thread (Python: a process pool of min(jobs, 6))
    let n = items.len();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Vec<std::sync::Mutex<Option<J>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    if jobs.min(6) < 1 {
        raise("ValueError", "max_workers must be greater than 0");
    }
    let err: std::sync::Mutex<Option<Box<dyn std::any::Any + Send>>> = std::sync::Mutex::new(None);
    std::thread::scope(|sc| {
        for _ in 0..(jobs.min(6) as usize).min(n.max(1)) {
            sc.spawn(|| {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let img = img_or_raise(binary);
                    let pe = metrics::x64check::Pe::load(&cfg.binary).unwrap_or_else(|e| raise("RuntimeError", e));
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if k >= n || err.lock().unwrap().is_some() {
                            break;
                        }
                        *out[k].lock().unwrap() = Some(one(&img, &pe, &cfg, items[k].0, &items[k].1, &workdir, vs));
                    }
                }));
                if let Err(e) = r {
                    *err.lock().unwrap() = Some(e);
                }
            });
        }
    });
    if let Some(e) = err.into_inner().unwrap() {
        std::panic::resume_unwind(e);
    }
    let mut rows = J::obj();
    for ((va, _), r) in items.iter().zip(out) {
        rows.set(&format!("{:x}", va), r.into_inner().unwrap().unwrap());
    }
    let p = work().join(format!("{}.{}.json", name, tag)).to_string_lossy().into_owned();
    crate::write_text(&p, &dumps(&rows, Some(0))).unwrap_or_else(|_| crate::no_file(&p));
    summary(&rows, t0.elapsed().as_secs_f64());
}

fn summary(rows: &J, secs: f64) {
    let vals: Vec<&J> = match rows {
        J::Obj(m) => m.values().collect(),
        _ => raise("AttributeError", "'list' object has no attribute 'values'"),
    };
    let st = |r: &J| r.get("status").map(crate::unit::jstr).unwrap_or_else(|| raise("KeyError", "'status'"));
    let mut c: Vec<(String, i64)> = vec![];
    for r in &vals {
        crate::w8::count_into(&mut c, &st(r));
    }
    println!("functions {}  {}  ({:.0}s)", vals.len(), crate::w8::dict_repr(&c), secs);
    let gi = |r: &J, k: &str| r.get(k).filter(|x| !matches!(x, J::Null)).and_then(|x| x.as_i64());
    let ok: Vec<&&J> = vals.iter().filter(|r| gi(r, "shape").is_some() && gi(r, "n").is_some_and(|n| n != 0)).collect();
    if !ok.is_empty() {
        let n: i64 = ok.iter().map(|r| gi(r, "n").unwrap()).sum();
        let sh = ok.iter().map(|r| gi(r, "shape").unwrap()).sum::<i64>() as f64 / n as f64;
        let ed = ok.iter().map(|r| gi(r, "edits").unwrap_or_else(|| raise("TypeError", "unsupported operand type(s) for +: 'int' and 'NoneType'"))).sum::<i64>() as f64 / n as f64;
        let mc = ok.iter().map(|r| gi(r, "mapcost").unwrap_or(0)).sum::<i64>() as f64 / ok.len() as f64;
        let near = ok.iter().filter(|r| gi(r, "shape").unwrap() <= 2).count();
        println!("compared {}: edits {:.1}%  shape {:.1}% of instructions, mapcost {:.1}/function, shape<=2: {}", ok.len(), 100.0 * ed, 100.0 * sh, mc, near);
    }
    let mut why: Vec<(String, i64)> = vec![];
    for r in &vals {
        let s_ = st(r);
        if !["lift", "does not build", "error"].contains(&s_.as_str()) {
            continue;
        }
        let w = r.get("why").map(crate::unit::jstr).unwrap_or_else(|| raise("KeyError", "'why'"));
        let k = if s_ == "lift" && w.contains(':') {
            let p: Vec<&str> = w.split(':').collect();
            format!("{}:{}", p[0], crate::head(p[1], 50))
        } else {
            crate::head(&w, 60)
        };
        crate::w8::count_into(&mut why, &k);
    }
    for (w, n) in crate::w8::most_common(&why).into_iter().take(14) {
        println!("  {:3}  {}", n, w);
    }
}

fn compare(name: &str, a: &str, b: Option<&str>) {
    let ra = load(&work().join(format!("{}.{}.json", name, a)));
    let rb = load(&work().join(format!("{}.{}.json", name, b.unwrap_or("None"))));
    let (mut better, mut worse) = (0, 0);
    let J::Obj(ma) = &ra else { raise("AttributeError", "'list' object has no attribute 'get'") };
    let empty = J::obj();
    for (k, x) in ma {
        let y = rb.get(k).unwrap_or(&empty);
        let st = |j: &J| j.get("status").map(crate::unit::jstr);
        if st(y).as_deref() == Some("match") && st(x).as_deref() != Some("match") {
            println!("new match {}", k);
        }
        if st(x).as_deref() == Some("match") && st(y).as_deref() != Some("match") {
            println!("LOST match {}", k);
        }
        let sh = |j: &J| j.get("shape").filter(|v| !matches!(v, J::Null)).and_then(|v| v.as_i64());
        if let (Some(xs), Some(ys)) = (sh(x), sh(y)) {
            better += (ys < xs) as i64;
            worse += (ys > xs) as i64;
        }
    }
    println!("shape better {}, worse {}", better, worse);
}

fn main_(argv: Vec<String>) -> i32 {
    // --set is action="append" (argp has no append): taken out first
    let mut sets: Vec<String> = vec![];
    let mut rest: Vec<String> = vec![];
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--set" && i + 1 < argv.len() {
            sets.push(argv[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(v) = argv[i].strip_prefix("--set=") {
            sets.push(v.to_string());
        } else {
            rest.push(argv[i].clone());
        }
        i += 1;
    }
    let a = parser().parse(&rest);
    let binary = a.get("binary").filter(|x| !x.is_empty()).map(String::from).or_else(lift64::binary_default);
    let index = a.get("index").filter(|x| !x.is_empty()).map(String::from).or_else(|| std::env::var("LIFT64_INDEX").ok().filter(|s| !s.is_empty()));
    for kv in &sets {
        let Some((k, v)) = kv.split_once('=') else { raise("ValueError", "not enough values to unpack (expected 2, got 1)") };
        let on = if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) { v.parse::<u128>().map(|n| n != 0).unwrap_or(true) } else { !v.is_empty() };
        let opt = match k { "RETVAR" => "retvar", "PCOPY" => "pcopy", "OUTSIZE" => "outsize", "MARKS" => "", _ => continue };
        if opt.is_empty() {
            raise("NotImplementedError", "lbench64 --set MARKS: lift2il64.MARKS is per thread in lift64 (not ported here)");
        }
        lift64::opts::DEFAULTS.write().unwrap().push((opt.to_string(), on));
    }
    let name = a.get("name").unwrap();
    match a.get("cmd").unwrap() {
        "make" => make(name, a.int("min"), a.int("max"), a.int("count"), a.int("seed"), a.get("src"), binary.as_deref(), index.as_deref()),
        "run" => {
            if a.flag("laptop") {
                raise("NotImplementedError", "lbench64 --laptop (tools/laptop64.py's compile machine) is not ported");
            }
            run(name, a.get("tag").unwrap(), a.int("jobs"), a.int("vs"), binary.as_deref(), index.as_deref())
        }
        "compare" => compare(name, a.get("tag").unwrap(), a.get("other")),
        _ => summary(&load(&work().join(format!("{}.{}.json", name, a.get("tag").unwrap()))), 0.0),
    }
    0
}

/// `c2scope lbench64 ..` = tools/lbench64.py
pub fn run_cli(argv: Vec<String>) -> i32 {
    match lift2il::py::catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "lbench64"),
    }
}
