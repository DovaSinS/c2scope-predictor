//! lift2il (tools/lift2il.py): retail x86 machine code -> c2's IL at Lower's entry, in c2il's dump format.
//! `lift2il il CORPUS.jsonl VA` / `lift2il check CORPUS.jsonl [--sample N] [--max-size B] [--jobs J] [--json OUT]`.
//! Ported by agent E; the Lifter mirrors the Python class (lifter.rs, walk.rs, pairs.rs, stack.rs), w8_emit.Image is
//! image.rs, crtfp.match crtfp.rs, lift.lift_il / lift.match lift_il.rs (a copy of icount's private ones).

pub mod crtfp;
pub mod image;
pub mod lift_il;
pub mod lifter;
mod pairs;
pub mod py;
mod stack;
pub mod trace_il;
mod walk;

pub use lifter::{full, Lifter, CALLEE_SAVED};
pub use py::PyErr;

use image::Image;
use std::collections::HashSet;
use std::rc::Rc;
use trace::pyjson::{self, J};

/// lift2il.Unsupported (and any other Python exception the lifter raises): kind + message.
pub type Unsupported = PyErr;

impl Lifter {
    /// Lifter(img, va, size, mask, partial=partial).
    pub fn new(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>, partial: bool) -> Result<Lifter, Unsupported> {
        py::catch(|| Lifter::init(img, va, size, mask, partial))
    }

    /// Lifter.run(): the IL lines.
    pub fn run(&mut self) -> Result<Vec<String>, Unsupported> {
        py::catch(|| self.run_raw())
    }
}

/// lift2il.lift(img, va, size, mask).
pub fn lift(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>) -> Result<Vec<String>, Unsupported> {
    py::catch(|| stack::lift(img, va, size, mask))
}

/// corpus.unpack: a row's mask runs [[start, n], ..] -> the byte offsets.
pub fn unpack(runs: &J) -> Result<HashSet<i64>, String> {
    let mut out = HashSet::new();
    let J::List(l) = runs else { return Err("'NoneType' object is not iterable".into()) };
    for r in l {
        let J::List(p) = r else { return Err("cannot unpack non-iterable int object".into()) };
        if p.len() != 2 {
            return Err(format!("too many values to unpack (expected 2, got {})", p.len()));
        }
        let (Some(s), Some(n)) = (p[0].as_i64(), p[1].as_i64()) else { return Err("unsupported operand type(s)".into()) };
        for k in 0..n.max(0) {
            out.insert(s + k);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ argparse

const USAGE: &str = "usage: lift2il.py [-h] [--sample SAMPLE] [--max-size MAX_SIZE] [--jobs JOBS]\n                  [--json JSON]\n                  {il,check} corpus [va]\n";
const HELP: &str = "\npositional arguments:\n  {il,check}\n  corpus\n  va\n\noptions:\n  -h, --help           show this help message and exit\n  --sample SAMPLE\n  --max-size MAX_SIZE\n  --jobs JOBS\n  --json JSON\n";
const LONG: [&str; 5] = ["--help", "--sample", "--max-size", "--jobs", "--json"];

struct Args {
    cmd: String,
    corpus: String,
    va: Option<String>,
    sample: i64,
    max_size: i64,
    jobs: i64,
    json: Option<String>,
}

enum Exit {
    Code(i32),
}

fn ap_error(msg: &str) -> Exit {
    eprint!("{}lift2il.py: error: {}\n", USAGE, msg);
    Exit::Code(2)
}

/// argparse's reading of one argument string (_parse_optional / _get_option_tuples, Python 3.12.10).
#[derive(Clone)]
enum Opt {
    Pos,
    Unknown,
    Ambig(String),
    /// an action: its option string ("-h" or a long one), and the explicit argument with its separator ("=" or "")
    Act(&'static str, Option<(String, bool)>),
}

fn parse_optional(a: &str) -> Opt {
    if !a.starts_with('-') {
        return Opt::Pos;
    }
    if a == "-h" {
        return Opt::Act("-h", None);
    }
    if let Some(&l) = LONG.iter().find(|&&l| l == a) {
        return Opt::Act(l, None);
    }
    if a.len() == 1 {
        return Opt::Pos;
    }
    if let Some((o, v)) = a.split_once('=') {
        if o == "-h" {
            return Opt::Act("-h", Some((v.to_string(), true)));
        }
        if let Some(&l) = LONG.iter().find(|&&l| l == o) {
            return Opt::Act(l, Some((v.to_string(), true)));
        }
    }
    let b = a.as_bytes();
    if b[1] == b'-' {
        let (o, ex) = match a.split_once('=') {
            Some((o, v)) => (o, Some((v.to_string(), true))),
            None => (a, None),
        };
        let hits: Vec<&'static str> = LONG.iter().copied().filter(|l| l.starts_with(o)).collect();
        if hits.len() > 1 {
            return Opt::Ambig(format!("ambiguous option: {} could match {}", a, hits.join(", ")));
        }
        if hits.len() == 1 {
            return Opt::Act(hits[0], ex);
        }
    } else if a.starts_with("-h") {
        return Opt::Act("-h", Some((a[2..].to_string(), false)));
    }
    if re!(r"^-\d+$|^-\d*\.\d+$").is_match(a) || a.contains(' ') {
        return Opt::Pos;
    }
    Opt::Unknown
}

fn parse_args(argv: &[String]) -> Result<Args, Exit> {
    // classify: 'O' optional, 'A' argument, '-' the `--` marker (everything after it an argument)
    let mut pat = String::new();
    let mut opts: Vec<Opt> = vec![];
    let mut rest = false;
    for a in argv {
        if rest {
            pat.push('A');
            opts.push(Opt::Pos);
        } else if a == "--" {
            pat.push('-');
            opts.push(Opt::Pos);
            rest = true;
        } else {
            let o = parse_optional(a);
            pat.push(if matches!(o, Opt::Pos) { 'A' } else { 'O' });
            opts.push(o);
        }
    }
    let mut args = Args { cmd: String::new(), corpus: String::new(), va: None, sample: 40, max_size: 256, jobs: 3, json: None };
    let (mut seen_cmd, mut seen_corpus) = (false, false);
    let mut positionals: Vec<&str> = vec!["cmd", "corpus", "va"];
    let mut extras: Vec<String> = vec![];
    // consume_positionals: _match_arguments_partial, then each positional's strings (the first `--` dropped)
    let mut consume_positionals = |start: usize, positionals: &mut Vec<&str>, args: &mut Args| -> Result<usize, Exit> {
        let sub = &pat[start..];
        let mut counts: Vec<usize> = vec![];
        for i in (1..=positionals.len()).rev() {
            let p: String = format!("^{}", positionals[..i].iter().map(|x| if *x == "va" { "(-*A?-*)" } else { "(-*A-*)" }).collect::<String>());
            if let Some(c) = regex::Regex::new(&p).unwrap().captures(sub) {
                counts = (1..=i).map(|n| c.get(n).unwrap().as_str().len()).collect();
                let end = c.get(0).unwrap().end();
                if end < sub.len() && sub.as_bytes()[end] == b'O' {
                    while counts.last() == Some(&0) {
                        counts.pop();
                    }
                }
                break;
            }
        }
        let mut st = start;
        for (n, &cnt) in counts.iter().enumerate() {
            let mut strs: Vec<String> = argv[st..st + cnt].to_vec();
            if pat[st..st + cnt].contains('-') {
                let p = strs.iter().position(|s| s == "--").unwrap();
                strs.remove(p);
            }
            st += cnt;
            match positionals[n] {
                "cmd" => {
                    let v = strs[0].clone();
                    if v != "il" && v != "check" {
                        return Err(ap_error(&format!("argument cmd: invalid choice: {} (choose from il, check)", trace::cmd::py_repr(&v))));
                    }
                    args.cmd = v;
                    seen_cmd = true;
                }
                "corpus" => {
                    args.corpus = strs[0].clone();
                    seen_corpus = true;
                }
                _ => args.va = strs.first().cloned(),
            }
        }
        positionals.drain(..counts.len());
        Ok(st)
    };
    let idx: Vec<usize> = (0..argv.len()).filter(|&i| pat.as_bytes()[i] == b'O').collect();
    let mut start = 0usize;
    while let Some(&next) = idx.iter().find(|&&i| i >= start) {
        if start != next {
            let end = consume_positionals(start, &mut positionals, &mut args)?;
            if end > start {
                start = end;
                continue;
            }
        }
        if !idx.contains(&start) {
            extras.extend(argv[start..next].iter().cloned());
            start = next;
        }
        // consume_optional
        let (action, explicit) = match opts[start].clone() {
            Opt::Ambig(m) => return Err(ap_error(&m)),
            Opt::Act(a, e) => (a, e),
            _ => {
                extras.push(argv[start].clone());
                start += 1;
                continue;
            }
        };
        if action == "-h" || action == "--help" {
            let ignored = |e: &str| ap_error(&format!("argument -h/--help: ignored explicit argument {}", trace::cmd::py_repr(e)));
            if let Some((mut e, mut eq)) = explicit {
                if action == "--help" || e.is_empty() {
                    return Err(ignored(&e));
                }
                // `-hX..`: -h, then X as the next single-dash option (only -h exists)
                loop {
                    if eq || e.starts_with('-') {
                        return Err(ignored(&e));
                    }
                    if !e.starts_with('h') {
                        break;
                    }
                    e.remove(0);
                    if e.is_empty() {
                        break;
                    }
                    if e.starts_with('=') {
                        e.remove(0);
                        eq = true;
                        if e.is_empty() {
                            return Err(ignored(&e));
                        }
                    }
                }
            }
            print!("{}{}", USAGE, HELP);
            return Err(Exit::Code(0));
        }
        let value: String;
        if let Some((e, _)) = explicit {
            value = e;
            start += 1;
        } else {
            if start + 1 >= argv.len() || pat.as_bytes()[start + 1] != b'A' {
                return Err(ap_error(&format!("argument {}: expected one argument", action)));
            }
            value = argv[start + 1].clone();
            start += 2;
        }
        let int = |v: &str| -> Result<i64, Exit> {
            py::int10(v).ok_or_else(|| ap_error(&format!("argument {}: invalid int value: {}", action, trace::cmd::py_repr(v))))
        };
        match action {
            "--sample" => args.sample = int(&value)?,
            "--max-size" => args.max_size = int(&value)?,
            "--jobs" => args.jobs = int(&value)?,
            _ => args.json = Some(value),
        }
    }
    let stop = consume_positionals(start, &mut positionals, &mut args)?;
    extras.extend(argv[stop..].iter().cloned());
    let mut missing = vec![];
    if !seen_cmd {
        missing.push("cmd");
    }
    if !seen_corpus {
        missing.push("corpus");
    }
    if !missing.is_empty() {
        return Err(ap_error(&format!("the following arguments are required: {}", missing.join(", "))));
    }
    if !extras.is_empty() {
        return Err(ap_error(&format!("unrecognized arguments: {}", extras.join(" "))));
    }
    Ok(args)
}

/// A Python traceback's visible part: the header and the exception line; exit status 1.
fn traceback(kind: &str, msg: &str) -> i32 {
    eprint!("Traceback (most recent call last):\n");
    if msg.is_empty() {
        eprint!("{}\n", kind);
    } else {
        eprint!("{}: {}\n", kind, msg);
    }
    1
}

/// lift2il.main(argv).
pub fn run(argv: Vec<String>) -> i32 {
    lifter::f48(); // F4, F8 from the parent's C2_BUILD, as at import
    if argv.first().map(|s| s.as_str()) == Some("_lift") {
        return lift_driver(&argv[1..]);
    }
    let a = match parse_args(&argv) {
        Ok(a) => a,
        Err(Exit::Code(c)) => return c,
    };
    let text = match std::fs::read(&a.corpus) {
        Ok(t) => String::from_utf8_lossy(&t).into_owned(),
        Err(_) => return traceback("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", trace::cmd::py_repr(&a.corpus))),
    };
    let mut lines = text.split_inclusive('\n');
    let head = match lines.next().map(pyjson::parse) {
        Some(Ok(h)) => h,
        _ => return traceback("json.decoder.JSONDecodeError", "Expecting value: line 1 column 1 (char 0)"),
    };
    let mut rows = vec![];
    for l in lines {
        match pyjson::parse(l) {
            Ok(r) => rows.push(r),
            Err(_) => return traceback("json.decoder.JSONDecodeError", "Expecting value: line 1 column 1 (char 0)"),
        }
    }
    if a.cmd == "il" {
        let Some(va) = &a.va else { return traceback("AttributeError", "'NoneType' object has no attribute 'lower'") };
        let mut want = va.to_lowercase().replace("0x", "");
        while want.len() < 8 {
            want.insert(0, '0');
        }
        let Some(r) = rows.iter().find(|x| x.get("va").and_then(|v| v.as_str()) == Some(want.as_str())) else {
            return traceback("StopIteration", "");
        };
        let path = head.get("image").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let img = match Image::new(&path) {
            Ok(i) => Rc::new(i),
            Err(e) => return traceback("OSError", &e),
        };
        let rva = r.get("va").and_then(|v| v.as_str()).unwrap_or("");
        let Ok(v) = i64::from_str_radix(rva, 16) else {
            return traceback("ValueError", &format!("invalid literal for int() with base 16: {}", trace::cmd::py_repr(rva)));
        };
        let size = r.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
        return match lift(img, v, size, None) {
            Ok(out) => {
                let mut s = String::new();
                for l in out {
                    s.push_str(&l);
                    s.push('\n');
                }
                print!("{}", s);
                0
            }
            Err(e) => traceback(e.kind, &e.msg),
        };
    }
    check(&a, &head, &rows)
}

/// Parity driver (tests/lift2il_rs_diff.py), not in lift2il.py: `_lift CORPUS VA PARTIAL MASK` =
/// Lifter(img, va, size, unpack(row mask) if MASK=1 else None, partial=PARTIAL=1).run(), lines or the traceback's last line.
fn lift_driver(a: &[String]) -> i32 {
    let [corpus, va, partial, mask] = a else { return 2 };
    let Ok(text) = std::fs::read_to_string(corpus) else { return 2 };
    let mut ls = text.lines();
    let Some(Ok(head)) = ls.next().map(pyjson::parse) else { return 2 };
    let Some(r) = ls.filter_map(|l| pyjson::parse(l).ok()).find(|r| r.get("va").and_then(|v| v.as_str()) == Some(va.as_str())) else { return 2 };
    let Ok(img) = Image::new(head.get("image").and_then(|v| v.as_str()).unwrap_or("")) else { return 2 };
    let m = if mask == "1" { Some(unpack(r.get("mask").unwrap_or(&J::Null)).unwrap_or_default()) } else { None };
    let size = r.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
    let out = Lifter::new(Rc::new(img), i64::from_str_radix(va, 16).unwrap_or(0), size, m, partial == "1").and_then(|mut l| l.run());
    match out {
        Ok(out) => {
            print!("{}", out.iter().map(|l| format!("{}\n", l)).collect::<String>());
            0
        }
        Err(e) => traceback(e.kind, &e.msg),
    }
}

struct Res {
    j: J,
    status: String,
    agree: f64,
    lifted_only: Vec<(String, i64)>,
    real_only: Vec<(String, i64)>,
}

/// Counter.most_common(n): by count, ties in first-seen order.
fn most_common(c: &indexmap::IndexMap<String, i64>, n: usize) -> Vec<(String, i64)> {
    let mut v: Vec<(String, i64)> = c.iter().map(|(k, v)| (k.clone(), *v)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v.truncate(n);
    v
}

fn check_one(head: &J, r: &J) -> Res {
    if let Some(c) = head.get("c2").and_then(|v| v.as_str()) {
        std::env::set_var("C2_BUILD", c);
    }
    let rva = r.get("va").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut j = J::obj();
    j.set("va", r.get("va").cloned().unwrap_or(J::Null));
    j.set("size", r.get("size").cloned().unwrap_or(J::Null));
    let fail = |mut j: J, s: String| -> Res {
        j.set("status", J::Str(s.clone()));
        Res { j, status: s, agree: 0.0, lifted_only: vec![], real_only: vec![] }
    };
    let va = i64::from_str_radix(&rva, 16).unwrap_or(0);
    let path = head.get("image").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let img = match Image::new(&path) {
        Ok(i) => Rc::new(i),
        Err(e) => return fail(j, format!("error: {}", e.chars().take(120).collect::<String>())),
    };
    let mask = match r.get("mask") {
        Some(m) => match unpack(m) {
            Ok(m) => m,
            Err(e) => return fail(j, format!("error: {}", e.chars().take(120).collect::<String>())),
        },
        None => return fail(j, "error: 'mask'".into()),
    };
    let size = r.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
    let mine = match lift(img, va, size, Some(mask)) {
        Ok(m) => m,
        Err(e) if e.kind == "Unsupported" => return fail(j, format!("unsupported: {}", e.msg)),
        Err(e) => return fail(j, format!("error: {}", e.msg.chars().take(120).collect::<String>())),
    };
    let mut flags: Vec<String> = head.get("flags").and_then(|v| v.as_str()).unwrap_or("").split_whitespace().map(String::from).collect();
    if let Some(J::List(l)) = head.get("src_inc") {
        flags.extend(l.iter().map(|x| x.as_str().unwrap_or("").to_string()));
    }
    flags.push("/c".into());
    let (Some(src), Some(sym)) = (r.get("src").and_then(|v| v.as_str()), r.get("sym").and_then(|v| v.as_str())) else {
        return fail(j, "no real IL: 'sym'".into());
    };
    let real = match trace_il::trace_il(src, sym, &flags, None) {
        Ok(x) => x,
        Err(e) => return fail(j, format!("no real IL: {}", e.chars().take(100).collect::<String>())),
    };
    let a: Vec<String> = lift_il::lift_il(&mine).into_iter().map(|x| x.1).collect();
    let b: Vec<String> = lift_il::lift_il(&real).into_iter().map(|x| x.1).collect();
    let ar: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    let br: Vec<&str> = b.iter().map(|s| s.as_str()).collect();
    let pairs = lift_il::match_tokens(&ar, &br, 8);
    let agree: f64 = format!("{:.3}", pairs.len() as f64 / a.len().max(b.len()).max(1) as f64).parse().unwrap();
    j.set("status", J::Str("ok".into()));
    j.set("ours", J::Int(a.len() as i64));
    j.set("real", J::Int(b.len() as i64));
    j.set("agree", J::Float(agree));
    let mut ma: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
    for (i, t) in a.iter().enumerate() {
        if !pairs.contains_key(&i) {
            *ma.entry(t.clone()).or_insert(0) += 1;
        }
    }
    let got: HashSet<usize> = pairs.values().copied().collect();
    let mut mb: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
    for (i, t) in b.iter().enumerate() {
        if !got.contains(&i) {
            *mb.entry(t.clone()).or_insert(0) += 1;
        }
    }
    let lo = most_common(&ma, 6);
    let ro = most_common(&mb, 6);
    let mut lj = J::obj();
    for (k, v) in &lo {
        lj.set(k, J::Int(*v));
    }
    let mut rj = J::obj();
    for (k, v) in &ro {
        rj.set(k, J::Int(*v));
    }
    j.set("lifted_only", lj);
    j.set("real_only", rj);
    Res { j, status: "ok".into(), agree, lifted_only: lo, real_only: ro }
}

fn check(a: &Args, head: &J, rows: &[J]) -> i32 {
    let pool: Vec<&J> = rows.iter().filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("matched") &&
        r.get("size").and_then(|v| v.as_i64()).unwrap_or(0) <= a.max_size && r.get("src").map_or(false, |s| s.truthy())).collect();
    if a.sample == 0 {
        return traceback("ZeroDivisionError", "integer division or modulo by zero");
    }
    let step = ((pool.len() as i64).div_euclid(a.sample)).max(1) as usize;
    let pick: Vec<&J> = pool.iter().step_by(step).take(a.sample.max(0) as usize).copied().collect();
    let res: Vec<Res> = pick.iter().map(|r| check_one(head, r)).collect();
    let mut st: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
    for r in &res {
        *st.entry(r.status.split(':').next().unwrap().to_string()).or_insert(0) += 1;
    }
    let dict = |v: &[(String, i64)]| -> String {
        format!("{{{}}}", v.iter().map(|(k, n)| format!("{}: {}", trace::cmd::py_repr(k), n)).collect::<Vec<_>>().join(", "))
    };
    let list = |v: &[(String, i64)]| -> String {
        format!("[{}]", v.iter().map(|(k, n)| format!("({}, {})", trace::cmd::py_repr(k), n)).collect::<Vec<_>>().join(", "))
    };
    let stv: Vec<(String, i64)> = st.iter().map(|(k, v)| (k.clone(), *v)).collect();
    let mut out = format!("{} functions: {}\n", res.len(), dict(&stv));
    let ok: Vec<&Res> = res.iter().filter(|r| r.status == "ok").collect();
    if !ok.is_empty() {
        let mut ag: Vec<f64> = ok.iter().map(|r| r.agree).collect();
        ag.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let mean = ag.iter().sum::<f64>() / ag.len() as f64;
        out.push_str(&format!("token agreement: median {:.0}%, mean {:.0}%, >=90%: {}, 100%: {}\n", 100.0 * ag[ag.len() / 2], 100.0 * mean,
                              ag.iter().filter(|&&x| x >= 0.9).count(), ag.iter().filter(|&&x| x == 1.0).count()));
        let mut la: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
        let mut rb: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
        for r in &ok {
            for (k, v) in &r.lifted_only {
                *la.entry(k.clone()).or_insert(0) += v;
            }
            for (k, v) in &r.real_only {
                *rb.entry(k.clone()).or_insert(0) += v;
            }
        }
        out.push_str(&format!("tokens only in the lifted IL: {}\n", list(&most_common(&la, 10))));
        out.push_str(&format!("tokens only in the real IL:   {}\n", list(&most_common(&rb, 10))));
    }
    let mut un: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
    for r in &res {
        if r.status != "ok" {
            *un.entry(r.status.clone()).or_insert(0) += 1;
        }
    }
    for (s, n) in most_common(&un, 10) {
        out.push_str(&format!("  {:3}  {}\n", n, s));
    }
    print!("{}", out);
    if let Some(p) = &a.json {
        let mut s = String::new();
        for r in &res {
            s.push_str(&pyjson::dumps(&r.j, None));
            s.push('\n');
        }
        if let Err(e) = std::fs::write(p, s) {
            return traceback("OSError", &e.to_string());
        }
    }
    0
}
