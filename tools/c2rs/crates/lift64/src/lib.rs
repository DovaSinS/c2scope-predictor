//! lift64: tools/lift2il64.py (and the tools built on it) in Rust.

pub mod bench;
pub mod ehlocal;
pub mod ehobj;
pub mod emit;
pub mod img;
pub mod lifter;
pub mod opts;
pub mod post;
pub mod regfix;
pub mod tidy;
pub mod tidycheck;

use emit::{re, Emitter};
use img::Image;
use lifter::{LErr, Lifter, LR};
use opts::{Opts, OV};
use regex::Regex;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

thread_local! {
    /// lift2il64.MARKS: each statement ends in //@<address of its instruction> (ehlocal64)
    pub static MARKS: Cell<bool> = Cell::new(false);
}

fn ct(t: &str) -> Option<&'static str> {
    Some(match t {
        "e004" => "float",
        "e008" => "double",
        "1008" => "__int64",
        "1004" => "int",
        "2004" => "unsigned int",
        "2001" => "unsigned char",
        "1001" => "signed char",
        "2002" => "unsigned short",
        "1002" => "short",
        _ => return None,
    })
}

/// lift2il64.unit: (the C++ unit, the lifter)
pub fn unit<'a>(img: &'a Image, va: u64, size: u64, opts: &Opts) -> LR<(String, Lifter<'a>)> {
    let mut lf = Lifter::new(img, va, size, opts.clone())?;
    let il = lf.run()?;
    let nargs = lf.own_arity;
    let params: Vec<String> = (0..nargs).map(|p| format!("a{}", p)).collect();
    let ret = if let Some(f) = &lf.float_ret {
        ct(f).ok_or_else(|| LErr { kind: "KeyError".into(), msg: format!("'{}'", f) })?.to_string()
    } else if lf.value_ret {
        match lf.ret_ty.as_deref() {
            Some("2001") => "unsigned char",
            Some("1004") | Some("2004") => "int",
            Some("2002") => "unsigned short",
            _ => "__int64",
        }.to_string()
    } else {
        "void".to_string()
    };
    let mut em = Emitter::new(&il, params, &ret);
    em.marks = MARKS.with(|m| m.get());
    em.layout = opts.get_str("layout").map(|s| s.to_string());
    let body = em.body()?;
    let conflict: Vec<(u64, Vec<Vec<String>>)> = em.calls.iter().filter(|(_, c)| c.sigs.len() > 1)
        .map(|(a, c)| (*a, c.sigs.iter().cloned().collect())).collect();
    if !conflict.is_empty() && !lf.opts.on("callsig") {
        let mut fs = vec![];
        for (cva, sigs) in conflict {
            let n = sigs.iter().map(|x| x.len()).max().unwrap_or(0);
            let kinds: Vec<char> = (0..n).map(|p| {
                let ts: BTreeSet<&str> = sigs.iter().filter(|x| p < x.len()).map(|x| x[p].as_str()).collect();
                if !ts.is_empty() && ts.iter().all(|t| *t == "float" || *t == "double") { 'x' } else { 'r' }
            }).collect();
            fs.push((cva, kinds));
        }
        let o = lf.opts.with("callsig", OV::Sig(fs));
        return unit(img, va, size, &o);
    }
    let mut body = emit::drop_dead(&body);
    if ret != "void" {
        body = re!(r"\breturn;").replace_all(&body, "return 0;").into_owned();
    }
    body = re!(r"\bt(1\d{3,})\b").replace_all(&body, "v$1").into_owned();
    if let Some(m) = lf.opts.get_str("eh").filter(|s| !s.is_empty()).map(|s| s.to_string()) {
        body = post::eh_wrap(&body, &m, &ret)?;
    }
    let typed: Vec<String> = (0..nargs).map(|p| format!("{} a{}", ct(lf.args_read.get(&p).map_or("1008", |s| s.as_str())).unwrap_or("__int64"), p)).collect();
    let mut head: Vec<String> = if em.intrin || body.contains("__m128") { vec!["#include <intrin.h>".into()] } else { vec![] };
    if em.mathh {
        head.insert(0, "#include <math.h>".into());
    }
    if !em.prelude.is_empty() {
        head.push(em.prelude.concat());
    }
    for g in &em.gl {
        head.push(format!("extern {}unsigned char g_{:x}[];", if em.gl16.contains(g) { "__declspec(align(16)) " } else { "" }, g));
    }
    for g in &em.tls {
        head.push(format!("extern __declspec(thread) unsigned char g_{:x}[];", g));
    }
    for (cva, c) in &em.calls {
        if *cva == va && c.sigs.len() == 1 {
            continue;
        }
        let r = c.ret.clone().unwrap_or_else(|| "void".into());
        for sig in &c.sigs {
            head.push(format!("{} FUN_{:x}({});", r, cva, sig.join(", ")));
        }
    }
    let sig = format!("{} FUN_{:x}({})\n", ret, va, if typed.is_empty() { "void".to_string() } else { typed.join(", ") });
    let mut text = format!("{}{}{}{}\n", head.join("\n"), if head.is_empty() { "" } else { "\n\n" }, sig, body);
    let o = &lf.opts;
    if !o.on("nobitslot") {
        text = post::bit_slots(&text, &lf.slot_tys);
    }
    if o.on("pcopy") {
        text = post::param_copies(&text, va);
    }
    if o.on("outsize") || o.on("retslot") {
        return Err(LErr { kind: "NotPorted".into(), msg: "opts outsize / retslot (lift2il64.outparam_sizes, retslots) are not ported".into() });
    }
    if o.on("zeropair") {
        text = post::zero_pairs(&text);
    }
    if o.on("selarm") {
        text = post::select_arms(&text);
    }
    if !o.on("nopredec") {
        text = post::pre_decrements(&text);
    }
    let layout = o.get_str("layout");
    if layout == Some("dupret") {
        text = post::layout_dupret(&text);
    }
    if layout == Some("dupret") && !o.on("noearlyret") || o.on("earlyret") {
        text = post::early_returns(&text);
    }
    if layout == Some("elseswap") {
        text = post::layout_elseswap(&text);
    }
    if o.on("deadload") {
        text = post::dead_loads(&text, va);
    }
    if o.on("slotstruct") {
        text = post::slot_structs(&text);
    }
    if o.on("nulljoin") {
        text = post::null_join_accessors(&text, va);
    }
    if o.on("fneg") {
        text = post::float_negs(&text);
    }
    if o.on("tailblock") {
        text = post::tail_blocks(&text, va)?;
    }
    if !o.on("nofnptr") {
        text = post::global_fnptrs(&text);
    }
    text = post::int_min(&text);
    text = post::drop_unused_decls(&text, va);
    if o.on("bytewebs") {
        for n in lf.byte_webs(1) {
            let r = Regex::new(&format!(r"(?m)^    (?:unsigned int|int|unsigned short) v{};$", &n[1..])).unwrap();
            text = r.replace_all(&text, format!("    unsigned char v{};", &n[1..]).as_str()).into_owned();
        }
    }
    if o.on("shortwebs") {
        for n in lf.byte_webs(2) {
            let r = Regex::new(&format!(r"(?m)^    (?:unsigned int|int) v{};$", &n[1..])).unwrap();
            text = r.replace_all(&text, format!("    unsigned short v{};", &n[1..]).as_str()).into_owned();
        }
    }
    Ok((text, lf))
}

/// lift2il64.frame_tailjmp
fn frame_tailjmp(lf: &Lifter) -> bool {
    lf.ins.iter().enumerate().any(|(k, i)| lf.is_tailjmp(i) && k > 0 && (lf.ins[k - 1].m() == "pop"
        || lf.ins[k - 1].m() == "add" && lf.ins[k - 1].op_str.starts_with("rsp")))
}

/// lift2il64.variants: [(opts, C++ text)]
pub fn variants(img: &Image, va: u64, size: u64) -> LR<Vec<(Opts, String)>> {
    let mut out: Vec<(Opts, String)> = vec![];
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (text, lf) = unit(img, va, size, &Opts::new())?;
    out.push((Opts::new(), text.clone()));
    seen.insert(text.clone());
    let one = |k: &str, v: &str| Opts::new().with_s(k, v);
    let mut rets = vec![if lf.ret_reg.is_some() { one("ret", "void") } else { one("ret", "rax") }];
    if lf.ret_both {
        rets.push(one("ret", "xmm0"));
    }
    let frames = if lf.frame_region.is_some() { vec![one("frame", "wide")] } else { vec![] };
    let mut alts: Vec<Opts> = rets.iter().cloned().chain(frames.iter().cloned()).collect();
    for r in &rets {
        for f in &frames {
            alts.push(r.merge(f));
        }
    }
    let ext = |alts: &mut Vec<Opts>, k: &str| {
        let mut add = vec![Opts::new().with_1(k)];
        add.extend(alts.iter().map(|a| a.with_1(k)));
        alts.extend(add);
    };
    if lf.ins.iter().any(|i| i.m() == "bt" && i.ops.get(1).map_or(false, |o| o.typ == img::OP_REG)) {
        alts.push(one("bt", "mask"));
    }
    if lf.ins.iter().any(|i| matches!(i.m(), "sqrtps" | "sqrtss")) {
        alts.push(one("sqrt", "f"));
    }
    if lf.ins.iter().any(|i| i.m() == "sbb") {
        alts.push(one("sbb", "neg"));
    }
    if !lf.byte_webs(1).is_empty() {
        ext(&mut alts, "bytewebs");
    }
    if !lf.byte_webs(2).is_empty() {
        ext(&mut alts, "shortwebs");
    }
    if text.split('\n').any(|x| post::zstore().is_match(x)) {
        ext(&mut alts, "zeropair");
    }
    if re!(r"(?m)^\s*v\d+ = \(__int64\)\(\(__int64\)\(a\d+\)\);$").is_match(&text) {
        alts.push(Opts::new().with_1("pcopy"));
    }
    if post::slot_structs(&text) != text {
        ext(&mut alts, "slotstruct");
    }
    if lf.holes {
        ext(&mut alts, "argtrim");
    }
    if post::dead_loads(&text, va) != text {
        ext(&mut alts, "deadload");
    }
    if lf.xleft {
        ext(&mut alts, "xleft");
    }
    if lf.ret_byte || lf.ret_word {
        alts.push(Opts::new().with_1("retwide"));
    }
    if lf.frame_region.is_some() {
        if let Ok((t, _)) = lemma(|| unit(img, va, size, &Opts::new().with_1("framelea"))) {
            if t != text {
                ext(&mut alts, "framelea");
            }
        }
    }
    if post::select_arms(&text) != text {
        ext(&mut alts, "selarm");
    }
    if post::float_negs(&text) != text {
        ext(&mut alts, "fneg");
    }
    if !lifter::kept_null_joins(&lf.ins).is_empty() && post::null_join_accessors(&text, va) != text {
        ext(&mut alts, "nulljoin");
    }
    if frame_tailjmp(&lf) && post::tail_blocks(&text, va)? != text {
        ext(&mut alts, "tailblock");
    }
    if !lifter::kept_hit_tests(&lf.ins).is_empty() {
        ext(&mut alts, "keeptest");
    }
    alts.push(one("layout", "dupret"));
    alts.push(one("layout", "gotos"));
    if lf.eh_help.is_some() {
        let mut a2 = vec![];
        for m in ["try", "swallow"] {
            a2.push(Opts::new().with_s("eh", m));
            a2.extend(alts.iter().map(|a| a.with_s("eh", m)));
        }
        alts = a2;
        out.clear();
        seen.clear();
    }
    drop(lf);
    for o in alts {
        let Ok((t, _)) = lemma(|| unit(img, va, size, &o)) else { continue };
        if seen.insert(t.clone()) {
            out.push((o, t));
        }
    }
    Ok(out)
}

/// a call whose every failure (panics included) the caller ignores, as Python's `except Exception: continue`
fn lemma<T>(f: impl FnOnce() -> LR<T>) -> LR<T> {
    guard(f)
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub size: u64,
    pub flags: Option<Vec<Vec<String>>>,
}

pub type Index = BTreeMap<u64, Entry>;

pub fn binary_default() -> Option<String> {
    std::env::var("LIFT64_BINARY").ok().filter(|s| !s.is_empty())
}

/// lift2il64.Image(): the executable from --binary / LIFT64_BINARY
pub fn open_image(binary: Option<&str>) -> Result<Image, String> {
    let Some(p) = binary else { return Err("lift2il64: give the executable with --binary (or LIFT64_BINARY)".into()) };
    Image::load(p)
}

/// lift2il64.index: va -> {size, flags} from the index JSON, else the image's .pdata (each function with its chained
/// parts: Python's index stops at the first part, so 0x14175b320 lifted as 20 of its 92 bytes, a goto with no label)
pub fn index(img: &Image, index_path: Option<&str>) -> Result<Index, String> {
    let mut out = Index::new();
    if let Some(p) = index_path {
        let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {}", p, e))?;
        let d: serde_json::Value = serde_json::from_str(&s).map_err(|e| e.to_string())?;
        for f in d["functions"].as_array().cloned().unwrap_or_default() {
            let a = f["address"].as_str().unwrap_or("0");
            let va = u64::from_str_radix(a.trim_start_matches("0x").trim_start_matches("0X"), 16).unwrap_or(0);
            let flags = f["flags"].as_array().map(|v| v.iter().map(|s| s.as_array().map(|x| x.iter()
                .map(|y| y.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()).collect());
            out.insert(va, Entry { size: f["size"].as_u64().unwrap_or(0), flags });
        }
        return Ok(out);
    }
    // whole functions: a chained row (UNW_FLAG_CHAININFO, a later part) is in its function's size, not an entry
    for (b, e, u, chained) in img.pdata_rows() {
        if !chained && !img.read(u, 1).is_empty() {
            out.insert(b, Entry { size: e.wrapping_sub(b), flags: None });
        }
    }
    Ok(out)
}

/// the last line of the Python traceback for an exception out of lift2il64 run as a script
pub fn exc_line(e: &LErr) -> String {
    match e.kind.as_str() {
        "Unsupported" => format!("Unsupported: {}", e.msg),
        "EmitUnsupported" => format!("il2c.Unsupported: {}", e.msg),
        k => format!("{}: {}", k, e.msg),
    }
}

/// run f, a Rust panic standing for Python's IndexError (an index past a list's end)
pub fn guard<T>(f: impl FnOnce() -> Result<T, LErr>) -> Result<T, LErr> {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(prev);
    match r {
        Ok(x) => x,
        Err(p) => {
            let m = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            if m.contains("KeyError") {
                Err(LErr { kind: "KeyError".into(), msg: m })
            } else if m.contains("empty sequence") {
                Err(LErr { kind: "ValueError".into(), msg: m })
            } else {
                Err(LErr { kind: "IndexError".into(), msg: "list index out of range".into() })
            }
        }
    }
}

pub struct Args {
    pub cmd: String,
    pub va: Option<String>,
    pub binary: Option<String>,
    pub index: Option<String>,
    pub size: Option<u64>,
    pub sample: usize,
    pub max_size: u64,
    pub min_size: u64,
    pub seed: i64,
    pub jobs: usize,
    pub flags: Option<String>,
    pub json: Option<String>,
    pub work: String,
    pub vas: Option<String>,
    pub extra_set: Vec<String>,
    pub only_extra: bool,
    pub laptop: bool,
}

pub fn repo_root() -> std::path::PathBuf {
    // tools/c2rs/target*/release/c2scope.exe -> the repo; else the current directory
    if let Ok(exe) = std::env::current_exe() {
        for a in exe.ancestors() {
            if a.join("tools").join("lift2il64.py").exists() {
                return a.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_default()
}

fn usage_err(prog: &str, m: &str) -> i32 {
    eprintln!("usage: {} [-h] ...", prog);
    eprintln!("{}: error: {}", prog, m);
    2
}

fn parse(argv: &[String]) -> Result<Args, i32> {
    let prog = "lift2il64.py";
    let mut a = Args {
        cmd: String::new(), va: None, binary: None, index: None, size: None, sample: 40, max_size: 256, min_size: 8,
        seed: 1, jobs: 4, flags: None, json: None,
        work: repo_root().join("work").join("lift64").to_string_lossy().into_owned(), vas: None, extra_set: vec![],
        only_extra: false, laptop: false,
    };
    let mut pos: Vec<String> = vec![];
    let mut k = 0;
    while k < argv.len() {
        let s = &argv[k];
        k += 1;
        if s.starts_with("--") {
            let (key, inline) = match s.split_once('=') {
                Some((x, y)) => (x.to_string(), Some(y.to_string())),
                None => (s.clone(), None),
            };
            if key == "--only-extra" {
                a.only_extra = true;
                continue;
            }
            if key == "--laptop" {
                a.laptop = true;
                continue;
            }
            let v = match inline {
                Some(v) => v,
                None => {
                    if k >= argv.len() {
                        return Err(usage_err(prog, &format!("argument {}: expected one argument", key)));
                    }
                    k += 1;
                    argv[k - 1].clone()
                }
            };
            let int = |v: &str| v.parse::<i64>().map_err(|_| usage_err(prog, &format!("argument {}: invalid int value: '{}'", key, v)));
            match key.as_str() {
                "--binary" => a.binary = Some(v),
                "--index" => a.index = Some(v),
                "--size" => a.size = Some(int(&v)? as u64),
                "--sample" => a.sample = int(&v)? as usize,
                "--max-size" => a.max_size = int(&v)? as u64,
                "--min-size" => a.min_size = int(&v)? as u64,
                "--seed" => a.seed = int(&v)?,
                "--jobs" => a.jobs = int(&v)? as usize,
                "--flags" => a.flags = Some(v),
                "--json" => a.json = Some(v),
                "--work" => a.work = v,
                "--vas" => a.vas = Some(v),
                "--extra-set" => a.extra_set.push(v),
                _ => return Err(usage_err(prog, &format!("unrecognized arguments: {}", key))),
            }
        } else {
            pos.push(s.clone());
        }
    }
    if pos.is_empty() {
        return Err(usage_err(prog, "the following arguments are required: cmd"));
    }
    if !matches!(pos[0].as_str(), "il" | "unit" | "check" | "bench" | "_variants") {
        return Err(usage_err(prog, &format!("argument cmd: invalid choice: '{}' (choose from il, unit, check, bench)", pos[0])));
    }
    if pos.len() > 2 {
        return Err(usage_err(prog, &format!("unrecognized arguments: {}", pos[2..].join(" "))));
    }
    a.cmd = pos[0].clone();
    a.va = pos.get(1).cloned();
    Ok(a)
}

fn parse_hex(s: &str) -> Option<u64> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(&t.replace('_', ""), 16).ok()
}

/// `c2scope lift2il64 il|unit|check|bench ...`
pub fn run(argv: Vec<String>) -> i32 {
    let a = match parse(&argv) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let binary = a.binary.clone().or_else(binary_default);
    let index_path = a.index.clone().or_else(|| std::env::var("LIFT64_INDEX").ok().filter(|s| !s.is_empty()));
    let img = match open_image(binary.as_deref()) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let mut idx = if a.size.is_some() && a.cmd != "bench" {
        Index::new()
    } else {
        match index(&img, index_path.as_deref()) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        }
    };
    let cfg = bench::Cfg {
        binary: binary.clone().unwrap_or_default(),
        flags: a.flags.as_ref().map(|f| f.split(';').map(|s| s.split(',').map(|x| x.to_string()).collect()).collect()),
        extra: a.extra_set.iter().map(|s| s.split(',').map(|x| x.to_string()).collect()).collect(),
        only_extra: a.only_extra,
        fp_fallback: std::env::var("LIFT64_FPFAST").ok().as_deref() == Some("1"),
    };
    if matches!(a.cmd.as_str(), "il" | "unit" | "check" | "_variants") {
        let Some(va) = a.va.as_deref().and_then(parse_hex) else {
            eprintln!("ValueError: invalid literal for int() with base 16: {:?}", a.va.clone().unwrap_or_default());
            return 1;
        };
        if let Some(s) = a.size {
            idx.entry(va).or_default().size = s;
        }
        let Some(ent) = idx.get(&va).cloned() else {
            eprintln!("lift2il64: no size for 0x{:x} (not in the index or .pdata): give --size", va);
            return 1;
        };
        let size = ent.size;
        if a.cmd == "il" {
            let r = guard(|| Lifter::new(&img, va, size, Opts::new())?.run());
            return match r {
                Ok(lines) => {
                    println!("{}", lines.join("\n"));
                    0
                }
                Err(e) => {
                    eprintln!("Traceback (most recent call last):");
                    eprintln!("{}", exc_line(&e));
                    1
                }
            };
        }
        if a.cmd == "_variants" {
            // parity driver (Python has no CLI for it): every variant as `=== repr(opts)` and its text
            return match guard(|| variants(&img, va, size)) {
                Ok(vs) => {
                    for (o, t) in vs {
                        println!("=== {}\n{}", o.repr(), t);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Traceback (most recent call last):");
                    eprintln!("{}", exc_line(&e));
                    1
                }
            };
        }
        if a.cmd == "unit" {
            return match guard(|| unit(&img, va, size, &Opts::new()).map(|x| x.0)) {
                Ok(t) => {
                    println!("{}", t);
                    0
                }
                Err(e) => {
                    eprintln!("Traceback (most recent call last):");
                    eprintln!("{}", exc_line(&e));
                    1
                }
            };
        }
        // check
        let text = match guard(|| unit(&img, va, size, &Opts::new()).map(|x| x.0)) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("Traceback (most recent call last):");
                eprintln!("{}", exc_line(&e));
                return 1;
            }
        };
        let pe = match metrics::x64check::Pe::load(binary.as_deref().unwrap()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
        let res = match bench::check(&img, &pe, &cfg, va, size, &text, &a.work, Some(&ent)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Traceback (most recent call last):");
                eprintln!("{}", e);
                return 1;
            }
        };
        let mt = res.metrics.as_ref().map_or(String::new(), |m| format!("  edits {} shape {} mapcost {}", m.edits, m.edits_noreg, m.mapcost));
        println!("{} {} {} {}", res.r.status.to_uppercase(), res.r.differing.map_or(String::new(), |d| d.to_string()),
                 res.r.flags.join(" "), mt);
        if let Some(d) = res.r.diff.as_ref().filter(|d| !d.is_empty()) {
            println!("{}", d);
        }
        if !res.r.errors.is_empty() {
            println!("{}", res.r.errors.join("\n").chars().take(2000).collect::<String>());
        }
        return if res.r.status == "match" { 0 } else { 1 };
    }
    let vas: Vec<u64> = if let Some(p) = &a.vas {
        let s = match std::fs::read_to_string(p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("FileNotFoundError: {}", e);
                return 1;
            }
        };
        let mut v = vec![];
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            match parse_hex(l.split_whitespace().next().unwrap()) {
                Some(x) => v.push(x),
                None => {
                    eprintln!("ValueError: invalid literal for int() with base 16: '{}'", l.split_whitespace().next().unwrap());
                    return 1;
                }
            }
        }
        v
    } else {
        let mut pool: Vec<u64> = idx.iter().filter(|(_, f)| a.min_size <= f.size && f.size <= a.max_size).map(|(v, _)| *v).collect();
        pool.sort();
        bench::Mt::new(a.seed).shuffle(&mut pool);
        pool.truncate(a.sample);
        pool
    };
    let _ = std::fs::create_dir_all(&a.work);
    if a.laptop {
        eprintln!("--laptop needs tools/laptop64.py (the Windows compile-machine client), which this checkout does not have; run without --laptop to compile here");
        return 1;
    }
    if let Some(v) = vas.iter().find(|v| !idx.contains_key(v)) {
        eprintln!("KeyError: {}", v);
        return 1;
    }
    bench::bench(&cfg, &idx, &vas, a.jobs, &a.work, a.json.as_deref())
}

/// the game image the tests lift from (LIFT64_BINARY, else game/Fallout4.exe three folders above the repo); None: tests skip
#[cfg(test)]
pub(crate) fn test_image() -> Option<Image> {
    let p = binary_default().unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../../../../game/Fallout4.exe").into());
    if !std::path::Path::new(&p).exists() {
        eprintln!("skipped: no game image at {}", p);
        return None;
    }
    Image::load(&p).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// item 4a: a function's size runs over its chained .pdata parts, so every goto has its label
    #[test]
    fn index_takes_chained_parts() {
        let Some(img) = test_image() else { return };
        let idx = index(&img, None).unwrap();
        // 0x14175b320: 20 bytes, then a chained part from `mov [rsp+30h], rbx` (shrink-wrapped save) to 0x14175b37c
        assert_eq!(idx[&0x14175b320].size, 92);
        assert!(!idx.contains_key(&0x14175b334), "a chained part is not a function of its own");
        for va in [0x14175b320u64, 0x1416de9c0, 0x14175b2b0, 0x141769c40, 0x14198a4c0] {
            let (text, _) = unit(&img, va, idx[&va].size, &Opts::new()).unwrap();
            for m in regex::Regex::new(r"goto (L[0-9a-f]+);").unwrap().captures_iter(&text) {
                assert!(text.contains(&format!("{}:", &m[1])), "0x{:x}: goto {} without its label", va, &m[1]);
            }
        }
    }
}
