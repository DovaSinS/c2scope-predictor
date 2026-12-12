//! tools/c2ncol.py: the x64 register allocator NColor (cl 17.00 x86_amd64), traced: which register every candidate
//! got, and in which order (docs/c2/ncolor.md). The compile runs in-process (trace::runner, as c2trace.run_trace's
//! Rust runner does).
//!
//!   c2scope c2ncol SRC --func F [--why] [--absent] [--raw] [--keep DIR] [--c2 17.00] [-- <cl args>]
//!   c2scope c2ncol SRC --export OUT.json [--il [--cov] [--dpa] [--steal]] [--absent] [--func F] ..
//!   (--log LOG: read a kept c2trace.log of the same options instead of compiling; for the parity test)

use indexmap::IndexMap;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use trace::pyjson::{self, J};

const CAND: i64 = 0;
const FIRST: i64 = 1;
const STORE: i64 = 2;
const GIVEBACK: i64 = 3;
const REWRITE: i64 = 4;
const STATE: i64 = 5;
const FN: i64 = 6;
const PREF: i64 = 7;
const PRE: i64 = 8;
const REGSET: i64 = 9;
const PERFUNC: i64 = 10;
const COVREG: i64 = 11;
const COVBEST: i64 = 12;
const SEPARATE: i64 = 13;
const MINKEPT: i64 = 14;
const MINREST: i64 = 15;
const DPA_TRY: i64 = 16;
const DPA_A: i64 = 20;
const STEAL_TRY: i64 = 21;
const STEAL_WIN: i64 = 22;
const STEAL_ADJ: i64 = 23;

const PRE_HOOK: &str = "1009ab40=tdccc>0>0>4$,tdccc>0>8>0>0x1c%";
const REGSET_HOOK: &str = "100d7b53=s7,s3,esi>0x24>0*16:0:4:12,esi>0x24>0*16:8:8:12";
const PERFUNC_HOOK: &str = "100925b0=ecx>0xe4,ecx>0xe8,t1196c>0,t1073c>0";
const NCLU: usize = 24;
const NSEP: usize = 400;
/// `--steal` (after the --dpa hooks): NColTryToImproveAllocation's entry (R, window, force) and
/// NColSubtractWindowFromRegion's (the victim's lifetime index, its register, the window taken), and the pick inside
/// TryToImprove after NColAdjustWindow (0x100c69ae: the victim region's register or 0, the adjusted window), docs/c2/ncolor.md 4.5
const STEAL_HOOKS: [&str; 3] = ["100c6940=ecx,edx,s2,s3,s5", "100c6e50=ecx,tf640>0,edx>0x1c>0x20,s2,s3>0,s1", "100c69ae=s3,s3>0x1c>0x20,s12,s13"];
const DPA_HOOKS: [&str; 5] = ["10069635=esi", "10069750=esi>0x20", "100699d0=esi>0x20,ecx", "10069a35=esi>0x20", "100699fb=esi>0x20"];
const FN_FLAGS: &str = ",ecx>0xe4";
const NAVAIL: usize = 256;
const NAPP: usize = 400;
const NRNG: usize = 64;
const NBLK: usize = 1024;
const NTUP: usize = 10000;

fn avail_regs() -> Vec<i64> {
    (1..17).chain(320..352).collect()
}

fn prefwin_regs() -> Vec<i64> {
    (1..17).chain(112..128).collect()
}

fn cov_hooks() -> Vec<String> {
    vec![
        format!("1006a348=ecx,ebp>-0x20>0x20,ebp>-0x98,ebp>-0x4c*{n}:16:20,ebp>-0x4c*{n}:24:28,ebp>-0x4c*{n}:8:12", n = NCLU),
        "1006aeb3=ecx,ebp>-0x20>0x20,edx>0x10,edx>0x14,edx>0x18,edx>0x1c".to_string(),
        format!("100c7a20=s2,edx>0x24,edx>0x28,tf668>0#{}", 6 * NSEP),
        format!("100c7a55=eax*{}", NSEP),
        format!("100c7acb=esi*{}", NSEP),
    ]
}

fn why_specs() -> Vec<String> {
    vec![format!("ecx>0x1c*{}:4", NAPP), format!("ecx>0x10*{}", NRNG), "ecx>0x3c>8".into(), "ecx>0x3c>0xc".into(),
         "ecx>0x38>0x20".into(), "ecx>4>0x44".into(), "ecx".into(), "tf640>0".into(), "ecx>4".into()]
}

/// An exception the Python code raises (its message), or a sys.exit (message, code).
enum Fail {
    Raise(String),
    Exit(String, i32),
}

type R<T> = Result<T, Fail>;

fn hx(s: &str) -> R<i64> {
    trace::py_hex(s).ok_or_else(|| Fail::Raise(format!("ValueError: invalid literal for int() with base 16: '{}'", s)))
}

fn at<'a>(v: &'a [String], k: usize) -> R<&'a str> {
    v.get(k).map(|s| s.as_str()).ok_or_else(|| Fail::Raise("IndexError: list index out of range".into()))
}

/// '?' = a word the probe could not read: 0
fn arr(t: &str) -> R<Vec<i64>> {
    t.trim_matches(|c| c == '[' || c == ']').split_whitespace().map(|x| if x == "?" { Ok(0) } else { hx(x) }).collect()
}

/// a hex word, None for '?' / ''
fn g(x: &str) -> R<Option<i64>> {
    if x == "?" || x.is_empty() { Ok(None) } else { hx(x).map(Some) }
}

fn opt(v: Option<i64>) -> J {
    v.map(J::Int).unwrap_or(J::Null)
}

fn ints(v: &[i64]) -> J {
    J::List(v.iter().map(|x| J::Int(*x)).collect())
}

fn pairs_of(x: &[i64]) -> J {
    J::List((0..x.len() / 2).map(|k| ints(&[x[2 * k], x[2 * k + 1]])).collect())
}

fn symtext(name: &str, num: &str, kind: &str) -> String {
    let name = name.trim_matches('"');
    if !name.is_empty() && name != "?" {
        return name.to_string();
    }
    match (trace::py_hex(kind), trace::py_hex(num)) {
        (Some(k), Some(n)) => format!("{}{}", if k & 0xff == 3 { "t" } else { "s" }, n),
        _ => "?".into(),
    }
}

fn unq(v: &str) -> String {
    if !v.is_empty() && v != "?" { v.trim_matches('"').to_string() } else { "-".into() }
}

fn obj(kv: Vec<(&str, J)>) -> J {
    let mut o = J::obj();
    for (k, v) in kv {
        o.set(k, v);
    }
    o
}

fn push(o: &mut J, k: &str, v: J) {
    if !o.has(k) {
        o.set(k, J::List(vec![]));
    }
    o.get_mut(k).unwrap().list_mut().push(v);
}

#[derive(Clone, Copy)]
enum Target {
    Rec(usize, &'static str),
    Pend(i64),
}

#[derive(Default)]
struct Ctx {
    func: Option<usize>,
    cur: Option<usize>,
}

/// c2ncol.parse_all: one record per NColor run, as the Python's dicts (key order kept for the export).
fn parse_all(text: &str, fn_flags: bool, absent0: Option<i64>) -> R<Vec<J>> {
    let mut fns: Vec<J> = vec![];
    let mut ctx: HashMap<i64, Ctx> = HashMap::new();
    let mut th: i64 = 0;
    let mut ilrec: HashMap<i64, Target> = HashMap::new();
    let mut pend: HashMap<i64, J> = HashMap::new();
    let new_rec = |func: J| obj(vec![("func", func), ("cands", J::List(vec![])), ("given", J::List(vec![])), ("state", J::Null)]);
    for ln in text.lines() {
        if ln.starts_with("# thread ") {
            let t = ln.split_whitespace().nth(2).ok_or_else(|| Fail::Raise("IndexError: list index out of range".into()))?;
            th = t.parse().map_err(|_| Fail::Raise(format!("ValueError: invalid literal for int() with base 10: '{}'", t)))?;
            continue;
        }
        if ln.starts_with("T ") {
            if let Some(tg) = ilrec.get(&th).copied() {
                let line = J::Str(ln[2..].to_string());
                match tg {
                    Target::Rec(i, key) => push(&mut fns[i], key, line),
                    Target::Pend(t) => push(pend.get_mut(&t).unwrap(), "il_pg", line),
                }
                continue;
            }
        }
        if !ln.starts_with("E ") || !ln.contains('|') {
            continue;
        }
        ilrec.remove(&th);
        let (head, rest) = ln.split_once('|').unwrap();
        let f: Vec<&str> = head.split_whitespace().collect();
        let ks = f.get(3).ok_or_else(|| Fail::Raise("IndexError: list index out of range".into()))?;
        let kind: i64 = ks.parse().map_err(|_| Fail::Raise(format!("ValueError: invalid literal for int() with base 10: '{}'", ks)))?;
        let v = trace::split(rest);
        if let Some(a0) = absent0 {
            if kind >= a0 {
                let k2 = kind - a0;
                let p = pend.entry(th).or_insert_with(J::obj);
                if k2 == 0 && v.len() >= 6 {
                    let leaf = obj(vec![("leaf", J::Int(hx(&v[0])?)), ("flags", J::Int(hx(&v[1])?)), ("sym", J::Int(hx(&v[2])?)),
                                        ("kw", J::Int(hx(&v[3])?)), ("name", J::Str(unq(&v[4]))), ("ty", J::Int(hx(&v[5])?))]);
                    push(p, "cand", leaf);
                } else if (k2 == 1 || k2 == 2) && v.len() >= 2 {
                    let key = if k2 == 1 { "ctype" } else { "cstore" };
                    let x = J::Int(hx(&v[1])?);
                    if !p.has(key) {
                        p.set(key, J::List(vec![]));
                    }
                    let l = p.get_mut(key).unwrap().list_mut();
                    if !l.contains(&x) {
                        l.push(x);
                    }
                } else if k2 == 3 {
                    if !v.is_empty() {
                        p.set("func_pg", J::Str(unq(&v[0])));
                    }
                    ilrec.insert(th, Target::Pend(th));
                }
                continue;
            }
        }
        if kind == FN {
            let pd = pend.remove(&th);
            let mut rec = new_rec(J::Str(if v.is_empty() { "?".into() } else { v[0].trim_matches('"').to_string() }));
            if let Some(J::Obj(pd)) = pd {
                for (k, x) in pd {
                    rec.set(&k, x);
                }
            }
            if fn_flags && v.len() > 1 && !matches!(v[v.len() - 1].as_str(), "?" | "") {
                rec.set("fflags", J::Int(hx(&v[v.len() - 1])?));
            }
            fns.push(rec);
            let c = ctx.entry(th).or_default();
            c.func = Some(fns.len() - 1);
            c.cur = None;
            continue;
        }
        let c = ctx.entry(th).or_default();
        if c.func.is_none() {
            fns.push(new_rec(J::Null));
            c.func = Some(fns.len() - 1);
        }
        let ri = c.func.unwrap();
        let cur = c.cur;
        if kind == PRE {
            ilrec.insert(th, Target::Rec(ri, "il_pre"));
            continue;
        }
        if kind == PERFUNC {
            if v.len() >= 4 {
                let pf = obj(vec![("e4", opt(g(&v[0])?)), ("e8", opt(g(&v[1])?)), ("rbpscore", opt(g(&v[2])?)), ("m1073c", opt(g(&v[3])?))]);
                fns[ri].set("perfunc", pf);
            }
            continue;
        }
        if (kind == COVREG || kind == COVBEST || kind == SEPARATE) && cur.is_some() {
            let pairs = |t: &str| -> R<Vec<(i64, i64)>> {
                if !t.starts_with('[') {
                    return Ok(vec![]);
                }
                let x = arr(t)?;
                Ok((0..x.len() / 2).map(|k| (x[2 * k], x[2 * k + 1])).collect())
            };
            let cand = &mut fns[ri].get_mut("cands").unwrap().list_mut()[cur.unwrap()];
            if kind == COVREG && v.len() >= 6 {
                let (a, b, c3) = (pairs(&v[3])?, pairs(&v[4])?, pairs(&v[5])?);
                let cl: Vec<J> = a.iter().zip(b.iter()).zip(c3.iter()).map(|((be, bc), bl)| obj(vec![
                    ("begin", J::Int(be.0)), ("end", J::Int(be.1)), ("benefit", J::Int(bc.0)), ("cost", J::Int(bc.1)),
                    ("blocks", ints(&[bl.0, bl.1]))])).collect();
                let e = obj(vec![("reg", opt(g(&v[1])?)), ("score", opt(g(&v[0])?)), ("best", opt(g(&v[2])?)), ("clusters", J::List(cl))]);
                push(cand, "cov", e);
            } else if kind == COVBEST && v.len() >= 6 {
                let e = obj(vec![("score", opt(g(&v[0])?)), ("reg", opt(g(&v[1])?)), ("begin", opt(g(&v[2])?)), ("end", opt(g(&v[3])?)),
                                 ("benefit", opt(g(&v[4])?)), ("cost", opt(g(&v[5])?))]);
                push(cand, "covbest", e);
            } else if kind == SEPARATE && v.len() >= 4 {
                let n = g(&v[0])?.unwrap_or(0);
                let w = if v[3].starts_with('[') { arr(&v[3])? } else { vec![] };
                let m = n.min((w.len() / 6) as i64).max(0) as usize;
                let e = obj(vec![("n", J::Int(n)), ("first", opt(g(&v[1])?)), ("last", opt(g(&v[2])?)),
                                 ("ranges", J::List((0..m).map(|k| ints(&w[6 * k..6 * k + 6])).collect()))]);
                push(cand, "separate", e);
            }
            continue;
        }
        if kind == MINKEPT || kind == MINREST {
            if let Some(ci) = cur {
                let cand = &mut fns[ri].get_mut("cands").unwrap().list_mut()[ci];
                if cand.get("separate").map(|s| s.truthy()).unwrap_or(false) {
                    let w = if !v.is_empty() && v[0].starts_with('[') { arr(&v[0])? } else { vec![] };
                    let l = J::List((0..w.len() / 2).map(|k| ints(&w[2 * k..2 * k + 2])).collect());
                    let s = cand.get_mut("separate").unwrap().list_mut();
                    let last = s.last_mut().unwrap();
                    last.set(if kind == MINKEPT { "kept" } else { "rest" }, l);
                    continue;
                }
            }
        }
        if absent0.is_none() && (kind == STEAL_TRY || kind == STEAL_WIN || kind == STEAL_ADJ) {
            if let Some(ci) = cur {
                let mut e = vec![J::Str(["try", "win", "adj"][(kind - STEAL_TRY) as usize].into())];
                if kind == STEAL_ADJ && v.len() >= 4 {
                    e.extend([opt(g(&v[1])?), opt(g(&v[2])?), opt(g(&v[3])?)]);
                }
                if kind == STEAL_TRY && v.len() >= 5 {
                    e.extend([opt(g(&v[2])?), opt(g(&v[3])?), opt(g(&v[4])?)]);
                } else if kind == STEAL_WIN && v.len() >= 5 {
                    let (l, base) = (g(&v[0])?.unwrap_or(0), g(&v[1])?.unwrap_or(0));
                    e.extend([J::Int((l - base) / 0x5c), opt(g(&v[2])?), opt(g(&v[3])?), opt(g(&v[4])?)]);
                }
                push(&mut fns[ri].get_mut("cands").unwrap().list_mut()[ci], "steal", J::List(e));
                continue;
            }
        }
        if (DPA_TRY..=DPA_A).contains(&kind) {
            if let Some(ci) = cur {
                let tag = ["try", "cover", "C", "B", "A"][(kind - DPA_TRY) as usize];
                let mut e = vec![J::Str(tag.into())];
                for x in &v {
                    e.push(opt(g(x)?));
                }
                push(&mut fns[ri].get_mut("cands").unwrap().list_mut()[ci], "dpa", J::List(e));
                continue;
            }
        }
        if kind == REGSET {
            if v.len() >= 4 && v[2].starts_with('[') && v[3].starts_with('[') {
                let (lo, hi) = (arr(&v[2])?, arr(&v[3])?);
                let mut regs = vec![];
                for k in 0..lo.len().min(hi.len()) / 2 {
                    let (base, m) = (lo[2 * k] as i128, lo[2 * k + 1] as i128 | (hi[2 * k] as i128) << 32);
                    regs.extend((0..64).filter(|i| m >> i & 1 != 0).map(|i| J::Int((base + i as i128) as i64)));
                }
                let e = obj(vec![("tup", J::Str(v[0].clone())), ("n", J::Int(hx(&v[1])?)), ("regs", J::List(regs))]);
                push(&mut fns[ri], "regsets", e);
            }
            continue;
        }
        let rec = &mut fns[ri];
        if kind == CAND {
            let p3 = at(&v, 3)?;
            let mut cd = obj(vec![("name", J::Str(symtext(at(&v, 0)?, at(&v, 1)?, at(&v, 2)?))),
                                  ("prio", if p3 != "?" { J::Int(hx(p3)?) } else { J::Null }),
                                  ("first", J::Int(hx(at(&v, 4)?)?)), ("last", J::Int(hx(at(&v, 5)?)?)),
                                  ("regions", J::List(vec![])), ("choices", J::List(vec![])), ("final", J::Null)]);
            if v.len() >= 8 && v[6].starts_with('[') {
                cd.set("apps", ints(&arr(&v[6])?));
                cd.set("ranges", pairs_of(&arr(&v[7])?));
                if v.len() >= 11 {
                    let g8 = g(&v[8])?;
                    cd.set("prefwin", if g8.is_some() { J::List(vec![opt(g8), opt(g(&v[9])?)]) } else { J::Null });
                    cd.set("tied", opt(g(&v[10])?));
                    cd.set("anti", if v.len() > 11 { opt(g(&v[11])?) } else { J::Null });
                    if v.len() > 13 {
                        if let (Some(a), Some(b)) = (g(&v[12])?, g(&v[13])?) {
                            if b != 0 {
                                cd.set("index", J::Int((a - b).div_euclid(0x5c)));
                            }
                        }
                    }
                    if v.len() > 14 {
                        if let Some(s) = g(&v[14])? {
                            cd.set("sym", J::Int(s));
                        }
                    }
                }
            }
            let l = rec.get_mut("cands").unwrap().list_mut();
            l.push(cd);
            let n = l.len() - 1;
            ctx.get_mut(&th).unwrap().cur = Some(n);
        } else if kind == PREF && cur.is_some() {
            let cd = &mut rec.get_mut("cands").unwrap().list_mut()[cur.unwrap()];
            let x = if !v.is_empty() && v[0].starts_with('[') { arr(&v[0])? } else { vec![] };
            push(cd, "prefs", pairs_of(&x));
            if v.len() > 1 && v[1] != "?" {
                push(cd, "anti_r", J::Int(hx(&v[1])?));
            }
            if v.len() > 2 && v[2].starts_with('[') {
                push(cd, "useable", ints(&arr(&v[2])?));
            }
        } else if kind == FIRST && cur.is_some() {
            let x = J::Str(unq(at(&v, 0)?));
            push(&mut rec.get_mut("cands").unwrap().list_mut()[cur.unwrap()], "choices", x);
        } else if kind == STORE && cur.is_some() {
            let e = obj(vec![("reg", J::Str(unq(at(&v, 0)?))), ("first", J::Int(hx(at(&v, 1)?)?)), ("last", J::Int(hx(at(&v, 2)?)?)),
                             ("benefit", J::Str(at(&v, 3)?.to_string()))]);
            push(&mut rec.get_mut("cands").unwrap().list_mut()[cur.unwrap()], "regions", e);
        } else if kind == STATE {
            let mut st = obj(vec![("maxlive", J::Int(hx(at(&v, 0)?)?)), ("ntup", J::Int(hx(at(&v, 1)?)?)), ("live", ints(&arr(at(&v, 2)?)?)),
                                  ("blk", ints(&arr(at(&v, 3)?)?)), ("info", ints(&arr(at(&v, 4)?)?)), ("speed", J::Int(hx(at(&v, 5)?)?))]);
            let (av, pw) = (avail_regs(), prefwin_regs());
            if v.len() >= 6 + av.len() {
                let lists = |regs: &[i64], from: usize| -> R<J> {
                    let mut o = J::obj();
                    for (r, t) in regs.iter().zip(v[from..].iter()) {
                        let x = if t.starts_with('[') { arr(t)? } else { vec![] };
                        o.set(&r.to_string(), pairs_of(&x));
                    }
                    Ok(o)
                };
                st.set("avail", lists(&av, 6)?);
                let np = 6 + av.len();
                st.set("prefwin", lists(&pw, np)?);
                let na = np + pw.len();
                if v.len() >= na + 3 {
                    let mut a = vec![];
                    for x in &v[na..na + 3] {
                        a.push(if x != "?" { J::Int(hx(x)?) } else { J::Null });
                    }
                    st.set("anti", J::List(a));
                }
            }
            rec.set("state", st);
            ilrec.insert(th, Target::Rec(ri, "il"));
        } else if kind == GIVEBACK {
            let x = J::Str(unq(at(&v, 0)?));
            push(rec, "given", x);
        } else if kind == REWRITE {
            let nm = symtext(at(&v, 0)?, at(&v, 1)?, at(&v, 2)?);
            let fin = J::List(v.iter().skip(3).map(|y| J::Str(unq(y))).collect());
            for x in rec.get_mut("cands").unwrap().list_mut().iter_mut().rev() {
                if x.get("name").and_then(|n| n.as_str()) == Some(nm.as_str()) {
                    x.set("final", fin);
                    break;
                }
            }
        }
    }
    Ok(fns)
}

fn ival(j: Option<&J>) -> Option<i64> {
    j.and_then(|x| x.as_i64())
}

fn ilist(j: Option<&J>) -> Vec<i64> {
    match j {
        Some(J::List(l)) => l.iter().map(|x| x.as_i64().unwrap_or(0)).collect(),
        _ => vec![],
    }
}

/// c2ncol.prio_terms: [(block, appearances, live, depth, term)], total; None when local or no state.
fn prio_terms(c: &J, st: &J) -> Option<(Vec<(i64, i64, i64, i64, i128)>, i128)> {
    let ranges = c.get("ranges").filter(|r| r.truthy())?;
    let blk_ = ilist(st.get("blk"));
    let info = ilist(st.get("info"));
    let live_ = ilist(st.get("live"));
    let apps = ilist(c.get("apps"));
    let maxlive = ival(st.get("maxlive")).unwrap_or(0) as i128;
    let speed = st.get("speed").map(|s| s.truthy()).unwrap_or(false);
    let blk = |t: i64| if t >= 0 && (t as usize) < blk_.len() { Some(blk_[t as usize]) } else { None };
    let (f, l) = (ival(c.get("first")).unwrap_or(0), ival(c.get("last")).unwrap_or(0));
    if blk(f).is_some() && blk(f) == blk(l) {
        return None;
    }
    let depth = |b: i64| {
        let i = b * 13 + 11;
        if i >= 0 && (i as usize) < info.len() { info[i as usize] } else { 0 }
    };
    let (mut terms, mut total) = (vec![], 0i128);
    for r in ranges.list() {
        let rl = ilist(Some(r));
        let (b0, b1) = (blk(rl[0])?, blk(rl[1])?);
        for b in b0..=b1 {
            let k = apps.iter().filter(|&&a| blk(a) == Some(b)).count() as i64;
            let sh = if speed { 2 * depth(b) } else { 0 };
            let live = if b >= 0 && (b as usize) < live_.len() { live_[b as usize] } else { 0 };
            // ponytail: i128 with a checked shift; the Python's ints are unbounded (a depth past 50 wraps here)
            let shl = |x: i128| x.checked_shl(sh as u32).unwrap_or(0);
            let t = if k != 0 { shl((maxlive + 4 - live as i128) * k as i128 * 8) } else { -shl(live as i128) };
            terms.push((b, k, live, depth(b), t));
            total += t;
        }
    }
    Some((terms, total))
}

fn pyx(v: i64) -> String {
    if v < 0 { format!("-{:x}", -v) } else { format!("{:x}", v) }
}

fn pad(s: &str, w: usize) -> String {
    format!("{:<w$}", s, w = w)
}

fn report(cands: &[J], given: &[J], state: Option<&J>, absent: Option<&[(String, String, String)]>) -> String {
    let mut out: Vec<String> = vec![];
    let name = |c: &J| c.get("name").map(|n| n.py_str()).unwrap_or_default();
    let w = cands.iter().map(|c| name(c).chars().count()).chain([9]).max().unwrap();
    for (i, c) in cands.iter().enumerate() {
        let regions: Vec<&J> = c.get("regions").map(|r| r.list().iter().collect()).unwrap_or_default();
        let regs = regions.iter().map(|r| format!("{} {}..{}", r.get("reg").map(|x| x.py_str()).unwrap_or_default(),
                                                  pyx(ival(r.get("first")).unwrap_or(0)), pyx(ival(r.get("last")).unwrap_or(0))))
            .collect::<Vec<_>>().join(", ");
        let regs = if regs.is_empty() { "(no register)".to_string() } else { regs };
        let mut notes = vec![];
        let ch: Vec<String> = c.get("choices").map(|l| l.list().iter().map(|x| x.py_str()).filter(|x| x != "-").collect()).unwrap_or_default();
        if !regions.is_empty() && !ch.is_empty() && Some(ch[0].clone()) != regions[0].get("reg").map(|x| x.py_str()) {
            notes.push(format!("first choice {}", ch[0]));
        }
        if regions.len() > 1 {
            notes.push("split".into());
        }
        let prio = ival(c.get("prio"));
        let (f, l) = (ival(c.get("first")).unwrap_or(0), ival(c.get("last")).unwrap_or(0));
        out.push(format!("{:3}  {}  prio {}  {:>4}..{} -> {}{}", i, pad(&name(c), w),
                         pad(&prio.map(|p| p.to_string()).unwrap_or("?".into()), 8), pyx(f), pad(&pyx(l), 4), regs,
                         if notes.is_empty() { String::new() } else { format!("  ; {}", notes.join(", ")) }));
        if let Some(st) = state {
            if c.has("apps") {
                let maxlive = ival(st.get("maxlive")).unwrap_or(0);
                let speed = st.get("speed").map(|s| s.truthy()).unwrap_or(false);
                match prio_terms(c, st) {
                    None => out.push(format!("       local: prio = {} tuples - length {}", ival(st.get("ntup")).unwrap_or(0), l - f)),
                    Some((terms, total)) => {
                        let parts: Vec<String> = terms.iter().map(|(b, k, live, d, t)| {
                            format!("B{}:{}{:+}{}", b, if *k != 0 { format!("{}x({}-{})", k, maxlive + 4, live) } else { format!("live{}", live) },
                                    t, if *d != 0 && speed { format!("<<{}", 2 * d) } else { String::new() })
                        }).collect();
                        let same = prio.map(|p| p as i128 == total).unwrap_or(false);
                        out.push(format!("       global: {}  = {}{}", parts.join("  "), total,
                                         if same { String::new() } else {
                                             format!("  (traced {}: model off)", prio.map(|p| p.to_string()).unwrap_or("None".into()))
                                         }));
                    }
                }
            }
        }
    }
    if let Some(ab) = absent.filter(|a| !a.is_empty()) {
        out.push("  not in the table (locals and parameters with no NColor row):".into());
        let w2 = ab.iter().map(|(n, _, _)| n.chars().count()).chain([5]).max().unwrap();
        for (nm, kd, why) in ab {
            out.push(format!("    {}  {}  {}", pad(nm, w2), pad(kd, 5), why));
        }
    }
    if !given.is_empty() {
        out.push(format!("given back by NColPostspill: {}", given.iter().map(|x| x.py_str()).collect::<Vec<_>>().join(", ")));
    }
    if let Some(st) = state {
        let blk = ilist(st.get("blk"));
        let ntup = ival(st.get("ntup")).unwrap_or(0);
        let nb = if ntup >= 0 { (ntup as usize).min(blk.len()) } else { blk.len().saturating_sub((-ntup) as usize) };
        let m = blk[..nb].iter().copied().max().unwrap_or(0) + 1;
        let live = ilist(st.get("live"));
        let m = if m >= 0 { (m as usize).min(live.len()) } else { live.len().saturating_sub((-m) as usize) };
        out.push(format!("max live {} (+4 = the per-appearance base); live per block: {}", ival(st.get("maxlive")).unwrap_or(0),
                         live[..m].iter().enumerate().map(|(b, n)| format!("B{}:{}", b, n)).collect::<Vec<_>>().join(" ")));
    }
    out.join("\n") + "\n"
}

/// _IL17.finditer: `name:hex` operands not preceded by [\w?@$] (the regex crate has no look-behind)
fn il17(tok: &str) -> Vec<String> {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"^([A-Za-z_$][\w$]*):[0-9a-fA-F]+").unwrap());
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$';
    let mut out = vec![];
    let mut i = 0;
    while i < tok.len() {
        if !tok.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let prev_ok = tok[..i].chars().next_back().map(|c| !word(c)).unwrap_or(true);
        if prev_ok {
            if let Some(m) = rx.captures(&tok[i..]) {
                out.push(m[1].to_string());
                i += m[0].len();
                continue;
            }
        }
        i += 1;
    }
    out
}

fn basename(nm: &str) -> String {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\$\d+$").unwrap()).replace(nm, "").into_owned()
}

#[derive(Default)]
struct Src {
    defs: Vec<(String, String)>,
    uses: i64,
    addrs: i64,
    dsts: Vec<String>,
    rhs: Vec<String>,
}

fn add_set(s: &mut Vec<String>, x: String) {
    if !s.contains(&x) {
        s.push(x);
    }
}

/// c2ncol.absent_rows: [(name, kind, reason)] for the locals and parameters with no NColor row (T25).
fn absent_rows(rec: &J) -> Vec<(String, String, String)> {
    let mut rows: IndexMap<String, String> = IndexMap::new();
    for c in rec.get("cands").map(|l| l.list().clone()).unwrap_or_default() {
        let n = c.get("name").map(|x| x.py_str()).unwrap_or_default();
        rows.entry(basename(&n)).or_insert(n);
    }
    struct Leaf {
        sym: i64,
        name: String,
        kw: i64,
        flags: Vec<i64>,
    }
    let mut leaves: HashMap<i64, Leaf> = HashMap::new();
    let mut lorder = vec![];
    if let Some(J::List(l)) = rec.get("cand") {
        for lf in l {
            let sym = ival(lf.get("sym")).unwrap_or(0);
            let e = leaves.entry(sym).or_insert_with(|| {
                lorder.push(sym);
                Leaf { sym, name: lf.get("name").map(|x| x.py_str()).unwrap_or_default(), kw: ival(lf.get("kw")).unwrap_or(0), flags: vec![] }
            });
            e.flags.push(ival(lf.get("flags")).unwrap_or(0));
        }
    }
    let ctype: HashSet<i64> = ilist(rec.get("ctype")).into_iter().collect();
    let cstore: HashSet<i64> = ilist(rec.get("cstore")).into_iter().collect();
    let tmp17 = Regex::new(r"^(?:[stk]|pas)\d+$").unwrap();
    let addr_rx = Regex::new(r"([sd])(\d+)=&").unwrap();
    let mut src: IndexMap<String, Src> = IndexMap::new();
    let lines: Vec<String> = rec.get("il_pg").map(|l| l.list().iter().map(|x| x.py_str()).collect()).unwrap_or_default();
    for ln in &lines {
        if !ln.starts_with("I ") {
            continue;
        }
        let (head, ops) = ln.split_once('|').unwrap_or((ln.as_str(), ""));
        let hf: Vec<&str> = head.split_whitespace().collect();
        if hf.len() < 4 {
            continue;
        }
        let (op, line) = (hf[2], hf[3]);
        let (dst, srct) = ops.split_once("<-").unwrap_or((ops, ""));
        let (dtoks, stoks): (Vec<&str>, Vec<&str>) = (dst.split_whitespace().collect(), srct.split_whitespace().collect());
        let mut addrof: HashSet<String> = HashSet::new();
        for m in addr_rx.captures_iter(ops) {
            let toks = if &m[1] == "s" { &stoks } else { &dtoks };
            if let Ok(i) = m[2].parse::<usize>() {
                if i < toks.len() {
                    addrof.extend(il17(toks[i]).iter().map(|x| basename(x)));
                }
            }
        }
        let call = op.to_lowercase().contains("call");
        let firsts = |toks: &[&str]| -> Vec<String> { toks.iter().filter_map(|t| il17(t).into_iter().next()).map(|x| basename(&x)).collect() };
        for (side, toks) in [(0, &dtoks), (1, &stoks)] {
            for (i, tok) in toks.iter().enumerate() {
                for nm in il17(tok) {
                    if nm.starts_with("__") || tmp17.is_match(&nm) || (call && side == 1 && i == 0) {
                        continue;
                    }
                    let e = src.entry(nm.clone()).or_default();
                    if side == 0 {
                        e.defs.push((line.to_string(), op.to_string()));
                        for x in firsts(&stoks) {
                            add_set(&mut e.rhs, x);
                        }
                    } else {
                        e.uses += 1;
                        if addrof.contains(&nm) {
                            e.addrs += 1;
                        }
                    }
                    for x in firsts(&dtoks) {
                        add_set(&mut e.dsts, x);
                    }
                }
            }
        }
    }
    // the Python iterates a set here (hash order: no fixed order when several carriers tie); ours: rhs, then dsts
    let carrier = |nm: &str| -> Option<String> {
        let e = src.get(nm)?;
        let mut got: Vec<String> = vec![];
        for nm2 in e.rhs.iter().chain(e.dsts.iter()) {
            if rows.contains_key(nm2) && *nm2 != basename(nm) && !got.contains(nm2) {
                got.push(nm2.clone());
            }
        }
        if got.is_empty() || got.len() > 3 {
            return None;
        }
        Some(got.iter().map(|k| rows[k].clone()).collect::<Vec<_>>().join(", "))
    };
    let mut out = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut emit = |nm: &str, kd: String, why: String| {
        let key = basename(nm);
        if seen.contains(&key) || rows.contains_key(&key) {
            return;
        }
        seen.insert(key);
        out.push((nm.to_string(), kd, why));
    };
    let mut lnames: IndexMap<String, &Leaf> = IndexMap::new();
    for sym in &lorder {
        let lf = &leaves[sym];
        lnames.entry(basename(&lf.name)).or_insert(lf);
    }
    for (nm, e) in &lnames {
        let k = e.kw & 0xff;
        let why = if cstore.contains(&e.sym) {
            let mut w = "a register candidate before NColor whose references NColor never saw (NColCanon's \
                         replacement syms, or a copy into it was coalesced)".to_string();
            if let Some(c) = carrier(nm) {
                w += &format!("; its value lives in {}", c);
            }
            w
        } else if e.flags.iter().any(|f| f & 0x100 != 0) {
            "volatile (leaf flag 0x100): GrgIdentifyCandidates leaves it in memory".into()
        } else if !ctype.contains(&e.sym) {
            "its type is not enregisterable (TyMdCanEnReg refused it)".into()
        } else if k == 0xa {
            "the candidate test refused it (sym kind 0xa)".into()
        } else {
            "the optimizer gates refused it (TLS+0x123f4, or global optimisation is off)".into()
        };
        let kd = match k { 3 => "temp".into(), 4 => "local".into(), 5 => "param".into(), 0xd => "imm".into(), _ => format!("kind {}", k) };
        emit(nm, kd, why);
    }
    for (nm, e) in &src {
        if lnames.contains_key(&basename(nm)) {
            continue;
        }
        let why = if e.addrs != 0 {
            format!("only its address is used (&{}, or an aggregate whose fields are separate locals): it lives in memory", nm)
        } else {
            let mut w = "every reference was removed before GrgIdentifyCandidates, by GlobalOptimize (copy or \
                         constant propagation, CSE, dead stores)".to_string();
            if !e.defs.is_empty() {
                w += &format!(" (defs at +{}; {} use(s) also removed)", e.defs.iter().map(|d| d.0.as_str()).collect::<Vec<_>>().join(", +"), e.uses);
            }
            match carrier(nm) {
                Some(c) => w += &format!("; its value lives in {}", c),
                None => w += ": its value lives in the values it was copied into",
            }
            if !e.defs.is_empty() {
                let shifted = e.defs.iter().any(|d| matches!(d.1.to_uppercase().as_str(), "OPSHR" | "OPSHL"));
                let divided = e.defs.iter().any(|d| d.1.to_uppercase() == "OPDIV");
                if shifted || divided {
                    w += &format!("; a removed {} whose only use was the compare is the mask fold (test reg,-2/-4) \
                                   or the sdiv idiom (cdq;sub;sar): to reproduce a bare `sub; sar 1; jne`, keep the \
                                   pointer-difference idiom and add a zero-code use - `__assume(v >= 0)` on a named \
                                   local of the difference (library L0550)", if shifted { "shift" } else { "division" });
                }
            }
            w
        };
        emit(nm, "?".into(), why);
    }
    out
}

/// c2trace.keep_path. TODO(port): move to trace (c2trace.run_trace) when agent A's port lands
pub(crate) fn keep_path(keep: &str, root: Option<&std::path::Path>) -> String {
    let p = std::path::Path::new(keep);
    if p.is_absolute() {
        return keep.to_string();
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    let norm = |p: &std::path::Path| -> std::path::PathBuf {
        let mut out = std::path::PathBuf::new();
        for c in p.components() {
            match c {
                std::path::Component::ParentDir => { out.pop(); }
                std::path::Component::CurDir => {}
                c => out.push(c.as_os_str()),
            }
        }
        out
    };
    let ab = norm(&cwd.join(p));
    if let Some(root) = root {
        let root = norm(root);
        if norm(&cwd) == root && ab.starts_with(&root) && ab != root && !ab.starts_with(root.join("work")) {
            let rel = ab.strip_prefix(&root).unwrap();
            let nb = root.join("work").join("keep").join(rel);
            eprintln!("c2trace: --keep {} is relative to the repository root: kept in {} instead", keep, nb.display());
            return nb.to_string_lossy().into_owned();
        }
    }
    ab.to_string_lossy().into_owned()
}

/// tsweep's NColor trace (crates/sweep/src/tsweep.rs, agent L): c2ncol.hooks() with why_specs on the CAND hook,
/// then ncol_state (nblk, ntup, ninfo), ncol_fn, ncol_pref. Err((is a sys.exit, message)).
pub fn tsweep_hooks(b: &c2core::Build) -> Result<Vec<String>, (bool, String)> {
    let hook = |key: &str| -> Result<serde_json::Value, (bool, String)> {
        b.get("hooks").and_then(|h| h.get(key)).cloned().ok_or_else(|| {
            (true, format!("c2 {}: no '{}' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name, key))
        })
    };
    if b.table.is_none() {
        return Err((true, "c2ncol: the selected c2 build has no NColor hooks (cl 17.00 x64 only: --c2 17.00)".into()));
    }
    let sval = |v: serde_json::Value| v.as_str().unwrap_or("").to_string();
    let mut hk: Vec<String> = match hook("ncol")? {
        serde_json::Value::Array(a) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
        serde_json::Value::String(s) => vec![s],
        _ => vec![],
    };
    if hk.is_empty() {
        return Err((false, "IndexError: list index out of range".into()));
    }
    hk[CAND as usize] += &format!(",{}", why_specs().join(","));
    hk.push(sval(hook("ncol_state")?).replace("%(nblk)d", &NBLK.to_string()).replace("%(ntup)d", &NTUP.to_string())
        .replace("%(ninfo)d", &(13 * NBLK).to_string()));
    hk.push(sval(hook("ncol_fn")?));
    hk.push(sval(hook("ncol_pref")?));
    Ok(hk)
}

/// c2ncol.parse(text) for tsweep: (cands, state) of the first record (the last one when the first has no
/// candidates); ([], None) without records. Err((is a sys.exit, message)).
pub fn parse_one(text: &str) -> Result<(Vec<J>, J), (bool, String)> {
    let fns = parse_all(text, false, None).map_err(|e| match e {
        Fail::Raise(m) => (false, m),
        Fail::Exit(m, _) => (true, m),
    })?;
    if fns.is_empty() {
        return Ok((vec![], J::Null));
    }
    let f = if fns.len() > 1 && !fns[0].get("cands").map(|c| c.truthy()).unwrap_or(false) { &fns[fns.len() - 1] } else { &fns[0] };
    let cands = f.get("cands").map(|c| c.list().clone()).unwrap_or_default();
    Ok((cands, f.get("state").cloned().unwrap_or(J::Null)))
}

const USAGE: &str = "usage: c2ncol.py SRC --func F [--why] [--absent] [--raw] [--keep DIR] [-- <cl args>]     (needs --c2 17.00)";

pub fn run(argv: Vec<String>) -> i32 {
    match main(argv, false) {
        Ok(rc) => rc,
        Err(Fail::Exit(m, rc)) => {
            eprintln!("{}", m);
            rc
        }
        Err(Fail::Raise(m)) => {
            eprintln!("c2scope c2ncol: error (the Python code raises here): {}", m);
            1
        }
    }
}

/// `run` for a library caller (f4pred regwhy): the same arguments, nothing on stdout (a failed compile's cl output
/// goes to stderr), errors returned.
pub fn run_quiet(argv: Vec<String>) -> Result<i32, String> {
    match main(argv, true) {
        Ok(rc) => Ok(rc),
        Err(Fail::Exit(m, _)) | Err(Fail::Raise(m)) => Err(m),
    }
}

fn main(argv: Vec<String>, quiet: bool) -> R<i32> {
    use std::io::Write;
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(i) => (argv[..i].to_vec(), argv[i + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let (mut src, mut func, mut export, mut keep, mut c2, mut log) = (None::<String>, None::<String>, None::<String>, None::<String>, None::<String>, None::<String>);
    let (mut raw, mut why, mut absent, mut il, mut cov, mut dpa, mut steal) = (false, false, false, false, false, false, false);
    let mut k = 0;
    let bad = |m: String| Fail::Exit(format!("{}\nc2ncol.py: error: {}", USAGE, m), 2);
    while k < argv.len() {
        let a = argv[k].as_str();
        let (key, inline) = match a.split_once('=') {
            Some((x, y)) if a.starts_with("--") => (x, Some(y.to_string())),
            _ => (a, None),
        };
        let val = |k: &mut usize| -> R<String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *k += 1;
            argv.get(*k).cloned().ok_or_else(|| bad(format!("argument {}: expected one argument", key)))
        };
        match key {
            "--func" => func = Some(val(&mut k)?),
            "--export" => export = Some(val(&mut k)?),
            "--keep" => keep = Some(val(&mut k)?),
            "--log" => log = Some(val(&mut k)?),
            "--c2" => c2 = Some(val(&mut k)?),
            "--allow-local" => {}
            "--raw" => raw = true,
            "--why" => why = true,
            "--absent" => absent = true,
            "--il" => il = true,
            "--cov" => cov = true,
            "--dpa" => dpa = true,
            "--steal" => {
                dpa = true;
                steal = true
            }
            _ if !a.starts_with('-') || a == "-" => {
                if src.is_some() {
                    return Err(bad(format!("unrecognized arguments: {}", a)));
                }
                src = Some(a.to_string());
            }
            _ => return Err(bad(format!("unrecognized arguments: {}", a))),
        }
        k += 1;
    }
    let src = src.ok_or_else(|| bad("the following arguments are required: src".into()))?;
    let func = func.filter(|f| !f.is_empty());
    if func.is_none() && export.is_none() {
        return Err(Fail::Exit("c2ncol: --func is required (or --export)".into(), 1));
    }
    let b = c2core::Build::try_select(c2.as_deref()).map_err(|e| Fail::Exit(e, 1))?;
    let hooks = b.get("hooks").cloned();
    let hook = |key: &str| -> R<serde_json::Value> {
        hooks.as_ref().and_then(|h| h.get(key)).cloned().ok_or_else(|| {
            Fail::Exit(format!("c2 {}: no '{}' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name, key), 1)
        })
    };
    if b.table.is_none() {
        return Err(Fail::Exit("c2ncol: the selected c2 build has no NColor hooks (cl 17.00 x64 only: --c2 17.00)".into(), 1));
    }
    let strs = |v: &serde_json::Value| -> Vec<String> {
        match v {
            serde_json::Value::Array(a) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
            serde_json::Value::String(s) => vec![s.clone()],
            _ => vec![],
        }
    };
    let sval = |v: serde_json::Value| v.as_str().unwrap_or("").to_string();
    let mut hk = strs(&hook("ncol")?);
    let mut absent0 = None;
    if why || export.is_some() || absent {
        hk[CAND as usize] += &format!(",{}", why_specs().join(","));
        let mut st = sval(hook("ncol_state")?).replace("%(nblk)d", &NBLK.to_string()).replace("%(ntup)d", &NTUP.to_string())
            .replace("%(ninfo)d", &(13 * NBLK).to_string());
        if export.is_some() {
            for r in avail_regs() {
                st += &format!(",tf65c>0>{}*{}", 4 * r, NAVAIL);
            }
            for r in prefwin_regs() {
                st += &format!(",tf6a0>0>{}*{}", 4 * r, NAVAIL);
            }
            st += ",t119c8>0,t119cc>0,t119d0>0";
            if il {
                st += ",tdccc>0>8>0>0x1c%";
                for (k, v) in [("C2TRACE_ILRAW", "12"), ("C2TRACE_ILSYMW", "11"), ("C2TRACE_ILPAS", "28")] {
                    if std::env::var_os(k).is_none() {
                        std::env::set_var(k, v);
                    }
                }
            }
        }
        hk.push(st);
        hk.push(sval(hook("ncol_fn")?) + if export.is_some() && il { FN_FLAGS } else { "" });
        hk.push(sval(hook("ncol_pref")?));
        let more = |hk: &mut Vec<String>| {
            hk.extend([PRE_HOOK, REGSET_HOOK, PERFUNC_HOOK].iter().map(|s| s.to_string()));
            if cov || dpa {
                hk.extend(cov_hooks());
            }
            if dpa {
                hk.extend(DPA_HOOKS.iter().map(|s| s.to_string()));
            }
            if steal {
                hk.extend(STEAL_HOOKS.iter().map(|s| s.to_string()));
            }
        };
        if export.is_some() && il && b.name.starts_with("17.00") {
            more(&mut hk);
        }
        if absent {
            let rc = strs(&hook("regs_cand")?);
            if rc.is_empty() {
                return Err(Fail::Exit("c2ncol: --absent needs hooks.regs_cand in the build table (17.00)".into(), 1));
            }
            let mut ils = sval(hook("il_spec")?);
            if let Some(x) = ils.strip_prefix('=') {
                ils = x.to_string();
            }
            if ils.ends_with('%') {
                ils.push('+');
            }
            absent0 = Some(hk.len() as i64);
            hk.extend(rc);
            hk.push(format!("@dop2_PreLowerGlobalOpts@4={}", ils));
            more(&mut hk);
        }
    }
    let mut so: Box<dyn Write> = if quiet { Box::new(std::io::stderr()) } else { Box::new(std::io::stdout()) };
    let text = if let Some(l) = log {
        // --log LOG: a kept trace of the same options (the compile skipped; tests/c2ncol_rs_diff.py)
        let b = std::fs::read(&l).map_err(|e| Fail::Exit(format!("{}: {}", l, e), 1))?;
        String::from_utf8_lossy(&b).replace("\r\n", "\n").replace('\r', "\n")
    } else {
        // c2trace.run_trace
        let root = c2core::repo_root();
        let sp = std::path::Path::new(&src);
        let sabs = std::env::current_dir().unwrap_or_default().join(sp);
        if !sabs.is_file() {
            return Err(Fail::Exit(format!("c2trace: {}: no such source file", sabs.display()), 1));
        }
        let keep = keep.map(|k| keep_path(&k, root.as_deref()));
        let dir = match &keep {
            Some(k) => std::path::PathBuf::from(k),
            None => std::env::temp_dir().join(format!("c2ncol_rs_{}", std::process::id())),
        };
        let cl = if cl.is_empty() { vec!["/O2".to_string()] } else { cl };
        let fpat = func.clone().unwrap_or_default();
        let r = trace::runner::run_trace_inproc(&b.name, sp, &dir, Some(&fpat), &hk, &cl, false, None, false);
        if keep.is_none() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        let r = r.map_err(|e| Fail::Exit(e, 1))?;
        if let Some(k) = &keep {
            let _ = writeln!(so, "# kept {}", k);
        }
        if r.rc != 0 {
            let _ = write!(so, "{}", r.cl_out);
            return Ok(r.rc);
        }
        r.log_text
    };
    if raw {
        let _ = write!(so, "{}", text);
        return Ok(0);
    }
    if let Some(ex) = export {
        let mut fns: Vec<J> = parse_all(&text, il, absent0)?.into_iter().filter(|f| f.get("cands").map(|c| c.truthy()).unwrap_or(false)).collect();
        for f in fns.iter_mut() {
            if il && !f.has("regsets") {
                f.set("regsets", J::List(vec![]));
            }
            if absent {
                let rows = absent_rows(f);
                f.set("absent", J::List(rows.into_iter().map(|(a, b, c)| J::List(vec![J::Str(a), J::Str(b), J::Str(c)])).collect()));
            }
        }
        let ncand: usize = fns.iter().map(|f| f.get("cands").map(|c| c.list().len()).unwrap_or(0)).sum();
        let nf = fns.len();
        let base = src.rsplit(['/', '\\']).next().unwrap_or(&src).to_string();
        let doc = obj(vec![("c2", J::Str(b.name.clone())), ("src", J::Str(base)), ("functions", J::List(fns))]);
        let body = pyjson::dumps(&doc, None);
        let body = if cfg!(windows) { body.replace('\n', "\r\n") } else { body };
        std::fs::write(&ex, body).map_err(|e| Fail::Raise(format!("{}: {}", ex, e)))?;
        if !quiet {
            let _ = writeln!(so, "{} functions, {} candidates -> {}", nf, ncand, ex);
        }
        return Ok(0);
    }
    let fns = parse_all(&text, false, absent0)?;
    if fns.is_empty() {
        return Err(Fail::Raise("IndexError: list index out of range".into()));
    }
    let f = if fns.len() > 1 && !fns[0].get("cands").map(|c| c.truthy()).unwrap_or(false) { fns.last().unwrap() } else { &fns[0] };
    let cands = f.get("cands").map(|c| c.list().clone()).unwrap_or_default();
    if cands.is_empty() {
        return Err(Fail::Exit(format!("c2ncol: no NColor events for {} (wrong --func, or the function was not optimized)",
                                      func.clone().unwrap_or("None".into())), 1));
    }
    let given = f.get("given").map(|c| c.list().clone()).unwrap_or_default();
    let state = f.get("state").filter(|s| !matches!(s, J::Null));
    let ab = if absent { Some(absent_rows(f)) } else { None };
    let _ = write!(so, "{}", report(&cands, &given, state, ab.as_deref()));
    Ok(0)
}

/// ncolsim.trace_hooks (agent M, realize's NRun): c2ncol --export's hook list with the IL dump on the function-entry
/// event (sets C2TRACE_ILRAW / ILSYMW / ILPAS when unset, as the Python does). Err: a sys.exit message.
pub fn nrun_hooks(b: &c2core::Build) -> Result<Vec<String>, String> {
    for (k, v) in [("C2TRACE_ILRAW", "12"), ("C2TRACE_ILSYMW", "11")] {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    let hooks = b.get("hooks").cloned();
    let hook = |key: &str| -> Option<serde_json::Value> { hooks.as_ref().and_then(|h| h.get(key)).cloned().filter(|v| !v.is_null()) };
    let sval = |v: Option<serde_json::Value>| v.and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
    let mut hk: Vec<String> = match hook("ncol") {
        Some(serde_json::Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
        Some(serde_json::Value::String(s)) => vec![s],
        _ => return Err("c2ncol: the selected c2 build has no NColor hooks (cl 17.00 x64 only: --c2 17.00)".into()),
    };
    hk[CAND as usize] += &format!(",{}", why_specs().join(","));
    let mut st = sval(hook("ncol_state")).replace("%(nblk)d", &NBLK.to_string()).replace("%(ntup)d", &NTUP.to_string())
        .replace("%(ninfo)d", &(13 * NBLK).to_string());
    for r in avail_regs() {
        st += &format!(",tf65c>0>{}*{}", 4 * r, NAVAIL);
    }
    for r in prefwin_regs() {
        st += &format!(",tf6a0>0>{}*{}", 4 * r, NAVAIL);
    }
    st += ",t119c8>0,t119cc>0,t119d0>0";
    st += ",tdccc>0>8>0>0x1c%";
    if std::env::var_os("C2TRACE_ILPAS").is_none() {
        std::env::set_var("C2TRACE_ILPAS", "28");
    }
    hk.push(st);
    let il = sval(hook("il_spec"));
    hk.push(sval(hook("ncol_fn")) + &match il.split_once(',') { Some((_, r)) if !il.is_empty() => format!(",{}", r), _ => String::new() });
    hk.push(sval(hook("ncol_pref")));
    hk.push(PRE_HOOK.to_string());
    if hk.len() as i64 == REGSET {
        hk.push(REGSET_HOOK.to_string());
        hk.push(PERFUNC_HOOK.to_string());
    }
    Ok(hk)
}

/// c2ncol.parse_all(text) for a library caller (agent M): the records as the Python's dicts. Err: the exception text.
pub fn parse_all_j(text: &str) -> Result<Vec<J>, String> {
    parse_all(text, false, None).map_err(|e| match e {
        Fail::Raise(m) | Fail::Exit(m, _) => m,
    })
}

/// REGSET_HOOK is in nrun_hooks' list (the records then get `regsets: []` when no event came)
pub fn regset_hook() -> &'static str {
    REGSET_HOOK
}
