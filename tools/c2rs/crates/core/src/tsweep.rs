//! tools/tsweep.py's scoring library: cl_errors, listing_offsets, regdiff, bdiff (_bparts' n), rdiff (_rscore: bdiff up
//! to register renaming and scheduling; moved here from crates/il2c/src/tsw.rs), posdiff. Used by il2c's round trip,
//! slots::slotwant and the sweep (crates/sweep). The listing readers (listing_instrs, orig_instrs, cs_text, _bside) are crate::listing.
//! The sweep itself (tsweep.py main / Ctx) is crates/sweep/src/tsweep.rs.

macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

/// tsweep.cl_errors: the compiler's error lines (warnings dropped), or the plain tail
pub fn cl_errors(text: &str, n: usize) -> String {
    let errs: Vec<&str> = pylines(text).into_iter().filter(|l| re!(r"\b(fatal )?error\b").is_match(l) && !re!(r"\bwarning C\d+").is_match(l))
        .map(|l| l.trim()).collect();
    if !errs.is_empty() {
        errs.join("; ").chars().take(n).collect()
    } else {
        let c: Vec<char> = text.chars().collect();
        c[c.len().saturating_sub(n)..].iter().collect()
    }
}

/// str.splitlines()
fn pylines(text: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut start = 0;
    let b: Vec<(usize, char)> = text.char_indices().collect();
    let mut k = 0;
    while k < b.len() {
        let (i, c) = b[k];
        if matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            out.push(&text[start..i]);
            let mut next = i + c.len_utf8();
            if c == '\r' && b.get(k + 1).map(|x| x.1) == Some('\n') {
                next += 1;
                k += 1;
            }
            start = next;
        }
        k += 1;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// tsweep.listing_offsets: {offset: 'mnemonic operands'} of a function in our listing (latin-1 text)
pub fn listing_offsets(asm: &std::path::Path, func: &str) -> Result<BTreeMap<i64, String>, String> {
    let text: String = std::fs::read(asm).map_err(|e| e.to_string())?.iter().map(|&c| c as char).collect();
    let (i, j) = listing_proc(&text, func)?;
    let mut out = BTreeMap::new();
    let mut pend: Option<i64> = None;
    let cmt = re!(r"\s*;.*");
    for ln in text[i..j].lines() {
        if let Some(m) = re!(r"^\s+([0-9a-f]{5})\t[0-9a-f ]+(?:\t+ (\w+)\s*(.*))?$").captures(ln) {
            let off = i64::from_str_radix(&m[1], 16).unwrap_or(0);
            if let Some(g2) = m.get(2) {
                let ops = cmt.replace(m.get(3).map_or("", |x| x.as_str()), "");
                out.insert(off, format!("{} {}", g2.as_str(), ops).trim().to_string());
                pend = None;
            } else {
                pend = Some(off);
            }
        } else if let (Some(c), Some(p)) = (re!(r"^\t[0-9a-f ]+\t+ (\w+)\s*(.*)").captures(ln), pend) {
            let ops = cmt.replace(c.get(2).map_or("", |x| x.as_str()), "");
            out.insert(p, format!("{} {}", &c[1], ops).trim().to_string());
            pend = None;
        }
    }
    Ok(out)
}

/// tsweep.posdiff: the positional difference over the common length
pub fn posdiff(ours: &Instrs, orig: &Instrs, x64: bool) -> i64 {
    cs_text(ours, x64).iter().zip(&orig.raw).filter(|(a, b)| ins_key(&a.0, &a.1, x64) != ins_key(&b.0, &b.1, x64)).count() as i64
}

use crate::listing::{bshape, bside, cs_text, ins_key, listing_proc, matching_blocks, Instrs};
use std::collections::{BTreeMap, HashMap, HashSet};

fn lcs_count<T: Eq + std::hash::Hash>(a: &[T], b: &[T]) -> i64 {
    let blocks: Vec<_> = matching_blocks(a, b).into_iter().filter(|m| m.size > 0).collect();
    let Some(last) = blocks.last() else { return (a.len() + b.len()) as i64 };
    let matched: usize = blocks.iter().map(|m| m.size).sum();
    (last.a + last.size - matched) as i64 + (b.len() - matched) as i64
}

/// tsweep.regdiff
pub fn regdiff(ours: &Instrs, orig: &[(String, String)], x64: bool) -> i64 {
    let keys = |lst: &[(String, String)]| -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = vec![];
        for (mn, ops) in lst {
            let k = ins_key(mn, ops, x64);
            let pad = k.0 == "npad" && k.1.is_empty();
            if !(pad && out.last() == Some(&k)) {
                out.push(k);
            }
        }
        out
    };
    lcs_count(&keys(&cs_text(ours, x64)), &keys(orig))
}

/// tsweep.bdiff
pub fn bdiff(ours: &Instrs, orig: &Instrs, x64: bool) -> i64 {
    if ours.decoded.is_none() {
        return regdiff(ours, &orig.raw, x64);
    }
    let va0 = orig.va0;
    let (a, at_a, tg_a) = bside(ours, va0, x64);
    let (b, at_b, tg_b) = bside(orig, va0, x64);
    let sa: Vec<_> = a.iter().map(|x| bshape(x, x64)).collect();
    let sb: Vec<_> = b.iter().map(|x| bshape(x, x64)).collect();
    let blocks: Vec<_> = matching_blocks(&sa, &sb).into_iter().filter(|m| m.size > 0).collect();
    let Some(last) = blocks.last() else { return (a.len() + b.len()) as i64 };
    let matched: usize = blocks.iter().map(|m| m.size).sum();
    let n = (last.a + last.size - matched) as i64 + (b.len() - matched) as i64;
    let amap: BTreeMap<usize, usize> = blocks.iter().flat_map(|m| (0..m.size).map(move |k| (m.a + k, m.b + k))).collect();
    let fields = amap.iter().filter(|(i, j)| a[**i] != b[**j]).count() as i64;
    let bmatched: HashSet<usize> = amap.values().cloned().collect();
    let mut jumps = 0;
    for (i, j) in &amap {
        if let (Some(ta), Some(tb)) = (tg_a.get(i), tg_b.get(j)) {
            if let (Some(ti), Some(tj)) = (at_a.get(&(*ta as i64)), at_b.get(&(*tb as i64))) {
                if amap.contains_key(ti) && bmatched.contains(tj) && amap[ti] != *tj {
                    jumps += 1;
                }
            }
        }
    }
    let first_va = |at: &HashMap<i64, usize>| -> HashMap<usize, i64> {
        let mut v: Vec<(i64, usize)> = at.iter().map(|(va, k)| (*va, *k)).collect();
        v.sort();
        v.reverse();
        let mut out = HashMap::new();
        for (va, k) in v {
            out.insert(k, va);
        }
        out
    };
    let (ka, kb) = (first_va(&at_a), first_va(&at_b));
    let mut shifts = 0;
    let mut prev: Option<i64> = None;
    for (i, j) in &amap {
        if let (Some(x), Some(y)) = (ka.get(i), kb.get(j)) {
            let dlt = x - (y - va0.unwrap_or(0));
            if prev.is_some() && Some(dlt) != prev {
                shifts += 1;
            }
            prev = Some(dlt);
        }
    }
    n + fields + jumps + shifts
}

/// Python str.strip()
fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// Python int(s, 0) for the digits rview reads (lift2il::py::int0's rules)
fn int0(l: &str) -> Option<i64> {
    if let Some(h) = l.strip_prefix("0x") {
        return i64::from_str_radix(h, 16).ok();
    }
    if l.is_empty() || !l.bytes().all(|c| c.is_ascii_digit()) || (l.len() > 1 && l.starts_with('0') && l.bytes().any(|c| c != b'0')) {
        return None;
    }
    l.parse().ok()
}

// ------------------------------------------------------------------------------------------------------- rdiff

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum K {
    R(String),
    Slot(char, i64),
}

#[derive(Clone, Debug, PartialEq)]
enum RV {
    One(String),
    Two(String, String),
}

type View = (Vec<String>, Option<String>, Vec<RV>, Option<K>, Vec<K>);

fn rfam(r: &str, x64: bool) -> String {
    let base: &[(&str, &str)] = if x64 {
        &[("a", "rax eax ax al ah"), ("c", "rcx ecx cx cl ch"), ("d", "rdx edx dx dl dh"), ("b", "rbx ebx bx bl bh"),
          ("si", "rsi esi si sil"), ("di", "rdi edi di dil"), ("bp", "rbp ebp bp bpl")]
    } else {
        &[("a", "eax ax al ah"), ("c", "ecx cx cl ch"), ("d", "edx dx dl dh"), ("b", "ebx bx bl bh"), ("si", "esi si"),
          ("di", "edi di"), ("bp", "ebp bp")]
    };
    for (f, names) in base {
        if names.split(' ').any(|n| n == r) {
            return f.to_string();
        }
    }
    if x64 {
        if let Some(c) = re!(r"^r(\d+)[dwb]?$").captures(r) {
            let k: i64 = c[1].parse().unwrap_or(0);
            if (8..16).contains(&k) {
                return format!("r{}", k);
            }
        }
    }
    panic!("KeyError: {:?}", r)   // unreachable: rreg only matches these names
}

fn rreg(x64: bool) -> &'static regex::Regex {
    if x64 {
        re!(r"\b(r[abcd]x|e?[abcd]x|[abcd][lh]|r[sd]i|e?[sd]i|[sd]il|r[b]p|e?bp|bpl|r(?:[89]|1[0-5])[dwb]?)\b")
    } else {
        re!(r"\b(e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp)\b")
    }
}

fn rwidth(r: &str, x64: bool) -> &'static str {
    let c: Vec<char> = r.chars().collect();
    let last = *c.last().unwrap();
    let first = c[0];
    let r8s = ["sil", "dil", "bpl"].contains(&r);
    if ("lh".contains(last) && !r8s) || (last == 'b' && first == 'r') || r8s {
        return "r8";
    }
    let mid: String = c[1..c.len() - 1].iter().collect();
    if c.len() == 2 || (last == 'w' && first == 'r' && !mid.is_empty() && mid.chars().all(|x| x.is_ascii_digit())) {
        return "r16";
    }
    let tail: String = c[1..].iter().collect();
    if x64 && ((first == 'r' && !"dwb".contains(last)) || (first == 'r' && !tail.is_empty() && tail.chars().all(|x| x.is_ascii_digit()))) {
        return "r64";
    }
    "r"
}

const RPURE: [&str; 6] = ["mov", "lea", "movzx", "movsx", "movsxd", "pop"];
const RSTORE: [&str; 11] = ["mov", "fstp", "fst", "fistp", "fist", "movss", "movsd", "movq", "movd", "movaps", "movups"];

fn saved(f: &str, x64: bool) -> bool {
    ["b", "si", "di", "bp"].contains(&f) || (x64 && ["r12", "r13", "r14", "r15"].contains(&f))
}

fn rview(keys: &[Vec<String>], x64: bool) -> Vec<View> {
    let frame = keys.iter().take(8).any(|k| {
        k.len() >= 3 && k[0] == "mov" && ((k[1] == "ebp" && k[2] == "esp") || (k[1] == "rbp" && k[2] == "rsp"))
    });
    let (fp, word) = if x64 { ("rbp", 8) } else { ("ebp", 4) };
    let rr = rreg(x64);
    let mut out = vec![];
    let mut depth: i64 = 0;
    let mut written: HashSet<String> = HashSet::new();
    for k in keys {
        let mut slots: Vec<K> = vec![];
        let ops: Vec<String> = k[1..].iter().map(|o| {
            re!(r"\[(esp|ebp|rsp|rbp)([+-]\d+)?\]").replace_all(o, |m: &regex::Captures| {
                let b = &m[1];
                let d: i64 = m.get(2).map_or(0, |x| x.as_str().trim_start_matches('+').parse().unwrap_or(0));
                let bp = b == "ebp" || b == "rbp";
                if bp && !frame {
                    return m[0].to_string();
                }
                let name = if bp { K::Slot('b', d) } else { K::Slot('s', d - depth) };
                let K::Slot(_, v) = name else { unreachable!() };
                if v > 0 {
                    let a = if bp { d } else { d - depth + word };
                    return format!("[arg{}{}]", if a >= 0 { "+" } else { "" }, a);
                }
                slots.push(name);
                "[slot]".to_string()
            }).to_string()
        }).collect();
        let mn = k[0].clone();
        let mut shape = vec![mn.clone()];
        for o in &ops {
            shape.push(if frame && o == fp { o.clone() } else { rr.replace_all(o, |m: &regex::Captures| rwidth(&m[1], x64).to_string()).to_string() });
        }
        let mut regs: Vec<Vec<RV>> = ops.iter().map(|o| rr.captures_iter(o).map(|c| c[1].to_string())
            .filter(|r| !(frame && r == fp)).map(|r| RV::One(rfam(&r, x64))).collect()).collect();
        for (q, o) in ops.iter().enumerate() {
            if regs[q].len() == 2 && !o.contains('*') && o.contains('[') {
                let (RV::One(a), RV::One(b)) = (regs[q][0].clone(), regs[q][1].clone()) else { continue };
                regs[q] = vec![RV::Two(a, b)];
            }
        }
        let mut wreg: Option<String> = None;
        let m: Option<String> = ops.first().and_then(|o| {
            let t = py_strip(o);
            rr.captures(t).filter(|c| c.get(0).unwrap().start() == 0 && c.get(0).unwrap().end() == t.len()).map(|c| c[1].to_string())
        });
        if let Some(r) = &m {
            if !(frame && r == fp) {
                if (RPURE.contains(&mn.as_str()) && (["r", "r64"].contains(&rwidth(r, x64)) || ["movzx", "movsx", "movsxd"].contains(&mn.as_str())))
                    || mn.starts_with("set") {
                    wreg = Some(rfam(r, x64));
                } else if (mn == "xor" || mn == "sub") && ops.len() == 2 && py_strip(&ops[0]) == py_strip(&ops[1]) {
                    wreg = Some(rfam(r, x64));
                    regs = vec![];
                }
            }
        }
        let mut rregs: Vec<RV> = if wreg.is_some() { regs.iter().skip(1).flatten().cloned().collect() } else { regs.iter().flatten().cloned().collect() };
        let first_saved = |rr_: &Vec<RV>| matches!(rr_.first(), Some(RV::One(f)) if saved(f, x64) && !written.contains(f));
        if mn == "push" && first_saved(&rregs) {
            rregs = vec![];
            shape = vec!["push".into(), format!("save {}", k[1])];
        } else if x64 && mn == "mov" && depth == 0 && ops.len() == 2 && shape[1].contains("[arg") && first_saved(&rregs) {
            rregs = vec![];
            shape = vec!["mov".into(), shape[1].clone(), format!("save {}", k[2])];
            slots = vec![];
        }
        if let Some(r) = &m {
            if !["push", "cmp", "test"].contains(&mn.as_str()) {
                written.insert(rfam(r, x64));
            }
        }
        let mut wslot = None;
        if !slots.is_empty() && !ops.is_empty() && ops[0].contains("[slot]") && RSTORE.contains(&mn.as_str())
            && !(ops.len() > 1 && ops[1].contains("[slot]")) {
            wslot = Some(slots.remove(0));
        }
        out.push((shape, wreg, rregs, wslot, slots));
        if mn == "push" {
            depth += word;
        } else if mn == "pop" {
            depth -= word;
        } else if (mn == "sub" || mn == "add") && k.len() == 3 && (k[1] == "esp" || k[1] == "rsp") && re!(r"^(?:0x[0-9a-f]+|\d+)$").is_match(&k[2]) {
            let v = int0(&k[2]).unwrap_or(0);
            depth += if mn == "sub" { v } else { -v };
        }
    }
    out
}

fn rparts1(ka: &[Vec<String>], kb: &[Vec<String>], win: usize, keyed: bool, x64: bool) -> i64 {
    let (va, vb) = (rview(ka, x64), rview(kb, x64));
    let sa: Vec<Vec<String>> = va.iter().map(|x| x.0.clone()).collect();
    let sb: Vec<Vec<String>> = vb.iter().map(|x| x.0.clone()).collect();
    let blocks: Vec<_> = if keyed {
        let ala: Vec<_> = ka.iter().map(|x| bshape(x, x64)).collect();
        let alb: Vec<_> = kb.iter().map(|x| bshape(x, x64)).collect();
        matching_blocks(&ala, &alb)
    } else {
        matching_blocks(&sa, &sb)
    }.into_iter().filter(|m| m.size > 0).collect();
    let Some(last) = blocks.last() else { return (sa.len() + sb.len()) as i64 };
    let mut amap: Vec<(usize, usize)> = blocks.iter().flat_map(|m| (0..m.size).map(move |k| (m.a + k, m.b + k))).collect();
    let aligned_fields = amap.iter().filter(|(i, j)| sa[*i] != sb[*j]).count() as i64;
    let mut keys: Vec<usize> = amap.iter().map(|x| x.0).collect();
    keys.sort();
    let amap0: HashMap<usize, usize> = amap.iter().cloned().collect();
    let inmap: HashSet<usize> = keys.iter().cloned().collect();
    let mut ua: Vec<usize> = (0..last.a + last.size).filter(|i| !inmap.contains(i)).collect();
    let taken: HashSet<usize> = amap.iter().map(|x| x.1).collect();
    let mut ub: Vec<usize> = (0..sb.len()).filter(|j| !taken.contains(j)).collect();
    let near = |i: usize| -> usize {
        let p = keys.partition_point(|&k| k < i);
        if p > 0 { amap0[&keys[p - 1]] } else { 0 }
    };
    let pair = |same: &dyn Fn(&Vec<String>, &Vec<String>) -> bool, ua: &mut Vec<usize>, ub: &mut Vec<usize>, amap: &mut Vec<(usize, usize)>| -> i64 {
        let mut n = 0;
        for i in ua.clone() {
            let p = near(i);
            let j = ub.iter().copied().find(|&j| (j as i64 - p as i64).unsigned_abs() as usize <= win && same(&sa[i], &sb[j]));
            if let Some(j) = j {
                ua.retain(|&x| x != i);
                if let Some(q) = ub.iter().position(|&x| x == j) {
                    ub.remove(q);
                }
                amap.push((i, j));
                n += 1;
            }
        }
        n
    };
    let moved = pair(&|x, y| x == y, &mut ua, &mut ub, &mut amap);
    let num = re!(r"[+-]?(?:0x[0-9a-f]+|\d+)\b");
    let fields = aligned_fields + pair(&|x, y| x.len() == y.len() && x[0] == y[0]
        && x[1..].iter().zip(&y[1..]).all(|(p, q)| num.replace_all(p, "#") == num.replace_all(q, "#")), &mut ua, &mut ub, &mut amap);
    let mut fw: HashMap<K, K> = HashMap::new();
    let mut bw: HashMap<K, K> = HashMap::new();
    fn bind(fw: &mut HashMap<K, K>, bw: &mut HashMap<K, K>, x: K, y: K) {
        if let Some(v) = fw.get(&x).cloned() {
            bw.remove(&v);
        }
        if let Some(v) = bw.get(&y).cloned() {
            fw.remove(&v);
        }
        fw.insert(x.clone(), y.clone());
        bw.insert(y, x);
    }
    fn drop(fw: &mut HashMap<K, K>, bw: &mut HashMap<K, K>, x: K) {
        if let Some(v) = fw.remove(&x) {
            bw.remove(&v);
        }
        if let Some(v) = bw.remove(&x) {
            fw.remove(&v);
        }
    }
    let (mut reads, mut order) = (0i64, 0i64);
    let mut ord = amap.clone();
    ord.sort_by_key(|x| x.1);
    for (i, j) in ord {
        let (ka_, wa, ra, sa_w, sa_r) = &va[i];
        let (kb_, wb, rb, sb_w, sb_r) = &vb[j];
        let mut pairs: Vec<(K, K)> = vec![];
        for (x, y) in ra.iter().zip(rb) {
            match (x, y) {
                (RV::Two(x0, x1), RV::Two(y0, y1)) => {
                    let (mut y0, mut y1) = (y0.clone(), y1.clone());
                    let fx0 = fw.get(&K::R(x0.clone())).cloned();
                    let fx1 = fw.get(&K::R(x1.clone())).cloned();
                    if fx0 != Some(K::R(y0.clone())) && (fx0 == Some(K::R(y1.clone())) || fx1 == Some(K::R(y0.clone()))) {
                        std::mem::swap(&mut y0, &mut y1);
                        order += 1;
                    }
                    pairs.push((K::R(x0.clone()), K::R(y0)));
                    pairs.push((K::R(x1.clone()), K::R(y1)));
                }
                (RV::One(x), RV::One(y)) => pairs.push((K::R(x.clone()), K::R(y.clone()))),
                (RV::Two(x0, _), RV::One(y)) => pairs.push((K::R(x0.clone()), K::R(y.clone()))),
                (RV::One(x), RV::Two(y0, _)) => pairs.push((K::R(x.clone()), K::R(y0.clone()))),
            }
        }
        for (x, y) in sa_r.iter().zip(sb_r) {
            pairs.push((x.clone(), y.clone()));
        }
        for (x, y) in pairs {
            if fw.get(&x) == Some(&y) || (x == y && !fw.contains_key(&x) && !bw.contains_key(&y)) {
                fw.entry(x.clone()).or_insert(y.clone());
                bw.entry(y).or_insert(x);
                continue;
            }
            reads += 1;
            bind(&mut fw, &mut bw, x, y);
        }
        let wa_ = wa.clone().map(K::R);
        let wb_ = wb.clone().map(K::R);
        for (x, y) in [(wa_, wb_), (sa_w.clone(), sb_w.clone())] {
            if let (Some(x), Some(y)) = (x, y) {
                bind(&mut fw, &mut bw, x, y);
            }
        }
        if ka_[0] == "call" && kb_[0] == "call" {
            drop(&mut fw, &mut bw, K::R("c".into()));
            drop(&mut fw, &mut bw, K::R("d".into()));
            bind(&mut fw, &mut bw, K::R("a".into()), K::R("a".into()));
        }
    }
    let unmatched = (ua.len() + ub.len()) as i64;
    unmatched + moved + fields + reads + order
}

/// tsweep.rdiff
pub fn rdiff(ours: &Instrs, orig: &Instrs, x64: bool) -> i64 {
    if ours.decoded.is_none() {
        return regdiff(ours, &orig.raw, x64);
    }
    let va0 = orig.va0;
    let ka = bside(ours, va0, x64).0;
    let kb = bside(orig, va0, x64).0;
    let a = rparts1(&ka, &kb, 8, false, x64);
    let b = rparts1(&ka, &kb, 8, true, x64);
    if b < a { b } else { a }
}
