//! merges: tail and head merges of the late flow optimiser (tools/c2merges.py, docs/c2/il_fg.md §7.5).

use indexmap::IndexMap;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use trace::Val;

const KEYS: &[&str] = &[
    "late", "once", "trytail", "dotail", "walk", "size", "match", "ftail", "cross", "tryhead",
    "dohead", "jcchead", "final",
];

fn is_reg(s: &str) -> bool {
    if matches!(
        s,
        "eax"
            | "ecx"
            | "edx"
            | "ebx"
            | "esp"
            | "ebp"
            | "esi"
            | "edi"
            | "al"
            | "cl"
            | "dl"
            | "bl"
            | "ah"
            | "ch"
            | "dh"
            | "bh"
            | "ax"
            | "cx"
            | "dx"
            | "bx"
            | "si"
            | "di"
            | "bp"
            | "sp"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "sil"
            | "dil"
            | "bpl"
            | "spl"
    ) {
        return true;
    }
    if let Some(rest) = s.strip_prefix("xmm") {
        if let Ok(n) = rest.parse::<u32>() {
            return n < 16;
        }
        return false;
    }
    if let Some(rest) = s.strip_prefix('r') {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits_end == 0 {
            return false;
        }
        if let Ok(n) = rest[..digits_end].parse::<u32>() {
            if (8..16).contains(&n) {
                let suf = &rest[digits_end..];
                return matches!(suf, "" | "d" | "w" | "b");
            }
        }
    }
    false
}

fn rx_memreg() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(r"\b(e[abcd]x|e[sd]i|e[bs]p|r[abcd]x|r[sd]i|r[bs]p|r(?:8|9|1[0-5])[dwb]?)\b")
            .unwrap()
    })
}

fn rx_iline() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^I (\S+) (\S+) (\d+) (\d+) \|(.*?)(?: ; (.*))?$").unwrap())
}

fn rx_not_assign() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(r"(?i)^(_?jcc|jmp|call|ret|_?switch|_epush|_epop|push|pop)$").unwrap()
    })
}

fn rx_call_s0() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\bs0=(\S+)").unwrap())
}

fn rx_tgt_l() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\bs0=L([0-9a-f]+)").unwrap())
}

fn rx_sp_word() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\b[er]sp\b").unwrap())
}

fn rx_shown_verdict() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"call target|register").unwrap())
}

fn py_fmt_x(n: i64) -> String {
    if n < 0 {
        format!("-{:x}", n.wrapping_neg() as u64)
    } else {
        format!("{:x}", n as u64)
    }
}

fn val_key(v: &Val) -> String {
    match v {
        Val::Int(i) => py_fmt_x(*i),
        Val::Str(s) => s.clone(),
    }
}

fn val_truthy(v: &Val) -> bool {
    match v {
        Val::Int(i) => *i != 0,
        Val::Str(s) => !s.is_empty(),
    }
}

fn parse_ints(vals: &[String]) -> Vec<Val> {
    vals.iter()
        .map(|v| match trace::py_hex(v) {
            Some(i) => Val::Int(i),
            None => Val::Str(v.clone()),
        })
        .collect()
}

fn demux(log: &str) -> Vec<&str> {
    if !log.contains("\n# thread ") {
        return log.lines().collect();
    }
    let mut per: IndexMap<&str, Vec<&str>> = IndexMap::new();
    let mut thr = "0";
    for ln in log.lines() {
        if let Some(rest) = ln.strip_prefix("# thread ") {
            if let Some(t) = rest.split_whitespace().next() {
                thr = t;
            }
            continue;
        }
        per.entry(thr).or_default().push(ln);
    }
    per.into_values().flatten().collect()
}

#[derive(Clone, Debug)]
struct LineInfo {
    op: String,
    line: Option<i64>,
    ops: String,
    notes: String,
}

#[derive(Clone, Debug)]
struct Rec {
    kind: &'static str,
    args: Vec<Val>,
    depth: i64,
    sub: Vec<usize>,
    ret: Option<i64>,
    xvals: Vec<String>,
    it: usize,
    walk: Option<Vec<Val>>,
    size: Option<Vec<Val>>,
}

struct Func {
    name: String,
    mode: i64,
    lines: HashMap<String, LineInfo>,
    final_off: HashMap<String, (i64, String)>,
    recs: Vec<Rec>,
    ev: Vec<usize>,
    it: usize,
    seq: Vec<Vec<String>>,
    final_lines: Vec<String>,
}

enum IlDst {
    Dump(usize, usize), // (func_idx, dump_idx)
    Final(usize),       // func_idx
}

fn c2scratch_offsets(final_lines: &[String]) -> HashMap<String, (i64, String)> {
    let mut off: i64 = 0;
    let mut pos = HashMap::new();
    for l in final_lines {
        if l.starts_with("I ") {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 5 {
                if let Ok(sz) = f[4].parse::<i64>() {
                    pos.insert(f[1].to_string(), (off, f[2].to_string()));
                    off += sz;
                }
            }
        }
    }
    pos
}

fn parse(log: &str) -> Result<Vec<Func>, String> {
    let mut funcs: Vec<Func> = Vec::new();
    let mut cur: Option<usize> = None;
    let mut ildst: Option<IlDst> = None;
    let mut stack: Vec<usize> = Vec::new();

    for ln in demux(log) {
        if let Some(rest) = ln.strip_prefix("T ") {
            match ildst {
                Some(IlDst::Dump(fi, di)) => funcs[fi].seq[di].push(rest.to_string()),
                Some(IlDst::Final(fi)) => funcs[fi].final_lines.push(rest.to_string()),
                None => {}
            }
            continue;
        }
        if !(ln.starts_with("E ") || ln.starts_with("X ")) {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else {
            continue;
        };
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let hk_idx = f[3].parse::<usize>().ok().filter(|&i| i < KEYS.len());
        let Some(hk_idx) = hk_idx else {
            return Err(format!(
                "this log was not traced with merges' hooks (event hook {} is not one of its {}): a \
                 c2force or other tool's c2trace.log cannot be read with --from. Trace the merges \
                 instead: `c2trace.py merges SRC --func F [--keep DIR] -- FLAGS`, with \
                 C2FORCE=FILE.c2force in the environment for the forced build",
                f[3],
                KEYS.len()
            ));
        };
        let k = KEYS[hk_idx];
        let vals = trace::split(rest);
        if f[0] == "E" {
            ildst = None;
            if k == "late" {
                let mode = vals
                    .first()
                    .and_then(|v| trace::py_hex(v))
                    .unwrap_or(0);
                let name = vals
                    .get(1)
                    .map(|v| v.trim_matches('"').to_string())
                    .unwrap_or_default();
                let fi = funcs.len();
                funcs.push(Func {
                    name,
                    mode,
                    lines: HashMap::new(),
                    final_off: HashMap::new(),
                    recs: Vec::new(),
                    ev: Vec::new(),
                    it: 0,
                    seq: Vec::new(),
                    final_lines: Vec::new(),
                });
                cur = Some(fi);
                stack.clear();
                continue;
            }
            if k == "final" {
                let name = vals
                    .first()
                    .map(|v| v.trim_matches('"'))
                    .unwrap_or("");
                if let Some(fi) = funcs.iter().rposition(|g| g.name == name) {
                    funcs[fi].final_lines.clear();
                    ildst = Some(IlDst::Final(fi));
                }
                continue;
            }
            let Some(fi) = cur else {
                continue;
            };
            if k == "once" {
                funcs[fi].it += 1;
                let di = funcs[fi].seq.len();
                funcs[fi].seq.push(Vec::new());
                ildst = Some(IlDst::Dump(fi, di));
                continue;
            }
            let depth = f[2].parse::<i64>().unwrap_or(0);
            let args = parse_ints(&vals);
            while let Some(&top) = stack.last() {
                let tr = &funcs[fi].recs[top];
                if tr.depth >= depth && tr.kind != "walk" && tr.kind != "size" {
                    stack.pop();
                } else {
                    break;
                }
            }
            if k == "walk" || k == "size" {
                if let Some(&dotail_idx) = stack
                    .iter()
                    .rev()
                    .find(|&&s| funcs[fi].recs[s].kind == "dotail")
                {
                    if k == "walk" {
                        funcs[fi].recs[dotail_idx].walk = Some(args);
                    } else {
                        funcs[fi].recs[dotail_idx].size = Some(args);
                    }
                }
                continue;
            }
            let it = funcs[fi].it;
            let ri = funcs[fi].recs.len();
            funcs[fi].recs.push(Rec {
                kind: k,
                args,
                depth,
                sub: Vec::new(),
                ret: None,
                xvals: Vec::new(),
                it,
                walk: None,
                size: None,
            });
            if let Some(&parent) = stack.last() {
                funcs[fi].recs[parent].sub.push(ri);
            } else {
                funcs[fi].ev.push(ri);
            }
            stack.push(ri);
        } else {
            let Some(fi) = cur else {
                continue;
            };
            let d = f[2].parse::<i64>().unwrap_or(0);
            while let Some(&top) = stack.last() {
                if funcs[fi].recs[top].depth > d {
                    stack.pop();
                } else {
                    break;
                }
            }
            if let Some(&top) = stack.last() {
                if funcs[fi].recs[top].depth == d && funcs[fi].recs[top].kind == k {
                    let ret = vals
                        .first()
                        .filter(|v| v.as_str() != "?")
                        .and_then(|v| trace::py_hex(v));
                    funcs[fi].recs[top].ret = ret;
                    funcs[fi].recs[top].xvals = vals;
                    stack.pop();
                }
            }
        }
    }

    let iline = rx_iline();
    for g in &mut funcs {
        let mut lines = HashMap::new();
        for dump in &g.seq {
            for l in dump {
                if let Some(m) = iline.captures(l) {
                    let key = m[1].to_string();
                    let op = m[2].to_string();
                    let line = m[3].parse::<i64>().ok();
                    let ops = m[5].to_string();
                    let notes = m.get(6).map(|n| n.as_str().to_string()).unwrap_or_default();
                    lines.insert(
                        key,
                        LineInfo {
                            op,
                            line,
                            ops,
                            notes,
                        },
                    );
                } else if l.starts_with("L ") {
                    if let Some(tok) = l.split_whitespace().nth(1) {
                        lines.insert(
                            tok.to_string(),
                            LineInfo {
                                op: "label".to_string(),
                                line: None,
                                ops: String::new(),
                                notes: String::new(),
                            },
                        );
                    }
                }
            }
        }
        g.lines = lines;
        g.final_off = c2scratch_offsets(&g.final_lines);
    }

    Ok(funcs)
}

fn tokens(ops: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lvl: i64 = 0;
    for ch in ops.chars() {
        if ch == '[' {
            lvl += 1;
        } else if ch == ']' {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn bare(tok: &str) -> &str {
    let t = tok.split(':').next().unwrap_or(tok);
    t.split('=').next().unwrap_or(t)
}

fn classify(a: Option<&LineInfo>, b: Option<&LineInfo>, names: &[Val]) -> (&'static str, String) {
    let (Some(a), Some(b)) = (a, b) else {
        return ("instruction", "(not in the dump)".to_string());
    };
    if a.op != b.op {
        return ("instruction", format!("{} / {}", a.op, b.op));
    }
    let ta = tokens(&a.ops);
    let tb = tokens(&b.ops);
    let (na, nb) = (&a.notes, &b.notes);
    let call = a.op.to_lowercase().contains("call");
    if call && names.len() == 2 {
        if let (Val::Str(n0), Val::Str(n1)) = (&names[0], &names[1]) {
            let s0 = n0.trim_matches('"');
            let s1 = n1.trim_matches('"');
            if !s0.is_empty() && !s1.is_empty() && n0 != n1 {
                return ("call target", format!("{} / {}", s0, s1));
            }
        }
    }
    if call {
        let ca = rx_call_s0().captures(na).map(|m| m[1].to_string());
        let cb = rx_call_s0().captures(nb).map(|m| m[1].to_string());
        if let (Some(sa), Some(sb)) = (ca, cb) {
            if sa != sb {
                return ("call target", format!("{} / {}", sa, sb));
            }
        }
    }
    let memreg = rx_memreg();
    for (x, y) in ta.iter().zip(tb.iter()) {
        if x == y {
            continue;
        }
        let (bx, by) = (bare(x), bare(y));
        if is_reg(bx) && is_reg(by) && bx != by {
            return ("register", format!("{} / {}", bx, by));
        }
        if (call && x != y && !x.contains('[') && !x.starts_with(['s', 't', 'k']))
            || (call && bx != by && !x.contains('['))
        {
            return ("call target", format!("{} / {}", bx, by));
        }
        let mx: Vec<&str> = memreg.find_iter(x).map(|m| m.as_str()).collect();
        let my: Vec<&str> = memreg.find_iter(y).map(|m| m.as_str()).collect();
        if mx != my && !mx.is_empty() && !my.is_empty() {
            return ("register", format!("{} / {}", x, y));
        }
        return ("operand", format!("{} / {}", x, y));
    }
    if ta.len() != tb.len() {
        return ("operand", format!("{} / {} operands", ta.len(), tb.len()));
    }
    if na != nb {
        return (
            "operand",
            format!(
                "{} / {}",
                if na.is_empty() { "-" } else { na },
                if nb.is_empty() { "-" } else { nb }
            ),
        );
    }
    if rx_sp_word().is_match(&a.ops) {
        return (
            "same text",
            "(uses esp / rsp: refused under _FCantMergeStackRef, or a field the dump does not show)"
                .to_string(),
        );
    }
    (
        "same text",
        "(a field the dump does not show: type bits +0xa, +0x3e)".to_string(),
    )
}

fn where_str(g: &Func, t: &Val) -> String {
    let key = val_key(t);
    let li = g.lines.get(&key);
    let off = g.final_off.get(&key);
    let mut s = key;
    if let Some(li) = li {
        if let Some(ln) = li.line {
            s.push_str(&format!(" l{}", ln));
        }
    }
    match off {
        Some((o, _)) => s.push_str(&format!(" @{:05x}", o)),
        None => s.push_str(" gone"),
    }
    s
}

fn short_str(g: &Func, t: &Val) -> String {
    let key = val_key(t);
    let Some(li) = g.lines.get(&key) else {
        return "?".to_string();
    };
    let mut s = format!("{} {}", li.op, li.ops.trim());
    if !li.notes.is_empty() {
        s.push_str(" ; ");
        s.push_str(&li.notes);
    }
    s
}

struct TailPair {
    j1: Val,
    j2: Val,
    n: usize,
    verdict: String,
    merged: bool,
    cmps: Vec<usize>,
    last: Option<usize>,
}

fn tail_pair(g: &Func, ri: usize) -> TailPair {
    let r = &g.recs[ri];
    let j1 = r.args[0].clone();
    let j2 = r.args[1].clone();
    let cmps: Vec<usize> = r
        .sub
        .iter()
        .copied()
        .filter(|&s| g.recs[s].kind == "match")
        .collect();
    let nmatch = match &r.walk {
        Some(w) if matches!(w.first(), Some(Val::Int(_))) => {
            if let Val::Int(i) = w[0] {
                i.max(0) as usize
            } else {
                0
            }
        }
        _ => cmps
            .iter()
            .filter(|&&c| g.recs[c].ret.map_or(false, |v| (v & 0xff) != 0))
            .count(),
    };
    let last = cmps.last().copied();
    let merged = r.ret.map_or(false, |v| v != 0);
    let mut verdict = if merged {
        if r.xvals.get(1).map(|s| s.as_str()) == Some("1") {
            "merged (roles swapped: J2's copy removed)".to_string()
        } else {
            "merged".to_string()
        }
    } else if let Some(li) = last.filter(|&c| g.recs[c].ret.map_or(false, |v| (v & 0xff) == 0)) {
        let lr = &g.recs[li];
        let a = lr.args.first().and_then(|v| g.lines.get(&val_key(v)));
        let b = lr.args.get(1).and_then(|v| g.lines.get(&val_key(v)));
        let names = if lr.args.len() > 2 {
            &lr.args[2..lr.args.len().min(4)]
        } else {
            &[]
        };
        let (why, det) = classify(a, b, names);
        format!("stop: {} {}", why, det)
    } else if r
        .walk
        .as_ref()
        .and_then(|w| w.get(3))
        .map_or(false, val_truthy)
    {
        "stop: branch/return on J1's side (whole block)".to_string()
    } else {
        "stop: other jump / start".to_string()
    };

    if let Some(sz) = &r.size {
        if sz.len() >= 2 {
            let tot = match sz[0] {
                Val::Int(i) => i,
                _ => 0,
            };
            let lim = if val_truthy(&sz[1]) { 20 } else { 2 };
            let op = if tot > lim { ">" } else { "<=" };
            verdict.push_str(&format!("; size {} {} {}", tot, op, lim));
        }
    }

    TailPair {
        j1,
        j2,
        n: nmatch,
        verdict,
        merged,
        cmps,
        last,
    }
}

struct DumpInstr {
    op: String,
    dst: String,
    tgt: Option<String>,
    text: String,
}

enum DumpEntry {
    I(String, DumpInstr),
    L(String),
    B,
}

fn dump_at(g: &Func, it: usize) -> Vec<DumpEntry> {
    if it == 0 || it > g.seq.len() {
        return Vec::new();
    }
    let iline = rx_iline();
    let tgt_rx = rx_tgt_l();
    let mut out = Vec::new();
    for l in &g.seq[it - 1] {
        if let Some(m) = iline.captures(l) {
            let key = m[1].to_string();
            let op = m[2].to_string();
            let ops = &m[5];
            let (dst, _) = ops.split_once("<-").unwrap_or((ops, ""));
            let notes = m.get(6).map(|n| n.as_str()).unwrap_or("");
            let tgt = tgt_rx.captures(notes).map(|c| c[1].to_string());
            let text = format!("{} {}", op, ops.trim());
            out.push(DumpEntry::I(
                key,
                DumpInstr {
                    op,
                    dst: dst.trim().to_string(),
                    tgt,
                    text,
                },
            ));
        } else if l.starts_with("L ") {
            if let Some(k) = l.split_whitespace().nth(1) {
                out.push(DumpEntry::L(k.to_string()));
            }
        } else if l.starts_with("B ") {
            out.push(DumpEntry::B);
        }
    }
    out
}

fn prev_entry(seq: &[DumpEntry], i: usize) -> Option<usize> {
    for j in (0..i).rev() {
        match &seq[j] {
            DumpEntry::I(_, _) | DumpEntry::L(_) => return Some(j),
            DumpEntry::B => return None,
        }
    }
    None
}

fn cross_why(g: &Func, ri: usize) -> String {
    let r = &g.recs[ri];
    let seq = dump_at(g, r.it);
    let key = val_key(&r.args[0]);
    let Some(j) = seq
        .iter()
        .position(|e| matches!(e, DumpEntry::I(k, _) if k == &key))
    else {
        return "(the jmp is not in the dump)".to_string();
    };
    let DumpEntry::I(_, ref ji) = seq[j] else {
        unreachable!()
    };
    let tgt = ji.tgt.as_deref().unwrap_or("None");
    let Some(i1) = prev_entry(&seq, j) else {
        return "the jmp's arm is empty (nothing before the jmp)".to_string();
    };
    let DumpEntry::I(_, ref a) = seq[i1] else {
        return "the jmp's arm is empty (a label before the jmp)".to_string();
    };
    let l2 = seq
        .iter()
        .position(|e| matches!(e, DumpEntry::L(k) if k == tgt));
    let i2 = l2.and_then(|idx| prev_entry(&seq, idx));
    let Some(i2_idx) = i2 else {
        return format!("nothing but a label before the jmp's target L{}", tgt);
    };
    let DumpEntry::I(_, ref b) = seq[i2_idx] else {
        return format!("nothing but a label before the jmp's target L{}", tgt);
    };
    let na = rx_not_assign();
    if na.is_match(&a.op) || na.is_match(&b.op) || a.dst.is_empty() || b.dst.is_empty() {
        return format!(
            "not two assignments: `{}` before the jmp, `{}` before its target",
            a.text, b.text
        );
    }
    let ta = tokens(&a.dst);
    let tb = tokens(&b.dst);
    let da0 = ta.first().map(|s| bare(s));
    let db0 = tb.first().map(|s| bare(s));
    if da0 != db0 {
        return format!(
            "different destinations: `{}` before the jmp, `{}` before its target L{}",
            a.text, b.text, tgt
        );
    }
    let lab = prev_entry(&seq, i2_idx);
    let Some(lab_idx) = lab else {
        return format!(
            "the target's arm is not one instruction right after the jmp (`{}` before L{}, entered by more code)",
            b.text, tgt
        );
    };
    let DumpEntry::L(ref lab_k) = seq[lab_idx] else {
        return format!(
            "the target's arm is not one instruction right after the jmp (`{}` before L{}, entered by more code)",
            b.text, tgt
        );
    };
    if prev_entry(&seq, lab_idx) != Some(j) {
        return format!(
            "the target's arm is not one instruction right after the jmp (`{}` before L{}, entered by more code)",
            b.text, tgt
        );
    }
    let jc = prev_entry(&seq, i1);
    let jc_ok = match jc.map(|idx| &seq[idx]) {
        Some(DumpEntry::I(_, ins)) => {
            ins.op.contains("jcc") && ins.tgt.as_deref() == Some(lab_k.as_str())
        }
        _ => false,
    };
    if !jc_ok {
        return "no jcc to the label after the jmp right before the jmp's arm".to_string();
    }
    "the arms interfere (an operand of one is the other's destination: ItfPartialInterf), or a biased branch".to_string()
}

fn head_why(g: &Func, ri: usize) -> String {
    let r = &g.recs[ri];
    let seq = dump_at(g, r.it);
    let key = val_key(&r.args[0]);
    let Some(j) = seq
        .iter()
        .position(|e| matches!(e, DumpEntry::I(k, _) if k == &key))
    else {
        return "(the jcc is not in the dump)".to_string();
    };
    let fall = seq[j + 1..].iter().find_map(|e| match e {
        DumpEntry::I(_, ins) => Some(ins),
        _ => None,
    });
    let DumpEntry::I(_, ref ji) = seq[j] else {
        unreachable!()
    };
    let tgt = ji.tgt.as_deref().unwrap_or("None");
    let l = seq
        .iter()
        .position(|e| matches!(e, DumpEntry::L(k) if k == tgt));
    let take = l.and_then(|idx| {
        seq[idx + 1..].iter().find_map(|e| match e {
            DumpEntry::I(_, ins) => Some(ins),
            _ => None,
        })
    });
    match (fall, take) {
        (Some(f_ins), Some(t_ins)) => {
            format!("the successors start `{}` / `{}`", f_ins.text, t_ins.text)
        }
        _ => "(a successor is not in the dump)".to_string(),
    }
}

fn offs_of(g: &Func, ts: &[&Val]) -> HashSet<i64> {
    let mut out = HashSet::new();
    for t in ts {
        if let Some((o, _)) = g.final_off.get(&val_key(t)) {
            out.insert(*o);
        }
    }
    out
}

fn report_iter(
    g: &Func,
    evs: &[usize],
    pairs_all: bool,
    offs: Option<&HashSet<i64>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let shown_rx = rx_shown_verdict();
    for &ri in evs {
        let r = &g.recs[ri];
        let k = r.kind;
        if k == "trytail" {
            let pairs: Vec<TailPair> = r
                .sub
                .iter()
                .copied()
                .filter(|&s| g.recs[s].kind == "dotail")
                .map(|s| tail_pair(g, s))
                .collect();
            if pairs.is_empty() {
                continue;
            }
            let mut shown: Vec<&TailPair> = pairs
                .iter()
                .filter(|p| {
                    pairs_all || p.merged || p.n != 0 || shown_rx.is_match(&p.verdict)
                })
                .collect();
            if let Some(os) = offs {
                shown.retain(|p| {
                    let mut ts: Vec<&Val> = vec![&p.j1, &p.j2];
                    for &c in &p.cmps {
                        for a in p_args(&g.recs[c].args, 2) {
                            ts.push(a);
                        }
                    }
                    !offs_of(g, &ts).is_disjoint(os)
                });
                if shown.is_empty() {
                    continue;
                }
            }
            let nmerged = pairs.iter().filter(|p| p.merged).count();
            let merged_str = if nmerged > 0 {
                format!(", {} merged", nmerged)
            } else {
                String::new()
            };
            let shown_str = if shown.len() == pairs.len() {
                String::new()
            } else {
                format!(", {} shown (--pairs: all)", shown.len())
            };
            out.push(format!(
                "tail L{}: {} pair(s){}{}",
                val_key(&r.args[0]),
                pairs.len(),
                merged_str,
                shown_str
            ));
            for p in shown {
                out.push(format!(
                    "  J1 {}  J2 {}: {} matched: {}",
                    where_str(g, &p.j1),
                    where_str(g, &p.j2),
                    p.n,
                    p.verdict
                ));
                if let Some(li) = p.last {
                    let lr = &g.recs[li];
                    if p.verdict.starts_with("stop")
                        && lr.ret.map_or(false, |v| (v & 0xff) == 0)
                    {
                        out.push(format!(
                            "      J1 side {}: {}",
                            where_str(g, &lr.args[0]),
                            short_str(g, &lr.args[0])
                        ));
                        out.push(format!(
                            "      J2 side {}: {}",
                            where_str(g, &lr.args[1]),
                            short_str(g, &lr.args[1])
                        ));
                    }
                }
            }
        } else if matches!(k, "ftail" | "cross" | "jcchead")
            && (r.ret.map_or(false, |v| v != 0) || pairs_all)
            && offs.map_or(true, |os| !offs_of(g, &[&r.args[0]]).is_disjoint(os))
        {
            let n = r
                .sub
                .iter()
                .filter(|&&s| {
                    g.recs[s].kind == "match"
                        && g.recs[s].ret.map_or(false, |v| (v & 0xff) != 0)
                })
                .count();
            let name = match k {
                "ftail" => "fall-through tail (FgTryTailMerge)",
                "cross" => "cross jump (FgCrossJumpRemove)",
                "jcchead" => "head of a jcc (FgTryHeadMerge)",
                _ => unreachable!(),
            };
            let ret_ok = r.ret.map_or(false, |v| v != 0);
            let why = if ret_ok {
                String::new()
            } else if k == "cross" {
                format!(": {}", cross_why(g, ri))
            } else if k == "jcchead" && n == 0 {
                format!(": {}", head_why(g, ri))
            } else {
                String::new()
            };
            let matched_part = if k != "cross" {
                format!(", {} instruction(s) matched", n)
            } else {
                String::new()
            };
            out.push(format!(
                "{} at {}: {}{}{}",
                name,
                where_str(g, &r.args[0]),
                if ret_ok { "merged" } else { "no" },
                matched_part,
                why
            ));
        } else if k == "tryhead" {
            for &si in &r.sub {
                let s = &g.recs[si];
                if s.kind != "dohead" {
                    continue;
                }
                let s_ret = s.ret.map_or(false, |v| v != 0);
                if !(s_ret || pairs_all) {
                    continue;
                }
                if let Some(os) = offs {
                    let ts: Vec<&Val> = s.args.iter().take(2).collect();
                    if offs_of(g, &ts).is_disjoint(os) {
                        continue;
                    }
                }
                let n = s
                    .sub
                    .iter()
                    .filter(|&&c| {
                        g.recs[c].kind == "match"
                            && g.recs[c].ret.map_or(false, |v| (v & 0xff) != 0)
                    })
                    .count();
                out.push(format!(
                    "head L{}: {}  {}: {}, {} matched",
                    val_key(&r.args[0]),
                    where_str(g, &s.args[0]),
                    where_str(g, &s.args[1]),
                    if s_ret { "merged" } else { "no" },
                    n
                ));
            }
        }
    }
    out
}

fn p_args(args: &[Val], max: usize) -> Vec<&Val> {
    args.iter().take(max).collect()
}

fn report(g: &Func, pairs_all: bool, offs: Option<&HashSet<i64>>) -> Vec<String> {
    let mut its: Vec<usize> = g.ev.iter().map(|&ri| g.recs[ri].it).collect();
    its.sort_unstable();
    its.dedup();
    let mut out = Vec::new();
    let mut prev: Option<Vec<String>> = None;
    for it in its {
        let evs: Vec<usize> = g
            .ev
            .iter()
            .copied()
            .filter(|&ri| g.recs[ri].it == it)
            .collect();
        let lines = report_iter(g, &evs, pairs_all, offs);
        if lines.is_empty() {
            continue;
        }
        if prev.as_ref() == Some(&lines) {
            out.push(format!(
                "-- iteration {} of FgDoLateFlowOptsOnce: the same",
                it
            ));
            continue;
        }
        out.push(format!("-- iteration {} of FgDoLateFlowOptsOnce", it));
        out.extend(lines.iter().cloned());
        prev = Some(lines);
    }
    out
}

pub fn merge_twins_from_log(log: &str, func: &str) -> HashMap<String, (String, String)> {
    let mut out: HashMap<String, (String, String)> = HashMap::new();
    let Ok(funcs) = parse(log) else {
        return out;
    };
    fn how_name(kind: &str) -> Option<&'static str> {
        match kind {
            "dotail" => Some("common tail (FgDoCommonTailMerge)"),
            "ftail" => Some("fall-through tail (FgTryTailMerge)"),
            "dohead" => Some("common head (FgDoCommonHeadMerge)"),
            "jcchead" => Some("head of a jcc (FgTryHeadMerge)"),
            "cross" => Some("cross jump (FgCrossJumpRemove)"),
            _ => None,
        }
    }
    fn walk(
        g: &Func,
        recs: &[usize],
        ctx: Option<&'static str>,
        out: &mut HashMap<String, (String, String)>,
    ) {
        for &ri in recs {
            let r = &g.recs[ri];
            let c = if let Some(n) = how_name(r.kind) {
                if r.ret.map_or(false, |v| v != 0) {
                    Some(n)
                } else {
                    None
                }
            } else {
                ctx
            };
            if r.kind == "match" {
                if let (Some(c_str), Some(ret)) = (c, r.ret) {
                    if ret != 0 && (ret & 0xff) != 0 && r.args.len() >= 2 {
                        if let (Val::Int(a), Val::Int(b)) = (&r.args[0], &r.args[1]) {
                            let ka = py_fmt_x(*a);
                            let kb = py_fmt_x(*b);
                            out.entry(ka.clone())
                                .or_insert_with(|| (kb.clone(), c_str.to_string()));
                            out.entry(kb)
                                .or_insert_with(|| (ka, c_str.to_string()));
                        }
                    }
                }
            }
            walk(g, &r.sub, c, out);
        }
    }
    for g in &funcs {
        if c2core::func_match(func, &g.name) {
            walk(g, &g.ev, None, &mut out);
        }
    }
    out
}

pub fn analyse_log(
    log: &str,
    func_pat: &str,
    offs: Option<&HashSet<i64>>,
    all_modes: bool,
) -> Result<Vec<(String, i64, Vec<String>)>, String> {
    let all_funcs = parse(log)?;
    let mut out = Vec::new();
    for g in &all_funcs {
        if !c2core::func_match(func_pat, &g.name) {
            continue;
        }
        if g.mode != 2 && !all_modes {
            continue;
        }
        out.push((g.name.clone(), g.mode, report(g, false, offs)));
    }
    Ok(out)
}

fn usage() -> ! {
    eprintln!(
        "usage: c2scope merges SRC --func SUBSTR [--pairs] [--off HEX,..] [--all] [--keep DIR] [--max N] [-- <cl args>]\n       c2scope merges --from LOG --func SUBSTR [...]"
    );
    std::process::exit(2)
}

const F17: [(&str, &str, &str); 12] = [
    ("late", "FgDoLateFlowOpts", "XPAUtagFUNC@@W4FG_MERGE_ENUM@@@"), ("once", "FgDoLateFlowOptsOnce", "HPAUtagFUNC@@W4FG_MERGE_ENUM@@PAUtagFGDAGGRAPH@@2PAH@"),
    ("trytail", "FgTryCommonTailMerge", "HPAUtagFUNC@@PAVTuple@@@"), ("dotail", "FgDoCommonTailMerge", "HPAUtagFUNC@@PAVTuple@@1KPAH@"),
    ("walk", "", ""), ("size", "", ""), ("match", "FgMdInstrsMatch", "EPAVTuple@@0@"),
    ("ftail", "FgTryTailMerge", "HPAVTuple@@PAUtagFGDAGGRAPH@@1PAH@"), ("cross", "FgCrossJumpRemove", "PAVTuple@@PAV1@@"),
    ("tryhead", "FgTryCommonHeadMerge", "HPAUtagFUNC@@PAVTuple@@@"), ("dohead", "FgDoCommonHeadMerge", "HPAUtagFUNC@@PAVTuple@@1@"),
    ("jcchead", "FgTryHeadMerge", "HPAVTuple@@PAUtagFGDAGGRAPH@@1PAH@"),
];

/// c2merges.hooks_for: the 13 hooks (KEYS order) of a build. Only 17.00 x64 here (the x86 builds' `final` hook is
/// c2scratch's, not ported).
pub fn hooks_for(b: &c2core::Build) -> Result<Vec<String>, String> {
    if b.name != "17.00.61030-x64" {
        return Err(format!("merges: compile mode is ported for 17.00.61030-x64 only (build {}): use C2SCOPE_PY=1", b.name));
    }
    let args = ["=edx,ecx>0>4$", "", "=edx/xeax", "=edx,s1,s2/xeax,a3>0", "100b4fb0=ebp>-8,esi,edi,ebp>-0x30,ebp>-0x34",
                "100b5140=ebx,esi>0xdd08", "=ecx,edx,ecx>0x30>0x24>4$,edx>0x30>0x24>4$/xeax", "=ecx/xeax", "=ecx/xeax",
                "=edx/xeax", "=edx,s1/xeax", "=ecx/xeax"];
    let spec = sched::front::il_spec(b);
    let mut h: Vec<String> = F17.iter().zip(args).map(|((_, f, m), a)| {
        if f.is_empty() { a.to_string() } else { format!("?{}@@YI{}Z{}", f, m, a) }
    }).collect();
    h[1].push_str(&spec);
    h.push(format!("@Encode@4{}", spec));
    Ok(h)
}

/// `c2scope merges SRC --func F ... [-- cl]` (c2merges.main: a traced compile, then the report) or `--from LOG`.
pub fn run(mut args: Vec<String>) -> i32 {
    sched::front::take_c2(&mut args);
    let (mut argv, cl) = sched::front::split_cl(args);
    if argv.iter().any(|a| a == "--from") {
        return run_log(argv);
    }
    let (mut keep, mut maxn, mut func) = (None, None, String::new());
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].clone();
        let v = argv.get(i + 1).cloned();
        match a.as_str() {
            "--keep" | "--max" => {
                let Some(v) = v else { usage() };
                if a == "--keep" { keep = Some(v) } else { maxn = Some(v.parse::<usize>().unwrap_or_else(|_| usage())) }
                argv.drain(i..i + 2);
                continue;
            }
            "--merges" => { argv.remove(i); continue; }
            "--func" => func = v.unwrap_or_default(),
            _ if a.starts_with("--keep=") => { keep = Some(a[7..].to_string()); argv.remove(i); continue; }
            _ if a.starts_with("--func=") => func = a[7..].to_string(),
            _ => {}
        }
        i += 1;
    }
    let b = match c2core::Build::try_select(None) { Ok(b) => b, Err(e) => { eprintln!("{}", e); return 1; } };
    let hooks = match hooks_for(&b) { Ok(h) => h, Err(e) => { eprintln!("{}", e); return 1; } };
    let Some(src_pos) = (0..argv.len()).find(|&k| !argv[k].starts_with('-') && (k == 0 || !matches!(argv[k - 1].as_str(), "--func" | "--off")))
        else { usage() };
    let src = argv[src_pos].clone();
    let t = match sched::front::trace_compile(&src, &hooks, &cl, keep.as_deref(), None, &func, maxn, false, "c2trace_") {
        Ok(t) => t,
        Err(e) => { eprintln!("{}", e); return 1; }
    };
    if t.rc != 0 {
        print!("{}", t.out);
    }
    let log = if keep.is_some() { t.dir.join("c2trace.log") } else {
        let p = t.dir.join("c2merges_.log");
        if let Err(e) = std::fs::write(&p, &t.log) { eprintln!("{}: {}", p.display(), e); return 1; }
        p
    };
    argv[src_pos] = log.display().to_string();
    let r = run_log(argv);
    if r != 0 { r } else { t.rc }
}

fn run_log(args: Vec<String>) -> i32 {
    let mut func: Option<String> = None;
    let mut pairs_all = false;
    let mut off_str: Option<String> = None;
    let mut all = false;
    let mut log_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-h" | "--help" => usage(),
            "--pairs" => pairs_all = true,
            "--all" => all = true,
            "--from" => {}
            "--func" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                func = Some(args[i].clone());
            }
            "--off" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                off_str = Some(args[i].clone());
            }
            _ if a.starts_with("--func=") => func = Some(a[7..].to_string()),
            _ if a.starts_with("--off=") => off_str = Some(a[6..].to_string()),
            _ if a.starts_with('-') => {
                eprintln!("c2scope merges: unknown option {}", a);
                return 2;
            }
            _ => {
                if log_path.is_some() {
                    eprintln!("c2scope merges: unexpected argument {}", a);
                    return 2;
                }
                log_path = Some(a.clone());
            }
        }
        i += 1;
    }

    let Some(func_pat) = func else {
        eprintln!("c2scope merges: --func is required");
        return 2;
    };
    let Some(path) = log_path else {
        eprintln!("c2scope merges: log file path is required");
        return 2;
    };

    let offs: Option<HashSet<i64>> = off_str.map(|s| {
        s.split(',')
            .filter_map(|x| trace::py_hex(x))
            .collect()
    });

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}: {}", path, e);
            return 1;
        }
    };
    let log = String::from_utf8_lossy(&bytes);

    let all_funcs = match parse(&log) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("{}", msg);
            return 1;
        }
    };

    let funcs: Vec<&Func> = all_funcs
        .iter()
        .filter(|g| c2core::func_match(&func_pat, &g.name))
        .collect();
    if funcs.is_empty() {
        eprintln!("function '{}' not seen at FgDoLateFlowOpts", func_pat);
        return 1;
    }

    for g in funcs {
        if g.mode != 2 && !all {
            continue;
        }
        println!(
            "== {}  FgDoLateFlowOpts mode {} (a tuple is shown as: address, l<n> source line offset in the function, @off listing offset or gone)",
            g.name, g.mode
        );
        let lines = report(g, pairs_all, offs.as_ref());
        if lines.is_empty() {
            println!("  (no merge candidates)");
        } else {
            println!("{}", lines.join("\n"));
        }
    }

    0
}
