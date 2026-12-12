//! loadcse: memory load reuse / reload & RMW analysis (tools/loadcse.py, docs/c2/loadcse.md).

use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const PASS_TAGS: &[&str] = &["V", "S2", "O", "C", "E"];

fn is_rmw_op(op: &str) -> bool {
    matches!(
        op,
        "OPADD" | "OPSUB" | "OPAND" | "OPOR" | "OPXOR" | "OPSHL" | "OPSHR" | "OPSAR"
    )
}

fn rmw_mnemonic(op: &str) -> Option<&'static str> {
    match op {
        "OPADD" => Some("add"),
        "OPSUB" => Some("sub"),
        "OPAND" => Some("and"),
        "OPOR" => Some("or"),
        "OPXOR" => Some("xor"),
        "OPSHL" => Some("shl"),
        "OPSHR" => Some("shr"),
        "OPSAR" => Some("sar"),
        _ => None,
    }
}

fn is_rmw_mnemonic(op: &str) -> bool {
    matches!(
        op,
        "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar"
    )
}

fn is_no_rmw(op: &str) -> bool {
    matches!(
        op,
        "OPMUL"
            | "OPDIV"
            | "OPMOD"
            | "OPNEG"
            | "OPNOT"
            | "OPUDIV"
            | "OPUMOD"
            | "OPROL"
            | "OPROR"
    )
}

fn is_load_op(op: &str) -> bool {
    matches!(op, "OPLOAD" | "mov" | "OPASSIGN" | "movzx" | "movsx")
}

fn rx_mem() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^\[(.*)\](?:@([0-9a-f]+))?:([0-9a-f]+)$").unwrap())
}

fn rx_leaf() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^(?:(\w+)=)?([^:\[\]]+):([0-9a-f]+)$").unwrap())
}

fn rx_regname() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(r"^(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp)|r\d+[dwb]?|[abcd][lh]|[sd]il|[sb]pl|x?mm\d+|cc\w*)$")
            .unwrap()
    })
}

fn rx_dollar_num() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\$\d+$").unwrap())
}

fn rx_int() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^-?\d+$").unwrap())
}

fn rx_const() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^-?\d+:[0-9a-f]+$").unwrap())
}

fn rx_temp() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^t\d+$").unwrap())
}

fn rx_raw_strip() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r":[0-9a-f]+|@[0-9a-f]+").unwrap())
}

fn rx_s0_l() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"s0=L([0-9a-f]+)").unwrap())
}

fn rx_intrin() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"intrin=(\d+)").unwrap())
}

pub fn is_const(tok: &str) -> bool {
    rx_const().is_match(tok)
}

fn is_temp(n: &str) -> bool {
    rx_temp().is_match(n)
}

pub fn split_ops(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth: i64 = 0;
    for ch in s.trim().chars() {
        if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
        }
        if ch == ' ' && depth == 0 {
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

fn mem_parts(tok: &str) -> Option<(Vec<String>, i64, Option<String>, String)> {
    let m = rx_mem().captures(tok)?;
    let inner = &m[1];
    let pas = m.get(2).map(|x| x.as_str().to_string());
    let ty = m[3].to_string();

    let mut terms = Vec::new();
    let mut cur = String::new();
    let mut depth: i64 = 0;
    for ch in inner.chars() {
        if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
        }
        if ch == '+' && depth == 0 && !cur.is_empty() {
            terms.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        terms.push(cur);
    }

    let mut disp: i64 = 0;
    let mut names = Vec::new();
    let nterms = terms.len();
    let int_rx = rx_int();
    let leaf_rx = rx_leaf();
    let dnum_rx = rx_dollar_num();

    for (k, mut t) in terms.into_iter().enumerate() {
        if k == nterms - 1 && int_rx.is_match(&t) {
            disp = t.parse::<i64>().unwrap_or(0);
            continue;
        }
        if is_temp(&t) && nterms > 1 {
            continue;
        }
        let mut scale: Option<String> = None;
        if let Some((base, sc)) = t.rsplit_once('*') {
            scale = Some(sc.to_string());
            t = base.to_string();
        }
        let raw_nm = leaf_rx
            .captures(&t)
            .map(|c| c[2].to_string())
            .unwrap_or(t);
        let nm = dnum_rx.replace(&raw_nm, "").into_owned();
        if let Some(sc) = scale {
            names.push(format!("{}*{}", nm, sc));
        } else {
            names.push(nm);
        }
    }
    Some((names, disp, pas, ty))
}

pub fn leaf_name(tok: &str) -> String {
    let n = rx_leaf()
        .captures(tok)
        .map(|c| c[2].to_string())
        .unwrap_or_else(|| tok.to_string());
    rx_dollar_num().replace(&n, "").into_owned()
}

pub struct Ins {
    pub idx: usize,
    pub tup: String,
    pub op: String,
    pub dsts: Vec<String>,
    pub srcs: Vec<String>,
    pub block: usize,
    pub notes: String,
}

struct Cfg {
    succ: HashMap<usize, Vec<usize>>,
    known: bool,
    order: Vec<usize>,
}

fn parse_stage(lines: &[String]) -> (Vec<Ins>, Cfg) {
    let mut ins: Vec<Ins> = Vec::new();
    let mut block: usize = 0;
    let mut lab: HashMap<String, usize> = HashMap::new();
    let mut last: HashMap<usize, usize> = HashMap::new();
    let mut order: Vec<usize> = vec![0];

    for ln in lines {
        if ln.starts_with("B ") {
            block += 1;
            order.push(block);
            continue;
        }
        if ln.starts_with("L ") {
            if let Some(tok) = ln.split_whitespace().nth(1) {
                lab.insert(tok.to_string(), block);
            }
            continue;
        }
        if !ln.starts_with("I ") {
            continue;
        }
        let (head, mut rest) = ln.split_once(" | ").unwrap_or((ln.as_str(), ""));
        let hp: Vec<&str> = head.split_whitespace().collect();
        if hp.len() < 3 {
            continue;
        }
        let mut notes = "";
        if let Some((r, n)) = rest.split_once(" ; ") {
            rest = r;
            notes = n;
        }
        let (d, s) = rest.split_once("<-").unwrap_or((rest, ""));
        let idx = ins.len();
        ins.push(Ins {
            idx,
            tup: hp[1].to_string(),
            op: hp[2].to_string(),
            dsts: split_ops(d),
            srcs: split_ops(s),
            block,
            notes: notes.to_string(),
        });
        last.insert(block, idx);
    }

    let s0_rx = rx_s0_l();
    let mut succ: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut known = true;
    for (k, &b) in order.iter().enumerate() {
        let nxt = order.get(k + 1).copied();
        let i = last.get(&b).map(|&idx| &ins[idx]);
        let mut out = Vec::new();
        if let Some(i) = i {
            if matches!(
                i.op.as_str(),
                "OPGOTO" | "jmp" | "OPBRANCH" | "_jcc" | "OPSWITCH"
            ) {
                if let Some(m) = s0_rx.captures(&i.notes).and_then(|c| lab.get(&c[1])) {
                    out.push(*m);
                } else {
                    known = false;
                }
                if matches!(i.op.as_str(), "OPBRANCH" | "_jcc") {
                    if let Some(n) = nxt {
                        out.push(n);
                    }
                }
            } else if matches!(i.op.as_str(), "OPRET" | "ret" | "_eret") {
                // empty
            } else if let Some(n) = nxt {
                out.push(n);
            }
        } else if let Some(n) = nxt {
            out.push(n);
        }
        succ.insert(b, out);
    }

    (ins, Cfg { succ, known, order })
}

fn dominators(cfg: &Cfg) -> HashMap<usize, HashSet<usize>> {
    let mut preds: HashMap<usize, Vec<usize>> = cfg.order.iter().map(|&b| (b, Vec::new())).collect();
    for (&b, ss) in &cfg.succ {
        for &x in ss {
            preds.entry(x).or_default().push(b);
        }
    }
    let allb: HashSet<usize> = cfg.order.iter().copied().collect();
    let mut dom: HashMap<usize, HashSet<usize>> =
        cfg.order.iter().map(|&b| (b, allb.clone())).collect();
    if let Some(&first) = cfg.order.first() {
        let mut s = HashSet::new();
        s.insert(first);
        dom.insert(first, s);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.order.iter().skip(1) {
            let ps: Vec<&HashSet<usize>> = preds
                .get(&b)
                .map(|v| v.iter().filter_map(|p| dom.get(p)).collect())
                .unwrap_or_default();
            let mut nd: HashSet<usize> = if let Some((first, rest)) = ps.split_first() {
                first
                    .iter()
                    .copied()
                    .filter(|x| rest.iter().all(|s| s.contains(x)))
                    .collect()
            } else {
                HashSet::new()
            };
            nd.insert(b);
            if dom.get(&b) != Some(&nd) {
                dom.insert(b, nd);
                changed = true;
            }
        }
    }
    dom
}

pub struct Stage {
    pub ins: Vec<Ins>,
    cfg: Cfg,
    dom: Option<HashMap<usize, HashSet<usize>>>,
    pub by_tup: HashMap<String, usize>,
    defs: HashMap<String, Vec<usize>>,
    uses: HashMap<String, Vec<usize>>,
    x64: bool,
}

impl Stage {
    pub fn new(lines: &[String], x64: bool) -> Self {
        let (ins, cfg) = parse_stage(lines);
        let dom = if cfg.known && !ins.is_empty() {
            Some(dominators(&cfg))
        } else {
            None
        };
        let mut by_tup = HashMap::new();
        let mut defs: HashMap<String, Vec<usize>> = HashMap::new();
        let mut uses: HashMap<String, Vec<usize>> = HashMap::new();
        for i in &ins {
            by_tup.insert(i.tup.clone(), i.idx);
            for d in &i.dsts {
                if !d.starts_with('[') {
                    defs.entry(leaf_name(d)).or_default().push(i.idx);
                }
            }
            for s in &i.srcs {
                if s.starts_with('[') {
                    if let Some((names, _, _, _)) = mem_parts(s) {
                        for n in names {
                            let base = n.split('*').next().unwrap_or(&n).to_string();
                            uses.entry(base).or_default().push(i.idx);
                        }
                    }
                } else {
                    uses.entry(leaf_name(s)).or_default().push(i.idx);
                }
            }
            for d in &i.dsts {
                if d.starts_with('[') {
                    if let Some((names, _, _, _)) = mem_parts(d) {
                        for n in names {
                            let base = n.split('*').next().unwrap_or(&n).to_string();
                            uses.entry(base).or_default().push(i.idx);
                        }
                    }
                }
            }
        }
        Self {
            ins,
            cfg,
            dom,
            by_tup,
            defs,
            uses,
            x64,
        }
    }

    pub fn last_def(&self, name: &str, idx: usize) -> Option<usize> {
        let ds = self.defs.get(name)?;
        let mut best = None;
        for &i in ds {
            if i < idx {
                best = Some(i);
            }
        }
        if best.is_none() && ds.len() == 1 {
            best = Some(ds[0]);
        }
        best
    }

    fn resolve(&self, name: &str, idx: usize, depth: usize, via: Vec<String>) -> (String, i64, Vec<String>) {
        if depth > 12 || is_const(&format!("{}:0", name)) {
            return (name.to_string(), 0, via);
        }
        if !is_temp(name) {
            let ds = self.defs.get(name).map(|v| v.as_slice()).unwrap_or(&[]);
            if (name.starts_with('_') || (self.x64 && !rx_regname().is_match(name)))
                && ds.len() == 1
            {
                let (b, o, mut v2) = self.resolve_def(ds[0], depth, via.clone());
                if let Some(b) = b {
                    if b != name
                        && (b.contains('+') || b.starts_with('[') || o != 0 || b.starts_with('_'))
                        && (b.starts_with('[') || o != 0 || b != name)
                    {
                        v2.push(name.to_string());
                        return (b, o, v2);
                    }
                }
            }
            return (name.to_string(), 0, via);
        }
        let Some(d_idx) = self.last_def(name, idx) else {
            if let Some(us) = self.uses.get(name) {
                for &ui in us {
                    let u = &self.ins[ui];
                    if matches!(u.op.as_str(), "mov" | "OPASSIGN")
                        && !u.dsts.is_empty()
                        && u.srcs.len() == 1
                        && leaf_name(&u.srcs[0]) == name
                        && !u.dsts[0].starts_with('[')
                    {
                        let dn = leaf_name(&u.dsts[0]);
                        if !is_temp(&dn) {
                            return (dn, 0, via);
                        }
                    }
                }
            }
            return (name.to_string(), 0, via);
        };
        if self.ins[d_idx].srcs.is_empty() {
            if let Some(us) = self.uses.get(name) {
                for &ui in us {
                    let u = &self.ins[ui];
                    if matches!(u.op.as_str(), "mov" | "OPASSIGN")
                        && !u.dsts.is_empty()
                        && u.srcs.len() == 1
                        && leaf_name(&u.srcs[0]) == name
                        && !u.dsts[0].starts_with('[')
                    {
                        let dn = leaf_name(&u.dsts[0]);
                        if !is_temp(&dn) {
                            return (dn, 0, via);
                        }
                    }
                }
            }
            return (name.to_string(), 0, via);
        }
        let (b, o, v2) = self.resolve_def(d_idx, depth, via);
        match b {
            Some(bs) => (bs, o, v2),
            None => (name.to_string(), 0, v2),
        }
    }

    fn resolve_def(
        &self,
        d_idx: usize,
        depth: usize,
        via: Vec<String>,
    ) -> (Option<String>, i64, Vec<String>) {
        let d = &self.ins[d_idx];
        let op = d.op.as_str();
        let s = &d.srcs;
        if matches!(op, "OPADD" | "add")
            && s.len() >= 2
            && is_const(&s[1])
            && s[0].starts_with('[')
            && !d.notes.contains("s0=&")
        {
            let mk = self.memkey(&s[0], d.idx, depth + 1).0;
            let val = s[1].split(':').next().unwrap_or("0").parse::<i64>().unwrap_or(0);
            return (Some(format!("{{{}}}", mk)), val, via);
        }
        if matches!(op, "OPADD" | "add")
            && s.len() >= 2
            && is_const(&s[1])
            && !s[0].starts_with('[')
        {
            let (b, o, v) = self.resolve(&leaf_name(&s[0]), d.idx, depth + 1, via);
            let val = s[1].split(':').next().unwrap_or("0").parse::<i64>().unwrap_or(0);
            return (Some(b), o + val, v);
        }
        if matches!(op, "OPSUB" | "sub")
            && s.len() >= 2
            && is_const(&s[1])
            && !s[0].starts_with('[')
        {
            let (b, o, v) = self.resolve(&leaf_name(&s[0]), d.idx, depth + 1, via);
            let val = s[1].split(':').next().unwrap_or("0").parse::<i64>().unwrap_or(0);
            return (Some(b), o - val, v);
        }
        if op == "lea" && !s.is_empty() && s[0].starts_with('[') {
            if let Some((names, disp, _, _)) = mem_parts(&s[0]) {
                if names.len() == 1 && !names[0].contains('*') {
                    let (b, o, v) = self.resolve(&names[0], d.idx, depth + 1, via);
                    return (Some(b), o + disp, v);
                }
            }
            return (None, 0, via);
        }
        if matches!(op, "OPASSIGN" | "mov" | "OPLOAD") && !s.is_empty() {
            if s[0].starts_with('[') {
                if d.notes.contains("s0=&") {
                    return (None, 0, via);
                }
                let mk = self.memkey(&s[0], d.idx, depth + 1).0;
                return (Some(format!("{{{}}}", mk)), 0, via);
            }
            if d.notes.contains("s0=&") {
                return (Some(format!("&{}", leaf_name(&s[0]))), 0, via);
            }
            if is_const(&s[0]) {
                return (None, 0, via);
            }
            let (b, o, v) = self.resolve(&leaf_name(&s[0]), d.idx, depth + 1, via);
            return (Some(b), o, v);
        }
        (None, 0, via)
    }

    pub fn memkey(&self, tok: &str, idx: usize, depth: usize) -> (String, Vec<String>, Option<String>, String) {
        let Some((names, disp, pas, ty)) = mem_parts(tok) else {
            return (tok.to_string(), Vec::new(), None, String::new());
        };
        let mut parts = Vec::new();
        let mut off = disp;
        let mut via = Vec::new();
        for n in names {
            if let Some((b, sc)) = n.split_once('*') {
                let (rb, ro, mut v) = self.resolve(b, idx, depth + 1, Vec::new());
                parts.push(format!("{}*{}", rb, sc));
                off += ro * sc.parse::<i64>().unwrap_or(1);
                via.append(&mut v);
            } else {
                let (rb, ro, mut v) = self.resolve(&n, idx, depth + 1, Vec::new());
                parts.push(rb);
                off += ro;
                via.append(&mut v);
            }
        }
        (format!("[{}{:+}]", parts.join("+"), off), via, pas, ty)
    }
}

struct LoadInfo {
    first_hash: Option<(String, Option<String>)>,
    tup: String,
    idx: usize,
    block: usize,
    hash: String,
    key: String,
    vkey: String,
    raw: String,
    via: Vec<String>,
    pas: Option<String>,
    ty: String,
    alive: bool,
    base: Vec<String>,
}

#[derive(Serialize)]
pub struct LoadEntry {
    pub tuple: String,
    pub block: usize,
    pub hash: String,
    pub pas: Option<String>,
    #[serde(rename = "type")]
    pub ty: String,
    pub spelled: String,
    pub status: String,
    pub why: String,
}

#[derive(Serialize)]
pub struct LocEntry {
    pub location: String,
    pub loads: Vec<LoadEntry>,
    pub cfg: bool,
    pub at_color: Option<usize>,
    #[serde(rename = "final")]
    pub final_cnt: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct RmwEntry {
    pub store: String,
    pub location: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
}

#[derive(Serialize)]
pub struct Report {
    pub function: String,
    pub locations: Vec<LocEntry>,
    pub rmw: Vec<RmwEntry>,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn extract_avars(key: &str) -> HashSet<String> {
    let bytes = key.as_bytes();
    let n = bytes.len();
    let mut out = HashSet::new();
    let mut i = 0;
    while i < n {
        let b = bytes[i];
        if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let start = i;
            i += 1;
            while i < n && is_word_byte(bytes[i]) {
                i += 1;
            }
            let ident = &key[start..i];
            if !is_temp(ident) {
                out.insert(ident.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn on_path(
    reach: &HashMap<usize, HashSet<usize>>,
    i: &Ins,
    a: &LoadInfo,
    b: &LoadInfo,
) -> bool {
    if reach.is_empty() || (a.block == b.block && a.idx < b.idx) {
        return a.idx < i.idx && i.idx < b.idx;
    }
    if i.block == a.block && i.idx <= a.idx && a.block != b.block {
        return false;
    }
    if i.block == b.block && i.idx >= b.idx {
        return reach.get(&i.block).map_or(false, |s| s.contains(&i.block))
            && reach.get(&a.block).map_or(false, |s| s.contains(&i.block))
            && a.block != b.block;
    }
    if i.block == a.block {
        return i.idx > a.idx && (i.idx < b.idx || a.block != b.block);
    }
    if i.block == b.block {
        return reach.get(&a.block).map_or(false, |s| s.contains(&b.block));
    }
    reach.get(&a.block).map_or(false, |s| s.contains(&i.block))
        && reach.get(&i.block).map_or(false, |s| s.contains(&b.block))
}

fn kills_between(v_stage: &Stage, reach: &HashMap<usize, HashSet<usize>>, a: &LoadInfo, b: &LoadInfo) -> Vec<String> {
    let mut out = Vec::new();
    let avars = extract_avars(&a.key);
    let intrin_rx = rx_intrin();
    for i in &v_stage.ins {
        if !on_path(reach, i, a, b) {
            continue;
        }
        let hit = i
            .dsts
            .iter()
            .filter(|d| !d.starts_with('['))
            .map(|d| leaf_name(d))
            .find(|n| avars.contains(n));
        if let Some(h) = hit {
            out.push(format!("assignment to {} (the address moved)", h));
        } else if matches!(i.op.as_str(), "OPCALL" | "call") {
            let tgt = i.notes.replace("s0=", "");
            out.push(format!("call {}", if tgt.is_empty() { "?" } else { &tgt }));
        } else if i.op == "OPINTRINSIC" && i.dsts.iter().any(|d| d.starts_with("pas")) {
            let intr = intrin_rx
                .captures(&i.notes)
                .map(|c| c[1].to_string())
                .unwrap_or_else(|| "?".to_string());
            out.push(format!("intrinsic {}", intr));
        } else if !i.dsts.is_empty()
            && i.dsts[0].starts_with('[')
            && matches!(i.op.as_str(), "OPASSIGN" | "OPVOLATILEASSIGN")
        {
            let (sk, _, _, _) = v_stage.memkey(&i.dsts[0], i.idx, 0);
            let same_base = sk.rsplit_once('+').map(|x| x.0) == a.key.rsplit_once('+').map(|x| x.0)
                && sk != a.key
                && !sk.contains('*')
                && !a.key.contains('*');
            if !same_base {
                out.push(format!("store {}", sk));
            }
        }
    }
    out
}

fn opt_str(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("None")
}

fn why_reload(
    v_stage: &Stage,
    reach: &HashMap<usize, HashSet<usize>>,
    hash_of: &HashMap<String, usize>,
    loads: &[LoadInfo],
    a: &LoadInfo,
    b: &LoadInfo,
) -> (String, String) {
    let kills = kills_between(v_stage, reach, a, b);
    let extra = if a.hash == b.hash {
        String::new()
    } else {
        format!(
            " (and a new hash temp: {} / {}, PAS {} / {})",
            a.hash,
            b.hash,
            opt_str(&a.pas),
            opt_str(&b.pas)
        )
    };
    if !kills.is_empty() {
        let head: Vec<&str> = kills.iter().take(3).map(|s| s.as_str()).collect();
        let more = if kills.len() > 3 { " ..." } else { "" };
        return (
            "R5 kill".to_string(),
            format!("{}{} in between{}", head.join("; "), more, extra),
        );
    }
    if a.hash != b.hash {
        if a.base != b.base {
            let dep: Vec<&String> = b.base.iter().filter(|n| hash_of.contains_key(*n)).collect();
            let ra: Vec<&str> = a
                .base
                .iter()
                .map(|n| hash_of.get(n).map(|&idx| loads[idx].key.as_str()).unwrap_or(n.as_str()))
                .collect();
            let rb: Vec<&str> = b
                .base
                .iter()
                .map(|n| hash_of.get(n).map(|&idx| loads[idx].key.as_str()).unwrap_or(n.as_str()))
                .collect();
            if !dep.is_empty() && ra == rb {
                let b_joined = b.base.join("+");
                let a_joined = a.base.join("+");
                return (
                    "R4 dependent".to_string(),
                    format!(
                        "its base {} is a reload of {} (hash {}, not {}): see that location",
                        b_joined, rb[0], b_joined, a_joined
                    ),
                );
            }
            let sa: HashSet<&str> = a.via.iter().map(|s| s.as_str()).collect();
            let sb: HashSet<&str> = b.via.iter().map(|s| s.as_str()).collect();
            let mut vv: Vec<&str> = sa.symmetric_difference(&sb).copied().collect();
            vv.sort_unstable();
            let via_note = if vv.is_empty() {
                String::new()
            } else {
                format!(" (through {}, not copy-propagated)", vv.join(", "))
            };
            return (
                "R3 base".to_string(),
                format!("address spelled {} vs {}{}", a.raw, b.raw, via_note),
            );
        }
        if a.pas != b.pas {
            return (
                "R2 pas".to_string(),
                format!(
                    "alias class (PAS index) {} / {}, nothing in between",
                    opt_str(&a.pas),
                    opt_str(&b.pas)
                ),
            );
        }
        if a.ty != b.ty {
            return (
                "R1 type".to_string(),
                format!("IL types {} / {}", a.ty, b.ty),
            );
        }
        return (
            "R? hash".to_string(),
            format!(
                "different hash temp ({} / {}), operands print the same",
                a.hash, b.hash
            ),
        );
    }
    if v_stage.dom.is_some() {
        return (
            "R? kept".to_string(),
            format!(
                "same hash temp {}, the read in block {} dominates and nothing on the paths between writes it, yet sweep 2 kept it (not explained: seen at a join after an if-converted arm, zlib updatewindow, on 14.00 and 17.00)",
                b.hash, a.block
            ),
        );
    }
    (
        "R6 path".to_string(),
        format!(
            "same hash temp {}, nothing between in stream order: killed or absent on another path into block {} (other arm, loop back edge; no PRE)",
            b.hash, b.block
        ),
    )
}

fn final_count(stage: &Stage, key: &str) -> usize {
    let mut n = 0;
    for i in &stage.ins {
        for s in &i.srcs {
            if s.starts_with('[') && !i.notes.contains("s0=&") {
                let k = stage.memkey(s, i.idx, 0).0;
                if k == key || k.replace('{', "[").replace('}', "]") == key {
                    n += 1;
                }
            }
        }
    }
    n
}

fn same_loc(c_stage: &Stage, c: &Ins, dkey: &str) -> bool {
    let k = c_stage.memkey(&c.dsts[0], c.idx, 0).0;
    k == dkey || k.replace('{', "[").replace('}', "]") == dkey.replace('{', "[").replace('}', "]")
}

fn walk_rmw(
    o_stage: &Stage,
    t_idx: usize,
    depth: usize,
    top_op: &str,
    dkey: &str,
    m6_x64: &str,
    reads: &mut bool,
    reasons: &mut Vec<(String, String)>,
) {
    let t = &o_stage.ins[t_idx];
    for x in &t.srcs {
        if x.starts_with('[') {
            if o_stage.memkey(x, t.idx, 0).0 == dkey {
                *reads = true;
                if t.op != top_op {
                    reasons.push((
                        "M6 mixed-chain".to_string(),
                        format!(
                            "{} over {} of {}: Opeq follows only a chain of one operator (deep_opeq){}",
                            top_op, t.op, dkey, m6_x64
                        ),
                    ));
                }
            }
            continue;
        }
        let n = leaf_name(x);
        if !is_temp(&n) || depth > 6 {
            continue;
        }
        let Some(sd_idx) = o_stage.last_def(&n, t.idx) else {
            continue;
        };
        let sd = &o_stage.ins[sd_idx];
        if sd.srcs.is_empty() {
            continue;
        }
        if is_load_op(&sd.op) && sd.srcs[0].starts_with('[') && !sd.notes.contains("s0=&") {
            if o_stage.memkey(&sd.srcs[0], sd.idx, 0).0 == dkey {
                *reads = true;
                let nu = o_stage.uses.get(&n).map_or(0, |v| v.len());
                reasons.push((
                    "M1 shared-load".to_string(),
                    format!(
                        "the old value is {} = {}, a temp with {} uses (shared with another read, so it is not a memory operand)",
                        n, dkey, nu
                    ),
                ));
                if t.op != top_op {
                    reasons.push((
                        "M6 mixed-chain".to_string(),
                        format!(
                            "{} over {} of {}: Opeq follows only a chain of one operator (deep_opeq){}",
                            top_op, t.op, dkey, m6_x64
                        ),
                    ));
                }
            }
        } else if is_rmw_op(&sd.op) || is_no_rmw(&sd.op) {
            walk_rmw(o_stage, sd_idx, depth + 1, top_op, dkey, m6_x64, reads, reasons);
        }
    }
}

pub fn analyse(
    fn_name: &str,
    got: &HashMap<&'static str, Vec<String>>,
    all_locs: bool,
    loc_re: Option<&Regex>,
    x64: bool,
) -> Report {
    let empty: Vec<String> = Vec::new();
    let v_stage = Stage::new(got.get("V").unwrap_or(&empty), x64);
    let s2_stage = Stage::new(got.get("S2").unwrap_or(&empty), x64);
    let v1_stage = Stage::new(got.get("V1").unwrap_or(&empty), x64);
    let o_stage = Stage::new(got.get("O").unwrap_or(&empty), x64);
    let c_stage = Stage::new(got.get("C").unwrap_or(&empty), x64);
    let e_stage = Stage::new(got.get("E").unwrap_or(&empty), x64);

    let raw_strip = rx_raw_strip();
    let mut loads: Vec<LoadInfo> = Vec::new();
    for i in &v_stage.ins {
        if i.op == "OPLOAD" && !i.srcs.is_empty() && i.srcs[0].starts_with('[') && !i.dsts.is_empty()
        {
            let s2 = s2_stage.by_tup.get(&i.tup).map(|&idx| &s2_stage.ins[idx]);
            let alive = s2.map_or(false, |s| s.op == "OPLOAD");
            let (key, via, _, _) = if let Some(s) = s2.filter(|_| alive) {
                s2_stage.memkey(&s.srcs[0], s.idx, 0)
            } else {
                v_stage.memkey(&i.srcs[0], i.idx, 0)
            };
            let (vkey, vvia, vpas, vty) = v_stage.memkey(&i.srcs[0], i.idx, 0);
            let mp = mem_parts(&i.srcs[0]);
            let mut first = None;
            if let Some(&v1_idx) = v1_stage.by_tup.get(&i.tup) {
                let v1 = &v1_stage.ins[v1_idx];
                if v1.op == "OPLOAD"
                    && !v1.dsts.is_empty()
                    && !v1.srcs.is_empty()
                    && v1.srcs[0].starts_with('[')
                {
                    let f1_hash = leaf_name(&v1.dsts[0]);
                    let f1_pas = mem_parts(&v1.srcs[0]).and_then(|x| x.2);
                    let cur_hash = leaf_name(&i.dsts[0]);
                    if f1_hash != cur_hash || f1_pas != vpas {
                        first = Some((f1_hash, f1_pas));
                    }
                }
            }
            let raw = raw_strip.replace_all(&i.srcs[0], "").into_owned();
            let base = mp
                .map(|(names, _, _, _)| {
                    names
                        .into_iter()
                        .map(|n| n.split('*').next().unwrap_or(&n).to_string())
                        .collect()
                })
                .unwrap_or_default();
            loads.push(LoadInfo {
                first_hash: first,
                tup: i.tup.clone(),
                idx: i.idx,
                block: i.block,
                hash: leaf_name(&i.dsts[0]),
                key,
                vkey,
                raw,
                via: if vvia.is_empty() { via } else { vvia },
                pas: vpas,
                ty: vty,
                alive,
                base,
            });
        }
    }

    let mut by_hash: HashMap<String, String> = HashMap::new();
    for ld in &loads {
        if ld.alive {
            by_hash.entry(ld.hash.clone()).or_insert_with(|| ld.key.clone());
        }
    }
    for ld in &mut loads {
        if !ld.alive {
            if let Some(k) = by_hash.get(&ld.hash) {
                ld.key = k.clone();
            }
        }
    }

    let mut groups: IndexMap<String, Vec<usize>> = IndexMap::new();
    let mut alias: HashMap<String, String> = HashMap::new();
    let mut hash_of: HashMap<String, usize> = HashMap::new();
    for idx in 0..loads.len() {
        let k = alias
            .get(&loads[idx].vkey)
            .cloned()
            .unwrap_or_else(|| loads[idx].key.clone());
        alias.entry(loads[idx].vkey.clone()).or_insert_with(|| k.clone());
        loads[idx].key = k.clone();
        groups.entry(k).or_default().push(idx);
        hash_of.insert(loads[idx].hash.clone(), idx);
    }

    let mut reach: HashMap<usize, HashSet<usize>> = HashMap::new();
    if v_stage.dom.is_some() {
        for &b0 in &v_stage.cfg.order {
            let mut seen = HashSet::new();
            let mut todo = vec![b0];
            while let Some(x) = todo.pop() {
                if let Some(ss) = v_stage.cfg.succ.get(&x) {
                    for &y in ss {
                        if seen.insert(y) {
                            todo.push(y);
                        }
                    }
                }
            }
            reach.insert(b0, seen);
        }
    }

    let mut locations = Vec::new();
    for (key, ld_idxs) in &groups {
        if let Some(re) = loc_re {
            if !re.is_match(key) {
                continue;
            }
        }
        if ld_idxs.len() < 2 && !all_locs {
            continue;
        }
        let mut load_entries = Vec::new();
        let mut first: Option<usize> = None;
        for &li in ld_idxs {
            let ld = &loads[li];
            let (st, why_str) = if first.is_none() {
                first = Some(li);
                ("FIRST".to_string(), String::new())
            } else if !ld.alive {
                let mut w = format!("same hash temp {}, available", ld.hash);
                if let Some((fh, fp)) = &ld.first_hash {
                    w.push_str(&format!(
                        "; at the first hash table it was {} PAS {}: sweep 1 rejoined it",
                        fh,
                        opt_str(fp)
                    ));
                }
                ("REUSED".to_string(), w)
            } else {
                let mut prev: Vec<usize> = ld_idxs
                    .iter()
                    .copied()
                    .filter(|&xi| loads[xi].idx < ld.idx)
                    .collect();
                if let Some(ref dom) = v_stage.dom {
                    let dom_set = dom.get(&ld.block);
                    prev.retain(|&xi| dom_set.map_or(false, |d| d.contains(&loads[xi].block)));
                }
                if let Some(&last_prev) = prev.last() {
                    let (r, d) = why_reload(&v_stage, &reach, &hash_of, &loads, &loads[last_prev], ld);
                    (format!("RELOADED {}", r), d)
                } else {
                    load_entries.push(LoadEntry {
                        tuple: ld.tup.clone(),
                        block: ld.block,
                        hash: ld.hash.clone(),
                        pas: ld.pas.clone(),
                        ty: ld.ty.clone(),
                        spelled: ld.raw.clone(),
                        status: "FIRST".to_string(),
                        why: format!("no earlier load of it dominates block {}", ld.block),
                    });
                    continue;
                }
            };
            load_entries.push(LoadEntry {
                tuple: ld.tup.clone(),
                block: ld.block,
                hash: ld.hash.clone(),
                pas: ld.pas.clone(),
                ty: ld.ty.clone(),
                spelled: ld.raw.clone(),
                status: st,
                why: why_str,
            });
        }
        let at_color = if c_stage.ins.is_empty() {
            None
        } else {
            Some(final_count(&c_stage, key))
        };
        let final_cnt = if e_stage.ins.is_empty() {
            None
        } else {
            Some(final_count(&e_stage, key))
        };
        let note = match (final_cnt, at_color) {
            (Some(f), Some(c)) if f > c => Some(format!(
                "the final code reads it {} more time(s) than Color's input: a register copy of the value was folded back into a memory operand after allocation (e.g. `cmova r, [m]` of an if-converted `x = m`), not a reload decision",
                f - c
            )),
            _ => None,
        };
        locations.push(LocEntry {
            location: key.clone(),
            loads: load_entries,
            cfg: v_stage.dom.is_some(),
            at_color,
            final_cnt,
            note,
        });
    }

    let m6_x64 = if x64 {
        "; 17.00's OpeqBitAssigns splits `([m] & c) | y` into two RMWs only when the old value is a memory operand and [m] is register- or parameter-based (not through a loaded pointer or a global; loadcse.md 8)"
    } else {
        ""
    };

    let mut rmw = Vec::new();
    for i in &o_stage.ins {
        if i.op != "OPASSIGN" || i.dsts.is_empty() || !i.dsts[0].starts_with('[') || i.srcs.is_empty()
        {
            continue;
        }
        let val = leaf_name(&i.srcs[0]);
        if !is_temp(&val) {
            continue;
        }
        let dkey = o_stage.memkey(&i.dsts[0], i.idx, 0).0;
        let d_idx = o_stage.last_def(&val, i.idx);
        let d_tup = d_idx.map(|idx| o_stage.ins[idx].tup.as_str());
        let mut ent = RmwEntry {
            store: i.tup.clone(),
            location: dkey.clone(),
            value: val.clone(),
            status: None,
            code: None,
            tup: None,
            why: None,
            op: None,
        };
        let mut formed = false;
        for c in &c_stage.ins {
            if !c.dsts.is_empty()
                && c.dsts[0].starts_with('[')
                && is_rmw_mnemonic(&c.op)
                && c.srcs
                    .iter()
                    .any(|s| s.starts_with('[') && c_stage.memkey(s, c.idx, 0).0 == c_stage.memkey(&c.dsts[0], c.idx, 0).0)
                && (c.tup == i.tup || Some(c.tup.as_str()) == d_tup)
            {
                formed = true;
                let s1 = c.srcs.get(1).map(|x| x.as_str()).unwrap_or("");
                ent.status = Some("FORMED".to_string());
                ent.code = Some(if s1.is_empty() {
                    format!("{} ", c.op)
                } else {
                    format!("{} {}", c.op, s1)
                });
                ent.tup = Some(c.tup.clone());
            }
        }
        if !formed {
            for c in &c_stage.ins {
                if !c.dsts.is_empty()
                    && c.dsts[0].starts_with('[')
                    && is_rmw_mnemonic(&c.op)
                    && c.srcs.iter().any(|s| s.starts_with('['))
                    && same_loc(&c_stage, c, &dkey)
                {
                    formed = true;
                    let s1 = c.srcs.get(1).map(|x| x.as_str()).unwrap_or("");
                    ent.status = Some("FORMED".to_string());
                    ent.code = Some(if s1.is_empty() {
                        format!("{} ", c.op)
                    } else {
                        format!("{} {}", c.op, s1)
                    });
                    ent.tup = Some(c.tup.clone());
                    break;
                }
            }
        }
        let pre = d_idx
            .filter(|&idx| idx > 0)
            .map(|idx| &o_stage.ins[idx - 1]);
        if let Some(pre) = pre {
            if is_rmw_op(&pre.op)
                && !pre.dsts.is_empty()
                && pre.dsts[0].starts_with('[')
                && o_stage.memkey(&pre.dsts[0], pre.idx, 0).0 == dkey
            {
                let c1 = c_stage.by_tup.get(&pre.tup).map(|&idx| &c_stage.ins[idx]);
                let first_src = c1.unwrap_or(pre).srcs.get(1).map(|x| x.as_str()).unwrap_or("");
                let first = format!("{} {}", rmw_mnemonic(&pre.op).unwrap(), first_src);
                let nxt = c1.and_then(|c1_ins| {
                    let start = c1_ins.idx + 1;
                    let end = (c1_ins.idx + 4).min(c_stage.ins.len());
                    c_stage.ins[start..end].iter().find(|c| {
                        is_rmw_mnemonic(&c.op)
                            && !c.dsts.is_empty()
                            && c.dsts[0].starts_with('[')
                            && same_loc(&c_stage, c, &dkey)
                    })
                });
                if let Some(nxt_c) = nxt {
                    let ns1 = nxt_c.srcs.get(1).map(|x| x.as_str()).unwrap_or("");
                    ent.status = Some("FORMED".to_string());
                    ent.tup = Some(nxt_c.tup.clone());
                    ent.code = Some(format!(
                        "{}, then {} {}; bit-assign split by OpeqBitAssigns before Opeq",
                        first, nxt_c.op, ns1
                    ));
                } else if formed {
                    ent.code = Some(format!(
                        "{}, then {}; bit-assign split by OpeqBitAssigns before Opeq",
                        first,
                        ent.code.as_deref().unwrap_or("")
                    ));
                } else {
                    formed = true;
                    ent.status = Some("FORMED".to_string());
                    ent.code = Some(format!(
                        "{} (bit-assign split by OpeqBitAssigns), the rest stays {}",
                        first,
                        o_stage.ins[d_idx.unwrap()].op
                    ));
                    ent.tup = Some(pre.tup.clone());
                }
            }
        }
        if formed {
            if let Some(ref rt) = ent.tup {
                if let Some(&ei) = e_stage.by_tup.get(rt) {
                    let e = &e_stage.ins[ei];
                    if !e_stage.ins.is_empty()
                        && !(e.dsts.first().map_or(false, |d| d.starts_with('[')))
                    {
                        ent.status = Some("FORMED, SPLIT after allocation".to_string());
                        ent.why = Some(format!(
                            "Opeq made `{} [m], ..` (tuple {} at Color entry), the final code has it as load / op / store (13.10: between dop2_CodegenUpdate and dop2_CodegenFinish)",
                            e.op, rt
                        ));
                        ent.code = None;
                    }
                }
            }
            rmw.push(ent);
            continue;
        }
        let Some(d_idx) = d_idx else {
            continue;
        };
        let d_op = o_stage.ins[d_idx].op.clone();
        if !is_rmw_op(&d_op) && !is_no_rmw(&d_op) {
            continue;
        }
        if is_no_rmw(&d_op) {
            ent.status = Some("NOT FORMED M3 operator".to_string());
            ent.why = Some(format!("{} has no memory-destination form", d_op));
        } else if d_idx + 1 != i.idx {
            let nu = o_stage.uses.get(&val).map_or(0, |v| v.len());
            ent.status = Some(format!(
                "NOT FORMED M4 not-adjacent{}",
                if nu > 1 { ", M2 shared-result" } else { "" }
            ));
            ent.why = Some(format!(
                "{} is {} tuples before the store{}",
                d_op,
                i.idx as isize - d_idx as isize,
                if nu > 1 {
                    format!("; the new value {} has {} uses", val, nu)
                } else {
                    String::new()
                }
            ));
        } else {
            let mut reasons = Vec::new();
            let mut reads = false;
            walk_rmw(
                &o_stage,
                d_idx,
                0,
                &d_op,
                &dkey,
                m6_x64,
                &mut reads,
                &mut reasons,
            );
            let nu = o_stage.uses.get(&val).map_or(0, |v| v.len());
            if nu > 1 {
                reasons.push((
                    "M2 shared-result".to_string(),
                    format!("the new value {} has {} uses", val, nu),
                ));
            }
            if !reads {
                reasons.push((
                    "M5 other-location".to_string(),
                    format!("no operand of {} reads {} as the store spells it", d_op, dkey),
                ));
            }
            if reasons.is_empty() {
                reasons.push((
                    "M? unknown".to_string(),
                    "the operand equals the destination; not formed".to_string(),
                ));
            }
            let codes: Vec<&str> = reasons.iter().map(|r| r.0.as_str()).collect();
            let whys: Vec<&str> = reasons.iter().map(|r| r.1.as_str()).collect();
            ent.status = Some(format!("NOT FORMED {}", codes.join(", ")));
            ent.why = Some(whys.join("; "));
        }
        ent.op = Some(d_op);
        rmw.push(ent);
    }

    Report {
        function: fn_name.to_string(),
        locations,
        rmw,
    }
}

fn show(rep: &Report) {
    println!("## {}", rep.function);
    if rep.locations.is_empty() {
        println!("no location is read twice");
    }
    for ent in &rep.locations {
        let ac = ent
            .at_color
            .map_or_else(|| "None".to_string(), |v| v.to_string());
        let fc = ent
            .final_cnt
            .map_or_else(|| "None".to_string(), |v| v.to_string());
        let cfg_note = if ent.cfg {
            ""
        } else {
            "   (no branch targets in this build's dump: paired in stream order)"
        };
        println!(
            "{}   loads at Color entry: {}, in the final code: {}{}",
            ent.location, ac, fc, cfg_note
        );
        if let Some(ref note) = ent.note {
            println!("  note: {}", note);
        }
        for ld in &ent.loads {
            let st_short = ld.status.split(" (").next().unwrap_or(&ld.status);
            let why_part = if ld.why.is_empty() {
                String::new()
            } else {
                format!("   {}", ld.why)
            };
            println!(
                "  {:<22} blk {:<3} {:<6} pas {:<3} :{}  {}{}",
                st_short,
                ld.block,
                ld.hash,
                opt_str(&ld.pas),
                ld.ty,
                ld.spelled,
                why_part
            );
        }
    }
    if !rep.rmw.is_empty() {
        println!("read-modify-write:");
    }
    for r in &rep.rmw {
        let tail = if let Some(ref c) = r.code {
            format!(" ({})", c)
        } else {
            format!("   {}", r.why.as_deref().unwrap_or(""))
        };
        println!(
            "  store {} {}: {}{}",
            r.store,
            r.location,
            r.status.as_deref().unwrap_or(""),
            tail
        );
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: c2scope loadcse SRC|--from LOG --func SUBSTR [--keep DIR] [--c2 BUILD] [--all] [--loc RE] [--json OUT]"
    );
    std::process::exit(2)
}

/// `c2scope loadcse SRC --func F [--all] [--loc RE] [--json OUT] [--keep DIR] [-- cl]` (loadcse.main: a traced
/// compile at the five passes, then the report) or `--from LOG`.
pub fn run(mut args: Vec<String>) -> i32 {
    sched::front::take_c2(&mut args);
    let (mut argv, cl) = sched::front::split_cl(args);
    if argv.iter().any(|a| a == "--from") {
        return run_log(argv);
    }
    let (mut keep, mut func) = (None, String::new());
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].clone();
        match a.as_str() {
            "--keep" => {
                let Some(v) = argv.get(i + 1).cloned() else { usage() };
                keep = Some(v);
                argv.drain(i..i + 2);
                continue;
            }
            _ if a.starts_with("--keep=") => { keep = Some(a[7..].to_string()); argv.remove(i); continue; }
            "--func" => func = argv.get(i + 1).cloned().unwrap_or_default(),
            _ if a.starts_with("--func=") => func = a[7..].to_string(),
            _ => {}
        }
        i += 1;
    }
    let Some(src_pos) = (0..argv.len()).find(|&k| !argv[k].starts_with('-')
        && (k == 0 || !matches!(argv[k - 1].as_str(), "--func" | "--loc" | "--json" | "--c2"))) else { usage() };
    let b = match c2core::Build::try_select(None) { Ok(b) => b, Err(e) => { eprintln!("{}", e); return 1; } };
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");
    let spec = sched::front::il_spec(&b);
    let spec = if x64 && spec.ends_with('%') { spec + "+" } else { spec };
    let passes = ["@GdfInsertArtificialAssigns@4", "@GoptLocalCopyPropagation@4", "@Opeq@4",
                  if x64 { "@NColor@4" } else { "@Color@4" }, "@EncEmitFunc@4"];
    let hooks: Vec<String> = passes.iter().map(|p| format!("{}{}", p, spec)).collect();
    std::env::set_var("C2TRACE_ILPAS", "1");
    let src = argv[src_pos].clone();
    let t = match sched::front::trace_compile(&src, &hooks, &cl, keep.as_deref(), None, &func, None, false, "c2trace_") {
        Ok(t) => t,
        Err(e) => { eprintln!("{}", e); return 1; }
    };
    if t.rc != 0 {
        print!("{}", t.out);
    }
    let log = if keep.is_some() { t.dir.join("c2trace.log") } else {
        let p = t.dir.join("loadcse_.log");
        if let Err(e) = std::fs::write(&p, &t.log) { eprintln!("{}: {}", p.display(), e); return 1; }
        p
    };
    argv[src_pos] = log.display().to_string();
    argv.extend(["--c2".to_string(), b.name.clone()]);
    let r = run_log(argv);
    if r != 0 { r } else { t.rc }
}

fn run_log(args: Vec<String>) -> i32 {
    let mut func: Option<String> = None;
    let mut c2_sel: Option<String> = None;
    let mut all_locs = false;
    let mut loc_str: Option<String> = None;
    let mut json_out: Option<String> = None;
    let mut log_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-h" | "--help" => usage(),
            "--all" => all_locs = true,
            "--from" => {}
            "--func" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                func = Some(args[i].clone());
            }
            "--c2" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                c2_sel = Some(args[i].clone());
            }
            "--loc" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                loc_str = Some(args[i].clone());
            }
            "--json" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                json_out = Some(args[i].clone());
            }
            _ if a.starts_with("--func=") => func = Some(a[7..].to_string()),
            _ if a.starts_with("--c2=") => c2_sel = Some(a[5..].to_string()),
            _ if a.starts_with("--loc=") => loc_str = Some(a[6..].to_string()),
            _ if a.starts_with("--json=") => json_out = Some(a[7..].to_string()),
            _ if a.starts_with('-') => {
                eprintln!("c2scope loadcse: unknown option {}", a);
                return 2;
            }
            _ => {
                if log_path.is_some() {
                    eprintln!("c2scope loadcse: unexpected argument {}", a);
                    return 2;
                }
                log_path = Some(a.clone());
            }
        }
        i += 1;
    }

    let Some(func_pat) = func else {
        eprintln!("c2scope loadcse: --func is required");
        return 2;
    };
    let Some(path) = log_path else {
        eprintln!("c2scope loadcse: log file path is required");
        return 2;
    };

    let build = c2core::Build::select(c2_sel.as_deref());
    let x64 = build.get("arch").and_then(|v| v.as_str()) == Some("x64");

    let loc_re = match loc_str {
        Some(ref s) => match Regex::new(s) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("c2scope loadcse: invalid --loc regex {:?}: {}", s, e);
                return 2;
            }
        },
        None => None,
    };

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}: {}", path, e);
            return 1;
        }
    };
    let log = String::from_utf8_lossy(&bytes);

    // c2il.parse(log, hooks, funcpat) for loadcse's 5 passes (0=V, 1=S2, 2=O, 3=C, 4=E)
    let mut passes: Vec<(usize, Vec<String>, String)> = Vec::new();
    let mut cur: Option<usize> = None;
    for ln in log.lines() {
        if let Some(rest) = ln.strip_prefix("T ") {
            if let Some(ci) = cur {
                passes[ci].1.push(rest.to_string());
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else {
            continue;
        };
        let Some(hk) = head.split_whitespace().nth(3).and_then(|s| s.parse::<usize>().ok()) else {
            continue;
        };
        let name = if let Some(q1) = rest.find('"') {
            let after = &rest[q1 + 1..];
            if let Some(q2) = after.find('"') {
                after[..q2].to_string()
            } else {
                "?".to_string()
            }
        } else {
            "?".to_string()
        };
        if c2core::func_match(&func_pat, &name) {
            let idx = passes.len();
            passes.push((hk, Vec::new(), name));
            cur = Some(idx);
        } else {
            cur = None;
        }
    }

    if passes.is_empty() {
        eprintln!("function '{}' not seen at any of the passes", func_pat);
        return 1;
    }

    let fn_name = passes[0].2.clone();
    let mut got: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut k = 0usize;
    for (ti, &tag) in PASS_TAGS.iter().enumerate() {
        for j in k..passes.len() {
            if passes[j].2 == fn_name && passes[j].0 == ti {
                got.insert(tag, passes[j].1.clone());
                k = j + 1;
                break;
            }
        }
    }
    let vs: Vec<usize> = passes
        .iter()
        .enumerate()
        .filter(|(_, p)| p.2 == fn_name && p.0 == 0)
        .map(|(j, _)| j)
        .collect();
    let s2 = if let Some(&v0) = vs.first() {
        passes
            .iter()
            .enumerate()
            .find(|&(j, p)| p.2 == fn_name && j > v0 && p.0 == 1)
            .map(|(j, _)| j)
    } else {
        None
    };
    if let Some(&v0) = vs.first() {
        got.insert("V1", passes[v0].1.clone());
        let before: Vec<usize> = vs
            .iter()
            .copied()
            .filter(|&j| s2.map_or(true, |s| j < s))
            .collect();
        if let Some(&blast) = before.last() {
            got.insert("V", passes[blast].1.clone());
        }
    }

    let missing: Vec<&str> = PASS_TAGS
        .iter()
        .copied()
        .filter(|t| !got.contains_key(t))
        .collect();
    if !missing.is_empty() {
        println!("# not seen at: {}", missing.join(", "));
    }

    let rep = analyse(&fn_name, &got, all_locs, loc_re.as_ref(), x64);
    show(&rep);

    if let Some(ref jp) = json_out {
        let mut buf = Vec::new();
        let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
        let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
        if let Err(e) = rep.serialize(&mut ser) {
            eprintln!("c2scope loadcse: json serialize error: {}", e);
            return 1;
        }
        if let Err(e) = std::fs::write(jp, buf) {
            eprintln!("{}: {}", jp, e);
            return 1;
        }
    }

    0
}
