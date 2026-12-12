//! tools/x64metrics.py's metrics(): how far a compiled function is from the original (edits, edits over shapes,
//! register / slot mapping cost, register pairs, differing offsets, common shape edits). `c2scope metrics full
//! ORIG.json OURS.json [--extent N]`: the rows as JSON lists of [offset "+0x..", "mnem ops"]; prints the dict as JSON.
use crate::{intern, lev, opcodes, Tag};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}
fn regs() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd]l|[abcd]h|sil|dil|bpl|spl|r(?:8|9|1[0-5])[dwb]?|xmm1[0-5]|xmm[0-9])\b")
}
fn slot() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"\[(?:rsp|rbp)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
}

fn full(w: &str) -> String {
    for (n, ws) in [("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                    ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")] {
        if w == n || ws.split(' ').any(|x| x == w) {
            return n.to_string();
        }
    }
    for k in 8..16 {
        let r = format!("r{}", k);
        if w == r || [format!("r{}d", k), format!("r{}w", k), format!("r{}b", k)].iter().any(|x| x == w) {
            return r;
        }
    }
    w.to_string()
}

/// Diff keys: jumps inside the function position-free (+L), direct calls one key.
pub fn keys(rows: &[(String, String)]) -> Vec<String> {
    static C: OnceLock<Regex> = OnceLock::new();
    static J: OnceLock<Regex> = OnceLock::new();
    rows.iter().map(|(_, k)| {
        if rx(&C, r"^call (\+0x[0-9a-f]+|<target>)$").is_match(k) {
            return "call <target>".to_string();
        }
        match rx(&J, r"^(j\w+|loop\w*) (\+0x[0-9a-f]+|<target>)$").captures(k) {
            Some(m) => format!("{} +L", &m[1]),
            None => k.clone(),
        }
    }).collect()
}

/// Every register R, every stack slot [S].
pub fn shape(seq: &[String]) -> Vec<String> {
    static S: OnceLock<Regex> = OnceLock::new();
    seq.iter().map(|x| {
        let y = rx(&S, r"\[(rsp|rbp)( [+-] 0x[0-9a-f]+| [+-] \d+)?\]").replace_all(x, "[S]");
        regs().replace_all(&y, "R").into_owned()
    }).collect()
}

/// (registers in order as full names, stack slots in order as (base, offset)) of one diff key.
fn operands(ins: &str) -> (Vec<String>, Vec<(String, i64)>) {
    let s = slot().replace_all(ins, "[S]");
    let r = regs().find_iter(&s).map(|m| full(m.as_str())).collect();
    let offs = slot().captures_iter(ins).map(|m| {
        let st = m.get(0).unwrap().start();
        let v = m.get(2).map_or(0, |g| {
            let t = g.as_str();
            t.strip_prefix("0x").map_or_else(|| t.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0))
        });
        (ins[st + 1..st + 4].to_string(), if m.get(1).map(|g| g.as_str()) == Some("-") { -v } else { v })
    }).collect();
    (r, offs)
}

/// collections.Counter in insertion order, most_common: by count, ties in insertion order.
struct Counter<K: std::hash::Hash + Eq + Clone> { keys: Vec<K>, n: HashMap<K, usize> }
impl<K: std::hash::Hash + Eq + Clone> Counter<K> {
    fn new() -> Self { Counter { keys: vec![], n: HashMap::new() } }
    fn add(&mut self, k: K) {
        let e = self.n.entry(k.clone()).or_insert(0);
        if *e == 0 {
            self.keys.push(k);
        }
        *e += 1;
    }
    fn most_common(&self) -> Vec<(K, usize)> {
        let mut v: Vec<(K, usize)> = self.keys.iter().map(|k| (k.clone(), self.n[k])).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    }
}

/// mapping_cost: -> (cost, [(our register, original register)] in the order Python's dict would hold them).
pub fn mapping_cost(a: &[String], b: &[String], sa: &[String], sb: &[String]) -> (usize, Vec<(String, String)>) {
    let mut pr: Counter<(String, String)> = Counter::new();
    let mut po: Counter<((String, i64), (String, i64))> = Counter::new();
    let (ia, ib) = intern(sa, sb);
    for (op, i1, i2, j1, _j2) in opcodes(&ia, &ib) {
        if op != Tag::Equal {
            continue;
        }
        for k in 0..i2 - i1 {
            let (ra, oa) = operands(&a[i1 + k]);
            let (rb, ob) = operands(&b[j1 + k]);
            for (x, y) in ra.into_iter().zip(rb) {
                pr.add((x, y));
            }
            for (x, y) in oa.into_iter().zip(ob) {
                po.add((x, y));
            }
        }
    }
    let (c1, b1) = best(&pr);
    let (c2, _) = best(&po);
    let mut inv: Vec<(String, String)> = vec![];
    for (x, y) in b1 {
        match inv.iter_mut().find(|e| e.0 == y) {
            Some(e) => e.1 = x,
            None => inv.push((y, x)),
        }
    }
    (c1 + c2, inv)
}

fn best<X: std::hash::Hash + Eq + Clone>(pairs: &Counter<(X, X)>) -> (usize, Vec<(X, X)>) {
    let mut best: Vec<(X, X)> = vec![];
    let mut idx: HashMap<X, usize> = HashMap::new();
    for ((x, y), _) in pairs.most_common() {
        if !idx.contains_key(&x) {
            idx.insert(x.clone(), best.len());
            best.push((x, y));
        }
    }
    let mut cost: usize = pairs.keys.iter().filter(|(x, y)| best[idx[x]].1 != *y).map(|k| pairs.n[k]).sum();
    cost += best.iter().filter(|(x, y)| x != y).count();
    (cost, best)
}

pub struct Metrics {
    pub edits: usize,
    pub edits_noreg: usize,
    pub mapcost: usize,
    pub regpairs: Vec<(String, String)>,
    pub n_orig: usize,
    pub n_ours: usize,
    pub bad: Vec<String>,
    pub ops: Vec<(String, usize)>,
}

fn cut48(s: &str) -> String {
    s.chars().take(48).collect()
}

/// x64metrics.metrics(orig, mine, extent)
pub fn metrics(orig: &[(String, String)], mine: &[(String, String)], extent: Option<i64>) -> Metrics {
    let mine: Vec<(String, String)> = match extent {
        Some(e) => mine.iter().filter(|r| i64::from_str_radix(r.0.trim_start_matches('+').trim_start_matches("0x"), 16)
            .unwrap_or(0) < e).cloned().collect(),
        None => mine.to_vec(),
    };
    let (a, b) = (keys(orig), keys(&mine));
    let (sa, sb) = (shape(&a), shape(&b));
    let (ia, ib) = intern(&a, &b);
    let mut bad = vec![];
    for (op, i1, i2, _, _) in opcodes(&ia, &ib) {
        if op != Tag::Equal {
            bad.extend((i1..i2.max(i1 + 1)).filter(|&i| i < orig.len()).map(|i| orig[i].0.clone()));
        }
    }
    let (xa, xb) = intern(&sa, &sb);
    let mut ops: Counter<String> = Counter::new();
    for (op, i1, i2, j1, j2) in opcodes(&xa, &xb) {
        if op == Tag::Equal {
            continue;
        }
        for k in 0..(i2 - i1).max(j2 - j1) {
            let x = if i1 + k < i2 { sa[i1 + k].as_str() } else { "-" };
            let y = if j1 + k < j2 { sb[j1 + k].as_str() } else { "-" };
            ops.add(format!("{} => {}", cut48(x), cut48(y)));
        }
    }
    let (cost, pairs) = mapping_cost(&a, &b, &sa, &sb);
    bad.truncate(3000);
    let mut ops = ops.most_common();
    ops.truncate(60);
    Metrics { edits: lev(&ia, &ib), edits_noreg: lev(&xa, &xb), mapcost: cost, regpairs: pairs, n_orig: a.len(),
              n_ours: b.len(), bad, ops }
}

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

/// `c2scope metrics full ORIG.json OURS.json [--extent N]`
pub fn run_full(args: &[String]) -> i32 {
    let read = |p: &str| -> Vec<(String, String)> {
        let v: Vec<(String, String)> = std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| { eprintln!("{}: not a JSON list of [offset, text]", p); std::process::exit(1) });
        v
    };
    if args.len() < 2 {
        eprintln!("usage: c2scope metrics full ORIG.json OURS.json [--extent N]");
        return 2;
    }
    let extent = args.iter().position(|a| a == "--extent").and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok());
    let m = metrics(&read(&args[0]), &read(&args[1]), extent);
    let rp: Vec<String> = m.regpairs.iter().map(|(k, v)| format!("{}: {}", js(k), js(v))).collect();
    let bad: Vec<String> = m.bad.iter().map(|b| js(b)).collect();
    let ops: Vec<String> = m.ops.iter().map(|(s, n)| format!("[{}, {}]", js(s), n)).collect();
    println!("{{\"edits\": {}, \"edits_noreg\": {}, \"mapcost\": {}, \"regpairs\": {{{}}}, \"n_orig\": {}, \"n_ours\": {}, \
\"bad\": [{}], \"ops\": [{}]}}", m.edits, m.edits_noreg, m.mapcost, rp.join(", "), m.n_orig, m.n_ours, bad.join(", "),
             ops.join(", "));
    0
}
