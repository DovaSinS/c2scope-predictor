use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead};
use std::time::Instant;

const CLSN: [&str; 5] = ["frame", "glob", "tmp", "other", "hash"];

/// What to tell a worker about a wrong operand sort (round 8: swapping the operands in C++ never moved a byte)
pub const SORT_NOTE: &str = "note: do NOT swap the two operands in C++: cl sorts them itself (round 8: about 25 swap tries on 8 functions changed 0 bytes). What moves a sort: (1) compute order: compute X in an earlier statement than Y; (2) a value read through a pointer or reference copied into its own local before the maths (only a real value of its own, never a second name for a parameter or another local); (3) the order of the terms in a float sum.";

/// The "What moves a sort" part of SORT_NOTE, for the other places that explain a sort
pub fn sort_moves() -> &'static str {
    &SORT_NOTE[SORT_NOTE.find("What moves a sort").unwrap_or(0)..]
}

fn cls_of(s: &str) -> i32 {
    for (i, &name) in CLSN.iter().enumerate() {
        if s == name {
            return i as i32;
        }
    }
    -1
}

#[derive(Clone, Debug)]
struct Op {
    t: u8,
    c: i32,
    tkey: i32,
}

#[derive(Clone, Debug)]
struct Term {
    sym: usize,
    g: u8,
    mult: i32,
}

#[derive(Clone, Debug)]
struct Leaf {
    hi: u32,
    c0: u32,
    t: Vec<Term>,
}

#[derive(Clone, Debug)]
struct Sort {
    #[allow(dead_code)]
    pass: i32,
    leaf: Vec<usize>,
    want: Vec<i32>,
    #[allow(dead_code)]
    line: i32,
    #[allow(dead_code)]
    op: String,
}

#[derive(Clone, Debug)]
struct Sel {
    mask: usize,
    val: usize,
    fal: usize,
    tree: i32,
    wand: u8,
    wor: u8,
    oand: u8,
    oor: u8,
    #[allow(dead_code)]
    line: i32,
    /// where the select's helper local is declared, `shifted:245` (inline copies share the call-site line; empty in older packs)
    inl: String,
}

#[derive(Clone, Debug)]
struct INode {
    t: u8,
    leaf: usize,
    #[allow(dead_code)]
    intrin: i32,
    sorted: i32,
    c0: usize,
    c1: usize,
    /// a leaf's SU and node count (`i L leaf su cnt`; older packs: 0 1)
    su: i32,
    cnt: i32,
}

#[derive(Clone, Debug)]
struct ISite {
    node: usize,
    #[allow(dead_code)]
    intrin: i32,
    want: Vec<i32>,
    ours: Vec<i32>,
    #[allow(dead_code)]
    line: i32,
    /// our listing offset of the site (`at=+0x..`; -1: not mapped, older packs)
    at: i64,
}

struct Pk {
    func: String,
    src: String,
    funcline: i32,
    init_used: [i32; 4],
    nofree: i32,
    ops: Vec<Op>,
    sym_op: Vec<i32>,
    sym_tkey: Vec<i32>,
    #[allow(dead_code)]
    sym_cls: Vec<i32>,
    #[allow(dead_code)]
    sym_label: Vec<String>,
    /// anchor and swap counts only (their lines fed the removed key-shift edits)
    anchors: usize,
    swaps: usize,
    leaves: Vec<Leaf>,
    sorts: Vec<Sort>,
    sels: Vec<Sel>,
    inodes: Vec<INode>,
    isites: Vec<ISite>,
    op_name: Vec<String>,
    maxkey: i32,
    lastdep: i32,
}

fn rest_after_bar(l: &str) -> String {
    match l.find(" | ") {
        Some(p) => l[p + 3..].to_string(),
        None => String::new(),
    }
}

fn parse_posv(x: &str) -> Vec<i32> {
    if x == "-" || x.is_empty() {
        return Vec::new();
    }
    x.split(',').map(|e| e.parse::<i32>().unwrap_or(0)).collect()
}

fn parse_i32(s: Option<&str>) -> i32 {
    s.and_then(|v| v.parse::<i32>().ok()).unwrap_or(0)
}

fn parse_i64(s: Option<&str>) -> i64 {
    s.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
}

fn load_pk(path: &str) -> Result<Pk, String> {
    let f = File::open(path).map_err(|_| format!("predict: cannot open {}", path))?;
    load_pk_reader(io::BufReader::new(f), path)
}

fn load_pk_reader<R: BufRead>(reader: R, label: &str) -> Result<Pk, String> {
    let mut lines = reader.lines();
    let first = lines
        .next()
        .transpose()
        .map_err(|e| format!("predict: read {}: {}", label, e))?
        .unwrap_or_default();
    if first != "pk 3" {
        return Err(format!(
            "predict: {}: not a version-3 .pk file (rerun conv)",
            label
        ));
    }
    let mut k = Pk {
        func: String::new(),
        src: String::new(),
        funcline: 0,
        init_used: [0; 4],
        nofree: 0,
        ops: Vec::new(),
        sym_op: Vec::new(),
        sym_tkey: Vec::new(),
        sym_cls: Vec::new(),
        sym_label: Vec::new(),
        anchors: 0,
        swaps: 0,
        leaves: Vec::new(),
        sorts: Vec::new(),
        sels: Vec::new(),
        inodes: Vec::new(),
        isites: Vec::new(),
        op_name: Vec::new(),
        maxkey: 0,
        lastdep: 0,
    };

    while let Some(Ok(l)) = lines.next() {
        let mut it = l.split_whitespace();
        let Some(w) = it.next() else { continue };
        // a counted list runs out of lines (a cut-off or hand-edited file, or an absurd count): an error, not a panic
        let next_line = |lines: &mut io::Lines<R>| -> Result<String, String> {
            match lines.next() {
                Some(Ok(x)) => Ok(x),
                _ => Err(format!("predict: {}: the `{}` list is cut off (rerun conv)", label, w)),
            }
        };
        match w {
            "func" => k.func = it.next().unwrap_or("").to_string(),
            "src" => k.src = l.trim_start().strip_prefix("src").unwrap_or("").trim().to_string(),
            "funcline" => k.funcline = parse_i32(it.next()),
            "init" => {
                for j in 0..4 {
                    k.init_used[j] = parse_i32(it.next());
                }
            }
            "nofree" => k.nofree = parse_i32(it.next()),
            "ops" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let ch = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'a');
                    let c = parse_i32(t.next());
                    let tkey = parse_i32(t.next());
                    if tkey > k.maxkey {
                        k.maxkey = tkey;
                    }
                    k.ops.push(Op {
                        t: ch,
                        c,
                        tkey,
                    });
                }
            }
            "syms" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let op = parse_i32(t.next());
                    k.sym_op.push(op);
                    k.sym_tkey.push(parse_i32(t.next()));
                    k.sym_cls.push(cls_of(t.next().unwrap_or("")));
                    k.sym_label.push(t.next().unwrap_or("").to_string());
                    k.lastdep = k.lastdep.max(op);
                }
            }
            "anchors" | "swaps" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    next_line(&mut lines)?;
                }
                if w == "anchors" {
                    k.anchors = n;
                } else {
                    k.swaps = n;
                }
            }
            "leaves" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let hi = parse_i64(t.next()) as u32;
                    let c0 = parse_i64(t.next()) as u32;
                    let nt = parse_i32(t.next()).max(0) as usize;
                    if nt > ln.len() {
                        return Err(format!("predict: {}: leaf with {} terms on a {}-byte line", label, nt, ln.len()));
                    }
                    let mut terms = Vec::with_capacity(nt);
                    for _ in 0..nt {
                        let sym = parse_i32(t.next()).max(0) as usize;
                        let g = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'n');
                        let mult = parse_i32(t.next());
                        terms.push(Term { sym, g, mult });
                    }
                    k.leaves.push(Leaf { hi, c0, t: terms });
                }
            }
            "sorts" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let pass = parse_i32(t.next());
                    let want = parse_posv(t.next().unwrap_or("-"));
                    let m = parse_i32(t.next()).max(0) as usize;
                    if m > ln.len() {
                        return Err(format!("predict: {}: sort with {} leaves on a {}-byte line", label, m, ln.len()));
                    }
                    let mut leaf = Vec::with_capacity(m);
                    for _ in 0..m {
                        leaf.push(parse_i32(t.next()).max(0) as usize);
                    }
                    let rest = rest_after_bar(&ln);
                    let mut rt = rest.split_whitespace();
                    let line = parse_i32(rt.next());
                    let op = rt.next().unwrap_or("").to_string();
                    k.sorts.push(Sort {
                        pass,
                        leaf,
                        want,
                        line,
                        op,
                    });
                }
            }
            "names" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.op_name.assign_resize_empty(k.ops.len());
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let oi = parse_i32(t.next());
                    let nm = t.next().unwrap_or("");
                    if oi >= 0 && (oi as usize) < k.ops.len() {
                        k.op_name[oi as usize] = nm.to_string();
                    }
                }
            }
            "inodes" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let ty = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'L');
                    if ty == b'L' {
                        let leaf = parse_i32(t.next()).max(0) as usize;
                        let su = t.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                        let cnt = t.next().and_then(|x| x.parse().ok()).unwrap_or(1);
                        k.inodes.push(INode {
                            t: ty,
                            leaf,
                            intrin: 0,
                            sorted: 0,
                            c0: 0,
                            c1: 0,
                            su,
                            cnt,
                        });
                    } else {
                        let intrin = parse_i32(t.next());
                        let sorted = parse_i32(t.next());
                        let c0 = parse_i32(t.next()).max(0) as usize;
                        let c1 = parse_i32(t.next()).max(0) as usize;
                        k.inodes.push(INode {
                            t: ty,
                            leaf: 0,
                            intrin,
                            sorted,
                            c0,
                            c1,
                            su: 0,
                            cnt: 1,
                        });
                    }
                }
            }
            "isites" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let node = parse_i32(t.next()).max(0) as usize;
                    let intrin = parse_i32(t.next());
                    let want = parse_posv(t.next().unwrap_or("-"));
                    let ours = parse_posv(t.next().unwrap_or("-"));
                    let rest = rest_after_bar(&ln);
                    let line = parse_i32(rest.split_whitespace().next());
                    let at = rest
                        .split_whitespace()
                        .find_map(|w| w.strip_prefix("at=+0x"))
                        .and_then(|h| i64::from_str_radix(h, 16).ok())
                        .unwrap_or(-1);
                    k.isites.push(ISite {
                        node,
                        intrin,
                        want,
                        ours,
                        line,
                        at,
                    });
                }
            }
            "sels" => {
                let n = parse_i32(it.next()).max(0) as usize;
                for _ in 0..n {
                    let ln = next_line(&mut lines)?;
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let mask = parse_i32(t.next()).max(0) as usize;
                    let val = parse_i32(t.next()).max(0) as usize;
                    let fal = parse_i32(t.next()).max(0) as usize;
                    let tree = parse_i32(t.next());
                    let wand = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'?');
                    let wor = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'?');
                    let oand = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'?');
                    let oor = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'?');
                    let rest = rest_after_bar(&ln);
                    let line = parse_i32(rest.split_whitespace().next());
                    let inl = rest
                        .split_whitespace()
                        .find_map(|w| w.strip_prefix("decl="))
                        .unwrap_or("")
                        .to_string();
                    k.sels.push(Sel {
                        mask,
                        val,
                        fal,
                        tree,
                        wand,
                        wor,
                        oand,
                        oor,
                        line,
                        inl,
                    });
                }
            }
            "end" => break,
            _ => {}
        }
    }
    check_pk(&k).map_err(|e| format!("predict: {}: {} (rerun conv)", label, e))?;
    Ok(k)
}

/// Every index a .pk line holds points inside its list, so the model can't panic on a hand-edited file.
fn check_pk(k: &Pk) -> Result<(), String> {
    let bad = |what: &str, i: usize, v: usize, n: usize| Err(format!("{} {}: index {} out of range (0..{})", what, i, v, n));
    for (i, o) in k.ops.iter().enumerate() {
        if o.c >= 5 || (o.t == b'a' && o.c < 0) {
            return Err(format!("op {}: class {} out of range (0..5)", i, o.c));
        }
    }
    let (nl, nn, ns) = (k.leaves.len(), k.inodes.len(), k.sym_op.len());
    for (i, l) in k.leaves.iter().enumerate() {
        if let Some(t) = l.t.iter().find(|t| t.sym >= ns) {
            return bad("leaf", i, t.sym, ns);
        }
    }
    for (i, s) in k.sorts.iter().enumerate() {
        if let Some(&x) = s.leaf.iter().find(|&&x| x >= nl) {
            return bad("sort", i, x, nl);
        }
    }
    for (i, x) in k.inodes.iter().enumerate() {
        let (v, n) = if x.t == b'L' { (x.leaf, nl) } else { (x.c0.max(x.c1), nn) };
        if v >= n {
            return bad("inode", i, v, n);
        }
    }
    for (i, x) in k.isites.iter().enumerate() {
        if x.node >= nn {
            return bad("isite", i, x.node, nn);
        }
    }
    for (i, x) in k.sels.iter().enumerate() {
        let v = x.mask.max(x.val).max(x.fal);
        if v >= nl {
            return bad("sel", i, v, nl);
        }
    }
    Ok(())
}

trait VecStringExt {
    fn assign_resize_empty(&mut self, n: usize);
}

impl VecStringExt for Vec<String> {
    fn assign_resize_empty(&mut self, n: usize) {
        self.clear();
        self.resize(n, String::new());
    }
}

#[derive(Clone, Copy)]
struct Block {
    lo: i32,
    hi: i32,
}

#[derive(Clone)]
struct State {
    nxt: i32,
    cur: [Block; 5],
    fr: [Vec<i32>; 5],
}

fn init_state(k: &Pk) -> State {
    let mut nxt = 0i32;
    let mut cur = [Block { lo: 0, hi: 0 }; 5];
    for c in 0..4 {
        cur[c] = Block {
            lo: nxt + k.init_used[c],
            hi: nxt + 32,
        };
        nxt += 32;
    }
    State {
        nxt,
        cur,
        fr: [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()],
    }
}

#[inline]
fn alloc_key(k: &Pk, st: &mut State, c: usize) -> i32 {
    if ((k.nofree >> c) & 1) == 0 {
        if let Some(x) = st.fr[c].pop() {
            return x;
        }
    }
    let b = &mut st.cur[c];
    if b.lo == b.hi {
        *b = Block {
            lo: st.nxt,
            hi: st.nxt + 32,
        };
        st.nxt += 32;
    }
    let res = b.lo;
    b.lo += 1;
    res
}

#[derive(Clone, Copy)]
struct Edit {
    // built by `ripple` from a real traced variant: 0 add (v > 0: a tag, so a kind-4 free can give the key back),
    // 3 drop op v, 4 free tag v's key
    kind: u8,
    at: i32,
    c: i32,
    n: i32,
    v: i32,
}

struct Scratch {
    owner: Vec<i32>,
    stamp: Vec<i32>,
    gen: i32,
    w: Vec<u32>,
    cnt: Vec<i32>,
    ws: Vec<u32>,
    ord: Vec<usize>,
    lastuse: Vec<i32>,
    pa: Vec<u8>,
    po: Vec<u8>,
    /// `ripple`: keep each site's order (SSE site: operand 1 first; sort: its order)
    keep: bool,
    iord: Vec<bool>,
    sord: Vec<Vec<usize>>,
}

impl Scratch {
    fn new() -> Self {
        Self {
            owner: Vec::new(),
            stamp: Vec::new(),
            gen: 0,
            w: Vec::new(),
            cnt: Vec::new(),
            ws: Vec::new(),
            ord: Vec::new(),
            lastuse: Vec::new(),
            pa: Vec::new(),
            po: Vec::new(),
            keep: false,
            iord: Vec::new(),
            sord: Vec::new(),
        }
    }
}

struct Model<'a> {
    k: &'a Pk,
    snaps: Vec<(i32, State)>,
    base_key: Vec<i32>,
    symat: Vec<i32>,
}

impl<'a> Model<'a> {
    fn new(k: &'a Pk) -> Self {
        let mut st = init_state(k);
        let mut base_key = vec![-1i32; k.ops.len()];
        let mut snaps = Vec::new();
        for (i, o) in k.ops.iter().enumerate() {
            if i % 2048 == 0 {
                snaps.push((i as i32, st.clone()));
            }
            if o.t == b'a' {
                base_key[i] = alloc_key(k, &mut st, o.c as usize);
            } else if o.c >= 0 {
                st.fr[o.c as usize].push(o.tkey);
            }
        }
        let mut symat = vec![-1i32; k.ops.len()];
        for (s, &op_idx) in k.sym_op.iter().enumerate() {
            if op_idx >= 0 && (op_idx as usize) < symat.len() {
                symat[op_idx as usize] = s as i32;
            }
        }
        Self {
            k,
            snaps,
            base_key,
            symat,
        }
    }

    fn check_replay(&self) -> i32 {
        let mut bad = 0;
        for (i, o) in self.k.ops.iter().enumerate() {
            if o.t == b'a' && o.tkey >= 0 && self.base_key[i] != o.tkey {
                bad += 1;
            }
        }
        bad
    }

    fn keys(&self, ed: &[Edit], sc: &mut Scratch, out: &mut Vec<i32>) {
        let k = self.k;
        let mut first = k.ops.len() as i32;
        // (at, kind, class, v): kind 0 alloc (v tag), 4 free tag v's key
        let mut ins: Vec<(i32, u8, i32, i32)> = Vec::new();
        let mut drop: Vec<i32> = Vec::new();
        for e in ed {
            if e.kind == 0 || e.kind == 4 {
                for _ in 0..e.n {
                    ins.push((e.at, e.kind, e.c, e.v));
                }
                if e.at < first {
                    first = e.at;
                }
            } else {
                drop.push(e.v);
                first = first.min(e.v);
            }
        }
        ins.sort_by_key(|p| p.0);
        drop.sort_unstable();

        let mut si = 0usize;
        for (idx, snap) in self.snaps.iter().enumerate() {
            if snap.0 <= first {
                si = idx;
            }
        }
        let mut st = self.snaps[si].1.clone();
        let need = (k.maxkey.max(0) as usize) + 1;
        if sc.owner.len() < need {
            sc.owner.resize(need, 0);
            sc.stamp.resize(need, 0);
        }
        sc.gen += 1;
        let gen = sc.gen;
        out.clear();
        out.resize(k.sym_op.len(), -1);

        let mut ii = 0usize;
        let mut di = 0usize;
        let do_op = |i: i32, st: &mut State, sc: &mut Scratch, out: &mut Vec<i32>| {
            let iu = i as usize;
            let o = &k.ops[iu];
            if o.t == b'a' {
                let key = alloc_key(k, st, o.c as usize);
                if o.tkey >= 0 {
                    let tk = o.tkey as usize;
                    sc.owner[tk] = key;
                    sc.stamp[tk] = gen;
                }
                let sym_idx = self.symat[iu];
                if sym_idx >= 0 {
                    out[sym_idx as usize] = key;
                }
            } else {
                let mut key = o.tkey;
                if o.tkey >= 0 {
                    let tk = o.tkey as usize;
                    if sc.stamp[tk] == gen {
                        key = sc.owner[tk];
                        sc.stamp[tk] = 0;
                    }
                }
                if o.c >= 0 {
                    st.fr[o.c as usize].push(key);
                }
            }
        };

        let start = self.snaps[si].0;
        let stop = k.lastdep;
        let mut tagkey: BTreeMap<i32, i32> = BTreeMap::new();
        for i in start..=stop {
            while ii < ins.len() && ins[ii].0 == i {
                let (_, kind, c, v) = ins[ii];
                match kind {
                    0 => {
                        let key = alloc_key(k, &mut st, c as usize);
                        if v > 0 {
                            tagkey.insert(v, key);
                        }
                    }
                    _ => {
                        if let Some(key) = tagkey.remove(&v) {
                            st.fr[c as usize].push(key);
                        }
                    }
                }
                ii += 1;
            }
            while di < drop.len() && drop[di] < i {
                di += 1;
            }
            if di < drop.len() && drop[di] == i {
                continue;
            }
            do_op(i, &mut st, sc, out);
        }
        for s in 0..out.len() {
            if out[s] < 0 && k.sym_op[s] < start {
                out[s] = k.sym_tkey[s];
            }
        }
    }
}

#[inline]
fn h16(key: u32) -> u32 {
    let e = (key >> 16) ^ (key & 0xffff);
    (((e << 5) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff
}

#[inline]
fn gval(g: u8, key: i32) -> u32 {
    if g == b'n' {
        h16(key as u32)
    } else {
        ((key as u32) << 6) & 0xffff
    }
}

#[inline]
fn leafw(f: &Leaf, key: &[i32]) -> u32 {
    let mut lo = f.c0;
    for t in &f.t {
        lo = lo.wrapping_add((t.mult as u32).wrapping_mul(gval(t.g, key[t.sym])));
    }
    f.hi | (lo & 0xffff)
}

#[derive(Clone, Default)]
struct Score {
    sel_wrong: i32,
    sel_and: i32,
    sel_or: i32,
    sel_known: i32,
    self_wrong: i32,
    sort_flips: i32,
    sort_wrong: i32,
    sort_known: i32,
    isite_wrong: i32,
    isite_known: i32,
    isite_self: i32,
    copies: i32,
    pattern: String,
    ok: bool,
}

const LIVE: [i32; 4] = [1, 2, 1, 1];
const LAST: [i32; 4] = [0, 1, 1, 1];

#[inline]
fn pidx(a: u8, o: u8) -> usize {
    (if a == b'V' { 0 } else { 2 }) + (if o == b'A' { 0 } else { 1 })
}

fn copies_of(k: &Pk, pa: &[u8], po: &[u8], lastuse: &mut Vec<i32>) -> i32 {
    let mut c = 0;
    let lu_len = k.leaves.len().max(k.sym_op.len());
    lastuse.clear();
    lastuse.resize(lu_len, -1);
    for (i, x) in k.sels.iter().enumerate() {
        if x.tree == 0 {
            if let Some(term) = k.leaves[x.val].t.first() {
                lastuse[term.sym] = i as i32;
            }
        }
    }
    for (i, x) in k.sels.iter().enumerate() {
        if x.tree == 0 {
            let v = k.leaves[x.val].t.first().map(|t| t.sym as i32).unwrap_or(-1);
            let tbl = if v >= 0 && lastuse[v as usize] == i as i32 {
                &LAST
            } else {
                &LIVE
            };
            c += tbl[pidx(pa[i], po[i])];
        } else {
            // For tree-valued selects, `val` is a single-use temporary (dead after `and`),
            // so VA costs 0 copies while VN/MA/MN (clobbering mask) cost 1 copy.
            c += LAST[pidx(pa[i], po[i])];
        }
    }
    c
}

fn score_keys(k: &Pk, key: &[i32], sc: &mut Scratch) -> Score {
    let mut s = Score {
        ok: true,
        pattern: String::with_capacity(k.sels.len() * 2),
        ..Default::default()
    };
    sc.pa.resize(k.sels.len(), 0);
    sc.po.resize(k.sels.len(), 0);
    for (i, x) in k.sels.iter().enumerate() {
        let mut a = b'V';
        let mut o = b'A';
        if x.tree == 0 {
            let hc = leafw(&k.leaves[x.mask], key) & 0xffff;
            let hv = leafw(&k.leaves[x.val], key) & 0xffff;
            let hs = leafw(&k.leaves[x.fal], key) & 0xffff;
            a = if hv > hc { b'V' } else { b'M' };
            let (f, sm) = if hv > hc { (hv, hc) } else { (hc, hv) };
            let xw = (f + 2 * sm + 0x74) & 0xffff;
            let yw = (hc + 2 * hs + 0x74) & 0xffff;
            o = if xw > yw { b'A' } else { b'N' };
        }
        sc.pa[i] = a;
        sc.po[i] = o;
        s.pattern.push(a as char);
        s.pattern.push(o as char);
        if x.wand != b'?' || x.wor != b'?' {
            s.sel_known += 1;
            let wa = x.wand != b'?' && a != x.wand;
            let wo = x.wor != b'?' && o != x.wor;
            s.sel_and += i32::from(wa);
            s.sel_or += i32::from(wo);
            s.sel_wrong += i32::from(wa || wo);
        }
        if x.oand != b'?' && (a != x.oand || o != x.oor) {
            s.self_wrong += 1;
        }
    }
    s.copies = copies_of(k, &sc.pa, &sc.po, &mut sc.lastuse);

    sc.w.clear();
    sc.w.resize(k.inodes.len(), 0);
    sc.cnt.clear();
    sc.cnt.resize(k.inodes.len(), 1);
    // sc.cnt holds SU << 16 | count, so `cnt << 16 | w` is the pass-2 sort weight: SU, then count, then hash16.
    // An intrinsic's SU is max(su0, su1 + 1) + 5 over its operands in issue order (research r1 #1)
    for (i, x) in k.inodes.iter().enumerate() {
        if x.t == b'L' {
            sc.w[i] = leafw(&k.leaves[x.leaf], key) & 0xffff;
            sc.cnt[i] = (x.su << 16) | x.cnt;
            continue;
        }
        let (mut a, mut b) = (x.c0, x.c1);
        let wa = ((sc.cnt[a] as u64) << 16) | (sc.w[a] as u64);
        let wb = ((sc.cnt[b] as u64) << 16) | (sc.w[b] as u64);
        if x.sorted != 0 && wb > wa {
            std::mem::swap(&mut a, &mut b);
        }
        sc.w[i] = (sc.w[a] + 2 * sc.w[b] + 0x74) & 0xffff;
        let su = (sc.cnt[a] >> 16).max((sc.cnt[b] >> 16) + 1) + 5;
        sc.cnt[i] = (su << 16) | (1 + (sc.cnt[a] & 0xffff) + (sc.cnt[b] & 0xffff));
    }
    sc.iord.clear();
    sc.sord.clear();
    for t in &k.isites {
        let x = &k.inodes[t.node];
        let wa = ((sc.cnt[x.c0] as u64) << 16) | (sc.w[x.c0] as u64);
        let wb = ((sc.cnt[x.c1] as u64) << 16) | (sc.w[x.c1] as u64);
        let o = if wb > wa { [1, 0] } else { [0, 1] };
        if sc.keep {
            sc.iord.push(wb > wa);
        }
        if !t.want.is_empty() {
            s.isite_known += 1;
            if o.as_slice() != t.want.as_slice() {
                s.isite_wrong += 1;
            }
        }
        if !t.ours.is_empty() && o.as_slice() != t.ours.as_slice() {
            s.isite_self += 1;
        }
    }

    for t in &k.sorts {
        sc.ws.clear();
        sc.ord.clear();
        for (j, &li) in t.leaf.iter().enumerate() {
            sc.ws.push(leafw(&k.leaves[li], key));
            sc.ord.push(j);
        }
        let ws = &sc.ws;
        sc.ord.sort_by(|&a, &b| ws[b].cmp(&ws[a]));
        let mut flip = false;
        for (j, &oj) in sc.ord.iter().enumerate() {
            if oj != j {
                flip = true;
            }
        }
        s.sort_flips += i32::from(flip);
        if sc.keep {
            sc.sord.push(sc.ord.clone());
        }
        if !t.want.is_empty() {
            s.sort_known += 1;
            let same = sc.ord.len() == t.want.len()
                && sc
                    .ord
                    .iter()
                    .zip(t.want.iter())
                    .all(|(&a, &b)| a as i32 == b);
            if !same {
                s.sort_wrong += 1;
            }
        }
    }
    s
}

fn game_copies(k: &Pk) -> i32 {
    let mut a = Vec::with_capacity(k.sels.len());
    let mut o = Vec::with_capacity(k.sels.len());
    for x in &k.sels {
        a.push(if x.wand == b'?' { b'V' } else { x.wand });
        o.push(if x.wor == b'?' { b'A' } else { x.wor });
    }
    let mut lu = Vec::new();
    copies_of(k, &a, &o, &mut lu)
}

fn jesc(s: &str, out: &mut String) {
    for b in s.bytes() {
        if b == b'"' || b == b'\\' {
            out.push('\\');
        }
        if b >= 0x20 {
            out.push(b as char);
        }
    }
}

/// `predict check`'s JSON line (field set kept from the old edit-scoring output, so readers still parse it)
fn format_json(k: &Pk, s: &Score, gc: i32) -> String {
    use std::fmt::Write as _;
    let mut o = String::with_capacity(512);
    o.push_str("{\"func\":\"");
    jesc(&k.func, &mut o);
    let _ = write!(o, "\",\"edits\":[],\"ok\":{}", if s.ok { "true" } else { "false" });
    if s.ok {
        let _ = write!(
            o,
            ",\"sel_wrong\":{},\"sel_and_wrong\":{},\"sel_or_wrong\":{},\"sel_known\":{},\"sort_wrong\":{},\"sort_known\":{},\"sse_wrong\":{},\"sse_known\":{},\"sort_flips\":{},\"copies\":{},\"copies_game\":{},\"base_sel_wrong\":{},\"frame\":\"as base (key-only edits)\",\"q14\":\"none\",\"size\":0,\"moved\":0,\"pattern\":\"{}\"",
            s.sel_wrong,
            s.sel_and,
            s.sel_or,
            s.sel_known,
            s.sort_wrong,
            s.sort_known,
            s.isite_wrong,
            s.isite_known,
            s.sort_flips,
            s.copies,
            gc,
            s.sel_wrong,
            s.pattern
        );
    }
    o.push_str(",\"removes\":[]}");
    o
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct DoctorPredictSummary {
    pub func: String,
    pub total_sels: usize,
    pub self_wrong: i32,
    pub sel_wrong: i32,
    pub sel_known: i32,
    pub sel_and: i32,
    pub sel_or: i32,
    pub copies: i32,
    pub copies_game: i32,
    pub sort_known: i32,
    pub sort_wrong: i32,
    pub isite_self: i32,
    pub sse_known: i32,
    pub sse_wrong: i32,
}

/// The `check:` summary line, plus a warning when few selects lined up with the game listing (the wrong counts
/// then cover only those few: a moved listing, such as a frame-size change, hides the rest).
fn print_check_line(k: &Pk, base: &Score, gc: i32) {
    eprintln!(
        "check: model vs our listing {} of {} selects differ (must be 0); vs game {} of {} wrong (AND {}, OR {}); copies {} (game {}{}); sorts with a wanted order {}, wrong {}; SSE sites {}: model vs our codegen {} differ, wanted {}, wrong {}",
        base.self_wrong,
        k.sels.len(),
        base.sel_wrong,
        base.sel_known,
        base.sel_and,
        base.sel_or,
        base.copies,
        gc,
        {
            let guess = k.sels.iter().filter(|x| x.wand == b'?' || x.wor == b'?').count();
            if guess > 0 { format!(", a guess: {} of {} game selects unread, taken as value first", guess, k.sels.len()) } else { String::new() }
        },
        base.sort_known,
        base.sort_wrong,
        k.isites.len(),
        base.isite_self,
        base.isite_known,
        base.isite_wrong
    );
    let total = k.sels.len();
    if total >= 20 && (base.sel_known.max(0) as usize) * 2 < total {
        eprintln!(
            "warning: only {} of {} selects lined up with the game listing, so the wrong count covers those only (did the frame size or block order change?)",
            base.sel_known, total
        );
    }
}


pub fn doctor_predict_pk_text(pk_text: &str) -> Result<DoctorPredictSummary, String> {
    let k = load_pk_reader(io::Cursor::new(pk_text.as_bytes()), "<memory>")?;
    let m = Model::new(&k);
    let bad = m.check_replay();
    if bad != 0 {
        return Err(format!("predict: {} keys not reproduced", bad));
    }
    let mut sc = Scratch::new();
    let base = score_keys(&k, &k.sym_tkey, &mut sc);
    let gc = game_copies(&k);
    print_check_line(&k, &base, gc);
    report_wrong_sites(&k, &sc, false);
    Ok(DoctorPredictSummary {
        func: k.func,
        total_sels: k.sels.len(),
        self_wrong: base.self_wrong,
        sel_wrong: base.sel_wrong,
        sel_known: base.sel_known,
        sel_and: base.sel_and,
        sel_or: base.sel_or,
        copies: base.copies,
        copies_game: gc,
        sort_known: base.sort_known,
        sort_wrong: base.sort_wrong,
        isite_self: base.isite_self,
        sse_known: base.isite_known,
        sse_wrong: base.isite_wrong,
    })
}

fn leaf_label(k: &Pk, leaf: usize) -> String {
    let Some(lf) = k.leaves.get(leaf) else {
        return "?".to_string();
    };
    if lf.t.is_empty() {
        return format!("0x{:x}", lf.c0);
    }
    lf.t.iter()
        .map(|t| {
            k.sym_label
                .get(t.sym)
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("?")
        })
        .collect::<Vec<_>>()
        .join("+")
}

fn fmt_line(k: &Pk, rel_line: i32) -> String {
    if k.funcline > 0 && rel_line > 0 {
        let abs = k.funcline + rel_line;
        if !k.src.is_empty() {
            format!("{}:{} (+L{})", k.src, abs, rel_line)
        } else {
            format!("L{} (+L{})", abs, rel_line)
        }
    } else {
        format!("+L{}", rel_line)
    }
}

fn strip_at_id(label: &str) -> String {
    label
        .split('+')
        .map(|part| match part.rsplit_once('@') {
            Some((stem, digits)) if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) => stem,
            _ => part,
        })
        .collect::<Vec<_>>()
        .join("+")
}

#[derive(Default)]
struct BlameGroup {
    copies: i32,
    sites: usize,
    ours: BTreeSet<String>,
    game: BTreeSet<String>,
}

fn report_wrong_sites(k: &Pk, sc: &Scratch, show_per_site: bool) {
    let lu_len = k.leaves.len().max(k.sym_op.len());
    let mut lastuse = vec![-1i32; lu_len];
    for (i, x) in k.sels.iter().enumerate() {
        if x.tree == 0 {
            if let Some(term) = k.leaves[x.val].t.first() {
                lastuse[term.sym] = i as i32;
            }
        }
    }
    let mut blame: BTreeMap<(String, i32, String, String), BlameGroup> = BTreeMap::new();
    let mut wrong_sels = 0usize;
    let mut and_flips = 0usize;
    let mut or_flips = 0usize;
    let mut live_copies = 0i32;
    let mut tree_copies = 0i32;

    for (i, x) in k.sels.iter().enumerate() {
        let wa = x.wand != b'?' && sc.pa[i] != x.wand;
        let wo = x.wor != b'?' && sc.po[i] != x.wor;
        let ga = if x.wand == b'?' { b'V' } else { x.wand };
        let go = if x.wor == b'?' { b'A' } else { x.wor };
        let tbl = if x.tree == 0 {
            let v = k.leaves[x.val].t.first().map(|t| t.sym as i32).unwrap_or(-1);
            if v >= 0 && lastuse[v as usize] == i as i32 {
                &LAST
            } else {
                &LIVE
            }
        } else {
            &LAST
        };
        let copy_delta = tbl[pidx(sc.pa[i], sc.po[i])] - tbl[pidx(ga, go)];
        if wa || wo || copy_delta > 0 {
            let lstr = if x.inl.is_empty() {
                fmt_line(k, x.line)
            } else {
                format!("{} (helper local {})", fmt_line(k, x.line), x.inl)
            };
            let mlabel = leaf_label(k, x.mask);
            let flabel = leaf_label(k, x.fal);
            let mstem = strip_at_id(&mlabel);
            let fstem = strip_at_id(&flabel);
            let ours_pat = format!("{}{}", sc.pa[i] as char, sc.po[i] as char);
            let game_pat = format!("{}{}", x.wand as char, x.wor as char);
            if show_per_site {
                eprintln!(
                    "  sel#{} {} tree={}: mask={} val={} fal={} | ours={} game={} copy_delta={:+}",
                    i,
                    lstr,
                    x.tree,
                    mlabel,
                    if x.tree != 0 { "<tree>".to_string() } else { leaf_label(k, x.val) },
                    flabel,
                    ours_pat,
                    game_pat,
                    copy_delta
                );
            }
            if wa || wo {
                wrong_sels += 1;
            }
            if wa {
                and_flips += 1;
            }
            if wo {
                or_flips += 1;
            }
            if copy_delta > 0 {
                if x.tree == 0 {
                    live_copies += copy_delta;
                } else {
                    tree_copies += copy_delta;
                }
            }
            let entry = blame.entry((lstr, x.tree, mstem, fstem)).or_default();
            entry.copies += copy_delta;
            entry.sites += 1;
            entry.ours.insert(ours_pat);
            entry.game.insert(game_pat);
        }
    }
    if !blame.is_empty() {
        let mut rows: Vec<_> = blame.into_iter().collect();
        rows.sort_by(|a, b| {
            b.1.copies
                .cmp(&a.1.copies)
                .then_with(|| b.1.sites.cmp(&a.1.sites))
                .then_with(|| a.0.cmp(&b.0))
        });
        eprintln!("copy_blame (grouped by line):");
        for ((lstr, tree, mlabel, flabel), grp) in rows {
            if grp.copies <= 0 && grp.sites == 0 {
                continue;
            }
            let ours_s = grp.ours.into_iter().collect::<Vec<_>>().join("/");
            let game_s = grp.game.into_iter().collect::<Vec<_>>().join("/");
            eprintln!(
                "  +{:<2} copies at {} [{} site(s), tree={}, ours={} vs game={}, mask={}, fal={}]",
                grp.copies, lstr, grp.sites, tree, ours_s, game_s, mlabel, flabel
            );
        }
    }
    let total_extra = live_copies + tree_copies;
    if wrong_sels > 0 || total_extra > 0 {
        eprintln!(
            "sel_diagnosis: {} wrong select(s) (AND {}: value/mask order differs; OR {}: and/andn order differs), +{} extra select copies (+{} from tree=0 live values, +{} from tree=1 operands)",
            wrong_sels, and_flips, or_flips, total_extra, live_copies, tree_copies
        );
    }
    let mut listed = 0usize; // sort / sse lines printed
    for (i, t) in k.sorts.iter().enumerate() {
        if t.want.is_empty() {
            continue;
        }
        let ws: Vec<u32> = t
            .leaf
            .iter()
            .map(|&li| leafw(&k.leaves[li], &k.sym_tkey))
            .collect();
        let mut ord: Vec<usize> = (0..t.leaf.len()).collect();
        ord.sort_by(|&a, &b| ws[b].cmp(&ws[a]));
        let same = ord.len() == t.want.len()
            && ord.iter().zip(t.want.iter()).all(|(&a, &b)| a as i32 == b);
        if !same {
            eprintln!(
                "  sort#{} {} {}: ours={:?} want={:?}",
                i, fmt_line(k, t.line), t.op, ord, t.want
            );
            listed += 1;
        }
    }
    for (i, t) in k.isites.iter().enumerate() {
        if t.want.is_empty() {
            continue;
        }
        let x = &k.inodes[t.node];
        let wa = ((sc.cnt[x.c0] as u64) << 16) | (sc.w[x.c0] as u64);
        let wb = ((sc.cnt[x.c1] as u64) << 16) | (sc.w[x.c1] as u64);
        let o = if wb > wa { [1, 0] } else { [0, 1] };
        if o.as_slice() != t.want.as_slice() {
            eprintln!(
                "  sse#{} {} intrin={}: ours={:?} want={:?}",
                i, fmt_line(k, t.line), t.intrin, o, t.want
            );
            listed += 1;
        }
    }
    if listed > 0 {
        eprintln!("{}", SORT_NOTE);
    }
}

fn print_wrong_sites(k: &Pk, sc: &Scratch) {
    report_wrong_sites(k, sc, true);
}

pub fn run_cmd(argv: &[String]) -> i32 {
    if argv.len() < 2 {
        eprintln!(
            "usage: f4pred predict check BASE.pk [--verbose]"
        );
        return 2;
    }
    let cmd = argv[0].as_str();
    let pk_path = argv[1].as_str();
    let t0 = Instant::now();
    let k = match load_pk(pk_path) {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let m = Model::new(&k);
    let bad = m.check_replay();
    eprintln!(
        "predict: {}: {} ops, {} followed symbols, {} anchors, {} swaps, {} sorts, {} selects; replay {} ({:.2}s)",
        k.func,
        k.ops.len(),
        k.sym_op.len(),
        k.anchors,
        k.swaps,
        k.sorts.len(),
        k.sels.len(),
        if bad != 0 { "WRONG" } else { "exact" },
        t0.elapsed().as_secs_f64()
    );
    if bad != 0 {
        eprintln!("predict: {} keys not reproduced: stop", bad);
        return 1;
    }
    let mut sc = Scratch::new();
    let base = score_keys(&k, &k.sym_tkey, &mut sc);
    let gc = game_copies(&k);

    if cmd == "check" {
        let verbose = argv[2..].iter().any(|a| a == "--verbose" || a == "-v");
        println!("{}", format_json(&k, &base, gc));
        print_check_line(&k, &base, gc);
        if verbose {
            print_wrong_sites(&k, &sc);
        }
        return if base.self_wrong != 0 || base.isite_self != 0 {
            1
        } else {
            0
        };
    }

    eprintln!("predict: unknown command {}", cmd);
    2
}

// ------------------------------------------------------------ ripple

/// Line up two key-event streams (BASE, VARIANT .pk ops, as `ConvOutput::op_sigs`): for each variant op the base op
/// it is, or None (new in the variant). Equal runs match; at a difference the nearest resync (K equal ops in a row,
/// skips up to W on each side) is taken.
// ponytail: greedy resync, not a minimal diff; a block moved far shows as removed + added (fine for local edits)
fn align_ops(a: &[String], b: &[String]) -> Vec<Option<usize>> {
    use std::hash::{Hash, Hasher};
    const K: usize = 8;
    const W: usize = 512;
    let h = |v: &[String]| -> Vec<u64> {
        v.iter()
            .map(|x| {
                let mut s = std::collections::hash_map::DefaultHasher::new();
                x.hash(&mut s);
                s.finish()
            })
            .collect()
    };
    let (a, b) = (h(a), h(b));
    let run = |x: usize, y: usize| {
        (0..K).all(|t| match (a.get(x + t), b.get(y + t)) {
            (Some(p), Some(q)) => p == q,
            (None, None) => true,
            _ => false,
        })
    };
    let mut out = vec![None; b.len()];
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            out[j] = Some(i);
            i += 1;
            j += 1;
            continue;
        }
        let mut step = (1, 1);
        'd: for d in 1..=2 * W {
            for di in d.saturating_sub(W)..=d.min(W) {
                if run(i + di, j + d - di) {
                    step = (di, d - di);
                    break 'd;
                }
            }
        }
        i += step.0;
        j += step.1;
    }
    out
}

/// The edit that turns BASE's key stream into VARIANT's: removed base ops (kind 3), added allocs (kind 0, tagged)
/// and the frees that give an added alloc's key back (kind 4), each at the base op it comes before.
fn stream_edits(k: &Pk, kv: &Pk, map: &[Option<usize>]) -> Vec<Edit> {
    let mut ed = Vec::new();
    let mut pos = 0usize; // next base op
    let mut live: BTreeMap<i32, i32> = BTreeMap::new(); // variant key of an added alloc -> its tag
    let mut seen = vec![false; k.ops.len()];
    for m in map.iter().flatten() {
        seen[*m] = true;
    }
    for (j, m) in map.iter().enumerate() {
        match m {
            Some(i) => pos = i + 1,
            None => {
                let o = &kv.ops[j];
                let tag = j as i32 + 1;
                if o.t == b'a' {
                    ed.push(Edit { kind: 0, at: pos as i32, c: o.c, n: 1, v: tag });
                    live.insert(o.tkey, tag);
                } else if let Some(t) = live.remove(&o.tkey) {
                    ed.push(Edit { kind: 4, at: pos as i32, c: o.c, n: 1, v: t });
                }
            }
        }
    }
    for (i, s) in seen.iter().enumerate() {
        if !s {
            ed.push(Edit { kind: 3, at: i as i32, c: 0, n: 1, v: i as i32 });
        }
    }
    ed
}

fn inode_label(k: &Pk, n: usize) -> String {
    let x = &k.inodes[n];
    if x.t == b'L' {
        strip_at_id(&leaf_label(k, x.leaf))
    } else {
        format!("({} & {})", inode_label(k, x.c0), inode_label(k, x.c1))
    }
}

/// Per site: SSE sites (operand 1 first?) and pass-2 sorts (their order) under these keys.
fn site_orders(k: &Pk, key: &[i32], sc: &mut Scratch) -> (Vec<bool>, Vec<Vec<usize>>) {
    sc.keep = true;
    score_keys(k, key, sc);
    sc.keep = false;
    (std::mem::take(&mut sc.iord), std::mem::take(&mut sc.sord))
}

/// SSE sites whose order differs between two key sets: (site, base operand-1-first, new).
fn ripple_flips(k: &Pk, kb: &[i32], kn: &[i32]) -> (Vec<(usize, bool, bool)>, Vec<usize>) {
    let mut sc = Scratch::new();
    let (ib, sb) = site_orders(k, kb, &mut sc);
    let (inw, sn) = site_orders(k, kn, &mut sc);
    let fl = (0..ib.len()).filter(|&i| ib[i] != inw[i]).map(|i| (i, ib[i], inw[i])).collect();
    let sf = (0..sb.len()).filter(|&i| sb[i] != sn[i]).collect();
    (fl, sf)
}

pub fn run_ripple_cmd(argv: &[String]) -> i32 {
    let usage = || {
        eprintln!("usage: f4pred ripple BASE.cpp VARIANT.cpp --func F --full BASE.full [--vs-full VARIANT.full] [--include DIR] [--flags /O2,/GS-,/MD,/GR] [--c2 17.00] [--top 30]");
        eprintln!("  predicts which SSE operand sorts flip when a real source change (VARIANT, one traced compile, no scoring)");
        eprintln!("  shifts cl's symbol keys. --vs-full checks it against the variant's real listing, with the shape/ripple verdict.");
        2
    };
    let (mut srcs, mut func, mut full, mut vs_full, mut c2) = (Vec::new(), String::new(), String::new(), None, "17.00".to_string());
    let (mut flags, mut incs, mut top) = ("/O2,/GS-,/MD,/GR".to_string(), Vec::new(), 30usize);
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let val = argv.get(i + 1).cloned();
        let take = |dst: &mut String| -> bool {
            match &val {
                Some(v) => {
                    *dst = v.clone();
                    true
                }
                None => false,
            }
        };
        let ok = match a {
            "--func" => take(&mut func),
            "--full" => take(&mut full),
            "--flags" => take(&mut flags),
            "--c2" => take(&mut c2),
            "--vs-full" => val.clone().map(|v| vs_full = Some(v)).is_some(),
            "--include" | "-I" => val.clone().map(|v| incs.push(format!("/I{}", v))).is_some(),
            "--top" => val.as_deref().and_then(|v| v.parse().ok()).map(|v| top = v).is_some(),
            "-h" | "--help" => return usage(),
            _ => {
                srcs.push(a.to_string());
                i += 1;
                continue;
            }
        };
        if !ok {
            return usage();
        }
        i += 2;
    }
    if srcs.is_empty() || func.is_empty() || full.is_empty() || srcs.len() < 2 {
        return usage();
    }
    let conv_of = |src: &str, gf: Option<String>| {
        crate::conv::convert_to_pk(&crate::conv::ConvArgs {
            keys_or_src: src.to_string(),
            func: func.clone(),
            il_path: None,
            full_path: None,
            want_ref: None,
            ilk_path: None,
            want_ilk: None,
            game_full: gf,
            do_check: false,
            do_trim: false,
            flags: flags.clone(),
            trace_func: None,
            extra_inc: incs.clone(),
            c2_build: Some(c2.clone()),
            quiet: true,
            no_cache: false,
        })
    };
    let fail = |e: String| -> i32 {
        eprintln!("ripple: {}", e);
        1
    };
    let bo = match conv_of(&srcs[0], Some(full.clone())) {
        Ok(o) => o,
        Err(e) => return fail(e),
    };
    let k = match load_pk_reader(bo.pk_text.as_bytes(), &srcs[0]) {
        Ok(k) => k,
        Err(e) => return fail(e),
    };
    let m = Model::new(&k);
    if m.check_replay() != 0 {
        return fail("the base keys do not replay: no prediction".into());
    }
    let vo = match conv_of(&srcs[1], vs_full.clone()) {
        Ok(o) => o,
        Err(e) => return fail(e),
    };
    let kv = match load_pk_reader(vo.pk_text.as_bytes(), &srcs[1]) {
        Ok(k) => k,
        Err(e) => return fail(e),
    };
    let map = align_ops(&bo.op_sigs, &vo.op_sigs);
    let ed = stream_edits(&k, &kv, &map);
    let add = ed.iter().filter(|e| e.kind == 0).count();
    let rem = ed.iter().filter(|e| e.kind == 3 && k.ops[e.v as usize].t == b'a').count();
    let first = ed.iter().map(|e| if e.kind == 3 { e.v } else { e.at }).min();
    println!(
        "edit read from {}: {} key events added ({} symbols), {} removed ({} symbols); first change at event {} of {}",
        srcs[1],
        ed.iter().filter(|e| e.kind != 3).count(),
        add,
        ed.iter().filter(|e| e.kind == 3).count(),
        rem,
        first.unwrap_or(-1),
        k.ops.len()
    );
    let mut sc = Scratch::new();
    let mut kn = Vec::new();
    m.keys(&ed, &mut sc, &mut kn);
    let moved = (0..kn.len()).filter(|&s| kn[s] != k.sym_tkey[s]).count();
    println!("keys: {} of {} followed symbols get another key", moved, kn.len());
    let (fl, sf) = ripple_flips(&k, &k.sym_tkey, &kn);
    let (mut brk, mut fix) = (0, 0);
    for &(i, _, n) in &fl {
        let t = &k.isites[i];
        if t.want.len() == 2 {
            let w1 = t.want[0] == 1;
            if n == w1 {
                fix += 1;
            } else {
                brk += 1;
            }
        }
    }
    println!(
        "this edit flips {} SSE sort sites and {} other pass-2 sorts; of the SSE sites with a known game order it fixes {} and breaks {}",
        fl.len(),
        sf.len(),
        fix,
        brk
    );
    // ponytail: rows per flipped site measured once (o_1c v1/o1c_decl, see agent_w.log); a per-site row count needs the
    // scheduler
    const ROWS_PER_SITE: f64 = 3.0;
    println!("predicted rows: about {:+.0} (broken minus fixed sites, about {} rows each)", (brk - fix) as f64 * ROWS_PER_SITE, ROWS_PER_SITE);
    let mut shown: Vec<&(usize, bool, bool)> = fl.iter().collect();
    shown.sort_by_key(|x| k.isites[x.0].at);
    for &&(i, b, n) in shown.iter().take(top) {
        let t = &k.isites[i];
        let x = &k.inodes[t.node];
        let first = |one: bool| inode_label(&k, if one { x.c1 } else { x.c0 });
        let game = if t.want.len() == 2 {
            if n == (t.want[0] == 1) { " (game: fixed)" } else { " (game: broken)" }
        } else {
            ""
        };
        println!(
            "  {} {}: the copy moves from {} to {}{}",
            if t.at >= 0 { format!("+0x{:x}", t.at) } else { "+0x?".into() },
            fmt_line(&k, t.line),
            first(b),
            first(n),
            game
        );
    }
    if fl.len() > top {
        println!("  ... {} more (--top N)", fl.len() - top);
    }
    if kv.isites.len() == k.isites.len() {
        let real: Vec<usize> = (0..k.isites.len()).filter(|&i| k.isites[i].ours != kv.isites[i].ours).collect();
        let hit = fl.iter().filter(|x| real.contains(&x.0)).count();
        println!(
            "check vs the variant's real code: {} SSE sites really flipped; predicted {}: {} right, {} extra, {} missed",
            real.len(),
            fl.len(),
            hit,
            fl.len() - hit,
            real.len() - hit
        );
    } else {
        println!("check vs the variant's real code: skipped (its SSE site count differs: {} vs {})", kv.isites.len(), k.isites.len());
    }
    if let Some(vf) = &vs_full {
        ripple_rows_check(&k, &fl, &full, vf);
    }
    0
}

/// The game rows the variant really broke or fixed (pieces, as `route --vs`), against the predicted flips' offsets.
fn ripple_rows_check(k: &Pk, fl: &[(usize, bool, bool)], full: &str, vfull: &str) {
    use crate::c2route::game_rows_bad;
    let (Ok((ga, ma, ba, offs)), Ok((gb, mb, bb, _))) = (game_rows_bad(std::path::Path::new(full)), game_rows_bad(std::path::Path::new(vfull))) else {
        println!("rows check: cannot read the listings");
        return;
    };
    if ga != gb {
        println!("rows check: the two listings are not of one game function");
        return;
    }
    // ponytail: a flip counts for a changed range when its offset is within 0x40 bytes (the scheduler moves rows)
    const NEAR: i64 = 0x40;
    let at: Vec<i64> = fl.iter().map(|x| k.isites[x.0].at).filter(|&a| a >= 0).collect();
    for (name, want) in [("broken", (false, true)), ("fixed", (true, false))] {
        let mut rs: Vec<(i64, i64, usize)> = Vec::new();
        for i in 0..ga.len() {
            if (ba[i], bb[i]) == want {
                let o = offs.get(i).copied().unwrap_or(0) as i64;
                match rs.last_mut() {
                    Some(r) if o - r.1 <= 0x10 => {
                        r.1 = o;
                        r.2 += 1
                    }
                    _ => rs.push((o, o, 1)),
                }
            }
        }
        let rows: usize = rs.iter().map(|r| r.2).sum();
        let got: Vec<&(i64, i64, usize)> = rs.iter().filter(|r| at.iter().any(|&a| a >= r.0 - NEAR && a <= r.1 + NEAR)).collect();
        let got_rows: usize = got.iter().map(|r| r.2).sum();
        let miss: Vec<String> = rs.iter().filter(|r| !got.contains(r)).map(|r| format!("+0x{:x}", r.0)).collect();
        println!(
            "rows check, game rows {}: {} in {} places; a predicted flip is near {} places ({} rows); not predicted: {}",
            name,
            rows,
            rs.len(),
            got.len(),
            got_rows,
            if miss.is_empty() { "none".into() } else { miss.join(" ") }
        );
    }
    let near = at.iter().filter(|&&a| (0..ga.len()).any(|i| ba[i] != bb[i] && (offs.get(i).copied().unwrap_or(0) as i64 - a).abs() <= NEAR)).count();
    println!("rows check: {} of {} predicted flips (with an offset) sit near a really changed game row", near, at.len());
    let mv = crate::c2route::row_moves(&ba, &bb, crate::c2route::cut_from(&ga, &ma, &mb));
    crate::c2route::shape_lines(&ga, &ma, &mb, Some((&mv, &offs))).iter().for_each(|l| println!("{}", l));
}

#[cfg(test)]
mod tests {
    use super::*;

    // a tmp key freed and taken again: x gets 64 back, y 65 (classes start at 32 * class)
    const PK: &str = "pk 3\nfunc f\ninit 0 0 0 0\nnofree 0\nops 4\na 2 64 0\nf 2 64\na 2 64 0\na 2 65 0\nsyms 2\n0 2 64 tmp x\n1 3 65 tmp y\nanchors 1\n0 1 2 | x\nend\n";

    #[test]
    fn sort_note_says_do_not_swap() {
        assert!(SORT_NOTE.contains("do NOT swap"));
        assert!(!SORT_NOTE.contains("swap the operands"));
        assert!(sort_moves().starts_with("What moves a sort: (1) compute order"));
    }

    #[test]
    fn bad_pk_is_an_error_not_a_panic() {
        assert!(load_pk_reader(PK.as_bytes(), "t").is_ok());
        let cut = &PK[..PK.find("syms 2
0 2 64 tmp x
").unwrap() + 20];
        assert!(load_pk_reader(cut.as_bytes(), "t").err().unwrap().contains("cut off"));
        let huge = PK.replace("ops 4", "ops 2000000000");
        assert!(load_pk_reader(huge.as_bytes(), "t").is_err());
        let bad = PK.replace("
end", "
sorts 1
0 2 - 1 7 | 1 x
end");
        assert!(load_pk_reader(bad.as_bytes(), "t").err().unwrap().contains("out of range"));
        let bad = PK.replace("a 2 65 0", "a 9 65 0");
        assert!(load_pk_reader(bad.as_bytes(), "t").err().unwrap().contains("class 9"));
    }

    #[test]
    fn ripple_added_symbol_shifts_later_keys_unless_freed() {
        let k = load_pk_reader(PK.as_bytes(), "t").unwrap();
        let m = Model::new(&k);
        assert_eq!(m.check_replay(), 0);
        let mut sc = Scratch::new();
        let mut out = Vec::new();
        // one more tmp before x, never freed: x and y move up one key
        let ed = [Edit { kind: 0, at: 2, c: 2, n: 1, v: 1 }];
        m.keys(&ed, &mut sc, &mut out);
        assert_eq!(out, vec![65, 66]);
        // the same symbol freed at once (a reader temp): its key goes back to the pool, nothing moves
        let ed = [Edit { kind: 0, at: 2, c: 2, n: 1, v: 1 }, Edit { kind: 4, at: 2, c: 2, n: 1, v: 1 }];
        m.keys(&ed, &mut sc, &mut out);
        assert_eq!(out, vec![64, 65]);
        // the stream diff finds that edit again: variant = base with an alloc+free pair before x
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let a = s(&["a t", "f t", "a x", "a y"]);
        let b = s(&["a t", "f t", "a q", "f t", "a x", "a y"]);
        let map = align_ops(&a, &b);
        assert_eq!(map, vec![Some(0), Some(1), None, None, Some(2), Some(3)]);
        let kv = load_pk_reader(
            "pk 3\nfunc f\ninit 0 0 0 0\nnofree 0\nops 6\na 2 64 0\nf 2 64\na 2 64 0\nf 2 64\na 2 64 0\na 2 65 0\nend\n".as_bytes(),
            "v",
        )
        .unwrap();
        let ed = stream_edits(&k, &kv, &map);
        assert_eq!(ed.iter().map(|e| e.kind).collect::<Vec<_>>(), vec![0, 4]);
        m.keys(&ed, &mut sc, &mut out);
        assert_eq!(out, vec![64, 65]);
    }
}
