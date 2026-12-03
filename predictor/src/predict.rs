use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufWriter, Write};
use std::sync::Mutex;
use std::time::Instant;

const CLSN: [&str; 5] = ["frame", "glob", "tmp", "other", "hash"];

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
    prot: bool,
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
}

#[derive(Clone, Debug)]
struct Anchor {
    ops: Vec<i32>,
    label: String,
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
}

#[derive(Clone, Debug)]
struct Swap {
    v: i32,
    w: i32,
    label: String,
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
    anchors: Vec<Anchor>,
    swaps: Vec<Swap>,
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
        anchors: Vec::new(),
        swaps: Vec::new(),
        leaves: Vec::new(),
        sorts: Vec::new(),
        sels: Vec::new(),
        inodes: Vec::new(),
        isites: Vec::new(),
        op_name: Vec::new(),
        maxkey: 0,
        lastdep: 0,
    };

    let next_line = |lines: &mut io::Lines<R>| -> String {
        lines.next().and_then(|r| r.ok()).unwrap_or_default()
    };

    while let Some(Ok(l)) = lines.next() {
        let mut it = l.split_whitespace();
        let Some(w) = it.next() else { continue };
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
                k.ops.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let ch = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'a');
                    let c = parse_i32(t.next());
                    let tkey = parse_i32(t.next());
                    let prot = if ch == b'a' {
                        parse_i32(t.next()) != 0
                    } else {
                        false
                    };
                    if tkey > k.maxkey {
                        k.maxkey = tkey;
                    }
                    k.ops.push(Op {
                        t: ch,
                        c,
                        tkey,
                        prot,
                    });
                }
            }
            "syms" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.sym_op.resize(n, 0);
                k.sym_tkey.resize(n, 0);
                k.sym_cls.resize(n, 0);
                k.sym_label.resize(n, String::new());
                for i in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    k.sym_op[i] = parse_i32(t.next());
                    k.sym_tkey[i] = parse_i32(t.next());
                    let cl = t.next().unwrap_or("");
                    k.sym_cls[i] = cls_of(cl);
                    k.sym_label[i] = t.next().unwrap_or("").to_string();
                    if k.sym_op[i] > k.lastdep {
                        k.lastdep = k.sym_op[i];
                    }
                }
            }
            "anchors" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.anchors.resize(
                    n,
                    Anchor {
                        ops: Vec::new(),
                        label: String::new(),
                    },
                );
                for i in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let m = parse_i32(t.next()).max(0) as usize;
                    let mut ops = Vec::with_capacity(m);
                    for _ in 0..m {
                        ops.push(parse_i32(t.next()));
                    }
                    k.anchors[i] = Anchor {
                        ops,
                        label: rest_after_bar(&ln),
                    };
                }
            }
            "swaps" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.swaps.resize(
                    n,
                    Swap {
                        v: 0,
                        w: 0,
                        label: String::new(),
                    },
                );
                for i in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let v = parse_i32(t.next());
                    let wv = parse_i32(t.next());
                    k.swaps[i] = Swap {
                        v,
                        w: wv,
                        label: rest_after_bar(&ln),
                    };
                }
            }
            "leaves" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.leaves.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let hi = parse_i64(t.next()) as u32;
                    let c0 = parse_i64(t.next()) as u32;
                    let nt = parse_i32(t.next()).max(0) as usize;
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
                k.sorts.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let pass = parse_i32(t.next());
                    let want = parse_posv(t.next().unwrap_or("-"));
                    let m = parse_i32(t.next()).max(0) as usize;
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
                    let ln = next_line(&mut lines);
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
                k.inodes.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let ty = t.next().and_then(|s| s.bytes().next()).unwrap_or(b'L');
                    if ty == b'L' {
                        let leaf = parse_i32(t.next()).max(0) as usize;
                        k.inodes.push(INode {
                            t: ty,
                            leaf,
                            intrin: 0,
                            sorted: 0,
                            c0: 0,
                            c1: 0,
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
                        });
                    }
                }
            }
            "isites" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.isites.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
                    let mut t = ln.split_whitespace();
                    let _id = t.next();
                    let node = parse_i32(t.next()).max(0) as usize;
                    let intrin = parse_i32(t.next());
                    let want = parse_posv(t.next().unwrap_or("-"));
                    let ours = parse_posv(t.next().unwrap_or("-"));
                    let rest = rest_after_bar(&ln);
                    let line = parse_i32(rest.split_whitespace().next());
                    k.isites.push(ISite {
                        node,
                        intrin,
                        want,
                        ours,
                        line,
                    });
                }
            }
            "sels" => {
                let n = parse_i32(it.next()).max(0) as usize;
                k.sels.reserve(n);
                for _ in 0..n {
                    let ln = next_line(&mut lines);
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
                    });
                }
            }
            "end" => break,
            _ => {}
        }
    }
    Ok(k)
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
    kind: u8, // 0 add, 1 sub, 2 swap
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

    fn sub_drop(&self, at: i32, c: i32, n: i32, out: &mut Vec<i32>) -> bool {
        let mut freed = vec![0u8; (self.k.maxkey.max(0) as usize) + 1];
        let at_u = at.max(0) as usize;
        for i in 0..at_u.min(self.k.ops.len()) {
            let o = &self.k.ops[i];
            if o.t == b'f' && o.tkey >= 0 {
                freed[o.tkey as usize] = 1;
            }
        }
        let mut got = 0;
        let mut i = (at - 1).min(self.k.ops.len() as i32 - 1);
        while i >= 0 && got < n {
            let o = &self.k.ops[i as usize];
            if o.t == b'a' && o.c == c && o.tkey >= 0 && freed[o.tkey as usize] == 0 {
                if o.prot {
                    return false;
                }
                out.push(i);
                got += 1;
            }
            i -= 1;
        }
        got == n
    }

    fn keys(&self, ed: &[Edit], sc: &mut Scratch, out: &mut Vec<i32>) -> bool {
        let k = self.k;
        let mut first = k.ops.len() as i32;
        let mut ins: Vec<(i32, i32)> = Vec::new();
        let mut drop: Vec<i32> = Vec::new();
        for e in ed {
            if e.kind == 0 {
                for _ in 0..e.n {
                    ins.push((e.at, e.c));
                }
                if e.at < first {
                    first = e.at;
                }
            } else if e.kind == 1 {
                let mut d = Vec::new();
                if !self.sub_drop(e.at, e.c, e.n, &mut d) {
                    return false;
                }
                for x in d {
                    drop.push(x);
                    if x < first {
                        first = x;
                    }
                }
            } else {
                drop.push(e.v);
                ins.push((e.at, -1 - e.v));
                first = first.min(e.at.min(e.v));
            }
        }
        ins.sort_by_key(|p| p.0);
        drop.sort_unstable();

        let mut dkeys: Vec<i32> = Vec::new();
        for &x in &drop {
            let moved = ins.iter().any(|&p| p.1 == -1 - x);
            if !moved {
                dkeys.push(k.ops[x as usize].tkey);
            }
        }
        dkeys.sort_unstable();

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
                if dkeys.binary_search(&o.tkey).is_ok() {
                    return;
                }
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
        for i in start..=stop {
            while ii < ins.len() && ins[ii].0 == i {
                let c = ins[ii].1;
                if c >= 0 {
                    alloc_key(k, &mut st, c as usize);
                } else {
                    do_op(-1 - c, &mut st, sc, out);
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
        true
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
    for (i, x) in k.inodes.iter().enumerate() {
        if x.t == b'L' {
            sc.w[i] = leafw(&k.leaves[x.leaf], key) & 0xffff;
            continue;
        }
        let mut a = sc.w[x.c0];
        let mut b = sc.w[x.c1];
        let wa = ((sc.cnt[x.c0] as u64) << 16) | (a as u64);
        let wb = ((sc.cnt[x.c1] as u64) << 16) | (b as u64);
        if x.sorted != 0 && wb > wa {
            std::mem::swap(&mut a, &mut b);
        }
        sc.w[i] = (a + 2 * b + 0x74) & 0xffff;
        sc.cnt[i] = 1 + sc.cnt[x.c0] + sc.cnt[x.c1];
    }
    for t in &k.isites {
        let x = &k.inodes[t.node];
        let wa = ((sc.cnt[x.c0] as u64) << 16) | (sc.w[x.c0] as u64);
        let wb = ((sc.cnt[x.c1] as u64) << 16) | (sc.w[x.c1] as u64);
        let o = if wb > wa { [1, 0] } else { [0, 1] };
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

fn parse_edit(k: &Pk, e: &str, out: &mut Vec<Edit>) -> Result<(), String> {
    if let Some(rest) = e.strip_prefix("swap:s") {
        let id = rest.parse::<i32>().unwrap_or(0);
        if id < 0 || (id as usize) >= k.swaps.len() {
            return Err(format!("no swap {}", e));
        }
        let sw = &k.swaps[id as usize];
        out.push(Edit {
            kind: 2,
            at: sw.w,
            c: 0,
            n: 1,
            v: sw.v,
        });
        return Ok(());
    }
    let Some(c1) = e.find(':') else {
        return Err(format!("bad edit {}", e));
    };
    let Some(at) = e.find("@a") else {
        return Err(format!("bad edit {}", e));
    };
    let Some(c2) = e.rfind(':') else {
        return Err(format!("bad edit {}", e));
    };
    if at <= c1 || c2 <= at {
        return Err(format!("bad edit {}", e));
    }
    let op = &e[..c1];
    let cl = &e[c1 + 1..at];
    let id = e[at + 2..c2].parse::<i32>().unwrap_or(-1);
    let n = e[c2 + 1..].parse::<i32>().unwrap_or(0);
    let c = cls_of(cl);
    if c < 0 || id < 0 || (id as usize) >= k.anchors.len() || n <= 0 || (op != "add" && op != "sub")
    {
        return Err(format!("bad edit {}", e));
    }
    let kind = if op == "add" { 0 } else { 1 };
    for &x in &k.anchors[id as usize].ops {
        out.push(Edit {
            kind,
            at: x,
            c,
            n,
            v: 0,
        });
    }
    Ok(())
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

fn edit_label<'a>(k: &'a Pk, e: &str) -> &'a str {
    if let Some(rest) = e.strip_prefix("swap:s") {
        let id = rest.parse::<usize>().unwrap_or(0);
        return &k.swaps[id].label;
    }
    let at = e.find("@a").unwrap();
    let end = e[at + 2..].find(':').map(|o| at + 2 + o).unwrap_or(e.len());
    let id = e[at + 2..end].parse::<usize>().unwrap_or(0);
    &k.anchors[id].label
}

fn edit_moved(k: &Pk, es: &[String]) -> i32 {
    let mut first = k.ops.len() as i32;
    for e in es {
        if let Some(rest) = e.strip_prefix("swap:s") {
            let id = rest.parse::<usize>().unwrap_or(0);
            let w = &k.swaps[id];
            first = first.min(w.v.min(w.w));
            continue;
        }
        let at = e.find("@a").unwrap();
        let end = e[at + 2..].find(':').map(|o| at + 2 + o).unwrap_or(e.len());
        let id = e[at + 2..end].parse::<usize>().unwrap_or(0);
        for &x in &k.anchors[id].ops {
            first = first.min(x);
        }
    }
    let mut n = 0;
    for i in (first.max(0) as usize)..k.ops.len() {
        if k.ops[i].t == b'a' {
            n += 1;
        }
    }
    n
}

fn edit_size(k: &Pk, es: &[String]) -> i32 {
    let mut z = 0;
    for e in es {
        if e.starts_with("swap:") {
            z += 1;
            continue;
        }
        let at = e.find("@a").unwrap();
        let c2 = e.rfind(':').unwrap();
        let id = e[at + 2..c2].parse::<usize>().unwrap_or(0);
        let n = e[c2 + 1..].parse::<i32>().unwrap_or(0);
        z += n * (k.anchors[id].ops.len() as i32);
    }
    z
}

fn format_json(
    k: &Pk,
    m: &Model,
    es: &[String],
    s: &Score,
    base: &Score,
    gc: i32,
) -> String {
    use std::fmt::Write as _;
    let mut rem: Vec<String> = Vec::new();
    for e in es {
        if !e.starts_with("sub:") {
            continue;
        }
        let mut ed = Vec::new();
        if parse_edit(k, e, &mut ed).is_err() {
            continue;
        }
        for x in &ed {
            let mut d = Vec::new();
            if m.sub_drop(x.at, x.c, x.n, &mut d) {
                for i in d {
                    let iu = i as usize;
                    let nm = k.op_name.get(iu).map(|v| v.as_str()).unwrap_or("");
                    if nm.is_empty() {
                        rem.push(format!("(unnamed {} symbol)", CLSN[x.c as usize]));
                    } else {
                        rem.push(nm.to_string());
                    }
                }
            }
        }
    }

    let mut o = String::with_capacity(512);
    o.push_str("{\"func\":\"");
    jesc(&k.func, &mut o);
    o.push_str("\",\"edits\":[");
    for (i, e) in es.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(o, "{{\"edit\":\"{}\",\"where\":\"", e);
        jesc(edit_label(k, e), &mut o);
        o.push_str("\"}");
    }
    let _ = write!(o, "],\"ok\":{}", if s.ok { "true" } else { "false" });
    if s.ok {
        let q14 = if es.is_empty() { "none" } else { "counted" };
        let mv = if es.is_empty() { 0 } else { edit_moved(k, es) };
        let _ = write!(
            o,
            ",\"sel_wrong\":{},\"sel_and_wrong\":{},\"sel_or_wrong\":{},\"sel_known\":{},\"sort_wrong\":{},\"sort_known\":{},\"sse_wrong\":{},\"sse_known\":{},\"sort_flips\":{},\"copies\":{},\"copies_game\":{},\"base_sel_wrong\":{},\"frame\":\"as base (key-only edits)\",\"q14\":\"{}\",\"size\":{},\"moved\":{},\"pattern\":\"{}\"",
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
            base.sel_wrong,
            q14,
            edit_size(k, es),
            mv,
            s.pattern
        );
    }
    o.push_str(",\"removes\":[");
    for (i, r) in rem.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push('"');
        jesc(r, &mut o);
        o.push('"');
    }
    o.push_str("]}");
    o
}

#[derive(Clone)]
struct Cand {
    es: Vec<String>,
    obj: i64,
    size: i32,
    moved: i32,
}

fn better(a: &Cand, b: &Cand) -> std::cmp::Ordering {
    a.obj
        .cmp(&b.obj)
        .then_with(|| a.size.cmp(&b.size))
        .then_with(|| a.moved.cmp(&b.moved))
        .then_with(|| a.es.cmp(&b.es))
}

#[inline]
fn objective(s: &Score) -> i64 {
    (s.sel_wrong + s.sort_wrong + s.isite_wrong) as i64 * 1_000_000
        + (s.copies.max(0) as i64) * 1_000
        + s.sort_flips as i64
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
    pub hits: Vec<PredictHit>,
}

pub fn doctor_predict_pk_text(
    pk_text: &str,
    depth: i32,
    top: usize,
    threads: usize,
) -> Result<DoctorPredictSummary, String> {
    let k = load_pk_reader(io::Cursor::new(pk_text.as_bytes()), "<memory>")?;
    let m = Model::new(&k);
    let bad = m.check_replay();
    if bad != 0 {
        return Err(format!("predict: {} keys not reproduced", bad));
    }
    let mut sc = Scratch::new();
    let base = score_keys(&k, &k.sym_tkey, &mut sc);
    let gc = game_copies(&k);
    eprintln!(
        "check: model vs our listing {} of {} selects differ (must be 0); vs game {} of {} wrong (AND {}, OR {}); copies {} (game {}); sorts with a wanted order {}, wrong {}; SSE sites {}: model vs our codegen {} differ, wanted {}, wrong {}",
        base.self_wrong,
        k.sels.len(),
        base.sel_wrong,
        base.sel_known,
        base.sel_and,
        base.sel_or,
        base.copies,
        gc,
        base.sort_known,
        base.sort_wrong,
        k.isites.len(),
        base.isite_self,
        base.isite_known,
        base.isite_wrong
    );
    report_wrong_sites(&k, &sc, false);
    let report = search_pk_text(pk_text, 3, depth, 60, top, threads.max(1))?;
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
        hits: report.hits,
    })
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PredictHit {
    pub edits: Vec<String>,
    pub wheres: Vec<String>,
    pub removes: Vec<String>,
    pub sel_wrong: i32,
    pub sort_wrong: i32,
    pub sse_wrong: i32,
    pub copies: i32,
    pub size: i32,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PredictSearchReport {
    pub func: String,
    pub base_sel_wrong: i32,
    pub base_sort_wrong: i32,
    pub base_sse_wrong: i32,
    pub base_copies: i32,
    pub hits: Vec<PredictHit>,
}

fn eval_edit_set(
    k: &Pk,
    m: &Model,
    es: &[String],
    sc: &mut Scratch,
    key_buf: &mut Vec<i32>,
) -> Result<Score, String> {
    let mut ed = Vec::with_capacity(es.len());
    for e in es {
        parse_edit(k, e, &mut ed)?;
    }
    if !m.keys(&ed, sc, key_buf) {
        return Ok(Score::default());
    }
    Ok(score_keys(k, key_buf, sc))
}

fn is_nonlocal_anchor(label: &str) -> bool {
    label.starts_with("before global ")
        || label.ends_with(" DummyGlobal")
        || label.ends_with(" DummySafeGlobal")
}

#[allow(clippy::too_many_arguments)]
fn run_search_core(
    k: &Pk,
    m: &Model,
    base: &Score,
    gc: i32,
    big_n: i32,
    depth: i32,
    pool: usize,
    top: usize,
    threads: usize,
    ns_in: &[i32],
    lg: Option<&Mutex<Option<BufWriter<File>>>>,
    quiet: bool,
    local_only: bool,
) -> Vec<(Vec<String>, Score)> {
    let t0 = Instant::now();
    let base_obj = objective(base);
    let tp = rayon::ThreadPoolBuilder::new()
        .num_threads(threads.max(1))
        .build()
        .expect("rayon thread pool");

    let run_all = |sets: &[Vec<String>]| -> Vec<Cand> {
        tp.install(|| {
            sets.par_iter()
                .map_init(
                    || (Scratch::new(), Vec::<i32>::new()),
                    |(sc, key_buf), es| {
                        let s = eval_edit_set(k, m, es, sc, key_buf).unwrap_or_default();
                        let obj = if s.ok { objective(&s) } else { i64::MAX };
                        if s.ok && obj < base_obj {
                            if let Some(mx) = lg {
                                if let Ok(mut guard) = mx.lock() {
                                    if let Some(w) = guard.as_mut() {
                                        let _ = writeln!(w, "{}", format_json(k, m, es, &s, base, gc));
                                    }
                                }
                            }
                        }
                        Cand {
                            es: es.clone(),
                            obj,
                            size: edit_size(k, es),
                            moved: edit_moved(k, es),
                        }
                    },
                )
                .collect()
        })
    };

    let ns: Vec<i32> = if ns_in.is_empty() {
        (1..=big_n).collect()
    } else {
        ns_in.to_vec()
    };

    let mut singles: Vec<Vec<String>> = Vec::new();
    for (a, anch) in k.anchors.iter().enumerate() {
        if anch.label.starts_with("before parameter") {
            continue;
        }
        if local_only && is_nonlocal_anchor(&anch.label) {
            continue;
        }
        let opt = anch.label.starts_with("in the optimiser");
        for c in [0usize, 2, 4] {
            if !opt || c == 4 {
                for &n in &ns {
                    for op in ["add", "sub"] {
                        singles.push(vec![format!("{}:{}@a{}:{}", op, CLSN[c], a, n)]);
                    }
                }
            }
        }
    }
    for s in 0..k.swaps.len() {
        singles.push(vec![format!("swap:s{}", s)]);
    }

    if !quiet {
        eprintln!(
            "search: {} single edits on {} threads; base selects wrong {} of {}, copies {} (game {})",
            singles.len(),
            threads,
            base.sel_wrong,
            base.sel_known,
            base.copies,
            gc
        );
    }

    let mut r1 = run_all(&singles);
    r1.sort_by(better);
    let mut all = r1.clone();
    let mut beam: Vec<Cand> = r1.iter().take(pool.min(r1.len())).cloned().collect();

    for d in 2..=depth {
        let mut sets: Vec<Vec<String>> = Vec::new();
        let top_singles = pool.min(r1.len());
        for b in &beam {
            for r in &r1[..top_singles] {
                let s0 = &r.es[0];
                if b.es.iter().any(|x| x == s0) {
                    continue;
                }
                let mut es = b.es.clone();
                es.push(s0.clone());
                es.sort();
                sets.push(es);
            }
        }
        sets.sort();
        sets.dedup();
        if !quiet {
            eprintln!(
                "search: depth {}, {} edit sets ({:.1}s)",
                d,
                sets.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        let mut rd = run_all(&sets);
        rd.sort_by(better);
        all.extend(rd.iter().cloned());
        beam = rd.iter().take(pool.min(rd.len())).cloned().collect();
    }

    all.sort_by(better);
    let mut shown: Vec<Vec<String>> = Vec::new();
    let mut out_hits: Vec<(Vec<String>, Score)> = Vec::new();
    let mut sc = Scratch::new();
    let mut key_buf = Vec::new();
    for c in &all {
        if out_hits.len() >= top || c.obj == i64::MAX {
            break;
        }
        let mut es = c.es.clone();
        let mut idx = 0usize;
        while idx < es.len() && es.len() > 1 {
            let mut t = es.clone();
            t.remove(idx);
            let s = eval_edit_set(k, m, &t, &mut sc, &mut key_buf).unwrap_or_default();
            if s.ok && objective(&s) <= c.obj {
                es = t;
            } else {
                idx += 1;
            }
        }
        if shown.iter().any(|x| x == &es) {
            continue;
        }
        shown.push(es.clone());
        let s = eval_edit_set(k, m, &es, &mut sc, &mut key_buf).unwrap_or_default();
        out_hits.push((es, s));
    }
    if !quiet {
        eprintln!(
            "search: done, {} edit sets scored ({:.1}s)",
            all.len(),
            t0.elapsed().as_secs_f64()
        );
    }
    if let Some(mx) = lg {
        if let Ok(mut guard) = mx.lock() {
            if let Some(w) = guard.as_mut() {
                let _ = w.flush();
            }
        }
    }
    out_hits
}

pub fn search_pk_text(
    pk_text: &str,
    big_n: i32,
    depth: i32,
    pool: usize,
    top: usize,
    threads: usize,
) -> Result<PredictSearchReport, String> {
    let k = load_pk_reader(io::Cursor::new(pk_text.as_bytes()), "<memory>")?;
    let m = Model::new(&k);
    let bad = m.check_replay();
    if bad != 0 {
        return Err(format!("predict: {} keys not reproduced", bad));
    }
    let mut sc = Scratch::new();
    let base = score_keys(&k, &k.sym_tkey, &mut sc);
    let gc = game_copies(&k);
    let raw_hits = run_search_core(&k, &m, &base, gc, big_n, depth, pool, top, threads.max(1), &[], None, true, true);
    let hits = raw_hits
        .into_iter()
        .map(|(es, s)| {
            let wheres = es.iter().map(|e| edit_label(&k, e).to_string()).collect();
            let mut removes = Vec::new();
            for e in &es {
                if !e.starts_with("sub:") {
                    continue;
                }
                let mut ed = Vec::new();
                if parse_edit(&k, e, &mut ed).is_err() {
                    continue;
                }
                for x in &ed {
                    let mut d = Vec::new();
                    if m.sub_drop(x.at, x.c, x.n, &mut d) {
                        for i in d {
                            let nm = k.op_name.get(i as usize).map(|v| v.as_str()).unwrap_or("");
                            if nm.is_empty() {
                                removes.push(format!("(unnamed {} symbol)", CLSN[x.c as usize]));
                            } else {
                                removes.push(nm.to_string());
                            }
                        }
                    }
                }
            }
            PredictHit {
                size: edit_size(&k, &es),
                edits: es,
                wheres,
                removes,
                sel_wrong: s.sel_wrong,
                sort_wrong: s.sort_wrong,
                sse_wrong: s.isite_wrong,
                copies: s.copies,
            }
        })
        .collect();
    Ok(PredictSearchReport {
        func: k.func,
        base_sel_wrong: base.sel_wrong,
        base_sort_wrong: base.sort_wrong,
        base_sse_wrong: base.isite_wrong,
        base_copies: base.copies,
        hits,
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
            let lstr = fmt_line(k, x.line);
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
            "sel_diagnosis: {} wrong select(s) (AND {}: mask/val swap; OR {}: andn/and order), +{} extra select copies (+{} from tree=0 live values, +{} from tree=1 operands)",
            wrong_sels, and_flips, or_flips, total_extra, live_copies, tree_copies
        );
    }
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
        }
    }
}

fn print_wrong_sites(k: &Pk, sc: &Scratch) {
    report_wrong_sites(k, sc, true);
}

pub fn run_cmd(argv: &[String]) -> i32 {
    if argv.len() < 2 {
        eprintln!(
            "usage: f4pred predict check|eval|search|serve BASE.pk [EDIT..] [--verbose] [--n N --depth D --pool P --top T --threads T]"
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
        k.anchors.len(),
        k.swaps.len(),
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
        println!("{}", format_json(&k, &m, &[], &base, &base, gc));
        eprintln!(
            "check: model vs our listing {} of {} selects differ (must be 0); vs game {} of {} wrong (AND {}, OR {}); copies {} (game {}); sorts with a wanted order {}, wrong {}; SSE sites {}: model vs our codegen {} differ, wanted {}, wrong {}",
            base.self_wrong,
            k.sels.len(),
            base.sel_wrong,
            base.sel_known,
            base.sel_and,
            base.sel_or,
            base.copies,
            gc,
            base.sort_known,
            base.sort_wrong,
            k.isites.len(),
            base.isite_self,
            base.isite_known,
            base.isite_wrong
        );
        if verbose {
            print_wrong_sites(&k, &sc);
        }
        return if base.self_wrong != 0 || base.isite_self != 0 {
            1
        } else {
            0
        };
    }

    if cmd == "eval" || cmd == "serve" {
        let mut key_buf = Vec::new();
        let mut run_one = |es: &[String]| {
            match eval_edit_set(&k, &m, es, &mut sc, &mut key_buf) {
                Ok(s) => println!("{}", format_json(&k, &m, es, &s, &base, gc)),
                Err(why) => {
                    eprintln!("predict: {}", why);
                    println!("{{\"ok\":false,\"error\":\"bad edit\"}}");
                }
            }
            let _ = io::stdout().flush();
        };
        if cmd == "eval" {
            let es: Vec<String> = argv[2..].to_vec();
            run_one(&es);
            return 0;
        }
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            let Ok(l) = line else { break };
            let es: Vec<String> = l.split_whitespace().map(|s| s.to_string()).collect();
            run_one(&es);
        }
        return 0;
    }

    if cmd != "search" {
        eprintln!("predict: unknown command {}", cmd);
        return 2;
    }

    let mut big_n: i32 = 3;
    let mut depth: i32 = 3;
    let mut pool: usize = 60;
    let mut top: usize = 30;
    let mut ns: Vec<i32> = Vec::new();
    let max_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        * 9
        / 10;
    let mut threads = max_threads.max(1);
    let mut logp: Option<String> = None;
    let mut local_only = true;

    let mut i = 2usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "--local-only" => {
                local_only = true;
                i += 1;
                continue;
            }
            "--all-anchors" => {
                local_only = false;
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= argv.len() {
            break;
        }
        let v = argv[i + 1].as_str();
        match a {
            "--n" => big_n = v.parse().unwrap_or(3),
            "--depth" => depth = v.parse().unwrap_or(3),
            "--pool" => pool = v.parse().unwrap_or(60),
            "--top" => top = v.parse().unwrap_or(30),
            "--threads" => {
                let req = v.parse::<usize>().unwrap_or(threads);
                threads = threads.min(req).max(1);
            }
            "--log" => logp = Some(v.to_string()),
            "--ns" => {
                for x in v.split(',') {
                    ns.push(x.parse().unwrap_or(0));
                }
            }
            _ => {}
        }
        i += 2;
    }

    let lg: Mutex<Option<BufWriter<File>>> = Mutex::new(logp.as_deref().and_then(|p| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .ok()
            .map(BufWriter::new)
    }));

    let hits = run_search_core(&k, &m, &base, gc, big_n, depth, pool, top, threads, &ns, Some(&lg), false, local_only);
    let best_sel = hits.iter().map(|(_, s)| s.sel_wrong).min().unwrap_or(base.sel_wrong);
    let best_sse = hits.iter().map(|(_, s)| s.isite_wrong).min().unwrap_or(base.isite_wrong);
    let best_copies = hits.iter().map(|(_, s)| s.copies).min().unwrap_or(base.copies);
    for (es, s) in hits {
        println!("{}", format_json(&k, &m, &es, &s, &base, gc));
    }
    if (base.sel_wrong > 0 && best_sel >= base.sel_wrong)
        && (base.isite_wrong == 0 || best_sse >= base.isite_wrong)
    {
        eprintln!(
            "verdict: no local symbol-key shift reduced wrong selects/SSE (base sel_wrong={}, sse_wrong={}, best_copies={} vs game {}) — remaining diffs are likely C++ expression/helper shape or register pressure; inspect `predict check --verbose` and `regwhy`.",
            base.sel_wrong, base.isite_wrong, best_copies, gc
        );
    }
    0
}
