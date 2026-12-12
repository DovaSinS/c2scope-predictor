use crate::trim::{build_trim_plan, find_func_span};
use c2core::{func_match, repo_root, Build};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use symkeys::model::short;

#[derive(Clone)]
struct ImgSym {
    va: u64,
    size: u64,
    symbol: String,
}

struct ImgTable {
    starts: Vec<u64>,
    rows: Vec<ImgSym>,
    base: u64,
    has_table: bool,
    text_hdr_vsize: u64,
}

impl ImgTable {
    fn load(b: &Build) -> Self {
        let base = b
            .table
            .as_ref()
            .and_then(|t| t.get("image_base"))
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x1000_0000);
        let text_hdr_vsize = b
            .table
            .as_ref()
            .and_then(|t| t.get("patch"))
            .and_then(|p| p.get("text_vsize"))
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);

        let mut rows = Vec::new();
        let mut by_va: HashMap<u64, usize> = HashMap::new();
        let mut has_table = false;

        if let Some(tbl) = &b.table {
            if let Some(funcs) = tbl.get("functions").and_then(|v| v.as_object()) {
                has_table = true;
                for (sym, val) in funcs {
                    let arr = val.as_array();
                    let rva = arr
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    let size = arr.and_then(|a| a.get(1)).and_then(|x| x.as_u64()).unwrap_or(0);
                    let va = base + rva;
                    if !by_va.contains_key(&va) {
                        let idx = rows.len();
                        rows.push(ImgSym {
                            va,
                            size,
                            symbol: sym.clone(),
                        });
                        by_va.insert(va, idx);
                    }
                }
            }
            if let Some(root) = repo_root() {
                let csv_path = root
                    .join("work")
                    .join("index")
                    .join(&b.name)
                    .join("c2.dll.csv");
                if let Ok(bytes) = std::fs::read(&csv_path) {
                    let text = String::from_utf8_lossy(&bytes);
                    let mut lines = text.lines();
                    if let Some(hdr) = lines.next() {
                        let cols: Vec<&str> = hdr.trim_end_matches('\r').split(',').collect();
                        let ci = |nm: &str| cols.iter().position(|&c| c == nm);
                        if let (Some(c_va), Some(c_sz), Some(c_sym)) =
                            (ci("va"), ci("size"), ci("symbol"))
                        {
                            for ln in lines {
                                let parts: Vec<&str> = ln.trim_end_matches('\r').split(',').collect();
                                if parts.len() <= c_va.max(c_sz).max(c_sym) {
                                    continue;
                                }
                                let Ok(va) = u64::from_str_radix(
                                    parts[c_va].trim().trim_start_matches("0x"),
                                    16,
                                ) else {
                                    continue;
                                };
                                let size = parts[c_sz].trim().parse::<u64>().unwrap_or(0);
                                let sym = parts[c_sym].to_string();
                                if !by_va.contains_key(&va) {
                                    let idx = rows.len();
                                    rows.push(ImgSym { va, size, symbol: sym });
                                    by_va.insert(va, idx);
                                }
                            }
                        }
                    }
                }
            }
        }
        rows.sort_by_key(|r| r.va);
        let starts = rows.iter().map(|r| r.va).collect();
        Self {
            starts,
            rows,
            base,
            has_table,
            text_hdr_vsize,
        }
    }

    fn containing(&self, va: u64) -> Option<ImgSym> {
        let k = self.starts.partition_point(|&s| s <= va);
        if k > 0 {
            let r = &self.rows[k - 1];
            if va < r.va + r.size {
                return Some(r.clone());
            }
        }
        if self.has_table
            && va >= self.base + 0x1000
            && va < self.base + self.text_hdr_vsize + 0x1000
        {
            return Some(ImgSym {
                va,
                size: 16,
                symbol: format!("{:08x}", va),
            });
        }
        None
    }
}

struct BuildSymCfg {
    hooks: Vec<(String, String)>,
    kind_class: HashMap<i64, String>,
    free_by: String,
    free_map: HashMap<i64, String>,
    free_default: String,
    kind_shift: Option<(i64, i64)>,
    mem_src: bool,
    sort_disp: bool,
    equiv_rel: bool,
    sort_ret: u64,
    skip: HashMap<String, usize>,
    opnames: HashMap<String, String>,
    hash_op0: i64,
    wt_op0: i64,
    wt_idx: String,
    tycls: HashMap<i64, String>,
}

impl BuildSymCfg {
    fn from_build(b: &Build) -> Self {
        let mut hooks_map: HashMap<String, String> = [
            ("init", "@SymInit@0"),
            ("alloc", "@SymAlloc@4=eax,g10d0d6fc>0,a0,a1,a2,a3,a4,a5,a6,a7,a8/xeax>0x1c,eax"),
            ("free", "@SymFree@4+0x33=esi>0x1c,s4"),
            ("uservar", "@SymMakeUserVar@4=eax>4$,eax,eax>0x28/xeax"),
            ("equiv", "@SymNewEquiv@16=ecx,ecx>8,eax/xeax,eax>0x10,eax>0x20"),
            ("splice", "@InlineInlinee@28=s5>0x28>0x18>4$,s5>0x14/xeax"),
            ("read", "@RdrReadProc@4/xeax"),
            ("opt", "@OptFuncExpr@8=g10d123ac>0>0>4$"),
            ("gc", "@SymGarbageCollection@4"),
            ("pool", "@SymAllocPool@0/xeax>4>0x1c"),
            ("getinl", "@GetInlinee@28=ebx>4>0x28>0x18>4$,ebx>4>0x14/xeax"),
            ("sort", "@MscMergeSort@8=a0/xebp>4~10ceb3d8$,ebp>0x14,eax>8,eax>0x10,eax>0x18>0x1c,eax>0x28>8,eax>0x28>0x18>0x1c,eax>0>8,eax>0>0x10,eax>0>0x18>0x1c,eax>0>0x28>8,eax>0>0x28>0x18>0x1c"),
            ("sortx", "@OptLeftWeightTree@4/xeax>0x28>0x28>8,eax>0x28>0x28>0x18>0x1c"),
            ("sort3", "10bb6635=ebp>0x28>0>0>8"),
            ("hshwalk", "@HshBuildTable@4/xeax"),
            ("hshasg", "@HshEnterAssign@8/xeax"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

        if let Some(hobj) = b
            .get("hooks")
            .and_then(|h| h.get("symkeys"))
            .and_then(|v| v.as_object())
        {
            hooks_map.clear();
            for (k, v) in hobj {
                if let Some(s) = v.as_str() {
                    hooks_map.insert(k.clone(), s.to_string());
                }
            }
        }
        let order = [
            "init", "alloc", "free", "free2", "free3", "free4", "free5", "uservar", "equiv",
            "equivp", "splice", "read", "opt", "gc", "hshwalk", "hshasg", "pool", "getinl", "sort",
            "sortx", "sort3", "order",
        ];
        let mut hooks = Vec::new();
        for role in order {
            if let Some(spec) = hooks_map.remove(role) {
                hooks.push((role.to_string(), spec));
            }
        }
        let mut extra: Vec<(String, String)> = hooks_map.into_iter().collect();
        extra.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, v) in extra {
            if !matches!(k.as_str(), "immnew" | "immwalk" | "immfree" | "newgr") {
                hooks.push((k, v));
            }
        }

        let mut kind_class: HashMap<i64, String> = [
            (0, "tmp"), (1, "tmp"), (2, "tmp"), (3, "tmp"), (6, "tmp"),
            (4, "frame"), (5, "frame"), (13, "frame"),
            (7, "glob"), (8, "glob"),
            (9, "other"), (10, "other"), (11, "other"),
            (15, "hash"),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
        if let Some(kc) = b.get("symkeys_kind_class").and_then(|v| v.as_object()) {
            kind_class.clear();
            for (k, v) in kc {
                if let (Ok(ki), Some(vs)) = (k.parse::<i64>(), v.as_str()) {
                    kind_class.insert(ki, vs.to_string());
                }
            }
        }

        let free_by = b
            .get("symkeys_free_by")
            .and_then(|v| v.as_str())
            .unwrap_or("headkind")
            .to_string();
        let mut free_map = HashMap::new();
        if let Some(fm) = b.get("symkeys_free_map").and_then(|v| v.as_object()) {
            for (k, v) in fm {
                if let (Ok(ki), Some(vs)) = (k.parse::<i64>(), v.as_str()) {
                    free_map.insert(ki, vs.to_string());
                }
            }
        }
        let free_default = b
            .get("symkeys_free_default")
            .and_then(|v| v.as_str())
            .unwrap_or("frame")
            .to_string();

        let kind_shift = b.get("symkeys_kind_shift").and_then(|v| v.as_array()).and_then(|a| {
            Some((a.first()?.as_i64()?, a.get(1)?.as_i64()?))
        });
        let mem_src = b
            .get("symkeys_mem_src")
            .and_then(|v| v.as_bool())
            .unwrap_or(kind_shift.is_some());
        let sort_disp = b
            .get("symkeys_sort_disp")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let equiv_rel = b
            .get("symkeys_equiv_rel")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let sort_ret = b
            .get("symkeys_sort_ret")
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x10bb_6632);

        let mut skip: HashMap<String, usize> = [
            ("@SymMakeTmpReg@4", 4),
            ("@SymMakeHashVar@4", 4),
            ("@TupMakeTmpReg@4", 4),
            ("@TupMakeTmpVar@4", 4),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        if let Some(sk) = b.get("symkeys_skip").and_then(|v| v.as_object()) {
            skip.clear();
            for (k, v) in sk {
                if let Some(n) = v.as_u64() {
                    skip.insert(k.clone(), n as usize);
                }
            }
        }

        let mut opnames = HashMap::new();
        if let Some(om) = b.get("opnames").and_then(|v| v.as_object()) {
            for (k, v) in om {
                if let Some(s) = v.as_str() {
                    opnames.insert(k.clone(), s.to_string());
                }
            }
        }

        let hash_op0 = b
            .get("symkeys_hash_op0")
            .and_then(|v| v.as_str())
            .and_then(|s| i64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x4f6);
        let wt_op0 = b
            .get("symkeys_wt_op0")
            .and_then(|v| v.as_str())
            .and_then(|s| i64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x274);
        let wt_idx = b
            .get("symkeys_wt_idx")
            .and_then(|v| v.as_str())
            .unwrap_or("else")
            .to_string();

        let mut tycls: HashMap<i64, String> = [
            (1, "i"), (2, "u"), (3, "p"), (4, "p"), (5, "f"), (6, "b"), (7, "b"),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
        if let Some(tc) = b.get("symkeys_tycls").and_then(|v| v.as_object()) {
            tycls.clear();
            for (k, v) in tc {
                if let (Ok(ki), Some(vs)) = (k.parse::<i64>(), v.as_str()) {
                    tycls.insert(ki, vs.to_string());
                }
            }
        }

        Self {
            hooks,
            kind_class,
            free_by,
            free_map,
            free_default,
            kind_shift,
            mem_src,
            sort_disp,
            equiv_rel,
            sort_ret,
            skip,
            opnames,
            hash_op0,
            wt_op0,
            wt_idx,
            tycls,
        }
    }

    fn tkind(&self, k: Option<i64>) -> Option<i64> {
        let kv = k?;
        if let Some((thresh, delta)) = self.kind_shift {
            if kv >= thresh {
                return Some(kv + delta);
            }
        }
        Some(kv)
    }

    fn opn(&self, op: Option<i64>) -> Option<String> {
        let o = op?;
        self.opnames.get(&format!("{:x}", o)).cloned()
    }

    fn tyname(&self, ty: i64) -> String {
        let c = ty >> 12;
        let n = ty & 0xfff;
        let p = self
            .tycls
            .get(&c)
            .cloned()
            .unwrap_or_else(|| format!("t{:x}_", c));
        format!("{}{}", p, n)
    }
}

fn h16(key: i64) -> i64 {
    let e = ((key >> 16) ^ (key & 0xffff)) & 0xffffffff;
    ((((e << 5) & 0xffffffff) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff
}

fn wt_fn_val(f: &str, key: i64) -> i64 {
    match f {
        "h16" => h16(key),
        "t6" => (key << 6) & 0xffff,
        _ => ((key >> 16) ^ key) & 0xffff,
    }
}

fn sym_g(cls: &str, key: i64) -> i64 {
    if cls == "tmp" || cls == "hash" {
        (key << 6) & 0xffff
    } else {
        h16(key)
    }
}

#[derive(Clone)]
struct RawSym {
    idx: usize,
    cls: String,
    kind: i64,
    key: i64,
    ptr: String,
    name: Option<String>,
    creator: String,
    line: i64,
    inl: Option<String>,
    base: Option<usize>,
    off: Option<i64>,
    phase: String,
    freed: Option<usize>,
    user: bool,
    ssr: Option<String>,
    fe: Option<String>,
    hph: Option<String>,
}

fn sym_label(s: &RawSym) -> String {
    let nm = s.name.as_deref().unwrap_or("");
    let b = nm.as_bytes();
    let is_unnamed = b.len() >= 3 && b[0] == b'$' && b"tfgo".contains(&b[1]) && b[2].is_ascii_digit();
    if let Some(ref inl) = s.inl {
        if !is_unnamed {
            return format!("{}@{}", nm, short(inl));
        }
    }
    nm.to_string()
}

#[derive(Clone)]
enum RawWNode {
    Sym { s: usize, f: String, w: Option<i64>, ok: bool, kd: bool },
    Fix { w: Option<i64>, ok: bool, kd: bool },
    Unk { w: Option<i64> },
    Mem { c: i64, a: usize, w: Option<i64>, ok: bool, kd: bool },
    Op {
        c: i64,
        a: Vec<usize>,
        w: Option<i64>,
        srt: bool,
        k: i64,
        op: i64,
        more: bool,
        ok: bool,
        kd: bool,
    },
}

impl RawWNode {
    fn w(&self) -> Option<i64> {
        match self {
            RawWNode::Sym { w, .. }
            | RawWNode::Fix { w, .. }
            | RawWNode::Unk { w }
            | RawWNode::Mem { w, .. }
            | RawWNode::Op { w, .. } => *w,
        }
    }
    fn ok(&self) -> bool {
        match self {
            RawWNode::Sym { ok, .. }
            | RawWNode::Fix { ok, .. }
            | RawWNode::Mem { ok, .. }
            | RawWNode::Op { ok, .. } => *ok,
            RawWNode::Unk { .. } => false,
        }
    }
    fn kd(&self) -> bool {
        match self {
            RawWNode::Sym { kd, .. }
            | RawWNode::Fix { kd, .. }
            | RawWNode::Mem { kd, .. }
            | RawWNode::Op { kd, .. } => *kd,
            RawWNode::Unk { .. } => false,
        }
    }
}

#[derive(Clone)]
enum RawTree {
    Leaf { key: Option<i64>, sym: Option<usize> },
    Node {
        op: Option<String>,
        c: i64,
        t: Option<i64>,
        args: Vec<RawTree>,
        more: bool,
        sev: Option<usize>,
    },
}

impl RawTree {
    fn tkey(&self) -> Option<i64> {
        match self {
            RawTree::Leaf { key, .. } => *key,
            RawTree::Node { t, .. } => *t,
        }
    }
}

#[derive(Clone)]
struct RawSortOp {
    kind: i64,
    w: Option<i64>,
    key: Option<i64>,
    dkey: Option<i64>,
    dkey2: Option<i64>,
    sym: Option<usize>,
    dsym: Option<usize>,
    dsym2: Option<usize>,
    mem: Option<(i64, Option<i64>, Option<usize>, bool)>, // bkey, disp_int (false if '?'), bsym, disp_is_q
    mem2: Option<(i64, Option<usize>)>,
    b2: Option<i64>,
    nth: bool,
    tree: Option<RawTree>,
    wt: Option<usize>,
}

#[derive(Clone)]
enum RawEv {
    Alloc(usize),
    Free { key: i64, cls: Option<String>, site: String },
    Pool(i64),
    Inl { tag: &'static str, name: String, cnt: i64, line: i64 },
    InlEnd(&'static str),
    Mark(&'static str),
    Sort { pass: i64, opn: String, line: i64, ops: Vec<RawSortOp> },
}

struct RawFunc {
    order: usize,
    name: Option<String>,
    optidx: Option<usize>,
    line0: i64,
    syms: Vec<RawSym>,
    events: Vec<RawEv>,
    wnodes: Vec<RawWNode>,
}

fn parse_num_hex(x: &str) -> Option<i64> {
    if x == "?" {
        return None;
    }
    let clean = x.strip_prefix("0x").or_else(|| x.strip_prefix("0X")).unwrap_or(x);
    u64::from_str_radix(clean, 16).ok().map(|v| v as i64)
}

fn parse_str_tok(v: &str) -> Option<String> {
    if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
        Some(v[1..v.len() - 1].to_string())
    } else {
        None
    }
}

fn select_lines<'a>(
    lines: &[(usize, &'a str)],
    cfg: &BuildSymCfg,
    func_pat: &str,
) -> Vec<(usize, &'a str)> {
    if func_pat.is_empty() {
        return lines.to_vec();
    }
    let init_id = cfg.hooks.iter().position(|(r, _)| r == "init");
    let opt_id = cfg.hooks.iter().position(|(r, _)| r == "opt");
    let (Some(ii), Some(oi)) = (init_id, opt_id) else {
        return lines.to_vec();
    };
    let pi = Regex::new(&format!(r"^E \S+ \S+ {}\b", ii)).unwrap();
    let po = Regex::new(&format!(r"^E \S+ \S+ {}\b", oi)).unwrap();

    let mut out: Vec<(usize, &'a str)> = Vec::new();
    let mut cur: Option<Vec<(usize, &'a str)>> = None;
    let mut name: Option<String> = None;

    for &(lno, ln) in lines {
        if ln.starts_with("E ") && pi.is_match(ln) {
            if let (Some(c), Some(nm)) = (cur.take(), name.take()) {
                if func_match(func_pat, &nm) {
                    out.extend(c);
                }
            }
            cur = Some(vec![(lno, ln)]);
            name = None;
        } else if let Some(ref mut c) = cur {
            c.push((lno, ln));
            if name.is_none() && ln.starts_with("E ") && po.is_match(ln) {
                if let Some((_, rest)) = ln.split_once('|') {
                    let vals = trace::split(rest);
                    if let Some(v0) = vals.first() {
                        name = parse_str_tok(v0);
                    }
                }
            }
        } else {
            out.push((lno, ln));
        }
    }
    if let (Some(c), Some(nm)) = (cur, name) {
        if func_match(func_pat, &nm) {
            out.extend(c);
        }
    }
    out
}

struct AllocFrame {
    kind: i64,
    cr: String,
    line: i64,
}

fn s32(x: i64) -> i64 {
    let u = (x as u64) & 0xffff_ffff;
    if u >= (1u64 << 31) {
        (u as i64) - (1i64 << 32)
    } else {
        u as i64
    }
}

fn check_wn(wnodes: &mut Vec<RawWNode>, syms: &[RawSym], idx: usize) {
    let cur = wnodes[idx].clone();
    match cur {
        RawWNode::Sym { s, f, w, .. } => {
            let ok = w.map_or(true, |wv| wt_fn_val(&f, syms[s].key) == (wv & 0xffff));
            wnodes[idx] = RawWNode::Sym { s, f, w, ok, kd: true };
        }
        RawWNode::Fix { w, .. } => {
            let ok = w.is_some();
            wnodes[idx] = RawWNode::Fix { w, ok, kd: false };
        }
        RawWNode::Unk { .. } => {}
        RawWNode::Mem { c, a, w, .. } => {
            check_wn(wnodes, syms, a);
            let b_ok = wnodes[a].ok();
            let b_kd = wnodes[a].kd();
            let ok = match (&wnodes[a], w) {
                (RawWNode::Sym { s, f, .. }, Some(wv)) if b_ok => {
                    ((c + (wt_fn_val(f, syms[*s].key) << 8)) & 0xffff) == (wv & 0xffff)
                }
                _ => false,
            };
            wnodes[idx] = RawWNode::Mem { c, a, w, ok, kd: b_kd };
        }
        RawWNode::Op { c, ref a, w, srt, k, op, more, .. } => {
            for &ch in a {
                check_wn(wnodes, syms, ch);
            }
            let mut ok = !more
                && w.is_some()
                && a.iter().all(|&ch| wnodes[ch].ok() && wnodes[ch].w().is_some());
            if ok {
                let mut h = c;
                for (i, &ch) in a.iter().enumerate() {
                    h += (wnodes[ch].w().unwrap() & 0xffff) << (i & 7);
                }
                ok = (h & 0xffff) == (w.unwrap() & 0xffff)
                    && (!srt
                        || a.windows(2)
                            .all(|p| wnodes[p[0]].w().unwrap() >= wnodes[p[1]].w().unwrap()));
            }
            let kd = a.iter().any(|&ch| wnodes[ch].kd());
            wnodes[idx] = RawWNode::Op {
                c,
                a: a.clone(),
                w,
                srt,
                k,
                op,
                more,
                ok,
                kd,
            };
        }
    }
}

fn parse_group(lines: &[(usize, &str)], cfg: &BuildSymCfg, img: &ImgTable) -> Vec<RawFunc> {
    static RE_C15: OnceLock<Regex> = OnceLock::new();
    static RE_C17: OnceLock<Regex> = OnceLock::new();
    let re_c15 = RE_C15.get_or_init(|| Regex::new(r"^\?(\w+)@@").unwrap());
    let re_c17 = RE_C17.get_or_init(|| Regex::new(r"^\?(\w+)@(\w+)@@").unwrap());

    let mut funcs: Vec<RawFunc> = Vec::new();
    let mut stack: Vec<AllocFrame> = Vec::new();
    let mut uvar: Vec<(Option<String>, String, String)> = Vec::new();
    let mut equiv: Vec<(String, i64)> = Vec::new();
    let mut inl: Vec<(String, i64)> = Vec::new();
    let mut sorts_stack: Vec<(u64, Vec<Vec<Option<i64>>>)> = Vec::new();
    let mut nopt = 0i64;
    let mut pend_ev: Option<usize> = None;
    let mut wrec: HashMap<i64, usize> = HashMap::new();
    let mut bykeys: HashMap<Vec<i64>, usize> = HashMap::new();
    let mut live: HashMap<String, usize> = HashMap::new();
    let mut bykey: HashMap<i64, usize> = HashMap::new();
    let mut counts: HashMap<String, i64> = HashMap::new();
    let mut names_cache: HashMap<u64, (String, String, String)> = HashMap::new();

    let mut delta: u64 = 0;
    let has_hsh = cfg.hooks.iter().any(|(r, _)| r == "hshwalk");
    let mut hsh_w = 0i64;
    let mut hsh_a = 0i64;

    let mut resolve_creator = |words: &[String], cur_delta: u64| -> String {
        let mut a = Vec::with_capacity(words.len());
        for w in words {
            if w == "?" {
                a.push(0u64);
            } else if let Ok(v) = u64::from_str_radix(w, 16) {
                a.push(v.wrapping_sub(cur_delta) & 0xffff_ffff);
            } else {
                a.push(0);
            }
        }
        let mut k = 0usize;
        let mut fn_out = "?".to_string();
        while k < a.len() {
            let va = a[k];
            let hit = names_cache.entry(va).or_insert_with(|| {
                if let Some(r) = img.containing(va) {
                    let sym = &r.symbol;
                    let short_fn = if let Some(c) = re_c15.captures(sym) {
                        c[1].to_string()
                    } else if let Some(c) = re_c17.captures(sym) {
                        format!("{}::{}", &c[2], &c[1])
                    } else {
                        sym.clone()
                    };
                    (short_fn, sym.clone(), format!("{:08x}", r.va))
                } else {
                    let s = format!("{:08x}", va);
                    (s.clone(), s, String::new())
                }
            });
            fn_out = hit.0.clone();
            let step = cfg
                .skip
                .get(&hit.1)
                .or_else(|| cfg.skip.get(&hit.2))
                .or_else(|| cfg.skip.get(&hit.0))
                .copied();
            if let Some(st) = step {
                k += st;
            } else {
                return fn_out;
            }
        }
        fn_out
    };

    for &(lno, ln) in lines {
        if ln.starts_with("# c2trace base ") {
            let tok = ln.split_whitespace().nth(3).unwrap_or("0");
            let runtime_base = u64::from_str_radix(tok.trim_start_matches("0x"), 16).unwrap_or(0);
            delta = runtime_base.wrapping_sub(img.base);
            continue;
        }
        if !(ln.starts_with("E ") || ln.starts_with("X ")) {
            continue;
        }
        let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
        let hd: Vec<&str> = head.split_whitespace().collect();
        if hd.len() < 4 {
            continue;
        }
        let Ok(hk_id) = hd[3].parse::<usize>() else {
            continue;
        };
        let Some((hk, _)) = cfg.hooks.get(hk_id) else {
            continue;
        };
        let hk = hk.as_str();
        let v = trace::split(rest);
        let ent = hd[0] == "E";

        if hk == "init" && ent {
            funcs.push(RawFunc {
                order: lno,
                name: None,
                optidx: None,
                line0: 0,
                syms: Vec::new(),
                events: Vec::new(),
                wnodes: Vec::new(),
            });
            live.clear();
            bykey.clear();
            stack.clear();
            uvar.clear();
            equiv.clear();
            inl.clear();
            sorts_stack.clear();
            nopt = 0;
            pend_ev = None;
            wrec.clear();
            bykeys.clear();
            counts.clear();
            continue;
        }

        let Some(f) = funcs.last_mut() else {
            continue;
        };

        if hk == "alloc" || hk == "alloc2" {
            if ent {
                let kind = if hk == "alloc" {
                    v.first()
                        .and_then(|s| parse_num_hex(s))
                        .map(|x| x & 0xff)
                        .unwrap_or(0)
                } else {
                    3
                };
                let line = v
                    .get(1)
                    .and_then(|s| parse_num_hex(s))
                    .map(|x| x & 0xffff)
                    .unwrap_or(0);
                let cr = if v.len() > 2 {
                    resolve_creator(&v[2..], delta)
                } else {
                    "?".to_string()
                };
                stack.push(AllocFrame { kind, cr, line });
            } else if let Some(fr) = stack.pop() {
                let key = v.first().and_then(|s| parse_num_hex(s)).unwrap_or(0);
                let ptr = v.get(1).cloned().unwrap_or_default();
                let cls = cfg
                    .kind_class
                    .get(&fr.kind)
                    .cloned()
                    .unwrap_or_else(|| "tmp".to_string());
                let inl_s = inl.last().map(|(nm, cnt)| format!("{}#{}", nm, cnt));
                let phase = if f.optidx.is_some() {
                    "opt"
                } else if !inl.is_empty() {
                    "inline"
                } else {
                    "reader"
                };
                let user = !uvar.is_empty();
                let (base, off) = if let Some((bp, boff)) = equiv.last() {
                    (live.get(bp).copied(), Some(*boff))
                } else {
                    (None, None)
                };
                let hph = if cls == "hash" && has_hsh {
                    Some(if hsh_w != 0 && hsh_a != 0 {
                        "assign".to_string()
                    } else if hsh_w != 0 {
                        "walk".to_string()
                    } else {
                        "later".to_string()
                    })
                } else {
                    None
                };
                let si = f.syms.len();
                let ev_idx = f.events.len();
                let sym = RawSym {
                    idx: ev_idx,
                    cls,
                    kind: fr.kind,
                    key,
                    ptr: ptr.clone(),
                    name: None,
                    creator: fr.cr,
                    line: fr.line,
                    inl: inl_s,
                    base,
                    off,
                    phase: phase.to_string(),
                    freed: None,
                    user,
                    ssr: None,
                    fe: None,
                    hph,
                };
                live.insert(ptr, si);
                bykey.insert(key, si);
                f.syms.push(sym);
                f.events.push(RawEv::Alloc(si));
            }
        } else if matches!(hk, "free" | "free2" | "free3" | "free4" | "free5") {
            let k = v.first().and_then(|s| parse_num_hex(s)).unwrap_or(0);
            let cls = if cfg.free_by == "kind" {
                let fv = v.get(1).and_then(|s| parse_num_hex(s)).map(|x| x & 0xff);
                if fv == Some(3) {
                    Some("tmp".to_string())
                } else {
                    Some("frame".to_string())
                }
            } else if cfg.free_by == "kindmap" {
                match v.get(1).and_then(|s| parse_num_hex(s)) {
                    Some(x) => cfg
                        .free_map
                        .get(&(x & 0xff))
                        .cloned()
                        .or_else(|| Some(cfg.free_default.clone())),
                    None => Some(cfg.free_default.clone()),
                }
            } else {
                let x = v.get(1).and_then(|s| parse_num_hex(s));
                match x {
                    Some(0) => Some("tmp".to_string()),
                    Some(1) | Some(2) => Some("frame".to_string()),
                    Some(4) | Some(5) => Some("glob".to_string()),
                    Some(6) | Some(7) | Some(8) => Some("other".to_string()),
                    _ => None,
                }
            };
            f.events.push(RawEv::Free {
                key: k,
                cls,
                site: hd[1].to_string(),
            });
            if let Some(si) = bykey.remove(&k) {
                let ptr = f.syms[si].ptr.clone();
                f.syms[si].freed = Some(f.events.len() - 1);
                live.remove(&ptr);
            }
        } else if hk == "uservar" {
            if ent {
                let nm = v.first().and_then(|s| parse_str_tok(s));
                let ssr = v.get(1).cloned().unwrap_or_default();
                let fek = v.get(2).cloned().unwrap_or_else(|| "?".to_string());
                uvar.push((nm, ssr, fek));
            } else if let Some((nm, ssr, fek)) = uvar.pop() {
                if let Some(&si) = v.first().and_then(|p| live.get(p)) {
                    if f.syms[si].name.is_none() {
                        let resolved = nm
                            .filter(|s| !s.is_empty())
                            .or_else(|| parse_num_hex(&fek).map(|n| format!("$T{}", n)));
                        f.syms[si].name = resolved;
                        f.syms[si].ssr = Some(ssr);
                    }
                }
            }
        } else if hk == "equiv" {
            if ent {
                let mut off = v.get(2).and_then(|s| parse_num_hex(s)).unwrap_or(0);
                if cfg.equiv_rel {
                    if let Some(root_off) = v.get(3).and_then(|s| parse_num_hex(s)) {
                        off = s32(off - root_off);
                    }
                }
                equiv.push((v.get(1).cloned().unwrap_or_default(), off));
            } else if equiv.pop().is_some() {
                if let Some(&si) = v.first().and_then(|p| live.get(p)) {
                    if let (Some(t), Some(sz)) = (
                        v.get(1).and_then(|s| parse_num_hex(s)),
                        v.get(2).and_then(|s| parse_num_hex(s)),
                    ) {
                        f.syms[si].fe = Some(format!("{:x}/{}", t & 0xffff, sz));
                    }
                }
            }
        } else if hk == "equivp" {
            if let Some(&si) = v.first().and_then(|p| live.get(p)) {
                if f.syms[si].base.is_none() {
                    f.syms[si].base = v.get(1).and_then(|p| live.get(p)).copied();
                    f.syms[si].off = Some(v.get(2).and_then(|s| parse_num_hex(s)).unwrap_or(0));
                    if let (Some(t), Some(sz)) = (
                        v.get(3).and_then(|s| parse_num_hex(s)),
                        v.get(4).and_then(|s| parse_num_hex(s)),
                    ) {
                        f.syms[si].fe = Some(format!("{:x}/{}", t & 0xffff, sz));
                    }
                }
            }
        } else if hk == "splice" || hk == "getinl" {
            if ent {
                let nm = v
                    .first()
                    .and_then(|s| parse_str_tok(s))
                    .unwrap_or_else(|| "?".to_string());
                if hk == "getinl" || !counts.contains_key(&nm) {
                    let c = counts.entry(nm.clone()).or_insert(0);
                    *c += 1;
                }
                let cnt = counts[&nm];
                let line = v
                    .get(1)
                    .and_then(|s| parse_num_hex(s))
                    .map(|x| x & 0xffff)
                    .unwrap_or(0);
                inl.push((nm.clone(), cnt));
                f.events.push(RawEv::Inl {
                    tag: if hk == "getinl" { "inl+" } else { "spl+" },
                    name: nm,
                    cnt,
                    line,
                });
            } else if inl.pop().is_some() {
                f.events.push(RawEv::InlEnd(if hk == "getinl" {
                    "inl-"
                } else {
                    "spl-"
                }));
            }
        } else if hk == "read" {
            f.events
                .push(RawEv::Mark(if ent { "read" } else { "read-end" }));
        } else if hk == "opt" {
            if f.name.is_none() {
                f.name = v.first().and_then(|s| parse_str_tok(s));
                f.line0 = v.get(1).and_then(|s| parse_num_hex(s)).unwrap_or(0);
            }
            if f.optidx.is_none() {
                f.optidx = Some(f.events.len());
            }
            nopt += 1;
            wrec.clear();
            f.events.push(RawEv::Mark("OptFuncExpr"));
        } else if hk == "gc" {
            f.events.push(RawEv::Mark("GC"));
        } else if hk == "hshwalk" || hk == "hshasg" {
            if hk == "hshwalk" {
                hsh_w = (hsh_w + if ent { 1 } else { -1 }).max(0);
                f.events.push(RawEv::Mark(if ent {
                    "HshBuildTable"
                } else {
                    "HshBuildTable-end"
                }));
            } else {
                hsh_a = (hsh_a + if ent { 1 } else { -1 }).max(0);
            }
        } else if hk == "pool" && !ent {
            if let Some(pv) = v.first().and_then(|s| parse_num_hex(s)) {
                f.events.push(RawEv::Pool(pv));
            }
        } else if hk == "sort" {
            if ent {
                let mut pre = Vec::new();
                for (k, j) in [(0usize, 1usize), (1usize, 5usize)] {
                    if v.len() >= j + 4 {
                        let mut row = Vec::with_capacity(5);
                        for x in &v[j..j + 4] {
                            row.push(parse_num_hex(x));
                        }
                        row.push(v.get(9 + k).and_then(|x| parse_num_hex(x)));
                        pre.push(row);
                    }
                }
                let ret = v
                    .first()
                    .and_then(|s| parse_num_hex(s))
                    .map(|x| (x as u64).wrapping_sub(delta) & 0xffff_ffff)
                    .unwrap_or(0);
                sorts_stack.push((ret, pre));
            } else if sorts_stack
                .last()
                .map_or(false, |(r, _)| *r == cfg.sort_ret)
            {
                let mut pre = sorts_stack.pop().unwrap().1;
                let mut ops = Vec::new();
                for j in [2usize, 7usize] {
                    if j + 5 > v.len() {
                        break;
                    }
                    let Some(kraw) = parse_num_hex(&v[j]) else {
                        break;
                    };
                    let kind = cfg.tkind(Some(kraw & 0xff)).unwrap();
                    let w = parse_num_hex(&v[j + 1]);
                    let key = parse_num_hex(&v[j + 2]);
                    let skind = parse_num_hex(&v[j + 3]).and_then(|s| cfg.tkind(Some(s & 0xff)));
                    let skey = parse_num_hex(&v[j + 4]);
                    let leaf = if kind == 1 || kind == 2 { key } else { None };
                    let sub = if kind == 13 && matches!(skind, Some(x) if (x & 0xff) == 1 || (x & 0xff) == 2)
                    {
                        skey
                    } else {
                        None
                    };
                    let mut op = RawSortOp {
                        kind,
                        w,
                        key: leaf,
                        dkey: sub,
                        dkey2: None,
                        sym: leaf.and_then(|k| bykey.get(&k).copied()),
                        dsym: sub.and_then(|k| bykey.get(&k).copied()),
                        dsym2: None,
                        mem: None,
                        mem2: None,
                        b2: None,
                        nth: false,
                        tree: None,
                        wt: None,
                    };
                    if cfg.mem_src
                        && kind == 6
                        && matches!(skind, Some(1) | Some(2))
                        && skey.is_some()
                    {
                        let sk = skey.unwrap();
                        let dv = if cfg.sort_disp && v.len() > 13 {
                            v.get(12 + ops.len()).and_then(|s| parse_num_hex(s)).map(s32)
                        } else {
                            None
                        };
                        let q = dv.is_none();
                        op.mem = Some((sk, dv, bykey.get(&sk).copied(), q));
                    }
                    if let Some(q) = pre.iter().position(|row| {
                        row[1].map_or(false, |pk| (pk & 0xff) == kind) && row[0] == w
                    }) {
                        let row = pre.remove(q);
                        if kind == 6 {
                            if let Some(pb) = row[2] {
                                op.mem = Some((pb, row[3], bykey.get(&pb).copied(), false));
                            }
                        }
                        if kind == 13 {
                            op.b2 = row[4];
                        }
                    }
                    ops.push(op);
                }

                const DEF_FIELDS: usize = 18;
                if v.len() >= 14 + 2 * DEF_FIELDS && ops.len() >= 2 {
                    let leaf_of = |lk_raw: Option<i64>, lkey: Option<i64>, lw: Option<i64>| -> RawTree {
                        let lk = lk_raw.and_then(|k| cfg.tkind(Some(k & 0xff)));
                        if !matches!(lk, Some(1) | Some(2)) {
                            return RawTree::Leaf {
                                key: None,
                                sym: None,
                            };
                        }
                        let mut s = lkey.and_then(|k| bykey.get(&k).copied());
                        let lo = lw.map(|x| x & 0xffff);
                        if let Some(lov) = lo {
                            let ok = s.map_or(false, |si| {
                                sym_g(&f.syms[si].cls, f.syms[si].key) == lov
                            });
                            if !ok {
                                let hits: Vec<usize> = bykey
                                    .values()
                                    .copied()
                                    .filter(|&si| {
                                        (f.syms[si].cls == "frame" || f.syms[si].cls == "glob")
                                            && h16(f.syms[si].key) == lov
                                    })
                                    .collect();
                                s = if hits.len() == 1 { Some(hits[0]) } else { None };
                            }
                        }
                        let rk = s.map(|si| f.syms[si].key).or(lkey);
                        RawTree::Leaf { key: rk, sym: s }
                    };
                    let mk_node = |opv: Option<i64>, args: Vec<RawTree>, tkey: Option<i64>, more: bool, sev: Option<usize>| -> RawTree {
                        let c = opv
                            .map(|ov| (ov - cfg.hash_op0) & 0xffff)
                            .unwrap_or(0);
                        RawTree::Node {
                            op: cfg.opn(opv),
                            c,
                            t: tkey,
                            args,
                            more,
                            sev,
                        }
                    };

                    for idx_o in 0..2 {
                        let j0 = 14 + idx_o * DEF_FIELDS;
                        let o = &ops[idx_o];
                        if (o.kind != 1 && o.kind != 2)
                            || o.sym.map_or(true, |si| {
                                f.syms[si].cls != "tmp" && f.syms[si].cls != "hash"
                            })
                        {
                            continue;
                        }
                        let d: Vec<Option<i64>> = v[j0..j0 + DEF_FIELDS]
                            .iter()
                            .map(|x| parse_num_hex(x))
                            .collect();
                        let (dop, sk, skey, sw, iop) = (d[0], d[1], d[2], d[3], d[4]);
                        if cfg.opn(dop).as_deref() != Some("OPARG") {
                            continue;
                        }
                        let tree = if cfg.opn(iop).as_deref() == Some("OPINTRINSIC") && skey.is_some()
                        {
                            let mut args = Vec::with_capacity(2);
                            for aj in [5usize, 11usize] {
                                let (ak, akey, adop, ask, askey, asw) =
                                    (d[aj], d[aj + 1], d[aj + 2], d[aj + 3], d[aj + 4], d[aj + 5]);
                                if cfg.opn(adop).as_deref() == Some("OPARG") {
                                    args.push(mk_node(
                                        adop,
                                        vec![leaf_of(ask, askey, asw)],
                                        akey,
                                        false,
                                        None,
                                    ));
                                } else {
                                    args.push(leaf_of(ak, akey, None));
                                }
                            }
                            let mut tks = Vec::new();
                            let mut all_some = true;
                            for a in &args {
                                if let Some(tk) = a.tkey() {
                                    if !tks.contains(&tk) {
                                        tks.push(tk);
                                    }
                                } else {
                                    all_some = false;
                                }
                            }
                            tks.sort_unstable();
                            let sev = if all_some { bykeys.get(&tks).copied() } else { None };
                            if let Some(sv) = sev {
                                if let RawEv::Sort { ops: ref sops, .. } = f.events[sv] {
                                    for a in &mut args {
                                        if let Some(atk) = a.tkey() {
                                            if let Some(p) =
                                                sops.iter().find(|p| p.key == Some(atk))
                                            {
                                                if let Some(ref pt) = p.tree {
                                                    *a = pt.clone();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let inner = mk_node(iop, args, skey, d[17].is_some(), sev);
                            Some(mk_node(dop, vec![inner], o.key, false, None))
                        } else {
                            Some(mk_node(dop, vec![leaf_of(sk, skey, sw)], o.key, false, None))
                        };
                        ops[idx_o].tree = tree;
                    }
                }

                let opn = v
                    .first()
                    .and_then(|s| parse_str_tok(s))
                    .or_else(|| parse_num_hex(v.first().map(|s| s.as_str()).unwrap_or("?"))
                        .and_then(|n| cfg.opnames.get(&format!("{:x}", n)).cloned()))
                    .unwrap_or_else(|| format!("op{}", v.first().map(|s| s.as_str()).unwrap_or("")));
                let line = v
                    .get(1)
                    .and_then(|s| parse_num_hex(s))
                    .map(|x| x & 0xffff)
                    .unwrap_or(0);
                let mut okeys = Vec::new();
                let all_keys = ops.iter().all(|o| {
                    if let Some(k) = o.key {
                        if !okeys.contains(&k) {
                            okeys.push(k);
                        }
                        true
                    } else {
                        false
                    }
                });
                okeys.sort_unstable();
                let ev_idx = f.events.len();
                let is_pair = ops.len() == 2;
                f.events.push(RawEv::Sort {
                    pass: nopt,
                    opn,
                    line,
                    ops,
                });
                if all_keys {
                    bykeys.insert(okeys, ev_idx);
                }
                pend_ev = Some(ev_idx);
                let _ = is_pair;
            } else {
                sorts_stack.pop();
            }
        } else if hk == "sort3" {
            if let Some(ev_i) = pend_ev {
                if let RawEv::Sort { ref mut ops, .. } = f.events[ev_i] {
                    if ops.len() == 2 {
                        let mut vals: Vec<Option<i64>> =
                            v.iter().map(|s| parse_num_hex(s)).collect();
                        vals.resize(vals.len() + 12, None);
                        for slice in [
                            [vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]],
                            [vals[7], vals[8], vals[9], vals[10], None, None, None],
                        ] {
                            let (Some(kr), Some(w)) = (slice[0], slice[1]) else {
                                break;
                            };
                            let kind = cfg.tkind(Some(kr & 0xff)).unwrap();
                            let skind = slice[3].and_then(|s| cfg.tkind(Some(s & 0xff)));
                            if !matches!(kind, 1 | 2 | 6 | 7 | 8 | 9 | 13 | 3 | 4 | 5) {
                                break;
                            }
                            let key = slice[2];
                            let mut o = RawSortOp {
                                kind,
                                w: Some(w),
                                key: if kind == 1 || kind == 2 { key } else { None },
                                dkey: None,
                                dkey2: None,
                                sym: if (kind == 1 || kind == 2) && key.is_some() {
                                    bykey.get(&key.unwrap()).copied()
                                } else {
                                    None
                                },
                                dsym: None,
                                dsym2: None,
                                mem: None,
                                mem2: None,
                                b2: None,
                                nth: true,
                                tree: None,
                                wt: None,
                            };
                            if kind == 13
                                && matches!(skind, Some(x) if (x & 0xff) == 1 || (x & 0xff) == 2)
                                && slice[4].is_some()
                            {
                                let skey = slice[4].unwrap();
                                o.dkey = Some(skey);
                                o.dsym = bykey.get(&skey).copied();
                            }
                            if kind == 6 && slice[5].is_some() {
                                let mb = slice[5].unwrap();
                                o.mem = Some((mb, slice[6], bykey.get(&mb).copied(), false));
                            }
                            ops.push(o);
                        }
                        if let Some(k5) = vals[11] {
                            if ops.len() == 4 {
                                ops.push(RawSortOp {
                                    kind: cfg.tkind(Some(k5 & 0xff)).unwrap(),
                                    w: None,
                                    key: None,
                                    dkey: None,
                                    dkey2: None,
                                    sym: None,
                                    dsym: None,
                                    dsym2: None,
                                    mem: None,
                                    mem2: None,
                                    b2: None,
                                    nth: true,
                                    tree: None,
                                    wt: None,
                                });
                            }
                        }
                    }
                }
            }
        } else if hk == "sortx" && !ent {
            const WT_AT: usize = 12;
            const WT_FIELDS: usize = 69;
            const WT_SRC: usize = 16;

            if v.len() >= WT_AT + WT_FIELDS {
                let x: Vec<Option<i64>> = v[WT_AT..WT_AT + WT_FIELDS]
                    .iter()
                    .map(|s| parse_num_hex(s))
                    .collect();
                let mut rec_node_idx: Option<usize> = None;
                if let (Some(ptr), _, Some(kr), Some(w)) = (x[0], x[1], x[2], x[3]) {
                    if ptr != 0 {
                        let opc = x[1];
                        let kind = cfg.tkind(Some(kr & 0xff)).unwrap();
                        let mut srcs = Vec::new();
                        for si in 0..4 {
                            let s = &x[4 + WT_SRC * si..4 + WT_SRC * (si + 1)];
                            if s[0].unwrap_or(0) == 0 {
                                break;
                            }
                            srcs.push(s.to_vec());
                        }
                        let wt_leaf = |lk: i64, key: Option<i64>, skb: Option<i64>, lw: Option<i64>, wnodes: &mut Vec<RawWNode>| -> usize {
                            let sym_opt = key.and_then(|k| bykey.get(&k).copied());
                            let idx = wnodes.len();
                            if let Some(sym_i) = sym_opt {
                                let fn_name = if lk == 3 {
                                    "fold"
                                } else if skb.map_or(false, |b| (b & 0xff) == 3) {
                                    "t6"
                                } else {
                                    "h16"
                                };
                                wnodes.push(RawWNode::Sym {
                                    s: sym_i,
                                    f: fn_name.to_string(),
                                    w: lw,
                                    ok: false,
                                    kd: false,
                                });
                            } else {
                                wnodes.push(RawWNode::Unk { w: lw });
                            }
                            idx
                        };
                        let wt_ref = |ptr_v: Option<i64>, rw: Option<i64>, wrec: &HashMap<i64, usize>, wnodes: &mut Vec<RawWNode>| -> usize {
                            if let Some(pv) = ptr_v.filter(|&p| p != 0) {
                                if let Some(&ri) = wrec.get(&pv) {
                                    if rw.map_or(true, |wval| wnodes[ri].w() == Some(wval)) {
                                        return ri;
                                    }
                                }
                            }
                            let idx = wnodes.len();
                            wnodes.push(RawWNode::Unk { w: rw });
                            idx
                        };

                        let nid = if kind < 13 || srcs.is_empty() || opc.is_none() {
                            let idx = f.wnodes.len();
                            f.wnodes.push(RawWNode::Unk { w: Some(w) });
                            idx
                        } else {
                            let opcv = opc.unwrap();
                            let c_val = ((opcv & 0xffff) - cfg.wt_op0) & 0xffff;
                            let mut children = Vec::with_capacity(srcs.len());
                            for s in srcs {
                                let (p_s, k_r, pw, popc, key, skb, sdef, _c28, _base, bk_r, bkey, bskb, bsdef, disp, ik_r, isdef) =
                                    (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]);
                                let k = k_r.and_then(|v| cfg.tkind(Some(v & 0xff)));
                                let bk = bk_r.and_then(|v| cfg.tkind(Some(v & 0xff)));
                                let ik = ik_r.and_then(|v| cfg.tkind(Some(v & 0xff)));
                                let ch_id = if matches!(k, Some(1) | Some(2)) {
                                    if sdef.unwrap_or(0) != 0 {
                                        wt_ref(sdef, pw, &wrec, &mut f.wnodes)
                                    } else {
                                        wt_leaf(k.unwrap(), key, skb, pw, &mut f.wnodes)
                                    }
                                } else if k == Some(3) {
                                    wt_leaf(3, key, skb, pw, &mut f.wnodes)
                                } else if matches!(k, Some(5) | Some(6)) {
                                    if cfg.wt_idx == "both"
                                        && matches!(bk, Some(1) | Some(2))
                                        && bsdef.unwrap_or(0) != 0
                                    {
                                        if ik.is_none()
                                            || (matches!(ik, Some(1) | Some(2))
                                                && isdef.unwrap_or(0) != 0)
                                        {
                                            wt_ref(bsdef, pw, &wrec, &mut f.wnodes)
                                        } else {
                                            let id = f.wnodes.len();
                                            f.wnodes.push(RawWNode::Unk { w: pw });
                                            id
                                        }
                                    } else if matches!(bk, Some(1) | Some(2))
                                        && bsdef.unwrap_or(0) != 0
                                    {
                                        wt_ref(bsdef, pw, &wrec, &mut f.wnodes)
                                    } else if cfg.wt_idx != "both"
                                        && matches!(ik, Some(1) | Some(2))
                                        && isdef.unwrap_or(0) != 0
                                    {
                                        wt_ref(isdef, pw, &wrec, &mut f.wnodes)
                                    } else if matches!(bk, Some(1) | Some(2) | Some(3))
                                        && popc.is_some()
                                        && disp.is_some()
                                    {
                                        let dv = disp.unwrap();
                                        let c_m = (((s32(dv) >> 16) ^ (dv & 0xffff))
                                            + (popc.unwrap() & 0xffff)
                                            - cfg.wt_op0)
                                            & 0xffff;
                                        let inner = wt_leaf(
                                            bk.unwrap(),
                                            bkey,
                                            bskb,
                                            None,
                                            &mut f.wnodes,
                                        );
                                        let id = f.wnodes.len();
                                        f.wnodes.push(RawWNode::Mem {
                                            c: c_m,
                                            a: inner,
                                            w: pw,
                                            ok: false,
                                            kd: false,
                                        });
                                        id
                                    } else {
                                        let id = f.wnodes.len();
                                        f.wnodes.push(RawWNode::Unk { w: pw });
                                        id
                                    }
                                } else if matches!(k, Some(4 | 7 | 8 | 9 | 10 | 11 | 12)) {
                                    let id = f.wnodes.len();
                                    f.wnodes.push(RawWNode::Fix {
                                        w: pw,
                                        ok: false,
                                        kd: false,
                                    });
                                    id
                                } else if k.map_or(false, |kv| kv >= 13) {
                                    wt_ref(p_s, pw, &wrec, &mut f.wnodes)
                                } else {
                                    let id = f.wnodes.len();
                                    f.wnodes.push(RawWNode::Unk { w: pw });
                                    id
                                };
                                children.push(ch_id);
                            }
                            let id = f.wnodes.len();
                            f.wnodes.push(RawWNode::Op {
                                c: c_val,
                                a: children,
                                w: Some(w),
                                srt: pend_ev.is_some(),
                                k: kind,
                                op: opcv & 0xffff,
                                more: x[4 + 4 * WT_SRC].unwrap_or(0) != 0,
                                ok: false,
                                kd: false,
                            });
                            id
                        };
                        check_wn(&mut f.wnodes, &f.syms, nid);
                        wrec.insert(ptr, nid);
                        rec_node_idx = Some(nid);
                    }
                }
                if let Some(ev_i) = pend_ev.take() {
                    if let RawEv::Sort { ref mut ops, .. } = f.events[ev_i] {
                        if let Some(nid) = rec_node_idx {
                            if let RawWNode::Op { ref a, .. } = f.wnodes[nid] {
                                for (o, &ch) in ops.iter_mut().zip(a.iter()) {
                                    o.wt = Some(ch);
                                }
                            }
                        }
                        sortx_srcs(ops, &v, cfg, &bykey);
                    }
                }
            } else if let Some(ev_i) = pend_ev.take() {
                if let RawEv::Sort { ref mut ops, .. } = f.events[ev_i] {
                    sortx_srcs(ops, &v, cfg, &bykey);
                }
            }
        }
    }

    for f in &mut funcs {
        name_syms(f, cfg);
    }
    funcs
}

fn sortx_srcs(
    ops: &mut [RawSortOp],
    v: &[String],
    cfg: &BuildSymCfg,
    bykey: &HashMap<i64, usize>,
) {
    for (oi, o) in ops.iter_mut().enumerate().take(2) {
        if o.kind != 13 {
            continue;
        }
        let j = oi * 6;
        if j + 6 > v.len() {
            continue;
        }
        let sk = parse_num_hex(&v[j]).and_then(|x| cfg.tkind(Some(x & 0xff))).map(|x| x & 0xff);
        let key = parse_num_hex(&v[j + 1]);
        let base = parse_num_hex(&v[j + 2]);
        let disp = parse_num_hex(&v[j + 3]);
        let sk2 = parse_num_hex(&v[j + 4])
            .and_then(|x| cfg.tkind(Some(x & 0xff)))
            .map(|x| x & 0xff);
        let key2 = parse_num_hex(&v[j + 5]);

        if matches!(sk2, Some(1) | Some(2)) {
            if let Some(k2) = key2 {
                o.dkey2 = Some(k2);
                o.dsym2 = bykey.get(&k2).copied();
            }
        } else if sk2 == Some(6) {
            if let Some(b2) = o.b2 {
                o.mem2 = Some((b2, bykey.get(&b2).copied()));
            }
        }
        if matches!(sk, Some(1) | Some(2)) {
            if let Some(k) = key {
                o.dkey = Some(k);
                o.dsym = bykey.get(&k).copied();
            }
        } else if sk == Some(6) {
            if let Some(b) = base {
                o.mem = Some((b, disp, bykey.get(&b).copied(), disp.is_none()));
            }
        }
    }
}

fn name_syms(f: &mut RawFunc, cfg: &BuildSymCfg) {
    let mut nopt = 0usize;
    for si in 0..f.syms.len() {
        if f.syms[si].phase == "opt" {
            nopt += 1;
        }
        if f.syms[si].name.is_some() {
            continue;
        }
        let base_name = f.syms[si]
            .base
            .and_then(|bi| f.syms[bi].name.clone());
        let nm = if f.syms[si].phase == "opt" && base_name.is_none() {
            format!("$o{}", nopt)
        } else if let Some(bn) = base_name {
            let off = f.syms[si].off.unwrap_or(0);
            let mut res = format!("{}+{}", bn, off);
            if let Some(ref fe) = f.syms[si].fe {
                if let Some(ty_hex) = fe.split('/').next() {
                    if let Ok(ty) = i64::from_str_radix(ty_hex, 16) {
                        res.push('.');
                        res.push_str(&cfg.tyname(ty));
                    }
                }
            }
            res
        } else if f.syms[si].cls == "frame" {
            format!("$f{}", f.syms[si].key)
        } else if f.syms[si].cls == "glob" {
            format!("$g{}", f.syms[si].key)
        } else {
            format!("$t{}", f.syms[si].key)
        };
        f.syms[si].name = Some(nm);
    }
    for si in 0..f.syms.len() {
        let is_tmp_nm = f.syms[si]
            .name
            .as_deref()
            .map_or(false, |s| s.starts_with('$'));
        if is_tmp_nm {
            if let Some(bi) = f.syms[si].base {
                if let Some(ref bn) = f.syms[bi].name {
                    if !bn.starts_with('$') {
                        f.syms[si].name = Some(format!(
                            "{}+{}",
                            bn,
                            f.syms[si].off.unwrap_or(0)
                        ));
                    }
                }
            }
        }
    }
}

fn parse_trace_text(
    text: &str,
    cfg: &BuildSymCfg,
    img: &ImgTable,
    func_pat: &str,
) -> Vec<RawFunc> {
    let lines: Vec<&str> = text.lines().collect();
    if !lines.iter().any(|ln| ln.starts_with("# thread ")) {
        let numbered: Vec<(usize, &str)> = lines.iter().copied().enumerate().collect();
        let sel = select_lines(&numbered, cfg, func_pat);
        return parse_group(&sel, cfg, img);
    }
    let mut head: Vec<(usize, &str)> = Vec::new();
    let mut groups: HashMap<String, Vec<(usize, &str)>> = HashMap::new();
    let mut thr = "0".to_string();
    for (i, &ln) in lines.iter().enumerate() {
        if let Some(rest) = ln.strip_prefix("# thread ") {
            thr = rest.split_whitespace().next().unwrap_or("0").to_string();
        } else if ln.starts_with("# c2trace base ") {
            head.push((i, ln));
        } else {
            groups.entry(thr.clone()).or_default().push((i, ln));
        }
    }
    let mut funcs = Vec::new();
    for (_, g) in groups {
        let mut combined = head.clone();
        combined.extend(g);
        let sel = select_lines(&combined, cfg, func_pat);
        funcs.extend(parse_group(&sel, cfg, img));
    }
    funcs.sort_by_key(|f| f.order);
    funcs
}

fn tree_to_json(t: &RawTree) -> Value {
    match t {
        RawTree::Leaf { key, sym } => json!({ "key": key, "sym": sym }),
        RawTree::Node {
            op,
            c,
            t: tk,
            args,
            more,
            sev,
        } => json!({
            "op": op,
            "c": c,
            "t": tk,
            "args": args.iter().map(tree_to_json).collect::<Vec<_>>(),
            "more": more,
            "sev": sev,
        }),
    }
}

fn emit_wn(
    raw_wnodes: &[RawWNode],
    id: usize,
    out_wn: &mut Vec<Value>,
    wix: &mut HashMap<usize, usize>,
) -> usize {
    if let Some(&idx) = wix.get(&id) {
        return idx;
    }
    let mut obj = Map::new();
    let node = &raw_wnodes[id];
    if !(node.ok() && node.kd()) {
        obj.insert(
            "t".to_string(),
            json!(if node.ok() { "fix" } else { "unk" }),
        );
        obj.insert("w".to_string(), json!(node.w()));
    } else {
        match node {
            RawWNode::Sym { s, f, w, .. } => {
                obj.insert("t".to_string(), json!("sym"));
                obj.insert("w".to_string(), json!(w));
                obj.insert("s".to_string(), json!(s));
                obj.insert("f".to_string(), json!(f));
            }
            RawWNode::Mem { c, a, w, .. } => {
                let ca = emit_wn(raw_wnodes, *a, out_wn, wix);
                obj.insert("t".to_string(), json!("mem"));
                obj.insert("w".to_string(), json!(w));
                obj.insert("c".to_string(), json!(c));
                obj.insert("a".to_string(), json!([ca]));
            }
            RawWNode::Op {
                c,
                a,
                w,
                srt,
                k,
                op,
                ..
            } => {
                let ca: Vec<usize> = a
                    .iter()
                    .map(|&ch| emit_wn(raw_wnodes, ch, out_wn, wix))
                    .collect();
                obj.insert("t".to_string(), json!("op"));
                obj.insert("w".to_string(), json!(w));
                obj.insert("c".to_string(), json!(c));
                obj.insert("a".to_string(), json!(ca));
                if *srt {
                    obj.insert("srt".to_string(), json!(1));
                }
                obj.insert("k".to_string(), json!(k));
                obj.insert("op".to_string(), json!(op));
            }
            RawWNode::Fix { w, .. } => {
                obj.insert("t".to_string(), json!("fix"));
                obj.insert("w".to_string(), json!(w));
            }
            RawWNode::Unk { w } => {
                obj.insert("t".to_string(), json!("unk"));
                obj.insert("w".to_string(), json!(w));
            }
        }
    }
    if node.ok() {
        obj.insert("ok".to_string(), json!(1));
    }
    if node.kd() && node.ok() {
        obj.insert("kd".to_string(), json!(1));
    }
    let out_idx = out_wn.len();
    wix.insert(id, out_idx);
    out_wn.push(Value::Object(obj));
    out_idx
}

fn funcs_to_json(funcs: &[RawFunc]) -> Value {
    let mut out = Vec::with_capacity(funcs.len());
    for f in funcs {
        let mut wn = Vec::new();
        let mut wix = HashMap::new();

        let syms_json: Vec<Value> = f
            .syms
            .iter()
            .map(|s| {
                json!({
                    "idx": s.idx,
                    "cls": s.cls,
                    "kind": s.kind,
                    "key": s.key,
                    "ptr": s.ptr,
                    "name": s.name,
                    "creator": s.creator,
                    "line": s.line,
                    "inl": s.inl,
                    "base": s.base,
                    "off": s.off,
                    "phase": s.phase,
                    "freed": s.freed,
                    "user": if s.user { json!(true) } else { Value::Null },
                    "ssr": s.ssr,
                    "fe": s.fe,
                    "hph": s.hph,
                })
            })
            .collect();

        let mut evs_json = Vec::with_capacity(f.events.len());
        for ev in &f.events {
            let v = match ev {
                RawEv::Alloc(si) => json!(["alloc", si]),
                RawEv::Free { key, cls, site } => json!(["free", key, cls, site]),
                RawEv::Pool(p) => json!(["pool", p]),
                RawEv::Inl {
                    tag,
                    name,
                    cnt,
                    line,
                } => json!([tag, name, cnt, line]),
                RawEv::InlEnd(tag) => json!([tag]),
                RawEv::Mark(m) => json!(["mark", m]),
                RawEv::Sort {
                    pass,
                    opn,
                    line,
                    ops,
                } => {
                    let sops: Vec<Value> = ops
                        .iter()
                        .map(|o| {
                            let mut obj = Map::new();
                            obj.insert("kind".to_string(), json!(o.kind));
                            obj.insert("w".to_string(), json!(o.w));
                            obj.insert("key".to_string(), json!(o.key));
                            obj.insert("dkey".to_string(), json!(o.dkey));
                            obj.insert("op".to_string(), Value::Null);
                            obj.insert("sym".to_string(), json!(o.sym));
                            obj.insert("dsym".to_string(), json!(o.dsym));
                            if let Some(dk2) = o.dkey2 {
                                obj.insert("dkey2".to_string(), json!(dk2));
                            }
                            if let Some(ds2) = o.dsym2 {
                                obj.insert("dsym2".to_string(), json!(ds2));
                            }
                            if let Some((bkey, dv, bsym, disp_q)) = o.mem {
                                let dval = if disp_q {
                                    json!("?")
                                } else {
                                    json!(dv)
                                };
                                obj.insert("mem".to_string(), json!([bkey, dval, bsym]));
                            }
                            if let Some((bkey, bsym)) = o.mem2 {
                                obj.insert("mem2".to_string(), json!([bkey, Value::Null, bsym]));
                            }
                            if o.nth {
                                obj.insert("nth".to_string(), json!(true));
                            }
                            if let Some(ref tr) = o.tree {
                                obj.insert("tree".to_string(), tree_to_json(tr));
                            }
                            if let Some(wt_id) = o.wt {
                                let wid = emit_wn(&f.wnodes, wt_id, &mut wn, &mut wix);
                                obj.insert("wt".to_string(), json!(wid));
                            }
                            Value::Object(obj)
                        })
                        .collect();
                    json!(["sort", pass, opn, line, sops])
                }
            };
            evs_json.push(v);
        }

        let mut fobj = Map::new();
        fobj.insert("name".to_string(), json!(f.name));
        fobj.insert("optidx".to_string(), json!(f.optidx));
        fobj.insert("line0".to_string(), json!(f.line0));
        fobj.insert("syms".to_string(), Value::Array(syms_json));
        fobj.insert("events".to_string(), Value::Array(evs_json));
        fobj.insert("imms".to_string(), json!([]));
        fobj.insert("orders".to_string(), json!([]));
        if !wn.is_empty() {
            fobj.insert("wn".to_string(), Value::Array(wn));
        }
        out.push(Value::Object(fobj));
    }
    Value::Array(out)
}

/// Pure-Rust `symkeys export` (using `c2scope trace run` + `trim`, zero Python).
pub fn export_from_src(
    src_path: &Path,
    func_pat: &str,
    cl_args: &[String],
    trim: bool,
    c2_build: Option<&str>,
) -> Result<Value, String> {
    let env_b = std::env::var("C2_BUILD").unwrap_or_default();
    let sel = match c2_build.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s,
        None if !env_b.trim().is_empty() => env_b.trim(),
        None => "17.00",
    };
    let b = Build::try_select(Some(sel))?;
    let cfg = BuildSymCfg::from_build(&b);
    let img = ImgTable::load(&b);

    let src_abs = crate::conv::abs_no_unc_path(src_path);
    let tmp_dir = std::env::temp_dir().join(format!("f4pred_sym_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("export: mkdir {}: {}", tmp_dir.display(), e))?;

    let mut trace_src = src_abs.clone();
    let mut full_cl: Vec<String> = Vec::new();
    if trim && !func_pat.is_empty() && !func_pat.starts_with('~') {
        if let Ok(bytes) = std::fs::read(&src_abs) {
            let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
            if let Some((lo, hi)) = find_func_span(&text, func_pat) {
                if let Some((plan, _, _)) = build_trim_plan(&text, lo, hi, Some(&src_abs)) {
                    let trimmed = plan.make(&text);
                    let p = tmp_dir.join("src").join(
                        src_abs
                            .file_name()
                            .unwrap_or_else(|| std::ffi::OsStr::new("unit.cpp")),
                    );
                    if let Some(parent) = p.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&p, trimmed.as_bytes()).is_ok() {
                        if let Some(sdir) = src_abs.parent() {
                            full_cl.push(format!("/I{}", sdir.display()));
                        }
                        trace_src = p;
                    }
                }
            }
        }
    }
    full_cl.extend(cl_args.iter().cloned());

    let exe = std::env::current_exe().map_err(|e| format!("export: current_exe: {}", e))?;
    let meta_path = tmp_dir.join("trace_meta.json");
    let mut cmd = Command::new(exe);
    cmd.args(["c2scope", "trace", "run", "--c2", &b.name, "--out-dir"])
        .arg(&tmp_dir)
        .arg("--json-meta")
        .arg(&meta_path);
    for (_, spec) in &cfg.hooks {
        cmd.arg("--hook").arg(spec);
    }
    cmd.arg(&trace_src).arg("--").args(&full_cl);
    cmd.env("C2_BUILD", &b.name);
    cmd.env("C2TRACE_REMOTE", "0");

    let out = cmd
        .output()
        .map_err(|e| format!("export: trace spawn: {}", e))?;
    let log_path = tmp_dir.join("c2trace.log");
    let meta_val: Option<Value> = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let cl_rc = meta_val
        .as_ref()
        .and_then(|m| m.get("rc"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if !out.status.success() || !log_path.is_file() || (cl_rc != 0 && !log_path.is_file()) {
        let mut msg = String::from_utf8_lossy(&out.stdout).into_owned();
        msg.push_str(&String::from_utf8_lossy(&out.stderr));
        if let Some(cl_out) = meta_val
            .as_ref()
            .and_then(|m| m.get("out"))
            .and_then(|v| v.as_str())
        {
            if !cl_out.trim().is_empty() {
                msg.push_str(cl_out);
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "export: trace failed (rc {:?}, cl_rc {})\n{}",
            out.status.code(),
            cl_rc,
            msg.trim_end()
        ));
    }
    let log_bytes = std::fs::read(&log_path)
        .map_err(|e| format!("export: read {}: {}", log_path.display(), e))?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let log_text = String::from_utf8_lossy(&log_bytes).replace("\r\n", "\n");

    let mut funcs = parse_trace_text(&log_text, &cfg, &img, func_pat);
    if !func_pat.is_empty() && funcs.is_empty() {
        let all = parse_trace_text(&log_text, &cfg, &img, "");
        // r11 item 6: `operator()` (a member-template operator is `??$?R..`), a template or a name a constructor shares
        let names_all: Vec<&str> = all.iter().filter_map(|f| f.name.as_deref()).collect();
        if let Ok(n) = crate::funcname::resolve(func_pat, &names_all, None) {
            let n = n.to_string();
            eprintln!("note: --func {:?} found `{}` by its name token", func_pat, n);
            funcs = all.into_iter().filter(|f| f.name.as_deref() == Some(n.as_str())).collect();
            let _ = sym_label;
            return Ok(funcs_to_json(&funcs));
        }
        let names: Vec<&str> = all.iter().filter_map(|f| f.name.as_deref()).take(5).collect();
        return Err(format!("export: no function matching {:?}{}", func_pat, crate::conv::candidates_tail(0, &names)));
    }
    let _ = sym_label;
    Ok(funcs_to_json(&funcs))
}

pub fn run_export_cmd(argv: &[String]) -> i32 {
    let mut src: Option<String> = None;
    let mut func = String::new();
    let mut out_path: Option<String> = None;
    let mut trim = false;
    let mut c2_build: Option<String> = None;
    let mut cl_args: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            cl_args.extend(argv[i + 1..].iter().cloned());
            break;
        }
        match a {
            "--func" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred export: --func needs a value");
                    return 2;
                }
                func = argv[i].clone();
            }
            "--out" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred export: --out needs a path");
                    return 2;
                }
                out_path = Some(argv[i].clone());
            }
            "--c2" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred export: --c2 needs a value");
                    return 2;
                }
                c2_build = Some(argv[i].clone());
            }
            "--trim" => trim = true,
            _ if a.starts_with('-') => {
                eprintln!("f4pred export: unknown option {}", a);
                return 2;
            }
            _ => src = Some(a.to_string()),
        }
        i += 1;
    }

    let (Some(src_p), Some(out_p)) = (src, out_path) else {
        eprintln!("usage: f4pred export SRC.cpp --func F --out KEYS.json [--trim] [--c2 17.00] [-- CL_ARGS...]");
        return 2;
    };

    match export_from_src(
        Path::new(&src_p),
        &func,
        &cl_args,
        trim,
        c2_build.as_deref(),
    ) {
        Ok(val) => {
            let text = serde_json::to_string(&val).unwrap();
            if let Err(e) = std::fs::write(&out_p, text.as_bytes()) {
                eprintln!("f4pred export: write {}: {}", out_p, e);
                return 1;
            }
            let n = val.as_array().map_or(0, |a| a.len());
            println!("wrote {} ({} functions)", out_p, n);
            0
        }
        Err(e) => {
            eprintln!("f4pred export: {}", e);
            1
        }
    }
}
