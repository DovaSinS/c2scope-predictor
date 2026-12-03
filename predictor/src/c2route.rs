use c2core::listing::{opcodes, Opcode};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize)]
pub struct RouteInfo {
    pub shape: usize,
    pub sib_flips: usize,
    pub comm_diffs: usize,
    pub other_diffs: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct RouteReport {
    pub route: String,
    pub info: RouteInfo,
    pub bag_diff: usize,
    pub truncated_diff: bool,
    pub missing_ops: Vec<String>,
    pub extra_ops: Vec<String>,
    pub fingerprint_rules: Vec<String>,
    pub recommendation: String,
}

struct RouteRegexes {
    stack: Regex,
    xmm: Regex,
    gpr: Regex,
    sib_pair: Regex,
    imm: Regex,
    rip_norm: Regex,
    call_tgt: Regex,
}

fn rx() -> &'static RouteRegexes {
    static RX: OnceLock<RouteRegexes> = OnceLock::new();
    RX.get_or_init(|| RouteRegexes {
        stack: Regex::new(r"\[(?:rsp|rbp)(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\]").unwrap(),
        xmm: Regex::new(r"\b[xy]mm\d+\b").unwrap(),
        gpr: Regex::new(
            r"\b(?:r(?:1[0-5]|[89])[dwb]?|[er]?(?:ax|bx|cx|dx|si|di|bp|sp)|(?:al|bl|cl|dl|ah|bh|ch|dh|sil|dil|bpl|spl))\b",
        )
        .unwrap(),
        sib_pair: Regex::new(r"\[([a-z0-9]+)\s*\+\s*([a-z0-9]+)(?:\s*[+-]\s*[^\]]+)?\]").unwrap(),
        imm: Regex::new(r"^-?(?:0x[0-9a-f]+|\d+)$").unwrap(),
        rip_norm: Regex::new(r"\[rip(?:\s*[+-]\s*0x[0-9a-f]+|\s*->\s*[^\]]+)?\]").unwrap(),
        call_tgt: Regex::new(r"^(?:0x[0-9a-f]+|[^\s\[\]]+)$").unwrap(),
    })
}

pub fn mask_regs(ins: &str) -> String {
    let r = rx();
    let s1 = r.stack.replace_all(ins, "[S]");
    let s2 = r.xmm.replace_all(&s1, "X");
    r.gpr.replace_all(&s2, "R").into_owned()
}

pub fn mask_regs_list(rows: &[String]) -> Vec<String> {
    rows.iter().map(|s| mask_regs(s)).collect()
}

fn is_comm_op(mn: &str) -> bool {
    matches!(
        mn,
        "add"
            | "and"
            | "or"
            | "xor"
            | "imul"
            | "test"
            | "addps"
            | "addpd"
            | "mulps"
            | "mulpd"
            | "minps"
            | "maxps"
            | "minpd"
            | "maxpd"
            | "andps"
            | "andpd"
            | "orps"
            | "orpd"
            | "xorps"
            | "xorpd"
            | "pand"
            | "por"
            | "pxor"
            | "paddb"
            | "paddw"
            | "paddd"
            | "paddq"
            | "pmullw"
            | "pmulld"
            | "pmuludq"
            | "pcmpeqb"
            | "pcmpeqw"
            | "pcmpeqd"
            | "pcmpeqq"
            | "cmpeqps"
    )
}

fn imms(ins: &str) -> Vec<String> {
    let r = rx();
    let Some((_, rest)) = ins.split_once(' ') else {
        return Vec::new();
    };
    let mut out: Vec<String> = rest
        .split(',')
        .map(|o| o.trim())
        .filter(|o| r.imm.is_match(o))
        .map(|o| o.to_string())
        .collect();
    out.sort();
    out
}

pub fn compute_bag_diff_ops(
    orig_nr: &[String],
    mine_nr: &[String],
) -> (usize, Vec<String>, Vec<String>) {
    let mut co_nr: HashMap<&str, usize> = HashMap::new();
    let mut cm_nr: HashMap<&str, usize> = HashMap::new();
    for s in orig_nr {
        *co_nr.entry(s.as_str()).or_insert(0) += 1;
    }
    for s in mine_nr {
        *cm_nr.entry(s.as_str()).or_insert(0) += 1;
    }
    let mut bag_diff = 0usize;
    for (k, &v) in &co_nr {
        let mv = cm_nr.get(k).copied().unwrap_or(0);
        if v > mv {
            bag_diff += v - mv;
        }
    }
    for (k, &v) in &cm_nr {
        let ov = co_nr.get(k).copied().unwrap_or(0);
        if v > ov {
            bag_diff += v - ov;
        }
    }

    let mut co_mn: BTreeMap<&str, usize> = BTreeMap::new();
    let mut cm_mn: BTreeMap<&str, usize> = BTreeMap::new();
    for s in orig_nr {
        if let Some(m) = s.split_whitespace().next() {
            *co_mn.entry(m).or_insert(0) += 1;
        }
    }
    for s in mine_nr {
        if let Some(m) = s.split_whitespace().next() {
            *cm_mn.entry(m).or_insert(0) += 1;
        }
    }
    let mut missing_pairs: Vec<(usize, &str)> = co_mn
        .iter()
        .filter_map(|(&k, &v)| {
            let mv = cm_mn.get(k).copied().unwrap_or(0);
            if v > mv {
                Some((v - mv, k))
            } else {
                None
            }
        })
        .collect();
    missing_pairs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    let missing = missing_pairs
        .into_iter()
        .take(5)
        .map(|(v, k)| format!("{}x{}", k, v))
        .collect();

    let mut extra_pairs: Vec<(usize, &str)> = cm_mn
        .iter()
        .filter_map(|(&k, &v)| {
            let ov = co_mn.get(k).copied().unwrap_or(0);
            if v > ov {
                Some((v - ov, k))
            } else {
                None
            }
        })
        .collect();
    extra_pairs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    let extra = extra_pairs
        .into_iter()
        .take(5)
        .map(|(v, k)| format!("{}x{}", k, v))
        .collect();

    (bag_diff, missing, extra)
}

pub fn classify_diff_route(orig_norm: &[String], mine_norm: &[String]) -> (String, RouteInfo) {
    if orig_norm == mine_norm {
        return (
            "match".to_string(),
            RouteInfo {
                shape: 0,
                sib_flips: 0,
                comm_diffs: 0,
                other_diffs: 0,
            },
        );
    }
    let orig_nr = mask_regs_list(orig_norm);
    let mine_nr = mask_regs_list(mine_norm);
    let shape_diffs: usize = opcodes(&orig_nr, &mine_nr)
        .into_iter()
        .filter_map(|op| match op {
            Opcode::Equal(..) => None,
            Opcode::Replace(i1, i2, j1, j2)
            | Opcode::Delete(i1, i2, j1, j2)
            | Opcode::Insert(i1, i2, j1, j2) => Some((i2 - i1).max(j2 - j1)),
        })
        .sum();

    let r = rx();
    let mut sib_flips = 0usize;
    let mut comm_diffs = 0usize;
    let mut other_diffs = 0usize;
    for op in opcodes(orig_norm, mine_norm) {
        let (i1, i2, j1, j2) = match op {
            Opcode::Equal(..) => continue,
            Opcode::Replace(i1, i2, j1, j2)
            | Opcode::Delete(i1, i2, j1, j2)
            | Opcode::Insert(i1, i2, j1, j2) => (i1, i2, j1, j2),
        };
        let l_chunk = &orig_norm[i1..i2];
        let r_chunk = &mine_norm[j1..j2];
        if l_chunk.len() == r_chunk.len() {
            for (l_ins, r_ins) in l_chunk.iter().zip(r_chunk.iter()) {
                if let (Some(ml), Some(mr)) = (r.sib_pair.captures(l_ins), r.sib_pair.captures(r_ins))
                {
                    if mask_regs(l_ins) == mask_regs(r_ins) {
                        let a1 = ml.get(1).unwrap().as_str();
                        let a2 = ml.get(2).unwrap().as_str();
                        let b1 = mr.get(1).unwrap().as_str();
                        let b2 = mr.get(2).unwrap().as_str();
                        let same_set = (a1 == b1 && a2 == b2) || (a1 == b2 && a2 == b1);
                        if same_set && (a1, a2) != (b1, b2) {
                            sib_flips += 1;
                            continue;
                        }
                    }
                }
                let mn_l = l_ins.split_whitespace().next().unwrap_or("");
                let mn_r = r_ins.split_whitespace().next().unwrap_or("");
                if mn_l == mn_r && is_comm_op(mn_l) && imms(l_ins) == imms(r_ins) {
                    comm_diffs += 1;
                } else {
                    other_diffs += 1;
                }
            }
        } else {
            other_diffs += l_chunk.len().max(r_chunk.len());
        }
    }

    let info = RouteInfo {
        shape: shape_diffs,
        sib_flips,
        comm_diffs,
        other_diffs,
    };
    let route = if shape_diffs == 0 && sib_flips == 0 && comm_diffs == 0 {
        "regalloc_only"
    } else if sib_flips > 0 && other_diffs == 0 && comm_diffs == 0 {
        "rewriter_loop"
    } else if comm_diffs > 0 && other_diffs == 0 && sib_flips == 0 {
        "predict"
    } else if comm_diffs > 0 && comm_diffs >= other_diffs && sib_flips == 0 {
        "predict+rewriter"
    } else {
        "rewriter_shape"
    };
    (route.to_string(), info)
}

pub fn fingerprint_rules(orig_norm: &[String], mine_norm: &[String], route: &str) -> BTreeSet<String> {
    let orig_txt = orig_norm.join("\n");
    let mine_txt = mine_norm.join("\n");
    let mut co: HashMap<&str, usize> = HashMap::new();
    let mut cm: HashMap<&str, usize> = HashMap::new();
    for s in orig_norm {
        if let Some(m) = s.split_whitespace().next() {
            *co.entry(m).or_insert(0) += 1;
        }
    }
    for s in mine_norm {
        if let Some(m) = s.split_whitespace().next() {
            *cm.entry(m).or_insert(0) += 1;
        }
    }
    let get = |m: &HashMap<&str, usize>, k: &str| m.get(k).copied().unwrap_or(0);

    let mut boost = BTreeSet::new();
    let add_all = |b: &mut BTreeSet<String>, list: &[&str]| {
        for &s in list {
            b.insert(s.to_string());
        }
    };

    if route == "rewriter_loop" {
        add_all(&mut boost, &["do_to_while", "while_to_do", "for_to_while", "for_step"]);
    }
    if (orig_txt.contains("cmp") && orig_txt.contains("-1"))
        || (mine_txt.contains("cmp") && mine_txt.contains("-1"))
        || get(&co, "test") != get(&cm, "test")
    {
        add_all(
            &mut boost,
            &[
                "ge0_to_gt_neg1",
                "gt_neg1_to_ge0",
                "lt0_to_le_neg1",
                "le_neg1_to_lt0",
                "ge0_to_ne_neg1",
                "ne_neg1_to_ge0",
            ],
        );
    }
    if get(&co, "call") != get(&cm, "call") {
        boost.insert("forceinline_swap".to_string());
    }
    let cmov_o: usize = co.iter().filter(|(k, _)| k.starts_with("cmov")).map(|(_, &v)| v).sum();
    let cmov_m: usize = cm.iter().filter(|(k, _)| k.starts_with("cmov")).map(|(_, &v)| v).sum();
    if cmov_o != cmov_m {
        add_all(&mut boost, &["ternary_to_if", "if_to_ternary", "flip_ternary", "flip_if_else"]);
    }
    if get(&co, "cmp") > 0 || get(&cm, "cmp") > 0 {
        add_all(&mut boost, &["eq_commute", "eq_commute_calls", "cmp_mirror", "flip_if_else"]);
    }
    let set_o: usize = co.iter().filter(|(k, _)| k.starts_with("set")).map(|(_, &v)| v).sum();
    let set_m: usize = cm.iter().filter(|(k, _)| k.starts_with("set")).map(|(_, &v)| v).sum();
    if set_o != set_m || get(&co, "ret") != get(&cm, "ret") {
        add_all(&mut boost, &["return_to_if_bool", "return_to_if_bool_inv", "if_bool_to_return"]);
    }
    let flag_ops = ["test", "ja", "jbe", "setbe", "seta", "je", "jne", "sete", "setne"];
    if flag_ops.iter().any(|&k| get(&co, k) != get(&cm, k)) {
        add_all(
            &mut boost,
            &[
                "unsigned_ne0_to_gt0",
                "unsigned_gt0_to_ne0",
                "unsigned_eq0_to_le0",
                "unsigned_le0_to_eq0",
            ],
        );
    }
    if route == "regalloc_only" || co == cm {
        add_all(&mut boost, &["comma_decl_swap", "decl_line_swap", "hkbool_local", "raii_lock"]);
    }
    if get(&co, "call") != get(&cm, "call")
        || get(&co, "mov") != get(&cm, "mov")
        || route == "regalloc_only"
        || co == cm
    {
        add_all(&mut boost, &["extract_call_arg_out", "extract_call_arg_back"]);
    }
    if get(&co, "lea") != get(&cm, "lea")
        || get(&co, "mov") != get(&cm, "mov")
        || get(&co, "imul") != get(&cm, "imul")
        || co == cm
    {
        add_all(
            &mut boost,
            &[
                "hoist_index_ref",
                "hoist_index_ptr",
                "unhoist_index_ref",
                "unhoist_index_ref_use",
            ],
        );
    }
    boost
}

fn has_tail_ret(insns: &[String]) -> bool {
    insns
        .iter()
        .rev()
        .take(5)
        .any(|s| s.split_whitespace().next() == Some("ret"))
}

pub fn detect_truncated_diff(orig: &[String], mine: &[String]) -> bool {
    !orig.is_empty() && !mine.is_empty() && has_tail_ret(orig) && !has_tail_ret(mine)
}

pub fn recommend_next_tool(
    route: &str,
    bag_diff: usize,
    shape: usize,
    truncated_diff: bool,
    missing_ops: &[String],
    extra_ops: &[String],
) -> String {
    if route == "predict" || route == "predict+rewriter" {
        return "f4pred predict (commutative operand order)".to_string();
    }
    if route == "regalloc_only" || (bag_diff == 0 && shape == 0) {
        return "f4pred c2scope ncolsim (pure register swap)".to_string();
    }
    if bag_diff == 0 {
        return "f4pred c2scope ncolsim + source expression/order check (same opcode multiset)"
            .to_string();
    }
    if truncated_diff {
        return "compiled function longer than target (diff truncated at target size; inspect extra_ops / extra copies first)"
            .to_string();
    }
    if missing_ops
        .iter()
        .chain(extra_ops.iter())
        .any(|op| op.starts_with("callx") || op.split('x').next() == Some("call"))
    {
        return "logic/inline fix (missing or extra call)".to_string();
    }
    "logic/shape fix".to_string()
}

pub fn build_route_report(orig_norm: &[String], mine_norm: &[String]) -> RouteReport {
    let (route, info) = classify_diff_route(orig_norm, mine_norm);
    let orig_nr = mask_regs_list(orig_norm);
    let mine_nr = mask_regs_list(mine_norm);
    let (bag_diff, missing_ops, extra_ops) = compute_bag_diff_ops(&orig_nr, &mine_nr);
    let truncated_diff = detect_truncated_diff(orig_norm, mine_norm);
    let fp: Vec<String> = fingerprint_rules(orig_norm, mine_norm, &route)
        .into_iter()
        .collect();
    let rec = recommend_next_tool(&route, bag_diff, info.shape, truncated_diff, &missing_ops, &extra_ops);
    RouteReport {
        route,
        info,
        bag_diff,
        truncated_diff,
        missing_ops,
        extra_ops,
        fingerprint_rules: fp,
        recommendation: rec,
    }
}

fn strip_for_norm(ins: &str) -> String {
    let r = rx();
    let s = r.rip_norm.replace_all(ins, "[rip]");
    let mut it = s.splitn(2, char::is_whitespace);
    let Some(m) = it.next() else {
        return s.into_owned();
    };
    let o_raw = it.next().unwrap_or("").trim_start();
    let o = if (m == "call" || m.starts_with('j'))
        && !o_raw.starts_with("+0x")
        && r.call_tgt.is_match(o_raw)
    {
        "<target>"
    } else {
        o_raw
    };
    if o.is_empty() {
        m.to_string()
    } else {
        format!("{} {}", m, o)
    }
}

struct FullDiffRow<'a> {
    tag: char,
    off: Option<&'a str>,
    lhs: &'a str,
    rhs: &'a str,
}

fn parse_full_row(line: &str) -> Option<FullDiffRow<'_>> {
    if line.len() < 2 {
        return None;
    }
    let tag = line.chars().next()?;
    let (left_raw, right_raw) = if let Some(p) = line.find(" | ") {
        (line[2..p].trim(), line[p + 3..].trim())
    } else if line.trim_end().ends_with('|') {
        let trimmed = line.trim_end();
        if trimmed.len() < 3 {
            return None;
        }
        (trimmed[2..trimmed.len() - 1].trim(), "")
    } else {
        return None;
    };
    let (off, lhs) = if left_raw.starts_with("+0x") {
        let mut sp = left_raw.splitn(2, char::is_whitespace);
        let tok = sp.next().unwrap_or("");
        let rest = sp.next().unwrap_or("").trim();
        if tok.strip_prefix("+0x").map_or(false, |h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())) {
            (Some(tok), rest)
        } else {
            (None, left_raw)
        }
    } else {
        (None, left_raw)
    };
    Some(FullDiffRow {
        tag,
        off,
        lhs,
        rhs: right_raw,
    })
}

fn is_rip_or_target_noise(row: &FullDiffRow<'_>) -> bool {
    row.tag == '!'
        && !row.lhs.is_empty()
        && !row.rhs.is_empty()
        && strip_for_norm(row.lhs) == strip_for_norm(row.rhs)
}

pub fn load_full_columns(path: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut orig = Vec::new();
    let mut mine = Vec::new();
    for line in text.lines() {
        let Some(row) = parse_full_row(line) else {
            continue;
        };
        if !row.lhs.is_empty() {
            orig.push(strip_for_norm(row.lhs));
        }
        if !row.rhs.is_empty() {
            mine.push(strip_for_norm(row.rhs));
        }
    }
    Ok((orig, mine))
}

pub fn first_real_diff_offset(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fallback: Option<String> = None;
    for line in text.lines() {
        let Some(row) = parse_full_row(line) else {
            continue;
        };
        if row.tag != '!' && row.tag != '+' && row.tag != '-' {
            continue;
        }
        if is_rip_or_target_noise(&row) {
            continue;
        }
        let Some(off) = row.off else {
            continue;
        };
        if fallback.is_none() {
            fallback = Some(off.to_string());
        }
        let mn = row.lhs.split_whitespace().next().unwrap_or("");
        if !mn.starts_with('j') {
            return Some(off.to_string());
        }
    }
    fallback
}

/// In-process `c2scope` subcommand router using the linked `c2rs` crates.
pub fn run_c2scope(argv: &[String]) -> i32 {
    if argv.is_empty() {
        eprintln!(
            "usage: f4pred c2scope <subcmd> [args...]\n  subcmds: rasim, symkeys, metrics, trace, ncolsim, slots, sched, sched17, merges, loadcse, icount, feshape, lift"
        );
        return 2;
    }
    let sub = argv[0].as_str();
    let rest = argv[1..].to_vec();
    match sub {
        "rasim" => {
            rasim::run(rest);
            0
        }
        "symkeys" => symkeys::run(rest),
        "metrics" => metrics::run(rest),
        "trace" => trace::run(rest),
        "ncolsim" => ncolsim::run(rest),
        "slots" => slots::run(rest),
        "sched" => sched::run(rest),
        "sched17" => sched::run17(rest),
        "merges" => merges::run(rest),
        "loadcse" => loadcse::run(rest),
        "icount" => icount::run(rest),
        "feshape" => icount::feshape::run(rest),
        "lift" => icount::lift::run(rest),
        "-h" | "--help" | "help" => {
            eprintln!("c2scope in-process subcmds: rasim, symkeys, metrics, trace, ncolsim, slots, sched, sched17, merges, loadcse, icount, feshape, lift");
            0
        }
        other => {
            eprintln!("f4pred c2scope: unknown subcommand {}", other);
            2
        }
    }
}

fn print_route_verbose(path: &Path, orig: &[String], mine: &[String]) {
    let mut orig_m: HashMap<&str, isize> = HashMap::new();
    let mut ours_m: HashMap<&str, isize> = HashMap::new();
    for s in orig {
        if let Some(m) = s.split_whitespace().next() {
            *orig_m.entry(m).or_insert(0) += 1;
        }
    }
    for s in mine {
        if let Some(m) = s.split_whitespace().next() {
            *ours_m.entry(m).or_insert(0) += 1;
        }
    }
    let mut keys: Vec<&str> = orig_m
        .keys()
        .chain(ours_m.keys())
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    keys.sort_by(|a, b| {
        let da = (ours_m.get(a).copied().unwrap_or(0) - orig_m.get(a).copied().unwrap_or(0)).abs();
        let db = (ours_m.get(b).copied().unwrap_or(0) - orig_m.get(b).copied().unwrap_or(0)).abs();
        db.cmp(&da).then_with(|| a.cmp(b))
    });
    println!("op_deltas (ours - orig):");
    let mut any_delta = false;
    for k in keys {
        let o = orig_m.get(k).copied().unwrap_or(0);
        let m = ours_m.get(k).copied().unwrap_or(0);
        if m != o {
            println!("  {:12} orig={:4} ours={:4} delta={:+}", k, o, m, m - o);
            any_delta = true;
        }
    }
    if !any_delta {
        println!("  (none)");
    }

    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let mut buckets: BTreeMap<isize, usize> = BTreeMap::new();
    let mut first_diffs: Vec<(usize, String)> = Vec::new();
    let mut filtered_noise = 0usize;
    for (idx, ln) in raw.lines().enumerate() {
        let mut chars = ln.chars();
        let Some(tag) = chars.next() else { continue };
        if tag != '!' && tag != '+' && tag != '-' {
            continue;
        }
        if let Some(row) = parse_full_row(ln) {
            if is_rip_or_target_noise(&row) {
                filtered_noise += 1;
                continue;
            }
        }
        if first_diffs.len() < 20 {
            first_diffs.push((idx + 1, ln.to_string()));
        }
        let body = ln.get(2..).unwrap_or("");
        let lhs = body.split('|').next().unwrap_or("").trim();
        let tok = lhs.split_whitespace().next().unwrap_or("");
        let bucket = if let Some(hex) = tok.strip_prefix("+0x") {
            isize::from_str_radix(hex, 16)
                .map(|off| off / 0x800)
                .unwrap_or(-1)
        } else {
            -1
        };
        *buckets.entry(bucket).or_insert(0) += 1;
    }
    if filtered_noise > 0 {
        println!("filtered_reloc_noise: {} lines ([rip]/branch target labels normalized)", filtered_noise);
    }
    println!("diffs_by_0x800_bucket:");
    for (b, cnt) in &buckets {
        if *b < 0 {
            println!("  no-orig-off: {}", cnt);
        } else {
            println!("  +0x{:04x}..+0x{:04x}: {}", b * 0x800, (b + 1) * 0x800, cnt);
        }
    }
    println!("first_20_diffs:");
    for (ln_no, ln) in &first_diffs {
        println!("  {:4}: {}", ln_no, ln);
    }
}

pub fn run_route_cmd(argv: &[String]) -> i32 {
    let mut full_path: Option<String> = None;
    let mut json_out = false;
    let mut verbose = false;
    let mut i = 0usize;
    while i < argv.len() {
        match argv[i].as_str() {
            "--full" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred route: --full needs a file");
                    return 2;
                }
                full_path = Some(argv[i].clone());
            }
            "--json" => json_out = true,
            "--verbose" | "-v" => verbose = true,
            a if a.starts_with('-') => {
                eprintln!("f4pred route: unknown option {}", a);
                return 2;
            }
            a => {
                if full_path.is_none() {
                    full_path = Some(a.to_string());
                } else {
                    eprintln!("f4pred route: unexpected argument {}", a);
                    return 2;
                }
            }
        }
        i += 1;
    }

    let Some(fp) = full_path else {
        eprintln!("usage: f4pred route --full DIFF.full [--verbose] [--json]");
        return 2;
    };
    let (orig, mine) = match load_full_columns(Path::new(&fp)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("f4pred route: {}", e);
            return 2;
        }
    };
    let report = build_route_report(&orig, &mine);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "route={} shape={} sib_flips={} comm_diffs={} other_diffs={} bag_diff={}",
            report.route,
            report.info.shape,
            report.info.sib_flips,
            report.info.comm_diffs,
            report.info.other_diffs,
            report.bag_diff
        );
        if report.truncated_diff {
            println!("warning: compiled side appears truncated (orig ends with ret, ours does not; tail missing_ops may be clipped)");
        }
        if !report.missing_ops.is_empty() {
            println!("missing_ops: {}", report.missing_ops.join(" "));
        }
        if !report.extra_ops.is_empty() {
            println!("extra_ops: {}", report.extra_ops.join(" "));
        }
        println!("recommendation: {}", report.recommendation);
        if !report.fingerprint_rules.is_empty() {
            println!("fingerprint_rules: {}", report.fingerprint_rules.join(", "));
        }
        if verbose {
            print_route_verbose(Path::new(&fp), &orig, &mine);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_classification_cases() {
        let orig = vec![
            "mov rax, qword ptr [rcx + 0x10]".to_string(),
            "add eax, edi".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(classify_diff_route(&orig, &orig).0, "match");

        let regalloc = vec![
            "mov rbx, qword ptr [rcx + 0x10]".to_string(),
            "add eax, edi".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(classify_diff_route(&orig, &regalloc).0, "regalloc_only");

        let comm = vec![
            "mov rax, qword ptr [rcx + 0x10]".to_string(),
            "add edi, eax".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(classify_diff_route(&orig, &comm).0, "predict");

        let sib_a = vec!["mov eax, dword ptr [rbx + rsi + 4]".to_string()];
        let sib_b = vec!["mov eax, dword ptr [rsi + rbx + 4]".to_string()];
        assert_eq!(classify_diff_route(&sib_a, &sib_b).0, "rewriter_loop");

        let shape_diff = vec![
            "mov rax, qword ptr [rcx + 0x10]".to_string(),
            "xor eax, eax".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(classify_diff_route(&orig, &shape_diff).0, "rewriter_shape");
    }

    #[test]
    fn rip_norm_and_truncation_cases() {
        assert_eq!(
            strip_for_norm("lea rbx, [rip -> DAT_140000000]"),
            "lea rbx, [rip]"
        );
        assert_eq!(strip_for_norm("lea rbx, [rip]"), "lea rbx, [rip]");
        assert_eq!(
            strip_for_norm("movaps xmm0, xmmword ptr [rip + 0x1234]"),
            "movaps xmm0, xmmword ptr [rip]"
        );

        let row = parse_full_row("! +0x0126  lea rbx, [rip -> DAT_140000000] | lea rbx, [rip]").unwrap();
        assert!(is_rip_or_target_noise(&row));
        assert_eq!(row.off, Some("+0x0126"));

        let orig = vec!["mov eax, 1".to_string(), "ret".to_string()];
        let clipped = vec!["mov eax, 1".to_string(), "nop".to_string()];
        let rep = build_route_report(&orig, &clipped);
        assert!(rep.truncated_diff);
        assert!(rep.recommendation.contains("truncated"));
    }
}
