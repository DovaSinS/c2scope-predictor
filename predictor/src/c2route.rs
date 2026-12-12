use c2core::listing::{opcodes, Opcode};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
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
    /// lines to print beside the op lists (an extra op the cut end may hold, round 2 E4)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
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
        rip_norm: Regex::new(r"\[rip(?:\s*[+-]\s*(?:0x[0-9a-f]+|\d+)|\s*->\s*[^\]]+)?\]").unwrap(),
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
                if sib_flip(l_ins, r_ins) {
                    sib_flips += 1;
                    continue;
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

/// One row where the two sides address `[a + b]` and `[b + a]`: the same registers, the other one the base.
fn sib_flip(l_ins: &str, r_ins: &str) -> bool {
    let r = rx();
    match (r.sib_pair.captures(l_ins), r.sib_pair.captures(r_ins)) {
        (Some(ml), Some(mr)) if mask_regs(l_ins) == mask_regs(r_ins) => {
            let (a1, a2, b1, b2) = (&ml[1], &ml[2], &mr[1], &mr[2]);
            a1 == b2 && a2 == b1 && a1 != a2
        }
        _ => false,
    }
}

/// The game rows (index into ORIG) of the `[base + index]` flips classify_diff_route counts (round 1 F2: counted, no lead).
pub fn sib_flip_rows(orig: &[String], mine: &[String]) -> Vec<usize> {
    opcodes(orig, mine).into_iter().filter_map(|op| match op {
        Opcode::Replace(i1, i2, j1, j2) if i2 - i1 == j2 - j1 => Some((i1..i2).zip(j1..j2).filter(|&(i, j)| sib_flip(&orig[i], &mine[j])).map(|(i, _)| i).collect::<Vec<_>>()),
        _ => None,
    }).flatten().collect()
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

/// The listing ends the function: a `ret`, or a tail `jmp` (round 1 F6, 0x1425b80b0: the game ends `call; jmp`), near its
/// end. A conditional jump never ends one.
fn has_tail_ret(insns: &[String]) -> bool {
    insns
        .iter()
        .rev()
        .take(5)
        .any(|s| matches!(s.split_whitespace().next(), Some("ret" | "jmp")))
}

pub fn detect_truncated_diff(orig: &[String], mine: &[String]) -> bool {
    !orig.is_empty() && !mine.is_empty() && has_tail_ret(orig) && !has_tail_ret(mine)
}

pub fn recommend_next_tool(
    route: &str,
    info: &RouteInfo,
    bag_diff: usize,
    truncated_diff: bool,
    missing_ops: &[String],
    extra_ops: &[String],
) -> String {
    if route == "match" {
        return "none (already matches the game)".to_string();
    }
    if route == "predict" || route == "predict+rewriter" {
        return "operand sort differs (see the sort / sse lines in [2/4]; do not swap operands, change what is computed first)".to_string();
    }
    // a cut-off end (left out of bag_diff) means ours is longer: never registers only
    if truncated_diff && route != "regalloc_only" {
        return "compiled function longer than target (diff truncated at target size; inspect extra_ops / extra copies first)"
            .to_string();
    }
    if route == "regalloc_only" || (bag_diff == 0 && info.shape == 0) {
        let flips = info.sib_flips + info.comm_diffs;
        return if flips > 0 {
            format!("operand order differs at {} sites: a sort, not the registers", flips)
        } else {
            "registers only (same instructions): see [4/4]".to_string()
        };
    }
    if bag_diff == 0 {
        return "same instructions, other order or registers: see [3/4] order, then [4/4]".to_string();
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

/// Every differing row differs only in a stack displacement (`[rsp + 0x38]` vs `[rsp + 0x30]`, rbp too): the same
/// instructions and registers in other slots (round 1 F4b, 0x142750970: it was called "registers only").
pub fn stack_only(orig: &[String], mine: &[String]) -> bool {
    // rsp only: on x64 /O2 rbp is usually a plain pointer register, and `[rbp + N]` then is a member offset (watcher B)
    let rx = Regex::new(r"\[(rsp)(?: [+-] (?:0x)?[0-9a-f]+)?\]").unwrap();
    let m = |s: &String| rx.replace_all(s, "[$1 + N]").into_owned();
    orig.len() == mine.len() && orig != mine && orig.iter().zip(mine).all(|(a, b)| m(a) == m(b))
}

pub fn build_route_report(orig_norm: &[String], mine_norm: &[String]) -> RouteReport {
    let (route, info) = classify_diff_route(orig_norm, mine_norm);
    let truncated_diff = detect_truncated_diff(orig_norm, mine_norm);
    // f4check stops our side at the game's length: leave the cut-off last piece out of the op counts
    let (mut oe, mut me) = (orig_norm.len(), mine_norm.len());
    if truncated_diff {
        if let Some(p) = pieces(orig_norm, mine_norm).pop().filter(|p| p.d > 0 && p.o1 == oe && p.m1 == me) {
            (oe, me) = (p.o0, p.m0);
        }
    }
    // the game column stopped early (round 1 F5a: it ends at `pop rdi`, the game's real `ret` is past it): our final
    // `ret` / `jmp` has no game row to meet, so it is not counted (L3)
    let ends = |c: &[String]| c.last().map_or(false, |l| l == "ret" || l.starts_with("ret ") || l.starts_with("jmp "));
    if !truncated_diff && !ends(orig_norm) && ends(&mine_norm[..me]) {
        me -= 1;
    }
    let orig_nr = mask_regs_list(&orig_norm[..oe]);
    let mine_nr = mask_regs_list(&mine_norm[..me]);
    let (bag_diff, missing_ops, mut extra_ops) = compute_bag_diff_ops(&orig_nr, &mine_nr);
    let mut notes = Vec::new();
    if oe < orig_norm.len() {
        // the game's cut-off rows may be the counterparts of ours past the cut: ours' extras are judged against the
        // whole game column (L1: the game's tail `jmp` sat in the cut end, and ours' `jmp` was called extra)
        let before = std::mem::replace(&mut extra_ops, compute_bag_diff_ops(&mask_regs_list(orig_norm), &mine_nr).2);
        // round 2 E4: what that drops is said, not silent
        let n = |v: &[String], k: &str| v.iter().filter_map(|o| o.rsplit_once('x')).find(|(a, _)| *a == k).and_then(|(_, c)| c.parse::<usize>().ok()).unwrap_or(0);
        for (k, c) in before.iter().filter_map(|o| o.rsplit_once('x')) {
            let gone = c.parse::<usize>().unwrap_or(0).saturating_sub(n(&extra_ops, k));
            if gone > 0 {
                notes.push(format!("note: ours has {}x{} beyond the game's cut, also in the cut end: not judged", k, gone));
            }
        }
    }
    let fp: Vec<String> = fingerprint_rules(orig_norm, mine_norm, &route)
        .into_iter()
        .collect();
    let mut rec = recommend_next_tool(&route, &info, bag_diff, truncated_diff, &missing_ops, &extra_ops);
    if rec.starts_with("registers only") && stack_only(orig_norm, mine_norm) {
        rec = "stack slots only (same instructions and registers): see the Slots lead".to_string();
    }
    RouteReport {
        route,
        info,
        bag_diff,
        truncated_diff,
        missing_ops,
        extra_ops,
        fingerprint_rules: fp,
        recommendation: rec,
        notes,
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

/// A game call row of a .full (game_call_rows)
pub struct GameCall {
    /// the game's cell (`call FUN_1424d52a0`)
    pub game: String,
    /// our cell on the same row (`call ?DivideBy2@AngleSinCos@@QEAAXXZ`, or another instruction)
    pub ours: String,
    /// the game passes a local's address in rcx (a member called on a local object: `this`) / in rdx, r8 or r9
    /// (`lea REG, [rsp|rbp + N]` in the 16 rows since the last call)
    pub local_addr_in_rcx: bool,
    pub local_addr_in_other_arg: bool,
}

/// The game's call rows of a .full with our cell on the same row, targets unmasked (load_full_columns masks them)
pub fn game_call_rows(path: &Path) -> Vec<GameCall> {
    let lea = Regex::new(r"^lea (rcx|rdx|r8|r9), \[(rsp|rbp)\b").unwrap();
    let (mut out, mut since_last_call) = (Vec::new(), Vec::<String>::new());
    for r in std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(parse_full_row).filter(|r| !r.lhs.is_empty()) {
        if r.lhs.starts_with("call ") {
            let regs: Vec<String> = since_last_call.iter().rev().take(16).filter_map(|l| lea.captures(l).map(|c| c[1].to_string())).collect();
            out.push(GameCall {
                game: r.lhs.to_string(),
                ours: r.rhs.to_string(),
                local_addr_in_rcx: regs.iter().any(|g| g == "rcx"),
                local_addr_in_other_arg: regs.iter().any(|g| g != "rcx"),
            });
            since_last_call.clear();
        } else {
            since_last_call.push(r.lhs.to_string());
        }
    }
    out
}

/// The call targets one side has on a row where the other side's cell is no call (targets unmasked): (game, ours).
pub fn one_side_calls(path: &Path) -> (Vec<String>, Vec<String>) {
    let (mut g, mut o) = (Vec::new(), Vec::new());
    for r in std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(parse_full_row) {
        match (r.lhs.strip_prefix("call "), r.rhs.strip_prefix("call ")) {
            (Some(t), None) => g.push(t.trim().to_string()),
            (None, Some(t)) => o.push(t.trim().to_string()),
            _ => {}
        }
    }
    (g, o)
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

/// The C++ exception frame's unwind-state store (`mov qword ptr [rsp + 0x20], 0xfffffffffffffffe`, /EHsc with an
/// object whose destructor must run if a call throws) in the first 24 rows: its row.
pub fn eh_state_row(col: &[String]) -> Option<usize> {
    col.iter().take(24).position(|l| l.starts_with("mov qword ptr [") && (l.ends_with(", 0xfffffffffffffffe") || l.ends_with(", -2")))
}

/// Stack frame size from a listing's prologue: `mov eax, N` + `call __chkstk`, or `sub rsp, N` (first 16 lines).
pub fn frame_size(col: &[String]) -> Option<i64> {
    let hex = |t: &str| i64::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok();
    let head = &col[..col.len().min(16)];
    for (i, l) in head.iter().enumerate() {
        if let Some(n) = l.strip_prefix("sub rsp, ").and_then(|t| hex(t)) {
            return Some(n);
        }
        if let Some(n) = l.strip_prefix("mov eax, 0x").and_then(|t| hex(t)) {
            if head.get(i + 1).map_or(false, |x| x.starts_with("call")) {
                return Some(n);
            }
        }
    }
    None
}

/// Game offset of each left-column row, in the same order as `load_full_columns`' orig.
pub fn load_orig_offsets(path: &Path) -> Vec<u32> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut last = 0u32;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(row) = parse_full_row(line) {
            if !row.lhs.is_empty() {
                if let Some(o) = row.off.and_then(|o| u32::from_str_radix(&o[3..], 16).ok()) {
                    last = o;
                }
                out.push(last);
            }
        }
    }
    out
}

/// Insert+delete count of the shortest edit script (Myers, O((N+M)D)).
fn edit_count(a: &[String], b: &[String]) -> usize {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (n + m) as usize;
    let off = max as isize + 1;
    let mut v = vec![0isize; 2 * max + 3];
    for d in 0..=max as isize {
        let mut k = -d;
        while k <= d {
            let i = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) { v[i + 1] } else { v[i - 1] + 1 };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                return d as usize;
            }
            k += 2;
        }
    }
    max
}

/// One piece of a listing pair, cut at anchors (see `pieces`): rows o0..o1 of the game, m0..m1 of ours.
pub struct Piece {
    pub o0: usize,
    pub o1: usize,
    pub m0: usize,
    pub m1: usize,
    pub d: usize,
}

/// Cut both columns at anchors (a register/stack-masked row found exactly once on each side, kept in the same order)
/// and count inserted+deleted rows per piece. Unlike the row score, a few moved bytes stay inside their piece.
/// Idea: Fable research 2026-12-03 (split at unique ordered anchors); this is the generic form (patience diff).
pub fn pieces(orig: &[String], mine: &[String]) -> Vec<Piece> {
    let (ka, kb) = (mask_regs_list(orig), mask_regs_list(mine));
    // rows compare with jump targets masked too: a target moves when the code before it grows
    let m = |c: &[String]| -> Vec<String> { c.iter().map(|r| mask_jump(r)).collect() };
    let (a, b) = (m(&ka), m(&kb));
    let mut out = Vec::new();
    cut_pieces((&ka, &kb), &a, &b, 0, a.len(), 0, b.len(), &mut out);
    out
}

/// Patience-diff step: anchors are rows unique on both sides of this range (KEY: registers and stack masked); recurse
/// into the gaps between them. A jump row anchors only when the row before it agrees too: the same target text can
/// mean another place once the code before it grew (round 8: 0x141aa2110, a `jl` of one loop paired with the next
/// loop's split 9 equal rows into two pieces). A, B: the rows compared (jump targets masked).
#[allow(clippy::too_many_arguments)]
fn cut_pieces(key: (&[String], &[String]), a: &[String], b: &[String], i0: usize, i1: usize, j0: usize, j1: usize, out: &mut Vec<Piece>) {
    let (ka, kb) = key;
    let mut cnt: HashMap<&str, (usize, usize, usize)> = HashMap::new(); // in a, in b, index in b
    for s in &ka[i0..i1] {
        cnt.entry(s).or_default().0 += 1;
    }
    for (j, s) in kb[j0..j1].iter().enumerate() {
        let e = cnt.entry(s).or_default();
        e.1 += 1;
        e.2 = j0 + j;
    }
    let jump_ok = |i: usize, j: usize| ka[i] == a[i] || (i == i0 && j == j0) || (i > i0 && j > j0 && a[i - 1] == b[j - 1]);
    let cand: Vec<(usize, usize)> = (i0..i1)
        .filter_map(|i| cnt.get(ka[i].as_str()).filter(|e| e.0 == 1 && e.1 == 1).map(|e| (i, e.2)))
        .filter(|&(i, j)| jump_ok(i, j))
        .collect();
    // longest increasing run of b indexes (patience sort)
    let mut tails: Vec<usize> = Vec::new();
    let mut prev = vec![usize::MAX; cand.len()];
    for (ci, &(_, j)) in cand.iter().enumerate() {
        let p = tails.partition_point(|&t| cand[t].1 < j);
        if p > 0 {
            prev[ci] = tails[p - 1];
        }
        if p == tails.len() { tails.push(ci) } else { tails[p] = ci }
    }
    let mut anchors = Vec::new();
    let mut c = tails.last().copied().unwrap_or(usize::MAX);
    while c != usize::MAX {
        anchors.push(cand[c]);
        c = prev[c];
    }
    if anchors.is_empty() {
        if i1 > i0 || j1 > j0 {
            out.push(Piece { o0: i0, o1: i1, m0: j0, m1: j1, d: edit_count(&a[i0..i1], &b[j0..j1]) });
        }
        return;
    }
    anchors.reverse();
    let (mut x, mut y) = (i0, j0);
    for (i, j) in anchors.into_iter().chain(std::iter::once((i1, j1))) {
        cut_pieces(key, a, b, x, i, y, j, out);
        (x, y) = (i + 1, j + 1);
    }
}

/// An alignment filler row: `nop` (any size), `npad`, `int3`, `xchg ax, ax`, `lea rsp, [rsp]`. Its count follows the
/// code size before it, so it is never the thing to fix.
pub fn noise_row(r: &str) -> bool {
    let r = r.trim();
    r.starts_with("nop") || r.starts_with("npad") || r == "int3" || r == "xchg ax, ax" || r == "lea rsp, [rsp]" || r == "lea esp, [esp]"
}

/// A differing piece that is the same code once the filler rows are dropped (names and jump targets are masked
/// already): counted apart, never the worst piece.
pub fn noise_piece(orig: &[String], mine: &[String], p: &Piece) -> bool {
    let core = |c: &[String]| -> Vec<String> { c.iter().filter(|r| !noise_row(r)).map(|r| mask_jump(&mask_regs(r))).collect() };
    p.d > 0 && core(&orig[p.o0..p.o1]) == core(&mine[p.m0..p.m1])
}

/// One line: total of the piece score and the worst pieces by game offset. A cut-off end (f4check stops our side at
/// the game's length) is shown but not counted; nor are pieces that differ only in alignment nops.
pub fn piece_score_line(orig: &[String], mine: &[String], offs: &[u32]) -> (usize, String) {
    let mut ps = pieces(orig, mine);
    let cut = if detect_truncated_diff(orig, mine) { ps.pop().filter(|p| p.d > 0) } else { None };
    let noise: usize = ps.iter().filter(|p| noise_piece(orig, mine, p)).map(|p| p.d).sum();
    let real = |p: &&Piece| p.d > 0 && !noise_piece(orig, mine, p);
    let total: usize = ps.iter().filter(real).map(|p| p.d).sum();
    let bad = ps.iter().filter(real).count();
    let at = |i: usize| offs.get(i).or(offs.last()).copied().unwrap_or(0);
    let mut worst: Vec<&Piece> = ps.iter().filter(real).collect();
    worst.sort_by(|x, y| y.d.cmp(&x.d).then(x.o0.cmp(&y.o0)));
    let w: Vec<String> = worst
        .iter()
        .take(5)
        .map(|p| format!("+0x{:x}..+0x{:x} ({}: game {} rows, ours {})", at(p.o0), at(p.o1.saturating_sub(1).max(p.o0)), p.d, p.o1 - p.o0, p.m1 - p.m0))
        .collect();
    let cut_s = cut.map_or(String::new(), |p| format!("; cut-off end not counted ({} rows)", p.d));
    let noise_s = if noise > 0 { format!(" (+{} rows that are only alignment nops, not counted)", noise) } else { String::new() };
    (
        total,
        format!(
            "piece score (registers and stack masked): {} rows in {} of {} pieces{}{}{}{}",
            total,
            bad,
            ps.len(),
            noise_s,
            cut_s,
            if w.is_empty() { "" } else { "; worst: " },
            w.join(", ")
        ),
    )
}

/// Before/after compare of two f4check listings of the same function (`route --full A --vs B`, `doctor --vs B`):
/// row score, piece score, select order, frame, whether our code is byte-for-byte the same, and the game ranges that
/// got fixed or broken (by piece).
/// One listing's game column, our column, which game rows sit in a differing piece, and each game row's offset.
pub fn game_rows_bad(p: &Path) -> Result<(Vec<String>, Vec<String>, Vec<bool>, Vec<u32>), String> {
    let (orig, mine) = load_full_columns(p)?;
    let mut bad = vec![false; orig.len()];
    for q in pieces(&orig, &mine).iter().filter(|q| q.d > 0 && !noise_piece(&orig, &mine, q)) {
        bad[q.o0..q.o1].iter_mut().for_each(|b| *b = true);
    }
    let offs = load_orig_offsets(p);
    Ok((orig, mine, bad, offs))
}

/// vs_report's frame part (round 2 X19): `; frame 0x28 -> 0x38`, `none` for a side with no frame found in its
/// prologue (a leaf with no `sub rsp`), nothing when neither side has one.
fn frame_part(a: Option<i64>, b: Option<i64>) -> String {
    if a.is_none() && b.is_none() {
        return String::new();
    }
    let fr = |f: Option<i64>| f.map_or("none".to_string(), |v| format!("0x{:x}", v));
    format!("; frame {} -> {}", fr(a), fr(b))
}

pub fn vs_report(a_path: &Path, b_path: &Path) -> Result<String, String> {
    struct Side {
        rows: usize,
        piece: usize,
        mine: Vec<String>,
        bad: Vec<bool>,
        sel: (String, String),
        frame: Option<i64>,
    }
    let side = |p: &Path| -> Result<(Side, Vec<String>, Vec<u32>), String> {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {}", p.display(), e))?;
        let (orig, mine, bad, offs) = game_rows_bad(p)?;
        let s = Side {
            rows: text.lines().filter(|l| l.starts_with('!')).count(),
            piece: piece_score_line(&orig, &mine, &offs).0,
            sel: select_order(&mine),
            frame: frame_size(&mine),
            mine,
            bad,
        };
        Ok((s, orig, offs))
    };
    let (a, ga, offs) = side(a_path)?;
    let (b, gb, _) = side(b_path)?;
    if ga != gb {
        return Err("the two listings are not of the same game function".into());
    }
    let (gi, _) = select_order(&ga);
    let wrong = |s: &str| if s.len() == gi.len() { gi.chars().zip(s.chars()).filter(|(x, y)| x != y).count().to_string() } else { format!("n={}", s.len()) };
    let mut out = format!(
        "vs: rows {} -> {} ({:+}, raw count); piece score {} -> {} ({:+}); int selects wrong {} -> {}{}",
        a.rows, b.rows, b.rows as i64 - a.rows as i64, a.piece, b.piece, b.piece as i64 - a.piece as i64,
        wrong(&a.sel.0), wrong(&b.sel.0), frame_part(a.frame, b.frame)
    );
    if a.mine == b.mine {
        out.push_str("\nvs: our code is the SAME in both (this edit changed nothing)\nverdict: no change");
        return Ok(out);
    }
    // game row ranges whose piece went from wrong to right (fixed) or right to wrong (broken); the cut-off end apart
    let mv = row_moves(&a.bad, &b.bad, cut_from(&ga, &a.mine, &b.mine));
    let at = |i: usize| offs.get(i).copied().unwrap_or(0);
    for (name, rs) in [("fixed", &mv.fixed), ("broken", &mv.broken)] {
        let n: usize = rs.iter().map(|r| r.1 - r.0).sum();
        let mut rs = rs.clone();
        rs.sort_by(|x, y| (y.1 - y.0).cmp(&(x.1 - x.0)));
        let w: Vec<String> = rs.iter().take(5).map(|r| format!("+0x{:x}..+0x{:x}", at(r.0), at(r.1 - 1))).collect();
        out.push_str(&format!("\nvs: game rows {}: {}{}{}", name, n, if w.is_empty() { "" } else { " at " }, w.join(", ")));
    }
    if mv.cut_moved > 0 {
        out.push_str(&format!("\nvs: cut-off end moved ({} game rows): not counted as a fix", mv.cut_moved));
    }
    shape_lines(&ga, &a.mine, &b.mine, Some((&mv, &offs))).iter().for_each(|l| out.push_str(&format!("\n{}", l)));
    merge_check(a_path, b_path, &offs).0.iter().for_each(|l| out.push_str(&format!("\n{}", l)));
    Ok(out)
}

/// The source beside a listing (`t28.cpp.full` -> `t28.cpp`) and the try's name (`t28`).
fn src_of(full: &Path) -> (PathBuf, String) {
    let s = full.to_string_lossy();
    let cpp = PathBuf::from(s.strip_suffix(".full").unwrap_or(&s));
    let name = cpp.file_name().map(|n| n.to_string_lossy().trim_end_matches(".cpp").to_string()).unwrap_or_default();
    (cpp, name)
}

/// Per game row of a .full: exact (the same text, or only a rip name / jump target differs). Registers count here,
/// unlike the pieces: a block that differs only in registers is not exact.
fn exact_rows(p: &Path) -> Vec<bool> {
    let same = |r: &FullDiffRow<'_>| !r.rhs.is_empty() && strip_for_norm(&mask_jump(r.lhs)) == strip_for_norm(&mask_jump(r.rhs));
    std::fs::read_to_string(p).unwrap_or_default().lines().filter_map(parse_full_row).filter(|r| !r.lhs.is_empty())
        .map(|r| r.tag != '!' || same(&r)).collect()
}

/// Half wins of two tries A and B of one function: the game rows where each is exact and the other is not (exact_rows,
/// the cut-off end left out), and whether one source can take both. Their sources (`t28.cpp` beside `t28.cpp.full`)
/// are compared line by line: one changed place = two spellings of the same code (no merge); more places = B with each
/// of A's changes is a merge to try. Returns the lines and those merges (name, text). Nothing when one side has no half
/// of its own.
pub fn merge_check(a_full: &Path, b_full: &Path, offs: &[u32]) -> (Vec<String>, Vec<(String, String)>) {
    let (Ok((ga, ma)), Ok((gb, mb))) = (load_full_columns(a_full), load_full_columns(b_full)) else { return (Vec::new(), Vec::new()) };
    let bad = |p: &Path| exact_rows(p).iter().map(|e| !e).collect::<Vec<bool>>();
    let (ba, bb) = (bad(a_full), bad(b_full));
    if ga != gb || ba.len() != ga.len() || bb.len() != gb.len() {
        return (Vec::new(), Vec::new());
    }
    let mv = row_moves(&ba, &bb, cut_from(&ga, &ma, &mb));
    if mv.fixed.is_empty() || mv.broken.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let ((a_cpp, an), (b_cpp, bn)) = (src_of(a_full), src_of(b_full));
    let at = |i: usize| offs.get(i).copied().unwrap_or(0);
    let half = |rs: &[(usize, usize)]| {
        let n: usize = rs.iter().map(|r| r.1 - r.0).sum();
        format!("{} rows at {}", n, rs.iter().take(4).map(|r| format!("+0x{:x}..+0x{:x}", at(r.0), at(r.1 - 1))).collect::<Vec<_>>().join(", "))
    };
    let mut out = vec![format!("half wins: {} is exact where {} is not: {}; {} is exact where {} is not: {}", an, bn, half(&mv.broken), bn, an, half(&mv.fixed))];
    let read = |p: &Path| std::fs::read_to_string(p).ok().map(|t| t.replace("\r\n", "\n").lines().map(String::from).collect::<Vec<String>>());
    let (Some(a), Some(b)) = (read(&a_cpp), read(&b_cpp)) else {
        out.push(format!("merge: no sources to compare ({} / {} not found)", a_cpp.display(), b_cpp.display()));
        return (out, Vec::new());
    };
    let mut ps = Vec::new();
    cut_pieces((&b, &a), &b, &a, 0, b.len(), 0, a.len(), &mut ps);
    ps.retain(|p| p.d > 0);
    let lines = |p: &Piece| if p.o1 > p.o0 + 1 { format!("{}..{}", p.o0 + 1, p.o1) } else { format!("{}", p.o0 + 1) };
    match ps.len() {
        0 => out.push("merge: the two sources are the same text (the listings differ by flags or headers)".to_string()),
        1 => out.push(format!(
            "merge: no: {} and {} differ in one place only ({} line {}): both halves come from two spellings of the same code; look for a third spelling of that place that gives both",
            an, bn, bn, lines(&ps[0])
        )),
        n => out.push(format!(
            "merge: maybe: {} and {} differ in {} places ({} lines {}); {} with each of {}'s changes is a merge to try (`route --try` builds and scores them)",
            an, bn, n, bn, ps.iter().map(lines).collect::<Vec<_>>().join(", "), bn, an
        )),
    }
    let merges = if ps.len() < 2 {
        Vec::new()
    } else {
        ps.iter()
            .enumerate()
            .map(|(k, p)| {
                let mut t: Vec<String> = b[..p.o0].to_vec();
                t.extend_from_slice(&a[p.m0..p.m1]);
                t.extend_from_slice(&b[p.o1..]);
                (format!("{}.merge{}", bn, k + 1), t.join("\n") + "\n")
            })
            .collect()
    };
    (out, merges)
}

/// Runs the checker line CMD (`{cpp}` and `{full}` filled in) for each (cpp, full) pair, JOBS at once, 300 s each;
/// problems are printed. On Windows the line goes to `cmd /S /C "LINE"` unchanged, so quoted paths survive.
/// The shell line of one check: `{cpp}` / `{full}` become quoted full paths (added at the end when the line has
/// none), and the program, when it is a file (`chk.bat`, or an unquoted path with spaces), its quoted full path: cmd
/// does not search the current folder when NoDefaultCurrentDirectoryInExePath is set, and splits unquoted paths at
/// the spaces (round 14, W264).
pub fn check_line(cmd: &str, cpp: &str, full: &str) -> String {
    let abs = |p: &str| std::path::absolute(p).map(|a| a.display().to_string()).unwrap_or_else(|_| p.to_string());
    let mut cmd = cmd.trim().to_string();
    if !cmd.contains("{cpp}") {
        cmd.push_str(" {cpp} {full}");
    }
    let (prog, rest) = match cmd.strip_prefix('"') {
        Some(q) => q.split_once('"').map_or((q.to_string(), String::new()), |(p, r)| (p.to_string(), r.to_string())),
        None => {
            let words: Vec<&str> = cmd.split(' ').collect();
            let n = (1..=words.len()).rev().find(|&n| Path::new(&words[..n].join(" ")).is_file()).unwrap_or(1);
            (words[..n].join(" "), format!(" {}", words[n..].join(" ")).trim_end().to_string())
        }
    };
    let prog = if Path::new(&prog).is_file() || prog.contains(' ') { format!("\"{}\"", if Path::new(&prog).is_file() { abs(&prog) } else { prog }) } else { prog };
    let rest = rest.replace("\"{cpp}\"", "{cpp}").replace("\"{full}\"", "{full}")
        .replace("{cpp}", &format!("\"{}\"", abs(cpp))).replace("{full}", &format!("\"{}\"", abs(full)));
    format!("{}{}", prog, rest)
}

/// r11 item 11: f4check prints `MATCH  (under /O2 /GS- /MD /GR)` when a retry without /EHsc (or another accepted set)
/// matched, but its .full is still the diff of the pack's own flags. When the check's output (LOG) says MATCH and FULL
/// has `!` rows, FULL is kept as FULL.primary and FULL becomes the matching listing (the game's rows on both sides).
/// A note for the person, or "".
pub fn repair_fallback_match(log: &Path, full: &str) -> String {
    repair_after_check(log, full, true)
}

/// The checker's output (LOG) says MATCH: make FULL say so too. FRESH: FULL was written by this check.
/// - fresh with `!` rows: the fallback case above (FULL.primary kept, FULL = the matching listing).
/// - not fresh (missing, or left from an earlier run): f4check writes `--full-diff` only on NO MATCH, so a MATCH leaves
///   no .full (or a stale one). FULL becomes the matching listing built from the stale FULL or another .full of the
///   same function in its folder, or, when there is none, the one line `# MATCH: <checker line>`.
pub fn repair_after_check(log: &Path, full: &str, fresh: bool) -> String {
    let out = std::fs::read(log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let Some(m) = out.lines().map(str::trim).find(|l| l.starts_with("MATCH") && !l.starts_with("MATCH?")) else { return String::new() };
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !fresh {
        let fp = Path::new(full);
        let dir = fp.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let own = std::fs::read_to_string(fp).ok().filter(|t| !match_full_text(t).is_empty()).map(|t| (t, name(fp)));
        let sibling = || -> Option<(String, String)> {
            let stem = name(fp).split('.').next().unwrap_or("").to_string();
            let mut c: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path())
                .filter(|p| { let n = name(p); n.ends_with(".full") && p.as_path() != fp && n.starts_with(&format!("{}.", stem)) }).collect();
            c.sort_by_key(|p| name(p));
            c.into_iter().find_map(|p| std::fs::read_to_string(&p).ok().filter(|t| !match_full_text(t).is_empty()).map(|t| (t, name(&p))))
        };
        let (text, from) = match own.or_else(sibling) {
            Some((t, f)) => (match_full_text(&t), format!("the matching listing built from {}", f)),
            None => (format!("# MATCH: {}\n", m), "a one-line `# MATCH` marker (no other .full of this source's stem in the folder to copy the game's rows from)".to_string()),
        };
        if std::fs::write(full, text).is_err() {
            return String::new();
        }
        return format!("check: {} -> {}: the checker wrote no new .full (f4check writes --full-diff only on NO MATCH); wrote {}", name(fp), m, from);
    }
    let Ok(text) = std::fs::read_to_string(full) else { return String::new() };
    if !text.lines().any(|l| l.starts_with('!')) {
        return String::new();
    }
    let prim = format!("{}.primary", full);
    if std::fs::write(&prim, &text).is_err() {
        return String::new();
    }
    let _ = std::fs::write(full, match_full_text(&text));
    format!("check: {} -> {}: the checker wrote the diff of the pack's own flags to the .full although a retry matched; kept it as {} and wrote the matching listing (f4check writes --full-diff for its first flag set only)",
        Path::new(full).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), m, Path::new(&prim).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
}

/// A .full whose right side equals the game's (a MATCH), from any .full of that game function.
pub fn match_full_text(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        let Some(p) = l.find(" | ") else { continue };
        let left = l.get(2..p).unwrap_or("").trim_end();
        let mut sp = left.trim_start().splitn(2, char::is_whitespace);
        let (Some(off), Some(ins)) = (sp.next(), sp.next()) else { continue };
        if !off.starts_with("+0x") {
            continue;
        }
        let ins = ins.trim();
        out.push_str(&format!("  {:<8}  {:<40} | {}\n", off, ins, ins));
    }
    out
}

/// r11 item 5: the --check value at ARGV[I] and the words after it that belong to it: PowerShell and cmd split an
/// unquoted `C:\my projects\..\check.cmd {cpp} {full}` into several arguments. A following word joins while
/// the text so far is not an existing file or the word holds a `{placeholder}`; never an option or a .cpp / .full
/// file. (value, index of its last word)
pub fn join_check_words(argv: &[String], i: usize) -> (String, usize) {
    let mut v = argv[i].clone();
    let mut j = i;
    while let Some(n) = argv.get(j + 1) {
        if n.starts_with("--") || n.ends_with(".cpp") || n.ends_with(".full") {
            break;
        }
        let first_is_file = split_words(&v).first().map_or(false, |w| Path::new(w).is_file()) || Path::new(v.trim_matches('"')).is_file();
        if first_is_file && !n.contains('{') {
            break;
        }
        v.push(' ');
        v.push_str(n);
        j += 1;
    }
    (v, j)
}

/// Splits a command line into words: `"..."` quotes a word (a `\"` PowerShell left in is a quote too); outside quotes
/// whitespace separates.
pub fn split_words(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut any = false;
    let cs: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c == '\\' && i + 1 < cs.len() && cs[i + 1] == '"' {
            i += 1;
            q = !q;
            any = true;
        } else if c == '"' {
            q = !q;
            any = true;
        } else if c.is_whitespace() && !q {
            if any || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            any = false;
        } else {
            cur.push(c);
        }
        i += 1;
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The program and arguments of a check line, `{cpp}` / `{full}` filled in (added at the end when absent). The program:
/// a quoted path, else the longest run of the first words that names a file (an unquoted path with spaces), found as
/// given, beside CPP, in the current folder, or on PATH (with .cmd / .bat / .exe). Err(None): the line uses the shell
/// (`|`, `>`, `<`, `&&`); Err(Some(why)): the program is not found.
pub fn check_argv(cmd: &str, cpp: &str, full: &str) -> Result<(PathBuf, Vec<String>), Option<String>> {
    let cmd = cmd.trim();
    if uses_shell(cmd) {
        return Err(None);
    }
    let abs = |p: &str| std::path::absolute(p).map(|a| a.display().to_string()).unwrap_or_else(|_| p.to_string());
    let mut words = split_words(cmd);
    if words.is_empty() {
        return Err(Some("empty --check".to_string()));
    }
    if !words.iter().any(|w| w.contains("{cpp}")) {
        words.push("{cpp}".into());
        words.push("{full}".into());
    }
    let cpp_dir = Path::new(cpp).parent().map(Path::to_path_buf).unwrap_or_default();
    let exts: &[&str] = if cfg!(windows) { &["", ".cmd", ".bat", ".exe", ".com"] } else { &[""] };
    let find = |name: &str| -> Option<PathBuf> {
        let p = Path::new(name);
        let mut dirs: Vec<PathBuf> = Vec::new();
        if p.is_absolute() || name.contains('/') || name.contains('\\') {
            dirs.push(PathBuf::new());
        } else {
            dirs.push(PathBuf::new());
            dirs.push(cpp_dir.clone());
            dirs.extend(std::env::var_os("PATH").map(|v| std::env::split_paths(&v).collect::<Vec<_>>()).unwrap_or_default());
        }
        dirs.iter().flat_map(|d| exts.iter().map(move |e| d.join(format!("{}{}", name, e)))).find(|f| f.is_file())
    };
    // the program: the longest prefix of words that is a file (`C:\my projects\..\check.cmd` split by a shell)
    let mut prog: Option<(PathBuf, usize)> = None;
    for n in (1..=words.len()).rev() {
        // an empty word ("") is an argument, never part of the program name: Windows drops the trailing spaces it
        // would leave, so `"my chk.bat" "" ""` found the bat at n = 3 and lost both empty arguments
        if words[n - 1].trim().is_empty() {
            continue;
        }
        if let Some(f) = find(&words[..n].join(" ")) {
            prog = Some((f, n));
            break;
        }
    }
    // not found as a file: the shell runs the line as r10 did (a shell builtin, an alias, a name the shell resolves)
    let Some((prog, n)) = prog else {
        return Err(None);
    };
    let fill = |w: &str| w.replace("{cpp}", &abs(cpp)).replace("{full}", &abs(full));
    let prog = std::fs::canonicalize(&prog).map(|p| PathBuf::from(p.to_string_lossy().trim_start_matches(r"\\?\").to_string())).unwrap_or(prog);
    Ok((prog, words[n..].iter().map(|w| fill(w)).collect()))
}

/// Does the check line need a shell: redirection or pipes (`2>&1`, `>log.txt`, `|`), command lists (`;`, `&&`, `&`),
/// variables (`$HOME`, `%P14%`), `~/`, backquotes, or cmd's `call`? Then it runs through `sh -c` / `cmd /C` as in r10.
pub fn uses_shell(cmd: &str) -> bool {
    // outside double quotes only
    let mut bare = String::new();
    let mut q = false;
    for ch in cmd.chars() {
        if ch == '"' { q = !q; continue; }
        if !q { bare.push(ch); }
    }
    let first = bare.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    bare.chars().any(|c| matches!(c, '|' | '>' | '<' | ';' | '&' | '`' | '$'))
        || Regex::new(r"%[A-Za-z_][A-Za-z0-9_]*%").unwrap().is_match(cmd)
        || bare.split_whitespace().any(|w| w.starts_with('~'))
        || first == "call"
        || (cfg!(not(windows)) && cmd.contains('$'))
}

/// Runs the check line for each (cpp, full) pair, JOBS at a time, 300 s each. Returns one message per check that
/// gave no new .full: its line, exit code and last output lines (a silent "no .full" told the worker nothing).
pub fn run_checks(pairs: &[(String, String)], cmd: &str, jobs: usize) -> Vec<String> {
    let mut msgs = Vec::new();
    for (k, chunk) in pairs.chunks(jobs.max(1)).enumerate() {
        let hs: Vec<_> = chunk.iter().enumerate().map(|(i, (cpp, full))| {
            let line = check_line(cmd, cpp, full);
            let (cmd_s, cpp_s) = (cmd.to_string(), cpp.clone());
            let full = full.clone();
            // one log per check in this process (the sweep runs several run_checks at once: a shared name mixed the
            // outputs of two checks)
            static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let log = std::env::temp_dir().join(format!("f4pred_check_{}_{}_{}_{}.log", std::process::id(), k, i, seq));
            std::thread::spawn(move || {
                let t_start = std::time::SystemTime::now();
                let why = |code: String| {
                    let out = std::fs::read(&log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                    let _ = std::fs::remove_file(&log);
                    let fresh = std::fs::metadata(&full).and_then(|m| m.modified()).map_or(false, |m| m >= t_start);
                    if fresh {
                        return String::new();
                    }
                    let tail: Vec<&str> = out.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
                    format!("tries: check gave no new {} ({}): {}\n    last output: {}", full, code, line,
                        if tail.is_empty() { "(none)".to_string() } else { tail[tail.len().saturating_sub(6)..].join(" / ") })
                };
                // r11 item 5: the program and its arguments are started directly (no `cmd /C` line to quote): a path
                // with spaces, a bare `check.bat` in the source's folder or the current one, or on PATH all work; a
                // .bat / .cmd gets its arguments escaped by Rust's own batch-file rules. A line with shell operators
                // (`|`, `>`, `&&`) still goes to the shell.
                let mut c = match check_argv(&cmd_s, &cpp_s, &full) {
                    Ok((prog, args)) => {
                        let mut c = std::process::Command::new(prog);
                        c.args(args);
                        c
                    }
                    Err(None) if cfg!(windows) => {
                        let mut c = std::process::Command::new("cmd");
                        #[cfg(windows)]
                        std::os::windows::process::CommandExt::raw_arg(c.arg("/S").arg("/C"), format!("\"{}\"", line));
                        c
                    }
                    Err(None) => {
                        let mut c = std::process::Command::new("sh");
                        c.arg("-c").arg(&line);
                        c
                    }
                    Err(Some(e)) => return format!("tries: check not started: {}", e),
                };
                // output to a log file, not a pipe: a full pipe would stall the check while we poll
                let Some((o, e)) = std::fs::File::create(&log).ok().and_then(|o| o.try_clone().ok().map(|e| (o, e))) else {
                    return format!("tries: check log {}: cannot write", log.display());
                };
                let Ok(mut ch) = c.stdout(o).stderr(e).spawn() else {
                    return format!("tries: check failed to start: {}", line);
                };
                let t0 = std::time::Instant::now();
                loop {
                    match ch.try_wait() {
                        Ok(Some(st)) => {
                            let fresh = std::fs::metadata(&full).and_then(|m| m.modified()).map_or(false, |m| m >= t_start);
                            let note = repair_after_check(&log, &full, fresh);
                            let w = why(st.code().map_or("no exit code".to_string(), |c| format!("exit {}", c)));
                            return [note, w].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("\n");
                        }
                        Ok(None) if t0.elapsed().as_secs() >= 300 => {
                            let _ = ch.kill();
                            return why("stopped after 300 s".to_string());
                        }
                        Ok(None) => std::thread::sleep(std::time::Duration::from_millis(200)),
                        Err(e) => return why(format!("wait: {}", e)),
                    }
                }
            })
        }).collect();
        msgs.extend(hs.into_iter().filter_map(|h| h.join().ok()).filter(|m| !m.is_empty()));
    }
    msgs
}

/// Why merge_check found no half wins for `route --try` (round 2 X15): `: <reason>` (merge_check's own early returns).
fn no_half_wins(a: &Path, b: &Path) -> String {
    let (Ok((ga, ma)), Ok((gb, mb))) = (load_full_columns(a), load_full_columns(b)) else { return String::new() };
    let (ea, eb) = (exact_rows(a), exact_rows(b));
    if ga != gb || ea.len() != ga.len() || eb.len() != gb.len() {
        return ": the listings are not of the same length".to_string();
    }
    let bad = |e: &[bool]| e.iter().map(|x| !x).collect::<Vec<bool>>();
    let mv = row_moves(&bad(&ea), &bad(&eb), cut_from(&ga, &ma, &mb));
    let (an, bn) = (src_of(a).1, src_of(b).1);
    match (mv.broken.is_empty(), mv.fixed.is_empty()) {
        (true, true) => ": neither try has exact game rows the other lacks (no half wins)".to_string(),
        (true, false) => format!(": {} has no exact game rows that {} lacks (no half wins)", an, bn),
        _ => format!(": {} has no exact game rows that {} lacks (no half wins)", bn, an),
    }
}

/// `route --vs A --full B --try`: writes B with each of A's changes (`B.mergeK.cpp` beside B's source), builds them
/// with the local checker (--check, F4PRED_CHECK, else the project's f4.bat with --pack and the unit's flags) and
/// prints the tries table against B.
fn merge_tries(a: &Path, b: &Path, check: Option<String>, pack: Option<String>, flags: Option<String>, jobs: usize) -> i32 {
    let (Ok((ga, _)), Ok((gb, _))) = (load_full_columns(a), load_full_columns(b)) else {
        eprintln!("f4pred route --try: cannot read {} or {}", a.display(), b.display());
        return 2;
    };
    if ga != gb {
        eprintln!("f4pred route --try: the two listings are not of the same game function");
        return 2;
    }
    let (lines, merges) = merge_check(a, b, &load_orig_offsets(a));
    // round 2 X15: the --vs report first (it ends with merge_check's lines)
    match vs_report(a, b) {
        Ok(t) => println!("{}", t),
        Err(_) => lines.iter().for_each(|l| println!("{}", l)),
    }
    if merges.is_empty() {
        println!("merge --try: nothing to build{}", if lines.is_empty() { no_half_wins(a, b) } else { String::new() });
        return 0;
    }
    let b_cpp = src_of(b).0;
    let dir = b_cpp.parent().map(Path::to_path_buf).unwrap_or_default();
    let pack_dir = pack.map(PathBuf::from).map(|p| if p.is_file() { p.parent().map(Path::to_path_buf).unwrap_or(p) } else { p })
        .or_else(|| b.ancestors().skip(1).find(|d| d.join("pack.json").is_file()).map(Path::to_path_buf));
    let flags = flags.unwrap_or_else(|| crate::doctor::default_flags_and_note(Some(&b.to_string_lossy()), pack_dir.as_ref().map(|p| p.to_string_lossy().into_owned()).as_deref()).0);
    let cmd = check.or_else(|| pack_dir.as_ref().and_then(|p| local_check_cmd(&b_cpp, p, &flags)));
    let mut fulls = vec![b.to_path_buf()];
    let mut names = vec![src_of(b).1];
    let mut pairs = Vec::new();
    for (name, text) in &merges {
        let cpp = dir.join(format!("{}.cpp", name));
        if let Err(e) = std::fs::write(&cpp, text) {
            eprintln!("f4pred route --try: write {}: {}", cpp.display(), e);
            return 1;
        }
        println!("wrote {}", cpp.display());
        let full = format!("{}.full", cpp.display());
        pairs.push((cpp.display().to_string(), full.clone()));
        fulls.push(PathBuf::from(full));
        names.push(name.clone());
    }
    match cmd {
        Some(c) => run_checks(&pairs, &c, jobs).iter().for_each(|m| println!("{}", m)),
        None => println!("merge --try: no checker found (give --pack DIR, --check CMD or F4PRED_CHECK); the merge files are written, build them yourself"),
    }
    tries_table(&fulls, &names).iter().for_each(|l| println!("{}", l));
    0
}

/// The local checker line for `--try` (F4PRED_CHECK wins over it): the project's `f4.bat` in a folder above SRC or
/// above this exe, with the pack folder and flags, writing the listing to `{full}`. Never a site call.
pub fn local_check_cmd(src: &Path, pack_dir: &Path, flags: &str) -> Option<String> {
    if let Some(c) = std::env::var("F4PRED_CHECK").ok().filter(|s| !s.trim().is_empty()) {
        return Some(c);
    }
    let plain = |p: PathBuf| PathBuf::from(p.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let bat = [std::fs::canonicalize(src).ok(), std::env::current_exe().ok()]
        .into_iter()
        .flatten()
        .find_map(|p| p.ancestors().map(|a| a.join("f4.bat")).find(|f| f.is_file()))
        .map(plain)?;
    let pack = std::fs::canonicalize(pack_dir).map(plain).unwrap_or(pack_dir.to_path_buf());
    Some(format!("\"{}\" \"{{cpp}}\" --pack \"{}\" --flags \"{}\" --full-diff \"{{full}}\"", bat.display(), pack.display(), flags))
}

/// Game rows whose piece went wrong -> right (fixed) or right -> wrong (broken) between two listings of one game
/// function, as row ranges; rows from the cut-off end on are left out of both and counted apart (cut_moved).
pub struct RowMoves {
    pub fixed: Vec<(usize, usize)>,
    pub broken: Vec<(usize, usize)>,
    pub cut_moved: usize,
}

pub fn row_moves(a_bad: &[bool], b_bad: &[bool], cut_from: usize) -> RowMoves {
    let ranges = |want: (bool, bool)| {
        let mut rs: Vec<(usize, usize)> = Vec::new();
        for i in 0..cut_from.min(a_bad.len()).min(b_bad.len()) {
            if (a_bad[i], b_bad[i]) == want {
                match rs.last_mut() {
                    Some(r) if r.1 == i => r.1 = i + 1,
                    _ => rs.push((i, i + 1)),
                }
            }
        }
        rs
    };
    let cut_moved = (cut_from..a_bad.len().min(b_bad.len())).filter(|&i| a_bad[i] != b_bad[i]).count();
    RowMoves { fixed: ranges((true, false)), broken: ranges((false, true)), cut_moved }
}

/// The first game row of the cut-off end (f4check stops our side at the game's length: the last piece of a cut listing
/// moves with any length change), or the game's length when neither listing is cut.
pub fn cut_from(game: &[String], a: &[String], b: &[String]) -> usize {
    [a, b]
        .iter()
        .filter(|m| detect_truncated_diff(game, m))
        .filter_map(|m| pieces(game, m).pop().filter(|p| p.d > 0 && p.o1 == game.len()).map(|p| p.o0))
        .min()
        .unwrap_or(game.len())
}

/// One listing column's shape: what a source change must not move to still be the same code (frame, saves, blocks,
/// instructions, calls), plus 16-byte stack slots that are stored and never read (a const& temp's home).
struct Shape {
    frame: Option<i64>,
    saves: BTreeSet<String>,
    branches: usize,
    calls: usize,
    dead16: usize,
}

fn shape_of(col: &[String]) -> Shape {
    const SAVED: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
    let mut saves = BTreeSet::new();
    // prologue = the rows before the first branch: pushes and register stores to [rsp+..] of callee-saved registers
    for r in col.iter().take_while(|r| !r.starts_with('j')) {
        let src = r.rsplit(", ").next().unwrap_or("");
        let xmm_saved = src.strip_prefix("xmm").and_then(|n| n.parse::<u32>().ok()).map_or(false, |n| n >= 6);
        if let Some(x) = r.strip_prefix("push ") {
            saves.insert(x.to_string());
        } else if r.contains("ptr [rsp") && r.split(',').count() == 2 && (SAVED.contains(&src) || xmm_saved) {
            saves.insert(src.to_string());
        }
    }
    // 16-byte slots written by a store and named in no other row
    let mut uses: HashMap<String, (usize, usize)> = HashMap::new(); // slot -> (16-byte stores, other uses)
    for r in col {
        for c in stack_rx().find_iter(r) {
            let e = uses.entry(c.as_str().to_string()).or_default();
            let store16 = r.starts_with("mov") && r.contains(&format!("xmmword ptr {},", c.as_str()));
            if store16 { e.0 += 1 } else { e.1 += 1 }
        }
    }
    Shape {
        frame: frame_size(col),
        saves,
        branches: col.iter().filter(|r| r.starts_with('j') || r.starts_with("ret")).count(),
        calls: col.iter().filter(|r| r.starts_with("call")).count(),
        dead16: uses.values().filter(|u| u.0 > 0 && u.1 == 0).count(),
    }
}

/// The callee-saved registers a listing column saves in its prologue (pushes and stores to [rsp+..]).
pub fn saved_regs(col: &[String]) -> BTreeSet<String> {
    shape_of(col).saves
}

/// One line when the two sides save a different number of callee-saved registers: that is one more saved register
/// (a value the function keeps across a call or a loop), not a local, even when the frame size moves with it.
pub fn saved_regs_line(orig: &[String], mine: &[String]) -> Option<String> {
    let (g, o) = (saved_regs(orig), saved_regs(mine));
    if g.len() == o.len() {
        return None;
    }
    let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(" ");
    let n = g.len().abs_diff(o.len());
    Some(format!(
        "saved registers: the game saves {} ({}), ours {} ({}): {} {} more saved register{}, not a local",
        g.len(), list(&g), o.len(), list(&o),
        if g.len() > o.len() { "the game has" } else { "ours has" },
        if n == 1 { "one".to_string() } else { n.to_string() },
        if n == 1 { "" } else { "s" }
    ))
}

/// A row with its jump target masked (our targets move whenever any instruction above changes length).
fn mask_jump(r: &str) -> String {
    match r.split_once(" +0x") {
        Some((m, _)) if m.starts_with('j') => format!("{} L", m),
        _ => r.to_string(),
    }
}

/// Damage labels for a before/after pair of our listings (A -> B, one game function): is the SHAPE broken (frame,
/// saved registers, blocks, instructions, calls, extra or missing ops: likely not the real code) or is it only RIPPLE
/// (registers, stack slots, operand order, issue order: may be the real code, our other mistakes moved)?
/// The user's rule 2026-12-06: the bytes decide, but a right fix can cost rows through ripple. Each shape part is judged
/// against the game: a part that moved closer to the game's is not damage (round 8: floorf giving the game's exact
/// instructions was called broken). MOVES (route --vs): the game rows fixed and broken by piece; with them a change that
/// breaks rows that matched before is `shape changed`, not ripple only.
pub fn shape_lines(game: &[String], a: &[String], b: &[String], moves: Option<(&RowMoves, &[u32])>) -> Vec<String> {
    if a == b {
        return vec!["verdict: no change".into()];
    }
    let (sa, sb, sg) = (shape_of(a), shape_of(b), shape_of(game));
    let cut = detect_truncated_diff(game, b) || detect_truncated_diff(game, a);
    let dn = |x: i64| if x == 0 { "same".to_string() } else { format!("{:+}", x) };
    let fdiff = match (sa.frame, sb.frame) {
        (Some(x), Some(y)) => y - x,
        _ => 0,
    };
    let mut frame = match fdiff {
        0 => "frame same".to_string(),
        d if d > 0 => format!("frame bigger by 0x{:x}", d),
        d => format!("frame smaller by 0x{:x}", -d),
    };
    // agent Y 2026-12-06: `const T& x = f();` on a returned class temp gives it a 16-byte home and one dead store per
    // inlined copy, so the frame grows by 16 per copy
    let k = sb.dead16 as i64 - sa.dead16 as i64;
    if fdiff > 0 && k > 0 && fdiff == 16 * k {
        frame.push_str(&format!(" (= {} temp homes stored and never read: likely const& bound to a returned value)", k));
    }
    let (ka, kb, kg): (Vec<String>, Vec<String>, Vec<String>) =
        (a.iter().map(|r| mask_jump(r)).collect(), b.iter().map(|r| mask_jump(r)).collect(), game.iter().map(|r| mask_jump(r)).collect());
    let (ma, mb, mg) = (mask_regs_list(&ka), mask_regs_list(&kb), mask_regs_list(&kg));
    let (ops, _, _) = compute_bag_diff_ops(&ma, &mb);
    let ripple = edit_count(&ka, &kb).saturating_sub(ops) / 2;
    let ins = b.len() as i64 - a.len() as i64;
    let saves_same = sa.saves == sb.saves;
    // distance of each part to the game's, A then B: a part B moved closer is not damage, one it moved away or sideways is
    let far = |x: i64, y: i64| (x - y).abs();
    let sdist = |s: &BTreeSet<String>| s.symmetric_difference(&sg.saves).count() as i64;
    let fd = |f: Option<i64>| match (f, sg.frame) { (Some(x), Some(g)) => far(x, g), _ => 0 };
    // (changed, distance A, distance B, name); a cut listing (f4check stops our side at the game's length) has no
    // reliable counts past the cut
    let parts: [(bool, i64, i64, &str); 5] = [
        (fdiff != 0, fd(sa.frame), fd(sb.frame), "frame"),
        (!saves_same, sdist(&sa.saves), sdist(&sb.saves), "saved registers"),
        (!cut && sa.branches != sb.branches, far(sa.branches as i64, sg.branches as i64), far(sb.branches as i64, sg.branches as i64), "blocks"),
        (!cut && (ins != 0 || ops > 0), compute_bag_diff_ops(&mg, &ma).0 as i64, compute_bag_diff_ops(&mg, &mb).0 as i64, "instructions"),
        (!cut && sa.calls != sb.calls, far(sa.calls as i64, sg.calls as i64), far(sb.calls as i64, sg.calls as i64), "calls"),
    ];
    let broken: Vec<&str> = parts.iter().filter(|x| x.0 && x.2 >= x.1).map(|x| x.3).collect();
    let closer: Vec<&str> = parts.iter().filter(|x| x.0 && x.2 < x.1).map(|x| x.3).collect();
    // past a cut the counts are the cut's, not the code's (F6: `calls differ (2 -> 1)` was the cut-off call)
    let nj = |s: String| if cut { "not judged (cut)".to_string() } else { s };
    let mut out = vec![
        format!(
            "shape: {}; saved regs {}; blocks {}; instructions {}; calls {}",
            frame,
            if saves_same { "same" } else { "differ" },
            nj(if sa.branches == sb.branches { "same".to_string() } else { format!("differ ({} -> {} branches)", sa.branches, sb.branches) }),
            nj(format!("{}{}", dn(ins), if ops > 0 { format!(" ({} extra or missing ops)", ops) } else { String::new() })),
            nj(if sa.calls == sb.calls { "same".to_string() } else { format!("differ ({} -> {})", sa.calls, sb.calls) }),
        ),
        format!("ripple: {} rows differ only in registers, stack slots, operand order or issue order", ripple),
    ];
    if cut {
        out.push("note: a listing is cut at the game's length: blocks, instructions and calls are not judged".into());
    }
    let closer_s = if closer.is_empty() { String::new() } else { format!(" (closer to the game: {})", closer.join(", ")) };
    let done = !cut && game == b;
    let n_broken = moves.map_or(0, |m| m.0.broken.iter().map(|r| r.1 - r.0).sum::<usize>());
    out.push(if done {
        "verdict: matches the game (no differing piece left)".into()
    } else if !broken.is_empty() {
        format!("verdict: shape broken ({}): likely not the real code{}", broken.join(", "), closer_s)
    } else if n_broken > 0 {
        let (m, offs) = moves.unwrap();
        let at: Vec<String> = m.broken.iter().take(3).map(|r| format!("+0x{:x}", offs.get(r.0).copied().unwrap_or(0))).collect();
        format!("verdict: shape changed: {} game rows that matched before now differ at {}{}", n_broken, at.join(", "), closer_s)
    } else {
        format!("verdict: ripple only: may be the real code, keep as a candidate{}", closer_s)
    });
    out.push("looks: does it read like real code? only a person can judge that".into());
    out
}

/// Operand order of every SIMD select AND, read from one listing column by register flow (any function; idea and
/// first version: tools' Fable research, selmetric.py). A register holds a compare MASK (cmp*ps / pcmpeq / pcmpgt,
/// and/or of masks, also through stack spills) or a VALUE. At an AND of a mask and a value:
/// `V` = value first, in a fresh copy (`movdqa t, value ; pand t, mask`), `v` = value first, the value dies,
/// `M` = mask first (`pand mask, value`: the mask is overwritten, so a live mask costs a copy).
/// Returns (int sites `pand`, float sites `andps`), each a string of V/v/M in listing order.
pub fn select_order(col: &[String]) -> (String, String) {
    #[derive(Clone, Copy, PartialEq)]
    enum K {
        Mask,
        Val,
    }
    let mut regs: HashMap<String, (K, bool)> = HashMap::new(); // kind, fresh copy of a register
    let mut mem: HashMap<String, K> = HashMap::new();
    let (mut int_s, mut flt_s) = (String::new(), String::new());
    let is_x = |o: &str| o.starts_with("xmm") && o[3..].chars().all(|c| c.is_ascii_digit());
    for ins in col {
        let (mn, ops) = ins.split_once(' ').unwrap_or((ins.as_str(), ""));
        let (dst, src) = match ops.split_once(", ") {
            Some((d, s)) => (d.trim(), s.trim()),
            None => (ops.trim(), ""),
        };
        let kind = |o: &str| -> K {
            if is_x(o) {
                regs.get(o).map_or(K::Val, |x| x.0)
            } else {
                *mem.get(o).unwrap_or(&K::Val)
            }
        };
        let (dk, sk) = (kind(dst), kind(src));
        let out: K = match mn {
            m if (m.starts_with("cmp") && (m.ends_with("ps") || m.ends_with("pd"))) || m.starts_with("pcmpeq") || m.starts_with("pcmpgt") => K::Mask,
            "movaps" | "movdqa" | "movups" | "movdqu" | "movapd" => {
                if is_x(dst) {
                    regs.insert(dst.to_string(), (sk, is_x(src)));
                } else if is_x(src) {
                    mem.insert(dst.to_string(), sk);
                }
                continue;
            }
            "pand" | "andps" | "andpd" => {
                let site = match (dk, sk) {
                    (K::Mask, K::Val) => Some('M'),
                    (K::Val, K::Mask) => Some(if regs.get(dst).map_or(false, |x| x.1) { 'V' } else { 'v' }),
                    _ => None,
                };
                if let Some(c) = site {
                    if mn == "pand" { int_s.push(c) } else { flt_s.push(c) }
                }
                if dk == K::Mask && sk == K::Mask { K::Mask } else { K::Val }
            }
            "pandn" | "andnps" | "andnpd" | "por" | "orps" | "orpd" => {
                if dk == K::Mask && sk == K::Mask { K::Mask } else { K::Val }
            }
            _ => K::Val,
        };
        if is_x(dst) {
            regs.insert(dst.to_string(), (out, false));
        }
    }
    (int_s, flt_s)
}

/// One line comparing the game's and our select operand order (see `select_order`); None when neither side has any.
pub fn select_order_line(orig: &[String], mine: &[String]) -> Option<String> {
    let (gi, gf) = select_order(orig);
    let (oi, of) = select_order(mine);
    if gi.is_empty() && gf.is_empty() && oi.is_empty() && of.is_empty() {
        return None;
    }
    let c = |s: &str| format!("V={} v={} M={} (n={})", s.matches('V').count(), s.matches('v').count(), s.matches('M').count(), s.len());
    // same site count: list how many sites flip (game order vs ours, in listing order)
    let d = |g: &str, o: &str| {
        if g.len() == o.len() {
            format!(", {} differ", g.chars().zip(o.chars()).filter(|(a, b)| a != b).count())
        } else {
            String::new()
        }
    };
    Some(format!(
        "select order (listing, register flow; V/v value first, M mask first): int pand game {} | ours {}{}; float andps game {} | ours {}{}",
        c(&gi), c(&oi), d(&gi, &oi), c(&gf), c(&of), d(&gf, &of)
    ))
}

/// And/and-not splits (one value ANDed with a mask and with the mask's complement: `movaps A, S; andps A, W` before
/// `andnps X, Y`, {S, W} = {X, Y}): which input the copy takes. M = the mask (X, the register `andnps` overwrites),
/// V = the value (Y). No OR follows, so `select_order` does not see these. One char per site, in listing order.
pub fn split_copies(col: &[String]) -> Vec<(usize, char)> {
    let ops = |s: &str| -> (String, Vec<String>) {
        let (mn, rest) = s.split_once(' ').unwrap_or((s, ""));
        (mn.to_string(), rest.split(", ").map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).collect())
    };
    let mut out = Vec::new();
    for i in 0..col.len() {
        let (mn, o) = ops(&col[i]);
        if !matches!(mn.as_str(), "andnps" | "andnpd" | "pandn") || o.len() != 2 {
            continue;
        }
        let (x, y) = (&o[0], &o[1]);
        'find: for j in (i.saturating_sub(8)..i).rev() {
            let (mj, oj) = ops(&col[j]);
            if !matches!(mj.as_str(), "andps" | "andpd" | "pand") || oj.len() != 2 {
                continue;
            }
            for k in (j.saturating_sub(4)..j).rev() {
                let (mk, ok) = ops(&col[k]);
                if matches!(mk.as_str(), "movaps" | "movapd" | "movdqa") && ok.len() == 2 && ok[0] == oj[0] {
                    let (s, w) = (&ok[1], &oj[1]);
                    if (s == x && w == y) || (s == y && w == x) {
                        out.push((i, if s == x { 'M' } else { 'V' }));
                        break 'find;
                    }
                }
            }
        }
    }
    out
}

/// One line comparing the and/and-not split copies (see `split_copies`); None when neither side has any.
pub fn split_copy_line(orig: &[String], mine: &[String], offs: &[u32]) -> Option<String> {
    let (g, o) = (split_copies(orig), split_copies(mine));
    if g.is_empty() && o.is_empty() {
        return None;
    }
    let c = |s: &[(usize, char)]| format!("M={} V={} (n={})", s.iter().filter(|x| x.1 == 'M').count(), s.iter().filter(|x| x.1 == 'V').count(), s.len());
    let diff: Vec<usize> = g.iter().zip(o.iter()).filter(|(a, b)| a.1 != b.1).map(|(a, _)| a.0).collect();
    let at: Vec<String> = diff.iter().take(4).map(|&i| format!("+0x{:x}", offs.get(i).copied().unwrap_or(0))).collect();
    Some(format!(
        "and/and-not split copy (a value ANDed with a mask and with its complement; M = the mask copied, V = the value): game {} | ours {}, {} differ{}{}",
        c(&g), c(&o), diff.len(),
        if g.len() != o.len() { " (site counts differ: compared in order)" } else { "" },
        if at.is_empty() { String::new() } else { format!(", first at {}", at.join(" ")) }
    ))
}

fn stack_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // [rbp - 0x80], [rsp + 0x70], [rbp], [rbp + rax*4 + 0xe20]: base, optional index, optional displacement
    R.get_or_init(|| Regex::new(r"\[(rbp|rsp)((?: \+ [a-z0-9]+\*\d)?)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]").unwrap())
}

/// Every stack operand of a row: (base, displacement, indexed).
fn stack_ops(s: &str) -> Vec<(String, i64, bool)> {
    stack_rx()
        .captures_iter(s)
        .map(|c| {
            let v = c.get(4).map_or(0, |m| {
                let t = m.as_str();
                t.strip_prefix("0x").map_or(t.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0))
            });
            let v = if c.get(3).map_or(false, |m| m.as_str() == "-") { -v } else { v };
            (c[1].to_string(), v, !c[2].is_empty())
        })
        .collect()
}

fn fmt_slot(base: &str, v: i64) -> String {
    fmt_slot_ix(base, "", v)
}

/// `idx` is the index part as the listing writes it (` + rax*4`) or empty.
fn fmt_slot_ix(base: &str, idx: &str, v: i64) -> String {
    match v {
        0 => format!("[{}{}]", base, idx),
        v if v < 0 => format!("[{}{} - 0x{:x}]", base, idx, -v),
        v => format!("[{}{} + 0x{:x}]", base, idx, v),
    }
}

/// Stack-shift check: when the frames differ, every `[rbp+X]` / `[rsp+X]` moves and the row score stops meaning much.
/// Slots fall in three zones that move apart: rbp locals, the low rsp area (outgoing arguments and spills, fixed to
/// rsp) and the high rsp area (register saves and homes, fixed to the frame's top: offset - frame size). Each zone is
/// lined up by the shift that explains most of its slots (two at most); what is left is a slot one side has. Returns
/// the report lines and our column with the shifts undone (each offset moved by its slot's shift, or the nearest
/// lined-up slot's in its zone), so the rows can be counted again without the frame noise. None when nothing moves.
/// Third: our slots of the difference, to be named from our listing (`doctor_gap_names`): ((base, offset), what it is).
#[allow(clippy::type_complexity)]
pub fn stack_shift(path: &Path, orig: &[String], mine: &[String], offs: &[u32]) -> Option<(Vec<String>, Vec<String>, Vec<((String, i64), String)>)> {
    let (fg, fm) = (frame_size(orig)?, frame_size(mine)?);
    // (zone, coordinate): 0 = rbp, 1 = low rsp, 2 = high rsp (coordinate from the frame's top)
    let zone = |b: &str, v: i64, f: i64| -> (u8, i64) {
        if b == "rbp" { (0, v) } else if v < f / 2 { (1, v) } else { (2, v - f) }
    };
    let skip = |r: &str| r.starts_with("lea rbp, [rsp") || r.starts_with("lea rsp, [rbp");
    let uses = |col: &[String], f: i64| -> BTreeMap<(u8, i64), (usize, usize, String)> {
        // slot -> (uses, first row, raw text); plain slots only (an indexed one is an array start, not a slot)
        let mut m: BTreeMap<(u8, i64), (usize, usize, String)> = BTreeMap::new();
        for (i, r) in col.iter().enumerate().filter(|(_, r)| !skip(r)) {
            for (b, v, ix) in stack_ops(r) {
                if !ix {
                    m.entry(zone(&b, v, f)).or_insert((0, i, fmt_slot(&b, v))).0 += 1;
                }
            }
        }
        m
    };
    let (g, o) = (uses(orig, fg), uses(mine, fm));
    let mut gl: BTreeSet<(u8, i64)> = g.keys().copied().collect();
    let mut ol: BTreeSet<(u8, i64)> = o.keys().copied().collect();
    let mut map: BTreeMap<(u8, i64), i64> = BTreeMap::new(); // our slot -> shift
    let mut zones: Vec<(u8, i64, usize)> = Vec::new();
    for z in 0..3u8 {
        for round in 0..2 {
            let mut cnt: HashMap<i64, usize> = HashMap::new();
            for a in gl.iter().filter(|a| a.0 == z) {
                for b in ol.iter().filter(|b| b.0 == z) {
                    if (a.1 - b.1).abs() <= 0x1000 && (a.1 - b.1) % 8 == 0 {
                        *cnt.entry(a.1 - b.1).or_default() += 1;
                    }
                }
            }
            let Some((&d, &n)) = cnt.iter().max_by(|x, y| x.1.cmp(y.1).then(y.0.abs().cmp(&x.0.abs()))) else { break };
            if round > 0 && n < 3 {
                break;
            }
            for b in ol.clone().into_iter().filter(|b| b.0 == z) {
                if gl.remove(&(z, b.1 + d)) {
                    ol.remove(&b);
                    map.insert(b, d);
                }
            }
            zones.push((z, d, n));
        }
    }
    if fg == fm && zones.iter().all(|z| z.1 == 0) && gl.is_empty() && ol.is_empty() {
        return None;
    }
    let zname = ["rbp locals", "low rsp (arguments, spills)", "rsp saves (from the frame top)"];
    let mut out = vec![format!(
        "stack shift: frame game 0x{:x}, ours 0x{:x} ({:+}); our slots line up with the game's by {}",
        fg, fm, fm - fg,
        zones.iter().map(|(z, d, n)| format!("{} {:+} ({} slots)", zname[*z as usize], d, n)).collect::<Vec<_>>().join(", ")
    )];
    // what the game keeps in a slot we have no partner for, and what our side uses on the same .full rows
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let pairs: Vec<(String, String)> = text.lines().filter_map(parse_full_row).map(|r| (r.lhs.to_string(), r.rhs.to_string())).collect();
    let size_of = |r: &str| ["xmmword", "qword", "dword", "word", "byte"].iter().find(|w| r.contains(&format!("{} ptr", w))).map_or("?", |w| *w);
    // which zone lost or gained the space: slots and span per zone (the game-only slot named below can sit in another
    // zone than the lost space: a value spilled on one side moves every slot packed after it)
    let bytes = |w: &str| match w { "xmmword" => 16, "qword" => 8, "dword" => 4, "word" => 2, _ => 1 };
    let span = |m: &BTreeMap<(u8, i64), (usize, usize, String)>, col: &[String], z: u8| -> Option<(usize, i64, i64)> {
        let v: Vec<(i64, i64)> = m.iter().filter(|(k, _)| k.0 == z).map(|(k, x)| (k.1, k.1 + bytes(size_of(&col[x.1])))).collect();
        Some((v.len(), v.iter().map(|x| x.0).min()?, v.iter().map(|x| x.1).max()?))
    };
    let mut worst: Option<(i64, &str)> = None;
    let zl: Vec<String> = (0..3u8)
        .filter_map(|z| {
            let (a, b) = (span(&g, orig, z)?, span(&o, mine, z)?);
            let d = (b.2 - b.1) - (a.2 - a.1);
            if d != 0 && worst.map_or(true, |w| (d - (fm - fg)).abs() < (w.0 - (fm - fg)).abs()) {
                worst = Some((d, zname[z as usize]));
            }
            let sx = |v: i64| if v < 0 { format!("-{:#x}", -v) } else { format!("{:#x}", v) };
            Some(format!("{} game {} slots {}..{}, ours {} slots {}..{} ({:+})", zname[z as usize], a.0, sx(a.1), sx(a.2), b.0, sx(b.1), sx(b.2), d))
        })
        .collect();
    out.push(format!("  zone sizes: {}", zl.join("; ")));
    if let Some((d, z)) = worst.filter(|_| fg != fm) {
        let (sg, so) = (saved_regs(orig).len(), saved_regs(mine).len());
        if sg != so {
            // a push more or less moves `sub rsp` by 8 (16-byte alignment): that part is a save, not a local
            out.push(format!("  the frame difference ({:+}) sits in: {} ({:+}); the saved registers differ too (game {}, ours {}): a push moves the frame by 8 with the 16-byte alignment, so that part is one more saved register, not a local", fm - fg, z, d, sg, so));
        } else {
            out.push(format!("  the frame difference ({:+}) sits in: {} ({:+}); look there for the value one side keeps in a register and the other spills", fm - fg, z, d));
        }
    }
    let at = |i: usize| offs.get(i).copied().unwrap_or(0);
    let mut gap: Vec<((String, i64), String)> = Vec::new();
    for a in gl.iter().take(6) {
        let (n, first, raw) = &g[a];
        let mut ours_there: Vec<(String, i64)> = pairs
            .iter()
            .filter(|(l, r)| !r.is_empty() && stack_ops(l).iter().any(|(b, v, ix)| !ix && zone(b, *v, fg) == *a))
            .flat_map(|(_, r)| stack_ops(r).into_iter().filter(|x| !x.2).map(|(b, v, _)| (b, v)))
            .collect();
        ours_there.sort();
        ours_there.dedup();
        gap.extend(ours_there.iter().map(|s| (s.clone(), format!("ours uses {} on the rows of the game-only slot {}", fmt_slot(&s.0, s.1), raw))));
        out.push(format!(
            "  game-only slot {} ({}, {} uses, first at +0x{:x} `{}`){}",
            raw, size_of(&orig[*first]), n, at(*first), orig[*first],
            if ours_there.is_empty() { String::new() } else { format!("; on those rows ours uses {}", ours_there.iter().map(|s| fmt_slot(&s.0, s.1)).collect::<Vec<_>>().join(" ")) }
        ));
    }
    for b in ol.iter().take(6) {
        let (n, first, raw) = &o[b];
        out.push(format!("  ours-only slot {} ({}, {} uses, first `{}`)", raw, size_of(&mine[*first]), n, mine[*first]));
        if let Some((base, v, _)) = stack_ops(&mine[*first]).into_iter().find(|(bb, vv, ix)| !ix && zone(bb, *vv, fm) == *b) {
            gap.push(((base, v), format!("ours-only slot {}", raw)));
        }
    }
    if gl.len() > 6 || ol.len() > 6 {
        out.push(format!("  ({} game-only and {} ours-only slots in all)", gl.len(), ol.len()));
    }
    // our column with the shifts undone (same base; the high zone also moves by the frame difference)
    let shift_of = |k: (u8, i64)| -> i64 {
        map.get(&k).copied().unwrap_or_else(|| {
            map.iter().filter(|(x, _)| x.0 == k.0).min_by_key(|(x, _)| (x.1 - k.1).abs()).map_or(0, |(_, d)| *d)
        })
    };
    let shifted: Vec<String> = mine
        .iter()
        .map(|r| {
            if skip(r) {
                return r.clone();
            }
            stack_rx()
                .replace_all(r, |c: &regex::Captures| {
                    let (b, v, ix) = stack_ops(&c[0]).remove(0);
                    let k = zone(&b, v, fm);
                    let nv = v + shift_of(k) + if k.0 == 2 { fg - fm } else { 0 };
                    fmt_slot_ix(&b, if ix { &c[2] } else { "" }, nv)
                })
                .into_owned()
        })
        .collect();
    let (before, after) = (edit_count(orig, mine), edit_count(orig, &shifted));
    out.push(format!(
        "rows with the stack shift undone (inserted + deleted, ours vs game): {} -> {}{}",
        before, after,
        if after * 2 < before { ": most of the row score was the frame shift; the code itself is closer than the rows say" } else { "" }
    ));
    Some((out, shifted, gap))
}

/// The .full rows as (game offset, the last one for a row ours alone has; game text; our text), empty text = no row.
pub fn full_rows(path: &Path) -> Vec<(String, String, String)> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut last = "+0x0".to_string();
    text.lines()
        .filter_map(parse_full_row)
        .map(|r| {
            if let Some(o) = r.off {
                last = o.to_string();
            }
            (last.clone(), r.lhs.to_string(), r.rhs.to_string())
        })
        .collect()
}

/// Constant reads folded on one side only: ours `andps xmm3, xmmword ptr [rip ..]` where the game first loads the
/// constant into its own register (`movaps xmm4, [rip -> X]`, up to 24 rows before) and then does `andps xmm4, xmm3`
/// (within 24 rows before to 6 after), and the reverse. cl folds a constant into `op x, [mem]` only when x may be
/// overwritten; the side that loads it kept x alive past the op. Returns the report lines (empty: nothing found).
pub fn fold_lines(path: &Path) -> Vec<String> {
    let rows = full_rows(path);
    let fold = Regex::new(r"^([a-z0-9]+) (xmm\d+), xmmword ptr \[rip").unwrap();
    let load = Regex::new(r"^mov(?:aps|apd|dqa|dqu|ups) (xmm\d+), xmmword ptr \[rip(?: -> ([\w@?$]+))?").unwrap();
    let regop = Regex::new(r"^([a-z0-9]+) (xmm\d+), (xmm\d+)$").unwrap();
    // side: 0 = game folds, 1 = ours folds; each hit: (game offset, folded row, loading side's load row, its op row)
    let mut hits: [Vec<(String, String, String, String)>; 2] = [Vec::new(), Vec::new()];
    for side in 0..2usize {
        let col = |i: usize, s: usize| -> &str { if s == 0 { &rows[i].1 } else { &rows[i].2 } };
        let mut used: BTreeSet<usize> = BTreeSet::new();
        for i in 0..rows.len() {
            let Some(c) = fold.captures(col(i, side)) else { continue };
            if c[1].starts_with("mov") || &c[1] == "pshufb" {
                continue;
            }
            let other = 1 - side;
            let found = (i.saturating_sub(24)..(i + 7).min(rows.len())).find_map(|k| {
                let r = regop.captures(col(k, other))?;
                if r[1] != c[1] || used.contains(&k) {
                    return None;
                }
                let l = (k.saturating_sub(24)..k).rev().find(|&m| load.captures(col(m, other)).map_or(false, |x| x[1] == r[2]))?;
                Some((k, l))
            });
            if let Some((k, l)) = found {
                used.insert(k);
                hits[side].push((rows[i].0.clone(), col(i, side).to_string(), col(l, other).to_string(), col(k, other).to_string()));
            }
        }
    }
    let mut out = Vec::new();
    for (side, who, other) in [(1usize, "ours", "the game"), (0, "the game", "ours")] {
        let h = &hits[side];
        if h.is_empty() {
            continue;
        }
        let at: Vec<String> = h.iter().take(3).map(|x| format!("{} (`{}` vs `{}` .. `{}`)", x.0, x.1, x.2, x.3)).collect();
        out.push(format!(
            "folded constants: {} folds {} constant read(s) into the op where {} loads it into a register first: {}{}",
            who, h.len(), other, at.join("; "), if h.len() > 3 { " .." } else { "" }
        ));
    }
    if !hits[1].is_empty() {
        out.push("hint: cl folds a constant into `op x, [mem]` when x may be overwritten by the result. The game loads the constant into a register and writes the result there, so its x is still needed after the op (stored, compared or used again later). Look for a later use of the other operand in the original's source (a value still read after the `and`); respelling the constant does not change this".to_string());
    }
    out
}

// ---------------------------------------------------------------- R3 rule B: table reads (research r3 REPORT.md B1-B5)

/// The 64-bit register a register name lives in (`eax` -> `rax`, `r8d` -> `r8`); None for xmm / not a register.
pub fn reg64(r: &str) -> Option<String> {
    let r = r.trim().to_ascii_lowercase();
    let n = match r.as_str() {
        "rax" | "eax" | "ax" | "al" => "rax",
        "rbx" | "ebx" | "bx" | "bl" => "rbx",
        "rcx" | "ecx" | "cx" | "cl" => "rcx",
        "rdx" | "edx" | "dx" | "dl" => "rdx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        _ => {
            let t = r.trim_end_matches(['d', 'w', 'b']);
            return (t.starts_with('r') && t[1..].parse::<u8>().map_or(false, |n| (8..16).contains(&n))).then(|| t.to_string());
        }
    };
    Some(n.to_string())
}

/// A register the x64 calling convention makes the callee keep (saved in the prologue, restored at the exit).
pub fn callee_saved(r: &str) -> bool {
    reg64(r).map_or(false, |x| ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"].contains(&x.as_str()))
}

/// One column of a .full row that only saves or restores a callee-saved register: `push rsi` / `pop rsi`, `mov qword
/// ptr [rsp + 0x10], rsi`, `mov rsi, qword ptr [rsp + 0x38]`, `movaps xmmword ptr [rsp + 0x20], xmm6`. Which register
/// such a row names follows from which registers the body uses, so it never names the variable that differs (F7a).
pub fn save_restore_cell(c: &str) -> bool {
    let c = c.trim();
    let (mn, ops) = c.split_once(' ').unwrap_or((c, ""));
    let xmm_kept = |r: &str| r.strip_prefix("xmm").and_then(|n| n.parse::<u8>().ok()).map_or(false, |n| n >= 6);
    let slot = |s: &str| s.starts_with("qword ptr [rsp") || s.starts_with("xmmword ptr [rsp");
    match mn {
        "push" | "pop" => callee_saved(ops),
        "mov" | "movaps" | "movdqa" => ops.split_once(", ").map_or(false, |(d, s)| {
            (slot(d) && (callee_saved(s) || xmm_kept(s))) || (slot(s) && (callee_saved(d) || xmm_kept(d)))
        }),
        _ => false,
    }
}

/// Per cell of one column (a side of the .full, in row order): a save / restore cell (`save_restore_cell`) that sits
/// in the prologue (only saves, parameter homes and `sub rsp` before it) or in an exit (only restores, `add rsp`, `pop`
/// after it up to the `ret` / `jmp`). The same spelling in the body is a real use: a fifth argument stored to
/// `[rsp + 0x20]`, a stack parameter or spill read back (watcher B, round 2).
pub fn frame_edge_cells(col: &[&str]) -> Vec<bool> {
    let home = |c: &str| {
        let c = c.trim();
        c.starts_with("sub rsp") || c.starts_with("push ")
            || c.strip_prefix("mov qword ptr [rsp").and_then(|r| r.rsplit_once(", ")).map_or(false, |(_, s)| ["rcx", "rdx", "r8", "r9"].contains(&s))
            || c.strip_prefix("mov dword ptr [rsp").and_then(|r| r.rsplit_once(", ")).map_or(false, |(_, s)| ["ecx", "edx", "r8d", "r9d"].contains(&s))
    };
    let tail = |c: &str| {
        let c = c.trim();
        c.starts_with("add rsp") || c.starts_with("pop ") || c.starts_with("ret") || c.starts_with("jmp ")
    };
    let cells: Vec<(usize, &str)> = col.iter().enumerate().filter(|(_, c)| !c.trim().is_empty()).map(|(i, c)| (i, *c)).collect();
    let mut out = vec![false; col.len()];
    let mut in_prologue = true;
    for (k, &(i, c)) in cells.iter().enumerate() {
        let sr = save_restore_cell(c);
        if in_prologue && !(sr || home(c)) {
            in_prologue = false;
        }
        if !sr {
            continue;
        }
        let exit = cells[k + 1..].iter().map(|x| x.1.trim())
            .take_while(|x| !x.starts_with("ret") && !x.starts_with("jmp "))
            .all(|x| save_restore_cell(x) || tail(x))
            && cells[k + 1..].iter().any(|x| x.1.trim().starts_with("ret") || x.1.trim().starts_with("jmp "));
        out[i] = in_prologue || exit;
    }
    out
}

/// One function's indexed table reads (rule B4) and switch dispatches (B1, B2), read from cl's listing spelling
/// (`dword ptr s_tab[r8+rax*4]` after `lea r8, offset flat:__imagebase`) or from capstone's (`dword ptr [r8 + rax*4 +
/// 0x2dcba10]` after `lea r8, [rip -> X]`).
#[derive(Debug, Default)]
pub struct Tables {
    /// table (name; the RVA when only the game's displacement names it) -> (element bytes, read through the shared
    /// __ImageBase register)
    pub data: BTreeMap<String, (u32, bool)>,
    /// switches dispatched through a jump table (`jmp REG`), and how many of them also index a byte table
    pub jumps: usize,
    pub two_level: usize,
}

/// Rule B4: 2+ small tables (1/2/4/8-byte elements; each switch's jump table counts) share one `lea REG, __ImageBase`;
/// one table gets its own `lea REG, table`; 16-byte elements always get their own lea.
pub fn table_shared_by_rule(t: &Tables, elem: u32) -> bool {
    elem <= 8 && t.data.values().filter(|v| v.0 <= 8).count() + t.jumps >= 2
}

pub fn table_reads(rows: &[String]) -> Tables {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (lea, rd) = R.get_or_init(|| {
        (
            Regex::new(r"(?i)^lea (\w+), (?:offset flat:([\w?@$.]+)|(?:\w+ ptr )?\[rip(?: -> ([\w?@$.]+))?[^\]]*\])").unwrap(),
            Regex::new(r"(?i)\b(byte|word|dword|qword|xmmword) ptr ([\w?@$.]*)\[(\w+)\+(\w+)(?:\*(\d))?(?:[+-](0x[0-9a-f]+|\d+))?\]").unwrap(),
        )
    });
    let mut t = Tables::default();
    // register -> what a lea put there: Some(name) a table, None __ImageBase
    let mut base: HashMap<String, Option<String>> = HashMap::new();
    // (row, table key, element bytes, shared form)
    let mut reads: Vec<(usize, String, u32, bool)> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let r = r.trim();
        let mn = r.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if let Some(c) = lea.captures(r) {
            let Some(reg) = reg64(&c[1]) else { continue };
            let name = c.get(2).or(c.get(3)).map(|m| m.as_str().to_string());
            let ib = name.as_deref().map_or(false, |n| n.eq_ignore_ascii_case("__imagebase"));
            base.insert(reg, if ib { None } else { Some(name.unwrap_or_else(|| format!("table at row {}", i))) });
            continue;
        }
        let flat = r.replace(" + ", "+").replace(" - ", "-");
        if !mn.starts_with("lea") {
            // the base is either register: a pre-scaled index comes first (pb2 b_mix `s_tab[r8+r9]`, r8 = rax*4)
            let known = |c: &regex::Captures| [3usize, 4].into_iter().find_map(|g| reg64(&c[g]).filter(|b| base.contains_key(b)));
            if let Some((c, breg)) = rd.captures(&flat).and_then(|c| known(&c).map(|b| (c, b))) {
                let elem = match c[1].to_ascii_lowercase().as_str() { "byte" => 1, "word" => 2, "dword" => 4, "qword" => 8, _ => 16 };
                let b = base[&breg].clone();
                let disp = c.get(6).map(|m| m.as_str().strip_prefix("0x").map_or(m.as_str().parse::<u64>().unwrap_or(0), |h| u64::from_str_radix(h, 16).unwrap_or(0))).unwrap_or(0);
                // shared: the listing names the table before `[` (base = __ImageBase), or capstone adds an RVA
                let (key, shared) = if !c[2].is_empty() {
                    (c[2].to_string(), true)
                } else if b.is_none() || disp >= 0x10000 {
                    (format!("rva {:#x}", disp), true)
                } else {
                    (b.unwrap_or_default(), false)
                };
                reads.push((i, key, elem, shared));
            }
        }
        // a write to a base register ends it (the first operand of anything but a compare). Calls do not: the rows are
        // read in listing order, and a case body after a call is another path (pb2 b_mix keeps r9 over case 1's call)
        let ops = r[mn.len()..].trim();
        let dst = ops.split(',').next().unwrap_or("").trim();
        if !["cmp", "test", "bt"].contains(&mn.as_str()) && ops.contains(',') {
            if let Some(d) = reg64(dst) {
                base.remove(&d);
            }
        }
    }
    // a switch: `jmp REG` after an address-table read (and, two-level, a byte read just before that)
    let jmps: Vec<usize> = rows.iter().enumerate().filter(|(_, r)| reg64(r.trim().strip_prefix("jmp ").unwrap_or("-")).is_some()).map(|x| x.0).collect();
    let mut jump_keys: BTreeSet<String> = BTreeSet::new();
    for &j in &jmps {
        let near: Vec<&(usize, String, u32, bool)> = reads.iter().filter(|x| x.0 + 4 >= j && x.0 < j).collect();
        if let Some(a) = near.iter().rev().find(|x| x.2 == 4) {
            t.jumps += 1;
            jump_keys.insert(a.1.clone());
            if let Some(b) = near.iter().find(|x| x.2 == 1 && x.0 < a.0) {
                t.two_level += 1;
                jump_keys.insert(b.1.clone());
            }
        }
    }
    for (_, k, e, s) in reads.into_iter().filter(|x| !jump_keys.contains(&x.1) && !x.1.starts_with("$ln")) {
        t.data.entry(k).or_insert((e, s));
    }
    t
}

/// One short fact line: what the rule says for these table reads and whether the listing does it. None: no tables.
pub fn table_line(who: &str, t: &Tables) -> Option<String> {
    if t.data.is_empty() && t.jumps == 0 {
        return None;
    }
    let small = t.data.values().filter(|v| v.0 <= 8).count();
    let big = t.data.len() - small;
    let wrong: Vec<String> = t
        .data
        .iter()
        .filter(|(_, v)| v.1 != table_shared_by_rule(t, v.0))
        .map(|(k, v)| format!("{} {}", k, if v.1 { "shares __ImageBase" } else { "has its own lea" }))
        .collect();
    Some(format!(
        "table reads, {}: {} small table(s){}{} -> rule B: {}; seen: {}",
        who,
        small,
        if t.jumps > 0 { format!(" + {} switch table(s)", t.jumps) } else { String::new() },
        if big > 0 { format!(", {} 16-byte table(s) (own lea always)", big) } else { String::new() },
        if small + t.jumps >= 2 { "one shared __ImageBase register" } else if small == 1 { "own `lea reg, table`" } else { "-" },
        if wrong.is_empty() { "agrees".to_string() } else { format!("differs: {}", wrong.join(", ")) }
    ))
}

// ---------------------------------------------------------------- R3 rule C: constants (research r3 REPORT.md C1-C5)

/// Rule C2 (cl 17 x64, measured on r3 pc.cod): how `x * k` is built. 2^n = shl; 3, 5, 9 = one lea; their double = lea
/// + add r,r; their x2^n (n >= 2) = lea + shl; anything else = imul. None for k < 3 (x*1 is x, x*2 not measured).
pub fn mul_form(k: i64) -> Option<&'static str> {
    if k < 3 {
        return None;
    }
    if k & (k - 1) == 0 {
        return Some("shl");
    }
    for b in [3i64, 5, 9] {
        if k == b {
            return Some("lea");
        }
        if k == 2 * b {
            return Some("lea+add");
        }
        if k % b == 0 && (k / b) & (k / b - 1) == 0 && k / b >= 4 {
            return Some("lea+shl");
        }
    }
    Some("imul")
}

/// Hacker's Delight `magic` (signed, BITS = 32 or 64): the multiplier and the shift cl uses for `x / d` (isel.md D2;
/// r3 pc.cod c_d10, c_dq).
pub fn magic_signed(d: i64, bits: u32) -> (u64, u32) {
    let two = 1u128 << (bits - 1);
    let ad = d.unsigned_abs() as u128;
    let t = two + (d < 0) as u128;
    let anc = t - 1 - t % ad;
    let mut p = bits - 1;
    let (mut q1, mut r1) = (two / anc, two - (two / anc) * anc);
    let (mut q2, mut r2) = (two / ad, two - (two / ad) * ad);
    loop {
        p += 1;
        q1 *= 2;
        r1 *= 2;
        if r1 >= anc {
            q1 += 1;
            r1 -= anc;
        }
        q2 *= 2;
        r2 *= 2;
        if r2 >= ad {
            q2 += 1;
            r2 -= ad;
        }
        let delta = ad - r2;
        if !(q1 < delta || (q1 == delta && r1 == 0)) {
            break;
        }
    }
    let mask = if bits == 64 { u64::MAX as u128 } else { (1u128 << bits) - 1 };
    let m = if d < 0 { (q2 + 1).wrapping_neg() & mask } else { (q2 + 1) & mask };
    (m as u64, p - bits)
}

/// Hacker's Delight `magicu` (unsigned): (multiplier, add indicator, shift). With the indicator set cl emits `sub, shr
/// 1, add, shr s-1` (isel.md D4; r3 pc.cod c_ud7), else `mul; shr s` (c_ud10).
pub fn magic_unsigned(d: u64, bits: u32) -> (u64, bool, u32) {
    let d = d as u128;
    let full = 1u128 << bits;
    let two = 1u128 << (bits - 1);
    let nc = full - 1 - (full - d) % d;
    let mut p = bits - 1;
    let (mut q1, mut r1) = (two / nc, two - (two / nc) * nc);
    let (mut q2, mut r2) = ((two - 1) / d, (two - 1) - ((two - 1) / d) * d);
    let mut add = false;
    loop {
        p += 1;
        if r1 >= nc - r1 {
            q1 = 2 * q1 + 1;
            r1 = 2 * r1 - nc;
        } else {
            q1 *= 2;
            r1 *= 2;
        }
        if r2 + 1 >= d - r2 {
            if q2 >= two - 1 {
                add = true;
            }
            q2 = 2 * q2 + 1;
            r2 = 2 * r2 + 1 - d;
        } else {
            if q2 >= two {
                add = true;
            }
            q2 *= 2;
            r2 = 2 * r2 + 1;
        }
        let delta = d - 1 - r2;
        if !(p < 2 * bits && (q1 < delta || (q1 == delta && r1 == 0))) {
            break;
        }
    }
    (((q2 + 1) % full) as u64, add, p - bits)
}

/// The divisor whose magic number is M and shift S (signed 32 / unsigned 32 / signed 64 bits), searched up to 4096.
/// One M serves d and 2d (10 and 5 share 0x66666667): the shift tells them apart (an unsigned add form shifts s-1).
fn divisor_of(m: u64, s: u32) -> Option<(i64, &'static str)> {
    (3i64..=4096).filter(|d| d & (d - 1) != 0).find_map(|d| {
        let u = magic_unsigned(d as u64, 32);
        if magic_signed(d, 32) == (m, s) {
            Some((d, "signed"))
        } else if u.0 == m && u.2 == s + u.1 as u32 {
            Some((d, "unsigned"))
        } else if magic_signed(d, 64) == (m, s) {
            Some((d, "64-bit"))
        } else {
            None
        }
    })
}

/// Rule C1: cl turns `x / c` into `x * (1/c)` only when 1/c is exact (c a power of two) or under /fp:fast.
pub fn fdiv_becomes_mul(c: f64, fp_fast: bool) -> bool {
    fp_fast || (c != 0.0 && c.is_finite() && { let m = c.abs(); (m.log2().fract()).abs() < 1e-12 })
}

/// Rows where the two sides build a multiply or a divide with other numbers (rules C1-C3): imul immediates, magic
/// divisors, an imul against a lea/shl form, a mulss/mulsd against a divss/divsd. FP_FAST: the unit is /fp:fast.
pub fn number_lines(path: &Path, fp_fast: bool) -> Vec<String> {
    static R: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (imul, magic, fop) = R.get_or_init(|| {
        (
            Regex::new(r"^imul \w+, (?:\w+, )?(-?0x[0-9a-f]+|-?\d+)$").unwrap(),
            Regex::new(r"^mov [er]ax, (0x[0-9a-f]{8,16})$").unwrap(),
            Regex::new(r"^(mul|div)(ss|sd) ").unwrap(),
        )
    });
    let num = |s: &str| -> i64 { s.strip_prefix("0x").map_or(s.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0)) };
    let rows = full_rows(path);
    // a magic multiply's divisor: M on this row, the shift on the last `sar/shr` of rdx/edx/eax/rax in the next 6 rows
    let shift = Regex::new(r"^s[ah]r [er]?[ad]x, (\d+)$").unwrap();
    let div_at = |k: usize, col: u8| -> Option<(i64, &'static str)> {
        let txt = |i: usize| if col == 0 { &rows[i].1 } else { &rows[i].2 };
        let m = magic.captures(txt(k)).and_then(|c| u64::from_str_radix(&c[1][2..], 16).ok())?;
        let s = (k + 1..(k + 7).min(rows.len())).filter_map(|i| shift.captures(txt(i)).and_then(|c| c[1].parse::<u32>().ok())).filter(|&s| s != 31 && s != 63).last().unwrap_or(0);
        divisor_of(m, s)
    };
    let mut out = Vec::new();
    for (k, (off, g, o)) in rows.iter().enumerate() {
        if g.is_empty() || o.is_empty() || g == o || out.len() >= 3 {
            continue;
        }
        let (gi, oi) = (imul.captures(g).map(|c| num(&c[1])), imul.captures(o).map(|c| num(&c[1])));
        let (gm, om) = (div_at(k, 0), div_at(k, 1));
        let (gf, of) = (fop.captures(g).map(|c| c[1].to_string()), fop.captures(o).map(|c| c[1].to_string()));
        let o_lea = o.starts_with("lea ") || o.starts_with("shl ");
        let line = match (gi, oi, gm, om, gf, of) {
            (Some(a), Some(b), ..) if a != b => format!("{} game multiplies by {}, ours by {}", off, a, b),
            (Some(a), None, ..) if o_lea => format!("{} game multiplies by {} (imul: rule C2 has no lea/shl form for it); ours builds a lea/shl multiply here (3, 5, 9, their x2 or x2^n, or a power of two)", off, a),
            (_, _, Some(a), Some(b), ..) if a != b => format!("{} game divides by {} ({}), ours by {} ({})", off, a.0, a.1, b.0, b.1),
            (.., Some(a), Some(b)) if a != b => format!(
                "{} game {}s where ours {}s: cl turns x/c into x*(1/c) only when c is a power of two{} (rule C1)",
                off, if a == "mul" { "multiplie" } else { "divide" }, if b == "mul" { "multiplie" } else { "divide" },
                if fp_fast { "; this unit has /fp:fast, which does it for every c" } else { " (no /fp:fast in these flags)" }
            ),
            _ => continue,
        };
        out.push(line);
    }
    out.into_iter().map(|l| format!("numbers: {}", l)).collect()
}

/// How each row uses a constant (rule C5): (key, kind) with kind 0 = loaded into a register, 1 = register copy of it,
/// 2 = folded `op x, [const]` (used as the source), 3 = the op writes into its register (used as the destination),
/// 4 = its register read as a source. Keys: cl's listing name (`__xmm@..`, `?g_one@@..`), capstone's `[rip -> NAME]`,
/// or `rip` (an unnamed rip operand).
pub fn const_tags(rows: &[String]) -> Vec<Option<(String, u8)>> {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (crip, cname) = R.get_or_init(|| {
        (Regex::new(r"\[rip(?: -> ([^\]\s]+))?[^\]]*\]").unwrap(), Regex::new(r"(?i)^\w+ ptr ([\w?@$.]+)$").unwrap())
    });
    let key = |op: &str| -> Option<String> {
        let op = op.trim();
        if let Some(c) = crip.captures(op) {
            return Some(c.get(1).map_or("rip".to_string(), |m| m.as_str().to_string()));
        }
        cname.captures(op).map(|c| c[1].to_string())
    };
    let is_x = |s: &str| s.trim().starts_with("xmm");
    let mut st: HashMap<String, String> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let r = r.trim();
        let mn = r.split_whitespace().next().unwrap_or("").to_string();
        let ops: Vec<String> = c2core::listing::split_ops(r[mn.len()..].trim()).into_iter().map(|s| s.trim().to_string()).collect();
        let (dst, src) = (ops.first().cloned().unwrap_or_default(), ops.get(1).cloned().unwrap_or_default());
        let is_mov = ["movaps", "movups", "movdqa", "movdqu", "movss", "movsd", "movapd", "movupd"].contains(&mn.as_str());
        let no_write = mn.contains("comis") || mn == "ptest";
        let mut tag = None;
        if mn == "call" {
            (0..6).for_each(|k| { st.remove(&format!("xmm{}", k)); });
        } else if is_mov && is_x(&dst) && key(&src).is_some() {
            let k = key(&src).unwrap();
            st.insert(dst.clone(), k.clone());
            tag = Some((k, 0));
        } else if is_mov && is_x(&dst) && st.contains_key(&src) {
            let k = st[&src].clone();
            st.insert(dst.clone(), k.clone());
            tag = Some((k, 1));
        } else if !is_mov && key(&src).is_some() && is_x(&dst) {
            tag = Some((key(&src).unwrap(), 2));
            if !no_write {
                st.remove(&dst);
            }
        } else if !is_mov && !no_write && st.contains_key(&dst) {
            tag = Some((st.remove(&dst).unwrap(), 3));
        } else if let Some(k) = ops.iter().skip(1).find_map(|s| st.get(s)).or_else(|| (no_write || !is_x(&dst)).then(|| st.get(&dst)).flatten()) {
            tag = Some((k.clone(), 4));
            if !no_write && is_x(&dst) {
                st.remove(&dst);
            }
        } else if !no_write && is_x(&dst) {
            st.remove(&dst);
        }
        out.push(tag);
    }
    out
}

/// Per constant: [loads, copies, folds, destination uses, register-source uses]
pub fn const_profile(tags: &[Option<(String, u8)>]) -> BTreeMap<String, [usize; 5]> {
    let mut m: BTreeMap<String, [usize; 5]> = BTreeMap::new();
    for (k, kind) in tags.iter().flatten() {
        m.entry(k.clone()).or_default()[*kind as usize] += 1;
    }
    m
}

/// Computed constant facts (rules C5 and A5): the game's constants (its column of FULL) against ours (OUR_ROWS: our
/// listing's instructions, index-aligned with our rows of FULL, so ours carry cl's names), paired by the .full rows
/// they share. One line per constant whose loads, copies or folds differ (4 at most).
pub fn const_lines(full: &Path, our_rows: &[String]) -> Vec<String> {
    let rows = full_rows(full);
    let game: Vec<String> = rows.iter().filter(|r| !r.1.is_empty()).map(|r| r.1.clone()).collect();
    let (gt, ot) = (const_tags(&game), const_tags(our_rows));
    let (gp, op) = (const_profile(&gt), const_profile(&ot));
    // pair game and our constants by the rows both tag
    let mut pair: HashMap<(String, String), usize> = HashMap::new();
    let (mut gi, mut oi) = (0usize, 0usize);
    for (_, g, o) in &rows {
        if let (false, false, Some(Some(a)), Some(Some(b))) = (g.is_empty(), o.is_empty(), gt.get(gi), ot.get(oi)) {
            *pair.entry((a.0.clone(), b.0.clone())).or_default() += 1;
        }
        gi += !g.is_empty() as usize;
        oi += !o.is_empty() as usize;
    }
    // a symbol both sides name (ours `DAT_142dccd40` = the game's resolved `DAT_142dccd40`) pairs by that name; row
    // position pairs only the rest, so a constant is never set against a different address that sits on its rows
    let ours_by_name: HashMap<String, String> = op.keys().map(|o| (o.to_ascii_lowercase(), o.clone())).collect();
    let game_names: HashSet<String> = gp.keys().map(|g| g.to_ascii_lowercase()).collect();
    let mut best: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for g in gp.keys() {
        if let Some(o) = ours_by_name.get(&g.to_ascii_lowercase()) {
            best.insert(g.clone(), (o.clone(), usize::MAX));
        }
    }
    for ((g, o), n) in pair {
        if game_names.contains(&o.to_ascii_lowercase()) || best.get(&g).map_or(false, |b| b.1 == usize::MAX) {
            continue;
        }
        if best.get(&g).map_or(true, |b| n > b.1 || (n == b.1 && o < b.0)) {
            best.insert(g, (o, n));
        }
    }
    let mut v: Vec<(usize, String)> = Vec::new();
    for (g, (o, _)) in &best {
        let (a, b) = (gp[g], op[o]);
        if a[..3] == b[..3] {
            continue;
        }
        let literal = o.starts_with("__xmm@") || o.starts_with("__real@");
        let why = if b[2] > a[2] {
            "ours folds it into the op (used as the source) where the game loads it and writes into it (the destination): in the game the other operand is still needed after the op".to_string()
        } else if a[2] > b[2] {
            "the game folds it (source) where ours loads it into a register and writes into it (destination)".to_string()
        } else if b[0] > a[0] && a[1] > b[1] {
            format!(
                "the game loads it once and copies the register: a literal, or a value read once into a local; ours reads it again at each use: {}",
                if literal { "a literal re-read (a call between the uses, or registers short)" } else { "a global object read inside an inlined helper is read again in every copy (rule A5); make it a literal, or read it once into a local in the caller" }
            )
        } else if a[0] > b[0] && b[1] > a[1] {
            "ours loads it once and copies the register; the game reads it again at each use (a global object read inside an inlined helper, rule A5)".to_string()
        } else {
            "used another way".to_string()
        };
        let d = a[0].abs_diff(b[0]) + a[1].abs_diff(b[1]) + a[2].abs_diff(b[2]);
        v.push((d, format!("constant {} (game {}): game {} load(s), {} copies, {} folds; ours {}, {}, {} -> {}", o, g, a[0], a[1], a[2], b[0], b[1], b[2], why)));
    }
    v.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
    v.into_iter().take(4).map(|x| x.1).collect()
}

/// Rows that compute on two constants: a float add/sub/mul/div whose two inputs were both read from `[rip ..]` (directly
/// or through register copies, no call between). cl folds two literals itself, so where the game does this one input is
/// a global it may not fold (round 12, 0x141253a80: `1.0 - DAT_1438052f8`, the 0.9 rate, read at run time).
pub fn const_const_ops(col: &[String]) -> Vec<usize> {
    const ARITH: [&str; 8] = ["addss", "subss", "mulss", "divss", "addsd", "subsd", "mulsd", "divsd"];
    let mut held: HashSet<String> = HashSet::new(); // xmm registers holding a constant
    let mut out = Vec::new();
    for (i, r) in col.iter().enumerate() {
        let (mn, rest) = r.split_once(' ').unwrap_or((r.as_str(), ""));
        let (dst, src) = rest.split_once(", ").map_or((rest.trim(), ""), |(d, s)| (d.trim(), s.trim()));
        let konst = |s: &str| s.contains("[rip") || held.contains(s);
        if mn == "call" {
            held.clear();
        } else if mn.starts_with("mov") && dst.starts_with("xmm") {
            if konst(src) { held.insert(dst.to_string()); } else { held.remove(dst); }
        } else if ARITH.contains(&mn) {
            if held.contains(dst) && konst(src) {
                out.push(i); // the result is still a constant
            } else {
                held.remove(dst);
            }
        } else if dst.starts_with("xmm") && !mn.starts_with("comis") && !mn.starts_with("ucomis") {
            held.remove(dst);
        }
    }
    out
}

pub fn first_real_diff_offset(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fallback: Option<String> = None;
    let rows: Vec<_> = text.lines().filter_map(parse_full_row).collect();
    let (gl, ol): (Vec<&str>, Vec<&str>) = rows.iter().map(|r| (r.lhs, r.rhs)).unzip();
    let (ge, oe) = (frame_edge_cells(&gl), frame_edge_cells(&ol));
    for (k, row) in rows.iter().enumerate() {
        if row.tag != '!' && row.tag != '+' && row.tag != '-' {
            continue;
        }
        if is_rip_or_target_noise(row) {
            continue;
        }
        // an alignment nop on one side (or both) is never the first real difference
        if [row.lhs, row.rhs].iter().all(|c| c.is_empty() || noise_row(c)) {
            continue;
        }
        let Some(off) = row.off else {
            continue;
        };
        if fallback.is_none() {
            fallback = Some(off.to_string());
        }
        // a prologue save / exit restore row only follows the body's registers: a fallback, never the first diff
        if (row.lhs.is_empty() || ge[k]) && (row.rhs.is_empty() || oe[k]) {
            continue;
        }
        let mn = row.lhs.split_whitespace().next().unwrap_or("");
        if !mn.starts_with('j') {
            return Some(off.to_string());
        }
    }
    fallback
}

/// One listing of `f4pred tries`: the raw row count, the piece score, both columns, the game rows in a differing piece
/// and the game offsets. Err("not ready"): empty, half written (no last newline) or no `ret` / `jmp` row yet.
struct TryFull {
    rows: usize,
    piece: usize,
    game: Vec<String>,
    mine: Vec<String>,
    bad: Vec<bool>,
    offs: Vec<u32>,
}

fn load_try(p: &Path) -> Result<TryFull, String> {
    let text = std::fs::read_to_string(p).map_err(|_| "no .full (run your checker)".to_string())?;
    let (game, mine, bad, offs) = game_rows_bad(p).map_err(|_| "not ready".to_string())?;
    if text.is_empty() || !text.ends_with('\n') || !game.iter().any(|r| r.starts_with("ret") || r.starts_with("jmp")) {
        return Err("not ready".into());
    }
    Ok(TryFull { rows: text.lines().filter(|l| l.starts_with('!')).count(), piece: piece_score_line(&game, &mine, &offs).0, game, mine, bad, offs })
}

/// `tries` rows: BASE first, then each variant against it (input order); the last line names the best (lowest piece
/// score, then rows). NAMES[i] is what PATHS[i] prints as.
pub fn tries_table(paths: &[std::path::PathBuf], names: &[String]) -> Vec<String> {
    let all: Vec<Result<TryFull, String>> = paths.iter().map(|p| load_try(p)).collect();
    let mut out = Vec::new();
    let base = match &all[0] {
        Ok(b) => b,
        Err(e) => return vec![format!("tries: base {}: {}", names[0], e)],
    };
    // filler arrays (pad_0028[0xCC] ..) are banned: such a try does not count and is never the best
    let filler = |p: &Path| std::fs::read_to_string(src_of(p).0).map(|t| crate::doctor::filler_lines(&t)).unwrap_or_default();
    let fill_note = |f: &[String]| format!("FILLER: does not count ({} filler array(s), first {})", f.len(), f[0]);
    let f0 = filler(&paths[0]);
    out.push(format!("tries: base {} (rows {}, piece {}){}", names[0], base.rows, base.piece, if f0.is_empty() { String::new() } else { format!("; {}", fill_note(&f0)) }));
    let mut best = (if f0.is_empty() { base.piece } else { usize::MAX }, base.rows, 0usize);
    for (i, v) in all.iter().enumerate().skip(1) {
        let v = match v {
            Err(e) => {
                out.push(format!("  {}  {}", names[i], e));
                continue;
            }
            Ok(v) if v.game != base.game => {
                out.push(format!("  {}  not the same game function", names[i]));
                continue;
            }
            Ok(v) => v,
        };
        if let Some(j) = (0..i).find(|&j| all[j].as_ref().map_or(false, |e| e.game == v.game && e.mine == v.mine)) {
            out.push(format!("  {}  SAME BYTES as {}", names[i], names[j]));
            continue;
        }
        let fv = filler(&paths[i]);
        if fv.is_empty() && (v.piece, v.rows) < (best.0, best.1) {
            best = (v.piece, v.rows, i);
        }
        let mv = row_moves(&base.bad, &v.bad, cut_from(&base.game, &base.mine, &v.mine));
        let at = |k: usize| base.offs.get(k).copied().unwrap_or(0);
        let n = |rs: &[(usize, usize)]| rs.iter().map(|r| r.1 - r.0).sum::<usize>();
        let fixed_at = mv.fixed.iter().max_by_key(|r| r.1 - r.0).map_or(String::new(), |r| format!(" at +0x{:x}..+0x{:x}", at(r.0), at(r.1 - 1)));
        let verdict = shape_lines(&base.game, &base.mine, &v.mine, Some((&mv, &base.offs)))
            .into_iter()
            .find_map(|l| l.strip_prefix("verdict: ").map(|s| s.to_string()))
            .unwrap_or_default();
        out.push(format!(
            "  {}  rows {} ({:+}), piece {} ({:+}), fixed {}{}, broken {}, {}{}",
            names[i], v.rows, v.rows as i64 - base.rows as i64, v.piece, v.piece as i64 - base.piece as i64,
            n(&mv.fixed), fixed_at, n(&mv.broken), verdict,
            if fv.is_empty() { String::new() } else { format!("; {}", fill_note(&fv)) }
        ));
    }
    out.push(if best.0 == usize::MAX { "best: none (every try has filler arrays)".to_string() } else { format!("best: {}", names[best.2]) });
    out
}

/// `f4pred tries BASE V1 V2 .. [--check "CMD"] [--jobs 4]`: each variant's listing against the base's (`.cpp` means its
/// `.cpp.full`). --check (or F4PRED_CHECK) is the user's own checker line, `{cpp}` and `{full}` filled in; it runs only
/// for a variant whose .full is missing or older than its .cpp, --jobs at once, 300 s each. Nothing else: no variants
/// made, no caching, no retries.
pub fn run_tries_cmd(argv: &[String]) -> i32 {
    let mut files: Vec<String> = Vec::new();
    let mut check = std::env::var("F4PRED_CHECK").ok().filter(|s| !s.trim().is_empty());
    let mut jobs = 4usize;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--check" => {
                i += 1;
                check = argv.get(i).cloned();
                // r11 item 5: an unquoted path with spaces arrives as several words
                if check.is_some() {
                    let (v, j) = join_check_words(argv, i);
                    check = Some(v);
                    i = j;
                }
            }
            "--jobs" => {
                i += 1;
                jobs = argv.get(i).and_then(|v| v.parse().ok()).filter(|&n| n > 0).unwrap_or(4);
            }
            a if a.starts_with("--") => {
                eprintln!("f4pred tries: unknown option {}", a);
                return 2;
            }
            a => files.push(a.to_string()),
        }
        i += 1;
    }
    // one file: build it with --check when stale and print its own line (pc checks #5 / #11 build one try this way)
    if files.is_empty() {
        eprintln!("usage: f4pred tries BASE.cpp[.full] [VARIANT.cpp[.full]...] [--check \"CMD with {{cpp}} {{full}}\"] [--jobs 4]");
        return 2;
    }
    let fulls: Vec<std::path::PathBuf> = files.iter().map(|f| std::path::PathBuf::from(if f.ends_with(".cpp") { format!("{}.full", f) } else { f.clone() })).collect();
    let names: Vec<String> = fulls.iter().map(|p| {
        let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        n.trim_end_matches(".full").trim_end_matches(".cpp").to_string()
    }).collect();
    if let Some(cmd) = check {
        // the .full is missing or older than its .cpp: run the checker for it
        let stale: Vec<(String, String)> = fulls.iter().filter_map(|f| {
            let s = f.to_string_lossy();
            let cpp = s.strip_suffix(".full")?.to_string();
            let mt = |p: &str| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            match (mt(&cpp), mt(&s)) {
                (Some(c), Some(x)) if x >= c => None,
                (Some(_), _) => Some((cpp, s.into_owned())),
                _ => None,
            }
        }).collect();
        run_checks(&stale, &cmd, jobs).iter().for_each(|m| println!("{}", m));
    }
    tries_table(&fulls, &names).iter().for_each(|l| println!("{}", l));
    0
}

/// One disassembled row as f4check shows it: offset `+0x0010`, mnemonic, operands.
type FullRow = (String, String, String);

/// f4check's .full rows for two disassemblies: keys as f4check's `norm` (a rip operand -> `[rip ->]`, a call / jump out
/// of the function -> `<target>`), aligned with difflib (`opcodes` is its exact port), `! ` on rows not equal.
pub fn full_diff_rows(game: &[FullRow], mine: &[FullRow]) -> Vec<String> {
    let rip = Regex::new(r"\[rip [+-] 0x[0-9a-f]+\]|\[rip -> [^\]]+\]").unwrap();
    let tgt = Regex::new(r"^(?:0x[0-9a-f]+|[^\s\[\]]+)$").unwrap();
    let norm = |rows: &[FullRow]| -> Vec<String> {
        rows.iter()
            .map(|(_, m, o)| {
                let o = rip.replace_all(o, "[rip ->]").into_owned();
                let o = if (m == "call" || m.starts_with('j')) && !o.starts_with("+0x") && tgt.is_match(&o) { "<target>".to_string() } else { o };
                format!("{} {}", m, o)
            })
            .collect()
    };
    let (a, b) = (norm(game), norm(mine));
    let mut lines = Vec::new();
    for op in opcodes(&a, &b) {
        let (eq, i1, i2, j1, j2) = match op {
            Opcode::Equal(i1, i2, j1, j2) => (true, i1, i2, j1, j2),
            Opcode::Replace(i1, i2, j1, j2) | Opcode::Delete(i1, i2, j1, j2) | Opcode::Insert(i1, i2, j1, j2) => (false, i1, i2, j1, j2),
        };
        for k in 0..(i2 - i1).max(j2 - j1) {
            let o = (i1 + k < i2).then(|| &game[i1 + k]);
            let y = (j1 + k < j2).then(|| &mine[j1 + k]);
            let txt = |r: Option<&FullRow>| r.map_or(String::new(), |r| format!("{} {}", r.1, r.2));
            lines.push(format!("{} {:<8} {:<40} | {}", if eq { ' ' } else { '!' }, o.map_or("", |r| r.0.as_str()), txt(o), txt(y)));
        }
    }
    lines
}

/// `f4pred fulldiff SRC.cpp --pack DIR --out X.full [--func F] [--image EXE] [--flags ..] [--include DIR] [--c2 17.00]`:
/// the .full f4check gives none of when the sizes differ (it picks our function by size). Our function by its decorated
/// name in our object (all of it, not cut at the game's size), the game's from the image at the pack's address and
/// size, both shown and aligned the way f4check does, so route / doctor / tries read it. First line:
/// `# sizes differ: game N B, ours M B (made by f4pred)`. --image: else F4CHECK_IMAGE, else `game\Fallout4.exe` above
/// SRC or the current folder. --func and --flags: else the pack's.
pub fn run_fulldiff_cmd(argv: &[String]) -> i32 {
    match fulldiff(argv) {
        Ok(m) => {
            eprintln!("{}", m);
            0
        }
        Err(e) => {
            eprintln!("f4pred fulldiff: {}", e);
            if e.starts_with("usage") { 2 } else { 1 }
        }
    }
}

fn fulldiff(argv: &[String]) -> Result<String, String> {
    let (mut src, mut func, mut pack, mut image, mut out, mut flags) = (None, None, None, None, None, None);
    let (mut c2, mut incs) = ("17.00".to_string(), Vec::new());
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].clone();
        let mut val = || -> Result<String, String> {
            i += 1;
            argv.get(i).cloned().ok_or(format!("{} needs a value", a))
        };
        match a.as_str() {
            "--func" => func = Some(val()?),
            "--pack" => pack = Some(val()?),
            "--image" => image = Some(val()?),
            "--out" => out = Some(val()?),
            "--flags" => flags = Some(val()?),
            "--c2" => c2 = val()?,
            "--include" | "-I" => incs.push(format!("/I{}", val()?)),
            s if !s.starts_with('-') && src.is_none() => src = Some(s.to_string()),
            other => return Err(format!("unknown option {}", other)),
        }
        i += 1;
    }
    let (Some(src), Some(pack), Some(out)) = (src, pack, out) else {
        return Err("usage: f4pred fulldiff SRC.cpp --pack DIR|pack.json --out X.full [--func F] [--image EXE] [--flags /O2,/GS-] [--include DIR] [--c2 17.00]".into());
    };
    let pf = if Path::new(&pack).is_dir() { Path::new(&pack).join("pack.json") } else { std::path::PathBuf::from(&pack) };
    let pj: serde_json::Value = std::fs::read_to_string(&pf).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok())
        .ok_or(format!("cannot read {}", pf.display()))?;
    let addr = pj["address"].as_str().and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok()).ok_or("pack.json: no address")?;
    let gsize = pj["size"].as_u64().ok_or("pack.json: no size")?;
    let func = func.or_else(|| crate::doctor::decorated_of(&pj)).ok_or("no --func and no decorated name in pack.json")?;
    let flags = flags.unwrap_or_else(|| pj["flags"].as_array().map(|v| v.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default());
    let src_abs = std::fs::canonicalize(&src).map_err(|e| format!("{}: {}", src, e))?;
    let image = image.or_else(|| std::env::var("F4CHECK_IMAGE").ok()).map(std::path::PathBuf::from).or_else(|| {
        [src_abs.parent().map(|p| p.to_path_buf()), std::env::current_dir().ok()].iter().flatten()
            .find_map(|s| s.ancestors().map(|a| a.join("game").join("Fallout4.exe")).find(|p| p.is_file()))
    }).ok_or("no game image: pass --image or set F4CHECK_IMAGE")?;

    // our object (the compile of z7_regrel_names, without /Z7)
    let b = c2core::Build::try_select(Some(&c2))?;
    let tc = c2core::msvc::tc(&b);
    let dir = std::env::temp_dir().join(format!("f4pred_fulldiff_{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let obj = dir.join("ours.obj");
    let mut args = crate::diagnose::cl_args_for(&src_abs, &flags, incs);
    args.extend(["/c".into(), "/nologo".into(), format!("/Fo{}", c2core::msvc::winpath(&obj)), c2core::msvc::winpath(&src_abs)]);
    let (rc, log) = c2core::msvc::run_in(&tc, "cl", &args, &[], Some(300.0));
    let coff = if rc != 0 || !obj.is_file() {
        Err(format!("cl rc {}: {}", rc, log.lines().filter(|l| l.contains("error")).take(3).collect::<Vec<_>>().join(" | ")))
    } else {
        c2core::pe::parse_coff(&obj, true)
    };
    let _ = std::fs::remove_dir_all(&dir);
    let (secs, syms, idx2name) = coff?;
    let funclet = |n: &str| ["?dtor$", "?catch$", "?fin$", "?filt$"].iter().any(|p| n.starts_with(p));
    let hits: Vec<&(String, c2core::pe::CoffSym)> = match syms.iter().find(|s| s.0 == func) {
        Some(s) => vec![s],
        None => syms.iter().filter(|s| c2core::func_match(&func, &s.0) && !funclet(&s.0)).collect(),
    };
    if hits.len() != 1 {
        let pool: Vec<&(String, c2core::pe::CoffSym)> = if hits.is_empty() { syms.iter().collect() } else { hits.clone() };
        let names: Vec<&str> = pool.iter().map(|s| s.0.as_str()).take(5).collect();
        return Err(format!("{} functions in our object match {:?}{}", hits.len(), func, crate::conv::candidates_tail(hits.len(), &names)));
    }
    let (sec, val, size) = hits[0].1;
    let data = &secs[sec].data;
    let start = (val as usize).min(data.len());
    let end = if size > 0 { (start + size as usize).min(data.len()) } else { data.len() };
    let mine_bytes = &data[start..end];
    let relocs: Vec<(u64, String)> = secs[sec].relocs.iter().filter_map(|r| idx2name.get(&(r.1 as usize)).map(|n| (r.0 as u64, n.clone()))).collect();

    let pe = c2core::pe::PeImage::load(&image)?;
    let game_bytes = pe.read_bytes_va(addr, gsize as usize).ok_or(format!("0x{:x} + {} B is not in {}", addr, gsize, image.display()))?.to_vec();
    let md = c2core::capstone::Disassembler::new(true)?;
    let hex = |s: &str| s.strip_prefix("0x").filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())).and_then(|h| u64::from_str_radix(h, 16).ok());
    let rel = |t: u64, base: u64| if t >= base { format!("+0x{:x}", t - base) } else { format!("+0x-{:x}", base - t) };
    // the game's side as f4check's disasm(): rip targets as DAT_, calls / jumps out as FUN_, inside as +0x
    let rip = Regex::new(r"\[rip ([+-]) 0x([0-9a-f]+)\]").unwrap();
    let game: Vec<FullRow> = md.disasm_all(&game_bytes, addr).iter().map(|ins| {
        let mut op = ins.op_str.clone();
        if let Some(c) = rip.captures(&ins.op_str) {
            let d = u64::from_str_radix(&c[2], 16).unwrap_or(0);
            let next = ins.address + ins.size as u64;
            let t = if &c[1] == "+" { next.wrapping_add(d) } else { next.wrapping_sub(d) };
            op = op.replace(&c[0], &format!("[rip -> DAT_{:x}]", t));
        }
        if let Some(t) = hex(&op) {
            if ins.mnemonic == "call" || ins.mnemonic == "jmp" {
                op = if t < addr || t >= addr + gsize { format!("FUN_{:x}", t) } else { rel(t, addr) };
            } else if ins.mnemonic.starts_with('j') {
                op = rel(t, addr);
            }
        }
        (format!("+0x{:04x}", ins.address - addr), ins.mnemonic.clone(), op)
    }).collect();
    // ours as f4check's rel(): a relocated rel32 call / jump shows its symbol, a target inside the function +0x
    let s0 = start as u64;
    let mine: Vec<FullRow> = md.disasm_all(mine_bytes, s0).iter().map(|ins| {
        let m = ins.mnemonic.as_str();
        let b = &ins.bytes;
        let rel32 = (m.starts_with('j') || m == "call") && (matches!(b.first(), Some(0xe8 | 0xe9)) || (b.first() == Some(&0x0f) && b.get(1).map_or(false, |x| (0x80..=0x8f).contains(x))));
        let off = format!("+0x{:04x}", ins.address - s0);
        if let Some(r) = relocs.iter().find(|r| rel32 && ins.address < r.0 && r.0 < ins.address + ins.size as u64) {
            return (off, m.to_string(), r.1.clone());
        }
        let mut o = ins.op_str.clone();
        if m.starts_with('j') || m == "call" || m == "loop" {
            if let Some(t) = hex(&o).filter(|&t| s0 <= t && t < s0 + mine_bytes.len() as u64) {
                o = rel(t, s0);
            }
        }
        (off, m.to_string(), o)
    }).collect();

    let rows = full_diff_rows(&game, &mine);
    let head = if mine_bytes.len() as u64 != gsize {
        format!("# sizes differ: game {} B, ours {} B (made by f4pred)", gsize, mine_bytes.len())
    } else {
        format!("# same size: {} B (made by f4pred)", gsize)
    };
    let n_bad = rows.iter().filter(|l| l.starts_with('!')).count();
    std::fs::write(&out, format!("{}\n{}\n", head, rows.join("\n"))).map_err(|e| format!("{}: {}", out, e))?;
    Ok(format!("wrote {}: {} rows, {} differ ({})", out, rows.len(), n_bad, head.trim_start_matches("# ")))
}

/// In-process `c2scope` subcommand router using the linked `c2rs` crates.
/// r11 item 10: ncolsim reads c2ncol exports (`{"functions": [...]}`); round 14 gave it f4pred's other files and got
/// `KeyError: 'functions'`. Each .json argument is checked: an export passes (a byte-order mark removed); a keys
/// export (`tN.keys.json`) or regwhy's JSON (`tN.regwhy.json`) is replaced by the ncol export beside it
/// (`tN.ncol.json`, which doctor and regwhy write) when there is one; a bare function record or a list of them is
/// wrapped. Else an error that says what the file is and which file to give. (args, notes, temp files to remove)
pub fn ncol_inputs(args: &[String]) -> Result<(Vec<String>, Vec<String>, Vec<PathBuf>), String> {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut tmp = Vec::new();
    for (k, a) in args.iter().enumerate() {
        if !a.ends_with(".json") || !Path::new(a).is_file() {
            out.push(a.clone());
            continue;
        }
        let raw = std::fs::read(a).map_err(|e| format!("{}: {}", a, e))?;
        let text = String::from_utf8_lossy(&raw);
        let bom = text.starts_with('\u{feff}');
        let t = text.trim_start_matches('\u{feff}');
        let v: serde_json::Value = serde_json::from_str(t).map_err(|e| format!("{}: not JSON ({})", a, e))?;
        let write_tmp = |v: &serde_json::Value, tmp: &mut Vec<PathBuf>| -> Result<String, String> {
            let p = std::env::temp_dir().join(format!("f4pred_ncol_{}_{}.json", std::process::id(), k));
            std::fs::write(&p, v.to_string()).map_err(|e| format!("{}: {}", p.display(), e))?;
            tmp.push(p.clone());
            Ok(p.display().to_string())
        };
        if v.get("functions").map_or(false, |f| f.is_array()) {
            if bom {
                out.push(write_tmp(&v, &mut tmp)?);
            } else {
                out.push(a.clone());
            }
            continue;
        }
        if v.get("cands").is_some() {
            notes.push(format!("note: {} is one function record: read as an export of that function", a));
            out.push(write_tmp(&serde_json::json!({"functions": [v]}), &mut tmp)?);
            continue;
        }
        if v.as_array().map_or(false, |l| !l.is_empty() && l.iter().all(|r| r.get("cands").is_some())) {
            notes.push(format!("note: {} is a list of function records: read as an export", a));
            out.push(write_tmp(&serde_json::json!({"functions": v}), &mut tmp)?);
            continue;
        }
        let what = if v.as_array().map_or(false, |l| l.iter().any(|r| r.get("events").is_some())) {
            "a keys export (`f4pred export` / doctor's tN.keys.json: symkeys events, no allocator state)"
        } else if v.get("tool").and_then(|t| t.as_str()) == Some("ncolsim") {
            "regwhy's --json report (no allocator state)"
        } else {
            "not a c2ncol export"
        };
        let stem = a.trim_end_matches(".json").trim_end_matches(".keys").trim_end_matches(".regwhy").trim_end_matches(".ncol");
        let sib = format!("{}.ncol.json", stem);
        if Path::new(&sib).is_file() && sib != *a {
            notes.push(format!("note: {} is {}; using the ncol export beside it, {}", a, what, sib));
            out.push(sib);
            continue;
        }
        return Err(format!("{} is {}: ncolsim needs a c2ncol export with \"functions\" (doctor and regwhy write it beside the source as <stem>.ncol.json; or `f4pred regwhy SRC.cpp --func F --full X.full` makes it)", a, what));
    }
    Ok((out, notes, tmp))
}

pub fn run_c2scope(argv: &[String]) -> i32 {
    if argv.is_empty() {
        eprintln!(
            "usage: f4pred c2scope <subcmd> [args...]\n  subcmds: rasim, symkeys, metrics, trace, ncolsim, slots, sched, sched17, merges, loadcse, icount, feshape, lift"
        );
        return 2;
    }
    let sub = argv[0].as_str();
    // without this a compile under Git Bash drops /O2 and /GS- and answers wrong with exit 0
    let rest: Vec<String> = argv[1..].iter().map(|a| crate::diagnose::undo_git_bash_path(a)).collect();
    match sub {
        "rasim" => {
            rasim::run(rest);
            0
        }
        "symkeys" => symkeys::run(rest),
        "metrics" => metrics::run(rest),
        "trace" => trace::run(rest),
        "ncolsim" => match ncol_inputs(&rest) {
            Ok((args, notes, tmp)) => {
                notes.iter().for_each(|n| eprintln!("{}", n));
                let rc = ncolsim::run(args);
                tmp.iter().for_each(|t| { let _ = std::fs::remove_file(t); });
                rc
            }
            Err(e) => {
                eprintln!("f4pred c2scope ncolsim: {}", e);
                2
            }
        },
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
    let mut vs_path: Option<String> = None;
    // --try: build the merges of a --vs pair (B with each of A's changes) with the local checker
    let (mut try_mode, mut check, mut pack, mut flags, mut jobs) = (false, None::<String>, None::<String>, None::<String>, 4usize);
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
            "--try" => try_mode = true,
            "--check" | "--pack" | "--flags" | "--jobs" => {
                let o = argv[i].clone();
                i += 1;
                let Some(mut v) = argv.get(i).cloned() else {
                    eprintln!("f4pred route: {} needs a value", o);
                    return 2;
                };
                if o == "--check" {
                    let (jv, j) = join_check_words(argv, i); // r11 item 5
                    v = jv;
                    i = j;
                }
                match o.as_str() {
                    "--check" => check = Some(v),
                    "--pack" => pack = Some(v),
                    "--flags" => flags = Some(v),
                    _ => jobs = v.parse().unwrap_or(4),
                }
            }
            "--json" => json_out = true,
            "--verbose" | "-v" => verbose = true,
            "--vs" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred route: --vs needs a file");
                    return 2;
                }
                vs_path = Some(argv[i].clone());
            }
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
        eprintln!("usage: f4pred route --full DIFF.full [--vs OTHER.full [--try [--pack DIR] [--flags F] [--check \"CMD {{cpp}} {{full}}\"] [--jobs 4]]] [--verbose] [--json]");
        return 2;
    };
    if let (true, Some(v)) = (try_mode, vs_path.as_ref()) {
        return merge_tries(Path::new(v), Path::new(&fp), check, pack, flags, jobs);
    }
    let (orig, mine) = match load_full_columns(Path::new(&fp)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("f4pred route: {}", e);
            return 2;
        }
    };
    if let Some(v) = vs_path {
        return match vs_report(Path::new(&v), Path::new(&fp)) {
            Ok(t) => {
                println!("{}", t);
                0
            }
            Err(e) => {
                eprintln!("f4pred route --vs: {}", e);
                2
            }
        };
    }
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
            println!("note: our side is cut at the game's length (f4check); the cut-off end is left out of the op and piece counts");
        }
        if !report.missing_ops.is_empty() {
            println!("missing_ops: {}", report.missing_ops.join(" "));
        }
        if !report.extra_ops.is_empty() {
            println!("extra_ops: {}", report.extra_ops.join(" "));
        }
        report.notes.iter().for_each(|l| println!("{}", l));
        if let Some(l) = select_order_line(&orig, &mine) {
            println!("{}", l);
        }
        println!("{}", piece_score_line(&orig, &mine, &load_orig_offsets(Path::new(&fp))).1);
        let game: Vec<String> = full_rows(Path::new(&fp)).into_iter().map(|r| r.1).filter(|g| !g.is_empty()).collect();
        if let Some(l) = table_line("game", &table_reads(&game)) {
            println!("{}", l);
        }
        // r11 item 12: a second function inside the index's size
        if let Some((start, ret)) = second_entry(&full_rows(Path::new(&fp))) {
            let addr = std::fs::canonicalize(&fp).ok().and_then(|a| a.ancestors().filter_map(|x| x.file_name()?.to_str().map(String::from)).find(|n| n.len() == 11 && n.starts_with("0x14")));
            println!("warning: {}", second_entry_line(start, ret, addr.as_deref()));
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
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_tail_jmp_ends_the_game_side() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let game = v(&["mov esi, edi", "add rdx, r9", "add rcx, r9", "mov r9d, 0x40", "call FUN_141b11260", "jmp +0x40"]);
        let ours = v(&["mov esi, edi", "add rdx, r9", "add rcx, r9", "mov r9d, 0x40"]);
        assert!(detect_truncated_diff(&game, &ours), "ours is cut where the game's tail jump ends it");
        assert!(!detect_truncated_diff(&game, &v(&["mov esi, edi", "call FUN_141b11260", "jmp +0x40"])), "both end in a jmp");
        assert!(!detect_truncated_diff(&v(&["cmp eax, 1", "jne +0x10"]), &ours), "a jcc ends nothing");
        let l = shape_lines(&game, &game, &ours, None);
        assert!(l[0].ends_with("calls not judged (cut)"), "{:?}", l);
        // round 2 L1 (W276): ours' own `jmp` (a block placed earlier) is no extra while the game's `jmp` is in the cut end
        let body = ["mov edx, ebx", "mov ecx, edi", "lea r8, [rsp + 0x20]", "shl rdx, 6", "add rdx, r9", "add rcx, r9", "mov r9d, 0x40"];
        let game = v(&["mov esi, edi"].iter().chain(&body).chain(&["call FUN_141b11260", "jmp +0x40"]).copied().collect::<Vec<_>>());
        let ours = v(&["mov esi, edi", "jmp +0x70"].iter().chain(&body).copied().collect::<Vec<_>>());
        let rep = build_route_report(&game, &ours);
        assert!(rep.truncated_diff && rep.extra_ops.is_empty(), "{:?}", rep.extra_ops);
        // round 2 E4: that drop is said
        assert_eq!(rep.notes, ["note: ours has jmpx1 beyond the game's cut, also in the cut end: not judged"]);
        // an op the cut end does not hold stays extra
        let ours = v(&["mov esi, edi", "inc rdi"].iter().chain(&body).copied().collect::<Vec<_>>());
        let rep = build_route_report(&game, &ours);
        assert_eq!(rep.extra_ops, ["incx1"]);
        assert!(rep.notes.is_empty(), "{:?}", rep.notes);
        // round 2 L3 (F5a, 0x1418b0780): the game column stops at `pop rdi`; our `ret` past its end is no extra
        let game = v(&["push rdi", "mov rbx, rcx", "test rbx, rbx", "pop rdi"]);
        let ours = v(&["push rdi", "mov rbx, rcx", "test rbx, rbx", "test rbx, rbx", "pop rdi", "ret"]);
        assert_eq!(build_route_report(&game, &ours).extra_ops, ["testx1"]);
        let game = v(&["push rdi", "mov rbx, rcx", "pop rdi", "ret"]);
        let ours = v(&["push rdi", "mov rbx, rcx", "pop rdi", "ret", "mov eax, 1", "ret"]);
        assert_eq!(build_route_report(&game, &ours).extra_ops, ["movx1", "retx1"]);
    }

    #[test]
    fn save_restore_cells() {
        for c in ["mov qword ptr [rsp + 0x10], rsi", "mov rbx, qword ptr [rsp + 0x38]", "push r14", "pop rdi", "movaps xmmword ptr [rsp + 0x20], xmm6"] {
            assert!(save_restore_cell(c), "{}", c);
        }
        // a parameter home store, a body row through a callee-saved register, a scratch xmm spill
        for c in ["mov qword ptr [rsp + 8], rcx", "mov rsi, qword ptr [rdi + 0x20]", "push rax", "movaps xmmword ptr [rsp + 0x20], xmm0", ""] {
            assert!(!save_restore_cell(c), "{}", c);
        }
    }

    #[test]
    fn rbp_offsets_are_not_stack_slots() {
        // x64 /O2: rbp is a plain pointer register, `[rbp + 0x10]` a member (watcher B, round 2)
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(!stack_only(&s(&["mov rbp, rcx", "mov eax, dword ptr [rbp + 0x10]"]), &s(&["mov rbp, rcx", "mov eax, dword ptr [rbp + 0x18]"])));
        assert!(stack_only(&s(&["mov qword ptr [rsp + 8], rbx"]), &s(&["mov qword ptr [rsp + 0x10], rbx"])));
    }

    #[test]
    fn frame_edges_are_prologue_and_exit_only() {
        // prologue saves (after a home store), a body store of a 5th argument and a body reload, an exit restore
        let col = [
            "mov qword ptr [rsp + 8], rcx", "mov qword ptr [rsp + 0x10], rsi", "push rdi", "sub rsp, 0x30",
            "mov rbx, rcx", "mov qword ptr [rsp + 0x20], rsi", "call x", "mov rbx, qword ptr [rsp + 0x60]", "",
            "mov rcx, rbx", "mov rsi, qword ptr [rsp + 0x48]", "add rsp, 0x30", "pop rdi", "ret",
        ];
        let e = frame_edge_cells(&col);
        assert_eq!((e[1], e[2]), (true, true), "prologue saves");
        assert!(!e[5], "a 5th argument store in the body is a real use");
        assert!(!e[7], "a body reload is a real use");
        assert!(e[10], "exit restore");
    }

    #[test]
    fn sib_flip_rows_name_the_game_rows() {
        // round 1 F2 (0x1417e0b10 t1): two [base+index] flips at +0x12e and +0x154, counted but never named
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let g = c(&["mov rax, qword ptr [rbx]", "mov rdx, qword ptr [rax + rdi + 8]", "inc esi", "mov ecx, dword ptr [rax + rdi]", "mov ecx, dword ptr [rax + rax]", "ret"]);
        let o = c(&["mov rax, qword ptr [rbx]", "mov rdx, qword ptr [rdi + rax + 8]", "inc esi", "mov ecx, dword ptr [rdi + rax]", "mov ecx, dword ptr [rax + rax]", "ret"]);
        assert_eq!(sib_flip_rows(&g, &o), vec![1, 3]);
        assert_eq!(classify_diff_route(&g, &o).1.sib_flips, 2);
        // another register in the address is no flip
        assert!(sib_flip_rows(&c(&["mov ecx, dword ptr [rax + rdi]"]), &c(&["mov ecx, dword ptr [rdi + rbx]"])).is_empty());
    }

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
        // an operand flip alone is a sort: the advice never says register swap
        for (a, b) in [(&sib_a, &sib_b), (&orig, &comm)] {
            let r = build_route_report(a, b).recommendation;
            assert!(!r.contains("register swap") && !r.contains("swap the operands"), "{}", r);
        }
        assert!(build_route_report(&sib_a, &sib_b).recommendation.contains("operand order differs at 1 sites"));
        assert_eq!(build_route_report(&orig, &regalloc).recommendation, "registers only (same instructions): see [4/4]");
        // round 1 F4b (0x142750970): only the save slots and a local's slot differ: not "registers only"
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        let g = s(&["mov qword ptr [rsp + 8], rbx", "mov qword ptr [rsp + 0x10], rbp", "push rdi", "sub rsp, 0x20", "lea r8, [rsp + 0x40]", "mov rbx, qword ptr [rsp + 0x30]", "mov rbp, qword ptr [rsp + 0x38]", "add rsp, 0x20", "pop rdi", "ret"]);
        let o = s(&["mov qword ptr [rsp + 0x10], rbx", "mov qword ptr [rsp + 0x18], rbp", "push rdi", "sub rsp, 0x20", "lea r8, [rsp + 0x30]", "mov rbx, qword ptr [rsp + 0x38]", "mov rbp, qword ptr [rsp + 0x40]", "add rsp, 0x20", "pop rdi", "ret"]);
        assert!(stack_only(&g, &o) && !stack_only(&g, &g) && !stack_only(&orig, &regalloc));
        assert_eq!(build_route_report(&g, &o).recommendation, "stack slots only (same instructions and registers): see the Slots lead");
        assert_eq!(build_route_report(&g, &o).route, "regalloc_only");
        // one more push in the game: one more saved register, not a local
        let g = vec!["push rbx".to_string(), "push rsi".to_string(), "sub rsp, 0x20".to_string(), "ret".to_string()];
        let o = vec!["push rbx".to_string(), "sub rsp, 0x28".to_string(), "ret".to_string()];
        let l = saved_regs_line(&g, &o).unwrap();
        assert_eq!(l, "saved registers: the game saves 2 (rbx rsi), ours 1 (rbx): the game has one more saved register, not a local");
        assert_eq!(saved_regs_line(&g, &g), None);

        let shape_diff = vec![
            "mov rax, qword ptr [rcx + 0x10]".to_string(),
            "xor eax, eax".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(classify_diff_route(&orig, &shape_diff).0, "rewriter_shape");
    }

    #[test]
    fn pieces_keep_a_local_change_local() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let g = v(&["push rbx", "mov eax, 1", "add eax, 2", "call f", "mov ecx, 3", "ret"]);
        let o = v(&["push rbx", "add eax, 2", "mov eax, 1", "call f", "mov ecx, 3", "ret"]);
        let ps = pieces(&g, &o);
        assert_eq!(ps.iter().map(|p| p.d).sum::<usize>(), 2);
        assert_eq!(edit_count(&g, &g), 0);
    }

    #[test]
    fn piece_score_leaves_names_and_alignment_nops_out() {
        let v = |x: &[&str]| x.iter().map(|s| strip_for_norm(s)).collect::<Vec<_>>();
        // call A vs call B + an alignment nop: the same code
        let g = v(&["push rbx", "call ?A@@YAXXZ", "mov eax, 1", "pop rbx", "ret"]);
        let o = v(&["push rbx", "call FUN_140001000", "nop", "mov eax, 1", "pop rbx", "ret"]);
        let (t, line) = piece_score_line(&g, &o, &[0, 1, 6, 11, 12]);
        assert_eq!(t, 0, "{}", line);
        assert!(line.contains("(+1 rows that are only alignment nops, not counted)") && !line.contains("worst"), "{}", line);
        // a jump target that moved, and a small rip displacement, are not differences either
        let g = v(&["test eax, eax", "jl +0x340", "cmp al, byte ptr [rip -> DAT_143830bfd]", "mov ecx, 2", "jl +0x330", "ret"]);
        let o = v(&["test eax, eax", "jl +0x330", "cmp al, byte ptr [rip + 1]", "mov ecx, 2", "jl +0x322", "ret"]);
        assert_eq!(piece_score_line(&g, &o, &[0, 2, 4, 8, 12, 14]).0, 0);
        // a real extra call still counts
        let o = v(&["push rbx", "call ?A@@YAXXZ", "call ?B@@YAXXZ", "mov eax, 1", "pop rbx", "ret"]);
        let g = v(&["push rbx", "call ?A@@YAXXZ", "mov eax, 1", "pop rbx", "ret"]);
        assert_eq!(piece_score_line(&g, &o, &[0, 1, 6, 11, 12]).0, 1);
        let row = parse_full_row("! +0x0010  nop dword ptr [rax + rax] | ").unwrap();
        assert!(noise_row(row.lhs) && row.rhs.is_empty());
    }

    #[test]
    fn stack_shift_finds_the_missing_slot() {
        // game frame 16 bytes bigger: its locals sit 16 higher and it has one slot ours lacks ([rbp - 0x80])
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let g = v(&["push rbp", "lea rbp, [rsp - 0x100]", "sub rsp, 0x200", "mov dword ptr [rbp + 0x20], 1",
            "mov dword ptr [rbp + 0x30], 2", "mov dword ptr [rbp + 0x40], 3", "mov qword ptr [rbp - 0x80], rax",
            "mov qword ptr [rsp + 0x20], rcx", "mov qword ptr [rsp + 0x1f8], rbx", "ret"]);
        let o = v(&["push rbp", "lea rbp, [rsp - 0xf0]", "sub rsp, 0x1f0", "mov dword ptr [rbp + 0x10], 1",
            "mov dword ptr [rbp + 0x20], 2", "mov dword ptr [rbp + 0x30], 3", "mov qword ptr [rsp + 0x70], rax",
            "mov qword ptr [rsp + 0x20], rcx", "mov qword ptr [rsp + 0x1e8], rbx", "ret"]);
        let (lines, shifted, gap) = stack_shift(Path::new("no such file"), &g, &o, &[]).unwrap();
        // the slots of the difference that our listing can name: ours' own slot for rax
        assert!(gap.contains(&(("rsp".to_string(), 0x70), "ours-only slot [rsp + 0x70]".to_string())), "{:?}", gap);
        assert!(lines[0].contains("rbp locals +16 (3 slots)"), "{}", lines[0]);
        assert!(lines.iter().any(|l| l.contains("game-only slot [rbp - 0x80] (qword")), "{:?}", lines);
        assert_eq!(shifted[3], "mov dword ptr [rbp + 0x20], 1");
        assert_eq!(shifted[8], "mov qword ptr [rsp + 0x1f8], rbx");
        assert!(lines.iter().any(|l| l.starts_with("  zone sizes: rbp locals game 4 slots -0x80..0x44, ours 3 slots")), "{:?}", lines);
    }

    #[test]
    fn fold_lines_finds_a_constant_folded_on_our_side() {
        // the game loads the mask into xmm4 and ands into it (xmm3 stays alive); ours ands the mask straight into xmm3
        let p = std::env::temp_dir().join("f4pred_fold_test.full");
        std::fs::write(&p, "\
! +0x036d  movaps xmm4, xmmword ptr [rip -> DAT_1] | movdqa xmm7, xmmword ptr [rip]
  +0x0391  andps xmm3, xmm1                         | andps xmm3, xmm1
! +0x03a6  andps xmm4, xmm3                         | movdqa xmm2, xmm8
  +0x03a9  movaps xmmword ptr [rbp + 0xa50], xmm3   | movaps xmmword ptr [rbp + 0xa50], xmm3
! +0x03b0  movaps xmm0, xmm4                        | andps xmm3, xmmword ptr [rip + 0xe0]
").unwrap();
        let l = fold_lines(&p);
        let _ = std::fs::remove_file(&p);
        assert!(l[0].starts_with("folded constants: ours folds 1 constant read(s)"), "{:?}", l);
        assert!(l[0].contains("+0x03b0 (`andps xmm3, xmmword ptr [rip + 0xe0]` vs `movaps xmm4, xmmword ptr [rip -> DAT_1]` .. `andps xmm4, xmm3`)"), "{:?}", l);
        assert!(l[1].starts_with("hint: cl folds"));
    }

    /// The R3 probe listings (tests/data/r3, cl 17.00 /O2 /GS- /MD /GR /FAsc)
    pub(crate) fn r3(f: &str) -> std::path::PathBuf {
        // predictor\ (live) or predictor\r11\ (staging copy): the probes sit in c2scope\tests\data\r3
        let m = Path::new(env!("CARGO_MANIFEST_DIR"));
        let d = ["../tests/data/r3", "../../tests/data/r3"].iter().map(|r| m.join(r)).find(|d| d.is_dir());
        d.unwrap_or_else(|| m.join("../tests/data/r3")).join(f)
    }
    fn cod(f: &str, func: &str) -> Vec<String> {
        crate::diagnose::asm_src_lines(&r3(f), &format!("?{}@", func)).into_iter().map(|x| x.2).collect()
    }

    #[test]
    fn table_reads_match_rule_b_on_the_r3_probes() {
        // (listing, function, small tables, 16-byte tables, switch tables, two-level switches)
        let cases = [
            ("pb.cod", "b_dense", 0, 0, 1, 0), ("pb.cod", "b_sparse", 0, 0, 1, 0), ("pb.cod", "b_small", 0, 0, 0, 0),
            ("pb.cod", "b_four", 0, 0, 0, 0), ("pb.cod", "b_data", 1, 0, 0, 0), ("pb.cod", "b_data2", 1, 0, 0, 0),
            ("pb.cod", "b_ext", 1, 0, 0, 0), ("pb.cod", "b_fdata", 1, 0, 0, 0), ("pb.cod", "b_loop", 1, 0, 0, 0),
            ("pb.cod", "b_loopsw", 0, 0, 0, 0), ("pb.cod", "b_two", 1, 0, 0, 0), ("pb.cod", "b_const", 0, 0, 1, 0),
            ("pb2.cod", "b_two6", 0, 0, 2, 0), ("pb2.cod", "b_loopsw6", 0, 0, 1, 0), ("pb2.cod", "b_mix", 2, 0, 1, 0),
            ("pb2.cod", "b_2tabs", 2, 0, 0, 0), ("pb2.cod", "b_3tabs", 3, 0, 0, 0), ("pb2.cod", "b_wide", 0, 0, 1, 1),
            ("pb2.cod", "b_u8", 0, 0, 1, 0), ("pb2.cod", "b_i64", 0, 0, 1, 0), ("pb2.cod", "b_share", 0, 0, 1, 0),
            ("pb3.cod", "b_2ext", 2, 0, 0, 0), ("pb3.cod", "b_ext_static", 2, 0, 0, 0), ("pb3.cod", "b_2ext_blocks", 2, 0, 0, 0),
            ("pb3.cod", "b_2st_blocks", 2, 0, 0, 0), ("pb3.cod", "b_ext2d", 2, 0, 0, 0), ("pb3.cod", "b_ext_sw", 1, 0, 1, 0),
            ("pb3.cod", "b_ext_loop", 2, 0, 0, 0), ("pb4.cod", "b_perm", 1, 1, 0, 0), ("pb4.cod", "b_perm_only", 0, 1, 0, 0),
            ("pb4.cod", "b_w_only", 1, 0, 0, 0), ("pb4.cod", "b_perm3", 2, 1, 0, 0),
        ];
        for (f, func, small, big, jumps, two) in cases {
            let rows = cod(f, func);
            assert!(!rows.is_empty(), "{} {} not in the listing", f, func);
            let t = table_reads(&rows);
            let s = t.data.values().filter(|v| v.0 <= 8).count();
            assert_eq!((s, t.data.len() - s, t.jumps, t.two_level), (small, big, jumps, two), "{} {}: {:?}", f, func, t);
            for (k, v) in &t.data {
                assert_eq!(v.1, table_shared_by_rule(&t, v.0), "{} {} {}: form differs from rule B", f, func, k);
            }
            assert_eq!(table_line("ours", &t).map_or(true, |l| l.ends_with("seen: agrees")), true, "{} {}", f, func);
        }
        // capstone's spelling (the game's column): 2 tables through __ImageBase + RVA, a 16-byte table with its own lea
        let g: Vec<String> = [
            "lea r8, [rip -> IMAGE_BASE]", "movsxd rax, ecx", "mov eax, dword ptr [r8 + rax*4 + 0x2b5c460]",
            "add eax, dword ptr [r8 + rcx*4 + 0x2b5c480]", "lea r11, [rip -> DAT_142dcba10]", "movaps xmm0, xmmword ptr [r11 + rax]",
        ].iter().map(|s| s.to_string()).collect();
        let t = table_reads(&g);
        assert_eq!(t.data.len(), 3, "{:?}", t);
        assert!(table_line("game", &t).unwrap().ends_with("seen: agrees"), "{:?}", table_line("game", &t));
        // one table through __ImageBase breaks the rule
        let t = table_reads(&g[..3]);
        assert!(table_line("game", &t).unwrap().contains("differs: rva 0x2b5c460 shares __ImageBase"), "{:?}", table_line("game", &t));
    }

    #[test]
    fn mul_div_and_float_forms_match_the_r3_listing() {
        let mns = |func: &str| -> Vec<String> {
            cod("pc.cod", func).iter().map(|r| r.split_whitespace().next().unwrap().to_string()).filter(|m| m != "mov" && m != "ret").collect()
        };
        for k in [3i64, 5, 6, 7, 9, 10, 11, 12, 15, 16, 17, 25, 100, 1000] {
            assert_eq!(mns(&format!("c_m{}", k)).join("+"), mul_form(k).unwrap(), "x*{}", k);
        }
        assert_eq!(mns("c_m24q").join("+"), mul_form(24).unwrap());
        // magic multiplier as the listing writes it (a signed decimal) and the final shift
        let magic_of = |func: &str| -> (u64, Vec<String>) {
            let rows = cod("pc.cod", func);
            let m = rows.iter().find_map(|r| r.strip_prefix("mov eax, ").or(r.strip_prefix("mov rax, ")).and_then(|v| v.parse::<i64>().ok())).unwrap();
            (if rows.iter().any(|r| r.starts_with("mov rax")) { m as u64 } else { m as u32 as u64 }, rows)
        };
        let (m, rows) = magic_of("c_d10");
        assert_eq!((m, 2), magic_signed(10, 32));
        assert!(rows.contains(&"sar edx, 2".to_string()));
        let (m, rows) = magic_of("c_ud10");
        assert_eq!((m, false, 3), magic_unsigned(10, 32));
        assert!(rows.contains(&"shr edx, 3".to_string()));
        let (m, rows) = magic_of("c_ud7");
        assert_eq!((m, true, 3), magic_unsigned(7, 32));
        assert!(rows.contains(&"shr ecx, 1".to_string()) && rows.contains(&"shr eax, 2".to_string()));
        let (m, rows) = magic_of("c_dq");
        assert_eq!((m, 2), magic_signed(24, 64));
        assert!(rows.contains(&"sar rdx, 2".to_string()));
        assert_eq!(divisor_of(0x66666667, 2), Some((10, "signed")));
        assert_eq!(divisor_of(0x66666667, 1), Some((5, "signed")));
        assert_eq!(divisor_of(0x24924925, 2), Some((7, "unsigned")));
        assert_eq!(divisor_of(0x2aaaaaaaaaaaaaab, 2), Some((24, "64-bit")));
        // the doctor line: game /10, ours /100 on the same row
        let p = std::env::temp_dir().join("f4pred_num_test.full");
        std::fs::write(&p, "\
! +0x0010  mov eax, 0x66666667                      | mov eax, 0x51eb851f
  +0x0015  imul ecx                                 | imul ecx
! +0x0017  sar edx, 2                               | sar edx, 5
! +0x0020  imul eax, ecx, 0x64                      | lea eax, [rcx + rcx*2]
").unwrap();
        let l = number_lines(&p, false);
        let _ = std::fs::remove_file(&p);
        assert_eq!(l[0], "numbers: +0x0010 game divides by 10 (signed), ours by 100 (signed)", "{:?}", l);
        assert!(l[1].starts_with("numbers: +0x0020 game multiplies by 100 (imul"), "{:?}", l);
        // floats: x/2 -> mulss 0.5, x/3 stays divss (no /fp:fast in the probe's flags)
        assert!(fdiv_becomes_mul(2.0, false) && mns("c_f2") == ["mulss"]);
        assert!(!fdiv_becomes_mul(3.0, false) && mns("c_f3") == ["divss"]);
        assert!(fdiv_becomes_mul(0.25, false) && fdiv_becomes_mul(3.0, true));
    }

    #[test]
    fn constant_uses_match_rule_c5_on_the_r3_probes() {
        let prof = |f: &str, func: &str| const_profile(&const_tags(&cod(f, func)));
        // [loads, copies, folds, destination uses, register-source uses]
        assert_eq!(prof("pc2.cod", "c_lit")["__xmm@40400000404000004040000040400000"], [1, 2, 0, 3, 0]);
        assert_eq!(prof("pc2.cod", "c_ext")["?g_one@@3t__m128@@b"], [1, 2, 0, 3, 0]);
        assert_eq!(prof("pc2.cod", "c_sta")["s_two"], [1, 2, 0, 3, 0]);
        assert_eq!(prof("pc2.cod", "c_flit")["__real@40400000"], [1, 2, 0, 3, 0]);
        assert_eq!(prof("pc2.cod", "c_lit_src")["__xmm@40400000404000004040000040400000"], [0, 0, 2, 0, 0]);
        assert_eq!(prof("pc2.cod", "c_ext_src")["?g_one@@3t__m128@@b"], [0, 0, 2, 0, 0]);
        assert_eq!(prof("pc.cod", "c_dup")["__real@40000000"], [0, 0, 2, 0, 0]);
        // A5: a literal made in a helper is one register for all copies; a global read in a helper is read per copy
        assert_eq!(prof("pc3.cod", "c_two_lit")["__xmm@00000007000000070000000700000007"], [1, 2, 0, 2, 0]);
        assert_eq!(prof("pc3.cod", "c_two_par")["?g_k@@3t__m128i@@b"], [1, 2, 0, 2, 0]);
        assert_eq!(prof("pc3.cod", "c_two_ext")["?g_k@@3t__m128i@@b"], [2, 0, 0, 2, 0]);
        // the game holds the constant in xmm8 and copies it, ours (c_two_ext's form) reads the global per copy
        let p = std::env::temp_dir().join("f4pred_const_test.full");
        std::fs::write(&p, "\
! +0x0010  movdqa xmm8, xmmword ptr [rip -> DAT_1]  | movdqa xmm0, xmmword ptr [rip]
! +0x0019  movdqa xmm1, xmm8                        | psubd xmm0, xmmword ptr [rdi]
! +0x0020  psubd xmm1, xmmword ptr [rdi]            | movdqa xmm0, xmmword ptr [rip]
! +0x0024  movdqa xmm1, xmm8                        | psubd xmm0, xmmword ptr [rdi + 0x10]
  +0x0028  psubd xmm1, xmmword ptr [rdi + 0x10]     |
").unwrap();
        let ours: Vec<String> = ["movdqa xmm0, xmmword ptr ?g_k@@3t__m128i@@b", "psubd xmm0, xmmword ptr [rdi]", "movdqa xmm0, xmmword ptr ?g_k@@3t__m128i@@b", "psubd xmm0, xmmword ptr [rdi+16]"]
            .iter().map(|s| s.to_string()).collect();
        let l = const_lines(&p, &ours);
        let _ = std::fs::remove_file(&p);
        assert_eq!(l.len(), 1, "{:?}", l);
        assert!(l[0].starts_with("constant ?g_k@@3t__m128i@@b (game DAT_1): game 1 load(s), 2 copies, 0 folds; ours 2, 0, 0 -> the game loads it once"), "{}", l[0]);
        assert!(l[0].contains("rule A5"), "{}", l[0]);
        // a real case: both load DAT_A 3 times, but the rows put our DAT_A beside the game's DAT_B (another
        // constant, loaded once): pairing by the shared address name gives no line (it gave "1 load vs 3" by rows)
        std::fs::write(&p, "\
! +0x0010  movdqa xmm1, xmmword ptr [rip -> DAT_B]  | movdqa xmm1, xmmword ptr [rip]
! +0x0019  movdqa xmm2, xmmword ptr [rip -> DAT_A]  | movdqa xmm2, xmmword ptr [rip]
! +0x0020  movdqa xmm3, xmmword ptr [rip -> DAT_A]  | movdqa xmm3, xmmword ptr [rip]
! +0x0024  movdqa xmm4, xmmword ptr [rip -> DAT_A]  | movdqa xmm4, xmmword ptr [rip]
").unwrap();
        let ours: Vec<String> = ["movdqa xmm1, xmmword ptr DAT_A", "movdqa xmm2, xmmword ptr DAT_A", "movdqa xmm3, xmmword ptr DAT_A", "movdqa xmm4, xmmword ptr DAT_B"]
            .iter().map(|s| s.to_string()).collect();
        let l = const_lines(&p, &ours);
        let _ = std::fs::remove_file(&p);
        assert!(l.is_empty(), "{:?}", l);
    }

    #[test]
    fn select_order_reads_operand_order() {
        let col: Vec<String> = [
            "cmpltps xmm1, xmm2",  // xmm1 = mask
            "movaps xmm3, xmm0",   // fresh copy of a value
            "andps xmm3, xmm1",    // V
            "andps xmm0, xmm1",    // v
            "movaps [rsp+0x20], xmm1", // spill mask
            "movaps xmm4, [rsp+0x20]", // reload: still a mask
            "pand xmm4, xmm5",     // M (mask first)
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(select_order(&col), ("M".to_string(), "Vv".to_string()));
    }

    #[test]
    fn checks_run_with_spaces_and_say_why_they_gave_nothing() {
        // round 14 (W264): an unquoted bat path with spaces, a bare `chk.bat`, a line without {cpp} {full}, and a
        // failed check that printed nothing
        let d = std::env::temp_dir().join(format!("f4pred chk {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let bat = d.join("my chk.bat");
        std::fs::write(&bat, "@echo off\r\nif \"%~1\"==\"\" (echo no try given & exit /b 3)\r\necho built %~nx1> \"%~2\"\r\n").unwrap();
        let (cpp, full) = (d.join("t 1.cpp"), d.join("t 1.cpp.full"));
        std::fs::write(&cpp, "int f();").unwrap();
        let (c, f) = (cpp.display().to_string(), full.display().to_string());
        let line = check_line(&bat.display().to_string(), &c, &f);
        assert_eq!(line, format!("\"{}\" \"{}\" \"{}\"", bat.display(), c, f));
        assert_eq!(check_line(&format!("\"{}\" \"{{cpp}}\" --x {{full}}", bat.display()), &c, &f), format!("\"{}\" \"{}\" --x \"{}\"", bat.display(), c, f));
        if cfg!(windows) {
            let ok = run_checks(&[(c.clone(), f.clone())], &bat.display().to_string(), 2);
            assert!(ok.is_empty() && std::fs::read_to_string(&full).unwrap().contains("built t 1.cpp"), "{:?}", ok);
            let bad = run_checks(&[(c.clone(), d.join("t 2.cpp.full").display().to_string())], &format!("\"{}\" \"\" \"\" {{cpp}}", bat.display()), 2);
            assert!(bad.len() == 1 && bad[0].contains("(exit 3)") && bad[0].contains("last output: no try given"), "{:?}", bad);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn frame_size_from_prologue() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(frame_size(&v(&["push rbp", "mov eax, 0x46e0", "call <target>", "sub rsp, rax"])), Some(0x46e0));
        assert_eq!(frame_size(&v(&["push rdi", "sub rsp, 0x20"])), Some(0x20));
        assert_eq!(frame_size(&v(&["mov eax, 0x10", "ret"])), None);
        // round 2 X19: no `frame ? -> ?` in --vs
        assert_eq!((frame_part(None, None), frame_part(Some(0x28), None)), (String::new(), "; frame 0x28 -> none".to_string()));
    }

    #[test]
    fn shape_lines_tell_ripple_from_shape() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let game = v(&["push rbx", "sub rsp, 0x20", "andps xmm0, xmm1", "je +0x40", "call <target>", "ret"]);
        let base = v(&["push rbx", "sub rsp, 0x20", "andps xmm0, xmm1", "movaps xmm2, xmm0", "je +0x40", "call <target>", "ret"]);
        // registers and operand order moved, one row issued earlier, a jump target moved: ripple only
        let rip = v(&["push rbx", "sub rsp, 0x20", "movaps xmm3, xmm1", "andps xmm1, xmm0", "je +0x44", "call <target>", "ret"]);
        let l = shape_lines(&game, &base, &rip, None);
        assert!(l[0].starts_with("shape: frame same; saved regs same; blocks same; instructions same; calls same"), "{:?}", l);
        assert!(l.iter().any(|x| x.starts_with("verdict: ripple only")), "{:?}", l);
        // a const& temp: frame +0x20 with two 16-byte stores never read
        let tmp = v(&["push rbx", "sub rsp, 0x40", "andps xmm0, xmm1", "movaps xmmword ptr [rsp + 0x20], xmm0", "movaps xmm2, xmm0",
            "movaps xmmword ptr [rsp + 0x30], xmm0", "je +0x40", "call <target>", "ret"]);
        let l = shape_lines(&game, &base, &tmp, None);
        assert!(l[0].contains("frame bigger by 0x20 (= 2 temp homes stored and never read"), "{:?}", l);
        assert!(l[0].contains("instructions +2"), "{:?}", l);
        assert!(l.iter().any(|x| x == "verdict: shape broken (frame, instructions): likely not the real code"), "{:?}", l);
        assert_eq!(shape_lines(&game, &base, &base, None), vec!["verdict: no change".to_string()]);
        // the same instruction count, but two game rows that matched in A now sit in a differing piece
        let mv = RowMoves { fixed: Vec::new(), broken: vec![(2, 4)], cut_moved: 0 };
        let l = shape_lines(&game, &base, &rip, Some((&mv, &[0, 1, 5, 8, 9, 12])));
        assert!(l.iter().any(|x| x == "verdict: shape changed: 2 game rows that matched before now differ at +0x5"), "{:?}", l);
        // a shape part that moved to the game's is not damage: B drops the extra row the game does not have
        let l = shape_lines(&game, &base, &game, None);
        assert!(l.iter().any(|x| x == "verdict: matches the game (no differing piece left)"), "{:?}", l);
    }

    #[test]
    fn full_rows_align_like_f4check() {
        let r = |o: &str, m: &str, x: &str| (o.to_string(), m.to_string(), x.to_string());
        let game = [r("+0x0000", "push", "rbx"), r("+0x0001", "call", "FUN_141000000"), r("+0x0006", "lea", "rcx, [rip -> DAT_142000000]"), r("+0x000d", "ret", "")];
        let mine = [r("+0x0000", "push", "rbx"), r("+0x0001", "call", "?f@@YAXXZ"), r("+0x0006", "lea", "rcx, [rip]"), r("+0x000d", "nop", ""), r("+0x000e", "ret", "")];
        let rows = full_diff_rows(&game, &mine);
        assert_eq!(rows[0], format!("  {:<8} {:<40} | push rbx", "+0x0000", "push rbx"));
        assert!(rows[1].starts_with("  +0x0001  call FUN_141000000") && rows[1].ends_with("| call ?f@@YAXXZ"), "{:?}", rows);
        assert!(rows[2].starts_with("! +0x0006  lea rcx, [rip -> DAT_142000000]") && rows[2].ends_with("| lea rcx, [rip]"), "{:?}", rows);
        assert_eq!(rows[3].trim_end(), format!("! {:<8} {:<40} | nop", "", "").trim_end());
        assert!(rows[4].starts_with("  +0x000d  ret "), "{:?}", rows);
        // the rows read back as a listing: the game column, ours, the offsets
        let p = std::env::temp_dir().join(format!("f4pred_fullrows_{}.full", std::process::id()));
        std::fs::write(&p, format!("# sizes differ: game 14 B, ours 15 B (made by f4pred)\n{}\n", rows.join("\n"))).unwrap();
        let (o, m) = load_full_columns(&p).unwrap();
        let offs = load_orig_offsets(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!((o.len(), m.len(), offs.len()), (4, 5, 4));
    }

    #[test]
    fn tries_table_same_better_other() {
        let d = std::env::temp_dir().join(format!("f4pred_tries_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let row = |tag: &str, off: u32, g: &str, o: &str| format!("{} +0x{:04x}  {} | {}\n", tag, off, g, o);
        let body = |mid: &str, ours_mid: &str| {
            [row(" ", 0, "push rbx", "push rbx"), row(if mid == ours_mid { " " } else { "!" }, 1, mid, ours_mid),
             row(" ", 6, "mov ecx, 2", "mov ecx, 2"), row(" ", 11, "pop rbx", "pop rbx"), row(" ", 12, "ret", "ret")].concat()
        };
        std::fs::write(d.join("t1.cpp.full"), body("mov eax, 1", "mov eax, 3")).unwrap();
        std::fs::write(d.join("t2.cpp.full"), body("mov eax, 1", "mov eax, 3")).unwrap();
        std::fs::write(d.join("t3.cpp.full"), body("mov eax, 1", "mov eax, 1")).unwrap();
        std::fs::write(d.join("t4.cpp.full"), body("mov eax, 7", "mov eax, 1")).unwrap();
        std::fs::write(d.join("t5.cpp.full"), "! +0x0000  push rbx").unwrap();
        let ps: Vec<std::path::PathBuf> = (1..=6).map(|n| d.join(format!("t{}.cpp.full", n))).collect();
        let names: Vec<String> = (1..=6).map(|n| format!("t{}", n)).collect();
        let t = tries_table(&ps, &names);
        // a try with a filler array does not count: marked, and never the best
        std::fs::write(d.join("t3.cpp"), "struct S {\n    char pad_0028[0xCC];\n};\n").unwrap();
        let tf = tries_table(&ps, &names);
        let _ = std::fs::remove_dir_all(&d);
        assert!(tf[2].ends_with("; FILLER: does not count (1 filler array(s), first line 2: char pad_0028[0xCC];)"), "{:?}", tf);
        assert_eq!(tf[6], "best: t1");
        assert_eq!(t[0], "tries: base t1 (rows 1, piece 2)");
        assert_eq!(t[1], "  t2  SAME BYTES as t1");
        assert!(t[2].starts_with("  t3  rows 0 (-1), piece 0 (-2), fixed 1 at +0x1..+0x1, broken 0, matches the game"), "{:?}", t);
        assert_eq!(t[3], "  t4  not the same game function");
        assert_eq!(t[4], "  t5  not ready");
        assert_eq!(t[5], "  t6  no .full (run your checker)");
        assert_eq!(t[6], "best: t3");
    }

    #[test]
    fn merge_check_names_the_halves_and_one_place_means_no_merge() {
        let d = std::env::temp_dir().join(format!("f4pred_merge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (a, b) = (d.join("t28.cpp.full"), d.join("t34.cpp.full"));
        let src = |l: &[&str]| l.join("\n") + "\n";
        std::fs::write(d.join("t28.cpp"), src(&["int f() {", "  x = 1;", "  y = 2;", "  z = 0;", "  return x;", "}"])).unwrap();
        std::fs::write(d.join("t34.cpp"), src(&["int f() {", "  x = 1;", "  y = 3;", "  z = 0;", "  return x;", "}"])).unwrap();
        // W256: t28 has the ref-count block exact (game rows 2..4; t34 differs there in registers only), t34 the rest
        // (rows 5..9); a jump whose target alone differs is exact
        let full = |bad: std::ops::Range<usize>| -> String {
            (0..12).map(|i| {
                let g = match i { 11 => "ret".to_string(), 10 => "je +0x30".to_string(), _ => format!("mov eax, dword ptr [rbx + {}]", i) };
                let (tag, o) = if bad.contains(&i) { ("!", g.replace("eax", "ecx")) } else if i == 10 { ("!", "je +0x2c".to_string()) } else { (" ", g.clone()) };
                format!("{} +0x{:04x}  {} | {}\n", tag, i * 4, g, o)
            }).collect()
        };
        std::fs::write(&a, full(5..9)).unwrap();
        std::fs::write(&b, full(2..4)).unwrap();
        let offs: Vec<u32> = (0..12).map(|i| i * 4).collect();
        let (l, m) = merge_check(&a, &b, &offs);
        assert_eq!(l[0], "half wins: t28 is exact where t34 is not: 2 rows at +0x8..+0xc; t34 is exact where t28 is not: 4 rows at +0x14..+0x20");
        assert!(l[1].starts_with("merge: no: t28 and t34 differ in one place only (t34 line 3)"), "{:?}", l);
        assert!(m.is_empty());
        // two places: t34 with each of t28's changes is a merge to try
        std::fs::write(d.join("t28.cpp"), src(&["int f() {", "  x = 1;", "  y = 2;", "  z = 0;", "  return y;", "}"])).unwrap();
        let (l, m) = merge_check(&a, &b, &offs);
        std::fs::write(&b, full(0..0)).unwrap(); // t34 exact everywhere: t28 has no half of its own
        let none = merge_check(&a, &b, &offs);
        let why = no_half_wins(&a, &b);
        let _ = std::fs::remove_dir_all(&d);
        assert!(l[1].starts_with("merge: maybe: t28 and t34 differ in 2 places (t34 lines 3, 5)"), "{:?}", l);
        assert_eq!(m[0], ("t34.merge1".to_string(), src(&["int f() {", "  x = 1;", "  y = 2;", "  z = 0;", "  return x;", "}"])));
        assert_eq!(m[1], ("t34.merge2".to_string(), src(&["int f() {", "  x = 1;", "  y = 3;", "  z = 0;", "  return y;", "}"])));
        // one side with no half of its own: nothing to merge, and route --try says which (round 2 X15)
        assert!(none.0.is_empty() && none.1.is_empty());
        assert_eq!(why, ": t28 has no exact game rows that t34 lacks (no half wins)");
    }

    #[test]
    fn const_const_ops_find_maths_on_two_constants() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // 0x141253a80: 1.0 - DAT_1438052f8 (the 0.9 rate) is done at run time
        let g = v(&["movss xmm10, dword ptr [rip -> DAT_142c48d60]", "comiss xmm0, xmm10", "movss xmm0, dword ptr [rip -> DAT_1438052f8]",
            "movaps xmm1, xmm10", "subss xmm1, xmm0", "mulss xmm0, dword ptr [rdi + 0x114]"]);
        assert_eq!(const_const_ops(&g), [4]);
        // a value from memory is not a constant; a call ends what the registers held
        assert!(const_const_ops(&v(&["movss xmm1, dword ptr [rdi + 8]", "subss xmm1, dword ptr [rip]"])).is_empty());
        assert!(const_const_ops(&v(&["movss xmm1, dword ptr [rip]", "call <target>", "subss xmm1, dword ptr [rip]"])).is_empty());
    }

    #[test]
    fn vs_report_leaves_the_cut_off_end_out() {
        // ours is cut at the game's length (no ret): only the last piece moved between A and B
        let d = std::env::temp_dir().join(format!("f4pred_vs_cut_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let head = "  +0x0000  push rbx | push rbx\n  +0x0001  mov eax, 1 | mov eax, 1\n  +0x0006  call +0x40 | call +0x40\n  +0x000b  mov ecx, 2 | mov ecx, 2\n";
        std::fs::write(d.join("a.full"), format!("{}! +0x0010  add eax, ecx | sub eax, ecx\n! +0x0012  pop rbx | mov edx, 3\n! +0x0013  ret | mov r8d, 4\n", head)).unwrap();
        std::fs::write(d.join("b.full"), format!("{}  +0x0010  add eax, ecx | add eax, ecx
! +0x0012  pop rbx | mov edx, 5
! +0x0013  ret | lea r9, [rax]
", head)).unwrap();
        let t = vs_report(&d.join("a.full"), &d.join("b.full")).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert!(t.contains("vs: game rows fixed: 0
"), "{}", t);
        assert!(t.contains("vs: cut-off end moved (1 game rows): not counted as a fix"), "{}", t);
        assert!(t.contains("(-1, raw count)"), "{}", t);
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

// ---------------------------------------------------------------- r11 item 12: a wrong entry size

/// r11 item 12: the game's rows after a `ret` or a tail `jmp` that start a 16-aligned body nothing before them
/// branches into: a second function inside the index's size (round 14, 0x141974c90 is two 128 B functions; the doctor
/// advised adding 32 ops). ROWS: `full_rows`. Some((start of the second body, offset of the ret / jmp)). A block after
/// the ret that an earlier branch reaches (a shared tail, a loop the compiler placed after the ret) is not one.
pub fn second_entry(rows: &[(String, String, String)]) -> Option<(u32, u32)> {
    let is_reg = |o: &str| Regex::new(r"^(r[a-z0-9]{1,3}|e[a-z]{2})$").unwrap().is_match(o.trim());
    let hex = |o: &str| u32::from_str_radix(o.trim().trim_start_matches("+0x"), 16).ok();
    let game: Vec<(u32, &str)> = rows.iter().filter(|r| !r.1.trim().is_empty()).filter_map(|r| Some((hex(&r.0)?, r.1.trim()))).collect();
    let target = |t: &str| -> Option<u32> {
        let (m, op) = t.split_once(' ')?;
        (m.starts_with('j') || m == "call" || m.starts_with("loop")).then(|| op.trim().strip_prefix("+0x").and_then(|h| u32::from_str_radix(h, 16).ok())).flatten()
    };
    let pad = |t: &str| t.starts_with("int3") || t.starts_with("nop") || t.starts_with("npad") || t == "align";
    let ends = |t: &str| {
        let t = t.trim_start_matches("repz ").trim_start_matches("rep ");
        // an indirect jmp ends the body only as a tail call through memory (`jmp qword ptr [rax + 0x10]`); `jmp rax`
        // and a scaled table operand are a switch's dispatch, its case blocks follow (watcher, r11 review)
        let indirect_tail = t.starts_with("jmp ") && target(t).is_none() && t.contains('[') && !t.contains('*');
        t == "ret" || t.starts_with("ret ") || indirect_tail || (t.starts_with("jmp ") && !t.contains('[') && target(t).is_none() && !is_reg(&t[4..]))
    };
    for i in 0..game.len() {
        if !ends(game[i].1) {
            continue;
        }
        let Some(j) = (i + 1..game.len()).find(|&j| !pad(game[j].1)) else { continue };
        let start = game[j].0;
        if start % 16 != 0 || game.len() - j < 3 {
            continue;
        }
        // `repz ret` right after a tail jmp: the ret ends the body too; look on from it
        if game[i + 1..j].iter().any(|r| ends(r.1)) {
            continue;
        }
        if game[..j].iter().filter_map(|r| target(r.1)).any(|t| t >= start) {
            continue; // something before reaches past the ret: a shared tail or a block placed after it
        }
        // a switch dispatch before the ret (`jmp rcx`, a scaled table operand): cl puts the jump table after the code,
        // and the listing decodes its bytes as rows (0x141769c40: pushfq / jbe / leave after +0x90, golden MATCH)
        // ponytail: any dispatch skips the check; a real second body after a switch function goes unflagged
        if game[..i].iter().any(|r| r.1.starts_with("jmp ") && target(r.1).is_none() && (is_reg(&r.1[4..]) || r.1.contains('*'))) {
            continue;
        }
        return Some((start, game[i].0));
    }
    None
}

/// The warning line for `second_entry`, with the address when known.
pub fn second_entry_line(start: u32, ret: u32, addr: Option<&str>) -> String {
    format!("entry size: the game's rows from +0x{:x} look like a second function: they follow the {} at +0x{:x}, start 16-aligned, and nothing before them branches there. The index's size{} is likely too big ({} B of one function, then another); compare only up to +0x{:x}, do not add code to fill the rest, and report the index span.",
        start, "ret / tail jmp", ret, addr.map(|a| format!(" for {}", a)).unwrap_or_default(), start, start)
}

// ---------------------------------------------------------------- r11 item 7: the size of an address-taken temp

/// r11 item 7 (round 14, W266 0x1426051d0): a stack object whose address both sides pass (`lea rcx, [rsp + 0x58]`
/// before a call) with room for 16+ bytes in the game but 8 or less in ours (up to the next slot ours uses, or its
/// frame top): ours made a 16-byte temp (a pointer plus deleter, a pair) 8 bytes, which moves the frame. Lines to
/// print; empty when none.
pub fn temp_size_lines(rows: &[(String, String, String)], frames: (Option<i64>, Option<i64>)) -> Vec<String> {
    let (Some(fg), Some(fo)) = frames else { return Vec::new() };
    let rx = Regex::new(r"\[rsp \+ (0x[0-9a-f]+|\d+)\]").unwrap();
    let num = |s: &str| if let Some(h) = s.strip_prefix("0x") { i64::from_str_radix(h, 16).ok() } else { s.parse().ok() };
    let slots = |col: usize| -> Vec<i64> {
        rows.iter().filter_map(|r| if col == 1 { Some(r.1.as_str()) } else { Some(r.2.as_str()) }).flat_map(|t| rx.captures_iter(t).filter_map(|c| num(&c[1])).collect::<Vec<_>>()).collect()
    };
    let (sg, so) = (slots(1), slots(2));
    let room = |all: &[i64], x: i64, frame: i64| all.iter().copied().filter(|&y| y > x && y < frame).min().unwrap_or(frame) - x;
    let lea = Regex::new(r"^lea (\w+), \[rsp \+ (0x[0-9a-f]+|\d+)\]$").unwrap();
    let mut out = Vec::new();
    for r in rows {
        let (Some(g), Some(o)) = (lea.captures(r.1.trim()), lea.captures(r.2.trim())) else { continue };
        let (Some(xg), Some(xo)) = (num(&g[2]), num(&o[2])) else { continue };
        if xg >= fg || xo >= fo || xg != xo {
            continue; // the caller's area (home slots), or not the same object
        }
        let (rg, ro) = (room(&sg, xg, fg), room(&so, xo, fo));
        if (rg >= 16 && ro <= 8) || (ro >= 16 && rg <= 8) {
            let line = format!("temp size: the object at [rsp + 0x{:x}] (its address is taken at {}) has room for {} bytes in the game and {} in ours: {} (round 14, 0x1426051d0: a 16-byte UniquePtr<Job> temp that was 8 bytes moved the frame 0x70 -> 0x60); give it the game's size, not an extra local",
                xg, r.0, rg, ro, if rg > ro { "ours makes it smaller, e.g. an 8-byte value where the game has a 16-byte object (a pointer with a deleter, a pair)" } else { "ours makes it bigger than the game's" });
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out
}

#[cfg(test)]
mod r11_tests {
    fn rows(t: &str) -> Vec<(String, String, String)> {
        let p = std::env::temp_dir().join(format!("f4pred_r11_{}_{}.full", std::process::id(), t.len()));
        std::fs::write(&p, t).unwrap();
        let r = super::full_rows(&p);
        let _ = std::fs::remove_file(&p);
        r
    }

    #[test]
    fn second_body_after_ret_is_flagged_but_not_a_shared_tail() {
        // 0x141974c90 (W263 t2.cpp.full): repz ret at +0x7e, a body from +0x80 that nothing branches into
        let two = "  +0x0070  jne +0x78                                 | jne +0x78\n  +0x0074  mov r8d, 0x1020                          | mov r8d, 0x1020\n  +0x007a  jmp qword ptr [rax + 0x10]               | jmp qword ptr [rax + 0x10]\n  +0x007e  repz ret                                 | repz ret \n! +0x0080  mov rax, qword ptr [rdx]                 | \n! +0x0083  mov r8, qword ptr [rdx + 8]              | \n! +0x0087  test rax, rax                            | \n! +0x008a  je +0x90                                 | \n! +0x0090  ret                                      | \n";
        assert_eq!(super::second_entry(&rows(two)), Some((0x80, 0x7e)));
        // a loop the compiler placed after the ret, reached by a jump from before (W276 t30): not a second body
        let tail = "  +0x0060  cmp eax, ecx                              | cmp eax, ecx\n  +0x0062  jg +0x70                                  | jg +0x70\n  +0x0068  ret                                      | ret\n  +0x0070  mov eax, 1                               | mov eax, 1\n  +0x0075  inc ecx                                  | inc ecx\n  +0x0077  jmp +0x60                                | jmp +0x60\n";
        assert_eq!(super::second_entry(&rows(tail)), None);
        // the only ret at the end: nothing
        let one = "  +0x0000  mov eax, 1                               | mov eax, 1\n  +0x0005  ret                                      | ret\n";
        assert_eq!(super::second_entry(&rows(one)), None);
        // a switch (`jmp rcx`) and its jump table after the ret, decoded as rows (golden 0x141769c40): nothing
        let table = "  +0x0020  add rcx, rdx                              | add rcx, rdx\n  +0x0023  jmp rcx                                  | jmp rcx\n  +0x0025  mov eax, 1                               | mov eax, 1\n  +0x002a  ret                                      | ret\n  +0x0030  pushfq                                   | pushfq\n  +0x0031  jbe +0x34                                | jbe +0x34\n  +0x0033  leave                                    | leave\n  +0x0034  pushfq                                   | pushfq\n";
        assert_eq!(super::second_entry(&rows(table)), None);
    }

    #[test]
    fn temp_size_names_the_16_byte_object() {
        // W266 t0a: frame 0x70 vs 0x60, `lea rcx, [rsp + 0x58]` passes the job temp on both sides
        let t = "! +0x0008  sub rsp, 0x70                            | sub rsp, 0x60\n  +0x0055  mov qword ptr [rsp + 0x50], rax          | mov qword ptr [rsp + 0x50], rax\n  +0x005a  mov qword ptr [rsp + 0x58], rax          | mov qword ptr [rsp + 0x58], rax\n  +0x00bb  lea rcx, [rsp + 0x58]                    | lea rcx, [rsp + 0x58]\n";
        let l = super::temp_size_lines(&rows(t), (Some(0x70), Some(0x60)));
        assert_eq!(l.len(), 1, "{:?}", l);
        assert!(l[0].contains("[rsp + 0x58]") && l[0].contains("room for 24 bytes in the game and 8 in ours"), "{}", l[0]);
        assert!(super::temp_size_lines(&rows(t), (Some(0x70), Some(0x70))).is_empty());
    }
}
