//! icount: extra/missing instruction attribution (tools/icount.py, docs/c2/icount.md).

pub mod feshape;
pub mod lift;
pub mod front;

use c2core::listing::{
    bshape, bside, listing_instrs, listing_proc, orig_instrs, reg_regex, Instrs,
};
use c2core::{die, func_match, Build};
use indexmap::IndexMap;
use loadcse::{analyse as loadcse_analyse, is_const, leaf_name, split_ops, Report as LoadcseReport, Stage};
use merges::merge_twins_from_log;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

fn interval_entry(name: &str) -> (&'static str, &'static str) {
    match name {
        "MscRVO" => ("front", "MscRVO / EH canonicalisation (reader IL)"),
        "Inline" => ("inline", "Inline (callee bodies expanded)"),
        "FgSimpleFoldCmps" => ("folded", "FgSimpleFoldCmps / FgBuildFlowGraph / ItfBuildInterference / dead arguments"),
        "FgDFOReorderLoopRecog" => ("loop:rotation", "FgDFOReorderLoopRecog (loop recognition and rotation: the guard test is duplicated, LgZtripTest1)"),
        "OptFuncExpr" => ("expr", "OptFuncExpr (expression rewrites: folding, reassociation, distribution)"),
        "GlobalOptimize" => ("removed-by:GlobalOptimize/SimpleConstantFold", "GoptSimpleConstantFoldFunc"),
        "GoptCanonicalize" => ("removed-by:GlobalOptimize/Canonicalize", "GoptCanonicalize"),
        "GoptReverseCopyProp" => ("removed-by:GlobalOptimize/ReverseCopyProp", "GoptReverseCopyProp (t = e; x = t -> x = e)"),
        "GdfRemoveDeadStores" => ("removed-by:GlobalOptimize/DeadStores", "GdfRemoveDeadStores (dead definitions and stores)"),
        "GoptSingleUseCopyProp" => ("removed-by:GlobalOptimize/SingleUseCopyProp", "GoptSingleUseCopyProp (a single-use definition substituted into its use)"),
        "LurUnroll" => ("loop:unroll", "LurUnroll (loop unrolling)"),
        "GoptConstantFoldCompareBlk" => ("folded:compare", "GoptConstantFoldCompareBlk (branches with a known outcome)"),
        "HshBuildTable" => ("hash", "HshBuildTable (value numbering: every expression a hash temp; loads split out)"),
        "GdfInsertArtificialAssigns" => ("removed-by:GlobalOptimize/sweep1", "GlobalOptimize sweep 1 (GoptOptimizeBlock: copy and constant propagation, constant and branch folding, redundant compare elimination from dominating tests; CSE off)"),
        "GdfInsertAssertions" => ("removed-by:GlobalOptimize/sweep1", "GlobalOptimize sweep 1 (GoptOptimizeBlock: copy and constant propagation, branch folding, redundant compare elimination; CSE off)"),
        "GoptRemoveAssumes" => ("removed-by:GlobalOptimize/DeadStores", "GoptRemoveAssumes, dead stores, rebuilds"),
        "LoptInitFunc" => ("loop:invariant", "loop phase: GoptOptimizeLoop, invariant code motion"),
        "LoptStrengthReduce" => ("loop:strength-reduction", "LoptStrengthReduce (induction variables)"),
        "LoptOptimizeLandingPadPhase1" => ("loop:landing-pad", "LoptOptimizeLandingPadPhase1"),
        "LoptLinearFunctionTestReplace" => ("loop:test-replace", "LoptLinearFunctionTestReplace (down-counter, exit test)"),
        "LoptHoistFinalValues" => ("loop:final-values", "LoptHoistFinalValues / LoptCleanUpLoop"),
        "LoptTermFunc" => ("removed-by:GlobalOptimize/CSE", "GlobalOptimize sweep 2 (GoptOptimizeBlock with CSE)"),
        "GdfCalcAvail" => ("removed-by:GlobalOptimize/CSE", "GlobalOptimize sweep 2 (GoptOptimizeBlock with CSE)"),
        "GoptLocalCopyPropagation" => ("removed-by:GlobalOptimize/LocalCopyProp", "GoptLocalCopyPropagation"),
        "GoptCleanUp" => ("removed-by:GlobalOptimize/CleanUp", "GoptCleanUp (hash temps with one def and use back to expression temps)"),
        "GoptTermFunc" => ("removed-by:GlobalOptimize/end", "GoptTermFunc, SymGarbageCollection, OptFuncExpr"),
        "ItfFuncInterf2" => ("expr", "ItfFuncInterf2"),
        "Half" => ("lower:Half", "Half"),
        "GrgIdentifyCandidates" => ("lower:GrgIdentifyCandidates", "GrgIdentifyCandidates"),
        "Opeq" => ("lower:Opeq", "Opeq (read-modify-write formation)"),
        "SizeOpt" => ("lower:SizeOpt", "SizeOpt"),
        "Mul2Shift" => ("lower:Mul2Shift", "Mul2Shift (multiplies to shifts / lea / magic numbers)"),
        "AddrModes" => ("lower:AddrModes", "AddrModes, FgDoEarlyLateFlowOptsOnce (address modes, early flow opts)"),
        "MscBuildQuestion" => ("lower:MscBuildQuestion", "MscBuildQuestion (?: to setcc / cmov shapes)"),
        "dop2_Codegen" => ("lower:Codegen", "dop2_Codegen start: InlCollectInfo, FgReturnValueMerge"),
        "FgReturnValueMerge" => ("merged:FgReturnValueMerge", "FgReturnValueMerge, parameter cleanup, FgInsertPragmas"),
        "Lower" => ("lower:Lower", "Lower (instruction selection)"),
        "MscProcessParams" => ("lower:MscProcessParams", "MscProcessParams, EmitFunction start"),
        "Peeps" => ("peephole:Peeps", "Peeps, flow graph and loop graph rebuild"),
        "FgEarlyTailDup" => ("merged:FgEarlyTailDup", "FgEarlyTailDup (tail duplication)"),
        "Globregs" => ("regalloc:Globregs", "Globregs (global register candidates, enter loads)"),
        "Color" => ("regalloc:Color", "Color (graph colouring, splits, spills)"),
        "RewriteAsReal" => ("regalloc:RewriteAsReal", "RewriteAsReal, CodegenUpdate start"),
        "RegSimpleAssign" => ("regalloc:RegSimpleAssign", "RegSimpleAssign (scratch registers, spill code)"),
        "RegSimpleAssignBody" => ("regalloc:RegSimpleAssign", "RegSimpleAssignBody (scratch registers, spill code)"),
        "Riscify" => ("riscify", "Riscify (13.10: memory operands split into loads), MdmAvoidMOBStalls, RiscifyEarlyUndo"),
        "MdmAvoidMOBStalls" => ("riscify-undo", "MdmAvoidMOBStalls, RiscifyEarlyUndo (13.10)"),
        "Sizeext" => ("peephole:Sizeext", "Sizeext, frame setup, StkStackAlloc"),
        "MdmInsertEntryExit" => ("lower:MdmInsertEntryExit", "MdmInsertEntryExit (prologue / epilogue), FgDoLateFlowOpts (post-codegen)"),
        "FgDoLateFlowOpts" => ("merged:FgDoLateFlowOpts", "FgDoLateFlowOpts (tail / head merges, cross jumps, branch chains; `c2trace.py merges`)"),
        "FgDoLateFlowOptsOnce" => ("merged:FgDoLateFlowOpts", "an iteration of FgDoLateFlowOpts (tail / head merges, cross jumps, branch chains; `c2trace.py merges`)"),
        "LoFinalLower" => ("lower:LoFinalLower", "LoFinalLower, FgRemoveAllDeadCodeAfterBranchOrReturn"),
        "LateGlobalOptimize" => ("peephole:LateGlobalOptimize", "LateGlobalOptimize (SSA peepholes, dead code)"),
        "LoFinishFinalLower" => ("lower:LoFinishFinalLower", "LoFinishFinalLower, FinalFlowOpts' FgDoLateFlowOpts"),
        "FgCodeMotion" => ("merged:FgCodeMotion", "FgCodeMotion (block layout)"),
        "FgCoalesceLabels" => ("merged:FgCoalesceLabels", "FgCoalesceLabels, dead code after branches"),
        "MscClean" => ("peephole:MscClean", "MscClean (copy / reload / dead code cleanup after allocation)"),
        "Schedule" => ("peephole:Schedule", "Schedule, Riscify_undo (13.10: splits put back)"),
        "MdmSuperHack" => ("peephole:MdmSuperHack", "MdmSuperHack, SsePeep"),
        "FgLowerSwitches" => ("lower:FgLowerSwitches", "FgLowerSwitches"),
        "MdmEnsureNotEndInCall" => ("lower:Encode", "MdmEnsureNotEndInCall, EncEmitFunc start"),
        "EncEmitFunc" => ("lower:EncEmitFunc", "EncEmitFunc (late intrinsics, EH funclets, branch lengthening)"),
        "Encode" => ("final", "Encode"),
        "GoptOptimizeBlock" => ("removed-by:GlobalOptimize/sweep", "GoptOptimizeBlock of one block"),
        "MscRVOProcessFunc" => ("front", "MscRVOProcessFunc / EH canonicalisation (reader IL)"),
        "FgDFOReorderLoopRecogEx" => ("loop:rotation", "FgDFOReorderLoopRecogEx (loop recognition and rotation: the guard test is duplicated)"),
        "SsaOptimize" => ("removed-by:GlobalOptimize/SSA", "SsaOptimize (the SSA optimiser: renaming with copy and constant propagation, partial redundancy (SsaPartiallyAvailable), range checks, aliased rewrite)"),
        "WpaRangeGlobopt" => ("folded:range-check", "WpaRangeGlobopt (compares decided from value ranges)"),
        "SsaOptimizeEnd" => ("removed-by:GlobalOptimize/SSA", "SsaOptimizeEnd (out of SSA)"),
        "Vectorize" => ("loop:vectorize", "Vectorize (the loop vectoriser)"),
        "Vectorize_Finish" => ("loop:vectorize", "Vectorize_Finish (local copy propagation, OptFuncExpr, canonicalisation after the vectoriser's pass)"),
        "MscAvoidStoreForwardStalls" => ("lower:MscAvoidStoreForwardStalls", "MscAvoidStoreForwardStalls, then the second dead-store and single-use copy propagation round"),
        "GoptQuickConstantFoldCompare" => ("folded:compare", "GoptQuickConstantFoldCompare (branches with a known outcome, before value numbering), dead stores"),
        "NColor" => ("regalloc:NColor", "NColor (x64 allocation: candidates, regions, spill code, rewrite to registers)"),
        "GoptOptimizeLoop" => ("loop:invariant", "GoptOptimizeLoop of one loop (invariant code motion, LoptOptimizeLoop)"),
        _ => ("?", ""),
    }
}

fn is_assert_op(op: &str) -> bool {
    matches!(
        op,
        "OPNE"
            | "OPEQ"
            | "OPLT"
            | "OPLE"
            | "OPGT"
            | "OPGE"
            | "OPULT"
            | "OPULE"
            | "OPUGT"
            | "OPUGE"
            | "OPASSUME"
    )
}

fn is_nocode_op(op: &str) -> bool {
    op == "OPPHI"
}

fn compat(orig_kind: &str, il_k: &str) -> bool {
    match orig_kind {
        "load" => matches!(il_k, "load" | "copy"),
        "copy" => matches!(il_k, "copy" | "load" | "const"),
        "cmp" => il_k == "cmp",
        "jcc" => il_k == "jcc",
        "jmp" => matches!(il_k, "jmp" | "jcc"),
        "push" => il_k == "push",
        "store" => il_k == "store",
        "const" => matches!(il_k, "const" | "copy"),
        "alu" => matches!(il_k, "alu" | "lea"),
        "lea" => matches!(il_k, "lea" | "alu"),
        "call" => il_k == "call",
        "setcc" => matches!(il_k, "setcc" | "alu" | "cmp"),
        "x87" => il_k == "x87",
        "pop" => il_k == "pop",
        "ret" => il_k == "ret",
        "stack" => il_k == "stack",
        _ => il_k == orig_kind,
    }
}

const LEVERS: &[(&str, &str)] = &[
    ("removed-by:GlobalOptimize/CSE", "the original reloads: read the location through a reference/pointer variable used twice or more (loadcse R3: `T& r = p->m;`), or a store/call between (loadcse.md §4: 'two loads instead of one'); realize `alias2:CHAIN`"),
    ("kept:alias", "the original loads once: drop the alias variable (rwsweep --families unalias) or copy a loaded pointer into a local (`Q* q = p->q;`, loadcse R2/R3; realize `ptrlocal:CHAIN`)"),
    ("kept:kill", "the original loads once: nothing may write the location in between in its source; look for a store through another pointer or a call the original does not have between the two reads (R5)"),
    ("kept:path", "the original loads once: its first read is on every path (no PRE: read it before the branch, R6)"),
    ("kept:type", "the two reads have different IL types (a null test against a dereference, opt.md §4 rule 8)"),
    ("folded:range-check", "the original keeps the test: its value is not provably the one tested before (a different variable or a reload from memory, e.g. read the field again rather than the local copy), or the earlier test is not on every path"),
    ("folded:nonnull", "the original keeps the null test (c2 asserts `p != 0` after a memory operand [p+K] only): if the dereference is a copy into p, write it as memset or as an inline helper that passes the size to memcpy as a parameter (`MemCopy(p, src, sizeof(T))`: still an intrinsic call when the assertions are made; `*p = *src` and memcpy with a constant size at the site are moves already); else the test comes before the dereference, or the dereference goes through another variable (opt.md 7.7, f3decomp R1050; F3 0x00422420)"),
    ("folded:compare", "the original keeps the compare: the operand is not a known constant/range there"),
    ("folded:expr", "ours folds the expression as written (OptFuncExpr runs before inlining reaches it); the original keeps the copy because its expression is folded only after inlining: spell it through the inline function / operator (M&B 0x4b1930: `vector4(..) * t` instead of `lo.y = 1.0f * t`)"),
    ("removed-by:GlobalOptimize/sweep1", "the original keeps it: the value it computes is not propagated (a variable with two definitions, an address-taken local, opt.md §3)"),
    ("removed-by:GlobalOptimize/DeadStores", "the original keeps the store: it is read (a call, a load through another pointer) before it is overwritten, or its object escapes"),
    ("removed-by:DeadStores:callee-summary", "the original keeps the store, so the call may read it: the callee is declared only (another unit; no summary), or its body reads the object or hands the pointer to other code. Declare it (do not define it) here, or give a body that reads (docs/c2/ipa.md)"),
    ("removed-by:GlobalOptimize/SingleUseCopyProp", "the original keeps the variable: give it a second use or a call-argument use (opt.md summary 2)"),
    ("merged:FgDoLateFlowOpts", "`c2trace.py merges --off OFF` names the pair and the first difference; make the two tails differ (or equal) at that instruction"),
    ("regalloc:coalesced", "a register-allocation difference, not a count one at heart: `c2trace.py regs --why` / regmap name the variable whose register differs"),
    ("regalloc:enterload", "ours keeps the value in a register (a Globregs candidate) where the original reads memory: fewer uses or a shorter live range make it a non-candidate (`c2trace.py regs --why`)"),
    ("regalloc:spill", "`c2trace.py regs --why`, `rasim need` (which value the original spills)"),
    ("regalloc:callee-saved", "the original uses one more callee-saved register: a value lives across a call there (`c2trace.py regs`)"),
    ("structure", "draft structure: the front end produced different IL (a statement, a temporary or a branch the original's source has or lacks)"),
];

fn lever(v: &str) -> Option<&'static str> {
    for &(k, t) in LEVERS {
        if k == v {
            return Some(t);
        }
    }
    for &(k, t) in LEVERS {
        if v.starts_with(k) {
            return Some(t);
        }
    }
    None
}

// ---------------------------------------------------------------- Snap + History

#[derive(Clone, Debug)]
struct SnapIns {
    tup: String,
    op: String,
    line: i64,
    len: usize,
    dsts: Vec<String>,
    srcs: Vec<String>,
    notes: String,
    text: String,
    pos: usize,
}

struct Snap {
    idx: usize,
    name: String,
    occ: usize,
    lines: Vec<String>,
    fn_name: String,
    ins: Vec<SnapIns>,
    by_tup: HashMap<String, usize>,
    stage_cache: Option<Stage>,
}

impl Snap {
    fn new(idx: usize, name: String, occ: usize, lines: Vec<String>, fn_name: String) -> Self {
        let mut ins = Vec::new();
        let mut by_tup = HashMap::new();
        for ln in &lines {
            if ln.starts_with("I ") {
                let Some((head, rest_all)) = ln.split_once(" | ") else {
                    continue;
                };
                let hp: Vec<&str> = head.split_whitespace().collect();
                if hp.len() < 5 {
                    continue;
                }
                let (rest, notes) = if let Some((l, r)) = rest_all.split_once(" ; ") {
                    (l, r.to_string())
                } else {
                    (rest_all, String::new())
                };
                let (d, s) = rest.split_once("<-").unwrap_or((rest, ""));
                let line_num = hp[3].parse::<i64>().unwrap_or(0);
                let len_num = hp[4].parse::<usize>().unwrap_or(0);
                let pos = ins.len();
                let tup = hp[1].to_string();
                by_tup.insert(tup.clone(), pos);
                ins.push(SnapIns {
                    tup,
                    op: hp[2].to_string(),
                    line: line_num,
                    len: len_num,
                    dsts: split_ops(d),
                    srcs: split_ops(s),
                    notes,
                    text: ln.clone(),
                    pos,
                });
            }
        }
        Self {
            idx,
            name,
            occ,
            lines,
            fn_name,
            ins,
            by_tup,
            stage_cache: None,
        }
    }

    fn label(&self) -> String {
        if self.occ > 1 {
            format!("{}#{}", self.name, self.occ)
        } else {
            self.name.clone()
        }
    }

    fn stage(&mut self, x64: bool) -> &Stage {
        if self.stage_cache.is_none() {
            self.stage_cache = Some(Stage::new(&self.lines, x64));
        }
        self.stage_cache.as_ref().unwrap()
    }
}

#[derive(Deserialize)]
pub struct HookSpec {
    pub name: String,
    pub va: u64,
    #[serde(default)]
    pub snap: bool,
}

#[derive(Deserialize)]
pub struct PassSpec {
    pub short: String,
    pub va: u64,
}

#[derive(Deserialize)]
pub struct HooksFile {
    pub hooks: Vec<HookSpec>,
    pub passes: Vec<PassSpec>,
    #[serde(default)]
    pub nm: usize,
}

fn rx_strip_hk_name() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^[@?_]|@.*$").unwrap())
}

fn parse_snaps(log: &str, hf: &HooksFile, func: &str) -> Vec<Snap> {
    let mut short: HashMap<u64, String> = HashMap::new();
    for p in &hf.passes {
        short.insert(p.va, p.short.clone());
    }
    for h in &hf.hooks {
        let base = rx_strip_hk_name().replace_all(&h.name, "").into_owned();
        if base == "FgDoLateFlowOptsOnce" || base == "Encode" {
            short.entry(h.va).or_insert(base);
        }
    }
    let has_explicit_snaps = hf.hooks.iter().any(|h| h.snap);
    let mut out: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut active = false;

    for ln in log.lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("T ") {
            if active {
                if let Some(last) = out.last_mut() {
                    last.1.push(rest.to_string());
                }
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else {
            continue;
        };
        let Some(hid) = head
            .split_whitespace()
            .nth(3)
            .and_then(|s| s.parse::<usize>().ok())
        else {
            continue;
        };
        if has_explicit_snaps && !hf.hooks.get(hid).map_or(false, |h| h.snap) {
            active = false;
            continue;
        }
        let Some(hk) = hf.hooks.get(hid) else {
            active = false;
            continue;
        };
        let name = rest.split('"').nth(1).unwrap_or("?");
        if !func_match(func, name) {
            active = false;
            continue;
        }
        let sname = short
            .get(&hk.va)
            .cloned()
            .unwrap_or_else(|| hk.name.clone());
        out.push((sname, Vec::new(), name.to_string()));
        active = true;
    }

    let mut fns: IndexMap<String, usize> = IndexMap::new();
    for (_, _, fn_name) in &out {
        *fns.entry(fn_name.clone()).or_insert(0) += 1;
    }
    let mut main_fn: Option<String> = None;
    let mut best_cnt = 0usize;
    for (k, v) in &fns {
        if *v > best_cnt {
            best_cnt = *v;
            main_fn = Some(k.clone());
        }
    }

    let mut occ: HashMap<String, usize> = HashMap::new();
    let mut snaps = Vec::new();
    for (n, lines, fn_name) in out {
        if Some(&fn_name) != main_fn.as_ref() {
            continue;
        }
        let cnt = occ.entry(n.clone()).or_insert(0);
        *cnt += 1;
        snaps.push(Snap::new(snaps.len(), n, *cnt, lines, fn_name));
    }
    snaps
}

struct History {
    lives: HashMap<String, Vec<Vec<usize>>>,
    at: HashMap<(String, usize), usize>, // (tup, snap_idx) -> life index in lives[tup]
}

impl History {
    fn new(snaps: &[Snap]) -> Self {
        let mut lives: HashMap<String, Vec<Vec<usize>>> = HashMap::new();
        for s in snaps {
            for i in &s.ins {
                let l = lives.entry(i.tup.clone()).or_default();
                let mut appended = false;
                if let Some(last_life) = l.last_mut() {
                    let last = *last_life.last().unwrap();
                    let j = &snaps[last].ins[snaps[last].by_tup[&i.tup]];
                    let same = j.line == i.line && (last + 1 == s.idx || j.op == i.op);
                    if same {
                        last_life.push(s.idx);
                        appended = true;
                    }
                }
                if !appended {
                    l.push(vec![s.idx]);
                }
            }
        }
        let mut at = HashMap::new();
        for (t, ls) in &lives {
            for (li, life) in ls.iter().enumerate() {
                for &k in life {
                    at.insert((t.clone(), k), li);
                }
            }
        }
        Self { lives, at }
    }

    fn life(&self, tup: &str, k: usize) -> Option<&[usize]> {
        let li = *self.at.get(&(tup.to_string(), k))?;
        self.lives.get(tup).and_then(|v| v.get(li)).map(|v| v.as_slice())
    }

    fn born(&self, tup: &str, k: usize) -> Option<usize> {
        self.life(tup, k).and_then(|l| l.first().copied())
    }

    fn last(&self, tup: &str, k: usize) -> Option<usize> {
        self.life(tup, k).and_then(|l| l.last().copied())
    }

    fn changes(&self, snaps: &[Snap], tup: &str, k: usize) -> Vec<(usize, String, String)> {
        let mut out = Vec::new();
        let mut prev: Option<String> = None;
        if let Some(life) = self.life(tup, k) {
            for &x in life {
                let i = &snaps[x].ins[snaps[x].by_tup[tup]];
                let t = norm_ins(i);
                if let Some(ref p) = prev {
                    if &t != p {
                        out.push((x, p.clone(), t.clone()));
                    }
                }
                prev = Some(t);
            }
        }
        out
    }
}

fn rx_norm_head() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^I \S+ (\S+) -?\d+ \d+ \|").unwrap())
}

fn rx_norm_at() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"@[0-9a-f]+:").unwrap())
}

fn norm_ins(i: &SnapIns) -> String {
    let t = rx_norm_head().replace(&i.text, "$1 |");
    rx_norm_at().replace_all(&t, ":").into_owned()
}

fn rx_const_imm() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^\s*(?:0x[0-9a-f]+|\d+)\s*$").unwrap())
}

fn kind_of(mn: &str, ops: &str) -> &'static str {
    let o = ops.to_ascii_lowercase();
    if mn == "mov" || mn == "movzx" || mn == "movsx" {
        let (a, b) = o.split_once(',').unwrap_or((o.as_str(), ""));
        if b.contains('[') {
            return "load";
        }
        if a.contains('[') {
            return "store";
        }
        if rx_const_imm().is_match(b) {
            return "const";
        }
        return "copy";
    }
    if mn == "cmp" || mn == "test" {
        return "cmp";
    }
    if mn.starts_with('j') && mn != "jmp" {
        return "jcc";
    }
    if mn == "jmp" {
        return "jmp";
    }
    if mn == "push" {
        return "push";
    }
    if mn == "pop" {
        return "pop";
    }
    if mn == "call" {
        return "call";
    }
    if mn == "ret" || mn == "retn" {
        return "ret";
    }
    if (mn == "add" || mn == "sub") && o.starts_with("esp,") {
        return "stack";
    }
    if mn == "lea" {
        return "lea";
    }
    if mn.starts_with('f') {
        return "x87";
    }
    if mn.starts_with("set") {
        return "setcc";
    }
    "alu"
}

fn il_kind(i: &SnapIns) -> &'static str {
    let op = i.op.as_str();
    match op {
        "OPCMP" | "cmp" | "test" => return "cmp",
        "OPBRANCH" | "_jcc" => return "jcc",
        "OPGOTO" | "jmp" => return "jmp",
        "OPCALL" | "call" => return "call",
        "OPARG" | "push" => return "push",
        "OPLOAD" => return "load",
        "pop" => return "pop",
        "lea" => return "lea",
        "OPRET" | "ret" | "_eret" => return "ret",
        "OPQUESTION" => return "setcc",
        _ => {}
    }
    if op.starts_with('j') {
        return "jcc";
    }
    if matches!(
        op,
        "OPASSIGN" | "mov" | "OPMBASSIGN" | "movzx" | "movsx" | "OPCONVERT" | "OPCVT"
    ) {
        let d = i.dsts.first().map(|s| s.as_str()).unwrap_or("");
        let s = i.srcs.first().map(|s| s.as_str()).unwrap_or("");
        if d.starts_with('[') {
            return "store";
        }
        if s.starts_with('[') && !i.notes.contains("s0=&") {
            return "load";
        }
        if is_const(s) {
            return "const";
        }
        return "copy";
    }
    if op.starts_with('f') || op.starts_with("OPF") {
        return "x87";
    }
    "alu"
}

// ---------------------------------------------------------------- Alignment

fn rx_mask_mem() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    // Replaces lookahead `(?=[\]+*])` from Python icount._mask
    RX.get_or_init(|| Regex::new(r"[a-z]{2,3}([\]+*])").unwrap())
}

fn rx_nodisp_mem() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    // Replaces lookahead `(?=\])` from Python icount._nodisp
    RX.get_or_init(|| Regex::new(r"[+-]\d+\]").unwrap())
}

fn is_full_reg(o: &str, x64: bool) -> bool {
    if let Some(m) = reg_regex(x64).find(o) {
        m.start() == 0 && m.end() == o.len()
    } else {
        false
    }
}

fn mask_key(k: &[String], x64: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(k.len());
    out.push(k.first().cloned().unwrap_or_default());
    for o in k.iter().skip(1) {
        if let Some((_, rhs)) = o.split_once('[') {
            let masked = rx_mask_mem().replace_all(rhs, "r$1");
            out.push(format!("m{}", masked));
        } else if is_full_reg(o, x64) {
            let ob = o.as_bytes();
            if ob.len() == 2 && (ob[1] == b'l' || ob[1] == b'h') {
                out.push("r8".to_string());
            } else {
                out.push("r".to_string());
            }
        } else if o != "A" && o != "T" && o != "L" {
            out.push("i".to_string());
        } else {
            out.push(o.clone());
        }
    }
    out
}

fn nodisp_key(k: &[String]) -> Vec<String> {
    k.iter()
        .map(|x| {
            if x.starts_with('m') && (x.contains("esp") || x.contains('r')) {
                rx_nodisp_mem().replace_all(x, "]").into_owned()
            } else {
                x.clone()
            }
        })
        .collect()
}

fn align_keys(
    a: &[Vec<String>],
    b: &[Vec<String>],
    ka: &[&'static str],
    kb: &[&'static str],
    x64: bool,
) -> Vec<(usize, usize)> {
    let n = a.len();
    let m = b.len();
    let fa: Vec<_> = a
        .iter()
        .map(|x| {
            let mk = mask_key(x, x64);
            let nd = nodisp_key(&mk);
            (x, bshape(x, x64), mk, nd, x.first().map(|s| s.as_str()).unwrap_or(""))
        })
        .collect();
    let fb: Vec<_> = b
        .iter()
        .map(|x| {
            let mk = mask_key(x, x64);
            let nd = nodisp_key(&mk);
            (x, bshape(x, x64), mk, nd, x.first().map(|s| s.as_str()).unwrap_or(""))
        })
        .collect();

    let sim = |i: usize, j: usize| -> Option<f64> {
        let x = &fa[i];
        let y = &fb[j];
        if x.0 == y.0 {
            return Some(4.0);
        }
        if x.1 == y.1 {
            return Some(3.0);
        }
        if x.2 == y.2 {
            return Some(2.0);
        }
        if x.3 == y.3 {
            return Some(1.5);
        }
        if x.4 == y.4 && ka[i] == kb[j] && a[i].len() == b[j].len() {
            return Some(0.5);
        }
        None
    };

    let mut prev = vec![0.0f64; m + 1];
    let mut back: Vec<Vec<u8>> = Vec::with_capacity(n);
    for i in 1..=n {
        let mut cur = vec![0.0f64; m + 1];
        let mut bk = vec![0u8; m + 1];
        for j in 1..=m {
            let mut best = prev[j];
            let mut how = 1u8;
            if cur[j - 1] > best {
                best = cur[j - 1];
                how = 2;
            }
            if let Some(s) = sim(i - 1, j - 1) {
                if prev[j - 1] + s > best {
                    best = prev[j - 1] + s;
                    how = 3;
                }
            }
            cur[j] = best;
            bk[j] = how;
        }
        back.push(bk);
        prev = cur;
    }

    let mut pairs = Vec::new();
    let mut i = n;
    let mut j = m;
    while i > 0 && j > 0 {
        let h = back[i - 1][j];
        if h == 3 {
            pairs.push((i - 1, j - 1));
            i -= 1;
            j -= 1;
        } else if h == 1 {
            i -= 1;
        } else {
            j -= 1;
        }
    }
    pairs.reverse();
    pairs
}

fn listing_lines(asm_path: &Path, func: &str) -> Result<BTreeMap<i64, (i64, String)>, String> {
    static CMT_RE: OnceLock<Regex> = OnceLock::new();
    static OFF_RE: OnceLock<Regex> = OnceLock::new();
    let cmt_re = CMT_RE.get_or_init(|| Regex::new(r"^;\s+(\d+)\s*:\s?(.*)$").unwrap());
    let off_re = OFF_RE.get_or_init(|| Regex::new(r"^\s+([0-9a-f]{5})\t").unwrap());

    let raw = std::fs::read(asm_path).map_err(|e| format!("{}: {}", asm_path.display(), e))?;
    let text = String::from_utf8_lossy(&raw);
    let (i, j) = listing_proc(&text, func)?;
    let mut out = BTreeMap::new();
    let mut cur: Option<(i64, String)> = None;
    for ln in text[i..j].lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(c) = cmt_re.captures(ln) {
            let lnum = c.get(1).unwrap().as_str().parse::<i64>().unwrap_or(0);
            let txt = c.get(2).unwrap().as_str().trim().to_string();
            cur = Some((lnum, txt));
            continue;
        }
        if let Some(m) = off_re.captures(ln) {
            if let Some(ref cv) = cur {
                if let Ok(off) = i64::from_str_radix(m.get(1).unwrap().as_str(), 16) {
                    out.entry(off).or_insert_with(|| cv.clone());
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- Analysis

struct Run {
    kind: &'static str,
    idx: Vec<usize>,
    prev: isize,
    next: usize,
}

#[derive(Clone)]
struct Cand {
    k: usize,
    ins: SnapIns,
    how: &'static str,
    new_text: Option<String>,
    d: (i64, i64),
}

struct Analysis {
    func: String,
    snaps: Vec<Snap>,
    hist: History,
    final_idx: usize,
    tup_at: BTreeMap<i64, String>,
    ours: Instrs,
    orig: Instrs,
    srcl: BTreeMap<i64, (i64, String)>,
    ka: Vec<Vec<String>>,
    kb: Vec<Vec<String>>,
    off_of: HashMap<usize, i64>,
    va_of: HashMap<usize, i64>,
    main_end: usize,
    pairs: Vec<(usize, usize)>,
    base: i64,
    lc_cache: Option<LoadcseReport>,
    twins: HashMap<String, (String, String)>,
    x64: bool,
    build_name: String,
    why_tmp: Option<String>,
    last_copy: Option<(Score, usize, SnapIns, &'static str, Option<String>, usize)>,
}

type Score = (bool, bool, i64, i64, i64);

fn make_score_between(same_kind: bool, removed: bool, d: (i64, i64)) -> Score {
    (same_kind, removed, -d.0, -d.1, 0)
}

fn make_score_near(same_or_names: bool, names: bool, dl: i64) -> Score {
    (same_or_names, names, 1, -1 - dl, 0)
}

impl Analysis {
    fn new(
        func: &str,
        mut snaps: Vec<Snap>,
        asm_path: &Path,
        orig_arg: &str,
        asm_func: Option<&str>,
        twins: HashMap<String, (String, String)>,
        x64: bool,
        build_name: String,
    ) -> Result<Self, String> {
        let hist = History::new(&snaps);
        let mut enc: Vec<(usize, usize)> = snaps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name == "Encode")
            .map(|(idx, s)| (idx, s.ins.len()))
            .collect();
        if enc.is_empty() {
            enc = snaps
                .iter()
                .enumerate()
                .filter(|(_, s)| s.name == "EncEmitFunc")
                .map(|(idx, s)| (idx, s.ins.len()))
                .collect();
        }
        if enc.is_empty() {
            return Err(format!("icount: no IL at Encode / EncEmitFunc for {}", func));
        }
        // Python max(enc, key=lambda s: len(s.ins)): first maximum on ties
        let mut final_idx = enc[0].0;
        let mut max_len = enc[0].1;
        for &(idx, l) in &enc[1..] {
            if l > max_len {
                max_len = l;
                final_idx = idx;
            }
        }
        let mut off = 0i64;
        let mut tup_at = BTreeMap::new();
        for i in &snaps[final_idx].ins {
            if i.len > 0 {
                tup_at.entry(off).or_insert_with(|| i.tup.clone());
            }
            off += i.len as i64;
        }
        let afn = asm_func.unwrap_or(func);
        let ours = listing_instrs(asm_path, afn, x64)?;
        let orig = if let Some(vf) = orig_arg.strip_prefix("listing:") {
            listing_instrs(asm_path, vf, x64)?
        } else {
            orig_instrs(Path::new(orig_arg), x64)?
        };
        let srcl = listing_lines(asm_path, afn)?;
        let (ka, at_a, _) = bside(&ours, orig.va0, x64);
        let (kb, at_b, _) = bside(&orig, orig.va0, x64);

        let mut at_a_pairs: Vec<(i64, usize)> = at_a.iter().map(|(&va, &k)| (va, k)).collect();
        at_a_pairs.sort_by(|x, y| y.0.cmp(&x.0));
        let mut off_of = HashMap::new();
        for (va, k) in at_a_pairs {
            off_of.insert(k, va);
        }

        let mut at_b_pairs: Vec<(i64, usize)> = at_b.iter().map(|(&va, &k)| (va, k)).collect();
        at_b_pairs.sort_by(|x, y| y.0.cmp(&x.0));
        let mut va_of = HashMap::new();
        for (va, k) in at_b_pairs {
            va_of.insert(k, va);
        }

        let mut main_end = ka.len();
        if ours.addrs.is_some() {
            for k in 1..ka.len() {
                if let (Some(&o0), Some(&o1)) = (off_of.get(&(k - 1)), off_of.get(&k)) {
                    if o1 < o0 {
                        main_end = k;
                        break;
                    }
                }
            }
        }

        let mut an = Self {
            func: func.to_string(),
            snaps: Vec::new(),
            hist,
            final_idx,
            tup_at,
            ours,
            orig,
            srcl,
            ka,
            kb,
            off_of,
            va_of,
            main_end,
            pairs: Vec::new(),
            base: 0,
            lc_cache: None,
            twins,
            x64,
            build_name,
            why_tmp: None,
            last_copy: None,
        };
        std::mem::swap(&mut an.snaps, &mut snaps);
        let kinds_a: Vec<&'static str> = (0..main_end)
            .map(|k| {
                let (mn, ops) = an.mn_ops_a(k);
                kind_of(&mn, &ops)
            })
            .collect();
        let kinds_b: Vec<&'static str> = (0..an.kb.len())
            .map(|k| {
                let (mn, ops) = an.mn_ops_b(k);
                kind_of(&mn, &ops)
            })
            .collect();
        an.pairs = align_keys(&an.ka[..main_end], &an.kb, &kinds_a, &kinds_b, x64);
        an.base = an.line_base();
        Ok(an)
    }

    fn text_a(&self, k: usize) -> String {
        if k < self.ka.len() {
            self.ka[k]
                .iter()
                .filter(|x| !x.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            "?".to_string()
        }
    }

    fn dec_a(&self, k: usize) -> usize {
        if let (Some(&off), Some(ref addrs)) = (self.off_of.get(&k), self.ours.addrs.as_ref()) {
            addrs.iter().position(|&x| x == off).unwrap_or(k)
        } else {
            k
        }
    }

    fn cs_a(&self, k: usize) -> String {
        if let Some(ref dec) = self.ours.decoded {
            let d = &dec[self.dec_a(k)];
            return format!("{} {}", d.mn, d.ops).trim().to_string();
        }
        self.text_a(k)
    }

    fn cs_b(&self, k: usize) -> String {
        if let (Some(&va), Some(ref addrs)) = (self.va_of.get(&k), self.orig.addrs.as_ref()) {
            if let Some(n) = addrs.iter().position(|&x| x == va) {
                if self.orig.listing {
                    if let Some(ref dec) = self.orig.decoded {
                        return format!("{} {}", dec[n].mn, dec[n].ops).trim().to_string();
                    }
                }
                let (ref mn, ref ops) = self.orig.raw[n];
                return format!("{} {}", mn, ops).trim().to_string();
            }
        }
        self.kb[k].join(" ")
    }

    fn mn_ops_a(&self, k: usize) -> (String, String) {
        let t = self.cs_a(k);
        let mut sp = t.splitn(2, char::is_whitespace);
        let mn = sp.next().unwrap_or("").to_string();
        let ops = sp.next().unwrap_or("").trim_start().to_string();
        (mn, ops)
    }

    fn mn_ops_b(&self, k: usize) -> (String, String) {
        let t = self.cs_b(k);
        let mut sp = t.splitn(2, char::is_whitespace);
        let mn = sp.next().unwrap_or("").to_string();
        let ops = sp.next().unwrap_or("").trim_start().to_string();
        (mn, ops)
    }

    fn tup_of(&self, k: usize) -> Option<&str> {
        let off = self.off_of.get(&k)?;
        self.tup_at.get(off).map(|s| s.as_str())
    }

    fn line_of(&self, k: usize) -> Option<(i64, String)> {
        let off = *self.off_of.get(&k)?;
        self.srcl.range(..=off).next_back().map(|(_, v)| v.clone())
    }

    fn line_base(&self) -> i64 {
        let mut c: IndexMap<i64, usize> = IndexMap::new();
        for k in 0..self.main_end {
            let (Some(t), Some(ln), Some(off)) = (self.tup_of(k), self.line_of(k), self.off_of.get(&k)) else {
                continue;
            };
            if self.srcl.contains_key(off) {
                if let Some(&idx) = self.snaps[self.final_idx].by_tup.get(t) {
                    let i = &self.snaps[self.final_idx].ins[idx];
                    *c.entry(ln.0 - i.line).or_insert(0) += 1;
                }
            }
        }
        let mut best_k = 0i64;
        let mut best_v = 0usize;
        for (k, v) in c {
            if v > best_v {
                best_v = v;
                best_k = k;
            }
        }
        best_k
    }

    fn src_line(&self, tup_line: i64) -> i64 {
        self.base + tup_line
    }

    fn runs(&self) -> Vec<Run> {
        let ma: HashSet<usize> = self.pairs.iter().map(|&(i, _)| i).collect();
        let mb: HashSet<usize> = self.pairs.iter().map(|&(_, j)| j).collect();
        let mut gaps: Vec<(isize, isize)> = Vec::with_capacity(self.pairs.len() + 2);
        gaps.push((-1, -1));
        for &(i, j) in &self.pairs {
            gaps.push((i as isize, j as isize));
        }
        gaps.push((self.main_end as isize, self.kb.len() as isize));

        let is_npad = |v: &[String]| v.len() == 1 && v[0] == "npad";
        let mut out = Vec::new();
        for w in gaps.windows(2) {
            let (i0, j0) = w[0];
            let (i1, j1) = w[1];
            let ex: Vec<usize> = ((i0 + 1) as usize..(i1 as usize))
                .filter(|&i| !ma.contains(&i) && !is_npad(&self.ka[i]))
                .collect();
            let mi: Vec<usize> = ((j0 + 1) as usize..(j1 as usize))
                .filter(|&j| !mb.contains(&j) && !is_npad(&self.kb[j]))
                .collect();
            if !ex.is_empty() {
                out.push(Run {
                    kind: "extra",
                    idx: ex,
                    prev: i0,
                    next: i1 as usize,
                });
            }
            if !mi.is_empty() {
                out.push(Run {
                    kind: "missing",
                    idx: mi,
                    prev: i0,
                    next: i1 as usize,
                });
            }
        }
        out
    }

    fn counts(&self) -> (usize, usize) {
        let is_npad = |v: &[String]| v.len() == 1 && v[0] == "npad";
        let na = self.ka[..self.main_end].iter().filter(|k| !is_npad(k)).count();
        let nb = self.kb.iter().filter(|k| !is_npad(k)).count();
        (na, nb)
    }

    fn gopt_phase(&self, k: usize) -> Option<&'static str> {
        let mut ph: Option<&'static str> = None;
        for x in &self.snaps[..=k] {
            match x.name.as_str() {
                "GlobalOptimize" => ph = Some("pre"),
                "HshBuildTable" if matches!(ph, Some("pre") | None) => ph = Some("hash"),
                "GdfInsertArtificialAssigns" | "GdfInsertAssertions"
                    if matches!(ph, Some("hash") | Some("pre")) =>
                {
                    ph = Some("sweep1");
                }
                "LoptInitFunc" if matches!(ph, Some("sweep1") | Some("hash")) => ph = Some("loop"),
                "LoptTermFunc" => ph = Some("sweep2"),
                "GoptLocalCopyPropagation" | "GoptCleanUp" | "GoptTermFunc" => ph = None,
                _ => {}
            }
        }
        ph
    }

    fn interval(&self, k: usize) -> (String, String) {
        let s = &self.snaps[k];
        let (cls0, desc0) = interval_entry(&s.name);
        let mut cls = cls0.to_string();
        let mut desc = if desc0.is_empty() {
            s.name.clone()
        } else {
            desc0.to_string()
        };
        let ph = self.gopt_phase(k);

        let last_glob_or_late = self.snaps[..k]
            .iter()
            .rev()
            .find(|x| x.name == "GlobalOptimize" || x.name == "LateGlobalOptimize")
            .map(|x| x.name.as_str());

        if matches!(s.name.as_str(), "SsaOptimize" | "SsaOptimizeEnd")
            && ph.is_none()
            && last_glob_or_late == Some("LateGlobalOptimize")
        {
            cls = "peephole:LateGlobalOptimize".to_string();
            desc = format!("LateGlobalOptimize (its SSA pass: {})", s.name);
        } else if s.name == "FgDFOReorderLoopRecogEx"
            && self.snaps[..k].iter().any(|x| x.name == "NColor")
        {
            cls = "regalloc:NColor".to_string();
            desc = "NColor (from its loop recognition in NColBlockInfo on)".to_string();
        } else if matches!(
            s.name.as_str(),
            "GoptOptimizeBlock"
                | "GoptConstantFoldCompareBlk"
                | "FgCoalesceLabels"
                | "GdfCalcAvail"
                | "GdfInsertAssertions"
                | "GdfInsertArtificialAssigns"
                | "GoptRemoveAssumes"
                | "SsaOptimizeEnd"
        ) && matches!(ph, Some("sweep1") | Some("sweep2"))
        {
            if ph == Some("sweep1") {
                cls = "removed-by:GlobalOptimize/sweep1".to_string();
                let prefix = if s.name == "SsaOptimizeEnd" {
                    "SsaOptimizeEnd (out of SSA), then "
                } else {
                    ""
                };
                desc = format!(
                    "{}GlobalOptimize sweep 1 (GoptOptimizeBlock per block: copy and constant propagation, constant and branch folding, compares decided by dominating tests (assertions); CSE off)",
                    prefix
                );
            } else {
                cls = "removed-by:GlobalOptimize/CSE".to_string();
                desc = "GlobalOptimize sweep 2 (GoptOptimizeBlock per block with CSE: redundant loads and expressions)".to_string();
            }
        } else if s.name == "GoptConstantFoldCompareBlk" {
            desc = "GoptConstantFoldCompareBlk (branches with a known outcome, before value numbering)".to_string();
        } else if s.name == "Schedule" && self.build_name.starts_with("13.10") {
            cls = "riscify-undo".to_string();
            desc = "Schedule, then Riscify_undo (13.10: a split memory operand put back into its use, as a new tuple, unless the scheduler separated them; regalloc.md 6.6)".to_string();
        }

        let nxt = if k + 1 < self.snaps.len() {
            self.snaps[k + 1].label()
        } else {
            "end".to_string()
        };
        (cls, format!("{} [{} .. {}]", desc, s.label(), nxt))
    }

    fn snap_idx_by_name(&self, name: &str) -> Option<usize> {
        self.snaps.iter().position(|s| s.name == name)
    }

    fn loadcse_report(&mut self) -> &LoadcseReport {
        if self.lc_cache.is_none() {
            let mut got: HashMap<&'static str, Vec<String>> = HashMap::new();
            let want = [
                ("V", "GdfInsertArtificialAssigns"),
                ("S2", "GoptLocalCopyPropagation"),
                ("O", "Opeq"),
                ("C", "Color"),
                ("E", "EncEmitFunc"),
            ];
            for (tag, n) in want {
                if let Some(s) = self.snaps.iter().find(|x| x.name == n) {
                    got.insert(tag, s.lines.clone());
                }
            }
            self.lc_cache = Some(loadcse_analyse(&self.func, &got, true, None, self.x64));
        }
        self.lc_cache.as_ref().unwrap()
    }

    fn ancestors(&mut self, t: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        out.insert(t.to_string());
        let Some(vi) = self.snap_idx_by_name("GdfInsertArtificialAssigns") else {
            return out;
        };
        if !self.snaps[vi].by_tup.contains_key(t) && self.x64 {
            let splits = self.split_from(t, vi);
            for u in splits {
                out.extend(self.ancestors(&u));
            }
            return out;
        }
        if !self.snaps[vi].by_tup.contains_key(t) {
            return out;
        }
        let x64 = self.x64;
        let st = self.snaps[vi].stage(x64);
        if let Some(&idx) = st.by_tup.get(t) {
            let i = &st.ins[idx];
            for x in &i.srcs {
                if x.starts_with('[') {
                    continue;
                }
                if let Some(di) = st.last_def(&leaf_name(x), i.idx) {
                    if st.ins[di].op == "OPLOAD" {
                        out.insert(st.ins[di].tup.clone());
                    }
                }
            }
        }
        out
    }

    fn split_from(&self, t: &str, v_idx: usize) -> Vec<String> {
        let Some(s0) = self.snaps[v_idx + 1..]
            .iter()
            .find(|x| x.by_tup.contains_key(t))
        else {
            return Vec::new();
        };
        let i = &s0.ins[s0.by_tup[t]];
        if i.dsts.is_empty() || i.dsts[0].starts_with('[') {
            return Vec::new();
        }
        let d = leaf_name(&i.dsts[0]);
        let v = &self.snaps[v_idx];
        s0.ins
            .iter()
            .filter(|j| {
                j.tup != t
                    && v.by_tup.contains_key(&j.tup)
                    && j.srcs
                        .iter()
                        .any(|x| !x.starts_with('[') && leaf_name(x) == d)
            })
            .map(|j| j.tup.clone())
            .collect()
    }

    fn locations_of(&mut self, t: &str) -> BTreeSet<String> {
        let Some(vi) = self.snap_idx_by_name("GdfInsertArtificialAssigns") else {
            return BTreeSet::new();
        };
        let anc = self.ancestors(t);
        let x64 = self.x64;
        let st = self.snaps[vi].stage(x64);
        let mut out = BTreeSet::new();
        for a in anc {
            if let Some(&idx) = st.by_tup.get(&a) {
                let i = &st.ins[idx];
                for x in &i.srcs {
                    if x.starts_with('[') && !i.notes.contains("s0=&") {
                        out.insert(st.memkey(x, i.idx, 0).0);
                    }
                }
            }
        }
        out
    }

    fn kill_between(&mut self, t: &str, locs: &BTreeSet<String>) -> Option<(String, Option<String>)> {
        if locs.is_empty() {
            return None;
        }
        let anc = self.ancestors(t);
        let vi = self.snap_idx_by_name("GdfInsertArtificialAssigns")?;
        let x64 = self.x64;
        let st = self.snaps[vi].stage(x64);
        let mut reads: Vec<usize> = Vec::new();
        for i in &st.ins {
            for x in &i.srcs {
                if x.starts_with('[') && !i.notes.contains("s0=&") {
                    if locs.contains(&st.memkey(x, i.idx, 0).0) {
                        reads.push(i.idx);
                        break;
                    }
                }
            }
        }
        let mut me_pos: Option<usize> = None;
        for &ri in &reads {
            if anc.contains(&st.ins[ri].tup) {
                me_pos = Some(ri);
                break;
            }
        }
        let me = me_pos?;
        if reads.len() < 2 {
            return None;
        }
        let k = reads.iter().position(|&x| x == me)?;
        let pairs = [
            if k > 0 { Some((reads[k - 1], me)) } else { None },
            if k + 1 < reads.len() { Some((me, reads[k + 1])) } else { None },
        ];
        let loc0 = locs.iter().next()?.clone();
        for pair in pairs.into_iter().flatten() {
            let (a_idx, b_idx) = pair;
            for i in &st.ins[(a_idx + 1)..b_idx] {
                if i.op == "OPCALL" || i.op == "call" {
                    let callee = i.notes.replace("s0=", "");
                    let cname = if callee.is_empty() { "?" } else { callee.as_str() };
                    return Some((
                        format!(
                            "{} is read again after a call ({}) between the reads: a call kills every memory value (opt.md §5)",
                            loc0, cname
                        ),
                        Some("kept:kill".to_string()),
                    ));
                }
                if !i.dsts.is_empty() && i.dsts[0].starts_with('[') {
                    let sk = st.memkey(&i.dsts[0], i.idx, 0).0;
                    let sk_base = sk.rsplit_once('+').map(|(a, _)| a).unwrap_or(&sk);
                    let loc_base = loc0.rsplit_once('+').map(|(a, _)| a).unwrap_or(&loc0);
                    if sk_base != loc_base {
                        return Some((
                            format!(
                                "{} is read again after the store to {} between the reads, which may alias it (opt.md §5; loadcse R5)",
                                loc0, sk
                            ),
                            Some("kept:kill".to_string()),
                        ));
                    }
                }
            }
        }
        None
    }

    fn rule_verdict(rule: &str) -> &'static str {
        match rule {
            "R1" => "kept:type",
            "R2" | "R3" | "R4" => "kept:alias",
            "R5" => "kept:kill",
            "R6" => "kept:path",
            _ => "kept:load",
        }
    }

    fn idx_of_tup(&self, t: &str) -> usize {
        for k in 0..self.main_end {
            if self.tup_of(k) == Some(t) {
                return k;
            }
        }
        0
    }

    fn kept_reason(&mut self, t: &str, kind: &str) -> (Option<String>, Option<String>) {
        if kind == "load" {
            let anc = self.ancestors(t);
            let locs = self.locations_of(t);
            let mut first_kill: Option<String> = None;
            {
                let lc = self.loadcse_report();
                for loc in &lc.locations {
                    for ld in &loc.loads {
                        if anc.contains(&ld.tuple) {
                            let st = ld.status.as_str();
                            if st.starts_with("RELOADED") {
                                let rule = st.split_whitespace().nth(1).unwrap_or("");
                                let v = Self::rule_verdict(rule).to_string();
                                return (
                                    Some(format!(
                                        "CSE (sweep 2) kept this reload of {}: {} {}",
                                        loc.location,
                                        st.replacen("RELOADED ", "", 1),
                                        ld.why
                                    )),
                                    Some(v),
                                );
                            }
                            if st == "FIRST" {
                                if let Some(rl) = loc
                                    .loads
                                    .iter()
                                    .find(|x| x.status.starts_with("RELOADED"))
                                {
                                    let rule = rl.status.split_whitespace().nth(1).unwrap_or("");
                                    let v = Self::rule_verdict(rule).to_string();
                                    return (
                                        Some(format!(
                                            "first of {} loads of {}; CSE (sweep 2) kept the reload (tuple {}): {} {}",
                                            loc.loads.len(),
                                            loc.location,
                                            rl.tuple,
                                            rl.status.replacen("RELOADED ", "", 1),
                                            rl.why
                                        )),
                                        Some(v),
                                    );
                                }
                                first_kill = Some(loc.location.clone());
                                break;
                            }
                        }
                    }
                    if first_kill.is_some() {
                        break;
                    }
                }
            }
            if let Some(ref floc) = first_kill {
                let mut set = BTreeSet::new();
                set.insert(floc.clone());
                if let Some(kr) = self.kill_between(t, &set) {
                    return (Some(kr.0), kr.1);
                }
                let lc = self.loadcse_report();
                for loc in &lc.locations {
                    if &loc.location == floc {
                        for ld in &loc.loads {
                            if anc.contains(&ld.tuple) && ld.status == "FIRST" {
                                let w = if ld.why.is_empty() { "FIRST" } else { ld.why.as_str() };
                                return (
                                    Some(format!("first load of {} (loadcse: {})", loc.location, w)),
                                    None,
                                );
                            }
                        }
                    }
                }
            }
            {
                let lc = self.loadcse_report();
                for loc in &lc.locations {
                    if !locs.contains(&loc.location) {
                        continue;
                    }
                    if let Some(rl) = loc
                        .loads
                        .iter()
                        .find(|x| x.status.starts_with("RELOADED"))
                    {
                        let rule = rl.status.split_whitespace().nth(1).unwrap_or("");
                        let v = Self::rule_verdict(rule).to_string();
                        return (
                            Some(format!(
                                "{} is read {} times; CSE (sweep 2) kept a reload (tuple {}): {} {}",
                                loc.location,
                                loc.loads.len(),
                                rl.tuple,
                                rl.status.replacen("RELOADED ", "", 1),
                                rl.why
                            )),
                            Some(v),
                        );
                    }
                }
            }
            if let Some(kr) = self.kill_between(t, &locs) {
                return (Some(kr.0), kr.1);
            }
            return (
                Some("not a GlobalOptimize load (no OPLOAD ancestor at HshBuildTable): made later, e.g. a memory operand split off (Riscify / Lower) or a spill reload".to_string()),
                None,
            );
        }
        if kind == "copy" {
            return (
                Some("register copy: kept by copy propagation / Color's coalescing (regs --why on both registers)".to_string()),
                None,
            );
        }
        if kind == "cmp" || kind == "jcc" {
            return (
                Some("compare / branch not folded: no dominating test of the same value decides it".to_string()),
                None,
            );
        }
        if kind == "jmp" {
            let idx = self.idx_of_tup(t);
            let off = self.off_of.get(&idx).copied().unwrap_or(0);
            return (
                Some(format!(
                    "jump not merged away: `c2trace.py merges --off {:x}` shows the tail-merge decisions",
                    off
                )),
                None,
            );
        }
        (None, None)
    }

    fn explain_extra(&mut self, k: usize) -> Value {
        let (mn, ops) = self.mn_ops_a(k);
        let kind = kind_of(&mn, &ops);
        let t = self.tup_of(k).map(|s| s.to_string());
        let mut r = serde_json::Map::new();
        r.insert("ins".into(), json!(self.cs_a(k)));
        r.insert("off".into(), json!(self.off_of.get(&k).copied()));
        r.insert("kind".into(), json!(kind));
        r.insert("tuple".into(), json!(t));
        if let Some(ln) = self.line_of(k) {
            r.insert("line".into(), json!(ln.0));
            r.insert("src".into(), json!(ln.1));
        }
        let Some(ref tup) = t else {
            r.insert("verdict".into(), json!("unknown"));
            r.insert("why".into(), json!("no tuple at this listing offset in the IL at Encode"));
            return Value::Object(r);
        };
        let b = self.hist.born(tup, self.final_idx).unwrap_or(0);
        let s0_label = self.snaps[b].label();
        let s0_name = self.snaps[b].name.clone();
        let i0 = self.snaps[b].ins[self.snaps[b].by_tup[tup]].clone();
        let born_as = norm_ins(&i0);
        r.insert("born".into(), json!(s0_label));
        r.insert("born_as".into(), json!(born_as));
        let ch = self.hist.changes(&self.snaps, tup, self.final_idx);
        let ch_start = ch.len().saturating_sub(6);
        let history: Vec<String> = ch[ch_start..]
            .iter()
            .map(|(c, _, new_t)| format!("{}: {}", self.snaps[*c].label(), new_t))
            .collect();
        r.insert("history".into(), json!(history));

        if b == 0 || s0_name == "Inline" {
            if let Some(sh) = feshape::shape(&i0.text, self.x64) {
                let pre = if s0_name == "MscRVO" || b == 0 { "fe" } else { "fi" };
                r.insert("fe".into(), json!(format!("{}:{}:-1", pre, sh)));
            }
        }

        let (origin, cls) = if b == 0 {
            let org = if s0_name == "MscRVO" || s0_name == "Inline" {
                "front end".to_string()
            } else {
                format!("first dump ({})", s0_label)
            };
            (org, "structure".to_string())
        } else {
            let p_label = self.snaps[b - 1].label();
            let (mut c, desc) = self.interval(b - 1);
            let org = format!("made between {} and {}: {}", p_label, s0_label, desc);
            if c.starts_with("removed-by:")
                || matches!(c.as_str(), "hash" | "expr" | "front" | "folded" | "folded:compare")
            {
                if c == "front" {
                    c = "structure".to_string();
                }
            }
            (org, c)
        };
        r.insert("origin".into(), json!(origin));

        let (mut why, mut vcls) = self.kept_reason(tup, kind);
        if b > 0 {
            let p_name = &self.snaps[b - 1].name;
            if !p_name.starts_with("Inline") && !p_name.starts_with("MscRVO") {
                let c0 = self.interval(b - 1).0;
                if c0.starts_with("riscify")
                    || c0.starts_with("regalloc")
                    || c0.starts_with("lower")
                    || c0.starts_with("loop")
                    || c0.starts_with("peephole")
                    || c0.starts_with("merged")
                {
                    if vcls.is_none() {
                        vcls = Some(format!("made-by:{}", c0));
                    }
                }
            }
        }
        if (s0_name == "Inline" && b > 0) || (b > 0 && self.snaps[b - 1].name == "Inline") {
            if vcls.is_none() {
                vcls = Some("structure:inline".to_string());
            }
        }
        let chosen = vcls.unwrap_or_else(|| cls.clone());
        let mut verdict = if chosen != "structure" || b == 0 {
            chosen
        } else {
            "structure".to_string()
        };
        if i0.op == "OPENTERLOAD" || born_as.contains("OPENTERLOAD") {
            verdict = "regalloc:enterload".to_string();
            let vname = i0
                .dsts
                .first()
                .map(|s| s.split(':').next().unwrap_or(s.as_str()))
                .unwrap_or("?");
            why = Some(format!(
                "Globregs made `{}` a register candidate and loads it on entry to its live range (OPENTERLOAD); the original keeps it in memory there or loads it elsewhere: `c2trace.py regs --why`",
                vname
            ));
        }
        if kind == "x87" {
            let tail = verdict.rsplit(':').next().unwrap_or(&verdict);
            let mapped = if tail == "riscify-undo" { "Schedule" } else { tail };
            verdict = format!("x87:{}", mapped);
            why = Some(format!(
                "{}; x87 stack shape (fld / fxch / fstp order): tools/c2x87.py, docs/c2/x87.md",
                why.as_deref().unwrap_or("")
            ));
        }
        if matches!(
            verdict.as_str(),
            "removed-by:GlobalOptimize/sweep1" | "removed-by:GlobalOptimize/CSE" | "hash"
        ) {
            verdict = "made-by:GlobalOptimize".to_string();
        }
        r.insert("verdict".into(), json!(verdict));
        if let Some(w) = why {
            r.insert("why".into(), json!(w));
        }
        Value::Object(r)
    }

    // -- missing

    fn anchors(&self, run: &Run, snap: &Snap, n: usize) -> (Option<usize>, Option<usize>) {
        let walk = |mut k: isize, step: isize| -> Option<usize> {
            let mut got = None;
            let mut seen = 0usize;
            while k >= 0 && (k as usize) < self.main_end {
                if let Some(t) = self.tup_of(k as usize) {
                    if let Some(&idx) = snap.by_tup.get(t) {
                        got = Some(snap.ins[idx].pos);
                        seen += 1;
                        if seen >= n {
                            break;
                        }
                    }
                }
                k += step;
            }
            got
        };
        (walk(run.prev, -1), walk(run.next as isize, 1))
    }

    fn tline(&self, mut k: isize, step: isize) -> Option<i64> {
        let final_snap = &self.snaps[self.final_idx];
        while k >= 0 && (k as usize) < self.main_end {
            if let Some(t) = self.tup_of(k as usize) {
                if let Some(&idx) = final_snap.by_tup.get(t) {
                    return Some(final_snap.ins[idx].line);
                }
            }
            k += step;
        }
        None
    }

    fn lost_mem(a: &SnapIns, b: &SnapIns) -> bool {
        let ma = a.srcs.iter().filter(|x| x.starts_with('[')).count();
        let mb = b.srcs.iter().filter(|x| x.starts_with('[')).count();
        mb < ma && a.op == b.op
    }

    fn removed_between(&self, run: &Run) -> Vec<Cand> {
        let mut out = Vec::new();
        let final_idx = self.final_idx;
        let l0 = self.tline(run.prev, -1);
        let l1 = self.tline(run.next as isize, 1);
        let ls: Vec<i64> = [l0, l1].into_iter().flatten().collect();
        let lwin = if ls.is_empty() {
            None
        } else {
            Some((*ls.iter().min().unwrap() - 1, *ls.iter().max().unwrap() + 1))
        };
        let width = run.idx.len();
        for s in &self.snaps[..final_idx] {
            let (alo, ahi) = self.anchors(run, s, 2);
            let mut lo = alo.map(|v| v as isize).unwrap_or(-1);
            let mut hi = ahi.map(|v| v as isize).unwrap_or(s.ins.len() as isize);
            if hi < lo {
                let (a, b) = (lo.min(hi), lo.max(hi));
                lo = a - 2;
                hi = b + 2;
            }
            let tight = hi - lo <= (3 * width + 8) as isize;
            for i in &s.ins {
                let pos_i = i.pos as isize;
                let inwin = pos_i > lo
                    && pos_i < hi
                    && (tight || lwin.map_or(true, |(w0, w1)| i.line >= w0 && i.line <= w1));
                let inline = lwin.map_or(false, |(w0, w1)| {
                    i.line >= w0
                        && i.line <= w1
                        && (l0.is_none() || l1.is_none() || l1.unwrap() - l0.unwrap() <= 3)
                });
                if !(inwin || inline) {
                    continue;
                }
                let last = self.hist.last(&i.tup, s.idx);
                let ref_line = l0.or(l1).unwrap_or(0);
                let d = (if inwin { 0 } else { 1 }, (i.line - ref_line).abs());
                if last == Some(s.idx) && s.idx < final_idx {
                    out.push(Cand {
                        k: s.idx,
                        ins: i.clone(),
                        how: "removed",
                        new_text: None,
                        d,
                    });
                } else if s.idx + 1 < self.snaps.len() {
                    if let Some(&nidx) = self.snaps[s.idx + 1].by_tup.get(&i.tup) {
                        let n = &self.snaps[s.idx + 1].ins[nidx];
                        if Self::lost_mem(i, n) {
                            out.push(Cand {
                                k: s.idx,
                                ins: i.clone(),
                                how: "changed",
                                new_text: Some(norm_ins(n)),
                                d,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    fn off_of_tup(&self, t: &str) -> Option<i64> {
        for (&off, x) in &self.tup_at {
            if x == t {
                return Some(off);
            }
        }
        None
    }

    fn slot_var(&self, run: &Run, j: usize) -> Option<String> {
        static STACK_OP_RE: OnceLock<Regex> = OnceLock::new();
        static VAR_DOLLAR_RE: OnceLock<Regex> = OnceLock::new();
        let stack_op_re = STACK_OP_RE.get_or_init(|| Regex::new(r"\[(?:esp|ebp)[^\]]*\]").unwrap());
        let var_dollar_re = VAR_DOLLAR_RE.get_or_init(|| Regex::new(r"([\w?@]+)\$").unwrap());

        let (_, ops) = self.mn_ops_b(j);
        let m = stack_op_re.find(&ops)?;
        let dec = self.ours.decoded.as_ref()?;
        let want = m.as_str().replace(' ', "");
        let lo = (run.prev - 8).max(0) as usize;
        let hi = (run.next + 9).min(self.main_end);
        for k in lo..hi {
            let n = self.dec_a(k);
            if dec[n].ops.replace(' ', "").contains(&want) {
                if let Some(c) = var_dollar_re.captures(&self.ours.raw[n].1) {
                    return Some(c.get(1).unwrap().as_str().to_string());
                }
            }
        }
        None
    }

    fn ipa_cause(&self, k: usize, i: &SnapIns) -> Option<String> {
        static T_NUM_RE: OnceLock<Regex> = OnceLock::new();
        static PAS_RE: OnceLock<Regex> = OnceLock::new();
        static CALLEE_RE: OnceLock<Regex> = OnceLock::new();
        let t_num_re = T_NUM_RE.get_or_init(|| Regex::new(r"^t\d").unwrap());
        let pas_re = PAS_RE.get_or_init(|| Regex::new(r"^pas\d+:").unwrap());
        let callee_re = CALLEE_RE.get_or_init(|| Regex::new(r"^[?@_]?([^@:]+)").unwrap());

        if self.interval(k).0 != "removed-by:GlobalOptimize/DeadStores" || i.dsts.is_empty() {
            return None;
        }
        if i.dsts[0].starts_with('[') || t_num_re.is_match(&i.dsts[0]) {
            return None;
        }
        let s = &self.snaps[k];
        let mut amp = false;
        for x in &s.ins {
            if x.pos <= i.pos {
                continue;
            }
            if x.op == "OPARG" && x.notes.contains("s0=&") {
                amp = true;
            }
            if x.op == "OPCALL" {
                let pas_d: HashSet<&str> = x
                    .dsts
                    .iter()
                    .filter(|d| pas_re.is_match(d))
                    .map(|s| s.as_str())
                    .collect();
                let pas_s: HashSet<&str> = x
                    .srcs
                    .iter()
                    .filter(|d| pas_re.is_match(d))
                    .map(|s| s.as_str())
                    .collect();
                if amp && pas_d.difference(&pas_s).next().is_some() {
                    let cname = x
                        .srcs
                        .first()
                        .and_then(|s| callee_re.captures(s))
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str())
                        .unwrap_or("the callee");
                    return Some(format!("`{}`", cname));
                }
                return None;
            }
        }
        None
    }

    fn removed_near(
        &self,
        run: &Run,
        j: usize,
        kind: &str,
        used: &HashSet<(usize, String, &'static str)>,
    ) -> Option<(Score, usize, SnapIns, &'static str, Option<String>)> {
        let span = 8i64;
        let l0 = self.tline(run.prev, -1);
        let l1 = self.tline(run.next as isize, 1);
        let ls: Vec<i64> = [l0, l1].into_iter().flatten().collect();
        if ls.is_empty() {
            return None;
        }
        let var = self.slot_var(run, j);
        let mut best: Option<(Score, usize, SnapIns, &'static str, Option<String>)> = None;
        for s in &self.snaps[..self.final_idx] {
            for i in &s.ins {
                if is_assert_op(&i.op)
                    || is_nocode_op(&i.op)
                    || self.hist.last(&i.tup, s.idx) != Some(s.idx)
                {
                    continue;
                }
                if used.contains(&(s.idx, i.tup.clone(), "removed")) {
                    continue;
                }
                let ik = il_kind(i);
                let dl = ls.iter().map(|&x| (i.line - x).abs()).min().unwrap();
                let ok_compat = compat(kind, ik)
                    || ((kind == "store" || kind == "load") && ik == "copy");
                if !ok_compat || dl > span {
                    continue;
                }
                let names = var.as_ref().map_or(false, |v| i.text.contains(v));
                let sc = make_score_near(ik == kind || names, names, dl);
                if best.as_ref().map_or(true, |b| sc > b.0) {
                    best = Some((sc, s.idx, i.clone(), "removed", None));
                }
            }
        }
        best
    }

    fn refine_removed(
        &mut self,
        cls: &str,
        i_in: &SnapIns,
        k: usize,
        kind: &str,
        how: &str,
    ) -> String {
        static REG_EQ_RE: OnceLock<Regex> = OnceLock::new();
        let reg_eq_re = REG_EQ_RE.get_or_init(|| Regex::new(r"\b(e[a-ds][xip])=").unwrap());

        let regs: Vec<&str> = reg_eq_re
            .captures_iter(&i_in.text)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        if il_kind(i_in) == "copy"
            && how == "removed"
            && i_in.dsts.len() == 1
            && i_in.srcs.len() == 1
            && regs.len() == 2
            && regs[0] == regs[1]
        {
            self.why_tmp = Some(format!(
                "a copy between two values that register allocation gave the same register ({}): removed as a no-op; the original gives them two registers (`c2trace.py regs --why`, regmap)",
                regs[0]
            ));
            return "regalloc:coalesced".to_string();
        }
        if kind == "x87" || il_kind(i_in) == "x87" {
            self.why_tmp = Some(
                "x87 stack shape (fld / fxch / fstp order): tools/c2x87.py, docs/c2/x87.md"
                    .to_string(),
            );
            let tail = cls.rsplit(':').next().unwrap_or(cls);
            return format!(
                "x87:{}",
                if tail == "riscify-undo" { "Schedule" } else { tail }
            );
        }
        if cls.starts_with("merged:FgDoLateFlowOpts") && how == "removed" && !self.twins.is_empty() {
            if let Some(tw) = self.twins.get(&i_in.tup) {
                let off_part = match self.off_of_tup(&tw.0) {
                    Some(o) => format!(" (@{:x} in our code)", o),
                    None => String::new(),
                };
                self.why_tmp = Some(format!(
                    "merged into its twin tuple {} by the {}{}",
                    tw.0, tw.1, off_part
                ));
                return "merged:FgDoLateFlowOpts".to_string();
            }
            self.why_tmp = Some(
                "removed by FgDoLateFlowOpts without a merge match (dead code after a branch, a branch chain or a jump to the next instruction)".to_string(),
            );
            return "removed-by:FgDoLateFlowOpts".to_string();
        }

        let mut i_owned = i_in.clone();
        let mut ik = il_kind(&i_owned);
        if ik == "jcc" && i_owned.srcs.len() >= 2 {
            let f = leaf_name(&i_owned.srcs[1]);
            if let Some(c) = self.snaps[k].ins[..i_owned.pos]
                .iter()
                .rev()
                .find(|x| !x.dsts.is_empty() && leaf_name(&x.dsts[0]) == f)
            {
                if il_kind(c) == "cmp" {
                    i_owned = c.clone();
                    ik = "cmp";
                }
            }
        }
        if (ik == "cmp" || ik == "jcc")
            && (cls.starts_with("removed-by:GlobalOptimize/sweep") || cls.starts_with("folded"))
        {
            if ik == "cmp" && !i_owned.srcs.is_empty() {
                let v = leaf_name(&i_owned.srcs[0]);
                let mut found_s2: Option<usize> = None;
                let mut asr_indices: Vec<usize> = Vec::new();
                for si in (0..=k).rev() {
                    let matches: Vec<usize> = self.snaps[si]
                        .ins
                        .iter()
                        .enumerate()
                        .filter(|(_, x)| {
                            is_assert_op(&x.op)
                                && !x.srcs.is_empty()
                                && leaf_name(&x.srcs[0]) == v
                        })
                        .map(|(idx, _)| idx)
                        .collect();
                    if !matches.is_empty() {
                        found_s2 = Some(si);
                        asr_indices = matches;
                        break;
                    }
                }
                if let Some(si) = found_s2 {
                    let s2 = &self.snaps[si];
                    let pos = s2.by_tup.get(&i_owned.tup).map(|&idx| s2.ins[idx].pos);
                    let before: Vec<&SnapIns> = asr_indices
                        .iter()
                        .map(|&idx| &s2.ins[idx])
                        .filter(|x| pos.map_or(true, |p| x.pos < p))
                        .collect();
                    if let Some(&x) = before.last() {
                        let mem_rx = Regex::new(&format!(r"\[{}:", regex::escape(&v))).unwrap();
                        let deref: Vec<&SnapIns> = s2
                            .ins
                            .iter()
                            .filter(|y| {
                                y.pos < x.pos
                                    && y.line == x.line
                                    && y.dsts
                                        .iter()
                                        .chain(y.srcs.iter())
                                        .any(|o| o.starts_with('[') && mem_rx.is_match(o))
                            })
                            .collect();
                        let c = if x.srcs.len() > 1 {
                            leaf_name(&x.srcs[1])
                        } else {
                            "?".to_string()
                        };
                        if let Some(dlast) = deref.last() {
                            self.why_tmp = Some(format!(
                                "decided by the assertion `{} != 0` that GdfInsertAssertions put after the dereference of {} at line {} (c2 takes a dereferenced pointer to be non-null)",
                                v,
                                v,
                                self.src_line(dlast.line)
                            ));
                            return "folded:nonnull".to_string();
                        }
                        let op_sym = match x.op.as_str() {
                            "OPNE" => "!=",
                            "OPEQ" => "==",
                            other => other,
                        };
                        self.why_tmp = Some(format!(
                            "decided by the assertion `{} {} {}` (GdfInsertAssertions, line {})",
                            v,
                            op_sym,
                            c,
                            self.src_line(x.line)
                        ));
                    }
                }
                let s = &self.snaps[k];
                let prior = s.ins[..i_owned.pos].iter().any(|x| {
                    (x.op == "OPCMP" || x.op == "cmp")
                        && !x.srcs.is_empty()
                        && leaf_name(&x.srcs[0]) == v
                });
                if prior {
                    return "folded:range-check".to_string();
                }
            }
            return "folded:compare".to_string();
        }
        if how == "changed" && cls.starts_with("removed-by:GlobalOptimize") {
            return if cls.contains("CSE") || cls.contains("sweep") {
                "removed-by:GlobalOptimize/CSE".to_string()
            } else {
                cls.to_string()
            };
        }
        cls.to_string()
    }

    fn explain_missing(&mut self, run: &Run) -> (Vec<Value>, Vec<Cand>) {
        static E_CALLEE_SAVE_RE: OnceLock<Regex> = OnceLock::new();
        static STACK_RE: OnceLock<Regex> = OnceLock::new();
        static FOLDED_EXPR_RE: OnceLock<Regex> = OnceLock::new();
        let callee_save_re = E_CALLEE_SAVE_RE.get_or_init(|| Regex::new(r"^e(?:bx|si|di|bp)$").unwrap());
        let stack_re = STACK_RE.get_or_init(|| Regex::new(r"\[(?:esp|ebp)\b").unwrap());
        let folded_expr_re = FOLDED_EXPR_RE.get_or_init(|| Regex::new(r"<- t\d+:\w+$").unwrap());

        let cands = self.removed_between(run);
        let mut res = Vec::new();
        let mut used: HashSet<(usize, String, &'static str)> = HashSet::new();
        let mut last_copy = self.last_copy.take();
        if let Some(ref lc) = last_copy {
            if run.idx[0] > lc.5 + 3 {
                last_copy = None;
            }
        }
        for &j in &run.idx {
            let (mn, ops) = self.mn_ops_b(j);
            let kind = kind_of(&mn, &ops);
            let mut r = serde_json::Map::new();
            r.insert("ins".into(), json!(self.cs_b(j)));
            r.insert("va".into(), json!(self.va_of.get(&j).copied()));
            r.insert("kind".into(), json!(kind));

            let mut best: Option<(Score, usize, SnapIns, &'static str, Option<String>)> = None;
            if kind == "store" {
                if let Some((sc, bk, bi, bhow, bnew, _)) = last_copy.take() {
                    used.remove(&(bk, bi.tup.clone(), bhow));
                    best = Some((sc, bk, bi, bhow, bnew));
                }
            }
            let check_frame = (kind == "push" || kind == "pop")
                && callee_save_re.is_match(ops.trim())
                && (j < 8 || j > self.kb.len().saturating_sub(10));
            if !check_frame {
                for c in &cands {
                    if is_assert_op(&c.ins.op) || is_nocode_op(&c.ins.op) {
                        continue;
                    }
                    let ik = if c.how == "changed" {
                        "load"
                    } else {
                        il_kind(&c.ins)
                    };
                    if used.contains(&(c.k, c.ins.tup.clone(), c.how)) {
                        continue;
                    }
                    let ipa_ok = kind == "store"
                        && c.how == "removed"
                        && (ik == "const" || ik == "copy")
                        && self.ipa_cause(c.k, &c.ins).is_some();
                    if !compat(kind, ik) && !ipa_ok {
                        continue;
                    }
                    let score = make_score_between(ik == kind, c.how == "removed", c.d);
                    if best.as_ref().map_or(true, |b| score > b.0) {
                        best = Some((score, c.k, c.ins.clone(), c.how, c.new_text.clone()));
                    }
                }
            }
            if (best.is_none() && kind != "push" && kind != "pop")
                || best.as_ref().map_or(false, |b| !b.0 .0)
            {
                if let Some(g) = self.removed_near(run, j, kind, &used) {
                    if best.as_ref().map_or(true, |b| g.0 > b.0) {
                        best = Some(g);
                    }
                }
            }
            if let Some(b_tuple) = best {
                let (_, k, i, how, new_t) = b_tuple.clone();
                used.insert((k, i.tup.clone(), how));
                let ch = self.hist.changes(&self.snaps, &i.tup, k);
                if !ch.is_empty() {
                    let ch_start = ch.len().saturating_sub(3);
                    let hlist: Vec<String> = ch[ch_start..]
                        .iter()
                        .map(|(c, o, t)| {
                            format!("`{}` -> `{}` by {}", o, t, self.interval(c - 1).1)
                        })
                        .collect();
                    r.insert("history".into(), json!(hlist));
                }
                if il_kind(&i) == "copy" && kind == "load" {
                    last_copy = Some((b_tuple.0, b_tuple.1, b_tuple.2.clone(), b_tuple.3, b_tuple.4, j));
                }
                let (cls0, desc) = self.interval(k);
                r.insert("tuple".into(), json!(i.tup));
                r.insert("il".into(), json!(norm_ins(&i)));
                r.insert("line".into(), json!(self.src_line(i.line)));
                r.insert("how".into(), json!(how));
                r.insert("removed_after".into(), json!(self.snaps[k].label()));
                r.insert("by".into(), json!(desc));
                if how == "changed" {
                    r.insert("now".into(), json!(new_t));
                }
                self.why_tmp = None;
                let mut cls = self.refine_removed(&cls0, &i, k, kind, how);
                if kind == "store"
                    && how == "removed"
                    && cls == "removed-by:GlobalOptimize/DeadStores"
                {
                    if let Some(ic) = self.ipa_cause(k, &i) {
                        self.why_tmp = Some(format!(
                            "removed because the callee's body is visible in this unit (interprocedural mod/ref): {} has a summary (c2 compiled it first) that says it does not read the object the pointer argument points to, so the call does not use this store; the original probably had the callee in another unit (declaration only), or its body reads the object (docs/c2/ipa.md)",
                            ic
                        ));
                        cls = "removed-by:DeadStores:callee-summary".to_string();
                    }
                }
                if let Some(ref w) = self.why_tmp {
                    r.insert("why".into(), json!(w));
                }
                for (c, o, t) in ch {
                    let pn = if c > 0 { self.snaps[c - 1].name.as_str() } else { "" };
                    if matches!(
                        pn,
                        "OptFuncExpr" | "GlobalOptimize" | "GoptCanonicalize" | "Inline"
                    ) && folded_expr_re.is_match(&o)
                        && il_kind(&i) == "copy"
                    {
                        let o_part = o.split_once("| ").map(|(_, rhs)| rhs).unwrap_or(&o);
                        let t_part = t.split_once("| ").map(|(_, rhs)| rhs).unwrap_or(&t);
                        let cls_tail = cls.split_once(':').map(|(_, rhs)| rhs).unwrap_or(&cls);
                        r.insert(
                            "why".into(),
                            json!(format!(
                                "its value was an expression that {} folded into a plain copy (`{}` -> `{}`), which {} then removed",
                                pn, o_part, t_part, cls_tail
                            )),
                        );
                        cls = "folded:expr".to_string();
                    }
                }
                r.insert("verdict".into(), json!(cls));
            } else if (kind == "load" || kind == "store") && stack_re.is_match(&ops) {
                r.insert("verdict".into(), json!("regalloc:spill"));
                r.insert(
                    "why".into(),
                    json!(format!(
                        "the original {} a stack slot here and nothing of ours was removed: it spills or reloads a value ours keeps in a register (or reads a local ours holds in one): `c2trace.py regs --why`, `rasim need`",
                        if kind == "load" { "loads" } else { "stores" }
                    )),
                );
            } else if (kind == "push" || kind == "pop") && callee_save_re.is_match(ops.trim()) {
                r.insert("verdict".into(), json!("regalloc:callee-saved"));
                r.insert(
                    "why".into(),
                    json!(format!(
                        "the original saves one more callee-saved register: it uses {} where ours does not",
                        ops
                    )),
                );
            } else {
                r.insert("verdict".into(), json!("structure"));
                r.insert(
                    "why".into(),
                    json!(
                        "no tuple of our IL at this place was removed or lost a memory operand in any pass: the front end produced different tuples"
                    ),
                );
            }
            res.push(Value::Object(r));
        }
        self.last_copy = last_copy;
        (res, cands)
    }
}

// ---------------------------------------------------------------- moved + report + show

fn moved_pairs(an: &Analysis, runs: &[Run]) -> HashMap<(&'static str, usize), usize> {
    static STK_RE: OnceLock<Regex> = OnceLock::new();
    let stk_re = STK_RE.get_or_init(|| Regex::new(r"\[(?:esp|ebp)[+\]-]").unwrap());

    let ex: Vec<usize> = runs
        .iter()
        .filter(|r| r.kind == "extra")
        .flat_map(|r| r.idx.iter().copied())
        .collect();
    let mi: Vec<usize> = runs
        .iter()
        .filter(|r| r.kind == "missing")
        .flat_map(|r| r.idx.iter().copied())
        .collect();

    let opos = |i: usize| -> f64 {
        let mut best: Option<usize> = None;
        for &(a, b) in &an.pairs {
            if a <= i {
                best = Some(b);
            } else {
                break;
            }
        }
        best.unwrap_or(0) as f64 + 0.5
    };
    let has_stack = |k: &[String]| k.iter().skip(1).any(|o| stk_re.is_match(o));
    let non_reg_mem = |k: &[String]| -> Vec<String> {
        k.iter()
            .skip(1)
            .filter(|o| !is_full_reg(o, an.x64) && !o.contains('['))
            .cloned()
            .collect()
    };

    let mut cands: Vec<(f64, usize, usize)> = Vec::new();
    for &i in &ex {
        let mi_k = mask_key(&an.ka[i], an.x64);
        for &j in &mi {
            let dist = (opos(i) - j as f64).abs();
            if dist > 48.0 {
                continue;
            }
            let mj_k = mask_key(&an.kb[j], an.x64);
            if mi_k == mj_k {
                cands.push((dist, i, j));
            } else if has_stack(&an.ka[i])
                && has_stack(&an.kb[j])
                && nodisp_key(&mi_k) == nodisp_key(&mj_k)
            {
                cands.push((1000.0 + dist, i, j));
            } else if an.ka[i].first() == an.kb[j].first()
                && an.ka[i].len() == an.kb[j].len()
                && dist <= 12.0
                && matches!(
                    an.ka[i].first().map(|s| s.as_str()).unwrap_or(""),
                    "cmp" | "test" | "push" | "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec"
                )
                && non_reg_mem(&an.ka[i]) == non_reg_mem(&an.kb[j])
            {
                cands.push((2000.0 + dist, i, j));
            }
        }
    }
    cands.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut out = HashMap::new();
    let mut ui = HashSet::new();
    let mut uj = HashSet::new();
    for (_, i, j) in cands {
        if ui.contains(&i) || uj.contains(&j) {
            continue;
        }
        ui.insert(i);
        uj.insert(j);
        out.insert(("extra", i), j);
        out.insert(("missing", j), i);
    }
    out
}

fn build_report(an: &mut Analysis, show_il: bool) -> (Value, Vec<(String, usize)>) {
    let (na, nb) = an.counts();
    let raw_runs = an.runs();
    let mv = moved_pairs(an, &raw_runs);
    struct MovedEntry {
        kind: &'static str,
        idx: Vec<usize>,
    }
    let mut keep = Vec::new();
    let mut moved = Vec::new();
    for r in raw_runs {
        let rest: Vec<usize> = r
            .idx
            .iter()
            .copied()
            .filter(|&k| !mv.contains_key(&(r.kind, k)))
            .collect();
        let gone: Vec<usize> = r
            .idx
            .iter()
            .copied()
            .filter(|&k| mv.contains_key(&(r.kind, k)))
            .collect();
        if !gone.is_empty() {
            moved.push(MovedEntry {
                kind: r.kind,
                idx: gone,
            });
        }
        if !rest.is_empty() {
            keep.push(Run {
                kind: r.kind,
                idx: rest,
                prev: r.prev,
                next: r.next,
            });
        }
    }

    let mut run_objs: Vec<Value> = Vec::new();
    let mut run_classes: IndexMap<String, usize> = IndexMap::new();
    let mut unexplained = 0usize;

    for r in keep {
        let mut ent = serde_json::Map::new();
        ent.insert("kind".into(), json!(r.kind));
        let items: Vec<Value>;
        if r.kind == "extra" {
            items = r.idx.iter().map(|&k| an.explain_extra(k)).collect();
            let off0 = an.off_of.get(&r.idx[0]).copied();
            ent.insert("items".into(), json!(items));
            ent.insert("off".into(), json!(off0));
        } else {
            let (it, cands) = an.explain_missing(&r);
            items = it;
            ent.insert("items".into(), json!(items));
            ent.insert("va".into(), json!(an.va_of.get(&r.idx[0]).copied()));
            let ln = if r.prev >= 0 {
                an.line_of(r.prev as usize)
            } else {
                None
            };
            let ln2 = if r.next < an.main_end {
                an.line_of(r.next)
            } else {
                None
            };
            let bw_prev = if r.prev >= 0 {
                an.cs_a(r.prev as usize)
            } else {
                "start".to_string()
            };
            let bw_next = if r.next < an.main_end {
                an.cs_a(r.next)
            } else {
                "end".to_string()
            };
            ent.insert("between".into(), json!([bw_prev, bw_next]));
            let (l_num, l_src) = ln.or(ln2).map(|(a, b)| (Some(a), b)).unwrap_or((None, String::new()));
            ent.insert("line".into(), json!(l_num));
            ent.insert("src".into(), json!(l_src));
            if show_il {
                let c_list: Vec<String> = cands
                    .iter()
                    .map(|c| {
                        format!(
                            "{} {} {} {}",
                            an.snaps[c.k].label(),
                            c.how,
                            c.ins.tup,
                            norm_ins(&c.ins)
                        )
                    })
                    .collect();
                ent.insert("cands".into(), json!(c_list));
            }
        }

        let mut vs: IndexMap<String, usize> = IndexMap::new();
        for x in &items {
            let v = x["verdict"].as_str().unwrap_or("unknown").to_string();
            *vs.entry(v).or_insert(0) += 1;
        }
        let inf: Vec<(usize, String)> = vs
            .iter()
            .filter(|(v, _)| v.as_str() != "structure" && v.as_str() != "unknown")
            .map(|(v, &n)| (n, v.clone()))
            .collect();
        let verdict = if !inf.is_empty() {
            inf.into_iter().max().unwrap().1
        } else {
            let mut best_v = String::new();
            let mut best_n = 0usize;
            for (v, &n) in &vs {
                if n > best_n {
                    best_n = n;
                    best_v = v.clone();
                }
            }
            best_v
        };
        ent.insert("verdict".into(), json!(verdict));
        let mut cls_map = serde_json::Map::new();
        for (k, v) in &vs {
            cls_map.insert(k.clone(), json!(v));
        }
        ent.insert("classes".into(), Value::Object(cls_map));
        if r.kind == "extra" {
            let ln = items
                .iter()
                .find_map(|x| x.get("line").and_then(|v| v.as_i64()).filter(|&n| n != 0));
            let src = items
                .iter()
                .find_map(|x| {
                    x.get("src")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            ent.insert("line".into(), json!(ln));
            ent.insert("src".into(), json!(src));
        }
        if let Some(lv) = lever(&verdict) {
            ent.insert("lever".into(), json!(lv));
        }
        *run_classes.entry(verdict.clone()).or_insert(0) += 1;
        if verdict == "structure" || verdict == "unknown" {
            unexplained += items.len();
        }
        run_objs.push(Value::Object(ent));
    }

    let mut rc_map = serde_json::Map::new();
    let mut class_order = Vec::with_capacity(run_classes.len());
    for (k, &v) in &run_classes {
        rc_map.insert(k.clone(), json!(v));
        class_order.push((k.clone(), v));
    }
    let moved_json: Vec<Value> = moved
        .iter()
        .filter(|m| m.kind == "extra")
        .map(|m| {
            let ins: Vec<String> = m.idx.iter().map(|&k| an.cs_a(k)).collect();
            let where_: Vec<Value> = m
                .idx
                .iter()
                .map(|&k| json!(an.off_of.get(&k).copied()))
                .collect();
            json!({"kind": m.kind, "ins": ins, "where": where_})
        })
        .collect();

    let val = json!({
        "function": an.snaps[an.final_idx].fn_name,
        "build": an.build_name,
        "ours": na,
        "orig": nb,
        "runs": run_objs,
        "classes": Value::Object(rc_map),
        "moved": moved_json,
        "unexplained": unexplained,
    });
    (val, class_order)
}

fn fp_hints(an: &Analysis, cl: &[String]) -> Vec<String> {
    static FP_MEM_RE: OnceLock<Regex> = OnceLock::new();
    let fp_mem_re =
        FP_MEM_RE.get_or_init(|| Regex::new(r"^(fstp|fld) ((?:dword|qword) ptr \[.*\])$").unwrap());
    if cl.iter().any(|c| {
        let low = c.to_ascii_lowercase();
        low.starts_with("/fp:fast") || low.starts_with("-fp:fast")
    }) || an.build_name.starts_with("13.10")
    {
        return Vec::new();
    }
    let trips = |ins: &[String]| -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (i, s) in ins.iter().enumerate() {
            if let Some(m) = fp_mem_re.captures(s) {
                if m.get(1).unwrap().as_str() == "fstp" {
                    let hi = (i + 4).min(ins.len());
                    for t in &ins[(i + 1)..hi] {
                        if let Some(n) = fp_mem_re.captures(t) {
                            if n.get(1).unwrap().as_str() == "fld"
                                && n.get(2).unwrap().as_str() == m.get(2).unwrap().as_str()
                            {
                                out.push((s.clone(), t.clone()));
                                break;
                            }
                        }
                    }
                }
            }
        }
        out
    };
    let a_ins: Vec<String> = (0..an.main_end).map(|k| an.cs_a(k)).collect();
    let b_ins: Vec<String> = (0..an.kb.len()).map(|k| an.cs_b(k)).collect();
    let ours = trips(&a_ins);
    if ours.len() <= trips(&b_ins).len() {
        return Vec::new();
    }
    vec![format!(
        "ours `{}` ... `{}` rounds the value through its home; the original has {} such round trip{} and keeps the value on the x87 stack (a copy stored with `fst`, or none). /fp:precise rounds every float assignment that way and /fp:fast does not: try /fp:fast (Spore 00d38780; docs/c2/x87.md section 2); tools/x87round.py pairs every rounding point with the original's by dataflow and names why cl made ours",
        ours[0].0,
        ours[0].1,
        if ours.len() > 1 { "fewer" } else { "no" },
        if ours.len() > 1 { "s" } else { "" }
    )]
}

fn show_report(rep: &Value, class_order: &[(String, usize)]) {
    let fn_name = rep["function"].as_str().unwrap_or("");
    let build = rep["build"].as_str().unwrap_or("");
    let ours = rep["ours"].as_i64().unwrap_or(0);
    let orig = rep["orig"].as_i64().unwrap_or(0);
    let runs = rep["runs"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);

    let ex_items: usize = runs
        .iter()
        .filter(|r| r["kind"].as_str() == Some("extra"))
        .map(|r| r["items"].as_array().map_or(0, |v| v.len()))
        .sum();
    let ex_runs = runs
        .iter()
        .filter(|r| r["kind"].as_str() == Some("extra"))
        .count();
    let mi_items: usize = runs
        .iter()
        .filter(|r| r["kind"].as_str() == Some("missing"))
        .map(|r| r["items"].as_array().map_or(0, |v| v.len()))
        .sum();
    let mi_runs = runs
        .iter()
        .filter(|r| r["kind"].as_str() == Some("missing"))
        .count();

    println!(
        "## {} ({}): ours {}, orig {} instructions ({:+}); {} extra in {} runs, {} missing in {} runs",
        fn_name,
        build,
        ours,
        orig,
        ours - orig,
        ex_items,
        ex_runs,
        mi_items,
        mi_runs
    );

    for (n, r) in runs.iter().enumerate() {
        let n = n + 1;
        let rkind = r["kind"].as_str().unwrap_or("");
        let where_str = if rkind == "extra" && !r["off"].is_null() {
            format!("ours @{:x}", r["off"].as_i64().unwrap_or(0))
        } else if !r["va"].is_null() {
            format!("orig {:08x}", r["va"].as_i64().unwrap_or(0))
        } else {
            String::new()
        };
        let ln_str = match r["line"].as_i64() {
            Some(l) => l.to_string(),
            None => "None".to_string(),
        };
        let src_part = match r["src"].as_str() {
            Some(s) if !s.is_empty() => format!("  `{}`", &s[..s.len().min(70)]),
            _ => String::new(),
        };
        println!(
            "\n{} {}  {}  line {}{}  -> {}",
            if rkind == "extra" { "EXTRA" } else { "MISSING" },
            n,
            where_str,
            ln_str,
            src_part,
            r["verdict"].as_str().unwrap_or("")
        );
        if rkind == "missing" {
            let bw = r["between"].as_array().unwrap();
            println!(
                "   between ours `{}` and `{}`",
                bw[0].as_str().unwrap_or(""),
                bw[1].as_str().unwrap_or("")
            );
        }
        let items = r["items"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
        for it in items {
            let ins_s = it["ins"].as_str().unwrap_or("");
            let sign = if rkind == "extra" { "+" } else { "-" };
            println!(
                "   {:<7} {:<36} {}",
                sign,
                &ins_s[..ins_s.len().min(36)],
                it["verdict"].as_str().unwrap_or("")
            );
            let has_tup = it.get("tuple").and_then(|v| v.as_str()).is_some();
            if rkind == "extra" {
                if has_tup {
                    let ba = it["born_as"].as_str().unwrap_or("");
                    println!(
                        "           tuple {}, born at {} as `{}`",
                        it["tuple"].as_str().unwrap_or(""),
                        it["born"].as_str().unwrap_or(""),
                        &ba[..ba.len().min(90)]
                    );
                    println!("           {}", it["origin"].as_str().unwrap_or(""));
                    if let Some(hist) = it["history"].as_array() {
                        let start = hist.len().saturating_sub(3);
                        for h in &hist[start..] {
                            let hs = h.as_str().unwrap_or("");
                            println!("             then {}", &hs[..hs.len().min(110)]);
                        }
                    }
                }
            } else if has_tup {
                let il_s = it["il"].as_str().unwrap_or("");
                let il_line = match it["line"].as_i64() {
                    Some(l) => l.to_string(),
                    None => "None".to_string(),
                };
                let how_s = if it["how"].as_str() == Some("removed") {
                    "removed"
                } else {
                    "lost its memory operand"
                };
                println!(
                    "           our tuple {} `{}` (line {}) {} after {}",
                    it["tuple"].as_str().unwrap_or(""),
                    &il_s[..il_s.len().min(80)],
                    il_line,
                    how_s,
                    it["removed_after"].as_str().unwrap_or("")
                );
                println!("           by {}", it["by"].as_str().unwrap_or(""));
                if let Some(now) = it.get("now").and_then(|v| v.as_str()) {
                    println!("           now `{}`", &now[..now.len().min(100)]);
                }
                if let Some(hist) = it.get("history").and_then(|v| v.as_array()) {
                    for h in hist {
                        let hs = h.as_str().unwrap_or("");
                        println!("           history: {}", &hs[..hs.len().min(200)]);
                    }
                }
            }
            if let Some(why) = it.get("why").and_then(|v| v.as_str()) {
                if !why.is_empty() {
                    println!("           why: {}", why);
                }
            }
            if let Some(fe) = it.get("fe").and_then(|v| v.as_str()) {
                if it["verdict"].as_str().unwrap_or("").starts_with("structure") {
                    let found = feshape::lookup(fe, 5);
                    let fstr = if found.is_empty() {
                        "no measured mutation yet".to_string()
                    } else {
                        found
                            .iter()
                            .map(|(c, h, s)| format!("{} {}/{}", c, h, s))
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let shp_only = fe.rsplit_once(':').map(|(a, _)| a).unwrap_or(fe);
                    println!(
                        "           front end: `{}`; removed elsewhere by {} (effectmine mine --want '{}')",
                        shp_only, fstr, fe
                    );
                }
            }
        }
        if let Some(lv) = r.get("lever").and_then(|v| v.as_str()) {
            println!("   lever: {}", lv);
        }
        if let Some(cands) = r.get("cands").and_then(|v| v.as_array()) {
            for c in cands {
                let cs = c.as_str().unwrap_or("");
                println!("   cand {}", &cs[..cs.len().min(140)]);
            }
        }
    }

    if let Some(moved) = rep.get("moved").and_then(|v| v.as_array()) {
        if !moved.is_empty() {
            let mut parts = Vec::new();
            for m in moved {
                let ins = m["ins"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
                let wh = m["where"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
                for (t, w) in ins.iter().zip(wh.iter()) {
                    let wstr = w
                        .as_i64()
                        .map(|v| format!("{:x}", v))
                        .unwrap_or_else(|| "?".to_string());
                    parts.push(format!("{} @{}", t.as_str().unwrap_or(""), wstr));
                }
            }
            println!(
                "\nmoved (an extra and a missing instruction of the same shape: order, not count): {}",
                parts.join("; ")
            );
        }
    }

    if let Some(hints) = rep.get("hints").and_then(|v| v.as_array()) {
        for h in hints {
            if let Some(s) = h.as_str() {
                println!("\nflags: {}", s);
            }
        }
    }

    if let Some(lv) = rep.get("lift").filter(|v| v.is_object()) {
        if let Some(err) = lv.get("error").and_then(|v| v.as_str()) {
            println!("\nlift: not run ({})", err);
        } else if let Some(sr) = lv.get("self").and_then(|v| v.as_f64()) {
            if sr < 0.8 {
                println!(
                    "\nlift: the rules give back only {}% of our own code here (below 80%): the original's IL is not shown; `lift.py --show` lists what they miss",
                    (100.0 * sr) as i64
                );
            } else {
                let n_diff = lv.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
                let msg = if n_diff > 0 {
                    format!("{} difference(s)", n_diff)
                } else {
                    "no difference the rules can see".to_string()
                };
                println!(
                    "\nlift (the original's code lifted to our IL at Lower's entry; docs/c2/lift.md): {}",
                    msg
                );
                if let Some(txt) = lv.get("text").and_then(|v| v.as_str()) {
                    for l in txt.lines().skip(2) {
                        println!("  {}", l);
                    }
                }
            }
        }
    }

    let mut items: Vec<(&str, usize)> = class_order.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));
    let summary: Vec<String> = items.iter().map(|(k, v)| format!("{} {}", k, v)).collect();
    println!("\nverdict classes (runs): {}", summary.join(", "));
}

fn extract_twins_from_log(log_text: &str, hf: &HooksFile, func: &str) -> HashMap<String, (String, String)> {
    if hf.nm == 0 {
        return HashMap::new();
    }
    let mut sub = Vec::new();
    let mut keep_t = false;
    for ln in log_text.lines() {
        let ln = ln.trim_end_matches('\r');
        if (ln.starts_with("E ") || ln.starts_with("X ")) && ln.contains('|') {
            keep_t = ln
                .split_whitespace()
                .nth(3)
                .and_then(|s| s.parse::<usize>().ok())
                .map_or(false, |hid| hid < hf.nm);
            if keep_t {
                sub.push(ln);
            }
        } else if ln.starts_with("T ") && keep_t {
            sub.push(ln);
        } else if ln.starts_with("# thread ") {
            sub.push(ln);
        }
    }
    merge_twins_from_log(&sub.join("\n"), func)
}

/// Fallible in-process entry point running `parse_snaps` + `Analysis::new` + `build_report` + `fp_hints`
/// with built-in `LEVERS` (skipping `lift::lift_view` for speed).
#[allow(clippy::too_many_arguments)]
pub fn analyse_log_inproc(
    log_text: &str,
    hf: &HooksFile,
    asm_path: &Path,
    orig_path: &Path,
    func: &str,
    asm_func: Option<&str>,
    c2_build: Option<&str>,
    cl_flags: &[String],
) -> Result<Value, String> {
    let b = Build::try_select(c2_build)?;
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");

    let snaps = parse_snaps(log_text, hf, func);
    if snaps.is_empty() {
        return Err(format!("icount: function {:?} not seen at any pass", func));
    }

    let twins = extract_twins_from_log(log_text, hf, func);
    let orig_s = orig_path.to_string_lossy();
    let mut an = Analysis::new(
        func,
        snaps,
        asm_path,
        &orig_s,
        asm_func,
        twins,
        x64,
        b.name.clone(),
    )?;

    let (mut rep, _class_order) = build_report(&mut an, false);
    let hints = fp_hints(&an, cl_flags);
    if let Value::Object(ref mut m) = rep {
        m.insert("hints".into(), json!(hints));
    }
    Ok(rep)
}

fn usage() -> ! {
    eprintln!(
        "usage: c2scope icount --log LOG --hooks HOOKS.json --asm ASM --orig ORIG --func SUBSTR [--asm-func G] [--c2 BUILD] [--show-il] [--show-passes] [--json OUT] [--cl-flag FLAG ..]"
    );
    std::process::exit(2)
}

/// `--log LOG ...`: the report on a kept log (run_log); else the compile front end (front.rs).
pub fn run(args: Vec<String>) -> i32 {
    if args.iter().any(|a| a == "--log" || a.starts_with("--log=") || a == "-h" || a == "--help") {
        return run_log(args);
    }
    front::icount(args)
}

pub fn run_log(args: Vec<String>) -> i32 {
    let mut log_path: Option<String> = None;
    let mut hooks_path: Option<String> = None;
    let mut asm_path: Option<String> = None;
    let mut orig_path: Option<String> = None;
    let mut func_pat: Option<String> = None;
    let mut asm_func: Option<String> = None;
    let mut src_path: Option<String> = None;
    let mut c2_sel: Option<String> = None;
    let mut show_il = false;
    let mut show_passes = false;
    let mut json_out: Option<String> = None;
    let mut cl_flags: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => usage(),
            "--log" => { i += 1; if i >= args.len() { usage(); } log_path = Some(args[i].clone()); }
            "--hooks" => { i += 1; if i >= args.len() { usage(); } hooks_path = Some(args[i].clone()); }
            "--asm" => { i += 1; if i >= args.len() { usage(); } asm_path = Some(args[i].clone()); }
            "--orig" => { i += 1; if i >= args.len() { usage(); } orig_path = Some(args[i].clone()); }
            "--func" => { i += 1; if i >= args.len() { usage(); } func_pat = Some(args[i].clone()); }
            "--asm-func" => { i += 1; if i >= args.len() { usage(); } asm_func = Some(args[i].clone()); }
            "--src" => { i += 1; if i >= args.len() { usage(); } src_path = Some(args[i].clone()); }
            "--c2" => { i += 1; if i >= args.len() { usage(); } c2_sel = Some(args[i].clone()); }
            "--show-il" => show_il = true,
            "--show-passes" => show_passes = true,
            "--json" => { i += 1; if i >= args.len() { usage(); } json_out = Some(args[i].clone()); }
            "--cl-flag" => { i += 1; if i >= args.len() { usage(); } cl_flags.push(args[i].clone()); }
            _ => {
                eprintln!("c2scope icount: unknown argument {}", args[i]);
                usage();
            }
        }
        i += 1;
    }

    let (Some(lp), Some(hp), Some(ap), Some(op), Some(func)) =
        (log_path, hooks_path, asm_path, orig_path, func_pat)
    else {
        usage();
    };

    let b = Build::select(c2_sel.as_deref());
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");

    let h_bytes = std::fs::read(&hp).unwrap_or_else(|e| die(&format!("{}: {}", hp, e)));
    let hf: HooksFile =
        serde_json::from_slice(&h_bytes).unwrap_or_else(|e| die(&format!("{}: {}", hp, e)));

    let l_bytes = std::fs::read(&lp).unwrap_or_else(|e| die(&format!("{}: {}", lp, e)));
    let log_text = String::from_utf8_lossy(&l_bytes);

    let snaps = parse_snaps(&log_text, &hf, &func);
    if snaps.is_empty() {
        die(&format!("icount: function {:?} not seen at any pass", func));
    }
    if show_passes {
        let pstr: Vec<String> = snaps
            .iter()
            .map(|s| format!("{}({})", s.label(), s.ins.len()))
            .collect();
        println!("# snapshots: {}", pstr.join(" "));
    }

    let twins = if hf.nm > 0 {
        let mut sub = Vec::new();
        let mut keep_t = false;
        for ln in log_text.lines() {
            let ln = ln.trim_end_matches('\r');
            if (ln.starts_with("E ") || ln.starts_with("X ")) && ln.contains('|') {
                keep_t = ln
                    .split_whitespace()
                    .nth(3)
                    .and_then(|s| s.parse::<usize>().ok())
                    .map_or(false, |hid| hid < hf.nm);
                if keep_t {
                    sub.push(ln);
                }
            } else if ln.starts_with("T ") && keep_t {
                sub.push(ln);
            } else if ln.starts_with("# thread ") {
                sub.push(ln);
            }
        }
        merge_twins_from_log(&sub.join("\n"), &func)
    } else {
        HashMap::new()
    };

    let mut an = match Analysis::new(
        &func,
        snaps,
        Path::new(&ap),
        &op,
        asm_func.as_deref(),
        twins,
        x64,
        b.name.clone(),
    ) {
        Ok(a) => a,
        Err(msg) => die(&msg),
    };

    let (mut rep, class_order) = build_report(&mut an, show_il);
    let hints = fp_hints(&an, &cl_flags);
    let lift_val = if !op.starts_with("listing:") {
        if let Some(low) = an.snaps.iter().find(|s| s.name == "Lower") {
            let lfn = asm_func.as_deref().unwrap_or(&func);
            match lift::lift_view(
                &low.lines,
                Path::new(&ap),
                lfn,
                Path::new(&op),
                src_path.as_deref().map(Path::new),
                x64,
            ) {
                Ok(v) => v,
                Err(e) => json!({"error": &e[..e.len().min(200)]}),
            }
        } else {
            Value::Null
        }
    } else {
        Value::Null
    };
    if let Value::Object(ref mut m) = rep {
        m.insert("hints".into(), json!(hints));
        m.insert("lift".into(), lift_val);
    }

    show_report(&rep, &class_order);
    if let Some(jout) = json_out {
        let formatted = serde_json::to_string_pretty(&rep)
            .unwrap_or_else(|e| die(&format!("json: {}", e)));
        std::fs::write(&jout, formatted)
            .unwrap_or_else(|e| die(&format!("{}: {}", jout, e)));
    }
    0
}
