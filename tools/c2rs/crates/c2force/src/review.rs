//! The two reviews of a forced compile (docs/c2/c2force.md "Return values", "Register arguments at a call"):
//! a forced pick that leaves a value in eax / rax / xmm0 at a ret our source does not return, or in an argument
//! register at a call whose callee takes nothing there. Byte equality can hide either: verdict REVIEW (exit 7).

use crate::{directive_text, re, say};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use trace::pyjson::J;

pub type WSet = BTreeSet<String>;

/// rows_x86 / rows_x64's result: [(address, mnemonic, operands)], `text` (x86 listings) and `callee`.
#[derive(Clone, Default)]
pub struct Rows {
    pub r: Vec<(i64, String, String)>,
    pub text: Option<HashMap<i64, String>>,
    pub callee: Option<HashMap<i64, String>>,
}

fn ret_regs(arch: &str) -> Vec<(&'static str, Vec<&'static str>)> {
    if arch == "x86" {
        vec![("eax", vec!["eax", "ax", "al", "ah"]), ("edx", vec!["edx", "dx", "dl", "dh"])]
    } else {
        vec![("rax", vec!["rax", "eax", "ax", "al", "ah"]), ("xmm0", vec!["xmm0", "ymm0"])]
    }
}

fn ret_uses(arch: &str, kind: &str) -> Vec<&'static str> {
    match (arch, kind) {
        ("x86", "int") => vec!["eax"],
        ("x86", "int64") | ("x86", "other") => vec!["eax", "edx"],
        ("x64", "int") | ("x64", "int64") => vec!["rax"],
        ("x64", "xmm") => vec!["xmm0"],
        ("x64", "other") => vec!["rax", "xmm0"],
        _ => vec![],
    }
}

const READ_FIRST: &[&str] = &["cmp", "test", "bt", "push", "ucomiss", "ucomisd", "comiss", "comisd", "ptest", "out", "call",
    "jmp", "nop", "npad", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "fst", "fstp", "fist", "fistp", "fisttp",
    "fnstcw", "fstcw", "fldcw", "fbstp", "movntps", "movnti", "clflush", "ret", "retn", "int3"];

fn implicit(mn: &str) -> Option<(bool, bool)> {
    Some(match mn {
        "mul" | "div" | "idiv" | "rdtsc" | "cpuid" | "cmpxchg8b" => (true, true),
        "cdq" | "cwd" | "cqo" => (false, true),
        "cbw" | "cwde" | "cdqe" | "lahf" | "xlatb" | "lodsb" | "lodsw" | "lodsd" | "lodsq" | "cmpxchg" => (true, false),
        _ => return None,
    })
}

fn is_jcc(mn: &str) -> bool {
    re!(r"^(?:j[a-z]+|loop\w*|jecxz|jrcxz)$").is_match(mn)
}

/// _ops: the operands at top-level commas.
fn ops_split(ops: &str) -> Vec<String> {
    let (mut out, mut d, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        d += (ch == '[') as i32;
        d -= (ch == ']') as i32;
        if ch == ',' && d == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// _target: a direct branch's target (`0x1c`, `+0x1c`, `SHORT 0x1c`), else None.
pub fn target(ops: &str) -> Option<i64> {
    let l = ops.trim().to_lowercase();
    let m = re!(r"^(?:short\s+)?\+?(0x[0-9a-f]+|[0-9a-f]+h?)$").captures(&l)?;
    let t = &m[1];
    if let Some(h) = t.strip_suffix('h') {
        return i64::from_str_radix(h, 16).ok();
    }
    i64::from_str_radix(t.trim_start_matches("0x"), 16).ok()
}

/// insn_writes(mn, ops, fam, edx_fam, ecx_fam)
fn insn_writes(mn: &str, ops: &str, fam: &[&str], edx_fam: bool, ecx_fam: bool) -> bool {
    let mn = mn.to_lowercase();
    let o = ops_split(&ops.to_lowercase());
    let mut imp = implicit(&mn);
    if ecx_fam {
        if mn.starts_with("rep") || mn.starts_with("loop") || mn == "cpuid" || mn == "rdtscp" {
            return true;
        }
        imp = None;
    }
    if let Some((a, d)) = imp {
        if if edx_fam { d } else { a } {
            return true;
        }
    }
    if mn == "imul" && o.len() == 1 {
        return !ecx_fam;
    }
    if mn == "xchg" || mn == "xadd" {
        return o.iter().any(|x| fam.contains(&x.as_str()));
    }
    if READ_FIRST.contains(&mn.as_str()) || is_jcc(&mn) || o.is_empty() {
        return false;
    }
    fam.contains(&o[0].as_str())
}

fn tail_jump(ops: &str) -> bool {
    let t = ops.trim();
    ops.contains("<target>") || (re!(r"^\w+$").is_match(t) && !re!(r"^(?:[re]?[a-d]x|[re]?[sd]i|r\d+)$").is_match(t))
}

fn ends_block(mn: &str) -> bool {
    let m = mn.to_lowercase();
    m.starts_with("ret") || m.starts_with("jmp") || m == "int3" || m == "hlt" || m == "ud2"
}

/// _flow: (the writer set on entry to each instruction, the rets' indices).
fn flow(rows: &[(i64, String, String)], fam: &[&str], edx_fam: bool, ecx_fam: bool, pop_junk: bool) -> (HashMap<usize, WSet>, Vec<usize>) {
    let at: HashMap<i64, usize> = rows.iter().enumerate().map(|(k, r)| (r.0, k)).collect();
    if rows.is_empty() {
        return (HashMap::new(), vec![]);
    }
    let mut starts: Vec<i64> = (0..rows.len().saturating_sub(1)).filter(|&k| ends_block(&rows[k].1)).map(|k| rows[k + 1].0).collect();
    for (_a, m, o) in rows {
        let ml = m.to_lowercase();
        if ml == "jmp" || is_jcc(&ml) {
            if let Some(t) = target(o) {
                if at.contains_key(&t) {
                    starts.push(t);
                }
            }
        }
    }
    let mut sstarts: Vec<i64> = starts.clone();
    sstarts.sort();
    sstarts.dedup();
    let succ = |k: usize| -> Vec<i64> {
        let (_a, mn, ops) = &rows[k];
        let mn = mn.to_lowercase();
        let nxt: Vec<i64> = if k + 1 < rows.len() { vec![rows[k + 1].0] } else { vec![] };
        if mn.starts_with("ret") || mn == "int3" || mn == "hlt" || mn == "ud2" {
            return vec![];
        }
        if mn == "jmp" {
            if let Some(t) = target(ops) {
                return if at.contains_key(&t) { vec![t] } else { vec![] };
            }
            if tail_jump(ops) {
                return vec![];
            }
            return sstarts.clone();
        }
        if is_jcc(&mn) {
            let mut v = nxt;
            if let Some(t) = target(ops) {
                if at.contains_key(&t) {
                    v.push(t);
                }
            }
            return v;
        }
        nxt
    };
    let mut state: HashMap<usize, WSet> = HashMap::new();
    state.insert(0, ["entry".to_string()].into_iter().collect());
    let mut work = vec![0usize];
    let mut rets = vec![];
    while let Some(k) = work.pop() {
        let (a, mn, ops) = &rows[k];
        if mn.to_lowercase().starts_with("ret") {
            rets.push(k);
        }
        let out: WSet = if mn.to_lowercase() == "call" {
            ["call".to_string()].into_iter().collect()
        } else if insn_writes(mn, ops, fam, edx_fam, ecx_fam) {
            [if pop_junk && mn.to_lowercase() == "pop" { "pop".to_string() } else { format!("set@{:x}", a) }].into_iter().collect()
        } else {
            state[&k].clone()
        };
        for t in succ(k) {
            let j = at[&t];
            let mut new = state.get(&j).cloned().unwrap_or_default();
            new.extend(out.iter().cloned());
            if Some(&new) != state.get(&j) {
                state.insert(j, new);
                work.push(j);
            }
        }
    }
    rets.sort();
    rets.dedup();
    (state, rets)
}

fn ret_writers(rows: &Rows, fam: &[&str], edx_fam: bool) -> Vec<(i64, WSet)> {
    let (state, rets) = flow(&rows.r, fam, edx_fam, false, false);
    rets.into_iter().map(|k| (rows.r[k].0, state[&k].clone())).collect()
}

fn writer_text(rows: &Rows, ws: &WSet) -> Vec<String> {
    let mut at: HashMap<String, String> = HashMap::new();
    for (a, m, o) in &rows.r {
        let t = rows.text.as_ref().and_then(|t| t.get(a)).filter(|s| !s.is_empty()).cloned()
            .unwrap_or_else(|| format!("{} {}", m, crate::squash(&o.to_lowercase())));
        at.insert(format!("set@{:x}", a), t);
    }
    let mut v: Vec<String> = ws.iter().map(|w| at.get(w).cloned().unwrap_or_else(|| w.clone())).collect();
    v.sort();
    v
}

pub fn is_set(ws: &WSet) -> bool {
    !ws.is_empty() && ws.iter().all(|w| w.starts_with("set@"))
}

/// il_return(il_lines) -> (kind, how)
fn il_return(il: &[String]) -> (Option<String>, String) {
    let mut kinds: Vec<(String, String)> = vec![];
    let mut exit_ = false;
    for ln in il {
        let f: Vec<&str> = splitn_ws(ln, 5);
        exit_ |= f.len() >= 3 && f[2] == "OPEXIT";
        if f.len() < 3 || f[2] != "OPRET" {
            continue;
        }
        let rest = if f.len() > 5 && f[5].contains('|') { f[5].split_once('|').unwrap().1 } else { "" };
        let rest = rest.split(" ; ").next().unwrap_or("");
        let src = rest.split_once("<-").map(|x| x.1).unwrap_or("").trim();
        if src.is_empty() {
            kinds.push(("void".into(), "OPRET without an operand".into()));
            continue;
        }
        let ty = re!(r":([0-9a-f]{4})\b").captures(src).map(|m| m[1].to_string()).unwrap_or_default();
        let c0 = ty.chars().next();
        let k = match c0 {
            Some('4') | Some('5') => "x87",
            Some('e') => "xmm",
            Some('1') | Some('2') => if &ty[1..] == "008" { "int64" } else { "int" },
            _ => "other",
        };
        kinds.push((k.into(), format!("OPRET {}", src.chars().take(60).collect::<String>())));
    }
    if kinds.is_empty() {
        return if exit_ { (Some("void".into()), "no OPRET, an OPEXIT: a void function".into()) }
               else { (None, "no OPRET and no OPEXIT in the IL".into()) };
    }
    let ks: BTreeSet<&String> = kinds.iter().map(|x| &x.0).collect();
    if ks.len() == 1 {
        return (Some(kinds[0].0.clone()), kinds[0].1.clone());
    }
    let ts: BTreeSet<&String> = kinds.iter().map(|x| &x.1).collect();
    (Some(if !ks.iter().any(|k| *k == "void") { "other" } else { "mixed" }.into()),
     ts.into_iter().cloned().collect::<Vec<_>>().join("; "))
}

/// str.split(None, n)
fn splitn_ws(s: &str, n: usize) -> Vec<&str> {
    let mut out = vec![];
    let mut rest = s.trim_start();
    while !rest.is_empty() {
        if out.len() == n {
            out.push(rest);
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(i) => {
                out.push(&rest[..i]);
                rest = rest[i..].trim_start();
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

type RetCache = HashMap<(String, String, Vec<String>), (Option<String>, String)>;
static RETURN_KIND: Mutex<Option<RetCache>> = Mutex::new(None);

fn our_return(src: &str, fname: &str, cl: &[String], keep: &str) -> (Option<String>, String) {
    let key = (src.to_string(), fname.to_string(), cl.to_vec());
    if let Some(v) = RETURN_KIND.lock().unwrap().get_or_insert_with(HashMap::new).get(&key) {
        return v.clone();
    }
    let v = match lift2il::trace_il::trace_il(src, fname, cl, Some(keep)) {
        Ok(il) => il_return(&il),
        Err(e) => (None, format!("the IL could not be read ({})", e)),
    };
    RETURN_KIND.lock().unwrap().get_or_insert_with(HashMap::new).insert(key, v.clone());
    v
}

/// {"kind", "how", "review", "note"} of return_check
pub struct Res {
    pub j: J,
    pub review: Vec<String>,
}

pub fn return_check(arch: &str, src: &str, fname: &str, cl: &[String], keep: &str, forced: Option<&Rows>, orig: Option<&Rows>,
                    unforced: Option<&Rows>, lines: &[String]) -> Res {
    let mut j = J::obj();
    for k in ["kind", "how"] {
        j.set(k, J::Null);
    }
    j.set("review", J::List(vec![]));
    j.set("note", J::List(vec![]));
    let Some(forced) = forced else { return Res { j, review: vec![] } };
    let regs = ret_regs(arch);
    if !regs.iter().any(|(r, fam)| ret_writers(forced, fam, *r == "edx" || *r == "rdx").iter().any(|(_, w)| is_set(w))) {
        j.set("how", J::Str("no ret leaves eax / edx / rax / xmm0 written by the function: nothing to review".into()));
        return Res { j, review: vec![] };
    }
    let (kind, how) = our_return(src, fname, cl, keep);
    j.set("kind", kind.clone().map(J::Str).unwrap_or(J::Null));
    j.set("how", J::Str(how.clone()));
    let Some(kind) = kind else {
        say(&format!("# return value: our return type is unknown ({}); the void / eax review did not run", how));
        return Res { j, review: vec![] };
    };
    let (mut rv, mut nt) = (vec![], vec![]);
    for (sev, _r, text) in return_review(arch, &kind, &how, forced, orig, unforced, lines) {
        say(&format!("# {}: {}", sev, text));
        if sev == "REVIEW" { rv.push(text) } else { nt.push(text) }
    }
    j.set("review", J::List(rv.iter().cloned().map(J::Str).collect()));
    j.set("note", J::List(nt.into_iter().map(J::Str).collect()));
    Res { j, review: rv }
}

fn line_targets(lines: &[String], regs: &[&str]) -> Vec<String> {
    lines.iter().filter_map(|x| {
        let d = directive_text(x);
        let f: Vec<&str> = d.split_whitespace().collect();
        if f.len() >= 4 && (f[0] == "reg" || f[0] == "scratch") && regs.contains(&f[3].to_lowercase().as_str()) { Some(d.clone()) } else { None }
    }).collect()
}

fn moved_by(lines: &[String]) -> bool {
    lines.iter().any(|x| matches!(directive_text(x).split_whitespace().next(), Some("slot" | "sswap" | "corder" | "cwidth" | "csplit" | "cjoin")))
}

fn ticks(tg: &[String], n: usize, sep: &str) -> String {
    tg.iter().take(n).map(|t| format!("`{}`", t)).collect::<Vec<_>>().join(sep)
}

fn return_review(arch: &str, kind: &str, how: &str, forced: &Rows, orig: Option<&Rows>, unforced: Option<&Rows>,
                 lines: &[String]) -> Vec<(String, String, String)> {
    let mut out = vec![];
    if kind == "mixed" {
        return out;
    }
    let uses = ret_uses(arch, kind);
    let regs = ret_regs(arch);
    for (r, fam) in &regs {
        if uses.contains(r) {
            continue;
        }
        let edx = *r == "edx" || *r == "rdx";
        let mut wf = ret_writers(forced, fam, edx);
        let wo = orig.map(|o| ret_writers(o, fam, edx));
        let wu = unforced.map(|u| ret_writers(u, fam, edx)).unwrap_or_default();
        if *r == "edx" {
            if kind != "int" {
                continue;
            }
            let ea = ret_writers(forced, &regs[0].1, false);
            wf = wf.into_iter().map(|(a, w)| {
                if ea.iter().any(|(b, v)| *b == a && is_set(v)) { (a, w) } else { (a, ["entry".to_string()].into_iter().collect()) }
            }).collect();
        }
        let mut hits: Vec<(i64, WSet, Option<String>)> = vec![];
        for (k, (a, w)) in wf.iter().enumerate() {
            if !is_set(w) {
                continue;
            }
            if let Some(wo) = &wo {
                let o = if wo.len() == wf.len() { Some(&wo[k]) } else { wo.iter().find(|(_, v)| is_set(v)) };
                match o {
                    Some((_, v)) if is_set(v) => {}
                    _ => continue,
                }
            }
            let u = if wu.len() == wf.len() { Some(&wu[k]) } else { None };
            let made = match u {
                None => Some("the unforced compile has no ret to compare".to_string()),
                Some((_, uw)) if !is_set(uw) => Some(format!("the unforced compile leaves no value of its own in {} there", r)),
                Some((_, uw)) => {
                    let (tf, tu) = (writer_text(forced, w), writer_text(unforced.unwrap(), uw));
                    if tf != tu { Some(format!("the unforced compile leaves another value there ({}; forced: {})", tu.join("; "), tf.join("; "))) } else { None }
                }
            };
            hits.push((*a, w.clone(), made));
        }
        if hits.is_empty() {
            continue;
        }
        let tg = line_targets(lines, fam);
        let moved = moved_by(lines);
        let forced_made = hits.iter().any(|h| h.2.is_some()) || (!tg.is_empty() && moved);
        let rets = hits.iter().take(4).map(|(a, w, _)| {
            let mut xs: Vec<String> = w.iter().map(|x| x[4..].to_string()).collect();
            xs.sort();
            format!("ret at +0x{:x} (last written at {})", a, xs.join(","))
        }).collect::<Vec<_>>().join(", ");
        let ours = match kind {
            "void" => "returns void", "int" => "returns a 32-bit value (eax)", "int64" => "returns a 64-bit value",
            "x87" => "returns a float on the x87 stack", "xmm" => "returns a float in xmm0", "other" => "returns another kind", k => k,
        };
        let what = format!("retail returns a value in {}; our source {}", if *r != "edx" || kind == "void" { r } else { &"edx:eax" }, ours);
        if forced_made {
            let made = hits.iter().find_map(|h| h.2.clone());
            let parts: Vec<String> = [if !tg.is_empty() { Some(format!("{} gives {}", ticks(&tg, 3, "; "), r)) } else { None },
                                      made.map(|m| format!("{}: a forced choice put it there", m))].into_iter().flatten().collect();
            out.push(("REVIEW".to_string(), r.to_string(), format!(
                "{} ({}; {}{}). Byte equality can hide a missing return value: check retail's callers (do they read {} after \
                 the call?) and add the return to the source, or show the value is a dead temporary.", what, rets, parts.join("; "),
                if orig.is_some() { "" } else { "; no --asm-vs: whether retail leaves it there too is not checked" }, r)));
        } else if *r != "edx" {
            out.push(("NOTE".to_string(), r.to_string(), format!(
                "{} at {}, as the unforced compile does too, by the same instructions (a temporary's last write, not a forced \
                 choice{}; how: {})",
                if orig.is_some() { format!("the forced code and the original leave a value written in {}", r) }
                else { format!("the forced code leaves a value written in {}", r) }, rets,
                if !tg.is_empty() { format!("; {} give {} elsewhere", ticks(&tg, 3, ", "), r) } else { String::new() }, how)));
        }
    }
    out
}

// --------------------------------------------------------------------------- register arguments at a call

fn arg_regs(arch: &str) -> Vec<(&'static str, Vec<&'static str>, i64)> {
    if arch == "x86" {
        return vec![("ecx", vec!["ecx", "cx", "cl", "ch"], 0), ("edx", vec!["edx", "dx", "dl", "dh"], 1)];
    }
    vec![("rcx", vec!["rcx", "ecx", "cx", "cl", "ch"], 0), ("rdx", vec!["rdx", "edx", "dx", "dl", "dh"], 1),
         ("r8", vec!["r8", "r8d", "r8w", "r8b"], 2), ("r9", vec!["r9", "r9d", "r9w", "r9b"], 3),
         ("xmm0", vec!["xmm0", "ymm0"], 0), ("xmm1", vec!["xmm1", "ymm1"], 1), ("xmm2", vec!["xmm2", "ymm2"], 2),
         ("xmm3", vec!["xmm3", "ymm3"], 3)]
}

const CALL_PASS: &str = "@dop2_PostLowerPreRegAllocGlobalOpts@4";

fn arg_slot(arch: &str, name: &str) -> Option<i64> {
    let n = name.to_lowercase();
    arg_regs(arch).into_iter().find(|(_, fam, _)| fam.contains(&n.as_str())).map(|x| x.2)
}

/// il_calls: [(callee key, slots passed in registers, register names)]
fn il_calls(il: &[String], arch: &str) -> Vec<(String, BTreeSet<i64>, Vec<String>)> {
    let mut out = vec![];
    for ln in il {
        let f = splitn_ws(ln, 5);
        if f.len() < 6 || f[0] != "I" || !(f[2] == "call" || f[2] == "jmp") {
            continue;
        }
        let (body, notes) = f[5].split_once(" ; ").unwrap_or((f[5], ""));
        let s0 = re!(r"(?:^| )s0=(\S+)").captures(notes).map(|m| m[1].to_string());
        if f[2] == "jmp" && s0.is_none() {
            continue;
        }
        let srcs: Vec<&str> = body.split_once("<-").map(|x| x.1).unwrap_or("").split_whitespace().collect();
        let key = match s0 {
            Some(k) => k,
            None => {
                let m = srcs.first().and_then(|s| re!(r"^([^\[\]:\s=]+):[0-9a-f]+$").captures(s));
                match m {
                    Some(m) if !re!(r"^[tks]\d+$").is_match(&m[1]) => format!("mem:{}", &m[1]),
                    _ => "indirect".into(),
                }
            }
        };
        let names: Vec<String> = srcs.iter().filter_map(|t| re!(r"^(\w+)=").captures(t).map(|m| m[1].to_string())).collect();
        let slots: BTreeSet<i64> = names.iter().filter_map(|n| arg_slot(arch, n)).collect();
        out.push((key, slots, names));
    }
    out
}

type Calls = Vec<(String, BTreeSet<i64>, Vec<String>)>;
type CallCache = HashMap<(String, String, Vec<String>, Option<String>), (Option<Calls>, String)>;
static CALL_ARGS: Mutex<Option<CallCache>> = Mutex::new(None);

fn our_calls(arch: &str, src: &str, fname: &str, cl: &[String], keep: &str) -> (Option<Calls>, String) {
    let more = std::env::var("C2FORCE_MORE").ok().filter(|m| !m.is_empty() && std::path::Path::new(m).is_file());
    let key = (src.to_string(), fname.to_string(), cl.to_vec(), more.and_then(|m| crate::read_text(&m)));
    if let Some(v) = CALL_ARGS.lock().unwrap().get_or_insert_with(HashMap::new).get(&key) {
        return v.clone();
    }
    let c = trace::driver::Ctx::new();
    let spec0 = c2core::c2build::hook_spec(&c.b, "il_spec", trace::c2il::SPEC14);
    let spec = format!("{}{}", spec0, if c.x64() && spec0.ends_with('%') { "+" } else { "" });
    let t = trace::driver::run_trace(&c, src, &[format!("{}{}", CALL_PASS, spec)], cl, None, Some(keep), false, true, Some(fname), Some(""));
    let got = trace::c2il::parse(&t.text, &t.hooks, fname);
    let base = |n: &str| -> String { n.trim_matches('"').trim_start_matches(['?', '_', '@']).split('@').next().unwrap_or("").to_string() };
    let hit = got.iter().find(|g| g.2.trim_matches('"') == fname || base(&g.2) == base(fname)).or(got.first());
    let v = match hit {
        Some(g) => {
            let calls = il_calls(&g.1, arch);
            let n = calls.len();
            (Some(calls), format!("our calls' register arguments from c2's IL at {} ({} call(s))",
                                  CALL_PASS.trim_matches('@').split('@').next().unwrap(), n))
        }
        None => (None, format!("the IL after lowering could not be read (function not seen at {} (rc {}))", CALL_PASS, t.rc)),
    };
    CALL_ARGS.lock().unwrap().get_or_insert_with(HashMap::new).insert(key, v.clone());
    v
}

fn call_sites(rows: &Rows) -> Vec<usize> {
    let at: BTreeSet<i64> = rows.r.iter().map(|x| x.0).collect();
    let mut out = vec![];
    for (k, (_a, mn, ops)) in rows.r.iter().enumerate() {
        let m = mn.to_lowercase();
        if m == "call" {
            out.push(k);
        } else if m == "jmp" {
            let t = target(ops);
            if (t.is_some() && !at.contains(&t.unwrap())) || (t.is_none() && tail_jump(ops)) {
                out.push(k);
            }
        }
    }
    out
}

fn call_writers(rows: &Rows, fam: &[&str], edx: bool, ecx: bool) -> HashMap<usize, WSet> {
    let (state, _) = flow(&rows.r, fam, edx, ecx, true);
    call_sites(rows).into_iter().map(|k| (k, state.get(&k).cloned().unwrap_or_default())).collect()
}

fn arg_consumed(rows: &Rows, k: usize, fam: &[&str], edx: bool, ecx: bool) -> bool {
    let o = rows.r[k].2.to_lowercase();
    if re!(r"[a-z]\w*").find_iter(&o).any(|m| fam.contains(&m.as_str())) {
        return true;
    }
    let targets: BTreeSet<i64> = rows.r.iter().filter(|(_, m, _)| m.to_lowercase() == "jmp" || is_jcc(&m.to_lowercase()))
        .filter_map(|(_, _, o)| target(o)).collect();
    for j in (0..k).rev() {
        let (a, mn, ops) = &rows.r[j];
        let m = mn.to_lowercase();
        if m == "push" && fam.contains(&ops.trim().to_lowercase().as_str()) {
            return true;
        }
        if m == "call" || m.starts_with("ret") || m.starts_with("jmp") || is_jcc(&m) || insn_writes(mn, ops, fam, edx, ecx) {
            return false;
        }
        if targets.contains(a) {
            return false;
        }
    }
    false
}

fn half_of_64(rows: &Rows, k: usize, w: &WSet) -> bool {
    let at: HashMap<i64, usize> = rows.r.iter().enumerate().map(|(j, x)| (x.0, j)).collect();
    for x in w {
        let Some(j) = x.strip_prefix("set@").and_then(|h| i64::from_str_radix(h, 16).ok()).and_then(|a| at.get(&a).copied()) else { continue };
        let m = rows.r[j].1.to_lowercase();
        if m == "adc" || m == "sbb" {
            return true;
        }
        if (m == "add" || m == "sub") && j < k && (j + 1..k).any(|i| matches!(rows.r[i].1.to_lowercase().as_str(), "adc" | "sbb")) {
            return true;
        }
    }
    false
}

fn thiscall_callee(key: Option<&str>, passed: &BTreeSet<i64>) -> bool {
    let Some(key) = key else { return false };
    (re!(r"@@[ABEFIJMNQRUV][A-D]E").is_match(key) && key.starts_with('?')) || (key == "indirect" && *passed == [0].into_iter().collect())
}

fn occurrences(rows: &Rows, sites: &[usize]) -> HashMap<usize, (Option<String>, i64)> {
    let mut seen: HashMap<Option<String>, i64> = HashMap::new();
    let mut out = HashMap::new();
    for &k in sites {
        let key = rows.callee.as_ref().and_then(|c| c.get(&rows.r[k].0)).cloned();
        let n = seen.entry(key.clone()).or_insert(-1);
        *n += 1;
        out.insert(k, (key, *n));
    }
    out
}

fn call_passed(calls: &Calls, keys: &HashMap<usize, (Option<String>, i64)>) -> HashMap<usize, Option<BTreeSet<i64>>> {
    let mut by: HashMap<&str, Vec<&BTreeSet<i64>>> = HashMap::new();
    for (key, slots, _) in calls {
        by.entry(key.as_str()).or_default().push(slots);
    }
    let nind = keys.values().filter(|(k, _)| k.as_deref() == Some("indirect")).count();
    let mut out = HashMap::new();
    for (k, (key, occ)) in keys {
        let got = key.as_deref().and_then(|kk| by.get(kk));
        let v = match got {
            None => None,
            Some(g) if g.is_empty() => None,
            Some(g) if key.as_deref() == Some("indirect") && g.len() == nind => Some(g[*occ as usize].clone()),
            Some(g) => Some(g.iter().flat_map(|s| s.iter().copied()).collect()),
        };
        out.insert(*k, v);
    }
    out
}

fn call_review(arch: &str, calls: &Calls, how: &str, forced: &Rows, orig: Option<&Rows>, unforced: Option<&Rows>,
               lines: &[String]) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let sf = call_sites(forced);
    let so = orig.map(call_sites);
    let su = unforced.map(call_sites).unwrap_or_default();
    let kf = occurrences(forced, &sf);
    let empty = Rows::default();
    let ku = occurrences(unforced.unwrap_or(&empty), &su);
    let upair: HashMap<(Option<String>, i64), usize> = ku.iter().map(|(k, v)| (v.clone(), *k)).collect();
    let passed = call_passed(calls, &kf);
    for (r, fam, slot) in arg_regs(arch) {
        let (edx, ecx) = (r == "edx" || r == "rdx", r == "ecx" || r == "rcx");
        let sites: Vec<usize> = sf.iter().copied().filter(|k| matches!(passed.get(k), Some(Some(p)) if !p.contains(&slot))).collect();
        if sites.is_empty() {
            continue;
        }
        let wf = call_writers(forced, &fam, edx, ecx);
        let wo = orig.map(|o| call_writers(o, &fam, edx, ecx));
        let wu = unforced.map(|u| call_writers(u, &fam, edx, ecx)).unwrap_or_default();
        // (at, writers, made, callee key, weak)
        let mut hits: Vec<(i64, WSet, Option<String>, Option<String>, bool)> = vec![];
        for &k in &sites {
            let w = wf.get(&k).cloned().unwrap_or_default();
            if !is_set(&w) || arg_consumed(forced, k, &fam, edx, ecx) || (arch == "x86" && half_of_64(forced, k, &w)) {
                continue;
            }
            if let Some(wo) = &wo {
                let so = so.as_ref().unwrap();
                let j = if so.len() == sf.len() { Some(so[sf.iter().position(|x| *x == k).unwrap()]) } else { None };
                match j {
                    Some(j) if is_set(&wo.get(&j).cloned().unwrap_or_default()) => {}
                    _ => continue,
                }
            }
            let ku_ = upair.get(&kf[&k]);
            let u = ku_.and_then(|x| wu.get(x));
            let made = match u {
                None => Some("the unforced compile has no such call to compare".to_string()),
                Some(u) if !is_set(u) => Some(format!("the unforced compile leaves no value of its own in {} there", r)),
                Some(u) => {
                    let (tf, tu) = (writer_text(forced, &w), writer_text(unforced.unwrap(), u));
                    if tf != tu { Some(format!("the unforced compile leaves another value there ({}; forced: {})", tu.join("; "), tf.join("; "))) } else { None }
                }
            };
            let weak = arch == "x86" && edx && thiscall_callee(kf[&k].0.as_deref(), passed[&k].as_ref().unwrap());
            hits.push((forced.r[k].0, w, made, kf[&k].0.clone(), weak));
        }
        if hits.is_empty() {
            continue;
        }
        let tg = line_targets(lines, &fam);
        let moved = moved_by(lines);
        let where_ = |hs: &[&(i64, WSet, Option<String>, Option<String>, bool)]| -> String {
            let s = hs.iter().take(3).map(|(a, w, _m, key, _w)| {
                let kk = key.clone().unwrap_or_else(|| "None".into());
                format!("call `{}` at +0x{:x} ({} last written by {})", if kk != "indirect" { kk } else { "(indirect)".into() }, a, r,
                        writer_text(forced, w).iter().map(|x| format!("`{}`", x)).collect::<Vec<_>>().join("; "))
            }).collect::<Vec<_>>().join(", ");
            s + &if hs.len() > 3 { format!(" and {} more", hs.len() - 3) } else { String::new() }
        };
        let strong: Vec<&_> = hits.iter().filter(|h| !h.4).collect();
        let weak: Vec<&_> = hits.iter().filter(|h| h.4 && (h.2.is_some() || (!tg.is_empty() && moved))).collect();
        let mut hits: Vec<&_> = hits.iter().collect();
        if !weak.is_empty() {
            out.push(("NOTE".into(), r.to_string(), format!(
                "a forced choice put a value in {} at {} call(s) to a __thiscall member of our source ({}; {}): retail's callee \
                 reads {} only if it is a __fastcall method, which our declaration says it is not. Worth a look at retail's callee \
                 if it is a guess.", r, weak.len(), where_(&weak), weak.iter().find_map(|h| h.2.clone()).unwrap_or_else(|| "a kept line gives it".into()), r)));
            hits.retain(|h| !weak.iter().any(|w| std::ptr::eq(*w, *h)));
            if hits.is_empty() {
                continue;
            }
        }
        let forced_made = strong.iter().any(|h| h.2.is_some()) || (!tg.is_empty() && moved && !strong.is_empty());
        let shown: Vec<&_> = if forced_made && hits.iter().any(|h| h.2.is_some()) { hits.iter().copied().filter(|h| h.2.is_some()).collect() } else { hits.clone() };
        let at = where_(&shown);
        if forced_made {
            let made = hits.iter().find_map(|h| h.2.clone());
            let parts: Vec<String> = [if !tg.is_empty() { Some(format!("{} gives {}", ticks(&tg, 3, "; "), r)) } else { None },
                                      made.map(|m| format!("{}: a forced choice put it there", m))].into_iter().flatten().collect();
            out.push(("REVIEW".into(), r.to_string(), format!(
                "retail's call may pass a value in {}; our source's callee takes nothing there ({}; {}{}). Byte equality can hide \
                 a missing argument: check retail's callee (does it read {}: {}?) and declare it so in the source, or show the \
                 value is a dead temporary.", r, at, parts.join("; "),
                if orig.is_some() { "" } else { "; no --asm-vs: whether retail's call has it there too is not checked" }, r,
                if arch == "x86" { "a __thiscall / __fastcall function, a method, a missing parameter" } else { "a missing parameter, a method's this" })));
        } else {
            out.push(("NOTE".into(), r.to_string(), format!(
                "{} at {} call(s) whose callee takes nothing there in our source ({}), as the unforced compile does too, by the \
                 same instructions (a temporary's last write, not a forced choice{}; how: {})",
                if orig.is_some() { format!("the forced code and the original leave a value written in {}", r) }
                else { format!("the forced code leaves a value written in {}", r) }, hits.len(), at,
                if !tg.is_empty() { format!("; {} give {} elsewhere", ticks(&tg, 3, ", "), r) } else { String::new() }, how)));
        }
    }
    out
}

pub fn call_check(arch: &str, src: &str, fname: &str, cl: &[String], keep: &str, forced: Option<&Rows>, orig: Option<&Rows>,
                  unforced: Option<&Rows>, lines: &[String]) -> Res {
    let mut j = J::obj();
    j.set("how", J::Null);
    j.set("calls", J::Null);
    j.set("helpers", J::List(vec![]));
    j.set("review", J::List(vec![]));
    j.set("note", J::List(vec![]));
    let Some(forced) = forced else { return Res { j, review: vec![] } };
    let sf = call_sites(forced);
    let any = arg_regs(arch).iter().any(|(r, fam, _)| {
        call_writers(forced, fam, *r == "edx" || *r == "rdx", *r == "ecx" || *r == "rcx").values().any(is_set)
    });
    if sf.is_empty() || !any {
        j.set("how", J::Str(format!("{}: nothing to review", if sf.is_empty() { "no call" } else { "no call has an argument register written by the function before it" })));
        return Res { j, review: vec![] };
    }
    let (calls, how) = our_calls(arch, src, fname, cl, keep);
    j.set("how", J::Str(how.clone()));
    j.set("calls", match &calls {
        None => J::Null,
        Some(c) => J::List(c.iter().map(|(k, _s, n)| {
            let mut o = J::obj();
            o.set("callee", J::Str(k.clone()));
            o.set("regs", J::List(n.iter().cloned().map(J::Str).collect()));
            o
        }).collect()),
    });
    let Some(calls) = calls else {
        say(&format!("# register arguments: our calls' conventions are unknown ({}); the call review did not run", how));
        return Res { j, review: vec![] };
    };
    let kf = occurrences(forced, &sf);
    let helpers: BTreeSet<String> = call_passed(&calls, &kf).into_iter().filter(|(_, v)| v.is_none())
        .map(|(k, _)| kf[&k].0.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "?".into())).collect();
    j.set("helpers", J::List(helpers.into_iter().map(J::Str).collect()));
    let (mut rv, mut nt) = (vec![], vec![]);
    for (sev, _r, text) in call_review(arch, &calls, &how, forced, orig, unforced, lines) {
        say(&format!("# {}: {}", sev, text));
        if sev == "REVIEW" { rv.push(text) } else { nt.push(text) }
    }
    j.set("review", J::List(rv.iter().cloned().map(J::Str).collect()));
    j.set("note", J::List(nt.into_iter().map(J::Str).collect()));
    Res { j, review: rv }
}

pub fn review_what(rr: &Res, cr: &Res) -> String {
    [("our source drops a value retail returns", !rr.review.is_empty()),
     ("retail's call may pass an argument our callee does not take", !cr.review.is_empty())]
        .iter().filter(|x| x.1).map(|x| x.0).collect::<Vec<_>>().join(" and ")
}
