//! tools/constregs.py, cl 17.00 x64 (main17 / analyse17 / show17): per constant candidate of NColor, the uses with
//! their benefits, MdmDefCost, NColBenefitOfUsesInRange's sum and the outcome (docs/c2/immcand.md section 7).
//!
//!   c2scope constregs SRC [--func S] [--keep DIR] [--c2 17.00] [-- <cl args>]
//!
//!   (--log LOG: read a kept c2trace.log instead of compiling; for the parity test)
//!
//! The x86 mode (Color / Spillcosts, constregs.py main: analyse, show, levers; --from SNAP, --value V, --export SNAP,
//! the traced compile with the regs hooks plus the IL dump at Globregs entry) is at the end (agent L, wave 3).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use trace::pyjson::J;

const INF: i64 = 0x7fffffff;

fn op17(op: i64) -> Option<&'static str> {
    match op {
        0x13b => Some("mov"),
        0x32 => Some("cmp"),
        0xa => Some("add"),
        0x2b5 => Some("imul"),
        _ => None,
    }
}

fn width(tw: i64) -> String {
    match tw & 0xfff {
        1 => "byte".into(),
        2 => "word".into(),
        4 => "dword".into(),
        8 => "qword".into(),
        n => format!("{} bytes", n),
    }
}

#[derive(Default)]
struct Cand {
    first: i64,
    last: i64,
    prio: i64,
    uses: Vec<(i64, i64, i64, i64)>,
    defcost: Option<i64>,
    sum: Option<i64>,
    folded: bool,
    reg: Option<String>,
    net: Option<i64>,
}

fn hx(s: &str) -> Result<i64, String> {
    trace::py_hex(s).ok_or_else(|| format!("ValueError: invalid literal for int() with base 16: '{}'", s))
}

fn idx<'a>(v: &'a [&'a str], k: isize) -> Result<&'a str, String> {
    let i = if k < 0 { v.len() as isize + k } else { k };
    if i < 0 || i as usize >= v.len() {
        return Err("IndexError: list index out of range".into());
    }
    Ok(v[i as usize])
}

/// constregs.analyse17
fn analyse17(log: &str) -> Result<Vec<Cand>, String> {
    let mut cands: Vec<Cand> = vec![];
    let mut curs: HashMap<i64, usize> = HashMap::new();
    let mut pends: HashMap<i64, Option<Vec<String>>> = HashMap::new();
    let mut t = 0i64;
    for ln in log.lines() {
        if ln.starts_with("# thread ") {
            let w = ln.split_whitespace().nth(2).ok_or("IndexError: list index out of range")?;
            t = w.parse().map_err(|_| format!("ValueError: invalid literal for int() with base 10: '{}'", w))?;
            continue;
        }
        if !(ln.starts_with("E ") || ln.starts_with("X ")) || !ln.contains('|') {
            continue;
        }
        let (head, tail) = ln.split_once('|').unwrap();
        let w: Vec<&str> = head.split_whitespace().collect();
        let hs = idx(&w, 3)?;
        let h: i64 = hs.parse().map_err(|_| format!("ValueError: invalid literal for int() with base 10: '{}'", hs))?;
        let k = w[0];
        let post: Vec<&str> = tail.split_whitespace().collect();
        let pend = pends.entry(t).or_insert(None);
        if h == 0 && k == "E" {
            let _name = idx(&post, 0)?.trim_matches('"');
            cands.push(Cand { prio: hx(idx(&post, -3)?)?, first: hx(idx(&post, -2)?)?, last: hx(idx(&post, -1)?)?, ..Default::default() });
            curs.insert(t, cands.len() - 1);
            continue;
        }
        let Some(&ci) = curs.get(&t) else { continue };
        let cur = &mut cands[ci];
        if h == 1 && k == "E" {
            *pend = Some(post.iter().map(|s| s.to_string()).collect());
        } else if h == 1 && k == "X" && pend.is_some() {
            let p = pend.take().unwrap();
            let p: Vec<&str> = p.iter().map(|s| s.as_str()).collect();
            cur.uses.push((hx(idx(&p, 0)?)?, hx(idx(&p, 1)?)?, hx(idx(&p, 3)?)?, hx(idx(&post, 0)?)?));
        } else if h == 2 && k == "X" {
            cur.defcost = Some(hx(idx(&post, 0)?)?);
        } else if h == 3 && k == "X" {
            cur.sum = Some(hx(idx(&post, 0)?)?);
        } else if h == 4 && k == "E" {
            cur.folded = true;
        } else if h == 5 && k == "E" {
            cur.reg = Some(idx(&post, 0)?.trim_matches('"').to_string());
            cur.net = Some(hx(idx(&post, -1)?)?);
        }
    }
    Ok(cands.into_iter().filter(|c| !c.uses.is_empty()).collect())
}

fn pyx(v: i64) -> String {
    if v < 0 { format!("-{:x}", -v) } else { format!("{:x}", v) }
}

fn pyhash_x(v: i64) -> String {
    if v < 0 { format!("-0x{:x}", -v) } else { format!("0x{:x}", v) }
}

fn opt(v: Option<i64>) -> String {
    v.map(|x| x.to_string()).unwrap_or("None".into())
}

/// constregs.show17
fn show17(fname: &str, cs: &[Cand], out: &mut String) {
    out.push_str(&format!("{}: {} candidate(s) with a constant definition (cl 17.00 NColor)\n", fname, cs.len()));
    for c in cs {
        let vals: BTreeSet<i64> = c.uses.iter().map(|u| u.2).collect();
        out.push_str(&format!("\n  constant {}  candidate tuples {}..{} prio {}\n", vals.iter().map(|v| pyhash_x(*v)).collect::<Vec<_>>().join(", "),
                              pyx(c.first), pyx(c.last), pyx(c.prio)));
        let mut by: BTreeMap<(String, String, String), i64> = BTreeMap::new();
        for (op, tw, _imm, ben) in &c.uses {
            let key = (op17(*op).map(|s| s.to_string()).unwrap_or_else(|| format!("op{}", pyx(*op))), width(*tw),
                       if *ben == INF { "INF".to_string() } else { ben.to_string() });
            *by.entry(key).or_insert(0) += 1;
        }
        out.push_str(&format!("    uses asked (instruction, width, benefit): {}\n",
                              by.iter().map(|((o, w, b), n)| format!("{} x {} {} -> {}", n, o, w, b)).collect::<Vec<_>>().join(", ")));
        if let Some(dc) = c.defcost {
            out.push_str(&format!("    MdmDefCost {}; NColBenefitOfUsesInRange {} (each use shifted by twice its zone depth){}\n", dc,
                                  if c.sum == Some(INF) { "INF".into() } else { opt(c.sum) },
                                  if c.sum.is_none() { "" } else { "; folded when cost << 2*depth >= sum" }));
        }
        if c.folded {
            out.push_str("    outcome: folded away (NColFoldAwayRegion): every use stays an immediate\n");
        } else if let Some(r) = c.reg.as_ref().filter(|r| !r.is_empty()) {
            out.push_str(&format!("    outcome: register {} (benefit - cost {}); the remaining immediates of the value are then \
                                   rewritten to it by LateGlobalOptimize (immcand.md 7.3)\n", r,
                                  if c.net == Some(INF) { "unfoldable".into() } else { opt(c.net) }));
        } else {
            out.push_str("    outcome: no region store seen (not coloured; see c2ncol.py)\n");
        }
        let inf: Vec<&(i64, i64, i64, i64)> = c.uses.iter().filter(|u| u.3 == INF).collect();
        if !inf.is_empty() {
            let kinds: BTreeSet<String> = inf.iter().map(|u| format!("{} {}", width(u.1), op17(u.0).map(|s| s.to_string()).unwrap_or_else(|| pyhash_x(u.0)))).collect();
            out.push_str(&format!("    lever: {} use(s) cannot take an immediate (INF: {}): the web is never folded; remove them to let \
                                   the value fold\n", inf.len(), kinds.into_iter().collect::<Vec<_>>().join(", ")));
        } else if let (Some(dc), Some(s), false) = (c.defcost, c.sum, c.folded) {
            out.push_str(&format!("    lever: sum {} vs cost {}: to fold, bring the counted uses down (outside loops a use counts 1 for a \
                                   zero stored through memory, 0 for any other value)\n", s, dc));
        }
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    // constregs.py: `if _x64(): return main17(argv)`, else the x86 main (c2build takes --c2 out of argv first)
    let mut a86 = argv.clone();
    c2core::take_c2(&mut a86);
    if let Ok(b) = c2core::Build::try_select(None) {
        if b.get("arch").and_then(|v| v.as_str()) != Some("x64") {
            return run86(a86, &b);
        }
    }
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(i) => (argv[..i].to_vec(), argv[i + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let (mut src, mut func, mut keep, mut c2, mut log) = (None::<String>, None::<String>, None::<String>, None::<String>, None::<String>);
    let mut k = 0;
    while k < argv.len() {
        let a = argv[k].as_str();
        let v = argv.get(k + 1).cloned();
        let slot = match a {
            "--func" => Some(&mut func),
            "--keep" => Some(&mut keep),
            "--c2" => Some(&mut c2),
            "--log" => Some(&mut log),
            _ => None,
        };
        if let Some(s) = slot {
            match v {
                Some(v) => *s = Some(v),
                None => {
                    eprintln!("usage: constregs.py [-h] [--func FUNC] [--keep KEEP] src\nconstregs.py: error: argument {}: expected one argument", a);
                    return 2;
                }
            }
            k += 2;
            continue;
        }
        if a == "--allow-local" {
        } else if !a.starts_with('-') && src.is_none() {
            src = Some(a.to_string());
        } else {
            eprintln!("usage: constregs.py [-h] [--func FUNC] [--keep KEEP] src\nconstregs.py: error: unrecognized arguments: {}", a);
            return 2;
        }
        k += 1;
    }
    let b = match c2core::Build::try_select(c2.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let Some(src) = src else {
        eprintln!("usage: constregs.py [-h] [--func FUNC] [--keep KEEP] src\nconstregs.py: error: the following arguments are required: src");
        return 2;
    };
    let Some(hooks) = b.get("hooks").and_then(|h| h.get("constfold")).and_then(|v| v.as_array()) else {
        eprintln!("c2 {}: no 'constfold' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name);
        return 1;
    };
    let hooks: Vec<String> = hooks.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect();
    let mut so = std::io::stdout();
    let (text, rc) = if let Some(l) = &log {
        // --log LOG: a kept trace (the compile skipped; tests/constregs_rs_diff.py: a whole unit's threads interleave
        // differently from compile to compile)
        match std::fs::read(l) {
            Ok(b) => (String::from_utf8_lossy(&b).replace("
", "
"), 0),
            Err(e) => {
                eprintln!("{}: {}", l, e);
                return 1;
            }
        }
    } else {
    let sabs = std::env::current_dir().unwrap_or_default().join(&src);
    if !sabs.is_file() {
        eprintln!("c2trace: {}: no such source file", sabs.display());
        return 1;
    }
    let keepd = keep.map(|k| crate::c2ncol::keep_path(&k, c2core::repo_root().as_deref()));
    let dir = match &keepd {
        Some(k) => std::path::PathBuf::from(k),
        None => std::env::temp_dir().join(format!("constregs_rs_{}", std::process::id())),
    };
    // run_trace(func=a.func): the --func given, else C2TRACE_FUNC, else none (the tool's own --func is None then)
    let fpat = func.clone().or_else(|| std::env::var("C2TRACE_FUNC").ok()).unwrap_or_default();
    let r = trace::runner::run_trace_inproc(&b.name, std::path::Path::new(&src), &dir, Some(&fpat), &hooks, &cl, false, None, true);
    if keepd.is_none() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    if let Some(k) = &keepd {
        let _ = writeln!(so, "# kept {}", k);
    }
    if r.rc != 0 {
        let _ = write!(so, "{}", r.cl_out);
    }
    (r.log_text, r.rc)
    };
    let cs = match analyse17(&text) {
        Ok(c) => c,
        Err(e) => {
            let _ = so.flush();
            eprintln!("c2scope constregs: error (the Python code raises here): {}", e);
            return 1;
        }
    };
    let fname = func.filter(|f| !f.is_empty()).unwrap_or("?".into());
    let mut out = String::new();
    if cs.is_empty() {
        out.push_str(&format!("{}: no constant candidate asked for a use benefit\n", fname));
    } else {
        show17(&fname, &cs, &mut out);
    }
    let _ = write!(so, "{}", out);
    rc
}

// ------------------------------------------------------------- the x86 mode (Color / Spillcosts: constregs.py main)

/// `constregs.py -h` (argparse with usage=__doc__) on an x86 build
const HELP86: &str = r##"usage: Constants as register candidates, per function: which constants Color saw, what they cost the others, what became
of each, and which source change drops (or keeps) a constant's candidacy.  Doc: docs/c2/immcand.md section 6.

usage: uv run tools/constregs.py SRC --func S [--c2 BUILD] [--value V] [--keep DIR] [--export SNAP] [-- <cl args>]
       uv run tools/constregs.py --from SNAP [--value V]
       uv run tools/constregs.py SRC --func S --c2 17.00 [--keep DIR] [-- <cl args>]     (x64: the fold test, below)

cl 17.00 x64 is a different mechanism (docs/c2/immcand.md section 7): there is no Color / Spillcosts / ChoosePhysReg,
no benefit-minus-load number and no byte flag.  A constant is a candidate of NColor (OPENTERLOAD `k0 <- K`), and
NColProcessCandidateRegion either folds it away (every use stays an immediate) or gives it a register:
NColMdNoFoldBenefit (per use) summed by NColBenefitOfUsesInRange (each use shifted by twice its zone depth) is
compared with MdmDefCost (the def's cost shifted by twice its depth): folded when cost >= sum.  With --c2 17.00 this
tool logs those calls (hooks.constfold of the build table) and prints, per constant candidate: the uses with their
benefits (INF = cannot take an immediate: a 16-bit store, an imm64), the def cost, the sum, and the outcome.

One traced compile: the hooks of `c2trace.py regs` plus an IL dump at `@Globregs@4` entry, where the constants are
still literal operands (CmdIdentifyImmedCandidates runs first in Globregs and turns each qualifying operand into the
candidate `k0`).  Pairing each `k0` of the IL at Color entry with the literal at the same operand position of the
same instruction gives every reference's value, width, block and instruction.  --export writes the `regs --export`
snapshot plus that dump (key `gil`); --from reads one back (a plain `regs --export` snapshot works too, without the
per-use widths).  --value V: only the constants whose text is V (`1`, `-1`, `&?g_game@@3PAUGameData@@A`).

Per constant (immediate globreg of pass 1):
  refs     its references at Color entry by width (dword / word / byte) and the load (OPENTERLOAD)
  byte     GLOBREG fl5 & 0x80: one of its operands is 1 byte (InitialSplitPoints 10b0e2fb: type size 1 -> the web needs
           a byte register).  Across a call only ebx has a byte form among the callee-saved registers, so the constant's
           avail is {ebx}, and every web coloured while it is queued and interferes sees ebx +100*benefit
           (ChoosePhysReg, regalloc.md 4.2)
  benefit  sum of cost*w over its uses minus the load (1*w): a use costs 1 when the instruction's other operand is
           memory with a symbol or displacement, else 0 (CmdSubCost).  <= 0: never coloured; coloured but < 3 in a
           callee-saved register: CmdPostspill gives the register back after Color (opt.md 7 item 5)
  prio     the Spillcosts terms (same formula as any web: cost*P*w per referencing block, -P*w per live-through block)
  outcome  the pop that coloured it and the webs that lost that register at that moment (its neighbours then), or the
           pop of another web that took its last register (it is then taken off the list: all uses stay immediates)
  levers   from the rule: dropping a byte use, the uses whose removal ends the candidacy (once-only), how far its prio
           must fall to pop after the web it displaced, and which blocks carry that prio

positional arguments:
  src

options:
  -h, --help       show this help message and exit
  --func FUNC
  --keep KEEP
  --export EXPORT
"##;

const REGORDER: [&str; 7] = ["eax", "ecx", "edx", "esi", "edi", "ebx", "ebp"];

/// Err: the Python exception's last traceback line ("KeyError: 'gr'")
type R<T> = Result<T, String>;

fn key<'a>(j: &'a J, k: &str) -> R<&'a J> {
    j.get(k).ok_or_else(|| format!("KeyError: '{}'", k))
}

fn num(j: &J) -> R<i64> {
    match j {
        J::Int(i) => Ok(*i),
        J::Bool(b) => Ok(*b as i64),
        J::Float(x) => Ok(*x as i64),
        J::Null => Err("TypeError: unsupported operand type(s): 'NoneType'".into()),
        _ => Err("TypeError: unsupported operand type(s)".into()),
    }
}

fn list(j: Option<&J>) -> &[J] {
    match j {
        Some(J::List(l)) => l,
        _ => &[],
    }
}

/// d.get(k) == v (J equality: Python's for ints and strings)
fn is(d: &J, k: &str, v: &J) -> bool {
    d.get(k) == Some(v)
}

/// rn.get(r, str(r))
fn rname(rn: &HashMap<i64, J>, r: &J) -> String {
    r.as_i64().and_then(|i| rn.get(&i)).map(|v| v.py_str()).unwrap_or_else(|| r.py_str())
}

fn none_or<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map(|x| x.to_string()).unwrap_or_else(|| "None".into())
}

/// _ops: IL line -> (tuple id, opcode, [operand tokens: dsts, "<-", srcs])
fn ops86(line: &str) -> Option<(String, String, Vec<String>)> {
    let (head, rest) = line.split_once(" | ").unwrap_or((line, ""));
    let f: Vec<&str> = head.split_whitespace().collect();
    if f.len() < 3 || f[0] != "I" {
        return None;
    }
    let rest = rest.split(" ; ").next().unwrap_or("");
    let (d, s) = rest.split_once("<-").unwrap_or((rest, ""));
    let mut t: Vec<String> = d.split_whitespace().map(String::from).collect();
    t.push("<-".into());
    t.extend(s.split_whitespace().map(String::from));
    Some((f[1].to_string(), f[2].to_string(), t))
}

#[derive(Clone)]
enum Lit {
    I(i128),
    S(String),
}

/// _literal: a literal operand token of the IL at Globregs entry -> (value, type word)
fn literal(tok: &str) -> Option<(Lit, i64)> {
    static A: std::sync::OnceLock<(regex::Regex, regex::Regex, regex::Regex)> = std::sync::OnceLock::new();
    let (n, s, _) = A.get_or_init(|| (regex::Regex::new(r"^(-?\d+):([0-9a-f]+)$").unwrap(),
                                     regex::Regex::new(r"^([?_$@A-Za-z][^\[\]:]*):([0-9a-f]+)$").unwrap(),
                                     regex::Regex::new(r"^k\d+:([0-9a-f]+)$").unwrap()));
    if let Some(m) = n.captures(tok) {
        return Some((Lit::I(m[1].parse().ok()?), i64::from_str_radix(&m[2], 16).ok()?));
    }
    s.captures(tok).and_then(|m| Some((Lit::S(m[1].to_string()), i64::from_str_radix(&m[2], 16).ok()?)))
}

fn ktok(tok: &str) -> Option<i64> {
    static K: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let m = K.get_or_init(|| regex::Regex::new(r"^k\d+:([0-9a-f]+)$").unwrap()).captures(tok)?;
    i64::from_str_radix(&m[1], 16).ok()
}

/// _memdisp: a memory operand with a nonzero displacement or a `?symbol` term (CmdSubCost: the use costs 1)
fn memdisp(toks: &[String]) -> bool {
    static M: std::sync::OnceLock<(regex::Regex, regex::Regex)> = std::sync::OnceLock::new();
    let (mr, dr) = M.get_or_init(|| (regex::Regex::new(r"^\[(.*)\]:[0-9a-f]+$").unwrap(), regex::Regex::new(r"^-?\d+$").unwrap()));
    for t in toks {
        let Some(m) = mr.captures(t) else { continue };
        let terms: Vec<&str> = m.get(1).unwrap().as_str().split('+').collect();
        let last = terms[terms.len() - 1];
        if dr.is_match(last) && last.parse::<i128>().map(|v| v != 0).unwrap_or(true) {
            return true;
        }
        if terms.iter().any(|x| x.starts_with('?')) {
            return true;
        }
    }
    false
}

struct Use {
    b: J,
    ln: String,
    val: Option<Lit>,
    tw: Option<i64>,
    load: bool,
    mem: bool,
}

/// uses: every k-operand of the pass-1 IL (block, line, value, type word, is_load, memdisp)
fn uses86(snap: &J) -> R<Vec<Use>> {
    let il = snap.get("il").filter(|j| j.truthy());
    let mut gi: HashMap<String, (String, Vec<String>)> = HashMap::new();
    for ln in list(snap.get("gil").filter(|j| j.truthy())) {
        if let Some(o) = ops86(ln.as_str().unwrap_or("")) {
            gi.insert(o.0, (o.1, o.2));
        }
    }
    let mut bnum: Vec<(J, J)> = vec![];
    if snap.get("passes").map(|p| p.truthy()).unwrap_or(false) {
        for b in list(Some(key(&key(snap, "passes")?.list()[0], "blocks")?)) {
            bnum.push((key(b, "bb")?.clone(), key(b, "b")?.clone()));
        }
    }
    let mut out = vec![];
    let Some(il) = il else { return Ok(out) };
    for bb in list(il.get("order")) {
        let lines = match bb {
            J::Str(s) => list(key(il, "blocks")?.get(s)),
            _ => {
                key(il, "blocks")?;
                &[]
            }
        };
        for ln in lines {
            let ln = ln.as_str().unwrap_or("");
            let Some((tid, op, toks)) = ops86(ln) else { continue };
            if !toks.iter().any(|t| ktok(t).is_some()) {
                continue;
            }
            let b = bnum.iter().rev().find(|x| &x.0 == bb).map(|x| x.1.clone()).unwrap_or(J::Null);
            if op == "OPENTERLOAD" {
                let k = toks.iter().position(|t| t == "<-").unwrap();
                let lit = toks.get(k + 1).and_then(|t| literal(t));
                out.push(Use { b, ln: ln.to_string(), val: lit.clone().map(|l| l.0), tw: lit.map(|l| l.1), load: true, mem: false });
                continue;
            }
            let ks: Vec<(usize, i64)> = toks.iter().enumerate().filter_map(|(i, t)| ktok(t).map(|tw| (i, tw))).collect();
            let pairs: Vec<(Option<(Lit, i64)>, i64)> = match gi.get(&tid) {
                Some(g) if g.1.len() == toks.len() => ks.iter().map(|&(i, tw)| (literal(&g.1[i]), tw)).collect(),
                Some(g) => {
                    // operand lists differ: pair the literals in order
                    let lits: Vec<(Lit, i64)> = g.1.iter().filter_map(|t| literal(t)).collect();
                    if lits.len() == ks.len() {
                        lits.into_iter().zip(ks.iter()).map(|(l, k)| (Some(l), k.1)).collect()
                    } else {
                        ks.iter().map(|k| (None, k.1)).collect()
                    }
                }
                None => ks.iter().map(|k| (None, k.1)).collect(),
            };
            let mem = memdisp(&toks);
            for (lit, tw) in pairs {
                out.push(Use { b: b.clone(), ln: ln.to_string(), val: lit.map(|l| l.0), tw: Some(tw), load: false, mem });
            }
        }
    }
    Ok(out)
}

fn matches(im: &J, val: &Option<Lit>) -> R<bool> {
    Ok(match val {
        None => false,
        Some(Lit::I(v)) => {
            im.get("kind") == Some(&J::Str("const".into()))
                && (num(im.get("value").unwrap_or(&J::Int(0)))? as i128 & 0xffffffff) == (v & 0xffffffff)
        }
        Some(Lit::S(s)) => im.get("text").map(|t| t.py_str()).unwrap_or_default().contains(s.as_str()),
    })
}

struct C86 {
    text: J,
    kind: J,
    prio: i64,
    benefit: J,
    avail: Vec<String>,
    byte: bool,
    terms: Vec<J>,
    uses: Vec<Use>,
    rank: usize,
    nlist: usize,
    /// b -> (P, w)
    blocks: Vec<(J, J, J)>,
    pops: Vec<(i64, J)>,
    coloured: Option<(i64, String)>,
    /// (name, avail, benefit, pass-1 prio)
    lost: Vec<(String, Vec<String>, J, Option<i64>)>,
    /// (pop, name, reg, its register, 100*benefit, steered)
    penalised: Vec<(i64, J, J, Option<String>, i64, bool)>,
    removed_by: Option<(i64, String, String)>,
    next: Vec<(String, i64)>,
}

fn analyse86(snap: &J, want: Option<&str>) -> R<Vec<C86>> {
    let mut rn: HashMap<i64, J> = HashMap::new();
    if let Some(J::Obj(m)) = snap.get("regnames") {
        for (k, v) in m {
            let i = k.trim().parse::<i64>().map_err(|_| format!("ValueError: invalid literal for int() with base 10: '{}'", k))?;
            rn.insert(i, v.clone());
        }
    }
    let empty = {
        let mut o = J::obj();
        o.set("grs", J::obj());
        o.set("blocks", J::List(vec![]));
        o
    };
    let p1 = if snap.get("passes").map(|p| p.truthy()).unwrap_or(false) { &key(snap, "passes")?.list()[0] } else { &empty };
    let pops = list(snap.get("pops"));
    let mut ins: Vec<(J, &J)> = vec![];
    for e in list(snap.get("inserts")) {
        if let Some(g) = e.get("gr") {
            if !ins.iter().any(|x| &x.0 == g) {
                ins.push((g.clone(), e));
            }
        }
    }
    let mut fl5: Vec<(J, J)> = vec![];
    for d in list(snap.get("decisions")) {
        if is(d, "t", &J::Str("so".into())) && d.has("fl5") {
            let g = key(d, "gr")?;
            if !fl5.iter().any(|x| &x.0 == g) {
                fl5.push((g.clone(), key(d, "fl5")?.clone()));
            }
        }
    }
    for (g, e) in &ins {
        if let Some(f) = e.get("x").and_then(|x| x.get("fl5")) {
            if !fl5.iter().any(|x| &x.0 == g) {
                fl5.push((g.clone(), f.clone()));
            }
        }
    }
    let ins_of = |g: &J| ins.iter().find(|x| &x.0 == g).map(|x| x.1);
    let all_uses = uses86(snap)?;
    // pass-1 order: prio descending, defOrd descending (InsertInList); immediates have defOrd 0
    let mut rows: Vec<(i64, i64, String, &J)> = vec![];
    let J::Obj(grs) = key(p1, "grs")? else { return Err("AttributeError: 'list' object has no attribute 'items'".into()) };
    for (gr, g) in grs {
        let mut pr = 0;
        for t in list(Some(key(g, "terms")?)) {
            pr += num(key(t, "delta")?)?;
        }
        let de = ins_of(&J::Str(gr.clone())).filter(|e| e.truthy()).and_then(|e| e.get("x")).and_then(|x| x.get("defOrd"))
            .filter(|d| d.truthy()).map(num).transpose()?.unwrap_or(0);
        rows.push((pr, de, gr.clone(), g));
    }
    rows.sort_by_key(|r| (-r.0, -r.1));
    let nm = |g: &J| -> R<String> {
        let mut s = key(g, "name")?.py_str();
        if let Some(im) = g.get("imm").filter(|i| i.truthy()) {
            s += &format!("={}", key(im, "text")?.py_str());
        }
        Ok(s)
    };
    let mut disp: HashMap<String, String> = HashMap::new();
    for r in &rows {
        disp.insert(r.2.clone(), nm(r.3)?);
    }
    let rank: HashMap<&str, usize> = rows.iter().enumerate().map(|(k, r)| (r.2.as_str(), k)).collect();
    let prio1: HashMap<&str, i64> = rows.iter().map(|r| (r.2.as_str(), r.0)).collect();
    let decisions = list(snap.get("decisions"));
    let mut out = vec![];
    for &(pr, _, ref gr, g) in &rows {
        let Some(im) = g.get("imm").filter(|i| i.truthy()) else { continue };
        if let Some(w) = want {
            if im.get("text") != Some(&J::Str(w.to_string())) {
                continue;
            }
        }
        let grj = J::Str(gr.clone());
        let mut mine = vec![];
        for u in &all_uses {
            if matches(im, &u.val)? {
                mine.push(Use { b: u.b.clone(), ln: u.ln.clone(), val: u.val.clone(), tw: u.tw, load: u.load, mem: u.mem });
            }
        }
        let e = ins_of(&grj);
        let f5 = fl5.iter().find(|x| x.0 == grj).map(|x| num(&x.1)).transpose()?.unwrap_or(0);
        let mut my_pops = vec![];
        for p in pops {
            if key(p, "gr")? == &grj && p.get("npass") == Some(&J::Int(1)) {
                my_pops.push(p);
            }
        }
        let dflt = match my_pops.first() {
            Some(p) => key(p, "ben")?.clone(),
            None => J::Null,
        };
        let ben = e.and_then(|e| e.get("ben")).cloned().unwrap_or(dflt);
        let avail = list(e.and_then(|e| e.get("avail"))).iter().map(|r| rname(&rn, r)).collect();
        let mut blocks = vec![];
        for b in list(p1.get("blocks")) {
            blocks.push((key(b, "b")?.clone(), key(b, "P")?.clone(), key(b, "w")?.clone()));
        }
        // the record can be reused for another web after it is retired: only its pops before the first 'remove'
        let mut gone = 1_000_000_000i64;
        for d in decisions {
            if is(d, "gr", &grj) && is(d, "t", &J::Str("remove".into())) {
                gone = gone.min(num(key(d, "after_pop")?)?);
            }
        }
        let mut mp = vec![];
        for p in pops {
            if key(p, "gr")? == &grj && num(key(p, "pop")?)? <= gone {
                mp.push(p);
            }
        }
        let cpops = mp.iter().map(|p| Ok((num(key(p, "pop")?)?, p.get("reg").cloned().unwrap_or(J::Null)))).collect::<R<Vec<_>>>()?;
        let col = mp.iter().find(|p| match p.get("reg") {
            Some(J::Str(r)) => !r.is_empty() && r != "spill/defer" && !r.starts_with("uncol"),
            _ => false,
        });
        let coloured = match col {
            Some(p) => Some((num(key(p, "pop")?)?, key(p, "reg")?.py_str())),
            None => None,
        };
        let mut lost = vec![];
        if let Some(col) = col {
            for n in list(col.get("choice").filter(|c| c.truthy()).and_then(|c| c.get("nbrs"))) {
                let av: Vec<String> = list(n.get("avail")).iter().map(|r| rname(&rn, r)).collect();
                if av.contains(&key(col, "reg")?.py_str()) {
                    let ng = key(n, "gr")?;
                    let dn = key(n, "name")?.py_str();
                    let name = ng.as_str().and_then(|s| disp.get(s)).cloned().unwrap_or(dn);
                    let p1v = ng.as_str().and_then(|s| prio1.get(s)).copied();
                    lost.push((name, av, n.get("ben").cloned().unwrap_or(J::Null), p1v));
                }
            }
        }
        // webs coloured while it was queued that saw its last register as a +100*benefit penalty; "steered": the
        // register was in their own avail set and they took another one that comes later in the order
        let lim = match &coloured {
            Some(c) => c.0,
            None => gone,
        };
        let mut pen = vec![];
        for p in pops {
            if key(p, "gr")? == &grj || num(key(p, "pop")?)? > lim {
                continue;
            }
            let ch = p.get("choice").filter(|c| c.truthy());
            for n in list(ch.and_then(|c| c.get("nbrs"))) {
                let nav = list(n.get("avail"));
                let nb = n.get("ben").filter(|b| b.truthy()).map(num).transpose()?.unwrap_or(0);
                if key(n, "gr")? == &grj && nav.len() == 1 && nb > 0 {
                    let r = nav[0].as_i64().and_then(|i| rn.get(&i)).map(|v| v.py_str());
                    let av: Vec<Option<String>> = list(ch.and_then(|c| c.get("avail"))).iter()
                        .map(|x| x.as_i64().and_then(|i| rn.get(&i)).map(|v| v.py_str())).collect();
                    let preg = p.get("reg").and_then(|x| x.as_str());
                    let st = r.is_some() && av.contains(&r) && match (preg.and_then(|x| REGORDER.iter().position(|y| *y == x)),
                                                                     r.as_deref().and_then(|x| REGORDER.iter().position(|y| *y == x))) {
                        (Some(a), Some(b)) => a > b,
                        _ => false,
                    };
                    pen.push((num(key(p, "pop")?)?, key(p, "name")?.clone(), p.get("reg").cloned().unwrap_or(J::Null), r,
                              100 * num(key(n, "ben")?)?, st));
                }
            }
        }
        // taken off the list: a 'mark nbr' in pass 1 after pop N (UpdateAffectedGlobregs: N took its last register)
        let mut rem = None;
        for d in decisions {
            if is(d, "gr", &grj) && is(d, "t", &J::Str("mark".into())) && is(d, "site", &J::Str("nbr".into()))
                && num(key(d, "after_pop")?)? <= gone {
                rem = Some(num(key(d, "after_pop")?)?);
                break;
            }
        }
        let mut removed_by = None;
        if let (Some(rem), None) = (rem.filter(|r| *r != 0), col) {
            let mut p = None;
            for q in pops {
                if num(key(q, "pop")?)? == rem {
                    p = Some(q);
                    break;
                }
            }
            removed_by = Some(match p {
                Some(p) => (rem, key(p, "name")?.py_str(), p.get("reg").map(|r| r.py_str()).unwrap_or("None".into())),
                None => (rem, "?".into(), "?".into()),
            });
        }
        // below it in the pass-1 list: the webs it pops before
        let rk = rank[gr.as_str()];
        let next = rows[(rk + 1).min(rows.len())..(rk + 4).min(rows.len())].iter().map(|r| Ok((nm(r.3)?, r.0))).collect::<R<Vec<_>>>()?;
        out.push(C86 {
            text: im.get("text").cloned().unwrap_or(J::Null),
            kind: im.get("kind").cloned().unwrap_or(J::Null),
            prio: pr,
            benefit: ben,
            avail,
            byte: f5 & 0x80 != 0,
            terms: list(g.get("terms")).to_vec(),
            uses: mine,
            rank: rk,
            nlist: rows.len(),
            blocks,
            pops: cpops,
            coloured,
            lost,
            penalised: pen,
            removed_by,
            next,
        });
    }
    Ok(out)
}

fn levers86(c: &C86) -> R<Vec<String>> {
    let mut l = vec![];
    let nuse: Vec<&Use> = c.uses.iter().filter(|u| !u.load).collect();
    let nloads = c.uses.iter().filter(|u| u.load).count();
    let byteuses: Vec<&&Use> = nuse.iter().filter(|u| matches!(u.tw, Some(t) if t & 0xfff == 1)).collect();
    let wide: Vec<&&Use> = nuse.iter().filter(|u| matches!(u.tw, Some(t) if t & 0xfff != 1)).collect();
    let blk = |b: &J| c.blocks.iter().rev().find(|x| &x.0 == b).map(|x| (x.1.clone(), x.2.clone()));
    if c.byte && !byteuses.is_empty() {
        let sorted = |v: &[&&Use]| -> R<Vec<J>> {
            let mut s: Vec<J> = vec![];
            for u in v {
                if !s.contains(&u.b) {
                    s.push(u.b.clone());
                }
            }
            if s.len() > 1 && s.iter().any(|x| !matches!(x, J::Int(_))) {
                return Err("TypeError: '<' not supported between instances of 'NoneType' and 'int'".into());
            }
            s.sort_by_key(|x| x.as_i64());
            Ok(s)
        };
        let bl = sorted(&byteuses)?;
        let others = sorted(&wide)?;
        let (mut est, mut exact) = (0i64, true);
        for b in &bl {
            let t = c.terms.iter().find(|t| t.get("b") == Some(b));
            let Some(t) = t else { continue };
            if key(t, "cost")? == &J::Null || others.contains(b) {
                continue;
            }
            let (pp, w) = blk(b).unwrap_or((J::Null, J::Null));
            let wi = w.as_i64().unwrap_or(0);
            let lp = w.truthy() && wi > 1 && others.iter().any(|o| blk(o).map(|x| x.1.as_i64().unwrap_or(0)).unwrap_or(1) >= wi);
            let bi = b.as_i64().unwrap_or(0);
            let d = num(key(t, "delta")?)?;
            let inside = !others.is_empty() && others[0].as_i64().unwrap_or(0) < bi && bi < others[others.len() - 1].as_i64().unwrap_or(0);
            if inside || lp {
                est += -d - (num(&pp)? - 1) * num(&w)?;      // still inside its region: now only live through
            } else {
                est += -d;                                     // the region ends earlier: the blocks between drop out too
                exact = false;
            }
        }
        let pz = match c.penalised.first() {
            Some(p) => format!("{} for {} web(s)", none_or(&p.3), c.penalised.len()),
            None => "nobody".into(),
        };
        l.push(format!("byte: {} byte use(s) in block {} make this web need a byte register (avail {{{}}}). Without them (store \
                        another value, a non-constant, or the other signedness for 128..255 / negative values, immcand.md R2) \
                        it keeps {} use(s) of other widths and needs no byte register; the +100*benefit penalty on {} goes \
                        away; prio {}{:+} ({})",
                       byteuses.len(), bl.iter().map(|b| b.py_str()).collect::<Vec<_>>().join(","), c.avail.join(","), wide.len(), pz,
                       c.prio, est,
                       if exact { format!("about {}", c.prio + est) } else { format!("at most {}: its region also ends earlier", c.prio + est) }));
    }
    if c.benefit != J::Null {
        let b = num(&c.benefit)?;
        if b <= 0 {
            l.push(format!("benefit {} <= 0: never coloured (spilled or deferred at its pop); it still counts in P of every \
                            block that references it", b));
        } else {
            l.push(format!("benefit {} > 0: coloured at its pop if a register is left (a callee-saved register is kept in the \
                            code only at benefit >= 3, CmdPostspill). To make it <= 0, remove uses that carry a memory operand \
                            with a displacement (each is worth w of its block) or move them out of loops", b));
        }
    }
    if nuse.len() == 2 && nloads <= 1 {
        l.push("two uses: with one of them gone (outside loops) the constant is no candidate at all (immcand.md 2.3)".into());
    }
    let last: Vec<_> = c.lost.iter().filter(|x| x.1.len() == 1).collect();
    if !last.is_empty() {
        let reg = &c.coloured.as_ref().unwrap().1;
        let ps: Vec<String> = last.iter().filter_map(|x| x.3.map(|v| v.to_string())).collect();
        l.push(format!("its colouring took {reg}, the last register of {}. For one of them to keep {reg}: the constant must pop \
                        after it (prio {} must fall below {}), or lose the candidacy (benefit <= 0, once-only, or no byte use \
                        if only a byte register is left to it), or a call-crossing web coloured before it must take {reg} (then \
                        it is taken off the list and every use stays an immediate)",
                       last.iter().map(|x| format!("{} (prio {})", x.0, none_or(&x.3))).collect::<Vec<_>>().join(", "), c.prio,
                       if ps.is_empty() { "theirs".to_string() } else { ps.join("/") }));
    }
    let mut pos = vec![];
    for t in &c.terms {
        let d = num(key(t, "delta")?)?;
        if d > 0 {
            pos.push((num(key(t, "b")?)?, d));
        }
    }
    pos.sort_by_key(|t| -t.1);
    if !pos.is_empty() {
        l.push(format!("prio {} is carried by block(s) {}: a use removed there takes that term away and adds -P*w if the block \
                        stays inside its region", c.prio,
                       pos.iter().take(4).map(|t| format!("{} ({:+})", t.0, t.1)).collect::<Vec<_>>().join(", ")));
    }
    Ok(l)
}

fn ljust(s: &str, n: usize) -> String {
    format!("{}{}", s, " ".repeat(n.saturating_sub(s.chars().count())))
}

fn show86(fname: &str, cs: &[C86], p1: &J) -> R<()> {
    let mut so = std::io::stdout().lock();
    let _ = writeln!(so, "{}: {} constant candidate(s)", fname, cs.len());
    let mut bw: Vec<(J, &J)> = vec![];
    for b in list(p1.get("blocks")) {
        bw.push((key(b, "b")?.clone(), b));
    }
    for c in cs {
        let nuse: Vec<&Use> = c.uses.iter().filter(|u| !u.load).collect();
        let mut wd: BTreeMap<String, usize> = BTreeMap::new();
        for u in &nuse {
            *wd.entry(u.tw.map(width).unwrap_or("?".into())).or_default() += 1;
        }
        let refs = wd.iter().map(|(k, v)| format!("{} {}", k, v)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(so, "\n  const {} ({})  prio {} (list position {} of {})  benefit {}  refs {} + {} load(s)  avail at queue {{{}}}{}",
                         c.text.py_str(), c.kind.py_str(), c.prio, c.rank + 1, c.nlist, c.benefit.py_str(),
                         if refs.is_empty() { "?".into() } else { refs }, c.uses.iter().filter(|u| u.load).count(), c.avail.join(","),
                         if c.byte { "  BYTE (fl5 & 0x80)" } else { "" });
        if let Some((p, r)) = &c.coloured {
            let _ = writeln!(so, "    outcome: pop {} -> {}", p, r);
            for (name, av, ben, pr) in &c.lost {
                let _ = writeln!(so, "      took it from {} (pass-1 prio {}, avail then {{{}}}, benefit {}){}", name, none_or(pr), av.join(","),
                                 ben.py_str(), if av.len() == 1 { ": its last register, so it is split or left without one" } else { "" });
            }
        } else if let Some((p, n, r)) = &c.removed_by {
            let _ = writeln!(so, "    outcome: taken off the list when pop {} gave {} {} (its last register): every use stays an immediate", p, n, r);
        } else {
            let s = c.pops.iter().map(|(p, r)| format!("pop {} {}", p, r.py_str())).collect::<Vec<_>>().join(", ");
            let _ = writeln!(so, "    outcome: {}", if s.is_empty() { "never popped".into() } else { s });
        }
        if let Some(p0) = c.penalised.first() {
            let st: Vec<_> = c.penalised.iter().filter(|p| p.5).collect();
            let tail = if st.is_empty() {
                "; none was steered off it (it was not their best register anyway)".to_string()
            } else {
                "; steered off it: ".to_string() + &st.iter().map(|p| format!("pop {} {} -> {}", p.0, p.1.py_str(), p.2.py_str())).collect::<Vec<_>>().join(", ")
            };
            let _ = writeln!(so, "    {} web(s) coloured while it was queued saw {} +{} (its only register, 100*benefit){}", c.penalised.len(),
                             none_or(&p0.3), p0.4, tail);
        }
        let _ = writeln!(so, "    pops before: {}", c.next.iter().map(|n| format!("{} {}", n.0, n.1)).collect::<Vec<_>>().join(", "));
        let _ = writeln!(so, "    uses (block w P | instruction at Color entry):");
        static IR: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let ir = IR.get_or_init(|| regex::Regex::new(r"^I \S+ ").unwrap());
        for u in &c.uses {
            let b = bw.iter().rev().find(|x| x.0 == u.b).map(|x| x.1);
            let g = |k: &str| b.and_then(|b| b.get(k)).map(|v| v.py_str()).unwrap_or("?".into());
            let ins: String = ir.replace(&u.ln, "").chars().take(110).collect();
            let wdt = if u.load { "load".to_string() } else { u.tw.map(width).unwrap_or("?".into()) };
            let mr = if u.load { "" } else if u.mem { "mem" } else { "reg" };
            let _ = writeln!(so, "      {:>4} w={} P={} {} {} {}", u.b.py_str(), g("w"), ljust(&g("P"), 3), ljust(&wdt, 6), ljust(mr, 5), ins);
        }
        let mut ts = vec![];
        for t in &c.terms {
            ts.push(format!("{}:{:+}", num(key(t, "b")?)?, num(key(t, "delta")?)?));
        }
        let _ = writeln!(so, "    prio terms: {}", ts.join(" "));
        for l in levers86(c)? {
            let _ = writeln!(so, "    lever: {}", l);
        }
    }
    Ok(())
}

fn traceback86(msg: &str) -> i32 {
    let _ = std::io::stdout().flush();
    eprintln!("Traceback (most recent call last):\n{}", msg);
    1
}

/// show(snap.get("func", "?"), analyse(snap, want), snap["passes"][0])
fn report86(snap: &J, fname: &str, want: Option<&str>) -> R<()> {
    let cs = analyse86(snap, want)?;
    let p1 = key(snap, "passes")?;
    let p1 = match p1 {
        J::List(l) => l.first().ok_or("IndexError: list index out of range")?,
        J::Obj(_) => return Err("KeyError: 0".into()),
        _ => return Err("TypeError: object is not subscriptable".into()),
    };
    show86(fname, &cs, p1)
}

/// constregs.py main on an x86 build: argv without --c2 / --allow-local
fn run86(mut argv: Vec<String>, b: &c2core::Build) -> i32 {
    let take = |argv: &mut Vec<String>, k: &str| -> R<Option<String>> {
        let Some(i) = argv.iter().position(|a| a == k) else { return Ok(None) };
        let v = argv.get(i + 1).cloned().ok_or("IndexError: list index out of range")?;
        argv.drain(i..i + 2);
        Ok(Some(v))
    };
    let frm = match take(&mut argv, "--from") {
        Ok(v) => v,
        Err(e) => return traceback86(&e),
    };
    let want = match take(&mut argv, "--value") {
        Ok(v) => v,
        Err(e) => return traceback86(&e),
    };
    if let Some(frm) = frm.filter(|f| !f.is_empty()) {
        let text = match std::fs::read(&frm) {
            Ok(t) => String::from_utf8_lossy(&t).to_string(),
            Err(_) => return traceback86(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", trace::cmd::py_repr(&frm))),
        };
        let snap = match trace::pyjson::parse(&text) {
            Ok(j) => j,
            Err(e) => return traceback86(&format!("json.decoder.JSONDecodeError: {}", e)),   // ponytail: not json's message
        };
        let fname = snap.get("func").map(|f| f.py_str()).unwrap_or("?".into());
        return match report86(&snap, &fname, want.as_deref()) {
            Ok(()) => 0,
            Err(e) => traceback86(&e),
        };
    }
    // import c2trace, c2regs, c2il: the regs hooks and the IL spec (a table without them exits here)
    let rhooks = trace::regs::hooks(b);
    let spec = c2core::c2build::hook_spec(b, "il_spec", trace::c2il::SPEC14);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    use il2c::argp::{opt, pos, Parser};
    let ap = Parser {
        prog: "constregs.py",
        usage: HELP86[..HELP86.find("\n\npositional arguments").unwrap()].to_string() + "\n",
        help: HELP86.to_string(),
        args: vec![pos("src"), opt(&["--func"], "func"), opt(&["--keep"], "keep"), opt(&["--export"], "export")],
    };
    let a = ap.parse(&argv);
    let gname = match c2core::c2build::hooks(b, "il_default", true) {
        Some(c2core::c2build::Hooks::List(l)) => match l.into_iter().find(|n| n.contains("Globregs")) {
            Some(n) => n,
            None => return traceback86("IndexError: list index out of range"),
        },
        Some(c2core::c2build::Hooks::Unported) => return traceback86("IndexError: list index out of range"),
        None => "@Globregs@4".into(),
        Some(c2core::c2build::Hooks::Spec(_)) => "@Globregs@4".into(),
    };
    let gi = rhooks.len();
    let mut hooks = rhooks;
    hooks.push(gname + &spec);
    let src = a.get("src").unwrap_or("").to_string();
    let c = trace::driver::Ctx::new();
    // the Python x86 path reads the traced and the original c2.dll first (the Rust driver: "not installed")
    if Path::new(&src).is_file() {
        for p in [c.tbin.join("c2.dll"), c.orig_c2.clone()] {
            if !p.is_file() {
                return traceback86(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", trace::cmd::py_repr(&p.to_string_lossy())));
            }
        }
    }
    // ponytail: untested here (no traced x86 toolchain installed): the code below follows constregs.py line by line
    let t = trace::driver::run_trace(&c, &src, &hooks, &cl, None, a.get("keep"), false, false, None, None);
    let mut so = std::io::stdout();
    if t.rc != 0 {
        let _ = write!(so, "{}", t.out);
    }
    let mut keep: Vec<&str> = vec![];
    let mut gil: indexmap::IndexMap<String, Vec<String>> = indexmap::IndexMap::new();
    let mut cur: Option<String> = None;
    for ln in trace::regs::py_lines(&t.text) {
        if ln.starts_with("E ") && ln.contains('|') {
            let f: Vec<&str> = ln.split('|').next().unwrap().split_whitespace().collect();
            let Some(x) = f.get(3) else { return traceback86("IndexError: list index out of range") };
            let Ok(x) = x.parse::<usize>() else {
                return traceback86(&format!("ValueError: invalid literal for int() with base 10: '{}'", x));
            };
            if x == gi {
                let rest = ln.split_once('|').unwrap().1;
                let name = if rest.contains('"') { rest.split('"').nth(1).unwrap().to_string() } else { "?".into() };
                cur = if gil.contains_key(&name) {
                    None
                } else {
                    gil.insert(name.clone(), vec![]);
                    Some(name)
                };
                continue;
            }
        }
        if ln.starts_with("T ") {
            if let Some(cn) = &cur {
                gil.get_mut(cn).unwrap().push(ln[2..].to_string());
                continue;
            }
        } else {
            cur = None;
        }
        keep.push(ln);
    }
    let func = a.get("func");
    let l = trace::regs::Layout::of(b, false);
    let funcs = trace::regs::parse(&keep.join("\n"), func.unwrap_or(""), &l);
    if funcs.is_empty() {
        let _ = so.flush();
        eprintln!("no function matching {} was register-allocated", func.map(trace::cmd::py_repr).unwrap_or("None".into()));
        return 1;
    }
    for f in &funcs {
        let mut snap = trace::regs::export(f, &l);
        let g = gil.get(&f.name).map(|v| v.iter().filter(|x| x.starts_with("I ")).map(|x| J::Str(x.clone())).collect()).unwrap_or_default();
        snap.set("gil", J::List(g));
        if let Some(e) = a.get("export") {
            let path = if e.contains("%s") {
                let safe: String = regex::Regex::new(r"[^\w@$]+").unwrap().replace_all(&f.name, "_").chars().take(120).collect();
                e.replacen("%s", &safe, 1).replace("%%", "%")
            } else {
                e.to_string()
            };
            let mut txt = trace::pyjson::dumps(&snap, Some(0));
            if cfg!(windows) {
                txt = txt.replace('\n', "\r\n");     // open(path, "w"): text mode
            }
            if let Err(err) = std::fs::write(&path, txt) {
                return traceback86(&format!("OSError: {}: {}", path, err));
            }
            let _ = writeln!(so, "# exported {}", path);
        }
        if !snap.get("passes").map(|p| p.truthy()).unwrap_or(false) {
            continue;
        }
        if let Err(e) = report86(&snap, &f.name, want.as_deref()) {
            return traceback86(&e);
        }
        let _ = writeln!(so);
    }
    t.rc
}
