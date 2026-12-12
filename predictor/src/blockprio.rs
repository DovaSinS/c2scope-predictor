//! r11 item 1: per-block priority for a register pair, and the block edits that flip it.
//!
//! NColor ranks candidates by c2ncol's global priority, a sum of one term per block of the candidate's ranges
//! (`ncolsim::model::prio`): with k uses in block b, `((maxlive + 4) - live(b)) * k * 8 << sh`, else `-(live(b) << sh)`
//! (`sh` = 2 * loop depth). Round 14 (W274, 0x14290f2f0): summing those terms by hand from the doctor's ncol export
//! reproduced every priority exactly and showed that two plain edits each add one live value to the block before the
//! loop, where the 32-bit hole has two uses and the 64-bit hole one: read `count` again inside the if block, and
//! declare the `keys` pointer next to the loop (169/156 -> 153/148 each, both -> 137/140, the game's registers).
//!
//! This module does that sum, finds such edits in the source, models each as `live:B:K` changes, simulates the
//! allocator (ncolsim's own walk) for each edit and each pair of edits, and reports which flip the pair.

use ncolsim::data::{Cand, Rec, State};
use ncolsim::model::{alias, blockof, depth, prio};
use regex::Regex;
use std::collections::BTreeMap;

/// One block's term of a candidate's priority.
#[derive(Clone, Debug, PartialEq)]
pub struct Term {
    pub b: i64,
    pub k: i64,
    pub live: i64,
    pub depth: i64,
    pub term: i64,
}

fn live_of(st: &State, b: i64) -> i64 {
    if b >= 0 && (b as usize) < st.live.len() { st.live[b as usize] } else { 0 }
}

/// The per-block terms of C's priority, summed by block in block order (the same sum as `ncolsim::model::prio`,
/// adjoining ranges in one block included). None for a one-block candidate (its priority is a length) or no ranges.
pub fn terms(c: &Cand, st: &State) -> Option<Vec<Term>> {
    if c.ranges.is_empty() {
        return None;
    }
    let (bf, bl) = (blockof(st, c.first?)?, blockof(st, c.last?)?);
    if bf == bl {
        return None;
    }
    let sh = |b: i64| if st.speed { 2 * depth(st, b) } else { 0 };
    let mut by: BTreeMap<i64, Term> = BTreeMap::new();
    let mut add = |b: i64, k: i64, t: i64| {
        let e = by.entry(b).or_insert(Term { b, k: 0, live: live_of(st, b), depth: depth(st, b), term: 0 });
        e.k += k;
        e.term += t;
    };
    let rg = &c.ranges;
    for (i, &(lo, hi)) in rg.iter().enumerate() {
        let (l, h) = (blockof(st, lo)?, blockof(st, hi)?);
        for b in l..=h {
            let k = c.apps.iter().filter(|&&a| blockof(st, a) == Some(b) && lo <= a && a <= hi).count() as i64;
            let t = if k != 0 { (((st.maxlive + 4) - live_of(st, b)) * k * 8) << sh(b) } else { -(live_of(st, b) << sh(b)) };
            add(b, k, t);
        }
        if i + 1 < rg.len() && blockof(st, hi) == blockof(st, rg[i + 1].0) {
            let b = blockof(st, hi)?;
            add(b, 0, -(live_of(st, b) << sh(b)));
        }
    }
    Some(by.into_values().collect())
}

/// `s25 156 = b2 +80 (1 use, live 13) | b3 -12 | b4..b7 -220 (loop, no use) | b8 +768 (3 uses, live 19, loop)`
pub fn terms_line(name: &str, p: i64, ts: &[Term]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ts.len() {
        let t = &ts[i];
        if t.k == 0 {
            // a run of blocks with no use: one entry
            let mut j = i;
            let mut sum = 0;
            while j < ts.len() && ts[j].k == 0 && ts[j].depth == t.depth && (j == i || ts[j].b == ts[j - 1].b + 1) {
                sum += ts[j].term;
                j += 1;
            }
            let span = if j - i > 1 { format!("b{}..b{}", t.b, ts[j - 1].b) } else { format!("b{}", t.b) };
            parts.push(format!("{} {:+}{}", span, sum, if t.depth > 0 { " (loop, no use)" } else { "" }));
            i = j;
        } else {
            parts.push(format!("b{} {:+} ({} use{}, live {}{})", t.b, t.term, t.k, if t.k == 1 { "" } else { "s" }, t.live, if t.depth > 0 { ", loop" } else { "" }));
            i += 1;
        }
    }
    format!("{} {} = {}", name, p, parts.join(" | "))
}

/// A source edit and the live-count changes it makes per block (the model of the edit).
#[derive(Clone, Debug, PartialEq)]
pub struct BlockEdit {
    /// what to write, in words, naming the source lines
    pub text: String,
    /// (block, +k)
    pub live: Vec<(i64, i64)>,
    /// the rewrite for an automatic try: (function's source text) -> new text, None when not mechanical
    pub rewrite: Option<Rewrite>,
}

/// A mechanical rewrite of the function's text (lines are 0-based in the whole file).
#[derive(Clone, Debug, PartialEq)]
pub enum Rewrite {
    /// move line FROM to before line TO; in lines between (FROM, TO) the word NAME becomes INIT
    MoveDecl { from: usize, to: usize, name: String, init: String },
    /// `T v = E;` at line DECL followed by `if (.. v ..)` at line IF: E goes into the condition, `T v = MEMBER;`
    /// opens the if block (line OPEN is its `{`)
    ReadInBlock { decl: usize, cond: usize, open: usize, name: String, ty: String, init: String, member: String },
}

/// INIT as it can stand in place of a name: a plain operand (`m_keys`, `this->a`, `--m_count`) as is, else in parentheses.
fn plain_or_paren(init: &str) -> String {
    let plain = Regex::new(r"^[-+!~]*[\w.\->\[\]]+$").unwrap().is_match(init.trim()) && !init.contains('*') && !init.contains('&');
    if plain { init.trim().to_string() } else { format!("({})", init.trim()) }
}

/// Does LINE write NAME (`name =`, `name +=`, `++name`, `name--`) or take its address (`&name`)?
fn writes_name(line: &str, name: &str) -> bool {
    let c = code_part(line);
    let n = regex::escape(name);
    Regex::new(&format!(r"\b{n}\s*(?:[-+*/%&|^]|<<|>>)?=[^=]|(?:\+\+|--)\s*{n}\b|\b{n}\s*(?:\+\+|--)|(?:^|[^&\w])&\s*{n}\b")).unwrap().is_match(c)
}

/// The if-block re-read keeps the meaning only when the declaration's value is the member itself after the
/// condition ran: INIT is MEMBER, `--MEMBER` or `++MEMBER` (not `MEMBER - 1`, not `MEMBER--`); NAME is not written
/// in the block and not used after the block closes.
fn read_in_block_ok(lines: &[String], decl: usize, cond: usize, open: usize, name: &str, init: &str, member: &str) -> bool {
    let i = init.trim();
    if !(i == member || i == format!("--{}", member) || i == format!("++{}", member)) {
        return false;
    }
    let w = Regex::new(&format!(r"\b{}\b", regex::escape(name))).unwrap();
    if lines[decl + 1..cond].iter().any(|l| w.is_match(code_part(l))) {
        return false;
    }
    // the block: from OPEN to its matching `}`; then to the end of the enclosing block
    let mut d = 0i64;
    let mut close = None;
    for (k, l) in lines.iter().enumerate().skip(open) {
        for ch in code_part(l).chars() {
            if ch == '{' { d += 1; } else if ch == '}' { d -= 1; }
        }
        if k > open && k > cond && d <= 0 { close = Some(k); break; }
        if k == open && d <= 0 && code_part(l).contains('}') { close = Some(k); break; }
    }
    let Some(close) = close else { return false };
    if lines[open + 1..close].iter().any(|l| writes_name(l, name)) {
        return false;
    }
    let mut d = 0i64;
    for l in &lines[close + 1..] {
        let c = code_part(l);
        if w.is_match(c) {
            return false;
        }
        for ch in c.chars() {
            if ch == '{' { d += 1; } else if ch == '}' { d -= 1; }
        }
        if d < 0 { break; }
    }
    true
}

/// Moving `T* name = INIT;` down past LINES keeps the meaning only when INIT is a plain member path (`m_keys`,
/// `this->a.b`: no call, no operator) and nothing in between writes NAME or the member, takes an address, or calls
/// anything (a call may change the member).
fn move_decl_ok<S: AsRef<str>>(lines: &[S], name: &str, init: &str) -> bool {
    let i = init.trim();
    if !Regex::new(r"^(?:this->)?m?_?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*$").unwrap().is_match(i) || !(i.starts_with("m_") || i.starts_with("this->")) {
        return false;
    }
    let root = i.trim_start_matches("this->").split(|c| c == '.' || c == '-').next().unwrap_or(i).to_string();
    let call = Regex::new(r"[A-Za-z_]\w*\s*\(").unwrap();
    !lines.iter().any(|l| {
        let l = l.as_ref();
        let c = code_part(l);
        writes_name(l, name) || writes_name(l, &root) || call.find_iter(c).any(|m| !["if", "while", "for", "switch", "sizeof", "return"].contains(&m.as_str().trim_end_matches('(').trim()))
    })
}

/// Applies a rewrite to the file text (CRLF kept). None when the lines no longer look as expected.
pub fn apply(text: &str, rw: &Rewrite) -> Option<String> {
    let crlf = text.contains("\r\n");
    let mut lines: Vec<String> = text.replace("\r\n", "\n").split('\n').map(String::from).collect();
    let word = |n: &str| Regex::new(&format!(r"\b{}\b", regex::escape(n))).unwrap();
    match rw {
        Rewrite::MoveDecl { from, to, name, init } => {
            if *from >= lines.len() || *to > lines.len() || from >= to {
                return None;
            }
            let decl = lines[*from].clone();
            let w = word(name);
            if !move_decl_ok(&lines[from + 1..*to].iter().map(|l| l.as_str()).collect::<Vec<_>>(), name, init) {
                return None;
            }
            let put = plain_or_paren(init);
            for l in lines.iter_mut().take(*to).skip(from + 1) {
                *l = w.replace_all(l, put.as_str()).into_owned();
            }
            let indent: String = lines[*to].chars().take_while(|c| c.is_whitespace()).collect();
            lines.insert(*to, format!("{}{}", indent, decl.trim_start()));
            lines.remove(*from);
        }
        Rewrite::ReadInBlock { decl, cond, open, name, ty, init, member } => {
            if *open >= lines.len() || !(decl < cond && cond <= open) {
                return None;
            }
            let w = word(name);
            if w.find_iter(&lines[*cond]).count() != 1 || !read_in_block_ok(&lines, *decl, *cond, *open, name, init, member) {
                return None;
            }
            // `--m_count` goes in as is; an expression with spaces or operators in parentheses
            let put = plain_or_paren(init);
            lines[*cond] = w.replacen(&lines[*cond], 1, put.as_str()).into_owned();
            let next_indent: String = lines.get(open + 1).map(|l| l.chars().take_while(|c| c.is_whitespace()).collect()).unwrap_or_default();
            lines.insert(open + 1, format!("{}{} {} = {};", next_indent, ty, name, member));
            lines.remove(*decl);
        }
    }
    let out = lines.join("\n");
    Some(if crlf { out.replace('\n', "\r\n") } else { out })
}

/// The function's body lines (0-based, inclusive) in TEXT: the definition whose head names FUNC's name token.
pub fn body_span(text: &str, func_token: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let head = Regex::new(&format!(r"(^|[^\w~]){}\s*\(", regex::escape(func_token))).ok()?;
    for (i, l) in lines.iter().enumerate() {
        if !head.is_match(l) || l.trim_end().ends_with(';') || l.trim_start().starts_with("//") {
            continue;
        }
        // the `{` on this line or the next few
        let mut j = i;
        while j < lines.len() && j < i + 4 && !lines[j].contains('{') {
            if lines[j].trim_end().ends_with(';') {
                break;
            }
            j += 1;
        }
        if j >= lines.len() || !lines[j].contains('{') {
            continue;
        }
        let mut d = 0i64;
        for (k, l) in lines.iter().enumerate().skip(j) {
            for ch in code_part(l).chars() {
                if ch == '{' {
                    d += 1;
                } else if ch == '}' {
                    d -= 1;
                    if d == 0 {
                        return Some((j, k));
                    }
                }
            }
        }
    }
    None
}

fn code_part(l: &str) -> &str {
    l.split("//").next().unwrap_or(l)
}

/// The brace depth at the start of each line of [a, b] (relative to the function's `{` line = 0).
fn depths(lines: &[&str], a: usize, b: usize) -> Vec<i64> {
    let mut d = 0i64;
    let mut out = Vec::new();
    for l in &lines[a..=b] {
        out.push(d);
        for ch in code_part(l).chars() {
            if ch == '{' {
                d += 1;
            } else if ch == '}' {
                d -= 1;
            }
        }
    }
    out
}

/// The short source name of a candidate (`count$1` -> `count`); None for temps (`t307`, `s25`) and this.
pub fn src_name(c: &str) -> Option<&str> {
    let n = c.split('$').next()?;
    (c.contains('$') && n != "this" && !n.starts_with("__")).then_some(n)
}

/// Names of the named candidates first set in block B (their first use is there).
fn set_in(cands: &[Cand], st: &State, b: i64) -> Vec<String> {
    cands.iter().filter(|c| c.apps.iter().min().and_then(|&a| blockof(st, a)) == Some(b)).filter_map(|c| src_name(&c.name).map(String::from)).collect()
}

/// Describes block B for a person: `block 2 (where lastKey, lastNode are first set)`.
pub fn block_words(cands: &[Cand], st: &State, b: i64) -> String {
    let set = set_in(cands, st, b);
    let lp = if depth(st, b) > 0 { ", inside the loop" } else { "" };
    if set.is_empty() { format!("block {}{}", b, lp) } else { format!("block {}, where {} {} first set{}", b, set.join(", "), if set.len() == 1 { "is" } else { "are" }, lp) }
}

/// The edits found in the source for the pair X / Y (both multi-block candidates). FUNC_TOKEN: the function's name
/// token in the source (`FUN_14290f2f0`).
pub fn find_edits(rec: &Rec, x: &Cand, y: &Cand, src: &str, func_token: &str) -> Vec<BlockEdit> {
    let st = rec.st();
    let cands = rec.cands.as_deref().unwrap_or(&[]);
    let text = src.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let Some((a, b)) = body_span(&text, func_token) else { return Vec::new() };
    let dep = depths(&lines, a, b);
    let dep_at = |i: usize| dep[i - a];
    // the pair's blocks, and the depth-0 blocks before the first loop block they share (the loop's preheader blocks)
    let blocks = |c: &Cand| -> Vec<i64> {
        let mut v: Vec<i64> = c.ranges.iter().filter_map(|&(lo, hi)| Some((blockof(st, lo)?, blockof(st, hi)?))).flat_map(|(l, h)| l..=h).collect();
        v.sort();
        v.dedup();
        v
    };
    let (bx, by) = (blocks(x), blocks(y));
    let both: Vec<i64> = bx.iter().copied().filter(|b| by.contains(b)).collect();
    let first_loop = both.iter().copied().find(|&b| depth(st, b) > 0);
    let pre: Vec<i64> = both.iter().copied().filter(|&b| depth(st, b) == 0 && first_loop.map_or(false, |l| b < l)).collect();
    // the block before the loop where the edit changes the gap most (a block where both are used)
    let gap_step = |b: i64| -> i64 {
        let mut s2 = st.clone();
        if (b as usize) < s2.live.len() {
            s2.live[b as usize] += 1;
        }
        let g = |st: &State| prio(x, Some(st)).unwrap_or(0) - prio(y, Some(st)).unwrap_or(0);
        g(&s2) - g(st)
    };
    let want_sign = if prio(x, Some(st)).unwrap_or(0) < prio(y, Some(st)).unwrap_or(0) { 1 } else { -1 };
    let best_pre = pre.iter().copied().max_by_key(|&b| (gap_step(b) * want_sign, b));
    // the loop line in the source: the first `while` / `for` / `do` in the body
    let loop_rx = Regex::new(r"^\s*(while|for|do)\b").unwrap();
    let loop_line = (a..=b).find(|&i| loop_rx.is_match(lines[i]));
    let mut out = Vec::new();

    // (1) a pointer local declared in an outer block than the loop, used in the loop: declare it next to the loop
    let ptr_rx = Regex::new(r"^\s*((?:const\s+)?[A-Za-z_][\w:<>]*(?:\s+const)?)\s*\*\s*([A-Za-z_]\w*)\s*=\s*([^;]+);\s*(//.*)?$").unwrap();
    if let (Some(ll), Some(pb)) = (loop_line, best_pre) {
        let loop_end = {
            // the loop's body: to the line where the depth drops back to the loop line's
            let d0 = dep_at(ll);
            (ll + 1..=b).find(|&i| dep_at(i) <= d0 && lines[i].trim_start().starts_with('}')).unwrap_or(b)
        };
        let body_text: String = lines[ll..=loop_end].join("\n");
        for i in a + 1..ll {
            let Some(cap) = ptr_rx.captures(lines[i]) else { continue };
            let (name, init) = (cap[2].to_string(), cap[3].trim().to_string());
            let used_in_loop = Regex::new(&format!(r"\b{}\b", regex::escape(&name))).unwrap().is_match(&body_text);
            if !used_in_loop || dep_at(i) >= dep_at(ll) {
                continue;
            }
            // insert before the run of plain `T x = literal;` lines just above the loop (`int hole = 0;`)
            let lit = Regex::new(r"^\s*[\w:]+\s+\w+\s*=\s*[-\w.]+;\s*(//.*)?$").unwrap();
            let mut to = ll;
            while to > i + 1 && lit.is_match(lines[to - 1]) && dep_at(to - 1) == dep_at(ll) {
                to -= 1;
            }
            // not when the pointer is reassigned or its address taken before the loop (the uses above could not read
            // the initialiser then)
            if !move_decl_ok(&lines[i + 1..to], &name, &init) {
                continue;
            }
            out.push(BlockEdit {
                text: format!("declare `{}` next to the loop: move line {} (`{}`) to line {}, before the loop (into {}); its uses above read `{}` directly",
                    name, i + 1, lines[i].trim(), to + 1, block_words(cands, st, pb), init),
                live: vec![(pb, 1)],
                rewrite: Some(Rewrite::MoveDecl { from: i, to, name, init }),
            });
        }
    }

    // (2) a value set before an if and used in its block: read it again inside the block
    let decl_rx = Regex::new(r"^\s*((?:const\s+)?(?:unsigned\s+)?[A-Za-z_][\w:<>]*)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);\s*(//.*)?$").unwrap();
    let member_rx = Regex::new(r"\b(m_\w+|this->\w+)\b").unwrap();
    for c in cands {
        let Some(v) = src_name(&c.name) else { continue };
        let mut ab: Vec<i64> = c.apps.iter().filter_map(|&t| blockof(st, t)).collect();
        ab.sort();
        ab.dedup();
        let Some(&a_blk) = ab.first() else { continue };
        let Some(&b_blk) = ab.iter().find(|&&bb| bb > a_blk && depth(st, bb) == 0) else { continue };
        // the source: `T v = E;` and an `if (` on the next code line that tests v, its block opening right after
        for i in a + 1..b {
            let Some(cap) = decl_rx.captures(lines[i]) else { continue };
            if &cap[2] != v {
                continue;
            }
            let init = cap[3].trim().to_string();
            let Some(m) = member_rx.find(&init).map(|m| m.as_str().to_string()) else { continue };
            let Some(cond) = (i + 1..b).find(|&j| !lines[j].trim().is_empty()) else { continue };
            if !lines[cond].trim_start().starts_with("if") || !Regex::new(&format!(r"\b{}\b", regex::escape(v))).unwrap().is_match(lines[cond]) {
                continue;
            }
            let Some(open) = (cond..b.min(cond + 2) + 1).find(|&j| lines[j].contains('{')) else { continue };
            let owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            if Regex::new(&format!(r"\b{}\b", regex::escape(v))).unwrap().find_iter(lines[cond]).count() != 1 || !read_in_block_ok(&owned, i, cond, open, v, &init, &m) {
                continue;
            }
            out.push(BlockEdit {
                text: format!("read `{}` again inside the if block: test `{}` in the condition (line {}) and declare `{} {} = {};` as the block's first line (into {}), instead of carrying `{}` from {}",
                    v, init, cond + 1, cap[1].trim(), v, m, block_words(cands, st, b_blk), v, block_words(cands, st, a_blk)),
                live: vec![(a_blk, -1), (b_blk, 1)],
                rewrite: Some(Rewrite::ReadInBlock { decl: i, cond, open, name: v.to_string(), ty: cap[1].trim().to_string(), init, member: m }),
            });
            break;
        }
    }
    out
}

/// The outcome of one model run: X's and Y's registers and priorities, other candidates whose register moved.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub x_reg: Option<String>,
    pub y_reg: Option<String>,
    pub px: i64,
    pub py: i64,
    pub side: Vec<String>,
}

fn reg_of(m: &indexmap::IndexMap<String, Option<&'static str>>, n: &str) -> Option<String> {
    let r = (*m.get(ncolsim::why::short(n))?)?;
    Some(alias(r).unwrap_or(r).to_string())
}

/// Simulates the allocator with LIVE changes (ncolsim's walk, `live:B:K` edits).
pub fn run(rec: &Rec, x: &str, y: &str, live: &[(i64, i64)]) -> Option<Outcome> {
    let mut agg: BTreeMap<i64, i64> = BTreeMap::new();
    live.iter().for_each(|&(b, k)| *agg.entry(b).or_insert(0) += k);
    let edits: Vec<String> = agg.iter().filter(|(_, k)| **k != 0).map(|(b, k)| format!("live:{}:{}", b, k)).collect();
    let base = ncolsim::why::predict(rec, &[], None).ok()?;
    let ps = ncolsim::why::predict(rec, &edits, None).ok()?;
    let st = ps.rec.st();
    let cands = ps.rec.cands.as_deref().unwrap_or(&[]);
    let p = |n: &str| cands.iter().find(|c| c.name == n).and_then(|c| prio(c, Some(st))).unwrap_or(0);
    let mut side = Vec::new();
    for (k, v) in ps.got.iter() {
        if k == ncolsim::why::short(x) || k == ncolsim::why::short(y) {
            continue;
        }
        let was = base.got.get(k).copied().flatten();
        if was != *v {
            side.push(format!("{} {}->{}", k, was.unwrap_or("-"), v.unwrap_or("-")));
        }
    }
    Some(Outcome { x_reg: reg_of(&ps.got, x), y_reg: reg_of(&ps.got, y), px: p(x), py: p(y), side })
}

/// The block report for X (ours MINE, the game WANT) against Y (holds WANT): the terms, the step per live value in
/// the shared block before the loop, and the edits (single, then pairs) with their model outcome. Lines start with
/// `block ` (regwhy keeps them all).
pub fn report(rec: &Rec, x_name: &str, y_name: &str, want: &str, src: &str, func_token: &str) -> Vec<String> {
    let st = rec.st();
    let cands = rec.cands.as_deref().unwrap_or(&[]);
    let (Some(x), Some(y)) = (cands.iter().find(|c| c.name == x_name), cands.iter().find(|c| c.name == y_name)) else { return Vec::new() };
    let (Some(tx), Some(ty)) = (terms(x, st), terms(y, st)) else { return Vec::new() };
    let (px, py) = (prio(x, Some(st)).unwrap_or(0), prio(y, Some(st)).unwrap_or(0));
    let (xs, ys) = (crate::diagnose::short_name(x_name), crate::diagnose::short_name(y_name));
    let mut out = vec![
        format!("block prio (c2ncol prio_terms per block, from the export): {}", terms_line(xs, px, &tx)),
        format!("block prio: {}", terms_line(ys, py, &ty)),
    ];
    let first = if px > py { xs } else { ys };
    out.push(format!("block prio: gap {} ({} is processed first); {} needs to be processed {} {} to get {}", (px - py).abs(), first, xs, if px > py { "after" } else { "before" }, ys, want));
    // where one more live value moves the gap: blocks both use
    let mut steps: Vec<String> = Vec::new();
    for t in &tx {
        let Some(u) = ty.iter().find(|u| u.b == t.b) else { continue };
        if t.k == 0 && u.k == 0 {
            continue;
        }
        let sh = if st.speed { 2 * t.depth } else { 0 };
        let dx = if t.k > 0 { -(8 * t.k) << sh } else { -(1 << sh) };
        let dy = if u.k > 0 { -(8 * u.k) << sh } else { -(1 << sh) };
        if dx != dy {
            steps.push(format!("b{}: {} {:+}, {} {:+} per value ({} uses {} there, {} {})", t.b, xs, dx, ys, dy, xs, t.k, ys, u.k));
        }
    }
    if !steps.is_empty() {
        out.push(format!("block prio: one more value live through a block moves the pair: {}", steps.join("; ")));
    }
    let edits = find_edits(rec, x, y, src, func_token);
    if edits.is_empty() {
        out.push("block edit: no declaration or member read in the source to move into those blocks (the model lever is `live:B:+1`; never a dummy local)".to_string());
        return out;
    }
    let flips = |o: &Outcome| o.x_reg.as_deref() == Some(want) && o.y_reg.as_deref() != Some(want);
    let mut found = false;
    let mut singles: Vec<(usize, Outcome)> = Vec::new();
    for (i, e) in edits.iter().enumerate() {
        if let Some(o) = run(rec, x_name, y_name, &e.live) {
            singles.push((i, o));
        }
    }
    for (i, o) in &singles {
        let e = &edits[*i];
        if flips(o) {
            found = true;
            out.push(format!("block edit (model flips the pair: {} {}, {} {}; priorities {}/{} -> {}/{}{}): {}. Check with --vs.",
                xs, want, ys, o.y_reg.as_deref().unwrap_or("-"), px, py, o.px, o.py, side_words(&o.side), e.text));
        }
    }
    // pairs (two edits together), when no single one flips
    if !found {
        for (n, (i, oi)) in singles.iter().enumerate() {
            for (j, _) in singles.iter().skip(n + 1) {
                let live: Vec<(i64, i64)> = edits[*i].live.iter().chain(edits[*j].live.iter()).copied().collect();
                let Some(o) = run(rec, x_name, y_name, &live) else { continue };
                if flips(&o) {
                    found = true;
                    out.push(format!("block edit pair (model flips the pair only with both: {} {}, {} {}; priorities {}/{} -> each alone {}/{} -> both {}/{}{}): [A] {}; [B] {}. Check with --vs.",
                        xs, want, ys, o.y_reg.as_deref().unwrap_or("-"), px, py, oi.px, oi.py, o.px, o.py, side_words(&o.side), edits[*i].text, edits[*j].text));
                }
            }
        }
    }
    if !found {
        for (i, o) in &singles {
            out.push(format!("block edit (narrows only: {}/{} -> {}/{}): {}", px, py, o.px, o.py, edits[*i].text));
        }
        out.push("block edit: no single edit or pair of the edits found flips the pair in the model".to_string());
    }
    out
}

fn side_words(side: &[String]) -> String {
    if side.is_empty() { "; no other register moves".to_string() } else { format!("; also moves {}", side.iter().take(4).cloned().collect::<Vec<_>>().join(", ")) }
}

/// The edits (with rewrites) that the report found flipping the pair, for `doctor --try` (item 4): each single
/// edit that flips, else each pair that flips (both rewrites, applied in order).
pub fn flipping_rewrites(rec: &Rec, x_name: &str, y_name: &str, want: &str, src: &str, func_token: &str) -> Vec<(String, Vec<Rewrite>)> {
    let cands = rec.cands.as_deref().unwrap_or(&[]);
    let (Some(x), Some(y)) = (cands.iter().find(|c| c.name == x_name), cands.iter().find(|c| c.name == y_name)) else { return Vec::new() };
    let edits = find_edits(rec, x, y, src, func_token);
    let flips = |live: &[(i64, i64)]| run(rec, x_name, y_name, live).map_or(false, |o| o.x_reg.as_deref() == Some(want) && o.y_reg.as_deref() != Some(want));
    let mut out = Vec::new();
    for e in &edits {
        if let (true, Some(rw)) = (flips(&e.live), e.rewrite.clone()) {
            out.push((e.text.clone(), vec![rw]));
        }
    }
    if out.is_empty() {
        for i in 0..edits.len() {
            for j in i + 1..edits.len() {
                let live: Vec<(i64, i64)> = edits[i].live.iter().chain(edits[j].live.iter()).copied().collect();
                if let (true, Some(a), Some(b)) = (flips(&live), edits[i].rewrite.clone(), edits[j].rewrite.clone()) {
                    // the later lines first, so the earlier rewrite's line numbers stay right
                    let (first, second) = if line_of(&a) > line_of(&b) { (a, b) } else { (b, a) };
                    out.push((format!("{} + {}", edits[i].text, edits[j].text), vec![first, second]));
                }
            }
        }
    }
    out
}

fn line_of(r: &Rewrite) -> usize {
    match r {
        Rewrite::MoveDecl { from, .. } => *from,
        Rewrite::ReadInBlock { decl, .. } => *decl,
    }
}
