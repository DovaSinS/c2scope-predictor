//! r11 item 2: the bucket what-if inside doctor.
//!
//! NColor sorts its candidates into six lists before the priority sort: aggregates (0 local, 1 not) first, then ints
//! (2 local, 3 not), then constants (`ncolsim::model::order_of_st`). Round 14 (W277, 0x140191c10): `ncolsim whatif`
//! with `bucket:pItems$1=1` on W275's export predicted the game's three registers exactly (cursor web rbx, lock rdi,
//! context rsi), and a one-member struct for the clear cursor matched on the first compile. `bucket:X=global` keeps the
//! class (an int stays an int), so only list numbers change anything.
//!
//! Here the register rotation is read from the .full (every row's register pairs, ours -> game, by majority), the
//! values in a rotated register are tried in list 1 and list 3, and a what-if that gives every rotated value its game
//! register (and moves nothing else) is printed as a model term only (never an edit: a struct made just to change the
//! list steers the compiler; user 2026-12-09). It tells the worker the gap is the value's type or scope, to check in
//! the PDB locals and the SDK.

use crate::c2route::reg64;
use ncolsim::data::Rec;
use ncolsim::model::alias;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn reg_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"\b(r[a-ds][xi]|r[sb]p|e[a-ds][xi]|e[sb]p|[a-d][lx]|[sd]il|[sb]pl|r(?:[89]|1[0-5])[dwb]?|xmm\d+)\b").unwrap())
}

/// (skeleton with registers as `R`, the registers in order, 64-bit names)
fn regs_of(row: &str) -> (String, Vec<String>) {
    let rx = reg_rx();
    let regs: Vec<String> = rx.find_iter(row).map(|m| reg64(m.as_str()).unwrap_or_else(|| m.as_str().to_string())).collect();
    (rx.replace_all(row, "R").into_owned(), regs)
}

/// The register rotation of a .full (`! +0x37  lea rdi, [r14 + 0x3c] | lea rbx, [r14 + 0x3c]`): for each of our
/// registers, the game register it lines up with most often over all rows whose shapes agree (identical rows count
/// too, so a register that only once lines up with another stays itself). Only the registers that move: ours -> game.
pub fn rotation(lines: &[String]) -> BTreeMap<String, String> {
    let mut count: BTreeMap<(String, String), usize> = BTreeMap::new();
    for l in lines {
        let body = l.trim_start_matches(['!', ' ']).trim_start();
        let Some(body) = body.strip_prefix("+0x").and_then(|b| b.split_once(char::is_whitespace)).map(|x| x.1) else { continue };
        let Some((g, o)) = body.split_once('|') else { continue };
        let (g, o) = (g.trim(), o.trim());
        // the prologue's and epilogue's saves (`push rdi`, `mov [rsp + 0x18], rsi`) pair each register with itself
        // whatever the body does: left out
        if g.is_empty() || o.is_empty() || g.contains("rsp") || o.contains("rsp") || g.starts_with("push") || g.starts_with("pop") {
            continue;
        }
        let ((sg, rg), (so, ro)) = (regs_of(g), regs_of(o));
        if sg != so || rg.len() != ro.len() {
            continue;
        }
        for (a, b) in ro.iter().zip(rg.iter()) {
            if a == "rsp" || b == "rsp" {
                continue;
            }
            *count.entry((a.clone(), b.clone())).or_insert(0) += 1;
        }
    }
    let mut best: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for ((o, g), n) in count {
        let e = best.entry(o).or_insert((String::new(), 0));
        if n > e.1 {
            *e = (g, n);
        }
    }
    best.into_iter().filter(|(o, (g, _))| o != g && !g.is_empty()).map(|(o, (g, _))| (o, g)).collect()
}

/// What a list change means, as a MODEL fact only (user 2026-12-09: "model only"). Wrapping a value in a struct,
/// unwrapping it or moving it into one block just to change its allocation list steers the compiler: never advise it.
fn hint_for(v: &str, list: i64) -> String {
    let what = match list {
        0 | 1 => "with the aggregates (a struct or class value)",
        2 => "with the locals used in one block",
        _ => "with the plain ints and pointers",
    };
    format!("the model allocates `{}` {} in the game. NOT an edit to make: only the value's real type or scope (PDB locals, SDK or header text) can put it there; never wrap, unwrap or move a value to change its list", v, what)
}

/// The bucket what-if lines for REC against the rotation ROT (ours -> game): `bucket what-if: ...`. Each value that a
/// rotated register holds in the model is tried in list 1 and list 3 (MAX values, named ones first).
pub fn report(rec: &Rec, rot: &BTreeMap<String, String>, max: usize) -> Vec<String> {
    if rot.is_empty() {
        return Vec::new();
    }
    let Ok(base) = ncolsim::why::predict(rec, &[], None) else { return Vec::new() };
    let cands = rec.cands.as_deref().unwrap_or(&[]);
    let lists = ncolsim::why::lists_of(rec, cands);
    let norm = |r: &str| reg64(alias(r).unwrap_or(r)).unwrap_or_else(|| alias(r).unwrap_or(r).to_string());
    // the values in a rotated register and the register the game gives them
    let mut want: Vec<(String, String, String)> = Vec::new(); // (short name, ours, game)
    for (k, v) in base.got.iter() {
        let Some(r) = v else { continue };
        let r = norm(r);
        if let Some(g) = rot.get(&r) {
            want.push((k.clone(), r, g.clone()));
        }
    }
    if want.is_empty() {
        return Vec::new();
    }
    // the got map's key for a compiler-made `$S2$1` is ncolsim's empty short name: a compiler value, not a name
    let named = |n: &str| !n.is_empty() && ncolsim::why::named(n);
    want.sort_by_key(|w| (!named(&w.0), w.0.clone()));
    let score = |got: &indexmap::IndexMap<String, Option<&'static str>>| -> (usize, Vec<String>) {
        let ok = want.iter().filter(|w| got.get(&w.0).copied().flatten().map(|r| norm(r)) == Some(w.2.clone())).count();
        let side: Vec<String> = got.iter().filter(|(k, _)| !want.iter().any(|w| &w.0 == *k))
            .filter(|(k, v)| base.got.get(*k).copied().flatten() != **v)
            .map(|(k, v)| format!("{} {}->{}", k, base.got.get(k).copied().flatten().unwrap_or("-"), v.unwrap_or("-"))).collect();
        (ok, side)
    };
    let full_name = |s: &str| cands.iter().find(|c| ncolsim::why::short(&c.name) == s).map(|c| c.name.clone()).unwrap_or_else(|| s.to_string());
    let mut out = vec![format!("bucket what-if: rotation ours -> game {}; values there: {} (list numbers: 1 = aggregates, first; 3 = ints; `=global` keeps the class and changes nothing)",
        rot.iter().map(|(o, g)| format!("{}->{}", o, g)).collect::<Vec<_>>().join(" "),
        want.iter().map(|w| format!("{} {}->{}", if w.0.is_empty() { "(a $ compiler value)" } else { w.0.as_str() }, w.1, w.2)).collect::<Vec<_>>().join(", "))];
    let mut hits = Vec::new();
    let mut partial: Option<(usize, String)> = None;
    // only named values: a compiler temp has no declaration to wrap or unwrap
    for w in want.iter().filter(|w| named(&w.0)).take(max) {
        let fname = full_name(&w.0);
        let cur = lists.get(&fname).copied().unwrap_or(3);
        for list in [1i64, 3] {
            if list == cur {
                continue;
            }
            let e = format!("bucket:{}={}", fname, list);
            let Ok(ps) = ncolsim::why::predict(rec, &[e.clone()], None) else { continue };
            let (ok, side) = score(&ps.got);
            if ok == want.len() && side.is_empty() {
                hits.push(format!("model term (bucket what-if): `{}` gives every rotated value its game register ({}), nothing else moves: {}.",
                    e, want.iter().map(|w| format!("{} {}", w.0, w.2)).collect::<Vec<_>>().join(", "), hint_for(ncolsim::why::short(&fname).split('$').next().unwrap_or(&fname), list)));
            } else if ok > partial.as_ref().map_or(0, |p| p.0) {
                partial = Some((ok, format!("bucket what-if (partial): `{}` gives {} of {} rotated values their game register{}", e, ok, want.len(),
                    if side.is_empty() { String::new() } else { format!("; also moves {}", side.iter().take(3).cloned().collect::<Vec<_>>().join(", ")) })));
            }
        }
    }
    if hits.is_empty() {
        out.push(partial.map(|p| p.1).unwrap_or_else(|| "bucket what-if: no list change of one value gives the game's registers".to_string()));
    } else {
        out.extend(hits);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn rotation_reads_the_three_register_swap() {
        let l = |s: &str| s.to_string();
        let lines = vec![
            l("! +0x0037  lea rdi, [r14 + 0x3c]                    | lea rbx, [r14 + 0x3c]"),
            l("! +0x003b  mov ebx, r15d                            | mov esi, r15d"),
            l("! +0x003e  mov esi, dword ptr [r12]                 | mov edi, dword ptr [r12]"),
            l("! +0x007b  cmp dword ptr [r14 + 0x50], ebx          | cmp dword ptr [r14 + 0x50], r15d"),
            l("! +0x009d  inc ebx                                  | inc esi"),
            l("  +0x00a0  mov r15d, 1                              | mov r15d, 1"),
            l("  +0x0002  push rdi                                 | push rdi"),
            l("  +0x0004  mov qword ptr [rsp + 0x18], rdi          | mov qword ptr [rsp + 0x18], rdi"),
            l("! +0x00de  test rdi, rdi                            | test rbx, rbx"),
        ];
        let r = super::rotation(&lines);
        let v: Vec<(&str, &str)> = r.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert_eq!(v, [("rbx", "rdi"), ("rdi", "rsi"), ("rsi", "rbx")], "r15 lines up with itself more often than with rbx");
    }
}
