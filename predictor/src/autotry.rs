//! r11 item 4: `doctor --try` writes its own shape tries.
//!
//! Round 14: `--try` only replayed hint files a worker wrote (`tN.hintK.cpp`); every worker wrote them by hand from the
//! leads. Here the leads that name source lines become files beside SRC (`tN.autoK.cpp`): the order stage's statement
//! moves (`move:6<1 [6=t.cpp:40, 1=t.cpp:38]`), the statement swaps before an order STOP (item 9), and the block edits
//! that flip a register pair in the model (item 1). Only whole one-line statements move, and only past lines they do
//! not depend on (a declaration stays above its uses, a write stays on its side of a read); the checker judges the rest.

use regex::Regex;
use std::sync::OnceLock;

fn ident_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"[A-Za-z_]\w*").unwrap())
}

const KEYWORDS: [&str; 24] = ["return", "if", "else", "for", "while", "do", "switch", "case", "break", "continue", "goto", "default",
    "int", "unsigned", "float", "double", "char", "bool", "const", "auto", "long", "short", "void", "static"];

fn code(l: &str) -> &str {
    l.split("//").next().unwrap_or(l).trim()
}

/// A whole one-line statement that may move: ends with `;`, no braces, no control word, no label.
pub fn stmt_ok(l: &str) -> bool {
    let c = code(l);
    if !c.ends_with(';') || c.contains('{') || c.contains('}') || c.ends_with(":;") {
        return false;
    }
    let first = ident_rx().find(c).map(|m| m.as_str()).unwrap_or("");
    !matches!(first, "return" | "if" | "else" | "for" | "while" | "do" | "switch" | "case" | "break" | "continue" | "goto" | "default" | "throw")
}

/// The name a line declares (`float fInv = ...;` -> fInv), if it is a declaration.
pub fn decl_name(l: &str) -> Option<String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"^(?:const\s+|unsigned\s+|static\s+)*[A-Za-z_][\w:<>,\s]*?[\s\*&]+([A-Za-z_]\w*)\s*(?:=|\(|\{|;|\[)").unwrap());
    let c = code(l);
    let cap = rx.captures(c)?;
    // `a = b;`, `x.y = z;`: an assignment, not a declaration (the type part must be a name followed by a name)
    let head = &c[..cap.get(1)?.start()];
    if head.trim().is_empty() || head.contains('=') || head.contains('.') || head.contains("->") || head.contains('(') {
        return None;
    }
    Some(cap[1].to_string())
}

/// The names a statement writes: the declared name, or the names left of its first `=` (not `==`), `++x`, `x--`.
fn writes(l: &str) -> Vec<String> {
    let c = code(l);
    let mut w: Vec<String> = Vec::new();
    if let Some(d) = decl_name(l) {
        w.push(d);
        return w;
    }
    let b = c.as_bytes();
    let mut eq = None;
    for i in 0..b.len() {
        if b[i] == b'=' && !(i + 1 < b.len() && b[i + 1] == b'=') && !(i > 0 && matches!(b[i - 1], b'=' | b'!' | b'<' | b'>')) {
            eq = Some(i);
            break;
        }
    }
    if let Some(i) = eq {
        // the base name on the left (`a[i] = ..` writes a, `p->x = ..` writes p's object: p)
        if let Some(m) = ident_rx().find(&c[..i]) {
            w.push(m.as_str().to_string());
        }
    }
    for m in Regex::new(r"(\+\+|--)\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(\+\+|--)").unwrap().captures_iter(c) {
        if let Some(n) = m.get(2).or_else(|| m.get(3)) {
            w.push(n.as_str().to_string());
        }
    }
    w
}

fn names(l: &str) -> Vec<String> {
    ident_rx().find_iter(code(l)).map(|m| m.as_str().to_string()).filter(|n| !KEYWORDS.contains(&n.as_str())).collect()
}

/// Calls that touch no memory and have no side effects: a statement calling only these may still move.
const PURE_CALLS: [&str; 30] = ["sqrtf", "sqrt", "fabsf", "fabs", "abs", "sinf", "cosf", "sin", "cos", "tanf", "atan2f", "atan2",
    "floorf", "ceilf", "floor", "ceil", "fminf", "fmaxf", "min", "max", "sizeof", "static_cast", "reinterpret_cast", "const_cast",
    "_mm_set1_ps", "_mm_mul_ps", "_mm_add_ps", "_mm_sub_ps", "_mm_sqrt_ps", "_mm_rsqrt_ps"];

/// What the function's text tells about its names: the locals declared in it by value (not references), and which of
/// them escape (their address is taken, or a reference or an opaque call may hold them).
pub struct Scope {
    locals: std::collections::HashSet<String>,
    escaped: std::collections::HashSet<String>,
}

pub fn scope_of(text: &str) -> Scope {
    let mut locals = std::collections::HashSet::new();
    let mut refs = std::collections::HashSet::new();
    for l in text.lines() {
        if let Some(n) = decl_name(l) {
            let c = code(l);
            let head = &c[..c.find(n.as_str()).unwrap_or(0)];
            if head.contains('&') {
                refs.insert(n);
            } else if !ctor_decl(l) {
                locals.insert(n);
            }
        }
    }
    let mut escaped = std::collections::HashSet::new();
    for n in &locals {
        let e = regex::escape(n);
        // `&x` (not `&&x`), `T& r = x;`, or passed to a call that is not pure
        let addr = Regex::new(&format!(r"(?:^|[^&\w])&\s*{}\b", e)).unwrap();
        let bound = Regex::new(&format!(r"&\s*[A-Za-z_]\w*\s*=\s*{}\s*;", e)).unwrap();
        let passed = Regex::new(&format!(r"([A-Za-z_]\w*)\s*\([^;]*\b{}\b", e)).unwrap();
        let by_call = text.lines().any(|l| passed.captures_iter(code(l)).any(|c| !PURE_CALLS.contains(&&c[1]) && !KEYWORDS.contains(&&c[1]) && !["if", "while", "for", "switch", "return"].contains(&&c[1])));
        if text.lines().any(|l| addr.is_match(code(l)) || bound.is_match(code(l))) || by_call {
            escaped.insert(n.clone());
        }
    }
    let _ = refs;
    Scope { locals, escaped }
}

/// `T name(args);` / `T name{args};` with a class type: a constructor runs (a scope lock, a guard): never moved.
fn ctor_decl(l: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"^(?:const\s+)?[A-Za-z_][\w:<>,]*\s+[A-Za-z_]\w*\s*[\(\{]").unwrap());
    let c = code(l);
    rx.is_match(c) && !c.contains('=') && !KEYWORDS.contains(&ident_rx().find(c).map(|m| m.as_str()).unwrap_or(""))
}

/// A statement whose effects the text does not show: a call to anything but a pure math function, a constructor
/// declaration (scope guard), a macro-like ALL_CAPS statement, `new` / `delete`.
fn opaque(l: &str) -> bool {
    let c = code(l);
    if ctor_decl(l) {
        return true;
    }
    static CALL: OnceLock<Regex> = OnceLock::new();
    let call = CALL.get_or_init(|| Regex::new(r"([A-Za-z_][\w:]*)\s*(?:<[^;()]*>)?\s*\(").unwrap());
    if call.captures_iter(c).any(|m| { let f = m[1].rsplit("::").next().unwrap_or(""); !PURE_CALLS.contains(&f) && !KEYWORDS.contains(&f) }) {
        return true;
    }
    let first = ident_rx().find(c).map(|m| m.as_str()).unwrap_or("");
    if first.len() > 1 && first.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_' || ch.is_ascii_digit()) && first.chars().any(|ch| ch.is_ascii_uppercase()) {
        return true;
    }
    names(l).iter().any(|n| n == "new" || n == "delete")
}

/// The names a statement uses that are plain, non-escaping locals of the function (registers, not memory).
fn private_name(n: &str, sc: &Scope) -> bool {
    sc.locals.contains(n) && !sc.escaped.contains(n)
}

/// Does the statement read or write anything that may be memory: a deref, `->`, `.`, `[ ]`, or a name that is not a
/// private local (a member read without `this->`, a global, a parameter, a reference)?
fn touches_memory(l: &str, sc: &Scope) -> bool {
    let c = code(l);
    let decl = decl_name(l);
    if c.contains("->") || c.contains('[') || Regex::new(r"[\w\)\]]\s*\.\s*[A-Za-z_]").unwrap().is_match(c) {
        return true;
    }
    // `*p` as a deref (not a multiplication or a pointer type: only after an operator, `(`, `,` or at the start)
    if Regex::new(r"(?:^|[=(,!+\-/%<>&|^~?:])\s*\*\s*[A-Za-z_(]").unwrap().is_match(c) {
        return true;
    }
    let type_words: Vec<String> = match &decl {
        Some(d) => ident_rx().find_iter(&c[..c.find(d.as_str()).unwrap_or(0)]).map(|m| m.as_str().to_string()).collect(),
        None => Vec::new(),
    };
    names(l).iter().any(|n| !private_name(n, sc) && Some(n) != decl.as_ref() && !type_words.contains(n) && !PURE_CALLS.contains(&n.as_str())
        && !n.chars().next().map_or(false, |ch| ch.is_ascii_digit()) && !["true", "false", "nullptr", "NULL", "f"].contains(&n.as_str()))
}

/// Does it write memory: a store through a pointer / member / array, a write to a name that is not a private local,
/// or an opaque call?
fn writes_memory(l: &str, sc: &Scope) -> bool {
    if opaque(l) {
        return true;
    }
    let c = code(l);
    if decl_name(l).is_some() {
        return false;
    }
    let lhs = c.split('=').next().unwrap_or("");
    let assign = c.contains('=') && !c.contains("==");
    if assign && (lhs.contains('[') || lhs.contains("->") || lhs.contains('.') || lhs.trim_start().starts_with('*')) {
        return true;
    }
    writes(l).iter().any(|w| !private_name(w, sc))
}

/// May line A and line B change order? Neither declares or writes a name the other uses; a statement with effects
/// the text does not show (a call, a guard, a macro) keeps its place against anything but private locals; a write to
/// memory keeps its place against any other memory access (aliasing: references, pointers, members without `this->`).
fn independent(a: &str, b: &str, sc: &Scope) -> bool {
    let (wa, wb) = (writes(a), writes(b));
    let (na, nb) = (names(a), names(b));
    if wa.iter().any(|w| nb.contains(w)) || wb.iter().any(|w| na.contains(w)) {
        return false;
    }
    let (oa, ob) = (opaque(a), opaque(b));
    if (oa && (ob || touches_memory(b, sc) || nb.iter().any(|n| na.contains(n))))
        || (ob && (touches_memory(a, sc) || na.iter().any(|n| nb.contains(n))))
    {
        return false;
    }
    let (ma, mb) = (writes_memory(a, sc), writes_memory(b, sc));
    if (ma && (touches_memory(b, sc) || mb)) || (mb && touches_memory(a, sc)) {
        return false;
    }
    true
}

/// Moves line FROM (0-based) to just before line TO (TO may be above or below), when it is a whole statement, every
/// line it crosses is too, all in one block, and it is independent of each. The new text (CRLF kept) or None.
pub fn move_line(text: &str, from: usize, to: usize) -> Option<String> {
    let crlf = text.contains("\r\n");
    let mut lines: Vec<String> = text.replace("\r\n", "\n").split('\n').map(String::from).collect();
    if from >= lines.len() || to > lines.len() || to == from || to == from + 1 {
        return None;
    }
    let crossed: Vec<usize> = if to < from { (to..from).collect() } else { (from + 1..to).collect() };
    let ind = |l: &str| l.len() - l.trim_start().len();
    if !stmt_ok(&lines[from]) || crossed.iter().any(|&i| !(stmt_ok(&lines[i]) || lines[i].trim().is_empty()) || (!lines[i].trim().is_empty() && ind(&lines[i]) != ind(&lines[from]))) {
        return None;
    }
    let sc = scope_of(text);
    if crossed.iter().any(|&i| !lines[i].trim().is_empty() && !independent(&lines[from], &lines[i], &sc)) {
        return None;
    }
    let l = lines.remove(from);
    let at = if to > from { to - 1 } else { to };
    lines.insert(at, l);
    let out = lines.join("\n");
    Some(if crlf { out.replace('\n', "\r\n") } else { out })
}

/// The statement swaps around source line LINE (1-based): with the statement above and the one below, where allowed.
/// (0-based first line of the pair, the new text).
pub fn swaps_around(text: &str, line: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let l0 = line.saturating_sub(1);
    // with the previous non-empty line, and with the next
    let lines: Vec<&str> = text.split('\n').collect();
    if l0 >= lines.len() {
        return out;
    }
    let prev = (0..l0).rev().find(|&i| !lines[i].trim().is_empty());
    let next = (l0 + 1..lines.len()).find(|&i| !lines[i].trim().is_empty());
    if let Some(p) = prev {
        if let Some(t) = move_line(text, l0, p) {
            out.push((p, t));
        }
    }
    if let Some(n) = next {
        if let Some(t) = move_line(text, n, l0) {
            out.push((l0, t));
        }
    }
    out
}

/// `region 1 move:6<1 [6=t64.cpp:40 (1 places), 1=t64.cpp:38 (1 places)]` -> (line of the node to move, line to put
/// it before or after, before?) with lines 1-based. None when a node has no line or both are the same line.
pub fn parse_move(m: &str) -> Option<(usize, usize, bool)> {
    let rx = Regex::new(r"move:(\d+)([<>])(\d+)\s*\[(.*)\]").unwrap();
    let c = rx.captures(m)?;
    let line_of = |n: &str| -> Option<usize> {
        Regex::new(&format!(r"(?:^|, ){}=[^:,\]]+:(\d+)", regex::escape(n))).ok()?.captures(&c[4])?.get(1)?.as_str().parse().ok()
    };
    let (a, b) = (line_of(&c[1])?, line_of(&c[3])?);
    (a != b).then_some((a, b, &c[2] == "<"))
}

/// The text with the move applied: node line A before (or after) node line B.
pub fn apply_move(text: &str, a: usize, b: usize, before: bool) -> Option<String> {
    let (a0, b0) = (a.checked_sub(1)?, b.checked_sub(1)?);
    if before { move_line(text, a0, b0) } else { move_line(text, a0, b0 + 1) }
}

/// The automatic tries already beside SRC: `STEM.autoN.cpp` (N a number) with their text and, when built, the rows
/// of `STEM.autoN.cpp.full`. Nothing else is touched (a file a person named `STEM.auto_mine.cpp` is theirs).
pub fn existing_autos(dir: &std::path::Path, stem: &str) -> Vec<(usize, std::path::PathBuf, String, Option<usize>)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let Some(k) = n.strip_prefix(&format!("{}.auto", stem)).and_then(|r| r.strip_suffix(".cpp")).and_then(|d| d.parse::<usize>().ok()) else { continue };
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let rows = std::fs::read_to_string(format!("{}.full", e.path().display())).ok()
            .map(|t| if t.starts_with("# MATCH") { 0 } else { t.lines().filter(|l| l.starts_with('!')).count() });
        out.push((k, e.path(), text, rows));
    }
    out.sort_by_key(|x| x.0);
    out
}

/// Same source text, ignoring line-end style and trailing blanks.
pub fn same_text(a: &str, b: &str) -> bool {
    let norm = |t: &str| t.replace("\r\n", "\n").lines().map(str::trim_end).collect::<Vec<_>>().join("\n").trim_end().to_string();
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 0x1424c93a0 (W273): v1 had the root first; the reciprocal written before it was the fix (k2 = MATCH)
    const V1: &str = "    if (fDisc > 0.0f)\n    {\n        float fRoot = sqrtf(fDisc);\n        float fInv = 1.0f / (2.0f * fA);\n        arfRetTOI = (-fB - fRoot) * fInv;\n        arfRetTOE = (fRoot - fB) * fInv;\n        return 2;\n    }\n";

    #[test]
    fn swap_gives_the_reciprocal_first_and_keeps_uses_below_decls() {
        let s = swaps_around(V1, 4); // fInv's line
        assert_eq!(s.len(), 1, "fInv can go above fRoot only (the line below uses fInv): {:?}", s);
        assert!(s[0].1.contains("float fInv = 1.0f / (2.0f * fA);\n        float fRoot = sqrtf(fDisc);"), "{}", s[0].1);
        // fRoot's line: below fInv is allowed (same swap), above the `{` is not
        assert_eq!(swaps_around(V1, 3).len(), 1);
    }

    #[test]
    fn moves_keep_dependencies_and_memory_order() {
        let t = "    int a = m_x;\n    int b = a + 1;\n    p->y = 3;\n    int c = p->z;\n";
        assert!(move_line(t, 1, 0).is_none(), "b uses a");
        assert!(move_line(t, 3, 2).is_none(), "a load past a store through memory");
        assert!(move_line(t, 2, 1).is_some(), "a store past a plain local");
        assert_eq!(decl_name("    float* keys = m_keys;"), Some("keys".into()));
        assert_eq!(decl_name("    cost = keys[0];"), None);
        assert_eq!(decl_name("    T first = m_nodes[0];"), Some("first".into()));
    }

    #[test]
    fn order_move_lines_are_read_from_the_lead() {
        assert_eq!(parse_move("region 1 move:6<1 [6=t64.cpp:40 (1 places), 1=t64.cpp:38 (1 places)]"), Some((40, 38, true)));
        assert_eq!(parse_move("region 7 move:6>1 [6=t.cpp:12 (1 places), 1=t.cpp:12 (1 places)]"), None);
        assert_eq!(parse_move("region 2 move:3<2"), None);
    }
}
