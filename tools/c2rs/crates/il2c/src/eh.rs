//! tools/il2c_lift.py's EH writers: eh_tidy, eh_unit (subobject states on a global or `this`), eh_local,
//! eh_local_inline, eh_new, eh_placement, eh_try, and their helpers.

use crate::il2c::Emitter;
use crate::lift::CallInfo;
use crate::unit::{drop_dead, heads, pure, rx};
use crate::{py_strip, re};
use lift2il::py::{raise, unsup};
use lift2il::Lifter;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const DECL: &str = r"^    (?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64)\*? (t\d+|v_l\d+);$";

fn decl_name(l: &str) -> Option<String> {
    re!(r"^    (?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64)\*? (t\d+|v_l\d+);$").captures(l).map(|c| c[1].to_string())
}
fn dn(l: &str) -> String {
    decl_name(l).unwrap_or_else(|| raise("AttributeError", "'NoneType' object has no attribute 'group'"))
}
fn has(p: &str, s: &str) -> bool {
    rx(p).is_match(s)
}
fn count(p: &str, s: &str) -> usize {
    rx(p).find_iter(s).count()
}
fn subl(p: &str, lit: &str, s: &str) -> String {
    rx(p).replace_all(s, regex::NoExpand(lit)).to_string()
}
fn w(t: &str) -> String {
    format!(r"\b{}\b", t)
}
fn ind(l: &str) -> usize {
    l.len() - l.trim_start().len()
}
fn nonblank(v: &[String]) -> bool {
    v.iter().any(|l| !py_strip(l).is_empty())
}
fn temps_in(seg: &[String]) -> BTreeSet<String> {
    re!(r"\b(t\d+|v_l\d+)\b").captures_iter(&seg.join("\n")).map(|c| c[1].to_string()).collect()
}
fn head(em: &Emitter) -> Vec<String> {
    heads(em, false, true)
}
fn unpack2(v: Vec<usize>) -> (usize, usize) {
    if v.len() != 2 {
        raise("ValueError", if v.len() < 2 { format!("not enough values to unpack (expected 2, got {})", v.len()) } else { "too many values to unpack (expected 2)".to_string() });
    }
    (v[0], v[1])
}
/// len([a for a in re.split(r",\s*(?![^()]*\))", s) if a.strip()]) if s.strip() else 0
fn nargs(s: &str) -> usize {
    if py_strip(s).is_empty() {
        return 0;
    }
    let b = s.as_bytes();
    let mut parts = vec![];
    let mut st = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b',' {
            let mut j = i + 1;
            while j < b.len() && (b[j] as char).is_whitespace() {
                j += 1;
            }
            let close = s[j..].chars().find(|&c| c == '(' || c == ')') == Some(')');
            if !close {
                parts.push(&s[st..i]);
                st = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    parts.push(&s[st..]);
    parts.iter().filter(|p| !py_strip(p).is_empty()).count()
}
fn stmts_marks(stmts: &[String], p: &str) -> Vec<usize> {
    let r = rx(p);
    stmts.iter().enumerate().filter(|(_, l)| r.is_match(l)).map(|(k, _)| k).collect()
}
fn body_parts(em: &mut Emitter) -> (Vec<String>, Vec<String>) {
    let body = drop_dead(&em.body());
    let mut lines: Vec<String> = body.split('\n').map(String::from).collect();
    if lines.len() >= 2 {
        lines = lines[1..lines.len() - 1].to_vec();
    } else {
        lines.clear();
    }
    let decls: Vec<String> = lines.iter().filter(|l| decl_name(l).is_some()).cloned().collect();
    let stmts = eh_tidy(lines.into_iter().filter(|l| decl_name(l).is_none()).collect());
    (decls, stmts)
}

/// eh_tidy(stmts). The Python removes the defining line by identity (`x is not l`): a line rewritten since the
/// snapshot is another object, so then nothing is removed; ids model that.
pub fn eh_tidy(stmts: Vec<String>) -> Vec<String> {
    let mut next = 0usize;
    let mut stmts: Vec<(usize, String)> = stmts.into_iter().map(|s| { next += 1; (next, s) }).collect();
    let mut text: String = stmts.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
    let once = |text: &str, t: &str| count(&format!(r"\b{} = ", t), text) == 1;
    let mut resub = |stmts: Vec<(usize, String)>, skip: usize, t: &str, rep: &str| -> Vec<(usize, String)> {
        let r = rx(&w(t));
        stmts.into_iter().filter(|x| x.0 != skip).map(|(id, s)| {
            if r.is_match(&s) {
                next += 1;
                (next, r.replace_all(&s, regex::NoExpand(rep)).to_string())
            } else {
                (id, s)
            }
        }).collect()
    };
    for _ in 0..6 {
        for (lid, l) in stmts.clone() {
            if let Some(mk) = re!(r"^\s+(t\d+) = \(([\w ]+)\)\(\(int\)(-?\d+)\);$").captures(&l) {
                if &mk[2] != "int" && once(&text, &mk[1]) {
                    stmts = resub(stmts, lid, &mk[1], &format!("({})({})", &mk[2], &mk[3]));
                    text = stmts.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
                    continue;
                }
            }
            let m = re!(r"^\s+(t\d+) = \(int\)\(\(int\)(\(self\)|\(a\d+\)|g_[0-9a-f]{8}|-?\d+)\);$").captures(&l);
            if let Some(mc) = re!(r"^\s+(t\d+) = \(int\)\((t\d+)\);$").captures(&l) {
                if once(&text, &mc[1]) && once(&text, &mc[2]) {
                    stmts = resub(stmts, lid, &mc[1], &mc[2]);
                    text = stmts.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
                    continue;
                }
            }
            let Some(m) = m else { continue };
            if !once(&text, &m[1]) {
                continue;
            }
            let val = if m[2].starts_with('(') || m[2].starts_with("g_") { format!("(int){}", &m[2]) } else { format!("(int)({})", &m[2]) };
            stmts = resub(stmts, lid, &m[1], &val);
            text = stmts.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
        }
    }
    let mut out: Vec<String> = stmts.into_iter().map(|x| x.1).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for k in (1..out.len()).rev() {
            if !re!(r"^    __EH\(-?\d+\);$").is_match(&out[k]) {
                continue;
            }
            let Some(m) = re!(r"^    (t\d+) = ([^;]*);$").captures(&out[k - 1]) else { continue };
            let e = m[2].replace("(int)", "").replace("(char*)", "").replace("(unsigned short)", "").replace("(unsigned char)", "");
            if re!(r"[A-Za-z_]\w*\(").is_match(&e) {
                continue;
            }
            let t = rx(&w(&m[1]));
            if out[..k - 1].iter().any(|x| t.is_match(x)) {
                continue;
            }
            out.swap(k - 1, k);
            changed = true;
        }
    }
    out
}

/// _eh_sig(lf, va, typed)
fn eh_sig(lf: &Lifter, va: i64, typed: &[String]) -> String {
    let ret = if lf.float_ret { "float" } else if lf.i64_ret { "__int64" } else if lf.value_rets != 0 && lf.byte_rets == lf.value_rets { "bool" }
              else if lf.value_ret { "int" } else { "void" };
    if lf.lines.iter().any(|l| re!(r"\b_this:").is_match(l)) {
        let mut p = vec!["char* self".to_string(), "int edx_unused".to_string()];
        p.extend(typed.iter().cloned());
        return format!("{} __fastcall FUN_{:08x}({})\n", ret, va, p.join(", "));
    }
    let tj = typed.join(", ");
    format!("{} {} FUN_{:08x}({})\n", ret, if lf.ret_pop != 0 { "__stdcall" } else { "__cdecl" }, va, if tj.is_empty() { "void" } else { &tj })
}

/// `^\s+(?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{8})\*\)\((.+?)\)\)->FUN_\2\((.*)\);$` (lazy object, the callee's own va)
fn call_on(l: &str) -> Option<(Option<String>, String, String, String)> {
    let m = re!(r"^\s+(?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{8})\*\)\(").captures(l)?;
    let cv = m[2].to_string();
    let rest = &l[m.get(0).unwrap().end()..];
    let key = format!("))->FUN_{}(", cv);
    let mut from = 1;
    while from <= rest.len() {
        let p = rest.get(from..)?.find(&key)? + from;
        let after = &rest[p + key.len()..];
        if after.ends_with(");") && after.len() >= 2 && !after.contains('\n') {
            return Some((m.get(1).map(|x| x.as_str().to_string()), cv, rest[..p].to_string(), after[..after.len() - 2].to_string()));
        }
        from = p + 1;
    }
    None
}

/// eh_unit(lf, em, va, params, typed)
pub fn eh_unit(lf: &mut Lifter, em: &mut Emitter, va: i64, params: &[String], typed: &[String]) -> String {
    let eh = lf.eh.clone().unwrap();
    let st = &eh.states;
    let kinds: BTreeSet<&str> = st.iter().map(|x| x.kind).collect();
    let only = |k: &str| kinds.len() == 1 && kinds.contains(k);
    if !eh.tries.is_empty() {
        return eh_try(lf, em, va, params, typed);
    }
    if only("local") {
        return eh_local(lf, em, va, params, typed);
    }
    if only("delete") {
        return eh_new(lf, em, va, params, typed);
    }
    if only("pdelete") {
        return eh_placement(lf, em, va, params, typed);
    }
    let obj = if only("glob") && st.iter().map(|x| x.addr).collect::<BTreeSet<_>>().len() == 1 {
        "glob"
    } else if only("slot") && st.iter().map(|x| x.off).collect::<BTreeSet<_>>().len() == 1 {
        let vals = st[0].off.and_then(|o| lf.eh_slot_vals.get(&o).cloned()).unwrap_or_default();
        if vals.is_empty() || vals.iter().any(|v| { let b = v.split(':').next().unwrap(); b != "_this" && !em.lx.this_alias.contains(b) }) {
            unsup("EH: the funclet's object is not this");
        }
        "this"
    } else {
        unsup(format!("EH: states on {}", kinds.iter().copied().collect::<Vec<_>>().join("/")))
    };
    if st.iter().enumerate().any(|(n, x)| x.to != n as i64 - 1) {
        unsup("EH: unwind map is not a chain");
    }
    let adds: Vec<i64> = st.iter().map(|x| x.add.unwrap_or(0)).collect();
    if adds.windows(2).any(|p| p[1] <= p[0]) {
        unsup("EH: subobject offsets not increasing");
    }
    let body = drop_dead(&em.body());
    let mut lines: Vec<String> = body.split('\n').map(String::from).collect();
    if lines.first().map(String::as_str) != Some("{") || lines.last().map(String::as_str) != Some("}") {
        raise("AssertionError", crate::head(&body, 40));
    }
    lines = lines[1..lines.len() - 1].to_vec();
    let decls: Vec<String> = lines.iter().filter(|l| decl_name(l).is_some()).cloned().collect();
    let stmts = eh_tidy(lines.iter().filter(|l| decl_name(l).is_none()).cloned().collect());
    let mut segs: Vec<Vec<String>> = vec![vec![]];
    let mut marks: Vec<i64> = vec![];
    for l in &stmts {
        if let Some(m) = re!(r"^(\s*)__EH\((-?\d+)\);$").captures(l) {
            if m[1].len() != 4 {
                unsup("EH: a state change inside a branch");
            }
            marks.push(m[2].parse().unwrap());
            segs.push(vec![]);
        } else {
            segs.last_mut().unwrap().push(l.clone());
        }
    }
    let n = st.len() as i64;
    let mode = if marks == (0..n).collect::<Vec<_>>() {
        "ctor"
    } else if obj == "this" && marks == (-1..n).rev().collect::<Vec<_>>() {
        "dtor"
    } else {
        unsup(format!("EH: state sequence [{}]", marks.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")))
    };
    if obj == "glob" && mode != "ctor" {
        unsup("EH: a global's destructor");
    }
    let decl_of: HashMap<String, String> = decls.iter().map(|l| (dn(l), l.clone())).collect();
    let g = if obj == "glob" { Some(format!("g_{:08x}", st[0].addr.unwrap_or(0))) } else { None };
    if g.is_some() {
        em.lx.gl.insert(st[0].addr.unwrap_or(0));
    }
    let base_e = if obj == "this" { "(int)(self)".to_string() } else { format!("(int){}", g.clone().unwrap()) };
    let n = st.len();
    let mut poly = false;
    let (build, bodyseg, tear): (BTreeMap<usize, Vec<String>>, Vec<String>, BTreeMap<usize, Vec<String>>);
    if mode == "ctor" {
        build = (0..n).map(|s| (s, segs[s].clone())).collect();
        bodyseg = segs[n].clone();
        tear = BTreeMap::new();
    } else {
        let pre: Vec<&String> = segs[0].iter().filter(|l| !py_strip(l).is_empty()).collect();
        let vp = rx(&format!(r"^\s+\*\(int\*\)\(\(char\*\)\({}\)\) = \(int\)\(\(int\)g_[0-9a-f]{{8}}\);$", regex::escape(&base_e)));
        if pre.len() == 1 && vp.is_match(pre[0]) && adds[0] == 0 {
            poly = true;
            segs[0] = vec![];
        } else if !pre.is_empty() {
            unsup("EH: code before a destructor's first state");
        }
        let last = segs.last_mut().unwrap();
        while last.last().is_some_and(|l| re!(r"^    return[^;]*;$").is_match(l)) {
            last.pop();
        }
        segs = segs.into_iter().map(|sg| sg.into_iter().map(|l| re!(r"^(\s+)return [^;]*;$").replace(&l, "${1}return;").to_string()).collect()).collect();
        bodyseg = segs[1].clone();
        tear = (0..n).map(|j| (n - 1 - j, segs[2 + j].clone())).collect();
        build = BTreeMap::new();
    }
    let mut used: HashMap<String, i64> = HashMap::new();
    for sg in &segs {
        for t in temps_in(sg) {
            *used.entry(t).or_insert(0) += 1;
        }
    }
    let u = |t: &str| used.get(t).copied().unwrap_or(0);
    let single_call = |seg: &[String], add: i64| -> Option<(i64, String)> {
        let mut seg: Vec<&String> = seg.iter().filter(|l| !py_strip(l).is_empty()).collect();
        let mut alias = None;
        if seg.len() >= 2 && !seg[0].trim_start().starts_with("((") {
            let m = rx(&format!(r"^\s+(t\d+) = \(int\)\({} \+ \(int\){}\);$", regex::escape(&base_e), add)).captures(seg[0])?;
            alias = Some(m[1].to_string());
            seg.remove(0);
        }
        if seg.len() != 1 {
            return None;
        }
        let (res, callee, e, args) = call_on(seg[0])?;
        if res.as_ref().is_some_and(|r| u(r) > 1) {
            return None;
        }
        if !(Some(&e) == alias.as_ref() || (add == 0 && e == base_e)) {
            return None;
        }
        if re!(r"\b(t\d+|v_l\d+)\b").is_match(&args) {
            return None;
        }
        Some((i64::from_str_radix(&callee, 16).unwrap(), args))
    };
    let plain = typed.join(", ");
    let cls = if obj == "this" { format!("FUN_{:08x}", va) } else { format!("EW_{:08x}", va) };
    let (mut sub, mut inits): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for s in 0..n {
        let (add, nxt) = (adds[s], if s + 1 < n { adds[s + 1] } else { adds[s] + 4 });
        let name = format!("S{}_{:08x}", s, va);
        let mut parts = vec![format!("char pad[{}];", nxt - add)];
        let b = build.get(&s).cloned().unwrap_or_default();
        if nonblank(&b) {
            if let Some((_cva, args)) = single_call(&b, add) {
                parts.push(format!("{}({});", name, vec!["unsigned int"; nargs(&args)].join(", ")));
                inits.push(format!("m{}({})", s, args));
            } else {
                if temps_in(&b).iter().any(|t| u(t) > 1) {
                    unsup("EH: a temporary crosses a subobject's construction");
                }
                let ds: Vec<String> = temps_in(&b).iter().filter_map(|t| decl_of.get(t)).map(|d| format!("    {}", d)).collect();
                let mut ps = vec!["char* self".to_string()];
                ps.extend(typed.iter().cloned());
                parts.push(format!("__forceinline {}({}) {{\n{}\n{}\n    }}", name, ps.join(", "), ds.join("\n"), b.iter().map(|l| format!("    {}", l)).collect::<Vec<_>>().join("\n")));
                let mut a = vec!["(char*)this".to_string()];
                a.extend(params.iter().cloned());
                inits.push(format!("m{}({})", s, a.join(", ")));
            }
        }
        let t = tear.get(&s);
        if let Some(t) = t.filter(|t| nonblank(t) && single_call(t, add).is_none()) {
            if temps_in(t).iter().any(|x| u(x) > 1) {
                unsup("EH: a temporary crosses a subobject's destruction");
            }
            let ds: Vec<String> = temps_in(t).iter().filter_map(|x| decl_of.get(x)).map(|d| format!("    {}", d)).collect();
            parts.push(format!("__forceinline ~{}() {{\n        char* self = (char*)this - {};\n{}\n{}\n    }}", name, add, ds.join("\n"),
                               t.iter().map(|l| format!("    {}", l)).collect::<Vec<_>>().join("\n")));
        } else {
            parts.push(format!("~{}();", name));
        }
        if poly && s == 0 {
            if nxt - add < 4 {
                unsup("EH: a polymorphic base with no room");
            }
            parts[0] = if nxt - add > 4 { format!("char pad[{}];", nxt - add - 4) } else { String::new() };
            parts.insert(0, "virtual void v0();".into());
        }
        sub.push(format!("struct {} {{ {} }};", name, parts.join(" ")));
    }
    let mut owned = BTreeSet::new();
    for sgs in build.values().chain(tear.values()) {
        if nonblank(sgs) {
            owned.extend(temps_in(sgs));
        }
    }
    let bdecls: Vec<String> = decls.iter().filter(|d| { let x = dn(d); !owned.contains(&x) || u(&x) > 1 }).cloned().collect();
    let blines: Vec<String> = bodyseg.iter().map(|l| re!(r"^(\s+)return [^;]*;$").replace(l, "${1}return;").to_string()).collect();
    let mut members: Vec<String> = if adds[0] != 0 { vec![format!("char p0[{}];", adds[0])] } else { vec![] };
    members.extend((0..n).map(|s| format!("S{}_{:08x} m{};", s, va, s)));
    let mut bases = String::new();
    if poly {
        let mut m2 = vec!["virtual void w0();".to_string()];
        m2.extend(members[1..].iter().cloned());
        members = m2;
        bases = format!(" : public S0_{:08x}", va);
        inits = inits.into_iter().map(|x| if x.starts_with("m0(") { format!("S0_{:08x}{}", va, &x[2..]) } else { x }).collect();
    }
    let mut inner: Vec<String> = if obj == "this" { vec!["    char* self = (char*)this;".into()] } else { vec![] };
    inner.extend(bdecls);
    inner.extend(blines);
    let inner = inner.join("\n");
    let init = if inits.is_empty() { String::new() } else { format!(" : {}", inits.join(", ")) };
    let (cdecl, f) = if obj == "glob" {
        if !params.is_empty() {
            unsup("EH: a static initialiser with parameters");
        }
        (format!("struct {}{} {{ {} __forceinline {}(){} {{\n{}\n    }} }};", cls, bases, members.join(" "), cls, init, inner),
         format!("void __cdecl FUN_{:08x}(void)\n{{\n    (({}*){})->{}::{}();\n}}", va, cls, g.unwrap(), cls, cls))
    } else if mode == "ctor" {
        (format!("struct {}{} {{ {} {}({}); }};", cls, bases, members.join(" "), cls, plain),
         format!("{}::{}({}){}\n{{\n{}\n}}", cls, cls, plain, init, inner))
    } else {
        if !params.is_empty() {
            unsup("EH: a destructor with parameters");
        }
        (format!("struct {}{} {{ {} ~{}(); }};", cls, bases, members.join(" "), cls), format!("{}::~{}()\n{{\n{}\n}}", cls, cls, inner))
    };
    let mut h = head(em);
    h.extend(sub);
    h.push(cdecl);
    format!("{}\n\n{}\n", h.join("\n"), f)
}

fn local_size(lf: &Lifter, off: i64, node: i64) -> i64 {
    let mut above: Vec<i64> = lf.frame_offsets().into_iter().filter(|&o| o > off).collect();
    above.push(node);
    above.into_iter().filter(|&o| o > off).min().unwrap_or_else(|| raise("ValueError", "min() iterable argument is empty")) - off
}

/// eh_local
fn eh_local(lf: &mut Lifter, em: &mut Emitter, va: i64, params: &[String], typed: &[String]) -> String {
    let eh = lf.eh.clone().unwrap();
    let st = &eh.states;
    let off0 = st.first().unwrap_or_else(|| raise("IndexError", "list index out of range")).off.unwrap_or(0);
    if st.len() != 1 || off0 >= 0 {
        unsup(format!("EH: {} local states{}", st.len(), if off0 >= 0 { " (a by-value argument)" } else { "" }));
    }
    let off = off0;
    let name = format!("v_l{}", -off);
    let (mut decls, mut stmts) = body_parts(em);
    let text = stmts.join("\n");
    for m in rx(&format!(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)&{}\);$", name)).captures_iter(&text) {
        let t = m[1].to_string();
        if count(&format!(r"\b{} = ", t), &text) == 1 {
            let d = rx(&format!(r"^\s+{} = \(int\)\(\(int\)&{}\);$", t, name));
            stmts.retain(|x| !d.is_match(x));
            stmts = stmts.iter().map(|x| subl(&w(&t), &format!("(int)(&{})", name), x)).collect();
        }
    }
    let marks = stmts_marks(&stmts, r"^    __EH\(-?\d+\);$");
    let ms: Vec<&str> = marks.iter().map(|&k| py_strip(&stmts[k])).collect();
    if ms == ["__EH(0);"] || (ms == ["__EH(0);", "__EH(-1);"]
        && !re!(r"^    (?:(t\d+) = \(int\))?\(\(C_").is_match(stmts.get(marks[1] + 1).map(String::as_str).unwrap_or(""))) {
        return eh_local_inline(lf, em, va, params, typed, stmts, decls, marks, off);
    }
    if ms != ["__EH(0);", "__EH(-1);"] {
        unsup("EH: local state sequence");
    }
    let (k0, k1) = (marks[0], marks[1]);
    let call = rx(&format!(r"^    (?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{{8}})\*\)\(\(int\)\(&{}\)\)\)->FUN_([0-9a-f]{{8}})\((.*)\);$", name));
    let cm = |l: &str| call.captures(l).filter(|c| c[2] == c[3]).map(|c| c[4].to_string());
    let ctor = if k0 > 0 { cm(&stmts[k0 - 1]) } else { None };
    let Some(cargs) = ctor.filter(|a| !re!(r"\b(t\d+|v_l\d+)\b").is_match(a)) else { unsup("EH: a local's construction is not one call") };
    let dtor = stmts.get(k1 + 1).and_then(|l| cm(l));
    let rest: Vec<String> = stmts.get(k1 + 2..).unwrap_or(&[]).iter().filter(|l| !py_strip(l).is_empty()).cloned().collect();
    if dtor.as_ref().is_none_or(|d| !py_strip(d).is_empty()) || rest.iter().any(|l| !re!(r"^    return[^;]*;$").is_match(l)) {
        unsup("EH: a local's destruction is not one call before the return");
    }
    let size = local_size(lf, off, eh.node);
    let na = nargs(&cargs);
    let cls = format!("L_{:08x}", va);
    let pad = if size % 4 == 0 { format!("int pad[{}];", size / 4) } else if size % 2 == 0 { format!("short pad[{}];", size / 2) }
              else { format!("struct {{ int a; }} pad[{}]; char pb[{}];", size.div_euclid(4), size.rem_euclid(4)) };
    let sub = format!("struct {} {{ {} {}({}); ~{}(); }};", cls, pad, cls, vec!["unsigned int"; na].join(", "), cls);
    let decl = format!("    {} {}{};", cls, name, if na > 0 { format!("({})", cargs) } else { String::new() });
    let mut out: Vec<String> = stmts[..k0 - 1].to_vec();
    out.push(decl);
    out.extend(stmts[k0 + 1..k1].iter().cloned());
    out.extend(rest);
    decls.retain(|d| dn(d) != name);
    let sig = eh_sig(lf, va, typed);
    let mut h = head(em);
    h.push(sub);
    decls.extend(out);
    format!("{}\n\n{}{{\n{}\n}}\n", h.join("\n"), sig, decls.join("\n"))
}

/// _inline_single(stmts, decls)
fn inline_single(mut stmts: Vec<String>, mut decls: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut changed = true;
    while changed {
        changed = false;
        let text = stmts.join("\n");
        for q in 0..stmts.len().saturating_sub(1) {
            let Some(m) = re!(r"^(\s+)(t\d+e?) = (\(int\)[^;]*);$").captures(&stmts[q]) else { continue };
            let tq = m[2].to_string();
            let nxt = stmts[q + 1].clone();
            if count(&w(&tq), &text) != 2 + count(&format!(r"(?m)^\s+int {};$", tq), &text) || count(&w(&tq), &nxt) != 1 || ind(&nxt) != m[1].len() {
                continue;
            }
            if pure(&m[3]) {
                if nxt.trim_start().starts_with('*') && has(&w(&tq), nxt.split('=').next().unwrap()) {
                    continue;
                }
            } else if !(nxt.trim_start().starts_with('*') && has(&format!(r"= \(int\)\({}\);$", tq), &nxt)) {
                continue;
            }
            let v = m[3].to_string();
            stmts[q + 1] = subl(&w(&tq), &v, &stmts[q + 1]);
            stmts.remove(q);
            let d = rx(&format!(r" {};$", tq));
            decls.retain(|x| !d.is_match(x));
            changed = true;
            break;
        }
    }
    (stmts, decls)
}

/// `[A-Za-z_]\w*\s*\((?!\s*\w+\s*\))`
fn call_like(s: &str) -> bool {
    re!(r"[A-Za-z_]\w*\s*\(").find_iter(s).any(|m| !re!(r"^\s*\w+\s*\)").is_match(&s[m.end()..]))
}

/// eh_local_inline
#[allow(clippy::too_many_arguments)]
fn eh_local_inline(lf: &mut Lifter, em: &mut Emitter, va: i64, _params: &[String], typed: &[String], stmts: Vec<String>, decls: Vec<String>,
                   marks: Vec<usize>, off: i64) -> String {
    let node = lf.eh.as_ref().unwrap().node;
    let k0 = marks[0];
    let size = local_size(lf, off, node);
    let inr = |n: i64| off <= n && n < off + size;
    let all = stmts.join("\n");
    let fields: Vec<i64> = re!(r"\bv_l(\d+)\b").captures_iter(&all).map(|c| -c[1].parse::<i64>().unwrap()).filter(|&f| inr(f)).collect::<BTreeSet<_>>().into_iter().collect();
    if fields.is_empty() || fields.iter().any(|f| (f - off).rem_euclid(4) != 0) {
        unsup("EH: an inline local's members");
    }
    let mut units: Vec<Vec<String>> = vec![];
    for l in &stmts[..k0] {
        if py_strip(l).is_empty() {
            continue;
        }
        if l.starts_with("    ") && !l.starts_with("     ") && !(!units.is_empty() && py_strip(l).starts_with('}')) {
            units.push(vec![l.clone()]);
        } else if let Some(u) = units.last_mut() {
            u.push(l.clone());
        } else {
            unsup("EH: an inline local's construction is not straight-line");
        }
    }
    let mut saved: BTreeMap<String, i64> = BTreeMap::new();
    for u in &units {
        if let Some(m) = re!(r"^    v_l(\d+) = \(int\)\((t\d+)\);$").captures(&u[0]) {
            let f = -m[1].parse::<i64>().unwrap();
            if u.len() == 1 && inr(f) {
                saved.insert(m[2].to_string(), f);
            }
        }
    }
    let touches = |u: &[String]| fields.iter().any(|f| u.iter().any(|l| has(&format!(r"\bv_l{}\b", -f), l))) || saved.keys().any(|t| u.iter().any(|l| has(&w(t), l)));
    let mut j = units.len();
    while j > 0 && touches(&units[j - 1]) {
        j -= 1;
    }
    let pre: Vec<String> = units[..j].iter().flatten().cloned().collect();
    let mut ctor: Vec<String> = units[j..].iter().flatten().cloned().collect();
    if ctor.is_empty() {
        unsup("EH: an inline local's construction is not straight-line");
    }
    if pre.is_empty() && ctor.iter().any(|l| !l.starts_with("    ") || l.starts_with("     ")) && !re!(r"^    (t\d+) = \(int\)\(").is_match(&ctor[0]) {
        unsup("EH: an inline local's construction is not straight-line");
    }
    let mut carg = None;
    if let Some(m) = re!(r"^    (t\d+) = \(int\)\((.*)\);$").captures(&ctor[0].clone()) {
        if saved.contains_key(&m[1]) && re!(r"\b(a\d+|self|t\d+)\b").is_match(&m[2]) && count(&format!(r"(?m)^\s+{} = ", &m[1]), &all) == 1 {
            carg = Some(m[2].to_string());
            ctor[0] = format!("    {} = (int)(p0);", &m[1]);
        }
    }
    let rest: Vec<String> = stmts[k0 + 1..].to_vec();
    let (mut ret, mut body, mut dtor): (Vec<String>, Vec<String>, Vec<String>);
    if marks.len() > 1 {
        let k1 = marks[1] - k0 - 1;
        let tail: Vec<String> = rest[k1 + 1..].iter().filter(|l| !py_strip(l).is_empty()).cloned().collect();
        body = rest[..k1].to_vec();
        dtor = tail.iter().filter(|l| !re!(r"^    return\b").is_match(l)).cloned().collect();
        ret = tail.iter().filter(|l| re!(r"^    return\b").is_match(l)).cloned().collect();
        while !dtor.is_empty() && !ret.is_empty() {
            let Some(m) = re!(r"^    (t\d+) = (.*);$").captures(dtor.last().unwrap()) else { break };
            let (t, e) = (m[1].to_string(), m[2].to_string());
            if !re!(r"^[()\w ]*$").is_match(&e) || call_like(&e) || !ret.iter().any(|l| has(&w(&t), l)) {
                break;
            }
            ret = ret.iter().map(|l| subl(&w(&t), &format!("({})", e), l)).collect();
            dtor.pop();
        }
    } else {
        if rest.last().is_none_or(|l| !re!(r"^    return\b").is_match(l)) {
            unsup("EH: an inline local without a final return");
        }
        ret = vec![rest.last().unwrap().clone()];
        body = rest[..rest.len() - 1].to_vec();
        dtor = vec![];
        let mut refs: Vec<String> = saved.keys().cloned().collect();
        refs.extend(fields.iter().map(|f| format!("v_l{}", -f)));
        while let Some(b) = body.last() {
            if !(b.starts_with("    *") && !b.starts_with("     ")) {
                break;
            }
            let rhs = b.split_once('=').map(|x| x.1.to_string()).unwrap_or_else(|| raise("IndexError", "list index out of range"));
            if !(refs.iter().any(|x| has(&w(x), &rhs)) && !re!(r"[A-Za-z_]\w*\(|->").is_match(&rhs)) {
                break;
            }
            dtor.insert(0, body.pop().unwrap());
        }
    }
    if dtor.is_empty() {
        unsup("EH: an inline local's destruction not found");
    }
    let mem = |f: i64| format!("m{}", f - off);
    let dt: Vec<String> = re!(r"\b(t\d+)\b").captures_iter(&dtor.join("\n")).map(|c| c[1].to_string()).filter(|t| !saved.contains_key(t)).collect::<BTreeSet<_>>().into_iter().collect();
    if !dt.is_empty() {
        let p = rx(&format!(r"\b({})\b", dt.join("|")));
        dtor = dtor.iter().map(|l| p.replace_all(l, "${1}d").to_string()).collect();
    }
    let ddecls: Vec<String> = dt.iter().map(|t| format!("        int {}d;", t)).collect();
    let to_member = |l: &str| -> String {
        let mut l = l.to_string();
        for (t, f) in &saved {
            l = subl(&w(t), &mem(*f), &l);
        }
        re!(r"\bv_l(\d+)\b").replace_all(&l, |c: &regex::Captures| { let f = -c[1].parse::<i64>().unwrap(); if inr(f) { mem(f) } else { c[0].to_string() } }).to_string()
    };
    let ctemps: BTreeSet<String> = re!(r"\b(t\d+)\b").captures_iter(&ctor.join("\n")).map(|c| c[1].to_string()).collect();
    let mut outside = [pre.clone(), body.clone(), ret.clone()].concat().join("\n");
    let obj = format!("v_l{}", -off);
    for t in &ctemps {
        if let Some(f) = saved.get(t) {
            if has(&w(t), &outside) && count(&format!(r"(?m)^\s+{} = ", t), &all) == 1 {
                let v = format!("v_l{}", -f);
                body = body.iter().map(|l| subl(&w(t), &v, l)).collect();
                ret = ret.iter().map(|l| subl(&w(t), &v, l)).collect();
                outside = [pre.clone(), body.clone(), ret.clone()].concat().join("\n");
            }
        }
    }
    let cd = [ctor.clone(), dtor.clone()].concat().join("\n");
    if ctemps.iter().any(|t| has(&w(t), &outside)) || re!(r"\b(a\d+|self)\b").is_match(&cd)
        || re!(r"\bv_l(\d+)\b").captures_iter(&cd).any(|c| !inr(-c[1].parse::<i64>().unwrap())) {
        unsup("EH: an inline local's code reads the function's values");
    }
    let cdecls: Vec<String> = ctemps.iter().filter(|t| !saved.contains_key(*t)).map(|t| format!("        int {};", t)).collect();
    let cls = format!("L_{:08x}", va);
    let members: Vec<String> = (0..size).step_by(4).map(|q| format!("int {};", mem(off + q))).collect();
    let cbody: Vec<String> = ctor.iter().map(|l| to_member(l)).filter(|l| re!(r"^\s*(m\d+) = \(int\)\((m\d+)\);$").captures(l).is_none_or(|c| c[1] != c[2])).collect();
    let mut cl = cdecls;
    cl.extend(cbody.iter().map(|l| format!("    {}", l)));
    let mut dl = ddecls;
    dl.extend(dtor.iter().map(|l| format!("    {}", to_member(l))));
    let sub = format!("struct {} {{\n    {}\n    __forceinline {}({}) {{\n{}\n    }}\n    __forceinline ~{}() {{\n{}\n    }}\n}};", cls, members.join(" "), cls,
                      if carg.is_some() { "int p0" } else { "" }, cl.join("\n"), cls, dl.join("\n"));
    let body: Vec<String> = body.iter().chain(ret.iter()).map(|l| re!(r"\bv_l(\d+)\b").replace_all(l, |c: &regex::Captures| {
        let f = -c[1].parse::<i64>().unwrap();
        if inr(f) { format!("{}.{}", obj, mem(f)) } else { c[0].to_string() }
    }).to_string()).collect();
    let mut ut = [pre.clone(), body.clone()].concat();
    if let Some(c) = &carg {
        ut.push(c.clone());
    }
    let used: BTreeSet<String> = re!(r"\b(t\d+)\b").captures_iter(&ut.join("\n")).map(|c| c[1].to_string()).collect();
    let decls: Vec<String> = decls.into_iter().filter(|d| { let x = dn(d); used.contains(&x) || (x.starts_with("v_l") && !inr(-x[3..].parse::<i64>().unwrap())) }).collect();
    let sig = eh_sig(lf, va, typed);
    let mut h = head(em);
    h.push(sub);
    let mut all_l = decls;
    all_l.extend(pre);
    all_l.push(format!("    {} {}{};", cls, obj, carg.map(|c| format!("({})", c)).unwrap_or_default()));
    all_l.extend(body);
    format!("{}\n\n{}{{\n{}\n}}\n", h.join("\n"), sig, all_l.join("\n"))
}

/// eh_new
fn eh_new(lf: &mut Lifter, em: &mut Emitter, va: i64, _params: &[String], typed: &[String]) -> String {
    let st = lf.eh.as_ref().unwrap().states.clone();
    if st.len() != 1 {
        unsup(format!("EH: {} delete states", st.len()));
    }
    let (decls, stmts) = body_parts(em);
    let marks = stmts_marks(&stmts, r"^    __EH\(-?\d+\);$");
    let rest_ms: Vec<&str> = marks.iter().skip(1).map(|&k| py_strip(&stmts[k])).collect();
    if marks.is_empty() || py_strip(&stmts[marks[0]]) != "__EH(0);" || !(rest_ms.is_empty() || rest_ms == ["__EH(-1);"]) {
        unsup("EH: new state sequence");
    }
    let k0 = marks[0];
    let k1 = if marks.len() > 1 { marks[1] } else { stmts.len() };
    let a = if k0 > 0 {
        re!(r"^    (t\d+) = \(int\)\(\(C_([0-9a-f]{8})\*\)\((\(int\)g_[0-9a-f]{8})\)\)->FUN_([0-9a-f]{8})\(\(unsigned int\)\(\(int\)(\d+)\)\);$")
            .captures(&stmts[k0 - 1]).filter(|c| c[2] == c[4])
    } else { None };
    let b = if k0 > 0 && a.is_none() {
        re!(r"^    (t\d+) = \(int\)FUN_([0-9a-f]{8})\(\(unsigned int\)\(\(int\)\(?(\d+)\)?\)((?:, [^;]*)?)\);$").captures(&stmts[k0 - 1])
    } else { None };
    let mut extras: Vec<String> = vec![];
    let (p, alloc, heap, size): (String, i64, Option<String>, i64);
    if let Some(a) = &a {
        (p, alloc, heap, size) = (a[1].to_string(), i64::from_str_radix(&a[2], 16).unwrap(), Some(a[3].to_string()), a[5].parse().unwrap());
    } else if let (Some(b), Some(ex)) = (&b, st[0].extra) {
        (p, alloc, heap, size) = (b[1].to_string(), i64::from_str_radix(&b[2], 16).unwrap(), None, b[3].parse().unwrap());
        let g4 = b.get(4).map(|x| x.as_str()).unwrap_or("");
        if !g4.is_empty() {
            let s = &g4[2..];
            // re.split(r",\s*(?![^()]*\))", s), the blank ones dropped
            let mut parts = vec![];
            let mut stt = 0;
            let by = s.as_bytes();
            let mut i = 0;
            while i < by.len() {
                if by[i] == b',' {
                    let mut j = i + 1;
                    while j < by.len() && (by[j] as char).is_whitespace() {
                        j += 1;
                    }
                    if s[j..].chars().find(|&c| c == '(' || c == ')') != Some(')') {
                        parts.push(py_strip(&s[stt..i]).to_string());
                        stt = j;
                        i = j;
                        continue;
                    }
                }
                i += 1;
            }
            parts.push(py_strip(&s[stt..]).to_string());
            extras = parts.into_iter().filter(|x| !x.is_empty()).collect();
        }
        if extras.len() as i64 != ex || re!(r"\bt\d+\b").is_match(g4) {
            unsup("EH: new's allocator arguments");
        }
    } else {
        unsup("EH: new without a class allocator call before state 0");
    }
    let reg = &stmts[k0 + 1..k1];
    let txt = reg.join("\n");
    let pp = regex::escape(&p);
    let ct = |pexpr: &str| format!(r"(?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{{8}})\*\)\({}\)\)->FUN_([0-9a-f]{{8}})\(([^;]*)\);", pexpr);
    let vps = format!(r"\*\(int\*\)\(\(char\*\)\({}\)\) = \(int\)\(\(int\)(g_[0-9a-f]{{8}})\);", pp);
    let forms = [
        (format!(r"^    (t\d+) = \(int\)\(\(int\)0\);\n    if \({} != (t\d+)\) \{{\n        {}\n(?:        {}\n)?        (t\d+) = \(int\)\({}\);\n    \}}(?:\n|$)", pp, ct(&pp), vps, pp), "zero"),
        (format!(r"^    if \({} != \(int\)0\) \{{\n        {}\n(?:        {}\n)?(?:        (t\d+) = \(int\)\({}\);\n)?    \}} else \{{\n        (t\d+) = \(int\)\(\(int\)0\);\n    \}}(?:\n|$)", pp, ct(&pp), vps, pp), "else"),
        (format!(r"^    if \({} != \(int\)0\) \{{\n(?:        (t\d+) = \(int\)\({}\);\n)?        {}\n    \}}(?:\n|$)", pp, pp, ct(&format!(r"(?:{}|t\d+)", pp))), "stmt"),
        (format!(r"^    if \({} != \(int\)0\) \{{\n        {}\n(?:        {}\n)?        return;\n    \}}\n    return \(int\)\(\(int\)\(0\)\);(?:\n|$)", pp, ct(&pp), vps), "ret"),
    ];
    let mut hit: Option<(Vec<Option<String>>, usize, &str)> = None;
    for (f, kind) in &forms {
        let Some(m) = rx(f).captures(&txt) else { continue };
        let g: Vec<Option<String>> = m.iter().skip(1).map(|x| x.map(|y| y.as_str().to_string())).collect();
        // the backreferences: zero's `\1` twice, every CT's `FUN_(?P=cv)`
        let ok = match *kind {
            "zero" => g[1] == g[0] && g[5] == g[0] && g[3] == g[4],
            "else" | "ret" => g[1] == g[2],
            _ => g[2] == g[3],
        };
        if ok {
            hit = Some((g, m.get(0).unwrap().end(), kind));
            break;
        }
    }
    let Some((g, mend, kind)) = hit else { unsup("EH: new region shape") };
    let (res, ctorargs, vt): (Option<String>, String, Option<String>) = match kind {
        "zero" => (g[0].clone(), g[4].clone().unwrap_or_default(), g[6].clone()),
        "else" => {
            let (cres, args, vt, res2, res) = (g[0].clone(), g[3].clone().unwrap_or_default(), g[4].clone(), g[5].clone(), g[6].clone());
            if res2.or(cres) != res {
                unsup("EH: new result");
            }
            (res, args, vt)
        }
        "stmt" => (None, g[4].clone().unwrap_or_default(), None),
        _ => (None, g[3].clone().unwrap_or_default(), g[4].clone()),
    };
    if re!(r"\bt\d+\b").is_match(&ctorargs) {
        unsup("EH: new arguments read temporaries");
    }
    let na = nargs(&ctorargs);
    let n_ = format!("N_{:08x}", va);
    let ps = vec!["unsigned int"; na].join(", ");
    let mut sub;
    if let Some(heap) = &heap {
        let fr = rx(&format!(r"->FUN_{:08x}\(", alloc));
        if !stmts[..k0 - 1].iter().chain(stmts.get(k1..).unwrap_or(&[]).iter()).any(|l| fr.is_match(l)) {
            em.lx.calls.entry(alloc).or_insert_with(|| CallInfo { ret: true, ..Default::default() });
        }
        let c = em.lx.calls.get_mut(&alloc).unwrap_or_else(|| raise("KeyError", alloc.to_string()));
        c.this_sigs.insert(vec!["unsigned int".to_string()]);
        c.ret = true;
        sub = vec![format!("struct {} {{ int pad[{}]; {}({}); __forceinline static void* operator new(unsigned int n) {{ return (void*)((C_{:08x}*)({}))->FUN_{:08x}(n); }} static void operator delete(void*); }};",
                           n_, size.div_euclid(4), n_, ps, alloc, heap, alloc)];
    } else {
        let xp = vec!["unsigned int"; extras.len()].join(", ");
        sub = vec![format!("struct {} {{ int pad[{}]; {}({}); static void* operator new(unsigned int, {}); static void operator delete(void*, {}); }};",
                           n_, size.div_euclid(4), n_, ps, xp, xp)];
    }
    if size % 4 != 0 {
        unsup(format!("EH: new of {} bytes", size));
    }
    let mut cls = n_.clone();
    if let Some(vt) = &vt {
        cls = format!("D_{:08x}", va);
        let pl = (0..na).map(|q| format!("unsigned int x{}", q)).collect::<Vec<_>>().join(", ");
        sub.push(format!("struct {} : {} {{ __forceinline {}({}) : {}({}) {{ *(int*)this = (int){}; }} }};", cls, n_, cls, pl, n_,
                         (0..na).map(|q| format!("x{}", q)).collect::<Vec<_>>().join(", "), vt));
        em.lx.gl.insert(i64::from_str_radix(&vt[2..], 16).unwrap());
    }
    let e = format!("(int)(new {}{}({}))", if extras.is_empty() { String::new() } else { format!("({}) ", extras.iter().map(|x| format!("(unsigned int)({})", x)).collect::<Vec<_>>().join(", ")) }, cls, ctorargs);
    let new_lines = match kind {
        "ret" => vec![format!("    return {};", e)],
        "stmt" => vec![format!("    {};", e)],
        _ => vec![format!("    {} = {};", res.clone().unwrap_or_else(|| "None".into()), e)],
    };
    let tail: Vec<String> = txt[mend..].split('\n').filter(|l| !py_strip(l).is_empty()).map(String::from).collect();
    let mut out: Vec<String> = stmts[..k0 - 1].to_vec();
    out.extend(new_lines);
    out.extend(tail);
    out.extend(stmts.get(k1 + 1..).unwrap_or(&[]).iter().cloned());
    let sig = eh_sig(lf, va, typed);
    let used: BTreeSet<String> = re!(r"\b(t\d+)\b").captures_iter(&out.join("\n")).map(|c| c[1].to_string()).collect();
    let mut decls: Vec<String> = decls.into_iter().filter(|d| used.contains(&dn(d))).collect();
    let mut h = head(em);
    h.extend(sub);
    decls.extend(out);
    format!("{}\n\n{}{{\n{}\n}}\n", h.join("\n"), sig, decls.join("\n"))
}

/// _params_for_copies
fn params_for_copies(mut stmts: Vec<String>, mut decls: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut text = stmts.join("\n");
    let ms: Vec<(String, String, String)> = re!(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$").captures_iter(&text.clone())
        .map(|c| (c[0].to_string(), c[1].to_string(), c[2].to_string())).collect();
    for (m0, t, a) in ms {
        if count(&w(&a), &text) != 1 || has(&w(&a), &decls.join("\n")) {
            continue;
        }
        let m0s = py_strip(&m0).to_string();
        stmts.retain(|x| py_strip(x) != m0s);
        stmts = stmts.iter().map(|x| subl(&w(&t), &a, x)).collect();
        let d = rx(&format!(r" {};$", t));
        decls.retain(|x| !d.is_match(x));
        text = stmts.join("\n");
    }
    (stmts, decls)
}

/// eh_placement
fn eh_placement(lf: &mut Lifter, em: &mut Emitter, va: i64, _params: &[String], typed: &[String]) -> String {
    let st = lf.eh.as_ref().unwrap().states.clone();
    if st.len() != 1 {
        unsup(format!("EH: {} placement states", st.len()));
    }
    let (decls, stmts) = body_parts(em);
    let (stmts, decls) = params_for_copies(stmts, decls);
    let marks = stmts_marks(&stmts, r"^\s*__EH\(-?\d+\);$");
    let rest_ms: Vec<&str> = marks.iter().skip(1).map(|&k| py_strip(&stmts[k])).collect();
    if marks.is_empty() || py_strip(&stmts[marks[0]]) != "__EH(0);" || !(rest_ms.is_empty() || rest_ms == ["__EH(-1);"]) {
        unsup("EH: placement state sequence");
    }
    let k0 = marks[0];
    let i_ = re!(r"^(\s*)").captures(&stmts[k0]).unwrap()[1].to_string();
    let ctre = |pre: &str| rx(&format!(r"^{}\(\(C_([0-9a-f]{{8}})\*\)\((t\d+|a\d+|\(int\)\(a\d+\))\)\)->FUN_([0-9a-f]{{8}})\(([^;]*)\);$", pre));
    // (p, args) of a CT match, the callee's va equal to the class's
    let ct = |pre: &str, l: &str| -> Option<(String, String)> { ctre(pre).captures(l).filter(|c| c[1] == c[3]).map(|c| (c[2].to_string(), c[4].to_string())) };
    let nxt: Vec<String> = stmts[k0 + 1..(k0 + 4).min(stmts.len())].to_vec();
    let m0 = nxt.first().and_then(|l| rx(&format!(r"^{}if \((t\d+|a\d+|\(int\)\(a\d+\)) == \(int\)0\) goto (L\w+);$", i_)).captures(l).map(|c| c[1].to_string()));
    let m1 = nxt.first().and_then(|l| rx(&format!(r"^{}if \((t\d+|a\d+|\(int\)\(a\d+\)) != \(int\)0\) \{{$", i_)).captures(l).map(|c| c[1].to_string()));
    let (c, n_used, check): ((String, String), usize, bool);
    if let Some(c0) = m0.as_ref().filter(|_| nxt.len() > 1).and_then(|m0| ct(&i_, &nxt[1]).filter(|c| &c.0 == m0)) {
        (c, n_used, check) = (c0, 2, true);
    } else if let Some(m1) = &m1 {
        let inner = &stmts[k0 + 2..];
        let cp = inner.first().and_then(|l| rx(&format!(r"^{}    (t\d+) = \(int\)\({}\);$", i_, regex::escape(m1))).captures(l).map(|c| c[1].to_string()));
        let ctl = if cp.is_some() { inner.get(1).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range")) } else { inner.first().cloned().unwrap_or_default() };
        let pre2 = format!("{}    ", i_);
        let cc = ct(&pre2, &ctl);
        n_used = if cp.is_some() { 3 } else { 2 } + 1;
        let Some(cc) = cc.filter(|c| &c.0 == m1 || Some(&c.0) == cp.as_ref()) else { unsup("EH: placement shape") };
        if stmts.get(k0 + n_used).map(String::as_str) != Some(&format!("{}}}", i_)) {
            unsup("EH: placement shape");
        }
        check = true;
        c = match &cp {
            Some(cp) => ct(&pre2, &ctl.replace(&format!("({})", cp), &format!("({})", m1))).unwrap_or_else(|| raise("AttributeError", "'NoneType' object has no attribute 'group'")),
            None => cc,
        };
    } else if let Some(c0) = nxt.first().and_then(|l| ct(&i_, l)) {
        (c, n_used, check) = (c0, 1, false);
    } else {
        unsup("EH: placement shape");
    }
    let args = c.1.clone();
    if re!(r"\bt\d+\b").is_match(&args) {
        unsup("EH: placement arguments read temporaries");
    }
    let na = nargs(&args);
    let cls = format!("P_{:08x}", va);
    let sub = format!("struct {} {{ int pad[1]; {}({}); __forceinline static void* operator new(unsigned int, void* w){} {{ return w; }} static void operator delete(void*, void*); }};",
                      cls, cls, vec!["unsigned int"; na].join(", "), if check { " throw()" } else { "" });
    let mut out: Vec<String> = stmts[..k0].to_vec();
    out.push(format!("{}new ((void*)({})) {}({});", i_, c.0, cls, args));
    out.extend(stmts.get(k0 + 1 + n_used..).unwrap_or(&[]).iter().filter(|l| py_strip(l) != "__EH(-1);").cloned());
    let sig = eh_sig(lf, va, typed);
    let used: BTreeSet<String> = re!(r"\b(t\d+)\b").captures_iter(&out.join("\n")).map(|c| c[1].to_string()).collect();
    let mut decls: Vec<String> = decls.into_iter().filter(|d| { let x = dn(d); used.contains(&x) || !x.starts_with('t') }).collect();
    let mut h = head(em);
    h.push(sub);
    decls.extend(out);
    format!("{}\n\n{}{{\n{}\n}}\n", h.join("\n"), sig, decls.join("\n"))
}

/// eh_try
fn eh_try(lf: &mut Lifter, em: &mut Emitter, va: i64, params: &[String], typed: &[String]) -> String {
    let eh = lf.eh.clone().unwrap();
    let (tries, st) = (&eh.tries, &eh.states);
    if tries.len() != 1 || st.iter().any(|x| x.kind != "none") {
        let k: BTreeSet<&str> = st.iter().map(|x| x.kind).collect();
        unsup(format!("EH: {} try blocks with {} states", tries.len(), k.into_iter().collect::<Vec<_>>().join("/")));
    }
    let t = &tries[0];
    if t.low != t.high || t.catches.len() != 1 || t.catches[0].disp.is_some_and(|d| d != 0) {
        unsup("EH: a try other than one catch without an object");
    }
    let hd = &t.catches[0].handler;
    let (mut decls, mut stmts) = body_parts(em);
    let mut catch_code: Vec<String> = vec![];
    if let Some(rm) = stmts.iter().position(|l| py_strip(l) == "__EHRESUME;") {
        if stmts[rm] != "    __EHRESUME;" || !stmts[rm + 1..].iter().any(|l| re!(r"^    return\b").is_match(l)) {
            unsup("EH: a catch's own code that does not return");
        }
        catch_code = stmts[rm + 1..].iter().filter(|l| !py_strip(l).is_empty()).cloned().collect();
        stmts.truncate(rm);
        if !stmts.iter().any(|l| py_strip(l) == "__EH(-1);") {
            stmts.push("    __EH(-1);".into());
        }
    }
    let mk = r"^\s*__EH\(-?\d+\);$";
    let marks = stmts_marks(&stmts, mk);
    let low = t.low.unwrap_or_else(|| raise("TypeError", "%d format: a real number is required, not NoneType"));
    let got: Vec<String> = marks.iter().map(|&k| py_strip(&stmts[k]).to_string()).collect();
    if got != [format!("__EH({});", low), "__EH(-1);".to_string()] {
        unsup(format!("EH: try state sequence [{}]", got.iter().map(|s| crate::py_repr(s)).collect::<Vec<_>>().join(", ")));
    }
    let (k0, k1) = (marks[0], marks[1]);
    if ind(&stmts[k1]) < ind(&stmts[k0]) {
        let j = (k0 + 1..stmts.len()).find(|&q| ind(&stmts[q]) < ind(&stmts[k0])).unwrap_or_else(|| raise("StopIteration", ""));
        if (j..k1).any(|q| py_strip(&stmts[q]) != "}") {
            unsup("EH: a try's end is not its block's end");
        }
        let mut s2 = stmts[..j].to_vec();
        s2.push(format!("{}__EH(-1);", " ".repeat(ind(&stmts[k0]))));
        s2.extend(stmts[j..k1].iter().cloned());
        s2.extend(stmts[k1 + 1..].iter().cloned());
        stmts = s2;
    } else if ind(&stmts[k1]) != ind(&stmts[k0]) {
        unsup("EH: try state stores at different depths");
    }
    let text = stmts.join("\n");
    for m in re!(r"(?m)^\s+\*\(int\*\)&\((a\d+)\) = \(int\)\((t\d+)\);$").captures_iter(&text) {
        let (a, tx) = (m[1].to_string(), m[2].to_string());
        if has(&format!(r"(?m)^\s+{} = \(int\)\(\(int\)\({}\)\);$", tx, a), &text) {
            let d = rx(&format!(r"^\s+(\*\(int\*\)&\({a}\) = \(int\)\({tx}\)|{tx} = \(int\)\(\(int\)\({a}\)\));$", a = a, tx = tx));
            stmts.retain(|x| !d.is_match(x));
            stmts = stmts.iter().map(|x| subl(&w(&tx), &a, x)).collect();
        }
    }
    let text = stmts.join("\n");
    let mut self_spill: Option<i64> = None;
    for m in re!(r"(?m)^\s+(v_l\d+) = \(int\)\(\(int\)\(self\)\);$").captures_iter(&text) {
        let v = m[1].to_string();
        if count(&format!(r"\b{} = ", v), &text) == 1 && !has(&format!(r"&\(?{}\b", v), &text) {
            let m0 = py_strip(&m[0]).to_string();
            stmts.retain(|x| py_strip(x) != m0);
            stmts = stmts.iter().map(|x| subl(&w(&v), "(int)(self)", x)).collect();
            let d = rx(&format!(r" {};$", v));
            decls.retain(|x| !d.is_match(x));
            self_spill = Some(-v[3..].parse::<i64>().unwrap());
        }
    }
    let (s2, d2) = inline_single(stmts, decls);
    stmts = s2;
    decls = d2;
    let (k0, k1) = unpack2(stmts_marks(&stmts, mk));
    let used: BTreeSet<String> = re!(r"\b(t\d+)\b").captures_iter(&[stmts.clone(), catch_code.clone()].concat().join("\n")).map(|c| c[1].to_string()).collect();
    decls.retain(|d| { let x = dn(d); used.contains(&x) || !x.starts_with('t') });
    let pad = " ".repeat(ind(&stmts[k0]));
    let mut region: Vec<String> = stmts[k0 + 1..k1].to_vec();
    let after = stmts[k1 + 1..].join("\n");
    let tqs: BTreeSet<String> = re!(r"(?m)^\s+(t\d+) = ").captures_iter(&region.join("\n")).map(|c| c[1].to_string()).collect();
    for tq in tqs {
        if has(&w(&tq), &after) {
            continue;
        }
        let wr = rx(&w(&tq));
        let first = region.iter().position(|l| wr.is_match(l)).unwrap_or_else(|| raise("StopIteration", ""));
        if !has(&format!(r"^\s+{} = ", tq), &region[first]) || wr.is_match(region[first].split_once('=').map(|x| x.1).unwrap_or("")) {
            continue;
        }
        region = region.iter().map(|l| wr.replace_all(l, regex::NoExpand(&format!("{}e", tq))).to_string()).collect();
        decls.push(format!("    int {}e;", tq));
    }
    let mut changed = true;
    while changed {
        changed = false;
        for q in 0..region.len() {
            let rq = region[q].clone();
            let Some(m) = re!(r"^(\s+)(t\d+e?) = (\(int\)\(\*\(int\*\)[^;]*\));$").captures(&rq) else { continue };
            if !pure(&m[3]) {
                continue;
            }
            let tq = m[2].to_string();
            if has(&w(&tq), &after) || count(&format!(r"(?m)^\s+{} = ", tq), &region.join("\n")) != 1 {
                continue;
            }
            let (mut j, mut copies) = (q + 1, vec![]);
            let cre = rx(&format!(r"^{}(v_l\d+) = \(int\)\({}\);$", regex::escape(&m[1]), tq));
            while j < region.len() {
                let Some(c) = cre.captures(&region[j]) else { break };
                copies.push(c[1].to_string());
                j += 1;
            }
            if copies.is_empty() {
                continue;
            }
            let mut new = vec![format!("{}{} = {};", &m[1], copies[0], &m[3])];
            new.extend(copies.iter().zip(copies.iter().skip(1)).map(|(p_, c)| format!("{}{} = (int)({});", &m[1], c, p_)));
            let last = copies.last().unwrap().clone();
            let mut r2 = region[..q].to_vec();
            r2.extend(new);
            r2.extend(region[j..].iter().map(|x| subl(&w(&tq), &last, x)));
            region = r2;
            let d = rx(&format!(r" {};$", tq));
            decls.retain(|x| !d.is_match(x));
            changed = true;
            break;
        }
    }
    let mut s2 = stmts[..k0 + 1].to_vec();
    s2.extend(region);
    s2.extend(stmts[k1..].iter().cloned());
    let (stmts, decls) = inline_single(s2, decls);
    let (k0, k1) = unpack2(stmts_marks(&stmts, mk));
    let inner: Vec<String> = stmts[k0 + 1..k1].iter().map(|l| format!("    {}", l)).collect();
    let internal: BTreeSet<i64> = [-4, 0, 4, 8, 12].iter().map(|d| eh.node + d).collect();
    let alltext = [stmts.clone(), decls.clone()].concat().join("\n");
    let (mut names, mut own) = (vec![], vec![]);
    for &off in &hd.reads {
        if internal.contains(&off) {
            continue;
        }
        let nm = if off >= 4 { format!("a{}", off) } else { format!("v_l{}", -off) };
        if Some(off) == self_spill {
            names.push("(int)(self)".to_string());
        } else if params.contains(&nm) || has(&w(&nm), &alltext) {
            names.push(format!("(int)({})", nm));
        } else if off < 0 {
            own.push(nm.clone());
            names.push(format!("(int)&{}", nm));
        } else {
            unsup(format!("EH: the catch reads an argument slot {}", off));
        }
    }
    let mut handler: Vec<String> = own.iter().map(|n| format!("        int {};", n)).collect();
    if !names.is_empty() {
        handler.push(format!("        __lift_catch_use({});", names.join(", ")));
    }
    if hd.kind == "rethrow" {
        handler.push("        throw;".into());
    } else {
        handler.extend(catch_code.iter().map(|l| format!("    {}", l)));
    }
    let handler: Vec<String> = handler.into_iter().map(|h| format!("{}{}", pad.get(4..).unwrap_or(""), h)).collect();
    let mut out: Vec<String> = stmts[..k0].to_vec();
    out.push(format!("{}try {{", pad));
    out.extend(inner);
    out.push(format!("{}}} catch (...) {{", pad));
    out.extend(handler);
    out.push(format!("{}}}", pad));
    out.extend(stmts[k1 + 1..].iter().cloned());
    let mut em_head = head(em);
    if !names.is_empty() {
        em_head.push("void __lift_catch_use(...);".into());
    }
    let sig = eh_sig(lf, va, typed);
    let text = [decls, out].concat().join("\n");
    let text = re!(r"\bv_l(\d+)\b").replace_all(&text, |c: &regex::Captures| format!("vf_{:04}", 5000 - c[1].parse::<i64>().unwrap())).to_string();
    format!("{}\n\n{}{{\n{}\n}}\n", em_head.join("\n"), sig, text)
}

#[allow(dead_code)]
const _DECL: &str = DECL;
