//! tools/cheapunit.py's trim unit (agent M): the file-scope structure (_scan, _fs_functions, file_scope_points),
//! trim_plan, span_of, unit_for(kinds=("trim",)) and Unit.make with `#line`, as symkeys.trimmed uses them (--trim).
//! The pch units (build_pch, /Yc /Yu) and the rwsweep / converge side are not here. Positions are byte offsets.

use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

macro_rules! re {
    ($s:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($s).unwrap())
    }};
}

/// (depth-0 `;` ends outside #if blocks, preprocessor line ends, (position, depth) after each brace)
fn scan(text: &str) -> (Vec<usize>, Vec<usize>, Vec<(usize, i64)>) {
    let t = text.as_bytes();
    let n = t.len();
    let (mut semis, mut pends, mut marks) = (vec![], vec![], vec![]);
    let (mut depth, mut cond, mut k, mut bol) = (0i64, 0i64, 0usize, true);
    let find = |s: &[u8], from: usize| -> Option<usize> { t.get(from..)?.windows(s.len()).position(|w| w == s).map(|i| i + from) };
    while k < n {
        let c = t[k];
        if bol && (c == b' ' || c == b'\t') {
            k += 1;
            continue;
        }
        if bol && c == b'#' {
            let mut e = k;
            loop {
                match find(b"\n", e) {
                    None => {
                        e = n;
                        break;
                    }
                    Some(x) => e = x,
                }
                if t[e - 1] == b'\\' || (t[e - 1] == b'\r' && e >= 2 && t[e - 2] == b'\\') {
                    e += 1;
                    continue;
                }
                break;
            }
            let w = re!(r"^#\s*(\w+)").captures(&text[k..e]).map(|m| m[1].to_string()).unwrap_or_default();
            if w == "if" || w == "ifdef" || w == "ifndef" {
                cond += 1;
            } else if w == "endif" {
                cond -= 1;
            }
            pends.push((e + 1).min(n));
            k = e + 1;
            bol = true;
            continue;
        }
        bol = false;
        if c == b'\n' {
            bol = true;
            k += 1;
        } else if c == b'"' || c == b'\'' {
            k += 1;
            while k < n && t[k] != c && t[k] != b'\n' {
                k += if t[k] == b'\\' { 2 } else { 1 };
            }
            k += 1;
        } else if t[k..].starts_with(b"//") {
            k = find(b"\n", k).unwrap_or(n);
        } else if t[k..].starts_with(b"/*") {
            k = find(b"*/", k + 2).map(|e| e + 2).unwrap_or(n);
        } else if c == b'{' {
            depth += 1;
            marks.push((k + 1, depth));
            k += 1;
        } else if c == b'}' {
            depth -= 1;
            marks.push((k + 1, depth));
            k += 1;
        } else {
            if c == b';' && depth == 0 && cond == 0 {
                semis.push(k + 1);
            }
            k += 1;
        }
    }
    (semis, pends, marks)
}

fn depth_at(marks: &[(usize, i64)], p: usize) -> i64 {
    let i = marks.partition_point(|m| m.0 <= p);
    if i > 0 { marks[i - 1].1 } else { 0 }
}

/// (name, qualifier, head start, body start, end) of the file-scope function definitions
pub type Fs = (String, Option<String>, usize, usize, usize);

pub fn fs_functions(text: &str) -> Vec<Fs> {
    let (semis, pends, marks) = scan(text);
    let fns: Vec<_> = il2c::il2c::functions(text).into_iter().filter(|f| depth_at(&marks, f.2) == 0).collect();
    let ends: Vec<usize> = semis.iter().chain(pends.iter()).copied().chain(fns.iter().map(|f| f.3)).collect::<BTreeSet<_>>().into_iter().collect();
    fns.into_iter().map(|(name, _p, b, e, d)| {
        let i = ends.partition_point(|&x| x <= d);
        let hs = if i > 0 { ends[i - 1] } else { 0 };
        let q = re!(r"(\w+)\s*::\s*$").captures(&text[hs..d]).map(|m| m[1].to_string());
        (name, q, hs, b, e)
    }).collect()
}

pub fn file_scope_points(text: &str) -> Vec<usize> {
    let (semis, _pends, marks) = scan(text);
    let mut pts: BTreeSet<usize> = semis.into_iter().collect();
    pts.extend(fs_functions(text).iter().map(|f| f.4));
    let mut cond = 0;
    for m in re!(r"(?m)^[ \t]*#[ \t]*(\w+)[^\n]*(?:\n|$)").captures_iter(text) {
        let w = &m[1];
        let (s, e) = (m.get(0).unwrap().start(), m.get(0).unwrap().end());
        if w == "if" || w == "ifdef" || w == "ifndef" {
            cond += 1;
        } else if w == "endif" {
            cond -= 1;
            if cond == 0 && depth_at(&marks, s) == 0 {
                pts.insert(e);
            }
        } else if cond == 0 && depth_at(&marks, s) == 0 {
            pts.insert(e);
        }
    }
    pts.into_iter().collect()
}

fn idents(text: &str) -> HashSet<String> {
    let bare = re!(r#"(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*""#).replace_all(text, " ");
    re!(r"[A-Za-z_]\w*").find_iter(&bare).map(|m| m.as_str().to_string()).collect()
}

/// [(start, end)] of the file-scope definitions outside [lo, hi) that the span does not reach by name
pub fn trim_plan(text: &str, lo: usize, hi: usize) -> Vec<(usize, usize)> {
    let fns = fs_functions(text);
    let mut need = idents(&text[lo..hi]);
    let mut keep: HashSet<usize> = HashSet::new();
    let inside = |hs: usize, e: usize| hs < hi && e > lo;
    let mut changed = true;
    while changed {
        changed = false;
        for (i, (name, qual, hs, _b, e)) in fns.iter().enumerate() {
            if keep.contains(&i) || inside(*hs, *e) {
                continue;
            }
            let base = name.trim_start_matches('~');
            let body = &text[*hs..*e];
            if name.starts_with("operator") || need.contains(base)
                || qual.as_ref().is_some_and(|q| (name == q || *name == format!("~{}", q)) && need.contains(q))
                || (body.contains('#') && re!(r"(?m)^[ \t]*#").is_match(body)) {
                keep.insert(i);
                need.extend(idents(body));
                changed = true;
            }
        }
    }
    fns.iter().enumerate().filter(|(i, f)| !keep.contains(i) && !inside(f.2, f.4)).map(|(_, f)| (f.2, f.4)).collect()
}

fn func_decl(pat: &str) -> String {
    let p = c2core::func_pat(pat);
    match re!(r"^(\w+)@(\w+)$").captures(&p) {
        Some(m) => format!("?{}@{}@", &m[1], &m[2]),
        None => p,
    }
}

/// span_of(text, name): the file-scope definition rwsweep.body_of finds (None: not found)
pub fn span_of(text: &str, name: &str) -> Option<(usize, usize)> {
    let mut fns = fs_functions(text);
    fns.sort_by_key(|f| f.2);
    let fd = name.to_string();
    let fn_ = lift2il::py::catch(|| il2c::il2c::body_of(text, &func_decl(&fd))).ok()?;
    let w = fn_.4;
    match fns.iter().filter(|f| f.2 <= w && w < f.4).last() {
        Some(h) => Some((h.2, h.4)),
        None => Some((fn_.4, fn_.3)),
    }
}

/// cheapunit.Unit of kind "trim" with `#line` and a path (pre "", line0 1)
pub struct Trim {
    pub lo: usize,
    pub hi: usize,
    pub cut: Vec<(usize, usize)>,
    pub path: String,
}

impl Trim {
    fn line(&self, text: &str, pos: usize, delta: i64) -> String {
        format!("#line {} \"{}\"\n", 1 + text[..pos].matches('\n').count() as i64 + delta, self.path.replace('\\', "/"))
    }

    fn seg(&self, text: &str, a: usize, b: usize, delta: i64) -> String {
        let (mut out, mut k) = (String::new(), a);
        for &(s, e) in &self.cut {
            if s < a || e > b {
                continue;
            }
            out += &text[k..s];
            out += "\n";
            out += &self.line(text, e, delta);
            k = e;
        }
        out + &text[k..b]
    }

    /// Unit.make(text): the unit itself through the trimmed unit
    pub fn make(&self, text: &str) -> String {
        self.line(text, 0, 0) + &self.seg(text, 0, self.lo, 0) + &text[self.lo..self.hi] + &self.seg(text, self.hi, text.len(), 0)
    }

    pub fn cl_extra(&self) -> Vec<String> {
        vec![format!("/I{}", std::path::Path::new(&self.path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default())]
    }
}

/// unit_for(text, name, path=src, kinds=("trim",))[0]
pub fn trim_unit(text: &str, name: &str, src: &str) -> Option<Trim> {
    let (start, end) = span_of(text, name)?;
    let lo = file_scope_points(text).into_iter().filter(|&p| p <= start).max().unwrap_or(0);
    let mut cut = trim_plan(text, lo, end);
    if cut.is_empty() {
        return None;
    }
    cut.sort();
    let path = std::path::absolute(src).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| src.to_string());
    Some(Trim { lo, hi: end, cut, path })
}

/// symkeys.trimmed: the trimmed unit written to keep/src/<name> -> (path, extra cl args, what was removed)
pub fn trimmed(src: &str, func: &str, keep: &str) -> Option<(String, Vec<String>, String)> {
    let text = il2c::read_text(src).ok()?;
    if func.is_empty() || func.starts_with('~') {
        return None;
    }
    let u = trim_unit(&text, func, src)?;
    let base = std::path::Path::new(src).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let d = std::path::Path::new(keep).join("src");
    let _ = std::fs::create_dir_all(&d);
    let p = d.join(base).to_string_lossy().to_string();
    il2c::write_text(&p, &u.make(&text)).ok()?;
    Some((p, u.cl_extra(), format!("{} of {} file-scope definitions removed", u.cut.len(), fs_functions(&text).len())))
}
