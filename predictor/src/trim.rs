use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

/// Zero-PCH file-scope C++ definition trimmer matching `tools/cheapunit.py` (`trim_plan` + `#line`).

#[derive(Clone, Debug)]
pub struct FsFunc {
    pub name: String,
    pub qual: Option<String>,
    pub hs: usize,
    pub b: usize,
    pub e: usize,
}

pub struct TrimPlan {
    pub lo: usize,
    pub hi: usize,
    pub cut: Vec<(usize, usize)>,
    pub total_fns: usize,
    pub orig_path: String,
    line_starts: Vec<usize>,
}

impl TrimPlan {
    fn src_line(&self, pos: usize) -> usize {
        self.line_starts.partition_point(|&s| s <= pos).max(1)
    }

    fn line_dir(&self, pos: usize, delta: isize) -> String {
        let ln = (self.src_line(pos) as isize + delta).max(1);
        let esc = self.orig_path.replace('\\', "\\\\").replace('"', "\\\"");
        format!("#line {} \"{}\"\n", ln, esc)
    }

    fn seg(&self, text: &str, a: usize, b: usize, delta: isize) -> String {
        let mut out = String::new();
        let mut k = a;
        for &(s, e) in &self.cut {
            if s < a || e > b {
                continue;
            }
            out.push_str(&text[k..s]);
            out.push('\n');
            out.push_str(&self.line_dir(e, delta));
            k = e;
        }
        out.push_str(&text[k..b]);
        out
    }

    /// Rebuilds the full file for an edited target body `mid` replacing `full_text[lo..hi]`.
    pub fn make_for_mid(&self, full_text: &str, mid: &str) -> String {
        let orig_nl = full_text[self.lo..self.hi]
            .bytes()
            .filter(|&b| b == b'\n')
            .count() as isize;
        let mid_nl = mid.bytes().filter(|&b| b == b'\n').count() as isize;
        let delta = mid_nl - orig_nl;

        let mut out = String::with_capacity(full_text.len());
        if !self.orig_path.is_empty() {
            out.push_str(&self.line_dir(0, 0));
        }
        out.push_str(&self.seg(full_text, 0, self.lo, 0));
        out.push_str(mid);
        out.push_str(&self.seg(full_text, self.hi, full_text.len(), delta));
        out
    }

    /// Rebuilds an unedited trimmed unit (`mid == &full_text[lo..hi]`).
    pub fn make(&self, full_text: &str) -> String {
        self.make_for_mid(full_text, &full_text[self.lo..self.hi])
    }
}

struct ScanInfo {
    semis: Vec<usize>,
    pends: Vec<usize>,
    marks: Vec<(usize, i32)>,
}

fn scan_file_scope(text: &str) -> ScanInfo {
    let b = text.as_bytes();
    let n = b.len();
    let mut semis = Vec::new();
    let mut pends = Vec::new();
    let mut marks = Vec::new();
    let mut depth = 0i32;
    let mut cond = 0i32;
    let mut k = 0usize;
    let mut bol = true;

    static PP_RE: OnceLock<Regex> = OnceLock::new();
    let pp_re = PP_RE.get_or_init(|| Regex::new(r"^#\s*(\w+)").unwrap());

    while k < n {
        let c = b[k];
        if bol && (c == b' ' || c == b'\t') {
            k += 1;
            continue;
        }
        if bol && c == b'#' {
            let mut e = k;
            loop {
                match b[e..].iter().position(|&x| x == b'\n') {
                    None => {
                        e = n;
                        break;
                    }
                    Some(rel) => {
                        e += rel;
                        if (e > 0 && b[e - 1] == b'\\')
                            || (e > 1 && b[e - 1] == b'\r' && b[e - 2] == b'\\')
                        {
                            e += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
            if let Some(cap) = pp_re.captures(&text[k..e]) {
                match &cap[1] {
                    "if" | "ifdef" | "ifndef" => cond += 1,
                    "endif" => cond -= 1,
                    _ => {}
                }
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
            let q = c;
            k += 1;
            while k < n && b[k] != q && b[k] != b'\n' {
                k += if b[k] == b'\\' { 2 } else { 1 };
            }
            k = (k + 1).min(n);
        } else if c == b'/' && k + 1 < n && b[k + 1] == b'/' {
            k = b[k..]
                .iter()
                .position(|&x| x == b'\n')
                .map(|r| k + r)
                .unwrap_or(n);
        } else if c == b'/' && k + 1 < n && b[k + 1] == b'*' {
            k = b[k + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map(|r| k + 2 + r + 2)
                .unwrap_or(n);
        } else if c == b'{' {
            depth += 1;
            marks.push((k + 1, depth));
            k += 1;
        } else if c == b'}' {
            depth -= 1;
            marks.push((k + 1, depth));
            k += 1;
        } else if c == b';' {
            if depth == 0 && cond == 0 {
                semis.push(k + 1);
            }
            k += 1;
        } else {
            k += 1;
        }
    }
    ScanInfo {
        semis,
        pends,
        marks,
    }
}

fn depth_at(marks: &[(usize, i32)], p: usize) -> i32 {
    let i = marks.partition_point(|&(pos, _)| pos <= p);
    if i > 0 {
        marks[i - 1].1
    } else {
        0
    }
}

fn match_brace_fwd(text: &str, open_pos: usize) -> Option<usize> {
    let b = text.as_bytes();
    let n = b.len();
    let mut k = open_pos;
    let mut depth = 0i32;
    while k < n {
        let c = b[k];
        if c == b'"' || c == b'\'' {
            let q = c;
            k += 1;
            while k < n && b[k] != q && b[k] != b'\n' {
                k += if b[k] == b'\\' { 2 } else { 1 };
            }
            k += 1;
        } else if c == b'/' && k + 1 < n && b[k + 1] == b'/' {
            k = b[k..]
                .iter()
                .position(|&x| x == b'\n')
                .map(|r| k + r + 1)
                .unwrap_or(n);
        } else if c == b'/' && k + 1 < n && b[k + 1] == b'*' {
            k = b[k + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map(|r| k + 2 + r + 2)
                .unwrap_or(n);
        } else if c == b'{' {
            depth += 1;
            k += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(k + 1);
            }
            k += 1;
        } else {
            k += 1;
        }
    }
    None
}

/// Finds top-level (`depth == 0`) C++ function definitions in `text`.
pub fn fs_functions(text: &str) -> Vec<FsFunc> {
    static FN_HDR_RE: OnceLock<Regex> = OnceLock::new();
    static QUAL_RE: OnceLock<Regex> = OnceLock::new();
    let hdr_re = FN_HDR_RE.get_or_init(|| {
        Regex::new(
            r"(?s)(~?[A-Za-z_]\w*|operator\s*(?:\(\s*\)|\[\s*\]|[^\s(;]+))\s*\(([^()]*)\)\s*(?:const\s*)?(?::[^{;]+)?\{",
        )
        .unwrap()
    });
    let qual_re = QUAL_RE.get_or_init(|| Regex::new(r"(\w+)\s*::\s*$").unwrap());

    let scan = scan_file_scope(text);
    let mut raw = Vec::new();
    let mut prev_end = 0usize;
    for m in hdr_re.captures_iter(text) {
        let full = m.get(0).unwrap();
        if full.start() < prev_end {
            continue;
        }
        let d = m.get(1).unwrap().start();
        if depth_at(&scan.marks, d) != 0 {
            continue;
        }
        let name = m[1].trim().to_string();
        if matches!(
            name.as_str(),
            "if" | "else" | "while" | "for" | "switch" | "catch" | "sizeof"
        ) {
            continue;
        }
        let b = full.end() - 1;
        let Some(e) = match_brace_fwd(text, b) else {
            continue;
        };
        prev_end = e;
        raw.push((name, d, b, e));
    }

    let mut ends: Vec<usize> = scan
        .semis
        .iter()
        .chain(scan.pends.iter())
        .copied()
        .chain(raw.iter().map(|r| r.3))
        .collect();
    ends.sort_unstable();
    ends.dedup();

    raw.into_iter()
        .map(|(name, d, b, e)| {
            let idx = ends.partition_point(|&x| x <= d);
            let hs = if idx > 0 { ends[idx - 1] } else { 0 };
            let qual = qual_re.captures(&text[hs..d]).map(|c| c[1].to_string());
            FsFunc {
                name,
                qual,
                hs,
                b,
                e,
            }
        })
        .collect()
}

fn collect_idents(text: &str) -> HashSet<String> {
    static COMM_STR_RE: OnceLock<Regex> = OnceLock::new();
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();
    let cs_re = COMM_STR_RE
        .get_or_init(|| Regex::new(r#"(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*""#).unwrap());
    let id_re = IDENT_RE.get_or_init(|| Regex::new(r"[A-Za-z_]\w*").unwrap());
    let bare = cs_re.replace_all(text, " ");
    id_re
        .find_iter(&bare)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// Builds a `TrimPlan` for `[lo, hi)` (removing unreachable file-scope functions outside `[lo, hi)`).
pub fn build_trim_plan(
    text: &str,
    lo: usize,
    hi: usize,
    orig_path: Option<&Path>,
) -> Option<(TrimPlan, usize, usize)> {
    static PP_HASH_RE: OnceLock<Regex> = OnceLock::new();
    let pp_re = PP_HASH_RE.get_or_init(|| Regex::new(r"(?m)^[ \t]*#").unwrap());

    let fns = fs_functions(text);
    let total_fns = fns.len();
    if fns.is_empty() {
        return None;
    }

    let mut need = collect_idents(&text[lo..hi]);
    let mut keep = vec![false; fns.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (i, fn_info) in fns.iter().enumerate() {
            if keep[i] || (fn_info.hs < hi && fn_info.e > lo) {
                continue;
            }
            let base = fn_info.name.trim_start_matches('~');
            let is_ctor_dtor = fn_info.qual.as_deref().map_or(false, |q| {
                (fn_info.name == q || fn_info.name == format!("~{}", q)) && need.contains(q)
            });
            let slice = &text[fn_info.hs..fn_info.e];
            let has_pp = slice.contains('#') && pp_re.is_match(slice);
            if fn_info.name.starts_with("operator")
                || need.contains(base)
                || is_ctor_dtor
                || has_pp
            {
                keep[i] = true;
                need.extend(collect_idents(slice));
                changed = true;
            }
        }
    }

    let cut: Vec<(usize, usize)> = fns
        .iter()
        .enumerate()
        .filter(|&(i, f)| !keep[i] && !(f.hs < hi && f.e > lo))
        .map(|(_, f)| (f.hs, f.e))
        .collect();
    if cut.is_empty() {
        return None;
    }

    let mut line_starts = vec![0usize];
    for (idx, &b) in text.as_bytes().iter().enumerate() {
        if b == b'\n' {
            line_starts.push(idx + 1);
        }
    }

    let orig_str = orig_path
        .map(|p| {
            std::fs::canonicalize(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string()
        })
        .unwrap_or_default();

    let n_cut = cut.len();
    Some((
        TrimPlan {
            lo,
            hi,
            cut,
            total_fns,
            orig_path: orig_str,
            line_starts,
        },
        n_cut,
        total_fns,
    ))
}

/// Finds `(lo, hi)` of a named function definition at file scope in `text` (matching `cheapunit.unit_for`).
pub fn find_func_span(text: &str, func_pat: &str) -> Option<(usize, usize)> {
    if func_pat.is_empty() || func_pat.starts_with('~') {
        return None;
    }
    let clean_name = func_pat
        .rsplit("::")
        .next()
        .unwrap_or(func_pat)
        .trim_start_matches('~');
    let hits: Vec<(usize, usize)> = fs_functions(text)
        .into_iter()
        .filter(|f| {
            f.name == func_pat
                || f.name == clean_name
                || f.qual
                    .as_ref()
                    .map_or(false, |q| format!("{}::{}", q, f.name).contains(func_pat))
        })
        .map(|f| (f.hs, f.e))
        .collect();
    if hits.len() == 1 {
        Some(hits[0])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_plan_cuts_unused_and_emits_line_directives() {
        let src = concat!(
            "int helper_unused(int x) {\n    return x * 2;\n}\n\n",
            "int helper_used(int x) {\n    return x + 1;\n}\n\n",
            "// src: test\n",
            "int target_fn(int a) {\n    return helper_used(a);\n}\n"
        );
        let lo = src.find("// src: test").unwrap();
        let hi = src.len();
        let (plan, n_cut, total_fns) =
            build_trim_plan(src, lo, hi, Some(Path::new("unit.cpp"))).expect("trim plan");
        assert_eq!(total_fns, 3);
        assert_eq!(n_cut, 1);

        let trimmed = plan.make(src);
        assert!(!trimmed.contains("helper_unused"));
        assert!(trimmed.contains("helper_used"));
        assert!(trimmed.contains("#line 1 \"unit.cpp\""));
        assert!(trimmed.contains("#line 3 \"unit.cpp\""));
    }
}
