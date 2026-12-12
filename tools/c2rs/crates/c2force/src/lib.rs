//! tools/c2force.py (docs/c2/c2force.md): compiles with c2's register, slot, colour and inline choices forced from a
//! directive file, as an oracle. A forced build is never a match (the user's no-tricks rule): this is a diagnostic.
//! Agent N's port (wave 3): the x64 path (cl 17.00, main64: replay, derive, reports, reviews, --json) and the shared
//! directive-file code. `c2scope c2force ...` takes c2force.py's arguments.


use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use trace::pyjson::{self, J};

pub mod review;
pub mod inline;
pub mod x64;

/// `re!(r"...")`: a regex compiled once.
#[macro_export]
macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

pub const NOTE: &str = "NOTE: forced output is an oracle, not a match. The forced listing was made by a patched c2 and must never be \
submitted or landed as a match; a match is stock cl compiling the source to the original's bytes.";

pub const FUNC_MAX: usize = 1023;
pub const VAR_MAX: usize = 255;
pub const FLOW_KINDS: [&str; 6] = ["tailmerge", "codemotion", "blockmove", "headmerge", "ftail", "crossjump"];
const READ_MORE_KINDS: [&str; 18] = ["slot", "sswap", "order", "hold", "scratch", "corder", "cwidth", "csplit", "cjoin",
                                     "swap", "fpreg", "spill", "unspill", "pad", "inline", "inlinelog", "prio", "riscify"];

// ------------------------------------------------------------------------------------------- run state

pub struct State {
    pub json: J,
    pub json_path: Option<String>,
    pub t0: std::time::Instant,
    pub pairs_n: i64,
    pub pair_tried: i64,
    pub pair_kept: Vec<String>,
    pub pair_stages: i64,
    pub inline_more: Vec<String>,
    pub slim: Option<String>,
    pub hint_rep: String,
    /// Capture: (complete lines, the current partial line) while a report is captured
    pub capture: Option<(Vec<String>, String)>,
}

pub fn st() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(State {
        json: J::obj(), json_path: None, t0: std::time::Instant::now(), pairs_n: 6, pair_tried: 0, pair_kept: vec![],
        pair_stages: 0, inline_more: vec![], slim: None, hint_rep: String::new(), capture: None,
    })).lock().unwrap_or_else(|e| e.into_inner())
}

pub fn jset(k: &str, v: J) {
    st().json.set(k, v);
}

// ------------------------------------------------------------------------------------------- output

/// HintBuild.write: stdout with the c2 build named in every command a hint quotes (`schedwant.py SRC` ->
/// `schedwant.py --c2 B SRC`); Capture: the complete lines kept while a report is captured.
pub fn write(x: &str) {
    use std::io::Write;
    let rep = st().hint_rep.clone();
    let s = if x.contains('`') && !rep.is_empty() { hint_sub(x, &rep) } else { x.to_string() };
    let _ = std::io::stdout().write_all(s.as_bytes());
    let _ = std::io::stdout().flush();
    let mut g = st();
    if let Some((lines, part)) = g.capture.as_mut() {
        part.push_str(x);
        let mut v: Vec<String> = part.split('\n').map(String::from).collect();
        *part = v.pop().unwrap_or_default();
        lines.extend(v);
    }
}

/// print(x)
pub fn say(x: &str) {
    write(x);
    write("\n");
}

/// HINT_TOOL.sub: `` `(tool)(.py)? `` not followed by `--c2 `.
fn hint_sub(x: &str, build: &str) -> String {
    let r = re!(r"`((?:c2trace|schedwant|icount|realize|slotwant|framefields|c2force|opsites|tsweep|regmap)(?:\.py)?) ");
    let mut out = String::new();
    let mut last = 0;
    for m in r.captures_iter(x) {
        let all = m.get(0).unwrap();
        if x[all.end()..].starts_with("--c2 ") {
            continue;
        }
        out.push_str(&x[last..all.start()]);
        out.push_str(&format!("`{} --c2 {} ", &m[1], build));
        last = all.end();
    }
    out.push_str(&x[last..]);
    out
}

pub fn progress(what: &str) {
    let el = st().t0.elapsed().as_secs_f64();
    let s = trace::driver::STATS.lock().unwrap().clone();
    eprintln!("c2force: [{:.1} s] {} ({} compile(s), {} cached)", el, what, s.0, s.1);
}

// ------------------------------------------------------------------------------------------- exits and --json

/// sys.exit(msg): the message on stderr, exit 1 (the --json record says why).
pub fn die(msg: &str) -> ! {
    {
        let mut g = st();
        if g.json.get("error").is_none() {
            g.json.set("error", J::Str(msg.to_string()));
        }
    }
    eprintln!("{}", msg);
    finish(1)
}

/// main's finally: the --json record written however the run ends, then the exit status.
pub fn finish(code: i32) -> ! {
    write_json_rec(code);
    let _ = std::io::Write::flush(&mut std::io::stdout());
    slim_sweep();
    std::process::exit(code)
}

fn write_json_rec(code: i32) {
    let (path, mut rec, t0) = {
        let g = st();
        (g.json_path.clone(), g.json.clone(), g.t0)
    };
    let Some(path) = path else { return };
    if !rec.has("verdict") {
        let cf = rec.get("compile_failed").map(|v| v.truthy()).unwrap_or(false);
        rec.set("verdict", J::Str(if code == 2 && cf { "COMPILE_FAILED" } else if code != 0 { "ERROR" } else { "DONE" }.into()));
        if !rec.has("error") {
            rec.set("error", if code == 0 { J::Null } else { J::Str(format!("exit status {} (the output says why)", code)) });
        }
    }
    rec.set("exit", J::Int(code as i64));
    let s = trace::driver::STATS.lock().unwrap().clone();
    if !rec.has("compiles") {
        rec.set("compiles", J::Int(s.0 as i64));
    }
    if !rec.has("cached") {
        rec.set("cached", J::Int(s.1 as i64));
    }
    if !rec.has("seconds") {
        rec.set("seconds", J::Float((t0.elapsed().as_secs_f64() * 10.0).round() / 10.0));
    }
    if !rec.has("rounds") {
        let mut r = J::obj();
        for k in ["bdiff", "rdiff", "lines", "compiles", "cached", "seconds", "verdict", "exit", "file"] {
            r.set(k, rec.get(k).cloned().unwrap_or(J::Null));
        }
        r.set("round", J::Int(1));
        rec.set("rounds", J::List(vec![r]));
    }
    let text = pyjson::dumps(&sort_keys(&rec), Some(1)) + "\n";
    let tmp = format!("{}.tmp", path);
    if std::fs::write(&tmp, text.replace('\n', if cfg!(windows) { "\r\n" } else { "\n" })).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn sort_keys(v: &J) -> J {
    match v {
        J::Obj(m) => {
            let b: BTreeMap<&String, &J> = m.iter().collect();
            let mut o = J::obj();
            for (k, x) in b {
                o.set(k, sort_keys(x));
            }
            o
        }
        J::List(l) => J::List(l.iter().map(sort_keys).collect()),
        x => x.clone(),
    }
}

/// json_path(argv): --json FILE before any `--`.
fn json_path(argv: &[String]) -> Option<String> {
    let (tool, _) = trace::driver::split_cl(argv);
    for (k, x) in tool.iter().enumerate() {
        if x == "--json" && k + 1 < tool.len() {
            return Some(tool[k + 1].clone());
        }
        if let Some(v) = x.strip_prefix("--json=") {
            return Some(v.to_string());
        }
    }
    None
}

// ------------------------------------------------------------------------------------------- text helpers

/// Python's text-mode read (cp1252, universal newlines) of a file, or None.
pub fn read_text(path: &str) -> Option<String> {
    std::fs::read(path).ok().map(|b| trace::driver::read_cp1252(&b))
}

/// Lines with their newline, as Python iterates a text file.
pub fn file_iter(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for ch in text.chars() {
        cur.push(ch);
        if ch == '\n' {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Python `" ".join(s.split())`
pub fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn basename(p: &str) -> String {
    std::path::Path::new(p).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Python repr of a str (the simple ASCII cases c2force prints).
pub fn py_repr(s: &str) -> String {
    il2c::py_repr(s)
}

/// directive_text: a directive file's line without its comment, as the DLLs read it; '' for a comment or blank line.
pub fn directive_text(line: &str) -> String {
    let s = line.trim_end_matches(['\r', '\n']);
    let w: Vec<&str> = s.split_whitespace().collect();
    if w.is_empty() || w[0].starts_with('#') {
        return String::new();
    }
    let cut = re!(r"[ \t]#").find(s).map(|m| &s[..m.start()]).unwrap_or(s);
    squash(cut)
}

/// file_lines(path): the directive lines of a C2FORCE file, in order.
pub fn file_lines(path: &str) -> Vec<String> {
    let t = read_text(path).unwrap_or_else(|| die(&format!("[Errno 2] No such file or directory: {}", py_repr(path))));
    file_iter(&t).iter().map(|x| directive_text(x)).filter(|x| !x.is_empty()).collect()
}

fn strip_comment(ln: &str) -> String {
    re!(r"\s#.*").replace_all(ln, "").trim().to_string()
}

/// name_limits(where, line)
pub fn name_limits(wh: &str, line: &str) {
    let w: Vec<String> = re!(r"\s#.*").replace_all(line, "").split_whitespace().map(String::from).collect();
    if w.len() > 1 && w[1].chars().count() > FUNC_MAX {
        die(&format!("c2force: {}: FUNC of {} characters (c2trace.dll reads at most {}): {}...", wh, w[1].chars().count(),
                     FUNC_MAX, line.chars().take(120).collect::<String>()));
    }
    if let Some(x) = w.iter().skip(2).find(|x| x.chars().count() > VAR_MAX) {
        die(&format!("c2force: {}: a VAR of {} characters (c2trace.dll reads at most {}): {}...", wh, x.chars().count(),
                     VAR_MAX, x.chars().take(120).collect::<String>()));
    }
}

/// read_directives(path): the reg lines (FUNC, VAR, REG).
pub fn read_directives(path: &str) -> Vec<(String, String, String)> {
    let t = read_text(path).unwrap_or_else(|| die(&format!("[Errno 2] No such file or directory: {}", py_repr(path))));
    let mut out = vec![];
    for ln in file_iter(&t) {
        let ln = strip_comment(&ln);
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f[0] == "inline" || f[0] == "inlinelog" {
            continue;
        }
        name_limits(path, &ln);
        if READ_MORE_KINDS.contains(&f[0]) || FLOW_KINDS.contains(&f[0]) || f[0] == "flowlog" {
            continue;
        }
        if f[0] != "reg" || f.len() != 4 {
            die(&format!("c2force: {}: {}: want `reg FUNC VAR REG`, `slot FUNC VAR OFF`, `corder FUNC A < B`, `cwidth FUNC \
                          VAR N`, `scratch ...` or `order ...`", path, py_repr(&ln)));
        }
        out.push((f[1].to_string(), f[2].to_string(), f[3].to_string()));
    }
    out
}

pub type More = indexmap::IndexMap<String, Vec<Vec<String>>>;

pub fn more_get<'a>(m: &'a More, k: &str) -> &'a [Vec<String>] {
    m.get(k).map(|v| v.as_slice()).unwrap_or(&[])
}

fn flow_no_on(k: &str) -> Option<&'static str> {
    Some(match k {
        "crossjump" => "FgCrossJumpRemove has no size or profitability rule. It returns 0 when the code is not `jcc L1; d = \
s1; jmp L2; L1: d = s2; L2:` (one assignment to the same destination in each arm, the jcc's target right after the jmp) \
or when the arms interfere; putting an assignment above the branch anywhere else changes what the other path reads. \
`c2trace.py merges SRC --func F --pairs` says per site which test failed",
        "headmerge" => "FgTryHeadMerge / FgDoCommonHeadMerge have no size or profitability rule: they hoist every leading \
instruction FgMdInstrsMatch finds identical in both successors (and not interfering with the branch's flags); a head they \
left differs (another register, operand or instruction), so there is nothing c2 could hoist. `c2trace.py merges SRC \
--func F --pairs` prints both heads per site",
        "ftail" => "FgTryTailMerge has no size rule: it merges every instruction FgMdInstrsMatch pairs; an unmerged tail \
differs (a register, an operand, an esp reference under _FCantMergeStackRef)",
        "blockmove" => "FgCanMoveCode tests reachability, not size: a block it does not move is entered by fall-through or \
does not end in a jump or return, and moving it would change the control flow",
        _ => return None,
    })
}

/// read_more(path): {kind: [fields after the kind]} of the non-reg lines, checked.
pub fn read_more(path: &str) -> More {
    let t = read_text(path).unwrap_or_else(|| die(&format!("[Errno 2] No such file or directory: {}", py_repr(path))));
    let mut out = More::new();
    for ln in file_iter(&t) {
        let ln = strip_comment(&ln);
        let f: Vec<String> = ln.split_whitespace().map(String::from).collect();
        if f.is_empty() || !(READ_MORE_KINDS.contains(&f[0].as_str()) || FLOW_KINDS.contains(&f[0].as_str()) || f[0] == "flowlog") {
            continue;
        }
        out.entry(f[0].clone()).or_default().push(f[1..].to_vec());
    }
    let j = |kw: &str, f: &[String]| py_repr(&std::iter::once(kw.to_string()).chain(f.iter().cloned()).collect::<Vec<_>>().join(" "));
    // (the defaultdict reads below add their keys, as Python's do: only the order of `out` matters, never printed)
    for f in more_get(&out, "inline") {
        if f.len() != 3 {
            die(&format!("c2force: {}: {}: want `inline FUNC CALLEE[#k] yes|no`", path, j("inline", f)));
        }
        inline::inline_line(&f[0], &f[1], &f[2], &format!("{}: {}", path, j("inline", f)));
    }
    for f in more_get(&out, "inlinelog") {
        if f.len() != 1 {
            die(&format!("c2force: {}: {}: want `inlinelog FUNC`", path, j("inlinelog", f)));
        }
    }
    let num = |s: &str| re!(r"^\d+$").is_match(s);
    for f in more_get(&out, "swap") {
        if f.len() != 2 || !num(&f[1]) {
            die(&format!("c2force: {}: {}: want `swap FUNC K` (K: the function's K-th operand sort)", path, j("swap", f)));
        }
    }
    for f in more_get(&out, "sswap") {
        if f.len() != 3 {
            die(&format!("c2force: {}: {}: want `sswap FUNC A B` (A and B trade slots)", path, j("sswap", f)));
        }
    }
    for f in more_get(&out, "pad") {
        if f.len() != 3 || !re!(r"^-?(?:0x[0-9a-fA-F]+|\d+)$").is_match(&f[1]) || !num(&f[2]) {
            die(&format!("c2force: {}: {}: want `pad FUNC OFF N` (test only: a hole of N bytes below offset OFF)", path, j("pad", f)));
        }
    }
    for kw in ["spill", "unspill"] {
        for f in more_get(&out, kw) {
            if f.len() != 2 {
                die(&format!("c2force: {}: {}: want `{} FUNC VAR[#k]`", path, j(kw, f), kw));
            }
        }
    }
    for f in more_get(&out, "riscify") {
        if f.len() != 3 || !num(&f[1]) || f[1].parse::<u64>().map(|v| v < 1).unwrap_or(true)
            || !["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "none"].contains(&f[2].as_str()) {
            die(&format!("c2force: {}: {}: want `riscify FUNC K REG|none` (cl 13.10: the K-th GetReg call)", path, j("riscify", f)));
        }
    }
    for f in more_get(&out, "prio") {
        if f.len() != 3 || !re!(r"^(?:first|last|same|(?:before|after):[^\s:#]+(?:#\d+)?|-?\d+)$").is_match(&f[2]) {
            die(&format!("c2force: {}: {}: want `prio FUNC VAR[#k] first|last|before:OTHER[#k]|after:OTHER[#k]|N`", path, j("prio", f)));
        }
    }
    for f in more_get(&out, "fpreg") {
        if f.len() != 3 || !(f[2] == "st" || f[2] == "mem") {
            die(&format!("c2force: {}: {}: want `fpreg FUNC VAR[#k] st|mem`", path, j("fpreg", f)));
        }
    }
    for f in more_get(&out, "corder") {
        if f.len() < 2 || !re!(r"^\S+(?: *< *\S+)+$").is_match(&f[1..].join(" ")) {
            die(&format!("c2force: {}: {}: want `corder FUNC VAR < VAR [< ..]`", path, j("corder", f)));
        }
    }
    for f in more_get(&out, "cwidth") {
        if f.len() != 3 || !num(&f[2]) {
            die(&format!("c2force: {}: {}: want `cwidth FUNC VAR N`", path, j("cwidth", f)));
        }
    }
    for f in more_get(&out, "csplit") {
        if f.len() != 2 {
            die(&format!("c2force: {}: {}: want `csplit FUNC VAR` (VAR opens a colour of its own)", path, j("csplit", f)));
        }
    }
    for f in more_get(&out, "cjoin") {
        if f.len() != 3 {
            die(&format!("c2force: {}: {}: want `cjoin FUNC A B` (A and B share a colour)", path, j("cjoin", f)));
        }
    }
    for k in FLOW_KINDS {
        for f in more_get(&out, k) {
            if f.len() == 3 && f[2] == "on" {
                if let Some(w) = flow_no_on(k) {
                    die(&format!("c2force: {}: {}: refused: {}", path, j(k, f), w));
                }
            }
            if f.len() != 3 || !re!(r"^L?\d+(?:,L?\d+)?(?:#\d+)?$").is_match(&f[1]) || !(f[2] == "on" || f[2] == "off")
                || (f[2] == "on" && !(k == "tailmerge" || k == "codemotion")) || (k == "tailmerge" && !f[1].contains(',')) {
                die(&format!("c2force: {}: {}: want `{} FUNC {} {}` (docs/c2/c2force.md \"Flow\")", path, j(k, f), k,
                             if k == "tailmerge" { "L<a>,L<b>[#k]" } else if k == "headmerge" { "L<a>[,L<b>][#k]" } else { "L<a>[#k]" },
                             if k == "tailmerge" || k == "codemotion" { "on|off" } else { "off" }));
            }
        }
    }
    for f in more_get(&out, "slot") {
        if f.len() != 3 || !re!(r"^(?:-?(?:0x[0-9a-fA-F]+|\d+)|p\d+)$").is_match(&f[2]) {
            die(&format!("c2force: {}: {}: want `slot FUNC VAR OFF` (x64: OFF pI for home I)", path, j("slot", f)));
        }
    }
    out
}

/// Python int(x, 0) for the directive offsets.
pub fn int0(s: &str) -> i64 {
    let (neg, t) = match s.strip_prefix('-') { Some(r) => (true, r), None => (false, s) };
    let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { i64::from_str_radix(h, 16).unwrap_or(0) } else { t.parse().unwrap_or(0) };
    if neg { -v } else { v }
}

// ------------------------------------------------------------------------------------------- colours and slots

/// parse_colour: corder:A<B[<..] / cwidth:VAR=N / csplit:VAR / cjoin:A,B -> (kind, rest of the file line).
pub fn parse_colour(text: &str) -> (String, String) {
    if let Some(m) = re!(r"^corder:([^<\s]+(?:<[^<\s]+)+)$").captures(text) {
        return ("corder".into(), m[1].split('<').collect::<Vec<_>>().join(" < "));
    }
    if let Some(m) = re!(r"^cwidth:([^=\s]+)=(\d+)$").captures(text) {
        return ("cwidth".into(), format!("{} {}", &m[1], &m[2]));
    }
    if let Some(m) = re!(r"^csplit:([^\s,]+)$").captures(text) {
        return ("csplit".into(), m[1].to_string());
    }
    if let Some(m) = re!(r"^cjoin:([^\s,]+),([^\s,]+)$").captures(text) {
        return ("cjoin".into(), format!("{} {}", &m[1], &m[2]));
    }
    die(&format!("c2force: --force {}: want corder:VAR<VAR[<..], cwidth:VAR=N, csplit:VAR or cjoin:A,B", py_repr(text)))
}

/// (FUNC, kind, rest)
pub type KDir = (String, String, String);

pub fn colour_lines(kdirs: &[KDir]) -> Vec<String> {
    kdirs.iter().map(|(f, k, rest)| format!("{} {} {}", k, f, rest)).collect()
}

#[derive(Clone, Debug)]
pub struct KEv {
    pub what: String,
    pub func: String,
    pub kind: String,
    pub text: String,
}

pub fn colour_log(log: &str) -> BTreeMap<i64, Vec<KEv>> {
    let mut ev: BTreeMap<i64, Vec<KEv>> = BTreeMap::new();
    let r = re!(r"^# c2force (\d+) (applied|same|refused) (\S+) (corder|cwidth|pad|csplit|cjoin) ?(.*)$");
    for ln in trace::driver::py_splitlines(log) {
        if !ln.starts_with("# c2force ") {
            continue;
        }
        if let Some(m) = r.captures(ln) {
            let t = m[5].strip_prefix(": ").unwrap_or(&m[5]).to_string();
            ev.entry(m[1].parse().unwrap()).or_default().push(KEv { what: m[2].into(), func: m[3].into(), kind: m[4].into(), text: t });
        }
    }
    ev
}

pub type Counts = BTreeMap<String, i64>;

pub fn count(c: &mut Counts, k: &str) {
    *c.entry(k.to_string()).or_insert(0) += 1;
}

pub fn report_colours(kdirs: &[KDir], base: usize, ev: &BTreeMap<i64, Vec<KEv>>, echo: &BTreeMap<i64, String>, fname: &str,
                      dead: &mut std::collections::BTreeSet<usize>) -> Counts {
    let mut counts = Counts::new();
    for (k, (f, kind, rest)) in kdirs.iter().enumerate() {
        let head = format!("  {} {:<22}", kind, rest);
        let i = (base + k) as i64;
        if matches!(echo.get(&i).map(String::as_str), Some("unsupported") | Some("bad")) {
            say(&format!("{} BAD directive (the DLL could not read it)", head));
            count(&mut counts, "bad");
            dead.insert(base + k);
            continue;
        }
        let es = ev.get(&i).cloned().unwrap_or_default();
        if es.is_empty() && (kind == "csplit" || kind == "cjoin") {
            say(&format!("{} not reached: colorElemental coloured no element named {} (a parameter, an element a \
                          parameter's home took, a name of no element, or no local frame elements)", head, rest.replace(' ', " / ")));
            count(&mut counts, "not reached");
            dead.insert(base + k);
            continue;
        }
        if es.is_empty() {
            say(&format!("{} not reached: the packer never ran for {} (no local frame elements, or not compiled)", head, f));
            count(&mut counts, "not reached");
            dead.insert(base + k);
            continue;
        }
        let e = es.last().unwrap();
        let w = match e.what.as_str() { "refused" => "REFUSED ", _ => "applied " };
        say(&format!("{} {}  {}{}", head, w, if e.what == "same" { "already: " } else { "" }, e.text.trim()));
        count(&mut counts, if e.what == "refused" { "refused" } else { "applied" });
        if e.what == "refused" {
            dead.insert(base + k);
            if kind == "cjoin" && re!(r"\b(conflict|size)\b").is_match(&e.text) {
                let p: Vec<&str> = rest.split_whitespace().collect();
                say(&format!("      (colorElemental's own {} test: no colouring of our elements puts them together, so the \
                              original's liveness, scopes or sizes differ: a source question; `slotwant.py SRC --func {} \
                              --asm-vs ORIG --diag` gives the wants the original's offsets show (its frame; which elements \
                              share), then `--want` them (with:{},{} if the original really shares them at one offset; \
                              partly overlapping offsets mean a smaller element, not a share): the model's edits and the \
                              source levers)", if e.text.contains("conflict") { "conflict" } else { "size" }, fname, p[0], p[1]));
            }
        }
    }
    counts
}

/// A slot event (SLINE): off / to / want are text (`pI` or a number).
#[derive(Clone, Debug)]
pub struct SEv {
    pub what: String,
    pub name: String,
    pub elem: i64,
    pub size: Option<i64>,
    pub off: Option<String>,
    pub to: Option<String>,
    pub slot: Option<(String, i64)>,
    pub want: Option<String>,
    pub why: Option<String>,
}

pub fn slot_log(log: &str) -> BTreeMap<i64, Vec<SEv>> {
    let r = re!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) elem (-?\d+)(?: size (-?\d+) (p?-?\d+))?(?: -> (p?-?\d+) slot (p?-?\d+) (-?\d+)| want (p?-?\d+))?(?:: (.*))?$");
    let mut ev: BTreeMap<i64, Vec<SEv>> = BTreeMap::new();
    for ln in trace::driver::py_splitlines(log) {
        if !ln.starts_with("# c2force ") {
            continue;
        }
        if let Some(m) = r.captures(ln) {
            let g = |i: usize| m.get(i).map(|x| x.as_str().to_string());
            ev.entry(m[1].parse().unwrap()).or_default().push(SEv {
                what: m[2].into(), name: m[4].into(), elem: m[5].parse().unwrap(), size: g(6).map(|x| x.parse().unwrap()),
                off: g(7), to: g(8), slot: g(9).map(|b| (b, m[10].parse().unwrap())), want: g(11), why: g(12),
            });
        }
    }
    ev
}

/// report_slots: one line per slot directive (index base + k).
pub fn report_slots(sdirs: &[(String, String, String)], base: usize, ev: &BTreeMap<i64, Vec<SEv>>, echo: &BTreeMap<i64, String>,
                    s0_x64: bool, fname: &str, dead: &mut std::collections::BTreeSet<usize>) -> Counts {
    let mut counts = Counts::new();
    for (k, (f, v, off)) in sdirs.iter().enumerate() {
        let i = (base + k) as i64;
        let es = ev.get(&i).cloned().unwrap_or_default();
        let head = format!("  slot {:<12} {:<6}", v, off);
        if matches!(echo.get(&i).map(String::as_str), Some("unsupported") | Some("bad")) {
            say(&format!("{} BAD directive (the DLL could not read it)", head));
            count(&mut counts, "bad");
            dead.insert(base + k);
            continue;
        }
        if es.is_empty() {
            let why = if f == fname && s0_x64 {
                format!("the packer coloured nothing for {} (its only frame elements are parameters: StackPacking returns \
                         before ColorStackElements; or not compiled)", f)
            } else if f != fname {
                format!("{} was not compiled (or another name)", f)
            } else {
                "not seen (the function's packing ran without reaching ColorStackElements' exit)".to_string()
            };
            say(&format!("{} not reached: {}", head, why));
            count(&mut counts, "not reached");
            dead.insert(base + k);
            continue;
        }
        let e = es.last().unwrap();
        let o = |x: &Option<String>| x.clone().unwrap_or_else(|| "None".into());
        if e.what == "applied" {
            let sl = e.slot.clone().unwrap_or(("None".into(), 0));
            say(&format!("{} applied  {} (elem {}, {} bytes): {} -> {}, in the slot at {} ({} bytes)", head, e.name, e.elem,
                         e.size.unwrap_or(0), o(&e.off), o(&e.to), sl.0, sl.1));
        } else if e.what == "same" {
            say(&format!("{} applied  {} (elem {}): already at {} (the packer's own choice)", head, e.name, e.elem, o(&e.off)));
        } else {
            let want_int = e.want.as_ref().filter(|w| !w.starts_with('p')).map(|w| w.parse::<i64>().unwrap());
            let mid = if e.elem >= 0 {
                format!(" (elem {}{}, kept at {}{})", e.elem, e.size.map(|s| format!(", {} bytes", s)).unwrap_or_default(), o(&e.off),
                        match (want_int, e.size) {
                            (Some(w), Some(s)) if s != 0 => format!("; wanted {}..{}", w, w + s - 1),
                            _ => String::new(),
                        })
            } else {
                String::new()
            };
            say(&format!("{} REFUSED  {}{}: {}", head, e.name, mid, o(&e.why)));
        }
        count(&mut counts, if e.what == "refused" { "refused" } else { "applied" });
        if e.what == "refused" {
            dead.insert(base + k);
        }
    }
    counts
}

// ------------------------------------------------------------------------------------------- dead lines, the file

/// The report's lines for a dead directive (report_reason over the captured lines).
pub fn report_reason(lines: &[String], cap: usize) -> Vec<String> {
    let head = re!(r"^  [a-z]");
    let Some(i) = lines.iter().rposition(|l| head.is_match(l)) else { return vec![] };
    let mut out = vec![squash(&lines[i])];
    for x in &lines[i + 1..] {
        let t = squash(x);
        if t.starts_with("refused ") || t.starts_with("BLOCKS ") || t.starts_with('(') || t.starts_with("cutting ")
            || t.starts_with("no edge ") || t.contains("not reached") {
            out.push(t);
        }
    }
    out.truncate(cap);
    out
}

pub fn dead_status(why: Option<&Vec<String>>) -> &'static str {
    let first = why.and_then(|w| w.first()).cloned().unwrap_or_default();
    match re!(r" (REFUSED|not reached|BAD|same) ").captures(&first).map(|m| m[1].to_string()).as_deref() {
        Some("not reached") => "NOT REACHED",
        Some("BAD") => "BAD",
        Some("same") => "SAME",
        _ => "REFUSED",
    }
}

/// rewrite_directives(path, lines, dead) (the x64 form: no fix, no extra).
pub fn rewrite_directives(path: &str, lines: &[String], dead: &std::collections::BTreeSet<usize>, why: &BTreeMap<usize, Vec<String>>) {
    let t = read_text(path).unwrap_or_default();
    let head: Vec<String> = file_iter(&t).into_iter().filter(|x| x.starts_with('#') && !["# dropped", "# trimmed", "# REFUSED",
        "# NOT REACHED", "# BAD", "# SAME", "#   ", "# REVIEW"].iter().any(|p| x.starts_with(p))).collect();
    let mut o = head.concat();
    for (k, x) in lines.iter().enumerate() {
        if !dead.contains(&k) {
            o += &format!("{}\n", x);
        }
    }
    for (k, x) in lines.iter().enumerate() {
        if dead.contains(&k) {
            o += &format!("# {}: {}\n", dead_status(why.get(&k)), x);
            for y in why.get(&k).cloned().unwrap_or_default() {
                o += &format!("#   {}\n", y);
            }
        }
    }
    write_text(path, &o);
    say(&format!("# {} rewritten: {} directive(s) that did nothing left out (refused or not reached; kept as `# REFUSED:` \
                  comments with the reason)", path, dead.len()));
}

/// open(path, "w").write(text): text mode (LF -> CRLF on Windows).
pub fn write_text(path: &str, text: &str) {
    let t = if cfg!(windows) { text.replace('\n', "\r\n") } else { text.to_string() };
    if let Err(e) = std::fs::write(path, t) {
        die(&format!("[Errno 2] {}: {}", e, py_repr(path)));
    }
}

// ------------------------------------------------------------------------------------------- pair trials

pub fn set_pairs(n: i64) {
    if n < 0 {
        die(&format!("c2force: --pairs {}: 0 (off) or more", n));
    }
    {
        let mut g = st();
        g.pairs_n = n;
        g.pair_tried = 0;
        g.pair_kept.clear();
        g.pair_stages = 0;
    }
    pairs_json();
}

pub fn pairs_json() {
    let mut g = st();
    let mut p = J::obj();
    p.set("n", J::Int(g.pairs_n));
    p.set("tried", J::Int(g.pair_tried));
    p.set("kept", J::List(g.pair_kept.iter().map(|s| J::Str(s.clone())).collect()));
    p.set("stages", J::Int(g.pair_stages));
    g.json.set("pairs", p);
}

pub fn pairs_n() -> i64 {
    st().pairs_n
}

/// pair_stage(what, cands, best, trial, ...) for x64's scores (key: a tuple of ints). `trial(units)` -> None (no
/// compile left) or (score or None, applied(unit)). -> (units kept, best).
#[allow(clippy::too_many_arguments)]
pub fn pair_stage<U: Clone + PartialEq + std::fmt::Debug, S: Clone>(
    what: &str, cands: &[U], best: S, trial: &mut dyn FnMut(&[U]) -> Option<(Option<S>, Box<dyn Fn(&U) -> bool>)>,
    say_: &dyn Fn(&str), partners: &[(U, U)], text: &dyn Fn(&U) -> String, compat: Option<&dyn Fn(&U, &U) -> bool>,
    key: &dyn Fn(&S) -> Vec<i64>, fmt: &dyn Fn(&S) -> String,
) -> (Vec<U>, S) {
    let n = pairs_n();
    let cap = 16;
    let mut best = best;
    if n <= 0 || !key(&best).iter().any(|&x| x != 0) {
        return (vec![], best);
    }
    let pool: Vec<U> = cands.iter().take(n as usize).cloned().collect();
    let mut pairs: Vec<(U, U)> = partners.to_vec();
    for i in 0..pool.len() {
        for j in i + 1..pool.len() {
            let p = (pool[i].clone(), pool[j].clone());
            let dup = pairs.iter().any(|q| (q.0 == p.0 && q.1 == p.1) || (q.0 == p.1 && q.1 == p.0));
            if !dup && compat.map(|c| c(&p.0, &p.1)).unwrap_or(true) {
                pairs.push(p);
            }
        }
    }
    if pairs.is_empty() {
        return (vec![], best);
    }
    st().pair_stages += 1;
    let mut added: Vec<U> = vec![];
    let mut tried = 0;
    let mut stop: Option<&str> = None;
    let mut memo: Vec<(String, Option<(Option<S>, std::rc::Rc<Box<dyn Fn(&U) -> bool>>)>)> = vec![];
    let mut run = |units: &[U], added_len: usize, tried: &mut i64| -> Result<Option<(Option<S>, std::rc::Rc<Box<dyn Fn(&U) -> bool>>)>, &'static str> {
        let k = format!("{:?}", units);
        if let Some((_, r)) = memo.iter().find(|(x, _)| *x == k) {
            return Ok(r.clone());
        }
        if *tried >= cap {
            return Err("cap");
        }
        *tried += 1;
        progress(&format!("pair trial {} ({}): {}", tried, what, units[added_len..].iter().map(text).collect::<Vec<_>>().join(" + ")));
        let r = trial(units).map(|(s, f)| (s, std::rc::Rc::new(f)));
        memo.push((k, r.clone()));
        Ok(r)
    };
    for (a_, b_) in &pairs {
        if added.contains(a_) || added.contains(b_) || compat.map(|c| added.iter().any(|x| !c(x, a_) || !c(x, b_))).unwrap_or(false) {
            continue;
        }
        let mut units = added.clone();
        units.push(a_.clone());
        units.push(b_.clone());
        let r = match run(&units, added.len(), &mut tried) {
            Err(e) => { stop = Some(e); break; }
            Ok(None) => { stop = Some("cap"); break; }
            Ok(Some(r)) => r,
        };
        let (sc, ok) = r;
        let Some(mut sc) = sc else { continue };
        if !(key(&sc) < key(&best)) || !(ok(a_) && ok(b_)) {
            continue;
        }
        let mut keep_ = vec![a_.clone(), b_.clone()];
        let mut alone_ = String::new();
        for u in [a_, b_] {
            let mut un = added.clone();
            un.push(u.clone());
            if let Ok(Some((Some(s1), ok1))) = run(&un, added.len(), &mut tried) {
                if !(key(&sc) < key(&s1)) && ok1(u) {
                    keep_ = vec![u.clone()];
                    sc = s1;
                    alone_ = format!(" (of the pair {} + {}, this one alone is as close)", text(a_), text(b_));
                    break;
                }
            }
        }
        say_(&format!("# pair kept ({}): {} ({} -> {}){}", what, keep_.iter().map(text).collect::<Vec<_>>().join(" + "),
                      fmt(&best), fmt(&sc), alone_));
        st().pair_kept.extend(keep_.iter().map(text));
        added.extend(keep_);
        best = sc;
    }
    st().pair_tried += tried;
    pairs_json();
    say_(&format!("# pair trials ({}): {} move(s) not kept alone, {} pair(s) ({} of them a refused move with its register's \
                   holder), {} trial compile(s){}; {}", what, cands.len(), pairs.len(), partners.len(), tried,
                  if stop == Some("cap") { format!(" (the cap, {}, reached)", cap) } else { String::new() },
                  if added.is_empty() { "none kept".to_string() } else { format!("kept: {}", added.iter().map(text).collect::<Vec<_>>().join("; ")) }));
    (added, best)
}

// ------------------------------------------------------------------------------------------- slim, flow

pub fn set_slim(on: bool, keep: &str) {
    let mut g = st();
    g.slim = None;
    if on || !matches!(std::env::var("C2FORCE_SLIM").as_deref(), Err(_) | Ok("") | Ok("0")) {
        g.slim = Some(realpath(keep));
        std::env::set_var("C2FORCE_SLIM", "1");
    }
}

fn realpath(p: &str) -> String {
    let ab = trace::driver::keep_path(p);
    std::fs::canonicalize(&ab).map(|x| x.to_string_lossy().trim_start_matches(r"\\?\").to_string()).unwrap_or(ab)
}

fn slim_keep(d: &str, root: &str) -> bool {
    let d = realpath(d);
    let p = std::path::Path::new(root);
    d == root || d == p.join("base").to_string_lossy() || d == p.join("forced").to_string_lossy()
}

fn is_trace_file(f: &str) -> bool {
    f == "c2trace.log" || f.ends_with(".pdb")
}

pub fn slim_dir(d: &str) {
    let root = st().slim.clone();
    let Some(root) = root else { return };
    if slim_keep(d, &root) {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            if is_trace_file(&e.file_name().to_string_lossy()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

fn slim_sweep() {
    let root = st().slim.clone();
    let Some(root) = root else { return };
    fn walk(d: &std::path::Path, root: &str) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        let mut files = vec![];
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, root);
            } else {
                files.push(p);
            }
        }
        if !slim_keep(&d.to_string_lossy(), root) {
            for f in files {
                if is_trace_file(&f.file_name().unwrap_or_default().to_string_lossy()) {
                    let _ = std::fs::remove_file(f);
                }
            }
        }
    }
    walk(std::path::Path::new(&root), &root);
}

/// set_flow(lines, keep): the run's inline (and flow) lines go to every later compile through C2FORCE_MORE.
pub fn set_flow(lines: &[String], keep: &str) {
    let mut all = st().inline_more.clone();
    for x in lines {
        if !all.contains(x) {
            all.push(x.clone());
        }
    }
    if !all.is_empty() {
        let _ = std::fs::create_dir_all(keep);
        let path = std::path::Path::new(keep).join("flow.c2force").to_string_lossy().into_owned();
        write_text(&path, &all.iter().map(|x| format!("{}\n", x)).collect::<String>());
        std::env::set_var("C2FORCE_MORE", &path);
    } else {
        std::env::remove_var("C2FORCE_MORE");
    }
}

/// compile_failed(out, rc, keep, dfile): cl's output, one `# ERROR` line, exit 2.
pub fn compile_failed(out: &str, rc: i32, keep: &str, forced_path: Option<&str>) -> ! {
    write(out);
    let errs: Vec<String> = trace::driver::py_splitlines(out).into_iter().filter(|x| re!(r"\b(?:fatal )?error [CD]\d{4}\b").is_match(x))
        .map(|x| x.trim().to_string()).collect();
    let kf = std::path::Path::new(keep).join("c2force.txt");
    let dfile = forced_path.map(String::from).or_else(|| std::env::var("C2FORCE").ok().filter(|s| !s.is_empty()))
        .or_else(|| if kf.exists() { Some(kf.to_string_lossy().into_owned()) } else { None });
    let msg = format!("c2force: {}compile failed (cl rc {}){}{}", if dfile.is_some() { "the forced " } else { "the " }, rc,
                      if errs.is_empty() { String::new() } else { format!(": {}", errs.iter().take(3).cloned().collect::<Vec<_>>().join(" | ")) },
                      dfile.map(|d| format!("; directives: {} (an internal compiler error in a forced compile is a c2force bug: report it)", d))
                          .unwrap_or_default());
    say(&format!("# ERROR {}", msg));
    eprintln!("{}", msg);
    jset("compile_failed", J::Bool(true));
    jset("error", J::Str(msg));
    finish(2)
}

/// Python's `%r` of a dict of str -> str, `{'a': 'b'}`.
pub fn dict_repr(d: &[(String, String)]) -> String {
    format!("{{{}}}", d.iter().map(|(k, v)| format!("{}: {}", py_repr(k), py_repr(v))).collect::<Vec<_>>().join(", "))
}

// ------------------------------------------------------------------------------------------- the command

const HELP64: &str = include_str!("help64.txt");

pub fn run(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let b = c2core::Build::select(None);
    st().hint_rep = c2core::c2build::cli_name(&b.name);
    if argv.first().map(String::as_str) == Some("--hookchk") {
        die("c2force: --hookchk is not ported to Rust yet (tools/c2force.py --hookchk)");
    }
    {
        let mut g = st();
        g.json = J::obj();
        g.json_path = json_path(&argv);
        g.t0 = std::time::Instant::now();
    }
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");
    if !x64 {
        die("c2force: the x86 builds' path is not ported to Rust yet (tools/c2force.py; the Rust port has the x64 path, --c2 17.00)");
    }
    lift2il::trace_il::import_notes();
    let code = x64::main64(&argv);
    finish(code)
}

/// The usage / help texts of the x64 parser.
pub fn usage64() -> (String, String) {
    let h = HELP64.replace("\r\n", "\n");
    let u = h.split("\n\npositional arguments:").next().unwrap_or("").to_string();
    (u.trim_end_matches('\n').to_string() + "\n", h)
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directive_text_cuts_comments_after_a_blank() {
        assert_eq!(directive_text("reg f x#1 eax  # c\n"), "reg f x#1 eax");
        assert_eq!(directive_text("# reg f x eax"), "");
        assert_eq!(hint_sub("see `c2trace.py il x` and `c2trace.py --c2 9 y`", "15.00"), "see `c2trace.py --c2 15.00 il x` and `c2trace.py --c2 9 y`");
    }
}

/// Dead: the indices of directives that did nothing, with why (report_reason over the captured report's lines when
/// the index is added: every report prints a directive's lines first).
#[derive(Default)]
pub struct Dead {
    pub set: std::collections::BTreeSet<usize>,
    pub why: BTreeMap<usize, Vec<String>>,
    pub cap: bool,
}

impl Dead {
    pub fn add(&mut self, k: usize) {
        self.set.insert(k);
        if self.cap && !self.why.contains_key(&k) {
            let lines = st().capture.as_ref().map(|c| c.0.clone()).unwrap_or_default();
            self.why.insert(k, report_reason(&lines, 8));
        }
    }
}
