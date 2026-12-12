//! tools/c2force.py's x64 path (cl 17.00 NColor, StackPack, inline): main64 and its helpers (docs/c2/c2force.md "x64").
use crate::inline::{derive_inline64, inline_sites, is_inline, parse_inline, print_sites, report_inline};
use crate::review::{call_check, return_check, review_what, Rows};
use crate::{colour_lines, colour_log, compile_failed, die, dict_repr, file_lines, int0, jset, more_get, pair_stage, parse_colour,
            py_repr, read_directives, read_more, re, report_colours, report_slots, rewrite_directives, say, set_flow, set_pairs,
            set_slim, slim_dir, slot_log, st, write_text, Counts, Dead, KDir, KEv, SEv, NOTE};
use metrics::x64check::{compare, listing, Coff, Pe, Sym};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use trace::pyjson::J;

pub const GPR64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const CS64: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];

fn xmm(k: i64) -> String {
    format!("xmm{}", k)
}
fn is_xmm(r: &str) -> bool {
    (0..16).any(|k| xmm(k) == r)
}
fn is_cs(r: &str) -> bool {
    CS64.contains(&r) || (6..16).any(|k| xmm(k) == r)
}

/// os.path.join(a, b)
pub fn pj(a: &str, b: &str) -> String {
    let sep = if cfg!(windows) { "\\" } else { "/" };
    if a.is_empty() || a.ends_with('/') || a.ends_with('\\') { format!("{}{}", a, b) } else { format!("{}{}{}", a, sep, b) }
}

fn splitext(p: &str) -> String {
    let base = p.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
    match p[base..].rfind('.') {
        Some(d) if p[base..][..d].chars().any(|c| c != '.') => p[..base + d].to_string(),
        _ => p.to_string(),
    }
}

/// master64: a c2 or capstone register name -> its 64-bit GPR or xmm<n> (r8d -> r8, fxmm3l -> xmm3), else None.
pub fn master64(name: &str) -> Option<String> {
    if name.is_empty() || name == "-" {
        return None;
    }
    for (n, ws) in [("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                    ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")] {
        if name == n || ws.split(' ').any(|x| x == name) {
            return Some(n.into());
        }
    }
    for k in 8..16 {
        let r = format!("r{}", k);
        if name == r || [format!("r{}d", k), format!("r{}w", k), format!("r{}b", k)].iter().any(|x| x == name) {
            return Some(r);
        }
    }
    re!(r"^[fdi]?[xy]mm(\d+)[lsh]?$").captures(name).map(|m| format!("xmm{}", &m[1]))
}

fn parse_force64(text: &str) -> (String, String) {
    if let Some(m) = re!(r"^reg:([^=\s]+)=(\w+)$").captures(text) {
        if GPR64.contains(&&m[2]) || is_xmm(&m[2]) {
            return (m[1].to_string(), m[2].to_string());
        }
    }
    die(&format!("c2force: --force {}: want reg:VAR=REG (REG rax..r15 or xmm0..xmm15)", py_repr(text)))
}

#[derive(Clone, Debug)]
pub struct Ev {
    pub what: String,
    pub var: String,
    pub nth: i64,
    pub had: String,
    pub want: String,
    pub avail: Vec<String>,
    pub first: i64,
    pub last: i64,
    pub why: Option<String>,
}

/// force_log64: {directive index: [event]} from the x64 `# c2force` lines, and the directive echo.
pub fn force_log64(log: &str) -> (BTreeMap<i64, Vec<Ev>>, BTreeMap<i64, String>) {
    let r = re!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) (?:-> (\S+) |want (\S+) )?avail (\S+) tup ([0-9a-f]+) ([0-9a-f]+)(?:: (.*))?$");
    let (mut ev, mut echo): (BTreeMap<i64, Vec<Ev>>, BTreeMap<i64, String>) = (BTreeMap::new(), BTreeMap::new());
    for ln in trace::driver::py_splitlines(log) {
        if !ln.starts_with("# c2force ") {
            continue;
        }
        if let Some(m) = r.captures(ln) {
            let g = |i: usize| m.get(i).map(|x| x.as_str().to_string());
            let had = m[8].to_string();
            ev.entry(m[1].parse().unwrap()).or_default().push(Ev {
                what: m[2].into(), var: m[4].into(), nth: m[7].parse().unwrap(), want: g(9).or(g(10)).unwrap_or(had.clone()), had,
                avail: m[11].split(',').map(String::from).collect(), first: i64::from_str_radix(&m[12], 16).unwrap(),
                last: i64::from_str_radix(&m[13], 16).unwrap(), why: g(14),
            });
            continue;
        }
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f.len() > 3 && ["directive", "unsupported", "bad"].contains(&f[3]) {
            match f[2].parse::<i64>() {
                Ok(i) => {
                    echo.insert(i, f[3].to_string());
                }
                Err(_) => die(&format!("invalid literal for int() with base 10: {}", py_repr(f[2]))),
            }
        }
    }
    (ev, echo)
}

pub type Dir = (String, String, String);

fn write_force64(path: &str, directives: &[Dir], slots: &[Dir], colours: &[KDir], more: &[String]) {
    let mut t = String::from("# c2force directives (docs/c2/c2force.md, x64): reg FUNC VAR REG / slot FUNC VAR OFF|pI / corder FUNC A < B / cwidth FUNC VAR N\n");
    for d in directives {
        t += &format!("reg {} {} {}\n", d.0, d.1, d.2);
    }
    for d in slots {
        t += &format!("slot {} {} {}\n", d.0, d.1, d.2);
    }
    for x in colour_lines(colours).iter().chain(more) {
        t += &format!("{}\n", x);
    }
    write_text(path, &t);
}

fn hooks_of(key: &str) -> Option<Value> {
    let b = c2core::Build::select(None);
    b.get("hooks").and_then(|h| h.get(key)).cloned().filter(|v| !v.is_null())
}

fn ncol_hooks() -> Vec<String> {
    let mut hk: Vec<String> = match hooks_of("ncol") {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
        Some(Value::String(s)) => s.chars().map(String::from).collect(),
        _ => die("c2ncol: the selected c2 build has no NColor hooks (cl 17.00 x64 only: --c2 17.00)"),
    };
    let s = |k: &str| hooks_of(k).and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
    hk.push(s("ncol_state").replace("%(nblk)d", "1").replace("%(ntup)d", "1").replace("%(ninfo)d", "1").replace("%%", "%"));
    hk.push(s("ncol_fn"));
    hk
}

/// compile64: a traced compile with c2ncol's hooks; forced with the directive file when anything is given. -> (log, obj path)
pub fn compile64(src: &str, cl: &[String], keep: &str, directives: Option<&[Dir]>, slots: &[Dir], colours: &[KDir], more: &[String]) -> (String, String) {
    let _ = std::fs::create_dir_all(keep);
    let mut path: Option<String> = None;
    if directives.is_some() || !slots.is_empty() || !colours.is_empty() || !more.is_empty() {
        let p = pj(keep, "c2force.txt");
        write_force64(&p, directives.unwrap_or(&[]), slots, colours, more);
        path = Some(p);
    }
    let c = trace::driver::Ctx::new();
    let t = trace::driver::run_trace(&c, src, &ncol_hooks(), cl, None, Some(keep), false, true, None, Some(path.as_deref().unwrap_or("")));
    if t.rc != 0 {
        compile_failed(&t.out, t.rc, keep, path.as_deref());
    }
    slim_dir(keep);
    let stem = splitext(&crate::basename(src));
    (t.text, pj(keep, &format!("{}.obj", stem)))
}

fn js(v: Option<&J>) -> String {
    v.and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn jl(v: Option<&J>) -> Vec<J> {
    match v {
        Some(J::List(l)) => l.clone(),
        _ => vec![],
    }
}
fn ji(v: Option<&J>) -> i64 {
    v.and_then(|x| x.as_i64()).unwrap_or(0)
}
fn cands(rec: &J) -> Vec<J> {
    jl(rec.get("cands"))
}
fn regs_of(c: &J) -> Vec<String> {
    jl(c.get("regions")).iter().map(|r| js(r.get("reg"))).collect()
}

/// ncol_rec: the NColor record of the function named func: exact, ?func@.., or the one containing it.
pub fn ncol_rec(log: &str, func: &str) -> Option<J> {
    let all = ncolsim::c2ncol::parse_all_j(log).unwrap_or_else(|e| die(&e));
    let fns: Vec<J> = all.into_iter().filter(|f| f.get("cands").map(|c| c.truthy()).unwrap_or(false)
        && f.get("func").map(|c| c.truthy()).unwrap_or(false)).collect();
    let pre = format!("?{}@", func);
    let tests: [&dyn Fn(&str) -> bool; 3] = [&|n: &str| n == func, &|n: &str| n.starts_with(&pre), &|n: &str| n.contains(func)];
    for test in tests {
        let hit: Vec<&J> = fns.iter().filter(|f| test(&js(f.get("func")))).collect();
        let names: BTreeSet<String> = hit.iter().map(|f| js(f.get("func"))).collect();
        if !hit.is_empty() && names.len() == 1 {
            return hit.last().map(|f| (*f).clone());
        }
        if !hit.is_empty() {
            die(&format!("c2force: --func {} matches {}: give the decorated name", py_repr(func), names.into_iter().collect::<Vec<_>>().join(", ")));
        }
    }
    None
}

/// obj_func64's (Coff, symbol, listing rows, extent)
pub struct F64 {
    pub coff: Coff,
    pub sym: Sym,
    pub rows: Vec<(String, String)>,
    pub extent: i64,
}

pub fn obj_func64(obj: &str, fname: &str) -> Option<F64> {
    let d = std::fs::read(obj).unwrap_or_else(|e| die(&format!("[Errno 2] {}: {}", e, py_repr(obj))));
    let coff = Coff::parse(&d).unwrap_or_else(|e| die(&e));
    let s = coff.functions().into_iter().find(|s| s.name == fname)?.clone();
    let sec = &coff.sections[s.section as usize].data;
    let end = coff.functions().iter().filter(|x| x.section == s.section && x.value > s.value).map(|x| x.value as usize).min()
        .unwrap_or(sec.len());
    let rows = listing(&sec[s.value as usize..end], 0).into_iter().map(|(o, k)| (o, k.trim().to_string())).collect();
    let extent = end as i64 - s.value as i64;
    Some(F64 { coff, sym: s, rows, extent })
}

/// orig_rows64: rows of an original listing file (`+0x0000  mov  qword ptr [rsp + 8], rbx`), in x64check.listing's spelling.
fn orig_rows64(path: &str) -> Vec<(String, String)> {
    let t = std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|e| die(&format!("[Errno 2] {}: {}", e, py_repr(path))));
    let mut rows = vec![];
    for ln in t.lines() {
        let Some(m) = re!(r"^\s*(\+0x[0-9a-f]+)\s+(\S+)\s*(.*?)\s*$").captures(ln) else { continue };
        let mn = &m[2];
        let mut ops = re!(r"\[rip[^\]]*\]").replace_all(&re!(r"\s+").replace_all(&m[3], " "), "[rip]").into_owned();
        if mn == "call" && !re!(r"\[|^r\w+$").is_match(&ops) {
            ops = "<target>".into();
        }
        rows.push((m[1].to_string(), format!("{} {}", mn, ops).trim().to_string()));
    }
    rows
}

fn u32le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}

/// The .pdata fragments that start inside the function: (begin, end, unwind data section, unwind offset).
fn frags64(f: &F64) -> Vec<(i64, i64, usize, usize)> {
    let (lo, hi) = (f.sym.value as i64, f.sym.value as i64 + f.extent);
    let mut out = vec![];
    for sec in f.coff.sections.iter().skip(1) {
        if !sec.name.starts_with(".pdata") {
            continue;
        }
        let mut rel: HashMap<u32, u32> = HashMap::new();
        for (off, ix, _k) in &sec.relocs {
            rel.insert(*off, *ix);
        }
        let d = &sec.data;
        let mut e = 0usize;
        while e + 11 < d.len() {
            let b = rel.get(&(e as u32)).and_then(|i| f.coff.sym(*i));
            let u = rel.get(&(e as u32 + 8)).and_then(|i| f.coff.sym(*i));
            if let (Some(b), Some(u)) = (b, u) {
                let b0 = b.value as i64 + u32le(d, e) as i64;
                if b.section == f.sym.section && lo <= b0 && b0 < hi {
                    out.push((b0, b.value as i64 + u32le(d, e + 4) as i64, u.section as usize, (u.value + u32le(d, e + 8)) as usize));
                }
            }
            e += 12;
        }
    }
    out
}

fn code_len(op: u8, info: u8) -> usize {
    1 + match op {
        1 => if info == 0 { 1 } else { 2 },
        4 => 1,
        5 => 2,
        8 => 1,
        9 => 2,
        _ => 0,
    }
}

/// unwind64: the saved non-volatile registers, the frame register and the fragment count.
fn unwind64(f: &F64) -> (BTreeSet<String>, Option<String>, usize) {
    let (mut saved, mut frame) = (BTreeSet::new(), None);
    let fr = frags64(f);
    for &(_, _, us, p) in &fr {
        let x = &f.coff.sections[us].data;
        let (n, frr) = (x[p + 2] as usize, x[p + 3]);
        let mut k = 0;
        while k < n {
            let (op, info) = (x[p + 4 + 2 * k + 1] & 15, x[p + 4 + 2 * k + 1] >> 4);
            match op {
                0 | 4 | 5 => {
                    saved.insert(GPR64[info as usize].to_string());
                }
                8 | 9 => {
                    saved.insert(xmm(info as i64));
                }
                3 => frame = Some(GPR64[(frr & 15) as usize].to_string()),
                _ => {}
            }
            k += code_len(op, info);
        }
    }
    (saved, frame, fr.len())
}

fn cs_used64(rows: &[(String, String)]) -> BTreeSet<String> {
    let r = re!(r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd]l|[abcd]h|sil|dil|bpl|spl|r(?:8|9|1[0-5])[dwb]?|xmm1[0-5]|xmm[0-9])\b");
    let mut out = BTreeSet::new();
    for (_, k) in rows {
        for m in r.find_iter(k) {
            if let Some(x) = master64(m.as_str()) {
                if is_cs(&x) {
                    out.insert(x);
                }
            }
        }
    }
    out
}

fn highbyte64(asm: &str, fname: &str) -> Vec<String> {
    let Some(t) = crate::read_text(asm) else { return vec![] };
    let (p, e) = (regex::Regex::new(&format!(r"^{}\s+PROC\b", regex::escape(fname))).unwrap(),
                  regex::Regex::new(&format!(r"^{}\s+ENDP\b", regex::escape(fname))).unwrap());
    let (mut bad, mut on) = (vec![], false);
    for ln in crate::file_iter(&t) {
        if p.is_match(&ln) {
            on = true;
        } else if on && e.is_match(&ln) {
            break;
        } else if on && ln.contains('\t') && !ln.trim_start().starts_with(';') {
            let ins = ln.split(';').next().unwrap_or("");
            if re!(r"\b[abcd]h\b").is_match(ins) && re!(r"\b(?:spl|bpl|sil|dil|r(?:8|9|1[0-5])[dwb]?)\b").is_match(ins) {
                bad.push(ins.trim().to_string());
            }
        }
    }
    bad
}

/// x64metrics' dict (the parts c2force reads), with x64check's byte compare as `errors` when there is an image.
#[derive(Clone, Debug)]
pub struct M {
    pub edits: i64,
    pub edits_noreg: i64,
    pub mapcost: i64,
    pub regpairs: Vec<(String, String)>,
    pub errors: Option<Vec<String>>,
}

impl M {
    fn off(&self) -> bool {
        self.edits != 0 || self.errors.as_ref().map(|e| !e.is_empty()).unwrap_or(false)
    }
}

fn key(m: &M) -> Vec<i64> {
    vec![m.edits, m.mapcost, m.errors.as_ref().map(|e| e.len() as i64).unwrap_or(0)]
}
fn key2(m: Option<&M>) -> Vec<i64> {
    m.map(key).unwrap_or(vec![1 << 30])
}
fn fmt_score(m: &M) -> String {
    format!("edits {} mapcost {}", m.edits, m.mapcost)
}

fn line(tag: &str, m: &M) -> String {
    format!("{}: edits {} shape {} mapcost {}{}", tag, m.edits, m.edits_noreg, m.mapcost,
            m.errors.as_ref().map(|e| format!("; bytes: {}", e.first().cloned().unwrap_or("MATCH".into()))).unwrap_or_default())
}
fn say_m(m: &M) {
    say(&line("#   ", m));
}

/// The original and how to score against it (main64's score).
pub struct Sc {
    orig: Option<Vec<(String, String)>>,
    pe: Option<Pe>,
    va: u64,
    size: usize,
}

impl Sc {
    fn score(&self, f: Option<&F64>) -> Option<M> {
        let (orig, f) = (self.orig.as_ref()?, f?);
        let m = metrics::x64::metrics(orig, &f.rows, None);
        let errors = self.pe.as_ref().map(|pe| compare(&f.coff, pe, &f.sym, self.va, self.size).unwrap_or_else(|e| die(&e)));
        Some(M { edits: m.edits as i64, edits_noreg: m.edits_noreg as i64, mapcost: m.mapcost as i64, regpairs: m.regpairs, errors })
    }
}

type Key = (String, i64);
type Unit = (Key, String);

/// derive64: {(VAR, k): REG} from the regpairs: every candidate region whose register's master maps to another.
fn derive64(rec: &J, pairs: &[(String, String)]) -> BTreeMap<Key, String> {
    let mut out = BTreeMap::new();
    for c in cands(rec) {
        let regs = regs_of(&c);
        for (k, r) in regs.iter().enumerate() {
            let Some(m) = master64(r) else { continue };
            let Some(w) = pairs.iter().find(|p| p.0 == m).map(|p| p.1.clone()) else { continue };
            if w.is_empty() || w == m || is_xmm(&w) != is_xmm(&m) {
                continue;
            }
            out.insert((js(c.get("name")), if regs.len() > 1 { k as i64 + 1 } else { 0 }), w);
        }
    }
    out
}

pub fn dirs_of(fname: &str, d: &BTreeMap<Key, String>) -> Vec<Dir> {
    d.iter().map(|((v, k), r)| (fname.to_string(), format!("{}{}", v, if *k != 0 { format!("#{}", k) } else { String::new() }), r.clone())).collect()
}

fn nm(k: &Key) -> String {
    format!("{}{}", k.0, if k.1 != 0 { format!("#{}", k.1) } else { String::new() })
}

fn holder64(rec: Option<&J>, e: &Ev) -> String {
    let Some(rec) = rec else { return String::new() };
    let want = master64(&e.want);
    let cs = cands(rec);
    let me = cs.iter().position(|c| js(c.get("name")) == e.var).unwrap_or(cs.len());
    for c in &cs[..me] {
        for r in jl(c.get("regions")) {
            let reg = js(r.get("reg"));
            if master64(&reg) == want && ji(r.get("first")) <= e.last && e.first <= ji(r.get("last")) {
                return format!("{} holds {} over {:x}..{:x}", js(c.get("name")), reg, ji(r.get("first")), ji(r.get("last")));
            }
        }
    }
    let w = want.clone().unwrap_or_default();
    if ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].contains(&w.as_str()) || (0..6).any(|k| xmm(k) == w) {
        return format!("no candidate holds it: a call's clobber, an argument / return register or a fixed operand in {:x}..{:x}", e.first, e.last);
    }
    format!("no candidate holds it: a fixed use of {} in {:x}..{:x}", want.unwrap_or("None".into()), e.first, e.last)
}

fn not_reached64(rec: Option<&J>, var: &str) -> String {
    let Some(rec) = rec else { return "the function was not register-allocated (not compiled, inlined away, or another name)".into() };
    let (base, nth) = match var.split_once('#') {
        Some((b, n)) => (b, n),
        None => (var, ""),
    };
    let all = cands(rec);
    let cs: Vec<&J> = all.iter().filter(|c| {
        let n = js(c.get("name"));
        n == base || (!base.contains('$') && re!(r"\$\d+$").replace(&n, "") == base)
    }).collect();
    if cs.is_empty() {
        return format!("no NColor candidate named {} (candidates: {})", base,
                       all.iter().take(30).map(|c| js(c.get("name"))).collect::<Vec<_>>().join(" "));
    }
    let n: usize = cs.iter().map(|c| jl(c.get("regions")).len()).sum();
    if !nth.is_empty() && nth.parse::<usize>().unwrap_or_else(|_| die(&format!("invalid literal for int() with base 10: {}", py_repr(nth)))) > n {
        return format!("{} has {} region(s), not {}", base, n, nth);
    }
    "not seen in the forced compile (an earlier forced choice changed the regions?)".into()
}

/// [fn(k, x) for x in items], two at once (JOBS: x64 has no --jobs).
pub fn pmap<T: Sync, R: Send>(items: &[T], f: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    let jobs = 2;
    if items.len() <= 1 {
        return items.iter().enumerate().map(|(k, x)| f(k, x)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: std::sync::Mutex<Vec<Option<R>>> = std::sync::Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..jobs.min(items.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= items.len() {
                    break;
                }
                let r = f(i, &items[i]);
                out.lock().unwrap()[i] = Some(r);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|x| x.unwrap()).collect()
}

/// rows_x64: (address, mnemonic, operands) rows; with our object's function, `callee` from its relocations.
pub fn rows_x64(rows: &[(String, String)], func: Option<&F64>) -> Rows {
    let mut out = Rows::default();
    for (o, t) in rows {
        let a = i64::from_str_radix(o.trim_start_matches('+').trim_start_matches("0x"), 16).unwrap_or(0);
        let mut p = t.trim_start().splitn(2, char::is_whitespace);
        let mn = p.next().unwrap_or("").to_string();
        out.r.push((a, mn, p.next().map(|x| x.trim_start().to_string()).unwrap_or_default()));
    }
    if let Some(f) = func {
        let sec = &f.coff.sections[f.sym.section as usize];
        let base = f.sym.value as i64;
        let mut cal = HashMap::new();
        for (k, (a, mn, ops)) in out.r.iter().enumerate() {
            if mn != "call" && !(mn == "jmp" && ops == "<target>") {
                continue;
            }
            let end = out.r.get(k + 1).map(|x| x.0).unwrap_or(f.extent);
            let nmx = sec.relocs.iter().filter(|(va, _, _)| base + a < *va as i64 && (*va as i64) < base + end)
                .filter_map(|(_, si, _)| f.coff.sym(*si).map(|s| s.name.clone())).find(|n| !n.is_empty());
            let reg_mem = ops.match_indices('[').any(|(i, _)| !ops[i + 1..].starts_with("rip]"));
            cal.insert(*a, match nmx {
                Some(n) if !(reg_mem || re!(r"^r\w+$").is_match(ops)) => if ops.contains("[rip]") { format!("mem:{}", n) } else { n },
                _ => "indirect".into(),
            });
        }
        out.callee = Some(cal);
    }
    out
}

// ------------------------------------------------------------------------------------------- register search

type Tr = (Option<M>, Option<J>, String);

struct RS<'a> {
    src: &'a str,
    cl: &'a [String],
    keep: &'a str,
    fname: &'a str,
    max: i64,
    n: i64,
    cache: HashMap<Vec<Unit>, Tr>,
    sc: &'a Sc,
}

fn items(d: &BTreeMap<Key, String>) -> Vec<Unit> {
    d.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

impl RS<'_> {
    fn trial(&mut self, d: &BTreeMap<Key, String>) -> Option<Tr> {
        let t = items(d);
        if !self.cache.contains_key(&t) {
            if self.n >= self.max {
                return None;
            }
            self.n += 1;
            let (log, obj) = compile64(self.src, self.cl, &pj(self.keep, &format!("try{}", self.n)), Some(&dirs_of(self.fname, d)), &[], &[], &[]);
            let (rec, f) = (ncol_rec(&log, self.fname), obj_func64(&obj, self.fname));
            let v = if f.is_some() && rec.is_some() { (self.sc.score(f.as_ref()), rec, log) } else { (None, None, log) };
            self.cache.insert(t.clone(), v);
        }
        self.cache.get(&t).cloned()
    }
}

fn with(cur: &BTreeMap<Key, String>, more: &[Unit]) -> BTreeMap<Key, String> {
    let mut d = cur.clone();
    for (k, v) in more {
        d.insert(k.clone(), v.clone());
    }
    d
}

fn search_line(fname: &str, cur: &BTreeMap<Key, String>) -> String {
    dirs_of(fname, cur).iter().map(|(_, v, r)| format!("{}={}", v, r)).collect::<Vec<_>>().join(" ")
}

#[allow(clippy::too_many_arguments)]
fn search64(src: &str, cl: &[String], keep: &str, fname: &str, rec0: &J, m0: &M, sc: &Sc, max: i64) -> (BTreeMap<Key, String>, M, i64) {
    let mut rs = RS { src, cl, keep, fname, max, n: 0, cache: HashMap::new(), sc };
    let (mut cur, mut cm, mut crec) = (BTreeMap::new(), m0.clone(), rec0.clone());
    let mut seen: Vec<Unit> = vec![];
    for _round in 0..3 {
        while cm.off() {
            let moves: BTreeMap<Key, String> = derive64(&crec, &cm.regpairs).into_iter().filter(|(k, v)| cur.get(k) != Some(v)).collect();
            if moves.is_empty() {
                break;
            }
            for u in items(&moves) {
                if !seen.contains(&u) {
                    seen.push(u);
                }
            }
            let mut best: Option<(BTreeMap<Key, String>, M, J)> = None;
            let mut ds = vec![with(&cur, &items(&moves))];
            ds.extend(items(&moves).into_iter().map(|u| with(&cur, &[u])));
            for d in ds {
                let Some((m, rec, _log)) = rs.trial(&d) else { break };
                if let Some(m) = &m {
                    if best.as_ref().map(|b| key(m) < key(&b.1)).unwrap_or(true) {
                        best = Some((d.clone(), m.clone(), rec.clone().unwrap()));
                    }
                    if !m.off() {
                        break;
                    }
                }
            }
            match best {
                Some(b) if key(&b.1) < key(&cm) => {
                    (cur, cm, crec) = b;
                }
                _ => break,
            }
            say(&format!("# search: {}", search_line(fname, &cur)));
            say_m(&cm);
        }
        if !cm.off() || crate::pairs_n() <= 0 || rs.n >= max {
            break;
        }
        let (kept, cm2, rec2) = pairs64(&cur, &cm, &crec, &seen, &mut rs);
        if kept.is_empty() {
            break;
        }
        cur = with(&cur, &kept);
        cm = cm2;
        if let Some(r) = rec2 {
            crec = r;
        }
        say(&format!("# search (with the pair): {}", search_line(fname, &cur)));
        say_m(&cm);
    }
    (cur, cm, rs.n)
}

fn pairs64(cur: &BTreeMap<Key, String>, cm: &M, crec: &J, seen: &[Unit], rs: &mut RS) -> (Vec<Unit>, M, Option<J>) {
    let fname = rs.fname.to_string();
    let last: Vec<Unit> = derive64(crec, &cm.regpairs).into_iter().filter(|(k, v)| cur.get(k) != Some(v)).collect();
    let pool: Vec<Unit> = seen.iter().filter(|u| cur.get(&u.0) != Some(&u.1)).cloned().collect();
    let alone: HashMap<Unit, Option<Tr>> = pool.iter().map(|u| (u.clone(), rs.cache.get(&items(&with(cur, &[u.clone()]))).cloned())).collect();
    let mut rank = pool.clone();
    rank.sort_by_key(|u| {
        let a = &alone[u];
        let none = a.as_ref().map(|x| x.0.is_none()).unwrap_or(true);
        (!last.contains(u), none, a.as_ref().and_then(|x| x.0.as_ref()).map(key).unwrap_or_default(), seen.iter().position(|s| s == u))
    });
    let mut partners: Vec<(Unit, Unit)> = vec![];
    for u in &rank {
        let Some((_, Some(rec), log)) = &alone[u] else { continue };
        let names: Vec<String> = dirs_of(&fname, &with(cur, &[u.clone()])).into_iter().map(|x| x.1).collect();
        let ix = names.iter().position(|x| *x == nm(&u.0)).unwrap() as i64;
        for e in force_log64(log).0.get(&ix).cloned().unwrap_or_default() {
            if !(e.what == "refused" && e.why.as_deref().unwrap_or("").starts_with("interferes")) {
                continue;
            }
            let h = holder64(Some(rec), &e);
            let Some(hm) = re!(r"^(\S+) holds (\S+) over ([0-9a-f]+)\.\.([0-9a-f]+)").captures(&h) else { continue };
            let Some(c) = cands(rec).into_iter().find(|c| js(c.get("name")) == hm[1]) else { continue };
            let rg = jl(c.get("regions"));
            let j = rg.iter().position(|g| js(g.get("reg")) == hm[2] && format!("{:x}", ji(g.get("first"))) == hm[3]).unwrap_or(0);
            let hk: Key = (js(c.get("name")), if rg.len() > 1 { j as i64 + 1 } else { 0 });
            let Some(r) = master64(&e.had) else { continue };
            let mv: Unit = (hk.clone(), r);
            if !cur.contains_key(&hk) && hk != u.0 && !partners.contains(&(u.clone(), mv.clone())) {
                partners.push((u.clone(), mv));
            }
        }
    }
    let mut got: HashMap<Vec<Unit>, Option<J>> = HashMap::new();
    let (kept, best) = {
        let mut ptrial = |units: &[Unit]| -> Option<(Option<M>, Box<dyn Fn(&Unit) -> bool>)> {
            let d = with(cur, units);
            let (m, rec, log) = rs.trial(&d)?;
            got.insert(items(&d), rec);
            let names: Vec<String> = dirs_of(&fname, &d).into_iter().map(|x| x.1).collect();
            let ev = force_log64(&log).0;
            Some((m, Box::new(move |u: &Unit| {
                let i = names.iter().position(|x| *x == nm(&u.0)).unwrap() as i64;
                ev.get(&i).map(|es| es.iter().any(|e| e.what == "applied" || e.what == "same")).unwrap_or(false)
            })))
        };
        pair_stage("x64 register search", &rank, cm.clone(), &mut ptrial, &say, &partners, &|u: &Unit| format!("{}={}", nm(&u.0), u.1),
                   Some(&|a: &Unit, b: &Unit| a.0 != b.0), &key, &fmt_score)
    };
    let r = got.get(&items(&with(cur, &kept))).cloned().flatten();
    (kept, best, r)
}

// ------------------------------------------------------------------------------------------- slots and colours

fn parse_slot64(text: &str) -> (String, String) {
    let Some(m) = re!(r"^slot:([^=\s]+)=(p\d+|-?(?:0x[0-9a-fA-F]+|\d+))$").captures(text) else {
        die(&format!("c2force: --force {}: want slot:VAR=OFF (OFF pI for parameter home I, or a packed local offset)", py_repr(text)))
    };
    let o = &m[2];
    (m[1].to_string(), if o.starts_with('p') { o.to_string() } else { int0(o).to_string() })
}

type Sig = (Vec<(i64, i64, Vec<u8>)>, Vec<String>);

fn frame_sig64(f: &F64) -> Sig {
    let lo = f.sym.value as i64;
    let mut fr: Vec<(i64, i64, Vec<u8>)> = frags64(f).into_iter().map(|(b0, b1, us, q)| {
        let x = &f.coff.sections[us].data;
        (b0 - lo, b1 - lo, x[q..(q + 4 + 2 * x[q + 2] as usize).min(x.len())].to_vec())
    }).collect();
    fr.sort();
    let subs = f.rows.iter().filter(|(_, k)| k.starts_with("sub rsp, ")).take(1).map(|(_, k)| k.clone()).collect();
    (fr, subs)
}

type Size = (i64, Vec<String>, Option<String>, Vec<String>);

fn frame_desc64(sig: &Sig) -> (Vec<Size>, Vec<BTreeMap<String, i64>>) {
    let (mut size, mut saves) = (vec![], vec![]);
    for (_, _, x) in &sig.0 {
        let n = x[2] as usize;
        let (mut alloc, mut push, mut sv, mut k) = (0i64, vec![], BTreeMap::new(), 0usize);
        let fp = if x[3] & 15 != 0 { Some(GPR64[(x[3] & 15) as usize].to_string()) } else { None };
        while k < n {
            let (op, info) = (x[4 + 2 * k + 1] & 15, x[4 + 2 * k + 1] >> 4);
            let nxt = |j: usize| -> i64 { if k + j < n { x[4 + 2 * (k + j)] as i64 | (x[4 + 2 * (k + j) + 1] as i64) << 8 } else { 0 } };
            match op {
                0 => push.push(GPR64[info as usize].to_string()),
                1 => alloc += if info == 0 { nxt(1) * 8 } else { nxt(1) | nxt(2) << 16 },
                2 => alloc += info as i64 * 8 + 8,
                4 => {
                    sv.insert(GPR64[info as usize].to_string(), nxt(1) * 8);
                }
                5 => {
                    sv.insert(GPR64[info as usize].to_string(), nxt(1) | nxt(2) << 16);
                }
                8 => {
                    sv.insert(xmm(info as i64), nxt(1) * 16);
                }
                9 => {
                    sv.insert(xmm(info as i64), nxt(1) | nxt(2) << 16);
                }
                _ => {}
            }
            k += code_len(op, info);
        }
        size.push((alloc, push, fp, sv.keys().cloned().collect()));
        saves.push(sv);
    }
    (size, saves)
}

fn hx(v: i64) -> String {
    if v < 0 { format!("-0x{:x}", -v) } else { format!("0x{:x}", v) }
}

/// frame_cmp64: None when the frames are the same; ("size", text) or ("rehomed", text).
fn frame_cmp64(want: &Sig, got: &Sig) -> Option<(String, String)> {
    if want == got {
        return None;
    }
    let ((ws, wv), (gs, gv)) = (frame_desc64(want), frame_desc64(got));
    let show = |d: &[Size]| d.iter().map(|(a, p, f, r)| format!("alloc {} push {}{} saves {}", a, if p.is_empty() { "-".into() } else { p.join(",") },
        f.as_ref().map(|f| format!(" fp {}", f)).unwrap_or_default(), if r.is_empty() { "-".into() } else { r.join(",") })).collect::<Vec<_>>().join("; ");
    if ws != gs || want.1 != got.1 {
        return Some(("size".into(), format!("{} -> {}", show(&ws), show(&gs))));
    }
    let mut moved = vec![];
    for (a, b) in wv.iter().zip(gv.iter()) {
        for (r, x) in a {
            if b.get(r) != Some(x) {
                moved.push(format!("{} +{} -> +{}", r, hx(*x), b.get(r).map(|y| hx(*y)).unwrap_or("None".into())));
            }
        }
    }
    Some(("rehomed".into(), if moved.is_empty() { "unwind bytes differ".into() } else { moved.join(", ") }))
}

fn is_size(want: Option<&Sig>, got: &Sig) -> bool {
    // ponytail: a reference compile without the function (want None) counts as the same frame; Python raises there
    want.and_then(|w| frame_cmp64(w, got)).map(|v| v.0 == "size").unwrap_or(false)
}

/// slots_snap64: the c2slots snapshot of fname on the compile forced with regdirs and colours: (snapshot, Snap, the
/// model's run) or None when the packer did not run for it; and the listing path.
fn slots_snap64(src: &str, fname: &str, cl: &[String], keep: &str, regdirs: &[Dir], colours: &[KDir]) -> (Option<(J, slots::model::Snap, slots::model::Res)>, String) {
    let mut path = String::new();
    if !regdirs.is_empty() || !colours.is_empty() {
        let _ = std::fs::create_dir_all(keep);
        path = pj(keep, "c2force-regs.txt");
        write_force64(&path, regdirs, &[], colours, &[]);
    }
    let em = |e: slots::model::Err| -> String { match e { slots::model::Err::Exit(m) | slots::model::Err::Crash(m) => m } };
    let info = slots::slotlog::build_info(None).unwrap_or_else(|e| die(&em(e)));
    let hooks: Vec<String> = info.hooks.iter().map(|h| slots::slotlog::expand(h, &info)).collect();
    let c = trace::driver::Ctx::new();
    let t = trace::driver::run_trace(&c, src, &hooks, cl, None, Some(keep), false, true, None, Some(&path));
    if t.rc != 0 {
        crate::write(&t.out);
    }
    let name = |f: &slots::slotlog::Func| if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
    let mut funcs: Vec<slots::slotlog::Func> = slots::slotlog::parse(&t.text, &info).unwrap_or_else(|e| die(&em(e)))
        .into_iter().filter(|f| c2core::func_match(fname, &name(f))).collect();
    funcs.sort_by_key(|f| name(f).trim_matches('"') != fname);
    let asm = pj(keep, &format!("{}.asm", splitext(&crate::basename(src))));
    let us = format!("_{}", fname);
    let Some(f) = funcs.iter().find(|f| { let n = name(f); let n = n.trim_matches('"'); n == fname || n == us }).or(funcs.first()) else {
        return (None, asm);
    };
    let (sj, snap, res, _bad) = slots::slotlog::trace_snap(f, &info, std::path::Path::new(&asm)).unwrap_or_else(|e| die(&em(e)));
    (Some((sj, snap, res)), asm)
}

fn orig_ins64(orig: &[(String, String)], image: Option<&str>, va: u64) -> Vec<(i64, String, String)> {
    if let Some(img) = image {
        return slots::slotwant::read_orig_image(img, Some(va as i64), true)
            .unwrap_or_else(|e| die(&match e { slots::model::Err::Exit(m) | slots::model::Err::Crash(m) => m }));
    }
    orig.iter().map(|(off, k)| {
        let (mn, ops) = k.split_once(' ').unwrap_or((k, ""));
        let a = i64::from_str_radix(off.trim_start_matches('+').trim_start_matches("0x"), 16).unwrap_or(0);
        (a, mn.to_string(), if re!(r"^\+0x[0-9a-f]+$").is_match(ops) { ops[1..].to_string() } else { ops.to_string() })
    }).collect()
}

fn dllname64(s: &slots::model::Snap, i: i64) -> String {
    let n = s.ename(i);
    let Some(m) = re!(r"^(\w+\$)\d+$").captures(&n) else { return n };
    let stem = |x: &str| re!(r"^(\w+\$)\d*$").captures(x).map(|c| c[1].to_string()).unwrap_or(x.to_string());
    if s.order.iter().filter(|j| stem(&s.ename(**j)) == m[1]).count() == 1 { m[1].to_string() } else { format!("@{}", i) }
}

type Om = HashMap<i64, (i64, usize, usize)>;

fn derive_slots64(s: &slots::model::Snap, res: &slots::model::Res, asm: &str, ins: &[(i64, String, String)]) -> Vec<(String, Option<String>, String)> {
    let (om, oi) = slots::framefields::orig_map64(s, std::path::Path::new(asm), ins).unwrap_or_else(|e| die(&e));
    let home: BTreeSet<i64> = (0..res.nfixed.min(res.perm.len())).flat_map(|k| res.arena[res.perm[k]].members.clone()).collect();
    let mut v = om.clone();
    v.sort_by_key(|(i, (o, _, _))| (*o, *i));
    let mut out = vec![];
    for (i, (o, n, t)) in v {
        if s.elems.get(&i).map(|e| e.param).unwrap_or(false) {
            continue;
        }
        let oh = oi.region.get(&i) == Some(&1);
        if oh == home.contains(&i) && res.off(i) == Some(o) {
            continue;
        }
        let nm = dllname64(s, i);
        if oh && (o < 8 || (o - 8).rem_euclid(8) != 0) {
            out.push((nm, None, format!("the original's {} is no home of ours ({} of {} votes)", o, n, t)));
        } else if !oh && o < 0 {
            out.push((nm, None, format!("the original's packed offset {} is below ours ({} of {} votes)", o, n, t)));
        } else {
            out.push((nm, Some(if oh { format!("p{}", (o - 8).div_euclid(8)) } else { o.to_string() }),
                      format!("{} of {} votes{}", n, t, if 2 * n > t { "" } else { ": split, not derived" })));
        }
    }
    out
}

struct SS<'a> {
    src: &'a str,
    cl: &'a [String],
    keep: &'a str,
    fname: &'a str,
    regdirs: &'a [Dir],
    max: i64,
    n: i64,
    sc: &'a Sc,
    reff: Option<Sig>,
}

impl SS<'_> {
    /// one forced compile with these slot and colour lines: its score (None: no function, or another frame size) and log
    fn compile(&mut self, tag: &str, sl: &[Dir], kd: &[KDir]) -> (Option<M>, String) {
        self.n += 1;
        let (log, obj) = compile64(self.src, self.cl, &pj(self.keep, &format!("{}{}", tag, self.n)), Some(self.regdirs), sl, kd, &[]);
        let f = obj_func64(&obj, self.fname);
        let m = match &f {
            Some(f) if !is_size(self.reff.as_ref(), &frame_sig64(f)) => self.sc.score(Some(f)),
            _ => None,
        };
        (m, log)
    }
}

fn ref_sig(src: &str, cl: &[String], keep: &str, fname: &str, regdirs: &[Dir]) -> Option<Sig> {
    let (_lr, orf) = compile64(src, cl, keep, Some(regdirs), &[], &[], &[]);
    obj_func64(&orf, fname).map(|f| frame_sig64(&f))
}

#[allow(clippy::too_many_arguments)]
fn search_slots64(src: &str, cl: &[String], keep: &str, fname: &str, regdirs: &[Dir], m0: &M, sc: &Sc, ins: &[(i64, String, String)],
                  max: i64, colours: &[KDir]) -> (Vec<Dir>, M, i64, Vec<String>) {
    let (snap, asm) = slots_snap64(src, fname, cl, &pj(keep, "slots"), regdirs, colours);
    let Some((_sj, s, res)) = snap else {
        return (vec![], m0.clone(), 0, vec!["the packer coloured nothing (parameters only): no slot to move".into()]);
    };
    let cand = derive_slots64(&s, &res, &asm, ins);
    let notes: Vec<String> = cand.iter().filter(|(_, o, note)| o.is_none() || note.contains("not derived"))
        .map(|(n, o, note)| format!("{} -> {}: {}", n, o.clone().unwrap_or("None".into()), note)).collect();
    let moves: Vec<Dir> = cand.iter().filter(|(_, o, note)| o.is_some() && !note.contains("not derived"))
        .map(|(n, o, _)| (fname.to_string(), n.clone(), o.clone().unwrap())).collect();
    if moves.is_empty() {
        return (vec![], m0.clone(), 0, notes);
    }
    let reff = ref_sig(src, cl, &pj(keep, "sref"), fname, regdirs);
    let mut ss = SS { src, cl, keep, fname, regdirs, max, n: 0, sc, reff };
    let mut cache: HashMap<Vec<Dir>, Option<M>> = HashMap::new();
    let mut logs: HashMap<Vec<Dir>, String> = HashMap::new();
    let trial = |ss: &mut SS, sl: &[Dir], cache: &mut HashMap<Vec<Dir>, Option<M>>, logs: &mut HashMap<Vec<Dir>, String>| -> Option<M> {
        if !cache.contains_key(sl) {
            if ss.n >= ss.max {
                return None;
            }
            let (m, log) = ss.compile("stry", sl, colours);
            cache.insert(sl.to_vec(), m);
            logs.insert(sl.to_vec(), log);
        }
        cache[sl].clone()
    };
    let (mut cur, mut cm): (Vec<Dir>, M) = (vec![], m0.clone());
    while cm.off() {
        let rest: Vec<Dir> = moves.iter().filter(|x| !cur.contains(x)).cloned().collect();
        if rest.is_empty() {
            break;
        }
        let mut best: Option<(Vec<Dir>, M)> = None;
        let mut sls = vec![[cur.clone(), rest.clone()].concat()];
        sls.extend(rest.iter().map(|x| [cur.clone(), vec![x.clone()]].concat()));
        for sl in sls {
            let r = trial(&mut ss, &sl, &mut cache, &mut logs);
            if r.is_none() && ss.n >= max {
                break;
            }
            if let Some(r) = r {
                if best.as_ref().map(|b| key(&r) < key(&b.1)).unwrap_or(true) {
                    best = Some((sl.clone(), r.clone()));
                }
                if !r.off() {
                    break;
                }
            }
        }
        match best {
            Some(b) if key(&b.1) < key(&cm) => (cur, cm) = b,
            _ => break,
        }
        say(&format!("# slot search: {}", cur.iter().map(|(_, v, o)| format!("{}={}", v, o)).collect::<Vec<_>>().join(" ")));
        say_m(&cm);
    }
    if cm.off() && crate::pairs_n() > 0 {
        let mut rest: Vec<Dir> = moves.iter().filter(|x| !cur.contains(x)).cloned().collect();
        rest.sort_by_key(|x| key2(cache.get(&[cur.clone(), vec![x.clone()]].concat()).and_then(|m| m.as_ref())));
        let nreg = regdirs.len() as i64;
        let (kept, best_) = {
            let cur0 = cur.clone();
            let mut ptrial = |units: &[Dir]| -> Option<(Option<M>, Box<dyn Fn(&Dir) -> bool>)> {
                let sl = [cur0.clone(), units.to_vec()].concat();
                if ss.n >= max && !cache.contains_key(&sl) {
                    return None;
                }
                let m = trial(&mut ss, &sl, &mut cache, &mut logs);
                let ev = slot_log(logs.get(&sl).map(String::as_str).unwrap_or(""));
                Some((m, Box::new(move |u: &Dir| {
                    let i = nreg + sl.iter().position(|x| x == u).unwrap() as i64;
                    ev.get(&i).map(|es| es.iter().any(|e| e.what == "applied" || e.what == "same")).unwrap_or(false)
                })))
            };
            pair_stage("x64 slot search", &rest, cm.clone(), &mut ptrial, &say, &[], &|u: &Dir| format!("{}={}", u.1, u.2),
                       Some(&|a: &Dir, b: &Dir| a.1 != b.1), &key, &fmt_score)
        };
        if !kept.is_empty() {
            cur.extend(kept);
            cm = best_;
            say_m(&cm);
        }
    }
    (cur, cm, ss.n, notes)
}

/// derive_colours (x64: widths up to 16, the DLL's names, up=True): [(fname, kind, rest, note)]
fn derive_colours64(sj: &J, s: &slots::model::Snap, om: &Om, fname: &str) -> Vec<(String, String, String, String)> {
    let widths = [2i64, 4, 8, 16];
    let fnj = sj.get("fn");
    let fget = |k: &str| fnj.and_then(|f| f.get(k)).filter(|v| v.truthy()).and_then(|v| v.as_i64());
    let npar = fget("nparams").unwrap_or(jl(sj.get("params")).len() as i64);
    let cols: Vec<J> = jl(sj.get("obs").and_then(|o| o.get("cols"))).into_iter()
        .filter(|c| ji(c.get("c")) >= npar && !matches!(c.get("base"), None | Some(J::Null))).collect();
    let mem = |c: &J| -> Vec<(i64, Option<i64>)> { jl(c.get("members")).iter().map(|m| { let l = jl(Some(m)); (ji(l.first()), l.get(1).and_then(|x| x.as_i64())) }).collect() };
    let (mut est, mut rep): (Vec<(i64, i64)>, HashMap<i64, i64>) = (vec![], HashMap::new());
    for c in &cols {
        let base = ji(c.get("base"));
        let mut votes: Vec<(i64, usize)> = vec![];
        let mut best: Option<(i64, usize)> = None;
        for (i, off) in mem(c) {
            let (Some(v), Some(off)) = (om.get(&i), off) else { continue };
            if 2 * v.1 <= v.2 {
                continue;
            }
            let b = v.0 - (off - base);
            match votes.iter_mut().find(|x| x.0 == b) {
                Some(x) => x.1 += v.1,
                None => votes.push((b, v.1)),
            }
            if best.map(|bb| v.1 > bb.1).unwrap_or(true) {
                best = Some((i, v.1));
            }
        }
        if !votes.is_empty() {
            let mut top = votes[0];
            for x in &votes {
                if x.1 > top.1 {
                    top = *x;
                }
            }
            if 2 * top.1 > votes.iter().map(|x| x.1).sum::<usize>() {
                est.push((ji(c.get("c")), top.0));
                rep.insert(ji(c.get("c")), best.unwrap().0);
            }
        }
    }
    let size: HashMap<i64, i64> = cols.iter().map(|c| (ji(c.get("c")), mem(c).iter().map(|(i, _)| s.elems.get(i).map(|e| e.size).unwrap_or(0)).max().unwrap_or(0))).collect();
    let base: HashMap<i64, i64> = cols.iter().map(|c| (ji(c.get("c")), ji(c.get("base")))).collect();
    let cmem: HashMap<i64, Vec<(i64, Option<i64>)>> = cols.iter().map(|c| (ji(c.get("c")), mem(c))).collect();
    let cap = fget("cap").or(fget("capdef")).unwrap_or(4);
    let (mut out, mut skipped, mut shift) = (vec![], vec![], 0i64);
    let mut order = est.clone();
    order.sort_by_key(|(c, _)| base[c]);
    let set_est = |est: &mut Vec<(i64, i64)>, c: i64, v: i64| { if let Some(x) = est.iter_mut().find(|x| x.0 == c) { x.1 = v; } };
    for (c, b) in order {
        let al = cmem[&c].iter().map(|(i, _)| {
            let a = s.elems.get(i).and_then(|e| e.align.flatten()).filter(|a| *a != 0).unwrap_or(1);
            1i64 << (a - 1)
        }).max().unwrap_or(1);
        let ob = -((-(base[&c] + shift)).div_euclid(al)) * al;
        for n in widths {
            if size[&c] < n && b.rem_euclid(n) == 0 && ob.rem_euclid(n) != 0 && b - n < ob && ob < b {
                let nmx = dllname64(s, rep[&c]);
                if n > cap {
                    skipped.push(format!("{} {}: not derived, {} is above the function's alignment cap {} (colour {} at {}, the original's at {})",
                                         nmx, n, n, cap, c, base[&c], b));
                    set_est(&mut est, c, base[&c]);
                    break;
                }
                out.push((fname.to_string(), "cwidth".to_string(), format!("{} {}", nmx, n),
                          format!("colour {} ({} bytes) at {}, the original's at {}", c, size[&c], base[&c], b)));
                shift = b - base[&c];
                set_est(&mut est, c, b);
                break;
            }
        }
    }
    let ok: Vec<i64> = est.iter().filter(|(_, v)| est.iter().filter(|x| x.1 == *v).count() == 1).map(|x| x.0).collect();
    let estm: HashMap<i64, i64> = est.iter().cloned().collect();
    let mut ours = ok.clone();
    ours.sort_by_key(|c| base[c]);
    let mut want = ok.clone();
    want.sort_by_key(|c| estm[c]);
    if ours != want {
        let mut i = 0;
        while i < want.len() && want[i] == ours[i] {
            i += 1;
        }
        let mut j = 0;
        while j < want.len() - i && want[want.len() - 1 - j] == ours[ours.len() - 1 - j] {
            j += 1;
        }
        let ch = &want[i..want.len() - j];
        if ch.len() >= 2 {
            let sj_ = |v: Vec<String>| v.join(" ");
            out.push((fname.to_string(), "corder".into(), ch.iter().map(|c| dllname64(s, rep[c])).collect::<Vec<_>>().join(" < "),
                      format!("colours {} by the original's offsets {} (ours {})", sj_(ch.iter().map(|c| c.to_string()).collect()),
                              sj_(ch.iter().map(|c| estm[c].to_string()).collect()), sj_(ch.iter().map(|c| base[c].to_string()).collect()))));
        }
    }
    out.extend(skipped.into_iter().map(|x| (fname.to_string(), "skip".to_string(), format!("cwidth {}", x), String::new())));
    out
}

#[allow(clippy::too_many_arguments)]
fn search_colours64(src: &str, cl: &[String], keep: &str, fname: &str, regdirs: &[Dir], sdirs: &[Dir], m0: &M, sc: &Sc,
                    ins: &[(i64, String, String)], max: i64) -> (Vec<KDir>, Vec<Dir>, M, i64, Vec<String>) {
    let (snap, asm) = slots_snap64(src, fname, cl, &pj(keep, "kslots"), regdirs, &[]);
    let Some((sj, s, _res)) = snap else {
        return (vec![], sdirs.to_vec(), m0.clone(), 0, vec!["the packer coloured nothing (parameters only): no colour to move".into()]);
    };
    let (om, oi) = slots::framefields::orig_map64(&s, std::path::Path::new(&asm), ins).unwrap_or_else(|e| die(&e));
    let om: Om = om.into_iter().filter(|(i, _)| oi.region.get(i) != Some(&1) && !s.elems.get(i).map(|e| e.param).unwrap_or(false)).collect();
    let cand: Vec<KDir> = derive_colours64(&sj, &s, &om, fname).into_iter().filter(|x| x.1 != "skip").map(|(f, k, r, _)| (f, k, r)).collect();
    let notes: Vec<String> = cand.iter().map(|(_, k, r)| format!("{} {}", k, r)).collect();
    if cand.is_empty() {
        return (vec![], sdirs.to_vec(), m0.clone(), 0, vec!["no local colour of ours sits elsewhere in the original's order or alignment".into()]);
    }
    let reff = ref_sig(src, cl, &pj(keep, "kref"), fname, regdirs);
    let mut ss = SS { src, cl, keep, fname, regdirs, max, n: 0, sc, reff };
    type CK = (Vec<KDir>, Vec<Dir>);
    let mut cache: HashMap<CK, Option<M>> = HashMap::new();
    let mut logs: HashMap<CK, String> = HashMap::new();
    let trial = |ss: &mut SS, kd: &[KDir], sl: &[Dir], cache: &mut HashMap<CK, Option<M>>, logs: &mut HashMap<CK, String>| -> Option<M> {
        let t = (kd.to_vec(), sl.to_vec());
        if !cache.contains_key(&t) {
            if ss.n >= ss.max {
                return None;
            }
            let (m, log) = ss.compile("ktry", sl, kd);
            cache.insert(t.clone(), m);
            logs.insert(t.clone(), log);
        }
        cache[&t].clone()
    };
    let mut best: (Vec<i64>, Vec<KDir>, Vec<Dir>, M) = (key(m0), vec![], sdirs.to_vec(), m0.clone());
    let sls: Vec<Vec<Dir>> = if sdirs.is_empty() { vec![vec![]] } else { vec![sdirs.to_vec(), vec![]] };
    for sl in sls {
        let (mut cur, mut cm): (Vec<KDir>, Option<M>) = (vec![], None);
        loop {
            let rest: Vec<KDir> = cand.iter().filter(|x| !cur.contains(x)).cloned().collect();
            if rest.is_empty() {
                break;
            }
            let mut step: Option<(Vec<KDir>, M)> = None;
            let mut kds = vec![[cur.clone(), rest.clone()].concat()];
            kds.extend(rest.iter().map(|x| [cur.clone(), vec![x.clone()]].concat()));
            for kd in kds {
                if let Some(r) = trial(&mut ss, &kd, &sl, &mut cache, &mut logs) {
                    if step.as_ref().map(|s_| key(&r) < key(&s_.1)).unwrap_or(true) {
                        step = Some((kd, r));
                    }
                }
            }
            let Some(st_) = step else { break };
            if cm.as_ref().map(|c| key(&st_.1) >= key(c)).unwrap_or(false) {
                break;
            }
            cur = st_.0;
            cm = Some(st_.1);
            if !cm.as_ref().unwrap().off() {
                break;
            }
        }
        if let Some(cm) = cm {
            if key(&cm) < best.0 {
                best = (key(&cm), cur, sl, cm);
            }
        }
    }
    if best.3.off() && crate::pairs_n() > 0 {
        let (cur, sl) = (best.1.clone(), best.2.clone());
        let mut rest: Vec<KDir> = cand.iter().filter(|x| !cur.contains(x)).cloned().collect();
        rest.sort_by_key(|x| key2(cache.get(&([cur.clone(), vec![x.clone()]].concat(), sl.clone())).and_then(|m| m.as_ref())));
        let base = (regdirs.len() + sl.len()) as i64;
        let (kept, cm_) = {
            let mut ptrial = |units: &[KDir]| -> Option<(Option<M>, Box<dyn Fn(&KDir) -> bool>)> {
                let kd = [cur.clone(), units.to_vec()].concat();
                if ss.n >= max && !cache.contains_key(&(kd.clone(), sl.clone())) {
                    return None;
                }
                let m = trial(&mut ss, &kd, &sl, &mut cache, &mut logs);
                let ev = colour_log(logs.get(&(kd.clone(), sl.clone())).map(String::as_str).unwrap_or(""));
                Some((m, Box::new(move |u: &KDir| {
                    let i = base + kd.iter().position(|x| x == u).unwrap() as i64;
                    ev.get(&i).map(|es| es.iter().any(|e| e.what == "applied" || e.what == "same")).unwrap_or(false)
                })))
            };
            pair_stage("x64 colour search", &rest, best.3.clone(), &mut ptrial, &say, &[], &|u: &KDir| format!("{} {}", u.1, u.2), None,
                       &key, &fmt_score)
        };
        if !kept.is_empty() {
            best = (key(&cm_), [cur, kept].concat(), sl, cm_);
        }
    }
    let (kd, mut sl, mut cm) = (best.1, best.2, best.3);
    if !kd.is_empty() {
        say(&format!("# colour search: {}{}", kd.iter().map(|x| format!("{} {}", x.1, x.2)).collect::<Vec<_>>().join("; "),
                     if sl.is_empty() { String::new() } else { format!(" with slots {}", sl.iter().map(|(_, v, o)| format!("{}={}", v, o)).collect::<Vec<_>>().join(" ")) }));
        say_m(&cm);
    }
    let mut n = ss.n;
    if !kd.is_empty() && cm.off() && n < max {
        let (sl2, cm2, n2, _notes2) = search_slots64(src, cl, &pj(keep, "kslot2"), fname, regdirs, &cm, sc, ins, max - n, &kd);
        n += n2;
        if !sl2.is_empty() && key(&cm2) < key(&cm) {
            (sl, cm) = (sl2, cm2);
        }
    }
    (kd, sl, cm, n, notes)
}

fn slot_moves(asm0: &str, asm1: &str, fname: &str) -> Vec<String> {
    let (Ok(a), Ok(b)) = (slots::slotlog::listing_slots(asm0, fname), slots::slotlog::listing_slots(asm1, fname)) else { return vec![] };
    let mut ks: Vec<&String> = a.keys().collect();
    ks.sort();
    ks.into_iter().filter_map(|n| b.get(n).filter(|y| y.0 != a[n].0).map(|y| format!("{} {}->{}", n, a[n].0, y.0))).collect()
}

fn run_check64() -> ! {
    let k32 = pj(&pj(&pj(&c2core::repo_root().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(), "work"), "c2force64"), "lib");
    if !std::path::Path::new(&pj(&k32, "kernel32.lib")).exists() {
        // the wine globs (/Applications/Wine*.app, /usr/lib*/wine) never match on Windows
        die("c2force: --run on x64 needs an x64 kernel32.lib (the SDK copy has none) and found no wine x86_64-windows/kernel32.dll to make one from");
    }
    die("c2force: --run on x64 is not ported to Rust yet (tools/c2force.py --run)")
}

// ------------------------------------------------------------------------------------------- main64

fn fp_truthy(v: Option<Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => b,
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
    }
}

fn parser() -> il2c::argp::Parser {
    use il2c::argp::{flag, opt, pos};
    let (usage, help) = crate::usage64();
    il2c::argp::Parser {
        prog: "c2force.py", usage, help,
        args: vec![pos("src"), opt(&["--func"], "func").req(), opt(&["--force"], "force").append(), opt(&["--directives"], "directives"),
                   opt(&["--image"], "image"), opt(&["--va"], "va"), opt(&["--size"], "size").int(None), opt(&["--asm-vs"], "asm_vs"),
                   opt(&["--max-compiles"], "max_compiles").int(Some(30)), opt(&["--run"], "run"),
                   opt(&["--write-directives"], "write_directives"), opt(&["--keep"], "keep"), flag(&["--slim"], "slim"),
                   opt(&["--json"], "json"), opt(&["--pairs"], "pairs").int(Some(6))],
    }
}

fn abspath(p: &str) -> String {
    std::path::absolute(p).map(|x| x.to_string_lossy().into_owned()).unwrap_or(p.to_string())
}

fn mkdtemp() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let d = std::env::temp_dir().join(format!("c2force64_{:x}{}", t, std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d.to_string_lossy().into_owned()
}

fn finish_hook(code: i32) -> ! {
    crate::finish(code)
}

pub fn main64(argv: &[String]) -> i32 {
    *il2c::argp::EXIT_HOOK.lock().unwrap() = Some(finish_hook);
    let (tool, cl) = trace::driver::split_cl(argv);
    let a = parser().parse(&tool);
    let force = a.list("force");
    let get = |k: &str| a.get(k).map(String::from);
    set_pairs(a.int("pairs"));
    let keep = match get("keep") { Some(k) => trace::driver::keep_path(&k), None => mkdtemp() };
    set_slim(a.flag("slim"), &keep);
    let src = abspath(a.get("src").unwrap_or(""));
    let fopt = get("func").unwrap_or_default();
    let image = get("image");
    let (mut pe, mut va, mut size, mut orig): (Option<Pe>, u64, usize, Option<Vec<(String, String)>>) = (None, 0, 0, None);
    if let Some(img) = &image {
        let Some(v) = get("va") else { die("c2force: --image needs --va") };
        let p = Pe::load(img).unwrap_or_else(|e| die(&e));
        va = u64::from_str_radix(v.trim_start_matches("0x").trim_start_matches("0X"), 16)
            .unwrap_or_else(|_| die(&format!("invalid literal for int() with base 16: {}", py_repr(&v))));
        size = a.int("size").max(0) as usize;
        if size == 0 {
            // lift2il64.index's size: the .pdata row that begins at va (its first part only, as the Python reads it)
            let im = lift64::img::Image::load(img).unwrap_or_else(|e| die(&e));
            size = im.pdata().get(&va).map(|(e, _)| e.wrapping_sub(va) as usize).unwrap_or(0);
            if size == 0 {
                die(&format!("c2force: no size for {} (give --size)", v));
            }
        }
        orig = Some(listing(&p.read(va, size).unwrap_or_else(|e| die(&e)), va).into_iter().map(|(o, k)| (o, k.trim().to_string())).collect());
        pe = Some(p);
    } else if let Some(av) = get("asm_vs") {
        orig = Some(orig_rows64(&av));
    }
    let directives = get("directives");
    let sc = Sc { orig: orig.clone(), pe, va, size };
    let ctx = trace::driver::Ctx::new();
    let bname = ctx.b.name.clone();

    let is_inl = |x: &String| x.starts_with("inline:") || x.starts_with("inlinelog:");
    let iforce: Vec<String> = force.iter().filter(|x| is_inl(x)).cloned().collect();
    let imore = directives.as_deref().map(read_more).unwrap_or_default();
    let inl_given = !iforce.is_empty() || !more_get(&imore, "inline").is_empty() || !more_get(&imore, "inlinelog").is_empty();
    let others = force.iter().any(|x| !is_inl(x)) || directives.as_deref().map(|d| file_lines(d).iter().any(|x| !is_inline(x))).unwrap_or(false);
    let fp_inline = fp_truthy(ctx.force_point("inline"));
    let inl_derive = orig.is_some() && !inl_given && !others && fp_inline;
    if inl_given && !fp_inline {
        die(&format!("c2force: c2 {} has no inline decision points in its build table (\"force\": \"inline\")", bname));
    }
    let inl_on = inl_given || inl_derive;
    st().inline_more.clear();
    set_flow(&[], &keep);
    let (mut log0, mut obj0) = compile64(&src, &cl, &pj(&keep, "base"), None, &[], &[], &if inl_on { vec!["inlinelog *".to_string()] } else { vec![] });
    let Some(mut rec0) = ncol_rec(&log0, &fopt) else { die(&format!("c2force: no NColor run for a function matching {}", py_repr(&fopt))) };
    let fname = js(rec0.get("func"));
    let mut f0 = obj_func64(&obj0, &fname);
    let mut stock: Option<(String, Option<F64>)> = None;
    if inl_on {
        let mut idirs: Vec<String> = iforce.iter().map(|x| parse_inline(x, &fname)).collect();
        idirs.extend(more_get(&imore, "inline").iter().map(|f| format!("inline {}", f.join(" "))));
        idirs.extend(more_get(&imore, "inlinelog").iter().map(|f| format!("inlinelog {}", f[0])));
        if idirs.iter().any(|x| x.starts_with("inlinelog")) || inl_derive {
            print_sites(&inline_sites(&log0, Some(&fname)), &format!("# the sites c2's inliner weighed in {} (stock c2)", fname));
        }
        if inl_derive {
            let (new, _last) = derive_inline64(&src, &cl, &pj(&keep, "inline"), &fname, orig.as_ref().unwrap(), log0.clone(), obj0.clone(), &idirs, 16);
            say(&format!("# inline lines derived from the original ({}){}", new.len(), if new.is_empty() { "" } else { ":" }));
            for x in &new {
                say(&format!("#   inline {}", x.split_once(' ').map(|p| p.1.trim_start()).unwrap_or("")));
            }
            idirs.extend(new);
        }
        st().inline_more = idirs.iter().filter(|x| x.starts_with("inline ")).cloned().collect();
        set_flow(&[], &keep);
        stock = Some((obj0.clone(), obj_func64(&obj0, &fname)));
        let nmore = st().inline_more.len();
        if nmore > 0 {
            (log0, obj0) = compile64(&src, &cl, &pj(&keep, "base-inline"), None, &[], &[], &[]);
            rec0 = ncol_rec(&log0, &fname).unwrap_or_else(|| die(&format!("c2force: no NColor run for {} with the inline lines forced", fname)));
            f0 = obj_func64(&obj0, &fname);
            say(&format!("# the inline lines ({}) reach every compile of this run; the other kinds are read on that compile", nmore));
        } else if !others && orig.is_none() {
            say("# no inline line to force (inlinelog only: the sites above are the answer)");
            say(NOTE);
            return 0;
        }
    }
    let inline_more = st().inline_more.clone();
    jset("inline_lines", J::List(inline_more.iter().map(|x| J::Str(x.clone())).collect()));

    let m0 = sc.score(f0.as_ref());
    let mut dirs: Vec<Dir> = force.iter().filter(|x| !["slot:", "corder:", "cwidth:", "inline:", "inlinelog:"].iter().any(|p| x.starts_with(p)))
        .map(|x| { let (v, r) = parse_force64(x); (fname.clone(), v, r) }).collect();
    let mut sdirs: Vec<Dir> = force.iter().filter(|x| x.starts_with("slot:")).map(|x| { let (v, o) = parse_slot64(x); (fname.clone(), v, o) }).collect();
    let mut kdirs: Vec<KDir> = force.iter().filter(|x| x.starts_with("corder:") || x.starts_with("cwidth:"))
        .map(|x| { let (k, r) = parse_colour(x); (fname.clone(), k, r) }).collect();
    if let Some(d) = &directives {
        dirs.extend(read_directives(d));
        let more = read_more(d);
        sdirs.extend(more_get(&more, "slot").iter().map(|f| (f[0].clone(), f[1].clone(), if f[2].starts_with('p') { f[2].clone() } else { int0(&f[2]).to_string() })));
        kdirs.extend(more_get(&more, "corder").iter().map(|f| (f[0].clone(), "corder".to_string(), re!(r" *< *").split(&f[1..].join(" ")).collect::<Vec<_>>().join(" < "))));
        kdirs.extend(more_get(&more, "cwidth").iter().map(|f| (f[0].clone(), "cwidth".to_string(), format!("{} {}", f[1], f[2]))));
    }
    let mut derived = false;
    let maxc = a.int("max_compiles");
    if dirs.is_empty() && sdirs.is_empty() && kdirs.is_empty() && orig.is_some() {
        let m0r = m0.clone().unwrap_or_else(|| die("c2force: 'NoneType' object is not subscriptable"));
        let (dv, ms, n) = search64(&src, &cl, &keep, &fname, &rec0, &m0r, &sc, maxc);
        derived = true;
        let shown = search_line(&fname, &dv);
        say(&format!("# directives derived from the original (x64metrics' register map, tried one move at a time, then in pairs, {} compile(s)): {}",
                     n, if shown.is_empty() { "none" } else { &shown }));
        dirs = dirs_of(&fname, &dv);
        if ms.off() {
            let ins = orig_ins64(orig.as_ref().unwrap(), image.as_deref(), va);
            let (sd, ms2, n2, notes) = search_slots64(&src, &cl, &keep, &fname, &dirs, &ms, &sc, &ins, (maxc - n).max(0), &[]);
            sdirs = sd;
            for t in &notes {
                say(&format!("#   slot not derived: {}", t));
            }
            let sl = sdirs.iter().map(|(_, v, o)| format!("{}={}", v, o)).collect::<Vec<_>>().join(" ");
            say(&format!("# slot directives derived from the original (c2slots' map of its frame, tried one move at a time on the register-forced compile, {} compile(s)): {}",
                         n2, if sl.is_empty() { "none" } else { &sl }));
            let colour = ctx.force_point("slot").and_then(|v| v.get("colour").cloned());
            if ms2.off() && fp_truthy(colour) {
                let (kd, sd2, _ms3, n3, knotes) = search_colours64(&src, &cl, &keep, &fname, &dirs, &sdirs, &ms2, &sc, &ins, (maxc - n - n2).max(0));
                kdirs = kd;
                sdirs = sd2;
                say(&format!("# colour candidates from the original (its base per local colour, from its members): {}",
                             if knotes.is_empty() { "none".into() } else { knotes.join("; ") }));
                let kl = kdirs.iter().map(|x| format!("{} {}", x.1, x.2)).collect::<Vec<_>>().join("; ");
                say(&format!("# colour directives derived from the original (tried one at a time on the register- and slot-forced compile, {} compile(s)): {}",
                             n3, if kl.is_empty() { "none" } else { &kl }));
            }
        }
        if dirs.is_empty() && sdirs.is_empty() && kdirs.is_empty() && inline_more.is_empty() {
            say(&line("# unforced against the original", &m0r));
            let rp: Vec<(String, String)> = m0r.regpairs.iter().filter(|(k, v)| k != v).cloned().collect();
            say(&format!("# oracle: no NColor candidate's register move and no slot move brings the code closer (regpairs {}): nothing to force", dict_repr(&rp)));
            say(NOTE);
            return 0;
        }
    }
    if dirs.is_empty() && sdirs.is_empty() && kdirs.is_empty() && inline_more.is_empty() {
        die("c2force: nothing to force (give --force reg:VAR=REG / slot:VAR=OFF / corder:A<B / cwidth:VAR=N, --directives, or --image / --asm-vs to derive)");
    }

    let forced = |sd: &[Dir], tag: &str, kd: &[KDir]| -> (String, String, Option<F64>) {
        let (lg, ob) = compile64(&src, &cl, &pj(&keep, tag), Some(&dirs), sd, kd, &[]);
        if !lg.contains("# c2force point") || lg.contains("# c2force point -1") || (!sd.is_empty() && lg.contains("# c2force slotpoint -1"))
            || (!kd.is_empty() && lg.contains("# c2force colourpoint -1")) {
            die("c2force: the traced c2trace.dll did not set up the decision point (old DLL? run `c2trace.py install` under --c2 17.00)");
        }
        let f = obj_func64(&ob, &fname);
        (lg, ob, f)
    };
    let (mut log1, mut obj1, mut f1) = forced(&sdirs, "forced", &kdirs);
    let mut frame_note: Option<String> = None;
    let mut frame_dead: BTreeSet<usize> = BTreeSet::new();
    let mut live: Vec<usize> = (0..sdirs.len()).collect();
    let (mut kframe_note, mut klive): (Option<String>, bool) = (None, !kdirs.is_empty());
    if (!sdirs.is_empty() || !kdirs.is_empty()) && f1.is_some() {
        let fref = if !dirs.is_empty() { obj_func64(&compile64(&src, &cl, &pj(&keep, "ref"), Some(&dirs), &[], &[], &[]).1, &fname) } else { obj_func64(&obj0, &fname) };
        let want = fref.as_ref().map(frame_sig64);
        let mut verdict = want.as_ref().and_then(|w| frame_cmp64(w, &frame_sig64(f1.as_ref().unwrap())));
        if verdict.as_ref().map(|v| v.0 == "size").unwrap_or(false) && !kdirs.is_empty() {
            kframe_note = Some(format!("the frame c2 decided with the colour lines is not the register-only compile's ({})", verdict.as_ref().unwrap().1));
            klive = false;
            (log1, obj1, f1) = forced(&sdirs, "forced-nocolour", &[]);
            verdict = match (&f1, &want) { (Some(f), Some(w)) => frame_cmp64(w, &frame_sig64(f)), _ => None };
        }
        if sdirs.is_empty() {
            verdict = None;
        }
        if let Some((kind, text)) = verdict {
            if kind == "rehomed" {
                frame_note = Some(format!("the saves moved, c2's own follow-up of the homes the packing leaves free (frame size, pushes and saved registers unchanged): {}", text));
            } else {
                let sev = slot_log(&log1);
                let p = |x: &Option<String>| x.as_deref().map(|s| s.starts_with('p')).unwrap_or(false);
                let homes: BTreeSet<usize> = (0..sdirs.len()).filter(|k| sev.get(&((dirs.len() + k) as i64))
                    .map(|es| es.iter().any(|e| e.what == "applied" && (p(&e.off) || p(&e.to)))).unwrap_or(false)).collect();
                frame_dead = if homes.is_empty() { (0..sdirs.len()).collect() } else { homes };
                let keepl: Vec<Dir> = sdirs.iter().enumerate().filter(|(k, _)| !frame_dead.contains(k)).map(|x| x.1.clone()).collect();
                frame_note = Some(format!("the frame c2 decided with {} is not the register-only compile's ({}): refused",
                                          frame_dead.iter().map(|k| format!("{}={}", sdirs[*k].1, sdirs[*k].2)).collect::<Vec<_>>().join(" "), text));
                live = (0..sdirs.len()).filter(|k| !frame_dead.contains(k)).collect();
                (log1, obj1, f1) = forced(&keepl, "forced2", &[]);
                if f1.as_ref().map(|f| is_size(want.as_ref(), &frame_sig64(f))).unwrap_or(false) {
                    frame_dead = (0..sdirs.len()).collect();
                    live = vec![];
                    (log1, obj1, f1) = forced(&[], "forced3", &[]);
                }
            }
        }
    }
    let wd = get("write_directives");
    if let Some(w) = &wd {
        let mut t = format!("# c2force directives (docs/c2/c2force.md, x64; cl 17.00 NColor, StackPack) for {}: reg FUNC VAR REG / slot FUNC VAR OFF|pI\n\
                             # an oracle's input: a build forced with them is never a match\n", crate::basename(&src));
        for x in &inline_more {
            t += &format!("{}\n", x);
        }
        for d in &dirs {
            t += &format!("reg {} {} {}\n", d.0, d.1, d.2);
        }
        for d in &sdirs {
            t += &format!("slot {} {} {}\n", d.0, d.1, d.2);
        }
        for x in colour_lines(&kdirs) {
            t += &format!("{}\n", x);
        }
        write_text(w, &t);
        say(&format!("# directives written to {}", w));
    }
    let rec1 = ncol_rec(&log1, &fname);
    let m1 = sc.score(f1.as_ref());

    let (ev, mut echo) = force_log64(&log1);
    say(&format!("{}  c2 {} (x64 NColor)  {} directive(s){}", fname, bname, dirs.len() + inline_more.len(), if derived { "  (derived)" } else { "" }));
    let mut counts = Counts::new();
    let mut dead: BTreeSet<usize> = BTreeSet::new();
    let fin: HashMap<String, J> = rec1.as_ref().map(|r| cands(r).into_iter().map(|c| (js(c.get("name")), c)).collect()).unwrap_or_default();
    let given: Vec<String> = rec1.as_ref().map(|r| jl(r.get("given")).iter().map(|g| js(Some(g))).collect()).unwrap_or_default();
    for (k, (f, v, r)) in dirs.iter().enumerate() {
        let es = ev.get(&(k as i64)).cloned().unwrap_or_default();
        let head = format!("  reg {:<12} {:<6}", v, r);
        if matches!(echo.get(&(k as i64)).map(String::as_str), Some("unsupported") | Some("bad")) {
            say(&format!("{} BAD directive (the DLL could not read it)", head));
            crate::count(&mut counts, "bad");
            dead.insert(k);
            continue;
        }
        if es.is_empty() {
            say(&format!("{} not reached: {}", head, not_reached64(if *f == fname { Some(&rec0) } else { None }, v)));
            crate::count(&mut counts, "not reached");
            dead.insert(k);
            continue;
        }
        for e in &es {
            if e.what == "applied" || e.what == "same" {
                let fl: Vec<String> = fin.get(&e.var).map(|c| jl(c.get("final")).iter().map(|x| js(Some(x))).filter(|x| x != "-").collect()).unwrap_or_default();
                let mut undone = String::new();
                if !fl.is_empty() && !fl.iter().any(|x| master64(x) == master64(&e.want)) {
                    undone = format!("; UNDONE later: final {}{}", fl.join(","),
                                     if given.iter().any(|g| master64(g) == master64(&e.want)) { " (given back by NColPostspill)" } else { "" });
                }
                if e.what == "applied" {
                    let why = e.why.clone().unwrap_or_default();
                    let partial = if why.starts_with("partial (") && why.len() >= "partial (".len() + 1 {
                        format!("; a partial cover, as NColBestCoverage takes one ({})", &why["partial (".len()..why.len() - 1])
                    } else { String::new() };
                    say(&format!("{} applied  {} region #{} {:x}..{:x}: {} -> {}{}{}", head, e.var, e.nth, e.first, e.last, e.had, e.want, partial, undone));
                } else {
                    say(&format!("{} applied  {} region #{} {:x}..{:x}: already {} (the compiler's own choice){}", head, e.var, e.nth, e.first, e.last, e.had, undone));
                }
            } else {
                let mut why = e.why.clone().filter(|w| !w.is_empty()).unwrap_or("?".into());
                if why.starts_with("interferes") {
                    why = format!("interferes: {}", holder64(rec1.as_ref(), e));
                }
                say(&format!("{} REFUSED  {} region #{} {:x}..{:x}: kept {}; {}; useable {}", head, e.var, e.nth, e.first, e.last, e.had, why, e.avail.join(",")));
            }
        }
        let all_ref = es.iter().all(|e| e.what == "refused");
        crate::count(&mut counts, if all_ref { "refused" } else { "applied" });
        if all_ref {
            dead.insert(k);
        }
    }
    let nd = dirs.len();
    let kecho: Vec<Option<String>> = (0..kdirs.len()).map(|k| echo.get(&((nd + live.len() + k) as i64)).cloned()).collect();
    let stem = |o: &str| splitext(o) + ".asm";
    if !sdirs.is_empty() {
        let sev0 = slot_log(&log1);
        let mut sev: BTreeMap<i64, Vec<SEv>> = BTreeMap::new();
        for (j, k) in live.iter().enumerate() {
            sev.insert((nd + k) as i64, sev0.get(&((nd + j) as i64)).cloned().unwrap_or_default());
            if echo.contains_key(&((nd + j) as i64)) && j != *k {
                let x = echo.remove(&((nd + j) as i64)).unwrap();
                echo.insert((nd + k) as i64, x);
            }
        }
        for k in &frame_dead {
            sev.insert((nd + k) as i64, vec![SEv { what: "refused".into(), name: sdirs[*k].1.clone(), elem: -1, size: None, off: None, to: None,
                slot: None, want: None, why: Some(format!("frame ({})", frame_note.clone().unwrap_or_default().replace(": refused", ""))) }]);
        }
        let c2 = report_slots(&sdirs, nd, &sev, &echo, true, &fname, &mut dead);
        for (k, n) in c2 {
            *counts.entry(k).or_insert(0) += n;
        }
        let sm = slot_moves(&stem(&obj0), &stem(&obj1), &fname);
        say(&format!("# listing names that moved (name$ = N, unforced -> forced): {}", if sm.is_empty() { "none".into() } else { sm.join(" ") }));
        if let Some(fnote) = &frame_note {
            say(&format!("# frame check: {}", fnote));
        } else if f1.is_some() {
            say("# frame check: unwind data and frame size as the register-only compile has them");
        }
    }
    if !kdirs.is_empty() {
        let kb = nd + live.len();
        let kev0 = colour_log(&log1);
        let mut kev: BTreeMap<i64, Vec<KEv>> = BTreeMap::new();
        for k in 0..kdirs.len() {
            let i = (nd + sdirs.len() + k) as i64;
            if klive {
                kev.insert(i, kev0.get(&((kb + k) as i64)).cloned().unwrap_or_default());
                match &kecho[k] {
                    Some(x) => {
                        echo.insert(i, x.clone());
                    }
                    None => {
                        echo.remove(&i);
                    }
                }
            } else {
                kev.insert(i, vec![KEv { what: "refused".into(), func: fname.clone(), kind: kdirs[k].1.clone(),
                                         text: format!("frame ({})", kframe_note.clone().unwrap_or_default()) }]);
            }
        }
        for (k, n) in report_colours(&kdirs, nd + sdirs.len(), &kev, &echo, &fname, &mut dead) {
            *counts.entry(k).or_insert(0) += n;
        }
        if sdirs.is_empty() {
            let sm = slot_moves(&stem(&obj0), &stem(&obj1), &fname);
            say(&format!("# listing names that moved (name$ = N, unforced -> forced): {}", if sm.is_empty() { "none".into() } else { sm.join(" ") }));
        }
        if let Some(kn) = &kframe_note {
            say(&format!("# frame check (colours): {}: refused", kn));
        } else if f1.is_some() {
            say("# frame check (colours): unwind data and frame size as the register-only compile has them");
        }
    }
    let mut idead = Dead { cap: true, ..Default::default() };
    if !inline_more.is_empty() {
        if !log1.contains("# c2force inlinepoint 4") {
            die("c2force: the traced c2trace.dll did not set up the inline points (old DLL? run `c2trace.py install` under --c2 17.00)");
        }
        let calls1 = |f_: &str| -> Vec<String> {
            let g = obj_func64(&obj1, f_).or_else(|| obj_func64(&obj1, &format!("_{}", f_)));
            match g {
                Some(g) => {
                    let s: BTreeSet<String> = rows_x64(&g.rows, Some(&g)).callee.unwrap_or_default().into_values().collect();
                    s.into_iter().collect()
                }
                None => vec![],
            }
        };
        st().capture = Some((vec![], String::new()));
        let c = report_inline(&inline_more, &log1, &mut idead, &calls1);
        st().capture = None;
        for (k, n) in c {
            *counts.entry(k).or_insert(0) += n;
        }
    }
    say(&format!("# {}", counts.iter().map(|(k, n)| format!("{} {}", n, k)).collect::<Vec<_>>().join(", ")));
    if let Some(w) = &wd {
        if !dead.is_empty() || !idead.set.is_empty() {
            let ni = inline_more.len();
            let mut all: BTreeSet<usize> = BTreeSet::new();
            let mut why: BTreeMap<usize, Vec<String>> = BTreeMap::new();
            for k in &idead.set {
                all.insert(*k);
                why.insert(*k, idead.why.get(k).cloned().unwrap_or_default());
            }
            for k in &dead {
                all.insert(ni + k);
            }
            let mut lines = inline_more.clone();
            lines.extend(dirs.iter().map(|d| format!("reg {} {} {}", d.0, d.1, d.2)));
            lines.extend(sdirs.iter().map(|d| format!("slot {} {} {}", d.0, d.1, d.2)));
            lines.extend(colour_lines(&kdirs));
            rewrite_directives(w, &lines, &all, &why);
        }
    }
    let ilive = inline_more.iter().enumerate().any(|(k, _)| !idead.set.contains(&k));
    let had_stock = stock.is_some();
    let (fs, ms_): (Option<F64>, Option<M>) = match stock {
        Some((ob, f)) => { let _ = ob; let m = sc.score(f.as_ref()); (f, m) }
        None => (obj_func64(&obj0, &fname), m0.clone()),
    };
    if let Some(r1) = &rec1 {
        let b0: HashMap<String, Vec<String>> = cands(&rec0).iter().map(|c| (js(c.get("name")), regs_of(c))).collect();
        let moved: Vec<String> = cands(r1).iter().filter(|c| b0.get(&js(c.get("name"))) != Some(&regs_of(c)))
            .map(|c| format!("{} {}->{}", js(c.get("name")), b0.get(&js(c.get("name"))).map(|v| v.join(",")).unwrap_or("?".into()), regs_of(c).join(","))).collect();
        say(&format!("# registers that moved (c2ncol regions, unforced -> forced): {}", if moved.is_empty() { "none".into() } else { moved.join(" ") }));
    }
    if let (Some(fs), Some(f1)) = (&fs, &f1) {
        say(&format!("# forced listing against the unforced one: {} edits ({} -> {} instructions)",
                     metrics::lev(&metrics::x64::keys(&fs.rows), &metrics::x64::keys(&f1.rows)), fs.rows.len(), f1.rows.len()));
        let (u0, u1) = (unwind64(fs), unwind64(f1));
        let used = cs_used64(&f1.rows);
        let miss: Vec<String> = used.iter().filter(|r| !u1.0.contains(*r) && u1.1.as_deref() != Some(r.as_str())).cloned().collect();
        let jn = |s: &BTreeSet<String>| if s.is_empty() { "-".to_string() } else { s.iter().cloned().collect::<Vec<_>>().join(",") };
        say(&format!("# prologue / unwind: unforced saves {}, forced saves {} ({} .pdata fragment(s)); forced code names callee-saved {}: {}",
                     jn(&u0.0), jn(&u1.0), u1.2, jn(&used),
                     if miss.is_empty() { "every one saved in the unwind data".to_string() } else { format!("NOT SAVED: {} (the unwind data does not restore them)", miss.join(",")) }));
        let hb = highbyte64(&stem(&obj1), &fname);
        if !hb.is_empty() {
            say(&format!("# HIGH-BYTE CONFLICT: ah/bh/ch/dh with a REX register in one instruction (no encoding): [{}]",
                         hb.iter().take(3).map(|x| py_repr(x)).collect::<Vec<_>>().join(", ")));
        }
    }
    if let (Some(ms_), Some(m1)) = (&ms_, &m1) {
        say(&line("# unforced against the original", ms_));
        if had_stock && !inline_more.is_empty() {
            if let Some(m0) = &m0 {
                say(&line("# with only the inline lines forced, against the original", m0));
            }
        }
        say(&line("# forced against the original", m1));
        if !m1.off() {
            let kl = klive && colour_log(&log1).values().any(|es| es.iter().any(|e| e.what == "applied"));
            let what: Vec<&str> = [("inline decision", ilive), ("register", !dirs.is_empty()), ("slot", !sdirs.is_empty()), ("colour", kl)]
                .iter().filter(|x| x.1).map(|x| x.0).collect();
            say(&format!("# oracle: with these {} forced the code is the original's{}: {} choice is the only difference. Next: the source edit that makes stock c2 choose them ({}).",
                         what.iter().map(|x| format!("{}s", x)).collect::<Vec<_>>().join(" and "), if image.is_some() { " (bytes equal)" } else { " (listing equal)" },
                         what.join(" and "),
                         format!("{}{}", if ilive { "inline.md's source levers for the inline lines; " } else { "" },
                                 if !sdirs.is_empty() || kl { "realize --from-ncol, ncolsim want; c2trace.py slots --search" } else { "realize --from-ncol, ncolsim want" })));
        } else {
            let rp: Vec<(String, String)> = m1.regpairs.iter().filter(|(k, v)| k != v).cloned().collect();
            say(&format!("# oracle: still {} edits (shape {}) from the original with these choices forced: a difference besides NColor's / the packer's choice (or a choice refused / not reached). Remaining pairs: {}",
                         m1.edits, m1.edits_noreg, if rp.is_empty() { "-".into() } else { dict_repr(&rp) }));
        }
    }
    let live_regs: Vec<String> = dirs.iter().enumerate().filter(|(k, _)| !dead.contains(k)).map(|(_, d)| format!("reg {} {} {}", d.0, d.1, d.2)).collect();
    let orows = orig.as_ref().map(|o| rows_x64(o, None));
    let rr = return_check("x64", &src, &fname, &cl, &pj(&keep, "ret-il"), f1.as_ref().map(|f| rows_x64(&f.rows, None)).as_ref(), orows.as_ref(),
                          f0.as_ref().map(|f| rows_x64(&f.rows, None)).as_ref(), &live_regs);
    let cr = call_check("x64", &src, &fname, &cl, &pj(&keep, "call-il"), f1.as_ref().map(|f| rows_x64(&f.rows, Some(f))).as_ref(), orows.as_ref(),
                        f0.as_ref().map(|f| rows_x64(&f.rows, Some(f))).as_ref(), &live_regs);
    let review = (!rr.review.is_empty() || !cr.review.is_empty()) && m1.as_ref().map(|m| !m.off()).unwrap_or(false);
    jset("func", J::Str(fname.clone()));
    jset("c2", J::Str(bname.clone()));
    jset("return_review", rr.j.clone());
    jset("call_review", cr.j.clone());
    jset("verdict", J::Str(match &m1 { None => "DONE", Some(_) if review => "REVIEW", Some(m) if !m.off() => "MATCH", _ => "STUCK" }.into()));
    jset("edits", m1.as_ref().map(|m| J::Int(m.edits)).unwrap_or(J::Null));
    if review {
        say(&format!("# not an equivalent: the code matches, but {} (the REVIEW line above); verdict REVIEW (exit 7)", review_what(&rr, &cr)));
    }
    if get("run").is_some() {
        run_check64();
    }
    say(&format!("# kept {} (base/, forced*/: logs, listings, objects; c2force.txt: the directives)", keep));
    say(NOTE);
    if review { 7 } else { 0 }
}
