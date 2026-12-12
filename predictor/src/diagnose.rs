use c2core::listing::{opcodes, Opcode};
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize)]
pub struct AnalyzerHint {
    pub tool: String,
    pub status: String,
    pub summary: String,
    pub details: Vec<String>,
    pub suggested_lines: Vec<usize>,
    /// r11 item 4: the block edits that flip the pair in the model, as rewrites of SRC (doctor --try writes them)
    #[serde(skip)]
    pub rewrites: Vec<(String, Vec<crate::blockprio::Rewrite>)>,
}

fn cap_detail(s: &str) -> String {
    let clean = s.trim();
    if clean.chars().count() <= 160 {
        clean.to_string()
    } else {
        let mut out: String = clean.chars().take(157).collect();
        out.push_str("...");
        out
    }
}

fn cap_details(items: Vec<String>) -> Vec<String> {
    // the what-if verdict is a whole sentence; model-term lines are capped before their prefix
    items.into_iter().take(6).map(|s| if s.starts_with("what-if") || s.starts_with(MODEL_TERM) || s.starts_with("the game keeps ") { s } else { cap_detail(&s) }).collect()
}

#[derive(Default)]
struct NcolCandTrack {
    cand: ncolsim::data::Cand,
    first_choice: Option<String>,
    final_reg: Option<String>,
}

#[derive(Default)]
struct NcolFnTrack {
    cands: Vec<NcolCandTrack>,
    state: Option<ncolsim::data::State>,
    givebacks: Vec<String>,
}

/// `[a + b]` with the pair in a fixed order: `[rdi + rax]` and `[rax + rdi]` are one address whose operand order cl
/// sorts itself (a sort, not a register choice).
fn sib_sorted(ins: &str) -> String {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"\[([a-z][a-z0-9]*) \+ ([a-z][a-z0-9]*)((?: [+-] [^\]]+)?)\]").unwrap());
    rx.replace_all(ins, |c: &regex::Captures| {
        let (a, b) = (&c[1], &c[2]);
        let (x, y) = if a <= b { (a, b) } else { (b, a) };
        format!("[{} + {}{}]", x, y, &c[3])
    })
    .into_owned()
}

fn first_reg_diff(orig_norm: &[String], mine_norm: &[String]) -> Option<(String, String)> {
    let reg_re = c2core::listing::reg_regex(true);
    for op in opcodes(orig_norm, mine_norm) {
        if let Opcode::Replace(i1, i2, j1, j2) = op {
            for k in 0..(i2 - i1).min(j2 - j1) {
                let o_ins = &sib_sorted(&orig_norm[i1 + k]);
                let m_ins = &sib_sorted(&mine_norm[j1 + k]);
                // two different instructions (`imul rcx, r8` vs `mov rax, r8`): their registers pair by position only
                if o_ins.split_whitespace().next() != m_ins.split_whitespace().next() {
                    continue;
                }
                let o_regs: Vec<&str> = reg_re.find_iter(o_ins).map(|m| m.as_str()).collect();
                let m_regs: Vec<&str> = reg_re.find_iter(m_ins).map(|m| m.as_str()).collect();
                if o_regs.len() == m_regs.len() {
                    for (&mr, &or) in m_regs.iter().zip(o_regs.iter()) {
                        let mc = ncolsim::model::alias(mr).unwrap_or(mr);
                        let oc = ncolsim::model::alias(or).unwrap_or(or);
                        // rsp never holds a variable: a pair with it means the rows are not the same instruction
                        if mc != oc && mc != "rsp" && oc != "rsp" {
                            return Some((mc.to_string(), oc.to_string()));
                        }
                    }
                }
            }
        }
    }
    None
}

/// A pack's own header overrides: `include` beside the pack.json in SRC's folder or its parent (f4check puts
/// `<pack>\\include` before its own include folder).
pub fn pack_include(src_abs: &std::path::Path) -> Option<std::path::PathBuf> {
    let dir = src_abs.parent()?;
    [Some(dir), dir.parent()].into_iter().flatten().find(|d| d.join("pack.json").is_file() && d.join("include").is_dir()).map(|d| d.join("include"))
}

/// Git Bash turns a `/O2` argument into `C:/Program Files/Git/O2` on the way in: this turns it back (other text as is).
/// Used for every flag f4pred passes to cl (cl_args_for, doctor's flag compare, the c2scope subcommands).
pub fn undo_git_bash_path(arg: &str) -> String {
    static GIT_RE: OnceLock<Regex> = OnceLock::new();
    GIT_RE.get_or_init(|| Regex::new(r"^[A-Za-z]:/Program Files/Git/").unwrap()).replace(arg, "/").into_owned()
}

/// cl arguments for a traced compile of SRC (conv, order, regwhy, the /Z7 and stack-local builds): flags (`/O2,/GS-`),
/// then the include folders in f4check's order: the pack's own `include` (`pack_include`), the nearest
/// f4check\\include (above SRC, the current folder or this exe), SRC's folder, then the extra `/I` dirs (no repeats).
pub fn cl_args_for(src_abs: &std::path::Path, flags: &str, extra_inc: Vec<String>) -> Vec<String> {
    let mut cl_args = vec!["/TP".to_string()];
    for f in flags.split(',').filter(|s| !s.is_empty()) {
        cl_args.push(undo_git_bash_path(f));
    }
    cl_args.extend(["/Gy".to_string(), "/W3".to_string(), "/Zc:wchar_t".to_string(), "/Zc:forScope".to_string()]);
    if let Some(pi) = pack_include(src_abs) {
        static NOTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !NOTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("note: pack include overrides in use: {}", pi.display());
        }
        cl_args.push(format!("/I{}", pi.display()));
    }
    let exe = std::env::current_exe().ok();
    let starts = [src_abs.parent().map(|p| p.to_path_buf()), std::env::current_dir().ok(), exe];
    if let Some(f4inc) = starts.iter().flatten().find_map(|s| s.ancestors().map(|a| a.join("f4check").join("include")).find(|p| p.is_dir())) {
        cl_args.push(format!("/I{}", f4inc.display()));
    }
    if let Some(p) = src_abs.parent() {
        cl_args.push(format!("/I{}", p.display()));
    }
    for inc in extra_inc {
        if !cl_args.contains(&inc) {
            cl_args.push(inc);
        }
    }
    cl_args
}

// x64 scheduler hooks with the DAG builder's IL: tools/c2sched17.py `hooks(False, il=True)`, 17.00 only
fn sched17_hooks() -> Vec<String> {
    sched::front::sched17_hooks(false, true)
}

/// Instruction order per scheduling region (port of `schedwant.py --asm-vs` on x64): traces SRC with the scheduler
/// hooks, writes the game's column of FULL as an orig listing, and runs `sched want17`. Returns its report.
/// `file:line` of every instruction of FUNC in a cl `/FAs` or `/FAsc` listing (the innermost source line, as cl
/// writes it; inlined helpers show their own file). Same order as the function's instructions.
/// A run of alignment pads (`npad N` lines, no offset in the listing) is one row, as the .full diff shows it, with its
/// offset worked out from the next instruction's (minus the pads' N): rows stay index-aligned with the .full.
pub fn asm_src_lines(asm: &std::path::Path, func: &str) -> Vec<(Option<u32>, String, String)> {
    let rows = asm_rows(asm, func);
    let mut out = Vec::new();
    let mut i = 0;
    while i < rows.len() {
        if !rows[i].2.starts_with("npad") {
            out.push(rows[i].clone());
            i += 1;
            continue;
        }
        let (mut j, mut n) = (i, 0u32);
        while j < rows.len() && rows[j].2.starts_with("npad") {
            n += rows[j].2.split_whitespace().nth(1).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
            j += 1;
        }
        out.push((rows[i].0.or_else(|| rows.get(j).and_then(|r| r.0).map(|o| o.saturating_sub(n))), rows[i].1.clone(), format!("npad {}", n)));
        i = j;
    }
    out
}

/// Each instruction of FUNC in a cl listing: (offset with /FAsc, `file:line`, instruction text lowercased with one
/// space after the mnemonic, as the .full columns write it).
fn asm_rows(asm: &std::path::Path, func: &str) -> Vec<(Option<u32>, String, String)> {
    let Ok(txt) = std::fs::read(asm) else { return Vec::new() };
    let txt = String::from_utf8_lossy(&txt);
    let (mut file, mut line, mut inside) = (String::new(), String::new(), false);
    let mut pending: Option<u32> = None;
    let mut out = Vec::new();
    // the PROC that starts with FUNC first, then one that holds it (watcher B, round 2: a local helper
    // `..@?1??Foo@@..` listed before `?Foo@@..` holds the decorated name too)
    let procs: Vec<&str> = txt.lines().filter_map(|l| { let mut t = l.split_whitespace(); let n = t.next()?; (t.next() == Some("PROC")).then_some(n) }).collect();
    let Some(pick) = procs.iter().find(|n| n.starts_with(func))
        .or_else(|| procs.iter().find(|n| func.starts_with('?') && n.contains(func)))
        .or_else(|| procs.iter().find(|n| !func.starts_with('?') && n.starts_with('?') && crate::funcname::token_match(func, n)))
        .map(|n| n.to_string()) else { return Vec::new() };
    for l in txt.lines() {
        if let Some(f) = l.strip_prefix("; File ") {
            file = f.rsplit(['\\', '/']).next().unwrap_or(f).trim().to_string();
            continue;
        }
        // `NAME PROC` / `NAME ENDP`; FUNC may be the full name or its start (the name part of a decorated name)
        let mut tk = l.split_whitespace();
        let head = (tk.next().unwrap_or(""), tk.next().unwrap_or(""));
        // a plain name (`RaySphereIntersection`, `operator()`) never starts the decorated `?RaySphere..@..`: match it
        // by its name token too (pc check #4: W273's order lines had no source lines, so no automatic try was made)
        // a part of a decorated name (`?$ForEach@VX` of `??$ForEach@VX@@...`) is found inside it, as conv finds it
        let is_func = |n: &str| n == pick;
        if !inside {
            inside = is_func(head.0) && head.1 == "PROC";
            continue;
        }
        if is_func(head.0) && head.1 == "ENDP" {
            break;
        }
        if let Some(n) = l.strip_prefix("; ").and_then(|r| r.split(':').next()).map(str::trim) {
            if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
                line = n.to_string();
            }
            continue;
        }
        // an instruction: indented, not a label; /FAsc puts `offset<TAB>bytes<TAB>` first
        let t = l.trim();
        if !l.starts_with([' ', '\t']) || t.is_empty() || t.ends_with(':') || t.starts_with(';') {
            continue;
        }
        let f: Vec<&str> = t.split('\t').collect();
        let mut off = f.first().filter(|o| o.len() >= 5).and_then(|o| u32::from_str_radix(o.trim(), 16).ok());
        // a long instruction wraps: `offset<TAB>bytes` on one line, `more bytes<TAB><TAB>instruction` on the next
        let is_bytes = |s: &str| !s.is_empty() && s.split(' ').all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()));
        if off.is_none() && f.iter().all(|x| x.trim().is_empty() || is_bytes(x.trim())) {
            continue; // the middle line of a wrapped instruction: code bytes only
        }
        let ins = if off.is_some() {
            f.get(2..).map(|x| x.join(" ")).unwrap_or_default()
        } else if f.len() > 1 && is_bytes(f[0].trim()) {
            off = pending.take();
            f[1..].join(" ")
        } else {
            t.to_string()
        };
        let mut it = ins.split(';').next().unwrap_or("").split_whitespace();
        let mn = it.next().unwrap_or("").to_ascii_lowercase();
        if mn.is_empty() {
            if off.is_some() {
                pending = off; // its instruction text is on the next line
            }
            continue;
        }
        pending = None;
        if mn == "align" || mn == "db" {
            continue;
        }
        let ops = it.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        let text = if ops.is_empty() { mn } else { format!("{} {}", mn, ops) };
        out.push((off, format!("{}:{}", file, line), text));
    }
    out
}

pub fn run_order(
    src: &str,
    func: &str,
    full: &str,
    flags: &str,
    c2_build: &str,
    extra_inc: Vec<String>,
    depth: i64,
    top: i64,
    use_cache: bool,
    progress: &dyn Fn(String),
    before_replay: &dyn Fn(),
) -> Result<(String, Vec<(Option<u32>, String, String)>), String> {
    if !c2_build.starts_with("17.00") {
        return Err(format!("order: x64 scheduler hooks exist for 17.00 only (got {})", c2_build));
    }
    // cached next to SRC as `<stem>.order.json`, keyed by the contents of SRC and FULL, the flags, includes and the
    // headers under them (conv's trace_cache_key), build, function, depth/top and this f4pred build
    let src_abs = std::fs::canonicalize(src).map_err(|e| format!("{}: {}", src, e))?;
    let cache_path = format!("{}.order.json", src.strip_suffix(".cpp").unwrap_or(src));
    let key = order_cache_key(&src_abs, full, flags, c2_build, func, &extra_inc, depth, top);
    if use_cache {
        if let Some(hit) = std::fs::read_to_string(&cache_path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .filter(|v| v["key"].as_str() == Some(key.as_str()))
            .and_then(|v| serde_json::from_value::<(String, Vec<(Option<u32>, String, String)>)>(v["out"].clone()).ok())
        {
            progress(format!("order: cached result reused ({})", cache_path));
            return Ok(hit);
        }
    }
    let t0 = std::time::Instant::now();
    let build = c2core::Build::try_select(Some(c2_build))?;
    let il_spec = build
        .get("hooks")
        .and_then(|h| h.get("il_spec"))
        .and_then(|v| v.as_str())
        .ok_or("order: build table has no il_spec")?
        .to_string();
    let mut hooks = sched17_hooks();
    let encode_hk = hooks.len();
    hooks.push(format!("@Encode@4{}", il_spec));
    // as schedwant.py: the IL at the scheduler's pass (the build's ilpas_off, 28 on 17.00), passed to this trace
    // only: a process-wide C2TRACE_ILPAS would reach compiles other threads start meanwhile (doctor runs this
    // beside stage 2)
    let ilpas = std::env::var_os("C2TRACE_ILPAS").is_none();
    let cl_args = cl_args_for(&src_abs, flags, extra_inc);
    // one folder per job: doctor may start a second job while the first one's compile still runs
    static JOB: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let job = JOB.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("f4pred_order_{}_{}", std::process::id(), job));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    // the game's column of the .full as an orig listing (`VA mnemonic operands`; VA = a fake base + offset)
    let txt = std::fs::read_to_string(full).map_err(|e| format!("{}: {}", full, e))?;
    let is_full = txt.lines().any(|l| l.contains(" | ")); // else already an orig listing (`VA mnemonic operands`)
    let mut orig = if is_full { String::new() } else { txt.clone() };
    for l in txt.lines().filter(|_| is_full) {
        let Some(p) = l.find(" | ") else { continue };
        let left = l.get(2..p).unwrap_or("").trim();
        let mut sp = left.splitn(2, char::is_whitespace);
        let (Some(off), Some(ins)) = (sp.next(), sp.next()) else { continue };
        let Some(o) = off.strip_prefix("+0x").and_then(|h| i64::from_str_radix(h, 16).ok()) else { continue };
        orig.push_str(&format!("{:x} {}
", 0x140000000i64 + o, ins.trim()));
    }
    let orig_path = dir.join("orig.s");
    std::fs::write(&orig_path, orig).map_err(|e| e.to_string())?;
    let func_filter: String = func.chars().take(60).collect();
    progress("order: traced compile (scheduler hooks)".to_string());
    let res = trace::runner::run_trace_inproc(c2_build, &src_abs, &dir, Some(&func_filter), &hooks, &cl_args, ilpas, None, false);
    let out = res.and_then(|t| {
        progress(format!("order: compiled in {:.1} s", t0.elapsed().as_secs_f64()));
        before_replay();
        let t1 = std::time::Instant::now();
        progress(format!("order: replaying the scheduler per region (depth {}, the slow part)", depth));
        let log_path = dir.join("c2trace.log");
        if !log_path.is_file() {
            std::fs::write(&log_path, t.log_text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let wargs = sched::want17::Want17Args {
            log_path: log_path.display().to_string(),
            asm_path: Some(t.asm_path.display().to_string()),
            func: func.to_string(),
            asm_func: None,
            orig_path: Some(orig_path.display().to_string()),
            want_asm_path: None,
            region: None,
            want_lex: None,
            depth,
            top,
            edges: false,
            encode_hk,
            offsets: true,
        };
        let mut rep = String::new();
        sched::want17::run_want17(&wargs, &mut rep)?;
        progress(format!("order: replay done in {:.1} s", t1.elapsed().as_secs_f64()));
        Ok((rep, asm_src_lines(&t.asm_path, func)))
    });
    let _ = std::fs::remove_dir_all(&dir);
    if let (true, Ok(o)) = (use_cache, &out) {
        let _ = std::fs::write(&cache_path, serde_json::json!({"key": key, "out": o}).to_string());
    }
    out
}

/// r11 (`doctor --reuse`): the cached order result beside SRC (`<stem>.order.json`), whatever its key: a run on
/// another PC, without the compiler, or after the key's inputs moved.
pub fn order_cached_any(src: &str) -> Option<(String, Vec<(Option<u32>, String, String)>)> {
    let p = format!("{}.order.json", src.strip_suffix(".cpp").unwrap_or(src));
    let t = std::fs::read_to_string(&p).ok()?;
    let v: serde_json::Value = serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()?;
    serde_json::from_value(v["out"].clone()).ok()
}

fn order_cache_key(src: &std::path::Path, full: &str, flags: &str, build: &str, func: &str, inc: &[String], depth: i64, top: i64) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in [Some(src.to_path_buf()), Some(full.into()), std::env::current_exe().ok()].into_iter().flatten() {
        std::fs::read(&p).unwrap_or_default().hash(&mut h);
    }
    let hdr = crate::conv::trace_cache_key(src, inc, &[]);
    format!("v2|{}|{}|{}|{}|{}|{}|{:016x}|{}", build, flags, func, inc.join(";"), depth, top, h.finish(), hdr)
}

/// `f4pred order SRC --func F --full DIFF.full|ORIG.s`: the game's instruction order per scheduling region and the
/// source moves that give it (see `run_order`).
pub fn run_order_cmd(args: &[String]) -> i32 {
    let (mut src, mut func, mut full) = (None, None, None);
    let (mut flags, mut c2_build) = (None, "17.00".to_string());
    let (mut depth, mut top) = (2i64, 12i64);
    let mut inc: Vec<String> = Vec::new();
    let mut use_cache = true;
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--no-cache" => {
                use_cache = false;
                i += 1;
                continue;
            }
            "--func" => func = v,
            "--full" | "--orig" => full = v,
            "--flags" => flags = v.or(flags),
            "--c2" => c2_build = v.unwrap_or(c2_build),
            "--include" | "-I" => inc.extend(v.map(|d| format!("/I{}", d))),
            "--depth" => depth = v.and_then(|x| x.parse().ok()).unwrap_or(depth),
            "--top" => top = v.and_then(|x| x.parse().ok()).unwrap_or(top),
            s if !s.starts_with('-') && src.is_none() => {
                src = Some(s.to_string());
                i += 1;
                continue;
            }
            other => {
                eprintln!("f4pred order: unknown option {}", other);
                return 2;
            }
        }
        i += 2;
    }
    let (Some(src), Some(func), Some(full)) = (src, func, full) else {
        eprintln!("usage: f4pred order SRC.cpp --func F --full DIFF.full|ORIG.s [--flags ...] [--include DIR] [--no-cache]");
        return 2;
    };
    let flags = flags.unwrap_or_else(|| {
        let (f, note) = crate::doctor::default_flags_and_note(Some(&full), None);
        note.iter().for_each(|n| eprintln!("warning: {}", n));
        f
    });
    match run_order(&src, &func, &full, &flags, &c2_build, inc, depth, top, use_cache, &|m| eprintln!("{}", m), &|| ()) {
        Ok((rep, srcl_off)) => {
            // each statement move inside an inlined helper gets the doctor's note (call line, helper lines, copies)
            let inl = crate::doctor::InlineCtx::new(&src, &srcl_off);
            let line_at: HashMap<u32, &str> = srcl_off.iter().filter_map(|(o, l, _)| o.map(|o| (o, l.as_str()))).collect();
            let (mut node_line, mut node_syms) = (HashMap::new(), HashMap::new());
            for seg in rep.split_inclusive('\n') {
                let l = seg.trim_end_matches(['\r', '\n']);
                let t = l.trim_start();
                // the model's other levers (extra uses `ns:`, `unalias:`, `cut:`) are not edits to write: mark them
                match t.strip_prefix("WANTED ").map(str::trim) {
                    Some(w) if !(w.starts_with("move:") && !w.contains(" + ")) => {
                        print!("{}WANTED {}{}{}", &l[..l.len() - t.len()], MODEL_TERM, w, &seg[l.len()..])
                    }
                    _ => print!("{}", seg), // the report as it was written, line ends included
                }
                if t.starts_with("-- region") {
                    node_line.clear();
                    node_syms.clear();
                } else if !crate::doctor::read_node_row(t, &line_at, &mut node_line, &mut node_syms) {
                    if let Some(w) = t.strip_prefix("WANTED ").map(str::trim).filter(|w| w.starts_with("move:") && !w.contains(" + ")) {
                        for note in inl.move_notes(w, &node_line, &node_syms) {
                            print!("     {}{}", note, &seg[l.len()..]);
                        }
                    }
                }
            }
            0
        }
        Err(e) => {
            eprintln!("f4pred order: {}", e);
            1
        }
    }
}

/// The NColor record of FUNC from a `c2ncol --export --il --steal` file: the model's inputs (ncolsim::data::load,
/// IL included, so the walk rules run as in `c2scope ncolsim why`) and, from the same JSON, each candidate's first
/// choice and final register and the callee-saved givebacks.
fn ncol_track_from_export(path: &str, func_pat: &str) -> Result<(NcolFnTrack, ncolsim::data::Rec), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
    let doc = trace::pyjson::parse(&text)?;
    let fns = doc.get("functions").map(|f| f.list().clone()).unwrap_or_default();
    let recs = ncolsim::data::load(&[path.to_string()]);
    let has_cands = |j: &trace::pyjson::J| j.get("cands").map(|c| c.truthy()).unwrap_or(false);
    let fname = |j: &trace::pyjson::J| j.get("func").map(|x| x.py_str()).unwrap_or_default();
    // the exact name first, then a match that is not an unwind funclet (`?dtor$11@?0??F..` holds F's name too)
    let funclet = |n: &str| ["?dtor$", "?catch$", "?fin$", "?filt$"].iter().any(|p| n.starts_with(p));
    let pick = |ok: &dyn Fn(&str) -> bool| (0..fns.len()).find(|&i| has_cands(&fns[i]) && ok(fname(&fns[i]).trim_matches('"')));
    // r11 item 6: a plain name, operator or template (`operator()` is `??R..`): its name token picks it
    let names: Vec<String> = fns.iter().filter(|f| has_cands(f)).map(|f| fname(f).trim_matches('"').to_string()).collect();
    let by_token = || {
        let all: Vec<&str> = names.iter().map(String::as_str).filter(|n| !funclet(n)).collect();
        crate::funcname::resolve(func_pat, &all, None).ok().map(str::to_string)
    };
    let i = pick(&|n| n == func_pat)
        .or_else(|| pick(&|n| (func_pat.is_empty() || c2core::func_match(func_pat, n)) && !funclet(n)))
        .or_else(|| pick(&|n| func_pat.is_empty() || c2core::func_match(func_pat, n)))
        .or_else(|| by_token().and_then(|t| pick(&|n| n == t)))
        // an export of one function (made with --func): that one; an export of the whole unit never guesses
        .or_else(|| if names.len() == 1 { (0..fns.len()).find(|&i| has_cands(&fns[i])) } else { None })
        .ok_or("target function not seen in NColor trace")?;
    let real = |s: &str| !s.is_empty() && s != "-" && s != "?" && s != "noreg";
    let strs = |j: Option<&trace::pyjson::J>| -> Vec<String> {
        match j {
            Some(trace::pyjson::J::List(l)) => l.iter().map(|x| x.py_str()).collect(),
            _ => Vec::new(),
        }
    };
    let jc = fns[i].get("cands").map(|c| c.list().clone()).unwrap_or_default();
    let rec = recs.into_iter().nth(i).ok_or("export: record count mismatch")?;
    let cands = rec.cands.clone().unwrap_or_default().into_iter().zip(jc.iter()).map(|(cand, j)| NcolCandTrack {
        first_choice: strs(j.get("choices")).pop().filter(|s| real(s)), // the last region's first choice, as before
        final_reg: strs(j.get("final")).into_iter().find(|s| real(s)),
        cand,
    });
    let mut givebacks: Vec<String> = Vec::new();
    for g in strs(fns[i].get("given")).into_iter().filter(|s| real(s)) {
        if !givebacks.contains(&g) {
            givebacks.push(g);
        }
    }
    let track = NcolFnTrack { cands: cands.collect(), state: rec.state.clone(), givebacks };
    Ok((track, rec))
}

/// Prefix for a model term line (`+app`, `ns+1`, `unalias`, ..): the model's own levers, not edits to write.
pub const MODEL_TERM: &str = "model term (NOT an edit to make, not natural C++; never add a dummy use or __restrict): ";

/// regwhy's explain / answer lines: model terms get MODEL_TERM (at most 2 kept), the gap note says no edit follows.
pub fn mark_model_terms(lines: Vec<String>) -> Vec<String> {
    const TERMS: [&str; 9] = ["+app", "-app", "ns+1", "ns:", "unalias", "cut:", "before:", "prio:", "lever:"];
    let mut n = 0;
    lines
        .into_iter()
        .filter_map(|l| {
            let l = if l.contains("a later register with a longer gap won") { format!("{} (no edit follows from this)", l) } else { l };
            if !TERMS.iter().any(|t| l.contains(t)) {
                return Some(l);
            }
            n += 1;
            (n <= 2).then(|| format!("{}{}", MODEL_TERM, cap_detail(&l)))
        })
        .collect()
}

/// The rank what-if's answer for X (ours) against Y (a holder of the game's register): BELOW / ABOVE = the register
/// the model gives X when it ranks just below / just above Y (alias-normalised), WANT = the game's register.
/// At most 3 names, then `+N more` (F7b printed 8 holders and cut the line).
fn cap3(names: &[String]) -> String {
    let mut s = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 3 {
        s.push_str(&format!(" +{} more", names.len() - 3));
    }
    s
}

/// A candidate's name as printed: ncolsim's short name, but a compiler-made `$S2$1` keeps `$S2` (ncolsim's is empty).
pub(crate) fn short_name(n: &str) -> &str {
    match n.strip_prefix('$') {
        Some(r) => &n[..1 + r.find('$').unwrap_or(r.len())],
        None => ncolsim::why::short(n),
    }
}

/// A source variable: not a compiler temp (`t306`, `s27`) and not a compiler-made `$S2` / `$X..` value.
pub(crate) fn named_value(n: &str) -> bool {
    ncolsim::why::named(n) && !n.starts_with('$')
}

/// Ours has X in a scratch register (rax rcx rdx r8-r11) where the game has a callee-saved one (F4a): in the game X
/// lives across a call there.
pub(crate) fn kept_across_call(x: &str, mine: &str, orig: &str) -> Option<String> {
    let scratch = crate::c2route::reg64(mine).map_or(false, |r| ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].contains(&r.as_str()));
    (scratch && crate::c2route::callee_saved(orig)).then(|| format!(
        "the game keeps {x} in a callee-saved register ({orig}) where ours uses a scratch one: either in the game {x} lives across a call here (ours does not, or re-reads {x} from memory after the call: look at the calls between {x}'s set and its last use), or the game's scratch registers are all taken at that point (a leaf function: then more values are live there in the game)"))
}

pub fn rank_verdict(x: &str, y: &str, below: Option<&str>, above: Option<&str>, want: &str) -> String {
    let side = if below == Some(want) {
        "below"
    } else if above == Some(want) {
        "above"
    } else {
        return format!("what-if: no rank change gives {} {}: stop register tries here; the cause is the shape, a callee body or a wall.", x, want);
    };
    let y_first = if named_value(y) { y.to_string() } else { format!("{} (a compiler value: read its source line)", y) };
    // a compiler value has no mention in the source to add or drop: its expression is what can change
    let how = if named_value(x) {
        format!("Natural ways to change how often {} is mentioned: use a value already computed from {} instead of reading {} again; test or read {} where the code really needs it (before the loop, not inside); move a statement that uses {} into or out of the loop. Never a use that does nothing.", x, x, x, if named_value(y) { y } else { x }, x)
    } else {
        format!("{} is a compiler value, not a variable: no mention of it can be added or dropped in the source; read the expression on its source line instead (how that line computes it sets its uses).", x)
    };
    let temp = if named_value(y) { String::new() } else {
        format!(" {} is a compiler temp: its rank follows the expression it holds; that expression's spelling (a helper the original has, the operand order) is the lever, never a dummy use.", y)
    };
    format!("what-if: {} gets {} if it ranks {} {}. {} Check with --vs.{}", x, want, side, y_first, how, temp)
}

/// What r11's block and bucket what-ifs need besides the export: the source text and the function's name token in it
/// (item 1), and the .full's register rotation, ours -> game (item 2).
#[derive(Default)]
pub struct HintExtra {
    pub src: Option<(String, String)>,
    pub rot: std::collections::BTreeMap<String, String>,
}

fn ncol_hint(target: &NcolFnTrack, full_rec: &ncolsim::data::Rec, reg_diff: Option<(&str, &str)>, share: Option<f64>, whatif_max: usize, extra: &HintExtra) -> AnalyzerHint {

    let cands_total = target.cands.len();
    let mut split_cands = Vec::new();
    let mut missed_first = Vec::new();
    for c in &target.cands {
        if c.cand.regions.len() > 1 {
            let regs: Vec<&str> = c.cand.regions.iter().map(|r| r.reg.as_str()).collect();
            split_cands.push(format!("split {}: [{}]", c.cand.name, regs.join(", ")));
        }
        if let Some(ref fc) = c.first_choice {
            let got = c
                .final_reg
                .as_deref()
                .or_else(|| c.cand.regions.first().map(|r| r.reg.as_str()));
            if let Some(g) = got {
                if g != fc && !g.starts_with("spill") {
                    missed_first.push(format!("{} wanted {} -> got {}", c.cand.name, fc, g));
                }
            } else if c.cand.regions.is_empty() {
                missed_first.push(format!("{} wanted {} -> spilled/none", c.cand.name, fc));
            }
        }
    }

    // the IL window near the diff: the row's share of the game function (listing order follows IL order closely, not
    // exactly), +-3% of the IL length
    let il_len = target.cands.iter().flat_map(|c| c.cand.regions.iter().map(|r| r.last)).max().unwrap_or(0);
    let near = share.filter(|_| il_len > 0).map(|f| {
        let (t, w) = (f * il_len as f64, (il_len as f64 * 0.03).max(20.0));
        ((t - w) as i64, (t + w) as i64)
    });
    // does C hold register R (alias-normalised) inside WIN (None: anywhere, final register included)?
    let holds = |c: &NcolCandTrack, r: &str, win: Option<(i64, i64)>| -> bool {
        c.cand.regions.iter()
            .filter(|x| win.map_or(true, |(a, b)| x.first <= b && x.last >= a))
            .map(|x| x.reg.as_str())
            .chain(c.final_reg.as_deref().filter(|_| win.is_none()))
            .any(|x| ncolsim::model::alias(x).unwrap_or(x) == r)
    };

    let mut why_details = Vec::new();
    let mut why_summary_tag = String::new();
    let mut chosen: Option<(usize, String)> = None; // the candidate the explain block ran for (X of the what-if)
    let mut sim: Option<ncolsim::data::Rec> = None;
    {
        if let (Some((mine_reg, orig_reg)), Some(ref st)) = (reg_diff, &target.state) {
            if st.avail.is_some() {
                let mut sim_cands: Vec<ncolsim::data::Cand> =
                    target.cands.iter().map(|c| c.cand.clone()).collect();
                ncolsim::model::uniq_names(&mut sim_cands);
                // the export's IL, regsets and state: the full walk (steal, folds, minreg ..), as `ncolsim why`
                let sim_rec = full_rec.clone_for_sim(Some(sim_cands.clone()), Some(st.clone()));

                let mut matched_indices: Vec<usize> = target
                    .cands
                    .iter()
                    .enumerate()
                    .filter(|(_, ct)| holds(ct, mine_reg, None))
                    .map(|(idx, _)| idx)
                    .collect();
                // who holds it in the IL window first (round 8: a variable from elsewhere was named for a temp's row)
                matched_indices.sort_by_key(|&idx| {
                    let c = &sim_cands[idx];
                    (!(near.is_some() && holds(&target.cands[idx], mine_reg, near)), !named_value(&c.name), c.regions.len() != 1, idx)
                });

                // the edit search (`answer:` lines) simulates the function once per edit: small / medium ones only
                let big = sim_cands.len() >= 200;
                for idx in matched_indices.into_iter().take(3) {
                    let cand_name = &sim_cands[idx].name;
                    if let Ok(rep) = ncolsim::why::why_and_need_inproc(
                        &sim_rec,
                        cand_name,
                        Some(orig_reg),
                        &[],
                        3,
                        true,
                        if big { 0 } else { 5 },
                    ) {
                        let rejected = rep
                            .explain_lines
                            .iter()
                            .any(|l| l.contains("not processed by the model"));
                        if rejected {
                            continue;
                        }
                        why_summary_tag = format!(
                            "; {} ({} -> want {})",
                            short_name(cand_name),
                            mine_reg,
                            orig_reg
                        );
                        // ncolsim prints a compiler-made `$S2$1` by its empty short name (head and lever lines): ours
                        let named_line = |l: &str| -> String {
                            let n = short_name(cand_name);
                            if !ncolsim::why::short(cand_name).is_empty() || n.is_empty() {
                                l.to_string()
                            } else if let Some(r) = l.trim_start().strip_prefix("(tuples") {
                                format!("{} (tuples{}", n, r)
                            } else {
                                l.replace("processed before  (", &format!("processed before {} (", n))
                            }
                        };
                        if let Some(head) = rep.explain_lines.first() {
                            why_details.push(named_line(head));
                        }
                        for l in rep.explain_lines.iter().skip(1) {
                            let l = named_line(l);
                            let t = l.trim();
                            // one lever line per holder (explain repeats it per held region)
                            if (t.starts_with(orig_reg) || t.starts_with("lever:")) && !why_details.iter().any(|d| d == t) {
                                why_details.push(t.to_string());
                            }
                        }
                        for ans in rep.answers.into_iter().take(3) {
                            why_details.push(ans);
                        }
                        if big {
                            why_summary_tag += &format!("; edit search skipped ({} candidates): `c2scope ncolsim why {}.ncol.json --func F {} {}`",
                                sim_cands.len(), "<src>", short_name(cand_name), orig_reg);
                        }
                        chosen = Some((idx, cand_name.clone()));
                        break;
                    }
                }
                sim = Some(sim_rec);
            }
        }
    }

    // who sits in the two registers of the first register diff (works without the deep export): `escaped` is in
    // rdi here where the game uses rbx
    let mut who = Vec::new();
    let mut whatif = Vec::new();
    if let Some((mine_reg, orig_reg)) = reg_diff {
        let holders_in = |r: &str, win: Option<(i64, i64)>| -> (Vec<String>, Vec<String>) {
            let (mut names, mut temps): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
            for c in target.cands.iter().filter(|c| holds(c, r, win)) {
                let n = short_name(&c.cand.name).to_string();
                let v = if named_value(&c.cand.name) { &mut names } else { &mut temps };
                if !v.contains(&n) {
                    v.push(n);
                }
            }
            (names, temps)
        };
        let in_win = near.map(|w| holders_in(mine_reg, Some(w)));
        let at_diff = in_win.as_ref().map_or(false, |(n, t)| !n.is_empty() || !t.is_empty());
        let win = if at_diff { near } else { None };
        let holders = |r: &str| holders_in(r, win);
        let scope = if at_diff { " near the diff (IL position estimated)" } else { " (anywhere in the function)" };
        let say = |(names, temps): (Vec<String>, Vec<String>)| -> String {
            let mut parts = vec![cap3(&names)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>();
            if !temps.is_empty() {
                parts.push(format!("{} temp(s)", temps.len()));
            }
            if parts.is_empty() { "nothing".to_string() } else { parts.join(", ") }
        };
        let (mine_names, mine_t) = holders(mine_reg);
        // nothing holds the game's register near the diff (a free register, F1c / F1d): its holders anywhere
        let orig_near = holders(orig_reg);
        let far = at_diff && orig_near.0.is_empty() && orig_near.1.is_empty();
        let orig_h = if far { holders_in(orig_reg, None) } else { orig_near };
        let far = far && !(orig_h.0.is_empty() && orig_h.1.is_empty());
        // the explain block ran for a candidate from elsewhere in the function: not this row's value
        if at_diff && chosen.as_ref().map_or(false, |(i, _)| !holds(&target.cands[*i], mine_reg, near)) {
            chosen = None;
            why_details.clear();
            why_summary_tag.clear();
        }
        if at_diff && mine_names.is_empty() {
            // only temps hold it at this row: no variable name from elsewhere in the function
            // round 2 E1: say a far holder here too, as the named branch does (doctor reads "not near the diff")
            let far_note = if far { format!("; the game's {} is held by {} only elsewhere in the function, not near the diff", orig_reg, say(orig_h.clone())) } else { String::new() };
            who.push(format!("the value at this row is a compiler temp ({}), not a variable: read the expression on the hot-spot source line{}", mine_t[0], far_note));
            why_summary_tag = format!("; {} ({} -> want {})", mine_t[0], mine_reg, orig_reg);
        } else if !mine_names.is_empty() {
            who.push(format!(
                "first register diff: ours puts {} in {} where the game uses {} ({}){}",
                cap3(&mine_names),
                mine_reg,
                orig_reg,
                if far { format!("{}: holds it elsewhere in the function, not near the diff", say(orig_h.clone())) }
                else { format!("ours keeps {} in {}", say(orig_h.clone()), orig_reg) },
                if far { "" } else { scope }
            ));
            if why_summary_tag.is_empty() && at_diff {
                why_summary_tag = format!("; {} ({} -> want {})", mine_names[0], mine_reg, orig_reg);
            }
        } else if !mine_t.is_empty() {
            who.push(format!("first register diff: ours has only temps in {} where the game uses {}", mine_reg, orig_reg));
        }
        if let Some(x) = mine_names.first().or(mine_t.first()).filter(|_| at_diff) {
            who.extend(kept_across_call(x, mine_reg, orig_reg));
        }

        // the rank what-if: X just below / just above each holder Y of the game's register (named ones first, temps
        // after: at most 3)
        if let (Some((_, x)), Some(rec)) = (chosen.as_ref(), sim.as_ref()) {
            let cands = rec.cands.as_deref().unwrap_or(&[]);
            let xs = short_name(x);
            let (yn, yt) = orig_h.clone();
            let ys: Vec<String> = yn.into_iter().chain(yt).filter(|y| y != xs).take(3).collect();
            if cands.len() >= whatif_max {
                whatif.push(format!("what-if skipped: {} candidates (over --whatif-max {})", cands.len(), whatif_max));
            } else if ys.is_empty() {
                whatif.push(format!("what-if not run (nothing holds {} anywhere in the function)", orig_reg));
            } else {
                let rank = |n: &str| cands.iter().find(|c| short_name(&c.name) == n).and_then(|c| ncolsim::model::prio(c, rec.state.as_ref()));
                let got = |p: i64| -> Option<String> {
                    let ps = ncolsim::why::predict(rec, &[format!("prio:{}={}", x, p)], None).ok()?;
                    // ncolsim's own key (`$S2$1` -> ``)
                    let r = (*ps.got.get(ncolsim::why::short(x))?)?;
                    Some(ncolsim::model::alias(r).unwrap_or(r).to_string())
                };
                let mut verdict: Option<String> = None;
                let mut no_rank = Vec::new();
                for y in &ys {
                    let Some(py) = rank(y).filter(|_| cands.iter().find(|c| &c.name == x).and_then(|c| ncolsim::model::prio(c, rec.state.as_ref())).is_some()) else {
                        no_rank.push(y.clone());
                        continue;
                    };
                    let (below, above) = (got(py - 1), got(py + 1));
                    let v = rank_verdict(xs, y, below.as_deref(), above.as_deref(), orig_reg);
                    if !v.starts_with("what-if: no rank change") {
                        verdict = Some(v);
                        break;
                    }
                }
                let tried = ys.len() - no_rank.len();
                if let Some(v) = verdict {
                    whatif.push(v);
                } else if tried > 0 {
                    whatif.push(rank_verdict(xs, "", None, None, orig_reg));
                }
                if !no_rank.is_empty() {
                    whatif.push(format!("what-if not run (no rank for {})", no_rank.join(", ")));
                }
                if cands.len() >= 200 && tried > 0 {
                    if let Some(l) = whatif.first_mut() {
                        l.push_str(" (big function: confirm with one real compile, the model was wrong on an 18.7 KB function)");
                    }
                }
            }
        }
    }
    // r11 item 1: the pair's priority summed per block, and the block edits from the source that flip it
    let mut block_lines: Vec<String> = Vec::new();
    let mut rewrites: Vec<(String, Vec<crate::blockprio::Rewrite>)> = Vec::new();
    if let (Some((mine_reg, orig_reg)), Some((_, x)), Some(rec), Some((src, tok))) = (reg_diff, chosen.as_ref(), sim.as_ref(), extra.src.as_ref()) {
        let cands = rec.cands.as_deref().unwrap_or(&[]);
        if cands.len() < whatif_max && rec.state.is_some() {
            // the holders of the game's register, named ones first: the first with a multi-block priority
            let mut ys: Vec<&ncolsim::data::Cand> = target.cands.iter().enumerate().filter(|(_, c)| holds(c, orig_reg, None)).map(|(i, _)| &cands[i]).filter(|c| &c.name != x).collect();
            ys.sort_by_key(|c| !named_value(&c.name));
            if let Some(y) = ys.iter().find(|y| crate::blockprio::terms(y, rec.st()).is_some()) {
                block_lines = crate::blockprio::report(rec, x, &y.name, orig_reg, src, tok);
                if block_lines.iter().any(|l| l.starts_with("block edit (model flips") || l.starts_with("block edit pair")) {
                    rewrites = crate::blockprio::flipping_rewrites(rec, x, &y.name, orig_reg, src, tok);
                }
            }
            let _ = mine_reg;
        }
    }
    // r11 item 2: the bucket (list) what-if on the values of the rotated registers
    if !extra.rot.is_empty() {
        if let (Some(rec), true) = (sim.as_ref().or(Some(full_rec)), target.cands.len() < whatif_max) {
            if rec.state.is_some() {
                let mut sim_cands: Vec<ncolsim::data::Cand> = target.cands.iter().map(|c| c.cand.clone()).collect();
                ncolsim::model::uniq_names(&mut sim_cands);
                let r = if sim.is_some() { rec.clone_for_sim(None, None) } else { rec.clone_for_sim(Some(sim_cands), None) };
                block_lines.extend(crate::bucket::report(&r, &extra.rot, 10));
            }
        }
    }
    let mut details = who;
    details.extend(whatif);
    details.extend(mark_model_terms(why_details));
    if details.len() < 6 {
        details.extend(split_cands.into_iter().take(2));
    }
    if details.len() < 6 {
        details.extend(missed_first.into_iter().take(3));
    }
    if details.len() < 6 && !target.givebacks.is_empty() {
        details.push(format!("callee-saved givebacks: {}", target.givebacks.join(", ")));
    }
    AnalyzerHint {
        tool: "ncolsim".to_string(),
        status: "ok".to_string(),
        summary: format!(
            "{} candidates allocated; {} notes (givebacks={}){}",
            cands_total,
            details.len(),
            target.givebacks.len(),
            why_summary_tag
        ),
        details: { let mut d = cap_details(details); d.extend(block_lines); d },
        suggested_lines: Vec::new(),
        rewrites,
    }
}

fn reg_swap_from_full_lines(lines: &[String], offset: Option<&str>) -> Option<(String, String)> {
    reg_swap_row(lines, offset, false).map(|x| x.0)
}

/// Where the first register diff sits, as a 0..1 share of the game function (row offset / last offset).
fn reg_swap_share(lines: &[String], offset: Option<&str>, auto: bool) -> Option<f64> {
    let last = lines.iter().rev().find_map(|l| {
        let t = l.get(2..)?.trim_start();
        u64::from_str_radix(t.strip_prefix("+0x")?.split_whitespace().next()?, 16).ok()
    })?;
    let (_, off) = reg_swap_row(lines, offset, auto)?;
    (last > 0).then(|| off as f64 / last as f64)
}

fn off_line_re() -> &'static Regex {
    static OFF_LINE_RE: OnceLock<Regex> = OnceLock::new();
    OFF_LINE_RE.get_or_init(|| Regex::new(r"^\s*[!+-]?\s*(\+0x[0-9a-fA-F]+)\s+(.*)$").unwrap())
}

/// At --offset, a row whose two sides are different instructions (F7b, 0x1419c9fa0 +0xd04: `imul rcx, r8 | mov rax,
/// r8`): no register pair to rank, the note regwhy prints instead.
fn other_instr_note(lines: &[String], offset: Option<&str>) -> Option<String> {
    let hex = |s: &str| {
        let low = s.trim().to_ascii_lowercase();
        u64::from_str_radix(low.strip_prefix("+0x").or_else(|| low.strip_prefix("0x")).unwrap_or(&low), 16).ok()
    };
    let want = hex(offset?)?;
    lines.iter().find_map(|ln| {
        let c = off_line_re().captures(ln)?;
        if hex(&c[1])? != want {
            return None;
        }
        let (l, r) = c[2].split_once('|').map(|(l, r)| (l.trim(), r.trim()))?;
        let mn = |s: &str| s.split_whitespace().next().unwrap_or("").to_string();
        if l.is_empty() || r.is_empty() || mn(l) == mn(r) {
            return None;
        }
        // the operand story holds only for a two-address op on one side against a copy into its destination on the
        // other (`imul rcx, r8` vs `mov rax, r8; imul rax, rcx`); `lea rcx, [r9 + 4]` vs `add rcx, r9` is a shape
        // difference (watcher B, round 2)
        let two_addr = |m: &str| ["add", "sub", "imul", "and", "or", "xor", "addss", "subss", "mulss", "addsd", "subsd", "mulsd"].contains(&m);
        let why = if (two_addr(mn(l).as_str()) && mn(r) == "mov") || (two_addr(mn(r).as_str()) && mn(l) == "mov") {
            "which operand a two-address op overwrites follows the source's operand order and which value is used after it, not a register rank"
        } else {
            "a shape difference at this row (another instruction or addressing form), not a register rank"
        };
        Some(format!("at {} the two sides are different instructions (game `{}`, ours `{}`): {}; no what-if.", &c[1], l, r, why))
    })
}

/// The hint with regwhy's note for a row of two different instructions first (its summary says so too).
fn with_note(mut h: AnalyzerHint, note: Option<String>) -> AnalyzerHint {
    if let Some(n) = note {
        h.summary.push_str("; the row at the offset is two different instructions (see below)");
        h.details.insert(0, n);
    }
    h
}

/// The first register swap at OFFSET (or a later `!` row), else the first `!` row with one. AUTO: the offset is
/// doctor's own first difference, not one the user named: a row of two different instructions there is noted and the
/// search goes on to later rows; a user's --offset on such a row stops it (no later row stands in for it).
fn reg_swap_row(lines: &[String], offset: Option<&str>, auto: bool) -> Option<((String, String), u64)> {
    let off_re = off_line_re();
    if !auto && other_instr_note(lines, offset).is_some() {
        return None;
    }
    // prologue saves and exit restores name the body's registers, not the variable that moved (F7a); the same spelling
    // in the body (a 5th argument store, a stack reload) is a real use and stays
    let cells: Vec<(String, String)> = lines.iter().filter_map(|ln| off_re.captures(ln))
        .filter_map(|c| c[2].split_once('|').map(|(l, r)| (l.trim().to_string(), r.trim().to_string()))).collect();
    let gl: Vec<&str> = cells.iter().map(|c| c.0.as_str()).collect();
    let ol: Vec<&str> = cells.iter().map(|c| c.1.as_str()).collect();
    let (ge, oe) = (crate::c2route::frame_edge_cells(&gl), crate::c2route::frame_edge_cells(&ol));
    let mut k = 0usize;
    let norm_off = offset.map(|s| {
        let low = s.trim().to_ascii_lowercase();
        let hex = low.strip_prefix("+0x").or_else(|| low.strip_prefix("0x")).unwrap_or(&low);
        format!("+0x{:04x}", u64::from_str_radix(hex, 16).unwrap_or(0))
    });
    for ln in lines {
        let Some(caps) = off_re.captures(ln) else { continue };
        let ci = if caps[2].contains('|') { k += 1; k - 1 } else { usize::MAX };
        let row_off = caps[1].to_ascii_lowercase();
        if let Some(ref want) = norm_off {
            // Compare numeric offset value so +0x2ff matches +0x02ff; a later `!` row too: the row at the offset can
            // hold one side only (`xor ebp, ebp |`), the swap is then on the next differing row (r11, 0x14290f2f0)
            let r_hex = row_off.strip_prefix("+0x").unwrap_or(&row_off);
            let w_hex = want.strip_prefix("+0x").unwrap_or(want);
            let (r, w) = (u64::from_str_radix(r_hex, 16).ok(), u64::from_str_radix(w_hex, 16).ok());
            if r != w && !(r > w && ln.trim_start().starts_with('!')) {
                continue;
            }
        } else if !ln.trim_start().starts_with('!') {
            continue;
        }
        let body = &caps[2];
        let Some((left, right)) = body.split_once('|') else { continue };
        let l = left.trim();
        let r = right.trim();
        // a prologue save / exit restore row names the registers the body uses, not the variable (F7a: +0x05 `rsi | rdi`)
        if l.is_empty() || r.is_empty() || (ge.get(ci) == Some(&true) && oe.get(ci) == Some(&true)) {
            continue;
        }
        if let Some(pair) = first_reg_diff(&[l.to_string()], &[r.to_string()]) {
            return Some((pair, u64::from_str_radix(row_off.trim_start_matches("+0x"), 16).unwrap_or(0)));
        }
    }
    None
}

/// `f4pred regwhy`: the hint, printed (text to stderr, beside doctor's report) or as JSON.
pub fn run_regwhy_cmd(args: &[String]) -> i32 {
    let json_out = args.iter().any(|a| a == "--json");
    match regwhy_hint(args, true) {
        Err((rc, msg)) => {
            eprintln!("{}", msg);
            rc
        }
        Ok(hint) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&hint).unwrap_or_default());
            } else {
                print_hint(&hint);
            }
            0
        }
    }
}

/// round 2 X20: the block-edit search (ncol_hint with a register diff, under --whatif-max) takes minutes on a big
/// function: say so first when there are 100+ candidates.
fn edit_search_note(reg_diff: bool, cands: usize, whatif_max: usize) -> Option<String> {
    let l = (reg_diff && cands >= 100 && cands < whatif_max)
        .then(|| format!("regwhy: edit search over {} candidates (minutes on big functions; --whatif-max {} skips it and the what-ifs)", cands, cands));
    l.iter().for_each(|l| eprintln!("{}", l));
    l
}

/// regwhy's text form (stderr, so it never interleaves out of order with the rest of doctor's report)
pub fn print_hint(hint: &AnalyzerHint) {
    eprintln!("regwhy [{}]: {}", hint.status, hint.summary);
    for d in &hint.details {
        eprintln!("  {}", d);
    }
}

/// The NColor hint at the first register difference (or --swap MINE:ORIG). Err: (exit code, message). LOUD (the
/// regwhy command, not doctor): a line before each slow step (round 2 X20).
pub fn regwhy_hint(args: &[String], loud: bool) -> Result<AnalyzerHint, (i32, String)> {
    let mut src: Option<String> = None;
    let mut func: Option<String> = None;
    let mut full_path: Option<String> = None;
    let mut offset: Option<String> = None;
    let mut swap: Option<String> = None;
    let mut flags: Option<String> = None;
    let mut pack: Option<String> = None;
    let mut c2_build = "17.00".to_string();
    let mut trim = false;
    let mut no_cache = false;
    let mut extra_inc: Vec<String> = Vec::new();
    let mut whatif_max = 2000usize;
    let mut export: Option<String> = None; // r11: an existing ncol export (doctor's tN.ncol.json): no trace, no compiler
    let mut auto_off = false; // doctor's own first difference (`--auto-offset`), not an offset the user named

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--auto-offset" => {
                auto_off = true;
                i += 1;
                if i < args.len() {
                    offset = Some(args[i].clone());
                }
            }
            "--func" => {
                i += 1;
                if i < args.len() {
                    func = Some(args[i].clone());
                }
            }
            "--full" => {
                i += 1;
                if i < args.len() {
                    full_path = Some(args[i].clone());
                }
            }
            "--offset" => {
                i += 1;
                if i < args.len() {
                    offset = Some(args[i].clone());
                }
            }
            "--swap" => {
                i += 1;
                if i < args.len() {
                    swap = Some(args[i].clone());
                }
            }
            "--flags" => {
                i += 1;
                if i < args.len() {
                    flags = Some(args[i].clone());
                }
            }
            "--pack" => {
                i += 1;
                pack = args.get(i).cloned();
            }
            "--c2" => {
                i += 1;
                if i < args.len() {
                    c2_build = args[i].clone();
                }
            }
            "--include" | "-I" => {
                i += 1;
                if i < args.len() {
                    extra_inc.push(format!("/I{}", args[i]));
                }
            }
            "--whatif-max" => {
                i += 1;
                whatif_max = args.get(i).and_then(|v| v.parse().ok()).ok_or((2, "f4pred regwhy: --whatif-max expects a number".to_string()))?;
            }
            "--export" => {
                i += 1;
                export = args.get(i).cloned();
            }
            "--trim" => trim = true,
            "--json" => {}
            "--light" | "--deep" => {} // kept for old command lines: the IL export is always the full model
            "--no-cache" => no_cache = true,
            s if !s.starts_with('-') && src.is_none() => src = Some(s.to_string()),
            other => return Err((2, format!("f4pred regwhy: unknown option {}", other))),
        }
        i += 1;
    }

    let Some(src_path) = src else {
        return Err((2, "usage: f4pred regwhy SRC.cpp --func F (--full DIFF.full [--offset +0x02ff] | --swap MINE:ORIG) [--export SRC.ncol.json] [--flags /O2,/GS-] [--pack DIR] [--c2 17.00] [--include DIR] [--trim] [--whatif-max N] [--json]".to_string()));
    };
    let func_name = func.unwrap_or_default();
    let flags = flags.unwrap_or_else(|| {
        let (f, note) = crate::doctor::default_flags_and_note(full_path.as_deref(), pack.as_deref());
        note.iter().for_each(|n| eprintln!("warning: {}", n));
        f
    });
    let mut reg_pair: Option<(String, String)> = if let Some(ref sw) = swap {
        let Some((m, o)) = sw.split_once(':') else {
            return Err((2, "f4pred regwhy: --swap expects MINE:ORIG".to_string()));
        };
        Some((m.trim().to_string(), o.trim().to_string()))
    } else {
        None
    };
    let mut diff_share: Option<f64> = None;
    let mut other_note: Option<String> = None;
    let mut extra = HintExtra::default();
    if let Some(ref fp) = full_path {
        let Ok(txt) = std::fs::read_to_string(fp) else {
            return Err((2, format!("f4pred regwhy: failed to read {}", fp)));
        };
        let lines: Vec<String> = txt.lines().map(|s| s.to_string()).collect();
        extra.rot = crate::bucket::rotation(&lines);
        if reg_pair.is_none() {
            reg_pair = reg_swap_row(&lines, offset.as_deref(), auto_off).map(|x| x.0);
            diff_share = reg_swap_share(&lines, offset.as_deref(), auto_off);
            other_note = other_instr_note(&lines, offset.as_deref());
            if reg_pair.is_none() && other_note.is_none() {
                eprintln!("f4pred regwhy: no register swap found in {} (offset {:?})", fp, offset);
            }
        }
    }
    extra.src = std::fs::read_to_string(&src_path).ok().map(|t| (t.trim_start_matches('\u{feff}').to_string(), crate::funcname::src_token(&func_name)));
    if let Some(ref ex) = export {
        return match ncol_track_from_export(ex, &func_name) {
            Err(e) => Err((1, format!("f4pred regwhy: --export {}: {}", ex, e))),
            Ok((target, full_rec)) => {
                let rp = reg_pair.as_ref().map(|(m, o)| (m.as_str(), o.as_str()));
                edit_search_note(loud && rp.is_some(), target.cands.len(), whatif_max);
                Ok(with_note(ncol_hint(&target, &full_rec, rp, diff_share, whatif_max, &extra), other_note))
            }
        };
    }

    let src_abs = std::path::PathBuf::from(&src_path);
    let src_abs = std::fs::canonicalize(&src_abs).unwrap_or(src_abs);
    let cl_args = cl_args_for(&src_abs, &flags, extra_inc);

    // the c2ncol IL export (`c2ncol --export --il --steal`), cached next to SRC by mtime and key; the key is the
    // export's first member, so the file stays an export any ncolsim command reads
    let func_filter = func_name.chars().take(60).collect::<String>();
    let ncol_cache_path = format!("{}.ncol.json", src_abs.with_extension("").display());
    // the source text and the headers under every --include dir are in the key (conv's trace_cache_key)
    let src_key = crate::conv::trace_cache_key(&src_abs, &cl_args, &[]);
    let cache_key = format!("v3 il steal|build={}|flags={}|func={}|trim={}|{}", c2_build, flags, func_filter, trim, src_key);
    let key_head = format!("{{\"key\": {}, ", serde_json::to_string(&cache_key).unwrap_or_default());
    let src_mtime = std::fs::metadata(&src_abs).and_then(|m| m.modified()).ok();
    let fresh = !no_cache
        && std::fs::metadata(&ncol_cache_path).ok().map_or(false, |meta| match (meta.modified().ok(), src_mtime) {
            (Some(pm), Some(sm)) => pm >= sm,
            _ => false,
        })
        && std::fs::File::open(&ncol_cache_path).ok().map_or(false, |f| {
            use std::io::Read;
            let mut head = vec![0u8; key_head.len()];
            f.take(key_head.len() as u64).read_exact(&mut head).is_ok() && head == key_head.as_bytes()
        });

    // FILT: c2ncol's --func text filter; None exports every function of the unit (the name-token retry below)
    let trace = |to_temp: bool, filt: Option<&str>| -> Result<String, String> {
        let mut trace_src_path = src_abs.clone();
        let nc_dir = std::env::temp_dir().join(format!("f4pred_regwhy_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&nc_dir);
        if trim && !func_name.is_empty() {
            if let Ok(raw) = std::fs::read_to_string(&src_abs) {
                if let Some((lo, hi)) = crate::trim::find_func_span(&raw, &func_name) {
                    if let Some((plan, _, _)) = crate::trim::build_trim_plan(&raw, lo, hi, Some(&src_abs)) {
                        let trimmed = plan.make(&raw);
                        let tpath = nc_dir.join("trimmed.cpp");
                        if std::fs::write(&tpath, trimmed.as_bytes()).is_ok() {
                            trace_src_path = tpath;
                        }
                    }
                }
            }
        }
        let tmp = nc_dir.join("ncol.json");
        if loud {
            eprintln!("regwhy: tracing the NColor export{} (one compile)", if filt.is_none() { " of the whole unit" } else { "" });
        }
        let mut argv = vec![trace_src_path.display().to_string()];
        if let Some(f) = filt {
            argv.extend(["--func".to_string(), f.to_string()]);
        }
        argv.extend(["--export".to_string(), tmp.display().to_string(), "--il".into(), "--steal".into(), "--c2".into(), c2_build.clone(), "--".into()]);
        argv.extend(cl_args.iter().cloned());
        let res = match ncolsim::c2ncol::run_quiet(argv) {
            Ok(0) => std::fs::read_to_string(&tmp).map_err(|e| format!("{}: {}", tmp.display(), e)),
            Ok(rc) => Err(format!("c2ncol export failed (rc {})", rc)),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&nc_dir);
        res.and_then(|body| {
            let rest = body.trim_start().strip_prefix('{').ok_or("c2ncol export: not a JSON object")?;
            let path = if to_temp { nc_dir.with_extension("json").display().to_string() } else { ncol_cache_path.clone() };
            std::fs::write(&path, format!("{}{}", key_head, rest.trim_start())).map_err(|e| format!("{}: {}", path, e))?;
            Ok(path)
        })
    };
    let read = |p: String, temp: bool| {
        let r = ncol_track_from_export(&p, &func_name);
        if temp {
            let _ = std::fs::remove_file(&p);
        }
        r
    };
    let filt = Some(func_filter.as_str());
    let res = if fresh { read(ncol_cache_path.clone(), false) } else { trace(no_cache, filt).and_then(|p| read(p, no_cache)) };
    let res = match res {
        Err(_) if fresh => trace(true, filt).and_then(|p| read(p, true)),
        r => r,
    };
    // the text filter saw nothing (`operator()`, a template's plain name): export the whole unit once and pick the
    // function by its name token (pc check #6, W264 t2.cpp)
    let res = match res {
        Err(e) if e.contains("not seen") && !func_name.is_empty() => {
            trace(true, None).and_then(|p| read(p, true)).map_err(|e2| format!("{} (and by name token over the whole unit: {})", e, e2))
        }
        r => r,
    };
    match res {
        Err(e) => Err((1, format!("f4pred regwhy: trace failed: {}", e))),
        Ok((target, full_rec)) => {
            let rp = reg_pair.as_ref().map(|(m, o)| (m.as_str(), o.as_str()));
            edit_search_note(loud && rp.is_some(), target.cands.len(), whatif_max);
            Ok(with_note(ncol_hint(&target, &full_rec, rp, diff_share, whatif_max, &extra), other_note))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn regwhy_takes_pack_and_says_the_slow_step() {
        // round 2 X20 (F7b): `regwhy --pack DIR` was "unknown option --pack" (exit 2); the edit search ran minutes silent
        let a: Vec<String> = ["nofile.cpp", "--func", "f", "--pack", "nodir", "--flags", "/O2", "--export", "no.ncol.json"].iter().map(|s| s.to_string()).collect();
        let e = super::regwhy_hint(&a, false).err().unwrap();
        assert_eq!(e.0, 1, "{}", e.1);
        assert!(super::edit_search_note(true, 150, 2000).unwrap().contains("edit search over 150 candidates"));
        assert_eq!((super::edit_search_note(true, 99, 2000), super::edit_search_note(false, 150, 2000), super::edit_search_note(true, 2000, 2000)), (None, None, None));
    }

    #[test]
    fn asm_rows_finds_a_decorated_name_part() {
        // round 1 W202: `--func ?$ForEach@V..` (the decorated name without its first `?`) read 0 instructions
        let d = std::env::temp_dir().join(format!("f4pred_asmrows_{}.asm", std::process::id()));
        std::fs::write(&d, "??$Other@VX@@QEAAXXZ PROC\n  00000\t33 c0\t\t xor\t eax, eax\n??$Other@VX@@QEAAXXZ ENDP\n??$ForEach@VX@@QEAAXXZ PROC\n; 12   : {\n  00000\t48 8b c1\t mov\t rax, rcx\n  00003\tc3\t\t ret\t 0\n??$ForEach@VX@@QEAAXXZ ENDP\n").unwrap();
        let rows = super::asm_rows(&d, "?$ForEach@VX");
        let _ = std::fs::remove_file(&d);
        assert_eq!(rows.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(), ["mov rax, rcx", "ret 0"]);
        // round 2 L2: a local helper whose name holds the decorated --func comes first; the PROC that starts with it wins
        let d = std::env::temp_dir().join(format!("f4pred_asmrows2_{}.asm", std::process::id()));
        std::fs::write(&d, "?dtor$0@?0??Foo@@YAXXZ@4HA PROC
  00000	33 c0		 xor	 eax, eax
?dtor$0@?0??Foo@@YAXXZ@4HA ENDP
?Foo@@YAXXZ PROC
  00000	c3		 ret	 0
?Foo@@YAXXZ ENDP
").unwrap();
        let rows = super::asm_rows(&d, "?Foo@@YAXXZ");
        let _ = std::fs::remove_file(&d);
        assert_eq!(rows.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(), ["ret 0"]);
    }

    #[test]
    fn pack_include_goes_first() {
        let d = std::env::temp_dir().join(format!("f4pred_packinc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("w1").join("include")).unwrap();
        std::fs::write(d.join("w1").join("pack.json"), "{}").unwrap();
        let src = d.join("w1").join("t1.cpp");
        let a = super::cl_args_for(&src, "/O2,C:/Program Files/Git/GS-", vec![format!("/I{}", d.join("w1").display())]);
        let inc = format!("/I{}", d.join("w1").join("include").display());
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(&a[..3], ["/TP", "/O2", "/GS-"]);
        // the same rule for every argument (the c2scope subcommands): a Git Bash flag back, other text as is
        assert_eq!(super::undo_git_bash_path("C:/Program Files/Git/GF"), "/GF");
        assert_eq!(super::undo_git_bash_path("/IE:/x/include"), "/IE:/x/include");
        let pos = |x: &str| a.iter().position(|y| y == x);
        // the shared f4check include is only there on a PC with the kit above the repo: compare when it is
        if let Some(f4) = a.iter().position(|y| y.contains("f4check")) {
            assert!(pos(&inc).unwrap() < f4, "{:?}", a);
        }
        assert!(pos(&inc).is_some(), "{:?}", a);
        assert_eq!(a.iter().filter(|y| y.ends_with("w1")).count(), 1, "no repeated dir: {:?}", a);
    }

    #[test]
    fn operand_order_is_not_a_register_diff() {
        let row = |a: &str, b: &str| super::first_reg_diff(&[a.to_string()], &[b.to_string()]);
        assert_eq!(row("mov byte ptr [rdi + rax], sil", "mov byte ptr [rax + rdi], sil"), None);
        assert_eq!(row("mov byte ptr [rdi + rax + 8], sil", "mov byte ptr [rax + rdi + 8], dl"), Some(("rdx".into(), "rsi".into())));
        assert_eq!(row("mov eax, ecx", "mov ecx, eax"), Some(("rcx".into(), "rax".into())));
    }

    #[test]
    fn rank_verdict_and_model_terms() {
        let v = super::rank_verdict("count", "self", Some("rbx"), Some("rdi"), "rbx");
        assert!(v.starts_with("what-if: count gets rbx if it ranks below self. Natural ways") && v.ends_with("Check with --vs."), "{}", v);
        let v = super::rank_verdict("count", "self", Some("rdi"), Some("rbx"), "rbx");
        assert!(v.contains("if it ranks above self"), "{}", v);
        let v = super::rank_verdict("count", "self", None, Some("rsi"), "rbx");
        assert_eq!(v, "what-if: no rank change gives count rbx: stop register tries here; the cause is the shape, a callee body or a wall.");
        let l = super::mark_model_terms(vec!["answer: +app:x@0x40 gives rbx".into(), "rbp  free, but only 6 tuples before the range (a later register with a longer gap won)".into(),
            "ns+1 x".into(), "unalias y".into(), "typeReg (tuples 0x6..0x10): the model gives rdi".into()]);
        assert!(l[0].starts_with(super::MODEL_TERM) && l[0].ends_with("+app:x@0x40 gives rbx"), "{:?}", l);
        assert!(l[1].ends_with("(no edit follows from this)"), "{:?}", l);
        assert!(l[2].starts_with(super::MODEL_TERM));
        assert_eq!(l.len(), 4, "only 2 model-term lines are kept: {:?}", l);
        assert!(super::cap_details(vec![v.clone()])[0] == v, "the what-if line is never cut");
    }

    use super::*;

    #[test]
    fn order_cache_key_follows_contents_not_mtime() {
        let d = std::env::temp_dir().join(format!("f4pred_ordkey_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (src, full) = (d.join("a.cpp"), d.join("a.cpp.full"));
        std::fs::write(&full, "  +0x0000  ret | ret\n").unwrap();
        let key = |body: &str| {
            std::fs::write(&src, body).unwrap();
            order_cache_key(&src, full.to_str().unwrap(), "/O2", "17.00", "f", &[], 2, 12)
        };
        let (k1, k2, k3) = (key("int f(){return 1;}"), key("int f(){return 2;}"), key("int f(){return 1;}"));
        let k4 = order_cache_key(&src, full.to_str().unwrap(), "/O1", "17.00", "f", &[], 2, 12);
        let _ = std::fs::remove_dir_all(&d);
        assert_ne!(k1, k2, "an edit to the source must miss the cache");
        assert_eq!(k1, k3, "the same source text (a newer mtime) must hit it");
        assert_ne!(k1, k4, "flags are in the key");
    }

    #[test]
    fn reg_swap_from_full_matches_offset_and_first_diff() {
        let lines = vec![
            "  +0x02f8  movaps xmmword ptr [rbp + 0x200], xmm0 | movaps xmmword ptr [rbp + 0x200], xmm0".to_string(),
            "! +0x02ff  movdqa xmm14, xmm12                    | movdqa xmm13, xmm12".to_string(),
        ];
        assert_eq!(
            reg_swap_from_full_lines(&lines, Some("+0x2ff")),
            Some(("xmm13".to_string(), "xmm14".to_string()))
        );
        assert_eq!(
            reg_swap_from_full_lines(&lines, None),
            Some(("xmm13".to_string(), "xmm14".to_string()))
        );
    }

    #[test]
    fn two_different_instructions_are_no_register_swap() {
        // round 1 F7b (0x1419c9fa0 t1, --offset +0x0d04): imul's operand choice was read as a rank (nelem rax -> rcx)
        assert_eq!(first_reg_diff(&["imul rcx, r8".to_string()], &["mov rax, r8".to_string()]), None);
        let lines: Vec<String> = [
            "  +0x0d00  mov r10, qword ptr [rbx + rax*2]         | mov r10, qword ptr [rbx + rax*2]",
            "! +0x0d04  imul rcx, r8                             | mov rax, r8",
            "! +0x0d08  mov r8, qword ptr [rcx + rbx]            | imul rax, rcx",
            "! +0x0d10  mov rdx, rcx                             | mov rdx, rax",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(reg_swap_from_full_lines(&lines, Some("+0x0d04")), None, "no later row stands in for the offset's");
        let n = other_instr_note(&lines, Some("+0xd04")).unwrap();
        assert!(n.starts_with("at +0x0d04 the two sides are different instructions (game `imul rcx, r8`, ours `mov rax, r8`)"), "{}", n);
        assert_eq!(other_instr_note(&lines, Some("+0xd10")), None);
        // doctor's own first difference: noted, and a later row's swap is still looked for
        let auto: Vec<String> = ["! +0x0010 lea rcx, [r9 + 4] | add rcx, r9", "! +0x0018 mov rsi, rax | mov rdi, rax"]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(reg_swap_row(&auto, Some("+0x10"), true).map(|x| x.0), Some(("rdi".to_string(), "rsi".to_string())));
        assert_eq!(reg_swap_row(&auto, Some("+0x10"), false), None);
        let n = other_instr_note(&auto, Some("+0x10")).unwrap();
        assert!(n.contains("a shape difference") && !n.contains("two-address"), "{}", n);
        let names: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|s| s.to_string()).collect();
        assert_eq!(cap3(&names), "a, b, c +2 more");
    }

    #[test]
    fn compiler_values_keep_a_name_and_are_not_variables() {
        // round 1 F1f (0x14013b870 t41): `$S2$1` was printed as "" and taken for a variable; s27 was bare
        assert_eq!(short_name("$S2$1"), "$S2");
        assert_eq!(short_name("count$1"), "count");
        assert!(!named_value("$S2$1") && !named_value("s27") && named_value("count$1"));
        let v = rank_verdict("$S2", "s27", None, Some("r9"), "r9");
        // round 2 L4: X a compiler value: no "how often $S2 is mentioned" advice (no source mention to change)
        assert!(v.contains("ranks above s27 (a compiler value: read its source line). $S2 is a compiler value, not a variable") && !v.contains("Natural ways"), "{}", v);
    }

    #[test]
    fn a_scratch_register_against_a_saved_one_is_a_call_crossing() {
        // round 1 F4a (0x140152600 t4): tempstr in rax where the game uses r14: no cause was named
        let v = kept_across_call("tempstr", "rax", "r14").unwrap();
        assert!(v.starts_with("the game keeps tempstr in a callee-saved register (r14) where ours uses a scratch one: either in the game tempstr lives across a call here"), "{}", v);
        // a leaf function has no call to look at (watcher B, round 2: F7a): the other cause is named too
        assert!(v.contains("or the game's scratch registers are all taken at that point (a leaf function"), "{}", v);
        assert!(kept_across_call("n", "r9d", "rbx").is_some());
        assert!(kept_across_call("n", "rbx", "rsi").is_none() && kept_across_call("n", "r9", "r11").is_none() && kept_across_call("n", "rsi", "rax").is_none());
    }

    #[test]
    fn a_temp_holder_names_its_expression_as_the_lever() {
        // round 1 F1c (0x141bb1e80 t30): Y = t378, a compiler temp: its expression, never a dummy use
        let v = rank_verdict("iQuantity", "t378", Some("r10"), None, "r10");
        assert!(v.starts_with("what-if: iQuantity gets r10 if it ranks below t378 (a compiler value: read its source line). Natural ways to change how often iQuantity is mentioned"), "{}", v);
        assert!(v.contains("test or read iQuantity where") && v.ends_with("Check with --vs. t378 is a compiler temp: its rank follows the expression it holds; that expression's spelling (a helper the original has, the operand order) is the lever, never a dummy use."), "{}", v);
        let v = rank_verdict("count", "self", Some("rbx"), None, "rbx");
        assert!(!v.contains("compiler temp") && v.ends_with("Check with --vs."), "{}", v);
    }

    #[test]
    fn reg_swap_skips_prologue_save_rows() {
        // round 1 F7a (0x14180fac0 t5): the +0x05 save row named rdi/rsi (the leaf); the first real swap is at +0x35
        let lines: Vec<String> = [
            "! +0x0005  mov qword ptr [rsp + 0x10], rsi          | mov qword ptr [rsp + 0x10], rdi",
            "! +0x002f  je +0x17e                                | je +0x172",
            "! +0x0035  mov rsi, qword ptr [rdi + 0x20]          | mov rdx, qword ptr [rdi + 0x20]",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let want = Some(("rdx".to_string(), "rsi".to_string()));
        assert_eq!(reg_swap_from_full_lines(&lines, None), want);
        assert_eq!(reg_swap_from_full_lines(&lines, Some("+0x5")), want);
    }
}
