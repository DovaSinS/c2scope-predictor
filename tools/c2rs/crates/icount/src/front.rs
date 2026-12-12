//! The compile front ends of tools/icount.py, tools/lift.py and tools/feshape.py on x64 (cl 17.00): the traced
//! compile (the same hooks the Python tools ask for), then this crate's report on the kept log. `c2scope icount SRC
//! --func F --asm-vs ORIG.s [-- cl]`, `c2scope lift SRC --func F [--asm-vs ORIG.s]`, `c2scope feshape SRC --func F`.
//! With `--log` the commands are the reports alone (run_log).
use sched::front::{hook_meta, split_cl, take_c2, trace_compile};

fn build() -> c2core::Build {
    c2core::Build::try_select(None).unwrap_or_else(|e| c2core::die(&e))
}

fn x64_only(b: &c2core::Build, tool: &str) {
    if b.get("arch").and_then(|v| v.as_str()) != Some("x64") {
        c2core::die(&format!("{}: the Rust compile front end is x64 only (build {}): use C2SCOPE_PY=1", tool, b.name));
    }
}

/// icount.resolve over PIPE (+ FINE with `fine`, + PIPE_X64): [(short, va)]
fn passes(b: &c2core::Build, fine: bool) -> Vec<(String, u64)> {
    let root = c2core::repo_root().unwrap_or_else(|| c2core::die("c2scope: cannot locate repo root"));
    let img = trace::runner::C2Image::load(&root, b).unwrap_or_else(|e| c2core::die(&e));
    img.resolve_icount_passes(b, fine).unwrap_or_else(|e| c2core::die(&e)).into_iter().map(|(n, va, _)| (n, va)).collect()
}

/// A tiny argparse: flags, options with a value, one positional. -> (values by option, flags set, positional)
struct Args { vals: Vec<(String, String)>, flags: Vec<String>, pos: Vec<String> }

fn parse(argv: &[String], with_val: &[&str], flags: &[&str], usage: &str) -> Args {
    let mut a = Args { vals: vec![], flags: vec![], pos: vec![] };
    let mut i = 0;
    while i < argv.len() {
        let s = &argv[i];
        if let Some((k, v)) = s.split_once('=').filter(|(k, _)| with_val.contains(k)) {
            a.vals.push((k.to_string(), v.to_string()));
        } else if with_val.contains(&s.as_str()) {
            let Some(v) = argv.get(i + 1) else { eprintln!("{}\nerror: argument {}: expected one argument", usage, s); std::process::exit(2) };
            a.vals.push((s.clone(), v.clone()));
            i += 1;
        } else if flags.contains(&s.as_str()) {
            a.flags.push(s.clone());
        } else if s == "-h" || s == "--help" {
            println!("{}", usage);
            std::process::exit(0);
        } else if s.starts_with('-') && s.len() > 1 {
            eprintln!("{}\nerror: unrecognized arguments: {}", usage, s);
            std::process::exit(2);
        } else {
            a.pos.push(s.clone());
        }
        i += 1;
    }
    if a.pos.len() != 1 {
        eprintln!("{}\nerror: the following arguments are required: src", usage);
        std::process::exit(2);
    }
    a
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.vals.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|x| x == k)
    }
}

fn need_func(a: &Args, usage: &str) -> String {
    a.get("--func").map(|s| s.to_string()).unwrap_or_else(|| {
        eprintln!("{}\nerror: the following arguments are required: --func", usage);
        std::process::exit(2)
    })
}

fn stem_asm(dir: &std::path::Path, src: &str) -> std::path::PathBuf {
    dir.join(format!("{}.asm", std::path::Path::new(src).file_stem().and_then(|s| s.to_str()).unwrap_or("src")))
}

const ICOUNT_USAGE: &str = "usage: icount.py SRC --func F (--asm-vs ORIG.s | --vs-func G) [--asm-func NAME] [--json OUT] [--keep DIR] [--show-il] [--show-passes] [--allow-local] [-- <cl args>]";

/// icount.main (the Rust engine's path): merges hooks + the pass snapshots, compile, `icount --log ...`.
pub fn icount(mut argv: Vec<String>) -> i32 {
    take_c2(&mut argv);
    let (argv, cl) = split_cl(argv);
    let a = parse(&argv, &["--func", "--asm-vs", "--vs-func", "--asm-func", "--json", "--keep"],
                  &["--fine", "--show-il", "--show-passes", "--allow-local"], ICOUNT_USAGE);
    let func = need_func(&a, ICOUNT_USAGE);
    let orig = match (a.get("--asm-vs"), a.get("--vs-func")) {
        (_, Some(g)) => format!("listing:{}", g),
        (Some(o), None) => o.to_string(),
        (None, None) => {
            eprintln!("{}\nicount.py: error: --asm-vs ORIG.s or --vs-func G is required", ICOUNT_USAGE);
            return 2;
        }
    };
    let b = build();
    x64_only(&b, "icount");
    let src = &a.pos[0];
    let spec = sched::front::il_spec(&b);
    let mut ps = passes(&b, a.has("--fine"));
    let mut mtexts = merges::hooks_for(&b).unwrap_or_default();
    if !mtexts.is_empty() {
        if let Some((_, enc)) = ps.iter().find(|(n, _)| n == "Encode") {
            let k = mtexts.len() - 1;
            mtexts[k] = format!("{:x}{}", enc, spec);
        }
        let taken: Vec<u64> = hook_meta(src, &mtexts).into_iter().map(|(_, va)| va).collect();
        ps.retain(|(_, va)| !taken.contains(va));
    }
    let mut texts = mtexts.clone();
    texts.extend(ps.iter().map(|(_, va)| format!("{:x}{}", va, spec)));
    std::env::set_var("C2TRACE_ILPAS", "1");
    let hk = hook_meta(src, &texts);
    let t = match trace_compile(src, &texts, &cl, a.get("--keep"), Some(&func), &func, None, true, "icount_") {
        Ok(t) => t,
        Err(e) => c2core::die(&e),
    };
    let kd = t.dir.clone();
    if t.rc != 0 {
        print!("{}", t.out);
    }
    let log_path = kd.join("c2trace.log");
    if !log_path.is_file() {
        let _ = std::fs::write(&log_path, &t.log);
    }
    let nm = mtexts.len();
    let snap = |k: usize| k >= nm || (nm > 0 && (k == 1 || k == 12));
    let hooks: Vec<serde_json::Value> = hk.iter().enumerate()
        .map(|(k, (n, va))| serde_json::json!({"name": n, "va": va, "snap": snap(k)})).collect();
    let pj: Vec<serde_json::Value> = ps.iter().map(|(n, va)| serde_json::json!({"short": n, "va": va})).collect();
    let hooks_path = kd.join("icount_hooks.json");
    let _ = std::fs::write(&hooks_path, serde_json::json!({"hooks": hooks, "passes": pj, "nm": nm}).to_string());
    let mut cmd: Vec<String> = vec!["--log".into(), log_path.display().to_string(), "--hooks".into(), hooks_path.display().to_string(),
        "--asm".into(), stem_asm(&kd, src).display().to_string(), "--orig".into(), orig, "--func".into(), func.clone(),
        "--src".into(), src.clone(), "--c2".into(), b.name.clone()];
    if let Some(f) = a.get("--asm-func") {
        cmd.extend(["--asm-func".into(), f.into()]);
    }
    if a.has("--show-il") {
        cmd.push("--show-il".into());
    }
    if a.has("--show-passes") {
        cmd.push("--show-passes".into());
    }
    if let Some(j) = a.get("--json") {
        cmd.extend(["--json".into(), j.into()]);
    }
    for f in &cl {
        cmd.extend(["--cl-flag".into(), f.clone()]);
    }
    crate::run_log(cmd)
}

const LIFT_USAGE: &str = "usage: lift.py SRC --func F [--asm-vs ORIG.s] [--show] [--json OUT] [-- <cl args>]";

/// lift.main (the Rust engine's path): the IL at Lower's entry, compile, `lift --log ...`.
pub fn lift(mut argv: Vec<String>) -> i32 {
    take_c2(&mut argv);
    let (argv, cl) = split_cl(argv);
    let a = parse(&argv, &["--func", "--asm-vs", "--json"], &["--show"], LIFT_USAGE);
    let func = need_func(&a, LIFT_USAGE);
    let b = build();
    x64_only(&b, "lift");
    let src = &a.pos[0];
    let Some((_, va)) = passes(&b, false).into_iter().find(|(n, _)| n == "Lower") else {
        c2core::die("Lower is not hookable on this build")
    };
    let spec = sched::front::il_spec(&b);
    let spec = if spec.ends_with('%') { spec + "+" } else { spec };
    let t = match trace_compile(src, &[format!("{:x}{}", va, spec)], &cl, None, Some(&func), &func, None, true, "lift-") {
        Ok(t) => t,
        Err(e) => c2core::die(&e),
    };
    let log_path = t.dir.join("c2trace.log");
    if !log_path.is_file() {
        let _ = std::fs::write(&log_path, &t.log);
    }
    let asm = stem_asm(&t.dir, src);
    if !asm.is_file() {
        c2core::die("no listing");
    }
    let mut cmd: Vec<String> = vec!["--log".into(), log_path.display().to_string(), "--asm".into(), asm.display().to_string(),
        "--func".into(), func, "--src".into(), src.clone(), "--c2".into(), b.name.clone()];
    if let Some(o) = a.get("--asm-vs") {
        cmd.extend(["--orig".into(), o.into()]);
    }
    if a.has("--show") {
        cmd.push("--show".into());
    }
    if let Some(j) = a.get("--json") {
        cmd.extend(["--json".into(), j.into()]);
    }
    crate::lift::run_log(cmd)
}

const FESHAPE_USAGE: &str = "usage: feshape.py SRC --func F [--stage reader|inlined] [-- <cl args>]";

/// feshape.main (the Rust engine's path): the front-end passes' IL, compile, `feshape --log ...`.
pub fn feshape(mut argv: Vec<String>) -> i32 {
    take_c2(&mut argv);
    let (argv, cl) = split_cl(argv);
    let a = parse(&argv, &["--func", "--stage"], &[], FESHAPE_USAGE);
    let func = need_func(&a, FESHAPE_USAGE);
    let stage = a.get("--stage").unwrap_or("reader").to_string();
    if stage != "reader" && stage != "inlined" {
        eprintln!("{}\nfeshape.py: error: argument --stage: invalid choice: '{}' (choose from 'reader', 'inlined')", FESHAPE_USAGE, stage);
        return 2;
    }
    let b = build();
    x64_only(&b, "feshape");
    let src = &a.pos[0];
    // STAGES (17.00 has no table `frontend`): reader <- MscRVO / Inline, inlined <- FgSimpleFoldCmps
    let got: Vec<(String, u64)> = passes(&b, false).into_iter()
        .filter(|(n, _)| matches!(n.as_str(), "MscRVO" | "Inline" | "FgSimpleFoldCmps")).collect();
    let spec = sched::front::il_spec(&b);
    let spec = if spec.ends_with('%') { format!("{}+", spec) } else { spec };
    let (mut texts, mut names): (Vec<String>, Vec<(&str, u64)>) = (vec![], vec![]);
    for (st, ps) in [("reader", &["MscRVO", "Inline"][..]), ("inlined", &["FgSimpleFoldCmps"][..])] {
        let va = ps.iter().find_map(|p| got.iter().find(|(n, _)| n == p).map(|x| x.1));
        if let Some(va) = va {
            if !names.iter().any(|x| x.1 == va) {
                texts.push(format!("{:x}{}", va, spec));
                names.push((st, va));
            }
        }
    }
    if texts.is_empty() {
        c2core::die("no front-end passes on this build");
    }
    let hk = hook_meta(src, &texts);
    let t = match trace_compile(src, &texts, &cl, None, Some(&func), &func, None, true, "feshape_rs_") {
        Ok(t) => t,
        Err(e) => c2core::die(&e),
    };
    let log_path = t.dir.join("c2trace.log");
    if !log_path.is_file() {
        let _ = std::fs::write(&log_path, &t.log);
    }
    let hooks: Vec<serde_json::Value> = hk.iter().map(|(n, va)| serde_json::json!({"name": n,
        "stage": names.iter().find(|x| x.1 == *va).map_or("", |x| x.0)})).collect();
    let hooks_path = t.dir.join("fe_hooks.json");
    let _ = std::fs::write(&hooks_path, serde_json::Value::Array(hooks).to_string());
    crate::feshape::run_log(vec!["--log".into(), log_path.display().to_string(), "--hooks".into(),
        hooks_path.display().to_string(), "--func".into(), func, "--stage".into(), stage, "--c2".into(), b.name.clone()])
}

/// lift.py selfcheck --rows ROWS.jsonl [--jobs N] [--top 25] [--out DIR]: `lift SRC --func F --show --json JS
/// [--asm-vs ORIG] -- FLAGS` per row (this executable, C2_BUILD = the row's c2), N at a time, reported in row order;
/// then the agreement summary and the most frequent unmatched tokens of both sides.
pub fn lift_selfcheck(argv: Vec<String>) -> i32 {
    const USAGE: &str = "usage: lift.py selfcheck [-h] --rows ROWS [--jobs JOBS] [--top TOP] [--out OUT]";
    let (mut rows_p, mut jobs, mut top, mut out_dir) = (None, 8usize, 25usize, None::<String>);
    let mut i = 0;
    while i < argv.len() {
        let (k, v) = match argv[i].split_once('=') { Some((k, v)) => (k.to_string(), Some(v.to_string())), None => (argv[i].clone(), None) };
        if k == "-h" || k == "--help" { println!("{}", USAGE); return 0; }
        if !matches!(k.as_str(), "--rows" | "--jobs" | "--top" | "--out") {
            eprintln!("{}\nlift.py selfcheck: error: unrecognized arguments: {}", USAGE, argv[i]);
            return 2;
        }
        let v = match v { Some(v) => v, None => { i += 1; match argv.get(i) { Some(v) => v.clone(), None => {
            eprintln!("{}\nlift.py selfcheck: error: argument {}: expected one argument", USAGE, k); return 2 } } } };
        let int = |v: &str| v.parse::<usize>().unwrap_or_else(|_| {
            eprintln!("{}\nlift.py selfcheck: error: argument {}: invalid int value: '{}'", USAGE, k, v); std::process::exit(2) });
        match k.as_str() { "--rows" => rows_p = Some(v), "--jobs" => jobs = int(&v).max(1), "--top" => top = int(&v), _ => out_dir = Some(v) }
        i += 1;
    }
    let Some(rows_p) = rows_p else {
        eprintln!("{}\nlift.py selfcheck: error: the following arguments are required: --rows", USAGE);
        return 2;
    };
    let text = std::fs::read_to_string(&rows_p).unwrap_or_else(|e| c2core::die(&format!("{}: {}", rows_p, e)));
    let rows: Vec<serde_json::Value> = text.lines().filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| c2core::die(&format!("{}: {}", rows_p, e)))).collect();
    let exe = std::env::current_exe().unwrap_or_else(|e| c2core::die(&e.to_string()));
    let s = |v: &serde_json::Value| match v { serde_json::Value::Null => "None".to_string(), serde_json::Value::String(x) => x.clone(), x => x.to_string() };
    let id = |r: &serde_json::Value| s(&r["id"]);
    if let Some(d) = &out_dir {
        let _ = std::fs::create_dir_all(d);
    }
    let one = |r: &serde_json::Value| -> (String, String, std::path::PathBuf) {
        // the json's name: the row's id, else a hash of the function's name (Python: abs(hash(func)), per process)
        let name = if r.get("id").is_some() { id(r) } else {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            s(&r["func"]).hash(&mut h);
            (h.finish() >> 1).to_string()
        };
        let dir = out_dir.as_ref().map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let js = dir.join(format!("lift_{}.json", name));
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["lift", &s(&r["src"]), "--func", &s(&r["func"]), "--show", "--json"]).arg(&js);
        if let Some(o) = r.get("orig").and_then(|o| o.as_str()).filter(|o| !o.is_empty()) {
            cmd.args(["--asm-vs", o]);
        }
        cmd.arg("--");
        for f in r["flags"].as_array().into_iter().flatten() {
            cmd.arg(s(f));
        }
        cmd.env("C2_BUILD", r.get("c2").map(&s).unwrap_or_default());
        match cmd.output() {
            Ok(p) => (String::from_utf8_lossy(&p.stdout).replace("\r\n", "\n"), String::from_utf8_lossy(&p.stderr).replace("\r\n", "\n"), js),
            Err(e) => (String::new(), e.to_string(), js),
        }
    };
    // N workers; results printed in row order as they come (ThreadPoolExecutor.map)
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel();
    let self_re = regex::Regex::new(r"self-check (\d+)%").unwrap();
    let orig_re = regex::Regex::new(r"against our IL (\d+)%").unwrap();
    let (mut un_i, mut un_o) = (indexmap::IndexMap::<String, usize>::new(), indexmap::IndexMap::<String, usize>::new());
    let mut ags: Vec<i64> = vec![];
    std::thread::scope(|sc| {
        for _ in 0..jobs.min(rows.len()) {
            let tx = tx.clone();
            let (next, rows, one) = (&next, &rows, &one);
            sc.spawn(move || loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if k >= rows.len() { break; }
                if tx.send((k, one(&rows[k]))).is_err() { break; }
            });
        }
        drop(tx);
        let mut done: std::collections::HashMap<usize, (String, String, std::path::PathBuf)> = Default::default();
        let mut k = 0;
        for (j, res) in rx {
            done.insert(j, res);
            while let Some((out, err, js)) = done.remove(&k) {
                let r = &rows[k];
                k += 1;
                let m = self_re.captures(&out);
                let res = m.as_ref().filter(|_| js.exists()).and_then(|_| std::fs::read_to_string(&js).ok())
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
                let (Some(m), Some(res)) = (m, res) else {
                    let last = err.trim().lines().last().unwrap_or("?").chars().take(120).collect::<String>();
                    println!("{:<14} failed: {}", id(r), last);
                    continue;
                };
                ags.push(m[1].parse().unwrap_or(0));
                for (key, cnt) in [("unmatched_il", &mut un_i), ("unmatched_code", &mut un_o)] {
                    for t in res[key].as_array().into_iter().flatten() {
                        *cnt.entry(s(t)).or_insert(0) += 1;
                    }
                }
                let o = orig_re.captures(&out).map(|o| format!("{}%", &o[1])).unwrap_or_else(|| "-".into());
                println!("{:<14} self {:>3}%  orig {}", id(r), &m[1], o);
                if let Some(d) = &out_dir {
                    let body = if cfg!(windows) { out.replace('\n', "\r\n") } else { out.clone() };
                    let _ = std::fs::write(std::path::Path::new(d).join(format!("{}.txt", id(r))), body);
                }
            }
        }
    });
    if !ags.is_empty() {
        ags.sort();
        let worst: Vec<String> = ags.iter().take(5).map(|x| x.to_string()).collect();
        println!("\n{} functions: self-check median {}%, mean {:.0}%, worst [{}]", ags.len(), ags[ags.len() / 2],
                 ags.iter().sum::<i64>() as f64 / ags.len() as f64, worst.join(", "));
    }
    // Counter.most_common: by count, ties in first-seen order
    let common = |c: &indexmap::IndexMap<String, usize>| {
        let mut v: Vec<(&String, &usize)> = c.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        v.iter().take(top).map(|(k, n)| format!("{} {}", k, n)).collect::<Vec<_>>().join(", ")
    };
    println!("IL tokens the code did not give back: {}", common(&un_i));
    println!("code tokens with no IL token: {}", common(&un_o));
    0
}
