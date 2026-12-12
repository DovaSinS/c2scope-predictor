//! The command-line front ends of tools/schedwant.py and tools/c2sched17.py (x64): argument handling, the traced
//! compile (or a kept one), then the engines of this crate. `c2scope schedwant ...`, `c2scope c2sched17 ...`.

use std::path::{Path, PathBuf};

/// c2build._argv: `--c2 BUILD` / `--c2=BUILD` and `--allow-local` before any `--` go into the environment.
pub fn take_c2(a: &mut Vec<String>) {
    let end = a.iter().position(|x| x == "--").unwrap_or(a.len());
    if let Some(k) = a[..end].iter().position(|x| x == "--allow-local") {
        std::env::set_var("EFFECTMINE_ALLOW_LOCAL", "1");
        a.remove(k);
    }
    let end = a.iter().position(|x| x == "--").unwrap_or(a.len());
    for k in 0..end {
        if a[k] == "--c2" && k + 1 < end {
            std::env::set_var("C2_BUILD", a[k + 1].clone());
            a.drain(k..k + 2);
            return;
        }
        if let Some(v) = a[k].strip_prefix("--c2=") {
            std::env::set_var("C2_BUILD", v);
            a.remove(k);
            return;
        }
    }
}

/// argv, cl args (after `--`).
pub fn split_cl(a: Vec<String>) -> (Vec<String>, Vec<String>) {
    match a.iter().position(|x| x == "--") {
        Some(k) => (a[..k].to_vec(), a[k + 1..].to_vec()),
        None => (a, vec![]),
    }
}

/// A traced compile: (rc, cl output, log text, the directory it is in, removed on drop unless kept, the parsed hooks).
pub struct Traced {
    pub rc: i32,
    pub out: String,
    pub log: String,
    pub dir: PathBuf,
    pub hooks: Vec<trace::driver::Hook>,
    pub img: c2core::image::Image,
    remove: bool,
}

impl Drop for Traced {
    fn drop(&mut self) {
        if self.remove {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Traced {
    /// DIR/<stem of src>.asm
    pub fn asm(&self, src: &str) -> PathBuf {
        self.dir.join(format!("{}.asm", Path::new(src).file_stem().and_then(|s| s.to_str()).unwrap_or("src")))
    }
}

/// c2trace.run_trace(src, hooks, cl, maxn, keep, quiet, func) through the trace crate's driver (the compile cache,
/// the remote compile client, c2force, as the Python). `func`: Some(F) the tool passed func=F; None the default: env
/// C2TRACE_FUNC if set, else the tool's own --func (`argv_func`). `keep` None: a temporary directory (the Python
/// tools' own mkdtemp passed as keep), removed when the Traced is dropped. Errors exit as c2trace.run_trace does.
pub fn trace_compile(src: &str, hooks: &[String], cl: &[String], keep: Option<&str>, func: Option<&str>, argv_func: &str,
                     maxn: Option<usize>, quiet: bool, prefix: &str) -> Result<Traced, String> {
    let f_eff = match func {
        Some(f) => f.to_string(),
        None => std::env::var("C2TRACE_FUNC").unwrap_or_else(|_| argv_func.to_string()),
    };
    let srcp = std::path::absolute(src).unwrap_or_else(|_| PathBuf::from(src));
    if !srcp.is_file() {
        return Err(format!("c2trace: {}: no such source file", srcp.display()));
    }
    let (dir, remove, quiet) = match keep {
        Some(k) => (PathBuf::from(trace::driver::keep_path(k)), false, quiet),
        None => (PathBuf::from(trace::mkdtemp(&std::env::temp_dir(), prefix)), true, true),
    };
    let c = trace::driver::Ctx::new();
    let t = trace::driver::run_trace(&c, src, hooks, cl, maxn.map(|n| n as i64), Some(&dir.to_string_lossy()), false, quiet,
                                     Some(&f_eff), None);
    Ok(Traced { rc: t.rc, out: t.out, log: t.text, dir, hooks: t.hooks, img: t.img, remove })
}

/// The parsed hooks of a run_trace call (its `hk`): [(name, va)] per hook text (c2trace.parse_hook; exits on a hook
/// that does not parse).
pub fn hook_meta(_src: &str, texts: &[String]) -> Vec<(String, u64)> {
    let c = trace::driver::Ctx::new();
    let img = c2core::image::Image::open("c2", &c.b);
    texts.iter().map(|t| trace::driver::parse_hook(&c, &img, t)).map(|h| (h.name, h.va)).collect()
}

/// c2sched17.hooks(ready, il): the x64 scheduler's hooks (17.00), with the DAG builder's IL when `il`.
pub const SCHED17_OPNAME: &str = "100226e8";

pub fn sched17_hooks(ready: bool, il: bool) -> Vec<String> {
    let n = if il { "edi>0xc*90:0xc:0x14" } else { "edi>0xc*24:0xc:0x14" };
    let mut h2 = format!("100e56fb=edi>0x1c>8~{}$,edi>0x38,edi>0x2c,edi>0x30,edi>0x34,ebp>-4,ebp>-0xc,edi>0x3c,edi>0x40,\
edi>0x24,edi>0x1c>0x20,edi,{},edi>0x3e,edi>0x1c>8,edi>0x1c>0x30*8:0xc:0xc:4,edi>0x1c>0x34*8:0xc:0xc:4,\
edi>0x1c>0x10,edi>0x1c>0x30*4:0x10:0x28:4,edi>0x1c>0x30*4:0x2c:8:4,edi>0x1c>0x34*2:0x10:0x28:4", SCHED17_OPNAME, n);
    if il {
        h2.push_str(",edi>0xc*90:0xc:0x10");
    }
    let mut h = vec!["@Schedule@8=tdccc>0>0>4$,t850>0>0x398".to_string(), "100e5440=ecx".to_string(), h2];
    if ready || il {
        h.push("100e5649=esi>0x11418*40:0x3a:0x30:0x10,esi>0x11444".to_string());
    }
    if il {
        h.push("100e29e0=edx,s1".to_string());
        h.push("100e2bfa=edi>8,edi>0xc,edi>0x10,ebx,ebx>0x3a,edi>0x30*8:0xc:0x1c:4,edi>0x34*8:0xc:0x1c:4,edi!,\
edi>0x30*8:0x24:0x28:4,edi>0x34*8:0x24:0x28:4,edi>0x30>0x24#11,edi>0x30>4>0x24#11,\
edi>0x30>4>4>0x24#11,edi>0x34>0x24#11,edi>0x34>4>0x24#11,edi>0x30*8:0x2c:8:4,edi>0x34*8:0x2c:8:4".to_string());
        h.push("100de4f0=ecx,edx/xeax".to_string());
        h.push("100de090=ecx,edx/xeax".to_string());
        h.push("100e3918=ebp>-8>0x3a,ebp>-0x14>0x24>0*8:0:4:0xc,ebp>-0x14>0x24>0*8:0:8:0xc".to_string());
    }
    h
}

/// c2il.SPEC: the IL dump spec of this build (its table's hooks.il_spec, else 14.00's).
pub fn il_spec(b: &c2core::Build) -> String {
    b.get("hooks").and_then(|h| h.get("il_spec")).and_then(|v| v.as_str())
        .unwrap_or("=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%+").to_string()
}

fn flush() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

fn usage_exit(prog: &str, msg: &str) -> ! {
    flush();
    eprintln!("usage: {} (see tools/{}.py --help)\n{}: error: {}", prog, prog.trim_end_matches(".py"), prog, msg);
    std::process::exit(2)
}

// ---------------------------------------------------------------- schedwant

#[derive(Default)]
struct SwArgs {
    src: Option<String>,
    func: Option<String>,
    asm_vs: Option<String>,
    asm_func: Option<String>,
    want_src: Option<String>,
    region: Option<i64>,
    want_lex: Option<String>,
    depth: i64,
    top: i64,
    edges: bool,
    dagdiff: bool,
    keep: Option<String>,
    from_keep: Option<String>,
}

/// argparse's long-option handling for one tool: `--opt V`, `--opt=V`, unique prefixes.
fn opt_name<'a>(arg: &str, known: &[&'a str]) -> Option<&'a str> {
    if let Some(k) = known.iter().find(|k| **k == arg) {
        return Some(k);
    }
    let hits: Vec<&&str> = known.iter().filter(|k| k.starts_with(arg)).collect();
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

fn parse_sw(argv: &[String]) -> SwArgs {
    const VALS: &[&str] = &["--func", "--asm-vs", "--asm-func", "--want-src", "--region", "--want-lex", "--depth", "--top",
                            "--keep", "--from-keep"];
    const FLAGS: &[&str] = &["--edges", "--dagdiff"];
    let all: Vec<&str> = VALS.iter().chain(FLAGS.iter()).copied().collect();
    let mut a = SwArgs { depth: 2, top: 12, ..Default::default() };
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if arg.starts_with("--") && arg.len() > 2 {
            let (nm, inline) = match arg.find('=') {
                Some(k) => (&arg[..k], Some(arg[k + 1..].to_string())),
                None => (arg.as_str(), None),
            };
            let Some(o) = opt_name(nm, &all) else { usage_exit("schedwant.py", &format!("unrecognized arguments: {}", arg)) };
            if FLAGS.contains(&o) {
                if o == "--edges" { a.edges = true } else { a.dagdiff = true }
                continue;
            }
            let v = match inline {
                Some(v) => v,
                None => {
                    if i >= argv.len() {
                        usage_exit("schedwant.py", &format!("argument {}: expected one argument", o));
                    }
                    i += 1;
                    argv[i - 1].clone()
                }
            };
            let int = |v: &str| v.trim().parse::<i64>().unwrap_or_else(|_| usage_exit("schedwant.py", &format!("argument {}: invalid int value: '{}'", o, v)));
            match o {
                "--func" => a.func = Some(v),
                "--asm-vs" => a.asm_vs = Some(v),
                "--asm-func" => a.asm_func = Some(v),
                "--want-src" => a.want_src = Some(v),
                "--region" => a.region = Some(int(&v)),
                "--want-lex" => a.want_lex = Some(v),
                "--depth" => a.depth = int(&v),
                "--top" => a.top = int(&v),
                "--keep" => a.keep = Some(v),
                "--from-keep" => a.from_keep = Some(v),
                _ => {}
            }
        } else if a.src.is_none() {
            a.src = Some(arg.clone());
        } else {
            usage_exit("schedwant.py", &format!("unrecognized arguments: {}", arg));
        }
    }
    if a.src.is_none() || a.func.is_none() {
        usage_exit("schedwant.py", "the following arguments are required: src, --func");
    }
    a
}

/// `c2scope schedwant SRC --func F ...`: tools/schedwant.py (x64 builds; x86: tools/schedwant.py).
pub fn run_schedwant(args: Vec<String>) -> i32 {
    let mut args = args;
    take_c2(&mut args);
    let (argv, cl) = split_cl(args);
    let a = parse_sw(&argv);
    if a.asm_vs.is_none() && a.want_lex.is_none() && a.want_src.is_none() {
        usage_exit("schedwant.py", "need --asm-vs ORIG.s, --want-src VARIANT.cpp or --region K --want-lex ...");
    }
    let b = c2core::Build::select(None);
    println!("# schedwant: c2 {} ({})", b.name,
             if std::env::var("C2_BUILD").map_or(false, |v| !v.is_empty()) { "--c2 / C2_BUILD" } else {
                 "the default build: neither --c2 nor C2_BUILD is set" });
    if b.get("arch").and_then(|v| v.as_str()) != Some("x64") {
        flush();
        eprintln!("c2scope schedwant: x86 builds are not ported yet (run tools/schedwant.py)");
        return 3;
    }
    main17(&a, &cl, &b)
}

fn main17(a: &SwArgs, cl: &[String], b: &c2core::Build) -> i32 {
    if std::env::var_os("C2TRACE_ILPAS").is_none() {
        std::env::set_var("C2TRACE_ILPAS", "28");
    }
    let mut hooks = sched17_hooks(false, true);
    let hk = hooks.len();
    hooks.push(format!("@Encode@4{}", il_spec(b)));
    let cl: Vec<String> = if cl.is_empty() { vec!["/O2".into()] } else { cl.to_vec() };
    let src = a.src.as_deref().unwrap();
    let func = a.func.as_deref().unwrap();
    let mut rc = 0;
    let traced;
    let (kd, log_path): (PathBuf, PathBuf) = if let Some(fk) = &a.from_keep {
        traced = None;
        (PathBuf::from(fk), Path::new(fk).join("c2trace.log"))
    } else {
        let t = match trace_compile(src, &hooks, &cl, a.keep.as_deref(), Some(func), func, None, true, "schedwant_") {
            Ok(t) => t,
            Err(e) => {
                flush();
                eprintln!("{}", e);
                return 1;
            }
        };
        rc = t.rc;
        if rc != 0 {
            print!("{}", t.out);
        }
        let d = t.dir.clone();
        if !d.join("c2trace.log").is_file() {
            let _ = std::fs::write(d.join("c2trace.log"), &t.log);
        }
        traced = Some(t);
        (d.clone(), d.join("c2trace.log"))
    };
    let mut want = None;
    let mut want_asm = None;
    if let Some(ws) = &a.want_src {
        match trace_compile(ws, &sched17_hooks(false, false), &cl, None, Some(func), func, None, true, "schedwant_") {
            Ok(t) => {
                want_asm = Some(t.asm(ws).display().to_string());
                want = Some(t);
            }
            Err(e) => {
                flush();
                eprintln!("{}", e);
                return 1;
            }
        }
    }
    let our_asm = kd.join(format!("{}.asm", Path::new(src).file_stem().and_then(|s| s.to_str()).unwrap_or("src")));
    let wargs = crate::want17::Want17Args {
        log_path: log_path.display().to_string(),
        asm_path: our_asm.is_file().then(|| our_asm.display().to_string()),
        func: func.to_string(),
        asm_func: a.asm_func.clone(),
        orig_path: a.asm_vs.clone(),
        want_asm_path: want_asm,
        region: a.region.map(|r| if r < 0 { usize::MAX } else { r as usize }),
        want_lex: a.want_lex.clone(),
        depth: a.depth,
        top: a.top,
        edges: a.edges,
        encode_hk: hk,
        offsets: false,
    };
    flush();
    let mut out = String::new();
    let r = crate::want17::run_want17(&wargs, &mut out);
    print!("{}", out);
    flush();
    drop(want);
    drop(traced);
    match r {
        Ok(0) => rc,
        Ok(x) => x,
        Err(msg) => {
            eprintln!("{}", msg);
            1
        }
    }
}

// ---------------------------------------------------------------- c2sched17

#[derive(Default)]
struct S17Args {
    src: Option<String>,
    func: String,
    ready: bool,
    raw: bool,
    check: bool,
    export: Option<String>,
    il: bool,
    predict: bool,
    keep: Option<String>,
}

fn parse_s17(argv: &[String]) -> S17Args {
    const VALS: &[&str] = &["--func", "--export", "--keep"];
    const FLAGS: &[&str] = &["--ready", "--raw", "--check", "--il", "--predict"];
    let all: Vec<&str> = VALS.iter().chain(FLAGS.iter()).copied().collect();
    let mut a = S17Args::default();
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if arg.starts_with("--") && arg.len() > 2 {
            let (nm, inline) = match arg.find('=') {
                Some(k) => (&arg[..k], Some(arg[k + 1..].to_string())),
                None => (arg.as_str(), None),
            };
            let Some(o) = opt_name(nm, &all) else { usage_exit("c2sched17.py", &format!("unrecognized arguments: {}", arg)) };
            match o {
                "--ready" => a.ready = true,
                "--raw" => a.raw = true,
                "--check" => a.check = true,
                "--il" => a.il = true,
                "--predict" => a.predict = true,
                _ => {
                    let v = match inline {
                        Some(v) => v,
                        None => {
                            if i >= argv.len() {
                                usage_exit("c2sched17.py", &format!("argument {}: expected one argument", o));
                            }
                            i += 1;
                            argv[i - 1].clone()
                        }
                    };
                    match o {
                        "--func" => a.func = v,
                        "--export" => a.export = Some(v),
                        _ => a.keep = Some(v),
                    }
                }
            }
        } else if a.src.is_none() {
            a.src = Some(arg.clone());
        } else {
            usage_exit("c2sched17.py", &format!("unrecognized arguments: {}", arg));
        }
    }
    if a.src.is_none() {
        usage_exit("c2sched17.py", "the following arguments are required: src");
    }
    a
}

/// `c2scope c2sched17 SRC|EXPORT.json ...`: tools/c2sched17.py.
pub fn run_c2sched17(args: Vec<String>) -> i32 {
    let mut args = args;
    take_c2(&mut args);
    let (argv, cl) = split_cl(args);
    let a = parse_s17(&argv);
    let src = a.src.clone().unwrap();
    if src.ends_with(".json") {
        flush();
        return crate::run17(vec![if a.predict { "predict" } else { "check" }.into(), src]);
    }
    let b = c2core::Build::select(None);
    if b.get("arch").and_then(|v| v.as_str()) != Some("x64") {
        flush();
        eprintln!("c2sched17: the x64 scheduler of cl 17.00: run with --c2 17.00 (x86 builds: c2trace.py sched)");
        return 1;
    }
    if (a.il || a.predict) && std::env::var_os("C2TRACE_ILPAS").is_none() {
        std::env::set_var("C2TRACE_ILPAS", "28");
    }
    let cl: Vec<String> = if cl.is_empty() { vec!["/O2".into()] } else { cl };
    let t = match trace_compile(&src, &sched17_hooks(a.ready, a.il || a.predict), &cl, a.keep.as_deref(), Some(&a.func), &a.func, None, false, "c2trace_") {
        Ok(t) => t,
        Err(e) => {
            flush();
            eprintln!("{}", e);
            return 1;
        }
    };
    if t.rc != 0 {
        print!("{}", t.out);
        return t.rc;
    }
    if a.raw {
        print!("{}", t.log);
        return 0;
    }
    if let Some(exp) = &a.export {
        let base = Path::new(&src).file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        return match crate::export17::export(&t.log, &b.name, &base, exp) {
            Ok(n) => {
                println!("{} functions -> {}", n, exp);
                0
            }
            Err(e) => {
                flush();
                eprintln!("{}", e);
                1
            }
        };
    }
    let mut fns = crate::sched17_dag::parse(&t.log);
    if a.predict {
        return match crate::sched17_dag::predict_report(&fns, 8) {
            Ok(s) => {
                print!("{}", s);
                0
            }
            Err(e) => {
                flush();
                eprintln!("c2scope c2sched17 predict: {}", e);
                1
            }
        };
    }
    if a.check {
        if crate::sched17_dag::fill_tables(&mut fns).is_err() {
            return 3;
        }
        print!("{}", crate::check_fns(&fns));
        return 0;
    }
    print!("{}", crate::sched17_dag::report(&fns, a.ready));
    0
}
