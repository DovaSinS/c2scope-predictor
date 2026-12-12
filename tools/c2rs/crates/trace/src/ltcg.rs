//! tools/c2ltcg.py: trace c2.dll while link.exe drives it (/GL objects, code generation at link /LTCG), the image
//! listing made from the linked DLL, and `asm`. docs/c2/ltcg.md.
//!
//!   c2scope c2ltcg [--c2 BUILD] regs|scratch|il|raw|regmap|tsweep|rwsweep|helpersweep <main.c> --with other.c[,..]
//!                  [--export sym[,..]] [the subcommand's own options] [-- <cl args>]
//!   c2scope c2ltcg [--c2 BUILD] asm <main.c> --with other.c [--export sym] [--out DIR] [--func S] [-- <cl args>]
//!
//! c2ltcg.py replaces c2trace.run_tool in-process so the one traced `cl /c` of run_trace becomes the /GL compiles plus
//! the traced link. Here the subcommand runs as this binary's own command (a child process) with `C2LTCG_WITH` /
//! `C2LTCG_EXPORT` in its environment, and driver::run_trace calls `tool` instead of cl when they are set.

use c2core::capstone::Disassembler;
use c2core::pe::PeImage;
use c2core::{die, Build};
use regex::Regex;
use std::path::Path;

pub const DOC: &str = r#"Trace c2.dll while link.exe drives it: /GL objects, code generation at link /LTCG.  Docs: docs/c2/ltcg.md,
docs/c2/port-1500.md section 8

usage: c2ltcg.py [--c2 BUILD] regs|scratch|il|raw|regmap|tsweep|rwsweep|helpersweep <main.c> --with other.c[,more.c]
                 [--export sym[,sym]] [the subcommand's own options, e.g. --func S --why a,b] [-- <cl args>]
       (x64, --c2 17.00: regs and scratch are c2ncol.py's NColor report: --func F [--why])
       c2ltcg.py [--c2 BUILD] asm <main.c> --with other.c [--export sym] [--out DIR] [--func S] [-- <cl args>]

Under /GL the compiler proper writes IL objects and c2.dll generates no code; `link /LTCG` loads c2.dll and runs
the whole back end over all objects at once (cross-module inlining, custom register conventions for functions
nothing outside can reach). The patched c2.dll's entry point loads c2trace.dll in whichever process loads it, so
the same hooks work inside link.exe. This wrapper compiles <main.c> and every --with source with /GL (plus the
usual /O2 and the cl args after --), links them into a throw-away DLL with /LTCG under the trace, and hands the
log to the ordinary report (`c2trace.py regs|scratch|il`, or the decoded raw log with `raw`, which takes -H).

--export names the roots (C names; `_name@N`/C++ names as the linker wants them). Without it nothing is exported and
the link runs with /OPT:NOREF, so every function is internal: all may get custom conventions or be inlined away.

Listing. cl writes no listing under /GL, so the link also writes a map file (ltcg.map) and a listing made from the
output image (ltcg.asm, and the <main>.asm path a traced compile would have written): every function of the map
(publics and statics) disassembled with capstone between PROC and ENDP lines, in the /FAsc line format that
tsweep.listing_instrs, tsweep.listing_offsets and regmap read (offsets are from the function's start, so they
equal the IL's encoded offsets). With that, `regmap`, `tsweep`, `rwsweep` and `helpersweep` work on an LTCG build
through this wrapper: the template / TU is the <main> source, the --with sources stay fixed. `asm` builds without
the trace and prints the listing (or one function with --func); --out DIR keeps the objects, the map, the listing
and one `<name>.s` per function in the 'VA mnemonic operands' format --asm-vs takes. The compile cache is bypassed.
"#;

const SUBS: &[&str] = &["regs", "scratch", "il", "raw", "regmap", "tsweep", "rwsweep", "helpersweep", "asm"];

/// _mode(): 64-bit for an x64 build table
pub fn x64() -> bool {
    Build::select(None).get("arch").and_then(|v| v.as_str()) == Some("x64")
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// read_map: [(name, va, obj)] for the functions of a link map (publics and statics with the `f` flag), by address.
pub fn read_map(path: &Path) -> Vec<(String, u64, String)> {
    let mut out: Vec<(String, u64, String)> = vec![];
    let b = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return out,
    };
    let re = Regex::new(r"^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{16}|[0-9a-f]{8})\s+f\s+(?:i\s+)?(\S+)").unwrap();
    // open(path, encoding="latin-1") lines: universal newlines
    let text = latin1(&b).replace("\r\n", "\n").replace('\r', "\n");
    for line in text.split_inclusive('\n') {
        if let Some(m) = re.captures(line) {
            let n = m[3].to_string();
            if !out.iter().any(|(x, _, _)| *x == n) {
                out.push((n, u64::from_str_radix(&m[4], 16).unwrap(), m[5].to_string()));
            }
        }
    }
    out.sort_by_key(|t| t.1);
    out
}

/// image_functions: [(name, va, code bytes, obj)]: each map function up to the next one, trailing padding removed.
pub fn image_functions(dll: &Path, mp: &Path) -> Vec<(String, u64, Vec<u8>, String)> {
    let pe = PeImage::load(dll).unwrap_or_else(|e| die(&e));
    let base = pe.image_base;
    let funcs = read_map(mp);
    let md = Disassembler::new(x64()).unwrap_or_else(|e| die(&e));
    let mut out = vec![];
    for (k, (name, va, obj)) in funcs.iter().enumerate() {
        let rva = va.wrapping_sub(base);
        let sec = match pe.sections.iter().find(|s| (s.vaddr as u64) <= rva && rva < s.vaddr as u64 + s.vsize as u64) {
            Some(s) => s,
            None => continue,
        };
        let mut end = sec.vaddr as u64 + base + sec.vsize as u64;
        if k + 1 < funcs.len() && funcs[k + 1].1 < end {
            end = funcs[k + 1].1;
        }
        // pefile get_data(rva, length): the section's raw bytes, cut at its raw size (no zero fill)
        let off = (rva - sec.vaddr as u64 + sec.raw_ptr as u64) as usize;
        let lim = (sec.raw_ptr as usize + sec.raw_size as usize).min(pe.data.len());
        let e = (off + (end - va) as usize).min(lim);
        let code = if off < e { pe.data[off..e].to_vec() } else { vec![] };
        let n = trim(&md, &code);
        out.push((name.clone(), *va, code[..n].to_vec(), obj.clone()));
    }
    out
}

/// trim: the length of `code` without the padding after its last instruction (int3 / zero-byte instructions).
pub fn trim(md: &Disassembler, code: &[u8]) -> usize {
    let ins = md.disasm_all(code, 0);
    let mut ends: Vec<(usize, usize, Vec<u8>)> = ins.iter().map(|i| (i.address as usize, i.address as usize + i.size as usize, i.bytes.clone())).collect();
    let mut n = ends.last().map(|e| e.1).unwrap_or(code.len());
    while let Some(l) = ends.last() {
        if l.2.iter().all(|&b| b == 0xcc) || l.2.iter().all(|&b| b == 0) {
            n = ends.pop().unwrap().0;
        } else {
            break;
        }
    }
    if code[n.min(code.len())..].iter().any(|&b| b != 0xcc && b != 0) {
        n = code.len() - code.iter().rev().take_while(|&&b| b == 0xcc).count();
    }
    if code.is_empty() { 0 } else { n.max(1) }
}

/// Python's text-mode write on Windows: "\n" -> "\r\n"
fn write_text(path: &Path, s: &str) {
    let s = if cfg!(windows) { s.replace('\n', "\r\n") } else { s.to_string() };
    if let Err(e) = std::fs::write(path, s.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>()) {
        // open() of a name Windows refuses (`?` of a C++ decorated name, kept by write_listing's file-name regex):
        // Python's OSError, a traceback (c2ltcg.py bug, kept)
        if e.raw_os_error() == Some(123) {
            eprintln!("Traceback (most recent call last):\nOSError: [Errno 22] Invalid argument: '{}'",
                      path.display().to_string().replace('\\', "\\\\"));
            std::process::exit(1);
        }
        die(&format!("{}: {}", path.display(), e));
    }
}

/// write_listing: the /FAsc-format listing of every function in the image (and per-function .s files into s_dir).
pub fn write_listing(dll: &Path, mp: &Path, asm: &Path, s_dir: Option<&Path>) -> Vec<(String, u64, Vec<u8>, String)> {
    let md = Disassembler::new(x64()).unwrap_or_else(|e| die(&e));
    let funcs = image_functions(dll, mp);
    let names: std::collections::HashMap<u64, &str> = funcs.iter().map(|(n, va, _, _)| (*va, n.as_str())).collect();
    let mut lines = format!("; listing made by tools/c2ltcg.py from {} (link /LTCG)\n",
                            dll.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
    let fname_re = Regex::new(r"[^\w@$?.-]").unwrap();
    for (name, va, code, obj) in &funcs {
        lines += &format!("; {:08x} {}\n{}\tPROC NEAR\n", va, obj, name);
        let mut s = String::new();
        for i in md.disasm_all(code, *va) {
            let mut note = String::new();
            if (i.mnemonic == "call" || i.mnemonic == "jmp") && i.op_str.starts_with("0x") {
                if let Ok(t) = u64::from_str_radix(&i.op_str[2..], 16) {
                    if let Some(n) = names.get(&t).filter(|_| t != *va) {
                        note = format!("\t; {}", n);
                    }
                }
            }
            let hexb: Vec<String> = i.bytes.iter().map(|b| format!("{:02x}", b)).collect();
            lines += &format!("  {:05x}\t{}\t {}\t {}{}\n", i.address - va, hexb.join(" "), i.mnemonic, i.op_str, note);
            s += &format!("{:08x}  {} {}\n", i.address, i.mnemonic, i.op_str);
        }
        lines += &format!("{}\tENDP\n", name);
        if let Some(sd) = s_dir {
            let _ = std::fs::create_dir_all(sd);
            write_text(&sd.join(format!("{}.s", fname_re.replace_all(name, "_"))), &s);
        }
    }
    write_text(asm, &lines);
    funcs
}

/// universal newlines (text-mode read)
fn univ(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// c2trace.run_tool(args, trace, extra_env): msvc.py in a subprocess; its stdout (cl's CRLF written as CRCRLF) read
/// back in text mode. trace: the traced toolchain (VS8_ROOT = TRACE).
pub fn run_tool(args: &[String], trace: bool, extra_env: &[(String, String)]) -> (i32, String) {
    let b = Build::select(None);
    let mut tool = "cl".to_string();
    let mut a: Vec<String> = args.to_vec();
    if a.first().map(|s| s == "--tool").unwrap_or(false) && a.len() > 1 {
        tool = a[1].clone();
        a.drain(..2);
    }
    let tc = if trace {
        let c = crate::driver::Ctx::new();
        c.trace
    } else {
        c2core::msvc::tc(&b)
    };
    let mut env = extra_env.to_vec();
    if trace {
        env.push(("VS8_ROOT".into(), tc.to_string_lossy().into_owned()));
    }
    let (rc, t) = c2core::msvc::run_in(&tc, &tool, &a, &env, None);
    (rc, univ(&t.replace('\n', "\r\n")))
}

fn rm(p: &Path) {
    if p.exists() {
        let _ = std::fs::remove_file(p);
    }
}

/// build: /GL-compile every source into d, link /LTCG (traced if `trace`) with a map, write the image listing.
/// gl=false: the same without /GL and /LTCG. Returns (rc, output, dll path).
#[allow(clippy::too_many_arguments)]
pub fn build(srcs: &[String], cl: &[String], d: &Path, exports: &[String], trace: bool, extra_env: &[(String, String)],
             asm: Option<&Path>, gl: bool) -> (i32, String, Option<std::path::PathBuf>) {
    let mut objs: Vec<String> = vec![];
    let mut text = String::new();
    for s in srcs {
        let stem = Path::new(s).file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        let o = d.join(format!("{}_{}.obj", objs.len(), stem));
        rm(&o);
        let mut args: Vec<String> = cl.to_vec();
        if gl {
            args.push("/GL".into());
        }
        args.push(format!("/Fo{}", o.display()));
        args.push(s.clone());
        let (rc, out) = run_tool(&args, false, &[]);
        text += &out;
        if rc != 0 || !o.exists() {
            return (if rc != 0 { rc } else { 1 }, text, None);
        }
        objs.push(o.to_string_lossy().into_owned());
    }
    let dll = d.join("ltcg.dll");
    let mp = d.join("ltcg.map");
    rm(&dll);
    rm(&mp);
    let mut args: Vec<String> = ["--tool", "link", "/nologo", "/DLL", "/NOENTRY"].iter().map(|s| s.to_string()).collect();
    if gl {
        args.push("/LTCG".into());
    }
    args.extend(["/NODEFAULTLIB".to_string(), "/FORCE:UNRESOLVED".into(),
                 if exports.is_empty() { "/OPT:NOREF".into() } else { "/OPT:REF".into() }, "/OPT:NOICF".into(),
                 format!("/MAP:{}", mp.display()), format!("/OUT:{}", dll.display())]);
    args.extend(exports.iter().map(|e| format!("/EXPORT:{}", e)));
    args.extend(objs.iter().cloned());
    let (rc, out) = run_tool(&args, trace, extra_env);
    let keep: Vec<&str> = out.lines().filter(|l| !["LNK4088", "LNK2001", "LNK2019", "LNK4001", "Creating library"].iter().any(|x| l.contains(x))).collect();
    text += &keep.join("\n");
    if !dll.exists() {
        return (if rc != 0 { rc } else { 1 }, text, None);
    }
    let asm_img = d.join("ltcg.asm");
    write_listing(&dll, &mp, &asm_img, None);
    if let Some(a) = asm {
        let _ = std::fs::copy(&asm_img, a);
    }
    (0, text, Some(dll))
}

/// The LTCG stand-in for run_trace's one traced `cl /c`, when C2LTCG_WITH is set (c2ltcg / c2inline --with):
/// (rc, output). C2LTCG_NOASM=1: no <main>.asm copy (c2inline's ltcg_tool).
pub fn override_tool(args: &[String], extra_env: &[(String, String)]) -> Option<(i32, String)> {
    let more = std::env::var("C2LTCG_WITH").ok()?;
    let split = |s: &str| s.split(',').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect::<Vec<_>>();
    let more = split(&more);
    let exports = split(&std::env::var("C2LTCG_EXPORT").unwrap_or_default());
    let src = args.last().cloned().unwrap_or_default();
    let obj = args.iter().find_map(|a| a.strip_prefix("/Fo")).unwrap_or_else(|| die("StopIteration")).to_string();
    let asm = args.iter().find_map(|a| a.strip_prefix("/Fa")).map(|s| s.to_string());
    let noasm = std::env::var("C2LTCG_NOASM").map(|v| v == "1").unwrap_or(false);
    let cl: Vec<String> = args[..args.len() - 1].iter().filter(|a| !(a.starts_with("/FA") || a.starts_with("/Fa") || a.starts_with("/Fo")))
        .cloned().collect();
    let mut srcs = vec![src];
    srcs.extend(more);
    let d = Path::new(&obj).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let asm = if noasm { None } else { asm };
    let (rc, text, _) = build(&srcs, &cl, &d, &exports, true, extra_env, asm.as_deref().map(Path::new), true);
    Some((rc, text))
}

fn abspath(p: &str) -> String {
    crate::ccache::abspath(p)
}

/// `c2scope c2ltcg ...` = tools/c2ltcg.py main
pub fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    if argv.is_empty() || !SUBS.contains(&argv[0].as_str()) {
        eprintln!("{}", DOC);
        return 1;
    }
    let sub = argv.remove(0);
    let cut = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let (head, tail) = (argv[..cut].to_vec(), argv[cut..].to_vec());
    let (mut more, mut exports, mut rest) = (vec![], vec![], vec![]);
    let (mut outdir, mut func): (Option<String>, Option<String>) = (None, None);
    let mut k = 0;
    while k < head.len() {
        if (head[k] == "--with" || head[k] == "--export") && k + 1 < head.len() {
            let v = head[k + 1].split(',').filter(|x| !x.is_empty()).map(|x| x.to_string());
            if head[k] == "--with" { more.extend(v) } else { exports.extend(v) }
            k += 2;
        } else if sub == "asm" && (head[k] == "--out" || head[k] == "--func") && k + 1 < head.len() {
            if head[k] == "--out" { outdir = Some(head[k + 1].clone()) } else { func = Some(head[k + 1].clone()) }
            k += 2;
        } else {
            rest.push(head[k].clone());
            k += 1;
        }
    }
    std::env::set_var("CCACHE", "0");
    std::env::set_var("C2TRACE_REMOTE", "0");
    let more: Vec<String> = more.iter().map(|m| abspath(m)).collect();
    if sub == "asm" {
        if rest.len() != 1 {
            eprintln!("{}", DOC);
            return 1;
        }
        let d = match &outdir {
            Some(o) => abspath(o),
            None => crate::mkdtemp(&std::env::temp_dir(), "c2ltcg_"),
        };
        let _ = std::fs::create_dir_all(&d);
        let d = Path::new(&d);
        let mut cl: Vec<String> = vec!["/nologo".into(), "/c".into(), "/O2".into()];
        cl.extend(tail.iter().skip(1).cloned());
        let mut srcs = vec![abspath(&rest[0])];
        srcs.extend(more.iter().cloned());
        let (rc, text, dll) = build(&srcs, &cl, d, &exports, false, &[], None, true);
        let dll = match dll {
            Some(x) => x,
            None => {
                crate::driver::write_out(&text);
                return rc;
            }
        };
        let (mp, asm) = (d.join("ltcg.map"), d.join("ltcg.asm"));
        if outdir.is_some() {
            write_listing(&dll, &mp, &asm, Some(d));
        }
        let mut lst = univ(&latin1(&std::fs::read(&asm).unwrap_or_default()));
        if let Some(f) = &func {
            match c2core::listing::listing_proc(&lst, f) {
                Ok((i, j)) => {
                    let e = lst[j..].find('\n').map(|x| j + x + 1).unwrap_or_else(|| die("ValueError: substring not found"));
                    lst = lst[i..e].to_string();
                }
                Err(m) => {
                    eprintln!("KeyError: '{}'", m);
                    return 1;
                }
            }
        }
        crate::driver::write_out(&lst);
        if outdir.is_some() {
            println!("# kept {} (ltcg.map, ltcg.asm, <function>.s)", d.display());
        }
        return 0;
    }
    std::env::set_var("C2LTCG_WITH", more.join(","));
    std::env::set_var("C2LTCG_EXPORT", exports.join(","));
    let x64b = x64();
    // the subcommand: this binary's own command of that tool (a child process that sees C2LTCG_*)
    let mut cmd: Vec<String> = match sub.as_str() {
        "raw" => {
            let mut v = vec!["c2trace".to_string()];
            v.extend(rest.iter().cloned());
            v.extend(tail.iter().skip(1).cloned());
            v
        }
        "regs" | "scratch" if x64b => {
            if !rest.iter().any(|a| a == "--func" || a.starts_with("--func=")) {
                die(&format!("c2ltcg {}: on x64 this is c2ncol.py's NColor report, which needs --func F", sub));
            }
            vec!["c2ncol".to_string()]
        }
        "regs" | "scratch" | "il" => vec!["c2trace".to_string(), sub.clone()],
        _ => vec![sub.clone()],          // regmap, tsweep, rwsweep, helpersweep
    };
    if sub != "raw" {
        cmd.extend(rest.iter().cloned());
        cmd.extend(tail.iter().cloned());
    }
    let exe = std::env::current_exe().unwrap();
    match std::process::Command::new(exe).args(&cmd).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => die(&format!("c2ltcg {}: {}", sub, e)),
    }
}
