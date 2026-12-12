//! tools/c2trace.py itself: the traced compile (run_trace: hooks, c2force decision points, the trace config, the
//! compile cache, the remote compile client, cl), `install` (the c2.dll entry-point cave patch and c2trace.dll),
//! the raw trace command and its decoder, and the subcommand dispatch.
//!
//!   c2scope c2trace install                      patch the traced toolchain copy's c2.dll, put c2trace.dll beside it
//!   c2scope c2trace il <src> --func S [--at P,P] [--grep RE | --count RE] [--plain] [-- <cl args>]   (c2il)
//!   c2scope c2trace il <src> --func S --diff PASS_A,PASS_B [--addr] [-- <cl args>]
//!   c2scope c2trace regs|merges|scratch|slots|loopheads|regmap ..   the subcommands (their own ports)
//!   c2scope c2trace [options] <src.c> [-- <extra cl args>]
//!     -H, --hook NAME[+0xOFF][=SPEC,..][/xSPEC,..]  (repeatable)   --exit   --max N   --raw   --keep DIR   --func S
//!
//! Every option of tools/c2trace.py, the same config text, cache keys, log and output. `C2TRACE_TC=DIR` (Rust only)
//! names the traced toolchain copy instead of work/toolchain/c2-<build>-trace (a test copy).

use crate::ccache::{self, abspath, Extra};
use crate::pyjson::{self, J};
use c2core::c2build::{self, tcpath, Row};
use c2core::capstone::{Disassembler, CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET};
use c2core::image::Image;
use c2core::{die, func_pat, Build};
use regex::Regex;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const LOGCAP_RC: i32 = 0xc2;
pub const DEFAULT_HOOKS14: &[&str] = &["@Color@4=s1,s2", "@Spillcosts@12=s1,s2,s3"];
pub const SCRATCH_KEYS: &[&str] = &["tmp", "leaf", "regmap", "regavail", "conflicts", "regsym", "next", "list"];
pub const SCHED_KEYS: &[&str] = &["ready", "entry", "exit", "lex", "unit", "fl"];
pub const SCHED2_KEYS: &[&str] = &["bad", "badkind", "speed", "last", "unitloc", "busy", "busyloc", "busyloc2"];
pub const SLOT_KEYS: &[&str] = &["nelem", "num2sym", "lod", "colours", "ncolours", "func", "cap", "flags", "alloca", "nohome",
                                 "cookie", "gscopy", "overlays"];
pub const SLOT64_KEYS: &[&str] = &["this", "tfunc", "tovl", "tnohome", "tmod", "modgs", "cap", "cookie", "flags", "gscopy",
                                   "shadow", "nelem", "lod", "colours", "ncolours", "nparams", "num2sym", "sssr", "skind",
                                   "stnum", "stoff", "ssize", "sacode", "sfl6", "nnext"];
pub const FLOW_POINTS: &[(&str, i64)] = &[("tail", 1), ("walk", 2), ("size", 3), ("copy", 4), ("move", 5), ("jcchead", 6),
                                          ("dohead", 7), ("ftail", 8), ("cross", 9)];
pub const INLINE_POINTS: &[(&str, i64)] = &[("top", 1), ("sict", 2), ("icgd", 3), ("cc", 4), ("nodeat", 5)];

/// FORCE14: the 14.00.50727.762 c2force decision points (c2trace.py).
fn force14() -> Value {
    json!({
        "reg": {"at": "10b14e1a", "gr": "s8", "best": ["ebx", "s4"], "regavail": "10d0f9f0"},
        "slot": {"at": "10beb703", "nelem": "10d0faac", "num2sym": "10d0faa4", "lod": "10d0faa0", "colours": "10d0fa9c",
                 "ncolours": "10d0fa98", "func": "10d0d700", "cap": "48", "flags": "ac", "alloca": "100",
                 "nohome": "52", "cookie": "5c", "gscopy": "1", "overlays": "10d0dd38",
                 "colour": "10beb38d", "nparams": "10d0faa8", "step": "s11",
                 "elem": {"at": "10beb766", "sym": "s2", "ret": "s1", "npar": "eax"}},
        "sched": {"pick": "10c72378", "region": "10c720f6", "ready": "10d0fb78", "entry": "10d0fb5c", "exit": "10d0fb58",
                  "lex": "3a", "unit": "3e", "fl": "40",
                  "bad": "10c60150", "badkind": "0", "speed": "10d0d71c", "last": "0", "unitloc": "esi",
                  "busy": "10d0f810", "busyloc": "ebx", "busyloc2": "-"},
        "flow": {"tail": ["10b307e0", -1, "ecx", "edx", "-"], "walk": ["10b30a1f", -1, "s9", "-", "-"],
                 "size": ["10b30b6a", -1, "ebp", "ebx", "-"], "copy": ["10b31866", -1, "edi", "eax", "s4"],
                 "move": ["10b319b0", 4, "eax", "edi", "-"], "jcchead": ["10b2eb00", 16, "s1", "-", "-"],
                 "dohead": ["10b31050", 8, "s1", "s2", "-"], "ftail": ["10b2e1b0", 12, "s1", "-", "-"],
                 "cross": ["10b2e700", 4, "s1", "-", "-"]},
        "swap": {"at": "10bb6637", "tup": "ebp", "pre": "10bb6628", "fpcls": "5000"},
        "spill": {"at": "10b115b2", "web": "eax"},
        "fpreg": {"at": "10b115b2", "web": "eax", "cls": "s3", "clsbase": "0"},
        "scratch": {"at": "10bda895", "tmp": "ebp", "leaf": "s10", "regmap": "10d0fd10", "regavail": "10d0f9f0",
                    "conflicts": "10d0fba0", "regsym": "10d09f70", "next": "10d0f854", "list": "10d0cfd0"},
        "inline": {"top": "10b69110", "sict": "10b69e90", "icgd": "10b6a040", "cc": "10b69860", "cand": "edi",
                   "node": "88", "nfl": "50"}
    })
}

fn hx(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x").trim_start_matches("0X"), 16)
        .unwrap_or_else(|_| die(&format!("invalid literal for int() with base 16: '{}'", s)))
}

fn vs(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        x => x.to_string(),
    }
}

/// The selected build's c2trace.py module constants.
pub struct Ctx {
    pub b: Build,
    pub trace: PathBuf,
    pub tbin: PathBuf,
    pub orig_c2: PathBuf,
    pub cave_rva: u64,
    pub text_vsize: u64,
    pub entry_rva: u64,
    pub iat: u64,
    pub file_delta: u64,
    pub nsec: u64,
    pub loadlib_w: bool,
    pub loadlib_exw: bool,
    pub default_hooks: Vec<String>,
}

impl Ctx {
    pub fn new() -> Ctx {
        let b = Build::select(None);
        let root = c2build::root();
        let mut c = Ctx {
            trace: root.join("work").join("toolchain").join("vs2005-trace"),
            tbin: PathBuf::new(),
            orig_c2: root.join("Bin").join("c2.dll"),
            cave_rva: 0x1D7BB0, text_vsize: 0x1D6BAB, entry_rva: 0x1D706D, iat: 0x1D8028, file_delta: 0, nsec: 5,
            loadlib_w: false, loadlib_exw: false,
            default_hooks: DEFAULT_HOOKS14.iter().map(|s| s.to_string()).collect(),
            b,
        };
        if let Some(t) = std::env::var_os("C2TRACE_TC").filter(|v| !v.is_empty()) {
            c.trace = PathBuf::from(t);
        }
        if c.b.table.is_some() {
            c.trace = c2build::toolchain(&c.b.name, true);
            c.orig_c2 = c2build::orig_c2(&c.b.name);
            let p = c.b.get("patch").cloned().unwrap_or(Value::Null);
            let g = |k: &str| p.get(k).map(vs).unwrap_or_default();
            c.cave_rva = hx(&g("cave_rva"));
            c.text_vsize = hx(&g("text_vsize"));
            c.entry_rva = hx(&g("entry_rva"));
            c.iat = hx(&g("iat_loadlibrarya"));
            // int(x, 16) may be negative (13.00.9044: "-1000"): kept as two's complement, subtracted wrapping
            c.file_delta = p.get("file_delta").map(|v| { let s = vs(v); match s.trim().strip_prefix('-') { Some(n) => hx(n).wrapping_neg(), None => hx(&s) } }).unwrap_or(0);
            c.nsec = p.get("nsec").and_then(|v| v.as_u64()).unwrap_or(5);
            c.loadlib_w = p.get("loadlib").and_then(|v| v.as_str()) == Some("w");
            c.loadlib_exw = p.get("loadlib").and_then(|v| v.as_str()) == Some("exw");
            c.default_hooks = c2build::hook_list(&c.b, "default", DEFAULT_HOOKS14);
        }
        c.tbin = tcpath(&c.trace, &["VC", "Bin"]);
        c
    }

    /// force_point(kind)
    pub fn force_point(&self, kind: &str) -> Option<Value> {
        let t = if self.b.table.is_some() { self.b.get("force").cloned().unwrap_or(Value::Null) } else { force14() };
        t.get(kind).cloned().filter(|v| !v.is_null())
    }

    /// curfunc_va
    pub fn curfunc_va(&self) -> String {
        if self.b.table.is_some() {
            self.b.get("globals").and_then(|g| g.get("_CurFunc")).map(vs).unwrap_or_else(|| "10d123ac".into())
        } else {
            "10d123ac".into()
        }
    }

    pub fn x64(&self) -> bool {
        self.b.get("arch").and_then(|v| v.as_str()) == Some("x64")
    }
}

impl Default for Ctx {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------- install

pub fn cave(c: &Ctx) -> Vec<u8> {
    let cv = c.cave_rva as i64;
    let ex = c.loadlib_exw;
    let n: i64 = 0x21 + if ex { 4 } else { 0 };
    let mut code: Vec<u8> = vec![0x83, 0x7c, 0x24, 0x08, 0x01, 0x75, (n - 0xc) as u8, 0x60, 0xe8, 0, 0, 0, 0, 0x5b];
    if ex {
        code.extend([0x6a, 0x00, 0x6a, 0x00]);
    }
    code.extend([0x8d, 0x83]);
    code.extend((((cv + n) - (cv + 0xd)) as i32).to_le_bytes());
    code.push(0x50);
    code.extend([0xff, 0x93]);
    code.extend(((c.iat as i64 - (cv + 0xd)) as i32).to_le_bytes());
    code.push(0x61);
    code.push(0xe9);
    code.extend(((c.entry_rva as i64 - (cv + n)) as i32).to_le_bytes());
    assert_eq!(code.len() as i64, n);
    if c.loadlib_w || ex {
        for u in "c2trace.dll\0".encode_utf16() {
            code.extend(u.to_le_bytes());
        }
        assert!(code.len() <= 0x40);
        return code;
    }
    code.extend(b"c2trace.dll\0");
    code
}

/// pefile's generate_checksum
pub fn pe_checksum(d: &[u8], opt: usize) -> u32 {
    let ck_off = opt + 0x40;
    let rem = d.len() % 4;
    let dlen = d.len() + if rem != 0 { 4 - rem } else { 0 };
    let mut sum: u64 = 0;
    for i in 0..dlen / 4 {
        if i == ck_off / 4 {
            continue;
        }
        let mut w = [0u8; 4];
        let e = (i * 4 + 4).min(d.len());
        w[..e - i * 4].copy_from_slice(&d[i * 4..e]);
        sum += u32::from_le_bytes(w) as u64;
        if sum >= 1 << 32 {
            sum = (sum & 0xffff_ffff) + (sum >> 32);
        }
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum += sum >> 16;
    sum &= 0xffff;
    (sum + d.len() as u64) as u32
}

pub fn patch_c2(c: &Ctx, data: &[u8]) -> Vec<u8> {
    use c2core::pe::{u16_le, u32_le};
    let mut d = data.to_vec();
    let lfanew = u32_le(&d, 0x3c) as usize;
    let opt = lfanew + 24;
    let nsec = u16_le(&d, lfanew + 6) as u64;
    let shdr = opt + u16_le(&d, lfanew + 20) as usize;
    if &d[shdr..shdr + 5] != b".text" || nsec != c.nsec {
        die("AssertionError");
    }
    if u32_le(&d, opt + 16) as u64 != c.entry_rva {
        let v = c.b.get("version").map(vs).unwrap_or_else(|| "50727.762".into());
        die(&format!("AssertionError: c2.dll is not the pristine {} build", v));
    }
    if u32_le(&d, shdr + 8) as u64 != c.text_vsize {
        die("AssertionError");
    }
    let co = c.cave_rva.wrapping_sub(c.file_delta) as usize;
    if d[co..co + 0x40].iter().any(|&x| x != 0) {
        die("AssertionError");
    }
    let cv = cave(c);
    d[co..co + cv.len()].copy_from_slice(&cv);
    d[opt + 16..opt + 20].copy_from_slice(&(c.cave_rva as u32).to_le_bytes());
    d[shdr + 8..shdr + 12].copy_from_slice(&((c.cave_rva + 0x40 - 0x1000) as u32).to_le_bytes());
    let ck = pe_checksum(&d, opt);
    d[opt + 64..opt + 68].copy_from_slice(&ck.to_le_bytes());
    d
}

/// _replace: write a file by rename.
fn replace_file(path: &Path, data: &[u8]) {
    let tmp = PathBuf::from(format!("{}.new{}", path.display(), std::process::id()));
    std::fs::write(&tmp, data).unwrap_or_else(|e| die(&format!("{}: {}", tmp.display(), e)));
    std::fs::rename(&tmp, path).unwrap_or_else(|e| die(&format!("{}: {}", path.display(), e)));
}

/// The Rust c2trace.dll to install: C2TRACE_DLL, else tools/c2rs/target-dll/i686-pc-windows-msvc/release/c2trace.dll,
/// built first (cargo, i686 target) when it is missing.
fn tracer_dll() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("C2TRACE_DLL").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    let rs = c2build::root().join("tools").join("c2rs");
    let tdir = rs.join("target-dll");
    let out = tdir.join("i686-pc-windows-msvc").join("release").join("c2trace.dll");
    if out.is_file() {
        return Ok(out);
    }
    let mut cmd = std::process::Command::new("cargo");
    cmd.args(["build", "--release", "--target", "i686-pc-windows-msvc", "--manifest-path"])
        .arg(rs.join("crates").join("c2trace_dll").join("Cargo.toml")).env("CARGO_TARGET_DIR", &tdir);
    let r = cmd.output().map_err(|e| format!("cargo: {}", e))?;
    if !r.status.success() || !out.is_file() {
        return Err(format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr)));
    }
    Ok(out)
}

pub fn install(c: &Ctx) -> i32 {
    if !c.trace.is_dir() {
        die(&format!("missing {}: cp -RL work/toolchain/vs2005 work/toolchain/vs2005-trace", c.trace.display()));
    }
    let orig = std::fs::read(&c.orig_c2).unwrap_or_else(|e| die(&format!("{}: {}", c.orig_c2.display(), e)));
    if c.b.table.is_some() && Some(c2core::hash::sha256_hex(&orig)) != c.b.get("c2_sha256").and_then(|v| v.as_str()).map(String::from) {
        die(&format!("{} is not c2.dll {}", c.orig_c2.display(), c.b.get("version").map(vs).unwrap_or_default()));
    }
    replace_file(&c.tbin.join("c2.dll"), &patch_c2(c, &orig));
    let dll = tracer_dll().unwrap_or_else(|e| die(&e));
    replace_file(&c.tbin.join("c2trace.dll"), &std::fs::read(&dll).unwrap_or_else(|e| die(&format!("{}: {}", dll.display(), e))));
    println!("patched {} (entry -> cave at rva {:x}), built {}", c.tbin.join("c2.dll").display(), c.cave_rva,
             c.tbin.join("c2trace.dll").display());
    let hook = c2build::root().join("work").join("c2trace-post-install");
    if hook.is_file() {
        let cmd = std::fs::read_to_string(&hook).unwrap_or_default().trim().to_string();
        if !cmd.is_empty() {
            println!("running {}: {}", hook.display(), cmd);
            let _ = std::process::Command::new("cmd").args(["/C", &cmd]).current_dir(c2build::root()).status();
        }
    }
    0
}

// ---------------------------------------------------------------- remote compile clients

fn remote_clients() -> Vec<(String, Vec<String>)> {
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
    let path = Path::new(&home).join(".config").join("c2trace-remote");
    let mut out = vec![];
    if let Ok(t) = std::fs::read_to_string(path) {
        for line in t.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if !parts.is_empty() && !parts[0].starts_with('#') {
                let p = parts[0].strip_prefix("~").map(|r| format!("{}{}", home, r)).unwrap_or_else(|| parts[0].to_string());
                out.push((p, parts[1..].iter().map(|s| s.to_string()).collect()));
            }
        }
    }
    out
}

pub fn remote_configured() -> bool {
    match std::env::var("C2TRACE_REMOTE") {
        Ok(v) if v == "0" => false,
        Ok(v) if !v.is_empty() => true,
        _ => !remote_clients().is_empty(),
    }
}

/// c2trace.local_refused: the release never refuses.
pub fn local_refused() -> bool {
    false
}

static REMOTE_SAID: Mutex<bool> = Mutex::new(false);
static FPDUMP_SAID: Mutex<bool> = Mutex::new(false);
static KEEP_SAID: Mutex<bool> = Mutex::new(false);

/// STATS: compiles, cached, seconds
pub static STATS: Mutex<(u64, u64, f64)> = Mutex::new((0, 0, 0.0));

fn run_remote(c: &Ctx, args: &[String], cfg: &str, log: &str) -> Option<(i32, String)> {
    if std::env::var("C2TRACE_REMOTE").map(|v| v == "0").unwrap_or(false) {
        return None;
    }
    if args.iter().any(|a| a == "/Zi" || a == "/ZI" || a == "/Z7") || args.iter().any(|a| a.chars().take(3).collect::<String>().to_uppercase() == "/GL") {
        return None;
    }
    let clients = match std::env::var("C2TRACE_REMOTE") {
        Ok(v) if !v.is_empty() => vec![(v, vec![])],
        _ => remote_clients(),
    };
    for (client, builds) in clients {
        if !Path::new(&client).is_file() || (!builds.is_empty() && !builds.iter().any(|b| c.b.name.starts_with(b.as_str()))) {
            continue;
        }
        if let Some(r) = run_remote_client(c, &client, args, cfg, log) {
            return Some(r);
        }
    }
    None
}

/// A client is a Python script (`sys.executable client ...` in c2trace.py): run with PYTHON, else `python`.
fn run_remote_client(c: &Ctx, client: &str, args: &[String], cfg: &str, log: &str) -> Option<(i32, String)> {
    let drive = Regex::new(r"^[A-Za-z]:[\\/]").unwrap();
    let wp = |q: &str| if drive.is_match(q) { q.to_string() } else { format!("Z:{}", abspath(q).replace('/', "\\")) };
    let mut w = vec![];
    for a in args {
        let mut a = a.clone();
        let h3: String = a.chars().take(3).collect();
        let h2: String = a.chars().take(2).collect();
        if h3 == "/Fd" || h3 == "-Fd" {
            continue;
        }
        if (h2 == "/I" || h2 == "-I") && a.len() > 2 && !a[2..].starts_with('{') {
            a = format!("/I{}", wp(&a[2..]));
        } else if (h3 == "/Fa" || h3 == "/Fo") && a.len() > 3 {
            a = format!("{}{}", h3, wp(&a[3..]));
        } else if !a.starts_with(['/', '-']) || Path::new(&a).is_file() {
            a = wp(&a);
        }
        if a.starts_with("/E") && a != "/E" && a != "/EP" {
            a = format!("-{}", &a[1..]);
        }
        w.push(a);
    }
    let py = std::env::var("PYTHON").unwrap_or_else(|_| "python".into());
    let tc_name = c.trace.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut out = None;
    for attempt in 0..40 {
        let r = std::process::Command::new(&py).arg(client).args(&w)
            .env("MB_RC_TC", &tc_name).env("MB_RC_TRACE_CFG", cfg).env("MB_RC_TRACE_LOG", log)
            .stdin(std::process::Stdio::null()).output().ok()?;
        let rc = r.status.code().unwrap_or(-1);
        let text = univ(&format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr)));
        out = Some((rc, text));
        if rc != 75 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs_f64(0.5 + 0.1 * attempt as f64));
    }
    let (rc, text) = out?;
    if rc == 75 || rc == 76 || (!Path::new(log).exists() && rc == 0) {
        if std::env::var_os("C2TRACE_REMOTE_DEBUG").is_some() {
            let t: String = text.chars().rev().take(1500).collect::<Vec<_>>().into_iter().rev().collect();
            eprint!("c2trace: remote compile declined ({}), compiling here\n{}", rc, t);
        }
        return None;
    }
    let mut s = REMOTE_SAID.lock().unwrap();
    if !*s {
        *s = true;
        eprintln!("c2trace: traced compiles run on the remote compile server ({}); C2TRACE_REMOTE=0 keeps them local",
                  Path::new(client).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default());
    }
    Some((rc, text))
}

// ---------------------------------------------------------------- hooks

/// A parsed hook (parse_hook's dict) plus the c2force attachments run_trace gives the decision points.
#[derive(Clone, Debug)]
pub struct Hook {
    pub va: u64,
    pub name: String,
    pub entry: bool,
    pub fn_row: Row,
    pub e: Vec<String>,
    pub x: Vec<String>,
    /// force, fslot, fcolour, fcelem, ffp, fflow, finl, fsp, fgr, fswap, fscratch, fsched
    pub att: Vec<(String, Value)>,
}

impl Hook {
    pub fn at(&self, k: &str) -> Option<&Value> {
        self.att.iter().find(|(a, _)| a == k).map(|(_, v)| v)
    }
    pub fn set(&mut self, k: &str, v: Value) {
        self.att.retain(|(a, _)| a != k);
        self.att.push((k.into(), v));
    }

    /// The hook as the Python dict json.dumps would give it (va, name, entry, fn, e, x).
    pub fn to_j(&self) -> J {
        let mut f = J::obj();
        f.set("va", J::Int(self.fn_row.va as i64));
        f.set("size", J::Int(self.fn_row.size as i64));
        f.set("symbol", J::Str(self.fn_row.symbol.clone()));
        f.set("flags", J::Str(self.fn_row.flags.clone()));
        if let Some(p) = &self.fn_row.pdb {
            f.set("pdb", J::Str(p.clone()));
        }
        let mut o = J::obj();
        o.set("va", J::Int(self.va as i64));
        o.set("name", J::Str(self.name.clone()));
        o.set("entry", J::Bool(self.entry));
        o.set("fn", f);
        o.set("e", J::List(self.e.iter().cloned().map(J::Str).collect()));
        o.set("x", J::List(self.x.iter().cloned().map(J::Str).collect()));
        o
    }
}

fn cs32() -> &'static Disassembler {
    static D: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let p = *D.get_or_init(|| Box::into_raw(Box::new(Disassembler::new(false).unwrap_or_else(|e| die(&e)))) as usize);
    unsafe { &*(p as *const Disassembler) }
}

pub fn containing(c: &Ctx, img: &Image, va: u64) -> Option<Row> {
    img.containing(va, &c.b, c.text_vsize)
}

/// steal_len: (length, [(len, kind, cc, target rva)])
pub fn steal_len(c: &Ctx, img: &Image, va: u64) -> (usize, Vec<(u16, u8, u8, u64)>) {
    let mut n = 0usize;
    let mut ins = vec![];
    for i in cs32().disasm_all(&img.read(va, 32), va) {
        let g = |x: u8| i.groups.contains(&x);
        if g(CS_GRP_RET) || g(CS_GRP_INT) || ((g(CS_GRP_JUMP) || g(CS_GRP_CALL)) && i.imm0.is_none())
            || ["jecxz", "jcxz", "loop", "loope", "loopne"].contains(&i.mnemonic.as_str()) {
            die(&format!("{:08x}: cannot displace {} {} from the hooked prologue", i.address, i.mnemonic, i.op_str));
        }
        let (kind, cc) = if g(CS_GRP_CALL) {
            (3u8, 0u8)
        } else if i.mnemonic == "jmp" {
            (2, 0)
        } else if g(CS_GRP_JUMP) {
            let b0 = i.bytes[0];
            (1, if (0x70..=0x7f).contains(&b0) { b0 - 0x70 } else { i.bytes[1].wrapping_sub(0x80) })
        } else {
            (0, 0)
        };
        let tgt = if kind != 0 { (i.imm0.unwrap() as u64).wrapping_sub(img.base) } else { 0 };
        ins.push((i.size, kind, cc, tgt));
        n += i.size as usize;
        if n >= 5 || kind == 2 {
            break;
        }
    }
    if n < 5 {
        die(&format!("{:08x}: function too short to hook", va));
    }
    if let Some(row) = containing(c, img, va) {
        if row.va + row.size < va + n as u64 {
            die(&format!("{:08x}: the 5-byte detour would run past the end of {}", va, row.symbol));
        }
        for i in cs32().disasm_all(&img.read(row.va, row.size as usize), row.va) {
            if i.groups.contains(&CS_GRP_JUMP) {
                if let Some(t) = i.ops.first().filter(|o| o.0 == 2).map(|o| o.1 as u64) {
                    if va < t && t < va + n as u64 {
                        die(&format!("{:08x} branches into the hooked prologue of {:08x}", i.address, va));
                    }
                }
            }
        }
    }
    (n, ins)
}

/// Python int(off, 0) for a hook's +OFF.
fn int0(s: &str) -> u64 {
    c2core::bincmd::py_int0(s).unwrap_or_else(|| die(&format!("invalid literal for int() with base 0: '{}'", s))) as u64
}

pub fn parse_hook(c: &Ctx, img: &Image, text: &str) -> Hook {
    let (text, xspecs) = text.split_once("/x").unwrap_or((text, ""));
    let (name, specs) = text.split_once('=').unwrap_or((text, ""));
    let (base, off) = name.split_once('+').unwrap_or((name, ""));
    let mut va = match crate::py_hex(base) {
        Some(v) => v as u64,
        None => match img.func(base) {
            Some(r) => r.va,
            None => die(&format!("no c2 function {}", base)),
        },
    };
    if !off.is_empty() {
        va += int0(off);
    }
    let f = containing(c, img, va).unwrap_or_else(|| die(&format!("{:08x} is not inside a known c2 function", va)));
    let mut entry = f.va == va;
    let sym = if entry { f.symbol.clone() } else { format!("{}+0x{:x}", f.symbol, va - f.va) };
    let loose = f.flags == "probe" || f.flags == "address";
    if loose {
        entry = f.flags == "address" && !xspecs.is_empty();
    }
    if !xspecs.is_empty() && !entry {
        die(&format!("{}: exit specs need a function-entry hook", sym));
    }
    if !entry && !loose {
        let ok = cs32().disasm_all(&img.read(f.va, f.size as usize), f.va).iter().any(|i| i.address == va);
        if !ok {
            die(&format!("{} ({:08x}) is not an instruction boundary", sym, va));
        }
    }
    Hook { va, name: sym, entry, fn_row: f, e: specs.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
           x: xspecs.split(',').filter(|s| !s.is_empty()).map(String::from).collect(), att: vec![] }
}

/// decode(log, hooks, raw)
pub fn decode(log: &str, hooks: &[Hook], raw: bool) -> String {
    if raw {
        return log.to_string();
    }
    let mut out: Vec<String> = vec![];
    for ln in py_splitlines(log) {
        if ln.starts_with('#') || ln.starts_with("T ") || !ln.contains('|') {
            out.push(ln.to_string());
            continue;
        }
        let (head, rest) = ln.split_once('|').unwrap();
        let f: Vec<&str> = head.split_whitespace().collect();
        let h = &hooks[f[3].parse::<usize>().unwrap_or_else(|_| die("ValueError"))];
        let vals = crate::split(rest);
        let ind = "  ".repeat(f[2].parse::<usize>().unwrap_or(0));
        if f[0] == "E" {
            let reg = |k: usize| f.get(4 + k).copied().unwrap_or("");
            let sp: Vec<String> = h.e.iter().zip(vals.iter()).map(|(s, v)| format!("{}={}", s, v)).collect();
            let sp = sp.join(" ");
            out.push(format!("{:>5} {}> {}  ecx={} edx={} eax={} esp={}{}", f[1], ind, h.name, reg(1), reg(2), reg(0), reg(7),
                             if sp.is_empty() { String::new() } else { format!("  {}", sp) }));
        } else {
            let sp: Vec<String> = h.x.iter().zip(vals.iter()).map(|(s, v)| format!("{}={}", s, v)).collect();
            let sp = sp.join(" ");
            out.push(format!("{:>5} {}< {}  eax={}{}", f[1], ind, h.name, f[4],
                             if sp.is_empty() { String::new() } else { format!("  {}", sp) }));
        }
    }
    out.join("\n") + "\n"
}

/// str.splitlines (\n, \r\n, \r, \v, \f, \x1c-\x1e, \x85,  ,  )
pub fn py_splitlines(s: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        let brk = matches!(ch, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if brk {
            out.push(&s[start..i]);
            let mut end = i + ch.len_utf8();
            if ch == '\r' {
                if let Some(&(_, '\n')) = it.peek() {
                    it.next();
                    end += 1;
                }
            }
            start = end;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// func_filter: the `func` lines of the trace config.
pub fn func_filter(pat: Option<&str>) -> Vec<String> {
    let p = match pat.filter(|s| !s.is_empty()) {
        Some(p) => func_pat(p),
        None => return vec![],
    };
    if p.is_empty() {
        return vec![];
    }
    Regex::new(r"\?A0x[0-9a-fA-F]+@").unwrap().split(&p).filter(|x| !x.is_empty() && !x.chars().all(crate::py_space))
        .take(4).map(String::from).collect()
}

/// The tool's own --func (before any `--`): ARGV_FUNC. Set once by the command line.
pub static ARGV_FUNC: Mutex<Option<String>> = Mutex::new(None);

pub fn argv_func(argv: &[String]) -> Option<String> {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    for k in 0..end {
        if argv[k] == "--func" && k + 1 < end {
            return Some(argv[k + 1].clone());
        }
        if let Some(v) = argv[k].strip_prefix("--func=") {
            return Some(v.to_string());
        }
    }
    None
}

/// force_file(force): the directive file c2trace.dll reads (env C2FORCE), joined with C2FORCE_MORE.
/// `force`: None = env C2FORCE; Some("") = none; Some(path).
pub fn force_file(force: Option<&str>) -> Option<String> {
    let p = match force {
        None => std::env::var("C2FORCE").ok().filter(|s| !s.is_empty()),
        Some(f) => Some(f.to_string()).filter(|s| !s.is_empty()),
    };
    if let Some(m) = std::env::var("C2FORCE_MORE").ok().filter(|m| !m.is_empty() && Path::new(m).is_file()) {
        let rd = |q: &str| std::fs::read(q).map(|b| b.iter().map(|&c| c as char).collect::<String>().replace("\r\n", "\n")).unwrap_or_default();
        let text = format!("{}\n{}", p.as_deref().map(rd).unwrap_or_default().trim_end_matches('\n'), rd(&m));
        let path = std::env::temp_dir().join(format!("c2force_more_{}.txt", &c2core::hash::sha256_hex(text.as_bytes())[..16]));
        if !path.exists() {
            let tmp = format!("{}.{}", path.display(), std::process::id());
            let _ = std::fs::write(&tmp, text.replace('\n', "\r\n"));
            let _ = std::fs::rename(&tmp, &path);
        }
        return Some(path.to_string_lossy().into_owned());
    }
    p.map(|x| abspath(&x))
}

/// write_cfg: the trace config text (with "\n"; written to disk as Python's text mode does, "\r\n").
pub fn cfg_text(c: &Ctx, img: &Image, hooks: &[Hook], maxn: Option<i64>, exit_all: bool, func: Option<&str>, forced: bool) -> String {
    use std::fmt::Write as _;
    let func = match func {
        Some(f) => Some(f.to_string()).filter(|s| !s.is_empty()),
        None => match std::env::var("C2TRACE_FUNC") {
            Ok(v) => Some(v),
            Err(_) => ARGV_FUNC.lock().unwrap().clone(),
        }.filter(|s| !s.is_empty()),
    };
    let mut f = String::new();
    if let Some(m) = maxn {
        let _ = writeln!(f, "max {}", m);
    }
    let ff = func_filter(func.as_deref());
    if !ff.is_empty() {
        let _ = writeln!(f, "set curfunc {}", c.curfunc_va());
        for x in &ff {
            let _ = writeln!(f, "func {}", x);
        }
    } else if forced && !c.x64() {
        let _ = writeln!(f, "set curfunc {}", c.curfunc_va());
    }
    let dll = |k: &str, d: &str| c.b.get("dll").and_then(|v| v.get(k)).map(vs).unwrap_or_else(|| d.to_string());
    let env = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
    let pint = |s: &str| s.trim().parse::<i64>().unwrap_or_else(|_| die(&format!("invalid literal for int() with base 10: '{}'", s)));
    if let Some(v) = env("C2TRACE_ILMAX") {
        let _ = writeln!(f, "ilmax {}", pint(&v));
    }
    if let Some(v) = env("C2TRACE_ILPAS") {
        let _ = writeln!(f, "set ilpas {}", if v != "1" { v } else { dll("ilpas_off", "1c") });
    }
    if let Some(v) = env("C2TRACE_ILRAW") {
        let _ = writeln!(f, "set ilraw {:x}", pint(&v));
    }
    if let Some(v) = env("C2TRACE_ILSYMW") {
        let _ = writeln!(f, "set ilsymw {:x}", pint(&v));
    }
    if let Some(v) = env("C2TRACE_ILNUM") {
        let _ = writeln!(f, "set ilnum {}", if v != "1" { v } else { dll("ilnum_off", "28") });
    }
    if let Some(t) = &c.b.table {
        let _ = writeln!(f, "set base {}", t.get("image_base").map(vs).unwrap_or_else(|| "None".into()));
        for (pre, key) in [("set", "dll"), ("op", "opnames"), ("kind", "kinds")] {
            if let Some(o) = t.get(key).and_then(|v| v.as_object()) {
                let mut kv: Vec<(&String, &Value)> = o.iter().collect();
                kv.sort_by(|a, b| a.0.cmp(b.0));
                for (k, v) in kv {
                    let _ = writeln!(f, "{} {} {}", pre, k, vs(v));
                }
            }
        }
    }
    let s = |v: &Value, k: &str| v.get(k).map(vs).unwrap_or_default();
    for (k, h) in hooks.iter().enumerate() {
        let (n, ins) = steal_len(c, img, h.va);
        let _ = writeln!(f, "# {}\nhook {} {:x} {} {}", h.name, k, h.va - img.base, n, (h.entry && (exit_all || !h.x.is_empty())) as i32);
        if ins.iter().any(|t| t.1 != 0) {
            for t in &ins {
                let _ = writeln!(f, "i {} {} {} {:x}", t.0, t.1, t.2, t.3);
            }
        }
        for x in &h.e {
            let _ = writeln!(f, "e {}", x);
        }
        for x in &h.x {
            let _ = writeln!(f, "x {}", x);
        }
        if let Some(fs) = h.at("fslot") {
            if fs.get("kind").and_then(|v| v.as_str()) == Some("stackpack") {
                let _ = writeln!(f, "fslot64 {} {}", k, SLOT64_KEYS.iter().map(|x| s(fs, x)).collect::<Vec<_>>().join(" "));
            } else {
                let _ = writeln!(f, "fslot {} {}", k, SLOT_KEYS.iter().map(|x| s(fs, x)).collect::<Vec<_>>().join(" "));
            }
        }
        if let Some(fc) = h.at("fcolour") {
            if fc.get("kind").and_then(|v| v.as_str()) == Some("stackpack") {
                let _ = writeln!(f, "fcolour64 {} {}", k, s(fc, "cthis"));
            } else {
                let _ = writeln!(f, "fcolour {} {} {}", k, s(fc, "nparams"), s(fc, "step"));
            }
        }
        if let Some(e) = h.at("fcelem") {
            let _ = writeln!(f, "fcelem {} {} {} {}", k, s(e, "sym"), s(e, "ret"), s(e, "npar"));
        }
        if let Some(x) = h.at("ffp") {
            let cls = x.get("cls").filter(|v| truthy(v));
            let _ = writeln!(f, "ffp {} {}{}", k, s(x, "web"), match cls {
                Some(cl) => format!(" {} {}", vs(cl), x.get("clsbase").map(vs).unwrap_or_else(|| "0".into())),
                None => String::new(),
            });
        }
        if let Some(fl) = h.at("fflow") {
            let a = fl.as_array().unwrap();
            let locs: Vec<String> = a[2].as_array().unwrap().iter().map(vs).collect();
            let _ = writeln!(f, "fflow {} {} {} {}", k, vs(&a[0]), vs(&a[1]), locs.join(" "));
        }
        if let Some(fi) = h.at("finl") {
            let _ = writeln!(f, "finl {} {}", k, fi.as_array().unwrap().iter().map(vs).collect::<Vec<_>>().join(" "));
        }
        if let Some(x) = h.at("fsp") {
            let _ = writeln!(f, "fsp {} {}", k, s(x, "web"));
        }
        if let Some(x) = h.at("fgr") {
            let _ = writeln!(f, "fgr {} {} {} {}", k, s(x, "cursor"), s(x, "list"), s(x, "count"));
        }
        if let Some(x) = h.at("fswap") {
            let pre = x.get("pre").map(truthy).unwrap_or(false);
            let _ = writeln!(f, "fswap {} {} {} {}", k, s(x, "tup"), if pre { k as i64 + 1 } else { -1 },
                             x.get("fpcls").map(vs).unwrap_or_else(|| "4000".into()));
        }
        if let Some(x) = h.at("fscratch") {
            let _ = writeln!(f, "fscratch {} {}", k, SCRATCH_KEYS.iter().map(|y| s(x, y)).collect::<Vec<_>>().join(" "));
        }
        if let Some(x) = h.at("fsched") {
            let _ = writeln!(f, "fsched {} {} {}", k, k + 1, SCHED_KEYS.iter().map(|y| s(x, y)).collect::<Vec<_>>().join(" "));
            if x.get("bad").map(truthy).unwrap_or(false) {
                let _ = writeln!(f, "fsched2 {}", SCHED2_KEYS.iter().map(|y| s(x, y)).collect::<Vec<_>>().join(" "));
            }
        }
        if let Some(fp) = h.at("force") {
            if fp.get("kind").and_then(|v| v.as_str()) == Some("ncol") {
                let locs: Vec<String> = fp.get("locs").and_then(|v| v.as_array()).map(|a| a.iter().map(vs).collect()).unwrap_or_default();
                let fns: Vec<String> = ["ffo", "covered", "regattrib", "phys", "init"].iter().map(|y| s(fp, y)).collect();
                let tail = if fp.get("best").map(truthy).unwrap_or(false) && fp.get("nranges").map(truthy).unwrap_or(false) {
                    format!(" {} {}", s(fp, "best"), s(fp, "nranges"))
                } else {
                    String::new()
                };
                let _ = writeln!(f, "fpoint64 {} {} {}{}", k, locs.join(" "), fns.join(" "), tail);
                continue;
            }
            let best: Vec<String> = fp.get("best").and_then(|v| v.as_array()).map(|a| a.iter().map(vs).collect()).unwrap_or_default();
            let _ = writeln!(f, "fpoint {} {} {}", k, s(fp, "gr"), best.join(" "));
            if fp.get("regavail").map(truthy).unwrap_or(false) {
                let _ = writeln!(f, "set regavail {}", s(fp, "regavail"));
            }
        }
    }
    f
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// split_cl: (tool arguments, cl arguments)
pub fn split_cl(argv: &[String]) -> (Vec<String>, Vec<String>) {
    match argv.iter().position(|a| a == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv.to_vec(), vec![]),
    }
}

/// keep_path
pub fn keep_path(keep: &str) -> String {
    if Path::new(keep).is_absolute() || keep.starts_with(['/', '\\']) {
        return keep.to_string();
    }
    let ab = abspath(keep);
    let root = abspath(&c2build::root().to_string_lossy());
    let cwd = abspath(".");
    let sep = std::path::MAIN_SEPARATOR;
    if cwd == root && ab.starts_with(&format!("{}{}", root, sep)) && !ab.starts_with(&format!("{}{}work{}", root, sep, sep)) {
        let rel = &ab[root.len() + 1..];
        let nab = Path::new(&root).join("work").join("keep").join(rel).to_string_lossy().into_owned();
        let mut s = KEEP_SAID.lock().unwrap();
        if !*s {
            *s = true;
            eprintln!("c2trace: --keep {} is relative to the repository root: kept in {} instead", keep, nab);
        }
        return nab;
    }
    ab
}

/// _log_ended
pub fn log_ended(log: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = match std::fs::File::open(log) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let len = f.seek(SeekFrom::End(0)).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(4096)));
    let mut b = vec![];
    let _ = f.read_to_end(&mut b);
    b.windows(10).any(|w| w == b"# end seq ")
}

/// universal newlines (text-mode read)
fn univ(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// Python's open(path, errors="replace").read() on Windows: cp1252 with universal newlines.
pub fn read_cp1252(b: &[u8]) -> String {
    const HI: [u32; 32] = [0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152,
                           0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122,
                           0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178];
    let s: String = b.iter().map(|&c| if (0x80..0xa0).contains(&c) { char::from_u32(HI[(c - 0x80) as usize]).unwrap() } else { c as char }).collect();
    if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s }
}

pub struct TraceOut {
    pub img: Image,
    pub hooks: Vec<Hook>,
    pub rc: i32,
    pub out: String,
    pub text: String,
}

fn has_line(path: &str, re: &str) -> bool {
    Regex::new(re).unwrap().is_match(&std::fs::read(path).map(|b| b.iter().map(|&c| c as char).collect::<String>()).unwrap_or_default())
}

fn near(hooks: &[Hook], at: u64, d: u64) -> bool {
    hooks.iter().any(|h| (h.va as i64 - at as i64).unsigned_abs() < d)
}

/// run_trace(src, hook_texts, cl, maxn, keep, exit_all, quiet, func, force). `func`: None = C2TRACE_FUNC else the
/// tool's --func; Some("") = everything. `force`: None = env C2FORCE; Some("") = none.
#[allow(clippy::too_many_arguments)]
pub fn run_trace(c: &Ctx, src: &str, hook_texts: &[String], cl: &[String], maxn: Option<i64>, keep: Option<&str>,
                 exit_all: bool, quiet: bool, func: Option<&str>, force: Option<&str>) -> TraceOut {
    let src = abspath(src);
    if !Path::new(&src).is_file() {
        die(&format!("c2trace: {}: no such source file", src));
    }
    let keep = keep.map(keep_path);
    let tc2 = std::fs::read(c.tbin.join("c2.dll")).unwrap_or_default();
    if tc2 == std::fs::read(&c.orig_c2).unwrap_or_default() || !c.tbin.join("c2trace.dll").exists() {
        die("traced toolchain not installed: uv run tools/c2trace.py install");
    }
    let img = Image::open("c2", &c.b);
    let hooks: Vec<Hook> = hook_texts.iter().map(|h| parse_hook(c, &img, h)).collect();
    let ff = force_file(force);
    let mut fhooks = hooks.clone();
    if let Some(ffp) = &ff {
        let fp = c.force_point("reg").unwrap_or_else(|| die(&format!(
            "c2force: no register decision point for c2 {} (build table key \"force\"; docs/c2/c2force.md)", c.b.name)));
        let mut fh = parse_hook(c, &img, &vs(&fp["at"]));
        fh.set("force", fp.clone());
        fhooks.push(fh);
        if let Some(sp) = c.force_point("slot") {
            let mut sh = parse_hook(c, &img, &vs(&sp["at"]));
            sh.set("fslot", sp.clone());
            fhooks.push(sh);
            if sp.get("colour").map(truthy).unwrap_or(false) {
                let mut kh = parse_hook(c, &img, &vs(&sp["colour"]));
                kh.set("fcolour", sp.clone());
                fhooks.push(kh);
            }
            let ep = sp.get("elem").filter(|v| truthy(v));
            if let Some(ep) = ep {
                if !near(&hooks, hx(&vs(&ep["at"])), 5) {
                    let mut eh = parse_hook(c, &img, &vs(&ep["at"]));
                    eh.set("fcelem", ep.clone());
                    fhooks.push(eh);
                } else {
                    eprintln!("c2force: the colour-membership point {} overlaps a traced hook; csplit / cjoin are off in this compile",
                              vs(&ep["at"]));
                }
            }
        }
        if let Some(cp) = c.force_point("scratch") {
            let mut ch = parse_hook(c, &img, &vs(&cp["at"]));
            ch.set("fscratch", cp);
            fhooks.push(ch);
        }
        let xp = c.force_point("fpreg");
        let xcls = xp.as_ref().map(|x| x.get("cls").map(truthy).unwrap_or(false)).unwrap_or(false);
        if let Some(x) = &xp {
            if !xcls && !near(&hooks, hx(&vs(&x["at"])), 7) {
                let mut xh = parse_hook(c, &img, &vs(&x["at"]));
                xh.set("ffp", x.clone());
                fhooks.push(xh);
            }
        }
        if let Some(bp) = c.force_point("spill") {
            let at = hx(&vs(&bp["at"]));
            // which hook gets fsp (and ffp): an existing traced hook at the point (in hooks and fhooks), or a new one
            let same = hooks.iter().position(|h| h.va == at);
            let target: Option<usize> = if let Some(i) = same {
                fhooks[i].set("fsp", bp.clone());
                Some(i)
            } else if near(&hooks, at, 7) {
                eprintln!("c2force: the spill point {} overlaps a traced hook; spill directives are off in this compile", vs(&bp["at"]));
                None
            } else {
                let mut h = parse_hook(c, &img, &vs(&bp["at"]));
                h.set("fsp", bp.clone());
                fhooks.push(h);
                Some(fhooks.len() - 1)
            };
            if let (Some(t), Some(x)) = (target, &xp) {
                if xcls && hx(&vs(&x["at"])) == at {
                    fhooks[t].set("ffp", x.clone());
                }
            }
        }
        if let Some(gp) = c.force_point("riscify") {
            if has_line(ffp, r"(?m)^\s*riscify\s") {
                let at = hx(&vs(&gp["getreg"]));
                if let Some(i) = hooks.iter().position(|h| h.va == at) {
                    fhooks[i].set("fgr", gp.clone());
                } else {
                    let mut h = parse_hook(c, &img, &vs(&gp["getreg"]));
                    h.set("fgr", gp.clone());
                    fhooks.push(h);
                }
            }
        }
        if let Some(wp) = c.force_point("swap") {
            let pre = wp.get("pre").filter(|v| truthy(v)).map(vs);
            let clash = [vs(&wp["at"]), pre.clone().unwrap_or_else(|| vs(&wp["at"]))].iter().any(|x| near(&hooks, hx(x), 5));
            if clash {
                eprintln!("c2force: the swap point {} overlaps a traced hook; operand swaps are off in this compile", vs(&wp["at"]));
            } else {
                let mut wh = parse_hook(c, &img, &vs(&wp["at"]));
                wh.set("fswap", wp.clone());
                fhooks.push(wh);
                if let Some(p) = pre {
                    fhooks.push(parse_hook(c, &img, &p));
                }
            }
        }
        if let Some(lp) = c.force_point("flow") {
            for (nm, pt) in FLOW_POINTS {
                let at = match lp.get(*nm).filter(|v| truthy(v)) {
                    Some(a) => a.as_array().cloned().unwrap_or_default(),
                    None => continue,
                };
                if near(&hooks, hx(&vs(&at[0])), 7) {
                    eprintln!("c2force: the flow point {} ({}) overlaps a traced hook; it is off in this compile", nm, vs(&at[0]));
                    continue;
                }
                let mut lh = parse_hook(c, &img, &vs(&at[0]));
                lh.set("fflow", json!([pt, at[1], at[2..5.min(at.len())]]));
                fhooks.push(lh);
            }
        }
        if let Some(ip) = c.force_point("inline") {
            if has_line(ffp, r"(?m)^\s*inline(?:log)?\s") {
                let ats: Vec<(&str, i64, String)> = INLINE_POINTS.iter().filter_map(|(nm, pt)| {
                    ip.get(*nm).filter(|v| truthy(v)).map(|v| (*nm, *pt, vs(v)))
                }).collect();
                let clash: Vec<&str> = ats.iter().filter(|(_, _, at)| near(&hooks, hx(at), 7)).map(|(nm, _, _)| *nm).collect();
                if !clash.is_empty() {
                    eprintln!("c2force: the inline point(s) {} overlap a traced hook; inline lines are off in this compile", clash.join(", "));
                } else {
                    for (nm, pt, at) in &ats {
                        let mut ih = parse_hook(c, &img, at);
                        let g = |k: &str, d: &str| ip.get(k).map(vs).unwrap_or_else(|| d.to_string());
                        let loc = if *nm == "sict" { g("cand", "-") } else if *nm == "nodeat" { g("nodeloc", "-") } else { "-".into() };
                        let mut t = vec![json!(pt), json!(loc), json!(g("node", "0")), json!(g("nfl", "0"))];
                        if *nm == "sict" {
                            if let Some(l) = ip.get("layout").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
                                t.extend(l.iter().cloned());
                            }
                        }
                        ih.set("finl", Value::Array(t));
                        fhooks.push(ih);
                    }
                }
            }
        }
        if let Some(qp) = c.force_point("sched") {
            let mut qh = parse_hook(c, &img, &vs(&qp["pick"]));
            let rh = parse_hook(c, &img, &vs(&qp["region"]));
            qh.set("fsched", qp.clone());
            fhooks.push(qh);
            fhooks.push(rh);
        }
    }
    let d = match &keep {
        Some(k) => k.clone(),
        None => crate::mkdtemp(&std::env::temp_dir(), "c2trace_"),
    };
    let _ = std::fs::create_dir_all(&d);
    let dp = Path::new(&d);
    let (cfg, log) = (dp.join("c2trace.cfg"), dp.join("c2trace.log"));
    let cfgt = cfg_text(c, &img, &fhooks, maxn, exit_all, func, ff.is_some());
    // c2trace.py hands an x64 compile without c2force or a remote server to `c2scope trace run` (rust_runner_bin),
    // which writes "\n"; its own write is text mode ("\r\n" on Windows). The DLL reads either.
    let lf = cfg!(windows) && c.x64() && ff.is_none() && !remote_configured()
        && matches!(std::env::var("C2SCOPE_PY").as_deref(), Err(_) | Ok("") | Ok("0"));
    std::fs::write(&cfg, if lf { cfgt.clone() } else { cfgt.replace('\n', "\r\n") }).unwrap_or_else(|e| die(&format!("{}: {}", cfg.display(), e)));
    if log.exists() {
        let _ = std::fs::remove_file(&log);
    }
    let stem = Path::new(&src).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let (asm, obj) = (dp.join(format!("{}.asm", stem)), dp.join(format!("{}.obj", stem)));
    let mut args: Vec<String> = vec!["/nologo".into(), "/c".into(), "/O2".into()];
    args.extend(cl.iter().cloned());
    if !cl.iter().any(|a| a.starts_with("/Fd") || a.starts_with("-Fd")) {
        args.push(format!("/Fd{}", dp.join(format!("{}.pdb", stem)).display()));
    }
    args.extend(["/FAsc".to_string(), format!("/Fa{}", asm.display()), format!("/Fo{}", obj.display()), src.clone()]);
    let ff_text = ff.as_ref().map(|p| std::fs::read(p).map(|b| read_cp1252(&b)).unwrap_or_default());
    let sha_c2 = ccache::file_sha(&c.tbin.join("c2.dll"));
    let sha_dll = ccache::file_sha(&c.tbin.join("c2trace.dll"));
    let mut extra = vec![Extra::S(&cfgt), Extra::S(&sha_c2), Extra::S(&sha_dll), Extra::S("trace")];
    if let Some(t) = &ff_text {
        extra.push(Extra::S("force"));
        extra.push(Extra::S(t));
    }
    let k = ccache::key(&src, &args, &extra);
    let hit = ccache::get(&k);
    ccache::disk_guard(&[dp], "before a compile");
    let t0 = std::time::Instant::now();
    {
        let mut s = STATS.lock().unwrap();
        if hit.is_some() { s.1 += 1 } else { s.0 += 1 }
    }
    let (rc, out);
    if let Some(h) = &hit {
        let info = ccache::meta(h).unwrap_or_else(J::obj);
        for (name, dst) in [("log", &log), ("asm", &asm), ("obj", &obj)] {
            if h.join(name).exists() {
                let _ = std::fs::copy(h.join(name), dst);
            }
        }
        rc = info.get("rc").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        out = info.get("out").and_then(|v| v.as_str()).unwrap_or("").to_string();
    } else {
        let (cfgs, logs) = (c2core::msvc::winpath(&cfg), c2core::msvc::winpath(&log));
        let mut r = if ff.is_some() { None } else { run_remote(c, &args, &cfg.to_string_lossy(), &log.to_string_lossy()) };
        for (setk, mark, what, spec) in [("set fpdump 1", "# fpdump 1", "x87 view", "'&'"), ("set gdump 1", "# gdump 1", "globreg view", "'^'")] {
            if r.is_some() && log.exists() && cfgt.lines().any(|x| x.starts_with(setk)) {
                let head: String = std::fs::read(&log).map(|b| read_cp1252(&b[..b.len().min(4096)])).unwrap_or_default();
                if !head.contains(mark) {
                    let mut s = FPDUMP_SAID.lock().unwrap();
                    if !*s {
                        *s = true;
                        eprintln!("c2trace: the compile server's c2trace.dll has no {} ({} spec): compiled here; redeploy {} there",
                                  what, spec, c.tbin.display());
                    }
                    let _ = std::fs::remove_file(&log);
                    r = None;
                }
            }
        }
        let (r_rc, r_out) = r.unwrap_or_else(|| {
            let mut env = vec![("C2TRACE_CFG".to_string(), cfgs.clone()), ("C2TRACE_LOG".to_string(), logs.clone())];
            if let Some(p) = &ff {
                env.push(("C2FORCE".into(), c2core::msvc::winpath(Path::new(p))));
            }
            env.push(("VS8_ROOT".into(), c.trace.to_string_lossy().into_owned()));
            // c2ltcg / c2inline --with: the /GL compiles and the traced link instead of cl (c2ltcg.py's ltcg_tool)
            if let Some(r) = crate::ltcg::override_tool(&args, &env[..env.len() - 1]) {
                return r;
            }
            let (rc, t) = c2core::msvc::run_in(&c.trace, "cl", &args, &env, None);
            // c2trace.py: through `c2scope trace run` (its out: CRLF -> LF), else run_tool: msvc.py's stdout
            // (LF written as CRLF) read back in text mode, so each CRLF of cl comes back as two LFs
            (rc, if lf { t.replace("\r\n", "\n") } else { univ(&t.replace('\n', "\r\n")) })
        });
        rc = r_rc;
        out = r_out;
        if log.exists() && rc >= 0 && log_ended(&log) {
            let mut info = J::obj();
            info.set("rc", J::Int(rc as i64));
            info.set("out", J::Str(out.clone()));
            info.set("src", J::Str(src.clone()));
            ccache::put(&k, &[("log", &log), ("asm", &asm), ("obj", &obj)], &info);
        }
        ccache::disk_guard(&[dp], "after a compile");
        if log.exists() && rc == 0 && !log_ended(&log) {
            let msg = format!("the trace log {} has no closing `# end seq` line although cl succeeded: truncated (a full disk?); not read",
                              log.display());
            eprintln!("c2trace: {}", msg);
            println!("# ERROR {}", msg);
            std::process::exit(2);
        }
    }
    STATS.lock().unwrap().2 += t0.elapsed().as_secs_f64();
    if !log.exists() {
        print!("{}", out);
        die(&if rc != 0 { format!("no log: the compile failed before c2 ran (cl rc {})", rc) }
             else { "no log written: c2trace.dll did not load or C2TRACE_* did not reach wine".into() });
    }
    let text = if rc == LOGCAP_RC {
        let b = std::fs::read(&log).unwrap_or_default();
        b[b.len().saturating_sub(4096)..].iter().map(|&x| x as char).collect()
    } else {
        read_cp1252(&std::fs::read(&log).unwrap_or_default())
    };
    if format!("\n{}", cfgt).contains("\nset fename 1") && !text.chars().take(4096).collect::<String>().contains("# fename 1") {
        eprintln!("c2trace: the c2trace.dll that ran this compile predates `set fename` (a compile server's copy: redeploy {} \
                   there, or C2TRACE_REMOTE=0): call-target names in the plain IL dump are the old, wrong ones", c.tbin.display());
    }
    if keep.is_some() {
        if !quiet {
            println!("# kept {}", d);
        }
    } else {
        let _ = std::fs::remove_dir_all(&d);
    }
    TraceOut { img, hooks, rc, out, text }
}

/// Write text whose chars came from bytes / cp1252 to stdout as Python would (UTF-8 here; tests set PYTHONUTF8=1).
pub fn write_out(s: &str) {
    use std::io::Write;
    let _ = std::io::stdout().write_all(s.as_bytes());
}

// ---------------------------------------------------------------- the command line

const MAIN_DOC: &str = "usage: c2trace.py install | il | merges | scratch | regs | slots | loopheads | regmap | \
[options] <src.c> [-- <extra cl args>] (see tools/c2trace.py)";

/// A small argparse: `--opt VAL`, `--opt=VAL`, flags, append options, positionals. Unknown options: error (exit 2).
pub struct Args {
    pub vals: Vec<(String, String)>,
    pub flags: Vec<String>,
    pub pos: Vec<String>,
}

impl Args {
    pub fn parse(argv: &[String], valued: &[&str], flags: &[&str], prog: &str, usage: &str) -> Args {
        let mut a = Args { vals: vec![], flags: vec![], pos: vec![] };
        let mut i = 0;
        let canon = |s: &str| -> String {
            // -H is --hook's short form
            if s == "-H" { "--hook".into() } else { s.to_string() }
        };
        while i < argv.len() {
            let x = &argv[i];
            if x.starts_with("--") && x.len() > 2 || x == "-H" {
                let (k, inline) = match x.split_once('=') {
                    Some((k, v)) => (canon(k), Some(v.to_string())),
                    None => (canon(x), None),
                };
                if valued.contains(&k.as_str()) {
                    let v = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            argv.get(i).cloned().unwrap_or_else(|| {
                                eprintln!("{}\n{}: error: argument {}: expected one argument", usage, prog, k);
                                std::process::exit(2)
                            })
                        }
                    };
                    a.vals.push((k, v));
                } else if flags.contains(&k.as_str()) {
                    a.flags.push(k);
                } else {
                    eprintln!("{}\n{}: error: unrecognized arguments: {}", usage, prog, x);
                    std::process::exit(2);
                }
            } else {
                a.pos.push(x.clone());
            }
            i += 1;
        }
        a
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.vals.iter().rev().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
    pub fn all(&self, k: &str) -> Vec<String> {
        self.vals.iter().filter(|(a, _)| a == k).map(|(_, v)| v.clone()).collect()
    }
    pub fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

/// `c2scope c2trace ...` = tools/c2trace.py
pub fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    crate::unitcompose::take_argv(&mut argv, false);
    *ARGV_FUNC.lock().unwrap() = argv_func(&argv);
    let c = Ctx::new();
    match argv.first().map(String::as_str) {
        Some("install") => return install(&c),
        Some("il") if !split_cl(&argv[1..]).0.iter().any(|a| a == "--merges") => return crate::c2il::main(&c, &argv[1..]),
        Some("regs") => return regs_main(&c, &argv[1..]),
        Some(sub @ ("scratch" | "merges" | "il" | "regmap" | "slots" | "loopheads")) => {
            // ported by their own crates (or not yet): the binary's top-level command of the same name
            let top = if sub == "il" { "merges" } else { sub };
            let exe = std::env::current_exe().unwrap();
            let st = std::process::Command::new(exe).arg(top).args(&argv[1..]).status();
            return match st {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => die(&format!("c2trace {}: {}", sub, e)),
            };
        }
        _ => {}
    }
    let (targv, cl) = split_cl(&argv);
    let a = Args::parse(&targv, &["--hook", "--max", "--keep", "--func"], &["--exit", "--raw"], "c2trace.py", MAIN_DOC);
    if a.pos.is_empty() {
        eprintln!("{}\nc2trace.py: error: the following arguments are required: src, cl", MAIN_DOC);
        return 2;
    }
    let mut clall: Vec<String> = a.pos[1..].to_vec();
    clall.extend(cl);
    let hooks = a.all("--hook");
    let hooks = if hooks.is_empty() { c.default_hooks.clone() } else { hooks };
    let maxn = a.get("--max").map(|m| m.trim().parse::<i64>().unwrap_or_else(|_| {
        eprintln!("{}\nc2trace.py: error: argument --max: invalid int value: '{}'", MAIN_DOC, m);
        std::process::exit(2)
    }));
    // func=a.func: None when not given (then C2TRACE_FUNC / the tool's --func)
    let t = run_trace(&c, &a.pos[0], &hooks, &clall, maxn, a.get("--keep"), a.flag("--exit"), false, a.get("--func"), None);
    write_out(&t.out);
    write_out(&decode(&t.text, &t.hooks, a.flag("--raw")));
    t.rc
}

pub fn json_hooks(h: &[Hook]) -> String {
    pyjson::dumps(&J::List(h.iter().map(|x| x.to_j()).collect()), None)
}

/// `c2trace regs` (tools/c2regs.py main): x64 builds stop (x86 allocator only); `--log LOG --export P --export-only`
/// is `c2scope trace regs`; the report / compile path is not ported.
pub fn regs_main(c: &Ctx, argv: &[String]) -> i32 {
    let _ = c2build::hooks(&c.b, "regs", true);   // the import-time note of a partial build
    if c.x64() {
        die(&format!("c2trace.py regs: the x86 allocator (Color); {} allocates with NColor: use tools/c2ncol.py (traced) or tools/ncolsim.py (model)", c.b.name));
    }
    let (targv, _cl) = split_cl(argv);
    let a = Args::parse(&targv, &["--func", "--block", "--blocks", "--pass", "--why", "--export", "--keep", "--log"],
                        &["--all-classes", "--raw", "--pieces", "--export-only"], "c2trace.py regs", "usage: c2trace.py regs");
    if let (Some(log), Some(exp), true) = (a.get("--log"), a.get("--export"), a.flag("--export-only")) {
        let mut v = vec!["regs".to_string(), log.to_string(), "--export".into(), exp.to_string(), "--c2".into(), c.b.name.clone()];
        if let Some(f) = a.get("--func") {
            v.extend(["--func".to_string(), f.to_string()]);
        }
        if a.flag("--pieces") {
            v.push("--pieces".into());
        }
        return crate::cmd::run(v);
    }
    die("c2trace regs: the x86 report (c2regs.py report / missing / blocks / --why) is not ported to Rust: use tools/c2trace.py regs")
}

// ---------------------------------------------------------------- tools/c2build.py's command line

fn relroot(p: &Path) -> String {
    let n = |q: &Path| crate::incsnap::normpath(&abspath(&q.to_string_lossy()));
    crate::incsnap::relpath(&n(p), &n(&c2build::root()))
}

fn copytree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap_or_else(|e| die(&format!("{}: {}", dst.display(), e)));
    for e in std::fs::read_dir(src).unwrap_or_else(|e| die(&format!("{}: {}", src.display(), e))).flatten() {
        let (s, d) = (e.path(), dst.join(e.file_name()));
        if s.is_dir() {
            copytree(&s, &d);
        } else {
            std::fs::copy(&s, &d).unwrap_or_else(|e| die(&format!("{}: {}", s.display(), e)));
        }
    }
}

/// c2build.link_dir: a directory symlink, else (no symlink right) a junction
fn link_dir(src: &Path, dst: &Path) {
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(src, dst).is_ok() {
            return;
        }
        let st = std::process::Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(dst).arg(src)
            .stdout(std::process::Stdio::null()).status();
        if !matches!(st, Ok(s) if s.success()) {
            die(&format!("cannot link {} -> {}", dst.display(), src.display()));
        }
    }
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(src, dst).unwrap_or_else(|e| die(&format!("{}: {}", dst.display(), e)));
}

fn setup(argv: &[String]) -> i32 {
    let c = Ctx::new();
    let root = c2build::root();
    let mb = root.parent().unwrap_or(&root).join("mountandblade-decomp").join("work").join("toolchain");
    let d = |k: &str, dflt: PathBuf| -> String {
        match c.b.get("setup").and_then(|s| s.get(k)) {
            Some(v) => {
                let v = vs(v);
                if v.is_empty() { v } else { crate::incsnap::normpath(&root.join(v).to_string_lossy()) }
            }
            None => dflt.to_string_lossy().into_owned(),
        }
    };
    let a = Args::parse(argv, &["--from", "--sdk", "--sal"], &[], "c2build.py setup", "usage: c2build.py setup [-h] [--from SRC] [--sdk SDK] [--sal SAL]");
    let src = a.get("--from").map(String::from).unwrap_or_else(|| d("from", mb.join("vc71tk")));
    let sdk = a.get("--sdk").map(String::from).unwrap_or_else(|| d("sdk", mb.join("vc9sp1").join("WinSDK")));
    let sal = a.get("--sal").map(String::from).unwrap_or_else(|| d("sal", mb.join("sal")));
    if c.b.table.is_none() {
        die("setup is for non-default builds: pass --c2 13.10 (the 14.00 toolchain is set up by release/setup.py)");
    }
    let c2 = tcpath(Path::new(&src), &["bin", "c2.dll"]);
    if !c2.is_file() {
        die(&format!("no {}", c2.display()));
    }
    let got = c2core::hash::sha256_hex(&std::fs::read(&c2).unwrap_or_default());
    let want = c.b.get("c2_sha256").map(vs).unwrap_or_default();
    if got != want {
        let dir = root.join("tools").join("c2builds");
        let mut names: Vec<String> = std::fs::read_dir(&dir).map(|r| r.flatten().map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".json")).collect()).unwrap_or_default();
        names.sort();   // ponytail: os.listdir order is the directory's (NTFS: sorted), not guaranteed elsewhere
        let other = names.iter().find(|n| c2core::read_json(&dir.join(n).to_string_lossy()).get("c2_sha256").and_then(|v| v.as_str()) == Some(&got));
        die(&format!("{} is not c2.dll {} (sha256 {}){}", c2.display(), c.b.get("version").map(vs).unwrap_or_default(), got,
                     other.map(|o| format!("; it is {}: use --c2 {}", &o[..o.len() - 5], &o[..o.len() - 5])).unwrap_or_default()));
    }
    let tc = c2build::toolchain(&c.b.name, false);
    if !tc.is_dir() {
        std::fs::create_dir_all(tc.join("VC")).unwrap_or_else(|e| die(&e.to_string()));
        copytree(&tcpath(Path::new(&src), &["bin"]), &tc.join("VC").join("Bin"));
        let ex = tcpath(Path::new(&src), &["extra"]);
        if ex.is_dir() {
            for e in std::fs::read_dir(&ex).into_iter().flatten().flatten() {
                let _ = std::fs::copy(e.path(), tc.join("VC").join("Bin").join(e.file_name()));
            }
        }
        copytree(&tcpath(Path::new(&src), &["include"]), &tc.join("VC").join("INCLUDE"));
        copytree(&tcpath(Path::new(&src), &["lib"]), &tc.join("VC").join("LIB"));
        if !sal.is_empty() && Path::new(&sal).join("sal.h").is_file() {
            let _ = std::fs::copy(Path::new(&sal).join("sal.h"), tc.join("VC").join("INCLUDE").join("sal.h"));
        }
        let _ = std::fs::create_dir_all(tc.join("SDK"));
        for sub in ["Include", "Lib"] {
            let s = std::fs::canonicalize(tcpath(Path::new(&sdk), &[sub])).map(|p| PathBuf::from(c2core::msvc::winpath(&p)))
                .unwrap_or_else(|_| tcpath(Path::new(&sdk), &[sub]));
            if s.is_dir() {
                link_dir(&s, &tc.join("SDK").join(sub));
            } else {
                let _ = std::fs::create_dir_all(tc.join("SDK").join(sub));
                println!("note: no {}; <windows.h> will not be found", s.display());
            }
        }
        println!("toolchain {} (c2.dll {})", relroot(&tc), c.b.get("version").map(vs).unwrap_or_default());
    }
    let tr = c2build::toolchain(&c.b.name, true);
    if !tr.is_dir() {
        let _ = std::fs::create_dir_all(tr.join("VC"));
        copytree(&tc.join("VC").join("Bin"), &tr.join("VC").join("Bin"));
        for rel in [["VC", "INCLUDE"], ["VC", "LIB"], ["SDK", ""]] {
            let (s, d) = if rel[1].is_empty() { (tc.join(rel[0]), tr.join(rel[0])) } else { (tc.join(rel[0]).join(rel[1]), tr.join(rel[0]).join(rel[1])) };
            link_dir(&s, &d);
        }
    }
    install(&Ctx::new());
    let bad = c2build::names_report(&c.b, false);
    if !bad.is_empty() {
        die(&format!("setup: {}\nthe tools that hook these fail with \"no c2 function ...\"; this is a bug in the release (report it), not in the setup",
                     bad.join("\n")));
    }
    println!("c2 {}: the build table carries every function the tools hook ({} names checked)", c.b.name, c2build::tool_names(&c.b).len());
    0
}

fn names_main(argv: &[String]) -> i32 {
    let root = c2build::root();
    let mut builds: Vec<String> = if argv.iter().any(|a| a == "--all") {
        let mut v: Vec<String> = std::fs::read_dir(root.join("tools").join("c2builds")).map(|r| r.flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".json"))
            .map(|n| n[..n.len() - 5].to_string()).collect()).unwrap_or_default();
        v.sort();
        v
    } else {
        vec![Build::select(None).name]
    };
    if builds.len() == 1 && c2core::build_name(&builds[0]) == c2core::build_name(c2core::DEFAULT_BUILD) {
        die("names: the default build reads work/index/c2.dll.csv (built by setup.py); pass --c2 BUILD or --all");
    }
    let full = argv.iter().any(|a| a == "--full");
    let bad: Vec<String> = builds.iter_mut().flat_map(|b| c2build::names_report(&Build::select(Some(b)), full)).collect();
    println!("{}", if bad.is_empty() { format!("{}: every name the tools hook is in the table", builds.join(", ")) } else { bad.join("\n") });
    if bad.is_empty() { 0 } else { 1 }
}

/// `c2scope c2build [setup ..|names [--all] [--full]]` = tools/c2build.py
pub fn c2build_main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    match argv.first().map(String::as_str) {
        Some("setup") => setup(&argv[1..]),
        Some("names") => names_main(&argv[1..]),
        _ => {
            let b = Build::select(None);
            println!("c2 build: {}{}", b.name, if b.table.is_none() { String::new() } else {
                format!("  (table tools/c2builds/{}.json, toolchain {})", b.name, relroot(&c2build::toolchain(&b.name, false)))
            });
            0
        }
    }
}
