//! tools/msvc.py on a Windows host (c2build.WINDOWS): run a toolchain's cl / link / lib / dumpbin / undname / ml
//! with INCLUDE / LIB / PATH set as msvc.env() does, output through a temp file. The wine path (macOS / Linux) is
//! not ported: this binary runs the compilers directly.
//!
//!   c2scope msvc [--tool cl|link|lib|dumpbin|undname|ml] <MSVC arguments>   (or: c2scope msvc cl|link|.. <arguments>)

use crate::c2build::{self, tcpath};
use crate::{die, Build};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const TOOLS: &[&str] = &["cl", "link", "lib", "dumpbin", "undname", "ml"];

/// msvc.TC: VS8_ROOT, else the selected build's toolchain (work/toolchain/vs2005 for 14.00).
pub fn tc(b: &Build) -> PathBuf {
    if let Some(v) = std::env::var_os("VS8_ROOT").filter(|v| !v.is_empty()) {
        return PathBuf::from(v);
    }
    if b.table.is_some() {
        c2build::toolchain(&b.name, false)
    } else {
        c2build::root().join("work").join("toolchain").join("vs2005")
    }
}

/// msvc.winpath on Windows: Path(p).resolve() (junctions followed, no \\?\ prefix).
pub fn winpath(p: &Path) -> String {
    let r = std::fs::canonicalize(p).unwrap_or_else(|_| {
        // resolve() of a missing path: the existing prefix resolved, the rest appended
        let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        let mut base = abs.clone();
        let mut rest = vec![];
        while !base.exists() {
            match (base.file_name().map(|s| s.to_os_string()), base.parent().map(|q| q.to_path_buf())) {
                (Some(n), Some(q)) => {
                    rest.push(n);
                    base = q;
                }
                _ => return abs,
            }
        }
        let mut c = std::fs::canonicalize(&base).unwrap_or(base);
        for n in rest.into_iter().rev() {
            c.push(n);
        }
        c
    });
    let s = r.to_string_lossy().into_owned();
    s.strip_prefix(r"\\?\UNC\").map(|x| format!(r"\\{}", x)).unwrap_or_else(|| s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
}

/// msvc.sdk_include
pub fn sdk_include(tc: &Path) -> Vec<PathBuf> {
    let inc = tcpath(tc, &["SDK/Include"]);
    if inc.join("um").is_dir() && !inc.join("windows.h").exists() {
        return [inc.join("shared"), inc.join("um")].into_iter().filter(|p| p.is_dir()).collect();
    }
    vec![inc]
}

/// msvc.env(): the environment additions (PATH, INCLUDE, LIB) for the toolchain `tc`.
pub fn env(tc: &Path) -> Vec<(String, String)> {
    let root = c2build::root();
    let path = format!("{};{}", winpath(&tcpath(tc, &["VC/Bin"])), std::env::var("PATH").unwrap_or_default());
    let mut inc: Vec<PathBuf> = vec![root.join("src").join("include"), tcpath(tc, &["VC/INCLUDE"])];
    inc.extend(sdk_include(tc));
    let mut lib: Vec<PathBuf> = vec![tcpath(tc, &["VC/LIB"]), tcpath(tc, &["SDK/Lib"])];
    let f4 = std::env::var_os("F4_MSVC_ROOT").filter(|v| !v.is_empty()).map(PathBuf::from)
        .unwrap_or_else(|| root.parent().and_then(|p| p.parent()).map(|p| p.join("vs2012")).unwrap_or_default());
    if f4.is_dir() {
        let vs = f4.join("Program Files").join("Microsoft Visual Studio 11.0").join("VC");
        let kits = f4.join("Windows Kits").join("8.0");
        inc.extend([vs.join("include"), kits.join("Include").join("shared"), kits.join("Include").join("um")]);
        inc.retain(|p| p.exists());
        lib.extend([vs.join("lib").join("amd64"), kits.join("Lib").join("win8").join("um").join("x64")]);
        lib.retain(|p| p.exists());
    }
    let j = |v: Vec<PathBuf>| v.iter().map(|p| winpath(p)).collect::<Vec<_>>().join(";");
    vec![("PATH".into(), path), ("INCLUDE".into(), j(inc)), ("LIB".into(), j(lib))]
}

/// msvc.run(tool, args, capture=True, timeout): (rc, output decoded as latin-1). rc -9 on a timeout.
pub fn run_in(tc: &Path, tool: &str, args: &[String], extra_env: &[(String, String)], timeout: Option<f64>) -> (i32, String) {
    let exe = tcpath(tc, &[&format!("VC/Bin/{}.exe", tool)]);
    let tmp = std::env::temp_dir().join(format!("c2msvc_{}_{}.out", std::process::id(),
                                                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                                    .map(|d| d.as_nanos()).unwrap_or(0)));
    let f = std::fs::File::create(&tmp).unwrap_or_else(|e| die(&format!("{}: {}", tmp.display(), e)));
    let f2 = f.try_clone().unwrap();
    let mut cmd = Command::new(&exe);
    cmd.args(args).envs(env(tc)).envs(extra_env.iter().cloned()).stdin(Stdio::null()).stdout(f).stderr(f2);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => die(&format!("{}: {}", exe.display(), e)),
    };
    let t0 = std::time::Instant::now();
    let mut extra = String::new();
    let rc = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) => {}
            Err(_) => break -1,
        }
        if let Some(t) = timeout {
            if t0.elapsed().as_secs_f64() > t {
                let _ = child.kill();
                let _ = child.wait();
                extra = format!("\nTIMEOUT: {} ran over {} s\n", tool, t as i64);
                break -9;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    };
    let raw = std::fs::read(&tmp).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);
    let mut text: String = raw.iter().map(|&c| c as char).collect();
    text.push_str(&extra);
    (rc, text)
}

pub fn run(argv: Vec<String>) -> i32 {
    let b = Build::select(None);
    let mut a = argv;
    let mut tool = "cl".to_string();
    if a.first().map(|s| s == "--tool").unwrap_or(false) && a.len() > 1 {
        tool = a[1].clone();
        a.drain(..2);
    } else if a.first().map(|s| TOOLS.contains(&s.to_lowercase().as_str())).unwrap_or(false) {
        tool = a.remove(0).to_lowercase();
    }
    let (rc, text) = run_in(&tc(&b), &tool, &a, &[], None);
    // sys.stdout.write(text) in text mode: on Windows every "\n" becomes "\r\n" (cl's "\r\n" comes out "\r\r\n")
    let text = if cfg!(windows) { text.replace('\n', "\r\n") } else { text };
    use std::io::Write;
    let mut o = std::io::stdout();
    let _ = o.write_all(text.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>().as_slice());
    rc
}
