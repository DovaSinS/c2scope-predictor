//! tools/ccache.py: the content-addressed cache for compiles and traces (work/cache/<key>/: the stored files and
//! meta.json). The key is the same SHA-256 text as the Python one, so both share the entries.
//!
//!   c2scope ccache stats|clear|prune

use crate::pyjson::{self, J};
use c2core::hash::Sha256;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const OUTPUT_OPTS: &[&str] = &["/Fo", "/Fa", "/Fe", "/Fd", "/Fp", "/FR", "/Fr"];

pub fn dir() -> PathBuf {
    c2core::c2build::root().join("work").join("cache")
}

pub fn mode() -> String {
    std::env::var("CCACHE").unwrap_or_else(|_| "1".into())
}

/// os.path.abspath (Windows: GetFullPathNameW; the path need not exist).
pub fn abspath(p: &str) -> String {
    std::path::absolute(p).map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string())
}

pub fn file_sha(path: &Path) -> String {
    c2core::hash::sha256_hex(&std::fs::read(path).unwrap_or_default())
}

/// Python's open(p, errors="replace").read() on Windows: text with universal newlines (the locale's code page is
/// cp1252 there; non-ASCII bytes only matter inside include names).
pub fn read_text(p: &Path) -> Option<String> {
    let b = std::fs::read(p).ok()?;
    let s: String = b.iter().map(|&c| c as char).collect();
    Some(s.replace("\r\n", "\n").replace('\r', "\n"))
}

pub fn include_closure(src: &str, incdirs: &[String]) -> Vec<String> {
    let inc = Regex::new(r#"(?m)^\s*#\s*include\s*"([^"]+)""#).unwrap();
    let mut seen = BTreeSet::new();
    let mut todo = vec![abspath(src)];
    let mut out = vec![];
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        out.push(p.clone());
        let text = match read_text(Path::new(&p)) {
            Some(t) => t,
            None => continue,
        };
        let here = Path::new(&p).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        for c in inc.captures_iter(&text) {
            let name = &c[1];
            for d in std::iter::once(&here).chain(incdirs.iter()) {
                let q = abspath(&Path::new(d).join(name).to_string_lossy());
                if Path::new(&q).is_file() {
                    todo.push(q);
                    break;
                }
            }
        }
    }
    out.sort();
    out
}

/// ccache.host_path: a wine `Z:\dir\x` as `/dir/x`.
pub fn host_path(p: &str) -> String {
    let b = p.as_bytes();
    if b.len() >= 3 && (b[0] == b'z' || b[0] == b'Z') && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return format!("/{}", p[3..].replace('\\', "/"));
    }
    p.to_string()
}

pub enum Extra<'a> {
    S(&'a str),
    B(&'a [u8]),
}

pub fn key(src: &str, args: &[String], extra: &[Extra]) -> String {
    let mut incdirs = vec![];
    for (k, a) in args.iter().enumerate() {
        let lo = a.chars().take(2).collect::<String>().to_lowercase();
        if lo == "/i" || lo == "-i" {
            let d = if a.chars().count() > 2 { a.chars().skip(2).collect::<String>() } else { args.get(k + 1).cloned().unwrap_or_default() };
            if !d.is_empty() {
                incdirs.push(host_path(&d));
            }
        }
    }
    incdirs.push(c2core::c2build::root().join("src").join("include").to_string_lossy().into_owned());
    let mut h = Sha256::new();
    h.update(b"v2\0");
    let srcabs = abspath(src);
    for p in include_closure(src, &incdirs) {
        let rel = if p == srcabs { "<src>".to_string() } else { p.clone() };
        h.update(format!("{}\0{}\0", rel, file_sha(Path::new(&p))).as_bytes());
    }
    for a in args {
        let r = a.replacen('-', "/", 1);
        let a2 = if OUTPUT_OPTS.iter().any(|o| r.starts_with(o)) || abspath(a) == srcabs {
            a.chars().take(3).collect::<String>().to_lowercase()
        } else {
            a.clone()
        };
        h.update(format!("{}\0", a2).as_bytes());
    }
    for x in extra {
        h.update(b"\x01");
        match x {
            Extra::S(s) => h.update(s.as_bytes()),
            Extra::B(b) => h.update(b),
        }
    }
    h.hexdigest()[..40].to_string()
}

fn ice(info: &J) -> bool {
    info.get("out").and_then(|o| o.as_str()).map(|o| o.contains("C1001") || o.contains("INTERNAL COMPILER ERROR")).unwrap_or(false)
}

pub fn meta(d: &Path) -> Option<J> {
    let t = std::fs::read_to_string(d.join("meta.json")).ok()?;
    pyjson::parse(&t).ok()
}

/// The entry directory if k is cached (and CCACHE allows reading).
pub fn get(k: &str) -> Option<PathBuf> {
    if matches!(mode().as_str(), "0" | "refresh") {
        return None;
    }
    let d = dir().join(k);
    if !d.join("meta.json").exists() {
        return None;
    }
    if ice(&meta(&d)?) {
        return None;
    }
    let _ = filetime_touch(&d);
    Some(d)
}

fn filetime_touch(d: &Path) -> std::io::Result<()> {
    let f = std::fs::File::open(d)?;
    f.set_modified(std::time::SystemTime::now())
}

/// Store files ({name: path}) and info under k; None when nothing was stored.
pub fn put(k: &str, files: &[(&str, &Path)], info: &J) -> Option<PathBuf> {
    if mode() == "0" || ice(info) {
        return None;
    }
    let d = dir().join(k);
    let tmp = PathBuf::from(format!("{}.tmp{}", d.display(), std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let res = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(&tmp)?;
        for (name, path) in files {
            if path.exists() {
                std::fs::copy(path, tmp.join(name))?;
            }
        }
        std::fs::write(tmp.join("meta.json"), pyjson::dumps(info, None))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
        disk_guard(&[d.as_path()], "storing a cache entry");
        return None;
    }
    let _ = std::fs::remove_dir_all(&d);
    if std::fs::rename(&tmp, &d).is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
    }
    maybe_prune();
    Some(d)
}

pub fn min_free() -> f64 {
    std::env::var("C2_MIN_FREE_GB").unwrap_or_else(|_| "2".into()).trim().parse::<f64>().map(|g| g * 1e9).unwrap_or(2e9)
}

#[cfg(windows)]
fn disk_free(p: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetDiskFreeSpaceExW(dir: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    }
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let (mut a, mut t, mut f) = (0u64, 0u64, 0u64);
    // shutil.disk_usage(...).free on Windows is the caller's available bytes
    if unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut a, &mut t, &mut f) } != 0 { Some(a) } else { None }
}

#[cfg(not(windows))]
fn disk_free(_p: &Path) -> Option<u64> {
    None
}

fn volume(p: &Path) -> String {
    let s = std::fs::canonicalize(p).map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    s.trim_start_matches(r"\\?\").chars().take(2).collect::<String>().to_uppercase()
}

/// ccache.disk_guard: exit (status 28) when a disk holding compile output is below the C2_MIN_FREE_GB floor.
pub fn disk_guard(paths: &[&Path], when: &str) {
    let floor = min_free();
    if floor <= 0.0 {
        return;
    }
    let cache = dir();
    let mut seen = BTreeSet::new();
    let mut all: Vec<PathBuf> = paths.iter().map(|p| p.to_path_buf()).collect();
    all.push(cache.clone());
    for p in all {
        let mut q = p.clone();
        while !q.as_os_str().is_empty() && !q.exists() {
            q = match q.parent() {
                Some(x) => x.to_path_buf(),
                None => PathBuf::new(),
            };
        }
        if q.as_os_str().is_empty() {
            continue;
        }
        let dev = volume(&q);
        if !seen.insert(dev.clone()) {
            continue;
        }
        let mut free = match disk_free(&q) {
            Some(f) => f as f64,
            None => continue,
        };
        if free < floor && cache.is_dir() && volume(&cache) == dev {
            let total = total_bytes() as f64;
            let short = floor - free;
            if total >= short {
                prune(Some(((total - 2.0 * short) / 0.8).max(0.0)));
                free = disk_free(&q).unwrap_or(0) as f64;
            }
        }
        if free < floor {
            let msg = format!("disk full: {:.2} GB free on the disk of {} ({}), under the C2_MIN_FREE_GB floor of {:.1} GB; \
                               stopping rather than reading truncated compile output. Free space (work/cache: `uv run \
                               tools/ccache.py prune`; kept --keep directories: c2force --slim) and rerun",
                              free / 1e9, q.display(), when, floor / 1e9);
            eprintln!("c2trace: {}", msg);
            println!("# ERROR {}", msg);
            std::process::exit(28);
        }
    }
}

fn entry_size(d: &Path) -> std::io::Result<u64> {
    let mut s = 0;
    for e in std::fs::read_dir(d)? {
        let e = e?;
        if e.file_type()?.is_file() {
            s += e.metadata()?.len();
        }
    }
    Ok(s)
}

pub fn total_bytes() -> u64 {
    std::fs::read_dir(dir()).map(|r| r.flatten().filter_map(|e| entry_size(&e.path()).ok()).sum()).unwrap_or(0)
}

pub fn max_bytes() -> f64 {
    std::env::var("CCACHE_MAX_GB").unwrap_or_else(|_| "20".into()).trim().parse::<f64>().map(|g| g * 1e9).unwrap_or(20e9)
}

/// Remove least recently used entries until the cache is at most 80% of `limit`; (bytes before, bytes after).
pub fn prune(limit: Option<f64>) -> (u64, u64) {
    let limit = limit.unwrap_or_else(max_bytes);
    let mut entries = vec![];
    if let Ok(rd) = std::fs::read_dir(dir()) {
        for e in rd.flatten() {
            let d = e.path();
            if let (Ok(size), Ok(m)) = (entry_size(&d), std::fs::metadata(&d).and_then(|m| m.modified())) {
                entries.push((m, size, d));
            }
        }
    }
    let before: u64 = entries.iter().map(|e| e.1).sum();
    let mut total = before;
    if total as f64 > limit {
        entries.sort();
        for (_, size, d) in entries {
            if total as f64 <= 0.8 * limit {
                break;
            }
            let _ = std::fs::remove_dir_all(&d);
            total -= size;
        }
    }
    (before, total)
}

pub fn maybe_prune() {
    let mark = dir().join(".prune");
    if let Ok(m) = std::fs::metadata(&mark).and_then(|m| m.modified()) {
        if m.elapsed().map(|e| e.as_secs_f64() < 60.0).unwrap_or(false) {
            return;
        }
    }
    if std::fs::OpenOptions::new().create(true).append(true).open(&mark).is_ok() {
        let _ = filetime_touch_file(&mark);
        prune(None);
    }
}

fn filetime_touch_file(p: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new().write(true).open(p)?.set_modified(std::time::SystemTime::now())
}

fn walk_stats(d: &Path, n: &mut u64, size: &mut u64) {
    if let Ok(rd) = std::fs::read_dir(d) {
        let mut has_meta = false;
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk_stats(&p, n, size);
            } else {
                if e.file_name() == "meta.json" {
                    has_meta = true;
                }
                *size += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        if has_meta {
            *n += 1;
        }
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    let cmd = argv.first().map(String::as_str).unwrap_or("stats");
    match cmd {
        "prune" => {
            let (b, a) = prune(None);
            println!("{:.1} GB -> {:.1} GB (cap {:.0} GB)", b as f64 / 1e9, a as f64 / 1e9, max_bytes() / 1e9);
        }
        "clear" => {
            let _ = std::fs::remove_dir_all(dir());
            println!("cleared {}", dir().display());
        }
        _ => {
            let (mut n, mut size) = (0, 0);
            walk_stats(&dir(), &mut n, &mut size);
            println!("{} entries, {:.1} MB in {}", n, size as f64 / 1e6, dir().display());
        }
    }
    0
}
