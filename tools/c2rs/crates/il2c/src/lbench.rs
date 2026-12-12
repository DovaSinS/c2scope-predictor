//! tools/lbench.py: the lift benchmark's command line (run / show / compare, the per-build child `run --same-as-list`,
//! the `_il2c` worker). The scorer (score, obj_function, ci_verify, asm_body, pick_symbol) is in w8.rs.
//!
//! Differences kept or forced (agent_j.log): the per-build children and the `_il2c` workers are this executable
//! (`c2scope lbench ..`), not python; lbench.py's lift timeout is signal.SIGALRM, absent on Windows (Python fails there
//! with AttributeError before the first function), here a worker thread the run stops waiting for; L2C_INLINE=1 (the
//! opt-in inline db) is not ported (NotImplementedError); the corpus resolvers (spore_resolve.py, mb_resolve.py) are
//! still Python scripts run as corpus.py runs them.

use crate::unit::{int16, jget, jstr, open_image, unpack};
use crate::w8::{self, count_into, dict_repr, md5_hex, most_common, s, Corpus};
use crate::{py_repr, py_strip};
use lift2il::py::{catch, raise};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use trace::pyjson::{dumps, J};

fn here() -> PathBuf {
    w8::root().join("tools")
}
fn bench() -> PathBuf {
    w8::root().join("work").join("lbench")
}

/// corpus build names -> c2build names (C2_BUILD)
pub fn c2_name(b: &str) -> String {
    match b {
        "13.10.3052" => "3052",
        "13.10.3077" => "13.10",
        x => x,
    }.to_string()
}

pub fn band(n: i64) -> &'static str {
    if n <= 64 { "a<=64" } else if n <= 256 { "b65-256" } else if n <= 1024 { "c257-1K" } else { "d>1K" }
}

// ------------------------------------------------------------------------------------------------------ random

/// hashlib.sha512(data).digest()
fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
        0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
        0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
        0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec, 0x6c44198c4a475817];
    let mut h: [u64; 8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1,
                           0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 128 != 112 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u128) * 8).to_be_bytes());
    for ch in m.chunks(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(ch[8 * i..8 * i + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..80 {
            let s1 = v[4].rotate_right(14) ^ v[4].rotate_right(18) ^ v[4].rotate_right(41);
            let ch_ = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch_).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(28) ^ v[0].rotate_right(34) ^ v[0].rotate_right(39);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// random.Random(str)
fn rng_str(seed: &str) -> c2core::bincmd::PyRandom {
    let mut b = seed.as_bytes().to_vec();
    b.extend_from_slice(&sha512(seed.as_bytes()));
    // int.from_bytes(b, "big") as 32-bit words, least significant first
    let mut words = vec![];
    let mut end = b.len();
    while end > 0 {
        let st = end.saturating_sub(4);
        words.push(b[st..end].iter().fold(0u32, |a, &x| (a << 8) | x as u32));
        end = st;
    }
    c2core::bincmd::PyRandom::seed_words(words)
}

fn rng_int(seed: i64) -> c2core::bincmd::PyRandom {
    c2core::bincmd::PyRandom::seed(seed.unsigned_abs())
}

fn sample<T: Clone>(r: &mut c2core::bincmd::PyRandom, v: &[T], k: i64) -> Vec<T> {
    if k < 0 || k as usize > v.len() {
        raise("ValueError", "Sample larger than population or is negative");
    }
    r.sample(v.len(), k as usize).into_iter().map(|i| v[i].clone()).collect()
}

fn va_of(r: &J) -> String {
    jstr(jget(r, "va"))
}
fn size_of(r: &J) -> i64 {
    jget(r, "size").as_i64().unwrap_or(0)
}

/// pick(corp, status, n, seed, max_size, min_size, bands)
fn pick(corp: &Corpus, status: Option<Vec<String>>, n: i64, seed: i64, max_size: Option<i64>, min_size: Option<i64>, bands: bool) -> Vec<J> {
    let rows = corp.select(status.as_deref(), max_size, min_size);
    let mut by: std::collections::BTreeMap<String, Vec<J>> = Default::default();
    for r in rows {
        let k = format!("{}{}", jstr(jget(&r, "status")), if bands { format!("/{}", band(size_of(&r))) } else { String::new() });
        by.entry(k).or_default().push(r);
    }
    let mut out = vec![];
    for (st, mut rs) in by {
        rs.sort_by_key(va_of);
        if n == 0 || rs.len() as i64 <= n {
            out.extend(rs);
        } else {
            out.extend(sample(&mut rng_str(&format!("{}/{}/{}", corp.name, st, seed)), &rs, n));
        }
    }
    out.sort_by_key(va_of);
    out
}

// ------------------------------------------------------------------------------------------------------ state

fn git(args: &[&str]) -> String {
    std::process::Command::new("git").args(args).current_dir(w8::root()).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

/// emitter_state() -> (commit of the lifters' last change, uncommitted edits)
fn emitter_state() -> (String, bool) {
    let files = ["tools/w8_emit.py", "tools/lift2il.py", "tools/il2c_lift.py", "tools/il2c_od.py", "tools/il2c.py", "tools/w8_diff.py", "tools/w8_score.py"];
    let mut a = vec!["log", "-1", "--format=%h", "--"];
    a.extend(files);
    let head = py_strip(&git(&a)).to_string();
    let mut b = vec!["status", "--porcelain", "--"];
    b.extend(files);
    (head, !py_strip(&git(&b)).is_empty())
}

fn lifter_hash() -> String {
    let mut h = c2core::hash::Sha256::new();
    for f in ["w8_emit.py", "lift2il.py", "il2c_lift.py", "il2c_od.py", "il2c.py", "w8_diff.py", "w8_score.py", "lift.py"] {
        if let Ok(b) = std::fs::read(here().join(f)) {
            h.update(&b);
        }
    }
    h.hexdigest()[..12].to_string()
}

fn file_sha(p: &Path) -> String {
    let b = std::fs::read(p).unwrap_or_else(|_| crate::no_file(&s(p)));
    c2core::hash::sha256_hex(&b)[..12].to_string()
}

/// time.strftime(fmt) in local time (%Y %m %d %H %M only)
fn strftime(fmt: &str) -> String {
    #[cfg(windows)]
    let t = {
        #[repr(C)]
        struct St([u16; 8]);
        extern "system" {
            fn GetLocalTime(st: *mut St);
        }
        let mut st = St([0; 8]);
        unsafe { GetLocalTime(&mut st) };
        (st.0[0], st.0[1], st.0[3], st.0[4], st.0[5])
    };
    #[cfg(not(windows))]
    let t = {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
        let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        ((yoe + era * 400 + (m <= 2) as i64) as u16, m as u16, d as u16, (rem / 3600) as u16, (rem % 3600 / 60) as u16)
    };
    fmt.replace("%Y", &format!("{:04}", t.0)).replace("%m", &format!("{:02}", t.1)).replace("%d", &format!("{:02}", t.2))
        .replace("%H", &format!("{:02}", t.3)).replace("%M", &format!("{:02}", t.4))
}

// ------------------------------------------------------------------------------------------------------ run

struct Args {
    corpus: String,
    status: Option<String>,
    sample: i64,
    seed: i64,
    max_size: Option<i64>,
    min_size: Option<i64>,
    jobs: i64,
    task: String,
    emit_timeout: i64,
    bands: bool,
    tag: Option<String>,
    out: Option<String>,
    same_as: Option<String>,
    vas: Option<String>,
    flag: Option<String>,
    same_as_list: Option<String>,
    c2: Option<String>,
}

fn first_error(log: &str, or_first: bool) -> String {
    let t = py_strip(log);
    let lines: Vec<&str> = if t.is_empty() { vec![] } else { t.lines().collect() };
    lines.iter().find(|l| l.contains(" error ")).map(|l| py_strip(l).to_string())
        .unwrap_or_else(|| if or_first { lines.first().map(|s| s.to_string()).unwrap_or_else(|| "cl failed".into()) } else { "cl failed".into() })
}

fn st_err(status: &str, err: &str) -> J {
    let mut o = J::obj();
    o.set("status", J::Str(status.into()));
    o.set("err", J::Str(err.into()));
    o
}

fn row_out(r: &J, extra: &[(&str, J)], res: &J) -> J {
    let mut x = J::obj();
    x.set("va", jget(r, "va").clone());
    x.set("size", jget(r, "size").clone());
    x.set("fstatus", jget(r, "status").clone());
    x.set("c2", jget(r, "c2").clone());
    for (k, v) in extra {
        x.set(k, v.clone());
    }
    if let J::Obj(m) = res {
        for (k, v) in m {
            if x.has(k) {
                raise("TypeError", format!("dict() got multiple values for keyword argument {}", py_repr(k)));
            }
            x.set(k, v.clone());
        }
    }
    x
}

fn strs(j: Option<&J>) -> Vec<String> {
    j.map(|l| l.list().iter().map(jstr).collect()).unwrap_or_default()
}

fn opt_str(j: Option<&J>) -> Option<String> {
    j.filter(|x| !matches!(x, J::Null)).map(jstr).filter(|x| !x.is_empty())
}

/// run_src: each function's own source (once per source and flags), scored.
fn run_src(a: &Args, corp: &Corpus, rows: &[J]) -> Vec<J> {
    let img = corp.image();
    let mut units: Vec<((String, String), Vec<&J>)> = vec![];
    let src_inc = strs(corp.head.get("src_inc"));
    let flags_of = |r: &J| {
        let mut v = vec![jstr(jget(r, "flags"))];
        v.extend(strs(r.get("inc")));
        v.extend(src_inc.iter().cloned());
        v.join(" ")
    };
    for r in rows {
        let Some(src) = opt_str(r.get("src")) else { continue };
        let k = (src, flags_of(r));
        match units.iter_mut().find(|u| u.0 == k) {
            Some(u) => u.1.push(r),
            None => units.push((k, vec![r])),
        }
    }
    let tasks: Vec<(String, String, String)> = units.iter().map(|((sp, fl), rs)| {
        (sp.clone(), fl.clone(), format!("lbs_{}", &md5_hex(format!("{}{}{}", sp, fl, jstr(jget(rs[0], "c2"))).as_bytes())[..12]))
    }).collect();
    let t0 = std::time::Instant::now();
    let built = w8::pool_map(a.jobs.max(1) as usize, &tasks, |t| w8::compile_one(&t.0, &t.1, &t.2));
    let mut need: Vec<(&J, String)> = vec![];
    for (u, (obj, _)) in units.iter().zip(&built) {
        if let Some(o) = obj {
            for r in &u.1 {
                if opt_str(r.get("sym")).is_none() {
                    need.push((r, o.clone()));
                }
            }
        }
    }
    let found_l = resolve_symbols(&corp.head, &need);
    let found: Vec<(String, J)> = need.iter().map(|(r, _)| va_of(r)).zip(found_l).collect();
    let mut res: Vec<(String, J)> = vec![];
    let put = |res: &mut Vec<(String, J)>, k: String, v: J| match res.iter_mut().find(|x| x.0 == k) {
        Some(x) => x.1 = v,
        None => res.push((k, v)),
    };
    for (u, (obj, log)) in units.iter().zip(&built) {
        for r in &u.1 {
            let va = va_of(r);
            let Some(obj) = obj else {
                put(&mut res, va, st_err("CL-ERROR", &crate::head(&first_error(log, true), 160)));
                continue;
            };
            let (mut sym, mut how) = (opt_str(r.get("sym")), None);
            if sym.is_none() {
                let f = found.iter().rev().find(|x| x.0 == va).map(|x| x.1.clone()).unwrap_or(J::Null);
                (sym, how) = w8::pick_symbol(obj, r, img, &f);
            }
            let mut x = match &sym {
                Some(sy) => {
                    let mut x = w8::lbench_score(obj, r, img, Some(sy));
                    x.set("sym", J::Str(sy.clone()));
                    x
                }
                None => {
                    let mut x = J::obj();
                    x.set("status", J::Str("NO-SYMBOL".into()));
                    x
                }
            };
            if let Some(h) = how {
                x.set("how", J::Str(h));
            }
            if jstr(jget(&x, "status")) == "MATCH" && w8::asm_body(&u.0 .0, &va, sym.as_deref()) {
                x.set("status", J::Str("ASM".into()));
            }
            put(&mut res, va, x);
        }
    }
    let out = rows.iter().map(|r| {
        let x = res.iter().find(|x| x.0 == va_of(r)).map(|x| x.1.clone()).unwrap_or_else(|| {
            let mut o = J::obj();
            o.set("status", J::Str("NO-SOURCE".into()));
            o
        });
        row_out(r, &[("src", r.get("src").cloned().unwrap_or(J::Null)), ("flags", J::Str(flags_of(r)))], &x)
    }).collect();
    eprintln!("  c2 {}: {} functions, {} units in {:.0} s", rows.first().map(|r| jstr(jget(r, "c2"))).unwrap_or_else(|| "-".into()),
              rows.len(), units.len(), t0.elapsed().as_secs_f64());
    out
}

/// corpus.resolve_symbols(head, [(row, obj)]): the corpus's resolver script (Python, as corpus.py runs it).
fn resolve_symbols(head: &J, jobs: &[(&J, String)]) -> Vec<J> {
    let resolver = head.get("resolver").map(jstr).unwrap_or_default();
    if jobs.is_empty() || (resolver != "spore" && resolver != "mb") {
        return vec![J::Null; jobs.len()];
    }
    let proj = w8::root().join("..");
    let (script, dir, input) = if resolver == "spore" {
        let l = jobs.iter().map(|(r, o)| J::List(vec![J::Str(o.clone()), jget(r, "ident").clone(), jget(r, "va").clone(), jget(r, "src").clone(), jget(r, "size").clone()])).collect();
        ("spore_resolve.py", proj.join("spore-decomp"), J::List(l))
    } else {
        let l = jobs.iter().map(|(r, o)| J::List(vec![J::Str(o.clone()), jget(r, "va").clone(), jget(r, "src").clone(), jget(r, "size").clone()])).collect();
        let md = opt_str(head.get("root")).map(PathBuf::from).unwrap_or_else(|| proj.join("mountandblade-decomp"));
        ("mb_resolve.py", md, J::List(l))
    };
    let vpy = dir.join(".venv").join("bin").join("python");
    let py = if vpy.exists() { s(&vpy) } else { "python".into() };
    let mut cmd = std::process::Command::new(py);
    cmd.arg(here().join(script)).arg("symbols").current_dir(&dir)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if resolver == "mb" {
        cmd.env("MB_ROOT", &dir);
    }
    let mut ch = cmd.spawn().unwrap_or_else(|e| raise("FileNotFoundError", e.to_string()));
    {
        use std::io::Write;
        let _ = ch.stdin.take().unwrap().write_all(dumps(&input, None).as_bytes());
    }
    let o = ch.wait_with_output().unwrap_or_else(|e| raise("OSError", e.to_string()));
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        let t: Vec<char> = e.chars().collect();
        raise("SystemExit", format!("{} symbols failed:\n{}", script, t[t.len().saturating_sub(2000)..].iter().collect::<String>()));
    }
    crate::json_loads(&String::from_utf8_lossy(&o.stdout)).list().clone()
}

/// il2c_one: the `_il2c` worker's result for one function.
fn il2c_one(corpus_path: &str, va: &str, outdir: &str) -> J {
    let corp = Corpus::new(corpus_path);
    let r = corp.rows.iter().find(|x| va_of(x) == va).cloned().unwrap_or_else(|| raise("StopIteration", ""));
    let mut cl: Vec<String> = crate::py_split(&jstr(jget(&r, "flags")), None);
    cl.extend(strs(r.get("inc")));
    cl.extend(strs(corp.head.get("src_inc")));
    let keep = std::env::temp_dir().join(format!("lb-il2c-{}-{}", std::process::id(), md5_hex(va.as_bytes())[..8].to_string()));
    let _ = std::fs::create_dir_all(&keep);
    let src = jstr(jget(&r, "src"));
    let got = catch(|| crate::il2c::emit_unit(&src, &jstr(jget(&r, "sym")), &cl, Some(&s(&keep))));
    let _ = std::fs::remove_dir_all(&keep);
    let (unit, il) = match got {
        Ok((u, il, _)) => (u, il),
        Err(e) => {
            let kind = e.kind.rsplit('.').next().unwrap_or("").to_string();
            return match kind.as_str() {
                "Unsupported" => st_err("UNSUPPORTED", &crate::head(&e.msg, 120)),
                "SystemExit" => st_err("UNSUPPORTED", &crate::head(&format!("exit: {}", e.msg), 120)),
                _ => st_err("EMIT-ERROR", &crate::head(&format!("{}: {}", kind, e.msg), 160)),
            };
        }
    };
    let p = Path::new(outdir).join("src").join(format!("{}.cpp", va));
    let _ = std::fs::create_dir_all(p.parent().unwrap());
    crate::write_text(&s(&p), &unit).unwrap_or_else(|_| crate::no_file(&s(&p)));
    let dir = Path::new(&trace::ccache::abspath(&src)).parent().map(s).unwrap_or_default();
    cl.push(format!("/I{}", dir));
    let fl = cl.join(" ");
    let (obj, log) = w8::compile_one(&s(&p), &fl, &format!("lbi_{}", &md5_hex(format!("{}{}{}", va, fl, unit).as_bytes())[..12]));
    let Some(obj) = obj else {
        return st_err("CL-ERROR", &crate::head(&first_error(&log, false), 160));
    };
    let mut x = w8::lbench_score(&obj, &r, corp.image(), Some(&jstr(jget(&r, "sym"))));
    x.set("tuples", J::Int(il.iter().filter(|l| l.starts_with("I ")).count() as i64));
    x
}

fn run_il2c(a: &Args, rows: &[J], outdir: &str) -> Vec<J> {
    let rows: Vec<J> = rows.iter().filter(|r| opt_str(r.get("src")).is_some() && opt_str(r.get("sym")).is_some()).cloned().collect();
    let t0 = std::time::Instant::now();
    let exe = std::env::current_exe().unwrap_or_default();
    let got = w8::pool_map(a.jobs.max(1) as usize, &rows, |r| {
        let out = run_timeout(std::process::Command::new(&exe).args(["lbench", "_il2c", &a.corpus, &va_of(r), outdir]), 900.0);
        let (so, se) = out;
        so.lines().last().and_then(|l| catch(|| crate::json_loads(py_strip(l))).ok()).filter(|j| matches!(j, J::Obj(_)))
            .unwrap_or_else(|| {
                let t = if !se.is_empty() { se } else if !so.is_empty() { so } else { "no output".into() };
                let c: Vec<char> = t.chars().collect();
                st_err("EMIT-ERROR", &c[c.len().saturating_sub(160)..].iter().collect::<String>())
            })
    });
    eprintln!("  c2 {}: {} functions in {:.0} s", rows.first().map(|r| jstr(jget(r, "c2"))).unwrap_or_else(|| "-".into()), rows.len(),
              t0.elapsed().as_secs_f64());
    rows.iter().zip(got).map(|(r, g)| row_out(r, &[], &g)).collect()
}

/// subprocess.run(capture_output=True, timeout=t) -> (stdout, stderr); TimeoutExpired as Python raises it
fn run_timeout(cmd: &mut std::process::Command, t: f64) -> (String, String) {
    let mut ch = cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()
        .unwrap_or_else(|e| raise("FileNotFoundError", e.to_string()));
    let (mut so, mut se) = (ch.stdout.take().unwrap(), ch.stderr.take().unwrap());
    let ho = std::thread::spawn(move || { let mut b = vec![]; let _ = std::io::Read::read_to_end(&mut so, &mut b); b });
    let he = std::thread::spawn(move || { let mut b = vec![]; let _ = std::io::Read::read_to_end(&mut se, &mut b); b });
    let start = std::time::Instant::now();
    loop {
        if let Ok(Some(_)) = ch.try_wait() {
            break;
        }
        if start.elapsed().as_secs_f64() > t {
            let _ = ch.kill();
            raise("subprocess.TimeoutExpired", format!("Command timed out after {} seconds", t));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (String::from_utf8_lossy(&ho.join().unwrap()).into_owned(), String::from_utf8_lossy(&he.join().unwrap()).into_owned())
}

/// One lift (w8_emit or lift2il + il2c) on a worker thread: Ok((text, goto shapes, goto variants)) or Err((type, msg)).
type Lifted = Result<(String, Vec<String>, Vec<(String, String)>), (String, String)>;

struct Lifter {
    tx: std::sync::mpsc::Sender<(i64, i64, std::collections::HashSet<i64>, String)>,
    rx: std::sync::mpsc::Receiver<Lifted>,
}

fn lifter(image: String, l2c: bool) -> Lifter {
    let (tx, jrx) = std::sync::mpsc::channel::<(i64, i64, std::collections::HashSet<i64>, String)>();
    let (rtx, rx) = std::sync::mpsc::channel::<Lifted>();
    std::thread::spawn(move || {
        let img = match catch(|| open_image(&image)) {
            Ok(i) => i,
            Err(e) => {
                while jrx.recv().is_ok() {
                    let _ = rtx.send(Err((e.kind.to_string(), e.msg.clone())));
                }
                return;
            }
        };
        while let Ok((va, size, mask, flags)) = jrx.recv() {
            let got = catch(|| {
                if l2c {
                    let u = crate::unit::unit(img.clone(), va, size, Some(mask), Some(&flags), None, None);
                    (u.text, u.goto_shapes, u.goto_variants)
                } else {
                    (crate::w8_emit::emit_one(&img, va, size, mask).0, vec![], vec![])
                }
            });
            if rtx.send(got.map_err(|e| (e.kind.rsplit('.').next().unwrap_or("").to_string(), e.msg))).is_err() {
                return;
            }
        }
    });
    Lifter { tx, rx }
}

fn run_group(a: &Args, corp: &Corpus, rows: &[J], outdir: &str) -> Vec<J> {
    match a.task.as_str() {
        "src" => return run_src(a, corp, rows),
        "il2c" => return run_il2c(a, rows, outdir),
        _ => {}
    }
    let l2c = a.task == "lift2il";
    let img = corp.image();
    let image = jstr(jget(&corp.head, "image"));
    if l2c && std::env::var("L2C_INLINE").as_deref() == Ok("1") {
        raise("NotImplementedError", "lbench: L2C_INLINE=1 (il2c_lift.inline_db_for / inline_sites) not ported: x86 path");
    }
    let srcdir = Path::new(outdir).join("src");
    let _ = std::fs::create_dir_all(&srcdir);
    let mut res: Vec<(String, J)> = vec![];
    let mut tasks: Vec<(&J, (String, String, String))> = vec![];
    let mut gvar: Vec<(String, (Vec<String>, Vec<(String, String)>))> = vec![];
    let mut w = lifter(image.clone(), l2c);
    for r in rows {
        let va = va_of(r);
        let flags = jstr(jget(r, "flags"));
        let _ = w.tx.send((int16(&va), size_of(r), unpack(jget(r, "mask")), flags.clone()));
        let got = if a.emit_timeout > 0 {
            w.rx.recv_timeout(std::time::Duration::from_secs_f64(a.emit_timeout as f64)).ok()
        } else {
            w.rx.recv().ok()
        };
        let Some(got) = got else {
            // ponytail: the stalled lift keeps its thread until it ends; a fresh worker takes the next function
            w = lifter(image.clone(), l2c);
            res.push((va, st_err("TIMEOUT", &format!("lifting took over {} s", a.emit_timeout))));
            continue;
        };
        let text = match got {
            Ok((text, shapes, variants)) => {
                if !shapes.is_empty() {
                    gvar.push((va.clone(), (shapes, variants)));
                }
                text
            }
            Err((kind, msg)) => {
                let st = if kind == "Unsupported" { "UNSUPPORTED" } else { "EMIT-ERROR" };
                res.push((va, st_err(st, &format!("{}: {}", kind, crate::head(&msg, 120)))));
                continue;
            }
        };
        let p = s(&srcdir.join(format!("{}.cpp", va)));
        crate::write_text(&p, &format!("{}\n", text)).unwrap_or_else(|_| crate::no_file(&p));
        let fl = format!("{}{}", flags, if l2c { " /Z7" } else { "" });
        let tag = format!("lb_{}", &md5_hex(format!("{}{}{}{}{}", corp.name, va, fl, jstr(jget(r, "c2")), text).as_bytes())[..12]);
        tasks.push((r, (p, fl, tag)));
    }
    let t0 = std::time::Instant::now();
    let built = w8::pool_map(a.jobs.max(1) as usize, &tasks, |t| w8::compile_one(&t.1 .0, &t.1 .1, &t.1 .2));
    for ((r, _), (obj, log)) in tasks.iter().zip(&built) {
        let x = match obj {
            None => st_err("CL-ERROR", &crate::head(&first_error(log, true), 160)),
            Some(o) => w8::lbench_score(o, r, img, None),
        };
        res.push((va_of(r), x));
    }
    let get = |res: &[(String, J)], va: &str| res.iter().rev().find(|x| x.0 == va).map(|x| x.1.clone());
    let retry: Vec<&(&J, (String, String, String))> = tasks.iter().filter(|t| gvar.iter().any(|g| g.0 == va_of(t.0))).collect();
    let gv = |va: &str| gvar.iter().find(|g| g.0 == va).map(|g| g.1.clone()).unwrap();
    let firsts: Vec<J> = retry.iter().map(|t| get(&res, &va_of(t.0)).unwrap()).collect();
    let bdiff = |j: &J| j.get("bdiff").and_then(|x| x.as_i64()).unwrap_or(1 << 30);
    let stat = |j: &J| j.get("status").map(jstr).unwrap_or_default();
    let idx: Vec<usize> = (0..retry.len()).collect();
    let done = w8::pool_map(a.jobs.max(1) as usize, &idx, |&i| {
        let (r, (p, fl, _)) = retry[i];
        let (shapes, vs) = gv(&va_of(r));
        let mut best = (firsts[i].clone(), vs[0].0.clone(), vs[0].1.clone());
        if stat(&firsts[i]) != "MATCH" {
            for (name, text) in &vs[1..] {
                let tag = format!("lb_{}", &md5_hex(format!("{}{}{}{}{}", corp.name, va_of(r), fl, jstr(jget(r, "c2")), text).as_bytes())[..12]);
                let pv = format!("{}.{}.cpp", &p[..p.len() - 4], name);
                crate::write_text(&pv, &format!("{}\n", text)).unwrap_or_else(|_| crate::no_file(&pv));
                let (obj, _) = w8::compile_one(&pv, fl, &tag);
                let _ = std::fs::remove_file(&pv);
                let Some(obj) = obj else { continue };
                let sc = w8::lbench_score(&obj, r, img, None);
                if stat(&sc) == "MATCH" || stat(&best.0) != "DIFF" || bdiff(&sc) < bdiff(&best.0) {
                    best = (sc.clone(), name.clone(), text.clone());
                }
                if stat(&sc) == "MATCH" {
                    break;
                }
            }
        }
        (shapes, best, vs.len())
    });
    for (t, (shapes, (sc, name, text), nv)) in retry.iter().zip(done) {
        let va = va_of(t.0);
        let p = s(&srcdir.join(format!("{}.cpp", va)));
        crate::write_text(&p, &format!("{}\n", text)).unwrap_or_else(|_| crate::no_file(&p));
        let mut x = sc.clone();
        x.set("goto", J::List(shapes.iter().map(|g| J::Str(g.clone())).collect()));
        x.set("variant", J::Str(name));
        x.set("nvariants", J::Int(nv as i64));
        if stat(&sc) != "MATCH" {
            x.set("result", sc.get("status").cloned().unwrap_or(J::Null));
            x.set("status", J::Str("UNSUPPORTED".into()));
            let u: BTreeSet<&String> = shapes.iter().collect();
            x.set("err", J::Str(format!("goto ({}): no goto-free form matches", u.into_iter().cloned().collect::<Vec<_>>().join(", "))));
        }
        res.push((va, x));
    }
    if rows.is_empty() {
        raise("UnboundLocalError", "cannot access local variable 'r' where it is not associated with a value");
    }
    let out = rows.iter().map(|r| {
        let x = get(&res, &va_of(r)).unwrap_or_else(|| raise("KeyError", py_repr(&va_of(r))));
        row_out(r, &[], &x)
    }).collect();
    eprintln!("  c2 {}: {} functions in {:.0} s", jstr(jget(rows.last().unwrap(), "c2")), rows.len(), t0.elapsed().as_secs_f64());
    out
}

fn read_jsonl(p: &str) -> Vec<J> {
    crate::read_text(p).unwrap_or_else(|_| crate::no_file(p)).lines().map(crate::json_loads).collect()
}

fn cmd_run(a: &Args) -> i32 {
    let corp = Corpus::new(&a.corpus);
    let mut rows: Vec<J>;
    if let Some(sa) = &a.same_as {
        let vas: Vec<String> = read_jsonl(&s(&Path::new(sa).join("results.jsonl"))).iter().map(va_of).collect();
        rows = vas.iter().filter_map(|v| corp.rows.iter().rev().find(|r| &va_of(r) == v).cloned()).collect();
    } else if let Some(vf) = &a.vas {
        let text = crate::read_text(vf).unwrap_or_else(|_| crate::no_file(vf));
        let want: std::collections::HashSet<String> = crate::py_split(&text, None).iter().map(|w| {
            let w = w.to_lowercase().replace("0x", "");
            format!("{:0>8}", w)
        }).collect();
        let st: Option<Vec<String>> = a.status.as_ref().filter(|x| !x.is_empty()).map(|x| x.split(',').map(String::from).collect());
        rows = corp.rows.iter().filter(|r| want.contains(&va_of(r))
            && st.as_ref().is_none_or(|s_| s_.contains(&jstr(jget(r, "status"))))
            && a.max_size.is_none_or(|m| m == 0 || size_of(r) <= m) && a.min_size.is_none_or(|m| m == 0 || size_of(r) >= m)
            && a.flag.as_ref().is_none_or(|f| f.is_empty() || crate::py_split(&jstr(jget(r, "flags")), None).contains(f))).cloned().collect();
        if a.sample != 0 && rows.len() as i64 > a.sample {
            rows = sample(&mut rng_int(a.seed), &rows, a.sample);
        }
        rows.sort_by_key(va_of);
    } else {
        let st = a.status.as_ref().filter(|x| !x.is_empty()).map(|x| x.split(',').map(String::from).collect());
        rows = pick(&corp, st, a.sample, a.seed, a.max_size, a.min_size, a.bands);
    }
    let tag = a.tag.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| strftime("%m%d-%H%M"));
    let outdir = a.out.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| s(&bench().join(&corp.name).join(&tag)));
    let _ = std::fs::create_dir_all(&outdir);
    if let Some(c) = a.c2.as_ref().filter(|c| !c.is_empty()) {
        rows.retain(|r| &jstr(jget(r, "c2")) == c);
    }
    let builds: BTreeSet<String> = rows.iter().map(|r| jstr(jget(r, "c2"))).collect();
    let (mut ecommit, edirty) = emitter_state();
    let h_start = lifter_hash();
    if edirty && (a.task == "lift" || a.task == "lift2il") {
        eprintln!("WARNING: the lifters have uncommitted edits; this run measures a working tree, not commit {}", ecommit);
    }
    let mut cnt: Vec<(String, i64)> = vec![];
    for r in &rows {
        count_into(&mut cnt, &jstr(jget(r, "status")));
    }
    eprintln!("{}: {} functions ({}), builds [{}] -> {}", corp.name, rows.len(), dict_repr(&cnt),
              builds.iter().map(|b| py_repr(b)).collect::<Vec<_>>().join(", "), outdir);
    let sel = s(&Path::new(&outdir).join("selection.json"));
    crate::write_text(&sel, &dumps(&J::List(rows.iter().map(|r| jget(r, "va").clone()).collect()), None)).unwrap_or_else(|_| crate::no_file(&sel));
    let exe = std::env::current_exe().unwrap_or_default();
    for b in &builds {
        let args: Vec<String> = ["lbench", "run", &a.corpus, "--c2", b, "--out", &outdir, "--task", &a.task, "--emit-timeout",
                                 &a.emit_timeout.to_string(), "--jobs", &a.jobs.to_string(), "--same-as-list", &sel].iter().map(|x| x.to_string()).collect();
        let st = std::process::Command::new(&exe).args(&args).env("C2_BUILD", c2_name(b)).status();
        let rc = st.map(|s_| s_.code().unwrap_or(1)).unwrap_or(1);
        if rc != 0 {
            let mut all = vec![s(&exe)];
            all.extend(args);
            raise("subprocess.CalledProcessError", format!("Command '[{}]' returned non-zero exit status {}.",
                  all.iter().map(|x| py_repr(x)).collect::<Vec<_>>().join(", "), rc));
        }
    }
    let mut hashes: BTreeSet<String> = [lifter_hash()].into();
    for b in &builds {
        if let Ok(t) = std::fs::read_to_string(Path::new(&outdir).join(format!("part-{}.hash", b))) {
            hashes.extend(t.split_whitespace().map(String::from));
        }
    }
    hashes.insert(h_start);
    let now = emitter_state();
    if hashes.len() > 1 || now != (ecommit.clone(), edirty) {
        eprintln!("WARNING: the lifters changed during this run ({} -> {}): its functions mix versions", ecommit, now.0);
        ecommit = format!("{}+changed", ecommit);
    }
    let mut allr: Vec<J> = vec![];
    for b in &builds {
        allr.extend(read_jsonl(&s(&Path::new(&outdir).join(format!("part-{}.jsonl", b)))));
    }
    allr.sort_by_key(va_of);
    let rp = s(&Path::new(&outdir).join("results.jsonl"));
    crate::write_text(&rp, &allr.iter().map(|x| format!("{}\n", dumps(x, None))).collect::<String>()).unwrap_or_else(|_| crate::no_file(&rp));
    let mut summ = summarize(&allr);
    let opt = |v: Option<i64>| v.map(J::Int).unwrap_or(J::Null);
    for (k, v) in [("task", J::Str(a.task.clone())), ("corpus", J::Str(corp.name.clone())), ("tag", J::Str(tag)), ("seed", J::Int(a.seed)),
                   ("sample", J::Int(a.sample)), ("max_size", opt(a.max_size)), ("bands", J::Bool(a.bands)),
                   ("emitter", J::Str(file_sha(&here().join("w8_emit.py")))), ("emitter_commit", J::Str(ecommit)), ("emitter_dirty", J::Bool(edirty)),
                   ("when", J::Str(strftime("%Y-%m-%d %H:%M")))] {
        summ.set(k, v);
    }
    let sp = s(&Path::new(&outdir).join("summary.json"));
    crate::write_text(&sp, &dumps(&summ, Some(1))).unwrap_or_else(|_| crate::no_file(&sp));
    show(&summ);
    0
}

// ------------------------------------------------------------------------------------------------------ summary

fn num(j: Option<&J>) -> f64 {
    match j {
        Some(J::Float(f)) => *f,
        Some(x) => x.as_i64().unwrap_or(0) as f64,
        None => raise("KeyError", "'ins'"),
    }
}

fn biggest(rs: &[&J]) -> J {
    let m: Vec<&J> = rs.iter().filter(|r| r.get("status").map(jstr).as_deref() == Some("MATCH")
        && r.get("rins").is_some_and(|x| x.as_i64().unwrap_or(0) != 0)).copied().collect();
    let rins = |r: &J| jget(r, "rins").as_i64().unwrap_or(0);
    let maxby = |v: &[&J]| -> Option<J> {
        let mut best: Option<&J> = None;
        for r in v {
            if best.is_none_or(|b| rins(r) > rins(b)) {
                best = Some(r);
            }
        }
        best.cloned()
    };
    let top = maxby(&m);
    let cf: Vec<&J> = m.iter().filter(|r| r.get("rbr").and_then(|x| x.as_i64()).unwrap_or(0) >= 2).copied().collect();
    let top_cf = maxby(&cf);
    let f = |r: Option<J>| match r {
        None => J::Null,
        Some(r) => {
            let mut o = J::obj();
            o.set("va", jget(&r, "va").clone());
            o.set("ins", jget(&r, "rins").clone());
            o.set("branches", jget(&r, "rbr").clone());
            o.set("size", jget(&r, "size").clone());
            o
        }
    };
    let mut o = J::obj();
    o.set("any", f(top));
    o.set("branching", f(top_cf));
    o
}

fn summarize(rows: &[J]) -> J {
    let mut out = J::obj();
    let fst: BTreeSet<String> = rows.iter().map(|r| jstr(jget(r, "fstatus"))).collect();
    let fb: BTreeSet<String> = rows.iter().map(|r| format!("{}/{}", jstr(jget(r, "fstatus")), band(size_of(r)))).collect();
    let mut keys: Vec<String> = fst.into_iter().collect();
    keys.extend(fb);
    keys.push("all".into());
    for st in keys {
        let rs: Vec<&J> = rows.iter().filter(|r| {
            let f = jstr(jget(r, "fstatus"));
            st == "all" || f == st || format!("{}/{}", f, band(size_of(r))) == st
        }).collect();
        let mut c: Vec<(String, i64)> = vec![];
        for r in &rs {
            count_into(&mut c, &jstr(jget(r, "status")));
        }
        let d: Vec<&J> = rs.iter().filter(|r| jstr(jget(r, "status")) == "DIFF").copied().collect();
        let g = |k: &str| c.iter().find(|x| x.0 == k).map(|x| x.1).unwrap_or(0);
        let mut o = J::obj();
        o.set("n", J::Int(rs.len() as i64));
        for k in ["MATCH", "DIFF", "CL-ERROR", "EMIT-ERROR", "NO-SYMBOL", "NO-SOURCE", "UNSUPPORTED", "TIMEOUT"] {
            o.set(k, J::Int(g(k)));
        }
        o.set("match_pct", J::Float(w8::py_round(100.0 * g("MATCH") as f64 / rs.len().max(1) as f64, 2)));
        let med_ins = if d.is_empty() { J::Null } else {
            let mut v: Vec<&J> = d.iter().map(|r| r.get("ins").unwrap_or_else(|| raise("KeyError", "'ins'"))).collect();
            v.sort_by(|x, y| num(Some(x)).partial_cmp(&num(Some(y))).unwrap());
            v[v.len() / 2].clone()
        };
        o.set("med_ins", med_ins);
        let med_bd = if d.is_empty() { J::Null } else {
            let mut v: Vec<i64> = d.iter().map(|r| jget(r, "bdiff").as_i64().unwrap_or(0)).collect();
            v.sort();
            J::Int(v[v.len() / 2])
        };
        o.set("med_bdiff", med_bd);
        let osz = |r: &J| jget(r, "osz").as_i64().unwrap_or(0);
        o.set("short", J::Int(d.iter().filter(|r| osz(r) * 2 < size_of(r)).count() as i64));
        o.set("same_size", J::Int(d.iter().filter(|r| osz(r) == size_of(r)).count() as i64));
        o.set("near", J::Int(d.iter().filter(|r| jget(r, "bdiff").as_i64().unwrap_or(0) <= 4 && osz(r) == size_of(r)).count() as i64));
        let mut cls: Vec<(String, i64)> = vec![];
        for r in &d {
            count_into(&mut cls, &r.get("cls").map(jstr).unwrap_or_else(|| "?".into()));
        }
        let mut co = J::obj();
        for (k, v) in most_common(&cls) {
            co.set(&k, J::Int(v));
        }
        o.set("cls", co);
        o.set("biggest", biggest(&rs));
        out.set(&st, o);
    }
    out
}

fn pstr(j: Option<&J>) -> String {
    match j {
        None | Some(J::Null) => "None".into(),
        Some(x) => x.py_str(),
    }
}

fn show(summ: &J) {
    let g = |k: &str| pstr(summ.get(k));
    let dirty = summ.get("emitter_dirty").is_some_and(|x| !matches!(x, J::Null | J::Bool(false)) && x.as_i64() != Some(0));
    println!("{} {} (lifter {}, commit {}{})", g("corpus"), g("tag"), g("emitter"), g("emitter_commit"), if dirty { ", UNCOMMITTED EDITS" } else { "" });
    println!("  {:<20} {:>6} {:>6} {:>6} {:>6} {:>6} {:>7}  {:>6} {:>6} {:>6} {:>6} {:>6}", "status", "n", "MATCH", "%", "DIFF", "CLERR",
             "EMITERR/UNS", "medins", "medbd", "short", "same", "near4");
    let J::Obj(m) = summ else { return };
    for (st, s_) in m {
        if !matches!(s_, J::Obj(_)) {
            continue;
        }
        let i = |k: &str| s_.get(k).unwrap_or_else(|| raise("KeyError", py_repr(k))).as_i64().unwrap_or(0);
        println!("  {:<20} {:>6} {:>6} {:>6.2} {:>6} {:>6} {:>7}  {:>6} {:>6} {:>6} {:>6} {:>6}", st, i("n"), i("MATCH"), num(s_.get("match_pct")),
                 i("DIFF"), i("CL-ERROR"), i("EMIT-ERROR") + s_.get("UNSUPPORTED").and_then(|x| x.as_i64()).unwrap_or(0),
                 pstr(s_.get("med_ins")), pstr(s_.get("med_bdiff")), i("short"), i("same_size"), i("near"));
        if let Some(J::Obj(c)) = s_.get("cls") {
            if !c.is_empty() {
                println!("  {:<20}   {}", "", c.iter().map(|(k, v)| format!("{} {}", k, v.as_i64().unwrap_or(0))).collect::<Vec<_>>().join("  "));
            }
        }
        if st == "all" {
            if let Some(x) = s_.get("biggest").and_then(|b| b.get("any")).filter(|x| !matches!(x, J::Null)) {
                let xi = |k: &str| x.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
                let y = s_.get("biggest").and_then(|b| b.get("branching")).filter(|y| !matches!(y, J::Null));
                println!("  biggest MATCH: {}, {} instructions ({} branches, {} B){}", pstr(x.get("va")), xi("ins"), xi("branches"), xi("size"),
                         y.map(|y| format!("; with control flow: {}, {} instructions ({} branches)", pstr(y.get("va")),
                                           y.get("ins").and_then(|v| v.as_i64()).unwrap_or(0), y.get("branches").and_then(|v| v.as_i64()).unwrap_or(0)))
                             .unwrap_or_default());
            }
        }
    }
}

fn load_json(p: &str) -> J {
    crate::json_loads(&crate::read_text(p).unwrap_or_else(|_| crate::no_file(p)))
}

fn cmd_compare(a: &str, b: &str) -> i32 {
    let by = |d: &str| -> Vec<(String, J)> {
        let mut v: Vec<(String, J)> = vec![];
        for j in read_jsonl(&s(&Path::new(d).join("results.jsonl"))) {
            let k = va_of(&j);
            match v.iter_mut().find(|x| x.0 == k) {
                Some(x) => x.1 = j,
                None => v.push((k, j)),
            }
        }
        v
    };
    let (ma, mb) = (by(a), by(b));
    let ga = |v: &str| ma.iter().find(|x| x.0 == v).map(|x| &x.1).unwrap();
    let gb = |v: &str| mb.iter().find(|x| x.0 == v).map(|x| &x.1).unwrap();
    let both: BTreeSet<String> = ma.iter().map(|x| x.0.clone()).filter(|k| mb.iter().any(|y| &y.0 == k)).collect();
    show(&load_json(&s(&Path::new(a).join("summary.json"))));
    show(&load_json(&s(&Path::new(b).join("summary.json"))));
    let st = |j: &J| jstr(jget(j, "status"));
    let gained = both.iter().filter(|v| st(gb(v)) == "MATCH" && st(ga(v)) != "MATCH").count();
    let lost: Vec<&String> = both.iter().filter(|v| st(ga(v)) == "MATCH" && st(gb(v)) != "MATCH").collect();
    let mut trans: Vec<(String, i64)> = vec![];
    let mut pairs: Vec<(String, String)> = vec![];
    for v in &both {
        let (x, y) = (st(ga(v)), st(gb(v)));
        if x != y {
            let k = format!("{}\u{1}{}", x, y);
            if !trans.iter().any(|t| t.0 == k) {
                pairs.push((x, y));
            }
            count_into(&mut trans, &k);
        }
    }
    println!("on {} common functions: +{} MATCH, -{} MATCH (regressions)", both.len(), gained, lost.len());
    for (k, n) in most_common(&trans) {
        let (x, y) = k.split_once('\u{1}').unwrap();
        println!("  {:<10} -> {:<10} {}", x, y, n);
    }
    if !lost.is_empty() {
        println!("  lost: {}", lost.iter().take(30).map(|s_| s_.as_str()).collect::<Vec<_>>().join(" "));
    }
    let ins = |j: &J| num(j.get("ins"));
    let closer = both.iter().filter(|v| st(ga(v)) == "DIFF" && st(gb(v)) == "DIFF" && ins(gb(v)) > ins(ga(v))).count();
    let farther = both.iter().filter(|v| st(ga(v)) == "DIFF" && st(gb(v)) == "DIFF" && ins(gb(v)) < ins(ga(v))).count();
    println!("  DIFF both: ins up {}, down {}", closer, farther);
    (!lost.is_empty()) as i32
}

fn corpus_path(c: &str) -> String {
    if Path::new(c).exists() {
        return c.to_string();
    }
    let p = w8::corpus_outdir().join(format!("{}.jsonl", c));
    if p.exists() {
        return s(&p);
    }
    eprintln!("lbench: no corpus {} (neither a file nor {}; build it with tools/corpus.py)", c, s(&p));
    std::process::exit(1)
}

// ------------------------------------------------------------------------------------------------------ CLI

const TOP_USAGE: &str = "usage: lbench.py [-h] {run,show,compare} ...\n";

fn run_parser() -> crate::argp::Parser {
    use crate::argp::*;
    let usage = "usage: lbench.py run [-h] [--status STATUS] [--sample SAMPLE] [--seed SEED]
                     [--max-size MAX_SIZE] [--min-size MIN_SIZE] [--jobs JOBS]
                     [--task {lift,src,il2c,lift2il}]
                     [--emit-timeout EMIT_TIMEOUT] [--bands] [--tag TAG]
                     [--out OUT] [--same-as SAME_AS] [--vas VAS] [--flag FLAG]
                     [--c2 C2]
                     corpus
";
    Parser {
        prog: "lbench.py run",
        usage: usage.into(),
        help: format!("{}
positional arguments:
  corpus

options:
  -h, --help            show this help message and exit
  --status STATUS
  --sample SAMPLE       functions per status (0 = all)
  --seed SEED
  --max-size MAX_SIZE
  --min-size MIN_SIZE
  --jobs JOBS
  --task {{lift,src,il2c,lift2il}}
                        lift: the lifter's unit; src: the function's own
                        source (checks the corpus, classifies its misses)
  --emit-timeout EMIT_TIMEOUT
                        seconds one function's lifting may take (TIMEOUT)
  --bands               sample per (status, size band): <=64, 65-256, 257-1K,
                        >1K
  --tag TAG
  --out OUT
  --same-as SAME_AS     a run directory: lift exactly its functions
  --vas VAS             a file of VAs (whitespace separated): run exactly
                        those rows (--status / --max-size / --flag narrow
                        them, --sample N takes a random N of them, 0 = all)
  --flag FLAG           with --vas: keep rows whose flags contain this word
                        (e.g. /Od)
  --c2 C2               only the rows of this compiler build (a corpus build
                        name, e.g. 13.10.3052)
", usage),
        args: vec![pos("corpus"), opt(&["--status"], "status"), opt(&["--sample"], "sample").int(Some(300)), opt(&["--seed"], "seed").int(Some(1)),
                   opt(&["--max-size"], "max_size").int(None), opt(&["--min-size"], "min_size").int(None), opt(&["--jobs"], "jobs").int(Some(4)),
                   opt(&["--task"], "task").choices(&["lift", "src", "il2c", "lift2il"]).dflt("lift"),
                   opt(&["--emit-timeout"], "emit_timeout").int(Some(60)), flag(&["--bands"], "bands"), opt(&["--tag"], "tag"),
                   opt(&["--out"], "out"), opt(&["--same-as"], "same_as"), opt(&["--vas"], "vas"), opt(&["--flag"], "flag"),
                   opt(&["--same-as-list"], "same_as_list"), opt(&["--c2"], "c2")],
    }
}

fn simple_parser(prog: &'static str, usage: &str, names: &[&'static str], width: usize) -> crate::argp::Parser {
    let mut help = format!("{}\npositional arguments:\n", usage);
    for n in names {
        help.push_str(&format!("  {}\n", n));
    }
    help.push_str(&format!("\noptions:\n  -h, --help{}show this help message and exit\n", " ".repeat(width)));
    crate::argp::Parser { prog, usage: usage.into(), help, args: names.iter().map(|n| crate::argp::pos(n)).collect() }
}

fn top_error(msg: &str) -> ! {
    eprint!("{}lbench.py: error: {}\n", TOP_USAGE, msg);
    std::process::exit(2)
}

fn main_(argv: Vec<String>) -> i32 {
    if argv.first().map(String::as_str) == Some("_il2c") {
        let g = |i: usize| argv.get(i).cloned().unwrap_or_else(|| raise("TypeError", "il2c_one() missing required positional arguments"));
        println!("{}", dumps(&il2c_one(&g(1), &g(2), &g(3)), None));
        return 0;
    }
    let Some(cmd) = argv.first().cloned() else { top_error("the following arguments are required: cmd") };
    if cmd == "-h" || cmd == "--help" {
        print!("{}\npositional arguments:\n  {{run,show,compare}}\n\noptions:\n  -h, --help          show this help message and exit\n", TOP_USAGE);
        return 0;
    }
    if cmd.starts_with('-') {
        top_error("the following arguments are required: cmd");
    }
    let rest = argv[1..].to_vec();
    match cmd.as_str() {
        "show" => {
            let a = simple_parser("lbench.py show", "usage: lbench.py show [-h] run\n", &["run"], 2).parse(&rest);
            show(&load_json(&s(&Path::new(a.get("run").unwrap()).join("summary.json"))));
            0
        }
        "compare" => {
            let a = simple_parser("lbench.py compare", "usage: lbench.py compare [-h] a b\n", &["a", "b"], 2).parse(&rest);
            cmd_compare(a.get("a").unwrap(), a.get("b").unwrap())
        }
        "run" => {
            let n = run_parser().parse(&rest);
            let o = |k: &str| n.get(k).map(String::from);
            let oi = |k: &str| n.get(k).map(|_| n.int(k));
            let a = Args {
                corpus: corpus_path(n.get("corpus").unwrap()), status: o("status"), sample: n.int("sample"), seed: n.int("seed"),
                max_size: oi("max_size"), min_size: oi("min_size"), jobs: n.int("jobs"), task: o("task").unwrap(),
                emit_timeout: n.int("emit_timeout"), bands: n.flag("bands"), tag: o("tag"), out: o("out"), same_as: o("same_as"),
                vas: o("vas"), flag: o("flag"), same_as_list: o("same_as_list"), c2: o("c2"),
            };
            if let Some(sl) = a.same_as_list.clone().filter(|x| !x.is_empty()) {
                let corp = Corpus::new(&a.corpus);
                let sel = load_json(&sl);
                let rows: Vec<J> = sel.list().iter().map(|v| corp.rows.iter().rev().find(|x| jget(x, "va") == v).cloned()
                    .unwrap_or_else(|| raise("KeyError", py_repr(&jstr(v))))).collect();
                let c2 = a.c2.clone();
                let rows: Vec<J> = rows.into_iter().filter(|x| Some(jstr(jget(x, "c2"))) == c2).collect();
                let h0 = lifter_hash();
                let out = a.out.clone().unwrap_or_else(|| raise("TypeError", "expected str, bytes or os.PathLike object, not NoneType"));
                let res = run_group(&a, &corp, &rows, &out);
                let c2s = c2.unwrap_or_else(|| "None".into());
                let pp = s(&Path::new(&out).join(format!("part-{}.jsonl", c2s)));
                crate::write_text(&pp, &res.iter().map(|x| format!("{}\n", dumps(x, None))).collect::<String>()).unwrap_or_else(|_| crate::no_file(&pp));
                let hp = s(&Path::new(&out).join(format!("part-{}.hash", c2s)));
                crate::write_text(&hp, &format!("{} {}\n", h0, lifter_hash())).unwrap_or_else(|_| crate::no_file(&hp));
                return 0;
            }
            cmd_run(&a)
        }
        other => top_error(&format!("argument cmd: invalid choice: {} (choose from run, show, compare)", py_repr(other))),
    }
}

/// `c2scope lbench ..` = tools/lbench.py
pub fn run(argv: Vec<String>) -> i32 {
    match catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "lbench"),
    }
}
