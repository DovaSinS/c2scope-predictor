//! lift2il64's checking: flag_sets, fp_mode, check, _one and the bench (random.Random(seed).shuffle included).

use crate::img::Image;
use crate::opts::{jstr, pystr, Opts};
use crate::{guard, variants, Entry, Index};
use metrics::x64check::{self, Pe};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

pub struct Cfg {
    pub binary: String,
    pub flags: Option<Vec<Vec<String>>>,
    pub extra: Vec<Vec<String>>,
    pub only_extra: bool,
    pub fp_fallback: bool,
}

/// lift2il64.fp_mode
pub fn fp_mode(img: &Image, va: u64, size: Option<u64>) -> Option<&'static str> {
    let ins = img.insns(va, size.filter(|&s| s != 0).unwrap_or(0x400) as usize);
    let mut mode = None;
    for (k, i) in ins.iter().enumerate() {
        if !matches!(i.m(), "ucomiss" | "comiss" | "ucomisd" | "comisd") {
            continue;
        }
        mode = mode.or(Some("compare"));
        let nxt: Vec<&str> = ins[k + 1..ins.len().min(k + 3)].iter().map(|x| x.m()).collect();
        if nxt.first().map_or(false, |m| matches!(*m, "jp" | "jnp")) {
            mode = Some("precise");
            break;
        }
        if nxt.first().map_or(false, |m| matches!(*m, "je" | "jne" | "sete" | "setne")) {
            mode = Some("fast");
        }
    }
    mode
}

/// lift2il64.flag_sets
pub fn flag_sets(img: &Image, cfg: &Cfg, va: u64, entry: Option<&Entry>) -> Vec<Vec<String>> {
    if let Some(f) = &cfg.flags {
        return f.clone();
    }
    let extra = cfg.extra.clone();
    if cfg.only_extra {
        return extra;
    }
    let mut sets: Vec<Vec<String>> = entry.and_then(|e| e.flags.clone()).filter(|f| !f.is_empty())
        .unwrap_or_else(|| vec![vec!["/O2".into(), "/GS-".into()]]);
    if sets.iter().any(|s| s.iter().any(|f| f.starts_with("/fp:"))) {
        sets.extend(extra);
        return sets;
    }
    let fast: Vec<Vec<String>> = sets.iter().map(|s| { let mut s = s.clone(); s.push("/fp:fast".into()); s }).collect();
    let fp = fp_mode(img, va, entry.map(|e| e.size));
    let mut out = vec![];
    if fp == Some("fast") {
        out.extend(fast);
        out.extend(sets);
    } else if fp == Some("precise") || !cfg.fp_fallback && fp != Some("compare") {
        out.extend(sets);
    } else {
        out.extend(sets);
        out.extend(fast);
    }
    out.extend(extra);
    out
}

pub struct Res {
    pub r: x64check::CheckResult,
    pub metrics: Option<metrics::x64::Metrics>,
    pub opts: Option<Opts>,
}

fn jlist(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(", "))
}

/// lift2il64.check
pub fn check(img: &Image, pe: &Pe, cfg: &Cfg, va: u64, size: u64, text: &str, workdir: &str, entry: Option<&Entry>)
             -> Result<Res, String> {
    let mut sets = flag_sets(img, cfg, va, entry);
    static FL: OnceLock<Regex> = OnceLock::new();
    if cfg.flags.is_none() && !FL.get_or_init(|| Regex::new(r"\b(float|double|__m128\w*)\b").unwrap()).is_match(text) {
        let keep: Vec<Vec<String>> = sets.iter().filter(|f| !f.iter().any(|x| x == "/fp:fast") || cfg.extra.contains(f)).cloned().collect();
        if !keep.is_empty() {
            sets = keep;
        }
    }
    check_sets(pe, va, size, text, workdir, &sets)
}

/// lift2il64.check after its flag sets are chosen (no Image: threads share only the Pe)
pub fn check_sets(pe: &Pe, va: u64, size: u64, text: &str, workdir: &str, sets: &[Vec<String>]) -> Result<Res, String> {
    let d = std::path::Path::new(workdir).join(format!("{:x}", va));
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let Some(first) = sets.first() else { return Err("IndexError: list index out of range".into()) };
    let pack = format!("{{\"address\": \"0x{:x}\", \"size\": {}, \"name\": \"FUN_{:x}\", \"flags\": {}, \"accept_also\": [{}]}}",
                       va, size, va, jlist(first), sets[1..].iter().map(|s| jlist(s)).collect::<Vec<_>>().join(", "));
    std::fs::write(d.join("pack.json"), pack).map_err(|e| e.to_string())?;
    let src = d.join("lifted.cpp");
    write_text(&src, text).map_err(|e| e.to_string())?;
    let diff = d.join("diff.txt");
    let mut best: Option<Res> = None;
    for fl in sets {
        let r = x64check::check(pe, va, size as usize, &src.to_string_lossy(), fl, false, Some(&diff.to_string_lossy()))?;
        if r.status == "match" {
            return Ok(Res { r, metrics: None, opts: None });
        }
        let metrics = r.rows.as_ref().filter(|x| !x.0.is_empty() || !x.1.is_empty())
            .map(|(a, b)| metrics::x64::metrics(a, b, r.extent.map(|e| e as i64)));
        let key = |x: &Res| x.r.differing.unwrap_or(1 << 30);
        let cand = Res { r, metrics, opts: None };
        if best.as_ref().map_or(true, |b| key(&cand) < key(b)) {
            best = Some(cand);
        }
    }
    Ok(best.unwrap())
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// a bench row: (key, JSON value text) in Python's insertion order
pub type Row = Vec<(String, String)>;

pub fn row_get<'r>(r: &'r Row, k: &str) -> Option<&'r str> {
    r.iter().find(|x| x.0 == k).map(|x| x.1.as_str())
}

fn unq(v: &str) -> String {
    serde_json::from_str::<String>(v).unwrap_or_default()
}

/// lift2il64._one
pub fn one(img: &Image, pe: &Pe, cfg: &Cfg, va: u64, entry: &Entry, workdir: &str) -> Row {
    let size = entry.size;
    let t0 = std::time::Instant::now();
    let mut out: Row = vec![("va".into(), jstr(&format!("{:x}", va))), ("size".into(), size.to_string())];
    let vs = match guard(|| variants(img, va, size)) {
        Ok(v) => v,
        Err(e) => {
            let (st, why) = match e.kind.as_str() {
                "Unsupported" => ("UNSUPPORTED", trunc(&e.msg, 100)),
                "EmitUnsupported" => ("UNSUPPORTED", format!("emit: {}", trunc(&e.msg, 100))),
                k => ("ERROR", trunc(&format!("{}: {}", k, e.msg), 140)),
            };
            out.push(("status".into(), jstr(st)));
            out.push(("why".into(), jstr(&why)));
            return out;
        }
    };
    let mut res: Option<Res> = None;
    let wd = std::path::Path::new(workdir).join(format!("{:x}", va));
    let mut err = None;
    for (n, (o, text)) in vs.iter().enumerate() {
        let mut r = match check(img, pe, cfg, va, size, text, workdir, Some(entry)) {
            Ok(r) => r,
            Err(e) => {
                err = Some(e);
                break;
            }
        };
        r.opts = Some(o.clone());
        let better = match &res {
            None => true,
            Some(b) => r.r.status == "match" || (b.r.status != "match" && r.r.differing.unwrap_or(1 << 30) < b.r.differing.unwrap_or(1 << 30)),
        };
        let m = r.r.status == "match";
        if better {
            res = Some(r);
            if n > 0 {
                let _ = write_text(&wd.join("lifted.cpp"), text);
            }
        }
        if m {
            break;
        }
    }
    if let Some(e) = err {
        out.push(("status".into(), jstr("CHECK-ERROR")));
        out.push(("why".into(), jstr(&trunc(&format!("RuntimeError: {}", e), 140))));
        return out;
    }
    let Some(res) = res else {
        out.push(("status".into(), jstr("CHECK-ERROR")));
        out.push(("why".into(), jstr("TypeError: 'NoneType' object is not subscriptable")));
        return out;
    };
    let ro = res.opts.clone().unwrap();
    if Some(&ro) != vs.last().map(|x| &x.0) && res.r.status != "match" {
        if let Some((_, t)) = vs.iter().rev().find(|(o, _)| o.repr() == ro.repr()) {
            let _ = write_text(&wd.join("lifted.cpp"), t);
        }
    }
    out.push(("opts".into(), ro.json()));
    let st = res.r.status.clone();
    let ninst = img.insns(va, size as usize).len();
    let stu = match st.as_str() {
        "match" => "MATCH".to_string(),
        "no match" => "DIFF".to_string(),
        "does not build" => "CL-ERROR".to_string(),
        s => s.to_uppercase(),
    };
    out.push(("status".into(), jstr(&stu)));
    out.push(("ninst".into(), ninst.to_string()));
    out.push(("diff".into(), res.r.differing.map_or("null".into(), |d| d.to_string())));
    out.push(("flags".into(), jstr(&res.r.flags.join(" "))));
    out.push(("secs".into(), pyfloat1(t0.elapsed().as_secs_f64())));
    if let Some(m) = &res.metrics {
        out.push(("edits".into(), m.edits.to_string()));
        out.push(("shape".into(), m.edits_noreg.to_string()));
        out.push(("mapcost".into(), m.mapcost.to_string()));
        out.push(("n_orig".into(), m.n_orig.to_string()));
    }
    if st == "does not build" {
        out.push(("why".into(), jstr(&trunc(&res.r.errors.join("; "), 160))));
    }
    if st == "no match" && res.r.differing.is_none() {
        out.push(("why".into(), jstr(&trunc(&res.r.errors.join("; "), 160))));
    }
    out
}

fn pyfloat1(x: f64) -> String {
    let v = (x * 10.0).round() / 10.0;
    if v.fract() == 0.0 { format!("{:.1}", v) } else { format!("{}", v) }
}

pub fn row_json(r: &Row) -> String {
    format!("{{{}}}", r.iter().map(|(k, v)| format!("{}: {}", jstr(k), v)).collect::<Vec<_>>().join(", "))
}

/// json.dump(rows, f, indent=0)
pub fn rows_json_indent0(rows: &[Row]) -> String {
    if rows.is_empty() {
        return "[]".into();
    }
    let mut s = String::from("[\n");
    let items: Vec<String> = rows.iter().map(|r| {
        let fields: Vec<String> = r.iter().map(|(k, v)| {
            let v = if v.starts_with('{') && v != "{}" {
                // a nested dict (opts): one member per line
                let inner = &v[1..v.len() - 1];
                format!("{{\n{}\n}}", split_top(inner).join(",\n"))
            } else {
                v.clone()
            };
            format!("{}: {}", jstr(k), v)
        }).collect();
        format!("{{\n{}\n}}", fields.join(",\n"))
    }).collect();
    s.push_str(&items.join(",\n"));
    s.push_str("\n]");
    s
}

fn split_top(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut d, mut q) = (vec![], String::new(), 0i32, false);
    let mut esc = false;
    for c in s.chars() {
        if q {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                q = false;
            }
            continue;
        }
        match c {
            '"' => {
                q = true;
                cur.push(c);
            }
            '{' | '[' => {
                d += 1;
                cur.push(c);
            }
            '}' | ']' => {
                d -= 1;
                cur.push(c);
            }
            ',' if d == 0 => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Python's random.Random(seed).shuffle(x) (MT19937, init_by_array, _randbelow by getrandbits)
pub struct Mt {
    mt: [u32; 624],
    i: usize,
}

impl Mt {
    pub fn new(seed: i64) -> Mt {
        let mut n = seed.unsigned_abs() as u128;
        let mut key = vec![];
        while n > 0 {
            key.push((n & 0xffff_ffff) as u32);
            n >>= 32;
        }
        if key.is_empty() {
            key.push(0);
        }
        let mut m = Mt { mt: [0; 624], i: 624 };
        m.mt[0] = 19650218;
        for i in 1..624 {
            m.mt[i] = 1812433253u32.wrapping_mul(m.mt[i - 1] ^ (m.mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..624.max(key.len()) {
            m.mt[i] = (m.mt[i] ^ (m.mt[i - 1] ^ (m.mt[i - 1] >> 30)).wrapping_mul(1664525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                m.mt[0] = m.mt[623];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..623 {
            m.mt[i] = (m.mt[i] ^ (m.mt[i - 1] ^ (m.mt[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                m.mt[0] = m.mt[623];
                i = 1;
            }
        }
        m.mt[0] = 0x8000_0000;
        m
    }

    fn next(&mut self) -> u32 {
        if self.i >= 624 {
            for k in 0..624 {
                let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % 624] & 0x7fff_ffff);
                self.mt[k] = self.mt[(k + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_b0df } else { 0 };
            }
            self.i = 0;
        }
        let mut y = self.mt[self.i];
        self.i += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    fn below(&mut self, n: u64) -> u64 {
        let k = 64 - n.leading_zeros();
        loop {
            let r = (self.next() >> (32 - k)) as u64;
            if r < n {
                return r;
            }
        }
    }

    pub fn shuffle<T>(&mut self, x: &mut [T]) {
        for i in (1..x.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            x.swap(i, j);
        }
    }
}

/// the bench: rows printed as they come (in input order), then the summary
pub fn bench(cfg: &Cfg, idx: &Index, vas: &[u64], jobs: usize, workdir: &str, json: Option<&str>) -> i32 {
    let n = vas.len();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Row)>();
    let mut rows: Vec<Row> = vec![];
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1).min(n.max(1)) {
            let tx = tx.clone();
            let next = &next;
            s.spawn(move || {
                let img = Image::load(&cfg.binary);
                let pe = Pe::load(&cfg.binary);
                loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if k >= n {
                        break;
                    }
                    let va = vas[k];
                    let row = match (&img, &pe) {
                        (Ok(img), Ok(pe)) => one(img, pe, cfg, va, &idx[&va], workdir),
                        (Err(e), _) | (_, Err(e)) => vec![("va".into(), jstr(&format!("{:x}", va))), ("status".into(), jstr("ERROR")),
                                                         ("why".into(), jstr(&trunc(e, 140)))],
                    };
                    if tx.send((k, row)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pend: HashMap<usize, Row> = HashMap::new();
        let mut at = 0;
        for (k, r) in rx {
            pend.insert(k, r);
            while let Some(r) = pend.remove(&at) {
                println!("{}", row_json(&r));
                use std::io::Write;
                let _ = std::io::stdout().flush();
                rows.push(r);
                at += 1;
            }
        }
    });
    summary(&rows);
    if let Some(p) = json {
        let _ = write_text(std::path::Path::new(p), &rows_json_indent0(&rows));
    }
    0
}

pub fn summary(rows: &[Row]) {
    let mut c: Vec<(String, usize)> = vec![];
    for r in rows {
        let st = unq(row_get(r, "status").unwrap_or("\"\""));
        match c.iter_mut().find(|x| x.0 == st) {
            Some(x) => x.1 += 1,
            None => c.push((st, 1)),
        }
    }
    println!("summary: {{{}}} of {}", c.iter().map(|(k, v)| format!("{}: {}", pystr(k), v)).collect::<Vec<_>>().join(", "), rows.len());
    static NUM: OnceLock<Regex> = OnceLock::new();
    let num = NUM.get_or_init(|| Regex::new(r"0x[0-9a-f]+|\d+").unwrap());
    let mut why: Vec<(String, usize)> = vec![];
    for r in rows {
        let st = unq(row_get(r, "status").unwrap_or("\"\""));
        let w = row_get(r, "why").map(unq).unwrap_or_default();
        if st == "MATCH" || w.is_empty() {
            continue;
        }
        let w = num.replace_all(&w, "N").into_owned();
        match why.iter_mut().find(|x| x.0 == w) {
            Some(x) => x.1 += 1,
            None => why.push((w, 1)),
        }
    }
    why.sort_by(|a, b| b.1.cmp(&a.1));
    for (w, n) in why.iter().take(25) {
        println!("  {:4}  {}", n, w);
    }
}

/// open(path, "w").write(s): text mode (CRLF line ends on Windows)
pub fn write_text(p: &std::path::Path, s: &str) -> std::io::Result<()> {
    let s = if cfg!(windows) { s.replace('\n', "\r\n") } else { s.to_string() };
    // ponytail: retry a Windows sharing violation (os error 32: a scanner still holds the file just written; seen on
    // tidy_try.cpp and lifted.cpp), 40 x 50 ms
    let mut tries = 0;
    loop {
        match std::fs::write(p, &s) {
            Err(e) if e.raw_os_error() == Some(32) && tries < 40 => tries += 1,
            r => return r,
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
