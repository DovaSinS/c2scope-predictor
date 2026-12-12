//! tidycheck64.py: tidy64 candidates checked with x64check at /W3 (a candidate counts only when it matches and builds
//! without warnings); `one` for a pack dir, `bench` over a lift2il64 bench's matches (with the reverse / greedy searches).

use crate::bench::write_text;
use crate::opts::{jstr, pystr};
use crate::regfix::{pjoin, read_text, tb};
use crate::tidy::{self, TOpts, TV};
use metrics::x64check::{self, CheckResult, Pe};
use std::collections::BTreeSet;

/// a JSON value printed as Python's json module does
pub enum J {
    Raw(String),
    List(Vec<J>),
    Obj(Vec<(String, J)>),
}

fn js(s: &str) -> J {
    J::Raw(jstr(s))
}

impl J {
    pub fn dumps(&self) -> String {
        match self {
            J::Raw(s) => s.clone(),
            J::List(v) => format!("[{}]", v.iter().map(|x| x.dumps()).collect::<Vec<_>>().join(", ")),
            J::Obj(v) => format!("{{{}}}", v.iter().map(|(k, x)| format!("{}: {}", jstr(k), x.dumps())).collect::<Vec<_>>().join(", ")),
        }
    }
    /// json.dump(..., indent=0)
    pub fn indent0(&self) -> String {
        match self {
            J::Raw(s) => s.clone(),
            J::List(v) if v.is_empty() => "[]".into(),
            J::Obj(v) if v.is_empty() => "{}".into(),
            J::List(v) => format!("[\n{}\n]", v.iter().map(|x| x.indent0()).collect::<Vec<_>>().join(",\n")),
            J::Obj(v) => format!("{{\n{}\n}}", v.iter().map(|(k, x)| format!("{}: {}", jstr(k), x.indent0())).collect::<Vec<_>>().join(",\n")),
        }
    }
}

fn topts_j(o: &TOpts) -> J {
    J::Obj(o.keys.iter().map(|(k, v)| (k.clone(), match v {
        TV::Int(i) => J::Raw(i.to_string()),
        TV::Set(s) => J::List(s.iter().map(|x| js(x)).collect()),
    })).collect())
}

/// the x64check result dict, keys in Python's order
fn result_j(r: &CheckResult, va: u64) -> Vec<(String, J)> {
    let mut o = vec![("address".to_string(), js(&format!("0x{:x}", va))),
                     ("flags".to_string(), J::List(r.flags.iter().map(|f| js(f)).collect()))];
    if let Some(t) = &r.target {
        o.push(("target".into(), js(t)));
    }
    if let Some((a, b)) = &r.rows {
        let l = |x: &[(String, String)]| J::List(x.iter().map(|(p, q)| J::List(vec![js(p), js(q)])).collect());
        o.push(("rows".into(), J::List(vec![l(a), l(b)])));
        o.push(("extent".into(), J::Raw(r.extent.map_or("null".into(), |e| e.to_string()))));
    }
    o.push(("status".into(), js(&r.status)));
    if r.status != "match" {
        o.push(("errors".into(), J::List(r.errors.iter().map(|e| js(e)).collect())));
    }
    if let Some(d) = r.differing {
        o.push(("differing_instructions".into(), J::Raw(d.to_string())));
        o.push(("diff".into(), js(r.diff.as_deref().unwrap_or(""))));
    }
    o
}

struct Ctx {
    pe: Pe,
}

fn pack_json(pack: &str) -> Result<serde_json::Value, String> {
    let p = pjoin(pack, "pack.json");
    let s = std::fs::read_to_string(&p).map_err(|_| format!("FileNotFoundError: [Errno 2] No such file or directory: {}", pystr(&p)))?;
    serde_json::from_str(&s).map_err(|e| format!("json.decoder.JSONDecodeError: {}", e))
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

impl Ctx {
    /// check_text: the x64check result for one candidate under each accepted flag set (match only when clean at /W3)
    fn check_text(&self, text: &str, pack: &str, flags: Option<&[String]>) -> Result<(CheckResult, u64), String> {
        let pj = pack_json(pack)?;
        let src = pjoin(pack, "tidy_try.cpp");
        write_text(std::path::Path::new(&src), text).map_err(|e| format!("{}: {}", src, e))?;
        let va = u64::from_str_radix(pj["address"].as_str().unwrap_or("0").trim_start_matches("0x"), 16).unwrap_or(0);
        let size = pj["size"].as_u64().unwrap_or(0) as usize;
        let sets: Vec<Vec<String>> = match flags {
            Some(f) => vec![f.to_vec()],
            None => std::iter::once(strs(&pj["flags"])).chain(pj["accept_also"].as_array().into_iter().flatten().map(strs)).collect(),
        };
        let mut best = None;
        for fl in sets {
            let r = x64check::check(&self.pe, va, size, &src, &fl, true, None)?;
            if r.status == "match" {
                return Ok((r, va));
            }
            if best.is_none() {
                best = Some(r);
            }
        }
        best.map(|b| (b, va)).ok_or_else(|| "TypeError: 'NoneType' object is not subscriptable".into())
    }

    /// one: (rung, text, result) of the first candidate that matches, else (None, None, the last result or the refusal)
    fn one(&self, text: &str, pack: &str, flags: Option<&[String]>) -> Result<(Option<TOpts>, Option<String>, J), String> {
        let cands = match tidy::tidy(text) {
            Ok(c) => c,
            Err(e) if e.kind == "ValueError" => {
                return Ok((None, None, J::Obj(vec![("status".into(), js("tidy-refused")), ("why".into(), js(&e.msg))])));
            }
            Err(e) => return Err(format!("{}: {}", e.kind, e.msg)),
        };
        let mut last = J::Raw("null".into());
        for (o, t) in cands {
            let (r, va) = self.check_text(&t, pack, flags)?;
            if r.status == "match" {
                return Ok((Some(o), Some(t), J::Obj(result_j(&r, va))));
            }
            let mut d = result_j(&r, va);
            d.push(("opts".into(), topts_j(&o)));
            last = J::Obj(d);
        }
        Ok((None, None, last))
    }

    /// greedy: from a matching rung, add copy / inline moves one at a time, keeping each that still matches
    fn greedy(&self, text: &str, pack: &str, o: &TOpts, budget: usize) -> Result<(TOpts, Option<String>, Option<CheckResult>), String> {
        let set = |k: &str| TV::Set(o.set_of(k).cloned().unwrap_or_default());
        let mut o = o.with("inline", TV::Int(1)).with("copy", TV::Int(1)).with("copy_allow", set("copy_allow"))
            .with("inline_allow", set("inline_allow"));
        let (mut best_t, mut best_r) = (None, None);
        let mut tried: BTreeSet<(String, String)> = BTreeSet::new();
        let mut n = 0;
        while n < budget {
            let moves: Vec<(String, String)> = tidy::candidates(text, &o).map_err(|e| format!("{}: {}", e.kind, e.msg))?
                .into_iter().filter(|m| !tried.contains(m)).collect();
            if moves.is_empty() {
                break;
            }
            let mut progressed = false;
            for m in moves {
                tried.insert(m.clone());
                let key = if m.0 == "copy" { "copy_allow" } else { "inline_allow" };
                let mut s = o.set_of(key).cloned().unwrap_or_default();
                s.insert(m.1.clone());
                let o2 = o.with(key, TV::Set(s));
                let Ok(t) = tidy::tidy_one(text, &o2, None) else { continue };
                n += 1;
                let (r, _) = self.check_text(&t, pack, None)?;
                if r.status == "match" {
                    (o, best_t, best_r, progressed) = (o2, Some(t), Some(r), true);
                    break;
                }
                if n >= budget {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok((o, best_t, best_r))
    }

    /// reverse: from the most rewritten rungs, keep variables one at a time until it matches, then give back the
    /// kept ones the match does not need
    fn reverse(&self, text: &str, pack: &str, budget: usize) -> Result<Option<(TOpts, String, CheckResult)>, String> {
        for o in tidy::ladder().into_iter().take(2) {
            let mut applied = BTreeSet::new();
            if tidy::tidy_one(text, &o, Some(&mut applied)).is_err() {
                continue;
            }
            let (mut block, mut n): (BTreeSet<String>, usize) = (BTreeSet::new(), 0);
            while n < budget {
                let mut best: Option<(Option<String>, String, CheckResult, usize)> = None;
                for v in applied.difference(&block).cloned().collect::<Vec<_>>() {
                    n += 1;
                    let mut b = block.clone();
                    b.insert(v.clone());
                    let Ok(t) = tidy::tidy_one(text, &o.with("block", TV::Set(b)), None) else { continue };
                    let (r, _) = self.check_text(&t, pack, None)?;
                    if r.status == "match" {
                        best = Some((Some(v), t, r, 0));
                        break;
                    }
                    if let Some(d) = r.differing {
                        if best.as_ref().map_or(true, |b| d < b.3) {
                            best = Some((Some(v), t, r, d));
                        }
                    }
                    if n >= budget {
                        break;
                    }
                }
                let Some(mut best) = best else { break };
                block.insert(best.0.clone().unwrap());
                if best.2.status == "match" {
                    for v in block.clone() {
                        let mut b = block.clone();
                        b.remove(&v);
                        let t = tidy::tidy_one(text, &o.with("block", TV::Set(b)), None).map_err(|e| format!("{}: {}", e.kind, e.msg))?;
                        let (rr, _) = self.check_text(&t, pack, None)?;
                        if rr.status == "match" {
                            block.remove(&v);
                            best = (None, t, rr, 0);
                        }
                    }
                    return Ok(Some((o.with("block", TV::Set(block)), best.1, best.2)));
                }
            }
        }
        Ok(None)
    }

    fn bench_one(&self, va: &str, flags: &[String], root: &str, out: &str) -> Result<Vec<(String, J)>, String> {
        let t0 = std::time::Instant::now();
        let src = pjoin(&pjoin(root, va), "lifted.cpp");
        let d = pjoin(out, va);
        let _ = std::fs::create_dir_all(&d);
        let p = pjoin(&pjoin(root, va), "pack.json");
        let pk = std::fs::read_to_string(&p).map_err(|_| format!("FileNotFoundError: [Errno 2] No such file or directory: {}", pystr(&p)))?;
        let fl = format!("\"flags\": [{}]", flags.iter().map(|f| jstr(f)).collect::<Vec<_>>().join(", "));
        let pk = regex::Regex::new(r#""flags": \[[^\]]*\]"#).unwrap().replace(&pk, regex::NoExpand(&fl)).into_owned();
        std::fs::write(pjoin(&d, "pack.json"), pk).map_err(|e| e.to_string())?;
        let text = read_text(&src)?;
        let (mut o, mut t, r) = self.one(&text, &d, None)?;
        let mut rj = r;
        if let (Some(oo), Some(_)) = (&o, &t) {
            if !oo.on("inline") {
                if let Some((ro, rt, rr)) = self.reverse(&text, &d, 60)? {
                    o = Some(ro.with("reverse", TV::Int(1)));
                    t = Some(rt);
                    rj = J::Obj(result_j(&rr, 0));
                }
                let gin = o.clone().unwrap().with("inline_allow", TV::Set(BTreeSet::new()));
                let (go, gt, _) = self.greedy(&text, &d, &gin, 40)?;
                if gt.is_some() && !o.as_ref().unwrap().on("reverse") {
                    o = Some(go.with("greedy", TV::Int(1)));
                    t = gt;
                }
            }
        }
        let secs = (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0;
        let mut row = vec![("va".to_string(), js(va)), ("secs".to_string(), J::Raw(format!("{:?}", secs)))];
        if let (Some(t), Some(o)) = (&t, &o) {
            write_text(std::path::Path::new(&pjoin(&d, "tidy.cpp")), t).map_err(|e| e.to_string())?;
            row.push(("status".into(), js("MATCH")));
            row.push(("opts".into(), topts_j(o)));
        } else {
            let get = |k: &str| match &rj { J::Obj(v) => v.iter().find(|x| x.0 == k).map(|x| &x.1), _ => None };
            let st = get("status").map_or("\"?\"".to_string(), |x| x.dumps());
            // str(why or errors or differing_instructions)[:200]
            let why = match (get("why"), get("errors"), get("differing_instructions")) {
                (Some(J::Raw(w)), _, _) if w != "\"\"" => serde_json::from_str::<String>(w).unwrap_or_default(),
                (_, Some(J::List(e)), _) if !e.is_empty() => format!("[{}]", e.iter().map(|x| match x {
                    J::Raw(s) => pystr(&serde_json::from_str::<String>(s).unwrap_or_default()),
                    _ => String::new(),
                }).collect::<Vec<_>>().join(", ")),
                (_, _, Some(J::Raw(n))) if n != "0" => n.clone(),
                _ => "None".into(),
            };
            row.push(("status".into(), J::Raw(st)));
            row.push(("why".into(), js(&why.chars().take(200).collect::<String>())));
        }
        Ok(row)
    }
}

fn usage(m: &str) -> i32 {
    eprintln!("usage: tidycheck64.py [-h] [--flags FLAGS] [--jobs JOBS] [--limit LIMIT] [--binary BINARY] {{one,bench}} a b [c]");
    eprintln!("tidycheck64.py: error: {}", m);
    2
}

/// `c2scope tidycheck64 one LIFTED.cpp PACKDIR [--flags a,b] [--binary EXE]` | `bench BENCH.json ROOT OUT [--jobs N] [--limit N]`
pub fn run(argv: Vec<String>) -> i32 {
    let (mut pos, mut flags, mut jobs, mut limit, mut binary): (Vec<String>, Option<String>, i64, i64, Option<String>) =
        (vec![], None, 6, 0, None);
    let mut k = 0;
    while k < argv.len() {
        let s = argv[k].clone();
        k += 1;
        if !s.starts_with("--") {
            pos.push(s);
            continue;
        }
        let (key, inline) = s.split_once('=').map_or((s.clone(), None), |(a, b)| (a.to_string(), Some(b.to_string())));
        let v = match inline.or_else(|| { k += 1; argv.get(k - 1).cloned() }) {
            Some(v) => v,
            None => return usage(&format!("argument {}: expected one argument", key)),
        };
        let int = |v: &str| v.parse::<i64>().map_err(|_| usage(&format!("argument {}: invalid int value: '{}'", key, v)));
        match key.as_str() {
            "--flags" => flags = Some(v),
            "--jobs" => match int(&v) { Ok(n) => jobs = n, Err(c) => return c },
            "--limit" => match int(&v) { Ok(n) => limit = n, Err(c) => return c },
            "--binary" => binary = Some(v),
            _ => return usage(&format!("unrecognized arguments: {}", s)),
        }
    }
    if pos.is_empty() {
        return usage("the following arguments are required: cmd, a, b");
    }
    if pos[0] != "one" && pos[0] != "bench" {
        return usage(&format!("argument cmd: invalid choice: '{}' (choose from one, bench)", pos[0]));
    }
    if pos.len() < 3 {
        return usage(&format!("the following arguments are required: {}", ["a", "b"][pos.len() - 1..].join(", ")));
    }
    if pos.len() > 4 {
        return usage(&format!("unrecognized arguments: {}", pos[4..].join(" ")));
    }
    let bin = match binary.filter(|b| !b.is_empty()) {
        Some(b) => Some(std::env::current_dir().map(|d| d.join(&b).to_string_lossy().into_owned()).unwrap_or(b)),
        None => std::env::var("LIFT64_BINARY").ok().filter(|s| !s.is_empty()),
    };
    let ctx = || -> Result<Ctx, i32> {
        let Some(b) = &bin else {
            eprintln!("tidycheck64: give the executable with --binary (or LIFT64_BINARY)");
            return Err(1);
        };
        Pe::load(b).map(|pe| Ctx { pe }).map_err(|e| tb(&e))
    };
    if pos[0] == "one" {
        let text = match read_text(&pos[1]) {
            Ok(t) => t,
            Err(e) => return tb(&e),
        };
        let fl: Option<Vec<String>> = flags.filter(|f| !f.is_empty()).map(|f| f.split(',').map(|s| s.to_string()).collect());
        // the executable is opened at the first check (after tidy), as Python's image()
        let refused = matches!(tidy::tidy(&text), Err(ref e) if e.kind == "ValueError");
        let c = if refused { None } else { match ctx() { Ok(c) => Some(c), Err(rc) => return rc } };
        let res = match &c {
            Some(c) => c.one(&text, &pos[2], fl.as_deref()),
            None => Ok((None, None, J::Obj(vec![("status".into(), js("tidy-refused")),
                                                 ("why".into(), js(&tidy::tidy(&text).err().unwrap().msg))]))),
        };
        return match res {
            Ok((Some(o), Some(t), _)) => {
                let _ = write_text(std::path::Path::new(&pjoin(&pos[2], "tidy.cpp")), &t);
                println!("MATCH {}", o.repr());
                println!("{}", t);
                0
            }
            Ok((_, _, r)) => {
                println!("NO {}", r.dumps().chars().take(3000).collect::<String>());
                1
            }
            Err(e) => tb(&e),
        };
    }
    // bench
    let rows: serde_json::Value = match std::fs::read_to_string(&pos[1]).map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(e) => return tb(&e),
    };
    let (root, out) = (pos[2].clone(), pos.get(3).cloned().unwrap_or_default());
    let mut todo: Vec<(String, Vec<String>)> = vec![];
    for r in rows.as_array().into_iter().flatten().filter(|r| r["status"] == "MATCH") {
        let va = r["va"].as_str().unwrap_or("").to_string();
        if !std::path::Path::new(&pjoin(&pjoin(&root, &va), "lifted.cpp")).is_file() {
            continue;
        }
        todo.push((va, r["flags"].as_str().unwrap_or("").split_whitespace().map(|s| s.to_string()).collect()));
    }
    if limit != 0 {
        todo.truncate(if limit > 0 { limit as usize } else { todo.len().saturating_sub((-limit) as usize) });
    }
    let c = match ctx() {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Result<Vec<(String, J)>, String>)>();
    let res: Vec<Vec<(String, J)>> = std::thread::scope(|s| {
        for _ in 0..(jobs.max(1) as usize).min(todo.len().max(1)) {
            let tx = tx.clone();
            let (next, todo, c, root, out) = (&next, &todo, &c, &root, &out);
            s.spawn(move || loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some((va, fl)) = todo.get(k) else { break };
                let _ = tx.send((k, c.bench_one(va, fl, root, out)));
            });
        }
        drop(tx);
        // print in input order as rows finish (ProcessPoolExecutor.map)
        let mut got: std::collections::HashMap<usize, Result<Vec<(String, J)>, String>> = Default::default();
        let mut res = vec![];
        for k in 0..todo.len() {
            while !got.contains_key(&k) {
                let (i, r) = rx.recv().unwrap();
                got.insert(i, r);
            }
            match got.remove(&k).unwrap() {
                Ok(row) => {
                    println!("{}", J::Obj(row.iter().map(|(k, v)| (k.clone(), J::Raw(v.dumps()))).collect()).dumps());
                    res.push(row);
                }
                Err(e) => {
                    eprintln!("Traceback (most recent call last):
{}", e);
                    std::process::exit(1);
                }
            }
        }
        res
    });
    let status = |r: &Vec<(String, J)>| r.iter().find(|x| x.0 == "status").map(|x| x.1.dumps()).unwrap_or_default();
    let mut cnt: Vec<(String, usize)> = vec![];
    let mut rungs: Vec<(String, usize)> = vec![];
    for r in &res {
        let st = serde_json::from_str::<String>(&status(r)).unwrap_or_default();
        match cnt.iter_mut().find(|x| x.0 == st) {
            Some(x) => x.1 += 1,
            None => cnt.push((st.clone(), 1)),
        }
        if st == "MATCH" {
            let o = r.iter().find(|x| x.0 == "opts").map(|x| x.1.dumps()).unwrap_or("null".into());
            match rungs.iter_mut().find(|x| x.0 == o) {
                Some(x) => x.1 += 1,
                None => rungs.push((o, 1)),
            }
        }
    }
    let d = |v: &[(String, usize)]| format!("{{{}}}", v.iter().map(|(k, n)| format!("{}: {}", pystr(k), n)).collect::<Vec<_>>().join(", "));
    println!("summary: {} of {}", d(&cnt), res.len());
    println!("rungs: {}", d(&rungs));
    let all = J::List(res.into_iter().map(J::Obj).collect());
    let _ = std::fs::write(pjoin(&out, "tidybench.json"), all.indent0());
    0
}
