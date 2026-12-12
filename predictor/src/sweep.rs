//! r11 item 3: the flag sweep. Round 14: 4 of 7 matches came from a flag set other than the pack's first one (the
//! set without /EHsc for a function the game builds without an exception frame, the PDB unit's own flags, the /fp:fast
//! set). `--claims` printed nothing useful. Here every set the pack accepts, the same sets without /EHsc (when the game
//! has no exception frame there, as f4check retries them), and the PDB unit's flags are built with the local checker,
//! and the set with the fewest rows is named.

use crate::c2route;
use std::path::{Path, PathBuf};

fn read_json(p: &Path) -> Option<serde_json::Value> {
    std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok())
}

fn list(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|f| f.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn norm(v: &[String]) -> Vec<String> {
    let mut x: Vec<String> = v.iter().map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect();
    x.sort();
    x.dedup();
    x
}

/// The real claim pack for PACK's address under CLAIMS (a folder holding `clm_*` packs), or PACK itself when it is one.
pub fn real_pack(pack: &Path, claims: Option<&Path>) -> Option<(PathBuf, serde_json::Value)> {
    let me = read_json(pack)?;
    let addr = me["address"].as_str()?.to_ascii_lowercase();
    if pack.parent().and_then(Path::file_name).map_or(false, |n| n.to_string_lossy().starts_with("clm_")) {
        return Some((pack.to_path_buf(), me));
    }
    let dir = claims.map(Path::to_path_buf).or_else(|| std::env::var_os("F4PRED_CLAIMS").map(PathBuf::from))?;
    let needle = format!("\"{}\"", addr);
    std::fs::read_dir(&dir).ok()?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("clm_")).map(|e| e.path().join("pack.json")).find_map(|p| {
        let t = std::fs::read_to_string(&p).ok()?;
        if !t.to_ascii_lowercase().contains(&needle) {
            return None;
        }
        let v: serde_json::Value = serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()?;
        (v["address"].as_str()?.to_ascii_lowercase() == addr).then_some((p, v))
    })
}

/// Has the game an exception frame at ADDR? From f4check's eh_functions.json (found above FILES, or beside
/// F4CHECK_INDEX). None: the list was not found.
pub fn game_has_eh(addr: &str, files: &[&Path]) -> Option<bool> {
    let abs = |d: &Path| std::fs::canonicalize(if d.as_os_str().is_empty() { Path::new(".") } else { d }).ok();
    let f = files.iter().filter_map(|f| f.parent().and_then(abs)).find_map(|d| d.ancestors().map(|a| a.join("f4check").join("eh_functions.json")).find(|f| f.is_file()))
        .or_else(|| std::env::var_os("F4CHECK_INDEX").and_then(|p| Some(Path::new(&p).parent()?.join("eh_functions.json"))).filter(|f| f.is_file()))?;
    let v = read_json(&f)?;
    let a = u64::from_str_radix(addr.trim_start_matches("0x"), 16).ok()?;
    Some(v["functions"].as_array()?.iter().filter_map(|x| x.as_str()).any(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok() == Some(a)))
}

/// The flag sets to build: (label, flags). PJ: the pack whose sets count (the real claim pack, else the stand-in);
/// UNIT: the PDB unit's flags; EH: whether the game has an exception frame (None: not known, the no-EH sets are tried
/// and labelled so).
pub fn flag_sets(pj: Option<&serde_json::Value>, unit: Option<Vec<String>>, eh: Option<bool>) -> Vec<(String, Vec<String>)> {
    let mut sets: Vec<(String, Vec<String>)> = Vec::new();
    match pj {
        Some(p) if !list(&p["flags"]).is_empty() => {
            sets.push(("pack".into(), list(&p["flags"])));
            for (k, a) in p["accept_also"].as_array().into_iter().flatten().enumerate() {
                let l = list(a);
                let label = if l.iter().any(|f| f == "/fp:fast") { format!("accept_also {} (/fp:fast)", k + 1) } else { format!("accept_also {}", k + 1) };
                sets.push((label, l));
            }
        }
        _ => {
            // no pack flags: the kit's usual sets
            sets.push(("default".into(), ["/O2", "/GS-", "/MD", "/EHsc", "/GR"].iter().map(|s| s.to_string()).collect()));
            sets.push(("default /fp:fast".into(), ["/O2", "/GS-", "/MD", "/EHsc", "/GR", "/fp:fast"].iter().map(|s| s.to_string()).collect()));
        }
    }
    if let Some(u) = unit {
        sets.push(("PDB unit".into(), u));
    }
    // each set's no-EH twin right after it: on a tie the set closest to the pack's own flags wins (the order here)
    if eh != Some(true) {
        let tag = if eh.is_none() { "no-EH (EH list not found)" } else { "no-EH" };
        let mut with: Vec<(String, Vec<String>)> = Vec::new();
        for (l, f) in sets.drain(..) {
            let twin = f.iter().any(|x| x == "/EHsc").then(|| (format!("{} {}", l, tag), f.iter().filter(|x| *x != "/EHsc").cloned().collect::<Vec<_>>()));
            with.push((l, f));
            with.extend(twin);
        }
        sets = with;
    }
    let mut seen: Vec<Vec<String>> = Vec::new();
    sets.retain(|(_, f)| {
        let n = norm(f);
        if seen.contains(&n) { false } else { seen.push(n); true }
    });
    sets
}

/// A check line for one flag set: CMD's `{flags}` filled in (comma-separated). None when CMD cannot vary the flags.
pub fn line_for(cmd: &str, flags: &[String]) -> Option<String> {
    cmd.contains("{flags}").then(|| cmd.replace("{flags}", &flags.join(",")))
}

/// The local checker with a `{flags}` slot: F4PRED_CHECK when it has one, else the project's f4.bat (as --try finds it).
pub fn sweep_cmd(user: Option<&str>, src: &Path, pack_dir: &Path) -> Result<String, String> {
    if let Some(c) = user.map(String::from).or_else(|| std::env::var("F4PRED_CHECK").ok().filter(|s| !s.trim().is_empty())) {
        return if c.contains("{flags}") { Ok(c) } else { Err(format!("the checker line has no {{flags}} slot (`{}`): add `--flags {{flags}}` to it so the sweep can build each set", c)) };
    }
    let f = c2route::local_check_cmd(src, pack_dir, "{flags}").filter(|c| !c.contains("F4PRED_CHECK")).ok_or("no local checker (f4.bat above SRC or f4pred, or --check \"CMD {cpp} {full} ... --flags {flags}\")")?;
    Ok(f)
}

/// Builds SRC under each set (STEM.sweepK.full beside SRC) and returns the table lines and the best set (fewest rows,
/// then piece score; a MATCH first). FULL: this run's .full, for the base row.
pub fn run(src: &Path, sets: &[(String, Vec<String>)], cmd: &str, jobs: usize) -> (Vec<String>, Option<(String, Vec<String>, usize)>) {
    let stem = src.file_name().map(|n| n.to_string_lossy().trim_end_matches(".cpp").to_string()).unwrap_or_default();
    let dir = src.parent().map(Path::to_path_buf).unwrap_or_default();
    let dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    let mut out = Vec::new();
    let mut results: Vec<(usize, String, Vec<String>, Option<(usize, usize)>)> = Vec::new();
    // one set at a time per check line (each line has its own flags); JOBS lines in parallel
    let mut todo: Vec<(usize, String, String, String)> = Vec::new(); // (k, cpp, full, line)
    for (k, (label, flags)) in sets.iter().enumerate() {
        let full = dir.join(format!("{}.sweep{}.full", stem, k + 1));
        let _ = std::fs::remove_file(&full);
        let _ = std::fs::remove_file(format!("{}.primary", full.display()));
        match line_for(cmd, flags) {
            Some(l) => todo.push((k, src.display().to_string(), full.display().to_string(), l)),
            None => out.push(format!("sweep: {}: the checker line has no {{flags}} slot", label)),
        }
    }
    for chunk in todo.chunks(jobs.max(1)) {
        let hs: Vec<_> = chunk.iter().map(|(k, cpp, full, line)| {
            let (k, cpp, full, line) = (*k, cpp.clone(), full.clone(), line.clone());
            std::thread::spawn(move || (k, c2route::run_checks(&[(cpp, full)], &line, 1)))
        }).collect();
        for h in hs {
            if let Ok((_, msgs)) = h.join() {
                out.extend(msgs.into_iter().filter(|m| !m.is_empty()));
            }
        }
    }
    for (k, (label, flags)) in sets.iter().enumerate() {
        let full = dir.join(format!("{}.sweep{}.full", stem, k + 1));
        let r = std::fs::read_to_string(&full).ok().filter(|t| !t.trim().is_empty()).and_then(|t| {
            if t.starts_with("# MATCH") {
                return Some((0, 0));
            }
            let rows = t.lines().filter(|l| l.starts_with('!')).count();
            let (g, m) = c2route::load_full_columns(&full).ok()?;
            let piece = c2route::piece_score_line(&g, &m, &c2route::load_orig_offsets(&full)).0;
            Some((rows, piece))
        });
        results.push((k, label.clone(), flags.clone(), r));
    }
    out.push(format!("sweep: {} flag set(s) built with `{}`:", sets.len(), cmd));
    for (k, label, flags, r) in &results {
        out.push(match r {
            Some((0, _)) => format!("  S{}  {:<36} {:<44} MATCH", k + 1, label, flags.join(",")),
            Some((rows, piece)) => format!("  S{}  {:<36} {:<44} rows {}, piece {}", k + 1, label, flags.join(","), rows, piece),
            None => format!("  S{}  {:<36} {:<44} no .full (does not build, or the checker failed: see above)", k + 1, label, flags.join(",")),
        });
    }
    let best = results.iter().filter_map(|(k, l, f, r)| r.map(|(rows, piece)| (rows, piece, *k, l.clone(), f.clone()))).min_by_key(|x| (x.0, x.1, x.2));
    match &best {
        Some((rows, _, k, l, f)) => out.push(format!("sweep: best S{} {} ({}): {}", k + 1, l, f.join(","), if *rows == 0 { "MATCH".to_string() } else { format!("{} rows", rows) })),
        None => out.push("sweep: no set gave a .full".to_string()),
    }
    (out, best.map(|(rows, _, _, l, f)| (l, f, rows)))
}

/// `f4pred sweep SRC.cpp --pack DIR|pack.json [--claims DIR] [--check "CMD {cpp} {full} --flags {flags}"] [--jobs 4]`
pub fn run_sweep_cmd(argv: &[String]) -> i32 {
    let (mut src, mut pack, mut claims, mut check, mut jobs) = (None::<String>, None::<String>, None::<String>, None::<String>, 4usize);
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--pack" | "--claims" | "--jobs" => {
                let o = argv[i].clone();
                i += 1;
                let Some(v) = argv.get(i).cloned() else { eprintln!("f4pred sweep: {} needs a value", o); return 2 };
                match o.as_str() { "--pack" => pack = Some(v), "--claims" => claims = Some(v), _ => jobs = v.parse().unwrap_or(4) }
            }
            "--check" => {
                i += 1;
                if i >= argv.len() { eprintln!("f4pred sweep: --check needs a value"); return 2 }
                let (v, j) = c2route::join_check_words(argv, i);
                check = Some(v);
                i = j;
            }
            a if a.starts_with("--") => { eprintln!("f4pred sweep: unknown option {}", a); return 2 }
            a => src = Some(a.to_string()),
        }
        i += 1;
    }
    let Some(src) = src else {
        eprintln!("usage: f4pred sweep SRC.cpp --pack DIR|pack.json [--claims DIR] [--check \"CMD {{cpp}} {{full}} --flags {{flags}}\"] [--jobs 4]");
        return 2;
    };
    let srcp = PathBuf::from(&src);
    let pack_json = match pack.as_deref() {
        Some(p) if Path::new(p).is_dir() => Path::new(p).join("pack.json"),
        Some(p) => PathBuf::from(p),
        None => srcp.parent().unwrap_or(Path::new(".")).join("pack.json"),
    };
    let (lines, _) = sweep_lines(&srcp, &pack_json, claims.as_deref().map(Path::new), check.as_deref(), jobs);
    lines.iter().for_each(|l| println!("{}", l));
    0
}

/// The whole sweep for SRC with the stand-in PACK_JSON (and the real claim pack under CLAIMS when there is one): the
/// note on which pack's sets were used, the table, and the best set. Never fails for a missing real pack.
pub fn sweep_lines(src: &Path, pack_json: &Path, claims: Option<&Path>, check: Option<&str>, jobs: usize) -> (Vec<String>, Option<(String, Vec<String>, usize)>) {
    let mut out = Vec::new();
    let stand_in = read_json(pack_json);
    let real = real_pack(pack_json, claims);
    let pj = match (&real, &stand_in) {
        (Some((p, v)), _) => {
            out.push(format!("sweep: the real claim pack's sets ({})", p.display()));
            Some(v.clone())
        }
        (None, Some(v)) => {
            out.push(format!("sweep: no real claim pack found{}: the stand-in pack's sets ({})", claims.map(|c| format!(" under {}", c.display())).unwrap_or_default(), pack_json.display()));
            Some(v.clone())
        }
        (None, None) => {
            out.push(format!("sweep: no pack.json at {} and no real claim pack: the kit's usual sets", pack_json.display()));
            None
        }
    };
    let full_guess = src.with_extension("cpp.full");
    let unit = crate::doctor::unit_flags(&full_guess, Some(&pack_json.display().to_string()));
    let addr = pj.as_ref().and_then(|v| v["address"].as_str().map(String::from));
    let eh = addr.as_deref().and_then(|a| game_has_eh(a, &[pack_json, src]));
    let sets = flag_sets(pj.as_ref(), unit, eh);
    let pack_dir = pack_json.parent().map(Path::to_path_buf).unwrap_or_default();
    match sweep_cmd(check, src, &pack_dir) {
        Ok(cmd) => {
            let (l, best) = run(src, &sets, &cmd, jobs);
            out.extend(l);
            (out, best)
        }
        Err(e) => {
            out.push(format!("sweep: not built: {}. The sets to build: {}", e, sets.iter().map(|(l, f)| format!("{} = {}", l, f.join(","))).collect::<Vec<_>>().join(" | ")));
            (out, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_include_no_eh_and_unit_flags_once() {
        // 0x141a439f0's claim pack (clm_7e3547ba8cdd41a0beec): /EHsc everywhere; the game has no exception frame
        let pj: serde_json::Value = serde_json::json!({"address": "0x141a439f0", "flags": ["/O2", "/GS-", "/MD", "/EHsc", "/GR"],
            "accept_also": [["/O2", "/GS", "/MD", "/EHsc", "/GR"], ["/O2", "/GS-", "/MD", "/EHsc", "/GR", "/fp:fast"], ["/Ox", "/GS-", "/MD", "/EHsc", "/GR"]]});
        let unit = Some(["/Ox", "/Ob1", "/Oi", "/Ot", "/GF", "/MD", "/GS-", "/fp:fast", "/GR"].iter().map(|s| s.to_string()).collect());
        let s = flag_sets(Some(&pj), unit, Some(false));
        let labels: Vec<&str> = s.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(labels, ["pack", "pack no-EH", "accept_also 1", "accept_also 1 no-EH", "accept_also 2 (/fp:fast)", "accept_also 2 (/fp:fast) no-EH", "accept_also 3", "accept_also 3 no-EH", "PDB unit"]);
        assert_eq!(s[1].1, ["/O2", "/GS-", "/MD", "/GR"]);
        // the game has a frame: no no-EH sets
        assert_eq!(flag_sets(Some(&pj), None, Some(true)).len(), 4);
        // no pack at all (a stand-in folder without pack.json): the usual sets, never empty
        assert!(flag_sets(None, None, None).len() >= 3);
    }

    #[test]
    fn a_check_line_without_a_flags_slot_is_refused() {
        assert!(sweep_cmd(Some("chk.bat {cpp} {full}"), Path::new("t.cpp"), Path::new(".")).is_err());
        assert_eq!(line_for("f4.bat {cpp} --flags {flags}", &["/O2".into(), "/GR".into()]).unwrap(), "f4.bat {cpp} --flags /O2,/GR");
    }
}
