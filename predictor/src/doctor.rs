use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use crate::{c2route, conv, diagnose, predict};
use std::path::{Path, PathBuf};
use regex::Regex;

fn usage() -> i32 {
    eprintln!(
        "usage: f4pred doctor SRC.cpp --func F --full DIFF.full [--flags /O2,/GS-,/MD,/GR] [--include DIR] [--c2 17.00] [--offset +0x02ff] [--trim] [--no-cache] [--out BASE.pk] [--vs BEFORE.full] [--pack PACK.json|DIR] [--claims DIR] [--symptoms TABLE.md] [--seen FILE|DIR]... [--whatif-max N] [--order-cap SECS] [--order-max-ops N] [--reuse] [--sweep] [--try [--check \"CMD {{cpp}} {{full}}\"] [--jobs 4]]"
    );
    2
}

/// Run the integrated 4-stage decompilation triage pipeline:
/// 1. Route & diff triage (`c2route`)
/// 2. Trace, `.pk` pack & model check + grouped `copy_blame` (`conv` + `predict`)
/// 3. Instruction order per scheduling region and the statement moves that give the game's (`order`)
/// 4. NColor register-allocator triage (`regwhy`)
pub fn run_doctor_cmd(argv: &[String]) -> i32 {
    let mut src: Option<String> = None;
    let mut func: Option<String> = None;
    let mut full_path: Option<String> = None;
    let mut flags_arg: Option<String> = None;
    let mut c2_build = "17.00".to_string();
    let mut offset: Option<String> = None;
    let mut out_pk: Option<String> = None;
    let mut trim = false;
    let mut no_cache = false;
    let mut vs_path: Option<String> = None;
    let mut pack_path: Option<String> = None;
    let mut raw_incs: Vec<String> = Vec::new();
    let mut symptoms_path: Option<String> = None;
    let mut whatif_max: Option<String> = None;
    let mut seen_files: Vec<PathBuf> = Vec::new();
    let (mut order_cap, mut order_max_ops) = (90u64, 40000usize); // 0 = no cap / no limit
    let (mut try_hints, mut claims_dir, mut check_cmd, mut jobs) = (false, None::<PathBuf>, None::<String>, 4usize);
    // r11: --reuse reads SRC.order.json and SRC.ncol.json beside SRC whatever their key (no compiler needed for stages
    // 3-4; a stage-2 failure is not fatal); --sweep builds every flag set the pack accepts (item 3)
    let (mut reuse, mut sweep) = (false, false);

    let mut i = 0usize;
    while i < argv.len() {
        match argv[i].as_str() {
            "--func" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --func needs a value");
                    return 2;
                }
                func = Some(argv[i].clone());
            }
            "--full" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --full needs a file");
                    return 2;
                }
                full_path = Some(argv[i].clone());
            }
            "--flags" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --flags needs a value");
                    return 2;
                }
                flags_arg = Some(argv[i].clone());
            }
            "--c2" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --c2 needs a value");
                    return 2;
                }
                c2_build = argv[i].clone();
            }
            "--offset" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --offset needs a value");
                    return 2;
                }
                offset = Some(argv[i].clone());
            }
            "--out" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --out needs a path");
                    return 2;
                }
                out_pk = Some(argv[i].clone());
            }
            "--include" | "-I" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --include needs a directory");
                    return 2;
                }
                raw_incs.push(argv[i].clone());
            }
            a if a.starts_with("-I") && a.len() > 2 => {
                raw_incs.push(a[2..].to_string());
            }
            "--trim" => trim = true,
            "--deep" => {} // old option, no effect (regwhy always exports the full model)
            "--no-cache" => no_cache = true,
            "--pack" => {
                i += 1;
                if i >= argv.len() {
                    return usage();
                }
                pack_path = Some(argv[i].clone());
            }
            "--vs" => {
                i += 1;
                if i >= argv.len() {
                    return usage();
                }
                vs_path = Some(argv[i].clone());
            }
            "--symptoms" => {
                i += 1;
                if i >= argv.len() {
                    return usage();
                }
                symptoms_path = Some(argv[i].clone());
            }
            "--whatif-max" => {
                i += 1;
                if i >= argv.len() {
                    return usage();
                }
                whatif_max = Some(argv[i].clone());
            }
            "--seen" => {
                i += 1;
                if i >= argv.len() {
                    return usage();
                }
                seen_files.push(PathBuf::from(&argv[i]));
            }
            "--try" => try_hints = true,
            "--reuse" => reuse = true,
            "--sweep" => sweep = true,
            "--claims" | "--check" | "--jobs" => {
                let o = argv[i].clone();
                i += 1;
                let Some(mut v) = argv.get(i).cloned() else { return usage() };
                if o == "--check" {
                    // r11 item 5: `--check C:\my projects\..\check.cmd {cpp} {full}` unquoted reaches us as
                    // several words: take the ones that belong to it
                    let (jv, j) = c2route::join_check_words(argv, i);
                    v = jv;
                    i = j;
                }
                match o.as_str() {
                    "--claims" => claims_dir = Some(PathBuf::from(v)),
                    "--check" => check_cmd = Some(v),
                    _ => jobs = v.parse().unwrap_or(4),
                }
            }
            "--order-cap" | "--order-max-ops" => {
                let opt = argv[i].clone();
                i += 1;
                let Some(n) = argv.get(i).and_then(|v| v.parse::<u64>().ok()) else {
                    eprintln!("f4pred doctor: {} needs a number", opt);
                    return 2;
                };
                if opt == "--order-cap" { order_cap = n } else { order_max_ops = n as usize }
            }
            "-h" | "--help" | "help" => return usage(),
            a if a.starts_with('-') => {
                eprintln!("f4pred doctor: unknown option {}", a);
                return 2;
            }
            a => {
                if src.is_none() {
                    src = Some(a.to_string());
                } else {
                    eprintln!("f4pred doctor: unexpected argument {}", a);
                    return 2;
                }
            }
        }
        i += 1;
    }

    let (Some(src_path), Some(func_name), Some(full)) = (src, func, full_path) else {
        return usage();
    };
    let (flags, default_flags_note) = match flags_arg {
        Some(f) => (f, None),
        None => default_flags_and_note(Some(&full), pack_path.as_deref()),
    };

    // [1/4] Route & Diff Triage
    eprintln!("=== [1/4] Route & Diff Triage ===");
    let (orig, mine) = match c2route::load_full_columns(Path::new(&full)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("doctor [1/4]: {}", e);
            return 2;
        }
    };
    let rep = c2route::build_route_report(&orig, &mine);
    let auto_off = c2route::first_real_diff_offset(Path::new(&full));
    let target_off = offset.clone().or_else(|| auto_off.clone());
    eprintln!(
        "route={} shape={} sib_flips={} comm_diffs={} other_diffs={} bag_diff={}",
        rep.route,
        rep.info.shape,
        rep.info.sib_flips,
        rep.info.comm_diffs,
        rep.info.other_diffs,
        rep.bag_diff
    );
    // what won on a twin or on this address before (the round's notes); not for a match
    if seen_files.is_empty() {
        seen_files = std::env::var("F4PRED_SEEN").map(|v| v.split(';').filter(|x| !x.trim().is_empty()).map(PathBuf::from).collect()).unwrap_or_default();
    }
    let seen = if rep.route == "match" { Vec::new() } else { seen_before(Path::new(&full), &func_name, pack_path.as_deref(), &seen_files) };
    seen.iter().for_each(|l| eprintln!("{}", l));
    // the game unit's own flags (PDB) when this run uses others, or a .full likely made with the pack's flags when this
    // run took the unit's: the wrong flags give hundreds of false rows
    let flags_note = if rep.route == "match" {
        None
    } else {
        default_flags_note.or_else(|| unit_flags(Path::new(&full), pack_path.as_deref()).filter(|u| !same_flags(u, &flags)).map(|u| {
            format!("Flags: the game's unit was built with {} (PDB unit flags); this run uses {}.", u.join(","), clean_flags(&flags).join(","))
        }))
    };
    if let Some(n) = &flags_note {
        eprintln!("warning: {}", n);
    }
    // a stand-in pack whose real claim pack has other flags: the site checks with the real pack's
    let (real_warn, real_line) = real_pack_note(&pack_json_path(Path::new(&full), pack_path.as_deref()), claims_dir.as_deref(), &flags);
    eprintln!("{}: {}", if real_warn { "warning" } else { "note" }, real_line);
    let real_flags_note = real_warn.then_some(real_line);
    // filler arrays: the try does not count, whatever its rows
    let src_text0 = std::fs::read_to_string(&src_path).unwrap_or_default();
    let filler = filler_lines(&src_text0);
    if !filler.is_empty() {
        eprintln!("warning: FILLER: {} filler array(s) (banned; this try does not count): {}", filler.len(), filler.join("; "));
    }
    let restrict = restrict_lines(&src_text0);
    if !restrict.is_empty() {
        let at: Vec<String> = restrict.iter().take(8).map(|n| n.to_string()).collect();
        eprintln!("warning: RESTRICT: __restrict / noalias at line(s) {}{}: banned as a steering edit; allowed only where it is the SDK's own text copied unchanged (say so in RULES.txt)",
            at.join(", "), if restrict.len() > 8 { format!(" (+{} more)", restrict.len() - 8) } else { String::new() });
    }
    // round 1 F10: a carried second body counts only once it matches alone at its own address (N5)
    for a in second_body_marks(&src_text0) {
        eprintln!("warning: SECOND BODY 0x{a}: this try counts only after that body alone matches at 0x{a}; f4pred does not check it (run f4check on it at its own address)");
    }
    // a frame-size change moves every stack offset: the select/SSE alignment below then lines up fewer sites
    let frames = (c2route::frame_size(&orig), c2route::frame_size(&mine));
    let frame_diff = matches!(frames, (Some(a), Some(b)) if a != b);
    let saves_line = c2route::saved_regs_line(&orig, &mine);
    if let (Some(fo), Some(fm)) = frames {
        if fo != fm {
            eprintln!(
                "warning: frame size differs: game 0x{:x}, ours 0x{:x} ({:+} bytes); every stack offset moves, so {}",
                fo, fm, fm - fo,
                if saves_line.is_some() { "fix the saved registers first (next line): one more saved register moves the frame, it is not a local" } else { "fix the locals first" }
            );
        }
    }
    // a C++ exception frame on one side only: /EHsc or an object with a destructor, not a local (round 14, W264)
    let eh_note = match (c2route::eh_state_row(&orig), c2route::eh_state_row(&mine)) {
        (None, Some(r)) => Some(format!("ours stores the unwind state of a C++ exception frame (`{}`) and the game does not", mine[r])),
        (Some(r), None) => Some(format!("the game stores the unwind state of a C++ exception frame (`{}`) and ours does not", orig[r])),
        _ => None,
    };
    if let Some(n) = &eh_note {
        eprintln!("warning: exception frame: {}: that alone moves the frame and the saved registers; the slots below follow from it", n);
        if n.starts_with("ours") {
            // r11 item 11: f4check writes the primary (/EHsc) diff even when its no-EH retry matched
            eprintln!("note: if f4check printed MATCH (under a set without /EHsc) for this file, this .full is still its /EHsc diff: f4check writes the .full for the pack's own flags only. Rebuild it with --flags set to that set (f4pred --check / --try / sweep repair this themselves).");
        }
    }
    // r11 item 12: a second function inside the index's size
    let entry_note = c2route::second_entry(&c2route::full_rows(Path::new(&full))).map(|(start, ret)| {
        let pj: serde_json::Value = std::fs::read_to_string(pack_json_path(Path::new(&full), pack_path.as_deref())).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
        c2route::second_entry_line(start, ret, own_address(Path::new(&full), &pj).as_deref())
    });
    if let Some(n) = &entry_note {
        eprintln!("warning: {}", n);
    }
    // r11 item 7: an address-taken temp of another size (before naming slots: it is the usual cause of a small gap)
    let temp_notes = if eh_note.is_none() && matches!(frames, (Some(a), Some(b)) if a != b) { c2route::temp_size_lines(&c2route::full_rows(Path::new(&full)), frames) } else { Vec::new() };
    temp_notes.iter().for_each(|l| eprintln!("warning: {}", l));
    if let Some(ref l) = saves_line {
        eprintln!("{}", l);
    }
    let orig_offs = c2route::load_orig_offsets(Path::new(&full));
    let mut gap_slots: Vec<((String, i64), String)> = Vec::new(); // named in [3/4] from our listing
    let mut gap_names: Vec<String> = Vec::new();
    if frame_diff {
        if let Some((lines, _, gap)) = c2route::stack_shift(Path::new(&full), &orig, &mine, &orig_offs) {
            // r11 item 7: with an exception frame on one side, or a temp of another size, the slots are the effect, not
            // the cause (round 14: the slot names misled twice); they are listed, but not named as the frame's cause
            let cause = if eh_note.is_some() { Some("the exception frame") } else if !temp_notes.is_empty() { Some("the temp size above") } else { None };
            match cause {
                Some(c) => {
                    eprintln!("stack shift (follows from {}; the slots below are its effect, not a value to move):", c);
                    lines.iter().for_each(|l| eprintln!("  {}", l.trim_start()));
                }
                None => {
                    gap_slots = gap;
                    lines.iter().for_each(|l| eprintln!("{}", l));
                    eprintln!("note: a game-only slot is a value the game keeps in its own stack slot (a spill or an address-taken local) that ours keeps in a register or shares with another value; that one slot moves every offset below it");
                }
            }
        }
        // rule A4: inlined copies of a helper's memory local that our source lets share one slot
        let copies = copy_lines(&src_path, &func_name, None);
        copies.iter().for_each(|l| eprintln!("{}", l));
        let shared: Vec<(String, usize)> = std::fs::read_to_string(&src_path)
            .ok()
            .map(|t| SrcFns::parse(&t.replace("\r\n", "\n")))
            .and_then(|s| s.find(&func_name).map(|f| s.copy_lives(f)))
            .unwrap_or_default()
            .into_iter()
            .filter(|x| x.3 < x.2.len())
            .map(|x| (x.1, x.2.len()))
            .collect();
        if !shared.is_empty() {
            let incs: Vec<String> = raw_incs.iter().map(|d| format!("/I{}", d)).collect();
            packer_lines(&src_path, &func_name, &flags, &c2_build, &incs, &shared).iter().for_each(|l| eprintln!("{}", l));
            eprintln!("hint: a game-only slot can be two inlined copies that do not share: in the game copy 1's value is still needed after copy 2 starts (both results used together later, e.g. `a + b`)");
        }
    }
    if let Some(l) = c2route::select_order_line(&orig, &mine) {
        eprintln!("{}", l);
    }
    if let Some(l) = c2route::split_copy_line(&orig, &mine, &orig_offs) {
        eprintln!("{}", l);
        if !l.contains(" 0 differ") {
            eprintln!("note: writing the two inputs of and/or/add/mul the other way round in C++ does not change this: cl sorts them itself (SU, then the symbols' key hash). {}", predict::sort_moves());
            let (g, o) = (c2route::split_copies(&orig), c2route::split_copies(&mine));
            let ours_diff: BTreeSet<char> = g.iter().zip(o.iter()).filter(|(a, b)| a.1 != b.1).map(|(_, b)| b.1).collect();
            split_why(&std::fs::read_to_string(&src_path).unwrap_or_default(), &ours_diff).iter().for_each(|l| eprintln!("{}", l));
        }
    }
    c2route::fold_lines(Path::new(&full)).iter().for_each(|l| eprintln!("{}", l));
    c2route::number_lines(Path::new(&full), flags.to_ascii_lowercase().contains("/fp:fast")).iter().for_each(|l| eprintln!("{}", l));
    let incs: Vec<String> = raw_incs.iter().map(|d| format!("/I{}", d)).collect();
    stack_locals_lines(&src_path, &func_name, &full, pack_path.as_deref(), &flags, &c2_build, &incs).iter().for_each(|l| eprintln!("{}", l));
    let piece_line = c2route::piece_score_line(&orig, &mine, &orig_offs).1;
    eprintln!("{}", piece_line);
    if let Some(ref v) = vs_path {
        // before (--vs file) -> now (--full file)
        match c2route::vs_report(Path::new(v), Path::new(&full)) {
            Ok(t) => eprintln!("{}", t),
            Err(e) => eprintln!("warning: --vs: {}", e),
        }
    }
    if rep.truncated_diff {
        eprintln!("note: our side is cut at the game's length (f4check); the cut-off end is left out of the op and piece counts");
    }
    if !rep.missing_ops.is_empty() {
        eprintln!("missing_ops: {}", rep.missing_ops.join(" "));
    }
    if !rep.extra_ops.is_empty() {
        eprintln!("extra_ops: {}", rep.extra_ops.join(" "));
    }
    rep.notes.iter().for_each(|l| eprintln!("{}", l));
    eprintln!("recommendation: {}", rep.recommendation);
    if let Some(ref off) = target_off {
        eprintln!(
            "target_diff_offset: {}{}",
            off,
            if offset.is_none() { " (auto-detected first non-reloc diff)" } else { "" }
        );
    }

    // [3/4]'s traced compile runs in the background from here, beside stage 2; its replay (the slow part, itself
    // parallel) waits for stage 3 so the two do not share the cores. Its progress lines print when stage 3 starts
    let spawn_order = |f: String| {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (s, fu, fl, b) = (src_path.clone(), full.clone(), flags.clone(), c2_build.clone());
        let inc: Vec<String> = raw_incs.iter().map(|d| format!("/I{}", d)).collect();
        let h = std::thread::spawn(move || {
            let send = |m: String| {
                let _ = tx.send(m);
            };
            if reuse {
                if let Some(hit) = diagnose::order_cached_any(&s) {
                    send("order: --reuse: the cached result beside SRC (key not checked)".to_string());
                    return Ok(hit);
                }
            }
            diagnose::run_order(&s, &f, &fu, &fl, &b, inc, 2, 12, !no_cache, &send, &|| {
                let _ = go_rx.recv();
            })
        });
        (h, rx, go_tx)
    };
    let order_job = (rep.route != "match").then(|| spawn_order(func_name.clone()));

    // [2/4] Trace, Pack & Model Check
    eprintln!("\n=== [2/4] Trace, Pack & Model Check ===");
    let conv_args = conv::ConvArgs {
        keys_or_src: src_path.clone(),
        func: func_name.clone(),
        il_path: None,
        full_path: None,
        want_ref: None,
        ilk_path: None,
        want_ilk: None,
        game_full: Some(full.clone()),
        do_check: false,
        do_trim: trim,
        flags: flags.clone(),
        trace_func: None,
        extra_inc: raw_incs.iter().map(|d| format!("/I{}", d)).collect(),
        c2_build: Some(c2_build.clone()),
        quiet: true,
        no_cache,
    };
    let conv_func = func_name.clone();
    let mut func_name = func_name;
    // the pack's decorated name (beside the .full or --pack): the retry for a name that matches 0 or 2+ functions
    let pack_dec: Option<String> = {
        let pf = match pack_path.as_deref() {
            Some(p) if Path::new(p).is_dir() => Path::new(p).join("pack.json"),
            Some(p) => PathBuf::from(p),
            None => Path::new(&full).parent().unwrap_or(Path::new(".")).join("pack.json"),
        };
        std::fs::read_to_string(&pf).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok())
            .and_then(|v| decorated_of(&v)).filter(|d| *d != func_name)
    };
    let first = match conv::convert_to_pk(&conv_args) {
        Err(e) if (e.contains("functions match") || e.contains("no function matching")) && pack_dec.is_some() => {
            let dec = pack_dec.clone().unwrap();
            match conv::convert_to_pk(&conv::ConvArgs { func: dec.clone(), ..conv_args.clone() }) {
                Ok(o) => {
                    let why = if e.contains("no function matching") { "matched no function".to_string() } else { format!("matched {} functions", e.trim_start_matches("conv: ").split(' ').next().unwrap_or("?")) };
                    eprintln!("note: --func {:?} {}; used the pack's decorated name `{}`", conv_func, why, dec);
                    func_name = dec;
                    Ok(o)
                }
                Err(_) => Err(e),
            }
        }
        r => r,
    };
    let conv_out = match first {
        Ok(o) => o,
        // a decorated name copied from the game's pack can differ from our file's in its argument types (a class in
        // another namespace gives another back-reference): retry with the name part, `...@@` before the type codes
        Err(e) if (e.contains("no function matching") || e.contains(" 0 functions match")) && name_part(&func_name).is_some() => {
            let short = name_part(&func_name).unwrap();
            match conv::convert_to_pk(&conv::ConvArgs { func: short.clone(), ..conv_args }) {
                Ok(o) => {
                    eprintln!("note: --func not found as given; found it by its name part `{}` (our declaration's argument types differ from the name given)", short);
                    func_name = short;
                    o
                }
                Err(e2) => {
                    eprintln!("doctor [2/4]: conv failed: {} (and by its name part `{}`: {})", e, short, e2);
                    return 1;
                }
            }
        }
        Err(e) if reuse => {
            eprintln!("doctor [2/4]: conv failed: {} (--reuse: stages 3-4 go on from the cached files)", e.lines().next().unwrap_or(""));
            conv::ConvOutput::default()
        }
        Err(e) => {
            eprintln!("doctor [2/4]: conv failed: {}", e);
            return 1;
        }
    };
    eprintln!("conv: {}", conv_out.summary);
    // a plain or partial --func: stages 3-4 look the function up again by name, so give them the one conv picked
    // (a short name can start another function's name; `operator()` starts none)
    if !conv_out.name.is_empty() && conv_out.name != func_name && (!func_name.starts_with('?') || conv_out.name.contains(func_name.as_str())) {
        eprintln!("note: stages 3-4 use `{}`", conv_out.name);
        func_name = conv_out.name.clone();
    }
    if let Some(ref pk_out) = out_pk {
        if let Err(e) = std::fs::write(pk_out, conv_out.pk_text.as_bytes()) {
            eprintln!("doctor [2/4]: write {}: {}", pk_out, e);
            return 1;
        }
        eprintln!("wrote {}", pk_out);
    }

    let pred = match predict::doctor_predict_pk_text(&conv_out.pk_text) {
        Ok(p) => Some(p),
        Err(_) if reuse && conv_out.pk_text.is_empty() => None,
        Err(e) => {
            eprintln!("doctor [2/4]: predict failed: {}", e);
            return 1;
        }
    };

    // [3/4] Instruction order: only `move` levers are shown (statement order, honest); the other wanted levers
    // (ns, alias, cut, lat) are extra uses or pointer tricks, counted only
    eprintln!("
=== [3/4] Instruction Order (sched want17) ===");
    let mut order_moves: Vec<String> = Vec::new();
    // (region, first difference line) of the printed regions, and the order lines dropped as save/restore rows
    let mut order_firsts: Vec<(String, String)> = Vec::new();
    let mut order_dropped = (0usize, 0usize); // (all, prologue saves only)
    let mut order_note: Option<String> = None;
    let (mut instr_lines, mut hot_lines): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut facts: Vec<String> = Vec::new(); // stage lines the symptom table's stop rows read
    if rep.route == "match" {
        eprintln!("skipped (already matches)");
    } else {
        let t_wait = std::time::Instant::now();
        let (mut h, mut rx, mut go_tx) = order_job.expect("started above when the route is not a match");
        if conv_func != func_name {
            // stage 2 found the function by another name (its name part, or the pack's decorated name): the job started
            // with the name as given finds nothing or another function of that name. It never replays (its `go` is
            // never sent); a new job starts with this name
            std::mem::forget(go_tx);
            (h, rx, go_tx) = spawn_order(func_name.clone());
        }
        let ops = conv_ops(&conv_out.summary).unwrap_or(0);
        // the replay's memory grows with the op count (round 8: 84k ops asked for 32 GB): too big -> never sent `go`
        let too_big = order_max_ops > 0 && ops > order_max_ops;
        let mut abandoned = too_big;
        if too_big {
            eprintln!("order: skipped ({} ops, over --order-max-ops; run f4pred order alone if you need it)", ops);
            std::mem::forget(go_tx); // a dropped sender would start the replay
        } else {
            let _ = go_tx.send(());
            loop {
                match rx.recv_timeout(std::time::Duration::from_secs(3)) {
                    Ok(m) => eprintln!("{}", m),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let waited = t_wait.elapsed().as_secs();
                        if order_cap > 0 && waited >= order_cap {
                            // ponytail: the replay thread is abandoned, not cancelled; a deadline inside sched::want17 if the wasted CPU matters
                            eprintln!("order: skipped after {} s (cap); stages 4 and Next Step still run", waited);
                            abandoned = true;
                            break;
                        }
                        eprintln!("order: still replaying ({:.0} s waited here)", t_wait.elapsed().as_secs_f64())
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        let res = if abandoned {
            // best effort: the jobs' temp folders (in use until the process ends, so some files may stay)
            let pre = format!("f4pred_order_{}_", std::process::id());
            for e in std::fs::read_dir(std::env::temp_dir()).into_iter().flatten().flatten() {
                if e.file_name().to_string_lossy().starts_with(&pre) {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
            Err(format!("order stage skipped ({})", if too_big { "too big" } else { "too slow" }))
        } else {
            h.join().unwrap_or_else(|_| Err("order: the background job panicked".to_string()))
        };
        match res {
            Err(e) if abandoned => order_note = Some(e),
            Err(e) => {
                eprintln!("order: {}", e);
                // cl never schedules a function with EH unwind states (want17::eh_states_in): not a failure
                let what = if e.contains("never runs the scheduler") { "no order stage" } else { "order stage failed" };
                order_note = Some(format!("{} ({})", what, e.lines().next().unwrap_or("")));
            }
            Ok((txt, srcl_off)) => {
                let srcl: Vec<String> = srcl_off.iter().map(|x| x.1.clone()).collect();
                let line_at: HashMap<u32, &str> = srcl_off.iter().filter_map(|(o, l, _)| o.map(|o| (o, l.as_str()))).collect();
                let mut node_line: HashMap<String, String> = HashMap::new(); // node number -> our source line (this region)
                let mut node_syms: HashMap<String, Vec<String>> = HashMap::new(); // node number -> its named values
                let inl = InlineCtx::new(&src_path, &srcl_off);
                let mut others = 0usize;
                let mut region = String::new();
                // regions are buffered and folded when their shape (node mnemonics, orders, moves) repeats an
                // earlier one: an inlined helper gives the same region once per copy
                let mut buf: Vec<String> = Vec::new();
                let mut sig = String::new();
                // a region's moves and first difference, each with "only save/restore rows" (not a source edit)
                let mut moves: Vec<(String, bool, bool)> = Vec::new(); // (move, save/restore rows, prologue saves only)
                let mut first: Option<(String, bool, bool)> = None;
                let mut save_nodes: HashSet<String> = HashSet::new();
                let mut prologue_nodes: HashSet<String> = HashSet::new(); // the save rows that store (prologue)
                let mut seen: HashMap<String, (String, Vec<String>)> = HashMap::new();
                let mut seen_order: Vec<String> = Vec::new();
                let mut flush = |region: &str, buf: &mut Vec<String>, sig: &mut String, moves: &mut Vec<(String, bool, bool)>, first: &mut Option<(String, bool, bool)>, leads: (&mut Vec<String>, &mut Vec<(String, String)>, &mut (usize, usize))| {
                    if buf.is_empty() {
                        return;
                    }
                    match seen.get_mut(sig.as_str()) {
                        Some((_, same)) => same.push(region.to_string()),
                        None => {
                            // the node table is only needed to read a `move:X>Y`; without one, header + first difference
                            let short = moves.is_empty();
                            buf.iter()
                                .filter(|l| !short || l.trim_start().starts_with("-- region") || l.trim_start().starts_with("first difference"))
                                .for_each(|l| eprintln!("{}", l));
                            leads.0.extend(moves.iter().filter(|m| !m.1).map(|(w, _, _)| format!("{} {}", region, w)));
                            leads.2 .0 += moves.iter().filter(|m| m.1).count();
                            leads.2 .1 += moves.iter().filter(|m| m.1 && m.2).count();
                            match first.take() {
                                Some((f, false, _)) => leads.1.push((region.to_string(), f)),
                                Some((_, true, pro)) => { leads.2 .0 += 1; leads.2 .1 += pro as usize; }
                                None => {}
                            }
                            seen.insert(sig.clone(), (region.to_string(), Vec::new()));
                            seen_order.push(sig.clone());
                        }
                    }
                    buf.clear();
                    sig.clear();
                    moves.clear();
                    *first = None;
                };
                for l in txt.lines() {
                    let t = l.trim_start();
                    if t.starts_with("-- region") {
                        flush(&region, &mut buf, &mut sig, &mut moves, &mut first, (&mut order_moves, &mut order_firsts, &mut order_dropped));
                        node_line.clear();
                        node_syms.clear();
                        save_nodes.clear();
                        prologue_nodes.clear();
                        region = t.split(" (").next().unwrap_or(t).trim_start_matches("-- ").to_string();
                        buf.push(l.to_string());
                    } else if t.starts_with("first difference") {
                        // name the source lines of the two nodes it names (`issues N:` ours, `the original M:`)
                        let num = |key: &str| t.split(key).nth(1).and_then(|r| r.split(':').next()).map(|n| n.trim().to_string());
                        let named: Vec<String> = [("ours", num("issues ")), ("game's", num("the original "))]
                            .into_iter()
                            .filter_map(|(w, n)| n.and_then(|n| node_line.get(&n).map(|sl| format!("{} {}={} ({} places)", w, n, sl, places(&srcl, sl)))))
                            .collect();
                        let fl = if named.is_empty() { l.to_string() } else { format!("{} [{}]", l, named.join(", ")) };
                        let sr = [num("issues "), num("the original ")].iter().all(|n| n.as_ref().map_or(false, |n| save_nodes.contains(n)));
                        let pro = [num("issues "), num("the original ")].iter().all(|n| n.as_ref().map_or(false, |n| prologue_nodes.contains(n)));
                        first = Some((fl.trim().to_string(), sr, pro));
                        buf.push(fl);
                        sig.push_str(t);
                    } else if t.starts_with("(no DAG change") {
                        facts.push(format!("order {}: no DAG change of this size explains the game's order", region));
                        buf.push(l.to_string());
                    } else if t.starts_with("traced order") || t.starts_with("wanted ") {
                        buf.push(l.to_string());
                        sig.push_str(t);
                    } else if t.starts_with("# ") && t.contains("regions") {
                        flush(&region, &mut buf, &mut sig, &mut moves, &mut first, (&mut order_moves, &mut order_firsts, &mut order_dropped));
                        eprintln!("{}", t);
                    } else if let Some(w) = t.strip_prefix("WANTED ") {
                        let w = w.trim();
                        if w.starts_with("move:") && !w.contains(" + ") {
                            // which source lines the move names (cl lists inlined helper code under the calling line,
                            // so a node on a call line sits inside that helper: moving it there moves it in every copy)
                            let nodes: Vec<&str> = w[5..].split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).collect();
                            let sr = save_move(&nodes, &save_nodes);
                            let lines: Vec<String> = nodes
                                .iter()
                                .filter_map(|n| node_line.get(*n).map(|l| format!("{}={} ({} places)", n, l, places(&srcl, l))))
                                .collect();
                            let w = if lines.is_empty() { w.to_string() } else { format!("{} [{}]", w, lines.join(", ")) };
                            buf.push(format!("   WANTED {}", w));
                            sig.push_str(&w);
                            for note in inl.move_notes(&w, &node_line, &node_syms) {
                                buf.push(format!("     {}", note)); // not in the fold signature: it names this copy's call line
                            }
                            // round 2 L5: the save rows the move names are all prologue saves (not exit-block restores)
                            let pro = sr && nodes.iter().filter(|n| save_nodes.contains(**n)).all(|n| prologue_nodes.contains(*n));
                            moves.push((w, sr, pro));
                        } else {
                            others += 1;
                        }
                    } else if read_node_row(t, &line_at, &mut node_line, &mut node_syms) {
                        buf.push(l.to_string()); // a region's node table (the numbers `move:X>Y` names)
                        sig.push_str(t.split_whitespace().nth(7).unwrap_or(""));
                        sig.push(' ');
                        if save_restore_row(t) {
                            save_nodes.insert(t.split_whitespace().next().unwrap_or("").to_string());
                            if prologue_save_row(t) {
                                prologue_nodes.insert(t.split_whitespace().next().unwrap_or("").to_string());
                            }
                        }
                    }
                }
                flush(&region, &mut buf, &mut sig, &mut moves, &mut first, (&mut order_moves, &mut order_firsts, &mut order_dropped));
                drop(flush);
                let folded: Vec<String> = seen_order
                    .iter()
                    .filter_map(|k| seen.get(k).filter(|(_, v)| !v.is_empty()))
                    .map(|(r, v)| format!("{} x{} more ({})", r, v.len(), v.iter().map(|x| x.trim_start_matches("region ")).collect::<Vec<_>>().join(",")))
                    .collect();
                if !folded.is_empty() {
                    eprintln!("folded (same shape as a region shown above, not printed again): {}", folded.join("; "));
                }
                if others > 0 {
                    eprintln!("({} other wanted lever(s) not shown: extra uses / alias / cut are model terms, not edits to make)", others);
                }
                hot_lines = hot_spots(&orig, &mine, &srcl, &func_name);
                copy_places(&orig, &mine, &orig_offs, &srcl);
                instr_lines.extend(byte_breakdown(&orig, &mine, &orig_offs, &srcl_off, &func_name));
                // computed facts of rules B (tables, switches), C5 (constants) and A4 (inline copies)
                let our_rows: Vec<String> = srcl_off.iter().map(|x| x.2.clone()).collect();
                let game_rows: Vec<String> = c2route::full_rows(Path::new(&full)).into_iter().map(|r| r.1).filter(|g| !g.is_empty()).collect();
                let ot = c2route::table_reads(&our_rows);
                [c2route::table_line("ours", &ot), c2route::table_line("game", &c2route::table_reads(&game_rows))].into_iter().flatten().for_each(|l| eprintln!("{}", l));
                switch_lines(&src_path, &func_name, Some(&ot)).iter().for_each(|l| eprintln!("{}", l));
                facts.extend(c2route::const_lines(Path::new(&full), &our_rows));
                facts.iter().for_each(|l| eprintln!("{}", l));
                copy_lines(&src_path, &func_name, Some(&frame_names(Path::new(&full), &srcl_off))).iter().for_each(|l| eprintln!("{}", l));
                gap_names = gap_names_of(&gap_slots, &frame_uses(Path::new(&full), &srcl_off));
                if !gap_names.is_empty() {
                    eprintln!("frame gap, our names (from our listing: which local or spill sits where the frames differ): {}", gap_names.join("; "));
                }
                spill_names(Path::new(&full), &srcl_off);
                if txt.lines().any(|l| l.trim_start().starts_with("-- region")) {
                    eprintln!("(regions without a move show only their first difference; `f4pred order` prints every node table)");
                }
            }
        }
    }

    // [4/4] Register Allocator Triage (regwhy)
    eprintln!("\n=== [4/4] Register Allocator Triage (regwhy) ===");
    let flags_try = flags.clone();
    let mut reg_args = vec![
        src_path.clone(),
        "--func".to_string(),
        func_name,
        "--full".to_string(),
        full.clone(),
        "--flags".to_string(),
        flags,
        "--c2".to_string(),
        c2_build,
    ];
    if let Some(ref off) = target_off {
        // the user's --offset stops regwhy at a row of two different instructions; doctor's own first diff does not
        reg_args.push(if offset.is_some() { "--offset" } else { "--auto-offset" }.to_string());
        reg_args.push(off.clone());
    }
    for dir in &raw_incs {
        reg_args.push("--include".to_string());
        reg_args.push(dir.clone());
    }
    if trim {
        reg_args.push("--trim".to_string());
    }
    if no_cache {
        reg_args.push("--no-cache".to_string());
    }
    if let Some(ref n) = whatif_max {
        reg_args.extend(["--whatif-max".to_string(), n.clone()]);
    }
    let cached_export = format!("{}.ncol.json", src_path.strip_suffix(".cpp").unwrap_or(&src_path));
    if reuse && Path::new(&cached_export).is_file() {
        reg_args.extend(["--export".to_string(), cached_export]);
    }
    let (reg_rc, hint) = match diagnose::regwhy_hint(&reg_args, false) {
        Ok(h) => {
            diagnose::print_hint(&h);
            (0, Some(h))
        }
        Err((rc, msg)) => {
            eprintln!("{}", msg);
            (rc, None)
        }
    };

    let block_rewrites = hint.as_ref().map(|h| h.rewrites.clone()).unwrap_or_default();

    // r11 items 9 and 4: the statement swaps in an order region the replay calls flat (tried before its STOP), and
    // the automatic tries: those swaps, the order stage's statement moves, the block edits that flip a register pair
    let src_text = std::fs::read_to_string(&src_path).unwrap_or_default();
    let flat_regions: Vec<String> = facts.iter().filter_map(|f| f.strip_prefix("order ").and_then(|r| r.split(": no DAG change").next().filter(|_| f.contains("no DAG change"))).map(String::from)).collect();
    let src_base = Path::new(&src_path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let line_rx = Regex::new(&format!(r"\b\d+={}:(\d+)", regex::escape(&src_base))).unwrap();
    let mut order_swaps: Vec<String> = Vec::new();
    let mut auto: Vec<(String, String)> = Vec::new(); // (why, new text)
    // an automatic try already built beside SRC with this text: (its file, its rows); a swap that came out no better
    // than this run's .full is not offered again, so the order STOP comes back once every swap was tried
    let src_dir = Path::new(&src_path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
    let src_stem = src_base.trim_end_matches(".cpp").to_string();
    let prev_autos = crate::autotry::existing_autos(&src_dir, &src_stem);
    let base_rows = std::fs::read_to_string(&full).map(|t| t.lines().filter(|l| l.starts_with('!')).count()).unwrap_or(usize::MAX);
    let tried_flat = |t: &str| prev_autos.iter().find(|(_, _, x, r)| r.map_or(false, |r| r >= base_rows) && crate::autotry::same_text(x, t))
        .map(|(_, p, _, r)| format!("{} ({} rows)", p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), r.unwrap_or(0)));
    let mut swaps_tried: Vec<String> = Vec::new();
    // one-line first differences too: a swap with a neighbour line changes what the front end emits first (W273
    // region 1, lines 31/32: both nodes on line 32, the swap matched; watcher B, round 2)
    for (region, f) in order_firsts.iter().filter(|(r, _)| flat_regions.contains(r)) {
        let mut ls: Vec<usize> = line_rx.captures_iter(f).filter_map(|c| c[1].parse().ok()).collect();
        ls.sort();
        ls.dedup();
        for l in ls {
            for (p0, t) in crate::autotry::swaps_around(&src_text, l) {
                if let Some(f) = tried_flat(&t) {
                    swaps_tried.push(format!("{}: lines {} and {} = {}", region, p0 + 1, p0 + 2, f));
                    continue;
                }
                order_swaps.push(format!("{}: lines {} and {}", region, p0 + 1, p0 + 2));
                auto.push((format!("{}: swap lines {} and {} (before the order STOP)", region, p0 + 1, p0 + 2), t));
            }
        }
    }
    for m in &order_moves {
        if let Some((a, b, before)) = crate::autotry::parse_move(m) {
            if let Some(t) = crate::autotry::apply_move(&src_text, a, b, before) {
                auto.push((format!("{}: line {} {} line {}", m.split(" move:").next().unwrap_or(""), a, if before { "before" } else { "after" }, b), t));
            }
        }
    }
    for (why, rws) in &block_rewrites {
        let mut t = Some(src_text.clone());
        for rw in rws {
            t = t.and_then(|x| crate::blockprio::apply(&x, rw));
        }
        if let Some(t) = t {
            auto.push((format!("registers: {}", why), t));
        }
    }
    let mut seen_texts: HashSet<String> = HashSet::new();
    seen_texts.insert(src_text.clone());
    auto.retain(|(_, t)| seen_texts.insert(t.clone()));
    auto.truncate(8);

    // r11 item 3: the flag sweep (--sweep, or --claims: the real pack's sets are known then)
    let mut sweep_note: Option<String> = None;
    if (sweep || claims_dir.is_some()) && rep.route != "match" {
        eprintln!("\n=== Flag sweep (every set the pack accepts, no-EH and the PDB unit's flags) ===");
        let pf = pack_json_path(Path::new(&full), pack_path.as_deref());
        let (lines, best) = crate::sweep::sweep_lines(Path::new(&src_path), &pf, claims_dir.as_deref(), check_cmd.as_deref(), jobs);
        lines.iter().for_each(|l| eprintln!("{}", l));
        let now_rows = std::fs::read_to_string(&full).map(|t| t.lines().filter(|l| l.starts_with('!')).count()).unwrap_or(0);
        if let Some((label, fl, rows)) = best.filter(|b| b.2 < now_rows && !same_flags(&b.1, &flags_try)) {
            sweep_note = Some(format!("Flags (sweep): the {} set {} gives {} where this run's .full has {} rows", label, fl.join(","), if rows == 0 { "a MATCH".to_string() } else { format!("{} rows", rows) }, now_rows));
        }
    }

    // Summary & Next Step: every lead the stages found, best first
    eprintln!("\n=== Next Step ===");
    // regwhy's verdict lines: the registers lead shows them, the regflat stop row reads them
    let reg_verdict: Vec<String> = hint.as_ref().map_or(Vec::new(), |h| {
        // r11: the block edits first, then the what-if. The bucket what-if is a model term (type or scope, never an
        // edit to make), so it stays in the regwhy stage and never leads Next Step
        let pick = |p: &dyn Fn(&str) -> bool, n: usize| h.details.iter().filter(|d| p(d)).take(n).cloned().collect::<Vec<_>>();
        let mut v = pick(&|d| d.starts_with("block edit (model flips") || d.starts_with("block edit pair"), 2);
        v.extend(pick(&|d| d.starts_with("what-if: ") || d.starts_with("the value at this row is a compiler temp"), 3));
        v.extend(pick(&|d| d.starts_with("the game keeps ") && d.contains(" lives across a call here"), 1));
        v
    });
    facts.extend(reg_verdict.iter().cloned());
    let block_pair = hint.as_ref().and_then(|h| h.details.iter().find(|d| d.contains(" needs to be processed ")).cloned());
    let reg_far = hint.as_ref().map_or(false, |h| h.details.iter().any(|d| d.contains("not near the diff")));
    let one: Vec<Option<String>> = order_firsts.iter().filter(|(r, _)| flat_regions.contains(r)).map(|(_, f)| same_line(f)).collect();
    let order_one_line: Vec<String> = if !one.is_empty() && one.iter().all(|l| l.is_some()) { one.into_iter().flatten().collect() } else { Vec::new() };
    let (table, notes) = load_symptoms(symptoms_path.as_deref());
    let (symptoms, walls, sym_notes) = if rep.route == "match" { Default::default() } else { symptom_hits(&orig, &mine, &orig_offs, &rep, &table, &facts) };
    if rep.route != "match" {
        notes.iter().chain(sym_notes.iter()).for_each(|l| eprintln!("{}", l));
    }
    // after a register STOP: won moves from the tricks notes that fit this diff
    let hints = if rep.route != "match" && facts.iter().any(|f| f.contains("no rank change gives")) {
        shape_hints(&orig, &mine, &rep, Path::new(&full), pack_path.as_deref(), &seen_files)
    } else {
        Vec::new()
    };
    let inp = NextIn {
        symptoms,
        walls,
        route: rep.route.clone(),
        full_name: Path::new(&full).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
        frames,
        saves: saves_line,
        missing_ops: rep.missing_ops.clone(),
        extra_ops: rep.extra_ops.clone(),
        truncated: rep.truncated_diff,
        pred,
        order_moves,
        order_firsts,
        order_dropped: order_dropped.0,
        order_dropped_saves: order_dropped.1,
        order_note,
        instr: instr_lines,
        worst: piece_line.split("; worst: ").nth(1).map(|w| w.split("), ").next().unwrap_or(w).trim_end_matches(')').to_string() + ")"),
        hot: hot_lines,
        regwhy: hint.map(|h| (h.summary.clone(), reg_verdict)),
        seen,
        target_off,
        flags_note,
        second_body: if rep.route == "match" { Vec::new() } else { second_body_candidates(&c2route::game_call_rows(Path::new(&full)), Path::new(&full), pack_path.as_deref(), &std::fs::read_to_string(&src_path).unwrap_or_default()) },
        filler,
        real_flags_note,
        gap_names,
        hints,
        eh_note,
        entry_note,
        temp_notes,
        order_swaps,
        swaps_tried,
        sweep_note,
        stack_only: rep.recommendation.starts_with("stack slots only"),
        order_one_line,
        block_pair,
        reg_far,
        call_names: call_names(c2route::one_side_calls(Path::new(&full)), &c2route::game_call_rows(Path::new(&full)), &pack_json_path(Path::new(&full), pack_path.as_deref())),
        one_side_block: {
            let mut ps = c2route::pieces(&orig, &mine);
            if rep.truncated_diff { ps.pop(); } // the cut-off end
            // only when that side really has ops the other lacks: a block that only sits elsewhere is not inlining
            // (watcher B, round 2: W264 t3, no op missing, no call differs)
            ps.iter().any(|p| (p.o1 - p.o0 >= 16 && p.m1 == p.m0 && !rep.missing_ops.is_empty()) || (p.m1 - p.m0 >= 16 && p.o1 == p.o0 && !rep.extra_ops.is_empty()))
        },
        sib_flips: c2route::sib_flip_rows(&orig, &mine).into_iter().map(|i| format!("+0x{:x}", orig_offs.get(i).copied().unwrap_or(0))).collect(),
        match_calls: if rep.route == "match" { named_calls(&c2route::game_call_rows(Path::new(&full)), &pack_json_path(Path::new(&full), pack_path.as_deref())) } else { 0 },
    };
    next_step_lines(&inp).iter().for_each(|l| eprintln!("{}", l));
    if try_hints {
        eprintln!("\n=== --try: the hint tries, local checker only ===");
        let pf = pack_json_path(Path::new(&full), pack_path.as_deref());
        try_hint_files(&src_path, &full, pf.parent().unwrap_or(Path::new(".")), &flags_try, check_cmd, jobs, &auto).iter().for_each(|l| eprintln!("{}", l));
    }
    reg_rc
}

/// One lead of the Next Step list: RANK orders them (1 frame / saves, 2 calls, 3 symptom table, 4 instructions, 5 order,
/// 6 sorts / selects / SSE, 7 registers and second body; 0 the build flags), WHAT is the fact, TRY the honest edit to test (empty: none).
#[derive(Clone, Debug, Default)]
pub struct Lead {
    pub rank: u8,
    pub what: String,
    pub try_: String,
}

/// What the stages found, for the Next Step list (filled by `run_doctor_cmd`; empty fields: nothing found).
#[derive(Default, Clone)]
pub struct NextIn {
    pub route: String,
    pub full_name: String,
    pub frames: (Option<i64>, Option<i64>),
    pub saves: Option<String>,
    pub missing_ops: Vec<String>,
    pub extra_ops: Vec<String>,
    pub truncated: bool,
    pub pred: Option<predict::DoctorPredictSummary>,
    pub order_moves: Vec<String>,
    pub order_firsts: Vec<(String, String)>,
    pub order_dropped: usize,
    /// of those, the moves on prologue save rows only (push / store to the stack)
    pub order_dropped_saves: usize,
    pub order_note: Option<String>,
    pub instr: Vec<String>,
    pub worst: Option<String>,
    pub hot: Vec<String>,
    /// regwhy's summary and its verdict lines (what-if, temp)
    pub regwhy: Option<(String, Vec<String>)>,
    pub symptoms: Vec<Lead>,
    /// the symptom table's reminder of the known walls: shown only when nothing but registers is left
    pub walls: Option<Lead>,
    pub seen: Vec<String>,
    pub target_off: Option<String>,
    /// the game unit's PDB flags when this run uses other flags
    pub flags_note: Option<String>,
    /// callees whose real body in the file may change the caller (second_body_candidates), best first
    pub second_body: Vec<String>,
    /// filler arrays in the source (filler_lines): the try does not count
    pub filler: Vec<String>,
    /// the real claim pack's flags differ from this stand-in pack's (real_pack_note)
    pub real_flags_note: Option<String>,
    /// our names on the slots of the frame difference (gap_names)
    pub gap_names: Vec<String>,
    /// a C++ exception frame on one side only (eh_state_row): the frame lead names it instead of slots
    pub eh_note: Option<String>,
    /// shape hints after a register STOP (shape_hints), numbered H1..
    pub hints: Vec<String>,
    /// r11 item 12: the game's rows hold a second function (second_entry_line)
    pub entry_note: Option<String>,
    /// r11 item 7: an address-taken temp of another size (temp_size_lines)
    pub temp_notes: Vec<String>,
    /// r11 item 9: the statement swaps to try in an order region before its STOP (line pairs, `31<->32`)
    pub order_swaps: Vec<String>,
    /// the swaps already built beside SRC that came out no better (`region: lines a and b = STEM.autoN.cpp (rows)`)
    pub swaps_tried: Vec<String>,
    /// r11 item 3: a flag set the sweep found with fewer rows than this run's
    pub sweep_note: Option<String>,
    /// a match: our call rows that name a decorated symbol, which the row compare masks (named_calls)
    pub match_calls: usize,
    /// only stack displacements differ (c2route::stack_only): the Slots lead
    pub stack_only: bool,
    /// every flat order region's first difference is inside one source line (same_line): those lines
    pub order_one_line: Vec<String>,
    /// regwhy's block prio line that names the pair and the way (`pStart needs to be processed after pCur to get rsi`)
    pub block_pair: Option<String>,
    /// regwhy found nothing holding the game's register near the diff: its what-if ranked against holders elsewhere
    pub reg_far: bool,
    /// the game offsets of the `[base + index]` flips (c2route::sib_flip_rows)
    pub sib_flips: Vec<String>,
    /// the calls only one side makes on its row, named (call_names): (game only, ours only)
    pub call_names: (Vec<String>, Vec<String>),
    /// a piece of 16+ rows on one side and none on the other (a block one side has)
    pub one_side_block: bool,
}

/// Notice N1 (round 2): inlining is outside the model.
const INLINE_NOTICE: &str = "Inlining is outside f4pred's model: cl decides it by size, depth and budget. A block one side has, or a call one side lacks, is often a helper inlined on one side: write the call as the game does (the real callee and its real `inline` / body), and test the site with `c2inline.py` or c2force's `inline` line. Never inline by hand to match bytes.";

/// The one-side call targets named (round 1 F3b): a game `FUN_x` by the pack's `callee_names`, else by our name on a
/// row where the game calls the same FUN_x, else as it is; repeats counted (`name x2`).
fn call_names(one_side: (Vec<String>, Vec<String>), calls: &[c2route::GameCall], pack_json: &Path) -> (Vec<String>, Vec<String>) {
    let pj: serde_json::Value = std::fs::read_to_string(pack_json).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
    let name = |t: &String| -> String {
        if let Some(n) = pj["callee_names"][t.as_str()].as_str() {
            return format!("{} ({})", n, t);
        }
        // round 2 E2: our name only when every other row with this FUN_x pairs it with one and the same name of ours,
        // and marked as ours (a guess from another row, not a fact)
        let mut ours: Vec<&str> = calls.iter().filter(|c| c.game.strip_prefix("call ").map(str::trim) == Some(t.as_str()) && c.ours.starts_with("call ?")).map(|c| c.ours[5..].trim()).collect();
        ours.sort_unstable();
        ours.dedup();
        match ours.as_slice() {
            [n] if t.starts_with("FUN_") => format!("{} ({}, our name at the other call)", n, t),
            _ => t.clone(),
        }
    };
    let count = |v: Vec<String>| -> Vec<String> {
        let mut out: Vec<(String, usize)> = Vec::new();
        for n in v {
            match out.iter_mut().find(|(x, _)| *x == n) { Some(e) => e.1 += 1, None => out.push((n, 1)) }
        }
        out.into_iter().map(|(n, k)| if k > 1 { format!("{} x{}", n, k) } else { n }).collect()
    };
    (count(one_side.0.iter().map(name).collect()), count(one_side.1))
}

/// Our call rows that name a decorated symbol (`call ?LayerFreed@..`): the row compare masks call targets, f4check
/// compares those names (round 1 C3: a code match that was no f4check MATCH). Counted only when the pack names the
/// callees (`callee_names`, a real claim pack); 0 otherwise.
fn named_calls(calls: &[c2route::GameCall], pack_json: &Path) -> usize {
    let pj: serde_json::Value = std::fs::read_to_string(pack_json).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
    if pj["callee_names"].as_object().map_or(true, |m| m.is_empty()) {
        return 0;
    }
    calls.iter().filter(|c| c.ours.starts_with("call ?")).count()
}

const STOP_RULE: &str = "Stop rule: 3 flat tries of one kind -> switch kind; two kinds flat -> read the library and PDB once more, then give up and name the wall.";

/// The Next Step text: a match keeps its one line; otherwise every lead, numbered, best first (pure: no I/O).
pub fn next_step_lines(inp: &NextIn) -> Vec<String> {
    // round 2 X18: the real pack's other flags are no lead (no edit fixes them): one line after the list
    let before_match = inp.real_flags_note.as_ref().map(|n| format!("Before writing MATCH: {} Keep working with the flags that give the game's bytes, but a MATCH counts only when it also matches with the real pack's flags (round 12, 0x140f44b50).", n));
    if inp.route == "match" {
        let mut v = vec!["Already matches the game: nothing to fix.".to_string()];
        if inp.match_calls > 0 {
            v.push(format!("note: the code bytes match; the {} call names are masked here. f4check also compares each call's decorated name (access, const, argument types): f4check decides the MATCH.", inp.match_calls));
        }
        v.extend(before_match);
        return v;
    }
    let mut leads: Vec<Lead> = Vec::new();
    let mut push = |rank: u8, what: String, try_: String| leads.push(Lead { rank, what, try_ });
    // 0. filler arrays: the try does not count at all
    if !inp.filler.is_empty() {
        push(0, format!("Filler: this try has {} filler array(s) ({}): it does not count, whatever its rows.", inp.filler.len(), inp.filler.iter().take(3).cloned().collect::<Vec<_>>().join("; ")),
            "name each field at its offset from the PDB class layout or a real base class (never pad / unk / reserved bytes); if a big unknown part stays unknown, give up with 'needs a large unknown layout'.".to_string());
    }
    // 0. the build flags: with the wrong ones every other lead is noise
    if let Some(n) = &inp.flags_note {
        push(0, n.clone(), "rerun f4check and doctor with --flags set to the game unit's flags first; round 9: 0x141c030d0 went from 326 to 97 rows on the unit's /fp:fast.".to_string());
    }
    // 0. the real pack's flags differ and no other Flags lead is shown: it stays a lead (watcher B, round 2: on the
    // unit's flags the /EHsc warning was otherwise only a footer); beside a Flags lead it is the footer below
    if let (None, Some(n)) = (&inp.flags_note, &inp.real_flags_note) {
        push(0, n.clone(), "keep working with the flags that give the game's bytes, but a MATCH counts only when it also matches with the real pack's flags (round 12, 0x140f44b50).".to_string());
    }
    // 0. r11 item 3: the sweep found a better flag set
    if let Some(n) = &inp.sweep_note {
        push(0, format!("{}.", n), "work on with that set (the .full of the sweep beside SRC: STEM.sweepK.full); a MATCH counts when the site accepts that set for this function (f4check's retry list: the pack's sets, the same without /EHsc when the game has no exception frame, the PDB unit's proven set).".to_string());
    }
    // 0. r11 item 12: the game's rows hold a second function: no edit can fill it
    if let Some(n) = &inp.entry_note {
        push(0, format!("Entry size: {}", n.trim_start_matches("entry size: ")),
            "STOP adding code for the rows after that offset: judge only the rows before it, and report the index span (round 14, 0x141974c90: the first 128 B were exact, the rest was another function).".to_string());
    }
    // 1. frame and saved registers
    if let (None, Some(t)) = (&inp.eh_note, inp.temp_notes.first()) {
        let sizes = match inp.frames { (Some(g), Some(o)) if g != o => format!(" (frame game 0x{:x}, ours 0x{:x})", g, o), _ => String::new() };
        push(1, format!("Frame: {}{}.", t.trim_start_matches("temp size: "), sizes),
            "find the temp whose address is passed there (a by-value result or argument) and give it the game's size: its real type (a smart pointer with a deleter is 16 bytes), not a pad or an extra local.".to_string());
    } else if let Some(n) = &inp.eh_note {
        let sizes = match inp.frames { (Some(g), Some(o)) if g != o => format!(" (frame game 0x{:x}, ours 0x{:x})", g, o), _ => String::new() };
        push(1, format!("Exception frame: {}{}: the frame and saved-register differences follow from it, not from a local.", n, sizes),
            if n.starts_with("ours") {
                "try the game unit's PDB flags or a pack flag set without /EHsc first (round 14: 0x141a439f0 matched that way, frame 0x40 -> 0x20); if /EHsc must stay, find the object with a destructor that the game does not keep alive across a call (a by-value argument or a temp)."
            } else {
                "build with /EHsc (the real pack's flags) and keep the object with a destructor (a local or a by-value argument) alive across the call as the game does."
            }.to_string());
    } else if let (Some(g), Some(o)) = inp.frames {
        if g != o {
            let names = if inp.gap_names.is_empty() { String::new() } else { format!(" Our names there: {}.", inp.gap_names.join("; ")) };
            push(1, format!("Frame: the game's frame is 0x{:x}, ours 0x{:x} ({:+} bytes): the row score is not reliable until it matches, so judge edits by the shifted rows, the piece score and the bytes meanwhile.{}", g, o, o - g, names),
                "see `stack shift` in [1/4]: it names the game-only slot and what the game keeps there (a local added, removed or resized, or a value spilled on one side only; never a local only to grow the frame).".to_string());
        }
    }
    if inp.stack_only {
        push(1, "Slots: only stack slots differ (same instructions and registers): the rows differ in `[rsp + N]` / `[rbp + N]` alone.".to_string(),
            "the saves take the parameter homes the code leaves free (a parameter kept in its home across a call takes one); the locals' slots follow the address-taken locals' order and sizes. `c2trace.py slots` / `slotwant.py`. Never a filler local.".to_string());
    }
    if let Some(ref s) = inp.saves {
        push(1, format!("Frame: {}.", s.trim_start_matches("saved registers: ")),
            "one more saved register is a value kept across a call or loop: look at the return shape (one result variable returned at the end, or early returns) and which value lives across the calls.".to_string());
    }
    // 2. calls
    let calls = |v: &[String]| v.iter().filter(|o| o.starts_with("callx")).cloned().collect::<Vec<_>>();
    let (mc, ec) = (calls(&inp.missing_ops), calls(&inp.extra_ops));
    if !inp.truncated && !(mc.is_empty() && ec.is_empty()) {
        let named = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.iter().take(6).cloned().collect::<Vec<_>>().join(", ") };
        let rows = if inp.call_names.0.is_empty() && inp.call_names.1.is_empty() { String::new() } else {
            format!(" Rows with a call on one side only: game {}; ours {}.", named(&inp.call_names.0), named(&inp.call_names.1)) };
        push(2, format!("Calls: missing in ours {}; extra in ours {}.{}", if mc.is_empty() { "none".into() } else { mc.join(" ") },
                if ec.is_empty() { "none".into() } else { ec.join(" ") }, rows),
            format!("fix missing or extra calls or inlining first (a helper inlined on one side only, or a call ours folds away). {}", INLINE_NOTICE));
    }
    // 3. the symptom table; r11 item 9: a flat order region is not a STOP before its statement swaps are tried (round
    // 14, 0x1424c93a0: the reciprocal written before sqrtf was the fix after this STOP)
    for l in &inp.symptoms {
        let mut l = l.clone();
        // untried swaps come first (r11 item 9): the one-line note below only once none is left
        if l.what.contains("(sym:orderflat)") && !inp.order_one_line.is_empty() && inp.order_swaps.is_empty() {
            l.rank = 5;
            l.what = format!("Flat order, not a stop (sym:orderflat): one source line ({}) (see the Order lead).", inp.order_one_line.join(", "));
            l.try_ = String::new();
        } else if l.what.contains("(sym:regflat)") && inp.block_pair.is_some() {
            l.rank = 7;
            l.what = format!("Flat what-if, not a stop yet (sym:regflat): block prio names the pair and the way: {}.", inp.block_pair.as_deref().unwrap_or("").trim_start_matches("block prio: "));
            l.try_ = "One rank moves nothing, but the uses per block decide it: look where each value is declared and first set, and which loop it lives through; never a dummy use or `__restrict`.".to_string();
        } else if l.what.contains("(sym:regflat)") && inp.reg_far {
            // round 2 E1: the what-if ranked against holders far from the diff, so a flat answer rules nothing out here
            l.rank = 7;
            l.what = "Flat what-if on a far holder, not a stop (sym:regflat): nothing of ours holds the game's register near the diff, so the what-if ranked against its holders elsewhere in the function; a flat answer there does not rule this row out.".to_string();
            l.try_ = "read the game's rows around the diff: what the game keeps in that register there (a value ours does not have live there, or keeps in another register) is the question; never a dummy use or `__restrict`.".to_string();
        } else if l.what.contains("(sym:orderflat)") && !inp.order_swaps.is_empty() {
            l.rank = 5;
            l.what = if l.what.contains("Stop (sym:orderflat)") { l.what.replacen("Stop (sym:orderflat)", "Flat order (sym:orderflat)", 1) } else { format!("Flat order, not a stop yet: {}", l.what) };
            l.try_ = format!("NOT a stop yet: first try the statement swap(s) {} (`--try` writes and builds them): a swap changes what the front end emits first (which constant or value it loads into a register, which reload it shares), which the order replay does not model; round 14, 0x1424c93a0: the reciprocal written before sqrtf matched after this STOP. Then, if they are flat: {}", inp.order_swaps.join("; "), l.try_);
        } else if l.what.contains("(sym:orderflat)") && !inp.swaps_tried.is_empty() {
            l.try_ = format!("{} (the statement swaps were tried and none did better than this run's .full: {})", l.try_, inp.swaps_tried.join("; "));
        }
        leads.push(l);
    }
    let mut push = |rank: u8, what: String, try_: String| leads.push(Lead { rank, what, try_ });
    // 4. instructions one side has: the op lists, the byte breakdown, the worst piece and its source lines
    let noise = |o: &&String| !(o.starts_with("callx") || o.starts_with("nopx") || o.starts_with("npadx") || o.starts_with("int3x"));
    let (mi, ei): (Vec<&String>, Vec<&String>) = (inp.missing_ops.iter().filter(noise).collect(), inp.extra_ops.iter().filter(noise).collect());
    if !mi.is_empty() || !ei.is_empty() {
        let j = |v: &[&String]| if v.is_empty() { "none".to_string() } else { v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ") };
        let mut what = format!("Instructions: the game has {} that ours lacks; ours has {} that the game lacks", j(&mi), j(&ei));
        inp.instr.iter().for_each(|l| what.push_str(&format!("; {}", l)));
        if let Some(ref w) = inp.worst {
            what.push_str(&format!("; worst piece {}", w));
        }
        let what = if inp.entry_note.is_some() { format!("{} (counted over the whole index span: the ops after the second function's start are not this function's; see the Entry size lead)", what) } else { what };
        let n1 = if inp.one_side_block { format!(" A piece of 16+ rows is on one side only: {}", INLINE_NOTICE) } else { String::new() };
        push(4, what + ".", if inp.hot.is_empty() {
            format!("read the worst piece's rows beside the game's and add or drop the step the game does differently (a flag read, a test, a reload, a copy), only a step the real code would have: never a copy that always equals another variable.{}", n1)
        } else {
            format!("read our line(s) {} beside the game's rows there and add or drop the step the game does differently (a flag read, a test, a reload, a copy), only a step the real code would have: never a copy that always equals another variable.{}", inp.hot.join("; "), n1)
        });
    } else if let Some(w) = inp.worst.as_ref().filter(|w| w.split_once('(').and_then(|x| x.1.split(':').next()).and_then(|d| d.parse::<usize>().ok()).map_or(false, |d| d >= 16)) {
        // the same instruction kinds, but a big piece differs (round 2 L1, W276: a block placed elsewhere; the lead had
        // stood only on a false `jmp` extra)
        // round 2 E4: not "the same kinds" when a call differs (the call ops are left out of mi / ei above)
        let none = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(" ") };
        let kinds = if mc.is_empty() && ec.is_empty() { "the same kinds on both sides".to_string() } else {
            format!("the same kinds on both sides apart from the calls (missing in ours {}; extra in ours {})", none(&mc), none(&ec)) };
        push(4, format!("Instructions: {}, placed differently; worst piece {}.", kinds, w),
            format!("read our line(s) {} beside the game's rows there: the same code sits in another place (a block one side places before or after another: the order of the if / else arms or the loop around those lines, or a test written the other way round).",
                if inp.hot.is_empty() { "of the worst piece".to_string() } else { inp.hot.join("; ") }));
    }
    // 5. instruction order: the first difference per region, with its statement moves
    for (region, f) in inp.order_firsts.iter().take(3) {
        let f = f.trim_start_matches("first difference").trim_start_matches(|c: char| c != ':').trim_start_matches(':').trim();
        let f = f.replace("the scheduler issues ", "ours issues ").replace("the original ", "the game ");
        let mv: Vec<&str> = inp.order_moves.iter().filter(|m| m.starts_with(&format!("{} ", region))).map(|m| m[region.len() + 1..].trim()).collect();
        let one = same_line(&f);
        let sw_here: Vec<&str> = inp.order_swaps.iter().filter(|w| w.starts_with(&format!("{}: ", region))).map(|w| w[region.len() + 2..].trim()).collect();
        push(5, format!("Order, {}: {}.", region, f), if let (false, Some(fl)) = (is_reload_tie(&f), one) {
            format!("both come from one source line ({}): no statement move splits them{}. If that line calls an inline helper, the helper's body sets the order inside it. Otherwise the order inside one line follows what cl knows about the pointers (does the game's store alias the other read?) and the expression's shape: read how that line writes, i.e. the pointer type it stores through or a cast the original has. Never `__restrict`.",
                fl, if sw_here.is_empty() { String::new() } else { format!(", but a swap with a neighbour line can still change what the front end emits first: try {} first (`--try` writes and builds them)", sw_here.join("; ")) })
        } else if is_reload_tie(&f) {
            "STOP: a tie. Both are reloads the compiler adds itself (`name$1`), not statements, at the same priority, and the node order breaks the tie: no source edit was found that flips only this tie (round 9, 0x1403a2390: a declaration swap gave the same bytes, other orders were worse). Keep this try as the best for these rows.".to_string()
        } else if mv.is_empty() && inp.order_swaps.iter().any(|w| w.starts_with(&format!("{}: ", region))) {
            let sw: Vec<&str> = inp.order_swaps.iter().filter(|w| w.starts_with(&format!("{}: ", region))).map(|w| w[region.len() + 2..].trim()).collect();
            format!("the replay finds no DAG move here, but a statement swap can still change what the front end emits first: try {} (`--try` writes and builds them).", sw.join("; "))
        } else if mv.is_empty() && inp.swaps_tried.iter().any(|w| w.starts_with(&format!("{}: ", region))) {
            let sw: Vec<&str> = inp.swaps_tried.iter().filter(|w| w.starts_with(&format!("{}: ", region))).map(|w| w[region.len() + 2..].trim()).collect();
            format!("the statement swap(s) here were built and came out no better ({}): the replay finds no DAG move and no swap helps; leave this order to the other leads.", sw.join("; "))
        } else if mv.is_empty() {
            "write the statement of the game's value earlier (or ours later), if the code allows it.".to_string()
        } else {
            format!("statement move(s) that give the game's order here: {}.", mv.join("; "))
        });
    }
    let shown: Vec<&String> = inp.order_firsts.iter().take(3).map(|x| &x.0).collect();
    let rest: Vec<&String> = inp.order_moves.iter().filter(|m| !shown.iter().any(|r| m.starts_with(&format!("{} ", r)))).take(4).collect();
    if !rest.is_empty() {
        push(5, format!("Order: statement move(s) from [3/4]: {}.", rest.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; ")),
            "each gives the game's instruction order in its region.".to_string());
    }
    if let Some(ref n) = inp.order_note {
        push(5, format!("Order: {}.", n), String::new());
    }
    let exit = inp.order_dropped.saturating_sub(inp.order_dropped_saves);
    if exit > 0 {
        push(5, format!("({} order moves on save/restore rows dropped: their order follows what else sits in the exit block, such as where the return value is set; see the return shape, not a statement move)", exit), String::new());
    }
    if inp.order_dropped_saves > 0 {
        push(5, format!("({} order moves on prologue save rows dropped: prologue saves follow which registers the body uses, not a statement move)", inp.order_dropped_saves), String::new());
    }
    // 6. selects, sorts, SSE
    if let Some(ref p) = inp.pred {
        let extra = (p.copies - p.copies_game).max(0);
        if p.sel_wrong > 0 || extra > 0 || p.sse_wrong > 0 || p.sort_wrong > 0 {
            push(6, format!("Operand order: {} wrong select(s), {} wrong SSE site(s), {} wrong sort(s), +{} extra select copies (the copy_blame and sort# / sse# lines in [2/4]{}).",
                    p.sel_wrong, p.sse_wrong, p.sort_wrong, extra, inp.target_off.as_deref().map(|o| format!("; first difference near {}", o)).unwrap_or_default()),
                format!("do NOT swap the operands: cl sorts them itself. {}", predict::sort_moves()));
        }
    }
    // 6. round 1 F2: `[a + b]` against `[b + a]`: counted by the route, unseen by the sort count
    if !inp.sib_flips.is_empty() {
        push(6, format!("Operand order: {} [base+index] flip(s) at {} (which register is the base): cl sorts the add folded into the address (SU, then the symbols' key hash), not the text order; the [2/4] sort count does not see these.",
                inp.sib_flips.len(), inp.sib_flips.iter().take(6).cloned().collect::<Vec<_>>().join(", ")),
            format!("do NOT swap the operands: cl sorts them itself. {}", predict::sort_moves()));
    }
    // 7. registers
    if let Some((ref summary, ref verdict)) = inp.regwhy {
        push(7, format!("Registers: regwhy {}.", summary.trim_start_matches("; ")), if verdict.is_empty() {
            "see [4/4]: who holds the register near the first difference.".to_string()
        } else {
            // a named block pair (the Flat what-if lead) is not a stop yet: regwhy's own stop wording is not repeated here
            let v = verdict.join(" ");
            if inp.block_pair.is_some() { v.replace(": stop register tries here; the cause is the shape, a callee body or a wall.", ": one rank alone moves nothing (see the Flat what-if lead).") }
            else if inp.reg_far { v.replace(": stop register tries here; the cause is the shape, a callee body or a wall.", ": ranked only against far holders, not a stop (see the Flat what-if lead).") } else { v }
        });
    }
    // 7. (after the registers) a callee's body in the same file: alias knowledge and registers at the call
    if !inp.second_body.is_empty() {
        push(7, format!("Second body: the game calls {}: with the callee's body in the same file cl may know more at the call (what it reads and writes, which registers it keeps).", inp.second_body.join("; ")),
            "put the callee's real, unchanged body in the file under a line `// @f4-second-body 0x<address>` and check that body alone at its own address first; the top one first, one try each, never a stub body (round 9: 0x1425643b0 went from 19 rows to MATCH with AngleSinCos::DivideBy2's body).".to_string());
    }
    if !leads.iter().any(|l| l.rank <= 6) {
        if let Some(ref w) = inp.walls {
            leads.push(w.clone());
        }
    }
    leads.sort_by_key(|l| l.rank); // stable: same rank keeps the order found
    // the top seen line is a lead: never one flagged `[NOT a lead: ..]` (a watcher-blocked MATCH, a borderline try)
    let mut out: Vec<String> = inp.seen.iter().filter(|l| !l.contains("[NOT a lead")).take(1).cloned().collect();
    if let Some(p) = inp.pred.as_ref().filter(|p| p.self_wrong != 0 || p.isite_self != 0) {
        out.push(format!("0. Model alignment warning: {} select(s) and {} SSE site(s) differed between model and listing; inspect the conv / predict check output first.", p.self_wrong, p.isite_self));
    }
    out.push("Leads (all of them, best first):".to_string());
    for (i, l) in leads.iter().enumerate() {
        out.push(format!("{}. {}", i + 1, l.what));
        if !l.try_.is_empty() {
            out.push(format!("   try: {}", l.try_));
        }
    }
    if !inp.hints.is_empty() {
        out.push("Shape hints after the register STOP (won moves from the tricks notes that fit this diff: tries to make, not facts; a STOP was wrong 3 times on 12-07). Write one try per hint as SRC.hintN.cpp, then `doctor ... --try` builds and scores them:".to_string());
        out.extend(inp.hints.iter().cloned());
    }
    if inp.flags_note.is_some() {
        out.extend(before_match);
    }
    out.push(format!("Judge every edit with --vs {}. {}", if inp.full_name.is_empty() { "THIS.full" } else { inp.full_name.as_str() }, STOP_RULE));
    out
}

// ---------------------------------------------------------------- symptom -> edit table (AGENTS.md section)

/// One row of the symptom -> edit table: `| sym:ID | symptom | edit | evidence | when NOT |`
#[derive(Clone, Debug)]
pub struct SymRow {
    pub id: String,
    pub symptom: String,
    pub edit: String,
    pub evidence: String,
    pub when_not: String,
}

/// The built-in table: the section of the repo's AGENTS.md
const BUILTIN_SYMPTOMS: &str = include_str!("../../AGENTS.md");

/// False when TEXT suggests a trick (the user's no-tricks rule): every table row and every seen-before line passes this.
pub fn honest(text: &str) -> bool {
    const BAD: [&str; 27] = [
        "dummy", "padding", "pad ", "pad[", "pad.", "filler", "restrict", "noalias", "private copy", "header copy", "copy of the header",
        "q14", "volatile", "banned", "borderline", "forceinline", "noinline", "always equals", "always holds", "always the same",
        "second name", "unused", "(void)", "dead mention", "pragma", "__asm", "edit the header",
    ];
    let t = text.to_ascii_lowercase();
    !BAD.iter().any(|b| t.contains(b))
}

/// Filler arrays in a try's source: an array named pad / padding / fill / filler / gap / unk / unknown / reserved /
/// spare (an offset or number may follow: `pad_0028[0xCC]`, `unk08[4]`) standing in for unknown bytes. Banned (named
/// fields only; round 12, W256 t1-t10), so a try with one does not count. One `line N: text` per array; comments skipped.
pub fn filler_lines(src: &str) -> Vec<String> {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"(?i)\b(?:m_)?_*(?:pad|padding|fill|filler|gap|unk|unknown|reserved|spare)_?(?:0x)?[0-9a-f]*\s*\[").unwrap());
    code_lines(src).iter().zip(src.lines()).enumerate().filter(|(_, (c, _))| rx.is_match(c)).map(|(n, (_, l))| format!("line {}: {}", n + 1, l.trim())).collect()
}

/// Each line of SRC with its `/* .. */` (also across lines) and `//` comments dropped.
fn code_lines(src: &str) -> Vec<String> {
    let mut in_block = false;
    let mut out = Vec::new();
    for l in src.lines() {
        let mut code = String::new();
        let mut rest = l;
        // drop /* .. */ (also across lines) and // comments
        loop {
            if in_block {
                match rest.find("*/") {
                    Some(p) => { rest = &rest[p + 2..]; in_block = false; }
                    None => break,
                }
            } else {
                let (b, s) = (rest.find("/*"), rest.find("//"));
                match (b, s) {
                    (Some(b), s) if s.map_or(true, |s| b < s) => { code.push_str(&rest[..b]); rest = &rest[b + 2..]; in_block = true; }
                    (_, Some(s)) => { code.push_str(&rest[..s]); break; }
                    _ => { code.push_str(rest); break; }
                }
            }
        }
        out.push(code);
    }
    out
}

/// round 2 X21: the lines (1-based) of SRC with `__restrict`, `__declspec(noalias)` or `__declspec(restrict)` in code
/// (not in a comment): steering cl's alias knowledge is a banned edit unless it is the SDK's own text.
pub fn restrict_lines(src: &str) -> Vec<usize> {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"\b__restrict\b|\b__declspec\s*\(\s*(?:noalias|restrict)\s*\)").unwrap());
    code_lines(src).iter().enumerate().filter(|(_, c)| rx.is_match(c)).map(|(n, _)| n + 1).collect()
}

/// The addresses of the `// @f4-second-body 0x<address>` marks in SRC (a callee's real body carried in the file),
/// lower case, once each, in file order.
pub fn second_body_marks(src: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, rest) in src.match_indices("@f4-second-body").map(|(i, m)| (i, &src[i + m.len()..])) {
        let a: String = rest.trim_start().strip_prefix("0x").unwrap_or("").chars().take_while(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
        if !a.is_empty() && !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// The real claim pack of a stand-in pack (a local workspace's `claims\offline\<addr>\pack.json`, made locally): the
/// `clm_*\pack.json` with the same address in CLAIMS (--claims / env F4PRED_CLAIMS), else in the first folder above
/// the stand-in that holds `clm_*` folders. PACK may be the real claim pack itself (a `clm_*` folder).
/// Always one line (round 14: a silent check told the worker nothing): (warn, text). warn = a stand-in pack whose
/// real claim pack has other flags; the text also says whether RUN_FLAGS (this run's --flags) are one of the real
/// pack's sets (`flags` or `accept_also`), or why there is no check (no pack, no address, no claims folder, no claim).
pub fn real_pack_note(pack: &Path, claims: Option<&Path>, run_flags: &str) -> (bool, String) {
    let read = |p: &Path| std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok());
    let Some(me) = read(pack) else { return (false, format!("Flags: no pack.json at {} (--pack): no real-pack check", pack.display())) };
    let Some(addr) = me["address"].as_str().map(str::to_ascii_lowercase) else { return (false, format!("Flags: {} has no address: no real-pack check", pack.display())) };
    let is_real = pack.parent().and_then(Path::file_name).map_or(false, |n| n.to_string_lossy().starts_with("clm_"));
    let (real_path, real) = if is_real {
        (pack.to_path_buf(), me.clone())
    } else {
        let has_clm = |d: &Path| std::fs::read_dir(d).map_or(false, |rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("clm_")));
        let dir = claims.map(Path::to_path_buf).or_else(|| std::env::var_os("F4PRED_CLAIMS").map(PathBuf::from))
            .or_else(|| std::fs::canonicalize(pack).ok()?.ancestors().skip(1).find(|d| has_clm(d)).map(Path::to_path_buf));
        let Some(dir) = dir else { return (false, "Flags: no claims folder with clm_* packs (--claims DIR or F4PRED_CLAIMS): no real-pack check".to_string()) };
        // the address is the pack's first key: a text test before the JSON read keeps the walk over ~3000 folders fast
        let needle = format!("\"{}\"", addr);
        let found = std::fs::read_dir(&dir).into_iter().flatten().flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("clm_"))
            .map(|e| e.path().join("pack.json"))
            .find_map(|p| {
                let t = std::fs::read_to_string(&p).ok()?;
                if !t.to_ascii_lowercase().contains(&needle) {
                    return None;
                }
                let v: serde_json::Value = serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()?;
                (v["address"].as_str()?.to_ascii_lowercase() == addr).then_some((p, v))
            });
        let Some(f) = found else { return (false, format!("Flags: no real claim pack for {} under {}: only this pack's flags are known", addr, dir.display())) };
        f
    };
    let list = |v: &serde_json::Value| -> Vec<String> { v.as_array().map(|a| a.iter().filter_map(|f| f.as_str().map(String::from)).collect()).unwrap_or_default() };
    let theirs = list(&real["flags"]);
    if theirs.is_empty() {
        return (false, format!("Flags: the real claim pack ({}) lists no flags", real_path.display()));
    }
    let sets: Vec<Vec<String>> = std::iter::once(theirs.clone()).chain(real["accept_also"].as_array().into_iter().flatten().map(list)).collect();
    let also = if sets.len() > 1 { format!(" (accepted too: {})", sets[1..].iter().map(|s| s.join(",")).collect::<Vec<_>>().join(" | ")) } else { String::new() };
    let only = |a: &[String], b: &[String]| { let v: Vec<&str> = a.iter().filter(|f| !b.contains(f)).map(|s| s.as_str()).collect(); if v.is_empty() { "none".to_string() } else { v.join(" ") } };
    let run = clean_flags(run_flags);
    let run_part = if run.is_empty() || sets.iter().any(|s| same_flags(s, run_flags)) {
        format!("this run's flags {} are one of its sets", run.join(","))
    } else {
        format!("this run uses {} (only in the real pack: {}; only in this run: {}): fine for finding the game's bytes, but a MATCH counts only with the real pack's flags", run.join(","), only(&theirs, &run), only(&run, &theirs))
    };
    let mine = list(&me["flags"]);
    if is_real || mine.is_empty() || same_flags(&theirs, &mine.join(",")) {
        return (false, format!("Flags: the real claim pack ({}) has {}{}; {}.", real_path.display(), theirs.join(","), also, run_part));
    }
    (true, format!(
        "Flags: the real claim pack ({}) has {}{}; this stand-in pack has {} (only in the real pack: {}; only in the stand-in: {}); {}. The site checks with the real pack's flags: check the final try with those (f4check --flags {}) before sending.",
        real_path.display(), theirs.join(","), also, mine.join(","), only(&theirs, &mine), only(&mine, &theirs), run_part, theirs.join(",")
    ))
}

/// The decorated name in a pack: a stand-in's top-level `decorated`, or a real claim pack's `pdb` facts, which it
/// keeps as one Python-style text (`{'name': .., 'decorated': '??$?RV..', ..}`): `--func operator()` and other
/// plain names find their function through it (round 14, W264).
pub fn decorated_of(v: &serde_json::Value) -> Option<String> {
    v["decorated"].as_str().or_else(|| v["pdb"]["decorated"].as_str()).map(String::from).or_else(|| {
        let t = v["pdb"].as_str()?;
        let i = t.find("'decorated': '")? + "'decorated': '".len();
        t[i..].split('\'').next().filter(|d| d.starts_with('?')).map(String::from)
    })
}

/// The op count of conv's summary (`7533 ops, 12 syms, ..`).
fn conv_ops(summary: &str) -> Option<usize> {
    summary.trim_start_matches("conv: ").split(" ops").next()?.trim().parse().ok()
}

/// Class and function name of a decorated name (`?MoveUp@?$BSTBinaryHeap@..` -> BSTBinaryHeap, MoveUp; a constructor
/// or operator gives no function name), or of `Class::name`.
fn class_and_name(f: &str) -> (Option<String>, Option<String>) {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    if !f.starts_with('?') {
        let mut parts: Vec<&str> = f.rsplit("::").collect();
        let name = parts.first().map(|s| s.to_string()).filter(|s| !s.is_empty());
        parts.remove(0);
        return (parts.first().map(|s| s.to_string()), name);
    }
    let rx = RX.get_or_init(|| Regex::new(r"^\?(?:\?(?:_[A-Z0-9]|[A-Z0-9])|([A-Za-z_]\w*)@)(?:(?:\?\$)?([A-Za-z_]\w*)@)?").unwrap());
    rx.captures(f).map_or((None, None), |c| (c.get(2).map(|m| m.as_str().to_string()), c.get(1).map(|m| m.as_str().to_string())))
}

/// A notes line's verdict says it worked (LEGAL / MATCH), not NO MATCH / illegal.
fn won(line: &str) -> bool {
    let t = line.to_ascii_lowercase().replace("no match", "").replace("not a match", "").replace("mismatch", "").replace("illegal", "").replace("not legal", "");
    t.contains("legal") || t.contains("match")
}

/// "Seen before": lines of the round's notes (tricks log, ready list, predict notes) about a twin (another address with
/// the same class or function name) or about this address, whose verdict is LEGAL / MATCH and that pass `honest`. FILES
/// (`--seen` / F4PRED_SEEN; a DIR gives its notes files): empty = walk up from the .full's folder to the first folder
/// with `*_tricks.txt` / `*_ready.txt`, plus `batchtool\runs\*_predict_notes.txt` under the first folder that has it.
/// The round's notes files for seen_before and shape_hints: FILES (`--seen` / F4PRED_SEEN; a DIR gives its notes
/// files), else walking up from the .full's folder to the first folder with `*_tricks.txt` / `*_ready.txt`, plus
/// `batchtool\runs\*_predict_notes.txt` under the first folder that has it.
fn notes_files(full: &Path, files: &[PathBuf]) -> Vec<PathBuf> {
    let notes_in = |d: &Path, ends: &[&str]| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        v.retain(|p| p.is_file() && p.file_name().and_then(|n| n.to_str()).map_or(false, |n| ends.iter().any(|e| n.ends_with(e))));
        v.sort();
        v
    };
    const ENDS: [&str; 3] = ["_tricks.txt", "_ready.txt", "_predict_notes.txt"];
    // a DIR may be a project root (`--seen "C:\..\demo"`): its round notes sit in claims\offline and
    // batchtool\runs, not in the root (pc check #8 found none there)
    let in_dir = |f: &Path| -> Vec<PathBuf> {
        [f.to_path_buf(), f.join("claims").join("offline"), f.join("batchtool").join("runs")].iter().flat_map(|d| notes_in(d, &ENDS)).collect()
    };
    let mut list: Vec<PathBuf> = files.iter().flat_map(|f| if f.is_dir() { in_dir(f) } else { vec![f.clone()] }).collect();
    // r11 item 8: `--seen DIR` (a worker folder, or `.`) used to replace the round's notes, and a folder of tries has
    // none: the notes above the .full are always read too
    {
        let dir = full.parent().map(|d| if d.as_os_str().is_empty() { Path::new(".") } else { d }).map(|d| std::fs::canonicalize(d).unwrap_or(d.to_path_buf())).unwrap_or_default();
        if let Some(v) = dir.ancestors().map(|a| notes_in(a, &ENDS[..2])).find(|v| !v.is_empty()) {
            list.extend(v);
        }
        if let Some(runs) = dir.ancestors().map(|a| a.join("batchtool").join("runs")).find(|r| r.is_dir()) {
            list.extend(notes_in(&runs, &ENDS[2..]));
        }
    }
    let mut seen = std::collections::HashSet::new();
    list.retain(|p| seen.insert(std::fs::canonicalize(p).unwrap_or(p.clone())));
    list
}

/// r11 item 8: a notes line from a `*_tricks.txt` counts only when its verdict cell is marked legal (`| legal (...)`,
/// `| LEGAL`), never `borderline`, `borderline-legal`, `not legal`, `illegal` or `NOT ALLOWED`.
pub fn legal_marked(line: &str) -> bool {
    let cells: Vec<String> = line.split(" | ").map(|c| c.trim().to_ascii_lowercase()).collect();
    // any qualifier that is not a plain "legal" keeps the line out (watcher: "legal but borderline",
    // "LEGAL / BORDERLINE", "LEGAL but source unknown (invented member functions)")
    let bad = |c: &str| ["borderline", "illegal", "not legal", "not allowed", "unknown", "invented"].iter().any(|w| c.contains(w));
    if cells.iter().any(|c| bad(c)) {
        return false;
    }
    cells.iter().skip(1).map(|c| c.strip_prefix("verdict:").map(str::trim).unwrap_or(c))
        .any(|c| (c == "legal" || c.starts_with("legal ") || c.starts_with("legal(") || c.starts_with("legal;") || c.starts_with("legal,")) && !c.contains(" but ") && !c.contains('/'))
}

/// The watcher's block on a worker folder: the first line of WATCH_BLOCK.txt (160 chars), unless a newer WATCH_OK.txt
/// supersedes it (local workspace r8: "Supersedes my WATCH_BLOCK.txt of 22:27").
fn blocked(dir: &Path) -> Option<String> {
    let at = |f: &str| std::fs::metadata(dir.join(f)).and_then(|m| m.modified()).ok();
    let b = at("WATCH_BLOCK.txt")?;
    if at("WATCH_OK.txt").map_or(false, |ok| ok > b) {
        return None;
    }
    let t = String::from_utf8_lossy(&std::fs::read(dir.join("WATCH_BLOCK.txt")).ok()?).trim_start_matches('\u{feff}').to_string();
    let l = t.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("(no reason given)");
    Some(if l.chars().count() > 160 { format!("{}...", l.chars().take(160).collect::<String>()) } else { l.to_string() })
}

/// (address, worker) of ready-list MATCHes the watcher blocked (WATCH_BLOCK.txt in the row's folder) -> the reason:
/// every won note or trick of that worker on that address fed the blocked MATCH, so none is a lead.
fn blocked_tries(list: &[PathBuf]) -> HashMap<(String, String), String> {
    let (addr_rx, w_rx) = (Regex::new(r"^0x14[0-9a-f]{7}$").unwrap(), Regex::new(r"^W\d+$").unwrap());
    let mut out = HashMap::new();
    for f in list {
        let Ok(b) = std::fs::read(f) else { continue };
        for l in String::from_utf8_lossy(&b).lines() {
            let cells: Vec<&str> = l.split(" | ").map(|c| c.trim()).collect();
            if cells.len() >= 4 && cells[3].ends_with(".cpp") && addr_rx.is_match(cells[0]) && w_rx.is_match(cells[1]) {
                if let Some(why) = blocked(Path::new(cells[2])) {
                    out.insert((cells[0].to_string(), cells[1].to_string()), why);
                }
            }
        }
    }
    out
}

/// r11 item 8: other workers' folders on this function (beside the .full's folder, under the address folder) and each
/// folder given with --seen: a MATCH there (MATCH.cpp + RULES.txt) or its give-up (GIVEUP.txt: reason, best file).
fn worker_folders(full: &Path, files: &[PathBuf]) -> Vec<String> {
    let addr_rx = Regex::new(r"^0x14[0-9a-f]{7}$").unwrap();
    let own = full.parent().map(|d| if d.as_os_str().is_empty() { Path::new(".") } else { d }).and_then(|d| std::fs::canonicalize(d).ok()).unwrap_or_default();
    let mut dirs: Vec<PathBuf> = files.iter().filter(|f| f.is_dir()).filter_map(|f| std::fs::canonicalize(f).ok()).filter(|d| *d != own).collect();
    if let Some(up) = own.parent().filter(|u| u.file_name().map_or(false, |n| addr_rx.is_match(&n.to_string_lossy()))) {
        let mut sib: Vec<PathBuf> = std::fs::read_dir(up).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_dir() && *p != own).collect()).unwrap_or_default();
        sib.sort();
        dirs.extend(sib);
    }
    let mut out = Vec::new();
    let mut done = std::collections::HashSet::new();
    for d in dirs {
        if !done.insert(d.clone()) {
            continue;
        }
        let name = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let read = |f: &str| std::fs::read(d.join(f)).ok().map(|b| String::from_utf8_lossy(&b).trim_start_matches('\u{feff}').replace('\r', ""));
        let cut = |t: &str, n: usize| -> String { let t = t.split_whitespace().collect::<Vec<_>>().join(" "); if t.chars().count() > n { format!("{}...", t.chars().take(n).collect::<String>()) } else { t } };
        if let Some(why) = blocked(&d).filter(|_| d.join("MATCH.cpp").is_file()) {
            out.push(format!("seen before: [NOT a lead: the watcher blocked this MATCH: {}] {}", why, d.display()));
        } else if d.join("MATCH.cpp").is_file() {
            let rules = read("RULES.txt").map(|r| format!("; RULES: {}", cut(&r, 220))).unwrap_or_default();
            out.push(format!("seen before: {} MATCH: read {}{}", name, d.join("MATCH.cpp").display(), rules));
        } else if let Some(g) = read("GIVEUP.txt") {
            out.push(format!("seen before: {} gave up: {} [{}]", name, cut(&g, 320), d.join("GIVEUP.txt").display()));
        }
    }
    out
}

/// This function's address: the pack's, else a folder name above the .full (`0x140f44b50`).
fn own_address(full: &Path, pj: &serde_json::Value) -> Option<String> {
    let addr_rx = Regex::new(r"^0x14[0-9a-f]{7}$").unwrap();
    // r11 item 8: a relative .full (`t3.cpp.full`, the usual call from the work folder) has no folders above it
    // until made absolute: the address folder was never found
    let abs = std::fs::canonicalize(full).or_else(|_| std::path::absolute(full)).unwrap_or(full.to_path_buf());
    pj["address"].as_str().map(|a| a.to_ascii_lowercase()).or_else(|| {
        abs.ancestors().filter_map(|a| a.file_name()?.to_str()).find(|n| addr_rx.is_match(n)).map(|n| n.to_string())
    })
}

pub fn seen_before(full: &Path, func: &str, pack: Option<&str>, files: &[PathBuf]) -> Vec<String> {
    let explicit = !files.is_empty();
    let list = notes_files(full, files);
    // keys: the address, the class and the function name
    let pj: serde_json::Value = std::fs::read_to_string(pack_json_path(full, pack)).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
    let addr_rx = Regex::new(r"\b0x14[0-9a-f]{7}\b").unwrap();
    let me = own_address(full, &pj);
    let dec = if func.starts_with('?') { func.to_string() } else { decorated_of(&pj).unwrap_or_else(|| func.to_string()) };
    let (class, name) = class_and_name(&dec);
    let word = |w: &Option<String>| w.clone().filter(|w| w.len() >= 4).map(|w| Regex::new(&format!(r"\b{}\b", regex::escape(&w))).unwrap());
    let (class_rx, name_rx) = (word(&class), word(&name));
    let twin_text = |t: &str| class_rx.as_ref().map_or(false, |r| r.is_match(t)) || name_rx.as_ref().map_or(false, |r| r.is_match(t));

    // (address, worker) of tricks lines marked borderline / not allowed: another notes file's line on the same try
    // (r8_predict_notes has no legal column) is flagged, not shown as a lead
    let w_rx = Regex::new(r"\bW\d+\b").unwrap();
    let mut not_legal: HashMap<(String, String), Vec<HashSet<String>>> = HashMap::new();
    let content = |t: &str| -> HashSet<String> {
        Regex::new(r"[A-Za-z][A-Za-z\-]{4,}").unwrap().find_iter(t).map(|m| m.as_str().to_ascii_lowercase())
            .filter(|w| !["legal", "borderline", "allowed", "match", "matched", "round", "rows", "source", "shape", "tagged", "natural", "right", "wrong", "predicted", "result"].contains(&w.as_str())).collect()
    };
    for f in list.iter().filter(|f| f.to_string_lossy().ends_with("_tricks.txt")) {
        let Ok(b) = std::fs::read(f) else { continue };
        for l in String::from_utf8_lossy(&b).lines() {
            let lo = l.to_ascii_lowercase();
            if legal_marked(l) || !["borderline", "not allowed", "illegal", "banned", "unknown", "q14"].iter().any(|w| lo.contains(w)) {
                continue;
            }
            if let (Some(a), Some(w)) = (addr_rx.find(l), w_rx.find(l)) {
                not_legal.entry((a.as_str().to_string(), w.as_str().to_string())).or_default().push(content(l));
            }
        }
    }
    let blocked_try = blocked_tries(&list);
    let mut hits: Vec<(u8, String, String)> = Vec::new(); // (2 ready-list twin, 1 blocked ready row, 0 note; time, line)
    let mut notes: Vec<String> = Vec::new();
    let mut read_any = false;
    for f in &list {
        let fname = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match std::fs::metadata(f) {
            Ok(m) if m.len() > 8 << 20 => {
                notes.push(format!("seen before: {} skipped (over 8 MB)", fname));
                continue;
            }
            Err(_) => continue, // missing: silent
            _ => {}
        }
        // read once; another agent may be appending (lossy UTF-8: Add-Content writes ANSI; a last line with no newline
        // is half written)
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) => {
                notes.push(format!("seen before: could not read {} ({})", fname, e));
                continue;
            }
        };
        read_any = true;
        let text = String::from_utf8_lossy(&bytes);
        let whole = text.rfind('\n').map_or("", |i| &text[..i]);
        let tricks = fname.ends_with("_tricks.txt");
        for (n, l) in whole.lines().enumerate() {
            let l = l.trim();
            if l.starts_with('#') || !won(l) || !honest(l) || (tricks && !legal_marked(l)) {
                continue;
            }
            let addrs: Vec<String> = addr_rx.find_iter(l).map(|m| m.as_str().to_string()).collect();
            let own = me.as_ref().map_or(false, |m| addrs.contains(m));
            let other = addrs.iter().any(|a| Some(a) != me.as_ref());
            let cells: Vec<&str> = l.split(" | ").map(|c| c.trim()).collect();
            let at = format!("[{}:{}]", fname, n + 1);
            // a ready-list row: `addr | worker | dir | MATCH.cpp | flags`; the twin test reads that row's pack.json
            if cells.len() >= 4 && cells[3].ends_with(".cpp") && addr_rx.is_match(cells[0]) {
                let dir = Path::new(cells[2]);
                let d: serde_json::Value = std::fs::read_to_string(dir.join("pack.json")).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
                let td = d["decorated"].as_str().unwrap_or("");
                let (tc, tn) = class_and_name(td);
                let twin = (class.as_ref().filter(|c| c.len() >= 4).is_some() && tc == class) || (name.as_ref().filter(|n| n.len() >= 4).is_some() && tn == name);
                if own || (other && twin) {
                    let who = [tc, tn].into_iter().flatten().collect::<Vec<_>>().join("::");
                    if let Some(why) = blocked_try.get(&(cells[0].to_string(), cells[1].to_string())) {
                        hits.push((1, String::new(), format!("seen before: [NOT a lead: the watcher blocked this MATCH: {}] {} ({}) {} {}", why, cells[0], who, dir.display(), at)));
                    } else {
                        hits.push((2, String::new(), format!("seen before: {} ({}) MATCH: read {} {}", cells[0], who, dir.join(cells[3]).display(), at)));
                    }
                }
                continue;
            }
            if own || (other && twin_text(l)) {
                let time = l.get(..16).filter(|t| t.starts_with("20")).unwrap_or("").to_string();
                let cut: String = l.chars().take(200).collect();
                // notes outside the tricks file carry no legal mark: a line that names a borderline or banned move
                // says so first, so it is not read as a lead
                let lo = l.to_ascii_lowercase();
                // the same try: same address and worker, and at least 3 content words of that tricks line (the trick
                // itself, not every note the worker wrote on the address)
                let mine = content(l);
                let same_try = addr_rx.find(l).zip(w_rx.find(l)).and_then(|(a, w)| not_legal.get(&(a.as_str().to_string(), w.as_str().to_string())))
                    .map_or(false, |v| v.iter().any(|t| t.intersection(&mine).count() >= 3));
                let block = addr_rx.find(l).zip(w_rx.find(l)).and_then(|(a, w)| blocked_try.get(&(a.as_str().to_string(), w.as_str().to_string())));
                let flag = if let Some(why) = block { format!("[NOT a lead: the watcher blocked this worker's MATCH: {}] ", why) }
                    else if same_try || ["borderline", "not allowed", "illegal", "banned"].iter().any(|w| lo.contains(w)) { "[NOT a lead: the tricks list or the note calls this try borderline or not allowed; RULES.txt decides] ".to_string() } else { String::new() };
                hits.push((0, time, format!("seen before: {}{} {}", flag, cut, at)));
            }
        }
    }
    // a finished twin first, then the newest notes
    hits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut out: Vec<String> = worker_folders(full, files);
    out.extend(hits.into_iter().take(4).map(|h| h.2));
    if !out.is_empty() {
        out.push("A twin's edit can be the wrong way round here: judge by --vs.".to_string());
    } else if explicit && !read_any {
        out.push(format!("seen before: no notes found (looked in {} for *_tricks.txt, *_ready.txt, *_predict_notes.txt, MATCH.cpp / GIVEUP.txt, and in the folders above the .full)",
            files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ")));
    } else if explicit {
        out.push(format!("seen before: nothing about this address or a twin in {} file(s) of notes", list.len()));
    }
    notes.extend(out);
    notes
}

/// What a diff shows, for shape_hints: (fires, words a fitting move names, why it fits). Pure: the two columns only.
fn diff_traits(orig: &[String], mine: &[String], rep: &c2route::RouteReport) -> Vec<(bool, &'static [&'static str], String)> {
    let ps: Vec<c2route::Piece> = c2route::pieces(orig, mine).into_iter().filter(|p| p.d > 0).collect();
    // in a differing piece or within 4 rows of one (rows that differ only in registers are anchors between pieces)
    let near = |col: &[String], a: usize, b: usize| col[a.saturating_sub(4)..(b + 4).min(col.len())].to_vec();
    let in_diff = |f: &dyn Fn(&str) -> bool| ps.iter().any(|p| near(orig, p.o0, p.o1).iter().chain(near(mine, p.m0, p.m1).iter()).any(|r| f(r)));
    let count = |col: &[String], f: &dyn Fn(&str) -> bool| col.iter().filter(|r| f(r)).count();
    let zero = |r: &str| r.strip_prefix("xor ").and_then(|o| o.split_once(", ")).map_or(false, |(a, b)| a == b && callee_saved(a));
    let null = |r: &str| r.strip_prefix("test ").and_then(|o| o.split_once(", ")).map_or(false, |(a, b)| a == b && c2route::reg64(a).map_or(false, |x| x == a));
    let cmov = |r: &str| r.starts_with("cmov");
    let (zg, zo, ng, no, cg, co) = (count(orig, &zero), count(mine, &zero), count(orig, &null), count(mine, &null), count(orig, &cmov), count(mine, &cmov));
    let (sg, so) = (c2route::saved_regs(orig).len(), c2route::saved_regs(mine).len());
    let (fg, fo) = (c2route::frame_size(orig), c2route::frame_size(mine));
    let calls = rep.missing_ops.iter().chain(rep.extra_ops.iter()).filter(|o| o.starts_with("callx")).count();
    vec![
        (zg != zo || sg != so, &["zero", "nullptr", "null start", "starts empty", "saves"][..], format!("a zero kept in a saved register (game {}, ours {}; saved registers game {}, ours {})", zg, zo, sg, so)),
        (ng != no, &["null", "nested", "nesting", "test"][..], format!("pointer null tests (game {}, ours {})", ng, no)),
        (in_diff(&|r| r.starts_with("lock ")), &["smart pointer", "refcount", "ref-count", "reference count", "incref", "release", "copy constructor", "acquire"][..], "a ref-count block (`lock inc/dec`) in the diff".to_string()),
        (cg != co, &["cmov", "ternary", "if/else", "arm", "select"][..], format!("cmov selects (game {}, ours {})", cg, co)),
        (in_diff(&|r| (r.starts_with("shr ") || r.starts_with("test byte")) || (r.starts_with("test ") && r.ends_with(", 1"))), &["bit", "flag", "accessor", "mask"][..], "a flag-bit read in the diff".to_string()),
        (fg != fo, &["frame", "slot", "home", "result variable", "local"][..], format!("the frame (game {}, ours {})", fg.map_or("none".into(), |v| format!("0x{:x}", v)), fo.map_or("none".into(), |v| format!("0x{:x}", v)))),
        (in_diff(&|r| r.contains("xmm")), &["float", "point", "dot", "blend", "vector", "sum"][..], "float maths in the diff".to_string()),
        (calls > 0, &["call", "helper", "inline", "callee"][..], format!("{} call(s) one side has", calls)),
        (in_diff(&|r| r.starts_with("mov") && r.contains("ptr [") && !r.contains("[rsp") && !r.contains("[rbp")), &["reload", "read into", "load", "const local"][..], "memory reads in the diff".to_string()),
    ]
}

/// Round 12 item 1: after a register STOP (sym:regflat), 3-5 won moves from the tricks notes (`*_tricks.txt`, found
/// like seen_before) that fit this diff, each with why it fits, numbered H1... Moves about this address are left out
/// (seen_before shows those). Offered as tries, never as facts.
pub fn shape_hints(orig: &[String], mine: &[String], rep: &c2route::RouteReport, full: &Path, pack: Option<&str>, files: &[PathBuf]) -> Vec<String> {
    let traits: Vec<(&'static [&'static str], String)> = diff_traits(orig, mine, rep).into_iter().filter(|t| t.0).map(|t| (t.1, t.2)).collect();
    if traits.is_empty() {
        return Vec::new();
    }
    let pj: serde_json::Value = std::fs::read_to_string(pack_json_path(full, pack)).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default();
    let me = own_address(full, &pj);
    let addr_rx = Regex::new(r"^0x14[0-9a-f]{7}$").unwrap();
    // whole words only ("point" must not fit "pointer"), an optional plural s
    let rxs: Vec<(Regex, &String)> = traits.iter().map(|t| (Regex::new(&format!(r"(?i)\b(?:{})s?\b", t.0.iter().map(|w| regex::escape(w)).collect::<Vec<_>>().join("|"))).unwrap(), &t.1)).collect();
    let rows_rx = Regex::new(r"\d+ ?-> ?\d+").unwrap();
    let mut cands: Vec<(usize, bool, String, String, Vec<String>)> = Vec::new(); // (fits, proven, time, move, why)
    let list = notes_files(full, files);
    let blocked_try = blocked_tries(&list);
    let w_rx = Regex::new(r"^W\d+$").unwrap();
    for f in list.iter().filter(|f| f.to_string_lossy().ends_with("_tricks.txt")) {
        let Ok(b) = std::fs::read(f) else { continue };
        let fname = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for (n, l) in String::from_utf8_lossy(&b).lines().enumerate() {
            let l = l.trim();
            if l.starts_with('#') || !won(l) || !legal_marked(l) || !honest(l) || me.as_ref().map_or(false, |m| l.to_ascii_lowercase().contains(m.as_str())) {
                continue;
            }
            let cells: Vec<&str> = l.split(" | ").map(str::trim).collect();
            let addr = cells.iter().find(|c| addr_rx.is_match(c)).copied().unwrap_or("?");
            if cells.iter().find(|c| w_rx.is_match(c)).map_or(false, |w| blocked_try.contains_key(&(addr.to_string(), w.to_string()))) {
                continue; // a trick of a MATCH the watcher blocked
            }
            let text: Vec<&str> = cells.iter().skip(1).filter(|c| !addr_rx.is_match(c) && !(c.starts_with('W') && c[1..].chars().all(|x| x.is_ascii_digit()))).copied().collect();
            let text = text.join(" | ");
            let why: Vec<String> = rxs.iter().filter(|r| r.0.is_match(&text)).map(|r| r.1.clone()).collect();
            if why.is_empty() {
                continue;
            }
            let cut: String = text.chars().take(220).collect();
            // proven = a MATCH or a row change (`94->74`) on record, not only a legal verdict
            let proven = rows_rx.is_match(&text) || text.to_ascii_lowercase().replace("no match", "").replace("not a match", "").replace("mismatch", "").contains("match");
            cands.push((why.len(), proven, l.get(..16).unwrap_or("").to_string(), format!("{} ({}) [{}:{}]", cut, addr, fname, n + 1), why));
        }
    }
    cands.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)));
    cands.dedup_by(|a, b| a.3 == b.3);
    cands.into_iter().take(5).enumerate().map(|(i, c)| format!("H{}. {}\n    fits: {}", i + 1, c.3, c.4.join("; "))).collect()
}

/// `doctor --try`: builds the hint tries written beside SRC (`SRC.hint1.cpp` ..) with the local checker and prints
/// the tries table against FULL (this run's listing).
fn try_hint_files(src: &str, full: &str, pack_dir: &Path, flags: &str, check: Option<String>, jobs: usize, auto: &[(String, String)]) -> Vec<String> {
    let sp = Path::new(src);
    let stem = sp.file_name().map(|n| n.to_string_lossy().trim_end_matches(".cpp").to_string()).unwrap_or_default();
    let dir = sp.parent().map(Path::to_path_buf).unwrap_or_default();
    let dir_r = if dir.as_os_str().is_empty() { Path::new(".").to_path_buf() } else { dir.clone() };
    let mut out = Vec::new();
    // r11 item 4: the automatic tries, written beside SRC as STEM.autoN.cpp. No file is deleted: a try with the same
    // text as an earlier STEM.autoN.cpp reuses that file (and is built again); a new one takes the next free number
    let prev = crate::autotry::existing_autos(&dir_r, &stem);
    let mut next_n = prev.iter().map(|x| x.0).max().unwrap_or(0) + 1;
    let mut autos: Vec<(usize, PathBuf)> = Vec::new();
    for (k, (why, text)) in auto.iter().enumerate() {
        let p = match prev.iter().find(|(_, _, t, _)| crate::autotry::same_text(t, text)) {
            Some((_, p, _, _)) => p.clone(),
            None => {
                let p = dir_r.join(format!("{}.auto{}.cpp", stem, next_n));
                next_n += 1;
                if let Err(e) = std::fs::write(&p, text) {
                    out.push(format!("--try: write {}: {}", p.display(), e));
                    continue;
                }
                p
            }
        };
        out.push(format!("A{} = {}: {}", k + 1, p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), why));
        autos.push((k + 1, p));
    }
    let mut hints: Vec<(usize, PathBuf)> = std::fs::read_dir(&dir_r)
        .map(|rd| rd.flatten().filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let k = n.strip_prefix(&format!("{}.hint", stem))?.strip_suffix(".cpp")?.parse::<usize>().ok()?;
            Some((k, e.path()))
        }).collect())
        .unwrap_or_default();
    hints.sort();
    if hints.is_empty() && autos.is_empty() {
        out.push(format!("--try: no new automatic tries (no untried statement move, order swap or block edit applies to the source) and no hint files: write {}.hint1.cpp .. beside {} (one per hint), then run again with --try", stem, src));
        return out;
    }
    if autos.is_empty() {
        out.push("--try: no automatic tries (no statement move, order swap or block edit applies to the source); the hint files only".to_string());
    }
    let pairs: Vec<(String, String)> = hints.iter().chain(autos.iter()).map(|(_, p)| (p.display().to_string(), format!("{}.full", p.display()))).collect();
    match check.or_else(|| c2route::local_check_cmd(sp, pack_dir, flags)) {
        Some(c) => c2route::run_checks(&pairs, &c, jobs).into_iter().for_each(|m| eprintln!("{}", m)),
        None => {
            out.push("--try: no local checker found (f4.bat above SRC or f4pred, --check CMD or F4PRED_CHECK): the tries are written, build them yourself".to_string());
            return out;
        }
    }
    let mut fulls = vec![PathBuf::from(full)];
    fulls.extend(pairs.iter().map(|p| PathBuf::from(&p.1)));
    let mut names = vec![stem.clone()];
    names.extend(hints.iter().map(|(k, _)| format!("H{}", k)));
    names.extend(autos.iter().map(|(k, _)| format!("A{}", k)));
    out.extend(c2route::tries_table(&fulls, &names));
    out
}

/// The table's rows (lines starting `| sym:`, 5 cells) and notes for the rows skipped (too few cells, not honest).
pub fn parse_symptoms(text: &str) -> (Vec<SymRow>, Vec<String>) {
    let (mut rows, mut notes) = (Vec::new(), Vec::new());
    for (n, l) in text.lines().enumerate() {
        let l = l.trim();
        if !l.starts_with("| sym:") {
            continue;
        }
        let c: Vec<&str> = l.trim_start_matches('|').trim_end_matches('|').split('|').map(str::trim).collect();
        if c.len() < 5 {
            notes.push(format!("note: symptom table line {}: {} cells, 5 wanted (row skipped)", n + 1, c.len()));
            continue;
        }
        if !honest(l) {
            notes.push(format!("warning: symptom table row {} suggests a trick (row dropped)", c[0]));
            continue;
        }
        rows.push(SymRow { id: c[0].trim_start_matches("sym:").to_string(), symptom: c[1].into(), edit: c[2].into(), evidence: c[3].into(), when_not: c[4].into() });
    }
    (rows, notes)
}

/// `--symptoms FILE`, else env F4PRED_SYMPTOMS, else the built-in table. A file that cannot be read: a warning and the
/// built-in table; a non-UTF-8 file is read lossy.
pub fn load_symptoms(path: Option<&str>) -> (Vec<SymRow>, Vec<String>) {
    let p = path.map(str::to_string).or_else(|| std::env::var("F4PRED_SYMPTOMS").ok().filter(|s| !s.trim().is_empty()));
    if let Some(p) = p {
        match std::fs::read(&p) {
            Ok(b) => return parse_symptoms(&String::from_utf8_lossy(&b)),
            Err(e) => {
                let (r, mut n) = parse_symptoms(BUILTIN_SYMPTOMS);
                n.insert(0, format!("warning: symptom table {}: {} (the built-in table is used)", p, e));
                return (r, n);
            }
        }
    }
    parse_symptoms(BUILTIN_SYMPTOMS)
}

/// The game offset nearest our row J (the start of the piece that holds it)
fn ours_at(ps: &[c2route::Piece], offs: &[u32], j: usize) -> u32 {
    // inside a piece: its first game row; between pieces rows pair 1:1 after the last piece before j
    let i = match ps.iter().find(|p| p.m0 <= j && j < p.m1.max(p.m0 + 1)) {
        Some(p) => p.o0,
        None => ps.iter().filter(|p| p.m1 <= j).last().map_or(j, |p| (j + p.o1).saturating_sub(p.m1)),
    };
    offs.get(i).or(offs.last()).copied().unwrap_or(0)
}

use c2route::callee_saved;

/// sym:flagbit: a differing piece where the game reads one bit (`shr r, k` + `test/and r, 1`, or `test byte ptr [..],
/// 2^n`) and ours has no such read
fn sym_flagbit(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece], rep: &c2route::RouteReport) -> Option<String> {
    let gate = rep.missing_ops.iter().any(|o| o.starts_with("shrx") || o.starts_with("testx"));
    // round 12 (0x1403eff60): ours tests a wide mask (`test dword ptr [x + 0x17c], 0x1000000`, a plain `x & mask`) where
    // the game reads one byte or shifts: a bool accessor `((x >> n) & 1) != 0` gives the game's form
    let wide = |col: &[String], a: usize, b: usize| -> Option<usize> {
        (a..b).find(|&i| {
            let r = &col[i];
            let imm = r.rsplit(", ").next().unwrap_or("");
            let v = imm.strip_prefix("0x").map_or(imm.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
            r.starts_with("test ") && !r.starts_with("test byte") && v >= 0x100 && v & (v - 1) == 0
        })
    };
    let bit = |col: &[String], a: usize, b: usize| -> Option<(usize, String)> {
        for i in a..b {
            let r = &col[i];
            if let Some(reg) = r.strip_prefix("shr ").and_then(|x| x.split(',').next()).and_then(c2route::reg64) {
                for t in &col[i + 1..(i + 4).min(col.len())] {
                    let tr = t.split_once(' ').map(|x| x.1).and_then(|o| o.split(',').next()).and_then(c2route::reg64);
                    if (t.starts_with("test ") || t.starts_with("and ")) && t.ends_with(", 1") && tr.as_deref() == Some(reg.as_str()) {
                        return Some((i, format!("`{}` / `{}`", r, t)));
                    }
                }
            }
            if r.starts_with("test byte ptr [") {
                let imm = r.rsplit(", ").next().unwrap_or("");
                let v = imm.strip_prefix("0x").map_or(imm.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
                if v != 0 && v & (v - 1) == 0 {
                    return Some((i, format!("`{}`", r)));
                }
            }
        }
        None
    };
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        let (i, txt) = bit(orig, p.o0, p.o1)?;
        let at = offs.get(i).copied().unwrap_or(0);
        if let Some(j) = wide(mine, p.m0, p.m1) {
            return Some(format!("at +0x{:x} the game has {}, ours tests a wide mask `{}`", at, txt, mine[j]));
        }
        (gate && bit(mine, p.m0, p.m1).is_none()).then(|| format!("at +0x{:x} the game has {}, ours has none there", at, txt))
    })
}

/// sym:nullarm: a differing piece where the game joins a null arm before a pointer test (`jmp L` / `mov R, x` (or
/// `xor R, R`) / `test R, R`) more often than ours: ours threads the jump past the test (round 12, 0x1403eff60)
fn sym_nullarm(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    let arms = |col: &[String], a: usize, b: usize| -> Vec<usize> {
        (a..b)
            .filter(|&k| {
                let (Some(m), Some(t)) = (col.get(k + 1), col.get(k + 2)) else { return false };
                let set = m.strip_prefix("mov ").or_else(|| m.strip_prefix("xor ")).and_then(|o| o.split(", ").next()).and_then(c2route::reg64);
                let tst = t.strip_prefix("test ").and_then(|o| o.split_once(", ")).filter(|(x, y)| x == y).and_then(|(x, _)| c2route::reg64(x));
                col[k].starts_with("jmp ") && set.is_some() && set == tst && !m.contains('[')
            })
            .collect()
    };
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        let (g, o) = (arms(orig, p.o0, p.o1), arms(mine, p.m0, p.m1));
        (g.len() > o.len()).then(|| {
            let k = g[0];
            format!("at +0x{:x} the game has `{}` / `{}` / `{}` (a null arm joined before the test), ours {} there", offs.get(k).copied().unwrap_or(0), orig[k], orig[k + 1], orig[k + 2], if o.is_empty() { "threads the jump past it".to_string() } else { format!("{} such arm(s)", o.len()) })
        })
    })
}

/// sym:armdup: in a differing piece ours selects with `cmovX` where the game has no cmov but branches with `jX` (or its
/// opposite) and a `jmp` within 6 rows: two arms that each do the work (round 12, 0x141253a80)
fn sym_armdup(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    const INV: [(&str, &str); 6] = [("e", "ne"), ("l", "ge"), ("g", "le"), ("b", "ae"), ("a", "be"), ("s", "ns")];
    let cc = |r: &str| cond_of(r.split_whitespace().next().unwrap_or(""));
    let same_or_inv = |a: &str, b: &str| a == b || INV.iter().any(|(x, y)| (a == *x && b == *y) || (a == *y && b == *x));
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        if (p.o0..p.o1).any(|i| orig[i].starts_with("cmov")) {
            return None;
        }
        (p.m0..p.m1).find_map(|j| {
            let (k, c) = cc(&mine[j])?;
            if k != "cmov" {
                return None;
            }
            // the branch may sit just before the piece: rows that match in both columns cut it off
            let i = (p.o0.saturating_sub(8)..p.o1).find(|&i| {
                cc(&orig[i]).map_or(false, |(gk, gc)| gk == "j" && same_or_inv(gc.as_str(), c.as_str())) && orig[i + 1..(i + 7).min(orig.len())].iter().any(|r| r.starts_with("jmp "))
            })?;
            Some(format!("at +0x{:x} the game branches (`{}` .. `jmp`) where ours selects with `{}`", offs.get(i).copied().unwrap_or(0), orig[i], mine[j]))
        })
    })
}

/// sym:globalfold: the game computes on two constants more often than ours (c2route::const_const_ops): cl folds two
/// literals, so one of the game's inputs is a global it may not fold (round 12, 0x141253a80)
fn sym_globalfold(orig: &[String], mine: &[String], offs: &[u32]) -> Option<String> {
    let (g, o) = (c2route::const_const_ops(orig), c2route::const_const_ops(mine));
    (g.len() > o.len()).then(|| format!("the game computes on two constants {} time(s) (first at +0x{:x} `{}`), ours {}", g.len(), offs.get(g[0]).copied().unwrap_or(0), orig[g[0]], o.len()))
}

/// sym:pointcopy: ours copies 12-byte values (a point) through general registers (`mov r, qword ptr [b + k]` and
/// `mov e, dword ptr [b + k + 8]`) more often than the game, which keeps the floats in xmm registers (round 12,
/// 0x141253a80: 773 -> 547 rows)
/// sym:loopdir (round 1 F5b, 0x140e137f0): in one differing piece one side counts a loop down to zero (`dec R` then
/// `jne`) and the other counts up (`inc R` / `add R, 1`, then `cmp R, imm` and `jb` / `jl`)
fn sym_loopdir(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    let ops = |r: &str| -> (String, String, String) {
        let (mn, o) = r.split_once(' ').unwrap_or((r, ""));
        let (d, s) = o.split_once(", ").unwrap_or((o, ""));
        (mn.to_string(), d.to_string(), s.to_string())
    };
    let next = |c: &[String], i: usize, b: usize, ok: &dyn Fn(&str) -> bool| (i + 1..(i + 4).min(b)).find(|&k| ok(&c[k]));
    // (counter row, the loop's jump row, text)
    let down = |c: &[String], a: usize, b: usize| (a..b).find_map(|i| {
        let (mn, _, _) = ops(&c[i]);
        (mn == "dec").then(|| next(c, i, b, &|r| r.starts_with("jne ") || r.starts_with("jnz "))).flatten().map(|k| (i, k, format!("`{}` / `{}`", c[i], c[k])))
    });
    let up = |c: &[String], a: usize, b: usize| (a..b).find_map(|i| {
        let (mn, d, s) = ops(&c[i]);
        if !(mn == "inc" || (mn == "add" && s == "1")) || c2route::reg64(&d).is_none() {
            return None;
        }
        let k = next(c, i, b, &|r| { let (m, x, y) = ops(r); m == "cmp" && c2route::reg64(&x) == c2route::reg64(&d) && y.starts_with(|ch: char| ch.is_ascii_digit()) })?;
        let j = next(c, k, b, &|r| ["jb ", "jl ", "jae ", "jge "].iter().any(|p| r.starts_with(p)))?;
        Some((i, j, format!("`{}` .. `{}` / `{}`", c[i], c[k], c[j])))
    });
    // round 2 E3: both counters must close the same loop. Our jump targets are our own offsets: our shift against the
    // game comes from the jumps both columns share on anchor rows (`je +0x47` | `je +0x4a`), the one whose game target
    // is nearest; the two loop heads must then fall in the same piece (or on the same anchor row)
    let tgt = |r: &str| r.starts_with('j').then(|| r.rsplit(' ').next()?.strip_prefix("+0x").and_then(|h| u32::from_str_radix(h, 16).ok())).flatten();
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    let mut at = (0usize, 0usize);
    // anchor rows, and the rows of a piece with no difference (repeated rows: `je +0x47` twice), pair one to one
    for (o0, m0, o1, m1) in ps.iter().map(|p| if p.d == 0 { (p.o1, p.m1, p.o1, p.m1) } else { (p.o0, p.m0, p.o1, p.m1) }).chain(std::iter::once((orig.len(), mine.len(), orig.len(), mine.len()))) {
        for (g, o) in orig.get(at.0..o0).unwrap_or(&[]).iter().zip(mine.get(at.1..m0).unwrap_or(&[])) {
            if let (Some(a), Some(b)) = (tgt(g), tgt(o)) {
                pairs.push((a, b));
            }
        }
        at = (o1, m1);
    }
    let piece_of = |o: u32| offs.iter().rposition(|&x| x <= o).map(|r| ps.iter().position(|p| (p.o0..p.o1).contains(&r)).ok_or(r));
    let same_loop = |gj: &str, oj: &str| -> bool {
        let (Some(tg), Some(to)) = (tgt(gj), tgt(oj)) else { return false };
        let Some(&(pg, po)) = pairs.iter().min_by_key(|(a, _)| a.abs_diff(tg)) else { return false };
        let head = to as i64 - (po as i64 - pg as i64);
        head >= 0 && piece_of(tg).is_some() && piece_of(tg) == piece_of(head as u32)
    };
    // a loop's step rows can be split by an anchor between them (`add rsi, 8` / `add rdi, 8`): 3 rows around the piece
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        let at = |i: usize| offs.get(i).copied().unwrap_or(0);
        let ((oa, ob), (ma, mb)) = ((p.o0.saturating_sub(3), (p.o1 + 3).min(orig.len())), (p.m0.saturating_sub(3), (p.m1 + 3).min(mine.len())));
        let (gu, gd, ou, od) = (up(orig, oa, ob), down(orig, oa, ob), up(mine, ma, mb), down(mine, ma, mb));
        if (gu.is_some() && gd.is_some()) || (ou.is_some() && od.is_some()) {
            return None; // one side counts both ways here: not one loop turned around
        }
        match (gu, gd, ou, od) {
            (Some((i, gj, g)), _, _, Some((_, oj, o))) if same_loop(&orig[gj], &mine[oj]) =>
                Some(format!("at +0x{:x} the game counts up ({}) where ours counts down to zero ({})", at(i), g, o)),
            (_, Some((i, gj, g)), Some((_, oj, o)), _) if same_loop(&orig[gj], &mine[oj]) =>
                Some(format!("at +0x{:x} the game counts down to zero ({}) where ours counts up ({})", at(i), g, o)),
            _ => None,
        }
    })
}

fn sym_pointcopy(orig: &[String], mine: &[String]) -> Option<String> {
    let q = Regex::new(r"^mov (r\w+), qword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]$").unwrap();
    let d = Regex::new(r"^mov (e\w+|r\d+d), dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]$").unwrap();
    let num = |m: Option<regex::Match>| m.map_or(0, |m| { let t = m.as_str(); t.strip_prefix("0x").map_or(t.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0)) });
    let blits = |col: &[String]| -> Vec<usize> {
        (0..col.len())
            .filter(|&i| {
                q.captures(&col[i]).map_or(false, |a| {
                    col[i + 1..(i + 4).min(col.len())].iter().any(|r| d.captures(r).map_or(false, |b| b[2] == a[2] && num(b.get(3)) == num(a.get(3)) + 8))
                })
            })
            .collect()
    };
    let (g, o) = (blits(orig), blits(mine));
    (o.len() > g.len()).then(|| format!("ours copies {} 12-byte value(s) through general registers (first `{}`), the game {}", o.len(), mine[o[0]], g.len()))
}

/// sym:nulltest: ours has more `test r, r` + jump within 12 rows before a release than the game
fn sym_nulltest(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    let tests = |col: &[String]| -> Vec<usize> {
        let mut at: BTreeSet<usize> = BTreeSet::new();
        for k in 0..col.len() {
            let r = &col[k];
            let rel = r.starts_with("lock dec") || r.starts_with("lock xadd")
                || (r.starts_with("call qword ptr [") && col[k.saturating_sub(4)..k].iter().any(|x| x == "mov edx, 1"));
            if !rel {
                continue;
            }
            for i in k.saturating_sub(12)..k {
                let same = col[i].strip_prefix("test ").and_then(|o| o.split_once(", ")).map_or(false, |(a, b)| a == b);
                if same && col.get(i + 1).map_or(false, |j| j.starts_with('j')) {
                    at.insert(i);
                }
            }
        }
        at.into_iter().collect()
    };
    let (g, o) = (tests(orig), tests(mine));
    // the extra one: ours' tests in order, the first past the game's count
    (o.len() > g.len()).then(|| format!("ours {} null test(s) before a release, the game {} (ours' extra one near +0x{:x}: `{}`)", o.len(), g.len(), ours_at(ps, offs, o[g.len()]), mine[o[g.len()]]))
}

/// sym:rettail: another number of `ret`, saved-register counts one apart, or a zero held in a callee-saved register on
/// one side only
fn sym_rettail(orig: &[String], mine: &[String], rep: &c2route::RouteReport) -> Option<String> {
    let rets = |c: &[String]| c.iter().filter(|r| r.as_str() == "ret" || r.starts_with("ret ")).count();
    // a zero the code then counts (`inc` / `dec`, or `add` / `sub` / `cmp` with an immediate, on that register) is a
    // loop counter, not a return value (round 1 F5b: `xor edi, edi` .. `inc edi` .. `cmp edi, 4`)
    let counter = |c: &[String], i: usize, r: &str| c[i + 1..].iter().any(|x| {
        let (mn, ops) = x.split_once(' ').unwrap_or((x.as_str(), ""));
        let (d, s) = ops.split_once(", ").unwrap_or((ops, ""));
        let imm = s.trim_start_matches('-').starts_with(|ch: char| ch.is_ascii_digit());
        c2route::reg64(d).is_some() && c2route::reg64(d) == c2route::reg64(r) && (matches!(mn, "inc" | "dec") || (matches!(mn, "add" | "sub" | "cmp") && imm))
    });
    let zeros = |c: &[String]| c.iter().enumerate().filter(|(i, r)| r.strip_prefix("xor ").and_then(|o| o.split_once(", ")).map_or(false, |(a, b)| a == b && callee_saved(a) && !counter(c, *i, a))).count();
    let (sg, so) = (c2route::saved_regs(orig).len(), c2route::saved_regs(mine).len());
    let mut why = Vec::new();
    let last = |c: &[String]| c.iter().rev().map(|r| r.trim()).find(|r| !r.is_empty()).unwrap_or("").to_string();
    let ends = |c: &[String]| { let l = last(c); l == "ret" || l.starts_with("ret ") || l.starts_with("jmp ") };
    if !rep.truncated_diff && rets(orig) != rets(mine) {
        if rets(orig) == 0 && last(orig).starts_with("jmp ") {
            why.push("the game ends with a tail jump (`jmp`: its last call made as a jump) where ours ends with `ret`".to_string());
        } else if rets(mine) == 0 && last(mine).starts_with("jmp ") {
            why.push("ours ends with a tail jump (`jmp`: its last call made as a jump) where the game ends with `ret`".to_string());
        } else if ends(orig) && ends(mine) {
            why.push(format!("ret game {}, ours {}", rets(orig), rets(mine)));
        } // a column that ends with neither stopped early (round 1 F5a: the .full's game column lacks its last `ret`): not judged
    }
    if sg.abs_diff(so) == 1 {
        why.push(format!("saved registers game {}, ours {}", sg, so));
    }
    if zeros(orig) != zeros(mine) {
        why.push(format!("a zero held in a saved register: game {}, ours {}", zeros(orig), zeros(mine)));
    }
    (!why.is_empty()).then(|| why.join("; "))
}

/// cmovX / jX condition of a mnemonic, synonyms folded (`jz` = `je`)
fn cond_of(m: &str) -> Option<(&'static str, String)> {
    let (k, c) = if let Some(c) = m.strip_prefix("cmov") { ("cmov", c) } else if m.starts_with('j') && m != "jmp" { ("j", &m[1..]) } else { return None };
    let c = match c { "z" => "e", "nz" => "ne", "c" | "nae" => "b", "nc" | "nb" => "ae", "na" => "be", "nbe" => "a", "nge" => "l", "nl" => "ge", "ng" => "le", "nle" => "g", x => x };
    Some((k, c.to_string()))
}

/// sym:cmovflip: the first or last rows of a differing piece are cmovX / jX on both sides with opposite conditions
fn sym_cmovflip(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    const INV: [(&str, &str); 6] = [("e", "ne"), ("l", "ge"), ("g", "le"), ("b", "ae"), ("a", "be"), ("s", "ns")];
    let mn = |s: &str| s.split_whitespace().next().unwrap_or("").to_string();
    let flip = |a: &str, b: &str| match (cond_of(&mn(a)), cond_of(&mn(b))) {
        (Some((ka, ca)), Some((kb, cb))) => ka == kb && INV.iter().any(|(x, y)| (ca == *x && cb == *y) || (ca == *y && cb == *x)),
        _ => false,
    };
    // a row that sets the return register to a constant (`mov al, 1`, `xor eax, eax`): the piece may be the return tail
    // (round 1 C1, 0x1408c8080: the win was the return shape, not the arm order)
    let sets_ret = |r: &String| {
        let (mn, ops) = r.split_once(' ').unwrap_or((r.as_str(), ""));
        let (d, src) = ops.split_once(", ").unwrap_or((ops, ""));
        matches!(d, "al" | "eax") && ((mn == "mov" && src.trim_start_matches('-').starts_with(|c: char| c.is_ascii_digit())) || (mn == "xor" && src == d))
    };
    ps.iter().filter(|p| p.d > 0 && p.o1 > p.o0 && p.m1 > p.m0).find_map(|p| {
        [(p.o0, p.m0), (p.o1 - 1, p.m1 - 1)]
            .into_iter()
            .find(|&(i, j)| flip(&orig[i], &mine[j]))
            .map(|(i, j)| format!("at +0x{:x} the game has `{}` where ours has `{}`{}", offs.get(i).copied().unwrap_or(0), orig[i], mine[j],
                if orig[p.o0..p.o1].iter().chain(&mine[p.m0..p.m1]).any(sets_ret) {
                    "; this piece sets the return value: the return shape (where each `return` sits) may decide it (see sym:rettail's edit)"
                } else { "" }))
    })
}

/// The game unit's flags from the PDB, as f4check reads them: the pack's `pdb.unit_flags`, else the proven set of the
/// function's address in f4check's `pdb_unit_sets.json` (found above the .full or the pack). `/EHs /EHc` -> `/EHsc`,
/// `/GR` added when no RTTI flag is given. None when nothing says.
pub fn unit_flags(full: &Path, pack: Option<&str>) -> Option<Vec<String>> {
    let pf = pack_json_path(full, pack);
    let pj: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&pf).ok()?.trim_start_matches('\u{feff}')).ok()?;
    let mut fl: Vec<String> = match &pj["pdb"]["unit_flags"] {
        serde_json::Value::String(t) => t.split_whitespace().map(|f| format!("/{}", &f[1..])).collect(),
        serde_json::Value::Array(a) => a.iter().filter_map(|f| f.as_str()).filter(|f| f.len() > 1).map(|f| format!("/{}", &f[1..])).collect(),
        _ => Vec::new(),
    };
    if fl.is_empty() {
        let addr = u64::from_str_radix(pj["address"].as_str()?.trim_start_matches("0x"), 16).ok()?;
        let sets = f4check_file(&[pf.as_path(), full], "pdb_unit_sets.json")?;
        let d: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(sets).ok()?).ok()?;
        let hex = |v: &serde_json::Value| v.as_str().and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok());
        let run = d["runs"].as_array()?.iter().find(|r| hex(&r[0]).map_or(false, |a| a <= addr) && hex(&r[1]).map_or(false, |b| addr <= b))?;
        fl = d["sets"][run[2].as_u64()? as usize].as_array()?.iter().filter_map(|f| f.as_str().map(String::from)).collect();
    }
    if fl.is_empty() {
        return None;
    }
    if fl.iter().any(|f| f == "/EHs") && fl.iter().any(|f| f == "/EHc") {
        fl.retain(|f| f != "/EHs" && f != "/EHc");
        fl.push("/EHsc".into());
    }
    if !fl.iter().any(|f| f == "/GR" || f == "/GR-") {
        fl.push("/GR".into());
    }
    Some(fl)
}

/// The one source line both sides' nodes of an order first difference come from (`[ours 3=t1.cpp:115 (1 places),
/// game's 1=t1.cpp:115 (1 places)]` -> `t1.cpp:115`), else None: no statement move or swap reorders two nodes of one line
fn same_line(first_diff: &str) -> Option<String> {
    let b = &first_diff[first_diff.rfind("[ours ")?..];
    let ls: Vec<String> = Regex::new(r"\d+=([^\s:\]]+:\d+)").unwrap().captures_iter(b).map(|c| c[1].to_string()).collect();
    (ls.len() >= 2 && ls.iter().all(|l| *l == ls[0])).then(|| ls[0].clone())
}

/// An order difference between two of the compiler's own reloads (`ix$1`, `iy$1`: cl's names for a value's copy) at
/// the same priority (printed in hex: `prio 90e0`): the scheduler's tie goes by node order, which no statement was
/// found to set
fn is_reload_tie(first_diff: &str) -> bool {
    let re = Regex::new(r"\d+:\w+\s+\w+=\w+\$\d+:\S+ \(prio ([0-9a-f]+)\), the (?:original|game) \d+:\w+\s+\w+=\w+\$\d+:\S+ \(prio ([0-9a-f]+)\)").unwrap();
    re.captures(first_diff).map_or(false, |c| c[1] == c[2])
}

/// The flags of a run without --flags: the game unit's own (unit_flags; printed), else the built-in `/O2,/GS-,/MD,/GR`,
/// which no proven unit set equals (82% of functions need /fp:fast). With them a note when the pack's own `flags`
/// differ: f4check writes the .full with the pack's flags unless it is given --flags, and such a .full does not fit.
pub fn default_flags_and_note(full: Option<&str>, pack: Option<&str>) -> (String, Option<String>) {
    let Some((full, unit)) = full.and_then(|f| Some((f, unit_flags(Path::new(f), pack)?))) else {
        return ("/O2,/GS-,/MD,/GR".to_string(), None);
    };
    let flags = unit.join(",");
    eprintln!("flags: using the game unit's flags {} (no --flags given). The .full must be made with the same flags.", flags);
    let pack_flags: Vec<String> = std::fs::read_to_string(pack_json_path(Path::new(full), pack)).ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok())
        .and_then(|p| p["flags"].as_array().map(|a| a.iter().filter_map(|f| f.as_str().map(String::from)).collect()))
        .unwrap_or_default();
    let note = (!pack_flags.is_empty() && !same_flags(&unit, &pack_flags.join(","))).then(|| {
        format!("Flags: this run uses the game unit's flags {} (PDB unit flags); the pack's flags are {}, and f4check makes the .full with those unless given --flags, so a .full made that way does not fit this run.", flags, pack_flags.join(","))
    });
    (flags, note)
}

/// The pack.json of a run: --pack (a folder or the file), else beside the .full
fn pack_json_path(full: &Path, pack: Option<&str>) -> PathBuf {
    match pack {
        Some(p) if Path::new(p).is_dir() => Path::new(p).join("pack.json"),
        Some(p) => PathBuf::from(p),
        None => full.parent().unwrap_or(Path::new(".")).join("pack.json"),
    }
}

/// A file of f4check's (NAME) in an `f4check` folder above any of FILES; a scratch copy has none above it, so also
/// beside the checker's own index (env F4CHECK_INDEX)
fn f4check_file(files: &[&Path], name: &str) -> Option<PathBuf> {
    let abs = |d: &Path| std::fs::canonicalize(if d.as_os_str().is_empty() { Path::new(".") } else { d }).ok();
    files.iter().filter_map(|f| f.parent().and_then(abs)).find_map(|d| d.ancestors().map(|a| a.join("f4check").join(name)).find(|f| f.is_file()))
        .or_else(|| std::env::var_os("F4CHECK_INDEX").and_then(|p| Some(Path::new(&p).parent()?.join(name))).filter(|f| f.is_file()))
}

/// Second body: the game's direct calls (`call FUN_<addr>` rows of the .full) to class members and templates, named
/// from our row where it calls too, best first: a member the game calls on a local object (the local's address in
/// rcx at any of its calls; "likely": its body tells cl what happens to that local; DivideBy2 on a local AngleSinCos in
/// round 9), then one handed a local's address in another argument, then the small ones, 256 bytes or less (both
/// "possible"; sizes from f4check's function_index.json when found); larger ones that get no local's address are left
/// out. Free and library functions (`sinf`, `operator new`), the function itself and a
/// callee SRC already carries under `// @f4-second-body` are left out. Not filtered by address run: the callee that
/// worked in round 9 (DivideBy2, 0x1424d52a0) sits in another run than its caller.
fn second_body_candidates(calls: &[c2route::GameCall], full: &Path, pack: Option<&str>, src_text: &str) -> Vec<String> {
    struct Callee {
        addr: String,
        name: String, // decorated, from the first of our rows that names it ("" until one does)
        local_addr_in_rcx: bool,
        local_addr_in_other_arg: bool,
    }
    let pack_json = pack_json_path(full, pack);
    let own_addr = std::fs::read_to_string(&pack_json).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok())
        .and_then(|p| p["address"].as_str().map(|a| a.trim_start_matches("0x").to_lowercase()));
    let src_lower = src_text.to_lowercase();
    let mut callees: Vec<Callee> = Vec::new();
    for call in calls {
        let Some(addr) = call.game.strip_prefix("call FUN_").map(|a| a.trim().to_lowercase()) else { continue };
        if own_addr.as_ref() == Some(&addr) || src_lower.contains(&format!("@f4-second-body 0x{}", addr)) {
            continue;
        }
        let name = call.ours.strip_prefix("call ").map(str::trim).unwrap_or("");
        let name = if name.starts_with('?') { name } else { "" }; // ours calls something else here (or nothing)
        match callees.iter_mut().find(|c| c.addr == addr) {
            Some(c) => {
                c.local_addr_in_rcx |= call.local_addr_in_rcx;
                c.local_addr_in_other_arg |= call.local_addr_in_other_arg;
                if c.name.is_empty() {
                    c.name = name.to_string();
                }
            }
            None => callees.push(Callee {
                addr,
                name: name.to_string(),
                local_addr_in_rcx: call.local_addr_in_rcx,
                local_addr_in_other_arg: call.local_addr_in_other_arg,
            }),
        }
    }
    // `?m@Class@@Q...`: a member (any access code but Y, a free function); `?$`: a template
    let is_template = |n: &str| n.contains("?$");
    callees.retain(|c| is_template(&c.name) || c.name.split("@@").nth(1).map_or(false, |t| !t.is_empty() && !t.starts_with('Y')));
    if callees.is_empty() {
        return Vec::new();
    }
    let sizes: HashMap<String, u64> = f4check_file(&[pack_json.as_path(), full], "function_index.json")
        .and_then(|f| serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(f).ok()?).ok())
        .and_then(|d| d["functions"].as_array().map(|v| {
            v.iter().filter_map(|f| Some((f["address"].as_str()?.trim_start_matches("0x").to_lowercase(), f["size"].as_u64()?)))
                .filter(|(a, _)| callees.iter().any(|c| &c.addr == a)).collect()
        }))
        .unwrap_or_default();
    let size_of = |c: &Callee| sizes.get(&c.addr).copied();
    // 0 called on a local object, 1 a local's address in another argument, 2 neither
    let local_rank = |c: &Callee| if c.local_addr_in_rcx { 0 } else if c.local_addr_in_other_arg { 1 } else { 2 };
    // a larger callee that gets no local's address is left out (it was noise on 28 of 40 near misses)
    callees.retain(|c| local_rank(c) < 2 || size_of(c).map_or(false, |s| s <= 256));
    callees.sort_by_key(|c| (local_rank(c), size_of(c).unwrap_or(u64::MAX), c.addr.clone()));
    callees.iter().take(3).map(|c| {
        // `?DivideBy2@AngleSinCos@@...` -> AngleSinCos::DivideBy2 (templates and operators keep their decorated name)
        let plain = if c.name.starts_with("??") || is_template(&c.name) {
            c.name.clone()
        } else {
            c.name[1..].split("@@").next().unwrap_or("").rsplit('@').collect::<Vec<_>>().join("::")
        };
        let size = size_of(c).map(|s| format!(" {} bytes", s)).unwrap_or_default();
        let why = match (local_rank(c), is_template(&c.name)) {
            (0, false) => "called on a local object: likely",
            (0, true) => "gets a local's address first: likely",
            (1, _) => "gets a local's address: possible",
            (_, true) => "small template: possible",
            _ => "small class member: possible",
        };
        format!("{} 0x{}{} ({})", plain, c.addr, size, why)
    }).collect()
}

/// A --flags value as a list, trimmed, with Git Bash's `C:/Program Files/Git/O2` turned back into `/O2`
fn clean_flags(flags: &str) -> Vec<String> {
    flags.split(',').map(|f| diagnose::undo_git_bash_path(f.trim())).filter(|f| !f.is_empty()).collect()
}

/// The same flag set in any order (`/O2,/GS-` against a list); compiler choices like `/compiler:vs2010` are left out.
fn same_flags(unit: &[String], flags: &str) -> bool {
    let norm = |v: Vec<String>| -> BTreeSet<String> { v.into_iter().filter(|f| !f.is_empty() && !f.starts_with("/compiler:")).collect() };
    norm(unit.to_vec()) == norm(clean_flags(flags))
}

/// sym:foldload: in a differing piece, ours uses a value straight from memory (`op r, [m]`) where the game's row at the
/// same place has the same op on two registers, and the game loaded that register from memory a few rows before
fn sym_foldload(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    let memop = Regex::new(r"^([a-z]\w*) ([a-z0-9]+), (?:\w+ ptr )?\[(\w+)([^\]]*)\]$").unwrap();
    let regop = Regex::new(r"^([a-z]\w*) ([a-z0-9]+), ([a-z][a-z0-9]+)$").unwrap();
    let load = Regex::new(r"^mov\w* ([a-z0-9]+), (?:\w+ ptr )?\[(\w+)([^\]]*)\]$").unwrap();
    let skip = |m: &str| m.starts_with("mov") || m.starts_with("lea") || m.starts_with("cvt") || m == "push" || m == "pop";
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        (p.m0..p.m1).find_map(|j| {
            let o = memop.captures(&mine[j])?;
            if skip(&o[1]) || ["rip", "rsp", "rbp"].contains(&&o[3]) {
                return None;
            }
            // the game's row in this piece with the same op on two registers, its second one loaded just before from
            // the same field (same displacement; registers may differ) and not from the stack (a spill reload)
            let i = (p.o0..p.o1).find(|&i| {
                regop.captures(&orig[i]).map_or(false, |g| {
                    g[1] == o[1]
                        && (i.saturating_sub(8)..i).rev().any(|k| {
                            load.captures(&orig[k]).map_or(false, |c| c[1] == g[3] && !["rip", "rsp", "rbp"].contains(&&c[2]) && c[3] == o[4])
                        })
                })
            })?;
            Some(format!("at +0x{:x} the game loads the value first and does `{}`, ours folds the read: `{}`", offs.get(i).copied().unwrap_or(0), orig[i], mine[j]))
        })
    })
}

/// sym:vslot8: in a differing piece, the k-th virtual call / jump through `[r + N]` on each side, N 8 apart
fn sym_vslot8(orig: &[String], mine: &[String], offs: &[u32], ps: &[c2route::Piece]) -> Option<String> {
    let vc = Regex::new(r"^(call|jmp) qword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]$").unwrap();
    let calls = |col: &[String], a: usize, b: usize| -> Vec<(usize, String, i64)> {
        (a..b)
            .filter_map(|i| {
                let c = vc.captures(&col[i])?;
                let n = c.get(3).map_or(0, |m| { let t = m.as_str(); t.strip_prefix("0x").map_or(t.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0)) });
                Some((i, c[1].to_string(), n))
            })
            .collect()
    };
    ps.iter().filter(|p| p.d > 0).find_map(|p| {
        calls(orig, p.o0, p.o1).into_iter().zip(calls(mine, p.m0, p.m1)).find(|(g, o)| g.1 == o.1 && (g.2 - o.2).abs() == 8).map(|(g, o)| {
            format!("at +0x{:x} the game calls slot +0x{:x}, ours +0x{:x}", offs.get(g.0).copied().unwrap_or(0), g.2, o.2)
        })
    })
}

/// The symptom table run over the two columns: one rank-3 lead per row that fires (stop rows: rank 8), the `walls`
/// row apart (shown only when nothing else is left), and notes (rows whose ID has no detector). FACTS: the stage lines
/// the stop rows read (the `constant ...` lines of [3/4], the regwhy what-if line).
pub fn symptom_hits(orig: &[String], mine: &[String], offs: &[u32], rep: &c2route::RouteReport, table: &[SymRow], facts: &[String]) -> (Vec<Lead>, Option<Lead>, Vec<String>) {
    let mut ps = c2route::pieces(orig, mine);
    if rep.truncated_diff && ps.last().map_or(false, |p| p.d > 0) {
        ps.pop(); // the cut-off end
    }
    let fact = |k: &str| facts.iter().find(|l| l.contains(k)).map(|l| l.chars().take(200).collect::<String>());
    let (mut leads, mut walls, mut notes) = (Vec::new(), None, Vec::new());
    for row in table {
        let hit: Option<Option<String>> = match row.id.as_str() {
            "flagbit" => Some(sym_flagbit(orig, mine, offs, &ps, rep)),
            "nulltest" => Some(sym_nulltest(orig, mine, offs, &ps)),
            "rettail" => Some(sym_rettail(orig, mine, rep)),
            "cmovflip" => Some(sym_cmovflip(orig, mine, offs, &ps)),
            "vslot8" => Some(sym_vslot8(orig, mine, offs, &ps)),
            "reload" => Some(fact("the game reads it again at each use")),
            "regflat" => Some(fact("no rank change gives")),
            "orderflat" => Some(fact("no DAG change of this size explains")),
            "foldload" => Some(sym_foldload(orig, mine, offs, &ps)),
            "nullarm" => Some(sym_nullarm(orig, mine, offs, &ps)),
            "armdup" => Some(sym_armdup(orig, mine, offs, &ps)),
            "globalfold" => Some(sym_globalfold(orig, mine, offs)),
            "pointcopy" => Some(sym_pointcopy(orig, mine)),
            "loopdir" => Some(sym_loopdir(orig, mine, offs, &ps)),
            "walls" => {
                walls = Some(Lead { rank: 8, what: format!("Stop (sym:walls): {}.", row.symptom), try_: row.edit.clone() });
                continue;
            }
            _ => None,
        };
        let Some(hit) = hit else {
            notes.push(format!("note: symptom table: no detector for sym:{} (row skipped)", row.id));
            continue;
        };
        let Some(detail) = hit else { continue };
        let stop = matches!(row.id.as_str(), "reload" | "regflat" | "orderflat");
        let not = if row.when_not.is_empty() { String::new() } else { format!(" Not when: {}.", row.when_not) };
        leads.push(Lead {
            rank: if stop { 8 } else { 3 },
            what: format!("{} (sym:{}): {}: {} [{}].", if stop { "Stop" } else { "Symptom" }, row.id, row.symptom, detail, row.evidence),
            try_: format!("{}{}", row.edit, not),
        });
    }
    (leads, walls, notes)
}

/// A node-table row that only saves or restores a callee-saved register (`_emov [rsp:1008+168]@6:1008 <- rbp:1008
/// rsp:1008`, its reverse, a push or a pop): the prologue and epilogue, not a statement a source edit moves.
/// An order move that names a save/restore row: not a statement move, even when its other node is a source row (F1e:
/// `move:3<1` put a register restore before the `return` line's `mov al, 1`)
fn save_move(nodes: &[&str], save_nodes: &HashSet<String>) -> bool {
    nodes.iter().any(|n| save_nodes.contains(*n))
}

/// A save/restore row that saves (prologue): a push, or a store to `[rsp ..]` (save_restore_row says it is one).
fn prologue_save_row(t: &str) -> bool {
    let body = t.rsplit_once(" @+0x").map_or(t, |x| x.0);
    let toks: Vec<&str> = body.split_whitespace().collect();
    toks.get(7).map_or(false, |mn| mn.ends_with("push") || (mn.contains("mov") && toks.get(8).map_or(false, |d| d.starts_with("[rsp"))))
}

pub fn save_restore_row(t: &str) -> bool {
    const SAVED: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
    let body = t.rsplit_once(" @+0x").map_or(t, |x| x.0);
    let toks: Vec<&str> = body.split_whitespace().collect();
    let Some(mn) = toks.get(7) else { return false };
    // a plain callee-saved register (no value bound to it: `rbp:1008`, not `rbx=self$1:1008`)
    let saved = |w: &str| {
        let r = w.split(':').next().unwrap_or("");
        !w.contains('=') && (SAVED.contains(&r) || r.strip_prefix("xmm").and_then(|n| n.parse::<u32>().ok()).map_or(false, |n| n >= 6))
    };
    let rsp = |w: &str| w.starts_with("[rsp") || w.starts_with("rsp:");
    let ops = &toks[8.min(toks.len())..];
    let (dst, src): (Vec<&str>, Vec<&str>) = match ops.iter().position(|w| *w == "<-") {
        Some(p) => (ops[..p].to_vec(), ops[p + 1..].to_vec()),
        None => (ops.to_vec(), Vec::new()),
    };
    if mn.ends_with("push") || mn.ends_with("pop") {
        return ops.iter().any(|w| saved(w));
    }
    if !mn.contains("mov") {
        return false;
    }
    let store = dst.len() == 1 && dst[0].starts_with("[rsp") && src.iter().any(|w| saved(w)) && src.iter().all(|w| saved(w) || rsp(w));
    let restore = dst.len() == 1 && saved(dst[0]) && !src.is_empty() && src.iter().all(|w| rsp(w));
    store || restore
}

/// Why the traced build's listing cannot stand beside the .full's ours column (round 2 X17): TRACED instructions of
/// FUNC in our listing, ROWS in the .full's ours column (fewer than that).
fn not_same_code(traced: usize, rows: usize, func: &str) -> String {
    if traced == 0 {
        return format!("our listing has no function `{}` (the --func text did not match its PROC line)", func);
    }
    format!("our traced build ({} instructions) is not the .full's ours column ({} rows): the .full was likely made from another source or other flags (see the Flags line)", traced, rows)
}

/// Piece score by our source line (cl's innermost `file:line` per instruction, from the traced build's listing):
/// where the remaining diff sits, and in how many places (inline copies) that line was emitted.
/// Returns the top 2 (for the Next Step list).
fn hot_spots(orig: &[String], mine: &[String], srcl: &[String], func: &str) -> Vec<String> {
    if srcl.is_empty() {
        return Vec::new();
    }
    if srcl.len() < mine.len() {
        eprintln!("hot spots: skipped ({})", not_same_code(srcl.len(), mine.len(), func));
        return Vec::new();
    }
    let mut by: HashMap<&str, usize> = HashMap::new();
    for p in c2route::pieces(orig, mine).iter().filter(|p| p.d > 0) {
        let (a, b) = if p.m1 > p.m0 { (p.m0, p.m1) } else { (p.m0.saturating_sub(1), p.m0.max(1)) };
        let mut lines: Vec<&str> = srcl[a.min(srcl.len() - 1)..b.min(srcl.len())].iter().map(|s| s.as_str()).collect();
        lines.sort();
        lines.dedup();
        for l in lines {
            *by.entry(l).or_default() += p.d;
        }
    }
    let mut v: Vec<(&str, usize)> = by.into_iter().collect();
    v.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
    let w: Vec<String> = v.iter().take(8).map(|(l, d)| format!("{} ({} rows, emitted in {} places)", l, d, places(srcl, l))).collect();
    if !w.is_empty() {
        eprintln!("hot spots (piece score by our source line; cl lists inlined helper code under the calling line): {}", w.join(", "));
    }
    w.into_iter().take(2).collect()
}

/// When an input's optimiser field view is made (R1b): `Ok(line)` = at that line (its definition), `Err(why)` = only at
/// its first use, the split. With the reason, for the report.
fn view_time(lines: &[&str], var: &str, split: usize) -> (Result<usize, ()>, String) {
    let v = regex::escape(var);
    let decl = Regex::new(&format!(r"^\s*(?:const\s+)?([A-Za-z_][\w:<>]*)\s*(&?)\s*(?:\w+\s*,\s*)*\b{}\b\s*(=[^=].*|;|,.*|\).*)$", v)).unwrap();
    let lo = split.saturating_sub(80);
    for i in (lo..split).rev() {
        let t = lines[i].trim();
        let Some(c) = decl.captures(t) else { continue };
        if matches!(&c[1], "return" | "else" | "delete" | "throw" | "case" | "goto") {
            continue;
        }
        let rest = c[3].trim();
        let ln = i + 1;
        if !t.ends_with(';') {
            return (Err(()), format!("{} is a parameter (line {}): view at its first use", var, ln));
        }
        if !c[2].is_empty() {
            return (Ok(ln), format!("{} is bound to a reference at its definition (line {}): view there", var, ln));
        }
        if let Some(init) = rest.strip_prefix('=') {
            let call = Regex::new(r"(\w+)\s*(?:<[^>]*>)?\s*\(").unwrap();
            let Some(cn) = call.captures_iter(init).last().map(|c| c[1].to_string()) else {
                return (Err(()), format!("{} is a whole copy at its definition (line {}): view only at its first use", var, ln));
            };
            return match nrvo_body(lines, &cn) {
                Some(true) => (Ok(ln), format!("{} is initialised by {}() (line {}), which builds a named local and returns it (NRVO): view at the definition", var, cn, ln)),
                Some(false) => (Err(()), format!("{} is initialised by {}() (line {}), which returns a temporary: a whole copy, view only at its first use", var, cn, ln)),
                None => (Err(()), format!("{} is initialised by {}() (line {}; its body is not in this file, taken as a whole copy): view only at its first use", var, cn, ln)),
            };
        }
        // declared without a value: the first statement that writes it
        let set = Regex::new(&format!(r"^\s*{}\s*(=[^=]|\.\w+\s*(?:<[^>]*>)?\s*\()", v)).unwrap();
        for j in i + 1..split {
            if let Some(m) = set.captures(lines[j]) {
                return if m[1].starts_with('=') {
                    (Err(()), format!("{} is declared, then assigned (line {}): view only at its first use", var, j + 1))
                } else {
                    (Ok(j + 1), format!("{} is set by a member call (line {}): view there", var, j + 1))
                };
            }
        }
        return (Err(()), format!("{} is declared (line {}) and first written at the split", var, ln));
    }
    (Err(()), format!("{}: no declaration found above the split, taken as a parameter (view at its first use)", var))
}

/// Some(true) when NAME's body in this file builds a named local `T r; ...; return r;` (NRVO), Some(false) when it
/// returns anything else, None when the body is not here.
fn nrvo_body(lines: &[&str], name: &str) -> Option<bool> {
    let head = Regex::new(&format!(r"\b{}\s*\([^;]*\)\s*(?:const\s*)?\{{?\s*$", regex::escape(name))).unwrap();
    let start = lines.iter().position(|l| head.is_match(l) && !l.trim_start().starts_with("return") && !l.contains('='))?;
    let (mut depth, mut body) = (0i32, Vec::new());
    for l in &lines[start..] {
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        body.push(*l);
        if depth <= 0 && body.len() > 1 && l.contains('}') {
            break;
        }
    }
    let ret = Regex::new(r"^\s*return\s+(\w+)\s*;").unwrap();
    let r = body.iter().find_map(|l| ret.captures(l).map(|c| c[1].to_string()));
    Some(r.map_or(false, |r| {
        let d = Regex::new(&format!(r"^\s*[A-Za-z_][\w:<>]*\s+(?:\w+\s*,\s*)*\b{}\b\s*[,;]", regex::escape(&r))).unwrap();
        body.iter().any(|l| d.is_match(l))
    }))
}

/// R1b, per and/and-not split pair in the source (`a.setAnd(V, M)` beside `b.setAndNot(V, M)`): which input cl copies
/// and why. The copied input is the one whose field view is made later; a view is made at the object's first field
/// access in IL walk order (NRVO init, a reference or a member call: at the definition; a whole copy, declare-then-assign
/// or a parameter: at the split, where the first statement's right argument is walked first). Lists the pairs whose
/// rule gives the copy ours has where the game differs (`ours_diff`), with the honest shape that flips each.
fn split_why(src: &str, ours_diff: &BTreeSet<char>) -> Vec<String> {
    if ours_diff.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = src.lines().collect();
    let pair = Regex::new(r"(\w+)\.(setAnd|setAndNot)\s*\(\s*([\w.\[\]]+)\s*,\s*([\w.\[\]]+)\s*\)").unwrap();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for i in 0..lines.len() {
        let Some(a) = pair.captures(lines[i]) else { continue };
        for j in i + 1..(i + 3).min(lines.len()) {
            let Some(b) = pair.captures(lines[j]) else { continue };
            if a[2] == b[2] || !seen.insert(i) {
                continue;
            }
            let (and_not, other) = if &a[2] == "setAndNot" { (&a, &b) } else { (&b, &a) };
            let (val, mask) = (and_not[3].to_string(), and_not[4].to_string());
            if !((other[3] == *val && other[4] == *mask) || (other[3] == *mask && other[4] == *val)) {
                continue;
            }
            let (left, right) = (a[3].to_string(), a[4].to_string()); // the first statement's arguments
            let ((tv, wv), (tm, wm)) = (view_time(&lines, &val, i), view_time(&lines, &mask, i));
            let copied = match (tv, tm) {
                (Ok(x), Ok(y)) => if x > y { 'V' } else { 'M' },
                (Ok(_), Err(_)) => 'M',
                (Err(_), Ok(_)) => 'V',
                (Err(_), Err(_)) => if left == val { 'V' } else { 'M' }, // right argument walked first: left made later
            };
            if !ours_diff.contains(&copied) {
                continue;
            }
            let (cn, keep) = if copied == 'M' { (&mask, &val) } else { (&val, &mask) };
            let how = match (tv, tm) {
                (Err(_), Err(_)) => format!("both views are made at the split and the first statement's right argument ({}) is walked first", right),
                (Ok(_), Ok(_)) => "both views are made at their definitions and the later one is copied".to_string(),
                _ => format!("{}'s view is made before {}'s", keep, cn),
            };
            let flip = if matches!((tv, tm), (Err(_), Err(_))) {
                format!("make {}'s view earlier: initialise it at its definition from an inline function that builds a named local and returns it, or set it with a member call before the split", keep)
            } else if (copied == 'M' && tv.is_ok()) || (copied == 'V' && tm.is_ok()) {
                format!("declare-then-assign {} (`T {k}; {k} = ...;`) or get it through a small wrapper function (as a nodeOverlaps(aabb, node) helper), so its view is made at the split too; with both at the split, write {} as the first statement's left argument", keep, keep, k = keep)
            } else {
                format!("make {}'s view earlier (NRVO init or a member call at its definition)", keep)
            };
            out.push(format!(
                "split why (R1b) line {}-{} `{}` / `{}`: ours copies {} ({}) because {}; {}; {}. Honest shape that flips it: {}",
                i + 1, j + 1, lines[i].trim(), lines[j].trim(), cn, if copied == 'M' { "M, the mask" } else { "V, the value" }, how, wv, wm, flip
            ));
        }
    }
    if out.is_empty() {
        out.push(format!("split why (R1b): no setAnd/setAndNot pair in this file gives ours' copy ({}) by the rule; the split may sit in a header or use other calls", ours_diff.iter().collect::<String>()));
    } else {
        out.insert(0, format!("split why (R1b): the pairs below copy what ours copies where the game differs ({}); a pair can also hold sites that agree (stage 3 names the call lines)", ours_diff.iter().collect::<String>()));
        out.push("warning: flipping a split moves every later view key (keys = reader-symbol total + walk position): one extra reader temp per inlined copy shifts later keys and flips unrelated hash ties (o_1c: declare-then-assign ov fixed all 16 split sites but broke 75 rows: 430 -> 446 rows). Check the whole score before keeping it".to_string());
    }
    out
}

/// The and/and-not split copies that differ (see `c2route::split_copies`), grouped by our source line, with how many
/// sites on that line agree: says which loop or inline copy to change, since a change in a shared helper moves every
/// copy at once.
fn copy_places(orig: &[String], mine: &[String], orig_offs: &[u32], srcl: &[String]) {
    let (g, o) = (c2route::split_copies(orig), c2route::split_copies(mine));
    if g.is_empty() || o.is_empty() || srcl.len() < mine.len() {
        return;
    }
    let mut by: Vec<(String, Vec<u32>, usize, String)> = Vec::new(); // line, game offsets differing, sites agreeing, kinds
    for (a, b) in g.iter().zip(o.iter()) {
        let l = srcl[b.0].clone();
        let i = by.iter().position(|x| x.0 == l).unwrap_or_else(|| {
            by.push((l, Vec::new(), 0, String::new()));
            by.len() - 1
        });
        if a.1 != b.1 {
            by[i].1.push(orig_offs.get(a.0).copied().unwrap_or(0));
            by[i].3 = format!("game {} ours {}", a.1, b.1);
        } else {
            by[i].2 += 1;
        }
    }
    let agree_elsewhere: usize = by.iter().filter(|x| x.1.is_empty()).map(|x| x.2).sum();
    by.retain(|x| !x.1.is_empty());
    if by.is_empty() {
        return;
    }
    by.sort_by(|x, y| y.1.len().cmp(&x.1.len()));
    let w: Vec<String> = by
        .iter()
        .map(|(l, d, ok, k)| {
            let at: Vec<String> = d.iter().take(4).map(|v| format!("+0x{:x}", v)).collect();
            format!("{}: {} differ ({}), {} agree; game at {}{}", l, d.len(), k, ok, at.join(" "), if d.len() > 4 { " .." } else { "" })
        })
        .collect();
    eprintln!("split copies that differ, by our source line (inlined helper code sits under the calling line, so this names the call): {}", w.join("; "));
    let (n_diff, n_agree): (usize, usize) = (by.iter().map(|x| x.1.len()).sum(), by.iter().map(|x| x.2).sum());
    if n_agree * 4 <= n_diff && agree_elsewhere > 0 {
        eprintln!(
            "hint: the differing copies sit under {} call line(s) and the {} copies under the other calls already agree: change only the path those calls take (its own form of the helper, or how it calls the code), not the shared helper, which would move the copies that agree too",
            by.len(), agree_elsewhere
        );
    }
}

/// The name part of a decorated name: up to and including the `@@` that the calling-convention / access code follows
/// (`??$f@UA@@@N@@YAX...` -> `??$f@UA@@@N@@`). None when the name is not decorated or has no type codes.
/// Stage 1 structure check against the game's PDB: the pack's `pdb.locals` (the game's stack locals by name; the kit
/// gives them for some functions) beside ours, read from a plain /Z7 compile (cl writes S_REGREL32 per stack local and
/// parameter; /Z7 leaves the function's bytes and relocations the same). The pack: `--pack FILE|DIR`, else a
/// pack.json in the --full file's folder. No pack or no `locals` there: nothing printed, nothing compiled.
fn stack_locals_lines(src: &str, func: &str, full: &str, pack: Option<&str>, flags: &str, c2_build: &str, incs: &[String]) -> Vec<String> {
    let pack_file = pack_json_path(Path::new(full), pack);
    let Some(pdb) = std::fs::read_to_string(&pack_file).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()).map(|v| v["pdb"].clone()) else {
        return if pack.is_some() { vec![format!("stack locals: no pack read at {}", pack_file.display())] } else { Vec::new() };
    };
    let names = |k: &str| -> Vec<String> { pdb[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default() };
    let (game, params) = (names("locals"), names("params"));
    if pdb["locals"].as_array().is_none() {
        return if pack.is_some() { vec![format!("stack locals: {} has no pdb locals list", pack_file.display())] } else { Vec::new() };
    }
    match z7_regrel_names(src, func, flags, c2_build, incs) {
        Err(e) => vec![format!("stack locals: /Z7 compile: {}", e)],
        Ok(ours) => locals_compare(&game, &params, &ours),
    }
}

/// Our side of the check above: the S_REGREL32 names of FUNC from a plain `cl /c /Z7` of SRC (temp folder).
fn z7_regrel_names(src: &str, func: &str, flags: &str, c2_build: &str, incs: &[String]) -> Result<Vec<String>, String> {
    let b = c2core::Build::try_select(Some(c2_build))?;
    let tc = c2core::msvc::tc(&b);
    if !c2core::c2build::tcpath(&tc, &["VC/Bin/cl.exe"]).is_file() {
        return Err(format!("no cl.exe in {}", tc.display()));
    }
    let dir = std::env::temp_dir().join(format!("f4pred_z7_{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let obj = dir.join("z7.obj");
    let src_abs = std::fs::canonicalize(src).map_err(|e| format!("{}: {}", src, e))?;
    let mut args = crate::diagnose::cl_args_for(&src_abs, flags, incs.to_vec());
    args.extend(["/c".into(), "/nologo".into(), "/Z7".into(), format!("/Fo{}", c2core::msvc::winpath(&obj)), c2core::msvc::winpath(&src_abs)]);
    let (rc, out) = c2core::msvc::run_in(&tc, "cl", &args, &[], Some(300.0));
    let res = if rc != 0 || !obj.is_file() {
        Err(format!("cl rc {}: {}", rc, out.lines().filter(|l| l.contains("error")).take(2).collect::<Vec<_>>().join(" | ")))
    } else {
        c2core::pe::parse_coff(&obj, false).map(|(secs, _, idx2name)| regrel_names(&secs, &idx2name, func))
    };
    let _ = std::fs::remove_dir_all(&dir);
    res
}

/// S_REGREL32 names inside the first S_GPROC32/S_LPROC32(_ID) whose code offset is relocated against a symbol FUNC
/// matches (decorated name, `c2core::func_match`), each once, in record order. Port of research r2 cvlocals.py.
fn regrel_names(secs: &[c2core::pe::CoffSection], idx2name: &HashMap<usize, String>, func: &str) -> Vec<String> {
    let u16_at = |d: &[u8], o: usize| u16::from_le_bytes([d[o], d[o + 1]]);
    let u32_at = |d: &[u8], o: usize| u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
    let cstr = |d: &[u8]| String::from_utf8_lossy(&d[..d.iter().position(|&c| c == 0).unwrap_or(d.len())]).into_owned();
    let mut out: Vec<String> = Vec::new();
    for s in secs.iter().filter(|s| s.name == ".debug$S") {
        let d = &s.data;
        let mut i = 4;
        let mut inproc = false;
        while i + 8 <= d.len() {
            let (t, n) = (u32_at(d, i), u32_at(d, i + 4) as usize);
            let mut j = i + 8;
            while t == 0xF1 && j + 4 <= (i + 8 + n).min(d.len()) {
                let (rl, rk) = (u16_at(d, j) as usize, u16_at(d, j + 2));
                let end = (j + 2 + rl).min(d.len());
                if matches!(rk, 0x1147 | 0x1110 | 0x110F) {
                    if !out.is_empty() {
                        return out; // the next procedure: ours is done
                    }
                    let sym = s.relocs.iter().find(|r| r.0 as usize == j + 32).and_then(|r| idx2name.get(&(r.1 as usize)));
                    inproc = sym.map_or(false, |n| c2core::func_match(func, n));
                } else if rk == 0x1111 && inproc && end > j + 14 {
                    let nm = cstr(&d[j + 14..end]);
                    if !out.contains(&nm) {
                        out.push(nm);
                    }
                }
                j += 2 + rl;
            }
            i += 8 + ((n + 3) & !3);
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// The check's lines: ours without the parameters and `this` (the pack lists those apart), against the game's.
fn locals_compare(game: &[String], params: &[String], ours: &[String]) -> Vec<String> {
    // round 2 X16: compiler-made slots (`$S12`, `$T5`) are numbered per compile: compared by count only
    let made = |n: &str| n.strip_prefix('$').map_or(false, |r| {
        let d = r.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        d.len() < r.len() && !d.is_empty() && d.chars().all(|c| c.is_ascii_digit())
    });
    let ours: Vec<&String> = ours.iter().filter(|n| *n != "this" && !params.contains(n)).collect();
    let (gm, om) = (game.iter().filter(|n| made(n)).count(), ours.iter().filter(|n| made(n)).count());
    let game: Vec<&String> = game.iter().filter(|n| !made(n)).collect();
    let ours: Vec<&String> = ours.into_iter().filter(|n| !made(n)).collect();
    let missing: Vec<&str> = game.iter().filter(|g| !ours.contains(g)).map(|s| s.as_str()).collect();
    let extra: Vec<&str> = ours.iter().filter(|o| !game.contains(o)).map(|s| s.as_str()).collect();
    let made_line = (gm != om).then(|| format!("note: compiler-made stack slots ($S.., $T..): game {}, ours {} (their numbers differ per compile)", gm, om));
    if missing.is_empty() && extra.is_empty() {
        let each = if gm == om && gm > 0 { format!(" and {} compiler-made slot(s) each", gm) } else { String::new() };
        return std::iter::once(format!("stack locals (game PDB vs our /Z7): the same {} name(s){}", game.len(), each)).chain(made_line).collect();
    }
    let list = |v: &[&str]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
    let mut out = vec![
        format!(
            "warning: stack locals differ from the game's PDB (a structure difference): game {}, ours {}; game only: {}; ours only: {}",
            game.len(),
            ours.len(),
            list(&missing),
            list(&extra)
        ),
        "note: the PDB names every local the game keeps on the stack (arrays, address-taken objects, values too big for registers; never an inlined helper's). A game-only name is a stack object the game's source has in this function's own body; an ours-only name is one our source keeps on the stack and the game does not (in a register, inside a helper, or not at all)".to_string(),
    ];
    out.extend(made_line);
    out
}

/// Rule B1 (r3 pb.cod, pb2.cod): up to 5 case labels = a compare ladder; 6+ = a jump table, one table when the values
/// span up to 21, a byte index table + an address table at 250; between those the cut-over was not measured.
pub fn switch_form(cases: usize, range: Option<i64>) -> &'static str {
    match (cases, range) {
        (0..=5, _) => "ladder",
        (_, Some(r)) if r <= 21 => "one table",
        (_, Some(r)) if r >= 250 => "two tables",
        _ => "unknown",
    }
}

/// Rule B3: table entries (address table, byte table): one table has an entry per value of the range (holes = the
/// default); two tables have an address per case body plus the default, and a byte per value.
pub fn switch_entries(vals: &[Option<i64>], bodies: usize) -> Option<(usize, usize)> {
    let v: Option<Vec<i64>> = vals.iter().copied().collect();
    let v = v?;
    let range = (v.iter().max()? - v.iter().min()? + 1) as usize;
    match switch_form(vals.len(), Some(range as i64)) {
        "one table" => Some((range, 0)),
        "two tables" => Some((bodies + 1, range)),
        _ => Some((0, 0)),
    }
}

/// The switch fact lines (rule B1): each switch's predicted form, then the tables predicted against our listing's.
fn switch_lines(src: &str, func: &str, ours: Option<&c2route::Tables>) -> Vec<String> {
    let Some(fns) = std::fs::read_to_string(src).ok().map(|t| SrcFns::parse(&t.replace("\r\n", "\n"))) else { return Vec::new() };
    let Some(f) = fns.find(func) else { return Vec::new() };
    let sw = fns.switches(f, 0);
    if sw.is_empty() {
        return Vec::new();
    }
    let (mut tables, mut two, mut unknown) = (0usize, 0usize, 0usize);
    let each: Vec<String> = sw
        .iter()
        .map(|(line, vals, bodies)| {
            let v: Option<Vec<i64>> = vals.iter().copied().collect();
            let range = v.as_ref().and_then(|v| Some(v.iter().max()? - v.iter().min()? + 1));
            let form = switch_form(vals.len(), range);
            match form {
                "one table" => tables += 1,
                "two tables" => {
                    tables += 1;
                    two += 1
                }
                "unknown" => unknown += 1,
                _ => {}
            }
            let span = v.as_ref().map_or("values not plain numbers".to_string(), |v| format!("values {}..{}", v.iter().min().unwrap(), v.iter().max().unwrap()));
            let ent = match switch_entries(vals, *bodies) {
                Some((a, 0)) if a > 0 => format!(" ({} entries)", a),
                Some((a, b)) if b > 0 => format!(" ({} addresses, {} bytes)", a, b),
                _ => String::new(),
            };
            format!("line {}: {} cases, {} -> {}{}", line, vals.len(), span, if form == "unknown" { "a table, one or two levels: not measured for this range" } else { form }, ent)
        })
        .collect();
    let mut out = vec![format!("switches (rule B1): {}", each.join("; "))];
    if let Some(t) = ours {
        let agree = if unknown > 0 { t.jumps >= tables && t.jumps <= tables + unknown } else { t.jumps == tables && t.two_level == two };
        out.push(format!(
            "switch tables: rule says {}{} (two-level {}), our listing has {} (two-level {}): {}",
            tables, if unknown > 0 { format!(" to {}", tables + unknown) } else { String::new() }, two, t.jumps, t.two_level,
            if agree { "agrees" } else { "differs (a case count or range the rule does not know, or a switch cl rewrote)" }
        ));
    }
    out
}

/// The inline-copy fact lines (rule A4): per helper local, the copies and the slots their lives need; SEEN (our
/// listing's `name$k` frame offsets) adds what our build did.
fn copy_lines(src: &str, func: &str, seen: Option<&BTreeMap<String, i64>>) -> Vec<String> {
    let Some(fns) = std::fs::read_to_string(src).ok().map(|t| SrcFns::parse(&t.replace("\r\n", "\n"))) else { return Vec::new() };
    let Some(f) = fns.find(func) else { return Vec::new() };
    fns.copy_lives(f)
        .into_iter()
        .map(|(h, l, lives, slots)| {
            let lines: Vec<String> = lives.iter().map(|x| x.0.to_string()).collect();
            let why = if slots == 1 {
                "each copy is used up before the next one starts".to_string()
            } else {
                let late: Vec<String> = lives.iter().filter(|x| x.1 > x.0).map(|x| format!("line {}", x.1)).collect();
                format!("a copy's value is still needed when the next copy starts{}", if late.is_empty() { String::new() } else { format!(" (used up at {})", late.join(", ")) })
            };
            let seen_txt = seen.map_or(String::new(), |m| {
                let offs: BTreeSet<i64> = m.iter().filter(|(n, _)| n.split('$').next() == Some(l.as_str()) && n.split('$').nth(1).map_or(false, |k| !k.is_empty())).map(|x| *x.1).collect();
                if offs.is_empty() { "; ours: not named in our listing".to_string() } else { format!("; ours: {} slot(s): {}", offs.len(), if offs.len() == slots { "agrees" } else { "differs" }) }
            });
            format!("inline copies (rule A4): {}'s `{}`, {} copies (lines {}) -> {} slot(s): {}{}", h, l, lives.len(), lines.join(", "), slots, why, seen_txt)
        })
        .collect()
}

/// Our frame symbols and their offsets: cl's listing names a stack operand `t$1[rsp+4]`, the .full's our column has
/// its offset (`[rsp + 0x24]`): offset = the .full's minus the listing's own. OURS: our listing rows, in order.
fn frame_names(full: &Path, ours: &[(Option<u32>, String, String)]) -> BTreeMap<String, i64> {
    let mut m = BTreeMap::new();
    for (name, _, v, inner) in frame_uses(full, ours) {
        m.entry(name).or_insert(v - inner);
    }
    m
}

/// Each named stack operand of our listing with the .full's slot on the same row: (cl's name, (base register, offset
/// in the .full), the offset, the listing's own displacement).
fn frame_uses(full: &Path, ours: &[(Option<u32>, String, String)]) -> Vec<(String, (String, i64), i64, i64)> {
    let lst = Regex::new(r"([\w$?@]*\$\w*)\[(?:rsp|rbp)([+-]\d+)?\]").unwrap();
    let cap = Regex::new(r"\[(rsp|rbp)(?: ([+-]) (0x[0-9a-f]+|\d+))?\]").unwrap();
    let mut out = Vec::new();
    let mut j = 0usize;
    for (_, _, o) in c2route::full_rows(full) {
        if o.is_empty() {
            continue;
        }
        let Some(t) = ours.get(j).map(|x| x.2.as_str()) else { break };
        j += 1;
        if let (Some(a), Some(b)) = (lst.captures(t), cap.captures(&o)) {
            let inner = a.get(2).map_or(0, |x| x.as_str().parse::<i64>().unwrap_or(0));
            let v = b.get(3).map_or(0, |x| { let s = x.as_str(); s.strip_prefix("0x").map_or(s.parse().unwrap_or(0), |h| i64::from_str_radix(h, 16).unwrap_or(0)) });
            let v = if b.get(2).map_or(false, |x| x.as_str() == "-") { -v } else { v };
            out.push((a[1].to_string(), (b[1].to_string(), v), v, inner));
        }
    }
    out
}

/// Item 3 of round 12: our names on the slots of a frame difference (GAP from stack_shift), read from our listing
/// (USES: frame_uses). `name$` is a local, `name$1$` the stack copy of a register value (a spill), `$T1` a temp.
fn gap_names_of(gap: &[((String, i64), String)], uses: &[(String, (String, i64), i64, i64)]) -> Vec<String> {
    let kind = |n: &str| if n.starts_with("$T") { "a temp" } else if n.trim_end_matches('$').contains('$') { "a spill" } else { "a local" };
    let mut out: Vec<String> = Vec::new();
    for (slot, what) in gap {
        let mut names: Vec<&str> = uses.iter().filter(|u| &u.1 == slot).map(|u| u.0.as_str()).collect();
        names.dedup();
        if names.is_empty() {
            continue;
        }
        let named: Vec<String> = names.iter().map(|n| format!("`{}` ({})", n.trim_end_matches('$'), kind(n))).collect();
        let line = format!("{} = {}", what, named.join(", "));
        if !out.contains(&line) {
            out.push(line);
        }
    }
    out
}

/// Rule A4 fed to the slot packer: our traced compile's frame (c2scope slots), then the same frame with every pair of
/// copies of a helper local kept apart (`conf+:t$1,t$2`): how much the locals area grows. One line per local.
fn packer_lines(src: &str, func: &str, flags: &str, c2_build: &str, incs: &[String], locals: &[(String, usize)]) -> Vec<String> {
    let run = || -> Result<Vec<String>, String> {
        let info = slots::slotlog::build_info(Some(c2_build)).map_err(|e| format!("{:?}", e))?;
        let src_abs = std::fs::canonicalize(src).map_err(|e| e.to_string())?;
        let cl = diagnose::cl_args_for(&src_abs, flags, incs.to_vec());
        let hooks: Vec<String> = info.hooks.iter().map(|h| slots::slotlog::expand(h, &info)).collect();
        let dir = std::env::temp_dir().join(format!("f4pred_slots_{}", std::process::id()));
        let fpat: String = func.chars().take(60).collect();
        let r = trace::runner::run_trace_inproc(&info.name, &src_abs, &dir, Some(&fpat), &hooks, &cl, false, None, false)?;
        let funcs = slots::slotlog::parse(&r.log_text, &info).map_err(|e| format!("{:?}", e))?;
        let stem = src_abs.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let f = funcs.iter().find(|f| c2core::func_match(func, &f.name.py_str())).ok_or("no stack packing traced for this function")?;
        let (_, snap, base, _) = slots::slotlog::trace_snap(f, &info, &dir.join(format!("{}.asm", stem))).map_err(|e| format!("{:?}", e))?;
        let _ = std::fs::remove_dir_all(&dir);
        let mut out = Vec::new();
        for (l, n) in locals {
            let eds: Vec<String> = (1..=*n).flat_map(|a| (a + 1..=*n).map(move |b| (a, b))).map(|(a, b)| format!("conf+:{}${},{}${}", l, a, l, b)).collect();
            match slots::model::run_edits(&snap, &eds) {
                Ok((res, _)) => out.push(format!("slot packer (rule A4): our locals area 0x{:x}; with the {} copies of `{}` kept apart 0x{:x} ({:+})", base.t, n, l, res.t, res.t - base.t)),
                Err(e) => out.push(format!("slot packer: `{}` copies not in the traced frame ({:?})", l, e)),
            }
        }
        Ok(out)
    };
    run().unwrap_or_else(|e| vec![format!("slot packer: skipped ({})", e)])
}

fn name_part(func: &str) -> Option<String> {
    if !func.starts_with('?') {
        return None;
    }
    let b = func.as_bytes();
    (0..b.len().saturating_sub(2))
        .find(|&i| b[i] == b'@' && b[i + 1] == b'@' && b[i + 2].is_ascii_uppercase())
        .map(|i| func[..i + 2].to_string())
        .filter(|s| s.len() < func.len())
}

/// Bytes by cause: exact sizes on both sides (the game's from its offsets, ours from the traced build's /FAsc listing),
/// rows paired as the piece score pairs them (anchors, then same mnemonic in order inside a piece). Answers "our code
/// is N bytes longer: where do they go" (register numbers that need a REX byte, displacement widths, extra or missing
/// instructions, alignment nops), which row counts cannot.
/// Returns the instructions only one side has (for the Next Step list).
fn byte_breakdown(orig: &[String], mine: &[String], orig_offs: &[u32], ours: &[(Option<u32>, String, String)], func: &str) -> Vec<String> {
    if ours.len() < mine.len() {
        eprintln!("bytes: skipped ({})", not_same_code(ours.len(), mine.len(), func));
        return Vec::new();
    }
    if ours.iter().take(mine.len() + 1).any(|x| x.0.is_none()) {
        let none = ours.iter().take(mine.len() + 1).position(|x| x.0.is_none());
        eprintln!(
            "bytes: skipped (our listing: {} instructions for {} rows of ours{}; a listing without /FAsc offsets, or not the same code)",
            ours.len(), mine.len(),
            none.map_or(String::new(), |i| format!(", no offset at row {} ({}; ours there: {})", i, ours[i].1, mine.get(i).map_or("-", |s| s.as_str())))
        );
        return Vec::new();
    }
    let size_at = |offs: &[u32], i: usize| -> i64 {
        let o = offs[i];
        offs[i + 1..].iter().find(|&&n| n > o).map_or(0, |&n| (n - o) as i64)
    };
    let mo: Vec<u32> = ours.iter().map(|x| x.0.unwrap_or(0)).collect();
    let gs: Vec<i64> = (0..orig.len()).map(|i| size_at(orig_offs, i)).collect();
    let ms: Vec<i64> = (0..mine.len()).map(|i| size_at(&mo, i)).collect();
    let mn = |s: &str| s.split_whitespace().next().unwrap_or("").to_string();
    // pairs (game row, our row), rows only one side has
    let (mut pairs, mut only_g, mut only_m) = (Vec::new(), Vec::new(), Vec::new());
    let mut piece_delta: Vec<(usize, i64)> = Vec::new();
    let (mut x, mut y) = (0usize, 0usize);
    let mut ps = c2route::pieces(orig, mine);
    ps.push(c2route::Piece { o0: orig.len(), o1: orig.len(), m0: mine.len(), m1: mine.len(), d: 0 });
    for p in &ps {
        while x < p.o0 && y < p.m0 {
            pairs.push((x, y));
            x += 1;
            y += 1;
        }
        let mut q: HashMap<String, Vec<usize>> = HashMap::new();
        for i in (p.o0..p.o1).rev() {
            q.entry(mn(&orig[i])).or_default().push(i);
        }
        for j in p.m0..p.m1 {
            match q.get_mut(&mn(&mine[j])).and_then(|v| v.pop()) {
                Some(i) => pairs.push((i, j)),
                None => only_m.push(j),
            }
        }
        only_g.extend(q.into_values().flatten());
        let d: i64 = (p.m0..p.m1).map(|j| ms[j]).sum::<i64>() - (p.o0..p.o1).map(|i| gs[i]).sum::<i64>();
        if d != 0 {
            piece_delta.push((p.o0, d));
        }
        (x, y) = (p.o1, p.m1);
    }
    // estimated encoding parts: a REX byte, displacement bytes, a SIB byte
    let ext = Regex::new(r"\b(?:r(?:1[0-5]|[89])[dwb]?|xmm(?:1[0-5]|[89])|sil|dil|spl|bpl)\b").unwrap();
    let q64 = Regex::new(r"\b(?:r[a-d]x|r[sd]i|r[sb]p|r(?:1[0-5]|[89]))\b").unwrap();
    let mem = Regex::new(r"\[([^\]]*)\]").unwrap();
    let est = |s: &str| -> (i64, i64, i64) {
        let outside = mem.replace_all(s, "");
        let sse = s.starts_with("mov") && s.contains("xmm") || s.contains("ps ") || s.contains("pd ") || s.starts_with('p');
        let rex = (ext.is_match(s) || (!sse && q64.is_match(&outside))) as i64;
        let (mut disp, mut sib) = (0i64, 0i64);
        if let Some(m) = mem.captures(s) {
            let a = &m[1];
            if !a.starts_with("rip") {
                let base = a.split(|c: char| c == ' ' || c == '+' || c == '-').next().unwrap_or("");
                let v = a.rsplit_once(|c| c == '+' || c == '-').and_then(|(_, n)| {
                    let n = n.trim();
                    n.strip_prefix("0x").map_or(n.parse::<i64>().ok(), |h| i64::from_str_radix(h, 16).ok())
                });
                disp = match v {
                    Some(n) if n.abs() <= 0x7f => 1,
                    Some(_) => 4,
                    None if base == "rbp" || base == "r13" => 1,
                    None => 0,
                };
                sib = (base == "rsp" || base == "r12" || a.matches(|c: char| c == '+').count() >= 1 && a.contains('*')
                    || a.split('+').filter(|t| t.trim().chars().next().map_or(false, |c| c.is_ascii_alphabetic())).count() >= 2) as i64;
            }
        }
        (rex, disp, sib)
    };
    let (mut n_pairs, mut d_rex, mut d_disp, mut d_sib, mut d_other, mut d_table) = (0usize, 0i64, 0i64, 0i64, 0i64, 0i64);
    let mut table_mn: HashMap<String, usize> = HashMap::new();
    let mut table_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let tbl_name = Regex::new(r"(?i)ptr ([A-Za-z_?@$][\w?@$]*)\[").unwrap();
    let mut other_mn: HashMap<String, (usize, i64)> = HashMap::new();
    for &(i, j) in &pairs {
        let d = ms[j] - gs[i];
        if d == 0 || gs[i] == 0 {
            continue;
        }
        n_pairs += 1;
        let (a, b) = (est(&orig[i]), est(&mine[j]));
        let (r, dp, sb) = (b.0 - a.0, b.1 - a.1, b.2 - a.2);
        if r + dp + sb == d {
            d_rex += r;
            d_disp += dp;
            d_sib += sb;
        } else if d.abs() == 4 && orig[i].contains('*') && mine[j].contains('*') {
            // an indexed table read 4 bytes longer: our side adds the table's RVA to __ImageBase (disp32), the game
            // indexes from a register that holds the table's own address (`lea REG, [rip + table]`), or the reverse
            d_table += d;
            *table_mn.entry(mn(&mine[j])).or_default() += 1;
            // the listing names a table read through __ImageBase: `XMMWORD PTR DAT_x[rbx+rax*8]`
            if let Some(c) = tbl_name.captures(&ours[j].2) {
                table_names.insert(c[1].to_string());
            }
        } else {
            d_other += d;
            let e = other_mn.entry(mn(&mine[j])).or_default();
            e.0 += 1;
            e.1 += d;
        }
    }
    let by_mn = |rows: &[usize], col: &[String], sz: &[i64]| -> (i64, String) {
        let mut m: HashMap<String, (usize, i64)> = HashMap::new();
        for &r in rows {
            let e = m.entry(mn(&col[r])).or_default();
            e.0 += 1;
            e.1 += sz[r];
        }
        let mut v: Vec<(String, (usize, i64))> = m.into_iter().collect();
        v.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.0.cmp(&b.0)));
        (rows.iter().map(|&r| sz[r]).sum(), v.iter().take(5).map(|(k, (n, b))| format!("{} {}x {} B", k, n, b)).collect::<Vec<_>>().join(", "))
    };
    let (bm, tm) = by_mn(&only_m, mine, &ms);
    let (bg, tg) = by_mn(&only_g, orig, &gs);
    let nops = |col: &[String], sz: &[i64]| -> i64 { (0..col.len()).filter(|&i| col[i].starts_with("nop") || col[i].starts_with("npad")).map(|i| sz[i]).sum() };
    let g_total: i64 = gs.iter().sum();
    let m_cut: i64 = ms.iter().sum();
    let m_total = (mo.last().copied().unwrap_or(0) as i64).max(m_cut);
    let tail = m_total - mo.get(mine.len()).map_or(m_total, |&o| o as i64);
    let mut om: Vec<(String, (usize, i64))> = other_mn.into_iter().collect();
    om.sort_by(|a, b| b.1 .1.abs().cmp(&a.1 .1.abs()).then(a.0.cmp(&b.0)));
    let om: Vec<String> = om.iter().take(4).map(|(k, (n, b))| format!("{} {}x {:+}", k, n, b)).collect();
    let mut tm2: Vec<(String, usize)> = table_mn.into_iter().collect();
    tm2.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let tm2: Vec<String> = tm2.iter().map(|(k, n)| format!("{} {}x", k, n)).collect();
    eprintln!(
        "bytes (exact sizes: game from its offsets, ours from our listing): game {}, ours {} ({:+}); same instruction, other size: {:+} in {} pairs (indexed table read through __ImageBase + RVA vs a base register {:+}{}, register numbers / REX byte {:+}, displacement width {:+}, SIB byte (rsp/r12 base, index) {:+}, other {:+}{}); ours only {:+} ({}); game only -{} ({}); alignment nops game {} B, ours {} B{}",
        g_total, m_total, m_total - g_total,
        d_table + d_rex + d_disp + d_sib + d_other, n_pairs, d_table,
        if tm2.is_empty() { String::new() } else { format!(": {}", tm2.join(", ")) },
        d_rex, d_disp, d_sib, d_other,
        if om.is_empty() { String::new() } else { format!(": {}", om.join(", ")) },
        bm, if tm.is_empty() { "none".into() } else { tm.clone() },
        bg, if tg.is_empty() { "none".into() } else { tg.clone() },
        nops(orig, &gs), nops(mine, &ms),
        if tail > 0 { format!("; our cut-off end {} B (past the game's length, not in the counts before it)", tail) } else { String::new() }
    );
    if d_table.abs() >= 16 {
        let mut names: Vec<String> = table_names.into_iter().collect();
        names.sort();
        let names = if names.is_empty() { String::new() } else { format!(" (tables: {})", names.join(", ")) };
        if d_table > 0 {
            eprintln!("hint: {} table reads are 4 bytes longer in ours each: {}{}. cl 17 reads global tables through one shared __ImageBase register (+ RVA, 4 bytes) when the function indexes two or more of them; the game gives each table its own `lea REG, [rip + table]`. Flags do not change this and a local pointer to the table is folded away. A load intrinsic on one table's element (`_mm_load_si128(&tbl[i])`, or `_mm_load_si128((const __m128i*)bytes[i])` for a byte table) gives each table its own register (tested 2026-12-04, VS2012 x64). Change the line that reads the table, in its helper", d_table / 4, tm2.join(", "), names);
        } else {
            eprintln!("hint: {} table reads are 4 bytes shorter in ours each: {}{}. The game reads these tables through a shared __ImageBase register (+ RVA): cl 17 does that when the function indexes two or more global tables with a plain `table[i]`; ours gives a table its own `lea` (a load intrinsic on its element, or only one table indexed). Write the reads as plain `table[i]`", -d_table / 4, tm2.join(", "), names);
        }
    }
    piece_delta.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let w: Vec<String> = piece_delta.iter().filter(|p| p.1 > 0).take(6).map(|(o, d)| format!("+0x{:x} {:+}", orig_offs.get(*o).copied().unwrap_or(0), d)).collect();
    if !w.is_empty() {
        eprintln!("bytes by place (pieces where ours is longer, at the game offset): {}", w.join(", "));
    }
    let mut only = Vec::new();
    if !tm.is_empty() {
        only.push(format!("bytes ours only {:+} ({})", bm, tm));
    }
    if !tg.is_empty() {
        only.push(format!("bytes game only -{} ({})", bg, tg));
    }
    only
}

/// Who holds which register, from our listing's names: cl calls the stack copy of a register value `name$1$`, so each
/// spill store / reload of ours names the value and its register. Beside it, what the game does on the same .full rows
/// (a stack move with which register, or none: it keeps the value in a register there). Answers "which value does ours
/// spill that the game does not", which register numbers alone cannot.
fn spill_names(full: &Path, ours: &[(Option<u32>, String, String)]) {
    let store = Regex::new(r"^mov\w* (?:\w+ ptr )?([a-z_][\w]*\$\d+\$)\[(?:rsp|rbp)[^\]]*\], (\w+)$").unwrap();
    let load = Regex::new(r"^mov\w* (\w+), (?:\w+ ptr )?([a-z_][\w]*\$\d+\$)\[").unwrap();
    let gstore = Regex::new(r"^mov\w* (?:\w+ ptr )?\[(?:rsp|rbp)[^\]]*\], (\w+)$").unwrap();
    let gload = Regex::new(r"^mov\w* (\w+), (?:\w+ ptr )?\[(?:rsp|rbp)").unwrap();
    // name -> (our registers, stores, loads, game registers on those rows, rows where the game has no stack move, first game offset)
    let mut by: BTreeMap<String, (BTreeSet<String>, usize, usize, BTreeSet<String>, usize, String)> = BTreeMap::new();
    let mut j = 0usize;
    for (off, g, m) in c2route::full_rows(full) {
        if m.is_empty() {
            continue;
        }
        let Some(t) = ours.get(j).map(|x| x.2.as_str()) else { break };
        j += 1;
        let (name, reg, st) = if let Some(c) = store.captures(t) {
            (c[1].to_string(), c[2].to_string(), true)
        } else if let Some(c) = load.captures(t) {
            (c[2].to_string(), c[1].to_string(), false)
        } else {
            continue;
        };
        let e = by.entry(name).or_insert_with(|| (BTreeSet::new(), 0, 0, BTreeSet::new(), 0, off.clone()));
        e.0.insert(reg);
        if st { e.1 += 1 } else { e.2 += 1 }
        match gstore.captures(&g).map(|c| c[1].to_string()).or_else(|| gload.captures(&g).map(|c| c[1].to_string())) {
            Some(r) if !r.starts_with(|c: char| c.is_ascii_digit()) => { e.3.insert(r); }
            Some(_) => {} // an immediate stored: a stack move, but no register to name
            None => e.4 += 1,
        }
    }
    if by.is_empty() {
        return;
    }
    let mut v: Vec<(String, (BTreeSet<String>, usize, usize, BTreeSet<String>, usize, String))> = by.into_iter().collect();
    // values the game never moves on those rows first (share of rows without a game stack move), then by uses
    let share = |x: &(BTreeSet<String>, usize, usize, BTreeSet<String>, usize, String)| x.4 * 1000 / (x.1 + x.2).max(1);
    v.sort_by(|a, b| share(&b.1).cmp(&share(&a.1)).then((b.1 .1 + b.1 .2).cmp(&(a.1 .1 + a.1 .2))));
    let w: Vec<String> = v
        .iter()
        .take(6)
        .map(|(n, (r, s, l, gr, none, at))| {
            let r: Vec<&str> = r.iter().map(|x| x.as_str()).collect();
            let gr: Vec<&str> = gr.iter().map(|x| x.as_str()).collect();
            format!(
                "{} ours {} ({} stores, {} loads, first near {}): game {}",
                n, r.join("/"), s, l, at,
                match (gr.is_empty(), *none) {
                    (true, _) => format!("no stack move on any of those rows (keeps it in a register)"),
                    (false, 0) => format!("moves {} on the same rows", gr.join("/")),
                    (false, k) => format!("moves {} on some rows, none on {}", gr.join("/"), k),
                }
            )
        })
        .collect();
    eprintln!("our spills by name (cl names a register value's stack copy `name$1$`; game = the same .full rows): {}", w.join("; "));
    if v.iter().any(|x| x.1 .3.is_empty() && x.1 .1 > 0) {
        eprintln!("hint: a value ours spills and the game does not means another value holds a register longer in ours. Its priority and the one it lost to are often within 1% (`c2ncol --why`): one more live value, or a load moved earlier in the statement order, flips them (seen on an 18 KB function: a mask set before the overlap test gave a value its register back)");
    }
}

/// In how many separate runs (places) a source line was emitted: more than one = an inlined helper's copies.
fn places(srcl: &[String], l: &str) -> usize {
    srcl.iter().enumerate().filter(|(i, c)| c.as_str() == l && (*i == 0 || srcl[i - 1] != **c)).count()
}

/// The functions a source file defines and the calls in each, by name: enough to count the inlined copies of a helper
/// in one compiled function. cl /FAs lists inlined helper code under the CALLING line, so a node of an order region
/// carries the call line, never the helper's line, and one edit inside the helper changes every copy.
/// ponytail: a regex-level reader (comments and literals blanked, braces matched, calls by name; overloads and
/// template specializations of one name count once, as their max); a real C++ parser if a header-heavy unit needs it.
struct SrcFns {
    text: String,
    /// TEXT with comments and string / char literals blanked (same offsets)
    code: String,
    /// (name, line of the name, body `{` offset, body `}` offset, name offset)
    fns: Vec<(String, usize, usize, usize, usize)>,
    /// (offset, line, callee name)
    calls: Vec<(usize, usize, String)>,
    line_start: Vec<usize>,
}

const NOT_CALL: [&str; 20] = [
    "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof", "__declspec", "alignas", "__attribute__",
    "decltype", "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "throw", "__pragma", "defined", "operator",
];

impl SrcFns {
    fn parse(text: &str) -> SrcFns {
        // blank comments and string / char literals (newlines kept, so offsets and lines stay)
        let b = text.as_bytes();
        let mut code = b.to_vec();
        let mut i = 0;
        while i < b.len() {
            let (start, end) = if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
                (i, b[i..].iter().position(|&c| c == b'\n').map_or(b.len(), |p| i + p))
            } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                (i, text[i + 2..].find("*/").map_or(b.len(), |p| i + 4 + p))
            } else if b[i] == b'"' || b[i] == b'\'' {
                let mut j = i + 1;
                while j < b.len() && b[j] != b[i] && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                (i, (j + 1).min(b.len()))
            } else {
                i += 1;
                continue;
            };
            code[start..end].iter_mut().filter(|c| **c != b'\n').for_each(|c| *c = b' ');
            i = end;
        }
        let line_start: Vec<usize> = std::iter::once(0).chain(b.iter().enumerate().filter(|x| *x.1 == b'\n').map(|x| x.0 + 1)).collect();
        let line_of = |o: usize| line_start.partition_point(|&s| s <= o);
        let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        // `name [<...>] (`: the identifier ending at the start of a call / declarator paren at P, and its offset
        let callee_at = |p: usize| -> Option<(usize, String)> {
            let mut k = p;
            while k > 0 && code[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            if k > 0 && code[k - 1] == b'>' {
                let mut d = 0i32;
                while k > 0 {
                    k -= 1;
                    match code[k] {
                        b'>' => d += 1,
                        b'<' => d -= 1,
                        b';' | b'{' | b'}' => return None,
                        _ => {}
                    }
                    if d == 0 {
                        break;
                    }
                }
                while k > 0 && code[k - 1].is_ascii_whitespace() {
                    k -= 1;
                }
            }
            let e = k;
            while k > 0 && is_id(code[k - 1]) {
                k -= 1;
            }
            (k < e && !code[k].is_ascii_digit()).then(|| (k, String::from_utf8_lossy(&code[k..e]).to_string()))
        };
        let (mut fns, mut calls) = (Vec::new(), Vec::new());
        let mut open: Vec<(usize, Option<(usize, String)>)> = Vec::new();
        let mut stmt = 0usize;
        for (p, &c) in code.iter().enumerate() {
            match c {
                b'(' => {
                    if let Some((o, n)) = callee_at(p).filter(|x| !NOT_CALL.contains(&x.1.as_str())) {
                        calls.push((o, line_of(o), n));
                    }
                }
                b'{' => {
                    // a function body: the first `name(` at paren depth 0 of the text since the last ; { } is not a
                    // control statement (if / for / while ...), a lambda's `](` or an attribute
                    let mut d = 0i32;
                    let mut head = None;
                    for q in stmt..p {
                        match code[q] {
                            b'(' if d == 0 => {
                                let at = callee_at(q);
                                let n = at.as_ref().map_or("", |x| x.1.as_str());
                                if !["__declspec", "alignas", "__attribute__", "decltype"].contains(&n) {
                                    if !n.is_empty() && !NOT_CALL.contains(&n) {
                                        head = at;
                                    }
                                    break;
                                }
                                d += 1;
                            }
                            b'(' => d += 1,
                            b')' => d -= 1,
                            _ => {}
                        }
                    }
                    open.push((p, head));
                    stmt = p + 1;
                }
                b'}' => {
                    if let Some((o, Some((no, n)))) = open.pop() {
                        fns.push((n, line_of(no), o, p, no));
                    }
                    stmt = p + 1;
                }
                b';' => stmt = p + 1,
                _ => {}
            }
        }
        // a definition's own name is not a call
        calls.retain(|c| !fns.iter().any(|f| f.4 == c.0));
        SrcFns { text: text.to_string(), code: String::from_utf8_lossy(&code).into_owned(), fns, calls, line_start }
    }

    fn line_of(&self, o: usize) -> usize {
        self.line_start.partition_point(|&s| s <= o)
    }

    /// The definition of FUNC (decorated `?name@..`, `Class::name` or a plain name): the longest body of that name
    fn find(&self, func: &str) -> Option<usize> {
        let n = func.strip_prefix('?').map_or(func, |r| r.split('@').next().unwrap_or(r));
        let n = n.rsplit("::").next().unwrap_or(n);
        (0..self.fns.len()).filter(|&k| self.fns[k].0 == n).max_by_key(|&k| self.fns[k].3 - self.fns[k].2)
    }

    /// The function's direct calls of functions defined in this source (helpers cl may inline): (offset, callee index)
    fn helper_calls(&self, f: usize) -> Vec<(usize, usize)> {
        let (a, b) = (self.fns[f].2, self.fns[f].3);
        self.calls
            .iter()
            .filter(|c| a < c.0 && c.0 < b && !self.fns.iter().any(|g| a < g.2 && g.2 < c.0 && c.0 < g.3))
            .filter_map(|c| self.find(&c.2).filter(|&h| h != f).map(|h| (c.0, h)))
            .collect()
    }

    /// Rule B1/B3: every `switch` of the function and of the helpers it calls (once per call, as inlined copies):
    /// (line, case values (None: not an integer literal), case bodies)
    fn switches(&self, f: usize, depth: usize) -> Vec<(usize, Vec<Option<i64>>, usize)> {
        let c = self.code.as_bytes();
        let is_id = |x: u8| x.is_ascii_alphanumeric() || x == b'_';
        let word = |p: usize, w: &str| self.code[p..].starts_with(w) && (p == 0 || !is_id(c[p - 1])) && c.get(p + w.len()).map_or(true, |&x| !is_id(x));
        let close = |p: usize, o: u8, cl: u8| -> Option<usize> {
            let mut d = 0i32;
            for (q, &x) in c.iter().enumerate().skip(p) {
                if x == o {
                    d += 1;
                } else if x == cl {
                    d -= 1;
                    if d == 0 {
                        return Some(q);
                    }
                }
            }
            None
        };
        let (a, b) = (self.fns[f].2, self.fns[f].3);
        let mut blocks: Vec<(usize, usize, usize)> = Vec::new();
        for p in a..b {
            if word(p, "switch") {
                let Some(lp) = self.code[p..b].find('(').map(|x| p + x) else { continue };
                let Some(rp) = close(lp, b'(', b')') else { continue };
                let Some(lb) = self.code[rp..b].find('{').map(|x| rp + x) else { continue };
                if let Some(rb) = close(lb, b'{', b'}') {
                    blocks.push((p, lb, rb));
                }
            }
        }
        let num = |t: &str| -> Option<i64> {
            let t = t.trim().trim_end_matches(['u', 'U', 'l', 'L']);
            let (neg, t) = t.strip_prefix('-').map_or((false, t), |r| (true, r.trim()));
            let v = t.strip_prefix("0x").or(t.strip_prefix("0X")).map_or(t.parse::<i64>().ok(), |h| i64::from_str_radix(h, 16).ok())?;
            Some(if neg { -v } else { v })
        };
        let mut out = Vec::new();
        for &(p, lb, rb) in &blocks {
            let inner: Vec<(usize, usize)> = blocks.iter().filter(|x| lb < x.1 && x.1 < rb).map(|x| (x.1, x.2)).collect();
            let (mut vals, mut bodies) = (Vec::new(), 0usize);
            for q in lb..rb {
                if inner.iter().any(|x| x.0 <= q && q <= x.1) || !word(q, "case") {
                    continue;
                }
                // the label ends at a `:` that is not part of `::`
                let mut e = q + 4;
                while e < rb && !(c[e] == b':' && c.get(e + 1) != Some(&b':') && c[e - 1] != b':') {
                    e += 1;
                }
                vals.push(num(&self.code[q + 4..e]));
                let next = self.code[e + 1..rb].trim_start();
                if !(next.starts_with("case") || next.starts_with("default")) {
                    bodies += 1;
                }
            }
            out.push((self.line_of(p), vals, bodies));
        }
        if depth < 4 {
            for (_, h) in self.helper_calls(f) {
                out.extend(self.switches(h, depth + 1));
            }
        }
        out
    }

    /// Rule A4 (research r3 REPORT.md A): a helper's own memory locals (arrays, address-taken locals, by-value class
    /// parameters) get one frame symbol per inlined copy (`t$1`, `t$2`). A copy's local lives from its call statement
    /// until the statement that consumes the helper's return value, when that value reads the local in a form cl
    /// forwards (a field or constant-index read; one with a call or a run-time index is read at once). Copies whose
    /// lives do not overlap share one slot. Per (helper, local): the copies (call line, last line the local lives to)
    /// and the slots that needs (the most copies alive at once).
    fn copy_lives(&self, f: usize) -> Vec<(String, String, Vec<(usize, usize)>, usize)> {
        let c = self.code.as_bytes();
        let (a, b) = (self.fns[f].2 + 1, self.fns[f].3);
        // the function's statements: split at ; { } outside parentheses
        let mut stmts: Vec<(usize, usize)> = Vec::new();
        let (mut d, mut s) = (0i32, a);
        for p in a..b {
            match c[p] {
                b'(' => d += 1,
                b')' => d -= 1,
                b';' | b'{' | b'}' if d == 0 => {
                    if !self.code[s..p].trim().is_empty() {
                        stmts.push((s, p));
                    }
                    s = p + 1;
                }
                _ => {}
            }
        }
        let stmt_of = |o: usize| stmts.iter().position(|x| x.0 <= o && o <= x.1);
        let mentions = |t: &str, n: &str| Regex::new(&format!(r"\b{}\b", regex::escape(n))).map_or(false, |r| r.is_match(t));
        let lhs = Regex::new(r"([A-Za-z_]\w*)\s*[-+*/|&^]?=\s*$").unwrap();
        let arr = Regex::new(r"\b[A-Za-z_][\w:<>]*[\s*&]+([A-Za-z_]\w*)\s*\[\s*\w+\s*\]\s*[;=]").unwrap();
        let addr = Regex::new(r"(?:[(,=;{]|\breturn)\s*&\s*([A-Za-z_]\w*)").unwrap();
        let call = Regex::new(r"\b([A-Za-z_]\w*)\s*\(").unwrap();
        let builtin = ["int", "float", "double", "char", "short", "long", "unsigned", "signed", "bool", "void", "__int64", "size_t", "const"];
        let mut by: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (o, h) in self.helper_calls(f) {
            by.entry(h).or_default().push(o);
        }
        let mut out = Vec::new();
        for (h, offs) in by {
            if offs.len() < 2 {
                continue;
            }
            let (hn, hl, hb, he, ho) = &self.fns[h];
            let _ = hl;
            let body = &self.code[*hb..*he];
            // memory locals: arrays, address-taken locals, by-value class parameters
            let mut locals: Vec<String> = arr.captures_iter(body).map(|x| x[1].to_string()).collect();
            locals.extend(addr.captures_iter(body).map(|x| x[1].to_string()).filter(|n| Regex::new(&format!(r"\b[A-Za-z_][\w:<>]*\s+{}\s*[;=\[]", regex::escape(n))).map_or(false, |r| r.is_match(body))));
            let params = self.code[*ho..*hb].split_once('(').map_or("", |x| x.1).rsplit_once(')').map_or("", |x| x.0);
            for p in params.split(',') {
                let w: Vec<&str> = p.split('=').next().unwrap_or("").split_whitespace().collect();
                let ty: Vec<&str> = w.iter().take(w.len().saturating_sub(1)).copied().filter(|t| *t != "const").collect();
                if !ty.is_empty() && !p.contains(['*', '&']) && !ty.iter().any(|t| builtin.contains(t) || t.starts_with("__m128")) {
                    locals.push(w[w.len() - 1].to_string());
                }
            }
            locals.sort();
            locals.dedup();
            // the helper's return expression (its last return)
            let ret = body.rfind("return").map(|p| body[p + 6..].split(';').next().unwrap_or("").to_string()).unwrap_or_default();
            for l in locals {
                let fwd = mentions(&ret, &l)
                    && !call.captures_iter(&ret).any(|x| !NOT_CALL.contains(&&x[1]) && !builtin.contains(&&x[1]))
                    && !Regex::new(r"\[\s*[^\]\d\s]").unwrap().is_match(&ret);
                let mut lives: Vec<(usize, usize, usize, usize)> = Vec::new(); // (start stmt, end stmt, call line, end line)
                for &o in &offs {
                    let Some(si) = stmt_of(o) else { continue };
                    let var = lhs.captures(&self.code[stmts[si].0..o]).map(|x| x[1].to_string());
                    let ei = match (&var, fwd) {
                        (Some(v), true) => (si + 1..stmts.len()).find(|&k| mentions(&self.code[stmts[k].0..stmts[k].1], v)).unwrap_or(si),
                        _ => si,
                    };
                    lives.push((si, ei, self.line_of(o), self.line_of(stmts[ei].0 + self.code[stmts[ei].0..].len() - self.code[stmts[ei].0..].trim_start().len())));
                }
                // ponytail: statement order only; arms of one if/else that are both alive count as overlapping
                let slots = (0..stmts.len()).map(|k| lives.iter().filter(|x| x.0 <= k && k <= x.1).count()).max().unwrap_or(0);
                out.push((hn.clone(), l, lives.iter().map(|x| (x.2, x.3)).collect(), slots));
            }
        }
        out
    }

    /// NAME, or `NAME (a macro)` when its body is a `#define` (expanded code is listed under the using line too)
    fn label(&self, name: &str) -> String {
        let is_macro = self.fns.iter().any(|f| f.0 == name && self.text[self.line_start[f.1 - 1]..].trim_start().starts_with("#define"));
        if is_macro { format!("{} (a macro)", name) } else { name.to_string() }
    }

    /// The innermost function whose name line .. closing brace holds LINE (a parameter's line counts)
    fn fn_at_line(&self, line: usize) -> Option<usize> {
        let end_line = |o: usize| self.line_start.partition_point(|&s| s <= o);
        (0..self.fns.len()).filter(|&k| self.fns[k].1 <= line && line <= end_line(self.fns[k].3)).max_by_key(|&k| self.fns[k].1)
    }

    /// Inlined copies of function TARGET reached through one call of NAME (1 = NAME is TARGET); 0 = not reached
    fn paths(&self, name: &str, target: &str, seen: &mut Vec<String>) -> usize {
        if name == target {
            return 1;
        }
        if seen.iter().any(|s| s == name) {
            return 0;
        }
        seen.push(name.to_string());
        let n = self
            .fns
            .iter()
            .filter(|f| f.0 == name)
            .map(|f| {
                // the calls in this body, not in a function nested inside it
                self.calls
                    .iter()
                    .filter(|c| f.2 < c.0 && c.0 < f.3 && !self.fns.iter().any(|g| f.2 < g.2 && g.2 < c.0 && c.0 < g.3))
                    .map(|c| self.paths(&c.2, target, seen))
                    .sum::<usize>()
            })
            .max()
            .unwrap_or(0);
        seen.pop();
        n
    }

    /// Copies of TARGET emitted under LINE (the calls on that line, each followed through the helpers)
    fn copies_at(&self, line: usize, target: &str) -> usize {
        self.calls.iter().filter(|c| c.1 == line).map(|c| self.paths(&c.2, target, &mut Vec::new())).sum()
    }

    /// The note for a statement move whose nodes the listing puts on CALL_LINE: which inlined helper this region is a
    /// copy of, the helper lines of the moved values (SYMS, by their declarations), and every copy an edit there hits
    /// (LISTED: the source lines the compiled function's listing names, each once). None when CALL_LINE calls no
    /// helper defined in the source, or calls them all (NOT_INLINED: helpers the listing calls on that line). A name
    /// declared in several helpers (`ovLeaf`) is read in the helper that declares most of the region's names (REGION).
    fn inline_note(&self, call_line: usize, syms: &[String], region: &[String], listed: &[usize], not_inlined: &[String]) -> Option<String> {
        let mut helpers: Vec<&str> = self
            .calls
            .iter()
            .filter(|c| c.1 == call_line && self.fns.iter().any(|f| f.0 == c.2) && !not_inlined.iter().any(|n| n.contains(c.2.as_str())))
            .map(|c| c.2.as_str())
            .collect();
        helpers.dedup();
        if helpers.is_empty() {
            return None;
        }
        // where a name is declared, inside a helper this call line reaches (not the compiled function itself)
        let decls = |s: &str| -> Vec<(usize, String)> {
            conv::decl_lines(&self.text, s)
                .into_iter()
                .filter_map(|dl| self.fn_at_line(dl).map(|k| (dl, self.fns[k].0.clone())))
                .filter(|(_, e)| self.copies_at(call_line, e) > 0)
                .collect()
        };
        let mut votes: HashMap<String, usize> = HashMap::new();
        for s in region {
            let mut fs: Vec<String> = decls(s).into_iter().map(|x| x.1).collect();
            fs.dedup();
            fs.into_iter().for_each(|f| *votes.entry(f).or_default() += 1);
        }
        let best = votes.values().max().copied().unwrap_or(0);
        let mut targets: Vec<String> = Vec::new();
        let mut where_: Vec<String> = Vec::new();
        for s in syms {
            let all = decls(s);
            let top: Vec<(usize, String)> = all.iter().filter(|x| votes.get(&x.1) == Some(&best)).cloned().collect();
            let mut at: Vec<String> = Vec::new();
            for (dl, e) in if top.is_empty() { all } else { top } {
                at.push(format!("{} ({})", dl, self.label(&e)));
                if !targets.contains(&e) {
                    targets.push(e);
                }
            }
            if !at.is_empty() {
                where_.push(format!("{} line {}", s, at.join(" / ")));
            }
        }
        if targets.is_empty() {
            targets = helpers.iter().map(|h| h.to_string()).collect();
        }
        let hits: Vec<String> = targets
            .iter()
            .map(|t| {
                let per: Vec<(usize, usize)> = listed.iter().map(|&l| (l, self.copies_at(l, t))).filter(|x| x.1 > 0).collect();
                let n: usize = per.iter().map(|x| x.1).sum();
                let ls: Vec<String> = per.iter().map(|&(l, k)| if k > 1 { format!("{} x{}", l, k) } else { l.to_string() }).collect();
                if n == 1 {
                    format!("only this copy of {} (call line {})", self.label(t), ls.join(", "))
                } else {
                    format!("all {} copies of {} (call lines {})", n, self.label(t), ls.join(", "))
                }
            })
            .collect();
        Some(format!(
            "inline: line {} calls {}, inlined (cl lists its code under this calling line: this region is the copy from line {}); {}; this edit hits {}",
            call_line,
            helpers.iter().map(|h| self.label(h)).collect::<Vec<_>>().join(", "),
            call_line,
            if where_.is_empty() { "the moved values have no source name, so the helper line is not known".to_string() } else { format!("moved values: {}", where_.join("; ")) },
            hits.join(" or ")
        ))
    }
}

/// What the order report needs to say that a move sits in an inlined helper: the source's functions, the source lines
/// the listing names (each once, in order) and, per line, the calls the listing makes there (helpers not inlined).
pub struct InlineCtx {
    fns: Option<SrcFns>,
    base: String,
    listed: Vec<usize>,
    called: HashMap<usize, Vec<String>>,
}

impl InlineCtx {
    /// SRC: our source file; SRCL_OFF: the listing's (offset, `file:line`, instruction) rows (`asm_src_lines`)
    pub fn new(src: &str, srcl_off: &[(Option<u32>, String, String)]) -> InlineCtx {
        let base = Path::new(src).file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let text = std::fs::read(src).map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n")).ok();
        let (mut listed, mut called) = (Vec::new(), HashMap::<usize, Vec<String>>::new());
        for (_, fl, ins) in srcl_off {
            let Some(l) = fl.rsplit_once(':').filter(|x| x.0.to_ascii_lowercase() == base).and_then(|x| x.1.parse::<usize>().ok()) else { continue };
            if !listed.contains(&l) {
                listed.push(l);
            }
            if let Some(op) = ins.strip_prefix("call ") {
                called.entry(l).or_default().push(op.to_string());
            }
        }
        InlineCtx { fns: text.map(|t| SrcFns::parse(&t)), base, listed, called }
    }

    /// One note per call line of the nodes a `move:X>Y[>Z]` names (see SrcFns::inline_note); none outside a helper
    pub fn move_notes(&self, w: &str, node_line: &HashMap<String, String>, node_syms: &HashMap<String, Vec<String>>) -> Vec<String> {
        let Some(fns) = &self.fns else { return Vec::new() };
        let spec = w.trim_start_matches("move:").split_whitespace().next().unwrap_or("");
        let mut by_line: Vec<(usize, Vec<String>)> = Vec::new();
        for n in spec.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()) {
            let Some(l) = node_line
                .get(n)
                .and_then(|fl| fl.rsplit_once(':'))
                .filter(|x| x.0.to_ascii_lowercase() == self.base)
                .and_then(|x| x.1.parse::<usize>().ok())
            else {
                continue;
            };
            let syms = node_syms.get(n).cloned().unwrap_or_default();
            match by_line.iter_mut().find(|x| x.0 == l) {
                Some(x) => {
                    for s in syms {
                        if !x.1.contains(&s) {
                            x.1.push(s);
                        }
                    }
                }
                None => by_line.push((l, syms)),
            }
        }
        let mut region: Vec<String> = node_syms.values().flatten().cloned().collect();
        region.sort();
        region.dedup();
        by_line
            .iter()
            .filter_map(|(l, syms)| fns.inline_note(*l, syms, &region, &self.listed, self.called.get(l).map_or(&[][..], |v| v.as_slice())))
            .collect()
    }
}

/// A row of a region's node table (`  12 ht  3 ns 1 C  1e82  movmskps r8d=m$1:1004 <- ...  @+0x306`, the numbers a
/// `move:X>Y` names): records its source line (by its listing offset) and its named values. False for other lines.
pub fn read_node_row(t: &str, line_at: &HashMap<u32, &str>, node_line: &mut HashMap<String, String>, node_syms: &mut HashMap<String, Vec<String>>) -> bool {
    if !(t.len() > 3 && t.as_bytes()[0].is_ascii_digit() && t.contains(" ht ")) {
        return false;
    }
    if let (Some(n), Some(o)) = (t.split_whitespace().next(), t.rsplit_once("@+0x").and_then(|x| u32::from_str_radix(x.1.trim(), 16).ok())) {
        if let Some(sl) = line_at.get(&o) {
            node_line.insert(n.to_string(), sl.to_string());
        }
        node_syms.insert(n.to_string(), node_names(t));
    }
    true
}

/// The source names of the values a node-table row reads and writes (`isIntB$1` -> isIntB; temporaries `t12`, `s34`,
/// `$T5` have none), each once, in row order
pub fn node_names(row: &str) -> Vec<String> {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new(); // compiled once: ~10k rows on a big function
    let re = RE.get_or_init(|| Regex::new(r"(?:^|[^\w$])([A-Za-z_]\w*)\$\d+").unwrap());
    let mut v: Vec<String> = Vec::new();
    for c in re.captures_iter(row) {
        if !v.iter().any(|x| x == &c[1]) {
            v.push(c[1].to_string());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    #[test]
    fn conv_ops_reads_the_summary() {
        assert_eq!(conv_ops("732 ops, 6 syms, 20 leaves, 10 pass-2 sorts"), Some(732));
        assert_eq!(conv_ops("conv: 84000 ops, 2 syms"), Some(84000));
        assert_eq!(conv_ops("no ops here"), None);
    }

    #[test]
    fn seen_before_reads_twin_lines_only() {
        let d = std::env::temp_dir().join(format!("f4pred_seen_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("0x142488380").join("w1")).unwrap();
        let full = d.join("0x142488380").join("w1").join("t1.cpp.full");
        std::fs::write(&full, "").unwrap();
        std::fs::write(d.join("x_tricks.txt"), "# header\n\
            2026-12-06 21:41 | 0x142488230 | W54 | BSTBinaryHeap temp buffer as the PDB local tempBuffer | verdict: legal\n\
            2026-12-06 21:42 | 0x142488230 | W54 | BSTBinaryHeap char buffer | BANNED (rule) | no\n\
            2026-12-06 21:43 | 0x141000000 | W1 | other class | LEGAL\n\
            2026-12-06 21:44 | 0x142488380 | W43 | moved the index test | NO MATCH\n\
            2026-12-06 21:45 | 0x142488230 | W54 | BSTBinaryHeap half written | LEGAL").unwrap();
        let dec = "?MoveUp@?$BSTBinaryHeap@PEAVBSIMusicType@@UTrackPriorityCompareFunctor@?A0x39623076@@VBSTArrayHeapAllocator@@@@IEAAII@Z";
        let v = seen_before(&full, dec, None, &[]);
        assert_eq!(v.len(), 2, "{:?}", v);
        assert!(v[0].starts_with("seen before: 2026-12-06 21:41 | 0x142488230") && v[0].ends_with("[x_tricks.txt:2]"), "{:?}", v);
        assert!(v[1].starts_with("A twin's edit can be the wrong way round"));
        assert_eq!(class_and_name(dec), (Some("BSTBinaryHeap".into()), Some("MoveUp".into())));
        assert_eq!(class_and_name("??0Foo@@QEAA@XZ"), (Some("Foo".into()), None));
        assert_eq!(class_and_name("TESForm::LoadData"), (Some("TESForm".into()), Some("LoadData".into())));
        // r11 item 8: a --seen file that does not exist no longer hides the round's notes above the .full
        let v2 = seen_before(&full, dec, None, &[d.join("none.txt")]);
        assert_eq!(v2.len(), 2, "{:?}", v2);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("0x142488380").join("w1")).unwrap();
        let v3 = seen_before(&full, dec, None, &[d.join("none.txt")]);
        assert!(v3.len() == 1 && v3[0].starts_with("seen before: no notes found (looked in"), "{:?}", v3);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn watcher_blocked_match_is_not_a_lead() {
        // round 2 X7 (F11): a MATCH folder with WATCH_BLOCK.txt (no newer WATCH_OK.txt) is flagged in the sibling
        // folders, the ready list and that worker's notes; a block superseded by WATCH_OK.txt is a MATCH again
        let d = std::env::temp_dir().join(format!("f4pred_block_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = d.join("0x1401c8680");
        for w in ["own", "wb", "wok", "wm"] {
            std::fs::create_dir_all(a.join(w)).unwrap();
        }
        let full = a.join("own").join("t3.cpp.full");
        std::fs::write(&full, "").unwrap();
        for w in ["wb", "wok", "wm"] {
            std::fs::write(a.join(w).join("MATCH.cpp"), "").unwrap();
        }
        std::fs::write(a.join("wb").join("WATCH_BLOCK.txt"), "BLOCK (source origin): copied text\nfix: say where").unwrap();
        std::fs::write(a.join("wok").join("WATCH_BLOCK.txt"), "BLOCK: old").unwrap();
        std::fs::File::create(a.join("wok").join("WATCH_OK.txt")).unwrap().set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60)).unwrap();
        let ready = d.join("r8_ready.txt");
        std::fs::write(&ready, format!("0x1401c8680 | W58 | {} | MATCH.cpp | /O2\n0x1401c8680 | W88 | {} | MATCH.cpp | /O2\n\
            2026-12-06 21:48 | 0x1401c8680 | W58 | T(0) compare gives setne | LEGAL | matched\n", a.join("wb").display(), a.join("wm").display())).unwrap();
        let v = seen_before(&full, "Compact", None, &[ready]);
        let _ = std::fs::remove_dir_all(&d);
        let why = "[NOT a lead: the watcher blocked this MATCH: BLOCK (source origin): copied text]";
        assert!(v.iter().any(|l| l.starts_with(&format!("seen before: {} ", why)) && l.ends_with("wb")), "{:?}", v);
        assert!(v.iter().any(|l| l.starts_with(&format!("seen before: {} 0x1401c8680", why)) && l.ends_with("[r8_ready.txt:1]")), "{:?}", v);
        assert!(v.iter().any(|l| l.starts_with("seen before: 0x1401c8680 () MATCH: read") && l.ends_with("[r8_ready.txt:2]")), "{:?}", v);
        assert!(v.iter().any(|l| l.starts_with("seen before: [NOT a lead: the watcher blocked this worker's MATCH: BLOCK (source origin)") && l.ends_with("[r8_ready.txt:3]")), "{:?}", v);
        assert!(v.iter().any(|l| l.starts_with("seen before: wok MATCH: read")), "{:?}", v);
        assert!(!v.iter().any(|l| l.contains("MATCH: read") && l.contains("wb")), "{:?}", v);
        // Next Step's top line is the first real lead, not the blocked folder listed first
        let top = next_step_lines(&NextIn { seen: v, ..Default::default() });
        assert!(top[0].starts_with("seen before: wm MATCH: read"), "{:?}", top);
    }

    use super::*;

    const SRC: &str = "struct Q { int v; };
static __forceinline void leaf(int& a, int b) {
    int sum = a + b; // \"{ not a brace\"
    a = sum;
}
static __forceinline void mid(int& a, int b) {
    int half = b / 2;
    leaf(a, half);
    leaf(a, b);
}
#define BUMP(x) { int bump = (x) + 1; g = bump; }
int g;
void top(int* p, int n) {
    if (n > 0) {
        mid(p[0], n);
        mid(p[1], n);
    }
    BUMP(n);
    for (int i = 0; i < n; i++) p[i] = i;
}
";

    /// a .debug$S section: one F1 subsection with procedures (symbol index, [regrel names])
    fn debug_s(procs: &[(u32, &[&str])]) -> c2core::pe::CoffSection {
        let mut recs: Vec<u8> = Vec::new();
        let mut relocs = Vec::new();
        for (sym, locals) in procs {
            let at = 4 + 8 + recs.len();
            recs.extend((2 + 35 + 2u16).to_le_bytes()); // reclen: kind + fields + "p\0"
            recs.extend(0x1147u16.to_le_bytes());
            recs.extend([0u8; 35]);
            recs.extend(b"p\0");
            relocs.push(((at + 32) as u32, *sym, 0xBu16));
            for n in *locals {
                recs.extend((2 + 10 + n.len() as u16 + 1).to_le_bytes());
                recs.extend(0x1111u16.to_le_bytes());
                recs.extend([0u8; 10]);
                recs.extend(n.as_bytes());
                recs.push(0);
            }
        }
        let mut data = 4u32.to_le_bytes().to_vec();
        data.extend(0xF1u32.to_le_bytes());
        data.extend((recs.len() as u32).to_le_bytes());
        data.extend(recs);
        c2core::pe::CoffSection { name: ".debug$S".into(), data, relocs, code: false }
    }

    #[test]
    fn bytes_skip_says_why() {
        // round 2 X17 (0x1426051d0 W266): "0 instructions" / "not the same code" with no reason
        assert_eq!(not_same_code(0, 67, "?f@@YAXXZ"), "our listing has no function `?f@@YAXXZ` (the --func text did not match its PROC line)");
        assert!(not_same_code(62, 67, "?f@@YAXXZ").starts_with("our traced build (62 instructions) is not the .full's ours column (67 rows): the .full was likely made from another source or other flags"));
    }

    #[test]
    fn regrel_names_reads_our_function_and_compare_names_both_sides() {
        let secs = vec![debug_s(&[(0, &["x"]), (1, &["this", "treeA", "pairBuf", "b", "b"]), (0, &["y"])])];
        let idx2name: HashMap<usize, String> = [(0, "?other@@YAXXZ".to_string()), (1, "??$treeOverlaps@UCompactAndCount_SSE42@@YAXXZ".to_string())].into();
        let ours = regrel_names(&secs, &idx2name, "??$treeOverlaps@UCompactAndCount_SSE42");
        assert_eq!(ours, ["this", "treeA", "pairBuf", "b"]);
        let game: Vec<String> = ["query", "pairBuf"].iter().map(|s| s.to_string()).collect();
        let l = locals_compare(&game, &["treeA".to_string()], &ours);
        assert!(l[0].contains("game 2, ours 2; game only: query; ours only: b"), "{}", l[0]);
        assert!(locals_compare(&game, &[], &["query".into(), "pairBuf".into()])[0].contains("the same 2"));
        // round 2 X16 (C3, 0x141b22df0): compiler-made slots are not names to compare; only their count is said
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        assert_eq!(locals_compare(&s(&["$S12"]), &[], &s(&["$S2"])), ["stack locals (game PDB vs our /Z7): the same 0 name(s) and 1 compiler-made slot(s) each"]);
        let l = locals_compare(&s(&["pairBuf", "$S12", "$T3"]), &[], &s(&["pairBuf", "$S2"]));
        assert_eq!(l[1], "note: compiler-made stack slots ($S.., $T..): game 2, ours 1 (their numbers differ per compile)");
        assert!(locals_compare(&s(&["$x"]), &[], &[])[0].contains("game only: $x"));
    }

    #[test]
    fn inline_note_names_the_helper_and_its_copies() {
        let f = SrcFns::parse(SRC);
        let listed = [14, 15, 16, 18, 19];
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // a value of the nested helper: 2 calls of mid, each with 2 of leaf
        let n = f.inline_note(15, &s(&["sum"]), &s(&["sum", "a"]), &listed, &[]).unwrap();
        assert!(n.starts_with("inline: line 15 calls mid, inlined (cl lists its code under this calling line: this region is the copy from line 15)"), "{}", n);
        assert!(n.contains("moved values: sum line 3 (leaf)"), "{}", n);
        assert!(n.ends_with("this edit hits all 4 copies of leaf (call lines 15 x2, 16 x2)"), "{}", n);
        // a value of the outer helper, seen from its other call line
        let n = f.inline_note(16, &s(&["half"]), &s(&["half"]), &listed, &[]).unwrap();
        assert!(n.contains("this region is the copy from line 16") && n.ends_with("this edit hits all 2 copies of mid (call lines 15, 16)"), "{}", n);
        // no source name: the helper of the call line
        let n = f.inline_note(15, &[], &[], &listed, &[]).unwrap();
        assert!(n.contains("helper line is not known") && n.ends_with("all 2 copies of mid (call lines 15, 16)"), "{}", n);
        // a macro is expanded under the using line too
        let n = f.inline_note(18, &s(&["bump"]), &s(&["bump"]), &listed, &[]).unwrap();
        assert!(n.contains("calls BUMP (a macro)") && n.ends_with("only this copy of BUMP (a macro) (call line 18)"), "{}", n);
        // the line's own code, or a helper the listing calls rather than inlines: no note
        assert_eq!(f.inline_note(19, &[], &[], &listed, &[]), None);
        assert_eq!(f.inline_note(15, &[], &[], &listed, &s(&["?mid@@YAXAEAHH@Z"])), None);
    }

    fn r3(f: &str) -> std::path::PathBuf {
        crate::c2route::tests::r3(f)
    }

    #[test]
    fn seen_dir_reads_a_project_roots_round_notes() {
        // `--seen PROJECT` finds claims\offline\*_tricks.txt and batchtool\runs\*_predict_notes.txt (pc check #8)
        let root = std::env::temp_dir().join(format!("f4pred seen {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (d, f) in [("claims/offline", "r8_tricks.txt"), ("batchtool/runs", "r8_predict_notes.txt")] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::write(root.join(d).join(f), "x").unwrap();
        }
        let elsewhere = std::env::temp_dir().join(format!("f4pred seen try {}", std::process::id()));
        std::fs::create_dir_all(&elsewhere).unwrap();
        let got = super::notes_files(&elsewhere.join("t.cpp.full"), &[root.clone()]);
        let names: Vec<String> = got.iter().filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&elsewhere);
        assert!(names.contains(&"r8_tricks.txt".to_string()) && names.contains(&"r8_predict_notes.txt".to_string()), "{:?}", names);
    }

    /// A function of an r3 listing: its frame equates (`t$1 = 32`), its table entries (DD and DB rows inside the
    /// PROC) and the first DD's offset
    fn cod_frame_and_tables(f: &str, func: &str) -> (BTreeMap<String, i64>, usize, usize, Option<u32>) {
        let t = std::fs::read_to_string(r3(f)).unwrap();
        let lines: Vec<&str> = t.lines().collect();
        let p = lines.iter().position(|l| l.starts_with(&format!("?{}@", func)) && l.contains(" PROC")).unwrap();
        let mut eq = BTreeMap::new();
        for l in lines[..p].iter().rev() {
            match l.split_once(" = ").and_then(|(n, v)| v.trim().parse::<i64>().ok().map(|v| (n, v))) {
                Some((n, v)) => eq.insert(n.to_string(), v),
                None => break,
            };
        }
        let (mut dd, mut db, mut first) = (0, 0, None);
        for l in &lines[p..] {
            if l.contains(" ENDP") {
                break;
            }
            if l.contains("\t DD\t") {
                dd += 1;
                first = first.or_else(|| u32::from_str_radix(l.split('\t').next().unwrap_or("").trim(), 16).ok());
            } else if l.contains("\t DB\t") {
                db += 1;
            }
        }
        (eq, dd, db, first)
    }

    #[test]
    fn switch_forms_and_tables_match_the_r3_listings() {
        let mut n_sw = 0;
        for (cpp, cod) in [("pb.cpp", "pb.cod"), ("pb2.cpp", "pb2.cod"), ("pb3.cpp", "pb3.cod")] {
            let fns = SrcFns::parse(&std::fs::read_to_string(r3(cpp)).unwrap().replace("\r\n", "\n"));
            let names: Vec<String> = fns.fns.iter().map(|f| f.0.clone()).filter(|n| n.starts_with("b_")).collect();
            for n in names {
                let sw = fns.switches(fns.find(&n).unwrap(), 0);
                let rows: Vec<String> = crate::diagnose::asm_src_lines(&r3(cod), &format!("?{}@", n)).into_iter().map(|x| x.2).collect();
                let t = c2route::table_reads(&rows);
                let (_, dd, db, first) = cod_frame_and_tables(cod, &n);
                // (jump tables, two-level, address entries, byte entries)
                let mut want = (0usize, 0usize, 0usize, 0usize);
                for (_, vals, bodies) in &sw {
                    n_sw += 1;
                    let v: Vec<i64> = vals.iter().map(|x| x.expect("literal case values")).collect();
                    match switch_form(vals.len(), Some(v.iter().max().unwrap() - v.iter().min().unwrap() + 1)) {
                        "one table" => want.0 += 1,
                        "two tables" => {
                            want.0 += 1;
                            want.1 += 1
                        }
                        "ladder" => {}
                        f => panic!("{}: {}", n, f),
                    }
                    let (a, b) = switch_entries(vals, *bodies).unwrap();
                    want.2 += a;
                    want.3 += b;
                }
                assert_eq!(want, (t.jumps, t.two_level, dd, db), "{} {}", cpp, n);
                if dd > 0 {
                    assert_eq!(first.unwrap() % 4, 0, "{}: tables start 4-aligned", n);
                }
                if !sw.is_empty() {
                    let l = switch_lines(r3(cpp).to_str().unwrap(), &n, Some(&t));
                    assert!(l.last().unwrap().ends_with(": agrees"), "{} {:?}", n, l);
                }
            }
        }
        assert_eq!(n_sw, 17);
    }

    #[test]
    fn inline_copy_slots_match_the_r3_listings() {
        // (source, listing, function, helper local, slots by rule A4 = distinct `t$k` offsets in the listing)
        let cases = [
            ("pa.cpp", "pa.cod", "a_arr", 2), ("pa2.cpp", "pa2.cod", "a_arr2", 2), ("pa2.cpp", "pa2.cod", "a_arr3", 2),
            ("pa2.cpp", "pa2.cod", "a_arr4", 1), ("pa3.cpp", "pa3.cod", "a_noesc", 1), ("pa3.cpp", "pa3.cod", "a_esc", 1),
            ("pa3.cpp", "pa3.cod", "a_esc_loop", 1), ("pa4.cpp", "pa4.cod", "a_seq", 1), ("pa4.cpp", "pa4.cod", "a_late", 2),
        ];
        let lives = |cpp: &str, func: &str| {
            let fns = SrcFns::parse(&std::fs::read_to_string(r3(cpp)).unwrap().replace("\r\n", "\n"));
            fns.copy_lives(fns.find(func).unwrap())
        };
        for (cpp, cod, func, slots) in cases {
            let lv = lives(cpp, func);
            let l = lv.iter().find(|x| x.1 == "t").unwrap_or_else(|| panic!("{}: {:?}", func, lv));
            assert_eq!(l.3, slots, "{} {:?}", func, l);
            let (eq, ..) = cod_frame_and_tables(cod, func);
            let offs: BTreeSet<i64> = eq.iter().filter(|(n, _)| n.starts_with("t$")).map(|x| *x.1).collect();
            assert_eq!(offs.len(), slots, "{} listing {:?}", func, eq);
        }
        // by-value parameter copies (the listing names them $T, so only the rule's count is checked)
        for (cpp, func, slots) in [("pa3.cpp", "a_byval2", 2), ("pa3.cpp", "a_byval", 2), ("pa4.cpp", "a_byval_seq", 1)] {
            let lv = lives(cpp, func);
            assert_eq!(lv.iter().find(|x| x.1 == "b").map(|x| x.3), Some(slots), "{} {:?}", func, lv);
        }
        let seen: BTreeMap<String, i64> = [("t$1".to_string(), 32), ("t$2".to_string(), 32)].into();
        let l = copy_lines(r3("pa4.cpp").to_str().unwrap(), "a_seq", Some(&seen));
        assert_eq!(l, ["inline copies (rule A4): fill2's `t`, 2 copies (lines 12, 12) -> 1 slot(s): each copy is used up before the next one starts; ours: 1 slot(s): agrees"]);
        let l = copy_lines(r3("pa4.cpp").to_str().unwrap(), "a_late", None);
        assert_eq!(l, ["inline copies (rule A4): fill2's `t`, 2 copies (lines 14, 14) -> 2 slot(s): a copy's value is still needed when the next copy starts"], "{:?}", l);
    }

    #[test]
    fn next_step_lists_every_lead_frame_first() {
        let inp = NextIn {
            route: "rewriter_shape".into(),
            full_name: "t3.cpp.full".into(),
            frames: (Some(0x60), Some(0x58)),
            missing_ops: vec!["shrx1".into()],
            order_firsts: vec![("region 4".into(), "first difference at position 1: the scheduler issues 1:mov eax (prio 9), the original 2:mov ecx (prio 8) [ours 1=t3.cpp:91 (1 places)]".into())],
            ..Default::default()
        };
        let l = next_step_lines(&inp);
        let leads: Vec<&String> = l.iter().filter(|x| x.chars().next().map_or(false, |c| c.is_ascii_digit())).collect();
        assert_eq!(leads.len(), 3, "{:#?}", l);
        assert!(leads[0].starts_with("1. Frame: the game's frame is 0x60, ours 0x58"), "{:#?}", l);
        assert!(leads[1].starts_with("2. Instructions: the game has shrx1"), "{:#?}", l);
        assert!(leads[2].starts_with("3. Order, region 4: ours issues 1:mov eax"), "{:#?}", l);
        assert!(l.last().unwrap().starts_with("Judge every edit with --vs t3.cpp.full. Stop rule: 3 flat tries"), "{:#?}", l);
        let m = NextIn { route: "match".into(), ..Default::default() };
        assert_eq!(next_step_lines(&m), vec!["Already matches the game: nothing to fix.".to_string()]);
        // round 2 X18 (0x140152600 W87): the real pack's flags are one line after the list, not a second Flags lead
        let real = Some("Flags: the real claim pack has /EHsc.".to_string());
        let l = next_step_lines(&NextIn { flags_note: Some("Flags: the unit's flags.".into()), real_flags_note: real.clone(), ..inp.clone() });
        assert_eq!(l.iter().filter(|x| x.contains("Flags:")).count(), 2, "{:#?}", l);
        assert!(l.iter().any(|x| x.starts_with("1. Flags: the unit's flags.")) && !l.iter().any(|x| x.contains(". Flags: the real claim")), "{:#?}", l);
        assert!(l[l.len() - 2].starts_with("Before writing MATCH: Flags: the real claim pack has /EHsc."), "{:#?}", l);
        assert!(next_step_lines(&NextIn { route: "match".into(), real_flags_note: real.clone(), ..Default::default() })[1].starts_with("Before writing MATCH:"));
        // no unit-flags lead (the run uses the unit's flags): the real pack's warning stays a numbered lead (watcher B)
        let l = next_step_lines(&NextIn { real_flags_note: real, ..inp });
        assert!(l.iter().any(|x| x.starts_with("1. Flags: the real claim pack has /EHsc.")) && !l.iter().any(|x| x.starts_with("Before writing MATCH:")), "{:#?}", l);
    }

    #[test]
    fn second_body_ranks_class_members() {
        let d = std::env::temp_dir().join(format!("f4pred_2body_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("f4check")).unwrap();
        std::fs::create_dir_all(d.join("w")).unwrap();
        std::fs::write(d.join("f4check").join("function_index.json"), r#"{"functions":[{"address":"0x1424d52a0","size":151},{"address":"0x141b10d80","size":400}]}"#).unwrap();
        std::fs::write(d.join("w").join("pack.json"), r#"{"address":"0x1425643b0"}"#).unwrap();
        let full = d.join("w").join("t0.cpp.full");
        // the .full's own rows: load_full_columns would mask the targets
        std::fs::write(&full, "  +0x011b  call FUN_142936c7a                       | call cosf
  +0x0250  lea rcx, [rsp + 0xf0]  | lea rcx, [rsp + 0xf0]
  +0x0291  movss dword ptr [rsp + 0xf4], xmm2  | movss dword ptr [rsp + 0xf4], xmm2
  +0x029a  call FUN_1424d52a0                       | call ?DivideBy2@AngleSinCos@@QEAAXXZ
! +0x0310  call FUN_141b10d80                       | call ?AddUninitialized@BSTArrayBase@@QEAAIAEAUIAllocatorFunctor@1@II@Z
  +0x0400  call FUN_1425643b0                       | call ?Self@C@@QEAAXXZ
  +0x0410  call FUN_141000000                       | call ?free@@YAXXZ
").unwrap();
        let rows = c2route::game_call_rows(&full);
        assert_eq!(rows.len(), 5);
        let c = second_body_candidates(&rows, &full, None, "");
        // the 400-byte member that gets no local's address is left out
        assert_eq!(c, ["AngleSinCos::DivideBy2 0x1424d52a0 151 bytes (called on a local object: likely)"]);
        // a callee the file already carries is left out
        let c = second_body_candidates(&rows, &full, None, "// @f4-second-body 0x1424D52A0\nvoid f();");
        assert!(c.is_empty(), "{:?}", c);
        // a callee called twice: ours names it only on the second row, the local's address comes only there; a small
        // template is "possible"
        std::fs::write(d.join("f4check").join("function_index.json"), r#"{"functions":[{"address":"0x141d00000","size":32}]}"#).unwrap();
        let twice = "  +0x0010  call FUN_141c00000  | nop\n  +0x0020  lea rdx, [rsp + 0x40]  | lea rdx, [rsp + 0x40]\n  +0x0028  call FUN_141c00000  | call ?Get@Thing@@QEBAHXZ\n  +0x0030  call FUN_141d00000  | call ??$Max@H@@YAHHH@Z\n";
        std::fs::write(&full, twice).unwrap();
        let c = second_body_candidates(&c2route::game_call_rows(&full), &full, None, "");
        assert_eq!(c, ["Thing::Get 0x141c00000 (gets a local's address: possible)", "??$Max@H@@YAHHH@Z 0x141d00000 32 bytes (small template: possible)"]);
        // the local's address counts only in the 16 rows before the call
        let far = |n: usize| format!("  +0x0000  lea rcx, [rsp + 0x20]  | x\n{}  +0x0100  call FUN_141c00000  | call ?Get@Thing@@QEBAHXZ\n", "  +0x0004  nop  | nop\n".repeat(n));
        std::fs::write(&full, far(15)).unwrap();
        assert!(c2route::game_call_rows(&full)[0].local_addr_in_rcx);
        std::fs::write(&full, far(16)).unwrap();
        assert!(!c2route::game_call_rows(&full)[0].local_addr_in_rcx);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reload_tie_is_a_stop_not_a_move() {
        let tie = "first difference at position 3: the scheduler issues 4:mov     eax=ix$1:1004 (prio 8442), the original 5:mov     ecx=iy$1:1004 (prio 8442)";
        let inp = NextIn {
            route: "rewriter_shape".into(),
            full_name: "t1.cpp.full".into(),
            order_firsts: vec![("region 3".into(), tie.into())],
            order_moves: vec!["region 3 move:4>5".into()],
            ..Default::default()
        };
        let l = next_step_lines(&inp).join("\n");
        assert!(l.contains("STOP: a tie.") && !l.contains("move:4>5."), "{}", l);
        // priorities are printed in hex
        assert!(is_reload_tie(&tie.replace("8442", "90e0")));
        // other priorities, or a statement's own value: a real order lead
        assert!(!is_reload_tie(&tie.replace("(prio 8442), the original", "(prio 9000), the original")));
        assert!(!is_reload_tie("ours issues 1:mov eax=t3:1004 (prio 9), the game 2:mov ecx=t4:1004 (prio 9)"));
    }

    fn col(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    /// the table's matchers on one synthetic pair; returns the IDs that fire
    fn fired(g: &[&str], o: &[&str], facts: &[&str]) -> Vec<String> {
        let (g, o) = (col(g), col(o));
        let rep = c2route::build_route_report(&g, &o);
        let offs: Vec<u32> = (0..g.len() as u32).map(|i| i * 4).collect();
        let (rows, notes) = load_symptoms(None);
        assert!(notes.is_empty(), "{:?}", notes);
        let (leads, _, _) = symptom_hits(&g, &o, &offs, &rep, &rows, &col(facts));
        leads.iter().map(|l| l.what.split("(sym:").nth(1).unwrap().split(')').next().unwrap().to_string()).collect()
    }

    #[test]
    fn symptom_table_rows_are_honest_and_load() {
        assert!(!honest("copy the parameter into a local, padding"));
        assert!(!honest("add a Dummy use"));
        for w in ["a filler array", "mark it restrict", "own copy of the header", "a local that always holds x", "(void)x", "#pragma optimize", "char pad[8]", "edit the header"] {
            assert!(!honest(w), "{}", w);
        }
        assert!(honest("read the bit into a named bool"));
        let (rows, notes) = load_symptoms(None);
        assert!(notes.is_empty(), "{:?}", notes);
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["flagbit", "nulltest", "rettail", "cmovflip", "vslot8", "foldload", "nullarm", "armdup", "globalfold", "pointcopy", "loopdir", "reload", "regflat", "orderflat", "walls"]);
        assert!(rows.iter().all(|r| honest(&format!("{} {} {} {}", r.symptom, r.edit, r.evidence, r.when_not))));
        assert!(rows[2].edit.contains("ONLY when the local can hold a different value"));
        // a short row and a trick row are skipped with a note; a missing file falls back to the built-in table
        let (r, n) = parse_symptoms("| sym:a | b | c |\n| sym:x | s | add a dummy use | e | |\n| sym:ok | s | e | v | |\n");
        assert_eq!(r.len(), 1);
        assert!(n[0].contains("line 1: 3 cells") && n[1].contains("sym:x"), "{:?}", n);
        let (r, n) = load_symptoms(Some("no such file.md"));
        assert_eq!(r.len(), ids.len());
        assert!(n[0].starts_with("warning: symptom table no such file.md"), "{:?}", n);
    }

    #[test]
    fn unit_flags_from_pack_or_proven_sets() {
        let d = std::env::temp_dir().join(format!("f4pred_uflags_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("f4check")).unwrap();
        std::fs::create_dir_all(d.join("w")).unwrap();
        std::fs::write(d.join("f4check").join("pdb_unit_sets.json"), r#"{"sets":[["/O2","/GF","/MD","/GS-","/fp:fast","/GR"]],"runs":[["0x141c00000","0x141cfffff",0]]}"#).unwrap();
        std::fs::write(d.join("w").join("pack.json"), r#"{"address":"0x141c030d0","flags":["/O2","/GS-","/MD","/GR"]}"#).unwrap();
        let full = d.join("w").join("t1.cpp.full");
        let u = unit_flags(&full, None).unwrap();
        assert_eq!(u, ["/O2", "/GF", "/MD", "/GS-", "/fp:fast", "/GR"]);
        assert!(!same_flags(&u, "/O2,/GS-,/MD,/GR"));
        assert!(same_flags(&u, "/GS-,/O2,/GF,/MD,/fp:fast,/GR,/compiler:vs2012"));
        assert!(same_flags(&u, "C:/Program Files/Git/O2,C:/Program Files/Git/GF,/MD,/GS-, /fp:fast,/GR"));
        // no --flags: the unit's flags, and a note because the pack's own flags (f4check's default) differ
        let full_s = full.to_string_lossy().into_owned();
        let (f, note) = default_flags_and_note(Some(&full_s), None);
        assert_eq!(f, "/O2,/GF,/MD,/GS-,/fp:fast,/GR");
        assert!(note.as_deref().map_or(false, |n| n.contains("the pack's flags are /O2,/GS-,/MD,/GR")), "{:?}", note);
        // the pack's flags equal the unit's: no note
        std::fs::write(d.join("w").join("pack.json"), r#"{"address":"0x141c030d0","flags":["/GS-","/O2","/GF","/MD","/fp:fast","/GR"]}"#).unwrap();
        assert_eq!(default_flags_and_note(Some(&full_s), None).1, None);
        // the pack's own pdb.unit_flags win, -X spelled as /X, /EHs /EHc folded, /GR added
        std::fs::write(d.join("w").join("pack.json"), r#"{"address":"0x141c030d0","pdb":{"unit_flags":"-O2 -GF -EHs -EHc -MD -GS- -fp:fast"}}"#).unwrap();
        assert_eq!(unit_flags(&full, None).unwrap(), ["/O2", "/GF", "/MD", "/GS-", "/fp:fast", "/EHsc", "/GR"]);
        // outside every run and no pdb field: nothing to say
        std::fs::write(d.join("w").join("pack.json"), r#"{"address":"0x140001000"}"#).unwrap();
        assert!(unit_flags(&full, None).is_none());
        // nothing known: the built-in default, no note
        assert_eq!(default_flags_and_note(Some(&full_s), None), ("/O2,/GS-,/MD,/GR".to_string(), None));
        assert_eq!(default_flags_and_note(None, None), ("/O2,/GS-,/MD,/GR".to_string(), None));
        // a copy with no f4check folder above it finds the files beside F4CHECK_INDEX
        let lone = std::env::temp_dir().join(format!("f4pred_lone_{}", std::process::id()));
        std::fs::create_dir_all(&lone).unwrap();
        std::env::set_var("F4CHECK_INDEX", d.join("f4check").join("function_index.json"));
        let found = f4check_file(&[lone.join("x.full").as_path()], "pdb_unit_sets.json");
        std::env::remove_var("F4CHECK_INDEX");
        assert_eq!(found, Some(d.join("f4check").join("pdb_unit_sets.json")));
        let _ = std::fs::remove_dir_all(&lone);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn one_line_order_and_a_named_block_pair_are_not_stops() {
        // round 1 F1b (0x1405ab070 W225 t1): the flat region's two nodes both come from t1.cpp:115
        let f = "first difference at position 0: the scheduler issues 3:mov     r9=t185:1008 (prio 85c2), the original 1:mov     [rsi=apActionData$1: (prio 520) [ours 3=t1.cpp:115 (1 places), game's 1=t1.cpp:115 (1 places)]";
        assert_eq!(same_line(f).as_deref(), Some("t1.cpp:115"));
        assert_eq!(same_line("first difference at position 0: [ours 2=v1.cpp:32 (1 places), game's 4=v1.cpp:33 (1 places)]"), None);
        let stop = |id: &str| Lead { rank: 8, what: format!("Stop (sym:{}): the stage finds nothing [..].", id), try_: "STOP: stop here".into() };
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), symptoms: vec![stop("orderflat")], order_firsts: vec![("region 6".into(), f.into())],
            order_one_line: vec!["t1.cpp:115".into()], ..Default::default() }).join("\n");
        assert!(!out.contains("Stop (sym:orderflat)") && out.contains("Flat order, not a stop (sym:orderflat): one source line (t1.cpp:115)"), "{}", out);
        assert!(out.contains("both come from one source line (t1.cpp:115): no statement move splits them. If that line calls an inline helper"), "{}", out);
        // round 14 W273 (0x1424c93a0) region 1: both nodes on line 32, and the swap of lines 31 and 32 MATCHed: an
        // untried swap keeps "NOT a stop yet" and is named in the Order lead (watcher B, round 2)
        let w = "first difference at position 0: [ours 2=v1.cpp:32 (1 places), game's 1=v1.cpp:32 (1 places)]";
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), symptoms: vec![stop("orderflat")], order_firsts: vec![("region 1".into(), w.into())],
            order_one_line: vec!["v1.cpp:32".into()], order_swaps: vec!["region 1: lines 31 and 32".into()], ..Default::default() }).join("\n");
        assert!(out.contains("NOT a stop yet: first try the statement swap(s) region 1: lines 31 and 32") && !out.contains("Flat order, not a stop (sym:orderflat): one source line"), "{}", out);
        assert!(out.contains("but a swap with a neighbour line can still change what the front end emits first: try lines 31 and 32 first"), "{}", out);
        // round 1 C4 (0x141b6efc0 W306 t9): block prio names the pair, so the flat what-if is not a stop yet
        let bp = "block prio: gap 1851 (pStart is processed first); pStart needs to be processed after pCur to get rsi";
        let out = next_step_lines(&NextIn { route: "regalloc_only".into(), symptoms: vec![stop("regflat")], block_pair: Some(bp.into()), ..Default::default() }).join("\n");
        assert!(!out.contains("Stop (sym:regflat)") && out.contains("Flat what-if, not a stop yet (sym:regflat): block prio names the pair and the way: gap 1851 (pStart is processed first); pStart needs to be processed after pCur to get rsi."), "{}", out);
        let what_if = "what-if: no rank change gives pStart rsi: stop register tries here; the cause is the shape, a callee body or a wall.".to_string();
        let out = next_step_lines(&NextIn { route: "regalloc_only".into(), block_pair: Some(bp.into()), regwhy: Some(("9 candidates".into(), vec![what_if])), ..Default::default() }).join("\n");
        assert!(!out.contains("stop register tries here") && out.contains("no rank change gives pStart rsi: one rank alone moves nothing (see the Flat what-if lead)"), "{}", out);
        // without the pair line the STOP stays
        let out = next_step_lines(&NextIn { route: "regalloc_only".into(), symptoms: vec![stop("regflat")], ..Default::default() }).join("\n");
        assert!(out.contains("Stop (sym:regflat)"), "{}", out);
    }

    #[test]
    fn a_far_holder_flat_what_if_is_not_a_stop() {
        // round 2 E1 (watcher B X22): no pair line, but the what-if ranked against holders far from the diff
        let stop = Lead { rank: 8, what: "Stop (sym:regflat): the regwhy what-if finds no rank change [..].".into(), try_: "STOP: stop register tries here".into() };
        let what_if = "what-if: no rank change gives t229 r8: stop register tries here; the cause is the shape, a callee body or a wall.".to_string();
        let out = next_step_lines(&NextIn { route: "regalloc_only".into(), symptoms: vec![stop], reg_far: true, regwhy: Some(("16 candidates".into(), vec![what_if])), ..Default::default() }).join("\n");
        assert!(!out.contains("Stop (sym:regflat)") && !out.contains("STOP") && out.contains("Flat what-if on a far holder, not a stop (sym:regflat)"), "{}", out);
        assert!(!out.contains("stop register tries here") && out.contains("no rank change gives t229 r8: ranked only against far holders, not a stop"), "{}", out);
    }

    #[test]
    fn a_big_piece_with_the_same_ops_keeps_an_instructions_lead() {
        // round 2 L1 (W276): no op differs once the cut end is judged right, but a block sits elsewhere
        let w = "+0xda..+0xdc (19: game 2 rows, ours 21)";
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), worst: Some(w.into()), hot: vec!["t30.cpp:59 (21 rows)".into()], ..Default::default() }).join("
");
        assert!(out.contains("1. Instructions: the same kinds on both sides, placed differently; worst piece +0xda..+0xdc (19: game 2 rows, ours 21)."), "{}", out);
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), worst: Some("+0x12..+0x12 (2: game 1 rows, ours 1)".into()), ..Default::default() }).join("
");
        assert!(!out.contains("Instructions:"), "{}", out);
        // round 2 E4: a call differs: not "the same kinds"
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), worst: Some(w.into()), extra_ops: vec!["callx1".into()], ..Default::default() }).join("\n");
        assert!(out.contains("Instructions: the same kinds on both sides apart from the calls (missing in ours none; extra in ours callx1), placed differently;"), "{}", out);
    }

    #[test]
    fn calls_lead_names_the_one_side_callees_and_says_inlining_is_outside() {
        // round 1 F3b (0x140d9f8b0 t5): "missing in ours callx4" named no callee and had no inline notice
        let d = std::env::temp_dir().join(format!("f4pred_ocalls_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let full = d.join("t5.cpp.full");
        std::fs::write(&full, "  +0x0032  call FUN_141b10fc0                       | call ??1BSTArrayBase@@IEAA@XZ\n\
            ! +0x09b5  test rdi, rdi                            | call ??1?$BSTArray@UX@@@@QEAA@XZ\n\
            ! +0x09d7  call FUN_14249c4f0                       | \n\
            ! +0x0a17  call FUN_141b114b0                       | \n\
            ! +0x0a24  call FUN_141b10fc0                       | \n\
            ! +0x0a30  call FUN_141b10fc0                       | \n\
            ! +0x0a40  call FUN_140000001                       | call ?A@@YAXXZ\n\
            ! +0x0a50  call FUN_140000001                       | call ?B@@YAXXZ\n\
            ! +0x0a60  call FUN_140000001                       | \n").unwrap();
        std::fs::write(d.join("real.json"), r#"{"callee_names": {"FUN_141b114b0": "BSTArray::Free"}}"#).unwrap();
        let (g, o) = call_names(c2route::one_side_calls(&full), &c2route::game_call_rows(&full), &d.join("real.json"));
        let _ = std::fs::remove_dir_all(&d);
        // round 2 E2: our name is marked as ours; a FUN_x paired with two of our names stays FUN_x
        assert_eq!(g, ["FUN_14249c4f0", "BSTArray::Free (FUN_141b114b0)", "??1BSTArrayBase@@IEAA@XZ (FUN_141b10fc0, our name at the other call) x2", "FUN_140000001"]);
        assert_eq!(o, ["??1?$BSTArray@UX@@@@QEAA@XZ"]);
        let out = next_step_lines(&NextIn { route: "rewriter_shape".into(), missing_ops: vec!["callx3".into()], call_names: (g, o), one_side_block: true, extra_ops: vec!["movx1".into()], ..Default::default() }).join("\n");
        assert!(out.contains("Calls: missing in ours callx3; extra in ours none. Rows with a call on one side only: game FUN_14249c4f0, BSTArray::Free (FUN_141b114b0), ??1BSTArrayBase@@IEAA@XZ (FUN_141b10fc0, our name at the other call) x2, FUN_140000001; ours ??1?$BSTArray@UX@@@@QEAA@XZ."), "{}", out);
        assert!(out.contains("or a call ours folds away). Inlining is outside f4pred's model: cl decides it by size, depth and budget."), "{}", out);
        assert!(out.contains("A piece of 16+ rows is on one side only: Inlining is outside f4pred's model"), "{}", out);
    }

    #[test]
    fn a_match_says_its_call_names_are_not_compared() {
        // round 1 C3 (0x141b22df0 t15): the code bytes matched, f4check did not (LayerFreed's access)
        let d = std::env::temp_dir().join(format!("f4pred_mcalls_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let full = d.join("t15.cpp.full");
        std::fs::write(&full, "  +0x0080  mov ecx, ebx                              | mov ecx, ebx\n\
            \x20 +0x0083  call FUN_141b21d70                       | call ?LayerFreed@BSInputEnableManager@@QEAAXI@Z\n\
            \x20 +0x00b7  call FUN_141b0f2e0                       | call ?Deallocate@MemoryManager@@QEAAXPEAX_N@Z\n").unwrap();
        std::fs::write(d.join("real.json"), r#"{"callee_names": {"FUN_141b21d70": "BSInputEnableManager::LayerFreed"}}"#).unwrap();
        std::fs::write(d.join("standin.json"), r#"{"callees": []}"#).unwrap();
        let calls = c2route::game_call_rows(&full);
        let (n, none) = (named_calls(&calls, &d.join("real.json")), named_calls(&calls, &d.join("standin.json")));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((n, none), (2, 0));
        let v = next_step_lines(&NextIn { route: "match".into(), match_calls: n, ..Default::default() });
        assert_eq!(v.len(), 2, "{:?}", v);
        assert!(v[1].starts_with("note: the code bytes match; the 2 call names are masked here. f4check also compares"), "{:?}", v);
    }

    #[test]
    fn rettail_skips_loop_counters_and_names_a_tail_jump() {
        let run = |g: &[&str], o: &[&str]| { let (g, o) = (col(g), col(o)); sym_rettail(&g, &o, &c2route::build_route_report(&g, &o)) };
        // round 1 F5b (0x140e137f0): the game's `xor edi, edi` is the loop's counter (inc / cmp imm), not a return zero
        let g = ["push rdi", "xor bpl, bpl", "xor edi, edi", "mov rbx, qword ptr [rsi]", "or bpl, dl", "inc edi", "add rsi, 8", "cmp edi, 4", "jb +0x20", "movzx eax, bpl", "pop rdi", "ret"];
        let o = ["push rdi", "xor bpl, bpl", "mov esi, 4", "mov rbx, qword ptr [rdi]", "or bpl, dl", "add rdi, 8", "dec rsi", "jne +0x23", "movzx eax, bpl", "pop rdi", "ret"];
        assert_eq!(run(&g, &o), None);
        // a zero kept for the return still counts
        let g2 = ["push rbx", "xor ebx, ebx", "call <target>", "mov eax, ebx", "pop rbx", "ret"];
        assert_eq!(run(&g2, &["push rbx", "call <target>", "xor eax, eax", "pop rbx", "ret"]).as_deref(), Some("a zero held in a saved register: game 1, ours 0"));
        // the game's last call made as a jump
        let t = run(&["push rbx", "sub rsp, 0x20", "mov rbx, rcx", "add rsp, 0x20", "pop rbx", "jmp <target>"], &["push rbx", "sub rsp, 0x20", "mov rbx, rcx", "call <target>", "add rsp, 0x20", "pop rbx", "ret"]);
        assert!(t.as_deref().map_or(false, |t| t.starts_with("the game ends with a tail jump (`jmp`")), "{:?}", t);
        // round 1 F5a (0x1418b0780): the .full's game column stops at `pop rdi` (its `ret` row missing): not judged
        assert_eq!(run(&["push rdi", "mov rbx, rcx", "pop rdi"], &["push rdi", "mov rbx, rcx", "pop rdi", "ret"]), None);
    }

    #[test]
    fn base_index_flips_are_an_operand_order_lead() {
        // round 1 F2 (0x1417e0b10 t1): sib_flips=2 in the route line, no lead
        let out = next_step_lines(&NextIn { route: "rewriter_loop".into(), sib_flips: vec!["+0x12e".into(), "+0x154".into()], ..Default::default() }).join("
");
        assert!(out.contains("1. Operand order: 2 [base+index] flip(s) at +0x12e, +0x154 (which register is the base): cl sorts the add folded into the address (SU, then the symbols' key hash), not the text order; the [2/4] sort count does not see these."), "{}", out);
        assert!(out.contains("try: do NOT swap the operands: cl sorts them itself."), "{}", out);
    }

    #[test]
    fn loopdir_names_a_loop_counted_the_other_way() {
        // round 1 F5b (0x140e137f0 t1, its real rows and offsets): the game `inc edi` .. `cmp edi, 4` / `jb`, ours
        // `dec rsi` / `jne`; round 2 E3: both jumps go back to one loop head (ours 3 bytes later, as its `je` rows say)
        let body = |p: &str, lea: &str, cnt: &str, j: &str| -> Vec<String> {
            col(&["sub rsp, 0x20", "xor bpl, bpl", lea, cnt, &format!("mov rbx, qword ptr [{}]", p), "test rbx, rbx", j, "mov rax, qword ptr [rbx]", "mov rcx, rbx",
                "call qword ptr [rax + 0xb0]", "cmp qword ptr [rbx + 0x28], 0", j, "mov ecx, eax", "mov edx, 1", "shl dl, cl", "or bpl, dl"])
        };
        let tail = col(&["mov rbx, qword ptr [rsp + 0x30]", "movzx eax, bpl", "add rsp, 0x20", "pop rdi", "ret"]);
        let mut g = body("rsi", "lea rsi, [rcx + 0x3c8]", "xor edi, edi", "je +0x47");
        g.extend(col(&["inc edi", "add rsi, 8", "cmp edi, 4", "jb +0x20"]).into_iter().chain(tail.clone()));
        let mut o = body("rdi", "lea rdi, [rcx + 0x3c8]", "mov esi, 4", "je +0x4a");
        o.extend(col(&["add rdi, 8", "dec rsi", "jne +0x23"]).into_iter().chain(tail.clone()));
        let offs: Vec<u32> = vec![0x10, 0x14, 0x17, 0x1e, 0x20, 0x23, 0x26, 0x28, 0x2b, 0x2e, 0x34, 0x39, 0x3b, 0x3d, 0x42, 0x44, 0x47, 0x49, 0x4d, 0x50, 0x52, 0x5c, 0x65, 0x69, 0x6a];
        let our_offs: Vec<u32> = vec![0x10, 0x14, 0x17, 0x1e, 0x23, 0x26, 0x29, 0x2b, 0x2e, 0x31, 0x37, 0x3c, 0x3e, 0x40, 0x45, 0x47, 0x4a, 0x4e, 0x51, 0x53, 0x5d, 0x66, 0x6a, 0x6b];
        let v = sym_loopdir(&g, &o, &offs, &c2route::pieces(&g, &o)).unwrap();
        assert_eq!(v, "at +0x47 the game counts up (`inc edi` .. `cmp edi, 4` / `jb +0x20`) where ours counts down to zero (`dec rsi` / `jne +0x23`)");
        assert!(sym_loopdir(&o, &g, &our_offs, &c2route::pieces(&o, &g)).unwrap().contains("the game counts down to zero (`dec rsi` / `jne +0x23`) where ours counts up"));
        // both count the same way: nothing
        assert!(sym_loopdir(&g, &g, &offs, &c2route::pieces(&g, &g)).is_none());
        let (rows, _) = load_symptoms(None);
        let (leads, _, _) = symptom_hits(&g, &o, &offs, &c2route::build_route_report(&g, &o), &rows, &[]);
        assert!(leads.iter().any(|l| l.what.contains("(sym:loopdir)")));
        // round 2 E3: ours' jump closes another loop (its head is `mov edx, 1`, not the game's head): nothing
        let mut o2 = o.clone();
        *o2.iter_mut().find(|r| r.starts_with("jne ")).unwrap() = "jne +0x40".into();
        assert!(sym_loopdir(&g, &o2, &offs, &c2route::pieces(&g, &o2)).is_none());
        // one side counts both ways in that piece (a nested loop): not one loop turned around
        let mut o3 = o.clone();
        let k = o3.iter().position(|r| r == "add rdi, 8").unwrap();
        o3.splice(k..k, col(&["inc r9", "cmp r9, 4", "jb +0x23"]));
        assert!(sym_loopdir(&g, &o3, &offs, &c2route::pieces(&g, &o3)).is_none());
    }

    #[test]
    fn cmovflip_says_when_its_piece_sets_the_return_value() {
        // round 1 C1 (0x1408c8080 t1): `ja` / `jbe` at a piece that sets al: the win was the return shape
        let tail = ["xor al, al", "movaps xmm6, xmmword ptr [rsp + 0x40]", "add rsp, 0x58", "ret"];
        let head = ["movss dword ptr [r8], xmm3", "jb +0x135", "comiss xmm3, dword ptr [rip]"];
        let g = col(&head.iter().chain(&["ja +0x135", "mov al, 1", "jmp +0x137"]).chain(&tail).copied().collect::<Vec<_>>());
        let o = col(&head.iter().chain(&["jbe +0xac"]).chain(&tail).copied().collect::<Vec<_>>());
        let offs: Vec<u32> = (0..g.len() as u32).map(|i| i * 4).collect();
        let v = sym_cmovflip(&g, &o, &offs, &c2route::pieces(&g, &o)).unwrap();
        assert!(v.ends_with("; this piece sets the return value: the return shape (where each `return` sits) may decide it (see sym:rettail's edit)"), "{}", v);
        // a select piece with no return-register constant: no such note
        let g = col(&["cmp eax, ecx", "cmovne ebx, edx", "mov ecx, ebx", "ret"]);
        let o = col(&["cmp eax, ecx", "cmove ebx, edx", "mov ecx, ebx", "ret"]);
        let v = sym_cmovflip(&g, &o, &offs, &c2route::pieces(&g, &o)).unwrap();
        assert!(!v.contains("return value"), "{}", v);
    }

    #[test]
    fn symptom_matchers_fire_on_their_shapes() {
        fn mk<'a>(mid: &[&'a str]) -> Vec<&'a str> {
            let (head, tail) = (["push rbx", "sub rsp, 0x20", "mov rbx, rcx", "call <target>"], ["mov eax, 1", "add rsp, 0x20", "pop rbx", "ret"]);
            head.iter().chain(mid.iter()).chain(tail.iter()).copied().collect()
        }
        // flagbit: the game shifts and tests one bit, ours tests the bit with bt
        let f = fired(&mk(&["mov rcx, qword ptr [rbx + 8]", "shr rcx, 0xe", "test cl, 1", "je +0x40"]), &mk(&["mov rcx, qword ptr [rbx + 8]", "bt rcx, 0xe", "jae +0x40"]), &[]);
        assert_eq!(f, ["flagbit"]);
        // nulltest: ours tests the pointer once more before the release
        let g = mk(&["mov rcx, qword ptr [rbx + 0x10]", "test rcx, rcx", "je +0x30", "lock dec dword ptr [rcx + 8]", "mov edx, 2"]);
        let o = mk(&["mov rcx, qword ptr [rbx + 0x10]", "test rcx, rcx", "je +0x30", "mov rdx, qword ptr [rbx + 0x10]", "test rdx, rdx", "je +0x30", "lock dec dword ptr [rdx + 8]"]);
        assert_eq!(fired(&g, &o, &[]), ["nulltest"]);
        // rettail: one more ret in ours
        let o = mk(&["test eax, eax", "je +0x30", "mov eax, 2", "ret", "mov edx, 3"]);
        assert_eq!(fired(&mk(&["test eax, eax", "je +0x30", "mov eax, 2", "mov edx, 3"]), &o, &[]), ["rettail"]);
        // cmovflip: the same select with the opposite condition at a piece edge
        assert_eq!(fired(&mk(&["xor edx, edx", "cmp eax, ecx", "cmovne eax, edx"]), &mk(&["xor edx, edx", "cmp ecx, eax", "cmove eax, edx"]), &[]), ["cmovflip"]);
        // vslot8: the same virtual call, slot 8 apart
        assert_eq!(fired(&mk(&["mov rax, qword ptr [rbx]", "call qword ptr [rax + 0x90]"]), &mk(&["mov rax, qword ptr [rbx]", "call qword ptr [rax + 0x98]"]), &[]), ["vslot8"]);
        // the stop rows read the stage lines; identical columns fire nothing
        let same = mk(&["nop"]);
        assert!(fired(&same, &same, &[]).is_empty());
        let f = fired(&mk(&["mov eax, 2"]), &mk(&["mov eax, 3"]), &["constant X (game Y): ... the game reads it again at each use (a global)", "what-if: no rank change gives t5 rbx: stop register tries here"]);
        assert_eq!(f, ["reload", "regflat"]);
        let f = fired(&mk(&["mov eax, 2"]), &mk(&["mov eax, 3"]), &["order region 4: no DAG change of this size explains the game's order"]);
        assert_eq!(f, ["orderflat"]);
        // foldload: the game loads the field first and compares two registers, ours compares with memory
        let g = mk(&["mov rdx, qword ptr [rbx + 0x18]", "cmp rcx, rdx", "jne +0x40"]);
        assert_eq!(fired(&g, &mk(&["cmp rcx, qword ptr [rbx + 0x18]", "jne +0x40"]), &[]), ["foldload"]);
        // not on a spill reload, nor on another field
        let g = mk(&["mov rdx, qword ptr [rsp + 0x18]", "cmp rcx, rdx", "jne +0x40"]);
        assert!(fired(&g, &mk(&["cmp rcx, qword ptr [rbx + 0x18]", "jne +0x40"]), &[]).is_empty());
        let g = mk(&["mov rdx, qword ptr [rbx + 0x20]", "cmp rcx, rdx", "jne +0x40"]);
        assert!(fired(&g, &mk(&["cmp rcx, qword ptr [rbx + 0x18]", "jne +0x40"]), &[]).is_empty());
    }

    #[test]
    fn save_restore_rows_are_not_source_moves() {
        let saves: HashSet<String> = ["3".to_string()].into_iter().collect();
        assert!(save_move(&["3", "1"], &saves), "a restore paired with a source row is no statement move");
        assert!(!save_move(&["2", "1"], &saves) && !save_move(&[], &saves));
        assert!(save_restore_row("1 ht 25 ns 4 S        1320  _emov   [rsp:1008+168]@6:1008 <- rbp:1008 rsp:1008  @+0x5e"));
        assert!(save_restore_row("5 ht 21 ns 3 S         ea0  _emovdqa [rsp:1008+64]@6:c010 <- xmm6:c010 rsp:1008  @+0x7c"));
        assert!(save_restore_row("1 ht  2 ns 1 LC       8442  _emov   r13:1008 <- [rsp:1008+96]@6:1008 rsp:1008  @+0x290"));
        assert!(!save_restore_row("6 ht 26 ns 1 LC       8742  _movzxw eax=t589:1004 <- [rbx=self$1:1008+264]@7:2002 rbx=self$1:1008  @+0x57"));
        assert!(!save_restore_row("10 ht  9 ns 1 L        8520  mov     rdi=base$1:1008 <- [rbx=self$1:1008+224]@7:1008 rbx=self$1:1008  @+0x6b"));
        // round 2 L5: a store to the stack is a prologue save, a load from it a restore
        assert!(prologue_save_row("1 ht 25 ns 4 S        1320  _emov   [rsp:1008+168]@6:1008 <- rbp:1008 rsp:1008  @+0x5e"));
        assert!(!prologue_save_row("1 ht  2 ns 1 LC       8442  _emov   r13:1008 <- [rsp:1008+96]@6:1008 rsp:1008  @+0x290"));
        let l = next_step_lines(&NextIn { route: "rewriter_shape".into(), order_dropped: 3, order_dropped_saves: 2, ..Default::default() }).join("\n");
        assert!(l.contains("(1 order moves on save/restore rows dropped: their order follows what else sits in the exit block") && l.contains("(2 order moves on prologue save rows dropped: prologue saves follow which registers the body uses, not a statement move)"), "{}", l);
    }

    #[test]
    fn node_names_and_list_declarations() {
        assert_eq!(node_names("  1 ht  2 ns 1 LC  8442  movaps  xmm9=isIntB$1:c010 <- $S1$1:c010 t12:1004 ovLeaf$2:c010 isIntB$1"), vec!["isIntB", "ovLeaf"]);
        assert_eq!(conv::decl_lines("    hkVector4fComparison ovInt, ovLeaf;\n    f(a, ovLeaf);\n    const X& ovLeaf = y;\n", "ovLeaf"), vec![1, 3]);
    }

    #[test]
    fn split_why_names_the_later_view_and_the_flip() {
        let src = "struct A {\n    __forceinline Cmp overlaps(const Node& n) const {\n        Cmp r;\n        r.setAnd(x, y);\n        return r;\n    }\n};\nvoid f(const A& aabb, const Node& node, Vec bits, Vec zero) {\n    Cmp isInt = bits.compareEqualS32(zero);\n    Cmp ov = aabb.overlaps(node);\n    Cmp ovInt, ovLeaf;\n    ovInt.setAnd(ov, isInt);\n    ovLeaf.setAndNot(ov, isInt);\n}\n";
        let m: BTreeSet<char> = ['M'].into_iter().collect();
        let v: BTreeSet<char> = ['V'].into_iter().collect();
        let w = split_why(src, &m);
        assert!(w[1].contains("line 12-13") && w[1].contains("ours copies isInt (M"), "{:?}", w);
        assert!(w[1].contains("NRVO") && w[1].contains("declare-then-assign ov"), "{:?}", w);
        assert!(w.last().unwrap().starts_with("warning: flipping a split"));
        assert!(split_why(src, &v)[0].contains("no setAnd/setAndNot pair"));
        // declare-then-assign ov: both views at the split, the left argument (ov) is copied
        let dta = src.replace("Cmp ov = aabb.overlaps(node);", "Cmp ov;\n    ov = aabb.overlaps(node);");
        let w = split_why(&dta, &v);
        assert!(w[1].contains("ours copies ov (V") && w[1].contains("declared, then assigned"), "{:?}", w);
        assert!(split_why(src, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn r12_symptom_rows_fire_on_their_shapes() {
        fn mk<'a>(mid: &[&'a str]) -> Vec<&'a str> {
            let (head, tail) = (["push rbx", "sub rsp, 0x20", "mov rbx, rcx", "call <target>"], ["mov eax, 1", "add rsp, 0x20", "pop rbx", "ret"]);
            head.iter().chain(mid.iter()).chain(tail.iter()).copied().collect()
        }
        // flagbit, wide mask (0x1403eff60): the game tests one byte, ours a dword mask
        let g = mk(&["test rbx, rbx", "je +0x40", "test byte ptr [rbx + 0x17f], 1", "je +0x40"]);
        assert_eq!(fired(&g, &mk(&["test rbx, rbx", "je +0x40", "test dword ptr [rbx + 0x17c], 0x1000000", "je +0x40"]), &[]), ["flagbit"]);
        // nullarm (0x1403eff60): the game joins a null arm before the test, ours jumps past it
        let g = mk(&["test al, al", "je +0x30", "mov rbx, qword ptr [rsi + 0xe0]", "jmp +0x34", "mov rbx, r14", "test rbx, rbx", "je +0x40"]);
        assert_eq!(fired(&g, &mk(&["test al, al", "je +0x38", "mov rbx, qword ptr [rsi + 0xe0]", "test rbx, rbx", "je +0x40"]), &[]), ["nullarm"]);
        assert!(fired(&g, &mk(&["test al, al", "je +0x30", "mov rbx, qword ptr [rsi + 0xe0]", "jmp +0x34", "mov rbx, r15", "test rbx, rbx", "je +0x40"]), &[]).is_empty());
        // armdup (0x141253a80): the game branches with a store in each arm, ours selects with cmov
        let g = mk(&["comiss xmm1, xmm0", "jbe +0x50", "lea rax, [rbp - 0x28]", "mov qword ptr [rsp + 0x20], rax", "jmp +0x58", "mov qword ptr [rsp + 0x20], r12", "call <target>"]);
        assert_eq!(fired(&g, &mk(&["comiss xmm1, xmm0", "lea rax, [rbp - 0x28]", "cmovbe rax, r12", "mov qword ptr [rsp + 0x20], rax", "call <target>"]), &[]), ["armdup"]);
        // globalfold (0x141253a80): the game computes 1.0 - a global at run time, ours loads the folded literal
        let g = mk(&["movss xmm10, dword ptr [rip -> DAT_1]", "movss xmm0, dword ptr [rip -> DAT_2]", "movaps xmm1, xmm10", "subss xmm1, xmm0", "movss dword ptr [rbx + 4], xmm1"]);
        assert_eq!(fired(&g, &mk(&["movss xmm1, dword ptr [rip]", "movss dword ptr [rbx + 4], xmm1"]), &[]), ["globalfold"]);
        // pointcopy (0x141253a80): ours copies a point through rax-style registers (8 + 4 bytes), the game in xmm
        let g = mk(&["movss xmm8, dword ptr [rsp + 0x60]", "movss xmm9, dword ptr [rsp + 0x64]", "movss xmm10, dword ptr [rsp + 0x68]", "movss dword ptr [rsp + 0x40], xmm8"]);
        let o = ["mov r13, qword ptr [rsp + 0x60]", "mov ebx, dword ptr [rsp + 0x68]", "mov qword ptr [rsp + 0x40], r13", "mov dword ptr [rsp + 0x48], ebx"];
        assert_eq!(fired(&g, &mk(&o), &[]), ["pointcopy"]);
        assert!(fired(&mk(&o), &mk(&o), &[]).is_empty());
    }

    #[test]
    fn filler_lines_flag_unnamed_byte_arrays_only() {
        let src = "struct A {\n    char pad_0028[0xCC];\n    uint8_t unk08[4];\n    float fillColor[3];\n    int reserved[2]; // reserved\n    // char pad[4];\n    /* char gap[8];\n       char spare[2]; */\n    char m_name[16];\n    char _padding[3];\n};\n";
        let f = filler_lines(src);
        assert_eq!(f.iter().map(|l| l.split(':').next().unwrap()).collect::<Vec<_>>(), ["line 2", "line 3", "line 5", "line 10"], "{:?}", f);
        assert_eq!(f[0], "line 2: char pad_0028[0xCC];");
        assert!(filler_lines("struct B { float x, y, z; char name[8]; };").is_empty());
        // round 2 X21 (C4, 0x141b6efc0): __restrict / noalias in code, not in comments
        let src = "void f(float* __restrict a,\n  int* b); // no __restrict here\n/* __declspec(noalias) */ int g();\n__declspec( noalias ) void h();\n__declspec(restrict) void* k();\nint __restrict__x; int my__restrict;\n";
        assert_eq!(restrict_lines(src), [1, 4, 5]);
    }

    #[test]
    fn second_body_marks_are_found() {
        // round 1 F10: a carried second body was never checked or warned
        let src = "// @f4-second-body 0x141B10F40\nvoid A::f() {}\n//@f4-second-body   0x1425643b0 (DivideBy2)\n// @f4-second-body 0x141b10f40\n// @f4-second-body <address>\n";
        assert_eq!(super::second_body_marks(src), ["141b10f40", "1425643b0"]);
        assert!(super::second_body_marks("void f();").is_empty());
    }

    #[test]
    fn real_pack_note_compares_the_stand_in_with_the_claim() {
        let d = std::env::temp_dir().join(format!("f4pred_realpack_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for s in ["claims/offline/0x140000010", "claims/clm_a", "claims/clm_b"] {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        let stand_in = d.join("claims/offline/0x140000010/pack.json");
        std::fs::write(&stand_in, r#"{"address": "0x140000010", "flags": ["/O2", "/GF", "/fp:fast", "/GR"]}"#).unwrap();
        std::fs::write(d.join("claims/clm_b/pack.json"), r#"{"address": "0x140000020", "flags": ["/O2"]}"#).unwrap();
        std::fs::write(d.join("claims/clm_a/pack.json"), "\u{feff}{\"address\": \"0x140000010\", \"flags\": [\"/O2\", \"/EHsc\", \"/GR\"]}").unwrap();
        let n = real_pack_note(&stand_in, None, "/O2,/GF,/fp:fast,/GR");
        // round 14: the real pack given as --pack itself, run without its /EHsc: one line, no lead
        std::fs::write(d.join("claims/clm_a/pack.json"), r#"{"address": "0x140000010", "flags": ["/O2", "/EHsc", "/GR"], "accept_also": [["/Ox", "/EHsc", "/GR"]]}"#).unwrap();
        let real_itself = real_pack_note(&d.join("claims/clm_a/pack.json"), None, "/O2,/GR");
        let real_ok = real_pack_note(&d.join("claims/clm_a/pack.json"), None, "/Ox,/EHsc,/GR");
        std::fs::write(d.join("claims/clm_a/pack.json"), r#"{"address": "0x140000010", "flags": ["/GR", "/fp:fast", "/GF", "/O2"]}"#).unwrap();
        let same = real_pack_note(&stand_in, None, "");
        std::fs::remove_file(d.join("claims/clm_a/pack.json")).unwrap();
        let none = real_pack_note(&stand_in, None, "");
        let _ = std::fs::remove_dir_all(&d);
        assert!(n.0 && n.1.contains("clm_a") && n.1.contains("has /O2,/EHsc,/GR;"), "{:?}", n);
        assert!(n.1.contains("only in the real pack: /EHsc; only in the stand-in: /GF /fp:fast"), "{:?}", n);
        assert!(!real_itself.0 && real_itself.1.contains("(accepted too: /Ox,/EHsc,/GR); this run uses /O2,/GR (only in the real pack: /EHsc; only in this run: none)"), "{:?}", real_itself);
        assert!(!real_ok.0 && real_ok.1.ends_with("this run's flags /Ox,/EHsc,/GR are one of its sets."), "{:?}", real_ok);
        assert!(!same.0 && same.1.starts_with("Flags: the real claim pack ("), "{:?}", same);
        assert!(!none.0 && none.1.starts_with("Flags: no real claim pack for 0x140000010 under "), "{:?}", none);
    }

    #[test]
    fn decorated_of_reads_the_claim_packs_pdb_text() {
        let stand_in: serde_json::Value = serde_json::from_str(r#"{"decorated": "?f@C@@QEAAXXZ"}"#).unwrap();
        let claim: serde_json::Value = serde_json::from_str(r#"{"pdb": "{'name': 'LuaFunction<void>::operator()<int>', 'decorated': '??$?RH@?$LuaFunction@X@@QEAAXH@Z', 'declaration': 'void f'}"}"#).unwrap();
        assert_eq!(decorated_of(&stand_in).as_deref(), Some("?f@C@@QEAAXXZ"));
        assert_eq!(decorated_of(&claim).as_deref(), Some("??$?RH@?$LuaFunction@X@@QEAAXH@Z"));
        assert_eq!(decorated_of(&serde_json::json!({"pdb": "{'name': 'x'}"})), None);
    }

    #[test]
    fn exception_frame_on_one_side_leads_the_frame() {
        let g = col(&["mov qword ptr [rsp + 8], rbx", "push rdi", "sub rsp, 0x20", "mov rbx, qword ptr [rcx]", "ret"]);
        let o = col(&["push rdi", "sub rsp, 0x40", "mov qword ptr [rsp + 0x20], 0xfffffffffffffffe", "mov rbx, qword ptr [rcx]", "ret"]);
        assert_eq!((c2route::eh_state_row(&g), c2route::eh_state_row(&o)), (None, Some(2)));
        let inp = NextIn {
            frames: (Some(0x20), Some(0x40)),
            eh_note: Some("ours stores the unwind state of a C++ exception frame (`mov qword ptr [rsp + 0x20], 0xfffffffffffffffe`) and the game does not".into()),
            gap_names: vec!["ours-only slot [rsp + 0x60] = `this$` (a spill)".into()],
            ..Default::default()
        };
        let l = next_step_lines(&inp).join("\n");
        assert!(l.contains("Exception frame: ours stores the unwind state") && l.contains("(frame game 0x20, ours 0x40)") && l.contains("without /EHsc"), "{}", l);
        assert!(!l.contains("Our names there") && !l.contains("Frame: the game's frame"), "{}", l);
    }

    #[test]
    fn gap_names_name_the_local_or_spill_in_the_slot() {
        let s = |b: &str, v: i64| (b.to_string(), v);
        let gap = vec![
            (s("rbp", -8), "ours-only slot [rbp - 0x8]".to_string()),
            (s("rbp", 0x28), "ours uses [rbp + 0x28] on the rows of the game-only slot [rbp + 0x20]".to_string()),
            (s("rsp", 0x70), "ours-only slot [rsp + 0x70]".to_string()),
        ];
        let uses = vec![
            ("pcollidedActor$".to_string(), s("rbp", -8), -8, -121),
            ("half$1$".to_string(), s("rbp", 0x28), 0x28, 0),
            ("pcollidedActor$".to_string(), s("rbp", -8), -8, -121),
        ];
        assert_eq!(gap_names_of(&gap, &uses), [
            "ours-only slot [rbp - 0x8] = `pcollidedActor` (a local)",
            "ours uses [rbp + 0x28] on the rows of the game-only slot [rbp + 0x20] = `half$1` (a spill)",
        ]);
    }

    #[test]
    fn shape_hints_pick_won_moves_that_fit_the_diff() {
        let d = std::env::temp_dir().join(format!("f4pred_hints_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("0x140f44b50").join("w1")).unwrap();
        let full = d.join("0x140f44b50").join("w1").join("t1.cpp.full");
        std::fs::write(&full, "").unwrap();
        std::fs::write(d.join("r8_tricks.txt"), "# header\n\
            2026-12-08 11:23 | W256 | 0x140f44b50 | smart pointer copy that starts empty | verdict legal\n\
            2026-12-08 11:12 | W254 | 0x1403eff60 | flag bits read through bool accessors | legal (reasoned accessors)\n\
            2026-12-07 10:00 | 0x141000000 | W1 | smart pointer: named local for the refcount copy starts empty (nullptr), rows 94->74 | LEGAL\n\
            2026-12-07 10:01 | 0x141000001 | W2 | release through a local | BANNED (rule)\n\
            2026-12-07 10:02 | 0x141000002 | W3 | null start for the cast result | legal\n").unwrap();
        let g = col(&["xor ebx, ebx", "mov rcx, qword ptr [rax + 0x28]", "test rcx, rcx", "lock inc dword ptr [rcx + 0x10]", "test rcx, rcx", "ret"]);
        let o = col(&["mov rcx, qword ptr [rax + 0x28]", "test rcx, rcx", "lock inc dword ptr [rcx + 0x10]", "ret"]);
        let rep = c2route::build_route_report(&g, &o);
        let h = shape_hints(&g, &o, &rep, &full, None, &[]);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(h.len(), 2, "{:?}", h);
        assert!(h[0].starts_with("H1. smart pointer: named local for the refcount copy starts empty (nullptr), rows 94->74 | LEGAL (0x141000000) [r8_tricks.txt:4]"), "{:?}", h);
        assert!(h[0].contains("fits: a zero kept in a saved register (game 1, ours 0") && h[0].contains("a ref-count block"), "{:?}", h);
        assert!(h[1].starts_with("H2. null start for the cast result"), "{:?}", h);
    }
}
