use crate::{c2route, conv, diagnose, predict};
use std::path::Path;

fn usage() -> i32 {
    eprintln!(
        "usage: f4pred doctor SRC.cpp --func F --full DIFF.full [--flags /O2,/GS-,/MD,/GR] [--include DIR] [--c2 17.00] [--offset +0x02ff] [--depth 1] [--trim] [--deep] [--no-cache] [--out BASE.pk]"
    );
    2
}

/// Run the integrated 4-stage decompilation triage pipeline:
/// 1. Route & diff triage (`c2route`)
/// 2. Trace, `.pk` pack & model check + grouped `copy_blame` (`conv` + `predict`)
/// 3. Fast local symbol-key shift screen (`predict search --local-only`)
/// 4. NColor register-allocator triage (`regwhy`)
pub fn run_doctor_cmd(argv: &[String]) -> i32 {
    let mut src: Option<String> = None;
    let mut func: Option<String> = None;
    let mut full_path: Option<String> = None;
    let mut flags = "/O2,/GS-,/MD,/GR".to_string();
    let mut c2_build = "17.00".to_string();
    let mut offset: Option<String> = None;
    let mut out_pk: Option<String> = None;
    let mut depth: i32 = 1;
    let mut trim = false;
    let mut deep = false;
    let mut no_cache = false;
    let mut raw_incs: Vec<String> = Vec::new();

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
                flags = argv[i].clone();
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
            "--depth" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred doctor: --depth needs an integer");
                    return 2;
                }
                depth = argv[i].parse::<i32>().unwrap_or(1).max(0);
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
            "--deep" => deep = true,
            "--no-cache" => no_cache = true,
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
    if rep.truncated_diff {
        eprintln!("warning: compiled side appears truncated (orig ends with ret, ours does not; tail missing_ops may be clipped)");
    }
    if !rep.missing_ops.is_empty() {
        eprintln!("missing_ops: {}", rep.missing_ops.join(" "));
    }
    if !rep.extra_ops.is_empty() {
        eprintln!("extra_ops: {}", rep.extra_ops.join(" "));
    }
    eprintln!("recommendation: {}", rep.recommendation);
    if let Some(ref off) = target_off {
        eprintln!(
            "target_diff_offset: {}{}",
            off,
            if offset.is_none() { " (auto-detected first non-reloc diff)" } else { "" }
        );
    }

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
    };
    let conv_out = match conv::convert_to_pk(&conv_args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("doctor [2/4]: conv failed: {}", e);
            return 1;
        }
    };
    eprintln!("conv: {}", conv_out.summary);
    if let Some(ref pk_out) = out_pk {
        if let Err(e) = std::fs::write(pk_out, conv_out.pk_text.as_bytes()) {
            eprintln!("doctor [2/4]: write {}: {}", pk_out, e);
            return 1;
        }
        eprintln!("wrote {}", pk_out);
    }

    let threads = std::thread::available_parallelism()
        .map(|n| (n.get() * 9 / 10).max(1))
        .unwrap_or(1);
    let pred = match predict::doctor_predict_pk_text(&conv_out.pk_text, depth.max(1), 15, threads) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("doctor [2/4]: predict failed: {}", e);
            return 1;
        }
    };

    // [3/4] Quick Local Key-Shift Screen
    eprintln!(
        "\n=== [3/4] Quick Local Key-Shift Screen (depth={}, --local-only) ===",
        depth
    );
    let mut improved_sel = false;
    let mut improved_copies = false;
    if depth == 0 {
        eprintln!("skipped (--depth 0)");
    } else {
        let mut helpful: Vec<&predict::PredictHit> = pred
            .hits
            .iter()
            .filter(|h| {
                h.sel_wrong < pred.sel_wrong
                    || h.sse_wrong < pred.sse_wrong
                    || (h.sel_wrong == pred.sel_wrong
                        && h.sse_wrong == pred.sse_wrong
                        && h.copies < pred.copies)
            })
            .collect();
        helpful.sort_by(|a, b| {
            a.sel_wrong
                .cmp(&b.sel_wrong)
                .then_with(|| a.sse_wrong.cmp(&b.sse_wrong))
                .then_with(|| a.copies.cmp(&b.copies))
        });
        if helpful.is_empty() {
            eprintln!(
                "verdict: no depth-{} local symbol-key shift improved sel_wrong ({}), sse_wrong ({}), or copies ({}) — skip key shifts and inspect the `copy_blame` C++ lines above.",
                depth, pred.sel_wrong, pred.sse_wrong, pred.copies
            );
        } else {
            for (idx, h) in helpful.iter().take(5).enumerate() {
                if h.sel_wrong < pred.sel_wrong || h.sse_wrong < pred.sse_wrong {
                    improved_sel = true;
                }
                if h.copies < pred.copies {
                    improved_copies = true;
                }
                let desc = if h.wheres.is_empty() {
                    h.edits.join(" ")
                } else {
                    format!("{} ({})", h.edits.join(" "), h.wheres.join(", "))
                };
                eprintln!(
                    "  hit#{}: sel_wrong={} (base {}), sse_wrong={} (base {}), copies={} (base {}, game {}) | {}",
                    idx + 1,
                    h.sel_wrong,
                    pred.sel_wrong,
                    h.sse_wrong,
                    pred.sse_wrong,
                    h.copies,
                    pred.copies,
                    pred.copies_game,
                    desc
                );
            }
            if !improved_sel && pred.sel_wrong > 0 {
                eprintln!(
                    "verdict: local key shifts reduced copies only (sel_wrong stays at {}) — wrong selects are C++ expression/helper shape, not key order.",
                    pred.sel_wrong
                );
            }
        }
    }

    // [4/4] Register Allocator Triage (regwhy)
    eprintln!("\n=== [4/4] Register Allocator Triage (regwhy) ===");
    let mut reg_args = vec![
        src_path,
        "--func".to_string(),
        func_name,
        "--full".to_string(),
        full,
        "--flags".to_string(),
        flags,
        "--c2".to_string(),
        c2_build,
    ];
    if let Some(ref off) = target_off {
        reg_args.push("--offset".to_string());
        reg_args.push(off.clone());
    }
    for dir in &raw_incs {
        reg_args.push("--include".to_string());
        reg_args.push(dir.clone());
    }
    if trim {
        reg_args.push("--trim".to_string());
    }
    if deep {
        reg_args.push("--deep".to_string());
    }
    if no_cache {
        reg_args.push("--no-cache".to_string());
    }
    let reg_rc = diagnose::run_regwhy_cmd(&reg_args);

    // Summary & Next Step
    eprintln!("\n=== Next Step ===");
    if pred.self_wrong != 0 || pred.isite_self != 0 {
        eprintln!(
            "model alignment warning: {} select(s) and {} SSE site(s) differed between model and listing; inspect conv/predict check output first.",
            pred.self_wrong, pred.isite_self
        );
    } else if rep.missing_ops.iter().any(|op| op.starts_with("callx")) && !rep.truncated_diff {
        eprintln!(
            "Fix missing/extra calls or inlining first (route={}, missing_ops={}).",
            rep.route,
            rep.missing_ops.join(" ")
        );
    } else if improved_sel {
        eprintln!("A local symbol-key shift improved wrong selects/SSE — test the top hit from [3/4] and recheck.");
    } else if pred.sel_wrong > 0 || pred.copies > pred.copies_game || pred.sse_wrong > 0 {
        eprintln!(
            "Key shifts cannot fix the remaining {} wrong select(s), {} wrong SSE site(s), or +{} extra select copies — focus on the `copy_blame` C++ lines in [2/4] and the register splits/spills in [4/4]{}.",
            pred.sel_wrong,
            pred.sse_wrong,
            (pred.copies - pred.copies_game).max(0),
            target_off
                .as_deref()
                .map(|o| format!(" around {}", o))
                .unwrap_or_default()
        );
    } else if improved_copies {
        eprintln!("Selects match cleanly; test the copy-reducing local key shift from [3/4] or inspect register splits in [4/4].");
    } else {
        eprintln!("Selects/SSEs match cleanly — inspect `regwhy` ([4/4]) and opcode/frame differences in `route` ([1/4]).");
    }

    if reg_rc != 0 {
        reg_rc
    } else {
        0
    }
}
