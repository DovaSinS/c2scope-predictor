//! r11's self-checks on round 14's own files (testdata/, copied from a local workspace's claims\offline, read only there).
//! One test per item; each names the try and what round 14 found. The ncolsim model needs the repository's
//! tools/c2builds (found above the exe or the current folder, or C2_ROOT).

#![cfg(test)]

use std::path::{Path, PathBuf};

fn td(n: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(n)
}

fn rec(n: &str) -> ncolsim::data::Rec {
    assert!(c2core::repo_root().is_some(), "the ncolsim model needs tools/c2builds: run from the c2scope tree or set C2_ROOT");
    let mut r = ncolsim::data::load(&[td(n).display().to_string()]).into_iter().next().expect("one function in the export");
    let mut c = r.cands.take().unwrap_or_default();
    ncolsim::model::uniq_names(&mut c);
    r.clone_for_sim(Some(c), None)
}

fn norm(t: &str) -> String {
    t.trim_start_matches('\u{feff}').replace("\r\n", "\n").lines().map(str::trim_end).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n")
}

fn prio_of(r: &ncolsim::data::Rec, n: &str) -> i64 {
    let c = r.cands.as_deref().unwrap().iter().find(|c| c.name == n).unwrap();
    ncolsim::model::prio(c, r.state.as_ref()).unwrap()
}

/// Item 1 on r14_W269\t64.cpp: the per-block sums, the two edits W274 found by hand, and their rewrite = W274's t73
#[test]
fn item1_block_prio_finds_w274s_two_edits() {
    let r = rec("W269_t64.ncol.json");
    let src = std::fs::read_to_string(td("W269_t64.cpp")).unwrap();
    let lines = crate::blockprio::report(&r, "s25", "t307", "rsi", &src, "FUN_14290f2f0");
    let all = lines.join("\n");
    assert!(all.contains("s25 156 = b2 +80 (1 use, live 13)") && all.contains("t307 169 = b2 +160 (2 uses, live 13)"), "{}", all);
    let pair = lines.iter().find(|l| l.starts_with("block edit pair")).unwrap_or_else(|| panic!("no flipping pair: {}", all));
    assert!(pair.contains("declare `keys` next to the loop") && pair.contains("read `count` again inside the if block"), "{}", pair);
    assert!(pair.contains("156/169 -> each alone 148/153 -> both 140/137"), "{}", pair);
    // the model's single edits against the real compiles: t43 (keys pointer in the block) and t74 (count read in the
    // block) are W274's tries; their exports give 153 / 148 for the 32-bit / 64-bit hole, as the model predicts
    let (t43, t74) = (rec("W274_t43.ncol.json"), rec("W274_t74.ncol.json"));
    assert_eq!((prio_of(&t43, "t307"), prio_of(&t43, "s24")), (153, 148));
    assert_eq!((prio_of(&t74, "t310"), prio_of(&t74, "s25")), (153, 148));
    // the rewrite --try writes is W274's t73 (MATCH), up to the byte-order mark and blank lines
    let rw = crate::blockprio::flipping_rewrites(&r, "s25", "t307", "rsi", &src, "FUN_14290f2f0");
    assert_eq!(rw.len(), 1, "{:?}", rw.iter().map(|x| &x.0).collect::<Vec<_>>());
    let mut t = src.clone();
    for w in &rw[0].1 {
        t = crate::blockprio::apply(&t, w).expect("rewrite applies");
    }
    assert_eq!(norm(&t), norm(&std::fs::read_to_string(td("W274_t73.cpp")).unwrap()));
}

/// Item 2 on r14_W275\t38.cpp: the bucket what-if finds the list change W277 matched with (a one-member struct,
/// borderline): printed as a model term only, never as an edit
#[test]
fn item2_bucket_whatif_gives_the_one_member_struct_hint() {
    let r = rec("W275_t38.ncol.json");
    let full: Vec<String> = std::fs::read_to_string(td("W275_t38.cpp.full")).unwrap().lines().map(String::from).collect();
    let rot = crate::bucket::rotation(&full);
    let v: Vec<(&str, &str)> = rot.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    assert_eq!(v, [("rbx", "rdi"), ("rdi", "rsi"), ("rsi", "rbx")]);
    let lines = crate::bucket::report(&r, &rot, 10);
    let hit = lines.iter().find(|l| l.contains("`bucket:pItems$1=1` gives every rotated value its game register")).unwrap_or_else(|| panic!("{:#?}", lines));
    assert!(hit.starts_with("model term (bucket what-if)") && hit.contains("NOT an edit to make") && hit.contains("kLock rdi") && hit.contains("kContext rsi"), "{}", hit);
    // model only (user 2026-12-09): no line advises a wrap, unwrap or struct
    assert!(lines.iter().all(|l| !l.contains("wrap `") && !l.contains("one-member struct") && !l.contains("Check with --vs")), "{:#?}", lines);
    // `=global` keeps the class: the same registers as before (W277's note)
    let g = ncolsim::why::predict(&r, &["bucket:pItems$1=global".to_string()], None).unwrap();
    let b = ncolsim::why::predict(&r, &[], None).unwrap();
    assert_eq!(g.got, b.got);
}

/// Item 12: 0x141974c90 (W263 t2) is flagged; W276's block after the ret, reached by an earlier jump, is not
#[test]
fn item12_wrong_entry_size() {
    assert_eq!(crate::c2route::second_entry(&crate::c2route::full_rows(&td("W263_t2.cpp.full"))), Some((0x80, 0x7e)));
    assert_eq!(crate::c2route::second_entry(&crate::c2route::full_rows(&td("W276_t30.cpp.full"))), None);
    assert_eq!(crate::c2route::second_entry(&crate::c2route::full_rows(&td("W269_t64.cpp.full"))), None);
}

/// Item 7: W266's 0x60 vs 0x70 frame is the 16-byte job temp, not a slot in the argument zone
#[test]
fn item7_temp_size_names_the_job_temp() {
    let rows = crate::c2route::full_rows(&td("W266_t0a.cpp.full"));
    let l = crate::c2route::temp_size_lines(&rows, (Some(0x70), Some(0x60)));
    assert_eq!(l.len(), 1, "{:?}", l);
    assert!(l[0].contains("[rsp + 0x58]") && l[0].contains("24 bytes in the game and 8 in ours"), "{}", l[0]);
}

/// Items 9 and 4 on 0x1424c93a0 (W273 v1): the order STOP becomes a swap to try, and the swap is W273's k2 (MATCH)
#[test]
fn item9_orderflat_is_not_a_stop_before_the_swap() {
    let v1 = std::fs::read_to_string(td("W273_v1.cpp")).unwrap().replace("\r\n", "\n");
    let s = crate::autotry::swaps_around(&v1, 32);
    assert_eq!(s.len(), 1);
    assert_eq!(norm(&s[0].1), norm(&std::fs::read_to_string(td("W273_k2.cpp")).unwrap()));
    let inp = crate::doctor::NextIn {
        route: "rewriter_shape".into(),
        symptoms: vec![crate::doctor::Lead { rank: 8, what: "Stop (sym:orderflat): the order stage finds no DAG change [..].".into(), try_: "STOP: after 2-3 flat statement orders, stop".into() }],
        order_firsts: vec![("region 1".into(), "first difference at position 0: [ours 2=v1.cpp:32 (1 places)]".into())],
        order_swaps: vec!["region 1: lines 31 and 32".into()],
        ..Default::default()
    };
    let out = crate::doctor::next_step_lines(&inp).join("\n");
    assert!(!out.contains("Stop (sym:orderflat)") && out.contains("Flat order (sym:orderflat)") && out.contains("NOT a stop yet: first try the statement swap(s) region 1: lines 31 and 32"), "{}", out);
}

/// Item 10: f4pred's other JSON files given to ncolsim
#[test]
fn item10_ncolsim_inputs() {
    let d = std::env::temp_dir().join(format!("f4pred_r11_i10_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("alone")).unwrap();
    std::fs::copy(td("W269_t64.keys.json"), d.join("t64.keys.json")).unwrap();
    std::fs::copy(td("W269_t64.ncol.json"), d.join("t64.ncol.json")).unwrap();
    std::fs::copy(td("W269_t64.keys.json"), d.join("alone").join("t64.keys.json")).unwrap();
    let a = |p: PathBuf| vec!["prio".to_string(), p.display().to_string()];
    let (args, notes, _) = crate::c2route::ncol_inputs(&a(d.join("t64.keys.json"))).unwrap();
    assert!(args[1].ends_with("t64.ncol.json") && notes[0].contains("keys export"), "{:?} {:?}", args, notes);
    let e = crate::c2route::ncol_inputs(&a(d.join("alone").join("t64.keys.json"))).unwrap_err();
    assert!(e.contains("keys export") && e.contains(".ncol.json"), "{}", e);
    // a byte-order mark (PowerShell's Out-File) is removed
    let mut b = vec![0xef, 0xbb, 0xbf];
    b.extend(std::fs::read(td("W269_t64.ncol.json")).unwrap());
    std::fs::write(d.join("bom.ncol.json"), b).unwrap();
    let (args, _, tmp) = crate::c2route::ncol_inputs(&a(d.join("bom.ncol.json"))).unwrap();
    assert!(!std::fs::read(&args[1]).unwrap().starts_with(&[0xef]));
    tmp.iter().for_each(|t| { let _ = std::fs::remove_file(t); });
    let _ = std::fs::remove_dir_all(&d);
}

/// Item 11: a MATCH on f4check's no-EH retry with the /EHsc diff in the .full
#[test]
fn item11_fallback_match_repairs_the_full() {
    let d = std::env::temp_dir().join(format!("f4pred_r11_i11_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let full = d.join("t3.cpp.full");
    std::fs::copy(td("W269_t64.cpp.full"), &full).unwrap();
    let log = d.join("log.txt");
    std::fs::write(&log, "NO MATCH\n").unwrap();
    assert_eq!(crate::c2route::repair_fallback_match(&log, &full.display().to_string()), "");
    std::fs::write(&log, "MATCH  (under /O2 /GS- /MD /GR)\nf4check ...\n").unwrap();
    let note = crate::c2route::repair_fallback_match(&log, &full.display().to_string());
    assert!(note.contains("MATCH  (under /O2 /GS- /MD /GR)"), "{}", note);
    let t = std::fs::read_to_string(&full).unwrap();
    assert_eq!(t.lines().filter(|l| l.starts_with('!')).count(), 0);
    let (g, m) = crate::c2route::load_full_columns(&full).unwrap();
    assert_eq!(g, m);
    assert!(std::fs::read_to_string(d.join("t3.cpp.full.primary")).unwrap().lines().filter(|l| l.starts_with('!')).count() > 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// Item 8: only legal-marked tricks lines (round 14's own lines)
#[test]
fn item8_tricks_lines_must_be_marked_legal() {
    use crate::doctor::legal_marked;
    assert!(legal_marked("2026-12-08 13:33 | 0x14290f2f0 | W274 | read the count back inside the if block (..): 11 -> 0 rows (MATCH) | legal (natural code)"));
    assert!(legal_marked("2026-12-08 13:09 | 0x1424c93a0 | W273 | private empty class BSNavmeshMath (no shared header) | LEGAL (Q5 flag) | needed for the decorated name"));
    assert!(!legal_marked("2026-12-08 13:37 | 0x140191c10 | W277 | clear cursor held in a one-member struct (..) (22 rows -> MATCH) | borderline-legal (Q14-tagged shape, real"));
    assert!(!legal_marked("2026-12-08 13:39 | 0x140191c10 | W277 | inline body of BSNonReentrantSpinLock::Lock | BORDERLINE-LEGAL (inlined code) | MATCH.cpp lines 103,118"));
    assert!(!legal_marked("2026-12-08 13:09 | W271 | 0x14175f640 | DIAG ONLY: const hknpMotion* __restrict local -> 4 rows | NOT ALLOWED (restrict not in decorated name) - needs a ruling"));
    assert!(!legal_marked("2026-12-08 12:52 | W270 | 0x142604eb0 | read the SDK instance global into two locals | borderline (Q14 note on the second read)"));
}

/// Item 5: an unquoted path with spaces split into words, and a bare checker name beside the source
#[test]
fn item5_check_paths_with_spaces() {
    let d = std::env::temp_dir().join(format!("f4pred r11 i5 {}", std::process::id())).join("my projects");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let chk = d.join("check.cmd");
    std::fs::write(&chk, "@echo off\n").unwrap();
    let cpp = d.join("t1.cpp");
    std::fs::write(&cpp, "int f(){return 1;}\n").unwrap();
    // `--check C:\my projects\check.cmd {cpp} {full}` as PowerShell / cmd hand it over
    let mut argv: Vec<String> = vec!["--check".into()];
    argv.extend(chk.display().to_string().split(' ').map(String::from));
    argv.extend(["{cpp}".to_string(), "{full}".to_string(), "--jobs".to_string(), "4".to_string()]);
    let (v, j) = crate::c2route::join_check_words(&argv, 1);
    assert_eq!(v, format!("{} {{cpp}} {{full}}", chk.display()));
    assert_eq!(argv[j + 1], "--jobs");
    let (prog, args) = crate::c2route::check_argv(&v, &cpp.display().to_string(), "t1.cpp.full").unwrap();
    assert_eq!(std::fs::canonicalize(&prog).unwrap(), std::fs::canonicalize(&chk).unwrap());
    assert!(args[0].ends_with("t1.cpp") && args[1].ends_with("t1.cpp.full"), "{:?}", args);
    // PowerShell 5.1's escaped quotes, and a bare name found beside the source
    assert!(crate::c2route::check_argv(&format!("\\\"{}\\\" {{cpp}} {{full}}", chk.display()), &cpp.display().to_string(), "x.full").is_ok());
    let (p2, _) = crate::c2route::check_argv("check.cmd {cpp} {full}", &cpp.display().to_string(), "x.full").unwrap();
    assert_eq!(std::fs::canonicalize(&p2).unwrap(), std::fs::canonicalize(&chk).unwrap());
    // not a file anywhere: the shell gets the line, as in r10 (an alias, a builtin)
    assert!(crate::c2route::check_argv("nothere.bat {cpp} {full}", &cpp.display().to_string(), "x.full").unwrap_err().is_none());
    // shell syntax keeps r10's shell route (watcher: `$HOME/..`, `~/chk.sh`, `2>&1`, `>log`, `;`, `%VAR%`, `call`)
    for l in ["$HOME/chk.sh {cpp} {full}", "~/chk.sh {cpp} {full}", "chk.sh {cpp} {full} 2>&1", "chk.sh {cpp} {full} >log.txt",
              "chk.sh {cpp} {full}; echo done", "%P14%\\f4.bat {cpp} {full}", "call x.bat {cpp} {full}"] {
        assert!(crate::c2route::uses_shell(l), "{}", l);
        assert!(crate::c2route::check_argv(l, &cpp.display().to_string(), "x.full").unwrap_err().is_none(), "{}", l);
    }
    assert!(!crate::c2route::uses_shell("\"C:\\my projects\\demo\\chk.bat\" {cpp} {full}"));
    assert!(!crate::c2route::uses_shell("python3 x.py {cpp} {full} --flags /O2,/GS-"));
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}

// ------------------------------------------------------------------ fixes after the watcher's review

/// Item 3 against f4check's real behaviour: a MATCH writes no .full (`--full-diff` is written on NO MATCH only), so
/// the sweep must count "MATCH printed, no .full" as 0 rows. The /EHsc sets give W264's real /EHsc diff (54 rows).
#[test]
fn item3_sweep_picks_no_eh_when_the_checker_writes_no_full_on_match() {
    let d = std::env::temp_dir().join(format!("f4pred_r11_i3_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let eh = d.join("ehsc_diff.txt");
    std::fs::copy(td("W264_t3.cpp.full"), &eh).unwrap();
    let src = d.join("t3.cpp");
    std::fs::write(&src, "int f(){return 0;}\n").unwrap();
    let pj = d.join("pack.json");
    std::fs::write(&pj, r#"{"address": "0x141a439f0", "flags": ["/O2", "/GS-", "/MD", "/EHsc", "/GR"],
        "accept_also": [["/O2", "/GS", "/MD", "/EHsc", "/GR"], ["/Ox", "/GS-", "/MD", "/EHsc", "/GR"]]}"#).unwrap();
    // a checker that behaves like f4check.py: NO MATCH writes the diff, MATCH writes nothing
    #[cfg(unix)]
    let chk = {
        let p = d.join("chk.sh");
        std::fs::write(&p, format!("#!/bin/sh\ncase \"$*\" in *EHsc*) cp '{}' \"$2\"; echo 'NO MATCH'; exit 1;; esac\necho 'MATCH  (under '\"$4\"')'\nexit 0\n", eh.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(windows)]
    let chk = {
        let p = d.join("chk.cmd");
        std::fs::write(&p, format!("@echo off\r\necho %* | findstr /c:\"EHsc\" >nul && (copy /y \"{}\" %2 >nul & echo NO MATCH & exit /b 1)\r\necho MATCH  (under %4)\r\nexit /b 0\r\n", eh.display())).unwrap();
        p
    };
    let check = format!("\"{}\" {{cpp}} {{full}} --flags {{flags}}", chk.display());
    let (lines, best) = crate::sweep::sweep_lines(&src, &pj, None, Some(&check), 2);
    let text = lines.join("\n");
    let (label, flags, rows) = best.unwrap_or_else(|| panic!("no best set:\n{}", text));
    assert_eq!(rows, 0, "{}", text);
    assert!(label.contains("no-EH") && !flags.iter().any(|f| f == "/EHsc"), "{} {:?}\n{}", label, flags, text);
    assert!(label.starts_with("pack no-EH"), "the tie goes to the set closest to the pack's own\n{}", text);
    assert!(text.contains("S1  pack") && text.contains("rows 54"), "the /EHsc set shows its real diff\n{}", text);
    assert!(!text.contains("no .full (does not build"), "{}", text);
    let _ = std::fs::remove_dir_all(&d);
}

/// Item 11 / 3: MATCH with no new .full: the listing is rebuilt from the stale .full or a sibling, else a marker.
#[test]
fn match_without_a_new_full_is_written_as_a_match() {
    let d = std::env::temp_dir().join(format!("f4pred_r11_mf_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let log = d.join("log.txt");
    std::fs::write(&log, "MATCH\nf4check 2026-12-06.4\n").unwrap();
    // nothing to copy from: the marker
    let lone = d.join("lone").join("t9.cpp.full");
    std::fs::create_dir_all(lone.parent().unwrap()).unwrap();
    let n = crate::c2route::repair_after_check(&log, &lone.display().to_string(), false);
    assert!(n.contains("wrote no new .full") && std::fs::read_to_string(&lone).unwrap().starts_with("# MATCH"), "{}", n);
    // a sibling of the same function: its game rows on both sides
    std::fs::copy(td("W264_t3.cpp.full"), d.join("t3.cpp.full")).unwrap();
    let f = d.join("t3.sweep2.full");
    let n = crate::c2route::repair_after_check(&log, &f.display().to_string(), false);
    assert!(n.contains("t3.cpp.full"), "{}", n);
    let (g, m) = crate::c2route::load_full_columns(&f).unwrap();
    assert!(!g.is_empty() && g == m);
    // NO MATCH / MATCH? never count
    std::fs::write(&log, "NO MATCH\n").unwrap();
    assert_eq!(crate::c2route::repair_after_check(&log, &d.join("x.full").display().to_string(), false), "");
    std::fs::write(&log, "MATCH? (bytes differ)\n").unwrap();
    assert_eq!(crate::c2route::repair_after_check(&log, &d.join("x.full").display().to_string(), false), "");
    let _ = std::fs::remove_dir_all(&d);
}

/// Item 4: statement moves only where the text shows they keep the meaning (the watcher's cases), and W273's swap
/// still goes through.
#[test]
fn item4_moves_refuse_calls_guards_aliases_and_macros() {
    use crate::autotry::move_line;
    let refused = [
        ("call by ref then read", "    int x = 0;\n    Init(x);\n    int y = x;\n", 2, 1),
        ("call then member read (implicit this)", "    Update();\n    int c = m_count;\n", 1, 0),
        ("scope guard vs member store", "    BSAutoLock guard(m_lock);\n    m_value = 1;\n", 1, 0),
        ("reference alias", "    int x = 1;\n    int& r = x;\n    r = 5;\n    int y = x;\n", 3, 2),
        ("store through ptr vs local read", "    int x = 1;\n    int* p = &x;\n    *p = 3;\n    int y = x;\n", 3, 2),
        ("macro statement", "    LOCK_SCOPE;\n    m_value = 1;\n", 1, 0),
        ("compound assign then read", "    total += a;\n    int t = total;\n", 1, 0),
        ("two calls", "    A();\n    B();\n", 1, 0),
        ("param store vs param read", "    *pOut = 1;\n    int y = pIn[0];\n", 1, 0),
    ];
    for (why, t, from, to) in refused {
        assert!(move_line(t, from, to).is_none(), "{} must not move", why);
    }
    // allowed: two private locals; pure math on values
    assert!(move_line("    int a = 1;\n    int b = 2;\n", 1, 0).is_some());
    assert!(move_line("    float r = sqrtf(d);\n    float inv = 1.0f / (2.0f * a);\n", 1, 0).is_some());
    let v1 = std::fs::read_to_string(td("W273_v1.cpp")).unwrap();
    let k2 = std::fs::read_to_string(td("W273_k2.cpp")).unwrap();
    let swapped = (1..v1.lines().count()).flat_map(|l| crate::autotry::swaps_around(&v1, l)).any(|(_, t)| crate::autotry::same_text(&t, &k2));
    assert!(swapped, "W273's k2 (the reciprocal before sqrtf) is still one of the swaps");
}

/// Item 4: earlier tries are never deleted; only `STEM.autoN.cpp` (N a number) counts as an automatic try.
#[test]
fn item4_existing_autos_are_read_not_deleted() {
    let d = std::env::temp_dir().join(format!("f4pred_r11_auto_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("v1.auto1.cpp"), "a\r\nb\r\n").unwrap();
    std::fs::write(d.join("v1.auto1.cpp.full"), "! +0x0000  x | y\n! +0x0002  x | y\n").unwrap();
    std::fs::write(d.join("v1.auto_mine.cpp"), "mine\n").unwrap();
    std::fs::write(d.join("v1.automatic_try.cpp"), "mine\n").unwrap();
    let a = crate::autotry::existing_autos(&d, "v1");
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].0, a[0].3), (1, Some(2)));
    assert!(crate::autotry::same_text(&a[0].2, "a\nb"));
    // the doctor code path no longer removes anything (source check: no remove_file next to the auto names)
    let src = include_str!("doctor.rs");
    let at = src.find("fn try_hint_files").unwrap();
    let body = &src[at..at + 3000];
    assert!(!body.contains("remove_file"), "try_hint_files must not delete files");
    assert!(d.join("v1.auto_mine.cpp").exists() && d.join("v1.automatic_try.cpp").exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Item 1: the block-edit rewrites keep the program's meaning or are not offered.
#[test]
fn item1_rewrites_keep_meaning_or_refuse() {
    use crate::blockprio::{apply, Rewrite};
    // only a plain member path moves: not an expression, not a call; not past a call or a write to the member
    let t = "    int* p = m_buf + 1;\n    x = p[2];\n    while (i < n)\n    {\n        p[i] = 0;\n    }\n";
    assert!(apply(t, &Rewrite::MoveDecl { from: 0, to: 2, name: "p".into(), init: "m_buf + 1".into() }).is_none());
    let tc = "    float* keys = GetKeys();\n    cost = keys[0];\n    while (i < n)\n    {\n        keys[i] = 0;\n    }\n";
    assert!(apply(tc, &Rewrite::MoveDecl { from: 0, to: 2, name: "keys".into(), init: "GetKeys()".into() }).is_none());
    let tm = "    float* keys = m_keys;\n    m_keys = other;\n    cost = keys[0];\n    while (i < n)\n    {\n        keys[i] = 0;\n    }\n";
    assert!(apply(tm, &Rewrite::MoveDecl { from: 0, to: 3, name: "keys".into(), init: "m_keys".into() }).is_none());
    let tf = "    float* keys = m_keys;\n    Refresh();\n    cost = keys[0];\n    while (i < n)\n    {\n        keys[i] = 0;\n    }\n";
    assert!(apply(tf, &Rewrite::MoveDecl { from: 0, to: 3, name: "keys".into(), init: "m_keys".into() }).is_none());
    let ok = "    float* keys = m_keys;\n    cost = keys[0];\n    while (i < n)\n    {\n        keys[i] = 0;\n    }\n";
    let r = apply(ok, &Rewrite::MoveDecl { from: 0, to: 2, name: "keys".into(), init: "m_keys".into() }).unwrap();
    assert!(r.contains("cost = m_keys[0];\n    float* keys = m_keys;\n    while"), "{}", r);
    // a pointer reassigned before the loop: refused
    let t3 = "    float* keys = m_keys;\n    keys = other;\n    while (i < n)\n    {\n        keys[i] = 0;\n    }\n";
    assert!(apply(t3, &Rewrite::MoveDecl { from: 0, to: 2, name: "keys".into(), init: "m_keys".into() }).is_none());
    // `m_count - 1` is not the member: refused; a use after the block: refused
    let t2 = "    int count = m_count - 1;\n    if (count != 0)\n    {\n        use(count);\n    }\n";
    assert!(apply(t2, &Rewrite::ReadInBlock { decl: 0, cond: 1, open: 2, name: "count".into(), ty: "int".into(), init: "m_count - 1".into(), member: "m_count".into() }).is_none());
    let t4 = "    int count = --m_count;\n    if (count != 0)\n    {\n        use(count);\n    }\n    use(count);\n";
    assert!(apply(t4, &Rewrite::ReadInBlock { decl: 0, cond: 1, open: 2, name: "count".into(), ty: "int".into(), init: "--m_count".into(), member: "m_count".into() }).is_none());
    // the W274 shape: allowed
    let t5 = "    int count = --m_count;\n    if (count != 0)\n    {\n        use(count);\n    }\n    return;\n";
    let r5 = apply(t5, &Rewrite::ReadInBlock { decl: 0, cond: 1, open: 2, name: "count".into(), ty: "int".into(), init: "--m_count".into(), member: "m_count".into() }).unwrap();
    assert!(r5.contains("if (--m_count != 0)") && r5.contains("int count = m_count;"), "{}", r5);
}

/// Item 12: a switch's `jmp rax` dispatch is not the end of the function; a vtable tail call still is.
#[test]
fn item12_jump_table_is_not_a_second_function() {
    let w = |t: &str| { let p = std::env::temp_dir().join(format!("f4pred_se_{}_{}.full", std::process::id(), t.len())); std::fs::write(&p, t).unwrap(); let r = crate::c2route::full_rows(&p); let _ = std::fs::remove_file(&p); r };
    let sw = "  +0x0000  cmp ecx, 3                                | cmp ecx, 3\n  +0x0003  ja +0x08                                  | ja +0x08\n  +0x0005  jmp +0x0c                                 | jmp +0x0c\n  +0x0008  xor eax, eax                              | xor eax, eax\n  +0x000a  ret                                      | ret\n  +0x000c  lea rdx, [rip]                            | lea rdx, [rip]\n  +0x0013  movsxd rax, dword ptr [rdx + rcx*4]       | movsxd rax, dword ptr [rdx + rcx*4]\n  +0x0017  add rax, rdx                              | add rax, rdx\n  +0x001a  jmp rax                                   | jmp rax\n  +0x001c  int3                                      | int3\n  +0x0020  mov eax, 1                                | mov eax, 1\n  +0x0025  ret                                      | ret\n  +0x0026  mov eax, 2                                | mov eax, 2\n  +0x002b  ret                                      | ret\n";
    assert_eq!(crate::c2route::second_entry(&w(sw)), None);
    let g = crate::c2route::full_rows(&td("W263_t2.cpp.full"));
    assert_eq!(crate::c2route::second_entry(&g).map(|x| x.0), Some(0x80));
}

/// Item 8: only plain legal marks; a predict note on a try the tricks list calls borderline is flagged.
#[test]
fn item8_legal_mark_rejects_qualified_verdicts() {
    use crate::doctor::legal_marked;
    assert!(!legal_marked("2026-12-01 | 0x140001000 | W1 | x | legal but borderline"));
    assert!(!legal_marked("2026-12-01 | 0x140001000 | W1 | x | LEGAL / BORDERLINE"));
    assert!(!legal_marked("2026-12-01 | 0x141cea5f0 | W9 | x | LEGAL but source unknown (invented member functions)"));
    assert!(legal_marked("2026-12-01 | 0x140001000 | W1 | x | legal (natural code)"));
    // declared Q14 debt is legal; only the borderline form is not
    assert!(legal_marked("2026-12-01 | 0x141cea5f0 | W64 | x | LEGAL (Q14 shape)"));
    assert!(!legal_marked("2026-12-08 13:37 | 0x140191c10 | W277 | x | borderline-legal (Q14-tagged shape, real"));
}
