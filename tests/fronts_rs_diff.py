#!/usr/bin/env python3
"""Differential test of the compile front ends (cl 17.00 x64): tools/c2merges.py, loadcse.py, icount.py, lift.py and
feshape.py in pure Python (C2SCOPE_PY=1) against `c2scope merges|loadcse|icount|lift|feshape SRC ...` (the traced
compile in Rust, then the report): stdout, exit code and the --json files equal. Masked: the `# kept DIR` line (the
directories differ), heap addresses (hex words of 6-8 digits: a cached Python compile against a fresh one), on a
failed compile the blank line the pure-Python compile writes after each cl output line, a long icount `cand` line
past its first 128 characters; a lone cp1252 `§` byte in
Python's stdout is read as UTF-8 `§` (Python prints in the locale code page, Rust in UTF-8; a Python quirk, logged).
The --from reports themselves are tests/merges_rs_diff.py and tests/loadcse_rs_diff.py.

usage: python tests/fronts_rs_diff.py [--quick] [--bin C2SCOPE] [-v]"""
import json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
N = [0, 0]
KEPT = re.compile(r"^# kept .*$", re.M)
PTR = re.compile(r"\b(?:0x)?[0-9a-f]{6,8}\b")
CUT = re.compile(r"(?m)^(?=.{129})(   cand .{1,120}) .*$")


def run(cmd, env):
    r = subprocess.run(cmd, capture_output=True, env=env, cwd=HERE)
    out = re.sub(rb"(?<!\xc2)\xa7", b"\xc2\xa7", r.stdout.replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n"))
    out = out.decode("utf-8", "replace")
    out = PTR.sub("P", KEPT.sub("# kept K", out))
    # icount prints a candidate cut at 140 characters: a heap address of another length (the compiles differ) moves
    # the cut, so a long candidate line compares by its whole tokens in the first 128 characters
    out = CUT.sub(lambda m: m.group(1), out)
    # lift selfcheck: a failed row shows the child's last stderr line (a Python traceback's against Rust's message)
    out = re.sub(r"(?m)^(\S+ +failed: ).*$", r"\1E", out)
    return out, r.returncode, r.stderr.decode("utf-8", "replace")


def blocks(out):
    parts = re.split(r"(?m)^(?===)", out)
    return parts[0] + "".join(sorted(parts[1:]))


def case(name, py_cmd, rs_cmd, blank=False, jpair=None):
    py = run(py_cmd, dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00"))
    rs = run(rs_cmd, dict(os.environ, C2_BUILD="17.00"))
    if blank:     # the pure-Python compile writes cl's raw CRLF text in text mode: a blank line after each line
        py = (py[0].replace("\n\n", "\n"),) + py[1:]
    # cl 17.00 compiles functions on worker threads: the order of the functions in the log (and in a report of
    # several) differs between two compiles (Python's is cached), so the `== FUNC` blocks compare as a sorted list
    py, rs = [(blocks(x[0]),) + x[1:] for x in (py, rs)]
    same = py[:2] == rs[:2]
    if jpair:     # the --json reports
        js = [PTR.sub("P", json.dumps(json.load(open(f, encoding="utf-8")), sort_keys=True)) if os.path.exists(f) else None for f in jpair]
        for f in jpair:
            if os.path.exists(f):
                os.unlink(f)
        if js[0] != js[1] and VERBOSE:
            k = next((i for i, (x, y) in enumerate(zip(js[0] or "", js[1] or "")) if x != y), 0)
            print("    json differs at %d:\n    py ...%s\n    rs ...%s" % (k, (js[0] or "")[k - 200:k + 100], (js[1] or "")[k - 200:k + 100]))
        same = same and js[0] == js[1]
    N[0] += 1
    N[1] += same
    print("  %-6s %-90s (%d lines, rc %d)" % ("ok" if same else "DIFF", name[:90], py[0].count("\n"), py[1]), flush=True)
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(py[0].splitlines(), rs[0].splitlines(), "python", "rust", lineterm="", n=1))[:40]))
        print("    rc python %d rust %d\n    py stderr: %s\n    rs stderr: %s" % (py[1], rs[1], py[2][-300:], rs[2][-300:]))


def cases():
    out = [("symkeys.cpp", os.path.join(HERE, "tests", "data", "symkeys.cpp"), ["kinl", "dot", ""],
            ["/TP", "/O2", "/GS-", "/MD", "/EHsc", "/GR"])]
    f4_inc = os.path.join(F4WORK, "f4check", "include")
    offline = os.path.join(F4WORK, "claims", "offline")
    for label, src in (("0x14175bc90", "MATCH.cpp"), ("0x141ac3750", "MATCH.cpp"), ("0x140bd5f20", "MATCH.cpp")):
        s, pj = os.path.join(offline, label, src), os.path.join(offline, label, "pack.json")
        if os.path.isfile(s) and os.path.isfile(pj):
            p = json.load(open(pj))
            nm = p.get("name", "")
            out.append((label, s, ["" if nm.startswith("FUN_") else nm],
                        ["/TP"] + list(p.get("flags") or ["/O2", "/GS-", "/MD", "/EHsc", "/GR"]) + ["/I" + f4_inc]))
    return out


def main():
    quick = "--quick" in sys.argv
    py = sys.executable
    cm, lc = os.path.join(HERE, "tools", "c2merges.py"), os.path.join(HERE, "tools", "loadcse.py")
    keep = tempfile.mkdtemp(prefix="fronts_rs_diff")
    for label, src, funcs, cl in cases()[:2] if quick else cases():
        for k, f in enumerate(funcs):
            for extra in ([], ["--pairs", "--all"], ["--keep", os.path.join(keep, "m")]):
                if extra and k:
                    continue
                args = [src, "--func", f] + extra + ["--"] + cl
                case("merges %s %s %s" % (label, f, " ".join(extra[:2])), [py, cm] + args, [RS, "merges"] + args)
            for extra in ([], ["--all"], ["--keep", os.path.join(keep, "l")]):
                if extra and k:
                    continue
                if not f and extra == []:
                    continue        # loadcse without a function name: every function's passes (slow, same code)
                args = [src, "--func", f or "kinl"] + extra + ["--"] + cl
                case("loadcse %s %s %s" % (label, f, " ".join(extra[:1])), [py, lc] + args, [RS, "loadcse"] + args)
    # icount / lift / feshape (the cases of tests/icount_rs_diff.py, against the Rust front end directly)
    fe_cond = os.path.join(HERE, "tests", "data", "fe", "fe_cond.cpp")
    ic17 = os.path.join(HERE, "tests", "data", "icount17.cpp")
    fe, lf, ic = (os.path.join(HERE, "tools", x) for x in ("feshape.py", "lift.py", "icount.py"))
    for st in ("reader", "inlined"):
        for src, fn, cl in ((fe_cond, "fe_f", ["-O2"]), (fe_cond, "fe_f", ["-O2", "-DASSIGN_IN_COND"]), (ic17, "cse_ours", ["-O2"])):
            args = [src, "--func", fn, "--stage", st, "--"] + cl
            case("feshape %s %s %s" % (os.path.basename(src), st, " ".join(cl)), [py, fe] + args, [RS, "feshape"] + args)
    jp, jr = os.path.join(keep, "py.json"), os.path.join(keep, "rs.json")
    for extra in ([], ["--show"]):
        a0 = [ic17, "--func", "cse_ours"] + extra
        case("lift icount17 cse_ours %s" % " ".join(extra), [py, lf] + a0 + ["--json", jp, "--", "-O2"],
             [RS, "lift"] + a0 + ["--json", jr, "--", "-O2"], jpair=(jp, jr))
    lo2 = os.path.join(HERE, "tests", "data", "lift", "lift_o2.cpp")
    for fn in ("o2_fsel", "o2_sx", "o2_fcomip", "o2_vmem", "o2_cfp", "o2_bret", "o2_subsw", "o2_com")[:2 if quick else 8]:
        a0 = [lo2, "--func", fn, "--show", "--", "-O2"]
        case("lift lift_o2.cpp %s" % fn, [py, lf] + a0, [RS, "lift"] + a0)
    for pair in ("cse", "dom", "inv", "kill", "pre", "copy")[:2 if quick else 6]:
        a0 = [ic17, "--func", pair + "_ours", "--vs-func", pair + "_orig", "--show-il", "--show-passes"]
        case("icount icount17 %s" % pair, [py, ic] + a0 + ["--json", jp, "--", "-O2"],
             [RS, "icount"] + a0 + ["--json", jr, "--", "-O2"], jpair=(jp, jr))
    # --fine: a snapshot per GoptOptimizeBlock / GoptOptimizeLoop too
    for pair in ("cse", "inv")[:1 if quick else 2]:
        a0 = [ic17, "--func", pair + "_ours", "--vs-func", pair + "_orig", "--fine", "--show-passes"]
        case("icount icount17 %s --fine" % pair, [py, ic] + a0 + ["--json", jp, "--", "-O2"],
             [RS, "icount"] + a0 + ["--json", jr, "--", "-O2"], jpair=(jp, jr))
    inc = os.path.join(F4WORK, "f4check", "include")
    for tag, fn in (("0x1417f51f0", "recomputePatchDependencies"), ("0x141efbe50", "buildGeometryFromGeomSources")):
        pack = os.path.join(F4WORK, "claims", "offline", tag)
        if os.path.isfile(os.path.join(pack, "t1.cpp")) and os.path.isfile(os.path.join(pack, "orig.s")) and not quick:
            a0 = [os.path.join(pack, "t1.cpp"), "--func", fn, "--asm-vs", os.path.join(pack, "orig.s"), "--show-passes"]
            cl = ["--", "/O2", "/Oy-", "/GS-", "/I" + inc]
            case("icount pack %s" % tag, [py, ic] + a0 + ["--json", jp] + cl, [RS, "icount"] + a0 + ["--json", jr] + cl,
                 jpair=(jp, jr))
            case("icount pack %s --keep" % tag, [py, ic] + a0 + ["--keep", os.path.join(keep, "i")] + cl,
                 [RS, "icount"] + a0 + ["--keep", os.path.join(keep, "i")] + cl)
    # lift.py selfcheck: one lift per row (pure Python children against `c2scope lift`), the --out reports too
    rows = os.path.join(keep, "rows.jsonl")
    with open(rows, "w") as fp:
        for k, fn in enumerate(("o2_fsel", "o2_sx", "o2_cfp", "o2_com", "nosuch")[:2 if quick else 5]):
            fp.write(json.dumps(dict(id="r%d" % k, src=lo2, func=fn, c2="17.00", flags=["-O2"])) + "\n")
        fp.write(json.dumps(dict(src=ic17, func="cse_ours", c2="17.00", flags=["-O2"])) + "\n")    # no id
    for extra in ([], ["--out", "OUT"]):
        op, orr = os.path.join(keep, "scp"), os.path.join(keep, "scr")
        a0 = ["selfcheck", "--rows", rows, "--jobs", "3", "--top", "5"]
        case("lift selfcheck %s" % " ".join(extra[:1]), [py, lf] + a0 + [x.replace("OUT", op) for x in extra],
             [RS, "lift"] + a0 + [x.replace("OUT", orr) for x in extra])
        if extra:
            txt = lambda d: sorted(f for f in os.listdir(d) if f.endswith(".txt"))   # (json names: a per-process hash)
            same = txt(op) == txt(orr) and all(
                PTR.sub("P", open(os.path.join(op, f), "rb").read().decode()) == PTR.sub("P", open(os.path.join(orr, f), "rb").read().decode())
                for f in os.listdir(op) if f.endswith(".txt"))
            N[0] += 1
            N[1] += same
            print("  %-6s %-90s" % ("ok" if same else "DIFF", "lift selfcheck --out files"), flush=True)
    for f in os.listdir(tempfile.gettempdir()):        # without --out both write lift_ID.json to the temp directory
        if re.fullmatch(r"lift_(r\d|\d+)\.json", f):
            os.unlink(os.path.join(tempfile.gettempdir(), f))
    # a source that does not compile
    bad = os.path.join(keep, "bad.cpp")
    open(bad, "w").write("int f(int x) { return x +; }\n")
    case("merges: does not compile", [py, cm, bad, "--func", "f", "--", "/O2"], [RS, "merges", bad, "--func", "f", "--", "/O2"], True)
    case("loadcse: does not compile", [py, lc, bad, "--func", "f", "--", "/O2"], [RS, "loadcse", bad, "--func", "f", "--", "/O2"], True)
    shutil.rmtree(keep, ignore_errors=True)
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
