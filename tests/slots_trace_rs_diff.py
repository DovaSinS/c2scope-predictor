#!/usr/bin/env python3
"""Differential test: tools/c2slots.py main (`c2trace.py slots`, C2SCOPE_PY=1) against `c2scope slots trace`
(tools/c2rs/crates/slots/src/slotlog.rs), x64 (cl 17.00).

Kept traces (a DIR holding c2trace.log and <stem>.asm from `--keep DIR`, compiled with C2TRACE_FUNC= empty) are fed
to both sides: the Python's c2trace.run_trace is replaced by one that returns DIR/c2trace.log, the Rust reads it with
--log. Per DIR: --all --quiet, --all (full report), per function the report, --tried 2, --what edits, --export (the
files compared), --orig (an orig.s made from our own object). Plus one real compile each side (SRC mode) of
tests/data/slots17/frames.cpp. stdout, stderr and exit code must be equal (a Python traceback: the Rust side fails too
with the same stdout).

No intended deviation: the fork's orig_map fixes of 2026-12-01 (listing names matched lower-case; no 'shift differs'
note when no local voted) are on both sides (c2slots.py orig_map, framefields.rs orig_map64 + its cargo test
upper_case_names_are_placed), so --orig must agree here too.

usage: uv run python tests/slots_trace_rs_diff.py DIR [DIR ..] [--no-compile] [-v]   (C2SCOPE_RS=PATH: another binary)
"""
import difflib, glob, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
HARNESS = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
import c2trace, c2slots
LOG = sys.argv[2]
c2trace.run_trace = lambda src, hooks, cl, keep=None, quiet=False, **k: (None, None, 0, "", open(LOG).read())
sys.exit(c2slots.main(sys.argv[3:]))
"""
EDITS = (["uses:#0=9"], ["size:#1=8", "pos:#1=0"], ["conf+:#0,#1"], ["conf-:#0,#1", "add:x,8,3"], ["uses:nosuch=1"])


def orig_of(obj, func, path):
    """Our own function from DIR/<stem>.obj as 'VA mnemonic operands' lines (an original equal to ours)."""
    sys.path.insert(0, TOOLS)
    import x64check
    coff = x64check.Coff(obj)
    fns = [s for s in coff.functions() if s["name"] == func]
    if not fns:
        return False
    s = fns[0]
    sec = coff.sections[s["section"]]["data"]
    nxt = [x["value"] for x in coff.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with open(path, "w") as fp:
        for i in md.disasm(sec[s["value"]:min(nxt) if nxt else len(sec)], 0x140001000):
            fp.write(("0x%x %s %s" % (i.address, i.mnemonic, i.op_str)).rstrip() + "\n")
    return True


def names(d, asm):
    r = subprocess.run([RS, "slots", "trace", "--log", os.path.join(d, "c2trace.log"), "--asm", asm, "--func", "",
                        "--all", "--quiet", "--c2", "17.00"], capture_output=True, text=True)
    return re.findall(r"^# (\S+): ", r.stdout, re.M)


def main():
    dirs = [a for a in sys.argv[1:] if not a.startswith("-")] or sys.exit(__doc__)
    tmp = tempfile.mkdtemp(prefix="slots_trace_rs_")
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")
    env_rs.pop("C2SCOPE_PY", None)
    cases = []                  # (label, python argv, rust argv, [(python file, rust file)])
    for d in dirs:
        asm = (glob.glob(os.path.join(d, "*.asm")) or [""])[0]
        stem = os.path.splitext(os.path.basename(asm))[0]
        log = os.path.join(d, "c2trace.log")
        py0 = [sys.executable, "-c", HARNESS, TOOLS, log, stem + ".cpp", "--keep", d]
        rs0 = [RS, "slots", "trace", "--log", log, "--asm", asm, "--c2", "17.00"]
        tag = os.path.basename(d)

        def add(label, args, files=()):
            cases.append(("%s %s" % (tag, label), py0 + args, rs0 + args, list(files)))
        add("--all --quiet", ["--func", "", "--all", "--quiet"])
        add("--all", ["--func", "", "--all"])
        add("--func nosuch", ["--func", "nosuch_fn"])
        fs = names(d, asm)
        if fs:
            pe, re_ = os.path.join(tmp, tag + ".py.json"), os.path.join(tmp, tag + ".rs.json")
            cases.append(("%s --all --export" % tag, py0 + ["--func", "", "--all", "--quiet", "--export", pe],
                          rs0 + ["--func", "", "--all", "--quiet", "--export", re_],
                          [(re.sub(r"(\.json)?$", "." + re.sub(r"[^A-Za-z0-9_]+", "_", f).strip("_") + ".json", pe, count=1),
                            re.sub(r"(\.json)?$", "." + re.sub(r"[^A-Za-z0-9_]+", "_", f).strip("_") + ".json", re_, count=1))
                           for f in fs]))
        for f in fs[:4]:
            add(f, ["--func", f])
            add(f + " --tried 2", ["--func", f, "--tried", "2"])
            pe, re_ = os.path.join(tmp, "one.py.json"), os.path.join(tmp, "one.rs.json")
            cases.append(("%s %s --export" % (tag, f), py0 + ["--func", f, "--quiet", "--export", pe],
                          rs0 + ["--func", f, "--quiet", "--export", re_], [(pe, re_)]))
            for ed in EDITS:
                add(f + " --what " + " ".join(ed), ["--func", f, "--quiet", "--what"] + ed)
            orig = os.path.join(tmp, "%s_%s.s" % (tag, re.sub(r"\W+", "_", f)))
            obj = os.path.join(d, stem + ".obj")
            if os.path.exists(obj) and orig_of(obj, f, orig):
                add(f + " --orig", ["--func", f, "--quiet", "--orig", orig])
                add(f + " --orig --search", ["--func", f, "--orig", orig, "--search", "--top", "5"])
    if "--no-compile" not in sys.argv:
        src = os.path.join(HERE, "tests", "data", "slots17", "frames.cpp")
        for f in ("al64", "tcp"):
            cases.append(("compile frames.cpp " + f,
                          [sys.executable, os.path.join(TOOLS, "c2slots.py"), src, "--func", f, "--", "/O2", "/GS"],
                          [RS, "slots", "trace", src, "--func", f, "--c2", "17.00", "--", "/O2", "/GS"], []))
    ok = 0
    for label, pa, ra, files in cases:
        for a, b in files:
            for p in (a, b):
                if os.path.exists(p):
                    os.remove(p)
        py = subprocess.run(pa, capture_output=True, text=True, env=env_py, cwd=HERE)
        rs = subprocess.run(ra, capture_output=True, text=True, env=env_rs, cwd=HERE)
        # the Python's --orig path warns that 17.00 has no scratch/regs events (it loads c2trace's readers); the Rust
        # never reads them (framefields_rs_diff.py drops the same lines)
        perr = "".join(ln for ln in py.stderr.splitlines(True) if "events are not ported to this build" not in ln)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        else:
            same = (py.stdout, perr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        fsame = all(os.path.exists(a) and os.path.exists(b) and open(a, "rb").read() == open(b, "rb").read()
                    for a, b in files)
        ok += same and fsame
        print("  %-4s %s" % ("ok" if same and fsame else "DIFF", label[:150]), flush=True)
        if not (same and fsame) and "-v" in sys.argv:
            if not fsame:
                print("      exported files differ")
            for a, b in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
            print("      rc %d / %d" % (py.returncode, rs.returncode))
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
