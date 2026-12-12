#!/usr/bin/env python3
"""Differential test: tools/framefields.py (its x64 driver: trace, snapshot, then its Rust engine) against
`c2scope framefields` (tools/c2rs/crates/slots/src/slotlog.rs run_framefields: the whole tool in Rust), cl 17.00:
tests/data/framefields a.cpp / b.cpp, tests/data/slots17 frames.cpp / frames2.cpp per function, against another
source (--orig-src) and against an orig.s made from our own object (--orig), with and without --all, and the error
paths. stdout, stderr and exit code must be equal (a Python traceback: the Rust side fails too with the same stdout).
(tests/framefields_rs_diff.py diffs the engine itself against framefields.py's Python report.)

usage: uv run python tests/framefields_cmd_rs_diff.py [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
FF = os.path.join(HERE, "tools", "framefields.py")


def orig_of(obj, func, path):
    """Our own function from an object as 'VA mnemonic operands' lines (an original equal to ours)."""
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import capstone, x64check
    coff = x64check.Coff(obj)
    fns = [s for s in coff.functions() if s["name"] == func]
    if not fns:
        return False
    s = fns[0]
    sec = coff.sections[s["section"]]["data"]
    nxt = [x["value"] for x in coff.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with open(path, "w") as fp:
        for i in md.disasm(sec[s["value"]:min(nxt) if nxt else len(sec)], 0x140001000):
            fp.write(("0x%x %s %s" % (i.address, i.mnemonic, i.op_str)).rstrip() + "\n")
    return True


def main():
    tmp = tempfile.mkdtemp(prefix="ff_cmd_rs_")
    env = dict(os.environ, C2_BUILD="17.00")
    env.pop("C2SCOPE_PY", None)
    ffd, sd = os.path.join(HERE, "tests", "data", "framefields"), os.path.join(HERE, "tests", "data", "slots17")
    a, b = os.path.join(ffd, "a.cpp"), os.path.join(ffd, "b.cpp")
    fr, fr2 = os.path.join(sd, "frames.cpp"), os.path.join(sd, "frames2.cpp")
    cases = []
    for x, y in ((a, b), (b, a)):
        for al in ([], ["--all"]):
            cases.append([x, "--func", "ins16", "--orig-src", y] + al + ["--", "/TP", "/O2"])
    for src, fs in ((fr, ("al32", "al64", "alp", "ac", "ac2", "aca", "tcp")), (fr2, ("big1", "big2", "big3", "big4", "big5"))):
        keep = os.path.join(tmp, os.path.basename(src))
        subprocess.run([RS, "slots", "trace", src, "--func", "", "--all", "--quiet", "--keep", keep, "--c2", "17.00",
                        "--", "/O2", "/GS"], capture_output=True, env=dict(env, C2TRACE_FUNC=""))
        obj = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj")
        for f in fs:
            cases.append([src, "--func", f, "--orig-src", src, "--", "/O2", "/GS"])
            cases.append([src, "--func", f, "--orig-src", src, "--all", "--", "/O2", "/GS"])
            dec = "?%s@@YAH%s@Z" % (f, {"alp": "HH", "tcp": "HHHHPEAH", "big2": "HH"}.get(f, "H"))
            o = os.path.join(tmp, f + ".s")
            if os.path.exists(obj) and orig_of(obj, dec, o):
                cases.append([src, "--func", f, "--orig", o, "--", "/O2", "/GS"])
                cases.append([src, "--func", f, "--orig", o, "--all", "--", "/O2", "/GS"])
    cases += [[a, "--func", "nosuch_fn", "--orig-src", b, "--", "/TP", "/O2"],
              [a, "--func", "ins16", "--orig-src", fr, "--", "/TP", "/O2"],
              [a, "--func", "ins16", "--", "/TP", "/O2"],
              [a, "--orig-src", b]]
    ok = 0
    for args in cases:
        py = subprocess.run([sys.executable, FF] + args, capture_output=True, text=True, env=env, cwd=HERE)
        rs = subprocess.run([RS, "framefields"] + args, capture_output=True, text=True, env=env, cwd=HERE)
        # framefields.py's imports (regmap, tsweep) warn that 17.00 has no scratch/regs events; the Rust never reads them
        # (framefields_rs_diff.py drops the same lines)
        perr = "".join(ln for ln in py.stderr.splitlines(True) if "events are not ported to this build" not in ln)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        elif py.returncode == 2:                    # argparse's usage text: the exit code only
            same = rs.returncode == 2 and py.stdout == rs.stdout
        else:
            same = (py.stdout, perr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.basename(x) for x in args)), flush=True)
        if not same and "-v" in sys.argv:
            for p, r in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(p.splitlines(), r.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
            print("      rc %d / %d" % (py.returncode, rs.returncode))
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
