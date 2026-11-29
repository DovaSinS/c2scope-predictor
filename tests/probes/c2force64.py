# c2force on x64 (docs/c2/c2force.md "x64", ticket T32 M3): NColor's register forced for named candidates, cl 17.00.
# tests/data/c2force/force64.cpp, linked with driver64.cpp and run under wine (forced and unforced print the same).
# Runs from run_tests' c2force_x64_tests under C2_BUILD=17.00 (the x86 builds' probe loop only defines it).
import re as _re, subprocess as _sp, sys as _sys


def _c2force64(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00"] + list(args),
                capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _dirs64(out):
    """{VAR=REG: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's directive lines."""
    d = {}
    for m in _re.finditer(r"^  reg (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r"kept \S+; (\w+)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if "already" in m.group(4) else "applied"
        else:
            d[k] = "not reached"
    return d


def _saves(out):
    m = _re.search(r"^# prologue / unwind: unforced saves (\S+), forced saves (\S+) .*: (every one saved|NOT SAVED)",
                   out, _re.M)
    return (m.group(1), m.group(2), m.group(3)) if m else None


def c2force64_tests():
    import tempfile as _tf
    out = _c2force64("--hookchk", "17.00")
    check("c2force --hookchk 17.00: NColor's decision point (after NColDeterminePhysregAvail, offline)",
          bool(_re.search(r"^17\.00\s+ok$", out, _re.M)), True)
    src = os.path.join(HERE, "tests", "data", "c2force", "force64.cpp")
    drv = os.path.join(HERE, "tests", "data", "c2force", "driver64.cpp")
    keep = _tf.mkdtemp(prefix="c2force64_")
    out = _c2force64(src, "--func", "sum64", "--force", "reg:s=rbx", "--force", "reg:t=rcx", "--force", "reg:n=rsp",
                     "--force", "reg:k=xmm0", "--force", "reg:zz=rbx", "--run", drv, "--keep", keep, "--", "/EHsc")
    check("c2force64 sum64: s=rbx, t=rcx applied; n=rsp reserved, k=xmm0 class; zz not reached",
          _dirs64(out), {"s=rbx": "applied", "t=rcx": "applied", "n=rsp": "REFUSED reserved",
                         "k=xmm0": "REFUSED class", "zz=rbx": "not reached"})
    check("c2force64 sum64: rbx (callee-saved, unused before) is now saved in the prologue and the unwind data",
          _saves(out), ("-", "rbx", "every one saved"))
    check("c2force64 sum64: the forced program prints what the unforced one prints",
          bool(_re.search(r"^# run driver64\.cpp: unforced rc 0, forced rc 0, outputs EQUAL", out, _re.M)), True)
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "realize.py"), "--c2", "17.00", "--from-ncol", src,
                 "--func", "sum64", "--want-regs", "s=rbx", "--", "/EHsc"], capture_output=True, text=True, cwd=HERE)
    check("c2force64 sum64: no source edit gives s rbx (realize --from-ncol / ncolsim need: NOT FOUND)",
          bool(_re.search(r"^NOT FOUND", r.stdout, _re.M)), True)
    # the derive path: the forced object above as "the original" (--asm-vs), from the unforced source
    import importlib as _il
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    _x = _il.import_module("x64check")
    co = _x.Coff(os.path.join(keep, "forced", "force64.obj"))
    s = next(x for x in co.functions() if x["name"] == "sum64")
    sec = co.sections[s["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    orig = os.path.join(keep, "orig_sum64.txt")
    with open(orig, "w") as f:
        f.writelines("  %s  %s\n" % r for r in _x.listing(sec[s["value"]:min(nxt) if nxt else len(sec)], 0))
    out = _c2force64(src, "--func", "sum64", "--asm-vs", orig, "--", "/EHsc")
    m = _re.search(r"^# directives derived from the original .*: (.*)$", out, _re.M)
    check("c2force64 --asm-vs: the directives found from a forced listing reproduce it (edits 0)",
          (bool(m and "s$1=rbx" in m.group(1)), bool(_re.search(r"^# forced against the original: edits 0 ", out, _re.M))),
          (True, True))
    out = _c2force64(src, "--func", "across64", "--force", "reg:x=r10", "--force", "reg:y=rbx", "--", "/EHsc")
    check("c2force64 across64: x=r10 interferes (a call's clobber), y=rbx interferes (r$1 holds ebx)",
          (_dirs64(out), bool(_re.search(r"reg x .*interferes: no candidate holds it: a call's clobber", out)),
           bool(_re.search(r"reg y .*interferes: r\$1 holds ebx", out))),
          ({"x=r10": "REFUSED interferes", "y=rbx": "REFUSED interferes"}, True, True))
    out = _c2force64(src, "--func", "frame64", "--force", "reg:p=rbp", "--", "/EHsc")
    check("c2force64 frame64 (_alloca): p=rbp refused, the frame pointer", _dirs64(out), {"p=rbp": "REFUSED reserved"})
    out = _c2force64(src, "--func", "keep64", "--force", "reg:v=r12", "--run", drv, "--", "/EHsc")
    check("c2force64 keep64: v (live across a call that may throw) rbx -> r12: the prologue saves r12, the unwind data "
          "restores it, and the program (exceptions through keep64) prints the same",
          (_dirs64(out), _saves(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"v=r12": "applied"}, ("rbx,rdi", "r12,rbx", "every one saved"), True))


if X64:
    c2force64_tests()
