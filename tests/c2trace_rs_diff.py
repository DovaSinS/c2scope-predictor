#!/usr/bin/env python3
"""Differential test: tools/c2trace.py (+ c2il.py, c2build.py) against `c2scope c2trace` / `c2scope c2build` on cl 17.00 x64.

Each traced case runs Python first (CCACHE=1: the compile result goes into work/cache), then Rust with the same
arguments. The Rust run must find Python's cache entry (the same key: no new work/cache entry), so its stdout, stderr
and rc must be byte-identical (the kept dirs' paths masked), and the kept c2trace.cfg files must be identical bytes
(hooks, steal lengths, displaced-instruction lines, force points, func filter). One case also compiles live in Rust
(CCACHE=0) and checks the line count. `install`: the Rust patch of c2.dll (in the -trace-rs copy) equals Python's
patch_c2. Also c2build (plain, names, names --all --full) and `regs` on x64.

usage: python tests/c2trace_rs_diff.py [-v] [--quick]      (C2SCOPE_RS=path: the c2scope binary to test)
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
TOOLS = os.path.join(HERE, "tools")
DATA = os.path.join(HERE, "tests", "data")
GOLDEN = os.path.join(F4WORK, "tmp", "golden")
F4INC = os.path.join(F4WORK, "f4check", "f4check", "include")
EXE = ".exe" if os.name == "nt" else ""
RS = os.environ.get("C2SCOPE_RS") or next((p for p in (os.path.join(TOOLS, "c2rs", t, "release", "c2scope" + EXE)
                                                       for t in ("target-a", "target")) if os.path.isfile(p)), "")
CACHE = os.path.join(HERE, "work", "cache")
VERBOSE = "-v" in sys.argv
QUICK = "--quick" in sys.argv
T17 = ["/GS-"]


def env(extra=None):
    e = dict(os.environ, C2_BUILD="17.00", PYTHONIOENCODING="utf-8", CCACHE="1")
    for k in ("C2SCOPE_PY", "C2FORCE", "C2FORCE_MORE", "C2TRACE_FUNC", "C2TRACE_TC", "C2TRACE_REMOTE"):
        e.pop(k, None)
    e["C2TRACE_REMOTE"] = "0"
    e.update(extra or {})
    return e


def run(cmd, extra=None):
    p = subprocess.run(cmd, capture_output=True, env=env(extra), cwd=HERE)
    norm = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
    return p.returncode, norm(p.stdout), norm(p.stderr)


def py(tool, args, extra=None):
    return run([sys.executable, os.path.join(TOOLS, tool)] + args, extra)


def rs(cmd, args, extra=None):
    return run([RS, cmd] + args, extra)


def entries():
    return set(os.listdir(CACHE)) if os.path.isdir(CACHE) else set()


def golden():
    out, seen = [], set()
    try:
        rows = json.load(open(os.path.join(GOLDEN, "summary.json")))
    except OSError:
        return out
    for r in rows:
        a = r["addr"]
        d = os.path.join(GOLDEN, a + "_MATCH")
        if a in seen or not os.path.isfile(os.path.join(d, "src.cpp")):
            continue
        seen.add(a)
        m = re.search(r"(?m)^== (\S+?):", open(os.path.join(d, "schedwant.log"), errors="replace").read())
        if m:
            out.append((a, os.path.join(d, "src.cpp"), m.group(1)))
    return out


def cases(work):
    """(name, args to c2trace.py (keep dir inserted before --), env extra)."""
    ic, ab, lc = (os.path.join(DATA, f) for f in ("icount17.cpp", "absent17.cpp", "loadcse17.cpp"))
    cs = [
        ("raw default icount17 cse_ours", [ic, "--func", "cse_ours", "--", *T17], None),
        ("raw --raw --max 40 icount17", [ic, "--raw", "--max", "40", "--", *T17], None),
        ("raw -H il pass --exit dom_ours", [ic, "-H", "@NColor@4=tdccc>0>0>4$", "-H", "@EncEmitFunc@4", "--exit",
                                            "--func", "dom_ours", "--", *T17], None),
        ("il_ext icount17 cse_ours", ["il", ic, "--func", "cse_ours", "--", *T17], None),
        ("il_plain loadcse17 bit_and_or", ["il", lc, "--func", "bit_and_or", "--plain", "--", *T17], None),
        ("il --count icount17 dom_ours", ["il", ic, "--func", "dom_ours", "--count", r"mov|lea", "--", *T17], None),
        ("il --grep absent17 Find", ["il", ab, "--func", "Find", "--grep", r"call|cmp", "--", *T17], None),
        ("il --diff absent17 Find", ["il", ab, "--func", "Find", "--diff", "@NColor@4,@EncEmitFunc@4", "--", *T17], None),
        ("il --diff --addr icount17 inv_ours", ["il", ic, "--func", "inv_ours", "--diff", "@NColor@4,@EncEmitFunc@4",
                                                "--addr", "--", *T17], None),
        # C2SCOPE_PY=1: c2trace.py's own compile path (not `c2scope trace run`)
        ("py path: raw icount17 inv_ours", [ic, "--func", "inv_ours", "--", *T17], {"C2SCOPE_PY": "1"}),
        ("py path: il_ext absent17 Find", ["il", ab, "--func", "Find", "--", *T17], {"C2SCOPE_PY": "1"}),
    ]
    bad = os.path.join(work, "bad.cpp")
    with open(bad, "w") as f:
        f.write("int f( { return }\n")
    cs += [("compile error", [bad, "--", *T17], {"CCACHE": "0"}),
           ("py path: compile error", [bad, "--", *T17], {"CCACHE": "0", "C2SCOPE_PY": "1"})]
    fdir = os.path.join(work, "_force")
    os.makedirs(fdir, exist_ok=True)
    for nm, fn, text in (("reg", "inv_ours", "reg ?inv_ours@@YAHPEAHHHH@Z s rbx\nreg ?inv_ours@@YAHPEAHHHH@Z i rsi\n"),
                         ("slot", "dom_ours", "slot ?dom_ours@@YAXHH@Z x p1\n"),
                         ("inline", "cse_ours", "inlinelog ?cse_ours@@YAHPEAHH@Z\n"
                                                "inline ?cse_ours@@YAHPEAHH@Z ?h@@YAXH@Z no\n")):
        fp = os.path.join(fdir, nm + ".txt")
        with open(fp, "w") as f:
            f.write(text)
        cs.append(("c2force %s il icount17" % nm, ["il", ic, "--func", fn, "--", *T17], {"C2FORCE": fp}))
    gl = golden()[:2 if QUICK else 8]
    for a, src, fn in gl:
        fl = ["/I" + F4INC, "/GS-", "/MD", "/GR"]
        cs.append(("il_ext golden %s" % a, ["il", src, "--func", fn, "--"] + fl, None))
        cs.append(("raw golden %s" % a, [src, "--func", fn, "--"] + fl, None))
    return cs


def with_keep(args, keep):
    k = args.index("--") if "--" in args else len(args)
    return args[:k] + ["--keep", keep] + args[k:]


def first_diff(a, b):
    la, lb = a.splitlines(), b.splitlines()
    for k, (x, y) in enumerate(zip(la, lb)):
        if x != y:
            return "line %d:\n    py: %r\n    rs: %r" % (k + 1, x[:300], y[:300])
    return "lengths %d / %d lines" % (len(la), len(lb))


def main():
    if not RS:
        sys.exit("no c2scope binary (build tools/c2rs, or C2SCOPE_RS=path)")
    ok = bad = 0

    def check(name, good, why=""):
        nonlocal ok, bad
        if good:
            ok += 1
            if VERBOSE:
                print("ok   %s" % name)
        else:
            bad += 1
            print("DIFF %s  %s" % (name, why))
        sys.stdout.flush()

    work = tempfile.mkdtemp(prefix="c2trace_rs_diff_")
    # install: the Rust patch of c2.dll into the -trace-rs copy == Python's patch_c2 of the pristine c2.dll
    trs = os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64-trace-rs")
    dll = os.path.join(TOOLS, "c2rs", "target-dll", "i686-pc-windows-msvc", "release", "c2trace.dll")
    if os.path.isdir(trs) and os.path.isfile(dll):
        rc, out, err = rs("c2trace", ["install"], {"C2TRACE_TC": trs, "C2TRACE_DLL": dll})
        code = ("import sys; sys.path.insert(0, %r); import c2trace; sys.stdout.buffer.write(c2trace.patch_c2("
                "open(c2trace.ORIG_C2, 'rb').read()))" % TOOLS)
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env(), cwd=HERE)
        mine = open(os.path.join(trs, "VC", "Bin", "c2.dll"), "rb").read()
        check("install: patched c2.dll", rc == 0 and p.returncode == 0 and p.stdout == mine,
              "rc %d %s / py rc %d, %d vs %d bytes" % (rc, err.strip()[-200:], p.returncode, len(p.stdout), len(mine)))
        check("install: c2trace.dll copied", open(os.path.join(trs, "VC", "Bin", "c2trace.dll"), "rb").read() ==
              open(dll, "rb").read())
    else:
        print("skip install (no %s or no Rust c2trace.dll)" % trs)

    for k, (name, args, extra) in enumerate(cases(work)):
        kp, kr = os.path.join(work, "%d_py" % k), os.path.join(work, "%d_rs" % k)
        prc, pout, perr = py("c2trace.py", with_keep(args, kp), extra)
        before = entries()
        rrc, rout, rerr = rs("c2trace", with_keep(args, kr), extra)
        new = entries() - before
        m = lambda s, d: s.replace(d, "<KEEP>")
        why = []
        if new:
            why.append("cache key differs (Rust added %d entries)" % len(new))
        if prc != rrc:
            why.append("rc %d / %d" % (prc, rrc))
        if m(pout, kp) != m(rout, kr):
            why.append("stdout " + first_diff(m(pout, kp), m(rout, kr)))
        if m(perr, kp) != m(rerr, kr):
            why.append("stderr " + first_diff(m(perr, kp), m(rerr, kr)))
        cp, cr = os.path.join(kp, "c2trace.cfg"), os.path.join(kr, "c2trace.cfg")
        if not (os.path.isfile(cp) and os.path.isfile(cr) and open(cp, "rb").read() == open(cr, "rb").read()):
            why.append("c2trace.cfg differs")
        check(name, not why, "; ".join(why))
        if VERBOSE and not why:
            print("     %d stdout lines" % len(pout.splitlines()))

    # a live Rust compile (no cache): same shape as Python's cached output
    ic = os.path.join(DATA, "icount17.cpp")
    a = ["il", ic, "--func", "cse_ours", "--plain", "--", *T17]
    prc, pout, _ = py("c2trace.py", a)
    rrc, rout, rerr = rs("c2trace", a, {"CCACHE": "0"})
    check("live compile il_plain cse_ours (CCACHE=0)", prc == rrc == 0 and len(pout.splitlines()) == len(rout.splitlines()),
          "rc %d/%d, %d/%d lines %s" % (prc, rrc, len(pout.splitlines()), len(rout.splitlines()), rerr[-300:]))

    # regs on x64, c2build
    for name, pa, ra in (("regs x64", ("c2trace.py", ["regs", ic, "--func", "x"]), ("c2trace", ["regs", ic, "--func", "x"])),
                         ("c2build plain", ("c2build.py", []), ("c2build", [])),
                         ("c2build names", ("c2build.py", ["names"]), ("c2build", ["names"])),
                         ("c2build names --all --full", ("c2build.py", ["names", "--all", "--full"]), ("c2build", ["names", "--all", "--full"])),
                         ("c2trace no args", ("c2trace.py", []), ("c2trace", []))):
        p, r = py(*pa), rs(*ra)
        same = p[0] == r[0] and p[1] == r[1] and (p[2] == r[2] or name == "c2trace no args")
        check(name, same, "py %r / rs %r" % (p, r))

    print("c2trace_rs_diff: %d ok, %d differ" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
