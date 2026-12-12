#!/usr/bin/env python3
"""Differential test: tools/symkeys.py against `c2scope symkeys` for the commands that read an export without the
allocator search: sites (--pass, --line, --leaves, --source; 13.00.9044 `orders`), events, tmps (--before / --after),
export (--from: the file written again) and keys --imm (an export with an immediate table: one is made from a fixture).
Without --no-compile also the traced mode (a source instead of --from, cl 17.00: every command, the error paths) and
opsites' traced bundle (sites / levers --asm-vs ORIG.s <src>, --asm-save); stderr's progress lines are compared with
their times and the compile-cache note masked.

usage: python tests/symkeys_cmds_rs_diff.py [--quick] [--no-compile] [--bin C2SCOPE] [-v]

Every symkeys export under tests/data (cl 17.00 x64 and the x86 builds' symkeys_subtree_x86) and, without --quick, the
big 17.00 exports under ../../../tmp/big5/r10 when present. Prints one line per case and `N/N cases agree`; exit 1 on
any difference."""
import glob, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SK = os.path.join(HERE, "tools", "symkeys.py")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
BUILDS = {"13.00.9044": "13.00.9044", "13.10.3052": "13.10.3052", "13.10.3077": "13.10.3077", "14.00": "14.00",
          "15.00": "15.00"}


PROGRESS = re.compile(r"^symkeys: \[\d+ s\] |(?<=traced) \(from the compile cache\)", re.M)
NOISE = re.compile(r"^c2 \S+: '\w+' events are not ported.*\n", re.M)     # the pure-Python import's note


def run(cmd, env):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    err = PROGRESS.sub("", NOISE.sub("", r.stderr))
    return r.stdout, err.strip().splitlines()[-1:] if r.returncode else err, r.returncode


class Diff:
    def __init__(self):
        self.n = self.ok = 0

    def case(self, name, build, args, files=(), same_out=None, err=False):
        env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD=build)
        env_rs = dict(os.environ, C2_BUILD=build)
        outs = []
        for cmd, env in (([sys.executable, SK] + args, env_py), ([RS, "symkeys"] + args, env_rs)):
            r = run(cmd, env)
            outs.append((r, [open(f, "rb").read() if os.path.exists(f) else None for f in files]))
            for f in files:
                if os.path.exists(f):
                    os.unlink(f)
        (py, fpy), (rs, frs) = outs
        if same_out:
            py, rs = (same_out(py[0]),) + py[1:], (same_out(rs[0]),) + rs[1:]
        same = py[0] == rs[0] and (py[1] == rs[1] or not err) and py[2] == rs[2] and fpy == frs
        self.n += 1
        self.ok += same
        print("  %-6s %-90s (%d lines)" % ("ok" if same else "DIFF", name[:90], py[0].count("\n")), flush=True)
        if not same and VERBOSE:
            import difflib
            d = list(difflib.unified_diff(py[0].splitlines(), rs[0].splitlines(), "python", "rust", lineterm="", n=1))
            print("\n".join(d[:40]))
            if py[2] != rs[2]:
                print("    exit codes: python %d, rust %d; stderr %s / %s" % (py[2], rs[2], py[1], rs[1]))
            if fpy != frs:
                print("    written files differ")


def cases(D, path, build, quick):
    funcs = json.load(open(path))
    rel = os.path.relpath(path, HERE)
    src = os.path.join(os.path.dirname(path), "sub.cpp")
    D.case("events %s" % rel, build, ["events", "--from", path])
    D.case("sites %s" % rel, build, ["sites", "--from", path])
    D.case("sites --pass 2 --leaves %s" % rel, build, ["sites", "--from", path, "--pass", "2", "--leaves"])
    D.case("sites --line 2-9 %s" % rel, build, ["sites", "--from", path, "--line", "2-9"])
    if os.path.exists(src):
        D.case("sites --source %s" % rel, build, ["sites", "--from", path, "--source", src])
    D.case("tmps %s" % rel, build, ["tmps", "--from", path])
    out = os.path.join(tempfile.gettempdir(), "symkeys_cmds_rs_diff_export.json")
    D.case("export %s" % rel, build, ["export", "--from", path, "--out", out], files=[out])
    for f in funcs[: 2 if quick else 6]:
        fn = f["name"]
        n = len(f["events"])
        D.case("tmps --before #%d --after #%d %s" % (n // 2, n // 5, fn[:30]), build,
               ["tmps", "--from", path, "--func", fn, "--before", "#%d" % (n // 2), "--after", "#%d" % (n // 5)])
        D.case("tmps --before %d %s" % (n + 3, fn[:30]), build, ["tmps", "--from", path, "--func", fn, "--before", str(n + 3)])
        D.case("export --func %s" % fn[:30], build, ["export", "--from", path, "--func", fn, "--out", out], files=[out])
        D.case("sites --func --line 0 %s" % fn[:30], build, ["sites", "--from", path, "--func", fn, "--line", "0"])
    D.case("export --func no_such_function", build, ["export", "--from", path, "--func", "no_such_function_xyz", "--out", out],
           files=[out])


def imm_fixture():
    """An export with an immediate table (the 13.00.9044 --imm events: imm / walk / free / gr), made from a fixture."""
    d = json.load(open(os.path.join(HERE, "tests", "data", "symkeys_subtree_x86", "base.13.00.9044.json")))
    imms = [dict(ev="imm", kind=0xd, what="0x10", fe=None, bucket=16, gr=7),
            dict(ev="imm", kind=0xd, what="0x10", fe=None, bucket=16, gr=7),
            dict(ev="imm", kind=0xd, what="_g_table", fe=1234, bucket=None, gr=None),
            dict(ev="imm", kind=0xd, what="-1", fe=None, bucket=63, gr=9),
            dict(ev="walk", refs=1), dict(ev="free", gr=9), dict(ev="walk", refs=[2, 3]), dict(ev="free", gr=12),
            dict(ev="gr", kind=0xd, ikind=7, val=0xfffffffe, gr=12, reused=True),
            dict(ev="gr", kind=0xd, ikind=2, val=5, gr=13),
            dict(ev="gr", kind=3, name=None, sym="1a2b", gr=14),
            dict(ev="gr", kind=4, name="_x", sym="1a2c", gr=15),
            dict(ev="gr", kind=5, name="", sym="1a2d", gr=None, reused=False)]
    d[0]["imms"] = imms
    p = os.path.join(tempfile.gettempdir(), "symkeys_cmds_rs_diff_imm.json")
    json.dump(d, open(p, "w"))
    return p


def traced_cases(D0, quick):
    """The traced mode (cl 17.00): `symkeys.py CMD SRC` against `c2scope symkeys CMD SRC` (one compile, then cached);
    stderr compared too (the progress lines)."""
    tm = re.compile(r" in \d+\.\d s")       # levers' timings

    class D:
        case = staticmethod(lambda *a, **k: D0.case(*a, err=True, same_out=lambda t: tm.sub(" in T s", t), **k))
    T = os.path.join(HERE, "tests", "data")
    src, sub = os.path.join(T, "symkeys.cpp"), os.path.join(T, "symkeys17_subtree", "sub.cpp")
    out = os.path.join(tempfile.gettempdir(), "symkeys_cmds_rs_diff_traced.json")
    for fn in ("kdead", "kx87") if quick else ("kdead", "kx87", "kparams", "kinl", "kargs"):
        D.case("traced keys %s" % fn, "17.00", ["keys", src, "--func", fn])
        D.case("traced sites %s" % fn, "17.00", ["sites", src, "--func", fn])
        D.case("traced events %s" % fn, "17.00", ["events", src, "--func", fn])
        D.case("traced tmps %s" % fn, "17.00", ["tmps", src, "--func", fn])
        D.case("traced export %s" % fn, "17.00", ["export", src, "--func", fn, "--out", out], files=[out])
    D.case("traced keys --all --brief kparams", "17.00", ["keys", src, "--func", "kparams", "--all", "--brief"])
    D.case("traced whatif kdead", "17.00", ["whatif", src, "add:frame@r:1", "--func", "kdead"])
    D.case("traced levers kdead", "17.00", ["levers", src, "--func", "kdead", "--var", "r", "--below", "4", "--max", "3"])
    D.case("traced compare kdead", "17.00", ["compare", src, "sub:frame@r:1", "--func", "kdead", "--vs",
                                            os.path.join(T, "symkeys17_levers", "kdead.json")])
    D.case("traced export (whole unit)", "17.00", ["export", src, "--out", out], files=[out])
    D.case("traced export sub.cpp -- /GS-", "17.00", ["export", sub, "--out", out, "--", "/GS-"], files=[out])
    D.case("traced sites sub.cpp s_mul3", "17.00", ["sites", sub, "--func", "s_mul3"])
    # --trim: cheapunit's trim unit (#line to the source) compiled instead of the whole unit (agent M)
    for fn in ("kdead", "kparams", "no_such_fn"):
        D.case("traced keys --trim %s" % fn, "17.00", ["keys", src, "--func", fn, "--trim"])
    D.case("traced export --trim kinl", "17.00", ["export", src, "--func", "kinl", "--trim", "--out", out], files=[out])
    D.case("traced sites --trim sub.cpp s_mul3", "17.00", ["sites", sub, "--func", "s_mul3", "--trim", "--", "/GS-"])
    D.case("traced keys --trim (no --func)", "17.00", ["keys", src, "--trim"])
    D.case("traced keys --imm (17.00: no immediate table)", "17.00", ["keys", src, "--func", "kdead", "--imm"])
    D.case("traced keys: no function", "17.00", ["keys", src, "--func", "no_such_fn"])
    D.case("traced sites: no function", "17.00", ["sites", src, "--func", "no_such_fn"])
    D.case("keys: no source", "17.00", ["keys", "--func", "kdead"])
    D.case("sites: no source", "17.00", ["sites", "--func", "kdead"])
    # opsites' traced bundle (--asm-vs with <src>)
    O = os.path.join(T, "opsites")
    probe = os.path.join(O, "opsites_probe.cpp")
    for fn in ("acc2",) if quick else ("acc2", "acc3", "iacc"):
        orig = os.path.join(O, "probe17_%s.s" % fn)
        D.case("traced opsites sites %s" % fn, "17.00", ["sites", probe, "--func", fn, "--asm-vs", orig])
        D.case("traced opsites levers %s" % fn, "17.00", ["levers", probe, "--func", fn, "--asm-vs", orig, "--top", "3"])
    D.case("traced opsites levers --asm-keep acc2", "17.00", ["levers", probe, "--func", "acc2", "--asm-vs",
           os.path.join(O, "probe17_acc2.s"), "--asm-keep", "--top", "2"])
    save = os.path.join(tempfile.gettempdir(), "symkeys_cmds_rs_diff_save.json")
    D.case("traced opsites --asm-save", "17.00", ["sites", probe, "--func", "acc2", "--asm-vs",
           os.path.join(O, "probe17_acc2.s"), "--asm-save", save], files=[save])


def main():
    quick = "--quick" in sys.argv
    D = Diff()
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "symkeys17*", "*.json"))):
        cases(D, p, "17.00", quick)
    for p in sorted(glob.glob(os.path.join(HERE, "tests", "data", "symkeys_subtree_x86", "*.json"))):
        b = re.search(r"\.(\d+\.\d+(?:\.\d+)?)\.json$", p).group(1)
        if b in BUILDS:
            cases(D, p, BUILDS[b], quick)
    p = imm_fixture()
    for extra in ([], ["--all"], ["--brief"], ["--grep", "frame"]):
        D.case("keys --imm %s" % " ".join(extra), "13.00.9044", ["keys", "--from", p, "--imm"] + extra)
    D.case("keys --imm (no table)", "13.00.9044", ["keys", "--from", os.path.join(HERE, "tests", "data", "symkeys_subtree_x86",
                                                                                "base.13.00.9044.json"), "--imm"])
    os.unlink(p)
    if "--no-compile" not in sys.argv:
        traced_cases(D, quick)
    if not quick:
        for p in sorted(glob.glob(os.path.join(HERE, "..", "..", "..", "tmp", "big5", "r10", "*.symkeys.json")))[:2]:
            p = os.path.abspath(p)
            for args in (["events"], ["sites"], ["tmps"]):
                D.case("%s %s" % (args[0], os.path.basename(p)), "17.00", args + ["--from", p])
    print("%d/%d cases agree" % (D.ok, D.n))
    return 0 if D.ok == D.n else 1


if __name__ == "__main__":
    sys.exit(main())
