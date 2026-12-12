#!/usr/bin/env python3
"""Differential test: tools/constregs.py's cl 17.00 x64 mode (main17: the constfold hooks, analyse17, show17) against
`c2scope constregs` (tools/c2rs/crates/ncolsim/src/constregs.rs), each side compiling traced: every function of
tests/data/constfold17/constfold.cpp, the whole unit (no --func), /O1, two tests/data/ncol sources, --keep, a --func
that matches nothing. stdout, stderr and exit code must be equal (a Python traceback: the Rust side fails too with the
same stdout).

The x86 mode (main: analyse, show, levers): `--from SNAP [--value V]` on the snapshots `c2scope trace regs --export`
makes of every function in tests/data/trace_rs/<build>/c2trace.log (14.00, 15.00, 13.10, 13.00), each also with a
made-up `gil` (the IL at Color entry with every `k` operand turned into the literal 0, 1 or `?g`, and once with an extra
operand so the lists differ) so the per-use widths, the byte lever and the literal pairing run; a snapshot without
passes; the CLI errors; and the traced compile up to where it stops here (no traced x86 toolchain installed: the
FileNotFoundError on its c2.dll; the rest of that path is untested). stdout, stderr (a traceback by its last line)
and exit code must be equal.

usage: uv run python tests/constregs_rs_diff.py [-v] [--x86]      (C2SCOPE_RS=PATH: another c2scope binary;
       --x86: only the x86 cases)"""
import difflib, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")


HARNESS = r"""
import sys
sys.path.insert(0, sys.argv[1])
import c2trace, constregs
LOG = sys.argv[2]
c2trace.run_trace = lambda src, hooks, cl, keep=None, func=None, **k: (None, hooks, 0, "", open(LOG, errors="replace").read())
sys.exit(constregs.main(sys.argv[3:]))
"""


def tb(s):
    k = s.find("Traceback (most recent call last):")
    return s if k < 0 else s[:k] + [l for l in s[k:].split("\n") if l.strip()][-1]


def x86():
    tmp = tempfile.mkdtemp(prefix="constregs86_rs_")
    env = dict(os.environ)
    env.pop("C2_BUILD", None)
    env.pop("C2TRACE_FUNC", None)
    tr = os.path.join(HERE, "tests", "data", "trace_rs")
    cases = []
    for b in sorted(os.listdir(tr)):
        subprocess.run([RS, "trace", "regs", os.path.join(tr, b, "c2trace.log"), "--export", os.path.join(tmp, b + "_%s.json"),
                        "--c2", b], capture_output=True, env=env, check=True)
        for f in sorted(x for x in os.listdir(tmp) if x.startswith(b + "_") and x.endswith(".json")):
            path = os.path.join(tmp, f)
            snap = json.load(open(path))
            texts = [g["imm"]["text"] for g in snap["passes"][0]["grs"].values() if g.get("imm")] if snap.get("passes") else []
            c2 = ["--c2", b]
            cases += [["--from", path] + c2] + [["--from", path, "--value", t] + c2 for t in texts[:2]]
            il = [ln for bb in (snap.get("il") or {}).get("order", []) for ln in snap["il"]["blocks"].get(bb, [])]
            for tag, rep in (("g0", r"0:\1"), ("g1", r"1:\1"), ("gs", r"?g:\1"), ("gx", None)):
                gp = path[:-5] + "." + tag + ".json"
                g = [re.sub(r"\bk\d+:([0-9a-f]+)", rep, ln) for ln in il] if rep else \
                    [re.sub(r"\bk\d+:([0-9a-f]+)", r"1:\1", ln) + " 7:4" for ln in il]
                json.dump(dict(snap, gil=g), open(gp, "w"))
                cases += [["--from", gp] + c2, ["--from", gp, "--value", "0"] + c2]
    s0 = os.path.join(tmp, sorted(x for x in os.listdir(tmp) if x.endswith(".json"))[0])
    snap = json.load(open(s0))
    for tag, d in (("nop", {k: v for k, v in snap.items() if k != "passes"}), ("p0", dict(snap, passes=[]))):
        json.dump(d, open(os.path.join(tmp, tag + ".json"), "w"))
        cases.append(["--from", os.path.join(tmp, tag + ".json")])
    src = os.path.join(HERE, "tests", "data", "sulever.cpp")
    cases += [["--from", os.path.join(tmp, "missing.json")], ["--from"], ["--from", s0, "--value"], ["--from", "", "x.cpp"],
              [], ["-h"], ["--c2", "15.00"], [src, "--bogus"], [os.path.join(tmp, "missing.cpp"), "--func", "f"],
              [src, "--func", "kind3", "--c2", "13.00.9466"], [src, "--func", "kind3", "--", "/O1"]]
    cases += [[src, "--func", "kind3", "--export", os.path.join(tmp, "e_%s.json"), "--c2", b] for b in sorted(os.listdir(tr))]
    ok = 0
    for args in cases:
        r = []
        for cmd in ([sys.executable, os.path.join(HERE, "tools", "constregs.py")], [RS, "constregs"]):
            p = subprocess.run(cmd + args, capture_output=True, text=True, env=env, cwd=HERE, errors="replace")
            r.append((p.returncode, p.stdout.replace("\r\n", "\n"), tb(p.stderr.replace("\r\n", "\n"))))
        same = r[0] == r[1]
        ok += same
        if "-v" in sys.argv or not same:
            print("  %-4s x86 %s" % ("ok" if same else "DIFF", " ".join(a.replace(tmp, "$T") for a in args)[:150]), flush=True)
        if not same:
            for i, k in enumerate(("exit", "stdout", "stderr")):
                if r[0][i] != r[1][i]:
                    print("    %s:" % k)
                    for ln in list(difflib.unified_diff(str(r[0][i]).splitlines(), str(r[1][i]).splitlines(), "python", "rust",
                                                        lineterm="", n=1))[:20]:
                        print("      " + ln)
    shutil.rmtree(tmp, ignore_errors=True)
    print("x86: %d/%d cases agree" % (ok, len(cases)), flush=True)
    return ok == len(cases)


def main():
    good = x86()
    if "--x86" in sys.argv:
        return 0 if good else 1
    tmp = tempfile.mkdtemp(prefix="constregs_rs_")
    env = dict(os.environ, C2_BUILD="17.00")
    env.pop("C2TRACE_FUNC", None)
    d = os.path.join(HERE, "tests", "data")
    cf = os.path.join(d, "constfold17", "constfold.cpp")
    cases = [[cf, "--func", f] for f in ("z8", "z1", "n7", "n7w", "big", "pair_two", "pair_one", "qword_zero")]
    cases += [[cf], [cf, "--", "/O1"], [cf, "--func", "n7w", "--", "/O1"], [cf, "--func", "nosuch_fn"],
              [cf, "--func", "z8", "--keep", os.path.join(tmp, "k")],
              [os.path.join(d, "ncol", "c1.c"), "--func", "f"], [os.path.join(d, "ncol", "sum.c")],
              [os.path.join(d, "ncol", "c2.cpp")]]
    # one trace for several functions (no --func; `n7` also selects n7w): the compile's worker threads interleave
    # their events differently from compile to compile, so both sides read one kept log (the Python's
    # c2trace.run_trace replaced, the Rust with --log); the single-function cases run both ways
    multi = lambda a: "--func" not in a or a[a.index("--func") + 1] == "n7"
    cases = [(a, multi(a)) for a in cases] + [(a, True) for a in cases if not multi(a) and "--keep" not in a]
    ok = 0
    kd = os.path.join(tmp, "trace")
    for args, replay in cases:
        if replay:
            shutil.rmtree(kd, ignore_errors=True)
            k = args.index("--") if "--" in args else len(args)
            subprocess.run([RS, "constregs"] + args[:k] + ["--keep", kd] + args[k:], capture_output=True, env=env, cwd=HERE)
            log = os.path.join(kd, "c2trace.log")
            py = subprocess.run([sys.executable, "-c", HARNESS, os.path.join(HERE, "tools"), log] + args, capture_output=True,
                                text=True, env=env, cwd=HERE)
            rs = subprocess.run([RS, "constregs", "--log", log] + args, capture_output=True, text=True, env=env, cwd=HERE)
        else:
            py = subprocess.run([sys.executable, os.path.join(HERE, "tools", "constregs.py")] + args, capture_output=True,
                                text=True, env=env, cwd=HERE)
            rs = subprocess.run([RS, "constregs"] + args, capture_output=True, text=True, env=env, cwd=HERE)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        else:
            same = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        ok += same
        print("  %-4s %s%s" % ("ok" if same else "DIFF", " ".join(os.path.basename(a) for a in args), " (one trace)" if replay else ""),
              flush=True)
        if not same and "-v" in sys.argv:
            for a, b in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
            print("      rc %d / %d" % (py.returncode, rs.returncode))
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) and good else 1


if __name__ == "__main__":
    sys.exit(main())
