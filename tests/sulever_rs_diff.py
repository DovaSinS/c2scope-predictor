#!/usr/bin/env python3
"""Differential test: tools/sulever.py against `c2scope sulever` (crates/sweep/src/sulever.rs).

--from: the symkeys export fixtures (tests/data/symkeys17*, cl 17.00 x64); for every sort of every function two sites
(last operand > first: not satisfied, SU / count / hash decides, regrouping and the catalogue on 3+ operands; first >
last: satisfied), on `*` and on the sort's line, its pass and the other pass. A source: tests/data/sulever.cpp traced
with --c2 17.00 (pass 1), with --spell (the catalogue spellings traced again; --asm-vs is not exercised). CLI errors.
stdout, exit code and stderr (a traceback by its last line; symkeys' progress lines dropped) must be equal.

usage: python tests/sulever_rs_diff.py [--bin C2SCOPE] [--quick] [-v]"""
import contextlib, io, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
QUICK = "--quick" in sys.argv


def norm(s):
    s = "\n".join(l for l in s.replace("\r\n", "\n").split("\n") if not re.match(r"symkeys: \[\d+ s\]", l))
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    last = [l for l in s[k:].split("\n") if l.strip()][-1]
    return s[:k] + "Traceback (most recent call last):\n" + last


def run(args, env):
    res = []
    for cmd in ([sys.executable, os.path.join(TOOLS, "sulever.py")], [RS, "sulever"]):
        p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
        res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr)))
    return res


def main():
    env = dict(os.environ)
    env.pop("C2_BUILD", None)
    with contextlib.redirect_stderr(io.StringIO()):
        sys.argv[1:] = ["--c2", "17.00"]
        import symkeys
    D = os.path.join(HERE, "tests", "data")
    exports = [os.path.join(D, "symkeys17", "symkeys.json"), os.path.join(D, "symkeys17_intrin", "base.json"),
               os.path.join(D, "symkeys17_intrin", "order.json"), os.path.join(D, "symkeys17_subtree", "base.json")]
    cases = []
    for ex in exports:
        for f in symkeys.from_json(json.load(open(ex))):
            if not f.name:
                continue
            sorts = [e for e in f.events if e[0] == "sort" and len(e[4]) >= 2]
            for k, e in enumerate(sorts[:6 if QUICK else 40]):
                a, b = symkeys.opname(e[4][-1]), symkeys.opname(e[4][0])
                for ln in ("*", str(e[3])):
                    cases.append(["--from", ex, "--func", f.name, "--site", "%s:%s>%s" % (ln, a, b), "--pass", str(e[1]), "--c2", "17.00"])
                cases.append(["--from", ex, "--func", f.name, "--site", "*:%s>%s" % (b, a), "--pass", str(e[1]), "--c2", "17.00"])
                if k == 0:
                    cases.append(["--from", ex, "--func", f.name, "--site", "%d-%d:%s>%s" % (e[3], e[3] + 1, a, b), "--c2", "17.00"])
    sl = os.path.join(D, "sulever.cpp")
    ex0 = exports[0]
    cases += [
        [sl, "--func", "kind3", "--site", "*:lo>t69", "--pass", "1", "--c2", "17.00"],
        [sl, "--func", "kind3", "--site", "*:_lo>+0]", "--c2", "17.00"],
        [sl, "--func", "kind3", "--site", "*:lo>t69", "--pass", "1", "--spell", "(unsigned int)lo", "--c2", "17.00", "--", "/O2"],
        [sl, "--func", "kind3", "--site", "*:lo>t69", "--pass", "1", "--spell", "hi", "--c2", "17.00"],
        [sl, "--func", "kind3", "--site", "*:lo>t69", "--pass", "1", "--spell", "lo", "--src-line", "3", "--c2", "17.00"],
        [sl, "--func", "kind3", "--site", "*:lo>t69", "--pass", "1", "--spell", "k->g & 0", "--c2", "17.00"],
        ["--from", ex0, "--func", "meth", "--site", "*:b>t71", "--pass", "1", "--spell", "b", "--c2", "17.00"],
        ["--from", ex0, "--func", "nosuch", "--site", "*:a>b"], ["--from", ex0, "--func", "meth", "--site", "bad"],
        ["--from", ex0, "--func", "meth", "--site", "x:a>b"], ["--from", os.path.join(D, "missing.json"), "--func", "f", "--site", "*:a>b"],
        ["--func", "f", "--site", "*:a>b"], [], ["-h"], ["--from", ex0, "--func", "meth", "--site", "*:a>b", "--pass", "x"],
    ]
    n = ok = 0
    for args in cases:
        r = run(args, env)
        n += 1
        same = r[0] == r[1]
        ok += same
        if VERBOSE or not same:
            print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(a.replace(HERE, "$H") for a in args)[:170]), flush=True)
        if not same:
            import difflib
            for i, k in enumerate(("exit", "stdout", "stderr")):
                if r[0][i] != r[1][i]:
                    print("    %s:" % k)
                    print("\n".join(list(difflib.unified_diff(str(r[0][i]).splitlines(), str(r[1][i]).splitlines(),
                                                              "python", "rust", lineterm="", n=1))[:30]))
    print("sulever parity: %d/%d" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
