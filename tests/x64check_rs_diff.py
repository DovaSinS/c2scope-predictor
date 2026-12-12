#!/usr/bin/env python3
"""Differential test: tools/x64check.py against `c2scope x64check` (stdout, exit code, the --full-diff file), and
x64metrics.metrics() against `c2scope metrics full` on the listings x64check made (and mutated copies of them).

usage: python tests/x64check_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Cases: every kept game function under ../../../tmp/order_test (src.cpp against Fallout4.exe, size from
f4check/function_index.json; /O2 /GS- /MD /GR with f4check's include folder), with --full-diff and --warn-clean on
some; a source that does not build; one that defines two functions; one that names FUN_<va> but is not it.
C2_CL64: as set, else the project's f4check/msvc11.py wrapper (F4_MSVC_ROOT = tools/vs2012)."""
import bisect, json, os, random, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))
os.environ["C2SCOPE_PY"] = "1"
import x64check, x64metrics as X  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
OT = os.path.join(F4WORK, "tmp", "order_test")
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
VERBOSE = "-v" in sys.argv
N = [0, 0]
ENV = dict(os.environ)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
os.environ.update(C2_CL64=ENV["C2_CL64"], F4_MSVC_ROOT=ENV.get("F4_MSVC_ROOT", ""))


def report(name, same, a="", b=""):
    N[0] += 1
    N[1] += same
    print("  %-6s %s" % ("ok" if same else "DIFF", name[:110]), flush=True)
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:40]))


def case(name, args):
    fd = os.path.join(tempfile.gettempdir(), "x64check_rs_diff.full")
    res = []
    for cmd in ([sys.executable, os.path.join(HERE, "tools", "x64check.py")], [RS, "x64check"]):
        a = [x if x != "FULL" else fd for x in args]
        r = subprocess.run(cmd + a, capture_output=True, text=True, env=ENV, cwd=HERE)
        full = open(fd).read() if os.path.exists(fd) else None
        if full is not None:
            os.unlink(fd)
        res.append((r.stdout, r.returncode, full))
    report(name + " (%d lines, rc %d)" % (res[0][0].count("\n"), res[0][1]), res[0] == res[1], res[0][0], res[1][0])


def metrics_case(name, a, b, extent=None):
    d = tempfile.gettempdir()
    fa, fb = os.path.join(d, "x64m_a.json"), os.path.join(d, "x64m_b.json")
    json.dump(a, open(fa, "w"))
    json.dump(b, open(fb, "w"))
    py = json.loads(json.dumps(X.metrics(a, b, extent)))
    r = subprocess.run([RS, "metrics", "full", fa, fb] + (["--extent", str(extent)] if extent is not None else []),
                       capture_output=True, text=True)
    rs = json.loads(r.stdout) if r.returncode == 0 else None
    report("metrics full " + name, py == rs, json.dumps(py, indent=0), json.dumps(rs, indent=0))


def mutate(rows, rng):
    out = list(rows)
    for _ in range(rng.randint(1, max(2, len(out) // 15))):
        if not out:
            break
        i, k = rng.randrange(len(out)), rng.randrange(5)
        if k == 0:
            del out[i]
        elif k == 1:
            out.insert(i, (out[i][0], rng.choice(("nop", "mov eax, ecx", "mov qword ptr [rsp + 0x20], rbx", "jmp +0x10"))))
        elif k == 2:
            out[i] = (out[i][0], re.sub(r"\br([a-d]x|si|di)\b", lambda m: "r" + rng.choice(("ax", "bx", "cx", "si")), out[i][1]))
        elif k == 3:
            out.insert(i, out[i])
        elif i + 1 < len(out):
            out[i], out[i + 1] = out[i + 1], out[i]
    return [("+0x%04x" % (4 * j), r[1]) for j, r in enumerate(out)]


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (EXE, OT,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    quick = "--quick" in sys.argv
    fns = json.load(open(os.path.join(F4WORK, "f4check", "function_index.json")))["functions"]
    size = {int(f["address"], 16): f["size"] for f in fns}
    inc = os.path.join(F4WORK, "f4check", "include")
    flags = "/O2,/GS-,/MD,/GR,/I" + inc
    dirs = sorted(d for d in os.listdir(OT) if d.startswith("0x") and os.path.isfile(os.path.join(OT, d, "src.cpp")))
    pe = x64check.Pe(EXE)
    rng = random.Random(7)
    for k, d in enumerate(dirs[:3] if quick else dirs):
        va = int(d, 16)
        src = os.path.join(OT, d, "src.cpp")
        extra = ([], ["--full-diff", "FULL"], ["--warn-clean"])[k % 3]
        case("x64check %s %s" % (d, " ".join(extra)), [EXE, d, str(size[va]), src, "--flags", flags] + extra)
        r = x64check.check(pe, va, size[va], src, flags.split(","))
        if r.get("rows"):
            a, b = r["rows"]
            metrics_case(d, a, b, r.get("extent"))
            metrics_case(d + " no extent", a, b)
            metrics_case(d + " mutated", a, mutate(a, rng))
    t = tempfile.mkdtemp(prefix="x64check_rs_diff")
    for name, text in (("does not build", "int f(int x) { return x +; }\n"),
                       ("two functions", "int a(int x) { return x + 1; }\nint b(int x) { return x * 3; }\n"),
                       ("FUN_ not it", "extern \"C\" int FUN_%x(int x) { return x * 7 + 1; }\n" % 0x140001090),
                       ("not defined", "static int helper(int x) { return x; }\n")):
        p = os.path.join(t, name.replace(" ", "_") + ".cpp")
        open(p, "w").write(text)
        case("x64check synthetic: " + name, [EXE, "0x140001090", "117", p])
        case("x64check synthetic: %s --full-diff" % name, [EXE, "140001090", "117", p, "--full-diff", "FULL", "--flags", "/O1"])
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
