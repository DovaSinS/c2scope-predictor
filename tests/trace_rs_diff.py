#!/usr/bin/env python3
"""Differential test: the trace readers in Python (C2SCOPE_PY=1) against the Rust ones (tools/c2rs/crates/trace).

usage: uv run python tests/trace_rs_diff.py [--quick] [--logs FILE|DIR..] [--min-mb N] [--max-mb N] [--limit N] [--no-regs] [-v]

Two parts, per c2trace.log:
  split   every event line's values: c2trace._split (Python) = c2scope_py.split, and [c2regs.sval(x) ..] =
          c2scope_py.split_sval (equal lists, or both raise ValueError)
  regs    a regs trace (its c2trace.cfg lists the hooks of c2regs.HOOKS of a build, optionally + --pieces):
          `c2trace.py regs --log LOG --export DIR/%s.json --export-only` in Python against `c2scope trace regs`:
          the same stdout, exit code and snapshot files byte for byte (one per function)
Default logs: every kept work/**/c2trace.log whose cfg matches a build's regs hooks (largest first is not the order:
smallest first), up to --max-mb each (default 40) and --limit logs (default all); --quick: tests/data/trace_rs
fixtures only. Prints one line per log and a summary `N/N logs agree`; exit 1 on any difference."""
import glob, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv
BUILDS = ["14.00", "13.10.3077", "15.00.30729.1", "13.00.9044", "13.10.3052"]


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def build_hooks():
    """{build: (hooks, piece hooks)} as c2regs.py computes them (one interpreter per build: import-time tables)."""
    out = {}
    for b in BUILDS:
        r = subprocess.run([sys.executable, "-c", "import sys, json; sys.path.insert(0, %r); import c2regs as R; "
                            "print(json.dumps([list(R.HOOKS), [R.PIECE_HOOK] + list(R.PIECE_COST_HOOKS)]))"
                            % os.path.join(HERE, "tools")], capture_output=True, text=True,
                           env=dict(os.environ, C2_BUILD=b, C2SCOPE_PY="1"))
        if r.returncode == 0:
            out[b] = json.loads(r.stdout)
    return out


def specs(h):
    text, _, x = h.partition("/x")
    return [s for s in text.partition("=")[2].split(",") if s], [s for s in x.split(",") if s]


def cfg_hooks(path):
    hooks = []
    for ln in open(path, errors="replace"):
        if ln.startswith("hook "):
            hooks.append(([], []))
        elif ln.startswith("e ") and hooks:
            hooks[-1][0].append(ln[2:].rstrip("\n"))
        elif ln.startswith("x ") and hooks:
            hooks[-1][1].append(ln[2:].rstrip("\n"))
    return hooks


def regs_build(cfg, table):
    """(build, pieces) whose c2regs hooks the cfg lists, or None."""
    have = cfg_hooks(cfg)
    base = next((ln.split()[2] for ln in open(cfg, errors="replace") if ln.startswith("set base ")), None)
    for b, (hooks, piece) in table.items():
        want = [specs(h) for h in hooks]
        if (b == "14.00") != (base is None):
            continue
        if have == want:
            return b, False
        if piece[0] and have == want + [specs(h) for h in piece]:
            return b, True
    return None


def split_check(log):
    """(lines, agree) of the tokenizer on every event line."""
    import c2trace, c2regs
    rs = c2trace._RS
    n = ok = 0
    for ln in open(log, errors="replace").read().splitlines():
        if "|" not in ln or ln.startswith("#") or ln.startswith("T "):
            continue
        rest = ln.partition("|")[2]
        n += 1
        a = c2trace._split_py(rest)
        try:
            av = [c2regs.sval(x) for x in a]
        except ValueError:
            av = ValueError
        try:
            bv = rs.split_sval(rest)
        except ValueError:
            bv = ValueError
        same = a == rs.split(rest) and av == bv and (av is ValueError or [type(x) for x in av] == [type(x) for x in bv])
        ok += same
        if not same and VERBOSE:
            print("    split differs: %r" % rest[:200])
    return n, ok


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def regs_check(log, build, pieces, tmp):
    """(same, nfiles, t_py, t_rs)"""
    out = {}
    for side in ("py", "rs"):
        d = os.path.join(tmp, side)
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        tail = ["--export", os.path.join(d, "%s.json")] + (["--pieces"] if pieces else [])
        if side == "py":
            cmd = [sys.executable, os.path.join(HERE, "tools", "c2regs.py"), "--log", log, "--export-only"] + tail
            env = dict(os.environ, C2SCOPE_PY="1", C2_BUILD=build)
        else:
            cmd = [RS, "trace", "regs", log, "--c2", build] + tail
            env = dict(os.environ, C2_BUILD=build)
        so, se, rc, t = run(cmd, env)
        files = {f: open(os.path.join(d, f), "rb").read() for f in sorted(os.listdir(d))}
        out[side] = (so.replace(d, "D"), rc, files, t, se)
    py, rs = out["py"], out["rs"]
    same = py[:3] == rs[:3]
    if not same and VERBOSE:
        print("    stdout same %s, rc %s / %s, files %d / %d" % (py[0] == rs[0], py[1], rs[1], len(py[2]), len(rs[2])))
        if py[1]:
            print("    python stderr: %s" % py[4][-500:])
        if rs[1]:
            print("    rust stderr: %s" % rs[4][-500:])
        for f in py[2]:
            if py[2][f] != rs[2].get(f):
                a, b = py[2][f].decode(), rs[2].get(f, b"").decode()
                k = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
                print("    %s differs at %d:\n      py: %r\n      rs: %r" % (f, k, a[max(0, k - 150):k + 100], b[max(0, k - 150):k + 100]))
                break
    return same, len(py[2]), py[3], rs[3], py[1]


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    import c2trace
    if c2trace._RS is None:
        sys.exit("c2scope_py not loaded (C2SCOPE_PY set, or an old build)")
    logs = []
    if "--quick" in sys.argv:
        logs = sorted(glob.glob(os.path.join(HERE, "tests", "data", "trace_rs", "*", "c2trace.log")))
    elif "--logs" in sys.argv:
        for p in sys.argv[sys.argv.index("--logs") + 1:]:
            if p.startswith("-"):
                break
            logs += sorted(glob.glob(os.path.join(p, "**", "c2trace.log"), recursive=True)) if os.path.isdir(p) else [p]
    else:
        r = subprocess.run(["rg", "--files", "--no-ignore", "-g", "c2trace.log", "-g", "!work/cache/**", "work"],
                           capture_output=True, text=True, cwd=HERE)
        logs = [os.path.join(HERE, x) for x in r.stdout.split()]
    maxb = float(arg("--max-mb", "40")) * 1e6
    minb = float(arg("--min-mb", "0")) * 1e6
    logs = sorted((p for p in logs if minb <= os.path.getsize(p) <= maxb), key=os.path.getsize)
    table = build_hooks()
    regs = "--no-regs" not in sys.argv
    tmp = tempfile.mkdtemp(prefix="trace_rs_")
    nlog = oklog = nsplit = oksplit = nreg = okreg = nfiles = 0
    tpy = trs = 0.0
    limit = int(arg("--limit", "0"))
    try:
        for log in logs:
            cfg = os.path.join(os.path.dirname(log), "c2trace.cfg")
            rb = regs_build(cfg, table) if regs and os.path.exists(cfg) else None
            if limit and nlog >= limit:
                break
            nlog += 1
            n, ok = split_check(log)
            nsplit += n
            oksplit += ok
            line = "split %d/%d" % (ok, n)
            same = ok == n
            if rb:
                s, nf, a, b, prc = regs_check(log, rb[0], rb[1], tmp)
                nreg += 1
                okreg += s
                nfiles += nf if s else 0
                tpy += a
                trs += b
                same = same and s
                line += ", regs %s%s %s: %d snapshot%s%s, py %.2f s rs %.2f s" % (
                    rb[0], " --pieces" if rb[1] else "", "same" if s else "DIFF", nf, "" if nf == 1 else "s",
                    " (both: no function, rc %d)" % prc if prc else "", a, b)
            oklog += same
            print("  %-4s %-90s %7.1f MB  %s" % ("ok" if same else "DIFF", os.path.relpath(log, HERE)[-90:],
                                                  os.path.getsize(log) / 1e6, line), flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("split: %d/%d event lines agree" % (oksplit, nsplit))
    print("regs: %d/%d logs agree (%d snapshot files), python %.1f s, rust %.1f s" % (okreg, nreg, nfiles, tpy, trs))
    print("%d/%d logs agree" % (oklog, nlog))
    return 0 if oklog == nlog else 1


if __name__ == "__main__":
    sys.exit(main())
