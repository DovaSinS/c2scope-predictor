#!/usr/bin/env python3
"""Differential test: the C c2trace.dll (DLL_SRC in tools/c2trace.py, in work/toolchain/c2-17.00.61030-x64-trace)
against its Rust port (tools/c2rs/crates/c2trace_dll, copied into work/toolchain/c2-17.00.61030-x64-trace-rs).

Each case runs a Python tool (C2_BUILD=17.00, CCACHE=0) with c2trace.run_trace wrapped so every traced compile it
makes keeps its c2trace.cfg, cl args and C2FORCE text. Each kept compile is then replayed with cl.exe from both
toolchains (same args: /nologo /c /O2 + flags + /FAsc /Fa /Fo + source; msvc.env() with VS8_ROOT = the toolchain;
C2TRACE_CFG / C2TRACE_LOG / C2FORCE set), and the logs are compared. The C DLL runs twice first, the second time with
a 1000-byte dummy environment variable: that moves the CRT's start-up heap use, so output that depends on heap
layout (a stale name pointer whose freed bytes print as `.E.P.E...` in one layout and `s8192` in another, as the
Rust DLL's CRT layout does) shows up as C-vs-C noise. A DIFF is retried up to 3 times in all: the Rust run again
(thread timing) and the second C run with a 2000- / 3000-byte pad (a heap block the first pad did not move). The C
DLL's own logs
differ run to run in three ways: c2 17.00 generates code on 4 worker threads (docs/c2/port-1700.md), so which thread
logs first and the `# thread N` lines are timing; heap and stack addresses differ (ASLR, and the DLL's own heap use
shifts c2's, so heap reuse differs too); specs that read memory c2 never wrote (a `*N` dump past the live entries,
stack words below c2's frame, which hold the hook code's own stale data) read garbage; and in a log without a `func`
filter the threads' events interleave by timing. So:
  - `# thread N` lines are dropped from all three logs;
  - a case whose cfg logs every function (symkeys) gets a `func` line in the replayed cfg (both DLLs alike);
  - a log is "ok" when byte-identical, or else when it has the same lines and separators and every token that
    differs from the first C log is masked: one where the two C runs differ too; an address-like value on either
    side (hex >= 0x10000: ASLR, heap reuse, a stale pointer); a field (line kind + hook id + group + index) the two
    C runs print differently on some line, not as addresses (symbol keys: a counter c2's threads share); or a token
    at or after the first place in the same group (a `[...]` list or the text after `|`, never a line's head)
    where the two C runs differ in a value that is not address-like, or in any value in a group of 64+ tokens (a
    raw `#N` / `*N` dump: past the live entries it reads heap c2 never wrote, block headers included). Everything
    else (seq, depth, hook id, opcodes, names, counts, the live entries of a dump) must be equal.
NONDET: the two C runs differ in line count or shape (the compare cannot judge that case).

usage: python tests/c2trace_dll_rs_diff.py [-v] [--quick] [--only RE] [--max-calls N] [--keep DIR]
  --quick       tests/data cases and 3 golden functions only (default: every golden function, and big6 o_1c)
  --max-calls   replay at most N traced compiles per case (default 3)
  --keep DIR    keep the work dir (cfgs, logs) instead of deleting it
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
TC_C = os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64-trace")
TC_RS = TC_C + "-rs"
DATA = os.path.join(HERE, "tests", "data")
GOLDEN = os.path.join(F4WORK, "tmp", "golden")
F4INC = os.path.join(F4WORK, "f4check", "f4check", "include")
BIG = os.path.join(F4WORK, "tmp", "big6", "o_1c.cpp")
PY = os.path.join(HERE, ".venv", "Scripts", "python.exe") if os.name == "nt" else sys.executable
if not os.path.isfile(PY):
    PY = sys.executable
VERBOSE = "-v" in sys.argv


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


# runs a tool with c2trace.run_trace wrapped: each call keeps its cfg / log in KEEP/NN plus call.json
WRAP = r"""
import json, os, runpy, sys, threading
tools, base, tool = sys.argv[1], sys.argv[2], sys.argv[3]
sys.argv = [os.path.join(tools, tool)] + sys.argv[4:]
sys.path.insert(0, tools)
import c2trace
orig, lock, n = c2trace.run_trace, threading.Lock(), [0]
def run_trace(src, hook_texts, cl, maxn=None, keep=None, exit_all=False, quiet=False, func=None, force=None):
    with lock:
        d = os.path.join(base, "%03d" % n[0]); n[0] += 1
    ff = c2trace.force_file(force)
    rec = {"src": os.path.abspath(src), "cl": list(cl), "force": open(ff, errors="replace").read() if ff else None}
    r = orig(src, hook_texts, cl, maxn, d, exit_all, quiet, func, force)
    json.dump(rec, open(os.path.join(d, "call.json"), "w"))
    return r
c2trace.run_trace = run_trace
if tool == "c2trace.py":
    sys.exit(c2trace.pipe_safe(c2trace.main))
runpy.run_path(sys.argv[0], run_name="__main__")
"""

_ENVS = {}


def tc_env(tc):
    """msvc.env() for toolchain tc (VS8_ROOT names it), computed once in a child."""
    if tc not in _ENVS:
        e = dict(os.environ, VS8_ROOT=tc)
        p = subprocess.run([PY, "-c", "import json, sys; sys.path.insert(0, %r); import msvc; "
                            "print(json.dumps(msvc.env()))" % TOOLS], capture_output=True, text=True, env=e, cwd=HERE)
        if p.returncode:
            sys.exit("msvc.env() failed: " + p.stderr)
        _ENVS[tc] = json.loads(p.stdout)
        for k in ("C2TRACE_CFG", "C2TRACE_LOG", "C2FORCE", "C2FORCE_MORE", "C2TRACE_MAXLOG_MB"):
            _ENVS[tc].pop(k, None)
    return _ENVS[tc]


def gen(name, tool, args, work, env_extra=None):
    """Run the tool; returns the kept call dirs (cfg + call.json)."""
    keep = os.path.join(work, name)
    os.makedirs(keep, exist_ok=True)
    env = dict(os.environ, C2_BUILD="17.00", CCACHE="0", MSYS_NO_PATHCONV="1")
    env.update({k: v for k, v in (env_extra or {}).items() if k != "_pin"})
    p = subprocess.run([PY, "-c", WRAP, TOOLS, keep, tool] + args, capture_output=True, text=True, env=env, cwd=HERE,
                       errors="replace")
    calls = sorted(d for d in glob.glob(os.path.join(keep, "[0-9][0-9][0-9]"))
                   if os.path.isfile(os.path.join(d, "call.json")) and os.path.isfile(os.path.join(d, "c2trace.cfg")))
    if not calls:
        raise RuntimeError("%s: no traced compile kept (rc %d)\n%s" % (name, p.returncode, (p.stderr or p.stdout)[-1500:]))
    return calls


def replay(tc, call, tag, pin=None, pad=0):
    """cl.exe from toolchain tc on the kept cfg (pin: a `func` line added; pad: a dummy environment variable of that
    many bytes, which moves the CRTs' start-up heap use and so c2's heap layout); returns the log bytes."""
    rec = json.load(open(os.path.join(call, "call.json")))
    cfg = os.path.join(call, "c2trace.cfg")
    if pin:
        lines = open(cfg).read().split("\n")
        cfg = os.path.join(call, "c2trace_pin.cfg")
        with open(cfg, "w") as f:
            f.write("\n".join(lines[:1] + ["func " + pin] + lines[1:]))
    out = os.path.join(call, "r_" + tag)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    stem = os.path.splitext(os.path.basename(rec["src"]))[0]
    log = os.path.join(out, "c2trace.log")
    env = dict(tc_env(tc), C2TRACE_CFG=cfg, C2TRACE_LOG=log)
    if pad:
        env["C2TRACE_TEST_PAD"] = "x" * pad
    if rec["force"] is not None:
        ff = os.path.join(call, "c2force.txt")
        with open(ff, "w") as f:
            f.write(rec["force"])
        env["C2FORCE"] = ff
    args = ([os.path.join(tc, "VC", "Bin", "cl.exe"), "/nologo", "/c", "/O2"] + rec["cl"] +
            ["/FAsc", "/Fa" + os.path.join(out, stem + ".asm"), "/Fo" + os.path.join(out, stem + ".obj"), rec["src"]])
    p = subprocess.run(args, capture_output=True, env=env, cwd=out)
    if not os.path.exists(log):
        raise RuntimeError("%s %s: no log (cl rc %d)\n%s" % (call, tag, p.returncode, p.stdout.decode(errors="replace")[-800:]))
    return open(log, "rb").read()


SEP = re.compile(rb'([\s|<>:,\[\]+()"=]+)')
HEX = re.compile(rb'[0-9a-f]{5,8}')
QUOTE = re.compile(rb'("[^"]*")')


def addr(t):
    return HEX.fullmatch(t) is not None and int(t, 16) >= 0x10000


def split(line):
    """SEP.split, but a quoted string is one token (a garbage string read from the heap can hold `:` or `(`)."""
    parts = QUOTE.split(line)
    res = SEP.split(parts[0])
    for i in range(1, len(parts), 2):
        nxt = SEP.split(parts[i + 1])
        res[-1] += parts[i] + nxt[0]
        res.extend(nxt[1:])
    return res


def fields(tx, ty):
    """[(field key, group, C1 token, C2 token)] of one split line. Group: 0 = the line's head, +1 at each `[`, `]`,
    `|`; field key: the line kind (E / X with the hook id, T with its letter, else the first token), group, index."""
    kind = (tx[0], tx[6] if tx[0] in (b"E", b"X") and len(tx) > 6 else tx[2] if len(tx) > 2 else b"")
    out, grp, idx = [], 0, 0
    for k, (u, v) in enumerate(zip(tx[::2], ty[::2])):
        if k and any(c in tx[2 * k - 1] for c in b"[]|"):
            grp, idx = grp + 1, 0
        out.append(((kind, grp, idx), grp, u, v))
        idx += 1
    return out


def compare(a, a2, b):
    """(verdict, note) for C logs a, a2 and Rust log b (see the module doc)."""
    if a == b:
        return "ok", ""
    la, l2, lb = ([ln for ln in x.split(b"\n") if not ln.startswith(b"# thread ")] for x in (a, a2, b))
    if la == lb:
        return "ok", "`# thread` lines differ"
    if len(la) != len(l2):
        return "NONDET", "C runs have %d / %d lines" % (len(la), len(l2))
    if len(la) != len(lb):
        return "DIFF", first_diff(b"\n".join(la), b"\n".join(lb))
    noisycol = set()                         # fields the two C runs print differently somewhere (not as addresses)
    for i, (x, y) in enumerate(zip(la, l2)):
        if x != y:
            tx, ty = split(x), split(y)
            if len(tx) != len(ty) or tx[1::2] != ty[1::2]:
                return "NONDET", "C runs differ in shape at line %d" % (i + 1)
            noisycol.update(key for key, _g, u, v in fields(tx, ty) if u != v and not (addr(u) or addr(v)))
    masked = 0
    for i, (x, y, z) in enumerate(zip(la, l2, lb)):
        if x == z:
            continue
        tx, ty, tz = split(x), split(y), split(z)
        if len(tx) != len(tz) or tx[1::2] != tz[1::2]:
            return "DIFF", "line %d:\n        C : %r\n        rs: %r" % (i + 1, x[:200], z[:200])
        noisy = set()                        # groups in which the C runs differed (not as addresses) on this line
        fl = fields(tx, ty)
        size = {}
        for _k, grp, _u, _v in fl:
            size[grp] = size.get(grp, 0) + 1
        for (key, grp, u, v), w in zip(fl, tz[::2]):
            if grp and u != v and (size[grp] >= 64 or not (addr(u) or addr(v))):
                noisy.add(grp)
            if u == w:
                continue
            if not (u != v or grp in noisy or key in noisycol or addr(u) or addr(w)):
                return "DIFF", "line %d, %r vs %r:\n        C : %r\n        rs: %r" % (i + 1, u, w, x[:200], z[:200])
            masked += 1
    return "ok", "%d tokens masked" % masked


def first_diff(a, b):
    la, lb = a.split(b"\n"), b.split(b"\n")
    for k, (x, y) in enumerate(zip(la, lb)):
        if x != y:
            return "line %d:\n        C : %r\n        rs: %r" % (k + 1, x[:200], y[:200])
    return "lengths %d / %d lines" % (len(la), len(lb))


def golden():
    """[(addr, src, func)] from tmp/golden/summary.json (unique addresses, MATCH dirs present)."""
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
    """(name, tool, args, env_extra)."""
    T17 = ["/GS-"]
    ic, ab, lc = (os.path.join(DATA, f) for f in ("icount17.cpp", "absent17.cpp", "loadcse17.cpp"))
    la, lb = os.path.join(DATA, "ltcg17_a.cpp"), os.path.join(DATA, "ltcg17_b.cpp")
    sw = os.path.join(DATA, "sched17", "schedwant17.c")
    fr = os.path.join(DATA, "slots17", "frames.cpp")
    sk = os.path.join(DATA, "symkeys.cpp")
    cs = [
        ("il_plain icount17 cse_ours", "c2trace.py", ["il", ic, "--func", "cse_ours", "--plain", "--"] + T17, None),
        ("il_ext icount17 cse_ours", "c2trace.py", ["il", ic, "--func", "cse_ours", "--"] + T17, None),
        ("il_ext icount17 dom_ours", "c2trace.py", ["il", ic, "--func", "dom_ours", "--"] + T17, None),
        ("il_ext absent17 Find", "c2trace.py", ["il", ab, "--func", "Find", "--"] + T17, None),
        ("il_plain loadcse17 bit_and_or", "c2trace.py", ["il", lc, "--func", "bit_and_or", "--plain", "--"] + T17, None),
        ("il_ext ltcg17_a c12", "c2trace.py", ["il", la, "--func", "c12", "--"] + T17, None),
        ("il_ext ltcg17_b fxmm", "c2trace.py", ["il", lb, "--func", "fxmm", "--"] + T17, None),
        ("c2ncol absent17 Find", "c2ncol.py", [ab, "--func", "Find", "--why", "--"] + T17, None),
        ("c2ncol icount17 inv_ours", "c2ncol.py", [ic, "--func", "inv_ours", "--why", "--"] + T17, None),
        ("c2sched17 schedwant17 swmove", "c2sched17.py", [sw, "--func", "swmove", "--ready", "--il", "--", "/O2"], None),
        ("slots frames al64", "c2trace.py", ["slots", fr, "--func", "al64", "--", "/O2", "/GS"], None),
        ("symkeys keys symkeys kinl", "symkeys.py", ["keys", sk, "--func", "kinl", "--", "/TP", "/O2", "/GS-", "/MD",
                                                       "/EHsc", "/GR"], {"_pin": "kinl"}),
        ("symkeys events symkeys dot", "symkeys.py", ["events", sk, "--func", "dot", "--", "/TP", "/O2", "/GS-", "/MD",
                                                        "/EHsc", "/GR"], {"_pin": "dot"}),
        ("loadcse loadcse17 bit_and_or", "loadcse.py", [lc, "--func", "bit_and_or", "--all", "--"] + T17, None),
        ("loadcse loadcse17 call_arm", "loadcse.py", [lc, "--func", "call_arm", "--all", "--"] + T17, None),
    ]
    # c2force on x64: hand-written directive files, so force_ncol (reg), force_slot64 (slot), force_inline (inline) run
    fdir = os.path.join(work, "_force")
    os.makedirs(fdir, exist_ok=True)
    for nm, fn, text in (("reg", "inv_ours", "reg ?inv_ours@@YAHPEAHHHH@Z s rbx\nreg ?inv_ours@@YAHPEAHHHH@Z i rsi\n"),
                         ("slot", "dom_ours", "slot ?dom_ours@@YAXHH@Z x p1\n"),
                         ("inline", "cse_ours", "inlinelog ?cse_ours@@YAHPEAHH@Z\n"
                                                "inline ?cse_ours@@YAHPEAHH@Z ?h@@YAXH@Z no\n")):
        fp = os.path.join(fdir, nm + ".txt")
        with open(fp, "w") as f:
            f.write(text)
        cs.append(("c2force %s icount17" % nm, "c2trace.py", ["il", ic, "--func", fn, "--"] + T17, {"C2FORCE": fp}))
    gl = golden()
    if "--quick" in sys.argv:
        gl = gl[:3]
    for a, src, fn in gl:
        fl = ["/I" + F4INC, "/GS-", "/MD", "/GR"]
        cs.append(("il_ext golden %s" % a, "c2trace.py", ["il", src, "--func", fn, "--"] + fl, None))
        cs.append(("c2sched17 golden %s" % a, "c2sched17.py", [src, "--func", fn, "--ready", "--"] + fl, None))
        cs.append(("c2ncol golden %s" % a, "c2ncol.py", [src, "--func", fn, "--why", "--"] + fl, None))
        orig = os.path.join(os.path.dirname(src), "orig.s")
        if os.path.isfile(orig):
            cs.append(("icount golden %s" % a, "icount.py", [src, "--func", fn, "--asm-vs", orig, "--"] + fl, None))
    if "--quick" not in sys.argv and os.path.isfile(BIG):
        fn = "??$treeOverlaps@UCompactAndCount_SSE42@hkcdSimdTreeUtils@@@hkcdSimdTreeUtils@@YAXAEBUhkcdSimdTree@@0PEAUPairCollector@0@II@Z"
        fl = ["/I" + F4INC, "/GS-", "/MD", "/GR"]
        cs.append(("il_ext big6 o_1c", "c2trace.py", ["il", BIG, "--func", fn, "--"] + fl, None))
        cs.append(("c2ncol big6 o_1c", "c2ncol.py", [BIG, "--func", fn, "--why", "--"] + fl, None))
        cs.append(("c2sched17 big6 o_1c", "c2sched17.py", [BIG, "--func", fn, "--ready", "--"] + fl, None))
    return cs


def main():
    for tc in (TC_C, TC_RS):
        if not os.path.isfile(os.path.join(tc, "VC", "Bin", "c2trace.dll")):
            sys.exit("missing " + os.path.join(tc, "VC", "Bin", "c2trace.dll"))
    only = arg("--only")
    maxc = int(arg("--max-calls", "3"))
    work = arg("--keep") or tempfile.mkdtemp(prefix="c2trace_dll_rs_")
    os.makedirs(work, exist_ok=True)
    res = {"ok": 0, "DIFF": 0, "NONDET": 0, "ERR": 0}
    exact = 0
    t0 = time.time()
    try:
        for k, (name, tool, args, env_ex) in enumerate(cases(work)):
            if only and not re.search(only, name):
                continue
            t = time.time()
            try:
                calls = gen("%03d" % k, tool, args, work, env_ex)
                verdict, note, nb = "ok", "", 0
                for c in calls[:maxc]:
                    pin = (env_ex or {}).get("_pin")
                    a, a2 = replay(TC_C, c, "c1", pin), replay(TC_C, c, "c2", pin, pad=1000)
                    nb += len(a)
                    for tries in range(3):       # a DIFF is retried: thread timing can land on a field once, and a
                        if tries:                # heap block one pad does not move another may
                            a2 = replay(TC_C, c, "c2", pin, pad=1000 * (tries + 1))
                        v, why = compare(a, a2, replay(TC_RS, c, "rs", pin))
                        if v != "DIFF":
                            break
                    if tries and v == "ok":
                        why += " (Rust run %d of 3)" % (tries + 1)
                    if v != "ok":
                        verdict, note = v, "%s: %s" % (os.path.basename(c), why)
                        break
                    note = why
            except RuntimeError as e:
                verdict, note, calls, nb = "ERR", str(e), [], 0
            res[verdict] += 1
            exact += verdict == "ok" and not note
            print("  %-6s %-44s %2d of %2d compiles  %9d log bytes  %5.1f s" % (
                verdict, name, min(len(calls), maxc), len(calls), nb, time.time() - t), flush=True)
            if note and (VERBOSE or verdict != "ok"):
                print("        " + note.replace("\n", "\n        "))
        n = sum(res.values())
        print("%d/%d cases agree (%d byte-identical, the rest within the C DLL's own noise; %d DIFF, %d NONDET, %d ERR) "
              "in %.0f s" % (res["ok"], n, exact, res["DIFF"], res["NONDET"], res["ERR"], time.time() - t0))
        sys.exit(0 if res["ok"] == n else 1)
    finally:
        if not arg("--keep"):
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
