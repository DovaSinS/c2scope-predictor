#!/usr/bin/env python3
"""Differential test: Python (C2SCOPE_PY=1) against Rust (`c2scope trace run`)
for `tools/c2trace.py` (`run_trace` / `parse_hook` / `steal_len` / `write_cfg` / `cl.exe`) on cl 17.00 x64.

usage: python tests/trace_runner_rs_diff.py [-v]
"""
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
TOOLS = os.path.join(HERE, "tools")
VERBOSE = "-v" in sys.argv


def py_trace(src, hooks, cl, func, tmp_dir, env_extra=None):
    code = (
        "import json, os, sys; sys.path.insert(0, %r); import c2trace; "
        "_, hk, rc, out, log = c2trace.run_trace(%r, %r, %r, keep=%r, quiet=True, func=%r); "
        "print(json.dumps({'hooks': hk, 'rc': rc, 'out': out, 'log_len': len(log), "
        "'lines': [l for l in log.splitlines() if l.startswith(('E ', 'X ', '# end'))]}))"
    ) % (TOOLS, src, hooks, cl, tmp_dir, func)
    env = dict(os.environ, C2_BUILD="17.00", C2SCOPE_PY="1", CCACHE="0")
    if env_extra:
        env.update(env_extra)
    t = time.time()
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=HERE)
    dt = time.time() - t
    if p.returncode != 0:
        raise RuntimeError(f"py rc={p.returncode}: {p.stderr}\n{p.stdout}")
    cfg = open(os.path.join(tmp_dir, "c2trace.cfg")).read()
    return json.loads(p.stdout), cfg, dt


def rs_trace(src, hooks, cl, func, tmp_dir, env_extra=None):
    env = dict(os.environ, C2_BUILD="17.00")
    env.pop("C2SCOPE_PY", None)
    if env_extra:
        env.update(env_extra)
    meta_path = os.path.join(tmp_dir, "meta.json")
    cmd = [RS, "trace", "run", src, "--c2", "17.00", "--out-dir", tmp_dir,
           "--func", func if func is not None else "", "--json-meta", meta_path]
    for h in hooks:
        cmd.extend(["--hook", h])
    cmd.append("--")
    cmd.extend(cl)
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    dt = time.time() - t
    if p.returncode != 0:
        raise RuntimeError(f"rs rc={p.returncode}: {p.stderr}\n{p.stdout}")
    meta = json.load(open(meta_path))
    cfg = open(meta["cfg_path"]).read()
    log = open(meta["log_path"], errors="replace").read()
    meta["log_len"] = len(log)
    meta["lines"] = [l for l in log.splitlines() if l.startswith(("E ", "X ", "# end"))]
    return meta, cfg, dt


def norm_events(lines):
    """Normalize runtime stack/heap pointers inside E/X event lines while preserving hook ids, depth, opcode structure."""
    out = []
    for ln in lines:
        if ln.startswith("# end"):
            out.append("# end")
            continue
        if "|" in ln:
            head, _, rest = ln.partition("|")
            f = head.split()
            # E <seq> <depth> <hid> regs...
            tag = f[0]
            depth = f[2]
            hid = f[3]
            qname = rest.split('"')[1] if '"' in rest else ""
            out.append(f"{tag} d={depth} h={hid} fn={qname}")
    return out


def diff_case(name, src, hooks, cl, func, tmp, env_extra=None):
    d_py = os.path.join(tmp, name + "_py")
    d_rs = os.path.join(tmp, name + "_rs")
    os.makedirs(d_py, exist_ok=True)
    os.makedirs(d_rs, exist_ok=True)

    py_m, py_cfg, tp = py_trace(src, hooks, cl, func, d_py, env_extra)
    rs_m, rs_cfg, tr = rs_trace(src, hooks, cl, func, d_rs, env_extra)

    py_hk = [(h["va"], h["name"], h["entry"], h["e"], h["x"]) for h in py_m["hooks"]]
    rs_hk = [(h["va"], h["name"], h["entry"], h["e"], h["x"]) for h in rs_m["hooks"]]

    py_ev = norm_events(py_m["lines"])
    rs_ev = norm_events(rs_m["lines"])

    same = (
        py_cfg == rs_cfg
        and py_hk == rs_hk
        and py_m["rc"] == rs_m["rc"]
        and py_m["out"].strip() == rs_m["out"].strip()
        and py_ev == rs_ev
    )
    if VERBOSE or not same:
        print("  %-4s %-56s py %5.2f s  rs %5.2f s" % (
            "ok" if same else "DIFF", name, tp, tr), flush=True)
    if not same and VERBOSE:
        if py_cfg != rs_cfg:
            for ln in list(difflib.unified_diff(py_cfg.splitlines(), rs_cfg.splitlines(), "py cfg", "rs cfg", lineterm="", n=2))[:30]:
                print("      " + ln)
        if py_hk != rs_hk:
            print("      hooks diff:", py_hk[:3], "vs", rs_hk[:3])
        if py_ev != rs_ev:
            for ln in list(difflib.unified_diff(py_ev, rs_ev, "py ev", "rs ev", lineterm="", n=2))[:30]:
                print("      " + ln)
        if py_m["rc"] != rs_m["rc"] or py_m["out"] != rs_m["out"]:
            print("      rc:", py_m["rc"], rs_m["rc"], "out:", repr(py_m["out"]), repr(rs_m["out"]))
    return same, tp, tr


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="trace_runner_rs_")
    n = ok = 0
    tpy = trs = 0.0
    try:
        ic17 = os.path.join(HERE, "tests", "data", "icount17.cpp")
        sc17 = os.path.join(HERE, "tests", "data", "sched17", "schedwant17.c")
        frames = os.path.join(HERE, "tests", "data", "slots17", "frames.cpp")

        cases = [
            ("ncolor_hook", ic17, ["@NColor@4=g10304a04>dccc>0>0>4$,s1"], ["/O2"], "cse_ours", None),
            ("encode_ilpas", ic17, ["@Encode@4=g10304a04>dccc>0>0>4$,g10304a04>dccc>0>8>0>0x1c%"], ["/O2"], "cse_ours", {"C2TRACE_ILPAS": "1"}),
            ("sched_hooks", sc17, ["@Schedule@8", "@Schedule@8+0x6"], ["/O2"], "", None),
            ("slots_frames", frames, ["@NColor@4", "10066390+0x6"], ["/O2", "/GS"], "al64", None),
        ]

        for name, src, hooks, cl, func, env_ex in cases:
            same, tp, tr = diff_case(name, src, hooks, cl, func, tmp, env_ex)
            n += 1
            ok += int(same)
            tpy += tp
            trs += tr

        # Also test c2trace.run_trace wrapper delegation (C2SCOPE_PY unset -> uses Rust runner + ccache)
        d_wpy = os.path.join(tmp, "wrap_py")
        d_wrs = os.path.join(tmp, "wrap_rs")
        os.makedirs(d_wpy, exist_ok=True)
        os.makedirs(d_wrs, exist_ok=True)
        def run_wrap(d, c2py):
            e = dict(os.environ, C2_BUILD="17.00", CCACHE="0")
            if c2py:
                e["C2SCOPE_PY"] = "1"
            else:
                e.pop("C2SCOPE_PY", None)
            t0 = time.time()
            p = subprocess.run([sys.executable, "-c", (
                "import json, sys; sys.path.insert(0, %r); import c2trace; "
                "_, hk, rc, out, log = c2trace.run_trace(%r, %r, %r, keep=%r, quiet=True, func='cse_ours'); "
                "print(json.dumps({'hooks': hk, 'rc': rc, 'ev': len([l for l in log.splitlines() if l.startswith(('E ', 'X '))])}))"
            ) % (TOOLS, ic17, ["@NColor@4=g10304a04>dccc>0>0>4$,s1"], ["/O2"], d)],
                capture_output=True, text=True, env=e, cwd=HERE)
            return json.loads(p.stdout), open(os.path.join(d, "c2trace.cfg")).read(), time.time() - t0
        wp, wcfg_p, wtp = run_wrap(d_wpy, True)
        wr, wcfg_r, wtr = run_wrap(d_wrs, False)
        wsame = (wp == wr and wcfg_p == wcfg_r)
        n += 1
        ok += int(wsame)
        tpy += wtp
        trs += wtr
        if VERBOSE or not wsame:
            print("  %-4s %-56s py %5.2f s  rs %5.2f s" % ("ok" if wsame else "DIFF", "c2trace_wrapper_e2e", wtp, wtr), flush=True)
            if not wsame:
                print("      wp:", wp)
                print("      wr:", wr)
                if wcfg_p != wcfg_r:
                    for ln in list(difflib.unified_diff(wcfg_p.splitlines(), wcfg_r.splitlines(), "py cfg", "rs cfg", lineterm="", n=2))[:20]:
                        print("      " + ln)

        print("%d/%d cases agree (python %.2f s, rust %.2f s)" % (ok, n, tpy, trs))
        sys.exit(0 if ok == n else 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
