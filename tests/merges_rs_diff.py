#!/usr/bin/env python3
"""Differential test: tools/c2merges.py (pure Python, C2SCOPE_PY=1) against `c2scope merges` (Rust).

Traces real 17.00 x64 sources (symkeys.cpp plus available Fallout 4 units) with c2merges' hooks, then compares
Python vs Rust output byte-for-byte across default, --pairs, --all, --pairs --all, and --off modes.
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
CM = os.path.join(HERE, "tools", "c2merges.py")
RS = os.environ.get("C2SCOPE_RS") or os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
VERBOSE = "-v" in sys.argv
OFF_RX = re.compile(r"@([0-9a-fA-F]{4,8})\b")


SCRATCH_BANNER = "c2 17.00.61030-x64: 'scratch' events are not ported to this build (docs/c2/port-1700.md); tools that read them have no data\n"


def run_cmd(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=env, cwd=HERE)
    err = r.stderr.replace("\r\n", "\n").replace(SCRATCH_BANNER, "")
    return r.stdout.replace("\r\n", "\n"), err, r.returncode, time.time() - t


def build_trace(src, func, cl_flags, keep_dir, env_py):
    os.makedirs(keep_dir, exist_ok=True)
    cmd = [sys.executable, CM, src, "--func", func, "--keep", keep_dir, "--"] + cl_flags
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=env_py, cwd=HERE)
    log_path = os.path.join(keep_dir, "c2trace.log")
    return r.returncode, log_path, r.stdout, r.stderr


def main():
    if not os.path.isfile(RS):
        sys.exit("missing Rust binary: %s" % RS)
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")

    cases = [
        ("symkeys.cpp", os.path.join(HERE, "tests", "data", "symkeys.cpp"), "", ["/TP", "/O2", "/GS-", "/MD", "/EHsc", "/GR"]),
    ]
    f4_inc = os.path.join(F4WORK, "f4check", "include")
    offline = os.path.join(F4WORK, "claims", "offline")
    big = os.path.join(F4WORK, "claims", "gemini", "big", "0x141861c30", "fb2", "s5.cpp")
    f4_candidates = [
        ("0x14175bc90", os.path.join(offline, "0x14175bc90", "MATCH.cpp"), os.path.join(offline, "0x14175bc90", "pack.json")),
        ("0x141ac3750", os.path.join(offline, "0x141ac3750", "MATCH.cpp"), os.path.join(offline, "0x141ac3750", "pack.json")),
        ("0x140e83fb0", os.path.join(offline, "0x140e83fb0", "w001_t1.cpp"), os.path.join(offline, "0x140e83fb0", "pack.json")),
        ("0x140bd5f20", os.path.join(offline, "0x140bd5f20", "MATCH.cpp"), os.path.join(offline, "0x140bd5f20", "pack.json")),
    ]
    for label, src, pj_path in f4_candidates:
        if os.path.isfile(src) and os.path.isfile(pj_path):
            pj = json.load(open(pj_path))
            flags = ["/TP"] + list(pj.get("flags") or ["/O2", "/GS-", "/MD", "/EHsc", "/GR"])
            if os.path.isdir(f4_inc):
                flags.append("/I" + f4_inc)
            nm = pj.get("name", "")
            cases.append((label, src, "" if nm.startswith("FUN_") else nm, flags))
    if os.path.isfile(big):
        flags = ["/TP", "/O2", "/GS-", "/MD", "/GR"]
        if os.path.isdir(f4_inc):
            flags.append("/I" + f4_inc)
        cases.append(("0x141861c30_s5", big, "treeOverlaps", flags))

    tmp_root = tempfile.mkdtemp(prefix="merges_rs_diff_")
    total = ok = 0
    bad = []
    try:
        for label, src, func, flags in cases:
            keep = os.path.join(tmp_root, label)
            rc, log_path, out, err = build_trace(src, func, flags, keep, env_py)
            if not os.path.isfile(log_path):
                print("  SKIP %-20s (no trace log: rc=%d %s)" % (label, rc, err.strip().splitlines()[-1:] or ""))
                continue

            sub_flags = [
                ("default", []),
                ("pairs", ["--pairs"]),
                ("all", ["--all"]),
                ("pairs+all", ["--pairs", "--all"]),
            ]

            first_out = None
            for mode_name, extra in sub_flags:
                args = ["--from", log_path, "--func", func] + extra
                py = run_cmd([sys.executable, CM] + args, env_py)
                rs = run_cmd([RS, "merges"] + args, env_rs)
                if first_out is None:
                    first_out = py[0]
                same = py[:3] == rs[:3]
                total += 1
                ok += int(same)
                if not same:
                    bad.append(f"{label}/{mode_name}")
                print("  %-6s %-32s py %5.2fs  rs %5.2fs  (%d lines)" % (
                    "ok" if same else "DIFF",
                    f"{label}/{mode_name}",
                    py[3],
                    rs[3],
                    py[0].count("\n"),
                ), flush=True)
                if not same and VERBOSE:
                    for tag, a, b in (("stdout", py[0], rs[0]), ("stderr", py[1], rs[1])):
                        d = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=2))
                        if d:
                            print("    [%s rc %s vs %s]" % (tag, py[2], rs[2]))
                            for ln in d[:40]:
                                print("    " + ln)

            # Also test --off filtering using real offsets found in the --pairs --all output
            py_pa, _, _, _ = run_cmd([sys.executable, CM, "--from", log_path, "--func", func, "--pairs", "--all"], env_py)
            offs = sorted(set(OFF_RX.findall(py_pa)))[:3]
            if offs:
                off_arg = ",".join(offs)
                args = ["--from", log_path, "--func", func, "--pairs", "--all", "--off", off_arg]
                py = run_cmd([sys.executable, CM] + args, env_py)
                rs = run_cmd([RS, "merges"] + args, env_rs)
                same = py[:3] == rs[:3]
                total += 1
                ok += int(same)
                if not same:
                    bad.append(f"{label}/off")
                print("  %-6s %-32s py %5.2fs  rs %5.2fs  (%d lines)" % (
                    "ok" if same else "DIFF",
                    f"{label}/off({off_arg})",
                    py[3],
                    rs[3],
                    py[0].count("\n"),
                ), flush=True)

        # Wrapper end-to-end check without C2SCOPE_PY=1 vs C2SCOPE_PY=1 on symkeys.cpp
        w_args = [os.path.join(HERE, "tests", "data", "symkeys.cpp"), "--func", "kinl", "--pairs", "--all", "--", "/TP", "/O2", "/GS-", "/MD", "/EHsc", "/GR"]
        py_w = run_cmd([sys.executable, CM] + w_args, env_py)
        rs_w = run_cmd([sys.executable, CM] + w_args, env_rs)
        same_w = (py_w[0], py_w[2]) == (rs_w[0], rs_w[2])
        total += 1
        ok += int(same_w)
        if not same_w:
            bad.append("wrapper/kinl")
        print("  %-6s %-32s py %5.2fs  rs %5.2fs  (%d lines)" % (
            "ok" if same_w else "DIFF",
            "wrapper_e2e/kinl",
            py_w[3],
            rs_w[3],
            py_w[0].count("\n"),
        ), flush=True)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    print("%d/%d cases agree" % (ok, total))
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
