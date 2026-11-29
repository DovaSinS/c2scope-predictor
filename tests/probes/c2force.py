# c2force (docs/c2/c2force.md, ticket T32): ChoosePhysReg's register forced for named webs. tests/data/c2force/force.c
# on the current C2_BUILD (the same outcomes on 15.00, 14.00, 13.10.3077 and 13.10.3052), plus the offline check of
# every build's decision point (no compile). The forced builds are linked with tests/data/c2force/driver.c and run:
# their output must equal the unforced build's.
import re as _re, subprocess as _sp, sys as _sys


def _c2force(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _dirs(out):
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


def c2force_tests():
    import glob as _glob
    out = _c2force("--hookchk")
    rows = dict(_re.findall(r"^(\S+)\s+(ok|.+)$", out, _re.M))
    check("c2force --hookchk: the decision point of 14.00, 15.00, 13.10.3077, 13.10.3052 (offline)",
          [rows.get(b) for b in ("14.00", "15.00", "13.10.3077", "13.10.3052")], ["ok"] * 4)
    if lacking("regs") or X64 or ARCH:
        skip("c2force: forced compiles (8 checks)", lacking("regs") or "x86 Color only")
        return
    if not (_c2b.get("force") if _c2b.table() is not None else True):
        skip("c2force: forced compiles (8 checks)", "no decision point in this build's table (key \"force\")")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "force.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "driver.c")
    out = _c2force(src, "--func", "sum", "--force", "reg:i=esi", "--force", "reg:a=eax", "--force", "reg:n=xmm0",
                   "--force", "reg:t=esp", "--force", "reg:k=ebx", "--force", "reg:zz=ebx", "--run", drv)
    check("c2force sum: i=esi applied; a=eax interferes, n=xmm0 class, t=esp reserved; k, zz not reached",
          _dirs(out), {"i=esi": "applied", "a=eax": "REFUSED interferes", "n=xmm0": "REFUSED class",
                       "t=esp": "REFUSED reserved", "k=ebx": "not reached", "zz=ebx": "not reached"})
    check("c2force sum: a's eax is held by the coloured neighbour t132",
          bool(_re.search(r"reg a .* interferes: t132 holds it", out)), True)
    m = _re.search(r"^# registers that moved \(regs, unforced -> forced\): (.*)$", out, _re.M)
    check("c2force sum: the others shift as rasim pref:i:esi predicts (t132 eax, s ecx, t edx), same 28 instructions",
          (m.group(1) if m else None, bool(_re.search(r"bdiff \d+ \(28 -> 28 instructions\)", out))),
          ("i eax->esi t132 ecx->eax s edx->ecx t esi->edx", True))
    check("c2force sum: the forced program prints what the unforced one prints",
          bool(_re.search(r"^# run driver\.c: unforced rc 0, forced rc 0, outputs EQUAL", out, _re.M)), True)
    out = _c2force(src, "--func", "bytes", "--force", "reg:c=esi")
    check("c2force bytes: c (a byte value) refused esi: no byte form", _dirs(out), {"c=esi": "REFUSED byte"})
    out = _c2force(src, "--func", "bytes", "--force", "reg:c=ebx", "--run", drv)
    check("c2force bytes: c=ebx applied, and the program's output is unchanged",
          (_dirs(out), bool(_re.search(r"outputs EQUAL", out))), ({"c=ebx": "applied"}, True))
    out = _c2force(src, "--func", "across", "--force", "reg:x=eax")
    check("c2force across: x lives across a call: eax refused (clobbered, no coloured neighbour has it)",
          (_dirs(out), bool(_re.search(r"interferes: no coloured neighbour has it: a call", out))),
          ({"x=eax": "REFUSED interferes"}, True))
    out = _c2force(src, "--func", "across", "--force", "reg:y=ebp", "--", "/Oy-")
    check("c2force across /Oy-: ebp refused (the frame pointer)", _dirs(out), {"y=ebp": "REFUSED reserved"})


c2force_tests()


def _slots(out):
    """{VAR=OFF: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's slot lines."""
    d = {}
    for m in _re.finditer(r"^  slot (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r": (\w[\w-]*)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if "already" in m.group(4) else "applied"
        else:
            d[k] = "not reached"
    return d


def c2force_slot_tests():
    """T32 M2: frame slots moved after the packer (tests/data/c2force/slots.c, slotdrv.c), every legality rule; the
    applied cases are linked with slotdrv.c and run (outputs equal)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force slots (6 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("slot") if _c2b.table() is not None else True):
        skip("c2force slots (6 checks)", "no slot decision point in this build's table (force.slot)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "slots.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "slotdrv.c")
    out = _c2force(src, "--func", "apart", "--force", "slot:x=-12", "--force", "slot:n=-16", "--force", "slot:zz=-16",
                   "--run", drv)
    check("c2force slots apart: x into a's slot applied (x is dead there); n refused param; zz refused missing",
          (_slots(out), bool(_re.search(r"^# slots that moved .*: _x\$\d+ -20->-12$", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"x=-12": "applied", "n=-16": "REFUSED param", "zz=-16": "REFUSED missing"}, True, True))
    out = _c2force(src, "--func", "live", "--force", "slot:x=-16")
    check("c2force slots live: x read after ext() conflicts with a: refused overlap",
          _slots(out), {"x=-16": "REFUSED overlap"})
    rs = [_slots(_c2force(src, "--func", "live", "--force", "slot:x=%d" % o)) for o in (-18, -28)]
    check("c2force slots live: x at -18 refused align (4), at -28 refused noslot (outside every colour's slot)",
          rs, [{"x=-18": "REFUSED align"}, {"x=-28": "REFUSED noslot"}])
    out = _c2force(src, "--func", "unsafe", "--force", "slot:x=8")
    check("c2force slots unsafe: x into p's home refused: p (a cdecl call argument only) never shares",
          (_slots(out), "never shares" in out), ({"x=8": "REFUSED overlap"}, True))
    out = _c2force(src, "--func", "gsbuf", "--force", "slot:x=-20", "--", "/GS")
    check("c2force slots gsbuf /GS: refused gs (a /GS buffer)", _slots(out), {"x=-20": "REFUSED gs"})
    out = _c2force(src, "--func", "swap", "--force", "slot:a=-4", "--force", "slot:b=-8", "--run", drv)
    one = _c2force(src, "--func", "swap", "--force", "slot:a=-4")
    check("c2force slots swap: a and b (live together) swap slots as one layout, run equal; a alone refused overlap",
          (_slots(out), bool(_re.search(r"outputs EQUAL", out)), _slots(one)),
          ({"a=-4": "applied", "b=-8": "applied"}, True, {"a=-4": "REFUSED overlap"}))


c2force_slot_tests()


def _orders(out):
    """{chain: 'applied' / 'PARTLY' / 'REFUSED <reason words>' / 'not reached'} from c2force's order lines."""
    d, last = {}, None
    for ln in out.splitlines():
        m = _re.match(r"^  order r(\d+)\s+(\S+)\s+(applied|REFUSED|PARTLY|not reached)", ln)
        if m:
            last = "%s:%s" % (m.group(1), m.group(2))
            d[last] = m.group(3)
            continue
        m = _re.match(r"^      refused \S+: ([\w-]+)", ln)
        if m and last:
            d[last] += " " + m.group(1)
    return d


def c2force_sched_tests():
    """T32 M4: the list scheduler's pick forced (tests/data/c2force/sched.c, scheddrv.c): applied picks, the DAG's
    refusals (not ready), x87, a missing region; applied cases linked with scheddrv.c and run (outputs equal)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force schedule (4 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force schedule (4 checks)", "no schedule decision point in this build's table (force.sched)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "scheddrv.c")
    out = _c2force(src, "--func", "args", "--force", "order:0:4<2", "--force", "order:0:6<2", "--run", drv)
    check("c2force order args: the [p+4] load before the [p+8] one applied; mov eax,[eax] before it refused (the DAG: "
          "it overwrites the eax lex 2 reads), run equal",
          (_orders(out), bool(_re.search(r"refused 6<2: not-ready \(lex 6 waits on unissued lex 2\)", out)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"0:4<2": "applied", "0:6<2": "REFUSED not-ready"}, True, True))
    out = _c2force(src, "--func", "stores", "--force", "order:0:2<4", "--force", "order:0:6<2", "--force",
                   "order:3:1<2", "--run", drv)
    check("c2force order stores: gx's store before gy's applied; the *p load before gx's store refused (memory edge); "
          "region 3 not reached; run equal",
          (_orders(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"0:2<4": "applied", "0:6<2": "REFUSED not-ready", "3:1<2": "not reached"}, True))
    out = _c2force(src, "--func", "fp", "--force", "order:0:4<2")
    check("c2force order fp: an integer load before an x87 fld refused x87", _orders(out), {"0:4<2": "REFUSED x87"})
    out = _c2force(src, "--func", "args", "--force", "order:0:4<6<2")
    check("c2force order args: a chain 4<6<2 holds in part (4<6), 6<2 refused", _orders(out),
          {"0:4<6<2": "PARTLY not-ready"})


c2force_sched_tests()


def _scratch(out):
    """{tN=REG: 'applied' / 'REFUSED <reason word>' / 'not reached'} from c2force's scratch lines."""
    d = {}
    for m in _re.finditer(r"^  scratch (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        w = _re.search(r"\): (\w+)", m.group(4)) if m.group(3) == "REFUSED" else None
        d[k] = m.group(3) + (" " + w.group(1) if w else "")
    return d


def c2force_scratch_tests():
    """Scratch picks (RegAssign) forced: tests/data/c2force/sched.c (args, shl); temps named from `c2trace.py scratch`."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force scratch (2 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("scratch") if _c2b.table() is not None else True):
        skip("c2force scratch (2 checks)", "no scratch decision point in this build's table (force.scratch)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "scheddrv.c")
    def picks_of(func):                  # the picks' temps as RegAssign sees them (SYM+0x1c), from --export
        import json as _json, tempfile as _tf
        snap = os.path.join(_tf.mkdtemp(prefix="c2force_scr_"), "s.json")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "scratch", src, "--func", func, "--export",
                 snap, "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        try:
            return [p for r in _json.load(open(snap))["runs"] if r["body"] for p in r["picks"]]
        except (OSError, ValueError, KeyError):
            return []
    conf = [(p["tmp"], p["reg"]) for p in picks_of("shl") if "ecx conflict" in (p.get("why") or "")]
    if not conf:
        check("c2force scratch shl: a pick with an ecx conflict (the shift count)", None, "a pick")
        return
    t, reg = conf[0]
    out = _c2force(src, "--func", "shl", "--force", "scratch:%s=ecx" % t, "--force", "scratch:t99999=eax")
    out2 = _c2force(src, "--func", "shl", "--force", "scratch:%s=ebx" % t, "--run", drv)
    check("c2force scratch shl: %s=ecx refused conflict (ecx is the shift count while it lives), a missing temp not "
          "reached; %s=ebx applied, run equal" % (t, t),
          (_scratch(out), _scratch(out2), bool(_re.search(r"outputs EQUAL", out2))),
          ({"%s=ecx" % t: "REFUSED conflict", "t99999=eax": "not reached"}, {"%s=ebx" % t: "applied"}, True))
    ts = [p["tmp"] for p in picks_of("args")]
    out = _c2force(src, "--func", "args", "--force", "scratch:%s=edx" % ts[0], "--force", "scratch:%s=eax" % ts[1],
                   "--run", drv)
    check("c2force scratch args: the first load's temp into edx applied (the cursor moves after it); the second "
          "into eax refused busy (p is there); run equal",
          (_scratch(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"%s=edx" % ts[0]: "applied", "%s=eax" % ts[1]: "REFUSED busy"}, True))


c2force_scratch_tests()
