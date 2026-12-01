#!/usr/bin/env python3
"""Cheaper units for a search that compiles one function's variants many times (rwsweep, converge).

A variant differs from the unit only inside one span [lo, hi) of its text (the target's body, and a file-scope
helper placed just before it). Everything before and after is the same in every variant, so a compile need not redo
it all. Two ways, alone or together:

  pch    the unchanged text before the span, up to a file-scope point P, is compiled once into a precompiled header
         (`#pragma hdrstop` at P, /Yc); each variant compiles with /Yu and parses only P onwards. On Mount & Blade's
         units (200+ headers) most of a compile is the front end reading the headers, so this is the big saving.
  trim   the file-scope function definitions the target does not reach by name (its body's identifiers, closed over
         the kept definitions' bodies; constructors and destructors through their class name; operators always kept)
         are removed, before and after the span: c2 compiles fewer functions.

No transformation is trusted: Unit.check compiles the unmodified function through the cheap unit and compares its code
bytes with the full unit's (and the instruction keys); a unit that does not reproduce them is not used. A compile
server cannot take /Yu (it refuses /Y* options), so pch units compile locally; rwsweep picks the
fastest unit that reproduces the bytes, the full unit included, by the measured baseline times.

Also here: where the body of a function that is not defined in the unit is (template instantiations, inline members
of headers), so a tool can say so up front instead of failing late (body_location).
"""
import os, re

HDRSTOP = "\n#pragma hdrstop\n"


# ---------------------------------------------------------------------------------------------------------------
# file-scope structure


def _scan(text):
    """(depth0_semis, preproc_line_ends, depth_at): positions just past each `;` at brace depth 0 outside #if blocks,
    the end of every preprocessor line, and a function giving the brace depth at a position. Comments, strings and
    character literals are skipped; a preprocessor line (with its continuations) is one unit."""
    semis, pends, marks = [], [], []          # marks: (pos, depth) after each brace
    depth, cond, k, n = 0, 0, 0, len(text)
    bol = True
    while k < n:
        c = text[k]
        if bol and c in " \t":
            k += 1
            continue
        if bol and c == "#":
            e = k
            while True:
                e = text.find("\n", e)
                if e < 0:
                    e = n
                    break
                if text[e - 1] == "\\" or (text[e - 1] == "\r" and text[e - 2] == "\\"):
                    e += 1
                    continue
                break
            d = re.match(r"#\s*(\w+)", text[k:e])
            w = d.group(1) if d else ""
            if w in ("if", "ifdef", "ifndef"):
                cond += 1
            elif w == "endif":
                cond -= 1
            pends.append(min(e + 1, n))
            k = e + 1
            bol = True
            continue
        bol = False
        if c == "\n":
            bol = True
            k += 1
        elif c in "\"'":
            q, k = c, k + 1
            while k < n and text[k] != q and text[k] != "\n":
                k += 2 if text[k] == "\\" else 1
            k += 1
        elif text.startswith("//", k):
            e = text.find("\n", k)
            k = n if e < 0 else e
        elif text.startswith("/*", k):
            e = text.find("*/", k + 2)
            k = n if e < 0 else e + 2
        elif c == "{":
            depth += 1
            marks.append((k + 1, depth))
            k += 1
        elif c == "}":
            depth -= 1
            marks.append((k + 1, depth))
            k += 1
        elif c == ";":
            if depth == 0 and cond == 0:
                semis.append(k + 1)
            k += 1
        else:
            k += 1
    import bisect
    mpos = [m[0] for m in marks]

    def depth_at(p):
        i = bisect.bisect_right(mpos, p) - 1
        return marks[i][1] if i >= 0 else 0
    return semis, pends, depth_at


def _fs_functions(text):
    """[(name, qualifier, head start, body start, end)] of the function definitions at file scope (brace depth 0),
    the head start being just past the previous `;`, `}` or preprocessor line at depth 0."""
    import helpersweep
    semis, pends, depth_at = _scan(text)
    fns = [fn for fn in helpersweep.functions(text) if depth_at(fn[2]) == 0]
    ends = sorted(set(semis + pends + [fn[3] for fn in fns]))
    import bisect
    out = []
    for name, _params, b, e, d in fns:
        i = bisect.bisect_right(ends, d) - 1
        hs = ends[i] if i >= 0 else 0
        q = re.search(r"(\w+)\s*::\s*$", text[hs:d])
        out.append((name, q.group(1) if q else None, hs, b, e))
    return out


def file_scope_points(text):
    """Positions where a line may be inserted at file scope outside any #if block: just past a `;` at depth 0, the
    end of a file-scope function body, or the end of a preprocessor line outside #if blocks."""
    semis, pends, depth_at = _scan(text)
    pts = set(semis)
    pts |= {fn[4] for fn in _fs_functions(text)}
    # preprocessor line ends at depth 0 and outside conditionals: recomputed (pends includes lines inside #if)
    cond = 0
    for m in re.finditer(r"^[ \t]*#[ \t]*(\w+)[^\n]*(?:\n|$)", text, re.M):
        w = m.group(1)
        if w in ("if", "ifdef", "ifndef"):
            cond += 1
        elif w == "endif":
            cond -= 1
            if cond == 0 and depth_at(m.start()) == 0:
                pts.add(m.end())
        elif cond == 0 and depth_at(m.start()) == 0:
            pts.add(m.end())
    return sorted(pts)


IDENT = re.compile(r"[A-Za-z_]\w*")


def _idents(text):
    bare = re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"", " ", text, flags=re.S)
    return set(IDENT.findall(bare))


def trim_plan(text, lo, hi):
    """[(start, end)] of file-scope function definitions outside [lo, hi) that the span does not reach by name."""
    fns = _fs_functions(text)
    need = _idents(text[lo:hi])
    keep = set()
    changed = True
    while changed:
        changed = False
        for i, (name, qual, hs, b, e) in enumerate(fns):
            if i in keep or hs < hi and e > lo:
                continue
            base = name.lstrip("~")
            if name.startswith("operator") or base in need or (qual and name in (qual, "~" + qual) and qual in need) \
                    or "#" in text[hs:e] and re.search(r"^[ \t]*#", text[hs:e], re.M):
                keep.add(i)
                need |= _idents(text[hs:e])
                changed = True
    return [(hs, e) for i, (name, qual, hs, b, e) in enumerate(fns) if i not in keep and not (hs < hi and e > lo)]


def _cut(text, spans, a, b):
    """text[a:b] without the spans inside it (each replaced by a newline, so line structure stays plausible)."""
    out, k = [], a
    for s, e in spans:
        if s < a or e > b:
            continue
        out.append(text[k:s])
        out.append("\n")
        k = e
    out.append(text[k:b])
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# units


class Unit:
    """One way to compile the variants of `text` (the unit before the variant edits, as rwsweep's apply() takes it)
    whose edits all fall in [lo, hi). pre: the text apply() puts before the unit (the helper prelude)."""

    def __init__(self, kind, text, pre, lo, hi, pch_at=None, cut=()):
        self.kind, self.text, self.pre, self.lo, self.hi = kind, text, pre, lo, hi
        self.pch_at, self.cut = pch_at, sorted(cut)
        self.pch = None             # the .pch path once built
        self.secs = None            # the measured baseline compile time
        self.why = None             # why it was not used

    def head(self):
        """The unit's text before the span (the part a pch unit compiles once)."""
        return self.pre + _cut(self.text, self.cut, 0, self.lo)

    def make(self, variant):
        """The cheap unit's text for one variant (apply(text, edits)); None when its edits leave [lo, hi)."""
        pre, t = self.pre, self.text
        if self.kind == "full":
            return variant
        n_tail = len(t) - self.hi
        if not variant.startswith(pre) or not variant.endswith(t[self.hi:]) or \
                variant[len(pre):len(pre) + self.lo] != t[:self.lo]:
            return None
        mid = variant[len(pre) + self.lo:len(variant) - n_tail]
        if self.pch_at is not None:
            a = pre + _cut(t, self.cut, 0, self.pch_at) + HDRSTOP + _cut(t, self.cut, self.pch_at, self.lo)
        else:
            a = pre + _cut(t, self.cut, 0, self.lo)
        return a + mid + _cut(t, self.cut, self.hi, len(t))

    def pch_source(self):
        return self.pre + _cut(self.text, self.cut, 0, self.pch_at) + HDRSTOP

    def cl(self):
        """Extra cl arguments for a variant compile."""
        if self.pch_at is None:
            return []
        return ["/Yu", "/Fp" + self.pch] + ZM

    def describe(self):
        parts = []
        if self.pch_at is not None:
            parts.append("pch of %d of %d bytes" % (self.pch_at, len(self.text)))
        if self.cut:
            parts.append("%d unreached definitions removed (%d bytes)" % (len(self.cut), sum(e - s for s, e in self.cut)))
        return self.kind + (" (" + ", ".join(parts) + ")" if parts else "")


ZM = ["/Zm400"]      # a precompiled header of 200+ headers passes 13.10's default PCH memory (C1076 / C3859)


def candidates(text, pre, lo, hi, d=None):
    """The cheap units to try for a span [lo, hi) of text, cheapest first (the full unit is not among them).
    d: where the target's definition starts (the pch point is never after it)."""
    lim = min(lo, d if d is not None else lo)
    pts = [p for p in file_scope_points(text) if p <= lim]
    cut = trim_plan(text, lo, hi)
    out = []
    if pts and pts[-1] > 0:
        p = pts[-1]
        out.append(Unit("pch+trim", text, pre, lo, hi, pch_at=p, cut=[c for c in cut if c[1] <= p or c[0] >= hi]))
        out.append(Unit("pch", text, pre, lo, hi, pch_at=p))
    if cut:
        out.append(Unit("trim", text, pre, lo, hi, cut=cut))
    return [u for u in out if u.kind != "pch+trim" or u.cut]


def code_bytes(asm_path, func):
    """[(offset, bytes hex)] of the function's instructions in a /FAsc listing (labels and names left out: the
    numbering of $LN labels and $SG strings is the unit's, not the function's)."""
    import c2trace
    text = open(asm_path, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    out, off, buf = [], None, []
    for ln in text[i:j].splitlines():
        m = re.match(r"(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+).*)?$", ln)
        if not m:
            continue
        if m.group(1):
            off, buf = int(m.group(1), 16), []
        buf += m.group(2).split()
        if m.group(3):
            out.append((off, "".join(buf), m.group(3)))
            buf = []
    return out


def code_relocs(asm_path, func):
    """Sorted function-relative offsets of the bytes the object next to the listing relocates in the function (None
    without the object): with code_bytes, what the CI rule compares (bytes and where the relocations are)."""
    import c2trace, tsweep
    text = open(asm_path, errors="replace").read()
    i, _j = c2trace.listing_proc(text, func)
    rel = tsweep._obj_relocs(asm_path, re.match(r"(\S+)", text[i:]).group(1))
    return None if rel is None else sorted(rel)


# ---------------------------------------------------------------------------------------------------------------
# where a body lives when the unit has none


def _name_cls(sym):
    """(name, class or template name, is a template member) from a decorated name (the forms helpersweep reads)."""
    import helpersweep
    m = re.match(r"\?\?([01])(?:\?\$)?(\w+)@", sym)
    if m:
        return ("~" if m.group(1) == "1" else "") + m.group(2), m.group(2), "?$" in sym[:5]
    o = re.match(r"\?\?(_[0-6]|[2-9A-Z])(\?\$)?(\w+)@", sym)
    if o and o.group(1) in helpersweep.OPCODES:
        return "operator" + helpersweep.OPCODES[o.group(1)], o.group(3), bool(o.group(2))
    t = re.match(r"\?(\w+)@\?\$(\w+)@", sym)
    if t:
        return t.group(1), t.group(2), True
    m = re.match(r"\?(\w+)@@", sym)
    if m:
        return m.group(1), None, False
    m = re.match(r"\?(\w+)@(\w+)@", sym)
    if m:
        return m.group(1), m.group(2), False
    return sym.strip("?_@"), None, False


def body_location(tu, text, sym, cl):
    """Where the definition of `sym` is when the unit does not define it: (header path or None, what was found).
    Searches the unit's include closure, the toolchain's headers included (the /I dirs)."""
    import incsnap
    name, cls, tmpl = _name_cls(sym)
    idirs = [os.path.normpath(os.path.abspath(a[2:])) for a in cl if a[:2] in ("/I", "-I") and len(a) > 2]
    files = _closure_all(tu, text, idirs)
    nm = re.escape(name) if not name.startswith("operator") else r"operator\s*" + r"\s*".join(map(re.escape, name[8:]))
    if cls:
        cdef = re.compile(r"\b(?:class|struct)\s+%s\b[^;{(]*\{" % re.escape(cls))
        mdef = re.compile(r"\b%s\s*(?:<[^;{}]*>)?\s*::\s*%s\s*\(" % (re.escape(cls), nm))
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            if mdef.search(body):
                return f, "%s::%s defined there" % (cls, name)
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            m = cdef.search(body)
            if m:
                head = body[max(0, m.start() - 300):m.start()]
                what = "template " if tmpl or re.search(r"template\s*<[^;{}]*>\s*$", head) else ""
                return f, "%sclass %s (the member %s is inside the class body)" % (what, cls, name)
    else:
        fdef = re.compile(r"\b%s\s*\([^;{}]*\)\s*(?:const\s*)?\{" % nm)
        for f in files[1:]:
            try:
                body = open(f, "rb").read().decode("latin-1")
            except OSError:
                continue
            if fdef.search(body):
                return f, "%s defined there" % name
    return None, "no definition of %s found in the unit or its headers" % (cls + "::" + name if cls else name)


def _closure_all(tu, text, idirs):
    """incsnap.closure, the toolchain's headers too (`<hash_map>` is where hash_map::operator[] lives)."""
    import incsnap
    saved = incsnap.TOOLDIRS
    try:
        incsnap.TOOLDIRS = ("\0",)
        return incsnap.closure(tu, text, idirs)
    finally:
        incsnap.TOOLDIRS = saved


def defined_in_unit(text, sym):
    """Is the function's body in the unit's own text (rwsweep's body_of finds it)?"""
    import rwsweep
    try:
        rwsweep.body_of(text, sym)
        return True
    except SystemExit:
        return False
