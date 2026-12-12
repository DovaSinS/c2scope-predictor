#!/usr/bin/env python3
"""degoto: lifted C++ without `goto` (docs/c2/lift2il.md "No goto").

The lifter's structuring (il2c.structure, il2c_od's loop / else / || passes) leaves a `goto` where its rules do not
place a jump. This pass takes the finished unit and rewrites every function body that still has one into structured
C++ with the same jumps: early returns, break / continue, while / do / for loops, if / else, && / || conditions, a
moved or duplicated tail, and as the last resort a wrapper loop whose break or continue is the jump (`do { .. } while
(0)`, `for (;;) { .. }`). A text without goto is returned unchanged (so a lift that had none compiles as before).

Several strategies each give a complete rewrite or fail; `variants(text)` lists the distinct goto-free texts in order
of preference (the caller compiles them and keeps the first that matches), `shapes(text)` names each goto's shape:

  to-return          the label's code is a return (or the end of a void function)
  break              the label is where an enclosing loop exits
  backward           the label precedes the goto (a loop's head or its continue point)
  forward            a later label in an enclosing statement list
  forward-into-code  a label inside a statement that does not enclose the goto
  switch             a case of a jump-table switch (`switch (x) { case K: goto L; .. }`)

usage: degoto.py FILE.cpp [--all]      the first variant (--all: every variant), and the shapes
"""
import collections, copy, re, sys

KEYWORDS = ("return", "goto", "break", "continue", "if", "else", "do", "while", "for", "switch", "case", "default", "try",
            "catch", "struct", "class", "typedef", "__EH")


class N:
    """A statement: kind in stmt, label, goto, ret, break, continue, if, do, while, for, switch, case, swgoto, blk."""
    __slots__ = ("kind", "text", "cond", "then", "els", "body", "parts", "cases", "dflt", "lab")

    def __init__(self, kind, **kw):
        self.kind = kind
        for k in self.__slots__[1:]:
            setattr(self, k, kw.get(k))

    def __repr__(self):
        return "N(%s %s)" % (self.kind, self.text or self.cond or self.lab or "")


class Fail(Exception):
    pass


# ------------------------------------------------------------------------------------------------------ parsing

def _pend(s, i):
    """Index of the parenthesis closing s[i] == '('."""
    d = 0
    for k in range(i, len(s)):
        if s[k] == "(":
            d += 1
        elif s[k] == ")":
            d -= 1
            if d == 0:
                return k
    raise Fail("unbalanced parentheses: %s" % s[:80])


LABEL = re.compile(r"^(L\w+):;?$")
GOTO = re.compile(r"^goto (L\w+);$")


def _simple(s):
    """One line that is not control flow: a statement node."""
    if LABEL.match(s):
        return N("label", lab=LABEL.match(s).group(1))
    m = GOTO.match(s)
    if m:
        return N("goto", lab=m.group(1))
    if s == "break;":
        return N("break")
    if s == "continue;":
        return N("continue")
    if re.match(r"^return\b", s):
        return N("ret", text=s)
    return N("stmt", text=s)


def parse(lines):
    """The statements of a body's lines (without its own braces)."""
    lst, k = _block(lines, 0, top=True)
    return lst


def _block(lines, i, top=False):
    """Statements from lines[i] up to the line closing the block: (list, index of that line)."""
    out = []
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("}"):
            if top:
                raise Fail("unbalanced braces")
            return out, i
        node, i = _stmt(lines, i)
        out.append(node)
    if not top:
        raise Fail("unclosed block")
    return out, i


def _stmt(lines, i):
    s = lines[i].strip()
    if s.startswith("if ("):
        e = _pend(s, 3)
        cond, rest = s[4:e], s[e + 1:].strip()
        if rest == "{":
            then, j = _block(lines, i + 1)
            node = N("if", cond=cond, then=then, els=None)
            c = lines[j].strip()
            if c == "} else {":
                node.els, j = _block(lines, j + 1)
                c = lines[j].strip()
                if c != "}":
                    raise Fail("else closed by %s" % c)
                return node, j + 1
            if c.startswith("} else if (") and c.endswith("{"):
                lines = list(lines)
                inner, j2 = _stmt_from(lines, j, c[len("} else "):])
                node.els = [inner]
                return node, j2
            if c != "}":
                raise Fail("if closed by %s" % c)
            return node, j + 1
        if not rest.endswith(";") or "{" in rest:
            raise Fail("if line %s" % s[:80])
        return N("if", cond=cond, then=[_simple(rest)], els=None), i + 1
    if s == "do {":
        body, j = _block(lines, i + 1)
        c = lines[j].strip()
        m = re.match(r"^\} while \((.*)\);$", c)
        if not m:
            raise Fail("do closed by %s" % c)
        return N("do", body=body, cond=m.group(1)), j + 1
    for kw in ("while", "for", "switch"):
        if s.startswith(kw + " ("):
            e = _pend(s, len(kw) + 1)
            head, rest = s[len(kw) + 2:e], s[e + 1:].strip()
            if kw == "switch" and rest.startswith("{") and rest.endswith("}"):
                return _swgoto(head, rest), i + 1
            if rest == ";" and kw == "while":
                return N("while", cond=head, body=[]), i + 1
            if rest != "{":
                raise Fail("%s line %s" % (kw, s[:80]))
            body, j = _block(lines, i + 1)
            if lines[j].strip() != "}":
                raise Fail("%s closed by %s" % (kw, lines[j].strip()))
            if kw == "while":
                return N("while", cond=head, body=body), j + 1
            if kw == "for":
                return N("for", text=head, body=body), j + 1
            return N("switch", cond=head, body=body), j + 1
    if re.match(r"^(case .*|default):$", s):
        return N("case", text=s), i + 1
    if s.endswith("{"):
        # a block of another kind (`try {` .. `} catch (...) {` .. `}`, a bare `{`): kept as is
        parts = []
        head = s
        j = i
        while True:
            body, j = _block(lines, j + 1)
            parts.append((head, body))
            c = lines[j].strip()
            if c in ("}", "};"):
                return N("blk", parts=parts, text=c), j + 1
            if c.startswith("}") and c.endswith("{"):
                head = c
                continue
            raise Fail("block closed by %s" % c)
    return _simple(s), i + 1


def _stmt_from(lines, j, s):
    lines[j] = s
    return _stmt(lines, j)


def _swgoto(head, rest):
    """`switch (x) { case 0: case 2: goto L1; default: goto L2; }` (il2c_lift's jump-table switch)."""
    cases, dflt = [], None
    for m in re.finditer(r"((?:case -?\d+: )+|default: )goto (L\w+);", rest):
        if m.group(1).startswith("default"):
            dflt = m.group(2)
        else:
            cases.append((re.findall(r"case (-?\d+):", m.group(1)), m.group(2)))
    if dflt is None:
        raise Fail("switch without a default")
    return N("swgoto", cond=head, cases=cases, dflt=dflt)


# ------------------------------------------------------------------------------------------------------ writing

def emit(lst, depth=1):
    out = []
    ind = "    " * depth
    for n in lst:
        k = n.kind
        if k in ("stmt", "ret"):
            out.append(ind + n.text)
        elif k == "label":
            out.append(ind + n.lab + ":;")
        elif k == "goto":
            out.append(ind + "goto %s;" % n.lab)
        elif k == "break":
            out.append(ind + "break;")
        elif k == "continue":
            out.append(ind + "continue;")
        elif k == "case":
            out.append("    " * (depth - 1) + "  " + n.text if depth > 1 else ind + n.text)
        elif k == "if":
            out += _emit_if(n, depth, ind)
        elif k == "do":
            out.append(ind + "do {")
            out += emit(n.body, depth + 1)
            out.append(ind + "} while (%s);" % n.cond)
        elif k == "while":
            out.append(ind + "while (%s) {" % n.cond)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "for":
            out.append(ind + "for (%s) {" % n.text)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "switch":
            out.append(ind + "switch (%s) {" % n.cond)
            out += emit(n.body, depth + 1)
            out.append(ind + "}")
        elif k == "swgoto":
            out.append(ind + "switch (%s) { %s default: goto %s; }" % (n.cond, " ".join(
                "".join("case %s: " % v for v in vs) + "goto %s;" % L for vs, L in n.cases), n.dflt))
        elif k == "blk":
            for q, (head, body) in enumerate(n.parts):
                out.append(ind + head)
                out += emit(body, depth + 1)
            out.append(ind + n.text)
        else:
            raise Fail("emit %s" % k)
    return out


def _emit_if(n, depth, ind, lead="if"):
    if not n.then and n.els:
        n = N("if", cond=negate(n.cond), then=n.els, els=None)
    out = [ind + "%s (%s) {" % (lead, n.cond)]
    out += emit(n.then, depth + 1)
    e = n.els
    while e:
        if len(e) == 1 and e[0].kind == "if" and e[0].then:
            out.append(ind + "} else if (%s) {" % e[0].cond)
            out += emit(e[0].then, depth + 1)
            e = e[0].els
        else:
            out.append(ind + "} else {")
            out += emit(e, depth + 1)
            e = None
    out.append(ind + "}")
    return out


# ------------------------------------------------------------------------------------------------- conditions

_FLIP = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def _top_ops(c):
    """Top-level (depth 0) operators of c: [(index, op)]."""
    ops, d, i = [], 0, 0
    while i < len(c):
        ch = c[i]
        if ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
        elif d == 0:
            two = c[i:i + 2]
            if two in ("&&", "||", "==", "!=", "<=", ">=", "<<", ">>"):
                ops.append((i, two))
                i += 2
                continue
            if ch in "<>?=,":
                ops.append((i, ch))
        i += 1
    return ops


def _strip(c):
    c = c.strip()
    while c.startswith("(") and _pend(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    return c


def negate(c):
    """!c: `!(x)` is x; a single integer comparison flips its operator (a float comparison does not: NaN); anything
    else is `!(c)`."""
    c = _strip(c)
    if c.startswith("!(") and _pend(c, 1) == len(c) - 1:
        return c[2:-1].strip()
    ops = _top_ops(c)
    if len(ops) == 1 and ops[0][1] in _FLIP and not re.search(r"\b(float|double)\b|\d\.\d|\d\.0f\b|\bfconst", c):
        i, op = ops[0]
        return "%s %s %s" % (c[:i].strip(), _FLIP[op], c[i + len(op):].strip())
    return "!(%s)" % c


def _operand(c):
    """c as an operand of && / ||: parenthesized unless it is one comparison or simpler."""
    c = _strip(c)
    ops = [o for _i, o in _top_ops(c)]
    if any(o in ("&&", "||", "?", "=", ",") for o in ops):
        return "(%s)" % c
    return c


def _and(a, b):
    return "%s && %s" % (_operand(a), _operand(b))


def _or(a, b):
    return "%s || %s" % (_operand(a), _operand(b))


def _expr_stmt(n):
    """The expression of an expression statement (an assignment or a call), or None."""
    if n.kind != "stmt":
        return None
    s = n.text
    if not s.endswith(";") or s.startswith(("/*", "//")) or "{" in s or re.match(r"^(%s)\b" % "|".join(KEYWORDS), s) \
            or re.match(r"^[\w ]+\*? \w+(\[\d+\])?;$", s):
        return None
    return s[:-1].strip()


def _comma(stmts, c):
    """`(s1, s2, c)`: the statements evaluated before the condition, inside it."""
    es = [_expr_stmt(n) for n in stmts]
    if any(e is None for e in es) or len(es) > 3:
        return None                               # (more than three: a condition nobody reads)
    if not es:
        return c
    return "(%s)" % ", ".join(["(%s)" % e if any(o == "," for _i, o in _top_ops(e)) else e for e in es] + [_operand(c)])


# --------------------------------------------------------------------------------------------------- the tree

class Tree:
    def __init__(self, body, void):
        self.body = body
        self.void = void
        self.decls = []
        self.reindex()

    def reindex(self):
        """owner[id(list)] = (node, role, parent list); refs per label; label positions."""
        self.owner = {id(self.body): None}
        self.lists = {id(self.body): self.body}
        self.refs = {}
        self.labels = {}
        self.order = {}

        def walk(lst, owner):
            self.owner[id(lst)] = owner
            self.lists[id(lst)] = lst
            for n in lst:
                self.order[id(n)] = len(self.order)
                if n.kind == "label":
                    self.labels[n.lab] = lst
                elif n.kind == "goto":
                    self.refs[n.lab] = self.refs.get(n.lab, 0) + 1
                elif n.kind == "swgoto":
                    for _v, L in n.cases:
                        self.refs[L] = self.refs.get(L, 0) + 1
                    self.refs[n.dflt] = self.refs.get(n.dflt, 0) + 1
                for role, sub in children(n):
                    walk(sub, (n, role, lst))
        walk(self.body, None)

    def label_at(self, L):
        lst = self.labels.get(L)
        if lst is None:
            raise Fail("label %s not found" % L)
        return lst, next(i for i, n in enumerate(lst) if n.kind == "label" and n.lab == L)

    # --- where control goes
    def norm(self, lst, i, seen=()):
        while i < len(lst) and lst[i].kind in ("label", "case"):
            i += 1
        if i < len(lst):
            n = lst[i]
            if n.kind == "goto" and n.lab not in seen:
                return self.norm(*self.label_at(n.lab), seen=seen + (n.lab,))
            if n.kind == "while" or n.kind == "for" and not n.text.split(";")[0].strip():
                return ("cond", id(n))
            if n.kind == "do":
                return self.norm(n.body, 0, seen) if n.body else ("docond", id(n))
            return ("at", id(n))
        o = self.owner[id(lst)]
        if o is None:
            return ("end",)
        node, role, plist = o
        if node.kind == "while":
            return ("cond", id(node))
        if node.kind == "for":
            return ("inc", id(node)) if len(node.text.split(";")) > 2 and node.text.split(";")[2].strip() else \
                ("cond", id(node))
        if node.kind == "do":
            return ("docond", id(node))
        return self.norm(plist, _idx(plist, node) + 1, seen)

    def norm_label(self, L):
        return self.norm(*self.label_at(L))

    def node_by_id(self, i):
        for lst in self.lists.values():
            for n in lst:
                if id(n) == i:
                    return n
        return None

    def ancestors(self, lst):
        """[(node, role, parent list)] from lst's owner outwards."""
        out = []
        o = self.owner[id(lst)]
        while o is not None:
            out.append(o)
            o = self.owner[id(o[2])]
        return out

    def is_ancestor_list(self, anc, lst):
        if anc is lst:
            return True
        return any(p is anc for _n, _r, p in self.ancestors(lst))


def children(n):
    k = n.kind
    if k == "if":
        return [("then", n.then)] + ([("else", n.els)] if n.els is not None else [])
    if k in ("do", "while", "for", "switch"):
        return [("body", n.body)]
    if k == "blk":
        return [("part%d" % q, b) for q, (_h, b) in enumerate(n.parts)]
    return []


def _idx(lst, node):
    for i, n in enumerate(lst):
        if n is node:
            return i
    raise Fail("node not in its list")


def walk_nodes(lst, path=()):
    """(list, index, node, path) for every statement, path = ((node, role, list), ..) from the outside in."""
    for i, n in enumerate(lst):
        yield lst, i, n, path
        for role, sub in children(n):
            for x in walk_nodes(sub, path + ((n, role, lst),)):
                yield x


def gotos(t):
    return [(lst, i, n, p) for lst, i, n, p in walk_nodes(t.body) if n.kind == "goto"]


def falls(lst):
    """Can control reach the end of lst?"""
    reach = True
    for n in lst:
        if n.kind in ("label", "case"):
            reach = True
        elif reach:
            reach = node_falls(n)
    return reach


def node_falls(n):
    k = n.kind
    if k in ("goto", "ret", "break", "continue", "swgoto"):
        return False
    if k == "if":
        return n.els is None or falls(n.then) or falls(n.els)
    if k in ("while", "for"):
        cond = n.cond if k == "while" else (n.text.split(";")[1].strip() if n.text.count(";") >= 2 else "")
        if cond in ("", "1", "true"):
            return _has_break(n.body)
        return True
    if k == "do":
        return n.cond not in ("1", "true") or _has_break(n.body)
    return True


def _has_break(lst, loops=0):
    for n in lst:
        if n.kind == "break" and loops == 0:
            return True
        for role, sub in children(n):
            if _has_break(sub, loops + (n.kind in ("while", "for", "do", "switch"))):
                return True
    return False


def _escapes(lst, loops=0, breakables=0):
    """A break or continue in lst that binds outside it (not inside one of its own loops; for a break, switches)."""
    for n in lst:
        if n.kind == "break" and breakables == 0 or n.kind == "continue" and loops == 0:
            return True
        lp = n.kind in ("while", "for", "do")
        for role, sub in children(n):
            if _escapes(sub, loops + lp, breakables + (lp or n.kind == "switch")):
                return True
    return False


def has_goto(lst):
    return any(n.kind in ("goto", "swgoto") for _l, _i, n, _p in walk_nodes(lst))


def _breakables(path):
    """The innermost loop or switch and the innermost loop on path (outside in), with the nodes between."""
    br = lp = None
    for q in range(len(path) - 1, -1, -1):
        node = path[q][0]
        if node.kind in ("while", "for", "do", "switch") and br is None:
            br = path[q]
        if node.kind in ("while", "for", "do") and lp is None:
            lp = path[q]
    return br, lp


# ------------------------------------------------------------------------------------------------- the rewrites

def r_cleanup(t, opts):
    """Unreferenced labels go; a goto to the next statement goes; gotos nothing reaches (after a return) go."""
    changed = False
    for lst in list(t.lists.values()):
        k = 0
        reach = True
        while k < len(lst):
            n = lst[k]
            if n.kind == "label" and not t.refs.get(n.lab):
                del lst[k]
                changed = True
                continue
            if n.kind in ("label", "case"):
                reach = True
            elif not reach and n.kind == "goto":
                t.refs[n.lab] -= 1
                del lst[k]
                changed = True
                continue
            elif reach:
                reach = node_falls(n)
            k += 1
    if changed:
        t.reindex()
    for lst, i, n, p in gotos(t):
        if t.norm_label(n.lab) == t.norm(lst, i + 1):
            del lst[i]
            t.reindex()
            return True
    # `if (c) { } else { .. }`: an emptied arm
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "if" and not n.then and n.els is not None and not n.els:
            n.els = None
            changed = True
        if n.kind == "if" and not n.then and n.els:
            n.cond, n.then, n.els = negate(n.cond), n.els, None
            changed = True
    if changed:
        t.reindex()
    return changed


def r_switch(t, opts):
    """A jump-table switch: the statement list after it holds the case labels; the switch's body runs from the
    first one to the default's label (when that is the last, the default is the code after the switch) or to the
    end of the list."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "swgoto":
            continue
        targets = [L for _v, L in n.cases] + [n.dflt]
        # a target outside the list that is where the list's end leads: a label at the end of the list
        endlab = None
        for L in set(targets):
            if t.labels.get(L) is not lst and t.norm_label(L) == t.norm(lst, len(lst)):
                if endlab is None:
                    endlab = _newlab(L)
                    lst.append(N("label", lab=endlab))
                n.cases = [(vs, endlab if x == L else x) for vs, x in n.cases]
                if n.dflt == L:
                    n.dflt = endlab
        if endlab is not None:
            t.reindex()
            targets = [L for _v, L in n.cases] + [n.dflt]
        pos = {}
        for L in targets:
            ll = t.labels.get(L)
            if ll is not lst:
                raise Fail("switch: a case label outside the switch's statement list")
            pos[L] = t.label_at(L)[1]
        if min(pos.values()) <= i:
            raise Fail("switch: a case label before the switch")
        first = min(pos.values())
        # what lies between the switch and its first case is unreachable (il2c_lift's reference gotos)
        mid = lst[i + 1:first]
        if any(x.kind != "goto" for x in mid):
            raise Fail("switch: statements between the dispatch and the first case")
        caselast = max(pos[L] for _v, L in n.cases) if n.cases else first
        if pos[n.dflt] > caselast:
            end = pos[n.dflt]
            implicit = True
        else:
            end = len(lst)
            implicit = False
        region = lst[first:end]
        if _escapes_break(region):
            raise Fail("switch: a break inside its body that belongs to an enclosing loop")
        out = []
        bylab = {}
        for vs, L in n.cases:
            bylab.setdefault(L, []).extend(vs)
        if not implicit:
            bylab.setdefault(n.dflt, []).append("default")
        # a case value whose target is the default's needs a block of its own (cases labelling the default's
        # statement are dropped from the table: `case 0: default:` is no jump-table entry): a break when the default
        # is the code after the switch, else the default's tail when it is short
        shared = [v for v in bylab.get(n.dflt, []) if v != "default"]
        if shared:
            pre = None
            if implicit:
                pre = [N("break")]
            else:
                tl = _tail(t, *t.label_at(n.dflt), k=4)
                pre = [copy.deepcopy(x) for x in tl] if tl is not None else None
            if pre is not None:
                bylab[n.dflt] = [v for v in bylab[n.dflt] if v == "default"]
                if not bylab[n.dflt]:
                    del bylab[n.dflt]
                out += [N("case", text="case %s:" % v) for v in sorted(shared, key=int)] + pre
        for x in region:
            if x.kind == "label" and x.lab in bylab:
                for v in sorted(bylab[x.lab], key=lambda v: (v == "default", int(v) if v != "default" else 0)):
                    out.append(N("case", text="default:" if v == "default" else "case %s:" % v))
                t.refs[x.lab] = t.refs.get(x.lab, 0)
                out.append(x)
            else:
                out.append(x)
        if out and out[-1].kind in ("case", "label") and any(x.kind == "case" for x in out[-2:]):
            out.append(N("break"))                    # a case label needs a statement after it
        sw = N("switch", cond=n.cond, body=out)
        lst[i:end] = [sw]
        t.reindex()
        return True
    return False


def _escapes_break(lst, depth=0):
    for n in lst:
        if n.kind == "break" and depth == 0:
            return True
        for role, sub in children(n):
            if _escapes_break(sub, depth + (n.kind in ("while", "for", "do", "switch"))):
                return True
    return False


def r_jump(t, opts):
    """A goto whose target is where a break, a continue or a return goes."""
    for lst, i, n, p in gotos(t):
        P = t.norm_label(n.lab)
        br, lp = _breakables(p)
        new = None
        if br is not None:
            node, role, plist = br
            if P == t.norm(plist, _idx(plist, node) + 1):
                new = N("break")
        if new is None and lp is not None and opts.get("continue", True):
            node, role, plist = lp
            cont = t.norm(node.body, len(node.body)) if node.body else (
                ("docond", id(node)) if node.kind == "do" else ("cond", id(node)))
            if P == cont:
                new = N("continue")
        if new is None and opts.get("ret"):
            if P == ("end",) and t.void:
                new = N("ret", text="return;")
            elif P[0] == "at":
                x = t.node_by_id(P[1])
                if x is not None and x.kind == "ret":
                    new = N("ret", text=x.text)
        if new is not None:
            lst[i] = new
            t.reindex()
            return True
    return False


def r_tail(t, opts):
    """A goto to a short straight run that ends in a return: the run copied to the goto."""
    k = opts.get("tail", 0)
    if not k:
        return False
    for lst, i, n, p in gotos(t):
        run = _tail(t, *t.label_at(n.lab), k=k)
        if run is not None:
            lst[i:i + 1] = [copy.deepcopy(x) for x in run]
            t.reindex()
            return True
    return False


def _tail(t, lst, i, k):
    run = []
    while True:
        while i < len(lst) and lst[i].kind in ("label", "case"):
            i += 1
        if i < len(lst):
            n = lst[i]
            if n.kind == "ret":
                return run + [n]
            if n.kind != "stmt" or len(run) >= k:
                return None
            run.append(n)
            i += 1
            continue
        o = t.owner[id(lst)]
        if o is None:
            return run + [N("ret", text="return;")] if t.void else None
        node, role, plist = o
        if node.kind not in ("if", "switch"):
            return None
        lst, i = plist, _idx(plist, node) + 1


def closed(t, region):
    """No goto from outside region reaches a label inside it."""
    inside = collections.Counter()
    labs = []
    for _l, _i, x, _p in walk_nodes(region):
        if x.kind == "goto":
            inside[x.lab] += 1
        elif x.kind == "swgoto":
            for _v, L in x.cases:
                inside[L] += 1
            inside[x.dflt] += 1
        elif x.kind == "label":
            labs.append(x.lab)
    return all(inside[L] == t.refs.get(L, 0) for L in labs)


def r_ifneg(t, opts):
    """`if (c) goto L; S; L:` is `if (!c) { S }`; `if (c) { A; goto L; } S; L:` is `if (c) { A } else { S }`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if":
            continue
        for arm in ("then", "els"):
            a = getattr(n, arm)
            if not a or a[-1].kind != "goto":
                continue
            L = a[-1].lab
            if t.labels.get(L) is not lst:
                continue
            j = t.label_at(L)[1]
            if j <= i:
                continue
            region = lst[i + 1:j]
            if not closed(t, region):
                continue
            if arm == "then" and len(a) == 1 and n.els is None:
                lst[i:j] = [N("if", cond=negate(n.cond), then=region, els=None)]
            elif arm == "then":
                n.then = a[:-1]
                n.els = (n.els or []) + region
                del lst[i + 1:j]
            else:
                n.els = a[:-1]
                n.then = n.then + region
                del lst[i + 1:j]
            t.reindex()
            return True
    return False


def r_shortcircuit(t, opts):
    """`if (A) { X; if (B) goto L; } S; L:` is `if (!A || (X, !B)) { S }` (X: expression statements)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None or not n.then:
            continue
        last = n.then[-1]
        if last.kind != "if" or last.els is not None or len(last.then) != 1 or last.then[0].kind != "goto":
            continue
        L = last.then[0].lab
        if t.labels.get(L) is not lst or t.label_at(L)[1] <= i:
            continue
        c = _comma(n.then[:-1], negate(last.cond))
        if c is None:
            continue
        j = t.label_at(L)[1]
        if not closed(t, lst[i + 1:j]):
            continue
        lst[i:j] = [N("if", cond=_or(negate(n.cond), c), then=lst[i + 1:j], els=None)]
        t.reindex()
        return True
    return False


def r_while(t, opts):
    """`L: if (c) { B; goto L; }` is `while (c) { B }` (other gotos to L in B: continue; a path out of B: break);
    `L: if (c1) { X; if (c2) { B; goto L; } }` is `while (c1 && (X, c2)) { B }`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "label" or i + 1 >= len(lst) or lst[i + 1].kind != "if" or lst[i + 1].els is not None:
            continue
        L = n.lab
        f = lst[i + 1]
        inner = [x for x in gotos_in(f.then) if x[2].lab == L]
        if not inner or len(inner) != t.refs.get(L, 0):
            continue
        cond, body = f.cond, f.then
        # the && chain
        while body and body[-1].kind == "if" and body[-1].els is None and len([x for x in gotos_in(body) if
                                                                                x[2].lab == L]) == \
                len([x for x in gotos_in(body[-1].then) if x[2].lab == L]) and body[-1].then and \
                body[-1].then[-1].kind == "goto" and body[-1].then[-1].lab == L:
            c2 = _comma(body[:-1], body[-1].cond)
            if c2 is None:
                break
            cond, body = _and(cond, c2), body[-1].then
        if any(not _cont_ok(path) for _l, _i, _g, path in gotos_in(body) if _g.lab == L) or _escapes(f.then) or \
                not closed(t, f.then):
            continue
        body = list(body)
        if body and body[-1].kind == "goto" and body[-1].lab == L:
            body = body[:-1]
        elif falls(body):
            body = body + [N("break")]
        _replace_gotos(body, L, "continue")
        lst[i:i + 2] = [N("while", cond=cond, body=body)]
        t.reindex()
        return True
    return False


def gotos_in(lst):
    return [(l, i, n, p) for l, i, n, p in walk_nodes(lst) if n.kind == "goto"]


def _cont_ok(path, kinds=("while", "for", "do")):
    """No loop between the goto and the new loop (a continue / break there would bind to it)."""
    return not any(q[0].kind in kinds for q in path)


def _replace_gotos(lst, L, what, kinds=("while", "for", "do")):
    for l, i, n, p in list(walk_nodes(lst)):
        if n.kind == "goto" and n.lab == L and not any(q[0].kind in kinds for q in p):
            l[i] = N(what)


def r_dowhile(t, opts):
    """`L: S; if (c) goto L;` (L reached from there only) is `do { S } while (c);`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None or len(n.then) != 1 or n.then[0].kind != "goto":
            continue
        L = n.then[0].lab
        if t.labels.get(L) is not lst or t.refs.get(L) != 1:
            continue
        j = t.label_at(L)[1]
        if j >= i:
            continue
        body = lst[j + 1:i]
        if _escapes(body) or not closed(t, body):
            continue
        lst[j:i + 1] = [N("do", body=body, cond=n.cond)]
        t.reindex()
        return True
    return False


def r_move(t, opts):
    """Code reached only by one goto (after a statement that does not fall through) and ending in one that does
    not: moved to the goto."""
    if not opts.get("move"):
        return False
    for lst, i, g, p in gotos(t):
        L = g.lab
        if t.refs.get(L) != 1:
            continue
        ll, j = t.label_at(L)
        prev = [x for x in ll[:j] if x.kind != "label"]
        if j == 0 or not prev or node_falls(ll[j - 1]) or ll[j - 1].kind in ("label", "case"):
            continue
        r = j + 1
        while r < len(ll) and node_falls(ll[r]) and ll[r].kind not in ("label", "case"):
            r += 1
        extra = []
        if r >= len(ll) or ll[r].kind in ("label", "case"):
            # the code runs on into what follows it (its list's end, or a label): that goes along when it is a
            # return, or where the goto's loop's break leads
            P = t.norm(ll, r)
            br, _lp = _breakables(p)
            if P == ("end",) and t.void:
                extra = [N("ret", text="return;")]
            elif P[0] == "at" and (t.node_by_id(P[1]) or N("x")).kind == "ret":
                extra = [copy.deepcopy(t.node_by_id(P[1]))]
            elif br is not None and P == t.norm(br[2], _idx(br[2], br[0]) + 1):
                extra = [N("break")]
            else:
                continue
            r -= 1
        region = ll[j + 1:r + 1]
        if _escapes(region) or any(x is g for _l, _i, x, _p in walk_nodes(region)):
            continue
        inside = set(x.lab for _l, _i, x, _p in walk_nodes(region) if x.kind == "label")
        if any(t.labels.get(x.lab) is not None and x.lab in inside for _l, _i, x, _p in walk_nodes(t.body)
               if x.kind == "goto" and not any(y is x for _a, _b, y, _c in walk_nodes(region))):
            continue
        del ll[j:r + 1]
        k = _idx(lst, g)
        lst[k:k + 1] = region + extra
        t.reindex()
        return True
    return False


def r_wrap(t, opts):
    """The last resort for a forward goto: the statements from the goto's to the label wrapped in a loop that runs
    once, the goto its break (`do { .. } while (0);`, or `for (;;) { ..; break; }`). The label in the outermost
    statement list goes first (a wrapper inside another's region would come between that one's gotos and it)."""
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        # the statement of ll that holds the goto
        if ll is lst:
            k = i
            between = ()
        else:
            q = next((q for q in range(len(p)) if p[q][2] is ll), None)
            if q is None:
                continue
            k = _idx(ll, p[q][0])
            between = p[q:]
        if k >= j:
            continue
        if any(x[0].kind in ("while", "for", "do", "switch") for x in between):
            continue
        region = ll[k:j]
        if _escapes(region) or not closed(t, region):
            continue
        _replace_gotos(region, L, "break", ("while", "for", "do", "switch"))
        if opts.get("wrap") == "for":
            body = region + ([N("break")] if falls(region) else [])
            w = N("for", text=";;", body=body)
        else:
            w = N("do", body=region, cond="0")
        ll[k:j] = [w]
        t.reindex()
        return True
    return False


def r_loopwrap(t, opts):
    """A backward goto: the statements from the label to the goto's in `for (;;) { .. }`, the goto its continue
    (the end: `if (!c) break; ..` when the last statement is `if (c) { ..; goto L; }`)."""
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        if ll is lst:
            k = i
            between = ()
        else:
            q = next((q for q in range(len(p)) if p[q][2] is ll), None)
            if q is None:
                continue
            k = _idx(ll, p[q][0])
            between = p[q:]
        if k < j:
            continue
        if any(x[0].kind in ("while", "for", "do") for x in between):
            continue
        body = ll[j + 1:k + 1]
        if _escapes(body) or not closed(t, body):
            continue
        others = [x for x in gotos_in(body) if x[2].lab == L]
        if len(others) != t.refs.get(L, 0):
            continue                                  # gotos to L from outside: it stays a label
        last = body[-1]
        if last.kind == "goto" and last.lab == L:
            body = body[:-1]                          # the loop's own back edge
        elif last.kind == "if" and last.els is None and last.then and last.then[-1].kind == "goto" and \
                last.then[-1].lab == L and len(others) == 1 and not _escapes(last.then[:-1]):
            body = body[:-1] + [N("if", cond=negate(last.cond), then=[N("break")], els=None)] + last.then[:-1]
        elif falls(body):
            body = body + [N("break")]
        _replace_gotos(body, L, "continue")
        ll[j:k + 1] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


_NEWLAB = [0]


def _newlab(L):
    _NEWLAB[0] += 1
    return "%s_%d" % (L, _NEWLAB[0])


def r_retarget(t, opts):
    """A goto whose label is where an enclosing statement list of the goto ends (`if (A) { X; if (B) goto L; Y; }
    L:`): the goto's target is the end of the innermost such list, so the rules above see it within that list."""
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        P = t.norm(ll, j)
        if ll is lst:
            continue
        for q in range(len(p) - 1, -1, -1):
            node, role, plist = p[q]
            if node.kind in ("while", "for", "do"):
                break
            X = dict(children(node))[role] if role != "else" else node.els
            if X is lst:
                continue
            if X is ll or not t.is_ancestor_list(ll, X):
                break
            if t.norm(X, len(X)) == P:
                L2 = _newlab(g.lab)
                X.append(N("label", lab=L2))
                g.lab = L2
                t.reindex()
                return True
            if plist is ll:
                break
    return False


def r_else_push(t, opts):
    """`if (c) { A; if (x) goto L; B; return; } M; L:` (the arm does not fall through): M is the other arm, and
    the arm's gotos to L go to its own end: `if (c) { A; if (x) goto E; B; return; E:; } else { M } L:`."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if":
            continue
        for arm in ("then", "els"):
            a = getattr(n, arm)
            if not a or falls(a):
                continue
            labs = [x[2].lab for x in gotos_in(a) if t.labels.get(x[2].lab) is lst]
            labs = [L for L in labs if t.label_at(L)[1] > i + 1]
            if not labs:
                continue
            L = min(labs, key=lambda L: t.label_at(L)[1])
            j = t.label_at(L)[1]
            M = lst[i + 1:j]
            if not closed(t, M):
                continue
            other = "els" if arm == "then" else "then"
            setattr(n, other, (getattr(n, other) or []) + M)
            del lst[i + 1:j]
            L2 = _newlab(L)
            for _l, _i, x, _p in gotos_in(a):
                if x.lab == L:
                    x.lab = L2
            a.append(N("label", lab=L2))
            t.reindex()
            return True
    return False


def r_merge(t, opts):
    """`if (a) goto L; X; if (b) goto L;` is `if (a || (X, b)) goto L;`; `if (a) { X; if (b) goto L; }` is
    `if (a && (X, b)) goto L;` (X: expression statements)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None:
            continue
        if len(n.then) == 1 and n.then[0].kind == "goto":
            L = n.then[0].lab
            k = i + 1
            while k < len(lst) and _expr_stmt(lst[k]) is not None:
                k += 1
            if k < len(lst) and lst[k].kind == "if" and lst[k].els is None and len(lst[k].then) == 1 and \
                    lst[k].then[0].kind == "goto" and lst[k].then[0].lab == L:
                c = _comma(lst[i + 1:k], lst[k].cond)
                if c is not None:
                    lst[i:k + 1] = [N("if", cond=_or(n.cond, c), then=[N("goto", lab=L)], els=None)]
                    t.reindex()
                    return True
        last = n.then[-1] if n.then else None
        if last is not None and last.kind == "if" and last.els is None and len(last.then) == 1 and \
                last.then[0].kind == "goto":
            c = _comma(n.then[:-1], last.cond)
            if c is not None:
                lst[i] = N("if", cond=_and(n.cond, c), then=last.then, els=None)
                t.reindex()
                return True
    return False


def r_loopexit(t, opts):
    """`do { B } while (c); M; L:` with gotos to L in B: M on the loop's own exit, the gotos break
    (`for (;;) { B; if (!c) { M; break; } }`; a while loop tests first)."""
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind not in ("do", "while") or n.cond in ("0", "1"):
            continue
        labs = [x[2].lab for x in gotos_in(n.body) if t.labels.get(x[2].lab) is lst and
                t.label_at(x[2].lab)[1] > i + 1 and _cont_ok(x[3], ("while", "for", "do", "switch"))]
        if not labs:
            continue
        L = min(labs, key=lambda L: t.label_at(L)[1])
        j = t.label_at(L)[1]
        M = lst[i + 1:j]
        if not closed(t, M) or _escapes(M):
            continue
        if n.kind == "do" and any(x.kind == "continue" and not any(q[0].kind in ("while", "for", "do") for q in pp)
                                  for _l, _i, x, pp in walk_nodes(n.body)):
            continue
        ex = N("if", cond=negate(n.cond), then=M + [N("break")], els=None)
        body = n.body + [ex] if n.kind == "do" else [ex] + n.body
        lst[i:j] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


def r_rotate(t, opts):
    """`goto L; do { A; L: B } while (c);` (a loop entered in its middle) is `for (;;) { B; if (!c) break; A }`;
    also before the do-while is formed (`goto L; M: A; L: B; if (c) goto M;`)."""
    for lst, i, g, p in gotos(t):
        if i + 1 < len(lst) and lst[i + 1].kind == "label" and t.labels.get(g.lab) is lst and t.refs.get(g.lab) == 1:
            M = lst[i + 1].lab
            m = t.label_at(g.lab)[1]
            k = next((k for k in range(m + 1, len(lst)) if lst[k].kind == "if" and lst[k].els is None and
                      len(lst[k].then) == 1 and lst[k].then[0].kind == "goto" and lst[k].then[0].lab == M), None)
            if m > i + 1 and k is not None and t.refs.get(M) == 1:
                A, B = lst[i + 2:m], lst[m + 1:k]
                if closed(t, A) and closed(t, B) and not _escapes(A) and not _escapes(B):
                    lst[i:k + 1] = [N("for", text=";;", body=B + [N("if", cond=negate(lst[k].cond),
                                                                    then=[N("break")], els=None)] + A)]
                    t.reindex()
                    return True
        if i + 1 >= len(lst) or lst[i + 1].kind != "do" or t.refs.get(g.lab) != 1:
            continue
        d = lst[i + 1]
        m = next((k for k, x in enumerate(d.body) if x.kind == "label" and x.lab == g.lab), None)
        if m is None or any(x.kind == "continue" and not any(q[0].kind in ("while", "for", "do") for q in pp)
                            for _l, _i, x, pp in walk_nodes(d.body)):
            continue
        body = d.body[m + 1:] + [N("if", cond=negate(d.cond), then=[N("break")], els=None)] + d.body[:m]
        lst[i:i + 2] = [N("for", text=";;", body=body)]
        t.reindex()
        return True
    return False


def r_dupblock(t, opts):
    """A goto to a run of one or two plain statements that ends at a label (`L: t = 0; M:`): the run copied to the
    goto, which goes on to M (cl merges such identical blocks: Spore 00992480's two `p = 0` of a loop's ?: )."""
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        r = j + 1
        while r < len(ll) and ll[r].kind == "stmt" and r - j <= 2:
            r += 1
        if r == j + 1 or r >= len(ll) or ll[r].kind != "label" or r - j > 3:
            continue
        lst[i:i + 1] = [copy.deepcopy(x) for x in ll[j + 1:r]] + [N("goto", lab=ll[r].lab)]
        t.reindex()
        return True
    return False


def r_flagexit(t, opts):
    """A goto out of a loop to code placed after a return (reached by that goto alone) that ends by jumping back to
    a label after the loop: `do { .. if (c) goto R; .. } while (d); X; M: ..; return; R: B; goto M;` is `f = 0;
    do { .. if (c) { f = 1; break; } .. } while (d); if (f != 0) { B } else { X } M: ..` (c2 threads the flag at
    /O2 and keeps B out of the loop's way, as the goto did: Spore 00bc51c0)."""
    for lst, i, g, p in gotos(t):
        L = g.lab
        if t.refs.get(L) != 1:
            continue
        ll, j = t.label_at(L)
        q = next((q for q in range(len(p)) if p[q][2] is ll), None)
        if q is None or not any(x[0].kind in ("while", "for", "do") for x in p[q:]):
            continue
        S = p[q][0]
        k = _idx(ll, S)
        if j <= k or node_falls(ll[j - 1]) if j > 0 else True:
            continue
        r = j + 1
        while r < len(ll) and node_falls(ll[r]) and ll[r].kind not in ("label", "case"):
            r += 1
        if r >= len(ll) or ll[r].kind in ("label", "case"):
            continue
        R = ll[j + 1:r + 1]
        if not closed(t, R) or _escapes(R):
            continue
        last = R[-1]
        f = "il2c_f%d" % (len(t.decls) + 1)
        if last.kind == "goto" and t.labels.get(last.lab) is ll and k < t.label_at(last.lab)[1] < j:
            m = t.label_at(last.lab)[1]
            X = ll[k + 1:m]
            if not closed(t, X):
                continue
            t.decls.append(f)
            del ll[j:r + 1]
            _flag_out(t, lst, _idx(lst, g), list(p[q:]), f)
            ll[k + 1:m] = [N("if", cond="%s != 0" % f, then=R[:-1], els=X or None)]
        else:
            t.decls.append(f)
            del ll[j:r + 1]
            _flag_out(t, lst, _idx(lst, g), list(p[q:]), f)
            ll.insert(k + 1, N("if", cond="%s != 0" % f, then=R, els=None))
        ll.insert(k, N("stmt", text="%s = 0;" % f))
        t.reindex()
        return True
    return False


def _flag_out(t, lst, i, chain, f):
    """The goto at lst[i] (inside chain[0]'s statement S, chain the path from S down) becomes `f = 1;` and a way out
    of S: a break out of the loops it crosses (`if (f != 0) break;` after an inner one), the statements it skipped
    guarded by `if (f == 0)`."""
    brk = [x for x in range(len(chain)) if chain[x][0].kind in ("while", "for", "do", "switch")]

    def guard(X, pos):
        rest = X[pos + 1:]
        if rest:
            X[pos + 1:] = [N("if", cond="%s == 0" % f, then=rest, els=None)]
    if brk:
        lst[i:i + 1] = [N("stmt", text="%s = 1;" % f), N("break")]
        cur = brk[-1]
    else:
        lst[i:i + 1] = [N("stmt", text="%s = 1;" % f)]
        guard(lst, i)
        cur = len(chain) - 1
    # control has left chain[cur]'s node: what follows it is skipped, up to S
    while cur > 0:
        node, role, X = chain[cur]
        pos = _idx(X, node)
        above = [x for x in brk if x < cur]
        if above:
            X.insert(pos + 1, N("if", cond="%s != 0" % f, then=[N("break")], els=None))
            cur = max(above)
        else:
            guard(X, pos)
            cur -= 1


def r_flag(t, opts):
    """The last resort for a forward goto out of nested statements (across a loop, or past a wrapper's region): a
    flag set where the goto was, break out of the loops it crosses, the statements it skipped guarded by the flag
    (`f = 0; S{ .. f = 1; break; .. } if (f == 0) { M } L:`)."""
    if not opts.get("flag", True):
        return False
    for lst, i, g, p in _outer_first(t):
        L = g.lab
        ll, j = t.label_at(L)
        q = next((q for q in range(len(p)) if p[q][2] is ll), None)
        if q is None:
            continue
        S = p[q][0]
        k = _idx(ll, S)
        if k >= j or not closed(t, ll[k + 1:j]):
            continue
        f = "il2c_f%d" % (len(t.decls) + 1)
        t.decls.append(f)
        _flag_out(t, lst, i, list(p[q:]), f)
        k = _idx(ll, S)
        j = t.label_at(L)[1]
        if j > k + 1:
            ll[k + 1:j] = [N("if", cond="%s == 0" % f, then=ll[k + 1:j], els=None)]
        ll.insert(k, N("stmt", text="%s = 0;" % f))
        t.reindex()
        return True
    return False


def _outer_first(t):
    gs = gotos(t)
    def key(x):
        ll, j = t.label_at(x[2].lab)
        return (len(t.ancestors(ll)), -t.order[id(ll[j])])
    return sorted(gs, key=key)


RULES = dict(flagexit=r_flagexit, dupblock=r_dupblock, flag=r_flag, merge=r_merge, loopexit=r_loopexit, rotate=r_rotate, retarget=r_retarget, elsepush=r_else_push, cleanup=r_cleanup, switch=r_switch, jump=r_jump, tail=r_tail, ifneg=r_ifneg, sc=r_shortcircuit,
             whilel=r_while, dowhile=r_dowhile, move=r_move, wrap=r_wrap, loopwrap=r_loopwrap)

# (name, rules in order of preference, options): each a complete rewrite or a failure
STRATEGIES = [
    ("natural", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                 "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    ("structured", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush",
                    "loopexit", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=False)),
    ("structured-ret", ["cleanup", "switch", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "jump",
                        "loopexit", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=True)),
    ("moved", ["cleanup", "switch", "jump", "merge", "move", "ifneg", "sc", "whilel", "dowhile", "retarget",
               "elsepush", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    ("flagexit", ["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                  "flagexit", "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"],
     dict(ret=True, move=True, tail=4)),
    # the jumps kept where they are: a wrapper's break, a loop's continue, a flag
    ("wrapped-ret", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], dict(ret=True)),
    ("wrapped", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], dict(ret=False)),
    ("wrapped-for", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"],
     dict(ret=False, wrap="for")),
    # every forward jump a flag (at /O2 c2 threads a flag that is set and tested at once away: the original jumps)
    ("flagged", ["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "flag"], dict(ret=False)),
]


def tidy(lst):
    """Cosmetics on a goto-free body, leaving the jumps alone: in a loop, `X; if (c) { Y } break;` with Y not
    falling through is `X; if (!c) break; Y`; a continue that ends the loop's body goes, and `if (c) { A; continue; }
    B` at the end of a body is `if (c) { A } else { B }`; `for (;;) { if (!c) break; .. }` is `while (c) { .. }`."""
    for n in lst:
        for _role, sub in children(n):
            tidy(sub)
    for k, n in enumerate(lst):
        if n.kind not in ("for", "while", "do"):
            continue
        b = n.body
        if len(b) >= 2 and b[-1].kind == "break" and b[-2].kind == "if" and b[-2].els is None and \
                not falls(b[-2].then) and not _escapes_break(b[-2].then):
            c = b[-2]
            n.body = b = b[:-2] + [N("if", cond=negate(c.cond), then=[N("break")], els=None)] + c.then
        _drop_tail_continue(b)
        if n.kind == "for" and n.text.strip() == ";;" and b and b[0].kind == "if" and b[0].els is None and \
                len(b[0].then) == 1 and b[0].then[0].kind == "break":
            lst[k] = N("while", cond=negate(b[0].cond), body=b[1:])
    return lst


def _drop_tail_continue(b):
    while b and b[-1].kind == "continue":
        b.pop()
    if not b:
        return
    last = b[-1]
    if last.kind == "if":
        _drop_tail_continue(last.then)
        if last.els is not None:
            _drop_tail_continue(last.els)
    # `if (c) { A; continue; } B` (the if not the last): `if (c) { A } else { B }`
    for k in range(len(b) - 2, -1, -1):
        x = b[k]
        if x.kind == "if" and x.els is None and x.then and x.then[-1].kind == "continue" and \
                all(y.kind not in ("label", "case") for y in b[k + 1:]):
            x.then.pop()
            x.els = b[k + 1:]
            del b[k + 1:]
            _drop_tail_continue(x.then)
            _drop_tail_continue(x.els)
            if not x.then:
                x.cond, x.then, x.els = negate(x.cond), x.els, None
            break


def run_strategy(body_lines, void, rules, opts, limit=400):
    t = Tree(parse(body_lines), void)
    steps = 0
    while has_goto(t.body):
        steps += 1
        if steps > limit:
            raise Fail("no progress")
        for r in rules:
            if RULES[r](t, opts):
                break
        else:
            raise Fail("no rule applies")
    while r_cleanup(t, opts):
        pass
    if opts.get("tidy"):
        tidy(t.body)
    return ["    int %s;" % f for f in t.decls] + emit(t.body)


# ------------------------------------------------------------------------------------------------- the shapes

def body_shapes(body_lines, void):
    """The shape of each goto (module doc), in this order: switch, backward, break, to-return, forward-into-code
    (the label inside a statement, or inside a loop's back-edge span, that does not hold the goto), forward."""
    t = Tree(parse(body_lines), void)
    # the spans of backward gotos (a loop before il2c wrote it as one): (label order, goto order)
    spans = []
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "goto":
            ll, j = t.label_at(n.lab)
            if t.order[id(ll[j])] < t.order[id(n)]:
                spans.append((t.order[id(ll[j])], t.order[id(n)]))
    out = []
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind == "swgoto":
            out += ["switch"] * (len(n.cases) + 1)
            continue
        if n.kind != "goto":
            continue
        ll, j = t.label_at(n.lab)
        lo, go = t.order[id(ll[j])], t.order[id(n)]
        if lo < go:
            out.append("backward")
            continue
        P = t.norm(ll, j)
        if any(q[0].kind in ("while", "for", "do") and P == t.norm(q[2], _idx(q[2], q[0]) + 1) for q in p):
            out.append("break")
            continue
        if P == ("end",) or P[0] == "at" and (t.node_by_id(P[1]) or N("x")).kind == "ret":
            out.append("to-return")
            continue
        if not t.is_ancestor_list(ll, lst) or any(a < lo < b and not a <= go <= b for a, b in spans):
            out.append("forward-into-code")
            continue
        out.append("forward")
    return out


# ------------------------------------------------------------------------------------------------- the unit

def _bodies(lines):
    """(signature line index, first body line, closing line) of each function body: `{` and `}` at column 0."""
    out = []
    k = 0
    while k < len(lines):
        if lines[k] == "{" and k > 0:
            e = next((q for q in range(k + 1, len(lines)) if lines[q] == "}"), None)
            if e is None:
                break
            out.append((k - 1, k + 1, e))
            k = e + 1
        else:
            k += 1
    return out


def _void(sig):
    return bool(re.match(r"^(?:extern \"C\" )?(?:static )?(?:__forceinline )?(?:inline )?void\b", sig.strip()))


HAS_GOTO = re.compile(r"\bgoto\b")


def shapes(text):
    lines = text.split("\n")
    out = []
    for s, a, e in _bodies(lines):
        if any(HAS_GOTO.search(l) for l in lines[a:e]):
            try:
                out += body_shapes(lines[a:e], _void(lines[s]))
            except Fail as ex:
                out.append("unparsed (%s)" % ex)
    return out


def _decls_split(body):
    """The declarations at the top of a body stay as they are (a rewrite only moves statements)."""
    k = 0
    while k < len(body) and re.match(r"^    (?!return\b|goto\b)[\w ]+\*?\s*\**\w+(\[\d+\])?;$", body[k]):
        k += 1
    return body[:k], body[k:]


def variants(text, strategies=None):
    """[(strategy name, text)]: the distinct goto-free rewrites, in order of preference (the text itself when it has
    no goto); raises Fail naming the shapes when no strategy removes them all."""
    lines = text.split("\n")
    bodies = [b for b in _bodies(lines) if any(HAS_GOTO.search(l) for l in lines[b[1]:b[2]])]
    if not bodies:
        return [("as-is", text)]
    out, seen, why = [], set(), []
    strategies = strategies or [(n + "+tidy", r, dict(o, tidy=True)) for n, r, o in STRATEGIES] + STRATEGIES
    for name, rules, opts in strategies:
        new = list(lines)
        try:
            for s, a, e in reversed(bodies):
                decl, rest = _decls_split(lines[a:e])
                got = run_strategy(rest, _void(lines[s]), rules, opts)
                new[a:e] = decl + got
        except Fail as ex:
            why.append("%s: %s" % (name, ex))
            continue
        tx = "\n".join(new)
        if HAS_GOTO.search(tx):                   # (a goto in a comment, or a body the scan missed: never emitted)
            why.append("%s: a goto left" % name)
            continue
        if tx not in seen:
            seen.add(tx)
            out.append((name, tx))
    if not out:
        sh = sorted(set(shapes(text)))
        raise Fail("goto shapes %s: no structured form (%s)" % (", ".join(sh), "; ".join(why[:2])))
    return out


def main(argv):
    if not argv:
        sys.exit(__doc__)
    text = open(argv[0]).read()
    print("// shapes: %s" % ", ".join(shapes(text)))
    try:
        vs = variants(text)
    except Fail as ex:
        print("// %s" % ex)
        return 1
    for name, tx in (vs if "--all" in argv else vs[:1]):
        print("// ---- %s" % name)
        print(tx)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
