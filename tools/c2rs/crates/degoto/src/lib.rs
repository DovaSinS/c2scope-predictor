//! degoto: lifted C++ without `goto` (tools/degoto.py, docs/c2/lift2il.md "No goto"), ported 1:1.
//!
//! Python's object identity (lists and nodes compared with `is`, keyed by `id()`, mutated in place, sliced into new
//! lists) is modelled with an arena: every list and node is an index into the tree's vectors, a slice is a new list,
//! `copy.deepcopy` copies a node and its lists. Python's lazy `walk_nodes` generator is eager here except in
//! r_cleanup's arm pass, the one caller that mutates a node and keeps walking (it descends into the new arms).
//! Crashes of the Python (KeyError / StopIteration on a stale index) are panics here.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

pub const DOC: &str = "degoto: lifted C++ without `goto` (docs/c2/lift2il.md \"No goto\").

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
";

/// degoto.Fail: the message is str(ex).
#[derive(Debug, Clone, PartialEq)]
pub struct Fail(pub String);

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type R<T> = Result<T, Fail>;

fn fail<T>(s: String) -> R<T> {
    Err(Fail(s))
}

// ------------------------------------------------------------------------------------------------ Python strings

fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn pstrip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// s[:n] in characters.
fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn cs(c: &[char], a: usize, b: usize) -> String {
    let b = b.min(c.len());
    if a >= b {
        String::new()
    } else {
        c[a..b].iter().collect()
    }
}

const KEYWORDS: &str = r"^(return|goto|break|continue|if|else|do|while|for|switch|case|default|try|catch|struct|class|typedef|__EH)\b";
const LOOPS: &[&str] = &["while", "for", "do"];
const BREAKABLE: &[&str] = &["while", "for", "do", "switch"];

// ------------------------------------------------------------------------------------------------ the tree

/// A statement: kind in stmt, label, goto, ret, break, continue, if, do, while, for, switch, case, swgoto, blk.
#[derive(Clone, Default, Debug)]
struct N {
    kind: &'static str,
    text: Option<String>,
    cond: Option<String>,
    then: Option<usize>,
    els: Option<usize>,
    body: Option<usize>,
    parts: Vec<(String, usize)>,
    cases: Vec<(Vec<String>, String)>,
    dflt: Option<String>,
    lab: Option<String>,
}

/// One path element (node, role, parent list).
#[derive(Clone, Debug)]
struct PI {
    node: usize,
    role: String,
    plist: usize,
}

/// One walk_nodes item (list, index, node, path).
#[derive(Clone, Debug)]
struct W {
    lst: usize,
    i: usize,
    n: usize,
    p: Vec<PI>,
}

/// Tree.norm's places.
#[derive(Clone, Copy, PartialEq, Debug)]
enum P {
    End,
    At(usize),
    Cond(usize),
    Inc(usize),
    DoCond(usize),
}

/// A strategy's options (Python's opts dict; `continue` and `flag` are never set, so always on).
#[derive(Clone, Debug, Default)]
pub struct Opts {
    pub ret: bool,
    pub mv: bool,
    pub tail: usize,
    pub wrap_for: bool,
    pub tidy: bool,
}

/// (name, rules in order of preference, options): one entry of STRATEGIES.
#[derive(Clone, Debug)]
pub struct Strategy {
    pub name: String,
    pub rules: Vec<&'static str>,
    pub opts: Opts,
}

static NEWLAB: AtomicUsize = AtomicUsize::new(0);

fn newlab(l: &str) -> String {
    let n = NEWLAB.fetch_add(1, Ordering::SeqCst) + 1;
    format!("{}_{}", l, n)
}

struct T {
    nodes: Vec<N>,
    lists: Vec<Vec<usize>>,
    body: usize,
    void: bool,
    decls: Vec<String>,
    owner: HashMap<usize, Option<PI>>,
    ilists: Vec<usize>,
    refs: HashMap<String, i64>,
    labels: HashMap<String, usize>,
    order: HashMap<usize, usize>,
}

impl T {
    fn new(void: bool) -> T {
        T { nodes: vec![], lists: vec![], body: 0, void, decls: vec![], owner: HashMap::new(), ilists: vec![],
            refs: HashMap::new(), labels: HashMap::new(), order: HashMap::new() }
    }

    // --- arena
    fn nn(&mut self, n: N) -> usize {
        self.nodes.push(n);
        self.nodes.len() - 1
    }
    fn nl(&mut self, v: Vec<usize>) -> usize {
        self.lists.push(v);
        self.lists.len() - 1
    }
    fn mk(&mut self, kind: &'static str) -> usize {
        self.nn(N { kind, ..Default::default() })
    }
    fn mk_text(&mut self, kind: &'static str, text: String) -> usize {
        self.nn(N { kind, text: Some(text), ..Default::default() })
    }
    fn mk_lab(&mut self, kind: &'static str, lab: String) -> usize {
        self.nn(N { kind, lab: Some(lab), ..Default::default() })
    }
    fn mk_if(&mut self, cond: String, then: usize, els: Option<usize>) -> usize {
        self.nn(N { kind: "if", cond: Some(cond), then: Some(then), els, ..Default::default() })
    }
    fn mk_loop(&mut self, kind: &'static str, cond: Option<String>, text: Option<String>, body: usize) -> usize {
        self.nn(N { kind, cond, text, body: Some(body), ..Default::default() })
    }
    /// `[N("break")]` as a new list.
    fn brk_list(&mut self) -> usize {
        let b = self.mk("break");
        self.nl(vec![b])
    }
    fn k(&self, n: usize) -> &'static str {
        self.nodes[n].kind
    }
    fn lab(&self, n: usize) -> String {
        self.nodes[n].lab.clone().unwrap_or_default()
    }
    fn cond(&self, n: usize) -> String {
        self.nodes[n].cond.clone().unwrap_or_default()
    }
    fn text(&self, n: usize) -> String {
        self.nodes[n].text.clone().unwrap_or_default()
    }
    fn len(&self, l: usize) -> usize {
        self.lists[l].len()
    }
    fn at(&self, l: usize, i: usize) -> usize {
        self.lists[l][i]
    }
    fn last(&self, l: usize) -> usize {
        *self.lists[l].last().unwrap()
    }
    /// Python truthiness of an optional list attribute.
    fn nonempty(&self, l: Option<usize>) -> bool {
        l.map_or(false, |l| !self.lists[l].is_empty())
    }
    /// lst[a:b] as a vector (Python slice clamping).
    fn sv(&self, l: usize, a: usize, b: usize) -> Vec<usize> {
        let v = &self.lists[l];
        let b = b.min(v.len());
        if a >= b {
            vec![]
        } else {
            v[a..b].to_vec()
        }
    }
    /// lst[a:b] as a new list object.
    fn sl(&mut self, l: usize, a: usize, b: usize) -> usize {
        let v = self.sv(l, a, b);
        self.nl(v)
    }
    /// lst[a:b] = new (Python slice assignment).
    fn splice(&mut self, l: usize, a: usize, b: usize, new: Vec<usize>) {
        let v = &mut self.lists[l];
        let a = a.min(v.len());
        let b = b.min(v.len()).max(a);
        v.splice(a..b, new);
    }
    fn deep(&mut self, n: usize) -> usize {
        let mut x = self.nodes[n].clone();
        x.then = x.then.map(|l| self.deep_list(l));
        x.els = x.els.map(|l| self.deep_list(l));
        x.body = x.body.map(|l| self.deep_list(l));
        let parts = std::mem::take(&mut x.parts);
        x.parts = parts.into_iter().map(|(h, l)| (h, self.deep_list(l))).collect();
        self.nn(x)
    }
    fn deep_list(&mut self, l: usize) -> usize {
        let v = self.lists[l].clone();
        let c = v.into_iter().map(|n| self.deep(n)).collect();
        self.nl(c)
    }

    fn children(&self, n: usize) -> Vec<(String, usize)> {
        let x = &self.nodes[n];
        match x.kind {
            "if" => {
                let mut v = vec![("then".to_string(), x.then.unwrap())];
                if let Some(e) = x.els {
                    v.push(("else".to_string(), e));
                }
                v
            }
            "do" | "while" | "for" | "switch" => vec![("body".to_string(), x.body.unwrap())],
            "blk" => x.parts.iter().enumerate().map(|(q, (_, b))| (format!("part{}", q), *b)).collect(),
            _ => vec![],
        }
    }

    fn walk_into(&self, lst: usize, path: &[PI], out: &mut Vec<W>) {
        for (i, &n) in self.lists[lst].iter().enumerate() {
            out.push(W { lst, i, n, p: path.to_vec() });
            for (role, sub) in self.children(n) {
                let mut p2 = path.to_vec();
                p2.push(PI { node: n, role, plist: lst });
                self.walk_into(sub, &p2, out);
            }
        }
    }
    fn walk_nodes(&self, lst: usize) -> Vec<W> {
        let mut out = vec![];
        self.walk_into(lst, &[], &mut out);
        out
    }
    /// walk_nodes over a slice (a new list object in the Python).
    fn walk_vec(&mut self, v: &[usize]) -> Vec<W> {
        let l = self.nl(v.to_vec());
        self.walk_nodes(l)
    }
    fn gotos_in(&self, lst: usize) -> Vec<W> {
        self.walk_nodes(lst).into_iter().filter(|w| self.k(w.n) == "goto").collect()
    }
    fn gotos(&self) -> Vec<W> {
        self.gotos_in(self.body)
    }

    fn reindex(&mut self) {
        self.owner.clear();
        self.owner.insert(self.body, None);
        self.ilists.clear();
        self.ilists.push(self.body);
        self.refs.clear();
        self.labels.clear();
        self.order.clear();
        let mut seen = HashSet::new();
        seen.insert(self.body);
        self.rwalk(self.body, None, &mut seen);
    }
    fn rwalk(&mut self, lst: usize, owner: Option<PI>, seen: &mut HashSet<usize>) {
        self.owner.insert(lst, owner);
        if seen.insert(lst) {
            self.ilists.push(lst);
        }
        for n in self.lists[lst].clone() {
            let v = self.order.len();
            self.order.insert(n, v);
            let x = &self.nodes[n];
            match x.kind {
                "label" => {
                    self.labels.insert(x.lab.clone().unwrap(), lst);
                }
                "goto" => {
                    *self.refs.entry(x.lab.clone().unwrap()).or_insert(0) += 1;
                }
                "swgoto" => {
                    let mut ls: Vec<String> = x.cases.iter().map(|(_, l)| l.clone()).collect();
                    ls.push(x.dflt.clone().unwrap());
                    for l in ls {
                        *self.refs.entry(l).or_insert(0) += 1;
                    }
                }
                _ => {}
            }
            for (role, sub) in self.children(n) {
                self.rwalk(sub, Some(PI { node: n, role, plist: lst }), seen);
            }
        }
    }
    fn refs_of(&self, l: &str) -> i64 {
        self.refs.get(l).copied().unwrap_or(0)
    }

    fn label_at(&self, l: &str) -> R<(usize, usize)> {
        let Some(&lst) = self.labels.get(l) else { return fail(format!("label {} not found", l)) };
        let i = self.lists[lst].iter().position(|&n| self.k(n) == "label" && self.nodes[n].lab.as_deref() == Some(l))
            .unwrap_or_else(|| panic!("StopIteration (label_at {})", l));
        Ok((lst, i))
    }
    fn owner_of(&self, lst: usize) -> Option<PI> {
        self.owner.get(&lst).unwrap_or_else(|| panic!("KeyError: owner of a list not in the index")).clone()
    }

    // --- where control goes
    fn norm(&self, lst: usize, mut i: usize, seen: &[String]) -> R<P> {
        let l = &self.lists[lst];
        while i < l.len() && matches!(self.k(l[i]), "label" | "case") {
            i += 1;
        }
        if i < l.len() {
            let n = l[i];
            let x = &self.nodes[n];
            if x.kind == "goto" {
                let lab = x.lab.clone().unwrap();
                if !seen.contains(&lab) {
                    let (ll, j) = self.label_at(&lab)?;
                    let mut s2 = seen.to_vec();
                    s2.push(lab);
                    return self.norm(ll, j, &s2);
                }
            }
            if x.kind == "while" || x.kind == "for" && pstrip(x.text.as_deref().unwrap().split(';').next().unwrap()).is_empty() {
                return Ok(P::Cond(n));
            }
            if x.kind == "do" {
                let b = x.body.unwrap();
                return if !self.lists[b].is_empty() { self.norm(b, 0, seen) } else { Ok(P::DoCond(n)) };
            }
            return Ok(P::At(n));
        }
        let Some(o) = self.owner_of(lst) else { return Ok(P::End) };
        let node = &self.nodes[o.node];
        match node.kind {
            "while" => Ok(P::Cond(o.node)),
            "for" => {
                let parts: Vec<&str> = node.text.as_deref().unwrap().split(';').collect();
                Ok(if parts.len() > 2 && !pstrip(parts[2]).is_empty() { P::Inc(o.node) } else { P::Cond(o.node) })
            }
            "do" => Ok(P::DoCond(o.node)),
            _ => {
                let ix = self.idx(o.plist, o.node)?;
                self.norm(o.plist, ix + 1, seen)
            }
        }
    }
    fn norm_label(&self, l: &str) -> R<P> {
        let (ll, j) = self.label_at(l)?;
        self.norm(ll, j, &[])
    }
    fn node_by_id(&self, i: usize) -> Option<usize> {
        self.ilists.iter().any(|&l| self.lists[l].contains(&i)).then_some(i)
    }
    fn ancestors(&self, lst: usize) -> Vec<PI> {
        let mut out = vec![];
        let mut o = self.owner_of(lst);
        while let Some(pi) = o {
            o = self.owner_of(pi.plist);
            out.push(pi);
        }
        out
    }
    fn is_ancestor_list(&self, anc: usize, lst: usize) -> bool {
        anc == lst || self.ancestors(lst).iter().any(|pi| pi.plist == anc)
    }
    fn idx(&self, lst: usize, node: usize) -> R<usize> {
        match self.lists[lst].iter().position(|&n| n == node) {
            Some(i) => Ok(i),
            None => fail("node not in its list".into()),
        }
    }

    fn falls(&self, lst: usize) -> bool {
        self.falls_v(&self.lists[lst].clone())
    }
    fn falls_v(&self, v: &[usize]) -> bool {
        let mut reach = true;
        for &n in v {
            if matches!(self.k(n), "label" | "case") {
                reach = true;
            } else if reach {
                reach = self.node_falls(n);
            }
        }
        reach
    }
    fn node_falls(&self, n: usize) -> bool {
        let x = &self.nodes[n];
        match x.kind {
            "goto" | "ret" | "break" | "continue" | "swgoto" => false,
            "if" => x.els.is_none() || self.falls(x.then.unwrap()) || self.falls(x.els.unwrap()),
            "while" | "for" => {
                let cond = if x.kind == "while" {
                    x.cond.clone().unwrap()
                } else {
                    let t = x.text.as_deref().unwrap();
                    if t.matches(';').count() >= 2 { pstrip(t.split(';').nth(1).unwrap()).to_string() } else { String::new() }
                };
                if matches!(cond.as_str(), "" | "1" | "true") {
                    return self.has_break(x.body.unwrap(), 0);
                }
                true
            }
            "do" => !matches!(x.cond.as_deref().unwrap(), "1" | "true") || self.has_break(x.body.unwrap(), 0),
            _ => true,
        }
    }
    fn has_break(&self, lst: usize, loops: usize) -> bool {
        for &n in &self.lists[lst] {
            if self.k(n) == "break" && loops == 0 {
                return true;
            }
            for (_r, sub) in self.children(n) {
                if self.has_break(sub, loops + BREAKABLE.contains(&self.k(n)) as usize) {
                    return true;
                }
            }
        }
        false
    }
    fn escapes_v(&self, v: &[usize], loops: usize, breakables: usize) -> bool {
        for &n in v {
            let k = self.k(n);
            if k == "break" && breakables == 0 || k == "continue" && loops == 0 {
                return true;
            }
            let lp = LOOPS.contains(&k);
            for (_r, sub) in self.children(n) {
                if self.escapes_v(&self.lists[sub].clone(), loops + lp as usize, breakables + (lp || k == "switch") as usize) {
                    return true;
                }
            }
        }
        false
    }
    fn escapes(&self, v: &[usize]) -> bool {
        self.escapes_v(v, 0, 0)
    }
    fn escapes_break(&self, v: &[usize], depth: usize) -> bool {
        for &n in v {
            if self.k(n) == "break" && depth == 0 {
                return true;
            }
            for (_r, sub) in self.children(n) {
                if self.escapes_break(&self.lists[sub].clone(), depth + BREAKABLE.contains(&self.k(n)) as usize) {
                    return true;
                }
            }
        }
        false
    }
    fn has_goto(&self, lst: usize) -> bool {
        self.walk_nodes(lst).iter().any(|w| matches!(self.k(w.n), "goto" | "swgoto"))
    }
    /// (innermost loop or switch, innermost loop) on path.
    fn breakables(&self, path: &[PI]) -> (Option<PI>, Option<PI>) {
        let (mut br, mut lp) = (None, None);
        for q in (0..path.len()).rev() {
            let k = self.k(path[q].node);
            if BREAKABLE.contains(&k) && br.is_none() {
                br = Some(path[q].clone());
            }
            if LOOPS.contains(&k) && lp.is_none() {
                lp = Some(path[q].clone());
            }
        }
        (br, lp)
    }
    /// No goto from outside region reaches a label inside it.
    fn closed(&mut self, region: &[usize]) -> bool {
        let mut inside: HashMap<String, i64> = HashMap::new();
        let mut labs = vec![];
        for w in self.walk_vec(region) {
            let x = &self.nodes[w.n];
            match x.kind {
                "goto" => *inside.entry(x.lab.clone().unwrap()).or_insert(0) += 1,
                "swgoto" => {
                    for (_v, l) in &x.cases {
                        *inside.entry(l.clone()).or_insert(0) += 1;
                    }
                    *inside.entry(x.dflt.clone().unwrap()).or_insert(0) += 1;
                }
                "label" => labs.push(x.lab.clone().unwrap()),
                _ => {}
            }
        }
        labs.iter().all(|l| inside.get(l).copied().unwrap_or(0) == self.refs_of(l))
    }

    fn tail(&mut self, mut lst: usize, mut i: usize, k: usize) -> R<Option<Vec<usize>>> {
        let mut run = vec![];
        loop {
            while i < self.len(lst) && matches!(self.k(self.at(lst, i)), "label" | "case") {
                i += 1;
            }
            if i < self.len(lst) {
                let n = self.at(lst, i);
                if self.k(n) == "ret" {
                    run.push(n);
                    return Ok(Some(run));
                }
                if self.k(n) != "stmt" || run.len() >= k {
                    return Ok(None);
                }
                run.push(n);
                i += 1;
                continue;
            }
            match self.owner_of(lst) {
                None => {
                    return Ok(if self.void {
                        run.push(self.mk_text("ret", "return;".into()));
                        Some(run)
                    } else {
                        None
                    })
                }
                Some(o) => {
                    if !matches!(self.k(o.node), "if" | "switch") {
                        return Ok(None);
                    }
                    i = self.idx(o.plist, o.node)? + 1;
                    lst = o.plist;
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------------ the rewrites

    fn rule(&mut self, name: &str, o: &Opts) -> R<bool> {
        match name {
            "flagexit" => self.r_flagexit(),
            "dupblock" => self.r_dupblock(),
            "flag" => self.r_flag(),
            "merge" => self.r_merge(),
            "loopexit" => self.r_loopexit(),
            "rotate" => self.r_rotate(),
            "retarget" => self.r_retarget(),
            "elsepush" => self.r_else_push(),
            "cleanup" => self.r_cleanup(),
            "switch" => self.r_switch(),
            "jump" => self.r_jump(o),
            "tail" => self.r_tail(o),
            "ifneg" => self.r_ifneg(),
            "sc" => self.r_shortcircuit(),
            "whilel" => self.r_while(),
            "dowhile" => self.r_dowhile(),
            "move" => self.r_move(o),
            "wrap" => self.r_wrap(o),
            "loopwrap" => self.r_loopwrap(),
            _ => panic!("KeyError: {}", name),
        }
    }

    fn r_cleanup(&mut self) -> R<bool> {
        let mut changed = false;
        for lst in self.ilists.clone() {
            let mut k = 0;
            let mut reach = true;
            while k < self.len(lst) {
                let n = self.at(lst, k);
                let kind = self.k(n);
                if kind == "label" && self.refs_of(&self.lab(n)) == 0 {
                    self.lists[lst].remove(k);
                    changed = true;
                    continue;
                }
                if kind == "label" || kind == "case" {
                    reach = true;
                } else if !reach && kind == "goto" {
                    *self.refs.entry(self.lab(n)).or_insert(0) -= 1;
                    self.lists[lst].remove(k);
                    changed = true;
                    continue;
                } else if reach {
                    reach = self.node_falls(n);
                }
                k += 1;
            }
        }
        if changed {
            self.reindex();
        }
        for w in self.gotos() {
            let a = self.norm_label(&self.lab(w.n))?;
            let b = self.norm(w.lst, w.i + 1, &[])?;
            if a == b {
                self.lists[w.lst].remove(w.i);
                self.reindex();
                return Ok(true);
            }
        }
        // `if (c) { } else { .. }`: an emptied arm
        let body = self.body;
        self.cleanup_arms(body, &mut changed)?;
        if changed {
            self.reindex();
        }
        Ok(changed)
    }
    /// The lazy walk_nodes of r_cleanup's last loop: a node's arms are rewritten before the walk descends into them.
    fn cleanup_arms(&mut self, lst: usize, changed: &mut bool) -> R<()> {
        let mut i = 0;
        while i < self.len(lst) {
            let n = self.at(lst, i);
            if self.k(n) == "if" {
                let x = &self.nodes[n];
                if !self.nonempty(x.then) && x.els.is_some() && !self.nonempty(x.els) {
                    self.nodes[n].els = None;
                    *changed = true;
                }
                let x = &self.nodes[n];
                if !self.nonempty(x.then) && self.nonempty(x.els) {
                    let c = negate(x.cond.as_deref().unwrap())?;
                    let x = &mut self.nodes[n];
                    x.cond = Some(c);
                    x.then = x.els.take();
                    *changed = true;
                }
            }
            for (_r, sub) in self.children(n) {
                self.cleanup_arms(sub, changed)?;
            }
            i += 1;
        }
        Ok(())
    }

    fn r_switch(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "swgoto" {
                continue;
            }
            let targets = |t: &T| -> Vec<String> {
                let x = &t.nodes[n];
                let mut v: Vec<String> = x.cases.iter().map(|(_, l)| l.clone()).collect();
                v.push(x.dflt.clone().unwrap());
                v
            };
            // a target outside the list that is where the list's end leads: a label at the end of the list
            // (Python iterates a set: the order only picks the new label's name, which never reaches the output)
            let mut endlab: Option<String> = None;
            let mut uniq: Vec<String> = vec![];
            for l in targets(self) {
                if !uniq.contains(&l) {
                    uniq.push(l);
                }
            }
            for l in uniq {
                if self.labels.get(&l) != Some(&lst) && self.norm_label(&l)? == self.norm(lst, self.len(lst), &[])? {
                    if endlab.is_none() {
                        let e = newlab(&l);
                        let ln = self.mk_lab("label", e.clone());
                        self.lists[lst].push(ln);
                        endlab = Some(e);
                    }
                    let e = endlab.clone().unwrap();
                    let x = &mut self.nodes[n];
                    for c in x.cases.iter_mut() {
                        if c.1 == l {
                            c.1 = e.clone();
                        }
                    }
                    if x.dflt.as_deref() == Some(l.as_str()) {
                        x.dflt = Some(e);
                    }
                }
            }
            if endlab.is_some() {
                self.reindex();
            }
            let tg = targets(self);
            let mut pos: HashMap<String, usize> = HashMap::new();
            for l in &tg {
                if self.labels.get(l) != Some(&lst) {
                    return fail("switch: a case label outside the switch's statement list".into());
                }
                pos.insert(l.clone(), self.label_at(l)?.1);
            }
            let first = *pos.values().min().unwrap();
            if first <= i {
                return fail("switch: a case label before the switch".into());
            }
            if self.sv(lst, i + 1, first).iter().any(|&x| self.k(x) != "goto") {
                return fail("switch: statements between the dispatch and the first case".into());
            }
            let cases = self.nodes[n].cases.clone();
            let dflt = self.nodes[n].dflt.clone().unwrap();
            let caselast = if cases.is_empty() { first } else { cases.iter().map(|(_, l)| pos[l]).max().unwrap() };
            let (end, implicit) = if pos[&dflt] > caselast { (pos[&dflt], true) } else { (self.len(lst), false) };
            let region = self.sv(lst, first, end);
            if self.escapes_break(&region, 0) {
                return fail("switch: a break inside its body that belongs to an enclosing loop".into());
            }
            let mut out: Vec<usize> = vec![];
            let mut bylab: Vec<(String, Vec<String>)> = vec![];
            fn entry<'a>(b: &'a mut Vec<(String, Vec<String>)>, l: &str) -> &'a mut Vec<String> {
                let p = match b.iter().position(|(k, _)| k == l) {
                    Some(p) => p,
                    None => {
                        b.push((l.to_string(), vec![]));
                        b.len() - 1
                    }
                };
                &mut b[p].1
            }
            for (vs, l) in &cases {
                entry(&mut bylab, l).extend(vs.iter().cloned());
            }
            if !implicit {
                entry(&mut bylab, &dflt).push("default".into());
            }
            // a case value whose target is the default's needs a block of its own
            let shared: Vec<String> = bylab.iter().find(|(k, _)| *k == dflt).map(|(_, v)| v.iter()
                .filter(|v| *v != "default").cloned().collect()).unwrap_or_default();
            if !shared.is_empty() {
                let pre: Option<Vec<usize>> = if implicit {
                    Some(vec![self.mk("break")])
                } else {
                    let (ll, j) = self.label_at(&dflt)?;
                    match self.tail(ll, j, 4)? {
                        Some(tl) => Some(tl.into_iter().map(|x| self.deep(x)).collect()),
                        None => None,
                    }
                };
                if let Some(pre) = pre {
                    let p = bylab.iter().position(|(k, _)| *k == dflt).unwrap();
                    bylab[p].1.retain(|v| v == "default");
                    if bylab[p].1.is_empty() {
                        bylab.remove(p);
                    }
                    let mut sh = shared.clone();
                    sh.sort_by_key(|v| pyint(v));
                    for v in sh {
                        out.push(self.mk_text("case", format!("case {}:", v)));
                    }
                    out.extend(pre);
                }
            }
            for x in region {
                if self.k(x) == "label" {
                    let xl = self.lab(x);
                    if let Some((_, vs)) = bylab.iter().find(|(k, _)| *k == xl) {
                        let mut vs = vs.clone();
                        vs.sort_by_key(|v| (v == "default", if v != "default" { pyint(v) } else { 0 }));
                        for v in vs {
                            let txt = if v == "default" { "default:".to_string() } else { format!("case {}:", v) };
                            out.push(self.mk_text("case", txt));
                        }
                        let r = self.refs_of(&xl);
                        self.refs.insert(xl, r);
                        out.push(x);
                        continue;
                    }
                }
                out.push(x);
            }
            if !out.is_empty() && matches!(self.k(*out.last().unwrap()), "case" | "label")
                && out[out.len().saturating_sub(2)..].iter().any(|&x| self.k(x) == "case") {
                out.push(self.mk("break"));
            }
            let ob = self.nl(out);
            let sw = self.mk_loop("switch", self.nodes[n].cond.clone(), None, ob);
            self.splice(lst, i, end, vec![sw]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_jump(&mut self, o: &Opts) -> R<bool> {
        for w in self.gotos() {
            let p = self.norm_label(&self.lab(w.n))?;
            let (br, lp) = self.breakables(&w.p);
            let mut new = None;
            if let Some(b) = &br {
                if p == self.norm(b.plist, self.idx(b.plist, b.node)? + 1, &[])? {
                    new = Some(self.mk("break"));
                }
            }
            if new.is_none() {
                if let Some(l) = &lp {
                    let node = l.node;
                    let body = self.nodes[node].body.unwrap();
                    let cont = if !self.lists[body].is_empty() {
                        self.norm(body, self.len(body), &[])?
                    } else if self.k(node) == "do" {
                        P::DoCond(node)
                    } else {
                        P::Cond(node)
                    };
                    if p == cont {
                        new = Some(self.mk("continue"));
                    }
                }
            }
            if new.is_none() && o.ret {
                if p == P::End && self.void {
                    new = Some(self.mk_text("ret", "return;".into()));
                } else if let P::At(id) = p {
                    if let Some(x) = self.node_by_id(id) {
                        if self.k(x) == "ret" {
                            let t = self.text(x);
                            new = Some(self.mk_text("ret", t));
                        }
                    }
                }
            }
            if let Some(nw) = new {
                self.lists[w.lst][w.i] = nw;
                self.reindex();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn r_tail(&mut self, o: &Opts) -> R<bool> {
        let k = o.tail;
        if k == 0 {
            return Ok(false);
        }
        for w in self.gotos() {
            let (ll, j) = self.label_at(&self.lab(w.n))?;
            if let Some(run) = self.tail(ll, j, k)? {
                let c: Vec<usize> = run.into_iter().map(|x| self.deep(x)).collect();
                self.splice(w.lst, w.i, w.i + 1, c);
                self.reindex();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn r_ifneg(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "if" {
                continue;
            }
            for arm in ["then", "els"] {
                let a = if arm == "then" { self.nodes[n].then } else { self.nodes[n].els };
                if !self.nonempty(a) || self.k(self.last(a.unwrap())) != "goto" {
                    continue;
                }
                let a = a.unwrap();
                let l = self.lab(self.last(a));
                if self.labels.get(&l) != Some(&lst) {
                    continue;
                }
                let j = self.label_at(&l)?.1;
                if j <= i {
                    continue;
                }
                let region = self.sl(lst, i + 1, j);
                if !self.closed(&self.lists[region].clone()) {
                    continue;
                }
                if arm == "then" && self.len(a) == 1 && self.nodes[n].els.is_none() {
                    let c = negate(&self.cond(n))?;
                    let nf = self.mk_if(c, region, None);
                    self.splice(lst, i, j, vec![nf]);
                } else if arm == "then" {
                    let t2 = self.sl(a, 0, self.len(a) - 1);
                    let mut e = self.nodes[n].els.map(|e| self.lists[e].clone()).unwrap_or_default();
                    e.extend(self.lists[region].clone());
                    let e2 = self.nl(e);
                    self.nodes[n].then = Some(t2);
                    self.nodes[n].els = Some(e2);
                    self.splice(lst, i + 1, j, vec![]);
                } else {
                    let e2 = self.sl(a, 0, self.len(a) - 1);
                    let mut t = self.lists[self.nodes[n].then.unwrap()].clone();
                    t.extend(self.lists[region].clone());
                    let t2 = self.nl(t);
                    self.nodes[n].els = Some(e2);
                    self.nodes[n].then = Some(t2);
                    self.splice(lst, i + 1, j, vec![]);
                }
                self.reindex();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn r_shortcircuit(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "if" || self.nodes[n].els.is_some() || !self.nonempty(self.nodes[n].then) {
                continue;
            }
            let then = self.nodes[n].then.unwrap();
            let last = self.last(then);
            let lx = &self.nodes[last];
            if lx.kind != "if" || lx.els.is_some() || self.len(lx.then.unwrap()) != 1 || self.k(self.at(lx.then.unwrap(), 0)) != "goto" {
                continue;
            }
            let l = self.lab(self.at(lx.then.unwrap(), 0));
            if self.labels.get(&l) != Some(&lst) || self.label_at(&l)?.1 <= i {
                continue;
            }
            let pre = self.sv(then, 0, self.len(then) - 1);
            let ng = negate(&self.cond(last))?;
            let Some(c) = self.comma(&pre, &ng)? else { continue };
            let j = self.label_at(&l)?.1;
            if !self.closed(&self.sv(lst, i + 1, j)) {
                continue;
            }
            let cond = or(&negate(&self.cond(n))?, &c)?;
            let th = self.sl(lst, i + 1, j);
            let nf = self.mk_if(cond, th, None);
            self.splice(lst, i, j, vec![nf]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn count_gotos(&self, lst: usize, l: &str) -> usize {
        self.gotos_in(lst).iter().filter(|w| self.lab(w.n) == l).count()
    }

    fn r_while(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "label" || i + 1 >= self.len(lst) || self.k(self.at(lst, i + 1)) != "if"
                || self.nodes[self.at(lst, i + 1)].els.is_some() {
                continue;
            }
            let l = self.lab(n);
            let f = self.at(lst, i + 1);
            let fthen = self.nodes[f].then.unwrap();
            let inner = self.count_gotos(fthen, &l);
            if inner == 0 || inner as i64 != self.refs_of(&l) {
                continue;
            }
            let mut cond = self.cond(f);
            let mut body = fthen;
            // the && chain
            loop {
                if self.len(body) == 0 {
                    break;
                }
                let b = self.last(body);
                let bx = &self.nodes[b];
                if !(bx.kind == "if" && bx.els.is_none()
                    && self.count_gotos(body, &l) == self.count_gotos(bx.then.unwrap(), &l)
                    && self.len(bx.then.unwrap()) > 0
                    && self.k(self.last(bx.then.unwrap())) == "goto" && self.lab(self.last(bx.then.unwrap())) == l) {
                    break;
                }
                let pre = self.sv(body, 0, self.len(body) - 1);
                let Some(c2) = self.comma(&pre, &self.cond(b))? else { break };
                cond = and(&cond, &c2)?;
                body = self.nodes[b].then.unwrap();
            }
            let gs = self.gotos_in(body);
            if gs.iter().any(|g| self.lab(g.n) == l && !cont_ok(self, &g.p, LOOPS))
                || self.escapes(&self.lists[fthen].clone()) || !self.closed(&self.lists[fthen].clone()) {
                continue;
            }
            let mut bv = self.lists[body].clone();
            if !bv.is_empty() && self.k(*bv.last().unwrap()) == "goto" && self.lab(*bv.last().unwrap()) == l {
                bv.pop();
            } else if self.falls_v(&bv) {
                bv.push(self.mk("break"));
            }
            let bl = self.nl(bv);
            self.replace_gotos(bl, &l, "continue", LOOPS);
            let wn = self.mk_loop("while", Some(cond), None, bl);
            self.splice(lst, i, i + 2, vec![wn]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn replace_gotos(&mut self, lst: usize, l: &str, what: &'static str, kinds: &[&str]) {
        for w in self.walk_nodes(lst) {
            if self.k(w.n) == "goto" && self.lab(w.n) == l && !w.p.iter().any(|q| kinds.contains(&self.k(q.node))) {
                let nw = self.mk(what);
                self.lists[w.lst][w.i] = nw;
            }
        }
    }

    fn r_dowhile(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            let x = &self.nodes[n];
            if x.kind != "if" || x.els.is_some() || self.len(x.then.unwrap()) != 1 || self.k(self.at(x.then.unwrap(), 0)) != "goto" {
                continue;
            }
            let l = self.lab(self.at(x.then.unwrap(), 0));
            if self.labels.get(&l) != Some(&lst) || self.refs.get(&l) != Some(&1) {
                continue;
            }
            let j = self.label_at(&l)?.1;
            if j >= i {
                continue;
            }
            let body = self.sl(lst, j + 1, i);
            let bv = self.lists[body].clone();
            if self.escapes(&bv) || !self.closed(&bv) {
                continue;
            }
            let d = self.mk_loop("do", Some(self.cond(n)), None, body);
            self.splice(lst, j, i + 1, vec![d]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_move(&mut self, o: &Opts) -> R<bool> {
        if !o.mv {
            return Ok(false);
        }
        for w in self.gotos() {
            let (lst, g, p) = (w.lst, w.n, &w.p);
            let l = self.lab(g);
            if self.refs.get(&l) != Some(&1) {
                continue;
            }
            let (ll, j) = self.label_at(&l)?;
            let prev = self.sv(ll, 0, j).into_iter().any(|x| self.k(x) != "label");
            if j == 0 || !prev || self.node_falls(self.at(ll, j - 1)) || matches!(self.k(self.at(ll, j - 1)), "label" | "case") {
                continue;
            }
            let mut r = j + 1;
            while r < self.len(ll) && self.node_falls(self.at(ll, r)) && !matches!(self.k(self.at(ll, r)), "label" | "case") {
                r += 1;
            }
            let mut extra = vec![];
            if r >= self.len(ll) || matches!(self.k(self.at(ll, r)), "label" | "case") {
                let pp = self.norm(ll, r, &[])?;
                let (br, _lp) = self.breakables(p);
                let at_ret = match pp {
                    P::At(id) => self.node_by_id(id).map_or(false, |x| self.k(x) == "ret"),
                    _ => false,
                };
                if pp == P::End && self.void {
                    extra = vec![self.mk_text("ret", "return;".into())];
                } else if at_ret {
                    let P::At(id) = pp else { unreachable!() };
                    extra = vec![self.deep(id)];
                } else if br.is_some() && {
                    let b = br.as_ref().unwrap();
                    pp == self.norm(b.plist, self.idx(b.plist, b.node)? + 1, &[])?
                } {
                    extra = vec![self.mk("break")];
                } else {
                    continue;
                }
                r -= 1;
            }
            let region = self.sv(ll, j + 1, r + 1);
            let rw = self.walk_vec(&region);
            if self.escapes(&region) || rw.iter().any(|x| x.n == g) {
                continue;
            }
            let inside: HashSet<String> = rw.iter().filter(|x| self.k(x.n) == "label").map(|x| self.lab(x.n)).collect();
            let rn: HashSet<usize> = rw.iter().map(|x| x.n).collect();
            if self.walk_nodes(self.body).iter().any(|x| self.k(x.n) == "goto" && !rn.contains(&x.n)
                && self.labels.contains_key(&self.lab(x.n)) && inside.contains(&self.lab(x.n))) {
                continue;
            }
            self.splice(ll, j, r + 1, vec![]);
            let k = self.idx(lst, g)?;
            let mut nv = region;
            nv.extend(extra);
            self.splice(lst, k, k + 1, nv);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    /// The statement of ll that holds the goto: (k, between) or None (`continue`).
    fn holder(&self, ll: usize, lst: usize, i: usize, p: &[PI]) -> R<Option<(usize, Vec<PI>)>> {
        if ll == lst {
            return Ok(Some((i, vec![])));
        }
        let Some(q) = (0..p.len()).find(|&q| p[q].plist == ll) else { return Ok(None) };
        Ok(Some((self.idx(ll, p[q].node)?, p[q..].to_vec())))
    }

    fn r_wrap(&mut self, o: &Opts) -> R<bool> {
        for w in self.outer_first()? {
            let (lst, i, g) = (w.lst, w.i, w.n);
            let l = self.lab(g);
            let (ll, j) = self.label_at(&l)?;
            let Some((k, between)) = self.holder(ll, lst, i, &w.p)? else { continue };
            if k >= j {
                continue;
            }
            if between.iter().any(|x| BREAKABLE.contains(&self.k(x.node))) {
                continue;
            }
            let region = self.sl(ll, k, j);
            let rv = self.lists[region].clone();
            if self.escapes(&rv) || !self.closed(&rv) {
                continue;
            }
            self.replace_gotos(region, &l, "break", BREAKABLE);
            let wn = if o.wrap_for {
                let mut b = self.lists[region].clone();
                if self.falls(region) {
                    b.push(self.mk("break"));
                }
                let bl = self.nl(b);
                self.mk_loop("for", None, Some(";;".into()), bl)
            } else {
                self.mk_loop("do", Some("0".into()), None, region)
            };
            self.splice(ll, k, j, vec![wn]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_loopwrap(&mut self) -> R<bool> {
        for w in self.outer_first()? {
            let (lst, i, g) = (w.lst, w.i, w.n);
            let l = self.lab(g);
            let (ll, j) = self.label_at(&l)?;
            let Some((k, between)) = self.holder(ll, lst, i, &w.p)? else { continue };
            if k < j {
                continue;
            }
            if between.iter().any(|x| LOOPS.contains(&self.k(x.node))) {
                continue;
            }
            let body = self.sl(ll, j + 1, k + 1);
            let bv = self.lists[body].clone();
            if self.escapes(&bv) || !self.closed(&bv) {
                continue;
            }
            let others = self.count_gotos(body, &l);
            if others as i64 != self.refs_of(&l) {
                continue; // gotos to L from outside: it stays a label
            }
            let last = *bv.last().unwrap_or_else(|| panic!("IndexError: list index out of range"));
            let lx = self.nodes[last].clone();
            let nb: usize;
            if lx.kind == "goto" && lx.lab.as_deref() == Some(l.as_str()) {
                nb = self.sl(body, 0, bv.len() - 1); // the loop's own back edge
            } else if lx.kind == "if" && lx.els.is_none() && self.nonempty(lx.then)
                && self.k(self.last(lx.then.unwrap())) == "goto" && self.lab(self.last(lx.then.unwrap())) == l
                && others == 1 && !self.escapes(&self.sv(lx.then.unwrap(), 0, self.len(lx.then.unwrap()) - 1)) {
                let lt = lx.then.unwrap();
                let c = negate(lx.cond.as_deref().unwrap())?;
                let bk = self.brk_list();
                let nf = self.mk_if(c, bk, None);
                let mut v = self.sv(body, 0, bv.len() - 1);
                v.push(nf);
                v.extend(self.sv(lt, 0, self.len(lt) - 1));
                nb = self.nl(v);
            } else if self.falls(body) {
                let mut v = bv.clone();
                v.push(self.mk("break"));
                nb = self.nl(v);
            } else {
                nb = body;
            }
            self.replace_gotos(nb, &l, "continue", LOOPS);
            let f = self.mk_loop("for", None, Some(";;".into()), nb);
            self.splice(ll, j, k + 1, vec![f]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_retarget(&mut self) -> R<bool> {
        for w in self.gotos() {
            let (lst, g, p) = (w.lst, w.n, &w.p);
            let (ll, j) = self.label_at(&self.lab(g))?;
            let pp = self.norm(ll, j, &[])?;
            if ll == lst {
                continue;
            }
            for q in (0..p.len()).rev() {
                let PI { node, role, plist } = p[q].clone();
                if LOOPS.contains(&self.k(node)) {
                    break;
                }
                let x = if role != "else" {
                    self.children(node).into_iter().find(|(r, _)| *r == role).map(|(_, l)| l)
                        .unwrap_or_else(|| panic!("KeyError: {}", role))
                } else {
                    self.nodes[node].els.unwrap()
                };
                if x == lst {
                    continue;
                }
                if x == ll || !self.is_ancestor_list(ll, x) {
                    break;
                }
                if self.norm(x, self.len(x), &[])? == pp {
                    let l2 = newlab(&self.lab(g));
                    let ln = self.mk_lab("label", l2.clone());
                    self.lists[x].push(ln);
                    self.nodes[g].lab = Some(l2);
                    self.reindex();
                    return Ok(true);
                }
                if plist == ll {
                    break;
                }
            }
        }
        Ok(false)
    }

    /// min(labs, key=label position): the first minimal.
    fn first_label(&self, labs: &[String]) -> R<String> {
        let mut best: Option<(usize, String)> = None;
        for l in labs {
            let p = self.label_at(l)?.1;
            if best.as_ref().map_or(true, |b| p < b.0) {
                best = Some((p, l.clone()));
            }
        }
        Ok(best.unwrap().1)
    }

    fn r_else_push(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "if" {
                continue;
            }
            for arm in ["then", "els"] {
                let a = if arm == "then" { self.nodes[n].then } else { self.nodes[n].els };
                if !self.nonempty(a) || self.falls(a.unwrap()) {
                    continue;
                }
                let a = a.unwrap();
                let mut labs = vec![];
                for x in self.gotos_in(a) {
                    let xl = self.lab(x.n);
                    if self.labels.get(&xl) == Some(&lst) {
                        labs.push(xl);
                    }
                }
                let mut l2s = vec![];
                for l in labs {
                    if self.label_at(&l)?.1 > i + 1 {
                        l2s.push(l);
                    }
                }
                if l2s.is_empty() {
                    continue;
                }
                let l = self.first_label(&l2s)?;
                let j = self.label_at(&l)?.1;
                let m = self.sv(lst, i + 1, j);
                if !self.closed(&m) {
                    continue;
                }
                let other = if arm == "then" { self.nodes[n].els } else { self.nodes[n].then };
                let mut ov = other.map(|o| self.lists[o].clone()).unwrap_or_default();
                ov.extend(m);
                let nl = self.nl(ov);
                if arm == "then" {
                    self.nodes[n].els = Some(nl);
                } else {
                    self.nodes[n].then = Some(nl);
                }
                self.splice(lst, i + 1, j, vec![]);
                let l2 = newlab(&l);
                for x in self.gotos_in(a) {
                    if self.lab(x.n) == l {
                        self.nodes[x.n].lab = Some(l2.clone());
                    }
                }
                let ln = self.mk_lab("label", l2);
                self.lists[a].push(ln);
                self.reindex();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn r_merge(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if self.k(n) != "if" || self.nodes[n].els.is_some() {
                continue;
            }
            let then = self.nodes[n].then.unwrap();
            if self.len(then) == 1 && self.k(self.at(then, 0)) == "goto" {
                let l = self.lab(self.at(then, 0));
                let mut k = i + 1;
                while k < self.len(lst) && expr_stmt(self, self.at(lst, k)).is_some() {
                    k += 1;
                }
                if k < self.len(lst) {
                    let y = &self.nodes[self.at(lst, k)];
                    if y.kind == "if" && y.els.is_none() && self.len(y.then.unwrap()) == 1
                        && self.k(self.at(y.then.unwrap(), 0)) == "goto" && self.lab(self.at(y.then.unwrap(), 0)) == l {
                        let pre = self.sv(lst, i + 1, k);
                        if let Some(c) = self.comma(&pre, &self.cond(self.at(lst, k)))? {
                            let cond = or(&self.cond(n), &c)?;
                            let gn = self.mk_lab("goto", l);
                            let gl = self.nl(vec![gn]);
                            let nf = self.mk_if(cond, gl, None);
                            self.splice(lst, i, k + 1, vec![nf]);
                            self.reindex();
                            return Ok(true);
                        }
                    }
                }
            }
            if self.len(then) > 0 {
                let last = self.last(then);
                let lx = &self.nodes[last];
                if lx.kind == "if" && lx.els.is_none() && self.len(lx.then.unwrap()) == 1 && self.k(self.at(lx.then.unwrap(), 0)) == "goto" {
                    let pre = self.sv(then, 0, self.len(then) - 1);
                    if let Some(c) = self.comma(&pre, &self.cond(last))? {
                        let cond = and(&self.cond(n), &c)?;
                        let lt = self.nodes[last].then.unwrap();
                        let nf = self.mk_if(cond, lt, None);
                        self.lists[lst][i] = nf;
                        self.reindex();
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn r_loopexit(&mut self) -> R<bool> {
        for w in self.walk_nodes(self.body) {
            let (lst, i, n) = (w.lst, w.i, w.n);
            if !matches!(self.k(n), "do" | "while") || matches!(self.cond(n).as_str(), "0" | "1") {
                continue;
            }
            let nbody = self.nodes[n].body.unwrap();
            let mut labs = vec![];
            for x in self.gotos_in(nbody) {
                let xl = self.lab(x.n);
                if self.labels.get(&xl) == Some(&lst) && self.label_at(&xl)?.1 > i + 1 && cont_ok(self, &x.p, BREAKABLE) {
                    labs.push(xl);
                }
            }
            if labs.is_empty() {
                continue;
            }
            let l = self.first_label(&labs)?;
            let j = self.label_at(&l)?.1;
            let m = self.sv(lst, i + 1, j);
            if !self.closed(&m) || self.escapes(&m) {
                continue;
            }
            if self.k(n) == "do" && self.walk_nodes(nbody).iter().any(|x| self.k(x.n) == "continue" && !x.p.iter().any(|q| LOOPS.contains(&self.k(q.node)))) {
                continue;
            }
            let c = negate(&self.cond(n))?;
            let mut mv = m;
            mv.push(self.mk("break"));
            let ml = self.nl(mv);
            let ex = self.mk_if(c, ml, None);
            let bv = if self.k(n) == "do" {
                let mut v = self.lists[nbody].clone();
                v.push(ex);
                v
            } else {
                let mut v = vec![ex];
                v.extend(self.lists[nbody].clone());
                v
            };
            let bl = self.nl(bv);
            let f = self.mk_loop("for", None, Some(";;".into()), bl);
            self.splice(lst, i, j, vec![f]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_rotate(&mut self) -> R<bool> {
        for w in self.gotos() {
            let (lst, i, g) = (w.lst, w.i, w.n);
            let gl = self.lab(g);
            if i + 1 < self.len(lst) && self.k(self.at(lst, i + 1)) == "label" && self.labels.get(&gl) == Some(&lst)
                && self.refs.get(&gl) == Some(&1) {
                let m_ = self.lab(self.at(lst, i + 1));
                let m = self.label_at(&gl)?.1;
                let k = (m + 1..self.len(lst)).find(|&k| {
                    let y = &self.nodes[self.at(lst, k)];
                    y.kind == "if" && y.els.is_none() && self.len(y.then.unwrap()) == 1
                        && self.k(self.at(y.then.unwrap(), 0)) == "goto" && self.lab(self.at(y.then.unwrap(), 0)) == m_
                });
                if m > i + 1 && k.is_some() && self.refs.get(&m_) == Some(&1) {
                    let k = k.unwrap();
                    let a = self.sv(lst, i + 2, m);
                    let b = self.sv(lst, m + 1, k);
                    if self.closed(&a) && self.closed(&b) && !self.escapes(&a) && !self.escapes(&b) {
                        let c = negate(&self.cond(self.at(lst, k)))?;
                        let bk = self.brk_list();
                        let nf = self.mk_if(c, bk, None);
                        let mut v = b;
                        v.push(nf);
                        v.extend(a);
                        let bl = self.nl(v);
                        let f = self.mk_loop("for", None, Some(";;".into()), bl);
                        self.splice(lst, i, k + 1, vec![f]);
                        self.reindex();
                        return Ok(true);
                    }
                }
            }
            if i + 1 >= self.len(lst) || self.k(self.at(lst, i + 1)) != "do" || self.refs.get(&gl) != Some(&1) {
                continue;
            }
            let d = self.at(lst, i + 1);
            let db = self.nodes[d].body.unwrap();
            let m = self.lists[db].iter().position(|&x| self.k(x) == "label" && self.lab(x) == gl);
            let Some(m) = m else { continue };
            if self.walk_nodes(db).iter().any(|x| self.k(x.n) == "continue" && !x.p.iter().any(|q| LOOPS.contains(&self.k(q.node)))) {
                continue;
            }
            let c = negate(&self.cond(d))?;
            let bk = self.brk_list();
            let nf = self.mk_if(c, bk, None);
            let mut v = self.sv(db, m + 1, self.len(db));
            v.push(nf);
            v.extend(self.sv(db, 0, m));
            let bl = self.nl(v);
            let f = self.mk_loop("for", None, Some(";;".into()), bl);
            self.splice(lst, i, i + 2, vec![f]);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_dupblock(&mut self) -> R<bool> {
        for w in self.gotos() {
            let (ll, j) = self.label_at(&self.lab(w.n))?;
            let mut r = j + 1;
            while r < self.len(ll) && self.k(self.at(ll, r)) == "stmt" && r - j <= 2 {
                r += 1;
            }
            if r == j + 1 || r >= self.len(ll) || self.k(self.at(ll, r)) != "label" || r - j > 3 {
                continue;
            }
            let mut v: Vec<usize> = self.sv(ll, j + 1, r).into_iter().map(|x| self.deep(x)).collect();
            v.push(self.mk_lab("goto", self.lab(self.at(ll, r))));
            self.splice(w.lst, w.i, w.i + 1, v);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn r_flagexit(&mut self) -> R<bool> {
        for w in self.gotos() {
            let (lst, g, p) = (w.lst, w.n, &w.p);
            let l = self.lab(g);
            if self.refs.get(&l) != Some(&1) {
                continue;
            }
            let (ll, j) = self.label_at(&l)?;
            let q = (0..p.len()).find(|&q| p[q].plist == ll);
            let Some(q) = q else { continue };
            if !p[q..].iter().any(|x| LOOPS.contains(&self.k(x.node))) {
                continue;
            }
            let s = p[q].node;
            let k = self.idx(ll, s)?;
            if if j > 0 { j <= k || self.node_falls(self.at(ll, j - 1)) } else { true } {
                continue;
            }
            let mut r = j + 1;
            while r < self.len(ll) && self.node_falls(self.at(ll, r)) && !matches!(self.k(self.at(ll, r)), "label" | "case") {
                r += 1;
            }
            if r >= self.len(ll) || matches!(self.k(self.at(ll, r)), "label" | "case") {
                continue;
            }
            let rr = self.sv(ll, j + 1, r + 1);
            if !self.closed(&rr) || self.escapes(&rr) {
                continue;
            }
            let last = *rr.last().unwrap();
            let f = format!("il2c_f{}", self.decls.len() + 1);
            let lastl = self.lab(last);
            let mut done = false;
            if self.k(last) == "goto" && self.labels.get(&lastl) == Some(&ll) && k < self.label_at(&lastl)?.1 && self.label_at(&lastl)?.1 < j {
                let m = self.label_at(&lastl)?.1;
                let x = self.sv(ll, k + 1, m);
                if !self.closed(&x) {
                    continue;
                }
                self.decls.push(f.clone());
                self.splice(ll, j, r + 1, vec![]);
                let gi = self.idx(lst, g)?;
                self.flag_out(lst, gi, p[q..].to_vec(), &f)?;
                let th = self.nl(rr[..rr.len() - 1].to_vec());
                let el = if x.is_empty() { None } else { Some(self.nl(x)) };
                let nf = self.mk_if(format!("{} != 0", f), th, el);
                self.splice(ll, k + 1, m, vec![nf]);
                done = true;
            }
            if !done {
                self.decls.push(f.clone());
                self.splice(ll, j, r + 1, vec![]);
                let gi = self.idx(lst, g)?;
                self.flag_out(lst, gi, p[q..].to_vec(), &f)?;
                let th = self.nl(rr);
                let nf = self.mk_if(format!("{} != 0", f), th, None);
                self.lists[ll].insert(k + 1, nf);
            }
            let st = self.mk_text("stmt", format!("{} = 0;", f));
            self.lists[ll].insert(k, st);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn guard(&mut self, x: usize, pos: usize, f: &str) {
        let rest = self.sv(x, pos + 1, self.len(x));
        if !rest.is_empty() {
            let rl = self.nl(rest);
            let nf = self.mk_if(format!("{} == 0", f), rl, None);
            let n = self.len(x);
            self.splice(x, pos + 1, n, vec![nf]);
        }
    }

    fn flag_out(&mut self, lst: usize, i: usize, chain: Vec<PI>, f: &str) -> R<()> {
        let brk: Vec<usize> = (0..chain.len()).filter(|&x| BREAKABLE.contains(&self.k(chain[x].node))).collect();
        let mut cur;
        if !brk.is_empty() {
            let a = self.mk_text("stmt", format!("{} = 1;", f));
            let b = self.mk("break");
            self.splice(lst, i, i + 1, vec![a, b]);
            cur = *brk.last().unwrap();
        } else {
            let a = self.mk_text("stmt", format!("{} = 1;", f));
            self.splice(lst, i, i + 1, vec![a]);
            self.guard(lst, i, f);
            cur = chain.len() - 1;
        }
        // control has left chain[cur]'s node: what follows it is skipped, up to S
        while cur > 0 {
            let PI { node, plist: x, .. } = chain[cur].clone();
            let pos = self.idx(x, node)?;
            let above: Vec<usize> = brk.iter().copied().filter(|&b| b < cur).collect();
            if !above.is_empty() {
                let bk = self.brk_list();
                let nf = self.mk_if(format!("{} != 0", f), bk, None);
                self.lists[x].insert(pos + 1, nf);
                cur = *above.iter().max().unwrap();
            } else {
                self.guard(x, pos, f);
                cur -= 1;
            }
        }
        Ok(())
    }

    fn r_flag(&mut self) -> R<bool> {
        for w in self.outer_first()? {
            let (lst, i, g, p) = (w.lst, w.i, w.n, &w.p);
            let l = self.lab(g);
            let (ll, j) = self.label_at(&l)?;
            let Some(q) = (0..p.len()).find(|&q| p[q].plist == ll) else { continue };
            let s = p[q].node;
            let k = self.idx(ll, s)?;
            if k >= j || !self.closed(&self.sv(ll, k + 1, j)) {
                continue;
            }
            let f = format!("il2c_f{}", self.decls.len() + 1);
            self.decls.push(f.clone());
            self.flag_out(lst, i, p[q..].to_vec(), &f)?;
            let k = self.idx(ll, s)?;
            let j = self.label_at(&l)?.1;
            if j > k + 1 {
                let th = self.sl(ll, k + 1, j);
                let nf = self.mk_if(format!("{} == 0", f), th, None);
                self.splice(ll, k + 1, j, vec![nf]);
            }
            let st = self.mk_text("stmt", format!("{} = 0;", f));
            self.lists[ll].insert(k, st);
            self.reindex();
            return Ok(true);
        }
        Ok(false)
    }

    fn outer_first(&self) -> R<Vec<W>> {
        let gs = self.gotos();
        let mut keyed = vec![];
        for w in gs {
            let (ll, j) = self.label_at(&self.lab(w.n))?;
            let key = (self.ancestors(ll).len(), -(self.order[&self.at(ll, j)] as i64));
            keyed.push((key, w));
        }
        keyed.sort_by_key(|(k, _)| *k); // stable, as Python's sorted
        Ok(keyed.into_iter().map(|(_, w)| w).collect())
    }

    /// `(s1, s2, c)`: the statements evaluated before the condition, inside it.
    fn comma(&self, stmts: &[usize], c: &str) -> R<Option<String>> {
        let es: Vec<Option<String>> = stmts.iter().map(|&n| expr_stmt(self, n)).collect();
        if es.iter().any(|e| e.is_none()) || es.len() > 3 {
            return Ok(None);
        }
        if es.is_empty() {
            return Ok(Some(c.to_string()));
        }
        let mut parts: Vec<String> = es.into_iter().map(|e| {
            let e = e.unwrap();
            let ch: Vec<char> = e.chars().collect();
            if top_ops(&ch).iter().any(|(_, o)| o == ",") { format!("({})", e) } else { e }
        }).collect();
        parts.push(operand(c)?);
        Ok(Some(format!("({})", parts.join(", "))))
    }

    // ------------------------------------------------------------------------------------------------ tidy

    fn tidy(&mut self, lst: usize) -> R<()> {
        for n in self.lists[lst].clone() {
            for (_r, sub) in self.children(n) {
                self.tidy(sub)?;
            }
        }
        let mut k = 0;
        while k < self.len(lst) {
            let n = self.at(lst, k);
            if !LOOPS.contains(&self.k(n)) {
                k += 1;
                continue;
            }
            let mut b = self.nodes[n].body.unwrap();
            let bl = self.len(b);
            if bl >= 2 && self.k(self.at(b, bl - 1)) == "break" {
                let c = self.at(b, bl - 2);
                let cx = &self.nodes[c];
                if cx.kind == "if" && cx.els.is_none() && !self.falls(cx.then.unwrap())
                    && !self.escapes_break(&self.lists[cx.then.unwrap()].clone(), 0) {
                    let ng = negate(&self.cond(c))?;
                    let bk = self.brk_list();
                    let nf = self.mk_if(ng, bk, None);
                    let mut v = self.sv(b, 0, bl - 2);
                    v.push(nf);
                    v.extend(self.lists[self.nodes[c].then.unwrap()].clone());
                    b = self.nl(v);
                    self.nodes[n].body = Some(b);
                }
            }
            self.drop_tail_continue(b)?;
            if self.k(n) == "for" && pstrip(&self.text(n)) == ";;" && self.len(b) > 0 {
                let b0 = self.at(b, 0);
                let x = &self.nodes[b0];
                if x.kind == "if" && x.els.is_none() && self.len(x.then.unwrap()) == 1 && self.k(self.at(x.then.unwrap(), 0)) == "break" {
                    let c = negate(&self.cond(b0))?;
                    let rest = self.sl(b, 1, self.len(b));
                    let wn = self.mk_loop("while", Some(c), None, rest);
                    self.lists[lst][k] = wn;
                }
            }
            k += 1;
        }
        Ok(())
    }

    fn drop_tail_continue(&mut self, b: usize) -> R<()> {
        while self.len(b) > 0 && self.k(self.last(b)) == "continue" {
            self.lists[b].pop();
        }
        if self.len(b) == 0 {
            return Ok(());
        }
        let last = self.last(b);
        if self.k(last) == "if" {
            self.drop_tail_continue(self.nodes[last].then.unwrap())?;
            if let Some(e) = self.nodes[last].els {
                self.drop_tail_continue(e)?;
            }
        }
        // `if (c) { A; continue; } B` (the if not the last): `if (c) { A } else { B }`
        for k in (0..self.len(b).saturating_sub(1)).rev() {
            let x = self.at(b, k);
            let xn = &self.nodes[x];
            if xn.kind == "if" && xn.els.is_none() && self.nonempty(xn.then) && self.k(self.last(xn.then.unwrap())) == "continue"
                && self.sv(b, k + 1, self.len(b)).iter().all(|&y| !matches!(self.k(y), "label" | "case")) {
                let then = self.nodes[x].then.unwrap();
                self.lists[then].pop();
                let e = self.sl(b, k + 1, self.len(b));
                self.nodes[x].els = Some(e);
                let n = self.len(b);
                self.splice(b, k + 1, n, vec![]);
                self.drop_tail_continue(then)?;
                self.drop_tail_continue(e)?;
                if self.len(then) == 0 {
                    let c = negate(&self.cond(x))?;
                    let xn = &mut self.nodes[x];
                    xn.cond = Some(c);
                    xn.then = xn.els.take();
                }
                break;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------------------ writing

    fn emit(&self, lst: usize, depth: usize) -> R<Vec<String>> {
        let mut out = vec![];
        let ind = "    ".repeat(depth);
        for &n in &self.lists[lst] {
            let x = &self.nodes[n];
            match x.kind {
                "stmt" | "ret" => out.push(format!("{}{}", ind, self.text(n))),
                "label" => out.push(format!("{}{}:;", ind, self.lab(n))),
                "goto" => out.push(format!("{}goto {};", ind, self.lab(n))),
                "break" => out.push(format!("{}break;", ind)),
                "continue" => out.push(format!("{}continue;", ind)),
                "case" => out.push(if depth > 1 {
                    format!("{}  {}", "    ".repeat(depth - 1), self.text(n))
                } else {
                    format!("{}{}", ind, self.text(n))
                }),
                "if" => out.extend(self.emit_if(n, depth, &ind)?),
                "do" => {
                    out.push(format!("{}do {{", ind));
                    out.extend(self.emit(x.body.unwrap(), depth + 1)?);
                    out.push(format!("{}}} while ({});", ind, self.cond(n)));
                }
                "while" => {
                    out.push(format!("{}while ({}) {{", ind, self.cond(n)));
                    out.extend(self.emit(x.body.unwrap(), depth + 1)?);
                    out.push(format!("{}}}", ind));
                }
                "for" => {
                    out.push(format!("{}for ({}) {{", ind, self.text(n)));
                    out.extend(self.emit(x.body.unwrap(), depth + 1)?);
                    out.push(format!("{}}}", ind));
                }
                "switch" => {
                    out.push(format!("{}switch ({}) {{", ind, self.cond(n)));
                    out.extend(self.emit(x.body.unwrap(), depth + 1)?);
                    out.push(format!("{}}}", ind));
                }
                "swgoto" => {
                    let cs: Vec<String> = x.cases.iter().map(|(vs, l)| {
                        vs.iter().map(|v| format!("case {}: ", v)).collect::<String>() + &format!("goto {};", l)
                    }).collect();
                    out.push(format!("{}switch ({}) {{ {} default: goto {}; }}", ind, self.cond(n), cs.join(" "),
                                     x.dflt.as_deref().unwrap()));
                }
                "blk" => {
                    for (h, b) in &x.parts {
                        out.push(format!("{}{}", ind, h));
                        out.extend(self.emit(*b, depth + 1)?);
                    }
                    out.push(format!("{}{}", ind, self.text(n)));
                }
                k => return fail(format!("emit {}", k)),
            }
        }
        Ok(out)
    }

    fn emit_if(&self, n: usize, depth: usize, ind: &str) -> R<Vec<String>> {
        let x = &self.nodes[n];
        let (cond, then, els) = if !self.nonempty(x.then) && self.nonempty(x.els) {
            (negate(x.cond.as_deref().unwrap())?, x.els, None)
        } else {
            (x.cond.clone().unwrap(), x.then, x.els)
        };
        let mut out = vec![format!("{}if ({}) {{", ind, cond)];
        if let Some(t) = then {
            out.extend(self.emit(t, depth + 1)?);
        }
        let mut e = els;
        while self.nonempty(e) {
            let el = e.unwrap();
            let e0 = self.at(el, 0);
            if self.len(el) == 1 && self.k(e0) == "if" && self.nonempty(self.nodes[e0].then) {
                out.push(format!("{}}} else if ({}) {{", ind, self.cond(e0)));
                out.extend(self.emit(self.nodes[e0].then.unwrap(), depth + 1)?);
                e = self.nodes[e0].els;
            } else {
                out.push(format!("{}}} else {{", ind));
                out.extend(self.emit(el, depth + 1)?);
                e = None;
            }
        }
        out.push(format!("{}}}", ind));
        Ok(out)
    }

    // ------------------------------------------------------------------------------------------------ parsing

    fn parse(&mut self, lines: &[String]) -> R<usize> {
        let (v, _k) = self.block(lines, 0, true)?;
        Ok(self.nl(v))
    }

    fn block(&mut self, lines: &[String], mut i: usize, top: bool) -> R<(Vec<usize>, usize)> {
        let mut out = vec![];
        while i < lines.len() {
            let s = pstrip(&lines[i]);
            if s.is_empty() {
                i += 1;
                continue;
            }
            if s.starts_with('}') {
                if top {
                    return fail("unbalanced braces".into());
                }
                return Ok((out, i));
            }
            let (node, j) = self.stmt(lines, i, None)?;
            out.push(node);
            i = j;
        }
        if !top {
            return fail("unclosed block".into());
        }
        Ok((out, i))
    }

    /// _stmt; `first` stands for lines[i] (_stmt_from's local copy of the lines with that one line replaced).
    fn stmt(&mut self, lines: &[String], i: usize, first: Option<&str>) -> R<(usize, usize)> {
        let s = first.map(|x| pstrip(x)).unwrap_or_else(|| pstrip(&lines[i])).to_string();
        let sc: Vec<char> = s.chars().collect();
        if s.starts_with("if (") {
            let e = pend(&sc, 3)?;
            let cond = cs(&sc, 4, e);
            let rest = pstrip(&cs(&sc, e + 1, sc.len())).to_string();
            if rest == "{" {
                let (then, j) = self.block(lines, i + 1, false)?;
                let tl = self.nl(then);
                let node = self.mk_if(cond, tl, None);
                let c = pstrip(&lines[j]).to_string();
                if c == "} else {" {
                    let (els, j) = self.block(lines, j + 1, false)?;
                    let el = self.nl(els);
                    self.nodes[node].els = Some(el);
                    let c = pstrip(&lines[j]);
                    if c != "}" {
                        return fail(format!("else closed by {}", c));
                    }
                    return Ok((node, j + 1));
                }
                if c.starts_with("} else if (") && c.ends_with('{') {
                    let (inner, j2) = self.stmt(lines, j, Some(&c["} else ".len()..]))?;
                    let el = self.nl(vec![inner]);
                    self.nodes[node].els = Some(el);
                    return Ok((node, j2));
                }
                if c != "}" {
                    return fail(format!("if closed by {}", c));
                }
                return Ok((node, j + 1));
            }
            if !rest.ends_with(';') || rest.contains('{') {
                return fail(format!("if line {}", head(&s, 80)));
            }
            let sn = self.simple(&rest);
            let tl = self.nl(vec![sn]);
            return Ok((self.mk_if(cond, tl, None), i + 1));
        }
        if s == "do {" {
            let (body, j) = self.block(lines, i + 1, false)?;
            let c = pstrip(&lines[j]);
            let Some(m) = rx!(r"^\} while \((.*)\);$").captures(c) else { return fail(format!("do closed by {}", c)) };
            let bl = self.nl(body);
            return Ok((self.mk_loop("do", Some(m[1].to_string()), None, bl), j + 1));
        }
        for kw in ["while", "for", "switch"] {
            if s.starts_with(&format!("{} (", kw)) {
                let e = pend(&sc, kw.len() + 1)?;
                let hd = cs(&sc, kw.len() + 2, e);
                let rest = pstrip(&cs(&sc, e + 1, sc.len())).to_string();
                if kw == "switch" && rest.starts_with('{') && rest.ends_with('}') {
                    return Ok((self.swgoto(hd, &rest)?, i + 1));
                }
                if rest == ";" && kw == "while" {
                    let bl = self.nl(vec![]);
                    return Ok((self.mk_loop("while", Some(hd), None, bl), i + 1));
                }
                if rest != "{" {
                    return fail(format!("{} line {}", kw, head(&s, 80)));
                }
                let (body, j) = self.block(lines, i + 1, false)?;
                if pstrip(&lines[j]) != "}" {
                    return fail(format!("{} closed by {}", kw, pstrip(&lines[j])));
                }
                let bl = self.nl(body);
                return Ok((match kw {
                    "while" => self.mk_loop("while", Some(hd), None, bl),
                    "for" => self.mk_loop("for", None, Some(hd), bl),
                    _ => self.mk_loop("switch", Some(hd), None, bl),
                }, j + 1));
            }
        }
        if rx!(r"^(case .*|default):$").is_match(&s) {
            return Ok((self.mk_text("case", s), i + 1));
        }
        if s.ends_with('{') {
            // a block of another kind (`try {` .. `} catch (...) {` .. `}`, a bare `{`): kept as is
            let mut parts = vec![];
            let mut hd = s.clone();
            let mut j = i;
            loop {
                let (body, jj) = self.block(lines, j + 1, false)?;
                j = jj;
                let bl = self.nl(body);
                parts.push((hd.clone(), bl));
                let c = pstrip(&lines[j]);
                if c == "}" || c == "};" {
                    let n = self.nn(N { kind: "blk", parts, text: Some(c.to_string()), ..Default::default() });
                    return Ok((n, j + 1));
                }
                if c.starts_with('}') && c.ends_with('{') {
                    hd = c.to_string();
                    continue;
                }
                return fail(format!("block closed by {}", c));
            }
        }
        Ok((self.simple(&s), i + 1))
    }

    /// One line that is not control flow: a statement node.
    fn simple(&mut self, s: &str) -> usize {
        if let Some(m) = rx!(r"^(L\w+):;?$").captures(s) {
            return self.mk_lab("label", m[1].to_string());
        }
        if let Some(m) = rx!(r"^goto (L\w+);$").captures(s) {
            return self.mk_lab("goto", m[1].to_string());
        }
        if s == "break;" {
            return self.mk("break");
        }
        if s == "continue;" {
            return self.mk("continue");
        }
        if rx!(r"^return\b").is_match(s) {
            return self.mk_text("ret", s.to_string());
        }
        self.mk_text("stmt", s.to_string())
    }

    /// `switch (x) { case 0: case 2: goto L1; default: goto L2; }` (il2c_lift's jump-table switch).
    fn swgoto(&mut self, hd: String, rest: &str) -> R<usize> {
        let mut cases = vec![];
        let mut dflt = None;
        for m in rx!(r"((?:case -?\d+: )+|default: )goto (L\w+);").captures_iter(rest) {
            if m[1].starts_with("default") {
                dflt = Some(m[2].to_string());
            } else {
                let vs = rx!(r"case (-?\d+):").captures_iter(&m[1]).map(|c| c[1].to_string()).collect();
                cases.push((vs, m[2].to_string()));
            }
        }
        if dflt.is_none() {
            return fail("switch without a default".into());
        }
        Ok(self.nn(N { kind: "swgoto", cond: Some(hd), cases, dflt, ..Default::default() }))
    }

    // ------------------------------------------------------------------------------------------------ shapes

    fn body_shapes(&mut self) -> R<Vec<String>> {
        let mut spans = vec![];
        for w in self.walk_nodes(self.body) {
            if self.k(w.n) == "goto" {
                let (ll, j) = self.label_at(&self.lab(w.n))?;
                let (lo, go) = (self.order[&self.at(ll, j)], self.order[&w.n]);
                if lo < go {
                    spans.push((lo, go));
                }
            }
        }
        let mut out = vec![];
        for w in self.walk_nodes(self.body) {
            let n = w.n;
            if self.k(n) == "swgoto" {
                for _ in 0..self.nodes[n].cases.len() + 1 {
                    out.push("switch".to_string());
                }
                continue;
            }
            if self.k(n) != "goto" {
                continue;
            }
            let (ll, j) = self.label_at(&self.lab(n))?;
            let (lo, go) = (self.order[&self.at(ll, j)], self.order[&n]);
            if lo < go {
                out.push("backward".into());
                continue;
            }
            let pp = self.norm(ll, j, &[])?;
            let mut is_break = false;
            for q in &w.p {
                if LOOPS.contains(&self.k(q.node)) && pp == self.norm(q.plist, self.idx(q.plist, q.node)? + 1, &[])? {
                    is_break = true;
                    break;
                }
            }
            if is_break {
                out.push("break".into());
                continue;
            }
            let at_ret = matches!(pp, P::At(id) if self.node_by_id(id).map_or(false, |x| self.k(x) == "ret"));
            if pp == P::End || at_ret {
                out.push("to-return".into());
                continue;
            }
            if !self.is_ancestor_list(ll, w.lst) || spans.iter().any(|&(a, b)| a < lo && lo < b && !(a <= go && go <= b)) {
                out.push("forward-into-code".into());
                continue;
            }
            out.push("forward".into());
        }
        Ok(out)
    }
}

fn pyint(v: &str) -> i128 {
    v.parse::<i128>().unwrap_or_else(|_| panic!("ValueError: invalid literal for int(): {:?}", v))
}

fn cont_ok(t: &T, path: &[PI], kinds: &[&str]) -> bool {
    !path.iter().any(|q| kinds.contains(&t.k(q.node)))
}

/// The expression of an expression statement (an assignment or a call), or None.
fn expr_stmt(t: &T, n: usize) -> Option<String> {
    if t.k(n) != "stmt" {
        return None;
    }
    let s = t.text(n);
    if !s.ends_with(';') || s.starts_with("/*") || s.starts_with("//") || s.contains('{') || rx!(KEYWORDS).is_match(&s)
        || rx!(r"^[\w ]+\*? \w+(\[\d+\])?;$").is_match(&s) {
        return None;
    }
    Some(pstrip(&s[..s.len() - 1]).to_string())
}

// ------------------------------------------------------------------------------------------------ conditions

/// Index of the parenthesis closing s[i] == '('.
fn pend(s: &[char], i: usize) -> R<usize> {
    let mut d = 0i64;
    for (k, &c) in s.iter().enumerate().skip(i) {
        if c == '(' {
            d += 1;
        } else if c == ')' {
            d -= 1;
            if d == 0 {
                return Ok(k);
            }
        }
    }
    fail(format!("unbalanced parentheses: {}", cs(s, 0, 80)))
}

/// Top-level (depth 0) operators of c: [(index, op)].
fn top_ops(c: &[char]) -> Vec<(usize, String)> {
    let mut ops = vec![];
    let (mut d, mut i) = (0i64, 0usize);
    while i < c.len() {
        let ch = c[i];
        if ch == '(' {
            d += 1;
        } else if ch == ')' {
            d -= 1;
        } else if d == 0 {
            let two = cs(c, i, i + 2);
            if ["&&", "||", "==", "!=", "<=", ">=", "<<", ">>"].contains(&two.as_str()) {
                ops.push((i, two));
                i += 2;
                continue;
            }
            if "<>?=,".contains(ch) {
                ops.push((i, ch.to_string()));
            }
        }
        i += 1;
    }
    ops
}

fn strip_parens(c: &str) -> R<String> {
    let mut c: Vec<char> = pstrip(c).chars().collect();
    while c.first() == Some(&'(') && pend(&c, 0)? == c.len() - 1 {
        c = pstrip(&cs(&c, 1, c.len() - 1)).chars().collect();
    }
    Ok(c.into_iter().collect())
}

fn flip(op: &str) -> Option<&'static str> {
    Some(match op {
        "==" => "!=",
        "!=" => "==",
        "<" => ">=",
        ">=" => "<",
        ">" => "<=",
        "<=" => ">",
        _ => return None,
    })
}

/// !c: `!(x)` is x; a single integer comparison flips its operator (a float comparison does not: NaN); anything
/// else is `!(c)`.
pub fn negate(c: &str) -> Result<String, Fail> {
    let c = strip_parens(c)?;
    let ch: Vec<char> = c.chars().collect();
    if c.starts_with("!(") && pend(&ch, 1)? == ch.len() - 1 {
        return Ok(pstrip(&cs(&ch, 2, ch.len() - 1)).to_string());
    }
    let ops = top_ops(&ch);
    if ops.len() == 1 && flip(&ops[0].1).is_some() && !rx!(r"\b(float|double)\b|\d\.\d|\d\.0f\b|\bfconst").is_match(&c) {
        let (i, op) = &ops[0];
        return Ok(format!("{} {} {}", pstrip(&cs(&ch, 0, *i)), flip(op).unwrap(), pstrip(&cs(&ch, i + op.chars().count(), ch.len()))));
    }
    Ok(format!("!({})", c))
}

/// c as an operand of && / ||: parenthesized unless it is one comparison or simpler.
fn operand(c: &str) -> R<String> {
    let c = strip_parens(c)?;
    let ch: Vec<char> = c.chars().collect();
    if top_ops(&ch).iter().any(|(_, o)| ["&&", "||", "?", "=", ","].contains(&o.as_str())) {
        return Ok(format!("({})", c));
    }
    Ok(c)
}

fn and(a: &str, b: &str) -> R<String> {
    Ok(format!("{} && {}", operand(a)?, operand(b)?))
}

fn or(a: &str, b: &str) -> R<String> {
    Ok(format!("{} || {}", operand(a)?, operand(b)?))
}

// ------------------------------------------------------------------------------------------------ strategies

/// STRATEGIES: (name, rules in order of preference, options), each a complete rewrite or a failure.
pub fn strategies() -> Vec<Strategy> {
    let o = |ret: bool, mv: bool, tail: usize, wrap_for: bool| Opts { ret, mv, tail, wrap_for, tidy: false };
    let s = |name: &str, rules: &[&'static str], opts: Opts| Strategy { name: name.into(), rules: rules.to_vec(), opts };
    vec![
        s("natural", &["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                       "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"], o(true, true, 4, false)),
        s("structured", &["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush",
                          "loopexit", "rotate", "loopwrap", "wrap", "flag"], o(false, false, 0, false)),
        s("structured-ret", &["cleanup", "switch", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "jump",
                              "loopexit", "rotate", "loopwrap", "wrap", "flag"], o(true, false, 0, false)),
        s("moved", &["cleanup", "switch", "jump", "merge", "move", "ifneg", "sc", "whilel", "dowhile", "retarget",
                     "elsepush", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"], o(true, true, 4, false)),
        s("flagexit", &["cleanup", "switch", "jump", "ifneg", "sc", "whilel", "dowhile", "retarget", "elsepush", "merge",
                        "flagexit", "move", "loopexit", "rotate", "tail", "loopwrap", "wrap", "dupblock", "flag"], o(true, true, 4, false)),
        // the jumps kept where they are: a wrapper's break, a loop's continue, a flag
        s("wrapped-ret", &["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], o(true, false, 0, false)),
        s("wrapped", &["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], o(false, false, 0, false)),
        s("wrapped-for", &["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "wrap", "flag"], o(false, false, 0, true)),
        // every forward jump a flag (at /O2 c2 threads a flag that is set and tested at once away: the original jumps)
        s("flagged", &["cleanup", "switch", "jump", "dowhile", "rotate", "loopwrap", "flag"], o(false, false, 0, false)),
    ]
}

fn run_strategy(body_lines: &[String], void: bool, rules: &[&str], opts: &Opts) -> R<Vec<String>> {
    let limit = 400;
    let mut t = T::new(void);
    t.body = t.parse(body_lines)?;
    t.reindex();
    let mut steps = 0;
    while t.has_goto(t.body) {
        steps += 1;
        if steps > limit {
            return fail("no progress".into());
        }
        let mut hit = false;
        for r in rules {
            if t.rule(r, opts)? {
                hit = true;
                break;
            }
        }
        if !hit {
            return fail("no rule applies".into());
        }
    }
    while t.r_cleanup()? {}
    if opts.tidy {
        let b = t.body;
        t.tidy(b)?;
    }
    let mut out: Vec<String> = t.decls.iter().map(|f| format!("    int {};", f)).collect();
    out.extend(t.emit(t.body, 1)?);
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ the unit

/// (signature line index, first body line, closing line) of each function body: `{` and `}` at column 0.
fn bodies(lines: &[&str]) -> Vec<(usize, usize, usize)> {
    let mut out = vec![];
    let mut k = 0;
    while k < lines.len() {
        if lines[k] == "{" && k > 0 {
            let Some(e) = (k + 1..lines.len()).find(|&q| lines[q] == "}") else { break };
            out.push((k - 1, k + 1, e));
            k = e + 1;
        } else {
            k += 1;
        }
    }
    out
}

fn is_void(sig: &str) -> bool {
    rx!(r#"^(?:extern "C" )?(?:static )?(?:__forceinline )?(?:inline )?void\b"#).is_match(pstrip(sig))
}

/// HAS_GOTO.search(text).
pub fn has_goto(text: &str) -> bool {
    rx!(r"\bgoto\b").is_match(text)
}

fn lines_of(text: &str) -> Vec<&str> {
    text.split('\n').collect()
}

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// shapes(text): the shape of each goto per function body (module doc).
pub fn shapes(text: &str) -> Vec<String> {
    let lines = lines_of(text);
    let mut out = vec![];
    for (s, a, e) in bodies(&lines) {
        if lines[a..e].iter().any(|l| has_goto(l)) {
            let mut t = T::new(is_void(lines[s]));
            let r = t.parse(&owned(&lines[a..e])).and_then(|b| {
                t.body = b;
                t.reindex();
                t.body_shapes()
            });
            match r {
                Ok(v) => out.extend(v),
                Err(ex) => out.push(format!("unparsed ({})", ex)),
            }
        }
    }
    out
}

/// The declarations at the top of a body stay as they are (a rewrite only moves statements).
fn decls_split<'a>(body: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let mut k = 0;
    while k < body.len() && body[k].starts_with("    ") && !rx!(r"^(?:return\b|goto\b)").is_match(&body[k][4..])
        && rx!(r"^    [\w ]+\*?\s*\**\w+(\[\d+\])?;$").is_match(body[k]) {
        k += 1;
    }
    (body[..k].to_vec(), body[k..].to_vec())
}

/// variants(text, strategies): [(strategy name, text)], the distinct goto-free rewrites in order of preference (the
/// text itself, `as-is`, when it has no goto); Fail naming the shapes when no strategy removes them all.
pub fn variants(text: &str, strategies_: Option<&[Strategy]>) -> Result<Vec<(String, String)>, Fail> {
    let lines = lines_of(text);
    let bs: Vec<(usize, usize, usize)> = bodies(&lines).into_iter().filter(|b| lines[b.1..b.2].iter().any(|l| has_goto(l))).collect();
    if bs.is_empty() {
        return Ok(vec![("as-is".into(), text.to_string())]);
    }
    let mut out: Vec<(String, String)> = vec![];
    let mut seen = HashSet::new();
    let mut why = vec![];
    let default: Vec<Strategy>;
    let strats: &[Strategy] = match strategies_ {
        Some(s) if !s.is_empty() => s,
        _ => {
            let base = strategies();
            default = base.iter().map(|s| Strategy { name: format!("{}+tidy", s.name), rules: s.rules.clone(),
                opts: Opts { tidy: true, ..s.opts.clone() } }).chain(base.iter().cloned()).collect();
            &default
        }
    };
    for st in strats {
        let mut new: Vec<String> = owned(&lines);
        let mut err = None;
        for &(s, a, e) in bs.iter().rev() {
            let (decl, rest) = decls_split(&lines[a..e]);
            match run_strategy(&owned(&rest), is_void(lines[s]), &st.rules, &st.opts) {
                Ok(got) => {
                    let mut rep = owned(&decl);
                    rep.extend(got);
                    new.splice(a..e, rep);
                }
                Err(ex) => {
                    err = Some(ex);
                    break;
                }
            }
        }
        if let Some(ex) = err {
            why.push(format!("{}: {}", st.name, ex));
            continue;
        }
        let tx = new.join("\n");
        if has_goto(&tx) {
            // (a goto in a comment, or a body the scan missed: never emitted)
            why.push(format!("{}: a goto left", st.name));
            continue;
        }
        if seen.insert(tx.clone()) {
            out.push((st.name.clone(), tx));
        }
    }
    if out.is_empty() {
        let mut sh: Vec<String> = shapes(text);
        sh.sort();
        sh.dedup();
        return Err(Fail(format!("goto shapes {}: no structured form ({})", sh.join(", "),
                                why.iter().take(2).cloned().collect::<Vec<_>>().join("; "))));
    }
    Ok(out)
}

fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c);
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

/// degoto.main: `degoto FILE.cpp [--all]`.
pub fn run(argv: Vec<String>) -> i32 {
    if argv.is_empty() {
        eprintln!("{}", DOC);
        return 1;
    }
    let text = match std::fs::read(&argv[0]) {
        Ok(b) => String::from_utf8_lossy(&b).replace("\r\n", "\n").replace('\r', "\n"),
        Err(e) => {
            let (cls, no, msg) = match e.kind() {
                std::io::ErrorKind::NotFound => ("FileNotFoundError", 2, "No such file or directory"),
                std::io::ErrorKind::PermissionDenied => ("PermissionError", 13, "Permission denied"),
                _ => ("OSError", 22, "Invalid argument"),
            };
            eprintln!("Traceback (most recent call last):\n{}: [Errno {}] {}: {}", cls, no, msg, py_repr(&argv[0]));
            return 1;
        }
    };
    use std::io::Write;
    std::panic::set_hook(Box::new(|_| {}));
    let all = argv.iter().any(|a| a == "--all");
    let crashed = |e: Box<dyn std::any::Any + Send>| {
        let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        let _ = std::io::stdout().flush();
        eprintln!("Traceback (most recent call last):\n{}", msg);
        1
    };
    let mut so = std::io::stdout().lock();
    match std::panic::catch_unwind(|| shapes(&text)) {
        Ok(sh) => {
            let _ = writeln!(so, "// shapes: {}", sh.join(", "));
        }
        Err(e) => return crashed(e),
    }
    match std::panic::catch_unwind(|| variants(&text, None)) {
        Err(e) => {
            drop(so);
            crashed(e)
        }
        Ok(Err(ex)) => {
            let _ = writeln!(so, "// {}", ex);
            1
        }
        Ok(Ok(vs)) => {
            for (name, tx) in vs.iter().take(if all { vs.len() } else { 1 }) {
                let _ = writeln!(so, "// ---- {}\n{}", name, tx);
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifneg_and_return() {
        let text = "int f(int a)\n{\n    int t1;\n    if (a < 3) goto L1;\n    t1 = 2;\n    return t1;\nL1:;\n    return 0;\n}\n";
        assert_eq!(shapes(text), vec!["to-return"]);
        let v = variants(text, None).unwrap();
        assert!(!has_goto(&v[0].1));
        assert_eq!(negate("a < 3").unwrap(), "a >= 3");
        assert_eq!(negate("(x == 1.0f)").unwrap(), "!(x == 1.0f)");
    }
}
