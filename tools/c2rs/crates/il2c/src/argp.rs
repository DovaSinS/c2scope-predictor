//! A small argparse (Python 3.12) for the il2c commands: positionals (plain or `?`), options with a value (str, int,
//! int(x, 0)), store_true flags, required options, choices, long-option prefixes, `--opt=v`, `-oV`, `--`, -h. The
//! usage and help texts are given verbatim (as argparse formats them); errors are argparse's messages, exit 2.

#[derive(Clone, Copy, PartialEq)]
pub enum Ty {
    Str,
    Int,
    /// `type=lambda x: int(x, 0)`
    Int0,
    Float,
}

#[derive(Clone)]
pub struct Arg {
    /// option strings (`--func`, `-o`), or the positional's name
    pub names: Vec<&'static str>,
    pub dest: &'static str,
    pub pos: bool,
    /// positional nargs="?"
    pub optional: bool,
    /// positional nargs="*" (Ns::list)
    pub many: bool,
    pub flag: bool,
    pub required: bool,
    pub ty: Ty,
    pub choices: Option<Vec<&'static str>>,
    pub default: Option<String>,
    /// action="append" (Ns::list; agent L: calleesum --pop)
    pub append: bool,
}

pub fn pos(name: &'static str) -> Arg {
    Arg { names: vec![name], dest: name, pos: true, optional: false, many: false, flag: false, required: true, ty: Ty::Str, choices: None, default: None, append: false }
}
pub fn pos_opt(name: &'static str) -> Arg {
    Arg { optional: true, required: false, ..pos(name) }
}
pub fn pos_many(name: &'static str) -> Arg {
    Arg { optional: true, many: true, required: false, ..pos(name) }
}
pub fn opt(names: &[&'static str], dest: &'static str) -> Arg {
    Arg { names: names.to_vec(), dest, pos: false, optional: false, many: false, flag: false, required: false, ty: Ty::Str, choices: None, default: None, append: false }
}
pub fn flag(names: &[&'static str], dest: &'static str) -> Arg {
    Arg { flag: true, ..opt(names, dest) }
}
impl Arg {
    pub fn req(mut self) -> Self { self.required = true; self }
    pub fn int(mut self, d: Option<i64>) -> Self { self.ty = Ty::Int; self.default = d.map(|x| x.to_string()); self }
    pub fn int0(mut self) -> Self { self.ty = Ty::Int0; self }
    pub fn float(mut self, d: Option<&str>) -> Self { self.ty = Ty::Float; self.default = d.map(String::from); self }
    pub fn dflt(mut self, d: &str) -> Self { self.default = Some(d.to_string()); self }
    pub fn choices(mut self, c: &[&'static str]) -> Self { self.choices = Some(c.to_vec()); self }
    pub fn append(mut self) -> Self { self.append = true; self }
}

pub struct Parser {
    pub prog: &'static str,
    /// `usage: ...` lines, ending in a newline
    pub usage: String,
    /// the full -h text (usage included), ending in a newline
    pub help: String,
    pub args: Vec<Arg>,
}

pub struct Ns {
    vals: Vec<(&'static str, Option<String>)>,
}

impl Ns {
    pub fn get(&self, d: &str) -> Option<&str> {
        self.vals.iter().find(|(k, _)| *k == d).and_then(|(_, v)| v.as_deref())
    }
    pub fn int(&self, d: &str) -> i64 {
        self.get(d).and_then(|v| v.parse().ok()).unwrap_or(0)
    }
    pub fn flag(&self, d: &str) -> bool {
        self.get(d).is_some()
    }
    /// a nargs="*" positional's values
    pub fn list(&self, d: &str) -> Vec<String> {
        match self.get(d) { Some("") | None => vec![], Some(v) => v.split('\0').map(String::from).collect() }
    }
    pub fn float(&self, d: &str) -> f64 {
        self.get(d).and_then(|v| v.parse().ok()).unwrap_or(0.0)
    }
}

fn looks_negative(s: &str) -> bool {
    crate::re!(r"^-\d+$|^-\d*\.\d+$").is_match(s)
}

/// Python int(s) (base 10, blanks and `_` between digits allowed).
pub fn py_int(s: &str, base0: bool) -> Option<i64> {
    let t = crate::py_strip(s);
    if base0 {
        return lift2il::py::int0(t);
    }
    let (neg, d) = match t.strip_prefix('-') { Some(r) => (true, r), None => (false, t.strip_prefix('+').unwrap_or(t)) };
    if d.is_empty() || d.starts_with('_') || d.ends_with('_') || d.contains("__") || !d.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return None;
    }
    let v: i64 = d.replace('_', "").parse().ok()?;
    Some(if neg { -v } else { v })
}

/// Python float(s): blanks around, `_` between digits, inf / nan / infinity in any case.
pub fn py_float(s: &str) -> Option<f64> {
    let t = s.trim();
    let b = t.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'_' && !(i > 0 && b[i - 1].is_ascii_digit() && i + 1 < b.len() && b[i + 1].is_ascii_digit()) {
            return None;
        }
    }
    let t = t.replace('_', "");
    let l = t.to_ascii_lowercase();
    let body = l.trim_start_matches(['+', '-']);
    if ["inf", "infinity", "nan"].contains(&body) {
        return t.parse().ok().or(Some(if body == "nan" { f64::NAN } else if l.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY }));
    }
    if body.chars().any(|c| c.is_ascii_alphabetic() && c != 'e') {
        return None;
    }
    t.parse().ok()
}

/// A caller's exit (agent N, c2force: its --json record is written however argparse ends the run); None: process::exit.
pub static EXIT_HOOK: std::sync::Mutex<Option<fn(i32) -> !>> = std::sync::Mutex::new(None);

fn exit(code: i32) -> ! {
    let h = *EXIT_HOOK.lock().unwrap();
    match h {
        Some(f) => f(code),
        None => std::process::exit(code),
    }
}

impl Parser {
    fn error(&self, msg: &str) -> ! {
        eprint!("{}{}: error: {}\n", self.usage, self.prog, msg);
        exit(2)
    }

    fn convert(&self, a: &Arg, v: &str) -> String {
        if let Some(c) = &a.choices {
            if !c.contains(&v) {
                self.error(&format!("argument {}: invalid choice: {} (choose from {})", a.names.join("/"), crate::py_repr(v),
                                    c.join(", ")));
            }
        }
        match a.ty {
            Ty::Str => v.to_string(),
            Ty::Float => match py_float(v) {
                Some(f) => f.to_string(),
                None => self.error(&format!("argument {}: invalid float value: {}", a.names.join("/"), crate::py_repr(v))),
            },
            Ty::Int | Ty::Int0 => match py_int(v, a.ty == Ty::Int0) {
                Some(n) => n.to_string(),
                None => self.error(&format!("argument {}: invalid {} value: {}", a.names.join("/"),
                                            if a.ty == Ty::Int { "int" } else { "<lambda>" }, crate::py_repr(v))),
            },
        }
    }

    pub fn parse(&self, argv: &[String]) -> Ns {
        let opts: Vec<&Arg> = self.args.iter().filter(|a| !a.pos).collect();
        let has_neg_opt = opts.iter().any(|a| a.names.iter().any(|n| looks_negative(n)));
        let mut vals: Vec<(&'static str, Option<String>)> = self.args.iter().map(|a| (a.dest, if a.flag { None } else { a.default.clone() })).collect();
        let set = |vals: &mut Vec<(&'static str, Option<String>)>, d: &'static str, v: Option<String>| {
            if let Some(x) = vals.iter_mut().find(|(k, _)| *k == d) { x.1 = v; }
        };
        let mut seen: Vec<&'static str> = vec![];
        let mut positionals: Vec<String> = vec![];
        // the runs of positional strings between optionals (argparse matches positionals run by run)
        let mut chunks: Vec<Vec<String>> = vec![vec![]];
        let mut extras: Vec<String> = vec![];
        let mut i = 0;
        let mut dashdash = false;
        let is_opt = |s: &str| s.starts_with('-') && s != "-" && !(looks_negative(s) && !has_neg_opt);
        while i < argv.len() {
            let s = &argv[i];
            if dashdash || !is_opt(s) {
                if s == "--" && !dashdash {
                    dashdash = true;
                    i += 1;
                    continue;
                }
                positionals.push(s.clone());
                chunks.last_mut().unwrap().push(s.clone());
                i += 1;
                continue;
            }
            if !chunks.last().unwrap().is_empty() {
                chunks.push(vec![]);
            }
            // which option
            let (name, attached): (String, Option<String>) = if s.starts_with("--") {
                match s.split_once('=') { Some((k, v)) => (k.to_string(), Some(v.to_string())), None => (s.clone(), None) }
            } else if s.len() > 2 && !opts.iter().any(|a| a.names.contains(&s.as_str())) {
                (s[..2].to_string(), Some(s[2..].to_string()))
            } else {
                (s.clone(), None)
            };
            let mut hit: Option<&Arg> = opts.iter().find(|a| a.names.contains(&name.as_str())).copied();
            if hit.is_none() && name == "-h" || name == "--help" {
                print!("{}", self.help);
                exit(0);
            }
            if hit.is_none() && name.starts_with("--") {
                let cands: Vec<(&Arg, &str)> = opts.iter().flat_map(|a| a.names.iter().filter(|n| n.starts_with("--") && n.starts_with(name.as_str())).map(move |n| (*a, *n))).collect();
                let helpc = "--help".starts_with(name.as_str());
                if cands.len() + helpc as usize > 1 {
                    let mut names: Vec<&str> = vec![];
                    if helpc { names.push("--help"); }
                    names.extend(cands.iter().map(|c| c.1));
                    self.error(&format!("ambiguous option: {} could match {}", name, names.join(", ")));
                }
                if helpc {
                    print!("{}", self.help);
                    exit(0);
                }
                hit = cands.first().map(|c| c.0);
            }
            let Some(a) = hit else {
                extras.push(s.clone());
                i += 1;
                continue;
            };
            seen.push(a.dest);
            if a.flag {
                if let Some(v) = attached {
                    if s.starts_with("--") {
                        self.error(&format!("argument {}: ignored explicit argument {}", a.names.join("/"), crate::py_repr(&v)));
                    }
                }
                set(&mut vals, a.dest, Some(String::new()));
                i += 1;
                continue;
            }
            let v = match attached {
                Some(v) => v,
                None => {
                    match argv.get(i + 1) {
                        Some(n) if !is_opt(n) || dashdash => { i += 1; n.clone() }
                        _ => self.error(&format!("argument {}: expected one argument", a.names.join("/"))),
                    }
                }
            };
            let mut cv = self.convert(a, &v);
            if a.append {
                if let Some(Some(old)) = vals.iter().find(|(k, _)| *k == a.dest).map(|x| x.1.clone()) {
                    cv = old + "\0" + &cv;
                }
            }
            set(&mut vals, a.dest, Some(cv));
            i += 1;
        }
        let mut pi = 0;
        let mut missing: Vec<String> = vec![];
        if self.args.iter().any(|a| a.many) {
            // Python 3.12: each run fills the positionals it can; a `*` positional takes a run's rest, and takes
            // nothing only from the last run
            chunks.retain(|c| !c.is_empty());
            let pos: Vec<&Arg> = self.args.iter().filter(|a| a.pos).collect();
            let mut ai = 0;
            let nch = chunks.len();
            for (ci, ch) in chunks.iter().enumerate() {
                let mut k = 0;
                while ai < pos.len() {
                    let a = pos[ai];
                    if a.many {
                        if k < ch.len() || ci + 1 == nch {
                            let vs: Vec<String> = ch[k..].iter().map(|v| self.convert(a, v)).collect();
                            set(&mut vals, a.dest, Some(vs.join("\0")));
                            k = ch.len();
                            ai += 1;
                        } else {
                            break;
                        }
                    } else if k < ch.len() {
                        let cv = self.convert(a, &ch[k]);
                        set(&mut vals, a.dest, Some(cv));
                        k += 1;
                        ai += 1;
                    } else {
                        break;
                    }
                }
                extras.extend(ch[k..].iter().cloned());
            }
            for a in &pos[ai..] {
                if !a.optional {
                    missing.push(a.names[0].to_string());
                }
            }
            pi = positionals.len();
        }
        let many = self.args.iter().any(|x| x.many);
        for a in self.args.iter().filter(|a| a.pos && !many) {
            if pi < positionals.len() {
                let cv = self.convert(a, &positionals[pi]);
                set(&mut vals, a.dest, Some(cv));
                pi += 1;
            } else if !a.optional {
                missing.push(a.names[0].to_string());
            }
        }
        extras.extend(positionals[pi..].iter().cloned());
        for a in &opts {
            if a.required && !seen.contains(&a.dest) {
                missing.push(a.names.join("/"));
            }
        }
        // argparse lists the required actions in the order they were added
        if !missing.is_empty() {
            let order: Vec<String> = self.args.iter().map(|a| if a.pos { a.names[0].to_string() } else { a.names.join("/") })
                .filter(|n| missing.contains(n)).collect();
            self.error(&format!("the following arguments are required: {}", order.join(", ")));
        }
        if !extras.is_empty() {
            self.error(&format!("unrecognized arguments: {}", extras.join(" ")));
        }
        Ns { vals }
    }
}
