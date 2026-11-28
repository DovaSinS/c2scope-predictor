//! Python's repr() of the values ncolsim.py prints (lists, tuples, str, int, None).

#[derive(Clone, Debug)]
pub enum P {
    None,
    Int(i64),
    Str(String),
    List(Vec<P>),
    Tuple(Vec<P>),
}

pub fn repr_str(s: &str) -> String {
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
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

impl P {
    pub fn repr(&self) -> String {
        match self {
            P::None => "None".into(),
            P::Int(i) => i.to_string(),
            P::Str(s) => repr_str(s),
            P::List(l) => format!("[{}]", l.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", ")),
            P::Tuple(l) if l.len() == 1 => format!("({},)", l[0].repr()),
            P::Tuple(l) => format!("({})", l.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", ")),
        }
    }
    /// str(): a str is itself, everything else its repr
    pub fn s(&self) -> String {
        match self {
            P::Str(s) => s.clone(),
            o => o.repr(),
        }
    }
}

pub fn rgl(v: &[(i64, i64)]) -> P {
    P::List(v.iter().map(|(a, b)| P::List(vec![P::Int(*a), P::Int(*b)])).collect())
}

pub fn rgt(v: &[(i64, i64)]) -> P {
    P::List(v.iter().map(|(a, b)| P::Tuple(vec![P::Int(*a), P::Int(*b)])).collect())
}

pub fn il(v: &[i64]) -> P {
    P::List(v.iter().map(|x| P::Int(*x)).collect())
}

pub fn os(v: Option<&str>) -> P {
    v.map(|s| P::Str(s.to_string())).unwrap_or(P::None)
}
