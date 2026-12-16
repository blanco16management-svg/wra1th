//! Windows event logs. Every 64 KB block stands on its own, so many of them are read at the same time.
//! Gives the same answers as evtx.py, which explains the format in fewer words.
use crate::{all, json, Progress};
use std::collections::HashMap;
use std::fmt::Write;
use std::rc::Rc;

const EPOCH: i64 = 11_644_473_600_000_000;
const LATEST: i64 = 4_102_444_800_000_000; // 2100
const DEEP: usize = 64; // templates in templates, or elements in elements: real ones stay far below this
const ROOM: usize = 8 << 20; // a damaged or malicious event could otherwise grow without end

#[derive(Clone)]
enum Node {
    Text(String),
    Sub(usize),
    El(Rc<El>),
}

struct El {
    tag: Rc<str>,
    attrs: Vec<(Rc<str>, Vec<Node>)>,
    kids: Vec<Node>,
}

struct Open {
    tag: Rc<str>,
    attrs: Vec<(Rc<str>, Vec<Node>)>,
    kids: Vec<Node>,
    attr: bool,
}

impl Open {
    fn new(tag: Rc<str>) -> Self {
        Open { tag, attrs: vec![], kids: vec![], attr: false }
    }
    fn put(&mut self, x: Node) {
        match self.attrs.last_mut() {
            Some(a) if self.attr => a.1.push(x),
            _ => self.kids.push(x),
        }
    }
}

type Value = (u8, usize, usize);
type Template = (Rc<Vec<Node>>, usize);

struct Chunk<'a> {
    d: &'a [u8],
    names: HashMap<usize, (Rc<str>, usize)>,
    templates: HashMap<usize, Template>,
    room: usize,
}

fn n16(d: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(p..p + 2)?.try_into().ok()?))
}
fn n32(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?))
}
fn n64(d: &[u8], p: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(p..p + 8)?.try_into().ok()?))
}
/// What there is of d[p..p+n].
fn cut(d: &[u8], p: usize, n: usize) -> &[u8] {
    let end = p.saturating_add(n).min(d.len());
    &d[p.min(end)..end]
}

fn wide(d: &[u8]) -> String {
    let mut s: String = char::decode_utf16(d.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]]))).map(|c| c.unwrap_or('\u{fffd}')).collect();
    if d.len() % 2 == 1 {
        s.push('\u{fffd}');
    }
    s
}

fn western(d: &[u8]) -> String {
    const ODD: &str = "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}Ž\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}žŸ";
    d.iter().map(|&b| if (0x80..0xA0).contains(&b) { ODD.chars().nth(b as usize - 0x80).unwrap_or('\u{fffd}') } else { b as char }).collect()
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// A number of any length, the last byte first.
fn long_hex(d: &[u8]) -> String {
    let all: String = d.iter().rev().map(|b| format!("{b:02x}")).collect();
    let short = all.trim_start_matches('0');
    format!("0x{}", if short.is_empty() { "0" } else { short })
}

/// The way Python writes it.
pub fn decimal(v: f64) -> String {
    if !v.is_finite() {
        return if v.is_nan() { "nan" } else if v > 0.0 { "inf" } else { "-inf" }.into();
    }
    if v == 0.0 || (1e-4..1e16).contains(&v.abs()) {
        return format!("{v:?}");
    }
    let s = format!("{v:e}");
    let (digits, power) = s.split_once('e').unwrap_or((&s, "0"));
    let power: i32 = power.parse().unwrap_or(0);
    format!("{digits}e{}{:02}", if power < 0 { '-' } else { '+' }, power.abs())
}

fn filetime(v: u64) -> Option<i64> {
    Some((v / 10) as i64 - EPOCH).filter(|us| v > 0 && 0 < *us && *us < LATEST)
}

fn clock(us: i64) -> String {
    let (days, s) = (us.div_euclid(86_400_000_000), us.rem_euclid(86_400_000_000) / 1_000_000);
    let z = days + 719_468; // the usual way to get a date out of a number of days
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", yoe + era * 400 + (m <= 2) as i64, s / 3600, s / 60 % 60, s % 60)
}

fn guid(d: &[u8]) -> Option<String> {
    let t: String = d.get(8..16)?.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("{{{:08x}-{:04x}-{:04x}-{}-{}}}", n32(d, 0)?, n16(d, 4)?, n16(d, 6)?, &t[..4], &t[4..]))
}

fn sid(d: &[u8]) -> Option<String> {
    let top = d.get(2..8)?.iter().fold(0u64, |n, b| n << 8 | *b as u64);
    let mut s = format!("S-{}-{top}", d[0]);
    for i in 0..d[1] as usize {
        write!(s, "-{}", n32(d, 8 + 4 * i)?).ok()?;
    }
    Some(s)
}

impl Chunk<'_> {
    fn spend(&mut self, n: usize) -> Option<()> {
        self.room = self.room.checked_sub(n + 16)?;
        Some(())
    }

    fn name(&mut self, off: usize) -> Option<(Rc<str>, usize)> {
        if let Some(x) = self.names.get(&off) {
            return Some(x.clone());
        }
        let n = n16(self.d, off + 6)? as usize;
        let x: (Rc<str>, usize) = (wide(cut(self.d, off + 8, n * 2)).into(), 8 + n * 2 + 2);
        self.names.insert(off, x.clone());
        Some(x)
    }

    /// The name that's at off, and where to go on reading: names are written out the first time they're used.
    fn named(&mut self, off: usize, p: usize) -> Option<(Rc<str>, usize)> {
        let (name, used) = self.name(off)?;
        Some((name, if off == p { p + used } else { p }))
    }

    /// Binary XML from p.
    fn fragment(&mut self, mut p: usize, end: usize, deep: usize) -> Option<Vec<Node>> {
        if deep > DEEP {
            return None;
        }
        let d = self.d;
        let (mut stack, mut cur): (Vec<Open>, Open) = (vec![], Open::new("".into()));
        while p < end {
            let tok = *d.get(p)?;
            match tok & 0x0F {
                0 => break,
                0x0F => p += 4,
                1 => {
                    let (name, next) = self.named(n32(d, p + 7)? as usize, p + 11)?;
                    p = next + if tok & 0x40 != 0 { 4 } else { 0 };
                    if stack.len() > DEEP {
                        return None;
                    }
                    self.spend(0)?;
                    stack.push(std::mem::replace(&mut cur, Open::new(name)));
                }
                2 => {
                    p += 1;
                    cur.attr = false;
                }
                3 | 4 => {
                    p += 1;
                    cur.attr = false;
                    if let Some(up) = stack.pop() {
                        close(&mut cur, up);
                    }
                }
                5 => {
                    let n = n16(d, p + 2)? as usize * 2;
                    self.spend(n)?;
                    cur.put(Node::Text(wide(cut(d, p + 4, n))));
                    p += 4 + n;
                }
                6 => {
                    let (name, next) = self.named(n32(d, p + 1)? as usize, p + 5)?;
                    p = next;
                    self.spend(0)?;
                    cur.attrs.push((name, vec![]));
                    cur.attr = true;
                }
                7 => {
                    let n = n16(d, p + 1)? as usize * 2;
                    self.spend(n)?;
                    cur.put(Node::Text(wide(cut(d, p + 3, n))));
                    p += 3 + n;
                }
                8 => {
                    self.spend(0)?;
                    cur.put(Node::Text(char::from_u32(n16(d, p + 1)? as u32).unwrap_or('\u{fffd}').into()));
                    p += 3;
                }
                9 => {
                    let (name, next) = self.named(n32(d, p + 1)? as usize, p + 5)?;
                    p = next;
                    self.spend(0)?;
                    cur.put(Node::Text(match &*name { "amp" => "&", "lt" => "<", "gt" => ">", "quot" => "\"", "apos" => "'", _ => "" }.into()));
                }
                0x0C => {
                    let (tree, vals, next) = self.open(p, deep)?;
                    cur.kids.extend(self.fill(&tree, &vals, deep)?);
                    p = next;
                }
                0x0D | 0x0E => {
                    self.spend(0)?;
                    cur.put(Node::Sub(n16(d, p + 1)? as usize));
                    p += 4;
                }
                _ => return None,
            }
        }
        while let Some(up) = stack.pop() {
            close(&mut cur, up);
        }
        Some(cur.kids)
    }

    /// A template, where its values are, and where to go on reading.
    fn open(&mut self, p: usize, deep: usize) -> Option<(Rc<Vec<Node>>, Vec<Value>, usize)> {
        let (off, mut p) = (n32(self.d, p + 6)? as usize, p + 10);
        if !self.templates.contains_key(&off) {
            let n = n32(self.d, off + 20)? as usize;
            let tree = self.fragment(off + 24, off + 24 + n, deep + 1)?;
            self.templates.insert(off, (Rc::new(tree), 24 + n));
        }
        let (tree, used) = self.templates[&off].clone();
        if off == p {
            p += used;
        }
        let n = n32(self.d, p)? as usize;
        p += 4;
        if n > 4096 {
            return None;
        }
        let mut at = p + 4 * n;
        let mut vals = Vec::with_capacity(n);
        for i in 0..n {
            let size = n16(self.d, p + 4 * i)? as usize;
            vals.push((*self.d.get(p + 4 * i + 2)?, at, size));
            at += size;
        }
        self.d.get(p..p + 4 * n)?;
        Some((tree, vals, at))
    }

    /// Puts the values in a template.
    fn fill(&mut self, nodes: &[Node], vals: &[Value], deep: usize) -> Option<Vec<Node>> {
        let mut out = Vec::with_capacity(nodes.len());
        for x in nodes {
            match x {
                Node::Text(s) => {
                    self.spend(s.len())?;
                    out.push(x.clone());
                }
                Node::Sub(i) => match vals.get(*i) {
                    Some(&(0x21, p, n)) if n > 0 => out.extend(self.fragment(p, p + n, deep + 1)?),
                    Some(v) => {
                        let s = self.value(v)?;
                        self.spend(s.len())?;
                        out.push(Node::Text(s));
                    }
                    None => {}
                },
                Node::El(e) => {
                    self.spend(0)?;
                    out.push(Node::El(self.filled(e, vals, deep)?));
                }
            }
        }
        Some(out)
    }

    fn filled(&mut self, e: &El, vals: &[Value], deep: usize) -> Option<Rc<El>> {
        let mut attrs = Vec::with_capacity(e.attrs.len());
        for (k, v) in &e.attrs {
            attrs.push((k.clone(), self.fill(v, vals, deep)?));
        }
        Some(Rc::new(El { tag: e.tag.clone(), attrs, kids: self.fill(&e.kids, vals, deep)? }))
    }

    fn value(&self, &(kind, p, n): &Value) -> Option<String> {
        if n == 0 || kind == 0 {
            return Some(String::new());
        }
        let raw = cut(self.d, p, n);
        let least = [1, 1, 2, 2, 4, 4, 8, 8, 4, 8];
        Some(match kind {
            1 => wide(raw).trim_end_matches('\0').into(),
            2 => western(raw).trim_end_matches('\0').into(),
            0x81 => wide(raw).split('\0').filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", "),
            _ if kind & 0x80 != 0 => hex(raw),
            3..=12 if n < least[kind as usize - 3] => String::new(),
            3 => (*raw.first()? as i8).to_string(),
            4 => raw.first()?.to_string(),
            5 => (n16(raw, 0)? as i16).to_string(),
            6 => n16(raw, 0)?.to_string(),
            7 => (n32(raw, 0)? as i32).to_string(),
            8 => n32(raw, 0)?.to_string(),
            9 => (n64(raw, 0)? as i64).to_string(),
            10 => n64(raw, 0)?.to_string(),
            11 => decimal(f32::from_bits(n32(raw, 0)?) as f64),
            12 => decimal(f64::from_bits(n64(raw, 0)?)),
            13 => if raw.iter().any(|b| *b != 0) { "true" } else { "false" }.into(),
            15 if n >= 16 => guid(raw)?,
            16 | 20 | 21 => long_hex(raw),
            17 if n >= 8 => filetime(n64(raw, 0)?).map_or(String::new(), clock),
            18 if n >= 16 => {
                let t: Vec<u16> = (0..8).map(|i| n16(raw, 2 * i)).collect::<Option<_>>()?;
                format!("{}-{:02}-{:02} {:02}:{:02}:{:02}", t[0], t[1], t[3], t[4], t[5], t[6])
            }
            19 if n >= 8 => sid(raw)?,
            _ => hex(raw),
        })
    }

    /// Writes the event at p to out as JSON.
    fn event(&mut self, p: usize, end: usize, wants: Option<&Wants>, when: Option<i64>, record: u64, out: &mut Vec<u8>) -> Option<()> {
        self.room = ROOM;
        let d = self.d;
        let whole = p + 14 < d.len() && d[p] == 0x0F && d[p + 4] == 0x0C; // nothing but one template, which is how Windows writes nearly all of them
        let tree = if whole {
            let (tree, vals, _) = self.open(p + 4, 0)?;
            if let (Some(w), Some(system)) = (wants, find(&tree, "Event").and_then(|e| find(&e.kids, "System"))) {
                // who wrote it and its number are enough to leave most of them out
                let mut few = vec![];
                for tag in ["Provider", "EventID"] {
                    if let Some(e) = find(&system.kids, tag) {
                        few.push(Node::El(self.filled(e, &vals, 0)?));
                    }
                }
                let (provider, id) = (attr(&few, "Provider", "Name"), number(&few)?);
                if !w.want(&provider, id) {
                    return Some(start(out, id, when, record, &provider, false));
                }
            }
            self.fill(&tree, &vals, 0)?
        } else {
            self.fragment(p, end, 0)?
        };
        let ev = find(&tree, "Event")?;
        let system = &find(&ev.kids, "System")?.kids;
        let (provider, id) = (attr(system, "Provider", "Name"), number(system)?);
        if wants.is_some_and(|w| !w.want(&provider, id)) {
            return Some(start(out, id, when, record, &provider, false));
        }
        start(out, id, when, record, &provider, true);
        for s in ["Channel", "Computer", "Level"].map(|t| find(system, t).map_or(String::new(), |e| text(&e.kids))) {
            json::text(out, s.trim().as_bytes());
            out.push(b',');
        }
        json::text(out, attr(system, "Security", "UserID").as_bytes());
        out.extend_from_slice(b",[");
        let mut pairs = vec![];
        for x in &ev.kids {
            if let Node::El(e) = x {
                if !matches!(&*e.tag, "System" | "RenderingInfo") {
                    flatten(e, &mut pairs);
                }
            }
        }
        for (i, (k, v)) in pairs.iter().enumerate() {
            out.extend_from_slice(if i > 0 { b",[" } else { b"[" });
            json::text(out, k.as_bytes());
            out.push(b',');
            json::text(out, v.as_bytes());
            out.push(b']');
        }
        out.extend_from_slice(b"]]");
        Some(())
    }
}

fn close(cur: &mut Open, up: Open) {
    let e = std::mem::replace(cur, up);
    cur.kids.push(Node::El(Rc::new(El { tag: e.tag, attrs: e.attrs, kids: e.kids })));
    cur.attr = false;
}

fn start(out: &mut Vec<u8>, id: i64, when: Option<i64>, record: u64, provider: &str, more: bool) {
    out.push(b'[');
    json::number(out, Some(id));
    out.push(b',');
    json::number(out, when);
    out.extend_from_slice(format!(",{record},").as_bytes());
    json::text(out, provider.as_bytes());
    out.push(if more { b',' } else { b']' });
}

fn find<'a>(nodes: &'a [Node], tag: &str) -> Option<&'a Rc<El>> {
    nodes.iter().find_map(|x| match x {
        Node::El(e) if &*e.tag == tag => Some(e),
        _ => None,
    })
}

fn text(nodes: &[Node]) -> String {
    let mut s = String::new();
    for x in nodes {
        match x {
            Node::Text(t) => s.push_str(t),
            Node::El(e) => s.push_str(&text(&e.kids)),
            Node::Sub(_) => {}
        }
    }
    s
}

fn attr(nodes: &[Node], tag: &str, key: &str) -> String {
    find(nodes, tag).and_then(|e| e.attrs.iter().find(|a| &*a.0 == key)).map_or(String::new(), |a| text(&a.1))
}

fn number(system: &[Node]) -> Option<i64> {
    let s = text(&find(system, "EventID")?.kids);
    if s.is_empty() { Some(0) } else { s.trim().parse().ok() }
}

/// What the event says, as names and values in order.
fn flatten(e: &El, out: &mut Vec<(String, String)>) {
    let mut n = 0;
    for x in &e.kids {
        let Node::El(x) = x else { continue };
        if x.kids.iter().any(|y| matches!(y, Node::El(_))) {
            flatten(x, out);
            continue;
        }
        n += 1;
        let v = text(&x.kids);
        if v.is_empty() {
            continue;
        }
        let mut name = x.attrs.iter().find(|a| &*a.0 == "Name").map_or(String::new(), |a| text(&a.1));
        if name.is_empty() {
            name = if &*x.tag == "Data" { format!("Value {n}") } else { x.tag.to_string() };
        }
        out.push((name, v));
    }
}

/// Which events somebody wants to know more about: the names of those who write them, each with its numbers.
struct Wants<'a>(HashMap<&'a str, Vec<i64>>);

impl<'a> Wants<'a> {
    /// "name=1,2,3" on every line.
    fn new(s: &'a str) -> Option<Self> {
        (!s.is_empty()).then(|| Wants(s.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k, v.split(',').filter_map(|x| x.parse().ok()).collect())).collect()))
    }
    fn want(&self, provider: &str, id: i64) -> bool {
        self.0.get(provider).is_some_and(|x| x.contains(&id))
    }
}

/// d: the blocks of a log, without the part in front. Gives [damaged, total, [[number, time, record, provider, channel, computer, level, user, [[name, value]]]]].
pub fn events(d: &[u8], want: &str, since: i64) -> Option<Vec<u8>> {
    let wants = Wants::new(want);
    let blocks: Vec<&[u8]> = d.chunks(65536).collect();
    let (mut bad, mut total, mut list) = (0, 0, Vec::new());
    for x in all(blocks.len(), &Progress::new(), |i| block(blocks[i], wants.as_ref(), since)) {
        let (b, t, mut part) = x?;
        (bad, total) = (bad + b, total + t);
        if !list.is_empty() && !part.is_empty() {
            list.push(b',');
        }
        list.append(&mut part);
    }
    Some([format!("[{bad},{total},[").as_bytes(), &list, b"]]"].concat())
}

fn block(d: &[u8], wants: Option<&Wants>, since: i64) -> (u64, u64, Vec<u8>) {
    let (mut bad, mut total, mut out) = (0, 0, Vec::new());
    if d.len() < 512 || !d.starts_with(b"ElfChnk\0") {
        return (0, 0, out);
    }
    let mut c = Chunk { d, names: HashMap::new(), templates: HashMap::new(), room: 0 };
    let (mut p, last) = (512, d.len().min(n32(d, 48).unwrap_or(0) as usize));
    while p + 28 <= last && d[p..p + 4] == *b"**\0\0" {
        let (Some(n), Some(record), Some(when)) = (n32(d, p + 4), n64(d, p + 8), n64(d, p + 16)) else { break };
        let (n, when) = (n as usize, filetime(when));
        if n < 28 || p + n > d.len() {
            break;
        }
        if since == 0 || when.is_none_or(|t| t >= since) {
            total += 1;
            let was = out.len();
            if was > 0 {
                out.push(b',');
            }
            if c.event(p + 24, p + n - 4, wants, when, record, &mut out).is_none() {
                out.truncate(was);
                bad += 1;
            }
        }
        p += n;
    }
    (bad, total, out)
}
