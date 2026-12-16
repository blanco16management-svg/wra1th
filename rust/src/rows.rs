//! Deleted rows in the unused space of SQLite databases. The same steps as Digger in deleted_records.py, where they're explained.
use crate::{evtx::decimal, json, Progress};
use std::collections::{HashMap, HashSet};

const TYPES: usize = 2000;

#[derive(Clone, PartialEq)]
enum Value {
    Null,
    Int(i128), // a row's number can be above what fits in an i64, the way Python reads it
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

struct Table {
    root: usize,
    alias: Option<usize>,
    cols: Vec<(u8, bool)>, // what sort of values, and whether it can't be empty
}

struct Found {
    table: Option<usize>,
    row: Option<u64>,
    vals: Vec<Value>,
    place: u8,
    at: usize,
    cut: bool,
}

fn varint(d: &[u8], p: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let x = *d.get(p + i)? as u64;
        if i == 8 {
            return Some((v << 8 | x, p + 9));
        }
        v = v << 7 | x & 0x7F;
        if x & 0x80 == 0 {
            return Some((v, p + i + 1));
        }
    }
    None
}

fn width(k: u64) -> u64 {
    match k {
        0..=4 => k,
        5 => 6,
        6 | 7 => 8,
        8..=11 => 0,
        _ => (k - 12) / 2,
    }
}

fn widths(types: &[u64]) -> u64 {
    types.iter().fold(0, |n, k| n.saturating_add(width(*k)))
}

fn be16(d: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_be_bytes(d.get(p..p + 2)?.try_into().ok()?) as usize)
}
fn be32(d: &[u8], p: usize) -> Option<usize> {
    Some(u32::from_be_bytes(d.get(p..p + 4)?.try_into().ok()?) as usize)
}
fn empty(d: &[u8]) -> bool {
    d.iter().all(|b| *b == 0)
}

impl Table {
    /// How well a row's value types fit. None means it can't be from here.
    fn score(&self, types: &[u64]) -> Option<i64> {
        let n = self.cols.len();
        if types.len() > n || types.len() + 6 < n || types.len() < n.min(2) {
            return None;
        }
        let mut s = 0;
        for (i, &k) in types.iter().enumerate() {
            let (want, full) = self.cols[i];
            let own = Some(i) == self.alias;
            s += match k {
                0 if full && !own => return None,
                0 => 2 * own as i64,
                _ if own => return None,
                1..=6 | 8 | 9 => match want {
                    b't' => return None,
                    b'i' | b'n' => 2,
                    b'r' => 1,
                    _ => 0,
                },
                7 => match want {
                    b'i' | b't' => return None,
                    b'r' => 2,
                    _ => 0,
                },
                _ if k % 2 == 1 => match want {
                    b'i' | b'r' => return None,
                    b't' => 2,
                    _ => 0,
                },
                _ => match want {
                    b'i' | b'r' | b't' => return None,
                    _ => 2,
                },
            };
        }
        Some(s - 2 * (n - types.len()) as i64)
    }

    fn fits(&self, types: &[u64], of: usize) -> Option<i64> {
        self.score(types).filter(|s| *s as f64 >= of as f64 * 0.6)
    }
}

struct Digger<'a> {
    d: &'a [u8],
    size: usize,
    usable: usize,
    enc: u8, // 0 is UTF-8, 1 UTF-16 the one way round and 2 the other
    tables: Vec<Table>,
    owner: HashMap<usize, usize>,
    order: Vec<usize>,
    seen: HashSet<Vec<u8>>,
    found: Vec<Found>,
    scanned: usize,
    wiped: usize,
    free: usize,
}

impl Digger<'_> {
    fn pages(&self) -> usize {
        self.d.len() / self.size
    }

    fn page(&self, n: usize) -> &[u8] {
        &self.d[(n - 1) * self.size..n * self.size]
    }

    fn claim(&mut self, table: usize) -> Option<()> {
        let mut todo = vec![self.tables[table].root];
        while let Some(n) = todo.pop() {
            if n == 0 || n > self.pages() || self.owner.contains_key(&n) {
                continue;
            }
            self.owner.insert(n, table);
            self.order.push(n);
            let (p, h) = (self.page(n), if n == 1 { 100 } else { 0 });
            if p.len() > h + 12 && p[h] == 5 {
                todo.push(be32(p, h + 8)?);
                for i in 0..be16(p, h + 3)?.min((p.len() - h - 12) / 2) {
                    let c = be16(p, h + 12 + 2 * i)?;
                    if c + 4 <= p.len() {
                        todo.push(be32(p, c)?);
                    }
                }
            }
        }
        Some(())
    }

    /// Unused pages, and whether each is a list of others.
    fn freelist(&self) -> Option<Vec<(usize, bool)>> {
        let (mut trunk, mut seen, mut out) = (be32(self.d, 32)?, HashSet::new(), vec![]);
        while trunk > 0 && trunk <= self.pages() && seen.insert(trunk) {
            out.push((trunk, true));
            let p = self.page(trunk);
            for i in 0..be32(p, 4)?.min(self.size / 4 - 2) {
                let x = be32(p, 8 + 4 * i)?;
                if x > 0 && x <= self.pages() && seen.insert(x) {
                    out.push((x, false));
                }
            }
            trunk = be32(p, 0)?;
        }
        Some(out)
    }

    fn types(&self, d: &[u8], mut p: usize, end: usize) -> Option<Vec<u64>> {
        let mut out = Vec::new();
        while p < end {
            let (k, next) = varint(d, p)?;
            if k == 10 || k == 11 || width(k) > 1 << 24 {
                return None;
            }
            out.push(k);
            p = next;
        }
        (p == end).then_some(out)
    }

    fn words(&self, raw: &[u8], cut: bool) -> Option<String> {
        if self.enc == 0 {
            return if cut { Some(raw.utf8_chunks().map(|c| c.valid()).collect()) } else { std::str::from_utf8(raw).ok().map(Into::into) };
        }
        if raw.len() % 2 == 1 && !cut {
            return None;
        }
        let units = raw.chunks_exact(2).map(|b| if self.enc == 1 { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) });
        if cut { Some(char::decode_utf16(units).flatten().collect()) } else { char::decode_utf16(units).collect::<Result<_, _>>().ok() }
    }

    /// The values of a row, and whether its end is missing.
    fn values(&self, d: &[u8], mut p: usize, types: &[u64], limit: usize) -> Option<(Vec<Value>, bool)> {
        let (mut out, mut short, limit) = (Vec::with_capacity(types.len()), false, limit.min(d.len()));
        for &k in types {
            let n = width(k) as usize;
            let raw = &d[p.min(limit)..(p + n).min(limit).max(p.min(limit))];
            if raw.len() < n {
                short = true;
                if k < 12 || raw.is_empty() {
                    out.push(Value::Null);
                    continue;
                }
                let raw = if self.enc == 0 { raw } else { &raw[..raw.len() / 2 * 2] };
                out.push(if k % 2 == 1 { Value::Text(self.words(raw, true)?) } else { Value::Blob(raw.to_vec()) });
                p = limit;
                continue;
            }
            out.push(match k {
                0 => Value::Null,
                8 | 9 => Value::Int(k as i128 - 8),
                1..=6 => Value::Int(raw.iter().fold(if raw[0] & 0x80 != 0 { -1 } else { 0 }, |v, b| v << 8 | *b as i128)),
                7 => Value::Real(f64::from_be_bytes(raw.try_into().ok()?)),
                _ if k % 2 == 1 => {
                    let s = self.words(raw, false)?;
                    let (all, odd) = s.chars().fold((0, 0), |(a, o), c| (a + 1, o + (c < ' ' && !matches!(c, '\r' | '\n' | '\t')) as usize));
                    if odd > all / 20 {
                        return None;
                    }
                    Value::Text(s)
                }
                _ => Value::Blob(raw.to_vec()),
            });
            p += n;
        }
        Some((out, short))
    }

    /// How much of a long row is kept in this page; the rest is in overflow pages.
    fn local(&self, total: u64) -> usize {
        let (total, usable) = (total as i64, self.usable as i64);
        let most = usable - 35;
        if total <= most {
            return total as usize;
        }
        let least = (usable - 12) * 32 / 255 - 23;
        let k = least + (total - least).rem_euclid(usable - 4);
        (if k <= most { k } else { least }) as usize
    }

    /// A complete row at p: its number, types, values, whether it's cut off, and where it ends.
    fn row(&self, d: &[u8], p: usize, hi: usize, long: u64) -> Option<(u64, Vec<u64>, Vec<Value>, bool, usize)> {
        let (total, q) = varint(d, p)?;
        let (number, r) = varint(d, q)?;
        if r >= hi || total > long {
            return None;
        }
        let (head, s) = varint(d, r)?;
        let body = r + head as usize;
        if !(3..=TYPES as u64).contains(&head) || head > total || body > hi {
            return None;
        }
        let types = self.types(d, s, body)?;
        if types.iter().all(|k| *k == 0) || head + widths(&types) != total {
            return None;
        }
        let end = (r + self.local(total)).min(hi);
        let (vals, cut) = self.values(d, body, &types, end)?;
        Some((number, types, vals, cut, end))
    }

    /// Try to read a complete row at every position.
    fn carve(&mut self, d: &[u8], lo: usize, hi: usize, owner: Option<usize>, place: u8, base: usize) {
        self.scanned += hi.saturating_sub(lo);
        let mut p = lo;
        while p + 4 < hi.min(d.len()) {
            if d[p] >= 4 {
                if let Some((number, types, vals, cut, end)) = self.row(d, p, hi, 1 << 26) {
                    if self.put(owner, &types, vals, Some(number), place, base + p, cut) {
                        p = end.max(p + 1);
                        continue;
                    }
                }
            }
            p += 1;
        }
    }

    /// The first four bytes of a freed row get overwritten. Rebuild them from what the table looks like.
    fn headless(&mut self, d: &[u8], at: usize, n: usize, owner: Option<usize>, place: u8, base: usize) -> usize {
        let mut best: Option<(i64, usize, Vec<u64>, Vec<Value>, bool, usize)> = None;
        for ti in owner.map_or(0..self.tables.len(), |o| o..o + 1) {
            let t = &self.tables[ti];
            for before in 2..7 {
                let h = at + before;
                let Some((head, types)) = (if before >= 4 { self.behind(d, h, at + n) } else { self.without(t, d, at, before, n) }) else { continue };
                if types.iter().all(|k| *k == 0) {
                    continue;
                }
                let total = head as u64 + widths(&types);
                if before as u64 + total > n as u64 || total > 127 && before == 2 {
                    continue;
                }
                let Some(mut s) = t.fits(&types, t.cols.len()) else { continue };
                let Some((vals, cut)) = self.values(d, h + head, &types, at + n) else { continue };
                if !vals.iter().any(|v| match v {
                    Value::Text(s) => s.chars().count() > 2,
                    Value::Int(i) => i.abs() > 255,
                    _ => false,
                }) {
                    continue;
                }
                let used = before + total as usize;
                s += 3 * (used == n) as i64;
                if best.as_ref().is_none_or(|b| s > b.0) {
                    best = Some((s, ti, types, vals, cut, used));
                }
            }
        }
        let Some((_, t, types, vals, cut, used)) = best else { return 0 };
        self.put(Some(t), &types, vals, None, place, base + at, cut);
        used
    }

    /// The header is still there.
    fn behind(&self, d: &[u8], h: usize, end: usize) -> Option<(usize, Vec<u64>)> {
        let (head, p) = varint(d, h)?;
        if !(2..=TYPES as u64).contains(&head) || h + head as usize > end {
            return None;
        }
        Some((head as usize, self.types(d, p, h + head as usize)?))
    }

    /// The header's length is gone, and maybe the first type.
    fn without(&self, t: &Table, d: &[u8], at: usize, before: usize, n: usize) -> Option<(usize, Vec<u64>)> {
        let (lost, mut p) = (3 - before, at + 4);
        if lost > 0 && t.alias != Some(0) {
            return None;
        }
        let mut types = vec![0; lost];
        for _ in lost..t.cols.len() {
            let (k, next) = varint(d, p)?;
            if k == 10 || k == 11 || next > at + n {
                return None;
            }
            types.push(k);
            p = next;
        }
        Some((p - at - before, types))
    }

    #[allow(clippy::too_many_arguments)]
    fn put(&mut self, owner: Option<usize>, types: &[u64], mut vals: Vec<Value>, row: Option<u64>, place: u8, at: usize, cut: bool) -> bool {
        let table = match owner {
            Some(o) => {
                if self.tables[o].score(types).is_none() {
                    return false;
                }
                owner
            }
            None => {
                let best = self.tables.iter().enumerate().filter_map(|(i, t)| Some((t.fits(types, types.len())?, std::cmp::Reverse(i)))).max();
                if best.is_none() && (types.len() < 3 || !vals.iter().any(|v| matches!(v, Value::Text(s) if s.chars().count() >= 4))) {
                    return false;
                }
                best.map(|b| b.1 .0)
            }
        };
        if let (Some(row), Some(i)) = (row, table.and_then(|t| self.tables[t].alias)) {
            if let Some(v) = vals.get_mut(i) {
                *v = Value::Int(row as i128);
            }
        }
        let mut key = format!("{table:?} {row:?} ").into_bytes();
        write(&mut key, &vals);
        if self.seen.insert(key) {
            self.found.push(Found { table, row, vals, place, at, cut });
        }
        true
    }

    fn leaf(&mut self, d: &[u8], n: usize, owner: Option<usize>, place: u8, base: usize, live: bool) -> Option<()> {
        let h = if n == 1 { 100 } else { 0 };
        if d.len() < h + 8 || d[h] != 13 {
            return Some(());
        }
        let (mut block, cells, start) = (be16(d, h + 1)?, be16(d, h + 3)?, be16(d, h + 5)?);
        let (start, gap) = (if start == 0 { 65536 } else { start }, h + 8 + 2 * cells);
        if !live {
            for i in 0..cells.min((d.len() - h - 8) / 2) {
                let c = be16(d, h + 8 + 2 * i)?;
                if c < self.usable {
                    if let Some((number, types, vals, cut, _)) = self.one(d, c) {
                        self.put(owner, &types, vals, Some(number), place, base + c, cut);
                    }
                }
            }
        }
        if gap < start && start <= self.usable && !empty(&d[gap..start]) {
            self.carve(d, gap, start, owner, place, base);
        }
        let mut hops = 0;
        while block > 0 && block + 4 <= self.usable && hops < 2000 {
            let (next, size) = (be16(d, block)?, be16(d, block + 2)?);
            if size < 4 || block + size > self.usable {
                break;
            }
            if empty(&d[block + 4..block + size]) {
                self.wiped += size;
            } else {
                let (mut at, end) = (block, block + size);
                while at + 6 < end {
                    let used = self.headless(d, at, end - at, owner, place, base);
                    if used == 0 {
                        break;
                    }
                    at += used;
                }
                self.carve(d, at + if at == block { 4 } else { 0 }, end, owner, place, base);
            }
            self.free += size;
            hops += 1;
            if next > 0 && next <= block {
                break;
            }
            block = next;
        }
        Some(())
    }

    /// A row the page itself points at.
    fn one(&self, d: &[u8], c: usize) -> Option<(u64, Vec<u64>, Vec<Value>, bool, usize)> {
        let (total, q) = varint(d, c)?;
        let (number, r) = varint(d, q)?;
        let (head, s) = varint(d, r)?;
        if head > total || head > self.usable as u64 || r + head as usize > self.usable {
            return None;
        }
        let types = self.types(d, s, r + head as usize)?;
        if types.is_empty() || head + widths(&types) != total {
            return None;
        }
        let end = (r + self.local(total)).min(self.usable);
        let (vals, cut) = self.values(d, r + head as usize, &types, end)?;
        Some((number, types, vals, cut, end))
    }

    fn run(&mut self, wal: &[u8], most: usize, p: &Progress) -> Option<()> {
        let d = self.d;
        for t in 0..self.tables.len() {
            self.claim(t)?;
        }
        for (n, trunk) in self.freelist()? {
            if self.scanned > most || p.stopped() {
                break;
            }
            let (base, size) = ((n - 1) * self.size, self.size);
            let page = &d[base..base + size];
            self.free += size;
            if empty(&page[if trunk { 8 } else { 0 }..]) {
                self.wiped += size;
                continue;
            }
            let lo = if trunk { 8 + 4 * be32(page, 4)?.min(size / 4 - 2) } else { 0 };
            self.carve(page, lo.min(self.usable), self.usable, None, 0, base);
        }
        let order = std::mem::take(&mut self.order);
        p.total.store(order.len() as u64, std::sync::atomic::Ordering::Relaxed);
        for n in order {
            if self.scanned > most || p.stopped() {
                break;
            }
            p.done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let base = (n - 1) * self.size;
            self.leaf(&d[base..base + self.size], n, Some(self.owner[&n]), 1, base, true)?;
        }
        if wal.len() > 32 && (wal.starts_with(b"\x37\x7f\x06\x82") || wal.starts_with(b"\x37\x7f\x06\x83")) {
            let mut p = 32;
            while p + 24 + self.size <= wal.len() && self.scanned <= most {
                let n = be32(wal, p)?;
                self.leaf(&wal[p + 24..p + 24 + self.size], n, self.owner.get(&n).copied(), 2, p + 24, false)?;
                p += 24 + self.size;
            }
        }
        Some(())
    }
}

/// [null, 5, 1.5, "text", ["bytes in hex"]]
fn write(out: &mut Vec<u8>, vals: &[Value]) {
    out.push(b'[');
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        match v {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Int(x) => out.extend_from_slice(x.to_string().as_bytes()),
            Value::Real(x) => out.extend_from_slice(match decimal(*x).as_str() {
                "nan" => "NaN", // the way Python's JSON has them
                "inf" => "Infinity",
                "-inf" => "-Infinity",
                s => s,
            }.as_bytes()),
            Value::Text(s) => json::text(out, s.as_bytes()),
            Value::Blob(b) => {
                out.extend_from_slice(b"[\"");
                for x in b {
                    out.extend_from_slice(&[b"0123456789abcdef"[(x >> 4) as usize], b"0123456789abcdef"[(x & 15) as usize]]);
                }
                out.extend_from_slice(b"\"]");
            }
        }
    }
    out.push(b']');
}

/// tables: one on every line, "first page, column with the row's number or -1, columns", where a column is its sort and 1 when it can't be empty.
/// Gives [scanned, free, wiped, [[table or null, row or null, where, position, cut off, [values]]]].
pub fn dig(d: &[u8], wal: &[u8], tables: &str, most: usize, p: &Progress) -> Option<Vec<u8>> {
    let size = match be16(d, 16)? {
        1 => 65536,
        n => n,
    };
    let usable = size.checked_sub(*d.get(20)? as usize)?;
    if size < 512 || usable < 480 {
        return None;
    }
    let tables = tables.lines().map(|l| {
        let mut x = l.split(',');
        let (root, alias) = (x.next()?.parse().ok()?, x.next()?.parse::<i64>().ok()?);
        Some(Table { root, alias: usize::try_from(alias).ok(), cols: x.next()?.as_bytes().chunks_exact(2).map(|c| (c[0], c[1] == b'1')).collect() })
    }).collect::<Option<Vec<_>>>()?;
    let enc = match be32(d, 56)? { 2 => 1, 3 => 2, _ => 0 };
    let mut g = Digger { d, size, usable, enc, tables, owner: HashMap::new(), order: vec![], seen: HashSet::new(), found: vec![], scanned: 0, wiped: 0, free: 0 };
    g.run(wal, most, p)?;
    let mut out = format!("[{},{},{},[", g.scanned, g.free, g.wiped).into_bytes();
    for (i, f) in g.found.iter().enumerate() {
        out.extend_from_slice(if i > 0 { b",[" } else { b"[" });
        json::number(&mut out, f.table.map(|t| t as i64));
        out.extend_from_slice(format!(",{},{},{},{},", f.row.map_or("null".into(), |r| r.to_string()), f.place, f.at, f.cut as u8).as_bytes());
        write(&mut out, &f.vals);
        out.push(b']');
    }
    out.extend_from_slice(b"]]");
    Some(out)
}
