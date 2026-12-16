//! Microsoft's Xpress Huffman decompression (MS-XCA 2.2), used for Prefetch since Windows 10.
const ROOM: usize = 64 << 20;

struct Bits<'a> {
    d: &'a [u8],
    p: usize,
    window: u32,
    spare: i32,
}

impl Bits<'_> {
    fn u16(&self, p: usize) -> u32 {
        self.d.get(p..p + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32)
    }
    fn skip(&mut self, n: u32) {
        self.window = if n < 32 { self.window << n } else { 0 };
        self.spare -= n as i32;
        if self.spare < 0 {
            self.window |= self.u16(self.p) << -self.spare;
            self.p += 2;
            self.spare += 16;
        }
    }
}

pub fn unpack(d: &[u8], size: usize) -> Option<Vec<u8>> {
    if size > ROOM {
        return None;
    }
    let (mut out, mut p) = (Vec::with_capacity(size), 0);
    let mut table = vec![(0u16, 0u8); 32768];
    while out.len() < size {
        let lens: Vec<u8> = d.get(p..p + 256)?.iter().flat_map(|b| [b & 15, b >> 4]).collect();
        p += 256;
        let mut codes: Vec<(u8, u16)> = lens.iter().enumerate().filter(|x| *x.1 > 0).map(|(sym, bits)| (*bits, sym as u16)).collect();
        codes.sort_unstable();
        let mut at = 0;
        for (bits, sym) in codes {
            let end = (at + (1 << (15 - bits))).min(table.len()); // a damaged file can have too many
            table[at..end].fill((sym, bits));
            at = end;
        }
        table[at..].fill((0, 15));
        let mut b = Bits { d, p, window: 0, spare: 16 };
        b.window = b.u16(p) << 16 | b.u16(p + 2);
        b.p += 4;
        let end = size.min(out.len() + 65536);
        while out.len() < end {
            let (sym, bits) = table[(b.window >> 17) as usize];
            b.skip(bits as u32);
            if sym < 256 {
                out.push(sym as u8);
                continue;
            }
            let (mut length, more) = ((sym & 15) as usize, (sym - 256 >> 4) as u32);
            if length == 15 {
                length = *d.get(b.p)? as usize;
                b.p += 1;
                if length == 255 {
                    length = b.u16(b.p) as usize;
                    b.p += 2;
                } else {
                    length += 15;
                }
            }
            length += 3;
            let dist = (if more > 0 { b.window >> (32 - more) } else { 0 }) as usize + (1 << more);
            b.skip(more);
            let start = out.len().checked_sub(dist)?;
            if dist >= length {
                out.extend_from_within(start..start + length);
            } else {
                for i in start..start + length {
                    out.push(out[i]); // it repeats what it's just writing
                }
            }
        }
        p = b.p;
    }
    out.truncate(size);
    Some(out)
}
