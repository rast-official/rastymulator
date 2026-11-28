//! Minimal PE32 / PE32+ parser: headers, sections, exports, imports, relocations, TLS.
use std::collections::HashMap;

pub struct Section { pub name: String, pub va: u32, pub vsize: u32, pub raw_off: u32, pub raw_size: u32, pub chars: u32 }

pub struct Pe {
    pub data: Vec<u8>,
    pub is64: bool,
    pub machine: u16,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry: u32,
    pub characteristics: u16,
    pub sections: Vec<Section>,
    pub dirs: Vec<(u32, u32)>,
}

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_RELOC: usize = 5;
pub const DIR_TLS: usize = 9;
pub const DIR_CLR: usize = 14;

pub fn u16_at(b: &[u8], o: usize) -> u16 { b.get(o..o + 2).map_or(0, |x| u16::from_le_bytes(x.try_into().unwrap())) }
pub fn u32_at(b: &[u8], o: usize) -> u32 { b.get(o..o + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap())) }
pub fn u64_at(b: &[u8], o: usize) -> u64 { b.get(o..o + 8).map_or(0, |x| u64::from_le_bytes(x.try_into().unwrap())) }
pub fn cstr_at(b: &[u8], o: usize) -> String {
    let s = b.get(o..).unwrap_or(&[]);
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..n]).into_owned()
}

impl Pe {
    pub fn parse(data: Vec<u8>) -> Result<Pe, String> {
        if u16_at(&data, 0) != 0x5a4d { return Err("no MZ".into()); }
        let nt = u32_at(&data, 0x3c) as usize;
        if u32_at(&data, nt) != 0x4550 {
            let sig = u16_at(&data, nt);
            return Err(match sig { 0x454e => "16-bit NE executable (Windows 3.x), not a PE".into(), 0x454c | 0x584c => "LE/LX VxD or OS/2 executable, not a PE".into(), _ => "MS-DOS executable (no PE header)".into() });
        }
        let machine = u16_at(&data, nt + 4);
        let nsec = u16_at(&data, nt + 6) as usize;
        let characteristics = u16_at(&data, nt + 0x16);
        let opt_size = u16_at(&data, nt + 0x14) as usize;
        let opt = nt + 0x18;
        let is64 = u16_at(&data, opt) == 0x20b;
        let (image_base, dir_off) = if is64 { (u64_at(&data, opt + 0x18), opt + 0x70) } else { (u32_at(&data, opt + 0x1c) as u64, opt + 0x60) };
        let ndirs = (u32_at(&data, dir_off - 4) as usize).min(16);
        let dirs = (0..16).map(|i| if i < ndirs { (u32_at(&data, dir_off + i * 8), u32_at(&data, dir_off + i * 8 + 4)) } else { (0, 0) }).collect();
        let sec0 = opt + opt_size;
        let sections = (0..nsec).map(|i| {
            let s = sec0 + i * 40;
            Section {
                name: cstr_at(&data[s..s + 8].iter().copied().chain([0]).collect::<Vec<_>>(), 0),
                vsize: u32_at(&data, s + 8), va: u32_at(&data, s + 12),
                raw_size: u32_at(&data, s + 16), raw_off: u32_at(&data, s + 20), chars: u32_at(&data, s + 36),
            }
        }).collect();
        Ok(Pe {
            is64, machine, image_base, characteristics, sections, dirs,
            entry: u32_at(&data, opt + 0x10),
            size_of_image: u32_at(&data, opt + 0x38),
            size_of_headers: u32_at(&data, opt + 0x3c),
            data,
        })
    }

    /// Image as laid out in memory (SizeOfImage bytes).
    pub fn image(&self) -> Vec<u8> {
        let mut img = vec![0u8; self.size_of_image as usize];
        self.fill(&mut img);
        img
    }
    /// Lay the headers and sections out at their RVAs in `img` (zeroed, SizeOfImage long or less).
    pub fn fill(&self, img: &mut [u8]) {
        let h = (self.size_of_headers as usize).min(self.data.len()).min(img.len());
        img[..h].copy_from_slice(&self.data[..h]);
        for s in &self.sections {
            let n = (s.raw_size as usize).min(self.data.len().saturating_sub(s.raw_off as usize));
            let n = n.min(if s.vsize != 0 { s.vsize as usize } else { n }).min(img.len().saturating_sub(s.va as usize));
            let off = s.raw_off as usize & !0x1ff;
            if n > 0 && off + n <= self.data.len() { img[s.va as usize..s.va as usize + n].copy_from_slice(&self.data[off..off + n]); }
        }
    }
}

pub struct Export { pub name: Option<String>, pub ordinal: u32, pub rva: u32, pub forwarder: Option<String> }

pub fn exports(img: &[u8], dir: (u32, u32)) -> Vec<Export> {
    let (d, dsz) = (dir.0 as usize, dir.1 as usize);
    if d == 0 || d >= img.len() { return vec![]; }
    let base = u32_at(img, d + 0x10);
    let nfun = u32_at(img, d + 0x14) as usize;
    let nnames = u32_at(img, d + 0x18) as usize;
    let (af, an, ao) = (u32_at(img, d + 0x1c) as usize, u32_at(img, d + 0x20) as usize, u32_at(img, d + 0x24) as usize);
    let mut names: HashMap<usize, String> = HashMap::new();
    for i in 0..nnames.min(0x10000) {
        let idx = u16_at(img, ao + i * 2) as usize;
        names.entry(idx).or_insert_with(|| cstr_at(img, u32_at(img, an + i * 4) as usize));
    }
    let mut out = vec![];
    for i in 0..nfun.min(0x10000) {
        let rva = u32_at(img, af + i * 4);
        if rva == 0 { continue; }
        let fwd = (rva as usize >= d && (rva as usize) < d + dsz).then(|| cstr_at(img, rva as usize));
        out.push(Export { name: names.remove(&i), ordinal: base + i as u32, rva, forwarder: fwd });
    }
    out
}

pub enum ImportBy { Name(String), Ordinal(u16) }
pub struct Import { pub dll: String, pub entries: Vec<(u32, ImportBy)> }

pub fn imports(img: &[u8], dir: (u32, u32), is64: bool) -> Vec<Import> {
    import_list(img, dir.0 as usize, is64, 20, |d| (u32_at(img, d) as usize, u32_at(img, d + 12) as usize, u32_at(img, d + 16) as usize))
}

/// Delay-load directory (DIR 13): {Attributes, DllName, hModule, IAT, INT, ...}, 32 bytes each.
/// shortcut: only RVA-based descriptors (Attributes bit 0, every VC++ 7+ linker); old VA ones skipped.
pub fn delay_imports(img: &[u8], dir: (u32, u32), is64: bool) -> Vec<Import> {
    import_list(img, dir.0 as usize, is64, 32, |d| if u32_at(img, d) & 1 == 0 && u32_at(img, d + 4) != 0 { (0, 0, 0) } else { (u32_at(img, d + 16) as usize, u32_at(img, d + 4) as usize, u32_at(img, d + 12) as usize) })
}

fn import_list(img: &[u8], mut d: usize, is64: bool, step: usize, desc: impl Fn(usize) -> (usize, usize, usize)) -> Vec<Import> {
    let ts = if is64 { 8 } else { 4 };
    let mut out = vec![];
    if d == 0 { return out; }
    loop {
        if d + step > img.len() { break; }
        let (ilt, name, iat) = desc(d);
        if name == 0 || iat == 0 { break; }
        let src = if ilt != 0 { ilt } else { iat };
        let mut entries = vec![];
        for i in 0.. {
            let v = if is64 { u64_at(img, src + i * ts) } else { u32_at(img, src + i * ts) as u64 };
            if v == 0 { break; }
            let by = if v >> (ts * 8 - 1) != 0 { ImportBy::Ordinal(v as u16) } else { ImportBy::Name(cstr_at(img, (v as u32 as usize) + 2)) };
            entries.push(((iat + i * ts) as u32, by));
        }
        out.push(Import { dll: cstr_at(img, name), entries });
        d += step;
    }
    out
}

pub fn relocate(img: &mut [u8], dir: (u32, u32), delta: u64) {
    let (mut p, end) = (dir.0 as usize, (dir.0 + dir.1) as usize);
    if delta == 0 || p == 0 { return; }
    while p + 8 <= end {
        let (page, size) = (u32_at(img, p) as usize, u32_at(img, p + 4) as usize);
        if size < 8 { break; }
        for i in 0..(size - 8) / 2 {
            let e = u16_at(img, p + 8 + i * 2);
            let at = page + (e & 0xfff) as usize;
            match e >> 12 {
                10 if at + 8 <= img.len() => { let v = u64_at(img, at).wrapping_add(delta); img[at..at + 8].copy_from_slice(&v.to_le_bytes()); }
                3 if at + 4 <= img.len() => { let v = u32_at(img, at).wrapping_add(delta as u32); img[at..at + 4].copy_from_slice(&v.to_le_bytes()); }
                _ => {}
            }
        }
        p += size;
    }
}

/// TLS directory: (raw data start VA, end VA, index VA, SizeOfZeroFill); None without one.
pub fn tls_dir(img: &[u8], dir: (u32, u32), x86: bool) -> Option<(u64, u64, u64, u32)> {
    let d = dir.0 as usize;
    if d == 0 { return None; }
    Some(if x86 { (u32_at(img, d) as u64, u32_at(img, d + 4) as u64, u32_at(img, d + 8) as u64, u32_at(img, d + 16)) }
        else { (u64_at(img, d), u64_at(img, d + 8), u64_at(img, d + 16), u32_at(img, d + 32)) })
}
