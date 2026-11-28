//! Sandbox address space: one reservation holding the control area and the 4 GiB guest space.
use windows_sys::Win32::System::Memory::*;

pub const GUEST_SIZE: u64 = 1 << 32;
pub const PAGE: u64 = 0x1000;
/// Reservation starts this far below `rmem`, and extends this far past the guest space (guard).
pub const GUARD: u64 = 0x40_0000;
/// Control area (CTX + xsave area + indirect table), relative to rmem. Unreachable from guest
/// accesses, which stay within [rmem - 0x10008, rmem + 4 GiB + 0x10000).
pub const CTX_OFF: i64 = -0x20_0000;
pub const XSAVE_OFF: i64 = CTX_OFF + 0x1000;
pub const TABLE_OFF: i64 = -0x18_0000;
pub const TABLE_LEN: usize = 0x1_0000;
const CONTROL_LEN: u64 = 0x10_0000;
/// Direct-link slots (u64 each, 8-aligned so the watchdog thread's unlink stores are atomic):
/// the bottom of the reservation, below the control area, reached as [r15 + SLOTS_OFF + 8*i].
pub const SLOTS_OFF: i64 = -(GUARD as i64);
pub const SLOTS_LEN: usize = ((CTX_OFF - SLOTS_OFF) / 8) as usize;

pub const P_R: u8 = 1;
pub const P_W: u8 = 2;
pub const P_X: u8 = 4;

pub struct Sandbox {
    pub rmem: u64,
    /// Guest permission per 4 KiB page (0 = unmapped).
    pub perm: Vec<u8>,
    /// Pages holding translated code: written only after a fault (self-modifying code).
    pub code: Vec<bool>,
}

/// Not in windows-sys 0.59.
const MEM_WRITE_WATCH: VIRTUAL_ALLOCATION_TYPE = 0x0020_0000;

fn host_prot(p: u8, code: bool) -> u32 {
    match (p & (P_R | P_W) != 0, p & P_W != 0 && !code) {
        (false, _) => PAGE_NOACCESS,
        (true, true) => PAGE_READWRITE,
        (true, false) => PAGE_READONLY,
    }
}

impl Sandbox {
    pub fn new() -> Option<Sandbox> {
        let total = GUEST_SIZE + 2 * GUARD;
        // Find a 4 GiB aligned spot: over-reserve, release, re-reserve at the aligned address.
        for _ in 0..16 {
            unsafe {
                let p = VirtualAlloc(std::ptr::null(), (total + GUEST_SIZE) as usize, MEM_RESERVE, PAGE_NOACCESS) as u64;
                if p == 0 { return None; }
                VirtualFree(p as _, 0, MEM_RELEASE);
                let rmem = (p + GUARD + GUEST_SIZE - 1) & !(GUEST_SIZE - 1);
                // Write watch: `written` lets whole-memory scans skip pages nobody ever wrote (still zero).
                let base = VirtualAlloc((rmem - GUARD) as _, total as usize, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS) as u64;
                if base == 0 { continue; }
                let (lo, ctl) = ((rmem as i64 + SLOTS_OFF) as u64, (rmem as i64 + CTX_OFF) as u64);
                if VirtualAlloc(lo as _, (ctl + CONTROL_LEN - lo) as usize, MEM_COMMIT, PAGE_READWRITE).is_null() { return None; }
                let n = (GUEST_SIZE / PAGE) as usize;
                return Some(Sandbox { rmem, perm: vec![0; n], code: vec![false; n] });
            }
        }
        None
    }

    pub fn ctl(&self, off: i64) -> u64 { (self.rmem as i64 + off) as u64 }

    fn pages(addr: u64, size: u64) -> std::ops::Range<usize> {
        (addr / PAGE) as usize..((addr + size + PAGE - 1) / PAGE) as usize
    }

    /// Guest addresses are taken modulo 4 GiB (translated accesses truncate the same way), so a
    /// mapping at 0x1_4000_0000 lives at sandbox offset 0x4000_0000. The caller keeps mappings
    /// from colliding modulo 4 GiB.
    pub fn fold(addr: u64, size: u64) -> Option<u64> {
        let a = addr & (GUEST_SIZE - 1);
        a.checked_add(size).is_some_and(|e| e <= GUEST_SIZE).then_some(a)
    }

    /// New mapping (commit, zero-filled). Fails if any page is already mapped.
    pub fn map(&mut self, addr: u64, size: u64, p: u8) -> bool {
        let Some(a) = Self::fold(addr, size) else { return false };
        if a & (PAGE - 1) != 0 || size == 0 || Self::pages(a, size).any(|pg| self.perm[pg] != 0) { return false; }
        self.set_perm(a, size, p)
    }
    /// Change the permission of mapped pages.
    pub fn protect(&mut self, addr: u64, size: u64, p: u8) -> bool {
        let Some(a) = Self::fold(addr, size) else { return false };
        if size == 0 || !Self::pages(a, size).all(|pg| self.perm[pg] != 0) { return false; }
        self.set_perm(a & !(PAGE - 1), size + (a & (PAGE - 1)), p)
    }
    /// One VirtualAlloc/VirtualProtect per run of pages with the same state (big reservations
    /// like the CLR's 384 MB heap would otherwise cost two syscalls per page).
    fn set_perm(&mut self, addr: u64, size: u64, p: u8) -> bool {
        let r = Self::pages(addr, size);
        let prot = |s: &Self, pg: usize| if p & 7 == 0 { PAGE_NOACCESS } else { host_prot(p | P_R, s.code[pg]) };
        let mut pg = r.start;
        while pg < r.end {
            let (commit, pr) = (self.perm[pg] == 0, prot(self, pg));
            let mut end = pg + 1;
            while end < r.end && (self.perm[end] == 0) == commit && prot(self, end) == pr { end += 1; }
            let (h, len) = ((self.rmem + pg as u64 * PAGE) as _, (end - pg) * PAGE as usize);
            unsafe {
                if commit { if VirtualAlloc(h, len, MEM_COMMIT, pr).is_null() { return false; } }
                else { let mut old = 0; VirtualProtect(h, len, pr, &mut old); }
            }
            for q in pg..end { self.perm[q] = p | 0x80; } // 0x80 = committed
            pg = end;
        }
        true
    }

    pub fn unmap(&mut self, addr: u64, size: u64) {
        let addr = addr & (GUEST_SIZE - 1);
        let r = Self::pages(addr, size.min(GUEST_SIZE.saturating_sub(addr)));
        let mut pg = r.start;
        while pg < r.end {
            if self.perm[pg] == 0 { pg += 1; continue; }
            let mut end = pg + 1;
            while end < r.end && self.perm[end] != 0 { end += 1; }
            unsafe { VirtualFree((self.rmem + pg as u64 * PAGE) as _, (end - pg) * PAGE as usize, MEM_DECOMMIT); }
            for q in pg..end { self.perm[q] = 0; self.code[q] = false; }
            pg = end;
        }
    }

    pub fn perm_at(&self, addr: u64) -> u8 { self.perm[((addr & (GUEST_SIZE - 1)) / PAGE) as usize] & 7 }
    pub fn mapped(&self, addr: u64) -> bool { self.perm[((addr & (GUEST_SIZE - 1)) / PAGE) as usize] != 0 }

    /// Host-side access, ignoring guest permissions (the emulator itself may touch any mapped page).
    pub fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        self.view(addr, out.len() as u64, |d| out.copy_from_slice(d))
    }
    /// Call `f(guest address, length)` for each run of pages in [addr, addr + n) that guest or host
    /// ever wrote; the other pages are still zero. If write watch is unavailable: one call, whole range.
    pub fn written(&self, addr: u64, n: u64, mut f: impl FnMut(u64, u64)) {
        let Some(a) = Self::fold(addr, n) else { return };
        let (start, end) = (a & !(PAGE - 1), (a + n + PAGE - 1) & !(PAGE - 1));
        let mut emit = |s: u64, e: u64| { let (s, e) = (s.max(a), e.min(a + n)); if s < e { f(addr - a + s, e - s); } };
        let mut pages = vec![std::ptr::null_mut(); 4096];
        let (mut at, mut run): (u64, Option<(u64, u64)>) = (start, None);
        while at < end {
            let (mut cnt, mut gran) = (pages.len(), 0u32);
            if unsafe { GetWriteWatch(0, (self.rmem + at) as _, (end - at) as usize, pages.as_mut_ptr(), &mut cnt, &mut gran) } != 0 { emit(a, a + n); return; }
            for &p in &pages[..cnt] {
                let g = p as u64 - self.rmem;
                run = match run { Some((s, e)) if e == g => Some((s, g + PAGE)), Some((s, e)) => { emit(s, e); Some((g, g + PAGE)) } None => Some((g, g + PAGE)) };
            }
            if cnt < pages.len() { break; }
            at = pages[cnt - 1] as u64 - self.rmem + PAGE;
        }
        if let Some((s, e)) = run { emit(s, e); }
    }
    /// Run `f` on guest memory [addr, addr + n) in place (no copy), NOACCESS pages unlocked meanwhile.
    pub fn view(&self, addr: u64, n: u64, f: impl FnOnce(&[u8])) -> bool {
        if n == 0 { f(&[]); return true; }
        let Some(addr) = Self::fold(addr, n) else { return false };
        if addr.checked_add(n).is_none_or(|e| e > GUEST_SIZE) || !Self::pages(addr, n).all(|p| self.perm[p] != 0) { return false; }
        // Pages may be PAGE_NOACCESS for the guest: read through a temporary protection change,
        // one call per contiguous run (big reserved regions are mostly NOACCESS).
        let mut locked: Vec<(usize, usize)> = vec![];
        for p in Self::pages(addr, n).filter(|&p| self.perm[p] & (P_R | P_W | P_X) == 0) {
            match locked.last_mut() { Some(r) if r.1 == p => r.1 = p + 1, _ => locked.push((p, p + 1)) }
        }
        for &(a, b) in &locked { self.set_host_run(a, b, PAGE_READONLY); }
        f(unsafe { std::slice::from_raw_parts((self.rmem + addr) as *const u8, n as usize) });
        for &(a, b) in &locked { self.set_host_run(a, b, PAGE_NOACCESS); }
        true
    }

    /// In-place mutable access to pages the host already maps writable (guest-writable, not
    /// translated code), e.g. a fresh image mapping filled without a staging copy. None otherwise.
    pub fn view_mut<R>(&mut self, addr: u64, n: u64, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        let addr = Self::fold(addr, n.max(1))?;
        if n == 0 || addr.checked_add(n).is_none_or(|e| e > GUEST_SIZE) || !Self::pages(addr, n).all(|p| self.perm[p] & P_W != 0 && !self.code[p]) { return None; }
        Some(f(unsafe { std::slice::from_raw_parts_mut((self.rmem + addr) as *mut u8, n as usize) }))
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        let n = data.len() as u64;
        if n == 0 { return true; }
        let Some(addr) = Self::fold(addr, n) else { return false };
        if addr.checked_add(n).is_none_or(|e| e > GUEST_SIZE) || !Self::pages(addr, n).all(|p| self.perm[p] != 0) { return false; }
        // Only pages the host mapping keeps read-only (guest read-only, or translated code) need unlocking.
        let pages: Vec<usize> = Self::pages(addr, n).filter(|&p| self.perm[p] & P_W == 0 || self.code[p]).collect();
        for &p in &pages { self.set_host(p, PAGE_READWRITE); }
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), (self.rmem + addr) as *mut u8, data.len()); }
        for &p in &pages { self.restore_host(p); }
        true
    }

    fn set_host_run(&self, a: usize, b: usize, prot: u32) {
        let mut old = 0;
        unsafe { VirtualProtect((self.rmem + a as u64 * PAGE) as _, (b - a) * PAGE as usize, prot, &mut old); }
    }
    fn set_host(&self, pg: usize, prot: u32) {
        let mut old = 0;
        unsafe { VirtualProtect((self.rmem + pg as u64 * PAGE) as _, PAGE as usize, prot, &mut old); }
    }
    pub fn restore_host(&self, pg: usize) {
        let p = self.perm[pg] & 7;
        self.set_host(pg, if p == 0 { PAGE_NOACCESS } else { host_prot(p | P_R, self.code[pg]) });
    }
    /// Mark a page as holding translated code: guest writes to it now fault (self-modifying code).
    pub fn set_code(&mut self, pg: usize, on: bool) {
        if self.code[pg] == on || self.perm[pg] == 0 { return; }
        self.code[pg] = on;
        self.restore_host(pg);
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) { unsafe { VirtualFree((self.rmem - GUARD) as _, 0, MEM_RELEASE); } }
}

#[test]
fn sandbox_map_rw() {
    let mut s = Sandbox::new().unwrap();
    assert_eq!(s.rmem & (GUEST_SIZE - 1), 0);
    assert!(s.map(0x10000, 0x2000, P_R | P_W));
    assert!(s.write(0x10ffe, &[1, 2, 3, 4]));
    let mut b = [0u8; 4];
    assert!(s.read(0x10ffe, &mut b));
    assert_eq!(b, [1, 2, 3, 4]);
    assert!(!s.read(0x12000, &mut b));
    assert!(s.protect(0x10000, 0x1000, 0)); // no-access page still readable by the host side
    assert!(s.read(0x10ffe, &mut b));
    assert!(s.read(0x1_0001_0ffe, &mut b)); // folded modulo 4 GiB
    assert!(!s.map(0x1_0001_0000, 0x1000, P_R)); // collides with 0x10000
    // Write watch: only touched pages are reported, coalesced, clipped to the asked range.
    assert!(s.map(0x40000, 0x10000, P_R | P_W));
    assert!(s.write(0x41000, &[1]) && s.write(0x43ffe, &[1, 2, 3, 4]));
    let mut runs = vec![];
    s.written(0x40000, 0x10000, |a, n| runs.push((a, n)));
    assert_eq!(runs, [(0x41000, 0x1000), (0x43000, 0x2000)]);
    runs.clear();
    s.written(0x1_0004_1800, 0x2000, |a, n| runs.push((a, n)));
    assert_eq!(runs, [(0x1_0004_1800, 0x800), (0x1_0004_3000, 0x800)]);
    // In-place access: only writable pages, and the bytes land in guest memory.
    assert_eq!(s.view_mut(0x44000, 2, |m| m.copy_from_slice(&[7, 8])), Some(()));
    assert!(s.read(0x44000, &mut b[..2]) && b[..2] == [7, 8]);
    assert!(s.view_mut(0x10000, 1, |_| ()).is_none()); // no-access page
    assert!(s.view_mut(0x12000, 1, |_| ()).is_none()); // unmapped
}
