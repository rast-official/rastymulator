//! Structured exception handling. x64: table-based dispatch, virtual unwind, RtlUnwindEx.
//! x86: the FS:[0] registration chain and RtlUnwind.
use crate::emu::*;

#[derive(Clone)]
pub struct Ctx { pub gpr: [u64; 16], pub rip: u64, pub eflags: u32, pub mxcsr: u32, pub xmm: [u128; 16] }

pub const CTX_SIZE: u64 = 0x4d0;
pub const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;

impl Ctx {
    pub fn capture(e: &mut Emu) -> Ctx {
        let gpr = std::array::from_fn(|i| e.g(i));
        let xmm = std::array::from_fn(|i| e.xmm(i));
        let mxcsr = e.mxcsr();
        Ctx { gpr, rip: e.pc(), eflags: e.eflags(), mxcsr, xmm }
    }
    /// Context of the caller of the API currently being handled.
    pub fn caller(e: &mut Emu) -> Ctx {
        let mut c = Ctx::capture(e);
        c.rip = e.rp(c.gpr[RSP]);
        c.gpr[RSP] += e.ps();
        if e.x86 { let s = e.cur_stub; c.gpr[RSP] += crate::api::argbytes(e, s); } // stdcall args popped
        c
    }
    pub fn apply(&self, e: &mut Emu) {
        let n = if e.x86 { 8 } else { 16 };
        for i in 0..n { e.sg(i, self.gpr[i]); }
        for i in 0..n { e.set_xmm(i, self.xmm[i]); }
        e.set_mxcsr(self.mxcsr);
        e.set_eflags(self.eflags);
        e.set_pc(self.rip);
    }
    pub fn store(&self, e: &mut Emu, a: u64) {
        if e.x86 {
            // CONTEXT (i386): ContextFlags, Dr0-7, FloatSave, segments, Edi..Eax, Ebp, Eip, SegCs, EFlags, Esp, SegSs, ExtendedRegisters.
            e.w32(a, 0x1_003f);
            e.w16(a + 0x1c, 0x27f);
            for (o, v) in [(0x8cu64, 0u16), (0x90, 0x53), (0x94, 0x2b), (0x98, 0x2b), (0xbc, 0x23), (0xc8, 0x2b)] { e.w32(a + o, v as u32); }
            for (o, r) in [(0x9cu64, 7usize), (0xa0, 6), (0xa4, 3), (0xa8, 2), (0xac, 1), (0xb0, 0), (0xb4, 5), (0xc4, 4)] { e.w32(a + o, self.gpr[r] as u32); }
            e.w32(a + 0xb8, self.rip as u32); e.w32(a + 0xc0, self.eflags);
            e.w16(a + 0xcc, 0x27f); e.w32(a + 0xcc + 0x18, self.mxcsr);
            for i in 0..8 { e.write(a + 0xcc + 0xa0 + 16 * i as u64, &self.xmm[i].to_le_bytes()); }
            return;
        }
        e.w32(a + 0x30, 0x10_001f); e.w32(a + 0x34, self.mxcsr);
        e.w16(a + 0x38, 0x33); for o in [0x3au64, 0x3c, 0x3e, 0x40, 0x42] { e.w16(a + o, 0x2b); } e.w16(a + 0x3e, 0x53);
        e.w32(a + 0x44, self.eflags);
        for i in 0..16 { e.w64(a + 0x78 + 8 * i as u64, self.gpr[i]); }
        e.w64(a + 0xf8, self.rip);
        e.w16(a + 0x100, 0x27f); e.w32(a + 0x118, self.mxcsr);
        for i in 0..16 { e.write(a + 0x1a0 + 16 * i as u64, &self.xmm[i].to_le_bytes()); }
    }
    pub fn load(e: &mut Emu, a: u64) -> Ctx {
        if e.x86 {
            let mut gpr = [0u64; 16];
            for (o, r) in [(0x9cu64, 7usize), (0xa0, 6), (0xa4, 3), (0xa8, 2), (0xac, 1), (0xb0, 0), (0xb4, 5), (0xc4, 4)] { gpr[r] = e.r32(a + o) as u64; }
            let mut xmm = [0u128; 16];
            for i in 0..8 { let b = e.read(a + 0xcc + 0xa0 + 16 * i as u64, 16).unwrap_or(vec![0; 16]); xmm[i] = u128::from_le_bytes(b.try_into().unwrap()); }
            return Ctx { gpr, rip: e.r32(a + 0xb8) as u64, eflags: e.r32(a + 0xc0), mxcsr: e.r32(a + 0xcc + 0x18), xmm };
        }
        let gpr = std::array::from_fn(|i| e.r64(a + 0x78 + 8 * i as u64));
        let xmm = std::array::from_fn(|i| { let b = e.read(a + 0x1a0 + 16 * i as u64, 16).unwrap_or(vec![0; 16]); u128::from_le_bytes(b.try_into().unwrap()) });
        Ctx { gpr, rip: e.r64(a + 0xf8), eflags: e.r32(a + 0x44), mxcsr: e.r32(a + 0x34), xmm }
    }
}

/// Find the RUNTIME_FUNCTION covering `pc`: (image base, address of entry).
pub fn lookup(e: &mut Emu, pc: u64) -> Option<(u64, u64)> {
    let mut tables = vec![];
    if let Some(mi) = e.module_at(pc) {
        let (base, (rva, size)) = (e.modules[mi].base, e.modules[mi].pdata);
        if rva != 0 { tables.push((base, base + rva as u64, size as u64 / 12)); }
    }
    for &(b, t, n) in &e.dyn_tables { if pc >= b { tables.push((b, t, n)); } }
    for (b, t, n) in tables {
        if pc < b || pc - b > u32::MAX as u64 { continue; }
        let off = (pc - b) as u32;
        let (mut lo, mut hi) = (0u64, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let f = t + mid * 12;
            let (s, en) = (e.r32(f), e.r32(f + 4));
            if off < s { hi = mid } else if off >= en { lo = mid + 1 } else { return Some((b, f)); }
        }
    }
    // Ranges whose unwind data a guest callback supplies (JIT code): RUNTIME_FUNCTION* cb(pc, ctx).
    let cbs: Vec<_> = e.fn_callbacks.iter().filter(|c| pc >= c.1 && pc < c.1 + c.2).map(|c| (c.1, c.3, c.4)).collect();
    for (b, cb, ctx) in cbs {
        if let Some(rf) = e.call(cb, &[pc, ctx]).filter(|&rf| rf != 0) { return Some((b, rf)); }
    }
    None
}

/// RtlVirtualUnwind: unwinds `c` to the caller. Returns (handler, handler data, establisher frame).
pub fn virtual_unwind(e: &mut Emu, kind: u32, base: u64, pc: u64, fe: u64, c: &mut Ctx) -> (u64, u64, u64) { virtual_unwind_p(e, kind, base, pc, fe, c, 0) }
/// RtlVirtualUnwind with KNONVOLATILE_CONTEXT_POINTERS at `ptrs` (0 = none): where each restored
/// register was saved (FloatingContext[16] then IntegerContext[16]); collectors update references
/// held in callee-saved registers through it.
pub fn virtual_unwind_p(e: &mut Emu, kind: u32, base: u64, pc: u64, mut fe: u64, c: &mut Ctx, ptrs: u64) -> (u64, u64, u64) {
    let note = |e: &mut Emu, slot: u64, at: u64| if ptrs != 0 { e.w64(ptrs + slot, at); };
    let mut frame = c.gpr[RSP];
    let mut establisher = frame;
    let mut mach = false;
    let (mut handler, mut hdata) = (0, 0);
    let begin = base + e.r32(fe) as u64;
    let mut first = true;
    let mut prolog_off = u64::MAX;
    for _ in 0..32 {
        let mut ui = e.r32(fe + 8) as u64;
        if ui & 1 != 0 { fe = base + (ui & !1); ui = e.r32(fe + 8) as u64; }
        let ui = base + ui;
        let hdr = e.r8(ui);
        let flags = hdr >> 3;
        let (prolog, count, fr) = (e.r8(ui + 1) as u64, e.r8(ui + 2) as u64, e.r8(ui + 3));
        let (freg, foff) = ((fr & 0xf) as usize, (fr >> 4) as u64 * 16);
        if first {
            let off = pc.wrapping_sub(begin);
            if off < prolog { prolog_off = off; }
        }
        let codes: Vec<(u8, u8, u8)> = (0..count).map(|i| { let a = ui + 4 + i * 2; (e.r8(a), e.r8(a + 1) & 0xf, e.r8(a + 1) >> 4) }).collect();
        let slot16 = |e: &mut Emu, i: usize| e.r16(ui + 4 + 2 * i as u64) as u64;
        let slot32 = |e: &mut Emu, i: usize| e.r32(ui + 4 + 2 * i as u64) as u64;
        if freg != 0 {
            let fp_set = codes.iter().any(|&(o, op, _)| op == 3 && (prolog_off == u64::MAX || o as u64 <= prolog_off));
            if fp_set || !first { frame = c.gpr[freg].wrapping_sub(foff); }
        }
        let mut i = 0usize;
        while i < codes.len() {
            let (o, op, info) = codes[i];
            let size = match op { 1 => if info == 0 { 2 } else { 3 }, 4 | 8 => 2, 5 | 9 => 3, _ => 1 };
            let apply = !(first && prolog_off != u64::MAX && (o as u64) > prolog_off);
            if apply {
                match op {
                    0 => { let at = c.gpr[RSP]; let v = e.r64(at); c.gpr[info as usize] = v; note(e, 0x80 + 8 * info as u64, at); c.gpr[RSP] += 8; }
                    1 => { c.gpr[RSP] += if info == 0 { slot16(e, i + 1) * 8 } else { slot32(e, i + 1) }; }
                    2 => { c.gpr[RSP] += info as u64 * 8 + 8; }
                    3 => { c.gpr[RSP] = frame; establisher = frame; }
                    4 => { let a = frame + slot16(e, i + 1) * 8; c.gpr[info as usize] = e.r64(a); note(e, 0x80 + 8 * info as u64, a); }
                    5 => { let a = frame + slot32(e, i + 1); c.gpr[info as usize] = e.r64(a); note(e, 0x80 + 8 * info as u64, a); }
                    8 | 9 => {
                        let a = frame + if op == 8 { slot16(e, i + 1) * 16 } else { slot32(e, i + 1) };
                        let b = e.read(a, 16).unwrap_or(vec![0; 16]);
                        c.xmm[info as usize] = u128::from_le_bytes(b.try_into().unwrap());
                        note(e, 8 * info as u64, a);
                    }
                    10 => {
                        if info != 0 { c.gpr[RSP] += 8; }
                        let sp = c.gpr[RSP];
                        c.rip = e.r64(sp); c.gpr[RSP] = e.r64(sp + 24);
                        mach = true;
                    }
                    _ => {}
                }
            }
            i += size;
        }
        if first && flags & kind as u8 != 0 && prolog_off == u64::MAX {
            let h = ui + 4 + ((count + 1) & !1) * 2;
            handler = base + e.r32(h) as u64;
            hdata = h + 4;
        }
        first = false;
        if flags & 4 == 0 { break; }
        fe = ui + 4 + ((count + 1) & !1) * 2;
        prolog_off = u64::MAX;
    }
    if !mach { let sp = c.gpr[RSP]; c.rip = e.r64(sp); c.gpr[RSP] = sp + 8; }
    (handler, hdata, establisher)
}

fn write_record(e: &mut Emu, a: u64, code: u32, flags: u32, addr: u64, params: &[u64]) {
    if e.x86 {
        e.w32(a, code); e.w32(a + 4, flags); e.w32(a + 8, 0); e.w32(a + 0xc, addr as u32);
        e.w32(a + 0x10, params.len().min(15) as u32);
        for (i, p) in params.iter().take(15).enumerate() { e.w32(a + 0x14 + 4 * i as u64, *p as u32); }
        return;
    }
    e.w32(a, code); e.w32(a + 4, flags); e.w64(a + 8, 0); e.w64(a + 0x10, addr);
    e.w32(a + 0x18, params.len().min(15) as u32);
    for (i, p) in params.iter().take(15).enumerate() { e.w64(a + 0x20 + 8 * i as u64, *p); }
}

/// KiUserExceptionDispatcher. `ctx` is the faulting context (None = current registers).
/// On return the CPU holds the context execution continues from (or the process is exiting).
pub fn dispatch(e: &mut Emu, code: u32, flags: u32, addr: u64, params: &[u64], ctx: Option<Ctx>) {
    let ctx = ctx.unwrap_or_else(|| Ctx::capture(e));
    dispatch_record(e, ctx, |e, rec| write_record(e, rec, code, flags, addr, params));
}

pub fn dispatch_record(e: &mut Emu, ctx: Ctx, fill: impl FnOnce(&mut Emu, u64)) {
    if e.dispatch_depths.len() > 16 { e.note("exception recursion limit".into()); e.exit_code = Some(0xC000_00FD); return; }
    let sp = (ctx.gpr[RSP].wrapping_sub(0x800)) & !0xf;
    let (ca, wa, ra, pa, da) = (sp - 0x1000, sp - 0x1000 + 0x500, sp - 0x1000 + 0xa00, sp - 0x1000 + 0xaa0, sp - 0x1000 + 0xac0);
    if !e.readable(ca) || !e.readable(sp) { e.note(format!("exception with unusable stack rsp={:#x}", ctx.gpr[RSP])); e.exit_code = Some(0xC000_00FD); return; }
    ctx.store(e, ca);
    fill(e, ra);
    let ps = e.ps();
    e.wp(pa, ra); e.wp(pa + ps, ca);
    e.sg(RSP, ca - 0x100);
    let code = e.r32(ra);
    let depth = e.depth;
    e.dispatch_depths.push(depth);
    e.dispatch_ctxs.push(ca);
    let done = if e.x86 { run_handlers32(e, ca, ra, pa, da) } else { run_handlers(e, &ctx, ca, wa, ra, pa, da) };
    e.dispatch_depths.pop();
    e.dispatch_ctxs.pop();
    match done {
        Some(true) => { let c = Ctx::load(e, ca); c.apply(e); }
        Some(false) => {
            if e.unhandled_filter != 0 && e.nested_guard == 0 {
                e.nested_guard = 1;
                let f = e.unhandled_filter;
                let r = e.call(f, &[pa]);
                e.nested_guard = 0;
                if r == Some(0xffff_ffff) || r == Some(u64::MAX) { let c = Ctx::load(e, ca); c.apply(e); return; }
            }
            let at = e.describe(ctx.rip);
            e.note(format!("unhandled exception {code:#x} at {at} -> process terminated"));
            let map: Vec<String> = e.regions.iter().map(|(b, (s, p, t))| format!("  {b:#x}-{:#x} p{p:x} {t}", b + s)).collect();
            e.logln(&format!("[regions]\n{}", map.join("\n")));
            e.exit_code = Some(code);
        }
        None => {} // RtlUnwindEx/NtContinue already installed a new context (or the process exited).
    }
}

/// Some(true): continue with (possibly modified) context; Some(false): unhandled; None: aborted by unwind.
fn run_handlers(e: &mut Emu, _ctx: &Ctx, ca: u64, wa: u64, ra: u64, pa: u64, da: u64) -> Option<bool> {
    for h in e.veh.clone() {
        let r = e.call(h, &[pa])?;
        if r as i32 == -1 { return Some(true); }
    }
    let mut walk = Ctx::load(e, ca);
    let limit = e.stack_base();
    for _ in 0..512 {
        if walk.rip == 0 || walk.rip == TRAP_NESTED || walk.rip == TRAP_THREAD { break; }
        let pc = walk.rip;
        match lookup(e, pc) {
            None => {
                if e.log_all { let w = e.describe(pc); e.logln(&format!("  [dispatch frame {w}: no unwind info, treated as leaf]")); }
                if e.module_at(pc).is_none() && !e.readable(pc) { break; }
                let sp = walk.gpr[RSP];
                walk.rip = e.r64(sp); walk.gpr[RSP] = sp + 8;
            }
            Some((base, fe)) => {
                let (h, hd, est) = virtual_unwind(e, 1, base, pc, fe, &mut walk);
                if e.log_all { let w = e.describe(pc); e.logln(&format!("  [dispatch frame {w} est {est:#x} handler {h:#x}]")); }
                if h != 0 {
                    walk.store(e, wa);
                    for (o, v) in [(0u64, pc), (8, base), (0x10, fe), (0x18, est), (0x20, 0), (0x28, wa), (0x30, h), (0x38, hd), (0x40, 0)] { e.w64(da + o, v); }
                    e.w64(da + 0x48, 0);
                    let r = e.call(h, &[ra, est, ca, da])?;
                    match r as u32 {
                        0 => return Some(true),
                        _ => {}
                    }
                }
            }
        }
        if walk.gpr[RSP] >= limit && limit != 0 { break; }
    }
    Some(false)
}

/// RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, OriginalContext, HistoryTable).
pub fn unwind_ex(e: &mut Emu) {
    let (target_frame, target_ip, mut rec, retval, orig) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4));
    let mut ctx = Ctx::caller(e);
    let scratch = (e.g(RSP) - 0x2000) & !0xf;
    let orig = if orig == 0 { scratch } else { orig };
    let da = scratch + 0x500;
    if rec == 0 { rec = scratch + 0x600; write_record(e, rec, 0xC000_0027, 0, ctx.rip, &[]); }
    let mut flags = e.r32(rec + 4) | 2 | if target_frame == 0 { 4 } else { 0 };
    e.sg(RSP, scratch - 0x100);
    let limit = e.stack_base();
    let mut crossed = false;
    for _ in 0..512 {
        let pc = ctx.rip;
        let Some((base, fe)) = lookup(e, pc) else {
            // The handler frames end where the dispatcher called them: like the machine frame of
            // KiUserExceptionDispatcher, continue from the context the exception was raised in.
            if pc == TRAP_NESTED && !crossed { if let Some(&ca) = e.dispatch_ctxs.last() { ctx = Ctx::load(e, ca); crossed = true; continue; } }
            if pc == 0 || pc == TRAP_NESTED || pc == TRAP_THREAD || !e.readable(pc) { break; }
            let sp = ctx.gpr[RSP]; ctx.rip = e.r64(sp); ctx.gpr[RSP] = sp + 8;
            continue;
        };
        let mut next = ctx.clone();
        let (h, hd, est) = virtual_unwind(e, 2, base, pc, fe, &mut next);
        if e.log_all { let w = e.describe(pc); e.logln(&format!("  [unwind frame {w} est {est:#x} handler {h:#x} target {target_frame:#x}]")); }
        if est == target_frame { flags |= 0x20; }
        if h != 0 {
            e.w32(rec + 4, flags);
            ctx.store(e, orig);
            for (o, v) in [(0u64, pc), (8, base), (0x10, fe), (0x18, est), (0x20, target_ip), (0x28, orig), (0x30, h), (0x38, hd), (0x40, 0)] { e.w64(da + o, v); }
            e.w64(da + 0x48, 0);
            if e.call(h, &[rec, est, orig, da]).is_none() { return; }
        }
        if est == target_frame { break; }
        ctx = next;
        if ctx.gpr[RSP] > limit && limit != 0 { break; }
    }
    flags &= !0x20;
    e.w32(rec + 4, flags);
    ctx.gpr[RAX] = retval;
    ctx.rip = target_ip;
    if e.r32(rec) == STATUS_UNWIND_CONSOLIDATE {
        let cb = e.r64(rec + 0x20);
        // The catch block runs on a stack below every frame being discarded.
        match e.call(cb, &[rec]) { Some(ip) => ctx.rip = ip, None => return }
    }
    ctx.apply(e);
    e.abort_to = e.dispatch_depths.last().copied();
}

/// x86 dispatch: vectored handlers, then each EXCEPTION_REGISTRATION_RECORD {Next, Handler} on the
/// FS:[0] chain, called as handler(record, frame, context, dispatcher context).
fn run_handlers32(e: &mut Emu, ca: u64, ra: u64, pa: u64, da: u64) -> Option<bool> {
    for h in e.veh.clone() {
        let r = e.call(h, &[pa])?;
        if r as i32 == -1 { return Some(true); }
    }
    let teb = e.teb();
    let mut reg = e.r32(teb) as u64;
    for _ in 0..512 {
        if reg == 0xffff_ffff || reg == 0 || !e.readable(reg) { break; }
        let h = e.r32(reg + 4) as u64;
        e.w32(da, reg as u32);
        // 0: ExceptionContinueExecution; 1: ContinueSearch; 2: NestedException (keep searching).
        if e.call(h, &[ra, reg, ca, da])? as u32 == 0 { return Some(true); }
        reg = e.r32(reg) as u64;
    }
    Some(false)
}

/// x86 RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue): call every registration
/// above TargetFrame with EXCEPTION_UNWINDING, unlink them, then return to the caller.
pub fn unwind32(e: &mut Emu) {
    let (target, _ip, mut rec, retval) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3));
    let mut ctx = Ctx::caller(e);
    ctx.gpr[RAX] = retval;
    let scratch = (e.g(RSP) - 0x2000) & !0xf;
    let (ca, da) = (scratch, scratch + 0x400);
    if rec == 0 { rec = scratch + 0x500; write_record(e, rec, 0xC000_0027, 0, ctx.rip, &[]); }
    let flags = e.r32(rec + 4) | 2 | if target == 0 { 4 } else { 0 };
    e.w32(rec + 4, flags);
    ctx.store(e, ca);
    e.sg(RSP, scratch - 0x100);
    let teb = e.teb();
    let target = target & 0xffff_ffff;
    for _ in 0..512 {
        let reg = e.r32(teb) as u64;
        if reg == 0xffff_ffff || reg == 0 || reg == target || !e.readable(reg) { break; }
        let h = e.r32(reg + 4) as u64;
        e.w32(da, reg as u32);
        if e.call(h, &[rec, reg, ca, da]).is_none() { return; }
        let next = e.r32(reg);
        e.w32(teb, next);
    }
    ctx.apply(e);
    e.abort_to = e.dispatch_depths.last().copied();
}
