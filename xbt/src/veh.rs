//! Vectored exception handler: a fault inside translated code becomes a guest exception.
use crate::*;
use std::cell::Cell;
use windows_sys::Win32::System::Diagnostics::Debug::{AddVectoredExceptionHandler, EXCEPTION_POINTERS};

thread_local! { pub static ACTIVE: Cell<*mut Engine> = const { Cell::new(std::ptr::null_mut()) }; }
static INSTALL: std::sync::Once = std::sync::Once::new();

pub fn install() { INSTALL.call_once(|| unsafe { AddVectoredExceptionHandler(1, Some(handler)); }); }

const CONTINUE_SEARCH: i32 = 0;
const CONTINUE_EXECUTION: i32 = -1;

unsafe extern "system" fn handler(p: *mut EXCEPTION_POINTERS) -> i32 {
    let e = ACTIVE.with(|a| a.get());
    if e.is_null() { return CONTINUE_SEARCH; }
    let (e, rec, c) = unsafe { (&mut *e, &*(*p).ExceptionRecord, &mut *(*p).ContextRecord) };
    let rip = c.Rip;
    if rip < e.cache + e.stubs_end || rip >= e.cache + e.cache_used { return CONTINUE_SEARCH; }
    let Some((_, m)) = e.meta.range(..=rip).next_back() else { return CONTINUE_SEARCH };
    let (pc, rebased, borrows) = (m.pc, m.rebased, if m.host == rip { m.borrows.clone() } else { vec![] });
    // Host r13 holds guest rsp; guest r13/r14/r15 live in Ctx.
    let regs = [c.Rax, c.Rcx, c.Rdx, c.Rbx, c.R13, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12];
    let rmem = e.mem.rmem;
    let (tail, code) = (e.exit_tail, rec.ExceptionCode as u32);
    let (access, addr) = if code == 0xC000_0005 && rec.NumberParameters >= 2 {
        (rec.ExceptionInformation[0] as u64, (rec.ExceptionInformation[1] as u64).wrapping_sub(rmem))
    } else { (0, 0) };
    let x = e.ctx();
    for (i, &v) in regs.iter().enumerate() { x.gpr[i] = v; }
    x.gpr[4] &= 0xffff_ffff;
    // String op on host addresses: guest value = parked high half | current low half.
    if rebased { for r in [6, 7] { x.gpr[r] = (x.spill[r] & !0xffff_ffff) | (x.gpr[r] & 0xffff_ffff); } }
    for (h, v) in borrows {
        if v != 0xff { x.gpr[v as usize] = regs[h as usize]; } // 0xff: scratch copy, just restore
        x.gpr[h as usize] = x.spill[h as usize];
    }
    x.rip = pc;
    x.exit = X_FAULT;
    x.info = code as u64 | access << 32;
    x.fault_addr = addr;
    c.Rip = tail;
    c.R15 = rmem;
    c.EFlags &= !0x100;
    CONTINUE_EXECUTION
}
