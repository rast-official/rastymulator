//! xbt: sandboxed x86-64 -> x86-64 binary translator. See DESIGN.md.
mod enc;
pub mod mem;
mod emu;
mod translate;
mod veh;

use iced_x86::code_asm::*;
use iced_x86::Instruction;
use mem::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::Memory::*;

/// Guest CPU state shared with translated code (lives at rmem + CTX_OFF).
#[repr(C)]
pub struct Ctx {
    pub gpr: [u64; 16],
    pub rflags: u64,
    pub rip: u64,
    pub host_rsp: u64,
    pub exit: u64,
    pub info: u64,
    pub target: u64,
    pub icount: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub jump_to: u64,
    pub fault_addr: u64,
    pub spill: [u64; 16],
    /// Guest code segment: 0x23 (or 0x1b) = 32-bit compatibility mode, anything else 64-bit.
    pub cs: u64,
    /// Virtual TSC: rdtsc adds 0x400 and returns it (monotonic, small deltas, same values as
    /// winemu's icicle path: 0x10000 + calls << 10).
    pub tsc: u64,
}
macro_rules! off { ($f:ident) => { (CTX_OFF + std::mem::offset_of!(Ctx, $f) as i64) } }
pub(crate) use off;
pub(crate) fn spill_off(r: usize) -> i64 { off!(spill) + 8 * r as i64 }
pub(crate) fn gpr_off(r: usize) -> i64 { off!(gpr) + 8 * r as i64 }

// Exit reasons written to Ctx.exit by translated code.
pub(crate) const X_LINK: u64 = 1;
pub(crate) const X_IND: u64 = 2;
pub(crate) const X_SYSCALL: u64 = 3;
pub(crate) const X_INT: u64 = 4;
pub(crate) const X_CPUID: u64 = 5;
pub(crate) const X_UNSUP: u64 = 6;
pub(crate) const X_FAULT: u64 = 7;
pub(crate) const X_UD: u64 = 8;
pub(crate) const X_HLT: u64 = 9;
pub(crate) const X_POPF: u64 = 10;
pub(crate) const X_RDTSC: u64 = 11;
/// Far jmp/call/ret/iret at Ctx.rip: run by emu.rs (may switch the guest mode).
pub(crate) const X_FAR: u64 = 12;
/// Instruction at Ctx.rip with no native translation: run by emu.rs.
pub(crate) const X_EMU: u64 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// `syscall` at `pc` (rip already points past it).
    Syscall { pc: u64 },
    /// `int n` / `int3` / `int1` / `into` at `pc`; rip points past it.
    Interrupt { pc: u64, vector: u8 },
    /// `cpuid` at `pc`; rip points past it, the caller fills eax/ebx/ecx/edx.
    Cpuid { pc: u64 },
    /// An instruction xbt does not run natively (rip = pc, nothing executed).
    Unsupported { pc: u64 },
    /// ud0/ud1/ud2 or an undecodable instruction at `pc`.
    InvalidOpcode { pc: u64 },
    /// hlt or another privileged instruction at `pc`.
    Privileged { pc: u64 },
    /// rdtsc/rdtscp at `pc` (rip points past it): the caller supplies a virtual TSC, since
    /// real cycle counts around emulator exits are an easy VM tell.
    Rdtsc { pc: u64 },
    /// popf/popfq at `pc` would set TF: the caller pops the flags and single-steps.
    PopfTrap { pc: u64 },
    /// Hardware exception (NTSTATUS `code`) at guest `pc`; `addr` is the guest fault address for access violations.
    Exception { pc: u64, code: u32, addr: u64, access: u64 },
    /// Execution reached `pc`, which is not mapped executable.
    ExecFault { pc: u64 },
    /// Instruction budget reached or `StopHandle::stop` called.
    Stop,
    /// One instruction executed in single-step mode.
    Step,
}

pub(crate) struct InsnMeta {
    pub host: u64,
    pub pc: u64,
    /// (host register number, guest register number) pairs borrowed around this instruction.
    pub borrows: Vec<(u8, u8)>,
    /// rsi/rdi hold host addresses at this point (string instructions).
    pub rebased: bool,
}

pub(crate) struct Block {
    pub entry: u64,
    pub ind_entry: u64,
    pub first_page: usize,
    pub last_page: usize,
}

struct Links {
    /// (slot address, unlinked stub address)
    slots: Vec<(u64, u64)>,
    /// Linked slots and indirect table as they were when the watchdog unlinked everything;
    /// `run` puts them back so hot chains need not be re-linked one exit at a time. Cleared by
    /// anything that drops translations (invalidation, flush), so a stale entry never returns.
    saved: Vec<(u64, u64)>,
    saved_table: Vec<u64>,
}

/// Cross-thread handle: makes the running guest return to `Engine::run` soon (`Exit::Stop`).
#[derive(Clone)]
pub struct StopHandle { flag: Arc<AtomicBool>, links: Arc<std::sync::Mutex<Links>>, table: u64, miss: u64 }
impl StopHandle {
    pub fn stop(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let mut l = self.links.lock().unwrap();
        let Links { slots, saved, saved_table } = &mut *l;
        let table = self.table as *mut u64;
        // Keep the first snapshot until `run` restores it (later stops see mostly unlinked state).
        if saved.is_empty() && saved_table.is_empty() {
            for &(slot, stub) in slots.iter() { let v = unsafe { (slot as *const u64).read_volatile() }; if v != stub { saved.push((slot, v)); } }
            saved_table.extend((0..TABLE_LEN).map(|i| unsafe { table.add(i).read_volatile() }));
        }
        for &(slot, stub) in slots.iter() { unsafe { (slot as *mut u64).write_volatile(stub) }; }
        for i in 0..TABLE_LEN { unsafe { table.add(i).write_volatile(self.miss) }; }
    }
}

pub struct Engine {
    pub mem: Sandbox,
    pub(crate) cache: u64,
    cache_len: u64,
    pub(crate) cache_used: u64,
    pub(crate) stubs_end: u64,
    /// Direct-link slots handed out since the last flush (see mem::SLOTS_OFF).
    pub(crate) slots_used: usize,
    enter: u64,
    pub(crate) exit_save: u64,
    pub(crate) exit_tail: u64,
    pub(crate) ind_miss: u64,
    /// Shared tail of every link stub: pops the stub's data address into Ctx.info, exits X_LINK.
    pub(crate) link_tramp: u64,
    pub(crate) asm_pool: Option<CodeAssembler>,
    pub(crate) info_pool: Option<iced_x86::InstructionInfoFactory>,
    /// translate::implicit_ok cache by Code: 1 = memory accesses are only the explicit operand.
    pub(crate) plain_mem: Vec<u8>,
    /// Encoder buffers reused across blocks (per-block allocations were ~15% of .NET start-up).
    scratch: Option<EncScratch>,
    blocks: FastMap<u64, Block>,
    /// Host start address -> guest pc of the block (for fault lookup).
    pub(crate) by_host: std::collections::BTreeMap<u64, u64>,
    /// Guest page -> keys of the blocks translated from it (may hold stale keys).
    page_blocks: FastMap<usize, Vec<u64>>,
    /// Block key -> direct-link slots patched to jump into it: (slot, unlinked stub).
    incoming: FastMap<u64, Vec<(u64, u64)>>,
    /// Key of the uncached single-instruction block step() runs.
    step_key: Option<u64>,
    pub(crate) meta: std::collections::BTreeMap<u64, InsnMeta>,
    links: Arc<std::sync::Mutex<Links>>,
    stop: Arc<AtomicBool>,
    pub max_icount: u64,
    pub max_block: usize,
    /// One instruction per run() (Exit::Step after each), for lockstep tracing.
    pub trace: bool,
    stepping: bool,
    pub stats: Stats,
}

/// Hasher for maps keyed by guest addresses / page numbers: SipHash cost more than the lookups.
#[derive(Default, Clone, Copy)]
pub(crate) struct KeyHasher(u64);
impl std::hash::Hasher for KeyHasher {
    fn finish(&self) -> u64 { self.0 ^ self.0 >> 32 }
    fn write(&mut self, b: &[u8]) { for &x in b { self.write_u64(self.0 ^ x as u64); } }
    fn write_u64(&mut self, v: u64) { self.0 = (self.0.rotate_left(5) ^ v ^ v >> 29).wrapping_mul(0x9e37_79b9_7f4a_7c15); }
    fn write_usize(&mut self, v: usize) { self.write_u64(v as u64) }
}
pub(crate) type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<KeyHasher>>;

/// Reusable buffers for `Engine::encode_fast`.
struct EncScratch { enc: iced_x86::Encoder, code: Vec<u8>, tmp: Vec<u8>, offs: Vec<u32>, fix: Vec<(usize, u32)>, labels: Vec<(u64, u32)> }

/// Assembled code: base address and per-instruction offsets.
pub(crate) struct Emitted { pub base: u64, pub offs: Vec<u32> }
impl Emitted {
    /// Host address of instruction `i` (record `instructions().len()` when setting a label).
    pub fn at(&self, i: usize) -> u64 { self.base + self.offs[i] as u64 }
}

#[derive(Default, Debug, Clone)]
pub struct Stats { pub blocks: u64, pub exits: u64, pub links: u64, pub ind_misses: u64, pub flushes: u64, pub faults: u64, pub xlate_ns: u64, pub invalidations: u64,
    /// Translation split: decode phase and encode phase (rest of xlate_ns is codegen); guest insns translated; blocks dropped by invalidation.
    pub decode_ns: u64, pub emit_ns: u64, pub xlate_insns: u64, pub dropped: u64,
    /// Exits by reason (index = X_* code; 0 = unknown).
    pub by_exit: [u64; 14] }

const CACHE_LEN: u64 = 256 << 20;

impl Engine {
    pub fn new() -> Option<Box<Engine>> {
        let mem = Sandbox::new()?;
        let cache = unsafe { VirtualAlloc(std::ptr::null(), CACHE_LEN as usize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) } as u64;
        if cache == 0 { return None; }
        let mut e = Box::new(Engine {
            mem, cache, cache_len: CACHE_LEN, cache_used: 0, stubs_end: 0, slots_used: 0, enter: 0, exit_save: 0, exit_tail: 0, ind_miss: 0, link_tramp: 0, asm_pool: None, info_pool: None, plain_mem: vec![], scratch: None,
            blocks: Default::default(), by_host: Default::default(), meta: Default::default(), page_blocks: Default::default(), incoming: Default::default(), step_key: None,
            links: Arc::new(std::sync::Mutex::new(Links { slots: vec![], saved: vec![], saved_table: vec![] })), stop: Arc::new(AtomicBool::new(false)),
            max_icount: u64::MAX, max_block: 128, trace: false, stepping: false, stats: Stats::default(),
        });
        e.emit_stubs();
        // Default vector state: MXCSR = 0x1f80 (all exceptions masked), x87 control word 0x37f.
        let xs = e.mem.ctl(XSAVE_OFF) as *mut u8;
        unsafe {
            std::ptr::write_bytes(xs, 0, 0x4000);
            (xs as *mut u16).write(0x37f);
            (xs.add(24) as *mut u32).write(0x1f80);
        }
        e.ctx().rflags = 0x202;
        e.ctx().cs = 0x33;
        e.ctx().tsc = 0x10000;
        let miss = e.ind_miss;
        for i in 0..TABLE_LEN { unsafe { (e.mem.ctl(TABLE_OFF) as *mut u64).add(i).write(miss) }; }
        veh::install();
        Some(e)
    }

    /// The guest runs 32-bit code (CS 0x23 / 0x1b).
    pub fn mode32(&self) -> bool { let s = unsafe { (*(self.mem.ctl(CTX_OFF) as *const Ctx)).cs }; s == 0x23 || s == 0x1b }
    /// Point every indirect-branch table entry back at the miss handler (entries are per mode).
    pub(crate) fn reset_table(&mut self) {
        let miss = self.ind_miss;
        for i in 0..TABLE_LEN { unsafe { (self.mem.ctl(TABLE_OFF) as *mut u64).add(i).write(miss) }; }
    }
    pub fn ctx(&mut self) -> &mut Ctx { unsafe { &mut *(self.mem.ctl(CTX_OFF) as *mut Ctx) } }
    pub fn rmem(&self) -> u64 { self.mem.rmem }
    pub fn icount(&mut self) -> u64 { self.ctx().icount }
    pub fn icount_ro(&self) -> u64 { unsafe { (*(self.mem.ctl(CTX_OFF) as *const Ctx)).icount } }
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle { flag: self.stop.clone(), links: self.links.clone(), table: self.mem.ctl(TABLE_OFF), miss: self.ind_miss }
    }
    pub fn mxcsr(&self) -> u32 { unsafe { ((self.mem.ctl(XSAVE_OFF) + 24) as *const u32).read() } }
    pub fn set_mxcsr(&mut self, v: u32) { unsafe { ((self.mem.ctl(XSAVE_OFF) + 24) as *mut u32).write(v & 0xffff) } }
    /// Guest vector/x87 state (xsave image) for thread switches.
    pub fn vec_state(&self) -> Vec<u8> { unsafe { std::slice::from_raw_parts(self.mem.ctl(XSAVE_OFF) as *const u8, 0x1000).to_vec() } }
    pub fn set_vec_state(&mut self, s: &[u8]) { unsafe { std::ptr::copy_nonoverlapping(s.as_ptr(), self.mem.ctl(XSAVE_OFF) as *mut u8, s.len().min(0x1000)) } }
    /// Host-side write that keeps translations coherent (drops them if code pages are touched).
    pub fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        if data.is_empty() { return true; }
        let addr = addr & (GUEST_SIZE - 1);
        let (a, b) = ((addr / PAGE) as usize, ((addr + data.len() as u64 - 1) / PAGE) as usize);
        self.invalidate_pages(a, b);
        self.mem.write(addr, data)
    }
    /// Change guest permissions; dropping execute on translated pages drops the translations.
    pub fn protect(&mut self, addr: u64, size: u64, p: u8) -> bool {
        let addr = addr & (GUEST_SIZE - 1);
        let (a, b) = ((addr / PAGE) as usize, ((addr + size.max(1) - 1) / PAGE) as usize);
        self.invalidate_pages(a, b);
        self.mem.protect(addr, size, p)
    }
    pub fn unmap(&mut self, addr: u64, size: u64) {
        let addr = addr & (GUEST_SIZE - 1);
        let (a, b) = ((addr / PAGE) as usize, ((addr + size.max(1) - 1) / PAGE) as usize);
        self.invalidate_pages(a, b);
        self.mem.unmap(addr, size)
    }
    /// Drop the translations of guest code in [addr, addr + size) (FlushInstructionCache).
    pub fn invalidate(&mut self, addr: u64, size: u64) {
        let addr = addr & (GUEST_SIZE - 1);
        self.invalidate_pages((addr / PAGE) as usize, ((addr + size.max(1) - 1) / PAGE) as usize);
    }
    /// Drop every block translated from guest pages a..=b: unlink direct jumps into them, clear
    /// their indirect-table entries, and make the pages writable again. Other code stays cached.
    fn invalidate_pages(&mut self, a: usize, b: usize) {
        let b = b.min(self.mem.code.len().saturating_sub(1));
        if !(a..=b).any(|pg| self.mem.code[pg]) { return; }
        let links = self.links.clone();
        let mut l = links.lock().unwrap(); // also keeps the watchdog from snapshotting half-dropped state
        l.saved.clear();
        l.saved_table.clear();
        let miss = self.ind_miss;
        let table = self.mem.ctl(TABLE_OFF) as *mut u64;
        for pg in a..=b {
            if !self.mem.code[pg] { continue; }
            self.stats.invalidations += 1;
            for key in self.page_blocks.remove(&pg).unwrap_or_default() {
                // Keys of blocks spanning two pages stay listed on the other page; skip them there.
                let Some(blk) = self.blocks.remove(&key) else { continue };
                self.stats.dropped += 1;
                self.by_host.remove(&blk.ind_entry);
                unsafe {
                    let t = table.add((key & 0xffff) as usize);
                    if t.read() == blk.ind_entry { t.write_volatile(miss); }
                    for (slot, stub) in self.incoming.remove(&key).unwrap_or_default() {
                        if (slot as *const u64).read() == blk.entry { (slot as *mut u64).write_volatile(stub); }
                    }
                }
            }
            self.mem.set_code(pg, false);
        }
    }
    /// xmm register `i` (low 128 bits) of the guest.
    pub fn xmm(&self, i: usize) -> u128 { unsafe { ((self.mem.ctl(XSAVE_OFF) + 160 + 16 * i as u64) as *const u128).read_unaligned() } }
    pub fn set_xmm(&mut self, i: usize, v: u128) { unsafe { ((self.mem.ctl(XSAVE_OFF) + 160 + 16 * i as u64) as *mut u128).write_unaligned(v) } }

    /// Assemble `a` into the code cache. Fast path: one pass of enc.rs (iced Encoder for forms it
    /// does not cover). Every emitted instruction is position-independent except branches, which get
    /// fixed rel32/rel8 sizes and are patched once label offsets are known. BlockEncoder only if that fails.
    fn emit(&mut self, a: &mut CodeAssembler) -> Emitted {
        let ip = self.cache + self.cache_used;
        let t0 = std::time::Instant::now();
        let mut s = self.scratch.take().unwrap_or_else(|| EncScratch { enc: iced_x86::Encoder::new(64), code: vec![], tmp: vec![], offs: vec![], fix: vec![], labels: vec![] });
        let fast = Self::encode_fast(&mut s, a.instructions(), ip).is_some();
        let (code, offs) = match fast {
            true => (std::mem::take(&mut s.code), std::mem::take(&mut s.offs)),
            false => {
                let r = a.assemble_options(ip, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap_or_else(|err| {
                    for i in a.instructions() { let mut enc = iced_x86::Encoder::new(64); if let Err(x) = enc.encode(i, ip) { eprintln!("BAD {:?} {x:?} ops={:?} {:?}", i.code(), i.op0_kind(), i.op1_kind()); } }
                    panic!("xbt assemble: {err:?}
{}", a.instructions().iter().map(|i| format!("  {:?} base={:?} idx={:?} disp={:#x} displsz={}", i.code(), i.memory_base(), i.memory_index(), i.memory_displacement64(), i.memory_displ_size())).collect::<Vec<_>>().join("
"))});
                (r.inner.code_buffer, r.inner.new_instruction_offsets)
            }
        };
        self.stats.emit_ns += t0.elapsed().as_nanos() as u64;
        let n = code.len() as u64;
        assert!(self.cache_used + n + 64 <= self.cache_len, "code cache full");
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), ip as *mut u8, n as usize); }
        self.cache_used = (self.cache_used + n + 15) & !15;
        s.code = code;
        self.scratch = Some(s);
        Emitted { base: ip, offs }
    }
    /// Give an Emitted's offset buffer back to the scratch pool.
    pub(crate) fn recycle(&mut self, r: Emitted) { if let Some(s) = &mut self.scratch { s.offs = r.offs; } }

    /// None if some branch does not fit its form (rel8 loop/jrcxz too far, rel32 out of range).
    /// Result in `s.code` / `s.offs`.
    fn encode_fast(s: &mut EncScratch, ins: &[Instruction], ip: u64) -> Option<()> {
        // CodeAssembler: a labelled instruction's ip is the label id; label branches target ids.
        const MAX_LABEL: u64 = 0x1_0000;
        let EncScratch { enc, code, tmp, offs, fix, labels } = s;
        for v in [&mut *code, &mut *tmp] { v.clear(); }
        offs.clear(); fix.clear(); labels.clear();
        // Hand encoder first, iced for the rest; both append to `code`.
        let mut put = |i: &Instruction, at: u64, code: &mut Vec<u8>| -> Option<usize> {
            let n0 = code.len();
            if !enc::encode(i, at, code) { enc.set_buffer(std::mem::take(code)); enc.encode(i, at).ok()?; *code = enc.take_buffer(); }
            Some(code.len() - n0)
        };
        let branch = |i: &mut Instruction| -> bool {
            if i.is_jcc_short_or_near() || i.is_jmp_short_or_near() { i.as_near_branch(); return true; }
            i.is_loop() || i.is_loopcc() || i.is_jcx_short()
        };
        let mut off = 0u32;
        for (k, i0) in ins.iter().enumerate() {
            offs.push(off);
            if i0.ip() != 0 { labels.push((i0.ip(), off)); }
            let mut i = *i0;
            let at = ip + off as u64;
            if branch(&mut i) && i.near_branch64() < MAX_LABEL { fix.push((k, off)); i.set_near_branch64(at); }
            off += put(&i, at, code)? as u32;
        }
        for &(k, o) in fix.iter() {
            let mut i = ins[k];
            branch(&mut i);
            let t = labels.iter().find(|l| l.0 == i.near_branch64())?.1;
            i.set_near_branch64(ip + t as u64);
            tmp.clear();
            let n = put(&i, ip + o as u64, tmp)?;
            code.get_mut(o as usize..o as usize + n)?.copy_from_slice(tmp);
            if o as usize + n < code.len() && offs.get(k + 1).is_some_and(|&x| x != o + n as u32) { return None; }
        }
        Some(())
    }

    /// Entry/exit trampolines (Win64 ABI on the host side).
    fn emit_stubs(&mut self) {
        let x = |o: i64| qword_ptr(r15 + o);
        let mut a = CodeAssembler::new(64).unwrap();
        let mut l_enter = a.create_label();
        let mut l_save = a.create_label();
        let mut l_tail = a.create_label();
        let mut l_miss = a.create_label();
        // enter(rcx = rmem): load guest state, jump to Ctx.jump_to.
        a.set_label(&mut l_enter).unwrap();
        let i_enter = a.instructions().len();
        for r in [rbx, rbp, rdi, rsi, r12, r13, r14, r15] { a.push(r).unwrap(); }
        a.sub(rsp, 0xa8).unwrap();
        for (i, r) in [xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15].into_iter().enumerate() { a.movdqu(xmmword_ptr(rsp + 16 * i as i32), r).unwrap(); }
        // MXCSR and the x87 control word are callee-saved on Win64: the guest must not change the
        // host's (unmasked FP exceptions would crash winemu's own float code).
        a.stmxcsr(dword_ptr(rsp + 0xa0)).unwrap();
        a.fnstcw(word_ptr(rsp + 0xa4)).unwrap();
        a.mov(r15, rcx).unwrap();
        a.mov(x(off!(host_rsp)), rsp).unwrap();
        a.mov(eax, -1i32).unwrap();
        a.mov(edx, -1i32).unwrap();
        a.xrstor64(ptr(r15 + XSAVE_OFF)).unwrap();
        a.push(x(off!(rflags))).unwrap();
        a.popfq().unwrap();
        for (i, r) in [rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12].into_iter().enumerate() {
            if i != 4 { a.mov(r, x(gpr_off(i))).unwrap(); }
        }
        // Guest rsp lives in r13 (32-bit); guest r13/r14/r15 stay in Ctx.
        a.mov(r13d, dword_ptr(r15 + gpr_off(4))).unwrap();
        a.jmp(x(off!(jump_to))).unwrap();
        // exit_save: store guest GPRs (r14/r15 already live in Ctx), then exit_tail.
        a.set_label(&mut l_save).unwrap();
        let i_save = a.instructions().len();
        for (i, r) in [rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12].into_iter().enumerate() {
            if i != 4 { a.mov(x(gpr_off(i)), r).unwrap(); }
        }
        a.mov(x(gpr_off(4)), r13).unwrap();
        // exit_tail: the fault handler resumes here with r15 = rmem and guest GPRs already in Ctx.
        // Host rsp never left the host stack; reload it anyway (the fault path resumes here).
        a.set_label(&mut l_tail).unwrap();
        let i_tail = a.instructions().len();
        a.mov(rsp, x(off!(host_rsp))).unwrap();
        a.pushfq().unwrap();
        a.pop(x(off!(rflags))).unwrap();
        a.cld().unwrap();
        a.mov(eax, -1i32).unwrap();
        a.mov(edx, -1i32).unwrap();
        a.xsave64(ptr(r15 + XSAVE_OFF)).unwrap();
        a.ldmxcsr(dword_ptr(rsp + 0xa0)).unwrap();
        a.fldcw(word_ptr(rsp + 0xa4)).unwrap();
        for (i, r) in [xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15].into_iter().enumerate() { a.movdqu(r, xmmword_ptr(rsp + 16 * i as i32)).unwrap(); }
        a.add(rsp, 0xa8).unwrap();
        for r in [r15, r14, r13, r12, rsi, rdi, rbp, rbx] { a.pop(r).unwrap(); }
        a.ret().unwrap();
        // Indirect-branch table miss: target already in Ctx.target.
        a.set_label(&mut l_miss).unwrap();
        let i_miss = a.instructions().len();
        a.mov(x(off!(exit)), X_IND as i32).unwrap();
        a.jmp(l_save).unwrap();
        // Link tramp: [rsp] = stub data {target, slot address}. Flag-free; r14 is scratch.
        let mut l_tramp = a.create_label();
        a.set_label(&mut l_tramp).unwrap();
        let i_tramp = a.instructions().len();
        a.pop(r14).unwrap();
        a.mov(x(off!(info)), r14).unwrap();
        a.mov(x(off!(exit)), X_LINK as i32).unwrap();
        a.jmp(l_save).unwrap();
        let r = self.emit(&mut a);
        self.enter = r.at(i_enter);
        self.exit_save = r.at(i_save);
        self.exit_tail = r.at(i_tail);
        self.ind_miss = r.at(i_miss);
        self.link_tramp = r.at(i_tramp);
        self.stubs_end = self.cache_used;
    }

    /// Drop all translations (self-modifying code, cache full).
    pub fn flush(&mut self) {
        self.stats.flushes += 1;
        self.blocks.clear();
        self.by_host.clear();
        self.page_blocks.clear();
        self.incoming.clear();
        self.meta.clear();
        { let mut l = self.links.lock().unwrap(); l.slots.clear(); l.saved.clear(); l.saved_table.clear(); }
        self.cache_used = self.stubs_end;
        self.slots_used = 0;
        let miss = self.ind_miss;
        for i in 0..TABLE_LEN { unsafe { (self.mem.ctl(TABLE_OFF) as *mut u64).add(i).write(miss) }; }
        for pg in 0..self.mem.code.len() { if self.mem.code[pg] { self.mem.set_code(pg, false); } }
    }

    /// Host entry of the block at guest `pc`, translating it if needed. None: not executable.
    fn block(&mut self, pc: u64) -> Option<&Block> {
        // Translations are per mode: the same bytes decode differently in 32- and 64-bit code.
        let key = pc | (self.mode32() as u64) << 63 | (self.stepping as u64) << 62;
        if !self.blocks.contains_key(&key) {
            if self.mem.perm_at(pc) & P_X == 0 { return None; }
            // A block uses at most 2 * max_block + 1 link slots.
            if self.cache_used + (1 << 20) > self.cache_len || self.slots_used + 2 * self.max_block + 1 > SLOTS_LEN { self.flush(); }
            let m = if self.trace || self.stepping { 1 } else { self.max_block };
            let t0 = std::time::Instant::now();
            let b = translate::translate(self, pc, m)?;
            self.stats.xlate_ns += t0.elapsed().as_nanos() as u64;
            // step() translations are flushed right after use, so their pages stay writable
            // (the SMC retry steps the faulting store this way).
            if self.stepping { self.step_key = Some(key); } else {
                for pg in b.first_page..=b.last_page { self.mem.set_code(pg, true); self.page_blocks.entry(pg).or_default().push(key); }
            }
            self.by_host.insert(b.ind_entry, pc);
            self.blocks.insert(key, b);
            self.stats.blocks += 1;
        }
        self.blocks.get(&key)
    }

    /// (host start, guest pc) of every live block, sorted by host address (profiling: a sampled
    /// host pc belongs to the last block starting at or below it).
    pub fn block_map(&self) -> Vec<(u64, u64)> { self.by_host.iter().map(|(&h, &g)| (h, g)).collect() }

    /// Undo the watchdog's unlinking (see `Links::saved`).
    fn restore_links(&mut self) {
        let mut l = self.links.lock().unwrap();
        for (slot, v) in l.saved.drain(..) { unsafe { (slot as *mut u64).write_volatile(v) }; }
        if !l.saved_table.is_empty() {
            let table = self.mem.ctl(TABLE_OFF) as *mut u64;
            for (i, &v) in l.saved_table.iter().enumerate() { unsafe { table.add(i).write_volatile(v) }; }
            l.saved_table.clear();
        }
    }

    pub(crate) fn add_slot(&mut self, slot: u64, stub: u64) { self.links.lock().unwrap().slots.push((slot, stub)); }

    /// Run until a non-internal exit.
    pub fn run(&mut self) -> Exit {
        self.stop.store(false, Ordering::SeqCst);
        self.restore_links();
        loop {
            if self.stop.load(Ordering::SeqCst) || self.ctx().icount >= self.max_icount { return Exit::Stop; }
            if let Some(x) = self.run_once() { return x; }
        }
    }

    /// Execute exactly one guest instruction (trap-flag emulation): Step, or the exit it caused.
    pub fn step(&mut self) -> Exit {
        self.stepping = true;
        let r = self.run_once().unwrap_or(Exit::Step);
        self.stepping = false;
        if let Some(k) = self.step_key.take() { if let Some(b) = self.blocks.remove(&k) { self.by_host.remove(&b.ind_entry); } }
        r
    }

    /// Enter the block at Ctx.rip once. None: internal exit handled (link/indirect miss/SMC retry).
    fn run_once(&mut self) -> Option<Exit> {
        let pc = self.ctx().rip;
        let Some(b) = self.block(pc) else { return Some(Exit::ExecFault { pc }) };
        let entry = b.entry;
        let ex = self.enter_at(entry);
        match ex {
            X_LINK => {
                self.stats.links += 1;
                let d = self.ctx().info as *const u64;
                let (t, slot) = unsafe { (d.read_unaligned(), d.add(1).read_unaligned()) };
                self.ctx().rip = t;
                if self.trace { return Some(Exit::Step); }
                if !self.stop.load(Ordering::SeqCst) && !self.stepping {
                    let key = t | (self.mode32() as u64) << 63;
                    if let Some(b) = self.block(t) {
                        let h = b.entry;
                        let stub = unsafe { (slot as *const u64).read() };
                        unsafe { (slot as *mut u64).write_volatile(h) };
                        self.incoming.entry(key).or_default().push((slot, stub));
                    }
                }
                None
            }
            X_IND => {
                self.stats.ind_misses += 1;
                let t = self.ctx().target;
                self.ctx().rip = t;
                if self.trace { return Some(Exit::Step); }
                if !self.stop.load(Ordering::SeqCst) && !self.stepping {
                    if let Some(b) = self.block(t) {
                        let h = b.ind_entry;
                        unsafe { (self.mem.ctl(TABLE_OFF) as *mut u64).add((t & 0xffff) as usize).write_volatile(h) };
                    }
                }
                None
            }
            X_FAR | X_EMU => {
                let pc = self.ctx().rip;
                match emu::exec(self, pc) { Ok(()) => if self.trace { Some(Exit::Step) } else { None }, Err(x) => Some(x) }
            }
            _ => {
                let c = self.ctx();
                let (pc, info) = (c.rip, c.info);
                Some(match ex {
                    X_SYSCALL => { self.ctx().rip = info; Exit::Syscall { pc } }
                    X_INT => { self.ctx().rip = info >> 8; Exit::Interrupt { pc, vector: info as u8 } }
                    X_CPUID => { self.ctx().rip = info; Exit::Cpuid { pc } }
                    X_RDTSC => { self.ctx().rip = info; Exit::Rdtsc { pc } }
                    X_UNSUP => Exit::Unsupported { pc },
                    X_UD => Exit::InvalidOpcode { pc },
                    X_HLT => Exit::Privileged { pc },
                    X_POPF => Exit::PopfTrap { pc },
                    X_FAULT => {
                        self.stats.faults += 1;
                        let (code, addr, access) = (info as u32, self.ctx().fault_addr, info >> 32);
                        // A write to a page holding translated code: drop translations and retry.
                        if code == 0xC000_0005 && access == 1 && addr < GUEST_SIZE && self.mem.code[(addr / PAGE) as usize] && self.mem.perm_at(addr) & P_W != 0 {
                            let pg = (addr / PAGE) as usize;
                            self.invalidate_pages(pg, pg);
                            return match self.step() { Exit::Step => None, x => Some(x) };
                        }
                        Exit::Exception { pc, code, addr, access }
                    }
                    _ => panic!("xbt: bad exit {ex}"),
                })
            }
        }
    }

    fn enter_at(&mut self, host: u64) -> u64 {
        self.ctx().jump_to = host;
        self.ctx().exit = 0;
        self.stats.exits += 1;
        let f: extern "win64" fn(u64) = unsafe { std::mem::transmute(self.enter) };
        veh::ACTIVE.with(|a| a.set(self as *mut Engine));
        f(self.mem.rmem);
        veh::ACTIVE.with(|a| a.set(std::ptr::null_mut()));
        let x = self.ctx().exit;
        self.stats.by_exit[(x as usize).min(13)] += 1;
        x
    }
}

impl Drop for Engine {
    fn drop(&mut self) { unsafe { VirtualFree(self.cache as _, 0, MEM_RELEASE); } }
}

