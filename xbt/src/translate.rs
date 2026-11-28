//! Guest block -> host code. Every guest instruction is decoded, classified and re-emitted with
//! sandboxed memory operands; anything not provably safe ends the block with an exit.
use crate::mem::*;
use crate::*;
use iced_x86::code_asm::*;
use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, MemoryOperand, Mnemonic, OpAccess, OpKind, Register};

const R13: usize = 13;
const R14: usize = 14;
const R15: usize = 15;
const RSP: usize = 4;
/// Largest |disp| for which a guest stack access `[rsp + disp]` becomes `[r15 + r13 + disp]`
/// (the guard around the guest space covers it).
const STACK_DISP: i64 = 0x8000;

fn reg_index(r: Register) -> Option<usize> {
    let f = r.full_register();
    (f.is_gpr64()).then(|| f as usize - Register::RAX as usize)
}
/// GPR number `i` at `size` bytes (no legacy high-byte registers).
fn sized(i: usize, size: usize) -> Register {
    let i = i as u32;
    match size {
        8 => Register::RAX + i,
        4 => Register::EAX + i,
        2 => Register::AX + i,
        _ => if i < 4 { Register::AL + i } else if i < 8 { Register::SPL + (i - 4) } else { Register::R8L + (i - 8) },
    }
}
fn r64(i: usize) -> Register { sized(i, 8) }
fn cm(o: i64) -> MemoryOperand { MemoryOperand::with_base_displ(Register::R15, o) }
fn sandboxed() -> MemoryOperand { MemoryOperand::with_base_index(Register::R15, Register::R14) }
fn i2(code: Code, a: impl Into<Op>, b: impl Into<Op>) -> Instruction { Op::make2(code, a.into(), b.into()) }

/// Operand helper so `i2` takes registers, memory and immediates uniformly.
enum Op { R(Register), M(MemoryOperand), I(i64) }
impl From<Register> for Op { fn from(r: Register) -> Op { Op::R(r) } }
impl From<MemoryOperand> for Op { fn from(m: MemoryOperand) -> Op { Op::M(m) } }
impl From<i64> for Op { fn from(v: i64) -> Op { Op::I(v) } }
impl Op {
    fn make2(code: Code, a: Op, b: Op) -> Instruction {
        let r = match (a, b) {
            (Op::R(x), Op::R(y)) => Instruction::with2(code, x, y),
            (Op::R(x), Op::M(y)) => Instruction::with2(code, x, y),
            (Op::M(x), Op::R(y)) => Instruction::with2(code, x, y),
            (Op::R(x), Op::I(y)) => Instruction::with2(code, x, y),
            (Op::M(x), Op::I(y)) => Instruction::with2(code, x, y as i32),
            _ => unreachable!(),
        };
        r.expect("xbt: encode helper")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Normal,
    Exit(u64),
    Unsupported,
    Jmp, Jcc, Loop, Call, CallInd, JmpInd, Ret,
    Push, Pop, Pushf, Popf, Leave, BtMem, Enter, Str, Xlat, Drop, Moffs,
    /// 32-bit mode: pushad / popad.
    Pusha, Popa,
    /// 32-bit mode: inc/dec r32/r16 (0x40-0x4f), re-encoded as the ModRM form.
    IncDec,
    /// push/pop of a segment register.
    PushSeg, PopSeg,
    /// mov r/m, cs: the guest's CS, not the host's.
    MovCs,
    /// maskmovq/maskmovdqu: implicit [rdi] store, run on a rebased rdi.
    MaskMov,
    /// rdtsc/rdtscp: virtual TSC from Ctx.tsc, inline (timing loops would exit millions of times).
    Rdtsc,
    /// Far jmp/call/ret/iret: executed by the engine (may switch 32/64-bit mode).
    Far,
    /// Executed by the engine's instruction emulator (emu.rs).
    Emu,
}

fn classify(ins: &Instruction, m32: bool) -> Kind {
    use Mnemonic as M;
    if ins.is_invalid() { return Kind::Exit(X_UD); }
    // 16-bit addressing (0x67 in 32-bit mode) is computed natively by `ea`, except for string ops.
    match ins.mnemonic() {
        M::Syscall => return Kind::Exit(X_SYSCALL),
        M::Int | M::Int3 | M::Int1 => return Kind::Exit(X_INT),
        M::Cpuid => return Kind::Exit(X_CPUID),
        M::Rdtsc | M::Rdtscp => return Kind::Rdtsc,
        M::Ud0 | M::Ud1 | M::Ud2 => return Kind::Exit(X_UD),
        M::Hlt | M::Cli | M::Sti | M::In | M::Out | M::Insb | M::Insw | M::Insd | M::Outsb | M::Outsw | M::Outsd
        | M::Sysenter | M::Sysexit | M::Sysret | M::Swapgs | M::Rdmsr | M::Wrmsr | M::Invd | M::Wbinvd | M::Invlpg
        | M::Lgdt | M::Lidt | M::Lldt | M::Ltr | M::Lmsw | M::Clts | M::Xsetbv | M::Xsaves | M::Xrstors | M::Rdpmc => return Kind::Exit(X_HLT),
        // Far transfers (mode switches included) run in the engine.
        M::Iret | M::Iretd | M::Iretq | M::Retf => return Kind::Far,
        // Host-state reads (descriptor tables, selectors) get Windows-like values, legacy 32-bit
        // instructions with no 64-bit encoding: the engine emulates them.
        M::Sgdt | M::Sidt | M::Sldt | M::Str | M::Smsw | M::Lar | M::Lsl | M::Verr | M::Verw | M::Rdpid
        | M::Lss | M::Lfs | M::Lgs | M::Les | M::Lds | M::Bound | M::Arpl | M::Into | M::Salc
        | M::Daa | M::Das | M::Aaa | M::Aas | M::Aam | M::Aad | M::Pusha | M::Popa => return Kind::Emu,
        M::Pushad => return Kind::Pusha,
        M::Popad => return Kind::Popa,
        M::Maskmovq | M::Maskmovdqu | M::Vmaskmovdqu => return Kind::MaskMov,
        M::Serialize => return Kind::Normal,
        // What user mode on Windows traps on, or features the guest CPUID hides (TSX, WAITPKG,
        // MOVDIR64B, ENQCMD, AMX, PKU, CLZERO, FSGSBASE is not enabled for user mode).
        M::Rdfsbase | M::Rdgsbase | M::Wrfsbase | M::Wrgsbase | M::Wrpkru | M::Rdpkru | M::Jmpe
        | M::Xbegin | M::Xabort | M::Xend | M::Movdir64b | M::Enqcmd | M::Enqcmds | M::Clzero
        | M::Monitor | M::Monitorx | M::Mwait | M::Mwaitx | M::Umonitor | M::Umwait | M::Tpause
        | M::Tileloadd | M::Tileloaddt1 | M::Tilestored | M::Ldtilecfg | M::Sttilecfg
        | M::Encls | M::Enclu | M::Enclv | M::Vmcall | M::Vmmcall | M::Vmfunc | M::Getsec | M::Pconfig | M::Seamcall
        | M::Uiret | M::Senduipi | M::Testui | M::Clui | M::Stui => return Kind::Exit(X_UD),
        M::Hreset => return Kind::Exit(X_HLT),
        M::Bt | M::Bts | M::Btr | M::Btc if ins.op0_kind() == OpKind::Memory && ins.op1_kind() == OpKind::Register => return Kind::BtMem,
        M::Enter => return if ins.immediate8_2nd() == 0 && ins.code() == if m32 { Code::Enterd_imm16_imm8 } else { Code::Enterq_imm16_imm8 } { Kind::Enter } else { Kind::Emu },
        M::Leave => return if ins.code() == if m32 { Code::Leaved } else { Code::Leaveq } { Kind::Leave } else { Kind::Emu },
        M::Popf | M::Popfd | M::Popfq => return Kind::Popf,
        M::Pushf | M::Pushfd | M::Pushfq => return Kind::Pushf,
        M::Xlatb => return Kind::Xlat,
        M::Nop | M::Prefetch | M::Prefetchw | M::Prefetchnta | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchwt1
        | M::Prefetchit0 | M::Prefetchit1 => return if ins.op_count() > 0 { Kind::Drop } else { Kind::Normal },
        M::Movsb | M::Movsw | M::Movsd | M::Movsq | M::Stosb | M::Stosw | M::Stosd | M::Stosq | M::Lodsb | M::Lodsw | M::Lodsd | M::Lodsq
        | M::Cmpsb | M::Cmpsw | M::Cmpsd | M::Cmpsq | M::Scasb | M::Scasw | M::Scasd | M::Scasq
            if (0..ins.op_count()).any(|i| matches!(ins.op_kind(i), OpKind::MemorySegRSI | OpKind::MemoryESRDI | OpKind::MemorySegESI | OpKind::MemoryESEDI | OpKind::MemorySegSI | OpKind::MemoryESDI)) => {
            // 32-bit (ESI/EDI) forms are rebased like the 64-bit ones; a FS/GS source adds the segment base.
            let ok = (0..ins.op_count()).all(|i| !matches!(ins.op_kind(i), OpKind::MemorySegSI | OpKind::MemoryESDI));
            return if ok { Kind::Str } else { Kind::Unsupported };
        }
        _ => {}
    }
    if matches!(ins.code(), Code::Mov_AL_moffs8 | Code::Mov_AX_moffs16 | Code::Mov_EAX_moffs32 | Code::Mov_RAX_moffs64
        | Code::Mov_moffs8_AL | Code::Mov_moffs16_AX | Code::Mov_moffs32_EAX | Code::Mov_moffs64_RAX) { return Kind::Moffs; }
    let near = if m32 { OpKind::NearBranch32 } else { OpKind::NearBranch64 };
    let far = |k: OpKind| matches!(k, OpKind::FarBranch16 | OpKind::FarBranch32);
    match ins.flow_control() {
        FlowControl::Next => {}
        FlowControl::UnconditionalBranch => return if ins.op0_kind() == near { Kind::Jmp } else if far(ins.op0_kind()) { Kind::Far } else { Kind::Unsupported },
        FlowControl::ConditionalBranch => return match ins.mnemonic() {
            M::Loop | M::Loope | M::Loopne | M::Jrcxz | M::Jecxz => if matches!(ins.code(), Code::Loop_rel8_64_RCX | Code::Loope_rel8_64_RCX | Code::Loopne_rel8_64_RCX | Code::Jrcxz_rel8_64 | Code::Jecxz_rel8_64
                | Code::Loop_rel8_32_ECX | Code::Loope_rel8_32_ECX | Code::Loopne_rel8_32_ECX | Code::Jecxz_rel8_32) && ins.op0_kind() == near { Kind::Loop } else { Kind::Unsupported },
            _ if ins.op0_kind() == near => Kind::Jcc,
            _ => Kind::Unsupported,
        },
        FlowControl::Call => return if ins.op0_kind() == near { Kind::Call } else if far(ins.op0_kind()) { Kind::Far } else { Kind::Unsupported },
        FlowControl::IndirectCall => return match ins.code() {
            Code::Call_rm64 if !m32 => Kind::CallInd, Code::Call_rm32 if m32 => Kind::CallInd,
            Code::Call_m1616 | Code::Call_m1632 | Code::Call_m1664 => Kind::Far, _ => Kind::Unsupported },
        FlowControl::IndirectBranch => return match ins.code() {
            Code::Jmp_rm64 if !m32 => Kind::JmpInd, Code::Jmp_rm32 if m32 => Kind::JmpInd,
            Code::Jmp_m1616 | Code::Jmp_m1632 | Code::Jmp_m1664 => Kind::Far, _ => Kind::Unsupported },
        FlowControl::Return => return if matches!(ins.code(), Code::Retnq | Code::Retnq_imm16) && !m32 || matches!(ins.code(), Code::Retnd | Code::Retnd_imm16) && m32 { Kind::Ret } else { Kind::Unsupported },
        _ => return Kind::Unsupported,
    }
    // Gathers/scatters address one element per vector lane: the engine runs them (AVX2); the guest
    // CPUID hides AVX-512, so its VSIB forms trap like on a CPU without it.
    if ins.is_vsib() { return if ins.encoding() == iced_x86::EncodingKind::VEX { Kind::Emu } else { Kind::Exit(X_UD) }; }
    for i in 0..ins.op_count() {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if r.is_cr() || r.is_dr() || r.is_tr() || r.is_bnd() || r.is_tmm() { return Kind::Unsupported; }
                // Selectors: reads see Windows values (the host's, except CS, which follows the guest
                // mode); writes are ignored (flat segments, FS/GS bases are kept by the emulator).
                if r.is_segment_register() {
                    match ins.mnemonic() {
                        M::Mov if i == 0 => return Kind::Drop,
                        M::Mov if r == Register::CS => return Kind::MovCs,
                        M::Mov => {}
                        M::Push => return Kind::PushSeg,
                        M::Pop => return Kind::PopSeg,
                        _ => return Kind::Unsupported,
                    }
                }
            }
            OpKind::Memory => {}
            OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
            | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {}
            _ => return Kind::Unsupported,
        }
    }
    match ins.mnemonic() {
        M::Push => return Kind::Push,
        M::Pop => return Kind::Pop,
        _ => {}
    }
    // 32-bit guests: anything with no 64-bit encoding must not be emitted as is.
    if m32 && !ins.op_code().mode64() {
        return if matches!(ins.code(), Code::Inc_r32 | Code::Dec_r32 | Code::Inc_r16 | Code::Dec_r16) { Kind::IncDec } else { Kind::Emu };
    }
    Kind::Normal
}

/// One pending direct link: `jmp [slot]` -> stub (unlinked) or the target block (linked).
struct Link { slot: i64, stub: CodeLabel, target: u64, at: usize }

struct Tx<'e> {
    e: &'e mut Engine,
    /// Translating 32-bit (compatibility mode) guest code.
    m32: bool,
    a: CodeAssembler,
    info: InstructionInfoFactory,
    links: Vec<Link>,
    /// (instruction index, guest pc, borrows, rebased)
    metas: Vec<(usize, u64, Vec<(u8, u8)>, bool)>,
}

impl Tx<'_> {
    /// Guest-derived instructions carry their guest IP, which the block encoder would treat as a
    /// branch-target identity: clear it (no emitted guest instruction is IP-relative).
    fn add(&mut self, mut i: Instruction) { i.set_ip(0); self.a.add_instruction(i).expect("xbt: add_instruction"); }
    fn mark(&mut self, pc: u64, borrows: Vec<(u8, u8)>, rebased: bool) { let n = self.a.instructions().len(); self.metas.push((n, pc, borrows, rebased)); }
    fn mov_r14_imm32(&mut self, v: u64) { self.add(i2(Code::Mov_r32_imm32, Register::R14D, v as u32 as i64)); }
    fn st(&mut self, o: i64, r: Register) { self.add(i2(Code::Mov_rm64_r64, cm(o), r)); }
    fn ld(&mut self, r: Register, o: i64) { self.add(i2(Code::Mov_r64_rm64, r, cm(o))); }

    /// Leave the block: Ctx.rip = pc, Ctx.info = info, Ctx.exit = code.
    fn mov_r14_imm64(&mut self, v: u64) { self.add(Instruction::with2(Code::Mov_r64_imm64, Register::R14, v).unwrap()); }

    fn exit(&mut self, code: u64, pc: u64, info: u64) {
        self.mov_r14_imm64(pc);
        self.st(off!(rip), Register::R14);
        self.add(Instruction::with2(Code::Mov_r64_imm64, Register::R14, info).unwrap());
        self.st(off!(info), Register::R14);
        self.add(i2(Code::Mov_rm64_imm32, cm(off!(exit)), code as i64));
        let t = self.e.exit_save;
        self.a.jmp(t).unwrap();
    }

    /// Direct transfer to guest `target` through a patchable slot.
    fn link(&mut self, target: u64) {
        let slot = SLOTS_OFF + 8 * self.e.slots_used as i64;
        self.e.slots_used += 1;
        let stub = self.a.create_label();
        self.add(Instruction::with1(Code::Jmp_rm64, cm(slot)).unwrap());
        self.links.push(Link { slot, stub, target, at: 0 });
    }

    /// r14 = guest target (64-bit); dispatch through the indirect-branch table.
    fn indirect(&mut self) {
        self.st(off!(target), Register::R14);
        self.add(i2(Code::Movzx_r32_rm16, Register::R14D, Register::R14W));
        self.table_jump();
    }
    /// r14 = table index: jump to the table entry.
    fn table_jump(&mut self) {
        self.add(Instruction::with1(Code::Jmp_rm64, MemoryOperand::new(Register::R15, Register::R14, 8, TABLE_OFF, 1, false, Register::None)).unwrap());
    }

    /// Guest stack slot [guest rsp + d] as a host operand.
    fn stk(d: i64) -> MemoryOperand { MemoryOperand::new(Register::R15, Register::R13, 1, d, if d == 0 { 0 } else { 1 }, false, Register::None) }
    /// guest rsp += d, wrapping in 32 bits, flag-free.
    fn rsp_add(&mut self, d: i64) {
        if d != 0 { self.add(i2(Code::Lea_r32_m, Register::R13D, MemoryOperand::with_base_displ(Register::R13, d))); }
    }

    /// Push the guest return address (clobbers r14).
    fn push_ret(&mut self, pc: u64, ret: u64) {
        self.mov_r14_imm64(ret);
        self.mark(pc, vec![], false);
        if self.m32 { self.add(i2(Code::Mov_rm32_r32, Self::stk(-4), Register::R14D)); self.rsp_add(-4); return; }
        self.add(i2(Code::Mov_rm64_r64, Self::stk(-8), Register::R14));
        self.rsp_add(-8);
    }

    /// Every memory access must be the explicit operand or an implicit stack access; anything else
    /// (an implicit [rdi], [rax], a strided tile, ...) is not modelled and must not run natively.
    fn implicit_ok(&mut self, ins: &Instruction) -> bool {
        let explicit = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
        let stack = ins.is_stack_instruction();
        let (b, x) = (ins.memory_base(), ins.memory_index());
        let riprel = ins.is_ip_rel_memory_operand();
        // Per opcode: does InstructionInfo report memory beyond the explicit operand? (0 = not yet known)
        let c = ins.code() as usize;
        if self.e.plain_mem.len() <= c { self.e.plain_mem.resize(c + 1, 0); }
        if self.e.plain_mem[c] == 1 { return true; }
        let mems = self.info.info(ins).used_memory().len();
        if self.e.plain_mem[c] == 0 { self.e.plain_mem[c] = if mems == explicit as usize { 1 } else { 2 }; if mems == explicit as usize { return true; } }
        self.info.info(ins).used_memory().iter().all(|m| {
            (explicit && (m.base() == b || riprel && matches!(m.base(), Register::None | Register::RIP | Register::EIP)) && m.index() == x)
                || (stack && matches!(m.base(), Register::RSP | Register::ESP))
                || (explicit && ins.mnemonic() == Mnemonic::Lea)
        })
    }

    /// Registers the instruction touches (explicitly or implicitly), as GPR numbers.
    fn used(&mut self, ins: &Instruction) -> u32 {
        let mut m = 0u32;
        for u in self.info.info(ins).used_registers() { if let Some(i) = reg_index(u.register()) { m |= 1 << i; } }
        for i in 0..ins.op_count() { if ins.op_kind(i) == OpKind::Register { if let Some(r) = reg_index(ins.op_register(i)) { m |= 1 << r; } } }
        for r in [ins.memory_base(), ins.memory_index()] { if let Some(i) = reg_index(r) { m |= 1 << i; } }
        m
    }

    fn writes(&mut self, ins: &Instruction, reg: usize) -> bool {
        self.info.info(ins).used_registers().iter().any(|u| reg_index(u.register()) == Some(reg)
            && matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite))
    }

    /// r14 = 32-bit guest effective address of `ins`'s memory operand (registers already renamed:
    /// guest rsp = r13, no virtual registers). Adds the fs/gs base from Ctx. Flag-free.
    fn ea(&mut self, ins: &Instruction, scratch: Option<Register>) {
        let (base, index, scale, disp) = (ins.memory_base(), ins.memory_index(), ins.memory_index_scale(), ins.memory_displacement64() as i64);
        if base == Register::RIP || base == Register::EIP {
            self.mov_r14_imm32(ins.memory_displacement64());
        } else if base == Register::None && index == Register::None {
            self.mov_r14_imm32(disp as u64);
        } else if base.size() == 2 || index.size() == 2 {
            // 16-bit addressing: sum in 32 bits on the full registers, keep the low word (flag-free).
            let full = |r: Register| if r == Register::None { r } else { sized(reg_index(r).unwrap(), 8) };
            let m = MemoryOperand::new(full(base), full(index), scale.max(1), disp as i16 as i64, if disp == 0 { 0 } else { 1 }, false, Register::None);
            self.add(i2(Code::Lea_r32_m, Register::R14D, m));
            self.add(i2(Code::Movzx_r32_rm16, Register::R14D, Register::R14W));
        } else {
            let wide = base.size() == 8 || index.size() == 8;
            let d = if wide { disp } else { disp as i32 as i64 };
            let m = MemoryOperand::new(base, index, scale, d, if d == 0 { 0 } else { 1 }, false, Register::None);
            self.add(i2(Code::Lea_r32_m, Register::R14D, m));
        }
        let seg = ins.segment_prefix();
        if matches!(seg, Register::FS | Register::GS) {
            let so = if seg == Register::FS { off!(fs_base) } else { off!(gs_base) };
            let s = scratch.expect("segment base needs a scratch register");
            self.ld(s, so);
            self.add(i2(Code::Lea_r32_m, Register::R14D, MemoryOperand::with_base_index(Register::R14, s)));
        }
    }

    /// Pick `n` distinct host GPRs among rax..r12 (not rsp) that `used` does not touch.
    fn pick(used: u32, n: usize) -> Vec<usize> {
        let v: Vec<usize> = (0..13).filter(|&i| i != RSP && used & (1 << i) == 0).take(n).collect();
        assert_eq!(v.len(), n, "xbt: no free register to borrow");
        v
    }

    /// Borrow host registers for the virtual guest registers (r13/r14/r15) named in `ins` and
    /// rename them (and guest rsp -> host r13). Returns (renamed instruction, [(virt, host)],
    /// register-operand virtual mask, segment scratch).
    fn rename(&mut self, orig: &Instruction, seg_scratch: bool) -> (Instruction, Vec<(usize, usize)>, u32, Option<Register>) {
        let mut ins = *orig;
        let has_mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
        let virt = |i: usize| i == R13 || i == R14 || i == R15;
        let mut vreg = 0u32;
        let mut vmem = 0u32;
        for i in 0..ins.op_count() {
            if ins.op_kind(i) == OpKind::Register { if let Some(r) = reg_index(ins.op_register(i)) { if virt(r) { vreg |= 1 << r; } } }
        }
        if has_mem { for r in [ins.memory_base(), ins.memory_index()] { if let Some(i) = reg_index(r) { if virt(i) { vmem |= 1 << i; } } } }
        let virts: Vec<usize> = [R13, R14, R15].into_iter().filter(|&v| (vreg | vmem) & (1 << v) != 0).collect();
        let n = virts.len() + seg_scratch as usize;
        let used = if n == 0 { 0 } else { self.used(&ins) }; // most instructions borrow nothing
        let hosts = Self::pick(used, n);
        let map: Vec<(usize, usize)> = virts.iter().copied().zip(hosts.iter().copied()).collect();
        for &(v, h) in &map { self.st(spill_off(h), r64(h)); self.ld(r64(h), gpr_off(v)); }
        let seg = seg_scratch.then(|| hosts[virts.len()]);
        if let Some(s) = seg { self.st(spill_off(s), r64(s)); }
        let ren = |r: Register| -> Register {
            match reg_index(r) {
                Some(RSP) if r.size() > 0 => sized(R13, r.size()),
                Some(i) if virt(i) => sized(map.iter().find(|&&(v, _)| v == i).unwrap().1, r.size()),
                _ => r,
            }
        };
        for i in 0..ins.op_count() { if ins.op_kind(i) == OpKind::Register { let r = ren(ins.op_register(i)); ins.set_op_register(i, r); } }
        if has_mem {
            let (b, x) = (ins.memory_base(), ins.memory_index());
            if b != Register::RIP && b != Register::EIP { ins.set_memory_base(ren(b)); }
            ins.set_memory_index(ren(x));
        }
        (ins, map, vreg, seg.map(r64))
    }

    /// Release borrowed registers: write register-operand virtuals back to Ctx, restore hosts.
    fn unborrow(&mut self, map: &[(usize, usize)], only: Option<u32>) {
        for &(v, h) in map {
            if only.is_some_and(|m| m & (1 << v) == 0) { continue; }
            self.st(gpr_off(v), r64(h));
            self.ld(r64(h), spill_off(h));
        }
    }

    /// Generic instruction: rename registers, sandbox the memory operand, emit.
    fn generic(&mut self, orig: &Instruction) {
        let pc = orig.ip();
        if orig.is_stack_instruction() { self.exit(X_UNSUP, pc, 0); return; }
        let has_mem = (0..orig.op_count()).any(|i| orig.op_kind(i) == OpKind::Memory);
        let is_lea = orig.mnemonic() == Mnemonic::Lea;
        let seg_base = has_mem && !is_lea && matches!(orig.segment_prefix(), Register::FS | Register::GS);
        // AH/CH/DH/BH cannot be encoded with the REX prefix the sandboxed memory operand needs:
        // work on a copy in a borrowed AL..BL register (movzx/mov are flag-free).
        let high: Vec<(u32, Register)> = (0..orig.op_count()).filter(|&i| orig.op_kind(i) == OpKind::Register
            && matches!(orig.op_register(i), Register::AH | Register::CH | Register::DH | Register::BH)).map(|i| (i, orig.op_register(i))).collect();
        let mut hfix: Vec<(Register, usize, bool)> = vec![];
        let mut orig2 = *orig;
        if has_mem && !is_lea && !high.is_empty() {
            let mut used = self.used(orig);
            for &(i, h) in &high {
                let Some(l) = [1usize, 2, 3, 0].into_iter().find(|&l| used & (1 << l) == 0) else { self.exit(X_UNSUP, pc, 0); return; };
                used |= 1 << l;
                let w = self.writes_reg(orig, h);
                self.st(spill_off(l), r64(l));
                self.add(i2(Code::Movzx_r32_rm8, sized(l, 4), h));
                orig2.set_op_register(i, sized(l, 1));
                hfix.push((h, l, w));
            }
        }
        let orig = &orig2;
        let (mut ins, map, vreg, seg) = self.rename(orig, seg_base);
        let mut borrows: Vec<(u8, u8)> = map.iter().filter(|&&(v, _)| vreg & (1 << v) != 0).map(|&(v, h)| (h as u8, v as u8)).collect();
        borrows.extend(hfix.iter().map(|&(_, l, _)| (l as u8, 0xff)));
        let addr_only: u32 = map.iter().filter(|&&(v, _)| vreg & (1 << v) == 0).fold(0, |m, &(v, _)| m | 1 << v);
        if is_lea {
            // No memory access: the renamed lea computes the guest value directly.
            if orig.is_ip_rel_memory_operand() {
                let (dst, v) = (ins.op0_register(), orig.memory_displacement64());
                match dst.size() {
                    2 => self.add(i2(Code::Mov_r16_imm16, dst, v as u16 as i64)),
                    8 if v > u32::MAX as u64 => self.add(Instruction::with2(Code::Mov_r64_imm64, dst, v).unwrap()),
                    _ => self.add(i2(Code::Mov_r32_imm32, sized(reg_index(dst).unwrap(), 4), v as u32 as i64)),
                }
            } else {
                ins.set_segment_prefix(Register::None);
                self.add(ins);
            }
            self.unborrow(&map, None);
        } else if has_mem {
            let disp = ins.memory_displacement64() as i64;
            let native_stack = !seg_base && matches!(ins.memory_base(), Register::R13 | Register::R13D) && ins.memory_index() == Register::None && disp.abs() <= STACK_DISP;
            if native_stack {
                ins.set_memory_base(Register::R15);
                ins.set_memory_index(Register::R13);
                ins.set_memory_index_scale(1);
                ins.set_memory_displ_size(if disp == 0 { 0 } else { 1 });
            } else {
                self.ea(&ins, seg);
                // Address-only borrows are released before the access.
                self.unborrow(&map, Some(addr_only));
                if let Some(s) = seg { self.ld(s, spill_off(s as usize - Register::RAX as usize)); }
                ins.set_memory_base(Register::R15);
                ins.set_memory_index(Register::R14);
                ins.set_memory_index_scale(1);
                ins.set_memory_displacement64(0);
                ins.set_memory_displ_size(0);
            }
            ins.set_segment_prefix(Register::None);
            self.mark(pc, borrows, false);
            check_safe(&ins);
            self.add(ins);
            self.unborrow(&map, Some(if native_stack { u32::MAX } else { vreg }));
        } else {
            self.mark(pc, borrows, false);
            check_safe(&ins);
            self.add(ins);
            self.unborrow(&map, None);
        }
        if self.writes(orig, RSP) { self.add(i2(Code::Mov_r32_rm32, Register::R13D, Register::R13D)); }
        for (h, l, w) in hfix {
            if w { self.add(i2(Code::Mov_r8_rm8, h, sized(l, 1))); }
            self.ld(r64(l), spill_off(l));
        }
    }

    /// Does `ins` write exactly register `r` (e.g. AH, not RAX)?
    fn writes_reg(&mut self, ins: &Instruction, r: Register) -> bool {
        self.info.info(ins).used_registers().iter().any(|u| u.register() == r
            && matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite))
    }

    /// bt/bts/btr/btc m, r: the register bit offset can address memory far from the operand, so
    /// compute the byte address (EA + (off sar log2 S) * S/8, truncated into the sandbox) and the
    /// in-operand bit (off & (S-1)) under saved flags, then run the real instruction on them.
    fn bt_mem(&mut self, orig: &Instruction) {
        let pc = orig.ip();
        let size = orig.op1_register().size();
        let seg = matches!(orig.segment_prefix(), Register::FS | Register::GS);
        let (mut ins, map, _, segs) = self.rename(orig, seg);
        let mut used = self.used(&ins);
        for &(_, h) in &map { used |= 1 << h; }
        if let Some(s) = segs { used |= 1 << (s as usize - Register::RAX as usize); }
        let x = Self::pick(used, 1)[0];
        let off = ins.op1_register();
        self.st(spill_off(x), r64(x));
        self.add(Instruction::with(Code::Pushfq));
        self.ea(&ins, segs);
        if let Some(s) = segs { self.ld(s, spill_off(s as usize - Register::RAX as usize)); }
        match size {
            8 => self.add(i2(Code::Mov_r64_rm64, r64(x), off)),
            4 => self.add(i2(Code::Movsxd_r64_rm32, r64(x), off)),
            _ => self.add(i2(Code::Movsx_r64_rm16, r64(x), off)),
        }
        let shift = match size { 8 => 6, 4 => 5, _ => 4 };
        self.add(i2(Code::Sar_rm64_imm8, r64(x), shift as i64));
        self.add(i2(Code::Lea_r32_m, Register::R14D, MemoryOperand::new(Register::R14, r64(x), size as u32, 0, 0, false, Register::None)));
        match size {
            8 => self.add(i2(Code::Mov_r64_rm64, r64(x), off)),
            4 => self.add(i2(Code::Mov_r32_rm32, sized(x, 4), off)),
            _ => self.add(i2(Code::Movzx_r32_rm16, sized(x, 4), off)),
        }
        self.add(i2(Code::And_rm32_imm8, sized(x, 4), (size * 8 - 1) as i64));
        self.add(Instruction::with(Code::Popfq));
        self.unborrow(&map, None);
        ins.set_op1_register(sized(x, size));
        ins.set_memory_base(Register::R15);
        ins.set_memory_index(Register::R14);
        ins.set_memory_index_scale(1);
        ins.set_memory_displacement64(0);
        ins.set_memory_displ_size(0);
        ins.set_segment_prefix(Register::None);
        self.mark(pc, vec![(x as u8, 0xff)], false);
        check_safe(&ins);
        self.add(ins);
        self.ld(r64(x), spill_off(x));
    }

    /// r14 = 64-bit value at the memory operand of `ins` (guest-derived, any register use).
    fn load_mem_r14(&mut self, ins: &Instruction, size: usize) {
        let mut ld = match size {
            2 => i2(Code::Mov_r16_rm16, Register::AX, MemoryOperand::with_base(Register::RAX)),
            4 => i2(Code::Mov_r32_rm32, Register::EAX, MemoryOperand::with_base(Register::RAX)),
            _ => i2(Code::Mov_r64_rm64, Register::RAX, MemoryOperand::with_base(Register::RAX)),
        };
        ld.set_memory_base(ins.memory_base());
        ld.set_memory_index(ins.memory_index());
        ld.set_memory_index_scale(ins.memory_index_scale());
        ld.set_memory_displacement64(ins.memory_displacement64());
        ld.set_memory_displ_size(ins.memory_displ_size());
        ld.set_segment_prefix(ins.segment_prefix());
        let seg = matches!(ld.segment_prefix(), Register::FS | Register::GS);
        let (r, map, _, s) = self.rename(&ld, seg);
        self.ea(&r, s);
        if let Some(s) = s { self.ld(s, spill_off(s as usize - Register::RAX as usize)); }
        self.unborrow(&map, None);
        self.mark(ins.ip(), vec![], false);
        match size {
            2 => self.add(i2(Code::Mov_r16_rm16, Register::R14W, sandboxed())),
            4 => self.add(i2(Code::Mov_r32_rm32, Register::R14D, sandboxed())),
            _ => self.add(i2(Code::Mov_r64_rm64, Register::R14, sandboxed())),
        }
    }

    /// r14 = branch target of an indirect jmp/call operand.
    fn ind_target(&mut self, ins: &Instruction) {
        if ins.op0_kind() == OpKind::Register {
            match reg_index(ins.op0_register()).unwrap() {
                v @ (R13 | R14 | R15) => self.ld(Register::R14, gpr_off(v)),
                RSP => self.add(i2(Code::Mov_r64_rm64, Register::R14, Register::R13)),
                r if self.m32 => self.add(i2(Code::Mov_r32_rm32, Register::R14D, sized(r, 4))),
                r => self.add(i2(Code::Mov_r64_rm64, Register::R14, r64(r))),
            }
        } else {
            let n = if self.m32 { 4 } else { 8 };
            self.load_mem_r14(ins, n);
        }
    }

    fn jcc(&mut self, cc: ConditionCode, l: CodeLabel) {
        use ConditionCode as C;
        let a = &mut self.a;
        match cc {
            C::o => a.jo(l), C::no => a.jno(l), C::b => a.jb(l), C::ae => a.jae(l), C::e => a.je(l), C::ne => a.jne(l),
            C::be => a.jbe(l), C::a => a.ja(l), C::s => a.js(l), C::ns => a.jns(l), C::p => a.jp(l), C::np => a.jnp(l),
            C::l => a.jl(l), C::ge => a.jge(l), C::le => a.jle(l), C::g => a.jg(l), C::None => unreachable!(),
        }.unwrap();
    }

    fn insn(&mut self, ins: &Instruction, kind: Kind) {
        let (pc, next) = (ins.ip(), ins.next_ip());
        if matches!(kind, Kind::Normal | Kind::Push | Kind::Pop) && !self.implicit_ok(ins) { self.exit(X_UNSUP, pc, 0); return; }
        match kind {
            Kind::Normal => self.generic(ins),
            Kind::Drop => {}
            Kind::Exit(code) => {
                let info = match code {
                    X_SYSCALL | X_CPUID | X_RDTSC => next,
                    X_INT => {
                        let v = match ins.mnemonic() { Mnemonic::Int3 => 3, Mnemonic::Int1 => 1, _ => ins.immediate8() as u64 };
                        v | next << 8
                    }
                    _ => 0,
                };
                self.exit(code, pc, info);
            }
            Kind::Unsupported => self.exit(X_UNSUP, pc, 0),
            Kind::Far => self.exit(X_FAR, pc, 0),
            Kind::Emu => self.exit(X_EMU, pc, 0),
            Kind::Jmp => self.link(ins.near_branch_target()),
            Kind::Loop if self.m32 => {
                // ecx-based loop/jecxz: lea/mov on ecx zero-extend, so jrcxz tests ecx (all flag-free).
                let mut not_taken = self.a.create_label();
                let mut taken = self.a.create_label();
                if ins.mnemonic() == Mnemonic::Jecxz {
                    self.add(i2(Code::Mov_r32_rm32, Register::ECX, Register::ECX));
                    self.a.jrcxz(taken).unwrap();
                    self.a.jmp(not_taken).unwrap();
                } else {
                    self.add(i2(Code::Lea_r32_m, Register::ECX, MemoryOperand::with_base_displ(Register::RCX, -1)));
                    self.a.jrcxz(not_taken).unwrap();
                    match ins.mnemonic() { Mnemonic::Loope => self.a.jne(not_taken).unwrap(), Mnemonic::Loopne => self.a.je(not_taken).unwrap(), _ => {} }
                    self.a.jmp(taken).unwrap();
                }
                self.a.set_label(&mut not_taken).unwrap();
                self.link(next);
                self.a.set_label(&mut taken).unwrap();
                self.link(ins.near_branch_target());
            }
            Kind::Jcc | Kind::Loop => {
                let mut taken = self.a.create_label();
                match ins.mnemonic() {
                    Mnemonic::Loop => self.a.loop_(taken).unwrap(),
                    Mnemonic::Loope => self.a.loope(taken).unwrap(),
                    Mnemonic::Loopne => self.a.loopne(taken).unwrap(),
                    Mnemonic::Jrcxz => self.a.jrcxz(taken).unwrap(),
                    Mnemonic::Jecxz => self.a.jecxz(taken).unwrap(),
                    _ => self.jcc(ins.condition_code(), taken),
                }
                self.link(next);
                self.a.set_label(&mut taken).unwrap();
                self.link(ins.near_branch_target());
            }
            Kind::Call => { self.push_ret(pc, next); self.link(ins.near_branch_target()); }
            Kind::CallInd => {
                self.ind_target(ins);
                self.st(off!(target), Register::R14);
                self.push_ret(pc, next);
                self.add(i2(Code::Movzx_r32_rm16, Register::R14D, cm(off!(target))));
                self.table_jump();
            }
            Kind::JmpInd => { self.ind_target(ins); self.indirect(); }
            Kind::Ret => {
                self.mark(pc, vec![], false);
                let w = if self.m32 { 4 } else { 8 };
                if self.m32 { self.add(i2(Code::Mov_r32_rm32, Register::R14D, Self::stk(0))); } else { self.add(i2(Code::Mov_r64_rm64, Register::R14, Self::stk(0))); }
                let extra = if matches!(ins.code(), Code::Retnq_imm16 | Code::Retnd_imm16) { ins.immediate16() as i64 } else { 0 };
                self.rsp_add(w + extra);
                self.indirect();
            }
            Kind::Push | Kind::Pop => self.push_pop(ins, kind == Kind::Push),
            Kind::BtMem => self.bt_mem(ins),
            Kind::Pushf => {
                let n = -(ins.stack_pointer_increment() as i64);
                self.add(Instruction::with(Code::Pushfq));
                self.add(Instruction::with1(Code::Pop_r64, Register::R14).unwrap());
                self.mark(pc, vec![], false);
                match n { 2 => self.add(i2(Code::Mov_rm16_r16, Self::stk(-2), Register::R14W)), 4 => self.add(i2(Code::Mov_rm32_r32, Self::stk(-4), Register::R14D)), _ => self.add(i2(Code::Mov_rm64_r64, Self::stk(-8), Register::R14)) }
                self.rsp_add(-n);
            }
            Kind::Popf => {
                let mut trap = self.a.create_label();
                let mut done = self.a.create_label();
                let n = ins.stack_pointer_increment() as i64;
                if n == 2 {
                    self.add(Instruction::with(Code::Pushfq));
                    self.add(Instruction::with1(Code::Pop_r64, Register::R14).unwrap());
                    self.mark(pc, vec![], false);
                    self.add(i2(Code::Mov_r16_rm16, Register::R14W, Self::stk(0)));
                } else if n == 4 {
                    self.mark(pc, vec![], false);
                    self.add(i2(Code::Mov_r32_rm32, Register::R14D, Self::stk(0)));
                } else {
                    self.mark(pc, vec![], false);
                    self.add(i2(Code::Mov_r64_rm64, Register::R14, Self::stk(0)));
                }
                self.a.bt(r14, 8).unwrap();
                self.a.jc(trap).unwrap();
                self.a.btr(r14, 18).unwrap();
                self.a.push(r14).unwrap();
                self.a.popfq().unwrap();
                self.rsp_add(n);
                self.a.jmp(done).unwrap();
                self.a.set_label(&mut trap).unwrap();
                self.exit(X_POPF, pc, 0);
                self.a.set_label(&mut done).unwrap();
                self.a.nop().unwrap();
            }
            Kind::Leave => {
                // Load the saved rbp before touching rsp so a fault leaves the state untouched.
                let w = if self.m32 { 4 } else { 8 };
                self.add(i2(Code::Lea_r32_m, Register::R14D, MemoryOperand::with_base(Register::RBP)));
                self.mark(pc, vec![], false);
                if self.m32 { self.add(i2(Code::Mov_r32_rm32, Register::R14D, sandboxed())); } else { self.add(i2(Code::Mov_r64_rm64, Register::R14, sandboxed())); }
                self.add(i2(Code::Lea_r32_m, Register::R13D, MemoryOperand::with_base_displ(Register::RBP, w)));
                self.add(i2(Code::Mov_r64_rm64, Register::RBP, Register::R14));
            }
            Kind::Enter => {
                self.mark(pc, vec![], false);
                let w = if self.m32 { 4 } else { 8 };
                if self.m32 { self.add(i2(Code::Mov_rm32_r32, Self::stk(-4), Register::EBP)); } else { self.add(i2(Code::Mov_rm64_r64, Self::stk(-8), Register::RBP)); }
                self.rsp_add(-w);
                self.add(i2(Code::Mov_r64_rm64, Register::RBP, Register::R13));
                self.rsp_add(-(ins.immediate16() as i64));
            }
            Kind::Str => {
                let ins = &str64(ins);
                let seg = ins.segment_prefix();
                let segb = matches!(seg, Register::FS | Register::GS);
                let uses = |r: Register| (0..ins.op_count()).any(|i| match ins.op_kind(i) {
                    OpKind::MemorySegRSI => r == Register::RSI,
                    OpKind::MemoryESRDI => r == Register::RDI,
                    _ => false,
                });
                if ins.has_rep_prefix() || ins.has_repne_prefix() { if self.m32 { self.add(i2(Code::Mov_r32_rm32, Register::ECX, Register::ECX)); } }
                let regs: Vec<(Register, Register)> = [(Register::RSI, Register::ESI), (Register::RDI, Register::EDI)].into_iter().filter(|&(r, _)| uses(r)).collect();
                // Guest addresses fold modulo 4 GiB but the guest keeps its full 64-bit rsi/rdi:
                // park them, run on host addresses, merge the new low halves back (flag-free).
                if segb { self.ld(Register::R14, if seg == Register::FS { off!(fs_base) } else { off!(gs_base) }); }
                // The fault path rebuilds rsi and rdi from their spill slots: park the unused one too.
                for (k, r) in [(6usize, Register::RSI), (7, Register::RDI)] { if !regs.iter().any(|&(x, _)| x == r) { self.st(spill_off(k), r); } }
                for &(r, d) in &regs {
                    let k = reg_index(r).unwrap();
                    self.st(spill_off(k), r);
                    if segb && r == Register::RSI { self.add(i2(Code::Lea_r32_m, d, MemoryOperand::with_base_index(r, Register::R14))); } else { self.add(i2(Code::Mov_r32_rm32, d, d)); }
                    self.add(i2(Code::Lea_r64_m, r, MemoryOperand::with_base_index(Register::R15, r)));
                }
                self.mark(pc, vec![], true);
                let mut s = *ins;
                s.set_segment_prefix(Register::None);
                self.add(s);
                if segb {
                    // Back to guest offsets: subtract the segment base again (not+lea: flag-free).
                    self.add(Instruction::with1(Code::Not_rm64, Register::R14).unwrap());
                    self.add(i2(Code::Lea_r64_m, Register::R14, MemoryOperand::with_base_displ(Register::R14, 1)));
                    if regs.iter().any(|&(r, _)| r == Register::RSI) { self.add(i2(Code::Lea_r64_m, Register::RSI, MemoryOperand::with_base_index(Register::RSI, Register::R14))); }
                }
                for &(r, d) in &regs {
                    let k = reg_index(r).unwrap();
                    self.add(i2(Code::Mov_rm32_r32, MemoryOperand::with_base_displ(Register::R15, spill_off(k)), d));
                    self.ld(r, spill_off(k));
                }
            }
            Kind::Pusha => {
                // eax, ecx, edx, ebx, original esp, ebp, esi, edi
                for (k, r) in [Register::EAX, Register::ECX, Register::EDX, Register::EBX, Register::R13D, Register::EBP, Register::ESI, Register::EDI].into_iter().enumerate() {
                    self.mark(pc, vec![], false);
                    self.add(i2(Code::Mov_rm32_r32, Self::stk(-4 * (k as i64 + 1)), r));
                }
                self.rsp_add(-32);
            }
            Kind::Popa => {
                for (k, r) in [Register::EDI, Register::ESI, Register::EBP, Register::None, Register::EBX, Register::EDX, Register::ECX, Register::EAX].into_iter().enumerate() {
                    if r == Register::None { continue; } // the saved esp is skipped
                    self.mark(pc, vec![], false);
                    self.add(i2(Code::Mov_r32_rm32, r, Self::stk(4 * k as i64)));
                }
                self.rsp_add(32);
            }
            Kind::IncDec => {
                let mut i = *ins;
                i.set_code(match ins.code() { Code::Inc_r32 => Code::Inc_rm32, Code::Dec_r32 => Code::Dec_rm32, Code::Inc_r16 => Code::Inc_rm16, _ => Code::Dec_rm16 });
                self.generic(&i);
            }
            Kind::PushSeg | Kind::PopSeg => {
                let w = if self.m32 { 4 } else { 8 };
                if kind == Kind::PushSeg {
                    let v = seg_value(ins.op0_register(), self.m32);
                    self.mark(pc, vec![], false);
                    // Recent Intel CPUs store just the 16-bit selector, leaving the rest of the slot as is.
                    self.add(i2(Code::Mov_rm16_imm16, Self::stk(-w), v));
                    self.rsp_add(-w);
                } else {
                    self.rsp_add(w);
                }
            }
            Kind::MovCs => {
                let v = seg_value(Register::CS, self.m32);
                let mut i;
                if ins.op0_kind() == OpKind::Register {
                    let r = ins.op0_register();
                    let full = reg_index(r).unwrap();
                    if r.size() == 2 { i = i2(Code::Mov_r16_imm16, r, v); } else { i = i2(Code::Mov_r32_imm32, sized(full, 4), v); }
                } else {
                    i = i2(Code::Mov_rm16_imm16, MemoryOperand::with_base(Register::RAX), v);
                    i.set_memory_base(ins.memory_base()); i.set_memory_index(ins.memory_index()); i.set_memory_index_scale(ins.memory_index_scale());
                    i.set_memory_displacement64(ins.memory_displacement64()); i.set_memory_displ_size(ins.memory_displ_size()); i.set_segment_prefix(ins.segment_prefix());
                }
                i.set_ip(pc); i.set_next_ip(next);
                self.generic(&i);
            }
            Kind::Rdtsc => {
                // Ctx.tsc += 0x400; edx:eax = Ctx.tsc (upper halves zeroed); rdtscp: ecx = TSC_AUX = 0. Flag-free.
                self.ld(Register::R14, off!(tsc));
                self.add(i2(Code::Lea_r64_m, Register::R14, MemoryOperand::with_base_displ(Register::R14, 0x400)));
                self.st(off!(tsc), Register::R14);
                self.add(i2(Code::Mov_r32_rm32, Register::EAX, Register::R14D));
                self.add(i2(Code::Mov_r32_rm32, Register::EDX, cm(off!(tsc) + 4)));
                if ins.mnemonic() == Mnemonic::Rdtscp { self.add(i2(Code::Mov_r32_imm32, Register::ECX, 0)); }
            }
            Kind::MaskMov => {
                // Implicit [rdi] (or [edi]) store: rebase rdi like a string destination (the fault
                // path restores rsi and rdi from their spill slots, so both are parked).
                let d32 = Register::EDI;
                self.st(spill_off(6), Register::RSI);
                self.st(spill_off(7), Register::RDI);
                if ins.segment_prefix() != Register::None && matches!(ins.segment_prefix(), Register::FS | Register::GS) {
                    self.ld(Register::R14, if ins.segment_prefix() == Register::FS { off!(fs_base) } else { off!(gs_base) });
                    self.add(i2(Code::Lea_r32_m, d32, MemoryOperand::with_base_index(Register::RDI, Register::R14)));
                } else { self.add(i2(Code::Mov_r32_rm32, d32, d32)); }
                self.add(i2(Code::Lea_r64_m, Register::RDI, MemoryOperand::with_base_index(Register::R15, Register::RDI)));
                self.mark(pc, vec![], true);
                // The same instruction with 64-bit address size ([rdi]).
                let (r1, r2) = (ins.op1_register(), ins.op2_register());
                let m = match ins.mnemonic() {
                    Mnemonic::Maskmovq => Instruction::with_maskmovq(64, r1, r2, Register::None),
                    Mnemonic::Maskmovdqu => Instruction::with_maskmovdqu(64, r1, r2, Register::None),
                    _ => Instruction::with_vmaskmovdqu(64, r1, r2, Register::None),
                }.expect("xbt: maskmov");
                self.add(m);
                self.ld(Register::RDI, spill_off(7));
            }
            Kind::Xlat => {
                self.add(i2(Code::Movzx_r32_rm8, Register::R14D, Register::AL));
                self.add(i2(Code::Lea_r32_m, Register::R14D, MemoryOperand::with_base_index(Register::RBX, Register::R14)));
                self.mark(pc, vec![], false);
                self.add(i2(Code::Mov_r8_rm8, Register::AL, sandboxed()));
            }
            Kind::Moffs => {
                // Absolute-address mov: rewrite to the r/m form.
                let (code, load) = match ins.code() {
                    Code::Mov_AL_moffs8 => (Code::Mov_r8_rm8, true), Code::Mov_AX_moffs16 => (Code::Mov_r16_rm16, true),
                    Code::Mov_EAX_moffs32 => (Code::Mov_r32_rm32, true), Code::Mov_RAX_moffs64 => (Code::Mov_r64_rm64, true),
                    Code::Mov_moffs8_AL => (Code::Mov_rm8_r8, false), Code::Mov_moffs16_AX => (Code::Mov_rm16_r16, false),
                    Code::Mov_moffs32_EAX => (Code::Mov_rm32_r32, false), _ => (Code::Mov_rm64_r64, false),
                };
                let reg = if load { ins.op0_register() } else { ins.op1_register() };
                let mut m = if load { i2(code, reg, MemoryOperand::with_base(Register::RAX)) } else { i2(code, MemoryOperand::with_base(Register::RAX), reg) };
                m.set_memory_base(Register::None);
                m.set_memory_displacement64(ins.memory_displacement64());
                m.set_segment_prefix(ins.segment_prefix());
                m.set_ip(pc);
                m.set_next_ip(next);
                self.generic(&m);
            }
        }
    }

    fn push_pop(&mut self, ins: &Instruction, push: bool) {
        let pc = ins.ip();
        let n = (ins.stack_pointer_increment() as i64).abs();
        let (mov_st, mov_ld, r14s) = match n {
            2 => (Code::Mov_rm16_r16, Code::Mov_r16_rm16, Register::R14W),
            4 => (Code::Mov_rm32_r32, Code::Mov_r32_rm32, Register::R14D),
            _ => (Code::Mov_rm64_r64, Code::Mov_r64_rm64, Register::R14),
        };
        if push {
            match ins.op0_kind() {
                OpKind::Register => {
                    let r = ins.op0_register();
                    let src = match reg_index(r).unwrap() {
                        RSP => sized(R13, r.size()),
                        v @ (R13 | R14 | R15) => { self.ld(Register::R14, gpr_off(v)); r14s }
                        _ => r,
                    };
                    self.mark(pc, vec![], false);
                    self.add(i2(mov_st, Self::stk(-n), src));
                }
                OpKind::Memory => {
                    self.load_mem_r14(ins, n as usize);
                    self.add(i2(mov_st, Self::stk(-n), r14s));
                }
                _ => {
                    self.mark(pc, vec![], false);
                    match n {
                        2 => self.add(i2(Code::Mov_rm16_imm16, Self::stk(-2), ins.immediate(0) as u16 as i64)),
                        4 => self.add(i2(Code::Mov_rm32_imm32, Self::stk(-4), ins.immediate(0) as u32 as i64)),
                        _ => self.add(i2(Code::Mov_rm64_imm32, Self::stk(-8), ins.immediate(0) as i64)),
                    }
                }
            }
            self.rsp_add(-n);
            return;
        }
        match ins.op0_kind() {
            OpKind::Register => {
                let r = ins.op0_register();
                match reg_index(r).unwrap() {
                    RSP => {
                        self.mark(pc, vec![], false);
                        self.add(i2(mov_ld, sized(R13, r.size()), Self::stk(0)));
                        self.add(i2(Code::Mov_r32_rm32, Register::R13D, Register::R13D));
                    }
                    v @ (R13 | R14 | R15) => {
                        if n != 8 { self.ld(Register::R14, gpr_off(v)); }
                        self.mark(pc, vec![], false);
                        self.add(i2(mov_ld, r14s, Self::stk(0)));
                        self.rsp_add(n);
                        self.st(gpr_off(v), Register::R14);
                    }
                    _ => {
                        self.mark(pc, vec![], false);
                        self.add(i2(mov_ld, r, Self::stk(0)));
                        self.rsp_add(n);
                    }
                }
            }
            _ => {
                // pop [mem]: the address is computed after rsp moves. Borrow a register for the value.
                let used = self.used(ins);
                let h = Self::pick(used | (1 << R13) | (1 << R14) | (1 << R15), 1)[0];
                let hr = sized(h, n as usize);
                self.st(spill_off(h), r64(h));
                self.mark(pc, vec![], false);
                self.add(i2(mov_ld, hr, Self::stk(0)));
                self.rsp_add(n);
                let mut st = i2(mov_st, MemoryOperand::with_base(Register::RAX), hr);
                st.set_memory_base(ins.memory_base());
                st.set_memory_index(ins.memory_index());
                st.set_memory_index_scale(ins.memory_index_scale());
                st.set_memory_displacement64(ins.memory_displacement64());
                st.set_memory_displ_size(ins.memory_displ_size());
                st.set_segment_prefix(ins.segment_prefix());
                let seg = matches!(st.segment_prefix(), Register::FS | Register::GS);
                let (r, map, _, s) = self.rename(&st, seg);
                self.ea(&r, s);
                if let Some(s) = s { self.ld(s, spill_off(s as usize - Register::RAX as usize)); }
                self.unborrow(&map, None);
                self.mark(pc, vec![], false);
                self.add(i2(mov_st, sandboxed(), hr));
                self.ld(r64(h), spill_off(h));
            }
        }
    }
}

/// Defense in depth: a guest-derived instruction may only touch memory through [r15 + r14] or
/// [r15 + r13 + small disp] (guest stack).
fn check_safe(ins: &Instruction) {
    for i in 0..ins.op_count() {
        if ins.op_kind(i) != OpKind::Memory { continue; }
        let (b, x, d) = (ins.memory_base(), ins.memory_index(), ins.memory_displacement64() as i64);
        let ok = b == Register::R15 && ins.memory_index_scale() == 1
            && ((x == Register::R14 && d == 0) || (x == Register::R13 && d.abs() <= STACK_DISP));
        assert!((ok || ins.mnemonic() == Mnemonic::Lea) && !ins.is_vsib() && !matches!(ins.segment_prefix(), Register::FS | Register::GS),
            "xbt: unsafe memory operand in {ins:?}");
    }
}

/// Selector values Windows user mode sees: CS follows the mode (0x23 WOW64 32-bit, 0x33 64-bit).
fn seg_value(r: Register, m32: bool) -> i64 {
    match r { Register::CS => if m32 { 0x23 } else { 0x33 }, Register::FS => 0x53, _ => 0x2b }
}

/// String instruction with 64-bit address size (rsi/rdi), same operation, prefixes and segment.
fn str64(ins: &Instruction) -> Instruction {
    use Mnemonic as M;
    use iced_x86::RepPrefixKind as K;
    if !(0..ins.op_count()).any(|i| matches!(ins.op_kind(i), OpKind::MemorySegESI | OpKind::MemoryESEDI)) { return *ins; }
    let seg = ins.segment_prefix();
    let rep = if ins.has_repne_prefix() { K::Repne } else if ins.has_rep_prefix() || ins.has_repe_prefix() { K::Repe } else { K::None };
    let mut r = match ins.mnemonic() {
        M::Movsb => Instruction::with_movsb(64, seg, rep), M::Movsw => Instruction::with_movsw(64, seg, rep), M::Movsd => Instruction::with_movsd(64, seg, rep),
        M::Stosb => Instruction::with_stosb(64, rep), M::Stosw => Instruction::with_stosw(64, rep), M::Stosd => Instruction::with_stosd(64, rep),
        M::Lodsb => Instruction::with_lodsb(64, seg, rep), M::Lodsw => Instruction::with_lodsw(64, seg, rep), M::Lodsd => Instruction::with_lodsd(64, seg, rep),
        M::Cmpsb => Instruction::with_cmpsb(64, seg, rep), M::Cmpsw => Instruction::with_cmpsw(64, seg, rep), M::Cmpsd => Instruction::with_cmpsd(64, seg, rep),
        M::Scasb => Instruction::with_scasb(64, rep), M::Scasw => Instruction::with_scasw(64, rep), M::Scasd => Instruction::with_scasd(64, rep),
        _ => return *ins,
    }.expect("xbt: string op");
    r.set_ip(ins.ip()); r.set_next_ip(ins.next_ip());
    r
}

/// Translate the guest block at `pc0`. None if `pc0` is not executable.
pub(crate) fn translate(e: &mut Engine, pc0: u64, max: usize) -> Option<Block> {
    // Decode first (the icount update at the block entry needs the length).
    let t0 = std::time::Instant::now();
    let mut list: Vec<(Instruction, Kind)> = vec![];
    let mut pc = pc0;
    let mut fall = None;
    loop {
        if list.len() >= max { fall = Some(pc); break; }
        let mut buf = [0u8; 15];
        let mut n = 0;
        while n < 15 && e.mem.perm_at(pc + n as u64) & P_X != 0 { n += 1; }
        if n == 0 { if list.is_empty() { return None; } fall = Some(pc); break; }
        if !e.mem.read(pc, &mut buf[..n]) { return None; }
        let m32 = e.mode32();
        let mut d = Decoder::with_ip(if m32 { 32 } else { 64 }, &buf[..n], pc, DecoderOptions::NONE);
        let ins = d.decode();
        if ins.is_invalid() && n < 15 && d.last_error() == iced_x86::DecoderError::NoMoreBytes {
            // Runs into a non-executable page.
            if list.is_empty() { return None; }
            fall = Some(pc);
            break;
        }
        let k = classify(&ins, m32);
        list.push((ins, k));
        let ends = !matches!(k, Kind::Normal | Kind::BtMem | Kind::Push | Kind::Pop | Kind::Pushf | Kind::Popf | Kind::Leave | Kind::Enter | Kind::Str | Kind::Xlat | Kind::Drop | Kind::Moffs
            | Kind::Pusha | Kind::Popa | Kind::IncDec | Kind::PushSeg | Kind::PopSeg | Kind::MovCs | Kind::MaskMov | Kind::Rdtsc);
        if ends { break; }
        pc = ins.next_ip();
    }
    let last_pc = list.last().map_or(pc0, |(i, _)| i.next_ip().saturating_sub(1));
    e.stats.decode_ns += t0.elapsed().as_nanos() as u64;
    e.stats.xlate_insns += list.len() as u64;

    // Assembler and info factory are reused across blocks (their buffers dominate small blocks).
    let a = e.asm_pool.take().map(|mut a| { a.reset(); a }).unwrap_or_else(|| CodeAssembler::new(64).unwrap());
    let info = e.info_pool.take().unwrap_or_else(InstructionInfoFactory::new);
    let m32 = e.mode32();
    let mut t = Tx { e, m32, a, info, links: vec![], metas: vec![] };
    // Indirect entry: flag-free check that Ctx.target == pc0 (xchg rcx + jrcxz), else table miss.
    let mut l_ind = t.a.create_label();
    let mut l_hit = t.a.create_label();
    let mut l_entry = t.a.create_label();
    t.a.set_label(&mut l_ind).unwrap();
    // rcx = target - pc0 (64-bit, via lea: flag-free), jrcxz on equality; guest rcx parked meanwhile.
    t.st(spill_off(1), Register::RCX);
    t.ld(Register::RCX, off!(target));
    t.mov_r14_imm64(pc0.wrapping_neg());
    t.add(i2(Code::Lea_r64_m, Register::RCX, MemoryOperand::with_base_index(Register::RCX, Register::R14)));
    t.a.jrcxz(l_hit).unwrap();
    t.ld(Register::RCX, spill_off(1));
    let miss = t.e.ind_miss;
    t.a.jmp(miss).unwrap();
    t.a.set_label(&mut l_hit).unwrap();
    t.ld(Register::RCX, spill_off(1));
    t.a.set_label(&mut l_entry).unwrap();
    let i_entry = t.a.instructions().len();
    t.ld(Register::R14, off!(icount));
    t.add(i2(Code::Lea_r64_m, Register::R14, MemoryOperand::with_base_displ(Register::R14, list.len() as i64)));
    t.st(off!(icount), Register::R14);
    for (ins, k) in &list { t.insn(ins, *k); }
    if let Some(f) = fall { t.link(f); }
    // Link stubs and their slots.
    let mut links = std::mem::take(&mut t.links);
    for l in links.iter_mut() {
        t.a.set_label(&mut l.stub).unwrap();
        l.at = t.a.instructions().len();
        // call link_tramp; dq target, slot address (the tramp exits with info = &data).
        let (tramp, slot) = (t.e.link_tramp, t.e.mem.ctl(l.slot));
        t.add(Instruction::with_branch(Code::Call_rel32_64, tramp).unwrap());
        t.add(Instruction::with_declare_qword_2(l.target, slot));
    }
    let Tx { mut a, info, metas, .. } = t;
    let r = e.emit(&mut a);
    (e.asm_pool, e.info_pool) = (Some(a), Some(info));
    let (base, offs) = (r.base, &r.offs);
    for l in &links {
        let (slot, stub) = (e.mem.ctl(l.slot), r.at(l.at));
        unsafe { (slot as *mut u64).write_volatile(stub) };
        e.add_slot(slot, stub);
    }
    for (idx, pc, borrows, rebased) in metas {
        let host = base + offs[idx] as u64;
        e.meta.insert(host, InsnMeta { host, pc, borrows, rebased });
    }
    let b = Block {
        entry: r.at(i_entry),
        ind_entry: r.at(0),
        first_page: ((pc0 & (GUEST_SIZE - 1)) / PAGE) as usize,
        last_page: ((last_pc & (GUEST_SIZE - 1)) / PAGE) as usize,
    };
    e.recycle(r);
    Some(b)
}
