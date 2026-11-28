//! Guest instructions with no native translation, executed by the engine on the guest state in
//! Ctx (translated code has exited, so every guest register is in Ctx): far transfers (which switch
//! between 32-bit and 64-bit code), legacy 32-bit instructions, Windows-like answers for selector
//! and descriptor-table reads, nested enter, and AVX2 gathers. Memory goes through the sandbox.
use crate::mem::*;
use crate::{Ctx, Engine, Exit};
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

const CF: u64 = 1; const PF: u64 = 4; const AF: u64 = 0x10; const ZF: u64 = 0x40; const SF: u64 = 0x80; const OF: u64 = 0x800;

struct G<'a> { e: &'a mut Engine, pc: u64, m32: bool }

impl G<'_> {
    fn c(&mut self) -> &mut Ctx { self.e.ctx() }
    fn av(&self, addr: u64, write: bool) -> Exit { Exit::Exception { pc: self.pc, code: 0xC000_0005, addr, access: write as u64 } }
    fn rd(&mut self, a: u64, n: usize) -> Result<u64, Exit> {
        let a = if self.m32 { a & 0xffff_ffff } else { a };
        let mut b = [0u8; 8];
        if (0..n as u64).any(|i| self.e.mem.perm_at(a + i) & (P_R | P_W | P_X) == 0) || !self.e.mem.read(a, &mut b[..n]) { return Err(self.av(a, false)); }
        Ok(u64::from_le_bytes(b))
    }
    fn wr(&mut self, a: u64, n: usize, v: u64) -> Result<(), Exit> {
        let a = if self.m32 { a & 0xffff_ffff } else { a };
        if (0..n as u64).any(|i| self.e.mem.perm_at(a + i) & (P_R | P_W | P_X) == 0) || !self.e.write(a, &v.to_le_bytes()[..n]) { return Err(self.av(a, true)); }
        Ok(())
    }
    fn sp(&mut self) -> u64 { let s = self.c().gpr[4]; if self.m32 { s & 0xffff_ffff } else { s } }
    fn set_sp(&mut self, v: u64) { let v = if self.m32 { v & 0xffff_ffff } else { v }; self.c().gpr[4] = v; }
    fn push(&mut self, v: u64, n: usize) -> Result<(), Exit> { let s = self.sp().wrapping_sub(n as u64); self.wr(s, n, v)?; self.set_sp(s); Ok(()) }
    fn pop(&mut self, n: usize) -> Result<u64, Exit> { let s = self.sp(); let v = self.rd(s, n)?; self.set_sp(s.wrapping_add(n as u64)); Ok(v) }

    fn get(&mut self, r: Register) -> u64 {
        if r == Register::None { return 0; }
        let (f, n) = (r.full_register(), r.size());
        let v = self.c().gpr[f as usize - Register::RAX as usize];
        if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) { return (self.c().gpr[r as usize - Register::AH as usize] >> 8) & 0xff; }
        if n >= 8 { v } else { v & ((1u64 << (8 * n)) - 1) }
    }
    fn set(&mut self, r: Register, v: u64) {
        if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) {
            let g = &mut self.c().gpr[r as usize - Register::AH as usize];
            *g = (*g & !0xff00) | (v & 0xff) << 8;
            return;
        }
        let (i, n) = (r.full_register() as usize - Register::RAX as usize, r.size());
        let g = &mut self.c().gpr[i];
        *g = match n { 8 => v, 4 => v & 0xffff_ffff, _ => { let m = (1u64 << (8 * n)) - 1; (*g & !m) | (v & m) } };
    }
    /// Effective address of the memory operand (segment base included).
    fn ea(&mut self, ins: &Instruction) -> u64 {
        let (b, x) = (ins.memory_base(), ins.memory_index());
        let mut a = if b == Register::RIP || b == Register::EIP { ins.memory_displacement64() } else {
            let bv = self.get(b);
            let xv = self.get(x).wrapping_mul(ins.memory_index_scale() as u64);
            let d = if b.size() == 8 || x.size() == 8 { ins.memory_displacement64() } else { ins.memory_displacement32() as u64 };
            let s = bv.wrapping_add(xv).wrapping_add(d);
            if b.size() == 2 || x.size() == 2 { s & 0xffff } else if b.size() == 4 || x.size() == 4 || (b == Register::None && x == Register::None && self.m32) { s & 0xffff_ffff } else { s }
        };
        match ins.segment_prefix() { Register::FS => a = a.wrapping_add(self.c().fs_base), Register::GS => a = a.wrapping_add(self.c().gs_base), _ => {} }
        a
    }
    fn flags(&mut self, set: u64, clear: u64) { let f = &mut self.c().rflags; *f = (*f & !clear) | set; }
    fn szp8(&mut self, v: u64) {
        let v = v & 0xff;
        let f = if v == 0 { ZF } else { 0 } | if v & 0x80 != 0 { SF } else { 0 } | if v.count_ones() % 2 == 0 { PF } else { 0 };
        self.flags(f, ZF | SF | PF);
    }
    fn far_to(&mut self, ip: u64, cs: u64) {
        let was = self.e.mode32();
        self.c().rip = ip;
        self.c().cs = cs & 0xffff;
        if self.e.mode32() != was { self.e.reset_table(); }
        let r = self.c().rip;
        if self.e.mode32() { self.c().rip = r & 0xffff_ffff; }
    }
}

/// Run the instruction at `pc` (Ctx.rip). Ok: done, Ctx.rip is the next guest pc.
pub(crate) fn exec(e: &mut Engine, pc: u64) -> Result<(), Exit> {
    let m32 = e.mode32();
    let mut buf = [0u8; 15];
    let mut n = 0;
    while n < 15 && e.mem.perm_at(pc + n as u64) & P_X != 0 { n += 1; }
    if n == 0 || !e.mem.read(pc, &mut buf[..n]) { return Err(Exit::ExecFault { pc }); }
    let ins = Decoder::with_ip(if m32 { 32 } else { 64 }, &buf[..n], pc, DecoderOptions::NONE).decode();
    if ins.is_invalid() { return Err(Exit::InvalidOpcode { pc }); }
    let mut g = G { e, pc, m32 };
    let next = ins.next_ip();
    let ps: usize = if m32 { 4 } else { 8 };
    // Operand size of far transfers: 16 (66h), 32 (default), 64 (REX.W).
    let opn = |c: Code| -> usize { match c {
        Code::Jmp_m1616 | Code::Call_m1616 | Code::Call_ptr1616 | Code::Jmp_ptr1616 | Code::Retfw | Code::Retfw_imm16 => 2,
        Code::Jmp_m1664 | Code::Call_m1664 | Code::Retfq | Code::Retfq_imm16 => 8,
        _ => 4,
    } };
    use Mnemonic as M;
    match ins.mnemonic() {
        M::Jmp => {
            let (ip, cs) = match ins.op0_kind() {
                OpKind::FarBranch16 => (ins.far_branch16() as u64, ins.far_branch_selector() as u64),
                OpKind::FarBranch32 => (ins.far_branch32() as u64, ins.far_branch_selector() as u64),
                _ => { let a = g.ea(&ins); let w = opn(ins.code()); (g.rd(a, w)?, g.rd(a + w as u64, 2)?) }
            };
            g.far_to(ip, cs);
        }
        M::Call => {
            let w = opn(ins.code());
            let (ip, cs) = match ins.op0_kind() {
                OpKind::FarBranch16 => (ins.far_branch16() as u64, ins.far_branch_selector() as u64),
                OpKind::FarBranch32 => (ins.far_branch32() as u64, ins.far_branch_selector() as u64),
                _ => { let a = g.ea(&ins); (g.rd(a, w)?, g.rd(a + w as u64, 2)?) }
            };
            // The selector is written as 16 bits into its slot (recent Intel behaviour).
            let old = g.c().cs;
            let s = g.sp().wrapping_sub(w as u64);
            g.wr(s, 2, old)?;
            g.set_sp(s);
            g.push(next, w)?;
            g.far_to(ip, cs);
        }
        M::Retf => {
            let w = opn(ins.code());
            let ip = g.pop(w)?;
            let cs = g.pop(w)?;
            if ins.op_count() > 0 { let s = g.sp().wrapping_add(ins.immediate16() as u64); g.set_sp(s); }
            g.far_to(ip, cs);
        }
        M::Iret | M::Iretd | M::Iretq => {
            let w = match ins.mnemonic() { M::Iret => 2, M::Iretd => 4, _ => 8 };
            let ip = g.pop(w)?;
            let cs = g.pop(w)?;
            let fl = g.pop(w)?;
            if !m32 { let sp = g.pop(w)?; let _ss = g.pop(w)?; g.set_sp(sp); }
            let m = 0xcd5; // arithmetic flags + DF (TF/IF stay the emulator's)
            g.flags(fl & m, m);
            g.far_to(ip, cs);
        }
        M::Daa | M::Das => {
            let (al, cf, af) = (g.get(Register::AL), g.c().rflags & CF != 0, g.c().rflags & AF != 0);
            let sub = ins.mnemonic() == M::Das;
            let (mut v, mut ncf, mut naf) = (al, false, false);
            if al & 0xf > 9 || af { let (r, c) = if sub { (v.wrapping_sub(6) & 0xff, v < 6) } else { ((v + 6) & 0xff, v + 6 > 0xff) }; v = r; ncf = cf || c; naf = true; }
            if al > 0x99 || cf { v = if sub { v.wrapping_sub(0x60) & 0xff } else { (v + 0x60) & 0xff }; ncf = true; }
            g.set(Register::AL, v);
            g.flags(if ncf { CF } else { 0 } | if naf { AF } else { 0 }, CF | AF | OF);
            g.szp8(v);
        }
        M::Aaa | M::Aas => {
            let (mut ax, af) = (g.get(Register::AX), g.c().rflags & AF != 0);
            let adj = ax & 0xf > 9 || af;
            if adj { ax = if ins.mnemonic() == M::Aaa { (ax + 0x106) & 0xffff } else { let al = (ax & 0xff).wrapping_sub(6) & 0xff; let ah = ((ax >> 8).wrapping_sub(1)) & 0xff; ah << 8 | al }; }
            g.set(Register::AX, ax & 0xff0f);
            g.flags(if adj { CF | AF } else { 0 }, CF | AF | OF);
            g.szp8(ax & 0xf);
        }
        M::Aam => {
            let b = ins.immediate8() as u64;
            if b == 0 { return Err(Exit::Exception { pc, code: 0xC000_0094, addr: 0, access: 0 }); }
            let al = g.get(Register::AL);
            g.set(Register::AX, (al / b) << 8 | al % b);
            g.flags(0, CF | AF | OF);
            g.szp8(al % b);
        }
        M::Aad => {
            let (al, ah) = (g.get(Register::AL), g.get(Register::AH));
            let v = (al + ah * ins.immediate8() as u64) & 0xff;
            g.set(Register::AX, v);
            g.flags(0, CF | AF | OF);
            g.szp8(v);
        }
        M::Salc => { let v = if g.c().rflags & CF != 0 { 0xff } else { 0 }; g.set(Register::AL, v); }
        M::Into => if g.c().rflags & OF != 0 { g.c().rip = next; return Err(Exit::Exception { pc: next, code: 0xC000_0095, addr: 0, access: 0 }); },
        M::Bound => {
            let r = ins.op0_register();
            let w = r.size();
            let a = g.ea(&ins);
            let (lo, hi) = (g.rd(a, w)?, g.rd(a + w as u64, w)?);
            let sx = |v: u64| if w == 2 { v as i16 as i64 } else { v as i32 as i64 };
            let idx = sx(g.get(r));
            if idx < sx(lo) || idx > sx(hi) { return Err(Exit::Exception { pc, code: 0xC000_008C, addr: 0, access: 0 }); }
        }
        M::Arpl => {
            let src = g.get(ins.op1_register());
            let (dst, mem) = if ins.op0_kind() == OpKind::Memory { let a = g.ea(&ins); (g.rd(a, 2)?, Some(a)) } else { (g.get(ins.op0_register()), None) };
            if dst & 3 < src & 3 {
                let v = (dst & !3) | (src & 3);
                match mem { Some(a) => g.wr(a, 2, v)?, None => g.set(ins.op0_register(), v) }
                g.flags(ZF, ZF);
            } else { g.flags(0, ZF); }
        }
        M::Pusha | M::Popa => {
            let regs = [Register::AX, Register::CX, Register::DX, Register::BX, Register::SP, Register::BP, Register::SI, Register::DI];
            if ins.mnemonic() == M::Pusha {
                let sp0 = g.get(Register::SP);
                for r in regs { let v = if r == Register::SP { sp0 } else { g.get(r) }; g.push(v, 2)?; }
            } else {
                for r in regs.iter().rev() { let v = g.pop(2)?; if *r != Register::SP { g.set(*r, v); } }
            }
        }
        M::Lds | M::Les | M::Lss | M::Lfs | M::Lgs => {
            // Flat segments: the offset part loads, the selector is ignored.
            let r = ins.op0_register();
            let a = g.ea(&ins);
            let v = g.rd(a, r.size())?;
            g.set(r, v);
        }
        M::Lar | M::Lsl | M::Verr | M::Verw => {
            let sel = if ins.op_count() > 1 { if ins.op1_kind() == OpKind::Memory { let a = g.ea(&ins); g.rd(a, 2)? } else { g.get(ins.op1_register()) } }
                else if ins.op0_kind() == OpKind::Memory { let a = g.ea(&ins); g.rd(a, 2)? } else { g.get(ins.op0_register()) };
            // Windows user-mode descriptors: 0x1b/0x23 32-bit code, 0x33 64-bit code, 0x2b data, 0x53 TEB.
            let d: Option<(u64, u64, bool, bool)> = match sel & 0xfffc {
                0x18 | 0x20 => Some((0x00cf_fb00, 0xffff_ffff, true, false)),
                0x30 => Some((0x0020_fb00, 0, true, false)),
                0x28 => Some((0x00cf_f300, 0xffff_ffff, true, true)),
                0x50 => Some((0x0040_f300, 0xfff, true, true)),
                _ => None,
            };
            let ok = match (ins.mnemonic(), d) {
                (M::Lar, Some((ar, _, _, _))) => { let r = ins.op0_register(); g.set(r, ar & if r.size() == 2 { 0xff00 } else { 0x00ff_ff00 }); true }
                (M::Lsl, Some((_, lim, _, _))) => { g.set(ins.op0_register(), lim); true }
                (M::Verr, Some((_, _, rd, _))) => rd,
                (M::Verw, Some((_, _, _, wr))) => wr,
                _ => false,
            };
            g.flags(if ok { ZF } else { 0 }, ZF);
        }
        M::Sgdt | M::Sidt => {
            let (lim, base) = if ins.mnemonic() == M::Sgdt { (0x57u64, 0xffff_f803_6a8f_cfb0u64) } else { (0xfff, 0xffff_f803_6a8f_9000) };
            let a = g.ea(&ins);
            g.wr(a, 2, lim)?;
            g.wr(a + 2, ps, base)?;
        }
        M::Sldt | M::Str | M::Smsw => {
            let v: u64 = match ins.mnemonic() { M::Sldt => 0, M::Str => 0x40, _ => 0x8005_0033 };
            if ins.op0_kind() == OpKind::Memory { let a = g.ea(&ins); g.wr(a, 2, v)?; } else { g.set(ins.op0_register(), v); }
        }
        M::Rdpid => g.set(ins.op0_register(), 0),
        M::Enter => {
            let (size, level) = (ins.immediate16() as u64, (ins.immediate8_2nd() & 31) as u64);
            let w = if ins.code() == Code::Enterw_imm16_imm8 { 2 } else { ps };
            let bp = g.get(Register::RBP);
            g.push(bp, w)?;
            let frame = g.sp();
            let mut b = bp;
            for _ in 1..level { b = b.wrapping_sub(w as u64); let v = g.rd(b, w)?; g.push(v, w)?; }
            if level > 0 { g.push(frame, w)?; }
            if w == 2 { g.set(Register::BP, frame); } else { g.set(Register::RBP, frame); }
            let s = g.sp().wrapping_sub(size);
            g.set_sp(s);
        }
        M::Leave => {
            let w = if ins.code() == Code::Leavew { 2 } else { ps };
            let bp = g.get(Register::RBP);
            g.set_sp(bp);
            let v = g.pop(w)?;
            if w == 2 { g.set(Register::BP, v); } else { g.set(Register::RBP, v); }
        }
        M::Vpgatherdd | M::Vpgatherdq | M::Vpgatherqd | M::Vpgatherqq | M::Vgatherdps | M::Vgatherdpd | M::Vgatherqps | M::Vgatherqpd => gather(&mut g, &ins)?,
        _ => return Err(Exit::Unsupported { pc }),
    }
    // Far transfers set rip themselves.
    if !matches!(ins.mnemonic(), M::Jmp | M::Call | M::Retf | M::Iret | M::Iretd | M::Iretq) { g.c().rip = next; }
    Ok(())
}

/// Vector register `i` as 32 bytes (xmm low half from the legacy area, upper from the AVX area).
fn vget(e: &Engine, i: usize) -> [u8; 32] {
    let xs = e.mem.ctl(XSAVE_OFF);
    let mut v = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping((xs + 160 + 16 * i as u64) as *const u8, v.as_mut_ptr(), 16);
        if (*((xs + 512) as *const u64)) & 4 != 0 { std::ptr::copy_nonoverlapping((xs + 576 + 16 * i as u64) as *const u8, v.as_mut_ptr().add(16), 16); }
    }
    v
}
fn vset(e: &mut Engine, i: usize, v: &[u8; 32]) {
    let xs = e.mem.ctl(XSAVE_OFF);
    unsafe {
        std::ptr::copy_nonoverlapping(v.as_ptr(), (xs + 160 + 16 * i as u64) as *mut u8, 16);
        std::ptr::copy_nonoverlapping(v.as_ptr().add(16), (xs + 576 + 16 * i as u64) as *mut u8, 16);
        *((xs + 512) as *mut u64) |= 4; // XSTATE_BV: AVX state present
    }
}
fn vidx(r: Register) -> usize { if r.is_ymm() { r as usize - Register::YMM0 as usize } else { r as usize - Register::XMM0 as usize } }

/// AVX2 gather: lanes whose mask element has its top bit set load base + sext(index) * scale + disp;
/// each loaded lane clears its mask element (so a fault part-way restarts correctly).
fn gather(g: &mut G, ins: &Instruction) -> Result<(), Exit> {
    use Mnemonic as M;
    let (dst, mask, idx) = (ins.op0_register(), ins.op2_register(), ins.memory_index());
    let isz = if matches!(ins.mnemonic(), M::Vpgatherdd | M::Vpgatherdq | M::Vgatherdps | M::Vgatherdpd) { 4 } else { 8 };
    let esz = if matches!(ins.mnemonic(), M::Vpgatherdd | M::Vpgatherqd | M::Vgatherdps | M::Vgatherqps) { 4 } else { 8 };
    let lanes = (idx.size() / isz).min(dst.size() / esz);
    let (mut d, mut m, x) = (vget(g.e, vidx(dst)), vget(g.e, vidx(mask)), vget(g.e, vidx(idx)));
    let base = if ins.memory_base() == Register::None { 0 } else { g.get(ins.memory_base()) };
    let seg = match ins.segment_prefix() { Register::FS => g.c().fs_base, Register::GS => g.c().gs_base, _ => 0 };
    let mut res = Ok(());
    for l in 0..lanes {
        if m[l * esz + esz - 1] & 0x80 == 0 { continue; }
        let iv = if isz == 4 { i32::from_le_bytes(x[l * 4..l * 4 + 4].try_into().unwrap()) as i64 } else { i64::from_le_bytes(x[l * 8..l * 8 + 8].try_into().unwrap()) };
        let a = base.wrapping_add((iv as u64).wrapping_mul(ins.memory_index_scale() as u64)).wrapping_add(ins.memory_displacement64()).wrapping_add(seg);
        match g.rd(a, esz) {
            Ok(v) => { d[l * esz..l * esz + esz].copy_from_slice(&v.to_le_bytes()[..esz]); m[l * esz..l * esz + esz].fill(0); }
            Err(x) => { res = Err(x); break; }
        }
    }
    if res.is_ok() {
        // Done: the whole mask is zero, bits of the destination past the gathered lanes are zero.
        m = [0; 32];
        for b in d.iter_mut().skip(lanes * esz) { *b = 0; }
    }
    vset(g.e, vidx(dst), &d);
    vset(g.e, vidx(mask), &m);
    res
}
