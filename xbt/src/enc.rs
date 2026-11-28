//! Hand encoder for the host instruction forms xbt emits most often (ld/st through r15, lea,
//! mov imm, direct branches, stub data). iced's general Encoder costs ~90 ns per instruction;
//! this covers ~85% of emitted instructions at a few ns. Anything else returns false and goes to iced.

use iced_x86::{Code, ConditionCode, Instruction, OpKind, Register};

/// GPR number (0..15) of a 32/64-bit register.
fn gpr(r: Register) -> Option<u8> { (r.is_gpr64() || r.is_gpr32()).then(|| r.number() as u8) }

/// Append `i` encoded at `ip` to `out`. False (nothing written) if the form is not handled here.
pub fn encode(i: &Instruction, ip: u64, out: &mut Vec<u8>) -> bool {
    if i.has_lock_prefix() || i.has_rep_prefix() || i.has_repne_prefix() || i.has_xacquire_prefix() || i.has_xrelease_prefix() || i.segment_prefix() != Register::None {
        return false;
    }
    use Code as C;
    // (REX.W, opcode, /digit or None for reg-in-modrm, operand order: true = reg is op0)
    let modrm: Option<(bool, &[u8], Option<u8>, bool)> = match i.code() {
        C::Mov_r64_rm64 => Some((true, &[0x8b], None, true)),
        C::Mov_rm64_r64 => Some((true, &[0x89], None, false)),
        C::Mov_r32_rm32 => Some((false, &[0x8b], None, true)),
        C::Mov_rm32_r32 => Some((false, &[0x89], None, false)),
        C::Lea_r64_m => Some((true, &[0x8d], None, true)),
        C::Lea_r32_m => Some((false, &[0x8d], None, true)),
        C::Movzx_r32_rm16 => Some((false, &[0x0f, 0xb7], None, true)),
        C::Test_rm64_r64 => Some((true, &[0x85], None, false)),
        C::Test_rm32_r32 => Some((false, &[0x85], None, false)),
        C::Xor_r32_rm32 => Some((false, &[0x33], None, true)),
        C::Jmp_rm64 => Some((false, &[0xff], Some(4), false)),
        C::Add_rm64_imm8 => Some((true, &[0x83], Some(0), false)),
        C::Sub_rm64_imm8 => Some((true, &[0x83], Some(5), false)),
        _ => None,
    };
    if let Some((w, op, digit, reg_first)) = modrm {
        let (rm_op, reg) = match digit {
            Some(d) => (0, d),
            None => {
                let (ro, mo) = if reg_first { (0, 1) } else { (1, 0) };
                if i.op_kind(ro) != OpKind::Register { return false; }
                let Some(r) = gpr(i.op_register(ro)) else { return false };
                (mo, r)
            }
        };
        let start = out.len();
        let ok = match i.op_kind(rm_op) {
            OpKind::Register => match gpr(i.op_register(rm_op)) {
                Some(b) => {
                    let rex = (w as u8) << 3 | (reg >> 3) << 2 | b >> 3;
                    if rex != 0 { out.push(0x40 | rex); }
                    out.extend_from_slice(op);
                    out.push(0xc0 | (reg & 7) << 3 | b & 7);
                    true
                }
                None => false,
            },
            OpKind::Memory => mem(i, w, op, reg, out),
            _ => false,
        };
        if !ok { out.truncate(start); return false; }
        if matches!(i.code(), C::Add_rm64_imm8 | C::Sub_rm64_imm8) { out.push(i.immediate8()); }
        return true;
    }
    let rel = |out: &mut Vec<u8>, len: u64| -> bool {
        let d = i.near_branch64().wrapping_sub(ip + len) as i64;
        if d != d as i32 as i64 { return false; }
        out.extend_from_slice(&(d as i32).to_le_bytes());
        true
    };
    let rel8 = |out: &mut Vec<u8>, op: &[u8]| -> bool {
        let d = i.near_branch64().wrapping_sub(ip + op.len() as u64 + 1) as i64;
        if d != d as i8 as i64 { return false; }
        out.extend_from_slice(op);
        out.push(d as i8 as u8);
        true
    };
    let start = out.len();
    let ok = match i.code() {
        C::Mov_r64_imm64 => match gpr(i.op0_register()) {
            Some(r) => { out.extend_from_slice(&[0x48 | r >> 3, 0xb8 + (r & 7)]); out.extend_from_slice(&i.immediate64().to_le_bytes()); true }
            None => false,
        },
        C::Mov_r32_imm32 => match gpr(i.op0_register()) {
            Some(r) => { if r >= 8 { out.push(0x41); } out.push(0xb8 + (r & 7)); out.extend_from_slice(&i.immediate32().to_le_bytes()); true }
            None => false,
        },
        C::DeclareQword => { for k in 0..i.declare_data_len() { out.extend_from_slice(&i.get_declare_qword_value(k).to_le_bytes()); } true }
        C::Call_rel32_64 => { out.push(0xe8); rel(out, 5) }
        C::Jmp_rel32_64 => { out.push(0xe9); rel(out, 5) }
        C::Jrcxz_rel8_64 => rel8(out, &[0xe3]),
        C::Jecxz_rel8_64 => rel8(out, &[0x67, 0xe3]),
        C::Loop_rel8_64_RCX => rel8(out, &[0xe2]),
        C::Loope_rel8_64_RCX => rel8(out, &[0xe1]),
        C::Loopne_rel8_64_RCX => rel8(out, &[0xe0]),
        c if c.is_jcc_near() && i.op0_kind() == OpKind::NearBranch64 && i.condition_code() != ConditionCode::None => {
            out.extend_from_slice(&[0x0f, 0x80 | (i.condition_code() as u8 - 1)]);
            rel(out, 6)
        }
        _ => false,
    };
    if !ok { out.truncate(start); }
    ok
}

/// REX + opcode + ModRM/SIB/disp for a 64-bit-addressed memory operand. False if not encodable here.
fn mem(i: &Instruction, w: bool, op: &[u8], reg: u8, out: &mut Vec<u8>) -> bool {
    let (base, index) = (i.memory_base(), i.memory_index());
    if base == Register::None || !base.is_gpr64() || (index != Register::None && (!index.is_gpr64() || index == Register::RSP)) { return false; }
    let d = i.memory_displacement64() as i64;
    if d != d as i32 as i64 { return false; }
    let b = base.number() as u8;
    let x = if index == Register::None { None } else { Some(index.number() as u8) };
    let rex = (w as u8) << 3 | (reg >> 3) << 2 | x.map_or(0, |x| x >> 3) << 1 | b >> 3;
    if rex != 0 { out.push(0x40 | rex); }
    out.extend_from_slice(op);
    let md = if d == 0 && b & 7 != 5 { 0 } else if d == d as i8 as i64 { 1 } else { 2 };
    if x.is_none() && b & 7 != 4 {
        out.push(md << 6 | (reg & 7) << 3 | b & 7);
    } else {
        let s = match i.memory_index_scale() { 1 => 0, 2 => 1, 4 => 2, 8 => 3, _ => return false };
        out.push(md << 6 | (reg & 7) << 3 | 4);
        out.push(s << 6 | x.map_or(4, |x| x & 7) << 3 | b & 7);
    }
    match md { 1 => out.push(d as i8 as u8), 2 => out.extend_from_slice(&(d as i32).to_le_bytes()), _ => {} }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions, Encoder, MemoryOperand};

    /// Same instruction semantics: decode both encodings and compare every operand.
    fn same(a: &[u8], b: &[u8], ip: u64) -> Result<(), String> {
        let da = Decoder::with_ip(64, a, ip, DecoderOptions::NONE).decode();
        let db = Decoder::with_ip(64, b, ip, DecoderOptions::NONE).decode();
        if da.len() != a.len() { return Err(format!("mine decodes to {} of {} bytes", da.len(), a.len())); }
        let ops = |i: &Instruction| (0..i.op_count()).map(|k| (i.op_kind(k), i.op_register(k))).collect::<Vec<_>>();
        let m = |i: &Instruction| (i.memory_base(), i.memory_index(), i.memory_index_scale(), i.memory_displacement64(), i.segment_prefix());
        let imm = |i: &Instruction| (0..i.op_count()).find(|&k| i.op_kind(k) == OpKind::Immediate64 || i.op_kind(k) == OpKind::Immediate32 || i.op_kind(k) == OpKind::Immediate8to64).map(|k| i.immediate(k));
        if da.code() != db.code() || ops(&da) != ops(&db) || m(&da) != m(&db) || imm(&da) != imm(&db) || (da.is_jcc_short_or_near() || da.is_jmp_short_or_near() || da.is_call_near() || da.is_jcx_short() || da.is_loop() || da.is_loopcc()) && da.near_branch_target() != db.near_branch_target() {
            return Err(format!("mine {a:02x?} = {:?} vs iced {b:02x?} = {:?}", da.code(), db.code()));
        }
        Ok(())
    }

    #[test]
    fn matches_iced() {
        let ip = 0x7ff6_1234_0000u64;
        let r64: Vec<Register> = (0..16).map(|k| Register::RAX + k as u32).collect();
        let r32: Vec<Register> = (0..16).map(|k| Register::EAX + k as u32).collect();
        let disps = [0i64, 1, -1, 127, 128, -128, -129, 0x1234_5678, -0x8000_0000];
        let mut mems = vec![];
        for &b in &r64 { for &d in &disps { mems.push(MemoryOperand::with_base_displ(b, d)); } }
        for &b in &r64 { for &x in r64.iter().filter(|&&x| x != Register::RSP) { for s in [1, 2, 4, 8] { mems.push(MemoryOperand::new(b, x, s, [0, 8, -0x300][(s as usize) % 3], 1, false, Register::None)); } } }
        let mut ins: Vec<Instruction> = vec![];
        for (code, regs) in [(Code::Mov_r64_rm64, &r64), (Code::Mov_r32_rm32, &r32), (Code::Lea_r64_m, &r64), (Code::Lea_r32_m, &r32), (Code::Movzx_r32_rm16, &r32), (Code::Xor_r32_rm32, &r32)] {
            for &r in regs.iter() { for &m in &mems { ins.push(Instruction::with2(code, r, m).unwrap()); } }
        }
        for (code, regs) in [(Code::Mov_rm64_r64, &r64), (Code::Mov_rm32_r32, &r32), (Code::Test_rm64_r64, &r64), (Code::Test_rm32_r32, &r32)] {
            for &r in regs.iter() { for &m in &mems { ins.push(Instruction::with2(code, m, r).unwrap()); } }
        }
        for (code, regs) in [(Code::Mov_r64_rm64, &r64), (Code::Mov_rm64_r64, &r64), (Code::Mov_r32_rm32, &r32), (Code::Mov_rm32_r32, &r32), (Code::Test_rm64_r64, &r64), (Code::Xor_r32_rm32, &r32), (Code::Movzx_r32_rm16, &r32)] {
            for &a in regs.iter() { for &b in regs.iter() {
                let b = if code == Code::Movzx_r32_rm16 { Register::AX + (b.number() as u32) } else { b };
                ins.push(Instruction::with2(code, a, b).unwrap());
            } }
        }
        for &m in &mems { ins.push(Instruction::with1(Code::Jmp_rm64, m).unwrap()); for v in [1i32, -8, 0x7f] { ins.push(Instruction::with2(Code::Add_rm64_imm8, m, v).unwrap()); ins.push(Instruction::with2(Code::Sub_rm64_imm8, m, v).unwrap()); } }
        for &r in &r64 { ins.push(Instruction::with1(Code::Jmp_rm64, r).unwrap()); ins.push(Instruction::with2(Code::Add_rm64_imm8, r, -3i32).unwrap()); for v in [0u64, 0x8000_0000_0000_0001, 0x1234] { ins.push(Instruction::with2(Code::Mov_r64_imm64, r, v).unwrap()); } }
        for &r in &r32 { ins.push(Instruction::with2(Code::Mov_r32_imm32, r, 0x8765_4321u32).unwrap()); }
        ins.push(Instruction::with_declare_qword_2(0x1122_3344_5566_7788, 0x99));
        for t in [ip + 0x10, ip - 0x100, ip + 0x7fff_0000, ip + 2, ip - 120] {
            for code in [Code::Call_rel32_64, Code::Jmp_rel32_64, Code::Je_rel32_64, Code::Jo_rel32_64, Code::Jg_rel32_64, Code::Jb_rel32_64, Code::Jrcxz_rel8_64, Code::Jecxz_rel8_64, Code::Loop_rel8_64_RCX, Code::Loope_rel8_64_RCX, Code::Loopne_rel8_64_RCX] {
                ins.push(Instruction::with_branch(code, t).unwrap());
            }
        }
        let (mut hit, mut n) = (0, 0);
        for i in &ins {
            let mut mine = vec![];
            let mut e = Encoder::new(64);
            let theirs = e.encode(i, ip).map(|_| e.take_buffer());
            if encode(i, ip, &mut mine) {
                hit += 1;
                n += 1;
                let theirs = theirs.unwrap_or_else(|x| panic!("{:?}: mine encoded, iced failed: {x}", i.code()));
                if i.code() == Code::DeclareQword { assert_eq!(mine, theirs); continue; }
                if let Err(m) = same(&mine, &theirs, ip) { panic!("{:?}: {m}", i.code()); }
            } else {
                assert!(mine.is_empty());
                // Declining is fine only where iced has a reason to differ (rel8 out of range).
                assert!(theirs.is_err() || i.is_jcx_short() || i.is_loop() || i.is_loopcc() || i.memory_base() == Register::None, "{:?} declined", i.code());
                n += 1;
            }
        }
        assert!(hit * 10 > n * 9, "only {hit} of {n} handled");
    }
}
