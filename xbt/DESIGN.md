# xbt: sandboxed x86-64 -> x86-64 binary translator

Goal: run Windows x64 guest code at a large fraction of native speed, without ever executing
an untranslated guest instruction. Every guest instruction is decoded (iced-x86), checked,
rewritten and re-encoded by us; memory accesses are confined to the sandbox (software fault
isolation). Intended as an alternative CPU backend for winemu (icicle stays as the fallback).

## Address space
- Guest addresses are 32-bit (0 .. 4 GiB). `rmem` (host base) is 4 GiB aligned, so
  host = rmem + guest and guest = low 32 bits of host.
- Reservation: [rmem - 4 MiB, rmem + 4 GiB + 4 MiB). Guest pages are committed inside
  [rmem, rmem + 4 GiB); everything else is reserved/no-access guard except the control area.
- Control area (committed, NOT guest reachable): CTX at rmem - 0x200000, indirect-branch table
  (65536 x u64) at rmem - 0x180000, direct-link slots (8-aligned u64, so the watchdog's unlink
  stores are atomic) at rmem - 4 MiB .. rmem - 2 MiB. Guest-generated accesses can only reach
  [rmem - 0x10000 - 8, rmem + 4 GiB + 0x10000), so the control area is out of reach.

## Reserved host registers
- r15 = rmem (constant), r14 = scratch, r13 = guest rsp (32-bit value, re-truncated with
  `mov r13d,r13d` after every write). Guest r13/r14/r15 live in CTX slots; an instruction that
  uses them borrows a free host register (spilled to CTX), see `rename`.
- Host rsp stays on the host stack, so Windows can always deliver a fault (the kernel writes the
  exception frame at host rsp; an earlier design with host rsp = rmem + guest rsp died on a
  guest fault with a bad rsp).

## Memory operand rewrite (the SFI invariant)
- `[base + index*s + disp]` -> `lea r14d, [base + index*s + disp]` ; insn with `[r15 + r14]`.
  32-bit lea truncates to the sandbox and does not touch flags.
- RIP-relative -> `mov r14d, imm32(guest target)`.
- `[rsp + disp]` with no index and |disp| <= 0x8000 becomes `[r15 + r13 + disp]`.
- push/pop/call/ret/enter/leave/pushf/popf are rewritten as explicit `[r15+r13-n]` accesses
  plus a 32-bit `lea r13d` (store first, so a fault leaves rsp untouched).
- fs/gs segment -> base from CTX added via lea.
- String ops: rsi/rdi rebased (`mov esi,esi; lea rsi,[r15+rsi]`) around the insn, then truncated back.
- Anything with other implicit memory (VSIB gathers, movdir64b, maskmov, bt m,r, ...) is not
  emitted: the block ends with an `Unsupported` exit.

## Control flow
- Direct jmp/jcc/call: exit stubs reached through `jmp [r15+slot]`; the dispatcher links the
  slot to the target block. Unlinking = resetting slots (budget stop, watchdog, flush).
  The 20 ms watchdog snapshots the linked slots and the indirect table before unlinking, and
  the next `run` restores them (`Links::saved`); invalidation and flush clear the snapshot under
  the same lock, so a dropped block is never re-linked. Without this every hot link cost one
  exit per tick (3x the exits on .NET start-up).
  A stub is `call link_tramp; dq target, slot address`: the shared tramp pops the data address
  into CTX.info and exits `X_LINK` (exit_tail reloads host rsp, so the push is harmless).
- call pushes the guest return address (flag-free `lea rsp,[rsp-8]; mov dword [rsp],lo; mov dword [rsp+4],0`).
- ret / indirect jmp / indirect call: guest target in CTX.target, `jmp [r15 + idx*8 - TABLE]`
  with idx = low 16 bits. Every block has an indirect entry that checks the target
  flag-free (`lea` + `xchg rcx,r14` + `jrcxz`), else exits `IndirectMiss`.
- syscall, int, int3, ud2, hlt, cpuid, far transfers, sreg writes, xbegin, popf with TF set,
  unsupported instructions: exit to Rust with a reason; the caller emulates.

## Translation cost
- Many guest blocks run once (CLR start-up: ~100k blocks of ~5 insns), so translation speed
  matters as much as code quality. `emit` encodes in one pass with `enc.rs` (hand encoder for the
  frequent forms: ld/st via r15, lea, mov imm, direct branches, stub data; checked against iced in
  `enc::tests::matches_iced`) and iced's Encoder for the rest. Every emitted instruction is
  position-independent except branches, which get fixed rel32 (jmp/jcc) or rel8 (loop/jrcxz)
  sizes and are patched once label offsets are known. BlockEncoder only if a branch does not fit.
- Reused per block: CodeAssembler, InstructionInfoFactory, encoder buffers (`EncScratch`);
  `implicit_ok` caches per opcode whether InstructionInfo reports only the explicit operand;
  `rename` skips InstructionInfo when nothing is borrowed. Address-keyed maps use `KeyHasher`.
- Whole-memory scans use `Sandbox::written` (the reservation is MEM_WRITE_WATCH): pages never
  written are still zero. The report's URL scan of the CLR's 384 MB heap went 0.34 s -> 0.
- Sandbox protection changes are batched per run of pages (map/protect/unmap, NOACCESS reads);
  host writes unlock only pages the host keeps read-only. Per-page VirtualProtect made every
  SetLastError two syscalls and the CLR's 384 MB reservation ~200k.

## Faults
- A vectored exception handler maps a fault inside the code cache back to the guest
  instruction (per-instruction metadata: host range, guest pc, borrowed registers, string op),
  writes guest GPRs into CTX and resumes at the vector-state-saving exit stub.
- Self-modifying code: a write fault on a page holding translations invalidates that page only
  (`invalidate_pages`: drop its blocks, reset the direct-link slots recorded in `incoming` and
  the indirect-table entries pointing at them, unprotect the page) and single-steps the store.
  Single-step translations live under their own key, are never cached or linked, and never
  write-protect pages. Host writes, protect/unmap and FlushInstructionCache use the same path;
  a full `flush` only happens when the code cache or slot area is full. JIT runtimes (the CLR)
  write next to code they already run: whole-cache flushes made .NET start-up 4x slower.

## Address folding
Guest addresses are taken modulo 4 GiB: every access truncates to 32 bits, so a mapping at
0x1_4000_0000 lives at sandbox offset 0x4000_0000 and images keep their preferred bases. The
embedder (winemu's find_free) keeps mappings from colliding modulo 4 GiB. Guest-visible values stay
64-bit: return addresses/link targets are imm64, the indirect-entry check is a 64-bit compare, and
string ops merge the new low half back into the parked full rsi/rdi.

## Exits the embedder emulates
cpuid, syscall, int n, popf-with-TF (then single-step).
rdtsc/rdtscp run inline on a virtual TSC (`Ctx.tsc += 0x400`, flag-free; real cycle counts
around exits are a VM tell). Timing loops made 860k exits on one protected sample.

## Run by the engine itself (emu.rs)
Far jmp/call/retf/iret in both modes (Ctx.cs: 0x23/0x1b = 32-bit code, else 64-bit; blocks are
cached per (pc, mode); a mode change resets the indirect table), BCD (daa/das/aaa/aas/aam/aad),
salc, into, bound, arpl, 16-bit pusha/popa, les/lds/lss/lfs/lgs (selector ignored),
lar/lsl/verr/verw and sgdt/sidt/sldt/str/smsw (Windows-like values), rdpid, nested enter,
16-bit leave, AVX2 gathers.

## 32-bit guests
Decoded with bitness 32 and re-emitted as 64-bit host code on the same sandbox: 4-byte
push/pop/call/ret/pushf/enter/leave on r13d, pushad/popad, inc/dec r32 as the ModRM form,
ecx loop/jecxz via flag-free lea/mov + jrcxz, string ops rebuilt with 64-bit address size over
rebased rsi/rdi (fs/gs source base added and removed again), 16-bit addressing as a 32-bit lea
plus movzx, push sreg / mov r, cs with Windows selector values (CS follows the mode). Anything
with no 64-bit encoding goes to the engine emulator. Remaining `Unsupported`: string ops with
16-bit addressing, 16-bit near branches/returns.

## Status
Default CPU of winemu. 14 tests incl. a random differential fuzzer against icicle. Real samples
match icicle's results at 300-1000 MIPS (icicle 29-64).
