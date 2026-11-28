//! HLE dispatch: trapped calls into data-only system DLLs land here, keyed by export name.
use crate::emu::*;
use std::collections::HashMap;
use std::sync::LazyLock;

pub mod com;
pub mod host;
mod com_iface;
pub mod kernel;
pub mod net;
pub mod peer;
pub mod sys;

pub enum R { Ret(u64), Yield, Jump }
pub type H = fn(&mut Emu) -> R;

pub static TABLE: LazyLock<HashMap<&'static str, H>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    kernel::register(&mut m);
    sys::register(&mut m);
    net::register(&mut m);
    m
});

const QUIET: &[&str] = &[
    "GetLastError", "SetLastError", "RtlGetLastWin32Error", "RtlSetLastWin32Error", "EnterCriticalSection", "LeaveCriticalSection",
    "RtlEnterCriticalSection", "RtlLeaveCriticalSection", "TlsGetValue", "TlsSetValue", "FlsGetValue", "FlsSetValue", "EncodePointer",
    "DecodePointer", "RtlEncodePointer", "RtlDecodePointer", "HeapAlloc", "HeapFree", "RtlAllocateHeap", "RtlFreeHeap", "HeapSize", "RtlSizeHeap",
    "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockShared", "RtlAcquireSRWLockExclusive",
    "RtlReleaseSRWLockExclusive", "GetProcessHeap", "HeapReAlloc", "RtlReAllocateHeap", "GetCurrentThreadId", "TryAcquireSRWLockExclusive",
    "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "RtlLookupFunctionEntry", "RtlVirtualUnwind", "RtlCaptureContext",
    "InterlockedPushEntrySList", "InterlockedPopEntrySList", "RtlPcToFileHeader", "GetSystemTimeAsFileTime", "WakeAllConditionVariable",
    "LocalAlloc", "LocalFree", "GetStringTypeW", "LCMapStringEx", "MultiByteToWideChar", "WideCharToMultiByte", "IsProcessorFeaturePresent",
];

pub fn dispatch(e: &mut Emu, pc: u64) {
    let (mi, name) = e.rev[&pc].clone();
    let module = if mi == usize::MAX { "?".to_string() } else { e.modules[mi].name.trim_end_matches(".dll").to_string() };
    e.sync_mode();
    let ret = { let sp = e.g(RSP); e.rp(sp) };
    e.cur_stub = pc;
    let res = invoke(e, &module, &name, ret, false);
    match res {
        R::Ret(v) => e.api_return(v, pc),
        R::Yield => { if !e.schedule() { e.api_return(0x102, pc); } }
        R::Jump => {}
    }
    if e.snap_at == e.api_count { let d = std::env::var("WINEMU_SNAP").unwrap_or("snap_api".into()); crate::snapshot(e, &d); }
}

/// `syscall` instruction (PC already advanced). Arguments: R10, RDX, R8, R9, stack.
pub fn syscall(e: &mut Emu) {
    e.sync_mode();
    let num = e.g(RAX) as u32;
    let name = e.syscalls.get(&num).cloned().unwrap_or_else(|| format!("syscall_{num:#x}"));
    let next = e.pc();
    let r10 = e.g(10);
    e.sg(RCX, r10);
    let ret = { let sp = e.g(RSP); e.r64(sp) };
    match invoke(e, "syscall", &name, ret, true) {
        R::Ret(v) => { e.sg(RAX, v); e.sg(RCX, next); e.set_pc(next); }
        R::Yield => { if !e.schedule() { e.sg(RAX, 0x102); e.sg(RCX, next); e.set_pc(next); } else { /* retried when rescheduled */ } }
        R::Jump => {}
    }
}

/// x86 system call through TEB.WOW32Reserved (`call fs:[0xc0]` from an ntdll-style stub):
/// EAX = service number, [esp] = return into the stub (which pops the args itself), args from [esp+8].
pub fn wow64_syscall(e: &mut Emu) {
    let num = e.g(RAX) as u32;
    let name = e.syscalls.get(&num).cloned().unwrap_or_else(|| format!("syscall_{num:#x}"));
    let sp = e.g(RSP);
    let ret = { let a = sp + 4; e.rp(a) };
    e.cur_stub = 0;
    e.sg(RSP, sp + 4); // so arg(i) reads [sp+8+4i]
    let res = invoke(e, "syscall", &name, ret, true);
    if matches!(res, R::Jump) { return; }
    e.sg(RSP, sp);
    match res {
        R::Ret(v) => { e.sg(RAX, v); let r = e.pop(); e.set_pc(r); }
        _ => { if !e.schedule() { e.sg(RAX, 0x102); let r = e.pop(); e.set_pc(r); } }
    }
}

/// x86: bytes the export at `a` pops on return (stdcall `ret N`; 0 for cdecl), read from the
/// export's own code in the system DLL. Unknown (no code, e.g. a missing DLL): 0.
pub fn argbytes(e: &mut Emu, a: u64) -> u64 {
    if let Some(&n) = e.argbytes.get(&a) { return n; }
    let found = scan_ret(e, a, 0);
    let n = found.unwrap_or(0);
    e.argbytes.insert(a, n);
    if e.log_all || found.is_none() { let nm = e.rev.get(&a).map_or(String::new(), |r| r.1.clone()); e.logln(&format!("  [x86 {nm}: pops {n} bytes{}]", if found.is_none() { " (no ret found)" } else { "" })); }
    n
}

/// Walk the code from `start` (direct jumps and both arms of conditional branches, not into calls)
/// until a `ret`. Import thunks (`jmp [iat]`) are followed into the imported function.
fn scan_ret(e: &mut Emu, start: u64, depth: u32) -> Option<u64> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind, Register};
    let mi = e.module_at(start)?;
    let (base, size) = (e.modules[mi].base, e.modules[mi].size);
    let img = e.read(base, size as usize)?;
    let (mut todo, mut seen, mut budget) = (vec![start], std::collections::HashSet::new(), 50_000u32);
    while let Some(pc) = todo.pop() {
        if pc < base || pc >= base + size || !seen.insert(pc) { continue; }
        let mut d = Decoder::with_ip(32, &img[(pc - base) as usize..], pc, DecoderOptions::NONE);
        while d.can_decode() && budget > 0 {
            budget -= 1;
            let i = d.decode();
            if i.is_invalid() { break; }
            match i.flow_control() {
                FlowControl::Return => return Some(if i.op_count() > 0 { i.immediate16() as u64 } else { 0 }),
                FlowControl::UnconditionalBranch => { if i.op0_kind() == OpKind::NearBranch32 { todo.push(i.near_branch_target()); } break; }
                FlowControl::ConditionalBranch => todo.push(i.near_branch_target()),
                FlowControl::IndirectBranch => {
                    if i.op0_kind() == OpKind::Memory && i.memory_base() == Register::None && i.memory_index() == Register::None && depth < 4 {
                        if let Some(t) = import_target(e, mi, i.memory_displacement64()) { return scan_ret(e, t, depth + 1); }
                    }
                    break;
                }
                FlowControl::Interrupt | FlowControl::Exception => break,
                _ => {}
            }
        }
    }
    None
}

/// Function an IAT slot of module `mi` imports (data-only modules keep their IATs unresolved).
/// Delay-load slots are resolved from the delay directory: until first use they point at the
/// module's `__delayLoadHelper2` stub, which ends in `jmp eax`.
fn import_target(e: &mut Emu, mi: usize, slot: u64) -> Option<u64> {
    let (base, size) = (e.modules[mi].base, e.modules[mi].size);
    let img = e.read(base, size as usize)?;
    let nt = crate::pe::u32_at(&img, 0x3c) as usize;
    let dd = |i: usize| (crate::pe::u32_at(&img, nt + 0x18 + 0x60 + 8 * i), crate::pe::u32_at(&img, nt + 0x18 + 0x64 + 8 * i));
    let mut imps = crate::pe::delay_imports(&img, dd(13), false);
    if e.modules[mi].real {
        if !imps.iter().any(|imp| imp.entries.iter().any(|(iat, _)| base + *iat as u64 == slot)) { return Some(e.rp(slot)); }
    } else {
        imps.extend(crate::pe::imports(&img, dd(1), false));
    }
    let (dll, by) = imps.into_iter()
        .find_map(|imp| { let dll = imp.dll; imp.entries.into_iter().find(|(iat, _)| base + *iat as u64 == slot).map(|(_, by)| (dll.clone(), by)) })?;
    let me = e.modules[mi].name.clone();
    let d = e.load_dll_from(&dll, &me)?;
    match by { crate::pe::ImportBy::Name(n) => e.export_addr(d, &n, 0), crate::pe::ImportBy::Ordinal(o) => e.export_ord(d, o as u32, 0) }
}

/// Address of `name` in an emulated (real-code) CRT DLL, loading msvcrt if no loaded one has it.
fn real_crt_export(e: &mut Emu, name: &str) -> Option<u64> {
    let crt: Vec<usize> = (0..e.modules.len()).filter(|&i| e.modules[i].real && i != e.exe && crate::emu::REAL_DLLS.contains(&e.modules[i].name.as_str())).collect();
    if let Some(a) = crt.into_iter().find_map(|i| e.export_addr(i, name, 0)) { return Some(a); }
    let before = e.init_order.len();
    let mi = e.load_dll("msvcrt.dll")?;
    let new: Vec<usize> = e.init_order[before..].to_vec();
    crate::init_modules(e, &new);
    e.export_addr(mi, name, 0)
}

fn invoke(e: &mut Emu, module: &str, name: &str, ret: u64, sys: bool) -> R {
    e.api_count += 1;
    if e.api_count % 64 == 0 { e.update_kuser_time(); }
    *e.api_hist.entry(name.to_string()).or_default() += 1;
    let quiet = !e.log_all && (QUIET.contains(&name) || e.api_hist[name] > 2000);
    let args = if quiet { String::new() } else { (0..6).map(|i| fmt_arg(e, i)).collect::<Vec<_>>().join(", ") };
    e.last_api = name.to_string();
    // psapi's plain names are kernel32's K32* functions.
    let h = TABLE.get(name).copied().or_else(|| name.strip_prefix("Zw").and_then(|n| TABLE.get(format!("Nt{n}").as_str()).copied()))
        .or_else(|| TABLE.get(format!("K32{name}").as_str()).copied())
        .or_else(|| name.starts_with("COM_").then_some(com::call as H));
    // --call: run the requested function once the GUI message loop (or process exit) is reached.
    if matches!(name, "PeekMessageA" | "PeekMessageW" | "GetMessageA" | "GetMessageW" | "ExitProcess") && e.depth == 0 {
        if let Some((f, args)) = e.pending_call.take() {
            e.logln(&format!("[--call {f:#x}({args:x?})]"));
            let rv = e.call(f, &args);
            e.logln(&format!("[--call returned {rv:x?}]"));
        }
    }
    let t0 = std::time::Instant::now();
    let res = match h {
        Some(f) => f(e),
        // A system DLL re-exporting a CRT function (ntdll!__C_specific_handler, memmove, ...): run the real CRT one.
        None if !sys && real_crt_export(e, name).is_some() => { let a = real_crt_export(e, name).unwrap(); e.set_pc(a); R::Jump }
        None => {
            *e.unimpl.entry(format!("{module}!{name}")).or_default() += 1;
            R::Ret(if sys || name.starts_with("Nt") || name.starts_with("Zw") { 0xC000_0002 } else { 0 })
        }
    };
    if e.log_all { *e.api_ns.entry(name.to_string()).or_default() += t0.elapsed().as_nanos() as u64; }
    if !quiet {
        let r = match &res { R::Ret(v) => format!("{v:#x}"), R::Yield => "<yield>".into(), R::Jump => "<jump>".into() };
        let caller = e.describe(ret);
        let tag = if h.is_none() { " [UNIMPLEMENTED]" } else { "" };
        let line = format!("[{:>11}] {:x} {module}!{name}({args}) = {r}  <- {caller}{tag}", e.icount(), e.tid());
        e.logln(&line);
    }
    res
}

/// Render an argument, guessing whether it points at a string.
pub fn fmt_arg(e: &mut Emu, i: usize) -> String {
    let v = e.arg(i);
    if v > 0x10000 && e.readable(v) {
        if let Some(b) = e.read(v, 64) {
            let wide = b.len() >= 6 && b[1] == 0 && b[3] == 0 && b[0] != 0 && b[2] != 0 && (0..b.len() / 2).take_while(|&k| b[2 * k] != 0 || b[2 * k + 1] != 0).all(|k| b[2 * k + 1] == 0 && (b[2 * k] >= 0x20 && b[2 * k] < 0x7f || b[2 * k] == b'\n' || b[2 * k] == b'\r' || b[2 * k] == b'\t'));
            if wide { let s = e.wstr(v); if s.chars().count() >= 2 { return format!("L{:?}", trunc(&s, 200)); } }
            let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            if n >= 3 && b[..n].iter().all(|&c| (0x20..0x7f).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t') {
                let s = e.cstr(v);
                return format!("{:?}", trunc(&s, 200));
            }
        }
    }
    format!("{v:#x}")
}
pub fn trunc(s: &str, n: usize) -> String { if s.chars().count() > n { s.chars().take(n).collect::<String>() + "…" } else { s.to_string() } }

// ---------------------------------------------------------------- shared helpers for handlers
impl Emu {
    pub fn s(&mut self, i: usize, w: bool) -> String { let a = self.arg(i); if w { self.wstr(a) } else { self.cstr(a) } }
    pub fn sa(&mut self, a: u64, w: bool) -> String { if w { self.wstr(a) } else { self.cstr(a) } }
    /// Write a string into a caller buffer of `cap` chars. Returns chars written (excluding NUL) or None if too small.
    pub fn put_s(&mut self, a: u64, cap: u64, s: &str, w: bool) -> Option<u64> {
        let n = if w { s.encode_utf16().count() } else { s.len() } as u64;
        if a == 0 || n + 1 > cap { return None; }
        if w { self.put_wstr(a, s) } else { self.put_cstr(a, s) }
        Some(n)
    }
    pub fn can_yield(&self) -> bool { self.depth == 0 && self.others_runnable() }
    pub fn ioc(&mut self, kind: &str, v: String) {
        let list = match kind {
            "host" => &mut self.iocs.hosts, "url" => &mut self.iocs.urls, "endpoint" => &mut self.iocs.endpoints,
            "http" => &mut self.iocs.http, "sent" => &mut self.iocs.sent, "ua" => &mut self.iocs.user_agents,
            "process" => &mut self.iocs.processes, "file" => &mut self.iocs.files_written, "reg" => &mut self.iocs.registry_writes,
            "mutex" => &mut self.iocs.mutexes, "driver" => &mut self.iocs.drivers, _ => &mut self.iocs.notes,
        };
        if !list.contains(&v) { list.push(v.clone()); }
        self.logln(&format!("  >> IOC {kind}: {v}"));
    }
}

/// printf-style formatting for wsprintf/sprintf family. `next` yields successive arguments.
pub fn format(e: &mut Emu, fmt: &str, wide: bool, mut next: impl FnMut(&mut Emu) -> u64) -> String {
    let mut out = String::new();
    let c: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] != '%' { out.push(c[i]); i += 1; continue; }
        i += 1;
        if i >= c.len() { break; }
        if c[i] == '%' { out.push('%'); i += 1; continue; }
        let mut flags = String::new();
        while i < c.len() && "-+ #0".contains(c[i]) { flags.push(c[i]); i += 1; }
        let mut width = String::new();
        if i < c.len() && c[i] == '*' { width = (next(e) as i32).to_string(); i += 1; }
        while i < c.len() && c[i].is_ascii_digit() { width.push(c[i]); i += 1; }
        let mut prec: Option<usize> = None;
        if i < c.len() && c[i] == '.' {
            i += 1; let mut p = String::new();
            if i < c.len() && c[i] == '*' { p = (next(e) as i32).to_string(); i += 1; }
            while i < c.len() && c[i].is_ascii_digit() { p.push(c[i]); i += 1; }
            prec = Some(p.parse().unwrap_or(0));
        }
        let mut size = String::new();
        while i < c.len() && "hlLqjztwI0123456".contains(c[i]) { size.push(c[i]); i += 1; }
        if i >= c.len() { break; }
        let conv = c[i]; i += 1;
        // 64-bit integers; pointer-sized ones (%I, %z, %t) are 64-bit only on x64.
        let wide64 = size.contains("ll") || size.contains("I64") || size.contains('j') || size.contains('q');
        let big = wide64 || (!e.x86 && (size == "I" || size.contains('z') || size.contains('t')));
        let s = match conv {
            'd' | 'i' => { let v = if wide64 { take64(e, &mut next) } else { next(e) }; if big { (v as i64).to_string() } else { (v as i32).to_string() } }
            'u' => { let v = if wide64 { take64(e, &mut next) } else { next(e) }; if big { v.to_string() } else { (v as u32).to_string() } }
            'x' | 'X' | 'o' => {
                let v = if wide64 { take64(e, &mut next) } else { next(e) }; let v = if big { v } else { v as u32 as u64 };
                let s = match conv { 'x' => format!("{v:x}"), 'X' => format!("{v:X}"), _ => format!("{v:o}") };
                if flags.contains('#') && v != 0 { format!("0x{s}") } else { s }
            }
            'p' => if e.x86 { format!("{:08X}", next(e) as u32) } else { format!("{:016X}", next(e)) },
            'c' | 'C' => { let v = next(e) as u32; char::from_u32(v & 0xffff).unwrap_or('?').to_string() }
            's' | 'S' | 'Z' => {
                let a = next(e);
                let w = if size.contains('h') { false } else if size.contains('l') || size.contains('w') { true } else { (conv == 's') == wide };
                let s = if a == 0 { "(null)".into() } else { e.sa(a, w) };
                match prec { Some(p) => s.chars().take(p).collect(), None => s }
            }
            'f' | 'g' | 'e' | 'F' | 'G' | 'E' | 'a' => { let v = f64::from_bits(take64(e, &mut next)); format!("{:.*}", prec.unwrap_or(6), v) }
            'n' => { next(e); String::new() }
            other => format!("%{other}"),
        };
        let w: usize = width.parse().unwrap_or(0);
        let s = if s.chars().count() < w {
            let pad = w - s.chars().count();
            if flags.contains('-') { s + &" ".repeat(pad) } else if flags.contains('0') && "diuxXp".contains(conv) { "0".repeat(pad) + &s } else { " ".repeat(pad) + &s }
        } else { s };
        out += &s;
    }
    out
}

/// A 64-bit vararg (long long, double): one slot on x64, two 32-bit slots (low first) on x86.
fn take64(e: &mut Emu, next: &mut impl FnMut(&mut Emu) -> u64) -> u64 {
    let lo = next(e);
    if !e.x86 { return lo; }
    (lo & 0xffff_ffff) | (next(e) & 0xffff_ffff) << 32
}

/// Arguments for a varargs call starting at argument index `first`.
pub fn va_from(first: usize) -> impl FnMut(&mut Emu) -> u64 { let mut k = first; move |e| { let v = e.arg(k); k += 1; v } }
/// Arguments from a va_list pointer.
pub fn va_list(p: u64) -> impl FnMut(&mut Emu) -> u64 { let mut q = p; move |e| { let v = e.rp(q); q += e.ps(); v } }
