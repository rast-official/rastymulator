//! kernel32 / kernelbase / ntdll core: heap, virtual memory, modules, threads, sync, TLS, time,
//! strings/locale, environment, exceptions.
use super::{format, va_from, va_list, R, H};
use crate::emu::*;
use crate::seh::{self, Ctx};
use std::collections::HashMap;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_ALREADY_EXISTS: u32 = 183;

pub fn r(v: u64) -> R { R::Ret(v) }
pub fn t() -> R { R::Ret(1) }
pub fn f() -> R { R::Ret(0) }

macro_rules! reg { ($m:ident; $($n:literal => $f:expr),* $(,)?) => { $( $m.insert($n, $f as H); )* } }

pub fn register(m: &mut HashMap<&'static str, H>) {
    // ---- errors
    reg!(m;
        "GetLastError" => |e: &mut Emu| r(e.last_error() as u64),
        "RtlGetLastWin32Error" => |e: &mut Emu| r(e.last_error() as u64),
        "SetLastError" => |e: &mut Emu| { let v = e.arg(0) as u32; e.set_last_error(v); r(0) },
        "RtlSetLastWin32Error" => |e: &mut Emu| { let v = e.arg(0) as u32; e.set_last_error(v); r(0) },
        "RtlNtStatusToDosError" => |e: &mut Emu| r(match e.arg(0) as u32 { 0 => 0, 0xC000_0034 => 2, 0xC000_0022 => 5, _ => 317 }),
        "SetErrorMode" => |_e: &mut Emu| r(0), "GetErrorMode" => |_e: &mut Emu| r(0), "SetThreadErrorMode" => |_e: &mut Emu| t(),
    );
    // ---- heap
    reg!(m;
        "GetProcessHeap" => |e: &mut Emu| r(process_heap(e)),
        "HeapCreate" => |e: &mut Emu| { let fl = e.arg(0); let h = e.misc(0x100); e.w32(h + 0x70, 2); if fl & 0x4_0000 != 0 { e.exec_heaps.insert(h); } r(h) },
        "RtlCreateHeap" => |e: &mut Emu| { let fl = e.arg(0); let h = e.misc(0x100); e.w32(h + 0x70, 2); if fl & 0x4_0000 != 0 { e.exec_heaps.insert(h); } r(h) },
        "HeapDestroy" => |_e: &mut Emu| t(), "RtlDestroyHeap" => |_e: &mut Emu| r(0),
        "HeapAlloc" => |e: &mut Emu| { let (h, fl, n) = (e.arg(0), e.arg(1), e.arg(2)); r(e.heap_alloc_in(h, n, fl & 8 != 0)) },
        "RtlAllocateHeap" => |e: &mut Emu| { let (h, fl, n) = (e.arg(0), e.arg(1), e.arg(2)); r(e.heap_alloc_in(h, n, fl & 8 != 0)) },
        "HeapFree" => |e: &mut Emu| { let p = e.arg(2); if p != 0 { e.heap_free(p); } t() },
        "RtlFreeHeap" => |e: &mut Emu| { let p = e.arg(2); if p != 0 { e.heap_free(p); } t() },
        "HeapReAlloc" => |e: &mut Emu| { let (fl, p, n) = (e.arg(1), e.arg(2), e.arg(3)); r(realloc(e, p, n, fl & 8 != 0)) },
        "RtlReAllocateHeap" => |e: &mut Emu| { let (fl, p, n) = (e.arg(1), e.arg(2), e.arg(3)); r(realloc(e, p, n, fl & 8 != 0)) },
        "HeapSize" => |e: &mut Emu| { let p = e.arg(2); r(e.heap_sizes.get(&p).copied().unwrap_or(u64::MAX)) },
        "RtlSizeHeap" => |e: &mut Emu| { let p = e.arg(2); r(e.heap_sizes.get(&p).copied().unwrap_or(u64::MAX)) },
        "HeapSetInformation" => |_e: &mut Emu| t(), "HeapValidate" => |_e: &mut Emu| t(), "HeapLock" => |_e: &mut Emu| t(),
        "HeapUnlock" => |_e: &mut Emu| t(), "HeapCompact" => |_e: &mut Emu| r(0x10000), "HeapQueryInformation" => |_e: &mut Emu| t(),
        "GetProcessHeaps" => |e: &mut Emu| { let (n, p) = (e.arg(0), e.arg(1)); let h = process_heap(e); if n > 0 { e.wp(p, h); } r(1) },
        "LocalAlloc" => |e: &mut Emu| { let (fl, n) = (e.arg(0), e.arg(1)); r(e.heap_alloc(n, fl & 0x40 != 0)) },
        "GlobalAlloc" => |e: &mut Emu| { let (fl, n) = (e.arg(0), e.arg(1)); r(e.heap_alloc(n, fl & 0x40 != 0)) },
        "LocalFree" => |e: &mut Emu| { let p = e.arg(0); e.heap_free(p); r(0) },
        "GlobalFree" => |e: &mut Emu| { let p = e.arg(0); e.heap_free(p); r(0) },
        "LocalReAlloc" => |e: &mut Emu| { let (p, n, fl) = (e.arg(0), e.arg(1), e.arg(2)); r(realloc(e, p, n, fl & 0x40 != 0)) },
        "GlobalReAlloc" => |e: &mut Emu| { let (p, n, fl) = (e.arg(0), e.arg(1), e.arg(2)); r(realloc(e, p, n, fl & 0x40 != 0)) },
        "LocalSize" => |e: &mut Emu| { let p = e.arg(0); r(e.heap_sizes.get(&p).copied().unwrap_or(0)) },
        "GlobalSize" => |e: &mut Emu| { let p = e.arg(0); r(e.heap_sizes.get(&p).copied().unwrap_or(0)) },
        "LocalLock" => |e: &mut Emu| r(e.arg(0)), "GlobalLock" => |e: &mut Emu| r(e.arg(0)),
        "LocalUnlock" => |_e: &mut Emu| t(), "GlobalUnlock" => |_e: &mut Emu| t(), "GlobalHandle" => |e: &mut Emu| r(e.arg(0)),
        "CoTaskMemAlloc" => |e: &mut Emu| { let n = e.arg(0); r(e.heap_alloc(n, false)) },
        "CoTaskMemFree" => |e: &mut Emu| { let p = e.arg(0); e.heap_free(p); r(0) },
        "CoTaskMemRealloc" => |e: &mut Emu| { let (p, n) = (e.arg(0), e.arg(1)); r(realloc(e, p, n, false)) },
    );
    // ---- virtual memory
    reg!(m;
        "VirtualAlloc" => |e: &mut Emu| { let (a, n, t_, p) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); r(valloc(e, a, n, t_ as u32, p as u32, "VirtualAlloc")) },
        "VirtualAllocEx" => |e: &mut Emu| { let (h, a, n, t_, p) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); remote_note(e, h, "VirtualAllocEx"); r(valloc(e, a, n, t_ as u32, p as u32, if is_self(h) { "VirtualAlloc" } else { "remote" })) },
        "VirtualAlloc2" => |e: &mut Emu| { let (a, n, t_, p) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); r(valloc(e, a, n, t_ as u32, p as u32, "VirtualAlloc")) },
        "NtAllocateVirtualMemory" => |e: &mut Emu| {
            let (h, pa, ps, t_, p) = (e.arg(0), e.arg(1), e.arg(3), e.arg(4), e.arg(5));
            remote_note(e, h, "NtAllocateVirtualMemory");
            let (a, n) = (e.rp(pa), e.rp(ps));
            let res = valloc(e, a, n, t_ as u32, p as u32, if is_self(h) { "VirtualAlloc" } else { "remote" });
            if res == 0 { return r(0xC000_0017); }
            e.wp(pa, res & !0xfff); e.wp(ps, (n + (a & 0xfff) + 0xfff) & !0xfff); r(0)
        },
        "VirtualFree" => |e: &mut Emu| { let (a, n, t_) = (e.arg(0), e.arg(1), e.arg(2)); vfree(e, a, n, t_ as u32); t() },
        "VirtualFreeEx" => |e: &mut Emu| { let (a, n, t_) = (e.arg(1), e.arg(2), e.arg(3)); vfree(e, a, n, t_ as u32); t() },
        "NtFreeVirtualMemory" => |e: &mut Emu| { let (pa, pn, t_) = (e.arg(1), e.arg(2), e.arg(3)); let a = e.rp(pa); let n = if pn != 0 { e.rp(pn) } else { 0 }; vfree(e, a, n, t_ as u32); r(0) },
        "VirtualProtect" => |e: &mut Emu| { let (a, n, p, old) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let o = vprotect(e, a, n, p as u32); if old != 0 { e.w32(old, o); } t() },
        "VirtualProtectEx" => |e: &mut Emu| { let (h, a, n, p, old) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); remote_note(e, h, "VirtualProtectEx"); let o = vprotect(e, a, n, p as u32); if old != 0 { e.w32(old, o); } t() },
        "NtProtectVirtualMemory" => |e: &mut Emu| { let (pa, ps, p, old) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let (a, n) = (e.rp(pa), e.rp(ps)); let o = vprotect(e, a, n, p as u32); if old != 0 { e.w32(old, o); } r(0) },
        "VirtualQuery" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.arg(1)); r(vquery(e, a, b)) },
        "VirtualQueryEx" => |e: &mut Emu| { let (a, b) = (e.arg(1), e.arg(2)); r(vquery(e, a, b)) },
        "NtQueryVirtualMemory" => |e: &mut Emu| { let (a, c, b, rl) = (e.arg(1), e.arg(2), e.arg(3), e.arg(5)); if c != 0 { return r(0xC000_0003); } let n = vquery(e, a, b); if rl != 0 { e.wp(rl, n); } r(if n == 0 { 0xC000_000D } else { 0 }) },
        "VirtualLock" => |_e: &mut Emu| t(), "VirtualUnlock" => |_e: &mut Emu| t(), "FlushInstructionCache" => |e: &mut Emu| { let (a, n) = (e.arg(1), e.arg(2)); e.flush_code_range(a, n); t() },
        "NtFlushInstructionCache" => |e: &mut Emu| { let (a, n) = (e.arg(1), e.arg(2)); e.flush_code_range(a, n); r(0) },
        "WriteProcessMemory" => |e: &mut Emu| {
            let (h, a, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4));
            let data = e.read(b, n as usize).unwrap_or_default();
            if !is_self(h) { dump_remote(e, h, a, &data); } else { e.write(a, &data); }
            if out != 0 { e.wp(out, n); } t()
        },
        "NtWriteVirtualMemory" => |e: &mut Emu| {
            let (h, a, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4));
            let data = e.read(b, n as usize).unwrap_or_default();
            if !is_self(h) { dump_remote(e, h, a, &data); } else { e.write(a, &data); }
            if out != 0 { e.wp(out, n); } r(0)
        },
        "ReadProcessMemory" => |e: &mut Emu| { let (h, a, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let d = if is_self(h) { e.read(a, n as usize) } else { None }; let ok = d.is_some(); let d = d.unwrap_or(vec![0; n as usize]); e.write(b, &d); if out != 0 { e.wp(out, if ok { n } else { 0 }); } r(ok as u64) },
        "NtReadVirtualMemory" => |e: &mut Emu| { let (h, a, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let d = if is_self(h) { e.read(a, n as usize) } else { None }; let ok = d.is_some(); let d = d.unwrap_or(vec![0; n as usize]); e.write(b, &d); if out != 0 { e.wp(out, n); } r(if ok { 0 } else { 0xC000_0005 }) },
        "IsBadReadPtr" => |e: &mut Emu| { let a = e.arg(0); r(!e.readable(a) as u64) }, "IsBadWritePtr" => |e: &mut Emu| { let a = e.arg(0); r(!e.readable(a) as u64) },
        "IsBadCodePtr" => |e: &mut Emu| { let a = e.arg(0); r(!e.readable(a) as u64) },
        "GetLargePageMinimum" => |_e: &mut Emu| r(0x200000),
        // Writes are not tracked: every page of the range counts as written (a collector then
        // rescans more than needed, never less).
        "GetWriteWatch" => |e: &mut Emu| {
            let (base, size, out, pn, gran) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4), e.arg(5));
            let cap = e.rp(pn);
            let first = base & !0xfff;
            let pages = ((base + size + 0xfff) & !0xfff).saturating_sub(first) / 0x1000;
            let n = pages.min(cap);
            let ps = e.ps();
            for i in 0..n { e.wp(out + ps * i, first + 0x1000 * i); }
            e.wp(pn, n);
            if gran != 0 { e.w32(gran, 0x1000); }
            r(0)
        },
        "ResetWriteWatch" => |_e: &mut Emu| r(0),
        "FlushProcessWriteBuffers" => |_e: &mut Emu| r(0), "NtFlushProcessWriteBuffers" => |_e: &mut Emu| r(0),
    );
    // ---- modules
    reg!(m;
        "GetModuleHandleA" => |e: &mut Emu| { let n = e.s(0, false); let z = e.arg(0) == 0; getmod(e, &n, z) },
        "GetModuleHandleW" => |e: &mut Emu| { let n = e.s(0, true); let z = e.arg(0) == 0; getmod(e, &n, z) },
        "GetModuleHandleExA" => |e: &mut Emu| modex(e, false), "GetModuleHandleExW" => |e: &mut Emu| modex(e, true),
        "LoadLibraryA" => |e: &mut Emu| { let n = e.s(0, false); loadlib(e, &n) },
        "LoadLibraryW" => |e: &mut Emu| { let n = e.s(0, true); loadlib(e, &n) },
        "LoadLibraryExA" => |e: &mut Emu| { let n = e.s(0, false); loadlib(e, &n) },
        "LoadLibraryExW" => |e: &mut Emu| { let n = e.s(0, true); loadlib(e, &n) },
        "LdrLoadDll" => |e: &mut Emu| { let (us, out) = (e.arg(2), e.arg(3)); let n = e.ustr(us); match loadlib(e, &n) { R::Ret(0) => r(0xC000_0135), R::Ret(b) => { e.wp(out, b); r(0) }, x => x } },
        "LdrGetDllHandle" => |e: &mut Emu| { let (us, out) = (e.arg(2), e.arg(3)); let n = e.ustr(us); match getmod(e, &n, false) { R::Ret(0) => r(0xC000_0135), R::Ret(b) => { e.wp(out, b); r(0) }, x => x } },
        "LdrGetDllHandleEx" => |e: &mut Emu| { let (us, out) = (e.arg(3), e.arg(4)); let n = e.ustr(us); match getmod(e, &n, false) { R::Ret(0) => r(0xC000_0135), R::Ret(b) => { e.wp(out, b); r(0) }, x => x } },
        "FreeLibrary" => |_e: &mut Emu| t(), "LdrUnloadDll" => |_e: &mut Emu| r(0), "FreeLibraryAndExitThread" => |e: &mut Emu| { let c = e.arg(1) as u32; e.exit_thread(c); R::Jump },
        "DisableThreadLibraryCalls" => |_e: &mut Emu| t(), "SetDllDirectoryA" => |e: &mut Emu| { let d = e.s(0, false); add_dll_dir(e, &d); t() }, "SetDllDirectoryW" => |e: &mut Emu| { let d = e.s(0, true); add_dll_dir(e, &d); t() },
        "SetDefaultDllDirectories" => |_e: &mut Emu| t(), "AddDllDirectory" => |e: &mut Emu| { let d = e.s(0, true); add_dll_dir(e, &d); r(1) },
        "GetProcAddress" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); getproc(e, h, p) },
        "LdrGetProcedureAddress" => |e: &mut Emu| {
            let (h, us, ord, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3));
            let res = if us != 0 { let q = e.rp(us + e.ps()); let n = e.cstr(q); let a = e.misc_cstr(&n); getproc(e, h, a) } else { getproc(e, h, ord) };
            match res { R::Ret(0) => r(0xC000_0139), R::Ret(a) => { e.wp(out, a); r(0) }, x => x }
        },
        "LdrGetProcedureAddressForCaller" => |e: &mut Emu| {
            let (h, us, ord, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3));
            let res = if us != 0 { let q = e.rp(us + e.ps()); let n = e.cstr(q); let a = e.misc_cstr(&n); getproc(e, h, a) } else { getproc(e, h, ord) };
            match res { R::Ret(0) => r(0xC000_0139), R::Ret(a) => { e.wp(out, a); r(0) }, x => x }
        },
        "GetModuleFileNameA" => |e: &mut Emu| { let (h, b, n) = (e.arg(0), e.arg(1), e.arg(2)); modname(e, h, b, n, false) },
        "GetModuleFileNameW" => |e: &mut Emu| { let (h, b, n) = (e.arg(0), e.arg(1), e.arg(2)); modname(e, h, b, n, true) },
        "K32GetModuleFileNameExA" => |e: &mut Emu| { let (p, h, b, n) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); if !is_self(p) || p == 0 { return foreign_image(e, p, b, n, false); } modname(e, h, b, n, false) },
        "K32GetModuleFileNameExW" => |e: &mut Emu| { let (p, h, b, n) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); if !is_self(p) || p == 0 { return foreign_image(e, p, b, n, true); } modname(e, h, b, n, true) },
        "K32GetModuleBaseNameA" => |e: &mut Emu| { let (h, b, n) = (e.arg(1), e.arg(2), e.arg(3)); basename(e, h, b, n, false) },
        "K32GetModuleBaseNameW" => |e: &mut Emu| { let (h, b, n) = (e.arg(1), e.arg(2), e.arg(3)); basename(e, h, b, n, true) },
        "K32GetProcessImageFileNameA" => |e: &mut Emu| { let (b, n) = (e.arg(1), e.arg(2)); let p = e.exe_path.clone(); r(e.put_s(b, n, &p, false).unwrap_or(0)) },
        "K32GetProcessImageFileNameW" => |e: &mut Emu| { let (b, n) = (e.arg(1), e.arg(2)); let p = e.exe_path.clone(); r(e.put_s(b, n, &p, true).unwrap_or(0)) },
        "QueryFullProcessImageNameA" => |e: &mut Emu| { let (b, pn) = (e.arg(2), e.arg(3)); let p = e.exe_path.clone(); let n = e.r32(pn) as u64; match e.put_s(b, n, &p, false) { Some(k) => { e.w32(pn, k as u32); t() } None => f() } },
        "QueryFullProcessImageNameW" => |e: &mut Emu| { let (b, pn) = (e.arg(2), e.arg(3)); let p = e.exe_path.clone(); let n = e.r32(pn) as u64; match e.put_s(b, n, &p, true) { Some(k) => { e.w32(pn, k as u32); t() } None => f() } },
        "K32EnumProcessModules" => |e: &mut Emu| { let (b, n, need) = (e.arg(1), e.arg(2), e.arg(3)); let bases: Vec<u64> = e.modules.iter().map(|m| m.base).collect(); let ps = e.ps(); for (i, x) in bases.iter().enumerate() { if (i as u64 + 1) * ps <= n { e.wp(b + ps * i as u64, *x); } } e.w32(need, (bases.len() as u64 * ps) as u32); t() },
        "K32GetModuleInformation" => |e: &mut Emu| { let (h, b) = (e.arg(1), e.arg(2)); let Some(i) = e.module_by_base(if h == 0 { e.modules[e.exe].base } else { h }) else { return f() }; let (bs, sz, en) = (e.modules[i].base, e.modules[i].size, e.modules[i].entry); let ps = e.ps(); e.wp(b, bs); e.w32(b + ps, sz as u32); e.wp(b + 2 * ps, en); t() },
        "RtlPcToFileHeader" => |e: &mut Emu| { let (pc, out) = (e.arg(0), e.arg(1)); let b = e.module_at(pc).map_or(0, |i| e.modules[i].base); e.wp(out, b); r(b) },
        "RtlImageNtHeader" => |e: &mut Emu| { let b = e.arg(0); r(b + e.r32(b + 0x3c) as u64) },
        "LdrFindResource_U" => |_e: &mut Emu| r(0), "FindResourceA" => |_e: &mut Emu| r(0),
    );
    reg!(m;
        "FindResourceW" => |_e: &mut Emu| r(0), "FindResourceExA" => |_e: &mut Emu| r(0), "FindResourceExW" => |_e: &mut Emu| r(0),
        "LoadResource" => |_e: &mut Emu| r(0), "LockResource" => |e: &mut Emu| r(e.arg(0)), "SizeofResource" => |_e: &mut Emu| r(0),
    );
    // ---- process / thread
    reg!(m;
        "GetCurrentProcess" => |_e: &mut Emu| r(u64::MAX), "GetCurrentThread" => |_e: &mut Emu| r(u64::MAX - 1),
        "GetCurrentProcessId" => |_e: &mut Emu| r(0x1234), "GetCurrentThreadId" => |e: &mut Emu| r(e.tid() as u64),
        "GetProcessId" => |e: &mut Emu| { let h = e.arg(0); r(if is_self(h) { 0x1234 } else if let Some(Obj::Process(p)) = e.handles.get(&h) { *p as u64 } else { 0 }) },
        "GetThreadId" => |e: &mut Emu| { let h = e.arg(0); r(match e.handles.get(&h) { Some(Obj::Thread(i)) => e.threads[*i].tid as u64, _ => e.tid() as u64 }) },
        "GetCurrentProcessorNumber" => |_e: &mut Emu| r(0), "GetActiveProcessorCount" => |_e: &mut Emu| r(4), "GetMaximumProcessorCount" => |_e: &mut Emu| r(4),
        "ExitProcess" => |e: &mut Emu| { let c = e.arg(0) as u32; e.logln(&format!("[ExitProcess {c:#x}]")); e.exit_code = Some(c); R::Jump },
        "RtlExitUserProcess" => |e: &mut Emu| { let c = e.arg(0) as u32; e.exit_code = Some(c); R::Jump },
        "TerminateProcess" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1) as u32); if is_self(h) { e.exit_code = Some(c); return R::Jump; } t() },
        "NtTerminateProcess" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1) as u32); if h == 0 || is_self(h) { e.exit_code = Some(c); return R::Jump; } r(0) },
        "ExitThread" => |e: &mut Emu| { let c = e.arg(0) as u32; e.exit_thread(c); R::Jump },
        "RtlExitUserThread" => |e: &mut Emu| { let c = e.arg(0) as u32; e.exit_thread(c); R::Jump },
        "NtTerminateThread" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1) as u32); if h == 0 || h == u64::MAX - 1 { e.exit_thread(c); return R::Jump; } if let Some(Obj::Thread(i)) = e.handles.get(&h) { let i = *i; e.threads[i].state = TState::Done(c); } r(0) },
        "TerminateThread" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1) as u32); if h == u64::MAX - 1 { e.exit_thread(c); return R::Jump; } if let Some(Obj::Thread(i)) = e.handles.get(&h) { let i = *i; e.threads[i].state = TState::Done(c); } t() },
        "CreateThread" => |e: &mut Emu| { let (start, p, fl, tidp) = (e.arg(2), e.arg(3), e.arg(4), e.arg(5)); r(create_thread(e, start, p, fl & 4 != 0, tidp)) },
        "_beginthreadex" => |e: &mut Emu| { let (start, p, fl, tidp) = (e.arg(2), e.arg(3), e.arg(4), e.arg(5)); r(create_thread(e, start, p, fl & 4 != 0, tidp)) },
        "CreateRemoteThread" => |e: &mut Emu| { let (h, start, p, fl, tidp) = (e.arg(0), e.arg(3), e.arg(4), e.arg(5), e.arg(6)); if is_self(h) { return r(create_thread(e, start, p, fl & 4 != 0, tidp)); } remote_thread(e, h, start, p) },
        "CreateRemoteThreadEx" => |e: &mut Emu| { let (h, start, p, fl, tidp) = (e.arg(0), e.arg(3), e.arg(4), e.arg(5), e.arg(7)); if is_self(h) { return r(create_thread(e, start, p, fl & 4 != 0, tidp)); } remote_thread(e, h, start, p) },
        "NtCreateThreadEx" => |e: &mut Emu| { let (out, h, start, p, fl) = (e.arg(0), e.arg(3), e.arg(4), e.arg(5), e.arg(6)); if !is_self(h) { remote_thread(e, h, start, p); e.wp(out, 0x9999); return r(0); } let th = create_thread(e, start, p, fl & 1 != 0, 0); e.wp(out, th); r(0) },
        "RtlCreateUserThread" => |e: &mut Emu| { let (h, susp, start, p, out) = (e.arg(0), e.arg(2), e.arg(6), e.arg(7), e.arg(8)); if !is_self(h) { remote_thread(e, h, start, p); return r(0); } let th = create_thread(e, start, p, susp != 0, 0); if out != 0 { e.wp(out, th); } r(0) },
        "ResumeThread" => |e: &mut Emu| { let h = e.arg(0); if let Some(Obj::Thread(i)) = e.handles.get(&h) { let i = *i; if e.threads[i].state == TState::Suspended { e.threads[i].state = TState::Run; } return r(1); } e.note(format!("ResumeThread on foreign thread handle {h:#x}")); r(1) },
        "NtResumeThread" => |e: &mut Emu| { let h = e.arg(0); if let Some(Obj::Thread(i)) = e.handles.get(&h) { let i = *i; if e.threads[i].state == TState::Suspended { e.threads[i].state = TState::Run; } } r(0) },
        "SuspendThread" => |_e: &mut Emu| r(0), "NtSuspendThread" => |_e: &mut Emu| r(0),
        "GetExitCodeThread" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); let c = match e.handles.get(&h) { Some(Obj::Thread(i)) => match e.threads[*i].state { TState::Done(c) => c, _ => 259 }, _ => 259 }; e.w32(p, c); t() },
        "GetExitCodeProcess" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); let c = match e.handles.get(&h) { Some(Obj::Process(pid)) => e.child_exit.get(pid).copied().unwrap_or(0), _ => 0x103 }; e.w32(p, c); t() },
        "OpenProcess" => |e: &mut Emu| { let (acc, pid) = (e.arg(0), e.arg(2) as u32); if pid == 0x1234 { return r(u64::MAX); } if pid == 0 { e.set_last_error(87); return f(); } let name = crate::api::sys::proc_name(pid); e.note(format!("OpenProcess(pid {pid} {name}, access {acc:#x})")); if name.is_empty() { e.set_last_error(87); return f(); } r(e.new_handle(Obj::Process(pid))) },
        "NtOpenProcess" => |e: &mut Emu| { let (out, cid) = (e.arg(0), e.arg(3)); let pid = e.rp(cid) as u32; let name = crate::api::sys::proc_name(pid); e.note(format!("NtOpenProcess(pid {pid} {name})")); if name.is_empty() { return r(0xC000_000B); } let h = e.new_handle(Obj::Process(pid)); e.wp(out, h); r(0) },
        "OpenThread" => |e: &mut Emu| { let tid = e.arg(2) as u32; match e.threads.iter().position(|t| t.tid == tid) { Some(i) => r(e.new_handle(Obj::Thread(i))), None => f() } },
        "GetThreadContext" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1)); thread_ctx(e, h, c); t() },
        "NtGetContextThread" => |e: &mut Emu| { let (h, c) = (e.arg(0), e.arg(1)); thread_ctx(e, h, c); r(0) },
        "SetThreadContext" => |e: &mut Emu| { let h = e.arg(0); if !is_self(h) && h != u64::MAX - 1 && !matches!(e.handles.get(&h), Some(Obj::Thread(_))) { e.note("SetThreadContext on foreign thread (hollowing?)".into()); } t() },
        "NtSetContextThread" => |_e: &mut Emu| r(0),
        "IsWow64Process" => |e: &mut Emu| { let p = e.arg(1); let w = e.x86 as u32; e.w32(p, w); t() }, "IsWow64Process2" => |e: &mut Emu| { let (p, q) = (e.arg(1), e.arg(2)); let m = if e.x86 { 0x14c } else { 0 }; e.w16(p, m); if q != 0 { e.w16(q, 0x8664); } t() },
        "GetPriorityClass" => |_e: &mut Emu| r(0x20), "SetPriorityClass" => |_e: &mut Emu| t(), "SetThreadPriority" => |_e: &mut Emu| t(), "GetThreadPriority" => |_e: &mut Emu| r(0),
        "SetProcessAffinityMask" => |_e: &mut Emu| t(), "SetThreadAffinityMask" => |_e: &mut Emu| r(0xf), "GetProcessAffinityMask" => |e: &mut Emu| { let (a, b) = (e.arg(1), e.arg(2)); e.wp(a, 0xf); e.wp(b, 0xf); t() },
        "SetThreadStackGuarantee" => |e: &mut Emu| { let p = e.arg(0); if p != 0 { e.w32(p, 0); } t() },
        "GetCurrentThreadStackLimits" => |e: &mut Emu| { let (lo, hi) = (e.arg(0), e.arg(1)); let (a, b) = (e.stack_limit(), e.stack_base()); e.wp(lo, a); e.wp(hi, b); r(0) },
        "SetThreadDescription" => |_e: &mut Emu| r(0), "GetThreadDescription" => |_e: &mut Emu| r(0x8000_4001),
        "SetProcessDEPPolicy" => |_e: &mut Emu| t(), "SetProcessMitigationPolicy" => |_e: &mut Emu| t(), "GetProcessMitigationPolicy" => |_e: &mut Emu| t(),
        "QueueUserAPC" => |e: &mut Emu| { let (f_, h) = (e.arg(0), e.arg(1)); if !is_self(h) && !matches!(e.handles.get(&h), Some(Obj::Thread(_))) { e.note(format!("QueueUserAPC({f_:#x}) into foreign thread {h:#x} (APC injection)")); } r(1) },
        "NtQueueApcThread" => |e: &mut Emu| { let (h, f_) = (e.arg(0), e.arg(1)); if !matches!(e.handles.get(&h), Some(Obj::Thread(_))) { e.note(format!("NtQueueApcThread({f_:#x}) into foreign thread {h:#x} (APC injection)")); } r(0) },
        "CreateFiber" => |e: &mut Emu| { let (_, s, p) = (e.arg(0), e.arg(1), e.arg(2)); let fb = e.heap_alloc(0x40, true); e.w64(fb, s); e.w64(fb + 8, p); r(fb) },
        "ConvertThreadToFiber" => |e: &mut Emu| { let fb = e.heap_alloc(0x40, true); let p = e.arg(0); e.w64(fb + 8, p); r(fb) },
        "SwitchToFiber" => |e: &mut Emu| { let fb = e.arg(0); let (s, p) = (e.r64(fb), e.r64(fb + 8)); if s != 0 { e.w64(fb, 0); e.call(s, &[p]); } r(0) },
        "DeleteFiber" => |_e: &mut Emu| r(0),
    );
    // ---- waits / sleep
    reg!(m;
        "Sleep" => |e: &mut Emu| { let ms = e.arg(0); sleep(e, ms) }, "SleepEx" => |e: &mut Emu| { let ms = e.arg(0); sleep(e, ms) },
        "NtDelayExecution" => |e: &mut Emu| { let p = e.arg(1); let v = e.r64(p) as i64; let ms = if v < 0 { (-v) as u64 / 10_000 } else { 0 }; match sleep(e, ms) { R::Ret(_) => r(0), x => x } },
        "SwitchToThread" => |e: &mut Emu| if e.can_yield() { let s = e.cur_stub; e.api_return(1, s); e.schedule(); R::Jump } else { r(0) },
        "NtYieldExecution" => |_e: &mut Emu| r(0),
        "WaitForSingleObject" => |e: &mut Emu| { let (h, ms) = (e.arg(0), e.arg(1)); wait(e, &[h], ms as u32, false) },
        "WaitForSingleObjectEx" => |e: &mut Emu| { let (h, ms) = (e.arg(0), e.arg(1)); wait(e, &[h], ms as u32, false) },
        "NtWaitForSingleObject" => |e: &mut Emu| { let h = e.arg(0); match wait(e, &[h], u32::MAX, false) { R::Ret(v) => r(v), x => x } },
        "WaitForMultipleObjects" => |e: &mut Emu| { let (n, p, all, ms) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let hs: Vec<u64> = (0..n.min(64)).map(|i| e.rp(p + e.ps() * i)).collect(); wait(e, &hs, ms as u32, all != 0) },
        "WaitForMultipleObjectsEx" => |e: &mut Emu| { let (n, p, all, ms) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let hs: Vec<u64> = (0..n.min(64)).map(|i| e.rp(p + e.ps() * i)).collect(); wait(e, &hs, ms as u32, all != 0) },
        "MsgWaitForMultipleObjects" => |e: &mut Emu| { let (n, p, ms) = (e.arg(0), e.arg(1), e.arg(3)); let hs: Vec<u64> = (0..n.min(64)).map(|i| e.rp(p + e.ps() * i)).collect(); wait(e, &hs, ms as u32, false) },
        "SignalObjectAndWait" => |e: &mut Emu| { let (s, h, ms) = (e.arg(0), e.arg(1), e.arg(2)); if let Some(Obj::Event { set, .. }) = e.handles.get_mut(&s) { *set = true; } wait(e, &[h], ms as u32, false) },
        "WaitOnAddress" => |e: &mut Emu| { if e.can_yield() { return R::Yield; } t() }, "WakeByAddressSingle" => |_e: &mut Emu| r(0), "WakeByAddressAll" => |_e: &mut Emu| r(0),
    );
    // ---- synchronization objects
    reg!(m;
        "InitializeCriticalSection" => |e: &mut Emu| { let c = e.arg(0); init_cs(e, c); r(0) },
        "InitializeCriticalSectionAndSpinCount" => |e: &mut Emu| { let c = e.arg(0); init_cs(e, c); t() },
        "InitializeCriticalSectionEx" => |e: &mut Emu| { let (c, fl) = (e.arg(0), e.arg(2)); init_cs_ex(e, c, fl & 0x0100_0000 != 0); t() },
        "RtlInitializeCriticalSection" => |e: &mut Emu| { let c = e.arg(0); init_cs(e, c); r(0) },
        "RtlInitializeCriticalSectionEx" => |e: &mut Emu| { let (c, fl) = (e.arg(0), e.arg(2)); init_cs_ex(e, c, fl & 0x0100_0000 != 0); r(0) },
        "RtlInitializeCriticalSectionAndSpinCount" => |e: &mut Emu| { let c = e.arg(0); init_cs(e, c); r(0) },
        "EnterCriticalSection" => |e: &mut Emu| enter_cs(e, true), "RtlEnterCriticalSection" => |e: &mut Emu| enter_cs(e, true),
        "TryEnterCriticalSection" => |e: &mut Emu| enter_cs(e, false), "RtlTryEnterCriticalSection" => |e: &mut Emu| enter_cs(e, false),
        "LeaveCriticalSection" => |e: &mut Emu| { leave_cs(e); r(0) }, "RtlLeaveCriticalSection" => |e: &mut Emu| { leave_cs(e); r(0) },
        "DeleteCriticalSection" => |_e: &mut Emu| r(0), "RtlDeleteCriticalSection" => |_e: &mut Emu| r(0), "SetCriticalSectionSpinCount" => |_e: &mut Emu| r(0),
        "InitializeSRWLock" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) }, "RtlInitializeSRWLock" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) },
        "AcquireSRWLockExclusive" => |e: &mut Emu| srw(e, true, true), "RtlAcquireSRWLockExclusive" => |e: &mut Emu| srw(e, true, true),
        "AcquireSRWLockShared" => |e: &mut Emu| srw(e, false, true), "RtlAcquireSRWLockShared" => |e: &mut Emu| srw(e, false, true),
        "TryAcquireSRWLockExclusive" => |e: &mut Emu| srw(e, true, false), "RtlTryAcquireSRWLockExclusive" => |e: &mut Emu| srw(e, true, false),
        "TryAcquireSRWLockShared" => |e: &mut Emu| srw(e, false, false), "RtlTryAcquireSRWLockShared" => |e: &mut Emu| srw(e, false, false),
        "ReleaseSRWLockExclusive" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) }, "RtlReleaseSRWLockExclusive" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) },
        "ReleaseSRWLockShared" => |e: &mut Emu| { let p = e.arg(0); let v = e.rp(p); if v & 1 == 0 && v >= 0x10 { e.wp(p, v - 0x10); } r(0) },
        "RtlReleaseSRWLockShared" => |e: &mut Emu| { let p = e.arg(0); let v = e.rp(p); if v & 1 == 0 && v >= 0x10 { e.wp(p, v - 0x10); } r(0) },
        "InitializeConditionVariable" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) },
        "WakeConditionVariable" => |_e: &mut Emu| r(0), "WakeAllConditionVariable" => |_e: &mut Emu| r(0), "RtlWakeAllConditionVariable" => |_e: &mut Emu| r(0), "RtlWakeConditionVariable" => |_e: &mut Emu| r(0),
        "SleepConditionVariableSRW" => |e: &mut Emu| cond_wait(e, true), "SleepConditionVariableCS" => |e: &mut Emu| cond_wait(e, false),
        "InitOnceInitialize" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0); r(0) },
        "InitOnceExecuteOnce" => |e: &mut Emu| { let (o, fun, p, ctx) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); if e.rp(o) & 2 == 0 { e.wp(o, 1); let ok = e.call(fun, &[o, p, ctx]).unwrap_or(0); if ok as u32 == 0 { e.wp(o, 0); return f(); } let v = e.rp(o); e.wp(o, (v & !3) | 2); } t() },
        "RtlRunOnceExecuteOnce" => |e: &mut Emu| { let (o, fun, p, ctx) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); if e.rp(o) & 2 == 0 { e.wp(o, 1); e.call(fun, &[o, p, ctx]); let v = e.rp(o); e.wp(o, (v & !3) | 2); } r(0) },
        "InitOnceBeginInitialize" => |e: &mut Emu| { let (o, pend, ctx) = (e.arg(0), e.arg(2), e.arg(3)); let v = e.rp(o); if v & 2 != 0 { e.w32(pend, 0); if ctx != 0 { e.wp(ctx, v & !3); } } else { e.w32(pend, 1); e.wp(o, 1); } t() },
        "InitOnceComplete" => |e: &mut Emu| { let (o, ctx) = (e.arg(0), e.arg(2)); e.wp(o, (ctx & !3) | 2); t() },
        "CreateEventA" => |e: &mut Emu| { let (man, init) = (e.arg(1), e.arg(2)); let n = e.s(3, false); r(event(e, man != 0, init != 0, n)) },
        "CreateEventW" => |e: &mut Emu| { let (man, init) = (e.arg(1), e.arg(2)); let n = e.s(3, true); r(event(e, man != 0, init != 0, n)) },
        "CreateEventExA" => |e: &mut Emu| { let fl = e.arg(2); let n = e.s(1, false); r(event(e, fl & 1 != 0, fl & 2 != 0, n)) },
        "CreateEventExW" => |e: &mut Emu| { let fl = e.arg(2); let n = e.s(1, true); r(event(e, fl & 1 != 0, fl & 2 != 0, n)) },
        "NtCreateEvent" => |e: &mut Emu| { let (out, ty, init) = (e.arg(0), e.arg(3), e.arg(4)); let h = event(e, ty == 0, init != 0, String::new()); e.wp(out, h); r(0) },
        "OpenEventA" => |e: &mut Emu| { let n = e.s(2, false); open_named(e, n) }, "OpenEventW" => |e: &mut Emu| { let n = e.s(2, true); open_named(e, n) },
        "SetEvent" => |e: &mut Emu| { let h = e.arg(0); if let Some(Obj::Event { set, .. }) = e.handles.get_mut(&h) { *set = true; } t() },
        "NtSetEvent" => |e: &mut Emu| { let h = e.arg(0); if let Some(Obj::Event { set, .. }) = e.handles.get_mut(&h) { *set = true; } r(0) },
        "ResetEvent" => |e: &mut Emu| { let h = e.arg(0); if let Some(Obj::Event { set, .. }) = e.handles.get_mut(&h) { *set = false; } t() },
        "PulseEvent" => |_e: &mut Emu| t(),
        "CreateMutexA" => |e: &mut Emu| { let n = e.s(2, false); mutex(e, n) }, "CreateMutexW" => |e: &mut Emu| { let n = e.s(2, true); mutex(e, n) },
        "CreateMutexExA" => |e: &mut Emu| { let n = e.s(1, false); mutex(e, n) }, "CreateMutexExW" => |e: &mut Emu| { let n = e.s(1, true); mutex(e, n) },
        "NtCreateMutant" => |e: &mut Emu| { let (out, oa) = (e.arg(0), e.arg(2)); let n = if oa != 0 { let us = e.rp(oa + e.o(0x10, 8)); e.ustr(us) } else { String::new() }; let R::Ret(h) = mutex(e, n) else { unreachable!() }; e.wp(out, h); r(0) },
        "OpenMutexA" => |e: &mut Emu| { let n = e.s(2, false); open_named(e, n) }, "OpenMutexW" => |e: &mut Emu| { let n = e.s(2, true); open_named(e, n) },
        "ReleaseMutex" => |_e: &mut Emu| t(), "NtReleaseMutant" => |_e: &mut Emu| r(0),
        "CreateSemaphoreA" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })),
        "CreateSemaphoreW" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })),
        "CreateSemaphoreExW" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })),
        "ReleaseSemaphore" => |_e: &mut Emu| t(),
        "CreateWaitableTimerW" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })),
        "CreateWaitableTimerExW" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: true, manual: true, name: String::new() })),
        "SetWaitableTimer" => |_e: &mut Emu| t(), "CancelWaitableTimer" => |_e: &mut Emu| t(),
        "InitializeSListHead" => |e: &mut Emu| { let p = e.arg(0); slist_init(e, p); r(0) }, "RtlInitializeSListHead" => |e: &mut Emu| { let p = e.arg(0); slist_init(e, p); r(0) },
        "InterlockedPushEntrySList" => |e: &mut Emu| { let (h, it) = (e.arg(0), e.arg(1)); r(slist_push(e, h, it)) },
        "RtlInterlockedPushEntrySList" => |e: &mut Emu| { let (h, it) = (e.arg(0), e.arg(1)); r(slist_push(e, h, it)) },
        "InterlockedPopEntrySList" => |e: &mut Emu| { let h = e.arg(0); r(slist_pop(e, h)) },
        "RtlInterlockedPopEntrySList" => |e: &mut Emu| { let h = e.arg(0); r(slist_pop(e, h)) },
        "InterlockedFlushSList" => |e: &mut Emu| { let h = e.arg(0); let (top, _) = slist_at(e, h); slist_init(e, h); r(top) },
        "RtlInterlockedFlushSList" => |e: &mut Emu| { let h = e.arg(0); let (top, _) = slist_at(e, h); slist_init(e, h); r(top) },
        "QueryDepthSList" => |e: &mut Emu| { let h = e.arg(0); let (_, d) = slist_at(e, h); r(d as u64) },
    );
    // ---- x86 kernel32 exports the Interlocked family as functions (32-bit values; threads never
    // run concurrently here, so plain read-modify-write is atomic)
    reg!(m;
        "InterlockedIncrement" => |e: &mut Emu| { let p = e.arg(0); let v = e.r32(p).wrapping_add(1); e.w32(p, v); r(v as u64) },
        "InterlockedDecrement" => |e: &mut Emu| { let p = e.arg(0); let v = e.r32(p).wrapping_sub(1); e.w32(p, v); r(v as u64) },
        "InterlockedExchange" => |e: &mut Emu| { let (p, v) = (e.arg(0), e.arg(1) as u32); let o = e.r32(p); e.w32(p, v); r(o as u64) },
        "InterlockedExchangeAdd" => |e: &mut Emu| { let (p, v) = (e.arg(0), e.arg(1) as u32); let o = e.r32(p); e.w32(p, o.wrapping_add(v)); r(o as u64) },
        "InterlockedCompareExchange" => |e: &mut Emu| { let (p, x, c) = (e.arg(0), e.arg(1) as u32, e.arg(2) as u32); let o = e.r32(p); if o == c { e.w32(p, x); } r(o as u64) },
        // LONGLONG by value: two stack slots each on x86.
        "InterlockedCompareExchange64" => |e: &mut Emu| { let p = e.arg(0); let (x, c) = if e.x86 { (e.arg(1) & 0xffff_ffff | e.arg(2) << 32, e.arg(3) & 0xffff_ffff | e.arg(4) << 32) } else { (e.arg(1), e.arg(2)) }; let o = e.r64(p); if o == c { e.w64(p, x); } r(o) },
    );
    // ---- TLS / FLS
    reg!(m;
        "TlsAlloc" => |e: &mut Emu| { let i = e.tls_next; e.tls_next += 1; r(i as u64) },
        "TlsFree" => |_e: &mut Emu| t(),
        "TlsGetValue" => |e: &mut Emu| { let i = e.arg(0); e.set_last_error(0); r(tls_get(e, i)) },
        "TlsGetValue2" => |e: &mut Emu| { let i = e.arg(0); r(tls_get(e, i)) },
        "TlsSetValue" => |e: &mut Emu| { let (i, v) = (e.arg(0), e.arg(1)); tls_set(e, i, v); t() },
        "FlsAlloc" => |e: &mut Emu| { let i = e.fls_next; e.fls_next += 1; r(i as u64) },
        "FlsFree" => |_e: &mut Emu| t(), "IsThreadAFiber" => |_e: &mut Emu| r(0),
        "RtlFlsGetValue2" => |e: &mut Emu| { let i = e.arg(0) as u32; let c = e.cur; r(e.threads[c].fls.get(&i).copied().unwrap_or(0)) },
        "RtlFlsGetValue" => |e: &mut Emu| { let (i, p) = (e.arg(0) as u32, e.arg(1)); let c = e.cur; let v = e.threads[c].fls.get(&i).copied().unwrap_or(0); e.wp(p, v); r(0) },
        "RtlFlsSetValue" => |e: &mut Emu| { let (i, v) = (e.arg(0) as u32, e.arg(1)); let c = e.cur; e.threads[c].fls.insert(i, v); r(0) },
        "RtlRestoreLastWin32Error" => |e: &mut Emu| { let v = e.arg(0) as u32; e.set_last_error(v); r(0) },
        "FlsGetValue" => |e: &mut Emu| { let i = e.arg(0) as u32; let c = e.cur; e.set_last_error(0); r(e.threads[c].fls.get(&i).copied().unwrap_or(0)) },
        "FlsGetValue2" => |e: &mut Emu| { let i = e.arg(0) as u32; let c = e.cur; r(e.threads[c].fls.get(&i).copied().unwrap_or(0)) },
        "FlsSetValue" => |e: &mut Emu| { let (i, v) = (e.arg(0) as u32, e.arg(1)); let c = e.cur; e.threads[c].fls.insert(i, v); t() },
    );
    // ---- time
    reg!(m;
        "GetTickCount" => |e: &mut Emu| r((e.now_ms() + 3_600_000) & 0xffff_ffff), "GetTickCount64" => |e: &mut Emu| r(e.now_ms() + 3_600_000),
        "timeGetTime" => |e: &mut Emu| r((e.now_ms() + 3_600_000) & 0xffff_ffff),
        "QueryPerformanceCounter" => |e: &mut Emu| { let p = e.arg(0); let v = e.now_ms() * 10_000 + e.icount() % 10_000; e.w64(p, v); t() },
        "RtlQueryPerformanceCounter" => |e: &mut Emu| { let p = e.arg(0); let v = e.now_ms() * 10_000 + e.icount() % 10_000; e.w64(p, v); t() },
        "QueryPerformanceFrequency" => |e: &mut Emu| { let p = e.arg(0); e.w64(p, 10_000_000); t() },
        "RtlQueryPerformanceFrequency" => |e: &mut Emu| { let p = e.arg(0); e.w64(p, 10_000_000); t() },
        "GetSystemTimeAsFileTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.filetime(); e.w64(p, v); r(0) },
        "GetSystemTimePreciseAsFileTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.filetime(); e.w64(p, v); r(0) },
        "NtQuerySystemTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.filetime(); e.w64(p, v); r(0) },
        "GetSystemTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.filetime(); systime(e, p, v); r(0) },
        "GetLocalTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.filetime(); systime(e, p, v); r(0) },
        "FileTimeToSystemTime" => |e: &mut Emu| { let (a, p) = (e.arg(0), e.arg(1)); let v = e.r64(a); systime(e, p, v); t() },
        "FileTimeToLocalFileTime" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.arg(1)); let v = e.r64(a); e.w64(b, v); t() },
        "LocalFileTimeToFileTime" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.arg(1)); let v = e.r64(a); e.w64(b, v); t() },
        "SystemTimeToFileTime" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.arg(1)); let v = from_systime(e, a); e.w64(b, v); t() },
        "SystemTimeToTzSpecificLocalTime" => |e: &mut Emu| { let (a, b) = (e.arg(1), e.arg(2)); let d = e.read(a, 16).unwrap_or_default(); e.write(b, &d); t() },
        "TzSpecificLocalTimeToSystemTime" => |e: &mut Emu| { let (a, b) = (e.arg(1), e.arg(2)); let d = e.read(a, 16).unwrap_or_default(); e.write(b, &d); t() },
        "GetTimeZoneInformation" => |e: &mut Emu| { let p = e.arg(0); e.write(p, &[0; 172]); r(0) },
        "GetDynamicTimeZoneInformation" => |e: &mut Emu| { let p = e.arg(0); e.write(p, &[0; 432]); r(0) },
        "GetSystemTimeAdjustment" => |e: &mut Emu| { let (a, b, c) = (e.arg(0), e.arg(1), e.arg(2)); e.w32(a, 156250); e.w32(b, 156250); e.w32(c, 1); t() },
        "QueryUnbiasedInterruptTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.now_ms() * 10_000; e.w64(p, v); t() },
        "QueryInterruptTime" => |e: &mut Emu| { let p = e.arg(0); let v = e.now_ms() * 10_000; e.w64(p, v); r(0) },
        "GetProcessTimes" => |e: &mut Emu| { let ft = e.start_filetime; for i in 1..5 { let p = e.arg(i); if p != 0 { e.w64(p, if i == 1 { ft } else { 0 }); } } t() },
        "GetThreadTimes" => |e: &mut Emu| { for i in 1..5 { let p = e.arg(i); if p != 0 { e.w64(p, 0); } } t() },
        "QueryProcessCycleTime" => |e: &mut Emu| { let p = e.arg(1); let v = e.icount(); e.w64(p, v); t() },
        "QueryThreadCycleTime" => |e: &mut Emu| { let p = e.arg(1); let v = e.icount(); e.w64(p, v); t() },
    );
    // ---- strings / locale
    reg!(m;
        "GetACP" => |_e: &mut Emu| r(1252), "GetOEMCP" => |_e: &mut Emu| r(437), "GetConsoleCP" => |_e: &mut Emu| r(437), "GetConsoleOutputCP" => |_e: &mut Emu| r(437),
        "IsValidCodePage" => |e: &mut Emu| r(matches!(e.arg(0), 437 | 850 | 1252 | 65001 | 20127 | 28591 | 1200) as u64),
        "GetCPInfo" => |e: &mut Emu| { let (cp, p) = (e.arg(0), e.arg(1)); e.write(p, &[0; 20]); e.w32(p, if cp == 65001 { 4 } else { 1 }); e.w8(p + 4, b'?'); t() },
        "GetCPInfoExW" => |e: &mut Emu| { let (cp, p) = (e.arg(0), e.arg(2)); e.write(p, &[0; 0x220]); e.w32(p, if cp == 65001 { 4 } else { 1 }); e.w8(p + 4, b'?'); e.w32(p + 0x14, cp as u32); t() },
        "MultiByteToWideChar" => mb2wc, "WideCharToMultiByte" => wc2mb,
        "GetStringTypeW" => |e: &mut Emu| { let (ty, s, n, out) = (e.arg(0), e.arg(1), e.arg(2) as i32, e.arg(3)); let n = if n < 0 { e.wstr(s).encode_utf16().count() + 1 } else { n as usize }; for i in 0..n as u64 { let c = e.r16(s + 2 * i); e.w16(out + 2 * i, ctype(c as u32, ty as u32)); } t() },
        "GetStringTypeExW" => |e: &mut Emu| { let (ty, s, n, out) = (e.arg(1), e.arg(2), e.arg(3) as i32, e.arg(4)); let n = if n < 0 { e.wstr(s).encode_utf16().count() + 1 } else { n as usize }; for i in 0..n as u64 { let c = e.r16(s + 2 * i); e.w16(out + 2 * i, ctype(c as u32, ty as u32)); } t() },
        "GetStringTypeA" => |e: &mut Emu| { let (ty, s, n, out) = (e.arg(1), e.arg(2), e.arg(3) as i32, e.arg(4)); let n = if n < 0 { e.cstr(s).len() + 1 } else { n as usize }; for i in 0..n as u64 { let c = e.r8(s + i); e.w16(out + 2 * i, ctype(c as u32, ty as u32)); } t() },
        "LCMapStringW" => |e: &mut Emu| lcmap(e, 1), "LCMapStringEx" => |e: &mut Emu| lcmap(e, 1), "LCMapStringA" => |_e: &mut Emu| r(0),
        "CompareStringW" => |e: &mut Emu| cmpstr(e, 1), "CompareStringEx" => |e: &mut Emu| cmpstr(e, 1),
        "CompareStringOrdinal" => |e: &mut Emu| { let (a, an, b, bn, ic) = (e.arg(0), e.arg(1) as i32, e.arg(2), e.arg(3) as i32, e.arg(4)); let sa = if an < 0 { e.wstr(a) } else { e.wstr_n(a, an as usize) }; let sb = if bn < 0 { e.wstr(b) } else { e.wstr_n(b, bn as usize) }; r(ord3(&sa, &sb, ic != 0)) },
        "CompareStringA" => |e: &mut Emu| { let (fl, a, an, b, bn) = (e.arg(1), e.arg(2), e.arg(3) as i32, e.arg(4), e.arg(5) as i32); let sa = e.cstr(a); let sb = e.cstr(b); let sa: String = if an < 0 { sa } else { sa.chars().take(an as usize).collect() }; let sb: String = if bn < 0 { sb } else { sb.chars().take(bn as usize).collect() }; r(ord3(&sa, &sb, fl & 1 != 0)) },
        "GetLocaleInfoW" => |e: &mut Emu| locinfo(e, 1, 2, 3, true), "GetLocaleInfoEx" => |e: &mut Emu| locinfo(e, 1, 2, 3, true), "GetLocaleInfoA" => |e: &mut Emu| locinfo(e, 1, 2, 3, false),
        "GetUserDefaultLCID" => |_e: &mut Emu| r(0x409), "GetSystemDefaultLCID" => |_e: &mut Emu| r(0x409), "GetThreadLocale" => |_e: &mut Emu| r(0x409),
        "GetUserDefaultLangID" => |_e: &mut Emu| r(0x409), "GetSystemDefaultLangID" => |_e: &mut Emu| r(0x409), "GetUserDefaultUILanguage" => |_e: &mut Emu| r(0x409), "GetSystemDefaultUILanguage" => |_e: &mut Emu| r(0x409),
        "GetUserDefaultLocaleName" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); r(e.put_s(b, n, "en-US", true).map_or(0, |k| k + 1)) },
        "GetSystemDefaultLocaleName" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); r(e.put_s(b, n, "en-US", true).map_or(0, |k| k + 1)) },
        "LCIDToLocaleName" => |e: &mut Emu| { let (b, n) = (e.arg(1), e.arg(2)); if b == 0 { return r(6); } r(e.put_s(b, n, "en-US", true).map_or(0, |k| k + 1)) },
        // (flags, &count, multi-sz buffer, &cch): one language, en-US (ids when MUI_LANGUAGE_ID).
        "GetThreadPreferredUILanguages" => |e: &mut Emu| ui_langs(e), "GetUserPreferredUILanguages" => |e: &mut Emu| ui_langs(e),
        "GetSystemPreferredUILanguages" => |e: &mut Emu| ui_langs(e), "GetProcessPreferredUILanguages" => |e: &mut Emu| ui_langs(e),
        "SetThreadPreferredUILanguages" => |_e: &mut Emu| t(), "SetProcessPreferredUILanguages" => |_e: &mut Emu| t(),
        // FindNLSStringEx(locale, flags, src, cchSrc, value, cchValue, &cchFound, ...): index or -1.
        "FindNLSStringEx" => |e: &mut Emu| find_nls(e, 1), "FindNLSString" => |e: &mut Emu| find_nls(e, 1),
        "ResolveLocaleName" => |e: &mut Emu| { let (b, n) = (e.arg(1), e.arg(2)); r(e.put_s(b, n, "en-US", true).map_or(0, |k| k + 1)) },
        "LocaleNameToLCID" => |_e: &mut Emu| r(0x409), "IsValidLocale" => |_e: &mut Emu| t(), "IsValidLocaleName" => |_e: &mut Emu| t(),
        "EnumSystemLocalesW" => |_e: &mut Emu| t(), "EnumSystemLocalesEx" => |_e: &mut Emu| t(), "SetThreadLocale" => |_e: &mut Emu| t(),
        "GetUserGeoID" => |_e: &mut Emu| r(244), "GetKeyboardLayout" => |_e: &mut Emu| r(0x0409_0409),
        "GetKeyboardLayoutList" => |e: &mut Emu| { let (n, p) = (e.arg(0), e.arg(1)); if n > 0 && p != 0 { e.wp(p, 0x0409_0409); } r(1) },
        "lstrlenA" => |e: &mut Emu| { let s = e.s(0, false); r(s.len() as u64) }, "lstrlenW" => |e: &mut Emu| { let s = e.s(0, true); r(s.encode_utf16().count() as u64) },
        "lstrcpyA" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.s(1, false)); e.put_cstr(d, &s); r(d) }, "lstrcpyW" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.s(1, true)); e.put_wstr(d, &s); r(d) },
        "lstrcpynA" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(2)); let s: String = e.s(1, false).chars().take(n.saturating_sub(1) as usize).collect(); e.put_cstr(d, &s); r(d) },
        "lstrcpynW" => |e: &mut Emu| { let (d, n) = (e.arg(0), e.arg(2)); let s: String = e.s(1, true).chars().take(n.saturating_sub(1) as usize).collect(); e.put_wstr(d, &s); r(d) },
        "lstrcatA" => |e: &mut Emu| { let d = e.arg(0); let s = e.s(0, false) + &e.s(1, false); e.put_cstr(d, &s); r(d) }, "lstrcatW" => |e: &mut Emu| { let d = e.arg(0); let s = e.s(0, true) + &e.s(1, true); e.put_wstr(d, &s); r(d) },
        "lstrcmpA" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); r(ord3(&a, &b, false).wrapping_sub(2)) }, "lstrcmpW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); r(ord3(&a, &b, false).wrapping_sub(2)) },
        "lstrcmpiA" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); r(ord3(&a, &b, true).wrapping_sub(2)) }, "lstrcmpiW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); r(ord3(&a, &b, true).wrapping_sub(2)) },
        "RtlInitUnicodeString" => |e: &mut Emu| { let (us, s) = (e.arg(0), e.arg(1)); let n = if s == 0 { 0 } else { e.wstr(s).encode_utf16().count() as u16 * 2 }; e.w16(us, n); e.w16(us + 2, if s == 0 { 0 } else { n + 2 }); e.wp(us + e.ps(), s); r(0) },
        "RtlInitUnicodeStringEx" => |e: &mut Emu| { let (us, s) = (e.arg(0), e.arg(1)); let n = if s == 0 { 0 } else { e.wstr(s).encode_utf16().count() as u16 * 2 }; e.w16(us, n); e.w16(us + 2, if s == 0 { 0 } else { n + 2 }); e.wp(us + e.ps(), s); r(0) },
        "RtlInitAnsiString" => |e: &mut Emu| { let (us, s) = (e.arg(0), e.arg(1)); let n = if s == 0 { 0 } else { e.cstr(s).len() as u16 }; e.w16(us, n); e.w16(us + 2, if s == 0 { 0 } else { n + 1 }); e.wp(us + e.ps(), s); r(0) },
        "RtlInitString" => |e: &mut Emu| { let (us, s) = (e.arg(0), e.arg(1)); let n = if s == 0 { 0 } else { e.cstr(s).len() as u16 }; e.w16(us, n); e.w16(us + 2, if s == 0 { 0 } else { n + 1 }); e.wp(us + e.ps(), s); r(0) },
        "RtlFreeUnicodeString" => |_e: &mut Emu| r(0), "RtlFreeAnsiString" => |_e: &mut Emu| r(0),
        "RtlAnsiStringToUnicodeString" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.arg(1)); let n = e.r16(s) as usize; let b = e.rp(s + e.ps()); let st: String = e.read(b, n).unwrap_or_default().iter().map(|&c| c as char).collect(); e.set_ustr(d, &st); r(0) },
        "RtlUnicodeStringToAnsiString" => |e: &mut Emu| { let (d, s) = (e.arg(0), e.arg(1)); let st = e.ustr(s); let a = e.misc_cstr(&st); e.w16(d, st.len() as u16); e.w16(d + 2, st.len() as u16 + 1); e.wp(d + e.ps(), a); r(0) },
        "RtlCompareUnicodeString" => |e: &mut Emu| { let (a, b, ic) = (e.arg(0), e.arg(1), e.arg(2)); let (sa, sb) = (e.ustr(a), e.ustr(b)); r((ord3(&sa, &sb, ic != 0) as i64 - 2) as u64) },
        "RtlEqualUnicodeString" => |e: &mut Emu| { let (a, b, ic) = (e.arg(0), e.arg(1), e.arg(2)); let (sa, sb) = (e.ustr(a), e.ustr(b)); r((ord3(&sa, &sb, ic != 0) == 2) as u64) },
        "CharUpperA" => |e: &mut Emu| { let a = e.arg(0); if a < 0x10000 { return r((a as u8 as char).to_ascii_uppercase() as u64); } let s = e.cstr(a).to_uppercase(); e.put_cstr(a, &s); r(a) },
        "CharUpperW" => |e: &mut Emu| { let a = e.arg(0); if a < 0x10000 { return r(char::from_u32(a as u32).map_or(a, |c| c.to_ascii_uppercase() as u64)); } let s = e.wstr(a).to_uppercase(); e.put_wstr(a, &s); r(a) },
        "CharLowerA" => |e: &mut Emu| { let a = e.arg(0); if a < 0x10000 { return r((a as u8 as char).to_ascii_lowercase() as u64); } let s = e.cstr(a).to_lowercase(); e.put_cstr(a, &s); r(a) },
        "CharLowerW" => |e: &mut Emu| { let a = e.arg(0); if a < 0x10000 { return r(char::from_u32(a as u32).map_or(a, |c| c.to_ascii_lowercase() as u64)); } let s = e.wstr(a).to_lowercase(); e.put_wstr(a, &s); r(a) },
        "CharNextA" => |e: &mut Emu| { let a = e.arg(0); r(if e.r8(a) == 0 { a } else { a + 1 }) }, "CharNextW" => |e: &mut Emu| { let a = e.arg(0); r(if e.r16(a) == 0 { a } else { a + 2 }) },
        "IsCharAlphaW" => |e: &mut Emu| r(char::from_u32(e.arg(0) as u32).is_some_and(|c| c.is_alphabetic()) as u64),
        "IsCharAlphaNumericW" => |e: &mut Emu| r(char::from_u32(e.arg(0) as u32).is_some_and(|c| c.is_alphanumeric()) as u64),
        "wsprintfA" => |e: &mut Emu| { let (d, fm) = (e.arg(0), e.s(1, false)); let s = format(e, &fm, false, va_from(2)); e.put_cstr(d, &s); r(s.len() as u64) },
        "wsprintfW" => |e: &mut Emu| { let (d, fm) = (e.arg(0), e.s(1, true)); let s = format(e, &fm, true, va_from(2)); e.put_wstr(d, &s); r(s.encode_utf16().count() as u64) },
        "wvsprintfA" => |e: &mut Emu| { let (d, fm, va) = (e.arg(0), e.s(1, false), e.arg(2)); let s = format(e, &fm, false, va_list(va)); e.put_cstr(d, &s); r(s.len() as u64) },
        "wvsprintfW" => |e: &mut Emu| { let (d, fm, va) = (e.arg(0), e.s(1, true), e.arg(2)); let s = format(e, &fm, true, va_list(va)); e.put_wstr(d, &s); r(s.encode_utf16().count() as u64) },
    );
    // ---- environment / startup / console
    reg!(m;
        "GetCommandLineA" => |e: &mut Emu| r(e.cmdline_a), "GetCommandLineW" => |e: &mut Emu| r(e.cmdline_w),
        "GetEnvironmentStringsW" => |e: &mut Emu| r(e.env_w), "GetEnvironmentStrings" => |e: &mut Emu| r(e.env_a), "GetEnvironmentStringsA" => |e: &mut Emu| r(e.env_a),
        "FreeEnvironmentStringsW" => |_e: &mut Emu| t(), "FreeEnvironmentStringsA" => |_e: &mut Emu| t(),
        "GetEnvironmentVariableA" => |e: &mut Emu| getenv(e, false), "GetEnvironmentVariableW" => |e: &mut Emu| getenv(e, true),
        "SetEnvironmentVariableA" => |e: &mut Emu| setenv(e, false), "SetEnvironmentVariableW" => |e: &mut Emu| setenv(e, true),
        "ExpandEnvironmentStringsA" => |e: &mut Emu| expand(e, false), "ExpandEnvironmentStringsW" => |e: &mut Emu| expand(e, true),
        // PathCch* (HRESULT, wide strings)
        "PathCchCanonicalize" => |e: &mut Emu| { let (o, n, s) = (e.arg(0), e.arg(1), e.s(2, true)); pcc_out(e, o, n, &path_canon(&s)) },
        "PathCchCanonicalizeEx" => |e: &mut Emu| { let (o, n, s) = (e.arg(0), e.arg(1), e.s(2, true)); pcc_out(e, o, n, &path_canon(&s)) },
        "PathCchCombine" => |e: &mut Emu| { let (o, n, a, b) = (e.arg(0), e.arg(1), e.s(2, true), e.s(3, true)); pcc_out(e, o, n, &path_combine(&a, &b)) },
        "PathCchCombineEx" => |e: &mut Emu| { let (o, n, a, b) = (e.arg(0), e.arg(1), e.s(2, true), e.s(3, true)); pcc_out(e, o, n, &path_combine(&a, &b)) },
        "PathCchAppend" => |e: &mut Emu| { let (o, n, a, b) = (e.arg(0), e.arg(1), e.s(0, true), e.s(2, true)); pcc_out(e, o, n, &path_combine(&a, &b)) },
        "PathCchAppendEx" => |e: &mut Emu| { let (o, n, a, b) = (e.arg(0), e.arg(1), e.s(0, true), e.s(2, true)); pcc_out(e, o, n, &path_combine(&a, &b)) },
        "FormatMessageA" => |e: &mut Emu| format_message(e, false), "FormatMessageW" => |e: &mut Emu| format_message(e, true),
        "GetFileInformationByName" => |e: &mut Emu| { e.set_last_error(50); f() }, // ERROR_NOT_SUPPORTED: callers fall back to handle-based stat
        "PathCchSkipRoot" => |e: &mut Emu| { let (p, out) = (e.arg(0), e.arg(1)); let s = e.wstr(p); match root_len(&s) { 0 => r(0x8007_0057), k => { let off = s[..k].encode_utf16().count() as u64 * 2; e.wp(out, p + off); r(0) } } },
        "PathCchRemoveBackslash" => |e: &mut Emu| { let (p, n) = (e.arg(0), e.arg(1)); let s = e.wstr(p); if s.ends_with('\\') && s.len() > root_len(&s) { pcc_out(e, p, n, &s[..s.len() - 1]) } else { r(1) } },
        "PathCchRemoveFileSpec" => |e: &mut Emu| { let (p, n) = (e.arg(0), e.arg(1)); let s = e.wstr(p); let k = root_len(&s); match s[k..].rfind('\\') { Some(i) => pcc_out(e, p, n, &s[..k + i]), None if s.len() > k => pcc_out(e, p, n, &s[..k]), None => r(1) } },
        "GetStartupInfoA" => |e: &mut Emu| { let p = e.arg(0); let n = e.o(0x68, 0x44); e.write(p, &vec![0; n as usize]); e.w32(p, n as u32); r(0) },
        "GetStartupInfoW" => |e: &mut Emu| { let p = e.arg(0); let n = e.o(0x68, 0x44); e.write(p, &vec![0; n as usize]); e.w32(p, n as u32); r(0) },
        "GetStdHandle" => |e: &mut Emu| r(match e.arg(0) as u32 { 0xffff_fff6 => 0x10, 0xffff_fff5 => 0x14, 0xffff_fff4 => 0x18, _ => u64::MAX }),
        "SetStdHandle" => |_e: &mut Emu| t(), "GetConsoleMode" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 3); t() }, "SetConsoleMode" => |_e: &mut Emu| t(),
        "WriteConsoleA" => |e: &mut Emu| { let (b, n, out) = (e.arg(1), e.arg(2), e.arg(3)); let s = String::from_utf8_lossy(&e.read(b, n as usize).unwrap_or_default()).into_owned(); console(e, &s); if out != 0 { e.w32(out, n as u32); } t() },
        "WriteConsoleW" => |e: &mut Emu| { let (b, n, out) = (e.arg(1), e.arg(2), e.arg(3)); let s = e.wstr_n(b, n as usize); console(e, &s); if out != 0 { e.w32(out, n as u32); } t() },
        "GetConsoleWindow" => |_e: &mut Emu| r(0x10010), "AllocConsole" => |_e: &mut Emu| t(), "FreeConsole" => |_e: &mut Emu| t(), "AttachConsole" => |_e: &mut Emu| t(),
        "SetConsoleTitleA" => |e: &mut Emu| { let s = e.s(0, false); e.logln(&format!("  [console title] {s}")); t() },
        "SetConsoleTitleW" => |e: &mut Emu| { let s = e.s(0, true); e.logln(&format!("  [console title] {s}")); t() },
        "SetConsoleCtrlHandler" => |_e: &mut Emu| t(), "SetConsoleOutputCP" => |_e: &mut Emu| t(), "SetConsoleCP" => |_e: &mut Emu| t(), "SetConsoleTextAttribute" => |_e: &mut Emu| t(),
        "GetConsoleScreenBufferInfo" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); if h == 0x10 { e.set_last_error(6); return f(); } e.write(p, &[0; 22]); e.w16(p, 120); e.w16(p + 2, 30); e.w16(p + 14, 119); e.w16(p + 16, 29); e.w16(p + 18, 120); e.w16(p + 20, 30); t() },
        "SetConsoleCursorPosition" => |_e: &mut Emu| t(), "FillConsoleOutputCharacterA" => |_e: &mut Emu| t(), "FillConsoleOutputAttribute" => |_e: &mut Emu| t(),
        "SetConsoleScreenBufferSize" => |_e: &mut Emu| t(), "SetConsoleWindowInfo" => |_e: &mut Emu| t(), "GetConsoleTitleA" => |_e: &mut Emu| r(0), "GetConsoleTitleW" => |_e: &mut Emu| r(0),
        "SetCurrentConsoleFontEx" => |_e: &mut Emu| t(), "GetCurrentConsoleFontEx" => |_e: &mut Emu| t(), "SetConsoleCursorInfo" => |_e: &mut Emu| t(), "GetConsoleCursorInfo" => |_e: &mut Emu| t(),
        "ReadConsoleA" => |e: &mut Emu| { let (b, out) = (e.arg(1), e.arg(3)); e.write(b, b"1\r\n"); if out != 0 { e.w32(out, 3); } t() },
        "ReadConsoleW" => |e: &mut Emu| { let (b, out) = (e.arg(1), e.arg(3)); e.put_wstr(b, "1\r\n"); if out != 0 { e.w32(out, 3); } t() },
        "ReadConsoleInputA" => |_e: &mut Emu| f(), "ReadConsoleInputW" => |_e: &mut Emu| f(), "GetNumberOfConsoleInputEvents" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); if h != 0x10 { e.set_last_error(6); return f(); } e.w32(p, 0); t() },
        "FlushConsoleInputBuffer" => |_e: &mut Emu| t(), "PeekConsoleInputA" => |e: &mut Emu| { let p = e.arg(3); e.w32(p, 0); t() }, "PeekConsoleInputW" => |e: &mut Emu| { let p = e.arg(3); e.w32(p, 0); t() },
        "OutputDebugStringA" => |e: &mut Emu| { let s = e.s(0, false); e.logln(&format!("  [debug] {s}")); r(0) },
        "OutputDebugStringW" => |e: &mut Emu| { let s = e.s(0, true); e.logln(&format!("  [debug] {s}")); r(0) },
    );
    // ---- exceptions / unwinding
    reg!(m;
        "RaiseException" => |e: &mut Emu| { let (code, fl, n, p) = (e.arg(0) as u32, e.arg(1) as u32, e.arg(2), e.arg(3)); let params: Vec<u64> = (0..n.min(15)).map(|i| e.rp(p + e.ps() * i)).collect(); if code == 0xe06d_7363 { log_cxx_throw(e, &params); } let c = Ctx::caller(e); let at = c.rip; seh::dispatch(e, code, fl, at, &params, Some(c)); R::Jump },
        "RtlRaiseException" => |e: &mut Emu| { let rec = e.arg(0); let d = e.read(rec, 0x98).unwrap_or(vec![0; 0x98]); let c = Ctx::caller(e); seh::dispatch_record(e, c, move |e, a| { e.write(a, &d); }); R::Jump },
        "RtlUnwindEx" => |e: &mut Emu| { seh::unwind_ex(e); R::Jump },
        "RtlUnwind" => |e: &mut Emu| { if e.x86 { seh::unwind32(e); return R::Jump; } let (a, b, c) = (e.arg(0), e.arg(1), e.arg(2)); let d = e.arg(3); let sp = e.g(RSP); e.w64(sp + 0x28, 0); e.sg(R9, d); e.sg(R8, c); e.sg(RDX, b); e.sg(RCX, a); seh::unwind_ex(e); R::Jump },
        "RtlCaptureContext" => |e: &mut Emu| { let p = e.arg(0); let c = Ctx::caller(e); c.store(e, p); r(0) },
        "RtlCaptureContext2" => |e: &mut Emu| { let p = e.arg(0); let c = Ctx::caller(e); c.store(e, p); r(0) },
        "RtlRestoreContext" => |e: &mut Emu| { let p = e.arg(0); restore_ctx(e, p) },
        "NtContinue" => |e: &mut Emu| { let p = e.arg(0); restore_ctx(e, p) },
        "NtContinueEx" => |e: &mut Emu| { let p = e.arg(0); restore_ctx(e, p) },
        "RtlLookupFunctionEntry" => |e: &mut Emu| { let (pc, pb) = (e.arg(0), e.arg(1)); match seh::lookup(e, pc) { Some((b, f_)) => { e.w64(pb, b); r(f_) } None => { e.w64(pb, 0); r(0) } } },
        "RtlVirtualUnwind" => |e: &mut Emu| {
            let (ty, base, pc, fe, ctxp, hd, est, ptrs) = (e.arg(0) as u32, e.arg(1), e.arg(2), e.arg(3), e.arg(4), e.arg(5), e.arg(6), e.arg(7));
            let mut c = Ctx::load(e, ctxp);
            let (h, d, es) = seh::virtual_unwind_p(e, ty, base, pc, fe, &mut c, ptrs);
            c.store(e, ctxp); if hd != 0 { e.w64(hd, d); } if est != 0 { e.w64(est, es); } r(h)
        },
        "RtlAddFunctionTable" => |e: &mut Emu| { let (t_, n, b) = (e.arg(0), e.arg(1), e.arg(2)); e.dyn_tables.push((b, t_, n)); t() },
        // Dynamic unwind data (JIT code heaps): a callback per address range, or a growable table.
        "RtlInstallFunctionTableCallback" => |e: &mut Emu| { let (id, b, n, cb, ctx) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); e.fn_callbacks.push((id, b, n, cb, ctx)); t() },
        "RtlDeleteFunctionTable" => |e: &mut Emu| { let id = e.arg(0); e.fn_callbacks.retain(|c| c.0 != id); e.dyn_tables.retain(|t_| t_.1 != id); t() },
        "RtlAddGrowableFunctionTable" => |e: &mut Emu| { let (h, t_, n, b) = (e.arg(0), e.arg(1), e.arg(2), e.arg(4)); e.dyn_tables.push((b, t_, n)); if h != 0 { e.wp(h, t_); } r(0) },
        "RtlGrowFunctionTable" => |e: &mut Emu| { let (h, n) = (e.arg(0), e.arg(1)); if let Some(t_) = e.dyn_tables.iter_mut().find(|t_| t_.1 == h) { t_.2 = n; } r(0) },
        "RtlDeleteGrowableFunctionTable" => |e: &mut Emu| { let h = e.arg(0); e.dyn_tables.retain(|t_| t_.1 != h); r(0) },
        "RtlCaptureStackBackTrace" => |_e: &mut Emu| r(0), "CaptureStackBackTrace" => |_e: &mut Emu| r(0), "RtlWalkFrameChain" => |_e: &mut Emu| r(0),
        "AddVectoredExceptionHandler" => |e: &mut Emu| { let (first, h) = (e.arg(0), e.arg(1)); if first != 0 { e.veh.insert(0, h); } else { e.veh.push(h); } r(h) },
        "RtlAddVectoredExceptionHandler" => |e: &mut Emu| { let (first, h) = (e.arg(0), e.arg(1)); if first != 0 { e.veh.insert(0, h); } else { e.veh.push(h); } r(h) },
        "RemoveVectoredExceptionHandler" => |e: &mut Emu| { let h = e.arg(0); e.veh.retain(|&x| x != h); t() },
        "RtlRemoveVectoredExceptionHandler" => |e: &mut Emu| { let h = e.arg(0); e.veh.retain(|&x| x != h); t() },
        "AddVectoredContinueHandler" => |e: &mut Emu| r(e.arg(1)), "RemoveVectoredContinueHandler" => |_e: &mut Emu| t(),
        "SetUnhandledExceptionFilter" => |e: &mut Emu| { let old = e.unhandled_filter; e.unhandled_filter = e.arg(0); r(old) },
        "UnhandledExceptionFilter" => |_e: &mut Emu| r(1),
        "EncodePointer" => |e: &mut Emu| r(e.arg(0)), "DecodePointer" => |e: &mut Emu| r(e.arg(0)), "RtlEncodePointer" => |e: &mut Emu| r(e.arg(0)), "RtlDecodePointer" => |e: &mut Emu| r(e.arg(0)),
        "EncodeSystemPointer" => |e: &mut Emu| r(e.arg(0)), "DecodeSystemPointer" => |e: &mut Emu| r(e.arg(0)), "RtlEncodeSystemPointer" => |e: &mut Emu| r(e.arg(0)),
        "IsDebuggerPresent" => |_e: &mut Emu| r(0),
        "CheckRemoteDebuggerPresent" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); t() },
        "DebugBreak" => |e: &mut Emu| { let c = Ctx::caller(e); let at = c.rip; seh::dispatch(e, 0x8000_0003, 0, at, &[0], Some(c)); R::Jump },
        "IsProcessorFeaturePresent" => |e: &mut Emu| r(matches!(e.arg(0), 1 | 2 | 3 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 17 | 20 | 23 | 36) as u64),
        "RtlIsProcessorFeaturePresent" => |e: &mut Emu| r(matches!(e.arg(0), 1 | 2 | 3 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 17 | 20 | 23 | 36) as u64),
        "FatalAppExitA" => |e: &mut Emu| { let s = e.s(1, false); e.note(format!("FatalAppExit: {s}")); e.exit_code = Some(0xC000_0409); R::Jump },
        "FatalAppExitW" => |e: &mut Emu| { let s = e.s(1, true); e.note(format!("FatalAppExit: {s}")); e.exit_code = Some(0xC000_0409); R::Jump },
        "RtlFailFast" => |e: &mut Emu| { e.exit_code = Some(0xC000_0409); R::Jump },
        "RtlGetCurrentPeb" => |_e: &mut Emu| r(PEB), "NtCurrentTeb" => |e: &mut Emu| r(e.teb()),
        "RtlGetNtGlobalFlags" => |_e: &mut Emu| r(0),
        "AppPolicyGetProcessTerminationMethod" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); r(0) },
        "AppPolicyGetThreadInitializationType" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); r(0) },
        "AppPolicyGetShowDeveloperDiagnostic" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); r(0) },
        "AppPolicyGetWindowingModel" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); r(0) },
        "GetApplicationUserModelId" => |_e: &mut Emu| r(15703), "GetCurrentPackageId" => |_e: &mut Emu| r(15700), "GetCurrentPackageFullName" => |_e: &mut Emu| r(15700),
        "GetSystemFirmwareTable" => |_e: &mut Emu| r(0), "EnumSystemFirmwareTables" => |_e: &mut Emu| r(0),
        "GetProcessWorkingSetSize" => |e: &mut Emu| { let (a, b) = (e.arg(1), e.arg(2)); e.wp(a, 0x32000); e.wp(b, 0x1580000); t() },
        "SetProcessWorkingSetSize" => |_e: &mut Emu| t(), "K32EmptyWorkingSet" => |_e: &mut Emu| t(),
        "K32GetProcessMemoryInfo" => |e: &mut Emu| { let p = e.arg(1); let n = e.o(72, 40); e.write(p, &vec![0; n as usize]); e.w32(p, n as u32); let ws = p + e.o(16, 12); e.wp(ws, 0x2000000); t() },
        "GetProcessIoCounters" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 48]); t() },
        "GetProcessHandleCount" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 120); t() },
        "SetSearchPathMode" => |_e: &mut Emu| t(), "GetProcessVersion" => |_e: &mut Emu| r(0xa0000), "GetGuiResources" => |_e: &mut Emu| r(10),
        "RtlGetVersion" => |e: &mut Emu| { let p = e.arg(0); let b = e.r32(KUSER + 0x260); e.w32(p + 4, 10); e.w32(p + 8, 0); e.w32(p + 12, b); e.w32(p + 16, 2); r(0) },
        "RtlGetNtVersionNumbers" => |e: &mut Emu| { let (a, b, c) = (e.arg(0), e.arg(1), e.arg(2)); let bn = e.r32(KUSER + 0x260); if a != 0 { e.w32(a, 10); } if b != 0 { e.w32(b, 0); } if c != 0 { e.w32(c, 0xf000_0000 | bn); } r(0) },
        "GetVersion" => |e: &mut Emu| { let b = e.r32(KUSER + 0x260) as u64; r((b << 16) | 10) },
        "GetVersionExA" => |e: &mut Emu| { let p = e.arg(0); let b = e.r32(KUSER + 0x260); e.w32(p + 4, 10); e.w32(p + 8, 0); e.w32(p + 12, b); e.w32(p + 16, 2); t() },
        "GetVersionExW" => |e: &mut Emu| { let p = e.arg(0); let b = e.r32(KUSER + 0x260); e.w32(p + 4, 10); e.w32(p + 8, 0); e.w32(p + 12, b); e.w32(p + 16, 2); t() },
        "VerifyVersionInfoA" => |_e: &mut Emu| t(), "VerifyVersionInfoW" => |_e: &mut Emu| t(), "VerSetConditionMask" => |e: &mut Emu| r(if e.x86 { e.arg(0) | e.arg(1) << 32 } else { e.arg(0) }),
        "RtlVerifyVersionInfo" => |_e: &mut Emu| r(0), "IsWindows10OrGreater" => |_e: &mut Emu| t(),
        "GetProductInfo" => |e: &mut Emu| { let p = e.arg(4); e.w32(p, 0x30); t() },
        "GetSystemInfo" => |e: &mut Emu| { let p = e.arg(0); sysinfo(e, p, false); r(0) }, "GetNativeSystemInfo" => |e: &mut Emu| { let p = e.arg(0); sysinfo(e, p, true); r(0) },
        "GlobalMemoryStatusEx" => |e: &mut Emu| { let p = e.arg(0); e.w32(p + 4, 35); e.w64(p + 8, 16 << 30); e.w64(p + 16, 10 << 30); e.w64(p + 24, 24 << 30); e.w64(p + 32, 18 << 30); e.w64(p + 40, 128 << 40); e.w64(p + 48, 127 << 40); e.w64(p + 56, 0); t() },
        "GlobalMemoryStatus" => |e: &mut Emu| { let p = e.arg(0); e.w32(p + 4, 35); let ps = e.ps(); let cap = if e.x86 { 0x7fff_ffff } else { u64::MAX }; e.wp(p + 8, (16u64 << 30).min(cap)); e.wp(p + 8 + ps, (10u64 << 30).min(cap)); t() },
        "GetPhysicallyInstalledSystemMemory" => |e: &mut Emu| { let p = e.arg(0); e.w64(p, 16 << 20); t() },
        "GetLogicalProcessorInformation" => |e: &mut Emu| { let p = e.arg(1); let n = e.r32(p); let sz = e.o(32, 24) as u32; e.w32(p, sz); if n < sz { e.set_last_error(ERROR_INSUFFICIENT_BUFFER); return f(); } let b = e.arg(0); e.write(b, &vec![0; sz as usize]); e.wp(b, 0xf); t() },
        "GetLogicalProcessorInformationEx" => |e: &mut Emu| { let p = e.arg(2); e.w32(p, 0); e.set_last_error(ERROR_INSUFFICIENT_BUFFER); f() },
        "GetNumaHighestNodeNumber" => |e: &mut Emu| { let p = e.arg(0); e.w32(p, 0); t() },
    );
    let _ = (ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_NO_MORE_ITEMS, ERROR_ALREADY_EXISTS);
}

// ---------------------------------------------------------------- helpers

pub fn is_self(h: u64) -> bool { h == u64::MAX || h == 0xffff_ffff || h == 0 }

fn realloc(e: &mut Emu, p: u64, n: u64, zero: bool) -> u64 {
    if p == 0 { return e.heap_alloc(n, zero); }
    let old = e.heap_sizes.get(&p).copied().unwrap_or(0);
    if (n + 15) & !15 == (old + 15) & !15 && old != 0 { e.heap_sizes.insert(p, n); return p; }
    let q = if e.xheap_blocks.contains(&p) { let h = *e.exec_heaps.iter().next().unwrap_or(&0); e.heap_alloc_in(h, n, zero) } else { e.heap_alloc(n, zero) };
    let d = e.read(p, old.min(n) as usize).unwrap_or_default();
    e.write(q, &d);
    e.heap_free(p);
    q
}

fn valloc(e: &mut Emu, a: u64, n: u64, ty: u32, prot: u32, tag: &str) -> u64 {
    if n == 0 { return 0; }
    if a != 0 {
        if let Some((b, s, _)) = e.region_of(a) {
            if a + n <= b + s { e.protect(a & !0xfff, ((a & 0xfff) + n + 0xfff) & !0xfff, prot_to_perm(prot)); return a & !0xfff; }
        }
        let base = a & !0xffff;
        let size = ((a + n + 0xfff) & !0xfff) - base;
        if e.find_free(size, base, 0x1000) == base && e.map(base, size, prot, tag) { return if ty & 0x2000 != 0 && ty & 0x1000 == 0 { base } else { a & !0xfff }; }
        if ty & 0x1000 != 0 && ty & 0x2000 == 0 { return 0; }
    }
    let r = e.alloc(n, prot, tag);
    if prot & 0xf0 != 0 { e.logln(&format!("  [executable allocation {r:#x} size {n:#x} prot {prot:#x}]")); }
    r
}

/// MEM_RELEASE unmaps; MEM_DECOMMIT zeroes the pages, so a later commit sees fresh zero pages as
/// on Windows (garbage collectors rely on it).
fn vfree(e: &mut Emu, a: u64, n: u64, ty: u32) {
    if ty & 0x8000 != 0 { e.unmap(a); return; }
    if ty & 0x4000 == 0 { return; }
    let Some((b, s, _)) = e.region_of(a) else { return };
    let start = a & !0xfff;
    let end = if n == 0 { b + s } else { ((a + n + 0xfff) & !0xfff).min(b + s) };
    let z = vec![0u8; 0x10_0000];
    let mut p = start;
    while p < end { let k = (end - p).min(z.len() as u64); e.write(p, &z[..k as usize]); p += k; }
}
fn vprotect(e: &mut Emu, a: u64, n: u64, prot: u32) -> u32 {
    let Some((b, s, old)) = e.region_of(a) else { return 4 };
    let (pa, pn) = (a & !0xfff, ((a & 0xfff) + n.max(1) + 0xfff) & !0xfff);
    e.protect(pa, pn.min(b + s - pa), prot_to_perm(prot));
    if pa == b && pn >= s { if let Some(r) = e.regions.get_mut(&b) { r.1 = prot; } }
    old
}

fn vquery(e: &mut Emu, a: u64, buf: u64) -> u64 {
    let (base, size, prot, state, ty) = match e.region_of(a) {
        Some((b, s, p)) => {
            let img = e.module_at(a).is_some();
            (a & !0xfff, b + s - (a & !0xfff), p, 0x1000u32, if img { 0x100_0000u32 } else { 0x20000 })
        }
        None => {
            let next = e.regions.range(a..).next().map_or(if e.x86 { 0x7fff_0000 } else { 0x7fff_ffff_0000 }, |(&b, _)| b);
            (a & !0xfff, next - (a & !0xfff), 1, 0x10000, 0)
        }
    };
    let alloc_base = e.region_of(a).map_or(0, |(b, _, _)| b);
    let size = if e.x86 { size.min(0x8000_0000u64.saturating_sub(base)) } else { size };
    // MEMORY_BASIC_INFORMATION: x64 48 bytes, x86 28.
    let ps = e.ps();
    let (q, f_) = (2 * ps + 4 + if e.x86 { 0 } else { 4 }, if e.x86 { 4 } else { 8 });
    e.wp(buf, base); e.wp(buf + ps, alloc_base); e.w32(buf + 2 * ps, prot); e.wp(buf + q, size);
    e.w32(buf + q + f_, state); e.w32(buf + q + f_ + 4, if state == 0x10000 { 0 } else { prot }); e.w32(buf + q + f_ + 8, ty);
    if e.x86 { 28 } else { 48 }
}

fn remote_note(e: &mut Emu, h: u64, what: &str) {
    if !is_self(h) { let pid = match e.handles.get(&h) { Some(Obj::Process(p)) => *p, _ => 0 }; e.note(format!("{what} in remote process pid {pid} ({})", crate::api::sys::proc_name(pid))); }
}

fn dump_remote(e: &mut Emu, h: u64, a: u64, data: &[u8]) {
    let pid = match e.handles.get(&h) { Some(Obj::Process(p)) => *p, _ => 0 };
    let name = format!("{}/files/remote_pid{pid}_{a:x}.bin", e.out_dir);
    let _ = std::fs::write(&name, data);
    let mz = data.starts_with(b"MZ");
    e.note(format!("WriteProcessMemory -> pid {pid} ({}) addr {a:#x} {} bytes{} saved {name}", crate::api::sys::proc_name(pid), data.len(), if mz { " [PE image!]" } else { "" }));
}

fn remote_thread(e: &mut Emu, h: u64, start: u64, p: u64) -> R {
    let pid = match e.handles.get(&h) { Some(Obj::Process(p)) => *p, _ => 0 };
    e.note(format!("remote thread in pid {pid} ({}) start {start:#x} param {p:#x} (injection)", crate::api::sys::proc_name(pid)));
    r(e.new_handle(Obj::Other("remote thread".into())))
}

/// Resume at a CONTEXT. During an exception dispatch this abandons the handler frames (the host
/// calls into them unwind back to the dispatch), as RtlUnwindEx does.
fn restore_ctx(e: &mut Emu, p: u64) -> R {
    let c = Ctx::load(e, p);
    c.apply(e);
    e.abort_to = e.dispatch_depths.last().copied();
    R::Jump
}
fn create_thread(e: &mut Emu, start: u64, p: u64, suspended: bool, tidp: u64) -> u64 {
    let i = e.new_thread(start, p, suspended);
    let tid = e.threads[i].tid;
    if tidp != 0 { e.w32(tidp, tid); }
    let what = e.describe(start);
    e.logln(&format!("  [thread {tid:#x} created at {what} param {p:#x}{}]", if suspended { " suspended" } else { "" }));
    e.new_handle(Obj::Thread(i))
}

fn thread_ctx(e: &mut Emu, _h: u64, c: u64) {
    let ctx = Ctx::caller(e);
    ctx.store(e, c);
    // No hardware breakpoints: Dr0-3, Dr6, Dr7.
    if e.x86 { for o in [4u64, 8, 0xc, 0x10, 0x14, 0x18] { e.w32(c + o, 0); } } else { for o in [0x48u64, 0x50, 0x58, 0x60, 0x68, 0x70] { e.w64(c + o, 0); } }
}

fn getmod(e: &mut Emu, n: &str, null: bool) -> R {
    if null { return r(e.modules[e.exe].base); }
    let c = e.canon(n);
    let exe_name = e.modules[e.exe].name.clone();
    if c == exe_name || n.eq_ignore_ascii_case(&e.exe_path) { return r(e.modules[e.exe].base); }
    match e.by_name.get(&c) { Some(&i) => r(e.modules[i].base), None => { e.set_last_error(ERROR_MOD_NOT_FOUND); f() } }
}

fn modex(e: &mut Emu, w: bool) -> R {
    let (fl, a, out) = (e.arg(0), e.arg(1), e.arg(2));
    let b = if fl & 4 != 0 { e.module_at(a).map(|i| e.modules[i].base) }
        else if a == 0 { Some(e.modules[e.exe].base) }
        else { let n = e.sa(a, w); match getmod(e, &n, false) { R::Ret(0) => None, R::Ret(b) => Some(b), _ => None } };
    e.wp(out, b.unwrap_or(0));
    r(b.is_some() as u64)
}

fn add_dll_dir(e: &mut Emu, d: &str) {
    let d = crate::api::sys::norm_path(d.trim_end_matches(['\\', '/']));
    if !d.is_empty() && !e.dll_dirs.contains(&d) { e.dll_dirs.push(d); }
}
fn setenv(e: &mut Emu, w: bool) -> R {
    let k = e.s(0, w);
    let v = if e.arg(1) == 0 { None } else { Some(e.s(1, w)) };
    if k.is_empty() { return f(); }
    e.env_set(&k, v);
    t()
}
fn loadlib(e: &mut Emu, n: &str) -> R {
    if n.is_empty() { return f(); }
    if let R::Ret(b) = getmod(e, n, false) { if b != 0 { return r(b); } }
    // Full path: its directory joins the search path (LOAD_WITH_ALTERED_SEARCH_PATH-like) for its imports.
    if let Some((d, _)) = n.rsplit_once(['\\', '/']) { add_dll_dir(e, d); }
    let before = e.init_order.len();
    match e.load_dll(n) {
        Some(i) => {
            e.logln(&format!("  [loaded {} at {:#x}{}]", e.modules[i].name, e.modules[i].base, if e.modules[i].real { " (emulated code)" } else { "" }));
            let new: Vec<usize> = e.init_order[before..].to_vec();
            crate::init_modules(e, &new);
            r(e.modules[i].base)
        }
        None => { e.logln(&format!("  [LoadLibrary failed: {n}]")); e.set_last_error(ERROR_MOD_NOT_FOUND); f() }
    }
}

fn getproc(e: &mut Emu, h: u64, p: u64) -> R {
    let h = if h == 0 { e.modules[e.exe].base } else { h };
    let Some(mi) = e.module_by_base(h) else { e.set_last_error(ERROR_INVALID_HANDLE); return f() };
    let (res, name) = if p < 0x10000 { (e.export_ord(mi, p as u32, 0), format!("#{p}")) } else { let n = e.cstr(p); (e.export_addr(mi, &n, 0), n) };
    match res {
        Some(a) => r(a),
        None => { e.logln(&format!("  [GetProcAddress {}!{name} not found]", e.modules[mi].name)); e.set_last_error(ERROR_PROC_NOT_FOUND); f() }
    }
}

/// Image path of a (fake) foreign process handle.
fn foreign_image(e: &mut Emu, p: u64, b: u64, n: u64, w: bool) -> R {
    let Some(Obj::Process(pid)) = e.handles.get(&p) else { e.set_last_error(ERROR_INVALID_HANDLE); return f() };
    let path = crate::api::sys::proc_path(*pid);
    r(e.put_s(b, n, &path, w).unwrap_or(0))
}

fn modname(e: &mut Emu, h: u64, b: u64, n: u64, w: bool) -> R {
    let i = if h == 0 { Some(e.exe) } else { e.module_by_base(h) };
    let Some(i) = i else { e.set_last_error(ERROR_MOD_NOT_FOUND); return f() };
    let p = e.modules[i].path.clone();
    match e.put_s(b, n, &p, w) { Some(k) => r(k), None => { if n > 0 { let s: String = p.chars().take(n as usize - 1).collect(); e.put_s(b, n, &s, w); } e.set_last_error(ERROR_INSUFFICIENT_BUFFER); r(n) } }
}
fn basename(e: &mut Emu, h: u64, b: u64, n: u64, w: bool) -> R {
    let i = if h == 0 { Some(e.exe) } else { e.module_by_base(h) };
    let Some(i) = i else { return f() };
    let p = e.modules[i].path.rsplit('\\').next().unwrap_or("").to_string();
    r(e.put_s(b, n, &p, w).unwrap_or(0))
}

fn sleep(e: &mut Emu, ms: u64) -> R {
    let ms = ms.min(0xffff_ffff);
    if ms > 0 { e.logln(&format!("  [sleep {ms} ms skipped]")); }
    e.clock_ms += ms;
    if e.can_yield() {
        let s = e.cur_stub; e.api_return(0, s);
        e.schedule();
        return R::Jump;
    }
    r(0)
}

fn signaled(e: &mut Emu, h: u64) -> bool {
    match e.handles.get(&h) {
        Some(Obj::Thread(i)) => matches!(e.threads[*i].state, TState::Done(_)),
        Some(Obj::Event { set, .. }) => *set,
        _ => true,
    }
}

fn wait(e: &mut Emu, hs: &[u64], ms: u32, all: bool) -> R {
    let st: Vec<bool> = hs.iter().map(|&h| signaled(e, h)).collect();
    let ok = if all { st.iter().all(|&x| x) } else { st.iter().any(|&x| x) };
    if ok {
        for &h in hs { if let Some(Obj::Event { set, manual: false, .. }) = e.handles.get_mut(&h) { *set = false; } }
        return r(if all { 0 } else { st.iter().position(|&x| x).unwrap() as u64 });
    }
    if ms != 0 && e.can_yield() { return R::Yield; }
    if ms != 0 && ms != u32::MAX { e.clock_ms += ms as u64; }
    if ms == u32::MAX {
        // Deadlock in a single runnable thread: pretend the object fired so analysis continues.
        for &h in hs { if let Some(Obj::Event { set, .. }) = e.handles.get_mut(&h) { *set = true; } }
        e.logln("  [wait would block forever; forcing signaled]");
        return r(0);
    }
    r(0x102)
}

/// RTL_CRITICAL_SECTION (OwningThread, RecursionCount) offsets: x64 40 bytes, x86 24.
fn cs_fields(e: &Emu) -> (u64, u64) { if e.x86 { (0xc, 8) } else { (0x10, 0xc) } }
fn init_cs(e: &mut Emu, c: u64) { init_cs_ex(e, c, false) }
/// RTL_CRITICAL_SECTION: DebugInfo points to an RTL_CRITICAL_SECTION_DEBUG {Type, CreatorBackTraceIndex,
/// CriticalSection, ProcessLocksList, ...} unless CRITICAL_SECTION_NO_DEBUG_INFO asked for -1.
fn init_cs_ex(e: &mut Emu, c: u64, nodebug: bool) {
    let ps = e.ps();
    e.write(c, &vec![0; (8 + 4 * ps) as usize]); // x64 40 bytes, x86 24: never past the struct
    e.w32(c + ps, u32::MAX);
    if nodebug { e.wp(c, u64::MAX); return; }
    let d = e.heap_alloc(4 * ps + 16, true);
    e.wp(d + ps, c);
    let l = d + 2 * ps;
    e.wp(l, l); e.wp(l + ps, l);
    e.wp(c, d);
}
fn enter_cs(e: &mut Emu, block: bool) -> R {
    let c = e.arg(0);
    let (ow, rc) = cs_fields(e);
    let (owner, rec) = (e.rp(c + ow), e.r32(c + rc));
    let me = e.tid() as u64;
    if owner == 0 || owner == me || rec == 0 {
        e.wp(c + ow, me); e.w32(c + rc, if owner == me { rec + 1 } else { 1 });
        return r(1);
    }
    if !block { return r(0); }
    if e.can_yield() { return R::Yield; }
    e.wp(c + ow, me); e.w32(c + rc, 1);
    r(1)
}
fn leave_cs(e: &mut Emu) {
    let c = e.arg(0);
    let (ow, rc) = cs_fields(e);
    let rec = e.r32(c + rc);
    if rec <= 1 { e.w32(c + rc, 0); e.wp(c + ow, 0); } else { e.w32(c + rc, rec - 1); }
}
fn srw(e: &mut Emu, excl: bool, block: bool) -> R {
    let p = e.arg(0);
    let v = e.rp(p);
    let free = if excl { v == 0 } else { v & 1 == 0 };
    if free { e.wp(p, if excl { 1 } else { v + 0x10 }); return r(1); }
    if !block { return r(0); }
    if e.can_yield() { return R::Yield; }
    e.wp(p, if excl { 1 } else { v + 0x10 });
    r(1)
}
fn process_heap(e: &mut Emu) -> u64 { let p = e.peb(0x30, 0x18); e.rp(p) }
/// SLIST_HEADER: x64 {Depth:16 | Sequence ..., Next at +8} (16 bytes); x86 {Next, Depth:16, Sequence:16} (8 bytes).
fn slist_at(e: &mut Emu, h: u64) -> (u64, u16) { if e.x86 { (e.r32(h) as u64, e.r16(h + 4)) } else { (e.r64(h + 8), e.r16(h)) } }
fn slist_set(e: &mut Emu, h: u64, top: u64, d: u16) { if e.x86 { e.w32(h, top as u32); e.w16(h + 4, d); } else { e.w64(h + 8, top); e.w16(h, d); } }
fn slist_init(e: &mut Emu, h: u64) { let n = 2 * e.ps(); e.write(h, &vec![0; n as usize]); }
fn slist_push(e: &mut Emu, h: u64, it: u64) -> u64 { let (old, d) = slist_at(e, h); e.wp(it, old); slist_set(e, h, it, d + 1); old }
fn slist_pop(e: &mut Emu, h: u64) -> u64 { let (top, d) = slist_at(e, h); if top != 0 { let n = e.rp(top); slist_set(e, h, n, d.saturating_sub(1)); } top }
fn cond_wait(e: &mut Emu, srwl: bool) -> R {
    let (lock, ms) = (e.arg(1), e.arg(2) as u32);
    if e.can_yield() && ms != 0 {
        // Release the lock, let others run; reacquire when we come back.
        if srwl { e.wp(lock, 0) } else { let (ow, rc) = cs_fields(e); e.wp(lock + ow, 0); e.w32(lock + rc, 0); }
        let s = e.cur_stub; e.api_return(1, s);
        e.schedule();
        return R::Jump;
    }
    e.set_last_error(1460);
    r(0)
}

fn event(e: &mut Emu, manual: bool, set: bool, name: String) -> u64 {
    if !name.is_empty() {
        let existing = e.handles.iter().find(|(_, o)| matches!(o, Obj::Event { name: n, .. } if *n == name)).map(|(h, _)| *h);
        if let Some(h) = existing { e.set_last_error(183); return h; }
    }
    e.set_last_error(0);
    e.new_handle(Obj::Event { set, manual, name })
}
fn mutex(e: &mut Emu, name: String) -> R {
    if !name.is_empty() { e.ioc("mutex", name.clone()); }
    e.set_last_error(0);
    r(e.new_handle(Obj::Mutex { name }))
}
fn open_named(e: &mut Emu, name: String) -> R {
    let h = e.handles.iter().find(|(_, o)| matches!(o, Obj::Event { name: n, .. } | Obj::Mutex { name: n } if *n == name)).map(|(h, _)| *h);
    match h { Some(h) => r(h), None => { e.set_last_error(2); f() } }
}

/// TEB TlsSlots[64] and TlsExpansionSlots: x64 0x1480 / 0x1780, x86 0xe10 / 0xf94.
fn tls_offs(e: &Emu) -> (u64, u64) { if e.x86 { (0xe10, 0xf94) } else { (0x1480, 0x1780) } }
fn tls_get(e: &mut Emu, i: u64) -> u64 { let t_ = e.teb(); let (sl, ex) = tls_offs(e); let ps = e.ps(); if i < 64 { e.rp(t_ + sl + ps * i) } else { let x = e.rp(t_ + ex); if x == 0 { 0 } else { e.rp(x + ps * (i - 64)) } } }
fn tls_set(e: &mut Emu, i: u64, v: u64) {
    let t_ = e.teb();
    let (sl, ex) = tls_offs(e);
    let ps = e.ps();
    if i < 64 { e.wp(t_ + sl + ps * i, v); return; }
    let mut x = e.rp(t_ + ex);
    if x == 0 { x = e.heap_alloc(1024 * ps, true); e.wp(t_ + ex, x); }
    e.wp(x + ps * (i - 64), v);
}

fn systime(e: &mut Emu, p: u64, ft: u64) {
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let ms = (ft / 10_000 % 1000) as u16;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = civil(days);
    let dow = ((days + 4).rem_euclid(7)) as u16;
    for (i, v) in [y as u16, mo as u16, dow, d as u16, (rem / 3600) as u16, (rem / 60 % 60) as u16, (rem % 60) as u16, ms].iter().enumerate() { e.w16(p + 2 * i as u64, *v); }
}
fn from_systime(e: &mut Emu, p: u64) -> u64 {
    let g: Vec<i64> = (0..8).map(|i| e.r16(p + 2 * i) as i64).collect();
    let (y, m, d) = (g[0], g[1], g[3]);
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    let secs = days * 86400 + g[4] * 3600 + g[5] * 60 + g[6] + 11_644_473_600;
    (secs as u64) * 10_000_000 + g[7] as u64 * 10_000
}
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

fn decode_mb(cp: u32, b: &[u8]) -> Vec<u16> {
    if cp == 65001 { String::from_utf8_lossy(b).encode_utf16().collect() } else { b.iter().map(|&c| c as u16).collect() }
}
fn encode_mb(cp: u32, w: &[u16]) -> Vec<u8> {
    if cp == 65001 { String::from_utf16_lossy(w).into_bytes() } else { w.iter().map(|&c| if c < 256 { c as u8 } else { b'?' }).collect() }
}
fn mb2wc(e: &mut Emu) -> R {
    let (cp, s, n, d, cap) = (e.arg(0) as u32, e.arg(2), e.arg(3) as i32, e.arg(4), e.arg(5) as i32);
    let bytes = if n < 0 { let mut v = e.cstr(s).chars().map(|c| c as u8).collect::<Vec<_>>(); v.push(0); v } else { e.read(s, n as usize).unwrap_or_default() };
    let w = decode_mb(cp, &bytes);
    if cap == 0 { return r(w.len() as u64); }
    if (cap as usize) < w.len() { e.set_last_error(ERROR_INSUFFICIENT_BUFFER); return f(); }
    let b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
    e.write(d, &b);
    r(w.len() as u64)
}
fn wc2mb(e: &mut Emu) -> R {
    let (cp, s, n, d, cap) = (e.arg(0) as u32, e.arg(2), e.arg(3) as i32, e.arg(4), e.arg(5) as i32);
    let w: Vec<u16> = if n < 0 { let mut v: Vec<u16> = e.wstr(s).encode_utf16().collect(); v.push(0); v } else { let b = e.read(s, n as usize * 2).unwrap_or_default(); b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect() };
    let b = encode_mb(cp, &w);
    if cap == 0 { return r(b.len() as u64); }
    if (cap as usize) < b.len() { e.set_last_error(ERROR_INSUFFICIENT_BUFFER); return f(); }
    e.write(d, &b);
    r(b.len() as u64)
}
fn ctype(c: u32, ty: u32) -> u16 {
    let ch = char::from_u32(c).unwrap_or('\0');
    if ty != 1 { return 0; }
    let mut v = 0u16;
    if ch.is_uppercase() { v |= 1; } if ch.is_lowercase() { v |= 2; } if ch.is_ascii_digit() { v |= 4; }
    if ch.is_whitespace() { v |= 8; } if ch.is_ascii_punctuation() { v |= 0x10; } if ch.is_control() { v |= 0x20; }
    if ch == ' ' || ch == '\t' { v |= 0x40; } if ch.is_ascii_hexdigit() { v |= 0x80; } if ch.is_alphabetic() { v |= 0x100; }
    if c != 0 && !ch.is_control() { v |= 0x200; }
    v
}
fn lcmap(e: &mut Emu, base: usize) -> R {
    let (fl, s, n, d, cap) = (e.arg(base) as u32, e.arg(base + 1), e.arg(base + 2) as i32, e.arg(base + 3), e.arg(base + 4) as i32);
    let mut w: Vec<u16> = if n < 0 { let mut v: Vec<u16> = e.wstr(s).encode_utf16().collect(); v.push(0); v } else { e.wstr_n(s, n as usize).encode_utf16().collect() };
    if fl & 0x200 != 0 { w = String::from_utf16_lossy(&w).to_uppercase().encode_utf16().collect(); }
    if fl & 0x100 != 0 { w = String::from_utf16_lossy(&w).to_lowercase().encode_utf16().collect(); }
    if fl & 0x400 != 0 { let b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect(); if cap == 0 { return r(b.len() as u64); } e.write(d, &b); return r(b.len() as u64); }
    if cap == 0 { return r(w.len() as u64); }
    let b: Vec<u8> = w.iter().take(cap as usize).flat_map(|x| x.to_le_bytes()).collect();
    e.write(d, &b);
    r(w.len().min(cap as usize) as u64)
}
fn ord3(a: &str, b: &str, ic: bool) -> u64 {
    let (a, b) = if ic { (a.to_lowercase(), b.to_lowercase()) } else { (a.to_string(), b.to_string()) };
    match a.cmp(&b) { std::cmp::Ordering::Less => 1, std::cmp::Ordering::Equal => 2, std::cmp::Ordering::Greater => 3 }
}
fn cmpstr(e: &mut Emu, base: usize) -> R {
    let (fl, a, an, b, bn) = (e.arg(base), e.arg(base + 1), e.arg(base + 2) as i32, e.arg(base + 3), e.arg(base + 4) as i32);
    let sa = if an < 0 { e.wstr(a) } else { e.wstr_n(a, an as usize) };
    let sb = if bn < 0 { e.wstr(b) } else { e.wstr_n(b, bn as usize) };
    r(ord3(&sa, &sb, fl & 1 != 0 || fl & 0x1000 != 0))
}
fn locinfo(e: &mut Emu, ti: usize, bi: usize, ni: usize, w: bool) -> R {
    let (ty, b, n) = (e.arg(ti) as u32 & 0xffff, e.arg(bi), e.arg(ni));
    let v = match ty {
        0x1 | 0x2 => "0409".into(), 0x3 => "ENU".into(), 0x4 | 0x1002 => "English".into(), 0x5 | 0x6 | 0x1001 => "United States".into(),
        0x7 => "USA".into(), 0x59 => "en".into(), 0x5a => "US".into(), 0x5c => "en-US".into(), 0xb => "437".into(), 0x1004 => "1252".into(),
        0xe => ".".into(), 0xf => ",".into(), 0x10 => "3;0".into(), 0x14 => "$".into(), 0x15 => ".".into(), 0x16 => ",".into(),
        0x1f => "M/d/yyyy".into(), 0x20 => "dddd, MMMM d, yyyy".into(), 0x1003 => "h:mm:ss tt".into(), 0x1d => "/".into(), 0x1e => ":".into(),
        0x20001004 => "1252".into(),
        _ => String::new(),
    };
    if ty == 0x20001004 || e.arg(ti) as u32 & 0x2000_0000 != 0 { if b != 0 && n >= 4 { e.w32(b, 1252); } return r(2); }
    if n == 0 { return r(v.len() as u64 + 1); }
    r(e.put_s(b, n, &v, w).map_or(0, |k| k + 1))
}
fn find_nls(e: &mut Emu, base: usize) -> R {
    let (fl, src, ns, val, nv, found) = (e.arg(base) as u32, e.arg(base + 1), e.arg(base + 2) as i32, e.arg(base + 3), e.arg(base + 4) as i32, e.arg(base + 5));
    let rd = |e: &mut Emu, p: u64, n: i32| -> Vec<u16> { if n < 0 { e.wstr(p).encode_utf16().collect() } else { e.wstr_n(p, n as usize).encode_utf16().collect() } };
    let (mut s, mut v) = (rd(e, src, ns), rd(e, val, nv));
    if fl & (1 | 0x10) != 0 { // NORM_IGNORECASE / LINGUISTIC_IGNORECASE
        let low = |x: &Vec<u16>| String::from_utf16_lossy(x).to_lowercase().encode_utf16().collect::<Vec<u16>>();
        s = low(&s); v = low(&v);
    }
    let pos = if v.is_empty() { Some(0) } else if v.len() > s.len() { None } else {
        let hits = (0..=s.len() - v.len()).filter(|&i| s[i..i + v.len()] == v[..]);
        match fl & 0x00f0_0000 {
            0x0010_0000 => (s[..v.len()] == v[..]).then_some(0),                           // FIND_STARTSWITH
            0x0020_0000 => (s[s.len() - v.len()..] == v[..]).then_some(s.len() - v.len()),  // FIND_ENDSWITH
            0x0080_0000 => hits.last(),                                                   // FIND_FROMEND
            _ => hits.into_iter().next(),                                                 // FIND_FROMSTART
        }
    };
    match pos {
        Some(p) => { if found != 0 { e.w32(found, v.len() as u32); } r(p as u64) }
        None => { e.set_last_error(0); r(u64::MAX) }
    }
}
fn ui_langs(e: &mut Emu) -> R {
    let (fl, pn, b, pc) = (e.arg(0) as u32, e.arg(1), e.arg(2), e.arg(3));
    let l = if fl & 4 != 0 { "0409" } else { "en-US" };
    if pn != 0 { e.w32(pn, 1); }
    let need = l.len() as u32 + 2;
    let cap = if pc != 0 { e.r32(pc) } else { 0 };
    if pc != 0 { e.w32(pc, need); }
    if b == 0 { return t(); }
    if cap < need { e.set_last_error(ERROR_INSUFFICIENT_BUFFER); return f(); }
    e.put_wstr(b, l); e.w16(b + 2 * l.len() as u64 + 2, 0);
    t()
}
fn getenv(e: &mut Emu, w: bool) -> R {
    let (name, b, n) = (e.s(0, w), e.arg(1), e.arg(2));
    let v = e.env_get(&name);
    match v {
        None => { e.set_last_error(203); f() }
        Some(v) => { let len = if w { v.encode_utf16().count() } else { v.len() } as u64; match e.put_s(b, n, &v, w) { Some(k) => r(k), None => r(len + 1) } }
    }
}
/// MSVC C++ throw (params: magic, object, ThrowInfo, image base): log the thrown type and, for
/// std::exception-like objects, the what() message (char* at object+8).
fn log_cxx_throw(e: &mut Emu, p: &[u64]) {
    // x86 throws carry 3 params and ThrowInfo holds absolute pointers (image base 0).
    if p.len() < if e.x86 { 3 } else { 4 } || p[2] == 0 { return; }
    let (obj, ti, base) = (p[1], p[2], if e.x86 { 0 } else { p[3] });
    let cta = base + e.r32(ti + 12) as u64; // ThrowInfo.pCatchableTypeArray (RVA)
    let n = e.r32(cta).min(8) as u64;
    let names: Vec<String> = (0..n).map(|i| { let ct = base + e.r32(cta + 4 + 4 * i) as u64; let td = base + e.r32(ct + 4) as u64; let nm = td + e.o(16, 8); e.cstr(nm) }).collect(); // TypeDescriptor.name after pVFTable, spare
    let msg_ptr = e.rp(obj + e.ps());
    let msg = if e.readable(msg_ptr) { crate::api::trunc(&e.cstr(msg_ptr), 300) } else { String::new() };
    let line = format!("C++ throw {} {}", names.first().cloned().unwrap_or_default(), if msg.chars().all(|c| !c.is_control()) && !msg.is_empty() { format!("what(): \"{msg}\"") } else { String::new() });
    e.logln(&format!("  [{line}] bases: {}", names.join(", ")));
    e.note(line.trim().to_string());
}

fn sys_message(id: u32) -> Option<&'static str> {
    Some(match id {
        0 => "The operation completed successfully.", 1 => "Incorrect function.", 2 => "The system cannot find the file specified.",
        3 => "The system cannot find the path specified.", 5 => "Access is denied.", 6 => "The handle is invalid.", 8 => "Not enough memory resources are available to process this command.",
        18 => "There are no more files.", 32 => "The process cannot access the file because it is being used by another process.", 50 => "The request is not supported.",
        80 => "The file exists.", 87 => "The parameter is incorrect.", 109 => "The pipe has been ended.", 122 => "The data area passed to a system call is too small.",
        126 => "The specified module could not be found.", 127 => "The specified procedure could not be found.", 183 => "Cannot create a file when that file already exists.",
        203 => "The system could not find the environment option that was entered.", 997 => "Overlapped I/O operation is in progress.", 1460 => "This operation returned because the timeout period expired.",
        10035 => "A non-blocking socket operation could not be completed immediately.", 10054 => "An existing connection was forcibly closed by the remote host.",
        10060 => "A connection attempt failed because the connected party did not properly respond after a period of time.", 10061 => "No connection could be made because the target machine actively refused it.",
        11001 => "No such host is known.",
        _ => return None,
    })
}
/// FormatMessage(flags, source, id, lang, buffer, size, args): FROM_SYSTEM table / FROM_STRING with %1..%99 string inserts.
fn format_message(e: &mut Emu, w: bool) -> R {
    let (flags, src, id, buf, size, args) = (e.arg(0) as u32, e.arg(1), e.arg(2) as u32, e.arg(4), e.arg(5), e.arg(6));
    let template = if flags & 0x400 != 0 { if w { e.wstr(src) } else { e.cstr(src) } }
        else if let Some(m) = sys_message(id & 0xffff).filter(|_| flags & 0x1000 != 0) { format!("{m}\r\n") }
        else { e.set_last_error(317); return f(); }; // ERROR_MR_MID_NOT_FOUND
    let mut out = String::new();
    let mut it = template.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' || flags & 0x200 != 0 { out.push(c); continue; }
        match it.peek().copied() {
            Some('n') => { it.next(); out += "\r\n"; }
            Some('0') => break,
            Some(d) if d.is_ascii_digit() => {
                let mut k = 0usize;
                while let Some(d) = it.peek().copied().filter(|d| d.is_ascii_digit()) { k = k * 10 + (d as usize - 48); it.next(); }
                if it.peek() == Some(&'!') { it.next(); while let Some(x) = it.next() { if x == '!' { break; } } } // !s! style spec: treat as string
                let p = if args == 0 || k == 0 { 0 } else { e.rp(args + e.ps() * (k as u64 - 1)) };
                out += &if p == 0 { String::new() } else if w { e.wstr(p) } else { e.cstr(p) };
            }
            Some(x) => { it.next(); out.push(x); }
            None => out.push('%'),
        }
    }
    let n = if w { out.encode_utf16().count() } else { out.len() } as u64;
    if flags & 0x100 != 0 { // ALLOCATE_BUFFER: buf receives a LocalAlloc'd pointer
        let a = e.heap_alloc((n + 1) * if w { 2 } else { 1 }, true);
        if w { e.put_wstr(a, &out) } else { e.put_cstr(a, &out) }
        e.wp(buf, a);
        return r(n);
    }
    match e.put_s(buf, size, &out, w) { Some(k) => r(k), None => { e.set_last_error(122); f() } }
}

/// Length of the root of a Windows path: `C:\`, `C:`, `\`, `\\?\C:\`, `\\server\share\`.
fn root_len(s: &str) -> usize {
    let b = s.as_bytes();
    if let Some(r) = s.strip_prefix("\\\\?\\") { let k = root_len(r); return if k == 0 { 0 } else { 4 + k }; }
    if s.starts_with("\\\\") {
        let mut parts = 0; let mut i = 2;
        while i < b.len() { if b[i] == b'\\' { parts += 1; if parts == 2 { return i + 1; } } i += 1; }
        return b.len();
    }
    if b.len() >= 2 && b[1] == b':' { return if b.get(2) == Some(&b'\\') { 3 } else { 2 }; }
    if b.first() == Some(&b'\\') { 1 } else { 0 }
}
pub fn path_canon(s: &str) -> String {
    let s = s.replace('/', "\\");
    let k = root_len(&s);
    let mut parts: Vec<&str> = vec![];
    for c in s[k..].split('\\') {
        match c { "" | "." => {}, ".." => { parts.pop(); }, c => parts.push(c) }
    }
    let mut out = s[..k].to_string() + &parts.join("\\");
    if s.len() > k && s.ends_with('\\') && !parts.is_empty() { out.push('\\'); }
    if out.is_empty() { out.push('\\'); }
    out
}
/// Win32 path normalization (GetFullPathName, CreateFile on non-`\?\` paths): canonicalize, then strip
/// trailing dots and spaces from every component, so `abspath("x.")` is `x`.
pub fn win32_canon(s: &str) -> String {
    let c = path_canon(s);
    let k = root_len(&c);
    let tail: Vec<&str> = c[k..].split('\\').map(|p| { let t = p.trim_end_matches(['.', ' ']); if t.is_empty() { p } else { t } }).collect();
    c[..k].to_string() + &tail.join("\\")
}
#[test]
fn win32_dots() {
    assert_eq!(win32_canon(r"C:\t\Blank-Admin."), r"C:\t\Blank-Admin");
    assert_eq!(win32_canon(r"C:\a. \b..zip"), r"C:\a\b..zip");
    assert_eq!(win32_canon(r"C:\a\"), r"C:\a\");
}
fn path_combine(a: &str, b: &str) -> String {
    if a.is_empty() || root_len(b) > 0 && !b.starts_with('\\') || b.starts_with("\\\\") { return path_canon(if b.is_empty() { a } else { b }); }
    if b.starts_with('\\') { let k = root_len(a); return path_canon(&format!("{}{}", a[..k].trim_end_matches('\\'), b)); }
    path_canon(&format!("{}\\{b}", a.trim_end_matches('\\')))
}
fn pcc_out(e: &mut Emu, o: u64, n: u64, s: &str) -> R { match e.put_s(o, n, s, true) { Some(_) => r(0), None => r(0x8007_007A) } }

#[test]
fn pathcch() {
    assert_eq!(path_canon(r"C:\a\.\b\..\c"), r"C:\a\c");
    assert_eq!(path_combine(r"C:\Users\x\", r"..\y\z.dll"), r"C:\Users\y\z.dll");
    assert_eq!(path_combine(r"C:\a", r"D:\b"), r"D:\b");
    assert_eq!(path_combine(r"C:\a\b", r"\c"), r"C:\c");
    assert_eq!(root_len(r"\\srv\share\x"), 12);
    assert_eq!(root_len(r"\\?\C:\x"), 7);
}

fn expand(e: &mut Emu, w: bool) -> R {
    let (s, b, n) = (e.s(0, w), e.arg(1), e.arg(2));
    let mut out = String::new();
    let mut rest = s.as_str();
    while let Some(i) = rest.find('%') {
        out += &rest[..i];
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => { let k = &after[..j]; match e.env_get(k) { Some(v) => out += &v, None => { out += "%"; out += k; out += "%"; } } rest = &after[j + 1..]; }
            None => { out += &rest[i..]; rest = ""; }
        }
    }
    out += rest;
    let len = if w { out.encode_utf16().count() } else { out.len() } as u64 + 1;
    match e.put_s(b, n, &out, w) { Some(_) => r(len), None => r(len) }
}
pub fn console(e: &mut Emu, s: &str) {
    for l in s.lines() { if !l.trim().is_empty() { e.logln(&format!("  [console] {l}")); } }
    e.iocs.console.push_str(s);
}
fn sysinfo(e: &mut Emu, p: u64, native: bool) {
    if e.x86 {
        // WOW64 GetSystemInfo: x86 processor, 2 GB user space.
        e.write(p, &[0; 36]);
        e.w16(p, if native { 9 } else { 0 }); e.w32(p + 4, 0x1000); e.w32(p + 8, 0x10000); e.w32(p + 0xc, 0x7ffe_ffff); e.w32(p + 0x10, 0xf);
        e.w32(p + 0x14, 4); e.w32(p + 0x18, 586); e.w32(p + 0x1c, 0x10000); e.w16(p + 0x20, 6); e.w16(p + 0x22, 0x9e0a);
        return;
    }
    e.write(p, &[0; 48]);
    e.w16(p, 9); e.w32(p + 4, 0x1000); e.w64(p + 8, 0x10000); e.w64(p + 16, 0x7fff_fffe_ffff); e.w64(p + 24, 0xf);
    e.w32(p + 32, 4); e.w32(p + 36, 8664); e.w32(p + 40, 0x10000); e.w16(p + 44, 6); e.w16(p + 46, 0x9e0a);
}
