//! Files (virtual FS), registry (virtual), processes, toolhelp, Nt* information queries,
//! security, user32/shell32/COM/crypto stubs.
use super::kernel::{f, is_self, r, t};
use super::{com, R, H};
use crate::emu::*;
use std::collections::HashMap;

macro_rules! reg { ($m:ident; $($n:literal => $f:expr),* $(,)?) => { $( $m.insert($n, $f as H); )* } }

pub static EXTRA_PROCS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
/// Fake running processes: a typical desktop plus any names given with --procs.
pub fn procs() -> Vec<(u32, String)> {
    let mut v: Vec<(u32, String)> = PROCS.iter().map(|(p, n)| (*p, n.to_string())).collect();
    for (i, n) in EXTRA_PROCS.get().map(|x| x.as_slice()).unwrap_or(&[]).iter().enumerate() { v.push((8000 + 4 * i as u32, n.clone())); }
    v
}
pub fn proc_path(pid: u32) -> String {
    let n = proc_name(pid);
    match n.as_str() {
        "" => String::new(), "explorer.exe" => r"C:\Windows\explorer.exe".into(),
        "chrome.exe" => r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
        "Discord.exe" => r"C:\Users\Admin\AppData\Local\Discord\app-1.0.9200\Discord.exe".into(),
        _ if pid >= 8000 => format!(r"C:\Users\Admin\AppData\Local\Programs\{n}"),
        _ => format!(r"C:\Windows\System32\{n}"),
    }
}
pub const PROCS: &[(u32, &str)] = &[
    (4, "System"), (88, "Registry"), (412, "smss.exe"), (560, "csrss.exe"), (644, "wininit.exe"), (652, "csrss.exe"), (740, "services.exe"),
    (756, "lsass.exe"), (868, "svchost.exe"), (912, "fontdrvhost.exe"), (1012, "winlogon.exe"), (1180, "dwm.exe"), (2236, "svchost.exe"),
    (3304, "sihost.exe"), (3412, "taskhostw.exe"), (4012, "explorer.exe"), (4524, "SearchHost.exe"), (5012, "RuntimeBroker.exe"),
    (5980, "SecurityHealthSystray.exe"), (6120, "OneDrive.exe"), (6532, "chrome.exe"), (7012, "Discord.exe"),
];
pub fn proc_name(pid: u32) -> String {
    if pid == 0x1234 { return "<self>".into(); }
    procs().into_iter().find(|p| p.0 == pid).map_or(String::new(), |p| p.1)
}


/// Host file name for a guest path: its last component with anything but [A-Za-z0-9._-] replaced,
/// so a guest name can never leave outdir/files (no separators, drive letters or ADS colons).
pub fn host_name(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or("x").chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect()
}
#[test]
fn host_name_stays_in_outdir() {
    assert_eq!(host_name(r"\\.\pipe\x/../../Startup/evil.bat:s"), "evil.bat_s");
    assert_eq!(host_name(r"c:\a\b.exe"), "b.exe");
}

pub fn norm_path(p: &str) -> String {
    let mut s = p.replace('/', "\\");
    for pre in ["\\\\?\\", "\\??\\", "\\\\.\\GLOBALROOT"] { if let Some(x) = s.strip_prefix(pre) { s = x.to_string(); } }
    if s.len() >= 2 && s.as_bytes()[1] != b':' && !s.starts_with("\\\\") { s = format!("C:\\Users\\Admin\\Desktop\\{s}"); }
    if p.starts_with("\\\\?\\") { return crate::api::kernel::path_canon(&s).to_lowercase(); } // \\?\ paths are not normalized
    crate::api::kernel::win32_canon(&s).to_lowercase() // resolves . and .., strips trailing dots/spaces
}

pub fn register(m: &mut HashMap<&'static str, H>) {
    // ---- files
    reg!(m;
        "CreateFileA" => |e: &mut Emu| { let p = e.s(0, false); let (acc, disp) = (e.arg(1), e.arg(4)); create_file(e, &p, acc as u32, disp as u32) },
        "CreateFileW" => |e: &mut Emu| { let p = e.s(0, true); let (acc, disp) = (e.arg(1), e.arg(4)); create_file(e, &p, acc as u32, disp as u32) },
        "CreateFile2" => |e: &mut Emu| { let p = e.s(0, true); let (acc, disp) = (e.arg(1), e.arg(3)); create_file(e, &p, acc as u32, disp as u32) },
        "NtCreateFile" => |e: &mut Emu| { let (out, acc, oa, iosb, disp) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(7)); let us = e.rp(oa + e.o(0x10, 8)); let p = e.ustr(us); nt_file(e, out, &p, acc as u32, match disp { 0 => 1, 1 => 3, 2 => 1, 3 => 4, 4 => 4, 5 => 2, _ => 3 }, iosb) },
        "NtOpenFile" => |e: &mut Emu| { let (out, acc, oa, iosb) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let us = e.rp(oa + e.o(0x10, 8)); let p = e.ustr(us); nt_file(e, out, &p, acc as u32, 3, iosb) },
        "ReadFile" => |e: &mut Emu| { let (h, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); match read_file(e, h, b, n) { Some(k) => { if out != 0 { e.w32(out, k as u32); } t() } None => { if out != 0 { e.w32(out, 0); } e.set_last_error(6); f() } } },
        "NtReadFile" => |e: &mut Emu| { let (h, iosb, b, n) = (e.arg(0), e.arg(4), e.arg(5), e.arg(6)); match read_file(e, h, b, n) { Some(k) => { e.wp(iosb, 0); e.wp(iosb + e.ps(), k); r(if k == 0 { 0xC000_0011 } else { 0 }) } None => r(0xC000_0008) } },
        "WriteFile" => |e: &mut Emu| { let (h, b, n, out) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let ok = write_file(e, h, b, n); if out != 0 { e.w32(out, n as u32); } r(ok as u64) },
        "NtWriteFile" => |e: &mut Emu| { let (h, iosb, b, n) = (e.arg(0), e.arg(4), e.arg(5), e.arg(6)); write_file(e, h, b, n); e.wp(iosb, 0); e.wp(iosb + e.ps(), n); r(0) },
        "SetFilePointer" => |e: &mut Emu| { let (h, lo, hi, how) = (e.arg(0), e.arg(1) as i32 as i64, e.arg(2), e.arg(3)); let d = if hi != 0 { ((e.r32(hi) as i64) << 32) | (lo & 0xffff_ffff) } else { lo }; let p = seek(e, h, d, how as u32); if hi != 0 { e.w32(hi, (p >> 32) as u32); } r(p & 0xffff_ffff) },
        "SetFilePointerEx" => |e: &mut Emu| { let (h, d, out, how) = if e.x86 { (e.arg(0), (e.arg(1) as u32 as u64 | (e.arg(2) as u32 as u64) << 32) as i64, e.arg(3), e.arg(4)) } else { (e.arg(0), e.arg(1) as i64, e.arg(2), e.arg(3)) }; let p = seek(e, h, d, how as u32); if out != 0 { e.w64(out, p); } t() },
        "GetFileSize" => |e: &mut Emu| { let (h, hi) = (e.arg(0), e.arg(1)); let n = fsize(e, h); if hi != 0 { e.w32(hi, (n >> 32) as u32); } r(n & 0xffff_ffff) },
        "GetFileSizeEx" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); let n = fsize(e, h); e.w64(p, n); t() },
        "GetFileType" => |e: &mut Emu| { let h = e.arg(0); r(if (0x10..=0x18).contains(&h) { 2 } else if matches!(e.handles.get(&h), Some(Obj::File { .. })) { 1 } else { 0 }) },
        "FlushFileBuffers" => |_e: &mut Emu| t(), "SetEndOfFile" => |_e: &mut Emu| t(), "LockFile" => |_e: &mut Emu| t(), "UnlockFile" => |_e: &mut Emu| t(),
        "LockFileEx" => |_e: &mut Emu| t(), "UnlockFileEx" => |_e: &mut Emu| t(), "SetFileTime" => |_e: &mut Emu| t(), "GetFileTime" => |e: &mut Emu| { let ft = e.start_filetime; for i in 1..4 { let p = e.arg(i); if p != 0 { e.w64(p, ft); } } t() },
        "SetFileInformationByHandle" => |_e: &mut Emu| t(), "NtSetInformationFile" => |_e: &mut Emu| r(0),
        "GetFileInformationByHandle" => |e: &mut Emu| { let (h, p) = (e.arg(0), e.arg(1)); let n = fsize(e, h); let d = matches!(e.handles.get(&h), Some(Obj::File { dir: true, .. })); e.write(p, &[0; 52]); e.w32(p, if d { 0x10 } else { 0x20 }); file_times(e, p + 4); e.w32(p + 32, (n >> 32) as u32); e.w32(p + 36, n as u32); e.w32(p + 40, 1); t() },
        "GetFileInformationByHandleEx" => |e: &mut Emu| { let (h, c, p) = (e.arg(0), e.arg(1), e.arg(2)); let n = fsize(e, h); if c == 1 { e.w64(p, n); e.w64(p + 8, n); e.w32(p + 16, 1); } if c == 0 { let ft = e.start_filetime; for k in 0..4 { e.w64(p + 8 * k, ft); } let d = matches!(e.handles.get(&h), Some(Obj::File { dir: true, .. })); e.w32(p + 32, if d { 0x10 } else { 0x20 }); } t() },
        "CloseHandle" => |e: &mut Emu| { let h = e.arg(0); if e.handles.remove(&h).is_some() || (0x10..=0x18).contains(&h) || is_self(h) || h == u64::MAX - 1 { t() } else { e.set_last_error(6); f() } },
        "NtClose" => |e: &mut Emu| { let h = e.arg(0); if e.handles.remove(&h).is_some() || (0x10..=0x18).contains(&h) { r(0) } else { r(0xC000_0008) } },
        "DuplicateHandle" => |e: &mut Emu| { let (src, tgt, out) = (e.arg(0), e.arg(2), e.arg(3)); if !is_self(src) { e.note(format!("DuplicateHandle from foreign process handle {src:#x}")); } if out != 0 { let h = e.new_handle(Obj::Other(format!("dup {tgt:#x}"))); e.wp(out, h); } t() },
        "NtDuplicateObject" => |e: &mut Emu| { let (src, out) = (e.arg(0), e.arg(3)); if !is_self(src) { e.note(format!("NtDuplicateObject from foreign process handle {src:#x}")); } if out != 0 { let h = e.new_handle(Obj::Other("dup".into())); e.wp(out, h); } r(0) },
        "GetHandleInformation" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0); t() }, "SetHandleInformation" => |_e: &mut Emu| t(), "SetHandleCount" => |e: &mut Emu| r(e.arg(0)),
        "DeleteFileA" => |e: &mut Emu| { let p = e.s(0, false); del(e, &p) }, "DeleteFileW" => |e: &mut Emu| { let p = e.s(0, true); del(e, &p) },
        "CopyFileA" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); copy(e, &a, &b, false) }, "CopyFileW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); copy(e, &a, &b, false) },
        "CopyFileExW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); copy(e, &a, &b, false) },
        "MoveFileA" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); copy(e, &a, &b, true) }, "MoveFileW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); copy(e, &a, &b, true) },
        "MoveFileExA" => |e: &mut Emu| { let (a, b) = (e.s(0, false), e.s(1, false)); copy(e, &a, &b, true) }, "MoveFileExW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); copy(e, &a, &b, true) },
        "CreateDirectoryA" => |e: &mut Emu| { let p = e.s(0, false); mkdir(e, &p) }, "CreateDirectoryW" => |e: &mut Emu| { let p = e.s(0, true); mkdir(e, &p) },
        "CreateDirectoryExA" => |e: &mut Emu| { let p = e.s(1, false); mkdir(e, &p) }, "CreateDirectoryExW" => |e: &mut Emu| { let p = e.s(1, true); mkdir(e, &p) },
        "RemoveDirectoryA" => |e: &mut Emu| { let p = norm_path(&e.s(0, false)); e.vdirs.remove(p.trim_end_matches('\\')); t() },
        "RemoveDirectoryW" => |e: &mut Emu| { let p = norm_path(&e.s(0, true)); e.vdirs.remove(p.trim_end_matches('\\')); t() },
        "RemoveDirectoryA" => |_e: &mut Emu| t(), "RemoveDirectoryW" => |_e: &mut Emu| t(),
        "GetFileAttributesA" => |e: &mut Emu| { let p = e.s(0, false); r(attrs(e, &p)) }, "GetFileAttributesW" => |e: &mut Emu| { let p = e.s(0, true); r(attrs(e, &p)) },
        "GetFileAttributesExA" => |e: &mut Emu| { let (p, b) = (e.s(0, false), e.arg(2)); attrs_ex(e, &p, b) }, "GetFileAttributesExW" => |e: &mut Emu| { let (p, b) = (e.s(0, true), e.arg(2)); attrs_ex(e, &p, b) },
        "SetFileAttributesA" => |_e: &mut Emu| t(), "SetFileAttributesW" => |_e: &mut Emu| t(),
        "FindFirstFileA" => |e: &mut Emu| { let (p, b) = (e.s(0, false), e.arg(1)); find_first(e, &p, b, false) }, "FindFirstFileW" => |e: &mut Emu| { let (p, b) = (e.s(0, true), e.arg(1)); find_first(e, &p, b, true) },
        "FindFirstFileExA" => |e: &mut Emu| { let (p, b) = (e.s(0, false), e.arg(2)); find_first(e, &p, b, false) }, "FindFirstFileExW" => |e: &mut Emu| { let (p, b) = (e.s(0, true), e.arg(2)); find_first(e, &p, b, true) },
        "FindNextFileA" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); find_next(e, h, b, false) }, "FindNextFileW" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); find_next(e, h, b, true) },
        "FindClose" => |e: &mut Emu| { let h = e.arg(0); e.handles.remove(&h); t() },
        "GetFullPathNameA" => |e: &mut Emu| { let (p, n, b, fp) = (e.s(0, false), e.arg(1), e.arg(2), e.arg(3)); full_path(e, &p, n, b, fp, false) },
        "GetFullPathNameW" => |e: &mut Emu| { let (p, n, b, fp) = (e.s(0, true), e.arg(1), e.arg(2), e.arg(3)); full_path(e, &p, n, b, fp, true) },
        "GetLongPathNameW" => |e: &mut Emu| { let (p, b, n) = (e.s(0, true), e.arg(1), e.arg(2)); let l = p.encode_utf16().count() as u64; r(e.put_s(b, n, &p, true).unwrap_or(l + 1)) },
        "GetShortPathNameW" => |e: &mut Emu| { let (p, b, n) = (e.s(0, true), e.arg(1), e.arg(2)); let l = p.encode_utf16().count() as u64; r(e.put_s(b, n, &p, true).unwrap_or(l + 1)) },
        "GetFinalPathNameByHandleW" => |e: &mut Emu| { let (h, b, n) = (e.arg(0), e.arg(1), e.arg(2)); let p = match e.handles.get(&h) { Some(Obj::File { path, .. }) => format!("\\\\?\\{path}"), _ => return f() }; let l = p.encode_utf16().count() as u64; r(e.put_s(b, n, &p, true).unwrap_or(l + 1)) },
        "GetTempFileNameA" => |e: &mut Emu| { let (d, pre, b) = (e.s(0, false), e.s(1, false), e.arg(3)); let s = format!("{d}\\{pre}A1B2.tmp"); e.put_cstr(b, &s); r(0xa1b2) },
        "GetTempFileNameW" => |e: &mut Emu| { let (d, pre, b) = (e.s(0, true), e.s(1, true), e.arg(3)); let s = format!("{d}\\{pre}A1B2.tmp"); e.put_wstr(b, &s); r(0xa1b2) },
        "GetTempPathA" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\AppData\\Local\\Temp\\", false) },
        "GetTempPathW" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\AppData\\Local\\Temp\\", true) },
        "GetTempPath2A" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\AppData\\Local\\Temp\\", false) },
        "GetTempPath2W" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\AppData\\Local\\Temp\\", true) },
        "GetSystemDirectoryA" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows\\system32", false) },
        "GetSystemDirectoryW" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows\\system32", true) },
        "GetSystemWow64DirectoryA" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows\\SysWOW64", false) },
        "GetSystemWow64DirectoryW" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows\\SysWOW64", true) },
        "GetWindowsDirectoryA" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows", false) },
        "GetWindowsDirectoryW" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows", true) },
        "GetSystemWindowsDirectoryA" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows", false) },
        "GetSystemWindowsDirectoryW" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Windows", true) },
        "GetCurrentDirectoryA" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\Desktop", false) },
        "GetCurrentDirectoryW" => |e: &mut Emu| { let (n, b) = (e.arg(0), e.arg(1)); dirpath(e, b, n, "C:\\Users\\Admin\\Desktop", true) },
        "SetCurrentDirectoryA" => |_e: &mut Emu| t(), "SetCurrentDirectoryW" => |_e: &mut Emu| t(),
        "GetLogicalDrives" => |_e: &mut Emu| r(0b100), "GetDriveTypeA" => |_e: &mut Emu| r(3), "GetDriveTypeW" => |_e: &mut Emu| r(3),
        "GetLogicalDriveStringsA" => |e: &mut Emu| { let b = e.arg(1); e.write(b, b"C:\\\0\0"); r(4) },
        "GetLogicalDriveStringsW" => |e: &mut Emu| { let b = e.arg(1); e.put_wstr(b, "C:\\"); e.w16(b + 8, 0); r(4) },
        "GetVolumeInformationA" => |e: &mut Emu| { let (b, n, ser) = (e.arg(1), e.arg(2), e.arg(3)); if b != 0 { e.put_s(b, n, "Windows", false); } if ser != 0 { e.w32(ser, 0x5A3C_91E2); } let fs = e.arg(6); if fs != 0 { e.put_cstr(fs, "NTFS"); } t() },
        "GetVolumeInformationW" => |e: &mut Emu| { let (b, n, ser) = (e.arg(1), e.arg(2), e.arg(3)); if b != 0 { e.put_s(b, n, "Windows", true); } if ser != 0 { e.w32(ser, 0x5A3C_91E2); } let fs = e.arg(6); if fs != 0 { e.put_wstr(fs, "NTFS"); } t() },
        "GetDiskFreeSpaceExA" => |e: &mut Emu| { for (i, v) in [(1usize, 200u64 << 30), (2, 476 << 30), (3, 200 << 30)] { let p = e.arg(i); if p != 0 { e.w64(p, v); } } t() },
        "GetDiskFreeSpaceExW" => |e: &mut Emu| { for (i, v) in [(1usize, 200u64 << 30), (2, 476 << 30), (3, 200 << 30)] { let p = e.arg(i); if p != 0 { e.w64(p, v); } } t() },
        "DeviceIoControl" => |e: &mut Emu| { let (h, code) = (e.arg(0), e.arg(1)); let dev = match e.handles.get(&h) { Some(Obj::File { path, .. }) => path.clone(), _ => format!("{h:#x}") }; e.note(format!("DeviceIoControl({dev}, ioctl {code:#x})")); e.set_last_error(1); f() },
        "NtDeviceIoControlFile" => |e: &mut Emu| { let (h, code) = (e.arg(0), e.arg(5)); let dev = match e.handles.get(&h) { Some(Obj::File { path, .. }) => path.clone(), _ => format!("{h:#x}") }; e.note(format!("NtDeviceIoControlFile({dev}, ioctl {code:#x})")); r(0xC000_0010) },
        "CreateFileMappingA" => |e: &mut Emu| { let (h, fl, hi, lo) = (e.arg(0), e.arg(2), e.arg(3), e.arg(4)); r(e.new_handle(Obj::Section { file: h, image: fl & 0x100_0000 != 0, size: (hi << 32) | (lo & 0xffff_ffff) })) },
        "CreateFileMappingW" => |e: &mut Emu| { let (h, fl, hi, lo) = (e.arg(0), e.arg(2), e.arg(3), e.arg(4)); r(e.new_handle(Obj::Section { file: h, image: fl & 0x100_0000 != 0, size: (hi << 32) | (lo & 0xffff_ffff) })) },
        "MapViewOfFile" => |e: &mut Emu| { let (h, n) = (e.arg(0), e.arg(4)); r(map_view(e, h, n).0) },
        "MapViewOfFileEx" => |e: &mut Emu| { let (h, n) = (e.arg(0), e.arg(4)); r(map_view(e, h, n).0) },
        "UnmapViewOfFile" => |_e: &mut Emu| t(), "NtUnmapViewOfSection" => |e: &mut Emu| { let (h, a) = (e.arg(0), e.arg(1)); if !is_self(h) { e.note(format!("NtUnmapViewOfSection in foreign process at {a:#x} (process hollowing)")); } r(0) },
        "NtCreateSection" => |e: &mut Emu| { let (out, ms, attr, fh) = (e.arg(0), e.arg(3), e.arg(5) as u32, e.arg(6)); let size = if ms != 0 { e.r64(ms) } else { 0 }; let h = e.new_handle(Obj::Section { file: fh, image: attr & 0x100_0000 != 0, size }); e.wp(out, h); r(0) },
        "NtMapViewOfSection" => |e: &mut Emu| { let (s, ph, pa, ps) = (e.arg(0), e.arg(1), e.arg(2), e.arg(6)); if !is_self(ph) { e.note(format!("NtMapViewOfSection into foreign process {ph:#x} (injection)")); } let n = if ps != 0 { e.rp(ps) } else { 0 }; let (a, size, st) = map_view(e, s, n); if a == 0 { return r(0xC000_0017); } e.wp(pa, a); if ps != 0 { e.wp(ps, size); } r(st) },
        "NtQueryInformationFile" => |e: &mut Emu| { let (h, iosb, b, c) = (e.arg(0), e.arg(1), e.arg(2), e.arg(4)); let n = fsize(e, h); e.wp(iosb, 0); if c == 5 { e.w64(b, n); e.w64(b + 8, n); e.w32(b + 16, 1); } r(0) },
        "NtQueryAttributesFile" => |e: &mut Emu| { let oa = e.arg(0); let us = e.rp(oa + e.o(0x10, 8)); let p = e.ustr(us); if attrs(e, &p) == 0xffff_ffff { r(0xC000_0034) } else { r(0) } },
        "PathFileExistsA" => |e: &mut Emu| { let p = e.s(0, false); r((attrs(e, &p) != 0xffff_ffff) as u64) },
        "PathFileExistsW" => |e: &mut Emu| { let p = e.s(0, true); r((attrs(e, &p) != 0xffff_ffff) as u64) },
    );
    // ---- registry
    reg!(m;
        "RegOpenKeyExA" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, false), e.arg(4)); reg_open(e, k, &s, out, false) },
        "RegOpenKeyExW" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, true), e.arg(4)); reg_open(e, k, &s, out, false) },
        "RegOpenKeyA" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, false), e.arg(2)); reg_open(e, k, &s, out, false) },
        "RegOpenKeyW" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, true), e.arg(2)); reg_open(e, k, &s, out, false) },
        "RegCreateKeyExA" => |e: &mut Emu| { let (k, s, out, disp) = (e.arg(0), e.s(1, false), e.arg(7), e.arg(8)); if disp != 0 { e.w32(disp, 1); } reg_open(e, k, &s, out, true) },
        "RegCreateKeyExW" => |e: &mut Emu| { let (k, s, out, disp) = (e.arg(0), e.s(1, true), e.arg(7), e.arg(8)); if disp != 0 { e.w32(disp, 1); } reg_open(e, k, &s, out, true) },
        "RegCreateKeyA" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, false), e.arg(2)); reg_open(e, k, &s, out, true) },
        "RegCreateKeyW" => |e: &mut Emu| { let (k, s, out) = (e.arg(0), e.s(1, true), e.arg(2)); reg_open(e, k, &s, out, true) },
        "NtOpenKey" => |e: &mut Emu| { let (out, oa) = (e.arg(0), e.arg(2)); let (root, us) = (e.rp(oa + e.ps()), e.rp(oa + 2 * e.ps())); let s = e.ustr(us); match reg_open(e, root, &s, out, false) { R::Ret(0) => r(0), _ => r(0xC000_0034) } },
        "NtOpenKeyEx" => |e: &mut Emu| { let (out, oa) = (e.arg(0), e.arg(2)); let (root, us) = (e.rp(oa + e.ps()), e.rp(oa + 2 * e.ps())); let s = e.ustr(us); match reg_open(e, root, &s, out, false) { R::Ret(0) => r(0), _ => r(0xC000_0034) } },
        "NtCreateKey" => |e: &mut Emu| { let (out, oa) = (e.arg(0), e.arg(2)); let (root, us) = (e.rp(oa + e.ps()), e.rp(oa + 2 * e.ps())); let s = e.ustr(us); reg_open(e, root, &s, out, true); r(0) },
        "RegCloseKey" => |e: &mut Emu| { let k = e.arg(0); e.handles.remove(&k); r(0) },
        "RegSetValueExA" => |e: &mut Emu| { let (k, n, ty, d, sz) = (e.arg(0), e.s(1, false), e.arg(3), e.arg(4), e.arg(5)); reg_set(e, k, &n, ty as u32, d, sz, false) },
        "RegSetValueExW" => |e: &mut Emu| { let (k, n, ty, d, sz) = (e.arg(0), e.s(1, true), e.arg(3), e.arg(4), e.arg(5)); reg_set(e, k, &n, ty as u32, d, sz, true) },
        "RegSetKeyValueW" => |e: &mut Emu| { let (k, sk, n, ty, d, sz) = (e.arg(0), e.s(1, true), e.s(2, true), e.arg(3), e.arg(4), e.arg(5)); let p = format!("{}\\{sk}", key_path(e, k)); let h = e.new_handle(Obj::Key(p)); reg_set(e, h, &n, ty as u32, d, sz, true) },
        "NtSetValueKey" => |e: &mut Emu| { let (k, us, ty, d, sz) = (e.arg(0), e.arg(1), e.arg(3), e.arg(4), e.arg(5)); let n = e.ustr(us); reg_set(e, k, &n, ty as u32, d, sz, true); r(0) },
        "RegQueryValueExA" => |e: &mut Emu| { let (k, n, ty, d, sz) = (e.arg(0), e.s(1, false), e.arg(3), e.arg(4), e.arg(5)); reg_query(e, k, &n, ty, d, sz, false) },
        "RegQueryValueExW" => |e: &mut Emu| { let (k, n, ty, d, sz) = (e.arg(0), e.s(1, true), e.arg(3), e.arg(4), e.arg(5)); reg_query(e, k, &n, ty, d, sz, true) },
        "RegGetValueA" => |e: &mut Emu| { let (k, sk, n, ty, d, sz) = (e.arg(0), e.s(1, false), e.s(2, false), e.arg(4), e.arg(5), e.arg(6)); let p = if sk.is_empty() { key_path(e, k) } else { format!("{}\\{sk}", key_path(e, k)) }; let h = e.new_handle(Obj::Key(p)); reg_query(e, h, &n, ty, d, sz, false) },
        "RegGetValueW" => |e: &mut Emu| { let (k, sk, n, ty, d, sz) = (e.arg(0), e.s(1, true), e.s(2, true), e.arg(4), e.arg(5), e.arg(6)); let p = if sk.is_empty() { key_path(e, k) } else { format!("{}\\{sk}", key_path(e, k)) }; let h = e.new_handle(Obj::Key(p)); reg_query(e, h, &n, ty, d, sz, true) },
        "NtQueryValueKey" => |e: &mut Emu| { let (k, us, _c, b, n, rl) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4), e.arg(5)); let name = e.ustr(us); let path = format!("{}\\{}", key_path(e, k), name).to_lowercase(); match e.reg.get(&path).cloned().or_else(|| default_value(&path)) { Some((ty, d)) => { let need = 12 + d.len() as u64; if rl != 0 { e.w32(rl, need as u32); } if n < need { return r(0x8000_0005); } e.w32(b, 0); e.w32(b + 4, ty); e.w32(b + 8, d.len() as u32); e.write(b + 12, &d); r(0) } None => r(0xC000_0034) } },
        "RegDeleteValueA" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, false)); let p = key_path(e, k); e.ioc("reg", format!("delete value {p}\\{n}")); r(0) },
        "RegDeleteValueW" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, true)); let p = key_path(e, k); e.ioc("reg", format!("delete value {p}\\{n}")); r(0) },
        "RegDeleteKeyA" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, false)); let p = key_path(e, k); e.ioc("reg", format!("delete key {p}\\{n}")); r(0) },
        "RegDeleteKeyW" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, true)); let p = key_path(e, k); e.ioc("reg", format!("delete key {p}\\{n}")); r(0) },
        "RegDeleteKeyExW" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, true)); let p = key_path(e, k); e.ioc("reg", format!("delete key {p}\\{n}")); r(0) },
        "RegDeleteTreeW" => |e: &mut Emu| { let (k, n) = (e.arg(0), e.s(1, true)); let p = key_path(e, k); e.ioc("reg", format!("delete tree {p}\\{n}")); r(0) },
        "NtDeleteKey" => |_e: &mut Emu| r(0), "NtDeleteValueKey" => |_e: &mut Emu| r(0),
        "RegEnumKeyExA" => |e: &mut Emu| reg_enum_key(e, false), "RegEnumKeyExW" => |e: &mut Emu| reg_enum_key(e, true),
        "RegEnumValueA" => |e: &mut Emu| reg_enum_value(e, false), "RegEnumValueW" => |e: &mut Emu| reg_enum_value(e, true),
        "RegEnumKeyA" => |_e: &mut Emu| r(259), "RegEnumKeyW" => |_e: &mut Emu| r(259), "NtEnumerateKey" => |_e: &mut Emu| r(0x8000_001A), "NtEnumerateValueKey" => |_e: &mut Emu| r(0x8000_001A),
        "RegQueryInfoKeyA" => |e: &mut Emu| reg_info(e), "RegQueryInfoKeyW" => |e: &mut Emu| reg_info(e),
        "RegFlushKey" => |_e: &mut Emu| r(0), "RegNotifyChangeKeyValue" => |_e: &mut Emu| r(0), "RegOpenCurrentUser" => |e: &mut Emu| { let p = e.arg(1); e.wp(p, 0x8000_0001); r(0) },
        "RegConnectRegistryW" => |_e: &mut Emu| r(5),
    );
    // ---- processes / toolhelp / security / anti-debug queries
    reg!(m;
        "CreateProcessA" => |e: &mut Emu| { let (a, c, fl, pi) = (e.s(0, false), e.s(1, false), e.arg(5), e.arg(9)); { let ev = e.arg(6); create_process(e, &a, &c, fl as u32, pi, ev) } },
        "CreateProcessW" => |e: &mut Emu| { let (a, c, fl, pi) = (e.s(0, true), e.s(1, true), e.arg(5), e.arg(9)); { let ev = e.arg(6); create_process(e, &a, &c, fl as u32, pi, ev) } },
        "CreateProcessAsUserA" => |e: &mut Emu| { let (a, c, fl, pi) = (e.s(1, false), e.s(2, false), e.arg(6), e.arg(10)); { let ev = e.arg(7); create_process(e, &a, &c, fl as u32, pi, ev) } },
        "CreateProcessAsUserW" => |e: &mut Emu| { let (a, c, fl, pi) = (e.s(1, true), e.s(2, true), e.arg(6), e.arg(10)); { let ev = e.arg(7); create_process(e, &a, &c, fl as u32, pi, ev) } },
        "CreateProcessInternalW" => |e: &mut Emu| { let (a, c, fl, pi) = (e.s(1, true), e.s(2, true), e.arg(6), e.arg(10)); { let ev = e.arg(7); create_process(e, &a, &c, fl as u32, pi, ev) } },
        // Opaque list; size query (NULL list or short buffer) fails with ERROR_INSUFFICIENT_BUFFER like Windows.
        "InitializeProcThreadAttributeList" => |e: &mut Emu| { let (l, n, ps) = (e.arg(0), e.arg(1), e.arg(3)); let need = 0x30 + n * 0x18; if l == 0 || e.rp(ps) < need { e.wp(ps, need); e.set_last_error(122); return f(); } e.write(l, &vec![0; need as usize]); t() },
        "UpdateProcThreadAttribute" => |_e: &mut Emu| t(), "DeleteProcThreadAttributeList" => |_e: &mut Emu| r(0),
        "DialogBoxIndirectParamW" => |e: &mut Emu| { let (p, i) = (e.arg(1), e.arg(4)); dialog_note(e, p, i); r(1) }, "DialogBoxIndirectParamA" => |e: &mut Emu| { let (p, i) = (e.arg(1), e.arg(4)); dialog_note(e, p, i); r(1) },
        "WinExec" => |e: &mut Emu| { let c = e.s(0, false); e.ioc("process", c.clone()); spawn(e, "", &c, None); r(33) },
        "ShellExecuteA" => |e: &mut Emu| { let (op, fi, pa) = (e.s(1, false), e.s(2, false), e.s(3, false)); shell_exec(e, &op, &fi, &pa); r(42) },
        "ShellExecuteW" => |e: &mut Emu| { let (op, fi, pa) = (e.s(1, true), e.s(2, true), e.s(3, true)); shell_exec(e, &op, &fi, &pa); r(42) },
        "ShellExecuteExA" => |e: &mut Emu| { let p = e.arg(0); let ps = e.ps(); let (op, fi, pa) = (e.rp(p + 8 + ps), e.rp(p + 8 + 2 * ps), e.rp(p + 8 + 3 * ps)); let (op, fi, pa) = (if op == 0 { String::new() } else { e.cstr(op) }, e.cstr(fi), if pa == 0 { String::new() } else { e.cstr(pa) }); let pid = shell_exec(e, &op, &fi, &pa); let h = e.new_handle(Obj::Process(pid)); let hp = p + e.o(0x68, 0x38); e.wp(hp, h); t() },
        "ShellExecuteExW" => |e: &mut Emu| { let p = e.arg(0); let ps = e.ps(); let (op, fi, pa) = (e.rp(p + 8 + ps), e.rp(p + 8 + 2 * ps), e.rp(p + 8 + 3 * ps)); let (op, fi, pa) = (if op == 0 { String::new() } else { e.wstr(op) }, e.wstr(fi), if pa == 0 { String::new() } else { e.wstr(pa) }); let pid = shell_exec(e, &op, &fi, &pa); let h = e.new_handle(Obj::Process(pid)); let hp = p + e.o(0x68, 0x38); e.wp(hp, h); t() },
        "CreateToolhelp32Snapshot" => |e: &mut Emu| { let fl = e.arg(0) as u32; r(e.new_handle(Obj::Snapshot { kind: fl, pos: 0 })) },
        "Process32First" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); proc_iter(e, h, b, true, false) }, "Process32FirstW" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); proc_iter(e, h, b, true, true) },
        "Process32Next" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); proc_iter(e, h, b, false, false) }, "Process32NextW" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); proc_iter(e, h, b, false, true) },
        "Thread32First" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); thread_iter(e, h, b, true) }, "Thread32Next" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); thread_iter(e, h, b, false) },
        "Module32First" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); mod_iter(e, h, b, true, false) }, "Module32FirstW" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); mod_iter(e, h, b, true, true) },
        "Module32Next" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); mod_iter(e, h, b, false, false) }, "Module32NextW" => |e: &mut Emu| { let (h, b) = (e.arg(0), e.arg(1)); mod_iter(e, h, b, false, true) },
        "K32EnumProcesses" => |e: &mut Emu| { let (b, n, out) = (e.arg(0), e.arg(1), e.arg(2)); let mut k = 0u64; for (i, (pid, _)) in procs().iter().enumerate() { if (i as u64 + 1) * 4 <= n { e.w32(b + 4 * i as u64, *pid); k += 4; } } e.w32(out, k as u32); t() },
        "NtQueryInformationProcess" => nt_qip, "NtSetInformationProcess" => |_e: &mut Emu| r(0),
        "NtQueryInformationThread" => |e: &mut Emu| { let (c, b, n, rl) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); match c { 0x11 => { if n != 1 { return r(0xC000_0004); } e.w8(b, 0); if rl != 0 { e.w32(rl, 1); } r(0) } 0 => { let teb = e.teb(); let tid = e.tid(); let ps = e.ps(); let n = e.o(48, 28); e.write(b, &vec![0; n as usize]); e.wp(b + ps, teb); e.wp(b + 2 * ps, 0x1234); e.wp(b + 3 * ps, tid as u64); r(0) } 9 => { e.wp(b, 0); r(0) } _ => r(0xC000_0003) } },
        "NtSetInformationThread" => |e: &mut Emu| { let (c, n) = (e.arg(1), e.arg(3)); if c == 0x11 { e.logln("  [ThreadHideFromDebugger]"); return r(if n != 0 { 0xC000_0004 } else { 0 }); } r(0) },
        "NtQuerySystemInformation" => nt_qsi, "NtQuerySystemInformationEx" => |_e: &mut Emu| r(0xC000_0003),
        "NtQueryObject" => |e: &mut Emu| { let (c, b, n, rl) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); if rl != 0 { e.w32(rl, 0x100); } if n < 0x100 { return r(0xC000_0004); } e.write(b, &[0; 0x100]); if c == 3 { e.w32(b, 0); } r(0) },
        "NtSetInformationObject" => |_e: &mut Emu| r(0), "NtSetDebugFilterState" => |_e: &mut Emu| r(0xC000_0022),
        "NtRaiseHardError" => |e: &mut Emu| { let (st, n, mask, pp) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let msgs: Vec<String> = (0..n.min(4)).filter(|i| mask & (1 << i) != 0).map(|i| { let u = e.rp(pp + e.ps() * i); e.ustr(u) }).collect(); e.note(format!("NtRaiseHardError status {st:#x}: {}", msgs.join(" | "))); let p = e.arg(5); if p != 0 { e.w32(p, 1); } r(0) },
        "NtLoadDriver" => |e: &mut Emu| { let us = e.arg(0); let s = e.ustr(us); let img = e.reg.iter().find(|(k, _)| k.starts_with(&format!("{}\\imagepath", s.to_lowercase().replace("\\registry\\machine", "hklm")))).map(|(_, v)| String::from_utf16_lossy(&v.1.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1].min(255)])).collect::<Vec<_>>())); e.ioc("driver", format!("NtLoadDriver {s} image {img:?}")); r(0) },
        "NtUnloadDriver" => |e: &mut Emu| { let us = e.arg(0); let s = e.ustr(us); e.logln(&format!("  [NtUnloadDriver {s}]")); r(0) },
        "RtlAdjustPrivilege" => |e: &mut Emu| { let (p, en, out) = (e.arg(0), e.arg(1), e.arg(3)); e.logln(&format!("  [RtlAdjustPrivilege {} enable={en}]", priv_name(p as u32))); if out != 0 { e.w8(out, 0); } r(0) },
        "OpenProcessToken" => |e: &mut Emu| { let p = e.arg(2); let h = e.new_handle(Obj::Other("token".into())); e.wp(p, h); t() },
        // Threads are not impersonating: no thread token (ERROR_NO_TOKEN), like a fresh process.
        "OpenThreadToken" => |e: &mut Emu| { let p = e.arg(3); if p != 0 { e.wp(p, 0); } e.set_last_error(1008); f() },
        "SetThreadToken" => |_e: &mut Emu| t(),
        "NtOpenProcessToken" => |e: &mut Emu| { let p = e.arg(2); let h = e.new_handle(Obj::Other("token".into())); e.wp(p, h); r(0) },
        "NtOpenProcessTokenEx" => |e: &mut Emu| { let p = e.arg(3); let h = e.new_handle(Obj::Other("token".into())); e.wp(p, h); r(0) },
        "GetTokenInformation" => |e: &mut Emu| { let (c, b, n, rl) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); token_info(e, c as u32, b, n, rl) },
        "NtQueryInformationToken" => |e: &mut Emu| { let (c, b, n, rl) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); match token_info(e, c as u32, b, n, rl) { R::Ret(1) => r(0), _ => r(0xC000_0023) } },
        "LookupPrivilegeValueA" => |e: &mut Emu| { let (n, p) = (e.s(1, false), e.arg(2)); e.w64(p, priv_luid(&n)); t() },
        "LookupPrivilegeValueW" => |e: &mut Emu| { let (n, p) = (e.s(1, true), e.arg(2)); e.w64(p, priv_luid(&n)); t() },
        "AdjustTokenPrivileges" => |e: &mut Emu| { let tp = e.arg(2); if tp != 0 { let n = e.r32(tp); for i in 0..n.min(8) as u64 { let l = e.r32(tp + 4 + 12 * i); e.logln(&format!("  [AdjustTokenPrivileges {}]", priv_name(l))); } } e.set_last_error(0); t() },
        "NtAdjustPrivilegesToken" => |_e: &mut Emu| r(0),
        "AllocateAndInitializeSid" => |e: &mut Emu| { let p = e.arg(10); let s = e.heap_alloc(16, true); e.w8(s, 1); e.w8(s + 1, 2); e.w8(s + 7, 5); e.w32(s + 8, 32); e.w32(s + 12, 544); e.wp(p, s); t() },
        "FreeSid" => |_e: &mut Emu| r(0), "CheckTokenMembership" => |e: &mut Emu| { let p = e.arg(2); e.w32(p, 1); t() }, "IsUserAnAdmin" => |_e: &mut Emu| t(),
        "GetUserNameA" => |e: &mut Emu| { let (b, pn) = (e.arg(0), e.arg(1)); let n = e.r32(pn) as u64; match e.put_s(b, n, "Admin", false) { Some(k) => { e.w32(pn, k as u32 + 1); t() } None => { e.w32(pn, 6); e.set_last_error(122); f() } } },
        "GetUserNameW" => |e: &mut Emu| { let (b, pn) = (e.arg(0), e.arg(1)); let n = e.r32(pn) as u64; match e.put_s(b, n, "Admin", true) { Some(k) => { e.w32(pn, k as u32 + 1); t() } None => { e.w32(pn, 6); e.set_last_error(122); f() } } },
        "GetComputerNameA" => |e: &mut Emu| { let (b, pn) = (e.arg(0), e.arg(1)); let n = e.r32(pn) as u64; match e.put_s(b, n, "DESKTOP-7Q3K2LM", false) { Some(k) => { e.w32(pn, k as u32); t() } None => { e.w32(pn, 16); e.set_last_error(111); f() } } },
        "GetComputerNameW" => |e: &mut Emu| { let (b, pn) = (e.arg(0), e.arg(1)); let n = e.r32(pn) as u64; match e.put_s(b, n, "DESKTOP-7Q3K2LM", true) { Some(k) => { e.w32(pn, k as u32); t() } None => { e.w32(pn, 16); e.set_last_error(111); f() } } },
        "GetComputerNameExA" => |e: &mut Emu| { let (b, pn) = (e.arg(1), e.arg(2)); let n = e.r32(pn) as u64; match e.put_s(b, n, "DESKTOP-7Q3K2LM", false) { Some(k) => { e.w32(pn, k as u32); t() } None => { e.w32(pn, 16); e.set_last_error(234); f() } } },
        "GetComputerNameExW" => |e: &mut Emu| { let (b, pn) = (e.arg(1), e.arg(2)); let n = e.r32(pn) as u64; match e.put_s(b, n, "DESKTOP-7Q3K2LM", true) { Some(k) => { e.w32(pn, k as u32); t() } None => { e.w32(pn, 16); e.set_last_error(234); f() } } },
        "GetUserNameExW" => |e: &mut Emu| { let (b, pn) = (e.arg(1), e.arg(2)); let n = e.r32(pn) as u64; match e.put_s(b, n, "DESKTOP-7Q3K2LM\\Admin", true) { Some(k) => { e.w32(pn, k as u32); t() } None => { e.w32(pn, 22); f() } } },
        "LookupAccountSidW" => |e: &mut Emu| { let (b, pn) = (e.arg(2), e.arg(3)); let n = e.r32(pn) as u64; e.put_s(b, n, "Admin", true); t() },
        "ConvertSidToStringSidW" => |e: &mut Emu| { let p = e.arg(1); let s = e.misc_wstr("S-1-5-21-1004336348-1177238915-682003330-1001"); e.wp(p, s); t() },
        "ConvertSidToStringSidA" => |e: &mut Emu| { let p = e.arg(1); let s = e.misc_cstr("S-1-5-21-1004336348-1177238915-682003330-1001"); e.wp(p, s); t() },
        "GetSidSubAuthority" => |e: &mut Emu| { let (s, i) = (e.arg(0), e.arg(1)); r(s + 8 + 4 * i) }, "GetSidSubAuthorityCount" => |e: &mut Emu| r(e.arg(0) + 1),
        "GetLengthSid" => |e: &mut Emu| { let s = e.arg(0); r(8 + 4 * e.r8(s + 1) as u64) }, "IsValidSid" => |_e: &mut Emu| t(), "EqualSid" => |_e: &mut Emu| t(),
        "InitializeSecurityDescriptor" => |_e: &mut Emu| t(), "SetSecurityDescriptorDacl" => |_e: &mut Emu| t(), "ConvertStringSecurityDescriptorToSecurityDescriptorW" => |e: &mut Emu| { let p = e.arg(2); let a = e.heap_alloc(64, true); e.wp(p, a); t() },
        // ACL header {AclRevision, Sbz1, AclSize, AceCount, Sbz2}; ACEs are only counted.
        "InitializeAcl" => |e: &mut Emu| { let (a, n, rev) = (e.arg(0), e.arg(1), e.arg(2)); e.write(a, &[rev as u8, 0]); e.w16(a + 2, n as u16); e.w16(a + 4, 0); e.w16(a + 6, 0); t() },
        "AddAccessAllowedAce" => |e: &mut Emu| { let a = e.arg(0); let c = e.r16(a + 4); e.w16(a + 4, c + 1); t() },
        "AddAccessAllowedAceEx" => |e: &mut Emu| { let a = e.arg(0); let c = e.r16(a + 4); e.w16(a + 4, c + 1); t() },
        "AddAccessDeniedAce" => |e: &mut Emu| { let a = e.arg(0); let c = e.r16(a + 4); e.w16(a + 4, c + 1); t() },
        "IsValidAcl" => |_e: &mut Emu| t(), "IsValidSecurityDescriptor" => |_e: &mut Emu| t(), "SetSecurityDescriptorOwner" => |_e: &mut Emu| t(), "SetSecurityDescriptorGroup" => |_e: &mut Emu| t(),
        "GetSecurityDescriptorLength" => |_e: &mut Emu| r(0x14), "MakeSelfRelativeSD" => |e: &mut Emu| { let (a, b, pn) = (e.arg(0), e.arg(1), e.arg(2)); let n = e.r32(pn) as u64; if b == 0 || n < 0x14 { e.w32(pn, 0x14); e.set_last_error(122); return f(); } let d = e.read(a, 0x14).unwrap_or_default(); e.write(b, &d); t() },
        // ETW: providers register fine and are never enabled.
        "EtwEventRegister" => |e: &mut Emu| { let h = e.arg(3); if h != 0 { e.w64(h, 0x7e70_0001); } r(0) }, "EventRegister" => |e: &mut Emu| { let h = e.arg(3); if h != 0 { e.w64(h, 0x7e70_0001); } r(0) },
        "EtwEventUnregister" => |_e: &mut Emu| r(0), "EventUnregister" => |_e: &mut Emu| r(0), "EtwEventWrite" => |_e: &mut Emu| r(0), "EventWrite" => |_e: &mut Emu| r(0),
        "EtwEventWriteTransfer" => |_e: &mut Emu| r(0), "EventWriteTransfer" => |_e: &mut Emu| r(0), "EtwEventSetInformation" => |_e: &mut Emu| r(0), "EventSetInformation" => |_e: &mut Emu| r(0),
        "EtwEventEnabled" => |_e: &mut Emu| r(0), "EventEnabled" => |_e: &mut Emu| r(0), "EventProviderEnabled" => |_e: &mut Emu| r(0), "EtwEventProviderEnabled" => |_e: &mut Emu| r(0),
        "EtwRegisterTraceGuidsW" => |e: &mut Emu| { let h = e.arg(6); if h != 0 { e.w64(h, 0x7e70_0002); } r(0) }, "RegisterTraceGuidsW" => |e: &mut Emu| { let h = e.arg(6); if h != 0 { e.w64(h, 0x7e70_0002); } r(0) },
        "GetSecurityDescriptorDacl" => |e: &mut Emu| { let (pr, d, df) = (e.arg(1), e.arg(2), e.arg(3)); if pr != 0 { e.w32(pr, 0); } if d != 0 { e.wp(d, 0); } if df != 0 { e.w32(df, 0); } t() },
        "GetErrorInfo" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.wp(p, 0); } r(1) }, "SetErrorInfo" => |_e: &mut Emu| r(0),
        "CreateBoundaryDescriptorW" => |e: &mut Emu| r(e.new_handle(Obj::Other("boundary".into()))), "CreateBoundaryDescriptorA" => |e: &mut Emu| r(e.new_handle(Obj::Other("boundary".into()))),
        "AddSIDToBoundaryDescriptor" => |_e: &mut Emu| t(), "AddIntegrityLabelToBoundaryDescriptor" => |_e: &mut Emu| t(), "DeleteBoundaryDescriptor" => |_e: &mut Emu| r(0),
        "CreatePrivateNamespaceW" => |e: &mut Emu| { let n = e.s(2, true); r(e.new_handle(Obj::Other(format!("namespace {n}")))) },
        "OpenPrivateNamespaceW" => |e: &mut Emu| { e.set_last_error(2); f() }, "ClosePrivateNamespace" => |_e: &mut Emu| t(),
        "RegisterEventSourceW" => |e: &mut Emu| r(e.new_handle(Obj::Other("eventsource".into()))), "RegisterEventSourceA" => |e: &mut Emu| r(e.new_handle(Obj::Other("eventsource".into()))),
        "ReportEventW" => |_e: &mut Emu| t(), "ReportEventA" => |_e: &mut Emu| t(), "DeregisterEventSource" => |_e: &mut Emu| t(),
        "LoadStringW" => |e: &mut Emu| { let (b, n) = (e.arg(2), e.arg(3)); if b != 0 && n > 0 { e.w16(b, 0); } r(0) }, "LoadStringA" => |e: &mut Emu| { let (b, n) = (e.arg(2), e.arg(3)); if b != 0 && n > 0 { e.w8(b, 0); } r(0) },
        "GetThreadErrorMode" => |_e: &mut Emu| r(0),
        "RaiseFailFastException" => |e: &mut Emu| { let rec = e.arg(0); let c = if rec != 0 { e.r32(rec) } else { 0xC000_0602 }; e.note(format!("RaiseFailFastException({c:#x})")); e.exit_code = Some(c); R::Jump },
        "WerRegisterRuntimeExceptionModule" => |_e: &mut Emu| r(0), "WerUnregisterRuntimeExceptionModule" => |_e: &mut Emu| r(0),
        "QuirkIsEnabled3" => |_e: &mut Emu| r(0), "QuirkIsEnabled" => |_e: &mut Emu| r(0), "QuirkIsEnabled2" => |_e: &mut Emu| r(0),
        "AppPolicyGetClrCompat" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.w32(p, 0); } r(0) },
        "GetProcessWindowStation" => |_e: &mut Emu| r(0x30),
        // USEROBJECTFLAGS {fInherit, fReserved, dwFlags = WSF_VISIBLE} for UOI_FLAGS (1).
        "GetUserObjectInformationW" => |e: &mut Emu| { let (i, b, n, need) = (e.arg(1), e.arg(2), e.arg(3), e.arg(4)); if need != 0 { e.w32(need, 12); } if i == 1 && n >= 12 { e.w32(b, 0); e.w32(b + 4, 0); e.w32(b + 8, 1); return t(); } e.set_last_error(87); f() },
        "ImpersonateLoggedOnUser" => |_e: &mut Emu| t(), "RevertToSelf" => |_e: &mut Emu| t(), "DuplicateTokenEx" => |e: &mut Emu| { let p = e.arg(5); let h = e.new_handle(Obj::Other("token".into())); e.wp(p, h); t() },
        "OpenSCManagerA" => |e: &mut Emu| r(e.new_handle(Obj::Other("scm".into()))), "OpenSCManagerW" => |e: &mut Emu| r(e.new_handle(Obj::Other("scm".into()))),
        "CreateServiceA" => |e: &mut Emu| { let (n, bin) = (e.s(1, false), e.s(7, false)); e.ioc("driver", format!("CreateService {n} -> {bin}")); r(e.new_handle(Obj::Other(n))) },
        "CreateServiceW" => |e: &mut Emu| { let (n, bin) = (e.s(1, true), e.s(7, true)); e.ioc("driver", format!("CreateService {n} -> {bin}")); r(e.new_handle(Obj::Other(n))) },
        "OpenServiceA" => |e: &mut Emu| { let n = e.s(1, false); e.logln(&format!("  [OpenService {n}]")); r(0) }, "OpenServiceW" => |e: &mut Emu| { let n = e.s(1, true); e.logln(&format!("  [OpenService {n}]")); r(0) },
        "StartServiceA" => |_e: &mut Emu| t(), "StartServiceW" => |_e: &mut Emu| t(), "ControlService" => |_e: &mut Emu| t(), "DeleteService" => |_e: &mut Emu| t(), "CloseServiceHandle" => |_e: &mut Emu| t(),
        "QueryServiceStatus" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 28]); e.w32(p + 4, 1); t() },
        "StartServiceCtrlDispatcherA" => |_e: &mut Emu| f(), "StartServiceCtrlDispatcherW" => |_e: &mut Emu| f(),
        "ExitWindowsEx" => |e: &mut Emu| { let fl = e.arg(0); e.note(format!("ExitWindowsEx flags {fl:#x} (logoff/reboot/shutdown requested)")); t() },
        "InitiateSystemShutdownExW" => |e: &mut Emu| { e.note("InitiateSystemShutdownEx (reboot/shutdown requested)".into()); t() },
        "NtShutdownSystem" => |e: &mut Emu| { e.note("NtShutdownSystem".into()); r(0) },
        "SystemParametersInfoW" => |_e: &mut Emu| t(), "SystemParametersInfoA" => |_e: &mut Emu| t(),
    );
    // ---- user32 / gdi / shell / COM / crypto / misc
    reg!(m;
        "MessageBoxA" => |e: &mut Emu| { let (tx, ca) = (e.s(1, false), e.s(2, false)); e.note(format!("MessageBox [{ca}] {tx}")); r(1) },
        "MessageBoxW" => |e: &mut Emu| { let (tx, ca) = (e.s(1, true), e.s(2, true)); e.note(format!("MessageBox [{ca}] {tx}")); r(1) },
        "MessageBoxExA" => |e: &mut Emu| { let (tx, ca) = (e.s(1, false), e.s(2, false)); e.note(format!("MessageBox [{ca}] {tx}")); r(1) },
        "MessageBoxExW" => |e: &mut Emu| { let (tx, ca) = (e.s(1, true), e.s(2, true)); e.note(format!("MessageBox [{ca}] {tx}")); r(1) },
        "MessageBoxTimeoutW" => |e: &mut Emu| { let (tx, ca) = (e.s(1, true), e.s(2, true)); e.note(format!("MessageBox [{ca}] {tx}")); r(1) },
        "MessageBeep" => |_e: &mut Emu| t(), "Beep" => |_e: &mut Emu| t(),
        "FindWindowA" => |e: &mut Emu| { let (c, w) = (e.s(0, false), e.s(1, false)); e.logln(&format!("  [FindWindow {c:?} {w:?}]")); r(0) },
        "FindWindowW" => |e: &mut Emu| { let (c, w) = (e.s(0, true), e.s(1, true)); e.logln(&format!("  [FindWindow {c:?} {w:?}]")); r(0) },
        "FindWindowExA" => |_e: &mut Emu| r(0), "FindWindowExW" => |_e: &mut Emu| r(0),
        "GetForegroundWindow" => |_e: &mut Emu| r(0x10020), "GetDesktopWindow" => |_e: &mut Emu| r(0x10010), "GetShellWindow" => |_e: &mut Emu| r(0x10030), "GetActiveWindow" => |_e: &mut Emu| r(0),
        "ShowWindow" => |_e: &mut Emu| t(), "UpdateWindow" => |_e: &mut Emu| t(), "SetForegroundWindow" => |_e: &mut Emu| t(), "IsWindowVisible" => |_e: &mut Emu| t(), "IsWindow" => |_e: &mut Emu| t(),
        "GetWindowThreadProcessId" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.w32(p, 4012); } r(0x2000) },
        "GetWindowTextA" => |_e: &mut Emu| r(0), "GetWindowTextW" => |_e: &mut Emu| r(0), "GetWindowTextLengthW" => |_e: &mut Emu| r(0), "GetClassNameW" => |_e: &mut Emu| r(0), "GetClassNameA" => |_e: &mut Emu| r(0),
        "SetWindowTextA" => |_e: &mut Emu| t(), "SetWindowTextW" => |_e: &mut Emu| t(), "EnumWindows" => |_e: &mut Emu| t(), "EnumChildWindows" => |_e: &mut Emu| t(),
        "GetWindowRect" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 16]); e.w32(p + 8, 1920); e.w32(p + 12, 1080); t() },
        "GetClientRect" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 16]); e.w32(p + 8, 1920); e.w32(p + 12, 1080); t() },
        "GetSystemMetrics" => |e: &mut Emu| r(match e.arg(0) { 0 | 78 => 1920, 1 | 79 => 1080, 80 => 1, 43 => 3, _ => 0 }),
        "GetCursorPos" => |e: &mut Emu| { let p = e.arg(0); let k = (e.icount() / 50_000_000) as u32; e.w32(p, 400 + k % 300); e.w32(p + 4, 300 + k % 200); t() },
        "GetAsyncKeyState" => |_e: &mut Emu| r(0), "GetKeyState" => |_e: &mut Emu| r(0), "GetKeyboardState" => |_e: &mut Emu| t(), "MapVirtualKeyA" => |_e: &mut Emu| r(0), "MapVirtualKeyW" => |_e: &mut Emu| r(0),
        "GetLastInputInfo" => |e: &mut Emu| { let p = e.arg(0); let v = e.now_ms() as u32 + 3_600_000 - 2000; e.w32(p + 4, v); t() },
        "RegisterClassA" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) }, "RegisterClassW" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) },
        "RegisterClassExA" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) }, "RegisterClassExW" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) },
        "UnregisterClassA" => |_e: &mut Emu| t(), "UnregisterClassW" => |_e: &mut Emu| t(),
        "CreateWindowExA" => |e: &mut Emu| { let (c, w) = (e.s(1, false), e.s(2, false)); e.logln(&format!("  [CreateWindow {c:?} {w:?}]")); r(0x20040) },
        "CreateWindowExW" => |e: &mut Emu| { let (c, w) = (e.s(1, true), e.s(2, true)); e.logln(&format!("  [CreateWindow {c:?} {w:?}]")); r(0x20040) },
        "DestroyWindow" => |_e: &mut Emu| t(), "DefWindowProcA" => |_e: &mut Emu| r(0), "DefWindowProcW" => |_e: &mut Emu| r(0),
        "GetMessageA" => |_e: &mut Emu| r(0), "GetMessageW" => |_e: &mut Emu| r(0), "PeekMessageA" => |_e: &mut Emu| r(0), "PeekMessageW" => |_e: &mut Emu| r(0),
        "TranslateMessage" => |_e: &mut Emu| t(), "DispatchMessageA" => |_e: &mut Emu| r(0), "DispatchMessageW" => |_e: &mut Emu| r(0), "PostQuitMessage" => |_e: &mut Emu| r(0),
        "PostMessageA" => |_e: &mut Emu| t(), "PostMessageW" => |_e: &mut Emu| t(), "SendMessageA" => |_e: &mut Emu| r(0), "SendMessageW" => |_e: &mut Emu| r(0),
        "SetWindowLongPtrA" => |_e: &mut Emu| r(0), "SetWindowLongPtrW" => |_e: &mut Emu| r(0), "GetWindowLongPtrA" => |_e: &mut Emu| r(0), "GetWindowLongPtrW" => |_e: &mut Emu| r(0),
        "SetTimer" => |_e: &mut Emu| r(1), "KillTimer" => |_e: &mut Emu| t(), "LoadCursorA" => |_e: &mut Emu| r(0x10003), "LoadCursorW" => |_e: &mut Emu| r(0x10003), "LoadIconA" => |_e: &mut Emu| r(0x10005), "LoadIconW" => |_e: &mut Emu| r(0x10005),
        "SetWindowsHookExA" => |e: &mut Emu| { let id = e.arg(0) as i32; e.note(format!("SetWindowsHookEx id {id} {}", hook_name(id))); r(0x30001) },
        "SetWindowsHookExW" => |e: &mut Emu| { let id = e.arg(0) as i32; e.note(format!("SetWindowsHookEx id {id} {}", hook_name(id))); r(0x30001) },
        "UnhookWindowsHookEx" => |_e: &mut Emu| t(), "CallNextHookEx" => |_e: &mut Emu| r(0), "RegisterHotKey" => |_e: &mut Emu| t(),
        "OpenClipboard" => |_e: &mut Emu| t(), "CloseClipboard" => |_e: &mut Emu| t(), "EmptyClipboard" => |_e: &mut Emu| t(),
        "GetClipboardData" => |e: &mut Emu| { e.note("GetClipboardData (clipboard access)".into()); r(0) }, "SetClipboardData" => |e: &mut Emu| { e.note("SetClipboardData (clipper?)".into()); r(e.arg(1)) },
        "IsClipboardFormatAvailable" => |_e: &mut Emu| r(0), "AddClipboardFormatListener" => |e: &mut Emu| { e.note("AddClipboardFormatListener (clipboard monitor)".into()); t() },
        "GetDC" => |_e: &mut Emu| r(0x40001), "GetWindowDC" => |_e: &mut Emu| r(0x40001), "ReleaseDC" => |_e: &mut Emu| r(1), "CreateCompatibleDC" => |_e: &mut Emu| r(0x40002), "DeleteDC" => |_e: &mut Emu| t(),
        "CreateCompatibleBitmap" => |_e: &mut Emu| r(0x50001), "SelectObject" => |_e: &mut Emu| r(0x50002), "DeleteObject" => |_e: &mut Emu| t(),
        "BitBlt" => |e: &mut Emu| { e.note("BitBlt (screen capture?)".into()); t() }, "GetDeviceCaps" => |e: &mut Emu| r(match e.arg(1) { 8 | 118 => 1920, 10 | 117 => 1080, 12 => 32, _ => 0 }),
        // Screen captures come back black: fill the caller's buffer with zeros, sized from its BITMAPINFOHEADER.
        "GetDIBits" => |e: &mut Emu| { let (lines, bits, bmi) = (e.arg(3) as u32, e.arg(4), e.arg(5)); let (w, bpp) = (e.r32(bmi + 4) as i32, e.r16(bmi + 14).max(1) as u32); let stride = ((w.unsigned_abs() * bpp + 31) / 32) * 4; if bits == 0 { let h = (e.r32(bmi + 8) as i32).unsigned_abs().max(1); e.w32(bmi + 20, stride * h); return r(1); } e.write(bits, &vec![0; (stride * lines) as usize]); r(lines as u64) },
        "CreateDCA" => |_e: &mut Emu| r(0x40003), "CreateDCW" => |_e: &mut Emu| r(0x40003),
        // Headless fake GPU: D3D11/DXGI objects are fake COM objects whose methods succeed and do nothing.
        "D3D11CreateDeviceAndSwapChain" => |e: &mut Emu| { e.logln("  [fake D3D11 device + swapchain]"); for (i, n) in [(8usize, "IDXGISwapChain"), (9, "ID3D11Device"), (11, "ID3D11DeviceContext")] { com::out(e, i, com::iface(n)); } let fl = e.arg(10); if fl > 0x10000 { e.w32(fl, 0xb000); } r(0) },
        "D3D11CreateDevice" => |e: &mut Emu| { e.logln("  [fake D3D11 device]"); for (i, n) in [(7usize, "ID3D11Device"), (9, "ID3D11DeviceContext")] { com::out(e, i, com::iface(n)); } let fl = e.arg(8); if fl > 0x10000 { e.w32(fl, 0xb000); } r(0) },
        "D3D12CreateDevice" => |_e: &mut Emu| r(0x887A_0004), "Direct3DCreate9" => |_e: &mut Emu| r(0), "Direct3DCreate9Ex" => |_e: &mut Emu| r(0x8876_086A),
        "CreateDXGIFactory" => |e: &mut Emu| dxgi_factory(e, 0), "CreateDXGIFactory1" => |e: &mut Emu| dxgi_factory(e, 0),
        "CreateDXGIFactory2" => |e: &mut Emu| dxgi_factory(e, 1),
        "D3DCompile" => |e: &mut Emu| { com::out(e, 9, com::iface("ID3D10Blob")); r(0) },
        "GetWindowLongW" => |_e: &mut Emu| r(0), "GetWindowLongA" => |_e: &mut Emu| r(0), "SetWindowLongW" => |_e: &mut Emu| r(0), "SetWindowLongA" => |_e: &mut Emu| r(0),
        "SetLayeredWindowAttributes" => |_e: &mut Emu| t(), "DwmExtendFrameIntoClientArea" => |_e: &mut Emu| r(0), "DwmIsCompositionEnabled" => |e: &mut Emu| { let p = e.arg(0); e.w32(p, 1); r(0) },
        "SetThreadDpiAwarenessContext" => |_e: &mut Emu| r(0x12), "SetProcessDpiAwarenessContext" => |_e: &mut Emu| t(), "SetProcessDPIAware" => |_e: &mut Emu| t(), "SetProcessDpiAwareness" => |_e: &mut Emu| r(0),
        "GetDpiForWindow" => |_e: &mut Emu| r(96), "GetDpiForSystem" => |_e: &mut Emu| r(96), "MonitorFromWindow" => |_e: &mut Emu| r(0x10001), "MonitorFromPoint" => |_e: &mut Emu| r(0x10001),
        "GetMonitorInfoW" => |e: &mut Emu| { let p = e.arg(1); e.write(p + 4, &[0; 32]); e.w32(p + 12, 1920); e.w32(p + 16, 1080); e.w32(p + 28, 1920); e.w32(p + 32, 1040); t() },
        "SetWindowPos" => |_e: &mut Emu| t(), "MoveWindow" => |_e: &mut Emu| t(), "SetCapture" => |_e: &mut Emu| r(0), "ReleaseCapture" => |_e: &mut Emu| t(), "ScreenToClient" => |_e: &mut Emu| t(), "ClientToScreen" => |_e: &mut Emu| t(),
        "TrackMouseEvent" => |_e: &mut Emu| t(), "SetCursor" => |_e: &mut Emu| r(0), "ShowCursor" => |_e: &mut Emu| r(0), "GetFocus" => |_e: &mut Emu| r(0x20040), "SetFocus" => |_e: &mut Emu| r(0),
        "InvalidateRect" => |_e: &mut Emu| t(), "BeginPaint" => |_e: &mut Emu| r(0x40001), "EndPaint" => |_e: &mut Emu| t(), "GetUpdateRect" => |_e: &mut Emu| r(0), "EnumDisplayDevicesW" => |_e: &mut Emu| f(), "EnumDisplayDevicesA" => |_e: &mut Emu| f(), "EnumDisplaySettingsW" => |_e: &mut Emu| f(),
        "SHGetFolderPathA" => |e: &mut Emu| { let (c, b) = (e.arg(1), e.arg(4)); let p = csidl(c as u32); e.put_cstr(b, &p); r(0) },
        "SHGetFolderPathW" => |e: &mut Emu| { let (c, b) = (e.arg(1), e.arg(4)); let p = csidl(c as u32); e.put_wstr(b, &p); r(0) },
        "SHGetSpecialFolderPathA" => |e: &mut Emu| { let (b, c) = (e.arg(1), e.arg(2)); let p = csidl(c as u32); e.put_cstr(b, &p); t() },
        "SHGetSpecialFolderPathW" => |e: &mut Emu| { let (b, c) = (e.arg(1), e.arg(2)); let p = csidl(c as u32); e.put_wstr(b, &p); t() },
        "SHGetKnownFolderPath" => |e: &mut Emu| { let (g, out) = (e.arg(0), e.arg(3)); let d1 = e.r32(g); let p = known_folder(d1); let a = e.heap_alloc(p.len() as u64 * 2 + 2, false); e.put_wstr(a, &p); e.wp(out, a); r(0) },
        // XInput: no controller attached (ERROR_DEVICE_NOT_CONNECTED)
        "XInputGetState" => |_e: &mut Emu| r(1167), "XInputGetCapabilities" => |_e: &mut Emu| r(1167), "XInputGetCapabilitiesEx" => |_e: &mut Emu| r(1167),
        "XInputGetBatteryInformation" => |_e: &mut Emu| r(1167), "XInputGetKeystroke" => |_e: &mut Emu| r(1167), "XInputSetState" => |_e: &mut Emu| r(1167), "XInputEnable" => |_e: &mut Emu| r(0),
        "SHCreateDirectoryExA" => |_e: &mut Emu| r(0), "SHCreateDirectoryExW" => |_e: &mut Emu| r(0), "SHFileOperationW" => |_e: &mut Emu| r(0),
        "CommandLineToArgvW" => |e: &mut Emu| { let (s, pn) = (e.s(0, true), e.arg(1)); let args = split_args(&s); let n = args.len(); let ps = e.ps(); let tbl = e.heap_alloc(ps * n as u64 + ps, true); for (i, a) in args.iter().enumerate() { let p = e.misc_wstr(a); e.wp(tbl + ps * i as u64, p); } e.w32(pn, n as u32); r(tbl) },
        "PathCombineA" => |e: &mut Emu| { let (d, a, b) = (e.arg(0), e.s(1, false), e.s(2, false)); let s = format!("{}\\{}", a.trim_end_matches('\\'), b); e.put_cstr(d, &s); r(d) },
        "PathCombineW" => |e: &mut Emu| { let (d, a, b) = (e.arg(0), e.s(1, true), e.s(2, true)); let s = format!("{}\\{}", a.trim_end_matches('\\'), b); e.put_wstr(d, &s); r(d) },
        "PathAppendA" => |e: &mut Emu| { let (d, b) = (e.arg(0), e.s(1, false)); let s = format!("{}\\{}", e.cstr(d).trim_end_matches('\\'), b); e.put_cstr(d, &s); t() },
        "PathAppendW" => |e: &mut Emu| { let (d, b) = (e.arg(0), e.s(1, true)); let s = format!("{}\\{}", e.wstr(d).trim_end_matches('\\'), b); e.put_wstr(d, &s); t() },
        "PathFindFileNameA" => |e: &mut Emu| { let a = e.arg(0); let s = e.cstr(a); r(a + s.rfind('\\').map_or(0, |i| i as u64 + 1)) },
        "PathFindFileNameW" => |e: &mut Emu| { let a = e.arg(0); let s: Vec<u16> = e.wstr(a).encode_utf16().collect(); r(a + 2 * s.iter().rposition(|&c| c == b'\\' as u16).map_or(0, |i| i as u64 + 1)) },
        "PathRemoveFileSpecA" => |e: &mut Emu| { let a = e.arg(0); let s = e.cstr(a); if let Some(i) = s.rfind('\\') { e.w8(a + i as u64, 0); } t() },
        "PathRemoveFileSpecW" => |e: &mut Emu| { let a = e.arg(0); let s: Vec<u16> = e.wstr(a).encode_utf16().collect(); if let Some(i) = s.iter().rposition(|&c| c == b'\\' as u16) { e.w16(a + 2 * i as u64, 0); } t() },
        "StrChrW" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u16); let v: Vec<u16> = e.wstr(a).encode_utf16().collect(); r(v.iter().position(|&x| x == c).map_or(0, |i| a + 2 * i as u64)) },
        "StrChrA" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(1) as u8); let v = e.cstr(a); r(v.bytes().position(|x| x == c).map_or(0, |i| a + i as u64)) },
        "StrRChrW" => |e: &mut Emu| { let (a, c) = (e.arg(0), e.arg(2) as u16); let v: Vec<u16> = e.wstr(a).encode_utf16().collect(); r(v.iter().rposition(|&x| x == c).map_or(0, |i| a + 2 * i as u64)) },
        "StrStrW" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.s(1, true)); let s = e.wstr(a); r(s.find(&b).map_or(0, |i| a + 2 * s[..i].encode_utf16().count() as u64)) },
        "StrToIntW" => |e: &mut Emu| { let s = e.s(0, true); r(crate::api::net::atoi_pub(&s) as u64) }, "StrToIntA" => |e: &mut Emu| { let s = e.s(0, false); r(crate::api::net::atoi_pub(&s) as u64) },
        "StrToIntExW" => |e: &mut Emu| { let (s, fl, out) = (e.s(0, true), e.arg(1), e.arg(2)); let t_ = s.trim(); let v = if fl & 1 != 0 && (t_.starts_with("0x") || t_.starts_with("0X")) { i64::from_str_radix(&t_[2..], 16).unwrap_or(0) } else { crate::api::net::atoi_pub(t_) }; if out != 0 { e.w32(out, v as u32); } t() },
        "StrCmpW" => |e: &mut Emu| { let (a, b) = (e.s(0, true), e.s(1, true)); r(match a.cmp(&b) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 }) },
        "StrCmpIW" => |e: &mut Emu| { let (a, b) = (e.s(0, true).to_lowercase(), e.s(1, true).to_lowercase()); r(match a.cmp(&b) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 }) },
        "StrCmpNW" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, true).chars().take(n).collect(), e.s(1, true).chars().take(n).collect()); r(match a.cmp(&b) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 }) },
        "StrCmpNIW" => |e: &mut Emu| { let n = e.arg(2) as usize; let (a, b): (String, String) = (e.s(0, true).to_lowercase().chars().take(n).collect(), e.s(1, true).to_lowercase().chars().take(n).collect()); r(match a.cmp(&b) { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 }) },
        "CopySid" => |e: &mut Emu| { let (n, d, s_) = (e.arg(0), e.arg(1), e.arg(2)); let k = 8 + 4 * e.r8(s_ + 1) as u64; if n < k { e.set_last_error(122); return f(); } let b = e.read(s_, k as usize).unwrap_or_default(); e.write(d, &b); t() },
        "IsProcessInJob" => |e: &mut Emu| { let p = e.arg(2); if p != 0 { e.w32(p, 0); } t() },
        "CreateMemoryResourceNotification" => |e: &mut Emu| r(e.new_handle(Obj::Event { set: false, manual: true, name: String::new() })),
        "QueryMemoryResourceNotification" => |e: &mut Emu| { let p = e.arg(1); if p != 0 { e.w32(p, 0); } t() },
        "WTSEnumerateProcessesW" => |e: &mut Emu| { e.set_last_error(5); f() },
        "PathIsURLW" => |e: &mut Emu| { let s = e.s(0, true); r(is_url(&s) as u64) }, "PathIsURLA" => |e: &mut Emu| { let s = e.s(0, false); r(is_url(&s) as u64) },
        "UrlIsW" => |e: &mut Emu| { let (s, t_) = (e.s(0, true), e.arg(1)); r(match t_ { 2 | 3 => s.to_lowercase().starts_with("file:"), _ => is_url(&s) } as u64) },
        "UrlCanonicalizeW" => |e: &mut Emu| { let (s, o, pn) = (e.s(0, true), e.arg(1), e.arg(2)); let u = url_canon(&s); url_out(e, &u, o, pn) },
        "UrlUnescapeW" => |e: &mut Emu| { let (a, o, pn, fl) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3)); let s = e.wstr(a); let u = url_unescape(&s); if fl & 0x10_0000 != 0 { e.put_wstr(a, &u); return r(0); } url_out(e, &u, o, pn) },
        "UrlCreateFromPathW" => |e: &mut Emu| { let (s, o, pn) = (e.s(0, true), e.arg(1), e.arg(2)); let u = url_canon(&s); url_out(e, &u, o, pn) },
        "PathCreateFromUrlW" => |e: &mut Emu| { let (s, o, pn) = (e.s(0, true), e.arg(1), e.arg(2)); let p = url_unescape(s.strip_prefix("file:///").or_else(|| s.strip_prefix("file://")).unwrap_or(&s)).replace('/', "\\"); url_out(e, &p, o, pn) },
        "PathFindExtensionW" => |e: &mut Emu| { let a = e.arg(0); let v: Vec<u16> = e.wstr(a).encode_utf16().collect(); let base = v.iter().rposition(|&c| c == b'\\' as u16).map_or(0, |i| i + 1); r(a + 2 * v[base..].iter().rposition(|&c| c == b'.' as u16).map_or(v.len(), |i| base + i) as u64) },
        "PathFindExtensionA" => |e: &mut Emu| { let a = e.arg(0); let v = e.cstr(a); let base = v.rfind('\\').map_or(0, |i| i + 1); r(a + v[base..].rfind('.').map_or(v.len(), |i| base + i) as u64) },
        "PathIsRelativeW" => |e: &mut Emu| { let s = e.s(0, true); r((!(s.starts_with('\\') || s.as_bytes().get(1) == Some(&b':'))) as u64) },
        "PathIsRelativeA" => |e: &mut Emu| { let s = e.s(0, false); r((!(s.starts_with('\\') || s.as_bytes().get(1) == Some(&b':'))) as u64) },
        "PathRemoveBackslashW" => |e: &mut Emu| { let a = e.arg(0); let v: Vec<u16> = e.wstr(a).encode_utf16().collect(); let n = v.len(); if n > 0 && v[n - 1] == b'\\' as u16 && !(n == 3 && v[1] == b':' as u16) { e.w16(a + 2 * (n as u64 - 1), 0); return r(a + 2 * (n as u64 - 1)); } r(a + 2 * n.saturating_sub(1) as u64) },
        "PathAddBackslashW" => |e: &mut Emu| { let a = e.arg(0); let v: Vec<u16> = e.wstr(a).encode_utf16().collect(); let n = v.len() as u64; if v.last() != Some(&(b'\\' as u16)) { e.w16(a + 2 * n, b'\\' as u16); e.w16(a + 2 * n + 2, 0); return r(a + 2 * n + 2); } r(a + 2 * n) },
        "PathIsDirectoryW" => |e: &mut Emu| { let n = norm_path(&e.s(0, true)); r(if is_dir(e, &n) { 0x10 } else { 0 }) },
        "UrlCombineW" => |e: &mut Emu| { let (b, rel, o, pn) = (e.s(0, true), e.s(1, true), e.arg(2), e.arg(3)); let u = if is_url(&rel) || rel.is_empty() { if rel.is_empty() { b } else { rel } } else { format!("{}/{}", b.rsplit_once('/').map_or(b.as_str(), |(d, _)| d), rel.trim_start_matches('/')) }; url_out(e, &u, o, pn) },
        "OpenFileMappingW" => |e: &mut Emu| { let n = e.s(2, true); e.logln(&format!("  [OpenFileMapping {n}: not found]")); e.set_last_error(2); f() },
        "OpenFileMappingA" => |e: &mut Emu| { e.set_last_error(2); f() },
        "UrlEscapeW" => |e: &mut Emu| { let (s, o, pn) = (e.s(0, true), e.arg(1), e.arg(2)); let u = s.replace('%', "%25").replace(' ', "%20"); url_out(e, &u, o, pn) },
        // x87 | SSE | AVX: matches the guest CPUID (AVX-512, AMX and PKRU state are hidden).
        "GetEnabledXStateFeatures" => |_e: &mut Emu| r(7), "RtlGetEnabledExtendedFeatures" => |e: &mut Emu| r(e.arg(0) & 7),
        // UrlGetPart(url, out, &cch, part, flags): 1 scheme, 2 host, 3 user, 4 password, 5 port, 6 query.
        "UrlGetPartW" => |e: &mut Emu| { let (s, o, pn, part) = (e.s(0, true), e.arg(1), e.arg(2), e.arg(3)); let v = url_part(&s, part as u32); url_out(e, &v, o, pn) },
        "RoInitialize" => |_e: &mut Emu| r(0), "RoUninitialize" => |_e: &mut Emu| r(0),
        // No COM apartment objects exist: CO_E_NOTINITIALIZED, like a thread that never called CoInitialize.
        "CoGetContextToken" => |e: &mut Emu| { let p = e.arg(0); if p != 0 { e.wp(p, 0); } r(0x8004_01F0) },
        "StrStrIA" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.s(1, false)); let s = e.cstr(a); r(s.to_lowercase().find(&b.to_lowercase()).map_or(0, |i| a + i as u64)) },
        "StrStrIW" => |e: &mut Emu| { let (a, b) = (e.arg(0), e.s(1, true)); let s = e.wstr(a); r(s.to_lowercase().find(&b.to_lowercase()).map_or(0, |i| a + 2 * s[..i].encode_utf16().count() as u64)) },
        "CoInitialize" => |_e: &mut Emu| r(0), "CoInitializeEx" => |_e: &mut Emu| r(0), "OleInitialize" => |_e: &mut Emu| r(0), "CoUninitialize" => |_e: &mut Emu| r(0), "OleUninitialize" => |_e: &mut Emu| r(0),
        "CoInitializeSecurity" => |_e: &mut Emu| r(0), "CoSetProxyBlanket" => |_e: &mut Emu| r(0),
        "CoCreateInstance" => |e: &mut Emu| { let g = e.arg(0); let s = guid(e, g); e.logln(&format!("  [CoCreateInstance {s}]")); let p = e.arg(4); if p != 0 { e.wp(p, 0); } r(0x8004_0154) },
        "CLSIDFromString" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 16]); r(0) }, "CLSIDFromProgID" => |e: &mut Emu| { let p = e.arg(1); e.write(p, &[0; 16]); r(0x800401F3) },
        "SysAllocString" => |e: &mut Emu| { let s = e.s(0, true); r(bstr(e, &s)) }, "SysAllocStringLen" => |e: &mut Emu| { let (p, n) = (e.arg(0), e.arg(1)); let s = if p == 0 { "\0".repeat(n as usize) } else { e.wstr_n(p, n as usize) }; r(bstr(e, &s)) },
        "SysFreeString" => |_e: &mut Emu| r(0), "SysStringLen" => |e: &mut Emu| { let p = e.arg(0); r(if p == 0 { 0 } else { e.r32(p - 4) as u64 / 2 }) },
        "VariantInit" => |e: &mut Emu| { let p = e.arg(0); let n = e.o(24, 16); e.write(p, &vec![0; n as usize]); r(0) }, "VariantClear" => |_e: &mut Emu| r(0),
        "CryptAcquireContextA" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0x7001); t() }, "CryptAcquireContextW" => |e: &mut Emu| { let p = e.arg(0); e.wp(p, 0x7001); t() },
        "CryptReleaseContext" => |_e: &mut Emu| t(),
        "CryptGenRandom" => |e: &mut Emu| { let (n, b) = (e.arg(1), e.arg(2)); rand_fill(e, b, n); t() },
        "SystemFunction036" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); rand_fill(e, b, n); t() },
        "ProcessPrng" => |e: &mut Emu| { let (b, n) = (e.arg(0), e.arg(1)); rand_fill(e, b, n); t() },
        "BCryptGenRandom" => |e: &mut Emu| { let (b, n) = (e.arg(1), e.arg(2)); rand_fill(e, b, n); r(0) },
        "BCryptOpenAlgorithmProvider" => |e: &mut Emu| { let (p, a) = (e.arg(0), e.s(1, true)); e.logln(&format!("  [BCrypt algorithm {a}]")); e.wp(p, 0x7002); r(0) },
        "BCryptGetFipsAlgorithmMode" => |e: &mut Emu| { let p = e.arg(0); if p != 0 { e.w8(p, 0); } r(0) },
        "CryptGetDefaultProviderW" => |e: &mut Emu| { let (b, pn) = (e.arg(3), e.arg(4)); let n = "Microsoft Enhanced RSA and AES Cryptographic Provider"; let need = (n.encode_utf16().count() as u32 + 1) * 2; let cap = e.r32(pn); e.w32(pn, need); if b == 0 { return t(); } if cap < need { e.set_last_error(234); return f(); } e.put_wstr(b, n); t() },
        "BCryptCloseAlgorithmProvider" => |_e: &mut Emu| r(0), "BCryptSetProperty" => |_e: &mut Emu| r(0),
        "CryptStringToBinaryA" => |e: &mut Emu| { let (s, n, fl, b, pn) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let st = if n == 0 { e.cstr(s) } else { String::from_utf8_lossy(&e.read(s, n as usize).unwrap_or_default()).into_owned() }; s2b(e, &st, fl as u32, b, pn) },
        "CryptStringToBinaryW" => |e: &mut Emu| { let (s, n, fl, b, pn) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let st = if n == 0 { e.wstr(s) } else { e.wstr_n(s, n as usize) }; s2b(e, &st, fl as u32, b, pn) },
        "CryptBinaryToStringA" => |e: &mut Emu| { let (b, n, fl, out, pn) = (e.arg(0), e.arg(1), e.arg(2), e.arg(3), e.arg(4)); let d = e.read(b, n as usize).unwrap_or_default(); let s = if fl & 0xf == 1 { b64e(&d) } else { d.iter().map(|x| format!("{x:02x}")).collect() }; let cap = e.r32(pn) as u64; if out == 0 || cap <= s.len() as u64 { e.w32(pn, s.len() as u32 + 1); return if out == 0 { t() } else { f() }; } e.put_cstr(out, &s); e.w32(pn, s.len() as u32); t() },
        "CryptProtectData" => |e: &mut Emu| { e.note("CryptProtectData".into()); f() }, "CryptUnprotectData" => |e: &mut Emu| { e.note("CryptUnprotectData (DPAPI decrypt: credential theft?)".into()); f() },
        "GetSystemPowerStatus" => |e: &mut Emu| { let p = e.arg(0); e.write(p, &[1, 8, 100, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]); t() },
        "timeBeginPeriod" => |_e: &mut Emu| r(0), "timeEndPeriod" => |_e: &mut Emu| r(0),
        "GetFileVersionInfoSizeW" => |_e: &mut Emu| r(0), "GetFileVersionInfoSizeA" => |_e: &mut Emu| r(0),
        "UuidCreate" => |e: &mut Emu| { let p = e.arg(0); rand_fill(e, p, 16); r(0) }, "CoCreateGuid" => |e: &mut Emu| { let p = e.arg(0); rand_fill(e, p, 16); r(0) },
        "StringFromGUID2" => |e: &mut Emu| { let (g, b) = (e.arg(0), e.arg(1)); let s = guid(e, g); e.put_wstr(b, &s); r(39) },
        // No dial-up (RAS) connections.
        "RasEnumConnectionsW" => |e: &mut Emu| { let (b, pc) = (e.arg(1), e.arg(2)); if pc != 0 { e.w32(pc, 0); } let _ = b; r(0) }, "RasEnumConnectionsA" => |e: &mut Emu| { let pc = e.arg(2); if pc != 0 { e.w32(pc, 0); } r(0) },
        "RasGetConnectStatusW" => |_e: &mut Emu| r(6), "RasGetConnectStatusA" => |_e: &mut Emu| r(6), "RasConnectionNotificationW" => |_e: &mut Emu| r(0), "RasConnectionNotificationA" => |_e: &mut Emu| r(0),
        "GetNetworkParams" => |e: &mut Emu| net_params(e),
        "GetAdaptersInfo" => |e: &mut Emu| { let pn = e.arg(1); e.w32(pn, 0); r(232) }, "GetAdaptersAddresses" => |e: &mut Emu| { let pn = e.arg(4); e.w32(pn, 0); r(232) },
        "NetUserGetInfo" => |_e: &mut Emu| r(2221), "NetApiBufferFree" => |_e: &mut Emu| r(0),
        "WTSGetActiveConsoleSessionId" => |_e: &mut Emu| r(1), "ProcessIdToSessionId" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 1); t() },
        // No manifest information for the process default activation context.
        "QueryActCtxW" => |e: &mut Emu| { let n = e.arg(6); if n > 0x10000 { e.wp(n, 0); } e.set_last_error(1168); f() },
        "SetFileApisToOEM" => |_e: &mut Emu| r(0), "SetFileApisToANSI" => |_e: &mut Emu| r(0), "AreFileApisANSI" => |_e: &mut Emu| t(),
        "GlobalAddAtomA" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) }, "GlobalAddAtomW" => |e: &mut Emu| { e.atom += 1; r(e.atom as u64) }, "GlobalFindAtomA" => |_e: &mut Emu| r(0), "GlobalFindAtomW" => |_e: &mut Emu| r(0), "GlobalDeleteAtom" => |_e: &mut Emu| r(0),
        "NtQueryDefaultLocale" => |e: &mut Emu| { let p = e.arg(1); e.w32(p, 0x409); r(0) }, "NtQueryDefaultUILanguage" => |e: &mut Emu| { let p = e.arg(0); e.w16(p, 0x409); r(0) },
        "NtQueryInstallUILanguage" => |e: &mut Emu| { let p = e.arg(0); e.w16(p, 0x409); r(0) },
        "NtQueryPerformanceCounter" => |e: &mut Emu| { let (p, fq) = (e.arg(0), e.arg(1)); let v = e.now_ms() * 10_000; e.w64(p, v); if fq != 0 { e.w64(fq, 10_000_000); } r(0) },
        "NtQueryTimerResolution" => |e: &mut Emu| { let (a, b, c) = (e.arg(0), e.arg(1), e.arg(2)); e.w32(a, 156250); e.w32(b, 5000); e.w32(c, 156250); r(0) },
        "NtSetTimerResolution" => |e: &mut Emu| { let p = e.arg(2); e.w32(p, 156250); r(0) },
        "NtOpenThreadToken" => |_e: &mut Emu| r(0xC000_007C), "NtOpenThreadTokenEx" => |_e: &mut Emu| r(0xC000_007C),
        "NtQueryKey" => |_e: &mut Emu| r(0xC000_0034), "NtNotifyChangeKey" => |_e: &mut Emu| r(0),
        "NtOpenSection" => |_e: &mut Emu| r(0xC000_0034), "NtQuerySection" => |_e: &mut Emu| r(0xC000_0008),
        "NtCreateIoCompletion" => |e: &mut Emu| { let p = e.arg(0); let h = e.new_handle(Obj::Other("iocp".into())); e.wp(p, h); r(0) },
        "NtSetIoCompletion" => |e: &mut Emu| { let (h, k, v) = (e.arg(0), e.arg(1), e.arg(2)); e.note(format!("NtSetIoCompletion(handle {h:#x}, key {k:#x}, ctx {v:#x}) (thread-pool injection?)")); r(0) },
    );
}

// ---------------------------------------------------------------- helpers

fn create_file(e: &mut Emu, p: &str, acc: u32, disp: u32) -> R {
    let n = norm_path(p);
    proc_image(e, &n);
    if p.starts_with("\\\\.\\") || p.starts_with("\\\\?\\GLOBALROOT") || n.starts_with("\\device\\") {
        e.note(format!("open device {p} (access {acc:#x})"));
        if p.to_lowercase().contains("pipe") { return r(e.new_handle(Obj::File { path: p.into(), pos: 0, write: true, dir: false })); }
        e.set_last_error(2); return r(u64::MAX);
    }
    if n.ends_with('\\') || n == "c:" || !e.vfs.contains_key(&n) && is_dir(e, &n) { return r(e.new_handle(Obj::File { path: n.trim_end_matches('\\').to_string(), pos: 0, write: false, dir: true })); }
    let exists = e.vfs.contains_key(&n) || host_readable(e, &n).is_some();
    let write = acc & 0x4000_0000 != 0 || acc & 0x1000_0000 != 0 || acc & 2 != 0 || matches!(disp, 1 | 2);
    match disp {
        3 | 5 if !exists => { e.logln(&format!("  [open {p}: not found]")); e.set_last_error(2); return r(u64::MAX); }
        1 if exists => { e.set_last_error(80); return r(u64::MAX); }
        2 | 5 => { e.vfs.insert(n.clone(), vec![]); }
        _ => { if !exists { e.vfs.insert(n.clone(), vec![]); } }
    }
    if !e.vfs.contains_key(&n) { if let Some(d) = host_readable(e, &n) { e.vfs.insert(n.clone(), d); } }
    // CA bundles (OpenSSL/Python/Node...) trust the winemu CA, so TLS to the fake peer can be decrypted.
    if let Some(d) = e.vfs.get_mut(&n) {
        if d.len() < 8 << 20 && memchr::memmem::find(d, b"-----BEGIN CERTIFICATE-----").is_some() {
            let pem = crate::api::peer::ca_pem();
            if memchr::memmem::find(d, &pem.as_bytes()[..pem.len().min(200)]).is_none() { d.extend_from_slice(b"\n"); d.extend_from_slice(pem.as_bytes()); }
        }
    }
    if write { e.ioc("file", p.to_string()); } else { e.logln(&format!("  [open {p}]")); }
    e.set_last_error(if exists && matches!(disp, 2 | 4) { 183 } else { 0 });
    r(e.new_handle(Obj::File { path: n, pos: 0, write, dir: false }))
}
fn nt_file(e: &mut Emu, out: u64, p: &str, acc: u32, disp: u32, iosb: u64) -> R {
    let R::Ret(h) = create_file(e, p, acc, disp) else { unreachable!() };
    if h == u64::MAX { return r(0xC000_0034); }
    e.wp(out, h); if iosb != 0 { e.wp(iosb, 0); }
    r(0)
}
/// Only system DLLs are readable from the host; everything else the sample sees comes from the VFS.
fn host_readable(e: &mut Emu, n: &str) -> Option<Vec<u8>> {
    if let Some(d) = super::host::file(n) { e.vfs.insert(n.to_string(), d.clone()); return Some(d); }
    let rest = n.strip_prefix("c:\\windows\\system32\\")?;
    if rest.contains('\\') || !(rest.ends_with(".dll") || rest.ends_with(".exe") || rest.ends_with(".sys")) { return None; }
    std::fs::read(format!("{}\\{rest}", e.sysdir)).ok()
}
fn read_file(e: &mut Emu, h: u64, b: u64, n: u64) -> Option<u64> {
    if h == 0x10 { return Some(0); }
    let Some(Obj::File { path, pos, .. }) = e.handles.get(&h) else { return None };
    let (path, p) = (path.clone(), *pos);
    let d = e.vfs.get(&path).map(|d| d[(p as usize).min(d.len())..(p as usize + n as usize).min(d.len())].to_vec()).unwrap_or_default();
    e.write(b, &d);
    if let Some(Obj::File { pos, .. }) = e.handles.get_mut(&h) { *pos += d.len() as u64; }
    Some(d.len() as u64)
}
fn write_file(e: &mut Emu, h: u64, b: u64, n: u64) -> bool {
    let d = e.read(b, n as usize).unwrap_or_default();
    if h == 0x14 || h == 0x18 { crate::api::kernel::console(e, &String::from_utf8_lossy(&d)); return true; }
    let Some(Obj::File { path, pos, .. }) = e.handles.get(&h) else { return false };
    let (path, p) = (path.clone(), *pos as usize);
    let f_ = e.vfs.entry(path).or_default();
    if f_.len() < p + d.len() { f_.resize(p + d.len(), 0); }
    f_[p..p + d.len()].copy_from_slice(&d);
    if let Some(Obj::File { pos, .. }) = e.handles.get_mut(&h) { *pos += d.len() as u64; }
    true
}
fn seek(e: &mut Emu, h: u64, d: i64, how: u32) -> u64 {
    let size = fsize(e, h);
    let Some(Obj::File { pos, .. }) = e.handles.get_mut(&h) else { return u64::MAX };
    *pos = match how { 0 => d.max(0) as u64, 1 => (*pos as i64 + d).max(0) as u64, _ => (size as i64 + d).max(0) as u64 };
    *pos
}
fn fsize(e: &mut Emu, h: u64) -> u64 { match e.handles.get(&h) { Some(Obj::File { path, .. }) => e.vfs.get(path).map_or(0, |d| d.len() as u64), _ => 0 } }
fn del(e: &mut Emu, p: &str) -> R {
    let n = norm_path(p);
    if n == e.exe_path.to_lowercase() { e.note("deletes its own executable".into()); }
    // Keep what the sample wrote and then deleted (dropper cleanup): save it before it disappears.
    let written = e.iocs.files_written.iter().any(|w| norm_path(w) == n);
    match e.vfs.remove(&n) {
        Some(d) if written && !d.is_empty() => {
            let f = format!("{}/files/deleted_{}", e.out_dir, host_name(&n));
            let _ = std::fs::write(&f, &d);
            e.logln(&format!("  [delete {p}] (saved {} bytes to {f})", d.len()));
        }
        Some(_) => e.logln(&format!("  [delete {p}]")),
        None => { e.logln(&format!("  [delete {p}: not found]")); e.set_last_error(2); return f(); }
    }
    t()
}
fn copy(e: &mut Emu, a: &str, b: &str, mv: bool) -> R {
    let (na, nb) = (norm_path(a), norm_path(b));
    let d = e.vfs.get(&na).cloned().or_else(|| host_readable(e, &na));
    let Some(d) = d else { e.set_last_error(2); return f() };
    e.ioc("file", format!("{} {a} -> {b}", if mv { "move" } else { "copy" }));
    e.vfs.insert(nb, d);
    if mv { e.vfs.remove(&na); }
    t()
}
const BASE_DIRS: &[&str] = &["c:", "c:\\windows", "c:\\windows\\system32", "c:\\users", "c:\\users\\admin", "c:\\users\\admin\\desktop", "c:\\users\\admin\\appdata",
    "c:\\users\\admin\\appdata\\local", "c:\\users\\admin\\appdata\\roaming", "c:\\users\\admin\\appdata\\local\\temp", "c:\\programdata", "c:\\program files",
    "c:\\program files (x86)", "c:\\users\\public"];
fn mkdir(e: &mut Emu, p: &str) -> R {
    let n = norm_path(p).trim_end_matches('\\').to_string();
    e.logln(&format!("  [mkdir {p}]"));
    if is_dir(e, &n) { e.set_last_error(183); return f(); } // ERROR_ALREADY_EXISTS
    e.vdirs.insert(n);
    t()
}
fn parent(n: &str) -> String { n.trim_end_matches('\\').rsplit_once('\\').map_or(String::new(), |(d, _)| d.to_string()) }
/// Directories are implicit: well-known ones, ones made with CreateDirectory, and any prefix of a file path.
pub fn is_dir(e: &Emu, n: &str) -> bool {
    let d = n.trim_end_matches('\\');
    if BASE_DIRS.contains(&d) || e.vdirs.contains(d) || super::host::is_dir(d) { return true; }
    let pre = format!("{d}\\");
    e.vfs.keys().any(|k| k.starts_with(&pre)) || e.vdirs.iter().any(|k| k.starts_with(&pre))
}
/// Running (fake) processes have an image on disk: materialize it in the VFS the first time its path is touched.
// shortcut: the image is a copy of the host's notepad.exe (data only), so hashes/versions never match the real program.
fn proc_image(e: &mut Emu, n: &str) {
    if e.vfs.contains_key(n) { return; }
    if !procs().iter().any(|(pid, _)| proc_path(*pid).to_lowercase() == n) { return; }
    if let Ok(d) = std::fs::read(format!("{}\\notepad.exe", e.sysdir)) { e.vfs.insert(n.to_string(), d); }
}
fn attrs(e: &mut Emu, p: &str) -> u64 {
    let n = norm_path(p);
    proc_image(e, &n);
    if e.vfs.contains_key(&n) || host_readable(e, &n).is_some() { return 0x80; }
    if is_dir(e, &n) { return 0x10; }
    e.set_last_error(if is_dir(e, &parent(&n)) { 2 } else { 3 });
    0xffff_ffff
}
fn attrs_ex(e: &mut Emu, p: &str, b: u64) -> R {
    let a = attrs(e, p);
    if a == 0xffff_ffff { return f(); }
    let n = norm_path(p);
    let sz = e.vfs.get(&n).map_or(0, |d| d.len() as u64);
    e.write(b, &[0; 36]); e.w32(b, a as u32); file_times(e, b + 4); e.w32(b + 28, (sz >> 32) as u32); e.w32(b + 32, sz as u32);
    t()
}
/// Creation, last-access and last-write FILETIMEs (three consecutive, possibly unaligned) = emulation start.
fn file_times(e: &mut Emu, p: u64) { let ft = e.start_filetime; for k in 0..3 { e.w64(p + 8 * k, ft); } }
fn find_fill(e: &mut Emu, b: u64, name: &str, w: bool) {
    let n = norm_path(name);
    let sz = e.vfs.get(&n).map_or(0, |d| d.len() as u64);
    let size = if w { 592 } else { 320 };
    e.write(b, &vec![0; size]);
    e.w32(b, if e.vfs.contains_key(&n) { 0x80 } else { 0x10 });
    file_times(e, b + 4);
    e.w32(b + 28, (sz >> 32) as u32); e.w32(b + 32, sz as u32);
    let base = name.rsplit('\\').next().unwrap_or(name).to_string();
    if w { e.put_wstr(b + 44, &base) } else { e.put_cstr(b + 44, &base) }
}
fn find_first(e: &mut Emu, p: &str, b: u64, w: bool) -> R {
    let n = norm_path(p);
    let (dir, pat) = n.rsplit_once('\\').unwrap_or(("", &n));
    let pat = pat.to_string();
    // Files and immediate subdirectories of `dir`.
    let pre = format!("{dir}\\");
    let host = super::host::list(dir);
    let mut items: Vec<String> = e.vfs.keys().chain(e.vdirs.iter()).chain(host.iter()).filter_map(|k| k.strip_prefix(&pre).map(|r| format!("{pre}{}", r.split('\\').next().unwrap_or(""))))
        .filter(|k| glob(&pat, k.rsplit('\\').next().unwrap_or(""))).collect();
    items.sort(); items.dedup();
    e.logln(&format!("  [FindFirstFile {p}: {} hits]", items.len()));
    if items.is_empty() { e.set_last_error(2); return r(u64::MAX); }
    find_fill(e, b, &items[0], w);
    r(e.new_handle(Obj::Find { items, pos: 1 }))
}
fn find_next(e: &mut Emu, h: u64, b: u64, w: bool) -> R {
    let Some(Obj::Find { items, pos }) = e.handles.get_mut(&h) else { return f() };
    if *pos >= items.len() { e.set_last_error(18); return f(); }
    let it = items[*pos].clone(); *pos += 1;
    find_fill(e, b, &it, w);
    t()
}
fn glob(p: &str, s: &str) -> bool {
    if p == "*" || p == "*.*" { return true; }
    match p.split_once('*') { None => p == s, Some((a, b)) => s.starts_with(a) && s.ends_with(b) && s.len() >= a.len() + b.len() }
}
fn full_path(e: &mut Emu, p: &str, n: u64, b: u64, fp: u64, w: bool) -> R {
    let full = if p.len() >= 2 && p.as_bytes()[1] == b':' || p.starts_with("\\\\") { p.to_string() } else { format!("C:\\Users\\Admin\\Desktop\\{p}") };
    let full = if full.starts_with("\\\\?\\") { full } else { crate::api::kernel::win32_canon(&full) };
    let len = if w { full.encode_utf16().count() } else { full.len() } as u64;
    match e.put_s(b, n, &full, w) {
        Some(k) => { if fp != 0 { let i = full.rfind('\\').map_or(0, |i| i + 1); let off = if w { full[..i].encode_utf16().count() * 2 } else { i }; e.wp(fp, b + off as u64); } r(k) }
        None => r(len + 1),
    }
}
fn dirpath(e: &mut Emu, b: u64, n: u64, s: &str, w: bool) -> R {
    let len = if w { s.encode_utf16().count() } else { s.len() } as u64;
    match e.put_s(b, n, s, w) { Some(k) => r(k), None => r(len + 1) }
}
/// Map a section view: (address, view size, NTSTATUS). Image sections are laid out and relocated
/// like the kernel does (STATUS_IMAGE_NOT_AT_BASE when not at the preferred base).
fn map_view(e: &mut Emu, h: u64, n: u64) -> (u64, u64, u64) {
    let (fh, image, ssize) = match e.handles.get(&h) { Some(Obj::Section { file, image, size }) => (*file, *image, *size), _ => (0, false, 0) };
    let (path, data) = match e.handles.get(&fh) { Some(Obj::File { path, .. }) => (path.clone(), e.vfs.get(path).cloned().unwrap_or_default()), _ => (String::new(), vec![]) };
    if image {
        let Ok(pe) = crate::pe::Pe::parse(data) else { return (0, 0, 0xC000_007B) };
        let size = (pe.size_of_image as u64 + 0xfff) & !0xfff;
        let want = pe.image_base;
        let a = if e.find_free(size, want, 0x10000) == want { want } else { e.find_free(size, e.dll_zone(), 0x10000) };
        let mut img = pe.image();
        let has_reloc = pe.dirs[crate::pe::DIR_RELOC].0 != 0;
        if has_reloc { crate::pe::relocate(&mut img, pe.dirs[crate::pe::DIR_RELOC], a.wrapping_sub(want)); }
        // "host view": a framework file passed through from the host; the report skips it.
        e.map(a, size, 2, if crate::api::host::is_host_file(&path) { "host view" } else { "image view" });
        e.write(a, &img);
        e.logln(&format!("  [image view of {path} at {a:#x} size {size:#x}]"));
        return (a, size, if a != want { 0x4000_0003 } else { 0 });
    }
    let size = if n != 0 { n } else if ssize != 0 { ssize } else { (data.len() as u64).max(0x1000) };
    let a = e.alloc(size, 4, if crate::api::host::is_host_file(&path) { "host view" } else { "view" });
    e.write(a, &data[..data.len().min(size as usize)]);
    (a, (size + 0xfff) & !0xfff, 0)
}

fn hkey_name(k: u64) -> Option<&'static str> {
    Some(match k as u32 { 0x8000_0000 => "HKCR", 0x8000_0001 => "HKCU", 0x8000_0002 => "HKLM", 0x8000_0003 => "HKU", 0x8000_0005 => "HKCC", _ => return None })
}
pub fn key_path(e: &mut Emu, k: u64) -> String {
    if let Some(n) = hkey_name(k) { return n.into(); }
    match e.handles.get(&k) { Some(Obj::Key(p)) => p.clone(), _ => String::new() }
}
fn reg_open(e: &mut Emu, k: u64, sub: &str, out: u64, create: bool) -> R {
    let base = key_path(e, k);
    let sub = sub.replace("\\Registry\\Machine", "HKLM").replace("\\REGISTRY\\MACHINE", "HKLM").replace("\\Registry\\User", "HKU");
    let p = if base.is_empty() { sub } else if sub.is_empty() { base } else { format!("{base}\\{sub}") };
    let p = p.trim_end_matches('\\').to_string();
    if create { e.logln(&format!("  [RegCreateKey {p}]")); }
    // Keys of the host-backed trees (the .NET runtime's) exist exactly when the host has them (or the sample made them).
    let mine = e.reg.keys().any(|x| x.starts_with(&p.to_lowercase()));
    let known = create || mine || if super::host::reg_tree(&p) { super::host::key_exists(e, &p) } else { known_key(&p) };
    if !known { e.logln(&format!("  [RegOpenKey {p}: not found]")); return r(2); }
    let h = e.new_handle(Obj::Key(p));
    if out != 0 { e.wp(out, h); }
    r(0)
}
/// A scheme of two or more characters followed by ':' (so `C:\x` is a path, not a URL).
fn is_url(s: &str) -> bool { s.find(':').is_some_and(|i| i >= 2 && s[..i].chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))) }
fn url_unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() { if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) { out.push(v); i += 3; continue; } }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
/// UrlCanonicalize: DOS (`C:\x`, `C:/x`) and UNC paths become file URLs, `.`/`..` segments
/// collapse, backslashes in file URLs become slashes, spaces are escaped.
fn url_canon(s: &str) -> String {
    let t = s.trim();
    let b = t.as_bytes();
    let dos = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    let u = if dos { format!("file:///{}", t.replace('\\', "/")) }
        else if t.starts_with("\\\\") { format!("file:{}", t.replace('\\', "/")) }
        else if t.to_lowercase().starts_with("file:") { t.replace('\\', "/") }
        else { t.to_string() };
    let (head, path) = match u.find("://") { Some(i) => { let rest = &u[i + 3..]; let j = if u.to_lowercase().starts_with("file:///") { 0 } else { rest.find('/').unwrap_or(rest.len()) }; (u[..i + 3 + j].to_string(), rest[j..].to_string()) } None => (String::new(), u.clone()) };
    let mut parts: Vec<&str> = vec![];
    for seg in path.split('/') { match seg { "." => {} ".." => { if parts.len() > 1 { parts.pop(); } } x => parts.push(x) } }
    (head + &parts.join("/")).replace(' ', "%20")
}
fn url_part(u: &str, part: u32) -> String {
    let Some((scheme, rest)) = u.split_once(':') else { return String::new() };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (cred, hostport) = auth.rsplit_once('@').unwrap_or(("", auth));
    let (host, port) = hostport.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).unwrap_or((hostport, ""));
    match part {
        1 => scheme.to_string(), 2 => host.to_string(), 3 => cred.split(':').next().unwrap_or("").to_string(),
        4 => cred.split_once(':').map_or(String::new(), |(_, p)| p.to_string()), 5 => port.to_string(),
        6 => rest.split_once('?').map_or(String::new(), |(_, q)| q.split('#').next().unwrap_or("").to_string()),
        _ => String::new(),
    }
}
/// Shlwapi URL output: (buffer, &cch) in/out, E_POINTER when too small.
fn url_out(e: &mut Emu, s: &str, o: u64, pn: u64) -> R {
    let n = s.encode_utf16().count() as u64;
    let cap = if pn != 0 { e.r32(pn) as u64 } else { 0 };
    if o == 0 || cap <= n { if pn != 0 { e.w32(pn, n as u32 + 1); } return r(0x8000_4003); }
    e.put_wstr(o, s);
    e.w32(pn, n as u32);
    r(0)
}
#[test]
fn urls() {
    assert!(is_url("file:///C:/x") && is_url("http://a") && !is_url(r"C:\x") && !is_url("x"));
    assert_eq!(url_unescape("a%20b%2"), "a b%2");
    assert_eq!(url_canon(r"C:\Users\A\x.exe"), "file:///C:/Users/A/x.exe");
    assert_eq!(url_canon("C:/a/./b/../c d"), "file:///C:/a/c%20d");
    assert_eq!(url_canon("http://h/a/../b"), "http://h/b");
    assert_eq!(url_part("http://u:p@h.x:81/a?q=1", 2), "h.x");
    assert_eq!(url_part("http://u:p@h.x:81/a?q=1", 5), "81");
    assert_eq!(url_part("file:///C:/a", 2), "");
}
/// FIXED_INFO: HostName[132], DomainName[132], CurrentDnsServer, DnsServerList (IP_ADDR_STRING
/// {Next, IpAddress[16], IpMask[16], Context}), NodeType, ScopeId[260], EnableRouting/Proxy/Dns.
fn net_params(e: &mut Emu) -> R {
    let (b, pn) = (e.arg(0), e.arg(1));
    let ps = e.ps();
    let dns = 264 + ps; // after CurrentDnsServer (264 is pointer-aligned)
    let ias = if ps == 8 { 48 } else { 40 };
    let need = dns + ias + 4 + 260 + 12;
    let cap = e.r32(pn) as u64;
    e.w32(pn, need as u32);
    if b == 0 || cap < need { return r(111); } // ERROR_BUFFER_OVERFLOW
    e.write(b, &vec![0; need as usize]);
    e.put_cstr(b, "DESKTOP-7Q3K2LM");
    e.wp(b + 264, b + dns);
    e.put_cstr(b + dns + ps, "192.168.1.1");
    e.put_cstr(b + dns + ps + 16, "255.255.255.255");
    e.w32(b + dns + ias, 8); // hybrid node
    r(0)
}
/// RegQueryInfoKey(hKey, class, &cchClass, reserved, &subkeys, &maxSubkeyLen, &maxClassLen, &values,
/// &maxValueNameLen, &maxValueLen, &cbSecDesc, &lastWrite): host counts for host-backed keys.
fn reg_info(e: &mut Emu) -> R {
    let k = e.arg(0);
    let kp = key_path(e, k);
    let (mut sk, mut skl, mut vals, mut vnl, mut vl) = (0u32, 0u32, 0u32, 0u32, 0u32);
    if super::host::reg_tree(&kp) {
        while let Some(n) = super::host::subkey(e, &kp, sk) { sk += 1; skl = skl.max(n.encode_utf16().count() as u32); }
        while let Some((n, _, d)) = super::host::enum_value(e, &kp, vals) { vals += 1; vnl = vnl.max(n.encode_utf16().count() as u32); vl = vl.max(d.len() as u32); }
    }
    for (i, v) in [(4usize, sk), (5, skl), (6, 0), (7, vals), (8, vnl), (9, vl), (10, 0)] { let p = e.arg(i); if p > 0x10000 { e.w32(p, v); } }
    let ft = e.arg(11); if ft > 0x10000 { let t = e.start_filetime; e.w64(ft, t); }
    r(0)
}
/// RegEnumKeyEx(hKey, index, name, &cchName, ...): subkeys of host-backed keys (the .NET ones).
fn reg_enum_key(e: &mut Emu, w: bool) -> R {
    let (k, i, b, pn) = (e.arg(0), e.arg(1) as u32, e.arg(2), e.arg(3));
    let kp = key_path(e, k);
    let Some(name) = super::host::subkey(e, &kp, i) else { return r(259) };
    let cap = e.r32(pn) as u64;
    match e.put_s(b, cap, &name, w) { Some(n) => { e.w32(pn, n as u32); r(0) } None => r(234) }
}
/// RegEnumValue(hKey, index, name, &cchName, reserved, &type, data, &cbData).
fn reg_enum_value(e: &mut Emu, w: bool) -> R {
    let (k, i, b, pn, ty, d, pd) = (e.arg(0), e.arg(1) as u32, e.arg(2), e.arg(3), e.arg(5), e.arg(6), e.arg(7));
    let kp = key_path(e, k);
    let Some((name, t_, mut data)) = super::host::enum_value(e, &kp, i) else { return r(259) };
    if !w && (t_ == 1 || t_ == 2) { data = data.chunks(2).map(|c| c[0]).collect(); }
    let cap = e.r32(pn) as u64;
    let Some(n) = e.put_s(b, cap, &name, w) else { return r(234) };
    e.w32(pn, n as u32);
    if ty != 0 { e.w32(ty, t_); }
    if pd != 0 { let c = e.r32(pd) as usize; e.w32(pd, data.len() as u32); if d != 0 { if c < data.len() { return r(234); } e.write(d, &data); } }
    r(0)
}
fn known_key(p: &str) -> bool {
    let l = p.to_lowercase();
    ["hklm\\software\\microsoft\\windows nt\\currentversion", "hklm\\software\\microsoft\\cryptography", "hkcu\\software\\microsoft\\windows\\currentversion\\run",
     "hklm\\software\\microsoft\\windows\\currentversion\\run", "hklm\\system\\currentcontrolset", "hkcu\\software", "hklm\\software", "hklm\\system", "hkcu", "hklm",
     "hklm\\hardware\\description\\system\\centralprocessor\\0"].iter().any(|k| l.starts_with(k))
}
fn default_value(path: &str) -> Option<(u32, Vec<u8>)> {
    let ws = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(|w| w.to_le_bytes()).collect() };
    let p = path.to_lowercase();
    let v = if p.ends_with("windows nt\\currentversion\\productname") { (1, ws("Windows 10 Pro")) }
        else if p.ends_with("windows nt\\currentversion\\currentbuild") || p.ends_with("currentbuildnumber") { (1, ws("19045")) }
        else if p.ends_with("windows nt\\currentversion\\displayversion") { (1, ws("22H2")) }
        else if p.ends_with("windows nt\\currentversion\\currentmajorversionnumber") { (4, 10u32.to_le_bytes().to_vec()) }
        else if p.ends_with("cryptography\\machineguid") { (1, ws("6f8a1c2e-9b4d-4e1a-8c3f-2d7e5a9b0c41")) }
        else if p.ends_with("centralprocessor\\0\\processornamestring") { (1, ws("Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz")) }
        else { return None };
    Some(v)
}
fn reg_set(e: &mut Emu, k: u64, n: &str, ty: u32, d: u64, sz: u64, w: bool) -> R {
    let kp = key_path(e, k);
    let data = e.read(d, sz as usize).unwrap_or_default();
    let shown = match ty { 1 | 2 => if w { String::from_utf16_lossy(&data.chunks(2).map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()).trim_end_matches('\0').to_string() } else { String::from_utf8_lossy(&data).trim_end_matches('\0').to_string() },
        4 => format!("dword {:#x}", u32::from_le_bytes(data.get(..4).and_then(|x| x.try_into().ok()).unwrap_or([0; 4]))), _ => format!("{} bytes", data.len()) };
    e.ioc("reg", format!("{kp}\\{n} = {shown}"));
    let l = kp.to_lowercase();
    if l.contains("\\run") || l.contains("winlogon") || l.contains("image file execution options") { e.note(format!("persistence registry write: {kp}\\{n}")); }
    if l.contains("ci\\config") || n.eq_ignore_ascii_case("VulnerableDriverBlocklistEnable") { e.note(format!("security setting change: {kp}\\{n} = {shown}")); }
    let data = if !w && (ty == 1 || ty == 2) { data.iter().flat_map(|&c| [c, 0]).collect() } else { data };
    e.reg.insert(format!("{kp}\\{n}").to_lowercase(), (ty, data));
    r(0)
}
fn reg_query(e: &mut Emu, k: u64, n: &str, ty: u64, d: u64, sz: u64, w: bool) -> R {
    let kp = key_path(e, k);
    let path = format!("{kp}\\{n}").to_lowercase();
    let Some((t_, mut data)) = e.reg.get(&path).cloned().or_else(|| default_value(&path)).or_else(|| super::host::value(e, &kp, n)) else { e.logln(&format!("  [RegQueryValue {path}: not found]")); return r(2) };
    if !w && (t_ == 1 || t_ == 2) { data = data.chunks(2).map(|c| c[0]).collect(); }
    if ty != 0 { e.w32(ty, t_); }
    if sz != 0 {
        let cap = e.r32(sz) as usize;
        e.w32(sz, data.len() as u32);
        if d != 0 { if cap < data.len() { return r(234); } e.write(d, &data); }
    }
    r(0)
}

/// Readable text at `p`: UTF-16 runs (>= 4 chars) and ASCII/UTF-8 runs (>= 6 chars).
fn strings_at(e: &mut Emu, p: u64, n: usize) -> Vec<String> {
    let b = (1..=4).rev().find_map(|k| e.read(p, n * k / 4)).unwrap_or_default();
    let mut v: Vec<String> = vec![];
    let mut push = |s: &str, min: usize| { let s = s.trim(); if s.chars().count() >= min && !v.iter().any(|x| x.contains(s)) { v.push(s.to_string()); } };
    let mut cur = String::new();
    for c in b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])) {
        if (0x20..0x7f).contains(&c) || c == 10 || c == 13 || c == 9 { cur.push(c as u8 as char); } else { push(&cur, 4); cur.clear(); }
    }
    push(&cur, 4);
    for run in b.split(|&x| x == 0) { if let Ok(t) = std::str::from_utf8(run) { if t.chars().all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t') { push(t, 6); } } }
    v
}

/// DialogBoxIndirectParam: note the text in the template and in the init parameter (and what its
/// first pointers point at), e.g. an "unhandled exception" dialog's traceback; the dialog "returns" IDOK.
fn dialog_note(e: &mut Emu, tpl: u64, init: u64) {
    let mut v = strings_at(e, tpl, 0x400);
    if init > 0x10000 {
        v.extend(strings_at(e, init, 0x200));
        for k in 0..8 { let q = e.rp(init + e.ps() * k); if q > 0x10000 { v.extend(strings_at(e, q, 0x4000)); } }
    }
    let mut seen = vec![];
    v.retain(|x| { let keep = !seen.contains(x) && !x.contains("-----BEGIN ") && x.len() < 8000; seen.push(x.clone()); keep });
    e.note(format!("dialog box: {}", v.join(" | ")));
}

fn create_process(e: &mut Emu, app: &str, cmd: &str, fl: u32, pi: u64, envp: u64) -> R {
    let susp = fl & 4 != 0;
    e.ioc("process", format!("{} {}{}", app, cmd, if susp { " [CREATE_SUSPENDED: hollowing?]" } else { "" }).trim().to_string());
    let env = if envp == 0 { None } else {
        let mut v = vec![]; let mut a = envp;
        loop {
            let s = if fl & 0x400 != 0 { e.wstr(a) } else { e.cstr(a) }; // CREATE_UNICODE_ENVIRONMENT
            if s.is_empty() || v.len() > 4096 { break; }
            a += if fl & 0x400 != 0 { s.encode_utf16().count() as u64 * 2 + 2 } else { s.len() as u64 + 1 };
            if let Some((k, x)) = s.split_once('=') { v.push((k.to_string(), x.to_string())); }
        }
        Some(v)
    };
    let pid = if susp { 9000 } else { spawn(e, app, cmd, env) };
    if pi != 0 {
        let hp = e.new_handle(Obj::Process(pid));
        let ht = e.new_handle(Obj::Other("child thread".into()));
        let ps = e.ps(); e.wp(pi, hp); e.wp(pi + ps, ht); e.w32(pi + 2 * ps, pid); e.w32(pi + 2 * ps + 4, pid + 4);
    }
    t()
}
/// Start a process. If its image is one the sample can see (itself or a dropped file), emulate it
/// now, to completion (the parent may delete files the child needs once it resumes). Returns the pid.
fn spawn(e: &mut Emu, app: &str, cmd: &str, env: Option<Vec<(String, String)>>) -> u32 {
    let img = if !app.is_empty() { app.to_string() } else if let Some(r) = cmd.trim_start().strip_prefix('"') { r.split('"').next().unwrap_or("").to_string() } else { cmd.split(' ').next().unwrap_or("").to_string() };
    // `cmd.exe /c|/k <command>`: run the command cmd would run (simple form: one command, optional `start ["title"]`).
    if img.to_lowercase().rsplit(['\\', '/']).next().is_some_and(|b| b == "cmd.exe" || b == "cmd") {
        let lc = cmd.to_lowercase();
        if let Some(i) = lc.find("/c ").or_else(|| lc.find("/k ")) {
            let mut inner = cmd[i + 3..].trim();
            if inner.len() >= 2 && inner.starts_with('"') && inner.ends_with('"') && inner.matches('"').count() > 2 { inner = &inner[1..inner.len() - 1]; }
            if inner.to_lowercase().starts_with("start ") { inner = inner[6..].trim_start(); if inner.starts_with("\"\"") { inner = inner[2..].trim_start(); } }
            if !inner.contains(['&', '|', '>', '<']) && !inner.is_empty() { return spawn(e, "", inner, env); }
        }
    }
    let key = norm_path(&img);
    let (key, path) = if e.vfs.contains_key(&key) { (key, img.clone()) } else { (key + ".exe", img.clone() + ".exe") };
    let Some(data) = e.vfs.get(&key).filter(|d| d.starts_with(b"MZ")).cloned() else { return 9000 };
    let cmd = if cmd.is_empty() { format!("\"{path}\"") } else { cmd.to_string() };
    let env = env.unwrap_or_else(|| e.env.clone());
    let pid = 9000 + e.runs.len() as u32 * 4;
    e.logln(&format!("  [child process {pid}: {path}]"));
    let code = crate::run_child(e, crate::emu::Child { path, cmd, env, data });
    e.logln(&format!("  [child process {pid} exited {code:#x}]"));
    e.child_exit.insert(pid, code);
    pid
}
fn shell_exec(e: &mut Emu, op: &str, file: &str, params: &str) -> u32 {
    e.ioc("process", format!("ShellExecute {op} {file} {params}").trim().to_string());
    if !op.is_empty() && !op.eq_ignore_ascii_case("open") && !op.eq_ignore_ascii_case("runas") { return 9000; }
    let cmd = format!("\"{file}\" {params}").trim().to_string();
    spawn(e, file, &cmd, None)
}
fn proc_iter(e: &mut Emu, h: u64, b: u64, first: bool, w: bool) -> R {
    let Some(Obj::Snapshot { pos, .. }) = e.handles.get_mut(&h) else { return f() };
    if first { *pos = 0; }
    let i = *pos; *pos += 1;
    let list: Vec<(u32, String)> = procs().into_iter().chain([(0x1234, e.exe_path.rsplit('\\').next().unwrap().to_string())]).collect();
    if i >= list.len() { e.set_last_error(18); return f(); }
    let (pid, name) = list[i].clone();
    let d = if e.x86 { 8 } else { 0 };
    e.w32(b + 8, pid); e.w32(b + 0x1c - d, 4); e.w32(b + 0x20 - d, if pid == 0x1234 { 4012 } else { 4 }); e.w32(b + 0x24 - d, 8);
    if w { e.put_wstr(b + 0x2c - d, &name) } else { e.put_cstr(b + 0x2c - d, &name) }
    t()
}
fn thread_iter(e: &mut Emu, h: u64, b: u64, first: bool) -> R {
    let Some(Obj::Snapshot { pos, .. }) = e.handles.get_mut(&h) else { return f() };
    if first { *pos = 0; }
    let i = *pos; *pos += 1;
    if i >= e.threads.len() { e.set_last_error(18); return f(); }
    let tid = e.threads[i].tid;
    e.w32(b, 28); e.w32(b + 8, tid); e.w32(b + 12, 0x1234); e.w32(b + 16, 8);
    t()
}
fn mod_iter(e: &mut Emu, h: u64, b: u64, first: bool, w: bool) -> R {
    let Some(Obj::Snapshot { pos, .. }) = e.handles.get_mut(&h) else { return f() };
    if first { *pos = 0; }
    let i = *pos; *pos += 1;
    if i >= e.modules.len() { e.set_last_error(18); return f(); }
    let (base, size, name, path) = { let m = &e.modules[i]; (m.base, m.size, m.path.rsplit('\\').next().unwrap().to_string(), m.path.clone()) };
    let (ba, bs, hm, nm) = if e.x86 { (0x14, 0x18, 0x1c, 0x20) } else { (0x18, 0x20, 0x28, 0x30) };
    e.w32(b + 8, 0x1234); e.wp(b + ba, base); e.w32(b + bs, size as u32); e.wp(b + hm, base);
    if w { e.put_wstr(b + nm, &name); e.put_wstr(b + nm + 0x200, &path); } else { e.put_cstr(b + nm, &name); e.put_cstr(b + nm + 0x100, &path); }
    t()
}

fn nt_qip(e: &mut Emu) -> R {
    let (h, c, b, n, rl) = (e.arg(0), e.arg(1) as u32, e.arg(2), e.arg(3), e.arg(4));
    let set_len = |e: &mut Emu, k: u64| if rl != 0 { e.w32(rl, k as u32); };
    match c {
        0 => { let ps = e.ps(); if n < 6 * ps { return r(0xC000_0004); } e.write(b, &vec![0; 6 * ps as usize]); e.wp(b + ps, PEB); e.wp(b + 4 * ps, if is_self(h) { 0x1234 } else { 9000 }); e.wp(b + 5 * ps, 4012); set_len(e, 6 * ps); r(0) }
        7 => { e.wp(b, 0); let ps = e.ps(); set_len(e, ps); r(0) }                // ProcessDebugPort
        0x1e => { e.wp(b, 0); let ps = e.ps(); set_len(e, ps); r(0xC000_0353) }   // ProcessDebugObjectHandle
        0x1f => { e.w32(b, 1); set_len(e, 4); r(0) }             // ProcessDebugFlags
        0x1a => { let v = if e.x86 { PEB } else { 0 }; e.wp(b, v); let ps = e.ps(); set_len(e, ps); r(0) } // ProcessWow64Information: the 32-bit PEB under WOW64
        0x1b | 0x2b => { let p = e.exe_path.clone(); let s = format!("\\Device\\HarddiskVolume3{}", &p[2..]); let h_ = 2 * e.ps(); let need = h_ + s.len() as u64 * 2 + 2; set_len(e, need); if n < need { return r(0xC000_0004); } e.w16(b, s.len() as u16 * 2); e.w16(b + 2, s.len() as u16 * 2 + 2); let ps = e.ps(); e.wp(b + ps, b + h_); e.put_wstr(b + h_, &s); r(0) }
        0xc => { e.w32(b, 1); set_len(e, 4); r(0) }              // ProcessDefaultHardErrorMode
        0x24 => { e.w32(b, 0); set_len(e, 4); r(0) }             // ProcessExecuteFlags
        0x22 | 0x21 => { e.w32(b, 0); set_len(e, 4); r(0) }
        _ => { e.logln(&format!("  [NtQueryInformationProcess class {c:#x} unsupported]")); r(0xC000_0003) }
    }
}

fn nt_qsi(e: &mut Emu) -> R {
    let (c, b, n, rl) = (e.arg(0) as u32, e.arg(1), e.arg(2), e.arg(3));
    let set_len = |e: &mut Emu, k: u64| if rl != 0 { e.w32(rl, k as u32); };
    match c {
        0x23 => { if n < 2 { return r(0xC000_0004); } e.w8(b, 0); e.w8(b + 1, 1); set_len(e, 2); r(0) } // KernelDebugger: not enabled, not present
        0x95 => { e.w8(b, 0); e.w8(b + 1, 1); set_len(e, 2); r(0) }
        0x67 => { if n < 8 { return r(0xC000_0004); } e.w32(b, 8); e.w32(b + 4, 1); set_len(e, 8); r(0) } // CodeIntegrity: enabled, no test-signing
        0 => {
            let ps = e.ps();
            let mn = (28 + ps - 1) & !(ps - 1);
            let size = (mn + 3 * ps + 1 + ps - 1) & !(ps - 1);
            if n < size { return r(0xC000_0004); }
            e.write(b, &vec![0; size as usize]); e.w32(b + 4, 156250); e.w32(b + 8, 0x1000); e.w32(b + 12, 0x3f_0000); e.w32(b + 0x14, 0x3f_ffff); e.w32(b + 0x18, 0x10000);
            let max = if e.x86 { 0x7ffe_ffff } else { 0x7fff_fffe_ffff };
            e.wp(b + mn, 0x10000); e.wp(b + mn + ps, max); e.wp(b + mn + 2 * ps, 0xf); e.w8(b + mn + 3 * ps, 4); set_len(e, size); r(0)
        }
        1 => { if n < 12 { return r(0xC000_0004); } e.w16(b, 9); e.w16(b + 2, 6); e.w16(b + 4, 0x9e0a); e.w32(b + 8, 0); set_len(e, 12); r(0) }
        0xb => { // SystemModuleInformation: ntoskrnl + a couple of drivers (kernel bases are fake)
            let mods = ["\\SystemRoot\\system32\\ntoskrnl.exe", "\\SystemRoot\\System32\\drivers\\CI.dll", "\\SystemRoot\\System32\\drivers\\WdFilter.sys"];
            let ps = e.ps();
            let sz = 3 * ps + 16 + 256;
            let need = ps + sz * mods.len() as u64;
            set_len(e, need);
            if n < need { return r(0xC000_0004); }
            e.w32(b, mods.len() as u32);
            let kbase = if e.x86 { 0x8040_0000 } else { 0xffff_f800_0000_0000 };
            for (i, m) in mods.iter().enumerate() {
                let p = b + ps + sz * i as u64;
                e.write(p, &vec![0; sz as usize]);
                e.wp(p + 2 * ps, kbase + 0x100_0000 * i as u64); e.w32(p + 3 * ps, 0x100_0000);
                e.w16(p + 3 * ps + 10, i as u16); e.w16(p + 3 * ps + 14, m.rfind('\\').unwrap() as u16 + 1);
                e.put_cstr(p + 3 * ps + 16, m);
            }
            e.logln("  [SystemModuleInformation: fake ntoskrnl list returned]");
            r(0)
        }
        5 => { // SystemProcessInformation
            let list: Vec<(u32, String)> = procs().into_iter().chain([(0x1234, e.exe_path.rsplit('\\').next().unwrap().to_string())]).collect();
            // (process header, thread record, ImageName.Buffer, UniqueProcessId, InheritedFrom, thread ClientId)
            let (ph, th, nb, up, inh, cid) = if e.x86 { (0xb8u64, 0x40u64, 0x3c, 0x44, 0x48, 0x20) } else { (0x100, 0x50, 0x40, 0x50, 0x58, 0x28) };
            let entry = ph + th + 64;
            let need = entry * list.len() as u64;
            set_len(e, need);
            if n < need { return r(0xC000_0004); }
            for (i, (pid, nm)) in list.iter().enumerate() {
                let p = b + entry * i as u64;
                e.write(p, &vec![0; entry as usize]);
                e.w32(p, if i + 1 == list.len() { 0 } else { entry as u32 });
                e.w32(p + 4, 1);
                let s = p + ph + th;
                e.w16(p + 0x38, nm.len() as u16 * 2); e.w16(p + 0x3a, nm.len() as u16 * 2 + 2); e.wp(p + nb, s); e.put_wstr(s, nm);
                e.wp(p + up, *pid as u64); e.wp(p + inh, 4012);
                let ps = e.ps();
                e.wp(p + ph + cid, *pid as u64); e.wp(p + ph + cid + ps, if *pid == 0x1234 { 0x1010 } else { *pid as u64 + 4 });
            }
            r(0)
        }
        0x40 => { e.wp(b, 0); let ps = e.ps(); set_len(e, ps); r(0) }
        0x4c => { e.w32(b, 0); set_len(e, 4); r(0) } // SystemBootEnvironment-ish
        _ => { e.logln(&format!("  [NtQuerySystemInformation class {c:#x} unsupported]")); r(0xC000_0003) }
    }
}

fn token_info(e: &mut Emu, c: u32, b: u64, n: u64, rl: u64) -> R {
    if c == 25 {
        let ps = e.ps();
        let need = 2 * ps + 12;
        if rl != 0 { e.w32(rl, need as u32); }
        if n < need { e.set_last_error(122); return f(); }
        let sid = b + 2 * ps;
        e.write(b, &vec![0; need as usize]); e.wp(b, sid); e.w32(b + ps, 0x60);
        e.w8(sid, 1); e.w8(sid + 1, 1); e.w8(sid + 7, 16); e.w32(sid + 8, 0x3000); // S-1-16-12288: high integrity
        return t();
    }
    let (need, data): (u64, Vec<u8>) = match c {
        20 => (4, 1u32.to_le_bytes().to_vec()),                                // TokenElevation
        18 => (4, 2u32.to_le_bytes().to_vec()),                                // TokenElevationType full
        25 => (24, { let mut v = vec![0u8; 24]; v[0..8].copy_from_slice(&(b + 16).to_le_bytes()); v[8..12].copy_from_slice(&0x60u32.to_le_bytes()); v }), // integrity (sid patched below)
        1 => (32, vec![0; 32]),
        _ => (16, vec![0; 16]),
    };
    if rl != 0 { e.w32(rl, need as u32 + if c == 25 { 16 } else { 0 }); }
    if n < need { e.set_last_error(122); return f(); }
    e.write(b, &data);
    if c == 25 && n >= 32 { e.w8(b + 16, 1); e.w8(b + 17, 1); e.w8(b + 23, 16); e.w32(b + 24, 0x3000); }
    t()
}
fn priv_luid(n: &str) -> u64 {
    match n.to_lowercase().as_str() {
        "secreatetokenprivilege" => 2, "seassignprimarytokenprivilege" => 3, "selockmemoryprivilege" => 4, "seincreasequotaprivilege" => 5,
        "setcbprivilege" => 7, "sesecurityprivilege" => 8, "setakeownershipprivilege" => 9, "seloaddriverprivilege" => 10, "sesystemprofileprivilege" => 11,
        "sesystemtimeprivilege" => 12, "sebackupprivilege" => 17, "serestoreprivilege" => 18, "seshutdownprivilege" => 19, "sedebugprivilege" => 20,
        "seimpersonateprivilege" => 29, _ => 0x99,
    }
}
fn priv_name(l: u32) -> &'static str {
    match l { 10 => "SeLoadDriverPrivilege", 19 => "SeShutdownPrivilege", 20 => "SeDebugPrivilege", 9 => "SeTakeOwnershipPrivilege", 17 => "SeBackupPrivilege", 18 => "SeRestorePrivilege", 29 => "SeImpersonatePrivilege", 8 => "SeSecurityPrivilege", 3 => "SeAssignPrimaryTokenPrivilege", 7 => "SeTcbPrivilege", _ => "privilege" }
}
fn hook_name(id: i32) -> &'static str { match id { 13 => "WH_KEYBOARD_LL (keylogger)", 14 => "WH_MOUSE_LL", 2 => "WH_KEYBOARD (keylogger)", 3 => "WH_GETMESSAGE", 4 => "WH_CALLWNDPROC", 5 => "WH_CBT", _ => "" } }
fn csidl(c: u32) -> String {
    match c & 0xff {
        0x1a => "C:\\Users\\Admin\\AppData\\Roaming", 0x1c => "C:\\Users\\Admin\\AppData\\Local", 0x23 => "C:\\ProgramData", 0x10 | 0 => "C:\\Users\\Admin\\Desktop",
        0x05 => "C:\\Users\\Admin\\Documents", 0x07 => "C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        0x18 => "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 0x24 => "C:\\Windows", 0x25 => "C:\\Windows\\system32",
        0x26 => "C:\\Program Files", 0x28 => "C:\\Users\\Admin", 0x20 => "C:\\Users\\Admin\\AppData\\Local\\Microsoft\\Windows\\INetCache",
        _ => "C:\\Users\\Admin\\AppData\\Roaming",
    }.into()
}
fn known_folder(d1: u32) -> String {
    match d1 {
        0x3EB685DB => "C:\\Users\\Admin\\AppData\\Roaming", 0xF1B32785 => "C:\\Users\\Admin\\AppData\\Local", 0x62AB5D82 => "C:\\ProgramData",
        0xB4BFCC3A => "C:\\Users\\Admin\\Desktop", 0xFDD39AD0 => "C:\\Users\\Admin\\Documents", 0x374DE290 => "C:\\Users\\Admin\\Downloads",
        0xB97D20BB => "C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 0x5E6C858F => "C:\\Users\\Admin",
        0xF38BF404 => "C:\\Windows", 0x1AC14E77 => "C:\\Windows\\system32", 0x905E63B6 => "C:\\Program Files",
        0xA520A1A4 => "C:\\Users\\Admin\\AppData\\LocalLow",
        _ => "C:\\Users\\Admin\\AppData\\Roaming",
    }.into()
}
fn split_args(s: &str) -> Vec<String> {
    let mut out = vec![]; let mut cur = String::new(); let mut q = false; let mut any = false;
    for c in s.chars() { match c { '"' => { q = !q; any = true; } ' ' | '\t' if !q => { if any || !cur.is_empty() { out.push(std::mem::take(&mut cur)); any = false; } } _ => cur.push(c) } }
    if any || !cur.is_empty() { out.push(cur); }
    out
}
fn guid(e: &mut Emu, g: u64) -> String {
    let b = e.read(g, 16).unwrap_or(vec![0; 16]);
    format!("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}}}", u32::from_le_bytes(b[0..4].try_into().unwrap()), u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]), b[8], b[9], b[10..].iter().map(|x| format!("{x:02X}")).collect::<String>())
}
fn bstr(e: &mut Emu, s: &str) -> u64 {
    let w: Vec<u8> = s.encode_utf16().flat_map(|x| x.to_le_bytes()).collect();
    let a = e.heap_alloc(w.len() as u64 + 6, true);
    e.w32(a, w.len() as u32); e.write(a + 4, &w);
    a + 4
}
fn rand_fill(e: &mut Emu, b: u64, n: u64) {
    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ e.icount();
    let d: Vec<u8> = (0..n.min(1 << 20)).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
    e.write(b, &d);
}
pub fn b64e(d: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in d.chunks(3) {
        let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 { if i <= c.len() { s.push(A[(v >> (18 - 6 * i) & 63) as usize] as char) } else { s.push('=') } }
    }
    s
}
pub fn b64d(s: &str) -> Vec<u8> {
    let mut out = vec![]; let mut acc = 0u32; let mut bits = 0;
    for c in s.bytes() {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' | b'-' => 62, b'/' | b'_' => 63, _ => continue } as u32;
        acc = acc << 6 | v; bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    out
}
fn s2b(e: &mut Emu, s: &str, fl: u32, b: u64, pn: u64) -> R {
    let d = if fl & 0xf == 4 || fl & 0xf == 0xc { s.as_bytes().chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect() } else { b64d(s) };
    let cap = e.r32(pn) as usize;
    e.w32(pn, d.len() as u32);
    if b == 0 { return t(); }
    if cap < d.len() { e.set_last_error(234); return f(); }
    e.write(b, &d);
    let preview: String = d.iter().take(120).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect();
    e.logln(&format!("  [base64/hex decoded {} bytes: {preview}]", d.len()));
    t()
}

/// CreateDXGIFactory{,1,2}(..., REFIID riid, void **ppFactory): the factory interface the caller asked for.
fn dxgi_factory(e: &mut Emu, riid: usize) -> R { let g = e.arg(riid); let f = com::by_iid(e, g); r(com::out(e, riid + 1, f)) }
