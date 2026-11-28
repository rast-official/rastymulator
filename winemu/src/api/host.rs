//! Read-only views of the host for what a runtime needs to start (the .NET Framework): files
//! under the framework and assembly trees and the framework's registry keys. Nothing is ever
//! written to the host, and only these whitelisted trees are visible.
use crate::emu::Emu;

/// Guest path prefixes (lowercase) whose files come read-only from the host.
const FILE_ROOTS: &[&str] = &["c:\\windows\\microsoft.net\\", "c:\\windows\\assembly\\"];
/// Registry key prefixes (lowercase, HKLM\...) read from the host.
const REG_ROOTS: &[&str] = &["hklm\\software\\microsoft\\.netframework", "hklm\\software\\microsoft\\net framework setup", "hklm\\software\\microsoft\\fusion",
    "hklm\\software\\wow6432node\\microsoft\\.netframework", "hklm\\software\\wow6432node\\microsoft\\net framework setup", "hklm\\software\\wow6432node\\microsoft\\fusion"];

fn host_root() -> String { std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()) }
/// Host path for a whitelisted guest path (normalized, lowercase).
fn host_path(n: &str) -> Option<String> {
    let n = n.trim_end_matches('\\');
    let ok = FILE_ROOTS.iter().any(|r| n.starts_with(r) || format!("{n}\\") == *r);
    if !ok || n.contains("\\..") { return None; }
    Some(format!("{}{}", host_root(), &n["c:\\windows".len()..]))
}
/// Read-only host passthrough path (framework / assembly trees).
pub fn is_host_file(n: &str) -> bool { host_path(&n.to_ascii_lowercase()).is_some() }
pub fn file(n: &str) -> Option<Vec<u8>> { let p = host_path(n)?; if std::path::Path::new(&p).is_file() { std::fs::read(p).ok() } else { None } }
pub fn is_dir(n: &str) -> bool { host_path(n).is_some_and(|p| std::path::Path::new(&p).is_dir()) }
/// Entries (full guest paths, lowercase) of a whitelisted host directory.
pub fn list(dir: &str) -> Vec<String> {
    let Some(p) = host_path(dir) else { return vec![] };
    let Ok(rd) = std::fs::read_dir(p) else { return vec![] };
    rd.filter_map(|d| d.ok()).map(|d| format!("{}\\{}", dir.trim_end_matches('\\'), d.file_name().to_string_lossy().to_lowercase())).collect()
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(k: isize, sub: *const u16, opt: u32, sam: u32, out: *mut isize) -> i32;
    fn RegQueryValueExW(k: isize, name: *const u16, r: *mut u32, ty: *mut u32, d: *mut u8, n: *mut u32) -> i32;
    fn RegEnumKeyExW(k: isize, i: u32, name: *mut u16, n: *mut u32, r: *mut u32, c: *mut u16, cn: *mut u32, t: *mut u64) -> i32;
    fn RegEnumValueW(k: isize, i: u32, name: *mut u16, n: *mut u32, r: *mut u32, ty: *mut u32, d: *mut u8, dn: *mut u32) -> i32;
    fn RegCloseKey(k: isize) -> i32;
}
fn w(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }

/// The key is in a host-backed tree (HKLM or HKCU .NET keys): it mirrors the host, not the
/// emulator's permissive default. HKCU ones never exist on the host side.
pub fn reg_tree(path: &str) -> bool {
    let l = path.to_lowercase();
    REG_ROOTS.iter().any(|r| l.starts_with(r)) || l.starts_with(r"hkcu\software\microsoft\.netframework")
}
/// Open a whitelisted HKLM key read-only, in the registry view of the guest's bitness.
fn open(e: &Emu, path: &str) -> Option<isize> {
    let l = path.to_lowercase();
    if !REG_ROOTS.iter().any(|r| l.starts_with(r)) { return None; }
    let sub = &path["hklm\\".len()..];
    let mut k = 0isize;
    let view = if e.wow64 { 0x200 } else { 0x100 }; // KEY_WOW64_32KEY / KEY_WOW64_64KEY
    let r = unsafe { RegOpenKeyExW(0x8000_0002u32 as i32 as isize, w(sub).as_ptr(), 0, 0x20019 | view, &mut k) };
    (r == 0).then_some(k)
}
pub fn key_exists(e: &Emu, path: &str) -> bool { match open(e, path) { Some(k) => { unsafe { RegCloseKey(k) }; true } None => false } }
pub fn value(e: &Emu, path: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    let k = open(e, path)?;
    let (mut ty, mut n) = (0u32, 0u32);
    let nm = w(name);
    let mut res = None;
    if unsafe { RegQueryValueExW(k, nm.as_ptr(), std::ptr::null_mut(), &mut ty, std::ptr::null_mut(), &mut n) } == 0 {
        let mut d = vec![0u8; n as usize];
        if unsafe { RegQueryValueExW(k, nm.as_ptr(), std::ptr::null_mut(), &mut ty, d.as_mut_ptr(), &mut n) } == 0 { d.truncate(n as usize); res = Some((ty, d)); }
    }
    unsafe { RegCloseKey(k) };
    res
}
/// i-th subkey name, or None past the end.
pub fn subkey(e: &Emu, path: &str, i: u32) -> Option<String> {
    let k = open(e, path)?;
    let mut b = vec![0u16; 256];
    let mut n = b.len() as u32;
    let r = unsafe { RegEnumKeyExW(k, i, b.as_mut_ptr(), &mut n, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
    unsafe { RegCloseKey(k) };
    (r == 0).then(|| String::from_utf16_lossy(&b[..n as usize]))
}
/// i-th value (name, type, data), or None past the end.
pub fn enum_value(e: &Emu, path: &str, i: u32) -> Option<(String, u32, Vec<u8>)> {
    let k = open(e, path)?;
    let mut b = vec![0u16; 16384];
    let mut n = b.len() as u32;
    let (mut ty, mut dn) = (0u32, 0u32);
    let mut r = unsafe { RegEnumValueW(k, i, b.as_mut_ptr(), &mut n, std::ptr::null_mut(), &mut ty, std::ptr::null_mut(), &mut dn) };
    let mut d = vec![0u8; dn as usize];
    if r == 0 { n = b.len() as u32; r = unsafe { RegEnumValueW(k, i, b.as_mut_ptr(), &mut n, std::ptr::null_mut(), &mut ty, d.as_mut_ptr(), &mut dn) }; }
    unsafe { RegCloseKey(k) };
    (r == 0).then(|| { d.truncate(dn as usize); (String::from_utf16_lossy(&b[..n as usize]), ty, d) })
}

#[test]
fn whitelist_only() {
    assert!(host_path(r"c:\windows\microsoft.net\framework64\v4.0.30319\clr.dll").is_some());
    assert!(host_path(r"c:\windows\system32\config\sam").is_none());
    assert!(host_path(r"c:\windows\microsoft.net\..\system32\config\sam").is_none());
    assert!(host_path(r"c:\users\x\secret.txt").is_none());
}
