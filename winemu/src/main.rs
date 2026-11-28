//! winemu: run a Windows x86 / x64 PE inside icicle with an emulated Windows user-mode layer and report
//! behaviour + IOCs (C2 hosts/URLs, dropped files, registry, processes). Nothing the sample does
//! touches the host: code runs in the emulator, files/registry/network are virtual.
//!
//! usage: winemu <sample.exe> [-o outdir] [--max-insn N] [--args "cmdline"] [--procs a.exe,b.exe] [--http-body FILE [--http-echo-hosts a,b]] [--call ADDR[:args]] [-v] [--dump-image]
mod api;
mod emu;
mod pe;
mod seh;

use emu::*;
use std::time::Instant;

/// Max processes emulated per run (parent + spawned children), guards against respawn loops.
const MAX_PROCS: usize = 8;

pub fn init_modules(e: &mut Emu, list: &[usize]) {
    for &i in list {
        let base = e.modules[i].base;
        for cb in e.tls_callbacks(i) {
            e.call(cb, &[base, 1, 0]);
            if e.exit_code.is_some() { return; }
        }
        let entry = e.modules[i].entry;
        if entry != 0 {
            let name = e.modules[i].name.clone();
            let ok = e.call(entry, &[base, 1, 0]);
            e.logln(&format!("[DllMain {name} -> {ok:x?}]"));
            if e.exit_code.is_some() { return; }
        }
    }
}

fn build_syscall_table(e: &mut Emu) {
    let Some(&nt) = e.by_name.get("ntdll.dll") else { return };
    let names: Vec<String> = e.modules[nt].exports.keys().filter(|n| n.starts_with("Nt") || n.starts_with("Zw")).cloned().collect();
    for n in names {
        let Some(a) = e.export_addr(nt, &n, 0) else { continue };
        let b = e.read(a, 8).unwrap_or_default();
        // x64 stub: mov r10, rcx; mov eax, N. x86 (WOW64) stub: mov eax, N; then mov edx, gate or call $+5.
        let num = if b.len() == 8 && b[..4] == [0x4c, 0x8b, 0xd1, 0xb8] { Some(u32::from_le_bytes(b[4..8].try_into().unwrap())) }
            else if b.len() == 8 && b[0] == 0xb8 && matches!(b[5], 0xba | 0xe8) { Some(u32::from_le_bytes(b[1..5].try_into().unwrap())) } else { None };
        if let Some(num) = num {
            let nm = if let Some(x) = n.strip_prefix("Zw") { format!("Nt{x}") } else { n.clone() };
            // WOW64 numbers carry thunk flags in the high word; code that extracts the number may keep only the low one.
            e.syscalls.insert(num & 0xffff, nm.clone());
            e.syscalls.insert(num, nm);
        }
    }
}

/// URLs in `data`, ASCII or UTF-16LE. One pass: every "://" (or its UTF-16 form) is checked
/// for a known scheme before it, so large mostly-empty heaps scan at memory speed.
fn scan_urls(data: &[u8], out: &mut Vec<String>) {
    const SCHEMES: &[&str] = &["https", "http", "wss", "ws", "ftp"];
    let ok = |c: u8| c.is_ascii_graphic() && !matches!(c, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b'{' | b'}' | b'|' | b'^');
    let at = |k: usize| data.get(k).copied();
    let mut i = 0;
    while let Some(k) = memchr::memchr(b':', &data[i..]) {
        let c = i + k;
        i = c + 1;
        let wide = at(c + 1) == Some(0);
        let step = if wide { 2 } else { 1 };
        if at(c + step) != Some(b'/') || at(c + 2 * step) != Some(b'/') || (wide && (at(c + 3) != Some(0) || at(c + 5) != Some(0))) { continue; }
        let Some(sch) = SCHEMES.iter().find(|sch| {
            let n = sch.len() * step;
            c >= n && sch.bytes().enumerate().all(|(q, b)| at(c - n + q * step) == Some(b) && (!wide || at(c - n + q * step + 1) == Some(0)))
        }) else { continue };
        let (mut j, mut v) = (c - sch.len() * step, vec![]);
        while j < data.len() && ok(data[j]) && (!wide || at(j + 1) == Some(0)) && v.len() < 512 { v.push(data[j]); j += step; }
        let url = String::from_utf8_lossy(&v).into_owned();
        let p = sch.len() + 3;
        if url.len() > p + 3 && url[p..].contains('.') && !out.contains(&url) { out.push(url); }
    }
}

#[test]
fn urls_narrow_and_wide() {
    let mut d = b"\0\0xhttps://a.example.com/x\"zz ftp://f.example.org ws://no wss://w.example.net/".to_vec();
    d.extend(" http://wide.example.com/p?q=1\0".encode_utf16().flat_map(|c| c.to_le_bytes()));
    d.extend(vec![0u8; 1 << 16]);
    let mut out = vec![];
    scan_urls(&d, &mut out);
    assert_eq!(out, ["https://a.example.com/x", "ftp://f.example.org", "wss://w.example.net/", "http://wide.example.com/p?q=1"]);
}

/// Dump registers + memory in the snap/ format used by the unicorn lockstep tools.
pub fn snapshot(e: &mut Emu, dir: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let mut regs = serde_json::Map::new();
    for (i, n) in GPR.iter().enumerate() { regs.insert(n.to_string(), e.g(i).into()); }
    regs.insert("RIP".into(), e.pc().into());
    regs.insert("RFLAGS".into(), (e.eflags() as u64).into());
    let gs = e.gs_base();
    regs.insert("GS_BASE".into(), gs.into());
    regs.insert("FS_BASE".into(), 0u64.into());
    let mut maps = vec![];
    let mut blob = vec![];
    let regions: Vec<(u64, u64)> = e.regions.iter().map(|(&b, (s, _, _))| (b, *s)).collect();
    for (b, s) in regions {
        let d = e.read(b, s as usize).unwrap_or(vec![0; s as usize]);
        let up = 7; // lockstep tools only compare until the next API call
        maps.push(serde_json::json!([b, s, up, blob.len(), ""]));
        blob.extend(d);
    }
    // Executable sub-ranges of image regions (section-level exec bits).
    std::fs::write(format!("{dir}/regs.json"), serde_json::to_string(&regs).unwrap()).unwrap();
    std::fs::write(format!("{dir}/maps.json"), serde_json::to_string(&maps).unwrap()).unwrap();
    std::fs::write(format!("{dir}/mem.bin"), blob).unwrap();
    eprintln!("snapshot written to {dir}");
}

/// Load and run one process to completion. Returns (exit code, seconds).
fn run_process(e: &mut Emu, data: Vec<u8>, name: &str, dir: &str, args: &str, call_spec: Option<&String>) -> (u32, f64) {
    let t0 = Instant::now();
    if let Err(err) = e.setup_process(data, name, dir, args) { e.note(format!("{name}: load failed: {err}")); return (0xc000_0135, 0.0); }
    build_syscall_table(e);
    if let Some(c) = call_spec {
        let mut it = c.split([':', ',']).map(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).unwrap_or(0));
        let f = it.next().unwrap_or(0);
        let base = e.modules[e.exe].base;
        let f = if f < e.modules[e.exe].size { base + f } else { f };
        e.pending_call = Some((f, it.collect()));
    }
    let exe = e.exe;
    let mods: Vec<String> = e.modules.iter().map(|m| format!("{} {:#x}{}", m.name, m.base, if m.real { " [code]" } else { "" })).collect();
    e.logln(&format!("[modules] {}", mods.join(", ")));
    let order = e.init_order.clone();
    init_modules(e, &order);
    let base = e.modules[exe].base;
    if e.exit_code.is_none() {
        for cb in e.tls_callbacks(exe) {
            e.logln(&format!("[TLS callback {cb:#x}]"));
            e.call(cb, &[base, 1, 0]);
            if e.exit_code.is_some() { break; }
        }
    }
    let mut entry = e.modules[exe].entry;
    if e.dotnet && e.exit_code.is_none() {
        // What the Windows loader does for a .NET exe: mscoree!_CorValidateImage(&ImageBase, path)
        // fixes the image up, then the process starts at mscoree!_CorExeMain.
        match e.load_dll("mscoree.dll") {
            Some(m) => {
                let new: Vec<usize> = e.init_order.iter().copied().filter(|i| !order.contains(i)).collect();
                init_modules(e, &new);
                let slot = e.misc(8); e.wp(slot, base);
                let path = e.exe_path.clone();
                let pw = e.misc_wstr(&path);
                if let Some(v) = e.export_addr(m, "_CorValidateImage", 0) { let hr = e.call(v, &[slot, pw]); e.logln(&format!("[_CorValidateImage -> {hr:x?}]")); }
                match e.export_addr(m, "_CorExeMain", 0) { Some(a) => entry = a, None => e.note("mscoree.dll has no _CorExeMain".into()) }
            }
            None => e.note(".NET exe but mscoree.dll is missing on this host (install .NET Framework 4.x)".into()),
        }
    }
    e.logln(&format!("[entry {entry:#x}] setup {:.2}s", t0.elapsed().as_secs_f64()));
    let t1 = Instant::now();
    if e.exit_code.is_none() {
        // BaseThreadInitThunk calls the entry point as entry(PEB).
        if e.x86 { let sp = e.g(RSP); e.w32(sp + 4, PEB as u32); e.sg(RAX, entry); e.sg(3, PEB); }
        else { e.sg(RCX, PEB); e.sg(RDX, entry); e.sg(R8, 0); e.sg(R9, 0); }
        e.set_pc(entry);
        if let (Ok(d), true) = (std::env::var("WINEMU_SNAP"), e.snap_at == u64::MAX) { snapshot(e, &d); }
        e.run_loop();
    }
    let dt = t1.elapsed().as_secs_f64();
    let ic = e.icount();
    let code = e.exit_code.unwrap_or(0);
    let last = { let pc = e.pc(); e.describe(pc) };
    e.logln(&format!("[exit code {code:#x}] {ic} instructions in {dt:.2}s ({:.0} MIPS), {} API calls, last pc {last}", ic as f64 / dt.max(1e-9) / 1e6, e.api_count));
    if e.log_all {
        if let Some(x) = &e.xbt {
            let (api, xl) = (e.api_ns.values().sum::<u64>() as f64 / 1e9, x.stats.xlate_ns as f64 / 1e9);
            // Profiling aid: host->guest block map, to attribute sampled code-cache addresses.
            if let Ok(p) = std::env::var("WINEMU_XBT_MAP") { let _ = std::fs::write(p, x.block_map().iter().map(|(h, g)| format!("{h:x} {g:x}\n")).collect::<String>()); }
            e.logln(&format!("[xbt {:?}]", x.stats));
            e.logln(&format!("[time run {dt:.2}s: in xbt {:.2}s (translate {xl:.2}s), API handlers {api:.2}s, image mapping {:.3}s]", e.xbt_ns as f64 / 1e9, e.load_ns as f64 / 1e9));
        }
        let mut t: Vec<_> = e.api_ns.iter().map(|(k, v)| (*v, k.clone())).collect();
        t.sort_unstable_by(|a, b| b.cmp(a));
        for (ns, k) in t.iter().take(15) { e.logln(&format!("[api time {:8.1} ms {k} x{}]", *ns as f64 / 1e6, e.api_hist.get(k).copied().unwrap_or(0))); }
    }
    (code, dt)
}

fn run_record(e: &mut Emu, code: u32, dt: f64) -> serde_json::Value {
    let mut urls = vec![];
    let t = Instant::now();
    scan_process_urls(e, &mut urls);
    if e.log_all { e.logln(&format!("[url scan {:.2}s]", t.elapsed().as_secs_f64())); }
    // Debug: WINEMU_GREP=text dumps 4 KB around each hit in sample-owned memory to out/grep.txt.
    if let Ok(pat) = std::env::var("WINEMU_GREP") {
        let mut out = String::new();
        let regions: Vec<(u64, u64)> = e.regions.iter().map(|(&b, (s, _, _))| (b, *s)).collect();
        for (b, s) in regions {
            if e.module_at(b).is_some_and(|mi| !e.modules[mi].real || e.modules[mi].path.starts_with("C:\\Windows")) { continue; }
            let Some(d) = e.read(b, s as usize) else { continue };
            for i in d.windows(pat.len()).enumerate().filter(|(_, w)| *w == pat.as_bytes()).map(|(i, _)| i).take(20) {
                out += &format!("=== {:#x}\n{}\n", b + i as u64, String::from_utf8_lossy(&d[i.saturating_sub(2048)..(i + 2048).min(d.len())]));
            }
        }
        let _ = std::fs::write(format!("{}/grep.txt", e.out_dir), out);
    }
    serde_json::json!({ "image": e.exe_path, "cmdline": e.cmdline, "exit_code": format!("{code:#x}"), "instructions": e.icount(), "seconds": dt,
        "api_calls": e.api_count, "log": format!("{}/api.log", e.out_dir), "urls_in_memory": urls })
}

/// Emulate a process the sample spawned, to completion, in a fresh address space that shares the
/// virtual FS, registry and IOC lists with its parent. Returns the child's exit code.
pub fn run_child(e: &mut Emu, c: Child) -> u32 {
    if e.runs.len() >= MAX_PROCS { e.note(format!("child {} not emulated: process limit {MAX_PROCS} reached", c.path)); return 1; }
    let n = e.runs.len();
    let x86 = match classify(&c.data) { Ok(x) => x, Err(why) => { e.note(format!("child {} not emulated: {why}", c.path)); return 1; } };
    eprintln!("\n[child {n}] {}", c.cmd);
    let mut ce = Emu::new(&format!("{}/child{n}", e.out_dir), e.max_insn, e.verbose, x86);
    macro_rules! share { ($($f:ident),*) => { $(std::mem::swap(&mut ce.$f, &mut e.$f);)* } }
    share!(vfs, vdirs, reg, iocs, fake_ips, unimpl, api_hist, runs);
    ce.runs.push(serde_json::Value::Null);
    ce.exe_path = c.path.clone();
    ce.cmdline = c.cmd;
    ce.env = c.env;
    let name = c.path.rsplit(['\\', '/']).next().unwrap_or("child.exe").to_string();
    let dir = e.sample_dir.clone();
    let (code, dt) = run_process(&mut ce, c.data, &name, &dir, "", None);
    ce.runs[n] = run_record(&mut ce, code, dt);
    use std::io::Write;
    let _ = ce.log.flush();
    share!(vfs, vdirs, reg, iocs, fake_ips, unimpl, api_hist, runs);
    eprintln!("[child {n}] exit {code:#x}");
    code
}

/// URL strings left in sample-owned memory (exe, dropped modules, heap), not in system DLLs.
fn scan_process_urls(e: &mut Emu, urls: &mut Vec<String>) {
    let regions: Vec<(u64, u64, String)> = e.regions.iter().map(|(&b, (s, _, t))| (b, *s, t.clone())).collect();
    for (b, s, tag) in regions {
        if matches!(tag.as_str(), "trap" | "kuser_shared_data" | "apiset" | "stubs" | "host view") { continue; }
        if let Some(mi) = e.module_at(b) { if !e.modules[mi].real && mi != e.exe { continue; } if e.modules[mi].real && mi != e.exe && e.modules[mi].path.to_ascii_lowercase().starts_with("c:\\windows\\") { continue; } }
        let t = Instant::now();
        // xbt: only pages ever written (the rest of a reservation is still zero).
        match &e.xbt { Some(x) => x.mem.written(b, s, |a, n| { x.mem.view(a, n, |d| scan_urls(d, urls)); }), None => if let Some(d) = e.read(b, s as usize) { scan_urls(&d, urls); } }
        if e.log_all && t.elapsed().as_millis() > 50 { let m = e.module_at(b).map(|i| e.modules[i].path.clone()).unwrap_or_default(); e.logln(&format!("[url scan {b:#x} {s:#x} {tag} {m} {:.2}s]", t.elapsed().as_secs_f64())); }
    }
}

/// Ctrl-C: the first press stops emulation and still writes the report; a second press kills winemu.
fn install_ctrl_c() {
    unsafe extern "system" fn handler(ctrl: u32) -> i32 {
        if ctrl > 1 { return 0; } // only CTRL_C / CTRL_BREAK
        if emu::STOP.swap(true, std::sync::atomic::Ordering::SeqCst) { return 0; } // second press: default handler exits
        eprintln!("\n[interrupted: finishing report, press Ctrl-C again to kill]");
        1
    }
    #[link(name = "kernel32")] unsafe extern "system" { fn SetConsoleCtrlHandler(h: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32; }
    unsafe { SetConsoleCtrlHandler(Some(handler), 1); }
}

/// URLs whose shape names an exfiltration channel (chat webhooks, bot APIs).
fn exfil_channels(urls: &[String]) -> Vec<String> {
    const PAT: &[&str] = &["/api/webhooks/", "api.telegram.org/bot", "hooks.slack.com/services/", "webhook.site/", "/webhook"];
    let mut v: Vec<String> = vec![];
    for u in urls { if PAT.iter().any(|p| u.to_lowercase().contains(p)) && !v.contains(u) { v.push(u.clone()); } }
    v
}

/// Native PE32 (x86) or PE32+ (x64): Ok(is x86). Anything else cannot be emulated: Err(why).
fn classify(data: &[u8]) -> Result<bool, String> {
    let pe = pe::Pe::parse(data.to_vec())?;
    let arch = match pe.machine { 0x14c => "x86", 0x8664 => "x64", 0xaa64 => "ARM64", 0x1c0 | 0x1c2 | 0x1c4 => "ARM", 0x200 => "Itanium", _ => "unknown" };
    if !matches!(pe.machine, 0x14c | 0x8664) { return Err(format!("{arch} executable (machine {:#x}); only x86 and x64 code can be emulated", pe.machine)); }
    // .NET: IL-only AnyCPU images run 64-bit unless the CLR header asks for 32-bit.
    let clr = pe.dirs[pe::DIR_CLR].0 as usize;
    if clr != 0 {
        let img = pe.image();
        let flags = pe::u32_at(&img, clr + 16);
        let (il_only, req32, pref32) = (flags & 1 != 0, flags & 2 != 0, flags & 0x2_0000 != 0);
        return Ok(pe.machine == 0x14c && (!il_only || req32 || pref32));
    }
    Ok(pe.machine == 0x14c)
}

struct Opts { x86: bool, max: u64, verbose: bool, data: Vec<u8>, name: String, dir: String, args: String, call: Option<String>, dump: bool }

/// One full emulation of the sample. Writes `out/report.json`, prints the summary (C2 sections
/// only when `brief`) and returns the report.
fn analyze(o: &Opts, sample: &str, out: &str, brief: bool) -> (serde_json::Value, Emu) {
    let mut e = Emu::new(out, o.max, o.verbose, o.x86);
    e.runs.push(serde_json::Value::Null); // parent's slot; children append while it runs
    let (code, _) = run_process(&mut e, o.data.clone(), &o.name, &o.dir, &o.args, o.call.as_ref());
    let rec = { let dt = e.progress.0.elapsed().as_secs_f64(); run_record(&mut e, code, dt) };
    e.runs[0] = rec;
    if o.dump {
        let (b, s) = (e.modules[e.exe].base, e.modules[e.exe].size);
        if let Some(d) = e.read(b, s as usize) { let _ = std::fs::write(format!("{out}/image_dump.bin"), d); }
    }
    let runs = e.runs.clone();
    let sum = |k: &str| runs.iter().map(|r| r[k].as_f64().unwrap_or(0.0)).sum::<f64>();
    let (ic, apis, dt) = (sum("instructions") as u64, sum("api_calls") as u64, e.progress.0.elapsed().as_secs_f64());
    let mut urls: Vec<String> = vec![];
    for r in &runs { for u in r["urls_in_memory"].as_array().into_iter().flatten() { let u = u.as_str().unwrap_or("").to_string(); if !urls.contains(&u) { urls.push(u); } } }
    let exfil = exfil_channels(&e.iocs.urls.iter().chain(&urls).cloned().collect::<Vec<_>>());

    // Dropped files (written via the virtual FS).
    let mut dropped = vec![];
    let written: Vec<String> = e.iocs.files_written.clone();
    for (p, d) in &e.vfs {
        if d.is_empty() || *p == runs[0]["image"].as_str().unwrap_or("").to_lowercase() || !written.iter().any(|w| w.to_lowercase().contains(p.as_str())) { continue; }
        let fname = format!("{}/files/dropped_{}.bin", out, api::sys::host_name(&p));
        let _ = std::fs::create_dir_all(format!("{out}/files"));
        let _ = std::fs::write(&fname, &d);
        dropped.push(serde_json::json!({ "path": p, "size": d.len(), "saved": fname, "is_pe": d.starts_with(b"MZ") }));
    }
    let mut hist: Vec<(String, u64)> = e.api_hist.iter().map(|(k, v)| (k.clone(), *v)).collect();
    hist.sort_by(|x, y| y.1.cmp(&x.1));
    let nx = api::net::NX.lock().unwrap().clone();
    let i = &e.iocs;
    let report = serde_json::json!({
        "sample": sample, "exit_code": format!("{code:#x}"), "instructions": ic, "seconds": dt, "api_calls": apis,
        "nxdomain": { "names": nx.0, "resolution_order": nx.1 },
        "exfil_channels": exfil,
        "process_runs": runs,
        "c2": { "hosts": i.hosts, "urls": i.urls, "endpoints": i.endpoints, "http_requests": i.http, "user_agents": i.user_agents, "data_sent": i.sent },
        "urls_in_memory": urls,
        "processes": i.processes, "files_written": i.files_written, "dropped_files": dropped, "registry_writes": i.registry_writes,
        "mutexes": i.mutexes, "drivers": i.drivers, "notable": i.notes, "console_output": i.console,
        "unimplemented_apis": e.unimpl, "top_apis": hist.iter().take(40).map(|(k, v)| format!("{k} x{v}")).collect::<Vec<_>>(),
    });
    std::fs::write(format!("{out}/report.json"), serde_json::to_string_pretty(&report).unwrap()).unwrap();
    use std::io::Write;
    let _ = e.log.flush();

    eprintln!(); // end the progress line
    println!("exit {code:#x} after {ic} instructions, {dt:.1}s ({:.0} MIPS), {apis} API calls, {} process(es)", ic as f64 / dt.max(1e-9) / 1e6, runs.len());
    for r in runs.iter().skip(1) { println!("  child {} -> exit {}", r["image"].as_str().unwrap_or(""), r["exit_code"].as_str().unwrap_or("")); }
    let show = |t: &str, v: &Vec<String>| if !v.is_empty() { println!("{t}:"); for x in v.iter().take(40) { println!("  {x}"); } if v.len() > 40 { println!("  ... {} more in report.json", v.len() - 40); } };
    show("EXFIL CHANNELS (webhooks / bot APIs)", &exfil);
    show("C2 hosts", &i.hosts); show("C2 URLs", &i.urls); show("HTTP requests", &i.http);
    if !brief {
        show("endpoints", &i.endpoints); show("URLs found in memory", &urls); show("processes", &i.processes); show("files written", &i.files_written);
        show("registry writes", &i.registry_writes); show("mutexes", &i.mutexes); show("drivers/services", &i.drivers);
    }
    show("notable", &i.notes);
    if !e.unimpl.is_empty() { println!("unimplemented APIs hit: {}", e.unimpl.iter().map(|(k, v)| format!("{k}x{v}")).collect::<Vec<_>>().join(", ")); }
    println!("report: {out}/report.json   api log: {out}/api.log");
    (report, e)
}

mod sleigh { include!(concat!(env!("OUT_DIR"), "/sleigh_files.rs")); }

/// No GHIDRA_SRC: extract the embedded x86 SLEIGH specs to %TEMP% once and point icicle at them.
fn use_embedded_sleigh() {
    if std::env::var_os("GHIDRA_SRC").is_some() { return; }
    let dir = std::env::temp_dir().join(format!("winemu-sleigh-{:016x}", sleigh::HASH));
    if !dir.exists() {
        // Unpack beside the final dir, then rename: concurrent winemu runs never see half-written files.
        let tmp = std::env::temp_dir().join(format!("winemu-sleigh-{:016x}.{}", sleigh::HASH, std::process::id()));
        for (name, data) in sleigh::FILES {
            let p = tmp.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).expect("create SLEIGH temp dir");
            std::fs::write(&p, data).expect("write SLEIGH spec");
        }
        if std::fs::rename(&tmp, &dir).is_err() { let _ = std::fs::remove_dir_all(&tmp); }
    }
    // Safe: called first thing in main, before any thread starts.
    unsafe { std::env::set_var("GHIDRA_SRC", &dir) };
}

fn main() {
    use_embedded_sleigh();
    install_ctrl_c();
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 2 { eprintln!("usage: winemu <sample.exe> [-o outdir] [--max-insn N] [--args \"...\"] [--procs a.exe,b.exe] [--http-body FILE [--http-echo-hosts a,b]] [--nx-hosts a,b] [--passes N] [--cpu xbt|icicle] [--call ADDR[:args]] [-v] [--dump-image]"); std::process::exit(2); }
    let sample = std::path::Path::new(&a[1]);
    let opt = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).cloned();
    let out = opt("-o").unwrap_or_else(|| format!("{}.winemu", sample.display()));
    if let Some(p) = opt("--http-body") { let _ = api::peer::BODY_OVERRIDE.set(std::fs::read(&p).expect("read --http-body file")); }
    if let Some(p) = opt("--http-echo-hosts") { let _ = api::peer::ECHO_HOSTS.set(p.split(',').map(|x| x.trim().to_lowercase()).collect()); }
    if let Some(p) = opt("--procs") { let _ = api::sys::EXTRA_PROCS.set(p.split(',').map(|x| x.trim().to_string()).collect()); }
    if let Some(p) = opt("--nx-hosts") { api::net::NX.lock().unwrap().0 = p.split(',').map(|x| x.trim().to_lowercase()).collect(); }
    if let Some(c) = opt("--cpu") { emu::USE_XBT.store(c == "xbt", std::sync::atomic::Ordering::Relaxed); }
    let passes: usize = opt("--passes").and_then(|s| s.parse().ok()).unwrap_or(3).max(1);
    let data = std::fs::read(sample).expect("read sample");
    let x86 = match classify(&data) { Ok(x) => x, Err(why) => { eprintln!("{}: cannot emulate: {why}", a[1]); std::process::exit(3); } };
    let o = Opts {
        x86,
        max: opt("--max-insn").map(|s| s.replace('_', "").parse::<f64>().unwrap() as u64).unwrap_or(20_000_000_000),
        verbose: a.iter().any(|x| x == "-v"),
        data,
        name: sample.file_name().unwrap().to_string_lossy().into_owned(),
        dir: std::fs::canonicalize(sample).ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().trim_start_matches(r"\\?\").to_string())).unwrap_or_default(),
        args: opt("--args").unwrap_or_default(), call: opt("--call"), dump: a.iter().any(|x| x == "--dump-image"),
    };

    let cpu = if emu::USE_XBT.load(std::sync::atomic::Ordering::Relaxed) { "xbt" } else { "icicle" };
    println!("== winemu: {} ({}, {cpu}) ==", a[1], if o.x86 { "x86" } else { "x64" });
    let (mut first, mut e) = analyze(&o, &a[1], &out, false);
    // Evasion re-run: a sample that quits right after an HTTP(S) request may have been checking
    // whether the network is simulated (a made-up domain that answers). Re-run with that host
    // made NXDOMAIN, picked by resolution order since such names are usually random per run.
    let mut extra = vec![];
    let mut checks: Vec<serde_json::Value> = vec![];
    let mut prev = first.clone();
    for pass in 2..=passes {
        let ended = !emu::STOP.load(std::sync::atomic::Ordering::SeqCst) && !e.iocs.notes.iter().any(|n| n.starts_with("instruction budget exhausted"));
        let last = e.iocs.last_net_host.clone();
        let Some(idx) = api::net::host_index(&e, &last).filter(|_| ended) else { break };
        // Only hosts first resolved after the last probe: earlier ones passed in the previous pass.
        if api::net::NX.lock().unwrap().1.iter().any(|&n| idx <= n) { break; }
        api::net::NX.lock().unwrap().1.push(idx);
        api::net::PROBES.lock().unwrap().push(last.clone());
        let dir = format!("{out}/pass{pass}");
        println!("\n== pass {pass}: the sample quit after contacting {last}; re-running with resolved host #{idx} as NXDOMAIN ({dir}) ==");
        drop(e);
        let (r, ne) = analyze(&o, &a[1], &dir, true);
        e = ne;
        // Differential verdict: the host was a fake-net check if making it fail unlocked behaviour.
        let n = |v: &serde_json::Value, k: &str| v[k].as_f64().unwrap_or(0.0);
        let new_hosts: Vec<String> = r["c2"]["hosts"].as_array().into_iter().flatten().filter(|h| !prev["c2"]["hosts"].as_array().is_some_and(|p| p.contains(h))).filter_map(|h| h.as_str().map(String::from)).collect();
        let unlocked = n(&r, "api_calls") > n(&prev, "api_calls") * 1.2 || !new_hosts.is_empty();
        let verdict = if unlocked {
            format!("fake-net check: the sample stops when {last} resolves ({:.0} -> {:.0} API calls with NXDOMAIN, new hosts: {})", n(&prev, "api_calls"), n(&r, "api_calls"), new_hosts.join(", "))
        } else { format!("not a check: NXDOMAIN for {last} unlocked nothing") };
        println!("   -> {verdict}");
        if unlocked { checks.push(serde_json::json!({ "host": last, "kind": "resolves-means-sandbox probe", "evidence": verdict })); }
        prev = r.clone();
        extra.push(serde_json::json!({ "pass": pass, "nxdomain_host_index": idx, "host_in_previous_pass": last, "verdict": verdict, "report": format!("{dir}/report.json"),
            "exit_code": r["exit_code"], "exfil_channels": r["exfil_channels"], "c2": { "hosts": r["c2"]["hosts"], "urls": r["c2"]["urls"], "http_requests": r["c2"]["http_requests"] } }));
    }
    if !extra.is_empty() {
        first["evasion_passes"] = extra.into();
        first["network_checks"] = checks.into();
        std::fs::write(format!("{out}/report.json"), serde_json::to_string_pretty(&first).unwrap()).unwrap();
    }
}
